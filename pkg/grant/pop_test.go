package grant

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestPoPSignAndVerifyBlocksTamperAndReplay(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now().UTC()
	body := []byte(`{"current_cert_pem":"...","csr_pem":"..."}`)

	hdr, err := SignPoP(priv, now.Unix(), body)
	if err != nil {
		t.Fatalf("SignPoP failed: %v", err)
	}
	if err := VerifyPoP(&priv.PublicKey, hdr, body, now); err != nil {
		t.Fatalf("expected valid PoP to pass: %v", err)
	}
	if err := VerifyPoP(&priv.PublicKey, hdr, []byte(`{"tampered":true}`), now); err == nil {
		t.Fatal("expected tampered body to fail PoP verification")
	}
	if err := VerifyPoP(&otherPriv.PublicKey, hdr, body, now); err == nil {
		t.Fatal("expected wrong public key to fail PoP verification")
	}
	if err := VerifyPoP(&priv.PublicKey, hdr, body, now.Add(120*time.Second)); err == nil {
		t.Fatal("expected expired replay timestamp (>60s) to fail PoP verification")
	}
	if err := VerifyPoP(&priv.PublicKey, "", body, now); err == nil {
		t.Fatal("expected missing PoP header to fail")
	}
}

func TestWSSTicketSignAndVerifyBlocksWrongOrgAndExpiry(t *testing.T) {
	secret := []byte("super-strong-internal-relay-secret-32b")
	now := time.Now().UTC()
	tok, err := SignWSSTicket(secret, WSSTicket{
		OrgID:  "org-a",
		PoolID: "pool-1",
		UserID: "user-1",
		Exp:    now.Add(60 * time.Second).Unix(),
	})
	if err != nil {
		t.Fatalf("SignWSSTicket failed: %v", err)
	}
	if _, err := VerifyWSSTicket(secret, tok, "org-a", "pool-1", now); err != nil {
		t.Fatalf("expected valid WSS ticket to pass: %v", err)
	}
	if _, err := VerifyWSSTicket(secret, tok, "org-b", "pool-1", now); err == nil {
		t.Fatal("expected cross-org WSS ticket to be rejected")
	}
	if _, err := VerifyWSSTicket(secret, tok, "org-a", "pool-2", now); err == nil {
		t.Fatal("expected cross-pool WSS ticket to be rejected")
	}
	if _, err := VerifyWSSTicket(secret, tok, "org-a", "pool-1", now.Add(120*time.Second)); err == nil {
		t.Fatal("expected expired WSS ticket to be rejected")
	}
}

func TestVerifyOIDCIDTokenBlocksForgedAndWrongIssuer(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks := JWKSet{
		Keys: []JWK{{
			Kty: "RSA",
			Kid: "k1",
			Alg: "RS256",
			N:   base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
			E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.E)).Bytes()),
		}},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jwks)
	}))
	defer srv.Close()

	makeJWT := func(key *rsa.PrivateKey, claims map[string]any) string {
		hB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"k1","typ":"JWT"}`))
		cBytes, _ := json.Marshal(claims)
		cB64 := base64.RawURLEncoding.EncodeToString(cBytes)
		signingInput := hB64 + "." + cB64
		sum := sha256.Sum256([]byte(signingInput))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, key, 5 /* crypto.SHA256 */, sum[:])
		return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	now := time.Now().UTC()
	validTok := makeJWT(rsaKey, map[string]any{
		"iss":            "https://idp.acme.com",
		"sub":            "u-123",
		"aud":            "client-abc",
		"email":          "alice@acme.com",
		"email_verified": true,
		"nonce":          "n-xyz",
		"exp":            now.Add(10 * time.Minute).Unix(),
	})

	// Production VerifyOIDCIDToken MUST reject non-HTTPS/loopback httptest URL (SSRF protection)
	if _, err := VerifyOIDCIDToken(context.Background(), srv.Client(), validTok, "https://idp.acme.com", "client-abc", "n-xyz", srv.URL, now); err == nil {
		t.Fatal("expected VerifyOIDCIDToken to reject non-HTTPS loopback JWKS URI")
	}

	claims, err := verifyOIDCIDToken(context.Background(), srv.Client(), validTok, "https://idp.acme.com", "client-abc", "n-xyz", srv.URL, now, true)
	if err != nil || claims.Email != "alice@acme.com" {
		t.Fatalf("expected valid OIDC ID token to verify: err=%v", err)
	}

	// Forged key MUST fail
	attackerKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	forgedTok := makeJWT(attackerKey, map[string]any{
		"iss": "https://idp.acme.com", "sub": "evil", "aud": "client-abc",
		"email": "pwn@acme.com", "nonce": "n-xyz", "exp": now.Add(10 * time.Minute).Unix(),
	})
	if _, err := verifyOIDCIDToken(context.Background(), srv.Client(), forgedTok, "https://idp.acme.com", "client-abc", "n-xyz", srv.URL, now, true); err == nil {
		t.Fatal("expected forged ID token signed with attacker key to be rejected")
	}

	// Wrong nonce MUST fail
	if _, err := verifyOIDCIDToken(context.Background(), srv.Client(), validTok, "https://idp.acme.com", "client-abc", "wrong-nonce", srv.URL, now, true); err == nil {
		t.Fatal("expected nonce mismatch to be rejected")
	}

	// Wrong audience MUST fail
	if _, err := verifyOIDCIDToken(context.Background(), srv.Client(), validTok, "https://idp.acme.com", "other-client", "n-xyz", srv.URL, now, true); err == nil {
		t.Fatal("expected audience mismatch to be rejected")
	}

	// Mismatched azp on single-audience token MUST fail
	badAzpTok := makeJWT(rsaKey, map[string]any{
		"iss": "https://idp.acme.com", "sub": "u-123", "aud": "client-abc", "azp": "other-client",
		"email": "alice@acme.com", "email_verified": true, "nonce": "n-xyz", "exp": now.Add(10 * time.Minute).Unix(),
	})
	if _, err := verifyOIDCIDToken(context.Background(), srv.Client(), badAzpTok, "https://idp.acme.com", "client-abc", "n-xyz", srv.URL, now, true); err == nil {
		t.Fatal("expected mismatched azp claim to be rejected")
	}

	// auth_time claim MUST unmarshal cleanly
	authTimeTok := makeJWT(rsaKey, map[string]any{
		"iss": "https://idp.acme.com", "sub": "u-123", "aud": "client-abc", "azp": "client-abc",
		"email": "alice@acme.com", "email_verified": true, "nonce": "n-xyz",
		"auth_time": now.Unix() - 30, "exp": now.Add(10 * time.Minute).Unix(),
	})
	claimsAT, err := verifyOIDCIDToken(context.Background(), srv.Client(), authTimeTok, "https://idp.acme.com", "client-abc", "n-xyz", srv.URL, now, true)
	if err != nil || claimsAT.AuthTime != now.Unix()-30 {
		t.Fatalf("expected AuthTime=%d, got %+v err=%v", now.Unix()-30, claimsAT, err)
	}
}

func TestValidatePublicIPBlocksPrivateAndIMDS(t *testing.T) {
	blocked := []string{"127.0.0.1", "169.254.169.254", "10.200.1.5", "172.17.0.2", "192.168.1.1", "100.64.0.1", "::1"}
	for _, s := range blocked {
		if err := ValidatePublicIP(net.ParseIP(s)); err == nil {
			t.Fatalf("expected %s to be blocked by ValidatePublicIP", s)
		}
	}
	if err := ValidatePublicIP(net.ParseIP("1.1.1.1")); err != nil {
		t.Fatalf("expected public IP 1.1.1.1 to pass: %v", err)
	}
}
