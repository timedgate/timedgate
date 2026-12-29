package grant

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func TestPoPV2BindingAndReplayTamperResistance(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	body := []byte(`{"event":"session_ended","jti":"jti-123"}`)
	hdr, err := SignPoPV2(priv, "POST", "/v1/internal/connectors/events", "api.timedgate.com", now.Unix(), body)
	if err != nil {
		t.Fatalf("SignPoPV2 failed: %v", err)
	}
	if !strings.HasPrefix(hdr, "v2.") {
		t.Fatalf("expected v2 PoP header, got %q", hdr)
	}
	nonce, _, err := VerifyPoPV2(&priv.PublicKey, "POST", "/v1/internal/connectors/events", "api.timedgate.com", hdr, body, now)
	if err != nil || len(nonce) < 16 {
		t.Fatalf("expected valid PoP v2 with nonce, got nonce=%q err=%v", nonce, err)
	}

	// Cross-endpoint replay (different path) MUST fail
	if _, _, err := VerifyPoPV2(&priv.PublicKey, "POST", "/v1/internal/sessions/recording-url", "api.timedgate.com", hdr, body, now); err == nil {
		t.Fatal("expected cross-endpoint path replay to fail")
	}
	// Cross-host replay MUST fail
	if _, _, err := VerifyPoPV2(&priv.PublicKey, "POST", "/v1/internal/connectors/events", "evil.example.com", hdr, body, now); err == nil {
		t.Fatal("expected cross-host replay to fail")
	}
	// Method change MUST fail
	if _, _, err := VerifyPoPV2(&priv.PublicKey, "PUT", "/v1/internal/connectors/events", "api.timedgate.com", hdr, body, now); err == nil {
		t.Fatal("expected method tamper to fail")
	}
	// Body tamper MUST fail
	if _, _, err := VerifyPoPV2(&priv.PublicKey, "POST", "/v1/internal/connectors/events", "api.timedgate.com", hdr, []byte(`{"event":"tampered"}`), now); err == nil {
		t.Fatal("expected body tamper to fail")
	}
	// Expired timestamp MUST fail
	if _, _, err := VerifyPoPV2(&priv.PublicKey, "POST", "/v1/internal/connectors/events", "api.timedgate.com", hdr, body, now.Add(120*time.Second)); err == nil {
		t.Fatal("expected expired PoP v2 to fail")
	}
}

func TestExtensionGrantBlocksEmptyApproverSelfApproval(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Unix(1800000000, 0)
	v := NewVerifier(VerifierConfig{
		OrgID:             "org_acme",
		BYOApproverPubKey: pub,
		NowFunc:           func() time.Time { return now },
	})
	ext := ExtensionGrant{
		V: 1, Type: "extend", JTI: "ext-empty-approver", ParentJTI: "jti-parent",
		OrgID: "org_acme", TargetID: "tgt-1", ApproverEmail: "",
		IAT: now.Unix(), NewEXP: now.Unix() + 1800,
	}
	raw, _ := CanonicalJSON(ext)
	_, sum, _ := DigestB64URL(raw)
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, sum[:]))
	if _, err := v.VerifyExtensionGrant(raw, ApproverProof{Mode: "byo_ed25519", SignatureB64: sig}, "jti-parent", now, "contractor@vendor.com"); err == nil {
		t.Fatal("expected extension grant with empty approver_email to be rejected")
	}
}

func TestOIDCVerificationRejectsUnverifiedEntraNOAuthAndWeakKeys(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Unix(1800000000, 0)
	v := NewVerifier(VerifierConfig{
		OrgID:            "org_acme",
		ExpectedIssuer:   "https://login.microsoftonline.com/tenant-123/v2.0",
		ExpectedAudience: "client-123",
		NowFunc:          func() time.Time { return now },
		StaticJWKS: &JWKSet{Keys: []JWK{{
			Kty: "OKP", Kid: "k1", Use: "sig", Alg: "EdDSA", Crv: "Ed25519",
			X: base64.RawURLEncoding.EncodeToString(pub),
		}}},
	})
	g := GrantPayload{
		V: 1, JTI: "jti-entra-1", OrgID: "org_acme", PoolID: "pool-1", TargetID: "tgt-1",
		Protocol: "ssh", ContractorEmail: "ext@vendor.com", ApproverEmail: "admin@acme.com",
		IAT: now.Unix(), NBF: now.Unix() - 5, EXP: now.Unix() + 3600,
	}
	raw, _ := CanonicalJSON(g)
	digest, _, _ := DigestB64URL(raw)

	// 1. Entra ID without email_verified AND without xms_edov=1 (nOAuth vector) -> REJECT
	tokNoEdov := makeOIDCTokenEdDSA(t, priv, map[string]any{
		"iss": "https://login.microsoftonline.com/tenant-123/v2.0",
		"aud": "client-123", "sub": "sub1", "email": "admin@acme.com",
		"nonce": digest, "iat": now.Unix(), "exp": now.Unix() + 300,
	})
	if _, _, err := v.VerifySessionGrant(raw, ApproverProof{Mode: "oidc_nonce", IDTokenJWT: tokNoEdov}); err == nil {
		t.Fatal("expected Entra nOAuth token missing email_verified/xms_edov to be rejected")
	}

	// 2. Entra ID guest #EXT# UPN -> REJECT
	tokExt := makeOIDCTokenEdDSA(t, priv, map[string]any{
		"iss": "https://login.microsoftonline.com/tenant-123/v2.0",
		"aud": "client-123", "sub": "sub1", "email": "admin_evil.com#EXT#@acme.onmicrosoft.com",
		"xms_edov": true, "nonce": digest, "iat": now.Unix(), "exp": now.Unix() + 300,
	})
	if _, _, err := v.VerifySessionGrant(raw, ApproverProof{Mode: "oidc_nonce", IDTokenJWT: tokExt}); err == nil {
		t.Fatal("expected Entra #EXT# guest token to be rejected")
	}

	// 3. Entra ID with xms_edov=true OR xms_edov="1" (string format emitted by Entra v1/v2 optional claims) -> ACCEPT
	tokOk := makeOIDCTokenEdDSA(t, priv, map[string]any{
		"iss": "https://login.microsoftonline.com/tenant-123/v2.0",
		"aud": "client-123", "sub": "sub1", "email": "admin@acme.com",
		"xms_edov": true, "nonce": digest, "iat": now.Unix(), "exp": now.Unix() + 300,
	})
	if _, _, err := v.VerifySessionGrant(raw, ApproverProof{Mode: "oidc_nonce", IDTokenJWT: tokOk}); err != nil {
		t.Fatalf("expected valid Entra xms_edov=true token to succeed, got %v", err)
	}
	g2 := g
	g2.JTI = "jti-entra-2"
	raw2, _ := CanonicalJSON(g2)
	digest2, _, _ := DigestB64URL(raw2)
	tokOkStr := makeOIDCTokenEdDSA(t, priv, map[string]any{
		"iss": "https://login.microsoftonline.com/tenant-123/v2.0",
		"aud": "client-123", "sub": "sub1", "email": "admin@acme.com",
		"xms_edov": "1", "nonce": digest2, "iat": now.Unix(), "exp": now.Unix() + 300,
	})
	if _, _, err := v.VerifySessionGrant(raw2, ApproverProof{Mode: "oidc_nonce", IDTokenJWT: tokOkStr}); err != nil {
		t.Fatalf("expected valid Entra xms_edov=\"1\" token to succeed, got %v", err)
	}

	// 4. Weak 1024-bit RSA JWK MUST be rejected even with a mathematically valid RS256 signature
	weakRSA, _ := rsa.GenerateKey(rand.Reader, 1024)
	weakSet := &JWKSet{Keys: []JWK{{
		Kty: "RSA", Kid: "weak1", Use: "sig", Alg: "RS256",
		N: base64.RawURLEncoding.EncodeToString(weakRSA.N.Bytes()),
		E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(weakRSA.E)).Bytes()),
	}}}
	msg := []byte("hdr.pay")
	hsum := sha256.Sum256(msg)
	validWeakSig, err := rsa.SignPKCS1v15(rand.Reader, weakRSA, crypto.SHA256, hsum[:])
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyJWTSig(weakSet, jwtHeader{Alg: "RS256", Kid: "weak1"}, msg, validWeakSig); err == nil {
		t.Fatal("CRITICAL: weak 1024-bit RSA key signature was accepted!")
	}
}

func TestSSRFBlocksIPv6IMDSAndNAT64AndZeroNet(t *testing.T) {
	cidrs, _ := ParseCIDRs("0.0.0.0/0,::/0")
	for _, blocked := range []string{
		"fd00:ec2::254",
		"64:ff9b::169.254.169.254",
		"100.100.100.200",
		"0.0.0.0",
		"169.254.169.254",
		"127.0.0.1",
		"100::1",
	} {
		ip := net.ParseIP(blocked)
		if ip == nil {
			t.Fatalf("failed to parse test IP %s", blocked)
		}
		if err := ValidateTargetIP(ip, cidrs); err == nil {
			t.Fatalf("expected SSRF guard to unconditionally block %s", blocked)
		}
	}
}

func TestCanonicalJSONDoesNotEscapeHTMLAndValidatesSecretRefs(t *testing.T) {
	raw, err := CanonicalJSON(map[string]any{"b": "a<b&c>d", "a": 1})
	if err != nil {
		t.Fatal(err)
	}
	expected := `{"a":1,"b":"a<b&c>d"}`
	if string(raw) != expected {
		t.Fatalf("RFC 8785 mismatch: got %s, want %s", string(raw), expected)
	}
	// Ensure valid JSON round-trips cleanly
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if err := ValidateSecretRefFormat("aws-sm://us-east-1/timedgate/prod-sql"); err != nil {
		t.Fatalf("expected valid secret ref, got %v", err)
	}
	for _, bad := range []string{"file:///etc/passwd", "aws-sm://us-east-1/../../etc/shadow", "k8s-secret://../kube-system/token"} {
		if err := ValidateSecretRefFormat(bad); err == nil {
			t.Fatalf("expected invalid secret ref %q to be rejected", bad)
		}
	}
}
