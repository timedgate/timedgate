package grant

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net"
	"testing"
	"time"
)

func makeOIDCTokenEdDSA(t *testing.T, priv ed25519.PrivateKey, claims map[string]any) string {
	t.Helper()
	hdr, _ := json.Marshal(map[string]string{"alg": "EdDSA", "kid": "k1", "typ": "JWT"})
	pay, _ := json.Marshal(claims)
	seg := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pay)
	sig := ed25519.Sign(priv, []byte(seg))
	return seg + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestOIDCNonceBindingAndTamperResistance(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	v := NewVerifier(VerifierConfig{
		OrgID:               "org_acme",
		ExpectedIssuer:      "https://acme.okta.com/oauth2/default",
		ExpectedAudience:    "0oa_timedgate_client",
		AllowedSecretPrefix: "timedgate/",
		LocalMaxTTL:         2 * time.Hour,
		NowFunc:             func() time.Time { return now },
		StaticJWKS: &JWKSet{Keys: []JWK{{
			Kty: "OKP", Kid: "k1", Alg: "EdDSA", Crv: "Ed25519",
			X: base64.RawURLEncoding.EncodeToString(pub),
		}}},
	})

	g := GrantPayload{
		V: 1, JTI: "jti-1001", OrgID: "org_acme", PoolID: "pool-1",
		TargetID: "tgt-sql", TargetHost: "10.20.1.5", TargetPort: 3389,
		Protocol: "rdp", SecretRef: "aws-sm://us-east-1/timedgate/prod-sql",
		ContractorID: "u-ext", ContractorEmail: "alice@vendor.com",
		ApproverEmail: "bob@acme.com",
		IAT: now.Unix(), NBF: now.Unix() - 10, EXP: now.Unix() + 3600,
	}
	raw, _ := CanonicalJSON(g)
	digestB64, _, err := DigestB64URL(raw)
	if err != nil {
		t.Fatal(err)
	}

	idToken := makeOIDCTokenEdDSA(t, priv, map[string]any{
		"iss": "https://acme.okta.com/oauth2/default",
		"aud": "0oa_timedgate_client",
		"sub": "bob-sub", "email": "bob@acme.com", "email_verified": true,
		"nonce": digestB64,
		"iat": now.Unix(), "exp": now.Unix() + 300,
	})

	// 1. Valid OIDC nonce-bound grant succeeds
	parsed, ttl, err := v.VerifySessionGrant(raw, ApproverProof{Mode: "oidc_nonce", IDTokenJWT: idToken})
	if err != nil {
		t.Fatalf("expected valid grant, got error: %v", err)
	}
	if parsed.TargetHost != "10.20.1.5" || ttl != time.Hour {
		t.Fatalf("unexpected grant/ttl: %+v %v", parsed, ttl)
	}

	// 2. Replay of same JTI must be REJECTED
	if _, _, err := v.VerifySessionGrant(raw, ApproverProof{Mode: "oidc_nonce", IDTokenJWT: idToken}); err == nil {
		t.Fatal("expected JTI replay attack to be rejected")
	}

	// 3. Compromised Control Plane tampers with target_host -> nonce breaks!
	gTampered := g
	gTampered.JTI = "jti-1002"
	gTampered.TargetHost = "10.20.99.99"
	tamperedRaw, _ := CanonicalJSON(gTampered)
	if _, _, err := v.VerifySessionGrant(tamperedRaw, ApproverProof{Mode: "oidc_nonce", IDTokenJWT: idToken}); err == nil {
		t.Fatal("expected tampered target_host grant to be rejected by OIDC nonce check")
	}

	// 4. VNC protocol strictly rejected even with valid signature
	gVNC := g
	gVNC.JTI = "jti-1003"
	gVNC.Protocol = "vnc"
	vncRaw, _ := CanonicalJSON(gVNC)
	vncDigest, _, _ := DigestB64URL(vncRaw)
	vncTok := makeOIDCTokenEdDSA(t, priv, map[string]any{
		"iss": "https://acme.okta.com/oauth2/default", "aud": "0oa_timedgate_client",
		"email": "bob@acme.com", "nonce": vncDigest, "exp": now.Unix() + 300,
	})
	if _, _, err := v.VerifySessionGrant(vncRaw, ApproverProof{Mode: "oidc_nonce", IDTokenJWT: vncTok}); err == nil {
		t.Fatal("expected forbidden VNC protocol to be rejected")
	}

	// 5. Self-approval rejected
	gSelf := g
	gSelf.JTI = "jti-1004"
	gSelf.ApproverEmail = "alice@vendor.com"
	selfRaw, _ := CanonicalJSON(gSelf)
	selfDigest, _, _ := DigestB64URL(selfRaw)
	selfTok := makeOIDCTokenEdDSA(t, priv, map[string]any{
		"iss": "https://acme.okta.com/oauth2/default", "aud": "0oa_timedgate_client",
		"email": "alice@vendor.com", "nonce": selfDigest, "exp": now.Unix() + 300,
	})
	if _, _, err := v.VerifySessionGrant(selfRaw, ApproverProof{Mode: "oidc_nonce", IDTokenJWT: selfTok}); err == nil {
		t.Fatal("expected self-approval to be rejected")
	}

	// 6. Live +30m ExtensionGrant verified & capped by LocalMaxTTL (2h)
	ext := ExtensionGrant{
		V: 1, Type: "extend", JTI: "ext-2001", ParentJTI: "jti-1001",
		OrgID: "org_acme", TargetID: "tgt-sql", ApproverEmail: "bob@acme.com",
		IAT: now.Unix(), NewEXP: now.Unix() + 10800, // requests 3h -> must cap to 2h!
	}
	extRaw, _ := CanonicalJSON(ext)
	extDigest, _, _ := DigestB64URL(extRaw)
	extTok := makeOIDCTokenEdDSA(t, priv, map[string]any{
		"iss": "https://acme.okta.com/oauth2/default", "aud": "0oa_timedgate_client",
		"sub": "bob-sub", "email": "bob@acme.com", "email_verified": true, "nonce": extDigest, "exp": now.Unix() + 300,
	})
	cappedExp, err := v.VerifyExtensionGrant(extRaw, ApproverProof{Mode: "oidc_nonce", IDTokenJWT: extTok}, "jti-1001", now, "alice@vendor.com")
	if err != nil {
		t.Fatalf("expected valid extension, got %v", err)
	}
	if !cappedExp.Equal(now.Add(2 * time.Hour)) {
		t.Fatalf("expected extension capped at LocalMaxTTL (2h), got %v", cappedExp.Sub(now))
	}
}

func TestSSRFGuard(t *testing.T) {
	cidrs, err := ParseCIDRs("10.20.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateTargetIP(net.ParseIP("10.20.4.15"), cidrs); err != nil {
		t.Fatalf("expected allowed VPC IP to pass, got %v", err)
	}
	for _, evil := range []string{"169.254.169.254", "127.0.0.1", "10.99.1.1", "8.8.8.8", "::1"} {
		if err := ValidateTargetIP(net.ParseIP(evil), cidrs); err == nil {
			t.Fatalf("expected SSRF guard to BLOCK %s", evil)
		}
	}
}

func TestRedeemExpAndPersistentJTIOnRestart(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Unix(1800000000, 0)
	jtiFile := t.TempDir() + "/jtis.json"

	cfg := VerifierConfig{
		OrgID:             "org_acme",
		BYOApproverPubKey: pub,
		JTIStorePath:      jtiFile,
		NowFunc:           func() time.Time { return now },
	}
	v1 := NewVerifier(cfg)

	// 1. Expired 5-minute RedeemEXP must reject even when 2h session EXP is still valid!
	gLate := GrantPayload{
		V: 1, JTI: "jti-late", OrgID: "org_acme", PoolID: "pool-1", TargetID: "tgt-1", Protocol: "ssh",
		ContractorEmail: "a@ext.com", ApproverEmail: "b@acme.com",
		IAT: now.Unix() - 400, NBF: now.Unix() - 400,
		RedeemEXP: now.Unix() - 100, // 5m redeem window already closed!
		EXP:       now.Unix() + 7200,
	}
	rawLate, _ := CanonicalJSON(gLate)
	_, sumLate, _ := DigestB64URL(rawLate)
	sigLate := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, sumLate[:]))
	if _, _, err := v1.VerifySessionGrant(rawLate, ApproverProof{Mode: "byo_ed25519", SignatureB64: sigLate}); err == nil {
		t.Fatal("expected expired 5m RedeemEXP grant to be rejected")
	}

	// 2. Valid grant consumed -> simulated Connector restart (fresh Verifier reading JTIStorePath) -> replay MUST FAIL!
	gOk := gLate
	gOk.JTI = "jti-persist-1"
	gOk.RedeemEXP = now.Unix() + 300
	rawOk, _ := CanonicalJSON(gOk)
	_, sumOk, _ := DigestB64URL(rawOk)
	sigOk := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, sumOk[:]))
	if _, _, err := v1.VerifySessionGrant(rawOk, ApproverProof{Mode: "byo_ed25519", SignatureB64: sigOk}); err != nil {
		t.Fatalf("expected valid grant to succeed, got %v", err)
	}
	vRestarted := NewVerifier(cfg)
	if _, _, err := vRestarted.VerifySessionGrant(rawOk, ApproverProof{Mode: "byo_ed25519", SignatureB64: sigOk}); err == nil {
		t.Fatal("expected persistent JTI store to block replay after Connector restart!")
	}
}
