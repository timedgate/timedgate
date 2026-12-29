package grant

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestP01_WhitespaceNormalizationBypassBlocked(t *testing.T) {
	pub1, priv1, _ := ed25519.GenerateKey(rand.Reader)
	pub2, priv2, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Unix(1800000000, 0).UTC()

	v := NewVerifier(VerifierConfig{
		OrgID:  "org_acme",
		PoolID: "pool_1",
		BYOApproverPubKeysByEmail: map[string][]ed25519.PublicKey{
			"alice@acme.com": {pub1, pub2},
			"bob@acme.com":   {pub2},
		},
		NowFunc: func() time.Time { return now },
	})

	signGrant := func(raw []byte, priv ed25519.PrivateKey) string {
		_, sum, err := DigestB64URL(raw)
		if err != nil {
			t.Fatalf("DigestB64URL: %v", err)
		}
		return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, sum[:]))
	}

	// 1. Self-approval with trailing whitespace on approver_email MUST fail
	gSelfWS := GrantPayload{
		V: 1, JTI: "jti-ws-self-1", OrgID: "org_acme", PoolID: "pool_1", TargetID: "tgt-1",
		Protocol: "ssh", ContractorEmail: "alice@acme.com", ApproverEmail: "alice@acme.com ",
		IAT: now.Unix(), NBF: now.Unix() - 5, EXP: now.Unix() + 1800,
	}
	raw, _ := CanonicalJSON(gSelfWS)
	if _, _, err := v.VerifySessionGrant(raw, ApproverProof{Mode: "byo_ed25519", SignatureB64: signGrant(raw, priv1)}); err == nil {
		t.Fatal("expected trailing-whitespace self-approval grant to be rejected")
	}

	// 2. Leading whitespace on contractor_email MUST fail
	gContWS := gSelfWS
	gContWS.JTI = "jti-ws-cont-1"
	gContWS.ContractorEmail = " contractor@vendor.com"
	gContWS.ApproverEmail = "bob@acme.com"
	raw, _ = CanonicalJSON(gContWS)
	if _, _, err := v.VerifySessionGrant(raw, ApproverProof{Mode: "byo_ed25519", SignatureB64: signGrant(raw, priv2)}); err == nil {
		t.Fatal("expected leading-whitespace contractor_email to be rejected")
	}

	// 3. 2-of-N quorum: same approver with two distinct keys & whitespace/case variant MUST fail
	gQuorumSame := GrantPayload{
		V: 1, JTI: "jti-ws-quorum-1", OrgID: "org_acme", PoolID: "pool_1", TargetID: "tgt-1",
		Protocol: "ssh", ContractorEmail: "ext@vendor.com", ApproverEmail: "alice@acme.com",
		RequiredApprovals: 2,
		IAT:               now.Unix(), NBF: now.Unix() - 5, EXP: now.Unix() + 1800,
	}
	raw, _ = CanonicalJSON(gQuorumSame)
	if _, _, err := v.VerifySessionGrant(raw, ApproverProof{
		Mode: "byo_ed25519", SignerEmail: "alice@acme.com", SignatureB64: signGrant(raw, priv1),
		SecondProof: &ApproverProof{
			Mode: "byo_ed25519", SignerEmail: " ALICE@acme.com ", SignatureB64: signGrant(raw, priv2),
		},
	}); err == nil {
		t.Fatal("expected same approver with whitespace/case variant to fail 2-of-N quorum")
	}

	// 4. Extension self-approval with whitespace MUST fail
	extWS := ExtensionGrant{
		V: 1, Type: "extend", JTI: "ext-ws-1", ParentJTI: "jti-parent-1",
		OrgID: "org_acme", TargetID: "tgt-1", ApproverEmail: "alice@acme.com ",
		IAT: now.Unix(), NewEXP: now.Unix() + 1800,
	}
	extRaw, _ := CanonicalJSON(extWS)
	if _, err := v.VerifyExtensionGrant(extRaw, ApproverProof{Mode: "byo_ed25519", SignatureB64: signGrant(extRaw, priv1)}, "jti-parent-1", now, "alice@acme.com"); err == nil {
		t.Fatal("expected whitespace self-approval on extension to fail")
	}

	// 5. Shadow anti-self-shadowing with whitespace MUST fail
	if err := v.VerifyShadowAuth(SessionInit{
		ObserverOrgID: "org_acme",
		ObserverEmail: " alice@acme.com ",
	}, "org_acme", "jti-parent-1", "alice@acme.com"); err == nil {
		t.Fatal("expected whitespace observer_email on shadow auth to fail")
	}
}

func TestP02_JSONCaseFoldedFieldShadowingAndTrailingTokensBlocked(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Unix(1800000000, 0).UTC()
	v := NewVerifier(VerifierConfig{
		OrgID:             "org_acme",
		PoolID:            "pool_1",
		BYOApproverPubKey: pub,
		NowFunc:           func() time.Time { return now },
	})

	// 1. Duplicate exact key
	dupExact := []byte(`{"v":1,"jti":"jti-dup1","org_id":"org_acme","target_host":"10.0.0.1","target_host":"10.0.0.2"}`)
	if _, err := canonicalizeRawJSON(dupExact); err == nil {
		t.Fatal("expected duplicate exact JSON key to be rejected")
	}

	// 2. Case-folded shadow key (target_host + TARGET_HOST)
	dupFolded := []byte(`{"v":1,"jti":"jti-dup2","org_id":"org_acme","target_host":"10.0.0.1","TARGET_HOST":"169.254.169.254"}`)
	if _, err := canonicalizeRawJSON(dupFolded); err == nil {
		t.Fatal("expected case-folded duplicate JSON key (TARGET_HOST) to be rejected")
	}

	// 3. Trailing JSON tokens
	trailing := []byte(`{"v":1,"jti":"jti-trail"}{"evil":true}`)
	if _, err := canonicalizeRawJSON(trailing); err == nil {
		t.Fatal("expected trailing JSON object to be rejected")
	}
	trailingGarbage := []byte(`{"v":1,"jti":"jti-trail"} garbage`)
	if _, err := canonicalizeRawJSON(trailingGarbage); err == nil {
		t.Fatal("expected trailing garbage after JSON to be rejected")
	}

	// 4. Single case-mismatched security field (TARGET_HOST / DB_READ_ONLY / REQUIRED_APPROVALS) MUST be rejected by VerifySessionGrant
	for _, fieldJSON := range []string{
		fmt.Sprintf(`{"v":1,"jti":"jti-cm-1","org_id":"org_acme","pool_id":"pool_1","target_id":"t1","TARGET_HOST":"10.0.0.5","protocol":"ssh","contractor_email":"c@v.io","approver_email":"a@acme.com","iat":%d,"nbf":%d,"exp":%d}`, now.Unix(), now.Unix()-5, now.Unix()+1800),
		fmt.Sprintf(`{"v":1,"jti":"jti-cm-2","org_id":"org_acme","pool_id":"pool_1","target_id":"t1","target_host":"10.0.0.5","protocol":"postgres","DB_READ_ONLY":false,"contractor_email":"c@v.io","approver_email":"a@acme.com","iat":%d,"nbf":%d,"exp":%d}`, now.Unix(), now.Unix()-5, now.Unix()+1800),
		fmt.Sprintf(`{"v":1,"jti":"jti-cm-3","org_id":"org_acme","pool_id":"pool_1","target_id":"t1","target_host":"10.0.0.5","protocol":"ssh","REQUIRED_APPROVALS":2,"contractor_email":"c@v.io","approver_email":"a@acme.com","iat":%d,"nbf":%d,"exp":%d}`, now.Unix(), now.Unix()-5, now.Unix()+1800),
	} {
		raw := []byte(fieldJSON)
		_, sum, err := DigestB64URL(raw)
		if err != nil {
			t.Fatalf("unexpected digest error: %v", err)
		}
		sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, sum[:]))
		if _, _, err := v.VerifySessionGrant(raw, ApproverProof{Mode: "byo_ed25519", SignatureB64: sig}); err == nil {
			t.Fatalf("expected case-mismatched JSON field to fail strict unmarshal: %s", fieldJSON)
		}
	}
}

func TestP12_VerifyCLISessionStreamHardening(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	curNow := time.Unix(1800000000, 0).UTC()
	jtiPath := t.TempDir() + "/jtis.json"

	cfg := VerifierConfig{
		OrgID:             "org_acme",
		PoolID:            "pool_1",
		BYOApproverPubKey: pub,
		LocalMaxTTL:       1 * time.Hour,
		JTIStorePath:      jtiPath,
		NowFunc:           func() time.Time { return curNow },
	}
	v := NewVerifier(cfg)

	sign := func(g GrantPayload) ([]byte, ApproverProof) {
		raw, err := CanonicalJSON(g)
		if err != nil {
			t.Fatal(err)
		}
		_, sum, err := DigestB64URL(raw)
		if err != nil {
			t.Fatal(err)
		}
		return raw, ApproverProof{Mode: "byo_ed25519", SignatureB64: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, sum[:]))}
	}

	// 1. Grant without AllowMultiStream MUST be rejected on multi-stream CLI ticket
	gNoMulti := GrantPayload{
		V: 1, JTI: "jti-cli-nomulti", OrgID: "org_acme", PoolID: "pool_1", TargetID: "t1",
		Protocol: "ssh", ContractorEmail: "c@v.io", ApproverEmail: "a@acme.com",
		IAT: curNow.Unix(), NBF: curNow.Unix() - 5, EXP: curNow.Unix() + 4*3600,
		AllowMultiStream: false,
	}
	rawNoMulti, proofNoMulti := sign(gNoMulti)
	if _, _, err := v.VerifyCLISessionStream(rawNoMulti, proofNoMulti, "jti-cli-nomulti_s_0001"); err == nil {
		t.Fatal("expected VerifyCLISessionStream to reject grant with AllowMultiStream=false")
	}

	// 2. Grant with AllowMultiStream=true & 4h EXP MUST enforce LocalMaxTTL (1h) from first stream init AND persist across restart
	gMulti := gNoMulti
	gMulti.JTI = "jti-cli-ttlcap"
	gMulti.AllowMultiStream = true
	rawMulti, proofMulti := sign(gMulti)

	_, ttl1, err := v.VerifyCLISessionStream(rawMulti, proofMulti, "jti-cli-ttlcap_s_0001")
	if err != nil {
		t.Fatalf("first CLI stream failed: %v", err)
	}
	if ttl1 != time.Hour {
		t.Fatalf("expected ttl1=1h, got %v", ttl1)
	}

	// Advance 40 minutes + restart Verifier from disk: remaining TTL MUST be 20m (not fresh 1h!)
	curNow = curNow.Add(40 * time.Minute)
	vRestarted := NewVerifier(cfg)
	_, ttl2, err := vRestarted.VerifyCLISessionStream(rawMulti, proofMulti, "jti-cli-ttlcap_s_0002")
	if err != nil {
		t.Fatalf("second CLI stream after restart failed: %v", err)
	}
	if ttl2 != 20*time.Minute {
		t.Fatalf("expected remaining TTL=20m after 40m elapsed, got %v", ttl2)
	}

	// Advance another 25 minutes (past 1h hardCap, even though EXP is still 3h away): MUST reject!
	curNow = curNow.Add(25 * time.Minute)
	if _, _, err := vRestarted.VerifyCLISessionStream(rawMulti, proofMulti, "jti-cli-ttlcap_s_0003"); err == nil {
		t.Fatal("expected CLI stream past LocalMaxTTL hardCap to be rejected")
	}

	// 3. Per-grant stream cap (maxStreamsPerGrant = 64) MUST reject 65th stream
	gCap := gMulti
	gCap.JTI = "jti-cli-streamcap"
	gCap.IAT = curNow.Unix()
	gCap.NBF = curNow.Unix() - 5
	gCap.EXP = curNow.Unix() + 3600
	rawCap, proofCap := sign(gCap)
	for i := 1; i <= maxStreamsPerGrant; i++ {
		if _, _, err := vRestarted.VerifyCLISessionStream(rawCap, proofCap, fmt.Sprintf("jti-cli-streamcap_s_%04d", i)); err != nil {
			t.Fatalf("stream %d should succeed: %v", i, err)
		}
	}
	if _, _, err := vRestarted.VerifyCLISessionStream(rawCap, proofCap, "jti-cli-streamcap_s_0065"); err == nil {
		t.Fatal("expected 65th CLI stream to fail closed due to maxStreamsPerGrant cap")
	}

	// 4. Concurrent verifications with JTIStorePath MUST be race-free
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			gc := gCap
			gc.JTI = fmt.Sprintf("jti-conc-%02d", idx)
			r, p := sign(gc)
			if _, _, err := vRestarted.VerifySessionGrant(r, p); err != nil {
				t.Errorf("concurrent VerifySessionGrant %d failed: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()
}

func TestP14_ExtensionQuorumAndSecondApproverPinning(t *testing.T) {
	pub1, priv1, _ := ed25519.GenerateKey(rand.Reader)
	pub2, priv2, _ := ed25519.GenerateKey(rand.Reader)
	pub3, priv3, _ := ed25519.GenerateKey(rand.Reader)
	bgPub, bgPriv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Unix(1800000000, 0).UTC()

	v := NewVerifier(VerifierConfig{
		OrgID:  "org_acme",
		PoolID: "pool_1",
		BYOApproverPubKeysByEmail: map[string][]ed25519.PublicKey{
			"a1@acme.com": {pub1},
			"a2@acme.com": {pub2},
			"a3@acme.com": {pub3},
		},
		BreakGlassPubKey: bgPub,
		LocalMaxTTL:      4 * time.Hour,
		NowFunc:          func() time.Time { return now },
	})

	signRaw := func(raw []byte, priv ed25519.PrivateKey) string {
		_, sum, _ := DigestB64URL(raw)
		return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, sum[:]))
	}

	// 1. Pinned SecondApproverEmail on GrantPayload cannot be overridden by unsigned SignerEmail
	gPinned := GrantPayload{
		V: 1, JTI: "jti-pin-1", OrgID: "org_acme", PoolID: "pool_1", TargetID: "t1",
		Protocol: "ssh", ContractorEmail: "ext@v.io", ApproverEmail: "a1@acme.com",
		RequiredApprovals: 2, SecondApproverEmail: "a2@acme.com",
		IAT: now.Unix(), NBF: now.Unix() - 5, EXP: now.Unix() + 1800,
	}
	gRaw, _ := CanonicalJSON(gPinned)
	// a3 signs SecondProof with SignerEmail="a3@acme.com" while grant pinned a2@acme.com -> MUST reject!
	if _, _, err := v.VerifySessionGrant(gRaw, ApproverProof{
		Mode: "byo_ed25519", SignerEmail: "a1@acme.com", SignatureB64: signRaw(gRaw, priv1),
		SecondProof: &ApproverProof{
			Mode: "byo_ed25519", SignerEmail: "a3@acme.com", SignatureB64: signRaw(gRaw, priv3),
		},
	}); err == nil {
		t.Fatal("expected mismatched SecondProof.SignerEmail against pinned SecondApproverEmail to be rejected")
	}

	// 2. Extension 2-of-N quorum
	ext := ExtensionGrant{
		V: 1, Type: "extend", JTI: "ext-quorum-1", ParentJTI: "jti-parent-1",
		OrgID: "org_acme", TargetID: "t1", ApproverEmail: "a1@acme.com",
		SecondApproverEmail: "a2@acme.com",
		IAT:                 now.Unix(), NewEXP: now.Unix() + 3600,
	}
	extRaw, _ := CanonicalJSON(ext)

	// Missing second proof MUST fail when requiredApprovals=2
	if _, err := v.VerifyExtensionGrantWithQuorum(extRaw, ApproverProof{
		Mode: "byo_ed25519", SignerEmail: "a1@acme.com", SignatureB64: signRaw(extRaw, priv1),
	}, "jti-parent-1", now, "ext@v.io", 2); err == nil {
		t.Fatal("expected 2-of-N extension without SecondProof to fail")
	}

	// Break-glass MUST fail on 2-of-N extension
	if _, err := v.VerifyExtensionGrantWithQuorum(extRaw, ApproverProof{
		Mode: "pagerduty_breakglass", SignatureB64: signRaw(extRaw, bgPriv),
		SecondProof: &ApproverProof{
			Mode: "byo_ed25519", SignerEmail: "a2@acme.com", SignatureB64: signRaw(extRaw, priv2),
		},
	}, "jti-parent-1", now, "ext@v.io", 2); err == nil {
		t.Fatal("expected pagerduty_breakglass on 2-of-N extension to fail")
	}

	// Valid 2-of-N extension with distinct approvers MUST pass
	if exp, err := v.VerifyExtensionGrantWithQuorum(extRaw, ApproverProof{
		Mode: "byo_ed25519", SignerEmail: "a1@acme.com", SignatureB64: signRaw(extRaw, priv1),
		SecondProof: &ApproverProof{
			Mode: "byo_ed25519", SignerEmail: "a2@acme.com", SignatureB64: signRaw(extRaw, priv2),
		},
	}, "jti-parent-1", now, "ext@v.io", 2); err != nil || !exp.Equal(now.Add(time.Hour)) {
		t.Fatalf("expected valid 2-of-N extension to pass, got exp=%v err=%v", exp, err)
	}
}

func TestP21_JWKSCacheAndCoalescingAndAzpOnVerifier(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Unix(1800000000, 0).UTC()

	// 1. Verifier.verifyOIDCIDToken MUST reject mismatched azp even on single-audience token
	v := NewVerifier(VerifierConfig{
		OrgID:            "org_acme",
		ExpectedIssuer:   "https://idp.acme.com",
		ExpectedAudience: "client-1",
		NowFunc:          func() time.Time { return now },
		StaticJWKS: &JWKSet{Keys: []JWK{{
			Kty: "OKP", Kid: "k1", Alg: "EdDSA", Crv: "Ed25519",
			X: base64.RawURLEncoding.EncodeToString(pub),
		}}},
	})
	g := GrantPayload{
		V: 1, JTI: "jti-azp-1", OrgID: "org_acme", PoolID: "pool_1", TargetID: "t1",
		Protocol: "ssh", ContractorEmail: "c@v.io", ApproverEmail: "a@acme.com",
		IAT: now.Unix(), NBF: now.Unix() - 5, EXP: now.Unix() + 1800,
	}
	raw, _ := CanonicalJSON(g)
	digest, _, _ := DigestB64URL(raw)
	tokBadAzp := makeOIDCTokenEdDSA(t, priv, map[string]any{
		"iss": "https://idp.acme.com", "aud": "client-1", "azp": "evil-client",
		"sub": "s1", "email": "a@acme.com", "email_verified": true,
		"nonce": digest, "iat": now.Unix(), "exp": now.Unix() + 300,
	})
	if _, _, err := v.VerifySessionGrant(raw, ApproverProof{Mode: "oidc_nonce", IDTokenJWT: tokBadAzp}); err == nil {
		t.Fatal("expected mismatched azp claim to be rejected by Verifier")
	}

	// 2. pop.go JWKS cache coalesces concurrent requests and caches within 15m TTL
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		time.Sleep(20 * time.Millisecond)
		_ = json.NewEncoder(w).Encode(JWKSet{Keys: []JWK{{
			Kty: "OKP", Kid: "k1", Alg: "EdDSA", Crv: "Ed25519",
			X: base64.RawURLEncoding.EncodeToString(pub),
		}}})
	}))
	defer srv.Close()

	tokGood := makeOIDCTokenEdDSA(t, priv, map[string]any{
		"iss": "https://idp.acme.com", "aud": "client-1", "azp": "client-1",
		"sub": "s1", "email": "a@acme.com", "email_verified": true,
		"nonce": "nonce-cache-1", "iat": now.Unix(), "exp": now.Unix() + 300,
	})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := verifyOIDCIDToken(context.Background(), srv.Client(), tokGood, "https://idp.acme.com", "client-1", "nonce-cache-1", srv.URL, now, true); err != nil {
				t.Errorf("concurrent verifyOIDCIDToken failed: %v", err)
			}
		}()
	}
	wg.Wait()
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced JWKS HTTP fetch across 8 concurrent callers, got %d", got)
	}
}

func TestP11_P22_SSRFProxyBypassAndStrictHostAndCIDRs(t *testing.T) {
	// 1. Expanded IPv6 transition/reserved CIDRs blocked in both ValidateTargetIP and ValidatePublicIP
	allCIDRs, _ := ParseCIDRs("0.0.0.0/0,::/0")
	for _, ipStr := range []string{
		"::169.254.169.254",        // ::/96
		"::ffff:0:169.254.169.254", // ::ffff:0:0:0/96
		"64:ff9b:1::169.254.169.254",
		"2001:0:4136:e378:8000:63bf:3fff:fdd2", // Teredo 2001::/32
		"fec0::1",                              // Site-local fec0::/10
		"224.0.0.1",                            // Multicast
		"ff02::1",                              // IPv6 link-local multicast
	} {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			t.Fatalf("failed to parse IP %s", ipStr)
		}
		if err := ValidateTargetIP(ip, allCIDRs); err == nil {
			t.Fatalf("ValidateTargetIP failed to block %s", ipStr)
		}
		if err := ValidatePublicIP(ip); err == nil {
			t.Fatalf("ValidatePublicIP failed to block %s", ipStr)
		}
		if err := validateCorporateProxyIP(ip); err == nil {
			t.Fatalf("validateCorporateProxyIP failed to block %s", ipStr)
		}
	}

	// 2. ValidateHTTPSPublicURL rejects trailing-dot internal hosts & alternate IP encodings
	for _, badURL := range []string{
		"https://localhost./jwks",
		"https://metadata.google.internal./computeMetadata/v1/",
		"https://vault.local./v1/keys",
		"https://127.1/keys",
		"https://0177.0.0.1/keys",
		"https://0x7f.0.0.1/keys",
		"https://2130706433/keys",
		"https://idp..acme.com/keys",
		"https://idp.acme.123/keys",
	} {
		if _, err := ValidateHTTPSPublicURL(badURL); err == nil {
			t.Fatalf("expected ValidateHTTPSPublicURL(%q) to fail", badURL)
		}
	}
	if _, err := ValidateHTTPSPublicURL("https://acme.okta.com/oauth2/default/v1/keys"); err != nil {
		t.Fatalf("expected valid public HTTPS URL to pass: %v", err)
	}
	if _, err := ValidateHTTPSPublicURL("https://acme.okta.com./oauth2/default/v1/keys"); err != nil {
		t.Fatalf("expected valid public FQDN with single trailing dot to pass: %v", err)
	}

	// 3. ValidateTargetHostStrict
	for _, good := range []string{"10.20.1.5", "192.168.10.50", "prod-db-01.internal", "bastion.corp.local", "db-1"} {
		if err := ValidateTargetHostStrict(good); err != nil {
			t.Fatalf("expected ValidateTargetHostStrict(%q) to pass, got %v", good, err)
		}
	}
	for _, bad := range []string{
		"169.254.169.254", "168.63.129.16", "127.0.0.1", "::1", "fd00:ec2::254",
		"metadata.google.internal", "metadata.google.internal.", "localhost", "localhost.",
		"127.1", "0177.0.0.1", "0x7f.0.0.1", " 10.0.0.1", "10.0.0.1:22", "bad_host!", "a..b",
	} {
		if err := ValidateTargetHostStrict(bad); err == nil {
			t.Fatalf("expected ValidateTargetHostStrict(%q) to fail", bad)
		}
	}

	// 4. NewConnectorPublicHTTPClient with HTTPS_PROXY + NO_PROXY MUST still block private IPs on NO_PROXY direct dials
	t.Setenv("HTTPS_PROXY", "http://10.99.99.99:3128")
	t.Setenv("NO_PROXY", "10.0.0.5,127.0.0.1")
	cli := NewConnectorPublicHTTPClient(2 * time.Second)
	_, err := cli.Get("https://10.0.0.5:443/")
	if err == nil || !strings.Contains(err.Error(), "SSRF guard blocked non-public IP") {
		t.Fatalf("expected NO_PROXY direct dial to private IP 10.0.0.5 to be blocked by ValidatePublicIP, got: %v", err)
	}
}
