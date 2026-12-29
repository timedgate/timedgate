package grant

import (
	"bytes"
	"crypto/ed25519"
	"net"
	"strings"
	"testing"
	"time"
)

func FuzzCanonicalJSONAndVerify(f *testing.F) {
	// Valid grant payload & canonicalization edge cases
	f.Add(
		[]byte(`{"v":1,"jti":"jti_fuzz_0001","org_id":"org_acme","pool_id":"pool_1","target_id":"tgt_1","target_host":"10.10.1.5","target_port":22,"protocol":"ssh","secret_ref":"aws-sm://us-east-1/timedgate/ssh-prod","contractor_id":"c1","contractor_email":"ext@vendor.io","approver_email":"alice@acme.com","iat":1800000000,"nbf":1799999990,"exp":1800003600,"max_idle_sec":600,"clipboard_policy":"disabled","file_transfer":"disabled"}`),
		"10.10.1.5",
		"https://acme.okta.com/oauth2/v1/keys",
	)
	// Duplicate & Unicode SimpleFold key-shadowing attacks (U+017F Long S, U+212A Kelvin Sign)
	f.Add(
		[]byte(`{"target_host":"10.0.0.1","target_ho\u017ft":"169.254.169.254"}`),
		"169.254.169.254",
		"https://169.254.169.254/latest/meta-data/",
	)
	f.Add(
		[]byte(`{"auto_kill_critical":true,"auto_\u212aill_critical":false}`),
		"168.63.129.16",
		"https://user:pass@acme.okta.com/jwks",
	)
	f.Add(
		[]byte(`{"v":1,"TARGET_HOST":"10.0.0.2","jti":"jti_case_1"}`),
		"fd00:ec2::254",
		"https://acme.okta.com/jwks#fragment",
	)
	// Trailing JSON tokens, unknown fields, and HTML/UTF-16 key-ordering edge cases
	f.Add(
		[]byte(`{"\uE000":1,"\U00010000":2,"<a>":"&"}`),
		"::ffff:169.254.169.254",
		"http://acme.okta.com/jwks",
	)
	f.Add(
		[]byte(`{"v":1}{"v":2}`),
		"64:ff9b::169.254.169.254",
		"https://metadata.google.internal/computeMetadata/v1/",
	)
	// Deeply nested JSON exceeding maxJSONNestingDepth
	f.Add(
		bytes.Repeat([]byte("["), 80),
		"0177.0.0.1",
		"https://service.local/jwks",
	)
	// Alternate IPv4 notations & metadata hostnames
	f.Add(
		[]byte(`{"v":1,"jti":"jti_1","bogus_extra":true}`),
		"2130706433",
		"https://acme.okta.com:8443/jwks",
	)
	f.Add(
		[]byte(`null`),
		"0x7f000001",
		"https://127.1/jwks",
	)
	f.Add(
		[]byte(`[]`),
		"localhost.",
		"https://xn--bcher-kva.example/jwks",
	)
	f.Add(
		[]byte(``),
		"metadata.google.internal",
		"https://login.microsoftonline.com/common/discovery/v2.0/keys",
	)
	f.Add(
		[]byte(`{"v":1,"secret_ref":"aws-sm://us-east-1/timedgate/prod"}`),
		"db-prod-01.internal.acme.com",
		"https://accounts.google.com/.well-known/openid-configuration",
	)

	// Deterministic offline verifier (no network I/O during fuzzing).
	var pubSeed [ed25519.SeedSize]byte
	priv := ed25519.NewKeyFromSeed(pubSeed[:])
	pub := priv.Public().(ed25519.PublicKey)
	fixedNow := time.Unix(1800000000, 0).UTC()

	v := NewVerifier(VerifierConfig{
		OrgID:               "org_acme",
		PoolID:              "pool_1",
		ExpectedIssuer:      "https://acme.okta.com",
		ExpectedAudience:    "timedgate-client",
		StaticJWKS:          &JWKSet{},
		AllowedSecretPrefix: "timedgate/",
		BYOApproverPubKeysByEmail: map[string][]ed25519.PublicKey{
			"alice@acme.com": {pub},
		},
		NowFunc: func() time.Time { return fixedNow },
	})

	f.Fuzz(func(t *testing.T, raw []byte, host string, rawURL string) {
		if len(raw) > 64*1024 {
			raw = raw[:64*1024]
		}
		if len(host) > 1024 {
			host = host[:1024]
		}
		if len(rawURL) > 2048 {
			rawURL = rawURL[:2048]
		}

		// 1. Canonicalize raw JSON and verify strict idempotency + digest round-trip.
		canon, err := canonicalizeRawJSON(raw)
		if err == nil {
			canon2, err2 := canonicalizeRawJSON(canon)
			if err2 != nil {
				t.Fatalf("canonicalizeRawJSON failed on its own output: %v (canon=%q)", err2, canon)
			}
			if !bytes.Equal(canon, canon2) {
				t.Fatalf("canonicalizeRawJSON not idempotent:\nfirst:  %q\nsecond: %q", canon, canon2)
			}
			d1, s1, derr1 := DigestB64URL(raw)
			d2, s2, derr2 := DigestB64URL(canon)
			if derr1 != nil || derr2 != nil || d1 != d2 || s1 != s2 {
				t.Fatalf("DigestB64URL mismatch on canonical round-trip: err1=%v err2=%v d1=%q d2=%q", derr1, derr2, d1, d2)
			}
		}

		// 2. Strict grant unmarshaling (GrantPayload, ExtensionGrant, ShadowGrant) — must never panic.
		var gp GrantPayload
		if canonG, uerr := unmarshalCanonicalStrict(raw, &gp); uerr == nil {
			if _, cerr := CanonicalJSON(gp); cerr != nil {
				t.Fatalf("CanonicalJSON(GrantPayload) failed after strict unmarshal: %v", cerr)
			}
			if canonG2, cerr := canonicalizeRawJSON(canonG); cerr != nil || !bytes.Equal(canonG, canonG2) {
				t.Fatalf("GrantPayload canonical bytes not idempotent: err=%v", cerr)
			}
		}
		var ext ExtensionGrant
		_, _ = unmarshalCanonicalStrict(raw, &ext)
		var sh ShadowGrant
		_, _ = unmarshalCanonicalStrict(raw, &sh)

		// 3. Offline verifier entry points — must never panic on untrusted JSON or JWT proofs.
		_, _, _ = v.VerifySessionGrant(raw, ApproverProof{
			Mode:         "byo_ed25519",
			SignatureB64: "AAAA",
		})
		_, _, _ = v.VerifySessionGrant(raw, ApproverProof{
			Mode:       "oidc_nonce",
			IDTokenJWT: string(raw),
		})

		// 4. Target host SSRF guard — must never panic and must never allow forbidden loopback/IMDS hosts.
		if herr := ValidateTargetHostStrict(host); herr == nil {
			norm := strings.ToLower(strings.TrimSuffix(host, "."))
			switch norm {
			case "localhost", "127.0.0.1", "::1", "169.254.169.254", "168.63.129.16", "fd00:ec2::254", "metadata.google.internal":
				t.Fatalf("ValidateTargetHostStrict unexpectedly allowed forbidden host %q", host)
			}
		}

		// 5. Public HTTPS URL guard — must never panic and must enforce https + no userinfo/fragment/raw IP.
		if u, uerr := ValidateHTTPSPublicURL(rawURL); uerr == nil {
			if u == nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" {
				t.Fatalf("ValidateHTTPSPublicURL returned invalid URL %+v for input %q", u, rawURL)
			}
			if ip := net.ParseIP(strings.TrimSuffix(u.Hostname(), ".")); ip != nil {
				t.Fatalf("ValidateHTTPSPublicURL unexpectedly allowed raw IP %q from %q", ip, rawURL)
			}
		}

		// 6. SecretRef prefix and JTI validators — panic-free checks.
		_ = ValidateSecretRefPrefix(host, "timedgate/")
		_ = IsValidJTI(host)
	})
}
