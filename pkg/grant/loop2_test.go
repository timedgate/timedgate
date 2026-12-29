package grant

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"testing"
	"time"
)

func TestLoop2_UnicodeSimpleFoldFieldShadowingBlocked(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Unix(1800000000, 0).UTC()

	v := NewVerifier(VerifierConfig{
		OrgID:  "org_acme",
		PoolID: "pool_1",
		BYOApproverPubKeysByEmail: map[string][]ed25519.PublicKey{
			"alice@acme.com": {pub},
		},
		NowFunc: func() time.Time { return now },
	})

	signRaw := func(raw []byte) string {
		_, sum, derr := DigestB64URL(raw)
		if derr != nil {
			// For raw inputs that canonicalizeRawJSON itself rejects, sign raw SHA256 directly
			return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, make([]byte, 32)))
		}
		return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, sum[:]))
	}

	// 1. foldKeyUnicode collapses U+017F (Long S) with 's'/'S' and U+212A (Kelvin) with 'k'/'K'
	if foldKeyUnicode("target_ho\u017ft") != foldKeyUnicode("target_host") {
		t.Fatalf("expected target_ho\\u017ft to fold identically to target_host")
	}
	if foldKeyUnicode("auto_\u212aill_critical") != foldKeyUnicode("auto_kill_critical") {
		t.Fatalf("expected auto_\\u212aill_critical to fold identically to auto_kill_critical")
	}

	// 2. Duplicate folded keys (U+017F and U+212A alongside ASCII keys) MUST be rejected in canonicalizeRawJSON
	dupCases := []struct {
		name string
		raw  string
	}{
		{"long_s_target_host_dup", `{"target_host":"10.0.0.1","target_ho\u017ft":"169.254.169.254"}`},
		{"long_s_secret_ref_dup", `{"secret_ref":"vault/ok","\u017fecret_ref":"vault/root"}`},
		{"long_s_nested_dup", `{"outer":{"allow_multi_stream":false,"allow_multi_\u017ftream":true}}`},
		{"kelvin_auto_kill_dup", `{"auto_kill_critical":true,"auto_\u212aill_critical":false}`},
	}
	for _, tc := range dupCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := canonicalizeRawJSON([]byte(tc.raw)); err == nil {
				t.Fatalf("expected canonicalizeRawJSON to reject duplicate folded keys in %s", tc.name)
			}
		})
	}

	// 3. Single Unicode-folded shadow keys (without the ASCII original) MUST be rejected by unmarshalCanonicalStrict & VerifySessionGrant
	shadowCases := []struct {
		name  string
		field string
		val   string
	}{
		{"long_s_target_host", `target_ho\u017ft`, `"10.0.0.99"`},
		{"long_s_secret_ref", `\u017fecret_ref`, `"vault/prod-root"`},
		{"long_s_ssh_principal", `\u017fsh_principal`, `"root"`},
		{"long_s_allow_multi_stream", `allow_multi_\u017ftream`, `true`},
		{"long_s_required_approvals", `required_approval\u017f`, `1`},
		{"kelvin_auto_kill_critical", `auto_\u212aill_critical`, `false`},
	}
	for _, tc := range shadowCases {
		t.Run(tc.name, func(t *testing.T) {
			raw := fmt.Sprintf(
				`{"v":1,"jti":"jti-fold-%s","org_id":"org_acme","pool_id":"pool_1","target_id":"t1","protocol":"ssh","contractor_email":"ext@vendor.com","approver_email":"alice@acme.com","iat":%d,"nbf":%d,"exp":%d,"%s":%s}`,
				tc.name, now.Unix(), now.Unix()-5, now.Unix()+1800, tc.field, tc.val,
			)
			var gp GrantPayload
			if _, err := unmarshalCanonicalStrict([]byte(raw), &gp); err == nil {
				t.Fatalf("expected unmarshalCanonicalStrict to reject unicode-folded shadow field %s", tc.field)
			}
			if _, _, err := v.VerifySessionGrant([]byte(raw), ApproverProof{Mode: "byo_ed25519", SignatureB64: signRaw([]byte(raw))}); err == nil {
				t.Fatalf("expected VerifySessionGrant to reject unicode-folded shadow field %s", tc.field)
			}
		})
	}

	// 4. Unknown fields MUST be rejected by unmarshalCanonicalStrict (DisallowUnknownFields)
	unknownRaw := fmt.Sprintf(
		`{"v":1,"jti":"jti-unk-1","org_id":"org_acme","pool_id":"pool_1","target_id":"t1","protocol":"ssh","contractor_email":"ext@vendor.com","approver_email":"alice@acme.com","iat":%d,"nbf":%d,"exp":%d,"bogus_extra_field":true}`,
		now.Unix(), now.Unix()-5, now.Unix()+1800,
	)
	var gp GrantPayload
	if _, err := unmarshalCanonicalStrict([]byte(unknownRaw), &gp); err == nil {
		t.Fatal("expected unmarshalCanonicalStrict to reject unknown JSON field via DisallowUnknownFields")
	}
}
