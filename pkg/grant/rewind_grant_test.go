package grant

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"testing"
	"time"
)

func TestDBWritePolicyGrantAndMutationApprovalVerification(t *testing.T) {
	pub1, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub2, priv2, err := ed25519.GenerateKey(rand.Reader)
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
		StaticJWKS: &JWKSet{Keys: []JWK{
			{
				Kty: "OKP", Kid: "k1", Alg: "EdDSA", Crv: "Ed25519",
				X: base64.RawURLEncoding.EncodeToString(pub1),
			},
			{
				Kty: "OKP", Kid: "k2", Alg: "EdDSA", Crv: "Ed25519",
				X: base64.RawURLEncoding.EncodeToString(pub2),
			},
		}},
	})

	makeOIDCForKey := func(priv ed25519.PrivateKey, kid, sub, email, nonce string) ApproverProof {
		tok := makeOIDCTokenWithKid(t, priv, kid, map[string]any{
			"iss":            "https://acme.okta.com/oauth2/default",
			"aud":            "0oa_timedgate_client",
			"sub":            sub,
			"email":          email,
			"email_verified": true,
			"nonce":          nonce,
			"iat":            now.Unix(),
			"exp":            now.Unix() + 300,
		})
		return ApproverProof{Mode: "oidc_nonce", SignerEmail: email, IDTokenJWT: tok}
	}

	// 1. Contradictory db_read_only=true + mode=guarded_dml must fail closed
	badPolicy := &DBWritePolicy{
		Mode:                 DBWriteModeGuardedDML,
		AllowedTables:        []string{"orders"},
		AllowedOps:           []string{"UPDATE"},
		AutoApproveMaxRows:   10,
		ApprovalHoldMaxRows:  500,
		HardBlockMaxRows:     500,
		RequireRewindCapture: true,
	}
	if err := ValidateDBWritePolicy(badPolicy, true); err == nil {
		t.Fatal("expected db_read_only=true with guarded_dml to fail closed")
	}

	// 2. System catalog pg_catalog must be rejected
	sysPolicy := *badPolicy
	sysPolicy.AllowedTables = []string{"pg_catalog.pg_authid"}
	if err := ValidateDBWritePolicy(&sysPolicy, false); err == nil {
		t.Fatal("expected pg_catalog in allowed_tables to be rejected")
	}

	// 3. Valid guarded_dml session grant with 2-of-N quorum
	validPolicy := &DBWritePolicy{
		Mode:                 DBWriteModeGuardedDML,
		AllowedTables:        []string{"orders", "billing.invoices", "app.*"},
		AllowedOps:           []string{"INSERT", "UPDATE", "DELETE"},
		AutoApproveMaxRows:   10,
		ApprovalHoldMaxRows:  500,
		HardBlockMaxRows:     500,
		MaxDeltaBundleBytes:  2 * 1024 * 1024,
		RequireRewindCapture: true,
	}
	g := GrantPayload{
		V:                   1,
		JTI:                 "jti_rw_session_01",
		OrgID:               "org_acme",
		PoolID:              "pool_prod",
		TargetID:            "tgt_pg_prod",
		TargetHost:          "10.20.1.10",
		TargetPort:          5432,
		Protocol:            "postgres",
		SecretRef:           "aws-sm://us-east-1/timedgate/prod-pg",
		ContractorID:        "agt_01",
		ContractorEmail:     "alice@acme.com",
		ApproverEmail:       "bob@acme.com",
		SecondApproverEmail: "sarah@acme.com",
		RequiredApprovals:   2,
		DBReadOnly:          false,
		DBWritePolicy:       validPolicy,
		AllowMultiStream:    true,
		IAT:                 now.Unix(),
		NBF:                 now.Unix() - 5,
		EXP:                 now.Unix() + 3600,
	}
	rawGrant, err := CanonicalJSON(g)
	if err != nil {
		t.Fatal(err)
	}
	digestB64, _, err := DigestB64URL(rawGrant)
	if err != nil {
		t.Fatal(err)
	}
	proof1 := makeOIDCForKey(priv1, "k1", "bob-sub", "bob@acme.com", digestB64)
	proof2 := makeOIDCForKey(priv2, "k2", "sarah-sub", "sarah@acme.com", digestB64)
	proof1.SecondProof = &proof2

	verifiedGrant, _, err := v.VerifyCLISessionStream(rawGrant, proof1, "jti_rw_session_01_s_0001")
	if err != nil {
		t.Fatalf("expected valid guarded_dml grant, got: %v", err)
	}
	if !verifiedGrant.DBWritePolicy.AllowsTableOp("public", "orders", "update") {
		t.Fatal("expected public.orders UPDATE to be allowed")
	}
	if !verifiedGrant.DBWritePolicy.AllowsTableOp("app", "feature_flags", "DELETE") {
		t.Fatal("expected app.* wildcard table DELETE to be allowed")
	}
	if verifiedGrant.DBWritePolicy.AllowsTableOp("public", "users", "DELETE") {
		t.Fatal("expected unlisted public.users to be denied")
	}

	// 4. Verify MutationApprovalGrant for a 45-row blast-radius hold
	stmtSum := sha256.Sum256([]byte("UPDATE public.orders SET status = 'refunded' WHERE batch_id = $1|[batch-42]"))
	sqlHashHex := hex.EncodeToString(stmtSum[:])

	mg := MutationApprovalGrant{
		V:                   1,
		Type:                "mutation_approve",
		JTI:                 "jti_mut_hold_01",
		SessionJTI:          verifiedGrant.JTI,
		OrgID:               verifiedGrant.OrgID,
		TargetID:            verifiedGrant.TargetID,
		Table:               "public.orders",
		Op:                  "UPDATE",
		SQLSHA256:           sqlHashHex,
		MaxApprovedRows:     50,
		ApproverEmail:       "bob@acme.com",
		SecondApproverEmail: "sarah@acme.com",
		RequiredApprovals:   2,
		IAT:                 now.Unix(),
		EXP:                 now.Unix() + 600,
	}
	rawMut, err := CanonicalJSON(mg)
	if err != nil {
		t.Fatal(err)
	}
	mutDigestB64, _, err := DigestB64URL(rawMut)
	if err != nil {
		t.Fatal(err)
	}
	mProof1 := makeOIDCForKey(priv1, "k1", "bob-sub", "bob@acme.com", mutDigestB64)
	mProof2 := makeOIDCForKey(priv2, "k2", "sarah-sub", "sarah@acme.com", mutDigestB64)
	mProof1.SecondProof = &mProof2

	// 4a. Live row count exceeding MaxApprovedRows (e.g. race added rows from 45 -> 55) must fail closed BEFORE consuming JTI
	if _, err := v.VerifyMutationApproval(rawMut, mProof1, verifiedGrant, "public.orders", "UPDATE", sqlHashHex, 55); err == nil {
		t.Fatal("expected candidateRows > max_approved_rows to be rejected")
	}

	// 4b. SQL hash mismatch must fail closed
	otherSum := sha256.Sum256([]byte("UPDATE public.orders SET status = 'hacked' WHERE 1=1"))
	if _, err := v.VerifyMutationApproval(rawMut, mProof1, verifiedGrant, "public.orders", "UPDATE", hex.EncodeToString(otherSum[:]), 45); err == nil {
		t.Fatal("expected mismatched SQL SHA-256 to be rejected")
	}

	// 4c. Exact match with 45 rows succeeds
	if _, err := v.VerifyMutationApproval(rawMut, mProof1, verifiedGrant, "public.orders", "UPDATE", sqlHashHex, 45); err != nil {
		t.Fatalf("expected valid MutationApprovalGrant, got: %v", err)
	}

	// 4d. Single-use replay of the same MutationApprovalGrant JTI must fail closed
	if _, err := v.VerifyMutationApproval(rawMut, mProof1, verifiedGrant, "public.orders", "UPDATE", sqlHashHex, 45); err == nil {
		t.Fatal("expected replayed MutationApprovalGrant JTI to be rejected")
	}
}

func makeOIDCTokenWithKid(t *testing.T, priv ed25519.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdr := `{"alg":"EdDSA","kid":"` + kid + `","typ":"JWT"}`
	payBytes, err := CanonicalJSON(claims)
	if err != nil {
		t.Fatal(err)
	}
	seg := base64.RawURLEncoding.EncodeToString([]byte(hdr)) + "." + base64.RawURLEncoding.EncodeToString(payBytes)
	sig := ed25519.Sign(priv, []byte(seg))
	return seg + "." + base64.RawURLEncoding.EncodeToString(sig)
}
