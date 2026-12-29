package grant

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestArchitectProtocolsVaultsQuorumAndWebAuthn(t *testing.T) {
	now := time.Now().UTC()
	_, priv1, _ := ed25519.GenerateKey(rand.Reader)
	pub1 := priv1.Public().(ed25519.PublicKey)
	_, priv2, _ := ed25519.GenerateKey(rand.Reader)
	pub2 := priv2.Public().(ed25519.PublicKey)

	// 1. PostgreSQL + HashiCorp Vault + Email-Bound 2-of-N Quorum verification
	baseGrant := GrantPayload{
		V:                 1,
		JTI:               "01JARCHITECTQUORUM0001",
		OrgID:             "org_1",
		PoolID:            "pool_1",
		TargetID:          "target_pg_1",
		TargetHost:        "10.20.4.55",
		TargetPort:        5432,
		Protocol:          "postgres",
		SecretRef:         "vault://secret/timedgate/prod-pg",
		ContractorID:      "user_ext_1",
		ContractorEmail:   "contractor@vendor.io",
		ApproverEmail:     "approver1@acme.com",
		IAT:               now.Add(-5 * time.Second).Unix(),
		NBF:               now.Add(-5 * time.Second).Unix(),
		EXP:               now.Add(30 * time.Minute).Unix(),
		MaxIdleSec:        900,
		ClipboardPolicy:   "disabled",
		FileTransfer:      "disabled",
		DBReadOnly:        true,
		RequiredApprovals: 2,
	}
	canon, err := CanonicalJSON(baseGrant)
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	_, digestSum, err := DigestB64URL(canon)
	if err != nil {
		t.Fatal(err)
	}
	sig1 := base64.StdEncoding.EncodeToString(ed25519.Sign(priv1, digestSum[:]))
	sig2 := base64.StdEncoding.EncodeToString(ed25519.Sign(priv2, digestSum[:]))

	// Unindexed flat slice MUST fail closed on RequiredApprovals == 2!
	vUnindexed := NewVerifier(VerifierConfig{
		OrgID:               "org_1",
		PoolID:              "pool_1",
		BYOApproverPubKeys:  []ed25519.PublicKey{pub1, pub2},
		AllowedSecretPrefix: "timedgate/",
		NowFunc:             func() time.Time { return now },
	})
	if _, _, err := vUnindexed.VerifySessionGrant(canon, ApproverProof{
		Mode:         "byo_ed25519",
		SignatureB64: sig1,
		SignerEmail:  "approver1@acme.com",
		SecondProof: &ApproverProof{
			Mode:         "byo_ed25519",
			SignatureB64: sig2,
			SignerEmail:  "approver2@acme.com",
		},
	}); err == nil {
		t.Fatal("expected unindexed BYOApproverPubKeys to fail closed on 2-of-N quorum")
	}

	v := NewVerifier(VerifierConfig{
		OrgID:  "org_1",
		PoolID: "pool_1",
		BYOApproverPubKeysByEmail: map[string][]ed25519.PublicKey{
			"approver1@acme.com": {pub1},
			"approver2@acme.com": {pub2},
		},
		AllowedSecretPrefix: "timedgate/",
		NowFunc:             func() time.Time { return now },
	})

	// Missing second proof MUST fail when RequiredApprovals == 2!
	if _, _, err := v.VerifySessionGrant(canon, ApproverProof{
		Mode:         "byo_ed25519",
		SignatureB64: sig1,
		SignerEmail:  "approver1@acme.com",
	}); err == nil {
		t.Fatal("expected RequiredApprovals=2 grant without SecondProof to fail closed")
	}

	// Approver 1's key attempting to spoof SignerEmail: approver2@acme.com MUST fail!
	if _, _, err := v.VerifySessionGrant(canon, ApproverProof{
		Mode:         "byo_ed25519",
		SignatureB64: sig1,
		SignerEmail:  "approver1@acme.com",
		SecondProof: &ApproverProof{
			Mode:         "byo_ed25519",
			SignatureB64: sig1,
			SignerEmail:  "approver2@acme.com",
		},
	}); err == nil {
		t.Fatal("expected key-to-email mismatch in 2-of-N quorum to fail closed")
	}

	// Base64 newline injection (\n inside SignatureB64) MUST fail strict Base64 decoding!
	sigWithNewline := sig2[:10] + "\n" + sig2[10:]
	if _, _, err := v.VerifySessionGrant(canon, ApproverProof{
		Mode:         "byo_ed25519",
		SignatureB64: sig1,
		SignerEmail:  "approver1@acme.com",
		SecondProof: &ApproverProof{
			Mode:         "byo_ed25519",
			SignatureB64: sigWithNewline,
			SignerEmail:  "approver2@acme.com",
		},
	}); err == nil {
		t.Fatal("expected embedded newline in SignatureB64 to fail strict decoding")
	}

	// Distinct Approver 1 + Approver 2 over identical canonical JCS digest MUST pass!
	parsed, _, err := v.VerifySessionGrant(canon, ApproverProof{
		Mode:         "byo_ed25519",
		SignatureB64: sig1,
		SignerEmail:  "approver1@acme.com",
		SecondProof: &ApproverProof{
			Mode:         "byo_ed25519",
			SignatureB64: sig2,
			SignerEmail:  "approver2@acme.com",
		},
	})
	if err != nil {
		t.Fatalf("expected valid 2-of-N quorum grant to pass, got: %v", err)
	}
	if !parsed.DBReadOnly || parsed.Protocol != "postgres" {
		t.Fatalf("unexpected parsed grant: %+v", parsed)
	}

	// 2. Test GCP Secret Manager, Ephemeral OpenSSH CA & Multi-Stream CLI Session Streams
	for idx, ref := range []string{"gcp-sm://my-gcp-proj/timedgate_ssh", "ssh-ca://ephemeral/ubuntu"} {
		g2 := baseGrant
		g2.JTI = fmt.Sprintf("01JARCHITECTREF000%d", idx+1)
		g2.RequiredApprovals = 1
		g2.Protocol = "ssh"
		g2.TargetPort = 22
		g2.SecretRef = ref
		g2.AllowMultiStream = true
		c2, _ := CanonicalJSON(g2)
		_, d2, _ := DigestB64URL(c2)
		s2 := base64.StdEncoding.EncodeToString(ed25519.Sign(priv1, d2[:]))
		if _, _, err := v.VerifyCLISessionStream(c2, ApproverProof{Mode: "byo_ed25519", SignatureB64: s2}, g2.JTI+"_s_a1b2c3"); err != nil {
			t.Fatalf("expected first CLI stream %s to pass: %v", ref, err)
		}
		if _, _, err := v.VerifyCLISessionStream(c2, ApproverProof{Mode: "byo_ed25519", SignatureB64: s2}, g2.JTI+"_s_d4e5f6"); err != nil {
			t.Fatalf("expected second distinct CLI stream %s to pass within EXP: %v", ref, err)
		}
		if _, _, err := v.VerifyCLISessionStream(c2, ApproverProof{Mode: "byo_ed25519", SignatureB64: s2}, g2.JTI+"_s_a1b2c3"); err == nil {
			t.Fatalf("expected replayed CLI stream_id to fail closed")
		}
	}

	// 3. Test FIDO2 / WebAuthn Hardware Passkey (ES256 P-256) UV, rpIdHash, exact Origin, !crossOrigin & 2-of-N Single-Key Block!
	fidoPriv1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	fidoPriv2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	makeWebAuthnProof := func(priv *ecdsa.PrivateKey, challenge, origin string, crossOrigin bool, flags byte, counter uint32, email string) ApproverProof {
		cdMap := map[string]any{
			"type":        "webauthn.get",
			"challenge":   challenge,
			"origin":      origin,
			"crossOrigin": crossOrigin,
		}
		cdBytes, _ := json.Marshal(cdMap)
		rpHash := sha256.Sum256([]byte("app.timedgate.com"))
		var ad []byte
		ad = append(ad, rpHash[:]...)
		ad = append(ad, flags)
		var sc [4]byte
		binary.BigEndian.PutUint32(sc[:], counter)
		ad = append(ad, sc[:]...)
		cdHash := sha256.Sum256(cdBytes)
		msg := sha256.Sum256(append(append([]byte(nil), ad...), cdHash[:]...))
		sig, _ := ecdsa.SignASN1(rand.Reader, priv, msg[:])
		return ApproverProof{
			Mode:                 "webauthn_p256",
			SignerEmail:          email,
			SignatureB64:         base64.RawURLEncoding.EncodeToString(sig),
			AuthenticatorDataB64: base64.RawURLEncoding.EncodeToString(ad),
			ClientDataJSONB64:    base64.RawURLEncoding.EncodeToString(cdBytes),
		}
	}

	vWebAuthn := NewVerifier(VerifierConfig{
		OrgID:                "org_1",
		PoolID:               "pool_1",
		WebAuthnAllowedRPIDs: []string{"app.timedgate.com"},
		WebAuthnApproverPubKeysByEmail: map[string][]*ecdsa.PublicKey{
			"approver1@acme.com": {&fidoPriv1.PublicKey},
			"approver2@acme.com": {&fidoPriv2.PublicKey},
			// Suppose evil configuration accidentally bound fidoPriv1 to two emails: thumbprint check MUST still catch single-key quorum!
			"alias1@acme.com": {&fidoPriv1.PublicKey},
		},
		NowFunc: func() time.Time { return now },
	})

	gQ := baseGrant
	gQ.JTI = "01JARCHITECTFIDOQUORUM1"
	gQ.RequiredApprovals = 2
	cQ, _ := CanonicalJSON(gQ)
	dQStr, _, _ := DigestB64URL(cQ)

	// Single passkey signing twice (with different random ECDSA nonces & counters 1 and 2!) MUST fail 2-of-N quorum!
	pSame1 := makeWebAuthnProof(fidoPriv1, dQStr, "https://app.timedgate.com", false, 0x05, 1, "approver1@acme.com")
	pSame2 := makeWebAuthnProof(fidoPriv1, dQStr, "https://app.timedgate.com", false, 0x05, 2, "alias1@acme.com")
	pSame1.SecondProof = &pSame2
	if _, _, err := vWebAuthn.VerifySessionGrant(cQ, pSame1); err == nil {
		t.Fatal("expected single WebAuthn passkey signing twice to fail 2-of-N quorum thumbprint check")
	}

	// Sibling subdomain origin https://marketing.timedgate.com MUST fail exact Origin check!
	pSubdomain := makeWebAuthnProof(fidoPriv1, dQStr, "https://marketing.timedgate.com", false, 0x05, 3, "approver1@acme.com")
	gSingle := gQ
	gSingle.JTI = "01JARCHITECTFIDOSINGLE1"
	gSingle.RequiredApprovals = 1
	cSingle, _ := CanonicalJSON(gSingle)
	dSingle, _, _ := DigestB64URL(cSingle)
	pSubdomain = makeWebAuthnProof(fidoPriv1, dSingle, "https://marketing.timedgate.com", false, 0x05, 3, "approver1@acme.com")
	if _, _, err := vWebAuthn.VerifySessionGrant(cSingle, pSubdomain); err == nil {
		t.Fatal("expected sibling subdomain origin https://marketing.timedgate.com to fail exact origin check")
	}

	// crossOrigin: true MUST fail!
	pCross := makeWebAuthnProof(fidoPriv1, dSingle, "https://app.timedgate.com", true, 0x05, 4, "approver1@acme.com")
	if _, _, err := vWebAuthn.VerifySessionGrant(cSingle, pCross); err == nil {
		t.Fatal("expected crossOrigin=true WebAuthn assertion to fail closed")
	}

	// Missing UV (0x01 only) MUST fail!
	pNoUV := makeWebAuthnProof(fidoPriv1, dSingle, "https://app.timedgate.com", false, 0x01, 5, "approver1@acme.com")
	if _, _, err := vWebAuthn.VerifySessionGrant(cSingle, pNoUV); err == nil {
		t.Fatal("expected WebAuthn assertion without UV bit to fail closed")
	}

	// Valid 2-of-N WebAuthn quorum with two distinct hardware passkeys MUST pass!
	pValid1 := makeWebAuthnProof(fidoPriv1, dQStr, "https://app.timedgate.com", false, 0x05, 10, "approver1@acme.com")
	pValid2 := makeWebAuthnProof(fidoPriv2, dQStr, "https://app.timedgate.com", false, 0x05, 1, "approver2@acme.com")
	pValid1.SecondProof = &pValid2
	if _, _, err := vWebAuthn.VerifySessionGrant(cQ, pValid1); err != nil {
		t.Fatalf("expected valid 2-key WebAuthn quorum grant to pass: %v", err)
	}
}
