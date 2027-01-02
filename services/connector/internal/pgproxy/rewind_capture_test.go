package pgproxy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/timedgate/timedgate/pkg/grant"
)

func newLoopbackTCPPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accCh := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accCh <- c
		}
	}()
	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c2 := <-accCh
	return c1, c2
}
func buildMockRowDesc(colNames []string) []byte {
	var b bytes.Buffer
	var cnt [2]byte
	binary.BigEndian.PutUint16(cnt[:], uint16(len(colNames)))
	b.Write(cnt[:])
	for _, name := range colNames {
		b.WriteString(name)
		b.WriteByte(0)
		var meta [18]byte
		// typeOID = 25 (TEXTOID), typeSize = -1
		binary.BigEndian.PutUint32(meta[6:10], 25)
		binary.BigEndian.PutUint16(meta[10:12], 0xFFFF)
		b.Write(meta[:])
	}
	return b.Bytes()
}

func TestRowDescAndDataRowTrailingScrubber(t *testing.T) {
	rd := buildMockRowDesc([]string{"id", "status", "__tg_rw_row"})
	strippedRD, err := StripTrailingRewindColumnFromRowDesc(rd)
	if err != nil {
		t.Fatal(err)
	}
	if gotCols := int(binary.BigEndian.Uint16(strippedRD[0:2])); gotCols != 2 {
		t.Fatalf("expected 2 columns after stripping RowDescription, got %d", gotCols)
	}
	if bytes.Contains(strippedRD, []byte("__tg_rw_row")) {
		t.Fatal("expected __tg_rw_row to be stripped from RowDescription")
	}

	dr := encodeMockDataRow([]string{"42", "refunded", `{"id":42,"status":"refunded"}`})
	strippedDR, capJSON, err := StripTrailingRewindColumnFromDataRow(dr)
	if err != nil {
		t.Fatal(err)
	}
	cols, err := decodePGDataRowText(strippedDR)
	if err != nil {
		t.Fatal(err)
	}
	if len(cols) != 2 || cols[0] != "42" || cols[1] != "refunded" {
		t.Fatalf("unexpected stripped DataRow cols: %v", cols)
	}
	if string(capJSON) != `{"id":42,"status":"refunded"}` {
		t.Fatalf("unexpected captured JSONB: %s", string(capJSON))
	}
}

func TestRewindTxBuffer_SavepointRollbackTruncationAndByteCap(t *testing.T) {
	buf := NewRewindTxBuffer("org_1", "jti_1", "tgt_1", "alice@acme.com", 2048)
	buf.OnBegin()

	if err := buf.AppendStep(RewindStep{
		Op: "INSERT", Schema: "public", Table: "orders", PKColumns: []string{"id"},
		Rows: []RewindRowDelta{{PK: map[string]any{"id": 1}, After: json.RawMessage(`{"id":1,"status":"new"}`)}},
	}); err != nil {
		t.Fatal(err)
	}

	buf.OnSavepoint("sp_try")
	if err := buf.AppendStep(RewindStep{
		Op: "DELETE", Schema: "public", Table: "orders", PKColumns: []string{"id"},
		Rows: []RewindRowDelta{{PK: map[string]any{"id": 2}, Before: json.RawMessage(`{"id":2,"status":"old"}`)}},
	}); err != nil {
		t.Fatal(err)
	}

	// Roll back to sp_try -> step 2 must vanish!
	buf.OnRollbackToSavepoint("sp_try")
	art, err := buf.BuildSealedArtifact()
	if err != nil || art == nil {
		t.Fatalf("expected sealed artifact, err=%v", err)
	}
	parsed, err := ParseRewindDeltaBundle(art.GzipBytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed.Steps) != 1 || parsed.Steps[0].Op != "INSERT" || parsed.TotalRows != 1 {
		t.Fatalf("expected 1 surviving INSERT step after ROLLBACK TO SAVEPOINT, got: %+v", parsed)
	}

	// Exceeding MaxDeltaBundleBytes (2048) must fail closed
	huge := strings.Repeat("x", 2500)
	if err := buf.AppendStep(RewindStep{
		Op: "UPDATE", Schema: "public", Table: "orders", PKColumns: []string{"id"},
		Rows: []RewindRowDelta{{PK: map[string]any{"id": 1}, Before: json.RawMessage(`{"blob":"` + huge + `"}`)}},
	}); err == nil {
		t.Fatal("expected MaxDeltaBundleBytes overflow to be rejected")
	}
}

func makeTestVerifierAndSessionGrant(t *testing.T) (*grant.Verifier, *grant.GrantPayload, ed25519.PrivateKey, time.Time) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	v := grant.NewVerifier(grant.VerifierConfig{
		OrgID:            "org_acme",
		ExpectedIssuer:   "https://acme.okta.com/oauth2/default",
		ExpectedAudience: "0oa_tg",
		LocalMaxTTL:      2 * time.Hour,
		NowFunc:          func() time.Time { return now },
		StaticJWKS: &grant.JWKSet{Keys: []grant.JWK{{
			Kty: "OKP", Kid: "k1", Alg: "EdDSA", Crv: "Ed25519",
			X: base64.RawURLEncoding.EncodeToString(pub),
		}}},
	})
	pol := &grant.DBWritePolicy{
		Mode:                 grant.DBWriteModeGuardedDML,
		AllowedTables:        []string{"orders"},
		AllowedOps:           []string{"INSERT", "UPDATE", "DELETE"},
		AutoApproveMaxRows:   2,
		ApprovalHoldMaxRows:  10,
		HardBlockMaxRows:     10,
		MaxDeltaBundleBytes:  2 * 1024 * 1024,
		RequireRewindCapture: true,
	}
	g := &grant.GrantPayload{
		V:               1,
		JTI:             "sess_rw_01",
		OrgID:           "org_acme",
		PoolID:          "pool_1",
		TargetID:        "tgt_pg_1",
		TargetHost:      "127.0.0.1",
		TargetPort:      5432,
		Protocol:        "postgres",
		SecretRef:       "aws-sm://us-east-1/timedgate/pg",
		ContractorID:    "agt_1",
		ContractorEmail: "agent@acme.com",
		ApproverEmail:   "bob@acme.com",
		DBWritePolicy:   pol,
		IAT:             now.Unix(),
		NBF:             now.Unix() - 5,
		EXP:             now.Unix() + 3600,
	}
	return v, g, priv, now
}

func TestGuardedDMLWireSession_SimpleAndExtended_HoldApproveAndFailClosedS3(t *testing.T) {
	verifier, activeGrant, approverPriv, now := makeTestVerifierAndSessionGrant(t)

	catCache := NewTableCatalogCache()
	catCache.Seed(&TableMeta{
		Schema:    "public",
		Table:     "orders",
		PKColumns: []string{"id"},
		Columns: []ColumnMeta{
			{Name: "id", TypeName: "integer", IsPK: true},
			{Name: "status", TypeName: "text"},
		},
	})

	clientSide, proxyClientSide := newLoopbackTCPPair(t)
	proxyUpstreamSide, upstreamSide := newLoopbackTCPPair(t)
	defer clientSide.Close()
	defer proxyClientSide.Close()
	defer proxyUpstreamSide.Close()
	defer upstreamSide.Close()

	// Mock upstream PostgreSQL server tracking transaction state and returning deterministic pre/post-images
	var upstreamPreRowCount atomic.Int32
	upstreamPreRowCount.Store(2) // start at 2 rows (<= AutoApproveMaxRows=2)
	var s3FailNext atomic.Bool
	var committedBundles []*SealedRewindArtifact

	go func() {
		defer upstreamSide.Close()
		var txSt byte = 'I'
		for {
			mt, pl, err := readPGFrameBounded(upstreamSide, maxFrontendFrameSize)
			if err != nil {
				return
			}
			switch mt {
			case 'X':
				return
			case 'Q':
				q := strings.TrimSuffix(string(pl), "\x00")
				qu := strings.ToUpper(strings.TrimSpace(q))
				switch {
				case strings.HasPrefix(qu, "BEGIN"):
					txSt = 'T'
					_ = writePGFrame(upstreamSide, 'C', []byte("BEGIN\x00"))
					_ = writePGFrame(upstreamSide, 'Z', []byte{txSt})
				case strings.HasPrefix(qu, "COMMIT"):
					txSt = 'I'
					_ = writePGFrame(upstreamSide, 'C', []byte("COMMIT\x00"))
					_ = writePGFrame(upstreamSide, 'Z', []byte{txSt})
				case strings.HasPrefix(qu, "ROLLBACK TO"):
					_ = writePGFrame(upstreamSide, 'C', []byte("ROLLBACK\x00"))
					_ = writePGFrame(upstreamSide, 'Z', []byte{txSt})
				case strings.HasPrefix(qu, "ROLLBACK"):
					txSt = 'I'
					_ = writePGFrame(upstreamSide, 'C', []byte("ROLLBACK\x00"))
					_ = writePGFrame(upstreamSide, 'Z', []byte{txSt})
				case strings.HasPrefix(qu, "SAVEPOINT"):
					_ = writePGFrame(upstreamSide, 'C', []byte("SAVEPOINT\x00"))
					_ = writePGFrame(upstreamSide, 'Z', []byte{txSt})
				case strings.HasPrefix(qu, "RELEASE"):
					_ = writePGFrame(upstreamSide, 'C', []byte("RELEASE\x00"))
					_ = writePGFrame(upstreamSide, 'Z', []byte{txSt})
				case strings.HasPrefix(qu, "SELECT") && strings.Contains(qu, "FOR NO KEY UPDATE"):
					n := int(upstreamPreRowCount.Load())
					_ = writePGFrame(upstreamSide, 'T', buildMockRowDesc([]string{"ctid", "to_jsonb"}))
					for i := 1; i <= n; i++ {
						rowJSON := `{"id":` + string(rune('0'+i)) + `,"status":"pending"}`
						if i >= 10 {
							rowJSON = `{"id":10,"status":"pending"}`
						}
						_ = writePGFrame(upstreamSide, 'D', encodeMockDataRow([]string{"(0,1)", rowJSON}))
					}
					_ = writePGFrame(upstreamSide, 'C', []byte("SELECT\x00"))
					_ = writePGFrame(upstreamSide, 'Z', []byte{txSt})
				case strings.HasPrefix(qu, "UPDATE"):
					n := int(upstreamPreRowCount.Load())
					_ = writePGFrame(upstreamSide, 'T', buildMockRowDesc([]string{"__tg_rw_row"}))
					for i := 1; i <= n; i++ {
						rowJSON := `{"id":` + string(rune('0'+i)) + `,"status":"refunded"}`
						_ = writePGFrame(upstreamSide, 'D', encodeMockDataRow([]string{rowJSON}))
					}
					_ = writePGFrame(upstreamSide, 'C', []byte("UPDATE 2\x00"))
					_ = writePGFrame(upstreamSide, 'Z', []byte{txSt})
				}
			case 'P':
				_ = writePGFrame(upstreamSide, '1', nil)
			case 'D':
				kind := pl[0]
				if kind == 'S' {
					// Return 2 inferred parameter OIDs (TEXTOID=25, INT4OID=23) + 2-column RowDescription (id, __tg_rw_row)
					var pDesc [10]byte
					binary.BigEndian.PutUint16(pDesc[0:2], 2)
					binary.BigEndian.PutUint32(pDesc[2:6], 25)
					binary.BigEndian.PutUint32(pDesc[6:10], 23)
					_ = writePGFrame(upstreamSide, 't', pDesc[:])
					_ = writePGFrame(upstreamSide, 'T', buildMockRowDesc([]string{"id", "__tg_rw_row"}))
				}
			case 'B':
				_ = writePGFrame(upstreamSide, '2', nil)
			case 'E':
				pName := strings.TrimSuffix(string(pl[:bytes.IndexByte(pl, 0)]), "\x00")
				if pName == "__tg_pre_p" {
					_ = writePGFrame(upstreamSide, 'D', encodeMockDataRow([]string{"(0,1)", `{"id":7,"status":"pending"}`}))
					_ = writePGFrame(upstreamSide, 'C', []byte("SELECT 1\x00"))
				} else {
					_ = writePGFrame(upstreamSide, 'D', encodeMockDataRow([]string{"7", `{"id":7,"status":"shipped"}`}))
					_ = writePGFrame(upstreamSide, 'C', []byte("UPDATE 1\x00"))
				}
			case 'C':
				_ = writePGFrame(upstreamSide, '3', nil)
			case 'H':
				// synchronous mock already wrote frames
			case 'S':
				_ = writePGFrame(upstreamSide, 'Z', []byte{txSt})
			}
		}
	}()

	opts := Options{
		ReadOnly:      false,
		WritePolicy:   activeGrant.DBWritePolicy,
		ActiveGrant:   activeGrant,
		GrantVerifier: verifier,
		CatalogCache:  catCache,
		OnApprovalHold: func(h ApprovalHoldNotice) ApprovalHoldNotice {
			h.HoldID = "hold_test_01"
			h.ApproveURL = "https://app.timedgate.com/approvals/?hold=hold_test_01"
			return h
		},
		OnRewindBundle: func(art *SealedRewindArtifact) error {
			if s3FailNext.Load() {
				return errors.New("simulated S3 WORM outage")
			}
			committedBundles = append(committedBundles, art)
			return nil
		},
	}

	var killed atomic.Value
	killed.Store("normal")
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		_, _ = serveGuardedDMLSession(proxyClientSide, proxyUpstreamSide, opts, time.Now(), &killed)
	}()

	readClientUntilZ := func() (frames []struct {
		mt byte
		pl []byte
	}) {
		for {
			mt, pl, err := readPGFrameBounded(clientSide, maxBackendFrameSize)
			if err != nil {
				t.Fatalf("read client frame failed: %v", err)
			}
			frames = append(frames, struct {
				mt byte
				pl []byte
			}{mt: mt, pl: pl})
			if mt == 'Z' {
				return frames
			}
		}
	}

	// 1. Auto-approved 2-row Simple Query UPDATE (no RETURNING): client must see ONLY 'C' + 'Z' (internal 'T'/'D' scrubbed!)
	_ = writePGFrame(clientSide, 'Q', []byte("UPDATE orders SET status = 'refunded' WHERE id IN (1, 2);\x00"))
	f1 := readClientUntilZ()
	if len(f1) != 2 || f1[0].mt != 'C' || f1[1].mt != 'Z' {
		t.Fatalf("expected scrubbed ['C', 'Z'] for non-RETURNING UPDATE, got %d frames (%c)", len(f1), f1[0].mt)
	}
	if len(committedBundles) != 1 || committedBundles[0].Bundle.TotalRows != 2 {
		t.Fatalf("expected 1 committed 2-row RewindDeltaBundle, got %d", len(committedBundles))
	}

	// 2. Blast-radius HOLD on 5 rows (2 < 5 <= 10): rolls back in <5ms and returns TG_APPROVAL_HOLD JSON!
	upstreamPreRowCount.Store(5)
	heldSQL := "UPDATE orders SET status = 'refunded' WHERE status = 'pending';"
	_ = writePGFrame(clientSide, 'Q', append([]byte(heldSQL), 0))
	f2 := readClientUntilZ()
	if f2[0].mt != 'E' {
		t.Fatalf("expected ErrorResponse for 5-row hold, got %c", f2[0].mt)
	}
	errText := extractPGErrorMessage(f2[0].pl)
	idx := strings.Index(errText, ApprovalHoldErrorPrefix)
	if idx < 0 {
		t.Fatalf("expected TG_APPROVAL_HOLD prefix, got %q", errText)
	}
	var holdNotice ApprovalHoldNotice
	rawHoldJSON := errText[idx+len(ApprovalHoldErrorPrefix):]
	if endIdx := strings.LastIndexByte(rawHoldJSON, '}'); endIdx >= 0 {
		rawHoldJSON = rawHoldJSON[:endIdx+1]
	}
	if err := json.Unmarshal([]byte(rawHoldJSON), &holdNotice); err != nil {
		t.Fatalf("unmarshal ApprovalHoldNotice (%q): %v", rawHoldJSON, err)
	}
	if holdNotice.CandidateRows != 5 || holdNotice.HoldID != "hold_test_01" {
		t.Fatalf("unexpected ApprovalHoldNotice: %+v", holdNotice)
	}

	// 3. Retry the 5-row statement with a signed MutationApprovalGrant comment -> succeeds and seals bundle #2!
	mg := grant.MutationApprovalGrant{
		V:               1,
		Type:            "mutation_approve",
		JTI:             "mut_approve_01",
		SessionJTI:      activeGrant.JTI,
		OrgID:           activeGrant.OrgID,
		TargetID:        activeGrant.TargetID,
		Table:           "public.orders",
		Op:              "UPDATE",
		SQLSHA256:       holdNotice.SQLSHA256,
		MaxApprovedRows: 5,
		ApproverEmail:   "bob@acme.com",
		IAT:             now.Unix(),
		EXP:             now.Unix() + 300,
	}
	mgRaw, _ := grant.CanonicalJSON(mg)
	mgDigest, _, _ := grant.DigestB64URL(mgRaw)
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","kid":"k1","typ":"JWT"}`))
	pay, _ := grant.CanonicalJSON(map[string]any{
		"iss": "https://acme.okta.com/oauth2/default", "aud": "0oa_tg",
		"sub": "bob", "email": "bob@acme.com", "email_verified": true,
		"nonce": mgDigest, "iat": now.Unix(), "exp": now.Unix() + 300,
	})
	seg := hdr + "." + base64.RawURLEncoding.EncodeToString(pay)
	jwtTok := seg + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(approverPriv, []byte(seg)))
	commentPrefix, err := EncodeApprovalComment(mgRaw, grant.ApproverProof{
		Mode: "oidc_nonce", SignerEmail: "bob@acme.com", IDTokenJWT: jwtTok,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = writePGFrame(clientSide, 'Q', append([]byte(commentPrefix+heldSQL), 0))
	f3 := readClientUntilZ()
	if f3[0].mt != 'C' || len(committedBundles) != 2 {
		t.Fatalf("expected approved 5-row UPDATE to succeed and seal bundle #2, got frame=%c bundles=%d", f3[0].mt, len(committedBundles))
	}

	// 4. Fail-closed S3 durability: when S3 upload fails, transaction MUST roll back with SQLSTATE 58030!
	upstreamPreRowCount.Store(1)
	s3FailNext.Store(true)
	_ = writePGFrame(clientSide, 'Q', []byte("UPDATE orders SET status = 'refunded' WHERE id = 1;\x00"))
	f4 := readClientUntilZ()
	if f4[0].mt != 'E' || !strings.Contains(extractPGErrorMessage(f4[0].pl), "58030") {
		t.Fatalf("expected SQLSTATE 58030 rollback on S3 seal failure, got %c: %s", f4[0].mt, extractPGErrorMessage(f4[0].pl))
	}
	s3FailNext.Store(false)

	// 5. Extended Query Protocol ('P' -> 'B' -> 'D' -> 'E' -> 'S') with RETURNING id (verifying trailing __tg_rw_row stripped from 'T' and 'D'!)
	go func() {
		_ = writePGFrame(clientSide, 'P', encodeParseFrame("s1", "UPDATE orders SET status = $1 WHERE id = $2 RETURNING id", nil))
		var bindPl bytes.Buffer
		bindPl.WriteString("p1\x00s1\x00")
		bindPl.Write([]byte{0, 0})       // 0 param format codes (all text)
		bindPl.Write([]byte{0, 2})       // 2 params
		bindPl.Write([]byte{0, 0, 0, 7}) // len("shipped") = 7
		bindPl.WriteString("shipped")
		bindPl.Write([]byte{0, 0, 0, 1}) // len("7") = 1
		bindPl.WriteString("7")
		bindPl.Write([]byte{0, 0}) // 0 result format codes
		_ = writePGFrame(clientSide, 'B', bindPl.Bytes())
		_ = writePGFrame(clientSide, 'D', []byte("Pp1\x00"))
		_ = writePGFrame(clientSide, 'E', encodeExecuteFrame("p1", 0))
		_ = writePGFrame(clientSide, 'S', nil)
	}()

	f5 := readClientUntilZ()
	// Expect: '1' (ParseComplete), '2' (BindComplete), 'T' (1 col: "id"), 'D' (1 col: "7"), 'C' ("UPDATE 1"), 'Z'
	if len(f5) != 6 || f5[0].mt != '1' || f5[1].mt != '2' || f5[2].mt != 'T' || f5[3].mt != 'D' || f5[4].mt != 'C' || f5[5].mt != 'Z' {
		t.Fatalf("unexpected Extended Protocol frame sequence: len=%d", len(f5))
	}
	if gotDescCols := int(binary.BigEndian.Uint16(f5[2].pl[0:2])); gotDescCols != 1 {
		t.Fatalf("expected 1 column in client RowDescription, got %d", gotDescCols)
	}
	rowVals, _ := decodePGDataRowText(f5[3].pl)
	if len(rowVals) != 1 || rowVals[0] != "7" {
		t.Fatalf("expected 1 column ['7'] in client DataRow, got %v", rowVals)
	}
	if len(committedBundles) != 3 || committedBundles[2].Bundle.TotalRows != 1 {
		t.Fatalf("expected Extended Protocol UPDATE to seal bundle #3 (1 row), got %d bundles", len(committedBundles))
	}

	_ = writePGFrame(clientSide, 'X', nil)
	<-doneCh
}
