package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/timedgate/timedgate/pkg/grant"
	"github.com/timedgate/timedgate/services/connector/internal/vault"
)

type stubVaultProvider struct {
	fn func(ctx context.Context, secretRef string) (*vault.TargetCredential, error)
}

func (s *stubVaultProvider) Fetch(ctx context.Context, secretRef string) (*vault.TargetCredential, error) {
	return s.fn(ctx, secretRef)
}

func makeSignedSessionInit(t *testing.T, priv ed25519.PrivateKey, g grant.GrantPayload, mode, streamID string) grant.SessionInit {
	t.Helper()
	raw, err := grant.CanonicalJSON(g)
	if err != nil {
		t.Fatal(err)
	}
	_, digestBytes, err := grant.DigestB64URL(raw)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, digestBytes[:])
	return grant.SessionInit{
		GrantRaw: raw,
		ApproverProof: grant.ApproverProof{
			Mode:         "byo_ed25519",
			SignatureB64: base64.StdEncoding.EncodeToString(sig),
			SignerEmail:  g.ApproverEmail,
		},
		StreamMode: mode,
		StreamID:   streamID,
		Width:      1280,
		Height:     720,
		DPI:        96,
	}
}

func TestP06_AdminRevokeValidationPruningAndPreDialBlock(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var vaultCalled atomic.Bool
	rt := &Runtime{
		verifier: grant.NewVerifier(grant.VerifierConfig{
			OrgID:             "org_alpha",
			PoolID:            "pool_1",
			BYOApproverPubKey: pub,
			LocalMaxTTL:       time.Hour,
			JTIStorePath:      filepath.Join(t.TempDir(), "jtis.json"),
		}),
		vaultRouter: &vault.Router{
			Providers: map[string]vault.Provider{
				"mock-vault": &stubVaultProvider{fn: func(_ context.Context, _ string) (*vault.TargetCredential, error) {
					vaultCalled.Store(true)
					return &vault.TargetCredential{Username: []byte("u"), Password: []byte("p")}, nil
				}},
			},
		},
		allowedCIDRs:   mustParseCIDRs(t, "127.0.0.0/8,10.0.0.0/8"),
		recordingsDir:  t.TempDir(),
		maxSessions:    10,
		activeSessions: make(map[string]*liveSession),
		revokedJTIs: map[string]time.Time{
			"expired_jti_1": time.Now().UTC().Add(-time.Hour),
		},
	}

	// Invalid JTIs MUST be ignored by handleRevokeJTI (preventing map poisoning).
	rt.handleRevokeJTI("../etc/passwd")
	rt.handleRevokeJTI("bad/jti")
	rt.handleRevokeJTI("bad jti")
	if len(rt.revokedJTIs) != 1 {
		t.Fatalf("expected invalid JTIs to be ignored, got map=%v", rt.revokedJTIs)
	}

	// Valid revoke MUST record JTI AND prune expired entries.
	rt.handleRevokeJTI("sess_revoked_pre_dial")
	rt.sessMu.Lock()
	_, expiredStillThere := rt.revokedJTIs["expired_jti_1"]
	_, validThere := rt.revokedJTIs["sess_revoked_pre_dial"]
	rt.sessMu.Unlock()
	if expiredStillThere {
		t.Fatal("expected expired revoked JTI to be pruned")
	}
	if !validThere {
		t.Fatal("expected valid revoked JTI to be recorded")
	}

	// Stream presenting a pre-revoked grant MUST fail with SESSION_REVOKED before dialing target or touching vault.
	now := time.Now().UTC()
	g := grant.GrantPayload{
		V:               1,
		JTI:             "sess_revoked_pre_dial",
		OrgID:           "org_alpha",
		PoolID:          "pool_1",
		TargetID:        "tgt_1",
		ContractorEmail: "c@vendor.io",
		ApproverEmail:   "approver@corp.io",
		TargetHost:      "10.0.0.10",
		TargetPort:      22,
		Protocol:        "ssh",
		SecretRef:       "mock-vault://timedgate/ssh",
		IAT:             now.Add(-5 * time.Second).Unix(),
		NBF:             now.Add(-5 * time.Second).Unix(),
		RedeemEXP:       now.Add(5 * time.Minute).Unix(),
		EXP:             now.Add(15 * time.Minute).Unix(),
	}
	initMsg := makeSignedSessionInit(t, priv, g, "guac", "")
	initBytes, _ := json.Marshal(initMsg)

	srvConn, cliConn := net.Pipe()
	defer cliConn.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		rt.handleStream(srvConn)
	}()

	if err := writeFrame(cliConn, grant.FrameTypeData, initBytes); err != nil {
		t.Fatal(err)
	}
	ft, errPayload, err := readFrame(cliConn)
	if err != nil {
		t.Fatalf("expected error frame, got err: %v", err)
	}
	if ft != grant.FrameTypeError {
		t.Fatalf("expected FrameTypeError, got %d", ft)
	}
	var se grant.SessionError
	if err := json.Unmarshal(errPayload, &se); err != nil {
		t.Fatal(err)
	}
	if se.Code != "SESSION_REVOKED" {
		t.Fatalf("expected SESSION_REVOKED, got %+v", se)
	}
	if vaultCalled.Load() {
		t.Fatal("vault must NOT be called for a pre-revoked grant")
	}
	<-done
}

func TestP06_AdminRevokeMidHandshakeRaceBlocksGuacSession(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Dummy target listener on loopback? SSRFGuardedDialer blocks loopback, so verify atomic race using guacd handshake
	// or mock guacd + check atomic revoke semantics directly. Let's test both:
	// 1. Live Guacamole session mid-handshake race via mock guacd if target is dialed: since SSRFGuardedDialer blocks loopback,
	//    test the exact atomic check helper & handleRevokeJTI killing active sessions + pre-insert rejection!
	rt := &Runtime{
		verifier: grant.NewVerifier(grant.VerifierConfig{
			OrgID:             "org_alpha",
			PoolID:            "pool_1",
			BYOApproverPubKey: pub,
			LocalMaxTTL:       time.Hour,
			JTIStorePath:      filepath.Join(t.TempDir(), "jtis.json"),
		}),
		activeSessions: make(map[string]*liveSession),
		revokedJTIs:    make(map[string]time.Time),
	}

	// Simulate revoke arriving during handshake: JTI is revoked before insertion.
	rt.handleRevokeJTI("guac_race_jti")
	nowUTC := time.Now().UTC()
	rt.sessMu.Lock()
	revoked := rt.isRevokedLocked("guac_race_jti", "guac_race_jti", nowUTC)
	rt.sessMu.Unlock()
	if !revoked {
		t.Fatal("expected atomic isRevokedLocked check to catch mid-handshake revocation")
	}

	// Also verify handlePostgresProxy atomic mid-handshake revoke (vault fetch triggers revoke before activeSessions insert!).
	targetA, targetB := net.Pipe()
	defer targetB.Close()
	cliA, cliB := net.Pipe()
	defer cliB.Close()

	rt.recordingsDir = t.TempDir()
	rt.vaultRouter = &vault.Router{
		Providers: map[string]vault.Provider{
			"mock-vault": &stubVaultProvider{fn: func(_ context.Context, _ string) (*vault.TargetCredential, error) {
				// Simulate admin revoke arriving mid-vault-fetch!
				rt.handleRevokeJTI("pg_mid_race_jti")
				return &vault.TargetCredential{
					Username: []byte("pguser"),
					Password: []byte("pgpass"),
					Database: []byte("appdb"),
				}, nil
			}},
		},
	}

	now := time.Now().UTC()
	g := &grant.GrantPayload{
		JTI:             "pg_mid_race_jti",
		OrgID:           "org_alpha",
		Protocol:        "postgres",
		TargetHost:      "10.0.1.5",
		TargetPort:      5432,
		SecretRef:       "mock-vault://timedgate/pg",
		ContractorEmail: "c@vendor.io",
		EXP:             now.Add(10 * time.Minute).Unix(),
	}
	_ = priv
	released := false
	rt.handlePostgresProxy(cliA, g, g.JTI, 10*time.Minute, targetA, func() { released = true })
	if !released {
		t.Fatal("expected releasePending to run on mid-handshake revoke")
	}
	rt.sessMu.Lock()
	_, active := rt.activeSessions[g.JTI]
	rt.sessMu.Unlock()
	if active {
		t.Fatal("revoked session must never remain in activeSessions")
	}
}

func TestP07_DrainActiveSessionsTriggersKillAndWaitsForWORMSeal(t *testing.T) {
	rt := &Runtime{
		activeSessions: make(map[string]*liveSession),
		revokedJTIs:    make(map[string]time.Time),
	}

	var killReason atomic.Value
	var sealed atomic.Bool
	killCh := make(chan struct{})
	doneCh := make(chan struct{})
	var once sync.Once

	ls := &liveSession{
		jti:    "drain_jti_1",
		isGuac: true,
		killCh: killCh,
		doneCh: doneCh,
		triggerKill: func(reason string) {
			once.Do(func() {
				killReason.Store(reason)
				close(killCh)
			})
		},
	}
	rt.activeSessions[ls.jti] = ls

	// Simulate a Guacamole session parked in a 45s reconnectHold that wakes on killCh,
	// takes 120ms to seal S3 WORM + manifest + ended event, and closes doneCh as the VERY LAST step.
	go func() {
		defer func() {
			defer close(doneCh)
			rt.sessMu.Lock()
			delete(rt.activeSessions, ls.jti)
			rt.sessMu.Unlock()
			time.Sleep(120 * time.Millisecond) // WORM seal + API report
			sealed.Store(true)
		}()
		select {
		case <-killCh:
			return
		case <-time.After(45 * time.Second):
			return
		}
	}()

	start := time.Now()
	rt.drainActiveSessions(3 * time.Second)
	elapsed := time.Since(start)

	if got, _ := killReason.Load().(string); got != "connector_shutdown" {
		t.Fatalf("expected triggerKill(\"connector_shutdown\"), got %q", got)
	}
	if !sealed.Load() {
		t.Fatal("drainActiveSessions returned BEFORE WORM sealing completed (doneCh closed too early!)")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("drainActiveSessions took %s; likely waited on 45s reconnectHold instead of killing immediately", elapsed)
	}
}

type recordingWriteCounter struct {
	mu     sync.Mutex
	writes [][]byte
}

func (w *recordingWriteCounter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.writes = append(w.writes, append([]byte(nil), p...))
	return len(p), nil
}

func TestP17_WriteFrameSingleWriteSerializedStreamAndReconnectDisabled(t *testing.T) {
	// 1. Coalesced single Write verification
	wc := &recordingWriteCounter{}
	if err := writeFrame(wc, grant.FrameTypeData, []byte("hello-world")); err != nil {
		t.Fatal(err)
	}
	if len(wc.writes) != 1 {
		t.Fatalf("expected writeFrame to issue 1 coalesced Write, got %d writes", len(wc.writes))
	}
	if len(wc.writes[0]) != 7+len("hello-world") {
		t.Fatalf("unexpected coalesced frame length: %d", len(wc.writes[0]))
	}

	// 2. Concurrent writeStreamFrame race & corruption test
	srvConn, cliConn := net.Pipe()
	defer srvConn.Close()
	defer cliConn.Close()

	ls := &liveSession{
		jti:       "concurrent_write_jti",
		curStream: srvConn,
	}
	const numGoroutines = 8
	const framesPerG = 25
	expectedTotal := numGoroutines * framesPerG

	readDone := make(chan error, 1)
	go func() {
		for i := 0; i < expectedTotal; i++ {
			ft, payload, err := readFrame(cliConn)
			if err != nil {
				readDone <- fmt.Errorf("frame %d read error: %w", i, err)
				return
			}
			if ft != grant.FrameTypeData || !strings.HasPrefix(string(payload), "MSG:") {
				readDone <- fmt.Errorf("frame %d corrupted: ft=%d payload=%q", i, ft, string(payload))
				return
			}
		}
		readDone <- nil
	}()

	var wg sync.WaitGroup
	for g := 0; g < numGoroutines; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < framesPerG; j++ {
				payload := fmt.Sprintf("MSG:%d:%d:%s", id, j, strings.Repeat("x", 128))
				if err := ls.writeStreamFrame(grant.FrameTypeData, []byte(payload)); err != nil {
					t.Errorf("writeStreamFrame failed: %v", err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	if err := <-readDone; err != nil {
		t.Fatal(err)
	}

	// 3. handleReconnect MUST reject immediately when reconnectHold <= 0 without closing oldStream!
	oldSrv, oldCli := net.Pipe()
	defer oldSrv.Close()
	defer oldCli.Close()

	rawGrant, _ := json.Marshal(grant.GrantPayload{JTI: "sess_no_reconnect"})
	digestB64, _, _ := grant.DigestB64URL(rawGrant)
	proof := grant.ApproverProof{Mode: "byo_ed25519", SignatureB64: "sig"}
	proofBytes, _ := json.Marshal(proof)

	rt := &Runtime{
		reconnectHold: 0,
		activeSessions: map[string]*liveSession{
			"sess_no_reconnect": {
				jti:         "sess_no_reconnect",
				isGuac:      true,
				grantDigest: digestB64,
				proofHash:   sha256Sum(proofBytes),
				curStream:   oldSrv,
				attachCh:    make(chan net.Conn, 1),
				killCh:      make(chan struct{}),
			},
		},
		revokedJTIs: make(map[string]time.Time),
	}

	recSrv, recCli := net.Pipe()
	defer recSrv.Close()
	defer recCli.Close()
	go func() { _, _, _ = readFrame(recCli) }()

	ok := rt.handleReconnect(recSrv, grant.SessionInit{
		GrantRaw:      rawGrant,
		ApproverProof: proof,
		Reconnect:     true,
	})
	if ok {
		t.Fatal("expected handleReconnect to reject when reconnectHold <= 0")
	}
	// Verify oldSrv is STILL OPEN by writing a byte through it!
	writeErrCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 4)
		_, rerr := oldCli.Read(buf)
		writeErrCh <- rerr
	}()
	if _, werr := oldSrv.Write([]byte("ping")); werr != nil {
		t.Fatalf("handleReconnect closed active oldStream when reconnectHold <= 0: %v", werr)
	}
	if rerr := <-writeErrCh; rerr != nil {
		t.Fatalf("oldStream read failed: %v", rerr)
	}
}

func sha256Sum(b []byte) [32]byte {
	var out [32]byte
	h := crypto.SHA256.New()
	_, _ = h.Write(b)
	copy(out[:], h.Sum(nil))
	return out
}

func TestP18_ManagedS3RetryDLQAndTypescriptCleanup(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Subtest A: 2 transient 503s followed by 200 OK -> succeeds AND removes .guac, .sha256.json, and .typescript!
	t.Run("retries_transient_503_and_cleans_typescript", func(t *testing.T) {
		var putAttempts atomic.Int32
		var lastChecksum string
		s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPut {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			body, _ := io.ReadAll(r.Body)
			if string(body) != "4.size,1.0,3.800,3.600;" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			lastChecksum = r.Header.Get("x-amz-checksum-sha256")
			n := putAttempts.Add(1)
			if n < 3 {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte("SlowDown"))
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer s3Srv.Close()

		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]string{
				"bucket":  "managed-worm-bucket",
				"key":     "sessions/org_a/jti_retry_ok.guac",
				"put_url": s3Srv.URL + "/upload",
			})
		}))
		defer apiSrv.Close()

		recDir := t.TempDir()
		jti := "jti_retry_ok"
		_ = os.WriteFile(filepath.Join(recDir, jti+".guac"), []byte("4.size,1.0,3.800,3.600;"), 0o600)
		_ = os.WriteFile(filepath.Join(recDir, jti+".sha256.json"), []byte(`{"sha256":"abc"}`), 0o600)
		_ = os.WriteFile(filepath.Join(recDir, jti+".typescript"), []byte("[0ms] whoami\n"), 0o600)

		rt := &Runtime{
			recordingsDir:       recDir,
			apiBaseURL:          apiSrv.URL,
			clientCertPEM:       func() []byte { return []byte("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----") },
			clientSigner:        func() crypto.Signer { return priv },
			managedS3Client:     s3Srv.Client(),
			managedS3RetryDelay: 5 * time.Millisecond,
			allowTestS3PutURL:   true,
		}
		bucket, key := rt.uploadArtifactsToS3(&grant.GrantPayload{JTI: jti, OrgID: "org_a"}, false)
		if bucket != "managed-worm-bucket" || key != "sessions/org_a/jti_retry_ok.guac" {
			t.Fatalf("expected upload success after retries, got bucket=%q key=%q", bucket, key)
		}
		if putAttempts.Load() != 3 {
			t.Fatalf("expected 3 PUT attempts, got %d", putAttempts.Load())
		}
		if lastChecksum == "" {
			t.Fatal("expected x-amz-checksum-sha256 header on PUT")
		}
		for _, ext := range []string{".guac", ".sha256.json", ".typescript"} {
			if _, err := os.Stat(filepath.Join(recDir, jti+ext)); !os.IsNotExist(err) {
				t.Fatalf("expected %s%s to be cleaned up from tmpfs after Managed S3 upload", jti, ext)
			}
		}
	})

	// Subtest B: All 3 attempts fail -> writes .guac.upload-failed.json DLQ AND cleans up .guac & .typescript!
	t.Run("writes_dlq_and_cleans_tmpfs_after_retries_exhausted", func(t *testing.T) {
		var putAttempts atomic.Int32
		s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			putAttempts.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("InternalError"))
		}))
		defer s3Srv.Close()

		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]string{
				"bucket":  "managed-worm-bucket",
				"key":     "sessions/org_a/jti_retry_fail.guac",
				"put_url": s3Srv.URL + "/upload",
			})
		}))
		defer apiSrv.Close()

		recDir := t.TempDir()
		jti := "jti_retry_fail"
		_ = os.WriteFile(filepath.Join(recDir, jti+".guac"), []byte("4.size,1.0,3.800,3.600;"), 0o600)
		_ = os.WriteFile(filepath.Join(recDir, jti+".typescript"), []byte("[0ms] whoami\n"), 0o600)

		rt := &Runtime{
			recordingsDir:       recDir,
			apiBaseURL:          apiSrv.URL,
			clientCertPEM:       func() []byte { return []byte("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----") },
			clientSigner:        func() crypto.Signer { return priv },
			managedS3Client:     s3Srv.Client(),
			managedS3RetryDelay: 5 * time.Millisecond,
			allowTestS3PutURL:   true,
		}
		bucket, key := rt.uploadArtifactsToS3(&grant.GrantPayload{JTI: jti, OrgID: "org_a"}, false)
		if bucket != "" || key != "" {
			t.Fatalf("expected empty bucket/key on failure, got %q %q", bucket, key)
		}
		if putAttempts.Load() != 3 {
			t.Fatalf("expected 3 PUT retry attempts, got %d", putAttempts.Load())
		}
		dlqData, err := os.ReadFile(filepath.Join(recDir, jti+".guac.upload-failed.json"))
		if err != nil || !strings.Contains(string(dlqData), "InternalError") {
			t.Fatalf("expected DLQ metadata file with InternalError, err=%v data=%q", err, string(dlqData))
		}
		for _, ext := range []string{".guac", ".typescript"} {
			if _, err := os.Stat(filepath.Join(recDir, jti+ext)); !os.IsNotExist(err) {
				t.Fatalf("expected %s%s to be cleaned up after failure to avoid tmpfs exhaustion", jti, ext)
			}
		}
	})
}

type deadlineTrackingConn struct {
	net.Conn
	mu        sync.Mutex
	deadlines []time.Time
}

func (c *deadlineTrackingConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadlines = append(c.deadlines, t)
	c.mu.Unlock()
	return c.Conn.SetReadDeadline(t)
}

func TestP19_StreamInitReadDeadlineAndVaultFetchTimeout(t *testing.T) {
	srvRaw, cliConn := net.Pipe()
	defer cliConn.Close()
	tracked := &deadlineTrackingConn{Conn: srvRaw}

	rt := &Runtime{
		activeSessions: make(map[string]*liveSession),
		revokedJTIs:    make(map[string]time.Time),
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		rt.handleStream(tracked)
	}()

	// Send an innocuous revoke frame so handleStream completes cleanly.
	_ = writeFrame(cliConn, grant.FrameTypeRevoke, []byte("jti_deadline_check"))
	<-done

	tracked.mu.Lock()
	dls := append([]time.Time(nil), tracked.deadlines...)
	tracked.mu.Unlock()
	if len(dls) < 2 || dls[0].IsZero() || !dls[1].IsZero() {
		t.Fatalf("expected non-zero read deadline before init readFrame and zero clear after, got %v", dls)
	}

	// Verify fetchCredential sets a bounded context deadline (~15s).
	var gotDeadline bool
	var remaining time.Duration
	rt.vaultRouter = &vault.Router{
		Providers: map[string]vault.Provider{
			"mock-vault": &stubVaultProvider{fn: func(ctx context.Context, _ string) (*vault.TargetCredential, error) {
				dl, ok := ctx.Deadline()
				gotDeadline = ok
				remaining = time.Until(dl)
				return nil, errors.New("expected_test_err")
			}},
		},
	}
	_, _ = rt.fetchCredential("mock-vault://timedgate/x")
	if !gotDeadline || remaining <= 0 || remaining > 20*time.Second {
		t.Fatalf("expected ~15s vault fetch timeout deadline, got ok=%v remaining=%s", gotDeadline, remaining)
	}
}

func TestP110_PerformGuacdHandshakeEncodesBytesAndZeroizes(t *testing.T) {
	srvConn, cliConn := net.Pipe()
	defer srvConn.Close()
	defer cliConn.Close()

	gotConnect := make(chan []string, 1)
	go func() {
		r := bufio.NewReader(srvConn)
		_, _ = readGuacInstruction(r) // select
		_, _ = srvConn.Write(encodeGuac("args", "VERSION_1_5_0", "hostname", "port", "username", "password", "private-key", "passphrase"))
		for i := 0; i < 4; i++ {
			_, _ = readGuacInstruction(r) // size, audio, video, image
		}
		connectRaw, err := readGuacInstruction(r)
		if err == nil {
			elems, _ := parseGuacElements(connectRaw)
			gotConnect <- elems
		}
		_, _ = srvConn.Write(encodeGuac("ready", "$sess1"))
	}()

	cred := &vault.TargetCredential{
		Username:   []byte("ubuntu"),
		Password:   []byte("p@ss-é-secret"),
		PrivateKey: []byte("KEY-BYTES"),
		Passphrase: []byte("PASS-BYTES"),
	}
	rt := &Runtime{bridgeHost: "connector", tsDir: "/var/run/guac-ts"}
	err := rt.performGuacdHandshake(cliConn, bufio.NewReader(cliConn), &grant.GrantPayload{
		JTI:      "jti_hs_1",
		Protocol: "ssh",
	}, cred, 42222, grant.SessionInit{Width: 1280, Height: 720, DPI: 96})
	if err != nil {
		t.Fatalf("performGuacdHandshake failed: %v", err)
	}
	elems := <-gotConnect
	if len(elems) < 8 || elems[0] != "connect" || elems[5] != "p@ss-é-secret" || elems[6] != "KEY-BYTES" || elems[7] != "PASS-BYTES" {
		t.Fatalf("unexpected guacd connect args: %v", elems)
	}
	cred.Zeroize()
	if cred.Password != nil || cred.PrivateKey != nil || cred.Passphrase != nil {
		t.Fatal("expected cred.Zeroize to clear secret fields")
	}
}

func TestP111_ShadowObserverAtomicIDClosedSessionAndReadOnlyDisconnect(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	shadowPub, shadowPriv, _ := ed25519.GenerateKey(rand.Reader)
	rt := &Runtime{
		verifier: grant.NewVerifier(grant.VerifierConfig{
			OrgID:              "org_alpha",
			PoolID:             "pool_1",
			BYOApproverPubKey:  pub,
			ShadowAttestPubKey: shadowPub,
		}),
		activeSessions: make(map[string]*liveSession),
		revokedJTIs:    make(map[string]time.Time),
	}

	ls := &liveSession{
		jti:    "sess_shadow_hard",
		isGuac: true,
		grantMeta: &grant.GrantPayload{
			JTI:             "sess_shadow_hard",
			OrgID:           "org_alpha",
			ContractorEmail: "c@vendor.io",
			Protocol:        "ssh",
		},
		killCh: make(chan struct{}),
		doneCh: make(chan struct{}),
	}
	rt.activeSessions[ls.jti] = ls

	tok1, err := grant.SignShadowToken(shadowPriv, "org_alpha", ls.jti, "admin@alpha.io", "nonce_sh_1", time.Now().Add(time.Minute).Unix())
	if err != nil {
		t.Fatal(err)
	}
	srv1, cli1 := net.Pipe()
	defer cli1.Close()
	if !rt.handleShadowAttach(srv1, grant.SessionInit{
		StreamMode:      "shadow",
		ShadowTargetJTI: ls.jti,
		ObserverOrgID:   "org_alpha",
		ObserverEmail:   "admin@alpha.io",
		ShadowToken:     tok1,
	}) {
		t.Fatal("expected valid shadow attach")
	}

	// Drain initial sync frame from observer
	_, _, _ = readFrame(cli1)

	// Send forbidden inbound FrameTypeData from read-only shadow observer -> MUST disconnect & evict observer!
	if err := writeFrame(cli1, grant.FrameTypeData, []byte("3.key,2.65,1.1;")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		ls.obsMu.Lock()
		n := len(ls.observers)
		ls.obsMu.Unlock()
		if n == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	ls.obsMu.Lock()
	remaining := len(ls.observers)
	ls.obsMu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected read-only shadow observer sending FrameTypeData to be evicted, still have %d", remaining)
	}

	// After closeAllObservers(), attaching a new observer MUST fail closed!
	ls.closeAllObservers()
	tok2, _ := grant.SignShadowToken(shadowPriv, "org_alpha", ls.jti, "admin@alpha.io", "nonce_sh_2", time.Now().Add(time.Minute).Unix())
	srv2, cli2 := net.Pipe()
	defer cli2.Close()
	go func() { _, _, _ = readFrame(cli2) }()
	if rt.handleShadowAttach(srv2, grant.SessionInit{
		StreamMode:      "shadow",
		ShadowTargetJTI: ls.jti,
		ObserverOrgID:   "org_alpha",
		ObserverEmail:   "admin@alpha.io",
		ShadowToken:     tok2,
	}) {
		t.Fatal("expected shadow attach to closed session to fail closed")
	}
	_ = srv2.Close()
}

func TestP112_ProductionGuardDevVaultAndTmpJTIStore(t *testing.T) {
	// Under default (!dev) build tags, TG_DEV_VAULT_FALLBACK=1 MUST fail closed!
	t.Setenv("TG_DEV_VAULT_FALLBACK", "1")
	providers := map[string]vault.Provider{}
	if err := registerDevVaultFallback(providers, "localhost:8443"); err == nil {
		t.Fatal("expected registerDevVaultFallback to fail closed in production (!dev) build")
	}
	if len(providers) != 0 {
		t.Fatalf("expected zero providers registered in !dev build, got %v", providers)
	}

	// Unconditional fail-closed on /tmp JTI store paths unless explicitly allowed.
	for _, bad := range []string{"/tmp/timedgate_jtis.json", "/tmp", "/var/tmp/jtis.json", "/tmp/sub/../jtis.json"} {
		if err := validateJTIStorePath(bad, false); err == nil {
			t.Fatalf("expected validateJTIStorePath(%q, false) to fail closed", bad)
		}
		if err := validateJTIStorePath(bad, true); err != nil {
			t.Fatalf("expected validateJTIStorePath(%q, true) to succeed when TG_ALLOW_EPHEMERAL_JTI=1, got %v", bad, err)
		}
	}
	for _, good := range []string{"/var/lib/timedgate/jtis.json", "/run/timedgate/jtis.json", "/tmp_persistent/jtis.json"} {
		if err := validateJTIStorePath(good, false); err != nil {
			t.Fatalf("expected validateJTIStorePath(%q, false) to pass, got %v", good, err)
		}
	}
}

func TestP22_PostgresAuditLogHeadroomAndSanitization(t *testing.T) {
	var sqlLog bytes.Buffer
	filler := strings.Repeat("A", 1000)
	for i := 0; i < 220; i++ {
		appendPostgresAuditLine(&sqlLog, int64(i), "SELECT '"+filler+"'", false, false)
	}
	if sqlLog.Len() > pgAuditSoftCapBytes {
		t.Fatalf("normal EXEC queries exceeded 192KiB soft cap: %d", sqlLog.Len())
	}
	if sqlLog.Len() < 180*1024 {
		t.Fatalf("expected normal queries to fill near 192KiB soft cap, got %d", sqlLog.Len())
	}
	// Pack normal queries right up to the 192KiB soft cap
	for appendPostgresAuditLine(&sqlLog, 900, "SELECT 1", false, false) {
	}
	if sqlLog.Len() > pgAuditSoftCapBytes {
		t.Fatalf("normal EXEC queries exceeded 192KiB soft cap: %d", sqlLog.Len())
	}
	// Normal query must now be dropped at the 192KiB soft cap
	if appendPostgresAuditLine(&sqlLog, 999, "SELECT 'normal_overflow'", false, false) {
		t.Fatal("expected normal query past 192KiB soft cap to be rejected")
	}
	// Blocked & critical queries MUST still fit into the reserved 192..256 KiB headroom!
	if !appendPostgresAuditLine(&sqlLog, 1000, "DROP TABLE\r\nusers\x00\x1b[31m;\x07\x7f", true, true) {
		t.Fatal("expected blocked/critical query to be recorded in reserved 64KiB headroom")
	}
	got := sqlLog.String()
	if !strings.Contains(got, "[1000ms] [BLOCKED_READONLY] DROP TABLE  users[31m;\n") {
		t.Fatalf("expected sanitized blocked/critical SQL line in headroom, tail=%q", got[len(got)-120:])
	}
	if strings.ContainsAny(got, "\r\x00\x1b\x07\x7f") {
		t.Fatal("audit SQL log still contained forbidden control characters")
	}
}

func TestP25_ReadGuacInstructionStripANSIValidAWSURLAndMultiStreamExtend(t *testing.T) {
	// 1. readGuacInstruction bounded length header
	hugeNoDot := bufio.NewReader(strings.NewReader(strings.Repeat("9", 1024) + ".x;"))
	if _, err := readGuacInstruction(hugeNoDot); err == nil {
		t.Fatal("expected readGuacInstruction to reject >12-byte length header without '.'")
	}
	if hugeNoDot.Buffered() < 1000 {
		t.Fatalf("readGuacInstruction consumed too many bytes before rejecting header: buffered=%d", hugeNoDot.Buffered())
	}
	if _, err := readGuacInstruction(bufio.NewReader(strings.NewReader("3a.foo;"))); err == nil {
		t.Fatal("expected readGuacInstruction to reject non-digit length header")
	}
	validInstr, err := readGuacInstruction(bufio.NewReader(strings.NewReader("4.name,5.café!;")))
	if err != nil || string(validInstr) != "4.name,5.café!;" {
		t.Fatalf("expected valid UTF-8 guac instruction, err=%v got=%q", err, string(validInstr))
	}

	// 2. stripANSI hardening (2-byte/3-byte ESC, DCS/APC, 8-bit CSI, UTF-8 preservation & UTF-8 rune backspace)
	cases := []struct {
		in   string
		want string
	}{
		{"\x1b(B\x1b=sudo\x1b> su", "sudo su"},
		{"\x1bP1$r0m\x1b\\whoami\x1b_app-cmd\x1b\\", "whoami"},
		{"\x9b31mrm -rf /\x9b0m", "rm -rf /"},
		{"\u009b1;31mdanger\u009b0m", "danger"},
		{"café\x08!", "caf!"},
		{"sudo🎉\x7f su", "sudo su"},
		{"▛keep-utf8-0x9b-byte", "▛keep-utf8-0x9b-byte"},
	}
	for _, tc := range cases {
		got := stripANSI(tc.in)
		if got != tc.want {
			t.Fatalf("stripANSI(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if !utf8.ValidString(got) {
			t.Fatalf("stripANSI(%q) produced invalid UTF-8: %q", tc.in, got)
		}
	}

	// 3. isValidAWSManagedS3PutURL strict regex
	validURLs := []string{
		"https://timedgate-recordings-prod.s3.us-east-1.amazonaws.com/sessions/org/jti.guac?X-Amz-Signature=abc",
		"https://tg-worm-01.s3-us-west-2.amazonaws.com/a/b.guac",
		"https://my.bucket.name.s3.amazonaws.com/key",
	}
	for _, u := range validURLs {
		if !isValidAWSManagedS3PutURL(u) {
			t.Fatalf("expected valid AWS S3 URL to pass: %s", u)
		}
	}
	badURLs := []string{
		"https://mybucket.s3.evil.execute-api.us-east-1.amazonaws.com/key",
		"https://s3.us-east-1.amazonaws.com/bucket/key",
		"https://my..bucket.s3.us-east-1.amazonaws.com/key",
		"https://-badbucket.s3.us-east-1.amazonaws.com/key",
		"https://badbucket-.s3.us-east-1.amazonaws.com/key",
		"http://mybucket.s3.us-east-1.amazonaws.com/key",
		"https://mybucket.s3.us-east-1.amazonaws.com:8443/key",
		"https://169.254.169.254/latest/meta-data/",
	}
	for _, u := range badURLs {
		if isValidAWSManagedS3PutURL(u) {
			t.Fatalf("expected unsafe S3 URL to be rejected: %s", u)
		}
	}

	// 4. Multi-stream ExtensionGrant fan-out
	var extMain, extS1, extS2, extOther atomic.Int64
	rt := &Runtime{
		activeSessions: map[string]*liveSession{
			"jti_multi":     {jti: "jti_multi", extendTTL: func(e time.Time) { extMain.Store(e.Unix()) }},
			"jti_multi_s_1": {jti: "jti_multi_s_1", extendTTL: func(e time.Time) { extS1.Store(e.Unix()) }},
			"jti_multi_s_2": {jti: "jti_multi_s_2", extendTTL: func(e time.Time) { extS2.Store(e.Unix()) }},
			"jti_other":     {jti: "jti_other", extendTTL: func(e time.Time) { extOther.Store(e.Unix()) }},
		},
	}
	newExp := time.Now().Add(30 * time.Minute).UTC()
	count := rt.extendSessionsForJTI("jti_multi", newExp)
	if count != 3 {
		t.Fatalf("expected 3 streams extended, got %d", count)
	}
	if extMain.Load() != newExp.Unix() || extS1.Load() != newExp.Unix() || extS2.Load() != newExp.Unix() {
		t.Fatalf("expected all jti_multi* streams extended to %d, got main=%d s1=%d s2=%d", newExp.Unix(), extMain.Load(), extS1.Load(), extS2.Load())
	}
	if extOther.Load() != 0 {
		t.Fatalf("unrelated session jti_other must NOT be extended, got %d", extOther.Load())
	}
}

func mustParseCIDRs(t *testing.T, raw string) []*net.IPNet {
	t.Helper()
	cidrs, err := grant.ParseCIDRs(raw)
	if err != nil {
		t.Fatal(err)
	}
	return cidrs
}
