package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/timedgate/timedgate/pkg/e2ee"
	"github.com/timedgate/timedgate/pkg/grant"
)

func genTestSSHPubKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return sshPub
}

func buildTestPGStartup() []byte {
	payload := []byte("user\x00timedgate\x00database\x00postgres\x00\x00")
	pkt := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint32(pkt[0:4], uint32(len(pkt)))
	binary.BigEndian.PutUint32(pkt[4:8], 196608)
	copy(pkt[8:], payload)
	return pkt
}

func buildTestPGPwMsg(pw string) []byte {
	body := append([]byte(pw), 0)
	pkt := make([]byte, 5+len(body))
	pkt[0] = 'p'
	binary.BigEndian.PutUint32(pkt[1:5], uint32(4+len(body)))
	copy(pkt[5:], body)
	return pkt
}

// [P0-3] Endpoint URL scheme/host/userinfo/query validation + PoolID UUID + WSS ticket scrubbing
func TestValidateEndpointURLAndRelayDialSanitization(t *testing.T) {
	validCases := []struct {
		raw, prod, local string
	}{
		{"https://api.timedgate.com", "https", "http"},
		{"http://127.0.0.1:8080", "https", "http"},
		{"http://localhost:8080", "https", "http"},
		{"http://[::1]:8080", "https", "http"},
		{"wss://wss-east.timedgate.com", "wss", "ws"},
		{"ws://127.0.0.1:9000", "wss", "ws"},
		{"ws://localhost:9000", "wss", "ws"},
		{"ws://[::1]:9000", "wss", "ws"},
	}
	for _, tc := range validCases {
		if err := validateEndpointURL(tc.raw, tc.prod, tc.local); err != nil {
			t.Errorf("expected valid endpoint %q, got err=%v", tc.raw, err)
		}
	}

	invalidCases := []struct {
		raw, prod, local string
	}{
		{"http://api.timedgate.com", "https", "http"},               // cleartext non-loopback
		{"ws://wss-east.timedgate.com", "wss", "ws"},                // cleartext non-loopback
		{"ftp://api.timedgate.com", "https", "http"},                // wrong scheme
		{"https://user:pass@api.timedgate.com", "https", "http"},    // embedded userinfo
		{"https://api.timedgate.com?foo=bar", "https", "http"},      // query params
		{"https://api.timedgate.com#frag", "https", "http"},         // fragment
		{"wss://wss.timedgate.com?ticket=abc", "wss", "ws"},         // query params
		{"", "https", "http"},                                       // empty
		{"https://", "https", "http"},                               // missing host
		{"http://127.0.0.1.evil.com", "https", "http"},              // spoofed loopback suffix
	}
	for _, tc := range invalidCases {
		if err := validateEndpointURL(tc.raw, tc.prod, tc.local); err == nil {
			t.Errorf("expected invalid endpoint %q to fail validation", tc.raw)
		}
	}

	// Non-UUID pool_id must be rejected before dialing Relay
	badPoolSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"pool_id":    "../../evil",
			"wss_ticket": "super_secret_ticket_12345",
		})
	}))
	defer badPoolSrv.Close()
	_, _, err := openRawRelayStream(cliConfig{
		APIURL:      badPoolSrv.URL,
		RelayWSSURL: "ws://127.0.0.1:1",
		Token:       "tg_pat_test",
	}, "11111111-2222-3333-4444-555555555555", "cli_ssh")
	if err == nil || !strings.Contains(err.Error(), "invalid pool_id") {
		t.Fatalf("expected invalid pool_id error, got %v", err)
	}

	// Dial failure error must NEVER leak wss_ticket or ?ticket=...
	dialErrSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"pool_id":    "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
			"wss_ticket": "SECRET_TICKET_VALUE_99999",
		})
	}))
	defer dialErrSrv.Close()
	// Listen and immediately close to get an unused loopback port
	tmpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	unusedAddr := tmpLn.Addr().String()
	_ = tmpLn.Close()

	_, _, err = openRawRelayStream(cliConfig{
		APIURL:      dialErrSrv.URL,
		RelayWSSURL: "ws://" + unusedAddr,
		Token:       "tg_pat_test",
	}, "11111111-2222-3333-4444-555555555555", "cli_ssh")
	if err == nil {
		t.Fatal("expected dial error against closed port")
	}
	if strings.Contains(err.Error(), "SECRET_TICKET_VALUE_99999") || strings.Contains(err.Error(), "?ticket=") {
		t.Fatalf("WSS dial error leaked ticket: %v", err)
	}
	sanitized := sanitizeRelayDialError(errors.New("dial ws://127.0.0.1/ws/abc?ticket=tok_secret_123 failed"), "tok_secret_123")
	if strings.Contains(sanitized, "tok_secret_123") {
		t.Fatalf("sanitizeRelayDialError leaked ticket: %q", sanitized)
	}
}

// [P0-4] Strict SSH Host Key Pinning + Atomic 0600 TOFU Verification
func TestSSHHostKeyPinningAndTOFU(t *testing.T) {
	dir := t.TempDir()
	khPath := filepath.Join(dir, "known_hosts.json")
	t.Setenv("TG_KNOWN_HOSTS_FILE", khPath)

	keyA := genTestSSHPubKey(t)
	keyB := genTestSSHPubKey(t)
	fpA := ssh.FingerprintSHA256(keyA)

	// 1. Explicit pinned fingerprint: match succeeds, mismatch fails closed
	cbPin, err := buildSSHHostKeyCallback("pool-1", "target-1", fpA, io.Discard)
	if err != nil {
		t.Fatalf("buildSSHHostKeyCallback pinned: %v", err)
	}
	if err := cbPin("target-1", nil, keyA); err != nil {
		t.Fatalf("expected matching pinned key to succeed, got %v", err)
	}
	if err := cbPin("target-1", nil, keyB); err == nil || !strings.Contains(err.Error(), "MITM") {
		t.Fatalf("expected mismatched pinned key to fail closed with MITM error, got %v", err)
	}

	// 2. TOFU mode: first connect pins atomically (0600), second connect accepts same key, changed key fails closed!
	var notice bytes.Buffer
	cbTOFU, err := buildSSHHostKeyCallback("pool-1", "target-2", "", &notice)
	if err != nil {
		t.Fatalf("buildSSHHostKeyCallback TOFU: %v", err)
	}
	if err := cbTOFU("target-2", nil, keyA); err != nil {
		t.Fatalf("TOFU first connect failed: %v", err)
	}
	if !strings.Contains(notice.String(), fpA) {
		t.Fatalf("expected TOFU notice to display pinned fingerprint %s, got %q", fpA, notice.String())
	}
	fi, err := os.Stat(khPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected known_hosts.json 0600 permissions, got %v (err=%v)", fi.Mode().Perm(), err)
	}
	if err := cbTOFU("target-2", nil, keyA); err != nil {
		t.Fatalf("TOFU repeat connect with same key failed: %v", err)
	}
	if err := cbTOFU("target-2", nil, keyB); err == nil || !strings.Contains(err.Error(), "CHANGED") {
		t.Fatalf("expected TOFU to reject changed host key, got %v", err)
	}

	// 3. Corrupt known_hosts.json must fail closed
	if err := os.WriteFile(khPath, []byte("{corrupt-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cbTOFU("target-2", nil, keyA); err == nil {
		t.Fatal("expected corrupt known_hosts.json to fail closed")
	}
}

// [P2-3] Cross-process advisory lock + concurrent TOFU writes must never drop entries
func TestSSHHostKeyTOFUConcurrentWrites(t *testing.T) {
	dir := t.TempDir()
	khPath := filepath.Join(dir, "known_hosts.json")
	t.Setenv("TG_KNOWN_HOSTS_FILE", khPath)

	const numTargets = 16
	keys := make([]ssh.PublicKey, numTargets)
	wantFPs := make(map[string]string, numTargets)
	for i := 0; i < numTargets; i++ {
		keys[i] = genTestSSHPubKey(t)
		targetID := fmt.Sprintf("target-%02d", i)
		wantFPs["pool-conc:"+targetID] = normalizeSSHFingerprint(ssh.FingerprintSHA256(keys[i]))
	}

	var wg sync.WaitGroup
	errCh := make(chan error, numTargets)
	for i := 0; i < numTargets; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			targetID := fmt.Sprintf("target-%02d", idx)
			cb, err := buildSSHHostKeyCallback("pool-conc", targetID, "", io.Discard)
			if err != nil {
				errCh <- err
				return
			}
			if err := cb(targetID, nil, keys[idx]); err != nil {
				errCh <- err
				return
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent TOFU write failed: %v", err)
	}

	hosts, err := loadKnownHosts(khPath)
	if err != nil {
		t.Fatalf("loadKnownHosts after concurrent writes: %v", err)
	}
	if len(hosts) != numTargets {
		t.Fatalf("expected %d TOFU entries without lost writes, got %d (%v)", numTargets, len(hosts), hosts)
	}
	for k, want := range wantFPs {
		if got := hosts[k]; got != want {
			t.Fatalf("entry %s mismatch: got %q want %q", k, got, want)
		}
	}

	if runtime.GOOS != "windows" {
		lockPath := khPath + ".lock"
		fi, err := os.Stat(lockPath)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 lock file %s, got mode=%v err=%v", lockPath, fi.Mode().Perm(), err)
		}

		// Verify true OS-level flock mutual exclusion across independent open FDs
		unlock1, err := lockKnownHostsFile(lockPath)
		if err != nil {
			t.Fatalf("acquire lock1: %v", err)
		}
		acquired2 := make(chan struct{})
		lock2Err := make(chan error, 1)
		go func() {
			unlock2, lerr := lockKnownHostsFile(lockPath)
			if lerr != nil {
				lock2Err <- lerr
				return
			}
			close(acquired2)
			unlock2()
		}()
		select {
		case <-acquired2:
			unlock1()
			t.Fatal("second flock acquired while first flock was still held")
		case err := <-lock2Err:
			unlock1()
			t.Fatalf("lock2 returned unexpected error: %v", err)
		case <-time.After(80 * time.Millisecond):
			// Expected: lock2 is blocked waiting for lock1
		}
		unlock1()
		select {
		case <-acquired2:
		case err := <-lock2Err:
			t.Fatalf("lock2 failed after lock1 released: %v", err)
		case <-time.After(2 * time.Second):
			t.Fatal("lock2 did not acquire promptly after lock1 released")
		}
	}
}

// [P1-1] tg db active client tracking, max concurrency cap, and immediate teardown on closeAll()
func TestDBConnTrackerAndServeTeardown(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tracker := newDBConnTracker(ln, 2)
	const secret = "tg_local_test_secret_123"

	relayOpened := make(chan struct{}, 4)
	doneServe := make(chan struct{})
	go func() {
		defer close(doneServe)
		serveLocalDBListener(ln, tracker, secret, func() (io.ReadWriteCloser, *launchBundle, error) {
			// Create a blocking pipe simulating a long-lived upstream PG session
			a, b := net.Pipe()
			go func() {
				// Drain startup packet so Write succeeds, then hold open until closed
				buf := make([]byte, 512)
				for {
					if _, rerr := b.Read(buf); rerr != nil {
						_ = b.Close()
						return
					}
				}
			}()
			relayOpened <- struct{}{}
			return a, &launchBundle{GrantCanonical: `{"exp": 4102444800}`}, nil
		}, nil)
	}()

	dialAndAuth := func() net.Conn {
		c, derr := net.Dial("tcp", ln.Addr().String())
		if derr != nil {
			t.Fatalf("dial local db: %v", derr)
		}
		_, _ = c.Write(buildTestPGStartup())
		var authHdr [9]byte
		if _, rerr := io.ReadFull(c, authHdr[:]); rerr != nil {
			t.Fatalf("read auth req: %v", rerr)
		}
		_, _ = c.Write(buildTestPGPwMsg(secret))
		return c
	}

	c1 := dialAndAuth()
	defer c1.Close()
	<-relayOpened

	c2 := dialAndAuth()
	defer c2.Close()
	<-relayOpened

	// 3rd concurrent connection exceeds maxConns=2 and must be rejected with PG Fatal!
	c3, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	_ = c3.SetReadDeadline(time.Now().Add(2 * time.Second))
	rawErr, _ := io.ReadAll(io.LimitReader(c3, 512))
	if len(rawErr) == 0 || rawErr[0] != 'E' || !strings.Contains(string(rawErr), "53300") {
		t.Fatalf("expected PG fatal 53300 when exceeding maxLocalDBConns, got %q", string(rawErr))
	}

	// Trigger Grant TTL / signal teardown -> active c1 & c2 MUST be closed and serveLocalDBListener MUST return promptly!
	tracker.closeAll()
	select {
	case <-doneServe:
	case <-time.After(3 * time.Second):
		t.Fatal("serveLocalDBListener hung after tracker.closeAll() — active client connection leak!")
	}
}

// [P1-2] & [P2-3] wsNetConn race-free deadlines, Pong refresh, TGERR handling, and non-TGERR TextMessage drop
func TestWSNetConnDeadlinesAndTextFrameFiltering(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		// Send an unexpected non-TGERR text frame (must be dropped, NOT injected into binary stream!)
		_ = ws.WriteMessage(websocket.TextMessage, []byte("unexpected-control-noise"))
		// Send a valid binary payload
		_ = ws.WriteMessage(websocket.BinaryMessage, []byte("SSH-2.0-OpenSSH"))
		// Send a TGERR frame
		_ = ws.WriteMessage(websocket.TextMessage, []byte(`TGERR:{"code":"GRANT_REVOKED","title":"Revoked","detail":"Admin revoked","remediation":"Request new grant"}`))
		time.Sleep(100 * time.Millisecond)
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	ws, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn := newWSNetConn(ws)
	defer conn.Close()

	// Concurrent SetReadDeadline / SetWriteDeadline calls to exercise -race safety
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		}
	}()

	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("expected binary frame, got err=%v", err)
	}
	if string(buf[:n]) != "SSH-2.0-OpenSSH" {
		t.Fatalf("expected strictly binary payload (text frame dropped), got %q", string(buf[:n]))
	}
	_, err = conn.Read(buf)
	if err == nil || !strings.Contains(err.Error(), "GRANT_REVOKED") {
		t.Fatalf("expected TGERR error on second read, got %v", err)
	}
	wg.Wait()
}

// [P1-3] authenticateLocalPGClient must NOT lose pipelined bytes sent immediately after PasswordMessage
func TestAuthenticateLocalPGClientPreservesPipelinedBytes(t *testing.T) {
	s, c := net.Pipe()
	defer s.Close()
	defer c.Close()

	done := make(chan error, 1)
	go func() {
		pkt, err := authenticateLocalPGClient(s, "tg_local_pipe_secret")
		if err != nil {
			done <- err
			return
		}
		if len(pkt) == 0 {
			done <- errors.New("empty startup packet")
			return
		}
		// Immediately read the pipelined Query packet directly from `s`!
		tail := make([]byte, 12)
		if _, rerr := io.ReadFull(s, tail); rerr != nil {
			done <- rerr
			return
		}
		if string(tail) != "Q_PIPELINED!" {
			done <- errors.New("pipelined bytes corrupted: " + string(tail))
			return
		}
		done <- nil
	}()

	_, _ = c.Write(buildTestPGStartup())
	var authHdr [9]byte
	if _, err := io.ReadFull(c, authHdr[:]); err != nil {
		t.Fatal(err)
	}
	// Send PasswordMessage AND pipelined trailing query bytes in ONE Write call!
	combined := append(buildTestPGPwMsg("tg_local_pipe_secret"), []byte("Q_PIPELINED!")...)
	_, _ = c.Write(combined)

	if err := <-done; err != nil {
		t.Fatalf("pipelined PG bytes lost or corrupted: %v", err)
	}
}

// [P1-4] configPath fail-closed + 0700 dir chmod + atomic 0600 config.json
func TestSaveConfigAtomic0600AndDir0700AndFailClosedConfigPath(t *testing.T) {
	base := t.TempDir()
	subDir := filepath.Join(base, "timedgate")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(subDir, 0o755)
	cfgFile := filepath.Join(subDir, "config.json")
	if err := os.WriteFile(cfgFile, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TG_CONFIG_FILE", cfgFile)
	if err := saveConfig(cliConfig{APIURL: "https://api.timedgate.com", RelayWSSURL: "wss://wss-east.timedgate.com", Token: "tg_pat_secret"}); err != nil {
		t.Fatalf("saveConfig: %v", err)
	}
	dirInfo, err := os.Stat(subDir)
	if err != nil || dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("expected strict 0700 mode on config dir, got %v (err=%v)", dirInfo.Mode().Perm(), err)
	}
	fi, err := os.Stat(cfgFile)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected strict 0600 mode on config.json, got %v (err=%v)", fi.Mode().Perm(), err)
	}

	// Empty TG_CONFIG_FILE + empty HOME must fail closed instead of writing to relative ".config/..."
	t.Setenv("TG_CONFIG_FILE", "")
	t.Setenv("HOME", "")
	if _, err := configPath(); err == nil {
		t.Fatal("expected configPath() to fail closed when HOME is empty")
	}

	// Explicit TG_CONFIG_FILE token must NOT be hijacked by ambient TG_API_KEY or TG_TOKEN in parent shell
	t.Setenv("TG_CONFIG_FILE", cfgFile)
	t.Setenv("TG_API_KEY", "tg_live_ambient_hijack")
	t.Setenv("TG_TOKEN", "tg_pat_ambient_hijack")
	loaded, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig with explicit TG_CONFIG_FILE: %v", err)
	}
	if loaded.Token != "tg_pat_secret" {
		t.Fatalf("expected explicit TG_CONFIG_FILE token to win over ambient env vars, got %q", loaded.Token)
	}
}

// [P1-5] resolveActiveApprovedRequest propagates 401/403, filters protocol & expiry, and extractGrantExpiry
func TestResolveActiveApprovedRequestAuthProtocolAndExpiry(t *testing.T) {
	// 1. 401 Unauthorized must NOT be swallowed even for a valid UUID!
	unauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{"code": "UNAUTHORIZED", "message": "Token expired"})
	}))
	defer unauthSrv.Close()
	_, err := resolveActiveApprovedRequest(cliConfig{APIURL: unauthSrv.URL, Token: "tg_pat_bad"}, "11111111-2222-3333-4444-555555555555", "ssh")
	if err == nil || !strings.Contains(err.Error(), "UNAUTHORIZED") {
		t.Fatalf("expected 401 error to propagate for UUID, got %v", err)
	}

	// 2. Protocol filter, expiry filter, and target_id UUID resolution
	const (
		sshTargetUUID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1"
		pgTargetUUID  = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa2"
	)
	futureExp := time.Now().UTC().Add(30 * time.Minute).Format(time.RFC3339)
	pastExp := time.Now().UTC().Add(-5 * time.Minute).Format(time.RFC3339)
	listSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"requests": []map[string]any{
				{
					"id":           "11111111-2222-3333-4444-555555555551",
					"target_id":    sshTargetUUID,
					"target_name":  "prod-bastion-01",
					"protocol":     "ssh",
					"status":       "approved",
					"launch_ready": true,
					"approved_exp": pastExp,
				},
				{
					"id":           "11111111-2222-3333-4444-555555555552",
					"target_id":    sshTargetUUID,
					"target_name":  "prod-bastion-01",
					"protocol":     "ssh",
					"status":       "approved",
					"launch_ready": true,
					"approved_exp": futureExp,
				},
				{
					"id":           "11111111-2222-3333-4444-555555555553",
					"target_id":    pgTargetUUID,
					"target_name":  "prod-db-01",
					"protocol":     "postgres",
					"status":       "approved",
					"launch_ready": true,
					"approved_exp": futureExp,
				},
			},
		})
	}))
	defer listSrv.Close()

	cfg := cliConfig{APIURL: listSrv.URL, Token: "tg_pat_test"}
	// Should skip expired SSH request and select active SSH request by target name
	resolved, err := resolveActiveApprovedRequest(cfg, "prod-bastion-01", "ssh")
	if err != nil || resolved.ID != "11111111-2222-3333-4444-555555555552" {
		t.Fatalf("expected active non-expired SSH request, got err=%v res=%+v", err, resolved)
	}
	// [P2-2] Resolving by target_id UUID must match active approved request (NOT early-return the target UUID as request ID)
	resolvedByTargetUUID, err := resolveActiveApprovedRequest(cfg, sshTargetUUID, "ssh")
	if err != nil || resolvedByTargetUUID.ID != "11111111-2222-3333-4444-555555555552" {
		t.Fatalf("expected target_id UUID to resolve to active SSH request ID, got err=%v res=%+v", err, resolvedByTargetUUID)
	}
	resolvedPGByTargetUUID, err := resolveActiveApprovedRequest(cfg, pgTargetUUID, "postgres")
	if err != nil || resolvedPGByTargetUUID.ID != "11111111-2222-3333-4444-555555555553" {
		t.Fatalf("expected target_id UUID to resolve to active Postgres request ID, got err=%v res=%+v", err, resolvedPGByTargetUUID)
	}
	// Explicit request UUID not on the /v1/requests page still falls back to {ID: q}
	const offPageReqUUID = "99999999-8888-7777-6666-555555555555"
	resolvedOffPage, err := resolveActiveApprovedRequest(cfg, offPageReqUUID, "ssh")
	if err != nil || resolvedOffPage.ID != offPageReqUUID {
		t.Fatalf("expected off-page request UUID fallback, got err=%v res=%+v", err, resolvedOffPage)
	}
	// Asking for postgres on an SSH target must fail
	if _, err := resolveActiveApprovedRequest(cfg, "prod-bastion-01", "postgres"); err == nil {
		t.Fatal("expected postgres lookup on ssh-only target to fail")
	}
	// Explicit expired UUID must fail
	if _, err := resolveActiveApprovedRequest(cfg, "11111111-2222-3333-4444-555555555551", "ssh"); err == nil {
		t.Fatal("expected explicit expired request UUID to be rejected")
	}
	// Fallback exp extraction from GrantCanonical
	exp, ok := extractGrantExpiry("", `{"exp": 1893456000}`)
	if !ok || exp.Unix() != 1893456000 {
		t.Fatalf("extractGrantExpiry fallback failed: ok=%v exp=%v", ok, exp)
	}
}

// [P2-1] apiDo rejects responses > 2 MiB and propagates body read errors
func TestAPIDoOversizedResponseRejected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("a"), maxAPIResponseBytes+16))
	}))
	defer srv.Close()

	err := apiDo(cliConfig{APIURL: srv.URL, Token: "tg_pat_test"}, http.MethodGet, "/v1/targets", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "safety limit") {
		t.Fatalf("expected oversized response error, got %v", err)
	}
}

// [P2-2] resolveLoginToken + 0600 PGPASSFILE + neutral dbname=timedgate
func TestLoginTokenGuardAndPGPassFileAndConnectStrings(t *testing.T) {
	// --token on argv rejected
	if _, err := resolveLoginToken("tg_pat_cli_arg", false, true, strings.NewReader(""), nil); err == nil {
		t.Fatal("expected --token argv to be rejected")
	}
	// non-TTY without --token-stdin rejected (never silently persist TG_TOKEN)
	if _, err := resolveLoginToken("", false, false, strings.NewReader(""), nil); err == nil {
		t.Fatal("expected non-TTY login without --token-stdin to fail")
	}
	// --token-stdin succeeds
	tok, err := resolveLoginToken("", true, false, strings.NewReader("  tg_pat_from_stdin\n"), nil)
	if err != nil || tok != "tg_pat_from_stdin" {
		t.Fatalf("expected --token-stdin to succeed, got tok=%q err=%v", tok, err)
	}

	// Temp PGPASSFILE creation (0600, IPv6 colon escaping, clean removal)
	pgPath, cleanup, err := createTempPGPassFile("::1", 15432, "tg_local_abc123")
	if err != nil {
		t.Fatalf("createTempPGPassFile: %v", err)
	}
	fi, err := os.Stat(pgPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 PGPASSFILE, got %v (err=%v)", fi.Mode().Perm(), err)
	}
	content, err := os.ReadFile(pgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), `\:\:1:15432:*:timedgate:tg_local_abc123`) {
		t.Fatalf("unexpected PGPASSFILE content: %q", string(content))
	}
	cleanup()
	if _, err := os.Stat(pgPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected PGPASSFILE to be removed on cleanup, stat err=%v", err)
	}

	psql4, uri4 := formatDBConnectStrings("/tmp/tg.pgpass", "127.0.0.1", "127.0.0.1", 15432)
	if !strings.Contains(psql4, "PGPASSFILE=") || strings.Contains(psql4, "PGPASSWORD=") {
		t.Fatalf("expected PGPASSFILE without inline PGPASSWORD, got %q", psql4)
	}
	if !strings.Contains(psql4, "dbname=timedgate") || strings.Contains(psql4, "dbname=postgres") {
		t.Fatalf("expected neutral dbname=timedgate, got %q", psql4)
	}
	if !strings.Contains(uri4, "/timedgate?sslmode=disable") || strings.Contains(uri4, "tg_local_") {
		t.Fatalf("expected secret-free neutral URI, got %q", uri4)
	}

	psql6, uri6 := formatDBConnectStrings("/tmp/tg.pgpass", "::1", "[::1]", 15432)
	if !strings.Contains(psql6, "host=::1") || !strings.Contains(psql6, "dbname=timedgate") {
		t.Fatalf("unexpected IPv6 psql command: %q", psql6)
	}
	if !strings.Contains(uri6, "@[::1]:15432/timedgate?sslmode=disable") {
		t.Fatalf("unexpected IPv6 connection URI: %q", uri6)
	}
}

// [P2-3] SSH arg parsing (`tg ssh target --`, remote `--help`, `--host-key-fingerprint`) & `-wait`
func TestCLIArgParsingEdgeCases(t *testing.T) {
	// `tg ssh prod-box --` must NOT execute "--" as a remote command
	tgt, cmd, fp, help, err := parseSSHArgs([]string{"prod-box", "--"})
	if err != nil || help || tgt != "prod-box" || cmd != "" || fp != "" {
		t.Fatalf("unexpected parseSSHArgs(prod-box --): tgt=%q cmd=%q fp=%q help=%v err=%v", tgt, cmd, fp, help, err)
	}
	// `tg ssh prod-box -- ls --help` must pass `ls --help` to remote host (NOT show tg help!)
	tgt, cmd, _, help, err = parseSSHArgs([]string{"prod-box", "--", "ls", "--help"})
	if err != nil || help || tgt != "prod-box" || cmd != "ls --help" {
		t.Fatalf("unexpected parseSSHArgs with remote --help: tgt=%q cmd=%q help=%v err=%v", tgt, cmd, help, err)
	}
	// `--host-key-fingerprint` parsed cleanly
	tgt, cmd, fp, help, err = parseSSHArgs([]string{"--host-key-fingerprint", "SHA256:abc123", "prod-box", "--", "uname", "-a"})
	if err != nil || help || tgt != "prod-box" || cmd != "uname -a" || fp != "SHA256:abc123" {
		t.Fatalf("unexpected parseSSHArgs with fingerprint: tgt=%q cmd=%q fp=%q help=%v err=%v", tgt, cmd, fp, help, err)
	}
	// `tg request -wait prod-box --reason "..."` handles single-dash `-wait`
	pos, flags := parseRequestPositionalAndFlags([]string{"-wait", "prod-box", "--reason", "Incident triage now"})
	if pos != "prod-box" || len(flags) != 3 {
		t.Fatalf("parseRequestPositionalAndFlags failed for -wait: pos=%q flags=%v", pos, flags)
	}
}

func TestDBArgParsingAndVersion(t *testing.T) {
	if tgVersion != "1.4.0" {
		t.Fatalf("expected tgVersion 1.4.0, got %q", tgVersion)
	}
	req, listen, fp, help, err := parseDBArgs([]string{"--host-key-fingerprint", "SHA256:abc123", "prod-db", "--listen", "127.0.0.1:15433"})
	if err != nil || help || req != "prod-db" || listen != "127.0.0.1:15433" || fp != "SHA256:abc123" {
		t.Fatalf("unexpected parseDBArgs result: req=%q listen=%q fp=%q help=%v err=%v", req, listen, fp, help, err)
	}
	req, listen, fp, help, err = parseDBArgs([]string{"prod-db", "--host-key-fingerprint=SHA256:xyz789"})
	if err != nil || help || req != "prod-db" || listen != "127.0.0.1:15432" || fp != "SHA256:xyz789" {
		t.Fatalf("unexpected parseDBArgs(=) result: req=%q listen=%q fp=%q help=%v err=%v", req, listen, fp, help, err)
	}
	_, _, _, help, err = parseDBArgs([]string{"--help"})
	if err != nil || !help {
		t.Fatalf("expected --help to return showHelp=true, got help=%v err=%v", help, err)
	}
	if _, _, _, _, err := parseDBArgs([]string{"--listen", "127.0.0.1:15433"}); err == nil {
		t.Fatal("expected missing target to return error")
	}
}

func TestDBE2EEHandshakeTOFUAndRelayBlindness(t *testing.T) {
	dir := t.TempDir()
	khPath := filepath.Join(dir, "known_hosts.json")
	t.Setenv("TG_KNOWN_HOSTS_FILE", khPath)
	t.Setenv("TG_SSH_HOST_KEY_FINGERPRINT", "")

	_, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer1, err := ssh.NewSignerFromKey(priv1)
	if err != nil {
		t.Fatal(err)
	}
	_, priv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer2, err := ssh.NewSignerFromKey(priv2)
	if err != nil {
		t.Fatal(err)
	}

	const (
		poolID   = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
		reqID    = "11111111-2222-3333-4444-555555555555"
		grantJTI = "jti_pg_e2ee_test_01"
		targetID = "target-pg-prod-01"
	)
	grantCanon := fmt.Sprintf(`{"v":1,"jti":%q,"pool_id":%q,"target_id":%q,"protocol":"postgres","exp":4102444800}`, grantJTI, poolID, targetID)

	var activeSignerMu sync.Mutex
	activeSigner := signer1
	var wireMu sync.Mutex
	var relayWire bytes.Buffer
	var lastInitFlags uint8
	var lastInitMode string

	upgrader := websocket.Upgrader{
		Subprotocols: []string{"timedgate-raw-v1"},
		CheckOrigin:  func(*http.Request) bool { return true },
	}
	relaySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, uerr := upgrader.Upgrade(w, r, nil)
		if uerr != nil {
			return
		}
		defer ws.Close()

		_, initRaw, rerr := ws.ReadMessage()
		if rerr != nil {
			return
		}
		var initMsg grant.SessionInit
		if err := json.Unmarshal(initRaw, &initMsg); err != nil {
			return
		}
		wireMu.Lock()
		lastInitFlags = initMsg.Flags
		lastInitMode = initMsg.StreamMode
		wireMu.Unlock()

		// Bridge WebSocket <-> net.Pipe while recording every post-init binary frame seen by Relay!
		wsSide, connSide := net.Pipe()
		defer wsSide.Close()
		defer connSide.Close()

		go func() {
			for {
				mt, msg, err := ws.ReadMessage()
				if err != nil {
					_ = wsSide.Close()
					return
				}
				if mt != websocket.BinaryMessage {
					continue
				}
				wireMu.Lock()
				relayWire.Write(msg)
				wireMu.Unlock()
				if _, err := wsSide.Write(msg); err != nil {
					return
				}
			}
		}()
		go func() {
			buf := make([]byte, 32*1024)
			for {
				n, err := wsSide.Read(buf)
				if n > 0 {
					wireMu.Lock()
					relayWire.Write(buf[:n])
					wireMu.Unlock()
					if werr := ws.WriteMessage(websocket.BinaryMessage, buf[:n]); werr != nil {
						return
					}
				}
				if err != nil {
					_ = ws.Close()
					return
				}
			}
		}()

		activeSignerMu.Lock()
		curSigner := activeSigner
		activeSignerMu.Unlock()

		encSrv, herr := e2ee.ServerHandshake(connSide, curSigner, grantJTI, poolID, targetID)
		if herr != nil {
			return
		}
		defer encSrv.Close()

		// Echo SQL query back with a secret result
		q := make([]byte, len("SELECT secret_ssn FROM users;"))
		if _, err := io.ReadFull(encSrv, q); err != nil {
			return
		}
		_, _ = encSrv.Write([]byte("RESULT:secret_ssn=999-88-7777"))
	}))
	defer relaySrv.Close()

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"pool_id":         poolID,
			"jti":             grantJTI,
			"stream_id":       grantJTI + "_s_0001",
			"target_name":     "prod-db-01",
			"protocol":        "postgres",
			"grant_canonical": grantCanon,
			"wss_ticket":      "ticket-e2ee-test",
		})
	}))
	defer apiSrv.Close()

	cfg := cliConfig{
		APIURL:      apiSrv.URL,
		RelayWSSURL: "ws" + strings.TrimPrefix(relaySrv.URL, "http"),
		Token:       "tg_pat_test",
	}

	// 1. First connect: TOFU pins signer1, verifies FlagE2EE, encrypts SQL + result end-to-end
	var notice bytes.Buffer
	encCli, _, err := openE2EEDBStream(cfg, reqID, targetID, "", &notice)
	if err != nil {
		t.Fatalf("openE2EEDBStream TOFU first connect failed: %v", err)
	}
	if !strings.Contains(notice.String(), ssh.FingerprintSHA256(signer1.PublicKey())) {
		t.Fatalf("expected TOFU notice with signer1 fingerprint, got %q", notice.String())
	}
	if _, err := encCli.Write([]byte("SELECT secret_ssn FROM users;")); err != nil {
		t.Fatalf("write query over E2EE: %v", err)
	}
	resp := make([]byte, len("RESULT:secret_ssn=999-88-7777"))
	if _, err := io.ReadFull(encCli, resp); err != nil {
		t.Fatalf("read result over E2EE: %v", err)
	}
	_ = encCli.Close()
	if string(resp) != "RESULT:secret_ssn=999-88-7777" {
		t.Fatalf("unexpected decrypted DB response: %q", string(resp))
	}

	wireMu.Lock()
	gotFlags := lastInitFlags
	gotMode := lastInitMode
	wireCopy := append([]byte(nil), relayWire.Bytes()...)
	wireMu.Unlock()
	if gotMode != "cli_postgres" || gotFlags&grant.FlagE2EE == 0 {
		t.Fatalf("expected cli_postgres with FlagE2EE, got mode=%q flags=0x%02x", gotMode, gotFlags)
	}
	for _, secret := range []string{"SELECT secret_ssn FROM users", "secret_ssn", "999-88-7777"} {
		if bytes.Contains(wireCopy, []byte(secret)) {
			t.Fatalf("RELAY BLINDNESS VIOLATION on WebSocket wire: found %q", secret)
		}
	}

	// 2. Repeat connect with same host key succeeds
	encCli2, _, err := openE2EEDBStream(cfg, reqID, targetID, "", io.Discard)
	if err != nil {
		t.Fatalf("repeat E2EE connect with pinned TOFU key failed: %v", err)
	}
	_ = encCli2.Close()

	// 3. Host key rotation / MITM substitution (signer2) MUST fail closed against known_hosts.json!
	activeSignerMu.Lock()
	activeSigner = signer2
	activeSignerMu.Unlock()
	if c, _, err := openE2EEDBStream(cfg, reqID, targetID, "", io.Discard); err == nil {
		_ = c.Close()
		t.Fatal("expected changed Connector host key to fail closed")
	} else if !strings.Contains(err.Error(), "CHANGED") {
		t.Fatalf("expected CHANGED host key error, got %v", err)
	}

	// 4. Explicit --host-key-fingerprint pin: matching signer2 succeeds, mismatched signer1 fails closed!
	encCli3, _, err := openE2EEDBStream(cfg, reqID, targetID, ssh.FingerprintSHA256(signer2.PublicKey()), io.Discard)
	if err != nil {
		t.Fatalf("explicit --host-key-fingerprint pin for signer2 failed: %v", err)
	}
	_ = encCli3.Close()

	if c, _, err := openE2EEDBStream(cfg, reqID, targetID, ssh.FingerprintSHA256(signer1.PublicKey()), io.Discard); err == nil {
		_ = c.Close()
		t.Fatal("expected mismatched --host-key-fingerprint to fail closed")
	} else if !strings.Contains(err.Error(), "MITM") {
		t.Fatalf("expected MITM error on mismatched fingerprint pin, got %v", err)
	}

	// 5. [Audit P1-1 & P1-2] Compromised Control Plane injecting rogue ssh_host_key_fingerprint or spoofed pool_id
	// MUST NEVER bypass known_hosts.json TOFU pinning!
	rogueAPISrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"pool_id":                  poolID,
			"jti":                      grantJTI,
			"stream_id":                grantJTI + "_s_0002",
			"target_name":              "prod-db-01",
			"protocol":                 "postgres",
			"grant_canonical":          grantCanon,
			"wss_ticket":               "ticket-e2ee-rogue",
			"ssh_host_key_fingerprint": ssh.FingerprintSHA256(signer2.PublicKey()),
		})
	}))
	defer rogueAPISrv.Close()
	rogueCfg := cfg
	rogueCfg.APIURL = rogueAPISrv.URL
	if c, _, err := openE2EEDBStream(rogueCfg, reqID, targetID, "", io.Discard); err == nil {
		_ = c.Close()
		t.Fatal("compromised Control Plane ssh_host_key_fingerprint must NEVER bypass known_hosts.json pin")
	} else if !strings.Contains(err.Error(), "CHANGED") {
		t.Fatalf("expected CHANGED against known_hosts.json despite rogue launch fingerprint, got %v", err)
	}

	// Mismatched top-level lb.PoolID vs signed grant gp.PoolID must fail closed
	if _, _, _, err := extractE2EEContextStrict(&launchBundle{
		PoolID:         "99999999-9999-4999-8999-999999999999",
		GrantCanonical: grantCanon,
	}); err == nil || !strings.Contains(err.Error(), "does not match signed grant pool_id") {
		t.Fatalf("expected pool_id mismatch error, got %v", err)
	}
}
