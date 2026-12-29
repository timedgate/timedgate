package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/timedgate/timedgate/pkg/grant"
	"github.com/timedgate/timedgate/services/connector/internal/vault"
)

type closeTrackingConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *closeTrackingConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func TestLoop2_P1_1_DrainActiveSessionsWaitsForPostDeleteWORMSeal(t *testing.T) {
	t.Run("waits_for_sessionWG_even_when_activeSessions_is_already_empty", func(t *testing.T) {
		rt := &Runtime{
			activeSessions: make(map[string]*liveSession),
			revokedJTIs:    make(map[string]time.Time),
		}

		deletedCh := make(chan struct{})
		var sealed atomic.Bool

		rt.sessionWG.Add(1)
		go func() {
			defer rt.sessionWG.Done()
			ls := &liveSession{
				jti:    "just_ended_normal_jti",
				doneCh: make(chan struct{}),
			}
			rt.sessMu.Lock()
			rt.activeSessions[ls.jti] = ls
			rt.sessMu.Unlock()

			// Session ends normally milliseconds BEFORE SIGTERM:
			// deletes itself from activeSessions, then spends 150ms sealing WORM & reporting ended event.
			defer func() {
				defer close(ls.doneCh)
				rt.sessMu.Lock()
				delete(rt.activeSessions, ls.jti)
				rt.sessMu.Unlock()
				close(deletedCh)
				time.Sleep(150 * time.Millisecond)
				sealed.Store(true)
			}()
		}()

		<-deletedCh
		rt.sessMu.Lock()
		activeCount := len(rt.activeSessions)
		rt.sessMu.Unlock()
		if activeCount != 0 {
			t.Fatalf("expected activeSessions to already be empty before SIGTERM drain, got %d", activeCount)
		}

		start := time.Now()
		rt.drainActiveSessions(3 * time.Second)
		elapsed := time.Since(start)

		if !sealed.Load() {
			t.Fatal("drainActiveSessions returned early while post-delete WORM sealing was still in flight")
		}
		if elapsed < 120*time.Millisecond {
			t.Fatalf("drainActiveSessions returned too quickly (%s); did not wait for sessionWG", elapsed)
		}
	})

	t.Run("sigterm_triggerShutdownKills_before_stream_close_records_connector_shutdown_and_waits_for_ended_report", func(t *testing.T) {
		var mu sync.Mutex
		var endedReason string
		var endedCompleted atomic.Bool
		endedStartedCh := make(chan struct{}, 1)

		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/internal/sessions/events" {
				var payload struct {
					Event             string `json:"event"`
					TerminationReason string `json:"termination_reason"`
				}
				_ = json.NewDecoder(r.Body).Decode(&payload)
				if payload.Event == "ended" {
					select {
					case endedStartedCh <- struct{}{}:
					default:
					}
					// Simulate slow API / S3 WORM sealing after delete(activeSessions)
					time.Sleep(150 * time.Millisecond)
					mu.Lock()
					endedReason = payload.TerminationReason
					mu.Unlock()
					endedCompleted.Store(true)
				}
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		defer apiSrv.Close()

		rt := &Runtime{
			apiBaseURL:    apiSrv.URL,
			recordingsDir: t.TempDir(),
			vaultRouter: &vault.Router{
				Providers: map[string]vault.Provider{
					"mock-vault": &stubVaultProvider{fn: func(_ context.Context, _ string) (*vault.TargetCredential, error) {
						return &vault.TargetCredential{
							Username: []byte("pguser"),
							Password: []byte("pgpass"),
							Database: []byte("appdb"),
						}, nil
					}},
				},
			},
			activeSessions: make(map[string]*liveSession),
			revokedJTIs:    make(map[string]time.Time),
		}

		cliStream, peerStream := net.Pipe()
		defer peerStream.Close()
		targetConn, targetPeer := net.Pipe()
		defer targetPeer.Close()

		g := &grant.GrantPayload{
			JTI:             "sigterm_pg_jti_1",
			OrgID:           "org_alpha",
			Protocol:        "postgres",
			TargetHost:      "10.0.1.5",
			TargetPort:      5432,
			SecretRef:       "mock-vault://timedgate/pg",
			ContractorEmail: "c@vendor.io",
			EXP:             time.Now().UTC().Add(10 * time.Minute).Unix(),
		}

		// Spawn handlePostgresProxy exactly like handleStream does
		rt.sessionWG.Add(1)
		go func() {
			defer rt.sessionWG.Done()
			rt.handlePostgresProxy(cliStream, g, g.JTI, 10*time.Minute, targetConn, func() {})
		}()

		// Wait until session is registered in activeSessions
		deadline := time.Now().Add(2 * time.Second)
		for {
			rt.sessMu.Lock()
			_, ok := rt.activeSessions[g.JTI]
			rt.sessMu.Unlock()
			if ok {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("timed out waiting for handlePostgresProxy to register in activeSessions")
			}
			time.Sleep(5 * time.Millisecond)
		}

		// Emulate SIGTERM sequence in main.go:
		// 1. triggerShutdownKills() BEFORE closing yamux/peer stream!
		rt.triggerShutdownKills()
		_ = peerStream.Close()
		_ = targetPeer.Close()

		// Wait until post-delete ended report has started (activeSessions is now empty!)
		select {
		case <-endedStartedCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for ended session event to begin")
		}

		// 2. drainActiveSessions MUST still wait until ended event finishes even though activeSessions is empty!
		rt.drainActiveSessions(3 * time.Second)

		if !endedCompleted.Load() {
			t.Fatal("drainActiveSessions returned before post-delete ended event / WORM seal completed")
		}
		mu.Lock()
		gotReason := endedReason
		mu.Unlock()
		if gotReason != "connector_shutdown" {
			t.Fatalf("expected termination_reason=%q, got %q", "connector_shutdown", gotReason)
		}
	})

	t.Run("respects_drain_timeout_when_sessionWG_hangs", func(t *testing.T) {
		rt := &Runtime{
			activeSessions: make(map[string]*liveSession),
			revokedJTIs:    make(map[string]time.Time),
		}
		release := make(chan struct{})
		defer close(release)
		rt.sessionWG.Add(1)
		go func() {
			defer rt.sessionWG.Done()
			<-release
		}()

		start := time.Now()
		rt.drainActiveSessions(120 * time.Millisecond)
		elapsed := time.Since(start)
		if elapsed < 100*time.Millisecond || elapsed > time.Second {
			t.Fatalf("expected drainActiveSessions to return near 120ms timeout, took %s", elapsed)
		}
	})
}

func TestLoop2_P1_3_GuacamoleReconnectVsKillRaceZeroLeaksAndZeroHangs(t *testing.T) {
	grantRaw := json.RawMessage(`{"jti":"guac_race_reconnect_jti"}`)
	proof := grant.ApproverProof{Mode: "byo_ed25519", SignatureB64: "c2ln"}
	digestB64, _, err := grant.DigestB64URL(grantRaw)
	if err != nil {
		t.Fatal(err)
	}
	proofBytes, _ := json.Marshal(proof)
	proofHash := sha256.Sum256(proofBytes)
	initMsg := grant.SessionInit{
		GrantRaw:      grantRaw,
		ApproverProof: proof,
		Reconnect:     true,
	}

	t.Run("concurrent_reconnect_and_triggerKill_stress_under_race", func(t *testing.T) {
		const iterations = 100
		for i := 0; i < iterations; i++ {
			rt := &Runtime{
				reconnectHold:  5 * time.Second,
				activeSessions: make(map[string]*liveSession),
				revokedJTIs:    make(map[string]time.Time),
			}

			killCh := make(chan struct{})
			doneCh := make(chan struct{})
			var killOnce sync.Once
			triggerKill := func(_ string) {
				killOnce.Do(func() {
					close(killCh)
				})
			}

			ls := &liveSession{
				jti:         "guac_race_reconnect_jti",
				isGuac:      true,
				grantDigest: digestB64,
				proofHash:   proofHash,
				killCh:      killCh,
				triggerKill: triggerKill,
				attachCh:    make(chan net.Conn), // Unbuffered rendezvous channel!
				doneCh:      doneCh,
			}
			rt.activeSessions[ls.jti] = ls

			// Kill watcher goroutine matching main.go
			watcherDone := make(chan struct{})
			go func() {
				defer close(watcherDone)
				<-killCh
				ls.closeStreamOnKill()
			}()

			// Parked Guacamole read-loop goroutine matching main.go
			loopDone := make(chan struct{})
			go func() {
				defer close(loopDone)
				defer close(doneCh)
				var cur net.Conn
				defer func() {
					if cur != nil {
						_ = cur.Close()
					}
				}()
				holdTimer := time.NewTimer(rt.reconnectHold)
				select {
				case <-killCh:
					holdTimer.Stop()
					return
				case newStream := <-ls.attachCh:
					holdTimer.Stop()
					if !ls.acceptAttachedStream(newStream) {
						return
					}
					cur = newStream
					// Simulate readFrame(cur) until kill closes cur
					_, _, _ = readFrame(cur)
					return
				case <-holdTimer.C:
					triggerKill("reconnect_hold_expired")
					return
				}
			}()

			srvPipe, cliPipe := net.Pipe()
			tracked := &closeTrackingConn{Conn: srvPipe}
			// Drain client side so sendSessionError never blocks on net.Pipe!
			cliDrainDone := make(chan struct{})
			go func() {
				defer close(cliDrainDone)
				_, _ = io.Copy(io.Discard, cliPipe)
			}()

			var startBarrier sync.WaitGroup
			startBarrier.Add(1)
			reconnDone := make(chan struct{})
			killDone := make(chan struct{})

			go func() {
				defer close(reconnDone)
				startBarrier.Wait()
				if i%3 == 1 {
					time.Sleep(time.Duration(i%5) * 50 * time.Microsecond)
				}
				// Mirror handleStream ownership semantics: close stream iff handleReconnect returns false!
				if !rt.handleReconnect(tracked, initMsg) {
					_ = tracked.Close()
				}
			}()

			go func() {
				defer close(killDone)
				startBarrier.Wait()
				if i%3 == 2 {
					time.Sleep(time.Duration(i%5) * 50 * time.Microsecond)
				}
				triggerKill("admin_revoked")
			}()

			startBarrier.Done()

			allDone := make(chan struct{})
			go func() {
				<-reconnDone
				<-killDone
				<-watcherDone
				<-loopDone
				close(allDone)
			}()

			select {
			case <-allDone:
			case <-time.After(3 * time.Second):
				_ = cliPipe.Close()
				t.Fatalf("iteration %d hung during concurrent handleReconnect + triggerKill", i)
			}
			_ = cliPipe.Close()
			<-cliDrainDone

			if !tracked.closed.Load() {
				t.Fatalf("iteration %d leaked stream: tracked.Close() was never called!", i)
			}
		}
	})

	t.Run("already_killed_session_rejects_reconnect_immediately_without_blocking", func(t *testing.T) {
		rt := &Runtime{
			reconnectHold:  45 * time.Second,
			activeSessions: make(map[string]*liveSession),
			revokedJTIs:    make(map[string]time.Time),
		}
		killCh := make(chan struct{})
		close(killCh)
		ls := &liveSession{
			jti:          "guac_race_reconnect_jti",
			isGuac:       true,
			grantDigest:  digestB64,
			proofHash:    proofHash,
			killCh:       killCh,
			attachCh:     make(chan net.Conn),
			streamClosed: true,
		}
		rt.activeSessions[ls.jti] = ls

		srvPipe, cliPipe := net.Pipe()
		tracked := &closeTrackingConn{Conn: srvPipe}
		defer cliPipe.Close()

		errFrameCh := make(chan grant.SessionError, 1)
		go func() {
			ft, payload, rerr := readFrame(cliPipe)
			if rerr == nil && ft == grant.FrameTypeError {
				var se grant.SessionError
				if json.Unmarshal(payload, &se) == nil {
					errFrameCh <- se
				}
			}
		}()

		start := time.Now()
		ok := rt.handleReconnect(tracked, initMsg)
		if !ok {
			_ = tracked.Close()
		}
		elapsed := time.Since(start)

		if ok {
			t.Fatal("expected handleReconnect to return false for already-killed session")
		}
		if elapsed > 500*time.Millisecond {
			t.Fatalf("handleReconnect blocked too long (%s) on already-killed session", elapsed)
		}
		if !tracked.closed.Load() {
			t.Fatal("expected stream to be closed after rejected reconnect")
		}
		select {
		case se := <-errFrameCh:
			if se.Code != "RECONNECT_EXPIRED" {
				t.Fatalf("expected RECONNECT_EXPIRED error frame, got %+v", se)
			}
		case <-time.After(time.Second):
			t.Fatal("expected RECONNECT_EXPIRED error frame to be sent to client")
		}
	})
}
