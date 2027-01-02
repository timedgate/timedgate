package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/timedgate/timedgate/pkg/awsauth"
	"github.com/timedgate/timedgate/pkg/e2ee"
	"github.com/timedgate/timedgate/pkg/grant"
	"github.com/timedgate/timedgate/services/connector/internal/discovery"
	"github.com/timedgate/timedgate/services/connector/internal/livewatch"
	"github.com/timedgate/timedgate/services/connector/internal/pgproxy"
	"github.com/timedgate/timedgate/services/connector/internal/sshca"
	"github.com/timedgate/timedgate/services/connector/internal/vault"
)

const (
	maxShadowBootstrapBytes = 256 * 1024
	maxObserverQueuedBytes  = 2 * 1024 * 1024
	observerChanCapacity    = 256
	pgAuditSoftCapBytes     = 192 * 1024
	pgAuditHardCapBytes     = 256 * 1024
)

var nextShadowObserverID atomic.Uint64

func sanitizeAuditSQLText(sqlText string) string {
	var b strings.Builder
	b.Grow(len(sqlText))
	for i := 0; i < len(sqlText); i++ {
		c := sqlText[i]
		if c == '\n' || c == '\r' || c == '\t' {
			b.WriteByte(' ')
			continue
		}
		if c < 0x20 || c == 0x7f {
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func appendPostgresAuditLine(sqlLog *bytes.Buffer, elapsedMs int64, sqlText string, blocked, critical bool) bool {
	statusTag := "EXEC"
	if blocked {
		statusTag = "BLOCKED_READONLY"
	}
	line := fmt.Sprintf("[%dms] [%s] %s\n", elapsedMs, statusTag, sanitizeAuditSQLText(sqlText))
	limit := pgAuditSoftCapBytes
	if blocked || critical {
		limit = pgAuditHardCapBytes
	}
	if sqlLog.Len()+len(line) > limit {
		return false
	}
	sqlLog.WriteString(line)
	return true
}

// framedStreamConn adapts our 7-byte framed Yamux stream (FrameTypeData / FrameTypeRevoke / FrameTypeExtend)
// into a standard io.ReadWriteCloser / net.Conn so golang.org/x/crypto/ssh and pgproxy.ServeSession
// run cleanly over the exact same multiplexed Relay <-> Connector framing with serialized writes!
type framedStreamConn struct {
	raw        net.Conn
	readBuf    bytes.Buffer
	writeMu    sync.Mutex
	onRevoke   func()
	onExtend   func(payload []byte)
	onActivity func()
}

func (f *framedStreamConn) Read(p []byte) (int, error) {
	for f.readBuf.Len() == 0 {
		ft, data, err := readFrame(f.raw)
		if err != nil {
			return 0, err
		}
		switch ft {
		case grant.FrameTypeRevoke:
			if f.onRevoke != nil {
				f.onRevoke()
			}
			return 0, errors.New("session revoked by administrator")
		case grant.FrameTypeExtend:
			if f.onExtend != nil {
				f.onExtend(data)
			}
		case grant.FrameTypeData:
			if f.onActivity != nil {
				f.onActivity()
			}
			if len(data) > 0 {
				f.readBuf.Write(data)
			}
		}
	}
	return f.readBuf.Read(p)
}

func (f *framedStreamConn) Write(p []byte) (int, error) {
	f.writeMu.Lock()
	defer f.writeMu.Unlock()
	const maxChunk = 32 * 1024
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxChunk {
			chunk = chunk[:maxChunk]
		}
		if err := writeFrame(f.raw, grant.FrameTypeData, chunk); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (f *framedStreamConn) SendError(se grant.SessionError) {
	b, err := json.Marshal(se)
	if err != nil {
		return
	}
	f.writeMu.Lock()
	defer f.writeMu.Unlock()
	_ = f.raw.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_ = writeFrame(f.raw, grant.FrameTypeError, b)
}

func (f *framedStreamConn) Close() error                       { return f.raw.Close() }
func (f *framedStreamConn) LocalAddr() net.Addr                { return f.raw.LocalAddr() }
func (f *framedStreamConn) RemoteAddr() net.Addr               { return f.raw.RemoteAddr() }
func (f *framedStreamConn) SetDeadline(t time.Time) error      { return f.raw.SetDeadline(t) }
func (f *framedStreamConn) SetReadDeadline(t time.Time) error  { return f.raw.SetReadDeadline(t) }
func (f *framedStreamConn) SetWriteDeadline(t time.Time) error { return f.raw.SetWriteDeadline(t) }

// shadowObserver isolates each Watch Live observer on its own bounded channel + dedicated writer goroutine,
// guaranteeing 0% Yamux header interleaving, 0% deadline clobbering, and 0µs backpressure on the primary session!
type shadowObserver struct {
	id        string
	conn      net.Conn
	ch        chan []byte
	mu        sync.Mutex
	queued    int
	closed    bool
	closeOnce sync.Once
}

func newShadowObserver(id string, conn net.Conn) *shadowObserver {
	return &shadowObserver{
		id:   id,
		conn: conn,
		ch:   make(chan []byte, observerChanCapacity),
	}
}

func (o *shadowObserver) enqueue(frame []byte) bool {
	if len(frame) == 0 {
		return true
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed || o.queued+len(frame) > maxObserverQueuedBytes {
		return false
	}
	select {
	case o.ch <- frame:
		o.queued += len(frame)
		return true
	default:
		return false
	}
}

func (o *shadowObserver) closeStream() {
	o.closeOnce.Do(func() {
		o.mu.Lock()
		o.closed = true
		close(o.ch)
		o.mu.Unlock()
		_ = o.conn.Close()
	})
}

func (o *shadowObserver) runWriter(ls *liveSession) {
	defer ls.removeObserver(o.id)
	for frame := range o.ch {
		_ = o.conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		err := writeFrame(o.conn, grant.FrameTypeData, frame)
		o.mu.Lock()
		o.queued -= len(frame)
		if o.queued < 0 {
			o.queued = 0
		}
		o.mu.Unlock()
		if err != nil {
			return
		}
	}
}

func isSafeBootstrapGuacInstr(instr []byte) bool {
	if len(instr) == 0 || len(instr) > 64*1024 {
		return false
	}
	// Skip multi-instruction streaming opcodes so late-joining Guacamole.Parser never receives
	// an orphaned `4.blob` or `3.end` whose opening `3.img`/`5.audio` was evicted!
	for _, prefix := range [][]byte{
		[]byte("3.img,"),
		[]byte("4.blob,"),
		[]byte("3.end,"),
		[]byte("5.audio,"),
		[]byte("5.video,"),
		[]byte("4.file,"),
		[]byte("4.pipe,"),
		[]byte("3.ack,"),
		[]byte("4.argv,"),
		[]byte("9.clipboard,"),
	} {
		if bytes.HasPrefix(instr, prefix) {
			return false
		}
	}
	return true
}

func (ls *liveSession) removeObserver(obsID string) {
	ls.obsMu.Lock()
	obs := ls.observers[obsID]
	delete(ls.observers, obsID)
	ls.obsMu.Unlock()
	if obs != nil {
		obs.closeStream()
	}
}

// recordDisplayFrame caches discrete complete Guacamole instructions (never slicing mid-element on ';')
// and fans out live frames non-blockingly to active Watch Live observers.
func (ls *liveSession) recordDisplayFrame(instr []byte) {
	frameCopy := append([]byte(nil), instr...)

	var evict []*shadowObserver
	ls.obsMu.Lock()
	if bytes.HasPrefix(frameCopy, []byte("4.size,1.0,")) {
		ls.sizeZeroInstr = frameCopy
	}
	if isSafeBootstrapGuacInstr(frameCopy) {
		for len(ls.replayInstrs) > 0 && ls.replayBytes+len(frameCopy) > maxShadowBootstrapBytes {
			ls.replayBytes -= len(ls.replayInstrs[0])
			ls.replayInstrs[0] = nil
			ls.replayInstrs = ls.replayInstrs[1:]
		}
		if ls.replayBytes+len(frameCopy) <= maxShadowBootstrapBytes {
			ls.replayInstrs = append(ls.replayInstrs, frameCopy)
			ls.replayBytes += len(frameCopy)
		}
	}
	for id, obs := range ls.observers {
		if !obs.enqueue(frameCopy) {
			delete(ls.observers, id)
			evict = append(evict, obs)
		}
	}
	ls.obsMu.Unlock()

	for _, obs := range evict {
		obs.closeStream()
	}
}

func (ls *liveSession) closeAllObservers() {
	ls.obsMu.Lock()
	ls.obsClosed = true
	obsMap := ls.observers
	ls.observers = nil
	ls.obsMu.Unlock()
	for _, obs := range obsMap {
		obs.closeStream()
	}
}

// handleShadowAttach attaches an authenticated Admin/Approver/Auditor read-only stream to an active Guacamole session.
func (rt *Runtime) handleShadowAttach(stream net.Conn, initMsg grant.SessionInit) bool {
	targetJTI := strings.TrimSpace(initMsg.ShadowTargetJTI)
	if !grant.IsValidJTI(targetJTI) {
		sendSessionError(stream, grant.SessionError{
			Code: "SHADOW_INVALID_JTI", Title: "Invalid target session JTI",
			Detail:      "Read-only Live Shadow requires a valid active session JTI.",
			Remediation: "Launch Watch Live from the Sessions console.", Retryable: false,
		})
		return false
	}
	rt.sessMu.Lock()
	ls := rt.activeSessions[targetJTI]
	rt.sessMu.Unlock()
	if ls == nil || !ls.isGuac || ls.grantMeta == nil {
		sendSessionError(stream, grant.SessionError{
			Code: "SHADOW_SESSION_NOT_ACTIVE", Title: "Session is no longer live on this Connector",
			Detail:      "The contractor session has already ended or is running non-graphical CLI mode.",
			Remediation: "Open the completed session's immutable WORM recording instead.", Retryable: false,
		})
		return false
	}

	if err := rt.verifier.VerifyShadowAuth(initMsg, ls.grantMeta.OrgID, targetJTI, ls.grantMeta.ContractorEmail); err != nil {
		log.Printf("[connector] SHADOW REJECTED target_jti=%s observer=%q: %v", targetJTI, initMsg.ObserverEmail, err)
		sendSessionError(stream, grant.SessionError{
			Code: "SHADOW_UNAUTHORIZED", Title: "Live Shadow authorization rejected by Connector",
			Detail:      err.Error(),
			Remediation: "Launch Watch Live from the authenticated TimedGate console as an Admin, Approver, or Auditor in the same organization.",
			Retryable:   false,
		})
		return false
	}

	obsID := fmt.Sprintf("obs-%d", nextShadowObserverID.Add(1))
	obs := newShadowObserver(obsID, stream)

	ls.obsMu.Lock()
	if ls.isClosed() {
		ls.obsMu.Unlock()
		sendSessionError(stream, grant.SessionError{
			Code: "SHADOW_SESSION_NOT_ACTIVE", Title: "Session is no longer live on this Connector",
			Detail:      "The contractor session has already ended.",
			Remediation: "Open the completed session's immutable WORM recording instead.", Retryable: false,
		})
		return false
	}
	if ls.observers == nil {
		ls.observers = make(map[string]*shadowObserver)
	}
	if len(ls.observers) >= 8 {
		ls.obsMu.Unlock()
		sendSessionError(stream, grant.SessionError{
			Code: "SHADOW_OBSERVER_LIMIT", Title: "Maximum concurrent shadow observers reached (8)",
			Detail:      "Up to 8 administrators/auditors may watch a single session simultaneously.",
			Remediation: "Close an unused Watch Live tab.", Retryable: true,
		})
		return false
	}

	// Enqueue initial canvas dimensions + discrete replay instructions + sync UNDER ls.obsMu
	// before registering obs in ls.observers so live deltas NEVER arrive ahead of bootstrap!
	if len(ls.sizeZeroInstr) > 0 {
		obs.enqueue(append([]byte(nil), ls.sizeZeroInstr...))
	}
	if len(ls.replayInstrs) > 0 {
		var packed bytes.Buffer
		for _, ri := range ls.replayInstrs {
			if packed.Len()+len(ri) > 32*1024 && packed.Len() > 0 {
				obs.enqueue(append([]byte(nil), packed.Bytes()...))
				packed.Reset()
			}
			packed.Write(ri)
		}
		if packed.Len() > 0 {
			obs.enqueue(append([]byte(nil), packed.Bytes()...))
		}
	}
	obs.enqueue(encodeGuac("sync", strconv.FormatInt(time.Now().UnixMilli(), 10)))
	grantPtr := ls.grantMeta
	ls.observers[obsID] = obs
	ls.obsMu.Unlock()

	if grantPtr != nil {
		go rt.reportShadowEvent(grantPtr, initMsg.ObserverEmail)
	}

	go obs.runWriter(ls)

	// Enforce strict read-only observer semantics: disconnect immediately on unexpected inbound FrameTypeData or EOF/session end.
	go func() {
		defer ls.removeObserver(obsID)
		doneCh := make(chan struct{})
		go func() {
			defer close(doneCh)
			for {
				ft, data, err := readFrame(stream)
				if err != nil {
					return
				}
				if ft == grant.FrameTypeData && len(data) > 0 {
					log.Printf("[connector] SHADOW VIOLATION: disconnecting read-only observer %s on jti=%s after unexpected inbound FrameTypeData (%d bytes)", obsID, targetJTI, len(data))
					return
				}
			}
		}()
		select {
		case <-doneCh:
		case <-ls.killCh:
		case <-ls.doneCh:
		}
	}()
	return true
}

func (rt *Runtime) dialUpstreamSSH(targetConn net.Conn, g *grant.GrantPayload, cred *vault.TargetCredential, ttl time.Duration) (*ssh.Client, error) {
	hkCb, err := sshca.ParsePinnedHostKeyCallback(normalizeSSHHostKey(g.CertFingerprint))
	if err != nil {
		return nil, err
	}
	principal := strings.TrimSpace(string(cred.Username))
	if g.SSHPrincipal != "" {
		principal = strings.TrimSpace(g.SSHPrincipal)
	}
	if cred.Principal != "" {
		principal = cred.Principal
	}
	if principal == "" {
		principal = "ubuntu"
	}

	var authMethods []ssh.AuthMethod
	var pwBuf []byte
	defer func() {
		if len(pwBuf) > 0 {
			clear(pwBuf)
		}
	}()
	if cred.UseSSHCA || strings.HasPrefix(g.SecretRef, "ssh-ca://") {
		if rt.sshUserCA == nil {
			return nil, errors.New("SSH User CA is not initialized on Connector")
		}
		certSigner, _, merr := rt.sshUserCA.MintSessionCertSigner(principal, g.ContractorEmail, g.JTI, ttl, "")
		if merr != nil {
			return nil, merr
		}
		authMethods = append(authMethods, ssh.PublicKeys(certSigner))
	} else {
		if len(cred.PrivateKey) > 0 {
			var signer ssh.Signer
			var perr error
			if len(cred.Passphrase) > 0 {
				signer, perr = ssh.ParsePrivateKeyWithPassphrase(cred.PrivateKey, cred.Passphrase)
			} else {
				signer, perr = ssh.ParsePrivateKey(cred.PrivateKey)
			}
			if perr != nil {
				return nil, fmt.Errorf("parse vault SSH private key: %w", perr)
			}
			authMethods = append(authMethods, ssh.PublicKeys(signer))
		}
		if len(cred.Password) > 0 {
			pwBuf = append([]byte(nil), cred.Password...)
			authMethods = append(authMethods, ssh.PasswordCallback(func() (string, error) {
				return string(pwBuf), nil
			}), ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
				ans := make([]string, len(questions))
				for i := range questions {
					ans[i] = string(pwBuf)
				}
				return ans, nil
			}))
		}
	}
	if len(authMethods) == 0 {
		return nil, errors.New("vault credential contained neither SSH private key, password, nor ssh-ca principal")
	}

	cfg := &ssh.ClientConfig{
		User:            principal,
		Auth:            authMethods,
		HostKeyCallback: hkCb,
		Timeout:         12 * time.Second,
	}
	addr := net.JoinHostPort(g.TargetHost, strconv.Itoa(g.TargetPort))
	c, chans, reqs, err := ssh.NewClientConn(targetConn, addr, cfg)
	if err != nil {
		return nil, err
	}
	return ssh.NewClient(c, chans, reqs), nil
}

// handleCLISSH serves native `tg ssh` / `tg proxy-ssh` / VS Code Remote-SSH ProxyCommand sessions over Yamux!
func (rt *Runtime) handleCLISSH(stream net.Conn, g *grant.GrantPayload, sessionKey string, ttl time.Duration, targetConn net.Conn, releasePending func()) {
	rt.sessionWG.Add(1)
	defer rt.sessionWG.Done()
	defer releasePending()
	if sessionKey == "" {
		sessionKey = g.JTI
	}
	sessionStart := time.Now()
	cred, err := rt.fetchCredential(g.SecretRef)
	if err != nil {
		_ = targetConn.Close()
		sendSessionError(stream, grant.SessionError{
			Code: "VAULT_FETCH_FAILED", Title: "External vault credential lookup failed",
			Detail:      "Connector could not retrieve target credentials from VPC vault.",
			Remediation: "Check secret_ref URI and Connector vault permissions.", Retryable: true,
		})
		return
	}
	defer cred.Zeroize()
	upSSH, err := rt.dialUpstreamSSH(targetConn, g, cred, ttl)
	cred.Zeroize()
	if err != nil {
		_ = targetConn.Close()
		sendSessionError(stream, grant.SessionError{
			Code: "SSH_HANDSHAKE_FAILED", Title: "Upstream SSH authentication failed",
			Detail:      err.Error(),
			Remediation: "Verify target SSH daemon allows TrustedUserCAKeys (for ssh-ca://) or matches your vault credential.",
			Retryable:   true,
		})
		return
	}

	killCh := make(chan struct{})
	var killOnce sync.Once
	var termMu sync.Mutex
	termReason := "normal"
	triggerKill := func(reason string) {
		killOnce.Do(func() {
			termMu.Lock()
			termReason = reason
			termMu.Unlock()
			_ = upSSH.Close()
			_ = targetConn.Close()
			_ = stream.Close()
			close(killCh)
		})
	}
	var timerMu sync.Mutex
	timer := time.AfterFunc(ttl, func() { triggerKill("hard_ttl_kill") })
	defer timer.Stop()
	extendTTL := func(newExp time.Time) {
		timerMu.Lock()
		defer timerMu.Unlock()
		d := time.Until(newExp)
		if d < 0 {
			d = 0
		}
		timer.Reset(d)
	}

	var idleTimer *time.Timer
	var idleDur time.Duration
	if g.MaxIdleSec >= 60 {
		idleDur = time.Duration(g.MaxIdleSec) * time.Second
		idleTimer = time.AfterFunc(idleDur, func() { triggerKill("idle_timeout") })
		defer idleTimer.Stop()
	}

	ls := &liveSession{
		jti:         sessionKey,
		isGuac:      false,
		grantMeta:   g,
		killCh:      killCh,
		triggerKill: triggerKill,
		extendTTL:   extendTTL,
		curStream:   stream,
		doneCh:      make(chan struct{}),
	}
	nowUTC := time.Now().UTC()
	rt.sessMu.Lock()
	revoked := rt.isRevokedLocked(g.JTI, sessionKey, nowUTC)
	shuttingDown := rt.shuttingDown
	if !revoked && !shuttingDown {
		rt.activeSessions[sessionKey] = ls
	}
	rt.sessMu.Unlock()
	releasePending()
	if revoked {
		triggerKill("admin_revoked")
		return
	}
	if shuttingDown {
		triggerKill("connector_shutdown")
		return
	}

	sessGrant := *g
	sessGrant.JTI = sessionKey
	recWriter := newLockedTimingTranscript(sessionStart)

	defer func() {
		defer close(ls.doneCh)
		rt.sessMu.Lock()
		delete(rt.activeSessions, sessionKey)
		rt.sessMu.Unlock()

		transcript := recWriter.Finish()
		if transcript == "" {
			transcript = fmt.Sprintf("[0ms] SSH CLI session %s completed with zero terminal output.\n", sessionKey)
		}
		guacBytes := encodeTranscriptAsGuacRecording("SSH CLI Session", sessGrant.Protocol, fmt.Sprintf("%s:%d", sessGrant.TargetHost, sessGrant.TargetPort), transcript)
		recBytes := int64(len(guacBytes))
		recHash := sha256.New()
		_, _ = recHash.Write(guacBytes)
		shaHex := hex.EncodeToString(recHash.Sum(nil))
		if grant.IsValidJTI(sessionKey) {
			if werr := os.WriteFile(filepath.Join(rt.recordingsDir, sessionKey+".guac"), guacBytes, 0o600); werr != nil {
				log.Printf("[connector] ERROR: failed to write CLI SSH recording %s.guac: %v", sessionKey, werr)
				rt.writeRecordingDLQ(sessionKey, ".guac", "local_disk_write", werr)
			}
			if werr := os.WriteFile(filepath.Join(rt.recordingsDir, sessionKey+".typescript"), []byte(transcript), 0o600); werr != nil {
				log.Printf("[connector] ERROR: failed to write CLI SSH typescript %s.typescript: %v", sessionKey, werr)
				rt.writeRecordingDLQ(sessionKey, ".typescript", "local_disk_write", werr)
			}
			rt.sealManifest(&sessGrant, recHash)
		}
		uploadedBucket, uploadedKey := rt.uploadArtifactsToS3(&sessGrant, false)
		termMu.Lock()
		tr := termReason
		termMu.Unlock()
		rt.reportSessionEvent("ended", &sessGrant, tr, shaHex, recBytes, transcript, uploadedBucket, uploadedKey)
	}()

	go rt.reportSessionEvent("started", &sessGrant, "", "", 0, "", "", "")

	var alertsSent atomic.Int32
	ipsAutoKill := g.AutoKillCritical || os.Getenv("TG_IPS_AUTO_KILL") == "1"

	fc := &framedStreamConn{
		raw:      stream,
		onRevoke: func() { triggerKill("admin_revoked") },
		onExtend: func(data []byte) {
			var extMsg struct {
				GrantRaw      json.RawMessage     `json:"grant_raw"`
				ApproverProof grant.ApproverProof `json:"approver_proof"`
			}
			if json.Unmarshal(data, &extMsg) == nil {
				if newExp, verr := rt.verifier.VerifyExtensionGrantWithQuorum(extMsg.GrantRaw, extMsg.ApproverProof, g.JTI, sessionStart, g.ContractorEmail, g.RequiredApprovals); verr == nil {
					rt.extendSessionsForJTI(g.JTI, newExp)
				}
			}
		},
		onActivity: func() {
			if idleTimer != nil && idleDur > 0 {
				idleTimer.Reset(idleDur)
			}
		},
	}

	var hostSigner ssh.Signer
	if rt.sshUserCA != nil {
		hostSigner, _ = rt.sshUserCA.DeriveTargetHostSigner(g.TargetID)
	}

	handleSSHAlert := func(alert *livewatch.Alert) bool {
		if alert != nil {
			if alertsSent.Add(1) <= 5 {
				aCopy := *alert
				go rt.reportLiveAlert(&sessGrant, &aCopy)
			}
			if ipsAutoKill && alert.Severity == "CRITICAL" {
				fc.SendError(grant.SessionError{
					Code: "POLICY_IPS_AUTO_KILL", Title: "Session terminated by Active SSH IPS",
					Detail:      fmt.Sprintf("Critical command policy (%s) intercepted.", alert.RuleID),
					Remediation: "Contact your Security Admin if this maintenance command requires explicit authorization.",
					Retryable:   false,
				})
				triggerKill("ips_auto_kill")
				return false
			}
		}
		return true
	}

	_ = sshca.BridgeSSHProxyWithOptions(fc, upSSH, sshca.ProxyOptions{
		ExpectedDownstreamUser: envOr("TG_SSH_DOWNSTREAM_USER", "timedgate"),
		HostSigner:             hostSigner,
		AllowSFTP:              g.FileTransfer == "enabled",
		AllowLoopbackForward:   os.Getenv("TG_ENABLE_SSH_LOOPBACK_FORWARD") == "1",
		KillCh:                 killCh,
		ExecCommandCallback: func(cmd string) bool {
			return handleSSHAlert(livewatch.InspectScript(cmd))
		},
		NewChannelInputCallback: func() func([]byte) bool {
			var chWatcher livewatch.LineWatcher
			var chMu sync.Mutex
			return func(chunk []byte) bool {
				chMu.Lock()
				alert := chWatcher.FeedPasteDelta(chunk)
				chMu.Unlock()
				return handleSSHAlert(alert)
			}
		},
		NewNonPTYChannelInputCallback: func() func([]byte) bool {
			var chWatcher livewatch.LineWatcher
			var chMu sync.Mutex
			return func(chunk []byte) bool {
				chMu.Lock()
				alert := chWatcher.FeedNonPTYBytes(chunk)
				chMu.Unlock()
				return handleSSHAlert(alert)
			}
		},
		TranscriptWriter: recWriter,
	})
}

// handlePostgresProxy serves zero-custody PostgreSQL v3 wire-protocol sessions (`tg db`) over Yamux!
func (rt *Runtime) handlePostgresProxy(stream net.Conn, g *grant.GrantPayload, sessionKey string, ttl time.Duration, targetConn net.Conn, releasePending func()) {
	rt.handlePostgresProxyWithFlags(stream, g, sessionKey, ttl, targetConn, releasePending, grant.FlagPlaintext)
}

// handlePostgresProxyWithFlags serves PostgreSQL v3 wire-protocol sessions, wrapping the stream in
// zero-knowledge X25519 + Ed25519 + ChaCha20-Poly1305 E2EE whenever initFlags includes grant.FlagE2EE.
func (rt *Runtime) handlePostgresProxyWithFlags(stream net.Conn, g *grant.GrantPayload, sessionKey string, ttl time.Duration, targetConn net.Conn, releasePending func(), initFlags uint8) {
	rt.sessionWG.Add(1)
	defer rt.sessionWG.Done()
	defer releasePending()
	if sessionKey == "" {
		sessionKey = g.JTI
	}
	sessionStart := time.Now()
	cred, err := rt.fetchCredential(g.SecretRef)
	if err != nil {
		_ = targetConn.Close()
		sendSessionError(stream, grant.SessionError{
			Code: "VAULT_FETCH_FAILED", Title: "Database vault credential lookup failed",
			Detail:      "Connector could not retrieve PostgreSQL credentials from VPC vault.",
			Remediation: "Verify secret_ref contains JSON {\"username\":\"...\",\"password\":\"...\",\"database\":\"...\"}.",
			Retryable:   true,
		})
		return
	}
	defer cred.Zeroize()
	dbUser := string(cred.Username)
	dbPass := append([]byte(nil), cred.Password...)
	defer clear(dbPass)
	dbName := string(cred.Database)
	cred.Zeroize()

	killCh := make(chan struct{})
	var killOnce sync.Once
	var termMu sync.Mutex
	termReason := "normal"
	triggerKill := func(reason string) {
		killOnce.Do(func() {
			termMu.Lock()
			termReason = reason
			termMu.Unlock()
			_ = targetConn.Close()
			_ = stream.Close()
			close(killCh)
		})
	}
	var timerMu sync.Mutex
	timer := time.AfterFunc(ttl, func() { triggerKill("hard_ttl_kill") })
	defer timer.Stop()
	extendTTL := func(newExp time.Time) {
		timerMu.Lock()
		defer timerMu.Unlock()
		d := time.Until(newExp)
		if d < 0 {
			d = 0
		}
		timer.Reset(d)
	}

	var idleTimer *time.Timer
	var idleDur time.Duration
	if g.MaxIdleSec >= 60 {
		idleDur = time.Duration(g.MaxIdleSec) * time.Second
		idleTimer = time.AfterFunc(idleDur, func() { triggerKill("idle_timeout") })
		defer idleTimer.Stop()
	}

	ls := &liveSession{
		jti:         sessionKey,
		isGuac:      false,
		grantMeta:   g,
		killCh:      killCh,
		triggerKill: triggerKill,
		extendTTL:   extendTTL,
		curStream:   stream,
		doneCh:      make(chan struct{}),
	}
	nowUTC := time.Now().UTC()
	rt.sessMu.Lock()
	revoked := rt.isRevokedLocked(g.JTI, sessionKey, nowUTC)
	shuttingDown := rt.shuttingDown
	if !revoked && !shuttingDown {
		rt.activeSessions[sessionKey] = ls
	}
	rt.sessMu.Unlock()
	releasePending()
	if revoked {
		triggerKill("admin_revoked")
		return
	}
	if shuttingDown {
		triggerKill("connector_shutdown")
		return
	}

	sessGrant := *g
	sessGrant.JTI = sessionKey
	var sqlLog bytes.Buffer
	var logMu sync.Mutex
	var pgReason string

	defer func() {
		defer close(ls.doneCh)
		rt.sessMu.Lock()
		delete(rt.activeSessions, sessionKey)
		rt.sessMu.Unlock()

		logMu.Lock()
		transcript := sqlLog.String()
		logMu.Unlock()
		if transcript == "" {
			transcript = fmt.Sprintf("[0ms] PostgreSQL session %s completed with zero queries executed.\n", sessionKey)
		}
		guacBytes := encodeTranscriptAsGuacRecording("PostgreSQL Wire Proxy Session", sessGrant.Protocol, fmt.Sprintf("%s:%d", sessGrant.TargetHost, sessGrant.TargetPort), transcript)
		recBytes := int64(len(guacBytes))
		recHash := sha256.New()
		_, _ = recHash.Write(guacBytes)
		shaHex := hex.EncodeToString(recHash.Sum(nil))
		if grant.IsValidJTI(sessionKey) {
			if werr := os.WriteFile(filepath.Join(rt.recordingsDir, sessionKey+".guac"), guacBytes, 0o600); werr != nil {
				log.Printf("[connector] ERROR: failed to write Postgres recording %s.guac: %v", sessionKey, werr)
				rt.writeRecordingDLQ(sessionKey, ".guac", "local_disk_write", werr)
			}
			if werr := os.WriteFile(filepath.Join(rt.recordingsDir, sessionKey+".typescript"), []byte(transcript), 0o600); werr != nil {
				log.Printf("[connector] ERROR: failed to write Postgres typescript %s.typescript: %v", sessionKey, werr)
				rt.writeRecordingDLQ(sessionKey, ".typescript", "local_disk_write", werr)
			}
			rt.sealManifest(&sessGrant, recHash)
		}
		uploadedBucket, uploadedKey := rt.uploadArtifactsToS3(&sessGrant, false)

		termMu.Lock()
		tr := termReason
		termMu.Unlock()
		if tr == "normal" && pgReason != "" && pgReason != "normal" {
			tr = pgReason
		}
		rt.reportSessionEvent("ended", &sessGrant, tr, shaHex, recBytes, transcript, uploadedBucket, uploadedKey)
	}()

	go rt.reportSessionEvent("started", &sessGrant, "", "", 0, "", "", "")

	var alertsSent atomic.Int32

	fc := &framedStreamConn{
		raw:      stream,
		onRevoke: func() { triggerKill("admin_revoked") },
		onExtend: func(data []byte) {
			var extMsg struct {
				GrantRaw      json.RawMessage     `json:"grant_raw"`
				ApproverProof grant.ApproverProof `json:"approver_proof"`
			}
			if json.Unmarshal(data, &extMsg) == nil {
				if newExp, verr := rt.verifier.VerifyExtensionGrantWithQuorum(extMsg.GrantRaw, extMsg.ApproverProof, g.JTI, sessionStart, g.ContractorEmail, g.RequiredApprovals); verr == nil {
					rt.extendSessionsForJTI(g.JTI, newExp)
				}
			}
		},
		onActivity: func() {
			if idleTimer != nil && idleDur > 0 {
				idleTimer.Reset(idleDur)
			}
		},
	}

	var pgClientConn net.Conn = fc
	if initFlags&grant.FlagE2EE != 0 {
		if rt.sshUserCA == nil {
			log.Printf("[connector] E2EE REJECTED jti=%s stream=%s: SSH User CA not initialized for per-target Ed25519 host key", g.JTI, sessionKey)
			fc.SendError(grant.SessionError{
				Code:        "E2EE_UNAVAILABLE",
				Title:       "End-to-end encryption unavailable on Connector",
				Detail:      "Connector SSH User CA is not initialized, so per-target Ed25519 E2EE handshake cannot be authenticated.",
				Remediation: "Ensure Connector has write permissions to TG_CERT_STATE_DIR or configure TG_SSH_CA_KEY_FILE.",
				Retryable:   false,
			})
			triggerKill("e2ee_unavailable")
			return
		}
		hostSigner, serr := rt.sshUserCA.DeriveTargetHostSigner(g.TargetID)
		if serr != nil || hostSigner == nil {
			log.Printf("[connector] E2EE REJECTED jti=%s stream=%s: derive target host signer failed: %v", g.JTI, sessionKey, serr)
			fc.SendError(grant.SessionError{
				Code:        "E2EE_HANDSHAKE_FAILED",
				Title:       "Failed to derive target E2EE host key",
				Detail:      "Connector could not derive the per-target Ed25519 identity key for E2EE authentication.",
				Remediation: "Check Connector logs and retry.",
				Retryable:   true,
			})
			triggerKill("e2ee_handshake_failed")
			return
		}
		e2eeConn, herr := e2ee.ServerHandshake(fc, hostSigner, g.JTI, g.PoolID, g.TargetID)
		if herr != nil {
			log.Printf("[connector] E2EE HANDSHAKE FAILED jti=%s stream=%s target=%s: %v", g.JTI, sessionKey, g.TargetID, herr)
			fc.SendError(grant.SessionError{
				Code:        "E2EE_HANDSHAKE_FAILED",
				Title:       "End-to-end encryption handshake failed",
				Detail:      herr.Error(),
				Remediation: "Ensure you are using a compatible `tg` CLI (v1.2.0+) and retry.",
				Retryable:   true,
			})
			triggerKill("e2ee_handshake_failed")
			return
		}
		log.Printf("[connector] E2EE ESTABLISHED (X25519+ChaCha20-Poly1305) jti=%s stream=%s target=%s", g.JTI, sessionKey, g.TargetID)
		pgClientConn = e2eeConn
	} else {
		// Note: tg CLI v1.2.0+ unconditionally enforces e2ee.ClientHandshake fail-closed on the workstation.
		// Set TG_REQUIRE_PG_E2EE=1 on the Connector to also reject any legacy pre-v1.2.0 non-FlagE2EE stream.
		if os.Getenv("TG_REQUIRE_PG_E2EE") == "1" {
			fc.SendError(grant.SessionError{
				Code:        "E2EE_REQUIRED",
				Title:       "End-to-end encryption required",
				Detail:      "Connector requires FlagE2EE on all cli_postgres streams (TG_REQUIRE_PG_E2EE=1).",
				Remediation: "Upgrade tg CLI to v1.4.0 and retry.",
				Retryable:   false,
			})
			triggerKill("e2ee_required")
			return
		}
		log.Printf("[connector] legacy plaintext cli_postgres stream (FlagE2EE not set; upgrade tg CLI to v1.4.0) jti=%s stream=%s", g.JTI, sessionKey)
	}

	pgReason, _ = pgproxy.ServeSession(pgClientConn, targetConn, pgproxy.Options{
		Username:         dbUser,
		Password:         dbPass,
		DefaultDB:        dbName,
		TargetHost:       g.TargetHost,
		CertFingerprint:  g.CertFingerprint,
		AllowInsecureTLS: os.Getenv("TG_PG_TLS_INSECURE_SKIP_VERIFY") == "1",
		ReadOnly:         g.DBReadOnly,
		AutoKillCrit:     g.AutoKillCritical,
		UseUpstreamTLS:   os.Getenv("TG_PG_DISABLE_UPSTREAM_TLS") != "1",
		KillCh:           killCh,
		WritePolicy:      g.DBWritePolicy,
		ActiveGrant:      g,
		GrantVerifier:    rt.verifier,
		OnApprovalHold: func(h pgproxy.ApprovalHoldNotice) pgproxy.ApprovalHoldNotice {
			return rt.registerConnectorApprovalHold(&sessGrant, h)
		},
		OnRewindBundle: func(art *pgproxy.SealedRewindArtifact) error {
			err := rt.uploadAndRegisterRewindBundle(&sessGrant, art)
			if err == nil && art != nil {
				logMu.Lock()
				fmt.Fprintf(&sqlLog, "[%dms] [REWIND_SEALED] rewind_id=%s rows=%d sha256=%s\n",
					time.Since(sessionStart).Milliseconds(), art.Bundle.RewindID, art.Bundle.TotalRows, art.GzipSHA256Hex)
				logMu.Unlock()
			}
			return err
		},
		OnQuery: func(elapsedMs int64, sqlText string, blocked bool, critical bool) {
			if idleTimer != nil && idleDur > 0 {
				idleTimer.Reset(idleDur)
			}
			logMu.Lock()
			appendPostgresAuditLine(&sqlLog, elapsedMs, sqlText, blocked, critical)
			logMu.Unlock()
			if critical && alertsSent.Add(1) <= 5 {
				snip := sanitizeAuditSQLText(sqlText)
				if len(snip) > 120 {
					snip = snip[:120]
				}
				go rt.reportLiveAlert(&sessGrant, &livewatch.Alert{
					RuleID:   "LIVE_PG_CRITICAL_DDL",
					Severity: "CRITICAL",
					Snippet:  snip,
				})
			}
		},
	})
	clear(dbPass)
}

func (rt *Runtime) registerConnectorApprovalHold(g *grant.GrantPayload, h pgproxy.ApprovalHoldNotice) pgproxy.ApprovalHoldNotice {
	if rt.apiBaseURL == "" || rt.clientCertPEM == nil || rt.clientSigner == nil || g == nil {
		return h
	}
	certPEM := string(rt.clientCertPEM())
	signer := rt.clientSigner()
	if certPEM == "" || signer == nil {
		return h
	}
	body, err := json.Marshal(map[string]any{
		"client_cert_pem":  certPEM,
		"session_jti":      g.JTI,
		"target_id":        g.TargetID,
		"actor_email":      g.ContractorEmail,
		"table":            h.Table,
		"op":               h.Op,
		"sql_sha256":       h.SQLSHA256,
		"candidate_rows":   h.CandidateRows,
		"affected_columns": h.AffectedColumns,
	})
	if err != nil {
		return h
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rt.apiBaseURL+"/v1/internal/rewind/holds", bytes.NewReader(body))
	if err != nil {
		return h
	}
	req.Header.Set("Content-Type", "application/json")
	if pop, perr := grant.SignPoPV2(signer, req.Method, req.URL.Path, req.URL.Host, time.Now().UTC().Unix(), body); perr == nil {
		req.Header.Set(grant.PoPHeaderName, pop)
	}
	cli := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := cli.Do(req)
	if err != nil {
		return h
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusCreated || resp.StatusCode == http.StatusOK {
		var out struct {
			HoldID     string `json:"hold_id"`
			ApproveURL string `json:"approve_url"`
		}
		if json.NewDecoder(io.LimitReader(resp.Body, 16*1024)).Decode(&out) == nil {
			if out.HoldID != "" {
				h.HoldID = out.HoldID
			}
			if out.ApproveURL != "" {
				h.ApproveURL = out.ApproveURL
			}
		}
	}
	return h
}

func (rt *Runtime) uploadAndRegisterRewindBundle(g *grant.GrantPayload, art *pgproxy.SealedRewindArtifact) error {
	if art == nil || len(art.GzipBytes) == 0 || g == nil {
		return nil
	}
	// Always write local backup copy in recordingsDir first
	if rt.recordingsDir != "" && grant.IsValidJTI(g.JTI) && grant.IsValidJTI(art.Bundle.RewindID) {
		localPath := filepath.Join(rt.recordingsDir, fmt.Sprintf("%s.%s.rewind.json.gz", g.JTI, art.Bundle.RewindID))
		if werr := os.WriteFile(localPath, art.GzipBytes, 0o600); werr != nil {
			return fmt.Errorf("write local rewind bundle: %w", werr)
		}
	}

	var uploadedBucket, uploadedKey string
	// Mode A: Customer BYO AWS S3 WORM Object Lock
	if rt.s3Uploader != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		key := fmt.Sprintf("rewind/%s/%s/%s.rewind.json.gz", g.OrgID, g.JTI, art.Bundle.RewindID)
		if _, err := rt.s3Uploader.PutWORMObject(ctx, key, art.GzipBytes); err != nil {
			return fmt.Errorf("BYO S3 WORM rewind upload failed: %w", err)
		}
		uploadedBucket = rt.s3Uploader.Bucket
		uploadedKey = key
	} else if rt.apiBaseURL != "" && rt.clientCertPEM != nil && rt.clientSigner != nil {
		// Mode B: Managed S3 presigned upload
		certPEM := string(rt.clientCertPEM())
		signer := rt.clientSigner()
		if certPEM != "" && signer != nil {
			sum := sha256.Sum256(art.GzipBytes)
			shaB64 := base64.StdEncoding.EncodeToString(sum[:])
			reqBody, _ := json.Marshal(map[string]any{
				"client_cert_pem": certPEM,
				"rewind_id":       art.Bundle.RewindID,
				"session_jti":     g.JTI,
				"sha256_b64":      shaB64,
				"content_length":  len(art.GzipBytes),
			})
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			urlReq, err := http.NewRequestWithContext(ctx, http.MethodPost, rt.apiBaseURL+"/v1/internal/rewind/upload-url", bytes.NewReader(reqBody))
			if err != nil {
				return err
			}
			urlReq.Header.Set("Content-Type", "application/json")
			if pop, perr := grant.SignPoPV2(signer, urlReq.Method, urlReq.URL.Path, urlReq.URL.Host, time.Now().UTC().Unix(), reqBody); perr == nil {
				urlReq.Header.Set(grant.PoPHeaderName, pop)
			}
			cli := &http.Client{
				Timeout: 20 * time.Second,
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
			resp, err := cli.Do(urlReq)
			if err != nil {
				return fmt.Errorf("request Managed S3 rewind upload URL: %w", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				rawErr, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
				return fmt.Errorf("Managed S3 rewind upload-url HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(rawErr)))
			}
			var presigned struct {
				Bucket string `json:"bucket"`
				Key    string `json:"key"`
				PutURL string `json:"put_url"`
			}
			if err := json.NewDecoder(io.LimitReader(resp.Body, 16*1024)).Decode(&presigned); err != nil {
				return err
			}
			if !isValidAWSManagedS3PutURL(presigned.PutURL) {
				return errors.New("refusing untrusted Managed S3 rewind put_url host")
			}
			putReq, err := http.NewRequestWithContext(ctx, http.MethodPut, presigned.PutURL, bytes.NewReader(art.GzipBytes))
			if err != nil {
				return err
			}
			putReq.ContentLength = int64(len(art.GzipBytes))
			putReq.Header.Set("x-amz-checksum-sha256", shaB64)
			putResp, err := (&http.Client{Timeout: 20 * time.Second}).Do(putReq)
			if err != nil {
				return fmt.Errorf("PUT Managed S3 rewind bundle: %w", err)
			}
			_ = putResp.Body.Close()
			if putResp.StatusCode < 200 || putResp.StatusCode >= 300 {
				return fmt.Errorf("Managed S3 rewind PUT returned HTTP %d", putResp.StatusCode)
			}
			uploadedBucket = presigned.Bucket
			uploadedKey = presigned.Key
		}
	}

	// Register rewind point metadata with Control Plane
	if rt.apiBaseURL != "" && rt.clientCertPEM != nil && rt.clientSigner != nil {
		certPEM := string(rt.clientCertPEM())
		signer := rt.clientSigner()
		if certPEM != "" && signer != nil {
			opSet := make(map[string]bool)
			tblSet := make(map[string]bool)
			var ops, tbls []string
			for _, st := range art.Bundle.Steps {
				if !opSet[st.Op] {
					opSet[st.Op] = true
					ops = append(ops, st.Op)
				}
				fqn := st.Schema + "." + st.Table
				if !tblSet[fqn] {
					tblSet[fqn] = true
					tbls = append(tbls, fqn)
				}
			}
			regBody, _ := json.Marshal(map[string]any{
				"client_cert_pem": certPEM,
				"rewind_id":       art.Bundle.RewindID,
				"session_jti":     g.JTI,
				"target_id":       g.TargetID,
				"actor_email":     g.ContractorEmail,
				"operations":      ops,
				"tables":          tbls,
				"total_rows":      art.Bundle.TotalRows,
				"bundle_sha256":   art.GzipSHA256Hex,
				"bundle_bytes":    len(art.GzipBytes),
				"s3_bucket":       uploadedBucket,
				"s3_key":          uploadedKey,
			})
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			regReq, err := http.NewRequestWithContext(ctx, http.MethodPost, rt.apiBaseURL+"/v1/internal/rewind/register", bytes.NewReader(regBody))
			if err == nil {
				regReq.Header.Set("Content-Type", "application/json")
				if pop, perr := grant.SignPoPV2(signer, regReq.Method, regReq.URL.Path, regReq.URL.Host, time.Now().UTC().Unix(), regBody); perr == nil {
					regReq.Header.Set(grant.PoPHeaderName, pop)
				}
				cli := &http.Client{
					Timeout: 10 * time.Second,
					CheckRedirect: func(*http.Request, []*http.Request) error {
						return http.ErrUseLastResponse
					},
				}
				if resp, derr := cli.Do(regReq); derr == nil {
					_ = resp.Body.Close()
				}
			}
		}
	}
	return nil
}

// lockedTimingTranscript line-buffers terminal output (stdout + stderr) so character-by-character PTY echoes
// and split ANSI escape sequences are reassembled cleanly before stripping ANSI and stamping elapsed ms!
type lockedTimingTranscript struct {
	start       time.Time
	mu          sync.Mutex
	out         bytes.Buffer
	lineBuf     bytes.Buffer
	lineStartMs int64
	hasStart    bool
}

func newLockedTimingTranscript(start time.Time) *lockedTimingTranscript {
	return &lockedTimingTranscript{start: start}
}

func (l *lockedTimingTranscript) flushLineLocked() {
	if l.lineBuf.Len() == 0 {
		l.hasStart = false
		return
	}
	rawLine := l.lineBuf.String()
	l.lineBuf.Reset()
	ts := l.lineStartMs
	l.hasStart = false

	clean := strings.TrimRight(stripANSI(rawLine), " \t\r\n")
	if strings.TrimSpace(clean) == "" {
		return
	}
	entry := fmt.Sprintf("[%dms] %s\n", ts, clean)
	trimmed := strings.TrimSpace(clean)
	isHighRisk := livewatch.InspectCommand(trimmed) != nil ||
		strings.Contains(strings.ToLower(trimmed), "ignore previous") ||
		strings.Contains(strings.ToLower(trimmed), "/etc/shadow")
	if l.out.Len()+len(entry) > 256*1024 || (!isHighRisk && l.out.Len()+len(entry) > 192*1024) {
		return
	}
	l.out.WriteString(entry)
}

func (l *lockedTimingTranscript) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	ms := time.Since(l.start).Milliseconds()
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, b := range p {
		if b == '\n' {
			l.flushLineLocked()
			continue
		}
		if !l.hasStart {
			l.lineStartMs = ms
			l.hasStart = true
		}
		if l.lineBuf.Len() < 16384 {
			l.lineBuf.WriteByte(b)
		}
	}
	return len(p), nil
}

func (l *lockedTimingTranscript) Finish() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.flushLineLocked()
	return l.out.String()
}

// encodeTranscriptAsGuacRecording wraps a CLI SSH or PostgreSQL audit transcript into a 100% valid
// Guacamole session recording stream (size + PNG canvas frame + log + timed sync markers) so
// Guacamole.SessionRecording / Guacamole.Parser replays cleanly without syntax errors.
func encodeTranscriptAsGuacRecording(title, proto, target, transcript string) []byte {
	var out bytes.Buffer
	out.Write(encodeGuac("size", "0", "960", "540"))
	out.Write(encodeGuac("name", fmt.Sprintf("%s (%s %s)", title, strings.ToUpper(proto), target)))

	// Render a compact valid 960x540 dark slate PNG frame via stdlib image/png
	img := image.NewPaletted(image.Rect(0, 0, 960, 540), color.Palette{
		color.RGBA{R: 13, G: 17, B: 23, A: 255},
		color.RGBA{R: 35, G: 134, B: 54, A: 255},
	})
	for x := 0; x < 960; x++ {
		for y := 0; y < 6; y++ {
			img.SetColorIndex(x, y, 1)
		}
	}
	var pngBuf bytes.Buffer
	if png.Encode(&pngBuf, img) == nil {
		b64 := base64.StdEncoding.EncodeToString(pngBuf.Bytes())
		out.Write(encodeGuac("img", "1", "14", "0", "image/png", "0", "0"))
		const chunk = 6144
		for i := 0; i < len(b64); i += chunk {
			end := i + chunk
			if end > len(b64) {
				end = len(b64)
			}
			out.Write(encodeGuac("blob", "1", b64[i:end]))
		}
		out.Write(encodeGuac("end", "1"))
	}
	out.Write(encodeGuac("sync", "0"))

	lines := strings.Split(strings.TrimSpace(transcript), "\n")
	var lastMs int64
	for idx, line := range lines {
		if line == "" {
			continue
		}
		ms := int64((idx + 1) * 200)
		if strings.HasPrefix(line, "[") {
			if closeIdx := strings.Index(line, "ms]"); closeIdx > 1 {
				if parsed, err := strconv.ParseInt(line[1:closeIdx], 10, 64); err == nil && parsed >= lastMs {
					ms = parsed
				}
			}
		}
		lastMs = ms
		out.Write(encodeGuac("log", line))
		out.Write(encodeGuac("sync", strconv.FormatInt(ms, 10)))
	}
	out.Write(encodeGuac("sync", strconv.FormatInt(lastMs+500, 10)))
	return out.Bytes()
}

func (rt *Runtime) reportShadowEvent(g *grant.GrantPayload, observerEmail string) {
	if rt.apiBaseURL == "" || g == nil {
		return
	}
	var certPEM string
	if rt.clientCertPEM != nil {
		certPEM = string(rt.clientCertPEM())
	}
	body, _ := json.Marshal(map[string]any{
		"client_cert_pem":  certPEM,
		"event":            "shadowed",
		"org_id":           g.OrgID,
		"jti":              g.JTI,
		"contractor_email": g.ContractorEmail,
		"observer_email":   observerEmail,
		"target_name":      g.TargetHost,
		"protocol":         g.Protocol,
		"relay_region":     rt.relayRegion,
	})
	rt.postSignedSessionEvent(g.JTI, "shadowed", body)
}

func parseBYOApproverKeys(raw string) (ed25519.PublicKey, []ed25519.PublicKey, map[string][]ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil, nil, nil
	}
	if strings.Contains(trimmed, "BEGIN PUBLIC KEY") && !strings.Contains(trimmed, "@") {
		pk, err := parseEd25519PubEnv(trimmed)
		if err != nil {
			return nil, nil, nil, err
		}
		return pk, []ed25519.PublicKey{pk}, nil, nil
	}
	var all []ed25519.PublicKey
	byEmail := make(map[string][]ed25519.PublicKey)
	for _, entry := range splitCSV(trimmed) {
		email, keyPart := splitOptionalEmailBinding(entry)
		pk, err := parseEd25519PubEnv(keyPart)
		if err != nil {
			return nil, nil, nil, err
		}
		all = append(all, pk)
		if email != "" {
			byEmail[email] = append(byEmail[email], pk)
		}
	}
	var first ed25519.PublicKey
	if len(all) > 0 {
		first = all[0]
	}
	if len(byEmail) == 0 {
		byEmail = nil
	}
	return first, all, byEmail, nil
}

func parseWebAuthnApproverKeys(csv string) ([]*ecdsa.PublicKey, map[string][]*ecdsa.PublicKey) {
	var out []*ecdsa.PublicKey
	byEmail := make(map[string][]*ecdsa.PublicKey)
	for _, item := range splitCSV(csv) {
		email, keyPart := splitOptionalEmailBinding(item)
		var der []byte
		if strings.Contains(keyPart, "BEGIN PUBLIC KEY") {
			if blk, _ := pem.Decode([]byte(keyPart)); blk != nil {
				der = blk.Bytes
			}
		} else {
			for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
				if b, err := enc.DecodeString(keyPart); err == nil {
					der = b
					break
				}
			}
		}
		if len(der) == 0 {
			continue
		}
		if parsed, err := x509.ParsePKIXPublicKey(der); err == nil {
			if ec, ok := parsed.(*ecdsa.PublicKey); ok && ec.Curve == elliptic.P256() {
				out = append(out, ec)
				if email != "" {
					byEmail[email] = append(byEmail[email], ec)
				}
			}
		}
	}
	if len(byEmail) == 0 {
		byEmail = nil
	}
	return out, byEmail
}

func splitOptionalEmailBinding(item string) (string, string) {
	item = strings.TrimSpace(item)
	for _, sep := range []string{"=", ":"} {
		idx := strings.Index(item, sep)
		if idx > 0 {
			cand := strings.ToLower(strings.TrimSpace(item[:idx]))
			rest := strings.TrimSpace(item[idx+1:])
			if strings.Contains(cand, "@") && !strings.ContainsAny(cand, " \t/\\") && rest != "" {
				return cand, rest
			}
		}
	}
	return "", item
}

func (rt *Runtime) startConnectorHeartbeatLoop(ctx context.Context) {
	if rt.apiBaseURL == "" || rt.clientCertPEM == nil || rt.clientSigner == nil {
		return
	}
	cli := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	sendOnce := func() {
		certPEM := rt.clientCertPEM()
		signer := rt.clientSigner()
		if len(certPEM) == 0 || signer == nil {
			return
		}
		hCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		rt.sessMu.Lock()
		activeCnt := len(rt.activeSessions)
		rt.sessMu.Unlock()
		body, _ := json.Marshal(map[string]any{
			"client_cert_pem": string(certPEM),
			"relay_region":    rt.relayRegion,
			"active_sessions": activeCnt,
			"version":         "v1.4.0",
		})
		req, err := http.NewRequestWithContext(hCtx, http.MethodPost, rt.apiBaseURL+"/v1/internal/connectors/heartbeat", bytes.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		if pop, perr := grant.SignPoPV2(signer, req.Method, req.URL.Path, req.URL.Host, time.Now().UTC().Unix(), body); perr == nil {
			req.Header.Set(grant.PoPHeaderName, pop)
		}
		resp, err := cli.Do(req)
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}
	go func() {
		sendOnce()
		tk := time.NewTicker(2 * time.Minute)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
				sendOnce()
			}
		}
	}()
}

func (rt *Runtime) startAWSDiscoveryLoop(ctx context.Context, sharedAuth *awsauth.Provider) {
	if os.Getenv("TG_DISCOVER_AWS_TAGS") != "1" {
		return
	}
	disc := &discovery.AWSDiscoverer{
		Region:        envOr("AWS_REGION", rt.relayRegion),
		TagKey:        envOr("TG_DISCOVER_TAG_KEY", "timedgate:access"),
		TagValue:      envOr("TG_DISCOVER_TAG_VALUE", "true"),
		CredsProvider: sharedAuth,
	}
	includeRDS := os.Getenv("TG_DISCOVER_AWS_RDS") != "0"
	cli := &http.Client{
		Timeout: 12 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	syncOnce := func() {
		dCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		var targets []discovery.DiscoveredTarget
		var err error
		if includeRDS {
			targets, err = disc.DiscoverAll(dCtx)
		} else {
			targets, err = disc.DiscoverEC2(dCtx)
		}
		if err != nil {
			log.Printf("[connector-discovery] AWS tag discovery warning: %v", err)
		}
		if len(targets) == 0 || rt.clientCertPEM == nil || rt.clientSigner == nil {
			return
		}
		certPEM := string(rt.clientCertPEM())
		signer := rt.clientSigner()
		if certPEM == "" || signer == nil {
			return
		}
		const batchSize = 100
		for start := 0; start < len(targets); start += batchSize {
			end := start + batchSize
			if end > len(targets) {
				end = len(targets)
			}
			body, _ := json.Marshal(map[string]any{
				"client_cert_pem": certPEM,
				"targets":         targets[start:end],
			})
			req, err := http.NewRequestWithContext(dCtx, http.MethodPost, rt.apiBaseURL+"/v1/internal/connectors/sync-targets", bytes.NewReader(body))
			if err != nil {
				return
			}
			req.Header.Set("Content-Type", "application/json")
			if pop, perr := grant.SignPoPV2(signer, req.Method, req.URL.Path, req.URL.Host, time.Now().UTC().Unix(), body); perr == nil {
				req.Header.Set(grant.PoPHeaderName, pop)
			}
			resp, err := cli.Do(req)
			if err != nil {
				log.Printf("[connector-discovery] sync-targets batch POST failed: %v", err)
				return
			}
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
				log.Printf("[connector-discovery] sync-targets HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
			}
			_ = resp.Body.Close()
		}
	}
	go func() {
		syncOnce()
		tk := time.NewTicker(2 * time.Minute)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
				syncOnce()
			}
		}
	}()
}
