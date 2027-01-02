package sshca

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func newTestHostSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func startMockUpstreamSSH(t *testing.T, handler func(newCh ssh.NewChannel)) (string, ssh.Signer, func()) {
	t.Helper()
	hostSigner := newTestHostSigner(t)
	srvCfg := &ssh.ServerConfig{NoClientAuth: true}
	srvCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, chans, reqs, serr := ssh.NewServerConn(c, srvCfg)
				if serr != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					go handler(newCh)
				}
			}(conn)
		}
	}()
	return ln.Addr().String(), hostSigner, func() { _ = ln.Close() }
}

func startBridgedSession(t *testing.T, upAddr string, upHost ssh.Signer, opts ProxyOptions, downCfg *ssh.ClientConfig) (*ssh.Client, <-chan error, error) {
	t.Helper()
	upClient, err := ssh.Dial("tcp", upAddr, &ssh.ClientConfig{
		User:            "ubuntu",
		HostKeyCallback: ssh.FixedHostKey(upHost.PublicKey()),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial mock upstream: %v", err)
	}

	downLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = upClient.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = downLn.Close() })

	bridgeDone := make(chan error, 1)
	go func() {
		dc, aerr := downLn.Accept()
		if aerr != nil {
			_ = upClient.Close()
			bridgeDone <- aerr
			return
		}
		bridgeDone <- BridgeSSHProxyWithOptions(dc, upClient, opts)
	}()

	rawDown, err := net.DialTimeout("tcp", downLn.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cc, chans, reqs, err := ssh.NewClientConn(rawDown, "target:22", downCfg)
	if err != nil {
		_ = rawDown.Close()
		return nil, bridgeDone, err
	}
	return ssh.NewClient(cc, chans, reqs), bridgeDone, nil
}

func TestCA1_ChannelStateMachineAndFailedSFTPDoesNotBlindIPS(t *testing.T) {
	// Upstream rejects subsystem:sftp, accepts shell and exec, and echoes stdin.
	upAddr, upHost, stopUp := startMockUpstreamSSH(t, func(newCh ssh.NewChannel) {
		ch, reqs, err := newCh.Accept()
		if err != nil {
			return
		}
		defer ch.Close()
		for r := range reqs {
			switch r.Type {
			case "subsystem":
				if r.WantReply {
					_ = r.Reply(false, nil)
				}
			case "shell":
				if r.WantReply {
					_ = r.Reply(true, nil)
				}
				_, _ = io.Copy(ch, ch)
				return
			case "exec":
				if r.WantReply {
					_ = r.Reply(true, nil)
				}
				_, _ = ch.Write([]byte("EXEC_OK\n"))
				return
			default:
				if r.WantReply {
					_ = r.Reply(true, nil)
				}
			}
		}
	})
	defer stopUp()

	var blockedCount atomic.Int32
	var transcript bytes.Buffer
	client, bridgeDone, err := startBridgedSession(t, upAddr, upHost, ProxyOptions{
		ExpectedDownstreamUser: "ubuntu",
		HostSigner:             upHost,
		AllowSFTP:              true,
		TranscriptWriter:       &transcript,
		NewChannelInputCallback: func() func([]byte) bool {
			return func(b []byte) bool {
				if strings.Contains(string(b), "rm -rf /") {
					blockedCount.Add(1)
					return false
				}
				return true
			}
		},
	}, &ssh.ClientConfig{
		User:            "ubuntu",
		HostKeyCallback: ssh.FixedHostKey(upHost.PublicKey()),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}

	// 1. Attempt subsystem:sftp (upstream rejects!) -> then start shell on same channel -> IPS MUST NOT be blinded!
	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.RequestSubsystem("sftp"); err == nil {
		t.Fatal("expected rejected upstream sftp subsystem to fail")
	}
	inPipe, err := sess.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Shell(); err != nil {
		t.Fatalf("shell after rejected sftp failed: %v", err)
	}
	// Try to send a forbidden command AFTER shell started; also try second action (subsystem:sftp) on active shell!
	if err := sess.RequestSubsystem("sftp"); err == nil {
		t.Fatal("expected subsystem:sftp after active shell to be rejected by RFC 4254 §6.5 state machine")
	}
	_, _ = inPipe.Write([]byte("rm -rf /\n"))
	_ = inPipe.Close()
	_ = sess.Wait()
	_ = sess.Close()
	_ = client.Close()
	<-bridgeDone

	if blockedCount.Load() == 0 {
		t.Fatal("IPS was blinded after failed sftp subsystem or post-shell subsystem request!")
	}
}

func TestCA2_DirectTCPIPHardening(t *testing.T) {
	var upstreamExtra []byte
	var extraMu sync.Mutex

	upAddr, upHost, stopUp := startMockUpstreamSSH(t, func(newCh ssh.NewChannel) {
		if newCh.ChannelType() == "direct-tcpip" {
			extraMu.Lock()
			upstreamExtra = append([]byte(nil), newCh.ExtraData()...)
			extraMu.Unlock()
			ch, reqs, err := newCh.Accept()
			if err != nil {
				return
			}
			go ssh.DiscardRequests(reqs)
			defer ch.Close()
			// Read until EOF (half-close), then write response (verifies BOTH <-doneFwd awaited!)
			reqData, _ := io.ReadAll(ch)
			_, _ = ch.Write([]byte("ECHO:" + string(reqData)))
			_ = ch.CloseWrite()
			return
		}
		_ = newCh.Reject(ssh.Prohibited, "unexpected")
	})
	defer stopUp()

	var transcript bytes.Buffer
	client, bridgeDone, err := startBridgedSession(t, upAddr, upHost, ProxyOptions{
		ExpectedDownstreamUser: "ubuntu",
		HostSigner:             upHost,
		AllowLoopbackForward:   true,
		TranscriptWriter:       &transcript,
	}, &ssh.ClientConfig{
		User:            "ubuntu",
		HostKeyCallback: ssh.FixedHostKey(upHost.PublicKey()),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}

	// 1. "localhost" MUST be rejected!
	if _, derr := client.Dial("tcp", "localhost:8080"); derr == nil {
		t.Fatal("expected direct-tcpip to 'localhost' to be rejected")
	}
	// 2. Non-loopback MUST be rejected!
	if _, derr := client.Dial("tcp", "169.254.169.254:80"); derr == nil {
		t.Fatal("expected direct-tcpip to 169.254.169.254 to be rejected")
	}

	// 3. Trailing smuggled bytes in ExtraData MUST be rejected fail-closed!
	fwdStruct := struct {
		DestAddr string
		DestPort uint32
		OrigAddr string
		OrigPort uint32
	}{"127.0.0.1", 8080, "127.0.0.1", 50000}
	smuggled := append(ssh.Marshal(fwdStruct), []byte("TRAILING_SMUGGLED_BYTES")...)
	if _, _, serr := client.OpenChannel("direct-tcpip", smuggled); serr == nil {
		t.Fatal("expected direct-tcpip with trailing smuggled ExtraData bytes to be rejected")
	}

	// 4. Literal 127.0.0.1 MUST succeed, be canonically re-marshaled, logged to transcript,
	// and preserve half-closed response (both <-doneFwd awaited)!
	ch, reqs, err := client.OpenChannel("direct-tcpip", ssh.Marshal(fwdStruct))
	if err != nil {
		t.Fatalf("literal 127.0.0.1 direct-tcpip failed: %v", err)
	}
	go ssh.DiscardRequests(reqs)
	_, _ = ch.Write([]byte("PING"))
	_ = ch.CloseWrite()
	resp, _ := io.ReadAll(ch)
	_ = ch.Close()

	// 5. Literal ::1 MUST also succeed and be logged to transcript!
	fwdV6 := struct {
		DestAddr string
		DestPort uint32
		OrigAddr string
		OrigPort uint32
	}{"::1", 9090, "::1", 50001}
	ch6, reqs6, err := client.OpenChannel("direct-tcpip", ssh.Marshal(fwdV6))
	if err != nil {
		t.Fatalf("literal ::1 direct-tcpip failed: %v", err)
	}
	go ssh.DiscardRequests(reqs6)
	_, _ = ch6.Write([]byte("V6"))
	_ = ch6.CloseWrite()
	resp6, _ := io.ReadAll(ch6)
	_ = ch6.Close()

	_ = client.Close()
	<-bridgeDone

	if string(resp) != "ECHO:PING" {
		t.Fatalf("expected half-closed response 'ECHO:PING', got %q", string(resp))
	}
	if string(resp6) != "ECHO:V6" {
		t.Fatalf("expected half-closed IPv6 response 'ECHO:V6', got %q", string(resp6))
	}
	extraMu.Lock()
	gotExtra := upstreamExtra
	extraMu.Unlock()
	if !bytes.Equal(gotExtra, ssh.Marshal(fwdV6)) {
		t.Fatalf("expected canonical re-marshaled ExtraData, got len=%d vs want %d", len(gotExtra), len(ssh.Marshal(fwdV6)))
	}
	if !strings.Contains(transcript.String(), "[direct-tcpip -> 127.0.0.1:8080]") || !strings.Contains(transcript.String(), "[direct-tcpip -> ::1:9090]") {
		t.Fatalf("expected direct-tcpip audit entries in transcript, got %q", transcript.String())
	}
}

func TestCA3_BlockLegacySCPAndSFTPServerExecWhenSFTPDisabled(t *testing.T) {
	var executed []string
	var execMu sync.Mutex

	upAddr, upHost, stopUp := startMockUpstreamSSH(t, func(newCh ssh.NewChannel) {
		ch, reqs, err := newCh.Accept()
		if err != nil {
			return
		}
		defer ch.Close()
		for r := range reqs {
			if r.Type == "exec" {
				var msg struct{ Command string }
				_ = ssh.Unmarshal(r.Payload, &msg)
				execMu.Lock()
				executed = append(executed, msg.Command)
				execMu.Unlock()
				if r.WantReply {
					_ = r.Reply(true, nil)
				}
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
				return
			}
			if r.WantReply {
				_ = r.Reply(true, nil)
			}
		}
	})
	defer stopUp()

	client, bridgeDone, err := startBridgedSession(t, upAddr, upHost, ProxyOptions{
		ExpectedDownstreamUser: "ubuntu",
		HostSigner:             upHost,
		AllowSFTP:              false,
	}, &ssh.ClientConfig{
		User:            "ubuntu",
		HostKeyCallback: ssh.FixedHostKey(upHost.PublicKey()),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}

	forbidden := []string{
		"scp -t /tmp/evil",
		"scp -r -p -f /etc/passwd",
		"/usr/bin/scp -O -t /tmp",
		"/usr/lib/openssh/sftp-server",
		"rsync --server --sender -vlogDtpre.iLsfxCIvu . /etc/passwd",
		`'s'cp -f /etc/passwd`,
	}
	for _, cmd := range forbidden {
		sess, serr := client.NewSession()
		if serr != nil {
			t.Fatal(serr)
		}
		if rerr := sess.Start(cmd); rerr == nil {
			t.Fatalf("expected forbidden transfer exec %q to be rejected when AllowSFTP=false", cmd)
		}
		_ = sess.Close()
	}

	// Normal exec command MUST still succeed!
	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Run("echo safe"); err != nil {
		t.Fatalf("expected normal exec to succeed, got %v", err)
	}
	_ = sess.Close()
	_ = client.Close()
	<-bridgeDone

	execMu.Lock()
	defer execMu.Unlock()
	if len(executed) != 1 || executed[0] != "echo safe" {
		t.Fatalf("expected ONLY 'echo safe' to reach upstream, got %v", executed)
	}
}

func TestCA4_CA5_CertTTLPrincipalKeyIDAndSourceAddressValidation(t *testing.T) {
	ca, err := LoadOrCreate("", "", "")
	if err != nil {
		t.Fatal(err)
	}

	// TTL bounds
	if _, _, err := ca.MintSessionCertSigner("ubuntu", "a@b.io", "jti1", 0, ""); err == nil {
		t.Fatal("expected ttl=0 to fail")
	}
	if _, _, err := ca.MintSessionCertSigner("ubuntu", "a@b.io", "jti1", MaxCertTTL+time.Second, ""); err == nil {
		t.Fatal("expected ttl > MaxCertTTL to fail")
	}

	// Principal validation
	for _, badPrincipal := range []string{"", "1user", "-dash", "root;id", "user name", "ubuntu\n", strings.Repeat("a", 65)} {
		if _, _, err := ca.MintSessionCertSigner(badPrincipal, "a@b.io", "jti1", time.Hour, ""); err == nil {
			t.Fatalf("expected invalid principal %q to fail", badPrincipal)
		}
	}

	// KeyId validation (empty, control chars, whitespace, quotes, >256 bytes)
	for _, tc := range [][2]string{
		{"", "jti1"},
		{"a@b.io", ""},
		{"a@b.io\nfake", "jti1"},
		{"a b@c.io", "jti1"},
		{"a\"@b.io", "jti1"},
		{"a@b.io", "jti'1"},
		{strings.Repeat("x", 250), "jti1"},
	} {
		if _, _, err := ca.MintSessionCertSigner("ubuntu", tc[0], tc[1], time.Hour, ""); err == nil {
			t.Fatalf("expected invalid KeyId (%q, %q) to fail", tc[0], tc[1])
		}
	}

	// ForceCommand NUL byte rejected
	if _, _, err := ca.MintSessionCertSigner("ubuntu", "a@b.io", "jti1", time.Hour, "ls\x00rm"); err == nil {
		t.Fatal("expected NUL byte in forceCommand to fail")
	}

	// SourceAddress validation + MintSessionCertSignerWithOptions
	if _, _, err := ca.MintSessionCertSignerWithOptions("ubuntu", "a@b.io", "jti1", time.Hour, CertOptions{
		SourceAddress: "not-a-cidr",
	}); err == nil {
		t.Fatal("expected malformed SourceAddress to fail")
	}
	_, cert, err := ca.MintSessionCertSignerWithOptions("_svc.user-1", "alice@vendor.io", "jti-99", MaxCertTTL, CertOptions{
		ForceCommand:  "/usr/bin/id",
		SourceAddress: "10.0.0.1/32,192.168.1.0/24",
	})
	if err != nil {
		t.Fatalf("expected valid MintSessionCertSignerWithOptions to succeed, got %v", err)
	}
	if cert.CriticalOptions["source-address"] != "10.0.0.1/32,192.168.1.0/24" {
		t.Fatalf("unexpected source-address critical option: %v", cert.CriticalOptions)
	}
	if cert.CriticalOptions["force-command"] != "/usr/bin/id" {
		t.Fatalf("unexpected force-command critical option: %v", cert.CriticalOptions)
	}
}

func TestCA6_StrictPinnedHostKeyCallback(t *testing.T) {
	if _, err := ParsePinnedHostKeyCallbackStrict(""); err == nil {
		t.Fatal("expected ParsePinnedHostKeyCallbackStrict('') to fail closed")
	}
	if _, err := ParsePinnedHostKeyCallbackStrict("   "); err == nil {
		t.Fatal("expected ParsePinnedHostKeyCallbackStrict whitespace to fail closed")
	}
	s := newTestHostSigner(t)
	line := string(ssh.MarshalAuthorizedKey(s.PublicKey()))
	cb, err := ParsePinnedHostKeyCallbackStrict(line)
	if err != nil || cb == nil {
		t.Fatalf("expected valid pinned key to succeed, got err=%v", err)
	}
	// Backwards-compat ParsePinnedHostKeyCallback("") still returns non-nil fallback.
	fb, err := ParsePinnedHostKeyCallback("")
	if err != nil || fb == nil {
		t.Fatalf("expected ParsePinnedHostKeyCallback('') compat fallback, got err=%v", err)
	}
}

func TestCA7_ExpectedPasswordAndEnvAllowlist(t *testing.T) {
	var seenEnv []string
	var envMu sync.Mutex

	upAddr, upHost, stopUp := startMockUpstreamSSH(t, func(newCh ssh.NewChannel) {
		ch, reqs, err := newCh.Accept()
		if err != nil {
			return
		}
		defer ch.Close()
		for r := range reqs {
			switch r.Type {
			case "env":
				var msg struct{ Name, Value string }
				_ = ssh.Unmarshal(r.Payload, &msg)
				envMu.Lock()
				seenEnv = append(seenEnv, msg.Name+"="+msg.Value)
				envMu.Unlock()
				if r.WantReply {
					_ = r.Reply(true, nil)
				}
			case "exec":
				if r.WantReply {
					_ = r.Reply(true, nil)
				}
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
				return
			default:
				if r.WantReply {
					_ = r.Reply(true, nil)
				}
			}
		}
	})
	defer stopUp()

	opts := ProxyOptions{
		ExpectedDownstreamUser: "ubuntu",
		ExpectedPassword:       "super-secret-grant-token-123",
		HostSigner:             upHost,
	}

	// 1. NoClientAuth ("none") MUST fail when ExpectedPassword is set!
	if _, bd, err := startBridgedSession(t, upAddr, upHost, opts, &ssh.ClientConfig{
		User:            "ubuntu",
		HostKeyCallback: ssh.FixedHostKey(upHost.PublicKey()),
		Timeout:         2 * time.Second,
	}); err == nil {
		t.Fatal("expected 'none' auth to be rejected when ExpectedPassword is set")
	} else {
		<-bd
	}

	// 2. Wrong password MUST fail!
	if _, bd, err := startBridgedSession(t, upAddr, upHost, opts, &ssh.ClientConfig{
		User:            "ubuntu",
		Auth:            []ssh.AuthMethod{ssh.Password("wrong-password")},
		HostKeyCallback: ssh.FixedHostKey(upHost.PublicKey()),
		Timeout:         2 * time.Second,
	}); err == nil {
		t.Fatal("expected wrong password to be rejected")
	} else {
		<-bd
	}

	// 3. Exact ExpectedPassword succeeds + CA-9 env allowlist test!
	client, bridgeDone, err := startBridgedSession(t, upAddr, upHost, opts, &ssh.ClientConfig{
		User:            "ubuntu",
		Auth:            []ssh.AuthMethod{ssh.Password("super-secret-grant-token-123")},
		HostKeyCallback: ssh.FixedHostKey(upHost.PublicKey()),
		Timeout:         2 * time.Second,
	})
	if err != nil {
		t.Fatalf("expected correct ExpectedPassword to succeed, got %v", err)
	}
	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Setenv("TERM", "xterm-256color"); err != nil {
		t.Fatalf("expected TERM env to be allowed, got %v", err)
	}
	if err := sess.Setenv("LD_PRELOAD", "/tmp/evil.so"); err == nil {
		t.Fatal("expected LD_PRELOAD env to be rejected")
	}
	if err := sess.Setenv("BASH_ENV", "/tmp/pwn.sh"); err == nil {
		t.Fatal("expected BASH_ENV env to be rejected")
	}
	if err := sess.Run("true"); err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	_ = sess.Close()
	_ = client.Close()
	<-bridgeDone

	envMu.Lock()
	defer envMu.Unlock()
	if len(seenEnv) != 1 || seenEnv[0] != "TERM=xterm-256color" {
		t.Fatalf("expected ONLY TERM=xterm-256color to reach upstream, got %v", seenEnv)
	}
}

func TestCA8_ZeroizeAndStrictKeyFilePermissions(t *testing.T) {
	dir := t.TempDir()
	ca, err := LoadOrCreate("", "", dir)
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	keyPath := filepath.Join(dir, "ssh_user_ca_ed25519")
	fi, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected CA private key mode 0600, got %#o", fi.Mode().Perm())
	}

	// Capture backing slice reference before Zeroize to verify actual memory wipe!
	privRef := ca.ed25519Priv
	macRef := ca.hostKeyMAC
	if len(privRef) == 0 || len(macRef) == 0 {
		t.Fatal("expected non-empty ed25519Priv and hostKeyMAC before Zeroize")
	}
	ca.Zeroize()
	for i, b := range privRef {
		if b != 0 {
			t.Fatalf("expected ed25519Priv byte %d to be zeroed after Zeroize()", i)
		}
	}
	for i, b := range macRef {
		if b != 0 {
			t.Fatalf("expected hostKeyMAC byte %d to be zeroed after Zeroize()", i)
		}
	}
	if _, _, err := ca.MintSessionCertSigner("ubuntu", "a@b.io", "jti1", time.Minute, ""); err == nil {
		t.Fatal("expected MintSessionCertSigner to fail after Zeroize()")
	}

	// Reject loading CA key with insecure permissions (0o644) via BOTH stateDir and keyFilePath!
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate("", "", dir); err == nil {
		t.Fatal("expected LoadOrCreate(stateDir) to reject 0644 private key file")
	}
	if _, err := LoadOrCreate("", keyPath, ""); err == nil {
		t.Fatal("expected LoadOrCreate(keyFilePath) to reject 0644 private key file")
	}
	// Reject group-writable or owner-writable+group-readable 0640, while accepting read-only K8s fsGroup Secret 0440
	if err := os.Chmod(keyPath, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate("", keyPath, ""); err == nil {
		t.Fatal("expected LoadOrCreate(keyFilePath) to reject 0640 private key file")
	}
	if err := os.Chmod(keyPath, 0o440); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate("", keyPath, ""); err != nil {
		t.Fatalf("expected LoadOrCreate(keyFilePath) to accept read-only 0440 K8s Secret projection, got %v", err)
	}
	_ = os.Chmod(keyPath, 0o600)
}

func TestCA7_LegacyBridgeSynchronizesSharedInspectCallback(t *testing.T) {
	upAddr, upHost, stopUp := startMockUpstreamSSH(t, func(newCh ssh.NewChannel) {
		ch, reqs, err := newCh.Accept()
		if err != nil {
			return
		}
		defer ch.Close()
		for r := range reqs {
			if r.WantReply {
				_ = r.Reply(true, nil)
			}
			if r.Type == "exec" {
				_, _ = io.Copy(io.Discard, ch)
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
				return
			}
		}
	})
	defer stopUp()

	upClient, err := ssh.Dial("tcp", upAddr, &ssh.ClientConfig{
		User:            "ubuntu",
		HostKeyCallback: ssh.FixedHostKey(upHost.PublicKey()),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	downLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer downLn.Close()

	// Intentionally UNSYNCHRONIZED slice/counter accessed from multiple concurrent SSH channels:
	// BridgeSSHProxy MUST synchronize onInputChunk internally so -race reports zero races!
	totalBytes := 0
	bridgeDone := make(chan error, 1)
	go func() {
		dc, aerr := downLn.Accept()
		if aerr != nil {
			bridgeDone <- aerr
			return
		}
		bridgeDone <- BridgeSSHProxy(dc, upClient, "ubuntu", nil, func(b []byte) bool {
			totalBytes += len(b)
			return true
		}, nil)
	}()

	rawDown, err := net.DialTimeout("tcp", downLn.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cc, chans, reqs, err := ssh.NewClientConn(rawDown, "target:22", &ssh.ClientConfig{
		User:            "ubuntu",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	client := ssh.NewClient(cc, chans, reqs)

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sess, serr := client.NewSession()
			if serr != nil {
				return
			}
			inPipe, _ := sess.StdinPipe()
			if err := sess.Start("echo hi"); err == nil {
				_, _ = inPipe.Write([]byte("stdin payload\n"))
				_ = inPipe.Close()
				_ = sess.Wait()
			}
			_ = sess.Close()
		}()
	}
	wg.Wait()
	_ = client.Close()
	<-bridgeDone

	if totalBytes == 0 {
		t.Fatal("expected synchronized onInputChunk to observe bytes across concurrent channels")
	}
}
