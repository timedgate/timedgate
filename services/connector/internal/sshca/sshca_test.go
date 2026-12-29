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
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestOpenSSHCAMintAndBridgeProxy(t *testing.T) {
	stateDir := t.TempDir()
	ca, err := LoadOrCreate("", "", stateDir)
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}

	// Verify persistence across restarts
	ca2, err := LoadOrCreate("", "", filepath.Clean(stateDir))
	if err != nil || ca.AuthorizedCAKeyLine() != ca2.AuthorizedCAKeyLine() {
		t.Fatalf("SSH CA did not persist deterministically: %v", err)
	}
	if !strings.HasPrefix(ca.AuthorizedCAKeyLine(), "ssh-ed25519 ") {
		t.Fatalf("unexpected AuthorizedCAKeyLine: %s", ca.AuthorizedCAKeyLine())
	}

	// Mint ephemeral user certificate and verify security constraints!
	certSigner, cert, err := ca.MintSessionCertSigner("ubuntu", "alice@vendor.io", "jti-001", 15*time.Minute, "")
	if err != nil {
		t.Fatalf("MintSessionCertSigner: %v", err)
	}
	if cert.CertType != ssh.UserCert {
		t.Fatalf("expected UserCert, got %d", cert.CertType)
	}
	if len(cert.ValidPrincipals) != 1 || cert.ValidPrincipals[0] != "ubuntu" {
		t.Fatalf("unexpected principals: %v", cert.ValidPrincipals)
	}
	if _, hasPTY := cert.Extensions["permit-pty"]; !hasPTY || len(cert.Extensions) != 1 {
		t.Fatalf("expected ONLY permit-pty extension (zero port/agent/X11 forwarding!), got: %v", cert.Extensions)
	}

	// Spin up an in-memory upstream OpenSSH target server trusting ONLY our CA!
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	caPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(ca.AuthorizedCAKeyLine()))
	if err != nil {
		t.Fatal(err)
	}
	checker := &ssh.CertChecker{
		IsUserAuthority: func(auth ssh.PublicKey) bool {
			return bytes.Equal(auth.Marshal(), caPub.Marshal())
		},
	}
	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(c ssh.ConnMetadata, pubKey ssh.PublicKey) (*ssh.Permissions, error) {
			return checker.Authenticate(c, pubKey)
		},
	}
	srvCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		_, chans, reqs, serr := ssh.NewServerConn(conn, srvCfg)
		if serr != nil {
			return
		}
		go ssh.DiscardRequests(reqs)
		for newCh := range chans {
			if newCh.ChannelType() != "session" {
				_ = newCh.Reject(ssh.Prohibited, "only session allowed")
				continue
			}
			ch, chReqs, cerr := newCh.Accept()
			if cerr != nil {
				continue
			}
			go func() {
				defer ch.Close()
				for req := range chReqs {
					switch req.Type {
					case "exec":
						if req.WantReply {
							_ = req.Reply(true, nil)
						}
						_, _ = ch.Write([]byte("HELLO_EPHEMERAL_SSH_CA\n"))
						_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
						return
					default:
						if req.WantReply {
							_ = req.Reply(true, nil)
						}
					}
				}
			}()
		}
	}()

	// Dial upstream using the minted ephemeral certificate (zero static private keys!)
	upSSHClient, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
		User:            "ubuntu",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(certSigner)},
		HostKeyCallback: ssh.FixedHostKey(hostSigner.PublicKey()),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("upstream ssh.Dial with ephemeral CA cert failed: %v", err)
	}

	// Connect a downstream client through BridgeSSHProxy over a real loopback TCP socket!
	downLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer downLn.Close()

	var (
		mu         sync.Mutex
		capturedIn bytes.Buffer
		transcript bytes.Buffer
	)
	killCh := make(chan struct{})
	doneCh := make(chan error, 1)
	go func() {
		proxyDown, aerr := downLn.Accept()
		if aerr != nil {
			doneCh <- aerr
			return
		}
		doneCh <- BridgeSSHProxy(
			proxyDown,
			upSSHClient,
			"ubuntu",
			killCh,
			func(b []byte) bool {
				mu.Lock()
				capturedIn.Write(b)
				mu.Unlock()
				return true
			},
			&transcript,
		)
	}()

	downClient, err := net.DialTimeout("tcp", downLn.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer downClient.Close()

	sshClientConn, chans, reqs, err := ssh.NewClientConn(downClient, "target:22", &ssh.ClientConfig{
		User:            "ubuntu",
		Auth:            []ssh.AuthMethod{ssh.Password("timedgate")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("downstream ssh.NewClientConn failed: %v", err)
	}
	client := ssh.NewClient(sshClientConn, chans, reqs)
	defer client.Close()

	// Verify direct-tcpip port forwarding is strictly rejected by BridgeSSHProxy!
	if _, ferr := client.Dial("tcp", "169.254.169.254:80"); ferr == nil {
		t.Fatal("expected direct-tcpip port forwarding to be rejected by BridgeSSHProxy")
	}

	// Verify `exec` over ephemeral CA certificate succeeds!
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	stdoutPipe, err := sess.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Start("whoami"); err != nil {
		t.Fatalf("sess.Start: %v", err)
	}
	out, _ := io.ReadAll(stdoutPipe)
	_ = sess.Wait()
	_ = sess.Close()
	_ = client.Close()

	if !strings.Contains(string(out), "HELLO_EPHEMERAL_SSH_CA") {
		t.Fatalf("unexpected SSH output: %q", string(out))
	}
	<-doneCh
}

func TestBridgeSSHProxyNoClientAuthUserCheckAndHungUpstreamDisconnect(t *testing.T) {
	stateDir := t.TempDir()
	ca, err := LoadOrCreate("", "", stateDir)
	if err != nil {
		t.Fatal(err)
	}
	// Deterministic target host signer
	s1, err := ca.DeriveTargetHostSigner("target-123")
	if err != nil {
		t.Fatal(err)
	}
	s2, err := ca.DeriveTargetHostSigner("target-123")
	if err != nil || !bytes.Equal(s1.PublicKey().Marshal(), s2.PublicKey().Marshal()) {
		t.Fatal("expected DeriveTargetHostSigner to be deterministic for the same targetID")
	}

	// Upstream SSH server whose command intentionally holds stdout open until the SSH connection closes!
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	upHostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	srvCfg := &ssh.ServerConfig{NoClientAuth: true}
	srvCfg.AddHostKey(upHostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sc, chans, reqs, serr := ssh.NewServerConn(c, srvCfg)
				if serr != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					ch, chReqs, cerr := newCh.Accept()
					if cerr != nil {
						continue
					}
					go func() {
						defer ch.Close()
						for req := range chReqs {
							if req.WantReply {
								_ = req.Reply(true, nil)
							}
						}
						// Hold channel open until upstream SSH connection is torn down!
						_ = sc.Wait()
					}()
				}
			}(conn)
		}
	}()

	upClient, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
		User:            "ubuntu",
		HostKeyCallback: ssh.FixedHostKey(upHostSigner.PublicKey()),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Wrong downstream username with "none" auth MUST be rejected by ExpectedDownstreamUser!
	wrongLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer wrongLn.Close()
	go func() {
		wc, aerr := wrongLn.Accept()
		if aerr != nil {
			return
		}
		_ = BridgeSSHProxyWithOptions(wc, upClient, ProxyOptions{
			ExpectedDownstreamUser: "ubuntu",
			HostSigner:             s1,
		})
	}()
	cWrongB, err := net.DialTimeout("tcp", wrongLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, werr := ssh.NewClientConn(cWrongB, "target:22", &ssh.ClientConfig{
		User:            "attacker",
		HostKeyCallback: ssh.FixedHostKey(s1.PublicKey()),
		Timeout:         2 * time.Second,
	}); werr == nil {
		t.Fatal("expected downstream SSH user mismatch ('attacker' != 'ubuntu') to be rejected on NoClientAuth")
	}
	_ = cWrongB.Close()

	// Re-dial upstream (since previous BridgeSSHProxyWithOptions closed upClient on exit)
	upClient2, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
		User:            "ubuntu",
		HostKeyCallback: ssh.FixedHostKey(upHostSigner.PublicKey()),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 2. Abrupt downstream client disconnect while upstream process holds FD open MUST return in <1s (zero deadlock)!
	downLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer downLn.Close()

	bridgeDone := make(chan error, 1)
	go func() {
		dc, aerr := downLn.Accept()
		if aerr != nil {
			bridgeDone <- aerr
			return
		}
		bridgeDone <- BridgeSSHProxyWithOptions(dc, upClient2, ProxyOptions{
			ExpectedDownstreamUser: "ubuntu",
			HostSigner:             s1,
		})
	}()

	rawDown, err := net.DialTimeout("tcp", downLn.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cc, chans, reqs, err := ssh.NewClientConn(rawDown, "target:22", &ssh.ClientConfig{
		User:            "ubuntu",
		HostKeyCallback: ssh.FixedHostKey(s1.PublicKey()),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatalf("downstream NewClientConn: %v", err)
	}
	downSSH := ssh.NewClient(cc, chans, reqs)
	sess, err := downSSH.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Start("tail -f /dev/null"); err != nil {
		t.Fatal(err)
	}
	// Abruptly sever downstream TCP socket while upstream holds channel open!
	_ = rawDown.Close()

	select {
	case <-bridgeDone:
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("BridgeSSHProxyWithOptions deadlocked after downstream disconnect with open upstream channel")
	}
}

func TestBridgeSSHProxySFTPAtomicSuppressionNoRace(t *testing.T) {
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	srvCfg := &ssh.ServerConfig{NoClientAuth: true}
	srvCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	const sftpBinaryMarker = "SFTP_BINARY_PAYLOAD_DO_NOT_RECORD_998877"
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		_, chans, reqs, serr := ssh.NewServerConn(conn, srvCfg)
		if serr != nil {
			return
		}
		go ssh.DiscardRequests(reqs)
		for newCh := range chans {
			ch, chReqs, cerr := newCh.Accept()
			if cerr != nil {
				continue
			}
			go func(c ssh.Channel, rCh <-chan *ssh.Request) {
				defer c.Close()
				for req := range rCh {
					if req.Type == "subsystem" {
						if req.WantReply {
							_ = req.Reply(true, nil)
						}
						_, _ = c.Write([]byte(sftpBinaryMarker))
						_, _ = io.Copy(io.Discard, c)
						return
					}
				}
			}(ch, chReqs)
		}
	}()

	rawUp, err := net.DialTimeout("tcp", ln.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	upConn, upChans, upReqs, err := ssh.NewClientConn(rawUp, ln.Addr().String(), &ssh.ClientConfig{
		User:            "ubuntu",
		HostKeyCallback: ssh.FixedHostKey(hostSigner.PublicKey()),
	})
	if err != nil {
		t.Fatal(err)
	}
	upClient := ssh.NewClient(upConn, upChans, upReqs)

	downLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer downLn.Close()

	var transcript bytes.Buffer
	doneCh := make(chan error, 1)
	go func() {
		dc, aerr := downLn.Accept()
		if aerr != nil {
			doneCh <- aerr
			return
		}
		doneCh <- BridgeSSHProxyWithOptions(dc, upClient, ProxyOptions{
			ExpectedDownstreamUser: "ubuntu",
			HostSigner:             hostSigner,
			AllowSFTP:              true,
			TranscriptWriter:       &transcript,
		})
	}()

	rawDown, err := net.DialTimeout("tcp", downLn.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cc, chans, reqs, err := ssh.NewClientConn(rawDown, "target:22", &ssh.ClientConfig{
		User:            "ubuntu",
		HostKeyCallback: ssh.FixedHostKey(hostSigner.PublicKey()),
	})
	if err != nil {
		t.Fatal(err)
	}
	downClient := ssh.NewClient(cc, chans, reqs)
	sess, err := downClient.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	outPipe, _ := sess.StdoutPipe()
	inPipe, _ := sess.StdinPipe()
	if err := sess.RequestSubsystem("sftp"); err != nil {
		t.Fatalf("RequestSubsystem(sftp) failed: %v", err)
	}
	_, _ = inPipe.Write([]byte("rm -rf / # binary sftp stream should skip livewatch"))
	_ = inPipe.Close()
	got, _ := io.ReadAll(outPipe)
	_ = sess.Close()
	_ = downClient.Close()
	<-doneCh

	if string(got) != sftpBinaryMarker {
		t.Fatalf("expected SFTP payload %q, got %q", sftpBinaryMarker, string(got))
	}
	if strings.Contains(transcript.String(), sftpBinaryMarker) {
		t.Fatalf("binary SFTP payload leaked into audit transcript: %q", transcript.String())
	}
	if !strings.Contains(transcript.String(), "[subsystem: sftp enabled by bidirectional policy]") {
		t.Fatalf("expected SFTP audit marker in transcript, got %q", transcript.String())
	}
}

func TestLoadOrCreateOptionalKeyFileFallbackAndFailClosed(t *testing.T) {
	// 1. Optional keyFilePath not mounted (missing file in existing dir AND missing parent dir)
	//    with persistent stateDir -> falls back cleanly to stateDir and persists deterministically!
	stateDir := t.TempDir()
	missingFile := filepath.Join(t.TempDir(), "id_ed25519")
	ca1, err := LoadOrCreate("", missingFile, stateDir)
	if err != nil {
		t.Fatalf("expected fallback to stateDir when optional keyFilePath is missing: %v", err)
	}
	if !strings.HasPrefix(ca1.AuthorizedCAKeyLine(), "ssh-ed25519 ") {
		t.Fatalf("unexpected fallback CA pubkey: %s", ca1.AuthorizedCAKeyLine())
	}
	if _, statErr := os.Stat(filepath.Join(stateDir, "ssh_user_ca_ed25519")); statErr != nil {
		t.Fatalf("expected persisted CA key in stateDir: %v", statErr)
	}

	// Reload with missing parent directory -> must load the SAME persisted CA key from stateDir!
	missingDirFile := filepath.Join(t.TempDir(), "unmounted-secret-dir", "id_ed25519")
	ca2, err := LoadOrCreate("", missingDirFile, stateDir)
	if err != nil {
		t.Fatalf("expected fallback to stateDir when parent dir does not exist: %v", err)
	}
	if ca1.AuthorizedCAKeyLine() != ca2.AuthorizedCAKeyLine() {
		t.Fatalf("expected deterministic persisted CA key across fallback reloads: %s != %s", ca1.AuthorizedCAKeyLine(), ca2.AuthorizedCAKeyLine())
	}

	// 2. Missing keyFilePath with empty stateDir -> MUST still fail closed!
	if _, err := LoadOrCreate("", missingFile, ""); err == nil {
		t.Fatal("expected LoadOrCreate to fail closed when keyFilePath is missing and stateDir is empty")
	}

	// 3. Existing keyFilePath with insecure permissions (0644) -> MUST fail closed even when stateDir != ""!
	insecurePath := filepath.Join(t.TempDir(), "insecure_id_ed25519")
	validPEM, err := generateCAPEM()
	if err != nil {
		t.Fatalf("generateCAPEM: %v", err)
	}
	if err := os.WriteFile(insecurePath, validPEM, 0o644); err != nil {
		t.Fatalf("write insecure key: %v", err)
	}
	if _, err := LoadOrCreate("", insecurePath, stateDir); err == nil {
		t.Fatal("expected LoadOrCreate to fail closed on 0644 keyFilePath instead of falling back")
	}

	// 4. Existing keyFilePath with corrupt PEM (strict 0600) -> MUST fail closed even when stateDir != ""!
	corruptPath := filepath.Join(t.TempDir(), "corrupt_id_ed25519")
	if err := os.WriteFile(corruptPath, []byte("not-a-valid-openssh-private-key"), 0o600); err != nil {
		t.Fatalf("write corrupt key: %v", err)
	}
	if _, err := LoadOrCreate("", corruptPath, stateDir); err == nil {
		t.Fatal("expected LoadOrCreate to fail closed on corrupt PEM keyFilePath instead of falling back")
	}
}

func TestBashASTTransferExecRegressions(t *testing.T) {
	// 1. Direct AST-parsed tricky Bash transfer constructs (verifying mvdan.cc/sh/v3/syntax AST itself blocks them!).
	forbidden := []struct {
		name string
		cmd  string
	}{
		// Nested command substitutions & backticks
		{"nested_cmdsubst_scp", `echo $(echo $(echo $(scp -f /etc/passwd)))`},
		{"nested_backtick_sftp", "echo `echo \\`/usr/lib/openssh/sftp-server\\``"},
		// Process substitution
		{"procsubst_scp", `cat <(scp -t /tmp)`},
		{"procsubst_rsync_server", `diff <(rsync --server . /etc/passwd) /dev/null`},
		// Function definitions hiding transfer commands
		{"func_posix_hex_scp", `xfer() { $'\x73\x63\x70' -f /etc/passwd; }`},
		{"func_bash_keyword_sftp", `function grab { /usr/libexec/openssh/sftp-server; }`},
		// ANSI-C hex & octal escapes + NUL truncation
		{"ansic_hex_scp_flag", `$'\x73\x63\x70' $'\x2d\x74' /tmp`},
		{"ansic_octal_scp_flag", `$'\163\143\160' $'\055\146' /etc/passwd`},
		{"ansic_hex_sftp_concat", `$'\x73\x66\x74\x70'-server`},
		{"ansic_octal_rsync_nul", `$'\162\163\171\156\143' $'--server\c@decoy' .`},
		// Compound statements: for / while / case / if / subshell / brace group
		{"for_clause_scp", `for i in 1; do \scp -pt /tmp; done`},
		{"while_clause_internal_sftp", `while false; do internal-sftp; done`},
		{"case_clause_rsync_server", `case x in x) /usr/bin/rsync --server . /tmp ;; esac`},
		{"if_subshell_sftp", `if true; then (sftp-server); fi`},
		{"brace_group_scp_attached_path", `{ scp -f/etc/passwd; }`},
		// eval & bash -c recursive AST parsing
		{"eval_hex_scp", `eval $'\x73\x63\x70' -f /etc/passwd`},
		{"bash_dash_c_rsync_server", `bash -eu -c 'rsync --server . /etc/passwd'`},
		{"sh_dash_c_octal_sftp", `sh -c $'\163\146\164\160-server'`},
		// Heredocs to shells + decoy unclosed quote in non-shell heredoc
		{"bash_heredoc_scp", "bash <<'EOF'\n$'\\x73\\x63\\x70' -t /tmp\nEOF\n"},
		{"cat_heredoc_piped_to_sh_sftp", "cat <<'EOF' | /bin/sh\nsftp-server\nEOF\n"},
		{"decoy_heredoc_then_hex_scp", "cat <<'EOF'\n' \" $(\nEOF\n$'\\x73\\x63\\x70' -f /etc/passwd\n"},
		// Wrapper chains + inline redirections
		{"wrapper_sudo_env_command_scp", `sudo -u root env FOO=1 command -p /usr/bin/scp >/dev/null -pt /tmp`},
		{"wrapper_exec_sftp", `exec -a ls /usr/lib/openssh/sftp-server`},
		// Parameter default & IFS splitting
		{"param_default_scp", `${x:-scp} ${y:--f} /etc/passwd`},
		{"ifs_split_rsync", `rsync${IFS}--server${IFS}.`},
	}

	for _, tc := range forbidden {
		t.Run("AST/"+tc.name, func(t *testing.T) {
			if !isForbiddenTransferExecAST(tc.cmd) {
				t.Fatalf("isForbiddenTransferExecAST(%q) = false, want true", tc.cmd)
			}
			if !isForbiddenTransferExec(tc.cmd) {
				t.Fatalf("isForbiddenTransferExec(%q) = false, want true", tc.cmd)
			}
		})
	}

	// 2. Fail-safe partial / unclosed syntax MUST still be blocked via recovery + fallback!
	partial := []string{
		`scp -f /etc/passwd; echo "unclosed`,
		`sftp-server; echo 'unclosed`,
		"bash <<'EOF'\nrsync --server . /tmp\n",
	}
	for _, cmd := range partial {
		if !isForbiddenTransferExec(cmd) {
			t.Fatalf("partial isForbiddenTransferExec(%q) = false, want true", cmd)
		}
	}

	// 3. Benign commands MUST NOT trigger false positives!
	benign := []string{
		`scp -F /etc/ssh/ssh_config local.txt host:/tmp/`,
		`scp "a;b" host:/tmp`,
		`rsync -av ./src/ ./dst/`,
		`bash -c 'ls -la /tmp'`,
		`f() { ls -la /var/log; }`,
		`for i in 1 2; do echo "$i"; done`,
		`rm -rf "${BUILD_DIR:?}"/*`,
	}
	for _, cmd := range benign {
		if isForbiddenTransferExecAST(cmd) {
			t.Fatalf("benign isForbiddenTransferExecAST(%q) = true, want false", cmd)
		}
		if isForbiddenTransferExec(cmd) {
			t.Fatalf("benign isForbiddenTransferExec(%q) = true, want false", cmd)
		}
	}

	// 4. Adversarial deep-nesting & oversized DoS inputs MUST stay fast and bounded!
	adversarial := []string{
		strings.Repeat("$(", 2000) + "echo ok" + strings.Repeat(")", 2000),
		strings.Repeat("${x:-", 500) + "echo ok" + strings.Repeat("}", 500),
		strings.Repeat("{ ", 2000) + "echo ok" + strings.Repeat("; }", 2000),
		strings.Repeat("echo ok; ", 4000),
		strings.Repeat("a", 65536),
	}
	start := time.Now()
	for _, adv := range adversarial {
		_ = isForbiddenTransferExecAST(adv)
	}
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("sshca AST parser exceeded DoS latency budget on adversarial inputs: %v", elapsed)
	}
}
