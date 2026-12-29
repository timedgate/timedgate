package sshca

import (
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/timedgate/timedgate/services/connector/internal/livewatch"
	"golang.org/x/crypto/ssh"
)

func TestLoop4_P0_1_And_P1_4_ContextAwareUnwrapAndContinuations(t *testing.T) {
	forbidden := []string{
		// P0 #1: double-quoted $'\x00' must NOT open ANSI-C quote across the command
		"echo \"$'\x00\" && s\\cp -f /etc/passwd # '",
		"echo \\$'\\x00\\' && s\\cp -f /etc/passwd # '",
		"echo \"$'\" && $'scp\\x00x' -f /etc/passwd",
		"echo '$\\\"' && $'sftp-server\\x00x' # \"",
		// P1 #4: # comment quotes & \$' escape in stripExecPOSIXLineContinuations
		"echo hi # '\ns\\\ncp -f /etc/passwd",
		"echo \\$'\\' && s\\\ncp -f /etc/passwd # '",
	}
	for _, cmd := range forbidden {
		if !isForbiddenTransferExec(cmd) {
			t.Fatalf("isForbiddenTransferExec(%q): expected true, got false", cmd)
		}
	}
}

func TestLoop4_P1_2_PrePtyReqPipelinedDataAndLatePtyReqRejected(t *testing.T) {
	var stdinReceived []string
	var mu sync.Mutex

	upAddr, upHost, stopUp := startMockUpstreamSSH(t, func(newCh ssh.NewChannel) {
		ch, reqs, err := newCh.Accept()
		if err != nil {
			return
		}
		defer ch.Close()
		for r := range reqs {
			switch r.Type {
			case "pty-req":
				if r.WantReply {
					_ = r.Reply(true, nil)
				}
			case "shell":
				if r.WantReply {
					_ = r.Reply(true, nil)
				}
				data, _ := io.ReadAll(ch)
				mu.Lock()
				stdinReceived = append(stdinReceived, string(data))
				mu.Unlock()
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

	var ptyBlocked atomic.Int32
	var nonPTYBlocked atomic.Int32
	var ptyWatcherCreated atomic.Int32
	var nonPTYWatcherCreated atomic.Int32

	opts := ProxyOptions{
		ExpectedDownstreamUser: "ubuntu",
		HostSigner:             upHost,
		NewChannelInputCallback: func() func([]byte) bool {
			ptyWatcherCreated.Add(1)
			var lw livewatch.LineWatcher
			return func(chunk []byte) bool {
				if a := lw.FeedPasteDelta(chunk); a != nil && a.Severity == "CRITICAL" {
					ptyBlocked.Add(1)
					return false
				}
				return true
			}
		},
		NewNonPTYChannelInputCallback: func() func([]byte) bool {
			nonPTYWatcherCreated.Add(1)
			var lw livewatch.LineWatcher
			return func(chunk []byte) bool {
				if a := lw.FeedNonPTYBytes(chunk); a != nil && a.Severity == "CRITICAL" {
					nonPTYBlocked.Add(1)
					return false
				}
				return true
			}
		},
	}

	client, bridgeDone, err := startBridgedSession(t, upAddr, upHost, opts, &ssh.ClientConfig{
		User:            "ubuntu",
		HostKeyCallback: ssh.FixedHostKey(upHost.PublicKey()),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}

	// 1. Pre-pty-req pipelined SSH_MSG_CHANNEL_DATA("rm -rf ") followed by pty-req, shell, and "/\n"
	// MUST stay in the SAME PTY watcher with zero split and MUST be blocked!
	ch, reqs, err := client.OpenChannel("session", nil)
	if err != nil {
		t.Fatalf("OpenChannel: %v", err)
	}
	go ssh.DiscardRequests(reqs)

	if _, err := ch.Write([]byte("rm -rf ")); err != nil {
		t.Fatalf("pre-pty-req write: %v", err)
	}
	// Give the proxy goroutine time to verify it waits on modeReady instead of inspecting early.
	time.Sleep(30 * time.Millisecond)

	ptyPayload := ssh.Marshal(struct {
		Term     string
		Columns  uint32
		Rows     uint32
		Width    uint32
		Height   uint32
		Modelist string
	}{Term: "xterm-256color", Columns: 80, Rows: 24})
	ok, err := ch.SendRequest("pty-req", true, ptyPayload)
	if err != nil || !ok {
		t.Fatalf("pty-req before shell failed: ok=%v err=%v", ok, err)
	}
	ok, err = ch.SendRequest("shell", true, nil)
	if err != nil || !ok {
		t.Fatalf("shell failed: ok=%v err=%v", ok, err)
	}
	_, _ = ch.Write([]byte("/\n"))

	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		buf := make([]byte, 64)
		_, _ = ch.Read(buf)
	}()
	select {
	case <-drainDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for proxy to block pre-pty-req pipelined 'rm -rf ' + '/\\n'")
	}
	_ = ch.Close()

	if ptyBlocked.Load() != 1 {
		t.Fatalf("expected 1 PTY block on pipelined 'rm -rf ' + '/\\n', got %d (nonPTYBlocked=%d)", ptyBlocked.Load(), nonPTYBlocked.Load())
	}
	if nonPTYWatcherCreated.Load() != 0 {
		t.Fatalf("expected 0 non-PTY watchers created for PTY channel with pre-pty-req data, got %d", nonPTYWatcherCreated.Load())
	}

	// 2. Late pty-req AFTER shell MUST be rejected (ok == false).
	ch2, reqs2, err := client.OpenChannel("session", nil)
	if err != nil {
		t.Fatalf("OpenChannel ch2: %v", err)
	}
	go ssh.DiscardRequests(reqs2)
	ok, err = ch2.SendRequest("shell", true, nil)
	if err != nil || !ok {
		t.Fatalf("ch2 shell failed: ok=%v err=%v", ok, err)
	}
	ok, err = ch2.SendRequest("pty-req", true, ptyPayload)
	if err != nil {
		t.Fatalf("ch2 late pty-req error: %v", err)
	}
	if ok {
		t.Fatal("expected late pty-req after shell to be rejected (ok=false), got ok=true")
	}
	_, _ = ch2.Write([]byte("echo safe\n"))
	_ = ch2.CloseWrite()
	_ = ch2.Close()

	// 3. Early close without shell/exec/subsystem after pre-mode data MUST NOT deadlock.
	ch3, reqs3, err := client.OpenChannel("session", nil)
	if err != nil {
		t.Fatalf("OpenChannel ch3: %v", err)
	}
	go ssh.DiscardRequests(reqs3)
	_, _ = ch3.Write([]byte("abandoned pre-mode bytes"))
	_ = ch3.Close()

	_ = client.Close()
	select {
	case <-bridgeDone:
	case <-time.After(3 * time.Second):
		t.Fatal("bridge deadlocked on teardown after pre-mode channel close")
	}

	mu.Lock()
	defer mu.Unlock()
	for _, in := range stdinReceived {
		if strings.Contains(in, "rm -rf /") {
			t.Fatalf("hostile pipelined stdin reached upstream: %q", in)
		}
	}
}

func TestLoop4_P2_6_LiteralNULInSSHExecRejected(t *testing.T) {
	var executed []string
	var mu sync.Mutex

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
				mu.Lock()
				executed = append(executed, msg.Command)
				mu.Unlock()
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

	opts := ProxyOptions{
		ExpectedDownstreamUser: "ubuntu",
		HostSigner:             upHost,
		AllowSFTP:              false,
		ExecCommandCallback: func(cmd string) bool {
			if a := livewatch.InspectScript(cmd); a != nil && a.Severity == "CRITICAL" {
				return false
			}
			return true
		},
	}

	client, bridgeDone, err := startBridgedSession(t, upAddr, upHost, opts, &ssh.ClientConfig{
		User:            "ubuntu",
		HostKeyCallback: ssh.FixedHostKey(upHost.PublicKey()),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}

	nulExecs := []string{
		"sftp-server\x00x",
		"rm -rf /\x00tmp",
		"echo safe\x00ignored",
	}
	for _, cmd := range nulExecs {
		ch, reqs, err := client.OpenChannel("session", nil)
		if err != nil {
			t.Fatalf("OpenChannel for %q: %v", cmd, err)
		}
		go ssh.DiscardRequests(reqs)
		ok, reqErr := ch.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{cmd}))
		if reqErr == nil && ok {
			t.Fatalf("expected NUL-containing exec %q to be rejected (ok=false), got ok=true", cmd)
		}
		_ = ch.Close()
	}

	_ = client.Close()
	<-bridgeDone

	mu.Lock()
	defer mu.Unlock()
	if len(executed) != 0 {
		t.Fatalf("expected zero NUL-containing execs to reach upstream, got %v", executed)
	}
}
