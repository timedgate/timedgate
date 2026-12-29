package sshca

import (
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestLoop5_P0_2_And_P0_3_CommentDelimitersLookbehindAndNestedContexts(t *testing.T) {
	t.Run("isShellCommentStartByte", func(t *testing.T) {
		if !isShellCommentStartByte('x', true) {
			t.Fatal("expected atStart=true to return true")
		}
		for _, b := range []byte{' ', '\t', '\n', ';', '&', '|', '(', ')', '<', '>'} {
			if !isShellCommentStartByte(b, false) {
				t.Errorf("isShellCommentStartByte(%q, false) = false, want true", b)
			}
		}
		for _, b := range []byte{'\r', '`', 'a', '\'', '"', '\\', '$', '{', '}'} {
			if isShellCommentStartByte(b, false) {
				t.Errorf("isShellCommentStartByte(%q, false) = true, want false", b)
			}
		}
	})

	forbidden := []string{
		// P0-2: Emitted-output lookbehind, updated comment delimiters, and $\n-split $'...'
		"echo a\\\n# && s\\\ncp -f /etc/passwd",
		"echo a \\\n# '\ns\\\ncp -f /etc/passwd",
		"(echo hi)# '\ns\\\ncp -f /etc/passwd",
		"echo hi># '\ns\\\ncp -f /etc/passwd",
		"echo hi<# '\ns\\\ncp -f /etc/passwd",
		"echo hi\r# && s\\\ncp -f /etc/passwd",
		"echo `# && s\\\ncp -f /etc/passwd",
		"echo $\\\n'a\\'' && s\\\ncp -f /etc/passwd",
		"echo $\\\r\n'a\\'' && s\\\ncp -f /etc/passwd",
		"echo \"$\\\n(echo '\"')\" && s\\\ncp -f /etc/passwd",

		// P0-3: Nested $(...) and ${...} inside "..." and $"..."
		"echo \"$($'\\x73\\x63\\x70' -f /etc/passwd)\"",
		"echo \"$(echo '\"')\" && $'\\x73\\x63\\x70' -f /etc/passwd",
		"echo \"$(echo '\"')\" && s\\\ncp -f /etc/passwd",
		"echo \"${x:-\"'\"}\" && s\\\ncp -f /etc/passwd",
		"echo \"${x:-\"'\"}\" && $'\\x73\\x63\\x70' -f /etc/passwd",
		"echo $\"$(echo '\"')\" && $'\\x73\\x63\\x70' -f /etc/passwd",
		"echo $\"$($'\\x73\\x63\\x70' -f /etc/passwd)\"",
		"echo \"$((true) && echo '\"')\" && s\\\ncp -f /etc/passwd",
	}
	for _, cmd := range forbidden {
		if !isForbiddenTransferExec(cmd) {
			t.Fatalf("isForbiddenTransferExec(%q): expected true, got false", cmd)
		}
	}

	t.Run("deep_nesting_bounded_no_panic", func(t *testing.T) {
		deep := strings.Repeat("$(", 128) + "echo ok" + strings.Repeat(")", 128)
		_ = isForbiddenTransferExec(deep)
	})
}

func TestLoop5_P2_1_ReleaseUpstreamChannelOnPreModeClose(t *testing.T) {
	upChannelClosed := make(chan struct{}, 4)
	var upChannelsOpened atomic.Int32

	upAddr, upHost, stopUp := startMockUpstreamSSH(t, func(newCh ssh.NewChannel) {
		ch, reqs, err := newCh.Accept()
		if err != nil {
			return
		}
		upChannelsOpened.Add(1)
		defer func() {
			_ = ch.Close()
			upChannelClosed <- struct{}{}
		}()
		for r := range reqs {
			if r.Type == "exec" {
				if r.WantReply {
					_ = r.Reply(true, nil)
				}
				_, _ = io.WriteString(ch, "ok\n")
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
	}

	client, bridgeDone, err := startBridgedSession(t, upAddr, upHost, opts, &ssh.ClientConfig{
		User:            "ubuntu",
		HostKeyCallback: ssh.FixedHostKey(upHost.PublicKey()),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}

	// Open a session channel, send a rejected file-transfer exec, and close dc while keeping SSH connection open.
	ch, reqs, err := client.OpenChannel("session", nil)
	if err != nil {
		t.Fatalf("OpenChannel: %v", err)
	}
	go ssh.DiscardRequests(reqs)

	ok, reqErr := ch.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{"scp -f /etc/passwd"}))
	if reqErr != nil {
		t.Fatalf("SendRequest(exec): %v", reqErr)
	}
	if ok {
		t.Fatal("expected scp -f exec to be rejected when AllowSFTP=false")
	}

	// Close the downstream channel while keeping the parent SSH connection open.
	_ = ch.Close()

	// Upstream channel MUST close promptly (freeing MaxSessions slot) without waiting for client.Close().
	select {
	case <-upChannelClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for unused upstream session channel to close after pre-mode downstream close")
	}

	// Verify the SSH connection is still healthy and can run a normal exec channel afterwards.
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession after pre-mode close: %v", err)
	}
	out, err := sess.CombinedOutput("echo healthy")
	if err != nil {
		t.Fatalf("exec after pre-mode close failed: %v", err)
	}
	if !strings.Contains(string(out), "ok") {
		t.Fatalf("unexpected exec output: %q", string(out))
	}
	_ = sess.Close()

	select {
	case <-upChannelClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for second upstream channel to close")
	}

	if got := upChannelsOpened.Load(); got != 2 {
		t.Fatalf("expected 2 upstream session channels opened, got %d", got)
	}

	_ = client.Close()
	select {
	case <-bridgeDone:
	case <-time.After(3 * time.Second):
		t.Fatal("bridge deadlocked on teardown")
	}
}
