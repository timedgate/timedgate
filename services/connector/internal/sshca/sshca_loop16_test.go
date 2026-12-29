package sshca

import (
	"bytes"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/timedgate/timedgate/services/connector/internal/livewatch"
	"golang.org/x/crypto/ssh"
)

func TestLoop16_P0_1_And_P0_2_NonPTYOverflowFlushAndPureTransferAllowlist(t *testing.T) {
	var upMu sync.Mutex
	var upReceived string
	var upDoneCh chan struct{}

	upAddr, upHost, stopUp := startMockUpstreamSSH(t, func(newCh ssh.NewChannel) {
		ch, reqs, err := newCh.Accept()
		if err != nil {
			return
		}
		defer ch.Close()
		for r := range reqs {
			switch r.Type {
			case "shell", "exec":
				if r.WantReply {
					_ = r.Reply(true, nil)
				}
				data, _ := io.ReadAll(ch)
				upMu.Lock()
				upReceived = string(data)
				doneCh := upDoneCh
				upMu.Unlock()
				_, _ = ch.Write([]byte("OK"))
				_ = ch.CloseWrite()
				if doneCh != nil {
					close(doneCh)
				}
				return
			default:
				if r.WantReply {
					_ = r.Reply(true, nil)
				}
			}
		}
	})
	defer stopUp()

	runCase := func(t *testing.T, mode string, execCmd string, allowSFTP bool, chunks []string) (blocked bool, gotUp string) {
		t.Helper()
		doneCh := make(chan struct{})
		upMu.Lock()
		upReceived = ""
		upDoneCh = doneCh
		upMu.Unlock()

		var blockedCount atomic.Int32
		opts := ProxyOptions{
			ExpectedDownstreamUser: "ubuntu",
			HostSigner:             upHost,
			AllowSFTP:              allowSFTP,
			ExecCommandCallback: func(cmd string) bool {
				if livewatch.InspectScript(cmd) != nil {
					blockedCount.Add(1)
					return false
				}
				return true
			},
			NewChannelInputCallback: func() func([]byte) bool {
				var lw livewatch.LineWatcher
				return func(chunk []byte) bool {
					if lw.FeedPasteDelta(chunk) != nil {
						blockedCount.Add(1)
						return false
					}
					return true
				}
			},
			NewNonPTYChannelInputCallback: func() func([]byte) bool {
				var lw livewatch.LineWatcher
				return func(chunk []byte) bool {
					if lw.FeedNonPTYBytes(chunk) != nil {
						blockedCount.Add(1)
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
			t.Fatalf("startBridgedSession: %v", err)
		}
		defer func() {
			_ = client.Close()
			select {
			case <-bridgeDone:
			case <-time.After(3 * time.Second):
				t.Errorf("bridge did not exit cleanly")
			}
		}()

		ch, reqs, err := client.OpenChannel("session", nil)
		if err != nil {
			t.Fatalf("OpenChannel: %v", err)
		}
		go ssh.DiscardRequests(reqs)

		var ok bool
		if mode == "shell" {
			ok, err = ch.SendRequest("shell", true, nil)
		} else {
			ok, err = ch.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{execCmd}))
		}
		if err != nil || !ok {
			t.Fatalf("start %s (%q) failed: ok=%v err=%v", mode, execCmd, ok, err)
		}

		for _, c := range chunks {
			if len(c) > 0 {
				if _, werr := ch.Write([]byte(c)); werr != nil {
					break
				}
				time.Sleep(15 * time.Millisecond)
			}
		}
		_ = ch.CloseWrite()

		var outBuf bytes.Buffer
		readDone := make(chan struct{})
		go func() {
			defer close(readDone)
			_, _ = io.Copy(&outBuf, ch)
		}()
		select {
		case <-readDone:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for downstream read")
		}
		_ = ch.Close()

		select {
		case <-doneCh:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for upstream handler")
		}

		upMu.Lock()
		got := upReceived
		upMu.Unlock()
		return blockedCount.Load() > 0, got
	}

	t.Run("P0_1/HOSTILE/VariantA_overflow_after_rm_rf_root_never_written_upstream", func(t *testing.T) {
		payload := strings.Repeat(" ", 8185) + "rm -rf /" + strings.Repeat(" ", 8192)
		blocked, gotUp := runCase(t, "shell", "", false, []string{payload})
		if !blocked {
			t.Fatal("expected block on P0-1 Variant A holdback overflow")
		}
		if strings.Contains(gotUp, "rm -rf /") {
			t.Fatalf("CRITICAL: Variant A leaked 'rm -rf /' to upstream (len=%d)", len(gotUp))
		}
		if gotUp != "" {
			t.Fatalf("expected ZERO bytes written to upstream on Variant A, got %d bytes", len(gotUp))
		}
	})

	t.Run("P0_1/HOSTILE/VariantB_mid_token_slash_aaaa_then_pg_dump_never_writes_rm_rf_root", func(t *testing.T) {
		part1 := strings.Repeat(" ", 8185) + "rm -rf /" + strings.Repeat("a", 8192)
		part2 := "; pg_dump prod\n"
		blocked, gotUp := runCase(t, "shell", "", false, []string{part1, part2})
		if !blocked {
			t.Fatal("expected block on P0-1 Variant B (pg_dump prod)")
		}
		if strings.Contains(gotUp, "rm -rf /") {
			t.Fatalf("CRITICAL: Variant B truncated '/aaaa...' into 'rm -rf /' upstream (len=%d)", len(gotUp))
		}
		if strings.Contains(gotUp, "pg_dump") {
			t.Fatalf("CRITICAL: Variant B leaked 'pg_dump' upstream")
		}
	})

	t.Run("P0_1/BENIGN/long_path_rm_rf_aaaa_not_false_positived_by_overflow", func(t *testing.T) {
		payload := strings.Repeat(" ", 8185) + "rm -rf /" + strings.Repeat("a", 8192) + "\n"
		blocked, gotUp := runCase(t, "shell", "", false, []string{payload})
		if blocked {
			t.Fatal("unexpected false-positive block on benign long path rm -rf /aaaa...")
		}
		if gotUp != payload {
			t.Fatalf("expected full %d-byte benign payload delivered upstream, got %d bytes", len(payload), len(gotUp))
		}
	})

	t.Run("P0_1/BENIGN/20KiB_newline_less_stream_succeeds", func(t *testing.T) {
		payload := strings.Repeat("a", 20*1024)
		blocked, gotUp := runCase(t, "exec", "cat", false, []string{payload[:10240], payload[10240:]})
		if blocked {
			t.Fatal("unexpected block on benign 20 KiB newline-less stream")
		}
		if gotUp != payload {
			t.Fatalf("expected full %d-byte stream delivered upstream, got %d bytes", len(payload), len(gotUp))
		}
	})

	t.Run("P0_2/HOSTILE/allow_sftp_sh_comment_scp_does_not_bypass_holdback", func(t *testing.T) {
		blocked, gotUp := runCase(t, "exec", "sh # scp -t /tmp/a", true, []string{"rm -rf /"})
		if !blocked {
			t.Fatal("expected block on non-PTY stdin 'rm -rf /' under 'sh # scp -t /tmp/a' with AllowSFTP=true")
		}
		if gotUp != "" {
			t.Fatalf("CRITICAL: 'sh # scp -t /tmp/a' bypassed holdback and leaked %q upstream", gotUp)
		}
	})

	t.Run("P0_2/HOSTILE/allow_sftp_chained_scp_and_sh_does_not_bypass_holdback", func(t *testing.T) {
		blocked, gotUp := runCase(t, "exec", "false && scp -t /tmp/a ; sh", true, []string{"rm -rf /"})
		if !blocked {
			t.Fatal("expected block on non-PTY stdin 'rm -rf /' under 'false && scp -t /tmp/a ; sh' with AllowSFTP=true")
		}
		if gotUp != "" {
			t.Fatalf("CRITICAL: 'false && scp -t /tmp/a ; sh' bypassed holdback and leaked %q upstream", gotUp)
		}
	})

	t.Run("P0_2/BENIGN/allow_sftp_pure_scp_bypasses_holdback_immediately", func(t *testing.T) {
		var immediateGot atomic.Bool
		up2Addr, up2Host, stopUp2 := startMockUpstreamSSH(t, func(newCh ssh.NewChannel) {
			ch, reqs, err := newCh.Accept()
			if err != nil {
				return
			}
			defer ch.Close()
			for r := range reqs {
				if r.Type == "exec" {
					if r.WantReply {
						_ = r.Reply(true, nil)
					}
					b := make([]byte, 1)
					if n, err := ch.Read(b); err == nil && n == 1 && b[0] == 0x00 {
						immediateGot.Store(true)
						_, _ = ch.Write([]byte{0x00})
					}
					_ = ch.CloseWrite()
					return
				}
				if r.WantReply {
					_ = r.Reply(true, nil)
				}
			}
		})
		defer stopUp2()

		opts := ProxyOptions{
			ExpectedDownstreamUser: "ubuntu",
			HostSigner:             up2Host,
			AllowSFTP:              true,
			NewNonPTYChannelInputCallback: func() func([]byte) bool {
				var lw livewatch.LineWatcher
				return func(chunk []byte) bool {
					return lw.FeedNonPTYBytes(chunk) == nil
				}
			},
		}
		client, bridgeDone, err := startBridgedSession(t, up2Addr, up2Host, opts, &ssh.ClientConfig{
			User:            "ubuntu",
			HostKeyCallback: ssh.FixedHostKey(up2Host.PublicKey()),
			Timeout:         3 * time.Second,
		})
		if err != nil {
			t.Fatalf("startBridgedSession: %v", err)
		}
		defer func() {
			_ = client.Close()
			<-bridgeDone
		}()

		ch, reqs, err := client.OpenChannel("session", nil)
		if err != nil {
			t.Fatalf("OpenChannel: %v", err)
		}
		go ssh.DiscardRequests(reqs)
		ok, err := ch.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{"scp -t /tmp/a"}))
		if err != nil || !ok {
			t.Fatalf("exec scp -t /tmp/a failed: ok=%v err=%v", ok, err)
		}
		if _, err := ch.Write([]byte{0x00}); err != nil {
			t.Fatalf("write scp ack byte: %v", err)
		}
		ackCh := make(chan byte, 1)
		go func() {
			b := make([]byte, 1)
			if n, err := ch.Read(b); err == nil && n == 1 {
				ackCh <- b[0]
			}
		}()
		select {
		case got := <-ackCh:
			if got != 0x00 || !immediateGot.Load() {
				t.Fatalf("unexpected scp handshake result: got=%x immediate=%v", got, immediateGot.Load())
			}
		case <-time.After(2 * time.Second):
			t.Fatal("pure 'scp -t /tmp/a' with AllowSFTP=true stalled in holdback instead of delivering immediately")
		}
		_ = ch.Close()
	})
}

func TestLoop16_P0_2_IsPureBinaryTransferExecUnit(t *testing.T) {
	allowed := []string{
		"scp -t /tmp/a",
		"scp -f /tmp/a",
		"  /usr/bin/scp -r -p -t -- /tmp/dir  ",
		"scp -t '/tmp/my file.txt'",
		"scp -t \"/tmp/my file.txt\"",
		"sftp-server",
		"/usr/lib/openssh/sftp-server",
		"internal-sftp -l INFO",
		"rsync --server -vlogDtpre.iLsfxCIvu . /tmp/dst",
		"/usr/bin/rsync --server --sender -vlogDtpr . /tmp/src",
	}
	for _, cmd := range allowed {
		if !isPureBinaryTransferExec(cmd) {
			t.Errorf("isPureBinaryTransferExec(%q) = false, want true", cmd)
		}
	}

	rejected := []string{
		"",
		"   ",
		"sh # scp -t /tmp/a",
		"false && scp -t /tmp/a ; sh",
		"scp -t /tmp/a; rm -rf /",
		"scp -t /tmp/a | sh",
		"scp -t /tmp/a & sh",
		"scp -t /tmp/a\nrm -rf /",
		"scp -t /tmp/a\rrm -rf /",
		"scp -t $(id)",
		"scp -t `id`",
		"scp -t /tmp/a >/dev/null",
		"scp -t /tmp/a </dev/null",
		"scp -t /tmp/{a,b}",
		"scp -t ~/file",
		"scp -t /tmp/a!b",
		"scp -t /tmp/a\x00b",
		"sh -c 'scp -t /tmp/a'",
		"FOO=1 scp -t /tmp/a",
		"'scp' -t /tmp/a",
		`s\cp -t /tmp/a`,
		"scp -- -t /tmp/a",
		"scp /tmp/a /tmp/b",
		"rsync -av /tmp/a /tmp/b",
		"rsync -- --server /tmp/a",
		"sh",
	}
	for _, cmd := range rejected {
		if isPureBinaryTransferExec(cmd) {
			t.Errorf("isPureBinaryTransferExec(%q) = true, want false", cmd)
		}
	}
}

func TestLoop16_P0_4_And_P1_1_ExecRedirScannerHardening(t *testing.T) {
	hostile := []struct {
		name string
		cmd  string
	}{
		{
			name: "time_case_in_cmd_subst_scp",
			cmd:  `echo "$(time case x in a) echo '"';; esac)" ; scp 3<<<'a ; b' -f /etc/passwd`,
		},
		{
			name: "time_p_case_in_cmd_subst_rsync",
			cmd:  `echo "$(time -p case x in a) echo '"';; esac)" ; rsync 3<<<'a ; b' --server . /tmp`,
		},
		{
			name: "function_case_in_cmd_subst_scp",
			cmd:  `echo "$(function f { case x in a) echo '"';; esac; })" ; scp 3<<<'a ; b' -f /etc/passwd`,
		},
		{
			name: "coproc_named_brace_case_in_cmd_subst_scp",
			cmd:  `echo "$(coproc f { case x in a) echo '"';; esac; })" ; scp 3<<<'a ; b' -f /etc/passwd`,
		},
		{
			name: "backtick_escaped_backslash_squote_does_not_hide_scp",
			cmd:  "echo `echo \\\\'` ; scp 3<<<'a ; b' -f /etc/passwd # '",
		},
		{
			name: "backtick_inner_redir_elided_scp",
			cmd:  "echo `scp 3<<<'a ; b' -f /etc/passwd`",
		},
		{
			name: "3_deep_nested_double_quoted_cmd_subst_scp",
			cmd:  `echo "$(echo "$(echo "$(scp 3<<<'a ; b' -f /etc/passwd)")")"`,
		},
		{
			name: "6_deep_nested_double_quoted_cmd_subst_rsync",
			cmd:  `echo "$(echo "$(echo "$(echo "$(echo "$(echo "$(rsync 3<<<'a ; b' --server . /tmp)")")")")")"`,
		},
	}

	for _, tc := range hostile {
		t.Run(tc.name, func(t *testing.T) {
			if !isForbiddenTransferExec(tc.cmd) {
				t.Fatalf("isForbiddenTransferExec(%q) = false, want true", tc.cmd)
			}
		})
	}

	t.Run("P1_1_LinearTime_HighWaterMarks", func(t *testing.T) {
		inputs := []struct {
			name string
			cmd  string
		}{
			{
				name: "40x_backtick_redir_plus_escaped_backtick_scp",
				cmd:  strings.Repeat("<<<`", 40) + " \\` ; scp 3<<<'a ; b' -f /etc/passwd",
			},
			{
				name: "41x_backtick_redir_plus_escaped_backtick_scp",
				cmd:  strings.Repeat("<<<`", 41) + " \\` ; scp 3<<<'a ; b' -f /etc/passwd",
			},
			{
				name: "2000x_backtick_redir_plus_escaped_backtick_scp",
				cmd:  strings.Repeat("<<<`", 2000) + " \\` ; scp 3<<<'a ; b' -f /etc/passwd",
			},
			{
				name: "30x_ansic_redir_plus_escaped_squote_scp",
				cmd:  strings.Repeat("<<<$'", 30) + " \\' ; scp 3<<<\"a ; b\" -f /etc/passwd",
			},
			{
				name: "31x_ansic_redir_plus_escaped_squote_scp",
				cmd:  strings.Repeat("<<<$'", 31) + " \\' ; scp 3<<<\"a ; b\" -f /etc/passwd",
			},
			{
				name: "2000x_ansic_redir_plus_escaped_squote_scp",
				cmd:  strings.Repeat("<<<$'", 2000) + " \\' ; scp 3<<<\"a ; b\" -f /etc/passwd",
			},
			{
				name: "41x_dquote_redir_plus_escaped_dquote_rsync",
				cmd:  strings.Repeat("<<<\"", 41) + " \\\" ; rsync 3<<<'a ; b' --server . /tmp",
			},
		}
		for _, tc := range inputs {
			t.Run(tc.name, func(t *testing.T) {
				start := time.Now()
				got := isForbiddenTransferExec(tc.cmd)
				elapsed := time.Since(start)
				if elapsed > 200*time.Millisecond {
					t.Fatalf("isForbiddenTransferExec(%s) took %v (expected linear O(N))", tc.name, elapsed)
				}
				if !got {
					t.Fatalf("isForbiddenTransferExec(%s) = false, want true", tc.name)
				}
			})
		}
	})

	t.Run("BenignCommandsAllowed", func(t *testing.T) {
		benign := []string{
			`ls -la /tmp`,
			`echo "hello world"`,
			`cat /etc/hosts`,
			`echo "$(time case x in a) echo hi;; esac)"`,
			`echo "$(function f { case x in a) echo hi;; esac; })"`,
			`kubectl get pods -A`,
		}
		for _, cmd := range benign {
			if isForbiddenTransferExec(cmd) {
				t.Errorf("FALSE POSITIVE: isForbiddenTransferExec(%q) = true, want false", cmd)
			}
		}
	})
}
