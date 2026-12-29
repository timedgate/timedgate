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

func TestLoop17_P0_1_IsPureBinaryTransferExecStrictPath(t *testing.T) {
	rejected := []string{
		"X=/sftp-server sh",
		"X=/scp bash -f",
		"X=/sftp-server bash",
		"FOO=1 /usr/lib/openssh/sftp-server",
		"*/sftp-server",
		"/*/sftp-server",
		"?/sftp-server",
		"[a]/sftp-server",
		"./sftp-server",
		"usr/lib/openssh/sftp-server",
		"//usr/lib/openssh/sftp-server",
		"/usr/lib/openssh/sftp-server/",
		"X=/rsync bash --server",
		"'/usr/lib/openssh/sftp-server'",
		`"/usr/lib/openssh/sftp-server"`,
		`/usr/lib/openssh/sftp\-server`,
	}
	for _, cmd := range rejected {
		if isPureBinaryTransferExec(cmd) {
			t.Errorf("isPureBinaryTransferExec(%q) = true, want false", cmd)
		}
	}

	allowed := []string{
		"/usr/lib/openssh/sftp-server",
		"sftp-server",
		"internal-sftp",
		"/usr/libexec/openssh/sftp-server -l INFO",
		"scp -t /tmp/a",
		"/usr/bin/scp -f /tmp/a",
		"rsync --server . /tmp",
		"/usr/bin/rsync --server -vlogDtpre.iLsfxCIvu . /tmp",
	}
	for _, cmd := range allowed {
		if !isPureBinaryTransferExec(cmd) {
			t.Errorf("isPureBinaryTransferExec(%q) = false, want true", cmd)
		}
	}
}

func TestLoop17_P0_1_EnvAssignmentSpoofedTransferKeepsNonPTYHoldback(t *testing.T) {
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
			case "exec":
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

	runCase := func(t *testing.T, execCmd string) (blocked bool, gotUp string) {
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
			AllowSFTP:              true,
			ExecCommandCallback: func(cmd string) bool {
				if livewatch.InspectScript(cmd) != nil {
					blockedCount.Add(1)
					return false
				}
				return true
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

		ok, err := ch.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{execCmd}))
		if err != nil || !ok {
			t.Fatalf("exec %q failed: ok=%v err=%v", execCmd, ok, err)
		}

		_, _ = ch.Write([]byte("rm -rf /"))
		time.Sleep(15 * time.Millisecond)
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

	for _, execCmd := range []string{
		"X=/sftp-server sh",
		"X=/scp bash -f",
		"X=/sftp-server bash",
	} {
		t.Run(execCmd, func(t *testing.T) {
			blocked, gotUp := runCase(t, execCmd)
			if !blocked {
				t.Fatalf("expected non-PTY stdin 'rm -rf /' + EOF under %q with AllowSFTP=true to be blocked", execCmd)
			}
			if gotUp != "" {
				t.Fatalf("CRITICAL: %q bypassed non-PTY holdback and wrote %q upstream", execCmd, gotUp)
			}
		})
	}
}

func TestLoop17_P0_2_ExecRedirScannerDepthMemoAndIsolatedSubBudgets(t *testing.T) {
	padA := strings.Repeat("a", 500)
	deepNest := strings.Repeat(`"$(`, 17) + `")`

	cases := []struct {
		name string
		cmd  string
	}{
		{
			name: "quoted_40x_cmdsubst_17x_depth_then_scp",
			cmd:  `: '` + strings.Repeat("<<<$(", 40) + padA + deepNest + `' ; scp 3<<<"a ; b" -f /etc/passwd`,
		},
		{
			name: "quoted_40x_paramexp_17x_depth_then_scp",
			cmd:  `: '` + strings.Repeat("<<<${", 40) + padA + deepNest + `' ; scp 3<<<"a ; b" -f /etc/passwd`,
		},
		{
			name: "quoted_40x_bracket_17x_depth_then_scp",
			cmd:  `: '` + strings.Repeat("{a[", 40) + padA + deepNest + `' ; scp 3<<<"a ; b" -f /etc/passwd`,
		},
		{
			name: "unquoted_40x_cmdsubst_17x_depth_then_scp",
			cmd:  `: ` + strings.Repeat("<<<$(", 40) + padA + strings.Repeat(`"$(`, 17) + ` ; scp 3<<<"a ; b" -f /etc/passwd`,
		},
		{
			name: "unquoted_40x_paramexp_17x_depth_then_rsync",
			cmd:  `: ` + strings.Repeat("<<<${", 40) + padA + strings.Repeat(`"$(`, 17) + ` ; rsync 3<<<"a ; b" --server . /tmp`,
		},
		{
			name: "unquoted_40x_bracket_17x_depth_then_sftp",
			cmd:  `: ` + strings.Repeat("{a[", 40) + padA + strings.Repeat(`"$(`, 17) + ` ; /usr/lib/openssh/sftp-server 3<<<"a ; b"`,
		},
		{
			name: "dquoted_40x_cmdsubst_17x_depth_then_scp",
			cmd:  `: "` + strings.Repeat("<<<$(", 40) + padA + strings.Repeat(`$(`, 17) + strings.Repeat(")", 57) + `" ; scp 3<<<"a ; b" -f /etc/passwd`,
		},
		{
			name: "backtick_40x_cmdsubst_17x_depth_then_scp",
			cmd:  ": `" + strings.Repeat("<<<$(", 40) + padA + deepNest + "` ; scp 3<<<\"a ; b\" -f /etc/passwd",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			elided := stripExecInlineRedirections(tc.cmd)
			elapsed := time.Since(start)
			if elapsed > 200*time.Millisecond {
				t.Fatalf("stripExecInlineRedirections took %v (expected linear sub-millisecond)", elapsed)
			}
			if strings.Contains(elided, `3<<<"a ; b"`) {
				t.Fatalf("trailing redirection was NOT elided (budget starved?): tail=%q", elided[max(0, len(elided)-60):])
			}

			startForbidden := time.Now()
			if !isForbiddenTransferExec(tc.cmd) {
				t.Fatalf("isForbiddenTransferExec(%s) = false, want true", tc.name)
			}
			if d := time.Since(startForbidden); d > 500*time.Millisecond {
				t.Fatalf("isForbiddenTransferExec(%s) took %v (expected fast linear time)", tc.name, d)
			}
		})
	}
}
