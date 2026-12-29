package sshca

import (
	"strings"
	"testing"
)

func TestLoop9_P1_1_And_P1_2_ExactPOSIXBacktickAndViewBPass1(t *testing.T) {
	// Repro 4: `\\$'a\'` inside backtick followed by `\r$'\x73'ync --server .`
	// Tests BOTH View A POSIX backtick isolation/backslash-halving AND View B decoy `$'` separator guard.
	repro4 := "echo `echo \\\\$'a\\'` ; \\r$'\\x73'ync --server ."
	t.Run("Repro4_isForbiddenTransferExec", func(t *testing.T) {
		if !isForbiddenTransferExec(repro4) {
			t.Fatalf("isForbiddenTransferExec(%q): expected true, got false", repro4)
		}
	})
	t.Run("Repro4_ViewA_direct", func(t *testing.T) {
		got := stripExecQuotesAndEscapes(repro4)
		if !strings.Contains(got, "rsync --server") {
			t.Fatalf("View A stripExecQuotesAndEscapes(%q) = %q, want substring `rsync --server`", repro4, got)
		}
	})
	t.Run("Repro4_ViewB_direct", func(t *testing.T) {
		agg := aggressiveExecShellDecode(repro4)
		norm := stripExecCommonTricks(agg)
		if !strings.Contains(norm, "rsync --server") {
			t.Fatalf("View B stripExecCommonTricks(aggressiveExecShellDecode(%q)) = %q (agg=%q), want substring `rsync --server`", repro4, norm, agg)
		}
	})

	// Repro 7A & 7B: `$\` + `\n` + `'` splits `$'` across a line continuation so raw cmd does NOT contain `$'`,
	// while `pass1` DOES contain `$'`. Pass 1 must run standalone so `\r`/`\t` are not corrupted by View B Full.
	repro7Rsync := "echo `echo $\\\n'` ; \\rsync --server . # '"
	repro7SCP := "echo `echo $\\\n'` ; scp -\\t /tmp # '"

	t.Run("Repro7A_split_decoy_rsync", func(t *testing.T) {
		if !isForbiddenTransferExec(repro7Rsync) {
			t.Fatalf("isForbiddenTransferExec(%q): expected true, got false", repro7Rsync)
		}
	})
	t.Run("Repro7B_split_decoy_scp_t", func(t *testing.T) {
		if !isForbiddenTransferExec(repro7SCP) {
			t.Fatalf("isForbiddenTransferExec(%q): expected true, got false", repro7SCP)
		}
	})

	// Also blind View A with a heredoc to guarantee View B Pass 1 alone catches both Repro 7 variants!
	t.Run("Repro7A_heredoc_blinds_ViewA_ViewBPass1_catches", func(t *testing.T) {
		cmd := "cat <<EOF\n'\nEOF\n" + repro7Rsync
		if !isForbiddenTransferExec(cmd) {
			t.Fatalf("isForbiddenTransferExec(heredoc+repro7Rsync): expected true, got false")
		}
	})
	t.Run("Repro7B_heredoc_blinds_ViewA_ViewBPass1_catches", func(t *testing.T) {
		cmd := "cat <<EOF\n'\nEOF\n" + repro7SCP
		if !isForbiddenTransferExec(cmd) {
			t.Fatalf("isForbiddenTransferExec(heredoc+repro7SCP): expected true, got false")
		}
	})

	// Additional POSIX backtick isolation checks for sshca View A.
	extraForbidden := []struct {
		name string
		cmd  string
	}{
		{
			name: "unclosed_single_quote_in_backtick_then_sftp_server",
			cmd:  "echo `'` ; echo '` # ' ; s\\\nftp-server",
		},
		{
			name: "double_quoted_backtick_nested_escapes_then_scp",
			cmd:  "echo \"`echo \\\"\\$(echo \\\"'\\\" )\\\"`\" ; echo '' '`\" # ' ; s\\\ncp -f /etc/passwd",
		},
		{
			name: "even_backslashes_before_closing_backtick_then_dollar_quote_sftp",
			cmd:  "echo `# \\\\` && $'\\x73\\x66\\x74\\x70'-server",
		},
	}
	for _, tc := range extraForbidden {
		t.Run(tc.name, func(t *testing.T) {
			if !isForbiddenTransferExec(tc.cmd) {
				t.Fatalf("isForbiddenTransferExec(%q): expected true, got false", tc.cmd)
			}
		})
	}

	// Deep nested escaped backticks must hit recursion cap cleanly without panic/overflow.
	t.Run("DeepNestedBacktickRecursionCap", func(t *testing.T) {
		var sb strings.Builder
		sb.WriteString("echo `")
		for i := 0; i < 40; i++ {
			sb.WriteString(`\` + "`")
		}
		sb.WriteString("$'\\x6c\\x73'")
		for i := 0; i < 40; i++ {
			sb.WriteString(`\` + "`")
		}
		sb.WriteString("`")
		if isForbiddenTransferExec(sb.String()) {
			t.Fatal("benign deeply nested backticks: unexpected false positive")
		}
	})

	// Benign checks.
	benign := []string{
		"echo `echo \\\\$'a\\'` ; \\ls -la /tmp",
		"echo `echo $\\\n'` ; \\ls -la /tmp # '",
		"echo `'` ; echo '` # ' ; ls -la /tmp",
	}
	for _, cmd := range benign {
		if isForbiddenTransferExec(cmd) {
			t.Fatalf("isForbiddenTransferExec(%q): unexpected false positive", cmd)
		}
	}
}
