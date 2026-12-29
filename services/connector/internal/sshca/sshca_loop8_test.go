package sshca

import (
	"strings"
	"testing"
)

func TestLoop8_Finding1_BacktickEscapedDollarSingleQuoteAndViewBBackup(t *testing.T) {
	cases := []struct {
		name string
		cmd  string
		want string
	}{
		{
			name: "unquoted_backtick_sftp_server",
			cmd:  "echo \"$'x\" `\\$'\\x73\\x66\\x74\\x70'-server`",
			want: "sftp-server",
		},
		{
			name: "double_quoted_backtick_sftp_server",
			cmd:  "echo \"$'x\" \"`\\$'\\x73\\x66\\x74\\x70'-server`\"",
			want: "sftp-server",
		},
	}

	for _, tc := range cases {
		t.Run("viewA_"+tc.name, func(t *testing.T) {
			if got := stripExecQuotesAndEscapes(tc.cmd); !strings.Contains(got, tc.want) {
				t.Fatalf("View A stripExecQuotesAndEscapes(%q) = %q, want substring %q", tc.cmd, got, tc.want)
			}
			if got := unwrapExecANSICAndLocaleQuotes(tc.cmd); !strings.Contains(got, tc.want) {
				t.Fatalf("View A unwrapExecANSICAndLocaleQuotes(%q) = %q, want substring %q", tc.cmd, got, tc.want)
			}
		})
		t.Run("viewB_"+tc.name, func(t *testing.T) {
			if got := aggressiveExecShellDecode(tc.cmd); !strings.Contains(got, tc.want) {
				t.Fatalf("View B aggressiveExecShellDecode(%q) = %q, want substring %q", tc.cmd, got, tc.want)
			}
		})
		t.Run("isForbiddenTransferExec_"+tc.name, func(t *testing.T) {
			if !isForbiddenTransferExec(tc.cmd) {
				t.Fatalf("isForbiddenTransferExec(%q): expected true, got false", tc.cmd)
			}
		})
	}

	// Benign backtick command must not false-positive.
	if isForbiddenTransferExec("echo \"$'x\" `\\$'\\x6c\\x73' -la /tmp`") {
		t.Fatal("benign backtick command: unexpected false positive")
	}
}

func TestLoop8_Finding2_BacktickCommentTerminationOpeningVsClosingAndViewBPass1(t *testing.T) {
	forbidden := []struct {
		name string
		cmd  string
	}{
		{
			name: "unquoted_backtick_comment_decoy_dollar_quote_backslash_rsync",
			cmd:  "echo \"$'x\" && echo ` #` && \\r\\\nsync --server . /etc/passwd # '",
		},
		{
			name: "double_quoted_backtick_comment_decoy_dollar_quote_backslash_rsync",
			cmd:  "echo \"$'x\" && echo \"` #`\" && \\r\\\nsync --server . /etc/passwd # '",
		},
		{
			name: "unquoted_backtick_comment_decoy_dollar_quote_scp_backslash_t",
			cmd:  "echo \"$'x\" && echo ` #` && scp -\\t\\\n /tmp/x # '",
		},
		{
			name: "immediate_hash_after_opening_backtick_hiding_single_quote",
			cmd:  "echo `# '` && s\\\ncp -f /etc/passwd",
		},
		{
			name: "escaped_backtick_inside_backtick_comment",
			cmd:  "echo `# \\` '` && s\\\ncp -f /etc/passwd",
		},
		{
			name: "loop5_non_regression_closing_backtick_hash",
			cmd:  "echo `true`# && $'\\x73\\x66\\x74\\x70'-server",
		},
		{
			name: "heredoc_blinds_viewA_viewB_pass1_catches_backslash_rsync",
			cmd:  "cat <<EOF\n'\nEOF\necho \"$'x\" && \\r\\\nsync --server . /etc/passwd # '",
		},
		{
			name: "heredoc_blinds_viewA_viewB_pass1_catches_scp_backslash_t",
			cmd:  "cat <<EOF\n'\nEOF\necho \"$'x\" && scp -\\t\\\n /tmp/x # '",
		},
	}

	for _, tc := range forbidden {
		t.Run(tc.name, func(t *testing.T) {
			if !isForbiddenTransferExec(tc.cmd) {
				t.Fatalf("isForbiddenTransferExec(%q): expected true, got false", tc.cmd)
			}
		})
	}

	// Direct View A check on closing-backtick non-regression and opening-backtick comment.
	t.Run("viewA_opening_vs_closing_backtick_hash", func(t *testing.T) {
		if isShellCommentStartByte('`', false) {
			t.Fatal("isShellCommentStartByte('`', false) must remain false")
		}
		if got := unwrapExecANSICAndLocaleQuotes("echo `true`# && $'\\x73\\x66\\x74\\x70'-server"); !strings.Contains(got, "sftp-server") {
			t.Fatalf("View A closing backtick hash failed: %q", got)
		}
		if got := stripExecPOSIXLineContinuations("echo `# '` && s\\\ncp -f /etc/passwd"); !strings.Contains(got, "scp -f") {
			t.Fatalf("View A opening backtick hash failed: %q", got)
		}
	})

	// Benign checks.
	benign := []string{
		"echo `# '` && ls -la /tmp",
		"echo \"$'x\" && echo ` #` && ls -la /tmp # '",
	}
	for _, cmd := range benign {
		if isForbiddenTransferExec(cmd) {
			t.Fatalf("isForbiddenTransferExec(%q): unexpected false positive", cmd)
		}
	}
}
