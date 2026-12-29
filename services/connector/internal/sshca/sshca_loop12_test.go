package sshca

import (
	"strings"
	"testing"
)

func TestLoop12_P1_3_ViewBBacktickInDoubleQuotes(t *testing.T) {
	forbidden := []struct {
		name string
		cmd  string
	}{
		{
			name: "heredoc_double_quoted_backtick_sftp_server",
			cmd:  "cat <<EOF\n'\nEOF\necho \"`\\$\\\"sftp-server\\\"`\"",
		},
		{
			name: "heredoc_double_quoted_backtick_multiline_cont",
			cmd:  "cat <<EOF\n'\nEOF\necho \"`\\$\\\"sftp-\\\nserver\\\"`\"",
		},
		{
			name: "heredoc_double_quoted_backtick_even_bs_cont",
			cmd:  "cat <<EOF\n'\nEOF\necho \"`\\$\\\"sftp-\\\\\nserver\\\"`\"",
		},
		{
			name: "heredoc_double_quoted_backtick_scp_t",
			cmd:  "cat <<EOF\n'\nEOF\necho \"`\\$\\\"scp\\\" -t /tmp`\"",
		},
		{
			name: "heredoc_double_quoted_backtick_escaped_quotes",
			cmd:  "cat <<EOF\n'\nEOF\necho \"`\\\"sftp\\\"-\\\"server\\\"`\"",
		},
	}

	for _, tc := range forbidden {
		t.Run(tc.name, func(t *testing.T) {
			if !isForbiddenTransferExec(tc.cmd) {
				t.Fatalf("isForbiddenTransferExec(%q): expected true, got false", tc.cmd)
			}
		})
	}

	benign := []string{
		"cat <<EOF\n'\nEOF\necho \"`\\$\\\"ls\\\" -la /tmp`\"",
		"cat <<EOF\n'\nEOF\necho \"`\\\"echo\\\" hello`\"",
	}
	for _, cmd := range benign {
		if isForbiddenTransferExec(cmd) {
			t.Fatalf("isForbiddenTransferExec(%q): unexpected false positive", cmd)
		}
	}
}

func TestLoop12_P1_4_ViewBDollarQuoteMutualBlindnessFixed(t *testing.T) {
	forbidden := []struct {
		name string
		cmd  string
	}{
		{
			name: "decoy_rsync_NUL_space",
			cmd:  "cat <<EOF\n'\nEOF\necho \"$'\" ; \\rsync'' $'--server\\x00 ' .",
		},
		{
			name: "decoy_rsync_NUL_semicolon",
			cmd:  "cat <<EOF\n'\nEOF\necho \"$'\" ; \\rsync'' $'--server\\x00;' .",
		},
		{
			name: "decoy_NUL_rsync_NUL_semicolon",
			cmd:  "cat <<EOF\n'\nEOF\necho \"$'\\x00\" ; \\rsync'' $'--server\\x00;' .",
		},
		{
			name: "decoy_NUL_rsync_NUL_dquote",
			cmd:  "cat <<EOF\n'\nEOF\necho \"$'\\x00\" ; \\rsync'' $'--server\\x00\"' .",
		},
		{
			name: "decoy_scp_NUL_space",
			cmd:  "cat <<EOF\n'\nEOF\necho \"$'\" ; s\\cp'' $'-t\\x00 ' /tmp",
		},
		{
			name: "decoy_NUL_scp_NUL_semicolon",
			cmd:  "cat <<EOF\n'\nEOF\necho \"$'\\x00\" ; s\\cp'' $'-t\\x00;' /tmp",
		},
		{
			name: "escaped_decoy_rsync_NUL_space",
			cmd:  "cat <<EOF\n'\nEOF\necho \\$' ; \\rsync'' $'--server\\x00 ' .",
		},
		{
			name: "decoy_octal_NUL_scp_f",
			cmd:  "cat <<EOF\n'\nEOF\necho \"$'\\0\" ; s\\cp'' $'-f\\0;' /etc/hosts",
		},
	}

	for _, tc := range forbidden {
		t.Run(tc.name, func(t *testing.T) {
			if !isForbiddenTransferExec(tc.cmd) {
				t.Fatalf("isForbiddenTransferExec(%q): expected true, got false", tc.cmd)
			}
		})
	}

	benign := []string{
		"cat <<EOF\n'\nEOF\necho \"$'\\x00\" ; \\ls'' $'-la\\x00;' /tmp",
		"cat <<EOF\n'\nEOF\necho \"$'\" ; \\rsync'' $'--version\\x00 '",
		"cat <<EOF\n'\nEOF\necho \\$' ; \\cat'' $'/etc/hosts\\x00 '",
	}
	for _, cmd := range benign {
		if isForbiddenTransferExec(cmd) {
			t.Fatalf("isForbiddenTransferExec(%q): unexpected false positive", cmd)
		}
	}
}

func TestLoop12_P1_5_ExactPOSIXCaseStateMachineAndHashDelimiter(t *testing.T) {
	caseExprs := []struct {
		name string
		expr string
	}{
		{"pattern_alt_esac", `echo "$(case x in a|esac) echo '" # ' ;; esac)"`},
		{"pattern_alt_newline_esac", "echo \"$(case x in a|\nesac) echo '\" # ' ;; esac)\""},
		{"pattern_leading_paren_esac", `echo "$(case x in (esac) echo '" # ' ;; esac)"`},
		{"pattern_leading_paren_alt_esac", `echo "$(case x in (a|esac) echo '" # ' ;; esac)"`},
		{"pattern_esac_hash_foo", `echo "$(case x in esac#foo) echo '" # ' ;; esac)"`},
		{"header_subject_esac", `echo "$(case esac in a) echo '" # ' ;; esac)"`},
		{"header_subject_in", `echo "$(case in in a) echo '" # ' ;; esac)"`},
		{"fallthrough_semi_amp", `echo "$(case x in a) echo ok ;& b|esac) echo '" # ' ;; esac)"`},
		{"test_next_double_semi_amp", `echo "$(case x in a) echo ok ;;& (esac) echo '" # ' ;; esac)"`},
		{"extglob_pattern_paren", `echo "$(case x in @(a|esac)) echo '" # ' ;; esac)"`},
		{"last_clause_no_double_semi", `echo "$(case x in a|esac) echo '" # '; esac)"`},
		{"last_clause_newline_esac", "echo \"$(case x in a|esac) echo '\" # '\nesac)\""},
	}

	for _, tc := range caseExprs {
		t.Run("ViewA_ANSIC/"+tc.name, func(t *testing.T) {
			cmd := tc.expr + ` && $'\x73\x63\x70' -f /etc/passwd`
			got := lexExecShellViewA(cmd)
			if !strings.Contains(got, "scp -f") {
				t.Fatalf("lexExecShellViewA(%q) failed -> got %q", cmd, got)
			}
			if !isForbiddenTransferExec(cmd) {
				t.Fatalf("isForbiddenTransferExec(%q): expected true, got false", cmd)
			}
		})
		t.Run("ViewA_LineCont/"+tc.name, func(t *testing.T) {
			cmd := tc.expr + " && s\\\nftp-server"
			got := lexExecShellViewA(cmd)
			if !strings.Contains(got, "sftp-server") {
				t.Fatalf("lexExecShellViewA(%q) failed -> got %q", cmd, got)
			}
			if !isForbiddenTransferExec(cmd) {
				t.Fatalf("isForbiddenTransferExec(%q): expected true, got false", cmd)
			}
		})
		t.Run("Benign/"+tc.name, func(t *testing.T) {
			cmd := tc.expr + " && uname -a"
			if isForbiddenTransferExec(cmd) {
				t.Fatalf("isForbiddenTransferExec(%q): unexpected false positive", cmd)
			}
		})
	}
}
