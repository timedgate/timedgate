package sshca

import (
	"strings"
	"testing"
)

func TestLoop7_P1_2_ViewBDecoyDollarSingleQuoteAndExpandedNULSep(t *testing.T) {
	// Direct View B unit tests (independent of View A).
	decoyCases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "decoy_dollar_quote_before_real_ansic",
			in:   "echo \"$'\"; $'\\x73\\x63\\x70' -f /etc/passwd",
			want: "scp -f /etc/passwd",
		},
		{
			name: "heredoc_decoy_dollar_quote_before_real_ansic",
			in:   "cat <<EOF\n'\nEOF\necho \"$'\" ; $'\\x73\\x63\\x70' -f /etc/passwd",
			want: "scp -f /etc/passwd",
		},
		{
			name: "nul_truncation_stops_at_double_quote_space",
			in:   "env A=\"$'\x00\" s\\\nftp-server # '",
			want: "sftp-server",
		},
		{
			name: "nul_escape_truncation_stops_at_double_quote_space",
			in:   "env A=\"$'\\x00\" s\\\nftp-server # '",
			want: "sftp-server",
		},
		{
			name: "nul_escape_truncation_stops_at_single_ampersand",
			in:   `echo "$'\x00&sftp-server # '`,
			want: "sftp-server",
		},
		{
			name: "nul_escape_truncation_stops_at_dollar_single",
			in:   `echo "$'\x00$'\x73\x63\x70' -f /etc/passwd # '`,
			want: "scp -f /etc/passwd",
		},
	}
	for _, tc := range decoyCases {
		t.Run("viewB_"+tc.name, func(t *testing.T) {
			got := aggressiveExecShellDecode(tc.in)
			if !strings.Contains(got, tc.want) {
				t.Fatalf("aggressiveExecShellDecode(%q) = %q, expected substring %q", tc.in, got, tc.want)
			}
		})
	}

	// Exact P1-2 regression tests.
	forbidden := []string{
		"echo \"`echo \" #\"`\" \"$'\"; $'\\x73\\x63\\x70' -f /etc/passwd",
		"cat <<EOF\n'\nEOF\necho \"$'\" ; $'\\x73\\x63\\x70' -f /etc/passwd",
		"echo \"`echo \" #\"`\" ; env A=\"$'\x00\" s\\\nftp-server # '",
		"echo \"`echo \" #\"`\" ; env A=\"$'\\x00\" s\\\nftp-server # '",
	}
	for _, cmd := range forbidden {
		if !isForbiddenTransferExec(cmd) {
			t.Fatalf("isForbiddenTransferExec(%q): expected true, got false", cmd)
		}
	}
}

func TestLoop7_P1_3_ViewALexerFixes(t *testing.T) {
	// P1-3a: unescaped `"` inside execCtxBacktickDouble / execCtxBacktickDoubleQuote.
	t.Run("P1_3a_backtick_double_unescaped_quote", func(t *testing.T) {
		ansic := "echo \"`echo \" #\"`\" ; $'\\x73\\x63\\x70' -f /etc/passwd"
		if got := unwrapExecANSICAndLocaleQuotes(ansic); !strings.Contains(got, "scp -f") {
			t.Fatalf("View A unwrapExecANSICAndLocaleQuotes failed on unescaped quote in backtick-double: %q", got)
		}
		cont := "echo \"`echo \" #\"`\" ; s\\\ncp -f /etc/passwd"
		if got := stripExecPOSIXLineContinuations(cont); !strings.Contains(got, "scp -f") {
			t.Fatalf("View A stripExecPOSIXLineContinuations failed on unescaped quote in backtick-double: %q", got)
		}
		if !isForbiddenTransferExec(ansic) {
			t.Fatalf("isForbiddenTransferExec(%q): expected true", ansic)
		}
		if !isForbiddenTransferExec(cont) {
			t.Fatalf("isForbiddenTransferExec(%q): expected true", cont)
		}
	})

	// P1-3b: `$$` PID expansion consumed together (and across line continuation) without triggering `$'...'`.
	t.Run("P1_3b_double_dollar_outside_double_quotes", func(t *testing.T) {
		cmd := `echo $$'\' "'" ; echo "$'" ; $'\x73\x63\x70' -f /etc/passwd`
		if got := unwrapExecANSICAndLocaleQuotes(cmd); !strings.Contains(got, "scp -f") {
			t.Fatalf("View A unwrapExecANSICAndLocaleQuotes failed on $$'\\': %q", got)
		}
		cont := "echo $$'\\' \"'\" ; s\\\ncp -f /etc/passwd"
		if got := stripExecPOSIXLineContinuations(cont); !strings.Contains(got, "scp -f") {
			t.Fatalf("View A stripExecPOSIXLineContinuations failed on $$'\\': %q", got)
		}
		splitCont := "echo $\\\n$'\\' \"'\" ; s\\\ncp -f /etc/passwd"
		if got := stripExecPOSIXLineContinuations(splitCont); !strings.Contains(got, "scp -f") {
			t.Fatalf("View A stripExecPOSIXLineContinuations failed on split $\\\\\\n$'\\': %q", got)
		}
		if !isForbiddenTransferExec(cmd) {
			t.Fatalf("isForbiddenTransferExec(%q): expected true", cmd)
		}
		if !isForbiddenTransferExec(splitCont) {
			t.Fatalf("isForbiddenTransferExec(%q): expected true", splitCont)
		}
	})

	// P1-3c: `$(case x in (a) esac)` pattern parens restoring atCmdStart=true in execCtxCase.
	t.Run("P1_3c_case_optional_open_paren_esac", func(t *testing.T) {
		cmd := `echo "$(case x in (a) esac) #" ; $'\x73\x63\x70' -f /etc/passwd`
		if got := unwrapExecANSICAndLocaleQuotes(cmd); !strings.Contains(got, "scp -f") {
			t.Fatalf("View A unwrapExecANSICAndLocaleQuotes failed on $(case x in (a) esac): %q", got)
		}
		cont := "echo \"$(case x in (a) esac) #\" ; s\\\ncp -f /etc/passwd"
		if got := stripExecPOSIXLineContinuations(cont); !strings.Contains(got, "scp -f") {
			t.Fatalf("View A stripExecPOSIXLineContinuations failed on $(case x in (a) esac): %q", got)
		}
		if !isForbiddenTransferExec(cmd) {
			t.Fatalf("isForbiddenTransferExec(%q): expected true", cmd)
		}
		if !isForbiddenTransferExec(cont) {
			t.Fatalf("isForbiddenTransferExec(%q): expected true", cont)
		}
	})

	// Benign checks to ensure zero false positives.
	benign := []string{
		"echo \"`echo \" #\"`\" ; ls -la /tmp",
		`echo $$'\' "'" ; hostname`,
		`echo "$(case x in (a) esac) #" ; uname -a`,
	}
	for _, cmd := range benign {
		if isForbiddenTransferExec(cmd) {
			t.Fatalf("isForbiddenTransferExec(%q): unexpected false positive", cmd)
		}
	}
}
