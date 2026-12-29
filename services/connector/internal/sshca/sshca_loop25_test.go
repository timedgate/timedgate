package sshca

import (
	"strings"
	"testing"
	"time"
)

func TestLoop25_ExecTransferHardening(t *testing.T) {
	forbidden := []struct {
		name string
		cmd  string
	}{
		// P0-1 & P0-2: Arg metacharacter masking + multiline arithmetic collapsing
		{
			name: "p0_1_scp_multiline_arith_subst",
			cmd:  "scp -o SendEnv=$((1\n)) -f /etc/passwd",
		},
		{
			name: "p0_1_scp_multiline_arith_bracket",
			cmd:  "scp -o SendEnv=$[1\n] -f /etc/passwd",
		},
		{
			name: "p0_2_scp_cmdsubst_semicolon",
			cmd:  `scp $(true;true) -f /etc/passwd`,
		},
		{
			name: "p0_2_scp_cmdsubst_pipe",
			cmd:  `scp $(true|true) -f /etc/passwd`,
		},
		{
			name: "p0_2_scp_cmdsubst_and",
			cmd:  `scp $(true&&true) -f /etc/passwd`,
		},
		{
			name: "p0_2_scp_multiline_cmdsubst",
			cmd:  "scp $(\n) -f /etc/passwd",
		},
		{
			name: "p0_2_scp_single_quoted_semicolon",
			cmd:  `scp 'a;b' -f /etc/passwd`,
		},
		{
			name: "p0_2_scp_double_quoted_semicolon",
			cmd:  `scp "a;b" -f /etc/passwd`,
		},
		{
			name: "p0_2_scp_escaped_semicolon",
			cmd:  `scp \; -f /etc/passwd`,
		},
		{
			name: "p0_2_scp_backtick",
			cmd:  "scp `true` -f /etc/passwd",
		},
		{
			name: "p0_2_scp_combined_herestring_redir_and_cmdsubst",
			cmd:  `scp 3<<<"x;y" $(true;true) -f /etc/passwd`,
		},
		{
			name: "p0_2_rsync_cmdsubst_semicolon",
			cmd:  `rsync $(true;true) --server . /etc/passwd`,
		},
		{
			name: "p0_2_rsync_multiline_cmdsubst",
			cmd:  "rsync $(\n) --server . /etc/passwd",
		},
		{
			name: "p0_2_rsync_quoted_semicolon",
			cmd:  `rsync -e "a;b" --server . /etc/passwd`,
		},
		// Unmasked commands inside substitutions / quotes must still match first
		{
			name: "p0_2_unmasked_cmdsubst_scp_preserved",
			cmd:  `echo $(scp -f /etc/passwd)`,
		},
		{
			name: "p0_2_unmasked_bash_c_scp_preserved",
			cmd:  `bash -c 'scp -f /etc/passwd'`,
		},

		// P0-3: case ... in pat) ... ;; esac inside collapseExecQuotedNewlines
		{
			name: "p0_3_case_pattern_single_quoted_dquote_inside_dquoted_cmdsubst",
			cmd:  "echo \"$(case a in a) echo '\"';; esac)\"; scp -o \"a\nb\" -f /etc/passwd",
		},
		{
			name: "p0_3_case_optional_lparen_pipe_esac_inside_dquoted_cmdsubst",
			cmd:  "echo \"$(case a in (a|esac) echo '\"';; esac)\"; scp -o \"a\nb\" -f /etc/passwd",
		},

		// P0-4: parseExecParamDefaultBody line continuations + View A collapseNL / View B unwrap
		{
			name: "p0_4_scp_ansic_hex_lf_param_default_line_cont_lf",
			cmd:  "$'\\x73cp' -o $'a\\x0ab' ${x\\\n:--f} /etc/passwd",
		},
		{
			name: "p0_4_scp_ansic_hex_lf_param_default_line_cont_crlf",
			cmd:  "$'\\x73cp' -o $'a\\x0ab' ${x\\\r\n:--f} /etc/passwd",
		},
		{
			name: "p0_4_scp_ansic_hex_lf_param_default_colon_line_cont",
			cmd:  "$'\\x73cp' -o $'a\\x0ab' ${x:\\\n--f} /etc/passwd",
		},
		{
			name: "p0_4_viewB_heredoc_blinded_scp_ansic_hex_lf_param_default_line_cont",
			cmd:  "cat <<'EOF'\n\"\nEOF\n$'\\x73cp' -o $'a\\x0ab' ${x\\\n:--f} /etc/passwd",
		},
		{
			name: "p0_4_viewB_single_line_decoy_quote_scp_ansic_hex_lf_param_default_line_cont",
			cmd:  "echo '\"'; $'\\x73cp' -o $'a\\x0ab' ${x\\\n:--f} /etc/passwd",
		},
	}

	for _, tc := range forbidden {
		t.Run(tc.name, func(t *testing.T) {
			if !isForbiddenTransferExec(tc.cmd) {
				t.Fatalf("isForbiddenTransferExec(%q) = false, want true (collapsed=%q, masked=%q, unwrapped=%q)",
					tc.cmd, collapseExecQuotedNewlines(tc.cmd), maskExecShellArgMetachars(tc.cmd), unwrapExecParamDefaultExpansions(tc.cmd))
			}
		})
	}

	t.Run("unit_collapseExecQuotedNewlines_case_and_arith", func(t *testing.T) {
		inCase := "echo \"$(case a in a) echo '\"';; esac)\"; scp -o \"a\nb\" -f /etc/passwd"
		wantCase := "echo \"$(case a in a) echo '\"';; esac)\"; scp -o \"a b\" -f /etc/passwd"
		if got := collapseExecQuotedNewlines(inCase); got != wantCase {
			t.Fatalf("collapseExecQuotedNewlines(case) = %q, want %q", got, wantCase)
		}
		inCaseEsc := "echo \"$(case a in (a|esac) echo '\"';; esac)\"; scp -o \"a\nb\" -f /etc/passwd"
		wantCaseEsc := "echo \"$(case a in (a|esac) echo '\"';; esac)\"; scp -o \"a b\" -f /etc/passwd"
		if got := collapseExecQuotedNewlines(inCaseEsc); got != wantCaseEsc {
			t.Fatalf("collapseExecQuotedNewlines(case|esac) = %q, want %q", got, wantCaseEsc)
		}
		if got, want := collapseExecQuotedNewlines("scp -o SendEnv=$((1\n)) -f /etc/passwd"), "scp -o SendEnv=$((1 )) -f /etc/passwd"; got != want {
			t.Fatalf("collapseExecQuotedNewlines(arith subst) = %q, want %q", got, want)
		}
		if got, want := collapseExecQuotedNewlines("scp -o SendEnv=$[1\n] -f /etc/passwd"), "scp -o SendEnv=$[1 ] -f /etc/passwd"; got != want {
			t.Fatalf("collapseExecQuotedNewlines(arith bracket) = %q, want %q", got, want)
		}
	})

	t.Run("unit_parseExecParamDefaultBody_sc2115_and_line_cont", func(t *testing.T) {
		for _, body := range []string{"BUILD_DIR:?", "BUILD_DIR?", "BUILD_DIR:?unset"} {
			if got, ok := parseExecParamDefaultBody(body); ok {
				t.Fatalf("parseExecParamDefaultBody(%q) = (%q, true), want (_, false)", body, got)
			}
		}
		for _, tc := range []struct {
			body string
			want string
		}{
			{"x\\\n:--f", "-f"},
			{"x\\\r\n:--f", "-f"},
			{"x:\\\n--f", "-f"},
		} {
			got, ok := parseExecParamDefaultBody(tc.body)
			if !ok || got != tc.want {
				t.Fatalf("parseExecParamDefaultBody(%q) = (%q, %v), want (%q, true)", tc.body, got, ok, tc.want)
			}
		}
	})

	benign := []string{
		`echo " find / -name foo; echo -delete"`,
		`rm -rf $(echo /tmp)`,
		`find $(pwd) -name '*.tmp' -delete`,
		`cat $(mktemp) /etc/hosts`,
		`rm -rf "/etc/nginx/conf.d/a;b.conf"`,
		`curl -s $(cat url.txt) | sha256sum`,
		`scp "a;b" host:/tmp`,
		`rm -rf "${BUILD_DIR:?}"/*`,
		`rm -rf "${BUILD_DIR:?}/"`,
		`rm -rf "${BUILD_DIR?}"/*`,
		`rm -rf "${APP_ROOT:?}/etc/"*`,
		`find "${CLEANUP_DIR:?}/" -delete`,
		`cat "${CHROOT_DIR:?}/etc/shadow"`,
	}
	for _, cmd := range benign {
		if isForbiddenTransferExec(cmd) {
			t.Fatalf("benign isForbiddenTransferExec(%q) = true, want false", cmd)
		}
	}

	// Adversarial linear-time stress test.
	adv := strings.Repeat(`$(case a in a) echo '"';; esac) `, 64) + strings.Repeat(`"a;b" `, 64) + "echo ok\n"
	start := time.Now()
	_ = maskExecShellArgMetachars(adv)
	_ = collapseExecQuotedNewlines(adv)
	_ = isForbiddenTransferExec(adv)
	if elapsed := time.Since(start); elapsed > 300*time.Millisecond {
		t.Fatalf("Loop 25 sshca helpers took %v on adversarial input", elapsed)
	}
}
