package sshca

import (
	"strings"
	"testing"
	"time"
)

func TestLoop24_ExecTransferHardening(t *testing.T) {
	forbidden := []struct {
		name string
		cmd  string
	}{
		// P0-1: Companion ANSI-C $'...' newline-collapsing pass
		{
			name: "p0_1_scp_ansic_hex_lf_option",
			cmd:  `$'\x73cp' -o $'LogLevel=QUIET\x0a' -f /etc/passwd`,
		},
		{
			name: "p0_1_scp_ansic_hex_lf_ab",
			cmd:  `$'\x73cp' -o $'a\x0ab' -f /etc/passwd`,
		},
		{
			name: "p0_1_scp_empty_quote_ansic_hex_lf",
			cmd:  `s''cp -o $'a\x0ab' -f /etc/passwd`,
		},
		{
			name: "p0_1_rsync_ansic_hex_lf",
			cmd:  `$'\x72sync' -e $'ssh\x0a' --server . /etc/passwd`,
		},
		{
			name: "p0_1_scp_ansic_octal_012",
			cmd:  `$'\x73cp' -o $'a\012b' -f /etc/passwd`,
		},
		{
			name: "p0_1_scp_ansic_unicode_u000a",
			cmd:  `$'\x73cp' -o $'a\u000ab' -f /etc/passwd`,
		},
		{
			name: "p0_1_scp_ansic_backslash_n",
			cmd:  `$'\x73cp' -o $'a\nb' -f /etc/passwd`,
		},
		{
			name: "p0_1_scp_ansic_ctrl_J",
			cmd:  `$'\x73cp' -o $'a\cJb' -f /etc/passwd`,
		},
		{
			name: "p0_1_scp_ansic_hex_cr",
			cmd:  `$'\x73cp' -o $'a\x0db' -f /etc/passwd`,
		},
		{
			name: "p0_1_viewB_decoy_quote_ansic_scp_hex_lf",
			cmd:  `echo '"'; $'\x73cp' -o $'a\x0ab' -f /etc/passwd`,
		},
		{
			name: "p0_1_sh_c_multiline_ansic_scp_preserved",
			cmd:  `sh -c $'echo ok\nscp -f /etc/passwd'`,
		},

		// P0-2: Unescaped # after $(...), $((...)), <(...), >(...), \
		{
			name: "p0_2_scp_cmdsubst_hash_redir",
			cmd:  `scp -o $(true)# >&1 -f /etc/passwd`,
		},
		{
			name: "p0_2_scp_escaped_space_hash_redir",
			cmd:  `scp -o \ # >&1 -f /etc/passwd`,
		},
		{
			name: "p0_2_rsync_cmdsubst_hash_redir",
			cmd:  `rsync -e $(true)# >&1 --server . /etc/passwd`,
		},
		{
			name: "p0_2_scp_procsubst_hash_redir",
			cmd:  `scp -o <(true)# >&1 -f /etc/passwd`,
		},
		{
			name: "p0_2_scp_nested_cmdsubst_hash_in_redir",
			cmd:  `scp 2>$(echo $(true)#) >&1 -f /etc/passwd`,
		},
		{
			name: "p0_2_scp_cmdsubst_hash_quoted_nl",
			cmd:  "scp -o $(true)#\"a\nb\" -f /etc/passwd",
		},
		{
			name: "p0_2_scp_arithsubst_hash_quoted_nl",
			cmd:  "scp -o $((1))#\"a\nb\" -f /etc/passwd",
		},
		{
			name: "p0_2_scp_escaped_space_hash_quoted_nl",
			cmd:  "scp -o \\ #\"a\nb\" -f /etc/passwd",
		},

		// P0-3: $$ (PID special parameter)
		{
			name: "p0_3_scp_double_dollar_paren_quoted_nl",
			cmd:  "scp -o \"$$(a\nb)\" -f /etc/passwd",
		},
		{
			name: "p0_3_scp_redir_double_dollar_unclosed_paren",
			cmd:  `scp 2>"$$(a;b" -f /etc/passwd`,
		},
		{
			name: "p0_3_scp_redir_double_dollar_unclosed_brace",
			cmd:  `scp 2>"$${a;b" -f /etc/passwd`,
		},
		{
			name: "p0_3_rsync_redir_double_dollar_unclosed_paren",
			cmd:  `rsync 2>"$$(a;b" --server . /etc/passwd`,
		},

		// P0-4: collapseExecQuotedNewlines arithmetic << & $(...)/`...` heredocs
		{
			name: "p0_4_legacy_arith_bracket_shift_then_scp_quoted_nl",
			cmd:  "echo $[1<<EOF]\nscp -o \"a\nb\" -f /etc/passwd",
		},
		{
			name: "p0_4_double_paren_arith_cmdsubst_quoted_nl_and_shift_then_scp",
			cmd:  "(( $(true \"a\nb\"; echo 0) + (1 << EOF) ))\nscp -o \"a\nb\" -f /etc/passwd",
		},
		{
			name: "p0_4_array_subscript_cmdsubst_quoted_nl_and_shift_then_scp",
			cmd:  "a[$(true \"a\nb\"; echo 0)+(1<<EOF)]=1\nscp -o \"a\nb\" -f /etc/passwd",
		},
		{
			name: "p0_4_cmdsubst_heredoc_decoy_quote_then_scp_quoted_nl",
			cmd:  "x=$(cat <<'EOF'\n\"\nEOF\nscp -o \"a\nb\" -f /etc/passwd)",
		},
		{
			name: "p0_4_backtick_heredoc_decoy_quote_then_scp_quoted_nl",
			cmd:  "x=`cat <<'EOF'\n\"\nEOF\nscp -o \"a\nb\" -f /etc/passwd`",
		},

		// P0-5: Companion ${param:?[-=+?]word} unwrapping
		{
			name: "p0_5_array_subscript_sftp_server",
			cmd:  `${a[0]:-sftp-server}`,
		},
		{
			name: "p0_5_array_subscript_scp_f",
			cmd:  `${a[0]:-scp -f /etc/passwd}`,
		},
		{
			name: "p0_5_array_subscript_rsync_server",
			cmd:  `${a[0]:-rsync --server . /etc/passwd}`,
		},
		{
			name: "p0_5_param_default_scp_cmd",
			cmd:  `${x:-scp} -f /etc/passwd`,
		},
		{
			name: "p0_5_param_default_scp_flag",
			cmd:  `scp ${x:--f} /etc/passwd`,
		},
		{
			name: "p0_5_param_default_rsync_cmd",
			cmd:  `${x:-rsync} --server . /etc/passwd`,
		},
		{
			name: "p0_5_param_default_rsync_flag",
			cmd:  `rsync ${x:---server} . /etc/passwd`,
		},
		{
			name: "p0_5_eval_param_default_scp_inline_redir",
			cmd:  `eval ${x:-scp >&1 -f /etc/passwd}`,
		},
		{
			name: "p0_5_bash_c_double_quoted_param_default_scp_inline_redir",
			cmd:  `bash -c "${x:-scp >&1 -f /etc/passwd}"`,
		},
		{
			name: "p0_5_nested_param_default_scp",
			cmd:  `${x:-${y:-scp} ${z:--f} /etc/passwd}`,
		},
		{
			name: "p0_5_heredoc_decoy_quote_then_param_default_scp",
			cmd:  "cat <<'EOF'\n'\nEOF\n${x:-scp -f /etc/passwd}",
		},
	}

	for _, tc := range forbidden {
		t.Run(tc.name, func(t *testing.T) {
			if !isForbiddenTransferExec(tc.cmd) {
				t.Fatalf("isForbiddenTransferExec(%q) = false, want true (elided=%q, inPlace=%q, unwrapped=%q)",
					tc.cmd, stripExecInlineRedirections(tc.cmd), stripExecInlineRedirectionsInPlace(tc.cmd), unwrapExecParamDefaultExpansions(tc.cmd))
			}
		})
	}

	t.Run("unit_unwrapExecParamDefaultExpansions_respects_quotes_comments_and_non_default_ops", func(t *testing.T) {
		if got := unwrapExecParamDefaultExpansions(`echo '${x:-sftp-server}'`); got != `echo '${x:-sftp-server}'` {
			t.Fatalf("single-quoted param should remain literal, got %q", got)
		}
		if got := unwrapExecParamDefaultExpansions(`echo $${x:-sftp-server}`); got != `echo $${x:-sftp-server}` {
			t.Fatalf("$$ followed by { should remain literal, got %q", got)
		}
		if got := unwrapExecParamDefaultExpansions(`echo ${#var} ${var:0:5} ${var/a/b}`); got != `echo ${#var} ${var:0:5} ${var/a/b}` {
			t.Fatalf("non-default param ops should remain untouched, got %q", got)
		}
		if got := unwrapExecParamDefaultExpansions(`echo ok # ${x:-sftp-server}`); got != `echo ok # ${x:-sftp-server}` {
			t.Fatalf("commented param should remain untouched, got %q", got)
		}
	})

	benign := []string{
		`echo "${HOME:-/root}"`,
		`curl "${URL:-https://example.com}" | sha256sum`,
		`rm -rf "${BUILD_DIR:-/tmp/build}"`,
		`scp "${HOST:-prod}:/tmp/a" .`,
		`psql "${DATABASE_URL:-postgres://localhost/app}"`,
		`rsync "${SRC:-./src/}" ./dst/`,
		`scp -o $'LogLevel=QUIET\x0a' local.txt user@host:/tmp/`,
		`echo "${#PATH}" "${VAR:0:4}"`,
	}
	for _, cmd := range benign {
		if isForbiddenTransferExec(cmd) {
			t.Fatalf("benign isForbiddenTransferExec(%q) = true, want false", cmd)
		}
	}

	// Adversarial stress test for unwrapExecParamDefaultExpansions & collapseExecQuotedNewlines.
	deepParam := strings.Repeat("${x:-", 32) + "echo ok" + strings.Repeat("}", 32)
	start := time.Now()
	_ = unwrapExecParamDefaultExpansions(deepParam)
	_ = collapseExecQuotedNewlines(deepParam + "\n'a\nb'")
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("Loop 24 exec helpers took %v on deeply nested input", elapsed)
	}
}
