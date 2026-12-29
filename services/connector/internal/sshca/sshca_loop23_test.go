package sshca

import (
	"strings"
	"testing"
	"time"
)

func buildExecNestedArithDecoy(depth int, padLen int) string {
	var b strings.Builder
	for i := 0; i < depth; i++ {
		b.WriteString("((a>b+")
	}
	b.WriteString(strings.Repeat("1+", padLen/2))
	b.WriteString("1")
	for i := 0; i < depth; i++ {
		b.WriteString("))")
	}
	return b.String()
}

func TestLoop23_ExecTransferHardening(t *testing.T) {
	decoy15 := buildExecNestedArithDecoy(15, 400)
	redirDecoy := strings.Repeat("true 3<<<$(", 10) + "echo " + strings.Repeat("a", 256) + strings.Repeat(")", 10)

	forbidden := []struct {
		name string
		cmd  string
	}{
		// P0-1: No extract budget/byte exhaustion across statements
		{
			name: "p0_1_nested_arith_decoy_then_bash_c_scp",
			cmd:  decoy15 + `; bash -c "scp 3<<<'x;y' -f /etc/passwd"`,
		},
		{
			name: "p0_1_nested_arith_decoy_then_herestring_cmdsubst_scp",
			cmd:  decoy15 + `; true 3<<<$(scp 3<<<"x;y" -f /etc/passwd)`,
		},
		{
			name: "p0_1_nested_arith_decoy_then_bash_c_rsync",
			cmd:  decoy15 + `; bash -c "rsync 3<<<'x;y' --server ."`,
		},
		{
			name: "p0_1_nested_arith_decoy_then_herestring_cmdsubst_rsync",
			cmd:  decoy15 + `; true 3<<<$(rsync 3<<<"x;y" --server .)`,
		},
		{
			name: "p0_1_nested_redir_decoy_then_herestring_cmdsubst_scp",
			cmd:  redirDecoy + `; true 3<<<$(scp 3<<<"x;y" -f /etc/passwd)`,
		},
		{
			name: "p0_1_many_sibling_redir_decoys_then_scp",
			cmd:  strings.Repeat(`true 3<<<$(echo decoyspace); `, 40) + `true 3<<<$(scp 3<<<"x;y" -f /etc/passwd)`,
		},

		// P0-2: Nested unquoted backticks always POSIX-unescaped before recursive elision
		{
			name: "p0_2_nested_unquoted_backtick_herestring_scp",
			cmd:  "true 3<<<`true 3<<<\\`scp 3<<<\"x;y\" -f /etc/passwd\\``",
		},
		{
			name: "p0_2_nested_unquoted_backtick_herestring_rsync",
			cmd:  "true 3<<<`true 3<<<\\`rsync 3<<<\"x;y\" --server .\\``",
		},
		{
			name: "p0_2_nested_unquoted_backtick_echo_scp",
			cmd:  "echo `true 3<<<\\`scp 3<<<\"x;y\" -f /etc/passwd\\``",
		},
		{
			name: "p0_2_nested_unquoted_backtick_arith_subst_scp",
			cmd:  "echo $((1 + `true 3<<<\\`scp 3<<<\"x;y\" -f /etc/passwd\\``))",
		},

		// P0-3: In-place companion elision across quote and ]= boundaries
		{
			name: "p0_3_eval_double_quoted_herestring_split_scp",
			cmd:  `eval "scp 3<<<'x;y'" -f /etc/passwd`,
		},
		{
			name: "p0_3_bash_c_double_plus_single_concat_scp",
			cmd:  `bash -c "scp 3<<<'x;y'"' -f /etc/passwd'`,
		},
		{
			name: "p0_3_bash_c_double_empty_single_double_concat_scp",
			cmd:  `bash -c "scp 3<<<'x;y'"''" -f /etc/passwd"`,
		},
		{
			name: "p0_3_eval_double_quoted_herestring_split_rsync",
			cmd:  `eval "rsync 3<<<'x;y'" --server .`,
		},
		{
			name: "p0_3_bash_c_double_plus_single_concat_rsync",
			cmd:  `bash -c "rsync 3<<<'x;y'"' --server .'`,
		},
		{
			name: "p0_3_bash_c_double_empty_single_double_concat_rsync",
			cmd:  `bash -c "rsync 3<<<'x;y'"''" --server ."`,
		},
		{
			name: "p0_3_array_bracket_split_scp",
			cmd:  `a[1|scp<. -f ]=0 /etc/passwd`,
		},
		{
			name: "p0_3_array_bracket_split_rsync",
			cmd:  `a[1|rsync<. ]=0 --server .`,
		},

		// P0-4: <= / >= elision inside (( ... )) and ident[...]=
		{
			name: "p0_4_arith_scp_le_x",
			cmd:  `((scp<=x -f /etc/passwd))`,
		},
		{
			name: "p0_4_arith_scp_ge_x",
			cmd:  `((scp>=x -f /etc/passwd))`,
		},
		{
			name: "p0_4_arith_rsync_le_x",
			cmd:  `((rsync<=x --server .))`,
		},
		{
			name: "p0_4_arith_rsync_ge_x",
			cmd:  `((rsync>=x --server .))`,
		},
		{
			name: "p0_4_array_subscript_scp_ge_x",
			cmd:  `a[1|scp>=x -f /etc/passwd&&x]=0`,
		},
		{
			name: "p0_4_array_subscript_scp_le_x",
			cmd:  `a[1|scp<=x -f /etc/passwd&&x]=0`,
		},
		{
			name: "p0_4_array_subscript_rsync_ge_x",
			cmd:  `a[1|rsync>=x --server .&&x]=0`,
		},
		{
			name: "p0_4_sh_c_single_quoted_arith_scp_ge_x",
			cmd:  `sh -c '((scp>=x -f /etc/passwd))'`,
		},

		// P0-5: ctxParamSubst newline collapsing + companion quoted-newline-collapsed view
		{
			name: "p0_5_scp_param_subst_newline",
			cmd:  "scp ${x:-\n} -f /etc/passwd",
		},
		{
			name: "p0_5_rsync_param_subst_newline",
			cmd:  "rsync ${x:-\n} --server . /tmp",
		},
		{
			name: "p0_5_param_subst_default_scp_newlines",
			cmd:  "${x:-scp\n-q\n-f} /etc/passwd",
		},
		{
			name: "p0_5_param_subst_default_rsync_newlines",
			cmd:  "${x:-rsync\n--server} . /tmp",
		},
		{
			name: "p0_5_scp_single_quoted_newline_arg",
			cmd:  "scp -i 'a\nb' -f /etc/passwd",
		},
		{
			name: "p0_5_scp_double_quoted_newline_arg",
			cmd:  "scp -i \"a\nb\" -f /etc/passwd",
		},
		{
			name: "p0_5_rsync_single_quoted_newline_arg",
			cmd:  "rsync -e 'a\nb' --server . /tmp",
		},
		{
			name: "p0_5_rsync_double_quoted_newline_arg",
			cmd:  "rsync -e \"a\nb\" --server . /tmp",
		},
		{
			name: "p0_5_bash_c_multiline_script_still_caught",
			cmd:  "bash -c 'echo ok\nscp -f /etc/passwd'",
		},
		{
			name: "p0_5_heredoc_apostrophe_does_not_block_subsequent_scp",
			cmd:  "cat <<'EOF'\ndon't\nEOF\nscp -i 'a\nb' -f /etc/passwd",
		},
	}

	for _, tc := range forbidden {
		t.Run(tc.name, func(t *testing.T) {
			if !isForbiddenTransferExec(tc.cmd) {
				t.Fatalf("isForbiddenTransferExec(%q) = false, want true (elided=%q, inPlace=%q)",
					tc.cmd, stripExecInlineRedirections(tc.cmd), stripExecInlineRedirectionsInPlace(tc.cmd))
			}
		})
	}

	t.Run("unit_collapseExecQuotedNewlines_preserves_heredoc_cmdsubst_and_comments", func(t *testing.T) {
		hd := "cat <<'EOF'\ndon't collapse\nEOF\nscp -i 'a\nb' -f /etc/passwd"
		gotHD := collapseExecQuotedNewlines(hd)
		wantHD := "cat <<'EOF'\ndon't collapse\nEOF\nscp -i 'a b' -f /etc/passwd"
		if gotHD != wantHD {
			t.Fatalf("collapseExecQuotedNewlines(heredoc) = %q, want %q", gotHD, wantHD)
		}

		cmdSub := "echo \"$(cmd1\ncmd2)\""
		if got := collapseExecQuotedNewlines(cmdSub); got != cmdSub {
			t.Fatalf("collapseExecQuotedNewlines(cmdSubst) = %q, want untouched %q", got, cmdSub)
		}

		comment := "# don't\necho ok\n"
		if got := collapseExecQuotedNewlines(comment); got != comment {
			t.Fatalf("collapseExecQuotedNewlines(comment) = %q, want untouched %q", got, comment)
		}
	})

	benign := []string{
		`for (( i=0; i < (1 << true); i++ )); do break; done`,
		`(( i <= 10 ))`,
		`(( i >= 0 ))`,
		`(( 1 << true ))`,
		`a[1<<true ]=0`,
		"scp ${x:-\n} local.txt user@host:/tmp/",
		"scp -i 'a\nb' local.txt user@host:/tmp/",
		"rsync -e 'a\nb' -av ./src/ ./dst/",
		"cat <<'EOF'\ndon't panic\nEOF\nscp local.txt user@host:/tmp/",
		decoy15,
	}
	for _, cmd := range benign {
		if isForbiddenTransferExec(cmd) {
			t.Fatalf("benign isForbiddenTransferExec(%q) = true, want false", cmd)
		}
	}

	// Adversarial stress tests must stay fast in both primary and in-place modes.
	decoy32 := buildExecNestedArithDecoy(32, 800)
	nestedQuotes := `bash -c "` + strings.Repeat(`\"`, 64) + `a < b` + strings.Repeat(`\"`, 64) + `"`
	for _, in := range []string{decoy32, nestedQuotes} {
		start := time.Now()
		_ = stripExecInlineRedirections(in)
		_ = stripExecInlineRedirectionsInPlace(in)
		if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
			t.Fatalf("exec redirection elision took %v on adversarial input (len=%d)", elapsed, len(in))
		}
	}
}
