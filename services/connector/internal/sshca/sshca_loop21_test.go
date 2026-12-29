package sshca

import (
	"strings"
	"testing"
)

func TestLoop21_ExecTransferHardening(t *testing.T) {
	t.Run("unit_valid_bash_arith_preserved", func(t *testing.T) {
		validArith := []struct {
			expr  string
			isFor bool
		}{
			{"(( i=0; i < (1 << true); i++ ))", true},
			{"(( $((1)) +\n1 << true ))", false},
			{"(( a ? b : c ))", false},
			{"(( 16#ff + 1 ))", false},
			{"(( -1 + ++a ))", false},
			{"(( !0 ))", false},
			{"(( a[ 0 ] + 1 ))", false},
			{"(( 1 <<-1 ))", false},
		}
		for _, tc := range validArith {
			if _, ok := scanExecArithDoubleParen(tc.expr, 0, tc.isFor); !ok {
				t.Fatalf("scanExecArithDoubleParen(%q, isFor=%v) = false, want true", tc.expr, tc.isFor)
			}
		}
		sc := newExecRedirScanner("a[1<<true ]=0")
		if _, ok, _ := sc.scanBracketSubscriptEx(2, 1, true); !ok {
			t.Fatal("scanBracketSubscriptEx failed on valid a[1<<true ]=0")
		}
	})

	t.Run("unit_non_arith_rejected", func(t *testing.T) {
		rejected := []string{
			`(( scp 2>"x;y" -f /etc/passwd ))`,
			`(( scp 2>'x;y' -f /etc/passwd ))`,
			`(( scp 2>x\;y -f /etc/passwd ))`,
			`(( scp 2>$'x;y' -f /etc/passwd ))`,
			`(( scp 2>$"x;y" -f /etc/passwd ))`,
			`(( scp 2>\x -f /etc/passwd ))`,
			`(( cat <<'EOF' ))`,
			`(( cat <<-'EOF' ))`,
			`(( true |& false ))`,
			"(( scp -f /etc/passwd | # comment\ncat ) )",
		}
		for _, expr := range rejected {
			if _, ok := scanExecArithDoubleParen(expr, 0, false); ok {
				t.Fatalf("scanExecArithDoubleParen(%q) = true, want false", expr)
			}
		}
		rejectedSubscripts := []string{
			`a[1 | scp 2>"x;y" -f /etc/passwd && echo ]=0`,
			`a[1 | cat <<'EOF' && echo ]=0`,
			"a[1 +\n2]=0",
			`a[1 | # comment ]=0`,
			`a[1 |& 2]=0`,
		}
		for _, sub := range rejectedSubscripts {
			sc := newExecRedirScanner(sub)
			if _, ok, _ := sc.scanBracketSubscriptEx(2, 1, true); ok {
				t.Fatalf("scanBracketSubscriptEx(%q) = true, want false", sub)
			}
		}
	})

	t.Run("unit_precededByExecForKeyword_expanded", func(t *testing.T) {
		positives := []string{
			"time -p for (( i=0; i<1; i++ ))",
			"time -p -p for (( i=0; i<1; i++ ))",
			"time -- for (( i=0; i<1; i++ ))",
			"time -p -- for (( i=0; i<1; i++ ))",
			"function f() for (( i=0; i<1; i++ ))",
			"function f for (( i=0; i<1; i++ ))",
			"case x in (a) for (( i=0; i<1; i++ ))",
			"coproc for (( i=0; i<1; i++ ))",
			"coproc f for (( i=0; i<1; i++ ))",
		}
		for _, s := range positives {
			idx := strings.Index(s, "((")
			if !precededByExecForKeyword(s, idx) {
				t.Fatalf("precededByExecForKeyword(%q, %d) = false, want true", s, idx)
			}
		}
		negatives := []string{
			"echo for (( true; scp 2>&1 -f /etc/passwd ))",
			"echo time -p for (( true; scp 2>&1 -f /etc/passwd ))",
			"echo coproc f for (( true; scp 2>&1 -f /etc/passwd ))",
			"time -- -p for (( true; scp 2>&1 -f /etc/passwd ))",
		}
		for _, s := range negatives {
			idx := strings.Index(s, "((")
			if precededByExecForKeyword(s, idx) {
				t.Fatalf("precededByExecForKeyword(%q, %d) = true, want false", s, idx)
			}
		}
	})

	forbidden := []struct {
		name string
		cmd  string
	}{
		// P0-1: Repros 1A, 1B, 1C
		{
			name: "p0_1a_echo_arg_bracket_quoted_redir_scp",
			cmd:  `echo a[1 | scp 2>"x;y" -f /etc/passwd && echo ]=0`,
		},
		{
			name: "p0_1a_assign_pos_bracket_quoted_redir_scp",
			cmd:  `a[1 | scp 2>"x;y" -f /etc/passwd && echo ]=0`,
		},
		{
			name: "p0_1b_echo_arg_bracket_heredoc_scp",
			cmd:  "echo a[1 | cat <<'EOF' && echo ]=0\n\"\nEOF\nscp 3<<<\"a\nb\" -f /etc/passwd",
		},
		{
			name: "p0_1b_assign_pos_bracket_heredoc_scp",
			cmd:  "a[1 | cat <<'EOF' && echo ]=0\n\"\nEOF\nscp 3<<<\"a\nb\" -f /etc/passwd",
		},
		{
			name: "p0_1c_double_paren_double_quoted_redir_scp",
			cmd:  `(( scp 2>"x;y" -f /etc/passwd ))`,
		},
		{
			name: "p0_1c_double_paren_single_quoted_redir_scp",
			cmd:  `(( scp 2>'x;y' -f /etc/passwd ))`,
		},
		{
			name: "p0_1c_double_paren_escaped_semicolon_redir_scp",
			cmd:  `(( scp 2>x\;y -f /etc/passwd ))`,
		},
		{
			name: "p0_1c_double_paren_double_quoted_redir_rsync",
			cmd:  `(( rsync 2>"x;y" --server -vlogDtpre.iLsfxCIvu . /etc/passwd ))`,
		},

		// P0-1: Valid assign-pos array subscripts preserved
		{
			name: "p0_1_valid_declare_array_subscript_scp",
			cmd:  "declare -a a[1<<true ]=0\nscp 3<<<\"a\nb\" -f /etc/passwd\ntrue",
		},
		{
			name: "p0_1_valid_cmdsubst_declare_array_subscript_scp",
			cmd:  "scp 2>$( declare -a a[1<<true ]=0\necho /dev/null) -f /etc/passwd",
		},

		// P0-2: Repros 2A & 2B
		{
			name: "p0_2a_arith_cmd_double_quoted_single_cmdsubst_scp",
			cmd:  `(( "'$(scp 2>"x;y" -f /etc/passwd)'" ))`,
		},
		{
			name: "p0_2a_arith_subst_double_quoted_single_cmdsubst_scp",
			cmd:  `echo $(( "'$(scp 2>"x;y" -f /etc/passwd)'" ))`,
		},
		{
			name: "p0_2a_arith_bracket_double_quoted_single_cmdsubst_scp",
			cmd:  `echo $[ "'$(scp 2>"x;y" -f /etc/passwd)'" ]`,
		},
		{
			name: "p0_2a_array_subscript_double_quoted_single_cmdsubst_scp",
			cmd:  `a["'$(scp 2>"x;y" -f /etc/passwd)'"]=1`,
		},
		{
			name: "p0_2a_arith_cmd_param_exp_in_double_scp",
			cmd:  `(( "${x:-'$(scp 2>"x;y" -f /etc/passwd)'}" ))`,
		},
		{
			name: "p0_2b_double_quoted_dollar_single_cmdsubst_scp",
			cmd:  `echo "$'$(scp 2>"x\"y;z" -f /etc/passwd)'"`,
		},
		{
			name: "p0_2b_locale_quoted_dollar_single_cmdsubst_scp",
			cmd:  `echo $"'$(scp 2>"x\"y;z" -f /etc/passwd)'"`,
		},
		{
			name: "p0_2b_double_quoted_param_exp_single_cmdsubst_scp",
			cmd:  `echo "${x:-'$(scp 2>"x\"y;z" -f /etc/passwd)'}"`,
		},

		// P1-1: prefixFor + expanded precededByExecForKeyword
		{
			name: "p1_1_time_p_for_cmdsubst_scp",
			cmd:  "scp 2>$( time -p for (( i=0; i < (1 << true); i++ )); do break; done\necho /dev/null) -f /etc/passwd",
		},
		{
			name: "p1_1_time_dashdash_for_cmdsubst_scp",
			cmd:  "scp 2>$( time -- for (( i=0; i < (1 << true); i++ )); do break; done\necho /dev/null) -f /etc/passwd",
		},
		{
			name: "p1_1_function_parens_for_cmdsubst_scp",
			cmd:  "scp 2>$( function f() for (( i=0; i < (1 << true); i++ )); do break; done\necho /dev/null) -f /etc/passwd",
		},
		{
			name: "p1_1_case_pattern_for_cmdsubst_scp",
			cmd:  "scp 2>$( case x in (a) for (( i=0; i < (1 << true); i++ )); do break; done;; esac\necho /dev/null) -f /etc/passwd",
		},
		{
			name: "p1_1_coproc_named_for_cmdsubst_scp",
			cmd:  "scp 2>$( coproc f for (( i=0; i < (1 << true); i++ )); do break; done\necho /dev/null) -f /etc/passwd",
		},
		{
			name: "p1_1_time_p_for_toplevel_scp",
			cmd:  "time -p for (( i=0; i < (1 << true); i++ )); do break; done\nscp 3<<<\"a\nb\" -f /etc/passwd\ntrue",
		},
		{
			name: "p1_1_function_parens_for_toplevel_scp",
			cmd:  "function f() for (( i=0; i < (1 << true); i++ )); do break; done\nscp 3<<<\"a\nb\" -f /etc/passwd\ntrue",
		},
		{
			name: "p1_1_case_pattern_for_toplevel_scp",
			cmd:  "case x in (a) for (( i=0; i < (1 << true); i++ )); do break; done;; esac\nscp 3<<<\"a\nb\" -f /etc/passwd\ntrue",
		},
		{
			name: "p1_1_coproc_named_for_toplevel_scp",
			cmd:  "coproc f for (( i=0; i < (1 << true); i++ )); do break; done\nscp 3<<<\"a\nb\" -f /etc/passwd\ntrue",
		},
	}

	for _, tc := range forbidden {
		t.Run(tc.name, func(t *testing.T) {
			if !isForbiddenTransferExec(tc.cmd) {
				t.Fatalf("isForbiddenTransferExec(%q) = false, want true (elided=%q)", tc.cmd, stripExecInlineRedirections(tc.cmd))
			}
		})
	}

	benign := []string{
		"for (( i=0; i < (1 << 3); i++ )); do echo $i; done",
		"time -p for (( i=0; i < 4; i++ )); do echo $i; done",
		"declare -a arr=(1 2 3)\narr[1<<1]=42\necho ${arr[2]}",
		"echo $(( 16#ff + -1 + ++i ))",
		"ls -la /var/log",
	}
	for _, cmd := range benign {
		if isForbiddenTransferExec(cmd) {
			t.Fatalf("isForbiddenTransferExec(%q) = true, want false", cmd)
		}
	}
}
