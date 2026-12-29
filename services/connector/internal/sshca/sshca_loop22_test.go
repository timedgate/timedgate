package sshca

import (
	"strings"
	"testing"
	"time"
)

func TestLoop22_ExecTransferHardening(t *testing.T) {
	forbidden := []struct {
		name string
		cmd  string
	}{
		// P0-1: Embedded command substitutions inside elided redirection targets & {var[sub]}> prefixes
		{
			name: "p0_1_herestring_cmdsubst_scp",
			cmd:  `true 3<<<$(scp 3<<<"x;y" -f /etc/passwd)`,
		},
		{
			name: "p0_1_herestring_double_quoted_cmdsubst_scp",
			cmd:  `true 3<<<"$(scp 3<<<"x;y" -f /etc/passwd)"`,
		},
		{
			name: "p0_1_herestring_backtick_scp",
			cmd:  "true 3<<<`scp 3<<<\"x;y\" -f /etc/passwd`",
		},
		{
			name: "p0_1_herestring_double_quoted_backtick_scp",
			cmd:  "true 3<<<\"`scp 3<<<\\\"x;y\\\" -f /etc/passwd`\"",
		},
		{
			name: "p0_1_herestring_param_subst_cmdsubst_scp",
			cmd:  `true 3<<<${x:-$(scp 3<<<"x;y" -f /etc/passwd)}`,
		},
		{
			name: "p0_1_fdvar_subscript_cmdsubst_scp",
			cmd:  `true {a[$(scp 3<<<"x;y" -f /etc/passwd)]}>/dev/null`,
		},
		{
			name: "p0_1_fdvar_subscript_cmdsubst_rsync",
			cmd:  `true {a[$(rsync 3<<<"x;y" --server .)]}>/dev/null`,
		},
		{
			name: "p0_1_herestring_cmdsubst_rsync",
			cmd:  `true 3<<<$(rsync 3<<<"x;y" --server .)`,
		},
		{
			name: "p0_1_nested_herestring_cmdsubst_scp",
			cmd:  `true 3<<<$(true 3<<<$(scp 3<<<"x;y" -f /etc/passwd))`,
		},

		// P0-2: Companion double-quoted script unwrapping/elision
		{
			name: "p0_2_bash_c_double_quoted_scp",
			cmd:  `bash -c "scp 3<<<'x;y' -f /etc/passwd"`,
		},
		{
			name: "p0_2_bash_c_with_var_double_quoted_scp",
			cmd:  `bash -c "echo $USER; scp 3<<<'x;y' -f /etc/passwd"`,
		},
		{
			name: "p0_2_bash_c_escaped_double_quoted_scp",
			cmd:  `bash -c "scp 3<<<\"x;y\" -f /etc/passwd"`,
		},
		{
			name: "p0_2_sh_c_double_quoted_scp",
			cmd:  `sh -c "scp 2>'x;y' -f /etc/passwd"`,
		},
		{
			name: "p0_2_eval_double_quoted_scp",
			cmd:  `eval "scp 3<<<'x;y' -f /etc/passwd"`,
		},
		{
			name: "p0_2_bash_c_double_quoted_rsync",
			cmd:  `bash -c "rsync 3<<<'x;y' --server ."`,
		},
		{
			name: "p0_2_bash_c_dollar_double_quoted_scp",
			cmd:  `bash -c $"scp 3<<<\"x;y\" -f /etc/passwd"`,
		},
		{
			name: "p0_2_loop21_fix2_preserved_outer_expansion",
			cmd:  `echo "$'$(scp 2>"x\"y;z" -f /etc/passwd)'"`,
		},

		// P0-3: Companion non-heredoc redirection elision inside (( ... )) and ident[...]=
		{
			name: "p0_3_arith_scp_lt_dot",
			cmd:  `((scp<. -f /etc/passwd))`,
		},
		{
			name: "p0_3_arith_rsync_lt_dot",
			cmd:  `((rsync<. --server))`,
		},
		{
			name: "p0_3_sh_c_single_quoted_arith_scp",
			cmd:  `sh -c '((scp<. -f /etc/passwd))'`,
		},
		{
			name: "p0_3_array_subscript_assign_scp",
			cmd:  `a[1|scp<. -f /etc/passwd&&x]=0`,
		},
		{
			name: "p0_3_array_subscript_assign_rsync",
			cmd:  `a[1|rsync<. --server&&x]=0`,
		},
		{
			name: "p0_3_arith_scp_gt_dot",
			cmd:  `((scp>. -f /etc/passwd))`,
		},
		{
			name: "p0_3_arith_scp_herestring",
			cmd:  `((scp<<<x -f /etc/passwd))`,
		},
		{
			name: "p0_3_for_bitshift_decoy_no_fake_heredoc_then_scp",
			cmd:  "for (( i=0; i < (1 << true); i++ )); do break; done\nscp 3<<<\"a\nb\" -f /etc/passwd\ntrue",
		},
		{
			name: "p0_3_array_bitshift_decoy_no_fake_heredoc_then_scp",
			cmd:  "a[1<<true ]=0\nscp 3<<<\"a\nb\" -f /etc/passwd\ntrue",
		},
	}

	for _, tc := range forbidden {
		t.Run(tc.name, func(t *testing.T) {
			if !isForbiddenTransferExec(tc.cmd) {
				t.Fatalf("isForbiddenTransferExec(%q) = false, want true (elided=%q)", tc.cmd, stripExecInlineRedirections(tc.cmd))
			}
		})
	}

	t.Run("suppressHeredocs_preserves_shift_and_comparisons", func(t *testing.T) {
		benignExprs := []string{
			`for (( i=0; i < (1 << true); i++ )); do break; done`,
			`(( 1 << true ))`,
			`(( i <= 10 ))`,
			`(( i >= 0 ))`,
			`a[1<<true ]=0`,
		}
		for _, expr := range benignExprs {
			if got := stripExecInlineRedirections(expr); got != expr {
				t.Fatalf("primary stripExecInlineRedirections(%q) = %q, want untouched %q", expr, got, expr)
			}
			if isForbiddenTransferExec(expr) {
				t.Fatalf("isForbiddenTransferExec(%q) = true, want false", expr)
			}
		}
		// Even in companion in-place mode, `<<` bitshifts must never create fake heredocs.
		shiftOnly := []string{
			`(( 1 << true ))`,
			`a[1<<true ]=0`,
		}
		for _, expr := range shiftOnly {
			if got := stripExecInlineRedirectionsInPlace(expr); got != expr {
				t.Fatalf("stripExecInlineRedirectionsInPlace(%q) = %q, want untouched %q (no fake heredoc)", expr, got, expr)
			}
		}
	})

	benign := []string{
		`echo "a > b"`,
		`bash -c "ls -la > /tmp/log"`,
		`for (( i=0; i < (1 << true); i++ )); do break; done`,
		`(( i < 10 ))`,
		`(( i <= 10 ))`,
		`(( i >= 0 ))`,
		`a[1<<true ]=0`,
		`true 3<<<$(echo hello)`,
		`scp local.txt user@host:/tmp/`,
		`rsync -av ./src/ ./dst/`,
	}
	for _, cmd := range benign {
		if isForbiddenTransferExec(cmd) {
			t.Fatalf("benign isForbiddenTransferExec(%q) = true, want false", cmd)
		}
	}

	// Adversarial deeply nested double-quote / arith stress test must stay fast (linear).
	adv := strings.Repeat(`echo "$(`, 20) + `a < b` + strings.Repeat(`)"`, 20)
	nestedQuotes := `bash -c "` + strings.Repeat(`\"`, 64) + `a < b` + strings.Repeat(`\"`, 64) + `"`
	nestedArith := strings.Repeat(`((`, 32) + `a < b` + strings.Repeat(`))`, 32)
	for _, in := range []string{adv, nestedQuotes, nestedArith} {
		start := time.Now()
		_ = stripExecInlineRedirections(in)
		if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
			t.Fatalf("stripExecInlineRedirections took %v on adversarial input (len=%d)", elapsed, len(in))
		}
	}
}
