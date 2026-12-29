package sshca

import "testing"

func TestLoop19_ExecTransferHardening(t *testing.T) {
	t.Run("unit_unquoteExecHeredocDelim", func(t *testing.T) {
		tests := []struct {
			word string
			want string
		}{
			{`$'EOF'`, "EOF"},
			{`$"EOF"`, "EOF"},
			{`$'a b'`, "a b"},
			{`$'E\x4fF'`, "EOF"},
			{`$'E\'F'`, "E'F"},
			{`$'A\x00B'C`, "AC"},
			{`$"E\"F"`, `E"F`},
			{`$EOF`, "$EOF"},
			{`$''`, ""},
			{`$""`, ""},
		}
		for _, tc := range tests {
			if got := unquoteExecHeredocDelim(tc.word); got != tc.want {
				t.Errorf("unquoteExecHeredocDelim(%q) = %q, want %q", tc.word, got, tc.want)
			}
		}
	})

	t.Run("unit_scanExecArithDoubleParen_rejects_unbalanced", func(t *testing.T) {
		if _, ok := scanExecArithDoubleParen("((a); (b))", 0, false); ok {
			t.Fatalf("expected ((a); (b)) to be rejected (allowSemicolons=false)")
		}
		if _, ok := scanExecArithDoubleParen("((a); (b))", 0, true); ok {
			t.Fatalf("expected ((a); (b)) to be rejected (allowSemicolons=true)")
		}
	})

	forbidden := []struct {
		name string
		cmd  string
	}{
		// P0-2: $'...' and $"..." heredoc delimiters
		{
			name: "p0_2_ansic_eof_heredoc_then_scp",
			cmd:  "cat <<$'EOF' >/dev/null\n\"\nEOF\nscp 3<<<\"a\nb\" -f /etc/passwd",
		},
		{
			name: "p0_2_locale_eof_heredoc_then_scp",
			cmd:  "cat <<$\"EOF\" >/dev/null\n\"\nEOF\nscp 3<<<\"a\nb\" -f /etc/passwd",
		},
		{
			name: "p0_2_ansic_space_delim_then_scp",
			cmd:  "cat <<$'a b' >/dev/null\n'\na b\nscp 3<<<\"a\nb\" -f /etc/passwd",
		},
		{
			name: "p0_2_ansic_hex_escape_delim_then_rsync",
			cmd:  "cat <<$'E\\x4fF' >/dev/null\n\"\nEOF\nrsync 3<<<\"a\nb\" --server -vlogDtpre.iLsfxCIvu . /etc/passwd",
		},

		// P0-3: C-style for (( ...; ...; ... )), multiline $(( ... )), 2-level nested heredocs
		{
			name: "p0_3_c_style_for_bitshift_decoy_then_scp",
			cmd:  "for (( i=0; i < (1 << true); i++ )); do break; done\nscp 3<<<\"a\nb\" -f /etc/passwd\ntrue",
		},
		{
			name: "p0_3_c_style_for_no_space_bitshift_decoy_then_scp",
			cmd:  "for((i=0; i < (1 << true); i++)); do break; done\nscp 3<<<\"a\nb\" -f /etc/passwd\ntrue",
		},
		{
			name: "p0_3_multiline_dollar_arith_bitshift_decoy_then_scp",
			cmd:  "x=$((\n1 << true\n))\nscp 3<<<\"a\nb\" -f /etc/passwd\ntrue",
		},
		{
			name: "p0_3_multiline_arith_cmd_bitshift_decoy_then_scp",
			cmd:  "((\n1 << true\n))\nscp 3<<<\"a\nb\" -f /etc/passwd\ntrue",
		},
		{
			name: "p0_3_two_level_nested_heredoc_scp",
			cmd:  "bash <<'A'\nbash <<'B'\nscp 3<<<\"a\nb\" -f /etc/passwd\nB\nA",
		},
		{
			name: "p0_3_three_level_nested_heredoc_rsync",
			cmd:  "bash <<'A'\nbash <<'B'\nbash <<'C'\nrsync 3<<<\"a\nb\" --server -vlogDtpre.iLsfxCIvu . /etc/passwd\nC\nB\nA",
		},

		// P0-5: Heredoc inside $(...) redirection target
		{
			name: "p0_5_scp_cmdsubst_heredoc_close_paren",
			cmd:  "scp 2>$(cat <<'EOF' >/dev/null\n)\nEOF\necho /dev/null) -f /etc/passwd",
		},
		{
			name: "p0_5_scp_cmdsubst_heredoc_unbalanced_dquote",
			cmd:  "scp 2>$(cat <<'EOF' >/dev/null\n\"\nEOF\necho /dev/null) -f /etc/passwd",
		},
		{
			name: "p0_5_scp_cmdsubst_ansic_heredoc_close_paren",
			cmd:  "scp 2>$(cat <<$'EOF' >/dev/null\n)\nEOF\necho /dev/null) -f /etc/passwd",
		},
		{
			name: "p0_5_rsync_cmdsubst_tab_heredoc_close_paren",
			cmd:  "rsync 2>$(cat <<-'EOF' >/dev/null\n)\n\tEOF\necho /dev/null) --server -vlogDtpre.iLsfxCIvu . /etc/passwd",
		},
	}

	for _, tc := range forbidden {
		t.Run(tc.name, func(t *testing.T) {
			if !isForbiddenTransferExec(tc.cmd) {
				t.Fatalf("isForbiddenTransferExec(%q) = false, want true (elided=%q)", tc.cmd, stripExecInlineRedirections(tc.cmd))
			}
		})
	}

	benign := []struct {
		name string
		cmd  string
	}{
		{
			name: "benign_for_arith_loop",
			cmd:  "for (( i=0; i < (1 << 4); i++ )); do echo $i; done",
		},
		{
			name: "benign_multiline_arith",
			cmd:  "x=$((\n1 << 3\n))\necho $x",
		},
		{
			name: "benign_ansic_heredoc_then_scp_help",
			cmd:  "cat <<$'EOF'\n\"\nEOF\nscp -h",
		},
		{
			name: "benign_locale_heredoc_then_rsync_version",
			cmd:  "cat <<$\"EOF\"\n'\nEOF\nrsync --version",
		},
		{
			name: "benign_cmdsubst_heredoc_with_echo",
			cmd:  "echo 2>$(cat <<'EOF' >/dev/null\n)\nEOF\necho /dev/null) done",
		},
	}

	for _, tc := range benign {
		t.Run(tc.name, func(t *testing.T) {
			if isForbiddenTransferExec(tc.cmd) {
				t.Fatalf("isForbiddenTransferExec(%q) = true, want false", tc.cmd)
			}
		})
	}
}
