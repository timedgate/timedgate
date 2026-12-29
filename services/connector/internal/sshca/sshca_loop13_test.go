package sshca

import "testing"

func TestLoop13_P0_1_CaseParenPrefixAndInlineRedirectionBoundaries(t *testing.T) {
	forbidden := []struct {
		name string
		cmd  string
	}{
		// `)` POSIX token delimiter in `case x in x)cmd;; esac`
		{"case_paren_sftp_server", `case x in x)sftp-server;; esac`},
		{"case_paren_abs_sftp_server", `case x in x)/usr/lib/openssh/sftp-server;; esac`},
		{"case_paren_internal_sftp", `case x in x)internal-sftp;; esac`},
		{"case_paren_scp_sink", `case x in x)scp -t /tmp/a;; esac`},
		{"case_paren_scp_source", `case x in x)/usr/bin/scp -f /etc/hosts;; esac`},
		{"case_paren_rsync_server", `case x in x)rsync --server . /tmp;; esac`},
		{"case_paren_abs_rsync_server", `case x in x)/usr/bin/rsync --server . /tmp;; esac`},

		// Inline redirections immediately adjacent to command names or flags
		{"sftp_server_redir_fd_dup", `sftp-server<&0`},
		{"sftp_server_redir_stdout", `sftp-server>/dev/null`},
		{"sftp_server_redir_stderr", `sftp-server 2>/dev/null`},
		{"scp_redir_before_flag", `scp<&0 -t /tmp/a`},
		{"scp_redir_after_flag", `scp -t<&0 /tmp/a`},
		{"scp_redir_0fd_before_flag", `scp 0<&0 -t /tmp/a`},
		{"scp_redir_stderr_before_flag", `scp 2>/dev/null -t /tmp/a`},
		{"scp_redir_stdin_file_before_flag", `scp</etc/hosts -t /tmp/a`},
		{"scp_redir_herestring_quoted", `scp<<<'foo bar' -t /tmp/a`},
		{"scp_redir_herestring_semicolon", `scp<<<'a;b' -t /tmp/a`},
		{"scp_quoted_cmd_redir_herestring_semicolon", `s'c'p<<<'a;b' -t /tmp/a`},
		{"scp_ansic_cmd_redir_herestring_semicolon", `s$'\x63'p<<<'a;b' -t /tmp/a`},
		{"scp_redir_amp_devnull", `scp &>/dev/null -t /tmp/a`},
		{"scp_redir_named_fd", `scp {fd}>/dev/null -t /tmp/a`},
		{"rsync_redir_before_server", `rsync<&0 --server . /tmp`},
		{"rsync_redir_after_server", `rsync --server<&0 . /tmp`},
		{"rsync_redir_stderr_before_server", `rsync 2>/dev/null --server . /tmp`},
		{"rsync_redir_stdin_before_server", `rsync</etc/hosts --server . /tmp`},
		{"rsync_redir_herestring_before_server", `rsync<<<'foo bar' --server . /tmp`},
		{"case_paren_and_redir_scp", `case x in x)scp<&0 2>/dev/null -t<&0 /tmp/a;; esac`},
		{"process_subst_sftp_server", `cat <(sftp-server)`},
	}

	for _, tc := range forbidden {
		t.Run(tc.name, func(t *testing.T) {
			if !isForbiddenTransferExec(tc.cmd) {
				t.Fatalf("isForbiddenTransferExec(%q): expected true, got false", tc.cmd)
			}
		})
	}

	benign := []string{
		`scp a.txt host:/tmp > /tmp/log`,
		`rsync -avz src/ dst/ > /tmp/log`,
		`rsync -avz src/ dst/ 2>/dev/null`,
		`ls -la /tmp > /tmp/out 2>&1`,
		`case x in x)ls -la /tmp;; esac`,
		`cat </etc/hosts`,
		`scp -v a.txt host:/tmp<&0`,
	}
	for _, cmd := range benign {
		if isForbiddenTransferExec(cmd) {
			t.Fatalf("isForbiddenTransferExec(%q): unexpected false positive", cmd)
		}
	}
}

func TestLoop13_P0_2_ViewBDollarQuoteControlNULAndSkipQuoteSepAndPerLine(t *testing.T) {
	forbidden := []struct {
		name string
		cmd  string
	}{
		// Control-NUL escapes (\c@, \c`, \c ) while keeping non-NUL \cX (s\cp -> scp) intact!
		{
			name: "decoy_scp_ctrl_at_NUL_semicolon",
			cmd:  "cat <<'EOF'\n'\nEOF\necho \"$'\"; s\\cp'' $'-t\\c@;' /tmp/a",
		},
		{
			name: "decoy_scp_ctrl_backtick_NUL_semicolon",
			cmd:  "cat <<'EOF'\n'\nEOF\necho \"$'\"; s\\cp'' $'-t\\c`;' /tmp/a",
		},
		{
			name: "decoy_scp_ctrl_space_NUL_semicolon",
			cmd:  "cat <<'EOF'\n'\nEOF\necho \"$'\"; s\\cp'' $'-t\\c ;' /tmp/a",
		},
		{
			name: "decoy_rsync_ctrl_at_NUL_semicolon",
			cmd:  "cat <<'EOF'\n'\nEOF\necho \"$'\"; \\rsync'' $'--server\\c@;' . /tmp",
		},
		// Same-line decoy "$'" + \t inside semicolon/quote span (skipQuoteSep!)
		{
			name: "same_line_decoy_scp_tab_semicolon_quote",
			cmd:  "cat <<'EOF'\n'\nEOF\necho \"$'\"; s\\cp''$'\\t-t /tmp/a; # \"'",
		},
		{
			name: "same_line_decoy_rsync_tab_semicolon_quote",
			cmd:  "cat <<'EOF'\n'\nEOF\necho \"$'\"; \\rsync''$'\\t--server . /tmp; # \"'",
		},
		{
			name: "single_line_viewA_blinded_decoy_scp_tab_semicolon_quote",
			cmd:  "echo ${x:-'} ; echo \"$'\"; s\\cp''$'\\t-t /tmp/a; # \"'",
		},
		// Multi-line decoy inside heredoc must NEVER poison subsequent line (per-line View B!)
		{
			name: "heredoc_decoy_cannot_poison_next_line_sftp",
			cmd:  "cat <<'EOF'\n' \"$'\nEOF\ns\\cp''$'\\t-t \"/tmp/a\";'",
		},
		{
			name: "heredoc_decoy_cannot_poison_next_line_rsync",
			cmd:  "cat <<'EOF'\n' \"$'\nEOF\n\\rsync''$'\\t--server \".\";'",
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
		"cat <<'EOF'\n' \"$'\nEOF\necho \"$'\"; \\ls'' $'-la\\c@;' /tmp",
		"cat <<'EOF'\n' \"$'\nEOF\necho \"$'\"; \\rsync'' $'--version\\c@;'",
	}
	for _, cmd := range benign {
		if isForbiddenTransferExec(cmd) {
			t.Fatalf("isForbiddenTransferExec(%q): unexpected false positive", cmd)
		}
	}
}

func TestLoop13_P1_3_CompoundCommandPrefixesInsideCmdSubst(t *testing.T) {
	prefixes := []struct {
		name string
		expr string
	}{
		{"func_parens_brace", `f() { case x in a) echo '"' ;; esac; }`},
		{"func_parens_nospace_brace", `f(){ case x in a) echo '"' ;; esac; }`},
		{"func_spaced_parens_brace", `f ( ) { case x in a) echo '"' ;; esac; }`},
		{"func_parens_direct_case", `f() case x in a) echo '"' ;; esac`},
		{"func_parens_subshell_case", `f() (case x in a) echo '"' ;; esac)`},
		{"function_kw_brace", `function f { case x in a) echo '"' ;; esac; }`},
		{"function_kw_parens_brace", `function f() { case x in a) echo '"' ;; esac; }`},
		{"function_kw_spaced_parens_brace", `function f () { case x in a) echo '"' ;; esac; }`},
		{"function_kw_direct_case", `function f case x in a) echo '"' ;; esac`},
		{"time_dash_p_case", `time -p case x in a) echo '"' ;; esac`},
		{"time_dash_dash_case", `time -- case x in a) echo '"' ;; esac`},
		{"time_dash_p_bang_case", `time -p ! case x in a) echo '"' ;; esac`},
		{"coproc_brace", `coproc { case x in a) echo '"' ;; esac; }`},
		{"coproc_named_brace", `coproc myname { case x in a) echo '"' ;; esac; }`},
		{"coproc_named_case", `coproc myname case x in a) echo '"' ;; esac`},
		{"coproc_direct_case", `coproc case x in a) echo '"' ;; esac`},
		{"coproc_named_subshell_case", `coproc myname (case x in a) echo '"' ;; esac)`},
	}

	for _, tc := range prefixes {
		t.Run(tc.name, func(t *testing.T) {
			cmd := `echo "$(` + tc.expr + `)" ; s$'\x66'tp-server`
			if !isForbiddenTransferExec(cmd) {
				t.Fatalf("isForbiddenTransferExec(%q): expected true, got false", cmd)
			}
		})
	}
}
