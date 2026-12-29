package sshca

import "testing"

func TestLoop11_P1_1_ViewBPOSIXBacktickUnescaping(t *testing.T) {
	// Exact Loop 11 P1-1 Repro:
	// Heredoc with unclosed `'` blinds View A; View B must unescape POSIX backticks so
	// `$'\\x73\\x66\\x74\\x70'-server` decodes to `sftp-server`.
	forbidden := []struct {
		name string
		cmd  string
	}{
		{
			name: "heredoc_backtick_sftp_server",
			cmd:  "cat <<EOF\n'\nEOF\necho `$'\\\\x73\\\\x66\\\\x74\\\\x70'-server`",
		},
		{
			name: "heredoc_backtick_multiline_cont_sftp_server",
			cmd:  "cat <<EOF\n'\nEOF\necho `$'\\\\x73\\\\x66\\\\x74\\\\x70'-\\\nserver`\n",
		},
		{
			name: "heredoc_backtick_even_bs_cont_sftp_server",
			cmd:  "cat <<EOF\n'\nEOF\necho `$'\\\\x73\\\\x66\\\\x74\\\\x70'-\\\\\nserver`\n",
		},
		{
			name: "heredoc_backtick_split_dollar_quote_sftp_server",
			cmd:  "cat <<EOF\n'\nEOF\necho `$\\\\\n'\\\\x73\\\\x66\\\\x74\\\\x70'-server`\n",
		},
		{
			name: "heredoc_nested_backtick_sftp_server",
			cmd:  "cat <<EOF\n'\nEOF\necho `echo \\`$'\\\\\\\\x73\\\\\\\\x66\\\\\\\\x74\\\\\\\\x70'-server\\``",
		},
		{
			name: "heredoc_backtick_scp_t",
			cmd:  "cat <<EOF\n'\nEOF\necho `$'\\\\x73\\\\x63\\\\x70' -t /tmp`",
		},
	}
	for _, tc := range forbidden {
		t.Run(tc.name, func(t *testing.T) {
			if !isForbiddenTransferExec(tc.cmd) {
				t.Fatalf("isForbiddenTransferExec(%q): expected true, got false", tc.cmd)
			}
		})
	}

	// Benign commands must remain clean (zero false positives).
	benign := []string{
		"echo `ls`",
		"cat <<EOF\n'\nEOF\necho `$'\\\\x6c\\\\x73' -la /tmp`",
		"cat <<EOF\n'\nEOF\necho `$'\\\\x6c\\\\x73' -la \\\n/tmp`",
		"curl -fsSL https://example.com/app.tar.gz | sha256sum",
		"ls -la ~/.ssh/authorized_keys",
	}
	for _, cmd := range benign {
		if isForbiddenTransferExec(cmd) {
			t.Fatalf("isForbiddenTransferExec(%q): unexpected false positive", cmd)
		}
	}
}

func TestLoop11_P1_2_ViewBSkipSepSpansExpandedDelimiters(t *testing.T) {
	forbidden := []struct {
		name string
		cmd  string
	}{
		{
			name: "env_assign_decoy_rsync",
			cmd:  "cat <<EOF\n\"\nEOF\nA=\"$'\" \\r''$'\\x73'ync --server .",
		},
		{
			name: "cmdsubst_decoy_sftp_server",
			cmd:  "cat <<EOF\n\"\nEOF\necho \"$'\"$(\\s''$'\\x66'tp-server)",
		},
		{
			name: "tab_brace_decoy_rsync",
			cmd:  "cat <<EOF\n\"\nEOF\necho \"$'\"\t{ \\r''$'\\x73'ync --server .; }",
		},
		{
			name: "procsubst_decoy_scp_f",
			cmd:  "cat <<EOF\n\"\nEOF\necho \"$'\"<(\\s''$'\\x63'p -f /etc/hosts)",
		},
		{
			name: "combined_heredoc_backtick_env_decoy_rsync",
			cmd:  "cat <<EOF\n'\nEOF\necho `A=\"$'\" \\\\r''$'\\\\x73'ync --server .`",
		},
		{
			name: "genuine_dollar_quote_with_semicolon",
			cmd:  "cat <<EOF\n'\nEOF\necho $'ok;\\x73\\x66\\x74\\x70-server'",
		},
		{
			name: "genuine_dollar_quote_with_space",
			cmd:  "cat <<EOF\n'\nEOF\necho $'\\x72\\x73ync --server .'",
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
		"cat <<EOF\n\"\nEOF\nA=\"$'\" \\l''$'\\x73' -la /tmp",
		"cat <<EOF\n\"\nEOF\necho \"$'\"$(\\l''$'\\x73' /tmp)",
	}
	for _, cmd := range benign {
		if isForbiddenTransferExec(cmd) {
			t.Fatalf("isForbiddenTransferExec(%q): unexpected false positive", cmd)
		}
	}
}
