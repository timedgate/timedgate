package sshca

import "testing"

func TestLoop18_P0_3_HeredocBodyTrackingForTransferExec(t *testing.T) {
	forbidden := []struct {
		name string
		cmd  string
	}{
		{
			name: "scp_after_heredoc_unbalanced_dquote_multiline_herestring",
			cmd:  "cat <<'EOF' >/dev/null\n\"\nEOF\nscp 3<<<\"a\nb\" -f /etc/passwd",
		},
		{
			name: "scp_after_tab_heredoc_unbalanced_squote_multiline_herestring",
			cmd:  "cat <<-'EOF'\n'\n\tEOF\nscp 3<<<'a\nb' -f /etc/passwd",
		},
		{
			name: "rsync_after_heredoc_unbalanced_dquote_multiline_herestring",
			cmd:  "cat <<'EOF' >/dev/null\n\"\nEOF\nrsync 3<<<\"a\nb\" --server -vlogDtpre.iLsfxCIvu . /etc/passwd",
		},
		{
			name: "rsync_after_tab_heredoc_unbalanced_squote_multiline_herestring",
			cmd:  "cat <<-'EOF'\n'\n\tEOF\nrsync 3<<<'a\nb' --server -vlogDtpre.iLsfxCIvu . /etc/passwd",
		},
		{
			name: "scp_after_multiple_heredocs_fifo",
			cmd:  "cat <<A <<B\n\"\nA\n'\nB\nscp 3<<<\"a\nb\" -t /tmp/drop",
		},
		{
			name: "scp_after_heredoc_backtick_unbalanced",
			cmd:  "cat <<'EOF'\n`\nEOF\nscp 3<<<\"a\nb\" -f /etc/passwd",
		},
		{
			name: "scp_after_heredoc_ps2_continuation",
			cmd:  "cat <<'EOF' \\\n>/dev/null\n\"\nEOF\nscp 3<<<\"a\nb\" -f /etc/passwd",
		},
		{
			name: "scp_after_heredoc_crlf",
			cmd:  "cat <<'EOF' >/dev/null\r\n\"\r\nEOF\r\nscp 3<<<\"a\r\nb\" -f /etc/passwd",
		},
		{
			name: "scp_inside_heredoc_body_verbatim_still_caught",
			cmd:  "bash <<'EOF'\nscp 3<<<\"a\nb\" -f /etc/passwd\nEOF",
		},
		{
			name: "sftp_server_after_heredoc_unbalanced_dquote",
			cmd:  "cat <<'EOF'\n\"\nEOF\n/usr/lib/openssh/sftp-server",
		},
		{
			name: "scp_after_arithmetic_shift_decoy",
			cmd:  "x=$(( 1 << EOF ))\nscp 3<<<\"a\nb\" -f /etc/passwd\nEOF",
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
			name: "benign_heredoc_unbalanced_quote_then_echo",
			cmd:  "cat <<'EOF'\nhello \"world\nEOF\necho done",
		},
		{
			name: "benign_tab_heredoc_config",
			cmd:  "cat <<-'EOF'\n\tkey: 'value\n\tEOF\nsystemctl status sshd",
		},
		{
			name: "benign_scp_help_flag",
			cmd:  "cat <<'EOF'\n\"\nEOF\nscp -h",
		},
		{
			name: "benign_rsync_version",
			cmd:  "cat <<'EOF'\n'\nEOF\nrsync --version",
		},
		{
			name: "benign_arithmetic_shift",
			cmd:  "x=$(( 1 << 4 ))\necho $x",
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
