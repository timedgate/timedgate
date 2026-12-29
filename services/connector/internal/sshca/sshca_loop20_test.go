package sshca

import (
	"fmt"
	"strings"
	"testing"
)

func TestLoop20_ExecTransferHardening(t *testing.T) {
	t.Run("unit_precededByExecForKeyword_tightened", func(t *testing.T) {
		if !precededByExecForKeyword("for ((i=0; i<1; i++))", 4) {
			t.Fatal("expected start-of-line for (( to match")
		}
		if !precededByExecForKeyword("true; for ((i=0; i<1; i++))", 10) {
			t.Fatal("expected ; for (( to match")
		}
		if !precededByExecForKeyword("for \\\n((i=0; i<1; i++))", 6) {
			t.Fatal("expected escaped newline continuation for \\\\\\n(( to match")
		}
		if precededByExecForKeyword("echo for\n(( true; scp 2>&1 -f /etc/passwd ))", 9) {
			t.Fatal("expected echo for\\n(( NOT to match")
		}
		if precededByExecForKeyword("echo for (( true; scp 2>&1 -f /etc/passwd ))", 9) {
			t.Fatal("expected echo for (( NOT to match")
		}
	})

	t.Run("unit_scanExecArithDoubleParen_rejects_non_arith_redirs", func(t *testing.T) {
		rejected := []string{
			"(( scp 2>&1 -f /etc/passwd ))",
			"(( scp 2>/dev/null -f /etc/passwd ))",
			"(( scp 2> /dev/null -f /etc/passwd ))",
			"(( scp <&0 -f /etc/passwd ))",
			"(( scp >|/tmp/x -f /etc/passwd ))",
			"(( scp 3<<<x -f /etc/passwd ))",
			"(( scp &>/dev/null -f /etc/passwd ))",
		}
		for _, s := range rejected {
			if _, ok := scanExecArithDoubleParen(s, 0, false); ok {
				t.Fatalf("scanExecArithDoubleParen(%q) = true, want false", s)
			}
		}
	})

	var flat17 strings.Builder
	for i := 1; i <= 17; i++ {
		fmt.Fprintf(&flat17, ": $(<<E%d)\n", i)
	}
	flat17Scp := flat17.String() + "scp 3<<<\"a\nb\" -f /etc/passwd"
	flat17Rsync := flat17.String() + "rsync 3<<<\"a\nb\" --server -vlogDtpre.iLsfxCIvu . /etc/passwd"

	forbidden := []struct {
		name string
		cmd  string
	}{
		// P0-2: Scoped heredocs in $(...), <(...), >(...)
		{
			name: "p0_2a_nested_cmdsubst_heredoc_scp",
			cmd:  "scp 2>$( : $(<<EOF)\necho /dev/null) -f /etc/passwd",
		},
		{
			name: "p0_2a_nested_procsubst_heredoc_rsync",
			cmd:  "rsync 2>$( : <(cat <<EOF)\necho /dev/null) --server -vlogDtpre.iLsfxCIvu . /etc/passwd",
		},
		{
			name: "p0_2c_17_flat_cmdsubst_heredocs_scp",
			cmd:  flat17Scp,
		},
		{
			name: "p0_2c_17_flat_cmdsubst_heredocs_rsync",
			cmd:  flat17Rsync,
		},

		// P0-3: Full $(( ... )) arithmetic handling across scanners
		{
			name: "p0_3_shellword_arith_bitshift_multiline_scp",
			cmd:  "scp 3<<<$((1 << true\n)) -f /etc/passwd",
		},
		{
			name: "p0_3_shellword_arith_pipe_scp",
			cmd:  "scp 3<<<$((1|1)) -f /etc/passwd",
		},
		{
			name: "p0_3_doublequoted_arith_bitshift_multiline_scp",
			cmd:  "scp 3<<<\"$((1 << true\n))\" -f /etc/passwd",
		},
		{
			name: "p0_3_paramexp_arith_bitshift_multiline_scp",
			cmd:  "scp 3<<<${x:-$((1 << true\n))} -f /etc/passwd",
		},
		{
			name: "p0_3_bracketsubscript_arith_bitshift_multiline_scp",
			cmd:  "scp {a[$((1 << true\n))]}>/dev/null -f /etc/passwd",
		},
		{
			name: "p0_3_cmdsubst_nested_arith_bitshift_scp",
			cmd:  "scp 2>$( : $(( $((1)) +\n1 << true ))\necho /dev/null) -f /etc/passwd",
		},
		{
			name: "p0_3_cmdsubst_for_arith_nested_arith_scp",
			cmd:  "scp 2>$( for (( i=$((1)); i < (1 << true); i++ )); do break; done\necho /dev/null) -f /etc/passwd",
		},
		{
			name: "p0_3_cmdsubst_for_arith_nested_cmdsubst_rsync",
			cmd:  "rsync 2>$( for (( i=$(true); i < (1 << true); i++ )); do break; done\necho /dev/null) --server -vlogDtpre.iLsfxCIvu . /etc/passwd",
		},
		{
			name: "p0_3_top_level_nested_arith_decoy_then_scp",
			cmd:  "x=$(( $((1)) +\n1 << true ))\nscp 3<<<\"a\nb\" -f /etc/passwd\ntrue",
		},
		{
			name: "p0_3_top_level_for_arith_nested_cmdsubst_then_scp",
			cmd:  "for (( i=$(true); i < (1 << true); i++ )); do break; done\nscp 3<<<\"a\nb\" -f /etc/passwd\ntrue",
		},
		{
			name: "p0_3_hostile_scp_inside_top_level_arith_cmdsubst",
			cmd:  "x=$(( $(scp 2>/dev/null -f /etc/passwd) + 1 ))",
		},

		// P0-4: Legacy $[ ... ] arithmetic & array subscript ident[...]
		{
			name: "p0_4_legacy_bracket_single_line_scp",
			cmd:  "scp 3<<<$[1|1] -f /etc/passwd",
		},
		{
			name: "p0_4_legacy_bracket_single_line_rsync",
			cmd:  "rsync 3<<<$[1|1] --server -vlogDtpre.iLsfxCIvu . /etc/passwd",
		},
		{
			name: "p0_4_legacy_bracket_multiline_scp",
			cmd:  "scp 3<<<$[\n1\n] -f /etc/passwd",
		},
		{
			name: "p0_4_legacy_bracket_multiline_rsync",
			cmd:  "rsync 3<<<$[\n1\n] --server -vlogDtpre.iLsfxCIvu . /etc/passwd",
		},
		{
			name: "p0_4_legacy_bracket_bitshift_in_cmdsubst_scp",
			cmd:  "scp 2>$( x=$[1<<true ]\necho /dev/null) -f /etc/passwd",
		},
		{
			name: "p0_4_legacy_bracket_bitshift_top_level_scp",
			cmd:  "x=$[1<<true ]\nscp 3<<<\"a\nb\" -f /etc/passwd\ntrue",
		},
		{
			name: "p0_4_array_subscript_bitshift_in_cmdsubst_scp",
			cmd:  "scp 2>$( a[1<<true ]=0\necho /dev/null) -f /etc/passwd",
		},
		{
			name: "p0_4_array_subscript_bitshift_top_level_rsync",
			cmd:  "a[1<<true ]=0\nrsync 3<<<\"a\nb\" --server -vlogDtpre.iLsfxCIvu . /etc/passwd\ntrue",
		},
		{
			name: "p0_4_non_assignment_bracket_not_bypassed",
			cmd:  "echo foo[1 | scp 2>/dev/null -f /etc/passwd ]",
		},

		// P1-1: Non-arithmetic redirections inside (( ... )) & tightened for keyword
		{
			name: "p1_1_double_paren_scp_2_gt_amp_1",
			cmd:  "(( scp 2>&1 -f /etc/passwd ))",
		},
		{
			name: "p1_1_double_paren_scp_2_gt_dev_null",
			cmd:  "(( scp 2>/dev/null -f /etc/passwd ))",
		},
		{
			name: "p1_1_double_paren_rsync_2_gt_amp_1",
			cmd:  "(( rsync 2>&1 --server -vlogDtpre.iLsfxCIvu . /etc/passwd ))",
		},
		{
			name: "p1_1_double_paren_rsync_2_gt_dev_null",
			cmd:  "(( rsync 2>/dev/null --server -vlogDtpre.iLsfxCIvu . /etc/passwd ))",
		},
		{
			name: "p1_1_echo_for_newline_double_paren_scp",
			cmd:  "echo for\n(( true; scp 2>&1 -f /etc/passwd ))",
		},
		{
			name: "p1_1_echo_for_same_line_double_paren_scp",
			cmd:  "echo for (( true; scp 2>&1 -f /etc/passwd ))",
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
			name: "benign_nested_arith",
			cmd:  "x=$(( $((1)) + (1 << 3) ))\necho $x",
		},
		{
			name: "benign_for_arith_with_cmdsubst",
			cmd:  "for (( i=$(echo 0); i < (1 << 4); i++ )); do echo $i; done",
		},
		{
			name: "benign_legacy_bracket_arith",
			cmd:  "x=$[1|2]\necho $x",
		},
		{
			name: "benign_array_subscript",
			cmd:  "a[1<<2]=42\necho ${a[4]}",
		},
		{
			name: "benign_double_paren_arith",
			cmd:  "(( 1 < 2 && 4 > 1 )) && echo ok",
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
