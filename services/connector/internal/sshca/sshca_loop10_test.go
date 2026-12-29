package sshca

import (
	"strings"
	"testing"
)

func TestLoop10_P1_1_SinglePassViewABacktickAndViewBBacktickContinuation(t *testing.T) {
	// Exact Loop 10 P1-1 Repro 1:
	// Backtick with `\$'\\\\'` and `$\\`+`\n`+`'\x73\x66\x74\x70'-server`.
	// View A must call unescapeExecPOSIXBacktick strictly once per level.
	repro1 := "echo `echo \\$'\\\\\\\\' ; $\\\\\n'\\x73\\x66\\x74\\x70'-server`"

	t.Run("Repro1_ViewA_direct", func(t *testing.T) {
		got := lexExecShellViewA(repro1)
		if !strings.Contains(got, "sftp-server") {
			t.Fatalf("lexExecShellViewA(%q) = %q, want substring `sftp-server`", repro1, got)
		}
	})
	t.Run("Repro1_isForbiddenTransferExec", func(t *testing.T) {
		if !isForbiddenTransferExec(repro1) {
			t.Fatalf("isForbiddenTransferExec(%q): expected true, got false", repro1)
		}
	})

	// Exact Loop 10 P1-1 Repro 2:
	// Heredoc with unclosed `'` blinds View A; View B must collapse backtick-escaped `\\`+`\n` continuation.
	repro2 := "cat <<EOF\n'\nEOF\necho `s\\\\\nftp-server`"
	t.Run("Repro2_isForbiddenTransferExec_heredoc_backtick_even_bs_cont", func(t *testing.T) {
		if !isForbiddenTransferExec(repro2) {
			t.Fatalf("isForbiddenTransferExec(%q): expected true, got false", repro2)
		}
	})

	// Bonus: heredoc blinds View A + backtick with `\$'\\\\'` and `$\\`+`\n`+`'\x73\x66\x74\x70'-server`.
	repro2b := "cat <<EOF\n'\nEOF\n" + repro1
	t.Run("Repro2b_isForbiddenTransferExec_heredoc_backtick_split_dollar_quote", func(t *testing.T) {
		if !isForbiddenTransferExec(repro2b) {
			t.Fatalf("isForbiddenTransferExec(%q): expected true, got false", repro2b)
		}
	})

	// Benign non-false-positive checks.
	benign := []string{
		"echo `echo \\$'\\\\\\\\' ; $\\\\\n'\\x6c\\x73' -la /tmp`",
		"cat <<EOF\n'\nEOF\necho `l\\\\\ns -la /tmp`",
	}
	for _, cmd := range benign {
		if isForbiddenTransferExec(cmd) {
			t.Fatalf("isForbiddenTransferExec(%q): unexpected false positive", cmd)
		}
	}
}

func TestLoop10_P1_2_ViewBSeparatorSafeDollarQuoteDecode(t *testing.T) {
	// Exact Loop 10 P1-2 Repro:
	// Heredoc with unclosed `'` blinds View A; decoy `"$'"` spans `;` up to plain `''` (backedUp=false),
	// followed by `$'\x73'`. View B must run skipSepSpans=true so `\r` is never corrupted into CR!
	repro := "cat <<EOF\n'\nEOF\necho \"$'\" ; \\r''$'\\x73'ync --server ."
	if !isForbiddenTransferExec(repro) {
		t.Fatalf("isForbiddenTransferExec(%q): expected true, got false", repro)
	}

	// Genuine `$'...'` containing `;` must still be caught via skipSepSpans=false.
	genuine := "cat <<EOF\n'\nEOF\necho $'ok;\\x73\\x66\\x74\\x70-server'"
	if !isForbiddenTransferExec(genuine) {
		t.Fatalf("isForbiddenTransferExec(%q): expected true, got false", genuine)
	}

	// Benign non-false-positive check.
	if isForbiddenTransferExec("cat <<EOF\n'\nEOF\necho \"$'\" ; \\l''$'\\x73' -la /tmp") {
		t.Fatal("benign P1-2 command: unexpected false positive")
	}
}
