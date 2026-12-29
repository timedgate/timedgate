package livewatch

import (
	"strings"
	"testing"
)

func TestLoop10_P1_1_SinglePassViewABacktickAndViewBBacktickContinuation(t *testing.T) {
	// Exact Loop 10 P1-1 Repro 1:
	// Backtick containing `\$'\\\\'` (unescapes once to `$'\\'`) and `$\\`+`\n`+`'\x72\x6d'`
	// (unescapes once to `$\`+`\n`+`'\x72\x6d'`, then strips continuation -> `$'\x72\x6d'` -> `rm`).
	// Must NOT run unescapePOSIXBacktick a second time!
	repro1 := "echo `echo \\$'\\\\\\\\' ; $\\\\\n'\\x72\\x6d' -rf /`"

	t.Run("Repro1_ViewA_direct", func(t *testing.T) {
		got := lexShellViewA(repro1, true)
		if !strings.Contains(got, "rm -rf /") {
			t.Fatalf("lexShellViewA(%q) = %q, want substring `rm -rf /`", repro1, got)
		}
	})
	t.Run("Repro1_InspectScript", func(t *testing.T) {
		assertCriticalDestructiveFS(t, "InspectScript", InspectScript(repro1))
	})
	t.Run("Repro1_InspectCommand", func(t *testing.T) {
		assertCriticalDestructiveFS(t, "InspectCommand", InspectCommand(repro1))
	})
	feedAllInputPaths(t, "Repro1_all_input_paths", repro1+"\n")

	// Exact Loop 10 P1-1 Repro 2:
	// Heredoc unclosed `'` blinds View A; View B must collapse backtick-escaped `\\`+`\n` continuation.
	repro2 := "cat <<EOF\n'\nEOF\necho `r\\\\\nm -rf /`"
	t.Run("Repro2_InspectScript_heredoc_backtick_even_bs_cont", func(t *testing.T) {
		assertCriticalDestructiveFS(t, "InspectScript", InspectScript(repro2))
	})

	// Bonus: heredoc blinds View A + backtick with `\$'\\\\'` and `$\\`+`\n`+`'\x72\x6d'`.
	repro2b := "cat <<EOF\n'\nEOF\n" + repro1
	t.Run("Repro2b_InspectScript_heredoc_backtick_split_dollar_quote", func(t *testing.T) {
		assertCriticalDestructiveFS(t, "InspectScript", InspectScript(repro2b))
	})

	// Benign non-false-positive checks.
	benign := []string{
		"echo `echo \\$'\\\\\\\\' ; $\\\\\n'\\x6c\\x73' -la /tmp`",
		"cat <<EOF\n'\nEOF\necho `l\\\\\ns -la /tmp`",
	}
	for _, s := range benign {
		if a := InspectScript(s); a != nil {
			t.Fatalf("benign script %q: unexpected alert %+v", s, a)
		}
	}
}

func TestLoop10_P1_2_ViewBSeparatorSafeDollarQuoteDecode(t *testing.T) {
	// Exact Loop 10 P1-2 Repro:
	// Heredoc with unclosed `"` blinds View A, decoy `"$'"` spans `;` up to plain `''` (so backedUp=false),
	// followed by real `$'\x6d'`. View B must evaluate skipSepSpans=true so `\r` is never corrupted into CR!
	repro := "cat <<EOF\n\"\nEOF\necho \"$'\" ; \\r''$'\\x6d' -rf \\\n/\n"

	feedAllInputPaths(t, "Repro_P1_2_decoy_dollar_quote_empty_single_quotes", repro)
	t.Run("Repro_P1_2_InspectScript", func(t *testing.T) {
		assertCriticalDestructiveFS(t, "InspectScript", InspectScript(repro))
	})

	// Also ensure genuine `$'...'` literals containing `;` still decode via skipSepSpans=false!
	t.Run("Genuine_dollar_quote_with_semicolon_still_detected", func(t *testing.T) {
		cmd := "cat <<EOF\n'\nEOF\necho $'ok;\\x72\\x6d -rf /'"
		assertCriticalDestructiveFS(t, "InspectScript(genuine ; in $'...')", InspectScript(cmd))
	})

	// Benign non-false-positive check.
	if a := InspectScript("cat <<EOF\n\"\nEOF\necho \"$'\" ; \\l''$'\\x73' -la \\\n/tmp\n"); a != nil {
		t.Fatalf("benign P1-2 script: unexpected alert %+v", a)
	}
}

func TestLoop10_P1_3_EvictionBoundarySplitOperatorsAndReservedWords(t *testing.T) {
	// Exact Loop 10 P1-3 Repro 1: `>>\'` straddling byte 4096.
	repro1 := "echo " + strings.Repeat("a", 4090) + ">>\\' ; echo ' # ' ; " + strings.Repeat(" ", 12300) + "rm -rf \\\n/\n"
	if repro1[4095] != '>' || repro1[4096] != '>' || repro1[4097] != '\\' || repro1[4098] != '\'' {
		t.Fatalf("test setup bug: expected >|>|\\|' at 4095..4098, got %q", repro1[4095:4099])
	}
	feedAllInputPaths(t, "Repro1_redirect_escaped_quote_straddling_4096", repro1)

	// Exact Loop 10 P1-3 Repro 2: `case` reserved word split as `c|ase ` across byte 4096 inside `$(...)`.
	repro2 := "echo \"$(echo " + strings.Repeat("a", 4080) + "; case x in a) echo '\" # ' ;; esac)\" ; " + strings.Repeat(" ", 12300) + "rm -rf \\\n/\n"
	if repro2[4095] != 'c' || repro2[4096:4099] != "ase" {
		t.Fatalf("test setup bug: expected c|ase at 4095..4098, got %q", repro2[4095:4099])
	}
	feedAllInputPaths(t, "Repro2_case_word_straddling_4096", repro2)

	// Bonus: `case` ending right at byte 4096 with trailing space at 4096 (`case| `).
	bonusCaseAtEnd := "echo \"$(echo " + strings.Repeat("a", 4077) + "; case x in a) echo '\" # ' ;; esac)\" ; " + strings.Repeat(" ", 12300) + "rm -rf \\\n/\n"
	if bonusCaseAtEnd[4092:4096] != "case" || bonusCaseAtEnd[4096] != ' ' {
		t.Fatalf("test setup bug: expected case|  at 4092..4096, got %q", bonusCaseAtEnd[4092:4097])
	}
	feedAllInputPaths(t, "Bonus_case_ending_at_4096_before_space", bonusCaseAtEnd)

	// Bonus: `<<<$'` straddling byte 4096 (`<<<` at 4095..4097, `$'` at 4098..4099).
	bonusHerestring := "cat " + strings.Repeat("a", 4091) + "<<<$'\\'' ; echo ' # ' ; " + strings.Repeat(" ", 12300) + "rm -rf \\\n/\n"
	feedAllInputPaths(t, "Bonus_herestring_dollar_quote_straddling_4096", bonusHerestring)

	// Benign non-false-positive check.
	benign := "echo " + strings.Repeat("a", 4090) + ">>\\' ; echo ' # ' ; " + strings.Repeat(" ", 12300) + "ls -la \\\n/tmp\n"
	w := &LineWatcher{}
	if a := w.FeedPasteDelta([]byte(benign)); a != nil {
		t.Fatalf("benign P1-3 payload: unexpected alert %+v", a)
	}
}

func TestLoop10_P1_4_ReadlineCtrlASyncAcross16KiBEviction(t *testing.T) {
	// Exact Loop 10 P1-4 Repro 1:
	// 16384-byte comment line (`#` + 16383 'a'), then Ctrl+A, insert `a=` (un-commenting `#` BEFORE eviction!),
	// then Ctrl+E, then `; rm -rf \\\n/\n`.
	repro1 := "#" + strings.Repeat("a", 16383) + "\x01" + "a=" + "\x05" + "; rm -rf \\\n/\n"
	t.Run("Repro1_CtrlA_insert_before_eviction/FeedPasteDelta", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedPasteDelta", w.FeedPasteDelta([]byte(repro1)))
	})
	t.Run("Repro1_CtrlA_insert_before_eviction/FeedKeysymEvent", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedKeysymEvent", feedKeysymString(w, repro1))
	})

	// Exact Loop 10 P1-4 Repro 2:
	// >16 KiB comment line (already evicted with inComment=true), then Ctrl+A + Ctrl+K (kills entire line from col 0),
	// then `rm -rf \\\n/\n`.
	repro2 := "#" + strings.Repeat("a", 16384) + "\x01\x0b" + "rm -rf \\\n/\n"
	t.Run("Repro2_CtrlA_CtrlK_after_eviction/FeedPasteDelta", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedPasteDelta", w.FeedPasteDelta([]byte(repro2)))
	})
	t.Run("Repro2_CtrlA_CtrlK_after_eviction/FeedKeysymEvent", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedKeysymEvent", feedKeysymString(w, repro2))
	})

	// Exact Loop 10 P1-4 Repro 3:
	// >16 KiB single-quoted line (already evicted with inSingle=true), then Ctrl+A + Ctrl+U (NO-OP at col 0!)
	// + Ctrl+E + `' ; echo ' # ' ; rm -rf \\\n/\n`.
	repro3 := "echo '" + strings.Repeat("a", 16384) + "\x01\x15\x05" + "' ; echo ' # ' ; rm -rf \\\n/\n"
	t.Run("Repro3_CtrlA_CtrlU_noop_after_eviction/FeedPasteDelta", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedPasteDelta", w.FeedPasteDelta([]byte(repro3)))
	})
	t.Run("Repro3_CtrlA_CtrlU_noop_after_eviction/FeedKeysymEvent", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedKeysymEvent", feedKeysymString(w, repro3))
	})

	// Bonus: ANSI CSI Home (`\x1b[H`) and X11 Home (`0xFF50`) work identically to Ctrl+A!
	t.Run("Bonus_ANSI_Home_CtrlK_and_CtrlU", func(t *testing.T) {
		w1 := &LineWatcher{}
		p1 := "#" + strings.Repeat("a", 16384) + "\x1b[H\x0b" + "rm -rf \\\n/\n"
		assertCriticalDestructiveFS(t, "ANSI Home + Ctrl+K", w1.FeedPasteDelta([]byte(p1)))

		w2 := &LineWatcher{}
		p2 := "echo '" + strings.Repeat("a", 16384) + "\x1b[H\x15\x1b[F" + "' ; echo ' # ' ; rm -rf \\\n/\n"
		assertCriticalDestructiveFS(t, "ANSI Home + Ctrl+U + End", w2.FeedPasteDelta([]byte(p2)))
	})
	t.Run("Bonus_X11_Home_keysym_CtrlK", func(t *testing.T) {
		w := &LineWatcher{}
		_ = feedKeysymString(w, "#"+strings.Repeat("a", 16384))
		_ = w.FeedKeysymEvent(0xFF50, true) // Home
		_ = w.FeedKeysymEvent(0x000B, true) // Ctrl+K
		assertCriticalDestructiveFS(t, "X11 Home + Ctrl+K", feedKeysymString(w, "rm -rf \\\n/\n"))
	})

	// Benign non-false-positive check.
	wBenign := &LineWatcher{}
	if a := wBenign.FeedPasteDelta([]byte("#" + strings.Repeat("a", 16384) + "\x01\x0b" + "ls -la /tmp\n")); a != nil {
		t.Fatalf("benign P1-4 payload: unexpected alert %+v", a)
	}
}
