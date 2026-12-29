package livewatch

import (
	"strings"
	"testing"
)

func assertCriticalDestructiveFS(t *testing.T, label string, a *Alert) {
	t.Helper()
	if a == nil || a.Severity != "CRITICAL" || a.RuleID != "LIVE_DESTRUCTIVE_FS" {
		t.Fatalf("%s: expected CRITICAL LIVE_DESTRUCTIVE_FS, got %+v", label, a)
	}
}

func feedAllInputPaths(t *testing.T, name, payload string) {
	t.Helper()
	t.Run(name+"/FeedPasteDelta", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedPasteDelta", w.FeedPasteDelta([]byte(payload)))
	})
	t.Run(name+"/FeedNonPTYBytes", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedNonPTYBytes", w.FeedNonPTYBytes([]byte(payload)))
	})
	t.Run(name+"/FeedKeysymEvent", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedKeysymEvent", feedKeysymString(w, payload))
	})
	t.Run(name+"/FeedPasteBytes", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedPasteBytes", w.FeedPasteBytes([]byte(payload)))
	})
}

func TestLoop9_P1_1_ExactPOSIXBacktickIsolationAndViewBDecoyGuard(t *testing.T) {
	// Repro 1: unclosed single quote inside backtick must NOT bleed out of POSIX outer backtick scan.
	repro1 := "echo `'` ; echo '` # ' ; rm -rf \\\n/\n"
	feedAllInputPaths(t, "Repro1_unclosed_single_quote_in_backtick", repro1)
	t.Run("Repro1_InspectScript", func(t *testing.T) {
		assertCriticalDestructiveFS(t, "InspectScript", InspectScript(repro1))
	})

	// Repro 2: `\\$'a\'` inside backtick (even `\\` halves to `\` in inner shell, leaving `\'` unescaped for closing backtick).
	repro2 := "echo `echo \\\\$'a\\'` ; echo '' '` # ' ; rm -rf \\\n/\n"
	feedAllInputPaths(t, "Repro2_halved_backslash_dollar_quote_in_backtick", repro2)
	t.Run("Repro2_InspectScript", func(t *testing.T) {
		assertCriticalDestructiveFS(t, "InspectScript", InspectScript(repro2))
	})

	// Repro 3: `\\$'a\'` inside backtick followed by `\r$'\x6d' -rf /` — tests BOTH View A backtick isolation
	// AND View B decoy `$'` separator guard so `\r` is never corrupted into CR!
	repro3 := "echo `echo \\\\$'a\\'` ; \\r$'\\x6d' -rf /"
	t.Run("Repro3_InspectCommand", func(t *testing.T) {
		assertCriticalDestructiveFS(t, "InspectCommand", InspectCommand(repro3))
	})
	t.Run("Repro3_InspectScript", func(t *testing.T) {
		assertCriticalDestructiveFS(t, "InspectScript", InspectScript(repro3))
	})
	t.Run("Repro3_ViewA_direct", func(t *testing.T) {
		got := normalizeShellTricks(repro3)
		if !strings.Contains(got, "rm -rf /") {
			t.Fatalf("View A normalizeShellTricks(%q) = %q, want substring `rm -rf /`", repro3, got)
		}
	})
	t.Run("Repro3_ViewB_direct", func(t *testing.T) {
		agg := aggressiveShellDecode(repro3)
		norm := normalizeCommonShellTricks(agg)
		if !strings.Contains(norm, "rm -rf /") {
			t.Fatalf("View B normalizeCommonShellTricks(aggressiveShellDecode(%q)) = %q (agg=%q), want substring `rm -rf /`", repro3, norm, agg)
		}
	})

	// Repro 5: nested escaped quotes & command substitution inside double-quoted backtick.
	repro5 := "echo \"`echo \\\"\\$(echo \\\"'\\\" )\\\"`\" ; echo '' '`\" # ' ; rm -rf \\\n/\n"
	feedAllInputPaths(t, "Repro5_double_quoted_backtick_nested_escapes", repro5)
	t.Run("Repro5_InspectScript", func(t *testing.T) {
		assertCriticalDestructiveFS(t, "InspectScript", InspectScript(repro5))
	})

	// Bonus: even backslashes immediately before closing backtick followed by `$'...'` must not escape closing `` ` `` across View A passes.
	t.Run("EvenBackslashesBeforeClosingBacktickAndDollarQuote", func(t *testing.T) {
		cmd := "echo `# \\\\` && $'\\x72\\x6d' -rf /"
		if got := normalizeShellTricks(cmd); !strings.Contains(got, "rm -rf /") {
			t.Fatalf("View A normalizeShellTricks(%q) = %q, want substring `rm -rf /`", cmd, got)
		}
		assertCriticalDestructiveFS(t, "InspectCommand", InspectCommand(cmd))
	})

	// Bonus: deep nested escaped backticks must hit recursion cap cleanly without panic/overflow.
	t.Run("DeepNestedBacktickRecursionCap", func(t *testing.T) {
		var sb strings.Builder
		sb.WriteString("echo `")
		for i := 0; i < 40; i++ {
			sb.WriteString(`\` + "`")
		}
		sb.WriteString("$'\\x6c\\x73'")
		for i := 0; i < 40; i++ {
			sb.WriteString(`\` + "`")
		}
		sb.WriteString("`")
		if a := InspectCommand(sb.String()); a != nil {
			t.Fatalf("benign deeply nested backticks: unexpected alert %+v", a)
		}
	})

	// Benign non-false-positive check.
	if a := InspectCommand("echo `'` ; echo '` # ' ; ls -la /tmp"); a != nil {
		t.Fatalf("benign backtick command: unexpected alert %+v", a)
	}
}

func TestLoop9_P1_2_ViewBPass1ChecksPass1NotRawCmd(t *testing.T) {
	// Repro 6: `$\` + `\n` + `'` splits `$'` across a line continuation so raw cmd does NOT contain `$'`,
	// while `pass1` DOES contain `$'`. Pass 1 must run standalone so `\rm` is not corrupted by View B Full.
	repro6 := "echo `echo $\\\n'` ; \\rm -rf / # '"

	t.Run("Repro6_InspectScript", func(t *testing.T) {
		assertCriticalDestructiveFS(t, "InspectScript", InspectScript(repro6))
	})
	t.Run("Repro6_FeedPasteDelta", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedPasteDelta", w.FeedPasteDelta([]byte(repro6+"\n")))
	})
	t.Run("Repro6_FeedNonPTYBytes", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedNonPTYBytes", w.FeedNonPTYBytes([]byte(repro6+"\n")))
	})
	t.Run("Repro6_InspectCommand_direct", func(t *testing.T) {
		assertCriticalDestructiveFS(t, "InspectCommand", InspectCommand(repro6))
	})
	// Also test with heredoc blinding View A so View B Pass 1 is exercised directly!
	t.Run("Repro6_heredoc_blinds_ViewA_ViewBPass1_catches", func(t *testing.T) {
		script := "cat <<EOF\n'\nEOF\n" + repro6
		assertCriticalDestructiveFS(t, "InspectScript(heredoc+repro6)", InspectScript(script))
	})

	// Benign check.
	if a := InspectScript("echo `echo $\\\n'` ; \\ls -la /tmp # '"); a != nil {
		t.Fatalf("benign split decoy script: unexpected alert %+v", a)
	}
}

func TestLoop9_P1_3_ResumableShellLexStateAcrossEvictions(t *testing.T) {
	// Repro 8: `##` straddling byte 4096 (`a` at 4095, `#` at 4096, `#` at 4097).
	repro8 := "echo " + strings.Repeat("a", 4091) + "## ; " + strings.Repeat(" ", 12276) + "rm -rf \\\n/\n"
	if repro8[4095] != 'a' || repro8[4096] != '#' || repro8[4097] != '#' {
		t.Fatalf("test setup bug: expected a|#|# at 4095|4096|4097, got %q|%q|%q", repro8[4095], repro8[4096], repro8[4097])
	}
	feedAllInputPaths(t, "Repro8_double_hash_straddling_4096", repro8)

	// Repro 9: Mid-word `esac` straddling byte 4096 inside `$(case ...)`.
	// `echo "$(case x in a) echo ` (26 bytes) + 4070 'a' = 4096 bytes -> 'a' at 4095, "esac" at 4096..4099.
	prefix9 := `echo "$(case x in a) echo `
	repro9 := prefix9 + strings.Repeat("a", 4096-len(prefix9)) +
		`esac ;; b) echo "'" ;; esac)" ; echo "' # '" ; ` +
		strings.Repeat(" ", 12300) +
		"rm -rf \\\n/\n"
	if repro9[4095] != 'a' || repro9[4096:4100] != "esac" {
		t.Fatalf("test setup bug: expected a|esac at 4095|4096..4100, got %q|%q", repro9[4095], repro9[4096:4100])
	}
	feedAllInputPaths(t, "Repro9_midword_esac_straddling_4096", repro9)

	// Bonus: escaped space `\ ` right before `#` at 4096 (`\ ` at 4094..4095, `#` at 4096) preserves lastEscaped!
	bonusEscSpace := "echo " + strings.Repeat("a", 4089) + "\\ # ; " + strings.Repeat(" ", 12276) + "rm -rf \\\n/\n"
	if bonusEscSpace[4094] != '\\' || bonusEscSpace[4095] != ' ' || bonusEscSpace[4096] != '#' {
		t.Fatalf("test setup bug: expected \\| |# at 4094|4095|4096, got %q|%q|%q", bonusEscSpace[4094], bonusEscSpace[4095], bonusEscSpace[4096])
	}
	feedAllInputPaths(t, "Bonus_escaped_space_before_hash_at_4096", bonusEscSpace)

	// Bonus: even backslash pair `\\` right before `#` at 4096 (`\\` at 4094..4095, `#` at 4096).
	bonusEvenBS := "echo " + strings.Repeat(" ", 4089) + "\\\\# ; " + strings.Repeat(" ", 12276) + "rm -rf \\\n/\n"
	if bonusEvenBS[4094] != '\\' || bonusEvenBS[4095] != '\\' || bonusEvenBS[4096] != '#' {
		t.Fatalf("test setup bug: expected \\|\\|# at 4094|4095|4096, got %q|%q|%q", bonusEvenBS[4094], bonusEvenBS[4095], bonusEvenBS[4096])
	}
	feedAllInputPaths(t, "Bonus_even_backslash_before_hash_at_4096", bonusEvenBS)
}

func TestLoop9_P1_4_CtrlURestoresLineStartStateAfterEviction(t *testing.T) {
	// Repro 10A: Ctrl+U (`\x15`) after >16 KiB `#` comment eviction must clear stale inComment!
	repro10A := "#" + strings.Repeat("a", 16384) + "\x15" + "rm -rf \\\n/\n"
	t.Run("Repro10A_CtrlU_after_comment_eviction/FeedPasteDelta", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedPasteDelta", w.FeedPasteDelta([]byte(repro10A)))
	})
	t.Run("Repro10A_CtrlU_after_comment_eviction/FeedKeysymEvent", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedKeysymEvent", feedKeysymString(w, repro10A))
	})

	// Repro 10B: Ctrl+U (`\x15`) after >16 KiB single-quote eviction must clear stale inSingle!
	repro10B := "echo '" + strings.Repeat("a", 16384) + "\x15" + "echo ' # ' ; rm -rf \\\n/\n"
	t.Run("Repro10B_CtrlU_after_single_quote_eviction/FeedPasteDelta", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedPasteDelta", w.FeedPasteDelta([]byte(repro10B)))
	})
	t.Run("Repro10B_CtrlU_after_single_quote_eviction/FeedKeysymEvent", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedKeysymEvent", feedKeysymString(w, repro10B))
	})

	// Verify Ctrl+U when cursor was moved to 0 after eviction (evictedBytes > 0) STILL restores lineStartState on Ctrl+K!
	t.Run("CtrlU_at_cursor0_with_evictedOnLine", func(t *testing.T) {
		w := &LineWatcher{}
		if a := w.FeedPasteDelta([]byte("#" + strings.Repeat("a", 16384))); a != nil {
			t.Fatalf("unexpected alert on comment prefix: %+v", a)
		}
		if w.evictedBytes == 0 || !w.lexState.inComment {
			t.Fatalf("expected evictedBytes>0 and inComment=true, got evictedBytes=%d inComment=%v", w.evictedBytes, w.lexState.inComment)
		}
		// Move cursor to start of visible rolling buffer (Ctrl+A), then Ctrl+U, then Ctrl+K, then type command.
		_ = w.FeedPasteDelta([]byte{0x01, 0x15, 0x0b})
		if w.evictedBytes != 0 || w.lexState.inComment {
			t.Fatalf("expected Ctrl+K at col 0 to restore lineStartState, got evictedBytes=%d inComment=%v", w.evictedBytes, w.lexState.inComment)
		}
		assertCriticalDestructiveFS(t, "FeedPasteDelta after Ctrl+A Ctrl+U Ctrl+K", w.FeedPasteDelta([]byte("rm -rf \\\n/\n")))
	})

	// Verify multi-line open single quote from line 1 is PRESERVED by lineStartState across Ctrl+U on line 2!
	t.Run("CtrlU_preserves_multiline_quote_from_previous_line", func(t *testing.T) {
		w := &LineWatcher{}
		// Line 1 leaves a single quote open.
		if a := w.FeedPasteDelta([]byte("echo 'line1\n")); a != nil {
			t.Fatalf("unexpected alert on line 1: %+v", a)
		}
		// Line 2 has >16 KiB text, closes quote, opens comment, gets evicted, then user hits Ctrl+U on line 2!
		// Ctrl+U only clears line 2, so the open single quote from line 1 MUST remain active.
		line2 := strings.Repeat("a", 16384) + "' # comment\x15' ; rm -rf \\\n/\n"
		assertCriticalDestructiveFS(t, "FeedPasteDelta multiline Ctrl+U", w.FeedPasteDelta([]byte(line2)))
	})
}
