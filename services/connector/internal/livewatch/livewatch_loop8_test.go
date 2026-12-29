package livewatch

import (
	"strings"
	"testing"
)

func feedKeysymString(w *LineWatcher, s string) *Alert {
	var best *Alert
	for i := 0; i < len(s); i++ {
		b := s[i]
		ks := int(b)
		if b == '\n' {
			ks = 0xFF0D
		}
		best = betterAlert(best, w.FeedKeysymEvent(ks, true))
		w.FeedKeysymEvent(ks, false)
	}
	return best
}

func TestLoop8_Finding1_BacktickEscapedDollarSingleQuoteAndViewBBackup(t *testing.T) {
	unquoted := "echo \"$'x\" `\\$'\\x72\\x6d' -rf /`"
	doubleQuoted := "echo \"$'x\" \"`\\$'\\x72\\x6d' -rf /`\""

	// Direct View A unit checks (independent of View B).
	for _, tc := range []struct {
		name string
		in   string
	}{
		{"unquoted_backtick", unquoted},
		{"double_quoted_backtick", doubleQuoted},
	} {
		t.Run("viewA_"+tc.name, func(t *testing.T) {
			norm := normalizeShellTricks(tc.in)
			if !strings.Contains(norm, "rm -rf /") {
				t.Fatalf("View A normalizeShellTricks(%q) = %q, want substring %q", tc.in, norm, "rm -rf /")
			}
			// Direct unwrapANSICAndLocaleQuotes without prior stripPOSIXLineContinuations.
			unwrapped := unwrapANSICAndLocaleQuotes(tc.in)
			if !strings.Contains(unwrapped, "rm -rf /") {
				t.Fatalf("View A unwrapANSICAndLocaleQuotes(%q) = %q, want substring %q", tc.in, unwrapped, "rm -rf /")
			}
		})
		t.Run("viewB_"+tc.name, func(t *testing.T) {
			agg := aggressiveShellDecode(tc.in)
			if !strings.Contains(agg, "rm -rf /") {
				t.Fatalf("View B aggressiveShellDecode(%q) = %q, want substring %q", tc.in, agg, "rm -rf /")
			}
		})
		t.Run("InspectCommand_"+tc.name, func(t *testing.T) {
			a := InspectCommand(tc.in)
			if a == nil || a.Severity != "CRITICAL" || a.RuleID != "LIVE_DESTRUCTIVE_FS" {
				t.Fatalf("InspectCommand(%q): expected CRITICAL LIVE_DESTRUCTIVE_FS, got %+v", tc.in, a)
			}
		})
		t.Run("InspectScript_"+tc.name, func(t *testing.T) {
			a := InspectScript(tc.in)
			if a == nil || a.Severity != "CRITICAL" || a.RuleID != "LIVE_DESTRUCTIVE_FS" {
				t.Fatalf("InspectScript(%q): expected CRITICAL LIVE_DESTRUCTIVE_FS, got %+v", tc.in, a)
			}
		})
	}

	// Ensure unquoted backtick with double quotes inside stays balanced.
	if a := InspectCommand("echo `echo \"safe\"` && $'\\x72\\x6d' -rf /"); a == nil || a.Severity != "CRITICAL" {
		t.Fatalf("expected CRITICAL after unquoted backtick with double quotes, got %+v", a)
	}
	// Benign command with backticks must not false-positive.
	if a := InspectCommand("echo \"$'x\" `\\$'\\x6c\\x73' -la /tmp`"); a != nil {
		t.Fatalf("benign backtick command: unexpected alert %+v", a)
	}
}

func TestLoop8_Finding2_BacktickCommentTerminationOpeningVsClosingAndViewBPass1(t *testing.T) {
	scriptCases := []struct {
		name   string
		script string
	}{
		{
			name:   "unquoted_backtick_comment_with_decoy_dollar_quote_and_backslash_rm",
			script: "echo \"$'x\" && echo ` #` && \\r\\\nm -rf / # '",
		},
		{
			name:   "double_quoted_backtick_comment_with_decoy_dollar_quote_and_backslash_rm",
			script: "echo \"$'x\" && echo \"` #`\" && \\r\\\nm -rf / # '",
		},
		{
			name:   "immediate_hash_after_opening_backtick_hiding_single_quote",
			script: "echo `# '` && r\\\nm -rf /",
		},
		{
			name:   "immediate_hash_after_opening_double_quoted_backtick_hiding_single_quote",
			script: "echo \"`# '`\" && r\\\nm -rf /",
		},
		{
			name:   "escaped_backtick_inside_backtick_comment_does_not_close_early",
			script: "echo `# \\` '` && r\\\nm -rf /",
		},
		{
			name:   "even_backslashes_before_closing_backtick_in_comment",
			script: "echo `# \\\\` && r\\\nm -rf /",
		},
		{
			name:   "heredoc_blinds_viewA_viewB_pass1_catches_backslash_rm",
			script: "cat <<EOF\n'\nEOF\necho \"$'x\" && \\r\\\nm -rf / # '",
		},
	}

	for _, tc := range scriptCases {
		t.Run(tc.name, func(t *testing.T) {
			a := InspectScript(tc.script)
			if a == nil || a.Severity != "CRITICAL" || a.RuleID != "LIVE_DESTRUCTIVE_FS" {
				t.Fatalf("InspectScript(%q): expected CRITICAL LIVE_DESTRUCTIVE_FS, got %+v", tc.script, a)
			}
		})
	}

	// Direct View A verification for backtick `#` comment termination & opening-vs-closing `` ` ``.
	t.Run("viewA_backtick_comment_direct", func(t *testing.T) {
		s1 := "echo \"$'x\" && echo ` #` && \\r\\\nm -rf / # '"
		if got := stripPOSIXLineContinuations(s1, true); !strings.Contains(got, `\rm -rf /`) {
			t.Fatalf("stripPOSIXLineContinuations(%q) = %q, want substring `\\rm -rf /`", s1, got)
		}
		s2 := "echo `# '` && r\\\nm -rf /"
		if got := stripPOSIXLineContinuations(s2, true); !strings.Contains(got, "rm -rf /") {
			t.Fatalf("stripPOSIXLineContinuations(%q) = %q, want substring `rm -rf /`", s2, got)
		}
		if !endsWithActiveLineContinuation([]byte("echo `# '` && r\\")) {
			t.Fatal("endsWithActiveLineContinuation should be true after closed backtick comment `# '`")
		}
		if !endsWithActiveLineContinuation([]byte("echo ` # \\")) {
			t.Fatal("endsWithActiveLineContinuation should be true for POSIX outer backtick line continuation even after `#`")
		}
		if endsWithActiveLineContinuation([]byte("echo ` #` # \\")) {
			t.Fatal("endsWithActiveLineContinuation should be false in trailing outer `#` comment after closed backtick")
		}
	})

	// CRITICAL Loop 5 P0-2 non-regression: closing backtick followed by `#` is NOT a comment!
	t.Run("loop5_non_regression_closing_backtick_hash", func(t *testing.T) {
		cmd := "echo `true`# && $'\\x72\\x6d' -rf /"
		if isShellCommentStartByte('`', false) {
			t.Fatal("isShellCommentStartByte('`', false) must remain false")
		}
		if got := unwrapANSICAndLocaleQuotes(cmd); !strings.Contains(got, "rm -rf /") {
			t.Fatalf("View A unwrapANSICAndLocaleQuotes(%q) = %q, want substring `rm -rf /`", cmd, got)
		}
		if a := InspectCommand(cmd); a == nil || a.Severity != "CRITICAL" || a.RuleID != "LIVE_DESTRUCTIVE_FS" {
			t.Fatalf("InspectCommand(%q): expected CRITICAL LIVE_DESTRUCTIVE_FS, got %+v", cmd, a)
		}
	})

	// Benign checks.
	if a := InspectScript("echo `# '` && ls \\\n-la /tmp"); a != nil {
		t.Fatalf("benign backtick comment script: unexpected alert %+v", a)
	}
}

func TestLoop8_Finding3_EvictionBoundaryEscapeParityAndCommentState(t *testing.T) {
	// Repro 3A: `\"` straddling w.line[4095]|w.line[4096].
	// `echo "` (6 bytes) + 4089 'a' = 4095 bytes -> `\` at index 4095, `"` at index 4096.
	// Without boundary adjustment, `\"` splits, `"` at 4096 prematurely closes ctxDouble,
	// the real closing `"` re-opens ctxDouble, making `#x\` look like a double-quoted line
	// continuation that glues `rm` onto `x` (`xrm -rf /`) and evades detection!
	repro3A := `echo "` + strings.Repeat("a", 4089) + `\"` + strings.Repeat("b", 12300) + "\" #x\\\nrm -rf /\n"
	if repro3A[4095] != '\\' || repro3A[4096] != '"' {
		t.Fatalf("test setup bug: expected \\\" at 4095|4096, got %q|%q", repro3A[4095], repro3A[4096])
	}

	// Repro 3B: `#` comment straddling w.line[4095]|w.line[4096] across >16 KiB line.
	// Without lineInComment persistence across eviction, `#` is evicted, the trailing `\`
	// is falsely treated as an active line continuation, gluing `rm` onto `a` (`arm -rf /`)!
	repro3B := "# " + strings.Repeat("a", 16384) + "\\\nrm -rf /\n"

	// Bonus 3C: `$'` straddling w.line[4095]|w.line[4096] and `\$'` in backtick straddling 4095|4096|4097.
	repro3C := "echo " + strings.Repeat("a", 4090) + "$'" + strings.Repeat("b", 12300) + "' #x\\\nrm -rf /\n"
	if repro3C[4095] != '$' || repro3C[4096] != '\'' {
		t.Fatalf("test setup bug: expected $' at 4095|4096, got %q|%q", repro3C[4095], repro3C[4096])
	}
	repro3D := "echo `" + strings.Repeat("a", 4089) + "\\$'" + strings.Repeat("b", 12300) + "'` #x\\\nrm -rf /\n"
	if repro3D[4095] != '\\' || repro3D[4096] != '$' || repro3D[4097] != '\'' {
		t.Fatalf("test setup bug: expected \\$' at 4095|4096|4097, got %q|%q|%q", repro3D[4095], repro3D[4096], repro3D[4097])
	}

	repros := []struct {
		name    string
		payload string
	}{
		{"Repro3A_escaped_quote_at_4095_4096", repro3A},
		{"Repro3B_hash_comment_eviction_16KiB", repro3B},
		{"Repro3C_dollar_single_at_4095_4096", repro3C},
		{"Repro3D_backtick_escaped_dollar_single_at_4095_4096_4097", repro3D},
	}

	for _, tc := range repros {
		t.Run(tc.name+"/FeedNonPTYBytes", func(t *testing.T) {
			w := &LineWatcher{}
			a := w.FeedNonPTYBytes([]byte(tc.payload))
			if a == nil || a.Severity != "CRITICAL" || a.RuleID != "LIVE_DESTRUCTIVE_FS" {
				t.Fatalf("FeedNonPTYBytes(%s): expected CRITICAL LIVE_DESTRUCTIVE_FS, got %+v", tc.name, a)
			}
		})
		t.Run(tc.name+"/FeedPasteDelta", func(t *testing.T) {
			w := &LineWatcher{}
			a := w.FeedPasteDelta([]byte(tc.payload))
			if a == nil || a.Severity != "CRITICAL" || a.RuleID != "LIVE_DESTRUCTIVE_FS" {
				t.Fatalf("FeedPasteDelta(%s): expected CRITICAL LIVE_DESTRUCTIVE_FS, got %+v", tc.name, a)
			}
		})
		t.Run(tc.name+"/FeedKeysymEvent", func(t *testing.T) {
			w := &LineWatcher{}
			a := feedKeysymString(w, tc.payload)
			if a == nil || a.Severity != "CRITICAL" || a.RuleID != "LIVE_DESTRUCTIVE_FS" {
				t.Fatalf("FeedKeysymEvent(%s): expected CRITICAL LIVE_DESTRUCTIVE_FS, got %+v", tc.name, a)
			}
		})
	}

	// Verify FeedPasteBytes snapshots w.lexState.inComment for line 0 and clears it after newline.
	t.Run("FeedPasteBytes_snapshots_lineInComment", func(t *testing.T) {
		w := &LineWatcher{}
		// Feed >16 KiB comment prefix (no newline yet) so eviction occurs and sets w.lexState.inComment = true.
		if a := w.FeedNonPTYBytes([]byte("# " + strings.Repeat("a", 16384))); a != nil {
			t.Fatalf("benign comment prefix: unexpected alert %+v", a)
		}
		if !w.lexState.inComment {
			t.Fatal("expected w.lexState.inComment == true after evicting prefix of `# ` comment line")
		}
		// Now paste `\\\nrm -rf /\n`: line 0 must NOT continue across `\\\n` because w.lexState.inComment is true!
		a := w.FeedPasteBytes([]byte("\\\nrm -rf /\n"))
		if a == nil || a.Severity != "CRITICAL" || a.RuleID != "LIVE_DESTRUCTIVE_FS" {
			t.Fatalf("FeedPasteBytes after evicted comment prefix: expected CRITICAL LIVE_DESTRUCTIVE_FS, got %+v", a)
		}
	})

	// Verify Ctrl+C clears lineInComment.
	t.Run("CtrlC_clears_lineInComment", func(t *testing.T) {
		w := &LineWatcher{}
		_ = w.FeedPasteDelta([]byte("# " + strings.Repeat("a", 16384)))
		if !w.lexState.inComment {
			t.Fatal("expected w.lexState.inComment == true before Ctrl+C")
		}
		_ = w.FeedPasteDelta([]byte{0x03})
		if w.lexState.inComment {
			t.Fatal("expected w.lexState.inComment == false after Ctrl+C")
		}
		a := w.FeedPasteDelta([]byte("r\\\nm -rf /\n"))
		if a == nil || a.Severity != "CRITICAL" || a.RuleID != "LIVE_DESTRUCTIVE_FS" {
			t.Fatalf("FeedPasteDelta after Ctrl+C: expected CRITICAL LIVE_DESTRUCTIVE_FS, got %+v", a)
		}
	})
}
