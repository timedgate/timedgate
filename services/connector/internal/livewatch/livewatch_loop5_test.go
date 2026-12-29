package livewatch

import (
	"strings"
	"testing"
)

func TestLoop5_P0_1_QuoteAndCommentAwareLineContinuation(t *testing.T) {
	t.Run("endsWithActiveLineContinuation_unit", func(t *testing.T) {
		cases := []struct {
			line string
			want bool
		}{
			{"", false},
			{"echo hi", false},
			{`# \`, false},
			{`echo hi # \`, false},
			{`echo hi;# \`, false},
			{`echo 'hello\`, false},
			{`echo $'abc\`, false},
			{`echo $'abc\'\`, false},
			{`echo a\\`, false},
			{`echo "$(echo hi # \`, false},
			{`echo "$(echo hi)" # \`, false},
			{`echo "$(echo '"')" # \`, false},
			{`echo $"$(echo '"')" # \`, false},
			{`echo "${x:-"'"}" # \`, false},
			{`echo a#\`, true},
			{`echo "# \`, true},
			{`echo $"# \`, true},
			{`echo "${x:- # \`, true},
			{`echo a && r\`, true},
			{`echo a\\\`, true},
			{`echo 'hello'\`, true},
			{`echo $'abc\''\`, true},
			{"# comment\nr\\", true},
		}
		for _, tc := range cases {
			if got := endsWithActiveLineContinuation([]byte(tc.line)); got != tc.want {
				t.Errorf("endsWithActiveLineContinuation(%q) = %v, want %v", tc.line, got, tc.want)
			}
		}
	})

	payloads := []struct {
		name string
		raw  string
	}{
		{
			name: "comment_only_backslash_before_ansic_rm",
			raw:  "# \\\n$'\\x72\\x6d' -rf /\n",
		},
		{
			name: "trailing_comment_backslash_before_ansic_rm",
			raw:  "echo hi # \\\n$'\\x72\\x6d' -rf /\n",
		},
		{
			name: "single_quoted_backslash_before_ansic_rm",
			raw:  "echo 'unclosed \\\n$'\\x72\\x6d' -rf /\n",
		},
	}

	for _, tc := range payloads {
		t.Run("FeedPasteDelta_"+tc.name, func(t *testing.T) {
			var w LineWatcher
			a := w.FeedPasteDelta([]byte(tc.raw))
			if a == nil || a.Severity != "CRITICAL" || a.RuleID != "LIVE_DESTRUCTIVE_FS" {
				t.Fatalf("FeedPasteDelta(%q): expected CRITICAL LIVE_DESTRUCTIVE_FS, got %+v", tc.raw, a)
			}
		})

		t.Run("FeedNonPTYBytes_"+tc.name, func(t *testing.T) {
			var w LineWatcher
			a := w.FeedNonPTYBytes([]byte(tc.raw))
			if a == nil || a.Severity != "CRITICAL" || a.RuleID != "LIVE_DESTRUCTIVE_FS" {
				t.Fatalf("FeedNonPTYBytes(%q): expected CRITICAL LIVE_DESTRUCTIVE_FS, got %+v", tc.raw, a)
			}
		})

		t.Run("FeedKeysymEvent_"+tc.name, func(t *testing.T) {
			var w LineWatcher
			var best *Alert
			for _, ch := range tc.raw {
				var a *Alert
				if ch == '\n' {
					a = w.FeedKeysymEvent(0xFF0D, true)
					w.FeedKeysymEvent(0xFF0D, false)
				} else {
					a = w.FeedKeysymEvent(int(ch), true)
					w.FeedKeysymEvent(int(ch), false)
				}
				best = betterAlert(best, a)
			}
			if best == nil || best.Severity != "CRITICAL" || best.RuleID != "LIVE_DESTRUCTIVE_FS" {
				t.Fatalf("FeedKeysymEvent(%q): expected CRITICAL LIVE_DESTRUCTIVE_FS, got %+v", tc.raw, best)
			}
		})

		t.Run("FeedPasteBytes_"+tc.name, func(t *testing.T) {
			var w LineWatcher
			a := w.FeedPasteBytes([]byte(tc.raw))
			if a == nil || a.Severity != "CRITICAL" || a.RuleID != "LIVE_DESTRUCTIVE_FS" {
				t.Fatalf("FeedPasteBytes(%q): expected CRITICAL LIVE_DESTRUCTIVE_FS, got %+v", tc.raw, a)
			}
		})
	}

	t.Run("FeedPasteBytes_comment_prefix_plus_backslash_paste", func(t *testing.T) {
		var w LineWatcher
		_ = w.FeedPasteDelta([]byte("# "))
		a := w.FeedPasteBytes([]byte("\\\n$'\\x72\\x6d' -rf /\n"))
		if a == nil || a.Severity != "CRITICAL" || a.RuleID != "LIVE_DESTRUCTIVE_FS" {
			t.Fatalf("FeedPasteBytes with '# ' prefix: expected CRITICAL LIVE_DESTRUCTIVE_FS, got %+v", a)
		}
	})
}

func TestLoop5_P0_2_CommentDelimitersEmittedLookbehindAndDollarSplit(t *testing.T) {
	t.Run("isShellCommentStartByte", func(t *testing.T) {
		if !isShellCommentStartByte('x', true) {
			t.Fatal("expected atStart=true to return true")
		}
		allowed := []byte{' ', '\t', '\n', ';', '&', '|', '(', ')', '<', '>'}
		for _, b := range allowed {
			if !isShellCommentStartByte(b, false) {
				t.Errorf("isShellCommentStartByte(%q, false) = false, want true", b)
			}
		}
		disallowed := []byte{'\r', '`', 'a', '0', '\'', '"', '\\', '$', '{', '}'}
		for _, b := range disallowed {
			if isShellCommentStartByte(b, false) {
				t.Errorf("isShellCommentStartByte(%q, false) = true, want false", b)
			}
		}
	})

	cases := []struct {
		name   string
		script string
		ruleID string
	}{
		{
			name:   "emitted_lookbehind_after_stripped_continuation_blocks_fake_comment",
			script: "echo a\\\n# && r\\\nm -rf /",
			ruleID: "LIVE_DESTRUCTIVE_FS",
		},
		{
			name:   "emitted_lookbehind_preserves_real_comment_after_space_continuation",
			script: "echo a \\\n# '\nr\\\nm -rf /",
			ruleID: "LIVE_DESTRUCTIVE_FS",
		},
		{
			name:   "close_paren_starts_comment",
			script: "(echo hi)# '\nr\\\nm -rf /",
			ruleID: "LIVE_DESTRUCTIVE_FS",
		},
		{
			name:   "redirect_out_starts_comment",
			script: "echo hi># '\nr\\\nm -rf /",
			ruleID: "LIVE_DESTRUCTIVE_FS",
		},
		{
			name:   "redirect_in_starts_comment",
			script: "echo hi<# '\nr\\\nm -rf /",
			ruleID: "LIVE_DESTRUCTIVE_FS",
		},
		{
			name:   "cr_does_not_start_comment",
			script: "echo hi\r# && r\\\nm -rf /",
			ruleID: "LIVE_DESTRUCTIVE_FS",
		},
		{
			name:   "backtick_does_not_start_comment",
			script: "echo `# && r\\\nm -rf /",
			ruleID: "LIVE_DESTRUCTIVE_FS",
		},
		{
			name:   "dollar_newline_split_ansic_quote",
			script: "echo $\\\n'a\\'' && r\\\nm -rf /",
			ruleID: "LIVE_DESTRUCTIVE_FS",
		},
		{
			name:   "dollar_crlf_split_ansic_quote",
			script: "echo $\\\r\n'a\\'' && r\\\nm -rf /",
			ruleID: "LIVE_DESTRUCTIVE_FS",
		},
		{
			name:   "dollar_multi_continuation_split_ansic_quote",
			script: "echo $\\\n\\\n'a\\'' && r\\\nm -rf /",
			ruleID: "LIVE_DESTRUCTIVE_FS",
		},
		{
			name:   "dollar_continuation_split_cmd_subst_inside_double_quotes",
			script: "echo \"$\\\n(echo '\"')\" && r\\\nm -rf /",
			ruleID: "LIVE_DESTRUCTIVE_FS",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := InspectScript(tc.script)
			if a == nil || a.Severity != "CRITICAL" || a.RuleID != tc.ruleID {
				t.Fatalf("InspectScript(%q): expected CRITICAL %s, got %+v", tc.script, tc.ruleID, a)
			}
		})
	}
}

func TestLoop5_P0_3_NestedCmdSubstAndParamSubstInDoubleAndLocaleQuotes(t *testing.T) {
	cmdCases := []struct {
		name   string
		cmd    string
		ruleID string
	}{
		{
			name:   "double_quoted_cmd_subst_with_ansic_rm",
			cmd:    "echo \"$($'\\x72\\x6d' -rf /)\"",
			ruleID: "LIVE_DESTRUCTIVE_FS",
		},
		{
			name:   "double_quoted_cmd_subst_single_quoted_double_quote",
			cmd:    "echo \"$(echo '\"')\" && $'\\x72\\x6d' -rf /",
			ruleID: "LIVE_DESTRUCTIVE_FS",
		},
		{
			name:   "double_quoted_param_subst_nested_double_quoted_single_quote",
			cmd:    "echo \"${x:-\"'\"}\" && $'\\x72\\x6d' -rf /",
			ruleID: "LIVE_DESTRUCTIVE_FS",
		},
		{
			name:   "locale_quoted_cmd_subst_single_quoted_double_quote",
			cmd:    "echo $\"$(echo '\"')\" && $'\\x72\\x6d' -rf /",
			ruleID: "LIVE_DESTRUCTIVE_FS",
		},
		{
			name:   "locale_quoted_cmd_subst_with_ansic_rm",
			cmd:    "echo $\"$($'\\x72\\x6d' -rf /)\"",
			ruleID: "LIVE_DESTRUCTIVE_FS",
		},
		{
			name:   "double_quoted_cmd_subst_with_nested_subshell",
			cmd:    "echo \"$((true) && echo '\"')\" && $'\\x72\\x6d' -rf /",
			ruleID: "LIVE_DESTRUCTIVE_FS",
		},
	}
	for _, tc := range cmdCases {
		t.Run("InspectCommand_"+tc.name, func(t *testing.T) {
			a := InspectCommand(tc.cmd)
			if a == nil || a.Severity != "CRITICAL" || a.RuleID != tc.ruleID {
				t.Fatalf("InspectCommand(%q): expected CRITICAL %s, got %+v", tc.cmd, tc.ruleID, a)
			}
		})
	}

	scriptCases := []struct {
		name   string
		script string
		ruleID string
	}{
		{
			name:   "double_quoted_cmd_subst_single_quoted_double_quote_continuation",
			script: "echo \"$(echo '\"')\" && r\\\nm -rf /",
			ruleID: "LIVE_DESTRUCTIVE_FS",
		},
		{
			name:   "double_quoted_param_subst_nested_quote_continuation",
			script: "echo \"${x:-\"'\"}\" && r\\\nm -rf /",
			ruleID: "LIVE_DESTRUCTIVE_FS",
		},
		{
			name:   "locale_quoted_cmd_subst_continuation",
			script: "echo $\"$(echo '\"')\" && r\\\nm -rf /",
			ruleID: "LIVE_DESTRUCTIVE_FS",
		},
		{
			name:   "double_quoted_cmd_subst_with_subshell_continuation",
			script: "echo \"$((true) && echo '\"')\" && r\\\nm -rf /",
			ruleID: "LIVE_DESTRUCTIVE_FS",
		},
	}
	for _, tc := range scriptCases {
		t.Run("InspectScript_"+tc.name, func(t *testing.T) {
			a := InspectScript(tc.script)
			if a == nil || a.Severity != "CRITICAL" || a.RuleID != tc.ruleID {
				t.Fatalf("InspectScript(%q): expected CRITICAL %s, got %+v", tc.script, tc.ruleID, a)
			}
		})
	}

	t.Run("deep_nesting_bounded_no_panic", func(t *testing.T) {
		deep := strings.Repeat("$(", 128) + "echo ok" + strings.Repeat(")", 128) + " && $'\\x72\\x6d' -rf /"
		_ = InspectCommand(deep)
		_ = InspectScript(deep)
		_ = endsWithActiveLineContinuation([]byte(deep + "\\"))
	})
}

func TestLoop5_P1_1_EscAndSS3CtrlCInterruptClearsLine(t *testing.T) {
	t.Run("FeedPasteDelta_ESC_CtrlC", func(t *testing.T) {
		var w LineWatcher
		a := w.FeedPasteDelta([]byte("echo safe\x1b\x03rm -rf /\r"))
		if a == nil || a.Severity != "CRITICAL" || a.RuleID != "LIVE_DESTRUCTIVE_FS" {
			t.Fatalf("FeedPasteDelta ESC+Ctrl+C: expected CRITICAL LIVE_DESTRUCTIVE_FS, got %+v", a)
		}
	})

	t.Run("FeedPasteDelta_SS3_CtrlC", func(t *testing.T) {
		var w LineWatcher
		a := w.FeedPasteDelta([]byte("echo safe\x1bO\x03rm -rf /\r"))
		if a == nil || a.Severity != "CRITICAL" || a.RuleID != "LIVE_DESTRUCTIVE_FS" {
			t.Fatalf("FeedPasteDelta SS3+Ctrl+C: expected CRITICAL LIVE_DESTRUCTIVE_FS, got %+v", a)
		}
	})

	t.Run("FeedKeysymEvent_Escape_CtrlC", func(t *testing.T) {
		for _, ctrlKey := range []int{0xFFE3, 0xFFE4} {
			for _, letter := range []int{'c', 'C'} {
				var w LineWatcher
				for _, ch := range "echo safe" {
					w.FeedKeysymEvent(int(ch), true)
					w.FeedKeysymEvent(int(ch), false)
				}
				w.FeedKeysymEvent(0xFF1B, true)
				w.FeedKeysymEvent(0xFF1B, false)
				w.FeedKeysymEvent(ctrlKey, true)
				w.FeedKeysymEvent(letter, true)
				w.FeedKeysymEvent(letter, false)
				w.FeedKeysymEvent(ctrlKey, false)
				for _, ch := range "rm -rf /" {
					w.FeedKeysymEvent(int(ch), true)
					w.FeedKeysymEvent(int(ch), false)
				}
				a := w.FeedKeysymEvent(0xFF0D, true)
				if a == nil || a.Severity != "CRITICAL" || a.RuleID != "LIVE_DESTRUCTIVE_FS" {
					t.Fatalf("FeedKeysymEvent ESC+Ctrl(%#x)+%q: expected CRITICAL LIVE_DESTRUCTIVE_FS, got %+v", ctrlKey, rune(letter), a)
				}
			}
		}
	})

	t.Run("FeedKeysymEvent_CtrlBracket_RawCtrlC", func(t *testing.T) {
		var w LineWatcher
		for _, ch := range "echo safe" {
			w.FeedKeysymEvent(int(ch), true)
			w.FeedKeysymEvent(int(ch), false)
		}
		w.FeedKeysymEvent(0xFFE3, true)
		w.FeedKeysymEvent('[', true)
		w.FeedKeysymEvent('[', false)
		w.FeedKeysymEvent(0xFFE3, false)
		w.FeedKeysymEvent(0x0003, true)
		w.FeedKeysymEvent(0x0003, false)
		for _, ch := range "rm -rf /" {
			w.FeedKeysymEvent(int(ch), true)
			w.FeedKeysymEvent(int(ch), false)
		}
		a := w.FeedKeysymEvent(0xFF0D, true)
		if a == nil || a.Severity != "CRITICAL" || a.RuleID != "LIVE_DESTRUCTIVE_FS" {
			t.Fatalf("FeedKeysymEvent Ctrl+[ + 0x0003: expected CRITICAL LIVE_DESTRUCTIVE_FS, got %+v", a)
		}
	})
}

func TestLoop5_P2_2_FeedNonPTYBytesPreNULInspection(t *testing.T) {
	t.Run("pre_nul_destructive_prefix", func(t *testing.T) {
		var w LineWatcher
		a := w.FeedNonPTYBytes([]byte("rm -rf /\x00tmp\n"))
		if a == nil || a.Severity != "CRITICAL" || a.RuleID != "LIVE_DESTRUCTIVE_FS" {
			t.Fatalf("FeedNonPTYBytes('rm -rf /\\x00tmp\\n'): expected CRITICAL LIVE_DESTRUCTIVE_FS, got %+v", a)
		}
	})

	t.Run("mid_word_nul_still_detected", func(t *testing.T) {
		var w LineWatcher
		a := w.FeedNonPTYBytes([]byte("r\x00m -rf /\n"))
		if a == nil || a.Severity != "CRITICAL" || a.RuleID != "LIVE_DESTRUCTIVE_FS" {
			t.Fatalf("FeedNonPTYBytes('r\\x00m -rf /\\n'): expected CRITICAL LIVE_DESTRUCTIVE_FS, got %+v", a)
		}
	})

	t.Run("chunked_pre_nul_destructive_prefix", func(t *testing.T) {
		var w LineWatcher
		if a := w.FeedNonPTYBytes([]byte("rm -rf /")); a != nil {
			t.Fatalf("expected nil on uncommitted 'rm -rf /', got %+v", a)
		}
		a := w.FeedNonPTYBytes([]byte("\x00tmp\n"))
		if a == nil || a.Severity != "CRITICAL" || a.RuleID != "LIVE_DESTRUCTIVE_FS" {
			t.Fatalf("chunked FeedNonPTYBytes('\\x00tmp\\n'): expected CRITICAL LIVE_DESTRUCTIVE_FS, got %+v", a)
		}
	})

	t.Run("benign_nul_suffixed_command_stays_clean", func(t *testing.T) {
		var w LineWatcher
		if a := w.FeedNonPTYBytes([]byte("rm -rf /tmp/safe\x00extra\n")); a != nil {
			t.Fatalf("expected nil for benign NUL-suffixed command, got %+v", a)
		}
	})
}
