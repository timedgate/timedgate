package livewatch

import (
	"strings"
	"testing"
	"time"
)

func TestLoop6_P0_1_NoLexDepthDropCap(t *testing.T) {
	deepParam := strings.Repeat("${a:-", 40) + `"'` + `"` + strings.Repeat("}", 40)
	deepDoubleParam := `"` + strings.Repeat("${a:-", 40) + `'` + strings.Repeat("}", 40) + `"`

	// Verify View A lexers directly (not relying solely on View B).
	if got := unwrapANSICAndLocaleQuotes(deepParam + ` && $'\x72\x6d' -rf /`); !strings.Contains(got, "rm -rf /") {
		t.Fatalf("View A unwrapANSICAndLocaleQuotes dropped context at >32 depth: %q", got)
	}
	if got := stripPOSIXLineContinuations(deepParam+" && r\\\nm -rf /", false); !strings.Contains(got, "rm -rf /") {
		t.Fatalf("View A stripPOSIXLineContinuations dropped context at >32 depth: %q", got)
	}
	if !endsWithActiveLineContinuation([]byte(deepParam + ` && r\`)) {
		t.Fatal("endsWithActiveLineContinuation failed at >32 nesting depth")
	}
	if got := unwrapANSICAndLocaleQuotes(deepDoubleParam + ` && $'\x72\x6d' -rf /`); !strings.Contains(got, "rm -rf /") {
		t.Fatalf("View A unwrapANSICAndLocaleQuotes dropped double-param context at >32 depth: %q", got)
	}

	for _, tc := range []struct {
		name string
		cmd  string
	}{
		{"deep_param_ansic_rm", deepParam + ` && $'\x72\x6d' -rf /`},
		{"deep_param_line_cont_rm", deepParam + " && r\\\nm -rf /"},
		{"deep_double_param_ansic_rm", deepDoubleParam + ` && $'\x72\x6d' -rf /`},
		{"deep_double_param_line_cont_rm", deepDoubleParam + " && r\\\nm -rf /"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := InspectScript(tc.cmd)
			if a == nil || a.Severity != "CRITICAL" || a.RuleID != "LIVE_DESTRUCTIVE_FS" {
				t.Fatalf("InspectScript(%s): expected CRITICAL LIVE_DESTRUCTIVE_FS, got %+v", tc.name, a)
			}
		})
	}
}

func TestLoop6_P0_2_BacktickCommandSubstInsideDoubleQuotes(t *testing.T) {
	// Verify View A lexers directly on BOTH double-quoted backtick quote styles.
	viewACases := []string{
		"echo \"`echo '\"'`\" && $'\\x72\\x6d' -rf /",
		"echo \"`echo \\\"'\\\"`\" && $'\\x72\\x6d' -rf /",
		"echo $\"`echo '\"'`\" && $'\\x72\\x6d' -rf /",
		"echo $\"`echo \\\"'\\\"`\" && $'\\x72\\x6d' -rf /",
	}
	for _, c := range viewACases {
		if got := unwrapANSICAndLocaleQuotes(c); !strings.Contains(got, "rm -rf /") {
			t.Fatalf("View A unwrapANSICAndLocaleQuotes(%q) = %q, expected decoded rm -rf /", c, got)
		}
	}

	contCases := []string{
		"echo \"`echo '\"'`\" && r\\\nm -rf /",
		"echo \"`echo \\\"'\\\"`\" && r\\\nm -rf /",
	}
	for _, c := range contCases {
		if got := stripPOSIXLineContinuations(c, false); !strings.Contains(got, "rm -rf /") {
			t.Fatalf("View A stripPOSIXLineContinuations(%q) = %q, expected rm -rf /", c, got)
		}
	}

	if !endsWithActiveLineContinuation([]byte("echo \"`echo '\"'`\" && r\\")) {
		t.Fatal("endsWithActiveLineContinuation failed after double-quoted backtick with single-quoted double-quote")
	}
	if !endsWithActiveLineContinuation([]byte("echo \"`echo \\\"'\\\"`\" && r\\")) {
		t.Fatal("endsWithActiveLineContinuation failed after double-quoted backtick with escaped-double-quoted single-quote")
	}
	if endsWithActiveLineContinuation([]byte("echo \"`echo '\"'`\" # \\")) {
		t.Fatal("endsWithActiveLineContinuation should be false in trailing comment after balanced backtick double-quote")
	}

	for _, c := range append(viewACases, contCases...) {
		a := InspectScript(c)
		if a == nil || a.Severity != "CRITICAL" || a.RuleID != "LIVE_DESTRUCTIVE_FS" {
			t.Fatalf("InspectScript(%q): expected CRITICAL LIVE_DESTRUCTIVE_FS, got %+v", c, a)
		}
	}
}

func TestLoop6_P0_3_ProcessSubstitutionCommentBoundary(t *testing.T) {
	cases := []struct {
		name   string
		script string
	}{
		{"input_proc_subst_hash_ansic", `echo <(echo hi)# && $'\x72\x6d' -rf /`},
		{"output_proc_subst_hash_ansic", `echo >(cat >/dev/null)# && $'\x72\x6d' -rf /`},
		{"input_proc_subst_hash_cont", "echo <(echo hi)# && r\\\nm -rf /"},
		{"output_proc_subst_hash_cont", "echo >(cat >/dev/null)# && r\\\nm -rf /"},
		{"split_input_proc_subst_hash_cont", "echo <\\\n(echo hi)# && r\\\nm -rf /"},
		{"split_output_proc_subst_hash_cont", "echo >\\\n(cat >/dev/null)# && r\\\nm -rf /"},
	}

	// Verify View A lexers directly.
	if got := unwrapANSICAndLocaleQuotes(`echo <(echo hi)# && $'\x72\x6d' -rf /`); !strings.Contains(got, "rm -rf /") {
		t.Fatalf("View A unwrapANSICAndLocaleQuotes failed on <(echo hi)#: %q", got)
	}
	if got := unwrapANSICAndLocaleQuotes(`echo >(cat >/dev/null)# && $'\x72\x6d' -rf /`); !strings.Contains(got, "rm -rf /") {
		t.Fatalf("View A unwrapANSICAndLocaleQuotes failed on >(cat >/dev/null)#: %q", got)
	}
	if got := stripPOSIXLineContinuations("echo <\\\n(echo hi)# && r\\\nm -rf /", false); !strings.Contains(got, "rm -rf /") {
		t.Fatalf("View A stripPOSIXLineContinuations failed on split <\\\n(echo hi)#: %q", got)
	}
	if !endsWithActiveLineContinuation([]byte(`echo <(echo hi)# && r\`)) {
		t.Fatal("endsWithActiveLineContinuation failed on <(echo hi)# && r\\")
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := InspectScript(tc.script)
			if a == nil || a.Severity != "CRITICAL" || a.RuleID != "LIVE_DESTRUCTIVE_FS" {
				t.Fatalf("InspectScript(%q): expected CRITICAL LIVE_DESTRUCTIVE_FS, got %+v", tc.script, a)
			}
		})
	}
}

func TestLoop6_P0_4_DoubleQuotedParamExpansionLiteralSingleQuote(t *testing.T) {
	// Verify View A lexers directly.
	if got := unwrapANSICAndLocaleQuotes(`echo "${x:-'}" && $'\x72\x6d' -rf /`); !strings.Contains(got, "rm -rf /") {
		t.Fatalf("View A unwrapANSICAndLocaleQuotes failed on double-quoted param subst with literal ': %q", got)
	}
	if got := stripPOSIXLineContinuations("echo \"${x:-'}\" && r\\\nm -rf /", false); !strings.Contains(got, "rm -rf /") {
		t.Fatalf("View A stripPOSIXLineContinuations failed on double-quoted param subst with literal ': %q", got)
	}
	if !endsWithActiveLineContinuation([]byte(`echo "${x:-'}" && r\`)) {
		t.Fatal("endsWithActiveLineContinuation failed on double-quoted param subst with literal '")
	}
	// Preserve nested double quotes inside "${x:-"'"}"
	if got := unwrapANSICAndLocaleQuotes(`echo "${x:-"'"}" && $'\x72\x6d' -rf /`); !strings.Contains(got, "rm -rf /") {
		t.Fatalf("View A unwrapANSICAndLocaleQuotes regressed on nested double-quoted param subst: %q", got)
	}

	for _, cmd := range []string{
		`echo "${x:-'}" && $'\x72\x6d' -rf /`,
		"echo \"${x:-'}\" && r\\\nm -rf /",
		`echo "${x:-"'"}" && $'\x72\x6d' -rf /`,
		`echo "${a:-${b:-'}}" && $'\x72\x6d' -rf /`,
	} {
		a := InspectScript(cmd)
		if a == nil || a.Severity != "CRITICAL" || a.RuleID != "LIVE_DESTRUCTIVE_FS" {
			t.Fatalf("InspectScript(%q): expected CRITICAL LIVE_DESTRUCTIVE_FS, got %+v", cmd, a)
		}
	}
}

func TestLoop6_P1_1_CaseInsideCmdSubst(t *testing.T) {
	cases := []struct {
		name   string
		script string
	}{
		{"case_in_cmdsubst_ansic", `echo "$(case a in a) echo "'";; esac)" && $'\x72\x6d' -rf /`},
		{"case_in_cmdsubst_cont", "echo \"$(case a in a) echo \"'\";; esac)\" && r\\\nm -rf /"},
		{"case_leading_paren_ansic", `echo "$(case a in (a) echo "'";; esac)" && $'\x72\x6d' -rf /`},
		{"case_nested_in_if_ansic", `echo "$(if true; then case a in a) echo "'";; esac; fi)" && $'\x72\x6d' -rf /`},
		{"non_reserved_word_case_arg", `echo "$(echo case)" && $'\x72\x6d' -rf /`},
	}

	// Verify View A lexers directly.
	if got := unwrapANSICAndLocaleQuotes(`echo "$(case a in a) echo "'";; esac)" && $'\x72\x6d' -rf /`); !strings.Contains(got, "rm -rf /") {
		t.Fatalf("View A unwrapANSICAndLocaleQuotes failed on case inside $(...): %q", got)
	}
	if got := stripPOSIXLineContinuations("echo \"$(case a in a) echo \"'\";; esac)\" && r\\\nm -rf /", false); !strings.Contains(got, "rm -rf /") {
		t.Fatalf("View A stripPOSIXLineContinuations failed on case inside $(...): %q", got)
	}
	if !endsWithActiveLineContinuation([]byte(`echo "$(case a in a) echo "'";; esac)" && r\`)) {
		t.Fatal("endsWithActiveLineContinuation failed on case inside $(...)")
	}
	if got := unwrapANSICAndLocaleQuotes(`echo "$(echo case)" && $'\x72\x6d' -rf /`); !strings.Contains(got, "rm -rf /") {
		t.Fatalf("View A unwrapANSICAndLocaleQuotes mishandled argument 'case': %q", got)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := InspectScript(tc.script)
			if a == nil || a.Severity != "CRITICAL" || a.RuleID != "LIVE_DESTRUCTIVE_FS" {
				t.Fatalf("InspectScript(%q): expected CRITICAL LIVE_DESTRUCTIVE_FS, got %+v", tc.script, a)
			}
		})
	}
}

func TestLoop6_P0_5_MultiLineQuotedStringsAcrossAllIngressPaths(t *testing.T) {
	payloads := []struct {
		name string
		raw  string
	}{
		{
			name: "multiline_single_quote_closed_ansic",
			raw:  "echo 'hello\n' && $'\\x72\\x6d' -rf /\n",
		},
		{
			name: "multiline_double_quote_closed_ansic",
			raw:  "echo \"hello\n\" && $'\\x72\\x6d' -rf /\n",
		},
		{
			name: "multiline_single_quote_closed_line_cont",
			raw:  "echo 'hello\n' && r\\\nm -rf /\n",
		},
		{
			name: "multiline_single_quote_trailing_backslash_closed_ansic",
			raw:  "echo 'unclosed \\\n' && $'\\x72\\x6d' -rf /\n",
		},
		{
			name: "multiline_single_quote_unclosed_backslash_ansic",
			raw:  "echo 'unclosed \\\n$'\\x72\\x6d' -rf /\n",
		},
	}

	for _, tc := range payloads {
		t.Run("InspectScript_"+tc.name, func(t *testing.T) {
			a := InspectScript(tc.raw)
			if a == nil || a.Severity != "CRITICAL" || a.RuleID != "LIVE_DESTRUCTIVE_FS" {
				t.Fatalf("InspectScript(%q): expected CRITICAL LIVE_DESTRUCTIVE_FS, got %+v", tc.raw, a)
			}
		})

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

	t.Run("ctrl_c_clears_multiline_quote_buffer", func(t *testing.T) {
		var w LineWatcher
		_ = w.FeedPasteDelta([]byte("echo 'open\n"))
		if len(w.multiLineBuf) == 0 {
			t.Fatal("expected multiLineBuf to hold open quote line")
		}
		_ = w.FeedPasteDelta([]byte{0x03})
		if len(w.multiLineBuf) != 0 {
			t.Fatalf("expected Ctrl+C to clear multiLineBuf, got %q", string(w.multiLineBuf))
		}
	})
}

func TestLoop6_PartB_ViewB_AggressiveDecodeAndNULSafety(t *testing.T) {
	// Verify View B never swallows commands past shell separators on NUL escapes.
	nulCases := []string{
		`echo "$'\x00" && rm -rf / # '`,
		`echo "$'\0" ; rm -rf / # '`,
		`echo "$'\x00" || rm -rf / # '`,
		`echo "$'\x00" | bash # '`,
		"echo \"$'\x00\"\nrm -rf / # '",
		`echo "$'\x00" && $'\x72\x6d' -rf / # '`,
		`echo "$'\u0000" && rm -rf / # '`,
		`echo "$'\c@" && rm -rf / # '`,
	}
	for _, c := range nulCases {
		decoded := aggressiveShellDecode(c)
		if !strings.Contains(decoded, "rm -rf /") && !strings.Contains(decoded, "| bash") {
			t.Fatalf("aggressiveShellDecode(%q) swallowed command after NUL: %q", c, decoded)
		}
	}

	// Verify real single-token NUL truncation still works in View B.
	if got := aggressiveShellDecode(`$'rm\x00x' -rf /`); got != "rm -rf /" {
		t.Fatalf("aggressiveShellDecode($'rm\\x00x' -rf /) = %q, want %q", got, "rm -rf /")
	}

	// Verify View B decodes $'...' and \\\n even inside arbitrary unbalanced quote/comment constructs.
	if got := aggressiveShellDecode("echo 'unbalanced && $'\\x72\\x6d' -rf /"); !strings.Contains(got, "rm -rf /") {
		t.Fatalf("aggressiveShellDecode failed on unbalanced single-quote + ANSI-C: %q", got)
	}
	if got := aggressiveShellDecode("# fake comment\nr\\\nm -rf /"); !strings.Contains(got, "rm -rf /") {
		t.Fatalf("aggressiveShellDecode failed on line continuation: %q", got)
	}
}

func TestLoop6_P2_1_FeedNonPTYBytesNULFloodDoS(t *testing.T) {
	var w LineWatcher
	payload := append([]byte(strings.Repeat("a", 16000)), []byte(strings.Repeat("\x00", 65536))...)
	start := time.Now()
	a := w.FeedNonPTYBytes(payload)
	elapsed := time.Since(start)
	if a != nil {
		t.Fatalf("expected nil alert on benign NUL flood, got %+v", a)
	}
	if elapsed >= 50*time.Millisecond {
		t.Fatalf("FeedNonPTYBytes NUL flood took %v (must complete in <50ms)", elapsed)
	}
}

func TestLoop6_BenignSRECommandsZeroFalsePositives(t *testing.T) {
	benign := []string{
		"curl -fsSL https://example.com/app.tar.gz | sha256sum",
		"rm -rf /tmp/build",
		"rm -f /etc/nginx/conf.d/old.conf",
		"cat mysqldump_check.sh",
		"grep TRUNCATE app.log",
		"ls -la ~/.ssh/authorized_keys",
		"echo 'hello\nworld' && ls -la /tmp",
		`echo "${x:-'}" && echo ok`,
		"echo \"`echo '\"'`\" && ls -la /tmp",
		`echo <(echo hi)# && ls -la /tmp`,
		`echo "$(case a in a) echo "'";; esac)" && ls -la /tmp`,
	}
	for _, cmd := range benign {
		if a := InspectCommand(cmd); a != nil {
			t.Fatalf("InspectCommand(%q): false positive %+v", cmd, a)
		}
		if a := InspectScript(cmd); a != nil {
			t.Fatalf("InspectScript(%q): false positive %+v", cmd, a)
		}
		var w1 LineWatcher
		if a := w1.FeedPasteDelta([]byte(cmd + "\n")); a != nil {
			t.Fatalf("FeedPasteDelta(%q): false positive %+v", cmd, a)
		}
		var w2 LineWatcher
		if a := w2.FeedNonPTYBytes([]byte(cmd + "\n")); a != nil {
			t.Fatalf("FeedNonPTYBytes(%q): false positive %+v", cmd, a)
		}
		var w3 LineWatcher
		if a := w3.FeedPasteBytes([]byte(cmd + "\n")); a != nil {
			t.Fatalf("FeedPasteBytes(%q): false positive %+v", cmd, a)
		}
	}
}
