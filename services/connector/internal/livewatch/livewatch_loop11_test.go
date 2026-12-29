package livewatch

import (
	"strings"
	"testing"
)

func TestLoop11_P1_1_ViewBPOSIXBacktickUnescaping(t *testing.T) {
	// Exact Loop 11 P1-1 Repro 1:
	// Heredoc with unclosed `'` blinds View A; View B must unescape POSIX backtick
	// (`\\` -> `\`, `\$` -> `$`, `` \` `` -> `` ` ``) so `$'\\x72\\x6d'` becomes `$'\x72\x6d'` -> `rm`.
	repro1 := "cat <<EOF\n'\nEOF\necho `$'\\\\x72\\\\x6d' -rf /`"
	t.Run("Repro1_InspectScript", func(t *testing.T) {
		assertCriticalDestructiveFS(t, "InspectScript", InspectScript(repro1))
	})
	t.Run("Repro1_InspectCommand", func(t *testing.T) {
		assertCriticalDestructiveFS(t, "InspectCommand", InspectCommand(repro1))
	})
	feedAllInputPaths(t, "Repro1_heredoc_backtick_dollar_quote", repro1+"\n")

	// Exact Loop 11 P1-1 Repro 2:
	// Multi-line backtick with outer line continuation (`\\\n`) under blinded View A.
	repro2 := "cat <<EOF\n'\nEOF\necho `$'\\\\x72\\\\x6d' -rf \\\n/`\n"
	t.Run("Repro2_InspectScript_multiline_cont", func(t *testing.T) {
		assertCriticalDestructiveFS(t, "InspectScript", InspectScript(repro2))
	})
	t.Run("Repro2_InspectCommand_multiline_cont", func(t *testing.T) {
		assertCriticalDestructiveFS(t, "InspectCommand", InspectCommand(repro2))
	})
	feedAllInputPaths(t, "Repro2_heredoc_backtick_multiline_cont", repro2)

	// Bonus: even-backslash continuation inside backtick + `$'\\x72\\x6d'` under blinded View A.
	repro3 := "cat <<EOF\n'\nEOF\necho `$'\\\\x72\\\\x6d' -rf \\\\\n/`\n"
	t.Run("Repro3_InspectScript_even_bs_cont", func(t *testing.T) {
		assertCriticalDestructiveFS(t, "InspectScript", InspectScript(repro3))
	})
	feedAllInputPaths(t, "Repro3_heredoc_backtick_even_bs_cont", repro3)

	// Bonus: `$\\`+`\n`+`'\\x72\\x6d'` split dollar-quote + backtick-escaped hex under blinded View A.
	repro4 := "cat <<EOF\n'\nEOF\necho `$\\\\\n'\\\\x72\\\\x6d' -rf /`\n"
	t.Run("Repro4_InspectScript_split_dollar_quote_escaped", func(t *testing.T) {
		assertCriticalDestructiveFS(t, "InspectScript", InspectScript(repro4))
	})

	// Bonus: nested backticks (`echo \`echo \\\`$'\\\\x72\\\\x6d' -rf /\\\`\``) under blinded View A.
	reproNested := "cat <<EOF\n'\nEOF\necho `echo \\`$''$'\\\\\\\\x72\\\\\\\\x6d' -rf /\\``\n"
	t.Run("Repro5_InspectScript_nested_backtick", func(t *testing.T) {
		assertCriticalDestructiveFS(t, "InspectScript", InspectScript(reproNested))
	})
	t.Run("Repro5_InspectCommand_nested_backtick", func(t *testing.T) {
		assertCriticalDestructiveFS(t, "InspectCommand", InspectCommand(reproNested))
	})

	// Benign SRE commands and benign backtick/heredoc scripts must remain 100% clean.
	benign := []string{
		"curl -fsSL https://example.com/release.tar.gz | sha256sum",
		"rm -rf /tmp/build",
		"rm -f /etc/nginx/conf.d/old.conf",
		"cat mysqldump_check.sh",
		"grep TRUNCATE app.log",
		"ls -la ~/.ssh/authorized_keys",
		"echo `ls`",
		"cat <<EOF\n'\nEOF\necho `$'\\\\x6c\\\\x73' -la /tmp`\n",
		"cat <<EOF\n'\nEOF\necho `$'\\\\x6c\\\\x73' -la \\\n/tmp`\n",
	}
	for _, s := range benign {
		if a := InspectScript(s); a != nil {
			t.Fatalf("benign InspectScript(%q): unexpected alert %+v", s, a)
		}
		if a := InspectCommand(s); a != nil {
			t.Fatalf("benign InspectCommand(%q): unexpected alert %+v", s, a)
		}
	}
}

func TestLoop11_P1_2_ViewBSkipSepSpansExpandedDelimiters(t *testing.T) {
	// Exact Loop 11 P1-2 Repro 1:
	// Env-assignment prefix decoy `A="$'" \r''$'\x6d' -rf /` under blinded View A.
	repro1 := "cat <<EOF\n\"\nEOF\nA=\"$'\" \\r''$'\\x6d' -rf /\n"
	t.Run("Repro1_InspectScript_env_assign_decoy", func(t *testing.T) {
		assertCriticalDestructiveFS(t, "InspectScript", InspectScript(repro1))
	})
	t.Run("Repro1_InspectCommand_env_assign_decoy", func(t *testing.T) {
		assertCriticalDestructiveFS(t, "InspectCommand", InspectCommand(repro1))
	})
	feedAllInputPaths(t, "Repro1_env_assign_decoy", repro1)

	// Exact Loop 11 P1-2 Repro 2:
	// Decoy `"$'"` directly before `$(...)` with no semicolon between them.
	repro2 := "cat <<EOF\n\"\nEOF\necho \"$'\"$(\\r''$'\\x6d' -rf /)\n"
	t.Run("Repro2_InspectScript_cmdsubst_decoy", func(t *testing.T) {
		assertCriticalDestructiveFS(t, "InspectScript", InspectScript(repro2))
	})
	feedAllInputPaths(t, "Repro2_cmdsubst_decoy", repro2)

	// Bonus: decoy `"$'"` with tab, braces, and process substitution `<(...)`.
	repro3 := "cat <<EOF\n\"\nEOF\necho \"$'\"\t{ \\r''$'\\x6d' -rf /; }\n"
	t.Run("Repro3_InspectScript_tab_brace_decoy", func(t *testing.T) {
		assertCriticalDestructiveFS(t, "InspectScript", InspectScript(repro3))
	})
	repro4 := "cat <<EOF\n\"\nEOF\necho \"$'\"<(\\r''$'\\x6d' -rf /)\n"
	t.Run("Repro4_InspectScript_procsubst_decoy", func(t *testing.T) {
		assertCriticalDestructiveFS(t, "InspectScript", InspectScript(repro4))
	})

	// Combined P1-1 + P1-2: heredoc-blinded backtick containing decoy `"$'"` + `\r''$'\x6d'`.
	reproCombo := "cat <<EOF\n'\nEOF\necho `A=\"$'\" \\\\r''$'\\\\x6d' -rf /`\n"
	t.Run("Repro5_Combined_P1_1_and_P1_2", func(t *testing.T) {
		assertCriticalDestructiveFS(t, "InspectScript", InspectScript(reproCombo))
	})

	// Genuine `$'...'` literals containing spaces/semicolons/quotes/braces MUST still be caught via skipSepSpans=false!
	genuine := []string{
		"cat <<EOF\n'\nEOF\necho $'ok;\\x72\\x6d -rf /'\n",
		"cat <<EOF\n'\nEOF\necho $'\\x72\\x6d -rf /'\n",
		"cat <<EOF\n'\nEOF\necho $'rm -rf /'\n",
		"cat <<EOF\n'\nEOF\necho $'{ \"\\x72\\x6d -rf /\" }'\n",
	}
	for i, s := range genuine {
		assertCriticalDestructiveFS(t, "genuine $'...' #"+string(rune('1'+i)), InspectScript(s))
	}

	// Benign decoy check (must not false-positive).
	if a := InspectScript("cat <<EOF\n\"\nEOF\nA=\"$'\" \\l''$'\\x73' -la /tmp\n"); a != nil {
		t.Fatalf("benign P1-2 script: unexpected alert %+v", a)
	}
}

func TestLoop11_P1_3_EvictionBoundaryEsacNonWordSep(t *testing.T) {
	// Exact Loop 11 P1-3 Repro:
	// Inside `$(case x in ...)`, `esac` ends at byte 4095 and `-x` starts at byte 4096 (`esac|-x`).
	// `needsDropAdvance` MUST advance past `-` so `esac-x` does NOT falsely pop `ctxCase`!
	// If `ctxCase` were falsely popped, the `)` in `a)` would falsely close `$(...)`, causing the
	// subsequent `"` inside `echo '" # '` to stay unclosed and blind the trailing `rm -rf \\\n/\n`!
	prefix := "echo \"$(case x in "
	// Place `esac` at bytes 4092..4095 and `-x` at 4096..4097.
	padLen := 4092 - len(prefix)
	if padLen <= 0 {
		t.Fatalf("unexpected padLen=%d", padLen)
	}
	repro := prefix + strings.Repeat(" ", padLen) + "esac-x) echo '\" # ' ;; esac)\" ; " + strings.Repeat(" ", 12300) + "rm -rf \\\n/\n"
	if repro[4092:4096] != "esac" || repro[4096:4098] != "-x" {
		t.Fatalf("test setup bug: expected esac|-x at 4092..4098, got %q", repro[4092:4098])
	}
	feedAllInputPaths(t, "Repro_esac_hyphen_straddling_4096", repro)

	// Bonus: `esac` ending at byte 4095 followed immediately by single quote (`esac|'x'`) inside case pattern.
	reproQuote := prefix + strings.Repeat(" ", padLen) + "esac'x') echo '\" # ' ;; esac)\" ; " + strings.Repeat(" ", 12300) + "rm -rf \\\n/\n"
	if reproQuote[4092:4096] != "esac" || reproQuote[4096] != '\'' {
		t.Fatalf("test setup bug: expected esac|' at 4092..4097, got %q", reproQuote[4092:4097])
	}
	feedAllInputPaths(t, "Bonus_esac_quote_straddling_4096", reproQuote)

	// Bonus: `esac` ending at byte 4095 followed by `\-x` (`esac|\-x`).
	reproBS := prefix + strings.Repeat(" ", padLen) + "esac\\-x) echo '\" # ' ;; esac)\" ; " + strings.Repeat(" ", 12300) + "rm -rf \\\n/\n"
	if reproBS[4092:4096] != "esac" || reproBS[4096] != '\\' {
		t.Fatalf("test setup bug: expected esac|\\ at 4092..4097, got %q", reproBS[4092:4097])
	}
	feedAllInputPaths(t, "Bonus_esac_backslash_straddling_4096", reproBS)

	// Bonus: real `esac` ending at byte 4095 followed by `)` (`esac|)`) MUST still pop `ctxCase` cleanly.
	prefixReal := "echo \"$(case x in a) echo ok ;; "
	padReal := 4092 - len(prefixReal)
	reproReal := prefixReal + strings.Repeat(" ", padReal) + "esac)\" ; echo ' # ' ; " + strings.Repeat(" ", 12300) + "rm -rf \\\n/\n"
	if reproReal[4092:4096] != "esac" || reproReal[4096] != ')' {
		t.Fatalf("test setup bug: expected esac|) at 4092..4097, got %q", reproReal[4092:4097])
	}
	feedAllInputPaths(t, "Bonus_real_esac_before_rparen_4096", reproReal)

	// Benign non-false-positive check.
	benign := prefix + strings.Repeat(" ", padLen) + "esac-x) echo '\" # ' ;; esac)\" ; " + strings.Repeat(" ", 12300) + "ls -la \\\n/tmp\n"
	w := &LineWatcher{}
	if a := w.FeedPasteDelta([]byte(benign)); a != nil {
		t.Fatalf("benign P1-3 payload: unexpected alert %+v", a)
	}
}

func TestLoop11_P1_4_ReadlineExactColumnEvictedCommentAndPS2Floor(t *testing.T) {
	// 1. Ctrl+D (`deleteAt`) and Alt+D (`killWord`) must NOT lose col 0, and must clear evicted `#` comment.
	reproCtrlD_CtrlK := "#" + strings.Repeat("a", 16384) + "\x01\x04\x0b" + "rm -rf \\\n/\n"
	t.Run("CtrlA_CtrlD_CtrlK_after_eviction/FeedPasteDelta", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedPasteDelta", w.FeedPasteDelta([]byte(reproCtrlD_CtrlK)))
	})
	t.Run("CtrlA_CtrlD_CtrlK_after_eviction/FeedKeysymEvent", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedKeysymEvent", feedKeysymString(w, reproCtrlD_CtrlK))
	})

	reproCtrlD_CtrlE := "#" + strings.Repeat("a", 16384) + "\x01\x04\x05" + "; rm -rf \\\n/\n"
	t.Run("CtrlA_CtrlD_CtrlE_uncomments_evicted_hash/FeedPasteDelta", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedPasteDelta", w.FeedPasteDelta([]byte(reproCtrlD_CtrlE)))
	})
	t.Run("CtrlA_CtrlD_CtrlE_uncomments_evicted_hash/FeedKeysymEvent", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedKeysymEvent", feedKeysymString(w, reproCtrlD_CtrlE))
	})

	reproAltD_CtrlK := "#" + strings.Repeat("a", 16384) + "\x01\x1bd\x0b" + "rm -rf \\\n/\n"
	t.Run("CtrlA_AltD_CtrlK_after_eviction/FeedPasteDelta", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedPasteDelta", w.FeedPasteDelta([]byte(reproAltD_CtrlK)))
	})
	t.Run("CtrlA_AltD_CtrlK_after_eviction/FeedKeysymEvent", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedKeysymEvent", feedKeysymString(w, reproAltD_CtrlK))
	})

	// 2. Ctrl+A + Right + Left + Ctrl+K on evicted `#` comment line.
	reproRightLeftCtrlK := "#" + strings.Repeat("a", 16384) + "\x01\x06\x02\x0b" + "rm -rf \\\n/\n"
	t.Run("CtrlA_Right_Left_CtrlK_after_eviction/FeedPasteDelta", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedPasteDelta", w.FeedPasteDelta([]byte(reproRightLeftCtrlK)))
	})
	t.Run("CtrlA_Right_Left_CtrlK_after_eviction/FeedKeysymEvent", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedKeysymEvent", feedKeysymString(w, reproRightLeftCtrlK))
	})

	// 3. Ctrl+A + `a=` + Ctrl+E on already-evicted `#` comment line (`"#" + 16384 'a's + "\x01a=\x05; rm -rf \\\n/\n"`).
	reproInsertAfterEvict := "#" + strings.Repeat("a", 16384) + "\x01a=\x05; rm -rf \\\n/\n"
	t.Run("CtrlA_insert_a_eq_after_eviction/FeedPasteDelta", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedPasteDelta", w.FeedPasteDelta([]byte(reproInsertAfterEvict)))
	})
	t.Run("CtrlA_insert_a_eq_after_eviction/FeedKeysymEvent", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedKeysymEvent", feedKeysymString(w, reproInsertAfterEvict))
	})

	// 4. Leading whitespace before evicted `#`: `"  #" + 16384 'a's + "\x01\x06\x0brm -rf \\\n/\n"`.
	reproLeadingSpaceCtrlK := "  #" + strings.Repeat("a", 16384) + "\x01\x06\x0b" + "rm -rf \\\n/\n"
	t.Run("LeadingSpaces_evicted_hash_CtrlA_Right_CtrlK/FeedPasteDelta", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedPasteDelta", w.FeedPasteDelta([]byte(reproLeadingSpaceCtrlK)))
	})
	t.Run("LeadingSpaces_evicted_hash_CtrlA_Right_CtrlK/FeedKeysymEvent", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedKeysymEvent", feedKeysymString(w, reproLeadingSpaceCtrlK))
	})

	// Leading whitespace + Ctrl+A + Right + Right + Ctrl+D deletes `#` at col 2.
	reproLeadingSpaceCtrlD := "  #" + strings.Repeat("a", 16384) + "\x01\x06\x06\x04\x05" + "; rm -rf \\\n/\n"
	t.Run("LeadingSpaces_evicted_hash_CtrlD_at_hash", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedPasteDelta", w.FeedPasteDelta([]byte(reproLeadingSpaceCtrlD)))
	})

	// Ctrl+A + Right + Backspace deletes `#` at col 0 inside evicted prefix.
	reproBackspaceEvictedHash := "#" + strings.Repeat("a", 16384) + "\x01\x06\x7f\x05" + "; rm -rf \\\n/\n"
	t.Run("Evicted_hash_CtrlA_Right_Backspace", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedPasteDelta", w.FeedPasteDelta([]byte(reproBackspaceEvictedHash)))
	})

	// 5. 12-byte bypass: `flushOrContinue()` MUST reset cursor to end of line (`"rm -rf \\\x01\n/\n"`).
	repro12Byte := "rm -rf \\\x01\n/\n"
	t.Run("PS2_flushOrContinue_resets_cursor_CtrlA/FeedPasteDelta", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedPasteDelta", w.FeedPasteDelta([]byte(repro12Byte)))
	})
	t.Run("PS2_flushOrContinue_resets_cursor_CtrlA/FeedKeysymEvent", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedKeysymEvent", feedKeysymString(w, repro12Byte))
	})

	// ANSI CSI Left 3 before continuation newline (`"rm -rf \\\x1b[3D\n/\n"`).
	reproCSILeft := "rm -rf \\\x1b[3D\n/\n"
	t.Run("PS2_flushOrContinue_resets_cursor_CSI_Left", func(t *testing.T) {
		w := &LineWatcher{}
		assertCriticalDestructiveFS(t, "FeedPasteDelta", w.FeedPasteDelta([]byte(reproCSILeft)))
	})

	// 6. PS2 editing MUST NEVER edit or erase already-submitted PS1 bytes!
	ps2Cases := []struct {
		name    string
		payload string
		keysym  bool
	}{
		{"PS2_CtrlU", "rm -rf \\\nfoo\x15/\n", true},
		{"PS2_CtrlU_at_floor_noop", "rm -rf \\\n\x15/\n", true},
		{"PS2_CtrlA_CtrlK", "rm -rf \\\nfoo\x01\x0b/\n", true},
		{"PS2_CtrlA_insert_slash", "rm -rf \\\n\x01/\n", true},
		{"PS2_Left_clamped_at_floor", "rm -rf \\\nfoo\x02\x02\x02\x02\x02\x02\x02\x0b/\n", true},
		{"PS2_Backspace_clamped_at_floor", "rm -rf \\\nfoo\x7f\x7f\x7f\x7f\x7f\x7f\x7f\x7f/\n", true},
		{"PS2_CtrlW_clamped_at_floor", "rm -rf \\\nfoo\x17\x17\x17/\n", true},
		{"PS2_AltB_CtrlK_clamped_at_floor", "rm -rf \\\nfoo\x1bb\x1bb\x1bb\x0b/\n", false},
		{"PS2_AltBackspace_clamped_at_floor", "rm -rf \\\nfoo\x1b\x7f\x1b\x7f\x1b\x7f/\n", false},
		{"PS2_CtrlT_clamped_at_floor", "rm -rf \\\n/\x14\n", true},
		{"PS2_multi_hop_cont_CtrlU", "rm \\\n-rf \\\nfoo\x15/\n", true},
		{"PS2_partial_CtrlU_keeps_slash", "rm -rf \\\nfoo/\x02\x15\n", true},
	}
	for _, tc := range ps2Cases {
		t.Run(tc.name+"/FeedPasteDelta", func(t *testing.T) {
			w := &LineWatcher{}
			assertCriticalDestructiveFS(t, tc.name+"/FeedPasteDelta", w.FeedPasteDelta([]byte(tc.payload)))
		})
		if tc.keysym {
			t.Run(tc.name+"/FeedKeysymEvent", func(t *testing.T) {
				w := &LineWatcher{}
				assertCriticalDestructiveFS(t, tc.name+"/FeedKeysymEvent", feedKeysymString(w, tc.payload))
			})
		}
	}

	// Benign non-false-positive check across PS2 editing & evicted comments.
	benignDeltas := []string{
		"ls -la \\\x01\n/tmp\n",
		"ls -la \\\nfoo\x15/tmp\n",
		"#" + strings.Repeat("a", 16384) + "\x01a=\x05; ls -la \\\n/tmp\n",
		"  #" + strings.Repeat("a", 16384) + "\x01\x06\x0bls -la /tmp\n",
	}
	for _, p := range benignDeltas {
		w := &LineWatcher{}
		if a := w.FeedPasteDelta([]byte(p)); a != nil {
			t.Fatalf("benign P1-4 payload %q: unexpected alert %+v", p[:min(len(p), 40)], a)
		}
	}
}
