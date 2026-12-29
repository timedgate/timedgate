package livewatch

import (
	"strings"
	"testing"
)

func TestCtrlKeyReleaseAndOverflowAndCSICursorCount(t *testing.T) {
	// 1. Tapping and releasing Control_L (0xFFE3) before typing `sudo su` MUST NOT drop 's'!
	var w LineWatcher
	w.FeedKeysymEvent(0xFFE3, true)  // Ctrl down
	w.FeedKeysymEvent(0xFFE3, false) // Ctrl up (was previously ignored, blinding IPS!)
	for _, ch := range "sudo su" {
		if a := w.FeedKeysymEvent(int(ch), true); a != nil {
			t.Fatalf("unexpected alert before Enter: %+v", a)
		}
		w.FeedKeysymEvent(int(ch), false)
	}
	alert := w.FeedKeysymEvent(0xFF0D, true) // Enter
	if alert == nil || alert.RuleID != "LIVE_PRIV_ESC" {
		t.Fatalf("expected LIVE_PRIV_ESC after Ctrl tap+release + `sudo su`, got %+v", alert)
	}

	// 2. >16384-byte rolling-window padding overflow followed by `; rm -rf /` MUST still be caught!
	var w2 LineWatcher
	longPayload := strings.Repeat("a", 20000) + "; rm -rf /\n"
	alert2 := w2.FeedPasteDelta([]byte(longPayload))
	if alert2 == nil || alert2.Severity != "CRITICAL" {
		t.Fatalf("expected >16384-byte padded critical command to be caught, got %+v", alert2)
	}

	// 3. ANSI CSI numeric repeat count (`\x1b[4D` = move left 4 chars) MUST reassemble command accurately!
	var w3 LineWatcher
	// Type `rm -rf XXXX`, move left 4 (`\x1b[4D`), type `/` -> `rm -rf /XXXX` or `XXXX\x1b[4Dsudo su    \n`
	csiPayload := []byte("XXXX\x1b[4Dsudo su    \n")
	alert3 := w3.FeedPasteDelta(csiPayload)
	if alert3 == nil || alert3.RuleID != "LIVE_PRIV_ESC" {
		t.Fatalf("expected ANSI CSI \\x1b[4D cursor movement to reconstruct `sudo su`, got %+v", alert3)
	}
}
