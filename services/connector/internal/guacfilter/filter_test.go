package guacfilter

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestStreamFilterReassemblesSplitAndBatchedInstructions(t *testing.T) {
	f := &StreamFilter{AllowPaste: true}

	// Attacker prepends 3.nop; and splits a key instruction across two WebSocket frames
	ev1, err := f.Feed([]byte("3.nop;3.key,3.114,"))
	if err != nil {
		t.Fatalf("Feed part 1 failed: %v", err)
	}
	if len(ev1) != 1 || ev1[0].Opcode != "nop" {
		t.Fatalf("expected only complete nop in part 1, got %+v", ev1)
	}

	ev2, err := f.Feed([]byte("1.1;3.key,3.109,1.1;"))
	if err != nil {
		t.Fatalf("Feed part 2 failed: %v", err)
	}
	if len(ev2) != 2 || !ev2[0].KeyPressed || ev2[0].Keysym != 114 || ev2[1].Keysym != 109 {
		t.Fatalf("expected both reassembled key presses ('r','m'), got %+v", ev2)
	}
}

func TestStreamFilterBlocksForbiddenOpcodesAndOversizedDisplay(t *testing.T) {
	f := &StreamFilter{AllowPaste: false}

	// Forbidden opcodes: file, pipe, argv, audio, clipboard (when AllowPaste=false), huge size
	payload := strings.Join([]string{
		"4.file,1.1,10.text/plain,8.evil.txt;",
		"4.pipe,1.2,10.text/plain,4.bash;",
		"4.argv,1.3,10.text/plain,4.host;",
		"5.audio,1.5,9.audio/L16;",
		"4.size,5.99999,5.99999;",
		"9.clipboard,1.4,10.text/plain;",
		"4.size,4.1280,3.720;",
	}, "")
	evs, err := f.Feed([]byte(payload))
	if err != nil {
		t.Fatalf("Feed failed: %v", err)
	}
	if len(evs) != 1 || evs[0].Opcode != "size" {
		t.Fatalf("expected ONLY bounded 1280x720 size instruction to pass, got %+v", evs)
	}
}

func TestStreamFilterAccumulatesChunkedPasteForLivewatch(t *testing.T) {
	f := &StreamFilter{AllowPaste: true}
	p1 := base64.StdEncoding.EncodeToString([]byte("rm -rf "))
	p2 := base64.StdEncoding.EncodeToString([]byte("/etc"))
	frame := "9.clipboard,1.1,10.text/plain;" +
		"4.blob,1.1," + itoa(len(p1)) + "." + p1 + ";" +
		"4.blob,1.1," + itoa(len(p2)) + "." + p2 + ";" +
		"3.end,1.1;"
	evs, err := f.Feed([]byte(frame))
	if err != nil {
		t.Fatalf("Feed paste failed: %v", err)
	}
	var sawFull bool
	for _, ev := range evs {
		if strings.Contains(string(ev.PasteBytes), "rm -rf /etc") {
			sawFull = true
		}
	}
	if !sawFull {
		t.Fatalf("expected accumulated paste bytes to contain 'rm -rf /etc', got %+v", evs)
	}
}

func TestAllowServerInstructionBlocksExfilChannels(t *testing.T) {
	for _, bad := range []string{
		"9.clipboard,1.1,10.text/plain;",
		"4.file,1.2,24.application/octet-stream,6.db.sql;",
		"4.pipe,1.3,10.text/plain,3.out;",
		"10.filesystem,1.4,5.drive;",
	} {
		if AllowServerInstruction([]byte(bad)) {
			t.Fatalf("expected server exfil instruction %q to be blocked", bad)
		}
	}
	if !AllowServerInstruction([]byte("3.img,1.1,2.14,1.0,9.image/png,1.0,1.0;")) {
		t.Fatal("expected normal img instruction to be allowed")
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
