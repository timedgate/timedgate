package guacfilter

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

func TestGF1_FailClosedKeyOpcode(t *testing.T) {
	f := &StreamFilter{AllowPaste: true}

	malformedKeys := []string{
		"3.key,3.114;",             // missing pressed arg
		"3.key,3.114,1.1,1.0;",     // extra arg
		"3.key,2.-1,1.1;",          // negative keysym
		"3.key,4.+114,1.1;",        // leading plus
		"3.key,4.0114,1.1;",        // leading zero
		"3.key,3.abc,1.1;",         // non-numeric
		"3.key,9.999999999,1.1;",   // exceeds MaxKeysym (0x10FFFFFF)
		"3.key,3.114,1.2;",         // invalid pressed flag
		"3.key,3.114,2.01;",        // non-canonical pressed flag
	}
	for _, bad := range malformedKeys {
		evs, err := f.Feed([]byte(bad))
		if err != nil {
			t.Fatalf("unexpected parse error on malformed key %q: %v", bad, err)
		}
		if len(evs) != 0 {
			t.Fatalf("expected malformed key %q to be DROPPED (never forwarded to guacd!), got %+v", bad, evs)
		}
	}

	// Valid canonical keysyms MUST pass with HasKeyEvent=true
	evs, err := f.Feed([]byte("3.key,1.0,1.0;3.key,3.114,1.1;"))
	if err != nil || len(evs) != 2 || !evs[0].HasKeyEvent || evs[0].Keysym != 0 || evs[0].KeyPressed || !evs[1].HasKeyEvent || evs[1].Keysym != 114 || !evs[1].KeyPressed {
		t.Fatalf("expected valid canonical key events to pass, got %+v err=%v", evs, err)
	}
}

func TestGF2_ServerStreamFilterStrictAllowlistBlocksNestAndUnknown(t *testing.T) {
	sf := &ServerStreamFilter{AllowCopyOut: false}

	// `nest` can smuggle forbidden opcodes inside nested Guacamole streams -> MUST be blocked!
	if sf.Allow([]byte("4.nest,1.0,30.9.clipboard,1.1,10.text/plain;;")) {
		t.Fatal("expected server `nest` opcode to be strictly rejected")
	}
	// Unknown opcodes MUST be rejected fail-closed!
	if sf.Allow([]byte("7.unknown,1.1;")) {
		t.Fatal("expected unknown server opcode to be strictly rejected")
	}
	// Display opcodes in strict allowlist MUST pass!
	for _, okInstr := range []string{
		"4.sync,5.12345;",
		"3.nop;",
		"4.size,1.0,4.1280,3.720;",
		"4.rect,1.0,1.0,1.0,2.10,2.10;",
		"5.cfill,2.14,1.0,3.255,1.0,1.0,3.255;",
		"6.cursor,1.0,1.0,1.0,1.0,1.0,2.16,2.16;",
		"4.name,4.test;",
		"3.ack,1.1,2.OK,1.0;",
		"10.disconnect;",
	} {
		if !sf.Allow([]byte(okInstr)) {
			t.Fatalf("expected allowlisted display instruction %q to pass", okInstr)
		}
	}

	// Clipboard allowed ONLY when AllowCopyOut == true
	sfCopy := &ServerStreamFilter{AllowCopyOut: true}
	if !sfCopy.Allow([]byte("9.clipboard,1.3,10.text/plain;")) {
		t.Fatal("expected server clipboard to be allowed when AllowCopyOut=true")
	}
	if !sfCopy.Allow([]byte("4.blob,1.3,4.dGVz;")) {
		t.Fatal("expected blob on allowed clipboard stream 3 to pass")
	}
	if !sfCopy.Allow([]byte("3.end,1.3;")) {
		t.Fatal("expected end on allowed clipboard stream 3 to pass")
	}
}

func TestGF3_StrictUTF8ContinuationValidation(t *testing.T) {
	invalidFrames := []struct {
		name  string
		frame []byte
	}{
		{"bad_continuation_2byte", []byte("1.\xC2 ;")},
		{"overlong_2byte", []byte("1.\xC0\xAF;")},
		{"utf16_surrogate", []byte("1.\xED\xA0\x80;")},
		{"lone_continuation", []byte("1.\x80;")},
		{"above_max_unicode", []byte("1.\xF4\x90\x80\x80;")},
	}

	for _, tc := range invalidFrames {
		t.Run("client_"+tc.name, func(t *testing.T) {
			f := &StreamFilter{AllowPaste: true}
			if _, err := f.Feed(tc.frame); err == nil {
				t.Fatalf("expected client Feed to reject invalid UTF-8 (%s)", tc.name)
			}
		})
		t.Run("server_"+tc.name, func(t *testing.T) {
			sf := &ServerStreamFilter{}
			if sf.Allow(tc.frame) {
				t.Fatalf("expected server Allow to reject invalid UTF-8 (%s)", tc.name)
			}
		})
	}

	// Valid multi-byte UTF-8 rune split across two WebSocket chunks MUST reassemble cleanly!
	// 4.name,1.🔥;  (🔥 = F0 9F 94 A5 = 1 Unicode code point!)
	f := &StreamFilter{AllowPaste: true}
	part1 := []byte("4.sync,1.\xF0\x9F")
	part2 := []byte("\x94\xA5;")
	evs1, err := f.Feed(part1)
	if err != nil || len(evs1) != 0 {
		t.Fatalf("expected partial UTF-8 rune to buffer cleanly, got len=%d err=%v", len(evs1), err)
	}
	evs2, err := f.Feed(part2)
	if err != nil || len(evs2) != 1 || evs2[0].Opcode != "sync" {
		t.Fatalf("expected split valid UTF-8 rune to reassemble cleanly, got %+v err=%v", evs2, err)
	}
}

func TestGF4_AllowedStreamsFailClosedCapAndNoEvictionUnlock(t *testing.T) {
	sf := &ServerStreamFilter{AllowCopyOut: false}

	// Unsolicited blob/end for a never-opened stream MUST be dropped!
	if sf.Allow([]byte("4.blob,2.42,4.dGVz;")) {
		t.Fatal("expected unsolicited server blob for unopened stream 42 to be dropped")
	}
	if sf.Allow([]byte("3.end,2.42;")) {
		t.Fatal("expected unsolicited server end for unopened stream 42 to be dropped")
	}

	// Block clipboard stream 999
	allowed, ack := sf.AllowWithAck([]byte("9.clipboard,3.999,10.text/plain;"))
	if allowed || string(ack) != "3.ack,3.999,11.Unsupported,3.519;" {
		t.Fatalf("expected blocked clipboard stream 999 with ack 519, got allowed=%v ack=%q", allowed, string(ack))
	}

	// Flood 512 legitimate img streams (hitting MaxAllowedServerStreams)
	for i := 0; i < MaxAllowedServerStreams; i++ {
		id := fmt.Sprintf("%d", i)
		instr := fmt.Sprintf("3.img,%d.%s,2.14,1.0,9.image/png,1.0,1.0;", len(id), id)
		if !sf.Allow([]byte(instr)) {
			t.Fatalf("expected img stream %d to be allowed", i)
		}
	}

	// 513th img stream MUST fail closed (NOT clear map!) and return negative ack
	allowed513, ack513 := sf.AllowWithAck([]byte("3.img,3.600,2.14,1.0,9.image/png,1.0,1.0;"))
	if allowed513 || string(ack513) != "3.ack,3.600,11.Unsupported,3.519;" {
		t.Fatalf("expected 513th stream to fail closed with ack 519, got allowed=%v ack=%q", allowed513, string(ack513))
	}

	// Blocked stream 999 MUST STILL be blocked (flooding NEVER unlocked it!)
	if sf.Allow([]byte("4.blob,3.999,4.dGVz;")) {
		t.Fatal("stream flooding must NEVER unlock blocked stream 999")
	}

	// Closing stream 0 frees a slot, after which stream 600 can open cleanly!
	if !sf.Allow([]byte("3.end,1.0;")) {
		t.Fatal("expected end on allowed stream 0 to succeed")
	}
	if !sf.Allow([]byte("3.img,3.600,2.14,1.0,9.image/png,1.0,1.0;")) {
		t.Fatal("expected stream 600 to open after stream 0 ended")
	}
}

func TestGF5_PerStreamClipboardIsolation(t *testing.T) {
	f := &StreamFilter{AllowPaste: true}

	// Open clipboard stream 1 and send 20KB
	evs, err := f.Feed([]byte("9.clipboard,1.1,10.text/plain;"))
	if err != nil || len(evs) != 1 {
		t.Fatalf("expected stream 1 open, got %+v err=%v", evs, err)
	}
	chunk20k := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("A", 20000)))
	evs, err = f.Feed([]byte(fmt.Sprintf("4.blob,1.1,%d.%s;", len(chunk20k), chunk20k)))
	if err != nil || len(evs) != 1 {
		t.Fatalf("expected 20KB blob on stream 1, got %+v err=%v", evs, err)
	}

	// Attacker tries to open concurrent clipboard streams 2..6 to reset pasteBuf / evict stream 1!
	for id := 2; id <= 6; id++ {
		s := fmt.Sprintf("9.clipboard,1.%d,10.text/plain;", id)
		evs, err = f.Feed([]byte(s))
		if err != nil || len(evs) != 0 {
			t.Fatalf("expected concurrent clipboard stream %d to be rejected while stream 1 is active, got %+v err=%v", id, evs, err)
		}
		// Blobs on rejected stream MUST also be dropped!
		b := fmt.Sprintf("4.blob,1.%d,4.dGVz;", id)
		evs, err = f.Feed([]byte(b))
		if err != nil || len(evs) != 0 {
			t.Fatalf("expected blob on rejected stream %d to be dropped, got %+v err=%v", id, evs, err)
		}
	}

	// Sending another 20KB on stream 1 MUST still hit the 32KB cap (proof pasteBuf was NEVER reset!)
	evs, err = f.Feed([]byte(fmt.Sprintf("4.blob,1.1,%d.%s;", len(chunk20k), chunk20k)))
	if err != nil || len(evs) != 1 || evs[0].Opcode != "end" || string(evs[0].Raw) != "3.end,1.1;" {
		t.Fatalf("expected stream 1 cap to remain intact and emit synthetic 3.end,1.1;, got %+v err=%v", evs, err)
	}
}

func TestGF6_NegativeAckOnBlockedServerStreamsAndInvalidBase64ClientBlob(t *testing.T) {
	sf := &ServerStreamFilter{AllowCopyOut: false}

	for _, tc := range []struct {
		instr   string
		wantAck string
	}{
		{"9.clipboard,1.7,10.text/plain;", "3.ack,1.7,11.Unsupported,3.519;"},
		{"4.file,1.8,24.application/octet-stream,6.db.sql;", "3.ack,1.8,11.Unsupported,3.519;"},
		{"4.pipe,2.12,10.text/plain,3.out;", "3.ack,2.12,11.Unsupported,3.519;"},
		{"10.filesystem,1.9,5.drive;", ""},
		{"4.argv,2.15,10.text/plain,4.host;", "3.ack,2.15,11.Unsupported,3.519;"},
	} {
		allowed, ack := sf.AllowWithAck([]byte(tc.instr))
		if allowed {
			t.Fatalf("expected %q to be blocked", tc.instr)
		}
		if string(ack) != tc.wantAck {
			t.Fatalf("AllowWithAck(%q): want ack %q, got %q", tc.instr, tc.wantAck, string(ack))
		}
	}

	// Invalid base64 client blob MUST emit synthetic 3.end,<id>; AND return explicit error!
	f := &StreamFilter{AllowPaste: true}
	_, _ = f.Feed([]byte("9.clipboard,1.5,10.text/plain;"))
	evs, err := f.Feed([]byte("4.blob,1.5,4.!!!!;"))
	if err == nil {
		t.Fatal("expected explicit error on invalid base64 client blob")
	}
	if len(evs) != 1 || evs[0].Opcode != "end" || string(evs[0].Raw) != "3.end,1.5;" {
		t.Fatalf("expected synthetic 3.end,1.5; on invalid base64 blob, got %+v", evs)
	}
}

func TestGF7_CanonicalIntsElementAndByteCapsAndStrictMIME(t *testing.T) {
	// 1. Non-canonical element lengths rejected
	for _, bad := range []string{"+3.nop;", "03.nop;", "-1.nop;"} {
		f := &StreamFilter{}
		if _, err := f.Feed([]byte(bad)); err == nil {
			t.Fatalf("expected non-canonical length %q to fail", bad)
		}
	}

	// 2. Strict `size` arity and canonical integers
	f := &StreamFilter{}
	for _, badSize := range []string{
		"4.size,4.1280,3.720,1.0;", // extra element
		"4.size,5.01280,3.720;",    // leading zero
		"4.size,5.+1280,3.720;",    // plus sign
	} {
		evs, err := f.Feed([]byte(badSize))
		if err != nil || len(evs) != 0 {
			t.Fatalf("expected malformed size %q to be dropped, got %+v err=%v", badSize, evs, err)
		}
	}

	// 3. Strict client `clipboard` arity, canonical stream index, and text/plain MIME
	fClip := &StreamFilter{AllowPaste: true}
	for _, badClip := range []string{
		"9.clipboard,1.1;",                            // missing MIME
		"9.clipboard,1.1,10.text/plain,1.0;",          // extra elem
		"9.clipboard,2.01,10.text/plain;",             // leading zero stream index
		"9.clipboard,1.1,24.application/octet-stream;", // binary MIME
		"9.clipboard,1.1,0.;",                         // empty MIME
	} {
		evs, err := fClip.Feed([]byte(badClip))
		if err != nil || len(evs) != 0 {
			t.Fatalf("expected malformed clipboard %q to be dropped, got %+v err=%v", badClip, evs, err)
		}
	}

	// 4. MaxInstructionElements (>64 elements) rejected fail-closed
	var many strings.Builder
	many.WriteString("3.nop")
	for i := 0; i < MaxInstructionElements; i++ {
		many.WriteString(",1.a")
	}
	many.WriteByte(';')
	fElems := &StreamFilter{}
	if _, err := fElems.Feed([]byte(many.String())); err == nil {
		t.Fatal("expected instruction with >64 elements to be rejected")
	}

	// 5. Total instruction byte cap (256 KiB client) rejected even when each element <= 64 KiB
	var huge strings.Builder
	huge.WriteString("3.nop")
	chunk60k := strings.Repeat("a", 60*1024)
	for i := 0; i < 5; i++ {
		huge.WriteString(fmt.Sprintf(",%d.%s", len(chunk60k), chunk60k))
	}
	huge.WriteByte(';')
	fHuge := &StreamFilter{}
	if _, err := fHuge.Feed([]byte(huge.String())); err == nil {
		t.Fatal("expected >256 KiB multi-element client instruction to be rejected")
	}
}
