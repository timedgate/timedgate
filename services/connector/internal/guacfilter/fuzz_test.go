package guacfilter

import (
	"testing"
)

func FuzzGuacFilterParser(f *testing.F) {
	// Valid client instructions
	f.Add([]byte("3.key,2.65,1.1;3.key,2.65,1.0;"))
	f.Add([]byte("5.mouse,3.100,3.200,1.0;4.sync,13.1700000000000;3.nop;"))
	f.Add([]byte("4.size,4.1280,3.720;10.disconnect;"))
	// Valid clipboard paste sequence
	f.Add([]byte("9.clipboard,1.0,10.text/plain;4.blob,1.0,8.aGVsbG8K;3.end,1.0;"))
	// Forbidden opcodes (DLP / file exfil / nested smuggling)
	f.Add([]byte("4.file,1.0,10.text/plain,11./etc/passwd;"))
	f.Add([]byte("4.pipe,1.0,10.text/plain,4.test;"))
	f.Add([]byte("4.nest,1.0,13.4.file,1.0,0.;"))
	f.Add([]byte("10.filesystem,1.0,4.root;"))
	f.Add([]byte("4.argv,1.0,10.text/plain,3.cmd;"))
	// Server stream sequences
	f.Add([]byte("3.img,1.0,2.12,1.0,9.image/png,1.0,1.0;"))
	f.Add([]byte("4.blob,1.0,4.AAAA;"))
	f.Add([]byte("3.end,1.0;"))
	// Red-team edge cases: UTF-8 rune count vs byte length, invalid UTF-8, leading zeros, OOM size, bad base64
	f.Add([]byte("3.nop,1.\xf0\x9f\x98\x80;"))
	f.Add([]byte("3.key,2.\xff\xfe,1.1;"))
	f.Add([]byte("03.key,065,1.1;"))
	f.Add([]byte("3.key,+65,1.1;"))
	f.Add([]byte("3.key,99999999999999999999,1.1;"))
	f.Add([]byte("4.size,5.99999,5.99999;"))
	f.Add([]byte("9.clipboard,1.0,10.text/plain;4.blob,1.0,4.!!!$;"))
	f.Add([]byte("9.clipboard,1.0,10.text/plain;9.clipboard,1.1,10.text/plain;"))
	f.Add([]byte(""))
	f.Add([]byte("9999999999999."))

	allowedClientNoPaste := map[string]bool{
		"key":        true,
		"mouse":      true,
		"sync":       true,
		"nop":        true,
		"ack":        true,
		"disconnect": true,
		"size":       true,
	}
	allowedClientWithPaste := map[string]bool{
		"key":        true,
		"mouse":      true,
		"sync":       true,
		"nop":        true,
		"ack":        true,
		"disconnect": true,
		"size":       true,
		"clipboard":  true,
		"blob":       true,
		"end":        true,
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			data = data[:64*1024]
		}

		// 1. Direct instruction parser (panic-free).
		elems, consumed, complete, err := parseOneInstruction(data)
		if err == nil && complete {
			if consumed <= 0 || consumed > len(data) {
				t.Fatalf("parseOneInstruction invalid consumed=%d for len=%d", consumed, len(data))
			}
		}

		// 2. Client StreamFilter with AllowPaste=false — clipboard/blob/end and forbidden opcodes MUST never pass.
		var fNoPaste StreamFilter
		evs, _ := fNoPaste.Feed(data)
		for _, ev := range evs {
			if !allowedClientNoPaste[ev.Opcode] {
				t.Fatalf("StreamFilter(AllowPaste=false) emitted disallowed opcode %q", ev.Opcode)
			}
			if len(ev.PasteBytes) > 0 || len(ev.PasteDelta) > 0 {
				t.Fatalf("StreamFilter(AllowPaste=false) emitted paste bytes")
			}
		}

		// 3. Client StreamFilter with AllowPaste=true — strict allowlist + 32KB paste cap.
		fPaste := StreamFilter{AllowPaste: true}
		evs2, _ := fPaste.Feed(data)
		for _, ev := range evs2 {
			if !allowedClientWithPaste[ev.Opcode] {
				t.Fatalf("StreamFilter(AllowPaste=true) emitted disallowed opcode %q", ev.Opcode)
			}
			if len(ev.PasteBytes) > MaxPasteBytes {
				t.Fatalf("StreamFilter exceeded MaxPasteBytes: got %d > %d", len(ev.PasteBytes), MaxPasteBytes)
			}
		}

		// 4. Split-chunk reassembly check (exercises partial buffer boundary logic).
		if len(data) > 1 {
			mid := len(data) / 2
			fSplit := StreamFilter{AllowPaste: true}
			evsA, errA := fSplit.Feed(data[:mid])
			for _, ev := range evsA {
				if !allowedClientWithPaste[ev.Opcode] {
					t.Fatalf("split StreamFilter part1 emitted disallowed opcode %q", ev.Opcode)
				}
			}
			if errA == nil {
				evsB, _ := fSplit.Feed(data[mid:])
				for _, ev := range evsB {
					if !allowedClientWithPaste[ev.Opcode] {
						t.Fatalf("split StreamFilter part2 emitted disallowed opcode %q", ev.Opcode)
					}
					if len(ev.PasteBytes) > MaxPasteBytes {
						t.Fatalf("split StreamFilter exceeded MaxPasteBytes: got %d", len(ev.PasteBytes))
					}
				}
			}
		}

		// 5. ServerStreamFilter DLP checks (AllowCopyOut=false and AllowCopyOut=true).
		var sfNoCopy ServerStreamFilter
		allowedNoCopy, _ := sfNoCopy.AllowWithAck(data)
		sfCopy := ServerStreamFilter{AllowCopyOut: true}
		allowedCopy, _ := sfCopy.AllowWithAck(data)

		if err == nil && complete && consumed == len(data) && len(elems) > 0 {
			op := elems[0]
			switch op {
			case "file", "pipe", "argv", "filesystem", "nest":
				if allowedNoCopy || allowedCopy {
					t.Fatalf("ServerStreamFilter unexpectedly allowed forbidden opcode %q", op)
				}
			case "clipboard":
				if allowedNoCopy {
					t.Fatalf("ServerStreamFilter(AllowCopyOut=false) unexpectedly allowed clipboard")
				}
			}
		}

		// 6. Display clamping bounds invariant.
		if len(data) >= 3 {
			w, h, dpi := ClampDisplay(int(data[0])*100-500, int(data[1])*100-500, int(data[2])*10-50)
			if w < MinWidth || w > MaxWidth || h < MinHeight || h > MaxHeight || dpi < MinDPI || dpi > MaxDPI {
				t.Fatalf("ClampDisplay out of bounds: w=%d h=%d dpi=%d", w, h, dpi)
			}
		}
	})
}
