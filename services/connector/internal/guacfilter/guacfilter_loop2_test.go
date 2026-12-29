package guacfilter

import "testing"

func TestLoop2_P1_2_ServerStreamReuseEvictsStaleAllowedStream(t *testing.T) {
	forbiddenOpens := []struct {
		name  string
		open  string
		acked string
	}{
		{"clipboard_reuse", "9.clipboard,1.1,10.text/plain;", "3.ack,1.1,11.Unsupported,3.519;"},
		{"file_reuse", "4.file,1.1,24.application/octet-stream,6.db.sql;", "3.ack,1.1,11.Unsupported,3.519;"},
		{"pipe_reuse", "4.pipe,1.1,10.text/plain,3.out;", "3.ack,1.1,11.Unsupported,3.519;"},
		{"argv_reuse", "4.argv,1.1,10.text/plain,4.host;", "3.ack,1.1,11.Unsupported,3.519;"},
	}

	priorAllowedOpens := []struct {
		name string
		open string
	}{
		{"img", "3.img,1.1,2.14,1.0,9.image/png,1.0,1.0;"},
		{"audio", "5.audio,1.1,9.audio/L16;"},
		{"video", "5.video,1.1,1.0,10.video/webm;"},
	}

	for _, prior := range priorAllowedOpens {
		for _, tc := range forbiddenOpens {
			t.Run(prior.name+"_then_"+tc.name, func(t *testing.T) {
				sf := &ServerStreamFilter{AllowCopyOut: false}

				// 1. Open legitimate media stream 1 (WITHOUT closing it with `end`).
				if allowed, ack := sf.AllowWithAck([]byte(prior.open)); !allowed || ack != nil {
					t.Fatalf("expected prior %s open to be allowed, got allowed=%v ack=%q", prior.name, allowed, string(ack))
				}

				// 2. Server reuses stream index 1 for a forbidden stream-open opcode.
				allowed, ack := sf.AllowWithAck([]byte(tc.open))
				if allowed {
					t.Fatalf("expected forbidden %s on reused stream 1 to be rejected", tc.name)
				}
				if string(ack) != tc.acked {
					t.Fatalf("expected reject ack %q, got %q", tc.acked, string(ack))
				}

				// 3. Any pipelined `blob` or `end` on reused stream 1 MUST be dropped (no DLP leak!).
				if sf.Allow([]byte("4.blob,1.1,8.U0VDUkVU;")) {
					t.Fatalf("DLP LEAK: pipelined blob on reused forbidden stream 1 (%s after %s) was allowed!", tc.name, prior.name)
				}
				if sf.Allow([]byte("3.end,1.1;")) {
					t.Fatalf("expected end on evicted stream 1 (%s after %s) to be dropped", tc.name, prior.name)
				}
			})
		}
	}
}

func TestLoop2_P2_8_FilesystemNoAckBodyRejectedLcapLjoinAllowed(t *testing.T) {
	sf := &ServerStreamFilter{AllowCopyOut: false}

	// 1. `filesystem` is an object instruction, NOT a stream open -> MUST return (false, nil)!
	allowed, ack := sf.AllowWithAck([]byte("10.filesystem,1.9,5.drive;"))
	if allowed {
		t.Fatal("expected server `filesystem` instruction to be rejected")
	}
	if ack != nil {
		t.Fatalf("expected NO bogus stream ack for object instruction `filesystem`, got %q", string(ack))
	}

	// 2. `body` is an object-stream open instruction -> MUST fail closed (false, nil)!
	allowedBody, ackBody := sf.AllowWithAck([]byte("4.body,1.0,1.1,10.text/plain,4.file;"))
	if allowedBody || ackBody != nil {
		t.Fatalf("expected server `body` instruction to fail closed (false, nil), got allowed=%v ack=%q", allowedBody, string(ackBody))
	}

	// 3. `lcap` and `ljoin` are legitimate Guacamole 1.5.x drawing opcodes -> MUST be allowed (true, nil)!
	for _, instr := range []string{
		"4.lcap,1.0,1.1;",
		"5.ljoin,1.0,1.2;",
	} {
		ok, rej := sf.AllowWithAck([]byte(instr))
		if !ok || rej != nil {
			t.Fatalf("expected drawing instruction %q to be allowed (true, nil), got allowed=%v ack=%q", instr, ok, string(rej))
		}
	}
}
