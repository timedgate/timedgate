package guacfilter

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

func TestServerStreamFilterBlocksExfilBlobsWhileAllowingImageBlobs(t *testing.T) {
	sf := &ServerStreamFilter{AllowCopyOut: false}

	// 1. Server tries to copy sensitive text out on stream 7 -> open + blob + end MUST all be blocked!
	if sf.Allow([]byte("9.clipboard,1.7,10.text/plain;")) {
		t.Fatal("expected server clipboard open to be blocked when AllowCopyOut=false")
	}
	secretB64 := base64.StdEncoding.EncodeToString([]byte("TOP_SECRET_PROD_DB_PASSWORD"))
	blob7 := []byte(fmt.Sprintf("4.blob,1.7,%d.%s;", len(secretB64), secretB64))
	if sf.Allow(blob7) {
		t.Fatal("expected server blob for blocked clipboard stream 7 to be dropped")
	}
	if sf.Allow([]byte("3.end,1.7;")) {
		t.Fatal("expected server end for blocked clipboard stream 7 to be dropped")
	}

	// 2. Concurrent legitimate RDP/SSH screen image stream 8 (>64KB tile!) MUST pass!
	if !sf.Allow([]byte("3.img,1.8,2.14,1.0,9.image/png,1.0,1.0;")) {
		t.Fatal("expected legitimate img instruction on stream 8 to be allowed")
	}
	largeTile := strings.Repeat("A", 100*1024) // 100 KB > old 64 KB limit!
	blob8 := []byte(fmt.Sprintf("4.blob,1.8,%d.%s;", len(largeTile), largeTile))
	if !sf.Allow(blob8) {
		t.Fatal("expected 100KB RDP image blob on stream 8 to be allowed")
	}
	if !sf.Allow([]byte("3.end,1.8;")) {
		t.Fatal("expected end on legitimate image stream 8 to be allowed")
	}

	// 3. Malformed / truncated / trailing-garbage server frames MUST fail closed!
	if sf.Allow([]byte("4.blob,1.9,999.truncated;")) {
		t.Fatal("expected malformed server frame to fail closed")
	}
	if sf.Allow([]byte("3.nop;GARBAGE")) {
		t.Fatal("expected trailing garbage server frame to fail closed")
	}
}

func TestClientStreamFilterRejectsUnboundBlobsAndOversizedPastePadding(t *testing.T) {
	f := &StreamFilter{AllowPaste: true}

	// 1. Unbound client blob (without preceding clipboard open) MUST be dropped
	evs, err := f.Feed([]byte("4.blob,2.99,4.dGVz;"))
	if err != nil || len(evs) != 0 {
		t.Fatalf("expected unbound client blob to be dropped, got len=%d err=%v", len(evs), err)
	}

	// 2. Legitimate paste on stream 1 passes, but >32KB padding overflow chunk is dropped (never forwarded uninspected!)
	evs, err = f.Feed([]byte("9.clipboard,1.1,10.text/plain;"))
	if err != nil || len(evs) != 1 {
		t.Fatalf("expected clipboard open to be allowed, got %d err=%v", len(evs), err)
	}
	padChunk := base64.StdEncoding.EncodeToString([]byte(strings.Repeat(" ", 20000)))
	frame1 := fmt.Sprintf("4.blob,1.1,%d.%s;", len(padChunk), padChunk)
	evs1, err := f.Feed([]byte(frame1))
	if err != nil || len(evs1) != 1 {
		t.Fatalf("expected first 20KB paste chunk to pass, got %d err=%v", len(evs1), err)
	}
	// Second 20KB chunk pushes total to 40KB (>32KB MaxPasteBytes) -> MUST drop blob and emit synthetic 3.end,1.1;!
	maliciousChunk := base64.StdEncoding.EncodeToString([]byte(strings.Repeat(" ", 19950) + "; sudo su\n"))
	frame2 := fmt.Sprintf("4.blob,1.1,%d.%s;", len(maliciousChunk), maliciousChunk)
	evs2, err := f.Feed([]byte(frame2))
	if err != nil {
		t.Fatalf("expected clean synthetic end on >32KB paste overflow, got err=%v", err)
	}
	if len(evs2) != 1 || evs2[0].Opcode != "end" || string(evs2[0].Raw) != "3.end,1.1;" {
		t.Fatalf("expected ONLY synthetic 3.end,1.1; on >32KB paste overflow (no blob forwarded!), got %+v", evs2)
	}
	// Any subsequent blob on the closed stream 1 MUST be silently dropped!
	evs3, err := f.Feed([]byte(frame2))
	if err != nil || len(evs3) != 0 {
		t.Fatalf("expected subsequent blob after paste overflow to be dropped, got len=%d err=%v", len(evs3), err)
	}
}
