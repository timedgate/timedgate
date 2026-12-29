package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/timedgate/timedgate/pkg/grant"
)

func TestShadowObserverNonBlockingAndDiscreteGuacReplayAndAuth(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	shadowPub, shadowPriv, _ := ed25519.GenerateKey(rand.Reader)
	rt := &Runtime{
		verifier: grant.NewVerifier(grant.VerifierConfig{
			OrgID:              "org_alpha",
			PoolID:             "pool_1",
			BYOApproverPubKey:  pub,
			ShadowAttestPubKey: shadowPub,
		}),
		activeSessions: make(map[string]*liveSession),
		revokedJTIs:    make(map[string]time.Time),
	}

	ls := &liveSession{
		jti:    "sess_guac_1",
		isGuac: true,
		grantMeta: &grant.GrantPayload{
			JTI:             "sess_guac_1",
			OrgID:           "org_alpha",
			ContractorEmail: "contractor@vendor.io",
			Protocol:        "rdp",
			TargetHost:      "10.0.1.5",
		},
		killCh: make(chan struct{}),
		doneCh: make(chan struct{}),
	}
	rt.activeSessions["sess_guac_1"] = ls

	// 1. Root layer-0 size must be captured, while non-root layer 10 width=0 (`4.size,2.10,1.0,1.0;`) MUST NOT overwrite it!
	rootSize := encodeGuac("size", "0", "1280", "720")
	nonRootZero := encodeGuac("size", "10", "0", "0")
	ls.recordDisplayFrame(rootSize)
	ls.recordDisplayFrame(nonRootZero)
	if !bytes.Equal(ls.sizeZeroInstr, rootSize) {
		t.Fatalf("non-root size instruction overwrote sizeZeroInstr: got %q want %q", ls.sizeZeroInstr, rootSize)
	}

	// 2. Instructions containing literal ';' inside length-prefixed payloads must NEVER be sliced mid-element on eviction!
	for i := 0; i < 400; i++ {
		ls.recordDisplayFrame(encodeGuac("name", "root@prod:~/dir; echo hello; date # padding "+strings.Repeat("x", 800)))
	}
	for _, ri := range ls.replayInstrs {
		elems, err := parseGuacElements(ri)
		if err != nil || len(elems) != 2 || elems[0] != "name" {
			t.Fatalf("corrupted instruction in replayInstrs after eviction: err=%v raw=%q", err, ri)
		}
	}

	// 3a. Unverified shadow attach without cryptographic ShadowToken/ShadowGrant MUST fail closed!
	unauthA, unauthB := net.Pipe()
	defer unauthB.Close()
	go func() { _, _, _ = readFrame(unauthB) }()
	if rt.handleShadowAttach(unauthA, grant.SessionInit{
		StreamMode:      "shadow",
		ShadowTargetJTI: "sess_guac_1",
		ObserverOrgID:   "org_alpha",
		ObserverEmail:   "ciso@alpha.io",
	}) {
		t.Fatal("expected unverified shadow attach without ShadowToken to fail closed")
	}
	_ = unauthA.Close()

	// 3b. Stalled/unreading observer with valid Ed25519 ShadowToken MUST NOT block recordDisplayFrame for the primary session!
	validShadowTok, err := grant.SignShadowToken(shadowPriv, "org_alpha", "sess_guac_1", "ciso@alpha.io", "nonce_shadow_1", time.Now().Add(60*time.Second).Unix())
	if err != nil {
		t.Fatal(err)
	}
	stalledServer, stalledClient := net.Pipe()
	defer stalledClient.Close()
	if !rt.handleShadowAttach(stalledServer, grant.SessionInit{
		StreamMode:      "shadow",
		ShadowTargetJTI: "sess_guac_1",
		ObserverOrgID:   "org_alpha",
		ObserverEmail:   "ciso@alpha.io",
		ShadowToken:     validShadowTok,
	}) {
		t.Fatal("expected valid same-org admin shadow attach to succeed")
	}

	start := time.Now()
	for i := 0; i < 600; i++ {
		ls.recordDisplayFrame(encodeGuac("rect", "0", "0", "0", "100", "100"))
	}
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("recordDisplayFrame blocked on stalled observer: took %s", elapsed)
	}

	// 4. Cross-org observer & self-shadowing contractor & CLI non-Guac session MUST be rejected!
	crossA, crossB := net.Pipe()
	defer crossB.Close()
	go func() {
		_, _, _ = readFrame(crossB)
	}()
	if rt.handleShadowAttach(crossA, grant.SessionInit{
		StreamMode:      "shadow",
		ShadowTargetJTI: "sess_guac_1",
		ObserverOrgID:   "org_evil",
		ObserverEmail:   "attacker@evil.io",
	}) {
		t.Fatal("expected cross-org shadow attach to be rejected")
	}
	_ = crossA.Close()

	rt.activeSessions["sess_cli_1"] = &liveSession{
		jti:       "sess_cli_1",
		isGuac:    false,
		grantMeta: ls.grantMeta,
		killCh:    make(chan struct{}),
		doneCh:    make(chan struct{}),
	}
	cliA, cliB := net.Pipe()
	defer cliB.Close()
	go func() { _, _, _ = readFrame(cliB) }()
	if rt.handleShadowAttach(cliA, grant.SessionInit{
		StreamMode:      "shadow",
		ShadowTargetJTI: "sess_cli_1",
		ObserverOrgID:   "org_alpha",
		ObserverEmail:   "ciso@alpha.io",
	}) {
		t.Fatal("expected non-graphical CLI session shadow attach to be rejected cleanly")
	}
	_ = cliA.Close()
	ls.closeAllObservers()
}

func TestLineBufferedCLITranscriptAndValidGuacEncodingAndEmailKeyParsing(t *testing.T) {
	tr := newLockedTimingTranscript(time.Now())
	// Simulate 1-byte-at-a-time PTY echo (`sudo su\r\n`) — must produce a SINGLE intact line with spaces preserved!
	for _, b := range []byte("sudo\x1b[31m su\x1b[0m\r\n") {
		_, _ = tr.Write([]byte{b})
	}
	_, _ = tr.Write([]byte("whoami")) // partial trailing line without '\n'
	got := tr.Finish()
	if !strings.Contains(got, "] sudo su\n") || !strings.Contains(got, "] whoami\n") {
		t.Fatalf("unexpected line-buffered transcript: %q", got)
	}

	guacStream := encodeTranscriptAsGuacRecording("SSH CLI Session", "ssh", "10.0.0.5:22", got)
	r := bufio.NewReader(bytes.NewReader(guacStream))
	instrCount := 0
	for {
		instr, err := readGuacInstruction(r)
		if err != nil {
			break
		}
		if _, perr := parseGuacElements(instr); perr != nil {
			t.Fatalf("invalid Guacamole instruction in synthetic CLI recording: %v (%q)", perr, instr)
		}
		instrCount++
	}
	if instrCount < 5 {
		t.Fatalf("expected >=5 valid Guacamole instructions in synthetic CLI recording, got %d", instrCount)
	}

	pub1, _, _ := ed25519.GenerateKey(rand.Reader)
	pub2, _, _ := ed25519.GenerateKey(rand.Reader)
	rawCfg := "alice@corp.io=" + base64.StdEncoding.EncodeToString(pub1) + ",bob@corp.io=" + base64.StdEncoding.EncodeToString(pub2)
	_, all, byEmail, err := parseBYOApproverKeys(rawCfg)
	if err != nil || len(all) != 2 || len(byEmail["alice@corp.io"]) != 1 || len(byEmail["bob@corp.io"]) != 1 {
		t.Fatalf("parseBYOApproverKeys failed: err=%v len=%d map=%v", err, len(all), byEmail)
	}
}
