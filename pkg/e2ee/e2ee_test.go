package e2ee

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

func genEd25519Signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("new ssh signer: %v", err)
	}
	return signer
}

func fixedHostKeyVerifier(want ssh.PublicKey) func(ssh.PublicKey) error {
	wantFP := ssh.FingerprintSHA256(want)
	return func(got ssh.PublicKey) error {
		gotFP := ssh.FingerprintSHA256(got)
		if len(gotFP) != len(wantFP) || subtle.ConstantTimeCompare([]byte(gotFP), []byte(wantFP)) != 1 {
			return errors.New("host key fingerprint mismatch (MITM)")
		}
		return nil
	}
}

func establishPair(t *testing.T, signer ssh.Signer, grantJTI, poolID, targetID string) (*Conn, *Conn) {
	t.Helper()
	cRaw, sRaw := net.Pipe()
	t.Cleanup(func() {
		_ = cRaw.Close()
		_ = sRaw.Close()
	})

	type res struct {
		conn *Conn
		err  error
	}
	srvCh := make(chan res, 1)
	go func() {
		sc, err := ServerHandshake(sRaw, signer, grantJTI, poolID, targetID)
		srvCh <- res{conn: sc, err: err}
	}()

	cc, err := ClientHandshake(cRaw, fixedHostKeyVerifier(signer.PublicKey()), grantJTI, poolID, targetID)
	if err != nil {
		t.Fatalf("ClientHandshake failed: %v", err)
	}
	sr := <-srvCh
	if sr.err != nil {
		t.Fatalf("ServerHandshake failed: %v", sr.err)
	}
	return cc, sr.conn
}

// wireTapConn records every raw byte written or read across the underlying pipe to prove Relay blindness.
type wireTapConn struct {
	net.Conn
	mu    sync.Mutex
	bytes bytes.Buffer
}

func (w *wireTapConn) Read(p []byte) (int, error) {
	n, err := w.Conn.Read(p)
	if n > 0 {
		w.mu.Lock()
		w.bytes.Write(p[:n])
		w.mu.Unlock()
	}
	return n, err
}

func (w *wireTapConn) Write(p []byte) (int, error) {
	n, err := w.Conn.Write(p)
	if n > 0 {
		w.mu.Lock()
		w.bytes.Write(p[:n])
		w.mu.Unlock()
	}
	return n, err
}

func (w *wireTapConn) Snapshot() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]byte(nil), w.bytes.Bytes()...)
}

func TestRoundTripSmallLargeAndBidirectionalFullDuplex(t *testing.T) {
	signer := genEd25519Signer(t)
	cli, srv := establishPair(t, signer, "jti-roundtrip-01", "pool-us-east-1", "target-pg-01")
	defer cli.Close()
	defer srv.Close()

	if ssh.FingerprintSHA256(cli.PeerPublicKey()) != ssh.FingerprintSHA256(signer.PublicKey()) {
		t.Fatalf("PeerPublicKey fingerprint mismatch")
	}

	// 1. Small chunks + tiny 3-byte read buffer
	smallMsg := []byte("SELECT 1;")
	errCh := make(chan error, 1)
	go func() {
		_, err := cli.Write(smallMsg)
		errCh <- err
	}()
	var gotSmall bytes.Buffer
	tiny := make([]byte, 3)
	for gotSmall.Len() < len(smallMsg) {
		n, err := srv.Read(tiny)
		if err != nil {
			t.Fatalf("small read failed: %v", err)
		}
		gotSmall.Write(tiny[:n])
	}
	if err := <-errCh; err != nil {
		t.Fatalf("small write failed: %v", err)
	}
	if !bytes.Equal(gotSmall.Bytes(), smallMsg) {
		t.Fatalf("small round-trip mismatch: got %q want %q", gotSmall.Bytes(), smallMsg)
	}

	// 2. Concurrent bidirectional >160 KiB multi-record streaming via io.Copy under -race
	c2sPayload := make([]byte, 165*1024+73)
	s2cPayload := make([]byte, 192*1024+19)
	if _, err := io.ReadFull(rand.Reader, c2sPayload); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(rand.Reader, s2cPayload); err != nil {
		t.Fatal(err)
	}

	var srvGot, cliGot bytes.Buffer
	var wg sync.WaitGroup
	errs := make(chan error, 4)

	wg.Add(4)
	go func() {
		defer wg.Done()
		if _, err := io.Copy(cli, bytes.NewReader(c2sPayload)); err != nil {
			errs <- err
		}
	}()
	go func() {
		defer wg.Done()
		if _, err := io.Copy(srv, bytes.NewReader(s2cPayload)); err != nil {
			errs <- err
		}
	}()
	go func() {
		defer wg.Done()
		if _, err := io.CopyN(&srvGot, srv, int64(len(c2sPayload))); err != nil {
			errs <- err
		}
	}()
	go func() {
		defer wg.Done()
		if _, err := io.CopyN(&cliGot, cli, int64(len(s2cPayload))); err != nil {
			errs <- err
		}
	}()

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("bidirectional streaming error: %v", err)
	}
	if !bytes.Equal(srvGot.Bytes(), c2sPayload) {
		t.Fatal("c2s large multi-record payload mismatch")
	}
	if !bytes.Equal(cliGot.Bytes(), s2cPayload) {
		t.Fatal("s2c large multi-record payload mismatch")
	}
}

func TestRelayBlindnessPlaintextNeverOnWire(t *testing.T) {
	signer := genEd25519Signer(t)
	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()

	tap := &wireTapConn{Conn: cRaw}
	type res struct {
		conn *Conn
		err  error
	}
	srvCh := make(chan res, 1)
	go func() {
		sc, err := ServerHandshake(sRaw, signer, "jti-blind-01", "pool-prod-1", "target-pg-prod")
		srvCh <- res{conn: sc, err: err}
	}()

	cli, err := ClientHandshake(tap, fixedHostKeyVerifier(signer.PublicKey()), "jti-blind-01", "pool-prod-1", "target-pg-prod")
	if err != nil {
		t.Fatalf("ClientHandshake: %v", err)
	}
	sr := <-srvCh
	if sr.err != nil {
		t.Fatalf("ServerHandshake: %v", sr.err)
	}
	srv := sr.conn

	secretQuery := []byte("SELECT secret_ssn FROM users WHERE account = 'vip-9988';")
	secretResult := []byte("ROW: alice | secret_ssn=123-45-6789 | salary=950000")

	done := make(chan error, 1)
	go func() {
		got := make([]byte, len(secretQuery))
		if _, err := io.ReadFull(srv, got); err != nil {
			done <- err
			return
		}
		if !bytes.Equal(got, secretQuery) {
			done <- errors.New("server query mismatch")
			return
		}
		_, err := srv.Write(secretResult)
		done <- err
	}()

	if _, err := cli.Write(secretQuery); err != nil {
		t.Fatalf("cli.Write: %v", err)
	}
	gotRes := make([]byte, len(secretResult))
	if _, err := io.ReadFull(cli, gotRes); err != nil {
		t.Fatalf("cli.Read: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("server side failed: %v", err)
	}
	if !bytes.Equal(gotRes, secretResult) {
		t.Fatalf("client result mismatch: %q", gotRes)
	}

	wire := tap.Snapshot()
	for _, needle := range []string{"SELECT secret_ssn FROM users", "secret_ssn", "123-45-6789", "vip-9988"} {
		if bytes.Contains(wire, []byte(needle)) {
			t.Fatalf("RELAY BLINDNESS VIOLATION: plaintext %q appeared on underlying wire!", needle)
		}
	}
}

func TestHandshakeRejectsContextMismatchAndWrongHostKey(t *testing.T) {
	signer := genEd25519Signer(t)
	wrongSigner := genEd25519Signer(t)

	cases := []struct {
		name                             string
		cliJTI, cliPool, cliTarget       string
		srvJTI, srvPool, srvTarget       string
		verifyKey                        ssh.PublicKey
		wantErrContains                  string
	}{
		{
			name:            "grantJTI mismatch",
			cliJTI:          "jti-aaa", cliPool: "pool-1", cliTarget: "tgt-1",
			srvJTI:          "jti-bbb", srvPool: "pool-1", srvTarget: "tgt-1",
			verifyKey:       signer.PublicKey(),
			wantErrContains: "signature verification failed",
		},
		{
			name:            "poolID mismatch",
			cliJTI:          "jti-aaa", cliPool: "pool-1", cliTarget: "tgt-1",
			srvJTI:          "jti-aaa", srvPool: "pool-2", srvTarget: "tgt-1",
			verifyKey:       signer.PublicKey(),
			wantErrContains: "signature verification failed",
		},
		{
			name:            "targetID mismatch",
			cliJTI:          "jti-aaa", cliPool: "pool-1", cliTarget: "tgt-1",
			srvJTI:          "jti-aaa", srvPool: "pool-1", srvTarget: "tgt-2",
			verifyKey:       signer.PublicKey(),
			wantErrContains: "signature verification failed",
		},
		{
			name:            "wrong host key fingerprint",
			cliJTI:          "jti-aaa", cliPool: "pool-1", cliTarget: "tgt-1",
			srvJTI:          "jti-aaa", srvPool: "pool-1", srvTarget: "tgt-1",
			verifyKey:       wrongSigner.PublicKey(),
			wantErrContains: "host key verification failed",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cRaw, sRaw := net.Pipe()
			defer cRaw.Close()
			defer sRaw.Close()

			srvDone := make(chan struct{})
			go func() {
				defer close(srvDone)
				_, _ = ServerHandshake(sRaw, signer, tc.srvJTI, tc.srvPool, tc.srvTarget)
			}()

			_, err := ClientHandshake(cRaw, fixedHostKeyVerifier(tc.verifyKey), tc.cliJTI, tc.cliPool, tc.cliTarget)
			_ = cRaw.Close()
			<-srvDone
			if err == nil || !strings.Contains(err.Error(), tc.wantErrContains) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErrContains, err)
			}
		})
	}
}

func TestHandshakeRejectsMITMTamperedServerKeyAndBadInputs(t *testing.T) {
	signer := genEd25519Signer(t)

	// 1. Nil verifyHostKey callback must fail closed
	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()
	if _, err := ClientHandshake(cRaw, nil, "jti-1", "pool-1", "tgt-1"); err == nil {
		t.Fatal("expected nil verifyHostKey to fail closed")
	}

	// 2. Delimiter injection in context must fail closed
	if _, err := ClientHandshake(cRaw, fixedHostKeyVerifier(signer.PublicKey()), "jti|evil", "pool-1", "tgt-1"); err == nil {
		t.Fatal("expected delimiter injection in grantJTI to fail closed")
	}

	// 3. Non-Ed25519 host signer (ECDSA P-256) must be rejected
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecSigner, err := ssh.NewSignerFromKey(ecPriv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ServerHandshake(sRaw, ecSigner, "jti-1", "pool-1", "tgt-1"); err == nil {
		t.Fatal("expected non-Ed25519 signer to be rejected")
	}

	// 4. Active Relay MITM replacing serverEphPub in ServerHello must fail signature check!
	c1, m1 := net.Pipe()
	m2, s1 := net.Pipe()
	defer c1.Close()
	defer m1.Close()
	defer m2.Close()
	defer s1.Close()

	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_, _ = ServerHandshake(s1, signer, "jti-mitm", "pool-1", "tgt-1")
	}()

	mitmDone := make(chan struct{})
	go func() {
		defer close(mitmDone)
		// Forward ClientHello verbatim
		var ch [clientHelloSize]byte
		if _, err := io.ReadFull(m1, ch[:]); err != nil {
			return
		}
		_, _ = m2.Write(ch[:])
		// Read ServerHello, flip 1 bit in serverEphPub (offset 4), and forward!
		buf := make([]byte, 512)
		n, err := m2.Read(buf)
		if err != nil || n < 36 {
			return
		}
		buf[10] ^= 0x01
		_, _ = m1.Write(buf[:n])
	}()

	_, err = ClientHandshake(c1, fixedHostKeyVerifier(signer.PublicKey()), "jti-mitm", "pool-1", "tgt-1")
	_ = c1.Close()
	_ = s1.Close()
	<-mitmDone
	<-srvDone
	if err == nil || !strings.Contains(err.Error(), "signature verification failed") {
		t.Fatalf("expected MITM tampered ServerHello to fail signature check, got %v", err)
	}

	// 5. Low-order all-zero X25519 ClientHello public key must be rejected by ServerHandshake
	c2, s2 := net.Pipe()
	defer c2.Close()
	defer s2.Close()
	go func() {
		var badHello [clientHelloSize]byte
		copy(badHello[0:4], protocolMagic[:])
		// bytes 4..36 remain all-zero (low-order point on Curve25519)
		_, _ = c2.Write(badHello[:])
	}()
	if _, err := ServerHandshake(s2, signer, "jti-loworder", "pool-1", "tgt-1"); err == nil {
		t.Fatal("expected all-zero low-order X25519 client public key to be rejected")
	}
}

func TestTamperedCiphertextReorderedAndReflectedRecordsFailClosed(t *testing.T) {
	signer := genEd25519Signer(t)

	// 1. Tampered ciphertext byte must fail AEAD authentication and permanently fail closed
	t.Run("tampered ciphertext", func(t *testing.T) {
		c1, m1 := net.Pipe()
		m2, s1 := net.Pipe()
		defer c1.Close()
		defer m1.Close()
		defer m2.Close()
		defer s1.Close()

		// Transparent proxy during handshake, then tamper with first encrypted record
		tamperCh := make(chan struct{})
		go func() {
			// Forward ClientHello
			var ch [clientHelloSize]byte
			if _, err := io.ReadFull(m1, ch[:]); err != nil {
				return
			}
			_, _ = m2.Write(ch[:])
			// Forward ServerHello
			sh := make([]byte, 512)
			n, err := m2.Read(sh)
			if err != nil {
				return
			}
			_, _ = m1.Write(sh[:n])
			<-tamperCh
			// Read first encrypted record from client, flip a ciphertext byte, forward to server
			var hdr [4]byte
			if _, err := io.ReadFull(m1, hdr[:]); err != nil {
				return
			}
			ctLen := binary.BigEndian.Uint32(hdr[:])
			ct := make([]byte, ctLen)
			if _, err := io.ReadFull(m1, ct); err != nil {
				return
			}
			ct[len(ct)/2] ^= 0x80
			_, _ = m2.Write(hdr[:])
			_, _ = m2.Write(ct)
		}()

		srvCh := make(chan *Conn, 1)
		go func() {
			sc, err := ServerHandshake(s1, signer, "jti-tamper", "pool-1", "tgt-1")
			if err != nil {
				t.Errorf("ServerHandshake: %v", err)
				srvCh <- nil
				return
			}
			srvCh <- sc
		}()

		cli, err := ClientHandshake(c1, fixedHostKeyVerifier(signer.PublicKey()), "jti-tamper", "pool-1", "tgt-1")
		if err != nil {
			t.Fatalf("ClientHandshake: %v", err)
		}
		srv := <-srvCh
		if srv == nil {
			t.FailNow()
		}
		close(tamperCh)

		go func() { _, _ = cli.Write([]byte("SELECT 42;")) }()
		buf := make([]byte, 64)
		if _, err := srv.Read(buf); err == nil || !strings.Contains(err.Error(), "decrypt record") {
			t.Fatalf("expected AEAD decrypt failure on tampered ciphertext, got %v", err)
		}
		// Subsequent read must remain permanently failed closed
		if _, err := srv.Read(buf); err == nil {
			t.Fatal("expected subsequent Read after tamper to remain failed closed")
		}
	})

	// 2. Reordered records (record 1 delivered before record 0) must fail AAD/nonce sequence check
	t.Run("reordered records", func(t *testing.T) {
		c1, m1 := net.Pipe()
		m2, s1 := net.Pipe()
		defer c1.Close()
		defer m1.Close()
		defer m2.Close()
		defer s1.Close()

		reorderCh := make(chan struct{})
		go func() {
			var ch [clientHelloSize]byte
			if _, err := io.ReadFull(m1, ch[:]); err != nil {
				return
			}
			_, _ = m2.Write(ch[:])
			sh := make([]byte, 512)
			n, err := m2.Read(sh)
			if err != nil {
				return
			}
			_, _ = m1.Write(sh[:n])
			<-reorderCh

			readRec := func() ([]byte, error) {
				var hdr [4]byte
				if _, err := io.ReadFull(m1, hdr[:]); err != nil {
					return nil, err
				}
				l := binary.BigEndian.Uint32(hdr[:])
				rec := make([]byte, 4+l)
				copy(rec[:4], hdr[:])
				if _, err := io.ReadFull(m1, rec[4:]); err != nil {
					return nil, err
				}
				return rec, nil
			}
			rec0, err := readRec()
			if err != nil {
				return
			}
			rec1, err := readRec()
			if err != nil {
				return
			}
			// Deliver rec1 BEFORE rec0!
			_, _ = m2.Write(rec1)
			_, _ = m2.Write(rec0)
		}()

		srvCh := make(chan *Conn, 1)
		go func() {
			sc, _ := ServerHandshake(s1, signer, "jti-reorder", "pool-1", "tgt-1")
			srvCh <- sc
		}()
		cli, err := ClientHandshake(c1, fixedHostKeyVerifier(signer.PublicKey()), "jti-reorder", "pool-1", "tgt-1")
		if err != nil {
			t.Fatalf("ClientHandshake: %v", err)
		}
		srv := <-srvCh
		close(reorderCh)

		go func() {
			_, _ = cli.Write([]byte("FIRST_QUERY"))
			_, _ = cli.Write([]byte("SECOND_QUERY"))
		}()

		buf := make([]byte, 64)
		if _, err := srv.Read(buf); err == nil || !strings.Contains(err.Error(), "decrypt record") {
			t.Fatalf("expected reordered record to fail AEAD authentication, got %v", err)
		}
	})

	// 3. Reflected record (client record #0 bounced straight back to client) must fail closed
	t.Run("reflected record", func(t *testing.T) {
		c1, m1 := net.Pipe()
		m2, s1 := net.Pipe()
		defer c1.Close()
		defer m1.Close()
		defer m2.Close()
		defer s1.Close()

		reflectCh := make(chan struct{})
		go func() {
			var ch [clientHelloSize]byte
			if _, err := io.ReadFull(m1, ch[:]); err != nil {
				return
			}
			_, _ = m2.Write(ch[:])
			sh := make([]byte, 512)
			n, err := m2.Read(sh)
			if err != nil {
				return
			}
			_, _ = m1.Write(sh[:n])
			<-reflectCh

			var hdr [4]byte
			if _, err := io.ReadFull(m1, hdr[:]); err != nil {
				return
			}
			l := binary.BigEndian.Uint32(hdr[:])
			rec := make([]byte, 4+l)
			copy(rec[:4], hdr[:])
			if _, err := io.ReadFull(m1, rec[4:]); err != nil {
				return
			}
			// Reflect client's own ciphertext right back to client!
			_, _ = m1.Write(rec)
		}()

		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			_, _ = ServerHandshake(s1, signer, "jti-reflect", "pool-1", "tgt-1")
		}()
		cli, err := ClientHandshake(c1, fixedHostKeyVerifier(signer.PublicKey()), "jti-reflect", "pool-1", "tgt-1")
		if err != nil {
			t.Fatalf("ClientHandshake: %v", err)
		}
		<-srvDone
		close(reflectCh)

		go func() { _, _ = cli.Write([]byte("PING_FROM_CLIENT")) }()
		buf := make([]byte, 64)
		if _, err := cli.Read(buf); err == nil || !strings.Contains(err.Error(), "decrypt record") {
			t.Fatalf("expected reflected record to fail AEAD authentication, got %v", err)
		}
	})

	// 4. Counter wrap guard (seq == math.MaxUint64) must fail closed before reusing nonce
	t.Run("nonce exhaustion", func(t *testing.T) {
		cli, srv := establishPair(t, signer, "jti-wrap", "pool-1", "tgt-1")
		defer cli.Close()
		defer srv.Close()

		cli.writeSeq = math.MaxUint64
		if _, err := cli.Write([]byte("overflow")); !errors.Is(err, ErrNonceExhausted) {
			t.Fatalf("expected ErrNonceExhausted on write wrap, got %v", err)
		}
	})

	// 5. Mid-record truncation right after the 4-byte length header must return io.ErrUnexpectedEOF (not io.EOF)
	t.Run("mid-record header-only truncation returns ErrUnexpectedEOF", func(t *testing.T) {
		cli, srv := establishPair(t, signer, "jti-trunc", "pool-1", "tgt-1")
		defer cli.Close()
		defer srv.Close()

		go func() {
			// Write ONLY a 4-byte ciphertext length header (ctLen=32) to the raw underlying pipe and close immediately!
			var hdr [4]byte
			binary.BigEndian.PutUint32(hdr[:], 32)
			_, _ = srv.raw.Write(hdr[:])
			_ = srv.raw.Close()
		}()

		out := make([]byte, 64)
		_, rerr := cli.Read(out)
		if !errors.Is(rerr, io.ErrUnexpectedEOF) {
			t.Fatalf("expected io.ErrUnexpectedEOF on truncated record after header, got %v", rerr)
		}
	})
}
