package e2ee

import (
	"bytes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/ssh"
)

const (
	// HandshakeTimeout bounds the 1-RTT X25519 + Ed25519 E2EE handshake.
	HandshakeTimeout = 10 * time.Second

	x25519PubSize       = 32
	nonceSize           = 32
	clientHelloSize     = 4 + x25519PubSize + nonceSize
	maxSSHPubWireBytes  = 4096
	maxSigBlobBytes     = 4096
	maxRecordPlaintext  = 32768
	aeadOverhead        = chacha20poly1305.Overhead
	maxRecordCiphertext = maxRecordPlaintext + aeadOverhead

	dirC2S uint32 = 1
	dirS2C uint32 = 2

	contextPrefix    = "timedgate-e2ee-v1|"
	transcriptPrefix = "timedgate-e2ee-v1-sig|"
	hkdfInfoC2S      = "timedgate-e2ee-v1-c2s"
	hkdfInfoS2C      = "timedgate-e2ee-v1-s2c"
)

var (
	protocolMagic = [4]byte{'T', 'G', 'E', '1'}

	// ErrNonceExhausted is returned if a stream reaches the 64-bit record counter ceiling.
	ErrNonceExhausted = errors.New("e2ee: record sequence counter exhausted")
)

// Conn wraps an underlying net.Conn in an authenticated, zero-knowledge ChaCha20-Poly1305
// record stream where the Relay only ever observes opaque ciphertext.
type Conn struct {
	raw     net.Conn
	peerPub ssh.PublicKey

	readMu   sync.Mutex
	readAEAD cipher.AEAD
	readDir  uint32
	readSeq  uint64
	readErr  error
	ctBuf    []byte
	ptBuf    []byte
	readOff  int

	writeMu   sync.Mutex
	writeAEAD cipher.AEAD
	writeDir  uint32
	writeSeq  uint64
	writeErr  error
	writeBuf  []byte
}

var _ net.Conn = (*Conn)(nil)

func buildContext(grantJTI, poolID, targetID string) (string, error) {
	grantJTI = strings.TrimSpace(grantJTI)
	poolID = strings.TrimSpace(poolID)
	targetID = strings.TrimSpace(targetID)
	if grantJTI == "" || targetID == "" {
		return "", errors.New("e2ee: grantJTI and targetID are required")
	}
	for _, field := range []string{grantJTI, poolID, targetID} {
		if strings.ContainsAny(field, "|\x00") {
			return "", errors.New("e2ee: context field contains forbidden delimiter")
		}
	}
	return contextPrefix + grantJTI + "|" + poolID + "|" + targetID, nil
}

func computeTranscript(ctxStr string, clientEphPub, clientNonce, serverEphPub, serverNonce, sshPubWire []byte) [32]byte {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(ctxStr)))

	h := sha256.New()
	h.Write([]byte(transcriptPrefix))
	h.Write(lenBuf[:])
	h.Write([]byte(ctxStr))
	h.Write(clientEphPub)
	h.Write(clientNonce)
	h.Write(serverEphPub)
	h.Write(serverNonce)
	h.Write(sshPubWire)

	var out [32]byte
	h.Sum(out[:0])
	return out
}

func deriveSessionAEADs(shared, clientNonce, serverNonce []byte, ctxStr string) (c2sAEAD, s2cAEAD cipher.AEAD, err error) {
	if len(shared) != x25519PubSize {
		return nil, nil, errors.New("e2ee: invalid ECDH shared secret length")
	}
	saltH := sha256.New()
	saltH.Write(clientNonce)
	saltH.Write(serverNonce)
	saltH.Write([]byte(ctxStr))
	salt := saltH.Sum(nil)
	defer clear(salt)

	c2sKey := make([]byte, chacha20poly1305.KeySize)
	defer clear(c2sKey)
	if _, err := io.ReadFull(hkdf.New(sha256.New, shared, salt, []byte(hkdfInfoC2S)), c2sKey); err != nil {
		return nil, nil, fmt.Errorf("e2ee: derive c2s key: %w", err)
	}

	s2cKey := make([]byte, chacha20poly1305.KeySize)
	defer clear(s2cKey)
	if _, err := io.ReadFull(hkdf.New(sha256.New, shared, salt, []byte(hkdfInfoS2C)), s2cKey); err != nil {
		return nil, nil, fmt.Errorf("e2ee: derive s2c key: %w", err)
	}

	c2sAEAD, err = chacha20poly1305.New(c2sKey)
	if err != nil {
		return nil, nil, fmt.Errorf("e2ee: init c2s AEAD: %w", err)
	}
	s2cAEAD, err = chacha20poly1305.New(s2cKey)
	if err != nil {
		return nil, nil, fmt.Errorf("e2ee: init s2c AEAD: %w", err)
	}
	return c2sAEAD, s2cAEAD, nil
}

func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

// ClientHandshake performs the 1-RTT authenticated X25519 + Ed25519 handshake from the CLI side.
// verifyHostKey MUST be non-nil and enforces strict known_hosts TOFU or pinned fingerprint verification.
func ClientHandshake(raw net.Conn, verifyHostKey func(ssh.PublicKey) error, grantJTI, poolID, targetID string) (*Conn, error) {
	if raw == nil {
		return nil, errors.New("e2ee: nil connection")
	}
	if verifyHostKey == nil {
		return nil, errors.New("e2ee: verifyHostKey callback is required (fail-closed)")
	}
	ctxStr, err := buildContext(grantJTI, poolID, targetID)
	if err != nil {
		return nil, err
	}

	if err := raw.SetDeadline(time.Now().Add(HandshakeTimeout)); err != nil {
		return nil, fmt.Errorf("e2ee: set handshake deadline: %w", err)
	}
	defer func() { _ = raw.SetDeadline(time.Time{}) }()

	clientEphPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("e2ee: generate client X25519 key: %w", err)
	}
	clientEphPub := clientEphPriv.PublicKey().Bytes()

	var clientNonce [nonceSize]byte
	if _, err := io.ReadFull(rand.Reader, clientNonce[:]); err != nil {
		return nil, fmt.Errorf("e2ee: generate client nonce: %w", err)
	}

	// ClientHello: magic(4) || clientEphPub(32) || clientNonce(32)
	var hello [clientHelloSize]byte
	copy(hello[0:4], protocolMagic[:])
	copy(hello[4:4+x25519PubSize], clientEphPub)
	copy(hello[4+x25519PubSize:], clientNonce[:])
	if err := writeFull(raw, hello[:]); err != nil {
		return nil, fmt.Errorf("e2ee: write client hello: %w", err)
	}

	// ServerHello fixed prefix: magic(4) || serverEphPub(32) || serverNonce(32) || uint16(pubLen)
	var fixedHdr [4 + x25519PubSize + nonceSize + 2]byte
	if _, err := io.ReadFull(raw, fixedHdr[:]); err != nil {
		return nil, fmt.Errorf("e2ee: read server hello: %w", err)
	}
	if !bytes.Equal(fixedHdr[0:4], protocolMagic[:]) {
		return nil, errors.New("e2ee: invalid server hello magic")
	}
	serverEphPubBytes := fixedHdr[4 : 4+x25519PubSize]
	serverNonce := fixedHdr[4+x25519PubSize : 4+x25519PubSize+nonceSize]
	pubLen := int(binary.BigEndian.Uint16(fixedHdr[4+x25519PubSize+nonceSize:]))
	if pubLen == 0 || pubLen > maxSSHPubWireBytes {
		return nil, fmt.Errorf("e2ee: invalid server host key length %d", pubLen)
	}

	sshPubWire := make([]byte, pubLen)
	if _, err := io.ReadFull(raw, sshPubWire); err != nil {
		return nil, fmt.Errorf("e2ee: read server host key: %w", err)
	}

	var sigLenBuf [2]byte
	if _, err := io.ReadFull(raw, sigLenBuf[:]); err != nil {
		return nil, fmt.Errorf("e2ee: read server signature length: %w", err)
	}
	sigLen := int(binary.BigEndian.Uint16(sigLenBuf[:]))
	if sigLen == 0 || sigLen > maxSigBlobBytes {
		return nil, fmt.Errorf("e2ee: invalid server signature length %d", sigLen)
	}
	sigBlob := make([]byte, sigLen)
	if _, err := io.ReadFull(raw, sigBlob); err != nil {
		return nil, fmt.Errorf("e2ee: read server signature: %w", err)
	}

	sshPub, err := ssh.ParsePublicKey(sshPubWire)
	if err != nil {
		return nil, fmt.Errorf("e2ee: parse server host key: %w", err)
	}
	if sshPub.Type() != ssh.KeyAlgoED25519 {
		return nil, fmt.Errorf("e2ee: unsupported server host key type %q (require %s)", sshPub.Type(), ssh.KeyAlgoED25519)
	}
	if !bytes.Equal(sshPub.Marshal(), sshPubWire) {
		return nil, errors.New("e2ee: non-canonical server host key encoding")
	}

	var sig ssh.Signature
	if err := ssh.Unmarshal(sigBlob, &sig); err != nil || len(sig.Rest) != 0 {
		return nil, errors.New("e2ee: malformed server signature blob")
	}
	if sig.Format != ssh.KeyAlgoED25519 {
		return nil, fmt.Errorf("e2ee: unexpected signature format %q (require %s)", sig.Format, ssh.KeyAlgoED25519)
	}

	transcript := computeTranscript(ctxStr, clientEphPub, clientNonce[:], serverEphPubBytes, serverNonce, sshPubWire)
	if err := sshPub.Verify(transcript[:], &sig); err != nil {
		return nil, fmt.Errorf("e2ee: server transcript signature verification failed: %w", err)
	}
	if err := verifyHostKey(sshPub); err != nil {
		return nil, fmt.Errorf("e2ee: host key verification failed: %w", err)
	}

	peerEphPub, err := ecdh.X25519().NewPublicKey(serverEphPubBytes)
	if err != nil {
		return nil, fmt.Errorf("e2ee: invalid server X25519 public key: %w", err)
	}
	shared, err := clientEphPriv.ECDH(peerEphPub)
	if err != nil {
		return nil, fmt.Errorf("e2ee: X25519 key agreement failed: %w", err)
	}
	defer clear(shared)

	c2sAEAD, s2cAEAD, err := deriveSessionAEADs(shared, clientNonce[:], serverNonce, ctxStr)
	if err != nil {
		return nil, err
	}

	return &Conn{
		raw:       raw,
		peerPub:   sshPub,
		readAEAD:  s2cAEAD,
		readDir:   dirS2C,
		writeAEAD: c2sAEAD,
		writeDir:  dirC2S,
	}, nil
}

// ServerHandshake performs the 1-RTT authenticated X25519 + Ed25519 handshake from the Connector side,
// signing the full session-bound transcript with the deterministic per-target Ed25519 host signer.
func ServerHandshake(raw net.Conn, hostSigner ssh.Signer, grantJTI, poolID, targetID string) (*Conn, error) {
	if raw == nil {
		return nil, errors.New("e2ee: nil connection")
	}
	if hostSigner == nil || hostSigner.PublicKey() == nil {
		return nil, errors.New("e2ee: host signer is required")
	}
	hostPub := hostSigner.PublicKey()
	if hostPub.Type() != ssh.KeyAlgoED25519 {
		return nil, fmt.Errorf("e2ee: host signer must be %s, got %q", ssh.KeyAlgoED25519, hostPub.Type())
	}
	ctxStr, err := buildContext(grantJTI, poolID, targetID)
	if err != nil {
		return nil, err
	}

	if err := raw.SetDeadline(time.Now().Add(HandshakeTimeout)); err != nil {
		return nil, fmt.Errorf("e2ee: set handshake deadline: %w", err)
	}
	defer func() { _ = raw.SetDeadline(time.Time{}) }()

	var hello [clientHelloSize]byte
	if _, err := io.ReadFull(raw, hello[:]); err != nil {
		return nil, fmt.Errorf("e2ee: read client hello: %w", err)
	}
	if !bytes.Equal(hello[0:4], protocolMagic[:]) {
		return nil, errors.New("e2ee: invalid client hello magic")
	}
	clientEphPubBytes := hello[4 : 4+x25519PubSize]
	clientNonce := hello[4+x25519PubSize:]

	peerEphPub, err := ecdh.X25519().NewPublicKey(clientEphPubBytes)
	if err != nil {
		return nil, fmt.Errorf("e2ee: invalid client X25519 public key: %w", err)
	}

	serverEphPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("e2ee: generate server X25519 key: %w", err)
	}
	serverEphPub := serverEphPriv.PublicKey().Bytes()

	var serverNonce [nonceSize]byte
	if _, err := io.ReadFull(rand.Reader, serverNonce[:]); err != nil {
		return nil, fmt.Errorf("e2ee: generate server nonce: %w", err)
	}

	// Validate ECDH (rejects low-order points) BEFORE signing or replying.
	shared, err := serverEphPriv.ECDH(peerEphPub)
	if err != nil {
		return nil, fmt.Errorf("e2ee: X25519 key agreement failed: %w", err)
	}
	defer clear(shared)

	sshPubWire := hostPub.Marshal()
	if len(sshPubWire) == 0 || len(sshPubWire) > maxSSHPubWireBytes {
		return nil, fmt.Errorf("e2ee: invalid host public key wire length %d", len(sshPubWire))
	}

	transcript := computeTranscript(ctxStr, clientEphPubBytes, clientNonce, serverEphPub, serverNonce[:], sshPubWire)
	sig, err := hostSigner.Sign(rand.Reader, transcript[:])
	if err != nil {
		return nil, fmt.Errorf("e2ee: sign handshake transcript: %w", err)
	}
	sigBlob := ssh.Marshal(sig)
	if len(sigBlob) == 0 || len(sigBlob) > maxSigBlobBytes {
		return nil, fmt.Errorf("e2ee: invalid signature wire length %d", len(sigBlob))
	}

	// ServerHello: magic(4) || serverEphPub(32) || serverNonce(32) || uint16(pubLen) || sshPubWire || uint16(sigLen) || sigBlob
	out := make([]byte, 4+x25519PubSize+nonceSize+2+len(sshPubWire)+2+len(sigBlob))
	off := 0
	copy(out[off:], protocolMagic[:])
	off += 4
	copy(out[off:], serverEphPub)
	off += x25519PubSize
	copy(out[off:], serverNonce[:])
	off += nonceSize
	binary.BigEndian.PutUint16(out[off:], uint16(len(sshPubWire)))
	off += 2
	copy(out[off:], sshPubWire)
	off += len(sshPubWire)
	binary.BigEndian.PutUint16(out[off:], uint16(len(sigBlob)))
	off += 2
	copy(out[off:], sigBlob)

	if err := writeFull(raw, out); err != nil {
		return nil, fmt.Errorf("e2ee: write server hello: %w", err)
	}

	c2sAEAD, s2cAEAD, err := deriveSessionAEADs(shared, clientNonce, serverNonce[:], ctxStr)
	if err != nil {
		return nil, err
	}

	return &Conn{
		raw:       raw,
		peerPub:   hostPub,
		readAEAD:  c2sAEAD,
		readDir:   dirC2S,
		writeAEAD: s2cAEAD,
		writeDir:  dirS2C,
	}, nil
}

// PeerPublicKey returns the verified Ed25519 host public key bound to this E2EE session.
func (c *Conn) PeerPublicKey() ssh.PublicKey {
	return c.peerPub
}

func makeRecordNonceAndAAD(dir uint32, seq uint64) (nonce [chacha20poly1305.NonceSize]byte, aad [12]byte) {
	binary.BigEndian.PutUint64(nonce[4:12], seq)
	binary.BigEndian.PutUint32(aad[0:4], dir)
	binary.BigEndian.PutUint64(aad[4:12], seq)
	return nonce, aad
}

// Read decrypts and authenticates records from the underlying stream.
// Safe for concurrent use with Write (independent readMu / writeMu).
func (c *Conn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if c.readErr != nil {
		return 0, c.readErr
	}
	if len(p) == 0 {
		return 0, nil
	}

	for c.readOff >= len(c.ptBuf) {
		var lenHdr [4]byte
		nHdr, err := io.ReadFull(c.raw, lenHdr[:])
		if err != nil {
			if errors.Is(err, io.EOF) {
				return 0, io.EOF
			}
			var ne net.Error
			if nHdr == 0 && errors.As(err, &ne) && ne.Timeout() {
				return 0, err
			}
			c.readErr = err
			return 0, err
		}
		ctLen := binary.BigEndian.Uint32(lenHdr[:])
		if ctLen < aeadOverhead || ctLen > maxRecordCiphertext {
			c.readErr = fmt.Errorf("e2ee: invalid encrypted record length %d", ctLen)
			return 0, c.readErr
		}
		if c.readSeq == math.MaxUint64 {
			c.readErr = ErrNonceExhausted
			return 0, c.readErr
		}
		if cap(c.ctBuf) < int(ctLen) {
			c.ctBuf = make([]byte, ctLen)
		}
		ct := c.ctBuf[:ctLen]
		if _, err := io.ReadFull(c.raw, ct); err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			c.readErr = err
			return 0, err
		}
		nonce, aad := makeRecordNonceAndAAD(c.readDir, c.readSeq)
		pt, err := c.readAEAD.Open(c.ptBuf[:0], nonce[:], ct, aad[:])
		if err != nil {
			c.readErr = fmt.Errorf("e2ee: decrypt record seq=%d: %w", c.readSeq, err)
			return 0, c.readErr
		}
		c.readSeq++
		c.ptBuf = pt
		c.readOff = 0
	}

	n := copy(p, c.ptBuf[c.readOff:])
	c.readOff += n
	if c.readOff >= len(c.ptBuf) {
		clear(c.ptBuf)
		c.ptBuf = c.ptBuf[:0]
		c.readOff = 0
	}
	return n, nil
}

// Write encrypts and frames p into authenticated ChaCha20-Poly1305 records (<= 32 KiB plaintext each).
// Safe for concurrent use with Read (independent readMu / writeMu).
func (c *Conn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.writeErr != nil {
		return 0, c.writeErr
	}
	if len(p) == 0 {
		return 0, nil
	}
	if cap(c.writeBuf) < 4+maxRecordCiphertext {
		c.writeBuf = make([]byte, 4+maxRecordCiphertext)
	}

	written := 0
	for len(p) > 0 {
		if c.writeSeq == math.MaxUint64 {
			c.writeErr = ErrNonceExhausted
			return written, c.writeErr
		}
		chunk := p
		if len(chunk) > maxRecordPlaintext {
			chunk = chunk[:maxRecordPlaintext]
		}
		nonce, aad := makeRecordNonceAndAAD(c.writeDir, c.writeSeq)
		ct := c.writeAEAD.Seal(c.writeBuf[4:4], nonce[:], chunk, aad[:])
		binary.BigEndian.PutUint32(c.writeBuf[0:4], uint32(len(ct)))
		if err := writeFull(c.raw, c.writeBuf[:4+len(ct)]); err != nil {
			c.writeErr = err
			return written, err
		}
		c.writeSeq++
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}

// Close closes the underlying connection.
func (c *Conn) Close() error                       { return c.raw.Close() }
func (c *Conn) LocalAddr() net.Addr                { return c.raw.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr               { return c.raw.RemoteAddr() }
func (c *Conn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *Conn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }
