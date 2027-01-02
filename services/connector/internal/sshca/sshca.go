package sshca

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

const (
	// MaxCertTTL bounds the maximum validity duration of any minted OpenSSH user certificate.
	MaxCertTTL = 12 * time.Hour
	// MaxCertKeyIDBytes bounds the maximum byte length of an OpenSSH certificate KeyId.
	MaxCertKeyIDBytes = 256
)

var (
	validPrincipalRe = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9._-]{0,63}$`)

	// Forbidden file-transfer exec patterns when !opts.AllowSFTP.
	// Note: scp -f (source) and -t (sink) are case-sensitive lowercase flags.
	forbiddenSCPExecRe   = regexp.MustCompile(`(?:^|[\s;|&()\x60'"]|\$\{[a-zA-Z0-9_@*#?!$-]+:?[-=+?])(?:[^\s;|&()\x60'"<>]*/)?scp\s+(?:[^;&|\n]*\s+)?-[a-zA-Z0-9]*[ft][a-zA-Z0-9]*(?:$|[\s/;|&)\x60'"<>}])`)
	forbiddenSFTPExecRe  = regexp.MustCompile(`(?i)(?:^|[\s;|&()\x60'"]|\$\{[a-zA-Z0-9_@*#?!$-]+:?[-=+?])(?:[^\s;|&()\x60'"<>]*/)?(?:sftp-server|internal-sftp)(?:$|[\s;|&)\x60'"<>}])`)
	forbiddenRsyncExecRe = regexp.MustCompile(`(?i)(?:^|[\s;|&()\x60'"]|\$\{[a-zA-Z0-9_@*#?!$-]+:?[-=+?])(?:[^\s;|&()\x60'"<>]*/)?rsync\s+(?:[^;&|\n]*\s+)?--server(?:$|[\s;|&)\x60'"<>}])`)
	pureSCPFlagRe        = regexp.MustCompile(`^-[a-zA-Z0-9]*[ft][a-zA-Z0-9]*$`)
	pureAbsExecPathRe    = regexp.MustCompile(`^/[a-zA-Z0-9._-]+(?:/[a-zA-Z0-9._-]+)*$`)

	allowedSSHEnvVars = map[string]bool{
		"TERM":      true,
		"COLORTERM": true,
		"LANG":      true,
		"LC_CTYPE":  true,
		"LC_ALL":    true,
	}
)

// UserCA manages an in-VPC OpenSSH User Certificate Authority (Ed25519) so the Connector
// can mint short-lived, zero-standing-privilege SSH certificates (ssh-ed25519-cert-v01@openssh.com)
// per approved grant — eliminating static shared SSH private keys from vaults and recording exact
// contractor identities in target Linux /var/log/auth.log and auditd!
type UserCA struct {
	mu          sync.RWMutex
	caSigner    ssh.Signer
	ed25519Priv ed25519.PrivateKey
	pubKeyStr   string
	hostKeyMAC  []byte
}

// CertOptions configures optional certificate restrictions such as force-command and source-address pinning.
type CertOptions struct {
	ForceCommand  string
	SourceAddress string // Optional comma-separated CIDR/IP list for OpenSSH "source-address" critical option
}

// Zeroize wipes in-memory CA key material and derived MAC secrets.
func (c *UserCA) Zeroize() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.ed25519Priv)
	c.ed25519Priv = nil
	clear(c.hostKeyMAC)
	c.hostKeyMAC = nil
	c.caSigner = nil
}

func readPrivateKeyFileStrict(path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	perm := fi.Mode().Perm()
	// Permit owner-only modes (0600, 0400) and read-only Kubernetes fsGroup Secret projection (0440),
	// while rejecting any world permissions or any group write/exec bits (e.g. 0640, 0644, 0660).
	if perm&0o077 != 0 && perm != 0o440 {
		return nil, fmt.Errorf("SSH CA private key %s has insecure permissions %#o (must be 0600, 0400, or read-only K8s Secret 0440)", path, perm)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("SSH CA private key %s is empty", path)
	}
	return b, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".ssh_ca_tmp_*")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		return fmt.Errorf("chmod temp file %s: %w", tmpName, err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("write temp file %s: %w", tmpName, err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync temp file %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename %s -> %s: %w", tmpName, path, err)
	}
	cleanup = false
	return nil
}

func generateCAPEM() ([]byte, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	blk, err := ssh.MarshalPrivateKey(priv, "timedgate-vpc-user-ca")
	clear(priv)
	if err != nil {
		return nil, err
	}
	rawPEM := pem.EncodeToMemory(blk)
	clear(blk.Bytes)
	return rawPEM, nil
}

// LoadOrCreate initializes the Connector's OpenSSH User CA from explicit PEM or persistent StateDir
// (falling back to an in-memory ephemeral Ed25519 CA in stateless dev mode).
func LoadOrCreate(explicitPEM, keyFilePath, stateDir string) (*UserCA, error) {
	var rawPEM []byte
	defer func() {
		clear(rawPEM)
	}()

	explicitPEM = strings.TrimSpace(explicitPEM)
	keyFilePath = strings.TrimSpace(keyFilePath)
	stateDir = strings.TrimSpace(stateDir)
	switch {
	case explicitPEM != "":
		rawPEM = []byte(explicitPEM)
	case keyFilePath != "":
		b, err := readPrivateKeyFileStrict(keyFilePath)
		if err == nil {
			rawPEM = b
			break
		}
		if !errors.Is(err, os.ErrNotExist) || stateDir == "" {
			return nil, fmt.Errorf("read SSH CA key %s: %w", keyFilePath, err)
		}
		log.Printf("[sshca] optional key file %s not mounted; falling back to persistent stateDir %s", keyFilePath, stateDir)
		fallthrough
	case stateDir != "":
		p := filepath.Join(stateDir, "ssh_user_ca_ed25519")
		if _, statErr := os.Stat(p); statErr == nil {
			b, err := readPrivateKeyFileStrict(p)
			if err != nil {
				return nil, fmt.Errorf("read SSH CA key %s: %w", p, err)
			}
			rawPEM = b
		} else if os.IsNotExist(statErr) {
			gen, gerr := generateCAPEM()
			if gerr != nil {
				return nil, gerr
			}
			rawPEM = gen
			if werr := writeFileAtomic(p, rawPEM, 0o600); werr != nil {
				return nil, fmt.Errorf("persist SSH CA private key %s: %w", p, werr)
			}
		} else {
			return nil, fmt.Errorf("stat SSH CA key %s: %w", p, statErr)
		}
	default:
		gen, err := generateCAPEM()
		if err != nil {
			return nil, err
		}
		rawPEM = gen
	}

	rawKey, err := ssh.ParseRawPrivateKey(rawPEM)
	if err != nil {
		return nil, fmt.Errorf("parse SSH User CA private key: %w", err)
	}
	signer, err := ssh.NewSignerFromKey(rawKey)
	if err != nil {
		return nil, fmt.Errorf("build SSH User CA signer: %w", err)
	}
	var edPriv ed25519.PrivateKey
	switch k := rawKey.(type) {
	case *ed25519.PrivateKey:
		if k != nil {
			edPriv = *k
		}
	case ed25519.PrivateKey:
		edPriv = k
	}

	// Compute hostKeyMAC incrementally without allocating a concatenated copy of rawPEM.
	h := sha256.New()
	h.Write([]byte("timedgate-proxy-hostkey-v1:"))
	h.Write(rawPEM)
	macSum := h.Sum(nil)
	clear(rawPEM)

	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) + " timedgate-vpc-user-ca"
	if stateDir != "" {
		if werr := writeFileAtomic(filepath.Join(stateDir, "ssh_user_ca.pub"), []byte(pubLine+"\n"), 0o644); werr != nil {
			clear(edPriv)
			clear(macSum)
			return nil, fmt.Errorf("persist SSH CA public key: %w", werr)
		}
	}
	return &UserCA{
		caSigner:    signer,
		ed25519Priv: edPriv,
		pubKeyStr:   pubLine,
		hostKeyMAC:  macSum,
	}, nil
}

// DeriveTargetHostSigner deterministically derives a stable per-target Ed25519 SSH proxy host key
// so `ssh -o ProxyCommand="tg proxy-ssh %h"` never triggers OpenSSH `REMOTE HOST IDENTIFICATION HAS CHANGED!`.
func (ca *UserCA) DeriveTargetHostSigner(targetID string) (ssh.Signer, error) {
	trimmed := strings.TrimSpace(targetID)
	if ca == nil || trimmed == "" {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return ssh.NewSignerFromKey(priv)
	}
	ca.mu.RLock()
	if len(ca.hostKeyMAC) == 0 {
		ca.mu.RUnlock()
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return ssh.NewSignerFromKey(priv)
	}
	mac := hmac.New(sha256.New, ca.hostKeyMAC)
	mac.Write([]byte("target:" + trimmed))
	seed := mac.Sum(nil)[:ed25519.SeedSize]
	ca.mu.RUnlock()

	priv := ed25519.NewKeyFromSeed(seed)
	clear(seed)
	return ssh.NewSignerFromKey(priv)
}

// AuthorizedCAKeyLine returns the exact public key line to place in /etc/ssh/timedgate_ca.pub
// (`TrustedUserCAKeys /etc/ssh/timedgate_ca.pub` in sshd_config).
func (ca *UserCA) AuthorizedCAKeyLine() string {
	if ca == nil {
		return ""
	}
	ca.mu.RLock()
	defer ca.mu.RUnlock()
	return ca.pubKeyStr
}

func hasUnsafeKeyIDChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7F || unicode.IsSpace(r) || r == '"' || r == '\'' || r == '`' {
			return true
		}
	}
	return false
}

func validateSourceAddressList(s string) error {
	if hasUnsafeKeyIDChars(s) {
		return errors.New("SSH certificate source-address contains invalid characters")
	}
	parts := strings.Split(s, ",")
	for _, p := range parts {
		if p == "" {
			return errors.New("SSH certificate source-address contains empty entry")
		}
		if _, _, err := net.ParseCIDR(p); err != nil && net.ParseIP(p) == nil {
			return fmt.Errorf("invalid SSH certificate source-address entry %q", p)
		}
	}
	return nil
}

// MintSessionCertSigner generates a single-session throwaway Ed25519 keypair in RAM and signs an
// OpenSSH User Certificate strictly bounded to ttl, principal, CSPRNG serial, and least-privilege extensions.
func (ca *UserCA) MintSessionCertSigner(principal, contractorEmail, jti string, ttl time.Duration, forceCommand string) (ssh.Signer, *ssh.Certificate, error) {
	return ca.MintSessionCertSignerWithOptions(principal, contractorEmail, jti, ttl, CertOptions{
		ForceCommand: forceCommand,
	})
}

// MintSessionCertSignerWithOptions generates a single-session throwaway Ed25519 keypair in RAM and signs
// an OpenSSH User Certificate with strict principal, TTL, KeyId, force-command, and source-address validation.
func (ca *UserCA) MintSessionCertSignerWithOptions(principal, contractorEmail, jti string, ttl time.Duration, opts CertOptions) (ssh.Signer, *ssh.Certificate, error) {
	if ca == nil {
		return nil, nil, errors.New("SSH User CA is not initialized")
	}
	if !validPrincipalRe.MatchString(principal) {
		return nil, nil, fmt.Errorf("invalid SSH certificate principal %q", principal)
	}
	if ttl <= 0 || ttl > MaxCertTTL {
		return nil, nil, fmt.Errorf("SSH certificate TTL must be in (0, %s]", MaxCertTTL)
	}
	if contractorEmail == "" || jti == "" {
		return nil, nil, errors.New("SSH certificate contractorEmail and jti are required")
	}
	if hasUnsafeKeyIDChars(contractorEmail) || hasUnsafeKeyIDChars(jti) {
		return nil, nil, errors.New("SSH certificate KeyId fields contain forbidden control, whitespace, or quote characters")
	}
	keyID := fmt.Sprintf("timedgate:%s:jti=%s", contractorEmail, jti)
	if len(keyID) > MaxCertKeyIDBytes {
		return nil, nil, fmt.Errorf("SSH certificate KeyId exceeds %d bytes", MaxCertKeyIDBytes)
	}
	if strings.ContainsRune(opts.ForceCommand, 0) {
		return nil, nil, errors.New("SSH certificate force-command must not contain NUL bytes")
	}
	critOpts := map[string]string{}
	if fc := strings.TrimSpace(opts.ForceCommand); fc != "" {
		critOpts["force-command"] = fc
	}
	if opts.SourceAddress != "" {
		if err := validateSourceAddressList(opts.SourceAddress); err != nil {
			return nil, nil, err
		}
		critOpts["source-address"] = opts.SourceAddress
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		clear(priv)
		return nil, nil, err
	}
	keySigner, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		clear(priv)
		return nil, nil, err
	}
	var serialBytes [8]byte
	if _, err := rand.Read(serialBytes[:]); err != nil {
		clear(priv)
		return nil, nil, err
	}
	serial := binary.BigEndian.Uint64(serialBytes[:])
	if serial == 0 {
		serial = 1
	}

	now := time.Now().UTC()
	cert := &ssh.Certificate{
		Key:             sshPub,
		Serial:          serial,
		CertType:        ssh.UserCert,
		KeyId:           keyID,
		ValidPrincipals: []string{principal},
		ValidAfter:      uint64(now.Add(-30 * time.Second).Unix()),
		ValidBefore:     uint64(now.Add(ttl).Unix()),
		Permissions: ssh.Permissions{
			CriticalOptions: critOpts,
			Extensions: map[string]string{
				"permit-pty": "", // Explicitly omits permit-port-forwarding, permit-agent-forwarding, permit-X11-forwarding, permit-user-rc!
			},
		},
	}

	ca.mu.RLock()
	signer := ca.caSigner
	if signer == nil {
		ca.mu.RUnlock()
		clear(priv)
		return nil, nil, errors.New("SSH User CA is not initialized")
	}
	signErr := cert.SignCert(rand.Reader, signer)
	ca.mu.RUnlock()
	if signErr != nil {
		clear(priv)
		return nil, nil, fmt.Errorf("sign OpenSSH user certificate: %w", signErr)
	}
	certSigner, err := ssh.NewCertSigner(cert, keySigner)
	if err != nil {
		clear(priv)
		return nil, nil, err
	}
	return certSigner, cert, nil
}

// ParsePinnedHostKeyCallbackStrict verifies the upstream target's SSH host key and FAILS CLOSED
// when pinned is empty or unparseable.
func ParsePinnedHostKeyCallbackStrict(pinned string) (ssh.HostKeyCallback, error) {
	pinned = strings.TrimSpace(pinned)
	if pinned == "" {
		return nil, errors.New("pinned SSH host key is required")
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pinned))
	if err != nil {
		return nil, fmt.Errorf("parse pinned SSH host key: %w", err)
	}
	return ssh.FixedHostKey(pub), nil
}

// ParsePinnedHostKeyCallback verifies the upstream target's SSH host key if pinned,
// or falls back to InsecureIgnoreHostKey with a clear security warning when pinned is empty.
func ParsePinnedHostKeyCallback(pinned string) (ssh.HostKeyCallback, error) {
	pinned = strings.TrimSpace(pinned)
	if pinned == "" {
		log.Printf("[sshca] SECURITY WARNING: pinned SSH host key is empty; falling back to ssh.InsecureIgnoreHostKey (configure cert_fingerprint or use ParsePinnedHostKeyCallbackStrict)")
		return ssh.InsecureIgnoreHostKey(), nil
	}
	return ParsePinnedHostKeyCallbackStrict(pinned)
}

type syncTranscriptWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncTranscriptWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

// ProxyOptions configures BridgeSSHProxyWithOptions for per-channel IPS, deterministic host keys,
// downstream password authentication, and SFTP / loopback-forward policy gates.
type ProxyOptions struct {
	ExpectedDownstreamUser        string
	ExpectedPassword              string // When non-empty, requires password auth verified with subtle.ConstantTimeCompare
	HostSigner                    ssh.Signer
	AllowSFTP                     bool // Permits OpenSSH 9+ `scp`/`sftp` subsystem ONLY when policy FileTransfer=="enabled"
	AllowLoopbackForward          bool // Permits 127.0.0.1 / ::1 `direct-tcpip` ONLY when explicitly enabled for VS Code Remote-SSH
	KillCh                        <-chan struct{}
	ExecCommandCallback           func(cmd string) bool
	NewChannelInputCallback       func() func([]byte) bool
	NewNonPTYChannelInputCallback func() func([]byte) bool
	TranscriptWriter              io.Writer
}

// BridgeOptions is an alias for ProxyOptions for caller convenience.
type BridgeOptions = ProxyOptions

func isExecIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func execHexDigitVal(b byte) (int, bool) {
	switch {
	case b >= '0' && b <= '9':
		return int(b - '0'), true
	case b >= 'a' && b <= 'f':
		return int(b-'a') + 10, true
	case b >= 'A' && b <= 'F':
		return int(b-'A') + 10, true
	default:
		return 0, false
	}
}

type execShellLexCtx uint8

const (
	execCtxNormal execShellLexCtx = iota
	execCtxDouble
	execCtxCmdSubst
	execCtxParamSubst
	execCtxParamSubstDouble
	execCtxSubshell
	execCtxSubshellEmpty
	execCtxCaseHeader
	execCtxCaseHeaderWord
	execCtxCasePattern
	execCtxCaseBody
)

type execCmdPrefixMode uint8

const (
	execPrefixNone execCmdPrefixMode = iota
	execPrefixTime
	execPrefixFunctionName
	execPrefixFunctionWord
	execPrefixCoprocStart
	execPrefixCoprocName
	execPrefixCoprocAfterName
	execPrefixFor
)

const (
	execAssignWordIdle uint8 = iota
	execAssignWordIdent
	execAssignWordAssign
	execAssignWordOther
)

func isExecIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isExecCmdBodyCtx(c execShellLexCtx) bool {
	return c == execCtxCmdSubst || c == execCtxSubshell || c == execCtxSubshellEmpty || c == execCtxCaseBody
}

const maxExecBacktickRecursion = 16

func scanExecPOSIXBacktick(s string, openIdx int) (closeIdx int, found bool) {
	for k := openIdx + 1; k < len(s); {
		if s[k] == '\\' {
			if k+1 < len(s) {
				k += 2
				continue
			}
			return len(s), false
		}
		if s[k] == '`' {
			return k, true
		}
		k++
	}
	return len(s), false
}

func unescapeExecPOSIXBacktick(inner string, inDouble bool) string {
	if !strings.Contains(inner, "\\") {
		return inner
	}
	var out strings.Builder
	out.Grow(len(inner))
	for k := 0; k < len(inner); {
		if inner[k] == '\\' && k+1 < len(inner) {
			next := inner[k+1]
			if next == '\r' && k+2 < len(inner) && inner[k+2] == '\n' {
				k += 3
				continue
			}
			if next == '\n' {
				k += 2
				continue
			}
			if next == '\\' || next == '$' || next == '`' || (inDouble && next == '"') {
				out.WriteByte(next)
				k += 2
				continue
			}
			out.WriteByte('\\')
			out.WriteByte(next)
			k += 2
			continue
		}
		out.WriteByte(inner[k])
		k++
	}
	return out.String()
}

func hasExecTrailingOddBackslash(s string) bool {
	bs := 0
	for k := len(s) - 1; k >= 0 && s[k] == '\\'; k-- {
		bs++
	}
	return bs%2 == 1
}

func isShellCommentStartByte(prev byte, atStart bool) bool {
	if atStart {
		return true
	}
	switch prev {
	case ' ', '\t', '\n', ';', '&', '|', '(', ')', '<', '>':
		return true
	default:
		return false
	}
}

func isExecShellWordSep(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\r', ';', '&', '|', '(', ')', '<', '>', '`':
		return true
	default:
		return false
	}
}

func isExecShellWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

func matchExecReservedWordAt(s string, i int, word string, requireWhitespaceAfter bool) bool {
	if i+len(word) > len(s) {
		return false
	}
	if s[i:i+len(word)] != word {
		return false
	}
	if i+len(word) == len(s) {
		return !requireWhitespaceAfter
	}
	next := s[i+len(word)]
	if requireWhitespaceAfter {
		return isExecShellWhitespace(next)
	}
	return isExecShellWordSep(next)
}

func matchExecCmdIntroducer(s string, i int) int {
	for _, kw := range []string{"then", "elif", "else", "while", "until", "if", "do"} {
		if matchExecReservedWordAt(s, i, kw, true) {
			return len(kw)
		}
	}
	if s[i] == '{' || s[i] == '!' {
		if i+1 < len(s) && (isExecShellWhitespace(s[i+1]) || (s[i] == '{' && s[i+1] == ';')) {
			return 1
		}
	}
	return 0
}

func matchExecDeclBuiltin(s string, i int) int {
	for _, kw := range []string{"declare", "local", "export", "readonly", "typeset"} {
		if matchExecReservedWordAt(s, i, kw, true) {
			return len(kw)
		}
	}
	return 0
}

func decodeExecANSICBody(inner string, out *strings.Builder) (bool, int) {
	return decodeExecANSICBodyEx(inner, out, false)
}

func decodeExecANSICBodyEx(inner string, out *strings.Builder, collapseNL bool) (bool, int) {
	writeByte := func(b byte) {
		if collapseNL && (b == '\n' || b == '\r') {
			out.WriteByte(' ')
			return
		}
		out.WriteByte(b)
	}
	for k := 0; k < len(inner); {
		if inner[k] != '\\' || k+1 >= len(inner) {
			if inner[k] == 0 {
				return true, k
			}
			writeByte(inner[k])
			k++
			continue
		}
		next := inner[k+1]
		switch next {
		case '\\', '\'', '"':
			writeByte(next)
			k += 2
		case 'a':
			writeByte('\a')
			k += 2
		case 'b':
			writeByte('\b')
			k += 2
		case 'c':
			if k+2 < len(inner) {
				ctrlChar := inner[k+2]
				advance := 3
				if ctrlChar == '\\' && k+3 < len(inner) {
					ctrlChar = inner[k+3]
					advance = 4
				}
				var b byte
				if ctrlChar == '?' {
					b = 0x7f
				} else {
					b = ctrlChar & 0x1f
				}
				if b == 0 {
					return true, k
				}
				writeByte(b)
				k += advance
			} else {
				out.WriteString(`\c`)
				k += 2
			}
		case 'e', 'E':
			writeByte(0x1b)
			k += 2
		case 'f':
			writeByte('\f')
			k += 2
		case 'n':
			writeByte('\n')
			k += 2
		case 'r':
			writeByte('\r')
			k += 2
		case 't':
			writeByte('\t')
			k += 2
		case 'v':
			writeByte('\v')
			k += 2
		case 'x':
			val := 0
			digits := 0
			p := k + 2
			for p < len(inner) && digits < 2 {
				d, ok := execHexDigitVal(inner[p])
				if !ok {
					break
				}
				val = (val << 4) | d
				p++
				digits++
			}
			if digits > 0 {
				if val == 0 {
					return true, k
				}
				writeByte(byte(val))
				k = p
			} else {
				out.WriteString(`\x`)
				k += 2
			}
		case 'u', 'U':
			maxDigits := 4
			if next == 'U' {
				maxDigits = 8
			}
			val := 0
			digits := 0
			p := k + 2
			for p < len(inner) && digits < maxDigits {
				d, ok := execHexDigitVal(inner[p])
				if !ok {
					break
				}
				val = (val << 4) | d
				p++
				digits++
			}
			if digits > 0 && val <= utf8.MaxRune {
				if val == 0 {
					return true, k
				}
				if collapseNL && (val == '\n' || val == '\r') {
					out.WriteByte(' ')
				} else {
					out.WriteRune(rune(val))
				}
				k = p
			} else {
				out.WriteByte('\\')
				writeByte(next)
				k += 2
			}
		default:
			if next >= '0' && next <= '7' {
				val := 0
				digits := 0
				p := k + 1
				for p < len(inner) && digits < 3 && inner[p] >= '0' && inner[p] <= '7' {
					val = (val << 3) | int(inner[p]-'0')
					p++
					digits++
				}
				if byte(val&0xFF) == 0 {
					return true, k
				}
				writeByte(byte(val & 0xFF))
				k = p
			} else {
				out.WriteByte('\\')
				writeByte(next)
				k += 2
			}
		}
	}
	return false, 0
}

func hasExecANSICQuoteCandidate(s string) bool {
	return strings.Contains(s, "$'") || (strings.Contains(s, "$") && strings.Contains(s, "\\") && strings.Contains(s, "'"))
}

// lexExecShellViewA runs the unified single-pass recursive View A POSIX/Bash lexer for SSH exec commands:
// strips POSIX `\\\r\n`, `\\\n`, and trailing EOF `\` continuations, unescapes each POSIX backtick level
// strictly once before recursing, decodes ANSI-C `$'...'` (including continuation-split `$\`+`\n`+`'...'`),
// and unwraps locale-translated `$"..."` (including continuation-split `$\`+`\n`+`"..."`).
func lexExecShellViewA(s string) string {
	return lexExecShellViewADepthEx(s, true, 0, false)
}

func lexExecShellViewACollapseNL(s string) string {
	return lexExecShellViewADepthEx(s, true, 0, true)
}

func lexExecShellViewADepth(s string, stripTrailingEOF bool, depth int) string {
	return lexExecShellViewADepthEx(s, stripTrailingEOF, depth, false)
}

func lexExecShellViewADepthEx(s string, stripTrailingEOF bool, depth int, collapseANSICNL bool) string {
	if !strings.Contains(s, "\\") && !strings.Contains(s, "$'") && !strings.Contains(s, `$"`) &&
		!(strings.Contains(s, "${") && strings.ContainsAny(s, "\r\n")) {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	stack := make([]execShellLexCtx, 0, 8)
	topCtx := func() execShellLexCtx {
		if len(stack) == 0 {
			return execCtxNormal
		}
		return stack[len(stack)-1]
	}
	pushCtx := func(c execShellLexCtx) {
		stack = append(stack, c)
	}
	popCtx := func() {
		if len(stack) > 0 {
			stack = stack[:len(stack)-1]
		}
	}
	setTopCtx := func(c execShellLexCtx) {
		if len(stack) > 0 {
			stack[len(stack)-1] = c
		}
	}
	markCaseHeaderWord := func() {
		if topCtx() == execCtxCaseHeader {
			setTopCtx(execCtxCaseHeaderWord)
		}
	}
	markNonEmptySubshell := func() {
		if topCtx() == execCtxSubshellEmpty {
			setTopCtx(execCtxSubshell)
		}
	}

	inSingle := false
	hasEmitted := false
	var lastEmitted byte
	lastEscaped := false
	lastClosedCmdSubst := false
	pendingUnescapedDollar := false
	pendingUnescapedProcSubst := false
	atCmdStart := true
	prefixMode := execPrefixNone

	emitByte := func(b byte, escaped, closedCmdSubst, unescapedProcSubst bool) {
		out.WriteByte(b)
		lastEmitted = b
		hasEmitted = true
		lastEscaped = escaped
		lastClosedCmdSubst = closedCmdSubst
		pendingUnescapedProcSubst = unescapedProcSubst
	}
	emitString := func(str string) {
		if len(str) == 0 {
			return
		}
		out.WriteString(str)
		lastEmitted = str[len(str)-1]
		hasEmitted = true
		lastEscaped = false
		lastClosedCmdSubst = false
		pendingUnescapedProcSubst = false
	}
	flushPendingDollar := func() {
		if pendingUnescapedDollar {
			out.WriteByte('$')
			lastEmitted = '$'
			hasEmitted = true
			lastEscaped = false
			lastClosedCmdSubst = false
			pendingUnescapedDollar = false
			pendingUnescapedProcSubst = false
			atCmdStart = false
			prefixMode = execPrefixNone
		}
	}
	emitBacktick := func(openIdx int, inDouble bool) int {
		closeIdx, found := scanExecPOSIXBacktick(s, openIdx)
		inner := unescapeExecPOSIXBacktick(s[openIdx+1:closeIdx], inDouble)
		processed := inner
		if depth < maxExecBacktickRecursion {
			processed = lexExecShellViewADepthEx(inner, stripTrailingEOF && !found, depth+1, collapseANSICNL)
		}
		out.WriteByte('`')
		out.WriteString(processed)
		if found {
			if hasExecTrailingOddBackslash(processed) {
				out.WriteByte(' ')
			}
			out.WriteByte('`')
		}
		lastEmitted = '`'
		hasEmitted = true
		lastEscaped = false
		lastClosedCmdSubst = false
		pendingUnescapedDollar = false
		pendingUnescapedProcSubst = false
		atCmdStart = false
		prefixMode = execPrefixNone
		if found {
			return closeIdx + 1
		}
		return len(s)
	}

	for i := 0; i < len(s); {
		if inSingle {
			if s[i] == '\'' {
				inSingle = false
			}
			emitByte(s[i], false, false, false)
			atCmdStart = false
			prefixMode = execPrefixNone
			i++
			continue
		}
		top := topCtx()
		if pendingUnescapedDollar {
			if s[i] == '\\' {
				j := i
				for j < len(s) && s[j] == '\\' {
					j++
				}
				if j-i == 1 {
					if j+1 < len(s) && s[j] == '\r' && s[j+1] == '\n' {
						i = j + 2
						continue
					}
					if j < len(s) && s[j] == '\n' {
						i = j + 1
						continue
					}
					if stripTrailingEOF && j == len(s) {
						i = j
						continue
					}
				}
				flushPendingDollar()
			} else if top == execCtxDouble || top == execCtxParamSubstDouble {
				if s[i] == '$' {
					pendingUnescapedDollar = false
					emitString("$$")
					atCmdStart = false
					prefixMode = execPrefixNone
					i++
					continue
				}
				if s[i] == '(' {
					pendingUnescapedDollar = false
					pushCtx(execCtxCmdSubst)
					emitString("$(")
					atCmdStart = true
					prefixMode = execPrefixNone
					i++
					continue
				}
				if s[i] == '{' {
					pendingUnescapedDollar = false
					pushCtx(execCtxParamSubstDouble)
					emitString("${")
					atCmdStart = false
					prefixMode = execPrefixNone
					i++
					continue
				}
				flushPendingDollar()
			} else {
				switch s[i] {
				case '$':
					pendingUnescapedDollar = false
					emitString("$$")
					atCmdStart = false
					prefixMode = execPrefixNone
					i++
					continue
				case '\'':
					j := i + 1
					foundClose := false
					for j < len(s) {
						if s[j] == '\\' && j+1 < len(s) {
							j += 2
							continue
						}
						if s[j] == '\'' {
							foundClose = true
							break
						}
						j++
					}
					if foundClose {
						pendingUnescapedDollar = false
						decodeExecANSICBodyEx(s[i+1:j], &out, collapseANSICNL)
						lastEmitted = '\''
						hasEmitted = true
						lastEscaped = false
						lastClosedCmdSubst = false
						pendingUnescapedProcSubst = false
						atCmdStart = false
						prefixMode = execPrefixNone
						i = j + 1
						continue
					}
					flushPendingDollar()
				case '"':
					pendingUnescapedDollar = false
					pushCtx(execCtxDouble)
					emitByte('"', false, false, false)
					atCmdStart = false
					prefixMode = execPrefixNone
					i++
					continue
				case '(':
					pendingUnescapedDollar = false
					pushCtx(execCtxCmdSubst)
					emitString("$(")
					atCmdStart = true
					prefixMode = execPrefixNone
					i++
					continue
				case '{':
					pendingUnescapedDollar = false
					pushCtx(execCtxParamSubst)
					emitString("${")
					atCmdStart = false
					prefixMode = execPrefixNone
					i++
					continue
				default:
					flushPendingDollar()
				}
			}
		}
		if pendingUnescapedProcSubst && s[i] != '\\' {
			if top != execCtxDouble && top != execCtxParamSubstDouble && s[i] == '(' {
				markNonEmptySubshell()
				pushCtx(execCtxCmdSubst)
				emitByte('(', false, false, false)
				atCmdStart = true
				prefixMode = execPrefixNone
				i++
				continue
			}
			pendingUnescapedProcSubst = false
		}
		if top == execCtxDouble || top == execCtxParamSubstDouble {
			if s[i] == '\\' {
				j := i
				for j < len(s) && s[j] == '\\' {
					j++
				}
				bs := j - i
				if bs%2 == 1 {
					if j+1 < len(s) && s[j] == '\r' && s[j+1] == '\n' {
						for k := 0; k < bs-1; k++ {
							emitByte('\\', false, false, false)
						}
						i = j + 2
						continue
					}
					if j < len(s) && s[j] == '\n' {
						for k := 0; k < bs-1; k++ {
							emitByte('\\', false, false, false)
						}
						i = j + 1
						continue
					}
					if stripTrailingEOF && j == len(s) {
						for k := 0; k < bs-1; k++ {
							emitByte('\\', false, false, false)
						}
						i = j
						continue
					}
					if j < len(s) {
						for k := 0; k < bs; k++ {
							emitByte('\\', false, false, false)
						}
						emitByte(s[j], true, false, false)
						atCmdStart = false
						prefixMode = execPrefixNone
						i = j + 1
						continue
					}
				}
				for k := 0; k < bs; k++ {
					emitByte('\\', false, false, false)
				}
				atCmdStart = false
				prefixMode = execPrefixNone
				i = j
				continue
			}
			if s[i] == '$' {
				if i+1 < len(s) {
					switch s[i+1] {
					case '$':
						emitString("$$")
						atCmdStart = false
						prefixMode = execPrefixNone
						i += 2
						continue
					case '(':
						pushCtx(execCtxCmdSubst)
						emitString("$(")
						atCmdStart = true
						prefixMode = execPrefixNone
						i += 2
						continue
					case '{':
						pushCtx(execCtxParamSubstDouble)
						emitString("${")
						atCmdStart = false
						prefixMode = execPrefixNone
						i += 2
						continue
					case '\\':
						pendingUnescapedDollar = true
						i++
						continue
					}
				}
				emitByte('$', false, false, false)
				atCmdStart = false
				prefixMode = execPrefixNone
				i++
				continue
			}
			if s[i] == '`' {
				i = emitBacktick(i, true)
				continue
			}
			if top == execCtxDouble && s[i] == '"' {
				popCtx()
				emitByte('"', false, false, false)
				atCmdStart = false
				prefixMode = execPrefixNone
				i++
				continue
			}
			if top == execCtxParamSubstDouble {
				if s[i] == '"' {
					pushCtx(execCtxDouble)
					emitByte('"', false, false, false)
					atCmdStart = false
					prefixMode = execPrefixNone
					i++
					continue
				}
				if s[i] == '}' {
					popCtx()
					emitByte('}', false, false, false)
					atCmdStart = false
					prefixMode = execPrefixNone
					i++
					continue
				}
				if s[i] == '\n' || s[i] == '\r' {
					emitByte(' ', false, false, false)
					atCmdStart = false
					prefixMode = execPrefixNone
					i++
					continue
				}
			}
			emitByte(s[i], false, false, false)
			atCmdStart = false
			prefixMode = execPrefixNone
			i++
			continue
		}
		if top != execCtxParamSubst && s[i] == '#' && !lastEscaped && !lastClosedCmdSubst && isShellCommentStartByte(lastEmitted, !hasEmitted) {
			markNonEmptySubshell()
			prefixMode = execPrefixNone
			for i < len(s) && s[i] != '\n' {
				emitByte(s[i], false, false, false)
				i++
			}
			continue
		}
		if s[i] == '$' {
			markCaseHeaderWord()
			markNonEmptySubshell()
			if i+1 < len(s) {
				switch s[i+1] {
				case '$':
					emitString("$$")
					atCmdStart = false
					prefixMode = execPrefixNone
					i += 2
					continue
				case '\'':
					j := i + 2
					foundClose := false
					for j < len(s) {
						if s[j] == '\\' && j+1 < len(s) {
							j += 2
							continue
						}
						if s[j] == '\'' {
							foundClose = true
							break
						}
						j++
					}
					if foundClose {
						decodeExecANSICBodyEx(s[i+2:j], &out, collapseANSICNL)
						lastEmitted = '\''
						hasEmitted = true
						lastEscaped = false
						lastClosedCmdSubst = false
						pendingUnescapedProcSubst = false
						atCmdStart = false
						prefixMode = execPrefixNone
						i = j + 1
						continue
					}
				case '"':
					pushCtx(execCtxDouble)
					emitByte('"', false, false, false)
					atCmdStart = false
					prefixMode = execPrefixNone
					i += 2
					continue
				case '(':
					pushCtx(execCtxCmdSubst)
					emitString("$(")
					atCmdStart = true
					prefixMode = execPrefixNone
					i += 2
					continue
				case '{':
					pushCtx(execCtxParamSubst)
					emitString("${")
					atCmdStart = false
					prefixMode = execPrefixNone
					i += 2
					continue
				case '\\':
					pendingUnescapedDollar = true
					i++
					continue
				}
			}
			emitByte('$', false, false, false)
			atCmdStart = false
			prefixMode = execPrefixNone
			i++
			continue
		}
		if s[i] == '<' || s[i] == '>' {
			markCaseHeaderWord()
			markNonEmptySubshell()
			if i+1 < len(s) && s[i+1] == '(' {
				pushCtx(execCtxCmdSubst)
				emitString(s[i : i+2])
				atCmdStart = true
				prefixMode = execPrefixNone
				i += 2
				continue
			}
			emitByte(s[i], false, false, true)
			atCmdStart = false
			prefixMode = execPrefixNone
			i++
			continue
		}
		if s[i] == '`' {
			markCaseHeaderWord()
			markNonEmptySubshell()
			i = emitBacktick(i, false)
			continue
		}
		if s[i] == '\'' {
			markCaseHeaderWord()
			markNonEmptySubshell()
			inSingle = true
			emitByte('\'', false, false, false)
			atCmdStart = false
			prefixMode = execPrefixNone
			i++
			continue
		}
		if s[i] == '"' {
			markCaseHeaderWord()
			markNonEmptySubshell()
			pushCtx(execCtxDouble)
			emitByte('"', false, false, false)
			atCmdStart = false
			prefixMode = execPrefixNone
			i++
			continue
		}
		if s[i] == '\\' {
			j := i
			for j < len(s) && s[j] == '\\' {
				j++
			}
			bs := j - i
			if bs%2 == 1 {
				if j+1 < len(s) && s[j] == '\r' && s[j+1] == '\n' {
					if bs > 1 {
						markCaseHeaderWord()
						markNonEmptySubshell()
					}
					for k := 0; k < bs-1; k++ {
						emitByte('\\', false, false, false)
					}
					i = j + 2
					continue
				}
				if j < len(s) && s[j] == '\n' {
					if bs > 1 {
						markCaseHeaderWord()
						markNonEmptySubshell()
					}
					for k := 0; k < bs-1; k++ {
						emitByte('\\', false, false, false)
					}
					i = j + 1
					continue
				}
				if stripTrailingEOF && j == len(s) {
					if bs > 1 {
						markCaseHeaderWord()
						markNonEmptySubshell()
					}
					for k := 0; k < bs-1; k++ {
						emitByte('\\', false, false, false)
					}
					i = j
					continue
				}
				if j < len(s) {
					markCaseHeaderWord()
					markNonEmptySubshell()
					for k := 0; k < bs; k++ {
						emitByte('\\', false, false, false)
					}
					emitByte(s[j], true, false, false)
					atCmdStart = false
					prefixMode = execPrefixNone
					i = j + 1
					continue
				}
			}
			markCaseHeaderWord()
			markNonEmptySubshell()
			for k := 0; k < bs; k++ {
				emitByte('\\', false, false, false)
			}
			atCmdStart = false
			prefixMode = execPrefixNone
			i = j
			continue
		}
		if top == execCtxCaseBody && s[i] == ';' {
			prefixMode = execPrefixNone
			if i+2 < len(s) && s[i+1] == ';' && s[i+2] == '&' {
				setTopCtx(execCtxCasePattern)
				emitString(";;&")
				atCmdStart = true
				i += 3
				continue
			}
			if i+1 < len(s) && (s[i+1] == ';' || s[i+1] == '&') {
				setTopCtx(execCtxCasePattern)
				emitString(s[i : i+2])
				atCmdStart = true
				i += 2
				continue
			}
		}
		if !lastEscaped && (!hasEmitted || isExecShellWordSep(lastEmitted)) {
			if top == execCtxCaseHeaderWord && matchExecReservedWordAt(s, i, "in", false) {
				setTopCtx(execCtxCasePattern)
				emitString("in")
				atCmdStart = true
				prefixMode = execPrefixNone
				i += 2
				continue
			}
			if isExecCmdBodyCtx(top) && prefixMode == execPrefixTime {
				if matchExecReservedWordAt(s, i, "-p", true) {
					markNonEmptySubshell()
					emitString("-p")
					atCmdStart = true
					prefixMode = execPrefixTime
					i += 2
					continue
				}
				if matchExecReservedWordAt(s, i, "--", true) {
					markNonEmptySubshell()
					emitString("--")
					atCmdStart = true
					prefixMode = execPrefixNone
					i += 2
					continue
				}
				if !isExecShellWhitespace(s[i]) {
					prefixMode = execPrefixNone
				}
			}
			if isExecCmdBodyCtx(top) && prefixMode == execPrefixCoprocAfterName {
				if matchExecReservedWordAt(s, i, "case", true) {
					markNonEmptySubshell()
					pushCtx(execCtxCaseHeader)
					emitString("case")
					atCmdStart = false
					prefixMode = execPrefixNone
					i += 4
					continue
				}
				if kwLen := matchExecCmdIntroducer(s, i); kwLen > 0 {
					markNonEmptySubshell()
					emitString(s[i : i+kwLen])
					atCmdStart = true
					prefixMode = execPrefixNone
					i += kwLen
					continue
				}
				if !isExecShellWhitespace(s[i]) {
					prefixMode = execPrefixNone
				}
			}
			if atCmdStart {
				if (top == execCtxCasePattern || top == execCtxCaseBody) && matchExecReservedWordAt(s, i, "esac", false) {
					popCtx()
					emitString("esac")
					atCmdStart = false
					prefixMode = execPrefixNone
					i += 4
					continue
				}
				if isExecCmdBodyCtx(top) {
					if matchExecReservedWordAt(s, i, "case", true) {
						markNonEmptySubshell()
						pushCtx(execCtxCaseHeader)
						emitString("case")
						atCmdStart = false
						prefixMode = execPrefixNone
						i += 4
						continue
					}
					if matchExecReservedWordAt(s, i, "function", true) {
						markNonEmptySubshell()
						emitString("function")
						atCmdStart = false
						prefixMode = execPrefixFunctionName
						i += 8
						continue
					}
					if matchExecReservedWordAt(s, i, "time", true) {
						markNonEmptySubshell()
						emitString("time")
						atCmdStart = true
						prefixMode = execPrefixTime
						i += 4
						continue
					}
					if matchExecReservedWordAt(s, i, "coproc", true) {
						markNonEmptySubshell()
						emitString("coproc")
						atCmdStart = true
						prefixMode = execPrefixCoprocStart
						i += 6
						continue
					}
					if kwLen := matchExecCmdIntroducer(s, i); kwLen > 0 {
						markNonEmptySubshell()
						emitString(s[i : i+kwLen])
						atCmdStart = true
						prefixMode = execPrefixNone
						i += kwLen
						continue
					}
				}
			}
		}
		if s[i] == '(' {
			prefixMode = execPrefixNone
			if top == execCtxCasePattern {
				if atCmdStart {
					emitByte('(', false, false, false)
					atCmdStart = false
					i++
					continue
				}
				pushCtx(execCtxSubshell)
				emitByte('(', false, false, false)
				atCmdStart = true
				i++
				continue
			}
			if isExecCmdBodyCtx(top) {
				markNonEmptySubshell()
				pushCtx(execCtxSubshellEmpty)
				emitByte('(', false, false, false)
				atCmdStart = true
				i++
				continue
			}
		}
		if s[i] == ')' {
			prefixMode = execPrefixNone
			if top == execCtxCasePattern {
				setTopCtx(execCtxCaseBody)
				emitByte(')', false, false, false)
				atCmdStart = true
			} else if top == execCtxCmdSubst {
				popCtx()
				emitByte(')', false, true, false)
				atCmdStart = false
			} else if top == execCtxSubshellEmpty {
				popCtx()
				emitByte(')', false, false, false)
				atCmdStart = true
			} else if top == execCtxSubshell {
				popCtx()
				emitByte(')', false, false, false)
				atCmdStart = false
			} else {
				emitByte(')', false, false, false)
				atCmdStart = false
			}
			i++
			continue
		}
		if top == execCtxParamSubst && s[i] == '}' {
			popCtx()
			emitByte('}', false, false, false)
			atCmdStart = false
			prefixMode = execPrefixNone
			i++
			continue
		}
		if top == execCtxParamSubst && (s[i] == '\n' || s[i] == '\r') {
			emitByte(' ', false, false, false)
			atCmdStart = false
			prefixMode = execPrefixNone
			i++
			continue
		}
		b := s[i]
		if !isExecShellWhitespace(b) {
			markNonEmptySubshell()
		}
		if top == execCtxCaseHeader && !isExecShellWhitespace(b) {
			setTopCtx(execCtxCaseHeaderWord)
		}
		emitByte(b, false, false, false)
		if top == execCtxCasePattern {
			prefixMode = execPrefixNone
			switch b {
			case ' ', '\t', '\n', '\r':
				// preserve atCmdStart across whitespace/newlines in case pattern list
			default:
				atCmdStart = false
			}
		} else {
			switch prefixMode {
			case execPrefixFunctionName:
				if isExecShellWhitespace(b) {
					atCmdStart = false
				} else if !isExecShellWordSep(b) {
					prefixMode = execPrefixFunctionWord
					atCmdStart = false
				} else {
					prefixMode = execPrefixNone
					atCmdStart = (b == ';' || b == '&' || b == '|')
				}
			case execPrefixFunctionWord:
				if isExecShellWhitespace(b) {
					prefixMode = execPrefixNone
					atCmdStart = true
				} else if !isExecShellWordSep(b) {
					atCmdStart = false
				} else {
					prefixMode = execPrefixNone
					atCmdStart = (b == ';' || b == '&' || b == '|')
				}
			case execPrefixCoprocStart:
				if isExecShellWhitespace(b) {
					// preserve atCmdStart and execPrefixCoprocStart across whitespace
				} else if isExecIdentStart(b) {
					prefixMode = execPrefixCoprocName
					atCmdStart = false
				} else {
					prefixMode = execPrefixNone
					atCmdStart = (b == ';' || b == '&' || b == '|')
				}
			case execPrefixCoprocName:
				if isExecIdentChar(b) {
					atCmdStart = false
				} else if isExecShellWhitespace(b) {
					prefixMode = execPrefixCoprocAfterName
					atCmdStart = false
				} else {
					prefixMode = execPrefixNone
					atCmdStart = (b == ';' || b == '&' || b == '|')
				}
			case execPrefixCoprocAfterName:
				if isExecShellWhitespace(b) {
					// preserve execPrefixCoprocAfterName across whitespace
				} else {
					prefixMode = execPrefixNone
					atCmdStart = (b == ';' || b == '&' || b == '|')
				}
			case execPrefixTime:
				if b == ' ' || b == '\t' {
					// preserve atCmdStart and execPrefixTime across horizontal whitespace
				} else if b == ';' || b == '&' || b == '|' || b == '\n' {
					prefixMode = execPrefixNone
					atCmdStart = true
				} else {
					prefixMode = execPrefixNone
					atCmdStart = false
				}
			default:
				switch b {
				case ';', '&', '|', '\n':
					atCmdStart = true
				case ' ', '\t':
					// preserve atCmdStart across horizontal whitespace
				default:
					atCmdStart = false
				}
			}
		}
		i++
	}
	flushPendingDollar()
	return out.String()
}

func unwrapExecANSICAndLocaleQuotes(s string) string {
	return lexExecShellViewA(s)
}

func stripExecPOSIXLineContinuations(s string) string {
	return lexExecShellViewA(s)
}

func findFirstExecShellSep(s string) int {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ';', '\n', '\r', '|', '&', '`', '(', ' ', '\t', '"':
			return i
		case '$':
			if i+1 < len(s) && (s[i+1] == '\'' || s[i+1] == '"' || s[i+1] == '(') {
				return i
			}
		}
	}
	return -1
}

// aggressiveStripExecLineContinuations implements Pass 1 of View B:
// unconditionally strips odd-backslash `\\\r\n`, `\\\n`, and trailing EOF `\` continuations.
func aggressiveStripExecLineContinuations(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var contOut strings.Builder
	contOut.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '\\' {
			j := i
			for j < len(s) && s[j] == '\\' {
				j++
			}
			bs := j - i
			if bs%2 == 1 {
				if j+1 < len(s) && s[j] == '\r' && s[j+1] == '\n' {
					for k := 0; k < bs-1; k++ {
						contOut.WriteByte('\\')
					}
					i = j + 2
					continue
				}
				if j < len(s) && s[j] == '\n' {
					for k := 0; k < bs-1; k++ {
						contOut.WriteByte('\\')
					}
					i = j + 1
					continue
				}
				if j == len(s) {
					for k := 0; k < bs-1; k++ {
						contOut.WriteByte('\\')
					}
					i = j
					continue
				}
			}
			for k := 0; k < bs; k++ {
				contOut.WriteByte('\\')
			}
			i = j
			continue
		}
		contOut.WriteByte(s[i])
		i++
	}
	return contOut.String()
}

// aggressiveStripAllExecLineContinuations collapses ANY `\` run (odd or even) immediately before
// `\r\n`, `\n`, or EOF — catching backtick-escaped continuations such as `` `s\\\nftp-server` ``
// even when View A is blinded by an unbalanced quote in a heredoc.
func aggressiveStripAllExecLineContinuations(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var contOut strings.Builder
	contOut.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '\\' {
			j := i
			for j < len(s) && s[j] == '\\' {
				j++
			}
			if j+1 < len(s) && s[j] == '\r' && s[j+1] == '\n' {
				i = j + 2
				continue
			}
			if j < len(s) && s[j] == '\n' {
				i = j + 1
				continue
			}
			if j == len(s) {
				i = j
				continue
			}
			for k := 0; k < j-i; k++ {
				contOut.WriteByte('\\')
			}
			i = j
			continue
		}
		contOut.WriteByte(s[i])
		i++
	}
	return contOut.String()
}

func hasExecPrecedingOddBackslash(s string, idx int) bool {
	bs := 0
	for k := idx - 1; k >= 0 && s[k] == '\\'; k-- {
		bs++
	}
	return bs%2 == 1
}

func decodeExecANSICBodyNumericOnly(inner string, out *strings.Builder) {
	decodeExecANSICBodyNumericOnlyEx(inner, out, false)
}

func decodeExecANSICBodyNumericOnlyEx(inner string, out *strings.Builder, collapseNL bool) {
	writeByte := func(b byte) {
		if collapseNL && (b == '\n' || b == '\r') {
			out.WriteByte(' ')
			return
		}
		out.WriteByte(b)
	}
	for k := 0; k < len(inner); {
		if inner[k] == 0 {
			out.WriteByte(' ')
			k++
			continue
		}
		if inner[k] != '\\' || k+1 >= len(inner) {
			writeByte(inner[k])
			k++
			continue
		}
		next := inner[k+1]
		switch next {
		case '\\', '\'', '"':
			writeByte(next)
			k += 2
		case 'c':
			if k+2 < len(inner) {
				ctrlChar := inner[k+2]
				advance := 3
				if ctrlChar == '\\' && k+3 < len(inner) {
					ctrlChar = inner[k+3]
					advance = 4
				}
				if ctrlChar != '?' && (ctrlChar&0x1f) == 0 {
					out.WriteByte(' ')
					k += advance
					continue
				}
			}
			out.WriteByte('c')
			k += 2
		case 'x':
			val := 0
			digits := 0
			p := k + 2
			for p < len(inner) && digits < 2 {
				d, ok := execHexDigitVal(inner[p])
				if !ok {
					break
				}
				val = (val << 4) | d
				p++
				digits++
			}
			if digits > 0 {
				if val == 0 {
					out.WriteByte(' ')
				} else {
					writeByte(byte(val))
				}
				k = p
			} else {
				out.WriteByte('x')
				k += 2
			}
		case 'u', 'U':
			maxDigits := 4
			if next == 'U' {
				maxDigits = 8
			}
			val := 0
			digits := 0
			p := k + 2
			for p < len(inner) && digits < maxDigits {
				d, ok := execHexDigitVal(inner[p])
				if !ok {
					break
				}
				val = (val << 4) | d
				p++
				digits++
			}
			if digits > 0 && val <= utf8.MaxRune {
				if val == 0 {
					out.WriteByte(' ')
				} else if collapseNL && (val == '\n' || val == '\r') {
					out.WriteByte(' ')
				} else {
					out.WriteRune(rune(val))
				}
				k = p
			} else {
				out.WriteByte(next)
				k += 2
			}
		default:
			if next >= '0' && next <= '7' {
				val := 0
				digits := 0
				p := k + 1
				for p < len(inner) && digits < 3 && inner[p] >= '0' && inner[p] <= '7' {
					val = (val << 3) | int(inner[p]-'0')
					p++
					digits++
				}
				if byte(val&0xFF) == 0 {
					out.WriteByte(' ')
				} else {
					writeByte(byte(val & 0xFF))
				}
				k = p
			} else {
				if collapseNL && (next == '\n' || next == '\r') {
					out.WriteByte(' ')
					k += 2
					continue
				}
				if isExecShellWhitespace(next) {
					out.WriteByte('\\')
				}
				out.WriteByte(next)
				k += 2
			}
		}
	}
}

type execDollarQuoteSkipMode uint8

const (
	execDQSkipNone execDollarQuoteSkipMode = iota
	execDQSkipAllSeps
	execDQSkipQuoteSeps
)

// aggressiveExecDecodeDollarQuotes implements Pass 2 of View B:
// unconditionally decodes every `$'...'` occurrence and unwraps `$"..."` locale-quote prefixes.
func aggressiveExecDecodeDollarQuotes(s string, mode execDollarQuoteSkipMode) string {
	return aggressiveExecDecodeDollarQuotesEx(s, mode, false)
}

func aggressiveExecDecodeDollarQuotesEx(s string, mode execDollarQuoteSkipMode, collapseNL bool) string {
	if !strings.Contains(s, "$'") && !strings.Contains(s, `$"`) {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '$' && i+1 < len(s) {
			if s[i+1] == '"' {
				out.WriteByte('"')
				i += 2
				continue
			}
			if s[i+1] == '\'' {
				if mode != execDQSkipNone && hasExecPrecedingOddBackslash(s, i) {
					out.WriteByte('$')
					out.WriteByte('\'')
					i += 2
					continue
				}
				j := i + 2
				foundClose := false
				for j < len(s) {
					if s[j] == '\\' && j+1 < len(s) {
						j += 2
						continue
					}
					if s[j] == '\'' {
						foundClose = true
						break
					}
					j++
				}
				if foundClose {
					innerEnd := j
					nextI := j + 1
					backedUp := false
					if j-1 >= i+2 && s[j-1] == '$' {
						// Back up to `$'` (even if preceded by `\` as in backtick `\$'...'`) whenever
						// a subsequent closing `'` exists for the nested `$'...'` literal; when no later
						// closing `'` exists, keep `\$'` as the closing delimiter of the current `$'...'`.
						hasLaterClose := false
						for p := j + 1; p < len(s); {
							if s[p] == '\\' && p+1 < len(s) {
								p += 2
								continue
							}
							if s[p] == '\'' {
								hasLaterClose = true
								break
							}
							p++
						}
						if hasLaterClose {
							innerEnd = j - 1
							nextI = j - 1
							backedUp = true
						}
					}
					inner := s[i+2 : innerEnd]
					if mode == execDQSkipAllSeps && strings.ContainsAny(inner, ";\n\r|&`\"()<>}{") {
						out.WriteByte('$')
						out.WriteByte('\'')
						i += 2
						continue
					}
					if mode == execDQSkipQuoteSeps && (strings.ContainsAny(inner, "\n\r}") || (len(inner) > 0 && strings.IndexByte(inner[:len(inner)-1], '"') >= 0)) {
						out.WriteByte('$')
						out.WriteByte('\'')
						i += 2
						continue
					}
					if backedUp && strings.ContainsAny(inner, ";\n\r|&`") {
						// Decoy `$'` spanning shell separators before a real nested `$'...'`:
						// emit verbatim so `\r`/`\t` in a real command after the decoy are never corrupted.
						out.WriteByte('$')
						out.WriteByte('\'')
						out.WriteString(inner)
						i = nextI
						continue
					}
					hitNUL, nulOffset := decodeExecANSICBodyEx(inner, &out, collapseNL)
					if hitNUL {
						if sepRel := findFirstExecShellSep(inner[nulOffset:]); sepRel >= 0 {
							i = i + 2 + nulOffset + sepRel
							continue
						}
					}
					i = nextI
					continue
				}
			}
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String()
}

func aggressiveExecDecodeDollarQuotesNumericOnly(s string) string {
	return aggressiveExecDecodeDollarQuotesNumericOnlyEx(s, false)
}

func aggressiveExecDecodeDollarQuotesNumericOnlyEx(s string, collapseNL bool) string {
	if !strings.Contains(s, "$'") && !strings.Contains(s, `$"`) {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '$' && i+1 < len(s) {
			if s[i+1] == '"' {
				out.WriteByte('"')
				i += 2
				continue
			}
			if s[i+1] == '\'' {
				j := i + 2
				foundClose := false
				for j < len(s) {
					if s[j] == '\\' && j+1 < len(s) {
						j += 2
						continue
					}
					if s[j] == '\'' {
						foundClose = true
						break
					}
					j++
				}
				if foundClose {
					innerEnd := j
					nextI := j + 1
					if j-1 >= i+2 && s[j-1] == '$' {
						hasLaterClose := false
						for p := j + 1; p < len(s); {
							if s[p] == '\\' && p+1 < len(s) {
								p += 2
								continue
							}
							if s[p] == '\'' {
								hasLaterClose = true
								break
							}
							p++
						}
						if hasLaterClose {
							innerEnd = j - 1
							nextI = j - 1
						}
					}
					decodeExecANSICBodyNumericOnlyEx(s[i+2:innerEnd], &out, collapseNL)
					i = nextI
					continue
				}
			}
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String()
}

// aggressiveExecShellDecode implements View B (unblindable quote/comment-agnostic decode view):
// 1. Unconditionally strips odd-backslash `\\\r\n`, `\\\n`, and trailing EOF `\` continuations.
// 2. Unconditionally decodes every `$'...'` occurrence (stopping NUL truncation at shell separators
//    `;`, `&&`, `||`, `|`, `\n` so `"$'\x00" && sftp-server # '` never swallows the following command).
// 3. Unconditionally unwraps `$"..."` locale-quote prefixes.
func aggressiveExecShellDecode(s string) string {
	if strings.Contains(s, "\\") {
		s = aggressiveStripExecLineContinuations(s)
	}
	return aggressiveExecDecodeDollarQuotes(s, execDQSkipNone)
}

func stripExecCommonTricks(cmd string) string {
	cmd = strings.ReplaceAll(cmd, "\t", " ")
	cmd = strings.ReplaceAll(cmd, "${IFS}", " ")
	if strings.Contains(cmd, "$IFS") {
		var ifsOut strings.Builder
		ifsOut.Grow(len(cmd))
		for i := 0; i < len(cmd); {
			if strings.HasPrefix(cmd[i:], "$IFS") && (i+4 >= len(cmd) || !isExecIdentChar(cmd[i+4])) {
				ifsOut.WriteByte(' ')
				i += 4
				continue
			}
			ifsOut.WriteByte(cmd[i])
			i++
		}
		cmd = ifsOut.String()
	}
	var out strings.Builder
	out.Grow(len(cmd))
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if c == '\'' || c == '"' {
			continue
		}
		if c == '\\' && i+1 < len(cmd) && cmd[i+1] != ' ' && cmd[i+1] != '\t' && cmd[i+1] != '\n' && cmd[i+1] != '\r' {
			i++
			out.WriteByte(cmd[i])
			continue
		}
		out.WriteByte(c)
	}
	return out.String()
}

func stripExecQuotesAndEscapes(cmd string) string {
	cmd = lexExecShellViewA(cmd)
	return stripExecCommonTricks(cmd)
}

const (
	maxExecRedirScanDepth  = 32
	maxExecRedirQuoteDepth = 16
)

const (
	execRedirFailDouble uint8 = iota + 1
	execRedirFailBacktick
	execRedirFailANSIC
	execRedirFailCmdSubst
	execRedirFailParamUnquoted
	execRedirFailParamDouble
	execRedirFailBracket
	execRedirFailArithSubst
	execRedirFailArithFor
)

const (
	execRedirCtxCmdSubst uint8 = iota
	execRedirCtxSubshell
	execRedirCtxSubshellEmpty
	execRedirCtxCaseHeader
	execRedirCtxCaseHeaderWord
	execRedirCtxCasePattern
	execRedirCtxCaseBody
	execRedirCtxArith
	execRedirCtxArithSubst
	execRedirCtxArithParen
)

func isExecRedirArithCtx(c uint8) bool {
	return c == execRedirCtxArith || c == execRedirCtxArithSubst || c == execRedirCtxArithParen
}

func isExecNonArithRedirTarget(s string, q int, allowSlash bool) bool {
	if q >= len(s) {
		return false
	}
	switch s[q] {
	case '\'', '"', '\\':
		return true
	case '/':
		return allowSlash
	case '$':
		return q+1 < len(s) && (s[q+1] == '\'' || s[q+1] == '"')
	default:
		return false
	}
}

func isExecNonArithRedirAt(s string, p int) bool {
	if p >= len(s) {
		return false
	}
	switch s[p] {
	case '&':
		return p+1 < len(s) && s[p+1] == '>'
	case '|':
		return p+1 < len(s) && s[p+1] == '&'
	case '>':
		if p+1 < len(s) {
			if s[p+1] == '&' || s[p+1] == '|' {
				return true
			}
			q := p + 1
			if s[q] == '>' {
				q++
			}
			for q < len(s) && (s[q] == ' ' || s[q] == '\t') {
				q++
			}
			if isExecNonArithRedirTarget(s, q, true) {
				return true
			}
		}
		return false
	case '<':
		if p+1 < len(s) {
			if s[p+1] == '&' || s[p+1] == '>' {
				return true
			}
			if s[p+1] == '<' {
				if p+2 < len(s) && s[p+2] == '<' {
					return true
				}
				q := p + 2
				if q < len(s) && s[q] == '-' {
					q++
				}
				for q < len(s) && (s[q] == ' ' || s[q] == '\t') {
					q++
				}
				return isExecNonArithRedirTarget(s, q, false)
			}
			q := p + 1
			for q < len(s) && (s[q] == ' ' || s[q] == '\t') {
				q++
			}
			if isExecNonArithRedirTarget(s, q, true) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func isExecAssignArraySubscriptPrefix(s string, openBrack int) bool {
	if openBrack <= 0 || !isExecIdentChar(s[openBrack-1]) {
		return false
	}
	j := openBrack - 1
	for j > 0 && isExecIdentChar(s[j-1]) {
		j--
	}
	if !isExecIdentStart(s[j]) {
		return false
	}
	return j == 0 || isExecShellWordSep(s[j-1])
}

func hasExecAssignAfterBracket(s string, afterClose int) bool {
	if afterClose >= len(s) {
		return false
	}
	if s[afterClose] == '=' {
		return true
	}
	return s[afterClose] == '+' && afterClose+1 < len(s) && s[afterClose+1] == '='
}

type execRedirScanner struct {
	s                   string
	budget              *int
	lastSingle          int
	lastDouble          int
	lastBacktick        int
	lastCloseParen      int
	lastCloseBrace      int
	lastCloseBrack      int
	singleNoCloseFrom   int
	ansicNoCloseFrom    int
	backtickNoCloseFrom int
	doubleNoCloseFrom   int
	failedDepth         map[uint64]int
}

func newExecRedirScannerWithBudget(s string, budget *int) execRedirScanner {
	if budget == nil {
		b := len(s)*32 + 4096
		budget = &b
	}
	noCloseInit := len(s) + 1
	return execRedirScanner{
		s:                   s,
		budget:              budget,
		lastSingle:          strings.LastIndexByte(s, '\''),
		lastDouble:          strings.LastIndexByte(s, '"'),
		lastBacktick:        strings.LastIndexByte(s, '`'),
		lastCloseParen:      strings.LastIndexByte(s, ')'),
		lastCloseBrace:      strings.LastIndexByte(s, '}'),
		lastCloseBrack:      strings.LastIndexByte(s, ']'),
		singleNoCloseFrom:   noCloseInit,
		ansicNoCloseFrom:    noCloseInit,
		backtickNoCloseFrom: noCloseInit,
		doubleNoCloseFrom:   noCloseInit,
	}
}

func newExecRedirScanner(s string) execRedirScanner {
	return newExecRedirScannerWithBudget(s, nil)
}

func (sc *execRedirScanner) failKey(kind uint8, pos int) uint64 {
	return (uint64(kind) << 32) | uint64(uint32(pos))
}

func (sc *execRedirScanner) checkFailed(kind uint8, pos int, depth int) (failed bool, depthLimited bool) {
	if sc.failedDepth == nil {
		return false, false
	}
	fd, ok := sc.failedDepth[sc.failKey(kind, pos)]
	if !ok || depth < fd {
		return false, false
	}
	return true, fd > 0
}

func (sc *execRedirScanner) markFailed(kind uint8, pos int, depth int) {
	if sc.failedDepth == nil {
		sc.failedDepth = make(map[uint64]int, 16)
	}
	if depth < 0 {
		depth = 0
	}
	key := sc.failKey(kind, pos)
	if existing, ok := sc.failedDepth[key]; !ok || depth < existing {
		sc.failedDepth[key] = depth
	}
}

func isExecRedirPrefixDelim(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\r', ';', '|', '&', '(', ')', '`':
		return true
	default:
		return false
	}
}

func isExecRedirCommentStartPrev(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\r', ';', '|', '&', '(', ')', '<', '>':
		return true
	default:
		return false
	}
}

func (sc *execRedirScanner) step(n int) bool {
	*sc.budget -= n
	return *sc.budget < 0
}

func (sc *execRedirScanner) budgetExceeded() bool {
	return *sc.budget < 0
}

func (sc *execRedirScanner) scanSingleQuoted(p int) (int, bool, bool) {
	if sc.budgetExceeded() {
		return 0, false, true
	}
	if p > sc.lastSingle || p >= sc.singleNoCloseFrom {
		return 0, false, false
	}
	start := p
	for p < len(sc.s) {
		if sc.step(1) {
			return 0, false, true
		}
		if sc.s[p] == '\'' {
			return p + 1, true, false
		}
		p++
	}
	if start < sc.singleNoCloseFrom {
		sc.singleNoCloseFrom = start
	}
	return 0, false, false
}

func (sc *execRedirScanner) scanANSICQuoted(p int) (int, bool, bool) {
	if sc.budgetExceeded() {
		return 0, false, true
	}
	if p > sc.lastSingle || p >= sc.ansicNoCloseFrom {
		return 0, false, false
	}
	if failed, _ := sc.checkFailed(execRedirFailANSIC, p, 0); failed {
		return 0, false, false
	}
	start := p
	for p < len(sc.s) {
		if sc.step(1) {
			return 0, false, true
		}
		if sc.s[p] == '\\' {
			if p+1 < len(sc.s) {
				p += 2
				continue
			}
			if start < sc.ansicNoCloseFrom {
				sc.ansicNoCloseFrom = start
			}
			sc.markFailed(execRedirFailANSIC, start, 0)
			return 0, false, false
		}
		if sc.s[p] == '\'' {
			return p + 1, true, false
		}
		p++
	}
	if start < sc.ansicNoCloseFrom {
		sc.ansicNoCloseFrom = start
	}
	sc.markFailed(execRedirFailANSIC, start, 0)
	return 0, false, false
}

func (sc *execRedirScanner) scanBacktick(p int) (int, bool, bool) {
	if sc.budgetExceeded() {
		return 0, false, true
	}
	if p > sc.lastBacktick || p >= sc.backtickNoCloseFrom {
		return 0, false, false
	}
	if failed, _ := sc.checkFailed(execRedirFailBacktick, p, 0); failed {
		return 0, false, false
	}
	start := p
	for p < len(sc.s) {
		if sc.step(1) {
			return 0, false, true
		}
		if sc.s[p] == '\\' {
			if p+1 < len(sc.s) {
				p += 2
				continue
			}
			if start < sc.backtickNoCloseFrom {
				sc.backtickNoCloseFrom = start
			}
			sc.markFailed(execRedirFailBacktick, start, 0)
			return 0, false, false
		}
		if sc.s[p] == '`' {
			return p + 1, true, false
		}
		p++
	}
	if start < sc.backtickNoCloseFrom {
		sc.backtickNoCloseFrom = start
	}
	sc.markFailed(execRedirFailBacktick, start, 0)
	return 0, false, false
}

func (sc *execRedirScanner) scanDoubleQuoted(p int, depth int) (int, bool, bool) {
	if depth > maxExecRedirScanDepth || sc.budgetExceeded() {
		return 0, false, true
	}
	if p > sc.lastDouble || p >= sc.doubleNoCloseFrom {
		return 0, false, false
	}
	if failed, depthLim := sc.checkFailed(execRedirFailDouble, p, depth); failed {
		return 0, false, depthLim
	}
	start := p
	safeNoCloseFrom := start
	for p < len(sc.s) {
		if sc.step(1) {
			return 0, false, true
		}
		switch sc.s[p] {
		case '\\':
			if p+1 < len(sc.s) {
				if sc.s[p+1] == '\r' && p+2 < len(sc.s) && sc.s[p+2] == '\n' {
					p += 3
				} else {
					p += 2
				}
			} else {
				if safeNoCloseFrom < sc.doubleNoCloseFrom {
					sc.doubleNoCloseFrom = safeNoCloseFrom
				}
				sc.markFailed(execRedirFailDouble, start, 0)
				return 0, false, false
			}
		case '"':
			return p + 1, true, false
		case '$':
			if p+1 < len(sc.s) {
				if sc.s[p+1] == '$' {
					p += 2
					continue
				}
				if sc.s[p+1] == '(' {
					if p+2 < len(sc.s) && sc.s[p+2] == '(' {
						next, ok, lim := sc.scanArithSubst(p+3, depth+1)
						if ok {
							p = next
							safeNoCloseFrom = next
							continue
						}
						if sc.budgetExceeded() || lim {
							if !sc.budgetExceeded() {
								sc.markFailed(execRedirFailDouble, start, depth)
							}
							return 0, false, lim
						}
					}
					next, ok, lim := sc.scanCmdSubst(p+2, depth+1)
					if !ok {
						if !sc.budgetExceeded() {
							failDepth := 0
							if lim {
								failDepth = depth
							}
							sc.markFailed(execRedirFailDouble, start, failDepth)
						}
						return 0, false, lim
					}
					p = next
					safeNoCloseFrom = next
					continue
				}
				if sc.s[p+1] == '[' {
					next, ok, lim := sc.scanBracketSubscript(p+2, depth+1)
					if !ok {
						if !sc.budgetExceeded() {
							failDepth := 0
							if lim {
								failDepth = depth
							}
							sc.markFailed(execRedirFailDouble, start, failDepth)
						}
						return 0, false, lim
					}
					p = next
					safeNoCloseFrom = next
					continue
				}
				if sc.s[p+1] == '{' {
					next, ok, lim := sc.scanParamExp(p+2, depth+1, true)
					if !ok {
						if !sc.budgetExceeded() {
							failDepth := 0
							if lim {
								failDepth = depth
							}
							sc.markFailed(execRedirFailDouble, start, failDepth)
						}
						return 0, false, lim
					}
					p = next
					safeNoCloseFrom = next
					continue
				}
			}
			p++
		case '`':
			next, ok, lim := sc.scanBacktick(p + 1)
			if !ok {
				if !sc.budgetExceeded() {
					failDepth := 0
					if lim {
						failDepth = depth
					}
					sc.markFailed(execRedirFailDouble, start, failDepth)
				}
				return 0, false, lim
			}
			p = next
			safeNoCloseFrom = next
		default:
			p++
		}
	}
	if safeNoCloseFrom < sc.doubleNoCloseFrom {
		sc.doubleNoCloseFrom = safeNoCloseFrom
	}
	sc.markFailed(execRedirFailDouble, start, 0)
	return 0, false, false
}

func (sc *execRedirScanner) scanArithExpr(p int, allowSemicolons bool, depth int) (int, bool, bool) {
	if depth > maxExecRedirScanDepth || sc.budgetExceeded() {
		return 0, false, true
	}
	if p >= sc.lastCloseParen {
		return 0, false, false
	}
	failKind := execRedirFailArithSubst
	if allowSemicolons {
		failKind = execRedirFailArithFor
	}
	if failed, depthLim := sc.checkFailed(failKind, p, depth); failed {
		return 0, false, depthLim
	}
	start := p
	fail := func(lim bool) (int, bool, bool) {
		if !sc.budgetExceeded() {
			failDepth := 0
			if lim {
				failDepth = depth
			}
			sc.markFailed(failKind, start, failDepth)
		}
		return 0, false, lim
	}
	parenDepth := 0
	prevWasOperand := false
	sawHorizWS := false
	for p < len(sc.s) {
		if sc.step(1) {
			return 0, false, true
		}
		switch sc.s[p] {
		case ' ', '\t', '\r':
			if prevWasOperand {
				sawHorizWS = true
			}
			p++
		case '\n':
			prevWasOperand = false
			sawHorizWS = false
			p++
		case '\\':
			if p+1 < len(sc.s) {
				if sc.s[p+1] == '\r' && p+2 < len(sc.s) && sc.s[p+2] == '\n' {
					p += 3
					continue
				}
				if sc.s[p+1] == '\n' {
					p += 2
					continue
				}
				if sc.s[p+1] == ';' || (prevWasOperand && sawHorizWS) {
					return fail(false)
				}
				prevWasOperand = true
				sawHorizWS = false
				p += 2
			} else {
				return fail(false)
			}
		case '#':
			if p == start || isExecRedirCommentStartPrev(sc.s[p-1]) {
				return fail(false)
			}
			if prevWasOperand && sawHorizWS {
				return fail(false)
			}
			prevWasOperand = true
			sawHorizWS = false
			p++
		case '\'':
			if prevWasOperand && sawHorizWS {
				return fail(false)
			}
			next, ok, lim := sc.scanSingleQuoted(p + 1)
			if !ok {
				return fail(lim)
			}
			prevWasOperand = true
			sawHorizWS = false
			p = next
		case '"':
			if prevWasOperand && sawHorizWS {
				return fail(false)
			}
			next, ok, lim := sc.scanDoubleQuoted(p+1, depth+1)
			if !ok {
				return fail(lim)
			}
			prevWasOperand = true
			sawHorizWS = false
			p = next
		case '`':
			if prevWasOperand && sawHorizWS {
				return fail(false)
			}
			next, ok, lim := sc.scanBacktick(p + 1)
			if !ok {
				return fail(lim)
			}
			prevWasOperand = true
			sawHorizWS = false
			p = next
		case ';':
			if !allowSemicolons || parenDepth != 0 {
				return fail(false)
			}
			prevWasOperand = false
			sawHorizWS = false
			p++
		case '|':
			if isExecNonArithRedirAt(sc.s, p) {
				return fail(false)
			}
			prevWasOperand = false
			sawHorizWS = false
			p++
		case '&', '<', '>':
			if isExecNonArithRedirAt(sc.s, p) {
				return fail(false)
			}
			prevWasOperand = false
			sawHorizWS = false
			if (sc.s[p] == '<' || sc.s[p] == '>') && p+1 < len(sc.s) && sc.s[p+1] == sc.s[p] {
				p += 2
			} else {
				p++
			}
		case '/':
			if p+1 < len(sc.s) && sc.s[p+1] == '/' {
				return fail(false)
			}
			prevWasOperand = false
			sawHorizWS = false
			p++
		case '+', '-', '*', '%', '=', '!', '^', '?', ':', ',', '~':
			prevWasOperand = false
			sawHorizWS = false
			p++
		case '[':
			if prevWasOperand && sawHorizWS {
				return fail(false)
			}
			prevWasOperand = false
			sawHorizWS = false
			p++
		case ']':
			prevWasOperand = true
			sawHorizWS = false
			p++
		case '$':
			if prevWasOperand && sawHorizWS {
				return fail(false)
			}
			if p+1 < len(sc.s) {
				switch sc.s[p+1] {
				case '$':
					prevWasOperand = true
					sawHorizWS = false
					p += 2
					continue
				case '\'':
					next, ok, lim := sc.scanANSICQuoted(p + 2)
					if !ok {
						return fail(lim)
					}
					prevWasOperand = true
					sawHorizWS = false
					p = next
					continue
				case '"':
					next, ok, lim := sc.scanDoubleQuoted(p+2, depth+1)
					if !ok {
						return fail(lim)
					}
					prevWasOperand = true
					sawHorizWS = false
					p = next
					continue
				case '(':
					if p+2 < len(sc.s) && sc.s[p+2] == '(' {
						next, ok, lim := sc.scanArithSubst(p+3, depth+1)
						if ok {
							prevWasOperand = true
							sawHorizWS = false
							p = next
							continue
						}
						if sc.budgetExceeded() || lim {
							return fail(lim)
						}
					}
					next, ok, lim := sc.scanCmdSubst(p+2, depth+1)
					if !ok {
						return fail(lim)
					}
					prevWasOperand = true
					sawHorizWS = false
					p = next
					continue
				case '[':
					next, ok, lim := sc.scanBracketSubscript(p+2, depth+1)
					if !ok {
						return fail(lim)
					}
					prevWasOperand = true
					sawHorizWS = false
					p = next
					continue
				case '{':
					next, ok, lim := sc.scanParamExp(p+2, depth+1, false)
					if !ok {
						return fail(lim)
					}
					prevWasOperand = true
					sawHorizWS = false
					p = next
					continue
				}
			}
			prevWasOperand = true
			sawHorizWS = false
			p++
		case '(':
			if prevWasOperand && sawHorizWS {
				return fail(false)
			}
			parenDepth++
			prevWasOperand = false
			sawHorizWS = false
			p++
		case ')':
			if parenDepth == 0 {
				if p+1 < len(sc.s) && sc.s[p+1] == ')' {
					return p + 2, true, false
				}
				return fail(false)
			}
			parenDepth--
			prevWasOperand = true
			sawHorizWS = false
			p++
		default:
			if prevWasOperand && sawHorizWS {
				return fail(false)
			}
			prevWasOperand = true
			sawHorizWS = false
			p++
		}
	}
	return fail(false)
}

func (sc *execRedirScanner) scanArithSubst(p int, depth int) (int, bool, bool) {
	return sc.scanArithExpr(p, false, depth)
}

func (sc *execRedirScanner) scanArithDoubleParen(openIdx int, allowSemicolons bool, depth int) (int, bool, bool) {
	if openIdx+1 >= len(sc.s) || sc.s[openIdx] != '(' || sc.s[openIdx+1] != '(' {
		return 0, false, false
	}
	return sc.scanArithExpr(openIdx+2, allowSemicolons, depth)
}

func isExecRedirCmdBodyCtx(c uint8) bool {
	return c == execRedirCtxCmdSubst || c == execRedirCtxSubshell || c == execRedirCtxSubshellEmpty || c == execRedirCtxCaseBody
}

func (sc *execRedirScanner) scanCmdSubst(p int, depth int) (int, bool, bool) {
	if depth > maxExecRedirScanDepth || sc.budgetExceeded() {
		return 0, false, true
	}
	if p > sc.lastCloseParen {
		return 0, false, false
	}
	if failed, depthLim := sc.checkFailed(execRedirFailCmdSubst, p, depth); failed {
		return 0, false, depthLim
	}
	type cmdEntry struct {
		ctx             uint8
		pos             int
		heredocBase     int
		outerAssignPos  bool
		outerDecl       bool
		outerAssignWord uint8
	}
	stack := make([]cmdEntry, 1, 8)
	stack[0] = cmdEntry{ctx: execRedirCtxCmdSubst, pos: p, heredocBase: 0}
	topCtx := func() uint8 { return stack[len(stack)-1].ctx }
	setTopCtx := func(c uint8) { stack[len(stack)-1].ctx = c }
	curCmdSubstHeredocBase := func() int {
		for k := len(stack) - 1; k >= 0; k-- {
			if stack[k].ctx == execRedirCtxCmdSubst && stack[k].heredocBase >= 0 {
				return stack[k].heredocBase
			}
		}
		return 0
	}
	markCaseHeaderWord := func() {
		if topCtx() == execRedirCtxCaseHeader {
			setTopCtx(execRedirCtxCaseHeaderWord)
		}
	}
	markNonEmptySubshell := func() {
		if topCtx() == execRedirCtxSubshellEmpty {
			setTopCtx(execRedirCtxSubshell)
		}
	}
	failAll := func(lim bool) (int, bool, bool) {
		if !sc.budgetExceeded() {
			failDepth := 0
			if lim {
				failDepth = depth
			}
			for _, e := range stack {
				if e.ctx == execRedirCtxCmdSubst && e.pos >= 0 {
					sc.markFailed(execRedirFailCmdSubst, e.pos, failDepth)
				}
			}
		}
		return 0, false, lim
	}

	atCmdStart := true
	prevWasSep := true
	prefixMode := execPrefixNone
	inAssignPos := true
	inDeclBuiltin := false
	wordState := execAssignWordIdle
	var pendingHeredocs []execHeredocSpec
	resetAssignCmdStart := func() {
		inAssignPos = true
		inDeclBuiltin = false
		wordState = execAssignWordIdle
	}
	markNonAssignToken := func() {
		if wordState != execAssignWordAssign {
			wordState = execAssignWordOther
		}
	}
	for p < len(sc.s) {
		if sc.step(1) {
			return 0, false, true
		}
		top := topCtx()
		b := sc.s[p]
		switch b {
		case ' ', '\t', '\r':
			switch prefixMode {
			case execPrefixFunctionWord:
				prefixMode = execPrefixNone
				atCmdStart = true
				resetAssignCmdStart()
			case execPrefixCoprocName:
				prefixMode = execPrefixCoprocAfterName
				atCmdStart = false
				inAssignPos = false
				inDeclBuiltin = false
				wordState = execAssignWordIdle
			default:
				if wordState == execAssignWordIdent || wordState == execAssignWordOther {
					if !inDeclBuiltin {
						inAssignPos = false
					}
				}
				wordState = execAssignWordIdle
			}
			prevWasSep = true
			p++
			continue
		case '\n':
			if top != execRedirCtxCasePattern && !isExecRedirArithCtx(top) {
				atCmdStart = true
				resetAssignCmdStart()
			} else {
				inAssignPos = false
				inDeclBuiltin = false
				wordState = execAssignWordIdle
			}
			prefixMode = execPrefixNone
			prevWasSep = true
			p++
			if !isExecRedirArithCtx(top) {
				hdBase := curCmdSubstHeredocBase()
				if len(pendingHeredocs) > hdBase {
					for i := hdBase; i < len(pendingHeredocs) && p < len(sc.s); i++ {
						if sc.budgetExceeded() {
							return 0, false, true
						}
						if _, endPos, found := findExecHeredocClose(sc, p, pendingHeredocs[i]); found {
							p = endPos
						}
					}
					pendingHeredocs = pendingHeredocs[:hdBase]
				}
			}
			continue
		case '\\':
			if p+1 < len(sc.s) {
				if sc.s[p+1] == '\n' {
					p += 2
					continue
				}
				if sc.s[p+1] == '\r' && p+2 < len(sc.s) && sc.s[p+2] == '\n' {
					p += 3
					continue
				}
				markCaseHeaderWord()
				markNonEmptySubshell()
				atCmdStart = false
				prefixMode = execPrefixNone
				markNonAssignToken()
				prevWasSep = false
				p += 2
			} else {
				p++
			}
			continue
		case '\'':
			markCaseHeaderWord()
			markNonEmptySubshell()
			next, ok, lim := sc.scanSingleQuoted(p + 1)
			if !ok {
				return failAll(lim)
			}
			atCmdStart = false
			prefixMode = execPrefixNone
			markNonAssignToken()
			prevWasSep = false
			p = next
			continue
		case '"':
			markCaseHeaderWord()
			markNonEmptySubshell()
			next, ok, lim := sc.scanDoubleQuoted(p+1, depth+1)
			if !ok {
				return failAll(lim)
			}
			atCmdStart = false
			prefixMode = execPrefixNone
			markNonAssignToken()
			prevWasSep = false
			p = next
			continue
		case '`':
			markCaseHeaderWord()
			markNonEmptySubshell()
			next, ok, lim := sc.scanBacktick(p + 1)
			if !ok {
				return failAll(lim)
			}
			atCmdStart = false
			prefixMode = execPrefixNone
			markNonAssignToken()
			prevWasSep = false
			p = next
			continue
		case '<', '>':
			markCaseHeaderWord()
			markNonEmptySubshell()
			prefixMode = execPrefixNone
			if !isExecRedirArithCtx(top) && p+1 < len(sc.s) && sc.s[p+1] == '(' {
				savedAssignPos := inAssignPos
				savedDecl := inDeclBuiltin
				savedWord := wordState
				if savedWord != execAssignWordAssign {
					savedWord = execAssignWordOther
				}
				stack = append(stack, cmdEntry{
					ctx:             execRedirCtxCmdSubst,
					pos:             p + 2,
					heredocBase:     len(pendingHeredocs),
					outerAssignPos:  savedAssignPos,
					outerDecl:       savedDecl,
					outerAssignWord: savedWord,
				})
				atCmdStart = true
				resetAssignCmdStart()
				prevWasSep = true
				p += 2
				continue
			}
			if b == '<' && p+1 < len(sc.s) && sc.s[p+1] == '<' && top != execRedirCtxCasePattern && !isExecRedirArithCtx(top) {
				if p+2 < len(sc.s) && sc.s[p+2] == '<' {
					// Here-string `<<<`: consume all 3 `<` so trailing `<<` is not misread as a heredoc.
					atCmdStart = false
					markNonAssignToken()
					prevWasSep = true
					p += 3
					continue
				}
				stripTabs := false
				opLen := 2
				if p+2 < len(sc.s) && sc.s[p+2] == '-' {
					stripTabs = true
					opLen = 3
				}
				w := p + opLen
				for w < len(sc.s) {
					if sc.s[w] == ' ' || sc.s[w] == '\t' {
						w++
						if sc.step(1) {
							return 0, false, true
						}
						continue
					}
					if sc.s[w] == '\\' {
						if w+1 < len(sc.s) && sc.s[w+1] == '\n' {
							w += 2
							if sc.step(2) {
								return 0, false, true
							}
							continue
						}
						if w+2 < len(sc.s) && sc.s[w+1] == '\r' && sc.s[w+2] == '\n' {
							w += 3
							if sc.step(3) {
								return 0, false, true
							}
							continue
						}
					}
					break
				}
				if w < len(sc.s) {
					if wordEnd, ok := sc.scanShellWord(w, depth+1); ok {
						if len(pendingHeredocs) < maxExecPendingHeredocs {
							pendingHeredocs = append(pendingHeredocs, execHeredocSpec{
								delim:     unquoteExecHeredocDelim(sc.s[w:wordEnd]),
								stripTabs: stripTabs,
							})
						}
						atCmdStart = false
						markNonAssignToken()
						prevWasSep = false
						p = wordEnd
						continue
					}
					if sc.budgetExceeded() {
						return 0, false, true
					}
				}
				atCmdStart = false
				markNonAssignToken()
				prevWasSep = true
				p += opLen
				continue
			}
			atCmdStart = false
			markNonAssignToken()
			prevWasSep = true
			p++
			continue
		case '$':
			markCaseHeaderWord()
			markNonEmptySubshell()
			prefixMode = execPrefixNone
			if p+1 < len(sc.s) && sc.s[p+1] == '$' {
				atCmdStart = false
				markNonAssignToken()
				prevWasSep = false
				p += 2
				continue
			}
			if p+2 < len(sc.s) && sc.s[p+1] == '(' && sc.s[p+2] == '(' {
				next, ok, lim := sc.scanArithSubst(p+3, depth+1)
				if ok {
					atCmdStart = false
					markNonAssignToken()
					prevWasSep = false
					p = next
					continue
				}
				if sc.budgetExceeded() || lim {
					return failAll(lim)
				}
			}
			if p+1 < len(sc.s) {
				switch sc.s[p+1] {
				case '\'':
					next, ok, lim := sc.scanANSICQuoted(p + 2)
					if !ok {
						return failAll(lim)
					}
					atCmdStart = false
					markNonAssignToken()
					prevWasSep = false
					p = next
					continue
				case '"':
					next, ok, lim := sc.scanDoubleQuoted(p+2, depth+1)
					if !ok {
						return failAll(lim)
					}
					atCmdStart = false
					markNonAssignToken()
					prevWasSep = false
					p = next
					continue
				case '(':
					savedAssignPos := inAssignPos
					savedDecl := inDeclBuiltin
					savedWord := wordState
					if savedWord != execAssignWordAssign {
						savedWord = execAssignWordOther
					}
					stack = append(stack, cmdEntry{
						ctx:             execRedirCtxCmdSubst,
						pos:             p + 2,
						heredocBase:     len(pendingHeredocs),
						outerAssignPos:  savedAssignPos,
						outerDecl:       savedDecl,
						outerAssignWord: savedWord,
					})
					atCmdStart = true
					resetAssignCmdStart()
					prevWasSep = true
					p += 2
					continue
				case '[':
					next, ok, lim := sc.scanBracketSubscript(p+2, depth+1)
					if ok {
						atCmdStart = false
						markNonAssignToken()
						prevWasSep = false
						p = next
						continue
					}
					if sc.budgetExceeded() || lim {
						return failAll(lim)
					}
				case '{':
					next, ok, lim := sc.scanParamExp(p+2, depth+1, false)
					if !ok {
						return failAll(lim)
					}
					atCmdStart = false
					markNonAssignToken()
					prevWasSep = false
					p = next
					continue
				}
			}
			atCmdStart = false
			markNonAssignToken()
			prevWasSep = false
			p++
			continue
		case '[':
			if isExecRedirCmdBodyCtx(top) && inAssignPos && wordState == execAssignWordIdent && !prevWasSep && isExecAssignArraySubscriptPrefix(sc.s, p) {
				next, ok, lim := sc.scanBracketSubscriptEx(p+1, depth+1, true)
				if ok && hasExecAssignAfterBracket(sc.s, next) {
					markNonEmptySubshell()
					atCmdStart = false
					prefixMode = execPrefixNone
					wordState = execAssignWordAssign
					prevWasSep = false
					p = next
					continue
				}
				if sc.budgetExceeded() || lim {
					return failAll(lim)
				}
			}
		case '#':
			prefixMode = execPrefixNone
			if !isExecRedirArithCtx(top) && prevWasSep {
				for p < len(sc.s) && sc.s[p] != '\n' {
					p++
					if sc.step(1) {
						return 0, false, true
					}
				}
				continue
			}
			markCaseHeaderWord()
			markNonEmptySubshell()
			atCmdStart = false
			markNonAssignToken()
			prevWasSep = false
			p++
			continue
		case ';':
			prefixMode = execPrefixNone
			if top == execRedirCtxCaseBody {
				if p+2 < len(sc.s) && sc.s[p+1] == ';' && sc.s[p+2] == '&' {
					setTopCtx(execRedirCtxCasePattern)
					atCmdStart = true
					inAssignPos = false
					inDeclBuiltin = false
					wordState = execAssignWordIdle
					prevWasSep = true
					p += 3
					continue
				}
				if p+1 < len(sc.s) && (sc.s[p+1] == ';' || sc.s[p+1] == '&') {
					setTopCtx(execRedirCtxCasePattern)
					atCmdStart = true
					inAssignPos = false
					inDeclBuiltin = false
					wordState = execAssignWordIdle
					prevWasSep = true
					p += 2
					continue
				}
			}
			atCmdStart = true
			resetAssignCmdStart()
			prevWasSep = true
			p++
			continue
		case '|', '&':
			prefixMode = execPrefixNone
			if top == execRedirCtxCasePattern {
				atCmdStart = false
				inAssignPos = false
				inDeclBuiltin = false
				wordState = execAssignWordIdle
			} else {
				atCmdStart = true
				resetAssignCmdStart()
			}
			prevWasSep = true
			p++
			continue
		case '(':
			wasPrefixFor := (prefixMode == execPrefixFor)
			prefixMode = execPrefixNone
			if isExecRedirArithCtx(top) {
				stack = append(stack, cmdEntry{ctx: execRedirCtxArithParen, pos: -1, heredocBase: -1})
				atCmdStart = false
				inAssignPos = false
				inDeclBuiltin = false
				wordState = execAssignWordIdle
				prevWasSep = true
				p++
				continue
			}
			if top != execRedirCtxCasePattern && p+1 < len(sc.s) && sc.s[p+1] == '(' {
				isFor := wasPrefixFor || precededByExecForKeyword(sc.s, p)
				if atCmdStart || isFor {
					endIdx, ok, lim := sc.scanArithDoubleParen(p, isFor, depth+1)
					if ok {
						markNonEmptySubshell()
						atCmdStart = false
						inAssignPos = false
						inDeclBuiltin = false
						wordState = execAssignWordIdle
						prevWasSep = true
						p = endIdx
						continue
					}
					if sc.budgetExceeded() || lim {
						return failAll(lim)
					}
				}
			}
			if top == execRedirCtxCasePattern {
				if atCmdStart {
					atCmdStart = false
					inAssignPos = false
					inDeclBuiltin = false
					wordState = execAssignWordIdle
					prevWasSep = true
					p++
					continue
				}
				stack = append(stack, cmdEntry{ctx: execRedirCtxSubshell, pos: -1, heredocBase: -1})
				atCmdStart = true
				resetAssignCmdStart()
				prevWasSep = true
				p++
				continue
			}
			if isExecRedirCmdBodyCtx(top) {
				markNonEmptySubshell()
				stack = append(stack, cmdEntry{ctx: execRedirCtxSubshellEmpty, pos: -1, heredocBase: -1})
			} else {
				stack = append(stack, cmdEntry{ctx: execRedirCtxSubshell, pos: -1, heredocBase: -1})
			}
			atCmdStart = true
			resetAssignCmdStart()
			prevWasSep = true
			p++
			continue
		case ')':
			prefixMode = execPrefixNone
			if top == execRedirCtxArithParen {
				stack = stack[:len(stack)-1]
				atCmdStart = false
				inAssignPos = false
				inDeclBuiltin = false
				wordState = execAssignWordIdle
				prevWasSep = true
				p++
				continue
			}
			if top == execRedirCtxArith || top == execRedirCtxArithSubst {
				if p+1 < len(sc.s) && sc.s[p+1] == ')' {
					wasSubst := (top == execRedirCtxArithSubst)
					stack = stack[:len(stack)-1]
					atCmdStart = false
					inAssignPos = false
					inDeclBuiltin = false
					wordState = execAssignWordIdle
					prevWasSep = !wasSubst
					p += 2
					continue
				}
				if top == execRedirCtxArithSubst {
					setTopCtx(execRedirCtxCmdSubst)
				} else {
					setTopCtx(execRedirCtxSubshell)
				}
				atCmdStart = false
				inAssignPos = false
				inDeclBuiltin = false
				wordState = execAssignWordIdle
				prevWasSep = true
				p++
				continue
			}
			if top == execRedirCtxCasePattern {
				setTopCtx(execRedirCtxCaseBody)
				atCmdStart = true
				resetAssignCmdStart()
				prevWasSep = true
				p++
				continue
			}
			if top == execRedirCtxSubshellEmpty {
				stack = stack[:len(stack)-1]
				atCmdStart = true
				resetAssignCmdStart()
				prevWasSep = true
				p++
				continue
			}
			if top == execRedirCtxSubshell {
				stack = stack[:len(stack)-1]
				atCmdStart = false
				inAssignPos = false
				inDeclBuiltin = false
				wordState = execAssignWordIdle
				prevWasSep = true
				p++
				continue
			}
			if top == execRedirCtxCmdSubst {
				popped := stack[len(stack)-1]
				base := popped.heredocBase
				stack = stack[:len(stack)-1]
				if base >= 0 && base < len(pendingHeredocs) {
					pendingHeredocs = pendingHeredocs[:base]
				}
				p++
				if len(stack) == 0 {
					return p, true, false
				}
				atCmdStart = false
				inAssignPos = popped.outerAssignPos
				inDeclBuiltin = popped.outerDecl
				wordState = popped.outerAssignWord
				prevWasSep = false
				continue
			}
			atCmdStart = false
			inAssignPos = false
			inDeclBuiltin = false
			wordState = execAssignWordIdle
			prevWasSep = true
			p++
			continue
		}

		if prevWasSep {
			if top == execRedirCtxCaseHeaderWord && matchExecReservedWordAt(sc.s, p, "in", false) {
				setTopCtx(execRedirCtxCasePattern)
				atCmdStart = true
				prefixMode = execPrefixNone
				inAssignPos = false
				inDeclBuiltin = false
				wordState = execAssignWordIdle
				prevWasSep = false
				p += 2
				continue
			}
			if isExecRedirCmdBodyCtx(top) && prefixMode == execPrefixTime {
				if matchExecReservedWordAt(sc.s, p, "-p", true) {
					markNonEmptySubshell()
					atCmdStart = true
					prefixMode = execPrefixTime
					resetAssignCmdStart()
					prevWasSep = false
					p += 2
					continue
				}
				if matchExecReservedWordAt(sc.s, p, "--", true) {
					markNonEmptySubshell()
					atCmdStart = true
					prefixMode = execPrefixNone
					resetAssignCmdStart()
					prevWasSep = false
					p += 2
					continue
				}
				prefixMode = execPrefixNone
			}
			if isExecRedirCmdBodyCtx(top) && prefixMode == execPrefixCoprocAfterName {
				if matchExecReservedWordAt(sc.s, p, "case", true) {
					markNonEmptySubshell()
					stack = append(stack, cmdEntry{ctx: execRedirCtxCaseHeader, pos: -1})
					atCmdStart = false
					prefixMode = execPrefixNone
					inAssignPos = false
					inDeclBuiltin = false
					wordState = execAssignWordIdle
					prevWasSep = false
					p += 4
					continue
				}
				if matchExecReservedWordAt(sc.s, p, "for", true) {
					markNonEmptySubshell()
					atCmdStart = false
					prefixMode = execPrefixFor
					inAssignPos = false
					inDeclBuiltin = false
					wordState = execAssignWordIdle
					prevWasSep = false
					p += 3
					continue
				}
				if kwLen := matchExecCmdIntroducer(sc.s, p); kwLen > 0 {
					markNonEmptySubshell()
					atCmdStart = true
					prefixMode = execPrefixNone
					resetAssignCmdStart()
					prevWasSep = false
					p += kwLen
					continue
				}
				prefixMode = execPrefixNone
			}
			if atCmdStart {
				if (top == execRedirCtxCasePattern || top == execRedirCtxCaseBody) && matchExecReservedWordAt(sc.s, p, "esac", false) {
					stack = stack[:len(stack)-1]
					atCmdStart = false
					prefixMode = execPrefixNone
					inAssignPos = false
					inDeclBuiltin = false
					wordState = execAssignWordIdle
					prevWasSep = false
					p += 4
					continue
				}
				if isExecRedirCmdBodyCtx(top) {
					if matchExecReservedWordAt(sc.s, p, "case", true) {
						markNonEmptySubshell()
						stack = append(stack, cmdEntry{ctx: execRedirCtxCaseHeader, pos: -1})
						atCmdStart = false
						prefixMode = execPrefixNone
						inAssignPos = false
						inDeclBuiltin = false
						wordState = execAssignWordIdle
						prevWasSep = false
						p += 4
						continue
					}
					if matchExecReservedWordAt(sc.s, p, "for", true) {
						markNonEmptySubshell()
						atCmdStart = false
						prefixMode = execPrefixFor
						inAssignPos = false
						inDeclBuiltin = false
						wordState = execAssignWordIdle
						prevWasSep = false
						p += 3
						continue
					}
					if matchExecReservedWordAt(sc.s, p, "function", true) {
						markNonEmptySubshell()
						atCmdStart = false
						prefixMode = execPrefixFunctionName
						inAssignPos = false
						inDeclBuiltin = false
						wordState = execAssignWordIdle
						prevWasSep = false
						p += 8
						continue
					}
					if matchExecReservedWordAt(sc.s, p, "time", true) {
						markNonEmptySubshell()
						atCmdStart = true
						prefixMode = execPrefixTime
						resetAssignCmdStart()
						prevWasSep = false
						p += 4
						continue
					}
					if matchExecReservedWordAt(sc.s, p, "coproc", true) {
						markNonEmptySubshell()
						atCmdStart = true
						prefixMode = execPrefixCoprocStart
						resetAssignCmdStart()
						prevWasSep = false
						p += 6
						continue
					}
					if kwLen := matchExecCmdIntroducer(sc.s, p); kwLen > 0 {
						markNonEmptySubshell()
						atCmdStart = true
						prefixMode = execPrefixNone
						resetAssignCmdStart()
						prevWasSep = false
						p += kwLen
						continue
					}
				}
			}
			if isExecRedirCmdBodyCtx(top) && inAssignPos && !inDeclBuiltin && wordState == execAssignWordIdle {
				if kwLen := matchExecDeclBuiltin(sc.s, p); kwLen > 0 {
					markNonEmptySubshell()
					atCmdStart = false
					prefixMode = execPrefixNone
					inAssignPos = true
					inDeclBuiltin = true
					wordState = execAssignWordIdle
					prevWasSep = false
					p += kwLen
					continue
				}
			}
		}

		markCaseHeaderWord()
		markNonEmptySubshell()
		if top == execRedirCtxCasePattern {
			prefixMode = execPrefixNone
			atCmdStart = false
			inAssignPos = false
			inDeclBuiltin = false
			wordState = execAssignWordIdle
		} else {
			switch prefixMode {
			case execPrefixFunctionName:
				if !isExecShellWordSep(b) {
					prefixMode = execPrefixFunctionWord
				} else {
					prefixMode = execPrefixNone
				}
				atCmdStart = false
			case execPrefixFunctionWord:
				if isExecShellWordSep(b) {
					prefixMode = execPrefixNone
				}
				atCmdStart = false
			case execPrefixCoprocStart:
				if isExecIdentStart(b) {
					prefixMode = execPrefixCoprocName
				} else {
					prefixMode = execPrefixNone
				}
				atCmdStart = false
			case execPrefixCoprocName:
				if !isExecIdentChar(b) {
					prefixMode = execPrefixNone
				}
				atCmdStart = false
			default:
				prefixMode = execPrefixNone
				atCmdStart = false
			}
			if inAssignPos {
				switch wordState {
				case execAssignWordIdle:
					if isExecIdentStart(b) {
						wordState = execAssignWordIdent
					} else {
						wordState = execAssignWordOther
					}
				case execAssignWordIdent:
					if isExecIdentChar(b) {
						// stay execAssignWordIdent
					} else if b == '=' || (b == '+' && p+1 < len(sc.s) && sc.s[p+1] == '=') {
						wordState = execAssignWordAssign
					} else {
						wordState = execAssignWordOther
					}
				}
			}
		}
		prevWasSep = false
		p++
	}
	return failAll(false)
}

func (sc *execRedirScanner) scanParamExp(p int, depth int, inDouble bool) (int, bool, bool) {
	if depth > maxExecRedirScanDepth || sc.budgetExceeded() {
		return 0, false, true
	}
	failKind := execRedirFailParamUnquoted
	if inDouble {
		failKind = execRedirFailParamDouble
	}
	if p > sc.lastCloseBrace {
		return 0, false, false
	}
	if failed, depthLim := sc.checkFailed(failKind, p, depth); failed {
		return 0, false, depthLim
	}
	openPos := make([]int, 1, 4)
	openPos[0] = p
	failAll := func(lim bool) (int, bool, bool) {
		if !sc.budgetExceeded() {
			failDepth := 0
			if lim {
				failDepth = depth
			}
			for _, pos := range openPos {
				sc.markFailed(failKind, pos, failDepth)
			}
		}
		return 0, false, lim
	}
	for p < len(sc.s) {
		if sc.step(1) {
			return 0, false, true
		}
		switch sc.s[p] {
		case '\\':
			if p+1 < len(sc.s) {
				p += 2
			} else {
				p++
			}
		case '\'':
			if inDouble {
				p++
				continue
			}
			next, ok, lim := sc.scanSingleQuoted(p + 1)
			if !ok {
				return failAll(lim)
			}
			p = next
		case '"':
			next, ok, lim := sc.scanDoubleQuoted(p+1, depth+1)
			if !ok {
				return failAll(lim)
			}
			p = next
		case '`':
			next, ok, lim := sc.scanBacktick(p + 1)
			if !ok {
				return failAll(lim)
			}
			p = next
		case '$':
			if p+1 < len(sc.s) {
				switch sc.s[p+1] {
				case '$':
					p += 2
					continue
				case '\'':
					if !inDouble {
						next, ok, lim := sc.scanANSICQuoted(p + 2)
						if !ok {
							return failAll(lim)
						}
						p = next
						continue
					}
				case '"':
					if !inDouble {
						next, ok, lim := sc.scanDoubleQuoted(p+2, depth+1)
						if !ok {
							return failAll(lim)
						}
						p = next
						continue
					}
				case '(':
					if p+2 < len(sc.s) && sc.s[p+2] == '(' {
						next, ok, lim := sc.scanArithSubst(p+3, depth+1)
						if ok {
							p = next
							continue
						}
						if sc.budgetExceeded() || lim {
							return failAll(lim)
						}
					}
					next, ok, lim := sc.scanCmdSubst(p+2, depth+1)
					if !ok {
						return failAll(lim)
					}
					p = next
					continue
				case '[':
					next, ok, lim := sc.scanBracketSubscript(p+2, depth+1)
					if !ok {
						return failAll(lim)
					}
					p = next
					continue
				case '{':
					openPos = append(openPos, p+2)
					p += 2
					continue
				}
			}
			p++
		case '}':
			openPos = openPos[:len(openPos)-1]
			p++
			if len(openPos) == 0 {
				return p, true, false
			}
		default:
			p++
		}
	}
	return failAll(false)
}

func (sc *execRedirScanner) scanBracketSubscript(p int, depth int) (int, bool, bool) {
	return sc.scanBracketSubscriptEx(p, depth, false)
}

func (sc *execRedirScanner) scanBracketSubscriptEx(p int, depth int, rejectNonArith bool) (int, bool, bool) {
	if depth > maxExecRedirScanDepth || sc.budgetExceeded() {
		return 0, false, true
	}
	if p > sc.lastCloseBrack {
		return 0, false, false
	}
	if !rejectNonArith {
		if failed, depthLim := sc.checkFailed(execRedirFailBracket, p, depth); failed {
			return 0, false, depthLim
		}
	}
	start := p
	openPos := make([]int, 1, 4)
	openPos[0] = p
	failAll := func(lim bool) (int, bool, bool) {
		if !rejectNonArith && !sc.budgetExceeded() {
			failDepth := 0
			if lim {
				failDepth = depth
			}
			for _, pos := range openPos {
				sc.markFailed(execRedirFailBracket, pos, failDepth)
			}
		}
		return 0, false, lim
	}
	prevWasOperand := false
	sawHorizWS := false
	for p < len(sc.s) {
		if sc.step(1) {
			return 0, false, true
		}
		switch sc.s[p] {
		case ' ', '\t', '\r':
			if prevWasOperand {
				sawHorizWS = true
			}
			p++
		case '\n':
			if rejectNonArith {
				return 0, false, false
			}
			prevWasOperand = false
			sawHorizWS = false
			p++
		case '\\':
			if p+1 < len(sc.s) {
				if sc.s[p+1] == '\r' && p+2 < len(sc.s) && sc.s[p+2] == '\n' {
					p += 3
					continue
				}
				if sc.s[p+1] == '\n' {
					p += 2
					continue
				}
				if rejectNonArith && (sc.s[p+1] == ';' || (prevWasOperand && sawHorizWS)) {
					return 0, false, false
				}
				prevWasOperand = true
				sawHorizWS = false
				p += 2
			} else {
				p++
			}
		case '#':
			if rejectNonArith && (p == start || isExecRedirCommentStartPrev(sc.s[p-1])) {
				return 0, false, false
			}
			if rejectNonArith && prevWasOperand && sawHorizWS {
				return 0, false, false
			}
			prevWasOperand = true
			sawHorizWS = false
			p++
		case '\'':
			if rejectNonArith && prevWasOperand && sawHorizWS {
				return 0, false, false
			}
			next, ok, lim := sc.scanSingleQuoted(p + 1)
			if !ok {
				return failAll(lim)
			}
			prevWasOperand = true
			sawHorizWS = false
			p = next
		case '"':
			if rejectNonArith && prevWasOperand && sawHorizWS {
				return 0, false, false
			}
			next, ok, lim := sc.scanDoubleQuoted(p+1, depth+1)
			if !ok {
				return failAll(lim)
			}
			prevWasOperand = true
			sawHorizWS = false
			p = next
		case '`':
			if rejectNonArith && prevWasOperand && sawHorizWS {
				return 0, false, false
			}
			next, ok, lim := sc.scanBacktick(p + 1)
			if !ok {
				return failAll(lim)
			}
			prevWasOperand = true
			sawHorizWS = false
			p = next
		case ';':
			if rejectNonArith {
				return 0, false, false
			}
			prevWasOperand = false
			sawHorizWS = false
			p++
		case '|':
			if rejectNonArith && isExecNonArithRedirAt(sc.s, p) {
				return 0, false, false
			}
			prevWasOperand = false
			sawHorizWS = false
			p++
		case '&', '<', '>':
			if rejectNonArith && isExecNonArithRedirAt(sc.s, p) {
				return 0, false, false
			}
			prevWasOperand = false
			sawHorizWS = false
			if (sc.s[p] == '<' || sc.s[p] == '>') && p+1 < len(sc.s) && sc.s[p+1] == sc.s[p] {
				p += 2
			} else {
				p++
			}
		case '/':
			if rejectNonArith && p+1 < len(sc.s) && sc.s[p+1] == '/' {
				return 0, false, false
			}
			prevWasOperand = false
			sawHorizWS = false
			p++
		case '+', '-', '*', '%', '=', '!', '^', '?', ':', ',', '~':
			prevWasOperand = false
			sawHorizWS = false
			p++
		case '(':
			if rejectNonArith && prevWasOperand && sawHorizWS {
				return 0, false, false
			}
			prevWasOperand = false
			sawHorizWS = false
			p++
		case ')':
			prevWasOperand = true
			sawHorizWS = false
			p++
		case '$':
			if rejectNonArith && prevWasOperand && sawHorizWS {
				return 0, false, false
			}
			if p+1 < len(sc.s) {
				switch sc.s[p+1] {
				case '$':
					prevWasOperand = true
					sawHorizWS = false
					p += 2
					continue
				case '\'':
					next, ok, lim := sc.scanANSICQuoted(p + 2)
					if !ok {
						return failAll(lim)
					}
					prevWasOperand = true
					sawHorizWS = false
					p = next
					continue
				case '"':
					next, ok, lim := sc.scanDoubleQuoted(p+2, depth+1)
					if !ok {
						return failAll(lim)
					}
					prevWasOperand = true
					sawHorizWS = false
					p = next
					continue
				case '(':
					if p+2 < len(sc.s) && sc.s[p+2] == '(' {
						next, ok, lim := sc.scanArithSubst(p+3, depth+1)
						if ok {
							prevWasOperand = true
							sawHorizWS = false
							p = next
							continue
						}
						if sc.budgetExceeded() || lim {
							return failAll(lim)
						}
					}
					next, ok, lim := sc.scanCmdSubst(p+2, depth+1)
					if !ok {
						return failAll(lim)
					}
					prevWasOperand = true
					sawHorizWS = false
					p = next
					continue
				case '[':
					openPos = append(openPos, p+2)
					prevWasOperand = false
					sawHorizWS = false
					p += 2
					continue
				case '{':
					next, ok, lim := sc.scanParamExp(p+2, depth+1, false)
					if !ok {
						return failAll(lim)
					}
					prevWasOperand = true
					sawHorizWS = false
					p = next
					continue
				}
			}
			prevWasOperand = true
			sawHorizWS = false
			p++
		case '[':
			if rejectNonArith && prevWasOperand && sawHorizWS {
				return 0, false, false
			}
			openPos = append(openPos, p+1)
			prevWasOperand = false
			sawHorizWS = false
			p++
		case ']':
			openPos = openPos[:len(openPos)-1]
			prevWasOperand = true
			sawHorizWS = false
			p++
			if len(openPos) == 0 {
				return p, true, false
			}
		default:
			if rejectNonArith && prevWasOperand && sawHorizWS {
				return 0, false, false
			}
			prevWasOperand = true
			sawHorizWS = false
			p++
		}
	}
	return failAll(false)
}

func (sc *execRedirScanner) scanShellWord(start int, depth int) (int, bool) {
	p := start
	for p < len(sc.s) {
		if sc.budgetExceeded() {
			return 0, false
		}
		switch sc.s[p] {
		case ' ', '\t', '\n', '\r', ';', '|', '&', '(', ')', '<', '>':
			return p, p > start
		case '\\':
			if p+1 < len(sc.s) {
				if sc.s[p+1] == '\r' && p+2 < len(sc.s) && sc.s[p+2] == '\n' {
					p += 3
					sc.step(3)
					continue
				}
				p += 2
				sc.step(2)
			} else {
				p++
				sc.step(1)
			}
		case '\'':
			next, ok, _ := sc.scanSingleQuoted(p + 1)
			if !ok {
				return 0, false
			}
			p = next
		case '"':
			next, ok, _ := sc.scanDoubleQuoted(p+1, depth+1)
			if !ok {
				return 0, false
			}
			p = next
		case '`':
			next, ok, _ := sc.scanBacktick(p + 1)
			if !ok {
				return p, p > start
			}
			p = next
		case '$':
			if p+1 < len(sc.s) {
				switch sc.s[p+1] {
				case '$':
					p += 2
					sc.step(2)
					continue
				case '\'':
					next, ok, _ := sc.scanANSICQuoted(p + 2)
					if !ok {
						return 0, false
					}
					p = next
					continue
				case '"':
					next, ok, _ := sc.scanDoubleQuoted(p+2, depth+1)
					if !ok {
						return 0, false
					}
					p = next
					continue
				case '(':
					if p+2 < len(sc.s) && sc.s[p+2] == '(' {
						next, ok, lim := sc.scanArithSubst(p+3, depth+1)
						if ok {
							p = next
							continue
						}
						if sc.budgetExceeded() || lim {
							return 0, false
						}
					}
					next, ok, _ := sc.scanCmdSubst(p+2, depth+1)
					if !ok {
						return 0, false
					}
					p = next
					continue
				case '[':
					next, ok, _ := sc.scanBracketSubscript(p+2, depth+1)
					if !ok {
						return 0, false
					}
					p = next
					continue
				case '{':
					next, ok, _ := sc.scanParamExp(p+2, depth+1, false)
					if !ok {
						return 0, false
					}
					p = next
					continue
				}
			}
			p++
			sc.step(1)
		default:
			p++
			sc.step(1)
		}
	}
	return p, p > start
}

const maxExecPendingHeredocs = 64

type execHeredocSpec struct {
	delim     string
	stripTabs bool
}

func unquoteExecHeredocDelim(word string) string {
	var b strings.Builder
	b.Grow(len(word))
	for i := 0; i < len(word); {
		switch word[i] {
		case '\\':
			if i+1 < len(word) {
				if word[i+1] == '\r' && i+2 < len(word) && word[i+2] == '\n' {
					i += 3
					continue
				}
				if word[i+1] == '\n' {
					i += 2
					continue
				}
				b.WriteByte(word[i+1])
				i += 2
				continue
			}
			i++
		case '\'':
			i++
			for i < len(word) && word[i] != '\'' {
				b.WriteByte(word[i])
				i++
			}
			if i < len(word) && word[i] == '\'' {
				i++
			}
		case '"':
			i++
			for i < len(word) && word[i] != '"' {
				if word[i] == '\\' && i+1 < len(word) {
					next := word[i+1]
					if next == '\r' && i+2 < len(word) && word[i+2] == '\n' {
						i += 3
						continue
					}
					if next == '\n' {
						i += 2
						continue
					}
					if next == '"' || next == '\\' || next == '$' || next == '`' {
						b.WriteByte(next)
						i += 2
						continue
					}
				}
				b.WriteByte(word[i])
				i++
			}
			if i < len(word) && word[i] == '"' {
				i++
			}
		case '$':
			if i+1 < len(word) && word[i+1] == '\'' {
				j := i + 2
				for j < len(word) {
					if word[j] == '\\' && j+1 < len(word) {
						j += 2
						continue
					}
					if word[j] == '\'' {
						break
					}
					j++
				}
				decodeExecANSICBody(word[i+2:j], &b)
				if j < len(word) && word[j] == '\'' {
					i = j + 1
				} else {
					i = j
				}
				continue
			}
			if i+1 < len(word) && word[i+1] == '"' {
				i += 2
				for i < len(word) && word[i] != '"' {
					if word[i] == '\\' && i+1 < len(word) {
						next := word[i+1]
						if next == '\r' && i+2 < len(word) && word[i+2] == '\n' {
							i += 3
							continue
						}
						if next == '\n' {
							i += 2
							continue
						}
						if next == '"' || next == '\\' || next == '$' || next == '`' {
							b.WriteByte(next)
							i += 2
							continue
						}
					}
					b.WriteByte(word[i])
					i++
				}
				if i < len(word) && word[i] == '"' {
					i++
				}
				continue
			}
			b.WriteByte('$')
			i++
		default:
			b.WriteByte(word[i])
			i++
		}
	}
	return b.String()
}

func matchesExecHeredocDelim(line string, spec execHeredocSpec) bool {
	line = strings.TrimSuffix(line, "\r")
	if spec.stripTabs {
		line = strings.TrimLeft(line, "\t")
	}
	return line == spec.delim
}

func skipBackExecHorizWSAndCont(s string, j int) int {
	for j > 0 {
		if s[j-1] == ' ' || s[j-1] == '\t' {
			j--
			continue
		}
		if s[j-1] == '\n' {
			m := j - 1
			if m > 0 && s[m-1] == '\r' {
				m--
			}
			bs := 0
			for m-bs > 0 && s[m-bs-1] == '\\' {
				bs++
			}
			if bs%2 == 1 {
				j = m - 1
				continue
			}
		}
		break
	}
	return j
}

func isExecForIntroducerBoundary(s string, pos int) bool {
	k := skipBackExecHorizWSAndCont(s, pos)
	if k == 0 {
		return true
	}
	switch s[k-1] {
	case ';', '&', '|', '\n', '(', ')', '{', '`':
		return true
	}
	wStart := k
	for wStart > 0 && !isExecRedirPrefixDelim(s[wStart-1]) && s[wStart-1] != '{' {
		wStart--
	}
	switch s[wStart:k] {
	case "then", "else", "elif", "do", "if", "while", "until", "time", "coproc", "!", "{":
		return true
	}
	return false
}

func precededByExecForKeyword(s string, openIdx int) bool {
	j := skipBackExecHorizWSAndCont(s, openIdx)
	if j < 3 || s[j-3:j] != "for" {
		return false
	}
	k := j - 3
	if k == 0 {
		return true
	}
	if !isExecRedirPrefixDelim(s[k-1]) && s[k-1] != '{' && s[k-1] != '!' {
		return false
	}
	k = skipBackExecHorizWSAndCont(s, k)
	if k == 0 {
		return true
	}
	switch s[k-1] {
	case ';', '&', '|', '\n', '(', ')', '{', '`':
		return true
	}
	wStart := k
	for wStart > 0 && !isExecRedirPrefixDelim(s[wStart-1]) && s[wStart-1] != '{' {
		wStart--
	}
	word := s[wStart:k]
	switch word {
	case "then", "else", "elif", "do", "if", "while", "until", "!", "{":
		return true
	case "time", "coproc":
		return isExecForIntroducerBoundary(s, wStart)
	}
	if word == "--" || word == "-p" {
		m := wStart
		for {
			m = skipBackExecHorizWSAndCont(s, m)
			if m == 0 {
				return false
			}
			pStart := m
			for pStart > 0 && !isExecRedirPrefixDelim(s[pStart-1]) && s[pStart-1] != '{' {
				pStart--
			}
			pw := s[pStart:m]
			if pw == "-p" {
				m = pStart
				continue
			}
			return pw == "time" && isExecForIntroducerBoundary(s, pStart)
		}
	}
	if len(word) > 0 && isExecIdentStart(word[0]) {
		validIdent := true
		for idx := 1; idx < len(word); idx++ {
			if !isExecIdentChar(word[idx]) {
				validIdent = false
				break
			}
		}
		if validIdent {
			m := skipBackExecHorizWSAndCont(s, wStart)
			if m > 0 {
				pStart := m
				for pStart > 0 && !isExecRedirPrefixDelim(s[pStart-1]) && s[pStart-1] != '{' {
					pStart--
				}
				pw := s[pStart:m]
				if (pw == "coproc" || pw == "function") && isExecForIntroducerBoundary(s, pStart) {
					return true
				}
			}
		}
	}
	return false
}

func scanExecArithDoubleParen(s string, openIdx int, allowSemicolons bool) (int, bool) {
	sc := newExecRedirScanner(s)
	endIdx, ok, _ := sc.scanArithDoubleParen(openIdx, allowSemicolons, 0)
	return endIdx, ok
}

func findExecHeredocClose(sc *execRedirScanner, start int, spec execHeredocSpec) (bodyEnd int, afterDelim int, found bool) {
	if spec.delim != "" && !strings.Contains(sc.s[start:], spec.delim) {
		return start, start, false
	}
	p := start
	for p < len(sc.s) {
		nl := strings.IndexByte(sc.s[p:], '\n')
		var lineEnd, next int
		if nl < 0 {
			lineEnd = len(sc.s)
			next = len(sc.s)
		} else {
			lineEnd = p + nl
			next = lineEnd + 1
		}
		if sc.step(next - p) {
			return start, start, false
		}
		if matchesExecHeredocDelim(sc.s[p:lineEnd], spec) {
			return p, next, true
		}
		if nl < 0 {
			break
		}
		p = next
	}
	return start, start, false
}

func (sc *execRedirScanner) tryMatchRedir(i int) (opStart int, opLen int, wordStart int, wordEnd int, matched bool) {
	return sc.tryMatchRedirEx(i, false)
}

func (sc *execRedirScanner) tryMatchRedirEx(i int, suppressHeredocs bool) (opStart int, opLen int, wordStart int, wordEnd int, matched bool) {
	if sc.budgetExceeded() {
		return 0, 0, 0, 0, false
	}
	p := i
	hasFDPrefix := false
	if i == 0 || isExecRedirPrefixDelim(sc.s[i-1]) {
		if sc.s[p] >= '0' && sc.s[p] <= '9' {
			q := p
			for q < len(sc.s) && sc.s[q] >= '0' && sc.s[q] <= '9' {
				q++
				sc.step(1)
			}
			if q < len(sc.s) && (sc.s[q] == '<' || sc.s[q] == '>') {
				hasFDPrefix = true
				p = q
			}
		} else if sc.s[p] == '{' && p+1 < len(sc.s) && isExecIdentStart(sc.s[p+1]) {
			q := p + 2
			for q < len(sc.s) && isExecIdentChar(sc.s[q]) {
				q++
				sc.step(1)
			}
			if q < len(sc.s) && sc.s[q] == '[' {
				if after, ok, _ := sc.scanBracketSubscript(q+1, 1); ok {
					q = after
				} else {
					q = -1
				}
			}
			if q > 0 && q < len(sc.s) && sc.s[q] == '}' && q+1 < len(sc.s) && (sc.s[q+1] == '<' || sc.s[q+1] == '>') {
				hasFDPrefix = true
				p = q + 1
			}
		}
	}

	if !hasFDPrefix && sc.s[p] == '&' {
		if i > 0 && (sc.s[i-1] == '&' || sc.s[i-1] == '|') {
			return 0, 0, 0, 0, false
		}
		if strings.HasPrefix(sc.s[p:], "&>>") {
			opLen = 3
		} else if strings.HasPrefix(sc.s[p:], "&>") {
			opLen = 2
		} else {
			return 0, 0, 0, 0, false
		}
	} else if sc.s[p] == '<' || sc.s[p] == '>' {
		rem := sc.s[p:]
		if suppressHeredocs {
			if strings.HasPrefix(rem, "<<") && !strings.HasPrefix(rem, "<<<") {
				return 0, 0, 0, 0, false
			}
		}
		switch {
		case strings.HasPrefix(rem, "<<<"), strings.HasPrefix(rem, "<<-"):
			opLen = 3
		case strings.HasPrefix(rem, "<<"), strings.HasPrefix(rem, "<>"),
			strings.HasPrefix(rem, ">>"), strings.HasPrefix(rem, ">|"),
			strings.HasPrefix(rem, ">&"), strings.HasPrefix(rem, "<&"):
			opLen = 2
		default:
			if len(rem) > 1 && rem[1] == '(' {
				return 0, 0, 0, 0, false
			}
			opLen = 1
		}
	} else {
		return 0, 0, 0, 0, false
	}

	opStart = p
	w := p + opLen
	for w < len(sc.s) {
		if sc.s[w] == ' ' || sc.s[w] == '\t' {
			w++
			sc.step(1)
			continue
		}
		if sc.s[w] == '\\' {
			if w+1 < len(sc.s) && sc.s[w+1] == '\n' {
				w += 2
				sc.step(2)
				continue
			}
			if w+2 < len(sc.s) && sc.s[w+1] == '\r' && sc.s[w+2] == '\n' {
				w += 3
				sc.step(3)
				continue
			}
		}
		break
	}
	wordStart = w
	var ok bool
	wordEnd, ok = sc.scanShellWord(w, 0)
	if !ok {
		return 0, 0, 0, 0, false
	}
	return opStart, opLen, wordStart, wordEnd, true
}

type execRedirExtractState struct {
	lines      []string
	totalBytes int
	maxBytes   int
	budget     int
	inExtract  bool
}

func (e *execRedirExtractState) add(s string) {
	if e == nil {
		return
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return
	}
	if e.maxBytes > 0 && e.totalBytes+len(s)+1 > e.maxBytes {
		return
	}
	e.lines = append(e.lines, s)
	e.totalBytes += len(s) + 1
}

func unescapeExecDoubleQuotedShell(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			next := s[i+1]
			if next == '\r' && i+2 < len(s) && s[i+2] == '\n' {
				i += 2
				continue
			}
			if next == '\n' {
				i++
				continue
			}
			if next == '"' || next == '\\' || next == '$' || next == '`' {
				b.WriteByte(next)
				i++
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func extractExecRedirSubstsBudget(span string, inDouble bool, depth int, budget *int, elideInPlace bool, ex *execRedirExtractState) {
	if ex == nil || depth >= maxExecRedirQuoteDepth || *budget < 0 || !strings.ContainsAny(span, "$`") {
		return
	}
	sc := newExecRedirScannerWithBudget(span, budget)
	for i := 0; i < len(span); {
		if sc.budgetExceeded() {
			return
		}
		switch span[i] {
		case '\\':
			if i+2 < len(span) && span[i+1] == '\r' && span[i+2] == '\n' {
				i += 3
				continue
			}
			if i+1 < len(span) {
				if !inDouble || span[i+1] == '"' || span[i+1] == '\\' || span[i+1] == '$' || span[i+1] == '`' || span[i+1] == '\n' {
					i += 2
					continue
				}
			}
		case '\'':
			if !inDouble {
				if end, ok, _ := sc.scanSingleQuoted(i + 1); ok {
					i = end
					continue
				}
			}
		case '"':
			if end, ok, _ := sc.scanDoubleQuoted(i+1, 1); ok {
				extractExecRedirSubstsBudget(span[i+1:end-1], true, depth+1, budget, elideInPlace, ex)
				i = end
				continue
			}
		case '`':
			if end, ok, _ := sc.scanBacktick(i + 1); ok {
				sub := unescapeExecPOSIXBacktick(span[i+1:end-1], inDouble)
				elided := stripExecInlineRedirectionsBudget(sub, false, depth+1, budget, false, elideInPlace, ex)
				ex.add(elided)
				i = end
				continue
			}
		case '$':
			if i+1 < len(span) && span[i+1] == '$' {
				i += 2
				continue
			}
			if i+2 < len(span) && span[i+1] == '(' && span[i+2] == '(' {
				if end, ok, _ := sc.scanArithSubst(i+3, 1); ok {
					extractExecRedirSubstsBudget(span[i+3:end-2], false, depth+1, budget, elideInPlace, ex)
					i = end
					continue
				}
			}
			if i+1 < len(span) {
				switch span[i+1] {
				case '(':
					if end, ok, _ := sc.scanCmdSubst(i+2, 1); ok {
						sub := span[i+2 : end-1]
						elided := stripExecInlineRedirectionsBudget(sub, false, depth+1, budget, false, elideInPlace, ex)
						ex.add(elided)
						i = end
						continue
					}
				case '[':
					if end, ok, _ := sc.scanBracketSubscript(i+2, 1); ok {
						extractExecRedirSubstsBudget(span[i+2:end-1], false, depth+1, budget, elideInPlace, ex)
						i = end
						continue
					}
				case '{':
					if end, ok, _ := sc.scanParamExp(i+2, 1, inDouble); ok {
						extractExecRedirSubstsBudget(span[i+2:end-1], inDouble, depth+1, budget, elideInPlace, ex)
						i = end
						continue
					}
				case '\'':
					if !inDouble {
						if end, ok, _ := sc.scanANSICQuoted(i + 2); ok {
							i = end
							continue
						}
					}
				case '"':
					if !inDouble {
						if end, ok, _ := sc.scanDoubleQuoted(i+2, 1); ok {
							extractExecRedirSubstsBudget(span[i+2:end-1], true, depth+1, budget, elideInPlace, ex)
							i = end
							continue
						}
					}
				}
			}
		}
		i++
	}
}

func stripExecArithBodyBudget(body string, inDouble bool, depth int, budget *int, elideInPlace bool, ex *execRedirExtractState) string {
	if depth >= maxExecRedirQuoteDepth || *budget < 0 || !strings.ContainsAny(body, "$`") || !strings.ContainsAny(body, "<>") {
		return body
	}
	sc := newExecRedirScannerWithBudget(body, budget)
	var out strings.Builder
	out.Grow(len(body))
	changed := false
	for i := 0; i < len(body); {
		if sc.budgetExceeded() {
			out.WriteString(body[i:])
			break
		}
		switch body[i] {
		case '\\':
			if i+2 < len(body) && body[i+1] == '\r' && body[i+2] == '\n' {
				out.WriteString(body[i : i+3])
				i += 3
				continue
			}
			if i+1 < len(body) {
				if !inDouble || body[i+1] == '"' || body[i+1] == '\\' || body[i+1] == '$' || body[i+1] == '`' || body[i+1] == '\n' {
					out.WriteString(body[i : i+2])
					i += 2
					continue
				}
			}
		case '\'':
			if !inDouble {
				if end, ok, _ := sc.scanSingleQuoted(i + 1); ok {
					out.WriteString(body[i:end])
					i = end
					continue
				}
			}
		case '"':
			if end, ok, _ := sc.scanDoubleQuoted(i+1, 1); ok {
				inner := stripExecArithBodyBudget(body[i+1:end-1], true, depth+1, budget, elideInPlace, ex)
				if inner != body[i+1:end-1] {
					changed = true
				}
				out.WriteByte('"')
				out.WriteString(inner)
				out.WriteByte('"')
				i = end
				continue
			}
		case '`':
			if end, ok, _ := sc.scanBacktick(i + 1); ok {
				rawSub := body[i+1 : end-1]
				if strings.ContainsAny(rawSub, "<>") {
					sub := unescapeExecPOSIXBacktick(rawSub, inDouble)
					subBudget := len(sub)*16 + 1024
					inner := stripExecInlineRedirectionsBudget(sub, false, depth+1, &subBudget, false, elideInPlace, ex)
					if inner != sub {
						changed = true
						out.WriteByte('`')
						out.WriteString(inner)
						out.WriteByte('`')
					} else {
						out.WriteString(body[i:end])
					}
				} else {
					out.WriteString(body[i:end])
				}
				i = end
				continue
			}
		case '$':
			if i+1 < len(body) && body[i+1] == '$' {
				out.WriteString("$$")
				i += 2
				continue
			}
			if i+2 < len(body) && body[i+1] == '(' && body[i+2] == '(' {
				if end, ok, _ := sc.scanArithSubst(i+3, 1); ok {
					sub := body[i+3 : end-2]
					inner := stripExecArithBodyBudget(sub, false, depth+1, budget, elideInPlace, ex)
					if inner != sub {
						changed = true
					}
					out.WriteString("$((")
					out.WriteString(inner)
					out.WriteString("))")
					i = end
					continue
				}
			}
			if i+1 < len(body) {
				switch body[i+1] {
				case '(':
					if end, ok, _ := sc.scanCmdSubst(i+2, 1); ok {
						sub := body[i+2 : end-1]
						if strings.ContainsAny(sub, "<>") {
							subBudget := len(sub)*16 + 1024
							inner := stripExecInlineRedirectionsBudget(sub, false, depth+1, &subBudget, false, elideInPlace, ex)
							if inner != sub {
								changed = true
							}
							out.WriteString("$(")
							out.WriteString(inner)
							out.WriteByte(')')
						} else {
							out.WriteString(body[i:end])
						}
						i = end
						continue
					}
				case '[':
					if end, ok, _ := sc.scanBracketSubscript(i+2, 1); ok {
						sub := body[i+2 : end-1]
						inner := stripExecArithBodyBudget(sub, false, depth+1, budget, elideInPlace, ex)
						if inner != sub {
							changed = true
						}
						out.WriteString("$[")
						out.WriteString(inner)
						out.WriteByte(']')
						i = end
						continue
					}
				case '{':
					if end, ok, _ := sc.scanParamExp(i+2, 1, inDouble); ok {
						sub := body[i+2 : end-1]
						inner := stripExecArithBodyBudget(sub, inDouble, depth+1, budget, elideInPlace, ex)
						if inner != sub {
							changed = true
						}
						out.WriteString("${")
						out.WriteString(inner)
						out.WriteByte('}')
						i = end
						continue
					}
				case '\'':
					if !inDouble {
						if end, ok, _ := sc.scanANSICQuoted(i + 2); ok {
							out.WriteString(body[i:end])
							i = end
							continue
						}
					}
				case '"':
					if !inDouble {
						if end, ok, _ := sc.scanDoubleQuoted(i+2, 1); ok {
							sub := body[i+2 : end-1]
							inner := stripExecArithBodyBudget(sub, true, depth+1, budget, elideInPlace, ex)
							if inner != sub {
								changed = true
							}
							out.WriteString(`$"`)
							out.WriteString(inner)
							out.WriteByte('"')
							i = end
							continue
						}
					}
				}
			}
		}
		out.WriteByte(body[i])
		i++
	}
	if !changed {
		return body
	}
	return out.String()
}

func stripExecInlineRedirectionsDepth(s string, depth int) string {
	return stripExecInlineRedirectionsDepthMode(s, depth, false)
}

func stripExecInlineRedirectionsDepthMode(s string, depth int, elideInPlace bool) string {
	budget := len(s)*32 + 4096
	ex := &execRedirExtractState{}
	res := stripExecInlineRedirectionsBudget(s, false, depth, &budget, false, elideInPlace, ex)
	if len(ex.lines) == 0 {
		return res
	}
	var b strings.Builder
	b.Grow(len(res) + ex.totalBytes)
	b.WriteString(res)
	for _, line := range ex.lines {
		b.WriteByte('\n')
		b.WriteString(line)
	}
	return b.String()
}

func stripExecInlineRedirectionsBudget(s string, inDouble bool, depth int, budget *int, suppressHeredocs bool, elideInPlace bool, ex *execRedirExtractState) string {
	if !strings.ContainsAny(s, "<>") || *budget < 0 {
		return s
	}
	if inDouble && !strings.ContainsAny(s, "$`") {
		return s
	}
	sc := newExecRedirScannerWithBudget(s, budget)
	var out strings.Builder
	out.Grow(len(s))
	changed := false
	var pendingHeredocs []execHeredocSpec
	inAssignPos := !inDouble
	inDeclBuiltin := false
	inTimePrefix := false
	wordState := execAssignWordIdle
	prevWasSep := true
	markNonAssignToken := func() {
		if wordState != execAssignWordAssign {
			wordState = execAssignWordOther
		}
		inTimePrefix = false
	}
	for i := 0; i < len(s); {
		if sc.budgetExceeded() {
			out.WriteString(s[i:])
			break
		}
		if !inDouble {
			if opStart, opLen, wordStart, wordEnd, ok := sc.tryMatchRedirEx(i, suppressHeredocs); ok {
				op := s[opStart : opStart+opLen]
				isHeredocOp := op == "<<" || op == "<<-"
				if !suppressHeredocs && isHeredocOp && len(pendingHeredocs) < maxExecPendingHeredocs {
					pendingHeredocs = append(pendingHeredocs, execHeredocSpec{
						delim:     unquoteExecHeredocDelim(s[wordStart:wordEnd]),
						stripTabs: op == "<<-",
					})
				}
				if depth < maxExecRedirQuoteDepth && ex != nil {
					extractSpan := s[i:wordEnd]
					if isHeredocOp {
						extractSpan = s[i:opStart]
					}
					if strings.ContainsAny(extractSpan, "$`") {
						if !ex.inExtract {
							subEx := &execRedirExtractState{
								maxBytes:  len(extractSpan)*16 + 256,
								budget:    len(extractSpan)*32 + 1024,
								inExtract: true,
							}
							extractExecRedirSubstsBudget(extractSpan, false, depth+1, &subEx.budget, elideInPlace, subEx)
							if len(subEx.lines) > 0 {
								ex.lines = append(ex.lines, subEx.lines...)
								ex.totalBytes += subEx.totalBytes
							}
						} else if ex.budget >= 0 {
							extractExecRedirSubstsBudget(extractSpan, false, depth+1, &ex.budget, elideInPlace, ex)
						}
					}
				}
				out.WriteByte(' ')
				if (wordState == execAssignWordIdent || wordState == execAssignWordOther) && !inDeclBuiltin {
					inAssignPos = false
				}
				wordState = execAssignWordIdle
				inTimePrefix = false
				prevWasSep = true
				i = wordEnd
				changed = true
				continue
			}
		}
		switch s[i] {
		case ' ', '\t', '\r':
			if !inDouble {
				if (wordState == execAssignWordIdent || wordState == execAssignWordOther) && !inDeclBuiltin {
					inAssignPos = false
				}
				wordState = execAssignWordIdle
				prevWasSep = true
			}
			out.WriteByte(s[i])
			i++
			continue
		case '\n':
			out.WriteByte('\n')
			i++
			if !inDouble {
				inAssignPos = true
				inDeclBuiltin = false
				inTimePrefix = false
				wordState = execAssignWordIdle
				prevWasSep = true
				if len(pendingHeredocs) > 0 {
					for len(pendingHeredocs) > 0 && i < len(s) && !sc.budgetExceeded() {
						spec := pendingHeredocs[0]
						pendingHeredocs = pendingHeredocs[1:]
						if bodyEnd, endPos, found := findExecHeredocClose(&sc, i, spec); found {
							body := s[i:bodyEnd]
							if depth < maxExecRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "<>") {
								subBudget := len(body)*16 + 1024
								inner := stripExecInlineRedirectionsBudget(body, false, depth+1, &subBudget, false, elideInPlace, ex)
								if inner != body {
									changed = true
								}
								out.WriteString(inner)
							} else {
								out.WriteString(body)
							}
							out.WriteString(s[bodyEnd:endPos])
							i = endPos
						}
					}
					pendingHeredocs = pendingHeredocs[:0]
				}
			}
			continue
		case ';', '|', '&':
			if !inDouble {
				inAssignPos = true
				inDeclBuiltin = false
				inTimePrefix = false
				wordState = execAssignWordIdle
				prevWasSep = true
			}
			out.WriteByte(s[i])
			i++
			continue
		case '\\':
			if i+2 < len(s) && s[i+1] == '\r' && s[i+2] == '\n' {
				out.WriteString(s[i : i+3])
				i += 3
				continue
			}
			if i+1 < len(s) {
				if s[i+1] == '\n' {
					out.WriteString(s[i : i+2])
					i += 2
					continue
				}
				if !inDouble || s[i+1] == '"' || s[i+1] == '\\' || s[i+1] == '$' || s[i+1] == '`' {
					out.WriteString(s[i : i+2])
					if !inDouble {
						markNonAssignToken()
						prevWasSep = false
					}
					i += 2
					continue
				}
			}
		case '#':
			if !inDouble && prevWasSep {
				j := i + 1
				for j < len(s) && s[j] != '\n' {
					j++
				}
				out.WriteString(s[i:j])
				prevWasSep = true
				i = j
				continue
			}
		case '(':
			if !inDouble {
				if i+1 < len(s) && s[i+1] == '(' {
					isFor := precededByExecForKeyword(s, i)
					if isFor || i == 0 || isExecRedirPrefixDelim(s[i-1]) {
						if endIdx, ok, _ := sc.scanArithDoubleParen(i, isFor, 1); ok {
							body := s[i+2 : endIdx-2]
							if elideInPlace {
								if depth < maxExecRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "<>") {
									subBudget := len(body)*16 + 1024
									inner := stripExecInlineRedirectionsBudget(body, false, depth+1, &subBudget, true, true, ex)
									if inner != body {
										changed = true
									}
									out.WriteString("((")
									out.WriteString(inner)
									out.WriteString("))")
								} else {
									out.WriteString(s[i:endIdx])
								}
							} else if depth < maxExecRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "$`") && strings.ContainsAny(body, "<>") {
								subBudget := len(body)*16 + 1024
								inner := stripExecArithBodyBudget(body, false, depth+1, &subBudget, false, ex)
								if inner != body {
									changed = true
								}
								out.WriteString("((")
								out.WriteString(inner)
								out.WriteString("))")
							} else {
								out.WriteString(s[i:endIdx])
							}
							inAssignPos = false
							inDeclBuiltin = false
							inTimePrefix = false
							wordState = execAssignWordIdle
							prevWasSep = true
							i = endIdx
							continue
						}
					}
				}
				inAssignPos = true
				inDeclBuiltin = false
				inTimePrefix = false
				wordState = execAssignWordIdle
				prevWasSep = true
			}
			out.WriteByte('(')
			i++
			continue
		case ')':
			if !inDouble {
				inAssignPos = true
				inDeclBuiltin = false
				inTimePrefix = false
				wordState = execAssignWordIdle
				prevWasSep = true
			}
			out.WriteByte(')')
			i++
			continue
		case '<', '>':
			if !inDouble {
				if suppressHeredocs {
					if s[i] == '<' && i+1 < len(s) && s[i+1] == '<' && !(i+2 < len(s) && s[i+2] == '<') {
						out.WriteString("<<")
						markNonAssignToken()
						prevWasSep = false
						i += 2
						continue
					}
				}
				if i+1 < len(s) && s[i+1] == '(' {
					if end, ok, _ := sc.scanCmdSubst(i+2, 1); ok {
						body := s[i+2 : end-1]
						if depth < maxExecRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "<>") {
							subBudget := len(body)*16 + 1024
							inner := stripExecInlineRedirectionsBudget(body, false, depth+1, &subBudget, false, elideInPlace, ex)
							if inner != body {
								changed = true
							}
							out.WriteByte(s[i])
							out.WriteByte('(')
							out.WriteString(inner)
							out.WriteByte(')')
						} else {
							out.WriteString(s[i:end])
						}
						markNonAssignToken()
						prevWasSep = false
						i = end
						continue
					}
				}
			}
		case '[':
			if !inDouble && inAssignPos && wordState == execAssignWordIdent && isExecAssignArraySubscriptPrefix(s, i) {
				if end, ok, _ := sc.scanBracketSubscriptEx(i+1, 1, true); ok && hasExecAssignAfterBracket(s, end) {
					body := s[i+1 : end-1]
					if elideInPlace {
						if depth < maxExecRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "<>") {
							subBudget := len(body)*16 + 1024
							inner := stripExecInlineRedirectionsBudget(body, false, depth+1, &subBudget, true, true, ex)
							if inner != body {
								changed = true
							}
							out.WriteByte('[')
							out.WriteString(inner)
							out.WriteByte(']')
						} else {
							out.WriteString(s[i:end])
						}
					} else if depth < maxExecRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "$`") && strings.ContainsAny(body, "<>") {
						subBudget := len(body)*16 + 1024
						inner := stripExecArithBodyBudget(body, false, depth+1, &subBudget, false, ex)
						if inner != body {
							changed = true
						}
						out.WriteByte('[')
						out.WriteString(inner)
						out.WriteByte(']')
					} else {
						out.WriteString(s[i:end])
					}
					wordState = execAssignWordAssign
					inTimePrefix = false
					prevWasSep = false
					i = end
					continue
				}
			}
		case '`':
			if end, ok, _ := sc.scanBacktick(i + 1); ok {
				rawBody := s[i+1 : end-1]
				if depth < maxExecRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(rawBody, "<>") {
					body := unescapeExecPOSIXBacktick(rawBody, inDouble)
					subBudget := len(body)*16 + 1024
					inner := stripExecInlineRedirectionsBudget(body, false, depth+1, &subBudget, false, elideInPlace, ex)
					if inner != body {
						changed = true
						out.WriteByte('`')
						out.WriteString(inner)
						out.WriteByte('`')
					} else {
						out.WriteString(s[i:end])
					}
				} else {
					out.WriteString(s[i:end])
				}
				if !inDouble {
					markNonAssignToken()
					prevWasSep = false
				}
				i = end
				continue
			}
		case '$':
			if i+1 < len(s) && s[i+1] == '$' {
				out.WriteString("$$")
				if !inDouble {
					markNonAssignToken()
					prevWasSep = false
				}
				i += 2
				continue
			}
			if i+2 < len(s) && s[i+1] == '(' && s[i+2] == '(' {
				if endIdx, ok, _ := sc.scanArithSubst(i+3, 1); ok {
					body := s[i+3 : endIdx-2]
					if depth < maxExecRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "$`") && strings.ContainsAny(body, "<>") {
						subBudget := len(body)*16 + 1024
						inner := stripExecArithBodyBudget(body, false, depth+1, &subBudget, elideInPlace, ex)
						if inner != body {
							changed = true
						}
						out.WriteString("$((")
						out.WriteString(inner)
						out.WriteString("))")
					} else {
						out.WriteString(s[i:endIdx])
					}
					if !inDouble {
						markNonAssignToken()
						prevWasSep = false
					}
					i = endIdx
					continue
				}
			}
			if i+1 < len(s) && s[i+1] == '(' {
				if end, ok, _ := sc.scanCmdSubst(i+2, 1); ok {
					body := s[i+2 : end-1]
					if depth < maxExecRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "<>") {
						subBudget := len(body)*16 + 1024
						inner := stripExecInlineRedirectionsBudget(body, false, depth+1, &subBudget, false, elideInPlace, ex)
						if inner != body {
							changed = true
						}
						out.WriteString("$(")
						out.WriteString(inner)
						out.WriteByte(')')
					} else {
						out.WriteString(s[i:end])
					}
					if !inDouble {
						markNonAssignToken()
						prevWasSep = false
					}
					i = end
					continue
				}
			}
			if i+1 < len(s) && s[i+1] == '[' {
				if end, ok, _ := sc.scanBracketSubscript(i+2, 1); ok {
					body := s[i+2 : end-1]
					if depth < maxExecRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "$`") && strings.ContainsAny(body, "<>") {
						subBudget := len(body)*16 + 1024
						inner := stripExecArithBodyBudget(body, false, depth+1, &subBudget, elideInPlace, ex)
						if inner != body {
							changed = true
						}
						out.WriteString("$[")
						out.WriteString(inner)
						out.WriteByte(']')
					} else {
						out.WriteString(s[i:end])
					}
					if !inDouble {
						markNonAssignToken()
						prevWasSep = false
					}
					i = end
					continue
				}
			}
			if i+1 < len(s) && s[i+1] == '{' {
				if end, ok, _ := sc.scanParamExp(i+2, 1, inDouble); ok {
					body := s[i+2 : end-1]
					if depth < maxExecRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "$`") && strings.ContainsAny(body, "<>") {
						subBudget := len(body)*16 + 1024
						inner := stripExecArithBodyBudget(body, inDouble, depth+1, &subBudget, elideInPlace, ex)
						if inner != body {
							changed = true
						}
						out.WriteString("${")
						out.WriteString(inner)
						out.WriteByte('}')
					} else {
						out.WriteString(s[i:end])
					}
					if !inDouble {
						markNonAssignToken()
						prevWasSep = false
					}
					i = end
					continue
				}
			}
			if !inDouble {
				if i+1 < len(s) && s[i+1] == '\'' {
					if end, ok, _ := sc.scanANSICQuoted(i + 2); ok {
						out.WriteString(s[i:end])
						markNonAssignToken()
						prevWasSep = false
						i = end
						continue
					}
				} else if i+1 < len(s) && s[i+1] == '"' {
					if end, ok, _ := sc.scanDoubleQuoted(i+2, 1); ok {
						body := s[i+2 : end-1]
						if elideInPlace {
							if depth < maxExecRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "<>") {
								unescapedBody := unescapeExecDoubleQuotedShell(body)
								subBudget := len(unescapedBody)*16 + 1024
								inner := stripExecInlineRedirectionsBudget(unescapedBody, false, depth+1, &subBudget, false, true, ex)
								if inner != unescapedBody {
									changed = true
									out.WriteByte('"')
									out.WriteString(inner)
									out.WriteByte('"')
								} else {
									out.WriteString(s[i:end])
								}
							} else {
								out.WriteString(s[i:end])
							}
						} else if depth < maxExecRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "$`") && strings.ContainsAny(body, "<>") {
							subBudget := len(body)*16 + 1024
							inner := stripExecInlineRedirectionsBudget(body, true, depth+1, &subBudget, false, false, ex)
							if inner != body {
								changed = true
							}
							out.WriteString(`$"`)
							out.WriteString(inner)
							out.WriteByte('"')
						} else {
							out.WriteString(s[i:end])
						}
						markNonAssignToken()
						prevWasSep = false
						i = end
						continue
					}
				}
			}
		case '\'':
			if !inDouble {
				if end, ok, _ := sc.scanSingleQuoted(i + 1); ok {
					body := s[i+1 : end-1]
					if depth < maxExecRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "<>") {
						subBudget := len(body)*16 + 1024
						inner := stripExecInlineRedirectionsBudget(body, false, depth+1, &subBudget, false, elideInPlace, ex)
						if inner != body {
							changed = true
						}
						out.WriteByte('\'')
						out.WriteString(inner)
						out.WriteByte('\'')
					} else {
						out.WriteString(s[i:end])
					}
					markNonAssignToken()
					prevWasSep = false
					i = end
					continue
				}
			}
		case '"':
			if end, ok, _ := sc.scanDoubleQuoted(i+1, 1); ok {
				body := s[i+1 : end-1]
				if elideInPlace {
					if depth < maxExecRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "<>") {
						unescapedBody := unescapeExecDoubleQuotedShell(body)
						subBudget := len(unescapedBody)*16 + 1024
						inner := stripExecInlineRedirectionsBudget(unescapedBody, false, depth+1, &subBudget, false, true, ex)
						if inner != unescapedBody {
							changed = true
							out.WriteByte('"')
							out.WriteString(inner)
							out.WriteByte('"')
						} else {
							out.WriteString(s[i:end])
						}
					} else {
						out.WriteString(s[i:end])
					}
				} else if depth < maxExecRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "$`") && strings.ContainsAny(body, "<>") {
					subBudget := len(body)*16 + 1024
					inner := stripExecInlineRedirectionsBudget(body, true, depth+1, &subBudget, false, false, ex)
					if inner != body {
						changed = true
					}
					out.WriteByte('"')
					out.WriteString(inner)
					out.WriteByte('"')
				} else {
					out.WriteString(s[i:end])
				}
				if !inDouble {
					markNonAssignToken()
					prevWasSep = false
				}
				i = end
				continue
			}
		}
		if !inDouble {
			if prevWasSep && inAssignPos && wordState == execAssignWordIdle {
				if inTimePrefix {
					if matchExecReservedWordAt(s, i, "-p", true) {
						out.WriteString("-p")
						prevWasSep = false
						i += 2
						continue
					}
					if matchExecReservedWordAt(s, i, "--", true) {
						out.WriteString("--")
						inTimePrefix = false
						prevWasSep = false
						i += 2
						continue
					}
					inTimePrefix = false
				}
				if !inDeclBuiltin {
					if kwLen := matchExecDeclBuiltin(s, i); kwLen > 0 {
						out.WriteString(s[i : i+kwLen])
						inDeclBuiltin = true
						inAssignPos = true
						wordState = execAssignWordIdle
						prevWasSep = false
						i += kwLen
						continue
					}
					if matchExecReservedWordAt(s, i, "time", true) {
						out.WriteString("time")
						inAssignPos = true
						inTimePrefix = true
						wordState = execAssignWordIdle
						prevWasSep = false
						i += 4
						continue
					}
					if matchExecReservedWordAt(s, i, "coproc", true) {
						out.WriteString("coproc")
						inAssignPos = true
						wordState = execAssignWordIdle
						prevWasSep = false
						i += 6
						continue
					}
					if kwLen := matchExecCmdIntroducer(s, i); kwLen > 0 {
						out.WriteString(s[i : i+kwLen])
						inAssignPos = true
						wordState = execAssignWordIdle
						prevWasSep = false
						i += kwLen
						continue
					}
				}
			}
			b := s[i]
			if inAssignPos {
				switch wordState {
				case execAssignWordIdle:
					if isExecIdentStart(b) {
						wordState = execAssignWordIdent
					} else {
						wordState = execAssignWordOther
					}
				case execAssignWordIdent:
					if isExecIdentChar(b) {
						// stay execAssignWordIdent
					} else if b == '=' || (b == '+' && i+1 < len(s) && s[i+1] == '=') {
						wordState = execAssignWordAssign
					} else {
						wordState = execAssignWordOther
					}
				}
			}
			inTimePrefix = false
			prevWasSep = false
		}
		out.WriteByte(s[i])
		i++
	}
	if !changed {
		return s
	}
	return out.String()
}

func stripExecInlineRedirections(s string) string {
	return stripExecInlineRedirectionsDepthMode(s, 0, false)
}

func stripExecInlineRedirectionsInPlace(s string) string {
	return stripExecInlineRedirectionsDepthMode(s, 0, true)
}

func stripExecInlineRedirectionsPerLine(s string) string {
	return stripExecInlineRedirectionsPerLineMode(s, false)
}

func stripExecInlineRedirectionsPerLineMode(s string, elideInPlace bool) string {
	lines := strings.Split(s, "\n")
	changed := false
	for i, line := range lines {
		if elided := stripExecInlineRedirectionsDepthMode(line, 0, elideInPlace); elided != line {
			lines[i] = elided
			changed = true
		}
	}
	if !changed {
		return s
	}
	return strings.Join(lines, "\n")
}

// collapseExecQuotedNewlines returns a companion view of s where raw '\n' and '\r' inside
// single quotes ('...'), ANSI-C quotes ($'...'), double quotes ("..." / $"..."),
// parameter expansions (${...}), and arithmetic expansions ($((...)) / $[...]) are
// replaced with ASCII space ' ' — while leaving unquoted newlines, newlines directly inside
// $(...) / `...` command substitutions, and heredoc bodies (<< / <<-) untouched.
func collapseExecQuotedNewlines(s string) string {
	lastNL := strings.LastIndexAny(s, "\n\r")
	if lastNL < 0 || !strings.ContainsAny(s, "'\"$`") {
		return s
	}
	firstOpen := strings.IndexAny(s, "'\"{$`")
	if firstOpen < 0 || lastNL < firstOpen {
		return s
	}
	budget := len(s)*16 + 4096
	sc := newExecRedirScannerWithBudget(s, &budget)
	type execCQCtx uint8
	const (
		execCQNormal execCQCtx = iota
		execCQDouble
		execCQCmdSubst
		execCQParen
		execCQParenEmpty
		execCQCaseHeader
		execCQCaseHeaderWord
		execCQCasePattern
		execCQCaseBody
		execCQParamSubst
		execCQParamSubstDouble
		execCQBacktick
		execCQBacktickDouble
		execCQArithSubst
		execCQArithCmd
		execCQArithBracket
		execCQAssignBracket
	)
	type execCQFrame struct {
		ctx             execCQCtx
		heredocBase     int
		arithParenDepth int
		arithBrackDepth int
		outerAssignPos  bool
		outerDecl       bool
		outerWordState  uint8
	}
	isCQArith := func(c execCQCtx) bool {
		return c == execCQArithSubst || c == execCQArithCmd || c == execCQArithBracket || c == execCQAssignBracket
	}
	isCQCmd := func(c execCQCtx) bool {
		return c == execCQNormal || c == execCQCmdSubst || c == execCQParen || c == execCQParenEmpty || c == execCQCaseBody || c == execCQBacktick || c == execCQBacktickDouble
	}
	stack := make([]execCQFrame, 0, 8)
	topCtx := func() execCQCtx {
		if len(stack) == 0 {
			return execCQNormal
		}
		return stack[len(stack)-1].ctx
	}
	setTopCtx := func(c execCQCtx) {
		if len(stack) > 0 {
			stack[len(stack)-1].ctx = c
		}
	}
	pushFrame := func(f execCQFrame) {
		if len(stack) < maxExecRedirScanDepth {
			stack = append(stack, f)
		}
	}
	popFrame := func() (execCQFrame, bool) {
		if len(stack) == 0 {
			return execCQFrame{}, false
		}
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		return f, true
	}
	curHeredocBase := func() int {
		for k := len(stack) - 1; k >= 0; k-- {
			if stack[k].heredocBase >= 0 {
				return stack[k].heredocBase
			}
		}
		return 0
	}
	markCaseHeaderWord := func() {
		if topCtx() == execCQCaseHeader {
			setTopCtx(execCQCaseHeaderWord)
		}
	}
	markNonEmptyParen := func() {
		if topCtx() == execCQParenEmpty {
			setTopCtx(execCQParen)
		}
	}

	var out strings.Builder
	out.Grow(len(s))
	changed := false
	var pendingHeredocs []execHeredocSpec
	atCmdStart := true
	prefixMode := execPrefixNone
	inAssignPos := true
	inDeclBuiltin := false
	wordState := execAssignWordIdle
	prevWasSep := true
	resetAssignCmdStart := func() {
		inAssignPos = true
		inDeclBuiltin = false
		wordState = execAssignWordIdle
	}
	markNonAssign := func() {
		if wordState != execAssignWordAssign {
			wordState = execAssignWordOther
		}
	}

	for i := 0; i < len(s); {
		top := topCtx()
		if top == execCQDouble || top == execCQParamSubstDouble {
			switch s[i] {
			case '\\':
				if i+2 < len(s) && s[i+1] == '\r' && s[i+2] == '\n' {
					out.WriteString(s[i : i+3])
					i += 3
					continue
				}
				if i+1 < len(s) && s[i+1] == '\n' {
					out.WriteString(s[i : i+2])
					i += 2
					continue
				}
				if i+1 < len(s) {
					out.WriteString(s[i : i+2])
					i += 2
					continue
				}
			case '$':
				if i+1 < len(s) {
					if s[i+1] == '$' {
						out.WriteString("$$")
						i += 2
						continue
					}
					if s[i+1] == '(' {
						if i+2 < len(s) && s[i+2] == '(' {
							if _, ok, _ := sc.scanArithSubst(i+3, 1); ok {
								out.WriteString("$((")
								pushFrame(execCQFrame{
									ctx:            execCQArithSubst,
									heredocBase:    -1,
									outerAssignPos: inAssignPos,
									outerDecl:      inDeclBuiltin,
									outerWordState: wordState,
								})
								prevWasSep = true
								i += 3
								continue
							}
						}
						out.WriteString("$(")
						pushFrame(execCQFrame{
							ctx:            execCQCmdSubst,
							heredocBase:    len(pendingHeredocs),
							outerAssignPos: inAssignPos,
							outerDecl:      inDeclBuiltin,
							outerWordState: wordState,
						})
						atCmdStart = true
						prefixMode = execPrefixNone
						resetAssignCmdStart()
						prevWasSep = true
						i += 2
						continue
					}
					if s[i+1] == '[' {
						if _, ok, _ := sc.scanBracketSubscript(i+2, 1); ok {
							out.WriteString("$[")
							pushFrame(execCQFrame{
								ctx:            execCQArithBracket,
								heredocBase:    -1,
								outerAssignPos: inAssignPos,
								outerDecl:      inDeclBuiltin,
								outerWordState: wordState,
							})
							prevWasSep = true
							i += 2
							continue
						}
					}
					if s[i+1] == '{' {
						out.WriteString("${")
						pushFrame(execCQFrame{ctx: execCQParamSubstDouble, heredocBase: -1})
						i += 2
						continue
					}
				}
			case '`':
				out.WriteByte('`')
				pushFrame(execCQFrame{
					ctx:            execCQBacktickDouble,
					heredocBase:    len(pendingHeredocs),
					outerAssignPos: inAssignPos,
					outerDecl:      inDeclBuiltin,
					outerWordState: wordState,
				})
				atCmdStart = true
				prefixMode = execPrefixNone
				resetAssignCmdStart()
				prevWasSep = true
				i++
				continue
			case '"':
				out.WriteByte('"')
				if top == execCQDouble {
					if popped, ok := popFrame(); ok {
						inAssignPos = popped.outerAssignPos
						inDeclBuiltin = popped.outerDecl
						wordState = popped.outerWordState
					}
					atCmdStart = false
					prefixMode = execPrefixNone
					prevWasSep = false
				} else if _, ok, _ := sc.scanDoubleQuoted(i+1, 1); ok {
					pushFrame(execCQFrame{
						ctx:            execCQDouble,
						heredocBase:    -1,
						outerAssignPos: inAssignPos,
						outerDecl:      inDeclBuiltin,
						outerWordState: wordState,
					})
				}
				i++
				continue
			case '}':
				if top == execCQParamSubstDouble {
					out.WriteByte('}')
					popFrame()
					i++
					continue
				}
			case '\n', '\r':
				out.WriteByte(' ')
				changed = true
				i++
				continue
			}
			out.WriteByte(s[i])
			i++
			continue
		}

		switch s[i] {
		case ' ', '\t', '\r':
			if s[i] == '\r' && (top == execCQParamSubst || top == execCQArithSubst || top == execCQArithBracket) {
				out.WriteByte(' ')
				changed = true
				i++
				continue
			}
			if isCQCmd(top) {
				switch prefixMode {
				case execPrefixFunctionWord:
					prefixMode = execPrefixNone
					atCmdStart = true
					resetAssignCmdStart()
				case execPrefixCoprocName:
					prefixMode = execPrefixCoprocAfterName
					atCmdStart = false
					inAssignPos = false
					inDeclBuiltin = false
					wordState = execAssignWordIdle
				default:
					if (wordState == execAssignWordIdent || wordState == execAssignWordOther) && !inDeclBuiltin {
						inAssignPos = false
					}
					wordState = execAssignWordIdle
				}
			}
			prevWasSep = true
			out.WriteByte(s[i])
			i++
			continue
		case ';':
			prefixMode = execPrefixNone
			if top == execCQCaseBody {
				if i+2 < len(s) && s[i+1] == ';' && s[i+2] == '&' {
					out.WriteString(";;&")
					setTopCtx(execCQCasePattern)
					atCmdStart = true
					inAssignPos = false
					inDeclBuiltin = false
					wordState = execAssignWordIdle
					prevWasSep = true
					i += 3
					continue
				}
				if i+1 < len(s) && (s[i+1] == ';' || s[i+1] == '&') {
					out.WriteString(s[i : i+2])
					setTopCtx(execCQCasePattern)
					atCmdStart = true
					inAssignPos = false
					inDeclBuiltin = false
					wordState = execAssignWordIdle
					prevWasSep = true
					i += 2
					continue
				}
			}
			if isCQCmd(top) {
				atCmdStart = true
				resetAssignCmdStart()
			}
			prevWasSep = true
			out.WriteByte(';')
			i++
			continue
		case '|', '&':
			prefixMode = execPrefixNone
			if top == execCQCasePattern {
				atCmdStart = false
				inAssignPos = false
				inDeclBuiltin = false
				wordState = execAssignWordIdle
			} else if isCQCmd(top) {
				atCmdStart = true
				resetAssignCmdStart()
			}
			prevWasSep = true
			out.WriteByte(s[i])
			i++
			continue
		case '\\':
			if i+2 < len(s) && s[i+1] == '\r' && s[i+2] == '\n' {
				out.WriteString(s[i : i+3])
				i += 3
				continue
			}
			if i+1 < len(s) && s[i+1] == '\n' {
				out.WriteString(s[i : i+2])
				i += 2
				continue
			}
			if i+1 < len(s) {
				out.WriteString(s[i : i+2])
				markCaseHeaderWord()
				markNonEmptyParen()
				atCmdStart = false
				prefixMode = execPrefixNone
				if isCQCmd(top) {
					markNonAssign()
				}
				prevWasSep = false
				i += 2
				continue
			}
		case '#':
			prefixMode = execPrefixNone
			if top != execCQParamSubst && !isCQArith(top) && prevWasSep {
				j := i + 1
				for j < len(s) && s[j] != '\n' {
					j++
				}
				out.WriteString(s[i:j])
				prevWasSep = true
				i = j
				continue
			}
		case '`':
			out.WriteByte('`')
			if top == execCQBacktick || top == execCQBacktickDouble {
				if popped, ok := popFrame(); ok {
					if popped.heredocBase >= 0 && popped.heredocBase < len(pendingHeredocs) {
						pendingHeredocs = pendingHeredocs[:popped.heredocBase]
					}
					inAssignPos = popped.outerAssignPos
					inDeclBuiltin = popped.outerDecl
					wordState = popped.outerWordState
				}
				atCmdStart = false
				prefixMode = execPrefixNone
				prevWasSep = false
			} else {
				markCaseHeaderWord()
				markNonEmptyParen()
				if isCQCmd(top) {
					markNonAssign()
				}
				pushFrame(execCQFrame{
					ctx:            execCQBacktick,
					heredocBase:    len(pendingHeredocs),
					outerAssignPos: inAssignPos,
					outerDecl:      inDeclBuiltin,
					outerWordState: wordState,
				})
				atCmdStart = true
				prefixMode = execPrefixNone
				resetAssignCmdStart()
				prevWasSep = true
			}
			i++
			continue
		case '\'':
			markCaseHeaderWord()
			markNonEmptyParen()
			atCmdStart = false
			prefixMode = execPrefixNone
			if isCQCmd(top) {
				markNonAssign()
			}
			prevWasSep = false
			if end, ok, _ := sc.scanSingleQuoted(i + 1); ok {
				out.WriteByte('\'')
				for k := i + 1; k < end-1; k++ {
					if s[k] == '\n' || s[k] == '\r' {
						out.WriteByte(' ')
						changed = true
					} else {
						out.WriteByte(s[k])
					}
				}
				out.WriteByte('\'')
				i = end
				continue
			}
			out.WriteByte('\'')
			i++
			continue
		case '"':
			out.WriteByte('"')
			markCaseHeaderWord()
			markNonEmptyParen()
			atCmdStart = false
			prefixMode = execPrefixNone
			if isCQCmd(top) {
				markNonAssign()
			}
			prevWasSep = false
			if _, ok, _ := sc.scanDoubleQuoted(i+1, 1); ok {
				pushFrame(execCQFrame{
					ctx:            execCQDouble,
					heredocBase:    -1,
					outerAssignPos: inAssignPos,
					outerDecl:      inDeclBuiltin,
					outerWordState: wordState,
				})
			}
			i++
			continue
		case '$':
			markCaseHeaderWord()
			markNonEmptyParen()
			atCmdStart = false
			prefixMode = execPrefixNone
			if isCQCmd(top) {
				markNonAssign()
			}
			if i+1 < len(s) {
				switch s[i+1] {
				case '$':
					out.WriteString("$$")
					prevWasSep = false
					i += 2
					continue
				case '\'':
					prevWasSep = false
					if end, ok, _ := sc.scanANSICQuoted(i + 2); ok {
						out.WriteString("$'")
						for k := i + 2; k < end-1; {
							if s[k] == '\\' && k+1 < end-1 {
								if s[k+1] == '\n' || s[k+1] == '\r' {
									out.WriteByte('\\')
									out.WriteByte(' ')
									changed = true
									k += 2
									continue
								}
								out.WriteString(s[k : k+2])
								k += 2
								continue
							}
							if s[k] == '\n' || s[k] == '\r' {
								out.WriteByte(' ')
								changed = true
								k++
								continue
							}
							out.WriteByte(s[k])
							k++
						}
						out.WriteByte('\'')
						i = end
						continue
					}
					out.WriteString("$'")
					i += 2
					continue
				case '"':
					out.WriteString(`$"`)
					prevWasSep = false
					if _, ok, _ := sc.scanDoubleQuoted(i+2, 1); ok {
						pushFrame(execCQFrame{
							ctx:            execCQDouble,
							heredocBase:    -1,
							outerAssignPos: inAssignPos,
							outerDecl:      inDeclBuiltin,
							outerWordState: wordState,
						})
					}
					i += 2
					continue
				case '(':
					if i+2 < len(s) && s[i+2] == '(' {
						if _, ok, _ := sc.scanArithSubst(i+3, 1); ok {
							out.WriteString("$((")
							pushFrame(execCQFrame{
								ctx:            execCQArithSubst,
								heredocBase:    -1,
								outerAssignPos: inAssignPos,
								outerDecl:      inDeclBuiltin,
								outerWordState: wordState,
							})
							prevWasSep = true
							i += 3
							continue
						}
					}
					out.WriteString("$(")
					pushFrame(execCQFrame{
						ctx:            execCQCmdSubst,
						heredocBase:    len(pendingHeredocs),
						outerAssignPos: inAssignPos,
						outerDecl:      inDeclBuiltin,
						outerWordState: wordState,
					})
					atCmdStart = true
					prefixMode = execPrefixNone
					resetAssignCmdStart()
					prevWasSep = true
					i += 2
					continue
				case '[':
					if _, ok, _ := sc.scanBracketSubscript(i+2, 1); ok {
						out.WriteString("$[")
						pushFrame(execCQFrame{
							ctx:            execCQArithBracket,
							heredocBase:    -1,
							outerAssignPos: inAssignPos,
							outerDecl:      inDeclBuiltin,
							outerWordState: wordState,
						})
						prevWasSep = true
						i += 2
						continue
					}
				case '{':
					out.WriteString("${")
					pushFrame(execCQFrame{
						ctx:            execCQParamSubst,
						heredocBase:    -1,
						outerAssignPos: inAssignPos,
						outerDecl:      inDeclBuiltin,
						outerWordState: wordState,
					})
					prevWasSep = false
					i += 2
					continue
				}
			}
			prevWasSep = false
			out.WriteByte('$')
			i++
			continue
		case '(':
			wasPrefixFor := (prefixMode == execPrefixFor)
			prefixMode = execPrefixNone
			if top == execCQArithSubst || top == execCQArithCmd {
				stack[len(stack)-1].arithParenDepth++
				out.WriteByte('(')
				prevWasSep = true
				i++
				continue
			}
			if top == execCQArithBracket || top == execCQAssignBracket {
				out.WriteByte('(')
				prevWasSep = true
				i++
				continue
			}
			if isCQCmd(top) && i+1 < len(s) && s[i+1] == '(' {
				isFor := wasPrefixFor || precededByExecForKeyword(s, i)
				if isFor || atCmdStart || prevWasSep || i == 0 || isExecRedirPrefixDelim(s[i-1]) {
					if endIdx, ok, _ := sc.scanArithDoubleParen(i, isFor, 1); ok {
						markNonEmptyParen()
						body := s[i+2 : endIdx-2]
						if !strings.ContainsAny(body, "'\"$") || !strings.ContainsAny(body, "\n\r") {
							out.WriteString(s[i:endIdx])
							atCmdStart = false
							inAssignPos = false
							inDeclBuiltin = false
							wordState = execAssignWordIdle
							prevWasSep = true
							i = endIdx
							continue
						}
						out.WriteString("((")
						pushFrame(execCQFrame{
							ctx:            execCQArithCmd,
							heredocBase:    -1,
							outerAssignPos: false,
							outerDecl:      false,
							outerWordState: execAssignWordIdle,
						})
						atCmdStart = false
						prevWasSep = true
						i += 2
						continue
					}
				}
			}
			if top == execCQCasePattern {
				if atCmdStart {
					out.WriteByte('(')
					atCmdStart = false
					inAssignPos = false
					inDeclBuiltin = false
					wordState = execAssignWordIdle
					prevWasSep = true
					i++
					continue
				}
				out.WriteByte('(')
				pushFrame(execCQFrame{ctx: execCQParen, heredocBase: -1})
				atCmdStart = true
				resetAssignCmdStart()
				prevWasSep = true
				i++
				continue
			}
			out.WriteByte('(')
			if isCQCmd(top) {
				markNonEmptyParen()
				pushFrame(execCQFrame{ctx: execCQParenEmpty, heredocBase: -1})
				atCmdStart = true
				resetAssignCmdStart()
			}
			prevWasSep = true
			i++
			continue
		case ')':
			prefixMode = execPrefixNone
			if top == execCQArithSubst || top == execCQArithCmd {
				if stack[len(stack)-1].arithParenDepth > 0 {
					stack[len(stack)-1].arithParenDepth--
					out.WriteByte(')')
					prevWasSep = false
					i++
					continue
				}
				if i+1 < len(s) && s[i+1] == ')' {
					popped, _ := popFrame()
					out.WriteString("))")
					inAssignPos = popped.outerAssignPos
					inDeclBuiltin = popped.outerDecl
					wordState = popped.outerWordState
					atCmdStart = false
					prevWasSep = (popped.ctx == execCQArithCmd)
					i += 2
					continue
				}
			}
			if top == execCQArithBracket || top == execCQAssignBracket {
				out.WriteByte(')')
				prevWasSep = false
				i++
				continue
			}
			out.WriteByte(')')
			if top == execCQCasePattern {
				setTopCtx(execCQCaseBody)
				atCmdStart = true
				resetAssignCmdStart()
				prevWasSep = true
			} else if top == execCQParenEmpty {
				popFrame()
				atCmdStart = true
				resetAssignCmdStart()
				prevWasSep = true
			} else if top == execCQParen {
				popFrame()
				atCmdStart = false
				inAssignPos = false
				inDeclBuiltin = false
				wordState = execAssignWordIdle
				prevWasSep = true
			} else if top == execCQCmdSubst {
				if popped, ok := popFrame(); ok {
					if popped.heredocBase >= 0 && popped.heredocBase < len(pendingHeredocs) {
						pendingHeredocs = pendingHeredocs[:popped.heredocBase]
					}
					inAssignPos = popped.outerAssignPos
					inDeclBuiltin = popped.outerDecl
					wordState = popped.outerWordState
				}
				atCmdStart = false
				prevWasSep = false
			} else {
				atCmdStart = false
				resetAssignCmdStart()
				prevWasSep = true
			}
			i++
			continue
		case '}':
			out.WriteByte('}')
			if top == execCQParamSubst {
				if popped, ok := popFrame(); ok {
					inAssignPos = popped.outerAssignPos
					inDeclBuiltin = popped.outerDecl
					wordState = popped.outerWordState
				}
			} else {
				markCaseHeaderWord()
				markNonEmptyParen()
			}
			atCmdStart = false
			prefixMode = execPrefixNone
			prevWasSep = false
			i++
			continue
		case '[':
			if top == execCQArithBracket || top == execCQAssignBracket {
				stack[len(stack)-1].arithBrackDepth++
				out.WriteByte('[')
				prevWasSep = false
				i++
				continue
			}
			if isCQCmd(top) && inAssignPos && wordState == execAssignWordIdent && !prevWasSep && isExecAssignArraySubscriptPrefix(s, i) {
				if end, ok, _ := sc.scanBracketSubscriptEx(i+1, 1, true); ok && hasExecAssignAfterBracket(s, end) {
					markNonEmptyParen()
					atCmdStart = false
					prefixMode = execPrefixNone
					body := s[i+1 : end-1]
					if !strings.ContainsAny(body, "'\"$") || !strings.ContainsAny(body, "\n\r") {
						out.WriteString(s[i:end])
						wordState = execAssignWordAssign
						prevWasSep = false
						i = end
						continue
					}
					out.WriteByte('[')
					pushFrame(execCQFrame{
						ctx:            execCQAssignBracket,
						heredocBase:    -1,
						outerAssignPos: inAssignPos,
						outerDecl:      inDeclBuiltin,
						outerWordState: execAssignWordAssign,
					})
					prevWasSep = true
					i++
					continue
				}
			}
		case ']':
			if top == execCQArithBracket || top == execCQAssignBracket {
				if stack[len(stack)-1].arithBrackDepth > 0 {
					stack[len(stack)-1].arithBrackDepth--
					out.WriteByte(']')
					prevWasSep = false
					i++
					continue
				}
				if popped, ok := popFrame(); ok {
					inAssignPos = popped.outerAssignPos
					inDeclBuiltin = popped.outerDecl
					wordState = popped.outerWordState
				}
				atCmdStart = false
				prefixMode = execPrefixNone
				out.WriteByte(']')
				prevWasSep = false
				i++
				continue
			}
		case '<', '>':
			if !isCQArith(top) && top != execCQParamSubst && i+1 < len(s) && s[i+1] == '(' {
				markCaseHeaderWord()
				markNonEmptyParen()
				if isCQCmd(top) {
					markNonAssign()
				}
				out.WriteString(s[i : i+2])
				pushFrame(execCQFrame{
					ctx:            execCQCmdSubst,
					heredocBase:    len(pendingHeredocs),
					outerAssignPos: inAssignPos,
					outerDecl:      inDeclBuiltin,
					outerWordState: wordState,
				})
				atCmdStart = true
				prefixMode = execPrefixNone
				resetAssignCmdStart()
				prevWasSep = true
				i += 2
				continue
			}
			if s[i] == '<' && (isCQCmd(top) || top == execCQCaseHeader || top == execCQCaseHeaderWord) && i+1 < len(s) && s[i+1] == '<' {
				markCaseHeaderWord()
				markNonEmptyParen()
				atCmdStart = false
				prefixMode = execPrefixNone
				if i+2 < len(s) && s[i+2] == '<' {
					out.WriteString("<<<")
					markNonAssign()
					prevWasSep = false
					i += 3
					continue
				}
				opLen := 2
				if i+2 < len(s) && s[i+2] == '-' {
					opLen = 3
				}
				w := i + opLen
				for w < len(s) {
					if s[w] == ' ' || s[w] == '\t' {
						w++
						continue
					}
					if s[w] == '\\' && w+1 < len(s) && s[w+1] == '\n' {
						w += 2
						continue
					}
					if s[w] == '\\' && w+2 < len(s) && s[w+1] == '\r' && s[w+2] == '\n' {
						w += 3
						continue
					}
					break
				}
				if wordEnd, ok := sc.scanShellWord(w, 0); ok {
					if len(pendingHeredocs) < maxExecPendingHeredocs {
						pendingHeredocs = append(pendingHeredocs, execHeredocSpec{
							delim:     unquoteExecHeredocDelim(s[w:wordEnd]),
							stripTabs: opLen == 3,
						})
					}
					out.WriteString(s[i:wordEnd])
					markNonAssign()
					prevWasSep = false
					i = wordEnd
					continue
				}
			}
		case '\n':
			if top == execCQParamSubst || top == execCQArithSubst || top == execCQArithBracket {
				out.WriteByte(' ')
				changed = true
				i++
				continue
			}
			out.WriteByte('\n')
			i++
			prefixMode = execPrefixNone
			if top != execCQCasePattern && !isCQArith(top) {
				atCmdStart = true
				resetAssignCmdStart()
			} else {
				inAssignPos = false
				inDeclBuiltin = false
				wordState = execAssignWordIdle
			}
			prevWasSep = true
			if !isCQArith(top) {
				hdBase := curHeredocBase()
				if len(pendingHeredocs) > hdBase {
					for idx := hdBase; idx < len(pendingHeredocs) && i < len(s) && !sc.budgetExceeded(); idx++ {
						if _, endPos, found := findExecHeredocClose(&sc, i, pendingHeredocs[idx]); found {
							out.WriteString(s[i:endPos])
							i = endPos
						} else if top == execCQNormal {
							out.WriteString(s[i:])
							i = len(s)
							break
						}
					}
					pendingHeredocs = pendingHeredocs[:hdBase]
				}
			}
			continue
		}
		if prevWasSep && top != execCQParamSubst && !isCQArith(top) {
			if top == execCQCaseHeaderWord && matchExecReservedWordAt(s, i, "in", false) {
				out.WriteString("in")
				setTopCtx(execCQCasePattern)
				atCmdStart = true
				prefixMode = execPrefixNone
				inAssignPos = false
				inDeclBuiltin = false
				wordState = execAssignWordIdle
				prevWasSep = false
				i += 2
				continue
			}
			if isCQCmd(top) && prefixMode == execPrefixTime {
				if matchExecReservedWordAt(s, i, "-p", true) {
					markNonEmptyParen()
					out.WriteString("-p")
					atCmdStart = true
					prefixMode = execPrefixTime
					resetAssignCmdStart()
					prevWasSep = false
					i += 2
					continue
				}
				if matchExecReservedWordAt(s, i, "--", true) {
					markNonEmptyParen()
					out.WriteString("--")
					atCmdStart = true
					prefixMode = execPrefixNone
					resetAssignCmdStart()
					prevWasSep = false
					i += 2
					continue
				}
				prefixMode = execPrefixNone
			}
			if isCQCmd(top) && prefixMode == execPrefixCoprocAfterName {
				if matchExecReservedWordAt(s, i, "case", true) {
					markNonEmptyParen()
					out.WriteString("case")
					pushFrame(execCQFrame{ctx: execCQCaseHeader, heredocBase: -1})
					atCmdStart = false
					prefixMode = execPrefixNone
					inAssignPos = false
					inDeclBuiltin = false
					wordState = execAssignWordIdle
					prevWasSep = false
					i += 4
					continue
				}
				if matchExecReservedWordAt(s, i, "for", true) {
					markNonEmptyParen()
					out.WriteString("for")
					atCmdStart = false
					prefixMode = execPrefixFor
					inAssignPos = false
					inDeclBuiltin = false
					wordState = execAssignWordIdle
					prevWasSep = false
					i += 3
					continue
				}
				if kwLen := matchExecCmdIntroducer(s, i); kwLen > 0 {
					markNonEmptyParen()
					out.WriteString(s[i : i+kwLen])
					atCmdStart = true
					prefixMode = execPrefixNone
					resetAssignCmdStart()
					prevWasSep = false
					i += kwLen
					continue
				}
				prefixMode = execPrefixNone
			}
			if atCmdStart {
				if (top == execCQCasePattern || top == execCQCaseBody) && matchExecReservedWordAt(s, i, "esac", false) {
					out.WriteString("esac")
					popFrame()
					atCmdStart = false
					prefixMode = execPrefixNone
					inAssignPos = false
					inDeclBuiltin = false
					wordState = execAssignWordIdle
					prevWasSep = false
					i += 4
					continue
				}
				if isCQCmd(top) {
					if matchExecReservedWordAt(s, i, "case", true) {
						markNonEmptyParen()
						out.WriteString("case")
						pushFrame(execCQFrame{ctx: execCQCaseHeader, heredocBase: -1})
						atCmdStart = false
						prefixMode = execPrefixNone
						inAssignPos = false
						inDeclBuiltin = false
						wordState = execAssignWordIdle
						prevWasSep = false
						i += 4
						continue
					}
					if matchExecReservedWordAt(s, i, "for", true) {
						markNonEmptyParen()
						out.WriteString("for")
						atCmdStart = false
						prefixMode = execPrefixFor
						inAssignPos = false
						inDeclBuiltin = false
						wordState = execAssignWordIdle
						prevWasSep = false
						i += 3
						continue
					}
					if matchExecReservedWordAt(s, i, "function", true) {
						markNonEmptyParen()
						out.WriteString("function")
						atCmdStart = false
						prefixMode = execPrefixFunctionName
						inAssignPos = false
						inDeclBuiltin = false
						wordState = execAssignWordIdle
						prevWasSep = false
						i += 8
						continue
					}
					if matchExecReservedWordAt(s, i, "time", true) {
						markNonEmptyParen()
						out.WriteString("time")
						atCmdStart = true
						prefixMode = execPrefixTime
						resetAssignCmdStart()
						prevWasSep = false
						i += 4
						continue
					}
					if matchExecReservedWordAt(s, i, "coproc", true) {
						markNonEmptyParen()
						out.WriteString("coproc")
						atCmdStart = true
						prefixMode = execPrefixCoprocStart
						resetAssignCmdStart()
						prevWasSep = false
						i += 6
						continue
					}
					if kwLen := matchExecCmdIntroducer(s, i); kwLen > 0 {
						markNonEmptyParen()
						out.WriteString(s[i : i+kwLen])
						atCmdStart = true
						prefixMode = execPrefixNone
						resetAssignCmdStart()
						prevWasSep = false
						i += kwLen
						continue
					}
				}
			}
			if isCQCmd(top) && inAssignPos && !inDeclBuiltin && wordState == execAssignWordIdle {
				if kwLen := matchExecDeclBuiltin(s, i); kwLen > 0 {
					markNonEmptyParen()
					out.WriteString(s[i : i+kwLen])
					atCmdStart = false
					prefixMode = execPrefixNone
					inAssignPos = true
					inDeclBuiltin = true
					wordState = execAssignWordIdle
					prevWasSep = false
					i += kwLen
					continue
				}
			}
		}
		markCaseHeaderWord()
		markNonEmptyParen()
		b := s[i]
		if top == execCQCasePattern {
			prefixMode = execPrefixNone
			atCmdStart = false
			inAssignPos = false
			inDeclBuiltin = false
			wordState = execAssignWordIdle
		} else if isCQCmd(top) {
			switch prefixMode {
			case execPrefixFunctionName:
				if !isExecShellWordSep(b) {
					prefixMode = execPrefixFunctionWord
				} else {
					prefixMode = execPrefixNone
				}
				atCmdStart = false
			case execPrefixFunctionWord:
				if isExecShellWordSep(b) {
					prefixMode = execPrefixNone
				}
				atCmdStart = false
			case execPrefixCoprocStart:
				if isExecIdentStart(b) {
					prefixMode = execPrefixCoprocName
				} else {
					prefixMode = execPrefixNone
				}
				atCmdStart = false
			case execPrefixCoprocName:
				if !isExecIdentChar(b) {
					prefixMode = execPrefixNone
				}
				atCmdStart = false
			default:
				prefixMode = execPrefixNone
				atCmdStart = false
			}
			if inAssignPos {
				switch wordState {
				case execAssignWordIdle:
					if isExecIdentStart(b) {
						wordState = execAssignWordIdent
					} else {
						wordState = execAssignWordOther
					}
				case execAssignWordIdent:
					if isExecIdentChar(b) {
						// stay execAssignWordIdent
					} else if b == '=' || (b == '+' && i+1 < len(s) && s[i+1] == '=') {
						wordState = execAssignWordAssign
					} else {
						wordState = execAssignWordOther
					}
				}
			}
		}
		prevWasSep = false
		out.WriteByte(b)
		i++
	}
	if !changed {
		return s
	}
	return out.String()
}

func hasExecShellArgMaskMetachar(body string) bool {
	return strings.ContainsAny(body, ";|&()`\n\r") || strings.Contains(body, "$[")
}

func isExecShellArgEscapedMetachar(b byte) bool {
	switch b {
	case ';', '|', '&', '(', ')', '`':
		return true
	default:
		return false
	}
}

// maskExecShellArgMetachars returns a companion view of s where shell metacharacters
// trapped inside argument tokens (quoted strings containing metacharacters or substitutions,
// command/arithmetic/process substitutions, parameter expansions with metacharacters, and
// backslash-escaped metacharacters) are replaced with a neutral placeholder '_' so
// transfer-exec argument scanning is not prematurely terminated. Always evaluate the unmasked view FIRST.
func maskExecShellArgMetachars(s string) string {
	if !strings.ContainsAny(s, "'\"\\$`") && !strings.Contains(s, "<(") && !strings.Contains(s, ">(") {
		return s
	}
	budget := len(s)*16 + 4096
	sc := newExecRedirScannerWithBudget(s, &budget)
	var out strings.Builder
	out.Grow(len(s))
	changed := false
	var pendingHeredocs []execHeredocSpec
	inAssignPos := true
	inDeclBuiltin := false
	inTimePrefix := false
	wordState := execAssignWordIdle
	prevWasSep := true
	markNonAssign := func() {
		if wordState != execAssignWordAssign {
			wordState = execAssignWordOther
		}
		inTimePrefix = false
	}
	resetCmdStart := func() {
		inAssignPos = true
		inDeclBuiltin = false
		inTimePrefix = false
		wordState = execAssignWordIdle
	}

	for i := 0; i < len(s); {
		if sc.step(1) {
			out.WriteString(s[i:])
			break
		}
		switch s[i] {
		case ' ', '\t', '\r':
			if (wordState == execAssignWordIdent || wordState == execAssignWordOther) && !inDeclBuiltin {
				inAssignPos = false
			}
			wordState = execAssignWordIdle
			prevWasSep = true
			out.WriteByte(s[i])
			i++
			continue
		case '\n':
			out.WriteByte('\n')
			i++
			resetCmdStart()
			prevWasSep = true
			if len(pendingHeredocs) > 0 {
				for idx := 0; idx < len(pendingHeredocs) && i < len(s) && !sc.budgetExceeded(); idx++ {
					if _, endPos, found := findExecHeredocClose(&sc, i, pendingHeredocs[idx]); found {
						out.WriteString(s[i:endPos])
						i = endPos
					} else {
						out.WriteString(s[i:])
						i = len(s)
						break
					}
				}
				pendingHeredocs = pendingHeredocs[:0]
			}
			continue
		case ';', '|', '&':
			resetCmdStart()
			prevWasSep = true
			out.WriteByte(s[i])
			i++
			continue
		case '\\':
			if i+2 < len(s) && s[i+1] == '\r' && s[i+2] == '\n' {
				out.WriteString(s[i : i+3])
				i += 3
				continue
			}
			if i+1 < len(s) && s[i+1] == '\n' {
				out.WriteString(s[i : i+2])
				i += 2
				continue
			}
			if i+1 < len(s) {
				if isExecShellArgEscapedMetachar(s[i+1]) {
					out.WriteByte('_')
					changed = true
				} else {
					out.WriteString(s[i : i+2])
				}
				markNonAssign()
				prevWasSep = false
				i += 2
				continue
			}
		case '#':
			if prevWasSep {
				j := i + 1
				for j < len(s) && s[j] != '\n' {
					j++
				}
				out.WriteString(s[i:j])
				prevWasSep = true
				i = j
				continue
			}
		case '\'':
			markNonAssign()
			prevWasSep = false
			if end, ok, _ := sc.scanSingleQuoted(i + 1); ok {
				body := s[i+1 : end-1]
				if hasExecShellArgMaskMetachar(body) {
					out.WriteByte('_')
					changed = true
				} else {
					out.WriteString(s[i:end])
				}
				i = end
				continue
			}
			out.WriteByte('\'')
			i++
			continue
		case '"':
			markNonAssign()
			prevWasSep = false
			if end, ok, _ := sc.scanDoubleQuoted(i+1, 1); ok {
				body := s[i+1 : end-1]
				if hasExecShellArgMaskMetachar(body) {
					out.WriteByte('_')
					changed = true
				} else {
					out.WriteString(s[i:end])
				}
				i = end
				continue
			}
			out.WriteByte('"')
			i++
			continue
		case '`':
			markNonAssign()
			prevWasSep = false
			if end, ok, _ := sc.scanBacktick(i + 1); ok {
				out.WriteByte('_')
				changed = true
				i = end
				continue
			}
			out.WriteByte('`')
			i++
			continue
		case '$':
			markNonAssign()
			if i+1 < len(s) {
				switch s[i+1] {
				case '$':
					out.WriteString("$$")
					prevWasSep = false
					i += 2
					continue
				case '\'':
					prevWasSep = false
					if end, ok, _ := sc.scanANSICQuoted(i + 2); ok {
						body := s[i+2 : end-1]
						if hasExecShellArgMaskMetachar(body) {
							out.WriteByte('_')
							changed = true
						} else {
							out.WriteString(s[i:end])
						}
						i = end
						continue
					}
					out.WriteString("$'")
					i += 2
					continue
				case '"':
					prevWasSep = false
					if end, ok, _ := sc.scanDoubleQuoted(i+2, 1); ok {
						body := s[i+2 : end-1]
						if hasExecShellArgMaskMetachar(body) {
							out.WriteByte('_')
							changed = true
						} else {
							out.WriteString(s[i:end])
						}
						i = end
						continue
					}
					out.WriteString(`$"`)
					i += 2
					continue
				case '(':
					prevWasSep = false
					if i+2 < len(s) && s[i+2] == '(' {
						if end, ok, _ := sc.scanArithSubst(i+3, 1); ok {
							out.WriteByte('_')
							changed = true
							i = end
							continue
						}
					}
					if end, ok, _ := sc.scanCmdSubst(i+2, 1); ok {
						out.WriteByte('_')
						changed = true
						i = end
						continue
					}
					out.WriteString("$(")
					i += 2
					continue
				case '[':
					prevWasSep = false
					if end, ok, _ := sc.scanBracketSubscript(i+2, 1); ok {
						out.WriteByte('_')
						changed = true
						i = end
						continue
					}
				case '{':
					prevWasSep = false
					if end, ok, _ := sc.scanParamExp(i+2, 1, false); ok {
						body := s[i+2 : end-1]
						if hasExecShellArgMaskMetachar(body) {
							out.WriteByte('_')
							changed = true
						} else {
							out.WriteString(s[i:end])
						}
						i = end
						continue
					}
				}
			}
			prevWasSep = false
			out.WriteByte('$')
			i++
			continue
		case '(':
			if i+1 < len(s) && s[i+1] == '(' {
				isFor := precededByExecForKeyword(s, i)
				if isFor || prevWasSep || i == 0 || isExecRedirPrefixDelim(s[i-1]) {
					if endIdx, ok, _ := sc.scanArithDoubleParen(i, isFor, 1); ok {
						out.WriteString(s[i:endIdx])
						inAssignPos = false
						inDeclBuiltin = false
						inTimePrefix = false
						wordState = execAssignWordIdle
						prevWasSep = true
						i = endIdx
						continue
					}
				}
			}
			resetCmdStart()
			prevWasSep = true
			out.WriteByte('(')
			i++
			continue
		case ')':
			resetCmdStart()
			prevWasSep = true
			out.WriteByte(')')
			i++
			continue
		case '[':
			if inAssignPos && wordState == execAssignWordIdent && !prevWasSep && isExecAssignArraySubscriptPrefix(s, i) {
				if end, ok, _ := sc.scanBracketSubscriptEx(i+1, 1, true); ok && hasExecAssignAfterBracket(s, end) {
					out.WriteString(s[i:end])
					wordState = execAssignWordAssign
					inTimePrefix = false
					prevWasSep = false
					i = end
					continue
				}
			}
		case '<', '>':
			if i+1 < len(s) && s[i+1] == '(' {
				markNonAssign()
				prevWasSep = false
				if end, ok, _ := sc.scanCmdSubst(i+2, 1); ok {
					out.WriteByte('_')
					changed = true
					i = end
					continue
				}
				out.WriteString(s[i : i+2])
				i += 2
				continue
			}
			if s[i] == '<' && i+1 < len(s) && s[i+1] == '<' {
				if i+2 < len(s) && s[i+2] == '<' {
					out.WriteString("<<<")
					markNonAssign()
					prevWasSep = false
					i += 3
					continue
				}
				opLen := 2
				if i+2 < len(s) && s[i+2] == '-' {
					opLen = 3
				}
				w := i + opLen
				for w < len(s) {
					if s[w] == ' ' || s[w] == '\t' {
						w++
						continue
					}
					if s[w] == '\\' && w+1 < len(s) && s[w+1] == '\n' {
						w += 2
						continue
					}
					if s[w] == '\\' && w+2 < len(s) && s[w+1] == '\r' && s[w+2] == '\n' {
						w += 3
						continue
					}
					break
				}
				if wordEnd, ok := sc.scanShellWord(w, 0); ok {
					if len(pendingHeredocs) < maxExecPendingHeredocs {
						pendingHeredocs = append(pendingHeredocs, execHeredocSpec{
							delim:     unquoteExecHeredocDelim(s[w:wordEnd]),
							stripTabs: opLen == 3,
						})
					}
					out.WriteString(s[i:wordEnd])
					markNonAssign()
					prevWasSep = false
					i = wordEnd
					continue
				}
			}
		}
		if prevWasSep && inAssignPos && wordState == execAssignWordIdle {
			if inTimePrefix {
				if matchExecReservedWordAt(s, i, "-p", true) {
					out.WriteString("-p")
					prevWasSep = false
					i += 2
					continue
				}
				if matchExecReservedWordAt(s, i, "--", true) {
					out.WriteString("--")
					inTimePrefix = false
					prevWasSep = false
					i += 2
					continue
				}
				inTimePrefix = false
			}
			if !inDeclBuiltin {
				if kwLen := matchExecDeclBuiltin(s, i); kwLen > 0 {
					out.WriteString(s[i : i+kwLen])
					inDeclBuiltin = true
					inAssignPos = true
					wordState = execAssignWordIdle
					prevWasSep = false
					i += kwLen
					continue
				}
				if matchExecReservedWordAt(s, i, "time", true) {
					out.WriteString("time")
					inAssignPos = true
					inTimePrefix = true
					wordState = execAssignWordIdle
					prevWasSep = false
					i += 4
					continue
				}
				if matchExecReservedWordAt(s, i, "coproc", true) {
					out.WriteString("coproc")
					inAssignPos = true
					wordState = execAssignWordIdle
					prevWasSep = false
					i += 6
					continue
				}
				if kwLen := matchExecCmdIntroducer(s, i); kwLen > 0 {
					out.WriteString(s[i : i+kwLen])
					inAssignPos = true
					wordState = execAssignWordIdle
					prevWasSep = false
					i += kwLen
					continue
				}
			}
		}
		b := s[i]
		if inAssignPos {
			switch wordState {
			case execAssignWordIdle:
				if isExecIdentStart(b) {
					wordState = execAssignWordIdent
				} else {
					wordState = execAssignWordOther
				}
			case execAssignWordIdent:
				if isExecIdentChar(b) {
					// stay execAssignWordIdent
				} else if b == '=' || (b == '+' && i+1 < len(s) && s[i+1] == '=') {
					wordState = execAssignWordAssign
				} else {
					wordState = execAssignWordOther
				}
			}
		}
		inTimePrefix = false
		prevWasSep = false
		out.WriteByte(b)
		i++
	}
	if !changed {
		return s
	}
	return out.String()
}

const maxExecParamUnwrapDepth = 16

func parseExecParamDefaultBody(body string) (string, bool) {
	if len(body) < 2 {
		return "", false
	}
	p := 0
	skipLineCont := func() {
		for p < len(body) && body[p] == '\\' {
			if p+1 < len(body) && body[p+1] == '\n' {
				p += 2
				continue
			}
			if p+2 < len(body) && body[p+1] == '\r' && body[p+2] == '\n' {
				p += 3
				continue
			}
			break
		}
	}
	skipLineCont()
	if p >= len(body) {
		return "", false
	}
	switch {
	case isExecIdentStart(body[p]):
		p++
		for p < len(body) {
			skipLineCont()
			if p < len(body) && isExecIdentChar(body[p]) {
				p++
				continue
			}
			break
		}
		skipLineCont()
		if p < len(body) && body[p] == '[' {
			subBudget := len(body)*16 + 256
			subSc := newExecRedirScannerWithBudget(body, &subBudget)
			next, ok, _ := subSc.scanBracketSubscript(p+1, 1)
			if !ok {
				return "", false
			}
			p = next
		}
	case body[p] >= '0' && body[p] <= '9':
		p++
		for p < len(body) {
			skipLineCont()
			if p < len(body) && body[p] >= '0' && body[p] <= '9' {
				p++
				continue
			}
			break
		}
	case body[p] == '@' || body[p] == '*' || body[p] == '#' || body[p] == '?' || body[p] == '!' || body[p] == '-' || body[p] == '$':
		p++
	default:
		return "", false
	}
	skipLineCont()
	if p >= len(body) {
		return "", false
	}
	if body[p] == ':' {
		p++
		skipLineCont()
		if p >= len(body) {
			return "", false
		}
	}
	switch body[p] {
	case '-', '=', '+':
		return body[p+1:], true
	default:
		return "", false
	}
}

// unwrapExecParamDefaultExpansions returns a companion copy of s where POSIX/Bash
// `${param:?[-=+]word}` parameter expansions are replaced with their (recursively unwrapped)
// fallback/alternate `word`, while respecting single quotes, `$'...'`, escapes, `$$`,
// `#` comments (gated on separator position), and `<<`/`<<-` heredoc bodies.
func unwrapExecParamDefaultExpansions(s string) string {
	if !strings.Contains(s, "${") {
		return s
	}
	budget := len(s)*32 + 4096
	return unwrapExecParamDefaultExpansionsBudget(s, false, 0, &budget)
}

func unwrapExecParamDefaultExpansionsBudget(s string, inDouble bool, depth int, budget *int) string {
	if depth >= maxExecParamUnwrapDepth || *budget < 0 || !strings.Contains(s, "${") {
		return s
	}
	sc := newExecRedirScannerWithBudget(s, budget)
	var out strings.Builder
	out.Grow(len(s))
	changed := false
	var pendingHeredocs []execHeredocSpec
	inAssignPos := !inDouble
	inDeclBuiltin := false
	inTimePrefix := false
	wordState := execAssignWordIdle
	prevWasSep := true
	markNonAssign := func() {
		if wordState != execAssignWordAssign {
			wordState = execAssignWordOther
		}
		inTimePrefix = false
	}
	for i := 0; i < len(s); {
		if sc.step(1) {
			out.WriteString(s[i:])
			break
		}
		switch s[i] {
		case ' ', '\t', '\r':
			if !inDouble {
				if (wordState == execAssignWordIdent || wordState == execAssignWordOther) && !inDeclBuiltin {
					inAssignPos = false
				}
				wordState = execAssignWordIdle
				prevWasSep = true
			}
			out.WriteByte(s[i])
			i++
			continue
		case '\n':
			out.WriteByte('\n')
			i++
			if !inDouble {
				inAssignPos = true
				inDeclBuiltin = false
				inTimePrefix = false
				wordState = execAssignWordIdle
				prevWasSep = true
				if len(pendingHeredocs) > 0 {
					for len(pendingHeredocs) > 0 && i < len(s) && !sc.budgetExceeded() {
						spec := pendingHeredocs[0]
						pendingHeredocs = pendingHeredocs[1:]
						if _, endPos, found := findExecHeredocClose(&sc, i, spec); found {
							out.WriteString(s[i:endPos])
							i = endPos
						} else {
							out.WriteString(s[i:])
							i = len(s)
							break
						}
					}
					pendingHeredocs = pendingHeredocs[:0]
				}
			}
			continue
		case ';', '|', '&':
			if !inDouble {
				inAssignPos = true
				inDeclBuiltin = false
				inTimePrefix = false
				wordState = execAssignWordIdle
				prevWasSep = true
			}
			out.WriteByte(s[i])
			i++
			continue
		case '\\':
			if i+2 < len(s) && s[i+1] == '\r' && s[i+2] == '\n' {
				out.WriteString(s[i : i+3])
				i += 3
				continue
			}
			if i+1 < len(s) {
				if s[i+1] == '\n' {
					out.WriteString(s[i : i+2])
					i += 2
					continue
				}
				if !inDouble || s[i+1] == '"' || s[i+1] == '\\' || s[i+1] == '$' || s[i+1] == '`' {
					out.WriteString(s[i : i+2])
					if !inDouble {
						markNonAssign()
						prevWasSep = false
					}
					i += 2
					continue
				}
			}
		case '#':
			if !inDouble && prevWasSep {
				j := i + 1
				for j < len(s) && s[j] != '\n' {
					j++
				}
				out.WriteString(s[i:j])
				prevWasSep = true
				i = j
				continue
			}
		case '\'':
			if !inDouble {
				if end, ok, _ := sc.scanSingleQuoted(i + 1); ok {
					out.WriteString(s[i:end])
					markNonAssign()
					prevWasSep = false
					i = end
					continue
				}
			}
		case '"':
			if end, ok, _ := sc.scanDoubleQuoted(i+1, 1); ok {
				body := s[i+1 : end-1]
				inner := unwrapExecParamDefaultExpansionsBudget(body, true, depth+1, budget)
				if inner != body {
					changed = true
				}
				out.WriteByte('"')
				out.WriteString(inner)
				out.WriteByte('"')
				if !inDouble {
					markNonAssign()
					prevWasSep = false
				}
				i = end
				continue
			}
		case '`':
			if end, ok, _ := sc.scanBacktick(i + 1); ok {
				body := s[i+1 : end-1]
				inner := unwrapExecParamDefaultExpansionsBudget(body, false, depth+1, budget)
				if inner != body {
					changed = true
				}
				out.WriteByte('`')
				out.WriteString(inner)
				out.WriteByte('`')
				if !inDouble {
					markNonAssign()
					prevWasSep = false
				}
				i = end
				continue
			}
		case '(':
			if !inDouble {
				if i+1 < len(s) && s[i+1] == '(' {
					isFor := precededByExecForKeyword(s, i)
					if isFor || prevWasSep || i == 0 || isExecRedirPrefixDelim(s[i-1]) {
						if endIdx, ok, _ := sc.scanArithDoubleParen(i, isFor, 1); ok {
							body := s[i+2 : endIdx-2]
							inner := unwrapExecParamDefaultExpansionsBudget(body, false, depth+1, budget)
							if inner != body {
								changed = true
							}
							out.WriteString("((")
							out.WriteString(inner)
							out.WriteString("))")
							inAssignPos = false
							inDeclBuiltin = false
							inTimePrefix = false
							wordState = execAssignWordIdle
							prevWasSep = true
							i = endIdx
							continue
						}
					}
				}
				inAssignPos = true
				inDeclBuiltin = false
				inTimePrefix = false
				wordState = execAssignWordIdle
				prevWasSep = true
			}
			out.WriteByte('(')
			i++
			continue
		case ')':
			if !inDouble {
				inAssignPos = true
				inDeclBuiltin = false
				inTimePrefix = false
				wordState = execAssignWordIdle
				prevWasSep = true
			}
			out.WriteByte(')')
			i++
			continue
		case '[':
			if !inDouble && inAssignPos && wordState == execAssignWordIdent && !prevWasSep && isExecAssignArraySubscriptPrefix(s, i) {
				if end, ok, _ := sc.scanBracketSubscriptEx(i+1, 1, true); ok && hasExecAssignAfterBracket(s, end) {
					body := s[i+1 : end-1]
					inner := unwrapExecParamDefaultExpansionsBudget(body, false, depth+1, budget)
					if inner != body {
						changed = true
					}
					out.WriteByte('[')
					out.WriteString(inner)
					out.WriteByte(']')
					wordState = execAssignWordAssign
					inTimePrefix = false
					prevWasSep = false
					i = end
					continue
				}
			}
		case '<', '>':
			if !inDouble {
				if i+1 < len(s) && s[i+1] == '(' {
					if end, ok, _ := sc.scanCmdSubst(i+2, 1); ok {
						body := s[i+2 : end-1]
						inner := unwrapExecParamDefaultExpansionsBudget(body, false, depth+1, budget)
						if inner != body {
							changed = true
						}
						out.WriteByte(s[i])
						out.WriteByte('(')
						out.WriteString(inner)
						out.WriteByte(')')
						markNonAssign()
						prevWasSep = false
						i = end
						continue
					}
				}
				if s[i] == '<' && i+1 < len(s) && s[i+1] == '<' {
					if i+2 < len(s) && s[i+2] == '<' {
						out.WriteString("<<<")
						markNonAssign()
						prevWasSep = false
						i += 3
						continue
					}
					opLen := 2
					if i+2 < len(s) && s[i+2] == '-' {
						opLen = 3
					}
					w := i + opLen
					for w < len(s) {
						if s[w] == ' ' || s[w] == '\t' {
							w++
							continue
						}
						if s[w] == '\\' && w+1 < len(s) && s[w+1] == '\n' {
							w += 2
							continue
						}
						if s[w] == '\\' && w+2 < len(s) && s[w+1] == '\r' && s[w+2] == '\n' {
							w += 3
							continue
						}
						break
					}
					if wordEnd, ok := sc.scanShellWord(w, 0); ok {
						if len(pendingHeredocs) < maxExecPendingHeredocs {
							pendingHeredocs = append(pendingHeredocs, execHeredocSpec{
								delim:     unquoteExecHeredocDelim(s[w:wordEnd]),
								stripTabs: opLen == 3,
							})
						}
						out.WriteString(s[i:wordEnd])
						markNonAssign()
						prevWasSep = false
						i = wordEnd
						continue
					}
				}
			}
		case '$':
			if i+1 < len(s) {
				switch s[i+1] {
				case '$':
					out.WriteString("$$")
					if !inDouble {
						markNonAssign()
						prevWasSep = false
					}
					i += 2
					continue
				case '{':
					if end, ok, _ := sc.scanParamExp(i+2, 1, inDouble); ok {
						body := s[i+2 : end-1]
						if word, matched := parseExecParamDefaultBody(body); matched {
							unwrappedWord := unwrapExecParamDefaultExpansionsBudget(word, inDouble, depth+1, budget)
							out.WriteString(unwrappedWord)
							changed = true
						} else {
							inner := unwrapExecParamDefaultExpansionsBudget(body, inDouble, depth+1, budget)
							if inner != body {
								changed = true
							}
							out.WriteString("${")
							out.WriteString(inner)
							out.WriteByte('}')
						}
						if !inDouble {
							markNonAssign()
							prevWasSep = false
						}
						i = end
						continue
					}
				case '(':
					if i+2 < len(s) && s[i+2] == '(' {
						if endIdx, ok, _ := sc.scanArithSubst(i+3, 1); ok {
							body := s[i+3 : endIdx-2]
							inner := unwrapExecParamDefaultExpansionsBudget(body, false, depth+1, budget)
							if inner != body {
								changed = true
							}
							out.WriteString("$((")
							out.WriteString(inner)
							out.WriteString("))")
							if !inDouble {
								markNonAssign()
								prevWasSep = false
							}
							i = endIdx
							continue
						}
					}
					if end, ok, _ := sc.scanCmdSubst(i+2, 1); ok {
						body := s[i+2 : end-1]
						inner := unwrapExecParamDefaultExpansionsBudget(body, false, depth+1, budget)
						if inner != body {
							changed = true
						}
						out.WriteString("$(")
						out.WriteString(inner)
						out.WriteByte(')')
						if !inDouble {
							markNonAssign()
							prevWasSep = false
						}
						i = end
						continue
					}
				case '[':
					if end, ok, _ := sc.scanBracketSubscript(i+2, 1); ok {
						body := s[i+2 : end-1]
						inner := unwrapExecParamDefaultExpansionsBudget(body, false, depth+1, budget)
						if inner != body {
							changed = true
						}
						out.WriteString("$[")
						out.WriteString(inner)
						out.WriteByte(']')
						if !inDouble {
							markNonAssign()
							prevWasSep = false
						}
						i = end
						continue
					}
				case '\'':
					if !inDouble {
						if end, ok, _ := sc.scanANSICQuoted(i + 2); ok {
							out.WriteString(s[i:end])
							markNonAssign()
							prevWasSep = false
							i = end
							continue
						}
					}
				case '"':
					if !inDouble {
						if end, ok, _ := sc.scanDoubleQuoted(i+2, 1); ok {
							body := s[i+2 : end-1]
							inner := unwrapExecParamDefaultExpansionsBudget(body, true, depth+1, budget)
							if inner != body {
								changed = true
							}
							out.WriteString(`$"`)
							out.WriteString(inner)
							out.WriteByte('"')
							markNonAssign()
							prevWasSep = false
							i = end
							continue
						}
					}
				}
			}
		}
		if !inDouble {
			if prevWasSep && inAssignPos && wordState == execAssignWordIdle {
				if inTimePrefix {
					if matchExecReservedWordAt(s, i, "-p", true) {
						out.WriteString("-p")
						prevWasSep = false
						i += 2
						continue
					}
					if matchExecReservedWordAt(s, i, "--", true) {
						out.WriteString("--")
						inTimePrefix = false
						prevWasSep = false
						i += 2
						continue
					}
					inTimePrefix = false
				}
				if !inDeclBuiltin {
					if kwLen := matchExecDeclBuiltin(s, i); kwLen > 0 {
						out.WriteString(s[i : i+kwLen])
						inDeclBuiltin = true
						inAssignPos = true
						wordState = execAssignWordIdle
						prevWasSep = false
						i += kwLen
						continue
					}
					if matchExecReservedWordAt(s, i, "time", true) {
						out.WriteString("time")
						inAssignPos = true
						inTimePrefix = true
						wordState = execAssignWordIdle
						prevWasSep = false
						i += 4
						continue
					}
					if matchExecReservedWordAt(s, i, "coproc", true) {
						out.WriteString("coproc")
						inAssignPos = true
						wordState = execAssignWordIdle
						prevWasSep = false
						i += 6
						continue
					}
					if kwLen := matchExecCmdIntroducer(s, i); kwLen > 0 {
						out.WriteString(s[i : i+kwLen])
						inAssignPos = true
						wordState = execAssignWordIdle
						prevWasSep = false
						i += kwLen
						continue
					}
				}
			}
			b := s[i]
			if inAssignPos {
				switch wordState {
				case execAssignWordIdle:
					if isExecIdentStart(b) {
						wordState = execAssignWordIdent
					} else {
						wordState = execAssignWordOther
					}
				case execAssignWordIdent:
					if isExecIdentChar(b) {
						// stay execAssignWordIdent
					} else if b == '=' || (b == '+' && i+1 < len(s) && s[i+1] == '=') {
						wordState = execAssignWordAssign
					} else {
						wordState = execAssignWordOther
					}
				}
			}
			inTimePrefix = false
			prevWasSep = false
		}
		out.WriteByte(s[i])
		i++
	}
	if !changed {
		return s
	}
	return out.String()
}

func matchesForbiddenTransferRegex(s string) bool {
	return forbiddenSFTPExecRe.MatchString(s) || forbiddenSCPExecRe.MatchString(s) || forbiddenRsyncExecRe.MatchString(s)
}

func matchesForbiddenTransferExec(s string) bool {
	if matchesForbiddenTransferRegex(s) {
		return true
	}
	checkMasked := func(cand string) bool {
		masked := maskExecShellArgMetachars(cand)
		if masked == cand {
			return false
		}
		if matchesForbiddenTransferRegex(masked) {
			return true
		}
		if stripped := stripExecCommonTricks(masked); stripped != masked && matchesForbiddenTransferRegex(stripped) {
			return true
		}
		return false
	}
	if strings.ContainsAny(s, "<>") {
		checkElided := func(elided string) bool {
			if elided == s {
				return false
			}
			if matchesForbiddenTransferRegex(elided) {
				return true
			}
			if stripped := stripExecCommonTricks(elided); stripped != elided && matchesForbiddenTransferRegex(stripped) {
				return true
			}
			if checkMasked(elided) {
				return true
			}
			return false
		}
		elided := stripExecInlineRedirections(s)
		if checkElided(elided) {
			return true
		}
		elidedIP := stripExecInlineRedirectionsInPlace(s)
		if elidedIP != elided && checkElided(elidedIP) {
			return true
		}
		if strings.ContainsRune(s, '\n') {
			perLine := stripExecInlineRedirectionsPerLine(s)
			if perLine != elided && perLine != elidedIP && checkElided(perLine) {
				return true
			}
			if perLineIP := stripExecInlineRedirectionsPerLineMode(s, true); perLineIP != elidedIP && perLineIP != perLine && checkElided(perLineIP) {
				return true
			}
		}
	}
	if checkMasked(s) {
		return true
	}
	if strings.ContainsAny(s, "<>") {
		if masked := maskExecShellArgMetachars(s); masked != s {
			if elided := stripExecInlineRedirections(masked); elided != masked {
				if matchesForbiddenTransferRegex(elided) {
					return true
				}
				if stripped := stripExecCommonTricks(elided); stripped != elided && matchesForbiddenTransferRegex(stripped) {
					return true
				}
			}
			if elidedIP := stripExecInlineRedirectionsInPlace(masked); elidedIP != masked {
				if matchesForbiddenTransferRegex(elidedIP) {
					return true
				}
				if stripped := stripExecCommonTricks(elidedIP); stripped != elidedIP && matchesForbiddenTransferRegex(stripped) {
					return true
				}
			}
		}
	}
	return false
}

// isPureBinaryTransferExec is a strict, anchored allowlist that returns true ONLY when cmd
// is a single simple binary file-transfer command (`scp` with `-f`/`-t`, `sftp-server` /
// `internal-sftp`, or `rsync` with `--server`) with zero shell metacharacters or control bytes.
// Never reuse the broad blocklist isForbiddenTransferExec for allowlisting holdback bypass.
func isPureBinaryTransferExec(cmd string) bool {
	if cmd == "" {
		return false
	}
	for i := 0; i < len(cmd); i++ {
		b := cmd[i]
		if (b < 0x20 && b != '\t') || b == 0x7f {
			return false
		}
		switch b {
		case ';', '|', '&', '\n', '\r', '#', '`', '$', '(', ')', '<', '>', '{', '}', '~', '!', 0:
			return false
		}
	}
	trimmed := strings.Trim(cmd, " \t")
	if trimmed == "" {
		return false
	}
	fields := strings.FieldsFunc(trimmed, func(r rune) bool {
		return r == ' ' || r == '\t'
	})
	if len(fields) == 0 {
		return false
	}
	prog := fields[0]
	var base string
	switch prog {
	case "scp", "sftp-server", "internal-sftp", "rsync":
		base = prog
	default:
		if !pureAbsExecPathRe.MatchString(prog) {
			return false
		}
		slash := strings.LastIndexByte(prog, '/')
		base = prog[slash+1:]
	}
	switch base {
	case "scp":
		for _, arg := range fields[1:] {
			if arg == "--" {
				break
			}
			if pureSCPFlagRe.MatchString(arg) {
				return true
			}
		}
		return false
	case "sftp-server", "internal-sftp":
		return true
	case "rsync":
		for _, arg := range fields[1:] {
			if arg == "--" {
				break
			}
			if arg == "--server" {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func isForbiddenTransferExec(cmd string) bool {
	if cmd == "" {
		return false
	}
	// Primary parser: bounded mvdan.cc/sh/v3/syntax Bash AST inspector.
	if isForbiddenTransferExecAST(cmd) {
		return true
	}
	// Fail-safe defense-in-depth fallback for malformed syntax or oversized inputs.
	return isForbiddenTransferExecWithUnwrap(cmd, true)
}

func isForbiddenTransferExecWithUnwrap(cmd string, allowUnwrap bool) bool {
	if isForbiddenTransferExecSingleEx(cmd, allowUnwrap) {
		return true
	}
	if collapsed := collapseExecQuotedNewlines(cmd); collapsed != cmd && isForbiddenTransferExecSingleEx(collapsed, allowUnwrap) {
		return true
	}
	if allowUnwrap && strings.Contains(cmd, "${") {
		if unwrapped := unwrapExecParamDefaultExpansions(cmd); unwrapped != cmd && isForbiddenTransferExecWithUnwrap(unwrapped, false) {
			return true
		}
	}
	return false
}

func isForbiddenTransferExecSingle(cmd string) bool {
	return isForbiddenTransferExecSingleEx(cmd, true)
}

func isForbiddenTransferExecSingleEx(cmd string, allowUnwrap bool) bool {
	if isForbiddenTransferExecCoreMode(cmd, true, allowUnwrap) {
		return true
	}
	if strings.ContainsAny(cmd, "<>") {
		elided := stripExecInlineRedirections(cmd)
		if elided != cmd && isForbiddenTransferExecCoreMode(elided, false, allowUnwrap) {
			return true
		}
		elidedIP := stripExecInlineRedirectionsInPlace(cmd)
		if elidedIP != cmd && elidedIP != elided && isForbiddenTransferExecCoreMode(elidedIP, false, allowUnwrap) {
			return true
		}
		if strings.ContainsRune(cmd, '\n') {
			perLine := stripExecInlineRedirectionsPerLine(cmd)
			if perLine != cmd && perLine != elided && perLine != elidedIP && isForbiddenTransferExecCoreMode(perLine, false, allowUnwrap) {
				return true
			}
			if perLineIP := stripExecInlineRedirectionsPerLineMode(cmd, true); perLineIP != cmd && perLineIP != elidedIP && perLineIP != perLine && isForbiddenTransferExecCoreMode(perLineIP, false, allowUnwrap) {
				return true
			}
		}
	}
	return false
}

func isForbiddenTransferExecCore(cmd string) bool {
	return isForbiddenTransferExecCoreMode(cmd, true, true)
}

func isForbiddenTransferExecCoreEx(cmd string, allowCollapse bool) bool {
	return isForbiddenTransferExecCoreMode(cmd, allowCollapse, true)
}

func isForbiddenTransferExecCoreMode(cmd string, allowCollapse bool, allowUnwrap bool) bool {
	if matchesForbiddenTransferExec(cmd) {
		return true
	}
	// View A: unified single-pass context-aware POSIX/Bash lexer view.
	lexedA := lexExecShellViewA(cmd)
	if lexedA != cmd && matchesForbiddenTransferExec(lexedA) {
		return true
	}
	viewA := stripExecCommonTricks(lexedA)
	if viewA != cmd && viewA != lexedA && matchesForbiddenTransferExec(viewA) {
		return true
	}
	if allowCollapse {
		if collapsedA := collapseExecQuotedNewlines(lexedA); collapsedA != lexedA {
			if matchesForbiddenTransferExec(collapsedA) {
				return true
			}
			if stripped := stripExecCommonTricks(collapsedA); stripped != collapsedA && stripped != viewA && matchesForbiddenTransferExec(stripped) {
				return true
			}
		}
	}
	if allowUnwrap && lexedA != cmd && strings.Contains(lexedA, "${") {
		if unwrappedA := unwrapExecParamDefaultExpansions(lexedA); unwrappedA != lexedA && isForbiddenTransferExecWithUnwrap(unwrappedA, false) {
			return true
		}
	}
	// Companion View A pass collapsing decoded ANSI-C $'...' newlines/CRs to spaces.
	if hasExecANSICQuoteCandidate(cmd) {
		if lexedANL := lexExecShellViewACollapseNL(cmd); lexedANL != lexedA {
			if matchesForbiddenTransferExec(lexedANL) {
				return true
			}
			if viewANL := stripExecCommonTricks(lexedANL); viewANL != lexedANL && viewANL != viewA && matchesForbiddenTransferExec(viewANL) {
				return true
			}
			if allowCollapse {
				if collapsedANL := collapseExecQuotedNewlines(lexedANL); collapsedANL != lexedANL {
					if matchesForbiddenTransferExec(collapsedANL) {
						return true
					}
					if stripped := stripExecCommonTricks(collapsedANL); stripped != collapsedANL && stripped != viewA && matchesForbiddenTransferExec(stripped) {
						return true
					}
				}
			}
			if allowUnwrap && strings.Contains(lexedANL, "${") {
				if unwrappedANL := unwrapExecParamDefaultExpansions(lexedANL); unwrappedANL != lexedANL && isForbiddenTransferExecWithUnwrap(unwrappedANL, false) {
					return true
				}
			}
		}
	}
	evalViewBSingle := func(s string, isRaw bool, allowViewA bool) bool {
		checkUnwrapCand := func(cand string) bool {
			if !allowUnwrap || !strings.Contains(cand, "${") {
				return false
			}
			unwrapped := unwrapExecParamDefaultExpansions(cand)
			return unwrapped != cand && isForbiddenTransferExecWithUnwrap(unwrapped, false)
		}
		var lineLexA string
		if allowViewA && (strings.Contains(s, "\\") || strings.Contains(s, "$'") || strings.Contains(s, `$"`) ) {
			lineLexA = lexExecShellViewA(s)
			if lineLexA != lexedA && matchesForbiddenTransferExec(lineLexA) {
				return true
			}
			if lineLexA != lexedA && checkUnwrapCand(lineLexA) {
				return true
			}
			lineViewA := stripExecCommonTricks(lineLexA)
			if lineViewA != viewA && matchesForbiddenTransferExec(lineViewA) {
				return true
			}
		}
		evaluatedPass1 := false
		if !isRaw && strings.Contains(s, "$'") {
			evaluatedPass1 = true
			if matchesForbiddenTransferExec(s) {
				return true
			}
			viewB1 := stripExecCommonTricks(s)
			if viewB1 != viewA && matchesForbiddenTransferExec(viewB1) {
				return true
			}
			if checkUnwrapCand(s) {
				return true
			}
		}
		agg := aggressiveExecDecodeDollarQuotes(s, execDQSkipNone)
		if agg != cmd && (!evaluatedPass1 || agg != s) {
			if matchesForbiddenTransferExec(agg) {
				return true
			}
			viewB := stripExecCommonTricks(agg)
			if viewB != viewA && matchesForbiddenTransferExec(viewB) {
				return true
			}
			if checkUnwrapCand(agg) {
				return true
			}
		}
		var aggSep, aggQuoteSep, aggNum string
		if strings.Contains(s, "$'") {
			aggSep = aggressiveExecDecodeDollarQuotes(s, execDQSkipAllSeps)
			if aggSep != agg && aggSep != cmd && (!evaluatedPass1 || aggSep != s) {
				if matchesForbiddenTransferExec(aggSep) {
					return true
				}
				viewBSep := stripExecCommonTricks(aggSep)
				if viewBSep != viewA && matchesForbiddenTransferExec(viewBSep) {
					return true
				}
			}
			aggQuoteSep = aggressiveExecDecodeDollarQuotes(s, execDQSkipQuoteSeps)
			if aggQuoteSep != agg && aggQuoteSep != aggSep && aggQuoteSep != cmd && (!evaluatedPass1 || aggQuoteSep != s) {
				if matchesForbiddenTransferExec(aggQuoteSep) {
					return true
				}
				viewBQuoteSep := stripExecCommonTricks(aggQuoteSep)
				if viewBQuoteSep != viewA && matchesForbiddenTransferExec(viewBQuoteSep) {
					return true
				}
			}
			aggNum = aggressiveExecDecodeDollarQuotesNumericOnly(s)
			if aggNum != agg && aggNum != aggSep && aggNum != aggQuoteSep && aggNum != cmd && (!evaluatedPass1 || aggNum != s) {
				if matchesForbiddenTransferExec(aggNum) {
					return true
				}
				viewBNum := stripExecCommonTricks(aggNum)
				if viewBNum != viewA && matchesForbiddenTransferExec(viewBNum) {
					return true
				}
			}
		}
		// Companion View B pass collapsing decoded ANSI-C $'...' newlines/CRs to spaces.
		if hasExecANSICQuoteCandidate(s) {
			if allowViewA {
				if lineLexANL := lexExecShellViewACollapseNL(s); lineLexANL != lineLexA && lineLexANL != lexedA {
					if matchesForbiddenTransferExec(lineLexANL) {
						return true
					}
					if lineViewANL := stripExecCommonTricks(lineLexANL); lineViewANL != viewA && lineViewANL != lineLexANL && matchesForbiddenTransferExec(lineViewANL) {
						return true
					}
					if checkUnwrapCand(lineLexANL) {
						return true
					}
				}
			}
			if strings.Contains(s, "$'") {
				checkAggNL := func(cand string) bool {
					if matchesForbiddenTransferExec(cand) {
						return true
					}
					if view := stripExecCommonTricks(cand); view != cand && view != viewA && matchesForbiddenTransferExec(view) {
						return true
					}
					if checkUnwrapCand(cand) {
						return true
					}
					return false
				}
				aggNL := aggressiveExecDecodeDollarQuotesEx(s, execDQSkipNone, true)
				if aggNL != agg && aggNL != cmd && checkAggNL(aggNL) {
					return true
				}
				aggSepNL := aggressiveExecDecodeDollarQuotesEx(s, execDQSkipAllSeps, true)
				if aggSepNL != aggSep && aggSepNL != aggNL && aggSepNL != cmd && checkAggNL(aggSepNL) {
					return true
				}
				aggQuoteSepNL := aggressiveExecDecodeDollarQuotesEx(s, execDQSkipQuoteSeps, true)
				if aggQuoteSepNL != aggQuoteSep && aggQuoteSepNL != aggNL && aggQuoteSepNL != aggSepNL && aggQuoteSepNL != cmd && checkAggNL(aggQuoteSepNL) {
					return true
				}
				aggNumNL := aggressiveExecDecodeDollarQuotesNumericOnlyEx(s, true)
				if aggNumNL != aggNum && aggNumNL != aggNL && aggNumNL != aggSepNL && aggNumNL != aggQuoteSepNL && aggNumNL != cmd && checkAggNL(aggNumNL) {
					return true
				}
			}
		}
		return false
	}
	evalViewB := func(pass1 string, isRaw bool, allowPerLineViewA bool) bool {
		if evalViewBSingle(pass1, isRaw, false) {
			return true
		}
		if strings.ContainsRune(pass1, '\n') {
			for _, line := range strings.Split(pass1, "\n") {
				if line == "" {
					continue
				}
				if strings.Contains(line, "$'") || strings.Contains(line, `$"`) || (allowPerLineViewA && strings.Contains(line, "\\")) {
					if evalViewBSingle(line, false, allowPerLineViewA) {
						return true
					}
				}
			}
		}
		return false
	}

	// View B (Pass 1 + Full + Sep-Safe + QuoteSep-Safe + NumericOnly + Per-Line):
	pass1 := cmd
	if strings.Contains(cmd, "\\") {
		pass1 = aggressiveStripExecLineContinuations(cmd)
	}
	if evalViewB(pass1, pass1 == cmd, true) {
		return true
	}
	// View B companion for backtick-escaped `\\`+`\n` continuations and POSIX backtick unescaping
	// (both inDouble=false and inDouble=true, e.g. `` `s\\\nftp-server` ``, `` `$'\\x73\\x66\\x74\\x70'-server` ``,
	// `` "`$\"sftp-server\"`" ``) when View A is blinded.
	if strings.Contains(cmd, "`") && strings.Contains(cmd, "\\") {
		allPass1 := aggressiveStripAllExecLineContinuations(cmd)
		if allPass1 != pass1 && evalViewB(allPass1, false, false) {
			return true
		}
		evalViewBBacktick := func(seed string, inDouble bool) bool {
			cur := seed
			for iter := 0; iter < maxExecBacktickRecursion; iter++ {
				next := unescapeExecPOSIXBacktick(cur, inDouble)
				if next == cur {
					break
				}
				if evalViewB(next, false, false) {
					return true
				}
				if strings.Contains(next, "\\") {
					if stripped := aggressiveStripExecLineContinuations(next); stripped != next && evalViewB(stripped, false, false) {
						return true
					}
					if strippedAll := aggressiveStripAllExecLineContinuations(next); strippedAll != next && evalViewB(strippedAll, false, false) {
						return true
					}
				}
				cur = next
			}
			return false
		}
		if evalViewBBacktick(cmd, false) {
			return true
		}
		if allPass1 != cmd && evalViewBBacktick(allPass1, false) {
			return true
		}
		if strings.Contains(cmd, "\"") {
			if evalViewBBacktick(cmd, true) {
				return true
			}
			if allPass1 != cmd && evalViewBBacktick(allPass1, true) {
				return true
			}
		}
	}
	return false
}

// BridgeSSHProxy preserves backward compatibility for simple single-callback callers.
func BridgeSSHProxy(
	downstreamConn net.Conn,
	upstreamClient *ssh.Client,
	expectedDownstreamUser string,
	killCh <-chan struct{},
	onInputChunk func([]byte) bool,
	transcriptWriter io.Writer,
) error {
	var factory func() func([]byte) bool
	if onInputChunk != nil {
		var sharedMu sync.Mutex
		safeCb := func(chunk []byte) bool {
			sharedMu.Lock()
			defer sharedMu.Unlock()
			return onInputChunk(chunk)
		}
		factory = func() func([]byte) bool { return safeCb }
	}
	return BridgeSSHProxyWithOptions(downstreamConn, upstreamClient, ProxyOptions{
		ExpectedDownstreamUser:  expectedDownstreamUser,
		KillCh:                  killCh,
		NewChannelInputCallback: factory,
		TranscriptWriter:        transcriptWriter,
	})
}

const (
	channelModeInit  = 0
	channelModeShell = 1
	channelModeExec  = 2
	channelModeSFTP  = 3
)

// BridgeSSHProxyWithOptions bridges a downstream SSH client connection onto an already-authenticated upstream `*ssh.Client`,
// enforcing ExpectedDownstreamUser, optional ExpectedPassword, RFC 4254 §6.5 single-action channel state machine,
// per-channel synchronized IPS state isolation, strict env allowlist, immediate upstream teardown on downstream
// disconnect (zero hang on backgrounded FDs), and stdout+stderr teeing.
func BridgeSSHProxyWithOptions(
	downstreamConn net.Conn,
	upstreamClient *ssh.Client,
	opts ProxyOptions,
) error {
	defer downstreamConn.Close()
	defer upstreamClient.Close()

	var safeTranscript io.Writer
	if opts.TranscriptWriter != nil {
		safeTranscript = &syncTranscriptWriter{w: opts.TranscriptWriter}
	}

	hostSigner := opts.HostSigner
	if hostSigner == nil {
		_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		var serr error
		hostSigner, serr = ssh.NewSignerFromKey(hostPriv)
		if serr != nil {
			return serr
		}
	}

	checkUser := func(c ssh.ConnMetadata) (*ssh.Permissions, error) {
		if opts.ExpectedDownstreamUser != "" && c.User() != opts.ExpectedDownstreamUser {
			return nil, errors.New("unexpected downstream SSH user")
		}
		return &ssh.Permissions{}, nil
	}

	var srvCfg *ssh.ServerConfig
	if opts.ExpectedPassword != "" {
		expectedPassBytes := []byte(opts.ExpectedPassword)
		srvCfg = &ssh.ServerConfig{
			NoClientAuth: false,
			PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
				if _, err := checkUser(c); err != nil {
					return nil, err
				}
				if subtle.ConstantTimeCompare(pass, expectedPassBytes) != 1 {
					return nil, errors.New("invalid downstream SSH password")
				}
				return &ssh.Permissions{}, nil
			},
		}
	} else {
		srvCfg = &ssh.ServerConfig{
			NoClientAuth: true,
			NoClientAuthCallback: func(c ssh.ConnMetadata) (*ssh.Permissions, error) {
				return checkUser(c)
			},
			PasswordCallback: func(c ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) {
				return checkUser(c)
			},
			PublicKeyCallback: func(c ssh.ConnMetadata, _ ssh.PublicKey) (*ssh.Permissions, error) {
				return checkUser(c)
			},
		}
	}
	srvCfg.AddHostKey(hostSigner)

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-opts.KillCh:
			_ = downstreamConn.Close()
			_ = upstreamClient.Close()
		case <-done:
		}
	}()

	sConn, chans, reqs, err := ssh.NewServerConn(downstreamConn, srvCfg)
	if err != nil {
		return err
	}
	defer sConn.Close()

	// Reject global requests such as `tcpip-forward` (remote port forwarding) fail-closed!
	go func() {
		for req := range reqs {
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}()

	var wg sync.WaitGroup
	for newChan := range chans {
		chType := newChan.ChannelType()
		if chType == "direct-tcpip" && opts.AllowLoopbackForward {
			var fwd struct {
				DestAddr string
				DestPort uint32
				OrigAddr string
				OrigPort uint32
			}
			// Reject "localhost" (DNS/hosts-mutable) and allow ONLY literal 127.0.0.1 / ::1 with valid TCP port.
			if ssh.Unmarshal(newChan.ExtraData(), &fwd) != nil ||
				(fwd.DestAddr != "127.0.0.1" && fwd.DestAddr != "::1") ||
				fwd.DestPort == 0 || fwd.DestPort > 65535 {
				_ = newChan.Reject(ssh.Prohibited, "TimedGate policy permits literal loopback (127.0.0.1 / ::1) forwarding only")
				continue
			}
			// Canonically re-marshal fwd to strip any trailing smuggled bytes in ExtraData.
			canonPayload := ssh.Marshal(fwd)
			upFwd, upFwdReqs, ferr := upstreamClient.OpenChannel("direct-tcpip", canonPayload)
			if ferr != nil {
				_ = newChan.Reject(ssh.ConnectionFailed, ferr.Error())
				continue
			}
			downFwd, downFwdReqs, aerr := newChan.Accept()
			if aerr != nil {
				_ = upFwd.Close()
				continue
			}
			if safeTranscript != nil {
				_, _ = fmt.Fprintf(safeTranscript, "[direct-tcpip -> %s:%d]\n", fwd.DestAddr, fwd.DestPort)
			}
			go ssh.DiscardRequests(upFwdReqs)
			go ssh.DiscardRequests(downFwdReqs)
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer downFwd.Close()
				defer upFwd.Close()
				doneFwd := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(upFwd, downFwd); _ = upFwd.CloseWrite(); doneFwd <- struct{}{} }()
				go func() { _, _ = io.Copy(downFwd, upFwd); _ = downFwd.CloseWrite(); doneFwd <- struct{}{} }()
				<-doneFwd
				<-doneFwd
			}()
			continue
		}
		if chType != "session" {
			_ = newChan.Reject(ssh.Prohibited, "TimedGate zero-trust policy permits interactive session channels only (port/agent forwarding disabled)")
			continue
		}
		upChan, upReqs, err := upstreamClient.OpenChannel("session", newChan.ExtraData())
		if err != nil {
			_ = newChan.Reject(ssh.ConnectionFailed, err.Error())
			continue
		}
		downChan, downReqs, err := newChan.Accept()
		if err != nil {
			_ = upChan.Close()
			continue
		}

		wg.Add(1)
		go func(dc ssh.Channel, dr <-chan *ssh.Request, uc ssh.Channel, ur <-chan *ssh.Request) {
			defer wg.Done()
			defer dc.Close()
			defer uc.Close()

			var sftpMode atomic.Bool
			var sftpPending atomic.Bool
			var binaryTransferExec atomic.Bool
			var ptyRequested atomic.Bool
			var channelMode atomic.Int32
			modeReady := make(chan struct{})
			var modeReadyOnce sync.Once
			signalModeReady := func() { modeReadyOnce.Do(func() { close(modeReady) }) }
			var replyMu sync.Mutex
			var ptyInspectIn func([]byte) bool
			var nonPtyInspectIn func([]byte) bool
			var inspectMu sync.Mutex
			callInspect := func(chunk []byte) bool {
				inspectMu.Lock()
				defer inspectMu.Unlock()
				var cb func([]byte) bool
				if ptyRequested.Load() || opts.NewNonPTYChannelInputCallback == nil {
					if ptyInspectIn == nil && opts.NewChannelInputCallback != nil {
						ptyInspectIn = opts.NewChannelInputCallback()
					}
					cb = ptyInspectIn
				} else {
					if nonPtyInspectIn == nil {
						nonPtyInspectIn = opts.NewNonPTYChannelInputCallback()
					}
					cb = nonPtyInspectIn
				}
				if cb == nil {
					return true
				}
				return cb(chunk)
			}

			drDone := make(chan struct{})
			go func() {
				defer func() {
					if channelMode.Load() == channelModeInit {
						_ = uc.Close()
					}
					close(drDone)
				}()
				for r := range dr {
					switch r.Type {
					case "pty-req":
						if channelMode.Load() != channelModeInit {
							if r.WantReply {
								_ = r.Reply(false, nil)
							}
							continue
						}
						ok, err := uc.SendRequest(r.Type, true, r.Payload)
						if err == nil && ok {
							ptyRequested.Store(true)
						}
						if r.WantReply {
							_ = r.Reply(err == nil && ok, nil)
						}
					case "window-change", "signal":
						ok, err := uc.SendRequest(r.Type, r.WantReply, r.Payload)
						if r.WantReply {
							_ = r.Reply(err == nil && ok, nil)
						}
					case "env":
						var envMsg struct {
							Name  string
							Value string
						}
						if ssh.Unmarshal(r.Payload, &envMsg) != nil || !allowedSSHEnvVars[envMsg.Name] {
							if r.WantReply {
								_ = r.Reply(false, nil)
							}
							continue
						}
						ok, err := uc.SendRequest(r.Type, r.WantReply, r.Payload)
						if r.WantReply {
							_ = r.Reply(err == nil && ok, nil)
						}
					case "shell":
						// RFC 4254 §6.5: at most one of shell/exec/subsystem per session channel.
						if channelMode.Load() != channelModeInit {
							if r.WantReply {
								_ = r.Reply(false, nil)
							}
							continue
						}
						replyMu.Lock()
						ok, err := uc.SendRequest(r.Type, true, r.Payload)
						if err == nil && ok {
							channelMode.Store(channelModeShell)
							signalModeReady()
						}
						if r.WantReply {
							_ = r.Reply(err == nil && ok, nil)
						}
						replyMu.Unlock()
					case "exec":
						if channelMode.Load() != channelModeInit {
							if r.WantReply {
								_ = r.Reply(false, nil)
							}
							continue
						}
						var execMsg struct {
							Command string
						}
						if ssh.Unmarshal(r.Payload, &execMsg) != nil || strings.ContainsRune(execMsg.Command, 0) {
							if r.WantReply {
								_ = r.Reply(false, nil)
							}
							continue
						}
						cmdStr := execMsg.Command
						isTransferCmd := isForbiddenTransferExec(cmdStr)
						if !opts.AllowSFTP && isTransferCmd {
							_, _ = dc.Stderr().Write([]byte("TimedGate policy: file transfer via scp/sftp-server/rsync requires file transfer to be enabled on this grant.\r\n"))
							if r.WantReply {
								_ = r.Reply(false, nil)
							}
							continue
						}
						if cmdStr != "" {
							if safeTranscript != nil {
								_, _ = fmt.Fprintf(safeTranscript, "$ %s\n", cmdStr)
							}
							var allowed bool
							if opts.ExecCommandCallback != nil {
								allowed = opts.ExecCommandCallback(cmdStr)
							} else {
								// Legacy fallback when ExecCommandCallback is not configured:
								// append double newline so a trailing backslash (e.g. `rm -rf /\`) cannot hold
								// the line open as a shell continuation and bypass committed IPS inspection.
								allowed = callInspect([]byte(cmdStr + "\n\n"))
							}
							if !allowed {
								if r.WantReply {
									_ = r.Reply(false, nil)
								}
								_ = dc.Close()
								_ = uc.Close()
								return
							}
						}
						replyMu.Lock()
						ok, err := uc.SendRequest(r.Type, true, r.Payload)
						if err == nil && ok {
							binaryTransferExec.Store(opts.AllowSFTP && isPureBinaryTransferExec(cmdStr))
							channelMode.Store(channelModeExec)
							signalModeReady()
						}
						if r.WantReply {
							_ = r.Reply(err == nil && ok, nil)
						}
						replyMu.Unlock()
					case "subsystem":
						if channelMode.Load() != channelModeInit {
							if r.WantReply {
								_ = r.Reply(false, nil)
							}
							continue
						}
						var subMsg struct {
							Subsystem string
						}
						if ssh.Unmarshal(r.Payload, &subMsg) == nil && subMsg.Subsystem == "sftp" {
							if opts.AllowSFTP {
								// Suppress stdout transcript capture during the SFTP handshake (before any shell/exec
								// has started) so an immediate upstream SFTP banner cannot race into the transcript,
								// while keeping stdin inspection active (`sftpMode` stays false) until upstream accepts!
								replyMu.Lock()
								sftpPending.Store(true)
								ok, err := uc.SendRequest(r.Type, true, r.Payload)
								if err == nil && ok {
									sftpMode.Store(true)
									channelMode.Store(channelModeSFTP)
									signalModeReady()
									if safeTranscript != nil {
										_, _ = fmt.Fprintf(safeTranscript, "[subsystem: sftp enabled by bidirectional policy]\n")
									}
									if r.WantReply {
										_ = r.Reply(true, nil)
									}
								} else {
									sftpPending.Store(false)
									if r.WantReply {
										_ = r.Reply(false, nil)
									}
								}
								replyMu.Unlock()
								continue
							}
							_, _ = dc.Stderr().Write([]byte("TimedGate policy: SFTP/scp requires clipboard_policy=\"bidirectional\" on this target and access policy.\r\n"))
						}
						if r.WantReply {
							_ = r.Reply(false, nil)
						}
					default:
						if r.WantReply {
							_ = r.Reply(false, nil)
						}
					}
				}
			}()

			var upDone sync.WaitGroup
			upDone.Add(3)

			go func() {
				defer upDone.Done()
				for r := range ur {
					ok, err := dc.SendRequest(r.Type, r.WantReply, r.Payload)
					if r.WantReply {
						_ = r.Reply(err == nil && ok, nil)
					}
				}
			}()

			go func() {
				defer upDone.Done()
				var dst io.Writer = dc
				if safeTranscript != nil {
					dst = io.MultiWriter(dc, writerFunc(func(p []byte) (int, error) {
						if sftpMode.Load() || sftpPending.Load() {
							return len(p), nil
						}
						return safeTranscript.Write(p)
					}))
				}
				_, _ = io.Copy(dst, uc)
				_ = dc.CloseWrite()
			}()

			go func() {
				defer upDone.Done()
				var dst io.Writer = dc.Stderr()
				if safeTranscript != nil {
					dst = io.MultiWriter(dc.Stderr(), safeTranscript)
				}
				_, _ = io.Copy(dst, uc.Stderr())
			}()

			stdinDone := make(chan struct{})
			go func() {
				defer close(stdinDone)
				select {
				case <-modeReady:
				case <-drDone:
					return
				}
				const maxNonPTYHoldback = 16 * 1024
				hasInputInspect := opts.NewNonPTYChannelInputCallback != nil || opts.NewChannelInputCallback != nil
				useNonPTYHoldback := hasInputInspect && !sftpMode.Load() && !ptyRequested.Load() && !binaryTransferExec.Load()
				var pendingTail []byte
				buf := make([]byte, 4096)
				for {
					n, rerr := dc.Read(buf)
					if useNonPTYHoldback {
						if n > 0 {
							pendingTail = append(pendingTail, buf[:n]...)
							if splitIdx := lastNonContNewline(pendingTail); splitIdx >= 0 {
								toSend := append([]byte(nil), pendingTail[:splitIdx+1]...)
								rem := copy(pendingTail, pendingTail[splitIdx+1:])
								pendingTail = pendingTail[:rem]
								if !callInspect(toSend) {
									_ = dc.Close()
									_ = uc.Close()
									return
								}
								if _, werr := uc.Write(toSend); werr != nil {
									break
								}
							}
							for len(pendingTail) > maxNonPTYHoldback {
								// Flush oldest excess while keeping the trailing 8 KiB held back so
								// trailing uncommitted commands without a final newline are caught before write.
								// Snap flushLen backward to a shell whitespace/separator boundary inside [1, maxFlush]
								// so tokens like `rm -rf /` or `/aaaa...` are never truncated mid-token.
								keep := maxNonPTYHoldback / 2
								maxFlush := len(pendingTail) - keep
								flushLen := maxFlush
								if flushLen < len(pendingTail) && !isNonPTYBoundary(pendingTail[flushLen]) {
									snapped := 0
									for k := maxFlush; k >= 1; k-- {
										if isNonPTYBoundary(pendingTail[k-1]) {
											snapped = k
											break
										}
									}
									if snapped > 0 {
										flushLen = snapped
									}
								}
								flushSlice := append([]byte(nil), pendingTail[:flushLen]...)
								rem := copy(pendingTail, pendingTail[flushLen:])
								pendingTail = pendingTail[:rem]
								// Side-effect-free committed check on flushSlice before writing to upstream.
								committedOK := true
								if opts.NewNonPTYChannelInputCallback != nil {
									if tmpInspect := opts.NewNonPTYChannelInputCallback(); tmpInspect != nil {
										probe := make([]byte, 0, len(flushSlice)+2)
										probe = append(probe, flushSlice...)
										probe = append(probe, '\n', '\n')
										committedOK = tmpInspect(probe)
									}
								} else if opts.NewChannelInputCallback != nil {
									if tmpInspect := opts.NewChannelInputCallback(); tmpInspect != nil {
										probe := make([]byte, 0, len(flushSlice)+2)
										probe = append(probe, flushSlice...)
										probe = append(probe, '\n', '\n')
										committedOK = tmpInspect(probe)
									}
								}
								if committedOK && opts.ExecCommandCallback != nil {
									committedOK = opts.ExecCommandCallback(string(flushSlice))
								}
								if !committedOK || !callInspect(flushSlice) {
									_ = dc.Close()
									_ = uc.Close()
									return
								}
								if _, werr := uc.Write(flushSlice); werr != nil {
									return
								}
							}
						}
						if rerr != nil {
							if len(pendingTail) > 0 {
								flushed := make([]byte, 0, len(pendingTail)+2)
								flushed = append(flushed, pendingTail...)
								flushed = append(flushed, '\n', '\n')
								if !callInspect(flushed) {
									_ = dc.Close()
									_ = uc.Close()
									return
								}
								if _, werr := uc.Write(pendingTail); werr != nil {
									break
								}
								pendingTail = pendingTail[:0]
							} else {
								if !callInspect([]byte("\n\n")) {
									_ = dc.Close()
									_ = uc.Close()
									return
								}
							}
							_ = uc.CloseWrite()
							break
						}
						continue
					}
					if n > 0 {
						chunk := buf[:n]
						if !sftpMode.Load() {
							if !callInspect(chunk) {
								_ = dc.Close()
								_ = uc.Close()
								return
							}
						}
						if _, werr := uc.Write(chunk); werr != nil {
							break
						}
					}
					if rerr != nil {
						_ = uc.CloseWrite()
						break
					}
				}
			}()

			upDone.Wait()
			// Wait for any in-flight shell/exec/subsystem reply to be written to dc before closing dc.
			replyMu.Lock()
			replyMu.Unlock()
			_ = dc.Close()
			_ = uc.Close()
			<-stdinDone
			<-drDone
		}(downChan, downReqs, upChan, upReqs)
	}
	// CRITICAL [C-P1-3]: Close upstreamClient immediately when downstream `chans` closes (BEFORE wg.Wait())
	// so backgrounded remote FDs cannot stall session teardown or leak concurrency slots!
	_ = upstreamClient.Close()
	wg.Wait()
	return nil
}

// isNonPTYBoundary reports whether b is a shell whitespace or command separator
// boundary safe for splitting an overflowing non-PTY stdin holdback buffer.
func isNonPTYBoundary(b byte) bool {
	switch b {
	case ' ', '\t', ';', '|', '&', '\n', '\r':
		return true
	default:
		return false
	}
}

// lastNonContNewline returns the index of the last '\n' in b that is not preceded by an
// odd number of backslashes (ignoring a single '\r' immediately before '\n'), or -1 if none.
func lastNonContNewline(b []byte) int {
	for i := len(b) - 1; i >= 0; i-- {
		if b[i] != '\n' {
			continue
		}
		j := i - 1
		if j >= 0 && b[j] == '\r' {
			j--
		}
		bs := 0
		for j >= 0 && b[j] == '\\' {
			bs++
			j--
		}
		if bs%2 == 0 {
			return i
		}
	}
	return -1
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
