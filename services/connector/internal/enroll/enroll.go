package enroll

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/timedgate/timedgate/pkg/grant"
)

const (
	bundleFileName = "bundle.json"
	maxPKIFileSize = 256 * 1024
)

// Manager handles first-boot tg_boot_* CSR enrollment, reboot-proof atomic cert persistence,
// and zero-downtime 30-day mTLS cert auto-rotation.
type Manager struct {
	HTTPClient        *http.Client
	NowFunc           func() time.Time
	StateDir          string // Optional writable directory (e.g. /var/lib/timedgate-certs) so container reboots survive without re-using tg_boot_*
	ReplicaSlot       string // Optional stable pod/replica identifier (e.g. StatefulSet pod name timedgate-connector-0) for stateless K8s HA join
	AllowInsecureHTTP bool   // Optional explicit opt-in for non-loopback http:// enroll/renew URLs (dev only)

	rotateMu   sync.Mutex
	mu         sync.RWMutex
	current    *tls.Certificate
	currentPEM []byte
	caPEM      []byte
	notAfter   time.Time
}

func validateEndpointURL(rawURL string, allowInsecure bool) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" || u.User != nil {
		return fmt.Errorf("invalid enrollment URL %q", rawURL)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		h := strings.ToLower(u.Hostname())
		if allowInsecure || h == "127.0.0.1" || h == "::1" || h == "localhost" {
			return nil
		}
		return fmt.Errorf("insecure http:// URL %q rejected (HTTPS required for non-loopback endpoints)", rawURL)
	default:
		return fmt.Errorf("unsupported URL scheme %q (want https)", u.Scheme)
	}
}

func readBoundedNoFollow(path string, maxBytes int64, requirePrivatePerm bool) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("PKI file %s is not a regular file", filepath.Base(path))
	}
	if requirePrivatePerm && fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("PKI private key file %s has overly permissive mode %04o (want 0600)", filepath.Base(path), fi.Mode().Perm())
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxBytes {
		clear(b)
		return nil, fmt.Errorf("PKI file %s exceeds maximum size", filepath.Base(path))
	}
	return b, nil
}

// LoadFromDisk restores an existing non-expired mTLS cert+key+CA from StateDir so host/container
// restarts never crash-loop on a consumed single-use tg_boot_* token.
func (m *Manager) LoadFromDisk() (bool, error) {
	if m.StateDir == "" {
		return false, nil
	}
	m.rotateMu.Lock()
	defer m.rotateMu.Unlock()

	var certPEM, keyPEM, caPEM []byte
	bundlePath := filepath.Join(m.StateDir, bundleFileName)
	rawBundle, err := readBoundedNoFollow(bundlePath, maxPKIFileSize, true)
	if err == nil {
		defer clear(rawBundle)
		var b struct {
			CertPEM   string          `json:"cert_pem"`
			KeyPEMB64 json.RawMessage `json:"key_pem_b64"`
			CAPEM     string          `json:"ca_pem"`
		}
		if uerr := json.Unmarshal(rawBundle, &b); uerr != nil {
			return false, fmt.Errorf("parse persisted PKI bundle: %w", uerr)
		}
		defer clear(b.KeyPEMB64)
		keyB64 := bytes.TrimSpace(b.KeyPEMB64)
		if len(keyB64) < 2 || keyB64[0] != '"' || keyB64[len(keyB64)-1] != '"' {
			return false, errors.New("persisted PKI bundle missing key_pem_b64")
		}
		innerB64 := keyB64[1 : len(keyB64)-1]
		decoded := make([]byte, base64.StdEncoding.DecodedLen(len(innerB64)))
		n, derr := base64.StdEncoding.Decode(decoded, innerB64)
		if derr != nil {
			clear(decoded)
			return false, fmt.Errorf("decode persisted PKI key: %w", derr)
		}
		certPEM = []byte(b.CertPEM)
		keyPEM = decoded[:n]
		caPEM = []byte(b.CAPEM)
	} else if os.IsNotExist(err) {
		certPEM, err = readBoundedNoFollow(filepath.Join(m.StateDir, "client.crt"), maxPKIFileSize, false)
		if err != nil {
			if os.IsNotExist(err) {
				return false, nil
			}
			return false, err
		}
		keyPEM, err = readBoundedNoFollow(filepath.Join(m.StateDir, "client.key"), maxPKIFileSize, true)
		if err != nil {
			return false, err
		}
		caPEM, err = readBoundedNoFollow(filepath.Join(m.StateDir, "ca.crt"), maxPKIFileSize, false)
		if err != nil {
			clear(keyPEM)
			return false, err
		}
	} else {
		return false, err
	}
	defer clear(keyPEM)

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return false, err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return false, err
	}
	now := m.now()
	if !leaf.NotAfter.After(now.Add(time.Minute)) {
		return false, nil // Expired on disk; caller should re-enroll
	}
	if _, _, _, err := parseSPIFFE(leaf); err != nil {
		return false, err
	}
	caPool, _, err := parseCertPool(caPEM)
	if err != nil {
		return false, fmt.Errorf("persisted CA bundle invalid: %w", err)
	}
	if err := verifyClientLeaf(leaf, pair.Certificate[1:], caPool, now); err != nil {
		return false, fmt.Errorf("persisted client certificate verification failed: %w", err)
	}
	pair.Leaf = leaf

	m.mu.Lock()
	m.current = &pair
	m.currentPEM = certPEM
	m.caPEM = caPEM
	m.notAfter = leaf.NotAfter
	m.mu.Unlock()
	return true, nil
}

func (m *Manager) now() time.Time {
	if m.NowFunc != nil {
		return m.NowFunc().UTC()
	}
	return time.Now().UTC()
}

// GetClientCertificate plugs directly into tls.Config.GetClientCertificate for hot-reload rotation.
func (m *Manager) GetClientCertificate(_ *tls.CertificateRequestInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.current == nil {
		return nil, errors.New("connector mTLS certificate not yet enrolled")
	}
	return m.current, nil
}

func (m *Manager) CAPEM() []byte {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]byte(nil), m.caPEM...)
}

func (m *Manager) CurrentCertPEM() []byte {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]byte(nil), m.currentPEM...)
}

func (m *Manager) CurrentSigner() crypto.Signer {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.current == nil {
		return nil
	}
	s, _ := m.current.PrivateKey.(crypto.Signer)
	return s
}

func (m *Manager) NotAfter() time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.notAfter
}

func parseSPIFFE(leaf *x509.Certificate) (orgID, poolID, connID string, err error) {
	if leaf == nil {
		return "", "", "", errors.New("connector certificate is nil")
	}
	for _, u := range leaf.URIs {
		if u.Scheme == "spiffe" && (u.Host == "timedgate.com" || u.Host == "timedgate.io") {
			parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
			if len(parts) == 6 && parts[0] == "org" && parts[2] == "pool" && (parts[4] == "conn" || parts[4] == "connector") &&
				parts[1] != "" && parts[3] != "" && parts[5] != "" {
				return parts[1], parts[3], parts[5], nil
			}
		}
	}
	return "", "", "", errors.New("connector certificate missing valid SPIFFE URI SAN")
}

// CurrentSPIFFE extracts the authoritative (orgID, poolID, connID) from the Connector's CA-signed X.509 SAN.
func (m *Manager) CurrentSPIFFE() (orgID, poolID, connID string, err error) {
	m.mu.RLock()
	cur := m.current
	m.mu.RUnlock()
	if cur == nil || cur.Leaf == nil {
		return "", "", "", errors.New("connector certificate not loaded")
	}
	return parseSPIFFE(cur.Leaf)
}

func parseCertPool(pemBytes []byte) (*x509.CertPool, []*x509.Certificate, error) {
	if len(bytes.TrimSpace(pemBytes)) == 0 {
		return nil, nil, errors.New("empty CA PEM bundle")
	}
	pool := x509.NewCertPool()
	var certs []*x509.Certificate
	rest := pemBytes
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("parse CA certificate: %w", err)
		}
		pool.AddCert(c)
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, nil, errors.New("no valid X.509 certificates found in CA PEM")
	}
	return pool, certs, nil
}

func verifyClientLeaf(leaf *x509.Certificate, extraDER [][]byte, roots *x509.CertPool, now time.Time) error {
	if !leaf.NotAfter.After(now) {
		return fmt.Errorf("certificate is expired (notAfter=%s, now=%s)", leaf.NotAfter.Format(time.RFC3339), now.Format(time.RFC3339))
	}
	var interPool *x509.CertPool
	if len(extraDER) > 0 {
		interPool = x509.NewCertPool()
		for _, der := range extraDER {
			if ic, err := x509.ParseCertificate(der); err == nil {
				interPool.AddCert(ic)
			}
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: interPool,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return fmt.Errorf("verify certificate chain/EKU: %w", err)
	}
	return nil
}

// EnrollWithToken generates a fresh ECDSA P-256 private key + PKCS#10 CSR and exchanges a single-use
// tg_boot_* token at POST /v1/connectors/enroll for a signed 30-day SPIFFE mTLS certificate.
func (m *Manager) EnrollWithToken(ctx context.Context, enrollURL, bootToken, connName string) error {
	if err := validateEndpointURL(enrollURL, m.AllowInsecureHTTP); err != nil {
		return err
	}
	m.rotateMu.Lock()
	defer m.rotateMu.Unlock()

	priv, csrPEM, keyPEM, err := generateKeyAndCSR(connName)
	if err != nil {
		return err
	}
	defer clear(keyPEM)
	_ = priv

	reqMap := map[string]string{
		"enroll_token": bootToken,
		"csr_pem":      string(csrPEM),
		"hostname":     connName,
	}
	if slot := strings.TrimSpace(m.ReplicaSlot); slot != "" {
		reqMap["replica_slot"] = slot
	}
	body, _ := json.Marshal(reqMap)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, enrollURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	cli := m.HTTPClient
	if cli == nil {
		cli = &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	resp, err := cli.Do(req)
	if err != nil {
		return fmt.Errorf("enroll POST failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("enroll rejected HTTP %d: %s", resp.StatusCode, string(b))
	}

	var res struct {
		CertPEM string `json:"cert_pem"`
		CAPEM   string `json:"ca_pem"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 128*1024)).Decode(&res); err != nil {
		return err
	}
	return m.installCertLocked([]byte(res.CertPEM), keyPEM, []byte(res.CAPEM), false)
}

// RotateIfNeeded checks remaining cert lifetime and rotates automatically when within renewBefore (default 7 days).
func (m *Manager) RotateIfNeeded(ctx context.Context, renewURL, connName string, renewBefore time.Duration) (bool, error) {
	if err := validateEndpointURL(renewURL, m.AllowInsecureHTTP); err != nil {
		return false, err
	}
	m.rotateMu.Lock()
	defer m.rotateMu.Unlock()

	m.mu.RLock()
	exp := m.notAfter
	curPEM := append([]byte(nil), m.currentPEM...)
	var curSigner crypto.Signer
	if m.current != nil {
		curSigner, _ = m.current.PrivateKey.(crypto.Signer)
	}
	m.mu.RUnlock()

	if exp.IsZero() || exp.Sub(m.now()) > renewBefore {
		return false, nil
	}
	if curSigner == nil {
		return false, errors.New("cannot rotate certificate: current private key signer unavailable")
	}

	_, csrPEM, keyPEM, err := generateKeyAndCSR(connName)
	if err != nil {
		return false, err
	}
	defer clear(keyPEM)

	body, _ := json.Marshal(map[string]string{
		"current_cert_pem": string(curPEM),
		"csr_pem":          string(csrPEM),
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, renewURL, bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	pop, perr := grant.SignPoPV2(curSigner, req.Method, req.URL.Path, req.URL.Host, m.now().Unix(), body)
	if perr != nil {
		return false, fmt.Errorf("sign renewal PoP: %w", perr)
	}
	req.Header.Set(grant.PoPHeaderName, pop)

	cli := m.HTTPClient
	if cli == nil {
		cli = &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	resp, err := cli.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("renew HTTP %d", resp.StatusCode)
	}
	var res struct {
		CertPEM string `json:"cert_pem"`
		CAPEM   string `json:"ca_pem"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 128*1024)).Decode(&res); err != nil {
		return false, err
	}
	if err := m.installCertLocked([]byte(res.CertPEM), keyPEM, []byte(res.CAPEM), true); err != nil {
		return false, err
	}
	log.Printf("[connector-pki] rotated mTLS client certificate; new expiry=%s", m.NotAfter().Format(time.RFC3339))
	return true, nil
}

func (m *Manager) installCertLocked(certPEM, keyPEM, caPEM []byte, isRotation bool) error {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("parse enrolled keypair: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	now := m.now()
	newOrg, newPool, newConn, err := parseSPIFFE(leaf)
	if err != nil {
		return err
	}

	m.mu.RLock()
	existingCur := m.current
	existingCAPEM := append([]byte(nil), m.caPEM...)
	m.mu.RUnlock()

	var effectiveCAPEM []byte
	if isRotation {
		if existingCur == nil || existingCur.Leaf == nil {
			return errors.New("cannot rotate certificate without existing enrolled certificate")
		}
		oldOrg, oldPool, oldConn, err := parseSPIFFE(existingCur.Leaf)
		if err != nil {
			return fmt.Errorf("existing certificate SPIFFE invalid: %w", err)
		}
		if newOrg != oldOrg || newPool != oldPool || newConn != oldConn {
			return fmt.Errorf("rotated certificate SPIFFE mismatch: got org=%s/pool=%s/conn=%s, want org=%s/pool=%s/conn=%s",
				newOrg, newPool, newConn, oldOrg, oldPool, oldConn)
		}
		pinnedPool, pinnedCerts, err := parseCertPool(existingCAPEM)
		if err != nil {
			return fmt.Errorf("existing pinned CA bundle invalid: %w", err)
		}
		if err := verifyClientLeaf(leaf, pair.Certificate[1:], pinnedPool, now); err != nil {
			return fmt.Errorf("rotated certificate failed pinned CA verification: %w", err)
		}
		effectiveCAPEM = existingCAPEM
		if len(bytes.TrimSpace(caPEM)) > 0 && !bytes.Equal(bytes.TrimSpace(caPEM), bytes.TrimSpace(existingCAPEM)) {
			candidatePool, candidateCerts, err := parseCertPool(caPEM)
			if err != nil {
				return fmt.Errorf("rotated CA bundle invalid: %w", err)
			}
			for _, cand := range candidateCerts {
				trusted := false
				for _, pinned := range pinnedCerts {
					if bytes.Equal(cand.Raw, pinned.Raw) {
						trusted = true
						break
					}
				}
				if !trusted {
					if !cand.BasicConstraintsValid || !cand.IsCA || (cand.KeyUsage != 0 && cand.KeyUsage&x509.KeyUsageCertSign == 0) {
						return fmt.Errorf("refusing non-CA certificate %q in rotated CA bundle", cand.Subject.CommonName)
					}
					if _, verr := cand.Verify(x509.VerifyOptions{
						Roots:       pinnedPool,
						CurrentTime: now,
						KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
					}); verr != nil {
						return fmt.Errorf("refusing untrusted CA bundle replacement on rotation: %w", verr)
					}
				}
			}
			if err := verifyClientLeaf(leaf, pair.Certificate[1:], candidatePool, now); err != nil {
				return fmt.Errorf("rotated certificate failed replacement CA bundle verification: %w", err)
			}
			effectiveCAPEM = append([]byte(nil), caPEM...)
		}
	} else {
		caPool, _, err := parseCertPool(caPEM)
		if err != nil {
			return fmt.Errorf("enrollment CA bundle invalid: %w", err)
		}
		if err := verifyClientLeaf(leaf, pair.Certificate[1:], caPool, now); err != nil {
			return fmt.Errorf("enrolled certificate verification failed: %w", err)
		}
		effectiveCAPEM = append([]byte(nil), caPEM...)
	}

	pair.Leaf = leaf

	m.mu.Lock()
	m.current = &pair
	m.currentPEM = append([]byte(nil), certPEM...)
	m.caPEM = effectiveCAPEM
	m.notAfter = leaf.NotAfter
	savedCA := append([]byte(nil), m.caPEM...)
	m.mu.Unlock()

	if m.StateDir != "" {
		if err := m.persistToDiskLocked(certPEM, keyPEM, savedCA); err != nil {
			log.Printf("[connector-pki] warning: failed to persist rotated cert to %s: %v", m.StateDir, err)
		}
	}
	return nil
}

func (m *Manager) persistToDiskLocked(certPEM, keyPEM, caPEM []byte) error {
	if err := os.MkdirAll(m.StateDir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(m.StateDir, 0o700); err != nil {
		return err
	}

	// Build atomic paired JSON bundle in []byte buffers so private key bytes can be zeroized immediately.
	keyB64 := make([]byte, base64.StdEncoding.EncodedLen(len(keyPEM)))
	base64.StdEncoding.Encode(keyB64, keyPEM)
	defer clear(keyB64)

	quotedKeyB64 := make([]byte, 0, len(keyB64)+2)
	quotedKeyB64 = append(quotedKeyB64, '"')
	quotedKeyB64 = append(quotedKeyB64, keyB64...)
	quotedKeyB64 = append(quotedKeyB64, '"')
	defer clear(quotedKeyB64)

	bundlePayload, err := json.Marshal(struct {
		CertPEM   string          `json:"cert_pem"`
		KeyPEMB64 json.RawMessage `json:"key_pem_b64"`
		CAPEM     string          `json:"ca_pem"`
	}{
		CertPEM:   string(certPEM),
		KeyPEMB64: json.RawMessage(quotedKeyB64),
		CAPEM:     string(caPEM),
	})
	if err != nil {
		return err
	}
	defer clear(bundlePayload)

	f, err := os.CreateTemp(m.StateDir, ".pki-*")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(bundlePayload); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, filepath.Join(m.StateDir, bundleFileName)); err != nil {
		return err
	}
	renamed = true

	// Fsync parent directory so the rename is durable across power loss.
	if d, err := os.Open(m.StateDir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func generateKeyAndCSR(cn string) (*ecdsa.PrivateKey, []byte, []byte, error) {
	if cn == "" {
		cn = "connector"
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, nil, err
	}
	defer clear(keyDER)

	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: cn},
	}, priv)
	if err != nil {
		clear(keyPEM)
		return nil, nil, nil, err
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	return priv, csrPEM, keyPEM, nil
}
