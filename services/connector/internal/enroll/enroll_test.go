package enroll

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func signTestCSR(t *testing.T, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, csrPEM []byte, serial int64) []byte {
	t.Helper()
	blk, _ := pem.Decode(csrPEM)
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("spiffe://timedgate.com/org/org-1/pool/pool-1/conn/conn-1")
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "conn-1"},
		URIs:         []*url.URL{u},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, csr.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestEnrollWithBootTokenAndHotReloadRotationBeforeDay30(t *testing.T) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	var tokenUsed atomic.Bool
	var renewCalls atomic.Int32
	var seq atomic.Int64

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			EnrollToken string `json:"enroll_token"`
			CSRPEM      string `json:"csr_pem"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch r.URL.Path {
		case "/v1/connectors/enroll":
			if body.EnrollToken != "tg_boot_single_use" || tokenUsed.Swap(true) {
				w.WriteHeader(http.StatusConflict)
				return
			}
			certPEM := signTestCSR(t, caCert, caKey, []byte(body.CSRPEM), seq.Add(10))
			_ = json.NewEncoder(w).Encode(map[string]string{"cert_pem": string(certPEM), "ca_pem": string(caPEM)})
		case "/v1/connectors/renew":
			renewCalls.Add(1)
			certPEM := signTestCSR(t, caCert, caKey, []byte(body.CSRPEM), seq.Add(10))
			_ = json.NewEncoder(w).Encode(map[string]string{"cert_pem": string(certPEM), "ca_pem": string(caPEM)})
		}
	}))
	defer srv.Close()

	now := time.Now().UTC()
	stateDir := t.TempDir()
	mgr := &Manager{HTTPClient: srv.Client(), NowFunc: func() time.Time { return now }, StateDir: stateDir}

	if err := mgr.EnrollWithToken(context.Background(), srv.URL+"/v1/connectors/enroll", "tg_boot_single_use", "conn-1"); err != nil {
		t.Fatalf("EnrollWithToken failed: %v", err)
	}
	c1, err := mgr.GetClientCertificate(nil)
	if err != nil || c1.Leaf == nil {
		t.Fatalf("expected live client cert, got err=%v", err)
	}
	if err := mgr.EnrollWithToken(context.Background(), srv.URL+"/v1/connectors/enroll", "tg_boot_single_use", "conn-1"); err == nil {
		t.Fatal("expected single-use token replay to fail with 409")
	}

	// Simulate full container/EC2 reboot: brand new Manager loads persisted cert from disk without re-enrolling!
	rebooted := &Manager{HTTPClient: srv.Client(), NowFunc: func() time.Time { return now }, StateDir: stateDir}
	loaded, err := rebooted.LoadFromDisk()
	if err != nil || !loaded {
		t.Fatalf("expected rebooted Manager to restore cert from disk, loaded=%v err=%v", loaded, err)
	}
	cReboot, _ := rebooted.GetClientCertificate(nil)
	if cReboot.Leaf.SerialNumber.Cmp(c1.Leaf.SerialNumber) != 0 {
		t.Fatal("rebooted Manager loaded wrong certificate serial")
	}

	now = now.Add(10 * 24 * time.Hour)
	if rotated, err := rebooted.RotateIfNeeded(context.Background(), srv.URL+"/v1/connectors/renew", "conn-1", 7*24*time.Hour); err != nil || rotated {
		t.Fatalf("unexpected rotation at Day 10: rotated=%v err=%v", rotated, err)
	}

	now = now.Add(15 * 24 * time.Hour)
	rotated, err := rebooted.RotateIfNeeded(context.Background(), srv.URL+"/v1/connectors/renew", "conn-1", 7*24*time.Hour)
	if err != nil || !rotated || renewCalls.Load() != 1 {
		t.Fatalf("expected Day-25 auto-rotation, rotated=%v calls=%d err=%v", rotated, renewCalls.Load(), err)
	}
	c2, _ := rebooted.GetClientCertificate(nil)
	if c2.Leaf.SerialNumber.Cmp(c1.Leaf.SerialNumber) == 0 {
		t.Fatal("expected new rotated certificate serial number")
	}

	// Verify atomic bundle.json mode 0600 and StateDir mode 0700
	dirInfo, err := os.Stat(stateDir)
	if err != nil || dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("expected StateDir mode 0700, got %v (err=%v)", dirInfo.Mode().Perm(), err)
	}
	bundleInfo, err := os.Stat(filepath.Join(stateDir, bundleFileName))
	if err != nil || bundleInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected bundle.json mode 0600, got %v (err=%v)", bundleInfo.Mode().Perm(), err)
	}
}

type failingSigner struct{ pub crypto.PublicKey }

func (f failingSigner) Public() crypto.PublicKey { return f.pub }
func (f failingSigner) Sign(_ io.Reader, _ []byte, _ crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("HSM signing error")
}

func makeTestCA(t *testing.T, cn string) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	return caCert, caKey, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
}

func signCustomCSR(t *testing.T, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, csrPEM []byte, spiffe string, notAfter time.Time, eku []x509.ExtKeyUsage) []byte {
	t.Helper()
	blk, _ := pem.Decode(csrPEM)
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	var uris []*url.URL
	if spiffe != "" {
		u, _ := url.Parse(spiffe)
		uris = []*url.URL{u}
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "conn-1"},
		URIs:         uris,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  eku,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, csr.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestEnrollSecurityHardening(t *testing.T) {
	ca1, ca1Key, ca1PEM := makeTestCA(t, "Trusted CA")
	rogueCA, rogueKey, roguePEM := makeTestCA(t, "Rogue CA")

	// 1. Reject non-loopback http:// URLs fail-closed
	mgrHTTP := &Manager{}
	if err := mgrHTTP.EnrollWithToken(context.Background(), "http://api.timedgate.example/v1/connectors/enroll", "tok", "c1"); err == nil {
		t.Fatal("expected non-loopback http:// enrollURL to be rejected")
	}
	if _, err := mgrHTTP.RotateIfNeeded(context.Background(), "http://api.timedgate.example/v1/connectors/renew", "c1", time.Hour); err == nil {
		t.Fatal("expected non-loopback http:// renewURL to be rejected")
	}

	// 2. Reject expired cert, wrong EKU, untrusted CA chain, and missing SPIFFE SAN
	var mode atomic.Value
	mode.Store("expired")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			CSRPEM string `json:"csr_pem"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch mode.Load().(string) {
		case "expired":
			c := signCustomCSR(t, ca1, ca1Key, []byte(body.CSRPEM), "spiffe://timedgate.com/org/o1/pool/p1/conn/c1", time.Now().Add(-time.Minute), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
			_ = json.NewEncoder(w).Encode(map[string]string{"cert_pem": string(c), "ca_pem": string(ca1PEM)})
		case "wrong-eku":
			c := signCustomCSR(t, ca1, ca1Key, []byte(body.CSRPEM), "spiffe://timedgate.com/org/o1/pool/p1/conn/c1", time.Now().Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
			_ = json.NewEncoder(w).Encode(map[string]string{"cert_pem": string(c), "ca_pem": string(ca1PEM)})
		case "untrusted-chain":
			c := signCustomCSR(t, rogueCA, rogueKey, []byte(body.CSRPEM), "spiffe://timedgate.com/org/o1/pool/p1/conn/c1", time.Now().Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
			_ = json.NewEncoder(w).Encode(map[string]string{"cert_pem": string(c), "ca_pem": string(ca1PEM)})
		case "missing-spiffe":
			c := signCustomCSR(t, ca1, ca1Key, []byte(body.CSRPEM), "", time.Now().Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
			_ = json.NewEncoder(w).Encode(map[string]string{"cert_pem": string(c), "ca_pem": string(ca1PEM)})
		case "good":
			c := signCustomCSR(t, ca1, ca1Key, []byte(body.CSRPEM), "spiffe://timedgate.com/org/o1/pool/p1/conn/c1", time.Now().Add(30*24*time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
			_ = json.NewEncoder(w).Encode(map[string]string{"cert_pem": string(c), "ca_pem": string(ca1PEM)})
		case "rotate-spiffe-drift":
			c := signCustomCSR(t, ca1, ca1Key, []byte(body.CSRPEM), "spiffe://timedgate.com/org/o2/pool/p1/conn/c1", time.Now().Add(60*24*time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
			_ = json.NewEncoder(w).Encode(map[string]string{"cert_pem": string(c), "ca_pem": string(ca1PEM)})
		case "rotate-rogue-ca":
			c := signCustomCSR(t, rogueCA, rogueKey, []byte(body.CSRPEM), "spiffe://timedgate.com/org/o1/pool/p1/conn/c1", time.Now().Add(60*24*time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
			_ = json.NewEncoder(w).Encode(map[string]string{"cert_pem": string(c), "ca_pem": string(roguePEM)})
		case "rotate-rogue-ca-append":
			// Cert signed by trusted CA1, but response tries to sneak Rogue CA into ca_pem!
			c := signCustomCSR(t, ca1, ca1Key, []byte(body.CSRPEM), "spiffe://timedgate.com/org/o1/pool/p1/conn/c1", time.Now().Add(60*24*time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
			_ = json.NewEncoder(w).Encode(map[string]string{"cert_pem": string(c), "ca_pem": string(append(append([]byte(nil), ca1PEM...), roguePEM...))})
		}
	}))
	defer srv.Close()

	mgr := &Manager{HTTPClient: srv.Client(), StateDir: t.TempDir()}
	for _, tc := range []string{"expired", "wrong-eku", "untrusted-chain", "missing-spiffe"} {
		mode.Store(tc)
		if err := mgr.EnrollWithToken(context.Background(), srv.URL+"/v1/connectors/enroll", "tok", "c1"); err == nil {
			t.Fatalf("expected enroll mode %q to fail closed", tc)
		}
	}

	// Enroll legitimately
	mode.Store("good")
	if err := mgr.EnrollWithToken(context.Background(), srv.URL+"/v1/connectors/enroll", "tok", "c1"); err != nil {
		t.Fatalf("expected valid enrollment to succeed, got %v", err)
	}

	// 3. Rotation must reject SPIFFE drift, rogue CA cert, and untrusted CA bundle replacement!
	for _, tc := range []string{"rotate-spiffe-drift", "rotate-rogue-ca", "rotate-rogue-ca-append"} {
		mode.Store(tc)
		if rotated, err := mgr.RotateIfNeeded(context.Background(), srv.URL+"/v1/connectors/renew", "c1", 40*24*time.Hour); err == nil || rotated {
			t.Fatalf("expected rotation mode %q to fail closed (rotated=%v, err=%v)", tc, rotated, err)
		}
	}

	// 4. SignPoPV2 error MUST fail immediately without sending an unsigned renewal request!
	var unsignedRenewHit atomic.Bool
	popSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		unsignedRenewHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer popSrv.Close()

	mgr.mu.Lock()
	mgr.current.PrivateKey = failingSigner{pub: mgr.current.Leaf.PublicKey}
	mgr.mu.Unlock()
	if _, err := mgr.RotateIfNeeded(context.Background(), popSrv.URL+"/v1/connectors/renew", "c1", 40*24*time.Hour); err == nil {
		t.Fatal("expected RotateIfNeeded to fail when SignPoPV2 fails")
	}
	if unsignedRenewHit.Load() {
		t.Fatal("RotateIfNeeded sent an unsigned renewal request after SignPoPV2 error!")
	}
}

func TestLoadFromDiskPermissionsNoFollowLegacyAndConcurrentRotate(t *testing.T) {
	caCert, caKey, caPEM := makeTestCA(t, "Disk CA")
	_, csrPEM, keyPEM, err := generateKeyAndCSR("conn-disk")
	if err != nil {
		t.Fatal(err)
	}
	certPEM := signCustomCSR(t, caCert, caKey, csrPEM, "spiffe://timedgate.com/org/o1/pool/p1/conn/c1", time.Now().Add(30*24*time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})

	// 1. Legacy client.key with 0644 permissions must be rejected
	badPermDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(badPermDir, "client.crt"), certPEM, 0o644)
	_ = os.WriteFile(filepath.Join(badPermDir, "client.key"), keyPEM, 0o644)
	_ = os.WriteFile(filepath.Join(badPermDir, "ca.crt"), caPEM, 0o644)
	if loaded, err := (&Manager{StateDir: badPermDir}).LoadFromDisk(); err == nil || loaded {
		t.Fatalf("expected 0644 client.key to be rejected (loaded=%v err=%v)", loaded, err)
	}

	// 2. Legacy client.key with 0600 permissions loads cleanly
	_ = os.Chmod(filepath.Join(badPermDir, "client.key"), 0o600)
	if loaded, err := (&Manager{StateDir: badPermDir}).LoadFromDisk(); err != nil || !loaded {
		t.Fatalf("expected 0600 legacy files to load cleanly (loaded=%v err=%v)", loaded, err)
	}

	// 3. Symlinked bundle.json must be rejected via O_NOFOLLOW
	symDir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "other.json")
	_ = os.WriteFile(outside, []byte(`{}`), 0o600)
	_ = os.Symlink(outside, filepath.Join(symDir, bundleFileName))
	if loaded, err := (&Manager{StateDir: symDir}).LoadFromDisk(); err == nil || loaded {
		t.Fatalf("expected symlinked bundle.json to be rejected via O_NOFOLLOW (loaded=%v err=%v)", loaded, err)
	}

	// 4. Concurrent RotateIfNeeded under -race
	var renewHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			CSRPEM string `json:"csr_pem"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		renewHits.Add(1)
		c := signCustomCSR(t, caCert, caKey, []byte(body.CSRPEM), "spiffe://timedgate.com/org/o1/pool/p1/conn/c1", time.Now().Add(30*24*time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
		_ = json.NewEncoder(w).Encode(map[string]string{"cert_pem": string(c), "ca_pem": string(caPEM)})
	}))
	defer srv.Close()

	raceDir := t.TempDir()
	mgr := &Manager{HTTPClient: srv.Client(), StateDir: raceDir}
	if err := mgr.EnrollWithToken(context.Background(), srv.URL+"/v1/connectors/enroll", "tok", "c1"); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = mgr.RotateIfNeeded(context.Background(), srv.URL+"/v1/connectors/renew", "c1", 40*24*time.Hour)
		}()
	}
	wg.Wait()
	if _, err := mgr.GetClientCertificate(nil); err != nil {
		t.Fatalf("GetClientCertificate failed after concurrent rotations: %v", err)
	}
}

func TestRotationRejectsNonCAAndInconsistentReplacementCABundle(t *testing.T) {
	rootCA, rootKey, rootPEM := makeTestCA(t, "Root CA")

	// Create a non-CA end-entity cert signed by Root CA
	_, nonCACSR, _, err := generateKeyAndCSR("not-a-ca")
	if err != nil {
		t.Fatal(err)
	}
	nonCAPEM := signCustomCSR(t, rootCA, rootKey, nonCACSR, "spiffe://timedgate.com/org/o1/pool/p1/conn/other", time.Now().Add(30*24*time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})

	// Create a valid cross-signed SubCA2 signed by Root CA (IsCA: true, KeyUsageCertSign)
	subKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	subTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(9002),
		Subject:               pkix.Name{CommonName: "Sub CA 2"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	subDER, err := x509.CreateCertificate(rand.Reader, subTmpl, rootCA, &subKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	subCAPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: subDER})

	var mode atomic.Int32 // 0 = enroll, 1 = non-CA in ca_pem, 2 = subCA2 only (inconsistent with root-signed leaf), 3 = root + subCA2 (valid)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			CSRPEM string `json:"csr_pem"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		leafPEM := signCustomCSR(t, rootCA, rootKey, []byte(body.CSRPEM), "spiffe://timedgate.com/org/o1/pool/p1/conn/c1", time.Now().Add(30*24*time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
		outCA := rootPEM
		switch mode.Load() {
		case 1:
			outCA = append(append([]byte(nil), rootPEM...), nonCAPEM...)
		case 2:
			outCA = subCAPEM
		case 3:
			outCA = append(append([]byte(nil), rootPEM...), subCAPEM...)
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"cert_pem": string(leafPEM), "ca_pem": string(outCA)})
	}))
	defer srv.Close()

	stateDir := t.TempDir()
	mgr := &Manager{HTTPClient: srv.Client(), StateDir: stateDir}
	if err := mgr.EnrollWithToken(context.Background(), srv.URL+"/v1/connectors/enroll", "tok", "c1"); err != nil {
		t.Fatalf("enroll failed: %v", err)
	}

	// 1. Non-CA cert in rotated ca_pem must be rejected
	mode.Store(1)
	if _, err := mgr.RotateIfNeeded(context.Background(), srv.URL+"/v1/connectors/renew", "c1", 40*24*time.Hour); err == nil {
		t.Fatal("expected rotation with non-CA certificate in ca_pem to be rejected")
	}

	// 2. Replacement CA bundle that does NOT verify the rotated leaf (SubCA2 omitting RootCA) must be rejected
	mode.Store(2)
	if _, err := mgr.RotateIfNeeded(context.Background(), srv.URL+"/v1/connectors/renew", "c1", 40*24*time.Hour); err == nil {
		t.Fatal("expected rotation with replacement CA bundle failing leaf verification to be rejected")
	}

	// 3. Valid transitional CA bundle (RootCA + cross-signed SubCA2) must succeed AND LoadFromDisk must succeed
	mode.Store(3)
	if rotated, err := mgr.RotateIfNeeded(context.Background(), srv.URL+"/v1/connectors/renew", "c1", 40*24*time.Hour); err != nil || !rotated {
		t.Fatalf("expected valid transitional CA bundle rotation to succeed (rotated=%v err=%v)", rotated, err)
	}
	reloaded := &Manager{StateDir: stateDir}
	if loaded, err := reloaded.LoadFromDisk(); err != nil || !loaded {
		t.Fatalf("LoadFromDisk failed after transitional CA bundle rotation (loaded=%v err=%v)", loaded, err)
	}
}
