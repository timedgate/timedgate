package vault

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func newTestServer(t *testing.T, fn http.HandlerFunc) *httptest.Server {
	t.Helper()
	return httptest.NewServer(fn)
}

type stubProvider struct{ payload []byte }

func (s *stubProvider) Fetch(_ context.Context, _ string) (*TargetCredential, error) {
	return parseSecretJSON(s.payload)
}

func TestVaultRouterPrefixAndZeroize(t *testing.T) {
	r := &Router{
		AllowedPrefix: "timedgate/",
		Providers: map[string]Provider{
			"aws-sm": &stubProvider{payload: []byte(`{"username":"svc_rdp","password":"UltraSecretPassword!"}`)},
		},
	}

	// Prefix violation must fail closed (including substring & host-injection SSRF bypass attempts!)
	if _, err := r.Fetch(context.Background(), "aws-sm://us-east-1/stripe/prod-root-key"); err == nil {
		t.Fatal("expected secret outside timedgate/ prefix to be blocked")
	}
	if _, err := r.Fetch(context.Background(), "aws-sm://us-east-1/stripe/timedgate/prod-root-key"); err == nil {
		t.Fatal("expected substring prefix bypass to be blocked")
	}
	if _, err := r.Fetch(context.Background(), "aws-sm://attacker.evil.com#timedgate/prod-key"); err == nil {
		t.Fatal("expected AWS region host-injection SSRF to be blocked")
	}
	az := &AzureKeyVaultProvider{}
	if _, err := az.Fetch(context.Background(), "attacker.evil.com#timedgate/secret"); err == nil {
		t.Fatal("expected Azure vault host-injection SSRF to be blocked")
	}

	// Valid prefix succeeds & Zeroize wipes memory
	cred, err := r.Fetch(context.Background(), "aws-sm://us-east-1/timedgate/prod-sql-01")
	if err != nil {
		t.Fatalf("unexpected fetch error: %v", err)
	}
	pwBacking := cred.Password
	if string(pwBacking) != "UltraSecretPassword!" {
		t.Fatalf("unexpected password: %q", string(pwBacking))
	}
	cred.Zeroize()
	for i, b := range pwBacking {
		if b != 0 {
			t.Fatalf("expected byte %d zeroized, got %d", i, b)
		}
	}
}

func TestAWSSecretsManagerSigV4Fetch(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIATESTKEY0001")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "TestSecretKey0001")

	var gotTarget, gotAuth string
	srv := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		gotTarget = r.Header.Get("X-Amz-Target")
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		_, _ = w.Write([]byte(`{"SecretString":"{\"username\":\"svc_sql\",\"password\":\"VaultPass!99\"}"}`))
	})
	defer srv.Close()

	p := &AWSSecretsManagerProvider{HTTPClient: srv.Client(), Endpoint: srv.URL}
	cred, err := p.Fetch(context.Background(), "us-east-1/timedgate/prod-sql-01")
	if err != nil {
		t.Fatalf("AWS SM fetch failed: %v", err)
	}
	defer cred.Zeroize()
	if string(cred.Username) != "svc_sql" || string(cred.Password) != "VaultPass!99" {
		t.Fatalf("unexpected credentials: %q / %q", cred.Username, cred.Password)
	}
	if gotTarget != "secretsmanager.GetSecretValue" || !strings.HasPrefix(gotAuth, "AWS4-HMAC-SHA256 ") {
		t.Fatalf("unexpected SigV4 headers: target=%q auth=%q", gotTarget, gotAuth)
	}
}

func TestOnePasswordVaultUUIDAllowlist(t *testing.T) {
	r := &Router{
		AllowedPrefix:              "timedgate/",
		AllowedOnePasswordVaultIDs: []string{"vault-uuid-allowed-1"},
		Providers: map[string]Provider{
			"1p": &stubProvider{payload: []byte(`{"username":"op_svc","password":"OpSecret!"}`)},
		},
	}
	// Allowed 1Password Vault UUID must succeed even though UUID does not contain "timedgate/"
	cred, err := r.Fetch(context.Background(), "1p://vault-uuid-allowed-1/item-uuid-99")
	if err != nil {
		t.Fatalf("expected allowlisted 1p vault UUID to succeed, got %v", err)
	}
	cred.Zeroize()

	// Unlisted 1Password Vault UUID must be blocked!
	if _, err := r.Fetch(context.Background(), "1p://vault-uuid-hr-payroll/item-uuid-1"); err == nil {
		t.Fatal("expected unlisted 1p vault UUID to be blocked")
	}
}

func TestFileSecretProviderBlocksTraversalAndSymlinks(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "prod-db"), []byte(`{"username":"dba","password":"LocalSecret!42"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "etc_passwd")
	_ = os.WriteFile(outside, []byte(`{"username":"root","password":"pwn"}`), 0o600)
	_ = os.Symlink(outside, filepath.Join(dir, "evil-link"))

	p := &FileSecretProvider{BaseDir: dir}
	cred, err := p.Fetch(context.Background(), "timedgate/prod-db")
	if err != nil {
		t.Fatalf("expected valid VPC file-secret to load, got %v", err)
	}
	if string(cred.Username) != "dba" || string(cred.Password) != "LocalSecret!42" {
		t.Fatalf("unexpected cred: %q / %q", cred.Username, cred.Password)
	}
	cred.Zeroize()

	if _, err := p.Fetch(context.Background(), "../etc/passwd"); err == nil {
		t.Fatal("expected path traversal to be blocked")
	}
	if _, err := p.Fetch(context.Background(), "timedgate/evil-link"); err == nil {
		t.Fatal("expected symlink escape to be blocked via os.OpenRoot")
	}

	// Kubernetes ..data symlink layout inside BaseDir MUST work cleanly via os.OpenRoot AND parse PostgreSQL database!
	k8sDir := t.TempDir()
	verDir := filepath.Join(k8sDir, "..2026_12_13_00_00_00.123456")
	if err := os.MkdirAll(verDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(verDir, "pg-prod"), []byte(`{"username":"pg_app","password":"K8sSecret!99","database":"billing"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..2026_12_13_00_00_00.123456", filepath.Join(k8sDir, "..data")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..data/pg-prod", filepath.Join(k8sDir, "pg-prod")); err != nil {
		t.Fatal(err)
	}
	kp := &FileSecretProvider{BaseDir: k8sDir}
	kCred, err := kp.Fetch(context.Background(), "timedgate/pg-prod")
	if err != nil {
		t.Fatalf("expected Kubernetes ..data symlink secret to load via os.OpenRoot, got %v", err)
	}
	if string(kCred.Username) != "pg_app" || string(kCred.Password) != "K8sSecret!99" || string(kCred.Database) != "billing" {
		t.Fatalf("unexpected K8s cred: user=%q pass=%q db=%q", kCred.Username, kCred.Password, kCred.Database)
	}
	kCred.Zeroize()

	// Missing password and private_key must fail closed
	_ = os.WriteFile(filepath.Join(dir, "empty-secret"), []byte(`{"username":"dba"}`), 0o600)
	if _, err := p.Fetch(context.Background(), "timedgate/empty-secret"); err == nil {
		t.Fatal("expected file-secret without password or private_key to fail closed")
	}

	// FIFO inside BaseDir must fail immediately without hanging
	fifo := filepath.Join(dir, "hang-fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err == nil {
		if _, err := p.Fetch(context.Background(), "timedgate/hang-fifo"); err == nil {
			t.Fatal("expected FIFO secret to be rejected")
		}
	}
}

func TestOnePasswordHTTPSEnforcementAndAWSSMLazyCredsProvider(t *testing.T) {
	// 1. OnePasswordProvider rejects non-loopback http:// ConnectURL fail-closed
	opRemote := &OnePasswordProvider{ConnectURL: "http://op.corp.internal:8080", APIToken: "tok"}
	if _, err := opRemote.Fetch(context.Background(), "vault1/item1"); err == nil {
		t.Fatal("expected non-loopback http:// OnePassword ConnectURL to be rejected")
	}
	opBadQuery := &OnePasswordProvider{ConnectURL: "https://op.corp.internal:8080?x=1", APIToken: "tok"}
	if _, err := opBadQuery.Fetch(context.Background(), "vault1/item1"); err == nil {
		t.Fatal("expected OnePassword ConnectURL with query string to be rejected")
	}

	// Loopback http:// (httptest) works and enforces required fields
	srv := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"fields":[{"purpose":"USERNAME","value":"op_user"},{"purpose":"PASSWORD","value":"op_pass"}]}`))
	})
	defer srv.Close()
	opLocal := &OnePasswordProvider{ConnectURL: srv.URL, APIToken: "tok", HTTPClient: srv.Client()}
	cred, err := opLocal.Fetch(context.Background(), "vault1/item1")
	if err != nil {
		t.Fatalf("expected loopback 1Password fetch to succeed, got %v", err)
	}
	if string(cred.Username) != "op_user" || string(cred.Password) != "op_pass" {
		t.Fatalf("unexpected 1Password cred: %q / %q", cred.Username, cred.Password)
	}
	cred.Zeroize()

	// 2. AWSSecretsManagerProvider retains lazy CredsProvider & SignAWSV4 normalizes timezone to UTC
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIALAZY1")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "SECLAZY1")
	sm := &AWSSecretsManagerProvider{}
	if _, err := sm.resolveCreds(context.Background()); err != nil {
		t.Fatalf("resolveCreds 1: %v", err)
	}
	first := sm.defaultCreds
	if first == nil {
		t.Fatal("expected lazy defaultCreds to be created")
	}
	if _, err := sm.resolveCreds(context.Background()); err != nil {
		t.Fatalf("resolveCreds 2: %v", err)
	}
	if sm.defaultCreds != first {
		t.Fatal("expected AWSSecretsManagerProvider to reuse lazy CredsProvider")
	}

	// Non-UTC timestamp passed to SignAWSV4 MUST produce identical UTC signature
	loc := time.FixedZone("UTC+5", 5*3600)
	tNonUTC := time.Date(2026, 12, 13, 17, 0, 0, 0, loc) // 12:00:00Z
	req1, _ := http.NewRequest(http.MethodPost, "https://secretsmanager.us-east-1.amazonaws.com/", nil)
	req1.Header.Set("X-Amz-Target", "secretsmanager.GetSecretValue")
	SignAWSV4(req1, []byte(`{}`), awsCreds{AccessKeyID: "AKIA1", SecretAccessKey: "SEC1"}, "us-east-1", "secretsmanager", tNonUTC)
	if req1.Header.Get("X-Amz-Date") != "20261213T120000Z" {
		t.Fatalf("expected UTC X-Amz-Date 20261213T120000Z, got %q", req1.Header.Get("X-Amz-Date"))
	}
}
