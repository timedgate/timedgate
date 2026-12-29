package vault

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHashiCorpVaultGCPAndEphemeralSSHCAProviders(t *testing.T) {
	// 1. Ephemeral OpenSSH CA Provider
	caProv := EphemeralSSHCAProvider{}
	sec, err := caProv.Fetch(context.Background(), "ephemeral/ec2-user")
	if err != nil {
		t.Fatalf("EphemeralSSHCAProvider: %v", err)
	}
	if string(sec.Username) != "ec2-user" || !sec.UseSSHCA || sec.Principal != "ec2-user" {
		t.Fatalf("unexpected ssh-ca secret: %+v", sec)
	}
	sec.Zeroize()

	// 2. HashiCorp Vault KV v2 mount allowlist + fetch
	mockVault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/secret/data/timedgate/prod-pg" {
			if r.Header.Get("X-Vault-Token") != "hvs.mock-token" {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"data": map[string]any{
						"username": "app_ro",
						"password": "vault-injected-pw",
						"database": "analytics",
					},
				},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer mockVault.Close()

	hv := &HashiCorpVaultProvider{
		Addr:          mockVault.URL,
		Token:         "hvs.mock-token",
		AllowedMounts: []string{"secret"},
		HTTPClient:    mockVault.Client(),
	}
	hvSec, err := hv.Fetch(context.Background(), "secret/timedgate/prod-pg")
	if err != nil {
		t.Fatalf("HashiCorpVaultProvider: %v", err)
	}
	if string(hvSec.Username) != "app_ro" || string(hvSec.Password) != "vault-injected-pw" || string(hvSec.Database) != "analytics" {
		t.Fatalf("unexpected HashiCorp Vault secret: %+v", hvSec)
	}
	hvSec.Zeroize()
	for _, b := range hvSec.Password {
		if b != 0 {
			t.Fatal("Zeroize did not scrub Password bytes")
		}
	}
	for _, b := range hvSec.Database {
		if b != 0 {
			t.Fatal("Zeroize did not scrub Database bytes")
		}
	}

	// Out-of-scope Vault mount must fail closed!
	if _, err := hv.Fetch(context.Background(), "unapproved_mount/root"); err == nil {
		t.Fatal("expected unallowed Vault mount to fail closed")
	}

	// 3. GCP Secret Manager Provider (project allowlist + payload decode)
	rawJSON, _ := json.Marshal(map[string]string{"username": "gcp_admin", "password": "gcp-secret-val"})
	mockGCP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ya29.mock-gcp-token" {
			http.Error(w, "unauthenticated", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"payload": map[string]string{
				"data": base64.StdEncoding.EncodeToString(rawJSON),
			},
		})
	}))
	defer mockGCP.Close()

	gcp := &GCPSecretManagerProvider{
		AllowedProjects: []string{"my-gcp-proj"},
		BaseAPIURL:      mockGCP.URL,
		StaticToken:     "ya29.mock-gcp-token",
		HTTPClient:      mockGCP.Client(),
	}
	gcpSec, err := gcp.Fetch(context.Background(), "my-gcp-proj/timedgate-prod-db")
	if err != nil {
		t.Fatalf("GCPSecretManagerProvider: %v", err)
	}
	if string(gcpSec.Username) != "gcp_admin" || string(gcpSec.Password) != "gcp-secret-val" {
		t.Fatalf("unexpected GCP secret: %+v", gcpSec)
	}
	// Disallowed GCP project must fail closed!
	if _, err := gcp.Fetch(context.Background(), "evil-gcp-proj/secret"); err == nil {
		t.Fatal("expected disallowed GCP project to fail closed")
	}

	// 4. Empty AllowedMounts & remote http:// VAULT_ADDR must fail closed!
	emptyMountsHV := &HashiCorpVaultProvider{Addr: "https://vault.internal:8200", Token: "hvs.tok"}
	if _, err := emptyMountsHV.Fetch(context.Background(), "secret/timedgate/db"); err == nil {
		t.Fatal("expected empty AllowedMounts to fail closed")
	}
	httpHV := &HashiCorpVaultProvider{Addr: "http://vault.internal:8200", Token: "hvs.tok", AllowedMounts: []string{"secret"}}
	if _, err := httpHV.Fetch(context.Background(), "secret/timedgate/db"); err == nil {
		t.Fatal("expected plaintext http:// VAULT_ADDR to fail closed")
	}

	// 5. Azure Key Vault IMDS token caching + zeroizable JSON string decoding
	imdsHits := 0
	mockIMDS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		imdsHits++
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "az-managed-tok",
			"expires_in":   "3600",
		})
	}))
	defer mockIMDS.Close()

	az := &AzureKeyVaultProvider{
		IMDSEndpt:  mockIMDS.URL,
		HTTPClient: mockIMDS.Client(),
	}
	tok1, err := az.getAccessToken(context.Background())
	if err != nil || tok1 != "az-managed-tok" {
		t.Fatalf("getAccessToken 1: %v (%q)", err, tok1)
	}
	tok2, err := az.getAccessToken(context.Background())
	if err != nil || tok2 != "az-managed-tok" {
		t.Fatalf("getAccessToken 2: %v (%q)", err, tok2)
	}
	if imdsHits != 1 {
		t.Fatalf("expected Azure IMDS token to be cached across calls (hits=%d, want 1)", imdsHits)
	}

	cred, err := parseSecretJSON([]byte(`{"username":"pg_ro","password":"s3cr\"et\u0021","database":"prod"}`))
	if err != nil {
		t.Fatalf("parseSecretJSON: %v", err)
	}
	if string(cred.Username) != "pg_ro" || string(cred.Password) != "s3cr\"et!" || string(cred.Database) != "prod" {
		t.Fatalf("unexpected decoded credential: user=%q pass=%q db=%q", cred.Username, cred.Password, cred.Database)
	}
	cred.Zeroize()
}

func TestEphemeralSSHCAFailClosedPrincipalAllowlist(t *testing.T) {
	// Empty AllowedPrincipals denies privileged principals (root, wheel, sudo, admin)
	def := EphemeralSSHCAProvider{}
	for _, priv := range []string{"root", "ROOT", "wheel", "sudo", "admin"} {
		if _, err := def.Fetch(context.Background(), "ephemeral/"+priv); err == nil {
			t.Fatalf("expected privileged principal %q to be denied when AllowedPrincipals is empty", priv)
		}
	}
	if cred, err := def.Fetch(context.Background(), "ephemeral/ubuntu"); err != nil {
		t.Fatalf("expected non-privileged principal ubuntu to succeed: %v", err)
	} else {
		cred.Zeroize()
	}

	// Configured AllowedPrincipals enforces exact match (and allows root ONLY if explicitly listed)
	strict := EphemeralSSHCAProvider{AllowedPrincipals: []string{"deploy", "ubuntu"}}
	if _, err := strict.Fetch(context.Background(), "ephemeral/ec2-user"); err == nil {
		t.Fatal("expected unlisted principal ec2-user to be denied when AllowedPrincipals is set")
	}
	if _, err := strict.Fetch(context.Background(), "ephemeral/root"); err == nil {
		t.Fatal("expected root to be denied when not in AllowedPrincipals")
	}
	if cred, err := strict.Fetch(context.Background(), "ephemeral/deploy"); err != nil {
		t.Fatalf("expected allowlisted principal deploy to succeed: %v", err)
	} else {
		cred.Zeroize()
	}

	allowRoot := EphemeralSSHCAProvider{AllowedPrincipals: []string{"root"}}
	if cred, err := allowRoot.Fetch(context.Background(), "ephemeral/root"); err != nil {
		t.Fatalf("expected explicitly allowlisted root principal to succeed: %v", err)
	} else {
		cred.Zeroize()
	}
}

func TestGCPAndAzureShortTTL401InvalidationAndPooledClients(t *testing.T) {
	// 1. Pooled metadata clients on GCP & Azure
	gcpPool := &GCPSecretManagerProvider{}
	if gcpPool.metadataClient() != gcpPool.metadataClient() {
		t.Fatal("expected GCP metadataClient to reuse pooled *http.Client")
	}
	if tr, ok := gcpPool.metadataClient().Transport.(*http.Transport); !ok || tr.Proxy != nil || tr.MaxIdleConns != 4 {
		t.Fatalf("unexpected GCP metadata transport: %+v", tr)
	}
	azPool := &AzureKeyVaultProvider{}
	if azPool.metadataClient() != azPool.metadataClient() {
		t.Fatal("expected Azure metadataClient to reuse pooled *http.Client")
	}
	if tr, ok := azPool.metadataClient().Transport.(*http.Transport); !ok || tr.Proxy != nil || tr.MaxIdleConns != 4 {
		t.Fatalf("unexpected Azure metadata transport: %+v", tr)
	}

	// 2. GCP short-TTL honoring + HTTP 401 token invalidation & retry once
	var gcpMetaCalls atomic.Int32
	mockGCPMeta := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := gcpMetaCalls.Add(1)
		tok := "ya29.stale"
		if n > 1 {
			tok = "ya29.fresh"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": tok,
			"expires_in":   30, // short TTL (< 120s) MUST NOT be inflated to 300s!
		})
	}))
	defer mockGCPMeta.Close()

	rawSecret, _ := json.Marshal(map[string]string{"username": "gcp_u", "password": "gcp_p"})
	var gcpAPICalls atomic.Int32
	mockGCPAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gcpAPICalls.Add(1)
		if r.Header.Get("Authorization") != "Bearer ya29.fresh" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"payload": map[string]string{
				"data": base64.StdEncoding.EncodeToString(rawSecret),
			},
		})
	}))
	defer mockGCPAPI.Close()

	gcp := &GCPSecretManagerProvider{
		AllowedProjects: []string{"my-gcp-proj"},
		MetadataURL:     mockGCPMeta.URL,
		BaseAPIURL:      mockGCPAPI.URL,
		HTTPClient:      mockGCPAPI.Client(),
	}
	// First check short-TTL refreshAt (expires_in=30 => leeway=15s => refreshAt <= now+20s, never +240s!)
	tok, err := gcp.getAccessToken(context.Background())
	if err != nil || tok != "ya29.stale" {
		t.Fatalf("initial GCP token fetch failed: tok=%q err=%v", tok, err)
	}
	if time.Until(gcp.refreshAt) > 20*time.Second || time.Until(gcp.cachedExp) > 35*time.Second {
		t.Fatalf("short GCP TTL was inflated: exp=%v refreshAt=%v", time.Until(gcp.cachedExp), time.Until(gcp.refreshAt))
	}

	// Fetch hits 401 with ya29.stale -> clears cached token -> fetches ya29.fresh -> succeeds!
	sec, err := gcp.Fetch(context.Background(), "my-gcp-proj/db-secret")
	if err != nil {
		t.Fatalf("expected GCP 401 retry to succeed, got %v", err)
	}
	if string(sec.Username) != "gcp_u" || string(sec.Password) != "gcp_p" {
		t.Fatalf("unexpected GCP cred: %q / %q", sec.Username, sec.Password)
	}
	sec.Zeroize()
	if gcpMetaCalls.Load() != 2 || gcpAPICalls.Load() != 2 {
		t.Fatalf("expected 2 metadata calls & 2 API calls on 401 refresh, got meta=%d api=%d", gcpMetaCalls.Load(), gcpAPICalls.Load())
	}

	// 3. Azure serialized refresh + HTTP 401 cache invalidation & retry once
	var azIMDSCalls, azKVCalls atomic.Int32
	azRT := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Metadata") == "true" {
			n := azIMDSCalls.Add(1)
			tok := "az-stale-tok"
			if n > 1 {
				tok = "az-fresh-tok"
			}
			time.Sleep(15 * time.Millisecond)
			body, _ := json.Marshal(map[string]any{"access_token": tok, "expires_in": "40"})
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body)), Header: make(http.Header)}, nil
		}
		azKVCalls.Add(1)
		if r.Header.Get("Authorization") != "Bearer az-fresh-tok" {
			return &http.Response{StatusCode: http.StatusUnauthorized, Body: io.NopCloser(bytes.NewReader(nil)), Header: make(http.Header)}, nil
		}
		body := `{"value":"{\"username\":\"az_u\",\"password\":\"az_p\"}"}`
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader([]byte(body))), Header: make(http.Header)}, nil
	})
	az := &AzureKeyVaultProvider{
		IMDSEndpt:  "http://169.254.169.254/metadata/identity/oauth2/token",
		HTTPClient: &http.Client{Transport: azRT},
	}

	// Concurrent getAccessToken calls must serialize cleanly into 1 IMDS call!
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = az.getAccessToken(context.Background())
		}()
	}
	wg.Wait()
	if azIMDSCalls.Load() != 1 {
		t.Fatalf("expected serialized Azure IMDS refresh (1 call), got %d", azIMDSCalls.Load())
	}

	// Fetch hits 401 with az-stale-tok -> invalidates -> fetches az-fresh-tok -> succeeds!
	azCred, err := az.Fetch(context.Background(), "my-vault-1/prod-db")
	if err != nil {
		t.Fatalf("expected Azure 401 retry to succeed, got %v", err)
	}
	if string(azCred.Username) != "az_u" || string(azCred.Password) != "az_p" {
		t.Fatalf("unexpected Azure cred: %q / %q", azCred.Username, azCred.Password)
	}
	azCred.Zeroize()
	if azIMDSCalls.Load() != 2 || azKVCalls.Load() != 2 {
		t.Fatalf("expected 2 IMDS & 2 KV calls on 401 retry, got imds=%d kv=%d", azIMDSCalls.Load(), azKVCalls.Load())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestHashiCorpVaultPathAndAddrHardening(t *testing.T) {
	hv := &HashiCorpVaultProvider{
		Addr:          "https://vault.internal:8200",
		Token:         "hvs.tok",
		AllowedMounts: []string{"secret"},
	}
	for _, badPath := range []string{
		"secret/",
		"secret//foo",
		"secret/foo/",
		"secret/foo//bar",
		"secret/./foo",
		"secret/foo/./bar",
		"secret/.",
		"secret/../other",
	} {
		if _, err := hv.Fetch(context.Background(), badPath); err == nil {
			t.Fatalf("expected invalid Vault path %q to be rejected", badPath)
		}
	}

	for _, badAddr := range []string{
		"https://vault.internal:8200?foo=bar",
		"https://vault.internal:8200#frag",
		"https://user:pass@vault.internal:8200",
		"ftp://vault.internal:8200",
	} {
		h := &HashiCorpVaultProvider{Addr: badAddr, Token: "hvs.tok", AllowedMounts: []string{"secret"}}
		if _, err := h.Fetch(context.Background(), "secret/timedgate/db"); err == nil {
			t.Fatalf("expected invalid VAULT_ADDR %q to be rejected", badAddr)
		}
	}
}
