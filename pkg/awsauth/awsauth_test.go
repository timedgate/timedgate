package awsauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestIRSAWebIdentityAndPodIdentityAndStrictExpiration(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	now := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)

	tmpDir := t.TempDir()
	jwtFile := filepath.Join(tmpDir, "web-identity-token")
	if err := os.WriteFile(jwtFile, []byte("eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.mock.sig\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	stsCalls := 0
	mockSTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stsCalls++
		if err := r.ParseForm(); err != nil {
			t.Fatalf("ParseForm: %v", err)
		}
		if r.Form.Get("Action") != "AssumeRoleWithWebIdentity" || r.Form.Get("RoleArn") != "arn:aws:iam::123456789012:role/eks-connector" {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if !strings.HasPrefix(r.Form.Get("WebIdentityToken"), "eyJ") {
			http.Error(w, "missing jwt", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte(`<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleWithWebIdentityResult>
    <Credentials>
      <AccessKeyId>ASIAIRSAEXAMPLE12345</AccessKeyId>
      <SecretAccessKey>irsaSecretExampleKey987654321</SecretAccessKey>
      <SessionToken>FwoGZXIvYXdzEBYaDMockToken</SessionToken>
      <Expiration>2026-12-06T16:00:00Z</Expiration>
    </Credentials>
  </AssumeRoleWithWebIdentityResult>
</AssumeRoleWithWebIdentityResponse>`))
	}))
	defer mockSTS.Close()

	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", jwtFile)
	t.Setenv("AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/eks-connector")

	p := &Provider{
		STSEndpoint: mockSTS.URL,
		HTTPClient:  mockSTS.Client(),
		NowFunc:     func() time.Time { return now },
	}
	creds, err := p.Resolve(context.Background())
	if err != nil {
		t.Fatalf("IRSA Resolve failed: %v", err)
	}
	if creds.AccessKeyID != "ASIAIRSAEXAMPLE12345" || creds.Expiration.IsZero() {
		t.Fatalf("unexpected IRSA creds: %+v", creds)
	}
	// Cached call should not hit STS again within TTL
	if _, err := p.Resolve(context.Background()); err != nil || stsCalls != 1 {
		t.Fatalf("expected cached IRSA creds (stsCalls=%d, err=%v)", stsCalls, err)
	}

	// Test Pod Identity + malformed Expiration rejection (must fail closed, never cache zero-time!)
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", "")
	t.Setenv("AWS_ROLE_ARN", "")

	podTokFile := filepath.Join(tmpDir, "pod-id-token")
	_ = os.WriteFile(podTokFile, []byte("eks-pod-auth-token-xyz"), 0o600)

	badExp := true
	mockPodID := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "eks-pod-auth-token-xyz" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if badExp {
			_, _ = w.Write([]byte(`{"AccessKeyId":"ASIAPOD1","SecretAccessKey":"sec","Token":"tok","Expiration":"not-a-timestamp"}`))
			return
		}
		_, _ = w.Write([]byte(`{"AccessKeyId":"ASIAPOD1","SecretAccessKey":"sec","Token":"tok","Expiration":"2026-12-06T16:30:00Z"}`))
	}))
	defer mockPodID.Close()

	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", mockPodID.URL+"/v1/credentials")
	t.Setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", podTokFile)

	p2 := &Provider{
		IMDSEndpoint: "http://127.0.0.1:1", // unreachable fallback
		HTTPClient:   mockPodID.Client(),
		NowFunc:      func() time.Time { return now },
	}
	if _, err := p2.Resolve(context.Background()); err == nil {
		t.Fatal("expected malformed Expiration timestamp to fail closed rather than caching zero Expiration")
	}
	badExp = false
	podCreds, err := p2.Resolve(context.Background())
	if err != nil || podCreds.AccessKeyID != "ASIAPOD1" {
		t.Fatalf("expected Pod Identity credentials after valid Expiration: creds=%+v err=%v", podCreds, err)
	}

	// Test SigV4 path segment encoding for S3 vs non-S3
	s3Req, _ := http.NewRequest(http.MethodPut, "https://bucket.s3.us-east-1.amazonaws.com/sessions/org_1/file%20with:colon+plus.guac", nil)
	s3Req.URL.Path = "/sessions/org_1/file with:colon+plus.guac"
	if got := canonicalURIPath(s3Req, "s3"); got != "/sessions/org_1/file%20with%3Acolon%2Bplus.guac" {
		t.Fatalf("unexpected S3 canonicalURIPath: %q", got)
	}
	kmsReq, _ := http.NewRequest(http.MethodPost, "https://kms.us-east-1.amazonaws.com/", nil)
	if got := canonicalURIPath(kmsReq, "kms"); got != "/" {
		t.Fatalf("unexpected root KMS canonicalURIPath: %q", got)
	}
}

func TestExplicitWorkloadIdentityFailsClosedNeverIMDS(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", "")
	t.Setenv("AWS_ROLE_ARN", "")
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", "")
	t.Setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", "")
	t.Setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "")

	var imdsHits atomic.Int32
	mockIMDS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		imdsHits.Add(1)
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/latest/api/token":
			_, _ = w.Write([]byte("imds-tok"))
		case r.URL.Path == "/latest/meta-data/iam/security-credentials/":
			_, _ = w.Write([]byte("NodeInstanceRole"))
		default:
			_ = json.NewEncoder(w).Encode(map[string]string{
				"AccessKeyId": "ASIANODE", "SecretAccessKey": "sec", "Token": "tok",
				"Expiration": time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
			})
		}
	}))
	defer mockIMDS.Close()

	// 1. Failing EKS IRSA must NOT fall through to EC2 IMDSv2
	tmpDir := t.TempDir()
	jwtFile := filepath.Join(tmpDir, "jwt")
	_ = os.WriteFile(jwtFile, []byte("jwt-token"), 0o600)
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", jwtFile)
	t.Setenv("AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/pod-role")

	pIRSA := &Provider{
		STSEndpoint:  "http://127.0.0.1:1",
		IMDSEndpoint: mockIMDS.URL,
		HTTPClient:   mockIMDS.Client(),
	}
	if _, err := pIRSA.Resolve(context.Background()); err == nil {
		t.Fatal("expected failing IRSA to fail closed")
	}
	if imdsHits.Load() != 0 {
		t.Fatalf("IRSA failure leaked to EC2 IMDSv2 (%d hits)", imdsHits.Load())
	}

	// 2. Disallowed external AWS_CONTAINER_CREDENTIALS_FULL_URI must record explicit error and NOT hit IMDSv2
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", "")
	t.Setenv("AWS_ROLE_ARN", "")
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://evil.attacker.example/creds")
	pPodBadURI := &Provider{IMDSEndpoint: mockIMDS.URL, HTTPClient: mockIMDS.Client()}
	if _, err := pPodBadURI.Resolve(context.Background()); err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("expected explicit rejection error for disallowed Pod Identity URI, got %v", err)
	}
	if imdsHits.Load() != 0 {
		t.Fatalf("disallowed Pod Identity URI fell through to IMDSv2 (%d hits)", imdsHits.Load())
	}

	// 3. Missing AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE must surface error and NOT hit IMDSv2
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://127.0.0.1:1/creds")
	t.Setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", filepath.Join(tmpDir, "nonexistent-auth-token"))
	if _, err := pPodBadURI.Resolve(context.Background()); err == nil || !strings.Contains(err.Error(), "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE") {
		t.Fatalf("expected explicit error for unreadable auth token file, got %v", err)
	}
	if imdsHits.Load() != 0 {
		t.Fatalf("Pod Identity token file failure fell through to IMDSv2 (%d hits)", imdsHits.Load())
	}

	// 4. Failing ECS Relative URI must NOT fall through to IMDSv2
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", "")
	t.Setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", "")
	t.Setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "/v2/credentials/task-1")
	pECS := &Provider{ECSEndpoint: "http://127.0.0.1:1", IMDSEndpoint: mockIMDS.URL, HTTPClient: mockIMDS.Client()}
	if _, err := pECS.Resolve(context.Background()); err == nil {
		t.Fatal("expected failing ECS Task Role to fail closed")
	}
	if imdsHits.Load() != 0 {
		t.Fatalf("ECS failure leaked to EC2 IMDSv2 (%d hits)", imdsHits.Load())
	}
}

func TestSingleflightLockFreeRefreshFreshNowAndPooledClient(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", "")
	t.Setenv("AWS_ROLE_ARN", "")
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", "")
	t.Setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "")

	// Pooled metadata client check
	pPool := &Provider{}
	cA := pPool.metadataClient()
	cB := pPool.metadataClient()
	if cA != cB {
		t.Fatal("expected metadataClient() to reuse a single pooled *http.Client")
	}
	tr, ok := cA.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil || tr.MaxIdleConns != 4 {
		t.Fatalf("unexpected metadataClient transport config: %+v", tr)
	}

	// Singleflight + context-aware waiting
	release := make(chan struct{})
	started := make(chan struct{})
	var httpCalls atomic.Int32
	baseNow := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if httpCalls.Add(1) == 1 {
			close(started)
			<-release
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"AccessKeyId": "ASIASF1", "SecretAccessKey": "sec", "Token": "tok",
			"Expiration": baseNow.Add(30 * time.Minute).Format(time.RFC3339),
		})
	}))
	defer srv.Close()

	t.Setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "/v2/creds")
	p := &Provider{
		ECSEndpoint: srv.URL,
		HTTPClient:  srv.Client(),
		NowFunc:     func() time.Time { return baseNow },
	}

	var wg sync.WaitGroup
	errs := make(chan error, 5)
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			creds, err := p.Resolve(context.Background())
			if err != nil {
				errs <- err
				return
			}
			if creds.AccessKeyID != "ASIASF1" {
				errs <- os.ErrInvalid
			}
		}()
	}

	<-started
	// A caller with a short timeout MUST unblock immediately while leader is in-flight!
	shortCtx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := p.Resolve(shortCtx); err == nil {
		t.Fatal("expected short-deadline caller to return context.DeadlineExceeded while refresh is blocked")
	}

	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Resolve error: %v", err)
	}
	if httpCalls.Load() != 1 {
		t.Fatalf("expected singleflight to coalesce 5 callers into 1 HTTP call, got %d", httpCalls.Load())
	}

	// Fresh p.now() check: advance clock during failed refresh so cached creds have <15s remaining -> must NOT return stale creds!
	var curNowMu sync.Mutex
	curNow := baseNow.Add(29 * time.Minute) // 60s left (< 5m triggers refresh)
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Simulate slow network attempt advancing clock by 50s -> only 10s left (< 15s threshold)!
		curNowMu.Lock()
		curNow = curNow.Add(50 * time.Second)
		curNowMu.Unlock()
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failSrv.Close()

	p.ECSEndpoint = failSrv.URL
	p.HTTPClient = failSrv.Client()
	p.NowFunc = func() time.Time {
		curNowMu.Lock()
		defer curNowMu.Unlock()
		return curNow
	}
	// Keep cachedSource matching the same source key for this test
	p.mu.Lock()
	p.cachedSource = p.selectSource().key
	p.mu.Unlock()

	if _, err := p.Resolve(context.Background()); err == nil {
		t.Fatal("expected stale cached creds (<15s left after fresh p.now()) to fail closed")
	}
}

func TestSigV4HardeningAndHygiene(t *testing.T) {
	now := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)

	// 1. Dynamically signs ALL x-amz-* headers and deletes stale X-Amz-Security-Token when SessionToken == ""
	req, _ := http.NewRequest(http.MethodPut, "https://bucket.s3.us-east-1.amazonaws.com/dir/a%2Fb?a=z&a=a&a=m&b=1", nil)
	req.Header.Set("X-Amz-Security-Token", "stale-token")
	req.Header.Set("x-amz-object-lock-mode", "COMPLIANCE")
	req.Header.Set("x-amz-checksum-sha256", "abc123==")

	SignRequest(req, []byte("hello"), Credentials{AccessKeyID: "AKIA1", SecretAccessKey: "SEC1"}, "us-east-1", "s3", now)

	if req.Header.Get("X-Amz-Security-Token") != "" {
		t.Fatal("expected stale X-Amz-Security-Token header to be deleted when SessionToken is empty")
	}
	auth := req.Header.Get("Authorization")
	wantSigned := "SignedHeaders=host;x-amz-checksum-sha256;x-amz-content-sha256;x-amz-date;x-amz-object-lock-mode,"
	if !strings.Contains(auth, wantSigned) {
		t.Fatalf("expected all x-amz-* headers signed in sorted order (%q), got %q", wantSigned, auth)
	}

	// 2. Duplicate query key sort by (key, value) tuple
	if got := canonicalQueryString(req); got != "a=a&a=m&a=z&b=1" {
		t.Fatalf("expected query sorted by (key, value), got %q", got)
	}

	// 3. Preserve pre-encoded %2F for S3 and double-encode for non-S3 services
	if got := canonicalURIPath(req, "s3"); got != "/dir/a%2Fb" {
		t.Fatalf("expected S3 canonicalURIPath to preserve %%2F, got %q", got)
	}
	if got := canonicalURIPath(req, "execute-api"); got != "/dir/a%252Fb" {
		t.Fatalf("expected non-S3 canonicalURIPath to double-encode %%2F -> %%252F, got %q", got)
	}

	// 4. Reject malicious IMDSv2 role name containing traversal
	if isValidIMDSRoleName("../admin") || isValidIMDSRoleName("role?x=1") || isValidIMDSRoleName("role\r\n") {
		t.Fatal("expected invalid IMDSv2 role names to be rejected")
	}

	// 5. readBoundedFile rejects FIFO immediately without blocking (O_NONBLOCK + IsRegular)
	fifoPath := filepath.Join(t.TempDir(), "test.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err == nil {
		if _, err := readBoundedFile(fifoPath, 1024); err == nil {
			t.Fatal("expected readBoundedFile to reject FIFO")
		}
	}
}
