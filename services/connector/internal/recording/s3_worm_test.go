package recording

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestS3WORMUploadHeadersAndSigV4(t *testing.T) {
	var gotAuth, gotLock, gotRetain, gotChecksum string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotLock = r.Header.Get("x-amz-object-lock-mode")
		gotRetain = r.Header.Get("x-amz-object-lock-retain-until-date")
		gotChecksum = r.Header.Get("x-amz-checksum-sha256")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	up := &S3WORMUploader{
		Bucket:        "acme-worm-bucket",
		Region:        "us-east-1",
		Endpoint:      srv.URL,
		AccessKeyID:   "AKIAEXAMPLE123",
		SecretKey:     "SecretKeyExample456",
		RetentionDays: 365,
		LockMode:      "COMPLIANCE",
		HTTPClient:    srv.Client(),
	}
	shaHex, err := up.PutWORMObject(context.Background(), "timedgate/org1/sess1.guac", []byte("4.size,1.0,4.1280,3.720;"))
	if err != nil {
		t.Fatalf("PutWORMObject failed: %v", err)
	}
	if len(shaHex) != 64 {
		t.Fatalf("expected 64-char sha256 hex, got %q", shaHex)
	}
	if !strings.HasPrefix(gotAuth, "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE123/") {
		t.Fatalf("missing SigV4 Authorization header: %q", gotAuth)
	}
	if gotLock != "COMPLIANCE" || gotRetain == "" || gotChecksum == "" {
		t.Fatalf("missing WORM/checksum headers: lock=%q retain=%q checksum=%q", gotLock, gotRetain, gotChecksum)
	}
}

func TestS3WORMRetriesTransient503AndFailsFastOn403(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if n < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("SlowDown"))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	up := &S3WORMUploader{
		Bucket: "acme-worm", Region: "us-east-1", Endpoint: srv.URL,
		AccessKeyID: "AKIA123", SecretKey: "SEC456", SessionToken: "TOK789",
		MaxRetries: 3, BaseBackoff: 5 * time.Millisecond, HTTPClient: srv.Client(),
	}
	if _, err := up.PutWORMObject(context.Background(), "org/s1.guac", []byte("data")); err != nil {
		t.Fatalf("expected retry recovery on 3rd attempt, got %v", err)
	}
	if hits.Load() != 3 {
		t.Fatalf("expected 3 attempts, got %d", hits.Load())
	}

	// 403 AccessDenied must NOT burn retries — fail fast on attempt 1!
	var denyHits atomic.Int32
	denySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		denyHits.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer denySrv.Close()
	up.Endpoint = denySrv.URL
	up.HTTPClient = denySrv.Client()
	if _, err := up.PutWORMObject(context.Background(), "org/s2.guac", []byte("data")); err == nil {
		t.Fatal("expected 403 error")
	}
	if denyHits.Load() != 1 {
		t.Fatalf("expected fast fail on 403 (1 attempt), got %d", denyHits.Load())
	}
}

func TestS3WORMMultipartStreamingLargeRecording(t *testing.T) {
	var initCalled, completeCalled bool
	var partCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case r.Method == http.MethodPost && q.Has("uploads"):
			initCalled = true
			if r.Header.Get("x-amz-object-lock-mode") != "GOVERNANCE" {
				t.Errorf("missing Object Lock header on CreateMultipartUpload")
			}
			_, _ = w.Write([]byte(`<InitiateMultipartUploadResult><UploadId>up-123</UploadId></InitiateMultipartUploadResult>`))
		case r.Method == http.MethodPut && q.Get("uploadId") == "up-123":
			partCount.Add(1)
			w.Header().Set("ETag", `"etag-part-`+q.Get("partNumber")+`"`)
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && q.Get("uploadId") == "up-123":
			completeCalled = true
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<CompleteMultipartUploadResult><ETag>"final-etag-123"</ETag></CompleteMultipartUploadResult>`))
		default:
			t.Errorf("unexpected S3 request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	up := &S3WORMUploader{
		Bucket: "acme-worm", Region: "us-east-1", Endpoint: srv.URL,
		AccessKeyID: "AKIA123", SecretKey: "SEC456",
		PartSize: 1024, MaxRetries: 2, BaseBackoff: 5 * time.Millisecond, HTTPClient: srv.Client(),
	}
	mw := up.NewMultipartWriter(context.Background(), "sessions/org1/big-rdp.guac")
	// Write 2.5 KiB -> triggers 2 full 1 KiB parts + 1 final 512 B part on Close!
	for i := 0; i < 5; i++ {
		if _, err := mw.Write(make([]byte, 512)); err != nil {
			t.Fatalf("Write #%d failed: %v", i, err)
		}
	}
	shaHex, err := mw.Close()
	if err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if !initCalled || !completeCalled || partCount.Load() != 3 || len(shaHex) != 64 {
		t.Fatalf("multipart mismatch: init=%v complete=%v parts=%d sha=%s", initCalled, completeCalled, partCount.Load(), shaHex)
	}
}

func TestS3WORMMultipartStickyWriteErrAndAbort(t *testing.T) {
	var abortCalled, completeCalled, putObjectCalled atomic.Bool
	var part2Calls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case r.Method == http.MethodPost && q.Has("uploads"):
			_, _ = w.Write([]byte(`<InitiateMultipartUploadResult><UploadId>up-abort-1</UploadId></InitiateMultipartUploadResult>`))
		case r.Method == http.MethodPut && q.Get("uploadId") == "up-abort-1":
			if q.Get("partNumber") == "1" {
				w.Header().Set("ETag", `"etag-1"`)
				w.WriteHeader(http.StatusOK)
				return
			}
			part2Calls.Add(1)
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`<Error><Code>AccessDenied</Code></Error>`))
		case r.Method == http.MethodDelete && q.Get("uploadId") == "up-abort-1":
			abortCalled.Store(true)
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && q.Get("uploadId") == "up-abort-1":
			completeCalled.Store(true)
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPut && q.Get("uploadId") == "":
			putObjectCalled.Store(true)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	up := &S3WORMUploader{
		Bucket: "acme-worm", Region: "us-east-1", Endpoint: srv.URL,
		AccessKeyID: "AKIA123", SecretKey: "SEC456",
		PartSize: 1024, MaxRetries: 2, BaseBackoff: 2 * time.Millisecond, HTTPClient: srv.Client(),
	}
	mw := up.NewMultipartWriter(context.Background(), "sessions/org1/corrupt.guac")

	// Part 1 succeeds
	if _, err := mw.Write(make([]byte, 1024)); err != nil {
		t.Fatalf("part 1 write failed: %v", err)
	}
	// Part 2 fails with 403 -> sets sticky writeErr
	if _, err := mw.Write(make([]byte, 1024)); err == nil {
		t.Fatal("expected part 2 write to fail")
	}
	callsAfterPart2 := part2Calls.Load()
	// Subsequent write must immediately fail with sticky error without hitting S3 again
	if n, err := mw.Write(make([]byte, 1024)); err == nil || n != 0 {
		t.Fatalf("expected sticky writeErr with 0 bytes written, got n=%d err=%v", n, err)
	}
	if part2Calls.Load() != callsAfterPart2 {
		t.Fatalf("subsequent Write hit S3 despite sticky writeErr")
	}
	// Close MUST abort multipart upload and NEVER call CompleteMultipartUpload or PutObject
	if sha, err := mw.Close(); err == nil || sha != "" {
		t.Fatalf("expected Close to return sticky writeErr and empty sha, got sha=%q err=%v", sha, err)
	}
	if !abortCalled.Load() {
		t.Fatal("expected AbortMultipartUpload DELETE to be called on Close after write error")
	}
	if completeCalled.Load() || putObjectCalled.Load() {
		t.Fatalf("must NEVER seal partial recording: complete=%v putObject=%v", completeCalled.Load(), putObjectCalled.Load())
	}
}

func TestS3WORMCompleteMultipartHTTP200ErrorDetection(t *testing.T) {
	// Case 1: HTTP 200 with leading whitespace + <Error><Code>InternalError</Code></Error> retries and recovers!
	var completeAttempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case r.Method == http.MethodPost && q.Has("uploads"):
			_, _ = w.Write([]byte(`<InitiateMultipartUploadResult><UploadId>up-200err</UploadId></InitiateMultipartUploadResult>`))
		case r.Method == http.MethodPut && q.Get("uploadId") == "up-200err":
			w.Header().Set("ETag", `"etag-1"`)
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && q.Get("uploadId") == "up-200err":
			if completeAttempts.Add(1) == 1 {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("   \n\t<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>InternalError</Code><Message>transient</Message></Error>"))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("  \n<CompleteMultipartUploadResult><ETag>\"ok-etag\"</ETag></CompleteMultipartUploadResult>"))
		}
	}))
	defer srv.Close()

	up := &S3WORMUploader{
		Bucket: "acme-worm", Region: "us-east-1", Endpoint: srv.URL,
		AccessKeyID: "AKIA123", SecretKey: "SEC456",
		PartSize: 512, MaxRetries: 3, BaseBackoff: 2 * time.Millisecond, HTTPClient: srv.Client(),
	}
	mw := up.NewMultipartWriter(context.Background(), "sessions/org1/retry200.guac")
	if _, err := mw.Write(make([]byte, 700)); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	if _, err := mw.Close(); err != nil {
		t.Fatalf("expected CompleteMultipartUpload to recover from HTTP 200 InternalError, got %v", err)
	}
	if completeAttempts.Load() != 2 {
		t.Fatalf("expected 2 CompleteMultipartUpload attempts, got %d", completeAttempts.Load())
	}

	// Case 2: HTTP 200 with non-retryable <Error><Code>AccessDenied</Code></Error> fails fast and aborts!
	var abortCalled atomic.Bool
	var denyCompleteAttempts atomic.Int32
	denySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case r.Method == http.MethodPost && q.Has("uploads"):
			_, _ = w.Write([]byte(`<InitiateMultipartUploadResult><UploadId>up-deny</UploadId></InitiateMultipartUploadResult>`))
		case r.Method == http.MethodPut && q.Get("uploadId") == "up-deny":
			w.Header().Set("ETag", `"etag-1"`)
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && q.Get("uploadId") == "up-deny":
			denyCompleteAttempts.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("\n<Error><Code>AccessDenied</Code><Message>nope</Message></Error>"))
		case r.Method == http.MethodDelete && q.Get("uploadId") == "up-deny":
			abortCalled.Store(true)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer denySrv.Close()

	up.Endpoint = denySrv.URL
	up.HTTPClient = denySrv.Client()
	mw2 := up.NewMultipartWriter(context.Background(), "sessions/org1/deny200.guac")
	if _, err := mw2.Write(make([]byte, 700)); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	if _, err := mw2.Close(); err == nil || !strings.Contains(err.Error(), "AccessDenied") {
		t.Fatalf("expected HTTP 200 AccessDenied error, got %v", err)
	}
	if denyCompleteAttempts.Load() != 1 || !abortCalled.Load() {
		t.Fatalf("expected fast fail (attempts=%d) and abort (%v)", denyCompleteAttempts.Load(), abortCalled.Load())
	}
}

func TestS3WORMValidationZeroByteAndLazyCredsProvider(t *testing.T) {
	// Config & key validation
	badConfigs := []*S3WORMUploader{
		{Bucket: "UPPERCASE", Region: "us-east-1", AccessKeyID: "k", SecretKey: "s"},
		{Bucket: "bad..bucket", Region: "us-east-1", AccessKeyID: "k", SecretKey: "s"},
		{Bucket: "192.168.1.1", Region: "us-east-1", AccessKeyID: "k", SecretKey: "s"},
		{Bucket: "valid-bucket", Region: "evil.com#us-east-1", AccessKeyID: "k", SecretKey: "s"},
		{Bucket: "valid-bucket", Region: "us-east-1", LockMode: "INVALID", AccessKeyID: "k", SecretKey: "s"},
		{Bucket: "valid-bucket", Region: "us-east-1", Endpoint: "http://s3.remote.example", AccessKeyID: "k", SecretKey: "s"},
	}
	for i, cfg := range badConfigs {
		if _, err := cfg.PutWORMObject(context.Background(), "sessions/a.guac", []byte("x")); err == nil {
			t.Fatalf("case %d: expected invalid config bucket=%q region=%q lock=%q endpoint=%q to be rejected", i, cfg.Bucket, cfg.Region, cfg.LockMode, cfg.Endpoint)
		}
	}

	var gotPath string
	var putCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		putCount.Add(1)
		gotPath = r.URL.RawPath
		if gotPath == "" {
			gotPath = r.URL.EscapedPath()
		}
		if r.Header.Get("x-amz-object-lock-mode") != "GOVERNANCE" {
			t.Errorf("missing lock header on PUT")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	up := &S3WORMUploader{
		Bucket: "valid-bucket", Region: "us-east-1", Endpoint: srv.URL,
		AccessKeyID: "AKIA123", SecretKey: "SEC456", HTTPClient: srv.Client(),
	}
	for _, badKey := range []string{"", "a?b=1", "a#frag", "sessions/../secret", "sessions/a\nb"} {
		if _, err := up.PutWORMObject(context.Background(), badKey, []byte("x")); err == nil {
			t.Fatalf("expected invalid S3 key %q to be rejected", badKey)
		}
	}

	// RFC-3986 path segment encoding
	if _, err := up.PutWORMObject(context.Background(), "sessions/org 1/file:a+b.guac", []byte("x")); err != nil {
		t.Fatalf("expected valid key with special chars to succeed, got %v", err)
	}
	if gotPath != "/sessions/org%201/file%3Aa%2Bb.guac" {
		t.Fatalf("expected RFC-3986 encoded path, got %q", gotPath)
	}

	// 0-byte Close() uploads a 0-byte WORM object so the key exists in S3
	before := putCount.Load()
	mw := up.NewMultipartWriter(context.Background(), "sessions/org1/empty.guac")
	sha, err := mw.Close()
	if err != nil {
		t.Fatalf("0-byte Close failed: %v", err)
	}
	if sha != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatalf("unexpected 0-byte sha256: %q", sha)
	}
	if putCount.Load() != before+1 {
		t.Fatalf("expected 0-byte Close to perform PutWORMObject")
	}

	// Lazy persistent CredsProvider when CredsProvider == nil
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIADYNAMIC1")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "SECDYNAMIC1")
	upLazy := &S3WORMUploader{
		Bucket: "valid-bucket", Region: "us-east-1", Endpoint: srv.URL, HTTPClient: srv.Client(),
	}
	if _, err := upLazy.resolveCreds(context.Background()); err != nil {
		t.Fatalf("resolveCreds 1 failed: %v", err)
	}
	firstProv := upLazy.defaultCreds
	if firstProv == nil {
		t.Fatal("expected lazy defaultCreds to be initialized and retained")
	}
	if _, err := upLazy.resolveCreds(context.Background()); err != nil {
		t.Fatalf("resolveCreds 2 failed: %v", err)
	}
	if upLazy.defaultCreds != firstProv {
		t.Fatal("expected lazy defaultCreds pointer to be reused across calls")
	}
}
