package recording

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/timedgate/timedgate/pkg/awsauth"
)

var (
	reS3Bucket = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	reS3Region = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d+$`)
)

// S3WORMUploader streams sealed .guac recordings straight to Customer BYO S3
// with Object Lock (GOVERNANCE/COMPLIANCE), SHA-256 integrity checksums,
// dynamic ECS/EC2 IMDSv2 STS credential refresh, and streaming Multipart Upload
// so 4-hour 1080p RDP sessions (200 MB–1.2 GB) use flat ~8 MiB RAM and zero tmpfs bloat.
type S3WORMUploader struct {
	Bucket            string
	Region            string
	Endpoint          string // Optional override for tests/MinIO
	AllowInsecureHTTP bool   // Optional explicit opt-in for non-loopback http:// endpoints (dev only)
	AccessKeyID       string // Optional static override; otherwise resolved dynamically via CredsProvider
	SecretKey         string
	SessionToken      string
	CredsProvider     *awsauth.Provider
	RetentionDays     int
	LockMode          string // GOVERNANCE | COMPLIANCE
	PartSize          int    // Multipart flush chunk size (default 8 MiB; S3 min is 5 MiB)
	MaxRetries        int    // Default 3 attempts on transient 429/5xx/network errors
	BaseBackoff       time.Duration
	HTTPClient        *http.Client

	stateMu      sync.Mutex
	defaultCreds *awsauth.Provider
	defaultCli   *http.Client
}

func (u *S3WORMUploader) httpClient() *http.Client {
	if u.HTTPClient != nil {
		return u.HTTPClient
	}
	u.stateMu.Lock()
	defer u.stateMu.Unlock()
	if u.defaultCli == nil {
		u.defaultCli = &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return u.defaultCli
}

func (u *S3WORMUploader) resolveCreds(ctx context.Context) (awsauth.Credentials, error) {
	if u.AccessKeyID != "" && u.SecretKey != "" {
		return awsauth.Credentials{
			AccessKeyID:     u.AccessKeyID,
			SecretAccessKey: u.SecretKey,
			SessionToken:    u.SessionToken,
		}, nil
	}
	u.stateMu.Lock()
	prov := u.CredsProvider
	if prov == nil {
		if u.defaultCreds == nil {
			u.defaultCreds = &awsauth.Provider{HTTPClient: u.HTTPClient}
		}
		prov = u.defaultCreds
	}
	u.stateMu.Unlock()
	return prov.Resolve(ctx)
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "127.0.0.1" || h == "::1" || h == "localhost"
}

func (u *S3WORMUploader) validateConfig() error {
	if !reS3Bucket.MatchString(u.Bucket) || strings.Contains(u.Bucket, "..") || net.ParseIP(u.Bucket) != nil {
		return fmt.Errorf("invalid S3 bucket name %q", u.Bucket)
	}
	if !reS3Region.MatchString(u.Region) {
		return fmt.Errorf("invalid S3 region %q", u.Region)
	}
	if u.LockMode != "" && u.LockMode != "GOVERNANCE" && u.LockMode != "COMPLIANCE" {
		return fmt.Errorf("invalid S3 Object Lock mode %q (want GOVERNANCE or COMPLIANCE)", u.LockMode)
	}
	if ep := strings.TrimSpace(u.Endpoint); ep != "" {
		parsed, err := url.Parse(ep)
		if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			return fmt.Errorf("invalid S3 endpoint URL %q", u.Endpoint)
		}
		switch strings.ToLower(parsed.Scheme) {
		case "https":
		case "http":
			if !u.AllowInsecureHTTP && !isLoopbackHost(parsed.Hostname()) {
				return fmt.Errorf("insecure http:// S3 endpoint %q requires loopback or AllowInsecureHTTP", u.Endpoint)
			}
		default:
			return fmt.Errorf("unsupported S3 endpoint scheme %q", parsed.Scheme)
		}
	}
	return nil
}

func validateAndEncodeS3Key(key string) (string, error) {
	if strings.ContainsAny(key, "?#\\") || strings.Contains(key, "..") {
		return "", fmt.Errorf("invalid S3 object key %q", key)
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c < 0x20 || c == 0x7f {
			return "", fmt.Errorf("S3 object key %q contains control characters", key)
		}
	}
	cleanKey := strings.TrimPrefix(key, "/")
	if cleanKey == "" {
		return "", errors.New("S3 object key must not be empty")
	}
	segs := strings.Split(cleanKey, "/")
	for i, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("invalid S3 object key segment in %q", key)
		}
		segs[i] = awsauth.URIEncode(seg)
	}
	return strings.Join(segs, "/"), nil
}

func (u *S3WORMUploader) endpointURL(key, rawQuery string) (urlStr, host string, err error) {
	if err := u.validateConfig(); err != nil {
		return "", "", err
	}
	encodedKey, err := validateAndEncodeS3Key(key)
	if err != nil {
		return "", "", err
	}
	host = fmt.Sprintf("%s.s3.%s.amazonaws.com", u.Bucket, u.Region)
	urlStr = fmt.Sprintf("https://%s/%s", host, encodedKey)
	if ep := strings.TrimSpace(u.Endpoint); ep != "" {
		parsed, _ := url.Parse(ep)
		urlStr = strings.TrimRight(ep, "/") + "/" + encodedKey
		host = parsed.Host
	}
	if rawQuery != "" {
		urlStr += "?" + rawQuery
	}
	return urlStr, host, nil
}

func (u *S3WORMUploader) lockHeaders(now time.Time) (mode, retainUntil string) {
	retDays := u.RetentionDays
	if retDays <= 0 {
		retDays = 365
	}
	retainUntil = now.Add(time.Duration(retDays) * 24 * time.Hour).Format("2006-01-02T15:04:05Z")
	mode = u.LockMode
	if mode == "" {
		mode = "GOVERNANCE"
	}
	return mode, retainUntil
}

// PutWORMObject uploads bytes to s3://<Bucket>/<key> with S3 Object Lock, SHA-256 verification,
// and exponential backoff retries on transient S3 throttling (429/503) or network glitches.
func (u *S3WORMUploader) PutWORMObject(ctx context.Context, key string, data []byte) (string, error) {
	if err := u.validateConfig(); err != nil {
		return "", err
	}
	if _, err := validateAndEncodeS3Key(key); err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	shaHex := hex.EncodeToString(sum[:])
	shaB64 := base64.StdEncoding.EncodeToString(sum[:])

	_, err := u.doWithRetry(ctx, func() (*http.Request, error) {
		now := time.Now().UTC()
		mode, retainUntil := u.lockHeaders(now)
		urlStr, host, err := u.endpointURL(key, "")
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, urlStr, bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		req.Host = host
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("x-amz-checksum-sha256", shaB64)
		req.Header.Set("x-amz-object-lock-mode", mode)
		req.Header.Set("x-amz-object-lock-retain-until-date", retainUntil)
		return req, nil
	}, data)
	if err != nil {
		return "", err
	}
	return shaHex, nil
}

// MultipartWriter streams arbitrary-size recordings (e.g. 1.2 GB 4-hr RDP sessions) to S3 WORM
// in fixed-size parts with flat memory usage, falling back to single PutObject for small sessions.
type MultipartWriter struct {
	u         *S3WORMUploader
	ctx       context.Context
	key       string
	partSize  int
	mu        sync.Mutex
	buf       bytes.Buffer
	fullHash  hash.Hash
	uploadID  string
	parts     []completedPart
	totalSize int64
	writeErr  error
	closed    bool
}

type completedPart struct {
	XMLName        xml.Name `xml:"Part"`
	PartNumber     int      `xml:"PartNumber"`
	ETag           string   `xml:"ETag"`
	ChecksumSHA256 string   `xml:"ChecksumSHA256,omitempty"`
}

func (u *S3WORMUploader) NewMultipartWriter(ctx context.Context, key string) *MultipartWriter {
	ps := u.PartSize
	if ps <= 0 {
		ps = 8 * 1024 * 1024 // 8 MiB default (exceeds S3 5 MiB minimum)
	}
	return &MultipartWriter{
		u:        u,
		ctx:      ctx,
		key:      key,
		partSize: ps,
		fullHash: sha256.New(),
	}
}

func (w *MultipartWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return 0, io.ErrClosedPipe
	}
	if w.writeErr != nil {
		return 0, w.writeErr
	}
	_, _ = w.fullHash.Write(p)
	w.totalSize += int64(len(p))
	_, _ = w.buf.Write(p)

	for w.buf.Len() >= w.partSize {
		chunk := make([]byte, w.partSize)
		_, _ = w.buf.Read(chunk)
		if err := w.flushPartLocked(chunk); err != nil {
			w.writeErr = err
			return 0, err
		}
	}
	return len(p), nil
}

func (w *MultipartWriter) flushPartLocked(chunk []byte) error {
	if w.uploadID == "" {
		if err := w.initiateMultipartLocked(); err != nil {
			return err
		}
	}
	partNum := len(w.parts) + 1
	sum := sha256.Sum256(chunk)
	shaHex := hex.EncodeToString(sum[:])
	shaB64 := base64.StdEncoding.EncodeToString(sum[:])
	query := fmt.Sprintf("partNumber=%d&uploadId=%s", partNum, awsauth.URIEncode(w.uploadID))

	respHdr, err := w.u.doWithRetry(w.ctx, func() (*http.Request, error) {
		urlStr, host, err := w.u.endpointURL(w.key, query)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(w.ctx, http.MethodPut, urlStr, bytes.NewReader(chunk))
		if err != nil {
			return nil, err
		}
		req.Host = host
		req.Header.Set("x-amz-checksum-sha256", shaB64)
		return req, nil
	}, chunk)
	if err != nil {
		return fmt.Errorf("S3 UploadPart #%d failed: %w", partNum, err)
	}
	etag := respHdr.Get("ETag")
	if etag == "" {
		etag = `"` + shaHex[:32] + `"`
	}
	w.parts = append(w.parts, completedPart{PartNumber: partNum, ETag: etag, ChecksumSHA256: shaB64})
	return nil
}

func (w *MultipartWriter) initiateMultipartLocked() error {
	var bodyBytes []byte
	_, err := w.u.doWithRetryBody(w.ctx, func() (*http.Request, error) {
		now := time.Now().UTC()
		mode, retainUntil := w.u.lockHeaders(now)
		urlStr, host, err := w.u.endpointURL(w.key, "uploads=")
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(w.ctx, http.MethodPost, urlStr, nil)
		if err != nil {
			return nil, err
		}
		req.Host = host
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("x-amz-checksum-algorithm", "SHA256")
		req.Header.Set("x-amz-object-lock-mode", mode)
		req.Header.Set("x-amz-object-lock-retain-until-date", retainUntil)
		return req, nil
	}, nil, &bodyBytes, nil)
	if err != nil {
		return fmt.Errorf("S3 CreateMultipartUpload failed: %w", err)
	}
	var initRes struct {
		UploadId string `xml:"UploadId"`
	}
	if err := xml.Unmarshal(bytes.TrimSpace(bodyBytes), &initRes); err != nil || initRes.UploadId == "" {
		return fmt.Errorf("S3 CreateMultipartUpload invalid XML response: %s", string(bodyBytes))
	}
	w.uploadID = initRes.UploadId
	return nil
}

func (w *MultipartWriter) abortMultipartLocked() error {
	if w.uploadID == "" {
		return nil
	}
	uploadID := w.uploadID
	w.uploadID = ""

	abortCtx := w.ctx
	var cancel context.CancelFunc
	if abortCtx == nil || abortCtx.Err() != nil {
		abortCtx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
	}
	query := "uploadId=" + awsauth.URIEncode(uploadID)
	_, err := w.u.doWithRetryBody(abortCtx, func() (*http.Request, error) {
		urlStr, host, err := w.u.endpointURL(w.key, query)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(abortCtx, http.MethodDelete, urlStr, nil)
		if err != nil {
			return nil, err
		}
		req.Host = host
		return req, nil
	}, nil, nil, nil)
	return err
}

func validateCompleteMultipartBody(body []byte) (retryable bool, err error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return false, errors.New("S3 CompleteMultipartUpload returned empty XML body")
	}
	var s3Err struct {
		XMLName xml.Name `xml:"Error"`
		Code    string   `xml:"Code"`
		Message string   `xml:"Message"`
	}
	if err := xml.Unmarshal(trimmed, &s3Err); err == nil && s3Err.XMLName.Local == "Error" {
		code := strings.TrimSpace(s3Err.Code)
		isRetryable := code == "InternalError" || code == "SlowDown" || code == "ServiceUnavailable"
		return isRetryable, fmt.Errorf("S3 CompleteMultipartUpload HTTP 200 Error (%s): %s", code, strings.TrimSpace(s3Err.Message))
	}
	var res struct {
		XMLName xml.Name `xml:"CompleteMultipartUploadResult"`
		ETag    string   `xml:"ETag"`
	}
	if err := xml.Unmarshal(trimmed, &res); err != nil || res.XMLName.Local != "CompleteMultipartUploadResult" || strings.TrimSpace(res.ETag) == "" {
		return false, fmt.Errorf("S3 CompleteMultipartUpload invalid XML response: %s", string(trimmed))
	}
	return false, nil
}

// Close seals either the single PutObject (for small/0-byte sessions) or CompleteMultipartUpload (for large sessions)
// and returns the full SHA-256 hex digest of the entire stream. If any prior Write failed, Close aborts any open
// multipart upload and returns the sticky error without ever sealing a partial or corrupted recording.
func (w *MultipartWriter) Close() (string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		if w.writeErr != nil {
			return "", w.writeErr
		}
		return w.sha256HexLocked(), nil
	}
	w.closed = true

	if w.writeErr != nil {
		if w.uploadID != "" {
			_ = w.abortMultipartLocked()
		}
		return "", w.writeErr
	}

	if w.uploadID == "" {
		// Entire session fit inside 1 chunk (including 0-byte sessions) — single-shot PutWORMObject so key always exists in S3!
		shaHex, err := w.u.PutWORMObject(w.ctx, w.key, w.buf.Bytes())
		if err != nil {
			w.writeErr = err
			return "", err
		}
		return shaHex, nil
	}

	if w.buf.Len() > 0 {
		if err := w.flushPartLocked(w.buf.Bytes()); err != nil {
			w.writeErr = err
			_ = w.abortMultipartLocked()
			return "", err
		}
		w.buf.Reset()
	}

	type completeReq struct {
		XMLName xml.Name        `xml:"CompleteMultipartUpload"`
		Parts   []completedPart `xml:"Part"`
	}
	xmlBody, _ := xml.Marshal(completeReq{Parts: w.parts})
	query := "uploadId=" + awsauth.URIEncode(w.uploadID)

	var respBody []byte
	_, err := w.u.doWithRetryBody(w.ctx, func() (*http.Request, error) {
		urlStr, host, err := w.u.endpointURL(w.key, query)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(w.ctx, http.MethodPost, urlStr, bytes.NewReader(xmlBody))
		if err != nil {
			return nil, err
		}
		req.Host = host
		req.Header.Set("Content-Type", "application/xml")
		return req, nil
	}, xmlBody, &respBody, validateCompleteMultipartBody)
	if err != nil {
		w.writeErr = err
		_ = w.abortMultipartLocked()
		return "", fmt.Errorf("S3 CompleteMultipartUpload failed: %w", err)
	}
	return w.sha256HexLocked(), nil
}

func (w *MultipartWriter) sha256HexLocked() string {
	return hex.EncodeToString(w.fullHash.Sum(nil))
}

func (w *MultipartWriter) SHA256Hex() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.sha256HexLocked()
}

func (w *MultipartWriter) PartsUploaded() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.parts)
}

func (w *MultipartWriter) BytesWritten() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.totalSize
}

func (u *S3WORMUploader) doWithRetry(ctx context.Context, buildReq func() (*http.Request, error), payload []byte) (http.Header, error) {
	return u.doWithRetryBody(ctx, buildReq, payload, nil, nil)
}

func (u *S3WORMUploader) doWithRetryBody(
	ctx context.Context,
	buildReq func() (*http.Request, error),
	payload []byte,
	outBody *[]byte,
	checkBody func([]byte) (retryable bool, err error),
) (http.Header, error) {
	attempts := u.MaxRetries
	if attempts <= 0 {
		attempts = 3
	}
	backoff := u.BaseBackoff
	if backoff <= 0 {
		backoff = 500 * time.Millisecond
	}
	cli := u.httpClient()

	var lastErr error
	for attempt := 1; attempt <= attempts; attempt++ {
		creds, err := u.resolveCreds(ctx)
		if err != nil {
			return nil, fmt.Errorf("resolve AWS credentials for S3 WORM: %w", err)
		}
		req, err := buildReq()
		if err != nil {
			return nil, err
		}
		awsauth.SignRequest(req, payload, creds, u.Region, "s3", time.Now().UTC())

		resp, err := cli.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("S3 request failed: %w", err)
			if attempt < attempts {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(backoff * time.Duration(1<<(attempt-1))):
				}
				continue
			}
			return nil, lastErr
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		_ = resp.Body.Close()
		if resp.StatusCode < 300 {
			if checkBody != nil {
				retryable, berr := checkBody(body)
				if berr != nil {
					lastErr = berr
					if !retryable || attempt == attempts {
						return nil, lastErr
					}
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-time.After(backoff * time.Duration(1<<(attempt-1))):
					}
					continue
				}
			}
			if outBody != nil {
				*outBody = body
			}
			return resp.Header, nil
		}
		lastErr = fmt.Errorf("S3 HTTP %d: %s", resp.StatusCode, string(body))
		retryable := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		if !retryable || attempt == attempts {
			return nil, lastErr
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(backoff * time.Duration(1<<(attempt-1))):
		}
	}
	return nil, lastErr
}
