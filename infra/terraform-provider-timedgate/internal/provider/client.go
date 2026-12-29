package provider

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	defaultAPIURL    = "https://api.timedgate.com"
	defaultUserAgent = "terraform-provider-timedgate/1.0"
	maxErrBodyBytes  = 512
	maxRetryAfter    = 30 * time.Second
)

// ValidateAPIURL validates and normalizes the TimedGate Control Plane URL.
// It fails closed on cleartext http:// unless the host is strictly loopback (127.0.0.1, ::1, or localhost),
// and rejects embedded userinfo, query parameters, and fragments.
func ValidateAPIURL(rawURL string) (string, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return defaultAPIURL, nil
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid api_url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	host := u.Hostname()
	if scheme == "" || u.Host == "" || host == "" {
		return "", fmt.Errorf("invalid api_url %q: must include scheme and host", rawURL)
	}
	if u.User != nil {
		return "", fmt.Errorf("invalid api_url: embedded userinfo is not allowed")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("invalid api_url: query strings and fragments are not allowed")
	}
	switch scheme {
	case "https":
	case "http":
		if !isLoopbackHost(host) {
			return "", fmt.Errorf("invalid api_url %q: cleartext http:// is only permitted for loopback hosts (127.0.0.1, ::1, localhost)", rawURL)
		}
	default:
		return "", fmt.Errorf("invalid api_url %q: unsupported scheme %q (must be https)", rawURL, u.Scheme)
	}
	u.Scheme = scheme
	return strings.TrimRight(u.String(), "/"), nil
}

func isLoopbackHost(host string) bool {
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "127.0.0.1", "::1", "localhost":
		return true
	default:
		return false
	}
}

// APIClient performs authenticated REST CRUD calls against the TimedGate Control Plane using a Service Account API Key (`tg_live_*`),
// enforcing TLS 1.2+ transport security, honoring HTTP 429 Retry-After headers (delta-seconds and RFC 9110 HTTP-date),
// and applying jittered exponential backoff for transient 502/503/504 errors on idempotent requests.
type APIClient struct {
	BaseURL    string
	APIKey     string
	UserAgent  string
	HTTPClient *http.Client
	MaxRetries int
}

func NewAPIClient(baseURL, apiKey string) (*APIClient, error) {
	validatedURL, err := ValidateAPIURL(baseURL)
	if err != nil {
		return nil, err
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	return &APIClient{
		BaseURL:   validatedURL,
		APIKey:    strings.TrimSpace(apiKey),
		UserAgent: defaultUserAgent,
		HTTPClient: &http.Client{
			Timeout:   15 * time.Second,
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		MaxRetries: 4,
	}, nil
}

func (c *APIClient) Do(ctx context.Context, method, path string, reqBody any, out any) (int, error) {
	return c.DoWithIdempotencyKey(ctx, method, path, "", reqBody, out)
}

func (c *APIClient) DoWithIdempotencyKey(ctx context.Context, method, path, idempotencyKey string, reqBody any, out any) (int, error) {
	var payload []byte
	if reqBody != nil {
		var err error
		payload, err = json.Marshal(reqBody)
		if err != nil {
			return 0, err
		}
	}
	maxAttempts := c.MaxRetries + 1
	if maxAttempts < 1 {
		maxAttempts = 1
	}

	ua := strings.TrimSpace(c.UserAgent)
	if ua == "" {
		ua = defaultUserAgent
	}
	idemKey := strings.TrimSpace(idempotencyKey)

	var lastCode int
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		var rdr io.Reader
		if payload != nil {
			rdr = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, rdr)
		if err != nil {
			return 0, err
		}
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", ua)
		if idemKey != "" {
			req.Header.Set("Idempotency-Key", idemKey)
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := c.HTTPClient.Do(req)
		if err != nil {
			return 0, err
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
		_ = resp.Body.Close()
		if readErr != nil {
			return resp.StatusCode, fmt.Errorf("read response body: %w", readErr)
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if out != nil && len(raw) > 0 {
				if err := json.Unmarshal(raw, out); err != nil {
					return resp.StatusCode, err
				}
			}
			return resp.StatusCode, nil
		}

		lastCode = resp.StatusCode
		var apiErr struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		}
		if json.Unmarshal(raw, &apiErr) == nil && apiErr.Message != "" {
			lastErr = fmt.Errorf("[%s] %s", apiErr.Code, truncateDiagString(apiErr.Message, maxErrBodyBytes))
		} else {
			lastErr = fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncateDiagString(string(raw), maxErrBodyBytes))
		}

		if !isRetryableStatus(resp.StatusCode, method, idemKey) || attempt == maxAttempts-1 {
			return lastCode, lastErr
		}

		wait := computeRetryWait(attempt, resp.Header.Get("Retry-After"), time.Now())
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return lastCode, ctx.Err()
		case <-timer.C:
		}
	}
	return lastCode, lastErr
}

func isRetryableStatus(statusCode int, method, idempotencyKey string) bool {
	if statusCode == http.StatusTooManyRequests {
		return true
	}
	if statusCode != http.StatusBadGateway &&
		statusCode != http.StatusServiceUnavailable &&
		statusCode != http.StatusGatewayTimeout {
		return false
	}
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodHead, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	case http.MethodPost:
		return idempotencyKey != ""
	default:
		return false
	}
}

func computeRetryWait(attempt int, retryAfterHeader string, now time.Time) time.Duration {
	if d, ok := parseRetryAfter(retryAfterHeader, now); ok {
		return d
	}
	base := time.Duration(250*(1<<attempt)) * time.Millisecond
	if base > 10*time.Second {
		base = 10 * time.Second
	}
	// Apply +/-25% random jitter to prevent synchronized retry storms across parallel Terraform resources.
	jitter := 0.75 + rand.Float64()*0.5
	return time.Duration(float64(base) * jitter)
}

// parseRetryAfter supports both delta-seconds and RFC 9110 HTTP-date formats, clamped to [0, 30s].
func parseRetryAfter(header string, now time.Time) (time.Duration, bool) {
	ra := strings.TrimSpace(header)
	if ra == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(ra); err == nil {
		if secs < 0 {
			return 0, true
		}
		d := time.Duration(secs) * time.Second
		if d > maxRetryAfter {
			d = maxRetryAfter
		}
		return d, true
	}
	if ts, err := http.ParseTime(ra); err == nil {
		d := ts.Sub(now)
		if d < 0 {
			return 0, true
		}
		if d > maxRetryAfter {
			d = maxRetryAfter
		}
		return d, true
	}
	return 0, false
}

func truncateDiagString(s string, maxBytes int) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) <= maxBytes {
		return trimmed
	}
	return trimmed[:maxBytes] + "... (truncated)"
}

func escapeSeg(id string) string {
	return url.PathEscape(strings.TrimSpace(id))
}
