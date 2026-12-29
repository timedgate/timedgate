package awsauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestEC2IMDSv2AutoRefreshBeforeExpiry(t *testing.T) {
	var credCalls atomic.Int32
	baseNow := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	curNow := baseNow

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/latest/api/token":
			if r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds") == "" {
				t.Error("missing IMDSv2 TTL header")
			}
			_, _ = w.Write([]byte("imds-v2-session-tok"))
		case r.URL.Path == "/latest/meta-data/iam/security-credentials/":
			if r.Header.Get("X-aws-ec2-metadata-token") != "imds-v2-session-tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte("TimedGateConnectorRole"))
		case r.URL.Path == "/latest/meta-data/iam/security-credentials/TimedGateConnectorRole":
			n := credCalls.Add(1)
			exp := curNow.Add(10 * time.Minute).Format(time.RFC3339)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"AccessKeyId":     "ASIA_KEY_" + string(rune('0'+n)),
				"SecretAccessKey": "SECRET",
				"Token":           "STS_TOK_" + string(rune('0'+n)),
				"Expiration":      exp,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	t.Setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "")

	prov := &Provider{
		HTTPClient:   srv.Client(),
		IMDSEndpoint: srv.URL,
		NowFunc:      func() time.Time { return curNow },
	}

	c1, err := prov.Resolve(context.Background())
	if err != nil {
		t.Fatalf("initial IMDSv2 resolve failed: %v", err)
	}
	if c1.AccessKeyID != "ASIA_KEY_1" {
		t.Fatalf("unexpected key: %s", c1.AccessKeyID)
	}

	// Within cache window (3m elapsed, 7m left > 5m buffer) -> must reuse cached token!
	curNow = baseNow.Add(3 * time.Minute)
	c2, err := prov.Resolve(context.Background())
	if err != nil || c2.AccessKeyID != "ASIA_KEY_1" || credCalls.Load() != 1 {
		t.Fatalf("expected cached token reuse, got %s (calls=%d)", c2.AccessKeyID, credCalls.Load())
	}

	// Within 5m expiry buffer (6m elapsed, 4m left < 5m buffer) -> MUST refresh automatically!
	curNow = baseNow.Add(6 * time.Minute)
	c3, err := prov.Resolve(context.Background())
	if err != nil || c3.AccessKeyID != "ASIA_KEY_2" || credCalls.Load() != 2 {
		t.Fatalf("expected automatic STS refresh before expiry, got %s (calls=%d, err=%v)", c3.AccessKeyID, credCalls.Load(), err)
	}
}
