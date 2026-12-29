package doctor

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDoctorCatchesCustomerMisconfigurationsWithFixes(t *testing.T) {
	// Simulated Relay reporting a 120-second host clock drift!
	relaySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"server_time_unix": time.Now().Unix() - 120})
	}))
	defer relaySrv.Close()

	// Simulated dead-letter failed S3 upload in recordings dir
	recDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(recDir, "sess1.guac.upload-failed.json"), []byte(`{"err":"403"}`), 0o600)

	results := RunPreflight(context.Background(), Config{
		GuacdAddr:     "127.0.0.1:1", // unreachable guacd
		IDPJWKSURL:    "http://insecure.okta.com/keys",
		RelayHealth:   relaySrv.URL,
		AllowedCIDRs:  "not-a-cidr",
		RecordingsDir: recDir,
		VaultPrefix:   "timedgate", // missing trailing slash
	})

	if len(results) != 6 {
		t.Fatalf("expected 6 diagnostic checks, got %d", len(results))
	}
	for _, r := range results {
		if r.Passed {
			t.Fatalf("expected check %s to fail under messy misconfig, but it passed", r.Name)
		}
		if strings.TrimSpace(r.Fix) == "" {
			t.Fatalf("check %s failed without an actionable Fix remediation message!", r.Name)
		}
	}
}
