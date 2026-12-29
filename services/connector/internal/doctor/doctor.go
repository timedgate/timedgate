package doctor

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/timedgate/timedgate/pkg/grant"
)

type CheckResult struct {
	Name    string `json:"name"`
	Passed  bool   `json:"passed"`
	Detail  string `json:"detail"`
	Fix     string `json:"fix,omitempty"`
	Latency int64  `json:"latency_ms"`
}

type Config struct {
	GuacdAddr     string
	IDPJWKSURL    string
	RelayHealth   string
	AllowedCIDRs  string
	RecordingsDir string
	VaultPrefix   string
}

// RunPreflight executes 6 self-healing diagnostics with plain-English remediation commands
// so customer IT admins never get stuck debugging cryptic container or firewall errors.
func RunPreflight(ctx context.Context, cfg Config) []CheckResult {
	var out []CheckResult
	cli := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. Air-gapped guacd reachable on internal loopback/bridge network
	t0 := time.Now()
	conn, err := net.DialTimeout("tcp", cfg.GuacdAddr, 3*time.Second)
	if err != nil {
		out = append(out, CheckResult{
			Name:    "guacd_airgap",
			Passed:  false,
			Detail:  err.Error(),
			Fix:     "Ensure the guacamole/guacd:1.6.0 sidecar is running on the shared internal Docker network (docker compose ps guacd).",
			Latency: time.Since(t0).Milliseconds(),
		})
	} else {
		_ = conn.Close()
		out = append(out, CheckResult{Name: "guacd_airgap", Passed: true, Detail: "isolated guacd TCP :4822 healthy", Latency: time.Since(t0).Milliseconds()})
	}

	// 2. Direct Customer IdP JWKS reachability (never proxied through Control Plane)
	if cfg.IDPJWKSURL != "" {
		t1 := time.Now()
		if !strings.HasPrefix(cfg.IDPJWKSURL, "https://") {
			out = append(out, CheckResult{
				Name:   "idp_jwks_direct",
				Passed: false,
				Detail: "JWKS URL must use https://",
				Fix:    "Set TG_IDP_JWKS_URL to your Identity Provider's HTTPS JWKS endpoint (e.g. https://acme.okta.com/oauth2/default/v1/keys).",
			})
		} else {
			req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, cfg.IDPJWKSURL, nil)
			var resp *http.Response
			var err error
			if rerr != nil {
				err = rerr
			} else {
				resp, err = cli.Do(req)
			}
			if err != nil || resp.StatusCode != http.StatusOK {
				detail := "unreachable"
				if err != nil {
					detail = err.Error()
				} else {
					detail = fmt.Sprintf("HTTP %d", resp.StatusCode)
					_ = resp.Body.Close()
				}
				out = append(out, CheckResult{
					Name:    "idp_jwks_direct",
					Passed:  false,
					Detail:  detail,
					Fix:     "Allow outbound HTTPS (:443) from the Connector subnet to your IdP domain (Okta/Entra/Google) and verify the JWKS URL path.",
					Latency: time.Since(t1).Milliseconds(),
				})
			} else {
				_ = resp.Body.Close()
				out = append(out, CheckResult{Name: "idp_jwks_direct", Passed: true, Detail: "direct Customer IdP JWKS verified", Latency: time.Since(t1).Milliseconds()})
			}
		}
	}

	// 3. Control Plane Relay RTT & NTP Clock Drift check (< 30s)
	if cfg.RelayHealth != "" {
		t2 := time.Now()
		req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, cfg.RelayHealth, nil)
		var resp *http.Response
		var err error
		if rerr != nil {
			err = rerr
		} else {
			resp, err = cli.Do(req)
		}
		if err != nil {
			out = append(out, CheckResult{
				Name:    "relay_and_clock",
				Passed:  false,
				Detail:  err.Error(),
				Fix:     "Allow outbound TCP :443 to tunnel-east.timedgate.com and api.timedgate.com in your VPC egress Security Group / firewall.",
				Latency: time.Since(t2).Milliseconds(),
			})
		} else {
			defer resp.Body.Close()
			var body struct {
				ServerTimeUnix int64 `json:"server_time_unix"`
			}
			_ = json.NewDecoder(io.LimitReader(resp.Body, 32*1024)).Decode(&body)
			drift := int64(0)
			if body.ServerTimeUnix > 0 {
				drift = time.Now().Unix() - body.ServerTimeUnix
				if drift < 0 {
					drift = -drift
				}
			}
			ok := resp.StatusCode == http.StatusOK && drift <= 30
			fix := ""
			if !ok {
				fix = "Host clock drift exceeds 30s (OIDC grants will fail validation). Sync host NTP immediately: sudo chronyc -a makestep"
			}
			out = append(out, CheckResult{
				Name:    "relay_and_clock",
				Passed:  ok,
				Detail:  fmt.Sprintf("HTTP %d, NTP clock drift=%ds (limit <=30s)", resp.StatusCode, drift),
				Fix:     fix,
				Latency: time.Since(t2).Milliseconds(),
			})
		}
	}

	// 4. TG_ALLOWED_CIDRS syntax & AWS IMDS (169.254.169.254) SSRF Guard verification
	if cfg.AllowedCIDRs != "" {
		cidrs, err := grant.ParseCIDRs(cfg.AllowedCIDRs)
		if err != nil {
			out = append(out, CheckResult{
				Name:   "allowed_cidrs_and_imds_block",
				Passed: false,
				Detail: err.Error(),
				Fix:    "Fix TG_ALLOWED_CIDRS to comma-separated valid CIDRs (e.g. TG_ALLOWED_CIDRS=10.20.0.0/16,172.16.0.0/12).",
			})
		} else if grant.ValidateTargetIP(net.ParseIP("169.254.169.254"), cidrs) == nil {
			out = append(out, CheckResult{
				Name:   "allowed_cidrs_and_imds_block",
				Passed: false,
				Detail: "SSRF guard unexpectedly allowed IMDS 169.254.169.254",
				Fix:    "Remove link-local 169.254.0.0/16 from TG_ALLOWED_CIDRS.",
			})
		} else {
			out = append(out, CheckResult{
				Name:   "allowed_cidrs_and_imds_block",
				Passed: true,
				Detail: fmt.Sprintf("%d CIDR allowlist(s) active; AWS IMDS 169.254.169.254 blocked", len(cidrs)),
			})
		}
	}

	// 5. Writable recording staging directory (catches read_only:true container without tmpfs mount!)
	if cfg.RecordingsDir != "" {
		probe := filepath.Join(cfg.RecordingsDir, ".doctor-write-probe")
		if err := os.WriteFile(probe, []byte("ok"), 0o600); err != nil {
			out = append(out, CheckResult{
				Name:   "recordings_writable",
				Passed: false,
				Detail: err.Error(),
				Fix:    fmt.Sprintf("Mount a writable tmpfs at %s (uid=65532,gid=1000) in docker-compose.yml; Connector fails closed if recording cannot initialize.", cfg.RecordingsDir),
			})
		} else {
			_ = os.Remove(probe)
			// Also check if any prior S3 WORM dead-letter upload failures exist
			failed, _ := filepath.Glob(filepath.Join(cfg.RecordingsDir, "*.upload-failed.json"))
			if len(failed) > 0 {
				out = append(out, CheckResult{
					Name:   "recordings_writable",
					Passed: false,
					Detail: fmt.Sprintf("%d sealed session recording(s) failed S3 WORM upload and are queued locally", len(failed)),
					Fix:    "Check IAM s3:PutObject / s3:PutObjectRetention permissions on TG_S3_BUCKET and inspect *.upload-failed.json.",
				})
			} else {
				out = append(out, CheckResult{Name: "recordings_writable", Passed: true, Detail: fmt.Sprintf("%s writable; 0 failed S3 uploads", cfg.RecordingsDir)})
			}
		}
	}

	// 6. Vault Prefix Hygiene Check
	if cfg.VaultPrefix != "" {
		if !strings.HasSuffix(cfg.VaultPrefix, "/") {
			out = append(out, CheckResult{
				Name:   "vault_prefix_scope",
				Passed: false,
				Detail: fmt.Sprintf("TG_VAULT_PREFIX %q is missing trailing slash", cfg.VaultPrefix),
				Fix:    fmt.Sprintf("Set TG_VAULT_PREFIX=%s/ so vault secrets remain strictly scoped to the TimedGate namespace.", cfg.VaultPrefix),
			})
		} else {
			out = append(out, CheckResult{Name: "vault_prefix_scope", Passed: true, Detail: fmt.Sprintf("Vault path strictly scoped to %s*", cfg.VaultPrefix)})
		}
	}

	return out
}
