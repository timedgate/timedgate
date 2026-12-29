package vault

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

var (
	reVaultMount    = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	reVaultPath     = regexp.MustCompile(`^[a-zA-Z0-9/_.-]{1,256}$`)
	reGCPProjectID  = regexp.MustCompile(`^[a-z][a-z0-9-]{4,29}[a-z0-9]$`)
	reGCPSecretName = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,255}$`)
	reSSHPrincipal  = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_.-]{0,63}$`)
)

// HashiCorpVaultProvider fetches secrets from a customer-hosted HashiCorp Vault or OpenBao KV v2 (or KV v1)
// engine inside the customer's VPC (`vault://<mount>/<secret-path>`), failing closed when AllowedMounts is empty.
type HashiCorpVaultProvider struct {
	Addr              string // e.g. https://vault.internal:8200
	Token             string // X-Vault-Token
	Namespace         string // Optional Vault Enterprise namespace
	AllowedMounts     []string
	AllowInsecureHTTP bool
	HTTPClient        *http.Client

	clientOnce sync.Once
	defaultCli *http.Client
}

func (h *HashiCorpVaultProvider) httpClient() *http.Client {
	if h.HTTPClient != nil {
		return h.HTTPClient
	}
	h.clientOnce.Do(func() {
		h.defaultCli = &http.Client{
			Timeout: 8 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	})
	return h.defaultCli
}

func isLoopbackHTTPURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return h == "127.0.0.1" || h == "::1" || h == "localhost"
}

func validateVaultSecretPath(secretPath string) error {
	if secretPath == "" || !reVaultPath.MatchString(secretPath) || strings.Contains(secretPath, "..") {
		return errors.New("invalid vault secret path")
	}
	if strings.HasPrefix(secretPath, "/") || strings.HasSuffix(secretPath, "/") || strings.Contains(secretPath, "//") {
		return errors.New("vault secret path must not have leading, trailing, or consecutive slashes")
	}
	for _, seg := range strings.Split(secretPath, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return errors.New("vault secret path contains invalid segment")
		}
	}
	return nil
}

func (h *HashiCorpVaultProvider) Fetch(ctx context.Context, path string) (*TargetCredential, error) {
	parts := strings.SplitN(path, "/", 2)
	if len(parts) != 2 || !reVaultMount.MatchString(parts[0]) {
		return nil, fmt.Errorf("invalid vault path %q (want <mount>/<secret-path>)", path)
	}
	mount, secretPath := parts[0], strings.TrimSpace(parts[1])
	if err := validateVaultSecretPath(secretPath); err != nil {
		return nil, fmt.Errorf("invalid vault path %q: %w", path, err)
	}
	if len(h.AllowedMounts) == 0 {
		return nil, errors.New("HashiCorp Vault requires TG_VAULT_ALLOWED_MOUNTS allowlist (fail-closed)")
	}
	ok := false
	for _, m := range h.AllowedMounts {
		if m == mount {
			ok = true
			break
		}
	}
	if !ok {
		return nil, fmt.Errorf("HashiCorp Vault mount %q is not in TG_VAULT_ALLOWED_MOUNTS", mount)
	}
	addr := strings.TrimSpace(h.Addr)
	if addr == "" || strings.TrimSpace(h.Token) == "" {
		return nil, errors.New("HashiCorp Vault VAULT_ADDR and VAULT_TOKEN are required")
	}
	parsedAddr, err := url.Parse(addr)
	if err != nil || parsedAddr.Host == "" || parsedAddr.User != nil || parsedAddr.RawQuery != "" || parsedAddr.Fragment != "" {
		return nil, fmt.Errorf("invalid HashiCorp Vault VAULT_ADDR %q", h.Addr)
	}
	switch strings.ToLower(parsedAddr.Scheme) {
	case "https":
	case "http":
		if !h.AllowInsecureHTTP && os.Getenv("TG_VAULT_ALLOW_INSECURE_HTTP") != "1" && !isLoopbackHTTPURL(addr) {
			return nil, errors.New("HashiCorp Vault VAULT_ADDR must use https:// (set TG_VAULT_ALLOW_INSECURE_HTTP=1 only for local dev)")
		}
	default:
		return nil, fmt.Errorf("HashiCorp Vault VAULT_ADDR unsupported scheme %q (want https)", parsedAddr.Scheme)
	}

	urlStr := fmt.Sprintf("%s/v1/%s/data/%s", strings.TrimRight(addr, "/"), mount, secretPath)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Vault-Token", h.Token)
	if strings.TrimSpace(h.Namespace) != "" {
		req.Header.Set("X-Vault-Namespace", strings.TrimSpace(h.Namespace))
	}
	resp, err := h.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("HashiCorp Vault GET: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HashiCorp Vault HTTP %d", resp.StatusCode)
	}
	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return nil, err
	}
	defer clear(rawResp)

	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(rawResp, &env); err != nil {
		return nil, err
	}
	defer clear(env.Data)
	var kv2 struct {
		Data json.RawMessage `json:"data"`
	}
	if json.Unmarshal(env.Data, &kv2) == nil && len(kv2.Data) > 0 && string(kv2.Data) != "null" {
		defer clear(kv2.Data)
		return parseSecretJSON(kv2.Data)
	}
	return parseSecretJSON(env.Data)
}

// GCPSecretManagerProvider fetches secrets via GCE / GKE Workload Identity Metadata Server + GCP Secret Manager REST API
// (`gcp-sm://<project-id>/<secret-name>`), bypassing HTTP_PROXY for metadata calls and caching tokens in RAM.
type GCPSecretManagerProvider struct {
	AllowedProjects []string
	MetadataURL     string // Defaults to http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token
	BaseAPIURL      string // Defaults to https://secretmanager.googleapis.com
	StaticToken     string // Optional override for unit tests
	HTTPClient      *http.Client

	clientOnce sync.Once
	metaCli    *http.Client
	apiCli     *http.Client

	tokMu     sync.Mutex
	cachedTok string
	cachedExp time.Time
	refreshAt time.Time
}

func (g *GCPSecretManagerProvider) initClients() {
	g.clientOnce.Do(func() {
		g.metaCli = &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				Proxy:           nil,
				MaxIdleConns:    4,
				IdleConnTimeout: 30 * time.Second,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		g.apiCli = &http.Client{
			Timeout: 8 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	})
}

func (g *GCPSecretManagerProvider) metadataClient() *http.Client {
	if g.HTTPClient != nil {
		return g.HTTPClient
	}
	g.initClients()
	return g.metaCli
}

func (g *GCPSecretManagerProvider) apiClient() *http.Client {
	if g.HTTPClient != nil {
		return g.HTTPClient
	}
	g.initClients()
	return g.apiCli
}

func (g *GCPSecretManagerProvider) invalidateToken(badTok string) {
	g.tokMu.Lock()
	if g.cachedTok == badTok {
		g.cachedTok = ""
		g.cachedExp = time.Time{}
		g.refreshAt = time.Time{}
	}
	g.tokMu.Unlock()
}

func (g *GCPSecretManagerProvider) getAccessToken(ctx context.Context) (string, error) {
	if st := strings.TrimSpace(g.StaticToken); st != "" {
		return st, nil
	}
	g.tokMu.Lock()
	defer g.tokMu.Unlock()
	now := time.Now().UTC()
	if g.cachedTok != "" && now.Before(g.refreshAt) {
		return g.cachedTok, nil
	}
	metaURL := g.MetadataURL
	if metaURL == "" {
		metaURL = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
	}
	mReq, err := http.NewRequestWithContext(ctx, http.MethodGet, metaURL, nil)
	if err != nil {
		return "", err
	}
	mReq.Header.Set("Metadata-Flavor", "Google")
	mResp, err := g.metadataClient().Do(mReq)
	if err != nil {
		return "", fmt.Errorf("GCP metadata token fetch: %w", err)
	}
	defer mResp.Body.Close()
	if mResp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GCP metadata token HTTP %d", mResp.StatusCode)
	}
	rawTok, err := io.ReadAll(io.LimitReader(mResp.Body, 64*1024))
	if err != nil {
		return "", err
	}
	defer clear(rawTok)

	var tok struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(rawTok, &tok); err != nil || tok.AccessToken == "" {
		return "", errors.New("invalid GCP metadata access_token")
	}
	ttl := tok.ExpiresIn
	if ttl <= 0 {
		ttl = 60
	}
	ttlDur := time.Duration(ttl) * time.Second
	leeway := min(60*time.Second, ttlDur/2)

	now = time.Now().UTC()
	g.cachedTok = tok.AccessToken
	g.cachedExp = now.Add(ttlDur)
	g.refreshAt = g.cachedExp.Add(-leeway)
	return g.cachedTok, nil
}

func (g *GCPSecretManagerProvider) Fetch(ctx context.Context, path string) (*TargetCredential, error) {
	parts := strings.SplitN(path, "/", 2)
	if len(parts) != 2 || !reGCPProjectID.MatchString(parts[0]) || !reGCPSecretName.MatchString(parts[1]) {
		return nil, fmt.Errorf("invalid gcp-sm path %q (want <project-id>/<secret-name>)", path)
	}
	project, secretName := parts[0], parts[1]
	if len(g.AllowedProjects) == 0 {
		return nil, errors.New("GCP Secret Manager requires TG_GCP_ALLOWED_PROJECTS allowlist (fail-closed)")
	}
	allowed := false
	for _, p := range g.AllowedProjects {
		if p == project {
			allowed = true
			break
		}
	}
	if !allowed {
		return nil, fmt.Errorf("GCP project %q is not in TG_GCP_ALLOWED_PROJECTS allowlist", project)
	}

	apiBase := strings.TrimRight(g.BaseAPIURL, "/")
	if apiBase == "" {
		apiBase = "https://secretmanager.googleapis.com"
	}
	secURL := fmt.Sprintf("%s/v1/projects/%s/secrets/%s/versions/latest:access", apiBase, project, secretName)
	cli := g.apiClient()

	for attempt := 0; attempt < 2; attempt++ {
		accessTok, err := g.getAccessToken(ctx)
		if err != nil {
			return nil, err
		}
		sReq, err := http.NewRequestWithContext(ctx, http.MethodGet, secURL, nil)
		if err != nil {
			return nil, err
		}
		sReq.Header.Set("Authorization", "Bearer "+accessTok)
		sResp, err := cli.Do(sReq)
		if err != nil {
			return nil, fmt.Errorf("GCP Secret Manager GET: %w", err)
		}
		if sResp.StatusCode == http.StatusUnauthorized && attempt == 0 && strings.TrimSpace(g.StaticToken) == "" {
			_ = sResp.Body.Close()
			g.invalidateToken(accessTok)
			continue
		}
		if sResp.StatusCode != http.StatusOK {
			_ = sResp.Body.Close()
			return nil, fmt.Errorf("GCP Secret Manager HTTP %d", sResp.StatusCode)
		}
		rawResp, err := io.ReadAll(io.LimitReader(sResp.Body, 256*1024))
		_ = sResp.Body.Close()
		if err != nil {
			return nil, err
		}
		defer clear(rawResp)

		var smBody struct {
			Payload struct {
				Data json.RawMessage `json:"data"`
			} `json:"payload"`
		}
		if err := json.Unmarshal(rawResp, &smBody); err != nil {
			return nil, err
		}
		defer clear(smBody.Payload.Data)

		b64Bytes, err := decodeJSONStringBytes(smBody.Payload.Data)
		if err != nil || len(b64Bytes) == 0 {
			clear(b64Bytes)
			return nil, errors.New("GCP Secret Manager returned empty payload.data")
		}
		defer clear(b64Bytes)

		rawJSON := make([]byte, base64.StdEncoding.DecodedLen(len(b64Bytes)))
		n, err := base64.StdEncoding.Decode(rawJSON, b64Bytes)
		if err != nil {
			clear(rawJSON)
			return nil, fmt.Errorf("decode GCP secret payload: %w", err)
		}
		defer clear(rawJSON)
		return parseSecretJSON(rawJSON[:n])
	}
	return nil, errors.New("GCP Secret Manager HTTP 401")
}

// EphemeralSSHCAProvider resolves ssh-ca://ephemeral/<principal> with fail-closed principal enforcement.
// When AllowedPrincipals is configured, only exact allowlisted principals are permitted.
// When AllowedPrincipals is empty, privileged principals (root, wheel, sudo, admin) are denied fail-closed.
type EphemeralSSHCAProvider struct {
	AllowedPrincipals []string
}

func (p EphemeralSSHCAProvider) Fetch(_ context.Context, path string) (*TargetCredential, error) {
	parts := strings.SplitN(path, "/", 2)
	if len(parts) != 2 || parts[0] != "ephemeral" || !reSSHPrincipal.MatchString(parts[1]) {
		return nil, fmt.Errorf("invalid ssh-ca URI path %q (want ephemeral/<linux-username>)", path)
	}
	principal := parts[1]
	if len(p.AllowedPrincipals) > 0 {
		allowed := false
		for _, ap := range p.AllowedPrincipals {
			if strings.TrimSpace(ap) == principal {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil, fmt.Errorf("SSH CA principal %q is not in TG_SSH_CA_ALLOWED_PRINCIPALS allowlist", principal)
		}
	} else {
		switch strings.ToLower(principal) {
		case "root", "wheel", "sudo", "admin":
			return nil, fmt.Errorf("SSH CA privileged principal %q denied unless explicitly allowlisted in TG_SSH_CA_ALLOWED_PRINCIPALS", principal)
		}
	}
	return &TargetCredential{
		Username:  []byte(principal),
		UseSSHCA:  true,
		Principal: principal,
	}, nil
}
