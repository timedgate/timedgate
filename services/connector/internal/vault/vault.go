package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/timedgate/timedgate/pkg/grant"
)

var (
	reAzureVaultName  = regexp.MustCompile(`^[a-zA-Z0-9-]{3,24}$`)
	reAzureSecretName = regexp.MustCompile(`^[a-zA-Z0-9-]{1,127}$`)
	reOnePassID       = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)
)

// TargetCredential holds ephemeral target credentials strictly in memory.
// Callers MUST invoke Zeroize() immediately after passing credentials to guacd.
type TargetCredential struct {
	Username   []byte
	Password   []byte
	PrivateKey []byte
	Passphrase []byte
	Database   []byte // Optional default database name for PostgreSQL targets
	UseSSHCA   bool   // True when resolved via ssh-ca://ephemeral/<principal>
	Principal  string // Target Linux principal when UseSSHCA == true
}

func (c *TargetCredential) Zeroize() {
	clear(c.Username)
	clear(c.Password)
	clear(c.PrivateKey)
	clear(c.Passphrase)
	clear(c.Database)
	c.Username = nil
	c.Password = nil
	c.PrivateKey = nil
	c.Passphrase = nil
	c.Database = nil
}

// Provider fetches secrets strictly from external customer vaults (zero local secret files).
type Provider interface {
	Fetch(ctx context.Context, secretRef string) (*TargetCredential, error)
}

// Router dispatches secret_ref URIs (aws-sm://, az-kv://, 1p://, file-secret://) while enforcing mandatory
// namespace isolation: strict prefix allowlist for AWS/Azure/file-secret and Vault-UUID allowlist for 1Password Connect.
type Router struct {
	AllowedPrefix              string
	AllowedOnePasswordVaultIDs []string
	AllowAnyOnePasswordVault   bool
	AllowedAzureVaultNames     []string
	AllowAnyAzureVault         bool
	Providers                  map[string]Provider
}

func (r *Router) Fetch(ctx context.Context, secretRef string) (*TargetCredential, error) {
	if strings.ContainsAny(secretRef, "?#@ \t\r\n\\") || strings.Contains(secretRef, "..") {
		return nil, fmt.Errorf("secret_ref %q contains forbidden characters", secretRef)
	}
	parts := strings.SplitN(secretRef, "://", 2)
	if len(parts) != 2 {
		return nil, fmt.Errorf("invalid secret_ref URI %q", secretRef)
	}
	scheme, rest := parts[0], parts[1]
	if scheme == "1p" {
		vaultID := strings.SplitN(rest, "/", 2)[0]
		if len(r.AllowedOnePasswordVaultIDs) == 0 && !r.AllowAnyOnePasswordVault {
			return nil, errors.New("1Password Connect requires TG_1P_ALLOWED_VAULTS allowlist (fail-closed)")
		}
		if len(r.AllowedOnePasswordVaultIDs) > 0 {
			allowed := false
			for _, id := range r.AllowedOnePasswordVaultIDs {
				if id == vaultID {
					allowed = true
					break
				}
			}
			if !allowed {
				return nil, fmt.Errorf("1Password vault %q is not in TG_1P_ALLOWED_VAULTS allowlist", vaultID)
			}
		}
	} else {
		if scheme == "az-kv" {
			vaultName := strings.SplitN(rest, "/", 2)[0]
			if len(r.AllowedAzureVaultNames) == 0 && !r.AllowAnyAzureVault {
				return nil, errors.New("Azure Key Vault requires TG_AZ_ALLOWED_VAULTS allowlist (fail-closed)")
			}
			if len(r.AllowedAzureVaultNames) > 0 {
				allowed := false
				for _, v := range r.AllowedAzureVaultNames {
					if strings.EqualFold(v, vaultName) {
						allowed = true
						break
					}
				}
				if !allowed {
					return nil, fmt.Errorf("Azure Key Vault %q is not in TG_AZ_ALLOWED_VAULTS allowlist", vaultName)
				}
			}
		}
		if r.AllowedPrefix != "" {
			if err := grant.ValidateSecretRefPrefix(secretRef, r.AllowedPrefix); err != nil {
				return nil, err
			}
		}
	}
	p, ok := r.Providers[scheme]
	if !ok {
		return nil, fmt.Errorf("unsupported external vault scheme %q (supported: aws-sm, az-kv, vault, gcp-sm, 1p, ssh-ca, file-secret)", scheme)
	}
	return p.Fetch(ctx, rest)
}

// OnePasswordProvider integrates with customer-hosted 1Password Connect Server (unlocking 50-300 employee US SMBs!).
type OnePasswordProvider struct {
	ConnectURL        string
	APIToken          string
	AllowInsecureHTTP bool
	HTTPClient        *http.Client

	clientOnce sync.Once
	defaultCli *http.Client
}

func (o *OnePasswordProvider) httpClient() *http.Client {
	if o.HTTPClient != nil {
		return o.HTTPClient
	}
	o.clientOnce.Do(func() {
		o.defaultCli = &http.Client{
			Timeout: 8 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	})
	return o.defaultCli
}

func (o *OnePasswordProvider) Fetch(ctx context.Context, path string) (*TargetCredential, error) {
	// Expected path: <vault-uuid>/<item-uuid>
	parts := strings.SplitN(path, "/", 2)
	if len(parts) != 2 || !reOnePassID.MatchString(parts[0]) || !reOnePassID.MatchString(parts[1]) {
		return nil, fmt.Errorf("invalid 1p path %q (want <vault-uuid>/<item-uuid>)", path)
	}
	connectURL := strings.TrimSpace(o.ConnectURL)
	if connectURL == "" || strings.TrimSpace(o.APIToken) == "" {
		return nil, errors.New("1Password ConnectURL and APIToken are required")
	}
	parsedURL, err := url.Parse(connectURL)
	if err != nil || parsedURL.Host == "" || parsedURL.User != nil || parsedURL.RawQuery != "" || parsedURL.Fragment != "" {
		return nil, fmt.Errorf("invalid 1Password ConnectURL %q", o.ConnectURL)
	}
	switch strings.ToLower(parsedURL.Scheme) {
	case "https":
	case "http":
		if !o.AllowInsecureHTTP && !isLoopbackHTTPURL(connectURL) {
			return nil, errors.New("1Password ConnectURL must use https:// (non-loopback http:// rejected)")
		}
	default:
		return nil, fmt.Errorf("1Password ConnectURL unsupported scheme %q (want https)", parsedURL.Scheme)
	}

	reqURL := fmt.Sprintf("%s/v1/vaults/%s/items/%s", strings.TrimRight(connectURL, "/"), parts[0], parts[1])
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, fmt.Errorf("1Password Connect build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+o.APIToken)
	resp, err := o.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("1Password Connect GET: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("1Password Connect HTTP %d", resp.StatusCode)
	}
	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return nil, err
	}
	defer clear(rawResp)

	var item struct {
		Fields []struct {
			Purpose string          `json:"purpose"`
			Label   string          `json:"label"`
			Value   json.RawMessage `json:"value"`
		} `json:"fields"`
	}
	if err := json.Unmarshal(rawResp, &item); err != nil {
		return nil, err
	}
	defer func() {
		for i := range item.Fields {
			clear(item.Fields[i].Value)
		}
	}()

	cred := &TargetCredential{}
	for _, f := range item.Fields {
		valBytes, verr := decodeJSONStringBytes(f.Value)
		if verr != nil || len(valBytes) == 0 {
			clear(valBytes)
			continue
		}
		lbl := strings.ToLower(strings.TrimSpace(f.Label))
		used := false
		switch strings.ToUpper(f.Purpose) {
		case "USERNAME":
			clear(cred.Username)
			cred.Username = valBytes
			used = true
		case "PASSWORD":
			clear(cred.Password)
			cred.Password = valBytes
			used = true
		default:
			switch lbl {
			case "username", "user":
				if len(cred.Username) == 0 {
					cred.Username = valBytes
					used = true
				}
			case "private_key", "private key", "ssh_private_key", "ssh key":
				clear(cred.PrivateKey)
				cred.PrivateKey = valBytes
				used = true
			case "passphrase", "key_passphrase", "key passphrase":
				clear(cred.Passphrase)
				cred.Passphrase = valBytes
				used = true
			}
		}
		if !used {
			clear(valBytes)
		}
	}
	if len(cred.Username) == 0 {
		cred.Zeroize()
		return nil, errors.New("1Password item missing username field")
	}
	if len(cred.Password) == 0 && len(cred.PrivateKey) == 0 {
		cred.Zeroize()
		return nil, errors.New("1Password item missing both password and private key")
	}
	return cred, nil
}

// AzureKeyVaultProvider fetches secrets via Azure Managed Identity (IMDS) + Key Vault REST API.
type AzureKeyVaultProvider struct {
	HTTPClient *http.Client
	IMDSEndpt  string // Defaults to http://169.254.169.254/metadata/identity/oauth2/token

	clientOnce sync.Once
	metaCli    *http.Client
	kvCli      *http.Client

	mu          sync.Mutex
	cachedToken string
	tokenExpiry time.Time
	refreshAt   time.Time
}

func (a *AzureKeyVaultProvider) initClients() {
	a.clientOnce.Do(func() {
		// Never route link-local IMDS token requests through HTTP_PROXY / HTTPS_PROXY.
		a.metaCli = &http.Client{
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
		a.kvCli = &http.Client{
			Timeout: 8 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	})
}

func (a *AzureKeyVaultProvider) metadataClient() *http.Client {
	if a.HTTPClient != nil {
		return a.HTTPClient
	}
	a.initClients()
	return a.metaCli
}

func (a *AzureKeyVaultProvider) keyVaultClient() *http.Client {
	if a.HTTPClient != nil {
		return a.HTTPClient
	}
	a.initClients()
	return a.kvCli
}

func (a *AzureKeyVaultProvider) invalidateToken(badTok string) {
	a.mu.Lock()
	if a.cachedToken == badTok {
		a.cachedToken = ""
		a.tokenExpiry = time.Time{}
		a.refreshAt = time.Time{}
	}
	a.mu.Unlock()
}

func (a *AzureKeyVaultProvider) getAccessToken(ctx context.Context) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	now := time.Now().UTC()
	if a.cachedToken != "" && now.Before(a.refreshAt) {
		return a.cachedToken, nil
	}

	imds := a.IMDSEndpt
	if imds == "" {
		imds = "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fvault.azure.net"
	}
	tokReq, err := http.NewRequestWithContext(ctx, http.MethodGet, imds, nil)
	if err != nil {
		return "", fmt.Errorf("azure IMDS request: %w", err)
	}
	tokReq.Header.Set("Metadata", "true")
	tokResp, err := a.metadataClient().Do(tokReq)
	if err != nil {
		return "", fmt.Errorf("azure IMDS token: %w", err)
	}
	defer tokResp.Body.Close()
	if tokResp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("azure IMDS HTTP %d", tokResp.StatusCode)
	}
	rawTok, err := io.ReadAll(io.LimitReader(tokResp.Body, 64*1024))
	if err != nil {
		return "", err
	}
	defer clear(rawTok)

	var tokBody struct {
		AccessToken string          `json:"access_token"`
		ExpiresIn   json.RawMessage `json:"expires_in"`
		ExpiresOn   json.RawMessage `json:"expires_on"`
	}
	if err := json.Unmarshal(rawTok, &tokBody); err != nil || tokBody.AccessToken == "" {
		return "", errors.New("invalid azure IMDS access_token")
	}

	now = time.Now().UTC()
	ttl := 10 * time.Minute
	if secs := parseJSONInt64(tokBody.ExpiresIn); secs > 0 {
		ttl = time.Duration(secs) * time.Second
	} else if unixSec := parseJSONInt64(tokBody.ExpiresOn); unixSec > 0 {
		ttl = time.Unix(unixSec, 0).UTC().Sub(now)
	}
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	leeway := min(60*time.Second, ttl/2)

	a.cachedToken = tokBody.AccessToken
	a.tokenExpiry = now.Add(ttl)
	a.refreshAt = a.tokenExpiry.Add(-leeway)
	return tokBody.AccessToken, nil
}

func parseJSONInt64(raw json.RawMessage) int64 {
	s := strings.Trim(strings.TrimSpace(string(raw)), `"`)
	if s == "" {
		return 0
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0
	}
	return v
}

func (a *AzureKeyVaultProvider) Fetch(ctx context.Context, path string) (*TargetCredential, error) {
	// Expected path: <vault-name>/<secret-name> (strict allowlist defeats URL host/query injection SSRF)
	parts := strings.SplitN(path, "/", 2)
	if len(parts) != 2 || !reAzureVaultName.MatchString(parts[0]) || !reAzureSecretName.MatchString(parts[1]) {
		return nil, fmt.Errorf("invalid az-kv path %q (vault must be [a-zA-Z0-9-]{3,24}, secret [a-zA-Z0-9-]+)", path)
	}

	cli := a.keyVaultClient()
	kvURL := fmt.Sprintf("https://%s.vault.azure.net/secrets/%s?api-version=7.4", parts[0], parts[1])

	for attempt := 0; attempt < 2; attempt++ {
		accessToken, err := a.getAccessToken(ctx)
		if err != nil {
			return nil, err
		}
		kvReq, err := http.NewRequestWithContext(ctx, http.MethodGet, kvURL, nil)
		if err != nil {
			return nil, fmt.Errorf("azure Key Vault request: %w", err)
		}
		kvReq.Header.Set("Authorization", "Bearer "+accessToken)
		kvResp, err := cli.Do(kvReq)
		if err != nil {
			return nil, fmt.Errorf("azure Key Vault GET: %w", err)
		}
		if kvResp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			_ = kvResp.Body.Close()
			a.invalidateToken(accessToken)
			continue
		}
		if kvResp.StatusCode != http.StatusOK {
			_ = kvResp.Body.Close()
			return nil, fmt.Errorf("azure Key Vault HTTP %d", kvResp.StatusCode)
		}
		rawResp, err := io.ReadAll(io.LimitReader(kvResp.Body, 256*1024))
		_ = kvResp.Body.Close()
		if err != nil {
			return nil, err
		}
		defer clear(rawResp)
		var kvBody struct {
			Value json.RawMessage `json:"value"`
		}
		if err := json.Unmarshal(rawResp, &kvBody); err != nil {
			return nil, err
		}
		defer clear(kvBody.Value)
		secretJSON, err := decodeJSONStringBytes(kvBody.Value)
		if err != nil {
			return nil, err
		}
		defer clear(secretJSON)
		return parseSecretJSON(secretJSON)
	}
	return nil, errors.New("azure Key Vault HTTP 401")
}

// decodeJSONStringBytes decodes a JSON string token directly into a mutable []byte slice
// without allocating an immutable Go string on the heap.
func decodeJSONStringBytes(raw json.RawMessage) ([]byte, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil, nil
	}
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return nil, errors.New("expected JSON string value")
	}
	src := raw[1 : len(raw)-1]
	out := make([]byte, 0, len(src))
	for i := 0; i < len(src); i++ {
		c := src[i]
		if c != '\\' {
			out = append(out, c)
			continue
		}
		i++
		if i >= len(src) {
			clear(out)
			return nil, errors.New("unterminated escape in JSON string")
		}
		switch src[i] {
		case '"', '\\', '/':
			out = append(out, src[i])
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			if i+4 >= len(src) {
				clear(out)
				return nil, errors.New("short unicode escape in JSON string")
			}
			r1, err := strconv.ParseUint(string(src[i+1:i+5]), 16, 16)
			if err != nil {
				clear(out)
				return nil, err
			}
			i += 4
			r := rune(r1)
			if utf16.IsSurrogate(r) && i+6 < len(src) && src[i+1] == '\\' && src[i+2] == 'u' {
				if r2, err2 := strconv.ParseUint(string(src[i+3:i+7]), 16, 16); err2 == nil {
					r = utf16.DecodeRune(r, rune(r2))
					i += 6
				}
			}
			out = utf8.AppendRune(out, r)
		default:
			clear(out)
			return nil, fmt.Errorf("invalid JSON escape \\%c", src[i])
		}
	}
	return out, nil
}

// ParseSecretJSON parses the standard TimedGate JSON secret payload directly into zeroizable []byte slices
// without creating immutable Go string secret copies on the heap.
func parseSecretJSON(raw []byte) (*TargetCredential, error) {
	var parsed struct {
		Username   json.RawMessage `json:"username"`
		Password   json.RawMessage `json:"password"`
		PrivateKey json.RawMessage `json:"private_key"`
		Passphrase json.RawMessage `json:"passphrase"`
		Database   json.RawMessage `json:"database"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("parse vault secret JSON: %w", err)
	}
	defer func() {
		clear(parsed.Username)
		clear(parsed.Password)
		clear(parsed.PrivateKey)
		clear(parsed.Passphrase)
		clear(parsed.Database)
	}()
	user, err := decodeJSONStringBytes(parsed.Username)
	if err != nil {
		return nil, fmt.Errorf("parse vault username: %w", err)
	}
	if len(user) == 0 {
		return nil, errors.New("vault secret missing required 'username' field")
	}
	pass, err := decodeJSONStringBytes(parsed.Password)
	if err != nil {
		clear(user)
		return nil, fmt.Errorf("parse vault password: %w", err)
	}
	pk, err := decodeJSONStringBytes(parsed.PrivateKey)
	if err != nil {
		clear(user)
		clear(pass)
		return nil, fmt.Errorf("parse vault private_key: %w", err)
	}
	pp, err := decodeJSONStringBytes(parsed.Passphrase)
	if err != nil {
		clear(user)
		clear(pass)
		clear(pk)
		return nil, fmt.Errorf("parse vault passphrase: %w", err)
	}
	db, err := decodeJSONStringBytes(parsed.Database)
	if err != nil {
		clear(user)
		clear(pass)
		clear(pk)
		clear(pp)
		return nil, fmt.Errorf("parse vault database: %w", err)
	}
	return &TargetCredential{
		Username:   user,
		Password:   pass,
		PrivateKey: pk,
		Passphrase: pp,
		Database:   db,
	}, nil
}
