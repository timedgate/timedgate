package grant

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	PoPHeaderName       = "X-TimedGate-PoP"
	InternalTokenHeader = "X-TimedGate-Internal-Token"
)

// SignPoP proves possession of the private key matching a Connector's CA-signed X.509 certificate
// over the exact HTTP request body and a 60-second replay-window timestamp.
func SignPoP(signer crypto.Signer, tsUnix int64, body []byte) (string, error) {
	if signer == nil {
		return "", errors.New("nil signer")
	}
	msg := popCanonicalMessage(tsUnix, body)
	var sig []byte
	var err error
	switch k := signer.(type) {
	case ed25519.PrivateKey:
		sig, err = k.Sign(rand.Reader, msg, crypto.Hash(0))
	default:
		digest := sha256.Sum256(msg)
		sig, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	}
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("v1.%d.%s", tsUnix, base64.RawURLEncoding.EncodeToString(sig)), nil
}

// VerifyPoP validates X-TimedGate-PoP against the CA-verified leaf certificate public key.
func VerifyPoP(pub crypto.PublicKey, headerVal string, body []byte, now time.Time) error {
	parts := strings.Split(strings.TrimSpace(headerVal), ".")
	if len(parts) != 3 || parts[0] != "v1" {
		return errors.New("missing or malformed X-TimedGate-PoP proof-of-possession header")
	}
	ts, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return errors.New("invalid PoP timestamp")
	}
	skew := now.UTC().Unix() - ts
	if skew < -60 || skew > 60 {
		return errors.New("PoP signature timestamp outside 60-second replay window")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return errors.New("invalid PoP signature encoding")
	}
	msg := popCanonicalMessage(ts, body)
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		digest := sha256.Sum256(msg)
		if !ecdsa.VerifyASN1(k, digest[:], sig) {
			return errors.New("ECDSA PoP signature verification failed")
		}
		return nil
	case *rsa.PublicKey:
		digest := sha256.Sum256(msg)
		if err := rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], sig); err != nil {
			return errors.New("RSA PoP signature verification failed")
		}
		return nil
	case ed25519.PublicKey:
		if !ed25519.Verify(k, msg, sig) {
			return errors.New("Ed25519 PoP signature verification failed")
		}
		return nil
	default:
		return fmt.Errorf("unsupported PoP public key type %T", pub)
	}
}

func popCanonicalMessage(tsUnix int64, body []byte) []byte {
	bodySum := sha256.Sum256(body)
	return []byte("tg-pop-v1:" + strconv.FormatInt(tsUnix, 10) + ":" + hex.EncodeToString(bodySum[:]))
}

// SignPoPV2 binds Proof-of-Possession to HTTP method, path, host, a single-use CSPRNG nonce,
// timestamp, and SHA-256(body), eliminating cross-endpoint and within-window replay attacks.
func SignPoPV2(signer crypto.Signer, method, urlPath, host string, tsUnix int64, body []byte) (string, error) {
	if signer == nil {
		return "", errors.New("nil signer")
	}
	nb := make([]byte, 16)
	if _, err := rand.Read(nb); err != nil {
		return "", fmt.Errorf("generate PoP nonce: %w", err)
	}
	nonce := base64.RawURLEncoding.EncodeToString(nb)
	msg := popV2CanonicalMessage(method, urlPath, host, nonce, tsUnix, body)
	var sig []byte
	var err error
	switch k := signer.(type) {
	case ed25519.PrivateKey:
		sig, err = k.Sign(rand.Reader, msg, crypto.Hash(0))
	default:
		digest := sha256.Sum256(msg)
		sig, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	}
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("v2.%d.%s.%s", tsUnix, nonce, base64.RawURLEncoding.EncodeToString(sig)), nil
}

// VerifyPoPV2 validates a v2 X-TimedGate-PoP header bound strictly to HTTP method, path, host,
// and returns (nonce, tsUnix, nil) so the caller can enforce single-use nonce replay protection.
func VerifyPoPV2(pub crypto.PublicKey, method, urlPath, host, headerVal string, body []byte, now time.Time) (string, int64, error) {
	parts := strings.Split(strings.TrimSpace(headerVal), ".")
	if len(parts) != 4 || parts[0] != "v2" {
		return "", 0, errors.New("missing or malformed v2 X-TimedGate-PoP proof-of-possession header")
	}
	ts, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return "", 0, errors.New("invalid PoP timestamp")
	}
	skew := now.UTC().Unix() - ts
	if skew < -60 || skew > 60 {
		return "", 0, errors.New("PoP signature timestamp outside 60-second replay window")
	}
	nonce := parts[2]
	if !IsValidJTI(nonce) || len(nonce) < 16 {
		return "", 0, errors.New("invalid PoP nonce")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil {
		return "", 0, errors.New("invalid PoP signature encoding")
	}
	msg := popV2CanonicalMessage(method, urlPath, host, nonce, ts, body)
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		digest := sha256.Sum256(msg)
		if !ecdsa.VerifyASN1(k, digest[:], sig) {
			return "", 0, errors.New("ECDSA PoP v2 signature verification failed")
		}
		return nonce, ts, nil
	case *rsa.PublicKey:
		digest := sha256.Sum256(msg)
		if err := rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], sig); err != nil {
			return "", 0, errors.New("RSA PoP v2 signature verification failed")
		}
		return nonce, ts, nil
	case ed25519.PublicKey:
		if !ed25519.Verify(k, msg, sig) {
			return "", 0, errors.New("Ed25519 PoP v2 signature verification failed")
		}
		return nonce, ts, nil
	default:
		return "", 0, fmt.Errorf("unsupported PoP public key type %T", pub)
	}
}

func popV2CanonicalMessage(method, urlPath, host, nonce string, tsUnix int64, body []byte) []byte {
	bodySum := sha256.Sum256(body)
	return []byte(strings.Join([]string{
		"tg-pop-v2",
		strings.ToUpper(strings.TrimSpace(method)),
		strings.TrimSpace(urlPath),
		strings.ToLower(strings.TrimSpace(host)),
		nonce,
		strconv.FormatInt(tsUnix, 10),
		hex.EncodeToString(bodySum[:]),
	}, "\n"))
}

// WSSTicket authenticates a single-use browser WebSocket connection to Relay GET /ws/{pool_id}?ticket=...
// before Relay allocates per-org concurrency slots or opens a Yamux stream to the Customer Connector.
type WSSTicket struct {
	JTI             string `json:"jti"`
	OrgID           string `json:"org_id"`
	PoolID          string `json:"pool_id"`
	UserID          string `json:"user_id"`
	UserEmail       string `json:"user_email,omitempty"`
	GrantJTI        string `json:"grant_jti,omitempty"`
	StreamID        string `json:"stream_id,omitempty"`         // Unique per-connection CLI stream JTI (<grant_jti>_s_<hex>)
	PreferredConnID string `json:"preferred_conn_id,omitempty"` // Target Connector ID for multi-replica shadow / reconnect routing
	ShadowOnly      bool   `json:"shadow_only,omitempty"`       // True for Admin/Approver/Auditor read-only Live Shadow View
	ShadowToken     string `json:"shadow_token,omitempty"`      // Optional Ed25519 signed shadow attestation for Connector verification
	MaxSessionBytes int64  `json:"max_session_bytes,omitempty"` // Hard bidirectional Relay transfer byte cap for this session (0 = relay default)
	Region          string `json:"region,omitempty"`
	Exp             int64  `json:"exp"`
}

func SignWSSTicket(secret []byte, t WSSTicket) (string, error) {
	if len(secret) < 16 {
		return "", errors.New("WSS ticket secret must be >= 16 bytes")
	}
	if t.JTI == "" {
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			return "", fmt.Errorf("generate wss ticket jti: %w", err)
		}
		t.JTI = base64.RawURLEncoding.EncodeToString(b)
	}
	raw, err := json.Marshal(t)
	if err != nil {
		return "", err
	}
	b64 := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("tg-wss-v2:" + b64))
	return b64 + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func VerifyWSSTicket(secret []byte, token, expectedOrgID, expectedPoolID string, now time.Time) (*WSSTicket, error) {
	if len(secret) < 16 {
		return nil, errors.New("WSS ticket secret not configured")
	}
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 2 {
		return nil, errors.New("malformed WSS admission ticket")
	}
	providedSig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("invalid WSS ticket signature encoding")
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("tg-wss-v2:" + parts[0]))
	if subtle.ConstantTimeCompare(providedSig, mac.Sum(nil)) != 1 {
		return nil, errors.New("WSS ticket signature mismatch")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("invalid WSS ticket payload")
	}
	var t WSSTicket
	if err := json.Unmarshal(raw, &t); err != nil {
		return nil, errors.New("malformed WSS ticket JSON")
	}
	if t.JTI == "" || t.OrgID == "" || t.PoolID == "" || t.UserID == "" {
		return nil, errors.New("incomplete WSS admission ticket")
	}
	if now.UTC().Unix() >= t.Exp {
		return nil, errors.New("WSS admission ticket expired")
	}
	if expectedOrgID != "" && t.OrgID != expectedOrgID {
		return nil, errors.New("WSS ticket org_id mismatch")
	}
	if expectedPoolID != "" && t.PoolID != expectedPoolID {
		return nil, errors.New("WSS ticket pool_id mismatch")
	}
	return &t, nil
}

// FlexBool unmarshals standard OIDC boolean claims (true/false) as well as string/numeric
// representations ("true"/"false", "1"/"0", 1/0) emitted by Microsoft Entra ID xms_edov v1/v2 tokens.
type FlexBool bool

func (fb *FlexBool) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	switch strings.ToLower(s) {
	case "true", `"true"`, `"1"`, "1":
		*fb = true
		return nil
	case "false", `"false"`, `"0"`, "0":
		*fb = false
		return nil
	default:
		return fmt.Errorf("invalid boolean claim value %s", s)
	}
}

func (fb *FlexBool) BoolPtr() *bool {
	if fb == nil {
		return nil
	}
	v := bool(*fb)
	return &v
}

// OIDCIDClaims holds cryptographically verified claims from a Customer IdP OIDC ID Token.
type OIDCIDClaims struct {
	Iss           string    `json:"iss"`
	Sub           string    `json:"sub"`
	Aud           any       `json:"aud"`
	Azp           string    `json:"azp,omitempty"`
	Email         string    `json:"email"`
	EmailVerified *FlexBool `json:"email_verified,omitempty"`
	XmsEdov       *FlexBool `json:"xms_edov,omitempty"`
	Name          string    `json:"name"`
	Nonce         string    `json:"nonce"`
	Groups        []string  `json:"groups,omitempty"`
	Roles         []string  `json:"roles,omitempty"`
	Exp           int64     `json:"exp"`
	Nbf           int64     `json:"nbf,omitempty"`
	AuthTime      int64     `json:"auth_time,omitempty"`
}

const (
	oidcJWKSCacheTTL             = 15 * time.Minute
	oidcJWKSForceRefreshCooldown = 30 * time.Second
	oidcJWKSCacheMaxEntries      = 512
)

type oidcJWKSCacheEntry struct {
	set         *JWKSet
	expiresAt   time.Time
	lastRefresh time.Time
	fetching    chan struct{}
	lastErr     error
}

type oidcJWKSCache struct {
	mu      sync.Mutex
	entries map[string]*oidcJWKSCacheEntry
}

var (
	globalOIDCJWKSCache       = &oidcJWKSCache{entries: make(map[string]*oidcJWKSCacheEntry)}
	defaultOIDCVerifyHTTPCli  = NewPublicOnlyHTTPClient(8 * time.Second)
)

func (c *oidcJWKSCache) get(ctx context.Context, httpCli *http.Client, jwksURI string, now time.Time, forceRefresh bool) (*JWKSet, error) {
	c.mu.Lock()
	if c.entries == nil {
		c.entries = make(map[string]*oidcJWKSCacheEntry)
	}
	entry, ok := c.entries[jwksURI]
	if !ok {
		if len(c.entries) >= oidcJWKSCacheMaxEntries {
			// Prune expired entries first; if still at ceiling, evict oldest refreshed entry.
			for k, e := range c.entries {
				if e.fetching == nil && !now.Before(e.expiresAt) {
					delete(c.entries, k)
				}
			}
			if len(c.entries) >= oidcJWKSCacheMaxEntries {
				var oldestKey string
				var oldestTime time.Time
				for k, e := range c.entries {
					if e.fetching != nil {
						continue
					}
					if oldestKey == "" || e.lastRefresh.Before(oldestTime) {
						oldestKey = k
						oldestTime = e.lastRefresh
					}
				}
				if oldestKey != "" {
					delete(c.entries, oldestKey)
				}
			}
		}
		entry = &oidcJWKSCacheEntry{}
		c.entries[jwksURI] = entry
	}

	if !forceRefresh && entry.set != nil && now.Before(entry.expiresAt) {
		set := entry.set
		c.mu.Unlock()
		return set, nil
	}
	if forceRefresh && entry.set != nil && now.Sub(entry.lastRefresh) < oidcJWKSForceRefreshCooldown {
		set := entry.set
		c.mu.Unlock()
		return set, nil
	}
	if entry.fetching != nil {
		ch := entry.fetching
		c.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		c.mu.Lock()
		set, err := entry.set, entry.lastErr
		c.mu.Unlock()
		if set != nil && err == nil {
			return set, nil
		}
		if err != nil {
			return nil, err
		}
		return nil, errors.New("JWKS fetch failed")
	}

	ch := make(chan struct{})
	entry.fetching = ch
	c.mu.Unlock()

	set, fetchErr := fetchJWKSOverHTTP(ctx, httpCli, jwksURI)

	c.mu.Lock()
	entry.fetching = nil
	entry.lastErr = fetchErr
	if fetchErr == nil && set != nil {
		entry.set = set
		entry.lastRefresh = now
		entry.expiresAt = now.Add(oidcJWKSCacheTTL)
	}
	close(ch)
	c.mu.Unlock()

	if fetchErr != nil {
		return nil, fetchErr
	}
	return set, nil
}

func fetchJWKSOverHTTP(ctx context.Context, httpCli *http.Client, jwksURI string) (*JWKSet, error) {
	if httpCli == nil {
		httpCli = defaultOIDCVerifyHTTPCli
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, fmt.Errorf("build JWKS request: %w", err)
	}
	resp, err := httpCli.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch JWKS %s: %w", jwksURI, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWKS endpoint returned HTTP %d", resp.StatusCode)
	}
	var set JWKSet
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&set); err != nil {
		return nil, fmt.Errorf("decode JWKS JSON: %w", err)
	}
	return &set, nil
}

// isExactEntraIssuer parses iss as a strict HTTPS URL and checks exact Microsoft Entra ID hostnames.
func isExactEntraIssuer(iss string) bool {
	u, err := url.Parse(strings.TrimSpace(iss))
	if err != nil || u.Scheme != "https" || u.User != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "login.microsoftonline.com" || host == "sts.windows.net"
}

// verifyVerifiedEmailClaim prevents nOAuth and unverified-email takeover across Okta, Google, and Entra ID.
func verifyVerifiedEmailClaim(iss, email string, emailVerified, xmsEdov *bool) error {
	if strings.TrimSpace(email) == "" {
		return errors.New("OIDC ID token missing email claim")
	}
	if emailVerified != nil {
		if !*emailVerified {
			return errors.New("OIDC email claim is not verified by identity provider")
		}
		return nil
	}
	// Microsoft Entra ID omits standard email_verified on some tenants and emits xms_edov=true instead.
	if isExactEntraIssuer(iss) {
		if xmsEdov != nil && *xmsEdov {
			if strings.Contains(strings.ToUpper(email), "#EXT#") {
				return errors.New("Entra B2B guest #EXT# email is not permitted without explicit email_verified=true")
			}
			return nil
		}
		return errors.New("Entra ID token missing email_verified=true or xms_edov=true claim (nOAuth protection)")
	}
	return errors.New("OIDC id_token missing required email_verified=true claim")
}

// VerifyOIDCIDToken verifies an OIDC ID Token's RS256/ES256/EdDSA signature against the org's
// stored JWKS URI (strictly validated via ValidateHTTPSPublicURL), along with iss, aud, azp, sub, exp, nbf, nonce, and verified email claims.
func VerifyOIDCIDToken(ctx context.Context, httpCli *http.Client, idToken, expectedIss, expectedAud, expectedNonce, jwksURI string, now time.Time) (*OIDCIDClaims, error) {
	return verifyOIDCIDToken(ctx, httpCli, idToken, expectedIss, expectedAud, expectedNonce, jwksURI, now, false)
}

func verifyOIDCIDToken(ctx context.Context, httpCli *http.Client, idToken, expectedIss, expectedAud, expectedNonce, jwksURI string, now time.Time, allowInsecureJWKS bool) (*OIDCIDClaims, error) {
	if jwksURI == "" || expectedIss == "" || expectedAud == "" || expectedNonce == "" {
		return nil, errors.New("organization OIDC jwks_uri, expectedIss, expectedAud, and expectedNonce are all required")
	}
	if !allowInsecureJWKS {
		if _, err := ValidateHTTPSPublicURL(jwksURI); err != nil {
			return nil, fmt.Errorf("invalid OIDC jwks_uri: %w", err)
		}
	}
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed OIDC ID token")
	}
	hdrBytes, err := decodeRawURLBase64Strict(parts[0])
	if err != nil {
		return nil, errors.New("invalid JWT header")
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, errors.New("malformed JWT header JSON")
	}
	if hdr.Alg != "RS256" && hdr.Alg != "ES256" && hdr.Alg != "EdDSA" {
		return nil, fmt.Errorf("unsupported OIDC JWT alg %q", hdr.Alg)
	}
	sig, err := decodeRawURLBase64Strict(parts[2])
	if err != nil {
		return nil, errors.New("invalid JWT signature encoding")
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	set, err := globalOIDCJWKSCache.get(ctx, httpCli, jwksURI, now.UTC(), false)
	if err != nil {
		return nil, err
	}
	if err := verifyJWTSig(set, hdr, signingInput, sig); err != nil {
		if fresh, ferr := globalOIDCJWKSCache.get(ctx, httpCli, jwksURI, now.UTC(), true); ferr == nil {
			if err2 := verifyJWTSig(fresh, hdr, signingInput, sig); err2 == nil {
				err = nil
			}
		}
		if err != nil {
			return nil, err
		}
	}

	claimBytes, err := decodeRawURLBase64Strict(parts[1])
	if err != nil {
		return nil, errors.New("invalid JWT claims encoding")
	}
	var c OIDCIDClaims
	if err := json.Unmarshal(claimBytes, &c); err != nil {
		return nil, errors.New("invalid JWT claims JSON")
	}
	nowUnix := now.UTC().Unix()
	if c.Exp == 0 || nowUnix >= c.Exp {
		return nil, errors.New("OIDC ID token expired")
	}
	if c.Nbf > 0 && nowUnix < c.Nbf-60 {
		return nil, errors.New("OIDC ID token not yet valid")
	}
	if strings.TrimSpace(c.Sub) == "" {
		return nil, errors.New("OIDC ID token missing required sub claim")
	}
	if strings.TrimRight(c.Iss, "/") != strings.TrimRight(expectedIss, "/") {
		return nil, fmt.Errorf("OIDC issuer mismatch: got %q want %q", c.Iss, expectedIss)
	}
	if !audContains(c.Aud, expectedAud) {
		return nil, errors.New("OIDC audience mismatch")
	}
	if c.Azp != "" && c.Azp != expectedAud {
		return nil, errors.New("OIDC azp claim does not match expected audience")
	}
	// RFC / OIDC Core §3.1.3.7: if aud is multi-valued, azp MUST match expectedAud.
	if arr, ok := c.Aud.([]any); ok && len(arr) > 1 && c.Azp != expectedAud {
		return nil, errors.New("OIDC multi-audience token missing matching azp claim")
	}
	if subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(expectedNonce)) != 1 {
		return nil, errors.New("OIDC nonce mismatch")
	}
	if err := verifyVerifiedEmailClaim(c.Iss, c.Email, c.EmailVerified.BoolPtr(), c.XmsEdov.BoolPtr()); err != nil {
		return nil, err
	}
	return &c, nil
}

func audContains(aud any, target string) bool {
	switch v := aud.(type) {
	case string:
		return v == target
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s == target {
				return true
			}
		}
	}
	return false
}
