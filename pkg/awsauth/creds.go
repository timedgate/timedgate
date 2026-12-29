package awsauth

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

var reValidAWSRegion = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d+$`)

// Credentials holds AWS access credentials (static or short-lived STS).
type Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	Expiration      time.Time // Zero value ONLY for static AWS_ACCESS_KEY_ID credentials
}

type inflightRefresh struct {
	done   chan struct{}
	source string
	creds  Credentials
	err    error
}

// Provider resolves fresh AWS credentials across Env, EKS IRSA (AssumeRoleWithWebIdentity),
// EKS Pod Identity (AWS_CONTAINER_CREDENTIALS_FULL_URI), ECS Task Role, and EC2 IMDSv2,
// caching temporary STS tokens in memory and auto-refreshing 5 minutes before expiry.
type Provider struct {
	HTTPClient   *http.Client
	STSEndpoint  string // Optional override for EKS IRSA STS AssumeRoleWithWebIdentity
	ECSEndpoint  string // Defaults to http://169.254.170.2
	IMDSEndpoint string // Defaults to http://169.254.169.254
	NowFunc      func() time.Time
	StaticCreds  *Credentials // Optional explicit override (tests)

	clientOnce sync.Once
	metaCli    *http.Client
	stsCli     *http.Client

	mu           sync.Mutex
	cached       *Credentials
	cachedSource string
	inflight     *inflightRefresh
}

func (p *Provider) now() time.Time {
	if p.NowFunc != nil {
		return p.NowFunc().UTC()
	}
	return time.Now().UTC()
}

func (p *Provider) initClients() {
	p.clientOnce.Do(func() {
		p.metaCli = &http.Client{
			Timeout: 3 * time.Second,
			Transport: &http.Transport{
				Proxy:           nil,
				MaxIdleConns:    4,
				IdleConnTimeout: 30 * time.Second,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		p.stsCli = &http.Client{
			Timeout: 8 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	})
}

// metadataClient never routes link-local IMDS/ECS/Pod-Identity calls through HTTP_PROXY
// and reuses a single pooled transport across refreshes.
func (p *Provider) metadataClient() *http.Client {
	if p.HTTPClient != nil {
		return p.HTTPClient
	}
	p.initClients()
	return p.metaCli
}

func (p *Provider) stsClient() *http.Client {
	if p.HTTPClient != nil {
		return p.HTTPClient
	}
	p.initClients()
	return p.stsCli
}

type credSource struct {
	key  string
	name string
	fn   func(ctx context.Context) (Credentials, error)
}

func (p *Provider) selectSource() credSource {
	// 2. EKS IRSA (AWS_WEB_IDENTITY_TOKEN_FILE + AWS_ROLE_ARN -> STS AssumeRoleWithWebIdentity)
	if tokFile, roleARN := strings.TrimSpace(os.Getenv("AWS_WEB_IDENTITY_TOKEN_FILE")), strings.TrimSpace(os.Getenv("AWS_ROLE_ARN")); tokFile != "" && roleARN != "" {
		sessName := os.Getenv("AWS_ROLE_SESSION_NAME")
		return credSource{
			key:  "irsa|" + tokFile + "|" + roleARN + "|" + p.STSEndpoint,
			name: "EKS IRSA",
			fn: func(ctx context.Context) (Credentials, error) {
				return p.fetchWebIdentitySTS(ctx, tokFile, roleARN, sessName)
			},
		}
	}

	// 3. EKS Pod Identity / Container Credentials Full URI (AWS_CONTAINER_CREDENTIALS_FULL_URI)
	if fullURI := strings.TrimSpace(os.Getenv("AWS_CONTAINER_CREDENTIALS_FULL_URI")); fullURI != "" {
		return credSource{
			key:  "container_full|" + fullURI,
			name: "EKS Pod Identity",
			fn: func(ctx context.Context) (Credentials, error) {
				if !isAllowedContainerFullURI(fullURI, p.ECSEndpoint != "") {
					return Credentials{}, fmt.Errorf("AWS_CONTAINER_CREDENTIALS_FULL_URI %q rejected: host is not an allowed link-local or loopback address", fullURI)
				}
				authToken := strings.TrimSpace(os.Getenv("AWS_CONTAINER_AUTHORIZATION_TOKEN"))
				if tf := strings.TrimSpace(os.Getenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE")); tf != "" {
					b, rerr := readBoundedFile(tf, 16*1024)
					if rerr != nil {
						return Credentials{}, fmt.Errorf("read AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE: %w", rerr)
					}
					defer clear(b)
					authToken = strings.TrimSpace(string(b))
				}
				return p.fetchJSONCreds(ctx, fullURI, "", authToken)
			},
		}
	}

	// 4. ECS Task IAM Role (AWS_CONTAINER_CREDENTIALS_RELATIVE_URI)
	if rel := os.Getenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"); rel != "" {
		base := p.ECSEndpoint
		if base == "" {
			base = "http://169.254.170.2"
		}
		return credSource{
			key:  "container_rel|" + base + "|" + rel,
			name: "ECS Task Role",
			fn: func(ctx context.Context) (Credentials, error) {
				if !strings.HasPrefix(rel, "/") || strings.Contains(rel, "..") || strings.Contains(rel, "://") || strings.ContainsAny(rel, "\r\n \t") {
					return Credentials{}, fmt.Errorf("invalid AWS_CONTAINER_CREDENTIALS_RELATIVE_URI %q", rel)
				}
				return p.fetchJSONCreds(ctx, strings.TrimRight(base, "/")+rel, "", "")
			},
		}
	}

	// 5. EC2 IMDSv2 (only when no explicit workload identity source is configured)
	imdsBase := p.IMDSEndpoint
	if imdsBase == "" {
		imdsBase = "http://169.254.169.254"
	}
	imdsBase = strings.TrimRight(imdsBase, "/")
	return credSource{
		key:  "imds|" + imdsBase,
		name: "EC2 IMDSv2",
		fn: func(ctx context.Context) (Credentials, error) {
			return p.fetchEC2IMDSv2(ctx, imdsBase)
		},
	}
}

// Resolve returns valid AWS credentials, automatically refreshing expiring IRSA/PodIdentity/ECS/EC2 STS tokens.
// When an explicit workload identity source (IRSA, Pod Identity, or ECS Task Role) is configured,
// Resolve fails closed and NEVER falls through to EC2 IMDSv2.
func (p *Provider) Resolve(ctx context.Context) (Credentials, error) {
	if p.StaticCreds != nil && p.StaticCreds.AccessKeyID != "" {
		return *p.StaticCreds, nil
	}
	// 1. Explicit environment credentials
	if ak, sk := os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY"); ak != "" && sk != "" {
		return Credentials{
			AccessKeyID:     ak,
			SecretAccessKey: sk,
			SessionToken:    os.Getenv("AWS_SESSION_TOKEN"),
		}, nil
	}

	src := p.selectSource()

	for {
		p.mu.Lock()
		now := p.now()
		if p.cached != nil && p.cachedSource == src.key && !p.cached.Expiration.IsZero() && p.cached.Expiration.After(now.Add(5*time.Minute)) {
			c := *p.cached
			p.mu.Unlock()
			return c, nil
		}
		if p.inflight != nil {
			call := p.inflight
			p.mu.Unlock()
			select {
			case <-call.done:
				if call.source != src.key {
					continue
				}
				if call.err != nil && (errors.Is(call.err, context.Canceled) || errors.Is(call.err, context.DeadlineExceeded)) && ctx.Err() == nil {
					continue
				}
				return call.creds, call.err
			case <-ctx.Done():
				return Credentials{}, ctx.Err()
			}
		}

		// Become the singleflight refresh leader and release p.mu before blocking I/O.
		call := &inflightRefresh{
			done:   make(chan struct{}),
			source: src.key,
		}
		p.inflight = call
		p.mu.Unlock()

		creds, err := p.runRefresh(ctx, src, call)
		if err != nil {
			return Credentials{}, err
		}
		return creds, nil
	}
}

func (p *Provider) runRefresh(ctx context.Context, src credSource, call *inflightRefresh) (Credentials, error) {
	completed := false
	defer func() {
		if !completed {
			p.mu.Lock()
			if p.inflight == call {
				p.inflight = nil
			}
			call.err = errors.New("AWS credential refresh aborted unexpectedly")
			close(call.done)
			p.mu.Unlock()
		}
	}()

	creds, fetchErr := src.fn(ctx)

	p.mu.Lock()
	if fetchErr == nil {
		p.cached = &creds
		p.cachedSource = src.key
		call.creds = creds
		call.err = nil
	} else {
		// Re-read fresh p.now() AFTER network attempt before deciding if same-source cached creds are still valid (>15s).
		freshNow := p.now()
		if p.cached != nil && p.cachedSource == src.key && !p.cached.Expiration.IsZero() && p.cached.Expiration.After(freshNow.Add(15*time.Second)) {
			call.creds = *p.cached
			call.err = nil
		} else {
			call.err = fmt.Errorf("no valid AWS credentials found (%s: %w)", src.name, fetchErr)
		}
	}
	if p.inflight == call {
		p.inflight = nil
	}
	completed = true
	close(call.done)
	p.mu.Unlock()

	return call.creds, call.err
}

func isAllowedContainerFullURI(raw string, allowTestHost bool) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if allowTestHost && (host == "127.0.0.1" || host == "::1") {
		return true
	}
	switch host {
	case "169.254.170.23", "169.254.170.2", "fd00:ec2::23", "127.0.0.1", "::1", "localhost":
		return true
	default:
		return false
	}
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("token file is not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxBytes {
		clear(b)
		return nil, errors.New("token file exceeds maximum size")
	}
	return b, nil
}

func (p *Provider) fetchWebIdentitySTS(ctx context.Context, tokenFile, roleARN, sessionName string) (Credentials, error) {
	jwtBytes, err := readBoundedFile(tokenFile, 64*1024)
	if err != nil {
		return Credentials{}, fmt.Errorf("read AWS_WEB_IDENTITY_TOKEN_FILE: %w", err)
	}
	defer clear(jwtBytes)
	jwtStr := strings.TrimSpace(string(jwtBytes))
	if jwtStr == "" {
		return Credentials{}, errors.New("empty web identity token")
	}
	sessionName = strings.TrimSpace(sessionName)
	if sessionName == "" {
		sessionName = fmt.Sprintf("timedgate-%d", p.now().Unix())
	}
	region := strings.TrimSpace(os.Getenv("AWS_REGION"))
	if region == "" {
		region = strings.TrimSpace(os.Getenv("AWS_DEFAULT_REGION"))
	}
	stsURL := "https://sts.amazonaws.com/"
	if region != "" && reValidAWSRegion.MatchString(region) {
		stsURL = fmt.Sprintf("https://sts.%s.amazonaws.com/", region)
	}
	if p.STSEndpoint != "" {
		stsURL = strings.TrimRight(p.STSEndpoint, "/") + "/"
	}

	form := url.Values{}
	form.Set("Action", "AssumeRoleWithWebIdentity")
	form.Set("Version", "2011-06-15")
	form.Set("RoleArn", roleARN)
	form.Set("RoleSessionName", sessionName)
	form.Set("WebIdentityToken", jwtStr)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, stsURL, strings.NewReader(form.Encode()))
	if err != nil {
		return Credentials{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := p.stsClient().Do(req)
	if err != nil {
		return Credentials{}, fmt.Errorf("STS AssumeRoleWithWebIdentity request: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	if err != nil {
		return Credentials{}, err
	}
	defer clear(body)
	if resp.StatusCode != http.StatusOK {
		return Credentials{}, fmt.Errorf("STS AssumeRoleWithWebIdentity HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var parsed struct {
		XMLName xml.Name `xml:"AssumeRoleWithWebIdentityResponse"`
		Result  struct {
			Credentials struct {
				AccessKeyId     string `xml:"AccessKeyId"`
				SecretAccessKey string `xml:"SecretAccessKey"`
				SessionToken    string `xml:"SessionToken"`
				Expiration      string `xml:"Expiration"`
			} `xml:"Credentials"`
		} `xml:"AssumeRoleWithWebIdentityResult"`
	}
	if err := xml.Unmarshal(body, &parsed); err != nil {
		return Credentials{}, fmt.Errorf("decode STS AssumeRoleWithWebIdentity XML: %w", err)
	}
	c := parsed.Result.Credentials
	if c.AccessKeyId == "" || c.SecretAccessKey == "" || c.SessionToken == "" {
		return Credentials{}, errors.New("incomplete STS AssumeRoleWithWebIdentity credentials")
	}
	exp, err := parseStrictAWSTime(c.Expiration)
	if err != nil {
		return Credentials{}, fmt.Errorf("parse STS credential Expiration: %w", err)
	}
	return Credentials{
		AccessKeyID:     c.AccessKeyId,
		SecretAccessKey: c.SecretAccessKey,
		SessionToken:    c.SessionToken,
		Expiration:      exp,
	}, nil
}

func parseStrictAWSTime(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, errors.New("missing Expiration timestamp")
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil && !t.IsZero() {
		return t.UTC(), nil
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil && !t.IsZero() {
		return t.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("malformed RFC3339 timestamp %q", raw)
}

func isValidIMDSRoleName(roleName string) bool {
	if roleName == "" || strings.Contains(roleName, "..") || strings.ContainsAny(roleName, `/\?#`) {
		return false
	}
	for i := 0; i < len(roleName); i++ {
		c := roleName[i]
		if c <= 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

func (p *Provider) fetchEC2IMDSv2(ctx context.Context, base string) (Credentials, error) {
	cli := p.metadataClient()
	tokReq, err := http.NewRequestWithContext(ctx, http.MethodPut, base+"/latest/api/token", nil)
	if err != nil {
		return Credentials{}, err
	}
	tokReq.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "21600")
	tokResp, err := cli.Do(tokReq)
	if err != nil {
		return Credentials{}, err
	}
	defer tokResp.Body.Close()
	if tokResp.StatusCode != http.StatusOK {
		return Credentials{}, fmt.Errorf("IMDSv2 token HTTP %d", tokResp.StatusCode)
	}
	tokBytes, err := io.ReadAll(io.LimitReader(tokResp.Body, 4096))
	defer clear(tokBytes)
	if err != nil {
		return Credentials{}, fmt.Errorf("read IMDSv2 token: %w", err)
	}
	token := strings.TrimSpace(string(tokBytes))
	if token == "" {
		return Credentials{}, errors.New("empty IMDSv2 token")
	}

	roleReq, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/latest/meta-data/iam/security-credentials/", nil)
	if err != nil {
		return Credentials{}, err
	}
	roleReq.Header.Set("X-aws-ec2-metadata-token", token)
	roleResp, err := cli.Do(roleReq)
	if err != nil {
		return Credentials{}, err
	}
	defer roleResp.Body.Close()
	if roleResp.StatusCode != http.StatusOK {
		return Credentials{}, fmt.Errorf("IMDSv2 role lookup HTTP %d", roleResp.StatusCode)
	}
	roleBytes, err := io.ReadAll(io.LimitReader(roleResp.Body, 1024))
	if err != nil {
		return Credentials{}, fmt.Errorf("read IMDSv2 role list: %w", err)
	}
	roleName := strings.TrimSpace(strings.Split(string(roleBytes), "\n")[0])
	if roleName == "" {
		return Credentials{}, errors.New("no EC2 IAM Instance Profile attached")
	}
	if !isValidIMDSRoleName(roleName) {
		return Credentials{}, fmt.Errorf("invalid EC2 IAM role name %q", roleName)
	}
	return p.fetchJSONCreds(ctx, base+"/latest/meta-data/iam/security-credentials/"+url.PathEscape(roleName), token, "")
}

func (p *Provider) fetchJSONCreds(ctx context.Context, targetURL, imdsToken, authHeader string) (Credentials, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return Credentials{}, err
	}
	if imdsToken != "" {
		req.Header.Set("X-aws-ec2-metadata-token", imdsToken)
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	resp, err := p.metadataClient().Do(req)
	if err != nil {
		return Credentials{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Credentials{}, fmt.Errorf("metadata creds HTTP %d", resp.StatusCode)
	}
	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return Credentials{}, err
	}
	defer clear(rawBody)
	var raw struct {
		AccessKeyId     string `json:"AccessKeyId"`
		SecretAccessKey string `json:"SecretAccessKey"`
		Token           string `json:"Token"`
		Expiration      string `json:"Expiration"`
	}
	if err := json.Unmarshal(rawBody, &raw); err != nil {
		return Credentials{}, err
	}
	if raw.AccessKeyId == "" || raw.SecretAccessKey == "" {
		return Credentials{}, errors.New("incomplete metadata credentials response")
	}
	exp, err := parseStrictAWSTime(raw.Expiration)
	if err != nil {
		return Credentials{}, fmt.Errorf("metadata credential Expiration invalid: %w", err)
	}
	return Credentials{
		AccessKeyID:     raw.AccessKeyId,
		SecretAccessKey: raw.SecretAccessKey,
		SessionToken:    raw.Token,
		Expiration:      exp,
	}, nil
}
