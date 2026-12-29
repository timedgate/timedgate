package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/timedgate/timedgate/pkg/awsauth"
)

var (
	reAWSRegion   = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d+$`)
	reAWSSecretID = regexp.MustCompile(`^[a-zA-Z0-9/_+=.@-]{1,512}$`)
)

// AWSSecretsManagerProvider fetches secrets via native AWS SigV4 (zero bloated SDK dependency).
// Supports ECS Task Role, EC2 IMDSv2 (auto-refreshing STS), or env creds via pkg/awsauth.
type AWSSecretsManagerProvider struct {
	HTTPClient    *http.Client
	Endpoint      string // Optional override for local tests/LocalStack
	NowFunc       func() time.Time
	CredsProvider *awsauth.Provider

	stateMu      sync.Mutex
	defaultCreds *awsauth.Provider
	defaultCli   *http.Client
}

type awsCreds = awsauth.Credentials

func (a *AWSSecretsManagerProvider) httpClient() *http.Client {
	if a.HTTPClient != nil {
		return a.HTTPClient
	}
	a.stateMu.Lock()
	defer a.stateMu.Unlock()
	if a.defaultCli == nil {
		a.defaultCli = &http.Client{
			Timeout: 8 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return a.defaultCli
}

func (a *AWSSecretsManagerProvider) Fetch(ctx context.Context, path string) (*TargetCredential, error) {
	// Expected path: <region>/<secret-id> (from aws-sm://<region>/<secret-id>)
	parts := strings.SplitN(path, "/", 2)
	if len(parts) != 2 || !reAWSRegion.MatchString(parts[0]) || !reAWSSecretID.MatchString(parts[1]) || strings.Contains(parts[1], "..") {
		return nil, fmt.Errorf("invalid aws-sm path %q (want valid AWS <region>/<secret-name>)", path)
	}
	region, secretID := parts[0], parts[1]

	creds, err := a.resolveCreds(ctx)
	if err != nil {
		return nil, fmt.Errorf("resolve AWS credentials: %w", err)
	}

	payload, _ := json.Marshal(map[string]string{"SecretId": secretID})
	host := fmt.Sprintf("secretsmanager.%s.amazonaws.com", region)
	urlStr := "https://" + host + "/"
	if a.Endpoint != "" {
		urlStr = a.Endpoint
		host = strings.TrimPrefix(strings.TrimPrefix(a.Endpoint, "https://"), "http://")
		if idx := strings.IndexByte(host, '/'); idx >= 0 {
			host = host[:idx]
		}
	}

	now := time.Now().UTC()
	if a.NowFunc != nil {
		now = a.NowFunc().UTC()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, urlStr, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Host = host
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "secretsmanager.GetSecretValue")
	SignAWSV4(req, payload, creds, region, "secretsmanager", now)

	resp, err := a.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("AWS Secrets Manager request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("AWS Secrets Manager HTTP %d: %s", resp.StatusCode, string(body))
	}

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return nil, err
	}
	defer clear(rawResp)

	var smResp struct {
		SecretString json.RawMessage `json:"SecretString"`
	}
	if err := json.Unmarshal(rawResp, &smResp); err != nil {
		return nil, err
	}
	defer clear(smResp.SecretString)

	secretBytes, err := decodeJSONStringBytes(smResp.SecretString)
	if err != nil || len(secretBytes) == 0 {
		clear(secretBytes)
		return nil, errors.New("AWS Secrets Manager returned empty SecretString")
	}
	defer clear(secretBytes)
	return parseSecretJSON(secretBytes)
}

func (a *AWSSecretsManagerProvider) resolveCreds(ctx context.Context) (awsCreds, error) {
	a.stateMu.Lock()
	prov := a.CredsProvider
	if prov == nil {
		if a.defaultCreds == nil {
			a.defaultCreds = &awsauth.Provider{HTTPClient: a.HTTPClient, NowFunc: a.NowFunc}
		}
		prov = a.defaultCreds
	}
	a.stateMu.Unlock()
	return prov.Resolve(ctx)
}

// SignAWSV4 signs an HTTP request using AWS Signature Version 4 (HMAC-SHA256).
func SignAWSV4(req *http.Request, payload []byte, creds awsCreds, region, service string, now time.Time) {
	awsauth.SignRequest(req, payload, creds, region, service, now.UTC())
}
