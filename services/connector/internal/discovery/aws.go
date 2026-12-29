package discovery

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/timedgate/timedgate/pkg/awsauth"
)

var (
	reAWSRegion  = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d+$`)
	reSafeSecret = regexp.MustCompile(`[^a-zA-Z0-9_.-]+`)
)

// DiscoveredTarget represents an EC2 instance or RDS database automatically discovered
// inside the customer's VPC via IAM tag polling (zero inbound ports, zero manual IP maintenance).
type DiscoveredTarget struct {
	Source       string `json:"source"`        // "aws_ec2" | "aws_rds"
	ResourceID   string `json:"resource_id"`   // e.g. i-0123456789abcdef0 or db-prod-01
	Name         string `json:"name"`
	Environment  string `json:"environment"`   // production | staging | development
	Protocol     string `json:"protocol"`      // ssh | rdp | postgres
	Host         string `json:"host"`
	Port         int    `json:"port"`
	SecretRef    string `json:"secret_ref"`
	DBReadOnly   bool   `json:"db_read_only,omitempty"`
	SSHPrincipal string `json:"ssh_ca_principal,omitempty"`
}

// AWSDiscoverer polls AWS EC2 and RDS read-only Describe APIs for tagged private workloads.
type AWSDiscoverer struct {
	Region        string
	TagKey        string // Default: "timedgate:access"
	TagValue      string // Default: "true"
	EC2Endpoint   string // Optional test override
	RDSEndpoint   string // Optional test override
	CredsProvider *awsauth.Provider
	HTTPClient    *http.Client
}

func (d *AWSDiscoverer) client() *http.Client {
	if d.HTTPClient != nil {
		return d.HTTPClient
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (d *AWSDiscoverer) resolveRegionAndCreds(ctx context.Context) (string, awsauth.Credentials, error) {
	region := strings.TrimSpace(d.Region)
	if region == "" {
		region = "us-east-1"
	}
	if !reAWSRegion.MatchString(region) {
		return "", awsauth.Credentials{}, fmt.Errorf("invalid AWS region %q", region)
	}
	prov := d.CredsProvider
	if prov == nil {
		prov = &awsauth.Provider{HTTPClient: d.HTTPClient}
	}
	creds, err := prov.Resolve(ctx)
	if err != nil {
		return "", awsauth.Credentials{}, err
	}
	return region, creds, nil
}

// DiscoverAll polls both EC2 and RDS targets, returning the combined discovered inventory.
func (d *AWSDiscoverer) DiscoverAll(ctx context.Context) ([]DiscoveredTarget, error) {
	ec2Targets, ec2Err := d.DiscoverEC2(ctx)
	rdsTargets, rdsErr := d.DiscoverRDS(ctx)
	if ec2Err != nil && rdsErr != nil {
		return nil, fmt.Errorf("ec2=%v; rds=%v", ec2Err, rdsErr)
	}
	return append(ec2Targets, rdsTargets...), nil
}

func (d *AWSDiscoverer) DiscoverEC2(ctx context.Context) ([]DiscoveredTarget, error) {
	region, creds, err := d.resolveRegionAndCreds(ctx)
	if err != nil {
		return nil, err
	}
	tagKey := strings.TrimSpace(d.TagKey)
	if tagKey == "" {
		tagKey = "timedgate:access"
	}
	tagVal := strings.TrimSpace(d.TagValue)
	if tagVal == "" {
		tagVal = "true"
	}
	base := d.EC2Endpoint
	if base == "" {
		base = fmt.Sprintf("https://ec2.%s.amazonaws.com/", region)
	}
	cli := d.client()
	allowRoot := os.Getenv("TG_ALLOW_ROOT_SSH_CA") == "1"

	var out []DiscoveredTarget
	nextToken := ""
	for page := 0; page < 20; page++ {
		q := url.Values{
			"Action":           {"DescribeInstances"},
			"Version":          {"2016-11-15"},
			"Filter.1.Name":    {"instance-state-name"},
			"Filter.1.Value.1": {"running"},
			"Filter.2.Name":    {"tag:" + tagKey},
			"Filter.2.Value.1": {tagVal},
		}
		if nextToken != "" {
			q.Set("NextToken", nextToken)
		}
		reqURL := strings.TrimRight(base, "/") + "/?" + q.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
		if err != nil {
			return nil, err
		}
		awsauth.SignRequest(req, nil, creds, region, "ec2", time.Now().UTC())
		resp, err := cli.Do(req)
		if err != nil {
			return nil, err
		}
		raw, rerr := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
		_ = resp.Body.Close()
		if rerr != nil {
			return nil, rerr
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("ec2 DescribeInstances HTTP %d", resp.StatusCode)
		}

		var parsed struct {
			NextToken    string `xml:"nextToken"`
			Reservations []struct {
				Instances []struct {
					InstanceID       string `xml:"instanceId"`
					PrivateIPAddress string `xml:"privateIpAddress"`
					Platform         string `xml:"platform"`
					TagSet           []struct {
						Key   string `xml:"key"`
						Value string `xml:"value"`
					} `xml:"tagSet>item"`
				} `xml:"instancesSet>item"`
			} `xml:"reservationSet>item"`
		}
		if err := xml.Unmarshal(raw, &parsed); err != nil {
			return nil, err
		}

		for _, res := range parsed.Reservations {
			for _, inst := range res.Instances {
				if inst.InstanceID == "" || inst.PrivateIPAddress == "" {
					continue
				}
				tags := map[string]string{}
				for _, t := range inst.TagSet {
					tags[strings.ToLower(strings.TrimSpace(t.Key))] = strings.TrimSpace(t.Value)
				}
				proto := strings.ToLower(tags["timedgate:protocol"])
				if proto == "" {
					if strings.EqualFold(inst.Platform, "windows") {
						proto = "rdp"
					} else {
						proto = "ssh"
					}
				}
				if proto != "ssh" && proto != "rdp" && proto != "postgres" {
					continue
				}
				port := 22
				if proto == "rdp" {
					port = 3389
				} else if proto == "postgres" {
					port = 5432
				}
				rawName := tags["timedgate:name"]
				if rawName == "" {
					rawName = tags["name"]
				}
				if rawName == "" {
					rawName = inst.InstanceID
				}
				cleanName := sanitizeTargetName(rawName)
				env := normalizeEnv(tags["timedgate:env"])

				principal := strings.TrimSpace(tags["timedgate:ssh_principal"])
				if principal == "" {
					principal = "ubuntu"
				}
				if strings.EqualFold(principal, "root") && !allowRoot {
					principal = "ubuntu"
				}

				secRef := scopedDiscoveredSecretRef(tags["timedgate:secret_ref"], proto, region, env, inst.InstanceID, principal, allowRoot)
				out = append(out, DiscoveredTarget{
					Source:       "aws_ec2",
					ResourceID:   inst.InstanceID,
					Name:         cleanName,
					Environment:  env,
					Protocol:     proto,
					Host:         inst.PrivateIPAddress,
					Port:         port,
					SecretRef:    secRef,
					DBReadOnly:   strings.EqualFold(tags["timedgate:db_read_only"], "true"),
					SSHPrincipal: principal,
				})
			}
		}
		if strings.TrimSpace(parsed.NextToken) == "" {
			break
		}
		nextToken = strings.TrimSpace(parsed.NextToken)
	}
	return out, nil
}

// DiscoverRDS discovers PostgreSQL / Aurora PostgreSQL RDS instances carrying the configured access tag.
func (d *AWSDiscoverer) DiscoverRDS(ctx context.Context) ([]DiscoveredTarget, error) {
	region, creds, err := d.resolveRegionAndCreds(ctx)
	if err != nil {
		return nil, err
	}
	tagKey := strings.ToLower(strings.TrimSpace(d.TagKey))
	if tagKey == "" {
		tagKey = "timedgate:access"
	}
	tagVal := strings.TrimSpace(d.TagValue)
	if tagVal == "" {
		tagVal = "true"
	}
	base := d.RDSEndpoint
	if base == "" {
		base = fmt.Sprintf("https://rds.%s.amazonaws.com/", region)
	}
	cli := d.client()

	var out []DiscoveredTarget
	marker := ""
	for page := 0; page < 20; page++ {
		q := url.Values{
			"Action":  {"DescribeDBInstances"},
			"Version": {"2014-10-31"},
		}
		if marker != "" {
			q.Set("Marker", marker)
		}
		reqURL := strings.TrimRight(base, "/") + "/?" + q.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
		if err != nil {
			return nil, err
		}
		awsauth.SignRequest(req, nil, creds, region, "rds", time.Now().UTC())
		resp, err := cli.Do(req)
		if err != nil {
			return nil, err
		}
		raw, rerr := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
		_ = resp.Body.Close()
		if rerr != nil {
			return nil, rerr
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("rds DescribeDBInstances HTTP %d", resp.StatusCode)
		}

		var parsed struct {
			Marker      string `xml:"DescribeDBInstancesResult>Marker"`
			DBInstances []struct {
				DBInstanceIdentifier string `xml:"DBInstanceIdentifier"`
				DBInstanceStatus     string `xml:"DBInstanceStatus"`
				Engine               string `xml:"Engine"`
				Endpoint             struct {
					Address string `xml:"Address"`
					Port    int    `xml:"Port"`
				} `xml:"Endpoint"`
				TagList []struct {
					Key   string `xml:"Key"`
					Value string `xml:"Value"`
				} `xml:"TagList>Tag"`
			} `xml:"DescribeDBInstancesResult>DBInstances>DBInstance"`
		}
		if err := xml.Unmarshal(raw, &parsed); err != nil {
			return nil, err
		}
		for _, db := range parsed.DBInstances {
			eng := strings.ToLower(strings.TrimSpace(db.Engine))
			if !strings.Contains(eng, "postgres") || db.Endpoint.Address == "" || db.DBInstanceIdentifier == "" {
				continue
			}
			tags := map[string]string{}
			for _, t := range db.TagList {
				tags[strings.ToLower(strings.TrimSpace(t.Key))] = strings.TrimSpace(t.Value)
			}
			if !strings.EqualFold(tags[tagKey], tagVal) {
				continue
			}
			env := normalizeEnv(tags["timedgate:env"])
			name := sanitizeTargetName(tags["timedgate:name"])
			if name == "" {
				name = sanitizeTargetName(db.DBInstanceIdentifier)
			}
			port := db.Endpoint.Port
			if port <= 0 {
				port = 5432
			}
			// Default RDS targets to ReadOnly=true unless explicitly tagged `timedgate:db_read_only=false`
			readOnly := !strings.EqualFold(tags["timedgate:db_read_only"], "false")
			secRef := scopedDiscoveredSecretRef(tags["timedgate:secret_ref"], "postgres", region, env, db.DBInstanceIdentifier, "", false)
			out = append(out, DiscoveredTarget{
				Source:      "aws_rds",
				ResourceID:  db.DBInstanceIdentifier,
				Name:        name,
				Environment: env,
				Protocol:    "postgres",
				Host:        db.Endpoint.Address,
				Port:        port,
				SecretRef:   secRef,
				DBReadOnly:  readOnly,
			})
		}
		if strings.TrimSpace(parsed.Marker) == "" {
			break
		}
		marker = strings.TrimSpace(parsed.Marker)
	}
	return out, nil
}

// scopedDiscoveredSecretRef prevents cross-environment Vault secret theft via EC2/RDS tag injection:
// any custom `timedgate:secret_ref` MUST live under `timedgate/<env>/...` (never referencing `production` from `development`!).
func scopedDiscoveredSecretRef(customRef, proto, region, env, resourceID, sshPrincipal string, allowRoot bool) string {
	safeID := strings.Trim(reSafeSecret.ReplaceAllString(resourceID, "-"), "-")
	if safeID == "" {
		safeID = "resource"
	}
	customRef = strings.TrimSpace(customRef)
	if customRef != "" && !strings.ContainsAny(customRef, "?#@ \t\r\n\\") && !strings.Contains(customRef, "..") {
		parts := strings.SplitN(customRef, "://", 2)
		if len(parts) == 2 {
			scheme, rest := parts[0], parts[1]
			seg := strings.SplitN(rest, "/", 2)
			if len(seg) == 2 {
				if scheme == "ssh-ca" && seg[0] == "ephemeral" && (!strings.EqualFold(seg[1], "root") || allowRoot) {
					return customRef
				}
				reqSlash := "timedgate/" + env + "/"
				reqDash := "timedgate-" + env + "-"
				reqUnder := "timedgate_" + env + "_"
				subPath := seg[1]
				if scheme == "vault" {
					subPath = strings.TrimPrefix(subPath, "data/")
				}
				if (scheme == "aws-sm" || scheme == "vault" || scheme == "az-kv" || scheme == "gcp-sm") &&
					(strings.HasPrefix(subPath, reqSlash) || strings.HasPrefix(subPath, reqDash) || strings.HasPrefix(subPath, reqUnder)) {
					return customRef
				}
			}
		}
	}
	if proto == "ssh" {
		return "ssh-ca://ephemeral/" + sshPrincipal
	}
	return fmt.Sprintf("aws-sm://%s/timedgate/%s/%s", region, env, safeID)
}

func normalizeEnv(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "stage", "staging":
		return "staging"
	case "dev", "development":
		return "development"
	default:
		return "production"
	}
}

func sanitizeTargetName(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}
