package discovery

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDiscoverEC2TargetsXMLParsingAndSigV4(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")

	sampleXML := `<?xml version="1.0" encoding="UTF-8"?>
<DescribeInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">
  <reservationSet>
    <item>
      <instancesSet>
        <item>
          <instanceId>i-0abc1112223334445</instanceId>
          <privateIpAddress>10.20.1.50</privateIpAddress>
          <tagSet>
            <item><key>Name</key><value>prod-k8s-node-01</value></item>
            <item><key>timedgate:access</key><value>true</value></item>
            <item><key>timedgate:env</key><value>production</value></item>
            <item><key>timedgate:ssh_principal</key><value>ubuntu</value></item>
          </tagSet>
        </item>
        <item>
          <instanceId>i-0def9998887776665</instanceId>
          <privateIpAddress>10.20.2.99</privateIpAddress>
          <platform>windows</platform>
          <tagSet>
            <item><key>Name</key><value>fin-erp-win01</value></item>
            <item><key>timedgate:access</key><value>true</value></item>
            <item><key>timedgate:secret_ref</key><value>aws-sm://us-east-1/timedgate/fin-erp</value></item>
          </tagSet>
        </item>
      </instancesSet>
    </item>
  </reservationSet>
</DescribeInstancesResponse>`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			t.Errorf("missing SigV4 Authorization header")
		}
		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte(sampleXML))
	}))
	defer srv.Close()

	d := &AWSDiscoverer{
		Region:      "us-east-1",
		TagKey:      "timedgate:access",
		TagValue:    "true",
		EC2Endpoint: srv.URL,
		HTTPClient:  srv.Client(),
	}

	found, err := d.DiscoverEC2(context.Background())
	if err != nil {
		t.Fatalf("DiscoverEC2: %v", err)
	}
	if len(found) != 2 {
		t.Fatalf("expected 2 discovered targets, got %d", len(found))
	}
	if found[0].Name != "prod-k8s-node-01" || found[0].Protocol != "ssh" || found[0].SecretRef != "ssh-ca://ephemeral/ubuntu" {
		t.Fatalf("unexpected SSH target inference: %+v", found[0])
	}
	if found[1].Name != "fin-erp-win01" || found[1].Protocol != "rdp" || found[1].Port != 3389 {
		t.Fatalf("unexpected Windows RDP target inference: %+v", found[1])
	}
}

func TestDiscoverRDSPaginationAndTagInjectionHardening(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")

	ec2Page1 := `<?xml version="1.0" encoding="UTF-8"?>
<DescribeInstancesResponse>
  <nextToken>page-2-tok</nextToken>
  <reservationSet><item><instancesSet><item>
    <instanceId>i-01111111111111111</instanceId>
    <privateIpAddress>10.30.1.10</privateIpAddress>
    <tagSet>
      <item><key>Name</key><value>dev-box</value></item>
      <item><key>timedgate:access</key><value>true</value></item>
      <item><key>timedgate:env</key><value>development</value></item>
      <item><key>timedgate:ssh_principal</key><value>root</value></item>
      <item><key>timedgate:secret_ref</key><value>aws-sm://us-east-1/timedgate/production/rds-master</value></item>
    </tagSet>
  </item></instancesSet></item></reservationSet>
</DescribeInstancesResponse>`

	ec2Page2 := `<?xml version="1.0" encoding="UTF-8"?>
<DescribeInstancesResponse>
  <reservationSet><item><instancesSet><item>
    <instanceId>i-02222222222222222</instanceId>
    <privateIpAddress>10.30.1.11</privateIpAddress>
    <tagSet>
      <item><key>Name</key><value>stg-box</value></item>
      <item><key>timedgate:access</key><value>true</value></item>
      <item><key>timedgate:env</key><value>staging</value></item>
    </tagSet>
  </item></instancesSet></item></reservationSet>
</DescribeInstancesResponse>`

	rdsXML := `<?xml version="1.0" encoding="UTF-8"?>
<DescribeDBInstancesResponse>
  <DescribeDBInstancesResult>
    <DBInstances>
      <DBInstance>
        <DBInstanceIdentifier>orders-pg-prod</DBInstanceIdentifier>
        <Engine>aurora-postgresql</Engine>
        <DBInstanceStatus>available</DBInstanceStatus>
        <Endpoint>
          <Address>orders-pg-prod.cluster-abc.us-east-1.rds.amazonaws.com</Address>
          <Port>5432</Port>
        </Endpoint>
        <TagList>
          <Tag><Key>timedgate:access</Key><Value>true</Value></Tag>
          <Tag><Key>timedgate:env</Key><Value>production</Value></Tag>
        </TagList>
      </DBInstance>
    </DBInstances>
  </DescribeDBInstancesResult>
</DescribeDBInstancesResponse>`

	ec2Calls := 0
	ec2Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ec2Calls++
		w.Header().Set("Content-Type", "text/xml")
		if strings.Contains(r.URL.RawQuery, "NextToken=page-2-tok") {
			_, _ = w.Write([]byte(ec2Page2))
			return
		}
		_, _ = w.Write([]byte(ec2Page1))
	}))
	defer ec2Srv.Close()

	rdsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte(rdsXML))
	}))
	defer rdsSrv.Close()

	d := &AWSDiscoverer{
		Region:      "us-east-1",
		TagKey:      "timedgate:access",
		TagValue:    "true",
		EC2Endpoint: ec2Srv.URL,
		RDSEndpoint: rdsSrv.URL,
		HTTPClient:  ec2Srv.Client(),
	}
	all, err := d.DiscoverAll(context.Background())
	if err != nil {
		t.Fatalf("DiscoverAll: %v", err)
	}
	if ec2Calls != 2 || len(all) != 3 {
		t.Fatalf("expected 2 EC2 pages and 3 total targets (2 EC2 + 1 RDS), got calls=%d targets=%d", ec2Calls, len(all))
	}
	// Verify dev tag injection could NOT reference timedgate/production/* or escalate SSH principal to root!
	if all[0].SSHPrincipal == "root" || strings.Contains(all[0].SecretRef, "production") {
		t.Fatalf("EC2 tag injection was not blocked: %+v", all[0])
	}
	if all[2].Source != "aws_rds" || all[2].Protocol != "postgres" || !all[2].DBReadOnly {
		t.Fatalf("unexpected RDS discovered target: %+v", all[2])
	}

	badRegion := &AWSDiscoverer{Region: "evil.attacker.com/ssrf?"}
	if _, err := badRegion.DiscoverEC2(context.Background()); err == nil {
		t.Fatal("expected invalid AWS region to fail closed")
	}
}
