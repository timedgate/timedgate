package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/timedgate/timedgate/pkg/grant"
	"github.com/timedgate/timedgate/services/connector/internal/vault"
)

func TestBuildGuacConnectParamsWindowsADAndSelfSignedRDP(t *testing.T) {
	g := &grant.GrantPayload{
		JTI:             "jti-rdp-1",
		Protocol:        "rdp",
		TargetHost:      "10.0.2.50",
		TargetPort:      3389,
		ClipboardPolicy: "paste_in_only",
	}
	cred := &vault.TargetCredential{
		Username: []byte(`CORP\svc-sql-admin`),
		Password: []byte("Sup3rS3cret!"),
	}
	p := buildGuacConnectParams(g, cred, "connector", 45123, "/var/run/guac-ts")
	if p["domain"] != "CORP" || p["username"] != "svc-sql-admin" {
		t.Fatalf("expected AD DOMAIN\\user split, got domain=%q user=%q", p["domain"], p["username"])
	}
	if p["security"] != "any" {
		t.Fatalf("expected security=any, got %q", p["security"])
	}
	if p["ignore-cert"] != "true" {
		t.Fatalf("expected ignore-cert=true when no cert_fingerprint pinned, got %q", p["ignore-cert"])
	}
	if p["disable-copy"] != "true" || p["enable-drive"] != "false" || p["disable-download"] != "true" || p["disable-upload"] != "true" {
		t.Fatalf("expected hard exfiltration guardrails enabled, got %+v", p)
	}

	// When admin pins a cert fingerprint, ignore-cert MUST flip to false
	g.CertFingerprint = "AA:BB:CC:DD"
	pPinned := buildGuacConnectParams(g, cred, "connector", 45123, "/var/run/guac-ts")
	if pPinned["ignore-cert"] != "false" || pPinned["cert-fingerprints"] != "AA:BB:CC:DD" {
		t.Fatalf("expected pinned cert enforcement, got ignore-cert=%q fp=%q", pPinned["ignore-cert"], pPinned["cert-fingerprints"])
	}
}

func TestBuildGuacConnectParamsEncryptedSSHPEMKey(t *testing.T) {
	g := &grant.GrantPayload{
		JTI:             "jti-ssh-1",
		Protocol:        "ssh",
		ClipboardPolicy: "disabled",
	}
	cred := &vault.TargetCredential{
		Username:   []byte("ec2-user"),
		PrivateKey: []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nTEST\n-----END OPENSSH PRIVATE KEY-----"),
		Passphrase: []byte("pem-pass-123"),
	}
	p := buildGuacConnectParams(g, cred, "connector", 45124, "/var/run/guac-ts")
	if p["username"] != "ec2-user" || p["domain"] != "" {
		t.Fatalf("unexpected SSH user/domain: %q / %q", p["username"], p["domain"])
	}
	if p["passphrase"] != "pem-pass-123" || p["disable-paste"] != "true" {
		t.Fatalf("expected encrypted PEM passphrase and disabled paste, got %+v", p)
	}
}

func TestParseEd25519PubEnvFormats(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	rawB64 := base64.StdEncoding.EncodeToString(pub)
	rawURL := base64.RawURLEncoding.EncodeToString(pub)
	spkiDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal spki: %v", err)
	}
	spkiB64 := base64.StdEncoding.EncodeToString(spkiDER)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spkiDER})

	for name, tc := range map[string]string{
		"raw_std_b64":  rawB64,
		"raw_url_b64":  rawURL,
		"spki_der_b64": spkiB64,
		"spki_pem":     string(pemBytes),
	} {
		got, err := parseEd25519PubEnv(tc)
		if err != nil {
			t.Fatalf("%s failed: %v", name, err)
		}
		if !got.Equal(pub) {
			t.Fatalf("%s mismatch: got %x want %x", name, got, pub)
		}
	}
	if _, err := parseEd25519PubEnv("not-a-valid-key"); err == nil {
		t.Fatalf("expected invalid key to return error")
	}
}

func TestBuildTimedTypescriptParsesGuacdTimingAndStripsANSI(t *testing.T) {
	line1 := "Script started on 2026-11-28\n"
	line2a := "\x1b[32mroot@prod:~# who"
	line2b := "ami\x1b[0m\n"
	line3 := "root\n"
	line4a := "\x1b["
	line4b := "31mrm -rf /tmp/test\x1b[0m\n"
	ts := []byte(line1 + line2a + line2b + line3 + line4a + line4b)
	timing := []byte(
		"0.000000 29\n" + // line1 (29B) at 0ms
			"1.500000 21\n" + // line2a (21B) at 1500ms
			"0.100000 8\n" + // line2b (8B) at 1600ms
			"0.400000 5\n" + // line3 (5B) at 2000ms
			"2.000000 2\n" + // line4a (2B, split ANSI) at 4000ms
			"0.050000 24\n", // line4b (24B) at 4050ms
	)
	out := buildTimedTypescript(ts, timing)
	if !strings.Contains(out, "[1500ms] root@prod:~# whoami") {
		t.Fatalf("expected 1500ms reassembled whoami line, got:\n%s", out)
	}
	if !strings.Contains(out, "[4000ms] rm -rf /tmp/test") {
		t.Fatalf("expected 4000ms ANSI-stripped rm line, got:\n%s", out)
	}
	if strings.Contains(out, "\x1b[") || strings.Contains(out, "31m") {
		t.Fatalf("expected ANSI codes fully stripped even across chunks, got:\n%s", out)
	}
}
