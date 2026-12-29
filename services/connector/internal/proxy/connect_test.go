package proxy

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestDialTLSOverCorporateHTTPConnectProxy(t *testing.T) {
	// 1. Self-signed TLS 1.3 echo server simulating TimedGate Relay
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "relay.local"},
		DNSNames:     []string{"relay.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	tlsCert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	pool := x509.NewCertPool()
	cert, _ := x509.ParseCertificate(der)
	pool.AddCert(cert)

	relayLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{tlsCert}})
	if err != nil {
		t.Fatal(err)
	}
	defer relayLn.Close()
	go func() {
		c, err := relayLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write([]byte("OK_OVER_PROXY"))
	}()

	// 2. Simulated Corporate Squid/Zscaler Proxy requiring Proxy-Authorization Basic
	var gotAuth string
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	go func() {
		c, err := proxyLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil || req.Method != http.MethodConnect {
			return
		}
		gotAuth = req.Header.Get("Proxy-Authorization")
		target, err := net.Dial("tcp", req.Host)
		if err != nil {
			return
		}
		defer target.Close()
		_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		go io.Copy(target, br)
		_, _ = io.Copy(c, target)
	}()

	conn, err := DialTLSWithOptionalProxy(
		relayLn.Addr().String(),
		"http://corpuser:corppass@"+proxyLn.Addr().String(),
		&tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: "relay.local"},
		5*time.Second,
	)
	if err != nil {
		t.Fatalf("DialTLSWithOptionalProxy failed: %v", err)
	}
	defer conn.Close()

	buf := make([]byte, 32)
	n, _ := conn.Read(buf)
	if string(buf[:n]) != "OK_OVER_PROXY" {
		t.Fatalf("expected OK_OVER_PROXY, got %q", string(buf[:n]))
	}
	if !strings.HasPrefix(gotAuth, "Basic ") {
		t.Fatalf("expected Proxy-Authorization Basic header, got %q", gotAuth)
	}
}

func TestDialTLSProxyRedactsCredentialsInErrors(t *testing.T) {
	badProxies := []string{
		"socks5://supersecretuser:TopSecretPass!99@proxy.corp.local:1080",
		"http://supersecretuser:TopSecretPass!99@bad host:8080",
		"ftp://supersecretuser:TopSecretPass!99@proxy.corp.local:21",
		"http://supersecretuser:TopSecretPass!99@proxy.corp.local:99999",
		"://supersecretuser:TopSecretPass!99@broken",
	}
	for _, raw := range badProxies {
		_, err := DialTLSWithOptionalProxy("relay.local:8443", raw, &tls.Config{MinVersion: tls.VersionTLS13}, time.Second)
		if err == nil {
			t.Fatalf("expected error for invalid proxy URL %q", raw)
		}
		if strings.Contains(err.Error(), "TopSecretPass!99") || strings.Contains(err.Error(), "supersecretuser") {
			t.Fatalf("proxy error leaked credentials: %v", err)
		}
	}
}

func TestDialTLSValidateTargetAddrStrict(t *testing.T) {
	badTargets := []string{
		"",
		":443",
		"relay.local",
		"relay.local:0",
		"relay.local:65536",
		"relay.local:0443",
		"relay.local:+443",
		"relay.local:-1",
		"relay.local:https",
		"relay.local/path:443",
		"relay.local?x=1:443",
		"relay.local#frag:443",
		"relay.local:443\r\nX-Injected: 1",
		"relay.local\x00:443",
		"relay.local\x7f:443",
		"relay.local :443",
	}
	for _, target := range badTargets {
		if err := validateTargetAddr(target); err == nil {
			t.Fatalf("expected validateTargetAddr(%q) to fail", target)
		}
		if _, err := DialTLSWithOptionalProxy(target, "", &tls.Config{MinVersion: tls.VersionTLS13}, time.Second); err == nil {
			t.Fatalf("expected DialTLSWithOptionalProxy(%q) to fail", target)
		}
	}
	for _, good := range []string{"relay.timedgate.com:8443", "127.0.0.1:443", "[::1]:65535"} {
		if err := validateTargetAddr(good); err != nil {
			t.Fatalf("expected validateTargetAddr(%q) to succeed, got: %v", good, err)
		}
	}
}

func TestDialTLSProxyRejectsOversizedConnectHeadersAndStreamsPast16KB(t *testing.T) {
	// 1. Hostile proxy sending >16KiB of CONNECT headers MUST fail closed cleanly.
	hostileLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hostileLn.Close()
	go func() {
		c, err := hostileLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		_, _ = http.ReadRequest(br)
		_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n"))
		chunk := "X-Junk: " + strings.Repeat("A", 1024) + "\r\n"
		for i := 0; i < 32; i++ {
			if _, werr := c.Write([]byte(chunk)); werr != nil {
				return
			}
		}
		_, _ = c.Write([]byte("\r\n"))
	}()

	_, err = DialTLSWithOptionalProxy(
		"relay.local:8443",
		"http://"+hostileLn.Addr().String(),
		&tls.Config{MinVersion: tls.VersionTLS13, ServerName: "relay.local"},
		2*time.Second,
	)
	if err == nil {
		t.Fatal("expected oversized CONNECT header response (>16KiB) to be rejected")
	}

	// 2. Normal proxy tunnel with timeout<=0 (defaults to 10s) MUST stream >32KiB over TLS cleanly!
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "relay.local"},
		DNSNames:     []string{"relay.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	tlsCert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	pool := x509.NewCertPool()
	cert, _ := x509.ParseCertificate(der)
	pool.AddCert(cert)

	bigPayload := strings.Repeat("Z", 32*1024)
	relayLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{tlsCert}})
	if err != nil {
		t.Fatal(err)
	}
	defer relayLn.Close()
	go func() {
		c, err := relayLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write([]byte(bigPayload))
	}()

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	go func() {
		c, err := proxyLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil || req.Method != http.MethodConnect {
			return
		}
		target, err := net.Dial("tcp", req.Host)
		if err != nil {
			return
		}
		defer target.Close()
		_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		go io.Copy(target, br)
		_, _ = io.Copy(c, target)
	}()

	conn, err := DialTLSWithOptionalProxy(
		relayLn.Addr().String(),
		"http://"+proxyLn.Addr().String(),
		&tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: "relay.local"},
		0, // Must default to 10s, not fail immediately!
	)
	if err != nil {
		t.Fatalf("DialTLSWithOptionalProxy with timeout=0 failed: %v", err)
	}
	defer conn.Close()

	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("ReadAll over proxy failed: %v", err)
	}
	if string(got) != bigPayload {
		t.Fatalf("expected %d bytes over proxy TLS tunnel, got %d", len(bigPayload), len(got))
	}
}

func TestDialTLSProxyIPv6WithAndWithoutExplicitPort(t *testing.T) {
	cases := []struct {
		raw      string
		wantAddr string
	}{
		{raw: "https://[2001:db8::1]", wantAddr: "[2001:db8::1]:443"},
		{raw: "http://[2001:db8::1]", wantAddr: "[2001:db8::1]:8080"},
		{raw: "https://[2001:db8::1]:8443", wantAddr: "[2001:db8::1]:8443"},
		{raw: "http://[2001:db8::1]:3128", wantAddr: "[2001:db8::1]:3128"},
		{raw: "https://corpuser:corppass@[2001:db8::1]", wantAddr: "[2001:db8::1]:443"},
		{raw: "http://[::1]", wantAddr: "[::1]:8080"},
		{raw: "https://[::1]", wantAddr: "[::1]:443"},
		{raw: "https://proxy.corp.local", wantAddr: "proxy.corp.local:443"},
		{raw: "http://proxy.corp.local", wantAddr: "proxy.corp.local:8080"},
	}
	for _, tc := range cases {
		_, gotAddr, err := resolveProxyAddr(tc.raw)
		if err != nil {
			t.Fatalf("resolveProxyAddr(%q) unexpected error: %v", tc.raw, err)
		}
		if gotAddr != tc.wantAddr {
			t.Fatalf("resolveProxyAddr(%q) = %q, want %q", tc.raw, gotAddr, tc.wantAddr)
		}
	}

	invalidCases := []string{
		"https://[2001:db8::1]:99999",
		"https://[2001:db8::1]:0",
		"http://[2001:db8::1]:0443",
		"https://[2001:db8::1",
	}
	for _, raw := range invalidCases {
		if _, got, err := resolveProxyAddr(raw); err == nil {
			t.Fatalf("expected resolveProxyAddr(%q) to fail, got %q", raw, got)
		}
	}

	// Verify DialTLSWithOptionalProxy uses single-bracketed [2001:db8::1]:443 (never double-bracketed [[2001:db8::1]]:443)
	_, err := DialTLSWithOptionalProxy(
		"relay.local:8443",
		"https://[2001:db8::1]",
		&tls.Config{MinVersion: tls.VersionTLS13, ServerName: "relay.local"},
		50*time.Millisecond,
	)
	if err == nil {
		t.Fatal("expected unreachable documentation IPv6 address to fail dialing")
	}
	if strings.Contains(err.Error(), "[[2001:db8::1]]") || strings.Contains(err.Error(), "invalid HTTPS_PROXY address") {
		t.Fatalf("IPv6 proxy URL without port was mishandled: %v", err)
	}
	if !strings.Contains(err.Error(), "[2001:db8::1]:443") {
		t.Fatalf("expected dial error to reference [2001:db8::1]:443, got: %v", err)
	}

	// Full live HTTP CONNECT tunnel over IPv6 loopback with explicit port when IPv6 loopback is supported
	proxyLn, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		return
	}
	defer proxyLn.Close()

	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "relay.local"},
		DNSNames:     []string{"relay.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	tlsCert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	pool := x509.NewCertPool()
	cert, _ := x509.ParseCertificate(der)
	pool.AddCert(cert)

	relayLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{tlsCert}})
	if err != nil {
		t.Fatal(err)
	}
	defer relayLn.Close()
	go func() {
		c, aerr := relayLn.Accept()
		if aerr != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write([]byte("OK_IPV6_PROXY"))
	}()

	go func() {
		c, aerr := proxyLn.Accept()
		if aerr != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		req, rerr := http.ReadRequest(br)
		if rerr != nil || req.Method != http.MethodConnect {
			return
		}
		target, derr := net.Dial("tcp", req.Host)
		if derr != nil {
			return
		}
		defer target.Close()
		_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		go io.Copy(target, br)
		_, _ = io.Copy(c, target)
	}()

	conn, err := DialTLSWithOptionalProxy(
		relayLn.Addr().String(),
		"http://"+proxyLn.Addr().String(),
		&tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: "relay.local"},
		5*time.Second,
	)
	if err != nil {
		t.Fatalf("DialTLSWithOptionalProxy over IPv6 proxy failed: %v", err)
	}
	defer conn.Close()

	buf := make([]byte, 32)
	n, _ := conn.Read(buf)
	if string(buf[:n]) != "OK_IPV6_PROXY" {
		t.Fatalf("expected OK_IPV6_PROXY, got %q", string(buf[:n]))
	}
}
