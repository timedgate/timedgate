package proxy

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	defaultDialTimeout  = 10 * time.Second
	maxConnectRespBytes = 16 * 1024
)

type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

// validateTargetAddr strictly validates host:port for HTTP CONNECT and direct dials,
// preventing header injection, path/query smuggling, and non-canonical port strings.
func validateTargetAddr(targetAddr string) error {
	for i := 0; i < len(targetAddr); i++ {
		c := targetAddr[i]
		if c <= 0x20 || c == 0x7f || c == '/' || c == '?' || c == '#' {
			return errors.New("invalid targetAddr: contains forbidden control, whitespace, or URI delimiter characters")
		}
	}
	host, port, err := net.SplitHostPort(targetAddr)
	if err != nil || host == "" || port == "" {
		return errors.New("invalid targetAddr: must be host:port")
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return errors.New("invalid targetAddr: port must be a canonical integer 1..65535")
		}
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 || strconv.Itoa(p) != port {
		return errors.New("invalid targetAddr: port must be a canonical integer 1..65535")
	}
	return nil
}

// redactProxyURL removes any embedded username, password, path, query, or fragment
// from proxy URLs before inclusion in error messages or logs.
func redactProxyURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" {
		return "<invalid-proxy-url>"
	}
	uCopy := *u
	if uCopy.User != nil {
		uCopy.User = url.UserPassword("redacted", "redacted")
	}
	uCopy.RawQuery = ""
	uCopy.Fragment = ""
	return uCopy.Redacted()
}

// resolveProxyAddr validates a corporate HTTP/HTTPS proxy URL and returns its canonical host:port,
// cleanly handling bare IPv6 literals without explicit ports (e.g. https://[2001:db8::1] -> [2001:db8::1]:443).
func resolveProxyAddr(proxyRawURL string) (*url.URL, string, error) {
	u, err := url.Parse(strings.TrimSpace(proxyRawURL))
	if err != nil || u.Host == "" || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, "", fmt.Errorf("invalid HTTPS_PROXY URL %q", redactProxyURL(proxyRawURL))
	}
	proxyAddr := u.Host
	if u.Port() == "" {
		defaultPort := "8080"
		if u.Scheme == "https" {
			defaultPort = "443"
		}
		proxyAddr = net.JoinHostPort(u.Hostname(), defaultPort)
	}
	if err := validateTargetAddr(proxyAddr); err != nil {
		return nil, "", fmt.Errorf("invalid HTTPS_PROXY address in %q", redactProxyURL(proxyRawURL))
	}
	return u, proxyAddr, nil
}

// DialTLSWithOptionalProxy connects to targetAddr over TLS 1.3, transparently tunneling via
// HTTP CONNECT if proxyRawURL (HTTPS_PROXY / TG_HTTPS_PROXY) is configured by an enterprise VPC.
func DialTLSWithOptionalProxy(targetAddr, proxyRawURL string, tlsCfg *tls.Config, timeout time.Duration) (*tls.Conn, error) {
	if timeout <= 0 {
		timeout = defaultDialTimeout
	}
	if err := validateTargetAddr(targetAddr); err != nil {
		return nil, err
	}
	if strings.TrimSpace(proxyRawURL) == "" {
		return tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", targetAddr, tlsCfg)
	}

	u, proxyAddr, err := resolveProxyAddr(proxyRawURL)
	if err != nil {
		return nil, err
	}

	var transportConn net.Conn
	rawConn, err := net.DialTimeout("tcp", proxyAddr, timeout)
	if err != nil {
		return nil, fmt.Errorf("dial corporate HTTPS_PROXY %s: %w", proxyAddr, err)
	}
	_ = rawConn.SetDeadline(time.Now().Add(timeout))
	transportConn = rawConn

	// Protect Proxy-Authorization credentials with TLS when proxy scheme is https://!
	if u.Scheme == "https" {
		proxyTLS := tls.Client(rawConn, &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: u.Hostname(),
		})
		if err := proxyTLS.Handshake(); err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("TLS handshake to HTTPS proxy %s failed: %w", proxyAddr, err)
		}
		transportConn = proxyTLS
	}

	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", targetAddr, targetAddr)
	if u.User != nil {
		pw, _ := u.User.Password()
		rawAuth := []byte(u.User.Username() + ":" + pw)
		token := make([]byte, base64.StdEncoding.EncodedLen(len(rawAuth)))
		base64.StdEncoding.Encode(token, rawAuth)
		clear(rawAuth)
		reqBuf.WriteString("Proxy-Authorization: Basic ")
		reqBuf.Write(token)
		reqBuf.WriteString("\r\n")
		clear(token)
	}
	reqBuf.WriteString("\r\n")

	reqBytes := reqBuf.Bytes()
	_, err = transportConn.Write(reqBytes)
	clear(reqBytes)
	if err != nil {
		_ = transportConn.Close()
		return nil, fmt.Errorf("write HTTP CONNECT to proxy: %w", err)
	}

	lr := &io.LimitedReader{R: transportConn, N: maxConnectRespBytes}
	br := bufio.NewReader(lr)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = transportConn.Close()
		if lr.N <= 0 {
			return nil, fmt.Errorf("HTTP CONNECT response from proxy exceeded %d byte header limit", maxConnectRespBytes)
		}
		return nil, fmt.Errorf("read HTTP CONNECT response from proxy: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = transportConn.Close()
		return nil, fmt.Errorf("corporate HTTPS_PROXY rejected CONNECT to %s with HTTP %d", targetAddr, resp.StatusCode)
	}

	// Preserve any bytes already buffered by bufio.Reader, then read directly from transportConn (uncapped)
	// while keeping the deadline active through the TLS 1.3 handshake!
	var wrapped net.Conn = transportConn
	if buffered := br.Buffered(); buffered > 0 {
		rem, _ := br.Peek(buffered)
		remCopy := append([]byte(nil), rem...)
		wrapped = &bufferedConn{Conn: transportConn, r: io.MultiReader(bytes.NewReader(remCopy), transportConn)}
	}
	tlsConn := tls.Client(wrapped, tlsCfg)
	if err := tlsConn.Handshake(); err != nil {
		_ = transportConn.Close()
		return nil, fmt.Errorf("mTLS 1.3 handshake over corporate proxy failed: %w", err)
	}
	_ = transportConn.SetDeadline(time.Time{})
	return tlsConn, nil
}
