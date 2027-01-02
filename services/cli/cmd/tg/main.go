package main

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"github.com/timedgate/timedgate/pkg/e2ee"
	"github.com/timedgate/timedgate/pkg/grant"
)

const (
	tgVersion           = "1.4.0"
	maxAPIResponseBytes = 2 * 1024 * 1024
	maxLocalDBConns     = 16
)

var (
	reUUID            = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reTicketQueryLeak = regexp.MustCompile(`(?i)([?&]ticket=)[^&\s"']+`)
	knownHostsMu      sync.Mutex
)

type cliConfig struct {
	APIURL      string `json:"api_url"`
	RelayWSSURL string `json:"relay_wss_url"`
	Token       string `json:"token"`
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(strings.Trim(host, "[]"))
	if strings.EqualFold(h, "localhost") || h == "127.0.0.1" || h == "::1" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

// validateEndpointURL enforces TLS schemes (https / wss) for all non-loopback hosts,
// permits cleartext (http / ws) strictly for loopback development hosts, and rejects
// embedded credentials, query parameters, and URL fragments.
func validateEndpointURL(raw, prodScheme, localScheme string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return fmt.Errorf("endpoint URL is empty (expected %s://...)", prodScheme)
	}
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("invalid endpoint URL %q: %w", raw, err)
	}
	if u.User != nil {
		return errors.New("endpoint URL must not contain embedded userinfo credentials")
	}
	if u.RawQuery != "" || u.ForceQuery {
		return errors.New("endpoint URL must not contain query parameters")
	}
	if u.Fragment != "" {
		return errors.New("endpoint URL must not contain a fragment")
	}
	host := u.Hostname()
	if u.Host == "" || host == "" {
		return fmt.Errorf("endpoint URL %q is missing a host", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == strings.ToLower(prodScheme) {
		return nil
	}
	if scheme == strings.ToLower(localScheme) && isLoopbackHost(host) {
		return nil
	}
	return fmt.Errorf("insecure or unsupported endpoint scheme %q for host %q (require %s:// for non-loopback endpoints)", u.Scheme, host, prodScheme)
}

func configPath() (string, error) {
	if p := strings.TrimSpace(os.Getenv("TG_CONFIG_FILE")); p != "" {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		if err == nil {
			err = errors.New("home directory is empty")
		}
		return "", fmt.Errorf("cannot resolve user home directory for TimedGate config (set TG_CONFIG_FILE explicitly): %w", err)
	}
	return filepath.Join(home, ".config", "timedgate", "config.json"), nil
}

func knownHostsPath() (string, error) {
	if p := strings.TrimSpace(os.Getenv("TG_KNOWN_HOSTS_FILE")); p != "" {
		return p, nil
	}
	cfgPath, err := configPath()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(cfgPath), "known_hosts.json"), nil
}

func ensurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	clean := filepath.Clean(dir)
	if clean != filepath.Clean(os.TempDir()) && clean != "/" && clean != "." {
		if err := os.Chmod(clean, 0o700); err != nil {
			return err
		}
	}
	return nil
}

func writePrivateFileAtomic(path string, data []byte, prefix string) error {
	dir := filepath.Dir(path)
	if err := ensurePrivateDir(dir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, prefix+"*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, path)
}

func loadConfig() (cliConfig, error) {
	cfg := cliConfig{
		APIURL:      "https://api.timedgate.com",
		RelayWSSURL: "wss://wss-east.timedgate.com",
	}
	explicitCfgFile := strings.TrimSpace(os.Getenv("TG_CONFIG_FILE")) != ""
	if p, err := configPath(); err == nil {
		if b, rerr := os.ReadFile(p); rerr == nil {
			_ = json.Unmarshal(b, &cfg)
			clear(b)
		}
	}
	if v := strings.TrimSpace(os.Getenv("TG_API_URL")); v != "" {
		cfg.APIURL = v
	}
	if v := strings.TrimSpace(os.Getenv("TG_RELAY_WSS_URL")); v != "" {
		cfg.RelayWSSURL = v
	}
	// When TG_CONFIG_FILE is explicitly pinned (e.g. an isolated 0600 tg_agt_* file for `tg mcp`),
	// preserve the token from that explicit file so ambient shell TG_API_KEY / TG_TOKEN never hijacks it.
	if !(explicitCfgFile && strings.TrimSpace(cfg.Token) != "") {
		if v := strings.TrimSpace(os.Getenv("TG_API_KEY")); v != "" {
			cfg.Token = v
		} else if v := strings.TrimSpace(os.Getenv("TG_TOKEN")); v != "" {
			cfg.Token = v
		}
	}
	cfg.APIURL = strings.TrimRight(strings.TrimSpace(cfg.APIURL), "/")
	cfg.RelayWSSURL = strings.TrimRight(strings.TrimSpace(cfg.RelayWSSURL), "/")
	if err := validateEndpointURL(cfg.APIURL, "https", "http"); err != nil {
		return cliConfig{}, fmt.Errorf("invalid API URL: %w", err)
	}
	if err := validateEndpointURL(cfg.RelayWSSURL, "wss", "ws"); err != nil {
		return cliConfig{}, fmt.Errorf("invalid Relay WSS URL: %w", err)
	}
	return cfg, nil
}

func mustLoadConfig() cliConfig {
	cfg, err := loadConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "configuration error: %v\n", err)
		os.Exit(1)
	}
	return cfg
}

// saveConfig writes ~/.config/timedgate/config.json atomically with strict 0600 permissions
// inside a 0700 directory, replacing any pre-existing overly-permissive file via CreateTemp + Chmod + Rename.
func saveConfig(cfg cliConfig) error {
	if err := validateEndpointURL(cfg.APIURL, "https", "http"); err != nil {
		return fmt.Errorf("invalid API URL: %w", err)
	}
	if err := validateEndpointURL(cfg.RelayWSSURL, "wss", "ws"); err != nil {
		return fmt.Errorf("invalid Relay WSS URL: %w", err)
	}
	p, err := configPath()
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	defer clear(b)
	return writePrivateFileAtomic(p, b, ".tg-config-")
}

func hasHelpFlag(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "-h" || a == "--help" || a == "-help" {
			return true
		}
	}
	return false
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}
	switch os.Args[1] {
	case "version", "--version", "-v":
		fmt.Printf("tg version %s (TimedGate Zero-Custody CLI)\n", tgVersion)
	case "help", "--help", "-h":
		printUsage()
	case "login":
		cmdLogin(os.Args[2:])
	case "token":
		cmdToken(os.Args[2:])
	case "targets":
		cmdTargets(os.Args[2:])
	case "request":
		cmdRequest(os.Args[2:])
	case "ssh":
		code, err := runSSH(os.Args[2:])
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
		}
		if code != 0 {
			os.Exit(code)
		}
	case "proxy-ssh":
		cmdProxySSH(os.Args[2:])
	case "db":
		cmdDB(os.Args[2:])
	case "mcp":
		cmdMCP(os.Args[2:])
	case "rewind":
		cmdRewind(os.Args[2:])
	case "agent-token":
		cmdAgentToken(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	_, _ = os.Stdout.WriteString(`TimedGate Zero-Custody Developer & SRE CLI (tg)

Usage:
  tg login [--token-stdin] [--api https://api.timedgate.com] [--relay wss://wss-east.timedgate.com]
  tg token <list | create | revoke>
  tg targets [--json]
  tg request <target-name-or-id> --reason "Incident triage" [--ticket JIRA-123] [--ttl 3600] [--wait] [--timeout 15m]
  tg ssh [--host-key-fingerprint SHA256:...] <approved-request-id-or-target> [-- <command>]
  tg proxy-ssh <approved-request-id-or-%h-target>   (OpenSSH / scp / sftp / VS Code Remote-SSH ProxyCommand)
  tg db [--host-key-fingerprint SHA256:...] <approved-request-id-or-target> [--listen 127.0.0.1:15432]
  tg rewind <list | preview | apply> [rewind-id]    (Surgical <1s optimistic-CAS PostgreSQL row undo)
  tg mcp [--host-key-fingerprint SHA256:...]        (Zero-Custody MCP stdio server for Claude Code / Cursor / SRE agents)
  tg agent-token <list | revoke>
  tg version

Authentication:
  Contractors, Approvers, and Admins can mint a Personal CLI Token (tg_pat_*) or a Sponsored AI Agent Token (tg_agt_*)
  in Request Access (https://app.timedgate.com/request/), then run:
    tg login                 (secure interactive hidden prompt — zero shell history leak)
    printf '%s' "$TG_TOKEN" | tg login --token-stdin

Environment Variables:
  TG_TOKEN / TG_API_KEY         Personal CLI Token (tg_pat_*), Sponsored AI Agent Token (tg_agt_*), or Service Account Key (tg_live_*)
  TG_API_URL                    Control Plane URL (default: https://api.timedgate.com)
  TG_RELAY_WSS_URL              Relay WSS Gateway URL (default: wss://wss-east.timedgate.com)
  TG_SSH_HOST_KEY_FINGERPRINT   Explicit pinned SSH host key fingerprint (SHA256:...)
`)
}

type apiHTTPError struct {
	StatusCode  int
	Code        string
	Message     string
	Remediation string
}

func (e *apiHTTPError) Error() string {
	if e.Code != "" {
		if e.Remediation != "" {
			return fmt.Sprintf("%s: %s (%s)", e.Code, e.Message, e.Remediation)
		}
		return fmt.Sprintf("%s: %s", e.Code, e.Message)
	}
	return fmt.Sprintf("HTTP %d: %s", e.StatusCode, e.Message)
}

func apiDo(cfg cliConfig, method, path string, body any, out any) error {
	if err := validateEndpointURL(cfg.APIURL, "https", "http"); err != nil {
		return fmt.Errorf("invalid API URL: %w", err)
	}
	if cfg.Token == "" {
		return errors.New("not authenticated: run `tg login` (with a tg_pat_* Personal CLI Token) or export TG_TOKEN")
	}
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	cli := &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	for attempt := 0; attempt < 3; attempt++ {
		var rdr io.Reader
		if payload != nil {
			rdr = bytes.NewReader(payload)
		}
		req, err := http.NewRequest(method, cfg.APIURL+path, rdr)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
		req.Header.Set("Accept", "application/json")
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := cli.Do(req)
		if err != nil {
			return err
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes+1))
		_ = resp.Body.Close()
		if readErr != nil {
			return fmt.Errorf("read API response: %w", readErr)
		}
		if len(raw) > maxAPIResponseBytes {
			return fmt.Errorf("API response exceeded %d-byte safety limit", maxAPIResponseBytes)
		}

		if resp.StatusCode == http.StatusTooManyRequests && attempt < 2 {
			time.Sleep(time.Duration(attempt+1) * time.Second)
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			var apiErr struct {
				Code        string `json:"code"`
				Message     string `json:"message"`
				Remediation string `json:"remediation"`
			}
			if json.Unmarshal(raw, &apiErr) == nil && apiErr.Message != "" {
				return &apiHTTPError{StatusCode: resp.StatusCode, Code: apiErr.Code, Message: apiErr.Message, Remediation: apiErr.Remediation}
			}
			return &apiHTTPError{StatusCode: resp.StatusCode, Message: strings.TrimSpace(string(raw))}
		}
		if out != nil && len(raw) > 0 {
			return json.Unmarshal(raw, out)
		}
		return nil
	}
	return errors.New("API request failed after retries")
}

// resolveLoginToken refuses secret tokens on argv (--token) and refuses silently persisting
// ephemeral environment variables when stdin is non-TTY without --token-stdin.
func resolveLoginToken(tokenFlag string, tokenStdin bool, stdinIsTTY bool, stdin io.Reader, readHidden func() ([]byte, error)) (string, error) {
	if strings.TrimSpace(tokenFlag) != "" {
		return "", errors.New("security error: --token on argv is disabled because process listings expose secrets; use interactive `tg login` or `printf '%s' \"$TG_TOKEN\" | tg login --token-stdin`")
	}
	if tokenStdin {
		raw, err := io.ReadAll(io.LimitReader(stdin, 4096))
		defer clear(raw)
		if err != nil {
			return "", fmt.Errorf("read --token-stdin failed: %w", err)
		}
		tok := strings.TrimSpace(string(raw))
		if tok == "" {
			return "", errors.New("no token received on stdin (pass a non-empty token via --token-stdin)")
		}
		return tok, nil
	}
	if !stdinIsTTY {
		return "", errors.New("non-interactive stdin detected: pass --token-stdin to persist a token explicitly (or export TG_TOKEN for ephemeral non-persisted use)")
	}
	pw, err := readHidden()
	defer clear(pw)
	if err != nil {
		return "", fmt.Errorf("read token failed: %w", err)
	}
	tok := strings.TrimSpace(string(pw))
	if tok == "" {
		return "", errors.New("CLI token is required")
	}
	return tok, nil
}

func cmdLogin(args []string) {
	fs := flag.NewFlagSet("login", flag.ExitOnError)
	tokFlag := fs.String("token", "", "DISABLED for security — use interactive prompt or --token-stdin")
	tokStdin := fs.Bool("token-stdin", false, "Read token securely from standard input")
	apiURL := fs.String("api", "", "Control Plane API URL")
	wssURL := fs.String("relay", "", "Relay WSS Gateway URL")
	_ = fs.Parse(args)

	cfg, err := loadConfig()
	if err != nil {
		// Allow `tg login --api ... --relay ...` to overwrite a broken config if flags are supplied,
		// otherwise fail closed.
		if *apiURL == "" && *wssURL == "" {
			fmt.Fprintf(os.Stderr, "configuration error: %v\n", err)
			os.Exit(1)
		}
		cfg = cliConfig{
			APIURL:      "https://api.timedgate.com",
			RelayWSSURL: "wss://wss-east.timedgate.com",
		}
	}
	if *apiURL != "" {
		cfg.APIURL = strings.TrimRight(strings.TrimSpace(*apiURL), "/")
	}
	if *wssURL != "" {
		cfg.RelayWSSURL = strings.TrimRight(strings.TrimSpace(*wssURL), "/")
	}
	if err := validateEndpointURL(cfg.APIURL, "https", "http"); err != nil {
		fmt.Fprintf(os.Stderr, "invalid --api URL: %v\n", err)
		os.Exit(1)
	}
	if err := validateEndpointURL(cfg.RelayWSSURL, "wss", "ws"); err != nil {
		fmt.Fprintf(os.Stderr, "invalid --relay URL: %v\n", err)
		os.Exit(1)
	}

	stdinFD := int(os.Stdin.Fd())
	isTTY := term.IsTerminal(stdinFD)
	resolvedTok, err := resolveLoginToken(*tokFlag, *tokStdin, isTTY, os.Stdin, func() ([]byte, error) {
		fmt.Fprintf(os.Stderr, "Create a Personal CLI Token (tg_pat_*) at %s/request/ (or paste an existing token).\nEnter TimedGate CLI Token: ", strings.Replace(cfg.APIURL, "://api.", "://app.", 1))
		pw, rerr := term.ReadPassword(stdinFD)
		fmt.Fprintln(os.Stderr)
		return pw, rerr
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	cfg.Token = resolvedTok

	var me struct {
		Email     string `json:"email"`
		Role      string `json:"role"`
		OrgID     string `json:"org_id"`
		TokenType string `json:"token_type"`
	}
	if err := apiDo(cfg, http.MethodGet, "/v1/auth/me", nil, &me); err != nil {
		fmt.Fprintf(os.Stderr, "authentication failed: %v\n", err)
		os.Exit(1)
	}
	if err := saveConfig(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "save config failed: %v\n", err)
		os.Exit(1)
	}
	if strings.HasPrefix(cfg.Token, "tg_live_") {
		fmt.Fprintln(os.Stderr, "warning: logged in with a Service Account key (tg_live_*). For personal JIT requests (`tg request` / `tg ssh` / `tg db`), use a Personal CLI Token (`tg_pat_*`).")
	}
	cfgPath, _ := configPath()
	fmt.Printf("Authenticated as %s (role=%s, org=%s) -> saved (0600) to %s\n", me.Email, me.Role, me.OrgID, cfgPath)
}

func cmdToken(args []string) {
	if len(args) == 0 || hasHelpFlag(args) {
		fmt.Fprintln(os.Stderr, "usage:\n  tg token list\n  tg token create [--name work-laptop] [--expires-days 30]\n  tg token revoke <token-id>")
		if len(args) == 0 {
			os.Exit(1)
		}
		return
	}
	cfg := mustLoadConfig()
	switch args[0] {
	case "list":
		type tokRow struct {
			ID        string `json:"id"`
			Name      string `json:"name"`
			Prefix    string `json:"key_prefix"`
			ExpiresAt string `json:"expires_at"`
		}
		var out struct {
			CLITokens []tokRow `json:"cli_tokens"`
			Tokens    []tokRow `json:"tokens"`
		}
		if err := apiDo(cfg, http.MethodGet, "/v1/users/me/cli-tokens", nil, &out); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		items := out.CLITokens
		if len(items) == 0 {
			items = out.Tokens
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tNAME\tPREFIX\tEXPIRES_AT")
		for _, t := range items {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", t.ID, t.Name, t.Prefix, t.ExpiresAt)
		}
		_ = tw.Flush()
	case "create":
		fs := flag.NewFlagSet("token create", flag.ExitOnError)
		name := fs.String("name", "workstation-cli", "Descriptive name for this personal CLI token")
		days := fs.Int("expires-days", 30, "Token lifetime in days (1..90)")
		_ = fs.Parse(args[1:])
		if strings.HasPrefix(strings.TrimSpace(cfg.Token), "tg_pat_") {
			fmt.Fprintf(os.Stderr, "security policy: existing Personal CLI Tokens (tg_pat_*) cannot mint new tokens.\nMint a new Personal CLI Token from an authenticated browser session at: %s\n", strings.Replace(cfg.APIURL, "https://api.", "https://app.", 1)+"/request/")
			os.Exit(1)
		}
		var created struct {
			ID        string `json:"id"`
			CLIToken  string `json:"cli_token"`
			Token     string `json:"token"`
			ExpiresAt string `json:"expires_at"`
		}
		if err := apiDo(cfg, http.MethodPost, "/v1/users/me/cli-tokens", map[string]any{
			"name":            *name,
			"expires_in_days": *days,
		}, &created); err != nil {
			fmt.Fprintf(os.Stderr, "create cli token failed: %v\n", err)
			os.Exit(1)
		}
		rawOut := created.CLIToken
		if rawOut == "" {
			rawOut = created.Token
		}
		fmt.Printf("Created Personal CLI Token (%s, expires %s):\n%s\n", created.ID, created.ExpiresAt, rawOut)
	case "revoke":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: tg token revoke <token-id>")
			os.Exit(1)
		}
		if err := apiDo(cfg, http.MethodDelete, "/v1/users/me/cli-tokens/"+url.PathEscape(args[1]), nil, nil); err != nil {
			fmt.Fprintf(os.Stderr, "revoke cli token failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("Revoked personal CLI token", args[1])
	default:
		fmt.Fprintf(os.Stderr, "unknown token subcommand %q\n", args[0])
		os.Exit(1)
	}
}

func cmdAgentToken(args []string) {
	if len(args) == 0 || hasHelpFlag(args) {
		fmt.Fprintln(os.Stderr, "usage:\n  tg agent-token list\n  tg agent-token revoke <agent-token-id>\n\n(Note: Mint new Sponsored AI Agent tokens tg_agt_* from an interactive browser session at https://app.timedgate.com/request/)")
		if len(args) == 0 {
			os.Exit(1)
		}
		return
	}
	cfg := mustLoadConfig()
	switch args[0] {
	case "list":
		type agtRow struct {
			ID           string `json:"id"`
			Name         string `json:"name"`
			Prefix       string `json:"key_prefix"`
			SponsorEmail string `json:"sponsor_email"`
			ExpiresAt    string `json:"expires_at"`
		}
		var out struct {
			AgentTokens []agtRow `json:"agent_tokens"`
		}
		if err := apiDo(cfg, http.MethodGet, "/v1/users/me/agent-tokens", nil, &out); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tAGENT_NAME\tPREFIX\tSPONSOR\tEXPIRES_AT")
		for _, t := range out.AgentTokens {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", t.ID, t.Name, t.Prefix, t.SponsorEmail, t.ExpiresAt)
		}
		_ = tw.Flush()
	case "revoke":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: tg agent-token revoke <agent-token-id>")
			os.Exit(1)
		}
		if err := apiDo(cfg, http.MethodDelete, "/v1/users/me/agent-tokens/"+url.PathEscape(args[1]), nil, nil); err != nil {
			fmt.Fprintf(os.Stderr, "revoke agent token failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("Revoked Sponsored AI Agent token", args[1])
	default:
		fmt.Fprintf(os.Stderr, "unknown agent-token subcommand %q\n", args[0])
		os.Exit(1)
	}
}

type targetItem struct {
	ID            string               `json:"id"`
	Name          string               `json:"name"`
	Host          string               `json:"host"`
	Environment   string               `json:"environment"`
	Protocol      string               `json:"protocol"`
	MaxTTLSec     int                  `json:"max_ttl_sec"`
	DBReadOnly    bool                 `json:"db_read_only"`
	DBWritePolicy *grant.DBWritePolicy `json:"db_write_policy,omitempty"`
}

func cmdTargets(args []string) {
	fs := flag.NewFlagSet("targets", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "Output raw JSON")
	_ = fs.Parse(args)

	cfg := mustLoadConfig()
	var res struct {
		Targets []targetItem `json:"targets"`
	}
	if err := apiDo(cfg, http.MethodGet, "/v1/targets", nil, &res); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res.Targets)
		return
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tENVIRONMENT\tPROTOCOL\tMAX_TTL\tGUARDRAILS")
	for _, t := range res.Targets {
		guard := "-"
		if t.DBReadOnly {
			guard = "read-only-sql"
		} else if t.DBWritePolicy != nil && t.DBWritePolicy.Mode == grant.DBWriteModeGuardedDML {
			guard = "guarded-dml-rewind"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%dm\t%s\n", t.ID, t.Name, t.Environment, strings.ToUpper(t.Protocol), t.MaxTTLSec/60, guard)
	}
	_ = tw.Flush()
}

func resolveTarget(cfg cliConfig, nameOrID string) (targetItem, error) {
	var res struct {
		Targets []targetItem `json:"targets"`
	}
	if err := apiDo(cfg, http.MethodGet, "/v1/targets", nil, &res); err != nil {
		return targetItem{}, err
	}
	for _, t := range res.Targets {
		if strings.EqualFold(t.ID, nameOrID) || strings.EqualFold(t.Name, nameOrID) {
			return t, nil
		}
	}
	return targetItem{}, fmt.Errorf("target %q not found in catalog", nameOrID)
}

type requestSummary struct {
	ID          string `json:"id"`
	TargetID    string `json:"target_id"`
	TargetName  string `json:"target_name"`
	Protocol    string `json:"protocol"`
	Status      string `json:"status"`
	LaunchReady bool   `json:"launch_ready"`
	Denial      string `json:"denial_reason"`
	ApprovedExp string `json:"approved_exp"`
}

func parseRFC3339Time(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, true
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, true
	}
	return time.Time{}, false
}

func isRequestExpired(r requestSummary, now time.Time) bool {
	if exp, ok := parseRFC3339Time(r.ApprovedExp); ok {
		return !exp.After(now)
	}
	return false
}

// resolveActiveApprovedRequest resolves either an explicit request UUID OR a target hostname/name (`%h` in OpenSSH ProxyCommand)
// to the caller's newest non-expired, launch-ready approved request matching expectedProtocol (when non-empty).
func resolveActiveApprovedRequest(cfg cliConfig, idOrTarget, expectedProtocol string) (requestSummary, error) {
	q := strings.TrimSpace(idOrTarget)
	if q == "" {
		return requestSummary{}, errors.New("missing request ID or target name")
	}
	var list struct {
		Requests []requestSummary `json:"requests"`
	}
	if err := apiDo(cfg, http.MethodGet, "/v1/requests", nil, &list); err != nil {
		// Propagate auth (401/403) and all non-404 API errors immediately instead of silently swallowing them.
		var httpErr *apiHTTPError
		if errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusNotFound && reUUID.MatchString(q) {
			return requestSummary{ID: q}, nil
		}
		return requestSummary{}, err
	}
	now := time.Now().UTC()
	for _, r := range list.Requests {
		if strings.EqualFold(r.ID, q) {
			if expectedProtocol != "" && r.Protocol != "" && !strings.EqualFold(r.Protocol, expectedProtocol) {
				return requestSummary{}, fmt.Errorf("request %s is for protocol %q, expected %q", r.ID, r.Protocol, expectedProtocol)
			}
			if isRequestExpired(r, now) {
				return requestSummary{}, fmt.Errorf("approved request %s has expired (%s)", r.ID, r.ApprovedExp)
			}
			return r, nil
		}
	}
	for _, r := range list.Requests {
		if r.Status != "approved" || !r.LaunchReady || isRequestExpired(r, now) {
			continue
		}
		if expectedProtocol != "" && r.Protocol != "" && !strings.EqualFold(r.Protocol, expectedProtocol) {
			continue
		}
		if strings.EqualFold(r.TargetName, q) || strings.EqualFold(r.TargetID, q) {
			return r, nil
		}
	}
	if reUUID.MatchString(q) {
		return requestSummary{ID: q}, nil
	}
	if expectedProtocol != "" {
		return requestSummary{}, fmt.Errorf("no active approved %s JIT request found for target %q (run `tg request %s --reason \"...\" --wait` first)", expectedProtocol, q, q)
	}
	return requestSummary{}, fmt.Errorf("no active approved JIT request found for target %q (run `tg request %s --reason \"...\" --wait` first)", q, q)
}

func launchHintForProtocol(proto, reqID, apiURL string) string {
	switch strings.ToLower(proto) {
	case "postgres":
		return fmt.Sprintf("  tg db %s", reqID)
	case "rdp":
		appURL := strings.Replace(apiURL, "://api.", "://app.", 1)
		return fmt.Sprintf("  Open in browser: %s/request/", appURL)
	default:
		return fmt.Sprintf("  tg ssh %s", reqID)
	}
}

func parseRequestPositionalAndFlags(args []string) (posTarget string, flagArgs []string) {
	for i := 0; i < len(args); i++ {
		prevIsBoolWait := i > 0 && (args[i-1] == "--wait" || args[i-1] == "-wait")
		if !strings.HasPrefix(args[i], "-") && posTarget == "" && (i == 0 || !strings.HasPrefix(args[i-1], "-") || prevIsBoolWait) {
			posTarget = args[i]
		} else {
			flagArgs = append(flagArgs, args[i])
		}
	}
	return posTarget, flagArgs
}

func cmdRequest(args []string) {
	if hasHelpFlag(args) {
		fmt.Fprintln(os.Stderr, "usage: tg request <target-name-or-id> --reason \"Detailed justification\" [--ticket JIRA-123] [--ttl 3600] [--wait] [--timeout 15m]")
		return
	}
	fs := flag.NewFlagSet("request", flag.ExitOnError)
	reason := fs.String("reason", "", "Business justification (>=10 chars)")
	ticket := fs.String("ticket", "", "Jira / Linear / ServiceNow ticket ID")
	ttl := fs.Int("ttl", 3600, "Requested duration in seconds (300..14400)")
	wait := fs.Bool("wait", false, "Wait until approved")
	waitTimeout := fs.Duration("timeout", 15*time.Minute, "Maximum time to wait when --wait is set")

	posTarget, flagArgs := parseRequestPositionalAndFlags(args)
	_ = fs.Parse(flagArgs)
	if posTarget == "" && fs.NArg() > 0 {
		posTarget = fs.Arg(0)
	}
	trimmedReason := strings.TrimSpace(*reason)
	if posTarget == "" {
		fmt.Fprintln(os.Stderr, "error: missing target name or ID")
		fmt.Fprintln(os.Stderr, "usage: tg request <target-name-or-id> --reason \"Detailed justification\" [--ticket JIRA-123] [--ttl 3600] [--wait] [--timeout 15m]")
		os.Exit(1)
	}
	if len(trimmedReason) < 10 {
		fmt.Fprintf(os.Stderr, "error: --reason must be at least 10 characters (got %d)\n", len(trimmedReason))
		fmt.Fprintln(os.Stderr, "usage: tg request <target-name-or-id> --reason \"Detailed justification\" [--ticket JIRA-123] [--ttl 3600] [--wait] [--timeout 15m]")
		os.Exit(1)
	}
	cfg := mustLoadConfig()
	target, err := resolveTarget(cfg, posTarget)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	var created struct {
		RequestID         string `json:"request_id"`
		Status            string `json:"status"`
		RequiredApprovals int    `json:"required_approvals"`
		BreakGlass        bool   `json:"pagerduty_breakglass"`
		ApproveURL        string `json:"approve_url"`
	}
	err = apiDo(cfg, http.MethodPost, "/v1/requests", map[string]any{
		"target_id":     target.ID,
		"duration_sec":  *ttl,
		"ticket_id":     *ticket,
		"justification": *reason,
	}, &created)
	if err != nil {
		fmt.Fprintf(os.Stderr, "request rejected: %v\n", err)
		os.Exit(1)
	}
	hint := launchHintForProtocol(target.Protocol, created.RequestID, cfg.APIURL)
	if created.BreakGlass {
		fmt.Printf("Break-Glass AUTO-APPROVED via PagerDuty On-Call! Request ID: %s\nLaunch now:\n%s\n", created.RequestID, hint)
		return
	}
	fmt.Printf("Created JIT request %s (status=%s, quorum=%d)\nApproval URL: %s\n", created.RequestID, created.Status, created.RequiredApprovals, created.ApproveURL)
	if created.Status == "approved" {
		fmt.Printf("Auto-approved! Launch now:\n%s\n", hint)
		return
	}
	if !*wait {
		return
	}
	deadline := time.Now().Add(*waitTimeout)
	fmt.Fprintf(os.Stderr, "Waiting up to %s for cryptographic approval...\n", waitTimeout.Round(time.Second))
	consecutiveErrs := 0
	for {
		if time.Now().After(deadline) {
			fmt.Fprintf(os.Stderr, "timed out after %s waiting for approval of request %s\n", waitTimeout.Round(time.Second), created.RequestID)
			os.Exit(1)
		}
		time.Sleep(3 * time.Second)
		var list struct {
			Requests []requestSummary `json:"requests"`
		}
		if err := apiDo(cfg, http.MethodGet, "/v1/requests", nil, &list); err != nil {
			var httpErr *apiHTTPError
			if errors.As(err, &httpErr) && (httpErr.StatusCode == http.StatusUnauthorized || httpErr.StatusCode == http.StatusForbidden) {
				fmt.Fprintf(os.Stderr, "authentication error while waiting: %v\n", err)
				os.Exit(1)
			}
			consecutiveErrs++
			if consecutiveErrs >= 10 {
				fmt.Fprintf(os.Stderr, "aborting wait after repeated API errors: %v\n", err)
				os.Exit(1)
			}
			continue
		}
		consecutiveErrs = 0
		for _, r := range list.Requests {
			if r.ID == created.RequestID {
				switch r.Status {
				case "approved":
					if r.LaunchReady {
						fmt.Printf("Approved! Launch now:\n%s\n", launchHintForProtocol(target.Protocol, created.RequestID, cfg.APIURL))
						return
					}
				case "denied":
					fmt.Fprintf(os.Stderr, "Request denied: %s\n", r.Denial)
					os.Exit(1)
				case "revoked", "expired":
					fmt.Fprintf(os.Stderr, "Request %s before launch.\n", r.Status)
					os.Exit(1)
				}
			}
		}
	}
}

type launchBundle struct {
	PoolID                string              `json:"pool_id"`
	JTI                   string              `json:"jti"`
	StreamID              string              `json:"stream_id"`
	TargetID              string              `json:"target_id,omitempty"`
	TargetName            string              `json:"target_name"`
	Protocol              string              `json:"protocol"`
	ApprovedExp           string              `json:"approved_exp,omitempty"`
	SSHHostKeyFingerprint string              `json:"ssh_host_key_fingerprint,omitempty"`
	CertFingerprint       string              `json:"cert_fingerprint,omitempty"`
	GrantCanonical        string              `json:"grant_canonical"`
	ApproverProof         grant.ApproverProof `json:"approver_proof"`
	WSSTicket             string              `json:"wss_ticket"`
}

func extractGrantExpiry(approvedExp, grantCanonical string) (time.Time, bool) {
	if t, ok := parseRFC3339Time(approvedExp); ok {
		return t, true
	}
	if strings.TrimSpace(grantCanonical) != "" {
		var gp grant.GrantPayload
		if json.Unmarshal([]byte(grantCanonical), &gp) == nil && gp.EXP > 0 {
			return time.Unix(gp.EXP, 0).UTC(), true
		}
	}
	return time.Time{}, false
}

// wsNetConn wraps a Gorilla binary WebSocket into a thread-safe net.Conn with 25s Ping keepalives
// and race-free deadline management.
type wsNetConn struct {
	ws         *websocket.Conn
	readBuf    bytes.Buffer
	readMu     sync.Mutex
	writeMu    sync.Mutex
	writeLimit time.Time
	closeOnce  sync.Once
	stopPing   chan struct{}
}

func newWSNetConn(ws *websocket.Conn) *wsNetConn {
	c := &wsNetConn{
		ws:       ws,
		stopPing: make(chan struct{}),
	}
	ws.SetReadLimit(8 << 20)
	_ = c.SetReadDeadline(time.Now().Add(90 * time.Second))
	ws.SetPongHandler(func(string) error {
		return c.SetReadDeadline(time.Now().Add(90 * time.Second))
	})
	go func() {
		tk := time.NewTicker(25 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-c.stopPing:
				return
			case <-tk.C:
				c.writeMu.Lock()
				_ = c.ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
				err := c.ws.WriteMessage(websocket.PingMessage, nil)
				c.writeMu.Unlock()
				if err != nil {
					return
				}
			}
		}
	}()
	return c
}

func (c *wsNetConn) Read(p []byte) (int, error) {
	for c.readBuf.Len() == 0 {
		mt, msg, err := c.ws.ReadMessage()
		if err != nil {
			return 0, err
		}
		if (mt == websocket.BinaryMessage || mt == websocket.TextMessage) && bytes.HasPrefix(msg, []byte("TGERR:")) {
			var se grant.SessionError
			if json.Unmarshal(msg[6:], &se) == nil && se.Title != "" {
				return 0, fmt.Errorf("%s: %s (%s)", se.Code, se.Detail, se.Remediation)
			}
			return 0, errors.New(string(msg[6:]))
		}
		// Never inject unexpected non-TGERR text frames into raw binary SSH/PostgreSQL byte streams!
		if mt != websocket.BinaryMessage {
			continue
		}
		c.readBuf.Write(msg)
	}
	return c.readBuf.Read(p)
}

func (c *wsNetConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	const maxChunk = 32 * 1024
	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxChunk {
			chunk = chunk[:maxChunk]
		}
		dl := c.writeLimit
		if dl.IsZero() {
			dl = time.Now().Add(15 * time.Second)
		}
		_ = c.ws.SetWriteDeadline(dl)
		if err := c.ws.WriteMessage(websocket.BinaryMessage, chunk); err != nil {
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}

func (c *wsNetConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		close(c.stopPing)
		err = c.ws.Close()
	})
	return err
}

func (c *wsNetConn) LocalAddr() net.Addr  { return c.ws.LocalAddr() }
func (c *wsNetConn) RemoteAddr() net.Addr { return c.ws.RemoteAddr() }
func (c *wsNetConn) SetDeadline(t time.Time) error {
	rerr := c.SetReadDeadline(t)
	werr := c.SetWriteDeadline(t)
	if rerr != nil {
		return rerr
	}
	return werr
}
func (c *wsNetConn) SetReadDeadline(t time.Time) error {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	return c.ws.SetReadDeadline(t)
}
func (c *wsNetConn) SetWriteDeadline(t time.Time) error {
	c.writeMu.Lock()
	c.writeLimit = t
	c.writeMu.Unlock()
	return nil
}

func sanitizeRelayDialError(err error, ticket string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	msg = reTicketQueryLeak.ReplaceAllString(msg, "${1}[REDACTED]")
	if ticket != "" {
		msg = strings.ReplaceAll(msg, ticket, "[REDACTED]")
		msg = strings.ReplaceAll(msg, url.QueryEscape(ticket), "[REDACTED]")
	}
	return msg
}

func openRawRelayStream(cfg cliConfig, reqID, streamMode string) (*wsNetConn, *launchBundle, error) {
	if err := validateEndpointURL(cfg.RelayWSSURL, "wss", "ws"); err != nil {
		return nil, nil, fmt.Errorf("invalid Relay WSS URL: %w", err)
	}
	var lb launchBundle
	if err := apiDo(cfg, http.MethodGet, "/v1/requests/"+url.PathEscape(reqID)+"/launch?mode=cli", nil, &lb); err != nil {
		return nil, nil, err
	}
	if !reUUID.MatchString(strings.TrimSpace(lb.PoolID)) {
		return nil, nil, fmt.Errorf("invalid pool_id %q returned by launch API", lb.PoolID)
	}
	wsURL := fmt.Sprintf("%s/ws/%s?ticket=%s", cfg.RelayWSSURL, lb.PoolID, url.QueryEscape(lb.WSSTicket))
	dialer := websocket.Dialer{
		Subprotocols:     []string{"timedgate-raw-v1"},
		HandshakeTimeout: 10 * time.Second,
	}
	ws, _, err := dialer.Dial(wsURL, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("connect Relay WSS gateway (%s/ws/%s): %s", cfg.RelayWSSURL, lb.PoolID, sanitizeRelayDialError(err, lb.WSSTicket))
	}
	flags := grant.FlagPlaintext
	if streamMode == "cli_postgres" {
		flags = grant.FlagE2EE
	}
	initFrame, err := json.Marshal(grant.SessionInit{
		ProtoVer:      grant.ProtoVerV1,
		Flags:         flags,
		StreamMode:    streamMode,
		StreamID:      lb.StreamID,
		GrantRaw:      json.RawMessage(lb.GrantCanonical),
		ApproverProof: lb.ApproverProof,
	})
	if err != nil {
		_ = ws.Close()
		return nil, nil, err
	}
	if err := ws.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
		_ = ws.Close()
		return nil, nil, fmt.Errorf("set init frame write deadline: %w", err)
	}
	if err := ws.WriteMessage(websocket.BinaryMessage, initFrame); err != nil {
		_ = ws.Close()
		return nil, nil, fmt.Errorf("send session init frame: %w", err)
	}
	_ = ws.SetWriteDeadline(time.Time{})
	return newWSNetConn(ws), &lb, nil
}

func normalizeSSHFingerprint(fp string) string {
	s := strings.TrimSpace(fp)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToUpper(s), "SHA256:") {
		s = "SHA256:" + strings.TrimRight(s[len("SHA256:"):], "=")
	}
	return s
}

func loadKnownHosts(path string) (map[string]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return make(map[string]string), nil
		}
		return nil, fmt.Errorf("read SSH known_hosts file %s: %w", path, err)
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return make(map[string]string), nil
	}
	hosts := make(map[string]string)
	if err := json.Unmarshal(b, &hosts); err != nil {
		return nil, fmt.Errorf("corrupt SSH known_hosts file %s (refusing to connect — inspect or remove corrupt file): %w", path, err)
	}
	return hosts, nil
}

func saveKnownHosts(path string, hosts map[string]string) error {
	b, err := json.MarshalIndent(hosts, "", "  ")
	if err != nil {
		return err
	}
	return writePrivateFileAtomic(path, b, ".tg-known-hosts-")
}

// buildSSHHostKeyCallback enforces strict SSH host key verification (NEVER InsecureIgnoreHostKey):
// 1. If pinnedFingerprint is provided (CLI flag, TG_SSH_HOST_KEY_FINGERPRINT, or launchBundle),
//    require an exact constant-time SHA-256 fingerprint match and fail closed on mismatch.
// 2. Otherwise enforce strict TOFU pinning in an atomic 0600 known_hosts.json keyed by pool_id:target_id.
func buildSSHHostKeyCallback(poolID, targetID, pinnedFingerprint string, noticeOut io.Writer) (ssh.HostKeyCallback, error) {
	wantPin := normalizeSSHFingerprint(pinnedFingerprint)
	hostKeyID := strings.TrimSpace(poolID) + ":" + strings.TrimSpace(targetID)
	if strings.TrimSpace(poolID) == "" || strings.TrimSpace(targetID) == "" {
		return nil, errors.New("cannot verify SSH host key: missing pool_id or target identifier")
	}
	if wantPin != "" {
		return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			got := normalizeSSHFingerprint(ssh.FingerprintSHA256(key))
			if len(got) != len(wantPin) || subtle.ConstantTimeCompare([]byte(got), []byte(wantPin)) != 1 {
				return fmt.Errorf("SSH host key verification failed for %s (POSSIBLE MITM): expected pinned fingerprint %s, received %s", hostKeyID, wantPin, got)
			}
			return nil
		}, nil
	}
	khPath, err := knownHostsPath()
	if err != nil {
		return nil, fmt.Errorf("cannot locate SSH known_hosts store: %w", err)
	}
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		got := normalizeSSHFingerprint(ssh.FingerprintSHA256(key))
		knownHostsMu.Lock()
		defer knownHostsMu.Unlock()

		unlock, err := lockKnownHostsFile(khPath + ".lock")
		if err != nil {
			return fmt.Errorf("lock SSH known_hosts store: %w", err)
		}
		defer unlock()

		hosts, err := loadKnownHosts(khPath)
		if err != nil {
			return err
		}
		if existing, ok := hosts[hostKeyID]; ok {
			want := normalizeSSHFingerprint(existing)
			if len(got) != len(want) || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
				return fmt.Errorf("REMOTE HOST IDENTIFICATION HAS CHANGED for %s (POSSIBLE MITM): pinned %s in %s, received %s", hostKeyID, want, khPath, got)
			}
			return nil
		}
		hosts[hostKeyID] = got
		if err := saveKnownHosts(khPath, hosts); err != nil {
			return fmt.Errorf("persist TOFU SSH host key fingerprint: %w", err)
		}
		if noticeOut != nil {
			fmt.Fprintf(noticeOut, "TOFU: pinned SSH host key for %s (%s) in %s\n", hostKeyID, got, khPath)
		}
		return nil
	}, nil
}

func parseSSHArgs(args []string) (targetArg, remoteCmd, hostKeyFP string, showHelp bool, err error) {
	if len(args) == 0 {
		return "", "", "", false, errors.New("missing target or approved request ID")
	}
	if hasHelpFlag(args[:1]) {
		return "", "", "", true, nil
	}
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--" {
			return "", "", "", false, errors.New("missing target or approved request ID before --")
		}
		if a == "--host-key-fingerprint" || a == "-host-key-fingerprint" {
			if i+1 >= len(args) {
				return "", "", "", false, errors.New("--host-key-fingerprint requires a SHA256:... value")
			}
			hostKeyFP = strings.TrimSpace(args[i+1])
			i += 2
			continue
		}
		if strings.HasPrefix(a, "--host-key-fingerprint=") {
			hostKeyFP = strings.TrimSpace(strings.TrimPrefix(a, "--host-key-fingerprint="))
			i++
			continue
		}
		if strings.HasPrefix(a, "-host-key-fingerprint=") {
			hostKeyFP = strings.TrimSpace(strings.TrimPrefix(a, "-host-key-fingerprint="))
			i++
			continue
		}
		if hasHelpFlag([]string{a}) {
			return "", "", "", true, nil
		}
		targetArg = a
		i++
		break
	}
	if targetArg == "" {
		return "", "", "", false, errors.New("missing target or approved request ID")
	}
	rest := args[i:]
	sawDashDash := false
	for j, tok := range rest {
		if tok == "--" {
			sawDashDash = true
			remoteCmd = strings.TrimSpace(strings.Join(rest[j+1:], " "))
			break
		}
	}
	if !sawDashDash && len(rest) > 0 {
		remoteCmd = strings.TrimSpace(strings.Join(rest, " "))
	}
	return targetArg, remoteCmd, hostKeyFP, false, nil
}

// runSSH returns (exitCode, error) instead of calling os.Exit inside raw-TTY scope so
// `defer term.Restore(fd, oldState)` ALWAYS executes cleanly!
func runSSH(args []string) (int, error) {
	targetArg, remoteCmd, flagFP, showHelp, perr := parseSSHArgs(args)
	if showHelp || perr != nil {
		fmt.Fprintln(os.Stderr, "usage: tg ssh [--host-key-fingerprint SHA256:...] <approved-request-id-or-target> [-- <remote-command>]")
		if showHelp {
			return 0, nil
		}
		return 1, perr
	}
	cfg, err := loadConfig()
	if err != nil {
		return 1, fmt.Errorf("configuration error: %w", err)
	}
	resolved, err := resolveActiveApprovedRequest(cfg, targetArg, "ssh")
	if err != nil {
		return 1, err
	}
	reqID := resolved.ID

	conn, lb, err := openRawRelayStream(cfg, reqID, "cli_ssh")
	if err != nil {
		return 1, fmt.Errorf("launch failed: %w", err)
	}
	defer conn.Close()

	// Zero-knowledge pinning: ONLY explicit out-of-band user pins (--host-key-fingerprint or
	// TG_SSH_HOST_KEY_FINGERPRINT) may override local known_hosts.json TOFU pinning — never
	// unsigned Control Plane launchBundle fields.
	pinnedFP := strings.TrimSpace(flagFP)
	if pinnedFP == "" {
		pinnedFP = strings.TrimSpace(os.Getenv("TG_SSH_HOST_KEY_FINGERPRINT"))
	}
	_, signedPoolID, signedTargetID, ctxErr := extractE2EEContextStrict(lb)
	if ctxErr != nil {
		return 1, fmt.Errorf("SSH host key context validation failed: %w", ctxErr)
	}
	hostPoolID := signedPoolID
	if hostPoolID == "" {
		hostPoolID = strings.TrimSpace(lb.PoolID)
	}
	targetKey := signedTargetID
	if targetKey == "" {
		targetKey = strings.TrimSpace(resolved.TargetID)
	}
	if targetKey == "" {
		targetKey = strings.TrimSpace(lb.TargetName)
	}
	hkCallback, err := buildSSHHostKeyCallback(hostPoolID, targetKey, pinnedFP, os.Stderr)
	if err != nil {
		return 1, fmt.Errorf("SSH host key verification setup failed: %w", err)
	}

	sshCfg := &ssh.ClientConfig{
		User:            "timedgate",
		HostKeyCallback: hkCallback,
		Timeout:         15 * time.Second,
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	c, chans, reqs, err := ssh.NewClientConn(conn, lb.TargetName, sshCfg)
	if err != nil {
		return 1, fmt.Errorf("SSH tunnel handshake failed: %w", err)
	}
	_ = conn.SetWriteDeadline(time.Time{})
	_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))

	client := ssh.NewClient(c, chans, reqs)
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		return 1, fmt.Errorf("open SSH session failed: %w", err)
	}
	defer sess.Close()
	sess.Stdin = os.Stdin
	sess.Stdout = os.Stdout
	sess.Stderr = os.Stderr

	if remoteCmd != "" {
		if err := sess.Run(remoteCmd); err != nil {
			var exitErr *ssh.ExitError
			if errors.As(err, &exitErr) {
				return exitErr.ExitStatus(), nil
			}
			return 1, fmt.Errorf("command error: %w", err)
		}
		return 0, nil
	}

	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		oldState, err := term.MakeRaw(fd)
		if err == nil {
			var restoreOnce sync.Once
			restoreTTY := func() {
				restoreOnce.Do(func() { _ = term.Restore(fd, oldState) })
			}
			defer restoreTTY()

			termSig := make(chan os.Signal, 1)
			signal.Notify(termSig, syscall.SIGTERM, syscall.SIGHUP)
			defer signal.Stop(termSig)
			go func() {
				if _, ok := <-termSig; ok {
					restoreTTY()
					_ = sess.Close()
					_ = conn.Close()
				}
			}()
		}
		w, h, err := term.GetSize(fd)
		if err != nil || w <= 0 || h <= 0 {
			w, h = 120, 36
		}
		modes := ssh.TerminalModes{
			ssh.ECHO:          1,
			ssh.TTY_OP_ISPEED: 115200,
			ssh.TTY_OP_OSPEED: 115200,
		}
		termName := os.Getenv("TERM")
		if termName == "" {
			termName = "xterm-256color"
		}
		if err := sess.RequestPty(termName, h, w, modes); err != nil {
			return 1, fmt.Errorf("PTY request failed: %w", err)
		}
		stopWinch := watchWindowResize(fd, sess)
		defer stopWinch()
	}
	if err := sess.Shell(); err != nil {
		return 1, fmt.Errorf("start remote shell failed: %w", err)
	}
	if err := sess.Wait(); err != nil {
		var exitErr *ssh.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitStatus(), nil
		}
	}
	return 0, nil
}

// cmdProxySSH provides a raw stdio SSH ProxyCommand (`ssh -o ProxyCommand="tg proxy-ssh %h" timedgate@<target>`)
// supporting `%h` target resolution, OpenSSH 9+ `scp`/`sftp`, VS Code Remote-SSH multi-stream connections,
// clean signal teardown, and piped-stdin commands without premature socket teardown!
func cmdProxySSH(args []string) {
	if len(args) == 0 || hasHelpFlag(args[:1]) {
		fmt.Fprintln(os.Stderr, "usage: tg proxy-ssh <approved-request-id-or-%h-target-name>")
		if len(args) == 0 {
			os.Exit(1)
		}
		return
	}
	cfg := mustLoadConfig()
	resolved, err := resolveActiveApprovedRequest(cfg, args[0], "ssh")
	if err != nil {
		fmt.Fprintf(os.Stderr, "proxy-ssh failed: %v\n", err)
		os.Exit(1)
	}
	conn, _, err := openRawRelayStream(cfg, resolved.ID, "cli_ssh")
	if err != nil {
		fmt.Fprintf(os.Stderr, "proxy-ssh failed: %v\n", err)
		os.Exit(1)
	}
	defer conn.Close()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	stopSig := make(chan struct{})
	defer func() {
		signal.Stop(sigCh)
		close(stopSig)
	}()
	go func() {
		select {
		case <-sigCh:
			_ = conn.Close()
		case <-stopSig:
		}
	}()

	// Do NOT close `conn` when os.Stdin hits EOF (e.g. `ssh host "uname -a" < /dev/null`) —
	// wait until the remote SSH stream closes after flushing stdout and exit-status!
	go func() {
		_, _ = io.Copy(conn, os.Stdin)
	}()
	_, _ = io.Copy(os.Stdout, conn)
}

func generateLocalDBToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "tg_local_" + hex.EncodeToString(b), nil
}

// authenticateLocalPGClient gates the local 127.0.0.1 PostgreSQL listener with a single-session CSPRNG
// loopback token so untrusted local processes on shared workstations cannot hijack the Vault DB tunnel.
// Reads directly from client via io.ReadFull (no bufio.Reader prefetch) so pipelined client bytes are never lost!
func authenticateLocalPGClient(client net.Conn, expectedSecret string) ([]byte, error) {
	_ = client.SetDeadline(time.Now().Add(20 * time.Second))
	defer func() { _ = client.SetDeadline(time.Time{}) }()

	for tries := 0; tries < 4; tries++ {
		var hdr [8]byte
		if _, err := io.ReadFull(client, hdr[:]); err != nil {
			return nil, err
		}
		pktLen := int(binary.BigEndian.Uint32(hdr[0:4]))
		code := binary.BigEndian.Uint32(hdr[4:8])
		if pktLen < 8 || pktLen > 64*1024 {
			return nil, errors.New("invalid local PG startup packet length")
		}
		// Decline SSLRequest (80877103) and GSSENCRequest (80877104) on local 127.0.0.1 loopback
		if pktLen == 8 && (code == 80877103 || code == 80877104) {
			if _, err := client.Write([]byte{'N'}); err != nil {
				return nil, err
			}
			continue
		}
		if code == 80877102 { // CancelRequest
			return nil, errors.New("cancel request ignored")
		}
		if code != 196608 {
			return nil, fmt.Errorf("unsupported PostgreSQL protocol version %d", code)
		}
		startupPacket := make([]byte, pktLen)
		copy(startupPacket[:8], hdr[:])
		if pktLen > 8 {
			if _, err := io.ReadFull(client, startupPacket[8:]); err != nil {
				return nil, err
			}
		}

		// Request local loopback session token via PG AuthenticationCleartextPassword ('R', len=8, code=3)
		var authReq [9]byte
		authReq[0] = 'R'
		binary.BigEndian.PutUint32(authReq[1:5], 8)
		binary.BigEndian.PutUint32(authReq[5:9], 3)
		if _, err := client.Write(authReq[:]); err != nil {
			return nil, err
		}

		var msgHdr [5]byte
		if _, err := io.ReadFull(client, msgHdr[:]); err != nil {
			return nil, err
		}
		msgType := msgHdr[0]
		pwLen := int(binary.BigEndian.Uint32(msgHdr[1:5])) - 4
		if msgType != 'p' || pwLen <= 0 || pwLen > 1024 {
			sendLocalPGFatal(client, "28P01", "TimedGate local session token required (use PGPASSFILE from `tg db` output)")
			return nil, errors.New("missing local PG password message")
		}
		pwBuf := make([]byte, pwLen)
		if _, err := io.ReadFull(client, pwBuf); err != nil {
			return nil, err
		}
		provided := bytes.TrimRight(pwBuf, "\x00")
		ok := subtle.ConstantTimeCompare(provided, []byte(expectedSecret)) == 1
		clear(pwBuf)
		if !ok {
			sendLocalPGFatal(client, "28P01", "Invalid TimedGate local loopback session token")
			return nil, errors.New("invalid local PG session token")
		}
		return startupPacket, nil
	}
	return nil, errors.New("exceeded PG startup negotiation packets")
}

func sendLocalPGFatal(w io.Writer, sqlState, message string) {
	var body bytes.Buffer
	body.WriteByte('S')
	body.WriteString("FATAL\x00")
	body.WriteByte('C')
	body.WriteString(sqlState + "\x00")
	body.WriteByte('M')
	body.WriteString(message + "\x00")
	body.WriteByte(0)
	var hdr [5]byte
	hdr[0] = 'E'
	binary.BigEndian.PutUint32(hdr[1:5], uint32(body.Len()+4))
	_, _ = w.Write(hdr[:])
	_, _ = w.Write(body.Bytes())
}

func escapePGPassField(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `:`, `\:`)
	return s
}

func createTempPGPassFile(boundHost string, actualPort int, localSecret string) (string, func(), error) {
	f, err := os.CreateTemp("", "tg-pgpass-*.pgpass")
	if err != nil {
		return "", nil, err
	}
	path := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", nil, err
	}
	line := []byte(fmt.Sprintf("%s:%d:*:timedgate:%s\n", escapePGPassField(boundHost), actualPort, escapePGPassField(localSecret)))
	defer clear(line)
	if _, err := f.Write(line); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", nil, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return "", nil, err
	}
	var once sync.Once
	cleanup := func() {
		once.Do(func() { _ = os.Remove(path) })
	}
	return path, cleanup, nil
}

func formatDBConnectStrings(pgPassPath, boundHost, uriHost string, actualPort int) (psqlCmd, connURI string) {
	psqlCmd = fmt.Sprintf("PGPASSFILE=%q psql \"host=%s port=%d user=timedgate dbname=timedgate sslmode=disable\"", pgPassPath, boundHost, actualPort)
	connURI = fmt.Sprintf("postgresql://timedgate@%s:%d/timedgate?sslmode=disable", uriHost, actualPort)
	return psqlCmd, connURI
}

// dbConnTracker tracks active local DB client + relay pairs, enforces maxLocalDBConns,
// and tears down EVERY active connection immediately on Grant TTL expiry or SIGINT/SIGTERM/SIGHUP.
type dbConnTracker struct {
	mu       sync.Mutex
	maxConns int
	closed   bool
	conns    map[net.Conn]io.Closer // local net.Conn -> optional relay io.Closer
	ln       net.Listener
}

func newDBConnTracker(ln net.Listener, maxConns int) *dbConnTracker {
	if maxConns <= 0 {
		maxConns = maxLocalDBConns
	}
	return &dbConnTracker{
		maxConns: maxConns,
		conns:    make(map[net.Conn]io.Closer),
		ln:       ln,
	}
}

func (t *dbConnTracker) registerLocal(lc net.Conn) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || len(t.conns) >= t.maxConns {
		return false
	}
	t.conns[lc] = nil
	return true
}

func (t *dbConnTracker) attachRelay(lc net.Conn, relay io.Closer) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return false
	}
	if _, ok := t.conns[lc]; !ok {
		return false
	}
	t.conns[lc] = relay
	return true
}

func (t *dbConnTracker) unregister(lc net.Conn) {
	t.mu.Lock()
	delete(t.conns, lc)
	t.mu.Unlock()
}

func (t *dbConnTracker) activeCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.conns)
}

func (t *dbConnTracker) closeAll() {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.closed = true
	ln := t.ln
	pairs := make([]struct {
		lc    net.Conn
		relay io.Closer
	}, 0, len(t.conns))
	for lc, r := range t.conns {
		pairs = append(pairs, struct {
			lc    net.Conn
			relay io.Closer
		}{lc: lc, relay: r})
	}
	t.conns = make(map[net.Conn]io.Closer)
	t.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	for _, p := range pairs {
		if p.relay != nil {
			_ = p.relay.Close()
		}
		_ = p.lc.Close()
	}
}

func serveLocalDBListener(
	ln net.Listener,
	tracker *dbConnTracker,
	localSecret string,
	openRelay func() (io.ReadWriteCloser, *launchBundle, error),
	onExpiryKnown func(time.Time),
) {
	var wg sync.WaitGroup
	for {
		localClient, err := ln.Accept()
		if err != nil {
			break
		}
		if !tracker.registerLocal(localClient) {
			sendLocalPGFatal(localClient, "53300", "TimedGate local PostgreSQL listener connection limit reached or shutting down")
			_ = localClient.Close()
			continue
		}
		wg.Add(1)
		go func(lc net.Conn) {
			defer wg.Done()
			defer func() {
				tracker.unregister(lc)
				_ = lc.Close()
			}()

			startupPkt, aerr := authenticateLocalPGClient(lc, localSecret)
			if aerr != nil {
				return
			}
			// Dial Relay + VPC Connector ONLY after an authenticated local PG client connects.
			conn, lb, rerr := openRelay()
			if rerr != nil {
				sendLocalPGFatal(lc, "08006", fmt.Sprintf("TimedGate Relay launch failed: %v", rerr))
				return
			}
			if lb != nil && onExpiryKnown != nil {
				if expTime, ok := extractGrantExpiry(lb.ApprovedExp, lb.GrantCanonical); ok {
					onExpiryKnown(expTime)
				}
			}
			if !tracker.attachRelay(lc, conn) {
				_ = conn.Close()
				return
			}
			defer conn.Close()

			if _, werr := conn.Write(startupPkt); werr != nil {
				return
			}
			done := make(chan struct{}, 2)
			go func() { _, _ = io.Copy(conn, lc); _ = conn.Close(); done <- struct{}{} }()
			go func() { _, _ = io.Copy(lc, conn); _ = lc.Close(); done <- struct{}{} }()
			<-done
			<-done
		}(localClient)
	}
	wg.Wait()
}

func extractE2EEContextStrict(lb *launchBundle) (grantJTI, poolID, targetID string, err error) {
	if lb == nil || strings.TrimSpace(lb.GrantCanonical) == "" {
		return "", "", "", errors.New("launch bundle missing signed grant_canonical")
	}
	var gp grant.GrantPayload
	if err := json.Unmarshal([]byte(lb.GrantCanonical), &gp); err != nil {
		return "", "", "", fmt.Errorf("invalid signed grant_canonical: %w", err)
	}
	grantJTI = strings.TrimSpace(gp.JTI)
	poolID = strings.TrimSpace(gp.PoolID)
	targetID = strings.TrimSpace(gp.TargetID)
	if grantJTI == "" || targetID == "" {
		return "", "", "", errors.New("signed grant_canonical missing required jti or target_id")
	}
	lbPool := strings.TrimSpace(lb.PoolID)
	if poolID != "" && lbPool != "" && !strings.EqualFold(poolID, lbPool) {
		return "", "", "", fmt.Errorf("launch pool_id %q does not match signed grant pool_id %q", lbPool, poolID)
	}
	lbTarget := strings.TrimSpace(lb.TargetID)
	if lbTarget != "" && !strings.EqualFold(targetID, lbTarget) {
		return "", "", "", fmt.Errorf("launch target_id %q does not match signed grant target_id %q", lbTarget, targetID)
	}
	return grantJTI, poolID, targetID, nil
}

func openE2EEDBStream(cfg cliConfig, reqID, fallbackTargetID, flagFP string, noticeOut io.Writer) (io.ReadWriteCloser, *launchBundle, error) {
	rawConn, lb, err := openRawRelayStream(cfg, reqID, "cli_postgres")
	if err != nil {
		return nil, nil, err
	}

	grantJTI, poolID, targetID, err := extractE2EEContextStrict(lb)
	if err != nil {
		_ = rawConn.Close()
		return nil, nil, fmt.Errorf("E2EE signed grant context validation failed: %w", err)
	}
	_ = fallbackTargetID // signed grant target_id is authoritative

	// Zero-knowledge pinning: ONLY explicit out-of-band user pins (--host-key-fingerprint or
	// TG_SSH_HOST_KEY_FINGERPRINT) may override local known_hosts.json TOFU pinning — never
	// untrusted Control Plane launchBundle fields.
	pinnedFP := strings.TrimSpace(flagFP)
	if pinnedFP == "" {
		pinnedFP = strings.TrimSpace(os.Getenv("TG_SSH_HOST_KEY_FINGERPRINT"))
	}

	// Prefer Approver-signed pool_id over unsigned top-level lb.PoolID for known_hosts keying.
	hostPoolID := poolID
	if hostPoolID == "" {
		hostPoolID = strings.TrimSpace(lb.PoolID)
	}
	hostTargetKey := targetID
	if hostTargetKey == "" {
		hostTargetKey = strings.TrimSpace(lb.TargetName)
	}
	hkCallback, err := buildSSHHostKeyCallback(hostPoolID, hostTargetKey, pinnedFP, noticeOut)
	if err != nil {
		_ = rawConn.Close()
		return nil, nil, fmt.Errorf("E2EE host key verification setup failed: %w", err)
	}

	verifyHostKey := func(pub ssh.PublicKey) error {
		return hkCallback(hostTargetKey, rawConn.RemoteAddr(), pub)
	}
	encConn, err := e2ee.ClientHandshake(rawConn, verifyHostKey, grantJTI, poolID, targetID)
	if err != nil {
		_ = rawConn.Close()
		return nil, nil, fmt.Errorf("E2EE handshake failed: %w", err)
	}
	_ = rawConn.SetWriteDeadline(time.Time{})
	_ = rawConn.SetReadDeadline(time.Now().Add(90 * time.Second))
	return encConn, lb, nil
}

func parseDBArgs(args []string) (reqArg, listenAddr, hostKeyFP string, showHelp bool, err error) {
	listenAddr = "127.0.0.1:15432"
	if hasHelpFlag(args) {
		return "", listenAddr, "", true, nil
	}
	fs := flag.NewFlagSet("db", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	listenFlag := fs.String("listen", listenAddr, "Local loopback address for psql / GUI clients")
	fpFlag := fs.String("host-key-fingerprint", "", "Explicit pinned Connector Ed25519 host key fingerprint (SHA256:...)")

	var flagArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--listen" || a == "-listen" || a == "--host-key-fingerprint" || a == "-host-key-fingerprint" {
			flagArgs = append(flagArgs, a)
			if i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		if strings.HasPrefix(a, "-") {
			flagArgs = append(flagArgs, a)
			continue
		}
		if reqArg == "" {
			reqArg = a
		} else {
			flagArgs = append(flagArgs, a)
		}
	}
	if perr := fs.Parse(flagArgs); perr != nil {
		return "", "", "", false, perr
	}
	if reqArg == "" && fs.NArg() > 0 {
		reqArg = fs.Arg(0)
	}
	if strings.TrimSpace(reqArg) == "" {
		return "", "", "", false, errors.New("missing target or approved request ID")
	}
	return strings.TrimSpace(reqArg), strings.TrimSpace(*listenFlag), strings.TrimSpace(*fpFlag), false, nil
}

func cmdDB(args []string) {
	reqArg, listenAddr, flagFP, showHelp, perr := parseDBArgs(args)
	if showHelp || perr != nil {
		fmt.Fprintln(os.Stderr, "usage: tg db [--host-key-fingerprint SHA256:...] <approved-request-id-or-target> [--listen 127.0.0.1:15432]")
		if showHelp {
			return
		}
		fmt.Fprintf(os.Stderr, "%v\n", perr)
		os.Exit(1)
	}

	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --listen address %q: %v\n", listenAddr, err)
		os.Exit(1)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		fmt.Fprintln(os.Stderr, "security error: --listen must bind strictly to a loopback address (127.0.0.1 or ::1)")
		os.Exit(1)
	}

	cfg := mustLoadConfig()
	resolved, err := resolveActiveApprovedRequest(cfg, reqArg, "postgres")
	if err != nil {
		fmt.Fprintf(os.Stderr, "db preflight failed: %v\n", err)
		os.Exit(1)
	}
	if resolved.Protocol != "" && !strings.EqualFold(resolved.Protocol, "postgres") {
		fmt.Fprintf(os.Stderr, "error: request %s is for protocol %q (use `tg ssh` or browser launch instead)\n", resolved.ID, resolved.Protocol)
		os.Exit(1)
	}

	localSecret, err := generateLocalDBToken()
	if err != nil {
		fmt.Fprintf(os.Stderr, "generate local session token: %v\n", err)
		os.Exit(1)
	}

	ln, err := net.Listen("tcp", net.JoinHostPort(host, port))
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen %s failed: %v\n", listenAddr, err)
		os.Exit(1)
	}
	defer ln.Close()
	tcpAddr := ln.Addr().(*net.TCPAddr)
	actualPort := tcpAddr.Port
	boundHost := tcpAddr.IP.String()
	uriHost := boundHost
	if strings.Contains(boundHost, ":") {
		uriHost = "[" + boundHost + "]"
	}

	pgPassPath, cleanupPGPass, err := createTempPGPassFile(boundHost, actualPort, localSecret)
	if err != nil {
		fmt.Fprintf(os.Stderr, "create temporary 0600 PGPASSFILE: %v\n", err)
		os.Exit(1)
	}
	defer cleanupPGPass()

	targetLabel := resolved.TargetName
	if targetLabel == "" {
		targetLabel = resolved.ID
	}
	psqlCmd, connURI := formatDBConnectStrings(pgPassPath, boundHost, uriHost, actualPort)
	fmt.Printf("TimedGate Zero-Custody PostgreSQL Listener ready for %s (request=%s)\n", targetLabel, resolved.ID)
	fmt.Printf("End-to-End Encrypted (X25519 + ChaCha20-Poly1305) - Relay cannot read queries or results.\n")
	fmt.Printf("Supports psql + multi-connection GUI clients (DataGrip / DBeaver / TablePlus).\n\n")
	fmt.Printf("Connect with psql (zero shell-history password leak via 0600 PGPASSFILE):\n  %s\n\n", psqlCmd)
	fmt.Printf("GUI / Connection URI (password stored in %s):\n  %s\n", pgPassPath, connURI)

	tracker := newDBConnTracker(ln, maxLocalDBConns)
	var expMu sync.Mutex
	var expTimer *time.Timer
	armExpiry := func(expTime time.Time) {
		expMu.Lock()
		defer expMu.Unlock()
		if expTimer != nil {
			return
		}
		ttl := time.Until(expTime)
		if ttl <= 0 {
			fmt.Fprintln(os.Stderr, "\nGrant TTL reached — closing local PostgreSQL listener and active sessions.")
			tracker.closeAll()
			return
		}
		expTimer = time.AfterFunc(ttl, func() {
			fmt.Fprintln(os.Stderr, "\nGrant TTL reached — closing local PostgreSQL listener and active sessions.")
			tracker.closeAll()
		})
	}
	defer func() {
		expMu.Lock()
		if expTimer != nil {
			expTimer.Stop()
		}
		expMu.Unlock()
	}()
	if expTime, ok := parseRFC3339Time(resolved.ApprovedExp); ok {
		armExpiry(expTime)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	stopSig := make(chan struct{})
	defer func() {
		signal.Stop(sigCh)
		close(stopSig)
	}()
	go func() {
		select {
		case <-sigCh:
			tracker.closeAll()
			cleanupPGPass()
		case <-stopSig:
		}
	}()

	serveLocalDBListener(
		ln,
		tracker,
		localSecret,
		func() (io.ReadWriteCloser, *launchBundle, error) {
			return openE2EEDBStream(cfg, resolved.ID, resolved.TargetID, flagFP, os.Stderr)
		},
		armExpiry,
	)
}
