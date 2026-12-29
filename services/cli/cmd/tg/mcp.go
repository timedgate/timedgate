package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/ssh"
)

const (
	maxMCPMessageBytes      = 1 << 20 // 1 MiB JSON-RPC frame cap
	maxMCPOutputBytes       = 64 * 1024
	maxMCPPostgresRows      = 100
	defaultMCPPostgresRows  = 50
	mcpDiagnosticTimeout    = 15 * time.Second
	defaultMCPProtocolVer   = "2024-11-05"
	supportedMCPProtocolNew = "2025-03-26"
)

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type mcpToolResult struct {
	Content []mcpTextContent `json:"content"`
	IsError bool             `json:"isError,omitempty"`
}

type mcpTextContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type mcpPostgresQueryResult struct {
	TargetName      string           `json:"target_name"`
	RequestID       string           `json:"request_id"`
	GrantJTI        string           `json:"grant_jti"`
	Encryption      string           `json:"encryption"`
	ReadOnlyTx      bool             `json:"read_only_transaction"`
	Columns         []string         `json:"columns"`
	Rows            []map[string]any `json:"rows"`
	RowCount        int              `json:"row_count"`
	Truncated       bool             `json:"truncated"`
	RedactedValues  int              `json:"redacted_values"`
}

type mcpSSHDiagnosticResult struct {
	TargetName     string `json:"target_name"`
	RequestID      string `json:"request_id"`
	GrantJTI       string `json:"grant_jti"`
	Command        string `json:"command"`
	ExitCode       int    `json:"exit_code"`
	Stdout         string `json:"stdout"`
	Stderr         string `json:"stderr,omitempty"`
	Truncated      bool   `json:"truncated"`
	ScrubbedSecret bool   `json:"scrubbed_secrets_or_pii"`
}

type mcpServer struct {
	cfg             cliConfig
	hostKeyFP       string
	errOut          io.Writer
	writeMu         sync.Mutex
	queryPostgresFn func(ctx context.Context, cfg cliConfig, reqSummary requestSummary, hostKeyFP, sqlText string, maxRows int) (*mcpPostgresQueryResult, error)
	execSSHDiagFn   func(ctx context.Context, cfg cliConfig, reqSummary requestSummary, hostKeyFP, command string) (*mcpSSHDiagnosticResult, error)
}

func newMCPServer(cfg cliConfig, hostKeyFP string, errOut io.Writer) *mcpServer {
	if errOut == nil {
		errOut = io.Discard
	}
	return &mcpServer{
		cfg:             cfg,
		hostKeyFP:       hostKeyFP,
		errOut:          errOut,
		queryPostgresFn: executeMCPPostgresQuery,
		execSSHDiagFn:   executeMCPSSHDiagnostic,
	}
}

func cmdMCP(args []string) {
	if hasHelpFlag(args) {
		fmt.Fprintln(os.Stderr, `usage: tg mcp [--host-key-fingerprint SHA256:...]

Starts the TimedGate Zero-Custody Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio
for Claude Code, Cursor, Windsurf, and autonomous SRE agents.

Security Guardrails:
  - Uses Sponsored AI Agent Tokens (tg_agt_*) bound to your human user identity & session_epoch
  - Zero credentials on disk: tunnels ride X25519 + ChaCha20-Poly1305 End-to-End Encrypted Blind-Relay streams
  - Local PII & secret scrubber redacts tokens, keys, JWTs, SSNs, Luhn cards, and emails BEFORE LLM context
  - mvdan.cc/sh/v3 positive-allowlist AST sandbox blocks shell writes, redirects, subshells, and env dumps

Quickstart (Claude Code):
  export TG_TOKEN="tg_agt_..."
  claude mcp add timedgate -- tg mcp`)
		return
	}
	fs := flag.NewFlagSet("mcp", flag.ExitOnError)
	fs.SetOutput(os.Stderr)
	fpFlag := fs.String("host-key-fingerprint", "", "Optional pinned Connector Ed25519 host key fingerprint (SHA256:...)")
	_ = fs.Parse(args)

	cfg, err := loadConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "tg mcp configuration error: %v\n", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	srv := newMCPServer(cfg, strings.TrimSpace(*fpFlag), os.Stderr)
	if err := srv.serve(ctx, os.Stdin, os.Stdout); err != nil && !errors.Is(err, io.EOF) {
		fmt.Fprintf(os.Stderr, "tg mcp exited with error: %v\n", err)
		os.Exit(1)
	}
}

type mcpFramingMode int

const (
	mcpFramingNewline mcpFramingMode = iota
	mcpFramingContentLength
)

// readMCPFrame reads one bounded JSON-RPC 2.0 message supporting both standard MCP newline-delimited
// JSON (`{...}\n`) and `Content-Length: N\r\n\r\n{...}` header framing.
func readMCPFrame(br *bufio.Reader) ([]byte, mcpFramingMode, error) {
	for {
		b, err := br.Peek(1)
		if err != nil {
			return nil, mcpFramingNewline, err
		}
		ch := b[0]
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			_, _ = br.ReadByte()
			continue
		}
		if ch == '{' || ch == '[' {
			var line bytes.Buffer
			for {
				chunk, isPrefix, rerr := br.ReadLine()
				if len(chunk) > 0 {
					if line.Len()+len(chunk) > maxMCPMessageBytes {
						return nil, mcpFramingNewline, fmt.Errorf("MCP JSON-RPC frame exceeds %d-byte limit", maxMCPMessageBytes)
					}
					line.Write(chunk)
				}
				if rerr != nil {
					if errors.Is(rerr, io.EOF) && line.Len() > 0 {
						return line.Bytes(), mcpFramingNewline, nil
					}
					return nil, mcpFramingNewline, rerr
				}
				if !isPrefix {
					return line.Bytes(), mcpFramingNewline, nil
				}
			}
		}

		// Header-framed (`Content-Length: <N>\r\n\r\n`)
		contentLen := -1
		headerLines := 0
		for {
			headerLines++
			if headerLines > 32 {
				return nil, mcpFramingContentLength, errors.New("too many MCP header lines")
			}
			hline, isPrefix, herr := br.ReadLine()
			if herr != nil {
				return nil, mcpFramingContentLength, herr
			}
			if isPrefix {
				return nil, mcpFramingContentLength, errors.New("oversized MCP header line")
			}
			trimmed := strings.TrimSpace(string(hline))
			if trimmed == "" {
				break
			}
			colon := strings.IndexByte(trimmed, ':')
			if colon <= 0 {
				return nil, mcpFramingContentLength, fmt.Errorf("malformed MCP frame header %q", trimmed)
			}
			k := strings.TrimSpace(trimmed[:colon])
			v := strings.TrimSpace(trimmed[colon+1:])
			if strings.EqualFold(k, "Content-Length") {
				n, perr := strconv.Atoi(v)
				if perr != nil || n <= 0 || n > maxMCPMessageBytes {
					return nil, mcpFramingContentLength, fmt.Errorf("invalid MCP Content-Length %q", v)
				}
				contentLen = n
			}
		}
		if contentLen <= 0 {
			return nil, mcpFramingContentLength, errors.New("missing MCP Content-Length header")
		}
		payload := make([]byte, contentLen)
		if _, err := io.ReadFull(br, payload); err != nil {
			return nil, mcpFramingContentLength, err
		}
		return payload, mcpFramingContentLength, nil
	}
}

func (s *mcpServer) writeResponse(out io.Writer, mode mcpFramingMode, resp jsonRPCResponse) error {
	raw, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if mode == mcpFramingContentLength {
		if _, err := fmt.Fprintf(out, "Content-Length: %d\r\n\r\n", len(raw)); err != nil {
			return err
		}
		_, err = out.Write(raw)
		return err
	}
	raw = append(raw, '\n')
	_, err = out.Write(raw)
	return err
}

func isJSONRPCNotification(id json.RawMessage) bool {
	trimmed := bytes.TrimSpace(id)
	return len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null"))
}

func (s *mcpServer) serve(ctx context.Context, in io.Reader, out io.Writer) error {
	br := bufio.NewReaderSize(in, 64*1024)
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		frame, mode, err := readMCPFrame(br)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			_ = s.writeResponse(out, mode, jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &jsonRPCError{Code: -32700, Message: err.Error()},
			})
			return err
		}

		var req jsonRPCRequest
		if err := json.Unmarshal(frame, &req); err != nil {
			_ = s.writeResponse(out, mode, jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &jsonRPCError{Code: -32700, Message: "invalid JSON-RPC payload"},
			})
			continue
		}
		if isJSONRPCNotification(req.ID) {
			// Per JSON-RPC 2.0 & MCP spec, notifications (e.g. notifications/initialized, notifications/cancelled) emit no reply.
			continue
		}
		resp := s.dispatchRequest(ctx, req)
		if werr := s.writeResponse(out, mode, resp); werr != nil {
			return werr
		}
	}
}

func (s *mcpServer) dispatchRequest(ctx context.Context, req jsonRPCRequest) jsonRPCResponse {
	switch req.Method {
	case "initialize":
		var initParams struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &initParams)
		negotiated := defaultMCPProtocolVer
		if initParams.ProtocolVersion == supportedMCPProtocolNew || initParams.ProtocolVersion == defaultMCPProtocolVer {
			negotiated = initParams.ProtocolVersion
		}
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": negotiated,
				"capabilities": map[string]any{
					"tools": map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    "timedgate-zero-custody-mcp",
					"version": tgVersion,
				},
				"instructions": "TimedGate Zero-Custody PAM MCP Server: 1) Call timedgate_list_targets to discover authorized SSH and PostgreSQL targets. 2) Call timedgate_request_access with a clear ticket/business justification so a human approver can cryptographically seal the dual-control grant. 3) Once approved, call timedgate_query_postgres (read-only E2EE Blind-Relay SQL with local PII scrubbing) or timedgate_exec_ssh_diagnostic (mvdan.cc/sh AST-verified read-only diagnostics).",
			},
		}
	case "ping":
		return jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "resources/list":
		return jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"resources": []any{}}}
	case "prompts/list":
		return jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"prompts": []any{}}}
	case "tools/list":
		return jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tools": mcpToolsCatalog()}}
	case "tools/call":
		var callParams struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &callParams); err != nil || strings.TrimSpace(callParams.Name) == "" {
			return jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &jsonRPCError{Code: -32602, Message: "tools/call requires valid tool name and arguments object"},
			}
		}
		res := s.handleToolCall(ctx, callParams.Name, callParams.Arguments)
		return jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: res}
	default:
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32601, Message: fmt.Sprintf("unsupported MCP method %q", req.Method)},
		}
	}
}

func mcpToolsCatalog() []map[string]any {
	return []map[string]any{
		{
			"name":        "timedgate_list_targets",
			"description": "List SSH and PostgreSQL targets authorized for this Sponsored AI Agent or user without exposing Vault secret URIs or internal VPC IPs.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"environment": map[string]any{
						"type":        "string",
						"description": "Optional environment filter: production, staging, or development",
						"enum":        []string{"production", "staging", "development"},
					},
				},
			},
		},
		{
			"name":        "timedgate_request_access",
			"description": "Submit (or check/reuse an active approved) time-boxed JIT access request (<=3600s) for an SSH or PostgreSQL target. Triggers Slack/Teams/Console dual-control human approval.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"target", "justification"},
				"properties": map[string]any{
					"target": map[string]any{
						"type":        "string",
						"description": "Target name or UUID from timedgate_list_targets",
					},
					"justification": map[string]any{
						"type":        "string",
						"description": "Clear audit justification (>=10 characters, e.g. 'Investigate checkout read latency spike per INC-482')",
					},
					"ticket_id": map[string]any{
						"type":        "string",
						"description": "Optional Jira / Linear / ServiceNow / PagerDuty incident ID",
					},
					"duration_sec": map[string]any{
						"type":        "integer",
						"description": "Requested access window in seconds (300..3600, default 900)",
						"minimum":     300,
						"maximum":     3600,
					},
				},
			},
		},
		{
			"name":        "timedgate_query_postgres",
			"description": "Execute a single read-only SQL query (SELECT / WITH / EXPLAIN / SHOW) over an X25519 + ChaCha20-Poly1305 End-to-End Encrypted Blind-Relay tunnel with automatic PII/secret scrubbing and <=100 row cap.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"target_or_request_id", "sql"},
				"properties": map[string]any{
					"target_or_request_id": map[string]any{
						"type":        "string",
						"description": "Approved request UUID or target name/UUID",
					},
					"sql": map[string]any{
						"type":        "string",
						"description": "Single read-only SQL query (SELECT, WITH ... SELECT, EXPLAIN, or SHOW; DDL/DML and EXPLAIN ANALYZE are blocked)",
					},
					"max_rows": map[string]any{
						"type":        "integer",
						"description": "Maximum rows to return (1..100, default 50)",
						"minimum":     1,
						"maximum":     100,
					},
				},
			},
		},
		{
			"name":        "timedgate_exec_ssh_diagnostic",
			"description": "Execute a single read-only SSH diagnostic command verified by an mvdan.cc/sh/v3 AST sandbox (blocks writes, redirects, subshells, env dumps, and credential paths) with local output secret scrubbing.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"target_or_request_id", "command"},
				"properties": map[string]any{
					"target_or_request_id": map[string]any{
						"type":        "string",
						"description": "Approved request UUID or target name/UUID",
					},
					"command": map[string]any{
						"type":        "string",
						"description": "Single-line read-only diagnostic command (e.g. 'uptime', 'df -h', 'ps aux | head -n 20', 'systemctl status nginx')",
					},
				},
			},
		},
	}
}

func mcpSuccessJSON(v any) mcpToolResult {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return mcpErrorText(fmt.Sprintf("encode tool output: %v", err))
	}
	return mcpToolResult{
		Content: []mcpTextContent{{Type: "text", Text: string(b)}},
		IsError: false,
	}
}

func mcpErrorText(msg string) mcpToolResult {
	return mcpToolResult{
		Content: []mcpTextContent{{Type: "text", Text: scrubMCPText(msg)}},
		IsError: true,
	}
}

func (s *mcpServer) handleToolCall(ctx context.Context, name string, rawArgs json.RawMessage) mcpToolResult {
	switch name {
	case "timedgate_list_targets":
		var args struct {
			Environment string `json:"environment"`
		}
		if len(rawArgs) > 0 {
			_ = json.Unmarshal(rawArgs, &args)
		}
		var res struct {
			Targets []targetItem `json:"targets"`
		}
		if err := apiDo(s.cfg, http.MethodGet, "/v1/targets", nil, &res); err != nil {
			return mcpErrorText(fmt.Sprintf("list targets failed: %v", err))
		}
		envFilter := strings.ToLower(strings.TrimSpace(args.Environment))
		type safeTarget struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			Environment string `json:"environment"`
			Protocol    string `json:"protocol"`
			MaxTTLSec   int    `json:"max_ttl_sec"`
			DBReadOnly  bool   `json:"db_read_only"`
		}
		out := make([]safeTarget, 0, len(res.Targets))
		for _, t := range res.Targets {
			if strings.EqualFold(t.Protocol, "rdp") {
				continue
			}
			if envFilter != "" && !strings.EqualFold(t.Environment, envFilter) {
				continue
			}
			ttl := t.MaxTTLSec
			if strings.HasPrefix(s.cfg.Token, "tg_agt_") && (ttl <= 0 || ttl > 3600) {
				ttl = 3600
			}
			out = append(out, safeTarget{
				ID:          t.ID,
				Name:        t.Name,
				Environment: t.Environment,
				Protocol:    t.Protocol,
				MaxTTLSec:   ttl,
				DBReadOnly:  true,
			})
		}
		return mcpSuccessJSON(map[string]any{
			"targets": out,
			"count":   len(out),
		})

	case "timedgate_request_access":
		var args struct {
			Target        string `json:"target"`
			Justification string `json:"justification"`
			TicketID      string `json:"ticket_id"`
			DurationSec   int    `json:"duration_sec"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return mcpErrorText("invalid arguments JSON for timedgate_request_access")
		}
		targetQuery := strings.TrimSpace(args.Target)
		just := strings.TrimSpace(args.Justification)
		if targetQuery == "" {
			return mcpErrorText("target name or UUID is required")
		}
		if len(just) < 10 {
			return mcpErrorText("justification must be at least 10 characters for SOC 2 / ISO 42001 audit trails")
		}
		dur := args.DurationSec
		if dur <= 0 {
			dur = 900
		}
		if dur < 300 || dur > 3600 {
			return mcpErrorText("duration_sec for MCP AI Agent requests must be between 300 (5m) and 3600 (60m)")
		}

		target, err := resolveTarget(s.cfg, targetQuery)
		if err != nil {
			return mcpErrorText(fmt.Sprintf("resolve target: %v", err))
		}
		if strings.EqualFold(target.Protocol, "rdp") {
			return mcpErrorText("graphical RDP targets are disabled for AI Agent MCP sessions; select an SSH or PostgreSQL target")
		}

		// Check if an active, non-expired, launch-ready grant already exists for this target to avoid duplicate pending noise.
		if existing, rerr := resolveActiveApprovedRequest(s.cfg, target.ID, target.Protocol); rerr == nil && existing.Status == "approved" && existing.LaunchReady {
			return mcpSuccessJSON(map[string]any{
				"request_id":      existing.ID,
				"target_id":       target.ID,
				"target_name":     target.Name,
				"protocol":        target.Protocol,
				"status":          "approved",
				"launch_ready":    true,
				"reused_existing": true,
				"approved_exp":    existing.ApprovedExp,
				"next_step":       "Grant is active and launch-ready. Call timedgate_query_postgres or timedgate_exec_ssh_diagnostic with this request_id.",
			})
		}

		var created struct {
			RequestID         string `json:"request_id"`
			Status            string `json:"status"`
			PrincipalType     string `json:"principal_type"`
			AgentName         string `json:"agent_name,omitempty"`
			RequiredApprovals int    `json:"required_approvals"`
			ApproveURL        string `json:"approve_url"`
		}
		if err := apiDo(s.cfg, http.MethodPost, "/v1/requests", map[string]any{
			"target_id":     target.ID,
			"protocol":      target.Protocol,
			"duration_sec":  dur,
			"ticket_id":     strings.TrimSpace(args.TicketID),
			"justification": just,
		}, &created); err != nil {
			return mcpErrorText(fmt.Sprintf("create JIT request failed: %v", err))
		}
		nextStep := "Share approve_url with a human Security Admin or Approver (also dispatched to Slack/Teams). Once approved, call timedgate_query_postgres or timedgate_exec_ssh_diagnostic."
		if created.Status == "approved" {
			nextStep = "Auto-approved by non-prod policy. Call timedgate_query_postgres or timedgate_exec_ssh_diagnostic with request_id."
		}
		return mcpSuccessJSON(map[string]any{
			"request_id":         created.RequestID,
			"target_id":          target.ID,
			"target_name":        target.Name,
			"protocol":           target.Protocol,
			"duration_sec":       dur,
			"status":             created.Status,
			"principal_type":     created.PrincipalType,
			"agent_name":         created.AgentName,
			"required_approvals": created.RequiredApprovals,
			"approve_url":        created.ApproveURL,
			"next_step":          nextStep,
		})

	case "timedgate_query_postgres":
		var args struct {
			TargetOrRequestID string `json:"target_or_request_id"`
			SQL               string `json:"sql"`
			MaxRows           int    `json:"max_rows"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return mcpErrorText("invalid arguments JSON for timedgate_query_postgres")
		}
		if err := validateReadOnlySQL(args.SQL); err != nil {
			return mcpErrorText(fmt.Sprintf("read-only SQL guardrail blocked query: %v", err))
		}
		maxRows := args.MaxRows
		if maxRows <= 0 {
			maxRows = defaultMCPPostgresRows
		}
		if maxRows > maxMCPPostgresRows {
			maxRows = maxMCPPostgresRows
		}
		resolved, err := resolveActiveApprovedRequest(s.cfg, args.TargetOrRequestID, "postgres")
		if err != nil {
			return mcpErrorText(fmt.Sprintf("resolve approved PostgreSQL grant: %v", err))
		}
		qCtx, cancel := context.WithTimeout(ctx, mcpDiagnosticTimeout+10*time.Second)
		defer cancel()
		out, err := s.queryPostgresFn(qCtx, s.cfg, resolved, s.hostKeyFP, strings.TrimSpace(args.SQL), maxRows)
		if err != nil {
			return mcpErrorText(fmt.Sprintf("PostgreSQL E2EE query failed: %v", err))
		}
		return mcpSuccessJSON(out)

	case "timedgate_exec_ssh_diagnostic":
		var args struct {
			TargetOrRequestID string `json:"target_or_request_id"`
			Command           string `json:"command"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return mcpErrorText("invalid arguments JSON for timedgate_exec_ssh_diagnostic")
		}
		if err := validateReadOnlySSHDiagnostic(args.Command); err != nil {
			return mcpErrorText(fmt.Sprintf("SSH AST diagnostic guardrail blocked command: %v", err))
		}
		resolved, err := resolveActiveApprovedRequest(s.cfg, args.TargetOrRequestID, "ssh")
		if err != nil {
			return mcpErrorText(fmt.Sprintf("resolve approved SSH grant: %v", err))
		}
		dCtx, cancel := context.WithTimeout(ctx, mcpDiagnosticTimeout+10*time.Second)
		defer cancel()
		out, err := s.execSSHDiagFn(dCtx, s.cfg, resolved, s.hostKeyFP, strings.TrimSpace(args.Command))
		if err != nil {
			return mcpErrorText(fmt.Sprintf("SSH diagnostic execution failed: %v", err))
		}
		return mcpSuccessJSON(out)

	default:
		return mcpErrorText(fmt.Sprintf("unknown TimedGate MCP tool %q", name))
	}
}

// ---------------------------------------------------------------------------
// In-Memory E2EE PostgreSQL Execution (Zero Local TCP Ports, Strict Read-Only)
// ---------------------------------------------------------------------------

type pipeAddr string

func (a pipeAddr) Network() string { return "timedgate-e2ee" }
func (a pipeAddr) String() string  { return string(a) }

type rwcNetConn struct {
	rwc io.ReadWriteCloser
}

func (c *rwcNetConn) Read(p []byte) (int, error)  { return c.rwc.Read(p) }
func (c *rwcNetConn) Write(p []byte) (int, error) { return c.rwc.Write(p) }
func (c *rwcNetConn) Close() error                { return c.rwc.Close() }
func (c *rwcNetConn) LocalAddr() net.Addr         { return pipeAddr("tg-mcp-client") }
func (c *rwcNetConn) RemoteAddr() net.Addr        { return pipeAddr("tg-vpc-connector-e2ee") }
func (c *rwcNetConn) SetDeadline(t time.Time) error {
	if d, ok := c.rwc.(interface{ SetDeadline(time.Time) error }); ok {
		return d.SetDeadline(t)
	}
	return nil
}
func (c *rwcNetConn) SetReadDeadline(t time.Time) error {
	if d, ok := c.rwc.(interface{ SetReadDeadline(time.Time) error }); ok {
		return d.SetReadDeadline(t)
	}
	return nil
}
func (c *rwcNetConn) SetWriteDeadline(t time.Time) error {
	if d, ok := c.rwc.(interface{ SetWriteDeadline(time.Time) error }); ok {
		return d.SetWriteDeadline(t)
	}
	return nil
}

func executeMCPPostgresQuery(ctx context.Context, cfg cliConfig, resolved requestSummary, hostKeyFP, sqlText string, maxRows int) (*mcpPostgresQueryResult, error) {
	encStream, lb, err := openE2EEDBStream(cfg, resolved.ID, resolved.TargetID, hostKeyFP, os.Stderr)
	if err != nil {
		return nil, err
	}
	defer encStream.Close()

	pgCfg, err := pgx.ParseConfig("postgres://timedgate@127.0.0.1:5432/timedgate?sslmode=disable")
	if err != nil {
		return nil, err
	}
	pgCfg.ConnectTimeout = mcpDiagnosticTimeout
	pgCfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	var dialOnce sync.Once
	dialed := false
	pgCfg.DialFunc = func(_ context.Context, _, _ string) (net.Conn, error) {
		var c net.Conn
		dialOnce.Do(func() {
			dialed = true
			c = &rwcNetConn{rwc: encStream}
		})
		if c == nil {
			return nil, errors.New("single-query E2EE stream already consumed")
		}
		return c, nil
	}

	conn, err := pgx.ConnectConfig(ctx, pgCfg)
	if err != nil {
		if !dialed {
			_ = encStream.Close()
		}
		return nil, err
	}
	defer conn.Close(ctx)

	tx, err := conn.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, fmt.Errorf("begin read-only transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Use integer milliseconds so pgproxy's strict numeric timeout allowlist accepts it unambiguously.
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout = 15000"); err != nil {
		return nil, fmt.Errorf("set 15s statement_timeout: %w", err)
	}

	rows, err := tx.Query(ctx, sqlText)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	fdescs := rows.FieldDescriptions()
	cols := make([]string, len(fdescs))
	for i, fd := range fdescs {
		cols[i] = fd.Name
	}

	outRows := make([]map[string]any, 0)
	redactedTotal := 0
	approxBytes := 0
	truncated := false

	for rows.Next() {
		if len(outRows) >= maxRows || approxBytes >= maxMCPOutputBytes {
			truncated = true
			break
		}
		vals, verr := rows.Values()
		if verr != nil {
			return nil, verr
		}
		rowMap := make(map[string]any, len(cols))
		for i, col := range cols {
			var rawVal any
			if i < len(vals) {
				rawVal = vals[i]
			}
			cleanVal, redCnt := scrubMCPValue(col, rawVal)
			redactedTotal += redCnt
			rowMap[col] = cleanVal
		}
		if rb, merr := json.Marshal(rowMap); merr == nil {
			if approxBytes+len(rb) > maxMCPOutputBytes && len(outRows) > 0 {
				truncated = true
				break
			}
			approxBytes += len(rb)
		}
		outRows = append(outRows, rowMap)
	}
	if truncated {
		// Single-query E2EE stream: close immediately on row/byte cap so pgx does not block draining millions of unread rows!
		_ = encStream.Close()
	} else if err := rows.Err(); err != nil {
		return nil, err
	}

	targetName := resolved.TargetName
	jti := ""
	if lb != nil {
		if targetName == "" {
			targetName = lb.TargetName
		}
		jti = lb.JTI
	}
	return &mcpPostgresQueryResult{
		TargetName:     targetName,
		RequestID:      resolved.ID,
		GrantJTI:       jti,
		Encryption:     "X25519+ChaCha20-Poly1305_E2EE_BlindRelay",
		ReadOnlyTx:     true,
		Columns:        cols,
		Rows:           outRows,
		RowCount:       len(outRows),
		Truncated:      truncated,
		RedactedValues: redactedTotal,
	}, nil
}

// ---------------------------------------------------------------------------
// Bounded Read-Only SSH Diagnostic Execution (No PTY, 15s Timeout, 64 KiB Cap)
// ---------------------------------------------------------------------------

type boundedCaptureBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *boundedCaptureBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	origLen := len(p)
	rem := b.limit - b.buf.Len()
	if rem <= 0 {
		b.truncated = true
		return origLen, nil
	}
	if len(p) > rem {
		p = p[:rem]
		b.truncated = true
	}
	_, _ = b.buf.Write(p)
	return origLen, nil
}

func (b *boundedCaptureBuffer) StringAndTruncated() (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String(), b.truncated
}

func executeMCPSSHDiagnostic(ctx context.Context, cfg cliConfig, resolved requestSummary, hostKeyFP, command string) (*mcpSSHDiagnosticResult, error) {
	conn, lb, err := openRawRelayStream(cfg, resolved.ID, "cli_ssh")
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	pinnedFP := strings.TrimSpace(hostKeyFP)
	if pinnedFP == "" {
		pinnedFP = strings.TrimSpace(os.Getenv("TG_SSH_HOST_KEY_FINGERPRINT"))
	}
	_, signedPoolID, signedTargetID, ctxErr := extractE2EEContextStrict(lb)
	if ctxErr != nil {
		return nil, fmt.Errorf("SSH host key context validation failed: %w", ctxErr)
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
	// Notice output MUST go strictly to os.Stderr so TOFU messages never corrupt MCP JSON-RPC stdout!
	hkCallback, err := buildSSHHostKeyCallback(hostPoolID, targetKey, pinnedFP, os.Stderr)
	if err != nil {
		return nil, err
	}

	sshCfg := &ssh.ClientConfig{
		User:            "timedgate",
		HostKeyCallback: hkCallback,
		Timeout:         mcpDiagnosticTimeout,
	}
	_ = conn.SetDeadline(time.Now().Add(mcpDiagnosticTimeout))
	c, chans, reqs, err := ssh.NewClientConn(conn, lb.TargetName, sshCfg)
	if err != nil {
		return nil, fmt.Errorf("SSH handshake failed: %w", err)
	}
	_ = conn.SetDeadline(time.Now().Add(mcpDiagnosticTimeout + 2*time.Second))
	client := ssh.NewClient(c, chans, reqs)
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("open SSH session: %w", err)
	}
	defer sess.Close()

	stdoutBuf := &boundedCaptureBuffer{limit: maxMCPOutputBytes}
	stderrBuf := &boundedCaptureBuffer{limit: maxMCPOutputBytes / 2}
	sess.Stdout = stdoutBuf
	sess.Stderr = stderrBuf

	done := make(chan error, 1)
	go func() {
		done <- sess.Run(command)
	}()

	var runErr error
	timer := time.NewTimer(mcpDiagnosticTimeout)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		_ = conn.Close()
		<-done
		return nil, ctx.Err()
	case <-timer.C:
		_ = conn.Close()
		<-done
		return nil, fmt.Errorf("SSH diagnostic command timed out after %s", mcpDiagnosticTimeout)
	case runErr = <-done:
	}

	exitCode := 0
	if runErr != nil {
		var exitErr *ssh.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitStatus()
		} else {
			return nil, runErr
		}
	}

	rawOut, outTrunc := stdoutBuf.StringAndTruncated()
	rawErr, errTrunc := stderrBuf.StringAndTruncated()
	cleanOut := scrubMCPText(rawOut)
	cleanErr := scrubMCPText(rawErr)
	scrubbed := cleanOut != rawOut || cleanErr != rawErr

	targetName := resolved.TargetName
	if targetName == "" && lb != nil {
		targetName = lb.TargetName
	}
	jti := ""
	if lb != nil {
		jti = lb.JTI
	}
	return &mcpSSHDiagnosticResult{
		TargetName:     targetName,
		RequestID:      resolved.ID,
		GrantJTI:       jti,
		Command:        command,
		ExitCode:       exitCode,
		Stdout:         cleanOut,
		Stderr:         cleanErr,
		Truncated:      outTrunc || errTrunc,
		ScrubbedSecret: scrubbed,
	}, nil
}
