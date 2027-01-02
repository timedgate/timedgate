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
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"golang.org/x/crypto/ssh"

	"github.com/timedgate/timedgate/pkg/grant"
	"github.com/timedgate/timedgate/pkg/rewind"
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

type mcpPostgresMutateResult struct {
	TargetName       string           `json:"target_name"`
	RequestID        string           `json:"request_id"`
	GrantJTI         string           `json:"grant_jti"`
	Encryption       string           `json:"encryption"`
	Status           string           `json:"status"` // "committed" | "dry_run_rolled_back" | "approval_hold"
	CommandTag       string           `json:"command_tag,omitempty"`
	RowsAffected     int64            `json:"rows_affected"`
	RewindID         string           `json:"rewind_id,omitempty"`
	BundleSHA256     string           `json:"bundle_sha256,omitempty"`
	ApprovalHold     map[string]any   `json:"approval_hold,omitempty"`
	ReturningColumns []string         `json:"returning_columns,omitempty"`
	ReturningRows    []map[string]any `json:"returning_rows,omitempty"`
	RedactedValues   int              `json:"redacted_values,omitempty"`
}

type mcpServer struct {
	cfg              cliConfig
	hostKeyFP        string
	errOut           io.Writer
	writeMu          sync.Mutex
	queryPostgresFn  func(ctx context.Context, cfg cliConfig, reqSummary requestSummary, hostKeyFP, sqlText string, maxRows int) (*mcpPostgresQueryResult, error)
	mutatePostgresFn func(ctx context.Context, cfg cliConfig, reqSummary requestSummary, hostKeyFP, sqlText string, dryRun bool, approvalToken string) (*mcpPostgresMutateResult, error)
	rewindPostgresFn func(ctx context.Context, cfg cliConfig, reqSummary requestSummary, hostKeyFP, rewindID string, dryRun, skipConflicts bool) (*rewind.ApplyResult, error)
	execSSHDiagFn    func(ctx context.Context, cfg cliConfig, reqSummary requestSummary, hostKeyFP, command string) (*mcpSSHDiagnosticResult, error)
}

func newMCPServer(cfg cliConfig, hostKeyFP string, errOut io.Writer) *mcpServer {
	if errOut == nil {
		errOut = io.Discard
	}
	return &mcpServer{
		cfg:              cfg,
		hostKeyFP:        hostKeyFP,
		errOut:           errOut,
		queryPostgresFn:  executeMCPPostgresQuery,
		mutatePostgresFn: executeMCPPostgresMutate,
		rewindPostgresFn: executeMCPPostgresRewind,
		execSSHDiagFn:    executeMCPSSHDiagnostic,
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
  env -u TG_TOKEN -u TG_API_KEY TG_CONFIG_FILE="$HOME/.config/timedgate/agent.json" tg login --token-stdin < "$HOME/.config/timedgate/agent.tok"
  claude mcp add --transport stdio --scope user timedgate -- env -u TG_TOKEN -u TG_API_KEY TG_CONFIG_FILE="$HOME/.config/timedgate/agent.json" tg mcp`)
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
		{
			"name":        "timedgate_mutate_postgres",
			"description": "Execute a single-table Guarded DML statement (INSERT, UPDATE ... WHERE, or DELETE ... WHERE) on a PostgreSQL grant with db_write_policy.mode=guarded_dml. Captures pre/post-images inside a VPC savepoint, seals an immutable Rewind point on commit, and enforces blast-radius row thresholds (holding 11..500 rows for Slack/Passkey approval).",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"target_or_request_id", "sql"},
				"properties": map[string]any{
					"target_or_request_id": map[string]any{
						"type":        "string",
						"description": "Approved guarded_dml PostgreSQL request UUID or target name/UUID",
					},
					"sql": map[string]any{
						"type":        "string",
						"description": "Single-table INSERT, UPDATE ... WHERE, or DELETE ... WHERE statement (DDL, TRUNCATE, COPY, multi-statement SQL, and UPDATE/DELETE without WHERE are hard-blocked)",
					},
					"dry_run": map[string]any{
						"type":        "boolean",
						"description": "When true, runs inside a transaction and rolls back after measuring affected row count without committing",
					},
					"approval_token": map[string]any{
						"type":        "string",
						"description": "Optional base64url MutationApprovalEnvelope returned after a human approves a 11..500-row blast-radius hold",
					},
				},
			},
		},
		{
			"name":        "timedgate_rewind_postgres",
			"description": "Surgically undo a previously committed PostgreSQL mutation by rewind_id using reverse-order optimistic Compare-And-Swap (IS NOT DISTINCT FROM) in <1s without database downtime. Halts safely with a PII-scrubbed 3-way conflict diff if concurrent production writes modified any row.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"target_or_request_id", "rewind_id"},
				"properties": map[string]any{
					"target_or_request_id": map[string]any{
						"type":        "string",
						"description": "Approved PostgreSQL request UUID or target name/UUID",
					},
					"rewind_id": map[string]any{
						"type":        "string",
						"description": "Rewind point ID (e.g. rw_1800000_abcd) returned by timedgate_mutate_postgres",
					},
					"dry_run": map[string]any{
						"type":        "boolean",
						"description": "When true, previews the reverse-order CAS rewind plan without modifying rows",
					},
					"skip_conflicts": map[string]any{
						"type":        "boolean",
						"description": "When true, rewinds non-conflicting rows while leaving concurrently modified rows untouched (default false = atomic rollback on any conflict)",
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
			ID            string               `json:"id"`
			Name          string               `json:"name"`
			Environment   string               `json:"environment"`
			Protocol      string               `json:"protocol"`
			MaxTTLSec     int                  `json:"max_ttl_sec"`
			DBReadOnly    bool                 `json:"db_read_only"`
			DBWritePolicy *grant.DBWritePolicy `json:"db_write_policy,omitempty"`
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
			isAgentTok := strings.HasPrefix(s.cfg.Token, "tg_agt_")
			if isAgentTok && (ttl <= 0 || ttl > 3600) {
				ttl = 3600
			}
			effRO := t.DBReadOnly
			var effWP *grant.DBWritePolicy
			if !t.DBReadOnly && t.DBWritePolicy != nil && t.DBWritePolicy.Mode == grant.DBWriteModeGuardedDML {
				effWP = t.DBWritePolicy
			} else if isAgentTok {
				effRO = true
			}
			out = append(out, safeTarget{
				ID:            t.ID,
				Name:          t.Name,
				Environment:   t.Environment,
				Protocol:      t.Protocol,
				MaxTTLSec:     ttl,
				DBReadOnly:    effRO,
				DBWritePolicy: effWP,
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

	case "timedgate_mutate_postgres":
		var args struct {
			TargetOrRequestID string `json:"target_or_request_id"`
			SQL               string `json:"sql"`
			DryRun            bool   `json:"dry_run"`
			ApprovalToken     string `json:"approval_token"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return mcpErrorText("invalid arguments JSON for timedgate_mutate_postgres")
		}
		if err := validateGuardedMCPMutationSQL(args.SQL, args.ApprovalToken); err != nil {
			return mcpErrorText(fmt.Sprintf("Guarded DML preflight blocked statement: %v", err))
		}
		resolved, err := resolveActiveApprovedRequest(s.cfg, args.TargetOrRequestID, "postgres")
		if err != nil {
			return mcpErrorText(fmt.Sprintf("resolve approved PostgreSQL grant: %v", err))
		}
		mCtx, cancel := context.WithTimeout(ctx, mcpDiagnosticTimeout+10*time.Second)
		defer cancel()
		out, err := s.mutatePostgresFn(mCtx, s.cfg, resolved, s.hostKeyFP, strings.TrimSpace(args.SQL), args.DryRun, strings.TrimSpace(args.ApprovalToken))
		if err != nil {
			return mcpErrorText(fmt.Sprintf("PostgreSQL Guarded DML failed: %v", err))
		}
		return mcpSuccessJSON(out)

	case "timedgate_rewind_postgres":
		var args struct {
			TargetOrRequestID string `json:"target_or_request_id"`
			RewindID          string `json:"rewind_id"`
			DryRun            bool   `json:"dry_run"`
			SkipConflicts     bool   `json:"skip_conflicts"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return mcpErrorText("invalid arguments JSON for timedgate_rewind_postgres")
		}
		if strings.TrimSpace(args.RewindID) == "" {
			return mcpErrorText("rewind_id is required")
		}
		resolved, err := resolveActiveApprovedRequest(s.cfg, args.TargetOrRequestID, "postgres")
		if err != nil {
			return mcpErrorText(fmt.Sprintf("resolve approved PostgreSQL grant: %v", err))
		}
		rCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		out, err := s.rewindPostgresFn(rCtx, s.cfg, resolved, s.hostKeyFP, strings.TrimSpace(args.RewindID), args.DryRun, args.SkipConflicts)
		if err != nil {
			return mcpErrorText(fmt.Sprintf("PostgreSQL Rewind failed: %v", err))
		}
		return mcpSuccessJSON(scrubRewindApplyResultForMCP(out))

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

// ---------------------------------------------------------------------------
// v1.4 TimedGate Rewind: Scoped Guarded DML & Surgical Optimistic-CAS Rewind
// ---------------------------------------------------------------------------

func isStrictBase64URL(s string) bool {
	if len(s) == 0 || len(s) > 32768 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func normalizeMCPSQL(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", errors.New("SQL contains invalid UTF-8 bytes")
	}
	if strings.ContainsRune(raw, 0) {
		return "", errors.New("SQL contains NUL bytes")
	}
	var out strings.Builder
	sawSemi := false
	n := len(raw)
	for i := 0; i < n; {
		ch := raw[i]
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '\f' || ch == '\v' {
			out.WriteByte(' ')
			i++
			continue
		}
		if ch == '-' && i+1 < n && raw[i+1] == '-' {
			i += 2
			for i < n && raw[i] != '\n' && raw[i] != '\r' {
				i++
			}
			out.WriteByte(' ')
			continue
		}
		if ch == '/' && i+1 < n && raw[i+1] == '*' {
			depth := 1
			i += 2
			for i < n && depth > 0 {
				if raw[i] == '/' && i+1 < n && raw[i+1] == '*' {
					depth++
					i += 2
				} else if raw[i] == '*' && i+1 < n && raw[i+1] == '/' {
					depth--
					i += 2
				} else {
					i++
				}
			}
			if depth != 0 {
				return "", errors.New("unclosed /* block comment")
			}
			out.WriteByte(' ')
			continue
		}
		if sawSemi {
			return "", errors.New("only one SQL statement per call is permitted")
		}
		if ch == ';' {
			sawSemi = true
			out.WriteByte(';')
			i++
			continue
		}
		if (ch == 'u' || ch == 'U') && i+2 < n && raw[i+1] == '&' && (raw[i+2] == '\'' || raw[i+2] == '"') {
			return "", errors.New("Unicode-escaped SQL literals/identifiers (U&) are blocked")
		}
		if (ch == 'e' || ch == 'E') && i+1 < n && raw[i+1] == '\'' {
			return "", errors.New("escape string literals (E'...') are blocked; use standard SQL single quotes")
		}
		if ch == '$' {
			if i+1 >= n || raw[i+1] < '0' || raw[i+1] > '9' {
				return "", errors.New("dollar-quoted SQL blocks ($$) are blocked")
			}
			out.WriteByte('$')
			i++
			for i < n && raw[i] >= '0' && raw[i] <= '9' {
				out.WriteByte(raw[i])
				i++
			}
			continue
		}
		if ch == '\'' {
			i++
			closed := false
			for i < n {
				if raw[i] == '\'' {
					if i+1 < n && raw[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return "", errors.New("unclosed single-quoted string literal")
			}
			out.WriteString(" '' ")
			continue
		}
		if ch == '"' {
			i++
			closed := false
			var idBuf strings.Builder
			for i < n {
				if raw[i] == '"' {
					if i+1 < n && raw[i+1] == '"' {
						idBuf.WriteByte('"')
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				idBuf.WriteByte(raw[i])
				i++
			}
			if !closed {
				return "", errors.New("unclosed double-quoted identifier")
			}
			up := strings.ToUpper(strings.TrimSpace(idBuf.String()))
			if isForbiddenSQLFunction(up) {
				return "", fmt.Errorf("restricted PostgreSQL function %q is blocked", up)
			}
			out.WriteString(" " + idBuf.String() + " ")
			continue
		}
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_' || ch >= 0x80 {
			start := i
			i++
			for i < n {
				b := raw[i]
				if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '$' || b >= 0x80 {
					i++
				} else {
					break
				}
			}
			word := raw[start:i]
			if isForbiddenSQLFunction(strings.ToUpper(word)) {
				return "", fmt.Errorf("restricted PostgreSQL function %q is blocked", word)
			}
			out.WriteString(word)
			continue
		}
		out.WriteByte(ch)
		i++
	}
	return out.String(), nil
}

func validateGuardedMCPMutationSQL(rawSQL, approvalTok string) error {
	if tok := strings.TrimSpace(approvalTok); tok != "" && !isStrictBase64URL(tok) {
		return errors.New("approval_token must be a strict base64url string")
	}
	trimmed := strings.TrimSpace(rawSQL)
	if trimmed == "" {
		return errors.New("SQL statement is empty")
	}
	if len(trimmed) > 32768 {
		return errors.New("SQL statement exceeds 32 KiB MCP cap")
	}
	// Strip comments/strings using our existing MCP lexical helper to reject multi-statement ';', DDL, and missing WHERE
	norm, err := normalizeMCPSQL(trimmed)
	if err != nil {
		return err
	}
	normNoSemi := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(norm), ";"))
	if strings.Contains(normNoSemi, ";") {
		return errors.New("only one SQL statement per call is permitted")
	}
	fields := strings.Fields(normNoSemi)
	if len(fields) == 0 {
		return errors.New("SQL statement is empty")
	}
	op := strings.ToUpper(fields[0])
	if op != "INSERT" && op != "UPDATE" && op != "DELETE" {
		return fmt.Errorf("timedgate_mutate_postgres permits only single-table INSERT, UPDATE, or DELETE (got %q)", op)
	}
	upperNorm := " " + strings.ToUpper(normNoSemi) + " "
	for _, banned := range []string{" DROP ", " TRUNCATE ", " ALTER ", " CREATE ", " COPY ", " GRANT ", " REVOKE ", " CALL ", " MERGE "} {
		if strings.Contains(upperNorm, banned) {
			return fmt.Errorf("forbidden keyword%sinside Guarded DML", banned)
		}
	}
	if (op == "UPDATE" || op == "DELETE") && !strings.Contains(upperNorm, " WHERE ") {
		return fmt.Errorf("unbounded %s without an explicit WHERE clause is blocked", op)
	}
	return nil
}

func executeMCPPostgresMutate(
	ctx context.Context,
	cfg cliConfig,
	resolved requestSummary,
	hostKeyFP string,
	sqlText string,
	dryRun bool,
	approvalToken string,
) (*mcpPostgresMutateResult, error) {
	encStream, lb, err := openE2EEDBStream(cfg, resolved.ID, resolved.TargetID, hostKeyFP, os.Stderr)
	if err != nil {
		return nil, err
	}
	defer encStream.Close()

	var capturedNotice struct {
		RewindID     string `json:"rewind_id"`
		TotalRows    int    `json:"total_rows"`
		BundleSHA256 string `json:"bundle_sha256"`
	}
	var noticeMu sync.Mutex

	pgCfg, err := pgx.ParseConfig("postgres://timedgate@127.0.0.1:5432/timedgate?sslmode=disable")
	if err != nil {
		return nil, err
	}
	pgCfg.ConnectTimeout = mcpDiagnosticTimeout
	pgCfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	pgCfg.RuntimeParams["application_name"] = "TimedGate-MCP"
	pgCfg.OnNotice = func(_ *pgconn.PgConn, n *pgconn.Notice) {
		if n == nil {
			return
		}
		const prefix = "TG_REWIND_POINT: "
		if idx := strings.Index(n.Message, prefix); idx >= 0 {
			raw := n.Message[idx+len(prefix):]
			noticeMu.Lock()
			_ = json.Unmarshal([]byte(raw), &capturedNotice)
			noticeMu.Unlock()
		}
	}

	var dialOnce sync.Once
	dialed := false
	pgCfg.DialFunc = func(_ context.Context, _, _ string) (net.Conn, error) {
		var c net.Conn
		dialOnce.Do(func() {
			dialed = true
			c = &rwcNetConn{rwc: encStream}
		})
		if c == nil {
			return nil, errors.New("single-mutation E2EE stream already consumed")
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

	targetName := resolved.TargetName
	jti := ""
	if lb != nil {
		if targetName == "" {
			targetName = lb.TargetName
		}
		jti = lb.JTI
	}

	wireSQL := sqlText
	if approvalToken != "" {
		wireSQL = "/*tg_approval:" + approvalToken + "*/ " + sqlText
	}

	if dryRun {
		if _, err := conn.Exec(ctx, "BEGIN"); err != nil {
			return nil, err
		}
		defer func() { _, _ = conn.Exec(ctx, "ROLLBACK") }()
	}

	rows, qerr := conn.Query(ctx, wireSQL)
	var retCols []string
	var retRows []map[string]any
	redactedTotal := 0
	var cmdTag pgconn.CommandTag

	if qerr == nil {
		fdescs := rows.FieldDescriptions()
		for _, fd := range fdescs {
			retCols = append(retCols, fd.Name)
		}
		for rows.Next() {
			if len(retRows) >= maxMCPPostgresRows {
				break
			}
			vals, verr := rows.Values()
			if verr != nil {
				rows.Close()
				return nil, verr
			}
			rm := make(map[string]any, len(retCols))
			for i, col := range retCols {
				var v any
				if i < len(vals) {
					v = vals[i]
				}
				cleanVal, rCnt := scrubMCPValue(col, v)
				redactedTotal += rCnt
				rm[col] = cleanVal
			}
			retRows = append(retRows, rm)
		}
		rows.Close()
		qerr = rows.Err()
		cmdTag = rows.CommandTag()
	}

	if qerr != nil {
		const holdPrefix = "TG_APPROVAL_HOLD: "
		msg := qerr.Error()
		if idx := strings.Index(msg, holdPrefix); idx >= 0 {
			rawJSON := msg[idx+len(holdPrefix):]
			if endBrace := strings.LastIndexByte(rawJSON, '}'); endBrace >= 0 {
				rawJSON = rawJSON[:endBrace+1]
			}
			var holdMap map[string]any
			if jerr := json.Unmarshal([]byte(rawJSON), &holdMap); jerr == nil {
				return &mcpPostgresMutateResult{
					TargetName:   targetName,
					RequestID:    resolved.ID,
					GrantJTI:     jti,
					Encryption:   "X25519+ChaCha20-Poly1305_E2EE_BlindRelay",
					Status:       "approval_hold",
					ApprovalHold: holdMap,
				}, nil
			}
		}
		return nil, qerr
	}

	if dryRun {
		_, _ = conn.Exec(ctx, "ROLLBACK")
		return &mcpPostgresMutateResult{
			TargetName:       targetName,
			RequestID:        resolved.ID,
			GrantJTI:         jti,
			Encryption:       "X25519+ChaCha20-Poly1305_E2EE_BlindRelay",
			Status:           "dry_run_rolled_back",
			CommandTag:       cmdTag.String(),
			RowsAffected:     cmdTag.RowsAffected(),
			ReturningColumns: retCols,
			ReturningRows:    retRows,
			RedactedValues:   redactedTotal,
		}, nil
	}

	noticeMu.Lock()
	rwID := capturedNotice.RewindID
	rwSHA := capturedNotice.BundleSHA256
	noticeMu.Unlock()

	return &mcpPostgresMutateResult{
		TargetName:       targetName,
		RequestID:        resolved.ID,
		GrantJTI:         jti,
		Encryption:       "X25519+ChaCha20-Poly1305_E2EE_BlindRelay",
		Status:           "committed",
		CommandTag:       cmdTag.String(),
		RowsAffected:     cmdTag.RowsAffected(),
		RewindID:         rwID,
		BundleSHA256:     rwSHA,
		ReturningColumns: retCols,
		ReturningRows:    retRows,
		RedactedValues:   redactedTotal,
	}, nil
}

func executeMCPPostgresRewind(
	ctx context.Context,
	cfg cliConfig,
	resolved requestSummary,
	hostKeyFP string,
	rewindID string,
	dryRun bool,
	skipConflicts bool,
) (*rewind.ApplyResult, error) {
	bundle, _, err := loadVerifiedRewindBundle(cfg, rewindID, "", "")
	if err != nil {
		return nil, err
	}
	res, err := executeE2EERewind(ctx, cfg, resolved, hostKeyFP, bundle, rewind.ApplyOptions{
		DryRun:             dryRun,
		ForceSkipConflicts: skipConflicts,
	})
	if err != nil {
		return nil, err
	}
	if !dryRun && !res.RolledBackOnConflict && bundle.RewindID != "" {
		_ = apiDo(cfg, http.MethodPost, "/v1/rewind-points/"+rewindID+"/mark-applied", map[string]any{
			"applied_rows":          res.AppliedRows,
			"skipped_conflict_rows": res.SkippedConflictRows,
		}, nil)
	}
	return res, nil
}

func scrubRawRowJSONForMCP(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return json.RawMessage(`"[REDACTED_UNPARSEABLE_ROW]"`)
	}
	clean := make(map[string]any, len(m))
	for k, v := range m {
		cv, _ := scrubMCPValue(k, v)
		clean[k] = cv
	}
	out, err := json.Marshal(clean)
	if err != nil {
		return nil
	}
	return out
}

func scrubRewindApplyResultForMCP(res *rewind.ApplyResult) *rewind.ApplyResult {
	if res == nil {
		return nil
	}
	cp := *res
	if len(res.PlannedSQL) > 0 {
		cp.PlannedSQL = make([]string, len(res.PlannedSQL))
		for i, s := range res.PlannedSQL {
			cp.PlannedSQL[i] = scrubMCPText(s)
		}
	}
	if len(res.Conflicts) > 0 {
		cp.Conflicts = make([]rewind.ConflictDiff, len(res.Conflicts))
		for i, c := range res.Conflicts {
			cCopy := c
			if len(c.PK) > 0 {
				pkCopy := make(map[string]any, len(c.PK))
				for k, v := range c.PK {
					cv, _ := scrubMCPValue(k, v)
					pkCopy[k] = cv
				}
				cCopy.PK = pkCopy
			}
			cCopy.BeforeAgent = scrubRawRowJSONForMCP(c.BeforeAgent)
			cCopy.AfterAgent = scrubRawRowJSONForMCP(c.AfterAgent)
			cCopy.CurrentLive = scrubRawRowJSONForMCP(c.CurrentLive)
			cp.Conflicts[i] = cCopy
		}
	}
	return &cp
}
