package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/timedgate/timedgate/pkg/rewind"
)

func TestValidateGuardedMCPMutationSQL(t *testing.T) {
	valid := []string{
		"UPDATE orders SET status = 'refunded' WHERE id = 42",
		"DELETE FROM billing.invoices WHERE id IN (1, 2, 3);",
		"INSERT INTO orders (id, status) VALUES (99, 'pending')",
	}
	for _, q := range valid {
		if err := validateGuardedMCPMutationSQL(q, "eyJhbGciOiJFZERTQSJ9"); err != nil {
			t.Fatalf("expected valid Guarded DML %q, got: %v", q, err)
		}
	}

	invalid := []struct {
		name  string
		sql   string
		token string
	}{
		{"UPDATE without WHERE", "UPDATE orders SET status = 'wiped'", ""},
		{"DELETE without WHERE", "DELETE FROM orders", ""},
		{"DROP TABLE", "DROP TABLE orders", ""},
		{"TRUNCATE", "TRUNCATE orders", ""},
		{"Multi-statement smuggle", "UPDATE orders SET status = 'ok' WHERE id = 1; DROP TABLE orders", ""},
		{"SQL injection via approval_token", "UPDATE orders SET status = 'ok' WHERE id = 1", "bad*/; DROP TABLE orders; /*"},
	}
	for _, tc := range invalid {
		if err := validateGuardedMCPMutationSQL(tc.sql, tc.token); err == nil {
			t.Errorf("[%s] expected Guarded DML validation failure for %q", tc.name, tc.sql)
		}
	}
}

func TestMCPTools_MutateAndRewindWithPIIScrubbedConflictDiff(t *testing.T) {
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"requests":[{"id":"11111111-2222-3333-4444-555555555555","target_id":"tgt_1","target_name":"prod-aurora-pg","protocol":"postgres","status":"approved","launch_ready":true}]}`))
	}))
	defer apiSrv.Close()

	cfg := cliConfig{
		APIURL:      apiSrv.URL,
		RelayWSSURL: "ws://127.0.0.1:19999",
		Token:       "tg_agt_testtoken12345",
	}
	srv := newMCPServer(cfg, "", nil)

	// Verify tools/list exposes all 6 tools
	catalog := mcpToolsCatalog()
	if len(catalog) != 6 {
		t.Fatalf("expected 6 MCP tools, got %d", len(catalog))
	}

	// Mock mutatePostgresFn returning a committed mutation with rewind_id
	srv.mutatePostgresFn = func(_ context.Context, _ cliConfig, req requestSummary, _, sqlText string, dryRun bool, _ string) (*mcpPostgresMutateResult, error) {
		return &mcpPostgresMutateResult{
			TargetName:   req.TargetName,
			RequestID:    req.ID,
			GrantJTI:     "jti_rw_99",
			Encryption:   "X25519+ChaCha20-Poly1305_E2EE_BlindRelay",
			Status:       "committed",
			CommandTag:   "UPDATE 3",
			RowsAffected: 3,
			RewindID:     "rw_1800000_cafe",
			BundleSHA256: strings.Repeat("a", 64),
		}, nil
	}

	// Mock rewindPostgresFn returning a 3-way ConflictDiff containing raw customer email & SSN to prove PII scrubbing!
	srv.rewindPostgresFn = func(_ context.Context, _ cliConfig, _ requestSummary, _, rewindID string, dryRun, _ bool) (*rewind.ApplyResult, error) {
		return &rewind.ApplyResult{
			RewindID:             rewindID,
			DryRun:               dryRun,
			RolledBackOnConflict: true,
			Conflicts: []rewind.ConflictDiff{
				{
					StepSeq:            1,
					Op:                 "UPDATE",
					Table:              "public.customers",
					PK:                 map[string]any{"id": 42},
					BeforeAgent:        json.RawMessage(`{"id":42,"email":"ceo@customer.com","status":"active"}`),
					AfterAgent:         json.RawMessage(`{"id":42,"email":"ceo@customer.com","status":"paused"}`),
					CurrentLive:        json.RawMessage(`{"id":42,"email":"ceo@customer.com","status":"upgraded","ssn":"123-45-6789"}`),
					ConflictingColumns: []string{"status"},
					Reason:             "Row modified concurrently.",
				},
			},
		}, nil
	}

	mutRes := srv.handleToolCall(context.Background(), "timedgate_mutate_postgres", json.RawMessage(`{"target_or_request_id":"prod-aurora-pg","sql":"UPDATE customers SET status = 'paused' WHERE id IN (41,42,43)"}`))
	if mutRes.IsError || !strings.Contains(mutRes.Content[0].Text, "rw_1800000_cafe") {
		t.Fatalf("expected committed rewind_id in MCP tool output, got: %+v", mutRes)
	}

	rwRes := srv.handleToolCall(context.Background(), "timedgate_rewind_postgres", json.RawMessage(`{"target_or_request_id":"prod-aurora-pg","rewind_id":"rw_1800000_cafe"}`))
	if rwRes.IsError {
		t.Fatalf("unexpected MCP rewind error: %+v", rwRes)
	}
	outText := rwRes.Content[0].Text
	if strings.Contains(outText, "ceo@customer.com") || strings.Contains(outText, "123-45-6789") {
		t.Fatalf("PII LEAK in Rewind ConflictDiff output: %s", outText)
	}
	if !strings.Contains(outText, "REDACTED") {
		t.Fatalf("expected REDACTED markers in ConflictDiff output, got: %s", outText)
	}
}
