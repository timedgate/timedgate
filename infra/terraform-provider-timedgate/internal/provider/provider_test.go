package provider

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

func mustNullDynamicValue(t *testing.T, schema *tfprotov6.Schema) *tfprotov6.DynamicValue {
	t.Helper()
	objType := schema.Block.ValueType()
	dv, err := tfprotov6.NewDynamicValue(objType, tftypes.NewValue(objType, nil))
	if err != nil {
		t.Fatalf("NewDynamicValue(null): %v", err)
	}
	return &dv
}

func mustDynamicValue(t *testing.T, schema *tfprotov6.Schema, val map[string]tftypes.Value) *tfprotov6.DynamicValue {
	t.Helper()
	objType := schema.Block.ValueType().(tftypes.Object)
	full := make(map[string]tftypes.Value, len(objType.AttributeTypes))
	for k, at := range objType.AttributeTypes {
		if v, ok := val[k]; ok {
			full[k] = v
		} else {
			full[k] = tftypes.NewValue(at, nil)
		}
	}
	dv, err := tfprotov6.NewDynamicValue(objType, tftypes.NewValue(objType, full))
	if err != nil {
		t.Fatalf("NewDynamicValue: %v", err)
	}
	return &dv
}

func unmarshalStateMap(t *testing.T, schema *tfprotov6.Schema, dv *tfprotov6.DynamicValue) map[string]tftypes.Value {
	t.Helper()
	v, err := dv.Unmarshal(schema.Block.ValueType())
	if err != nil {
		t.Fatalf("Unmarshal state: %v", err)
	}
	var m map[string]tftypes.Value
	if err := v.As(&m); err != nil {
		t.Fatalf("As map: %v", err)
	}
	return m
}

func assertNoProtoDiags(t *testing.T, step string, diags []*tfprotov6.Diagnostic) {
	t.Helper()
	for _, d := range diags {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			t.Fatalf("%s diagnostic error: %s — %s", step, d.Summary, d.Detail)
		}
	}
}

func assertHasProtoError(t *testing.T, step string, diags []*tfprotov6.Diagnostic) {
	t.Helper()
	for _, d := range diags {
		if d.Severity == tfprotov6.DiagnosticSeverityError {
			return
		}
	}
	t.Fatalf("%s expected at least one error diagnostic, got none", step)
}

func TestTerraformPluginFrameworkFullCRUDImportAnd429Retry(t *testing.T) {
	var (
		mu            sync.Mutex
		pools         = map[string]map[string]any{}
		targets       = map[string]map[string]any{}
		vendors       = map[string]map[string]any{}
		policies      = map[string]map[string]any{}
		patchCalls    int
		deleteCalls   int
		throttledOnce atomic.Bool
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tg_live_tf_test_key" {
			http.Error(w, `{"code":"UNAUTHORIZED","message":"bad key"}`, http.StatusUnauthorized)
			return
		}
		if r.Header.Get("User-Agent") != defaultUserAgent {
			http.Error(w, `{"code":"BAD_UA","message":"missing user-agent"}`, http.StatusBadRequest)
			return
		}
		// Inject a single HTTP 429 with Retry-After=1 to verify APIClient automatic backoff!
		if !throttledOnce.Swap(true) {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"code":"RATE_LIMITED","message":"slow down"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()

		switch {
		// Connector Pools
		case r.Method == http.MethodPost && r.URL.Path == "/v1/connector-pools":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			body["id"] = "pool-uuid-1"
			pools["pool-uuid-1"] = body
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "pool-uuid-1"})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/connector-pools/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/connector-pools/")
			p, ok := pools[id]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(p)
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/v1/connector-pools/"):
			patchCalls++
			id := strings.TrimPrefix(r.URL.Path, "/v1/connector-pools/")
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			for k, v := range body {
				pools[id][k] = v
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "updated": true})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/connector-pools/"):
			deleteCalls++
			id := strings.TrimPrefix(r.URL.Path, "/v1/connector-pools/")
			if _, ok := pools[id]; !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			delete(pools, id)
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted": true})

		// Vendor Groups
		case r.Method == http.MethodPost && r.URL.Path == "/v1/vendors":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			body["id"] = "vendor-uuid-1"
			vendors["vendor-uuid-1"] = body
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "vendor-uuid-1"})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/vendors/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/vendors/")
			v, ok := vendors[id]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(v)
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/v1/vendors/"):
			patchCalls++
			id := strings.TrimPrefix(r.URL.Path, "/v1/vendors/")
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			for k, v := range body {
				vendors[id][k] = v
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"updated": true})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/vendors/"):
			deleteCalls++
			id := strings.TrimPrefix(r.URL.Path, "/v1/vendors/")
			delete(vendors, id)
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted": true})

		// Access Policies
		case r.Method == http.MethodPost && r.URL.Path == "/v1/policies":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			body["id"] = "policy-uuid-1"
			policies["policy-uuid-1"] = body
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "policy-uuid-1"})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/policies/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/policies/")
			p, ok := policies[id]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(p)
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/v1/policies/"):
			patchCalls++
			id := strings.TrimPrefix(r.URL.Path, "/v1/policies/")
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			for k, v := range body {
				policies[id][k] = v
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"updated": true})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/policies/"):
			deleteCalls++
			id := strings.TrimPrefix(r.URL.Path, "/v1/policies/")
			delete(policies, id)
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted": true})

		// Targets
		case r.Method == http.MethodPost && r.URL.Path == "/v1/targets":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			body["id"] = "target-uuid-1"
			targets["target-uuid-1"] = body
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "target-uuid-1"})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/targets/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/targets/")
			tg, ok := targets[id]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(tg)
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/v1/targets/"):
			patchCalls++
			id := strings.TrimPrefix(r.URL.Path, "/v1/targets/")
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			for k, v := range body {
				targets[id][k] = v
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"updated": true})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/targets/"):
			deleteCalls++
			id := strings.TrimPrefix(r.URL.Path, "/v1/targets/")
			delete(targets, id)
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted": true})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	pSrv, err := providerserver.NewProtocol6WithError(New("1.3.0")())()
	if err != nil {
		t.Fatalf("NewProtocol6WithError: %v", err)
	}
	schemaResp, err := pSrv.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatal(err)
	}
	assertNoProtoDiags(t, "GetProviderSchema", schemaResp.Diagnostics)

	cfgDV := mustDynamicValue(t, schemaResp.Provider, map[string]tftypes.Value{
		"api_url": tftypes.NewValue(tftypes.String, srv.URL),
		"api_key": tftypes.NewValue(tftypes.String, "tg_live_tf_test_key"),
	})
	cfgResp, err := pSrv.ConfigureProvider(ctx, &tfprotov6.ConfigureProviderRequest{Config: cfgDV})
	if err != nil {
		t.Fatal(err)
	}
	assertNoProtoDiags(t, "ConfigureProvider", cfgResp.Diagnostics)

	// 1. ConnectorPool: Create (surviving HTTP 429 retry!) -> Update -> ImportResourceState -> Read -> Delete (twice for 404 idempotency!)
	poolSchema := schemaResp.ResourceSchemas["timedgate_connector_pool"]
	nullPool := mustNullDynamicValue(t, poolSchema)
	createPoolPlan := mustDynamicValue(t, poolSchema, map[string]tftypes.Value{
		"id":                  tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"name":                tftypes.NewValue(tftypes.String, "aws-prod-east"),
		"preferred_relay":     tftypes.NewValue(tftypes.String, "us-east-1"),
		"vault_provider":      tftypes.NewValue(tftypes.String, "aws_secrets_manager"),
		"vault_secret_prefix": tftypes.NewValue(tftypes.String, "timedgate/"),
		"local_max_ttl_sec":   tftypes.NewValue(tftypes.Number, 14400),
		"allowed_cidrs":       tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "10.0.0.0/8")}),
	})
	applyPool, err := pSrv.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName:     "timedgate_connector_pool",
		PriorState:   nullPool,
		PlannedState: createPoolPlan,
	})
	if err != nil {
		t.Fatal(err)
	}
	assertNoProtoDiags(t, "CreatePool", applyPool.Diagnostics)

	// Update pool allowed_cidrs -> must execute real PATCH!
	updPoolPlan := mustDynamicValue(t, poolSchema, map[string]tftypes.Value{
		"id":                  tftypes.NewValue(tftypes.String, "pool-uuid-1"),
		"name":                tftypes.NewValue(tftypes.String, "aws-prod-east"),
		"preferred_relay":     tftypes.NewValue(tftypes.String, "us-east-1"),
		"vault_provider":      tftypes.NewValue(tftypes.String, "hashicorp_vault"),
		"vault_secret_prefix": tftypes.NewValue(tftypes.String, "timedgate/prod/"),
		"local_max_ttl_sec":   tftypes.NewValue(tftypes.Number, 7200),
		"allowed_cidrs":       tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "10.20.0.0/16")}),
	})
	updPoolResp, err := pSrv.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName:     "timedgate_connector_pool",
		PriorState:   applyPool.NewState,
		PlannedState: updPoolPlan,
	})
	if err != nil {
		t.Fatal(err)
	}
	assertNoProtoDiags(t, "UpdatePool", updPoolResp.Diagnostics)

	// ImportState + Read verification
	impResp, err := pSrv.ImportResourceState(ctx, &tfprotov6.ImportResourceStateRequest{
		TypeName: "timedgate_connector_pool",
		ID:       "pool-uuid-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	assertNoProtoDiags(t, "ImportPool", impResp.Diagnostics)
	readPoolResp, err := pSrv.ReadResource(ctx, &tfprotov6.ReadResourceRequest{
		TypeName:     "timedgate_connector_pool",
		CurrentState: impResp.ImportedResources[0].State,
	})
	if err != nil {
		t.Fatal(err)
	}
	assertNoProtoDiags(t, "ReadPool", readPoolResp.Diagnostics)
	poolStateMap := unmarshalStateMap(t, poolSchema, readPoolResp.NewState)
	var gotVP string
	_ = poolStateMap["vault_provider"].As(&gotVP)
	if gotVP != "hashicorp_vault" {
		t.Fatalf("expected updated vault_provider=hashicorp_vault in state, got %q", gotVP)
	}

	// 2. AccessPolicy: Create with required_approvals=1 -> Update to required_approvals=2 (verifying P0-1 fix!)
	polSchema := schemaResp.ResourceSchemas["timedgate_access_policy"]
	nullPol := mustNullDynamicValue(t, polSchema)
	createPol, err := pSrv.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName:   "timedgate_access_policy",
		PriorState: nullPol,
		PlannedState: mustDynamicValue(t, polSchema, map[string]tftypes.Value{
			"id":                   tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
			"name":                 tftypes.NewValue(tftypes.String, "prod-quorum"),
			"vendor_group_id":      tftypes.NewValue(tftypes.String, "vendor-uuid-1"),
			"target_env_filter":    tftypes.NewValue(tftypes.String, "production"),
			"approver_group_name":  tftypes.NewValue(tftypes.String, "Security Admins"),
			"ticket_required":      tftypes.NewValue(tftypes.Bool, true),
			"auto_approve_nonprod": tftypes.NewValue(tftypes.Bool, false),
			"max_duration_sec":     tftypes.NewValue(tftypes.Number, 3600),
			"clipboard_policy":     tftypes.NewValue(tftypes.String, "disabled"),
			"required_approvals":   tftypes.NewValue(tftypes.Number, 1),
			"pagerduty_breakglass": tftypes.NewValue(tftypes.Bool, false),
			"verify_ticket_api":    tftypes.NewValue(tftypes.Bool, false),
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	assertNoProtoDiags(t, "CreatePolicy", createPol.Diagnostics)

	updPol, err := pSrv.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName:   "timedgate_access_policy",
		PriorState: createPol.NewState,
		PlannedState: mustDynamicValue(t, polSchema, map[string]tftypes.Value{
			"id":                   tftypes.NewValue(tftypes.String, "policy-uuid-1"),
			"name":                 tftypes.NewValue(tftypes.String, "prod-quorum"),
			"vendor_group_id":      tftypes.NewValue(tftypes.String, "vendor-uuid-1"),
			"target_env_filter":    tftypes.NewValue(tftypes.String, "production"),
			"approver_group_name":  tftypes.NewValue(tftypes.String, "CISO Quorum"),
			"ticket_required":      tftypes.NewValue(tftypes.Bool, true),
			"auto_approve_nonprod": tftypes.NewValue(tftypes.Bool, false),
			"max_duration_sec":     tftypes.NewValue(tftypes.Number, 3600),
			"clipboard_policy":     tftypes.NewValue(tftypes.String, "disabled"),
			"required_approvals":   tftypes.NewValue(tftypes.Number, 2),
			"pagerduty_breakglass": tftypes.NewValue(tftypes.Bool, false),
			"verify_ticket_api":    tftypes.NewValue(tftypes.Bool, true),
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	assertNoProtoDiags(t, "UpdatePolicy", updPol.Diagnostics)
	mu.Lock()
	gotQuorum := policies["policy-uuid-1"]["required_approvals"]
	mu.Unlock()
	if gotQuorum != float64(2) {
		t.Fatalf("P0-1 regression: AccessPolicy Update did not persist required_approvals=2 on API (got %v)", gotQuorum)
	}

	// 3. Delete pool twice (second returns 404 -> must succeed idempotently!)
	del1, err := pSrv.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName:     "timedgate_connector_pool",
		PriorState:   updPoolResp.NewState,
		PlannedState: nullPool,
	})
	if err != nil {
		t.Fatal(err)
	}
	assertNoProtoDiags(t, "DeletePool1", del1.Diagnostics)

	del2, err := pSrv.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName:     "timedgate_connector_pool",
		PriorState:   updPoolResp.NewState,
		PlannedState: nullPool,
	})
	if err != nil {
		t.Fatal(err)
	}
	assertNoProtoDiags(t, "DeletePoolIdempotent404", del2.Diagnostics)

	mu.Lock()
	pc, dc := patchCalls, deleteCalls
	mu.Unlock()
	if pc < 2 || dc < 2 {
		t.Fatalf("expected >=2 PATCH and >=2 DELETE calls, got patch=%d delete=%d", pc, dc)
	}
}

// P0-7: ValidateAPIURL and TLS 1.2+ transport security
func TestValidateAPIURLAndTLSMinVersion(t *testing.T) {
	validCases := []struct {
		in   string
		want string
	}{
		{"", "https://api.timedgate.com"},
		{"https://api.timedgate.com/", "https://api.timedgate.com"},
		{"https://api.staging.timedgate.com:8443", "https://api.staging.timedgate.com:8443"},
		{"http://127.0.0.1:8081/", "http://127.0.0.1:8081"},
		{"http://[::1]:8081", "http://[::1]:8081"},
		{"http://localhost:8081", "http://localhost:8081"},
	}
	for _, tc := range validCases {
		got, err := ValidateAPIURL(tc.in)
		if err != nil {
			t.Errorf("ValidateAPIURL(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Errorf("ValidateAPIURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	invalidCases := []string{
		"http://api.timedgate.com",
		"http://10.0.0.5:8081",
		"http://127.0.0.1.evil.com",
		"ftp://api.timedgate.com",
		"https://user:pass@api.timedgate.com",
		"https://api.timedgate.com?debug=1",
		"https://api.timedgate.com#frag",
		"not-a-url",
	}
	for _, raw := range invalidCases {
		if got, err := ValidateAPIURL(raw); err == nil {
			t.Errorf("ValidateAPIURL(%q) succeeded with %q, expected error", raw, got)
		}
	}

	cli, err := NewAPIClient("https://api.timedgate.com", "tg_live_test")
	if err != nil {
		t.Fatalf("NewAPIClient valid https failed: %v", err)
	}
	tr, ok := cli.HTTPClient.Transport.(*http.Transport)
	if !ok || tr == nil || tr.TLSClientConfig == nil {
		t.Fatalf("expected explicit *http.Transport with non-nil TLSClientConfig")
	}
	if tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("expected TLS MinVersion=%#x (TLS 1.2), got %#x", tls.VersionTLS12, tr.TLSClientConfig.MinVersion)
	}
}

// P0-7: Provider Configure fails closed on non-loopback http:// api_url
func TestConfigureProviderRejectsCleartextRemoteURL(t *testing.T) {
	ctx := context.Background()
	pSrv, err := providerserver.NewProtocol6WithError(New("1.3.0")())()
	if err != nil {
		t.Fatalf("NewProtocol6WithError: %v", err)
	}
	schemaResp, err := pSrv.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatal(err)
	}
	cfgDV := mustDynamicValue(t, schemaResp.Provider, map[string]tftypes.Value{
		"api_url": tftypes.NewValue(tftypes.String, "http://api.timedgate.com"),
		"api_key": tftypes.NewValue(tftypes.String, "tg_live_test"),
	})
	cfgResp, err := pSrv.ConfigureProvider(ctx, &tfprotov6.ConfigureProviderRequest{Config: cfgDV})
	if err != nil {
		t.Fatal(err)
	}
	assertHasProtoError(t, "ConfigureProvider cleartext remote", cfgResp.Diagnostics)
}

// P1-10: POST 503 must NOT retry without Idempotency-Key; GET 503 & POST+Idempotency-Key DO retry; error body truncated to 512 bytes
func TestClientRetrySemanticsAndTruncation(t *testing.T) {
	var postHits atomic.Int32
	var postIdemHits atomic.Int32
	var getHits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/no-idem":
			postHits.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(strings.Repeat("X", 2048)))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/with-idem":
			if postIdemHits.Add(1) == 1 {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`temporary`))
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"ok-idem"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/idempotent-get":
			if getHits.Add(1) == 1 {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`temporary`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"id":"ok-get"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cli, err := NewAPIClient(srv.URL, "tg_live_test")
	if err != nil {
		t.Fatalf("NewAPIClient: %v", err)
	}
	cli.MaxRetries = 3

	// 1. Non-idempotent POST on 503 must execute exactly once and truncate large diagnostic error body.
	code, err := cli.Do(context.Background(), http.MethodPost, "/v1/no-idem", map[string]any{"a": 1}, nil)
	if err == nil || code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 error, got code=%d err=%v", code, err)
	}
	if got := postHits.Load(); got != 1 {
		t.Fatalf("P1-10 regression: non-idempotent POST retried on 503 (hits=%d, want 1)", got)
	}
	if !strings.Contains(err.Error(), "... (truncated)") || len(err.Error()) > 600 {
		t.Fatalf("expected error body truncated around 512 bytes, got len=%d: %q", len(err.Error()), err.Error())
	}

	// 2. POST with Idempotency-Key retries on 503 and succeeds.
	var idemOut struct {
		ID string `json:"id"`
	}
	code, err = cli.DoWithIdempotencyKey(context.Background(), http.MethodPost, "/v1/with-idem", "idem-123", map[string]any{"a": 1}, &idemOut)
	if err != nil || code != http.StatusCreated || idemOut.ID != "ok-idem" {
		t.Fatalf("expected idempotent POST to retry and succeed, got code=%d err=%v out=%+v", code, err, idemOut)
	}
	if got := postIdemHits.Load(); got != 2 {
		t.Fatalf("expected 2 attempts for idempotent POST, got %d", got)
	}

	// 3. GET retries on 503 and succeeds.
	var getOut struct {
		ID string `json:"id"`
	}
	code, err = cli.Do(context.Background(), http.MethodGet, "/v1/idempotent-get", nil, &getOut)
	if err != nil || code != http.StatusOK || getOut.ID != "ok-get" {
		t.Fatalf("expected GET to retry and succeed, got code=%d err=%v out=%+v", code, err, getOut)
	}
	if got := getHits.Load(); got != 2 {
		t.Fatalf("expected 2 attempts for GET, got %d", got)
	}
}

// P2-6: Retry-After RFC 9110 HTTP-date parsing and User-Agent header verification
func TestClientRetryAfterHTTPDateAndUserAgent(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	d, ok := parseRetryAfter("Mon, 01 Jun 2026 12:00:05 GMT", now)
	if !ok || d != 5*time.Second {
		t.Fatalf("expected 5s from HTTP-date Retry-After, got d=%v ok=%v", d, ok)
	}
	// Clamp > 30s to 30s
	d, ok = parseRetryAfter("Mon, 01 Jun 2026 12:05:00 GMT", now)
	if !ok || d != 30*time.Second {
		t.Fatalf("expected 30s clamp from future HTTP-date Retry-After, got d=%v ok=%v", d, ok)
	}
	// Past date clamps to 0
	d, ok = parseRetryAfter("Mon, 01 Jun 2026 11:59:50 GMT", now)
	if !ok || d != 0 {
		t.Fatalf("expected 0s from past HTTP-date Retry-After, got d=%v ok=%v", d, ok)
	}

	var gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	cli, err := NewAPIClient(srv.URL, "tg_live_test")
	if err != nil {
		t.Fatalf("NewAPIClient: %v", err)
	}
	if _, err := cli.Do(context.Background(), http.MethodGet, "/v1/ping", nil, nil); err != nil {
		t.Fatalf("Do: %v", err)
	}
	if gotUA != "terraform-provider-timedgate/1.0" {
		t.Fatalf("expected User-Agent=terraform-provider-timedgate/1.0, got %q", gotUA)
	}
}

// P1-10: Safe Configure type mismatch across all 4 resources (must return error diagnostic, never panic)
func TestResourceConfigureTypeMismatchNoPanic(t *testing.T) {
	ctx := context.Background()
	resources := []struct {
		name string
		res  resource.ResourceWithConfigure
	}{
		{"connector_pool", &ConnectorPoolResource{}},
		{"target", &TargetResource{}},
		{"vendor_group", &VendorGroupResource{}},
		{"access_policy", &AccessPolicyResource{}},
	}
	for _, tc := range resources {
		var resp resource.ConfigureResponse
		tc.res.Configure(ctx, resource.ConfigureRequest{ProviderData: "wrong-type"}, &resp)
		if !resp.Diagnostics.HasError() {
			t.Errorf("%s Configure with wrong ProviderData type did not add error diagnostic", tc.name)
		}
	}
}

// P1-10: Empty out.ID on Create must return diagnostic error instead of persisting empty ID to state
func TestResourceCreateEmptyIDReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"   "}`))
	}))
	defer srv.Close()

	ctx := context.Background()
	pSrv, err := providerserver.NewProtocol6WithError(New("1.3.0")())()
	if err != nil {
		t.Fatalf("NewProtocol6WithError: %v", err)
	}
	schemaResp, err := pSrv.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatal(err)
	}
	cfgDV := mustDynamicValue(t, schemaResp.Provider, map[string]tftypes.Value{
		"api_url": tftypes.NewValue(tftypes.String, srv.URL),
		"api_key": tftypes.NewValue(tftypes.String, "tg_live_test"),
	})
	cfgResp, err := pSrv.ConfigureProvider(ctx, &tfprotov6.ConfigureProviderRequest{Config: cfgDV})
	if err != nil {
		t.Fatal(err)
	}
	assertNoProtoDiags(t, "ConfigureProvider", cfgResp.Diagnostics)

	// 1. connector_pool
	poolSchema := schemaResp.ResourceSchemas["timedgate_connector_pool"]
	resp1, err := pSrv.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName:   "timedgate_connector_pool",
		PriorState: mustNullDynamicValue(t, poolSchema),
		PlannedState: mustDynamicValue(t, poolSchema, map[string]tftypes.Value{
			"id":                  tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
			"name":                tftypes.NewValue(tftypes.String, "pool-empty-id"),
			"preferred_relay":     tftypes.NewValue(tftypes.String, "us-east-1"),
			"vault_provider":      tftypes.NewValue(tftypes.String, "aws_secrets_manager"),
			"vault_secret_prefix": tftypes.NewValue(tftypes.String, "timedgate/"),
			"local_max_ttl_sec":   tftypes.NewValue(tftypes.Number, 14400),
			"allowed_cidrs":       tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, []tftypes.Value{tftypes.NewValue(tftypes.String, "10.0.0.0/8")}),
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	assertHasProtoError(t, "CreatePool empty ID", resp1.Diagnostics)

	// 2. target
	tgtSchema := schemaResp.ResourceSchemas["timedgate_target"]
	resp2, err := pSrv.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName:   "timedgate_target",
		PriorState: mustNullDynamicValue(t, tgtSchema),
		PlannedState: mustDynamicValue(t, tgtSchema, map[string]tftypes.Value{
			"id":                 tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
			"pool_id":            tftypes.NewValue(tftypes.String, "pool-1"),
			"name":               tftypes.NewValue(tftypes.String, "ssh-1"),
			"environment":        tftypes.NewValue(tftypes.String, "production"),
			"protocol":           tftypes.NewValue(tftypes.String, "ssh"),
			"host":               tftypes.NewValue(tftypes.String, "10.0.0.10"),
			"port":               tftypes.NewValue(tftypes.Number, 22),
			"secret_ref":         tftypes.NewValue(tftypes.String, "ssh-ca://ephemeral/ubuntu"),
			"clipboard_policy":   tftypes.NewValue(tftypes.String, "disabled"),
			"max_ttl_sec":        tftypes.NewValue(tftypes.Number, 3600),
			"ai_auditor_enabled": tftypes.NewValue(tftypes.Bool, true),
			"auto_kill_critical": tftypes.NewValue(tftypes.Bool, false),
			"db_read_only":       tftypes.NewValue(tftypes.Bool, false),
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	assertHasProtoError(t, "CreateTarget empty ID", resp2.Diagnostics)

	// 3. vendor_group
	vgSchema := schemaResp.ResourceSchemas["timedgate_vendor_group"]
	resp3, err := pSrv.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName:   "timedgate_vendor_group",
		PriorState: mustNullDynamicValue(t, vgSchema),
		PlannedState: mustDynamicValue(t, vgSchema, map[string]tftypes.Value{
			"id":          tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
			"name":        tftypes.NewValue(tftypes.String, "contractors"),
			"description": tftypes.NewValue(tftypes.String, ""),
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	assertHasProtoError(t, "CreateVendorGroup empty ID", resp3.Diagnostics)

	// 4. access_policy
	polSchema := schemaResp.ResourceSchemas["timedgate_access_policy"]
	resp4, err := pSrv.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName:   "timedgate_access_policy",
		PriorState: mustNullDynamicValue(t, polSchema),
		PlannedState: mustDynamicValue(t, polSchema, map[string]tftypes.Value{
			"id":                   tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
			"name":                 tftypes.NewValue(tftypes.String, "pol-1"),
			"vendor_group_id":      tftypes.NewValue(tftypes.String, "vg-1"),
			"target_env_filter":    tftypes.NewValue(tftypes.String, "production"),
			"approver_group_name":  tftypes.NewValue(tftypes.String, "Security Approvers"),
			"ticket_required":      tftypes.NewValue(tftypes.Bool, true),
			"auto_approve_nonprod": tftypes.NewValue(tftypes.Bool, false),
			"max_duration_sec":     tftypes.NewValue(tftypes.Number, 3600),
			"clipboard_policy":     tftypes.NewValue(tftypes.String, "disabled"),
			"required_approvals":   tftypes.NewValue(tftypes.Number, 1),
			"pagerduty_breakglass": tftypes.NewValue(tftypes.Bool, false),
			"verify_ticket_api":    tftypes.NewValue(tftypes.Bool, false),
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	assertHasProtoError(t, "CreateAccessPolicy empty ID", resp4.Diagnostics)
}
