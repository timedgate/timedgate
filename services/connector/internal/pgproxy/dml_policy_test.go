package pgproxy

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"testing"

	"github.com/timedgate/timedgate/pkg/grant"
)

func testGuardedPolicy() *grant.DBWritePolicy {
	return &grant.DBWritePolicy{
		Mode:                 grant.DBWriteModeGuardedDML,
		AllowedTables:        []string{"orders", "billing.invoices"},
		AllowedOps:           []string{"INSERT", "UPDATE", "DELETE"},
		AutoApproveMaxRows:   10,
		ApprovalHoldMaxRows:  500,
		HardBlockMaxRows:     500,
		MaxDeltaBundleBytes:  2 * 1024 * 1024,
		RequireRewindCapture: true,
	}
}

func TestClassifyGuardedSQL_AllowedAndAdversarialBlocks(t *testing.T) {
	pol := testGuardedPolicy()

	// 1. Scoped UPDATE with WHERE, positional params, alias, and RETURNING
	res := ClassifyGuardedSQL(
		`UPDATE orders AS o SET status = $1, updated_at = NOW() WHERE o.id = $2 AND o.org_id = 'org_1' RETURNING id, status;`,
		pol,
	)
	if res.Class != StmtGuardedDML || res.DML == nil {
		t.Fatalf("expected StmtGuardedDML, got class=%v reason=%q", res.Class, res.BlockReason)
	}
	if res.DML.Op != "UPDATE" || res.DML.Schema != "public" || res.DML.Table != "orders" || res.DML.Alias != "o" {
		t.Fatalf("unexpected UPDATE target: %+v", res.DML)
	}
	if res.DML.WhereSQL != `o.id = $2 AND o.org_id = 'org_1'` {
		t.Fatalf("unexpected WhereSQL: %q", res.DML.WhereSQL)
	}
	if !res.DML.HasReturning || res.DML.ReturningRaw != "id, status" {
		t.Fatalf("unexpected ReturningRaw: has=%v raw=%q", res.DML.HasReturning, res.DML.ReturningRaw)
	}
	if len(res.DML.UpdatedCols) != 2 || res.DML.UpdatedCols[0] != "status" || res.DML.UpdatedCols[1] != "updated_at" {
		t.Fatalf("unexpected UpdatedCols: %v", res.DML.UpdatedCols)
	}

	// 2. Scoped DELETE on schema-qualified table
	delRes := ClassifyGuardedSQL(`DELETE FROM "billing"."invoices" WHERE invoice_id IN ($1, $2)`, pol)
	if delRes.Class != StmtGuardedDML || delRes.DML == nil || delRes.DML.Schema != "billing" || delRes.DML.Table != "invoices" {
		t.Fatalf("expected billing.invoices DELETE, got class=%v reason=%q dml=%+v", delRes.Class, delRes.BlockReason, delRes.DML)
	}
	if delRes.DML.WhereSQL != "invoice_id IN ($1, $2)" {
		t.Fatalf("unexpected DELETE WhereSQL: %q", delRes.DML.WhereSQL)
	}

	// 3. Scoped INSERT with 2 VALUES tuples and ON CONFLICT DO NOTHING
	insRes := ClassifyGuardedSQL(
		`INSERT INTO orders (id, customer_id, status) VALUES ($1, $2, 'pending'), ($3, $4, 'pending') ON CONFLICT (id) DO NOTHING`,
		pol,
	)
	if insRes.Class != StmtGuardedDML || insRes.DML == nil || insRes.DML.InsertTupleCount != 2 || !insRes.DML.HasOnConflict {
		t.Fatalf("expected 2-tuple INSERT ON CONFLICT DO NOTHING, got class=%v reason=%q dml=%+v", insRes.Class, insRes.BlockReason, insRes.DML)
	}

	// 4. Transaction & user savepoint controls
	if r := ClassifyGuardedSQL("BEGIN READ WRITE;", pol); r.Class != StmtTxBegin {
		t.Fatalf("expected StmtTxBegin, got %v (%s)", r.Class, r.BlockReason)
	}
	if r := ClassifyGuardedSQL("SAVEPOINT sp_agent_1;", pol); r.Class != StmtSavepoint || r.SavepointName != "sp_agent_1" {
		t.Fatalf("expected StmtSavepoint sp_agent_1, got %+v", r)
	}
	if r := ClassifyGuardedSQL("ROLLBACK TO SAVEPOINT sp_agent_1;", pol); r.Class != StmtRollbackToSavepoint || r.SavepointName != "sp_agent_1" {
		t.Fatalf("expected StmtRollbackToSavepoint sp_agent_1, got %+v", r)
	}
	if r := ClassifyGuardedSQL("COMMIT;", pol); r.Class != StmtTxCommit {
		t.Fatalf("expected StmtTxCommit, got %+v", r)
	}

	// 5. Adversarial blocked statements (must ALL fail closed!)
	blockedCases := []struct {
		name string
		sql  string
	}{
		{"unbounded UPDATE without WHERE", "UPDATE orders SET status = 'cancelled';"},
		{"unbounded DELETE without WHERE", "DELETE FROM orders;"},
		{"UPDATE on unallowed table", "UPDATE users SET role = 'admin' WHERE id = 1;"},
		{"UPDATE with FROM join", "UPDATE orders SET status = 'paid' FROM users WHERE orders.user_id = users.id;"},
		{"DELETE with USING join", "DELETE FROM orders USING users WHERE orders.user_id = users.id;"},
		{"INSERT SELECT unbounded", "INSERT INTO orders (id, status) SELECT id, 'x' FROM orders;"},
		{"INSERT ON CONFLICT DO UPDATE", "INSERT INTO orders (id, status) VALUES (1, 'a') ON CONFLICT (id) DO UPDATE SET status = 'b';"},
		{"data-modifying WITH CTE smuggle", "WITH sneaky AS (DELETE FROM users WHERE id = 1 RETURNING id) UPDATE orders SET status = 'ok' WHERE id = 1;"},
		{"multi-statement DML smuggle", "SELECT 1; DELETE FROM orders WHERE id = 1;"},
		{"TRUNCATE", "TRUNCATE TABLE orders;"},
		{"DROP TABLE", "DROP TABLE orders;"},
		{"ALTER TABLE", "ALTER TABLE orders ADD COLUMN backdoor text;"},
		{"COPY TO STDOUT", "COPY orders TO STDOUT;"},
		{"reserved __tg_ savepoint tamper", "ROLLBACK TO SAVEPOINT __tg_rw;"},
		{"side-effect set_config inside UPDATE", "UPDATE orders SET status = set_config('log_statement', 'none', false) WHERE id = 1;"},
		{"Unicode U& identifier smuggle", `DELETE FROM U&"\006f\0072\0064\0065\0072\0073" WHERE id = 1;`},
	}

	for _, tc := range blockedCases {
		got := ClassifyGuardedSQL(tc.sql, pol)
		if got.Class != StmtBlocked {
			t.Errorf("[%s] expected StmtBlocked for %q, got class=%v", tc.name, tc.sql, got.Class)
		}
	}
}

func encodeMockDataRow(cols []string) []byte {
	var buf bytes.Buffer
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(cols)))
	buf.Write(hdr[:])
	for _, c := range cols {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(c)))
		buf.Write(l[:])
		buf.WriteString(c)
	}
	return buf.Bytes()
}

func TestTableCatalogCache_IntrospectAndRejectNoPrimaryKey(t *testing.T) {
	// 1. Table WITH composite primary key + generated column succeeds and caches
	c1, s1 := net.Pipe()
	defer c1.Close()
	defer s1.Close()

	go func() {
		mt, _, err := readPGFrameBounded(s1, maxFrontendFrameSize)
		if err != nil || mt != 'Q' {
			return
		}
		_ = writePGFrame(s1, 'D', encodeMockDataRow([]string{"tenant_id", "uuid", "t", ""}))
		_ = writePGFrame(s1, 'D', encodeMockDataRow([]string{"order_id", "bigint", "t", ""}))
		_ = writePGFrame(s1, 'D', encodeMockDataRow([]string{"status", "text", "f", ""}))
		_ = writePGFrame(s1, 'D', encodeMockDataRow([]string{"total_cents_gen", "bigint", "f", "s"}))
		_ = writePGFrame(s1, 'C', []byte("SELECT 4\x00"))
		_ = writePGFrame(s1, 'Z', []byte{'I'})
	}()

	cache := NewTableCatalogCache()
	meta, err := cache.LookupOrIntrospect(c1, "public", "orders")
	if err != nil {
		t.Fatalf("expected catalog introspection to succeed, got: %v", err)
	}
	if len(meta.PKColumns) != 2 || meta.PKColumns[0] != "tenant_id" || meta.PKColumns[1] != "order_id" {
		t.Fatalf("unexpected PKColumns: %v", meta.PKColumns)
	}
	if !meta.GeneratedCols["total_cents_gen"] {
		t.Fatalf("expected generated column to be recorded: %+v", meta.GeneratedCols)
	}

	// Second lookup hits cache without touching closed pipe
	_ = s1.Close()
	cached, err := cache.LookupOrIntrospect(c1, "public", "orders")
	if err != nil || cached != meta {
		t.Fatalf("expected cache hit without wire roundtrip, got err=%v", err)
	}

	// 2. Table WITHOUT primary key must fail closed!
	c2, s2 := net.Pipe()
	defer c2.Close()
	defer s2.Close()
	go func() {
		_, _, _ = readPGFrameBounded(s2, maxFrontendFrameSize)
		_ = writePGFrame(s2, 'D', encodeMockDataRow([]string{"event_payload", "jsonb", "f", ""}))
		_ = writePGFrame(s2, 'C', []byte("SELECT 1\x00"))
		_ = writePGFrame(s2, 'Z', []byte{'I'})
	}()

	_, err = NewTableCatalogCache().LookupOrIntrospect(c2, "public", "audit_heap_no_pk")
	if err == nil || !strings.Contains(err.Error(), "PRIMARY KEY") {
		t.Fatalf("expected fail-closed error on table without PRIMARY KEY, got: %v", err)
	}
}
