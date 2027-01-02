package rewind

import (
	"encoding/json"
	"strings"
	"testing"
)

type mockQueryRunner struct {
	executed []string
	handler  func(sql string) ([][]string, error)
}

func (m *mockQueryRunner) ExecRows(sqlText string) ([][]string, error) {
	m.executed = append(m.executed, sqlText)
	return m.handler(sqlText)
}

func sampleBundle() *DeltaBundle {
	return &DeltaBundle{
		SchemaVersion: SchemaVersionV1,
		RewindID:      "rw_1800000_abcd",
		OrgID:         "org_acme",
		SessionJTI:    "sess_01",
		TargetID:      "tgt_pg",
		ActorEmail:    "agent@acme.com",
		TotalRows:     3,
		Steps: []Step{
			{
				StepSeq:   1,
				Op:        "UPDATE",
				Schema:    "public",
				Table:     "orders",
				PKColumns: []string{"id"},
				ColTypes:  map[string]string{"id": "integer", "status": "text", "notes": "text"},
				Rows: []RowDelta{
					{
						PK:     map[string]any{"id": json.Number("101")},
						Before: json.RawMessage(`{"id":101,"status":"paid","notes":null}`),
						After:  json.RawMessage(`{"id":101,"status":"refunded","notes":"agent_auto"}`),
					},
				},
			},
			{
				StepSeq:   2,
				Op:        "DELETE",
				Schema:    "public",
				Table:     "orders",
				PKColumns: []string{"id"},
				ColTypes:  map[string]string{"id": "integer", "status": "text", "notes": "text"},
				Rows: []RowDelta{
					{
						PK:     map[string]any{"id": json.Number("102")},
						Before: json.RawMessage(`{"id":102,"status":"pending","notes":null}`),
					},
				},
			},
			{
				StepSeq:   3,
				Op:        "INSERT",
				Schema:    "public",
				Table:     "orders",
				PKColumns: []string{"id"},
				ColTypes:  map[string]string{"id": "integer", "status": "text", "notes": "text"},
				Rows: []RowDelta{
					{
						PK:    map[string]any{"id": json.Number("103")},
						After: json.RawMessage(`{"id":103,"status":"duplicate","notes":null}`),
					},
				},
			},
		},
	}
}

func TestPlanAndApplyRewind_ReverseOrderNullSafeCASAndConflictRollback(t *testing.T) {
	b := sampleBundle()

	// 1. Dry-run preview verifies reverse order: Step 3 (DELETE inserted 103) -> Step 2 (INSERT deleted 102) -> Step 1 (UPDATE 101)
	dryRes, err := ApplyRewind(nil, b, ApplyOptions{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(dryRes.PlannedSQL) != 3 {
		t.Fatalf("expected 3 planned undo statements, got %d", len(dryRes.PlannedSQL))
	}
	if !strings.HasPrefix(dryRes.PlannedSQL[0], `DELETE FROM "public"."orders"`) || !strings.Contains(dryRes.PlannedSQL[0], `IS NOT DISTINCT FROM NULL::text`) {
		t.Fatalf("expected Step 3 undo to DELETE with NULL-safe IS NOT DISTINCT FROM, got: %s", dryRes.PlannedSQL[0])
	}
	if !strings.HasPrefix(dryRes.PlannedSQL[1], `INSERT INTO "public"."orders"`) || !strings.Contains(dryRes.PlannedSQL[1], `ON CONFLICT ("id") DO NOTHING`) {
		t.Fatalf("expected Step 2 undo to INSERT ON CONFLICT DO NOTHING, got: %s", dryRes.PlannedSQL[1])
	}
	if !strings.HasPrefix(dryRes.PlannedSQL[2], `UPDATE "public"."orders" SET`) || !strings.Contains(dryRes.PlannedSQL[2], `"status" IS NOT DISTINCT FROM 'refunded'::text`) {
		t.Fatalf("expected Step 1 undo to UPDATE with CAS predicate, got: %s", dryRes.PlannedSQL[2])
	}

	// 2. Clean apply (all CAS predicates match -> returns 1 row each -> COMMIT!)
	cleanRunner := &mockQueryRunner{
		handler: func(sql string) ([][]string, error) {
			if strings.HasSuffix(sql, "RETURNING 1;") {
				return [][]string{{"1"}}, nil
			}
			return nil, nil
		},
	}
	liveRes, err := ApplyRewind(cleanRunner, b, ApplyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if liveRes.AppliedRows != 3 || liveRes.RolledBackOnConflict || len(liveRes.Conflicts) != 0 {
		t.Fatalf("expected 3 applied rows and 0 conflicts, got: %+v", liveRes)
	}
	if cleanRunner.executed[len(cleanRunner.executed)-1] != "COMMIT;" {
		t.Fatalf("expected final statement COMMIT;, got %v", cleanRunner.executed)
	}

	// 3. Concurrent edit conflict on order 101 (live status changed from 'refunded' to 'disputed') -> atomic ROLLBACK + 3-way diff!
	conflictRunner := &mockQueryRunner{
		handler: func(sql string) ([][]string, error) {
			switch {
			case strings.HasPrefix(sql, "UPDATE "):
				// Simulate 0 rows matched on CAS check for id=101
				return nil, nil
			case strings.HasPrefix(sql, "SELECT pg_catalog.to_jsonb"):
				return [][]string{{`{"id":101,"status":"disputed","notes":"agent_auto"}`}}, nil
			case strings.HasSuffix(sql, "RETURNING 1;"):
				return [][]string{{"1"}}, nil
			default:
				return nil, nil
			}
		},
	}
	confRes, err := ApplyRewind(conflictRunner, b, ApplyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !confRes.RolledBackOnConflict || len(confRes.Conflicts) != 1 {
		t.Fatalf("expected atomic rollback with 1 ConflictDiff, got: %+v", confRes)
	}
	if conflictRunner.executed[len(conflictRunner.executed)-1] != "ROLLBACK;" {
		t.Fatalf("expected final statement ROLLBACK; on CAS conflict, got %v", conflictRunner.executed)
	}
	cd := confRes.Conflicts[0]
	if len(cd.ConflictingColumns) != 1 || cd.ConflictingColumns[0] != "status" {
		t.Fatalf("expected ConflictingColumns=['status'], got %v", cd.ConflictingColumns)
	}
}
