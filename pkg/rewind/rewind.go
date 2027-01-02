package rewind

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

const SchemaVersionV1 = "timedgate.rewind.delta.v1"

var (
	reSafeSQLIdent   = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,62}$`)
	reSafeJSONNumber = regexp.MustCompile(`^-?[0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?$`)
	reSafePGType     = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_ ]*(\([0-9, ]+\))?(\[\])?$`)
)

// RowDelta captures the before/after JSONB state and primary-key map of a single mutated row.
type RowDelta struct {
	PK      map[string]any  `json:"pk"`
	AfterPK map[string]any  `json:"after_pk,omitempty"`
	Before  json.RawMessage `json:"before,omitempty"`
	After   json.RawMessage `json:"after,omitempty"`
}

// Step records one executed DML statement inside a committed transaction.
type Step struct {
	StepSeq       int               `json:"step_seq"`
	Op            string            `json:"op"` // "INSERT" | "UPDATE" | "DELETE"
	Schema        string            `json:"schema"`
	Table         string            `json:"table"`
	PKColumns     []string          `json:"pk_columns"`
	ColTypes      map[string]string `json:"col_types,omitempty"`
	GeneratedCols []string          `json:"generated_cols,omitempty"`
	SQLSHA256     string            `json:"sql_sha256"`
	AffectedCols  []string          `json:"affected_cols,omitempty"`
	Rows          []RowDelta        `json:"rows"`
	RecordedAtUTC string            `json:"recorded_at_utc"`
}

// DeltaBundle is the immutable commit-sealed pre/post-image delta artifact.
type DeltaBundle struct {
	SchemaVersion string `json:"schema"`
	RewindID      string `json:"rewind_id"`
	OrgID         string `json:"org_id,omitempty"`
	SessionJTI    string `json:"session_jti,omitempty"`
	TargetID      string `json:"target_id,omitempty"`
	ActorEmail    string `json:"actor_email,omitempty"`
	CommittedAt   string `json:"committed_at_utc"`
	TotalRows     int    `json:"total_rows"`
	Steps         []Step `json:"steps"`
}

// ConflictDiff presents a 3-way row diff when concurrent production traffic modified a row
// after the agent transaction committed, tripping the optimistic-CAS check.
type ConflictDiff struct {
	StepSeq            int             `json:"step_seq"`
	Op                 string          `json:"op"`
	Table              string          `json:"table"`
	PK                 map[string]any  `json:"pk"`
	BeforeAgent        json.RawMessage `json:"before_agent,omitempty"`
	AfterAgent         json.RawMessage `json:"after_agent,omitempty"`
	CurrentLive        json.RawMessage `json:"current_live,omitempty"`
	ConflictingColumns []string        `json:"conflicting_columns,omitempty"`
	Reason             string          `json:"reason"`
}

// PlannedUndoOp represents a single reverse-order row-level CAS undo SQL statement and its live-row probe query.
type PlannedUndoOp struct {
	StepSeq       int
	OriginalOp    string
	TableFQN      string
	Row           RowDelta
	UndoSQL       string
	ProbeLiveSQL  string
	GeneratedSet  map[string]bool
}

// ApplyOptions configures DryRun preview vs live transactional CAS execution.
type ApplyOptions struct {
	DryRun             bool
	ForceSkipConflicts bool // When false (default), rolls back the entire rewind transaction on ANY CAS conflict
}

// ApplyResult summarizes a Rewind preview or live execution.
type ApplyResult struct {
	RewindID             string         `json:"rewind_id"`
	DryRun               bool           `json:"dry_run"`
	AppliedSteps         int            `json:"applied_steps"`
	AppliedRows          int            `json:"applied_rows"`
	SkippedConflictRows  int            `json:"skipped_conflict_rows,omitempty"`
	RolledBackOnConflict bool           `json:"rolled_back_on_conflict,omitempty"`
	PlannedSQL           []string       `json:"planned_sql,omitempty"`
	Conflicts            []ConflictDiff `json:"conflicts,omitempty"`
}

// QueryRunner abstracts SQL execution over either pgproxy's raw net.Conn or tg CLI's E2EE pgx.Conn.
type QueryRunner interface {
	ExecRows(sqlText string) ([][]string, error)
}

// ParseDeltaBundle decompresses (if gzipped) and decodes a DeltaBundle with a 32 MiB decompression cap.
func ParseDeltaBundle(data []byte) (*DeltaBundle, error) {
	raw := data
	if len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b {
		gr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("open gzip rewind bundle: %w", err)
		}
		var out bytes.Buffer
		buf := make([]byte, 32*1024)
		var total int64
		for {
			n, rerr := gr.Read(buf)
			if n > 0 {
				total += int64(n)
				if total > 32*1024*1024 {
					_ = gr.Close()
					return nil, errors.New("rewind bundle exceeded 32 MiB decompression limit")
				}
				out.Write(buf[:n])
			}
			if rerr != nil {
				if rerr.Error() == "EOF" {
					break
				}
				_ = gr.Close()
				return nil, fmt.Errorf("decompress rewind bundle: %w", rerr)
			}
		}
		_ = gr.Close()
		raw = out.Bytes()
	}
	var b DeltaBundle
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("decode rewind DeltaBundle: %w", err)
	}
	if b.SchemaVersion != SchemaVersionV1 {
		return nil, fmt.Errorf("unsupported rewind DeltaBundle schema %q", b.SchemaVersion)
	}
	return &b, nil
}

func quoteIdentStrict(s string) (string, error) {
	if !reSafeSQLIdent.MatchString(s) {
		return "", fmt.Errorf("unsafe SQL identifier %q in rewind bundle", s)
	}
	return `"` + s + `"`, nil
}

func sanitizePGCast(colType string) string {
	ct := strings.TrimSpace(colType)
	if ct == "" || !reSafePGType.MatchString(ct) {
		return ""
	}
	upper := strings.ToUpper(ct)
	if strings.Contains(upper, "DROP") || strings.Contains(upper, "SELECT") || strings.Contains(upper, ";") {
		return ""
	}
	return "::" + ct
}

func formatSQLLiteral(val any, colType string) (string, error) {
	cast := sanitizePGCast(colType)
	if val == nil {
		return "NULL" + cast, nil
	}
	switch v := val.(type) {
	case bool:
		if v {
			return "TRUE" + cast, nil
		}
		return "FALSE" + cast, nil
	case json.Number:
		s := v.String()
		if !reSafeJSONNumber.MatchString(s) {
			return "", fmt.Errorf("invalid numeric literal %q in rewind bundle", s)
		}
		return s + cast, nil
	case float64:
		s := fmt.Sprintf("%v", v)
		if !reSafeJSONNumber.MatchString(s) {
			return "", fmt.Errorf("invalid float literal %q in rewind bundle", s)
		}
		return s + cast, nil
	case int:
		return fmt.Sprintf("%d%s", v, cast), nil
	case int64:
		return fmt.Sprintf("%d%s", v, cast), nil
	case string:
		if strings.IndexByte(v, 0) >= 0 {
			return "", errors.New("embedded NUL byte in rewind string value")
		}
		escaped := "'" + strings.ReplaceAll(v, "'", "''") + "'"
		return escaped + cast, nil
	default:
		// Nested JSONB object or array
		jb, err := json.Marshal(v)
		if err != nil {
			return "", fmt.Errorf("marshal nested JSONB value: %w", err)
		}
		if bytes.IndexByte(jb, 0) >= 0 {
			return "", errors.New("embedded NUL byte in rewind JSONB value")
		}
		escaped := "'" + strings.ReplaceAll(string(jb), "'", "''") + "'"
		if cast == "" {
			cast = "::jsonb"
		}
		return escaped + cast, nil
	}
}

func decodeRowObject(raw json.RawMessage) (map[string]any, []string, error) {
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		return nil, nil, fmt.Errorf("decode row JSONB object: %w", err)
	}
	cols := make([]string, 0, len(m))
	for k := range m {
		cols = append(cols, k)
	}
	sort.Strings(cols)
	return m, cols, nil
}

func buildPKPredicate(pk map[string]any, pkCols []string, colTypes map[string]string) (string, error) {
	if len(pkCols) == 0 {
		return "", errors.New("step missing pk_columns")
	}
	parts := make([]string, 0, len(pkCols))
	for _, col := range pkCols {
		qCol, err := quoteIdentStrict(col)
		if err != nil {
			return "", err
		}
		val, ok := pk[col]
		if !ok || val == nil {
			return "", fmt.Errorf("missing primary key value for column %q", col)
		}
		lit, err := formatSQLLiteral(val, colTypes[col])
		if err != nil {
			return "", err
		}
		parts = append(parts, fmt.Sprintf("%s = %s", qCol, lit))
	}
	return strings.Join(parts, " AND "), nil
}

func buildCASAfterPredicate(afterMap map[string]any, cols []string, genSet map[string]bool, colTypes map[string]string) (string, error) {
	var parts []string
	for _, col := range cols {
		if genSet[strings.ToLower(col)] {
			continue
		}
		qCol, err := quoteIdentStrict(col)
		if err != nil {
			return "", err
		}
		lit, err := formatSQLLiteral(afterMap[col], colTypes[strings.ToLower(col)])
		if err != nil {
			return "", err
		}
		// IS NOT DISTINCT FROM handles SQL NULL values accurately without evaluating `NULL = NULL` to UNKNOWN!
		parts = append(parts, fmt.Sprintf("%s IS NOT DISTINCT FROM %s", qCol, lit))
	}
	if len(parts) == 0 {
		return "TRUE", nil
	}
	return strings.Join(parts, " AND "), nil
}

// PlanRewind builds the exact reverse-order (step N..1, row M..1) optimistic-CAS SQL plan for a DeltaBundle.
func PlanRewind(bundle *DeltaBundle) ([]PlannedUndoOp, error) {
	if bundle == nil {
		return nil, errors.New("nil rewind DeltaBundle")
	}
	var plan []PlannedUndoOp

	for sIdx := len(bundle.Steps) - 1; sIdx >= 0; sIdx-- {
		st := bundle.Steps[sIdx]
		qSchema, err := quoteIdentStrict(st.Schema)
		if err != nil {
			return nil, err
		}
		qTable, err := quoteIdentStrict(st.Table)
		if err != nil {
			return nil, err
		}
		fqn := qSchema + "." + qTable
		plainFQN := st.Schema + "." + st.Table

		genSet := make(map[string]bool, len(st.GeneratedCols))
		for _, g := range st.GeneratedCols {
			genSet[strings.ToLower(g)] = true
		}

		for rIdx := len(st.Rows) - 1; rIdx >= 0; rIdx-- {
			row := st.Rows[rIdx]
			switch strings.ToUpper(st.Op) {
			case "INSERT":
				if len(row.After) == 0 {
					return nil, fmt.Errorf("step %d INSERT row missing after image", st.StepSeq)
				}
				afterMap, cols, derr := decodeRowObject(row.After)
				if derr != nil {
					return nil, derr
				}
				pkPred, perr := buildPKPredicate(row.PK, st.PKColumns, st.ColTypes)
				if perr != nil {
					return nil, perr
				}
				casPred, cerr := buildCASAfterPredicate(afterMap, cols, genSet, st.ColTypes)
				if cerr != nil {
					return nil, cerr
				}
				undoSQL := fmt.Sprintf("DELETE FROM %s WHERE %s AND %s RETURNING 1;", fqn, pkPred, casPred)
				probeSQL := fmt.Sprintf("SELECT pg_catalog.to_jsonb(%s)::pg_catalog.text FROM %s WHERE %s LIMIT 1;", qTable, fqn, pkPred)
				plan = append(plan, PlannedUndoOp{
					StepSeq:      st.StepSeq,
					OriginalOp:   "INSERT",
					TableFQN:     plainFQN,
					Row:          row,
					UndoSQL:      undoSQL,
					ProbeLiveSQL: probeSQL,
					GeneratedSet: genSet,
				})

			case "UPDATE":
				if len(row.Before) == 0 || len(row.After) == 0 {
					return nil, fmt.Errorf("step %d UPDATE row missing before or after image", st.StepSeq)
				}
				beforeMap, beforeCols, berr := decodeRowObject(row.Before)
				if berr != nil {
					return nil, berr
				}
				afterMap, afterCols, aerr := decodeRowObject(row.After)
				if aerr != nil {
					return nil, aerr
				}
				livePK := row.PK
				if len(row.AfterPK) > 0 {
					livePK = row.AfterPK
				}
				pkPred, perr := buildPKPredicate(livePK, st.PKColumns, st.ColTypes)
				if perr != nil {
					return nil, perr
				}
				casPred, cerr := buildCASAfterPredicate(afterMap, afterCols, genSet, st.ColTypes)
				if cerr != nil {
					return nil, cerr
				}
				var setAssignments []string
				for _, col := range beforeCols {
					if genSet[strings.ToLower(col)] {
						continue
					}
					qCol, qerr := quoteIdentStrict(col)
					if qerr != nil {
						return nil, qerr
					}
					lit, lerr := formatSQLLiteral(beforeMap[col], st.ColTypes[strings.ToLower(col)])
					if lerr != nil {
						return nil, lerr
					}
					setAssignments = append(setAssignments, fmt.Sprintf("%s = %s", qCol, lit))
				}
				if len(setAssignments) == 0 {
					return nil, fmt.Errorf("step %d UPDATE row has zero non-generated columns to restore", st.StepSeq)
				}
				undoSQL := fmt.Sprintf("UPDATE %s SET %s WHERE %s AND %s RETURNING 1;", fqn, strings.Join(setAssignments, ", "), pkPred, casPred)
				probeSQL := fmt.Sprintf("SELECT pg_catalog.to_jsonb(%s)::pg_catalog.text FROM %s WHERE %s LIMIT 1;", qTable, fqn, pkPred)
				plan = append(plan, PlannedUndoOp{
					StepSeq:      st.StepSeq,
					OriginalOp:   "UPDATE",
					TableFQN:     plainFQN,
					Row:          row,
					UndoSQL:      undoSQL,
					ProbeLiveSQL: probeSQL,
					GeneratedSet: genSet,
				})

			case "DELETE":
				if len(row.Before) == 0 {
					return nil, fmt.Errorf("step %d DELETE row missing before image", st.StepSeq)
				}
				beforeMap, beforeCols, berr := decodeRowObject(row.Before)
				if berr != nil {
					return nil, berr
				}
				pkPred, perr := buildPKPredicate(row.PK, st.PKColumns, st.ColTypes)
				if perr != nil {
					return nil, perr
				}
				var qCols, valLits, qPKCols []string
				for _, pkCol := range st.PKColumns {
					qpk, qerr := quoteIdentStrict(pkCol)
					if qerr != nil {
						return nil, qerr
					}
					qPKCols = append(qPKCols, qpk)
				}
				for _, col := range beforeCols {
					if genSet[strings.ToLower(col)] {
						continue
					}
					qCol, qerr := quoteIdentStrict(col)
					if qerr != nil {
						return nil, qerr
					}
					lit, lerr := formatSQLLiteral(beforeMap[col], st.ColTypes[strings.ToLower(col)])
					if lerr != nil {
						return nil, lerr
					}
					qCols = append(qCols, qCol)
					valLits = append(valLits, lit)
				}
				if len(qCols) == 0 {
					return nil, fmt.Errorf("step %d DELETE row has zero non-generated columns to re-insert", st.StepSeq)
				}
				undoSQL := fmt.Sprintf(
					"INSERT INTO %s (%s) VALUES (%s) ON CONFLICT (%s) DO NOTHING RETURNING 1;",
					fqn, strings.Join(qCols, ", "), strings.Join(valLits, ", "), strings.Join(qPKCols, ", "),
				)
				probeSQL := fmt.Sprintf("SELECT pg_catalog.to_jsonb(%s)::pg_catalog.text FROM %s WHERE %s LIMIT 1;", qTable, fqn, pkPred)
				plan = append(plan, PlannedUndoOp{
					StepSeq:      st.StepSeq,
					OriginalOp:   "DELETE",
					TableFQN:     plainFQN,
					Row:          row,
					UndoSQL:      undoSQL,
					ProbeLiveSQL: probeSQL,
					GeneratedSet: genSet,
				})

			default:
				return nil, fmt.Errorf("unsupported rewind step op %q", st.Op)
			}
		}
	}
	return plan, nil
}

func computeConflictingColumns(expectedRaw, liveRaw json.RawMessage, genSet map[string]bool) []string {
	if len(expectedRaw) == 0 || len(liveRaw) == 0 {
		return nil
	}
	expMap, expCols, err1 := decodeRowObject(expectedRaw)
	liveMap, _, err2 := decodeRowObject(liveRaw)
	if err1 != nil || err2 != nil {
		return nil
	}
	var diffs []string
	for _, col := range expCols {
		if genSet[strings.ToLower(col)] {
			continue
		}
		b1, _ := json.Marshal(expMap[col])
		b2, _ := json.Marshal(liveMap[col])
		if !bytes.Equal(b1, b2) {
			diffs = append(diffs, col)
		}
	}
	sort.Strings(diffs)
	return diffs
}

// ApplyRewind generates the reverse-order CAS SQL plan and (when !opts.DryRun) executes it inside
// a single atomic PostgreSQL transaction, returning a 3-way ConflictDiff report if any row was modified
// concurrently after the agent committed.
func ApplyRewind(runner QueryRunner, bundle *DeltaBundle, opts ApplyOptions) (*ApplyResult, error) {
	plan, err := PlanRewind(bundle)
	if err != nil {
		return nil, err
	}
	plannedSQL := make([]string, len(plan))
	for i, p := range plan {
		plannedSQL[i] = p.UndoSQL
	}
	res := &ApplyResult{
		RewindID:   bundle.RewindID,
		DryRun:     opts.DryRun,
		PlannedSQL: plannedSQL,
	}
	if opts.DryRun {
		res.AppliedSteps = len(bundle.Steps)
		res.AppliedRows = len(plan)
		return res, nil
	}
	if runner == nil {
		return nil, errors.New("nil QueryRunner for live ApplyRewind")
	}

	if _, err := runner.ExecRows("BEGIN;"); err != nil {
		return nil, fmt.Errorf("begin rewind transaction: %w", err)
	}

	appliedRows := 0
	stepsTouched := make(map[int]bool)

	for _, op := range plan {
		rows, qerr := runner.ExecRows(op.UndoSQL)
		if qerr != nil {
			_, _ = runner.ExecRows("ROLLBACK;")
			return nil, fmt.Errorf("execute CAS rewind step %d on %s: %w", op.StepSeq, op.TableFQN, qerr)
		}
		if len(rows) > 0 {
			appliedRows++
			stepsTouched[op.StepSeq] = true
			continue
		}

		// 0 rows affected -> Optimistic-CAS mismatch! Probe live row to build 3-way ConflictDiff.
		var liveRaw json.RawMessage
		probeRows, perr := runner.ExecRows(op.ProbeLiveSQL)
		if perr == nil && len(probeRows) > 0 && len(probeRows[0]) > 0 && probeRows[0][0] != "" {
			liveRaw = json.RawMessage([]byte(probeRows[0][0]))
		}
		reason := "Row was concurrently modified by production traffic after the agent transaction committed."
		var diffCols []string
		switch op.OriginalOp {
		case "INSERT", "UPDATE":
			if len(liveRaw) == 0 {
				reason = "Row was already deleted by another transaction after the agent committed."
			} else {
				diffCols = computeConflictingColumns(op.Row.After, liveRaw, op.GeneratedSet)
			}
		case "DELETE":
			reason = "A new row with the same PRIMARY KEY was inserted after the agent deleted the original row."
			diffCols = computeConflictingColumns(op.Row.Before, liveRaw, op.GeneratedSet)
		}
		res.Conflicts = append(res.Conflicts, ConflictDiff{
			StepSeq:            op.StepSeq,
			Op:                 op.OriginalOp,
			Table:              op.TableFQN,
			PK:                 op.Row.PK,
			BeforeAgent:        op.Row.Before,
			AfterAgent:         op.Row.After,
			CurrentLive:        liveRaw,
			ConflictingColumns: diffCols,
			Reason:             reason,
		})
	}

	if len(res.Conflicts) > 0 && !opts.ForceSkipConflicts {
		_, _ = runner.ExecRows("ROLLBACK;")
		res.RolledBackOnConflict = true
		res.AppliedRows = 0
		res.AppliedSteps = 0
		res.PlannedSQL = nil
		return res, nil
	}

	if _, err := runner.ExecRows("COMMIT;"); err != nil {
		_, _ = runner.ExecRows("ROLLBACK;")
		return nil, fmt.Errorf("commit rewind transaction: %w", err)
	}
	res.AppliedRows = appliedRows
	res.AppliedSteps = len(stepsTouched)
	res.SkippedConflictRows = len(res.Conflicts)
	res.PlannedSQL = nil
	return res, nil
}
