package pgproxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"

	"github.com/timedgate/timedgate/pkg/grant"
)

const (
	internalRewindSavepoint = "__tg_rw"
	internalRewindColAlias  = "__tg_rw_row"
	ApprovalHoldErrorPrefix = "TG_APPROVAL_HOLD: "
)

var reLeadingApprovalComment = regexp.MustCompile(`^\s*/\*\s*tg_approval:([A-Za-z0-9_-]+)\s*\*/\s*`)

// MutationApprovalEnvelope is the base64url JSON token embedded via `/*tg_approval:<b64url>*/`
// when retrying a blast-radius-held SQL statement (11..500 rows).
type MutationApprovalEnvelope struct {
	GrantRaw      json.RawMessage     `json:"grant_raw"`
	ApproverProof grant.ApproverProof `json:"approver_proof"`
}

// ApprovalHoldNotice is serialized inside `TG_APPROVAL_HOLD: {...}` when a Guarded DML statement
// touches AutoApproveMaxRows < N <= ApprovalHoldMaxRows rows without a verified MutationApprovalEnvelope.
type ApprovalHoldNotice struct {
	HoldID          string   `json:"hold_id,omitempty"`
	SessionJTI      string   `json:"session_jti,omitempty"`
	TargetID        string   `json:"target_id,omitempty"`
	Table           string   `json:"table"`
	Op              string   `json:"op"`
	SQLSHA256       string   `json:"sql_sha256"`
	CandidateRows   int      `json:"candidate_rows"`
	AutoApproveMax  int      `json:"auto_approve_max_rows"`
	ApprovalHoldMax int      `json:"approval_hold_max_rows"`
	AffectedColumns []string `json:"affected_columns,omitempty"`
	ApproveURL      string   `json:"approve_url,omitempty"`
}

// StripApprovalComment extracts an optional leading `/*tg_approval:<b64url>*/` envelope from rawSQL
// and returns (cleanSQL, envelopeOrNil, error).
func StripApprovalComment(rawSQL string) (string, *MutationApprovalEnvelope, error) {
	m := reLeadingApprovalComment.FindStringSubmatchIndex(rawSQL)
	if m == nil {
		return rawSQL, nil, nil
	}
	b64Part := rawSQL[m[2]:m[3]]
	cleanSQL := rawSQL[m[1]:]
	decoded, err := base64.RawURLEncoding.DecodeString(b64Part)
	if err != nil {
		return "", nil, fmt.Errorf("invalid base64url in tg_approval comment: %w", err)
	}
	var env MutationApprovalEnvelope
	if err := json.Unmarshal(decoded, &env); err != nil {
		return "", nil, fmt.Errorf("invalid JSON in tg_approval comment: %w", err)
	}
	if len(env.GrantRaw) == 0 || env.ApproverProof.Mode == "" {
		return "", nil, errors.New("tg_approval comment missing grant_raw or approver_proof")
	}
	return cleanSQL, &env, nil
}

// EncodeApprovalComment formats a MutationApprovalEnvelope as a leading SQL block comment `/*tg_approval:<b64url>*/ `.
func EncodeApprovalComment(grantRaw json.RawMessage, proof grant.ApproverProof) (string, error) {
	raw, err := json.Marshal(MutationApprovalEnvelope{
		GrantRaw:      grantRaw,
		ApproverProof: proof,
	})
	if err != nil {
		return "", err
	}
	return "/*tg_approval:" + base64.RawURLEncoding.EncodeToString(raw) + "*/ ", nil
}

// ComputeGuardedSQLSHA256 computes a deterministic lowercase 64-hex SHA-256 digest binding
// the whitespace-trimmed SQL statement (after stripping any leading tg_approval comment) and
// any bound Extended-Protocol parameter formats + byte values.
func ComputeGuardedSQLSHA256(cleanSQL string, paramFormats []int16, paramValues [][]byte, paramIsNull []bool) string {
	h := sha256.New()
	trimmed := strings.TrimSpace(strings.TrimRight(strings.TrimSpace(cleanSQL), ";"))
	h.Write([]byte("tg-dml-v1:"))
	h.Write([]byte(trimmed))
	h.Write([]byte{0})
	var numBuf [4]byte
	binary.BigEndian.PutUint32(numBuf[:], uint32(len(paramValues)))
	h.Write(numBuf[:])
	for i, val := range paramValues {
		var fmtCode int16
		if i < len(paramFormats) {
			fmtCode = paramFormats[i]
		} else if len(paramFormats) == 1 {
			fmtCode = paramFormats[0]
		}
		var fBuf [2]byte
		binary.BigEndian.PutUint16(fBuf[:], uint16(fmtCode))
		h.Write(fBuf[:])
		if i < len(paramIsNull) && paramIsNull[i] {
			binary.BigEndian.PutUint32(numBuf[:], 0xFFFFFFFF)
			h.Write(numBuf[:])
			continue
		}
		binary.BigEndian.PutUint32(numBuf[:], uint32(len(val)))
		h.Write(numBuf[:])
		h.Write(val)
	}
	sum := h.Sum(nil)
	return hex.EncodeToString(sum)
}

func targetRowRef(dml *ClassifiedDML) string {
	if strings.TrimSpace(dml.Alias) != "" {
		return dml.Alias
	}
	return quotePGIdent(dml.Table)
}

// RewriteDMLWithRewindReturning appends `, pg_catalog.to_jsonb(<ref>)::pg_catalog.text AS __tg_rw_row`
// (or `RETURNING pg_catalog.to_jsonb(<ref>)::pg_catalog.text AS __tg_rw_row` when !dml.HasReturning)
// so PostgreSQL streams the exact post-image JSONB in the final column of each DataRow.
func RewriteDMLWithRewindReturning(dml *ClassifiedDML) string {
	ref := targetRowRef(dml)
	captureExpr := fmt.Sprintf("pg_catalog.to_jsonb(%s)::pg_catalog.text AS %s", ref, internalRewindColAlias)
	if dml.HasReturning {
		return fmt.Sprintf("%s RETURNING %s, %s", dml.BodyWithoutRet, dml.ReturningRaw, captureExpr)
	}
	return fmt.Sprintf("%s RETURNING %s", dml.BodyWithoutRet, captureExpr)
}

// BuildBoundedPreImageSelect constructs the PG 14-17 savepoint pre-image query:
// `SELECT (<ref>.ctid)::pg_catalog.text, pg_catalog.to_jsonb(<ref>)::pg_catalog.text FROM "schema"."table" [AS alias] WHERE <pred> LIMIT <HardBlockMaxRows+1> FOR [NO KEY] UPDATE`
func BuildBoundedPreImageSelect(dml *ClassifiedDML, meta *TableMeta, hardBlockMaxRows int) string {
	ref := targetRowRef(dml)
	fromClause := dml.RawTableExpr
	if strings.TrimSpace(dml.Alias) != "" {
		fromClause = dml.RawTableExpr + " AS " + dml.Alias
	}
	lockMode := "FOR NO KEY UPDATE"
	if dml.Op == "DELETE" {
		lockMode = "FOR UPDATE"
	} else if dml.Op == "UPDATE" && meta != nil {
		pkSet := make(map[string]bool, len(meta.PKColumns))
		for _, pk := range meta.PKColumns {
			pkSet[pk] = true
		}
		for _, col := range dml.UpdatedCols {
			if pkSet[col] {
				lockMode = "FOR UPDATE"
				break
			}
		}
	}
	limit := hardBlockMaxRows + 1
	if limit <= 1 {
		limit = 2
	}
	return fmt.Sprintf(
		"SELECT (%s.ctid)::pg_catalog.text, pg_catalog.to_jsonb(%s)::pg_catalog.text FROM %s WHERE %s LIMIT %d %s",
		ref, ref, fromClause, dml.WhereSQL, limit, lockMode,
	)
}

// StripTrailingRewindColumnFromRowDesc removes the trailing `__tg_rw_row` column from a PostgreSQL
// RowDescription ('T') payload. If clientHasReturning is false, callers should emit NoData ('n') or drop 'T'.
func StripTrailingRewindColumnFromRowDesc(pl []byte) ([]byte, error) {
	if len(pl) < 2 {
		return nil, errors.New("truncated PG RowDescription")
	}
	numFields := int(int16(binary.BigEndian.Uint16(pl[0:2])))
	if numFields <= 1 {
		var out [2]byte
		return out[:], nil
	}
	off := 2
	lastFieldStart := 2
	for i := 0; i < numFields; i++ {
		lastFieldStart = off
		nulIdx := bytes.IndexByte(pl[off:], 0)
		if nulIdx < 0 {
			return nil, errors.New("unterminated field name in PG RowDescription")
		}
		off += nulIdx + 1
		// 4 (tableOID) + 2 (attrNum) + 4 (typeOID) + 2 (typeSize) + 4 (typeMod) + 2 (formatCode) = 18 bytes
		if off+18 > len(pl) {
			return nil, errors.New("truncated field metadata in PG RowDescription")
		}
		off += 18
	}
	out := make([]byte, lastFieldStart)
	copy(out, pl[:lastFieldStart])
	binary.BigEndian.PutUint16(out[0:2], uint16(numFields-1))
	return out, nil
}

// StripTrailingRewindColumnFromDataRow extracts the trailing `__tg_rw_row` JSONB text bytes
// from a PostgreSQL DataRow ('D') payload and returns (strippedDataRowForClient, capturedRowJSON, error).
func StripTrailingRewindColumnFromDataRow(pl []byte) ([]byte, json.RawMessage, error) {
	if len(pl) < 2 {
		return nil, nil, errors.New("truncated PG DataRow")
	}
	numCols := int(int16(binary.BigEndian.Uint16(pl[0:2])))
	if numCols <= 0 {
		return nil, nil, errors.New("empty PG DataRow missing rewind capture column")
	}
	off := 2
	lastColStart := 2
	var lastBytes []byte
	for i := 0; i < numCols; i++ {
		lastColStart = off
		if off+4 > len(pl) {
			return nil, nil, errors.New("truncated PG DataRow column length")
		}
		colLen := int32(binary.BigEndian.Uint32(pl[off : off+4]))
		off += 4
		if colLen == -1 {
			lastBytes = nil
			continue
		}
		if colLen < 0 || off+int(colLen) > len(pl) {
			return nil, nil, errors.New("invalid PG DataRow column length")
		}
		if i == numCols-1 {
			lastBytes = make([]byte, int(colLen))
			copy(lastBytes, pl[off:off+int(colLen)])
		}
		off += int(colLen)
	}
	out := make([]byte, lastColStart)
	copy(out, pl[:lastColStart])
	binary.BigEndian.PutUint16(out[0:2], uint16(numCols-1))
	return out, json.RawMessage(lastBytes), nil
}

func pkSignatureKey(pk map[string]any, pkCols []string) string {
	var b strings.Builder
	for i, col := range pkCols {
		if i > 0 {
			b.WriteByte('|')
		}
		b.WriteString(col)
		b.WriteByte('=')
		raw, _ := json.Marshal(pk[col])
		b.Write(raw)
	}
	return b.String()
}

func computeAffectedColumns(dml *ClassifiedDML, meta *TableMeta) []string {
	switch dml.Op {
	case "UPDATE":
		out := append([]string(nil), dml.UpdatedCols...)
		sort.Strings(out)
		return out
	case "INSERT":
		if len(dml.InsertCols) > 0 {
			out := append([]string(nil), dml.InsertCols...)
			sort.Strings(out)
			return out
		}
		if meta != nil {
			var out []string
			for _, c := range meta.Columns {
				if !c.IsGenerated {
					out = append(out, c.Name)
				}
			}
			return out
		}
	case "DELETE":
		if meta != nil {
			out := make([]string, 0, len(meta.Columns))
			for _, c := range meta.Columns {
				out = append(out, c.Name)
			}
			return out
		}
	}
	return nil
}

func openRewindSavepoint(upConn net.Conn, currentTxStatus byte) (autoTx bool, err error) {
	if currentTxStatus == 'I' || currentTxStatus == 0 {
		if _, _, _, err := execInternalSimpleQuery(upConn, "BEGIN;"); err != nil {
			return false, fmt.Errorf("begin implicit rewind tx: %w", err)
		}
		return true, nil
	}
	if currentTxStatus == 'E' {
		return false, errors.New("current transaction is aborted, commands ignored until end of transaction block")
	}
	if _, _, _, err := execInternalSimpleQuery(upConn, "SAVEPOINT "+internalRewindSavepoint+";"); err != nil {
		return false, fmt.Errorf("create rewind savepoint: %w", err)
	}
	return false, nil
}

func rollbackRewindSavepoint(upConn net.Conn, autoTx bool) byte {
	if autoTx {
		_, _, txSt, _ := execInternalSimpleQuery(upConn, "ROLLBACK;")
		if txSt == 0 {
			return 'I'
		}
		return txSt
	}
	_, _, _, _ = execInternalSimpleQuery(upConn, "ROLLBACK TO SAVEPOINT "+internalRewindSavepoint+";")
	_, _, txSt, _ := execInternalSimpleQuery(upConn, "RELEASE SAVEPOINT "+internalRewindSavepoint+";")
	if txSt == 0 {
		return 'T'
	}
	return txSt
}

func buildRowDeltasFromPreAndPost(
	op string,
	meta *TableMeta,
	preJSONRows []json.RawMessage,
	postJSONRows []json.RawMessage,
) ([]RewindRowDelta, error) {
	switch op {
	case "DELETE":
		deltas := make([]RewindRowDelta, 0, len(preJSONRows))
		for _, pre := range preJSONRows {
			pk, err := extractPKFromRowJSON(pre, meta.PKColumns)
			if err != nil {
				return nil, err
			}
			deltas = append(deltas, RewindRowDelta{
				PK:     pk,
				Before: pre,
			})
		}
		return deltas, nil

	case "INSERT":
		deltas := make([]RewindRowDelta, 0, len(postJSONRows))
		for _, post := range postJSONRows {
			pk, err := extractPKFromRowJSON(post, meta.PKColumns)
			if err != nil {
				return nil, err
			}
			deltas = append(deltas, RewindRowDelta{
				PK:    pk,
				After: post,
			})
		}
		return deltas, nil

	case "UPDATE":
		// Match by PK first (exact when PK unchanged); fallback to positional pairing if PK itself was updated.
		preByPK := make(map[string]json.RawMessage, len(preJSONRows))
		preList := make([]struct {
			key string
			pk  map[string]any
			raw json.RawMessage
		}, 0, len(preJSONRows))
		for _, pre := range preJSONRows {
			pk, err := extractPKFromRowJSON(pre, meta.PKColumns)
			if err != nil {
				return nil, err
			}
			k := pkSignatureKey(pk, meta.PKColumns)
			preByPK[k] = pre
			preList = append(preList, struct {
				key string
				pk  map[string]any
				raw json.RawMessage
			}{key: k, pk: pk, raw: pre})
		}

		usedPre := make(map[string]bool, len(preJSONRows))
		type unmatchedPost struct {
			afterPK map[string]any
			raw     json.RawMessage
		}
		var unmatched []unmatchedPost
		deltas := make([]RewindRowDelta, 0, len(postJSONRows))

		for _, post := range postJSONRows {
			afterPK, err := extractPKFromRowJSON(post, meta.PKColumns)
			if err != nil {
				return nil, err
			}
			k := pkSignatureKey(afterPK, meta.PKColumns)
			if preRaw, ok := preByPK[k]; ok && !usedPre[k] {
				usedPre[k] = true
				deltas = append(deltas, RewindRowDelta{
					PK:     afterPK,
					Before: preRaw,
					After:  post,
				})
			} else {
				unmatched = append(unmatched, unmatchedPost{afterPK: afterPK, raw: post})
			}
		}

		if len(unmatched) > 0 {
			var remPre []struct {
				pk  map[string]any
				raw json.RawMessage
			}
			for _, p := range preList {
				if !usedPre[p.key] {
					remPre = append(remPre, struct {
						pk  map[string]any
						raw json.RawMessage
					}{pk: p.pk, raw: p.raw})
				}
			}
			if len(remPre) != len(unmatched) {
				return nil, fmt.Errorf("pre-image/post-image row count mismatch during PK-mutating UPDATE (%d vs %d)", len(remPre), len(unmatched))
			}
			for i, u := range unmatched {
				deltas = append(deltas, RewindRowDelta{
					PK:      remPre[i].pk,
					AfterPK: u.afterPK,
					Before:  remPre[i].raw,
					After:   u.raw,
				})
			}
		}
		return deltas, nil

	default:
		return nil, fmt.Errorf("unsupported DML operation %q", op)
	}
}
