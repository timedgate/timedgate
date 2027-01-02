package pgproxy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/timedgate/timedgate/pkg/grant"
)

// StmtClass categorizes every SQL statement entering pgproxy when DBWritePolicy.Mode == "guarded_dml".
type StmtClass int

const (
	StmtBlocked             StmtClass = iota
	StmtEmpty                         // whitespace / comment-only frame
	StmtReadOnly                      // SELECT, SHOW, EXPLAIN (non-ANALYZE), safe SET
	StmtTxBegin                       // BEGIN / START TRANSACTION
	StmtTxCommit                      // COMMIT / END
	StmtTxRollback                    // ROLLBACK / ABORT
	StmtSavepoint                     // SAVEPOINT <user_sp>
	StmtReleaseSavepoint              // RELEASE [SAVEPOINT] <user_sp>
	StmtRollbackToSavepoint           // ROLLBACK [WORK|TRANSACTION] TO [SAVEPOINT] <user_sp>
	StmtGuardedDML                    // Scoped single-table INSERT / UPDATE / DELETE
)

const internalSavepointPrefix = "__tg_"

// ClassifiedDML holds the parsed structure of a single-table Guarded DML statement,
// preserving exact slices into the original client SQL string so positional parameters ($1..$N)
// and string literals remain untouched when constructing bounded pre-image SELECT queries.
type ClassifiedDML struct {
	Op               string   // "INSERT" | "UPDATE" | "DELETE"
	Schema           string   // normalized lowercase schema (defaults to "public")
	Table            string   // normalized lowercase table
	RawTableExpr     string   // exact safe quoted identifier `"schema"."table"`
	Alias            string   // optional target table alias (raw identifier) if provided
	WhereSQL         string   // exact raw WHERE predicate substring (required for UPDATE & DELETE)
	UpdatedCols      []string // normalized lowercase column names in UPDATE SET (...)
	InsertCols       []string // normalized lowercase column names in INSERT INTO t (...)
	InsertTupleCount int      // number of VALUES (...) tuples in INSERT
	HasOnConflict    bool     // true for ON CONFLICT ... DO NOTHING (DO UPDATE is rejected)
	HasReturning     bool     // true if client SQL already ends with a RETURNING clause
	ReturningRaw     string   // exact raw RETURNING expression list (when HasReturning)
	BodyWithoutRet   string   // exact client SQL without trailing semicolon or RETURNING clause
}

// ClassificationResult is returned by ClassifyGuardedSQL.
type ClassificationResult struct {
	Class         StmtClass
	BlockReason   string
	SavepointName string         // populated for StmtSavepoint / StmtReleaseSavepoint / StmtRollbackToSavepoint
	DML           *ClassifiedDML // populated when Class == StmtGuardedDML
}

type sqlTokKind int

const (
	tokWord sqlTokKind = iota
	tokQuotedIdent
	tokStringLit
	tokParam
	tokPunct
	tokNumber
)

type sqlTok struct {
	kind  sqlTokKind
	raw   string // exact slice in input SQL
	val   string // unquoted identifier or uppercase keyword helper
	upper string // ASCII uppercase of val for keyword checks
	start int    // byte offset in input SQL
	end   int    // exclusive byte offset in input SQL
	depth int    // parenthesis nesting depth at token start
}

// scanSQLTokens performs a PostgreSQL scan.l-faithful lexical scan over a single statement,
// tracking parenthesis depth and exact byte offsets while failing closed on malformed quotes,
// control characters, invalid UTF-8, or Unicode-escaped identifiers (`U&"..."` / `U&'...'`).
func scanSQLTokens(sqlStr string) ([]sqlTok, int, error) {
	if !utf8.ValidString(sqlStr) {
		return nil, 0, errors.New("invalid UTF-8 in SQL statement")
	}
	if strings.IndexByte(sqlStr, 0) >= 0 {
		return nil, 0, errors.New("embedded NUL byte in SQL statement")
	}

	var toks []sqlTok
	n := len(sqlStr)
	depth := 0
	semiCount := 0

	for i := 0; i < n; {
		c := sqlStr[i]
		if isPGWhitespace(c) {
			i++
			continue
		}
		if c < 0x20 {
			return nil, 0, errors.New("unexpected ASCII control character in SQL statement")
		}
		if c == ';' {
			semiCount++
			i++
			// Allow trailing whitespace/comments after final ';', reject multi-statement DML
			restIdx, ok := skipPGWSAndComments(sqlStr, i)
			if !ok {
				return nil, 0, errors.New("unclosed block comment after semicolon")
			}
			if restIdx < n {
				// Another non-empty statement follows ';'
				return toks, semiCount + 1, nil
			}
			break
		}
		// Line comment --
		if c == '-' && i+1 < n && sqlStr[i+1] == '-' {
			i += 2
			for i < n && sqlStr[i] != '\n' && sqlStr[i] != '\r' {
				i++
			}
			continue
		}
		// Nested block comment /* ... */
		if c == '/' && i+1 < n && sqlStr[i+1] == '*' {
			cd := 1
			i += 2
			for i < n && cd > 0 {
				if i+1 < n && sqlStr[i] == '/' && sqlStr[i+1] == '*' {
					cd++
					i += 2
				} else if i+1 < n && sqlStr[i] == '*' && sqlStr[i+1] == '/' {
					cd--
					i += 2
				} else {
					i++
				}
			}
			if cd > 0 {
				return nil, 0, errors.New("unclosed block comment")
			}
			continue
		}
		// Reject Unicode-escaped literals/identifiers fail-closed (`U&'...'` / `U&"..."`)
		if (c == 'u' || c == 'U') && i+2 < n && sqlStr[i+1] == '&' && (sqlStr[i+2] == '\'' || sqlStr[i+2] == '"') {
			return nil, 0, errors.New("Unicode-escaped SQL identifiers/literals (U&) are rejected by TimedGate wire policy")
		}
		// Prefixed string literals E'...', B'...', X'...', N'...'
		if (c == 'e' || c == 'E' || c == 'b' || c == 'B' || c == 'x' || c == 'X' || c == 'n' || c == 'N') && i+1 < n && sqlStr[i+1] == '\'' {
			start := i
			allowBackslash := c == 'e' || c == 'E'
			i += 2
			closed := false
			for i < n {
				if sqlStr[i] == '\'' {
					if i+1 < n && sqlStr[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					if nextIdx, ok := skipPGQuoteContinue(sqlStr, i); ok {
						i = nextIdx + 1
						closed = false
						continue
					}
					closed = true
					break
				}
				if allowBackslash && sqlStr[i] == '\\' {
					if i+1 < n {
						i += 2
						continue
					}
					break
				}
				i++
			}
			if !closed {
				return nil, 0, errors.New("unclosed prefixed string literal")
			}
			toks = append(toks, sqlTok{kind: tokStringLit, raw: sqlStr[start:i], start: start, end: i, depth: depth})
			continue
		}
		// Standard single-quoted string literal '...'
		if c == '\'' {
			start := i
			i++
			closed := false
			for i < n {
				if sqlStr[i] == '\'' {
					if i+1 < n && sqlStr[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					if nextIdx, ok := skipPGQuoteContinue(sqlStr, i); ok {
						i = nextIdx + 1
						closed = false
						continue
					}
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, 0, errors.New("unclosed string literal")
			}
			toks = append(toks, sqlTok{kind: tokStringLit, raw: sqlStr[start:i], start: start, end: i, depth: depth})
			continue
		}
		// Double-quoted identifier "..."
		if c == '"' {
			start := i
			i++
			var identBuf strings.Builder
			closed := false
			for i < n {
				if sqlStr[i] == '"' {
					if i+1 < n && sqlStr[i+1] == '"' {
						identBuf.WriteByte('"')
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				identBuf.WriteByte(sqlStr[i])
				i++
			}
			if !closed || identBuf.Len() == 0 {
				return nil, 0, errors.New("unclosed or empty double-quoted identifier")
			}
			val := identBuf.String()
			toks = append(toks, sqlTok{
				kind:  tokQuotedIdent,
				raw:   sqlStr[start:i],
				val:   val,
				upper: strings.ToUpper(val),
				start: start,
				end:   i,
				depth: depth,
			})
			continue
		}
		// Unquoted identifier or keyword
		if isIdentStart(c) {
			start := i
			i++
			for i < n && isIdentCont(sqlStr[i]) {
				i++
			}
			val := sqlStr[start:i]
			toks = append(toks, sqlTok{
				kind:  tokWord,
				raw:   val,
				val:   strings.ToLower(val),
				upper: strings.ToUpper(val),
				start: start,
				end:   i,
				depth: depth,
			})
			continue
		}
		// Dollar-quoted literal or positional parameter $1..$N
		if c == '$' {
			start := i
			if i+1 < n && (sqlStr[i+1] == '$' || isDollarTagStart(sqlStr[i+1])) {
				tagEnd := i + 1
				if sqlStr[tagEnd] != '$' {
					tagEnd++
					for tagEnd < n && isDollarTagCont(sqlStr[tagEnd]) {
						tagEnd++
					}
				}
				if tagEnd < n && sqlStr[tagEnd] == '$' {
					tag := sqlStr[i : tagEnd+1]
					closeIdx := strings.Index(sqlStr[tagEnd+1:], tag)
					if closeIdx < 0 {
						return nil, 0, errors.New("unclosed dollar-quoted string literal")
					}
					i = tagEnd + 1 + closeIdx + len(tag)
					toks = append(toks, sqlTok{kind: tokStringLit, raw: sqlStr[start:i], start: start, end: i, depth: depth})
					continue
				}
			}
			if i+1 < n && sqlStr[i+1] >= '0' && sqlStr[i+1] <= '9' {
				i++
				for i < n && sqlStr[i] >= '0' && sqlStr[i] <= '9' {
					i++
				}
				toks = append(toks, sqlTok{
					kind:  tokParam,
					raw:   sqlStr[start:i],
					val:   sqlStr[start:i],
					upper: sqlStr[start:i],
					start: start,
					end:   i,
					depth: depth,
				})
				continue
			}
			toks = append(toks, sqlTok{kind: tokPunct, raw: "$", val: "$", upper: "$", start: start, end: start + 1, depth: depth})
			i++
			continue
		}
		// Numeric literal
		if c >= '0' && c <= '9' {
			start := i
			i++
			for i < n && ((sqlStr[i] >= '0' && sqlStr[i] <= '9') || sqlStr[i] == '.') {
				i++
			}
			toks = append(toks, sqlTok{kind: tokNumber, raw: sqlStr[start:i], val: sqlStr[start:i], upper: sqlStr[start:i], start: start, end: i, depth: depth})
			continue
		}
		// Parentheses & punctuation
		start := i
		ch := string(c)
		tokDepth := depth
		if c == '(' {
			depth++
		} else if c == ')' {
			if depth == 0 {
				return nil, 0, errors.New("unbalanced closing parenthesis in SQL statement")
			}
			depth--
			tokDepth = depth
		}
		toks = append(toks, sqlTok{kind: tokPunct, raw: ch, val: ch, upper: ch, start: start, end: start + 1, depth: tokDepth})
		i++
	}
	if depth != 0 {
		return nil, 0, errors.New("unclosed parenthesis in SQL statement")
	}
	return toks, 1, nil
}

func quotePGIdent(ident string) string {
	return `"` + strings.ReplaceAll(ident, `"`, `""`) + `"`
}

func isSafeASCIIIdent(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i == 0 {
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_') {
				return false
			}
		} else {
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
				return false
			}
		}
	}
	return true
}

func isIdentToken(t sqlTok) bool {
	return t.kind == tokWord || t.kind == tokQuotedIdent
}

func isKeyword(t sqlTok, kw string) bool {
	return t.kind == tokWord && t.upper == kw
}

var reservedClauseKeywords = map[string]bool{
	"SET": true, "WHERE": true, "FROM": true, "USING": true, "RETURNING": true,
	"VALUES": true, "DEFAULT": true, "SELECT": true, "ON": true, "ORDER": true,
	"LIMIT": true, "GROUP": true, "HAVING": true, "JOIN": true, "INNER": true,
	"LEFT": true, "RIGHT": true, "CROSS": true, "WINDOW": true, "FOR": true,
}

// ClassifyGuardedSQL classifies a client SQL payload under a v1.4 Guarded DML DBWritePolicy.
// It fails closed on DDL, TRUNCATE, COPY, MERGE, CALL, DO, multi-statement mutations, CTE mutations,
// side-effect functions, system catalogs, unapproved tables/ops, and UPDATE/DELETE without WHERE.
func ClassifyGuardedSQL(rawSQL string, policy *grant.DBWritePolicy) ClassificationResult {
	trimmed := strings.TrimSpace(rawSQL)
	if trimmed == "" {
		return ClassificationResult{Class: StmtEmpty}
	}

	stmts, normSQL := tokenizeAndNormalizeSQL(rawSQL)
	if strings.Contains(normSQL, "__UNCLOSED_") || strings.Contains(normSQL, "__UNICODE_") || strings.Contains(normSQL, "__INVALID_UTF8__") {
		return ClassificationResult{Class: StmtBlocked, BlockReason: "Malformed or Unicode-escaped SQL construct rejected by TimedGate wire parser."}
	}
	if len(stmts) == 0 {
		return ClassificationResult{Class: StmtEmpty}
	}

	// Never permit side-effect or dangerous server functions (set_config, dblink, lo_*, pg_terminate_backend, etc.)
	if reSideEffectFunctions.MatchString(normSQL) || isCriticalStatements(stmts, normSQL) {
		return ClassificationResult{Class: StmtBlocked, BlockReason: "TimedGate Guarded DML blocked DDL, administrative, or side-effect SQL construct."}
	}

	// Fast path: pure read-only queries (when none of the statements mutate or touch transaction state)
	if policy == nil || policy.Mode != grant.DBWriteModeGuardedDML {
		if isMutatingStatements(stmts, normSQL) {
			return ClassificationResult{Class: StmtBlocked, BlockReason: "TimedGate read-only database grant blocked non-allowlisted or mutating SQL statement."}
		}
		return ClassificationResult{Class: StmtReadOnly}
	}

	// Under Guarded DML, require 1 statement per frame if ANY statement is non-read-only or transaction control
	// so savepoint pre-image capture and delta buffering have deterministic 1:1 statement boundaries.
	toks, stmtCount, err := scanSQLTokens(rawSQL)
	if err != nil {
		return ClassificationResult{Class: StmtBlocked, BlockReason: "TimedGate wire parser rejected SQL: " + err.Error()}
	}
	if len(toks) == 0 {
		return ClassificationResult{Class: StmtEmpty}
	}
	if stmtCount > 1 {
		if !isMutatingStatements(stmts, normSQL) {
			// Pure multi-SELECT read-only batch is safe only if zero tx control keywords appear
			allPureSelect := true
			for _, st := range stmts {
				f := strings.Fields(strings.TrimLeft(st, "( \t\r\n"))
				if len(f) > 0 {
					u := strings.ToUpper(f[0])
					if u == "BEGIN" || u == "START" || u == "COMMIT" || u == "END" || u == "ROLLBACK" || u == "ABORT" || u == "SAVEPOINT" || u == "RELEASE" {
						allPureSelect = false
						break
					}
				}
			}
			if allPureSelect {
				return ClassificationResult{Class: StmtReadOnly}
			}
		}
		return ClassificationResult{
			Class:       StmtBlocked,
			BlockReason: "TimedGate Guarded DML requires one SQL statement per query frame for deterministic Rewind savepoint capture.",
		}
	}

	first := toks[0]
	if first.kind == tokPunct && first.raw == "(" {
		if !isMutatingStatements(stmts, normSQL) {
			return ClassificationResult{Class: StmtReadOnly}
		}
		return ClassificationResult{Class: StmtBlocked, BlockReason: "Parenthesized mutating SQL statements are blocked by TimedGate Guarded DML."}
	}
	if first.kind != tokWord {
		return ClassificationResult{Class: StmtBlocked, BlockReason: "Unexpected leading SQL token."}
	}

	switch first.upper {
	case "SELECT", "VALUES", "TABLE", "SHOW", "EXPLAIN", "SET":
		if !isMutatingStatements(stmts, normSQL) {
			return ClassificationResult{Class: StmtReadOnly}
		}
		return ClassificationResult{Class: StmtBlocked, BlockReason: "Statement rejected by TimedGate Guarded DML read/SET policy (SELECT INTO, FOR UPDATE, EXPLAIN ANALYZE, and unsafe SET are forbidden)."}

	case "WITH":
		// Allow pure read-only CTE SELECTs; reject data-modifying CTEs so multi-table writes cannot hide inside WITH!
		if !isMutatingStatements(stmts, normSQL) {
			return ClassificationResult{Class: StmtReadOnly}
		}
		return ClassificationResult{
			Class:       StmtBlocked,
			BlockReason: "TimedGate Guarded DML blocks data-modifying WITH CTEs; issue single-table INSERT, UPDATE, or DELETE statements directly.",
		}

	case "BEGIN", "START":
		for _, t := range toks[1:] {
			if t.kind == tokWord && (t.upper == "PREPARED" || t.upper == "DEFERRABLE") {
				// DEFERRABLE is fine, PREPARED is not; block two-phase PREPARED
				if t.upper == "PREPARED" {
					return ClassificationResult{Class: StmtBlocked, BlockReason: "Two-phase PREPARED transactions are blocked."}
				}
			}
		}
		return ClassificationResult{Class: StmtTxBegin}

	case "COMMIT", "END":
		for _, t := range toks[1:] {
			if isKeyword(t, "PREPARED") {
				return ClassificationResult{Class: StmtBlocked, BlockReason: "COMMIT PREPARED is blocked."}
			}
		}
		return ClassificationResult{Class: StmtTxCommit}

	case "ABORT":
		return ClassificationResult{Class: StmtTxRollback}

	case "ROLLBACK":
		// Distinguish full `ROLLBACK [WORK|TRANSACTION]` from `ROLLBACK [WORK|TRANSACTION] TO [SAVEPOINT] <name>`
		idx := 1
		if idx < len(toks) && (isKeyword(toks[idx], "WORK") || isKeyword(toks[idx], "TRANSACTION")) {
			idx++
		}
		if idx < len(toks) && isKeyword(toks[idx], "PREPARED") {
			return ClassificationResult{Class: StmtBlocked, BlockReason: "ROLLBACK PREPARED is blocked."}
		}
		if idx == len(toks) {
			return ClassificationResult{Class: StmtTxRollback}
		}
		if isKeyword(toks[idx], "TO") {
			idx++
			if idx < len(toks) && isKeyword(toks[idx], "SAVEPOINT") {
				idx++
			}
			if idx != len(toks)-1 || !isIdentToken(toks[idx]) || !isSafeASCIIIdent(toks[idx].val) {
				return ClassificationResult{Class: StmtBlocked, BlockReason: "Invalid SAVEPOINT identifier in ROLLBACK TO."}
			}
			sp := strings.ToLower(toks[idx].val)
			if strings.HasPrefix(sp, internalSavepointPrefix) {
				return ClassificationResult{Class: StmtBlocked, BlockReason: "Savepoint prefix __tg_ is reserved by TimedGate Rewind."}
			}
			return ClassificationResult{Class: StmtRollbackToSavepoint, SavepointName: sp}
		}
		return ClassificationResult{Class: StmtBlocked, BlockReason: "Unsupported ROLLBACK syntax."}

	case "SAVEPOINT":
		if len(toks) != 2 || !isIdentToken(toks[1]) || !isSafeASCIIIdent(toks[1].val) {
			return ClassificationResult{Class: StmtBlocked, BlockReason: "Invalid SAVEPOINT name."}
		}
		sp := strings.ToLower(toks[1].val)
		if strings.HasPrefix(sp, internalSavepointPrefix) {
			return ClassificationResult{Class: StmtBlocked, BlockReason: "Savepoint prefix __tg_ is reserved by TimedGate Rewind."}
		}
		return ClassificationResult{Class: StmtSavepoint, SavepointName: sp}

	case "RELEASE":
		idx := 1
		if idx < len(toks) && isKeyword(toks[idx], "SAVEPOINT") {
			idx++
		}
		if idx != len(toks)-1 || !isIdentToken(toks[idx]) || !isSafeASCIIIdent(toks[idx].val) {
			return ClassificationResult{Class: StmtBlocked, BlockReason: "Invalid RELEASE SAVEPOINT name."}
		}
		sp := strings.ToLower(toks[idx].val)
		if strings.HasPrefix(sp, internalSavepointPrefix) {
			return ClassificationResult{Class: StmtBlocked, BlockReason: "Savepoint prefix __tg_ is reserved by TimedGate Rewind."}
		}
		return ClassificationResult{Class: StmtReleaseSavepoint, SavepointName: sp}

	case "UPDATE":
		return classifyUpdateDML(rawSQL, toks, policy)
	case "DELETE":
		return classifyDeleteDML(rawSQL, toks, policy)
	case "INSERT":
		return classifyInsertDML(rawSQL, toks, policy)
	default:
		return ClassificationResult{
			Class:       StmtBlocked,
			BlockReason: fmt.Sprintf("Statement %q is blocked by TimedGate Guarded DML (only scoped single-table INSERT, UPDATE, DELETE, and SELECT are permitted).", first.upper),
		}
	}
}

func parseTargetTableRef(toks []sqlTok, idx int) (schema, table, alias string, nextIdx int, err error) {
	if idx < len(toks) && isKeyword(toks[idx], "ONLY") {
		idx++
	}
	if idx >= len(toks) || !isIdentToken(toks[idx]) {
		return "", "", "", idx, errors.New("expected target table name")
	}
	schema = "public"
	firstIdent := strings.ToLower(toks[idx].val)
	idx++
	if idx < len(toks) && toks[idx].kind == tokPunct && toks[idx].raw == "." {
		idx++
		if idx >= len(toks) || !isIdentToken(toks[idx]) {
			return "", "", "", idx, errors.New("expected table name after schema '.'")
		}
		schema = firstIdent
		table = strings.ToLower(toks[idx].val)
		idx++
	} else {
		table = firstIdent
	}
	if !isSafeASCIIIdent(schema) || !isSafeASCIIIdent(table) {
		return "", "", "", idx, fmt.Errorf("unsupported non-ASCII table identifier %s.%s", schema, table)
	}
	// Optional `*` inheritance suffix rejected so parent-child partition fans don't bypass single-table capture
	if idx < len(toks) && toks[idx].kind == tokPunct && toks[idx].raw == "*" {
		return "", "", "", idx, errors.New("table inheritance wildcard '*' is not permitted in Guarded DML")
	}
	// Optional `[AS] alias`
	if idx < len(toks) && isKeyword(toks[idx], "AS") {
		idx++
		if idx >= len(toks) || !isIdentToken(toks[idx]) || !isSafeASCIIIdent(toks[idx].val) {
			return "", "", "", idx, errors.New("expected valid table alias after AS")
		}
		alias = toks[idx].raw
		idx++
	} else if idx < len(toks) && isIdentToken(toks[idx]) && toks[idx].depth == 0 && !reservedClauseKeywords[toks[idx].upper] {
		if !isSafeASCIIIdent(toks[idx].val) {
			return "", "", "", idx, errors.New("invalid table alias identifier")
		}
		alias = toks[idx].raw
		idx++
	}
	return schema, table, alias, idx, nil
}

func splitTopLevelReturning(rawSQL string, toks []sqlTok, startIdx int) (retTokIdx int, hasRet bool, retRaw string, bodyWithoutRet string) {
	lastEnd := toks[len(toks)-1].end
	for i := startIdx; i < len(toks); i++ {
		if toks[i].depth == 0 && isKeyword(toks[i], "RETURNING") {
			if i+1 >= len(toks) {
				return i, true, "", strings.TrimSpace(rawSQL[:toks[i].start])
			}
			return i, true, strings.TrimSpace(rawSQL[toks[i+1].start:lastEnd]), strings.TrimSpace(rawSQL[:toks[i].start])
		}
	}
	return len(toks), false, "", strings.TrimSpace(rawSQL[:lastEnd])
}

func rejectNestedDMLTokens(toks []sqlTok, fromIdx int) string {
	for i := fromIdx; i < len(toks); i++ {
		if toks[i].kind != tokWord {
			continue
		}
		if toks[i].upper == "DO" && i+1 < len(toks) && isKeyword(toks[i+1], "NOTHING") {
			continue
		}
		switch toks[i].upper {
		case "INSERT", "UPDATE", "DELETE", "MERGE", "DROP", "TRUNCATE", "ALTER", "CREATE", "COPY", "CALL", "DO", "GRANT", "REVOKE", "LOCK":
			return fmt.Sprintf("nested %s keyword is forbidden inside Guarded DML", toks[i].upper)
		}
	}
	return ""
}

func classifyUpdateDML(rawSQL string, toks []sqlTok, policy *grant.DBWritePolicy) ClassificationResult {
	schema, table, alias, idx, err := parseTargetTableRef(toks, 1)
	if err != nil {
		return ClassificationResult{Class: StmtBlocked, BlockReason: "Invalid UPDATE target table: " + err.Error()}
	}
	if !policy.AllowsTableOp(schema, table, "UPDATE") {
		return ClassificationResult{
			Class:       StmtBlocked,
			BlockReason: fmt.Sprintf("TimedGate DBWritePolicy denies UPDATE on %s.%s.", schema, table),
		}
	}
	if bad := rejectNestedDMLTokens(toks, idx); bad != "" {
		return ClassificationResult{Class: StmtBlocked, BlockReason: bad}
	}
	if idx >= len(toks) || !isKeyword(toks[idx], "SET") {
		return ClassificationResult{Class: StmtBlocked, BlockReason: "Expected SET clause in UPDATE statement."}
	}
	setIdx := idx
	retIdx, hasRet, retRaw, bodyNoRet := splitTopLevelReturning(rawSQL, toks, setIdx+1)
	if hasRet && retRaw == "" {
		return ClassificationResult{Class: StmtBlocked, BlockReason: "Empty RETURNING clause in UPDATE."}
	}

	whereIdx := -1
	for i := setIdx + 1; i < retIdx; i++ {
		if toks[i].depth == 0 {
			if isKeyword(toks[i], "FROM") {
				return ClassificationResult{
					Class:       StmtBlocked,
					BlockReason: "TimedGate Guarded DML blocks multi-table UPDATE ... FROM joins; use WHERE col IN (SELECT ...) instead.",
				}
			}
			if isKeyword(toks[i], "WHERE") {
				whereIdx = i
				break
			}
		}
	}
	if whereIdx < 0 || whereIdx+1 >= retIdx {
		return ClassificationResult{
			Class:       StmtBlocked,
			BlockReason: "TimedGate Guarded DML blocks unbounded UPDATE without an explicit WHERE clause.",
		}
	}
	for i := whereIdx + 1; i < retIdx; i++ {
		if toks[i].depth == 0 && isKeyword(toks[i], "CURRENT") && i+1 < retIdx && isKeyword(toks[i+1], "OF") {
			return ClassificationResult{Class: StmtBlocked, BlockReason: "WHERE CURRENT OF cursor updates are not supported in Guarded DML."}
		}
	}

	// Extract updated target column names from SET assignments (handles `col = expr` and `(c1, c2) = (...)`)
	var updatedCols []string
	seenCols := make(map[string]bool)
	addCol := func(c string) {
		cl := strings.ToLower(c)
		if isSafeASCIIIdent(cl) && !seenCols[cl] {
			seenCols[cl] = true
			updatedCols = append(updatedCols, cl)
		}
	}
	atAssignmentLHS := true
	for i := setIdx + 1; i < whereIdx; i++ {
		t := toks[i]
		if t.depth == 0 && t.kind == tokPunct && t.raw == "," {
			atAssignmentLHS = true
			continue
		}
		if !atAssignmentLHS {
			continue
		}
		if t.depth == 0 && t.kind == tokPunct && t.raw == "(" {
			// Multi-column `SET (c1, c2) = ...`
			j := i + 1
			for j < whereIdx && !(toks[j].depth == 0 && toks[j].kind == tokPunct && toks[j].raw == ")") {
				if toks[j].depth == 1 && isIdentToken(toks[j]) {
					addCol(toks[j].val)
				}
				j++
			}
			atAssignmentLHS = false
			i = j
			continue
		}
		if t.depth == 0 && isIdentToken(t) {
			// Handle optional `alias.col = ...` vs `col = ...` vs `col[idx] = ...`
			colName := t.val
			if i+2 < whereIdx && toks[i+1].kind == tokPunct && toks[i+1].raw == "." && isIdentToken(toks[i+2]) {
				colName = toks[i+2].val
			}
			addCol(colName)
			atAssignmentLHS = false
		}
	}
	if len(updatedCols) == 0 {
		return ClassificationResult{Class: StmtBlocked, BlockReason: "Could not extract target columns from UPDATE SET clause."}
	}

	whereEnd := toks[retIdx-1].end
	whereSQL := strings.TrimSpace(rawSQL[toks[whereIdx+1].start:whereEnd])
	if whereSQL == "" {
		return ClassificationResult{Class: StmtBlocked, BlockReason: "Empty WHERE predicate in UPDATE."}
	}

	return ClassificationResult{
		Class: StmtGuardedDML,
		DML: &ClassifiedDML{
			Op:             "UPDATE",
			Schema:         schema,
			Table:          table,
			RawTableExpr:   quotePGIdent(schema) + "." + quotePGIdent(table),
			Alias:          alias,
			WhereSQL:       whereSQL,
			UpdatedCols:    updatedCols,
			HasReturning:   hasRet,
			ReturningRaw:   retRaw,
			BodyWithoutRet: bodyNoRet,
		},
	}
}

func classifyDeleteDML(rawSQL string, toks []sqlTok, policy *grant.DBWritePolicy) ClassificationResult {
	if len(toks) < 4 || !isKeyword(toks[1], "FROM") {
		return ClassificationResult{Class: StmtBlocked, BlockReason: "Expected DELETE FROM <table> WHERE <predicate>."}
	}
	schema, table, alias, idx, err := parseTargetTableRef(toks, 2)
	if err != nil {
		return ClassificationResult{Class: StmtBlocked, BlockReason: "Invalid DELETE target table: " + err.Error()}
	}
	if !policy.AllowsTableOp(schema, table, "DELETE") {
		return ClassificationResult{
			Class:       StmtBlocked,
			BlockReason: fmt.Sprintf("TimedGate DBWritePolicy denies DELETE on %s.%s.", schema, table),
		}
	}
	if bad := rejectNestedDMLTokens(toks, idx); bad != "" {
		return ClassificationResult{Class: StmtBlocked, BlockReason: bad}
	}

	retIdx, hasRet, retRaw, bodyNoRet := splitTopLevelReturning(rawSQL, toks, idx)
	if hasRet && retRaw == "" {
		return ClassificationResult{Class: StmtBlocked, BlockReason: "Empty RETURNING clause in DELETE."}
	}
	for i := idx; i < retIdx; i++ {
		if toks[i].depth == 0 && isKeyword(toks[i], "USING") {
			return ClassificationResult{
				Class:       StmtBlocked,
				BlockReason: "TimedGate Guarded DML blocks multi-table DELETE ... USING joins; use WHERE col IN (SELECT ...) instead.",
			}
		}
	}
	if idx >= retIdx || !isKeyword(toks[idx], "WHERE") || idx+1 >= retIdx {
		return ClassificationResult{
			Class:       StmtBlocked,
			BlockReason: "TimedGate Guarded DML blocks unbounded DELETE without an explicit WHERE clause.",
		}
	}
	for i := idx + 1; i < retIdx; i++ {
		if toks[i].depth == 0 && isKeyword(toks[i], "CURRENT") && i+1 < retIdx && isKeyword(toks[i+1], "OF") {
			return ClassificationResult{Class: StmtBlocked, BlockReason: "WHERE CURRENT OF cursor deletes are not supported in Guarded DML."}
		}
	}
	whereSQL := strings.TrimSpace(rawSQL[toks[idx+1].start:toks[retIdx-1].end])
	if whereSQL == "" {
		return ClassificationResult{Class: StmtBlocked, BlockReason: "Empty WHERE predicate in DELETE."}
	}

	return ClassificationResult{
		Class: StmtGuardedDML,
		DML: &ClassifiedDML{
			Op:             "DELETE",
			Schema:         schema,
			Table:          table,
			RawTableExpr:   quotePGIdent(schema) + "." + quotePGIdent(table),
			Alias:          alias,
			WhereSQL:       whereSQL,
			HasReturning:   hasRet,
			ReturningRaw:   retRaw,
			BodyWithoutRet: bodyNoRet,
		},
	}
}

func classifyInsertDML(rawSQL string, toks []sqlTok, policy *grant.DBWritePolicy) ClassificationResult {
	if len(toks) < 4 || !isKeyword(toks[1], "INTO") {
		return ClassificationResult{Class: StmtBlocked, BlockReason: "Expected INSERT INTO <table> ..."}
	}
	schema, table, alias, idx, err := parseTargetTableRef(toks, 2)
	if err != nil {
		return ClassificationResult{Class: StmtBlocked, BlockReason: "Invalid INSERT target table: " + err.Error()}
	}
	if !policy.AllowsTableOp(schema, table, "INSERT") {
		return ClassificationResult{
			Class:       StmtBlocked,
			BlockReason: fmt.Sprintf("TimedGate DBWritePolicy denies INSERT on %s.%s.", schema, table),
		}
	}
	if bad := rejectNestedDMLTokens(toks, idx); bad != "" {
		return ClassificationResult{Class: StmtBlocked, BlockReason: bad}
	}

	retIdx, hasRet, retRaw, bodyNoRet := splitTopLevelReturning(rawSQL, toks, idx)
	if hasRet && retRaw == "" {
		return ClassificationResult{Class: StmtBlocked, BlockReason: "Empty RETURNING clause in INSERT."}
	}

	// Optional column list `(c1, c2, ...)`
	var insertCols []string
	if idx < retIdx && toks[idx].depth == 0 && toks[idx].kind == tokPunct && toks[idx].raw == "(" {
		idx++
		for idx < retIdx && !(toks[idx].depth == 0 && toks[idx].kind == tokPunct && toks[idx].raw == ")") {
			if toks[idx].depth == 1 && isIdentToken(toks[idx]) {
				if !isSafeASCIIIdent(toks[idx].val) {
					return ClassificationResult{Class: StmtBlocked, BlockReason: "Invalid column identifier in INSERT column list."}
				}
				insertCols = append(insertCols, strings.ToLower(toks[idx].val))
			} else if !(toks[idx].depth == 1 && toks[idx].kind == tokPunct && toks[idx].raw == ",") {
				return ClassificationResult{Class: StmtBlocked, BlockReason: "Unexpected token in INSERT column list."}
			}
			idx++
		}
		if idx >= retIdx {
			return ClassificationResult{Class: StmtBlocked, BlockReason: "Unclosed INSERT column list."}
		}
		idx++ // consume ')'
	}

	// Reject OVERRIDING SYSTEM VALUE unless safe, and require VALUES (...) (block unbounded INSERT ... SELECT in v1.4)
	if idx < retIdx && isKeyword(toks[idx], "OVERRIDING") {
		for idx < retIdx && !isKeyword(toks[idx], "VALUE") {
			idx++
		}
		if idx < retIdx {
			idx++
		}
	}

	tupleCount := 0
	if idx < retIdx && isKeyword(toks[idx], "DEFAULT") && idx+1 < retIdx && isKeyword(toks[idx+1], "VALUES") {
		tupleCount = 1
		idx += 2
	} else if idx < retIdx && isKeyword(toks[idx], "VALUES") {
		idx++
		for idx < retIdx {
			if toks[idx].depth == 0 && isKeyword(toks[idx], "ON") {
				break
			}
			if toks[idx].depth == 0 && toks[idx].kind == tokPunct && toks[idx].raw == "(" {
				tupleCount++
				idx++
				for idx < retIdx && !(toks[idx].depth == 0 && toks[idx].kind == tokPunct && toks[idx].raw == ")") {
					idx++
				}
				if idx >= retIdx {
					return ClassificationResult{Class: StmtBlocked, BlockReason: "Unclosed VALUES tuple in INSERT."}
				}
				idx++
				if idx < retIdx && toks[idx].depth == 0 && toks[idx].kind == tokPunct && toks[idx].raw == "," {
					idx++
					continue
				}
				break
			} else {
				return ClassificationResult{Class: StmtBlocked, BlockReason: "Malformed VALUES clause in INSERT."}
			}
		}
	} else {
		return ClassificationResult{
			Class:       StmtBlocked,
			BlockReason: "TimedGate Guarded DML requires explicit INSERT ... VALUES (...); unbounded INSERT ... SELECT is blocked.",
		}
	}
	if tupleCount <= 0 {
		return ClassificationResult{Class: StmtBlocked, BlockReason: "INSERT VALUES contains zero tuples."}
	}

	hasOnConflict := false
	if idx < retIdx {
		if !isKeyword(toks[idx], "ON") || idx+1 >= retIdx || !isKeyword(toks[idx+1], "CONFLICT") {
			return ClassificationResult{Class: StmtBlocked, BlockReason: "Unexpected trailing tokens after INSERT VALUES."}
		}
		hasOnConflict = true
		sawDoNothing := false
		for j := idx + 2; j < retIdx; j++ {
			if toks[j].depth == 0 && isKeyword(toks[j], "DO") {
				if j+1 < retIdx && isKeyword(toks[j+1], "UPDATE") {
					return ClassificationResult{
						Class:       StmtBlocked,
						BlockReason: "TimedGate Guarded DML blocks ON CONFLICT DO UPDATE (which overwrites rows without WHERE pre-image capture); use ON CONFLICT DO NOTHING or explicit UPDATE ... WHERE.",
					}
				}
				if j+1 < retIdx && isKeyword(toks[j+1], "NOTHING") {
					sawDoNothing = true
				}
			}
		}
		if !sawDoNothing {
			return ClassificationResult{Class: StmtBlocked, BlockReason: "ON CONFLICT must specify DO NOTHING under Guarded DML."}
		}
	}

	return ClassificationResult{
		Class: StmtGuardedDML,
		DML: &ClassifiedDML{
			Op:               "INSERT",
			Schema:           schema,
			Table:            table,
			RawTableExpr:     quotePGIdent(schema) + "." + quotePGIdent(table),
			Alias:            alias,
			InsertCols:       insertCols,
			InsertTupleCount: tupleCount,
			HasOnConflict:    hasOnConflict,
			HasReturning:     hasRet,
			ReturningRaw:     retRaw,
			BodyWithoutRet:   bodyNoRet,
		},
	}
}

// ColumnMeta describes a table column discovered from pg_catalog.
type ColumnMeta struct {
	Name        string
	TypeName    string // formatted PostgreSQL type (e.g. "uuid", "integer", "timestamp with time zone", "jsonb")
	IsPK        bool
	IsGenerated bool // attgenerated != '' (STORED generated columns must be omitted from rewind INSERT/UPDATE!)
}

// TableMeta holds primary-key and column metadata for deterministic row-level CAS rewind.
type TableMeta struct {
	Schema        string
	Table         string
	Columns       []ColumnMeta
	ColTypeByName map[string]string
	PKColumns     []string
	GeneratedCols map[string]bool
}

// TableCatalogCache caches pg_catalog primary-key and column metadata per session.
type TableCatalogCache struct {
	mu    sync.RWMutex
	items map[string]*TableMeta
}

func NewTableCatalogCache() *TableCatalogCache {
	return &TableCatalogCache{
		items: make(map[string]*TableMeta),
	}
}

// Seed registers TableMeta directly (used in unit tests and synthetic catalog fixtures).
func (c *TableCatalogCache) Seed(meta *TableMeta) {
	if c == nil || meta == nil {
		return
	}
	if meta.ColTypeByName == nil {
		meta.ColTypeByName = make(map[string]string, len(meta.Columns))
		for _, col := range meta.Columns {
			meta.ColTypeByName[col.Name] = col.TypeName
		}
	}
	if meta.GeneratedCols == nil {
		meta.GeneratedCols = make(map[string]bool)
		for _, col := range meta.Columns {
			if col.IsGenerated {
				meta.GeneratedCols[col.Name] = true
			}
		}
	}
	key := strings.ToLower(meta.Schema) + "." + strings.ToLower(meta.Table)
	c.mu.Lock()
	c.items[key] = meta
	c.mu.Unlock()
}

// LookupOrIntrospect fetches TableMeta from cache or queries pg_catalog over upConn
// (caller must hold exclusive control of upConn with 0 in-flight frames!).
// Fails closed if the table does not exist or lacks a PRIMARY KEY.
func (c *TableCatalogCache) LookupOrIntrospect(upConn net.Conn, schema, table string) (*TableMeta, error) {
	normSchema := strings.ToLower(strings.TrimSpace(schema))
	normTable := strings.ToLower(strings.TrimSpace(table))
	if !isSafeASCIIIdent(normSchema) || !isSafeASCIIIdent(normTable) {
		return nil, fmt.Errorf("unsafe catalog lookup identifier %q.%q", schema, table)
	}
	key := normSchema + "." + normTable
	if c != nil {
		c.mu.RLock()
		cached, ok := c.items[key]
		c.mu.RUnlock()
		if ok {
			return cached, nil
		}
	}

	// Safe literal escaping: normSchema and normTable already match `^[a-z_][a-z0-9_]{0,62}$`
	q := fmt.Sprintf(
		"SELECT a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod), "+
			"CASE WHEN EXISTS ("+
			"SELECT 1 FROM pg_catalog.pg_index i "+
			"WHERE i.indrelid = c.oid AND i.indisprimary AND a.attnum = ANY(i.indkey)"+
			") THEN 't' ELSE 'f' END AS is_pk, "+
			"COALESCE(a.attgenerated, '') AS attgen "+
			"FROM pg_catalog.pg_class c "+
			"JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "+
			"JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid "+
			"WHERE n.nspname = '%s' AND c.relname = '%s' "+
			"AND a.attnum > 0 AND NOT a.attisdropped "+
			"ORDER BY a.attnum;",
		normSchema, normTable,
	)

	rows, _, _, err := execInternalSimpleQuery(upConn, q)
	if err != nil {
		return nil, fmt.Errorf("introspect pg_catalog for %s: %w", key, err)
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("table %s does not exist or is not visible to session database role", key)
	}

	meta := &TableMeta{
		Schema:        normSchema,
		Table:         normTable,
		ColTypeByName: make(map[string]string, len(rows)),
		GeneratedCols: make(map[string]bool),
	}
	for _, r := range rows {
		if len(r) < 4 {
			continue
		}
		colName := strings.ToLower(r[0])
		typeName := r[1]
		isPK := r[2] == "t" || r[2] == "true" || r[2] == "1"
		isGen := strings.TrimSpace(r[3]) != ""
		meta.Columns = append(meta.Columns, ColumnMeta{
			Name:        colName,
			TypeName:    typeName,
			IsPK:        isPK,
			IsGenerated: isGen,
		})
		meta.ColTypeByName[colName] = typeName
		if isPK {
			meta.PKColumns = append(meta.PKColumns, colName)
		}
		if isGen {
			meta.GeneratedCols[colName] = true
		}
	}
	if len(meta.PKColumns) == 0 {
		return nil, fmt.Errorf("TimedGate Rewind requires a PRIMARY KEY on %s to guarantee deterministic row-level undo", key)
	}

	if c != nil {
		c.Seed(meta)
	}
	return meta, nil
}

// execInternalSimpleQuery sends an internal Simple Query ('Q') to upConn and consumes all frames
// through ReadyForQuery ('Z'), returning decoded text rows, final CommandComplete tag, txStatus, and error.
// Internal 'T' and 'D' frames NEVER reach the downstream client!
func execInternalSimpleQuery(upConn net.Conn, sqlText string) (rows [][]string, cmdTag string, txStatus byte, err error) {
	payload := append([]byte(sqlText), 0)
	if werr := writePGFrame(upConn, 'Q', payload); werr != nil {
		return nil, "", 0, werr
	}
	var firstErr error
	for {
		mt, pl, rerr := readPGFrameBounded(upConn, maxBackendFrameSize)
		if rerr != nil {
			return nil, "", 0, rerr
		}
		switch mt {
		case 'D': // DataRow: int16 colCount + [int32 len + bytes]...
			row, derr := decodePGDataRowText(pl)
			if derr != nil && firstErr == nil {
				firstErr = derr
			} else if derr == nil {
				rows = append(rows, row)
			}
		case 'C': // CommandComplete: null-terminated tag
			cmdTag = strings.TrimSuffix(string(pl), "\x00")
		case 'E': // ErrorResponse
			if firstErr == nil {
				firstErr = errors.New(extractPGErrorMessage(pl))
			}
		case 'Z': // ReadyForQuery
			if len(pl) >= 1 {
				txStatus = pl[0]
			}
			return rows, cmdTag, txStatus, firstErr
		}
	}
}

func decodePGDataRowText(pl []byte) ([]string, error) {
	if len(pl) < 2 {
		return nil, errors.New("truncated PG DataRow header")
	}
	colCount := int(int16(binary.BigEndian.Uint16(pl[0:2])))
	if colCount < 0 || colCount > 4096 {
		return nil, fmt.Errorf("invalid PG DataRow column count %d", colCount)
	}
	out := make([]string, colCount)
	off := 2
	for i := 0; i < colCount; i++ {
		if off+4 > len(pl) {
			return nil, errors.New("truncated PG DataRow column length")
		}
		colLen := int32(binary.BigEndian.Uint32(pl[off : off+4]))
		off += 4
		if colLen == -1 {
			out[i] = ""
			continue
		}
		if colLen < 0 || off+int(colLen) > len(pl) {
			return nil, errors.New("invalid PG DataRow column payload length")
		}
		out[i] = string(pl[off : off+int(colLen)])
		off += int(colLen)
	}
	return out, nil
}

func extractPGErrorMessage(pl []byte) string {
	var code, msg, detail string
	for i := 0; i < len(pl) && pl[i] != 0; {
		fieldType := pl[i]
		i++
		end := bytes.IndexByte(pl[i:], 0)
		if end < 0 {
			break
		}
		val := string(pl[i : i+end])
		i += end + 1
		switch fieldType {
		case 'C':
			code = val
		case 'M':
			msg = val
		case 'D':
			detail = val
		}
	}
	if msg == "" {
		return "upstream PostgreSQL query error"
	}
	if detail != "" {
		return fmt.Sprintf("%s (%s): %s", msg, code, detail)
	}
	if code != "" {
		return fmt.Sprintf("%s (SQLSTATE %s)", msg, code)
	}
	return msg
}
