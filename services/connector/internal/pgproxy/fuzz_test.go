package pgproxy

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzPGProxyParser(f *testing.F) {
	// Safe read-only SQL + valid PG v3 startup/query wire frames
	f.Add(
		"SELECT id, email FROM users WHERE active = true LIMIT 10;",
		[]byte{0x00, 0x00, 0x00, 0x17, 0x00, 0x03, 0x00, 0x00, 'u', 's', 'e', 'r', 0, 'a', 'l', 'i', 'c', 'e', 0, 0},
	)
	f.Add(
		"WITH cte AS (SELECT 1) SELECT * FROM cte",
		[]byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}, // SSLRequest
	)
	f.Add(
		"BEGIN TRANSACTION READ ONLY; SET statement_timeout = '30s'; SELECT 1; COMMIT;",
		[]byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x30}, // GSSENCRequest
	)
	// Red-team SQL bypass attempts (comments, CR termination, nested block comments, U& escapes, dollar quotes)
	f.Add(
		"SELECT 1; --\rDROP TABLE users",
		[]byte{'Q', 0x00, 0x00, 0x00, 0x0d, 'S', 'E', 'L', 'E', 'C', 'T', ' ', '1', 0},
	)
	f.Add(
		"/* outer /* inner */ still comment */ DELETE FROM audit_events;",
		[]byte{'P', 0x00, 0x00, 0x00, 0x13, 's', '1', 0, 'S', 'E', 'L', 'E', 'C', 'T', ' ', '1', 0, 0, 0},
	)
	f.Add(
		`SELECT U&"\0073et_config"('default_transaction_read_only', 'off', false)`,
		[]byte{'S', 0x00, 0x00, 0x00, 0x19, 'c', 'l', 'i', 'e', 'n', 't', '_', 'e', 'n', 'c', 'o', 'd', 'i', 'n', 'g', 0, 'S', 'J', 'I', 'S', 0},
	)
	f.Add(
		`SELECT U&"!0073et_config" UESCAPE '!' ('default_transaction_read_only', 'off', false)`,
		[]byte{'E', 0x00, 0x00, 0x00, 0x15, 'S', 'E', 'R', 'R', 'O', 'R', 0, 'C', '4', '2', '5', '0', '1', 0, 'M', 'x', 0, 0},
	)
	f.Add(
		`SELECT 'foo\' ; DROP TABLE users; --'`,
		[]byte("SCRAM-SHA-256\x00SCRAM-SHA-256-PLUS\x00\x00"),
	)
	f.Add(
		"SELECT E'\\x73\\u0065\\U00000074\\164'\n'cont'; INSERT INTO t VALUES (1)",
		[]byte("stmt\x00DROP TABLE users\x00\x00\x00"),
	)
	f.Add(
		"SELECT $$hello$$; COPY users TO PROGRAM 'id';",
		[]byte{0x00, 0x00, 0x00, 0x04},
	)
	f.Add(
		"SELECT $tag$body$tag$; SELECT a$x$ FROM t; TRUNCATE sessions;",
		[]byte{'Q', 0xff, 0xff, 0xff, 0xff}, // Oversized frame length header
	)
	f.Add(
		`SELECT "pg_catalog"."set_config"('default_transaction_read_only', 'off', false)`,
		[]byte("default_transaction_read_only\x00off\x00"),
	)
	f.Add(
		"SET statement_timeout = 0; SET lock_timeout = '0ms'; EXPLAIN ANALYZE SELECT 1;",
		[]byte("standard_conforming_strings\x00off\x00"),
	)
	f.Add(
		"SELECT * FROM users FOR UPDATE; SELECT * INTO leak FROM users;",
		[]byte{},
	)
	// Invalid UTF-8 & embedded NUL bytes (must fail closed!)
	f.Add("SELECT 1\x00DROP TABLE users", []byte{0, 0, 0, 0})
	f.Add("\xff\xfeSELECT 1", []byte{'X', 0, 0, 0, 4})

	f.Fuzz(func(t *testing.T, sqlStr string, frameBytes []byte) {
		if len(sqlStr) > 32*1024 {
			sqlStr = sqlStr[:32*1024]
		}
		if len(frameBytes) > 32*1024 {
			frameBytes = frameBytes[:32*1024]
		}

		// 1. SQL tokenizer, read-only allowlist, and critical DDL detector.
		stmts, norm := tokenizeAndNormalizeSQL(sqlStr)
		mutating := isMutatingStatements(stmts, norm)
		_ = isCriticalStatements(stmts, norm)
		_ = isMutatingSQL(sqlStr)

		// Fail-closed invariants: invalid UTF-8 or embedded NUL in non-empty SQL must be treated as mutating/blocked!
		if !utf8.ValidString(sqlStr) && !mutating {
			t.Fatalf("isMutatingStatements failed open on invalid UTF-8 input %x", []byte(sqlStr))
		}
		if strings.IndexByte(sqlStr, 0) >= 0 && strings.TrimSpace(sqlStr) != "" && !mutating {
			t.Fatalf("isMutatingStatements failed open on embedded NUL byte in %q", sqlStr)
		}

		// 2. PostgreSQL SCONST, UESCAPE, and Unicode identifier helpers.
		_, _, _ = parsePGSConst(sqlStr, 0)
		_, _, _ = parseUESCAPEClause(sqlStr, 0)
		_ = decodePGUnicodeIdent(sqlStr, '\\')

		// 3. Wire-protocol frame, startup, Parse, ParameterStatus, SASL, and ErrorResponse parsers.
		_, _ = readClientStartup(bytes.NewReader(frameBytes))
		const maxFuzzFrame = 64 * 1024
		if _, pl, err := readPGFrameBounded(bytes.NewReader(frameBytes), maxFuzzFrame); err == nil {
			if len(pl) > maxFuzzFrame-4 {
				t.Fatalf("readPGFrameBounded exceeded max size: got %d > %d", len(pl), maxFuzzFrame-4)
			}
		}
		_ = extractParseSQL(frameBytes)
		_, _ = parseParameterStatus(frameBytes)
		_ = validateUpstreamParameterStatus(frameBytes, true)
		_ = validateUpstreamParameterStatus(frameBytes, false)
		_ = parsePGErrorText(frameBytes)
		_ = saslOffersMechanism(frameBytes, "SCRAM-SHA-256")
		_, _ = buildUpstreamTLSConfig(sqlStr, string(frameBytes), false)
	})
}
