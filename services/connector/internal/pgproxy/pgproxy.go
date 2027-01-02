package pgproxy

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/timedgate/timedgate/pkg/grant"
)

const (
	sslRequestCode        = 80877103
	gssEncRequestCode     = 80877104
	protoVer30            = 196608
	maxFrontendFrameSize  = 4 * 1024 * 1024  // 4 MiB safety cap per client PG message
	maxBackendFrameSize   = 16 * 1024 * 1024 // 16 MiB safety cap per server PG message
	maxPGFrameSize        = maxBackendFrameSize
	maxPostAuthFrames     = 256
	maxPostAuthTotalBytes = 256 * 1024
)

var (
	errUnexpectedFrontendMessage = errors.New("unexpected PostgreSQL frontend message type")

	reCriticalSQL = regexp.MustCompile(`(?i)\b(` +
		`DROP\s+(?:TABLE|DATABASE|SCHEMA|ROLE|USER|VIEW|FUNCTION|TRIGGER|POLICY|EXTENSION|INDEX|MATERIALIZED\s+VIEW|OWNED)\b|` +
		`ALTER\s+(?:TABLE|DATABASE|SCHEMA|ROLE|USER|SYSTEM)\b|` +
		`TRUNCATE\b|` +
		`(?:GRANT|REVOKE)\b|` +
		`COPY\b[^;]*\b(?:TO\s+PROGRAM|FROM\s+PROGRAM|TO\s+'|FROM\s+')|` +
		`(?:pg_read_file|pg_read_binary_file|pg_write_file|pg_file_write|lo_import|lo_export|dblink_exec)\s*\(` +
		`)`)

	reForbiddenInReadOnly = regexp.MustCompile(`(?i)\b(INSERT|UPDATE|DELETE|MERGE|DROP|TRUNCATE|ALTER|CREATE|GRANT|REVOKE|VACUUM|REINDEX|CLUSTER|CALL|DO|LOCK|REFRESH|REASSIGN|COMMENT|DISCARD|RESET|COPY|EXECUTE|PREPARE|PREPARED|DEALLOCATE|LISTEN|NOTIFY|UNLISTEN|LOAD|IMPORT|SECURITY|UESCAPE)\b`)
	reSelectInto          = regexp.MustCompile(`(?i)\bINTO\s+(?:TEMP\s+|TEMPORARY\s+|UNLOGGED\s+|TABLE\s+)*[a-zA-Z0-9_\x80-\xff"']`)
	reLockingClause       = regexp.MustCompile(`(?i)\bFOR\s+(?:UPDATE|NO\s+KEY\s+UPDATE|SHARE|KEY\s+SHARE)\b`)
	reReadWriteTx         = regexp.MustCompile(`(?i)\bREAD\s+WRITE\b`)
	reExplainAnalyze      = regexp.MustCompile(`(?i)^\s*EXPLAIN\b[^;]*\bANALY[SZ]E\b`)
	reSafeClientSet       = regexp.MustCompile(`(?i)^\s*SET\s+(?:SESSION\s+|LOCAL\s+)?(?:APPLICATION_NAME|DATESTYLE|INTERVALSTYLE|TIMEZONE|TIME\s+ZONE|EXTRA_FLOAT_DIGITS|BYTEA_OUTPUT|STATEMENT_TIMEOUT|LOCK_TIMEOUT|IDLE_IN_TRANSACTION_SESSION_TIMEOUT|CLIENT_MIN_MESSAGES)\b`)
	reTimeoutSetPrefix    = regexp.MustCompile(`(?i)^\s*SET\s+(?:SESSION\s+|LOCAL\s+)?(?:STATEMENT_TIMEOUT|LOCK_TIMEOUT|IDLE_IN_TRANSACTION_SESSION_TIMEOUT)\b`)
	reTimeoutSetValue     = regexp.MustCompile(`(?i)^\s*SET\s+(?:SESSION\s+|LOCAL\s+)?(?:STATEMENT_TIMEOUT|LOCK_TIMEOUT|IDLE_IN_TRANSACTION_SESSION_TIMEOUT)\s*(?:=|\bTO\b)\s*(.+)$`)
	rePositiveInt         = regexp.MustCompile(`^[0-9]*[1-9][0-9]*$`)
	rePositiveTimeoutLit  = regexp.MustCompile(`(?i)^[ \t]*[+]?[0-9]*[1-9][0-9]*[ \t]*(?:ms|s|min|h|d)?[ \t]*$`)
	reSafeSetTxReadOnly   = regexp.MustCompile(`(?i)^\s*SET\s+(?:SESSION\s+CHARACTERISTICS\s+AS\s+)?TRANSACTION\s+READ\s+ONLY\s*$`)

	reSideEffectFunctions = regexp.MustCompile(`(?i)\b(` +
		`query_to_xml\w*|cursor_to_xml\w*|table_to_xml\w*|schema_to_xml\w*|database_to_xml\w*|` +
		`dblink\w*|` +
		`lo_\w+|loread|lowrite|` +
		`pg_read_\w+|pg_write_\w+|pg_file_\w+|pg_ls_\w+|pg_stat_file|pg_stat_reset\w*|pg_stat_statements_reset|` +
		`pg_advisory_\w+|pg_try_advisory_\w+|` +
		`pg_backup_\w+|pg_start_backup|pg_stop_backup|` +
		`pg_replication_\w+|pg_logical_\w+|pg_copy_\w+_replication_slot|pg_create_\w+_replication_slot|pg_drop_replication_slot|pg_sync_replication_slots|` +
		`pg_switch_wal|pg_wal_replay_\w+|pg_xlog_replay_\w+|pg_create_restore_point|pg_reload_conf|pg_rotate_logfile|pg_promote|pg_log_standby_snapshot|pg_export_snapshot|` +
		`pg_notify|pg_terminate_backend|pg_cancel_backend|pg_log_backend_memory_contexts|pg_import_system_collations|` +
		`brin_\w+|gin_clean_pending_list|` +
		`set_config|nextval|setval|currval|lastval` +
		`)\s*\(`)
)

// Options configures a single zero-custody PostgreSQL v3 wire-protocol session.
type Options struct {
	Username            string
	Password            []byte
	DefaultDB           string
	TargetHost          string
	CertFingerprint     string // Optional pinned SHA-256 hex fingerprint (leaf cert DER or SPKI DER)
	AllowInsecureTLS    bool   // Explicit opt-in for self-signed dev DBs without CertFingerprint
	ReadOnly            bool
	AutoKillCrit        bool
	UseUpstreamTLS      bool
	KillCh              <-chan struct{}
	OnQuery             func(elapsedMs int64, sqlText string, blocked bool, critical bool)
	WritePolicy         *grant.DBWritePolicy
	ActiveGrant         *grant.GrantPayload
	GrantVerifier       *grant.Verifier
	CatalogCache        *TableCatalogCache
	OnApprovalHold      func(hold ApprovalHoldNotice) ApprovalHoldNotice
	LookupApprovedToken func(sqlSHA256 string) *MutationApprovalEnvelope
	OnRewindBundle      func(artifact *SealedRewindArtifact) error
	EmitRewindNotices   bool // Emits PG NoticeResponse ('N') `TG_REWIND_POINT: {...}` before CommandComplete (auto-enabled for TimedGate-MCP)
}

// ServeSession bridges a downstream `psql` / GUI client (`clientConn`) to an upstream PostgreSQL
// server (`upstreamConn`), performing full upstream authentication (Cleartext over TLS, MD5, or SCRAM-SHA-256)
// in-VPC so the client NEVER possesses or transmits the database password, while logging all SQL
// statements and enforcing a scan.l-faithful Read-Only allowlist & DDL circuit breaker.
func ServeSession(clientConn, upstreamConn net.Conn, opts Options) (termReason string, err error) {
	defer clientConn.Close()
	defer upstreamConn.Close()
	defer func() {
		if len(opts.Password) > 0 {
			clear(opts.Password)
		}
	}()

	start := time.Now()
	var killedReason atomic.Value
	killedReason.Store("normal")
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-opts.KillCh:
			_ = clientConn.Close()
			_ = upstreamConn.Close()
		case <-done:
		}
	}()

	// 1. Read client GSSENCRequest / SSLRequest (if any) -> reply 'N', then StartupMessage.
	_ = clientConn.SetDeadline(time.Now().Add(20 * time.Second))
	startupParams, err := readClientStartup(clientConn)
	if err != nil {
		return "error", fmt.Errorf("read client PG startup: %w", err)
	}
	_ = clientConn.SetDeadline(time.Time{})

	clientDB := strings.TrimSpace(startupParams["database"])
	var targetDB string
	if opts.DefaultDB != "" {
		if clientDB != "" && clientDB != "timedgate" && clientDB != opts.DefaultDB {
			_ = sendPGError(clientConn, "28000", fmt.Sprintf("TimedGate grant is pinned to database %q; access to database %q is denied.", opts.DefaultDB, clientDB))
			return "error", fmt.Errorf("database pivot rejected: requested %q, pinned to %q", clientDB, opts.DefaultDB)
		}
		targetDB = opts.DefaultDB
	} else {
		targetDB = clientDB
		if targetDB == "" || targetDB == "timedgate" {
			targetDB = opts.Username
		}
	}

	// 2. Negotiate TLS with upstream RDS/PostgreSQL (fail-closed when UseUpstreamTLS == true!)
	upConn := upstreamConn
	tlsActive := false
	if opts.UseUpstreamTLS {
		_ = upConn.SetDeadline(time.Now().Add(10 * time.Second))
		if werr := writeSSLRequest(upConn); werr != nil {
			_ = sendPGError(clientConn, "08006", "TimedGate VPC Connector failed upstream TLS SSLRequest.")
			return "error", fmt.Errorf("upstream PG SSLRequest write failed: %w", werr)
		}
		var resp [1]byte
		if _, rerr := io.ReadFull(upConn, resp[:]); rerr != nil {
			_ = sendPGError(clientConn, "08006", "TimedGate VPC Connector failed reading upstream TLS response.")
			return "error", fmt.Errorf("upstream PG SSLRequest read failed: %w", rerr)
		}
		if resp[0] != 'S' {
			_ = sendPGError(clientConn, "08006", "Upstream PostgreSQL server refused required TLS encryption (SSLRequest returned N).")
			return "error", errors.New("upstream PostgreSQL refused required TLS (fail-closed against SSL-strip downgrade)")
		}
		tlsCfg, terr := buildUpstreamTLSConfig(opts.TargetHost, opts.CertFingerprint, opts.AllowInsecureTLS)
		if terr != nil {
			_ = sendPGError(clientConn, "08006", "Invalid upstream PostgreSQL TLS configuration: "+terr.Error())
			return "error", terr
		}
		tlsConn := tls.Client(upConn, tlsCfg)
		if herr := tlsConn.Handshake(); herr != nil {
			_ = sendPGError(clientConn, "08006", "Upstream PostgreSQL TLS certificate verification failed: "+herr.Error())
			return "error", fmt.Errorf("upstream PostgreSQL TLS handshake failed: %w", herr)
		}
		upConn = tlsConn
		tlsActive = true
		_ = upConn.SetDeadline(time.Time{})
	}

	// 3. Authenticate upstream using Vault-injected []byte password, then immediately scrub password bytes!
	_ = upConn.SetDeadline(time.Now().Add(20 * time.Second))
	postAuthFrames, err := authenticateUpstream(upConn, opts.Username, opts.Password, targetDB, startupParams, opts.ReadOnly, tlsActive)
	clear(opts.Password)
	if err != nil {
		_ = sendPGError(clientConn, "28P01", "TimedGate VPC Connector failed upstream PostgreSQL authentication: "+err.Error())
		return "error", err
	}
	// Reinforce standard_conforming_strings=on, client_encoding=UTF8, and (when ReadOnly)
	// engine-level Read-Only even behind connection poolers (PgBouncer) that strip startup `options`!
	if rerr := enforceUpstreamSessionSettings(upConn, opts.ReadOnly); rerr != nil {
		_ = sendPGError(clientConn, "42501", "TimedGate failed to lock upstream PostgreSQL session settings: "+rerr.Error())
		return "error", rerr
	}
	_ = upConn.SetDeadline(time.Time{})

	// 4. Send AuthenticationOk ('R', len=8, code=0) + upstream ParameterStatus/ReadyForQuery to client!
	var authOK [9]byte
	authOK[0] = 'R'
	binary.BigEndian.PutUint32(authOK[1:5], 8)
	binary.BigEndian.PutUint32(authOK[5:9], 0)
	if _, err := clientConn.Write(authOK[:]); err != nil {
		return "error", err
	}
	if _, err := clientConn.Write(postAuthFrames); err != nil {
		return "error", err
	}

	// 4b. v1.4 TimedGate Rewind Guarded DML mode: run deterministic synchronous savepoint + pre-image wire proxy.
	if !opts.ReadOnly && opts.WritePolicy != nil && opts.WritePolicy.Mode == grant.DBWriteModeGuardedDML {
		if strings.EqualFold(strings.TrimSpace(startupParams["application_name"]), "TimedGate-MCP") {
			opts.EmitRewindNotices = true
		}
		return serveGuardedDMLSession(clientConn, upConn, opts, start, &killedReason)
	}

	// 5. Bidirectional v3 Wire Proxy: Upstream -> Client (frame-atomic + ParameterStatus monitor), Client -> Upstream (allowlist firewall)
	var clientWriteMu sync.Mutex
	var lastTxStatus atomic.Uint32
	lastTxStatus.Store(uint32('I'))

	type pendingSync struct {
		sendErr bool
		errMsg  string
		done    chan struct{}
	}
	type pendingFlush struct {
		sendErr bool
		errMsg  string
		done    chan struct{}
	}
	type inFlightBatch struct {
		closes int
		sawErr bool
	}
	var (
		syncMu          sync.Mutex
		inFlightBatches []inFlightBatch
		openBatchCloses int
		openBatchSawErr bool
		pendingSyncReq  *pendingSync
		pendingFlushReq *pendingFlush
		drainWaitCh     chan struct{}
		upstreamDone    = make(chan struct{})
	)

	writeClient := func(msgType byte, payload []byte) error {
		clientWriteMu.Lock()
		defer clientWriteMu.Unlock()
		return writePGFrame(clientConn, msgType, payload)
	}
	writeClientErrAndReady := func(sqlState, message string, includeReady bool) {
		clientWriteMu.Lock()
		defer clientWriteMu.Unlock()
		_ = sendPGError(clientConn, sqlState, message)
		if includeReady {
			_ = sendReadyForQuery(clientConn, byte(lastTxStatus.Load()))
		}
	}
	waitInFlightZ := func() bool {
		syncMu.Lock()
		if len(inFlightBatches) == 0 {
			syncMu.Unlock()
			return true
		}
		ch := drainWaitCh
		if ch == nil {
			ch = make(chan struct{})
			drainWaitCh = ch
		}
		syncMu.Unlock()
		select {
		case <-ch:
			return true
		case <-upstreamDone:
			return false
		case <-opts.KillCh:
			return false
		}
	}

	errCh := make(chan error, 2)
	go func() {
		defer close(upstreamDone)
		for {
			mt, pl, uerr := readPGFrameBounded(upConn, maxBackendFrameSize)
			if uerr != nil {
				_ = clientConn.Close()
				errCh <- uerr
				return
			}
			// Monitor upstream ParameterStatus ('S'): enforce UTF8 client_encoding, standard_conforming_strings=on,
			// and (on ReadOnly grants) default_transaction_read_only=on!
			if mt == 'S' {
				if serr := validateUpstreamParameterStatus(pl, opts.ReadOnly); serr != nil {
					log.Printf("[pgproxy] terminating session on unsafe upstream ParameterStatus: %v", serr)
					killedReason.Store("ddl_guard_killed")
					_ = clientConn.SetWriteDeadline(time.Now().Add(150 * time.Millisecond))
					writeClientErrAndReady("42501", "TimedGate terminated session: "+serr.Error(), false)
					_ = clientConn.Close()
					_ = upConn.Close()
					errCh <- nil
					return
				}
			}
			// Handle CloseComplete ('3'): forward any client-originated Close responses in order,
			// and consume our synthetic flush-barrier CloseComplete to emit synthetic 'E' immediately.
			if mt == '3' {
				var pfBarrier *pendingFlush
				var alreadyErr bool
				syncMu.Lock()
				if len(inFlightBatches) > 0 {
					if inFlightBatches[0].closes > 0 {
						inFlightBatches[0].closes--
					}
				} else if openBatchCloses > 0 {
					openBatchCloses--
				} else if pendingFlushReq != nil {
					pfBarrier = pendingFlushReq
					pendingFlushReq = nil
					alreadyErr = openBatchSawErr
				}
				syncMu.Unlock()
				if pfBarrier != nil {
					var werr error
					if pfBarrier.sendErr && !alreadyErr {
						clientWriteMu.Lock()
						werr = sendPGError(clientConn, "42501", pfBarrier.errMsg)
						clientWriteMu.Unlock()
					}
					close(pfBarrier.done)
					if werr != nil {
						errCh <- werr
						return
					}
					continue
				}
			}
			var pfOnErr *pendingFlush
			if mt == 'E' {
				syncMu.Lock()
				if len(inFlightBatches) > 0 {
					inFlightBatches[0].sawErr = true
					inFlightBatches[0].closes = 0
				} else {
					openBatchSawErr = true
					openBatchCloses = 0
					if pendingFlushReq != nil {
						pfOnErr = pendingFlushReq
						pendingFlushReq = nil
					}
				}
				syncMu.Unlock()
			}
			if mt == 'Z' && len(pl) == 1 {
				lastTxStatus.Store(uint32(pl[0]))
			}
			var ps *pendingSync
			var drainCh chan struct{}
			var errAlreadySent bool
			if mt == 'Z' {
				syncMu.Lock()
				if len(inFlightBatches) > 0 {
					errAlreadySent = inFlightBatches[0].sawErr
					inFlightBatches = inFlightBatches[1:]
				} else {
					errAlreadySent = openBatchSawErr
					openBatchSawErr = false
					openBatchCloses = 0
				}
				if len(inFlightBatches) == 0 {
					if pendingSyncReq != nil {
						ps = pendingSyncReq
						pendingSyncReq = nil
					}
					if drainWaitCh != nil {
						drainCh = drainWaitCh
						drainWaitCh = nil
					}
				}
				syncMu.Unlock()
			}
			if ps != nil {
				clientWriteMu.Lock()
				var werr error
				if ps.sendErr && !errAlreadySent {
					werr = sendPGError(clientConn, "42501", ps.errMsg)
				}
				if werr == nil {
					werr = writePGFrame(clientConn, mt, pl)
				}
				clientWriteMu.Unlock()
				close(ps.done)
				if drainCh != nil {
					close(drainCh)
				}
				if werr != nil {
					errCh <- werr
					return
				}
				continue
			}
			if werr := writeClient(mt, pl); werr != nil {
				if pfOnErr != nil {
					close(pfOnErr.done)
				}
				if drainCh != nil {
					close(drainCh)
				}
				errCh <- werr
				return
			}
			if pfOnErr != nil {
				close(pfOnErr.done)
			}
			if drainCh != nil {
				close(drainCh)
			}
		}
	}()

	go func() {
		var inExtendedBatchBlocked bool
		var errSentOnFlush bool
		var forwardedInBatch bool

		drainOpenBatchForSimpleQuery := func() (sawErr bool, ok bool) {
			if !waitInFlightZ() {
				return false, false
			}
			syncMu.Lock()
			if openBatchSawErr {
				syncMu.Unlock()
				return true, true
			}
			if !forwardedInBatch {
				syncMu.Unlock()
				return false, true
			}
			pf := &pendingFlush{
				sendErr: false,
				done:    make(chan struct{}),
			}
			pendingFlushReq = pf
			syncMu.Unlock()
			if werr := writePGFrame(upConn, 'C', []byte("P__tg_flush_barrier__\x00")); werr != nil {
				syncMu.Lock()
				if pendingFlushReq == pf {
					pendingFlushReq = nil
				}
				syncMu.Unlock()
				return false, false
			}
			if werr := writePGFrame(upConn, 'H', nil); werr != nil {
				syncMu.Lock()
				if pendingFlushReq == pf {
					pendingFlushReq = nil
				}
				syncMu.Unlock()
				return false, false
			}
			select {
			case <-pf.done:
				syncMu.Lock()
				sawErr = openBatchSawErr
				syncMu.Unlock()
				return sawErr, true
			case <-upstreamDone:
				return false, false
			case <-opts.KillCh:
				return false, false
			}
		}

		syncAndEmitBlockedError := func(errMsg string) bool {
			forwardedInBatch = false
			ps := &pendingSync{
				sendErr: true,
				errMsg:  errMsg,
				done:    make(chan struct{}),
			}
			syncMu.Lock()
			inFlightBatches = append(inFlightBatches, inFlightBatch{
				closes: openBatchCloses,
				sawErr: openBatchSawErr,
			})
			openBatchCloses = 0
			openBatchSawErr = false
			pendingSyncReq = ps
			syncMu.Unlock()
			if werr := writePGFrame(upConn, 'S', nil); werr != nil {
				syncMu.Lock()
				if pendingSyncReq == ps {
					pendingSyncReq = nil
				}
				syncMu.Unlock()
				errCh <- werr
				return false
			}
			select {
			case <-ps.done:
				return true
			case <-upstreamDone:
				errCh <- io.EOF
				return false
			case <-opts.KillCh:
				errCh <- io.EOF
				return false
			}
		}

		for {
			msgType, payload, rerr := readPGFrameBounded(clientConn, maxFrontendFrameSize)
			if rerr != nil {
				errCh <- rerr
				return
			}
			if msgType == 'X' { // Client Terminate
				_ = writePGFrame(upConn, msgType, payload)
				errCh <- nil
				return
			}
			switch msgType {
			case 'Q': // Simple Query: null-terminated SQL string
				rawSQL := strings.TrimSuffix(string(payload), "\x00")
				sqlStr := strings.TrimSpace(rawSQL)
				stmts, normSQL := tokenizeAndNormalizeSQL(rawSQL)
				critical := isCriticalStatements(stmts, normSQL)
				blocked := opts.ReadOnly && isMutatingStatements(stmts, normSQL)
				if opts.OnQuery != nil && sqlStr != "" {
					opts.OnQuery(time.Since(start).Milliseconds(), sqlStr, blocked, critical)
				}
				if critical && opts.AutoKillCrit {
					killedReason.Store("ddl_guard_killed")
					_ = clientConn.SetWriteDeadline(time.Now().Add(150 * time.Millisecond))
					writeClientErrAndReady("42501", "TimedGate Active SQL Circuit Breaker terminated session on critical DDL/exfil statement.", false)
					_ = clientConn.Close()
					_ = upConn.Close()
					errCh <- nil
					return
				}
				if inExtendedBatchBlocked {
					// Virtual ignore_till_sync: discard 'Q' without emitting 'E'/'Z' or clearing
					// blocked batch state until Sync ('S') arrives.
					continue
				}
				syncMu.Lock()
				needDrain := forwardedInBatch || openBatchSawErr
				syncMu.Unlock()
				var sawErr bool
				if needDrain {
					var ok bool
					sawErr, ok = drainOpenBatchForSimpleQuery()
					if !ok {
						errCh <- io.EOF
						return
					}
				}
				if sawErr {
					// Upstream is already in ignore_till_sync, so PostgreSQL silently discards
					// 'Q' (whether allowed or blocked) without emitting 'E' or 'Z' until Sync ('S').
					continue
				}
				if blocked {
					if needDrain {
						if !syncAndEmitBlockedError("TimedGate read-only database grant blocked non-allowlisted or mutating SQL statement.") {
							return
						}
						continue
					}
					if !waitInFlightZ() {
						errCh <- io.EOF
						return
					}
					forwardedInBatch = false
					writeClientErrAndReady("42501", "TimedGate read-only database grant blocked non-allowlisted or mutating SQL statement.", true)
					continue
				}
				forwardedInBatch = false
				syncMu.Lock()
				inFlightBatches = append(inFlightBatches, inFlightBatch{
					closes: 0,
					sawErr: false,
				})
				openBatchCloses = 0
				openBatchSawErr = false
				syncMu.Unlock()
			case 'P': // Extended Query Parse: stmtName\0 + query\0 + int16 numParams...
				// Always inspect and audit 'P' frames (including AutoKillCrit) even if an earlier
				// statement in the same extended batch was already blocked!
				sqlStr := extractParseSQL(payload)
				stmts, normSQL := tokenizeAndNormalizeSQL(sqlStr)
				critical := isCriticalStatements(stmts, normSQL)
				blocked := opts.ReadOnly && isMutatingStatements(stmts, normSQL)
				if opts.OnQuery != nil && sqlStr != "" {
					opts.OnQuery(time.Since(start).Milliseconds(), sqlStr, blocked || inExtendedBatchBlocked, critical)
				}
				if critical && opts.AutoKillCrit {
					killedReason.Store("ddl_guard_killed")
					_ = clientConn.SetWriteDeadline(time.Now().Add(150 * time.Millisecond))
					writeClientErrAndReady("42501", "TimedGate Active SQL Circuit Breaker terminated session on critical DDL/exfil statement.", false)
					_ = clientConn.Close()
					_ = upConn.Close()
					errCh <- nil
					return
				}
				if inExtendedBatchBlocked {
					continue
				}
				if blocked {
					inExtendedBatchBlocked = true
					errSentOnFlush = false
					continue
				}
				forwardedInBatch = true
			case 'B', 'D', 'E', 'C': // Bind, Describe, Execute, Close in an extended batch
				if inExtendedBatchBlocked {
					continue
				}
				if msgType == 'C' {
					syncMu.Lock()
					openBatchCloses++
					syncMu.Unlock()
				}
				forwardedInBatch = true
			case 'H': // Flush: drivers (libpq/pgx/JDBC) await ParseComplete or ErrorResponse before Sync!
				if inExtendedBatchBlocked {
					if !errSentOnFlush {
						if forwardedInBatch {
							// Earlier allowed statements in this batch were sent to upConn: send an in-order
							// no-op portal Close barrier + Flush so upstream flushes all prior replies (1, 2, D, C,
							// and any legitimate client '3's) strictly BEFORE our synthetic 'E' is emitted — without
							// waiting for Sync ('S')!
							if !waitInFlightZ() {
								errCh <- io.EOF
								return
							}
							syncMu.Lock()
							if openBatchSawErr {
								syncMu.Unlock()
								errSentOnFlush = true
								continue
							}
							pf := &pendingFlush{
								sendErr: true,
								errMsg:  "TimedGate read-only database grant blocked mutating prepared SQL statement.",
								done:    make(chan struct{}),
							}
							pendingFlushReq = pf
							syncMu.Unlock()
							if werr := writePGFrame(upConn, 'C', []byte("P__tg_flush_barrier__\x00")); werr != nil {
								syncMu.Lock()
								if pendingFlushReq == pf {
									pendingFlushReq = nil
								}
								syncMu.Unlock()
								errCh <- werr
								return
							}
							if werr := writePGFrame(upConn, 'H', payload); werr != nil {
								syncMu.Lock()
								if pendingFlushReq == pf {
									pendingFlushReq = nil
								}
								syncMu.Unlock()
								errCh <- werr
								return
							}
							select {
							case <-pf.done:
								errSentOnFlush = true
							case <-upstreamDone:
								errCh <- io.EOF
								return
							case <-opts.KillCh:
								errCh <- io.EOF
								return
							}
							continue
						}
						if !waitInFlightZ() {
							errCh <- io.EOF
							return
						}
						errSentOnFlush = true
						writeClientErrAndReady("42501", "TimedGate read-only database grant blocked mutating prepared SQL statement.", false)
					}
					continue
				}
				forwardedInBatch = true
			case 'S': // Sync ends extended query batch
				if inExtendedBatchBlocked {
					wasForwarded := forwardedInBatch
					alreadyErrored := errSentOnFlush
					inExtendedBatchBlocked = false
					errSentOnFlush = false
					forwardedInBatch = false
					if wasForwarded {
						// Earlier allowed statements in this pipeline were sent to upConn: coordinate with the
						// upstream reader so ALL upstream replies for those statements are forwarded BEFORE our
						// synthetic ErrorResponse ('E') and the single ReadyForQuery ('Z')!
						ps := &pendingSync{
							sendErr: !alreadyErrored,
							errMsg:  "TimedGate read-only database grant blocked mutating prepared SQL statement.",
							done:    make(chan struct{}),
						}
						syncMu.Lock()
						inFlightBatches = append(inFlightBatches, inFlightBatch{
							closes: openBatchCloses,
							sawErr: openBatchSawErr,
						})
						openBatchCloses = 0
						openBatchSawErr = false
						pendingSyncReq = ps
						syncMu.Unlock()
						if werr := writePGFrame(upConn, 'S', payload); werr != nil {
							syncMu.Lock()
							if pendingSyncReq == ps {
								pendingSyncReq = nil
							}
							syncMu.Unlock()
							errCh <- werr
							return
						}
						select {
						case <-ps.done:
						case <-upstreamDone:
							errCh <- io.EOF
							return
						case <-opts.KillCh:
							errCh <- io.EOF
							return
						}
						continue
					}
					if !waitInFlightZ() {
						errCh <- io.EOF
						return
					}
					if !alreadyErrored {
						writeClientErrAndReady("42501", "TimedGate read-only database grant blocked mutating prepared SQL statement.", true)
					} else {
						clientWriteMu.Lock()
						_ = sendReadyForQuery(clientConn, byte(lastTxStatus.Load()))
						clientWriteMu.Unlock()
					}
					continue
				}
				forwardedInBatch = false
				syncMu.Lock()
				inFlightBatches = append(inFlightBatches, inFlightBatch{
					closes: openBatchCloses,
					sawErr: openBatchSawErr,
				})
				openBatchCloses = 0
				openBatchSawErr = false
				syncMu.Unlock()
			case 'F': // Fast-Path FunctionCall — unconditionally blocked (bypasses SQL parser/audit)
				if opts.OnQuery != nil {
					opts.OnQuery(time.Since(start).Milliseconds(), "[BLOCKED_FASTPATH_FUNCTION_CALL]", true, true)
				}
				if opts.AutoKillCrit {
					killedReason.Store("ddl_guard_killed")
					_ = clientConn.SetWriteDeadline(time.Now().Add(150 * time.Millisecond))
					writeClientErrAndReady("42501", "TimedGate Active SQL Circuit Breaker terminated session on blocked fast-path FunctionCall ('F').", false)
					_ = clientConn.Close()
					_ = upConn.Close()
					errCh <- nil
					return
				}
				if inExtendedBatchBlocked {
					// Virtual ignore_till_sync until Sync ('S') arrives.
					continue
				}
				syncMu.Lock()
				needDrain := forwardedInBatch || openBatchSawErr
				syncMu.Unlock()
				if needDrain {
					sawErr, ok := drainOpenBatchForSimpleQuery()
					if !ok {
						errCh <- io.EOF
						return
					}
					if sawErr {
						// Upstream is in ignore_till_sync; suppress spurious 'E'/'Z' until Sync ('S').
						continue
					}
					if !syncAndEmitBlockedError("TimedGate blocks PostgreSQL fast-path FunctionCall ('F') messages.") {
						return
					}
					continue
				}
				if !waitInFlightZ() {
					errCh <- io.EOF
					return
				}
				forwardedInBatch = false
				writeClientErrAndReady("42501", "TimedGate blocks PostgreSQL fast-path FunctionCall ('F') messages.", true)
				continue
			case 'd', 'c', 'f': // CopyData / CopyDone / CopyFail from client (COPY FROM STDIN)
				if opts.ReadOnly {
					continue
				}
			default:
				killedReason.Store("protocol_violation")
				_ = clientConn.SetWriteDeadline(time.Now().Add(150 * time.Millisecond))
				writeClientErrAndReady("08P01", fmt.Sprintf("TimedGate rejected unexpected PostgreSQL frontend message type %q (0x%02x).", msgType, msgType), false)
				errCh <- fmt.Errorf("%w: 0x%02x", errUnexpectedFrontendMessage, msgType)
				_ = clientConn.Close()
				_ = upConn.Close()
				return
			}

			if werr := writePGFrame(upConn, msgType, payload); werr != nil {
				errCh <- werr
				return
			}
		}
	}()

	err1 := <-errCh
	_ = clientConn.Close()
	_ = upConn.Close()
	err2 := <-errCh
	if errors.Is(err1, errUnexpectedFrontendMessage) {
		return killedReason.Load().(string), err1
	}
	if errors.Is(err2, errUnexpectedFrontendMessage) {
		return killedReason.Load().(string), err2
	}
	return killedReason.Load().(string), nil
}

func buildUpstreamTLSConfig(targetHost, pinnedFP string, allowInsecure bool) (*tls.Config, error) {
	cleanFP := normalizeHexFingerprint(pinnedFP)
	if strings.TrimSpace(pinnedFP) != "" && len(cleanFP) != 64 {
		return nil, fmt.Errorf("cert_fingerprint must be a 64-hex-character SHA-256 digest (got %q)", pinnedFP)
	}
	if cleanFP != "" {
		expectedBytes, err := hex.DecodeString(cleanFP)
		if err != nil || len(expectedBytes) != 32 {
			return nil, errors.New("invalid SHA-256 cert_fingerprint hex")
		}
		return &tls.Config{
			MinVersion:             tls.VersionTLS12,
			SessionTicketsDisabled: true,
			InsecureSkipVerify:     true, // #nosec G402 -- Leaf/SPKI SHA-256 verified deterministically via VerifyPeerCertificate with session resumption disabled.
			ServerName:             strings.TrimSpace(targetHost),
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 {
					return errors.New("upstream PostgreSQL presented zero TLS certificates")
				}
				leafSum := sha256.Sum256(rawCerts[0])
				if subtle.ConstantTimeCompare(leafSum[:], expectedBytes) == 1 {
					return nil
				}
				if parsed, perr := x509.ParseCertificate(rawCerts[0]); perr == nil {
					spkiSum := sha256.Sum256(parsed.RawSubjectPublicKeyInfo)
					if subtle.ConstantTimeCompare(spkiSum[:], expectedBytes) == 1 {
						return nil
					}
				}
				return fmt.Errorf("upstream PostgreSQL certificate SHA-256 %x did not match pinned cert_fingerprint", leafSum[:8])
			},
		}, nil
	}
	if allowInsecure {
		return &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, // #nosec G402 -- Explicit opt-in (AllowInsecureTLS=true) for self-signed dev DBs without CertFingerprint.
		}, nil
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: strings.TrimSpace(targetHost),
	}, nil
}

func normalizeHexFingerprint(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "sha256:")
	s = strings.TrimPrefix(s, "sha-256:")
	s = strings.ReplaceAll(s, ":", "")
	s = strings.ReplaceAll(s, " ", "")
	return s
}

func enforceUpstreamSessionSettings(conn net.Conn, readOnly bool) error {
	sqlCmd := "SET standard_conforming_strings = on; SET client_encoding = 'UTF8';"
	if readOnly {
		sqlCmd = "SET standard_conforming_strings = on; SET client_encoding = 'UTF8'; SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY;"
	}
	q := append([]byte(sqlCmd), 0)
	if err := writePGFrame(conn, 'Q', q); err != nil {
		return err
	}
	for {
		mt, pl, err := readPGFrameBounded(conn, maxBackendFrameSize)
		if err != nil {
			return err
		}
		if mt == 'E' {
			return errors.New(parsePGErrorText(pl))
		}
		if mt == 'S' {
			if serr := validateUpstreamParameterStatus(pl, readOnly); serr != nil {
				return serr
			}
		}
		if mt == 'Z' {
			return nil
		}
	}
}

func validateUpstreamParameterStatus(payload []byte, checkReadOnly bool) error {
	k, v := parseParameterStatus(payload)
	if strings.EqualFold(k, "client_encoding") && !strings.EqualFold(v, "UTF8") {
		return fmt.Errorf("upstream client_encoding is %q (must be UTF8)", v)
	}
	if strings.EqualFold(k, "standard_conforming_strings") && !strings.EqualFold(v, "on") {
		return fmt.Errorf("upstream standard_conforming_strings is %q (must be on)", v)
	}
	if checkReadOnly && strings.EqualFold(k, "default_transaction_read_only") && !strings.EqualFold(v, "on") {
		return fmt.Errorf("upstream default_transaction_read_only is %q (must be on)", v)
	}
	return nil
}

func parseParameterStatus(payload []byte) (string, string) {
	parts := bytes.SplitN(payload, []byte{0}, 3)
	if len(parts) < 2 {
		return "", ""
	}
	return string(parts[0]), string(parts[1])
}

func isCriticalStatements(stmts []string, fullNorm string) bool {
	if reCriticalSQL.MatchString(fullNorm) {
		return true
	}
	for _, st := range stmts {
		if reCriticalSQL.MatchString(st) {
			return true
		}
	}
	return false
}

func isMutatingSQL(sqlStr string) bool {
	if strings.TrimSpace(sqlStr) == "" {
		return false
	}
	stmts, norm := tokenizeAndNormalizeSQL(sqlStr)
	return isMutatingStatements(stmts, norm)
}

// isMutatingStatements enforces a strict statement-level Read-Only allowlist over scan.l-normalized SQL.
func isMutatingStatements(stmts []string, fullNorm string) bool {
	if strings.TrimSpace(fullNorm) == "" {
		return false
	}
	if strings.Contains(fullNorm, "__UNCLOSED_") || strings.Contains(fullNorm, "__UNICODE_") || strings.Contains(fullNorm, "__INVALID_UTF8__") {
		return true // Fail closed on malformed/unclosed lexical constructs, control bytes, invalid UTF-8, or Unicode-escaped identifiers (`U&"..."`)
	}
	for _, rawStmt := range stmts {
		st := strings.TrimSpace(rawStmt)
		if st == "" {
			continue
		}
		if !isAllowedReadOnlyStatement(st) {
			return true
		}
	}
	return false
}

func isAllowedReadOnlyStatement(st string) bool {
	if strings.Contains(st, "__UNCLOSED_") || strings.Contains(st, "__UNICODE_") || strings.Contains(st, "__INVALID_UTF8__") {
		return false
	}
	// Block all mutating keywords, SELECT INTO, FOR UPDATE/SHARE, READ WRITE, and side-effect functions!
	if reForbiddenInReadOnly.MatchString(st) ||
		reSelectInto.MatchString(st) ||
		reLockingClause.MatchString(st) ||
		reReadWriteTx.MatchString(st) ||
		reSideEffectFunctions.MatchString(st) {
		return false
	}

	// Strip leading parentheses for `(SELECT 1) UNION (SELECT 2)`
	trimmed := strings.TrimSpace(strings.TrimLeft(st, "( \t\r\n\f\v"))
	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return true
	}
	first := strings.ToUpper(fields[0])
	switch first {
	case "SELECT", "VALUES", "TABLE", "SHOW":
		return true
	case "WITH":
		// `reForbiddenInReadOnly` already verified zero INSERT/UPDATE/DELETE/MERGE CTEs exist anywhere in `st`!
		return strings.Contains(strings.ToUpper(st), "SELECT") || strings.Contains(strings.ToUpper(st), "VALUES")
	case "EXPLAIN":
		if reExplainAnalyze.MatchString(trimmed) {
			return false
		}
		return true
	case "BEGIN", "START":
		// `reReadWriteTx` already rejected `READ WRITE`!
		return true
	case "COMMIT", "END", "ROLLBACK", "ABORT", "SAVEPOINT", "RELEASE":
		if strings.Contains(strings.ToUpper(st), "PREPARED") {
			return false
		}
		return true
	case "SET":
		if reSafeSetTxReadOnly.MatchString(st) {
			return true
		}
		if !reSafeClientSet.MatchString(st) {
			return false
		}
		// Reject disabling statement/lock/idle timeouts via 0, '0', '0ms', DEFAULT, or escaped literals!
		if reTimeoutSetPrefix.MatchString(st) {
			m := reTimeoutSetValue.FindStringSubmatch(st)
			if len(m) < 2 {
				return false
			}
			val := strings.TrimSpace(m[1])
			if val == "''" || rePositiveInt.MatchString(val) {
				return true
			}
			return false
		}
		return true
	default:
		return false
	}
}

// isZeroOrNonPositiveTimeoutLiteral returns true unless a raw single-quoted string literal
// strictly matches a positive PostgreSQL timeout value (e.g. "5000", "30s", "500ms", "1min").
func isZeroOrNonPositiveTimeoutLiteral(raw string) bool {
	return !rePositiveTimeoutLit.MatchString(raw)
}

func stripSQLCommentsAndStrings(sqlStr string) string {
	_, norm := tokenizeAndNormalizeSQL(sqlStr)
	return norm
}

func isIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c >= 0x80
}

func isIdentCont(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9') || c == '$'
}

func isDollarTagStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c >= 0x80
}

func isDollarTagCont(c byte) bool {
	return isDollarTagStart(c) || (c >= '0' && c <= '9')
}

// tokenizeAndNormalizeSQL implements a PostgreSQL `scan.l`-faithful lexical pass (`standard_conforming_strings=on`):
//  1. Validates UTF-8 and fails closed on NUL (`0x00`) or unexpected ASCII control bytes (`< 0x20`).
//  2. Normalizes all PostgreSQL `scan.l` whitespace bytes (`' '`, `'\t'`, `'\n'`, `'\r'`, `'\f'`, `'\v'`) to ASCII `' '`
//     and terminates `--` line comments on both `\n` and `\r`.
//  3. Only honors `\` escapes inside `E'...'` / `e'...'` escape string literals (NOT inside standard `'...'` literals!).
//  4. Scans unquoted identifiers (`[A-Za-z_\x80-\xff][A-Za-z0-9_$\x80-\xff]*`) and double-quoted identifiers (`"..."`)
//     atomically so `$` inside `a$x$` CANNOT open a fake dollar-quoted literal.
//  5. Enforces PostgreSQL `$tag$` rules (initial char cannot be `[0-9]`; UTF-8 high bytes allowed) and fails closed on unclosed quotes/comments.
//  6. Unquotes simple ASCII double-quoted identifiers (`"set_config"` -> `set_config`) so `"pg_catalog"."set_config"(...)` cannot evade checks.
//  7. Splits top-level `;` statements accurately.
func tokenizeAndNormalizeSQL(sqlStr string) ([]string, string) {
	if !utf8.ValidString(sqlStr) {
		return []string{"__INVALID_UTF8__"}, "__INVALID_UTF8__"
	}

	var allOut strings.Builder
	var curStmt strings.Builder
	allOut.Grow(len(sqlStr))
	curStmt.Grow(len(sqlStr))
	var stmts []string

	emit := func(s string) {
		allOut.WriteString(s)
		curStmt.WriteString(s)
	}
	emitByte := func(b byte) {
		allOut.WriteByte(b)
		curStmt.WriteByte(b)
	}

	hasEmbeddedNul := strings.IndexByte(sqlStr, 0) >= 0

	n := len(sqlStr)
	for i := 0; i < n; {
		c := sqlStr[i]

		// 0. Normalize all PostgreSQL whitespace bytes (' ', '\t', '\n', '\r', '\f', '\v') to ASCII ' '
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v' {
			emitByte(' ')
			i++
			continue
		}
		// Fail closed on NUL (0x00) or any unexpected ASCII control byte < 0x20
		if c < 0x20 {
			emit(" __UNCLOSED_CONTROL__ ")
			i++
			continue
		}

		// 1. Top-level statement separator ';'
		if c == ';' {
			allOut.WriteByte(';')
			if s := strings.TrimSpace(curStmt.String()); s != "" {
				stmts = append(stmts, s)
			}
			curStmt.Reset()
			i++
			continue
		}

		// 2. Line comment -- (PostgreSQL scan.l terminates on BOTH '\n' and '\r'!)
		if c == '-' && i+1 < n && sqlStr[i+1] == '-' {
			i += 2
			for i < n && sqlStr[i] != '\n' && sqlStr[i] != '\r' {
				i++
			}
			emitByte(' ')
			continue
		}

		// 3. Nested block comment /* ... */
		if c == '/' && i+1 < n && sqlStr[i+1] == '*' {
			depth := 1
			i += 2
			for i < n && depth > 0 {
				if i+1 < n && sqlStr[i] == '/' && sqlStr[i+1] == '*' {
					depth++
					i += 2
				} else if i+1 < n && sqlStr[i] == '*' && sqlStr[i+1] == '/' {
					depth--
					i += 2
				} else {
					i++
				}
			}
			if depth > 0 {
				emit(" __UNCLOSED_COMMENT__ ")
				break
			}
			emitByte(' ')
			continue
		}

		// 4. Prefixed string literals: E'...' (backslash-escaped!), B'...', X'...', N'...', U&'...'
		if (c == 'e' || c == 'E' || c == 'b' || c == 'B' || c == 'x' || c == 'X' || c == 'n' || c == 'N') && i+1 < n && sqlStr[i+1] == '\'' {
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
				emit(" __UNCLOSED_STRING__ ")
				break
			}
			emit(" '__ESC_LIT__' ")
			continue
		}
		if (c == 'u' || c == 'U') && i+2 < n && sqlStr[i+1] == '&' && sqlStr[i+2] == '\'' {
			i += 3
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
				emit(" __UNCLOSED_STRING__ ")
				break
			}
			emit(" '__ESC_LIT__' ")
			continue
		}
		if (c == 'u' || c == 'U') && i+2 < n && sqlStr[i+1] == '&' && sqlStr[i+2] == '"' {
			i += 3
			var rawU strings.Builder
			closed := false
			for i < n {
				if sqlStr[i] == '"' {
					if i+1 < n && sqlStr[i+1] == '"' {
						rawU.WriteByte('"')
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				rawU.WriteByte(sqlStr[i])
				i++
			}
			if !closed {
				emit(" __UNCLOSED_IDENT__ ")
				break
			}
			escChar := byte('\\')
			if parsedEsc, nextIdx, ok := parseUESCAPEClause(sqlStr, i); ok {
				escChar = parsedEsc
				i = nextIdx
			}
			decoded := decodePGUnicodeIdent(rawU.String(), escChar)
			emit(" __UNICODE_IDENT__ " + decoded + " ")
			continue
		}

		// 5. Standard single-quoted literal '...' (`standard_conforming_strings = on`: `\` is NOT an escape!)
		if c == '\'' {
			i++
			var litBuf strings.Builder
			closed := false
			for i < n {
				if sqlStr[i] == '\'' {
					if i+1 < n && sqlStr[i+1] == '\'' {
						litBuf.WriteByte('\'')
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
					if isZeroOrNonPositiveTimeoutLiteral(litBuf.String()) {
						emit(" '__NONPOS_LIT__' ")
					} else {
						emit(" '' ")
					}
					break
				}
				litBuf.WriteByte(sqlStr[i])
				i++
			}
			if !closed {
				emit(" __UNCLOSED_STRING__ ")
				break
			}
			continue
		}

		// 6. Double-quoted identifier "..." (with "" escapes; normalize simple ASCII identifiers so "set_config" matches!)
		if c == '"' {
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
			if !closed {
				emit(" __UNCLOSED_IDENT__ ")
				break
			}
			rawIdent := identBuf.String()
			simpleASCII := len(rawIdent) > 0 && isIdentStart(rawIdent[0])
			for j := 0; simpleASCII && j < len(rawIdent); j++ {
				b := rawIdent[j]
				if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_') {
					simpleASCII = false
					break
				}
			}
			if simpleASCII {
				emit(" " + rawIdent + " ")
			} else {
				emit(` "ident" `)
			}
			continue
		}

		// 7. Unquoted identifier `[A-Za-z_\x80-\xff][A-Za-z0-9_$\x80-\xff]*` (consumes embedded `$` atomically!)
		if isIdentStart(c) {
			startIdx := i
			i++
			for i < n && isIdentCont(sqlStr[i]) {
				i++
			}
			emit(sqlStr[startIdx:i])
			continue
		}

		// 8. Dollar-quoted string literal `$$...$$` or `$tag$...$tag$` (tag CANNOT start with digit `[0-9]`!)
		if c == '$' {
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
						emit(" __UNCLOSED_DOLLAR__ ")
						break
					}
					i = tagEnd + 1 + closeIdx + len(tag)
					emit(" '__ESC_LIT__' ")
					continue
				}
			}
			// Positional parameter ($1, $2) or standalone $: emit safely without entering dollar-quote mode!
			emitByte('$')
			i++
			for i < n && sqlStr[i] >= '0' && sqlStr[i] <= '9' {
				emitByte(sqlStr[i])
				i++
			}
			continue
		}

		emitByte(c)
		i++
	}
	if hasEmbeddedNul {
		emit(" __UNCLOSED_CONTROL__ ")
	}
	if s := strings.TrimSpace(curStmt.String()); s != "" {
		stmts = append(stmts, s)
	}
	return stmts, allOut.String()
}

func isPGWhitespace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'
}

func skipPGWSAndComments(s string, i int) (int, bool) {
	n := len(s)
	for i < n {
		if isPGWhitespace(s[i]) {
			i++
			continue
		}
		if s[i] == '-' && i+1 < n && s[i+1] == '-' {
			i += 2
			for i < n && s[i] != '\n' && s[i] != '\r' {
				i++
			}
			continue
		}
		if s[i] == '/' && i+1 < n && s[i+1] == '*' {
			depth := 1
			i += 2
			for i < n && depth > 0 {
				if i+1 < n && s[i] == '/' && s[i+1] == '*' {
					depth++
					i += 2
				} else if i+1 < n && s[i] == '*' && s[i+1] == '/' {
					depth--
					i += 2
				} else {
					i++
				}
			}
			if depth > 0 {
				return i, false
			}
			continue
		}
		break
	}
	return i, true
}

// skipPGQuoteContinue implements PostgreSQL scan.l `{quotecontinue}`:
// skips ONLY PostgreSQL whitespace (' ', '\t', '\n', '\r', '\f', '\v') and `--` line comments
// (NEVER `/* ... */` block comments!), returning (pos, true) iff at least one newline ('\n' or '\r')
// was skipped and s[pos] == '\''.
func skipPGQuoteContinue(s string, i int) (int, bool) {
	n := len(s)
	pos := i
	sawNewline := false
	for pos < n {
		if isPGWhitespace(s[pos]) {
			if s[pos] == '\n' || s[pos] == '\r' {
				sawNewline = true
			}
			pos++
			continue
		}
		if s[pos] == '-' && pos+1 < n && s[pos+1] == '-' {
			pos += 2
			for pos < n && s[pos] != '\n' && s[pos] != '\r' {
				pos++
			}
			continue
		}
		break
	}
	if sawNewline && pos < n && s[pos] == '\'' {
		return pos, true
	}
	return i, false
}

func hexDigitVal(b byte) (rune, bool) {
	switch {
	case b >= '0' && b <= '9':
		return rune(b - '0'), true
	case b >= 'a' && b <= 'f':
		return rune(b-'a') + 10, true
	case b >= 'A' && b <= 'F':
		return rune(b-'A') + 10, true
	default:
		return 0, false
	}
}

// parsePGSConst parses all PostgreSQL SCONST literal forms (assuming standard_conforming_strings=on):
//  1. Plain single-quoted string '...' with SQL newline continuation and ” -> '
//  2. Escape string literal E'...' / e'...' with SQL newline continuation and backslash escapes
//  3. Dollar-quoted string $$...$$ or $tag$...$tag$
func parsePGSConst(s string, pos int) (string, int, bool) {
	n := len(s)
	if pos >= n {
		return "", pos, false
	}

	// 1. Plain single-quoted string '...' (with SQL newline continuation)
	if s[pos] == '\'' {
		var lit strings.Builder
		for {
			pos++ // skip opening '\''
			closed := false
			for pos < n {
				if s[pos] == '\'' {
					if pos+1 < n && s[pos+1] == '\'' {
						lit.WriteByte('\'')
						pos += 2
						continue
					}
					pos++
					closed = true
					break
				}
				lit.WriteByte(s[pos])
				pos++
			}
			if !closed {
				return "", pos, false
			}
			if nextPos, ok := skipPGQuoteContinue(s, pos); ok {
				pos = nextPos
				continue
			}
			return lit.String(), pos, true
		}
	}

	// 2. Escape string literal E'...' / e'...' (with SQL newline continuation)
	if (s[pos] == 'E' || s[pos] == 'e') && pos+1 < n && s[pos+1] == '\'' {
		pos++ // advance to opening '\''
		var lit strings.Builder
		for {
			pos++ // skip opening '\''
			closed := false
			for pos < n {
				if s[pos] == '\'' {
					if pos+1 < n && s[pos+1] == '\'' {
						lit.WriteByte('\'')
						pos += 2
						continue
					}
					pos++
					closed = true
					break
				}
				if s[pos] == '\\' {
					pos++
					if pos >= n {
						return "", pos, false
					}
					switch s[pos] {
					case 'b':
						lit.WriteByte('\b')
						pos++
					case 'f':
						lit.WriteByte('\f')
						pos++
					case 'n':
						lit.WriteByte('\n')
						pos++
					case 'r':
						lit.WriteByte('\r')
						pos++
					case 't':
						lit.WriteByte('\t')
						pos++
					case 'x':
						pos++
						if pos >= n {
							lit.WriteByte('x')
							break
						}
						v1, ok1 := hexDigitVal(s[pos])
						if !ok1 {
							lit.WriteByte('x')
							break
						}
						pos++
						val := v1
						if pos < n {
							if v2, ok2 := hexDigitVal(s[pos]); ok2 {
								val = (val << 4) | v2
								pos++
							}
						}
						if val == 0 {
							return "", pos, false
						}
						lit.WriteByte(byte(val))
					case 'u':
						pos++
						if pos+4 > n {
							return "", pos, false
						}
						var cp rune
						for k := 0; k < 4; k++ {
							v, ok := hexDigitVal(s[pos+k])
							if !ok {
								return "", pos, false
							}
							cp = (cp << 4) | v
						}
						if cp == 0 {
							return "", pos, false
						}
						pos += 4
						lit.WriteRune(cp)
					case 'U':
						pos++
						if pos+8 > n {
							return "", pos, false
						}
						var cp rune
						for k := 0; k < 8; k++ {
							v, ok := hexDigitVal(s[pos+k])
							if !ok {
								return "", pos, false
							}
							cp = (cp << 4) | v
						}
						if cp == 0 || cp > 0x10FFFF {
							return "", pos, false
						}
						pos += 8
						lit.WriteRune(cp)
					case '0', '1', '2', '3', '4', '5', '6', '7':
						val := int(s[pos] - '0')
						pos++
						for k := 0; k < 2 && pos < n && s[pos] >= '0' && s[pos] <= '7'; k++ {
							val = (val << 3) | int(s[pos]-'0')
							pos++
						}
						b := byte(val & 0xff)
						if b == 0 {
							return "", pos, false
						}
						lit.WriteByte(b)
					default:
						lit.WriteByte(s[pos])
						pos++
					}
					continue
				}
				lit.WriteByte(s[pos])
				pos++
			}
			if !closed {
				return "", pos, false
			}
			if nextPos, ok := skipPGQuoteContinue(s, pos); ok {
				pos = nextPos
				continue
			}
			return lit.String(), pos, true
		}
	}

	// 3. Dollar-quoted string $$...$$ or $tag$...$tag$
	if s[pos] == '$' && pos+1 < n && (s[pos+1] == '$' || isDollarTagStart(s[pos+1])) {
		tagEnd := pos + 1
		if s[tagEnd] != '$' {
			tagEnd++
			for tagEnd < n && isDollarTagCont(s[tagEnd]) {
				tagEnd++
			}
		}
		if tagEnd < n && s[tagEnd] == '$' {
			tag := s[pos : tagEnd+1]
			bodyStart := tagEnd + 1
			closeIdx := strings.Index(s[bodyStart:], tag)
			if closeIdx < 0 {
				return "", pos, false
			}
			return s[bodyStart : bodyStart+closeIdx], bodyStart + closeIdx + len(tag), true
		}
	}

	return "", pos, false
}

func isValidUESCAPEChar(b byte) bool {
	if b == 0 || b >= 0x80 {
		return false
	}
	if isPGWhitespace(b) || b == '"' || b == '+' {
		return false
	}
	if (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F') {
		return false
	}
	return true
}

func parseUESCAPEClause(s string, start int) (byte, int, bool) {
	n := len(s)
	pos, ok := skipPGWSAndComments(s, start)
	if !ok || pos+7 > n || !strings.EqualFold(s[pos:pos+7], "UESCAPE") {
		return 0, start, false
	}
	if pos+7 < n && isIdentCont(s[pos+7]) {
		return 0, start, false
	}
	pos, ok = skipPGWSAndComments(s, pos+7)
	if !ok || pos >= n {
		return 0, start, false
	}
	escStr, endPos, ok := parsePGSConst(s, pos)
	if !ok || len(escStr) != 1 || !isValidUESCAPEChar(escStr[0]) {
		return 0, start, false
	}
	return escStr[0], endPos, true
}

func decodePGUnicodeIdent(s string, esc byte) string {
	var out strings.Builder
	for i := 0; i < len(s); {
		if s[i] == esc && i+1 < len(s) {
			if s[i+1] == esc {
				out.WriteByte(esc)
				i += 2
				continue
			}
			if s[i+1] == '+' && i+8 <= len(s) {
				var cp rune
				ok := true
				for k := 0; k < 6; k++ {
					v, hok := hexDigitVal(s[i+2+k])
					if !hok {
						ok = false
						break
					}
					cp = (cp << 4) | v
				}
				if ok && cp > 0 && cp <= 0x10FFFF {
					out.WriteRune(cp)
					i += 8
					continue
				}
			} else if i+5 <= len(s) {
				var cp rune
				ok := true
				for k := 0; k < 4; k++ {
					v, hok := hexDigitVal(s[i+1+k])
					if !hok {
						ok = false
						break
					}
					cp = (cp << 4) | v
				}
				if ok && cp > 0 {
					out.WriteRune(cp)
					i += 5
					continue
				}
			}
		}
		out.WriteByte(s[i])
		i++
	}
	res := out.String()
	if res == "" || !isIdentStart(res[0]) {
		return `"ident"`
	}
	for j := 0; j < len(res); j++ {
		b := res[j]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_') {
			return `"ident"`
		}
	}
	return res
}

func extractParseSQL(payload []byte) string {
	idx := bytes.IndexByte(payload, 0)
	if idx < 0 || idx+1 >= len(payload) {
		return ""
	}
	rest := payload[idx+1:]
	end := bytes.IndexByte(rest, 0)
	if end < 0 {
		return strings.TrimSpace(string(rest))
	}
	return strings.TrimSpace(string(rest[:end]))
}

func readClientStartup(r io.Reader) (map[string]string, error) {
	for i := 0; i < 4; i++ {
		var hdr [8]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, err
		}
		length := int(binary.BigEndian.Uint32(hdr[0:4]))
		code := int(binary.BigEndian.Uint32(hdr[4:8]))
		if length == 8 && (code == sslRequestCode || code == gssEncRequestCode) {
			if w, ok := r.(io.Writer); ok {
				if _, err := w.Write([]byte{'N'}); err != nil {
					return nil, err
				}
			}
			continue
		}
		if code != protoVer30 || length < 8 || length > 65536 {
			return nil, fmt.Errorf("unsupported PG startup protocol code=%d len=%d", code, length)
		}
		var bodyBuf bytes.Buffer
		if length > 8 {
			if _, err := io.CopyN(&bodyBuf, r, int64(length-8)); err != nil {
				return nil, err
			}
		}
		body := bodyBuf.Bytes()
		params := make(map[string]string)
		parts := bytes.Split(body, []byte{0})
		for j := 0; j+1 < len(parts); j += 2 {
			k := string(parts[j])
			if k == "" {
				break
			}
			params[k] = string(parts[j+1])
		}
		return params, nil
	}
	return nil, errors.New("exceeded GSSENCRequest/SSLRequest startup rounds")
}

func writeSSLRequest(w io.Writer) error {
	var b [8]byte
	binary.BigEndian.PutUint32(b[0:4], 8)
	binary.BigEndian.PutUint32(b[4:8], sslRequestCode)
	_, err := w.Write(b[:])
	return err
}

func authenticateUpstream(conn net.Conn, user string, pass []byte, dbName string, clientParams map[string]string, readOnly, tlsActive bool) ([]byte, error) {
	var body bytes.Buffer
	var ver [4]byte
	binary.BigEndian.PutUint32(ver[:], protoVer30)
	body.Write(ver[:])
	writeKV := func(k, v string) {
		body.WriteString(k)
		body.WriteByte(0)
		body.WriteString(v)
		body.WriteByte(0)
	}
	writeKV("user", user)
	writeKV("database", dbName)
	if app := clientParams["application_name"]; app != "" {
		writeKV("application_name", app)
	} else {
		writeKV("application_name", "TimedGate-ZeroCustody-Proxy")
	}
	// Always pin client_encoding=UTF8 (never forward non-UTF8 multi-byte encodings like SJIS/GBK/BIG5!)
	writeKV("client_encoding", "UTF8")
	if readOnly {
		writeKV("options", "-c standard_conforming_strings=on -c default_transaction_read_only=on")
	} else {
		writeKV("options", "-c standard_conforming_strings=on")
	}
	body.WriteByte(0)

	var lenHdr [4]byte
	binary.BigEndian.PutUint32(lenHdr[:], uint32(body.Len()+4))
	if _, err := conn.Write(lenHdr[:]); err != nil {
		return nil, err
	}
	if _, err := conn.Write(body.Bytes()); err != nil {
		return nil, err
	}

	var scram *scramClient
	defer func() {
		if scram != nil && len(scram.password) > 0 {
			clear(scram.password)
		}
	}()
	var postAuth bytes.Buffer

	for authFrames := 0; authFrames < 32; authFrames++ {
		mtype, payload, err := readPGFrameBounded(conn, maxPostAuthTotalBytes)
		if err != nil {
			return nil, err
		}
		switch mtype {
		case 'E':
			return nil, fmt.Errorf("upstream error: %s", parsePGErrorText(payload))
		case 'R':
			if len(payload) < 4 {
				return nil, errors.New("short Authentication frame")
			}
			authType := binary.BigEndian.Uint32(payload[0:4])
			switch authType {
			case 0: // AuthenticationOk — collect ParameterStatus/BackendKeyData until ReadyForQuery ('Z')
				if scram != nil && !scram.verified {
					return nil, errors.New("upstream sent AuthenticationOk without completing SCRAM-SHA-256 server signature verification")
				}
				postAuthCount := 0
				for {
					mt2, pl2, err2 := readPGFrameBounded(conn, maxPostAuthTotalBytes)
					if err2 != nil {
						return nil, err2
					}
					if mt2 == 'E' {
						return nil, fmt.Errorf("upstream post-auth error: %s", parsePGErrorText(pl2))
					}
					if mt2 == 'S' {
						if serr := validateUpstreamParameterStatus(pl2, false); serr != nil {
							return nil, serr
						}
					}
					postAuthCount++
					if postAuthCount > maxPostAuthFrames || postAuth.Len()+5+len(pl2) > maxPostAuthTotalBytes {
						return nil, errors.New("upstream exceeded post-authentication startup frame limit")
					}
					_ = writePGFrame(&postAuth, mt2, pl2)
					if mt2 == 'Z' {
						return postAuth.Bytes(), nil
					}
				}
			case 3: // AuthenticationCleartextPassword — strictly refused over plaintext TCP!
				if !tlsActive {
					return nil, errors.New("refusing PostgreSQL AuthenticationCleartextPassword without active upstream TLS")
				}
				pw := make([]byte, len(pass)+1)
				copy(pw, pass)
				err := writePGFrame(conn, 'p', pw)
				clear(pw)
				if err != nil {
					return nil, err
				}
			case 5: // AuthenticationMD5Password
				if len(payload) < 8 {
					return nil, errors.New("short MD5 salt")
				}
				salt := payload[4:8]
				in1 := make([]byte, 0, len(pass)+len(user))
				in1 = append(in1, pass...)
				in1 = append(in1, []byte(user)...)
				h1 := md5.Sum(in1)
				clear(in1)
				h2 := md5.Sum(append([]byte(hex.EncodeToString(h1[:])), salt...))
				var pw bytes.Buffer
				pw.WriteString("md5" + hex.EncodeToString(h2[:]))
				pw.WriteByte(0)
				if err := writePGFrame(conn, 'p', pw.Bytes()); err != nil {
					return nil, err
				}
			case 10: // AuthenticationSASL (SCRAM-SHA-256)
				if !saslOffersMechanism(payload[4:], "SCRAM-SHA-256") {
					return nil, errors.New("upstream PostgreSQL SASL did not offer SCRAM-SHA-256")
				}
				scram = newSCRAMClient(pass)
				clientFirst := scram.clientFirstMessage()
				var saslInit bytes.Buffer
				saslInit.WriteString("SCRAM-SHA-256")
				saslInit.WriteByte(0)
				var clen [4]byte
				binary.BigEndian.PutUint32(clen[:], uint32(len(clientFirst)))
				saslInit.Write(clen[:])
				saslInit.Write(clientFirst)
				if err := writePGFrame(conn, 'p', saslInit.Bytes()); err != nil {
					return nil, err
				}
			case 11: // AuthenticationSASLContinue
				if scram == nil {
					return nil, errors.New("unexpected SASLContinue")
				}
				clientFinal, serr := scram.clientFinalMessage(payload[4:])
				if serr != nil {
					return nil, serr
				}
				if err := writePGFrame(conn, 'p', clientFinal); err != nil {
					return nil, err
				}
			case 12: // AuthenticationSASLFinal
				if scram == nil {
					return nil, errors.New("unexpected SASLFinal without active SCRAM handshake")
				}
				if serr := scram.verifyServerFinal(payload[4:]); serr != nil {
					return nil, serr
				}
			default:
				return nil, fmt.Errorf("unsupported PostgreSQL auth method %d", authType)
			}
		}
	}
	return nil, errors.New("exceeded maximum PostgreSQL authentication handshake frames")
}

func saslOffersMechanism(raw []byte, target string) bool {
	for len(raw) > 0 {
		idx := bytes.IndexByte(raw, 0)
		if idx < 0 {
			return string(raw) == target
		}
		mech := string(raw[:idx])
		if mech == "" {
			break
		}
		if mech == target {
			return true
		}
		raw = raw[idx+1:]
	}
	return false
}

// --- RFC 5802 / PostgreSQL SCRAM-SHA-256 Implementation ---

type scramClient struct {
	password        []byte
	clientNonce     string
	clientFirstBare string
	expectedSrvSig  []byte
	verified        bool
}

func newSCRAMClient(password []byte) *scramClient {
	nb := make([]byte, 18)
	_, _ = rand.Read(nb)
	pwCopy := make([]byte, len(password))
	copy(pwCopy, password)
	return &scramClient{
		password:    pwCopy,
		clientNonce: base64.StdEncoding.EncodeToString(nb),
	}
}

func (s *scramClient) clientFirstMessage() []byte {
	s.clientFirstBare = "n=,r=" + s.clientNonce
	return []byte("n,," + s.clientFirstBare)
}

func (s *scramClient) clientFinalMessage(serverFirst []byte) ([]byte, error) {
	sf := string(serverFirst)
	var fullNonce, saltB64 string
	var iter int
	var iterErr error
	var hasIter bool
	for _, part := range strings.Split(sf, ",") {
		switch {
		case strings.HasPrefix(part, "r="):
			fullNonce = part[2:]
		case strings.HasPrefix(part, "s="):
			saltB64 = part[2:]
		case strings.HasPrefix(part, "i="):
			iter, iterErr = strconv.Atoi(part[2:])
			hasIter = true
		}
	}
	if !strings.HasPrefix(fullNonce, s.clientNonce) || len(fullNonce) <= len(s.clientNonce) ||
		saltB64 == "" || !hasIter || iterErr != nil || iter < 4096 || iter > 100000 {
		return nil, errors.New("invalid SCRAM-SHA-256 server-first parameters")
	}
	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil || len(salt) == 0 {
		return nil, errors.New("invalid SCRAM-SHA-256 server-first salt")
	}
	saltedPass := pbkdf2SHA256(s.password, salt, iter)
	clear(s.password)
	clientKey := hmacSHA256Bytes(saltedPass, []byte("Client Key"))
	storedKey := sha256.Sum256(clientKey)
	clientFinalNoProof := "c=biws,r=" + fullNonce
	authMsg := s.clientFirstBare + "," + sf + "," + clientFinalNoProof
	clientSig := hmacSHA256Bytes(storedKey[:], []byte(authMsg))
	proof := make([]byte, len(clientKey))
	for i := range clientKey {
		proof[i] = clientKey[i] ^ clientSig[i]
	}
	serverKey := hmacSHA256Bytes(saltedPass, []byte("Server Key"))
	clear(saltedPass)
	clear(clientKey)
	s.expectedSrvSig = hmacSHA256Bytes(serverKey, []byte(authMsg))
	clear(serverKey)
	return []byte(clientFinalNoProof + ",p=" + base64.StdEncoding.EncodeToString(proof)), nil
}

func (s *scramClient) verifyServerFinal(serverFinal []byte) error {
	if len(s.expectedSrvSig) == 0 {
		return errors.New("unexpected SCRAM-SHA-256 server-final before client-final")
	}
	sf := string(serverFinal)
	if !strings.HasPrefix(sf, "v=") {
		return errors.New("invalid SCRAM-SHA-256 server-final")
	}
	got, err := base64.StdEncoding.DecodeString(sf[2:])
	if err != nil || !hmac.Equal(got, s.expectedSrvSig) {
		return errors.New("SCRAM-SHA-256 server signature mismatch")
	}
	s.verified = true
	return nil
}

func pbkdf2SHA256(password, salt []byte, iter int) []byte {
	var blockNum [4]byte
	binary.BigEndian.PutUint32(blockNum[:], 1)
	u := hmacSHA256Bytes(password, append(append([]byte(nil), salt...), blockNum[:]...))
	out := append([]byte(nil), u...)
	for i := 1; i < iter; i++ {
		u = hmacSHA256Bytes(password, u)
		for j := range out {
			out[j] ^= u[j]
		}
	}
	return out
}

func hmacSHA256Bytes(key, msg []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(msg)
	return mac.Sum(nil)
}

func readBackendOrFrontendFrame(r io.Reader) (byte, []byte, error) {
	return readPGFrameBounded(r, maxBackendFrameSize)
}

func readPGFrameBounded(r io.Reader, maxSize int) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	msgType := hdr[0]
	length := int(binary.BigEndian.Uint32(hdr[1:5]))
	if length < 4 || length > maxSize {
		return 0, nil, fmt.Errorf("invalid PG frame length %d (type=%q, max=%d)", length, msgType, maxSize)
	}
	payloadLen := length - 4
	if payloadLen == 0 {
		return msgType, nil, nil
	}
	// Read incrementally via io.CopyN into bytes.Buffer so a forged multi-megabyte header
	// followed by EOF/slow-drip cannot trigger an upfront OOM allocation!
	var buf bytes.Buffer
	if _, err := io.CopyN(&buf, r, int64(payloadLen)); err != nil {
		return 0, nil, err
	}
	return msgType, buf.Bytes(), nil
}

func writePGFrame(w io.Writer, msgType byte, payload []byte) error {
	buf := make([]byte, 5+len(payload))
	buf[0] = msgType
	binary.BigEndian.PutUint32(buf[1:5], uint32(4+len(payload)))
	copy(buf[5:], payload)
	_, err := w.Write(buf)
	return err
}

func sendPGError(w io.Writer, sqlState, message string) error {
	var b bytes.Buffer
	b.WriteByte('S')
	b.WriteString("ERROR")
	b.WriteByte(0)
	b.WriteByte('C')
	b.WriteString(sqlState)
	b.WriteByte(0)
	b.WriteByte('M')
	b.WriteString(message)
	b.WriteByte(0)
	b.WriteByte(0)
	return writePGFrame(w, 'E', b.Bytes())
}

func sendReadyForQuery(w io.Writer, txStatus byte) error {
	if txStatus == 0 {
		txStatus = 'I'
	}
	return writePGFrame(w, 'Z', []byte{txStatus})
}

func parsePGErrorText(payload []byte) string {
	for i := 0; i < len(payload); {
		fieldType := payload[i]
		if fieldType == 0 {
			break
		}
		i++
		end := bytes.IndexByte(payload[i:], 0)
		if end < 0 {
			break
		}
		val := string(payload[i : i+end])
		i += end + 1
		if fieldType == 'M' {
			return val
		}
	}
	return "PostgreSQL authentication error"
}
