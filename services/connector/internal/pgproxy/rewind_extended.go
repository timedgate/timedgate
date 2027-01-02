package pgproxy

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync/atomic"
	"time"
)

type preparedStmtEntry struct {
	name        string
	rawSQL      string
	cleanSQL    string
	approvalEnv *MutationApprovalEnvelope
	cls         ClassificationResult
	paramOIDs   []uint32
	inferredOID []uint32
}

type boundPortalEntry struct {
	name         string
	stmt         *preparedStmtEntry
	paramFormats []int16
	paramValues  [][]byte
	paramIsNull  []bool
	rawParamBody []byte // exact [int16 numFormats ... int16 numParams ...] slice from client Bind
	resFormats   []int16
}

type parseFrameFields struct {
	stmtName  string
	query     string
	paramOIDs []uint32
}

func decodeParseFrame(pl []byte) (*parseFrameFields, error) {
	idx1 := bytes.IndexByte(pl, 0)
	if idx1 < 0 {
		return nil, errors.New("malformed Parse frame: missing stmtName NUL")
	}
	stmtName := string(pl[:idx1])
	rest := pl[idx1+1:]
	idx2 := bytes.IndexByte(rest, 0)
	if idx2 < 0 {
		return nil, errors.New("malformed Parse frame: missing query NUL")
	}
	query := string(rest[:idx2])
	tail := rest[idx2+1:]
	if len(tail) < 2 {
		return nil, errors.New("malformed Parse frame: missing numParams")
	}
	numParams := int(int16(binary.BigEndian.Uint16(tail[0:2])))
	if numParams < 0 || len(tail) < 2+4*numParams {
		return nil, errors.New("malformed Parse frame: truncated paramOIDs")
	}
	oids := make([]uint32, numParams)
	for i := 0; i < numParams; i++ {
		oids[i] = binary.BigEndian.Uint32(tail[2+4*i : 6+4*i])
	}
	return &parseFrameFields{
		stmtName:  stmtName,
		query:     query,
		paramOIDs: oids,
	}, nil
}

func encodeParseFrame(stmtName, query string, paramOIDs []uint32) []byte {
	var b bytes.Buffer
	b.WriteString(stmtName)
	b.WriteByte(0)
	b.WriteString(query)
	b.WriteByte(0)
	var cnt [2]byte
	binary.BigEndian.PutUint16(cnt[:], uint16(len(paramOIDs)))
	b.Write(cnt[:])
	for _, oid := range paramOIDs {
		var ob [4]byte
		binary.BigEndian.PutUint32(ob[:], oid)
		b.Write(ob[:])
	}
	return b.Bytes()
}

func decodeBindFrame(pl []byte) (portalName, stmtName string, paramFormats []int16, paramValues [][]byte, paramIsNull []bool, rawParamSection []byte, resFormats []int16, err error) {
	idx1 := bytes.IndexByte(pl, 0)
	if idx1 < 0 {
		return "", "", nil, nil, nil, nil, nil, errors.New("malformed Bind frame: missing portal NUL")
	}
	portalName = string(pl[:idx1])
	rest := pl[idx1+1:]
	idx2 := bytes.IndexByte(rest, 0)
	if idx2 < 0 {
		return "", "", nil, nil, nil, nil, nil, errors.New("malformed Bind frame: missing stmt NUL")
	}
	stmtName = string(rest[:idx2])
	body := rest[idx2+1:]
	paramSecStart := 0
	off := 0
	if off+2 > len(body) {
		return "", "", nil, nil, nil, nil, nil, errors.New("malformed Bind frame: missing numParamFormats")
	}
	numFmt := int(int16(binary.BigEndian.Uint16(body[off : off+2])))
	off += 2
	if numFmt < 0 || off+2*numFmt > len(body) {
		return "", "", nil, nil, nil, nil, nil, errors.New("malformed Bind frame: truncated paramFormats")
	}
	paramFormats = make([]int16, numFmt)
	for i := 0; i < numFmt; i++ {
		paramFormats[i] = int16(binary.BigEndian.Uint16(body[off : off+2]))
		off += 2
	}
	if off+2 > len(body) {
		return "", "", nil, nil, nil, nil, nil, errors.New("malformed Bind frame: missing numParams")
	}
	numVal := int(int16(binary.BigEndian.Uint16(body[off : off+2])))
	off += 2
	if numVal < 0 || numVal > 32767 {
		return "", "", nil, nil, nil, nil, nil, errors.New("malformed Bind frame: invalid numParams")
	}
	paramValues = make([][]byte, numVal)
	paramIsNull = make([]bool, numVal)
	for i := 0; i < numVal; i++ {
		if off+4 > len(body) {
			return "", "", nil, nil, nil, nil, nil, errors.New("malformed Bind frame: truncated param len")
		}
		vLen := int32(binary.BigEndian.Uint32(body[off : off+4]))
		off += 4
		if vLen == -1 {
			paramIsNull[i] = true
			continue
		}
		if vLen < 0 || off+int(vLen) > len(body) {
			return "", "", nil, nil, nil, nil, nil, errors.New("malformed Bind frame: invalid param len")
		}
		cp := make([]byte, int(vLen))
		copy(cp, body[off:off+int(vLen)])
		paramValues[i] = cp
		off += int(vLen)
	}
	paramSecEnd := off
	rawParamSection = make([]byte, paramSecEnd-paramSecStart)
	copy(rawParamSection, body[paramSecStart:paramSecEnd])

	if off+2 > len(body) {
		return "", "", nil, nil, nil, nil, nil, errors.New("malformed Bind frame: missing numResultFormats")
	}
	numRes := int(int16(binary.BigEndian.Uint16(body[off : off+2])))
	off += 2
	if numRes < 0 || off+2*numRes > len(body) {
		return "", "", nil, nil, nil, nil, nil, errors.New("malformed Bind frame: truncated resultFormats")
	}
	resFormats = make([]int16, numRes)
	for i := 0; i < numRes; i++ {
		resFormats[i] = int16(binary.BigEndian.Uint16(body[off : off+2]))
		off += 2
	}
	return portalName, stmtName, paramFormats, paramValues, paramIsNull, rawParamSection, resFormats, nil
}

func encodeInternalPreImageBind(portalName, stmtName string, rawParamSection []byte) []byte {
	var b bytes.Buffer
	b.WriteString(portalName)
	b.WriteByte(0)
	b.WriteString(stmtName)
	b.WriteByte(0)
	b.Write(rawParamSection)
	// Force all result columns (ctid::text, to_jsonb::text) to text format (0 result format codes)
	b.Write([]byte{0, 0})
	return b.Bytes()
}

func encodeExecuteFrame(portalName string, maxRows uint32) []byte {
	var b bytes.Buffer
	b.WriteString(portalName)
	b.WriteByte(0)
	var mr [4]byte
	binary.BigEndian.PutUint32(mr[:], maxRows)
	b.Write(mr[:])
	return b.Bytes()
}

// syncUpstream sends a Sync ('S') frame and consumes frames until ReadyForQuery ('Z').
func syncUpstream(upConn net.Conn) (txStatus byte, firstErr string, err error) {
	if werr := writePGFrame(upConn, 'S', nil); werr != nil {
		return 0, "", werr
	}
	for {
		mt, pl, rerr := readPGFrameBounded(upConn, maxBackendFrameSize)
		if rerr != nil {
			return 0, firstErr, rerr
		}
		if mt == 'E' && firstErr == "" {
			firstErr = extractPGErrorMessage(pl)
		}
		if mt == 'Z' {
			if len(pl) >= 1 {
				txStatus = pl[0]
			}
			return txStatus, firstErr, nil
		}
	}
}

// flushAndReadUntil sends a Flush ('H') and reads frames until stopTypes or ErrorResponse ('E').
func flushAndReadNext(upConn net.Conn) (byte, []byte, error) {
	if werr := writePGFrame(upConn, 'H', nil); werr != nil {
		return 0, nil, werr
	}
	return readPGFrameBounded(upConn, maxBackendFrameSize)
}

// introspectPreparedParamOIDs sends Describe('S', stmtName) + Flush to discover the exact parameter
// type OIDs PostgreSQL inferred for `$1..$M` (crucial when `$1` appears in `SET` and only `$2` appears in `WHERE`!).
func introspectPreparedParamOIDs(upConn net.Conn, stmtName string) ([]uint32, error) {
	descPayload := append([]byte{'S'}, []byte(stmtName)...)
	descPayload = append(descPayload, 0)
	if err := writePGFrame(upConn, 'D', descPayload); err != nil {
		return nil, err
	}
	if err := writePGFrame(upConn, 'H', nil); err != nil {
		return nil, err
	}
	mt1, pl1, err := readPGFrameBounded(upConn, maxBackendFrameSize)
	if err != nil {
		return nil, err
	}
	if mt1 == 'E' {
		return nil, errors.New(extractPGErrorMessage(pl1))
	}
	var oids []uint32
	if mt1 == 't' {
		if len(pl1) < 2 {
			return nil, errors.New("truncated ParameterDescription")
		}
		cnt := int(int16(binary.BigEndian.Uint16(pl1[0:2])))
		if cnt < 0 || len(pl1) < 2+4*cnt {
			return nil, errors.New("invalid ParameterDescription count")
		}
		oids = make([]uint32, cnt)
		for i := 0; i < cnt; i++ {
			oids[i] = binary.BigEndian.Uint32(pl1[2+4*i : 6+4*i])
		}
	}
	// Next frame from Describe('S') is always 'T' (RowDescription) or 'n' (NoData)
	mt2, pl2, err := readPGFrameBounded(upConn, maxBackendFrameSize)
	if err != nil {
		return nil, err
	}
	if mt2 == 'E' {
		return nil, errors.New(extractPGErrorMessage(pl2))
	}
	if mt2 != 'T' && mt2 != 'n' {
		return nil, fmt.Errorf("unexpected Describe('S') response frame %q", mt2)
	}
	return oids, nil
}

// execParameterizedPreImage runs the bounded pre-image SELECT with exact client Bind parameter bytes
// over Extended Query Protocol (`__tg_pre_s` / `__tg_pre_p`), ensuring zero string interpolation.
func execParameterizedPreImage(
	upConn net.Conn,
	preSelectSQL string,
	paramOIDs []uint32,
	rawParamSection []byte,
) ([]json.RawMessage, error) {
	const tmpStmt = "__tg_pre_s"
	const tmpPortal = "__tg_pre_p"

	// Close any leftover statement/portal first, then Parse -> Bind -> Execute -> Close
	_ = writePGFrame(upConn, 'C', append([]byte{'P'}, append([]byte(tmpPortal), 0)...))
	_ = writePGFrame(upConn, 'C', append([]byte{'S'}, append([]byte(tmpStmt), 0)...))
	if err := writePGFrame(upConn, 'P', encodeParseFrame(tmpStmt, preSelectSQL, paramOIDs)); err != nil {
		return nil, err
	}
	if err := writePGFrame(upConn, 'B', encodeInternalPreImageBind(tmpPortal, tmpStmt, rawParamSection)); err != nil {
		return nil, err
	}
	if err := writePGFrame(upConn, 'E', encodeExecuteFrame(tmpPortal, 0)); err != nil {
		return nil, err
	}
	_ = writePGFrame(upConn, 'C', append([]byte{'P'}, append([]byte(tmpPortal), 0)...))
	_ = writePGFrame(upConn, 'C', append([]byte{'S'}, append([]byte(tmpStmt), 0)...))
	if err := writePGFrame(upConn, 'H', nil); err != nil {
		return nil, err
	}

	// Read frames until we consume the 2 trailing CloseComplete ('3') frames AFTER CommandComplete ('C') or Error ('E')!
	var rows []json.RawMessage
	seenExecEnd := false
	trailingCloses := 0
	for {
		mt, pl, err := readPGFrameBounded(upConn, maxBackendFrameSize)
		if err != nil {
			return nil, err
		}
		switch mt {
		case '1', '2': // ParseComplete, BindComplete
		case '3': // CloseComplete (2 leading + 2 trailing)
			if seenExecEnd {
				trailingCloses++
				if trailingCloses >= 2 {
					return rows, nil
				}
			}
		case 'D': // DataRow: [ctid, row_jsonb]
			cols, derr := decodePGDataRowText(pl)
			if derr != nil {
				return nil, derr
			}
			if len(cols) >= 2 {
				rows = append(rows, json.RawMessage([]byte(cols[1])))
			}
		case 'C': // CommandComplete for pre-image SELECT
			seenExecEnd = true
		case 'E':
			errText := extractPGErrorMessage(pl)
			// Drain to ReadyForQuery via Sync so upstream recovers cleanly inside savepoint
			_, _, _ = syncUpstream(upConn)
			return nil, errors.New(errText)
		}
	}
}

// evaluateBlastRadiusGate enforces AutoApproveMaxRows / ApprovalHoldMaxRows / HardBlockMaxRows.
// Returns (approved=true, "", "") when allowed to proceed, or (false, sqlState, errMessage) when blocked/held.
func evaluateBlastRadiusGate(
	opts Options,
	dml *ClassifiedDML,
	meta *TableMeta,
	sqlSHA256 string,
	candidateRows int,
	attachedEnv *MutationApprovalEnvelope,
) (bool, string, string) {
	pol := opts.WritePolicy
	if pol == nil {
		return false, "42501", "TimedGate DBWritePolicy is nil."
	}
	tableFQN := dml.Schema + "." + dml.Table

	if candidateRows > pol.HardBlockMaxRows {
		return false, "42501", fmt.Sprintf(
			"TimedGate Rewind hard-blocked %s on %s: statement affects %d+ rows, exceeding hard_block_max_rows (%d).",
			dml.Op, tableFQN, candidateRows, pol.HardBlockMaxRows,
		)
	}
	if candidateRows <= pol.AutoApproveMaxRows {
		return true, "", ""
	}

	// AutoApproveMaxRows < candidateRows <= HardBlockMaxRows
	// If ApprovalHoldMaxRows == AutoApproveMaxRows (e.g. 14-day free trial cap at 10 rows), reject with upgrade guidance!
	if candidateRows > pol.ApprovalHoldMaxRows {
		return false, "42501", fmt.Sprintf(
			"TimedGate Rewind blocked %s on %s (%d rows > auto_approve_max_rows=%d). Multi-user Slack/Passkey blast-radius holds (11..500 rows) require Growth or Business plan.",
			dml.Op, tableFQN, candidateRows, pol.AutoApproveMaxRows,
		)
	}

	// Check attached or out-of-band MutationApprovalEnvelope
	env := attachedEnv
	if env == nil && opts.LookupApprovedToken != nil {
		env = opts.LookupApprovedToken(sqlSHA256)
	}
	if env != nil {
		if opts.GrantVerifier == nil || opts.ActiveGrant == nil {
			return false, "42501", "TimedGate Connector cannot verify MutationApprovalGrant (missing session verifier context)."
		}
		if _, verr := opts.GrantVerifier.VerifyMutationApproval(
			env.GrantRaw,
			env.ApproverProof,
			opts.ActiveGrant,
			tableFQN,
			dml.Op,
			sqlSHA256,
			candidateRows,
		); verr != nil {
			return false, "42501", "TimedGate rejected mutation approval token: " + verr.Error()
		}
		return true, "", ""
	}

	// Emit structured zero-lock APPROVAL_HOLD notice
	notice := ApprovalHoldNotice{
		Table:           tableFQN,
		Op:              dml.Op,
		SQLSHA256:       sqlSHA256,
		CandidateRows:   candidateRows,
		AutoApproveMax:  pol.AutoApproveMaxRows,
		ApprovalHoldMax: pol.ApprovalHoldMaxRows,
		AffectedColumns: computeAffectedColumns(dml, meta),
	}
	if opts.ActiveGrant != nil {
		notice.SessionJTI = opts.ActiveGrant.JTI
		notice.TargetID = opts.ActiveGrant.TargetID
	}
	if opts.OnApprovalHold != nil {
		notice = opts.OnApprovalHold(notice)
	}
	rawJSON, _ := json.Marshal(notice)
	return false, "42501", ApprovalHoldErrorPrefix + string(rawJSON)
}

const RewindPointNoticePrefix = "TG_REWIND_POINT: "

type RewindPointNotice struct {
	RewindID      string `json:"rewind_id"`
	TotalRows     int    `json:"total_rows"`
	BundleSHA256  string `json:"bundle_sha256"`
	CommittedAt   string `json:"committed_at_utc"`
}

func formatRewindNoticeFrame(art *SealedRewindArtifact) []byte {
	if art == nil {
		return nil
	}
	raw, err := json.Marshal(RewindPointNotice{
		RewindID:     art.Bundle.RewindID,
		TotalRows:    art.Bundle.TotalRows,
		BundleSHA256: art.GzipSHA256Hex,
		CommittedAt:  art.Bundle.CommittedAt,
	})
	if err != nil {
		return nil
	}
	return encodePGNoticePayload(RewindPointNoticePrefix + string(raw))
}

func sealAndCommitIfNeeded(upConn net.Conn, txBuf *RewindTxBuffer, opts Options, commitSQL string) (sealed *SealedRewindArtifact, cmdTag string, txStatus byte, errSQLState string, errMsg string) {
	var artifact *SealedRewindArtifact
	if txBuf.HasPendingSteps() {
		var berr error
		artifact, berr = txBuf.BuildSealedArtifact()
		if berr != nil {
			txSt, _ := rollbackUpstream(upConn)
			txBuf.OnRollback()
			return nil, "", txSt, "53100", "TimedGate Rewind failed building delta bundle; rolled back safely: " + berr.Error()
		}
		if opts.OnRewindBundle != nil {
			if uerr := opts.OnRewindBundle(artifact); uerr != nil {
				txSt, _ := rollbackUpstream(upConn)
				txBuf.OnRollback()
				return nil, "", txSt, "58030", "TimedGate Rewind failed sealing pre-image bundle to immutable storage; rolled back safely with 0 database changes: " + uerr.Error()
			}
		}
	}
	_, tag, txSt, cerr := execInternalSimpleQuery(upConn, commitSQL)
	txBuf.OnRollback()
	if cerr != nil {
		return nil, "", txSt, "40001", cerr.Error()
	}
	return artifact, tag, txSt, "", ""
}

func rollbackUpstream(upConn net.Conn) (byte, error) {
	_, _, txSt, err := execInternalSimpleQuery(upConn, "ROLLBACK;")
	if txSt == 0 {
		txSt = 'I'
	}
	return txSt, err
}

// serveGuardedDMLSession runs the deterministic synchronous PostgreSQL v3 wire proxy for
// v1.4 Guarded DML sessions (supporting both Simple Query 'Q' and Extended Query 'P'/'B'/'D'/'E'/'C'/'H'/'S').
func serveGuardedDMLSession(
	clientConn, upConn net.Conn,
	opts Options,
	start time.Time,
	killedReason *atomic.Value,
) (string, error) {
	pol := opts.WritePolicy
	catCache := opts.CatalogCache
	if catCache == nil {
		catCache = NewTableCatalogCache()
	}
	var orgID, sessionJTI, targetID, actorEmail string
	if opts.ActiveGrant != nil {
		orgID = opts.ActiveGrant.OrgID
		sessionJTI = opts.ActiveGrant.JTI
		targetID = opts.ActiveGrant.TargetID
		actorEmail = opts.ActiveGrant.ContractorEmail
	}
	txBuf := NewRewindTxBuffer(orgID, sessionJTI, targetID, actorEmail, pol.EffectiveMaxDeltaBytes())

	var txStatus byte = 'I'
	preparedStmts := make(map[string]*preparedStmtEntry)
	boundPortals := make(map[string]*boundPortalEntry)
	ignoreTillSync := false

	forwardSimpleReadOrTx := func(rawSQL string) error {
		if err := writePGFrame(upConn, 'Q', append([]byte(rawSQL), 0)); err != nil {
			return err
		}
		for {
			mt, pl, err := readPGFrameBounded(upConn, maxBackendFrameSize)
			if err != nil {
				return err
			}
			if mt == 'S' {
				if serr := validateUpstreamParameterStatus(pl, false); serr != nil {
					killedReason.Store("ddl_guard_killed")
					_ = sendPGError(clientConn, "42501", "TimedGate terminated session: "+serr.Error())
					return serr
				}
			}
			if mt == 'Z' && len(pl) >= 1 {
				txStatus = pl[0]
				txBuf.SyncUpstreamTxStatus(txStatus)
			}
			if err := writePGFrame(clientConn, mt, pl); err != nil {
				return err
			}
			if mt == 'Z' {
				return nil
			}
		}
	}

	executeSimpleGuardedDML := func(cleanSQL string, dml *ClassifiedDML, attachedEnv *MutationApprovalEnvelope) error {
		if txStatus == 'E' {
			_ = sendPGError(clientConn, "25P02", "current transaction is aborted, commands ignored until end of transaction block")
			return sendReadyForQuery(clientConn, txStatus)
		}
		meta, merr := catCache.LookupOrIntrospect(upConn, dml.Schema, dml.Table)
		if merr != nil {
			_ = sendPGError(clientConn, "42501", merr.Error())
			return sendReadyForQuery(clientConn, txStatus)
		}
		sqlSHA := ComputeGuardedSQLSHA256(cleanSQL, nil, nil, nil)

		// Static blast-radius gate for INSERT before touching upstream transaction state
		if dml.Op == "INSERT" {
			ok, stCode, msg := evaluateBlastRadiusGate(opts, dml, meta, sqlSHA, dml.InsertTupleCount, attachedEnv)
			if !ok {
				_ = sendPGError(clientConn, stCode, msg)
				return sendReadyForQuery(clientConn, txStatus)
			}
		}

		autoTx, serr := openRewindSavepoint(upConn, txStatus)
		if serr != nil {
			_ = sendPGError(clientConn, "25P02", serr.Error())
			return sendReadyForQuery(clientConn, txStatus)
		}

		var preRows []json.RawMessage
		if dml.Op == "UPDATE" || dml.Op == "DELETE" {
			preSQL := BuildBoundedPreImageSelect(dml, meta, pol.HardBlockMaxRows)
			rows, _, _, perr := execInternalSimpleQuery(upConn, preSQL)
			if perr != nil {
				txStatus = rollbackRewindSavepoint(upConn, autoTx)
				_ = sendPGError(clientConn, "42601", perr.Error())
				return sendReadyForQuery(clientConn, txStatus)
			}
			for _, r := range rows {
				if len(r) >= 2 {
					preRows = append(preRows, json.RawMessage([]byte(r[1])))
				}
			}
			ok, stCode, msg := evaluateBlastRadiusGate(opts, dml, meta, sqlSHA, len(preRows), attachedEnv)
			if !ok {
				// Release all row locks in <5ms!
				txStatus = rollbackRewindSavepoint(upConn, autoTx)
				_ = sendPGError(clientConn, stCode, msg)
				return sendReadyForQuery(clientConn, txStatus)
			}
		}

		// Execute the actual DML (with trailing __tg_rw_row capture for INSERT & UPDATE, or verbatim for DELETE)
		execSQL := cleanSQL
		stripCaptureCol := false
		if dml.Op == "INSERT" || dml.Op == "UPDATE" {
			execSQL = RewriteDMLWithRewindReturning(dml)
			stripCaptureCol = true
		}

		if err := writePGFrame(upConn, 'Q', append([]byte(execSQL), 0)); err != nil {
			return err
		}

		type bufferedFrame struct {
			mt byte
			pl []byte
		}
		var clientFrames []bufferedFrame
		var postRows []json.RawMessage
		var upstreamErrPayload []byte

		for {
			mt, pl, rerr := readPGFrameBounded(upConn, maxBackendFrameSize)
			if rerr != nil {
				return rerr
			}
			switch mt {
			case 'T':
				if stripCaptureCol {
					if dml.HasReturning {
						stripped, terr := StripTrailingRewindColumnFromRowDesc(pl)
						if terr != nil {
							return terr
						}
						clientFrames = append(clientFrames, bufferedFrame{mt: 'T', pl: stripped})
					}
					// If !dml.HasReturning, swallow internal RowDescription completely
				} else {
					clientFrames = append(clientFrames, bufferedFrame{mt: 'T', pl: pl})
				}
			case 'D':
				if stripCaptureCol {
					stripped, capJSON, derr := StripTrailingRewindColumnFromDataRow(pl)
					if derr != nil {
						return derr
					}
					if len(capJSON) > 0 {
						postRows = append(postRows, capJSON)
					}
					if dml.HasReturning {
						clientFrames = append(clientFrames, bufferedFrame{mt: 'D', pl: stripped})
					}
				} else {
					clientFrames = append(clientFrames, bufferedFrame{mt: 'D', pl: pl})
				}
			case 'C', 'N':
				clientFrames = append(clientFrames, bufferedFrame{mt: mt, pl: pl})
			case 'E':
				upstreamErrPayload = pl
			case 'Z':
				if len(pl) >= 1 {
					txStatus = pl[0]
				}
				goto simpleExecDone
			}
		}

	simpleExecDone:
		if upstreamErrPayload != nil {
			txStatus = rollbackRewindSavepoint(upConn, autoTx)
			if err := writePGFrame(clientConn, 'E', upstreamErrPayload); err != nil {
				return err
			}
			return sendReadyForQuery(clientConn, txStatus)
		}

		deltas, derr := buildRowDeltasFromPreAndPost(dml.Op, meta, preRows, postRows)
		if derr != nil {
			txStatus = rollbackRewindSavepoint(upConn, autoTx)
			_ = sendPGError(clientConn, "58000", "TimedGate Rewind pre/post-image reconciliation failed; rolled back safely: "+derr.Error())
			return sendReadyForQuery(clientConn, txStatus)
		}

		var genCols []string
		for col := range meta.GeneratedCols {
			genCols = append(genCols, col)
		}
		if aerr := txBuf.AppendStep(RewindStep{
			Op:            dml.Op,
			Schema:        dml.Schema,
			Table:         dml.Table,
			PKColumns:     append([]string(nil), meta.PKColumns...),
			ColTypes:      meta.ColTypeByName,
			GeneratedCols: genCols,
			SQLSHA256:     sqlSHA,
			AffectedCols:  computeAffectedColumns(dml, meta),
			Rows:          deltas,
		}); aerr != nil {
			txStatus = rollbackRewindSavepoint(upConn, autoTx)
			_ = sendPGError(clientConn, "53100", aerr.Error())
			return sendReadyForQuery(clientConn, txStatus)
		}

		var sealedArt *SealedRewindArtifact
		if autoTx {
			var errCode, errMsg string
			sealedArt, _, txStatus, errCode, errMsg = sealAndCommitIfNeeded(upConn, txBuf, opts, "COMMIT;")
			if errCode != "" {
				_ = sendPGError(clientConn, errCode, errMsg)
				return sendReadyForQuery(clientConn, txStatus)
			}
		} else {
			_, _, finalSt, rerr := execInternalSimpleQuery(upConn, "RELEASE SAVEPOINT "+internalRewindSavepoint+";")
			if rerr != nil {
				txStatus = rollbackRewindSavepoint(upConn, false)
				_ = sendPGError(clientConn, "58000", rerr.Error())
				return sendReadyForQuery(clientConn, txStatus)
			}
			txStatus = finalSt
		}

		if opts.EmitRewindNotices && sealedArt != nil {
			if np := formatRewindNoticeFrame(sealedArt); len(np) > 0 {
				if err := writePGFrame(clientConn, 'N', np); err != nil {
					return err
				}
			}
		}
		for _, cf := range clientFrames {
			if err := writePGFrame(clientConn, cf.mt, cf.pl); err != nil {
				return err
			}
		}
		return sendReadyForQuery(clientConn, txStatus)
	}

	for {
		msgType, payload, rerr := readPGFrameBounded(clientConn, maxFrontendFrameSize)
		if rerr != nil {
			return killedReason.Load().(string), nil
		}
		if msgType == 'X' {
			_ = writePGFrame(upConn, msgType, payload)
			return killedReason.Load().(string), nil
		}

		switch msgType {
		case 'Q':
			ignoreTillSync = false
			rawSQL := strings.TrimSuffix(string(payload), "\x00")
			cleanSQL, approvalEnv, aerr := StripApprovalComment(rawSQL)
			if aerr != nil {
				_ = sendPGError(clientConn, "42501", aerr.Error())
				if err := sendReadyForQuery(clientConn, txStatus); err != nil {
					return "error", err
				}
				continue
			}
			stmts, normSQL := tokenizeAndNormalizeSQL(cleanSQL)
			critical := isCriticalStatements(stmts, normSQL)
			cls := ClassifyGuardedSQL(cleanSQL, pol)
			blocked := cls.Class == StmtBlocked
			if opts.OnQuery != nil && strings.TrimSpace(cleanSQL) != "" {
				opts.OnQuery(time.Since(start).Milliseconds(), strings.TrimSpace(cleanSQL), blocked, critical)
			}
			if critical && opts.AutoKillCrit {
				killedReason.Store("ddl_guard_killed")
				_ = sendPGError(clientConn, "42501", "TimedGate Active SQL Circuit Breaker terminated session on critical DDL/exfil statement.")
				return "ddl_guard_killed", nil
			}
			if blocked {
				_ = sendPGError(clientConn, "42501", cls.BlockReason)
				if err := sendReadyForQuery(clientConn, txStatus); err != nil {
					return "error", err
				}
				continue
			}
			switch cls.Class {
			case StmtEmpty, StmtReadOnly:
				if err := forwardSimpleReadOrTx(cleanSQL); err != nil {
					return killedReason.Load().(string), nil
				}
			case StmtTxBegin:
				txBuf.OnBegin()
				if err := forwardSimpleReadOrTx(cleanSQL); err != nil {
					return killedReason.Load().(string), nil
				}
			case StmtSavepoint:
				txBuf.OnSavepoint(cls.SavepointName)
				if err := forwardSimpleReadOrTx(cleanSQL); err != nil {
					return killedReason.Load().(string), nil
				}
			case StmtReleaseSavepoint:
				txBuf.OnReleaseSavepoint(cls.SavepointName)
				if err := forwardSimpleReadOrTx(cleanSQL); err != nil {
					return killedReason.Load().(string), nil
				}
			case StmtRollbackToSavepoint:
				txBuf.OnRollbackToSavepoint(cls.SavepointName)
				if err := forwardSimpleReadOrTx(cleanSQL); err != nil {
					return killedReason.Load().(string), nil
				}
			case StmtTxRollback:
				txBuf.OnRollback()
				if err := forwardSimpleReadOrTx(cleanSQL); err != nil {
					return killedReason.Load().(string), nil
				}
			case StmtTxCommit:
				sealedArt, tag, finalSt, errCode, errMsg := sealAndCommitIfNeeded(upConn, txBuf, opts, cleanSQL)
				txStatus = finalSt
				if errCode != "" {
					_ = sendPGError(clientConn, errCode, errMsg)
				} else {
					if opts.EmitRewindNotices && sealedArt != nil {
						if np := formatRewindNoticeFrame(sealedArt); len(np) > 0 {
							_ = writePGFrame(clientConn, 'N', np)
						}
					}
					if tag == "" {
						tag = "COMMIT"
					}
					_ = writePGFrame(clientConn, 'C', append([]byte(tag), 0))
				}
				if err := sendReadyForQuery(clientConn, txStatus); err != nil {
					return "error", err
				}
			case StmtGuardedDML:
				if err := executeSimpleGuardedDML(cleanSQL, cls.DML, approvalEnv); err != nil {
					return killedReason.Load().(string), nil
				}
			}

		case 'P': // Extended Parse
			pf, perr := decodeParseFrame(payload)
			if perr != nil {
				ignoreTillSync = true
				_ = sendPGError(clientConn, "08P01", perr.Error())
				continue
			}
			cleanSQL, approvalEnv, aerr := StripApprovalComment(pf.query)
			if aerr != nil {
				ignoreTillSync = true
				_ = sendPGError(clientConn, "42501", aerr.Error())
				continue
			}
			stmts, normSQL := tokenizeAndNormalizeSQL(cleanSQL)
			critical := isCriticalStatements(stmts, normSQL)
			cls := ClassifyGuardedSQL(cleanSQL, pol)
			blocked := cls.Class == StmtBlocked
			if opts.OnQuery != nil && strings.TrimSpace(cleanSQL) != "" {
				opts.OnQuery(time.Since(start).Milliseconds(), strings.TrimSpace(cleanSQL), blocked || ignoreTillSync, critical)
			}
			if critical && opts.AutoKillCrit {
				killedReason.Store("ddl_guard_killed")
				_ = sendPGError(clientConn, "42501", "TimedGate Active SQL Circuit Breaker terminated session on critical DDL/exfil statement.")
				return "ddl_guard_killed", nil
			}
			if ignoreTillSync {
				continue
			}
			if blocked {
				ignoreTillSync = true
				_ = sendPGError(clientConn, "42501", cls.BlockReason)
				continue
			}

			upstreamSQL := cleanSQL
			if cls.Class == StmtGuardedDML && (cls.DML.Op == "INSERT" || cls.DML.Op == "UPDATE") {
				upstreamSQL = RewriteDMLWithRewindReturning(cls.DML)
			}
			if err := writePGFrame(upConn, 'P', encodeParseFrame(pf.stmtName, upstreamSQL, pf.paramOIDs)); err != nil {
				return "error", err
			}
			mt, pl, ferr := flushAndReadNext(upConn)
			if ferr != nil {
				return "error", ferr
			}
			if mt == 'E' {
				ignoreTillSync = true
				_, _, _ = syncUpstream(upConn)
				if err := writePGFrame(clientConn, 'E', pl); err != nil {
					return "error", err
				}
				continue
			}
			if mt != '1' {
				log.Printf("[pgproxy] unexpected Parse response %q", mt)
			}
			entry := &preparedStmtEntry{
				name:        pf.stmtName,
				rawSQL:      pf.query,
				cleanSQL:    cleanSQL,
				approvalEnv: approvalEnv,
				cls:         cls,
				paramOIDs:   pf.paramOIDs,
			}
			// Discover PostgreSQL-inferred parameter OIDs for UPDATE/DELETE pre-image rebinding
			if cls.Class == StmtGuardedDML && (cls.DML.Op == "UPDATE" || cls.DML.Op == "DELETE") {
				oids, ierr := introspectPreparedParamOIDs(upConn, pf.stmtName)
				if ierr == nil {
					entry.inferredOID = oids
				} else {
					entry.inferredOID = pf.paramOIDs
				}
			}
			preparedStmts[pf.stmtName] = entry
			if err := writePGFrame(clientConn, '1', nil); err != nil {
				return "error", err
			}

		case 'B': // Extended Bind
			if ignoreTillSync {
				continue
			}
			portalName, stmtName, pFmts, pVals, pNulls, rawParamSec, rFmts, berr := decodeBindFrame(payload)
			if berr != nil {
				ignoreTillSync = true
				_ = sendPGError(clientConn, "08P01", berr.Error())
				continue
			}
			stmt := preparedStmts[stmtName]
			if stmt == nil {
				ignoreTillSync = true
				_ = sendPGError(clientConn, "26000", fmt.Sprintf("prepared statement %q does not exist", stmtName))
				continue
			}
			// Note: Do NOT send Bind to upConn yet for Guarded DML if we must first run catalog/savepoint/pre-image
			// queries on upConn (because Simple Query / Sync destroys unnamed portals on PostgreSQL!).
			// Instead, for Guarded DML we validate/bind right inside Execute ('E') inside our savepoint,
			// while emitting BindComplete ('2') immediately to keep pipelined drivers in sync!
			if stmt.cls.Class == StmtGuardedDML || stmt.cls.Class == StmtTxCommit {
				boundPortals[portalName] = &boundPortalEntry{
					name:         portalName,
					stmt:         stmt,
					paramFormats: pFmts,
					paramValues:  pVals,
					paramIsNull:  pNulls,
					rawParamBody: rawParamSec,
					resFormats:   rFmts,
				}
				// Remember raw Bind payload so we replay it verbatim after pre-image lock
				rawCopy := make([]byte, len(payload))
				copy(rawCopy, payload)
				boundPortals[portalName].rawParamBody = append(rawParamSec[:0:0], rawParamSec...)
				_ = rawCopy
				if err := writePGFrame(clientConn, '2', nil); err != nil {
					return "error", err
				}
				continue
			}

			if err := writePGFrame(upConn, 'B', payload); err != nil {
				return "error", err
			}
			mt, pl, ferr := flushAndReadNext(upConn)
			if ferr != nil {
				return "error", ferr
			}
			if mt == 'E' {
				ignoreTillSync = true
				_, _, _ = syncUpstream(upConn)
				if err := writePGFrame(clientConn, 'E', pl); err != nil {
					return "error", err
				}
				continue
			}
			boundPortals[portalName] = &boundPortalEntry{name: portalName, stmt: stmt}
			if err := writePGFrame(clientConn, mt, pl); err != nil {
				return "error", err
			}

		case 'D': // Extended Describe ('S' statement or 'P' portal)
			if ignoreTillSync {
				continue
			}
			if len(payload) < 2 {
				ignoreTillSync = true
				_ = sendPGError(clientConn, "08P01", "malformed Describe frame")
				continue
			}
			kind := payload[0]
			targetName := strings.TrimSuffix(string(payload[1:]), "\x00")
			var stmt *preparedStmtEntry
			if kind == 'S' {
				stmt = preparedStmts[targetName]
			} else if bp := boundPortals[targetName]; bp != nil {
				stmt = bp.stmt
			}
			isCapturedDML := stmt != nil && stmt.cls.Class == StmtGuardedDML && (stmt.cls.DML.Op == "INSERT" || stmt.cls.DML.Op == "UPDATE")

			// If client runs Describe('P') on a deferred Guarded DML portal, ask upstream via Describe('S', stmt.name)
			// (which returns 't' + 'T'; we drop 't' and scrub 'T' -> client's 'T' or 'n'!)
			if kind == 'P' && stmt != nil && (stmt.cls.Class == StmtGuardedDML || stmt.cls.Class == StmtTxCommit) {
				descS := append([]byte{'S'}, append([]byte(stmt.name), 0)...)
				if err := writePGFrame(upConn, 'D', descS); err != nil {
					return "error", err
				}
				if err := writePGFrame(upConn, 'H', nil); err != nil {
					return "error", err
				}
				mt1, pl1, err1 := readPGFrameBounded(upConn, maxBackendFrameSize)
				if err1 != nil {
					return "error", err1
				}
				if mt1 == 'E' {
					ignoreTillSync = true
					_, _, _ = syncUpstream(upConn)
					_ = writePGFrame(clientConn, 'E', pl1)
					continue
				}
				// Read second frame ('T' or 'n')
				mt2, pl2, err2 := readPGFrameBounded(upConn, maxBackendFrameSize)
				if err2 != nil {
					return "error", err2
				}
				if isCapturedDML {
					if !stmt.cls.DML.HasReturning {
						_ = writePGFrame(clientConn, 'n', nil)
					} else {
						stripped, serr := StripTrailingRewindColumnFromRowDesc(pl2)
						if serr != nil {
							return "error", serr
						}
						_ = writePGFrame(clientConn, 'T', stripped)
					}
				} else {
					_ = writePGFrame(clientConn, mt2, pl2)
				}
				continue
			}

			if err := writePGFrame(upConn, 'D', payload); err != nil {
				return "error", err
			}
			if err := writePGFrame(upConn, 'H', nil); err != nil {
				return "error", err
			}
			if kind == 'S' {
				mt1, pl1, err1 := readPGFrameBounded(upConn, maxBackendFrameSize)
				if err1 != nil {
					return "error", err1
				}
				if mt1 == 'E' {
					ignoreTillSync = true
					_, _, _ = syncUpstream(upConn)
					_ = writePGFrame(clientConn, 'E', pl1)
					continue
				}
				if err := writePGFrame(clientConn, mt1, pl1); err != nil {
					return "error", err
				}
			}
			mt2, pl2, err2 := readPGFrameBounded(upConn, maxBackendFrameSize)
			if err2 != nil {
				return "error", err2
			}
			if mt2 == 'E' {
				ignoreTillSync = true
				_, _, _ = syncUpstream(upConn)
				_ = writePGFrame(clientConn, 'E', pl2)
				continue
			}
			if isCapturedDML && mt2 == 'T' {
				if !stmt.cls.DML.HasReturning {
					_ = writePGFrame(clientConn, 'n', nil)
				} else {
					stripped, serr := StripTrailingRewindColumnFromRowDesc(pl2)
					if serr != nil {
						return "error", serr
					}
					_ = writePGFrame(clientConn, 'T', stripped)
				}
			} else {
				_ = writePGFrame(clientConn, mt2, pl2)
			}

		case 'E': // Extended Execute
			if ignoreTillSync {
				continue
			}
			nulIdx := bytes.IndexByte(payload, 0)
			if nulIdx < 0 || nulIdx+5 > len(payload) {
				ignoreTillSync = true
				_ = sendPGError(clientConn, "08P01", "malformed Execute frame")
				continue
			}
			portalName := string(payload[:nulIdx])
			bp := boundPortals[portalName]
			if bp == nil || bp.stmt == nil {
				ignoreTillSync = true
				_ = sendPGError(clientConn, "34000", fmt.Sprintf("portal %q does not exist", portalName))
				continue
			}
			stmt := bp.stmt

			if stmt.cls.Class == StmtTxCommit {
				sealedArt, tag, finalSt, errCode, errMsg := sealAndCommitIfNeeded(upConn, txBuf, opts, stmt.cleanSQL)
				txStatus = finalSt
				if errCode != "" {
					ignoreTillSync = true
					_ = sendPGError(clientConn, errCode, errMsg)
				} else {
					if opts.EmitRewindNotices && sealedArt != nil {
						if np := formatRewindNoticeFrame(sealedArt); len(np) > 0 {
							_ = writePGFrame(clientConn, 'N', np)
						}
					}
					if tag == "" {
						tag = "COMMIT"
					}
					_ = writePGFrame(clientConn, 'C', append([]byte(tag), 0))
				}
				continue
			}

			if stmt.cls.Class != StmtGuardedDML {
				// Track tx state transitions for BEGIN / SAVEPOINT / ROLLBACK sent via Extended Execute
				switch stmt.cls.Class {
				case StmtTxBegin:
					txBuf.OnBegin()
				case StmtSavepoint:
					txBuf.OnSavepoint(stmt.cls.SavepointName)
				case StmtReleaseSavepoint:
					txBuf.OnReleaseSavepoint(stmt.cls.SavepointName)
				case StmtRollbackToSavepoint:
					txBuf.OnRollbackToSavepoint(stmt.cls.SavepointName)
				case StmtTxRollback:
					txBuf.OnRollback()
				}
				if err := writePGFrame(upConn, 'E', payload); err != nil {
					return "error", err
				}
				if err := writePGFrame(upConn, 'H', nil); err != nil {
					return "error", err
				}
				for {
					mt, pl, ferr := readPGFrameBounded(upConn, maxBackendFrameSize)
					if ferr != nil {
						return "error", ferr
					}
					if mt == 'E' {
						ignoreTillSync = true
						txSt, _, _ := syncUpstream(upConn)
						if txSt != 0 {
							txStatus = txSt
							txBuf.SyncUpstreamTxStatus(txStatus)
						}
						_ = writePGFrame(clientConn, 'E', pl)
						break
					}
					_ = writePGFrame(clientConn, mt, pl)
					if mt == 'C' || mt == 'I' || mt == 's' {
						break
					}
				}
				continue
			}

			// --- Execute Guarded DML via Extended Query Protocol ---
			dml := stmt.cls.DML
			if txStatus == 'E' {
				ignoreTillSync = true
				_ = sendPGError(clientConn, "25P02", "current transaction is aborted, commands ignored until end of transaction block")
				continue
			}

			// Note: If unnamed statement ("") was prepared before LookupOrIntrospect, running a Simple Query
			// on upConn does NOT destroy unnamed *prepared statements* in PostgreSQL (only unnamed *portals*,
			// which we deliberately deferred binding until after pre-image capture!).
			meta, merr := catCache.LookupOrIntrospect(upConn, dml.Schema, dml.Table)
			if merr != nil {
				ignoreTillSync = true
				_ = sendPGError(clientConn, "42501", merr.Error())
				continue
			}
			sqlSHA := ComputeGuardedSQLSHA256(stmt.cleanSQL, bp.paramFormats, bp.paramValues, bp.paramIsNull)

			if dml.Op == "INSERT" {
				ok, stCode, msg := evaluateBlastRadiusGate(opts, dml, meta, sqlSHA, dml.InsertTupleCount, stmt.approvalEnv)
				if !ok {
					ignoreTillSync = true
					_ = sendPGError(clientConn, stCode, msg)
					continue
				}
			}

			autoTx, serr := openRewindSavepoint(upConn, txStatus)
			if serr != nil {
				ignoreTillSync = true
				_ = sendPGError(clientConn, "25P02", serr.Error())
				continue
			}

			var preRows []json.RawMessage
			if dml.Op == "UPDATE" || dml.Op == "DELETE" {
				preSQL := BuildBoundedPreImageSelect(dml, meta, pol.HardBlockMaxRows)
				rows, perr := execParameterizedPreImage(upConn, preSQL, stmt.inferredOID, bp.rawParamBody)
				if perr != nil {
					txStatus = rollbackRewindSavepoint(upConn, autoTx)
					ignoreTillSync = true
					_ = sendPGError(clientConn, "42601", perr.Error())
					continue
				}
				preRows = rows
				ok, stCode, msg := evaluateBlastRadiusGate(opts, dml, meta, sqlSHA, len(preRows), stmt.approvalEnv)
				if !ok {
					txStatus = rollbackRewindSavepoint(upConn, autoTx)
					ignoreTillSync = true
					_ = sendPGError(clientConn, stCode, msg)
					continue
				}
			}

			// Now Bind & Execute the client's prepared DML portal inside our active savepoint!
			stripCaptureCol := dml.Op == "INSERT" || dml.Op == "UPDATE"
			var bindBuf bytes.Buffer
			bindBuf.WriteString(bp.name)
			bindBuf.WriteByte(0)
			bindBuf.WriteString(stmt.name)
			bindBuf.WriteByte(0)
			bindBuf.Write(bp.rawParamBody)
			// Append result format codes: in PG wire v3, 0 = all text, 1 = apply single format to all columns,
			// >1 = per-column array matching natts (so when stripCaptureCol added __tg_rw_row, append 0 for it!).
			outResFmts := bp.resFormats
			if stripCaptureCol && len(outResFmts) > 1 {
				outResFmts = append(append([]int16(nil), outResFmts...), 0)
			}
			var rfCnt [2]byte
			binary.BigEndian.PutUint16(rfCnt[:], uint16(len(outResFmts)))
			bindBuf.Write(rfCnt[:])
			for _, rf := range outResFmts {
				var rfb [2]byte
				binary.BigEndian.PutUint16(rfb[:], uint16(rf))
				bindBuf.Write(rfb[:])
			}

			if err := writePGFrame(upConn, 'B', bindBuf.Bytes()); err != nil {
				return "error", err
			}
			if err := writePGFrame(upConn, 'E', payload); err != nil {
				return "error", err
			}
			if err := writePGFrame(upConn, 'H', nil); err != nil {
				return "error", err
			}

			type bufferedFrame struct {
				mt byte
				pl []byte
			}
			var clientFrames []bufferedFrame
			var postRows []json.RawMessage
			var upstreamErr []byte

			for {
				mt, pl, ferr := readPGFrameBounded(upConn, maxBackendFrameSize)
				if ferr != nil {
					return "error", ferr
				}
				switch mt {
				case '2': // BindComplete from deferred Bind (already sent '2' to client on 'B')
				case 'D':
					if stripCaptureCol {
						stripped, capJSON, derr := StripTrailingRewindColumnFromDataRow(pl)
						if derr != nil {
							return "error", derr
						}
						if len(capJSON) > 0 {
							postRows = append(postRows, capJSON)
						}
						if dml.HasReturning {
							clientFrames = append(clientFrames, bufferedFrame{mt: 'D', pl: stripped})
						}
					} else {
						clientFrames = append(clientFrames, bufferedFrame{mt: 'D', pl: pl})
					}
				case 'C', 's':
					clientFrames = append(clientFrames, bufferedFrame{mt: mt, pl: pl})
					goto extExecDone
				case 'E':
					upstreamErr = pl
					goto extExecDone
				}
			}

		extExecDone:
			if upstreamErr != nil {
				_, _, _ = syncUpstream(upConn)
				txStatus = rollbackRewindSavepoint(upConn, autoTx)
				ignoreTillSync = true
				_ = writePGFrame(clientConn, 'E', upstreamErr)
				continue
			}

			deltas, derr := buildRowDeltasFromPreAndPost(dml.Op, meta, preRows, postRows)
			if derr != nil {
				txStatus = rollbackRewindSavepoint(upConn, autoTx)
				ignoreTillSync = true
				_ = sendPGError(clientConn, "58000", "TimedGate Rewind pre/post-image reconciliation failed; rolled back safely: "+derr.Error())
				continue
			}

			var genCols []string
			for col := range meta.GeneratedCols {
				genCols = append(genCols, col)
			}
			if aerr := txBuf.AppendStep(RewindStep{
				Op:            dml.Op,
				Schema:        dml.Schema,
				Table:         dml.Table,
				PKColumns:     append([]string(nil), meta.PKColumns...),
				ColTypes:      meta.ColTypeByName,
				GeneratedCols: genCols,
				SQLSHA256:     sqlSHA,
				AffectedCols:  computeAffectedColumns(dml, meta),
				Rows:          deltas,
			}); aerr != nil {
				txStatus = rollbackRewindSavepoint(upConn, autoTx)
				ignoreTillSync = true
				_ = sendPGError(clientConn, "53100", aerr.Error())
				continue
			}

			var sealedArt *SealedRewindArtifact
			if autoTx {
				var errCode, errMsg string
				sealedArt, _, txStatus, errCode, errMsg = sealAndCommitIfNeeded(upConn, txBuf, opts, "COMMIT;")
				if errCode != "" {
					ignoreTillSync = true
					_ = sendPGError(clientConn, errCode, errMsg)
					continue
				}
			} else {
				_, _, finalSt, rerr := execInternalSimpleQuery(upConn, "RELEASE SAVEPOINT "+internalRewindSavepoint+";")
				if rerr != nil {
					txStatus = rollbackRewindSavepoint(upConn, false)
					ignoreTillSync = true
					_ = sendPGError(clientConn, "58000", rerr.Error())
					continue
				}
				txStatus = finalSt
			}

			if opts.EmitRewindNotices && sealedArt != nil {
				if np := formatRewindNoticeFrame(sealedArt); len(np) > 0 {
					if err := writePGFrame(clientConn, 'N', np); err != nil {
						return "error", err
					}
				}
			}
			for _, cf := range clientFrames {
				if err := writePGFrame(clientConn, cf.mt, cf.pl); err != nil {
					return "error", err
				}
			}

		case 'C': // Extended Close ('S' or 'P')
			if ignoreTillSync {
				continue
			}
			if len(payload) >= 2 {
				kind := payload[0]
				name := strings.TrimSuffix(string(payload[1:]), "\x00")
				if kind == 'S' {
					delete(preparedStmts, name)
				} else if kind == 'P' {
					if bp := boundPortals[name]; bp != nil && (bp.stmt.cls.Class == StmtGuardedDML || bp.stmt.cls.Class == StmtTxCommit) {
						delete(boundPortals, name)
						_ = writePGFrame(clientConn, '3', nil)
						continue
					}
					delete(boundPortals, name)
				}
			}
			if err := writePGFrame(upConn, 'C', payload); err != nil {
				return "error", err
			}
			mt, pl, ferr := flushAndReadNext(upConn)
			if ferr != nil {
				return "error", ferr
			}
			_ = writePGFrame(clientConn, mt, pl)

		case 'H': // Flush
			// All responses for 'P', 'B', 'D', 'E', 'C' were already flushed and delivered synchronously!
			continue

		case 'S': // Sync
			ignoreTillSync = false
			delete(boundPortals, "")
			txSt, _, serr := syncUpstream(upConn)
			if serr != nil {
				return "error", serr
			}
			if txSt != 0 {
				txStatus = txSt
				txBuf.SyncUpstreamTxStatus(txStatus)
			}
			if err := sendReadyForQuery(clientConn, txStatus); err != nil {
				return "error", err
			}

		case 'F': // Fast-Path FunctionCall — unconditionally blocked
			if opts.OnQuery != nil {
				opts.OnQuery(time.Since(start).Milliseconds(), "[BLOCKED_FASTPATH_FUNCTION_CALL]", true, true)
			}
			if opts.AutoKillCrit {
				killedReason.Store("ddl_guard_killed")
				_ = sendPGError(clientConn, "42501", "TimedGate Active SQL Circuit Breaker terminated session on blocked fast-path FunctionCall ('F').")
				return "ddl_guard_killed", nil
			}
			if !ignoreTillSync {
				_ = sendPGError(clientConn, "42501", "TimedGate blocks PostgreSQL fast-path FunctionCall ('F') messages.")
				_ = sendReadyForQuery(clientConn, txStatus)
			}

		case 'd', 'c', 'f': // COPY data frames — blocked under Guarded DML
			continue

		default:
			killedReason.Store("protocol_violation")
			_ = sendPGError(clientConn, "08P01", fmt.Sprintf("TimedGate rejected unexpected PostgreSQL frontend message type %q (0x%02x).", msgType, msgType))
			return "protocol_violation", fmt.Errorf("%w: 0x%02x", errUnexpectedFrontendMessage, msgType)
		}
	}
}
