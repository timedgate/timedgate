package pgproxy

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// RewindRowDelta captures the exact before/after JSONB state and primary-key map of a single mutated row.
type RewindRowDelta struct {
	PK      map[string]any  `json:"pk"`
	AfterPK map[string]any  `json:"after_pk,omitempty"` // populated on UPDATE if PK columns changed
	Before  json.RawMessage `json:"before,omitempty"`   // populated for UPDATE and DELETE
	After   json.RawMessage `json:"after,omitempty"`    // populated for INSERT and UPDATE
}

// RewindStep records one executed DML statement inside a committed transaction.
type RewindStep struct {
	StepSeq       int              `json:"step_seq"`
	Op            string           `json:"op"` // "INSERT" | "UPDATE" | "DELETE"
	Schema        string           `json:"schema"`
	Table         string           `json:"table"`
	PKColumns     []string         `json:"pk_columns"`
	ColTypes      map[string]string `json:"col_types,omitempty"`
	GeneratedCols []string         `json:"generated_cols,omitempty"`
	SQLSHA256     string           `json:"sql_sha256"`
	AffectedCols  []string         `json:"affected_cols,omitempty"`
	Rows          []RewindRowDelta `json:"rows"`
	RecordedAtUTC string           `json:"recorded_at_utc"`

	approxBytes int
}

// RewindDeltaBundle is the immutable commit-sealed pre/post-image delta artifact uploaded to S3 WORM
// right before a mutating PostgreSQL transaction commits.
type RewindDeltaBundle struct {
	SchemaVersion string       `json:"schema"` // "timedgate.rewind.delta.v1"
	RewindID      string       `json:"rewind_id"`
	OrgID         string       `json:"org_id,omitempty"`
	SessionJTI    string       `json:"session_jti,omitempty"`
	TargetID      string       `json:"target_id,omitempty"`
	ActorEmail    string       `json:"actor_email,omitempty"`
	CommittedAt   string       `json:"committed_at_utc"`
	TotalRows     int          `json:"total_rows"`
	Steps         []RewindStep `json:"steps"`
}

// SealedRewindArtifact holds the gzipped NDJSON/JSON bytes, SHA-256 digest, and summary metadata
// ready for S3 WORM upload and control-plane indexing.
type SealedRewindArtifact struct {
	Bundle          RewindDeltaBundle
	GzipBytes       []byte
	GzipSHA256Hex   string
	RawJSONBytesLen int
}

type savepointMark struct {
	name      string
	stepCount int
	usedBytes int
}

// RewindTxBuffer tracks uncommitted RewindSteps across implicit autocommit and explicit
// BEGIN ... SAVEPOINT ... ROLLBACK TO SAVEPOINT ... COMMIT transactions, enforcing MaxDeltaBundleBytes.
type RewindTxBuffer struct {
	orgID         string
	sessionJTI    string
	targetID      string
	actorEmail    string
	maxDeltaBytes int

	inExplicitTx bool
	txFailed     bool
	steps        []RewindStep
	savepoints   []savepointMark
	usedBytes    int
	nextStepSeq  int
}

func NewRewindTxBuffer(orgID, sessionJTI, targetID, actorEmail string, maxDeltaBytes int) *RewindTxBuffer {
	if maxDeltaBytes <= 0 {
		maxDeltaBytes = 2 * 1024 * 1024
	}
	return &RewindTxBuffer{
		orgID:         orgID,
		sessionJTI:    sessionJTI,
		targetID:      targetID,
		actorEmail:    actorEmail,
		maxDeltaBytes: maxDeltaBytes,
	}
}

func (b *RewindTxBuffer) InExplicitTx() bool {
	return b != nil && b.inExplicitTx
}

func (b *RewindTxBuffer) HasPendingSteps() bool {
	return b != nil && len(b.steps) > 0
}

func (b *RewindTxBuffer) OnBegin() {
	if b == nil {
		return
	}
	if !b.inExplicitTx {
		b.inExplicitTx = true
		b.txFailed = false
		b.steps = nil
		b.savepoints = nil
		b.usedBytes = 0
		b.nextStepSeq = 0
	}
}

func (b *RewindTxBuffer) OnSavepoint(name string) {
	if b == nil || !b.inExplicitTx {
		return
	}
	b.savepoints = append(b.savepoints, savepointMark{
		name:      strings.ToLower(strings.TrimSpace(name)),
		stepCount: len(b.steps),
		usedBytes: b.usedBytes,
	})
}

func (b *RewindTxBuffer) OnReleaseSavepoint(name string) {
	if b == nil || !b.inExplicitTx {
		return
	}
	target := strings.ToLower(strings.TrimSpace(name))
	for i := len(b.savepoints) - 1; i >= 0; i-- {
		if b.savepoints[i].name == target {
			// Releasing sp_i merges sp_i..top into parent scope, removing savepoint markers >= i
			b.savepoints = b.savepoints[:i]
			return
		}
	}
}

func (b *RewindTxBuffer) OnRollbackToSavepoint(name string) {
	if b == nil || !b.inExplicitTx {
		return
	}
	target := strings.ToLower(strings.TrimSpace(name))
	for i := len(b.savepoints) - 1; i >= 0; i-- {
		if b.savepoints[i].name == target {
			mark := b.savepoints[i]
			if mark.stepCount <= len(b.steps) {
				b.steps = b.steps[:mark.stepCount]
			}
			b.usedBytes = mark.usedBytes
			// PostgreSQL keeps the savepoint itself defined after ROLLBACK TO SAVEPOINT, discarding deeper ones
			b.savepoints = b.savepoints[:i+1]
			b.txFailed = false
			return
		}
	}
}

func (b *RewindTxBuffer) OnRollback() {
	if b == nil {
		return
	}
	b.inExplicitTx = false
	b.txFailed = false
	b.steps = nil
	b.savepoints = nil
	b.usedBytes = 0
	b.nextStepSeq = 0
}

// SyncUpstreamTxStatus reconciles buffer state if an upstream SQL error transitions txStatus to 'E' or 'I'.
func (b *RewindTxBuffer) SyncUpstreamTxStatus(txStatus byte) {
	if b == nil {
		return
	}
	switch txStatus {
	case 'I':
		b.OnRollback()
	case 'E':
		b.txFailed = true
	case 'T':
		b.inExplicitTx = true
		b.txFailed = false
	}
}

// AppendStep validates that adding step stays within MaxDeltaBundleBytes and appends it to the open buffer.
func (b *RewindTxBuffer) AppendStep(step RewindStep) error {
	if b == nil {
		return errors.New("nil RewindTxBuffer")
	}
	if len(step.Rows) == 0 {
		return nil
	}
	stepBytes := 256
	for _, r := range step.Rows {
		stepBytes += len(r.Before) + len(r.After) + 64
	}
	if b.usedBytes+stepBytes > b.maxDeltaBytes {
		return fmt.Errorf(
			"TimedGate Rewind transaction delta size (%d bytes) exceeds grant max_delta_bundle_bytes ceiling (%d bytes); split into smaller batches or upgrade workspace plan",
			b.usedBytes+stepBytes,
			b.maxDeltaBytes,
		)
	}
	b.nextStepSeq++
	step.StepSeq = b.nextStepSeq
	if step.RecordedAtUTC == "" {
		step.RecordedAtUTC = time.Now().UTC().Format(time.RFC3339Nano)
	}
	step.approxBytes = stepBytes
	b.steps = append(b.steps, step)
	b.usedBytes += stepBytes
	return nil
}

func newRewindID() string {
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	return fmt.Sprintf("rw_%d_%s", time.Now().UTC().UnixMilli(), hex.EncodeToString(rnd[:]))
}

// BuildSealedArtifact serializes and gzips the buffered RewindSteps into a deterministic SHA-256 artifact
// WITHOUT clearing the buffer yet (caller clears via OnRollback/Reset after S3 WORM upload & COMMIT succeed).
func (b *RewindTxBuffer) BuildSealedArtifact() (*SealedRewindArtifact, error) {
	if b == nil || len(b.steps) == 0 {
		return nil, nil
	}
	totalRows := 0
	stepsCopy := make([]RewindStep, len(b.steps))
	for i, st := range b.steps {
		stepsCopy[i] = st
		totalRows += len(st.Rows)
	}
	bundle := RewindDeltaBundle{
		SchemaVersion: "timedgate.rewind.delta.v1",
		RewindID:      newRewindID(),
		OrgID:         b.orgID,
		SessionJTI:    b.sessionJTI,
		TargetID:      b.targetID,
		ActorEmail:    b.actorEmail,
		CommittedAt:   time.Now().UTC().Format(time.RFC3339Nano),
		TotalRows:     totalRows,
		Steps:         stepsCopy,
	}
	rawJSON, err := json.Marshal(bundle)
	if err != nil {
		return nil, fmt.Errorf("marshal RewindDeltaBundle: %w", err)
	}
	if len(rawJSON) > b.maxDeltaBytes {
		return nil, fmt.Errorf("serialized RewindDeltaBundle (%d bytes) exceeds max_delta_bundle_bytes (%d)", len(rawJSON), b.maxDeltaBytes)
	}
	var gzBuf bytes.Buffer
	gw, err := gzip.NewWriterLevel(&gzBuf, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	if _, err := gw.Write(rawJSON); err != nil {
		_ = gw.Close()
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	gzBytes := gzBuf.Bytes()
	sum := sha256.Sum256(gzBytes)
	return &SealedRewindArtifact{
		Bundle:          bundle,
		GzipBytes:       gzBytes,
		GzipSHA256Hex:   hex.EncodeToString(sum[:]),
		RawJSONBytesLen: len(rawJSON),
	}, nil
}

// ParseRewindDeltaBundle decompresses (if gzipped) and unmarshals a RewindDeltaBundle.
func ParseRewindDeltaBundle(data []byte) (*RewindDeltaBundle, error) {
	raw := data
	if len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b {
		gr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("open gzip rewind bundle: %w", err)
		}
		var out bytes.Buffer
		// Cap decompressed size at 32 MiB to prevent zip-bomb DoS
		lr := &limitedReaderErr{r: gr, max: 32 * 1024 * 1024}
		if _, err := out.ReadFrom(lr); err != nil {
			_ = gr.Close()
			return nil, fmt.Errorf("decompress rewind bundle: %w", err)
		}
		_ = gr.Close()
		raw = out.Bytes()
	}
	var bundle RewindDeltaBundle
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&bundle); err != nil {
		return nil, fmt.Errorf("decode RewindDeltaBundle JSON: %w", err)
	}
	if bundle.SchemaVersion != "timedgate.rewind.delta.v1" {
		return nil, fmt.Errorf("unsupported RewindDeltaBundle schema %q", bundle.SchemaVersion)
	}
	return &bundle, nil
}

type limitedReaderErr struct {
	r   interface{ Read([]byte) (int, error) }
	n   int64
	max int64
}

func (l *limitedReaderErr) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	l.n += int64(n)
	if l.n > l.max {
		return n, errors.New("rewind delta bundle exceeded 32 MiB decompression limit")
	}
	return n, err
}

// extractPKFromRowJSON parses a PostgreSQL to_jsonb(row) payload and extracts the primary-key map.
func extractPKFromRowJSON(rawRow json.RawMessage, pkCols []string) (map[string]any, error) {
	if len(pkCols) == 0 {
		return nil, errors.New("missing primary key column list")
	}
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(rawRow))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("decode row JSONB: %w", err)
	}
	pk := make(map[string]any, len(pkCols))
	for _, col := range pkCols {
		val, ok := m[col]
		if !ok {
			// Case-insensitive fallback if table column has mixed case
			for k, v := range m {
				if strings.EqualFold(k, col) {
					val = v
					ok = true
					break
				}
			}
		}
		if !ok || val == nil {
			return nil, fmt.Errorf("primary key column %q missing or NULL in captured row JSONB", col)
		}
		pk[col] = val
	}
	return pk, nil
}
