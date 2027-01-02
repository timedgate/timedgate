package grant

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	DBWriteModeReadOnly   = "read_only"
	DBWriteModeGuardedDML = "guarded_dml"

	AbsoluteMaxHardBlockRows    = 5000
	DefaultMaxDeltaBundleBytes  = 2 * 1024 * 1024  // 2 MiB default per-tx delta cap (trial guardrail)
	AbsoluteMaxDeltaBundleBytes = 16 * 1024 * 1024 // 16 MiB absolute ceiling per-tx delta bundle
)

// DBWritePolicy scopes v1.4 TimedGate Rewind guarded DML mutations on PostgreSQL grants.
// When nil or Mode == "read_only", pgproxy enforces full read-only wire isolation.
type DBWritePolicy struct {
	Mode                 string   `json:"mode"`                               // "read_only" | "guarded_dml"
	AllowedTables        []string `json:"allowed_tables,omitempty"`           // e.g. ["public.orders", "billing.invoices", "app.*"]
	AllowedOps           []string `json:"allowed_ops,omitempty"`              // subset of ["INSERT", "UPDATE", "DELETE"]
	AutoApproveMaxRows   int      `json:"auto_approve_max_rows,omitempty"`    // e.g. 10 (0..N auto-commits with pre-image capture)
	ApprovalHoldMaxRows  int      `json:"approval_hold_max_rows,omitempty"`   // e.g. 500 on paid tiers (== AutoApproveMaxRows on trial)
	HardBlockMaxRows     int      `json:"hard_block_max_rows,omitempty"`      // e.g. 500 (or 10 on trial); >HardBlockMaxRows rejects immediately
	MaxDeltaBundleBytes  int      `json:"max_delta_bundle_bytes,omitempty"`   // e.g. 2097152 (2 MiB) on trial, up to 16 MiB on paid
	RequireRewindCapture bool     `json:"require_rewind_capture,omitempty"`   // must be true when mode == "guarded_dml"
}

// MutationApprovalGrant authorizes a specific blast-radius-held SQL statement (11..500 rows)
// inside an active guarded_dml PostgreSQL session after human peer review of the dry-run count & columns.
type MutationApprovalGrant struct {
	V                   int    `json:"v"`
	Type                string `json:"type"` // must be "mutation_approve"
	JTI                 string `json:"jti"`
	SessionJTI          string `json:"session_jti"`
	OrgID               string `json:"org_id"`
	TargetID            string `json:"target_id"`
	Table               string `json:"table"`      // normalized "schema.table"
	Op                  string `json:"op"`         // "INSERT" | "UPDATE" | "DELETE"
	SQLSHA256           string `json:"sql_sha256"` // lowercase 64-hex SHA-256 of canonical statement + bound params
	MaxApprovedRows     int    `json:"max_approved_rows"`
	ApproverEmail       string `json:"approver_email"`
	RequiredApprovals   int    `json:"required_approvals,omitempty"`
	SecondApproverEmail string `json:"second_approver_email,omitempty"`
	IAT                 int64  `json:"iat"`
	EXP                 int64  `json:"exp"`
}

func isValidSQLIdent(s string) bool {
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

func isForbiddenSystemSchema(schemaLower string) bool {
	return schemaLower == "pg_catalog" ||
		schemaLower == "information_schema" ||
		schemaLower == "pg_toast" ||
		strings.HasPrefix(schemaLower, "pg_temp") ||
		strings.HasPrefix(schemaLower, "pg_toast_temp")
}

// NormalizeTablePattern normalizes "orders" -> "public.orders", "Billing.Orders" -> "billing.orders",
// and validates "schema.*" or "schema.table" while rejecting PostgreSQL system catalogs.
func NormalizeTablePattern(raw string, allowTableWildcard bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed != raw {
		return "", fmt.Errorf("invalid table identifier %q", raw)
	}
	schemaPart := "public"
	tablePart := trimmed
	if strings.Contains(trimmed, ".") {
		parts := strings.Split(trimmed, ".")
		if len(parts) != 2 {
			return "", fmt.Errorf("table pattern %q must be 'table' or 'schema.table'", raw)
		}
		schemaPart = parts[0]
		tablePart = parts[1]
	}
	if !isValidSQLIdent(schemaPart) {
		return "", fmt.Errorf("invalid schema identifier %q in %q", schemaPart, raw)
	}
	schemaLower := strings.ToLower(schemaPart)
	if isForbiddenSystemSchema(schemaLower) {
		return "", fmt.Errorf("system catalog schema %q is forbidden in guarded_dml", schemaLower)
	}
	if tablePart == "*" {
		if !allowTableWildcard {
			return "", fmt.Errorf("wildcard table %q not permitted here", raw)
		}
		return schemaLower + ".*", nil
	}
	if !isValidSQLIdent(tablePart) {
		return "", fmt.Errorf("invalid table identifier %q in %q", tablePart, raw)
	}
	return schemaLower + "." + strings.ToLower(tablePart), nil
}

// ValidateDBWritePolicy enforces fail-closed invariants on DBWritePolicy.
func ValidateDBWritePolicy(p *DBWritePolicy, dbReadOnlyFlag bool) error {
	if p == nil {
		return nil
	}
	switch p.Mode {
	case DBWriteModeReadOnly:
		return nil
	case DBWriteModeGuardedDML:
		if dbReadOnlyFlag {
			return errors.New("db_read_only cannot be true when db_write_policy.mode is guarded_dml")
		}
		if !p.RequireRewindCapture {
			return errors.New("require_rewind_capture must be true when db_write_policy.mode is guarded_dml")
		}
		if len(p.AllowedTables) == 0 || len(p.AllowedTables) > 128 {
			return errors.New("guarded_dml requires 1..128 allowed_tables entries")
		}
		seenTables := make(map[string]struct{}, len(p.AllowedTables))
		for _, t := range p.AllowedTables {
			norm, err := NormalizeTablePattern(t, true)
			if err != nil {
				return err
			}
			if _, dup := seenTables[norm]; dup {
				return fmt.Errorf("duplicate allowed_tables pattern %q", norm)
			}
			seenTables[norm] = struct{}{}
		}
		if len(p.AllowedOps) == 0 || len(p.AllowedOps) > 3 {
			return errors.New("guarded_dml requires 1..3 allowed_ops (INSERT, UPDATE, DELETE)")
		}
		seenOps := make(map[string]struct{}, len(p.AllowedOps))
		for _, op := range p.AllowedOps {
			if op != "INSERT" && op != "UPDATE" && op != "DELETE" {
				return fmt.Errorf("unsupported DML operation %q (expected uppercase INSERT, UPDATE, or DELETE)", op)
			}
			if _, dup := seenOps[op]; dup {
				return fmt.Errorf("duplicate allowed_ops entry %q", op)
			}
			seenOps[op] = struct{}{}
		}
		if p.AutoApproveMaxRows < 0 {
			return errors.New("auto_approve_max_rows cannot be negative")
		}
		if p.ApprovalHoldMaxRows < p.AutoApproveMaxRows {
			return fmt.Errorf("approval_hold_max_rows (%d) cannot be less than auto_approve_max_rows (%d)", p.ApprovalHoldMaxRows, p.AutoApproveMaxRows)
		}
		if p.HardBlockMaxRows <= 0 || p.HardBlockMaxRows < p.ApprovalHoldMaxRows || p.HardBlockMaxRows > AbsoluteMaxHardBlockRows {
			return fmt.Errorf("hard_block_max_rows (%d) must be in [%d, %d]", p.HardBlockMaxRows, p.ApprovalHoldMaxRows, AbsoluteMaxHardBlockRows)
		}
		if p.MaxDeltaBundleBytes < 0 || p.MaxDeltaBundleBytes > AbsoluteMaxDeltaBundleBytes {
			return fmt.Errorf("max_delta_bundle_bytes (%d) exceeds ceiling %d", p.MaxDeltaBundleBytes, AbsoluteMaxDeltaBundleBytes)
		}
		return nil
	default:
		return fmt.Errorf("unsupported db_write_policy.mode %q", p.Mode)
	}
}

// EffectiveMaxDeltaBytes returns the configured byte ceiling per committed transaction delta bundle.
func (p *DBWritePolicy) EffectiveMaxDeltaBytes() int {
	if p == nil || p.MaxDeltaBundleBytes <= 0 {
		return DefaultMaxDeltaBundleBytes
	}
	if p.MaxDeltaBundleBytes > AbsoluteMaxDeltaBundleBytes {
		return AbsoluteMaxDeltaBundleBytes
	}
	return p.MaxDeltaBundleBytes
}

// AllowsTableOp checks whether (schema, table, op) is permitted under DBWritePolicy.
func (p *DBWritePolicy) AllowsTableOp(schema, table, op string) bool {
	if p == nil || p.Mode != DBWriteModeGuardedDML {
		return false
	}
	normTarget, err := NormalizeTablePattern(schema+"."+table, false)
	if err != nil {
		return false
	}
	opUpper := strings.ToUpper(strings.TrimSpace(op))
	opAllowed := false
	for _, candidate := range p.AllowedOps {
		if strings.EqualFold(candidate, opUpper) {
			opAllowed = true
			break
		}
	}
	if !opAllowed {
		return false
	}
	schemaWildcard := strings.ToLower(schema) + ".*"
	for _, rawPat := range p.AllowedTables {
		normPat, err := NormalizeTablePattern(rawPat, true)
		if err != nil {
			continue
		}
		if normPat == normTarget || normPat == schemaWildcard {
			return true
		}
	}
	return false
}

// VerifyMutationApproval cryptographically verifies a single-use human peer approval token
// unlocking a blast-radius-held SQL mutation (AutoApproveMaxRows < candidateRows <= ApprovalHoldMaxRows)
// inside an active PostgreSQL session.
func (v *Verifier) VerifyMutationApproval(
	rawJSON []byte,
	proof ApproverProof,
	activeGrant *GrantPayload,
	expectedTable string,
	expectedOp string,
	expectedSQLSHA256 string,
	candidateRows int,
) (*MutationApprovalGrant, error) {
	if activeGrant == nil || activeGrant.DBWritePolicy == nil || activeGrant.DBWritePolicy.Mode != DBWriteModeGuardedDML {
		return nil, errors.New("session grant does not permit guarded_dml mutation approvals")
	}
	var mg MutationApprovalGrant
	canon, err := unmarshalCanonicalStrict(rawJSON, &mg)
	if err != nil {
		return nil, fmt.Errorf("unmarshal MutationApprovalGrant: %w", err)
	}
	digestSum := sha256.Sum256(canon)
	digestB64 := base64.RawURLEncoding.EncodeToString(digestSum[:])

	if mg.V != 1 || mg.Type != "mutation_approve" {
		return nil, errors.New("invalid MutationApprovalGrant version or type")
	}
	if v.cfg.OrgID == "" || mg.OrgID != v.cfg.OrgID || mg.OrgID != activeGrant.OrgID {
		return nil, errors.New("MutationApprovalGrant org_id mismatch")
	}
	if mg.SessionJTI != activeGrant.JTI || mg.TargetID != activeGrant.TargetID {
		return nil, errors.New("MutationApprovalGrant session_jti or target_id mismatch")
	}
	if !IsValidJTI(mg.JTI) {
		return nil, fmt.Errorf("invalid MutationApprovalGrant jti %q", mg.JTI)
	}
	for _, chk := range [][2]string{
		{"approver_email", mg.ApproverEmail},
		{"second_approver_email", mg.SecondApproverEmail},
		{"proof.signer_email", proof.SignerEmail},
	} {
		if err := checkNoSurroundingWhitespace(chk[0], chk[1]); err != nil {
			return nil, err
		}
	}

	normTbl, err := NormalizeTablePattern(expectedTable, false)
	if err != nil || mg.Table != normTbl {
		return nil, fmt.Errorf("MutationApprovalGrant table mismatch: got %q want %q", mg.Table, normTbl)
	}
	if mg.Op != strings.ToUpper(strings.TrimSpace(expectedOp)) {
		return nil, fmt.Errorf("MutationApprovalGrant op mismatch: got %q want %q", mg.Op, expectedOp)
	}
	wantHash := strings.ToLower(strings.TrimSpace(expectedSQLSHA256))
	if len(wantHash) != 64 || len(mg.SQLSHA256) != 64 {
		return nil, errors.New("invalid sql_sha256 digest length")
	}
	if _, err := hex.DecodeString(mg.SQLSHA256); err != nil {
		return nil, errors.New("invalid sql_sha256 hex encoding")
	}
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(mg.SQLSHA256)), []byte(wantHash)) != 1 {
		return nil, errors.New("MutationApprovalGrant sql_sha256 does not match statement + parameters")
	}
	if mg.MaxApprovedRows <= 0 || mg.MaxApprovedRows > activeGrant.DBWritePolicy.ApprovalHoldMaxRows {
		return nil, fmt.Errorf("max_approved_rows (%d) exceeds session policy approval_hold_max_rows (%d)", mg.MaxApprovedRows, activeGrant.DBWritePolicy.ApprovalHoldMaxRows)
	}
	if candidateRows > mg.MaxApprovedRows {
		return nil, fmt.Errorf("live candidate row count (%d) exceeds max_approved_rows (%d)", candidateRows, mg.MaxApprovedRows)
	}

	// Anti-self-approval
	if normEmail(mg.ApproverEmail) == "" || normEmail(mg.ApproverEmail) == normEmail(activeGrant.ContractorEmail) {
		return nil, errors.New("self-approval forbidden on blast-radius mutation hold")
	}

	requireQuorum := mg.RequiredApprovals >= 2 || activeGrant.RequiredApprovals >= 2
	if requireQuorum && proof.Mode == "pagerduty_breakglass" {
		return nil, errors.New("pagerduty_breakglass cannot bypass 2-of-N quorum on mutation hold")
	}
	thumb1, err := v.verifyProof(proof, digestB64, digestSum[:], mg.ApproverEmail, requireQuorum)
	if err != nil {
		return nil, fmt.Errorf("mutation approver proof rejected: %w", err)
	}
	if requireQuorum {
		if proof.SecondProof == nil {
			return nil, errors.New("quorum mutation approval missing second_proof")
		}
		if proof.SecondProof.Mode == "pagerduty_breakglass" {
			return nil, errors.New("quorum mutation second_proof cannot use pagerduty_breakglass")
		}
		if err := checkNoSurroundingWhitespace("second_proof.signer_email", proof.SecondProof.SignerEmail); err != nil {
			return nil, err
		}
		pinnedSecond := normEmail(mg.SecondApproverEmail)
		proofSecond := normEmail(proof.SecondProof.SignerEmail)
		if pinnedSecond != "" && proofSecond != "" && proofSecond != pinnedSecond {
			return nil, errors.New("quorum second_proof signer_email does not match pinned second_approver_email")
		}
		secondEmail := mg.SecondApproverEmail
		if pinnedSecond == "" {
			secondEmail = proof.SecondProof.SignerEmail
		}
		if normEmail(secondEmail) == "" || normEmail(secondEmail) == normEmail(mg.ApproverEmail) || normEmail(secondEmail) == normEmail(activeGrant.ContractorEmail) {
			return nil, errors.New("quorum second approver must be distinct from first approver and session actor")
		}
		thumb2, err := v.verifyProof(*proof.SecondProof, digestB64, digestSum[:], secondEmail, true)
		if err != nil {
			return nil, fmt.Errorf("second approver mutation quorum proof rejected: %w", err)
		}
		var zeroThumb [32]byte
		if thumb1 == zeroThumb || thumb2 == zeroThumb || subtle.ConstantTimeCompare(thumb1[:], thumb2[:]) == 1 {
			return nil, errors.New("quorum second_proof must be signed by a cryptographically distinct approver key/subject")
		}
	}

	now := v.cfg.NowFunc().Unix()
	if mg.IAT <= 0 || mg.IAT > now+300 {
		return nil, fmt.Errorf("invalid MutationApprovalGrant iat %d", mg.IAT)
	}
	if mg.EXP <= now || mg.EXP > activeGrant.EXP {
		return nil, errors.New("MutationApprovalGrant expired or exceeds parent session grant exp")
	}
	if err := v.consumeJTI("mut:"+mg.JTI, mg.EXP); err != nil {
		return nil, err
	}
	return &mg, nil
}
