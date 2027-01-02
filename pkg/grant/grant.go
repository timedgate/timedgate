package grant

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf16"
)

// Versioned wire envelope constants (proto_ver=1; FlagE2EEAESGCM reserved for V2 WebCrypto E2EE).
const (
	ProtoVerV1      byte  = 1
	FlagPlaintext   byte  = 0x00
	FlagE2EEAESGCM  byte  = 0x01
	FlagE2EE        uint8 = 0x04
	FrameTypeData   byte  = 0x01
	FrameTypeRevoke byte  = 0x02
	FrameTypeExtend byte  = 0x03
	FrameTypeError  byte  = 0x05
)

// SessionError is emitted by the Connector before closing a stream so the browser can show
// an exact, actionable remediation card without leaking secrets or internal stack traces.
type SessionError struct {
	Code        string `json:"code"`
	Title       string `json:"title"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation"`
	Retryable   bool   `json:"retryable"`
}

// GrantPayload is the canonical JIT session authorization structure signed by the Approver's
// Customer IdP OIDC id_token (via nonce == DigestB64URL) or BYO Ed25519/WebAuthn approval key.
type GrantPayload struct {
	V                int    `json:"v"`
	JTI              string `json:"jti"`
	OrgID            string `json:"org_id"`
	PoolID           string `json:"pool_id"`
	TargetID         string `json:"target_id"`
	TargetHost       string `json:"target_host"`
	TargetPort       int    `json:"target_port"`
	Protocol         string `json:"protocol"`
	SecretRef        string `json:"secret_ref"`
	CertFingerprint  string `json:"cert_fingerprint,omitempty"`
	ContractorID     string `json:"contractor_id"`
	ContractorEmail  string `json:"contractor_email"`
	ApproverEmail    string `json:"approver_email"`
	IAT              int64  `json:"iat"`
	NBF              int64  `json:"nbf"`
	RedeemEXP        int64  `json:"redeem_exp,omitempty"` // Short initiation window (e.g. 5m) separate from session EXP!
	EXP              int64  `json:"exp"`
	MaxIdleSec       int    `json:"max_idle_sec"`
	ClipboardPolicy     string `json:"clipboard_policy"`
	FileTransfer        string `json:"file_transfer"`
	AutoKillCritical    bool           `json:"auto_kill_critical,omitempty"` // Active SSH IPS: sever socket <5ms on CRITICAL command
	DBReadOnly          bool           `json:"db_read_only,omitempty"`       // PostgreSQL wire firewall: block DDL/DML/COPY mutations
	DBWritePolicy       *DBWritePolicy `json:"db_write_policy,omitempty"`    // v1.4 TimedGate Rewind: scoped guarded DML + pre-image policy
	SSHPrincipal        string         `json:"ssh_principal,omitempty"`      // Optional OpenSSH ephemeral CA target principal (e.g. ubuntu)
	RequiredApprovals   int    `json:"required_approvals,omitempty"` // 1 (default) or 2 (2-of-N dual-approver cryptographic quorum)
	SecondApproverEmail string `json:"second_approver_email,omitempty"`
	AllowMultiStream    bool   `json:"allow_multi_stream,omitempty"` // Explicit opt-in for multi-stream CLI tickets (tg ssh / tg db)
}

// ExtensionGrant allows live +30m session extension without dropping RDP/SSH (Layer 3/4 Seam Fix).
type ExtensionGrant struct {
	V                   int    `json:"v"`
	Type                string `json:"type"` // must be "extend"
	JTI                 string `json:"jti"`
	ParentJTI           string `json:"parent_jti"`
	OrgID               string `json:"org_id"`
	TargetID            string `json:"target_id"`
	ApproverEmail       string `json:"approver_email"`
	RequiredApprovals   int    `json:"required_approvals,omitempty"`
	SecondApproverEmail string `json:"second_approver_email,omitempty"`
	IAT                 int64  `json:"iat"`
	NewEXP              int64  `json:"new_exp"`
}

// ApproverProof carries a Customer-IdP OIDC id_token JWT, BYO Ed25519 signature, FIDO2 WebAuthn P-256 assertion,
// or opt-in PagerDuty SEV-1 break-glass attestation, plus an optional SecondProof for 2-of-N quorum policies.
type ApproverProof struct {
	Mode                 string         `json:"mode"` // "oidc_nonce" | "byo_ed25519" | "webauthn_p256" | "pagerduty_breakglass"
	SignerEmail          string         `json:"signer_email,omitempty"`
	IDTokenJWT           string         `json:"id_token_jwt,omitempty"`
	SignatureB64         string         `json:"signature_b64,omitempty"`
	AuthenticatorDataB64 string         `json:"authenticator_data_b64,omitempty"`
	ClientDataJSONB64    string         `json:"client_data_json_b64,omitempty"`
	PublicKeyP256B64     string         `json:"public_key_p256_b64,omitempty"`
	SecondProof          *ApproverProof `json:"second_proof,omitempty"`
}

// ShadowGrant authorizes a verified Admin, Approver, or Auditor to attach in read-only Live Shadow mode.
type ShadowGrant struct {
	V             int    `json:"v"`
	Type          string `json:"type"` // must be "shadow"
	JTI           string `json:"jti"`
	TargetJTI     string `json:"target_jti"`
	OrgID         string `json:"org_id"`
	ObserverEmail string `json:"observer_email"`
	IAT           int64  `json:"iat"`
	EXP           int64  `json:"exp"`
}

// SessionInit is sent by Relay -> Connector as the first frame of every Yamux stream.
type SessionInit struct {
	ProtoVer        byte            `json:"proto_ver"`
	Flags           byte            `json:"flags"`
	StreamMode      string          `json:"stream_mode,omitempty"`       // ""/"guac" | "shadow" | "cli_ssh" | "cli_postgres"
	StreamID        string          `json:"stream_id,omitempty"`         // Per-connection single-use CLI stream JTI (<grant_jti>_s_<hex>)
	ShadowTargetJTI string          `json:"shadow_target_jti,omitempty"` // Active session JTI when StreamMode == "shadow"
	ObserverOrgID   string          `json:"observer_org_id,omitempty"`   // Verified observer tenant ID stamped by Relay
	ObserverEmail   string          `json:"observer_email,omitempty"`    // Verified Admin/Approver/Auditor email stamped by Relay
	ShadowToken     string          `json:"shadow_token,omitempty"`      // Signed shadow attestation token (when configured)
	ShadowGrantRaw  json.RawMessage `json:"shadow_grant_raw,omitempty"`  // Optional zero-trust ShadowGrant signed by observer IdP/Passkey
	ShadowProof     *ApproverProof  `json:"shadow_proof,omitempty"`
	GrantRaw        json.RawMessage `json:"grant_raw"`
	ApproverProof   ApproverProof   `json:"approver_proof"`
	Width           int             `json:"width"`
	Height          int             `json:"height"`
	DPI             int             `json:"dpi"`
	Reconnect       bool            `json:"reconnect,omitempty"` // True when reattaching to a 45s parked Wi-Fi-dropped session
}

// CanonicalJSON emits deterministic RFC 8785 (JCS) JSON: UTF-16 code-unit sorted keys,
// unescaped HTML characters (<, >, &), and exact json.Number preservation.
func CanonicalJSON(v any) ([]byte, error) {
	b, err := marshalNoEscapeHTML(v)
	if err != nil {
		return nil, err
	}
	return canonicalizeRawJSON(b)
}

func normEmail(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func checkNoSurroundingWhitespace(field, val string) error {
	if val != "" && val != strings.TrimSpace(val) {
		return fmt.Errorf("%s contains forbidden leading or trailing whitespace", field)
	}
	return nil
}

const maxJSONNestingDepth = 64

// foldKeyUnicode maps every rune in s to the minimum rune in its unicode.SimpleFold
// equivalence cycle so keys that Go's encoding/json EqualFold matches (such as U+017F
// Latin Small Letter Long S 'ſ' -> 'S'/'s' and U+212A Kelvin Sign 'K' -> 'K'/'k')
// collide deterministically.
func foldKeyUnicode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		minR := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < minR {
				minR = f
			}
		}
		b.WriteRune(minR)
	}
	return b.String()
}

func canonicalizeRawJSON(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	generic, err := decodeStrictJSONValue(dec, 0)
	if err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("invalid JSON: unexpected trailing data")
	}
	return marshalCanonicalValue(generic)
}

func decodeStrictJSONValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxJSONNestingDepth {
		return nil, errors.New("JSON nesting depth exceeded")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	return decodeStrictJSONFromToken(dec, tok, depth)
}

func decodeStrictJSONFromToken(dec *json.Decoder, tok json.Token, depth int) (any, error) {
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch delim {
	case '{':
		obj := make(map[string]any)
		seenFolded := make(map[string]string)
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyTok.(string)
			if !ok {
				return nil, errors.New("expected string key in JSON object")
			}
			folded := foldKeyUnicode(key)
			if prev, dup := seenFolded[folded]; dup {
				return nil, fmt.Errorf("duplicate or case-folded JSON key %q (conflicts with %q)", key, prev)
			}
			seenFolded[folded] = key
			val, err := decodeStrictJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			obj[key] = val
		}
		endTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if endTok != json.Delim('}') {
			return nil, errors.New("expected closing brace in JSON object")
		}
		return obj, nil
	case '[':
		arr := make([]any, 0)
		for dec.More() {
			val, err := decodeStrictJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, val)
		}
		endTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if endTok != json.Delim(']') {
			return nil, errors.New("expected closing bracket in JSON array")
		}
		return arr, nil
	default:
		return nil, fmt.Errorf("unexpected JSON delimiter %v", delim)
	}
}

// unmarshalCanonicalStrict canonicalizes raw JSON (rejecting trailing tokens and duplicate exact/folded keys),
// verifies that no top-level key shadows a struct field with mismatched casing or Unicode SimpleFold equivalents
// (e.g. TARGET_HOST, target_ho\u017ft, auto_\u212aill_critical), and unmarshals strictly with DisallowUnknownFields.
func unmarshalCanonicalStrict(raw []byte, dst any) ([]byte, error) {
	canon, err := canonicalizeRawJSON(raw)
	if err != nil {
		return nil, err
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(canon, &obj); err != nil {
		return nil, fmt.Errorf("expected JSON object: %w", err)
	}
	rt := reflect.TypeOf(dst)
	if rt != nil && rt.Kind() == reflect.Ptr && rt.Elem().Kind() == reflect.Struct {
		st := rt.Elem()
		exactNames := make([]string, 0, st.NumField())
		for i := 0; i < st.NumField(); i++ {
			f := st.Field(i)
			tag := f.Tag.Get("json")
			if tag == "-" {
				continue
			}
			name := strings.Split(tag, ",")[0]
			if name == "" {
				name = f.Name
			}
			exactNames = append(exactNames, name)
		}
		for k := range obj {
			for _, exact := range exactNames {
				if strings.EqualFold(k, exact) && k != exact {
					return nil, fmt.Errorf("case-mismatched or unicode-folded JSON field %q (expected %q)", k, exact)
				}
			}
		}
	}
	dec := json.NewDecoder(bytes.NewReader(canon))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("invalid JSON: unexpected trailing data")
	}
	return canon, nil
}

func marshalNoEscapeHTML(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func compareUTF16(a, b string) bool {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	n := len(ua)
	if len(ub) < n {
		n = len(ub)
	}
	for i := 0; i < n; i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

func marshalCanonicalValue(v any) ([]byte, error) {
	switch val := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return compareUTF16(keys[i], keys[j]) })
		var sb bytes.Buffer
		sb.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				sb.WriteByte(',')
			}
			kb, err := marshalNoEscapeHTML(k)
			if err != nil {
				return nil, err
			}
			sb.Write(kb)
			sb.WriteByte(':')
			vb, err := marshalCanonicalValue(val[k])
			if err != nil {
				return nil, err
			}
			sb.Write(vb)
		}
		sb.WriteByte('}')
		return sb.Bytes(), nil
	case []any:
		var sb bytes.Buffer
		sb.WriteByte('[')
		for i, item := range val {
			if i > 0 {
				sb.WriteByte(',')
			}
			ib, err := marshalCanonicalValue(item)
			if err != nil {
				return nil, err
			}
			sb.Write(ib)
		}
		sb.WriteByte(']')
		return sb.Bytes(), nil
	case json.Number:
		return []byte(val.String()), nil
	default:
		return marshalNoEscapeHTML(val)
	}
}

// DigestB64URL computes Base64URL-no-padding(SHA-256(CanonicalJSON(raw))) used as the OIDC nonce.
func DigestB64URL(rawJSON []byte) (string, [32]byte, error) {
	canon, err := canonicalizeRawJSON(rawJSON)
	if err != nil {
		return "", [32]byte{}, err
	}
	sum := sha256.Sum256(canon)
	return base64.RawURLEncoding.EncodeToString(sum[:]), sum, nil
}

// VerifierConfig defines the Customer Connector's local immutable zero-trust anchors.
type VerifierConfig struct {
	OrgID                          string
	PoolID                         string                          // Connector's pinned pool_id (auto-derived from SPIFFE SAN when set)
	ExpectedIssuer                 string                          // Customer IdP OIDC Issuer (Okta / Entra / Google)
	ExpectedAudience               string                          // Customer IdP OIDC Client ID
	JWKSURL                        string                          // Direct Customer IdP JWKS endpoint (never Control Plane!)
	StaticJWKS                     *JWKSet                         // Optional static JWKS for unit tests / offline pinning
	BYOApproverPubKey              ed25519.PublicKey               // Fallback SMB single-owner BYO Ed25519 approval key (1-of-N only)
	BYOApproverPubKeys             []ed25519.PublicKey             // Legacy single-approver multi-device keys (1-of-N only when ByEmail empty)
	BYOApproverPubKeysByEmail      map[string][]ed25519.PublicKey  // Email-bound BYO Ed25519 keys (lowercase email -> keys; required for 2-of-N quorum)
	WebAuthnApproverPubKeys        []*ecdsa.PublicKey              // Legacy single-approver passkeys (1-of-N only when ByEmail empty)
	WebAuthnApproverPubKeysByEmail map[string][]*ecdsa.PublicKey   // Email-bound FIDO2 P-256 passkeys (lowercase email -> keys; required for 2-of-N quorum)
	WebAuthnAllowedRPIDs           []string                        // Allowed WebAuthn RP IDs (defaults to timedgate.com / app.timedgate.com)
	WebAuthnAllowedOrigins         []string                        // Exact allowed WebAuthn origins (defaults to https://app.timedgate.com, https://timedgate.com)
	BreakGlassPubKey               ed25519.PublicKey               // Optional opt-in PagerDuty SEV-1 break-glass attestation public key
	ShadowAttestPubKey             ed25519.PublicKey               // Optional Ed25519 public key for verifying ShadowToken attestations
	RequireShadowProof             bool                            // Deprecated: VerifyShadowAuth now fails closed by default unless AllowUnverifiedShadow is set
	AllowUnverifiedShadow          bool                            // Explicit dev/test opt-in ONLY (`TG_ALLOW_UNVERIFIED_SHADOW=1`); false in production
	AllowedSecretPrefix            string                          // e.g. "timedgate/"
	LocalMaxTTL                    time.Duration                   // Local hard ceiling (e.g. 4h)
	JTIStorePath                   string                          // Optional local file persisting consumed JTIs across Connector restarts
	NowFunc                        func() time.Time                // Injectable clock for deterministic tests
}

const (
	maxStreamsPerGrant = 64
	maxSeenJTIs        = 50000
)

type jtiStoreSnapshot struct {
	V         int                  `json:"v"`
	SeenJTI   map[string]time.Time `json:"seen_jti"`
	CLIInitAt map[string]int64     `json:"cli_init_at,omitempty"`
}

type Verifier struct {
	cfg VerifierConfig

	jtiMu      sync.Mutex
	persistMu  sync.Mutex
	seenJTI    map[string]time.Time // jti -> retainUntil timestamp
	cliInitAt  map[string]int64     // grantJTI -> unix timestamp of first CLI stream initiation
	jtiInitErr error

	jwksMu          sync.Mutex
	jwks            *JWKSet
	jwksExp         time.Time
	jwksLastRefresh time.Time
	jwksFetching    chan struct{}
	jwksLastErr     error
	httpCli         *http.Client
}

func (v *Verifier) OrgID() string {
	return v.cfg.OrgID
}

func NewVerifier(cfg VerifierConfig) *Verifier {
	if cfg.LocalMaxTTL <= 0 {
		cfg.LocalMaxTTL = 4 * time.Hour
	}
	if cfg.NowFunc == nil {
		cfg.NowFunc = time.Now
	}
	v := &Verifier{
		cfg:       cfg,
		seenJTI:   make(map[string]time.Time),
		cliInitAt: make(map[string]int64),
		httpCli:   NewConnectorPublicHTTPClient(8 * time.Second),
	}
	if cfg.JTIStorePath != "" {
		b, err := os.ReadFile(cfg.JTIStorePath)
		if err == nil {
			var snap jtiStoreSnapshot
			if uerr := json.Unmarshal(b, &snap); uerr == nil && snap.V >= 2 && snap.SeenJTI != nil {
				v.seenJTI = snap.SeenJTI
				if snap.CLIInitAt != nil {
					v.cliInitAt = snap.CLIInitAt
				}
			} else if uerr := json.Unmarshal(b, &v.seenJTI); uerr != nil {
				// Fail closed on corrupted JTI replay store rather than silently resetting to empty!
				v.jtiInitErr = fmt.Errorf("corrupted JTI replay store %s: %w", cfg.JTIStorePath, uerr)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			v.jtiInitErr = fmt.Errorf("read JTI replay store %s: %w", cfg.JTIStorePath, err)
		}
	}
	return v
}

// VerifySessionGrant performs all independent Connector zero-trust checks (fail-closed, strict single-use JTI).
func (v *Verifier) VerifySessionGrant(rawJSON []byte, proof ApproverProof) (*GrantPayload, time.Duration, error) {
	return v.verifySessionGrantInternal(rawJSON, proof, "")
}

// VerifyCLISessionStream verifies an approved SSH or PostgreSQL grant for native CLI streams (tg ssh / tg proxy-ssh / tg db),
// enforcing initiation within RedeemEXP on the first stream and single-use replay protection on every per-connection streamID.
func (v *Verifier) VerifyCLISessionStream(rawJSON []byte, proof ApproverProof, streamID string) (*GrantPayload, time.Duration, error) {
	streamID = strings.TrimSpace(streamID)
	if streamID == "" {
		// Backward-compatible single-use fallback when no per-stream ticket nonce was issued
		return v.verifySessionGrantInternal(rawJSON, proof, "")
	}
	return v.verifySessionGrantInternal(rawJSON, proof, streamID)
}

func (v *Verifier) verifySessionGrantInternal(rawJSON []byte, proof ApproverProof, cliStreamID string) (*GrantPayload, time.Duration, error) {
	var g GrantPayload
	canon, err := unmarshalCanonicalStrict(rawJSON, &g)
	if err != nil {
		return nil, 0, fmt.Errorf("unmarshal GrantPayload: %w", err)
	}
	digestSum := sha256.Sum256(canon)
	digestB64 := base64.RawURLEncoding.EncodeToString(digestSum[:])

	// 1. Structural & Tenant/Pool Anchors (fail closed — never skip OrgID/PoolID verification)
	if g.V != 1 {
		return nil, 0, fmt.Errorf("unsupported grant version %d", g.V)
	}
	if v.cfg.OrgID == "" {
		return nil, 0, errors.New("connector OrgID anchor is not configured (fail-closed)")
	}
	if g.OrgID != v.cfg.OrgID || !IsValidJTI(g.OrgID) {
		return nil, 0, fmt.Errorf("org_id mismatch: got %q want %q", g.OrgID, v.cfg.OrgID)
	}
	if v.cfg.PoolID != "" && g.PoolID != v.cfg.PoolID {
		return nil, 0, fmt.Errorf("pool_id mismatch: got %q want %q", g.PoolID, v.cfg.PoolID)
	}
	if g.PoolID != "" && !IsValidJTI(g.PoolID) {
		return nil, 0, fmt.Errorf("invalid grant pool_id %q", g.PoolID)
	}
	for _, chk := range [][2]string{
		{"contractor_email", g.ContractorEmail},
		{"approver_email", g.ApproverEmail},
		{"second_approver_email", g.SecondApproverEmail},
		{"proof.signer_email", proof.SignerEmail},
	} {
		if err := checkNoSurroundingWhitespace(chk[0], chk[1]); err != nil {
			return nil, 0, err
		}
	}
	if proof.SecondProof != nil {
		if err := checkNoSurroundingWhitespace("second_proof.signer_email", proof.SecondProof.SignerEmail); err != nil {
			return nil, 0, err
		}
	}
	if strings.TrimSpace(g.TargetID) == "" || normEmail(g.ContractorEmail) == "" {
		return nil, 0, errors.New("grant missing required target_id or contractor_email")
	}

	// 2. Anti-self-approval (normalized email comparison)
	if normEmail(g.ApproverEmail) == "" || normEmail(g.ApproverEmail) == normEmail(g.ContractorEmail) {
		return nil, 0, errors.New("self-approval forbidden (approver_email == contractor_email)")
	}

	requireQuorum := g.RequiredApprovals >= 2
	if requireQuorum && proof.Mode == "pagerduty_breakglass" {
		return nil, 0, errors.New("pagerduty_breakglass cannot bypass 2-of-N quorum policy")
	}

	// 3. Cryptographic proof against Customer IdP JWKS (nonce == digestB64), BYO Ed25519, FIDO2 WebAuthn, or Break-Glass
	thumb1, err := v.verifyProof(proof, digestB64, digestSum[:], g.ApproverEmail, requireQuorum)
	if err != nil {
		return nil, 0, fmt.Errorf("approver proof rejected: %w", err)
	}
	// 3b. Enforce 2-of-N Quorum Dual-Approver Cryptographic Proof when RequiredApprovals >= 2
	if requireQuorum {
		if proof.SecondProof == nil {
			return nil, 0, errors.New("quorum grant missing second_proof")
		}
		if proof.SecondProof.Mode == "pagerduty_breakglass" {
			return nil, 0, errors.New("quorum second_proof cannot use pagerduty_breakglass")
		}
		pinnedSecond := normEmail(g.SecondApproverEmail)
		proofSecond := normEmail(proof.SecondProof.SignerEmail)
		if pinnedSecond != "" && proofSecond != "" && proofSecond != pinnedSecond {
			return nil, 0, errors.New("quorum second_proof signer_email does not match pinned second_approver_email")
		}
		secondEmail := g.SecondApproverEmail
		if pinnedSecond == "" {
			secondEmail = proof.SecondProof.SignerEmail
		}
		if normEmail(secondEmail) == "" {
			return nil, 0, errors.New("quorum grant requires second approver email")
		}
		if normEmail(secondEmail) == normEmail(g.ApproverEmail) || normEmail(secondEmail) == normEmail(g.ContractorEmail) {
			return nil, 0, errors.New("quorum second approver must be distinct from first approver and contractor")
		}
		thumb2, err := v.verifyProof(*proof.SecondProof, digestB64, digestSum[:], secondEmail, true)
		if err != nil {
			return nil, 0, fmt.Errorf("second approver quorum proof rejected: %w", err)
		}
		var zeroThumb [32]byte
		if thumb1 == zeroThumb || thumb2 == zeroThumb || subtle.ConstantTimeCompare(thumb1[:], thumb2[:]) == 1 {
			return nil, 0, errors.New("quorum second_proof must be signed by a cryptographically distinct approver key/subject")
		}
	}

	// 4. Protocol allowlist (VNC/Telnet strictly blocked; RDP, SSH, and PostgreSQL wire-proxy allowed)
	if g.Protocol != "rdp" && g.Protocol != "ssh" && g.Protocol != "postgres" {
		return nil, 0, fmt.Errorf("forbidden protocol %q (only rdp/ssh/postgres allowed)", g.Protocol)
	}
	if g.DBWritePolicy != nil {
		if g.Protocol != "postgres" {
			return nil, 0, fmt.Errorf("db_write_policy is only valid for postgres grants (got protocol %q)", g.Protocol)
		}
		if err := ValidateDBWritePolicy(g.DBWritePolicy, g.DBReadOnly); err != nil {
			return nil, 0, fmt.Errorf("invalid db_write_policy: %w", err)
		}
	}
	if cliStreamID != "" {
		if !g.AllowMultiStream {
			return nil, 0, errors.New("grant does not authorize multi-stream CLI access (allow_multi_stream=false)")
		}
		if g.Protocol != "ssh" && g.Protocol != "postgres" {
			return nil, 0, fmt.Errorf("multi-stream CLI ticket not allowed for protocol %q", g.Protocol)
		}
	}

	// 5. Vault secret prefix pinning (strict prefix on secret identifier; blocks substring/SSRF bypasses)
	if v.cfg.AllowedSecretPrefix != "" {
		if err := ValidateSecretRefPrefix(g.SecretRef, v.cfg.AllowedSecretPrefix); err != nil {
			return nil, 0, err
		}
	}

	// 6. Time window (supports scheduled offshore nbf/exp + bounded RedeemEXP anti-replay ceiling)
	now := v.cfg.NowFunc().Unix()
	if g.IAT <= 0 || g.IAT > now+300 {
		return nil, 0, fmt.Errorf("invalid grant iat %d", g.IAT)
	}
	if now < g.NBF {
		return nil, 0, fmt.Errorf("grant not yet valid (nbf=%d, now=%d)", g.NBF, now)
	}
	baseInit := g.NBF
	if g.IAT > baseInit {
		baseInit = g.IAT
	}
	effectiveRedeem := g.RedeemEXP
	if effectiveRedeem <= 0 || effectiveRedeem > baseInit+960 {
		effectiveRedeem = baseInit + 960
	}
	if g.EXP <= now {
		return nil, 0, fmt.Errorf("grant expired (exp=%d, now=%d)", g.EXP, now)
	}
	if g.EXP-now > int64((24*time.Hour)/time.Second) {
		return nil, 0, fmt.Errorf("grant exp exceeds 24h absolute ceiling")
	}
	ttl := time.Duration(g.EXP-now) * time.Second
	if ttl > v.cfg.LocalMaxTTL {
		ttl = v.cfg.LocalMaxTTL
	}

	// 7. Single-use JTI replay protection & strict filesystem-safe identifier check
	if !IsValidJTI(g.JTI) {
		return nil, 0, fmt.Errorf("invalid grant jti %q", g.JTI)
	}
	if cliStreamID != "" {
		if !IsValidJTI(cliStreamID) || !strings.HasPrefix(cliStreamID, g.JTI+"_s_") {
			return nil, 0, fmt.Errorf("invalid CLI stream_id %q for grant %q", cliStreamID, g.JTI)
		}
		hardCap, err := v.consumeCLIStream(g.JTI, cliStreamID, now, baseInit, effectiveRedeem, g.EXP)
		if err != nil {
			return nil, 0, err
		}
		ttl = time.Duration(hardCap-now) * time.Second
		if ttl > v.cfg.LocalMaxTTL {
			ttl = v.cfg.LocalMaxTTL
		}
	} else {
		if now >= effectiveRedeem {
			return nil, 0, fmt.Errorf("grant initiation window expired (redeem_exp=%d, now=%d)", effectiveRedeem, now)
		}
		if err := v.consumeJTI(g.JTI, g.EXP); err != nil {
			return nil, 0, err
		}
	}

	return &g, ttl, nil
}

// IsValidJTI enforces a strict filesystem-safe identifier (no path traversal, slashes, or control chars).
func IsValidJTI(jti string) bool {
	if len(jti) < 4 || len(jti) > 128 {
		return false
	}
	for i := 0; i < len(jti); i++ {
		c := jti[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

// ValidateSecretRefFormat validates vault URI syntax, scheme, and absence of traversal/injection chars.
func ValidateSecretRefFormat(secretRef string) error {
	if strings.TrimSpace(secretRef) == "" || len(secretRef) > 512 {
		return fmt.Errorf("invalid secret_ref length")
	}
	if strings.ContainsAny(secretRef, "?#@ \t\r\n\\") || strings.Contains(secretRef, "..") {
		return fmt.Errorf("secret_ref %q contains forbidden characters", secretRef)
	}
	parts := strings.SplitN(secretRef, "://", 2)
	if len(parts) != 2 || parts[1] == "" {
		return fmt.Errorf("invalid secret_ref URI %q", secretRef)
	}
	scheme, rest := parts[0], parts[1]
	switch scheme {
	case "1p", "aws-sm", "az-kv", "vault", "gcp-sm", "ssh-ca":
		seg := strings.SplitN(rest, "/", 2)
		if len(seg) != 2 || seg[0] == "" || seg[1] == "" {
			return fmt.Errorf("secret_ref %q missing vault/region/mount segment", secretRef)
		}
		return nil
	case "file-secret":
		if strings.HasPrefix(rest, "/") {
			return fmt.Errorf("file-secret %q must be a relative path", secretRef)
		}
		return nil
	default:
		return fmt.Errorf("unsupported secret_ref scheme %q", scheme)
	}
}

// ValidateSecretRefPrefix enforces strict prefix pinning on the secret name segment of a vault URI
// (never substring matching, which could be bypassed via host/query/fragment injection).
func ValidateSecretRefPrefix(secretRef, allowedPrefix string) error {
	if err := ValidateSecretRefFormat(secretRef); err != nil {
		return err
	}
	if allowedPrefix == "" {
		return nil
	}
	parts := strings.SplitN(secretRef, "://", 2)
	scheme, rest := parts[0], parts[1]
	switch scheme {
	case "1p", "ssh-ca":
		return nil
	case "aws-sm", "az-kv", "vault", "gcp-sm":
		seg := strings.SplitN(rest, "/", 2)
		if scheme == "az-kv" || scheme == "gcp-sm" {
			altPrefix := strings.ReplaceAll(allowedPrefix, "/", "-")
			altUnderscore := strings.ReplaceAll(allowedPrefix, "/", "_")
			if !strings.HasPrefix(seg[1], allowedPrefix) && !strings.HasPrefix(seg[1], altPrefix) && !strings.HasPrefix(seg[1], altUnderscore) {
				return fmt.Errorf("secret_ref %q outside allowed prefix %q", secretRef, allowedPrefix)
			}
			return nil
		}
		if !strings.HasPrefix(seg[1], allowedPrefix) {
			return fmt.Errorf("secret_ref %q outside allowed prefix %q", secretRef, allowedPrefix)
		}
		return nil
	case "file-secret":
		if !strings.HasPrefix(rest, allowedPrefix) {
			return fmt.Errorf("secret_ref %q outside allowed prefix %q", secretRef, allowedPrefix)
		}
		return nil
	default:
		return fmt.Errorf("unsupported secret_ref scheme %q", scheme)
	}
}

// VerifyExtensionGrant validates a live +30m session extension without dropping the TCP socket.
func (v *Verifier) VerifyExtensionGrant(rawJSON []byte, proof ApproverProof, activeParentJTI string, sessionStart time.Time, contractorEmail string) (time.Time, error) {
	return v.VerifyExtensionGrantWithQuorum(rawJSON, proof, activeParentJTI, sessionStart, contractorEmail, 1)
}

// VerifyExtensionGrantWithQuorum validates a live session extension, enforcing 2-of-N dual-approver
// cryptographic quorum when requiredApprovals >= 2 (or ext.RequiredApprovals >= 2).
func (v *Verifier) VerifyExtensionGrantWithQuorum(rawJSON []byte, proof ApproverProof, activeParentJTI string, sessionStart time.Time, contractorEmail string, requiredApprovals int) (time.Time, error) {
	var ext ExtensionGrant
	canon, err := unmarshalCanonicalStrict(rawJSON, &ext)
	if err != nil {
		return time.Time{}, fmt.Errorf("unmarshal ExtensionGrant: %w", err)
	}
	digestSum := sha256.Sum256(canon)
	digestB64 := base64.RawURLEncoding.EncodeToString(digestSum[:])

	if ext.V != 1 {
		return time.Time{}, fmt.Errorf("unsupported extension grant version %d", ext.V)
	}
	if ext.Type != "extend" || activeParentJTI == "" || ext.ParentJTI != activeParentJTI {
		return time.Time{}, errors.New("extension parent_jti mismatch")
	}
	if v.cfg.OrgID == "" || ext.OrgID != v.cfg.OrgID {
		return time.Time{}, fmt.Errorf("extension org_id mismatch: got %q want %q", ext.OrgID, v.cfg.OrgID)
	}
	if strings.TrimSpace(ext.TargetID) == "" {
		return time.Time{}, errors.New("extension missing target_id")
	}
	if !IsValidJTI(ext.JTI) {
		return time.Time{}, fmt.Errorf("invalid extension jti %q", ext.JTI)
	}
	for _, chk := range [][2]string{
		{"approver_email", ext.ApproverEmail},
		{"second_approver_email", ext.SecondApproverEmail},
		{"proof.signer_email", proof.SignerEmail},
	} {
		if err := checkNoSurroundingWhitespace(chk[0], chk[1]); err != nil {
			return time.Time{}, err
		}
	}
	if proof.SecondProof != nil {
		if err := checkNoSurroundingWhitespace("second_proof.signer_email", proof.SecondProof.SignerEmail); err != nil {
			return time.Time{}, err
		}
	}
	nowTime := v.cfg.NowFunc()
	if ext.IAT <= 0 || ext.IAT > nowTime.Unix()+300 {
		return time.Time{}, fmt.Errorf("invalid extension iat %d", ext.IAT)
	}
	if normEmail(ext.ApproverEmail) == "" || normEmail(ext.ApproverEmail) == normEmail(contractorEmail) {
		return time.Time{}, errors.New("self-approval or empty approver_email forbidden on extension")
	}

	effReq := requiredApprovals
	if ext.RequiredApprovals > effReq {
		effReq = ext.RequiredApprovals
	}
	requireQuorum := effReq >= 2
	if requireQuorum && proof.Mode == "pagerduty_breakglass" {
		return time.Time{}, errors.New("pagerduty_breakglass cannot bypass 2-of-N quorum policy on extension")
	}
	thumb1, err := v.verifyProof(proof, digestB64, digestSum[:], ext.ApproverEmail, requireQuorum)
	if err != nil {
		return time.Time{}, fmt.Errorf("extension proof rejected: %w", err)
	}
	if requireQuorum {
		if proof.SecondProof == nil {
			return time.Time{}, errors.New("quorum extension missing second_proof")
		}
		if proof.SecondProof.Mode == "pagerduty_breakglass" {
			return time.Time{}, errors.New("quorum extension second_proof cannot use pagerduty_breakglass")
		}
		pinnedSecond := normEmail(ext.SecondApproverEmail)
		proofSecond := normEmail(proof.SecondProof.SignerEmail)
		if pinnedSecond != "" && proofSecond != "" && proofSecond != pinnedSecond {
			return time.Time{}, errors.New("quorum extension second_proof signer_email does not match pinned second_approver_email")
		}
		secondEmail := ext.SecondApproverEmail
		if pinnedSecond == "" {
			secondEmail = proof.SecondProof.SignerEmail
		}
		if normEmail(secondEmail) == "" {
			return time.Time{}, errors.New("quorum extension requires second approver email")
		}
		if normEmail(secondEmail) == normEmail(ext.ApproverEmail) || normEmail(secondEmail) == normEmail(contractorEmail) {
			return time.Time{}, errors.New("quorum extension second approver must be distinct from first approver and contractor")
		}
		thumb2, err := v.verifyProof(*proof.SecondProof, digestB64, digestSum[:], secondEmail, true)
		if err != nil {
			return time.Time{}, fmt.Errorf("second approver extension quorum proof rejected: %w", err)
		}
		var zeroThumb [32]byte
		if thumb1 == zeroThumb || thumb2 == zeroThumb || subtle.ConstantTimeCompare(thumb1[:], thumb2[:]) == 1 {
			return time.Time{}, errors.New("quorum extension second_proof must be signed by a cryptographically distinct approver key/subject")
		}
	}

	newExp := time.Unix(ext.NewEXP, 0)
	hardCap := sessionStart.Add(v.cfg.LocalMaxTTL)
	if newExp.After(hardCap) {
		newExp = hardCap
	}
	if !newExp.After(nowTime) {
		return time.Time{}, errors.New("extension new_exp is in the past")
	}
	if err := v.consumeJTI(ext.JTI, newExp.Unix()); err != nil {
		return time.Time{}, err
	}
	return newExp, nil
}

// VerifyShadowAuth validates read-only Live Shadow attachment on the Connector.
// Enforces tenant & anti-self-shadowing checks unconditionally, and verifies ShadowProof or ShadowToken when provided or required.
func (v *Verifier) VerifyShadowAuth(initMsg SessionInit, activeOrgID, activeJTI, contractorEmail string) error {
	if v.cfg.OrgID == "" || activeOrgID != v.cfg.OrgID {
		return errors.New("connector OrgID mismatch for shadow session")
	}
	if strings.TrimSpace(initMsg.ObserverOrgID) == "" || initMsg.ObserverOrgID != activeOrgID {
		return errors.New("shadow observer_org_id missing or mismatched")
	}
	if err := checkNoSurroundingWhitespace("observer_email", initMsg.ObserverEmail); err != nil {
		return err
	}
	obsEmail := strings.TrimSpace(initMsg.ObserverEmail)
	if obsEmail == "" || !strings.Contains(obsEmail, "@") {
		return errors.New("shadow observer_email missing or invalid")
	}
	if normEmail(obsEmail) == normEmail(contractorEmail) {
		return errors.New("contractor cannot shadow their own session")
	}

	if len(initMsg.ShadowGrantRaw) > 0 && initMsg.ShadowProof != nil && initMsg.ShadowProof.Mode != "" {
		if err := checkNoSurroundingWhitespace("shadow_proof.signer_email", initMsg.ShadowProof.SignerEmail); err != nil {
			return err
		}
		var sg ShadowGrant
		canon, err := unmarshalCanonicalStrict(initMsg.ShadowGrantRaw, &sg)
		if err != nil {
			return fmt.Errorf("unmarshal ShadowGrant: %w", err)
		}
		digestSum := sha256.Sum256(canon)
		digestB64 := base64.RawURLEncoding.EncodeToString(digestSum[:])

		if err := checkNoSurroundingWhitespace("shadow_grant.observer_email", sg.ObserverEmail); err != nil {
			return err
		}
		now := v.cfg.NowFunc().Unix()
		if sg.V != 1 || sg.Type != "shadow" || sg.TargetJTI != activeJTI || sg.OrgID != activeOrgID {
			return errors.New("invalid ShadowGrant target or org binding")
		}
		if normEmail(sg.ObserverEmail) != normEmail(obsEmail) {
			return errors.New("ShadowGrant observer_email mismatch")
		}
		if sg.IAT <= 0 || sg.IAT > now+300 || sg.EXP <= now {
			return errors.New("ShadowGrant expired or invalid IAT")
		}
		if !IsValidJTI(sg.JTI) {
			return errors.New("invalid ShadowGrant JTI")
		}
		if _, err := v.verifyProof(*initMsg.ShadowProof, digestB64, digestSum[:], obsEmail, false); err != nil {
			return fmt.Errorf("ShadowGrant proof rejected: %w", err)
		}
		return v.consumeJTI("shadow:"+sg.JTI, sg.EXP)
	}

	if initMsg.ShadowToken != "" && len(v.cfg.ShadowAttestPubKey) == ed25519.PublicKeySize && !v.cfg.RequireShadowProof {
		return v.verifyShadowToken(initMsg.ShadowToken, activeOrgID, activeJTI, obsEmail)
	}
	if v.cfg.AllowUnverifiedShadow && !v.cfg.RequireShadowProof && len(v.cfg.ShadowAttestPubKey) == 0 {
		return nil
	}
	return errors.New("shadow attachment requires cryptographic ShadowGrant or configured TG_SHADOW_ATTEST_PUBKEY on this Connector")
}

// SignShadowToken signs a short-lived Ed25519 shadow authorization token bound to (orgID, targetJTI, observerEmail, nonce, exp).
func SignShadowToken(priv ed25519.PrivateKey, orgID, targetJTI, observerEmail, nonce string, expUnix int64) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("invalid Ed25519 shadow private key")
	}
	payload, err := json.Marshal(map[string]any{
		"typ":   "tg_shadow_v1",
		"org":   orgID,
		"jti":   targetJTI,
		"email": strings.ToLower(strings.TrimSpace(observerEmail)),
		"nonce": nonce,
		"exp":   expUnix,
	})
	if err != nil {
		return "", err
	}
	b64 := base64.RawURLEncoding.EncodeToString(payload)
	sig := ed25519.Sign(priv, []byte("tg-shadow-v1:"+b64))
	return b64 + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func (v *Verifier) verifyShadowToken(tok, expectedOrgID, expectedTargetJTI, expectedEmail string) error {
	parts := strings.Split(strings.TrimSpace(tok), ".")
	if len(parts) != 2 {
		return errors.New("malformed shadow token")
	}
	sig, err := decodeRawURLBase64Strict(parts[1])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid shadow token signature encoding")
	}
	if !ed25519.Verify(v.cfg.ShadowAttestPubKey, []byte("tg-shadow-v1:"+parts[0]), sig) {
		return errors.New("shadow token Ed25519 signature mismatch")
	}
	raw, err := decodeRawURLBase64Strict(parts[0])
	if err != nil {
		return errors.New("invalid shadow token payload")
	}
	var claims struct {
		Typ   string `json:"typ"`
		Org   string `json:"org"`
		JTI   string `json:"jti"`
		Email string `json:"email"`
		Nonce string `json:"nonce"`
		Exp   int64  `json:"exp"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil {
		return errors.New("malformed shadow token JSON")
	}
	now := v.cfg.NowFunc().Unix()
	if claims.Typ != "tg_shadow_v1" || claims.Org != expectedOrgID || claims.JTI != expectedTargetJTI || normEmail(claims.Email) != normEmail(expectedEmail) {
		return errors.New("shadow token claim mismatch")
	}
	if claims.Exp <= now || !IsValidJTI(claims.Nonce) {
		return errors.New("shadow token expired or invalid nonce")
	}
	return v.consumeJTI("shadownonce:"+claims.Nonce, claims.Exp)
}

func (v *Verifier) pruneExpiredJTIsLocked(now time.Time) {
	for k, retainUntil := range v.seenJTI {
		if now.After(retainUntil) {
			delete(v.seenJTI, k)
			if strings.HasPrefix(k, "cli_init:") {
				delete(v.cliInitAt, strings.TrimPrefix(k, "cli_init:"))
			}
		}
	}
}

func (v *Verifier) consumeCLIStream(grantJTI, streamID string, nowUnix, baseInit, effectiveRedeem, expUnix int64) (int64, error) {
	v.jtiMu.Lock()
	if v.jtiInitErr != nil {
		err := v.jtiInitErr
		v.jtiMu.Unlock()
		return 0, err
	}
	now := v.cfg.NowFunc()
	v.pruneExpiredJTIsLocked(now)

	// If this grant was already consumed as a single-use browser session, reject CLI stream conversion.
	if _, browserUsed := v.seenJTI[grantJTI]; browserUsed {
		v.jtiMu.Unlock()
		return 0, fmt.Errorf("replay detected: jti %q already consumed by single-use session", grantJTI)
	}
	cliMarker := "cli_init:" + grantJTI
	prevInit, hadInit := v.seenJTI[cliMarker]
	prevInitAt, hadInitAt := v.cliInitAt[grantJTI]
	initAt := prevInitAt
	if !hadInit {
		if nowUnix >= effectiveRedeem {
			v.jtiMu.Unlock()
			return 0, fmt.Errorf("grant initiation window expired (redeem_exp=%d, now=%d)", effectiveRedeem, nowUnix)
		}
		initAt = nowUnix
	} else if !hadInitAt {
		// Fallback for legacy persisted cli_init entries without cliInitAt metadata.
		initAt = baseInit
	}

	localMaxSec := int64(v.cfg.LocalMaxTTL.Seconds())
	if localMaxSec <= 0 {
		localMaxSec = int64((4 * time.Hour).Seconds())
	}
	hardCap := expUnix
	if localCap := initAt + localMaxSec; localCap < hardCap {
		hardCap = localCap
	}
	if nowUnix >= hardCap {
		v.jtiMu.Unlock()
		return 0, fmt.Errorf("CLI grant exceeded local max TTL ceiling (hard_cap=%d, now=%d)", hardCap, nowUnix)
	}

	streamKey := "stream:" + streamID
	if _, exists := v.seenJTI[streamKey]; exists {
		v.jtiMu.Unlock()
		return 0, fmt.Errorf("replay detected: CLI stream_id %q already consumed", streamID)
	}

	// Enforce per-grant stream ceiling (prevents a single grant from flooding RAM/disk with unbounded stream IDs).
	streamPrefix := "stream:" + grantJTI + "_s_"
	streamCount := 0
	for k := range v.seenJTI {
		if strings.HasPrefix(k, streamPrefix) {
			streamCount++
		}
	}
	if streamCount >= maxStreamsPerGrant {
		v.jtiMu.Unlock()
		return 0, fmt.Errorf("CLI grant %q exceeded maximum %d streams", grantJTI, maxStreamsPerGrant)
	}

	// Enforce global JTI store capacity ceiling (fail-closed after pruning expired entries).
	needed := 1
	if !hadInit {
		needed = 2
	}
	if len(v.seenJTI)+needed > maxSeenJTIs {
		v.jtiMu.Unlock()
		return 0, errors.New("JTI replay store capacity exceeded (fail-closed)")
	}

	retainUntil := now.Add(24 * time.Hour)
	if expUnix > 0 {
		if expTime := time.Unix(expUnix, 0); expTime.After(retainUntil) {
			retainUntil = expTime
		}
	}
	v.seenJTI[cliMarker] = retainUntil
	v.cliInitAt[grantJTI] = initAt
	v.seenJTI[streamKey] = retainUntil
	v.jtiMu.Unlock()

	if err := v.persistSeenJTI(); err != nil {
		v.jtiMu.Lock()
		delete(v.seenJTI, streamKey)
		if hadInit {
			v.seenJTI[cliMarker] = prevInit
		} else {
			delete(v.seenJTI, cliMarker)
		}
		if hadInitAt {
			v.cliInitAt[grantJTI] = prevInitAt
		} else {
			delete(v.cliInitAt, grantJTI)
		}
		v.jtiMu.Unlock()
		return 0, err
	}
	return hardCap, nil
}

func (v *Verifier) consumeJTI(jti string, expUnix int64) error {
	v.jtiMu.Lock()
	if v.jtiInitErr != nil {
		err := v.jtiInitErr
		v.jtiMu.Unlock()
		return err
	}
	now := v.cfg.NowFunc()
	// Prune only JTIs whose retention deadline (max(grant EXP, seenAt+24h)) has elapsed
	v.pruneExpiredJTIsLocked(now)

	if _, exists := v.seenJTI[jti]; exists {
		v.jtiMu.Unlock()
		return fmt.Errorf("replay detected: jti %q already consumed", jti)
	}
	if _, cliUsed := v.seenJTI["cli_init:"+jti]; cliUsed {
		v.jtiMu.Unlock()
		return fmt.Errorf("replay detected: jti %q already initiated via CLI", jti)
	}
	if len(v.seenJTI)+1 > maxSeenJTIs {
		v.jtiMu.Unlock()
		return errors.New("JTI replay store capacity exceeded (fail-closed)")
	}
	retainUntil := now.Add(24 * time.Hour)
	if expUnix > 0 {
		if expTime := time.Unix(expUnix, 0); expTime.After(retainUntil) {
			retainUntil = expTime
		}
	}
	v.seenJTI[jti] = retainUntil
	v.jtiMu.Unlock()

	if err := v.persistSeenJTI(); err != nil {
		v.jtiMu.Lock()
		delete(v.seenJTI, jti)
		v.jtiMu.Unlock()
		return err
	}
	return nil
}

// persistSeenJTI snapshots JTI state under a brief jtiMu lock and performs all disk I/O + fsync
// under persistMu so concurrent verifications are never stalled on disk sync.
func (v *Verifier) persistSeenJTI() error {
	if v.cfg.JTIStorePath == "" {
		return nil
	}
	v.persistMu.Lock()
	defer v.persistMu.Unlock()

	v.jtiMu.Lock()
	snap := jtiStoreSnapshot{
		V:         2,
		SeenJTI:   make(map[string]time.Time, len(v.seenJTI)),
		CLIInitAt: make(map[string]int64, len(v.cliInitAt)),
	}
	for k, t := range v.seenJTI {
		snap.SeenJTI[k] = t
	}
	for k, ts := range v.cliInitAt {
		snap.CLIInitAt[k] = ts
	}
	v.jtiMu.Unlock()

	b, err := json.Marshal(snap)
	if err != nil {
		return fmt.Errorf("marshal JTI store: %w", err)
	}
	tmpPath := v.cfg.JTIStorePath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("persist JTI store open: %w", err)
	}
	if _, werr := f.Write(b); werr != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("persist JTI store write: %w", werr)
	}
	if serr := f.Sync(); serr != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("persist JTI store sync: %w", serr)
	}
	if cerr := f.Close(); cerr != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("persist JTI store close: %w", cerr)
	}
	if rerr := os.Rename(tmpPath, v.cfg.JTIStorePath); rerr != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("persist JTI store rename: %w", rerr)
	}
	return nil
}

func decodeStdBase64Strict(s string) ([]byte, error) {
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return nil, errors.New("whitespace or empty base64 input")
	}
	return base64.StdEncoding.Strict().DecodeString(s)
}

func decodeRawURLBase64Strict(s string) ([]byte, error) {
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return nil, errors.New("whitespace or empty base64url input")
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

func (v *Verifier) verifyProof(proof ApproverProof, expectedNonce string, digestSum []byte, expectedApproverEmail string, requireEmailBound bool) ([32]byte, error) {
	emailKey := strings.ToLower(strings.TrimSpace(expectedApproverEmail))
	switch proof.Mode {
	case "byo_ed25519":
		if proof.SignerEmail != "" && emailKey != "" && !strings.EqualFold(strings.TrimSpace(proof.SignerEmail), emailKey) {
			return [32]byte{}, fmt.Errorf("proof signer_email %q != expected approver %q", proof.SignerEmail, expectedApproverEmail)
		}
		var candidates []ed25519.PublicKey
		if len(v.cfg.BYOApproverPubKeysByEmail) > 0 {
			for _, k := range v.cfg.BYOApproverPubKeysByEmail[emailKey] {
				if len(k) == ed25519.PublicKeySize {
					candidates = append(candidates, k)
				}
			}
		} else {
			if requireEmailBound {
				return [32]byte{}, errors.New("2-of-N quorum in byo_ed25519 mode requires email-bound BYOApproverPubKeysByEmail (email:<base64>)")
			}
			if len(v.cfg.BYOApproverPubKey) == ed25519.PublicKeySize {
				candidates = append(candidates, v.cfg.BYOApproverPubKey)
			}
			for _, k := range v.cfg.BYOApproverPubKeys {
				if len(k) == ed25519.PublicKeySize {
					candidates = append(candidates, k)
				}
			}
		}
		if len(candidates) == 0 {
			return [32]byte{}, fmt.Errorf("no pinned BYO Ed25519 public key authorized for approver %q", expectedApproverEmail)
		}
		sig, err := decodeStdBase64Strict(proof.SignatureB64)
		if err != nil || len(sig) != ed25519.SignatureSize {
			return [32]byte{}, errors.New("invalid strict Ed25519 signature encoding")
		}
		for _, pub := range candidates {
			if ed25519.Verify(pub, digestSum, sig) {
				thumb := sha256.Sum256(append([]byte("ed25519:"), pub...))
				return thumb, nil
			}
		}
		return [32]byte{}, errors.New("Ed25519 signature mismatch")

	case "oidc_nonce":
		return v.verifyOIDCIDToken(proof.IDTokenJWT, expectedNonce, expectedApproverEmail)

	case "webauthn_p256":
		if proof.SignerEmail != "" && emailKey != "" && !strings.EqualFold(strings.TrimSpace(proof.SignerEmail), emailKey) {
			return [32]byte{}, fmt.Errorf("proof signer_email %q != expected approver %q", proof.SignerEmail, expectedApproverEmail)
		}
		var candidates []*ecdsa.PublicKey
		if len(v.cfg.WebAuthnApproverPubKeysByEmail) > 0 {
			candidates = v.cfg.WebAuthnApproverPubKeysByEmail[emailKey]
		} else {
			if requireEmailBound {
				return [32]byte{}, errors.New("2-of-N quorum in webauthn_p256 mode requires email-bound WebAuthnApproverPubKeysByEmail (email:<base64_spki>)")
			}
			candidates = v.cfg.WebAuthnApproverPubKeys
		}
		return VerifyWebAuthnAssertion(proof, expectedNonce, v.cfg.WebAuthnAllowedRPIDs, v.cfg.WebAuthnAllowedOrigins, candidates)

	case "pagerduty_breakglass":
		if requireEmailBound {
			return [32]byte{}, errors.New("pagerduty_breakglass cannot satisfy 2-of-N quorum")
		}
		if len(v.cfg.BreakGlassPubKey) != ed25519.PublicKeySize {
			return [32]byte{}, errors.New("pagerduty_breakglass mode requested but TG_BREAKGLASS_PUBKEY is not enabled on Connector (fail-closed)")
		}
		sig, err := decodeStdBase64Strict(proof.SignatureB64)
		if err != nil || len(sig) != ed25519.SignatureSize {
			return [32]byte{}, errors.New("invalid break-glass Ed25519 signature encoding")
		}
		if !ed25519.Verify(v.cfg.BreakGlassPubKey, digestSum, sig) {
			return [32]byte{}, errors.New("break-glass Ed25519 signature mismatch")
		}
		return sha256.Sum256(append([]byte("breakglass:"), v.cfg.BreakGlassPubKey...)), nil

	default:
		return [32]byte{}, fmt.Errorf("unsupported proof mode %q", proof.Mode)
	}
}

// VerifyWebAuthnAssertion validates a W3C WebAuthn / FIDO2 hardware passkey assertion (ES256 / NIST P-256)
// enforcing rpIdHash, User Presence (UP), User Verification (UV), CrossOrigin == false, exact Origin match,
// strict Base64 decoding, and ECDSA P-256 signature verification, returning the SHA-256 public-key thumbprint.
func VerifyWebAuthnAssertion(proof ApproverProof, expectedNonce string, allowedRPIDs []string, allowedOrigins []string, candidateKeys []*ecdsa.PublicKey) ([32]byte, error) {
	if len(candidateKeys) == 0 {
		return [32]byte{}, errors.New("webauthn_p256 mode requested but no WebAuthn public keys pinned for approver")
	}
	authData, err := decodeRawURLBase64Strict(proof.AuthenticatorDataB64)
	if err != nil || len(authData) < 37 {
		return [32]byte{}, errors.New("invalid WebAuthn authenticatorData")
	}
	// Verify rpIdHash (bytes 0..31) against allowed Relying Party IDs (phishing resistance!)
	if len(allowedRPIDs) == 0 {
		allowedRPIDs = []string{"timedgate.com", "app.timedgate.com"}
	}
	rpMatched := false
	for _, rp := range allowedRPIDs {
		h := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(rp))))
		if subtle.ConstantTimeCompare(authData[0:32], h[:]) == 1 {
			rpMatched = true
			break
		}
	}
	if !rpMatched {
		return [32]byte{}, errors.New("WebAuthn rpIdHash mismatch against allowed Relying Party IDs")
	}
	// Bit 0 (UP = User Present) and Bit 2 (UV = User Verified hardware PIN/biometric) MUST be set!
	if authData[32]&0x01 == 0 {
		return [32]byte{}, errors.New("WebAuthn assertion missing required User Presence (UP) flag")
	}
	if authData[32]&0x04 == 0 {
		return [32]byte{}, errors.New("WebAuthn assertion missing required User Verification (UV) flag")
	}
	clientDataBytes, err := decodeRawURLBase64Strict(proof.ClientDataJSONB64)
	if err != nil || len(clientDataBytes) == 0 || len(clientDataBytes) > 8192 {
		return [32]byte{}, errors.New("invalid WebAuthn clientDataJSON")
	}
	var cd struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}
	if err := json.Unmarshal(clientDataBytes, &cd); err != nil {
		return [32]byte{}, errors.New("malformed WebAuthn clientDataJSON")
	}
	if cd.Type != "webauthn.get" {
		return [32]byte{}, fmt.Errorf("unexpected WebAuthn type %q", cd.Type)
	}
	if cd.CrossOrigin {
		return [32]byte{}, errors.New("WebAuthn crossOrigin assertions are forbidden")
	}
	if len(allowedOrigins) == 0 {
		allowedOrigins = []string{"https://app.timedgate.com", "https://timedgate.com"}
	}
	normOrigin := strings.TrimRight(strings.ToLower(strings.TrimSpace(cd.Origin)), "/")
	originOK := false
	for _, ao := range allowedOrigins {
		cand := strings.TrimRight(strings.ToLower(strings.TrimSpace(ao)), "/")
		if cand != "" && strings.HasPrefix(cand, "https://") && normOrigin == cand {
			originOK = true
			break
		}
	}
	if !originOK {
		return [32]byte{}, fmt.Errorf("WebAuthn origin %q is not in allowed origins", cd.Origin)
	}
	if subtle.ConstantTimeCompare([]byte(cd.Challenge), []byte(expectedNonce)) != 1 {
		return [32]byte{}, errors.New("WebAuthn challenge != SHA-256(JCS(GrantPayload))")
	}
	sigDER, err := decodeRawURLBase64Strict(proof.SignatureB64)
	if err != nil {
		sigDER, err = decodeStdBase64Strict(proof.SignatureB64)
		if err != nil {
			return [32]byte{}, errors.New("invalid WebAuthn signature encoding")
		}
	}
	clientDataHash := sha256.Sum256(clientDataBytes)
	signedPayload := make([]byte, len(authData)+32)
	copy(signedPayload, authData)
	copy(signedPayload[len(authData):], clientDataHash[:])
	digest := sha256.Sum256(signedPayload)

	for _, pub := range candidateKeys {
		if pub != nil && ecdsa.VerifyASN1(pub, digest[:], sigDER) {
			der, merr := x509.MarshalPKIXPublicKey(pub)
			if merr != nil {
				return [32]byte{}, merr
			}
			return sha256.Sum256(append([]byte("webauthn:"), der...)), nil
		}
	}
	return [32]byte{}, errors.New("WebAuthn ECDSA P-256 signature did not match any pinned passkey")
}

// ---------------------------------------------------------------------------
// Direct Customer-IdP OIDC JWT + JWKS Verification (Zero Control-Plane Trust)
// ---------------------------------------------------------------------------

type JWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
}

type JWKSet struct {
	Keys []JWK `json:"keys"`
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

type oidcClaims struct {
	Iss           string    `json:"iss"`
	Aud           any       `json:"aud"`
	Azp           string    `json:"azp,omitempty"`
	Sub           string    `json:"sub"`
	Email         string    `json:"email"`
	EmailVerified *FlexBool `json:"email_verified,omitempty"`
	XmsEdov       *FlexBool `json:"xms_edov,omitempty"`
	Nonce         string    `json:"nonce"`
	Exp           int64     `json:"exp"`
	Nbf           int64     `json:"nbf,omitempty"`
	Iat           int64     `json:"iat"`
	AuthTime      int64     `json:"auth_time"`
	AMR           []string  `json:"amr"`
}

func (v *Verifier) verifyOIDCIDToken(token string, expectedNonce string, expectedEmail string) ([32]byte, error) {
	if v.cfg.ExpectedIssuer == "" || v.cfg.ExpectedAudience == "" {
		return [32]byte{}, errors.New("connector ExpectedIssuer and ExpectedAudience must be configured (fail-closed)")
	}
	if expectedNonce == "" || strings.TrimSpace(expectedEmail) == "" {
		return [32]byte{}, errors.New("expectedNonce and expectedEmail are required")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return [32]byte{}, errors.New("malformed JWT")
	}
	hdrBytes, err := decodeRawURLBase64Strict(parts[0])
	if err != nil {
		return [32]byte{}, errors.New("invalid JWT header base64")
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return [32]byte{}, errors.New("invalid JWT header JSON")
	}
	if hdr.Alg != "RS256" && hdr.Alg != "ES256" && hdr.Alg != "EdDSA" {
		return [32]byte{}, fmt.Errorf("unsupported JWT alg %q", hdr.Alg)
	}
	claimBytes, err := decodeRawURLBase64Strict(parts[1])
	if err != nil {
		return [32]byte{}, errors.New("invalid JWT claims base64")
	}
	var claims oidcClaims
	if err := json.Unmarshal(claimBytes, &claims); err != nil {
		return [32]byte{}, errors.New("invalid JWT claims JSON")
	}
	sigBytes, err := decodeRawURLBase64Strict(parts[2])
	if err != nil {
		return [32]byte{}, errors.New("invalid JWT sig base64")
	}

	// Verify signature against Customer IdP JWKS fetched directly by Connector (refresh on unknown kid)
	jwks, err := v.getJWKS(false)
	if err != nil {
		return [32]byte{}, fmt.Errorf("fetch IdP JWKS: %w", err)
	}
	signingInput := []byte(parts[0] + "." + parts[1])
	if err := verifyJWTSig(jwks, hdr, signingInput, sigBytes); err != nil {
		if v.cfg.StaticJWKS == nil {
			if fresh, ferr := v.getJWKS(true); ferr == nil {
				if err2 := verifyJWTSig(fresh, hdr, signingInput, sigBytes); err2 == nil {
					err = nil
				}
			}
		}
		if err != nil {
			return [32]byte{}, err
		}
	}

	// Verify claims strictly (fail-closed)
	if strings.TrimSpace(claims.Sub) == "" {
		return [32]byte{}, errors.New("OIDC id_token missing required sub claim")
	}
	if strings.TrimRight(claims.Iss, "/") != strings.TrimRight(v.cfg.ExpectedIssuer, "/") {
		return [32]byte{}, fmt.Errorf("OIDC iss mismatch: got %q want %q", claims.Iss, v.cfg.ExpectedIssuer)
	}
	if !audMatches(claims.Aud, v.cfg.ExpectedAudience) {
		return [32]byte{}, fmt.Errorf("OIDC aud mismatch: want %q", v.cfg.ExpectedAudience)
	}
	if claims.Azp != "" && claims.Azp != v.cfg.ExpectedAudience {
		return [32]byte{}, errors.New("OIDC azp claim does not match expected audience")
	}
	if arr, ok := claims.Aud.([]any); ok && len(arr) > 1 && claims.Azp != v.cfg.ExpectedAudience {
		return [32]byte{}, errors.New("OIDC multi-audience token missing matching azp claim")
	}
	now := v.cfg.NowFunc().Unix()
	if claims.Exp == 0 || now >= claims.Exp {
		return [32]byte{}, errors.New("OIDC id_token expired")
	}
	if claims.Nbf > 0 && now < claims.Nbf-60 {
		return [32]byte{}, errors.New("OIDC id_token not yet valid (nbf)")
	}
	if subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(expectedNonce)) != 1 {
		return [32]byte{}, errors.New("OIDC nonce != SHA-256(JCS(GrantPayload)) — possible grant tampering!")
	}
	if err := verifyVerifiedEmailClaim(claims.Iss, claims.Email, claims.EmailVerified.BoolPtr(), claims.XmsEdov.BoolPtr()); err != nil {
		return [32]byte{}, err
	}
	if normEmail(claims.Email) != normEmail(expectedEmail) {
		return [32]byte{}, fmt.Errorf("OIDC email %q != grant approver %q", claims.Email, expectedEmail)
	}
	thumb := sha256.Sum256([]byte("oidc:" + strings.ToLower(strings.TrimRight(claims.Iss, "/")) + "|" + strings.TrimSpace(claims.Sub)))
	return thumb, nil
}

func (v *Verifier) getJWKS(forceRefresh bool) (*JWKSet, error) {
	if v.cfg.StaticJWKS != nil {
		return v.cfg.StaticJWKS, nil
	}
	v.jwksMu.Lock()
	now := v.cfg.NowFunc()
	if !forceRefresh && v.jwks != nil && now.Before(v.jwksExp) {
		set := v.jwks
		v.jwksMu.Unlock()
		return set, nil
	}
	// Rate-limit forced refreshes on unknown kid to once every 30s to prevent IdP DoS.
	if forceRefresh && v.jwks != nil && now.Sub(v.jwksLastRefresh) < 30*time.Second {
		set := v.jwks
		v.jwksMu.Unlock()
		return set, nil
	}
	if v.jwksFetching != nil {
		ch := v.jwksFetching
		v.jwksMu.Unlock()
		<-ch
		v.jwksMu.Lock()
		set, err := v.jwks, v.jwksLastErr
		v.jwksMu.Unlock()
		if set != nil && err == nil {
			return set, nil
		}
		if err != nil {
			return nil, err
		}
		return nil, errors.New("JWKS fetch failed")
	}
	ch := make(chan struct{})
	v.jwksFetching = ch
	v.jwksMu.Unlock()

	var set *JWKSet
	var fetchErr error
	if _, err := ValidateHTTPSPublicURL(v.cfg.JWKSURL); err != nil {
		fetchErr = fmt.Errorf("invalid JWKSURL: %w", err)
	} else {
		resp, err := v.httpCli.Get(v.cfg.JWKSURL)
		if err != nil {
			fetchErr = err
		} else {
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				fetchErr = fmt.Errorf("JWKS HTTP status %d", resp.StatusCode)
			} else {
				var decoded JWKSet
				if err := json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&decoded); err != nil {
					fetchErr = err
				} else {
					set = &decoded
				}
			}
		}
	}

	v.jwksMu.Lock()
	v.jwksFetching = nil
	v.jwksLastErr = fetchErr
	if fetchErr == nil && set != nil {
		v.jwks = set
		v.jwksLastRefresh = now
		v.jwksExp = now.Add(15 * time.Minute)
	}
	close(ch)
	v.jwksMu.Unlock()

	if fetchErr != nil {
		return nil, fetchErr
	}
	return set, nil
}

func verifyJWTSig(set *JWKSet, hdr jwtHeader, signingInput, sig []byte) error {
	for _, k := range set.Keys {
		if hdr.Kid != "" && k.Kid != "" && k.Kid != hdr.Kid {
			continue
		}
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if k.Alg != "" && k.Alg != hdr.Alg {
			continue
		}
		switch hdr.Alg {
		case "RS256":
			if k.Kty != "RSA" {
				continue
			}
			pub, err := parseRSAJWK(k)
			if err != nil {
				continue
			}
			h := sha256.Sum256(signingInput)
			if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig); err == nil {
				return nil
			}
		case "ES256":
			if k.Kty != "EC" || (k.Crv != "" && k.Crv != "P-256") || len(sig) != 64 {
				continue
			}
			pub, err := parseECP256JWK(k)
			if err != nil {
				continue
			}
			h := sha256.Sum256(signingInput)
			r := new(big.Int).SetBytes(sig[:32])
			s := new(big.Int).SetBytes(sig[32:])
			if ecdsa.Verify(pub, h[:], r, s) {
				return nil
			}
		case "EdDSA":
			if k.Kty != "OKP" || (k.Crv != "" && k.Crv != "Ed25519") {
				continue
			}
			xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
			if err != nil || len(xBytes) != ed25519.PublicKeySize {
				continue
			}
			if ed25519.Verify(ed25519.PublicKey(xBytes), signingInput, sig) {
				return nil
			}
		}
	}
	return errors.New("JWT signature did not match any key in Customer IdP JWKS")
}

func parseRSAJWK(k JWK) (*rsa.PublicKey, error) {
	nb, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil {
		return nil, err
	}
	eb, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil {
		return nil, err
	}
	e := 0
	for _, b := range eb {
		e = e<<8 + int(b)
	}
	n := new(big.Int).SetBytes(nb)
	if n.BitLen() < 2048 || e < 3 || e%2 == 0 {
		return nil, errors.New("weak or invalid RSA JWK")
	}
	return &rsa.PublicKey{N: n, E: e}, nil
}

func parseECP256JWK(k JWK) (*ecdsa.PublicKey, error) {
	xb, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil {
		return nil, err
	}
	yb, err := base64.RawURLEncoding.DecodeString(k.Y)
	if err != nil {
		return nil, err
	}
	curve := ellipticP256()
	x := new(big.Int).SetBytes(xb)
	y := new(big.Int).SetBytes(yb)
	if !curve.IsOnCurve(x, y) {
		return nil, errors.New("EC JWK point is not on P-256 curve")
	}
	return &ecdsa.PublicKey{
		Curve: curve,
		X:     x,
		Y:     y,
	}, nil
}

func audMatches(aud any, expected string) bool {
	switch a := aud.(type) {
	case string:
		return a == expected
	case []any:
		for _, item := range a {
			if s, ok := item.(string); ok && s == expected {
				return true
			}
		}
	}
	return false
}
