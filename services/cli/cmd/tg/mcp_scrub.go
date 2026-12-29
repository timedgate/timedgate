package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"mvdan.cc/sh/v3/syntax"
)

const (
	maxMCPSQLBytes           = 16 * 1024
	maxMCPDiagCmdBytes       = 2048
	maxMCPDiagASTNodes       = 256
	maxMCPDiagPipelineStages = 5
	maxMCPDiagArgsPerCall    = 24
)

var (
	reMCPBearerHeader = regexp.MustCompile(`(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}`)
	reMCPTGTokens     = regexp.MustCompile(`\btg_(?:live|pat|agt|scim|enroll|boot|pool|obs|local)_[A-Za-z0-9_-]{8,}`)
	reMCPAWSKey       = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	reMCPVendorSecret = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|sk-(?:ant|proj)-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{16,}|pdl_(?:live|sdbx)_apikey_[A-Za-z0-9_-]{16,})\b`)
	reMCPJWT          = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	reMCPURIPassword  = regexp.MustCompile(`(?i)\b((?:postgres|postgresql|mysql|redis|rediss|mongodb|mongodb\+srv|amqp|amqps|https?)://[^/\s:@]+:)([^@\s/]+)(@)`)
	reMCPKVSecret     = regexp.MustCompile(`(?i)\b((?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key)\s*[:=]\s*["']?)([^\s"',;}{]{6,})`)
	reMCPSSN          = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	reMCPEmail        = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b`)
	reMCPCardCand     = regexp.MustCompile(`\b(?:\d[ -]*?){13,19}\b`)
)

var sensitiveColumnSubstrings = []string{
	"password",
	"passwd",
	"pwd_hash",
	"secret",
	"api_key",
	"apikey",
	"access_key",
	"private_key",
	"signing_key",
	"encryption_key",
	"session_token",
	"access_token",
	"refresh_token",
	"id_token",
	"auth_token",
	"csrf_token",
	"cli_token",
	"agent_token",
	"scim_token",
	"bearer",
	"cookie",
	"ssn",
	"social_security",
	"tax_id",
	"credit_card",
	"card_number",
	"pan_number",
	"cvv",
	"cvc",
	"iban",
	"routing_number",
	"totp",
	"mfa_seed",
	"recovery_code",
}

func isSensitiveColumnName(col string) bool {
	norm := strings.ToLower(strings.TrimSpace(col))
	if norm == "" {
		return false
	}
	if norm == "pwd" || norm == "token" || norm == "pin" || norm == "jwt" || norm == "seed" {
		return true
	}
	for _, sub := range sensitiveColumnSubstrings {
		if strings.Contains(norm, sub) {
			return true
		}
	}
	return false
}

// redactPEMBlocksLinear scrubs PEM private-key blocks in strict O(N) time with zero regex backtracking,
// requiring single-line `-----BEGIN ... PRIVATE KEY-----` headers and matching `-----END ... PRIVATE KEY-----`
// footers (so injected fake `-----END FOO-----` lines cannot leak trailing key bytes, and non-PEM log lines
// like `-----BEGIN TRANSACTION` are preserved intact).
func redactPEMBlocksLinear(s string) string {
	const beginPrefix = "-----BEGIN "
	const keyMarker = "PRIVATE KEY-----"
	const endPrefix = "-----END "
	const dashes = "-----"

	if !strings.Contains(s, beginPrefix) {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	i := 0
	for i < len(s) {
		idx := strings.Index(s[i:], beginPrefix)
		if idx < 0 {
			out.WriteString(s[i:])
			break
		}
		start := i + idx
		out.WriteString(s[i:start])

		// Inspect only up to the end of the current line for the closing header dashes.
		restFromHeader := s[start+len(beginPrefix):]
		lineLen := len(restFromHeader)
		if nl := strings.IndexAny(restFromHeader, "\r\n"); nl >= 0 {
			lineLen = nl
		}
		headerLineRest := restFromHeader[:lineLen]
		headerEndRel := strings.Index(headerLineRest, dashes)
		if headerEndRel < 0 {
			upLine := strings.ToUpper(headerLineRest)
			if strings.Contains(upLine, "PRIVATE") && strings.Contains(upLine, "KEY") {
				out.WriteString("[REDACTED_PEM_PRIVATE_KEY]")
				break
			}
			out.WriteString(beginPrefix)
			i = start + len(beginPrefix)
			continue
		}

		headerLine := s[start : start+len(beginPrefix)+headerEndRel+len(dashes)]
		if !strings.HasSuffix(headerLine, keyMarker) {
			out.WriteString(beginPrefix)
			i = start + len(beginPrefix)
			continue
		}

		out.WriteString("[REDACTED_PEM_PRIVATE_KEY]")
		searchPos := start + len(headerLine)
		closed := false
		for searchPos < len(s) {
			endRel := strings.Index(s[searchPos:], endPrefix)
			if endRel < 0 {
				break
			}
			candStart := searchPos + endRel + len(endPrefix)
			candRest := s[candStart:]
			candLineLen := len(candRest)
			if nl := strings.IndexAny(candRest, "\r\n"); nl >= 0 {
				candLineLen = nl
			}
			candLine := candRest[:candLineLen]
			endFinishRel := strings.Index(candLine, dashes)
			if endFinishRel < 0 {
				searchPos = candStart
				continue
			}
			footerLabel := candLine[:endFinishRel+len(dashes)]
			if strings.HasSuffix(footerLabel, keyMarker) {
				i = candStart + endFinishRel + len(dashes)
				closed = true
				break
			}
			searchPos = candStart + endFinishRel + len(dashes)
		}
		if !closed {
			break
		}
	}
	return out.String()
}

func passesLuhn(digits string) bool {
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum := 0
	alt := false
	allSame := true
	for i := len(digits) - 1; i >= 0; i-- {
		c := digits[i]
		if c < '0' || c > '9' {
			return false
		}
		if c != digits[0] {
			allSame = false
		}
		n := int(c - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return !allSame && sum%10 == 0
}

func redactLuhnPaymentCards(s string) string {
	return reMCPCardCand.ReplaceAllStringFunc(s, func(cand string) string {
		var b strings.Builder
		for i := 0; i < len(cand); i++ {
			if cand[i] >= '0' && cand[i] <= '9' {
				b.WriteByte(cand[i])
			}
		}
		if passesLuhn(b.String()) {
			return "[REDACTED_CARD]"
		}
		return cand
	})
}

// scrubMCPText deterministically strips credentials, tokens, PEM private keys, JWTs, SSNs,
// Luhn-valid payment cards, and email addresses locally on the developer/agent workstation
// BEFORE any query result or SSH diagnostic output enters an external LLM context window.
func scrubMCPText(raw string) string {
	if raw == "" {
		return ""
	}
	s := redactPEMBlocksLinear(raw)
	s = reMCPURIPassword.ReplaceAllString(s, "${1}[REDACTED_URI_SECRET]${3}")
	s = reMCPTGTokens.ReplaceAllString(s, "[REDACTED_TG_TOKEN]")
	s = reMCPAWSKey.ReplaceAllString(s, "[REDACTED_AWS_KEY]")
	s = reMCPVendorSecret.ReplaceAllString(s, "[REDACTED_API_SECRET]")
	s = reMCPJWT.ReplaceAllString(s, "[REDACTED_JWT]")
	s = reMCPBearerHeader.ReplaceAllString(s, "${1}[REDACTED_BEARER]")
	s = reMCPKVSecret.ReplaceAllString(s, "${1}[REDACTED_SECRET]")
	s = reMCPSSN.ReplaceAllString(s, "[REDACTED_SSN]")
	s = redactLuhnPaymentCards(s)
	s = reMCPEmail.ReplaceAllString(s, "[REDACTED_EMAIL]")
	return s
}

// scrubMCPValue scrubs a single database column value based on column sensitivity and content inspection.
func scrubMCPValue(colName string, val any) (any, int) {
	if val == nil {
		return nil, 0
	}
	if isSensitiveColumnName(colName) {
		return "[REDACTED_COLUMN:" + colName + "]", 1
	}
	switch v := val.(type) {
	case [16]byte:
		return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", v[0:4], v[4:6], v[6:8], v[8:10], v[10:16]), 0
	case string:
		trimmed := strings.TrimSpace(v)
		if (strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}")) ||
			(strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]")) {
			var parsed any
			if json.Unmarshal([]byte(trimmed), &parsed) == nil {
				scrubbedObj, cnt := scrubArbitraryJSON(parsed)
				if b, err := json.Marshal(scrubbedObj); err == nil {
					after := scrubMCPText(string(b))
					if after != string(b) {
						cnt++
					}
					return after, cnt
				}
			}
		}
		scrubbed := scrubMCPText(v)
		if scrubbed != v {
			return scrubbed, 1
		}
		return v, 0
	case []byte:
		if !utf8.Valid(v) {
			return fmt.Sprintf("[BINARY_%d_BYTES]", len(v)), 0
		}
		return scrubMCPValue(colName, string(v))
	case []string:
		out := make([]string, len(v))
		total := 0
		for i, elem := range v {
			sc := scrubMCPText(elem)
			if sc != elem {
				total++
			}
			out[i] = sc
		}
		return out, total
	case map[string]any, []any:
		return scrubArbitraryJSON(v)
	case bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64, time.Time:
		return v, 0
	default:
		if b, err := json.Marshal(v); err == nil {
			var parsed any
			if json.Unmarshal(b, &parsed) == nil {
				return scrubArbitraryJSON(parsed)
			}
			sc := scrubMCPText(string(b))
			if sc != string(b) {
				return sc, 1
			}
		}
		return v, 0
	}
}

func scrubArbitraryJSON(node any) (any, int) {
	total := 0
	switch n := node.(type) {
	case map[string]any:
		out := make(map[string]any, len(n))
		for k, v := range n {
			sv, c := scrubMCPValue(k, v)
			out[k] = sv
			total += c
		}
		return out, total
	case []any:
		out := make([]any, len(n))
		for i, elem := range n {
			sv, c := scrubArbitraryJSON(elem)
			out[i] = sv
			total += c
		}
		return out, total
	case string:
		sc := scrubMCPText(n)
		if sc != n {
			return sc, 1
		}
		return n, 0
	default:
		return node, 0
	}
}

// ---------------------------------------------------------------------------
// 2. Local Read-Only SQL Pre-Flight Validator (Defense-in-Depth ahead of pgproxy)
// ---------------------------------------------------------------------------

var forbiddenSQLKeywords = map[string]bool{
	"INSERT": true, "UPDATE": true, "DELETE": true, "MERGE": true, "UPSERT": true,
	"DROP": true, "ALTER": true, "CREATE": true, "TRUNCATE": true, "GRANT": true, "REVOKE": true,
	"COPY": true, "CALL": true, "DO": true, "EXECUTE": true, "PREPARE": true, "DEALLOCATE": true,
	"SET": true, "RESET": true, "DISCARD": true, "VACUUM": true, "ANALYZE": true, "ANALYSE": true,
	"CLUSTER": true, "REINDEX": true, "REFRESH": true, "LOCK": true, "LISTEN": true, "NOTIFY": true,
	"UNLISTEN": true, "LOAD": true, "IMPORT": true, "SECURITY": true, "REASSIGN": true, "COMMENT": true,
	"BEGIN": true, "START": true, "COMMIT": true, "ROLLBACK": true, "SAVEPOINT": true, "RELEASE": true,
	"INTO": true, "UESCAPE": true,
}

func isForbiddenSQLFunction(up string) bool {
	switch up {
	case "SET_CONFIG", "NEXTVAL", "SETVAL", "CURRVAL", "LASTVAL", "LOREAD", "LOWRITE",
		"PG_STAT_FILE", "PG_RELOAD_CONF", "PG_ROTATE_LOGFILE", "PG_PROMOTE",
		"PG_SWITCH_WAL", "PG_EXPORT_SNAPSHOT", "PG_CREATE_RESTORE_POINT",
		"PG_NOTIFY", "PG_TERMINATE_BACKEND", "PG_CANCEL_BACKEND",
		"PG_IMPORT_SYSTEM_COLLATIONS", "GIN_CLEAN_PENDING_LIST":
		return true
	}
	if strings.HasSuffix(up, "_TO_XML") || strings.HasSuffix(up, "_TO_XMLSCHEMA") || strings.HasSuffix(up, "_TO_XML_AND_XMLSCHEMA") {
		return true
	}
	for _, pref := range []string{
		"PG_READ_",
		"PG_WRITE_",
		"PG_FILE_",
		"PG_LS_",
		"PG_STAT_RESET",
		"PG_STAT_STATEMENTS_RESET",
		"PG_ADVISORY_",
		"PG_TRY_ADVISORY_",
		"PG_BACKUP_",
		"PG_START_BACKUP",
		"PG_STOP_BACKUP",
		"PG_REPLICATION_",
		"PG_LOGICAL_",
		"PG_COPY_",
		"PG_CREATE_",
		"PG_DROP_REPLICATION_SLOT",
		"PG_SYNC_REPLICATION_SLOTS",
		"PG_WAL_REPLAY_",
		"PG_XLOG_REPLAY_",
		"PG_SLEEP",
		"LO_",
		"DBLINK",
		"BRIN_",
	} {
		if strings.HasPrefix(up, pref) {
			return true
		}
	}
	return false
}

var allowedFirstSQLKeywords = map[string]bool{
	"SELECT":  true,
	"WITH":    true,
	"EXPLAIN": true,
	"SHOW":    true,
	"VALUES":  true,
	"TABLE":   true,
}

// validateReadOnlySQL performs a deterministic scan.l-aligned lexical check of a candidate SQL query
// before sending it over the E2EE tunnel, enforcing a single read-only statement with zero DDL/DML/admin calls.
func validateReadOnlySQL(raw string) error {
	if !utf8.ValidString(raw) {
		return errors.New("SQL query contains invalid UTF-8 bytes")
	}
	if strings.ContainsRune(raw, 0) {
		return errors.New("SQL query contains NUL bytes")
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("SQL query cannot be empty")
	}
	if len(trimmed) > maxMCPSQLBytes {
		return fmt.Errorf("SQL query exceeds %d-byte MCP diagnostic limit", maxMCPSQLBytes)
	}

	var tokens []string
	sawSemicolon := false
	i := 0
	n := len(trimmed)
	for i < n {
		ch := trimmed[i]
		// Whitespace
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '\f' || ch == '\v' {
			i++
			continue
		}
		// Line comment -- (PostgreSQL scan.l terminates `--` on BOTH \n and \r!)
		if ch == '-' && i+1 < n && trimmed[i+1] == '-' {
			i += 2
			for i < n && trimmed[i] != '\n' && trimmed[i] != '\r' {
				i++
			}
			continue
		}
		// Block comment /* ... */ (supports nested PG block comments, fails closed if unclosed)
		if ch == '/' && i+1 < n && trimmed[i+1] == '*' {
			depth := 1
			i += 2
			for i < n && depth > 0 {
				if trimmed[i] == '/' && i+1 < n && trimmed[i+1] == '*' {
					depth++
					i += 2
				} else if trimmed[i] == '*' && i+1 < n && trimmed[i+1] == '/' {
					depth--
					i += 2
				} else {
					i++
				}
			}
			if depth != 0 {
				return errors.New("SQL query contains an unclosed /* block comment")
			}
			continue
		}
		// Reject any token after a statement-terminating semicolon (strict single-statement enforcement)
		if sawSemicolon {
			return errors.New("multi-statement SQL queries (;) are blocked in MCP read-only mode; issue one SELECT at a time")
		}
		if ch == ';' {
			sawSemicolon = true
			i++
			continue
		}
		// Reject dollar-quoting ($tag$...$tag$ or $$...$$ including UTF-8 tag bytes); only positional $1..$9 allowed
		if ch == '$' {
			if i+1 >= n || trimmed[i+1] < '0' || trimmed[i+1] > '9' {
				return errors.New("dollar-quoted SQL blocks ($$) are blocked in MCP read-only mode")
			}
			i++
			for i < n && trimmed[i] >= '0' && trimmed[i] <= '9' {
				i++
			}
			continue
		}
		// Reject PostgreSQL Unicode escape literals/identifiers (U&'...' / U&"...")
		if (ch == 'u' || ch == 'U') && i+2 < n && trimmed[i+1] == '&' && (trimmed[i+2] == '\'' || trimmed[i+2] == '"') {
			return errors.New("Unicode-escaped SQL literals/identifiers (U&) are blocked in MCP read-only mode")
		}
		// Reject C-style backslash-escaped strings (E'...')
		if (ch == 'e' || ch == 'E') && i+1 < n && trimmed[i+1] == '\'' {
			return errors.New("escape string literals (E'...') are blocked in MCP read-only mode; use standard SQL single quotes")
		}
		// Standard single-quoted string literal '...'
		if ch == '\'' {
			i++
			closed := false
			for i < n {
				if trimmed[i] == '\'' {
					if i+1 < n && trimmed[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return errors.New("SQL query contains an unclosed single-quoted string literal")
			}
			continue
		}
		// Double-quoted identifier "..." — check against ALL forbidden SQL side-effect functions!
		if ch == '"' {
			i++
			closed := false
			var idBuf strings.Builder
			for i < n {
				if trimmed[i] == '"' {
					if i+1 < n && trimmed[i+1] == '"' {
						idBuf.WriteByte('"')
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				idBuf.WriteByte(trimmed[i])
				i++
			}
			if !closed {
				return errors.New("SQL query contains an unclosed double-quoted identifier")
			}
			up := strings.ToUpper(strings.TrimSpace(idBuf.String()))
			if isForbiddenSQLFunction(up) {
				return fmt.Errorf("restricted PostgreSQL function %q is blocked in MCP read-only mode", up)
			}
			continue
		}
		// Identifier / keyword
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_' || ch >= 0x80 {
			start := i
			i++
			for i < n {
				c := trimmed[i]
				if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c >= 0x80 {
					i++
				} else {
					break
				}
			}
			tok := strings.ToUpper(trimmed[start:i])
			tokens = append(tokens, tok)
			continue
		}
		i++
	}

	if len(tokens) == 0 {
		return errors.New("SQL query contains no executable SELECT/SHOW/EXPLAIN statement")
	}
	if !allowedFirstSQLKeywords[tokens[0]] {
		return fmt.Errorf("only read-only SELECT, WITH, EXPLAIN, or SHOW queries are permitted (got %q)", tokens[0])
	}
	for idx, tok := range tokens {
		if forbiddenSQLKeywords[tok] || isForbiddenSQLFunction(tok) {
			return fmt.Errorf("SQL keyword or function %q is blocked in MCP read-only mode", tok)
		}
		// Block row-locking clauses: FOR UPDATE / FOR NO KEY UPDATE / FOR SHARE / FOR KEY SHARE
		if tok == "FOR" && idx+1 < len(tokens) {
			next := tokens[idx+1]
			if next == "UPDATE" || next == "SHARE" {
				return errors.New("row-locking clauses (FOR UPDATE / FOR SHARE) are blocked in MCP read-only mode")
			}
			if next == "NO" && idx+3 < len(tokens) && tokens[idx+2] == "KEY" && tokens[idx+3] == "UPDATE" {
				return errors.New("row-locking clause (FOR NO KEY UPDATE) is blocked in MCP read-only mode")
			}
			if next == "KEY" && idx+2 < len(tokens) && tokens[idx+2] == "SHARE" {
				return errors.New("row-locking clause (FOR KEY SHARE) is blocked in MCP read-only mode")
			}
		}
	}
	if tokens[0] == "WITH" {
		hasSelect := false
		for _, tok := range tokens[1:] {
			if tok == "SELECT" || tok == "VALUES" {
				hasSelect = true
				break
			}
		}
		if !hasSelect {
			return errors.New("WITH query must conclude with a read-only SELECT")
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// 3. mvdan.cc/sh/v3 Positive-Allowlist AST Read-Only SSH Diagnostic Sandbox
// ---------------------------------------------------------------------------

var allowedSSHDiagnosticCommands = map[string]bool{
	"uname":      true,
	"uptime":     true,
	"whoami":     true,
	"id":         true,
	"hostname":   true,
	"date":       true,
	"df":         true,
	"free":       true,
	"vmstat":     true,
	"iostat":     true,
	"mpstat":     true,
	"lscpu":      true,
	"lsblk":      true,
	"ps":         true,
	"ls":         true,
	"stat":       true,
	"du":         true,
	"wc":         true,
	"head":       true,
	"tail":       true,
	"cat":        true,
	"grep":       true,
	"egrep":      true,
	"fgrep":      true,
	"sort":       true,
	"uniq":       true,
	"cut":        true,
	"tr":         true,
	"journalctl": true,
	"systemctl":  true,
	"ss":         true,
	"netstat":    true,
	"ip":         true,
	"dig":        true,
	"nslookup":   true,
	"ping":       true,
}

var sensitivePathFragments = []string{
	"/etc/shadow",
	"/etc/gshadow",
	"/etc/sudoers",
	"/etc/security/opasswd",
	"/etc/kubernetes/pki",
	"/etc/ssl/private",
	"/root",
	"/.ssh",
	".ssh/",
	"/.aws",
	".aws/",
	"/.kube",
	".kube/",
	"/.gnupg",
	".gnupg/",
	"/.config",
	".config/",
	"/.docker",
	".docker/",
	".pgpass",
	".netrc",
	".npmrc",
	".pypirc",
	".git-credentials",
	".bash_history",
	".zsh_history",
	".psql_history",
	".mysql_history",
	"id_rsa",
	"id_ed25519",
	"id_ecdsa",
	"id_dsa",
	"authorized_keys",
	"private_key",
	"credentials",
	"secrets",
	"/environ",
	"/kcore",
	"/mem",
}

func checkNormalizedSensitivePath(candidate, orig string) (string, bool) {
	if candidate == ".ssh" || candidate == ".aws" || candidate == ".kube" || candidate == ".gnupg" || candidate == ".env" ||
		strings.HasSuffix(candidate, "/.env") || strings.Contains(candidate, ".env.") ||
		strings.HasSuffix(candidate, ".pem") || strings.HasSuffix(candidate, ".key") ||
		strings.HasSuffix(candidate, ".p12") || strings.HasSuffix(candidate, ".pfx") {
		return fmt.Sprintf("access to credential/key file %q is blocked in MCP diagnostic mode", orig), true
	}
	if strings.HasPrefix(candidate, "/proc/") && (strings.Contains(candidate, "environ") || strings.Contains(candidate, "mem") || strings.Contains(candidate, "maps") || strings.Contains(candidate, "kcore")) {
		return fmt.Sprintf("access to sensitive /proc path %q is blocked in MCP diagnostic mode", orig), true
	}
	for _, frag := range sensitivePathFragments {
		if strings.Contains(candidate, frag) {
			return fmt.Sprintf("access to sensitive path %q is blocked in MCP diagnostic mode", orig), true
		}
	}
	return "", false
}

func isSensitiveDiagnosticArg(arg string) (string, bool) {
	norm := strings.ToLower(strings.TrimSpace(arg))
	if norm == "" {
		return "", false
	}
	norm = strings.ReplaceAll(norm, `\`, "/")
	for strings.Contains(norm, "//") {
		norm = strings.ReplaceAll(norm, "//", "/")
	}
	if strings.Contains(norm, "..") {
		return "parent-directory traversal (..) is blocked in MCP diagnostic commands", true
	}
	if reason, bad := checkNormalizedSensitivePath(norm, arg); bad {
		return reason, true
	}
	// Also normalize `/./` and `./` segments via path.Clean (including flag=path forms like `--file=/etc/./shadow`)
	cleaned := path.Clean(norm)
	if reason, bad := checkNormalizedSensitivePath(cleaned, arg); bad {
		return reason, true
	}
	if eq := strings.IndexByte(norm, '='); eq >= 0 && eq+1 < len(norm) {
		rhs := path.Clean(norm[eq+1:])
		if reason, bad := checkNormalizedSensitivePath(rhs, arg); bad {
			return reason, true
		}
	}
	return "", false
}

func unescapePOSIXDoubleQuotedLit(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			next := s[i+1]
			if next == '"' || next == '\\' || next == '$' || next == '`' {
				b.WriteByte(next)
				i++
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func evalStrictLiteralWord(w *syntax.Word) (string, error) {
	if w == nil || len(w.Parts) == 0 {
		return "", errors.New("empty command argument")
	}
	var b strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			// Reject backslashes in unquoted literals (`cat /etc/shad\ow`) as well as globs/expansions!
			if strings.ContainsAny(p.Value, `*?[{~`+"`$\\") {
				return "", fmt.Errorf("shell escaping, globbing, and expansion metacharacters (%q) are blocked in MCP diagnostic mode", p.Value)
			}
			b.WriteString(p.Value)
		case *syntax.SglQuoted:
			if p.Dollar {
				return "", errors.New("ANSI-C $'...' escaping is blocked in MCP diagnostic mode")
			}
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			if p.Dollar {
				return "", errors.New(`locale $"..." quoting is blocked in MCP diagnostic mode`)
			}
			for _, dp := range p.Parts {
				lit, ok := dp.(*syntax.Lit)
				if !ok {
					return "", errors.New("shell expansions inside double-quoted strings are blocked in MCP diagnostic mode")
				}
				b.WriteString(unescapePOSIXDoubleQuotedLit(lit.Value))
			}
		default:
			return "", fmt.Errorf("shell expansion %T is blocked in MCP diagnostic mode", part)
		}
	}
	return b.String(), nil
}

func isShortFlagGroup(a string) bool {
	return len(a) >= 2 && a[0] == '-' && a[1] != '-'
}

func shortFlagsContainAny(a, chars string) bool {
	return isShortFlagGroup(a) && strings.ContainsAny(a[1:], chars)
}

func validateSingleDiagnosticCall(argv []string) error {
	if len(argv) == 0 {
		return errors.New("empty command call")
	}
	if len(argv) > maxMCPDiagArgsPerCall {
		return fmt.Errorf("diagnostic command exceeds %d arguments", maxMCPDiagArgsPerCall)
	}
	cmd := argv[0]
	if strings.Contains(cmd, "/") || strings.Contains(cmd, `\`) {
		return fmt.Errorf("explicit binary paths (%q) are blocked; use bare allowlisted diagnostic commands", cmd)
	}
	if !allowedSSHDiagnosticCommands[cmd] {
		return fmt.Errorf("command %q is not in the MCP read-only SSH diagnostic allowlist", cmd)
	}

	args := argv[1:]
	for _, a := range args {
		if reason, bad := isSensitiveDiagnosticArg(a); bad {
			return errors.New(reason)
		}
	}

	switch cmd {
	case "hostname":
		allowedFlags := map[string]bool{
			"-f": true, "--fqdn": true, "--long": true, "-s": true, "--short": true,
			"-i": true, "--ip-address": true, "-I": true, "--all-ip-addresses": true,
			"-d": true, "--domain": true, "-A": true, "--all-fqdns": true,
		}
		for _, a := range args {
			if !allowedFlags[a] {
				return fmt.Errorf("hostname argument %q is blocked (changing system hostname is forbidden)", a)
			}
		}
	case "date":
		for _, a := range args {
			if strings.HasPrefix(a, "--set") || strings.HasPrefix(a, "--file") || shortFlagsContainAny(a, "sf") {
				return errors.New("date clock-setting and --file flags are blocked in MCP read-only mode")
			}
			if !strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "+") {
				return fmt.Errorf("date positional argument %q is blocked (format strings must start with '+')", a)
			}
		}
	case "free":
		for _, a := range args {
			if strings.HasPrefix(a, "--seconds") || strings.HasPrefix(a, "--count") || shortFlagsContainAny(a, "sc") {
				return errors.New("free continuous polling (-s/-c) is blocked in bounded MCP diagnostics")
			}
		}
	case "vmstat", "iostat", "mpstat":
		// Block interval streaming (e.g. `vmstat 1` runs forever); allow 0 positional numeric interval args.
		for _, a := range args {
			if !strings.HasPrefix(a, "-") {
				if _, err := strconv.Atoi(a); err == nil {
					return fmt.Errorf("%s continuous interval polling is blocked; invoke without numeric delay arguments", cmd)
				}
			}
		}
	case "ps":
		for _, a := range args {
			// BSD unhyphenated `ps e` / `ps auxe` dumps full process environment variables!
			if !strings.HasPrefix(a, "-") && strings.ContainsRune(a, 'e') {
				return errors.New("ps environment-dumping option ('e') is blocked in MCP diagnostic mode")
			}
		}
	case "du", "wc":
		for _, a := range args {
			if strings.HasPrefix(a, "--files0-from") {
				return fmt.Errorf("%s --files0-from is blocked in MCP read-only mode", cmd)
			}
		}
	case "grep", "egrep", "fgrep":
		for _, a := range args {
			if a == "--recursive" || a == "--dereference-recursive" || strings.HasPrefix(a, "--directories") || shortFlagsContainAny(a, "rRd") {
				return fmt.Errorf("%s recursive directory scanning (-r/-R) is blocked to prevent harvesting hidden credential files; inspect explicit log files instead", cmd)
			}
		}
	case "tail":
		for _, a := range args {
			if a == "--follow" || strings.HasPrefix(a, "--follow=") || shortFlagsContainAny(a, "fF") {
				return errors.New("tail follow mode (-f/--follow) is blocked in bounded MCP diagnostics")
			}
		}
	case "journalctl":
		for _, a := range args {
			if a == "--follow" || strings.HasPrefix(a, "--follow=") || shortFlagsContainAny(a, "f") {
				return errors.New("journalctl follow mode (-f/--follow) is blocked in bounded MCP diagnostics")
			}
			if a == "--rotate" || strings.HasPrefix(a, "--vacuum") || a == "--flush" || a == "--sync" ||
				a == "--relinquish-var" || a == "--smart-relinquish-var" || a == "--setup-keys" || a == "--update-catalog" {
				return fmt.Errorf("journalctl mutating flag %q is blocked in MCP read-only mode", a)
			}
		}
	case "sort":
		for _, a := range args {
			if strings.HasPrefix(a, "--compress-program") || strings.HasPrefix(a, "--files0-from") ||
				strings.HasPrefix(a, "--temporary-directory") || strings.HasPrefix(a, "--output") ||
				shortFlagsContainAny(a, "oT") {
				return fmt.Errorf("sort flag %q is blocked in MCP read-only mode", a)
			}
		}
	case "uniq":
		posCount := 0
		for _, a := range args {
			if !strings.HasPrefix(a, "-") {
				posCount++
			}
		}
		if posCount > 0 {
			return errors.New("uniq positional file arguments are blocked (use uniq inside a read-only pipeline)")
		}
	case "systemctl":
		allowedZeroArgFlags := map[string]bool{
			"--no-pager": true, "-l": true, "--full": true, "-a": true, "--all": true,
			"-q": true, "--quiet": true, "--plain": true, "--no-legend": true,
			"--failed": true, "--system": true, "--user": true,
		}
		allowedSub := map[string]bool{"status": true, "is-active": true, "is-failed": true, "list-units": true, "list-timers": true}
		sub := ""
		for _, a := range args {
			if a == "-H" || strings.HasPrefix(a, "--host") || a == "-M" || strings.HasPrefix(a, "--machine") {
				return errors.New("systemctl remote host/machine flags (-H/-M) are blocked in MCP diagnostic mode")
			}
			if strings.HasPrefix(a, "-") {
				if sub == "" && !allowedZeroArgFlags[a] && !(strings.HasPrefix(a, "--") && strings.Contains(a, "=")) {
					return fmt.Errorf("systemctl flag %q before subcommand is not permitted (place subcommand status/is-active/list-units first)", a)
				}
				continue
			}
			if sub == "" {
				sub = a
			}
		}
		if !allowedSub[sub] {
			return fmt.Errorf("systemctl subcommand %q is blocked (allowed: status, is-active, is-failed, list-units, list-timers)", sub)
		}
	case "ss":
		for _, a := range args {
			if a == "--kill" || a == "--events" || strings.HasPrefix(a, "--diag") || strings.HasPrefix(a, "--filter") || shortFlagsContainAny(a, "KEDF") {
				return fmt.Errorf("ss mutating/streaming flag %q is blocked in MCP read-only mode", a)
			}
		}
	case "netstat":
		for _, a := range args {
			if a == "--continuous" || shortFlagsContainAny(a, "c") {
				return errors.New("netstat continuous mode (-c/--continuous) is blocked in bounded MCP diagnostics")
			}
		}
	case "ip":
		allowedPreFlags := map[string]bool{
			"-4": true, "-6": true, "-br": true, "-brief": true, "--brief": true,
			"-s": true, "-stats": true, "-statistics": true, "--stats": true,
			"-d": true, "-details": true, "--details": true,
			"-j": true, "-json": true, "--json": true, "-p": true, "-pretty": true,
			"-o": true, "-oneline": true, "-N": true, "-Numeric": true,
		}
		allowedSub := map[string]bool{"addr": true, "address": true, "a": true, "route": true, "r": true, "link": true, "l": true}
		blockedActions := map[string]bool{
			"add": true, "del": true, "delete": true, "set": true, "flush": true,
			"replace": true, "change": true, "append": true, "prepend": true,
			"save": true, "restore": true, "monitor": true, "exec": true,
		}
		sub := ""
		for _, a := range args {
			if a == "-b" || strings.HasPrefix(a, "-batch") || strings.HasPrefix(a, "--batch") ||
				a == "-n" || strings.HasPrefix(a, "-netns") || strings.HasPrefix(a, "--netns") {
				return fmt.Errorf("ip batch/netns flag %q is blocked in MCP diagnostic mode", a)
			}
			if blockedActions[a] {
				return fmt.Errorf("ip mutating/streaming action %q is blocked in MCP read-only mode", a)
			}
			if strings.HasPrefix(a, "-") {
				if sub == "" && !allowedPreFlags[a] {
					return fmt.Errorf("ip flag %q before subcommand is not permitted", a)
				}
				continue
			}
			if sub == "" {
				sub = a
			}
		}
		if !allowedSub[sub] {
			return fmt.Errorf("ip subcommand %q is blocked (allowed: addr, route, link)", sub)
		}
	case "dig":
		for _, a := range args {
			if a == "-f" || strings.HasPrefix(a, "-f") || a == "-k" || strings.HasPrefix(a, "-k") {
				return fmt.Errorf("dig file/key flag %q is blocked in MCP read-only mode", a)
			}
		}
	case "ping":
		countFlags := 0
		for i := 0; i < len(args); i++ {
			a := args[i]
			if shortFlagsContainAny(a, "f") && a != "-c" && !strings.HasPrefix(a, "-c") {
				return errors.New("ping flood flag (-f) is blocked in MCP diagnostic mode")
			}
			if a == "-c" {
				if i+1 >= len(args) {
					return errors.New("ping -c requires a count between 1 and 5")
				}
				c, err := strconv.Atoi(args[i+1])
				if err != nil || c < 1 || c > 5 {
					return errors.New("ping -c count must be between 1 and 5 in MCP diagnostic mode")
				}
				countFlags++
				i++
				continue
			}
			if strings.HasPrefix(a, "-c") && len(a) > 2 {
				c, err := strconv.Atoi(a[2:])
				if err != nil || c < 1 || c > 5 {
					return errors.New("ping -c count must be between 1 and 5 in MCP diagnostic mode")
				}
				countFlags++
			}
		}
		if countFlags == 0 {
			return errors.New("ping requires a bounded count flag (-c 1..5) in MCP diagnostic mode")
		}
	}
	return nil
}

// validateReadOnlySSHDiagnostic parses `cmd` with `mvdan.cc/sh/v3/syntax` (Bash variant) and enforces
// a strict positive AST allowlist: single foreground statement or read-only `|` pipeline of allowlisted
// diagnostic commands with literal arguments only (zero redirects, subshells, expansions, or sensitive paths).
func validateReadOnlySSHDiagnostic(raw string) error {
	if !utf8.ValidString(raw) {
		return errors.New("command contains invalid UTF-8 bytes")
	}
	cmd := strings.TrimSpace(raw)
	if cmd == "" {
		return errors.New("command cannot be empty")
	}
	if len(cmd) > maxMCPDiagCmdBytes {
		return fmt.Errorf("command exceeds %d-byte MCP diagnostic limit", maxMCPDiagCmdBytes)
	}
	for _, r := range cmd {
		if r == '\n' || r == '\r' || r < 32 || r == 127 {
			return errors.New("multi-line commands and control characters are blocked in MCP diagnostic mode")
		}
	}

	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(cmd), "")
	if err != nil {
		return fmt.Errorf("shell syntax rejected: %w", err)
	}
	if file == nil || len(file.Stmts) == 0 {
		return errors.New("command produced an empty AST")
	}
	if len(file.Stmts) != 1 {
		return errors.New("command chaining (;) is blocked in MCP diagnostic mode")
	}

	nodes := 0
	calls := 0
	var walkErr error
	syntax.Walk(file, func(n syntax.Node) bool {
		if n == nil || walkErr != nil {
			return false
		}
		nodes++
		if nodes > maxMCPDiagASTNodes {
			walkErr = errors.New("command AST complexity exceeds MCP diagnostic safety budget")
			return false
		}
		switch node := n.(type) {
		case *syntax.File:
			return true
		case *syntax.Stmt:
			if len(node.Redirs) > 0 {
				walkErr = errors.New("shell I/O redirections (>, >>, <, <<) are blocked in MCP diagnostic mode")
				return false
			}
			if node.Background || node.Coprocess {
				walkErr = errors.New("background (&) and coprocess execution are blocked in MCP diagnostic mode")
				return false
			}
			if node.Negated {
				walkErr = errors.New("negated pipeline (!) is blocked in MCP diagnostic mode")
				return false
			}
			if node.Cmd == nil {
				walkErr = errors.New("empty shell statement is blocked")
				return false
			}
			return true
		case *syntax.BinaryCmd:
			if node.Op != syntax.Pipe {
				walkErr = fmt.Errorf("logical command chaining (%s) is blocked; only read-only pipes (|) are permitted", node.Op.String())
				return false
			}
			return true
		case *syntax.CallExpr:
			if len(node.Assigns) > 0 {
				walkErr = errors.New("environment variable assignments are blocked in MCP diagnostic mode")
				return false
			}
			calls++
			if calls > maxMCPDiagPipelineStages {
				walkErr = fmt.Errorf("pipeline exceeds maximum of %d diagnostic stages", maxMCPDiagPipelineStages)
				return false
			}
			argv := make([]string, 0, len(node.Args))
			for _, w := range node.Args {
				val, werr := evalStrictLiteralWord(w)
				if werr != nil {
					walkErr = werr
					return false
				}
				argv = append(argv, val)
			}
			if cerr := validateSingleDiagnosticCall(argv); cerr != nil {
				walkErr = cerr
				return false
			}
			return false
		default:
			walkErr = fmt.Errorf("shell construct %T is blocked in MCP read-only diagnostic mode", n)
			return false
		}
	})
	if walkErr != nil {
		return walkErr
	}
	if calls == 0 {
		return errors.New("command contains no executable diagnostic call")
	}
	return nil
}
