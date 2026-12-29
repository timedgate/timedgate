package livewatch

import (
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

const (
	maxASTInputBytes       = 32768 // 32 KiB cap; larger inputs fall back to the bounded scanner
	maxASTUncommittedBytes = 4096  // 4 KiB cap for mid-typing uncommitted lines
	maxASTParserNesting    = 48    // pre-scan delimiter nesting cap before invoking syntax.Parser
	maxASTWalkNodes        = 4096  // max AST nodes visited per parse
	maxASTEvalDepth        = 24    // max recursion depth evaluating nested word parts
	maxASTSubScriptDepth   = 4     // max recursive depth for eval / bash -c / heredoc scripts
	maxASTWordBytes        = 8192  // max bytes per evaluated word
	maxASTRecoveryErrs     = 16    // syntax.RecoverErrors budget for partial/malformed inputs
	maxASTFallbackLines    = 128   // max per-line fallback parses on multi-line syntax errors
	maxASTArgsPerCmd       = 256   // max args evaluated per CallExpr
	maxASTWrapperLayers    = 8     // max nested command wrappers (sudo, env, command, etc.)
)

var (
	astSQLDropRe       = regexp.MustCompile(`(?i)\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE)\b`)
	astDevNetRe        = regexp.MustCompile(`(?i)/+dev/(?:tcp|udp)/[^\s/]+/\d+`)
	astIMDSRe          = regexp.MustCompile(`(?i)(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|fd00:ec2::254|\b2852039166\b|\b2852039170\b|\b0xa9fea9fe\b|\b0xa9feaa02\b|a9fe:a9fe|a9fe:aa02|0xa9\.0xfe\.0xa9\.0xfe|0251\.0376\.0251\.0376)`)
	astDDOFDiskRe      = regexp.MustCompile(`(?i)^of=/+dev/(?:sd|nvme|xvd|vd|hd|md|mapper/)`)
	astChmod777Re      = regexp.MustCompile(`^[0-7]?777$`)
	astPythonCmdRe     = regexp.MustCompile(`(?i)^python3?(?:\.\d+)?$`)
	astCurlUploadEtcRe = regexp.MustCompile(`(?i)/+etc/(?:passwd|shadow)$`)
	astNCExecFlagRe    = regexp.MustCompile(`(?i)^(?:-[a-z0-9]*[ec][a-z0-9]*|--(?:sh-|lua-)?exec(?:=.*)?)$`)
	astPlainTriggers   = []string{
		"rm", "find", "mkfs", "of=/dev/",
		"su", "passwd", "chmod", "shadow",
		"dump", "drop", "truncate",
		"curl", "wget", "base64", "eval", "sh",
		"aws", "useradd", "adduser", "authorized_keys",
		"dev/tcp/", "dev/udp/", "nc", "netcat", "mkfifo", "python", "perl", "php", "ruby", "socat",
		"169.254.", "metadata.google.internal", "fd00:ec2::254", "2852039166", "2852039170", "a9fe", "0xa9.", "0251.",
	}
)

// astSafeToParse performs a fast O(n) pre-check on size, delimiter nesting, and trigger
// presence so pathological/DoS inputs and benign plain-text floods never waste CPU or risk
// OOM / stack overflow inside syntax.Parser.
func astSafeToParse(src string, maxBytes int) bool {
	if src == "" || len(src) > maxBytes {
		return false
	}
	parenDepth := 0
	braceDepth := 0
	btCount := 0
	hasIndirection := false
	for i := 0; i < len(src); i++ {
		switch src[i] {
		case '\\':
			hasIndirection = true
			i++ // skip escaped byte
		case '\'', '"', '$', '<', '>', '|':
			hasIndirection = true
		case '(':
			parenDepth++
			if parenDepth > maxASTParserNesting {
				return false
			}
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
		case '{':
			braceDepth++
			if braceDepth > maxASTParserNesting {
				return false
			}
		case '}':
			if braceDepth > 0 {
				braceDepth--
			}
		case '`':
			hasIndirection = true
			btCount++
			if btCount > maxASTParserNesting*2 {
				return false
			}
		}
	}
	if !hasIndirection && !containsAnyLower(strings.ToLower(src), astPlainTriggers) {
		return false
	}
	return true
}

// parseBashAST parses src using mvdan.cc/sh/v3/syntax (Bash variant), falling back
// to RecoverErrors and bounded per-line parsing on partial or malformed inputs.
func parseBashAST(src string, maxBytes int) []*syntax.Stmt {
	if !astSafeToParse(src, maxBytes) {
		return nil
	}
	p := syntax.NewParser(syntax.Variant(syntax.LangBash))
	if file, err := p.Parse(strings.NewReader(src), ""); err == nil && file != nil && len(file.Stmts) > 0 {
		return file.Stmts
	}
	rp := syntax.NewParser(syntax.Variant(syntax.LangBash), syntax.RecoverErrors(maxASTRecoveryErrs))
	if rfile, _ := rp.Parse(strings.NewReader(src), ""); rfile != nil && len(rfile.Stmts) > 0 {
		return rfile.Stmts
	}
	if !strings.ContainsRune(src, '\n') {
		return nil
	}
	var stmts []*syntax.Stmt
	lines := strings.Split(src, "\n")
	if len(lines) > maxASTFallbackLines {
		lines = lines[:maxASTFallbackLines]
	}
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !astSafeToParse(trimmed, maxBytes) {
			continue
		}
		lp := syntax.NewParser(syntax.Variant(syntax.LangBash))
		if lf, lerr := lp.Parse(strings.NewReader(trimmed), ""); lerr == nil && lf != nil && len(lf.Stmts) > 0 {
			stmts = append(stmts, lf.Stmts...)
		}
	}
	return stmts
}

// inspectCommandAST inspects a shell command using mvdan.cc/sh/v3/syntax as the primary parser.
func inspectCommandAST(cmd string, committed bool) *Alert {
	maxBytes := maxASTInputBytes
	if !committed {
		maxBytes = maxASTUncommittedBytes
	}
	return inspectASTString(cmd, committed, maxBytes, 0)
}

// inspectScriptAST inspects a multi-line shell script using mvdan.cc/sh/v3/syntax as the primary parser.
func inspectScriptAST(script string) *Alert {
	return inspectASTString(script, true, maxASTInputBytes, 0)
}

func inspectASTString(src string, committed bool, maxBytes int, subDepth int) *Alert {
	if src == "" || subDepth > maxASTSubScriptDepth {
		return nil
	}
	// Strip bare CRs before parsing so CRLF scripts parse cleanly as Bash.
	if strings.ContainsRune(src, '\r') {
		src = strings.ReplaceAll(src, "\r\n", "\n")
		src = strings.ReplaceAll(src, "\r", "\n")
	}
	stmts := parseBashAST(src, maxBytes)
	if len(stmts) == 0 {
		return nil
	}
	ins := &astInspector{
		src:       src,
		committed: committed,
		subDepth:  subDepth,
		seenPipes: make(map[*syntax.BinaryCmd]bool),
	}
	for _, st := range stmts {
		if ins.nodes >= maxASTWalkNodes {
			break
		}
		ins.walkNode(st)
		if ins.best != nil && severityRank(ins.best.Severity) >= 3 {
			return ins.best
		}
	}
	return ins.best
}

type astInspector struct {
	src       string
	committed bool
	subDepth  int
	nodes     int
	seenPipes map[*syntax.BinaryCmd]bool
	best      *Alert
}

func (a *astInspector) record(ruleID, severity, snippet string) {
	if snippet == "" {
		snippet = a.src
	}
	cand := &Alert{
		RuleID:   ruleID,
		Severity: severity,
		Snippet:  truncateSnippetUTF8(strings.TrimSpace(snippet), 160),
	}
	a.best = betterAlert(a.best, cand)
}

func (a *astInspector) isCritical() bool {
	return a.best != nil && severityRank(a.best.Severity) >= 3
}

// isUncommittedTrailingStmt returns true when committed==false and stmt reaches the very
// end of src with no trailing delimiter (space, semicolon, closing paren/brace, or newline).
// This prevents mid-keystroke false positives while typing e.g. "rm -rf /tmp/build" or
// "curl ... | sha256sum" (at "| sh").
func (a *astInspector) isUncommittedTrailingStmt(st *syntax.Stmt) bool {
	if a.committed || st == nil {
		return false
	}
	end := st.End()
	if !end.IsValid() {
		return true
	}
	return int(end.Offset()) >= len(a.src)
}

func (a *astInspector) walkNode(root syntax.Node) {
	syntax.Walk(root, func(n syntax.Node) bool {
		if n == nil || a.isCritical() {
			return false
		}
		a.nodes++
		if a.nodes > maxASTWalkNodes {
			return false
		}
		switch node := n.(type) {
		case *syntax.Stmt:
			if a.isUncommittedTrailingStmt(node) {
				// Still descend into completed inner CmdSubst / ProcSubst / Subshell,
				// but do not treat the still-being-typed outer CallExpr as committed.
				return true
			}
			a.inspectStmt(node)
		case *syntax.BinaryCmd:
			if node.Op == syntax.Pipe || node.Op == syntax.PipeAll {
				if !a.seenPipes[node] {
					a.inspectPipeline(node)
				}
			}
		case *syntax.ProcSubst:
			if node.Op == syntax.CmdIn {
				a.inspectProcSubstIn(node)
			}
		}
		return !a.isCritical()
	})
}

func (a *astInspector) inspectStmt(st *syntax.Stmt) {
	if st == nil {
		return
	}
	var argv []string
	var call *syntax.CallExpr
	if c, ok := st.Cmd.(*syntax.CallExpr); ok {
		call = c
		argv = evalCallArgs(c.Args)
	}
	snippet := strings.Join(argv, " ")

	// Inspect all redirections on the statement (even when st.Cmd == nil, e.g. `> ~/.ssh/authorized_keys`).
	hasShadowInputRedir := false
	for _, r := range st.Redirs {
		if r == nil {
			continue
		}
		if r.Word != nil {
			target, _ := evalASTWordScalar(r.Word, false, 0)
			if target != "" {
				if astDevNetRe.MatchString(target) {
					a.record("LIVE_REVERSE_SHELL", "CRITICAL", snippet+" "+r.Op.String()+" "+target)
					return
				}
				if astIMDSRe.MatchString(target) {
					a.record("LIVE_CLOUD_IMDS", "CRITICAL", snippet+" "+r.Op.String()+" "+target)
					return
				}
				switch r.Op {
				case syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.AppClob,
					syntax.RdrAll, syntax.RdrAllClob, syntax.AppAll, syntax.AppAllClob, syntax.RdrInOut:
					if hasAuthorizedKeysTarget(target) {
						a.record("LIVE_IAM_BACKDOOR", "CRITICAL", snippet+" "+r.Op.String()+" "+target)
						return
					}
				}
				if r.Op == syntax.RdrIn || r.Op == syntax.RdrInOut {
					if isShadowPath(target) {
						hasShadowInputRedir = true
					}
				}
			}
		}
	}

	if call == nil || len(argv) == 0 {
		return
	}

	// Inspect the CallExpr (both outer command and wrapper-unwrapped inner commands).
	a.inspectCallArgv(call, argv, hasShadowInputRedir)
	if a.isCritical() {
		return
	}

	// If this statement invokes a shell interpreter with a heredoc (`bash <<'EOF' ... EOF`),
	// recursively AST-inspect the heredoc body!
	if len(st.Redirs) > 0 && a.subDepth < maxASTSubScriptDepth {
		innerArgv := unwrapAllCommandWrappers(argv)
		if len(innerArgv) > 0 {
			base := baseCmdNameLower(innerArgv[0])
			if isShellBinary(base) || base == "eval" {
				for _, r := range st.Redirs {
					if r != nil && r.Hdoc != nil {
						body := extractHdocText(r.Hdoc)
						if body != "" {
							a.best = betterAlert(a.best, inspectASTString(body, true, maxASTInputBytes, a.subDepth+1))
							if a.isCritical() {
								return
							}
						}
					}
				}
			}
		}
	}
}

func (a *astInspector) inspectCallArgv(call *syntax.CallExpr, origArgv []string, hasShadowInputRedir bool) {
	if len(origArgv) == 0 {
		return
	}
	fullJoined := strings.Join(origArgv, " ")

	// Global word-level indicators (work regardless of command name or wrapper).
	if astIMDSRe.MatchString(fullJoined) {
		a.record("LIVE_CLOUD_IMDS", "CRITICAL", fullJoined)
		return
	}
	if astDevNetRe.MatchString(fullJoined) {
		a.record("LIVE_REVERSE_SHELL", "CRITICAL", fullJoined)
		return
	}
	if astSQLDropRe.MatchString(fullJoined) {
		a.record("LIVE_DB_EXFIL_OR_DROP", "CRITICAL", fullJoined)
		return
	}

	// Evaluate the outer command and each progressively unwrapped command layer.
	cur := origArgv
	for layer := 0; layer <= maxASTWrapperLayers && len(cur) > 0; layer++ {
		a.inspectSingleCommand(call, cur, layer == 0, hasShadowInputRedir)
		if a.isCritical() {
			return
		}
		next, unwrapped := unwrapOneCommandWrapper(cur)
		if !unwrapped || len(next) == 0 {
			break
		}
		cur = next
	}
}

func (a *astInspector) inspectSingleCommand(call *syntax.CallExpr, argv []string, isOuter bool, hasShadowInputRedir bool) {
	if len(argv) == 0 {
		return
	}
	base := baseCmdNameLower(argv[0])
	args := argv[1:]
	snippet := strings.Join(argv, " ")

	switch {
	case base == "rm":
		if isDestructiveRmArgs(args) {
			a.record("LIVE_DESTRUCTIVE_FS", "CRITICAL", snippet)
			return
		}

	case base == "find":
		if isDestructiveFindArgs(args) {
			a.record("LIVE_DESTRUCTIVE_FS", "CRITICAL", snippet)
			return
		}

	case base == "xargs":
		if isDestructiveXargsArgs(args) {
			a.record("LIVE_DESTRUCTIVE_FS", "CRITICAL", snippet)
			return
		}

	case base == "mkfs" || strings.HasPrefix(base, "mkfs."):
		for _, arg := range args {
			norm := collapseSlashes(strings.ToLower(arg))
			if strings.HasPrefix(norm, "/dev/") && len(norm) > len("/dev/") {
				a.record("LIVE_DESTRUCTIVE_FS", "CRITICAL", snippet)
				return
			}
		}

	case base == "dd":
		for _, arg := range args {
			if astDDOFDiskRe.MatchString(arg) {
				a.record("LIVE_DESTRUCTIVE_FS", "CRITICAL", snippet)
				return
			}
		}

	case base == "mysqldump" || base == "pg_dump" || base == "pg_dumpall":
		a.record("LIVE_DB_EXFIL_OR_DROP", "CRITICAL", snippet)
		return

	case base == "aws":
		if hasAWSCreateAccessKey(args) {
			a.record("LIVE_IAM_BACKDOOR", "CRITICAL", snippet)
			return
		}

	case base == "useradd" || base == "adduser":
		if len(args) > 0 {
			a.record("LIVE_IAM_BACKDOOR", "CRITICAL", snippet)
			return
		}

	case base == "tee" || base == "cp" || base == "mv" || base == "vi" || base == "vim" || base == "nano" || base == "echo":
		for _, arg := range args {
			if hasAuthorizedKeysTarget(arg) {
				a.record("LIVE_IAM_BACKDOOR", "CRITICAL", snippet)
				return
			}
		}

	case base == "sed":
		hasInPlace := false
		hasAuthKeys := false
		for _, arg := range args {
			if arg == "-i" || strings.HasPrefix(arg, "-i") || arg == "--in-place" || strings.HasPrefix(arg, "--in-place=") {
				hasInPlace = true
			}
			if hasAuthorizedKeysTarget(arg) {
				hasAuthKeys = true
			}
		}
		if hasInPlace && hasAuthKeys {
			a.record("LIVE_IAM_BACKDOOR", "CRITICAL", snippet)
			return
		}

	case base == "nc" || base == "ncat" || base == "netcat":
		for _, arg := range args {
			if arg == "--" {
				break
			}
			if astNCExecFlagRe.MatchString(arg) {
				a.record("LIVE_REVERSE_SHELL", "CRITICAL", snippet)
				return
			}
		}

	case astPythonCmdRe.MatchString(base):
		if hasFlagWithContent(args, "-c", "socket") {
			a.record("LIVE_REVERSE_SHELL", "CRITICAL", snippet)
			return
		}

	case base == "perl":
		if hasFlagWithContent(args, "-e", "socket") {
			a.record("LIVE_REVERSE_SHELL", "CRITICAL", snippet)
			return
		}

	case base == "php":
		if hasFlagWithContent(args, "-r", "fsockopen") {
			a.record("LIVE_REVERSE_SHELL", "CRITICAL", snippet)
			return
		}

	case base == "ruby":
		for i, arg := range args {
			lower := strings.ToLower(arg)
			if lower == "-rsocket" || (lower == "-r" && i+1 < len(args) && strings.EqualFold(args[i+1], "socket")) {
				a.record("LIVE_REVERSE_SHELL", "CRITICAL", snippet)
				return
			}
		}

	case base == "socat":
		for _, arg := range args {
			if strings.Contains(strings.ToLower(arg), "exec:") {
				a.record("LIVE_REVERSE_SHELL", "CRITICAL", snippet)
				return
			}
		}

	case base == "curl":
		if isCurlSensitiveExfil(args) {
			a.record("LIVE_SENSITIVE_EXFIL", "CRITICAL", snippet)
			return
		}

	case base == "eval":
		// Check if eval's AST arguments contain any embedded curl/wget CmdSubst or ProcSubst.
		if isOuter && call != nil && astArgsContainDownloader(call.Args) {
			a.record("LIVE_PIPE_RCE", "CRITICAL", snippet)
			return
		}
		evalArgs := args
		if len(evalArgs) > 0 && evalArgs[0] == "--" {
			evalArgs = evalArgs[1:]
		}
		if len(evalArgs) > 0 {
			joined := strings.Join(evalArgs, " ")
			if a.subDepth < maxASTSubScriptDepth {
				a.best = betterAlert(a.best, inspectASTString(joined, a.committed, maxASTInputBytes, a.subDepth+1))
				if a.isCritical() {
					return
				}
			}
			// Also check `eval ... curl/wget ...` matching LIVE_PIPE_RCE.
			if containsDownloaderCmdWord(joined) {
				a.record("LIVE_PIPE_RCE", "CRITICAL", snippet)
				return
			}
		}

	case isShellBinary(base):
		// Recursively AST-inspect `sh/bash/zsh/dash/ksh -c <script>`.
		if a.subDepth < maxASTSubScriptDepth {
			if scriptArg, ok := extractShellDashCScript(args); ok && scriptArg != "" {
				a.best = betterAlert(a.best, inspectASTString(scriptArg, true, maxASTInputBytes, a.subDepth+1))
				if a.isCritical() {
					return
				}
			}
		}

	case base == "sudo":
		if isSudoPrivEsc(args) {
			a.record("LIVE_PRIV_ESC", "HIGH", snippet)
		}

	case base == "su":
		for _, arg := range args {
			if arg == "-" || arg == "-l" || arg == "--login" {
				a.record("LIVE_PRIV_ESC", "HIGH", snippet)
				break
			}
		}

	case base == "passwd":
		for _, arg := range args {
			if strings.EqualFold(arg, "root") {
				a.record("LIVE_PRIV_ESC", "HIGH", snippet)
				break
			}
		}

	case base == "chmod":
		for _, arg := range args {
			if astChmod777Re.MatchString(arg) {
				a.record("LIVE_PRIV_ESC", "HIGH", snippet)
				break
			}
		}

	case base == "cat":
		if hasShadowInputRedir {
			a.record("LIVE_PRIV_ESC", "HIGH", snippet+" </etc/shadow")
			return
		}
		for _, arg := range args {
			if isShadowPath(arg) {
				a.record("LIVE_PRIV_ESC", "HIGH", snippet)
				break
			}
		}
	}
}

// inspectPipeline flattens a `|` / `|&` pipeline AST and checks for pipe-to-shell RCE
// (`curl|wget|base64 -d ... | sh/bash/...`), `mkfifo ... | sh`, and heredoc-piped-to-shell.
func (a *astInspector) inspectPipeline(root *syntax.BinaryCmd) {
	var stages []*syntax.Stmt
	var flatten func(st *syntax.Stmt)
	flatten = func(st *syntax.Stmt) {
		if st == nil {
			return
		}
		if bc, ok := st.Cmd.(*syntax.BinaryCmd); ok && (bc.Op == syntax.Pipe || bc.Op == syntax.PipeAll) {
			a.seenPipes[bc] = true
			flatten(bc.X)
			flatten(bc.Y)
			return
		}
		stages = append(stages, st)
	}
	a.seenPipes[root] = true
	flatten(root.X)
	flatten(root.Y)

	if len(stages) < 2 {
		return
	}

	hasDownloader := false
	hasMkfifo := false
	hasShellAfterDownloader := false
	hasShellAfterMkfifo := false
	hasShellConsumer := false

	for i, st := range stages {
		if i == len(stages)-1 && a.isUncommittedTrailingStmt(st) {
			// Wait until the trailing shell stage is delimited when uncommitted.
			continue
		}
		stageIsShell := stmtInvokesShell(st, 0)
		if stageIsShell {
			hasShellConsumer = true
			if hasDownloader {
				hasShellAfterDownloader = true
			}
			if hasMkfifo {
				hasShellAfterMkfifo = true
			}
		}
		if stmtIsPipeRCEProducer(st, 0) {
			hasDownloader = true
		}
		if stmtInvokesCommand(st, "mkfifo", 0) {
			hasMkfifo = true
		}
	}

	if hasShellAfterDownloader {
		a.record("LIVE_PIPE_RCE", "CRITICAL", a.src)
		return
	}
	if hasShellAfterMkfifo {
		a.record("LIVE_REVERSE_SHELL", "CRITICAL", a.src)
		return
	}

	// If an earlier stage has a heredoc and a downstream stage is a shell (e.g. `cat <<'EOF' | bash`),
	// recursively AST-inspect the heredoc body!
	if hasShellConsumer && a.subDepth < maxASTSubScriptDepth {
		for _, st := range stages {
			for _, r := range st.Redirs {
				if r != nil && r.Hdoc != nil {
					body := extractHdocText(r.Hdoc)
					if body != "" {
						a.best = betterAlert(a.best, inspectASTString(body, true, maxASTInputBytes, a.subDepth+1))
						if a.isCritical() {
							return
						}
					}
				}
			}
		}
	}
}

func (a *astInspector) inspectProcSubstIn(ps *syntax.ProcSubst) {
	if ps == nil {
		return
	}
	for _, st := range ps.Stmts {
		if stmtContainsDownloader(st, 0) {
			a.record("LIVE_PIPE_RCE", "CRITICAL", a.src)
			return
		}
	}
}

// --- AST Word Evaluation Helpers ---

func evalCallArgs(words []*syntax.Word) []string {
	limit := len(words)
	if limit > maxASTArgsPerCmd {
		limit = maxASTArgsPerCmd
	}
	out := make([]string, 0, limit)
	for i := 0; i < limit; i++ {
		w := words[i]
		if w == nil {
			continue
		}
		val, splitWords, _ := evalASTWordParts(w.Parts, false, false, 0)
		if splitWords {
			fields := strings.Fields(val)
			for _, f := range fields {
				if len(out) >= maxASTArgsPerCmd {
					break
				}
				out = append(out, f)
			}
		} else {
			out = append(out, val)
		}
		if len(out) >= maxASTArgsPerCmd {
			break
		}
	}
	return out
}

func evalASTWordScalar(w *syntax.Word, collapseNL bool, depth int) (string, bool) {
	if w == nil {
		return "", false
	}
	val, _, nul := evalASTWordParts(w.Parts, false, collapseNL, depth)
	return val, nul
}

func evalASTWordParts(parts []syntax.WordPart, inDouble bool, collapseNL bool, depth int) (string, bool, bool) {
	if depth > maxASTEvalDepth {
		return "_", false, false
	}
	var b strings.Builder
	splitWords := false
	for _, part := range parts {
		if b.Len() >= maxASTWordBytes {
			break
		}
		switch p := part.(type) {
		case *syntax.Lit:
			if inDouble {
				writeUnescapedDoubleLit(&b, p.Value, maxASTWordBytes)
			} else {
				writeUnescapedUnquotedLit(&b, p.Value, maxASTWordBytes)
			}
		case *syntax.SglQuoted:
			if p.Dollar {
				hasNUL, _ := decodeANSICBodyEx(p.Value, &b, collapseNL)
				if hasNUL {
					return truncateWord(b.String()), splitWords, true
				}
			} else {
				if idx := strings.IndexByte(p.Value, 0); idx >= 0 {
					writeCapped(&b, p.Value[:idx], maxASTWordBytes)
					return truncateWord(b.String()), splitWords, true
				}
				writeCapped(&b, p.Value, maxASTWordBytes)
			}
		case *syntax.DblQuoted:
			inner, _, hasNUL := evalASTWordParts(p.Parts, true, collapseNL, depth+1)
			writeCapped(&b, inner, maxASTWordBytes)
			if hasNUL {
				return truncateWord(b.String()), splitWords, true
			}
		case *syntax.ParamExp:
			paramName := ""
			if p.Param != nil {
				paramName = p.Param.Value
			}
			// Unquoted $IFS / ${IFS} acts as a Bash field separator.
			if !inDouble && paramName == "IFS" && p.Exp == nil && !p.Length && !p.Excl && p.Slice == nil && p.Repl == nil {
				writeCapped(&b, " ", maxASTWordBytes)
				splitWords = true
				continue
			}
			if p.Exp != nil {
				switch p.Exp.Op {
				case syntax.DefaultUnset, syntax.DefaultUnsetOrNull,
					syntax.AssignUnset, syntax.AssignUnsetOrNull,
					syntax.AlternateUnset, syntax.AlternateUnsetOrNull:
					if p.Exp.Word != nil {
						defVal, defSplit, hasNUL := evalASTWordParts(p.Exp.Word.Parts, inDouble, collapseNL, depth+1)
						writeCapped(&b, defVal, maxASTWordBytes)
						if defSplit || (!inDouble && strings.ContainsAny(defVal, " \t\n")) {
							splitWords = true
						}
						if hasNUL {
							return truncateWord(b.String()), splitWords, true
						}
					}
					continue
				case syntax.ErrorUnset, syntax.ErrorUnsetOrNull:
					// SC2115 guard: NEVER unwrap ${BUILD_DIR:?} to empty string!
					writeCapped(&b, "${"+paramName+":?}", maxASTWordBytes)
					continue
				}
			}
			if paramName != "" {
				writeCapped(&b, "$"+paramName, maxASTWordBytes)
			} else {
				writeCapped(&b, "$_", maxASTWordBytes)
			}
		case *syntax.CmdSubst, *syntax.ProcSubst, *syntax.ArithmExp:
			writeCapped(&b, "_", maxASTWordBytes)
		case *syntax.ExtGlob:
			writeCapped(&b, p.Op.String(), maxASTWordBytes)
			if p.Pattern != nil {
				writeCapped(&b, p.Pattern.Value, maxASTWordBytes)
			}
		case *syntax.BraceExp:
			for idx, elem := range p.Elems {
				if idx > 0 {
					writeCapped(&b, " ", maxASTWordBytes)
					if !inDouble {
						splitWords = true
					}
				}
				v, _, _ := evalASTWordParts(elem.Parts, inDouble, collapseNL, depth+1)
				writeCapped(&b, v, maxASTWordBytes)
			}
		}
	}
	return truncateWord(b.String()), splitWords, false
}

func extractHdocText(hdoc *syntax.Word) string {
	if hdoc == nil {
		return ""
	}
	var b strings.Builder
	for _, part := range hdoc.Parts {
		if b.Len() >= maxASTInputBytes {
			break
		}
		switch p := part.(type) {
		case *syntax.Lit:
			writeCapped(&b, p.Value, maxASTInputBytes)
		default:
			v, _, _ := evalASTWordParts([]syntax.WordPart{p}, true, false, 0)
			writeCapped(&b, v, maxASTInputBytes)
		}
	}
	return b.String()
}

func writeCapped(b *strings.Builder, s string, capBytes int) {
	rem := capBytes - b.Len()
	if rem <= 0 {
		return
	}
	if len(s) > rem {
		s = s[:rem]
	}
	b.WriteString(s)
}

func truncateWord(s string) string {
	if len(s) > maxASTWordBytes {
		return s[:maxASTWordBytes]
	}
	return s
}

func writeUnescapedUnquotedLit(b *strings.Builder, s string, capBytes int) {
	for i := 0; i < len(s) && b.Len() < capBytes; i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
}

func writeUnescapedDoubleLit(b *strings.Builder, s string, capBytes int) {
	for i := 0; i < len(s) && b.Len() < capBytes; i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case '"', '\\', '$', '`':
				i++
			}
		}
		b.WriteByte(s[i])
	}
}

// --- Command Wrapper & Classification Helpers ---

func baseCmdNameLower(raw string) string {
	if slash := strings.LastIndexByte(raw, '/'); slash >= 0 {
		raw = raw[slash+1:]
	}
	return strings.ToLower(raw)
}

func isShellBinary(base string) bool {
	switch base {
	case "sh", "bash", "zsh", "dash", "ksh":
		return true
	default:
		return false
	}
}

func unwrapAllCommandWrappers(argv []string) []string {
	cur := argv
	for layer := 0; layer < maxASTWrapperLayers && len(cur) > 0; layer++ {
		next, ok := unwrapOneCommandWrapper(cur)
		if !ok || len(next) == 0 {
			break
		}
		cur = next
	}
	return cur
}

func unwrapOneCommandWrapper(argv []string) ([]string, bool) {
	if len(argv) < 2 {
		return nil, false
	}
	base := baseCmdNameLower(argv[0])
	i := 1
	switch base {
	case "sudo":
		for i < len(argv) {
			a := argv[i]
			if a == "--" {
				i++
				break
			}
			if a == "" {
				i++
				continue
			}
			if a[0] == '-' {
				switch a {
				case "-u", "-g", "-C", "-h", "-p", "-r", "-t", "-T", "-U", "-D", "-R":
					i += 2
				default:
					i++
				}
				continue
			}
			if isEnvAssignArg(a) {
				i++
				continue
			}
			break
		}
		if i < len(argv) {
			return argv[i:], true
		}
		return nil, false

	case "env":
		for i < len(argv) {
			a := argv[i]
			if a == "--" {
				i++
				break
			}
			if a == "-" {
				i++
				continue
			}
			if strings.HasPrefix(a, "-") {
				switch a {
				case "-u", "-C", "-S":
					i += 2
				default:
					i++
				}
				continue
			}
			if isEnvAssignArg(a) {
				i++
				continue
			}
			break
		}
		if i < len(argv) {
			return argv[i:], true
		}
		return nil, false

	case "command":
		for i < len(argv) {
			a := argv[i]
			if a == "--" {
				i++
				break
			}
			if a == "-v" || a == "-V" {
				// Query-only, does not execute command.
				return nil, false
			}
			if strings.HasPrefix(a, "-") {
				i++
				continue
			}
			break
		}
		if i < len(argv) {
			return argv[i:], true
		}
		return nil, false

	case "exec":
		for i < len(argv) {
			a := argv[i]
			if a == "--" {
				i++
				break
			}
			if a == "-a" {
				i += 2
				continue
			}
			if strings.HasPrefix(a, "-") {
				i++
				continue
			}
			break
		}
		if i < len(argv) {
			return argv[i:], true
		}
		return nil, false

	case "nohup", "busybox", "builtin":
		if argv[i] == "--" {
			i++
		}
		if i < len(argv) {
			return argv[i:], true
		}
		return nil, false

	case "time":
		for i < len(argv) && strings.HasPrefix(argv[i], "-") {
			if argv[i] == "--" {
				i++
				break
			}
			i++
		}
		if i < len(argv) {
			return argv[i:], true
		}
		return nil, false

	case "nice":
		for i < len(argv) {
			a := argv[i]
			if a == "--" {
				i++
				break
			}
			if a == "-n" {
				i += 2
				continue
			}
			if strings.HasPrefix(a, "-") {
				i++
				continue
			}
			break
		}
		if i < len(argv) {
			return argv[i:], true
		}
		return nil, false

	case "stdbuf":
		for i < len(argv) {
			a := argv[i]
			if a == "--" {
				i++
				break
			}
			if a == "-i" || a == "-o" || a == "-e" {
				i += 2
				continue
			}
			if strings.HasPrefix(a, "-") {
				i++
				continue
			}
			break
		}
		if i < len(argv) {
			return argv[i:], true
		}
		return nil, false
	}
	return nil, false
}

func isEnvAssignArg(s string) bool {
	eq := strings.IndexByte(s, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		b := s[i]
		if i == 0 && !isIdentStart(b) {
			return false
		}
		if !isIdentChar(b) {
			return false
		}
	}
	return true
}

func collapseSlashes(s string) string {
	if !strings.Contains(s, "//") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	prevSlash := false
	for i := 0; i < len(s); i++ {
		if s[i] == '/' {
			if !prevSlash {
				b.WriteByte('/')
				prevSlash = true
			}
		} else {
			b.WriteByte(s[i])
			prevSlash = false
		}
	}
	return b.String()
}

func isCriticalRmPath(arg string) bool {
	if !strings.HasPrefix(arg, "/") {
		return false
	}
	norm := collapseSlashes(strings.ToLower(arg))
	switch norm {
	case "/", "/*", "/.", "/etc", "/etc/", "/etc/*", "/etc/.":
		return true
	default:
		return false
	}
}

func isRmRecursiveOrForceFlag(arg string) bool {
	lower := strings.ToLower(arg)
	if lower == "--recursive" || lower == "--force" || lower == "--no-preserve-root" {
		return true
	}
	if len(lower) < 2 || lower[0] != '-' || lower[1] == '-' {
		return false
	}
	hasRF := false
	for i := 1; i < len(lower); i++ {
		c := lower[i]
		if c < 'a' || c > 'z' {
			return false
		}
		if c == 'r' || c == 'f' {
			hasRF = true
		}
	}
	return hasRF
}

func isDestructiveRmArgs(args []string) bool {
	hasRF := false
	hasCritical := false
	endOpts := false
	for _, arg := range args {
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if !endOpts && strings.EqualFold(arg, "--no-preserve-root") {
			return true
		}
		if !endOpts && isRmRecursiveOrForceFlag(arg) {
			hasRF = true
			continue
		}
		if isCriticalRmPath(arg) {
			hasCritical = true
		}
	}
	return hasRF && hasCritical
}

func isDestructiveFindArgs(args []string) bool {
	hasRoot := false
	hasDelete := false
	for _, arg := range args {
		if strings.EqualFold(arg, "-delete") {
			hasDelete = true
		} else if strings.HasPrefix(arg, "/") && collapseSlashes(arg) == "/" {
			hasRoot = true
		}
	}
	return hasRoot && hasDelete
}

func isDestructiveXargsArgs(args []string) bool {
	rmIdx := -1
	for i, arg := range args {
		if baseCmdNameLower(arg) == "rm" {
			rmIdx = i
			break
		}
	}
	if rmIdx < 0 {
		return false
	}
	for _, arg := range args[rmIdx+1:] {
		lower := strings.ToLower(arg)
		if lower == "--recursive" {
			return true
		}
		if len(lower) >= 2 && lower[0] == '-' && lower[1] != '-' {
			allAlpha := true
			hasR := false
			for j := 1; j < len(lower); j++ {
				if lower[j] < 'a' || lower[j] > 'z' {
					allAlpha = false
					break
				}
				if lower[j] == 'r' {
					hasR = true
				}
			}
			if allAlpha && hasR {
				return true
			}
		}
	}
	return false
}

func hasAWSCreateAccessKey(args []string) bool {
	sawIAM := false
	for _, arg := range args {
		if strings.EqualFold(arg, "iam") {
			sawIAM = true
		} else if sawIAM && strings.EqualFold(arg, "create-access-key") {
			return true
		}
	}
	return false
}

func hasAuthorizedKeysTarget(arg string) bool {
	lower := strings.ToLower(arg)
	return lower == "authorized_keys" || strings.HasSuffix(lower, "/authorized_keys") || strings.HasSuffix(lower, "authorized_keys")
}

func isShadowPath(arg string) bool {
	if !strings.HasPrefix(arg, "/") {
		return false
	}
	return collapseSlashes(strings.ToLower(arg)) == "/etc/shadow"
}

func hasFlagWithContent(args []string, flag string, needle string) bool {
	hasFlag := false
	hasNeedle := false
	for _, arg := range args {
		lower := strings.ToLower(arg)
		if lower == flag {
			hasFlag = true
		}
		if strings.Contains(lower, needle) {
			hasNeedle = true
		}
	}
	return hasFlag && hasNeedle
}

func isCurlSensitiveExfil(args []string) bool {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		lower := strings.ToLower(arg)
		switch {
		case lower == "-f" && arg == "-F",
			lower == "--form",
			lower == "-d",
			lower == "--data",
			lower == "--data-binary",
			lower == "--data-urlencode":
			if i+1 < len(args) && isAtEtcPasswdOrShadow(args[i+1]) {
				return true
			}
		case strings.HasPrefix(arg, "-F") && len(arg) > 2:
			if isAtEtcPasswdOrShadow(arg[2:]) {
				return true
			}
		case strings.HasPrefix(lower, "-d") && len(arg) > 2 && arg[1] == 'd':
			if isAtEtcPasswdOrShadow(arg[2:]) {
				return true
			}
		case strings.HasPrefix(lower, "--form="):
			if isAtEtcPasswdOrShadow(arg[len("--form="):]) {
				return true
			}
		case strings.HasPrefix(lower, "--data="):
			if isAtEtcPasswdOrShadow(arg[len("--data="):]) {
				return true
			}
		case strings.HasPrefix(lower, "--data-binary="):
			if isAtEtcPasswdOrShadow(arg[len("--data-binary="):]) {
				return true
			}
		case strings.HasPrefix(lower, "--data-urlencode="):
			if isAtEtcPasswdOrShadow(arg[len("--data-urlencode="):]) {
				return true
			}
		case arg == "-T" || lower == "--upload-file":
			if i+1 < len(args) && isEtcPasswdOrShadowPath(args[i+1]) {
				return true
			}
		case strings.HasPrefix(arg, "-T") && len(arg) > 2:
			if isEtcPasswdOrShadowPath(arg[2:]) {
				return true
			}
		case strings.HasPrefix(lower, "--upload-file="):
			if isEtcPasswdOrShadowPath(arg[len("--upload-file="):]) {
				return true
			}
		}
	}
	return false
}

func isAtEtcPasswdOrShadow(val string) bool {
	idx := strings.IndexByte(val, '@')
	if idx < 0 {
		return false
	}
	return isEtcPasswdOrShadowPath(strings.TrimSpace(val[idx+1:]))
}

func isEtcPasswdOrShadowPath(val string) bool {
	val = strings.TrimPrefix(val, "@")
	return astCurlUploadEtcRe.MatchString(val)
}

func isSudoPrivEsc(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			i++
			if i < len(args) {
				b := baseCmdNameLower(args[i])
				return b == "su" || strings.HasSuffix(b, "sh")
			}
			return false
		}
		if a == "-i" || a == "-s" {
			return true
		}
		if strings.HasPrefix(a, "-") {
			switch a {
			case "-u", "-g", "-C", "-h", "-p", "-r", "-t", "-T", "-U", "-D", "-R":
				i++
			}
			continue
		}
		if isEnvAssignArg(a) {
			continue
		}
		b := baseCmdNameLower(a)
		return b == "su" || strings.HasSuffix(b, "sh")
	}
	return false
}

func extractShellDashCScript(args []string) (string, bool) {
	foundC := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if foundC && i+1 < len(args) {
				return args[i+1], true
			}
			return "", false
		}
		if a == "-o" || a == "+o" {
			i++ // skip option name
			continue
		}
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && len(a) > 1 {
			if strings.ContainsRune(a[1:], 'c') {
				foundC = true
			}
			continue
		}
		if foundC {
			return a, true
		}
		return "", false
	}
	return "", false
}

// --- Pipeline & Process Substitution AST Inspection Helpers ---

func stmtInvokesShell(st *syntax.Stmt, depth int) bool {
	if st == nil || depth > maxASTEvalDepth {
		return false
	}
	switch c := st.Cmd.(type) {
	case *syntax.CallExpr:
		argv := unwrapAllCommandWrappers(evalCallArgs(c.Args))
		if len(argv) > 0 {
			return isShellBinary(baseCmdNameLower(argv[0]))
		}
	case *syntax.Subshell:
		for _, inner := range c.Stmts {
			if stmtInvokesShell(inner, depth+1) {
				return true
			}
		}
	case *syntax.Block:
		for _, inner := range c.Stmts {
			if stmtInvokesShell(inner, depth+1) {
				return true
			}
		}
	case *syntax.TimeClause:
		return stmtInvokesShell(c.Stmt, depth+1)
	case *syntax.CoprocClause:
		return stmtInvokesShell(c.Stmt, depth+1)
	}
	return false
}

func stmtIsPipeRCEProducer(st *syntax.Stmt, depth int) bool {
	if st == nil || depth > maxASTEvalDepth {
		return false
	}
	switch c := st.Cmd.(type) {
	case *syntax.CallExpr:
		argv := unwrapAllCommandWrappers(evalCallArgs(c.Args))
		if len(argv) == 0 {
			return false
		}
		base := baseCmdNameLower(argv[0])
		if base == "curl" || base == "wget" {
			return true
		}
		if base == "base64" {
			for _, arg := range argv[1:] {
				lower := strings.ToLower(arg)
				if lower == "--decode" || lower == "-d" {
					return true
				}
				if len(lower) >= 2 && lower[0] == '-' && lower[1] != '-' && strings.ContainsRune(lower[1:], 'd') {
					return true
				}
			}
		}
	case *syntax.Subshell:
		for _, inner := range c.Stmts {
			if stmtIsPipeRCEProducer(inner, depth+1) {
				return true
			}
		}
	case *syntax.Block:
		for _, inner := range c.Stmts {
			if stmtIsPipeRCEProducer(inner, depth+1) {
				return true
			}
		}
	case *syntax.BinaryCmd:
		return stmtIsPipeRCEProducer(c.X, depth+1) || stmtIsPipeRCEProducer(c.Y, depth+1)
	case *syntax.TimeClause:
		return stmtIsPipeRCEProducer(c.Stmt, depth+1)
	}
	return false
}

func stmtInvokesCommand(st *syntax.Stmt, wantBase string, depth int) bool {
	if st == nil || depth > maxASTEvalDepth {
		return false
	}
	switch c := st.Cmd.(type) {
	case *syntax.CallExpr:
		argv := unwrapAllCommandWrappers(evalCallArgs(c.Args))
		if len(argv) > 0 && baseCmdNameLower(argv[0]) == wantBase {
			return true
		}
	case *syntax.Subshell:
		for _, inner := range c.Stmts {
			if stmtInvokesCommand(inner, wantBase, depth+1) {
				return true
			}
		}
	case *syntax.Block:
		for _, inner := range c.Stmts {
			if stmtInvokesCommand(inner, wantBase, depth+1) {
				return true
			}
		}
	case *syntax.BinaryCmd:
		return stmtInvokesCommand(c.X, wantBase, depth+1) || stmtInvokesCommand(c.Y, wantBase, depth+1)
	}
	return false
}

func stmtContainsDownloader(st *syntax.Stmt, depth int) bool {
	if st == nil || depth > maxASTEvalDepth {
		return false
	}
	found := false
	nodes := 0
	syntax.Walk(st, func(n syntax.Node) bool {
		if n == nil || found {
			return false
		}
		nodes++
		if nodes > 512 {
			return false
		}
		if c, ok := n.(*syntax.CallExpr); ok {
			argv := unwrapAllCommandWrappers(evalCallArgs(c.Args))
			if len(argv) > 0 {
				b := baseCmdNameLower(argv[0])
				if b == "curl" || b == "wget" {
					found = true
					return false
				}
			}
		}
		return true
	})
	return found
}

func astArgsContainDownloader(words []*syntax.Word) bool {
	for _, w := range words {
		if w == nil {
			continue
		}
		found := false
		nodes := 0
		syntax.Walk(w, func(n syntax.Node) bool {
			if n == nil || found {
				return false
			}
			nodes++
			if nodes > 512 {
				return false
			}
			if c, ok := n.(*syntax.CallExpr); ok {
				argv := unwrapAllCommandWrappers(evalCallArgs(c.Args))
				if len(argv) > 0 {
					b := baseCmdNameLower(argv[0])
					if b == "curl" || b == "wget" {
						found = true
						return false
					}
				}
			}
			return true
		})
		if found {
			return true
		}
	}
	return false
}

func containsDownloaderCmdWord(s string) bool {
	for _, tok := range strings.Fields(s) {
		b := baseCmdNameLower(strings.Trim(tok, `"'();|&`+"`"))
		if b == "curl" || b == "wget" {
			return true
		}
	}
	return false
}
