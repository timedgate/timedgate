package sshca

import (
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

const (
	maxExecASTInputBytes     = 32768 // 32 KiB cap; larger inputs fall back to bounded scanner
	maxExecASTParserNesting  = 48    // pre-scan delimiter nesting cap before syntax.Parser
	maxExecASTWalkNodes      = 4096  // max AST nodes visited per parse
	maxExecASTEvalDepth      = 24    // max recursion depth evaluating nested word parts
	maxExecASTSubScriptDepth = 4     // max recursive depth for eval / bash -c / heredoc scripts
	maxExecASTWordBytes      = 8192  // max bytes per evaluated word
	maxExecASTRecoveryErrs   = 16    // syntax.RecoverErrors budget for malformed inputs
	maxExecASTFallbackLines  = 128   // max per-line fallback parses on multi-line syntax errors
	maxExecASTArgsPerCmd     = 256   // max args evaluated per CallExpr
	maxExecASTWrapperLayers  = 8     // max nested command wrappers (sudo, env, command, etc.)
)

// astSCPTransferFlagRe matches case-sensitive lowercase -f (source) or -t (sink) scp flags,
// optionally combined with other short flags or attached directly to a path (e.g. -f/etc/passwd).
var (
	astSCPTransferFlagRe = regexp.MustCompile(`^-[a-zA-Z0-9]*[ft](?:[a-zA-Z0-9]*|/.*)$`)
	execASTPlainTriggers = []string{"scp", "sftp", "rsync", "eval", "sh"}
)

// execASTSafeToParse performs a fast O(n) pre-check on size, delimiter nesting, and trigger
// presence so pathological/DoS inputs and benign plain-text commands never waste CPU or risk
// OOM / deep recursion inside syntax.Parser.
func execASTSafeToParse(src string) bool {
	if src == "" || len(src) > maxExecASTInputBytes {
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
			i++
		case '\'', '"', '$', '<', '>':
			hasIndirection = true
		case '(':
			parenDepth++
			if parenDepth > maxExecASTParserNesting {
				return false
			}
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
		case '{':
			braceDepth++
			if braceDepth > maxExecASTParserNesting {
				return false
			}
		case '}':
			if braceDepth > 0 {
				braceDepth--
			}
		case '`':
			hasIndirection = true
			btCount++
			if btCount > maxExecASTParserNesting*2 {
				return false
			}
		}
	}
	if !hasIndirection {
		lower := strings.ToLower(src)
		matched := false
		for _, trig := range execASTPlainTriggers {
			if strings.Contains(lower, trig) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// parseExecBashAST parses cmd using mvdan.cc/sh/v3/syntax (Bash variant), falling back
// to RecoverErrors and bounded per-line parsing on partial or malformed inputs.
func parseExecBashAST(src string) []*syntax.Stmt {
	if !execASTSafeToParse(src) {
		return nil
	}
	p := syntax.NewParser(syntax.Variant(syntax.LangBash))
	if file, err := p.Parse(strings.NewReader(src), ""); err == nil && file != nil && len(file.Stmts) > 0 {
		return file.Stmts
	}
	rp := syntax.NewParser(syntax.Variant(syntax.LangBash), syntax.RecoverErrors(maxExecASTRecoveryErrs))
	if rfile, _ := rp.Parse(strings.NewReader(src), ""); rfile != nil && len(rfile.Stmts) > 0 {
		return rfile.Stmts
	}
	if !strings.ContainsRune(src, '\n') {
		return nil
	}
	var stmts []*syntax.Stmt
	lines := strings.Split(src, "\n")
	if len(lines) > maxExecASTFallbackLines {
		lines = lines[:maxExecASTFallbackLines]
	}
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !execASTSafeToParse(trimmed) {
			continue
		}
		lp := syntax.NewParser(syntax.Variant(syntax.LangBash))
		if lf, lerr := lp.Parse(strings.NewReader(trimmed), ""); lerr == nil && lf != nil && len(lf.Stmts) > 0 {
			stmts = append(stmts, lf.Stmts...)
		}
	}
	return stmts
}

// isForbiddenTransferExecAST inspects an SSH exec command using mvdan.cc/sh/v3/syntax as the
// primary Bash AST parser to detect forbidden scp -f/-t, sftp-server/internal-sftp, and
// rsync --server invocations hidden inside quoting, escaping, substitutions, or compound blocks.
func isForbiddenTransferExecAST(cmd string) bool {
	return isForbiddenTransferExecASTDepth(cmd, 0)
}

func isForbiddenTransferExecASTDepth(cmd string, subDepth int) bool {
	if cmd == "" || subDepth > maxExecASTSubScriptDepth {
		return false
	}
	if strings.ContainsRune(cmd, '\r') {
		cmd = strings.ReplaceAll(cmd, "\r\n", "\n")
		cmd = strings.ReplaceAll(cmd, "\r", "\n")
	}
	stmts := parseExecBashAST(cmd)
	if len(stmts) == 0 {
		return false
	}
	ins := &execASTInspector{
		subDepth:  subDepth,
		seenPipes: make(map[*syntax.BinaryCmd]bool),
	}
	for _, st := range stmts {
		if ins.nodes >= maxExecASTWalkNodes || ins.forbidden {
			break
		}
		ins.walkNode(st)
	}
	return ins.forbidden
}

type execASTInspector struct {
	subDepth  int
	nodes     int
	seenPipes map[*syntax.BinaryCmd]bool
	forbidden bool
}

func (e *execASTInspector) walkNode(root syntax.Node) {
	syntax.Walk(root, func(n syntax.Node) bool {
		if n == nil || e.forbidden {
			return false
		}
		e.nodes++
		if e.nodes > maxExecASTWalkNodes {
			return false
		}
		switch node := n.(type) {
		case *syntax.Stmt:
			e.inspectStmt(node)
		case *syntax.BinaryCmd:
			if node.Op == syntax.Pipe || node.Op == syntax.PipeAll {
				if !e.seenPipes[node] {
					e.inspectPipelineHeredocs(node)
				}
			}
		}
		return !e.forbidden
	})
}

func (e *execASTInspector) inspectStmt(st *syntax.Stmt) {
	if st == nil || e.forbidden {
		return
	}
	call, ok := st.Cmd.(*syntax.CallExpr)
	if !ok || call == nil || len(call.Args) == 0 {
		return
	}
	origArgv := evalExecCallArgs(call.Args)
	if len(origArgv) == 0 {
		return
	}

	cur := origArgv
	for layer := 0; layer <= maxExecASTWrapperLayers && len(cur) > 0; layer++ {
		if e.inspectSingleTransferCmd(cur) {
			e.forbidden = true
			return
		}
		next, unwrapped := unwrapOneExecCommandWrapper(cur)
		if !unwrapped || len(next) == 0 {
			break
		}
		cur = next
	}

	// If a shell interpreter receives a heredoc (e.g. `bash <<'EOF'\nscp -f /etc/passwd\nEOF`),
	// recursively AST-inspect the heredoc body.
	if len(st.Redirs) > 0 && e.subDepth < maxExecASTSubScriptDepth {
		innerArgv := unwrapAllExecCommandWrappers(origArgv)
		if len(innerArgv) > 0 {
			base := strings.ToLower(execBaseCmdName(innerArgv[0]))
			if isExecShellBinary(base) || base == "eval" {
				for _, r := range st.Redirs {
					if r != nil && r.Hdoc != nil {
						body := extractExecHdocText(r.Hdoc)
						if body != "" && isForbiddenTransferExecASTDepth(body, e.subDepth+1) {
							e.forbidden = true
							return
						}
					}
				}
			}
		}
	}
}

func (e *execASTInspector) inspectPipelineHeredocs(root *syntax.BinaryCmd) {
	if e.subDepth >= maxExecASTSubScriptDepth {
		return
	}
	var stages []*syntax.Stmt
	var flatten func(st *syntax.Stmt)
	flatten = func(st *syntax.Stmt) {
		if st == nil {
			return
		}
		if bc, ok := st.Cmd.(*syntax.BinaryCmd); ok && (bc.Op == syntax.Pipe || bc.Op == syntax.PipeAll) {
			e.seenPipes[bc] = true
			flatten(bc.X)
			flatten(bc.Y)
			return
		}
		stages = append(stages, st)
	}
	e.seenPipes[root] = true
	flatten(root.X)
	flatten(root.Y)
	if len(stages) < 2 {
		return
	}
	hasShellConsumer := false
	for _, st := range stages[1:] {
		if execStmtInvokesShell(st, 0) {
			hasShellConsumer = true
			break
		}
	}
	if !hasShellConsumer {
		return
	}
	for _, st := range stages {
		for _, r := range st.Redirs {
			if r != nil && r.Hdoc != nil {
				body := extractExecHdocText(r.Hdoc)
				if body != "" && isForbiddenTransferExecASTDepth(body, e.subDepth+1) {
					e.forbidden = true
					return
				}
			}
		}
	}
}

func (e *execASTInspector) inspectSingleTransferCmd(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	baseExact := execBaseCmdName(argv[0])
	baseLower := strings.ToLower(baseExact)
	args := argv[1:]

	switch {
	case baseLower == "sftp-server" || baseLower == "internal-sftp":
		return true

	case baseExact == "scp":
		// Case-sensitive lowercase -f / -t check matching OpenSSH scp protocol modes.
		for _, arg := range args {
			if arg == "--" {
				break
			}
			if astSCPTransferFlagRe.MatchString(arg) {
				return true
			}
		}

	case baseLower == "rsync":
		for _, arg := range args {
			if arg == "--" {
				break
			}
			if strings.EqualFold(arg, "--server") {
				return true
			}
		}

	case baseLower == "eval":
		if e.subDepth < maxExecASTSubScriptDepth && len(args) > 0 {
			evalArgs := args
			if evalArgs[0] == "--" {
				evalArgs = evalArgs[1:]
			}
			if len(evalArgs) > 0 {
				if isForbiddenTransferExecASTDepth(strings.Join(evalArgs, " "), e.subDepth+1) {
					return true
				}
			}
		}

	case isExecShellBinary(baseLower):
		if e.subDepth < maxExecASTSubScriptDepth {
			if scriptArg, ok := extractExecShellDashCScript(args); ok && scriptArg != "" {
				if isForbiddenTransferExecASTDepth(scriptArg, e.subDepth+1) {
					return true
				}
			}
		}
	}
	return false
}

// --- Exec AST Word Evaluation Helpers ---

func evalExecCallArgs(words []*syntax.Word) []string {
	limit := len(words)
	if limit > maxExecASTArgsPerCmd {
		limit = maxExecASTArgsPerCmd
	}
	out := make([]string, 0, limit)
	for i := 0; i < limit; i++ {
		w := words[i]
		if w == nil {
			continue
		}
		val, splitWords, _ := evalExecASTWordParts(w.Parts, false, 0)
		if splitWords {
			for _, f := range strings.Fields(val) {
				if len(out) >= maxExecASTArgsPerCmd {
					break
				}
				out = append(out, f)
			}
		} else {
			out = append(out, val)
		}
		if len(out) >= maxExecASTArgsPerCmd {
			break
		}
	}
	return out
}

func evalExecASTWordParts(parts []syntax.WordPart, inDouble bool, depth int) (string, bool, bool) {
	if depth > maxExecASTEvalDepth {
		return "_", false, false
	}
	var b strings.Builder
	splitWords := false
	for _, part := range parts {
		if b.Len() >= maxExecASTWordBytes {
			break
		}
		switch p := part.(type) {
		case *syntax.Lit:
			if inDouble {
				writeExecUnescapedDoubleLit(&b, p.Value, maxExecASTWordBytes)
			} else {
				writeExecUnescapedUnquotedLit(&b, p.Value, maxExecASTWordBytes)
			}
		case *syntax.SglQuoted:
			if p.Dollar {
				hasNUL, _ := decodeExecANSICBodyEx(p.Value, &b, false)
				if hasNUL {
					return truncateExecWord(b.String()), splitWords, true
				}
			} else {
				if idx := strings.IndexByte(p.Value, 0); idx >= 0 {
					writeExecCapped(&b, p.Value[:idx], maxExecASTWordBytes)
					return truncateExecWord(b.String()), splitWords, true
				}
				writeExecCapped(&b, p.Value, maxExecASTWordBytes)
			}
		case *syntax.DblQuoted:
			inner, _, hasNUL := evalExecASTWordParts(p.Parts, true, depth+1)
			writeExecCapped(&b, inner, maxExecASTWordBytes)
			if hasNUL {
				return truncateExecWord(b.String()), splitWords, true
			}
		case *syntax.ParamExp:
			paramName := ""
			if p.Param != nil {
				paramName = p.Param.Value
			}
			if !inDouble && paramName == "IFS" && p.Exp == nil && !p.Length && !p.Excl && p.Slice == nil && p.Repl == nil {
				writeExecCapped(&b, " ", maxExecASTWordBytes)
				splitWords = true
				continue
			}
			if p.Exp != nil {
				switch p.Exp.Op {
				case syntax.DefaultUnset, syntax.DefaultUnsetOrNull,
					syntax.AssignUnset, syntax.AssignUnsetOrNull,
					syntax.AlternateUnset, syntax.AlternateUnsetOrNull:
					if p.Exp.Word != nil {
						defVal, defSplit, hasNUL := evalExecASTWordParts(p.Exp.Word.Parts, inDouble, depth+1)
						writeExecCapped(&b, defVal, maxExecASTWordBytes)
						if defSplit || (!inDouble && strings.ContainsAny(defVal, " \t\n")) {
							splitWords = true
						}
						if hasNUL {
							return truncateExecWord(b.String()), splitWords, true
						}
					}
					continue
				case syntax.ErrorUnset, syntax.ErrorUnsetOrNull:
					writeExecCapped(&b, "${"+paramName+":?}", maxExecASTWordBytes)
					continue
				}
			}
			if paramName != "" {
				writeExecCapped(&b, "$"+paramName, maxExecASTWordBytes)
			} else {
				writeExecCapped(&b, "$_", maxExecASTWordBytes)
			}
		case *syntax.CmdSubst, *syntax.ProcSubst, *syntax.ArithmExp:
			writeExecCapped(&b, "_", maxExecASTWordBytes)
		case *syntax.ExtGlob:
			writeExecCapped(&b, p.Op.String(), maxExecASTWordBytes)
			if p.Pattern != nil {
				writeExecCapped(&b, p.Pattern.Value, maxExecASTWordBytes)
			}
		case *syntax.BraceExp:
			for idx, elem := range p.Elems {
				if idx > 0 {
					writeExecCapped(&b, " ", maxExecASTWordBytes)
					if !inDouble {
						splitWords = true
					}
				}
				v, _, _ := evalExecASTWordParts(elem.Parts, inDouble, depth+1)
				writeExecCapped(&b, v, maxExecASTWordBytes)
			}
		}
	}
	return truncateExecWord(b.String()), splitWords, false
}

func extractExecHdocText(hdoc *syntax.Word) string {
	if hdoc == nil {
		return ""
	}
	var b strings.Builder
	for _, part := range hdoc.Parts {
		if b.Len() >= maxExecASTInputBytes {
			break
		}
		switch p := part.(type) {
		case *syntax.Lit:
			writeExecCapped(&b, p.Value, maxExecASTInputBytes)
		default:
			v, _, _ := evalExecASTWordParts([]syntax.WordPart{p}, true, 0)
			writeExecCapped(&b, v, maxExecASTInputBytes)
		}
	}
	return b.String()
}

func writeExecCapped(b *strings.Builder, s string, capBytes int) {
	rem := capBytes - b.Len()
	if rem <= 0 {
		return
	}
	if len(s) > rem {
		s = s[:rem]
	}
	b.WriteString(s)
}

func truncateExecWord(s string) string {
	if len(s) > maxExecASTWordBytes {
		return s[:maxExecASTWordBytes]
	}
	return s
}

func writeExecUnescapedUnquotedLit(b *strings.Builder, s string, capBytes int) {
	for i := 0; i < len(s) && b.Len() < capBytes; i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
}

func writeExecUnescapedDoubleLit(b *strings.Builder, s string, capBytes int) {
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

// --- Exec Wrapper & Helper Functions ---

func execBaseCmdName(raw string) string {
	if slash := strings.LastIndexByte(raw, '/'); slash >= 0 {
		return raw[slash+1:]
	}
	return raw
}

func isExecShellBinary(baseLower string) bool {
	switch baseLower {
	case "sh", "bash", "zsh", "dash", "ksh":
		return true
	default:
		return false
	}
}

func isExecEnvAssignArg(s string) bool {
	eq := strings.IndexByte(s, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		b := s[i]
		if i == 0 && !isExecIdentStart(b) {
			return false
		}
		if !isExecIdentChar(b) {
			return false
		}
	}
	return true
}

func unwrapAllExecCommandWrappers(argv []string) []string {
	cur := argv
	for layer := 0; layer < maxExecASTWrapperLayers && len(cur) > 0; layer++ {
		next, ok := unwrapOneExecCommandWrapper(cur)
		if !ok || len(next) == 0 {
			break
		}
		cur = next
	}
	return cur
}

func unwrapOneExecCommandWrapper(argv []string) ([]string, bool) {
	if len(argv) < 2 {
		return nil, false
	}
	base := strings.ToLower(execBaseCmdName(argv[0]))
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
			if isExecEnvAssignArg(a) {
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
			if isExecEnvAssignArg(a) {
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

func extractExecShellDashCScript(args []string) (string, bool) {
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
			i++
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

func execStmtInvokesShell(st *syntax.Stmt, depth int) bool {
	if st == nil || depth > maxExecASTEvalDepth {
		return false
	}
	switch c := st.Cmd.(type) {
	case *syntax.CallExpr:
		argv := unwrapAllExecCommandWrappers(evalExecCallArgs(c.Args))
		if len(argv) > 0 {
			return isExecShellBinary(strings.ToLower(execBaseCmdName(argv[0])))
		}
	case *syntax.Subshell:
		for _, inner := range c.Stmts {
			if execStmtInvokesShell(inner, depth+1) {
				return true
			}
		}
	case *syntax.Block:
		for _, inner := range c.Stmts {
			if execStmtInvokesShell(inner, depth+1) {
				return true
			}
		}
	case *syntax.TimeClause:
		return execStmtInvokesShell(c.Stmt, depth+1)
	case *syntax.CoprocClause:
		return execStmtInvokesShell(c.Stmt, depth+1)
	}
	return false
}
