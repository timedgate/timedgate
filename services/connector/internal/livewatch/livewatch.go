package livewatch

import (
	"bytes"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"
)

const (
	maxLineWatchBytes  = 16384
	maxCSIBufBytes     = 64
	maxPendingHeredocs = 64
)

type Alert struct {
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
	Snippet  string `json:"snippet"`
}

type rule struct {
	id            string
	severity      string
	triggers      []string // lowercase ASCII substrings; at least one must appear for regex to match
	committedRe   *regexp.Regexp
	uncommittedRe *regexp.Regexp // nil means same as committedRe
}

func severityRank(sev string) int {
	switch strings.ToUpper(sev) {
	case "CRITICAL":
		return 3
	case "HIGH":
		return 2
	case "MEDIUM":
		return 1
	default:
		return 0
	}
}

func betterAlert(cur, cand *Alert) *Alert {
	if cand == nil {
		return cur
	}
	if cur == nil || severityRank(cand.Severity) > severityRank(cur.Severity) {
		return cand
	}
	return cur
}

// cmdPrefix matches start-of-command or shell separator followed by an optional absolute binary path.
const (
	cmdPrefix     = `(?:^|[\s;|&()\x60])(?:/[^\s;|&()\x60<>]*/)?`
	rmFlags       = `(?:\s+(?:-[a-zA-Z0-9]+|--[a-zA-Z0-9-]+(?:=[^\s;|&()\x60<>]+)?))*\s+(?:-[a-zA-Z]*[rf][a-zA-Z]*|--recursive\b|--force\b|--no-preserve-root\b)(?:\s+(?:-[a-zA-Z0-9]+|--[a-zA-Z0-9-]+(?:=[^\s;|&()\x60<>]+)?|--))*`
	rmArgChars    = `(?:[^;\r\n|&\x60()]|\((?:[^;\r\n|&\x60()]|\([^;\r\n|&\x60()]*\))*\))`
	rmPreArgs     = `(?:\s+` + rmArgChars + `+)?`
	rmArgsPrefix  = `(?:\s+` + rmArgChars + `+)?\s+`
	rmCritBefore  = `/+(?:etc(?:/+(?:\*|\.)?)?|\*|\.)?`
	pipeWrappers  = `(?:(?:(?:/[^\s;|&()\x60<>]*/)?(?:sudo|env|command|busybox|nohup|exec))\s+(?:-[a-zA-Z0-9]+\s+)*)*`
)

const (
	maxRedirScanDepth  = 32
	maxRedirQuoteDepth = 16
)

const (
	redirFailDouble uint8 = iota + 1
	redirFailBacktick
	redirFailANSIC
	redirFailCmdSubst
	redirFailParamUnquoted
	redirFailParamDouble
	redirFailBracket
	redirFailArithSubst
	redirFailArithFor
)

const (
	redirCtxCmdSubst uint8 = iota
	redirCtxSubshell
	redirCtxSubshellEmpty
	redirCtxCaseHeader
	redirCtxCaseHeaderWord
	redirCtxCasePattern
	redirCtxCaseBody
	redirCtxArith
	redirCtxArithSubst
	redirCtxArithParen
)

func isRedirArithCtx(c uint8) bool {
	return c == redirCtxArith || c == redirCtxArithSubst || c == redirCtxArithParen
}

func isNonArithRedirTargetStr(s string, q int, allowSlash bool) bool {
	if q >= len(s) {
		return false
	}
	switch s[q] {
	case '\'', '"', '\\':
		return true
	case '/':
		return allowSlash
	case '$':
		return q+1 < len(s) && (s[q+1] == '\'' || s[q+1] == '"')
	default:
		return false
	}
}

func isNonArithRedirTargetBytes(s []byte, q int, allowSlash bool) bool {
	if q >= len(s) {
		return false
	}
	switch s[q] {
	case '\'', '"', '\\':
		return true
	case '/':
		return allowSlash
	case '$':
		return q+1 < len(s) && (s[q+1] == '\'' || s[q+1] == '"')
	default:
		return false
	}
}

func isNonArithRedirAtStr(s string, p int) bool {
	if p >= len(s) {
		return false
	}
	switch s[p] {
	case '&':
		return p+1 < len(s) && s[p+1] == '>'
	case '|':
		return p+1 < len(s) && s[p+1] == '&'
	case '>':
		if p+1 < len(s) {
			if s[p+1] == '&' || s[p+1] == '|' {
				return true
			}
			q := p + 1
			if s[q] == '>' {
				q++
			}
			for q < len(s) && (s[q] == ' ' || s[q] == '\t') {
				q++
			}
			if isNonArithRedirTargetStr(s, q, true) {
				return true
			}
		}
		return false
	case '<':
		if p+1 < len(s) {
			if s[p+1] == '&' || s[p+1] == '>' {
				return true
			}
			if s[p+1] == '<' {
				if p+2 < len(s) && s[p+2] == '<' {
					return true
				}
				q := p + 2
				if q < len(s) && s[q] == '-' {
					q++
				}
				for q < len(s) && (s[q] == ' ' || s[q] == '\t') {
					q++
				}
				return isNonArithRedirTargetStr(s, q, false)
			}
			q := p + 1
			for q < len(s) && (s[q] == ' ' || s[q] == '\t') {
				q++
			}
			if isNonArithRedirTargetStr(s, q, true) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func isNonArithRedirAtBytes(s []byte, p int) bool {
	if p >= len(s) {
		return false
	}
	switch s[p] {
	case '&':
		return p+1 < len(s) && s[p+1] == '>'
	case '|':
		return p+1 < len(s) && s[p+1] == '&'
	case '>':
		if p+1 < len(s) {
			if s[p+1] == '&' || s[p+1] == '|' {
				return true
			}
			q := p + 1
			if s[q] == '>' {
				q++
			}
			for q < len(s) && (s[q] == ' ' || s[q] == '\t') {
				q++
			}
			if isNonArithRedirTargetBytes(s, q, true) {
				return true
			}
		}
		return false
	case '<':
		if p+1 < len(s) {
			if s[p+1] == '&' || s[p+1] == '>' {
				return true
			}
			if s[p+1] == '<' {
				if p+2 < len(s) && s[p+2] == '<' {
					return true
				}
				q := p + 2
				if q < len(s) && s[q] == '-' {
					q++
				}
				for q < len(s) && (s[q] == ' ' || s[q] == '\t') {
					q++
				}
				return isNonArithRedirTargetBytes(s, q, false)
			}
			q := p + 1
			for q < len(s) && (s[q] == ' ' || s[q] == '\t') {
				q++
			}
			if isNonArithRedirTargetBytes(s, q, true) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func isAssignArraySubscriptPrefixStr(s string, openBrack int) bool {
	if openBrack <= 0 || !isIdentChar(s[openBrack-1]) {
		return false
	}
	j := openBrack - 1
	for j > 0 && isIdentChar(s[j-1]) {
		j--
	}
	if !isIdentStart(s[j]) {
		return false
	}
	return j == 0 || isShellWordSep(s[j-1])
}

func isAssignArraySubscriptPrefixBytes(s []byte, openBrack int) bool {
	if openBrack <= 0 || !isIdentChar(s[openBrack-1]) {
		return false
	}
	j := openBrack - 1
	for j > 0 && isIdentChar(s[j-1]) {
		j--
	}
	if !isIdentStart(s[j]) {
		return false
	}
	return j == 0 || isShellWordSep(s[j-1])
}

func hasAssignAfterBracketStr(s string, afterClose int) bool {
	if afterClose >= len(s) {
		return false
	}
	if s[afterClose] == '=' {
		return true
	}
	return s[afterClose] == '+' && afterClose+1 < len(s) && s[afterClose+1] == '='
}

func hasAssignAfterBracketBytes(s []byte, afterClose int) bool {
	if afterClose >= len(s) {
		return false
	}
	if s[afterClose] == '=' {
		return true
	}
	return s[afterClose] == '+' && afterClose+1 < len(s) && s[afterClose+1] == '='
}

type redirScanner struct {
	s                   string
	budget              *int
	lastSingle          int
	lastDouble          int
	lastBacktick        int
	lastCloseParen      int
	lastCloseBrace      int
	lastCloseBrack      int
	singleNoCloseFrom   int
	ansicNoCloseFrom    int
	backtickNoCloseFrom int
	doubleNoCloseFrom   int
	failedDepth         map[uint64]int
}

func newRedirScannerWithBudget(s string, budget *int) redirScanner {
	if budget == nil {
		b := len(s)*32 + 4096
		budget = &b
	}
	noCloseInit := len(s) + 1
	return redirScanner{
		s:                   s,
		budget:              budget,
		lastSingle:          strings.LastIndexByte(s, '\''),
		lastDouble:          strings.LastIndexByte(s, '"'),
		lastBacktick:        strings.LastIndexByte(s, '`'),
		lastCloseParen:      strings.LastIndexByte(s, ')'),
		lastCloseBrace:      strings.LastIndexByte(s, '}'),
		lastCloseBrack:      strings.LastIndexByte(s, ']'),
		singleNoCloseFrom:   noCloseInit,
		ansicNoCloseFrom:    noCloseInit,
		backtickNoCloseFrom: noCloseInit,
		doubleNoCloseFrom:   noCloseInit,
	}
}

func newRedirScanner(s string) redirScanner {
	return newRedirScannerWithBudget(s, nil)
}

func (sc *redirScanner) failKey(kind uint8, pos int) uint64 {
	return (uint64(kind) << 32) | uint64(uint32(pos))
}

func (sc *redirScanner) checkFailed(kind uint8, pos int, depth int) (failed bool, depthLimited bool) {
	if sc.failedDepth == nil {
		return false, false
	}
	fd, ok := sc.failedDepth[sc.failKey(kind, pos)]
	if !ok || depth < fd {
		return false, false
	}
	return true, fd > 0
}

func (sc *redirScanner) markFailed(kind uint8, pos int, depth int) {
	if sc.failedDepth == nil {
		sc.failedDepth = make(map[uint64]int, 16)
	}
	if depth < 0 {
		depth = 0
	}
	key := sc.failKey(kind, pos)
	if existing, ok := sc.failedDepth[key]; !ok || depth < existing {
		sc.failedDepth[key] = depth
	}
}

func isRedirPrefixDelim(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\r', ';', '|', '&', '(', ')', '`':
		return true
	default:
		return false
	}
}

func isRedirCommentStartPrev(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\r', ';', '|', '&', '(', ')', '<', '>':
		return true
	default:
		return false
	}
}

func (sc *redirScanner) step(n int) bool {
	*sc.budget -= n
	return *sc.budget < 0
}

func (sc *redirScanner) budgetExceeded() bool {
	return *sc.budget < 0
}

func (sc *redirScanner) scanSingleQuoted(p int) (int, bool, bool) {
	if sc.budgetExceeded() {
		return 0, false, true
	}
	if p > sc.lastSingle || p >= sc.singleNoCloseFrom {
		return 0, false, false
	}
	start := p
	for p < len(sc.s) {
		if sc.step(1) {
			return 0, false, true
		}
		if sc.s[p] == '\'' {
			return p + 1, true, false
		}
		p++
	}
	if start < sc.singleNoCloseFrom {
		sc.singleNoCloseFrom = start
	}
	return 0, false, false
}

func (sc *redirScanner) scanANSICQuoted(p int) (int, bool, bool) {
	if sc.budgetExceeded() {
		return 0, false, true
	}
	if p > sc.lastSingle || p >= sc.ansicNoCloseFrom {
		return 0, false, false
	}
	if failed, _ := sc.checkFailed(redirFailANSIC, p, 0); failed {
		return 0, false, false
	}
	start := p
	for p < len(sc.s) {
		if sc.step(1) {
			return 0, false, true
		}
		if sc.s[p] == '\\' {
			if p+1 < len(sc.s) {
				p += 2
				continue
			}
			if start < sc.ansicNoCloseFrom {
				sc.ansicNoCloseFrom = start
			}
			sc.markFailed(redirFailANSIC, start, 0)
			return 0, false, false
		}
		if sc.s[p] == '\'' {
			return p + 1, true, false
		}
		p++
	}
	if start < sc.ansicNoCloseFrom {
		sc.ansicNoCloseFrom = start
	}
	sc.markFailed(redirFailANSIC, start, 0)
	return 0, false, false
}

func (sc *redirScanner) scanBacktick(p int) (int, bool, bool) {
	if sc.budgetExceeded() {
		return 0, false, true
	}
	if p > sc.lastBacktick || p >= sc.backtickNoCloseFrom {
		return 0, false, false
	}
	if failed, _ := sc.checkFailed(redirFailBacktick, p, 0); failed {
		return 0, false, false
	}
	start := p
	for p < len(sc.s) {
		if sc.step(1) {
			return 0, false, true
		}
		if sc.s[p] == '\\' {
			if p+1 < len(sc.s) {
				p += 2
				continue
			}
			if start < sc.backtickNoCloseFrom {
				sc.backtickNoCloseFrom = start
			}
			sc.markFailed(redirFailBacktick, start, 0)
			return 0, false, false
		}
		if sc.s[p] == '`' {
			return p + 1, true, false
		}
		p++
	}
	if start < sc.backtickNoCloseFrom {
		sc.backtickNoCloseFrom = start
	}
	sc.markFailed(redirFailBacktick, start, 0)
	return 0, false, false
}

func (sc *redirScanner) scanDoubleQuoted(p int, depth int) (int, bool, bool) {
	if depth > maxRedirScanDepth || sc.budgetExceeded() {
		return 0, false, true
	}
	if p > sc.lastDouble || p >= sc.doubleNoCloseFrom {
		return 0, false, false
	}
	if failed, depthLim := sc.checkFailed(redirFailDouble, p, depth); failed {
		return 0, false, depthLim
	}
	start := p
	safeNoCloseFrom := start
	for p < len(sc.s) {
		if sc.step(1) {
			return 0, false, true
		}
		switch sc.s[p] {
		case '\\':
			if p+1 < len(sc.s) {
				if sc.s[p+1] == '\r' && p+2 < len(sc.s) && sc.s[p+2] == '\n' {
					p += 3
				} else {
					p += 2
				}
			} else {
				if safeNoCloseFrom < sc.doubleNoCloseFrom {
					sc.doubleNoCloseFrom = safeNoCloseFrom
				}
				sc.markFailed(redirFailDouble, start, 0)
				return 0, false, false
			}
		case '"':
			return p + 1, true, false
		case '$':
			if p+1 < len(sc.s) {
				if sc.s[p+1] == '$' {
					p += 2
					continue
				}
				if sc.s[p+1] == '(' {
					if p+2 < len(sc.s) && sc.s[p+2] == '(' {
						next, ok, lim := sc.scanArithSubst(p+3, depth+1)
						if ok {
							p = next
							safeNoCloseFrom = next
							continue
						}
						if sc.budgetExceeded() || lim {
							if !sc.budgetExceeded() {
								sc.markFailed(redirFailDouble, start, depth)
							}
							return 0, false, lim
						}
					}
					next, ok, lim := sc.scanCmdSubst(p+2, depth+1)
					if !ok {
						if !sc.budgetExceeded() {
							failDepth := 0
							if lim {
								failDepth = depth
							}
							sc.markFailed(redirFailDouble, start, failDepth)
						}
						return 0, false, lim
					}
					p = next
					safeNoCloseFrom = next
					continue
				}
				if sc.s[p+1] == '[' {
					next, ok, lim := sc.scanBracketSubscript(p+2, depth+1)
					if !ok {
						if !sc.budgetExceeded() {
							failDepth := 0
							if lim {
								failDepth = depth
							}
							sc.markFailed(redirFailDouble, start, failDepth)
						}
						return 0, false, lim
					}
					p = next
					safeNoCloseFrom = next
					continue
				}
				if sc.s[p+1] == '{' {
					next, ok, lim := sc.scanParamExp(p+2, depth+1, true)
					if !ok {
						if !sc.budgetExceeded() {
							failDepth := 0
							if lim {
								failDepth = depth
							}
							sc.markFailed(redirFailDouble, start, failDepth)
						}
						return 0, false, lim
					}
					p = next
					safeNoCloseFrom = next
					continue
				}
			}
			p++
		case '`':
			next, ok, lim := sc.scanBacktick(p + 1)
			if !ok {
				if !sc.budgetExceeded() {
					failDepth := 0
					if lim {
						failDepth = depth
					}
					sc.markFailed(redirFailDouble, start, failDepth)
				}
				return 0, false, lim
			}
			p = next
			safeNoCloseFrom = next
		default:
			p++
		}
	}
	if safeNoCloseFrom < sc.doubleNoCloseFrom {
		sc.doubleNoCloseFrom = safeNoCloseFrom
	}
	sc.markFailed(redirFailDouble, start, 0)
	return 0, false, false
}

func (sc *redirScanner) scanArithExpr(p int, allowSemicolons bool, depth int) (int, bool, bool) {
	if depth > maxRedirScanDepth || sc.budgetExceeded() {
		return 0, false, true
	}
	if p >= sc.lastCloseParen {
		return 0, false, false
	}
	failKind := redirFailArithSubst
	if allowSemicolons {
		failKind = redirFailArithFor
	}
	if failed, depthLim := sc.checkFailed(failKind, p, depth); failed {
		return 0, false, depthLim
	}
	start := p
	fail := func(lim bool) (int, bool, bool) {
		if !sc.budgetExceeded() {
			failDepth := 0
			if lim {
				failDepth = depth
			}
			sc.markFailed(failKind, start, failDepth)
		}
		return 0, false, lim
	}
	parenDepth := 0
	prevWasOperand := false
	sawHorizWS := false
	for p < len(sc.s) {
		if sc.step(1) {
			return 0, false, true
		}
		switch sc.s[p] {
		case ' ', '\t', '\r':
			if prevWasOperand {
				sawHorizWS = true
			}
			p++
		case '\n':
			prevWasOperand = false
			sawHorizWS = false
			p++
		case '\\':
			if p+1 < len(sc.s) {
				if sc.s[p+1] == '\r' && p+2 < len(sc.s) && sc.s[p+2] == '\n' {
					p += 3
					continue
				}
				if sc.s[p+1] == '\n' {
					p += 2
					continue
				}
				if sc.s[p+1] == ';' || (prevWasOperand && sawHorizWS) {
					return fail(false)
				}
				prevWasOperand = true
				sawHorizWS = false
				p += 2
			} else {
				return fail(false)
			}
		case '#':
			if p == start || isRedirCommentStartPrev(sc.s[p-1]) {
				return fail(false)
			}
			if prevWasOperand && sawHorizWS {
				return fail(false)
			}
			prevWasOperand = true
			sawHorizWS = false
			p++
		case '\'':
			if prevWasOperand && sawHorizWS {
				return fail(false)
			}
			next, ok, lim := sc.scanSingleQuoted(p + 1)
			if !ok {
				return fail(lim)
			}
			prevWasOperand = true
			sawHorizWS = false
			p = next
		case '"':
			if prevWasOperand && sawHorizWS {
				return fail(false)
			}
			next, ok, lim := sc.scanDoubleQuoted(p+1, depth+1)
			if !ok {
				return fail(lim)
			}
			prevWasOperand = true
			sawHorizWS = false
			p = next
		case '`':
			if prevWasOperand && sawHorizWS {
				return fail(false)
			}
			next, ok, lim := sc.scanBacktick(p + 1)
			if !ok {
				return fail(lim)
			}
			prevWasOperand = true
			sawHorizWS = false
			p = next
		case ';':
			if !allowSemicolons || parenDepth != 0 {
				return fail(false)
			}
			prevWasOperand = false
			sawHorizWS = false
			p++
		case '|':
			if isNonArithRedirAtStr(sc.s, p) {
				return fail(false)
			}
			prevWasOperand = false
			sawHorizWS = false
			p++
		case '&', '<', '>':
			if isNonArithRedirAtStr(sc.s, p) {
				return fail(false)
			}
			prevWasOperand = false
			sawHorizWS = false
			if (sc.s[p] == '<' || sc.s[p] == '>') && p+1 < len(sc.s) && sc.s[p+1] == sc.s[p] {
				p += 2
			} else {
				p++
			}
		case '/':
			if p+1 < len(sc.s) && sc.s[p+1] == '/' {
				return fail(false)
			}
			prevWasOperand = false
			sawHorizWS = false
			p++
		case '+', '-', '*', '%', '=', '!', '^', '?', ':', ',', '~':
			prevWasOperand = false
			sawHorizWS = false
			p++
		case '[':
			if prevWasOperand && sawHorizWS {
				return fail(false)
			}
			prevWasOperand = false
			sawHorizWS = false
			p++
		case ']':
			prevWasOperand = true
			sawHorizWS = false
			p++
		case '$':
			if prevWasOperand && sawHorizWS {
				return fail(false)
			}
			if p+1 < len(sc.s) {
				switch sc.s[p+1] {
				case '$':
					prevWasOperand = true
					sawHorizWS = false
					p += 2
					continue
				case '\'':
					next, ok, lim := sc.scanANSICQuoted(p + 2)
					if !ok {
						return fail(lim)
					}
					prevWasOperand = true
					sawHorizWS = false
					p = next
					continue
				case '"':
					next, ok, lim := sc.scanDoubleQuoted(p+2, depth+1)
					if !ok {
						return fail(lim)
					}
					prevWasOperand = true
					sawHorizWS = false
					p = next
					continue
				case '(':
					if p+2 < len(sc.s) && sc.s[p+2] == '(' {
						next, ok, lim := sc.scanArithSubst(p+3, depth+1)
						if ok {
							prevWasOperand = true
							sawHorizWS = false
							p = next
							continue
						}
						if sc.budgetExceeded() || lim {
							return fail(lim)
						}
					}
					next, ok, lim := sc.scanCmdSubst(p+2, depth+1)
					if !ok {
						return fail(lim)
					}
					prevWasOperand = true
					sawHorizWS = false
					p = next
					continue
				case '[':
					next, ok, lim := sc.scanBracketSubscript(p+2, depth+1)
					if !ok {
						return fail(lim)
					}
					prevWasOperand = true
					sawHorizWS = false
					p = next
					continue
				case '{':
					next, ok, lim := sc.scanParamExp(p+2, depth+1, false)
					if !ok {
						return fail(lim)
					}
					prevWasOperand = true
					sawHorizWS = false
					p = next
					continue
				}
			}
			prevWasOperand = true
			sawHorizWS = false
			p++
		case '(':
			if prevWasOperand && sawHorizWS {
				return fail(false)
			}
			parenDepth++
			prevWasOperand = false
			sawHorizWS = false
			p++
		case ')':
			if parenDepth == 0 {
				if p+1 < len(sc.s) && sc.s[p+1] == ')' {
					return p + 2, true, false
				}
				return fail(false)
			}
			parenDepth--
			prevWasOperand = true
			sawHorizWS = false
			p++
		default:
			if prevWasOperand && sawHorizWS {
				return fail(false)
			}
			prevWasOperand = true
			sawHorizWS = false
			p++
		}
	}
	return fail(false)
}

func (sc *redirScanner) scanArithSubst(p int, depth int) (int, bool, bool) {
	return sc.scanArithExpr(p, false, depth)
}

func (sc *redirScanner) scanArithDoubleParen(openIdx int, allowSemicolons bool, depth int) (int, bool, bool) {
	if openIdx+1 >= len(sc.s) || sc.s[openIdx] != '(' || sc.s[openIdx+1] != '(' {
		return 0, false, false
	}
	return sc.scanArithExpr(openIdx+2, allowSemicolons, depth)
}

func isRedirCmdBodyCtx(c uint8) bool {
	return c == redirCtxCmdSubst || c == redirCtxSubshell || c == redirCtxSubshellEmpty || c == redirCtxCaseBody
}

func (sc *redirScanner) scanCmdSubst(p int, depth int) (int, bool, bool) {
	if depth > maxRedirScanDepth || sc.budgetExceeded() {
		return 0, false, true
	}
	if p > sc.lastCloseParen {
		return 0, false, false
	}
	if failed, depthLim := sc.checkFailed(redirFailCmdSubst, p, depth); failed {
		return 0, false, depthLim
	}
	type cmdEntry struct {
		ctx             uint8
		pos             int
		heredocBase     int
		outerAssignPos  bool
		outerDecl       bool
		outerAssignWord uint8
	}
	stack := make([]cmdEntry, 1, 8)
	stack[0] = cmdEntry{ctx: redirCtxCmdSubst, pos: p, heredocBase: 0}
	topCtx := func() uint8 { return stack[len(stack)-1].ctx }
	setTopCtx := func(c uint8) { stack[len(stack)-1].ctx = c }
	curCmdSubstHeredocBase := func() int {
		for k := len(stack) - 1; k >= 0; k-- {
			if stack[k].ctx == redirCtxCmdSubst && stack[k].heredocBase >= 0 {
				return stack[k].heredocBase
			}
		}
		return 0
	}
	markCaseHeaderWord := func() {
		if topCtx() == redirCtxCaseHeader {
			setTopCtx(redirCtxCaseHeaderWord)
		}
	}
	markNonEmptySubshell := func() {
		if topCtx() == redirCtxSubshellEmpty {
			setTopCtx(redirCtxSubshell)
		}
	}
	failAll := func(lim bool) (int, bool, bool) {
		if !sc.budgetExceeded() {
			failDepth := 0
			if lim {
				failDepth = depth
			}
			for _, e := range stack {
				if e.ctx == redirCtxCmdSubst && e.pos >= 0 {
					sc.markFailed(redirFailCmdSubst, e.pos, failDepth)
				}
			}
		}
		return 0, false, lim
	}

	atCmdStart := true
	prevWasSep := true
	prefixMode := prefixNone
	inAssignPos := true
	inDeclBuiltin := false
	wordState := assignWordIdle
	var pendingHeredocs []heredocSpec
	resetAssignCmdStart := func() {
		inAssignPos = true
		inDeclBuiltin = false
		wordState = assignWordIdle
	}
	markNonAssignToken := func() {
		if wordState != assignWordAssign {
			wordState = assignWordOther
		}
	}
	for p < len(sc.s) {
		if sc.step(1) {
			return 0, false, true
		}
		top := topCtx()
		b := sc.s[p]
		switch b {
		case ' ', '\t', '\r':
			switch prefixMode {
			case prefixFunctionWord:
				prefixMode = prefixNone
				atCmdStart = true
				resetAssignCmdStart()
			case prefixCoprocName:
				prefixMode = prefixCoprocAfterName
				atCmdStart = false
				inAssignPos = false
				inDeclBuiltin = false
				wordState = assignWordIdle
			default:
				if wordState == assignWordIdent || wordState == assignWordOther {
					if !inDeclBuiltin {
						inAssignPos = false
					}
				}
				wordState = assignWordIdle
			}
			prevWasSep = true
			p++
			continue
		case '\n':
			if top != redirCtxCasePattern && !isRedirArithCtx(top) {
				atCmdStart = true
				resetAssignCmdStart()
			} else {
				inAssignPos = false
				inDeclBuiltin = false
				wordState = assignWordIdle
			}
			prefixMode = prefixNone
			prevWasSep = true
			p++
			if !isRedirArithCtx(top) {
				hdBase := curCmdSubstHeredocBase()
				if len(pendingHeredocs) > hdBase {
					for i := hdBase; i < len(pendingHeredocs) && p < len(sc.s); i++ {
						if sc.budgetExceeded() {
							return 0, false, true
						}
						if _, endPos, found := findHeredocClose(sc, p, pendingHeredocs[i]); found {
							p = endPos
						}
					}
					pendingHeredocs = pendingHeredocs[:hdBase]
				}
			}
			continue
		case '\\':
			if p+1 < len(sc.s) {
				if sc.s[p+1] == '\n' {
					p += 2
					continue
				}
				if sc.s[p+1] == '\r' && p+2 < len(sc.s) && sc.s[p+2] == '\n' {
					p += 3
					continue
				}
				markCaseHeaderWord()
				markNonEmptySubshell()
				atCmdStart = false
				prefixMode = prefixNone
				markNonAssignToken()
				prevWasSep = false
				p += 2
			} else {
				p++
			}
			continue
		case '\'':
			markCaseHeaderWord()
			markNonEmptySubshell()
			next, ok, lim := sc.scanSingleQuoted(p + 1)
			if !ok {
				return failAll(lim)
			}
			atCmdStart = false
			prefixMode = prefixNone
			markNonAssignToken()
			prevWasSep = false
			p = next
			continue
		case '"':
			markCaseHeaderWord()
			markNonEmptySubshell()
			next, ok, lim := sc.scanDoubleQuoted(p+1, depth+1)
			if !ok {
				return failAll(lim)
			}
			atCmdStart = false
			prefixMode = prefixNone
			markNonAssignToken()
			prevWasSep = false
			p = next
			continue
		case '`':
			markCaseHeaderWord()
			markNonEmptySubshell()
			next, ok, lim := sc.scanBacktick(p + 1)
			if !ok {
				return failAll(lim)
			}
			atCmdStart = false
			prefixMode = prefixNone
			markNonAssignToken()
			prevWasSep = false
			p = next
			continue
		case '<', '>':
			markCaseHeaderWord()
			markNonEmptySubshell()
			prefixMode = prefixNone
			if !isRedirArithCtx(top) && p+1 < len(sc.s) && sc.s[p+1] == '(' {
				savedAssignPos := inAssignPos
				savedDecl := inDeclBuiltin
				savedWord := wordState
				if savedWord != assignWordAssign {
					savedWord = assignWordOther
				}
				stack = append(stack, cmdEntry{
					ctx:             redirCtxCmdSubst,
					pos:             p + 2,
					heredocBase:     len(pendingHeredocs),
					outerAssignPos:  savedAssignPos,
					outerDecl:       savedDecl,
					outerAssignWord: savedWord,
				})
				atCmdStart = true
				resetAssignCmdStart()
				prevWasSep = true
				p += 2
				continue
			}
			if b == '<' && p+1 < len(sc.s) && sc.s[p+1] == '<' && top != redirCtxCasePattern && !isRedirArithCtx(top) {
				if p+2 < len(sc.s) && sc.s[p+2] == '<' {
					// Here-string `<<<`: consume all 3 `<` so trailing `<<` is not misread as a heredoc.
					atCmdStart = false
					markNonAssignToken()
					prevWasSep = true
					p += 3
					continue
				}
				stripTabs := false
				opLen := 2
				if p+2 < len(sc.s) && sc.s[p+2] == '-' {
					stripTabs = true
					opLen = 3
				}
				w := p + opLen
				for w < len(sc.s) {
					if sc.s[w] == ' ' || sc.s[w] == '\t' {
						w++
						if sc.step(1) {
							return 0, false, true
						}
						continue
					}
					if sc.s[w] == '\\' {
						if w+1 < len(sc.s) && sc.s[w+1] == '\n' {
							w += 2
							if sc.step(2) {
								return 0, false, true
							}
							continue
						}
						if w+2 < len(sc.s) && sc.s[w+1] == '\r' && sc.s[w+2] == '\n' {
							w += 3
							if sc.step(3) {
								return 0, false, true
							}
							continue
						}
					}
					break
				}
				if w < len(sc.s) {
					if wordEnd, ok := sc.scanShellWord(w, depth+1); ok {
						if len(pendingHeredocs) < maxPendingHeredocs {
							pendingHeredocs = append(pendingHeredocs, heredocSpec{
								delim:     unquoteHeredocDelim(sc.s[w:wordEnd]),
								stripTabs: stripTabs,
							})
						}
						atCmdStart = false
						markNonAssignToken()
						prevWasSep = false
						p = wordEnd
						continue
					}
					if sc.budgetExceeded() {
						return 0, false, true
					}
				}
				atCmdStart = false
				markNonAssignToken()
				prevWasSep = true
				p += opLen
				continue
			}
			atCmdStart = false
			markNonAssignToken()
			prevWasSep = true
			p++
			continue
		case '$':
			markCaseHeaderWord()
			markNonEmptySubshell()
			prefixMode = prefixNone
			if p+1 < len(sc.s) && sc.s[p+1] == '$' {
				atCmdStart = false
				markNonAssignToken()
				prevWasSep = false
				p += 2
				continue
			}
			if p+2 < len(sc.s) && sc.s[p+1] == '(' && sc.s[p+2] == '(' {
				next, ok, lim := sc.scanArithSubst(p+3, depth+1)
				if ok {
					atCmdStart = false
					markNonAssignToken()
					prevWasSep = false
					p = next
					continue
				}
				if sc.budgetExceeded() || lim {
					return failAll(lim)
				}
			}
			if p+1 < len(sc.s) {
				switch sc.s[p+1] {
				case '\'':
					next, ok, lim := sc.scanANSICQuoted(p + 2)
					if !ok {
						return failAll(lim)
					}
					atCmdStart = false
					markNonAssignToken()
					prevWasSep = false
					p = next
					continue
				case '"':
					next, ok, lim := sc.scanDoubleQuoted(p+2, depth+1)
					if !ok {
						return failAll(lim)
					}
					atCmdStart = false
					markNonAssignToken()
					prevWasSep = false
					p = next
					continue
				case '(':
					savedAssignPos := inAssignPos
					savedDecl := inDeclBuiltin
					savedWord := wordState
					if savedWord != assignWordAssign {
						savedWord = assignWordOther
					}
					stack = append(stack, cmdEntry{
						ctx:             redirCtxCmdSubst,
						pos:             p + 2,
						heredocBase:     len(pendingHeredocs),
						outerAssignPos:  savedAssignPos,
						outerDecl:       savedDecl,
						outerAssignWord: savedWord,
					})
					atCmdStart = true
					resetAssignCmdStart()
					prevWasSep = true
					p += 2
					continue
				case '[':
					next, ok, lim := sc.scanBracketSubscript(p+2, depth+1)
					if ok {
						atCmdStart = false
						markNonAssignToken()
						prevWasSep = false
						p = next
						continue
					}
					if sc.budgetExceeded() || lim {
						return failAll(lim)
					}
				case '{':
					next, ok, lim := sc.scanParamExp(p+2, depth+1, false)
					if !ok {
						return failAll(lim)
					}
					atCmdStart = false
					markNonAssignToken()
					prevWasSep = false
					p = next
					continue
				}
			}
			atCmdStart = false
			markNonAssignToken()
			prevWasSep = false
			p++
			continue
		case '[':
			if isRedirCmdBodyCtx(top) && inAssignPos && wordState == assignWordIdent && !prevWasSep && isAssignArraySubscriptPrefixStr(sc.s, p) {
				next, ok, lim := sc.scanBracketSubscriptEx(p+1, depth+1, true)
				if ok && hasAssignAfterBracketStr(sc.s, next) {
					markNonEmptySubshell()
					atCmdStart = false
					prefixMode = prefixNone
					wordState = assignWordAssign
					prevWasSep = false
					p = next
					continue
				}
				if sc.budgetExceeded() || lim {
					return failAll(lim)
				}
			}
		case '#':
			prefixMode = prefixNone
			if !isRedirArithCtx(top) && prevWasSep {
				for p < len(sc.s) && sc.s[p] != '\n' {
					p++
					if sc.step(1) {
						return 0, false, true
					}
				}
				continue
			}
			markCaseHeaderWord()
			markNonEmptySubshell()
			atCmdStart = false
			markNonAssignToken()
			prevWasSep = false
			p++
			continue
		case ';':
			prefixMode = prefixNone
			if top == redirCtxCaseBody {
				if p+2 < len(sc.s) && sc.s[p+1] == ';' && sc.s[p+2] == '&' {
					setTopCtx(redirCtxCasePattern)
					atCmdStart = true
					inAssignPos = false
					inDeclBuiltin = false
					wordState = assignWordIdle
					prevWasSep = true
					p += 3
					continue
				}
				if p+1 < len(sc.s) && (sc.s[p+1] == ';' || sc.s[p+1] == '&') {
					setTopCtx(redirCtxCasePattern)
					atCmdStart = true
					inAssignPos = false
					inDeclBuiltin = false
					wordState = assignWordIdle
					prevWasSep = true
					p += 2
					continue
				}
			}
			atCmdStart = true
			resetAssignCmdStart()
			prevWasSep = true
			p++
			continue
		case '|', '&':
			prefixMode = prefixNone
			if top == redirCtxCasePattern {
				atCmdStart = false
				inAssignPos = false
				inDeclBuiltin = false
				wordState = assignWordIdle
			} else {
				atCmdStart = true
				resetAssignCmdStart()
			}
			prevWasSep = true
			p++
			continue
		case '(':
			wasPrefixFor := (prefixMode == prefixFor)
			prefixMode = prefixNone
			if isRedirArithCtx(top) {
				stack = append(stack, cmdEntry{ctx: redirCtxArithParen, pos: -1, heredocBase: -1})
				atCmdStart = false
				inAssignPos = false
				inDeclBuiltin = false
				wordState = assignWordIdle
				prevWasSep = true
				p++
				continue
			}
			if top != redirCtxCasePattern && p+1 < len(sc.s) && sc.s[p+1] == '(' {
				isFor := wasPrefixFor || precededByForKeywordStr(sc.s, p)
				if atCmdStart || isFor {
					endIdx, ok, lim := sc.scanArithDoubleParen(p, isFor, depth+1)
					if ok {
						markNonEmptySubshell()
						atCmdStart = false
						inAssignPos = false
						inDeclBuiltin = false
						wordState = assignWordIdle
						prevWasSep = true
						p = endIdx
						continue
					}
					if sc.budgetExceeded() || lim {
						return failAll(lim)
					}
				}
			}
			if top == redirCtxCasePattern {
				if atCmdStart {
					atCmdStart = false
					inAssignPos = false
					inDeclBuiltin = false
					wordState = assignWordIdle
					prevWasSep = true
					p++
					continue
				}
				stack = append(stack, cmdEntry{ctx: redirCtxSubshell, pos: -1, heredocBase: -1})
				atCmdStart = true
				resetAssignCmdStart()
				prevWasSep = true
				p++
				continue
			}
			if isRedirCmdBodyCtx(top) {
				markNonEmptySubshell()
				stack = append(stack, cmdEntry{ctx: redirCtxSubshellEmpty, pos: -1, heredocBase: -1})
			} else {
				stack = append(stack, cmdEntry{ctx: redirCtxSubshell, pos: -1, heredocBase: -1})
			}
			atCmdStart = true
			resetAssignCmdStart()
			prevWasSep = true
			p++
			continue
		case ')':
			prefixMode = prefixNone
			if top == redirCtxArithParen {
				stack = stack[:len(stack)-1]
				atCmdStart = false
				inAssignPos = false
				inDeclBuiltin = false
				wordState = assignWordIdle
				prevWasSep = true
				p++
				continue
			}
			if top == redirCtxArith || top == redirCtxArithSubst {
				if p+1 < len(sc.s) && sc.s[p+1] == ')' {
					wasSubst := (top == redirCtxArithSubst)
					stack = stack[:len(stack)-1]
					atCmdStart = false
					inAssignPos = false
					inDeclBuiltin = false
					wordState = assignWordIdle
					prevWasSep = !wasSubst
					p += 2
					continue
				}
				if top == redirCtxArithSubst {
					setTopCtx(redirCtxCmdSubst)
				} else {
					setTopCtx(redirCtxSubshell)
				}
				atCmdStart = false
				inAssignPos = false
				inDeclBuiltin = false
				wordState = assignWordIdle
				prevWasSep = true
				p++
				continue
			}
			if top == redirCtxCasePattern {
				setTopCtx(redirCtxCaseBody)
				atCmdStart = true
				resetAssignCmdStart()
				prevWasSep = true
				p++
				continue
			}
			if top == redirCtxSubshellEmpty {
				stack = stack[:len(stack)-1]
				atCmdStart = true
				resetAssignCmdStart()
				prevWasSep = true
				p++
				continue
			}
			if top == redirCtxSubshell {
				stack = stack[:len(stack)-1]
				atCmdStart = false
				inAssignPos = false
				inDeclBuiltin = false
				wordState = assignWordIdle
				prevWasSep = true
				p++
				continue
			}
			if top == redirCtxCmdSubst {
				popped := stack[len(stack)-1]
				base := popped.heredocBase
				stack = stack[:len(stack)-1]
				if base >= 0 && base < len(pendingHeredocs) {
					pendingHeredocs = pendingHeredocs[:base]
				}
				p++
				if len(stack) == 0 {
					return p, true, false
				}
				atCmdStart = false
				inAssignPos = popped.outerAssignPos
				inDeclBuiltin = popped.outerDecl
				wordState = popped.outerAssignWord
				prevWasSep = false
				continue
			}
			atCmdStart = false
			inAssignPos = false
			inDeclBuiltin = false
			wordState = assignWordIdle
			prevWasSep = true
			p++
			continue
		}

		if prevWasSep {
			if top == redirCtxCaseHeaderWord && matchReservedWordStrAt(sc.s, p, "in", false) {
				setTopCtx(redirCtxCasePattern)
				atCmdStart = true
				prefixMode = prefixNone
				inAssignPos = false
				inDeclBuiltin = false
				wordState = assignWordIdle
				prevWasSep = false
				p += 2
				continue
			}
			if isRedirCmdBodyCtx(top) && prefixMode == prefixTime {
				if matchReservedWordStrAt(sc.s, p, "-p", true) {
					markNonEmptySubshell()
					atCmdStart = true
					prefixMode = prefixTime
					resetAssignCmdStart()
					prevWasSep = false
					p += 2
					continue
				}
				if matchReservedWordStrAt(sc.s, p, "--", true) {
					markNonEmptySubshell()
					atCmdStart = true
					prefixMode = prefixNone
					resetAssignCmdStart()
					prevWasSep = false
					p += 2
					continue
				}
				prefixMode = prefixNone
			}
			if isRedirCmdBodyCtx(top) && prefixMode == prefixCoprocAfterName {
				if matchReservedWordStrAt(sc.s, p, "case", true) {
					markNonEmptySubshell()
					stack = append(stack, cmdEntry{ctx: redirCtxCaseHeader, pos: -1})
					atCmdStart = false
					prefixMode = prefixNone
					inAssignPos = false
					inDeclBuiltin = false
					wordState = assignWordIdle
					prevWasSep = false
					p += 4
					continue
				}
				if matchReservedWordStrAt(sc.s, p, "for", true) {
					markNonEmptySubshell()
					atCmdStart = false
					prefixMode = prefixFor
					inAssignPos = false
					inDeclBuiltin = false
					wordState = assignWordIdle
					prevWasSep = false
					p += 3
					continue
				}
				if kwLen := matchCmdIntroducerStr(sc.s, p); kwLen > 0 {
					markNonEmptySubshell()
					atCmdStart = true
					prefixMode = prefixNone
					resetAssignCmdStart()
					prevWasSep = false
					p += kwLen
					continue
				}
				prefixMode = prefixNone
			}
			if atCmdStart {
				if (top == redirCtxCasePattern || top == redirCtxCaseBody) && matchReservedWordStrAt(sc.s, p, "esac", false) {
					stack = stack[:len(stack)-1]
					atCmdStart = false
					prefixMode = prefixNone
					inAssignPos = false
					inDeclBuiltin = false
					wordState = assignWordIdle
					prevWasSep = false
					p += 4
					continue
				}
				if isRedirCmdBodyCtx(top) {
					if matchReservedWordStrAt(sc.s, p, "case", true) {
						markNonEmptySubshell()
						stack = append(stack, cmdEntry{ctx: redirCtxCaseHeader, pos: -1})
						atCmdStart = false
						prefixMode = prefixNone
						inAssignPos = false
						inDeclBuiltin = false
						wordState = assignWordIdle
						prevWasSep = false
						p += 4
						continue
					}
					if matchReservedWordStrAt(sc.s, p, "for", true) {
						markNonEmptySubshell()
						atCmdStart = false
						prefixMode = prefixFor
						inAssignPos = false
						inDeclBuiltin = false
						wordState = assignWordIdle
						prevWasSep = false
						p += 3
						continue
					}
					if matchReservedWordStrAt(sc.s, p, "function", true) {
						markNonEmptySubshell()
						atCmdStart = false
						prefixMode = prefixFunctionName
						inAssignPos = false
						inDeclBuiltin = false
						wordState = assignWordIdle
						prevWasSep = false
						p += 8
						continue
					}
					if matchReservedWordStrAt(sc.s, p, "time", true) {
						markNonEmptySubshell()
						atCmdStart = true
						prefixMode = prefixTime
						resetAssignCmdStart()
						prevWasSep = false
						p += 4
						continue
					}
					if matchReservedWordStrAt(sc.s, p, "coproc", true) {
						markNonEmptySubshell()
						atCmdStart = true
						prefixMode = prefixCoprocStart
						resetAssignCmdStart()
						prevWasSep = false
						p += 6
						continue
					}
					if kwLen := matchCmdIntroducerStr(sc.s, p); kwLen > 0 {
						markNonEmptySubshell()
						atCmdStart = true
						prefixMode = prefixNone
						resetAssignCmdStart()
						prevWasSep = false
						p += kwLen
						continue
					}
				}
			}
			if isRedirCmdBodyCtx(top) && inAssignPos && !inDeclBuiltin && wordState == assignWordIdle {
				if kwLen := matchDeclBuiltinStr(sc.s, p); kwLen > 0 {
					markNonEmptySubshell()
					atCmdStart = false
					prefixMode = prefixNone
					inAssignPos = true
					inDeclBuiltin = true
					wordState = assignWordIdle
					prevWasSep = false
					p += kwLen
					continue
				}
			}
		}

		markCaseHeaderWord()
		markNonEmptySubshell()
		if top == redirCtxCasePattern {
			prefixMode = prefixNone
			atCmdStart = false
			inAssignPos = false
			inDeclBuiltin = false
			wordState = assignWordIdle
		} else {
			switch prefixMode {
			case prefixFunctionName:
				if !isShellWordSep(b) {
					prefixMode = prefixFunctionWord
				} else {
					prefixMode = prefixNone
				}
				atCmdStart = false
			case prefixFunctionWord:
				if isShellWordSep(b) {
					prefixMode = prefixNone
				}
				atCmdStart = false
			case prefixCoprocStart:
				if isIdentStart(b) {
					prefixMode = prefixCoprocName
				} else {
					prefixMode = prefixNone
				}
				atCmdStart = false
			case prefixCoprocName:
				if !isIdentChar(b) {
					prefixMode = prefixNone
				}
				atCmdStart = false
			default:
				prefixMode = prefixNone
				atCmdStart = false
			}
			if inAssignPos {
				switch wordState {
				case assignWordIdle:
					if isIdentStart(b) {
						wordState = assignWordIdent
					} else {
						wordState = assignWordOther
					}
				case assignWordIdent:
					if isIdentChar(b) {
						// stay assignWordIdent
					} else if b == '=' || (b == '+' && p+1 < len(sc.s) && sc.s[p+1] == '=') {
						wordState = assignWordAssign
					} else {
						wordState = assignWordOther
					}
				}
			}
		}
		prevWasSep = false
		p++
	}
	return failAll(false)
}

func (sc *redirScanner) scanParamExp(p int, depth int, inDouble bool) (int, bool, bool) {
	if depth > maxRedirScanDepth || sc.budgetExceeded() {
		return 0, false, true
	}
	failKind := redirFailParamUnquoted
	if inDouble {
		failKind = redirFailParamDouble
	}
	if p > sc.lastCloseBrace {
		return 0, false, false
	}
	if failed, depthLim := sc.checkFailed(failKind, p, depth); failed {
		return 0, false, depthLim
	}
	openPos := make([]int, 1, 4)
	openPos[0] = p
	failAll := func(lim bool) (int, bool, bool) {
		if !sc.budgetExceeded() {
			failDepth := 0
			if lim {
				failDepth = depth
			}
			for _, pos := range openPos {
				sc.markFailed(failKind, pos, failDepth)
			}
		}
		return 0, false, lim
	}
	for p < len(sc.s) {
		if sc.step(1) {
			return 0, false, true
		}
		switch sc.s[p] {
		case '\\':
			if p+1 < len(sc.s) {
				p += 2
			} else {
				p++
			}
		case '\'':
			if inDouble {
				p++
				continue
			}
			next, ok, lim := sc.scanSingleQuoted(p + 1)
			if !ok {
				return failAll(lim)
			}
			p = next
		case '"':
			next, ok, lim := sc.scanDoubleQuoted(p+1, depth+1)
			if !ok {
				return failAll(lim)
			}
			p = next
		case '`':
			next, ok, lim := sc.scanBacktick(p + 1)
			if !ok {
				return failAll(lim)
			}
			p = next
		case '$':
			if p+1 < len(sc.s) {
				switch sc.s[p+1] {
				case '$':
					p += 2
					continue
				case '\'':
					if !inDouble {
						next, ok, lim := sc.scanANSICQuoted(p + 2)
						if !ok {
							return failAll(lim)
						}
						p = next
						continue
					}
				case '"':
					if !inDouble {
						next, ok, lim := sc.scanDoubleQuoted(p+2, depth+1)
						if !ok {
							return failAll(lim)
						}
						p = next
						continue
					}
				case '(':
					if p+2 < len(sc.s) && sc.s[p+2] == '(' {
						next, ok, lim := sc.scanArithSubst(p+3, depth+1)
						if ok {
							p = next
							continue
						}
						if sc.budgetExceeded() || lim {
							return failAll(lim)
						}
					}
					next, ok, lim := sc.scanCmdSubst(p+2, depth+1)
					if !ok {
						return failAll(lim)
					}
					p = next
					continue
				case '[':
					next, ok, lim := sc.scanBracketSubscript(p+2, depth+1)
					if !ok {
						return failAll(lim)
					}
					p = next
					continue
				case '{':
					openPos = append(openPos, p+2)
					p += 2
					continue
				}
			}
			p++
		case '}':
			openPos = openPos[:len(openPos)-1]
			p++
			if len(openPos) == 0 {
				return p, true, false
			}
		default:
			p++
		}
	}
	return failAll(false)
}

func (sc *redirScanner) scanBracketSubscript(p int, depth int) (int, bool, bool) {
	return sc.scanBracketSubscriptEx(p, depth, false)
}

func (sc *redirScanner) scanBracketSubscriptEx(p int, depth int, rejectNonArith bool) (int, bool, bool) {
	if depth > maxRedirScanDepth || sc.budgetExceeded() {
		return 0, false, true
	}
	if p > sc.lastCloseBrack {
		return 0, false, false
	}
	if !rejectNonArith {
		if failed, depthLim := sc.checkFailed(redirFailBracket, p, depth); failed {
			return 0, false, depthLim
		}
	}
	start := p
	openPos := make([]int, 1, 4)
	openPos[0] = p
	failAll := func(lim bool) (int, bool, bool) {
		if !rejectNonArith && !sc.budgetExceeded() {
			failDepth := 0
			if lim {
				failDepth = depth
			}
			for _, pos := range openPos {
				sc.markFailed(redirFailBracket, pos, failDepth)
			}
		}
		return 0, false, lim
	}
	prevWasOperand := false
	sawHorizWS := false
	for p < len(sc.s) {
		if sc.step(1) {
			return 0, false, true
		}
		switch sc.s[p] {
		case ' ', '\t', '\r':
			if prevWasOperand {
				sawHorizWS = true
			}
			p++
		case '\n':
			if rejectNonArith {
				return 0, false, false
			}
			prevWasOperand = false
			sawHorizWS = false
			p++
		case '\\':
			if p+1 < len(sc.s) {
				if sc.s[p+1] == '\r' && p+2 < len(sc.s) && sc.s[p+2] == '\n' {
					p += 3
					continue
				}
				if sc.s[p+1] == '\n' {
					p += 2
					continue
				}
				if rejectNonArith && (sc.s[p+1] == ';' || (prevWasOperand && sawHorizWS)) {
					return 0, false, false
				}
				prevWasOperand = true
				sawHorizWS = false
				p += 2
			} else {
				p++
			}
		case '#':
			if rejectNonArith && (p == start || isRedirCommentStartPrev(sc.s[p-1])) {
				return 0, false, false
			}
			if rejectNonArith && prevWasOperand && sawHorizWS {
				return 0, false, false
			}
			prevWasOperand = true
			sawHorizWS = false
			p++
		case '\'':
			if rejectNonArith && prevWasOperand && sawHorizWS {
				return 0, false, false
			}
			next, ok, lim := sc.scanSingleQuoted(p + 1)
			if !ok {
				return failAll(lim)
			}
			prevWasOperand = true
			sawHorizWS = false
			p = next
		case '"':
			if rejectNonArith && prevWasOperand && sawHorizWS {
				return 0, false, false
			}
			next, ok, lim := sc.scanDoubleQuoted(p+1, depth+1)
			if !ok {
				return failAll(lim)
			}
			prevWasOperand = true
			sawHorizWS = false
			p = next
		case '`':
			if rejectNonArith && prevWasOperand && sawHorizWS {
				return 0, false, false
			}
			next, ok, lim := sc.scanBacktick(p + 1)
			if !ok {
				return failAll(lim)
			}
			prevWasOperand = true
			sawHorizWS = false
			p = next
		case ';':
			if rejectNonArith {
				return 0, false, false
			}
			prevWasOperand = false
			sawHorizWS = false
			p++
		case '|':
			if rejectNonArith && isNonArithRedirAtStr(sc.s, p) {
				return 0, false, false
			}
			prevWasOperand = false
			sawHorizWS = false
			p++
		case '&', '<', '>':
			if rejectNonArith && isNonArithRedirAtStr(sc.s, p) {
				return 0, false, false
			}
			prevWasOperand = false
			sawHorizWS = false
			if (sc.s[p] == '<' || sc.s[p] == '>') && p+1 < len(sc.s) && sc.s[p+1] == sc.s[p] {
				p += 2
			} else {
				p++
			}
		case '/':
			if rejectNonArith && p+1 < len(sc.s) && sc.s[p+1] == '/' {
				return 0, false, false
			}
			prevWasOperand = false
			sawHorizWS = false
			p++
		case '+', '-', '*', '%', '=', '!', '^', '?', ':', ',', '~':
			prevWasOperand = false
			sawHorizWS = false
			p++
		case '(':
			if rejectNonArith && prevWasOperand && sawHorizWS {
				return 0, false, false
			}
			prevWasOperand = false
			sawHorizWS = false
			p++
		case ')':
			prevWasOperand = true
			sawHorizWS = false
			p++
		case '$':
			if rejectNonArith && prevWasOperand && sawHorizWS {
				return 0, false, false
			}
			if p+1 < len(sc.s) {
				switch sc.s[p+1] {
				case '$':
					prevWasOperand = true
					sawHorizWS = false
					p += 2
					continue
				case '\'':
					next, ok, lim := sc.scanANSICQuoted(p + 2)
					if !ok {
						return failAll(lim)
					}
					prevWasOperand = true
					sawHorizWS = false
					p = next
					continue
				case '"':
					next, ok, lim := sc.scanDoubleQuoted(p+2, depth+1)
					if !ok {
						return failAll(lim)
					}
					prevWasOperand = true
					sawHorizWS = false
					p = next
					continue
				case '(':
					if p+2 < len(sc.s) && sc.s[p+2] == '(' {
						next, ok, lim := sc.scanArithSubst(p+3, depth+1)
						if ok {
							prevWasOperand = true
							sawHorizWS = false
							p = next
							continue
						}
						if sc.budgetExceeded() || lim {
							return failAll(lim)
						}
					}
					next, ok, lim := sc.scanCmdSubst(p+2, depth+1)
					if !ok {
						return failAll(lim)
					}
					prevWasOperand = true
					sawHorizWS = false
					p = next
					continue
				case '[':
					openPos = append(openPos, p+2)
					prevWasOperand = false
					sawHorizWS = false
					p += 2
					continue
				case '{':
					next, ok, lim := sc.scanParamExp(p+2, depth+1, false)
					if !ok {
						return failAll(lim)
					}
					prevWasOperand = true
					sawHorizWS = false
					p = next
					continue
				}
			}
			prevWasOperand = true
			sawHorizWS = false
			p++
		case '[':
			if rejectNonArith && prevWasOperand && sawHorizWS {
				return 0, false, false
			}
			openPos = append(openPos, p+1)
			prevWasOperand = false
			sawHorizWS = false
			p++
		case ']':
			openPos = openPos[:len(openPos)-1]
			prevWasOperand = true
			sawHorizWS = false
			p++
			if len(openPos) == 0 {
				return p, true, false
			}
		default:
			if rejectNonArith && prevWasOperand && sawHorizWS {
				return 0, false, false
			}
			prevWasOperand = true
			sawHorizWS = false
			p++
		}
	}
	return failAll(false)
}

func (sc *redirScanner) scanShellWord(start int, depth int) (int, bool) {
	p := start
	for p < len(sc.s) {
		if sc.budgetExceeded() {
			return 0, false
		}
		switch sc.s[p] {
		case ' ', '\t', '\n', '\r', ';', '|', '&', '(', ')', '<', '>':
			return p, p > start
		case '\\':
			if p+1 < len(sc.s) {
				if sc.s[p+1] == '\r' && p+2 < len(sc.s) && sc.s[p+2] == '\n' {
					p += 3
					sc.step(3)
					continue
				}
				p += 2
				sc.step(2)
			} else {
				p++
				sc.step(1)
			}
		case '\'':
			next, ok, _ := sc.scanSingleQuoted(p + 1)
			if !ok {
				return 0, false
			}
			p = next
		case '"':
			next, ok, _ := sc.scanDoubleQuoted(p+1, depth+1)
			if !ok {
				return 0, false
			}
			p = next
		case '`':
			next, ok, _ := sc.scanBacktick(p + 1)
			if !ok {
				return p, p > start
			}
			p = next
		case '$':
			if p+1 < len(sc.s) {
				switch sc.s[p+1] {
				case '$':
					p += 2
					sc.step(2)
					continue
				case '\'':
					next, ok, _ := sc.scanANSICQuoted(p + 2)
					if !ok {
						return 0, false
					}
					p = next
					continue
				case '"':
					next, ok, _ := sc.scanDoubleQuoted(p+2, depth+1)
					if !ok {
						return 0, false
					}
					p = next
					continue
				case '(':
					if p+2 < len(sc.s) && sc.s[p+2] == '(' {
						next, ok, lim := sc.scanArithSubst(p+3, depth+1)
						if ok {
							p = next
							continue
						}
						if sc.budgetExceeded() || lim {
							return 0, false
						}
					}
					next, ok, _ := sc.scanCmdSubst(p+2, depth+1)
					if !ok {
						return 0, false
					}
					p = next
					continue
				case '[':
					next, ok, _ := sc.scanBracketSubscript(p+2, depth+1)
					if !ok {
						return 0, false
					}
					p = next
					continue
				case '{':
					next, ok, _ := sc.scanParamExp(p+2, depth+1, false)
					if !ok {
						return 0, false
					}
					p = next
					continue
				}
			}
			p++
			sc.step(1)
		default:
			p++
			sc.step(1)
		}
	}
	return p, p > start
}

func (sc *redirScanner) tryMatchRedir(i int) (opStart int, opLen int, wordStart int, wordEnd int, fdIsZeroOrEmpty bool, matched bool) {
	return sc.tryMatchRedirEx(i, false)
}

func (sc *redirScanner) tryMatchRedirEx(i int, suppressHeredocs bool) (opStart int, opLen int, wordStart int, wordEnd int, fdIsZeroOrEmpty bool, matched bool) {
	if sc.budgetExceeded() {
		return 0, 0, 0, 0, false, false
	}
	p := i
	hasFDPrefix := false
	fdIsZeroOrEmpty = true
	if i == 0 || isRedirPrefixDelim(sc.s[i-1]) {
		if sc.s[p] >= '0' && sc.s[p] <= '9' {
			q := p
			for q < len(sc.s) && sc.s[q] >= '0' && sc.s[q] <= '9' {
				q++
				sc.step(1)
			}
			if q < len(sc.s) && (sc.s[q] == '<' || sc.s[q] == '>') {
				hasFDPrefix = true
				fdIsZeroOrEmpty = (strings.TrimLeft(sc.s[p:q], "0") == "")
				p = q
			}
		} else if sc.s[p] == '{' && p+1 < len(sc.s) && isIdentStart(sc.s[p+1]) {
			q := p + 2
			for q < len(sc.s) && isIdentChar(sc.s[q]) {
				q++
				sc.step(1)
			}
			if q < len(sc.s) && sc.s[q] == '[' {
				if after, ok, _ := sc.scanBracketSubscript(q+1, 1); ok {
					q = after
				} else {
					q = -1
				}
			}
			if q > 0 && q < len(sc.s) && sc.s[q] == '}' && q+1 < len(sc.s) && (sc.s[q+1] == '<' || sc.s[q+1] == '>') {
				hasFDPrefix = true
				fdIsZeroOrEmpty = false
				p = q + 1
			}
		}
	}

	if !hasFDPrefix && sc.s[p] == '&' {
		if i > 0 && (sc.s[i-1] == '&' || sc.s[i-1] == '|') {
			return 0, 0, 0, 0, false, false
		}
		if strings.HasPrefix(sc.s[p:], "&>>") {
			opLen = 3
		} else if strings.HasPrefix(sc.s[p:], "&>") {
			opLen = 2
		} else {
			return 0, 0, 0, 0, false, false
		}
	} else if sc.s[p] == '<' || sc.s[p] == '>' {
		rem := sc.s[p:]
		if suppressHeredocs {
			if strings.HasPrefix(rem, "<<") && !strings.HasPrefix(rem, "<<<") {
				return 0, 0, 0, 0, false, false
			}
		}
		switch {
		case strings.HasPrefix(rem, "<<<"), strings.HasPrefix(rem, "<<-"):
			opLen = 3
		case strings.HasPrefix(rem, "<<"), strings.HasPrefix(rem, "<>"),
			strings.HasPrefix(rem, ">>"), strings.HasPrefix(rem, ">|"),
			strings.HasPrefix(rem, ">&"), strings.HasPrefix(rem, "<&"):
			opLen = 2
		default:
			if len(rem) > 1 && rem[1] == '(' {
				return 0, 0, 0, 0, false, false
			}
			opLen = 1
		}
	} else {
		return 0, 0, 0, 0, false, false
	}

	opStart = p
	w := p + opLen
	for w < len(sc.s) {
		if sc.s[w] == ' ' || sc.s[w] == '\t' {
			w++
			sc.step(1)
			continue
		}
		if sc.s[w] == '\\' {
			if w+1 < len(sc.s) && sc.s[w+1] == '\n' {
				w += 2
				sc.step(2)
				continue
			}
			if w+2 < len(sc.s) && sc.s[w+1] == '\r' && sc.s[w+2] == '\n' {
				w += 3
				sc.step(3)
				continue
			}
		}
		break
	}
	wordStart = w
	var ok bool
	wordEnd, ok = sc.scanShellWord(w, 0)
	if !ok {
		return 0, 0, 0, 0, false, false
	}
	return opStart, opLen, wordStart, wordEnd, fdIsZeroOrEmpty, true
}

type heredocSpec struct {
	delim     string
	stripTabs bool
}

func unquoteHeredocDelim(word string) string {
	var b strings.Builder
	b.Grow(len(word))
	for i := 0; i < len(word); {
		switch word[i] {
		case '\\':
			if i+1 < len(word) {
				if word[i+1] == '\r' && i+2 < len(word) && word[i+2] == '\n' {
					i += 3
					continue
				}
				if word[i+1] == '\n' {
					i += 2
					continue
				}
				b.WriteByte(word[i+1])
				i += 2
				continue
			}
			i++
		case '\'':
			i++
			for i < len(word) && word[i] != '\'' {
				b.WriteByte(word[i])
				i++
			}
			if i < len(word) && word[i] == '\'' {
				i++
			}
		case '"':
			i++
			for i < len(word) && word[i] != '"' {
				if word[i] == '\\' && i+1 < len(word) {
					next := word[i+1]
					if next == '\r' && i+2 < len(word) && word[i+2] == '\n' {
						i += 3
						continue
					}
					if next == '\n' {
						i += 2
						continue
					}
					if next == '"' || next == '\\' || next == '$' || next == '`' {
						b.WriteByte(next)
						i += 2
						continue
					}
				}
				b.WriteByte(word[i])
				i++
			}
			if i < len(word) && word[i] == '"' {
				i++
			}
		case '$':
			if i+1 < len(word) && word[i+1] == '\'' {
				j := i + 2
				for j < len(word) {
					if word[j] == '\\' && j+1 < len(word) {
						j += 2
						continue
					}
					if word[j] == '\'' {
						break
					}
					j++
				}
				decodeANSICBody(word[i+2:j], &b)
				if j < len(word) && word[j] == '\'' {
					i = j + 1
				} else {
					i = j
				}
				continue
			}
			if i+1 < len(word) && word[i+1] == '"' {
				i += 2
				for i < len(word) && word[i] != '"' {
					if word[i] == '\\' && i+1 < len(word) {
						next := word[i+1]
						if next == '\r' && i+2 < len(word) && word[i+2] == '\n' {
							i += 3
							continue
						}
						if next == '\n' {
							i += 2
							continue
						}
						if next == '"' || next == '\\' || next == '$' || next == '`' {
							b.WriteByte(next)
							i += 2
							continue
						}
					}
					b.WriteByte(word[i])
					i++
				}
				if i < len(word) && word[i] == '"' {
					i++
				}
				continue
			}
			b.WriteByte('$')
			i++
		default:
			b.WriteByte(word[i])
			i++
		}
	}
	return b.String()
}

func matchesHeredocDelim(line string, spec heredocSpec) bool {
	line = strings.TrimSuffix(line, "\r")
	if spec.stripTabs {
		line = strings.TrimLeft(line, "\t")
	}
	return line == spec.delim
}

func isHeredocPaddingLine(rawLine string) bool {
	s, e := 0, len(rawLine)
	for s < e && (rawLine[s] == ' ' || rawLine[s] == '\t' || rawLine[s] == '\r') {
		s++
	}
	for e > s && (rawLine[e-1] == ' ' || rawLine[e-1] == '\t' || rawLine[e-1] == '\r') {
		e--
	}
	if s == e {
		return true
	}
	if rawLine[s] == '#' {
		return true
	}
	if e-s == 1 && rawLine[s] == '\\' {
		return true
	}
	return false
}

func hasHeredocCommentBreaker(b []byte) bool {
	return bytes.IndexAny(b, "'\"`;|&)]}") >= 0
}

func heredocSpanSuppressesHashComment(span []byte) bool {
	if len(span) == 0 {
		return false
	}
	trimmed := bytes.TrimSuffix(span, []byte{'\n'})
	trimmed = bytes.TrimSuffix(trimmed, []byte{'\r'})
	if len(trimmed) == 0 {
		return false
	}
	endsWithCont, st, _ := lexShellEndStateFrom(newLineLexState(false, nil), trimmed)
	return endsWithCont || st.inSingle || isQuotedTopContext(st.stack) || (len(st.stack) > 0 && st.stack[len(st.stack)-1] == ctxParamSubst)
}

func compactHeredocBody(buf []byte) []byte {
	if len(buf) == 0 {
		return buf
	}
	out := make([]byte, 0, len(buf))
	changed := false
	st := newLineLexState(false, nil)
	prevCont := false
	lineStart := 0
	for lineStart < len(buf) {
		nl := bytes.IndexByte(buf[lineStart:], '\n')
		hasNL := nl >= 0
		segEnd := len(buf)
		if hasNL {
			segEnd = lineStart + nl
		}
		seg := buf[lineStart:segEnd]
		inQuote := st.inSingle || isQuotedTopContext(st.stack)
		suppressHash := inQuote || (len(st.stack) > 0 && st.stack[len(st.stack)-1] == ctxParamSubst) || prevCont
		s, e := 0, len(seg)
		for s < e && (seg[s] == ' ' || seg[s] == '\t' || seg[s] == '\r') {
			s++
		}
		for e > s && (seg[e-1] == ' ' || seg[e-1] == '\t' || seg[e-1] == '\r') {
			e--
		}
		trimmedLen := e - s
		isBlank := !inQuote && !prevCont && trimmedLen == 0
		isComment := !suppressHash && trimmedLen > 0 && seg[s] == '#'
		isEmptyCont := !inQuote && hasNL && trimmedLen == 1 && seg[s] == '\\'
		if isBlank || isComment || isEmptyCont {
			changed = true
			if hasNL && !isEmptyCont {
				_, st, _ = lexShellEndStateFrom(st, []byte{'\n'})
				st.stack = capQuoteStack(st.stack)
				prevCont = false
			}
		} else {
			segLex := bytes.TrimSuffix(seg, []byte{'\r'})
			lineCont, _, _ := lexShellEndStateFrom(st, segLex)
			if hasNL && lineCont && len(segLex) > 0 && segLex[len(segLex)-1] == '\\' {
				_, st, _ = lexShellEndStateFrom(st, segLex[:len(segLex)-1])
				prevCont = true
			} else {
				_, st, _ = lexShellEndStateFrom(st, segLex)
				if hasNL {
					_, st, _ = lexShellEndStateFrom(st, []byte{'\n'})
				}
				prevCont = false
			}
			st.stack = capQuoteStack(st.stack)
			compSeg := compactAllHorizontalWhitespace(seg)
			if len(compSeg) != len(seg) {
				changed = true
			}
			out = append(out, compSeg...)
			if hasNL {
				out = append(out, '\n')
			}
		}
		if !hasNL {
			break
		}
		lineStart = segEnd + 1
	}
	if !changed {
		return buf
	}
	return out
}

func containsHeredocOp(s string) bool {
	for i := 0; i+1 < len(s); i++ {
		if s[i] == '<' && s[i+1] == '<' {
			if i+2 < len(s) && s[i+2] == '<' {
				i += 2
				continue
			}
			return true
		}
	}
	return false
}

func heredocLineHasMultilineIndicator(rawLine string) (hasIndicator bool, isContinuationOnly bool) {
	return heredocLineHasMultilineIndicatorEx(rawLine, false)
}

func heredocLineHasMultilineIndicatorEx(rawLine string, suppressHash bool) (hasIndicator bool, isContinuationOnly bool) {
	if !suppressHash && isHeredocPaddingLine(rawLine) {
		return false, true
	}
	trimmed := strings.TrimRight(rawLine, " \t\r")
	if trimmed == "" {
		if suppressHash {
			return false, false
		}
		return false, true
	}
	if suppressHash {
		if strings.TrimLeft(trimmed, " \t") == "\\" {
			return false, true
		}
		return false, false
	}
	last := trimmed[len(trimmed)-1]
	if last == '\\' || last == '|' || last == '{' || last == '(' {
		return true, true
	}
	if len(trimmed) >= 2 && trimmed[len(trimmed)-2] == '|' && last == '&' {
		return true, true
	}
	if strings.ContainsRune(trimmed, '|') && endsWithActivePipe(newLineLexState(false, nil), []byte(trimmed)) {
		return true, true
	}
	if containsHeredocOp(trimmed) {
		return true, false
	}
	if hasOpenQuote([]byte(trimmed)) {
		return true, false
	}
	return false, false
}

// appendHeredocBodyLine appends rawLine to the rolling heredoc body buffer.
// Before truncating oldest bytes when over maxLineWatchBytes, it compacts padding
// (horizontal whitespace runs, empty `\\\r?\n` continuation lines, unquoted full-line `#` comments,
// and blank lines). If compaction or truncation is required, onBeforeTruncate (if non-nil) is invoked
// before bytes are evicted so pending multiline commands are inspected first.
// Returns the updated buffer and whether compaction or truncation shifted offsets.
func appendHeredocBodyLine(dst []byte, rawLine string, suppressHash bool, inspectBeforeCompact bool, onBeforeTruncate func([]byte)) ([]byte, bool) {
	if rawLine == "\\" && len(dst) >= 3 && dst[len(dst)-3] == '\n' && dst[len(dst)-2] == '\\' && dst[len(dst)-1] == '\n' {
		return dst, false
	}
	shifted := false
	trimOversizedLine := func(line string, curDstLen int) string {
		if len(line) <= maxLineWatchBytes {
			return line
		}
		line = string(compactAllHorizontalWhitespace([]byte(line)))
		maxKeep := maxLineWatchBytes
		if suppressHash && curDstLen > 0 && curDstLen < maxLineWatchBytes/2 {
			maxKeep = maxLineWatchBytes - curDstLen - 1
		}
		if len(line) > maxKeep {
			line = line[len(line)-maxKeep:]
		}
		return line
	}
	if len(rawLine) > maxLineWatchBytes {
		if !suppressHash && isHeredocPaddingLine(rawLine) {
			return dst, false
		}
		rawLine = trimOversizedLine(rawLine, len(dst))
	}
	need := len(rawLine) + 1
	if len(dst)+need > maxLineWatchBytes {
		if onBeforeTruncate != nil && len(dst) > 0 && (inspectBeforeCompact || len(dst) > maxLineWatchBytes) {
			onBeforeTruncate(dst)
		}
		compacted := compactHeredocBody(dst)
		if len(compacted) != len(dst) {
			shifted = true
		}
		dst = compacted
		if !suppressHash && isHeredocPaddingLine(rawLine) {
			return dst, shifted
		}
		rawLine = string(compactAllHorizontalWhitespace([]byte(rawLine)))
		if len(rawLine) > maxLineWatchBytes {
			rawLine = trimOversizedLine(rawLine, len(dst))
		}
		need = len(rawLine) + 1
		if len(dst)+need > maxLineWatchBytes {
			if onBeforeTruncate != nil && len(dst) > 0 {
				onBeforeTruncate(dst)
			}
			shifted = true
			drop := len(dst) + need - maxLineWatchBytes
			if drop < 4096 {
				drop = 4096
			}
			if drop >= len(dst) {
				dst = dst[:0]
			} else {
				if nl := bytes.IndexByte(dst[drop:], '\n'); nl >= 0 && drop+nl+1 < len(dst) {
					drop += nl + 1
				}
				keep := len(dst) - drop
				copy(dst, dst[drop:])
				dst = dst[:keep]
			}
		}
	}
	dst = append(dst, rawLine...)
	dst = append(dst, '\n')
	return dst, shifted
}

func heredocSpanStillOpen(span []byte, rawLine string) bool {
	if containsHeredocOp(rawLine) {
		return true
	}
	trimmed := bytes.TrimSuffix(span, []byte{'\n'})
	trimmed = bytes.TrimSuffix(trimmed, []byte{'\r'})
	if len(trimmed) == 0 {
		return false
	}
	endsWithCont, spanState, _, _, hasPipe := lexShellStateEx(newLineLexState(false, nil), trimmed, false)
	return endsWithCont || spanState.inSingle || len(spanState.stack) > 0 || hasPipe
}

func skipBackHorizWSAndContStr(s string, j int) int {
	for j > 0 {
		if s[j-1] == ' ' || s[j-1] == '\t' {
			j--
			continue
		}
		if s[j-1] == '\n' {
			m := j - 1
			if m > 0 && s[m-1] == '\r' {
				m--
			}
			bs := 0
			for m-bs > 0 && s[m-bs-1] == '\\' {
				bs++
			}
			if bs%2 == 1 {
				j = m - 1
				continue
			}
		}
		break
	}
	return j
}

func skipBackHorizWSAndContBytes(s []byte, j int) int {
	for j > 0 {
		if s[j-1] == ' ' || s[j-1] == '\t' {
			j--
			continue
		}
		if s[j-1] == '\n' {
			m := j - 1
			if m > 0 && s[m-1] == '\r' {
				m--
			}
			bs := 0
			for m-bs > 0 && s[m-bs-1] == '\\' {
				bs++
			}
			if bs%2 == 1 {
				j = m - 1
				continue
			}
		}
		break
	}
	return j
}

func isForIntroducerBoundaryStr(s string, pos int) bool {
	k := skipBackHorizWSAndContStr(s, pos)
	if k == 0 {
		return true
	}
	switch s[k-1] {
	case ';', '&', '|', '\n', '(', ')', '{', '`':
		return true
	}
	wStart := k
	for wStart > 0 && !isRedirPrefixDelim(s[wStart-1]) && s[wStart-1] != '{' {
		wStart--
	}
	switch s[wStart:k] {
	case "then", "else", "elif", "do", "if", "while", "until", "time", "coproc", "!", "{":
		return true
	}
	return false
}

func isForIntroducerBoundaryBytes(s []byte, pos int) bool {
	k := skipBackHorizWSAndContBytes(s, pos)
	if k == 0 {
		return true
	}
	switch s[k-1] {
	case ';', '&', '|', '\n', '(', ')', '{', '`':
		return true
	}
	wStart := k
	for wStart > 0 && !isRedirPrefixDelim(s[wStart-1]) && s[wStart-1] != '{' {
		wStart--
	}
	switch string(s[wStart:k]) {
	case "then", "else", "elif", "do", "if", "while", "until", "time", "coproc", "!", "{":
		return true
	}
	return false
}

func precededByForKeywordStr(s string, openIdx int) bool {
	j := skipBackHorizWSAndContStr(s, openIdx)
	if j < 3 || s[j-3:j] != "for" {
		return false
	}
	k := j - 3
	if k == 0 {
		return true
	}
	if !isRedirPrefixDelim(s[k-1]) && s[k-1] != '{' && s[k-1] != '!' {
		return false
	}
	k = skipBackHorizWSAndContStr(s, k)
	if k == 0 {
		return true
	}
	switch s[k-1] {
	case ';', '&', '|', '\n', '(', ')', '{', '`':
		return true
	}
	wStart := k
	for wStart > 0 && !isRedirPrefixDelim(s[wStart-1]) && s[wStart-1] != '{' {
		wStart--
	}
	word := s[wStart:k]
	switch word {
	case "then", "else", "elif", "do", "if", "while", "until", "!", "{":
		return true
	case "time", "coproc":
		return isForIntroducerBoundaryStr(s, wStart)
	}
	if word == "--" || word == "-p" {
		m := wStart
		for {
			m = skipBackHorizWSAndContStr(s, m)
			if m == 0 {
				return false
			}
			pStart := m
			for pStart > 0 && !isRedirPrefixDelim(s[pStart-1]) && s[pStart-1] != '{' {
				pStart--
			}
			pw := s[pStart:m]
			if pw == "-p" {
				m = pStart
				continue
			}
			return pw == "time" && isForIntroducerBoundaryStr(s, pStart)
		}
	}
	if len(word) > 0 && isIdentStart(word[0]) {
		validIdent := true
		for idx := 1; idx < len(word); idx++ {
			if !isIdentChar(word[idx]) {
				validIdent = false
				break
			}
		}
		if validIdent {
			m := skipBackHorizWSAndContStr(s, wStart)
			if m > 0 {
				pStart := m
				for pStart > 0 && !isRedirPrefixDelim(s[pStart-1]) && s[pStart-1] != '{' {
					pStart--
				}
				pw := s[pStart:m]
				if (pw == "coproc" || pw == "function") && isForIntroducerBoundaryStr(s, pStart) {
					return true
				}
			}
		}
	}
	return false
}

func precededByForKeywordBytes(s []byte, openIdx int) bool {
	j := skipBackHorizWSAndContBytes(s, openIdx)
	if j < 3 || s[j-3] != 'f' || s[j-2] != 'o' || s[j-1] != 'r' {
		return false
	}
	k := j - 3
	if k == 0 {
		return true
	}
	if !isRedirPrefixDelim(s[k-1]) && s[k-1] != '{' && s[k-1] != '!' {
		return false
	}
	k = skipBackHorizWSAndContBytes(s, k)
	if k == 0 {
		return true
	}
	switch s[k-1] {
	case ';', '&', '|', '\n', '(', ')', '{', '`':
		return true
	}
	wStart := k
	for wStart > 0 && !isRedirPrefixDelim(s[wStart-1]) && s[wStart-1] != '{' {
		wStart--
	}
	word := string(s[wStart:k])
	switch word {
	case "then", "else", "elif", "do", "if", "while", "until", "!", "{":
		return true
	case "time", "coproc":
		return isForIntroducerBoundaryBytes(s, wStart)
	}
	if word == "--" || word == "-p" {
		m := wStart
		for {
			m = skipBackHorizWSAndContBytes(s, m)
			if m == 0 {
				return false
			}
			pStart := m
			for pStart > 0 && !isRedirPrefixDelim(s[pStart-1]) && s[pStart-1] != '{' {
				pStart--
			}
			pw := string(s[pStart:m])
			if pw == "-p" {
				m = pStart
				continue
			}
			return pw == "time" && isForIntroducerBoundaryBytes(s, pStart)
		}
	}
	if len(word) > 0 && isIdentStart(word[0]) {
		validIdent := true
		for idx := 1; idx < len(word); idx++ {
			if !isIdentChar(word[idx]) {
				validIdent = false
				break
			}
		}
		if validIdent {
			m := skipBackHorizWSAndContBytes(s, wStart)
			if m > 0 {
				pStart := m
				for pStart > 0 && !isRedirPrefixDelim(s[pStart-1]) && s[pStart-1] != '{' {
					pStart--
				}
				pw := string(s[pStart:m])
				if (pw == "coproc" || pw == "function") && isForIntroducerBoundaryBytes(s, pStart) {
					return true
				}
			}
		}
	}
	return false
}

type arithScanStatus uint8

const (
	arithClosed arithScanStatus = iota
	arithUnclosed
	arithRejected
)

// scanArithDoubleParenStr checks whether s[openIdx:] starts an arithmetic
// `(( ... ))` expression (semicolons allowed only at depth 0 when allowSemicolons is true
// for C-style `for (( ...; ...; ... ))`; newlines and nested arithmetic/command expansions
// allowed; non-arithmetic redirections rejected) and returns the index immediately after `))`.
func scanArithDoubleParenStr(s string, openIdx int, allowSemicolons bool) (int, bool) {
	sc := newRedirScanner(s)
	endIdx, ok, _ := sc.scanArithDoubleParen(openIdx, allowSemicolons, 0)
	return endIdx, ok
}

func scanArithDoubleParenBytesStatus(s []byte, openIdx int, allowSemicolons bool) (int, arithScanStatus) {
	if openIdx+1 >= len(s) || s[openIdx] != '(' || s[openIdx+1] != '(' {
		return 0, arithRejected
	}
	var sc *redirScanner
	ensureScanner := func() *redirScanner {
		if sc == nil {
			b := len(s)*32 + 4096
			tmp := newRedirScannerWithBudget(string(s), &b)
			sc = &tmp
		}
		return sc
	}
	start := openIdx + 2
	p := start
	depth := 0
	prevWasOperand := false
	sawHorizWS := false
	for p < len(s) {
		switch s[p] {
		case ' ', '\t', '\r':
			if prevWasOperand {
				sawHorizWS = true
			}
			p++
		case '\n':
			prevWasOperand = false
			sawHorizWS = false
			p++
		case '#':
			if p == start || isRedirCommentStartPrev(s[p-1]) {
				return 0, arithRejected
			}
			if prevWasOperand && sawHorizWS {
				return 0, arithRejected
			}
			prevWasOperand = true
			sawHorizWS = false
			p++
		case ';':
			if !allowSemicolons || depth != 0 {
				return 0, arithRejected
			}
			prevWasOperand = false
			sawHorizWS = false
			p++
		case '|':
			if isNonArithRedirAtBytes(s, p) {
				return 0, arithRejected
			}
			prevWasOperand = false
			sawHorizWS = false
			p++
		case '&', '<', '>':
			if isNonArithRedirAtBytes(s, p) {
				return 0, arithRejected
			}
			prevWasOperand = false
			sawHorizWS = false
			if (s[p] == '<' || s[p] == '>') && p+1 < len(s) && s[p+1] == s[p] {
				p += 2
			} else {
				p++
			}
		case '/':
			if p+1 < len(s) && s[p+1] == '/' {
				return 0, arithRejected
			}
			prevWasOperand = false
			sawHorizWS = false
			p++
		case '+', '-', '*', '%', '=', '!', '^', '?', ':', ',', '~':
			prevWasOperand = false
			sawHorizWS = false
			p++
		case '[':
			if prevWasOperand && sawHorizWS {
				return 0, arithRejected
			}
			prevWasOperand = false
			sawHorizWS = false
			p++
		case ']':
			prevWasOperand = true
			sawHorizWS = false
			p++
		case '`':
			if prevWasOperand && sawHorizWS {
				return 0, arithRejected
			}
			if next, ok, _ := ensureScanner().scanBacktick(p + 1); ok {
				prevWasOperand = true
				sawHorizWS = false
				p = next
				continue
			}
			return 0, arithUnclosed
		case '$':
			if prevWasOperand && sawHorizWS {
				return 0, arithRejected
			}
			if p+1 < len(s) {
				switch s[p+1] {
				case '$':
					prevWasOperand = true
					sawHorizWS = false
					p += 2
					continue
				case '\'':
					if next, ok, _ := ensureScanner().scanANSICQuoted(p + 2); ok {
						prevWasOperand = true
						sawHorizWS = false
						p = next
						continue
					}
					return 0, arithUnclosed
				case '"':
					if next, ok, _ := ensureScanner().scanDoubleQuoted(p+2, 1); ok {
						prevWasOperand = true
						sawHorizWS = false
						p = next
						continue
					}
					return 0, arithUnclosed
				case '(':
					if p+2 < len(s) && s[p+2] == '(' {
						if next, ok, _ := ensureScanner().scanArithSubst(p+3, 1); ok {
							prevWasOperand = true
							sawHorizWS = false
							p = next
							continue
						}
					}
					if next, ok, _ := ensureScanner().scanCmdSubst(p+2, 1); ok {
						prevWasOperand = true
						sawHorizWS = false
						p = next
						continue
					}
					return 0, arithUnclosed
				case '[':
					if next, ok, _ := ensureScanner().scanBracketSubscript(p+2, 1); ok {
						prevWasOperand = true
						sawHorizWS = false
						p = next
						continue
					}
					return 0, arithUnclosed
				case '{':
					if next, ok, _ := ensureScanner().scanParamExp(p+2, 1, false); ok {
						prevWasOperand = true
						sawHorizWS = false
						p = next
						continue
					}
					return 0, arithUnclosed
				}
			}
			prevWasOperand = true
			sawHorizWS = false
			p++
		case '\\':
			if p+1 < len(s) {
				if s[p+1] == '\r' && p+2 < len(s) && s[p+2] == '\n' {
					p += 3
					continue
				}
				if s[p+1] == '\n' {
					p += 2
					continue
				}
				if s[p+1] == ';' || (prevWasOperand && sawHorizWS) {
					return 0, arithRejected
				}
				prevWasOperand = true
				sawHorizWS = false
				p += 2
			} else {
				return 0, arithUnclosed
			}
		case '\'':
			if prevWasOperand && sawHorizWS {
				return 0, arithRejected
			}
			p++
			for p < len(s) && s[p] != '\'' {
				p++
			}
			if p >= len(s) {
				return 0, arithUnclosed
			}
			prevWasOperand = true
			sawHorizWS = false
			p++
		case '"':
			if prevWasOperand && sawHorizWS {
				return 0, arithRejected
			}
			if next, ok, _ := ensureScanner().scanDoubleQuoted(p+1, 1); ok {
				prevWasOperand = true
				sawHorizWS = false
				p = next
				continue
			}
			return 0, arithUnclosed
		case '(':
			if prevWasOperand && sawHorizWS {
				return 0, arithRejected
			}
			depth++
			prevWasOperand = false
			sawHorizWS = false
			p++
		case ')':
			if depth == 0 {
				if p+1 < len(s) && s[p+1] == ')' {
					return p + 2, arithClosed
				}
				return 0, arithRejected
			}
			depth--
			prevWasOperand = true
			sawHorizWS = false
			p++
		default:
			if prevWasOperand && sawHorizWS {
				return 0, arithRejected
			}
			prevWasOperand = true
			sawHorizWS = false
			p++
		}
	}
	return 0, arithUnclosed
}

func scanArithDoubleParenBytes(s []byte, openIdx int, allowSemicolons bool) (int, bool) {
	endIdx, st := scanArithDoubleParenBytesStatus(s, openIdx, allowSemicolons)
	return endIdx, st == arithClosed
}

func findHeredocClose(sc *redirScanner, start int, spec heredocSpec) (bodyEnd int, afterDelim int, found bool) {
	if spec.delim != "" && !strings.Contains(sc.s[start:], spec.delim) {
		return start, start, false
	}
	p := start
	for p < len(sc.s) {
		nl := strings.IndexByte(sc.s[p:], '\n')
		var lineEnd, next int
		if nl < 0 {
			lineEnd = len(sc.s)
			next = len(sc.s)
		} else {
			lineEnd = p + nl
			next = lineEnd + 1
		}
		if sc.step(next - p) {
			return start, start, false
		}
		if matchesHeredocDelim(sc.s[p:lineEnd], spec) {
			return p, next, true
		}
		if nl < 0 {
			break
		}
		p = next
	}
	return start, start, false
}

type redirExtractState struct {
	lines      []string
	totalBytes int
	maxBytes   int
	budget     int
	inExtract  bool
}

func (e *redirExtractState) add(s string) {
	if e == nil {
		return
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return
	}
	if e.maxBytes > 0 && e.totalBytes+len(s)+1 > e.maxBytes {
		return
	}
	e.lines = append(e.lines, s)
	e.totalBytes += len(s) + 1
}

func unescapeDoubleQuotedShell(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			next := s[i+1]
			if next == '\r' && i+2 < len(s) && s[i+2] == '\n' {
				i += 2
				continue
			}
			if next == '\n' {
				i++
				continue
			}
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

func extractRedirSubstsBudget(span string, keepPlainInput bool, inDouble bool, depth int, budget *int, elideInPlace bool, ex *redirExtractState) {
	if ex == nil || depth >= maxRedirQuoteDepth || *budget < 0 || !strings.ContainsAny(span, "$`") {
		return
	}
	sc := newRedirScannerWithBudget(span, budget)
	for i := 0; i < len(span); {
		if sc.budgetExceeded() {
			return
		}
		switch span[i] {
		case '\\':
			if i+2 < len(span) && span[i+1] == '\r' && span[i+2] == '\n' {
				i += 3
				continue
			}
			if i+1 < len(span) {
				if !inDouble || span[i+1] == '"' || span[i+1] == '\\' || span[i+1] == '$' || span[i+1] == '`' || span[i+1] == '\n' {
					i += 2
					continue
				}
			}
		case '\'':
			if !inDouble {
				if end, ok, _ := sc.scanSingleQuoted(i + 1); ok {
					i = end
					continue
				}
			}
		case '"':
			if end, ok, _ := sc.scanDoubleQuoted(i+1, 1); ok {
				extractRedirSubstsBudget(span[i+1:end-1], keepPlainInput, true, depth+1, budget, elideInPlace, ex)
				i = end
				continue
			}
		case '`':
			if end, ok, _ := sc.scanBacktick(i + 1); ok {
				sub := unescapePOSIXBacktick(span[i+1:end-1], inDouble)
				elided := stripInlineRedirectionsBudget(sub, keepPlainInput, false, depth+1, budget, false, elideInPlace, ex)
				ex.add(elided)
				i = end
				continue
			}
		case '$':
			if i+1 < len(span) && span[i+1] == '$' {
				i += 2
				continue
			}
			if i+2 < len(span) && span[i+1] == '(' && span[i+2] == '(' {
				if end, ok, _ := sc.scanArithSubst(i+3, 1); ok {
					extractRedirSubstsBudget(span[i+3:end-2], keepPlainInput, false, depth+1, budget, elideInPlace, ex)
					i = end
					continue
				}
			}
			if i+1 < len(span) {
				switch span[i+1] {
				case '(':
					if end, ok, _ := sc.scanCmdSubst(i+2, 1); ok {
						sub := span[i+2 : end-1]
						elided := stripInlineRedirectionsBudget(sub, keepPlainInput, false, depth+1, budget, false, elideInPlace, ex)
						ex.add(elided)
						i = end
						continue
					}
				case '[':
					if end, ok, _ := sc.scanBracketSubscript(i+2, 1); ok {
						extractRedirSubstsBudget(span[i+2:end-1], keepPlainInput, false, depth+1, budget, elideInPlace, ex)
						i = end
						continue
					}
				case '{':
					if end, ok, _ := sc.scanParamExp(i+2, 1, inDouble); ok {
						extractRedirSubstsBudget(span[i+2:end-1], keepPlainInput, inDouble, depth+1, budget, elideInPlace, ex)
						i = end
						continue
					}
				case '\'':
					if !inDouble {
						if end, ok, _ := sc.scanANSICQuoted(i + 2); ok {
							i = end
							continue
						}
					}
				case '"':
					if !inDouble {
						if end, ok, _ := sc.scanDoubleQuoted(i+2, 1); ok {
							extractRedirSubstsBudget(span[i+2:end-1], keepPlainInput, true, depth+1, budget, elideInPlace, ex)
							i = end
							continue
						}
					}
				}
			}
		}
		i++
	}
}

func stripArithBodyBudget(body string, keepPlainInput bool, inDouble bool, depth int, budget *int, elideInPlace bool, ex *redirExtractState) string {
	if depth >= maxRedirQuoteDepth || *budget < 0 || !strings.ContainsAny(body, "$`") || !strings.ContainsAny(body, "<>") {
		return body
	}
	sc := newRedirScannerWithBudget(body, budget)
	var out strings.Builder
	out.Grow(len(body))
	changed := false
	for i := 0; i < len(body); {
		if sc.budgetExceeded() {
			out.WriteString(body[i:])
			break
		}
		switch body[i] {
		case '\\':
			if i+2 < len(body) && body[i+1] == '\r' && body[i+2] == '\n' {
				out.WriteString(body[i : i+3])
				i += 3
				continue
			}
			if i+1 < len(body) {
				if !inDouble || body[i+1] == '"' || body[i+1] == '\\' || body[i+1] == '$' || body[i+1] == '`' || body[i+1] == '\n' {
					out.WriteString(body[i : i+2])
					i += 2
					continue
				}
			}
		case '\'':
			if !inDouble {
				if end, ok, _ := sc.scanSingleQuoted(i + 1); ok {
					out.WriteString(body[i:end])
					i = end
					continue
				}
			}
		case '"':
			if end, ok, _ := sc.scanDoubleQuoted(i+1, 1); ok {
				inner := stripArithBodyBudget(body[i+1:end-1], keepPlainInput, true, depth+1, budget, elideInPlace, ex)
				if inner != body[i+1:end-1] {
					changed = true
				}
				out.WriteByte('"')
				out.WriteString(inner)
				out.WriteByte('"')
				i = end
				continue
			}
		case '`':
			if end, ok, _ := sc.scanBacktick(i + 1); ok {
				rawSub := body[i+1 : end-1]
				if strings.ContainsAny(rawSub, "<>") {
					sub := unescapePOSIXBacktick(rawSub, inDouble)
					subBudget := len(sub)*16 + 1024
					inner := stripInlineRedirectionsBudget(sub, keepPlainInput, false, depth+1, &subBudget, false, elideInPlace, ex)
					if inner != sub {
						changed = true
						out.WriteByte('`')
						out.WriteString(inner)
						out.WriteByte('`')
					} else {
						out.WriteString(body[i:end])
					}
				} else {
					out.WriteString(body[i:end])
				}
				i = end
				continue
			}
		case '$':
			if i+1 < len(body) && body[i+1] == '$' {
				out.WriteString("$$")
				i += 2
				continue
			}
			if i+2 < len(body) && body[i+1] == '(' && body[i+2] == '(' {
				if end, ok, _ := sc.scanArithSubst(i+3, 1); ok {
					sub := body[i+3 : end-2]
					inner := stripArithBodyBudget(sub, keepPlainInput, false, depth+1, budget, elideInPlace, ex)
					if inner != sub {
						changed = true
					}
					out.WriteString("$((")
					out.WriteString(inner)
					out.WriteString("))")
					i = end
					continue
				}
			}
			if i+1 < len(body) {
				switch body[i+1] {
				case '(':
					if end, ok, _ := sc.scanCmdSubst(i+2, 1); ok {
						sub := body[i+2 : end-1]
						if strings.ContainsAny(sub, "<>") {
							subBudget := len(sub)*16 + 1024
							inner := stripInlineRedirectionsBudget(sub, keepPlainInput, false, depth+1, &subBudget, false, elideInPlace, ex)
							if inner != sub {
								changed = true
							}
							out.WriteString("$(")
							out.WriteString(inner)
							out.WriteByte(')')
						} else {
							out.WriteString(body[i:end])
						}
						i = end
						continue
					}
				case '[':
					if end, ok, _ := sc.scanBracketSubscript(i+2, 1); ok {
						sub := body[i+2 : end-1]
						inner := stripArithBodyBudget(sub, keepPlainInput, false, depth+1, budget, elideInPlace, ex)
						if inner != sub {
							changed = true
						}
						out.WriteString("$[")
						out.WriteString(inner)
						out.WriteByte(']')
						i = end
						continue
					}
				case '{':
					if end, ok, _ := sc.scanParamExp(i+2, 1, inDouble); ok {
						sub := body[i+2 : end-1]
						inner := stripArithBodyBudget(sub, keepPlainInput, inDouble, depth+1, budget, elideInPlace, ex)
						if inner != sub {
							changed = true
						}
						out.WriteString("${")
						out.WriteString(inner)
						out.WriteByte('}')
						i = end
						continue
					}
				case '\'':
					if !inDouble {
						if end, ok, _ := sc.scanANSICQuoted(i + 2); ok {
							out.WriteString(body[i:end])
							i = end
							continue
						}
					}
				case '"':
					if !inDouble {
						if end, ok, _ := sc.scanDoubleQuoted(i+2, 1); ok {
							sub := body[i+2 : end-1]
							inner := stripArithBodyBudget(sub, keepPlainInput, true, depth+1, budget, elideInPlace, ex)
							if inner != sub {
								changed = true
							}
							out.WriteString(`$"`)
							out.WriteString(inner)
							out.WriteByte('"')
							i = end
							continue
						}
					}
				}
			}
		}
		out.WriteByte(body[i])
		i++
	}
	if !changed {
		return body
	}
	return out.String()
}

func stripInlineRedirectionsDepth(s string, keepPlainInput bool, depth int) string {
	return stripInlineRedirectionsDepthMode(s, keepPlainInput, depth, false)
}

func stripInlineRedirectionsDepthMode(s string, keepPlainInput bool, depth int, elideInPlace bool) string {
	budget := len(s)*32 + 4096
	ex := &redirExtractState{}
	res := stripInlineRedirectionsBudget(s, keepPlainInput, false, depth, &budget, false, elideInPlace, ex)
	if len(ex.lines) == 0 {
		return res
	}
	var b strings.Builder
	b.Grow(len(res) + ex.totalBytes)
	b.WriteString(res)
	for _, line := range ex.lines {
		b.WriteByte('\n')
		b.WriteString(line)
	}
	return b.String()
}

func stripInlineRedirectionsBudget(s string, keepPlainInput bool, inDouble bool, depth int, budget *int, suppressHeredocs bool, elideInPlace bool, ex *redirExtractState) string {
	if !strings.ContainsAny(s, "<>") || *budget < 0 {
		return s
	}
	if inDouble && !strings.ContainsAny(s, "$`") {
		return s
	}
	sc := newRedirScannerWithBudget(s, budget)
	var out strings.Builder
	out.Grow(len(s))
	changed := false
	var pendingHeredocs []heredocSpec
	inAssignPos := !inDouble
	inDeclBuiltin := false
	inTimePrefix := false
	wordState := assignWordIdle
	prevWasSep := true
	markNonAssignToken := func() {
		if wordState != assignWordAssign {
			wordState = assignWordOther
		}
		inTimePrefix = false
	}
	for i := 0; i < len(s); {
		if sc.budgetExceeded() {
			out.WriteString(s[i:])
			break
		}
		if !inDouble {
			if opStart, opLen, wordStart, wordEnd, fdIsZeroOrEmpty, ok := sc.tryMatchRedirEx(i, suppressHeredocs); ok {
				op := s[opStart : opStart+opLen]
				isHeredocOp := op == "<<" || op == "<<-"
				if !suppressHeredocs && isHeredocOp && len(pendingHeredocs) < maxPendingHeredocs {
					pendingHeredocs = append(pendingHeredocs, heredocSpec{
						delim:     unquoteHeredocDelim(s[wordStart:wordEnd]),
						stripTabs: op == "<<-",
					})
				}
				isPlainInputOp := (opLen == 1 && s[opStart] == '<') || (opLen == 2 && s[opStart:opStart+2] == "<>")
				if keepPlainInput && fdIsZeroOrEmpty && isPlainInputOp &&
					!strings.ContainsAny(s[wordStart:wordEnd], ";|&()") {
					out.WriteString(s[i:wordEnd])
				} else {
					if depth < maxRedirQuoteDepth && ex != nil {
						extractSpan := s[i:wordEnd]
						if isHeredocOp {
							extractSpan = s[i:opStart]
						}
						if strings.ContainsAny(extractSpan, "$`") {
							if !ex.inExtract {
								subEx := &redirExtractState{
									maxBytes:  len(extractSpan)*16 + 256,
									budget:    len(extractSpan)*32 + 1024,
									inExtract: true,
								}
								extractRedirSubstsBudget(extractSpan, keepPlainInput, false, depth+1, &subEx.budget, elideInPlace, subEx)
								if len(subEx.lines) > 0 {
									ex.lines = append(ex.lines, subEx.lines...)
									ex.totalBytes += subEx.totalBytes
								}
							} else if ex.budget >= 0 {
								extractRedirSubstsBudget(extractSpan, keepPlainInput, false, depth+1, &ex.budget, elideInPlace, ex)
							}
						}
					}
					out.WriteByte(' ')
					changed = true
				}
				if (wordState == assignWordIdent || wordState == assignWordOther) && !inDeclBuiltin {
					inAssignPos = false
				}
				wordState = assignWordIdle
				inTimePrefix = false
				prevWasSep = true
				i = wordEnd
				continue
			}
		}
		switch s[i] {
		case ' ', '\t', '\r':
			if !inDouble {
				if (wordState == assignWordIdent || wordState == assignWordOther) && !inDeclBuiltin {
					inAssignPos = false
				}
				wordState = assignWordIdle
				prevWasSep = true
			}
			out.WriteByte(s[i])
			i++
			continue
		case '\n':
			out.WriteByte('\n')
			i++
			if !inDouble {
				inAssignPos = true
				inDeclBuiltin = false
				inTimePrefix = false
				wordState = assignWordIdle
				prevWasSep = true
				if len(pendingHeredocs) > 0 {
					for len(pendingHeredocs) > 0 && i < len(s) && !sc.budgetExceeded() {
						spec := pendingHeredocs[0]
						pendingHeredocs = pendingHeredocs[1:]
						if bodyEnd, endPos, found := findHeredocClose(&sc, i, spec); found {
							body := s[i:bodyEnd]
							if depth < maxRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "<>") {
								subBudget := len(body)*16 + 1024
								inner := stripInlineRedirectionsBudget(body, keepPlainInput, false, depth+1, &subBudget, false, elideInPlace, ex)
								if inner != body {
									changed = true
								}
								out.WriteString(inner)
							} else {
								out.WriteString(body)
							}
							out.WriteString(s[bodyEnd:endPos])
							i = endPos
						}
					}
					pendingHeredocs = pendingHeredocs[:0]
				}
			}
			continue
		case ';', '|', '&':
			if !inDouble {
				inAssignPos = true
				inDeclBuiltin = false
				inTimePrefix = false
				wordState = assignWordIdle
				prevWasSep = true
			}
			out.WriteByte(s[i])
			i++
			continue
		case '\\':
			if i+2 < len(s) && s[i+1] == '\r' && s[i+2] == '\n' {
				out.WriteString(s[i : i+3])
				i += 3
				continue
			}
			if i+1 < len(s) {
				if s[i+1] == '\n' {
					out.WriteString(s[i : i+2])
					i += 2
					continue
				}
				if !inDouble || s[i+1] == '"' || s[i+1] == '\\' || s[i+1] == '$' || s[i+1] == '`' {
					out.WriteString(s[i : i+2])
					if !inDouble {
						markNonAssignToken()
						prevWasSep = false
					}
					i += 2
					continue
				}
			}
		case '#':
			if !inDouble && prevWasSep {
				j := i + 1
				for j < len(s) && s[j] != '\n' {
					j++
				}
				out.WriteString(s[i:j])
				prevWasSep = true
				i = j
				continue
			}
		case '(':
			if !inDouble {
				if i+1 < len(s) && s[i+1] == '(' {
					isFor := precededByForKeywordStr(s, i)
					if isFor || i == 0 || isRedirPrefixDelim(s[i-1]) {
						if endIdx, ok, _ := sc.scanArithDoubleParen(i, isFor, 1); ok {
							body := s[i+2 : endIdx-2]
							if elideInPlace {
								if depth < maxRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "<>") {
									subBudget := len(body)*16 + 1024
									inner := stripInlineRedirectionsBudget(body, keepPlainInput, false, depth+1, &subBudget, true, true, ex)
									if inner != body {
										changed = true
									}
									out.WriteString("((")
									out.WriteString(inner)
									out.WriteString("))")
								} else {
									out.WriteString(s[i:endIdx])
								}
							} else if depth < maxRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "$`") && strings.ContainsAny(body, "<>") {
								subBudget := len(body)*16 + 1024
								inner := stripArithBodyBudget(body, keepPlainInput, false, depth+1, &subBudget, false, ex)
								if inner != body {
									changed = true
								}
								out.WriteString("((")
								out.WriteString(inner)
								out.WriteString("))")
							} else {
								out.WriteString(s[i:endIdx])
							}
							inAssignPos = false
							inDeclBuiltin = false
							inTimePrefix = false
							wordState = assignWordIdle
							prevWasSep = true
							i = endIdx
							continue
						}
					}
				}
				inAssignPos = true
				inDeclBuiltin = false
				inTimePrefix = false
				wordState = assignWordIdle
				prevWasSep = true
			}
			out.WriteByte('(')
			i++
			continue
		case ')':
			if !inDouble {
				inAssignPos = true
				inDeclBuiltin = false
				inTimePrefix = false
				wordState = assignWordIdle
				prevWasSep = true
			}
			out.WriteByte(')')
			i++
			continue
		case '<', '>':
			if !inDouble {
				if suppressHeredocs {
					if s[i] == '<' && i+1 < len(s) && s[i+1] == '<' && !(i+2 < len(s) && s[i+2] == '<') {
						out.WriteString("<<")
						markNonAssignToken()
						prevWasSep = false
						i += 2
						continue
					}
				}
				if i+1 < len(s) && s[i+1] == '(' {
					if end, ok, _ := sc.scanCmdSubst(i+2, 1); ok {
						body := s[i+2 : end-1]
						if depth < maxRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "<>") {
							subBudget := len(body)*16 + 1024
							inner := stripInlineRedirectionsBudget(body, keepPlainInput, false, depth+1, &subBudget, false, elideInPlace, ex)
							if inner != body {
								changed = true
							}
							out.WriteByte(s[i])
							out.WriteByte('(')
							out.WriteString(inner)
							out.WriteByte(')')
						} else {
							out.WriteString(s[i:end])
						}
						markNonAssignToken()
						prevWasSep = false
						i = end
						continue
					}
				}
			}
		case '[':
			if !inDouble && inAssignPos && wordState == assignWordIdent && isAssignArraySubscriptPrefixStr(s, i) {
				if end, ok, _ := sc.scanBracketSubscriptEx(i+1, 1, true); ok && hasAssignAfterBracketStr(s, end) {
					body := s[i+1 : end-1]
					if elideInPlace {
						if depth < maxRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "<>") {
							subBudget := len(body)*16 + 1024
							inner := stripInlineRedirectionsBudget(body, keepPlainInput, false, depth+1, &subBudget, true, true, ex)
							if inner != body {
								changed = true
							}
							out.WriteByte('[')
							out.WriteString(inner)
							out.WriteByte(']')
						} else {
							out.WriteString(s[i:end])
						}
					} else if depth < maxRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "$`") && strings.ContainsAny(body, "<>") {
						subBudget := len(body)*16 + 1024
						inner := stripArithBodyBudget(body, keepPlainInput, false, depth+1, &subBudget, false, ex)
						if inner != body {
							changed = true
						}
						out.WriteByte('[')
						out.WriteString(inner)
						out.WriteByte(']')
					} else {
						out.WriteString(s[i:end])
					}
					wordState = assignWordAssign
					inTimePrefix = false
					prevWasSep = false
					i = end
					continue
				}
			}
		case '`':
			if end, ok, _ := sc.scanBacktick(i + 1); ok {
				rawBody := s[i+1 : end-1]
				if depth < maxRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(rawBody, "<>") {
					body := unescapePOSIXBacktick(rawBody, inDouble)
					subBudget := len(body)*16 + 1024
					inner := stripInlineRedirectionsBudget(body, keepPlainInput, false, depth+1, &subBudget, false, elideInPlace, ex)
					if inner != body {
						changed = true
						out.WriteByte('`')
						out.WriteString(inner)
						out.WriteByte('`')
					} else {
						out.WriteString(s[i:end])
					}
				} else {
					out.WriteString(s[i:end])
				}
				if !inDouble {
					markNonAssignToken()
					prevWasSep = false
				}
				i = end
				continue
			}
		case '$':
			if i+1 < len(s) && s[i+1] == '$' {
				out.WriteString("$$")
				if !inDouble {
					markNonAssignToken()
					prevWasSep = false
				}
				i += 2
				continue
			}
			if i+2 < len(s) && s[i+1] == '(' && s[i+2] == '(' {
				if endIdx, ok, _ := sc.scanArithSubst(i+3, 1); ok {
					body := s[i+3 : endIdx-2]
					if depth < maxRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "$`") && strings.ContainsAny(body, "<>") {
						subBudget := len(body)*16 + 1024
						inner := stripArithBodyBudget(body, keepPlainInput, false, depth+1, &subBudget, elideInPlace, ex)
						if inner != body {
							changed = true
						}
						out.WriteString("$((")
						out.WriteString(inner)
						out.WriteString("))")
					} else {
						out.WriteString(s[i:endIdx])
					}
					if !inDouble {
						markNonAssignToken()
						prevWasSep = false
					}
					i = endIdx
					continue
				}
			}
			if i+1 < len(s) && s[i+1] == '(' {
				if end, ok, _ := sc.scanCmdSubst(i+2, 1); ok {
					body := s[i+2 : end-1]
					if depth < maxRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "<>") {
						subBudget := len(body)*16 + 1024
						inner := stripInlineRedirectionsBudget(body, keepPlainInput, false, depth+1, &subBudget, false, elideInPlace, ex)
						if inner != body {
							changed = true
						}
						out.WriteString("$(")
						out.WriteString(inner)
						out.WriteByte(')')
					} else {
						out.WriteString(s[i:end])
					}
					if !inDouble {
						markNonAssignToken()
						prevWasSep = false
					}
					i = end
					continue
				}
			}
			if i+1 < len(s) && s[i+1] == '[' {
				if end, ok, _ := sc.scanBracketSubscript(i+2, 1); ok {
					body := s[i+2 : end-1]
					if depth < maxRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "$`") && strings.ContainsAny(body, "<>") {
						subBudget := len(body)*16 + 1024
						inner := stripArithBodyBudget(body, keepPlainInput, false, depth+1, &subBudget, elideInPlace, ex)
						if inner != body {
							changed = true
						}
						out.WriteString("$[")
						out.WriteString(inner)
						out.WriteByte(']')
					} else {
						out.WriteString(s[i:end])
					}
					if !inDouble {
						markNonAssignToken()
						prevWasSep = false
					}
					i = end
					continue
				}
			}
			if i+1 < len(s) && s[i+1] == '{' {
				if end, ok, _ := sc.scanParamExp(i+2, 1, inDouble); ok {
					body := s[i+2 : end-1]
					if depth < maxRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "$`") && strings.ContainsAny(body, "<>") {
						subBudget := len(body)*16 + 1024
						inner := stripArithBodyBudget(body, keepPlainInput, inDouble, depth+1, &subBudget, elideInPlace, ex)
						if inner != body {
							changed = true
						}
						out.WriteString("${")
						out.WriteString(inner)
						out.WriteByte('}')
					} else {
						out.WriteString(s[i:end])
					}
					if !inDouble {
						markNonAssignToken()
						prevWasSep = false
					}
					i = end
					continue
				}
			}
			if !inDouble {
				if i+1 < len(s) && s[i+1] == '\'' {
					if end, ok, _ := sc.scanANSICQuoted(i + 2); ok {
						out.WriteString(s[i:end])
						markNonAssignToken()
						prevWasSep = false
						i = end
						continue
					}
				} else if i+1 < len(s) && s[i+1] == '"' {
					if end, ok, _ := sc.scanDoubleQuoted(i+2, 1); ok {
						body := s[i+2 : end-1]
						if elideInPlace {
							if depth < maxRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "<>") {
								unescapedBody := unescapeDoubleQuotedShell(body)
								subBudget := len(unescapedBody)*16 + 1024
								inner := stripInlineRedirectionsBudget(unescapedBody, keepPlainInput, false, depth+1, &subBudget, false, true, ex)
								if inner != unescapedBody {
									changed = true
									out.WriteByte('"')
									out.WriteString(inner)
									out.WriteByte('"')
								} else {
									out.WriteString(s[i:end])
								}
							} else {
								out.WriteString(s[i:end])
							}
						} else if depth < maxRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "$`") && strings.ContainsAny(body, "<>") {
							subBudget := len(body)*16 + 1024
							inner := stripInlineRedirectionsBudget(body, keepPlainInput, true, depth+1, &subBudget, false, false, ex)
							if inner != body {
								changed = true
							}
							out.WriteString(`$"`)
							out.WriteString(inner)
							out.WriteByte('"')
						} else {
							out.WriteString(s[i:end])
						}
						markNonAssignToken()
						prevWasSep = false
						i = end
						continue
					}
				}
			}
		case '\'':
			if !inDouble {
				if end, ok, _ := sc.scanSingleQuoted(i + 1); ok {
					body := s[i+1 : end-1]
					if depth < maxRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "<>") {
						subBudget := len(body)*16 + 1024
						inner := stripInlineRedirectionsBudget(body, keepPlainInput, false, depth+1, &subBudget, false, elideInPlace, ex)
						if inner != body {
							changed = true
						}
						out.WriteByte('\'')
						out.WriteString(inner)
						out.WriteByte('\'')
					} else {
						out.WriteString(s[i:end])
					}
					markNonAssignToken()
					prevWasSep = false
					i = end
					continue
				}
			}
		case '"':
			if end, ok, _ := sc.scanDoubleQuoted(i+1, 1); ok {
				body := s[i+1 : end-1]
				if elideInPlace {
					if depth < maxRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "<>") {
						unescapedBody := unescapeDoubleQuotedShell(body)
						subBudget := len(unescapedBody)*16 + 1024
						inner := stripInlineRedirectionsBudget(unescapedBody, keepPlainInput, false, depth+1, &subBudget, false, true, ex)
						if inner != unescapedBody {
							changed = true
							out.WriteByte('"')
							out.WriteString(inner)
							out.WriteByte('"')
						} else {
							out.WriteString(s[i:end])
						}
					} else {
						out.WriteString(s[i:end])
					}
				} else if depth < maxRedirQuoteDepth && !sc.budgetExceeded() && strings.ContainsAny(body, "$`") && strings.ContainsAny(body, "<>") {
					subBudget := len(body)*16 + 1024
					inner := stripInlineRedirectionsBudget(body, keepPlainInput, true, depth+1, &subBudget, false, false, ex)
					if inner != body {
						changed = true
					}
					out.WriteByte('"')
					out.WriteString(inner)
					out.WriteByte('"')
				} else {
					out.WriteString(s[i:end])
				}
				if !inDouble {
					markNonAssignToken()
					prevWasSep = false
				}
				i = end
				continue
			}
		}
		if !inDouble {
			if prevWasSep && inAssignPos && wordState == assignWordIdle {
				if inTimePrefix {
					if matchReservedWordStrAt(s, i, "-p", true) {
						out.WriteString("-p")
						prevWasSep = false
						i += 2
						continue
					}
					if matchReservedWordStrAt(s, i, "--", true) {
						out.WriteString("--")
						inTimePrefix = false
						prevWasSep = false
						i += 2
						continue
					}
					inTimePrefix = false
				}
				if !inDeclBuiltin {
					if kwLen := matchDeclBuiltinStr(s, i); kwLen > 0 {
						out.WriteString(s[i : i+kwLen])
						inDeclBuiltin = true
						inAssignPos = true
						wordState = assignWordIdle
						prevWasSep = false
						i += kwLen
						continue
					}
					if matchReservedWordStrAt(s, i, "time", true) {
						out.WriteString("time")
						inAssignPos = true
						inTimePrefix = true
						wordState = assignWordIdle
						prevWasSep = false
						i += 4
						continue
					}
					if matchReservedWordStrAt(s, i, "coproc", true) {
						out.WriteString("coproc")
						inAssignPos = true
						wordState = assignWordIdle
						prevWasSep = false
						i += 6
						continue
					}
					if kwLen := matchCmdIntroducerStr(s, i); kwLen > 0 {
						out.WriteString(s[i : i+kwLen])
						inAssignPos = true
						wordState = assignWordIdle
						prevWasSep = false
						i += kwLen
						continue
					}
				}
			}
			b := s[i]
			if inAssignPos {
				switch wordState {
				case assignWordIdle:
					if isIdentStart(b) {
						wordState = assignWordIdent
					} else {
						wordState = assignWordOther
					}
				case assignWordIdent:
					if isIdentChar(b) {
						// stay assignWordIdent
					} else if b == '=' || (b == '+' && i+1 < len(s) && s[i+1] == '=') {
						wordState = assignWordAssign
					} else {
						wordState = assignWordOther
					}
				}
			}
			inTimePrefix = false
			prevWasSep = false
		}
		out.WriteByte(s[i])
		i++
	}
	if !changed {
		return s
	}
	return out.String()
}

// stripInlineRedirections returns a companion copy of s with POSIX/Bash inline redirections
// (e.g. `<&0`, `>&1`, `2>/dev/null`, `</etc/hosts`, `<<<"a\"x b"`, `<<<$'a b'`, `<<<$((1 + 1))`,
// `2>$(echo /dev/null)`, `<<<${x:-a b}`, `{a[0]}>/dev/null`, `&>/dev/null`) elided to spaces,
// while preserving `<(` / `>(` process substitutions, `|&`, and digits belonging to command names (`python3<&0`).
func stripInlineRedirections(s string) string {
	return stripInlineRedirectionsDepthMode(s, false, 0, false)
}

func stripInlineRedirectionsKeepInput(s string) string {
	return stripInlineRedirectionsDepthMode(s, true, 0, false)
}

func stripInlineRedirectionsInPlace(s string) string {
	return stripInlineRedirectionsDepthMode(s, false, 0, true)
}

func stripInlineRedirectionsInPlaceKeepInput(s string) string {
	return stripInlineRedirectionsDepthMode(s, true, 0, true)
}

func stripInlineRedirectionsPerLine(s string, keepPlainInput bool) string {
	return stripInlineRedirectionsPerLineMode(s, keepPlainInput, false)
}

func stripInlineRedirectionsPerLineMode(s string, keepPlainInput bool, elideInPlace bool) string {
	lines := strings.Split(s, "\n")
	changed := false
	for i, line := range lines {
		if elided := stripInlineRedirectionsDepthMode(line, keepPlainInput, 0, elideInPlace); elided != line {
			lines[i] = elided
			changed = true
		}
	}
	if !changed {
		return s
	}
	return strings.Join(lines, "\n")
}

// collapseQuotedNewlines returns a companion view of s where raw '\n' and '\r' inside
// single quotes ('...'), ANSI-C quotes ($'...'), double quotes ("..." / $"..."),
// parameter expansions (${...}), and arithmetic expansions ($((...)) / $[...]) are
// replaced with ASCII space ' ' — while leaving unquoted newlines, newlines directly inside
// $(...) / `...` command substitutions, and heredoc bodies (<< / <<-) untouched.
func collapseQuotedNewlines(s string) string {
	lastNL := strings.LastIndexAny(s, "\n\r")
	if lastNL < 0 || !strings.ContainsAny(s, "'\"$`") {
		return s
	}
	firstOpen := strings.IndexAny(s, "'\"{$`")
	if firstOpen < 0 || lastNL < firstOpen {
		return s
	}
	budget := len(s)*16 + 4096
	sc := newRedirScannerWithBudget(s, &budget)
	type cqCtx uint8
	const (
		cqNormal cqCtx = iota
		cqDouble
		cqCmdSubst
		cqParen
		cqParenEmpty
		cqCaseHeader
		cqCaseHeaderWord
		cqCasePattern
		cqCaseBody
		cqParamSubst
		cqParamSubstDouble
		cqBacktick
		cqBacktickDouble
		cqArithSubst
		cqArithCmd
		cqArithBracket
		cqAssignBracket
	)
	type cqFrame struct {
		ctx             cqCtx
		heredocBase     int
		arithParenDepth int
		arithBrackDepth int
		outerAssignPos  bool
		outerDecl       bool
		outerWordState  uint8
	}
	isCQArith := func(c cqCtx) bool {
		return c == cqArithSubst || c == cqArithCmd || c == cqArithBracket || c == cqAssignBracket
	}
	isCQCmd := func(c cqCtx) bool {
		return c == cqNormal || c == cqCmdSubst || c == cqParen || c == cqParenEmpty || c == cqCaseBody || c == cqBacktick || c == cqBacktickDouble
	}
	stack := make([]cqFrame, 0, 8)
	topCtx := func() cqCtx {
		if len(stack) == 0 {
			return cqNormal
		}
		return stack[len(stack)-1].ctx
	}
	setTopCtx := func(c cqCtx) {
		if len(stack) > 0 {
			stack[len(stack)-1].ctx = c
		}
	}
	pushFrame := func(f cqFrame) {
		if len(stack) < maxRedirScanDepth {
			stack = append(stack, f)
		}
	}
	popFrame := func() (cqFrame, bool) {
		if len(stack) == 0 {
			return cqFrame{}, false
		}
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		return f, true
	}
	curHeredocBase := func() int {
		for k := len(stack) - 1; k >= 0; k-- {
			if stack[k].heredocBase >= 0 {
				return stack[k].heredocBase
			}
		}
		return 0
	}
	markCaseHeaderWord := func() {
		if topCtx() == cqCaseHeader {
			setTopCtx(cqCaseHeaderWord)
		}
	}
	markNonEmptyParen := func() {
		if topCtx() == cqParenEmpty {
			setTopCtx(cqParen)
		}
	}

	var out strings.Builder
	out.Grow(len(s))
	changed := false
	var pendingHeredocs []heredocSpec
	atCmdStart := true
	prefixMode := prefixNone
	inAssignPos := true
	inDeclBuiltin := false
	wordState := assignWordIdle
	prevWasSep := true
	resetAssignCmdStart := func() {
		inAssignPos = true
		inDeclBuiltin = false
		wordState = assignWordIdle
	}
	markNonAssign := func() {
		if wordState != assignWordAssign {
			wordState = assignWordOther
		}
	}

	for i := 0; i < len(s); {
		top := topCtx()
		if top == cqDouble || top == cqParamSubstDouble {
			switch s[i] {
			case '\\':
				if i+2 < len(s) && s[i+1] == '\r' && s[i+2] == '\n' {
					out.WriteString(s[i : i+3])
					i += 3
					continue
				}
				if i+1 < len(s) && s[i+1] == '\n' {
					out.WriteString(s[i : i+2])
					i += 2
					continue
				}
				if i+1 < len(s) {
					out.WriteString(s[i : i+2])
					i += 2
					continue
				}
			case '$':
				if i+1 < len(s) {
					if s[i+1] == '$' {
						out.WriteString("$$")
						i += 2
						continue
					}
					if s[i+1] == '(' {
						if i+2 < len(s) && s[i+2] == '(' {
							if _, ok, _ := sc.scanArithSubst(i+3, 1); ok {
								out.WriteString("$((")
								pushFrame(cqFrame{
									ctx:            cqArithSubst,
									heredocBase:    -1,
									outerAssignPos: inAssignPos,
									outerDecl:      inDeclBuiltin,
									outerWordState: wordState,
								})
								prevWasSep = true
								i += 3
								continue
							}
						}
						out.WriteString("$(")
						pushFrame(cqFrame{
							ctx:            cqCmdSubst,
							heredocBase:    len(pendingHeredocs),
							outerAssignPos: inAssignPos,
							outerDecl:      inDeclBuiltin,
							outerWordState: wordState,
						})
						atCmdStart = true
						prefixMode = prefixNone
						resetAssignCmdStart()
						prevWasSep = true
						i += 2
						continue
					}
					if s[i+1] == '[' {
						if _, ok, _ := sc.scanBracketSubscript(i+2, 1); ok {
							out.WriteString("$[")
							pushFrame(cqFrame{
								ctx:            cqArithBracket,
								heredocBase:    -1,
								outerAssignPos: inAssignPos,
								outerDecl:      inDeclBuiltin,
								outerWordState: wordState,
							})
							prevWasSep = true
							i += 2
							continue
						}
					}
					if s[i+1] == '{' {
						out.WriteString("${")
						pushFrame(cqFrame{ctx: cqParamSubstDouble, heredocBase: -1})
						i += 2
						continue
					}
				}
			case '`':
				out.WriteByte('`')
				pushFrame(cqFrame{
					ctx:            cqBacktickDouble,
					heredocBase:    len(pendingHeredocs),
					outerAssignPos: inAssignPos,
					outerDecl:      inDeclBuiltin,
					outerWordState: wordState,
				})
				atCmdStart = true
				prefixMode = prefixNone
				resetAssignCmdStart()
				prevWasSep = true
				i++
				continue
			case '"':
				out.WriteByte('"')
				if top == cqDouble {
					if popped, ok := popFrame(); ok {
						inAssignPos = popped.outerAssignPos
						inDeclBuiltin = popped.outerDecl
						wordState = popped.outerWordState
					}
					atCmdStart = false
					prefixMode = prefixNone
					prevWasSep = false
				} else if _, ok, _ := sc.scanDoubleQuoted(i+1, 1); ok {
					pushFrame(cqFrame{
						ctx:            cqDouble,
						heredocBase:    -1,
						outerAssignPos: inAssignPos,
						outerDecl:      inDeclBuiltin,
						outerWordState: wordState,
					})
				}
				i++
				continue
			case '}':
				if top == cqParamSubstDouble {
					out.WriteByte('}')
					popFrame()
					i++
					continue
				}
			case '\n', '\r':
				out.WriteByte(' ')
				changed = true
				i++
				continue
			}
			out.WriteByte(s[i])
			i++
			continue
		}

		switch s[i] {
		case ' ', '\t', '\r':
			if s[i] == '\r' && (top == cqParamSubst || top == cqArithSubst || top == cqArithBracket) {
				out.WriteByte(' ')
				changed = true
				i++
				continue
			}
			if isCQCmd(top) {
				switch prefixMode {
				case prefixFunctionWord:
					prefixMode = prefixNone
					atCmdStart = true
					resetAssignCmdStart()
				case prefixCoprocName:
					prefixMode = prefixCoprocAfterName
					atCmdStart = false
					inAssignPos = false
					inDeclBuiltin = false
					wordState = assignWordIdle
				default:
					if (wordState == assignWordIdent || wordState == assignWordOther) && !inDeclBuiltin {
						inAssignPos = false
					}
					wordState = assignWordIdle
				}
			}
			prevWasSep = true
			out.WriteByte(s[i])
			i++
			continue
		case ';':
			prefixMode = prefixNone
			if top == cqCaseBody {
				if i+2 < len(s) && s[i+1] == ';' && s[i+2] == '&' {
					out.WriteString(";;&")
					setTopCtx(cqCasePattern)
					atCmdStart = true
					inAssignPos = false
					inDeclBuiltin = false
					wordState = assignWordIdle
					prevWasSep = true
					i += 3
					continue
				}
				if i+1 < len(s) && (s[i+1] == ';' || s[i+1] == '&') {
					out.WriteString(s[i : i+2])
					setTopCtx(cqCasePattern)
					atCmdStart = true
					inAssignPos = false
					inDeclBuiltin = false
					wordState = assignWordIdle
					prevWasSep = true
					i += 2
					continue
				}
			}
			if isCQCmd(top) {
				atCmdStart = true
				resetAssignCmdStart()
			}
			prevWasSep = true
			out.WriteByte(';')
			i++
			continue
		case '|', '&':
			prefixMode = prefixNone
			if top == cqCasePattern {
				atCmdStart = false
				inAssignPos = false
				inDeclBuiltin = false
				wordState = assignWordIdle
			} else if isCQCmd(top) {
				atCmdStart = true
				resetAssignCmdStart()
			}
			prevWasSep = true
			out.WriteByte(s[i])
			i++
			continue
		case '\\':
			if i+2 < len(s) && s[i+1] == '\r' && s[i+2] == '\n' {
				out.WriteString(s[i : i+3])
				i += 3
				continue
			}
			if i+1 < len(s) && s[i+1] == '\n' {
				out.WriteString(s[i : i+2])
				i += 2
				continue
			}
			if i+1 < len(s) {
				out.WriteString(s[i : i+2])
				markCaseHeaderWord()
				markNonEmptyParen()
				atCmdStart = false
				prefixMode = prefixNone
				if isCQCmd(top) {
					markNonAssign()
				}
				prevWasSep = false
				i += 2
				continue
			}
		case '#':
			prefixMode = prefixNone
			if top != cqParamSubst && !isCQArith(top) && prevWasSep {
				j := i + 1
				for j < len(s) && s[j] != '\n' {
					j++
				}
				out.WriteString(s[i:j])
				prevWasSep = true
				i = j
				continue
			}
		case '`':
			out.WriteByte('`')
			if top == cqBacktick || top == cqBacktickDouble {
				if popped, ok := popFrame(); ok {
					if popped.heredocBase >= 0 && popped.heredocBase < len(pendingHeredocs) {
						pendingHeredocs = pendingHeredocs[:popped.heredocBase]
					}
					inAssignPos = popped.outerAssignPos
					inDeclBuiltin = popped.outerDecl
					wordState = popped.outerWordState
				}
				atCmdStart = false
				prefixMode = prefixNone
				prevWasSep = false
			} else {
				markCaseHeaderWord()
				markNonEmptyParen()
				if isCQCmd(top) {
					markNonAssign()
				}
				pushFrame(cqFrame{
					ctx:            cqBacktick,
					heredocBase:    len(pendingHeredocs),
					outerAssignPos: inAssignPos,
					outerDecl:      inDeclBuiltin,
					outerWordState: wordState,
				})
				atCmdStart = true
				prefixMode = prefixNone
				resetAssignCmdStart()
				prevWasSep = true
			}
			i++
			continue
		case '\'':
			markCaseHeaderWord()
			markNonEmptyParen()
			atCmdStart = false
			prefixMode = prefixNone
			if isCQCmd(top) {
				markNonAssign()
			}
			prevWasSep = false
			if end, ok, _ := sc.scanSingleQuoted(i + 1); ok {
				out.WriteByte('\'')
				for k := i + 1; k < end-1; k++ {
					if s[k] == '\n' || s[k] == '\r' {
						out.WriteByte(' ')
						changed = true
					} else {
						out.WriteByte(s[k])
					}
				}
				out.WriteByte('\'')
				i = end
				continue
			}
			out.WriteByte('\'')
			i++
			continue
		case '"':
			out.WriteByte('"')
			markCaseHeaderWord()
			markNonEmptyParen()
			atCmdStart = false
			prefixMode = prefixNone
			if isCQCmd(top) {
				markNonAssign()
			}
			prevWasSep = false
			if _, ok, _ := sc.scanDoubleQuoted(i+1, 1); ok {
				pushFrame(cqFrame{
					ctx:            cqDouble,
					heredocBase:    -1,
					outerAssignPos: inAssignPos,
					outerDecl:      inDeclBuiltin,
					outerWordState: wordState,
				})
			}
			i++
			continue
		case '$':
			markCaseHeaderWord()
			markNonEmptyParen()
			atCmdStart = false
			prefixMode = prefixNone
			if isCQCmd(top) {
				markNonAssign()
			}
			if i+1 < len(s) {
				switch s[i+1] {
				case '$':
					out.WriteString("$$")
					prevWasSep = false
					i += 2
					continue
				case '\'':
					prevWasSep = false
					if end, ok, _ := sc.scanANSICQuoted(i + 2); ok {
						out.WriteString("$'")
						for k := i + 2; k < end-1; {
							if s[k] == '\\' && k+1 < end-1 {
								if s[k+1] == '\n' || s[k+1] == '\r' {
									out.WriteByte('\\')
									out.WriteByte(' ')
									changed = true
									k += 2
									continue
								}
								out.WriteString(s[k : k+2])
								k += 2
								continue
							}
							if s[k] == '\n' || s[k] == '\r' {
								out.WriteByte(' ')
								changed = true
								k++
								continue
							}
							out.WriteByte(s[k])
							k++
						}
						out.WriteByte('\'')
						i = end
						continue
					}
					out.WriteString("$'")
					i += 2
					continue
				case '"':
					out.WriteString(`$"`)
					prevWasSep = false
					if _, ok, _ := sc.scanDoubleQuoted(i+2, 1); ok {
						pushFrame(cqFrame{
							ctx:            cqDouble,
							heredocBase:    -1,
							outerAssignPos: inAssignPos,
							outerDecl:      inDeclBuiltin,
							outerWordState: wordState,
						})
					}
					i += 2
					continue
				case '(':
					if i+2 < len(s) && s[i+2] == '(' {
						if _, ok, _ := sc.scanArithSubst(i+3, 1); ok {
							out.WriteString("$((")
							pushFrame(cqFrame{
								ctx:            cqArithSubst,
								heredocBase:    -1,
								outerAssignPos: inAssignPos,
								outerDecl:      inDeclBuiltin,
								outerWordState: wordState,
							})
							prevWasSep = true
							i += 3
							continue
						}
					}
					out.WriteString("$(")
					pushFrame(cqFrame{
						ctx:            cqCmdSubst,
						heredocBase:    len(pendingHeredocs),
						outerAssignPos: inAssignPos,
						outerDecl:      inDeclBuiltin,
						outerWordState: wordState,
					})
					atCmdStart = true
					prefixMode = prefixNone
					resetAssignCmdStart()
					prevWasSep = true
					i += 2
					continue
				case '[':
					if _, ok, _ := sc.scanBracketSubscript(i+2, 1); ok {
						out.WriteString("$[")
						pushFrame(cqFrame{
							ctx:            cqArithBracket,
							heredocBase:    -1,
							outerAssignPos: inAssignPos,
							outerDecl:      inDeclBuiltin,
							outerWordState: wordState,
						})
						prevWasSep = true
						i += 2
						continue
					}
				case '{':
					out.WriteString("${")
					pushFrame(cqFrame{
						ctx:            cqParamSubst,
						heredocBase:    -1,
						outerAssignPos: inAssignPos,
						outerDecl:      inDeclBuiltin,
						outerWordState: wordState,
					})
					prevWasSep = false
					i += 2
					continue
				}
			}
			prevWasSep = false
			out.WriteByte('$')
			i++
			continue
		case '(':
			wasPrefixFor := (prefixMode == prefixFor)
			prefixMode = prefixNone
			if top == cqArithSubst || top == cqArithCmd {
				stack[len(stack)-1].arithParenDepth++
				out.WriteByte('(')
				prevWasSep = true
				i++
				continue
			}
			if top == cqArithBracket || top == cqAssignBracket {
				out.WriteByte('(')
				prevWasSep = true
				i++
				continue
			}
			if isCQCmd(top) && i+1 < len(s) && s[i+1] == '(' {
				isFor := wasPrefixFor || precededByForKeywordStr(s, i)
				if isFor || atCmdStart || prevWasSep || i == 0 || isRedirPrefixDelim(s[i-1]) {
					if endIdx, ok, _ := sc.scanArithDoubleParen(i, isFor, 1); ok {
						markNonEmptyParen()
						body := s[i+2 : endIdx-2]
						if !strings.ContainsAny(body, "'\"$") || !strings.ContainsAny(body, "\n\r") {
							out.WriteString(s[i:endIdx])
							atCmdStart = false
							inAssignPos = false
							inDeclBuiltin = false
							wordState = assignWordIdle
							prevWasSep = true
							i = endIdx
							continue
						}
						out.WriteString("((")
						pushFrame(cqFrame{
							ctx:            cqArithCmd,
							heredocBase:    -1,
							outerAssignPos: false,
							outerDecl:      false,
							outerWordState: assignWordIdle,
						})
						atCmdStart = false
						prevWasSep = true
						i += 2
						continue
					}
				}
			}
			if top == cqCasePattern {
				if atCmdStart {
					out.WriteByte('(')
					atCmdStart = false
					inAssignPos = false
					inDeclBuiltin = false
					wordState = assignWordIdle
					prevWasSep = true
					i++
					continue
				}
				out.WriteByte('(')
				pushFrame(cqFrame{ctx: cqParen, heredocBase: -1})
				atCmdStart = true
				resetAssignCmdStart()
				prevWasSep = true
				i++
				continue
			}
			out.WriteByte('(')
			if isCQCmd(top) {
				markNonEmptyParen()
				pushFrame(cqFrame{ctx: cqParenEmpty, heredocBase: -1})
				atCmdStart = true
				resetAssignCmdStart()
			}
			prevWasSep = true
			i++
			continue
		case ')':
			prefixMode = prefixNone
			if top == cqArithSubst || top == cqArithCmd {
				if stack[len(stack)-1].arithParenDepth > 0 {
					stack[len(stack)-1].arithParenDepth--
					out.WriteByte(')')
					prevWasSep = false
					i++
					continue
				}
				if i+1 < len(s) && s[i+1] == ')' {
					popped, _ := popFrame()
					out.WriteString("))")
					inAssignPos = popped.outerAssignPos
					inDeclBuiltin = popped.outerDecl
					wordState = popped.outerWordState
					atCmdStart = false
					prevWasSep = (popped.ctx == cqArithCmd)
					i += 2
					continue
				}
			}
			if top == cqArithBracket || top == cqAssignBracket {
				out.WriteByte(')')
				prevWasSep = false
				i++
				continue
			}
			out.WriteByte(')')
			if top == cqCasePattern {
				setTopCtx(cqCaseBody)
				atCmdStart = true
				resetAssignCmdStart()
				prevWasSep = true
			} else if top == cqParenEmpty {
				popFrame()
				atCmdStart = true
				resetAssignCmdStart()
				prevWasSep = true
			} else if top == cqParen {
				popFrame()
				atCmdStart = false
				inAssignPos = false
				inDeclBuiltin = false
				wordState = assignWordIdle
				prevWasSep = true
			} else if top == cqCmdSubst {
				if popped, ok := popFrame(); ok {
					if popped.heredocBase >= 0 && popped.heredocBase < len(pendingHeredocs) {
						pendingHeredocs = pendingHeredocs[:popped.heredocBase]
					}
					inAssignPos = popped.outerAssignPos
					inDeclBuiltin = popped.outerDecl
					wordState = popped.outerWordState
				}
				atCmdStart = false
				prevWasSep = false
			} else {
				atCmdStart = false
				resetAssignCmdStart()
				prevWasSep = true
			}
			i++
			continue
		case '}':
			out.WriteByte('}')
			if top == cqParamSubst {
				if popped, ok := popFrame(); ok {
					inAssignPos = popped.outerAssignPos
					inDeclBuiltin = popped.outerDecl
					wordState = popped.outerWordState
				}
			} else {
				markCaseHeaderWord()
				markNonEmptyParen()
			}
			atCmdStart = false
			prefixMode = prefixNone
			prevWasSep = false
			i++
			continue
		case '[':
			if top == cqArithBracket || top == cqAssignBracket {
				stack[len(stack)-1].arithBrackDepth++
				out.WriteByte('[')
				prevWasSep = false
				i++
				continue
			}
			if isCQCmd(top) && inAssignPos && wordState == assignWordIdent && !prevWasSep && isAssignArraySubscriptPrefixStr(s, i) {
				if end, ok, _ := sc.scanBracketSubscriptEx(i+1, 1, true); ok && hasAssignAfterBracketStr(s, end) {
					markNonEmptyParen()
					atCmdStart = false
					prefixMode = prefixNone
					body := s[i+1 : end-1]
					if !strings.ContainsAny(body, "'\"$") || !strings.ContainsAny(body, "\n\r") {
						out.WriteString(s[i:end])
						wordState = assignWordAssign
						prevWasSep = false
						i = end
						continue
					}
					out.WriteByte('[')
					pushFrame(cqFrame{
						ctx:            cqAssignBracket,
						heredocBase:    -1,
						outerAssignPos: inAssignPos,
						outerDecl:      inDeclBuiltin,
						outerWordState: assignWordAssign,
					})
					prevWasSep = true
					i++
					continue
				}
			}
		case ']':
			if top == cqArithBracket || top == cqAssignBracket {
				if stack[len(stack)-1].arithBrackDepth > 0 {
					stack[len(stack)-1].arithBrackDepth--
					out.WriteByte(']')
					prevWasSep = false
					i++
					continue
				}
				if popped, ok := popFrame(); ok {
					inAssignPos = popped.outerAssignPos
					inDeclBuiltin = popped.outerDecl
					wordState = popped.outerWordState
				}
				atCmdStart = false
				prefixMode = prefixNone
				out.WriteByte(']')
				prevWasSep = false
				i++
				continue
			}
		case '<', '>':
			if !isCQArith(top) && top != cqParamSubst && i+1 < len(s) && s[i+1] == '(' {
				markCaseHeaderWord()
				markNonEmptyParen()
				if isCQCmd(top) {
					markNonAssign()
				}
				out.WriteString(s[i : i+2])
				pushFrame(cqFrame{
					ctx:            cqCmdSubst,
					heredocBase:    len(pendingHeredocs),
					outerAssignPos: inAssignPos,
					outerDecl:      inDeclBuiltin,
					outerWordState: wordState,
				})
				atCmdStart = true
				prefixMode = prefixNone
				resetAssignCmdStart()
				prevWasSep = true
				i += 2
				continue
			}
			if s[i] == '<' && (isCQCmd(top) || top == cqCaseHeader || top == cqCaseHeaderWord) && i+1 < len(s) && s[i+1] == '<' {
				markCaseHeaderWord()
				markNonEmptyParen()
				atCmdStart = false
				prefixMode = prefixNone
				if i+2 < len(s) && s[i+2] == '<' {
					out.WriteString("<<<")
					markNonAssign()
					prevWasSep = false
					i += 3
					continue
				}
				opLen := 2
				if i+2 < len(s) && s[i+2] == '-' {
					opLen = 3
				}
				w := i + opLen
				for w < len(s) {
					if s[w] == ' ' || s[w] == '\t' {
						w++
						continue
					}
					if s[w] == '\\' && w+1 < len(s) && s[w+1] == '\n' {
						w += 2
						continue
					}
					if s[w] == '\\' && w+2 < len(s) && s[w+1] == '\r' && s[w+2] == '\n' {
						w += 3
						continue
					}
					break
				}
				if wordEnd, ok := sc.scanShellWord(w, 0); ok {
					if len(pendingHeredocs) < maxPendingHeredocs {
						pendingHeredocs = append(pendingHeredocs, heredocSpec{
							delim:     unquoteHeredocDelim(s[w:wordEnd]),
							stripTabs: opLen == 3,
						})
					}
					out.WriteString(s[i:wordEnd])
					markNonAssign()
					prevWasSep = false
					i = wordEnd
					continue
				}
			}
		case '\n':
			if top == cqParamSubst || top == cqArithSubst || top == cqArithBracket {
				out.WriteByte(' ')
				changed = true
				i++
				continue
			}
			out.WriteByte('\n')
			i++
			prefixMode = prefixNone
			if top != cqCasePattern && !isCQArith(top) {
				atCmdStart = true
				resetAssignCmdStart()
			} else {
				inAssignPos = false
				inDeclBuiltin = false
				wordState = assignWordIdle
			}
			prevWasSep = true
			if !isCQArith(top) {
				hdBase := curHeredocBase()
				if len(pendingHeredocs) > hdBase {
					for idx := hdBase; idx < len(pendingHeredocs) && i < len(s) && !sc.budgetExceeded(); idx++ {
						if _, endPos, found := findHeredocClose(&sc, i, pendingHeredocs[idx]); found {
							out.WriteString(s[i:endPos])
							i = endPos
						} else if top == cqNormal {
							out.WriteString(s[i:])
							i = len(s)
							break
						}
					}
					pendingHeredocs = pendingHeredocs[:hdBase]
				}
			}
			continue
		}
		if prevWasSep && top != cqParamSubst && !isCQArith(top) {
			if top == cqCaseHeaderWord && matchReservedWordStrAt(s, i, "in", false) {
				out.WriteString("in")
				setTopCtx(cqCasePattern)
				atCmdStart = true
				prefixMode = prefixNone
				inAssignPos = false
				inDeclBuiltin = false
				wordState = assignWordIdle
				prevWasSep = false
				i += 2
				continue
			}
			if isCQCmd(top) && prefixMode == prefixTime {
				if matchReservedWordStrAt(s, i, "-p", true) {
					markNonEmptyParen()
					out.WriteString("-p")
					atCmdStart = true
					prefixMode = prefixTime
					resetAssignCmdStart()
					prevWasSep = false
					i += 2
					continue
				}
				if matchReservedWordStrAt(s, i, "--", true) {
					markNonEmptyParen()
					out.WriteString("--")
					atCmdStart = true
					prefixMode = prefixNone
					resetAssignCmdStart()
					prevWasSep = false
					i += 2
					continue
				}
				prefixMode = prefixNone
			}
			if isCQCmd(top) && prefixMode == prefixCoprocAfterName {
				if matchReservedWordStrAt(s, i, "case", true) {
					markNonEmptyParen()
					out.WriteString("case")
					pushFrame(cqFrame{ctx: cqCaseHeader, heredocBase: -1})
					atCmdStart = false
					prefixMode = prefixNone
					inAssignPos = false
					inDeclBuiltin = false
					wordState = assignWordIdle
					prevWasSep = false
					i += 4
					continue
				}
				if matchReservedWordStrAt(s, i, "for", true) {
					markNonEmptyParen()
					out.WriteString("for")
					atCmdStart = false
					prefixMode = prefixFor
					inAssignPos = false
					inDeclBuiltin = false
					wordState = assignWordIdle
					prevWasSep = false
					i += 3
					continue
				}
				if kwLen := matchCmdIntroducerStr(s, i); kwLen > 0 {
					markNonEmptyParen()
					out.WriteString(s[i : i+kwLen])
					atCmdStart = true
					prefixMode = prefixNone
					resetAssignCmdStart()
					prevWasSep = false
					i += kwLen
					continue
				}
				prefixMode = prefixNone
			}
			if atCmdStart {
				if (top == cqCasePattern || top == cqCaseBody) && matchReservedWordStrAt(s, i, "esac", false) {
					out.WriteString("esac")
					popFrame()
					atCmdStart = false
					prefixMode = prefixNone
					inAssignPos = false
					inDeclBuiltin = false
					wordState = assignWordIdle
					prevWasSep = false
					i += 4
					continue
				}
				if isCQCmd(top) {
					if matchReservedWordStrAt(s, i, "case", true) {
						markNonEmptyParen()
						out.WriteString("case")
						pushFrame(cqFrame{ctx: cqCaseHeader, heredocBase: -1})
						atCmdStart = false
						prefixMode = prefixNone
						inAssignPos = false
						inDeclBuiltin = false
						wordState = assignWordIdle
						prevWasSep = false
						i += 4
						continue
					}
					if matchReservedWordStrAt(s, i, "for", true) {
						markNonEmptyParen()
						out.WriteString("for")
						atCmdStart = false
						prefixMode = prefixFor
						inAssignPos = false
						inDeclBuiltin = false
						wordState = assignWordIdle
						prevWasSep = false
						i += 3
						continue
					}
					if matchReservedWordStrAt(s, i, "function", true) {
						markNonEmptyParen()
						out.WriteString("function")
						atCmdStart = false
						prefixMode = prefixFunctionName
						inAssignPos = false
						inDeclBuiltin = false
						wordState = assignWordIdle
						prevWasSep = false
						i += 8
						continue
					}
					if matchReservedWordStrAt(s, i, "time", true) {
						markNonEmptyParen()
						out.WriteString("time")
						atCmdStart = true
						prefixMode = prefixTime
						resetAssignCmdStart()
						prevWasSep = false
						i += 4
						continue
					}
					if matchReservedWordStrAt(s, i, "coproc", true) {
						markNonEmptyParen()
						out.WriteString("coproc")
						atCmdStart = true
						prefixMode = prefixCoprocStart
						resetAssignCmdStart()
						prevWasSep = false
						i += 6
						continue
					}
					if kwLen := matchCmdIntroducerStr(s, i); kwLen > 0 {
						markNonEmptyParen()
						out.WriteString(s[i : i+kwLen])
						atCmdStart = true
						prefixMode = prefixNone
						resetAssignCmdStart()
						prevWasSep = false
						i += kwLen
						continue
					}
				}
			}
			if isCQCmd(top) && inAssignPos && !inDeclBuiltin && wordState == assignWordIdle {
				if kwLen := matchDeclBuiltinStr(s, i); kwLen > 0 {
					markNonEmptyParen()
					out.WriteString(s[i : i+kwLen])
					atCmdStart = false
					prefixMode = prefixNone
					inAssignPos = true
					inDeclBuiltin = true
					wordState = assignWordIdle
					prevWasSep = false
					i += kwLen
					continue
				}
			}
		}
		markCaseHeaderWord()
		markNonEmptyParen()
		b := s[i]
		if top == cqCasePattern {
			prefixMode = prefixNone
			atCmdStart = false
			inAssignPos = false
			inDeclBuiltin = false
			wordState = assignWordIdle
		} else if isCQCmd(top) {
			switch prefixMode {
			case prefixFunctionName:
				if !isShellWordSep(b) {
					prefixMode = prefixFunctionWord
				} else {
					prefixMode = prefixNone
				}
				atCmdStart = false
			case prefixFunctionWord:
				if isShellWordSep(b) {
					prefixMode = prefixNone
				}
				atCmdStart = false
			case prefixCoprocStart:
				if isIdentStart(b) {
					prefixMode = prefixCoprocName
				} else {
					prefixMode = prefixNone
				}
				atCmdStart = false
			case prefixCoprocName:
				if !isIdentChar(b) {
					prefixMode = prefixNone
				}
				atCmdStart = false
			default:
				prefixMode = prefixNone
				atCmdStart = false
			}
			if inAssignPos {
				switch wordState {
				case assignWordIdle:
					if isIdentStart(b) {
						wordState = assignWordIdent
					} else {
						wordState = assignWordOther
					}
				case assignWordIdent:
					if isIdentChar(b) {
						// stay assignWordIdent
					} else if b == '=' || (b == '+' && i+1 < len(s) && s[i+1] == '=') {
						wordState = assignWordAssign
					} else {
						wordState = assignWordOther
					}
				}
			}
		}
		prevWasSep = false
		out.WriteByte(b)
		i++
	}
	if !changed {
		return s
	}
	return out.String()
}

func hasShellArgMaskMetachar(body string) bool {
	return strings.ContainsAny(body, ";|&()`\n\r") || strings.Contains(body, "$[")
}

func isShellArgEscapedMetachar(b byte) bool {
	switch b {
	case ';', '|', '&', '(', ')', '`':
		return true
	default:
		return false
	}
}

// maskShellArgMetachars returns a companion view of s where shell metacharacters
// trapped inside argument tokens (quoted strings containing metacharacters or substitutions,
// command/arithmetic/process substitutions, parameter expansions with metacharacters, and
// backslash-escaped metacharacters) are replaced with a neutral placeholder '_' so
// argument-scanning rules are not prematurely terminated. Always evaluate the unmasked view FIRST.
func maskShellArgMetachars(s string) string {
	if !strings.ContainsAny(s, "'\"\\$`") && !strings.Contains(s, "<(") && !strings.Contains(s, ">(") {
		return s
	}
	budget := len(s)*16 + 4096
	sc := newRedirScannerWithBudget(s, &budget)
	var out strings.Builder
	out.Grow(len(s))
	changed := false
	var pendingHeredocs []heredocSpec
	inAssignPos := true
	inDeclBuiltin := false
	inTimePrefix := false
	wordState := assignWordIdle
	prevWasSep := true
	markNonAssign := func() {
		if wordState != assignWordAssign {
			wordState = assignWordOther
		}
		inTimePrefix = false
	}
	resetCmdStart := func() {
		inAssignPos = true
		inDeclBuiltin = false
		inTimePrefix = false
		wordState = assignWordIdle
	}

	for i := 0; i < len(s); {
		if sc.step(1) {
			out.WriteString(s[i:])
			break
		}
		switch s[i] {
		case ' ', '\t', '\r':
			if (wordState == assignWordIdent || wordState == assignWordOther) && !inDeclBuiltin {
				inAssignPos = false
			}
			wordState = assignWordIdle
			prevWasSep = true
			out.WriteByte(s[i])
			i++
			continue
		case '\n':
			out.WriteByte('\n')
			i++
			resetCmdStart()
			prevWasSep = true
			if len(pendingHeredocs) > 0 {
				for idx := 0; idx < len(pendingHeredocs) && i < len(s) && !sc.budgetExceeded(); idx++ {
					if _, endPos, found := findHeredocClose(&sc, i, pendingHeredocs[idx]); found {
						out.WriteString(s[i:endPos])
						i = endPos
					} else {
						out.WriteString(s[i:])
						i = len(s)
						break
					}
				}
				pendingHeredocs = pendingHeredocs[:0]
			}
			continue
		case ';', '|', '&':
			resetCmdStart()
			prevWasSep = true
			out.WriteByte(s[i])
			i++
			continue
		case '\\':
			if i+2 < len(s) && s[i+1] == '\r' && s[i+2] == '\n' {
				out.WriteString(s[i : i+3])
				i += 3
				continue
			}
			if i+1 < len(s) && s[i+1] == '\n' {
				out.WriteString(s[i : i+2])
				i += 2
				continue
			}
			if i+1 < len(s) {
				if isShellArgEscapedMetachar(s[i+1]) {
					out.WriteByte('_')
					changed = true
				} else {
					out.WriteString(s[i : i+2])
				}
				markNonAssign()
				prevWasSep = false
				i += 2
				continue
			}
		case '#':
			if prevWasSep {
				j := i + 1
				for j < len(s) && s[j] != '\n' {
					j++
				}
				out.WriteString(s[i:j])
				prevWasSep = true
				i = j
				continue
			}
		case '\'':
			markNonAssign()
			prevWasSep = false
			if end, ok, _ := sc.scanSingleQuoted(i + 1); ok {
				body := s[i+1 : end-1]
				if hasShellArgMaskMetachar(body) {
					out.WriteByte('_')
					changed = true
				} else {
					out.WriteString(s[i:end])
				}
				i = end
				continue
			}
			out.WriteByte('\'')
			i++
			continue
		case '"':
			markNonAssign()
			prevWasSep = false
			if end, ok, _ := sc.scanDoubleQuoted(i+1, 1); ok {
				body := s[i+1 : end-1]
				if hasShellArgMaskMetachar(body) {
					out.WriteByte('_')
					changed = true
				} else {
					out.WriteString(s[i:end])
				}
				i = end
				continue
			}
			out.WriteByte('"')
			i++
			continue
		case '`':
			markNonAssign()
			prevWasSep = false
			if end, ok, _ := sc.scanBacktick(i + 1); ok {
				out.WriteByte('_')
				changed = true
				i = end
				continue
			}
			out.WriteByte('`')
			i++
			continue
		case '$':
			markNonAssign()
			if i+1 < len(s) {
				switch s[i+1] {
				case '$':
					out.WriteString("$$")
					prevWasSep = false
					i += 2
					continue
				case '\'':
					prevWasSep = false
					if end, ok, _ := sc.scanANSICQuoted(i + 2); ok {
						body := s[i+2 : end-1]
						if hasShellArgMaskMetachar(body) {
							out.WriteByte('_')
							changed = true
						} else {
							out.WriteString(s[i:end])
						}
						i = end
						continue
					}
					out.WriteString("$'")
					i += 2
					continue
				case '"':
					prevWasSep = false
					if end, ok, _ := sc.scanDoubleQuoted(i+2, 1); ok {
						body := s[i+2 : end-1]
						if hasShellArgMaskMetachar(body) {
							out.WriteByte('_')
							changed = true
						} else {
							out.WriteString(s[i:end])
						}
						i = end
						continue
					}
					out.WriteString(`$"`)
					i += 2
					continue
				case '(':
					prevWasSep = false
					if i+2 < len(s) && s[i+2] == '(' {
						if end, ok, _ := sc.scanArithSubst(i+3, 1); ok {
							out.WriteByte('_')
							changed = true
							i = end
							continue
						}
					}
					if end, ok, _ := sc.scanCmdSubst(i+2, 1); ok {
						out.WriteByte('_')
						changed = true
						i = end
						continue
					}
					out.WriteString("$(")
					i += 2
					continue
				case '[':
					prevWasSep = false
					if end, ok, _ := sc.scanBracketSubscript(i+2, 1); ok {
						out.WriteByte('_')
						changed = true
						i = end
						continue
					}
				case '{':
					prevWasSep = false
					if end, ok, _ := sc.scanParamExp(i+2, 1, false); ok {
						body := s[i+2 : end-1]
						if hasShellArgMaskMetachar(body) {
							out.WriteByte('_')
							changed = true
						} else {
							out.WriteString(s[i:end])
						}
						i = end
						continue
					}
				}
			}
			prevWasSep = false
			out.WriteByte('$')
			i++
			continue
		case '(':
			if i+1 < len(s) && s[i+1] == '(' {
				isFor := precededByForKeywordStr(s, i)
				if isFor || prevWasSep || i == 0 || isRedirPrefixDelim(s[i-1]) {
					if endIdx, ok, _ := sc.scanArithDoubleParen(i, isFor, 1); ok {
						out.WriteString(s[i:endIdx])
						inAssignPos = false
						inDeclBuiltin = false
						inTimePrefix = false
						wordState = assignWordIdle
						prevWasSep = true
						i = endIdx
						continue
					}
				}
			}
			resetCmdStart()
			prevWasSep = true
			out.WriteByte('(')
			i++
			continue
		case ')':
			resetCmdStart()
			prevWasSep = true
			out.WriteByte(')')
			i++
			continue
		case '[':
			if inAssignPos && wordState == assignWordIdent && !prevWasSep && isAssignArraySubscriptPrefixStr(s, i) {
				if end, ok, _ := sc.scanBracketSubscriptEx(i+1, 1, true); ok && hasAssignAfterBracketStr(s, end) {
					out.WriteString(s[i:end])
					wordState = assignWordAssign
					inTimePrefix = false
					prevWasSep = false
					i = end
					continue
				}
			}
		case '<', '>':
			if i+1 < len(s) && s[i+1] == '(' {
				markNonAssign()
				prevWasSep = false
				if end, ok, _ := sc.scanCmdSubst(i+2, 1); ok {
					out.WriteByte('_')
					changed = true
					i = end
					continue
				}
				out.WriteString(s[i : i+2])
				i += 2
				continue
			}
			if s[i] == '<' && i+1 < len(s) && s[i+1] == '<' {
				if i+2 < len(s) && s[i+2] == '<' {
					out.WriteString("<<<")
					markNonAssign()
					prevWasSep = false
					i += 3
					continue
				}
				opLen := 2
				if i+2 < len(s) && s[i+2] == '-' {
					opLen = 3
				}
				w := i + opLen
				for w < len(s) {
					if s[w] == ' ' || s[w] == '\t' {
						w++
						continue
					}
					if s[w] == '\\' && w+1 < len(s) && s[w+1] == '\n' {
						w += 2
						continue
					}
					if s[w] == '\\' && w+2 < len(s) && s[w+1] == '\r' && s[w+2] == '\n' {
						w += 3
						continue
					}
					break
				}
				if wordEnd, ok := sc.scanShellWord(w, 0); ok {
					if len(pendingHeredocs) < maxPendingHeredocs {
						pendingHeredocs = append(pendingHeredocs, heredocSpec{
							delim:     unquoteHeredocDelim(s[w:wordEnd]),
							stripTabs: opLen == 3,
						})
					}
					out.WriteString(s[i:wordEnd])
					markNonAssign()
					prevWasSep = false
					i = wordEnd
					continue
				}
			}
		}
		if prevWasSep && inAssignPos && wordState == assignWordIdle {
			if inTimePrefix {
				if matchReservedWordStrAt(s, i, "-p", true) {
					out.WriteString("-p")
					prevWasSep = false
					i += 2
					continue
				}
				if matchReservedWordStrAt(s, i, "--", true) {
					out.WriteString("--")
					inTimePrefix = false
					prevWasSep = false
					i += 2
					continue
				}
				inTimePrefix = false
			}
			if !inDeclBuiltin {
				if kwLen := matchDeclBuiltinStr(s, i); kwLen > 0 {
					out.WriteString(s[i : i+kwLen])
					inDeclBuiltin = true
					inAssignPos = true
					wordState = assignWordIdle
					prevWasSep = false
					i += kwLen
					continue
				}
				if matchReservedWordStrAt(s, i, "time", true) {
					out.WriteString("time")
					inAssignPos = true
					inTimePrefix = true
					wordState = assignWordIdle
					prevWasSep = false
					i += 4
					continue
				}
				if matchReservedWordStrAt(s, i, "coproc", true) {
					out.WriteString("coproc")
					inAssignPos = true
					wordState = assignWordIdle
					prevWasSep = false
					i += 6
					continue
				}
				if kwLen := matchCmdIntroducerStr(s, i); kwLen > 0 {
					out.WriteString(s[i : i+kwLen])
					inAssignPos = true
					wordState = assignWordIdle
					prevWasSep = false
					i += kwLen
					continue
				}
			}
		}
		b := s[i]
		if inAssignPos {
			switch wordState {
			case assignWordIdle:
				if isIdentStart(b) {
					wordState = assignWordIdent
				} else {
					wordState = assignWordOther
				}
			case assignWordIdent:
				if isIdentChar(b) {
					// stay assignWordIdent
				} else if b == '=' || (b == '+' && i+1 < len(s) && s[i+1] == '=') {
					wordState = assignWordAssign
				} else {
					wordState = assignWordOther
				}
			}
		}
		inTimePrefix = false
		prevWasSep = false
		out.WriteByte(b)
		i++
	}
	if !changed {
		return s
	}
	return out.String()
}

const maxParamUnwrapDepth = 16

func parseParamDefaultBody(body string) (string, bool) {
	if len(body) < 2 {
		return "", false
	}
	p := 0
	skipLineCont := func() {
		for p < len(body) && body[p] == '\\' {
			if p+1 < len(body) && body[p+1] == '\n' {
				p += 2
				continue
			}
			if p+2 < len(body) && body[p+1] == '\r' && body[p+2] == '\n' {
				p += 3
				continue
			}
			break
		}
	}
	skipLineCont()
	if p >= len(body) {
		return "", false
	}
	switch {
	case isIdentStart(body[p]):
		p++
		for p < len(body) {
			skipLineCont()
			if p < len(body) && isIdentChar(body[p]) {
				p++
				continue
			}
			break
		}
		skipLineCont()
		if p < len(body) && body[p] == '[' {
			subBudget := len(body)*16 + 256
			subSc := newRedirScannerWithBudget(body, &subBudget)
			next, ok, _ := subSc.scanBracketSubscript(p+1, 1)
			if !ok {
				return "", false
			}
			p = next
		}
	case body[p] >= '0' && body[p] <= '9':
		p++
		for p < len(body) {
			skipLineCont()
			if p < len(body) && body[p] >= '0' && body[p] <= '9' {
				p++
				continue
			}
			break
		}
	case body[p] == '@' || body[p] == '*' || body[p] == '#' || body[p] == '?' || body[p] == '!' || body[p] == '-' || body[p] == '$':
		p++
	default:
		return "", false
	}
	skipLineCont()
	if p >= len(body) {
		return "", false
	}
	if body[p] == ':' {
		p++
		skipLineCont()
		if p >= len(body) {
			return "", false
		}
	}
	switch body[p] {
	case '-', '=', '+':
		return body[p+1:], true
	default:
		return "", false
	}
}

// unwrapParamDefaultExpansions returns a companion copy of s where POSIX/Bash
// `${param:?[-=+]word}` parameter expansions are replaced with their (recursively unwrapped)
// fallback/alternate `word`, while respecting single quotes, `$'...'`, escapes, `$$`,
// `#` comments (gated on separator position), and `<<`/`<<-` heredoc bodies.
func unwrapParamDefaultExpansions(s string) string {
	if !strings.Contains(s, "${") {
		return s
	}
	budget := len(s)*32 + 4096
	return unwrapParamDefaultExpansionsBudget(s, false, 0, &budget)
}

func unwrapParamDefaultExpansionsBudget(s string, inDouble bool, depth int, budget *int) string {
	if depth >= maxParamUnwrapDepth || *budget < 0 || !strings.Contains(s, "${") {
		return s
	}
	sc := newRedirScannerWithBudget(s, budget)
	var out strings.Builder
	out.Grow(len(s))
	changed := false
	var pendingHeredocs []heredocSpec
	inAssignPos := !inDouble
	inDeclBuiltin := false
	inTimePrefix := false
	wordState := assignWordIdle
	prevWasSep := true
	markNonAssign := func() {
		if wordState != assignWordAssign {
			wordState = assignWordOther
		}
		inTimePrefix = false
	}
	for i := 0; i < len(s); {
		if sc.step(1) {
			out.WriteString(s[i:])
			break
		}
		switch s[i] {
		case ' ', '\t', '\r':
			if !inDouble {
				if (wordState == assignWordIdent || wordState == assignWordOther) && !inDeclBuiltin {
					inAssignPos = false
				}
				wordState = assignWordIdle
				prevWasSep = true
			}
			out.WriteByte(s[i])
			i++
			continue
		case '\n':
			out.WriteByte('\n')
			i++
			if !inDouble {
				inAssignPos = true
				inDeclBuiltin = false
				inTimePrefix = false
				wordState = assignWordIdle
				prevWasSep = true
				if len(pendingHeredocs) > 0 {
					for len(pendingHeredocs) > 0 && i < len(s) && !sc.budgetExceeded() {
						spec := pendingHeredocs[0]
						pendingHeredocs = pendingHeredocs[1:]
						if _, endPos, found := findHeredocClose(&sc, i, spec); found {
							out.WriteString(s[i:endPos])
							i = endPos
						} else {
							out.WriteString(s[i:])
							i = len(s)
							break
						}
					}
					pendingHeredocs = pendingHeredocs[:0]
				}
			}
			continue
		case ';', '|', '&':
			if !inDouble {
				inAssignPos = true
				inDeclBuiltin = false
				inTimePrefix = false
				wordState = assignWordIdle
				prevWasSep = true
			}
			out.WriteByte(s[i])
			i++
			continue
		case '\\':
			if i+2 < len(s) && s[i+1] == '\r' && s[i+2] == '\n' {
				out.WriteString(s[i : i+3])
				i += 3
				continue
			}
			if i+1 < len(s) {
				if s[i+1] == '\n' {
					out.WriteString(s[i : i+2])
					i += 2
					continue
				}
				if !inDouble || s[i+1] == '"' || s[i+1] == '\\' || s[i+1] == '$' || s[i+1] == '`' {
					out.WriteString(s[i : i+2])
					if !inDouble {
						markNonAssign()
						prevWasSep = false
					}
					i += 2
					continue
				}
			}
		case '#':
			if !inDouble && prevWasSep {
				j := i + 1
				for j < len(s) && s[j] != '\n' {
					j++
				}
				out.WriteString(s[i:j])
				prevWasSep = true
				i = j
				continue
			}
		case '\'':
			if !inDouble {
				if end, ok, _ := sc.scanSingleQuoted(i + 1); ok {
					out.WriteString(s[i:end])
					markNonAssign()
					prevWasSep = false
					i = end
					continue
				}
			}
		case '"':
			if end, ok, _ := sc.scanDoubleQuoted(i+1, 1); ok {
				body := s[i+1 : end-1]
				inner := unwrapParamDefaultExpansionsBudget(body, true, depth+1, budget)
				if inner != body {
					changed = true
				}
				out.WriteByte('"')
				out.WriteString(inner)
				out.WriteByte('"')
				if !inDouble {
					markNonAssign()
					prevWasSep = false
				}
				i = end
				continue
			}
		case '`':
			if end, ok, _ := sc.scanBacktick(i + 1); ok {
				body := s[i+1 : end-1]
				inner := unwrapParamDefaultExpansionsBudget(body, false, depth+1, budget)
				if inner != body {
					changed = true
				}
				out.WriteByte('`')
				out.WriteString(inner)
				out.WriteByte('`')
				if !inDouble {
					markNonAssign()
					prevWasSep = false
				}
				i = end
				continue
			}
		case '(':
			if !inDouble {
				if i+1 < len(s) && s[i+1] == '(' {
					isFor := precededByForKeywordStr(s, i)
					if isFor || prevWasSep || i == 0 || isRedirPrefixDelim(s[i-1]) {
						if endIdx, ok, _ := sc.scanArithDoubleParen(i, isFor, 1); ok {
							body := s[i+2 : endIdx-2]
							inner := unwrapParamDefaultExpansionsBudget(body, false, depth+1, budget)
							if inner != body {
								changed = true
							}
							out.WriteString("((")
							out.WriteString(inner)
							out.WriteString("))")
							inAssignPos = false
							inDeclBuiltin = false
							inTimePrefix = false
							wordState = assignWordIdle
							prevWasSep = true
							i = endIdx
							continue
						}
					}
				}
				inAssignPos = true
				inDeclBuiltin = false
				inTimePrefix = false
				wordState = assignWordIdle
				prevWasSep = true
			}
			out.WriteByte('(')
			i++
			continue
		case ')':
			if !inDouble {
				inAssignPos = true
				inDeclBuiltin = false
				inTimePrefix = false
				wordState = assignWordIdle
				prevWasSep = true
			}
			out.WriteByte(')')
			i++
			continue
		case '[':
			if !inDouble && inAssignPos && wordState == assignWordIdent && !prevWasSep && isAssignArraySubscriptPrefixStr(s, i) {
				if end, ok, _ := sc.scanBracketSubscriptEx(i+1, 1, true); ok && hasAssignAfterBracketStr(s, end) {
					body := s[i+1 : end-1]
					inner := unwrapParamDefaultExpansionsBudget(body, false, depth+1, budget)
					if inner != body {
						changed = true
					}
					out.WriteByte('[')
					out.WriteString(inner)
					out.WriteByte(']')
					wordState = assignWordAssign
					inTimePrefix = false
					prevWasSep = false
					i = end
					continue
				}
			}
		case '<', '>':
			if !inDouble {
				if i+1 < len(s) && s[i+1] == '(' {
					if end, ok, _ := sc.scanCmdSubst(i+2, 1); ok {
						body := s[i+2 : end-1]
						inner := unwrapParamDefaultExpansionsBudget(body, false, depth+1, budget)
						if inner != body {
							changed = true
						}
						out.WriteByte(s[i])
						out.WriteByte('(')
						out.WriteString(inner)
						out.WriteByte(')')
						markNonAssign()
						prevWasSep = false
						i = end
						continue
					}
				}
				if s[i] == '<' && i+1 < len(s) && s[i+1] == '<' {
					if i+2 < len(s) && s[i+2] == '<' {
						out.WriteString("<<<")
						markNonAssign()
						prevWasSep = false
						i += 3
						continue
					}
					opLen := 2
					if i+2 < len(s) && s[i+2] == '-' {
						opLen = 3
					}
					w := i + opLen
					for w < len(s) {
						if s[w] == ' ' || s[w] == '\t' {
							w++
							continue
						}
						if s[w] == '\\' && w+1 < len(s) && s[w+1] == '\n' {
							w += 2
							continue
						}
						if s[w] == '\\' && w+2 < len(s) && s[w+1] == '\r' && s[w+2] == '\n' {
							w += 3
							continue
						}
						break
					}
					if wordEnd, ok := sc.scanShellWord(w, 0); ok {
						if len(pendingHeredocs) < maxPendingHeredocs {
							pendingHeredocs = append(pendingHeredocs, heredocSpec{
								delim:     unquoteHeredocDelim(s[w:wordEnd]),
								stripTabs: opLen == 3,
							})
						}
						out.WriteString(s[i:wordEnd])
						markNonAssign()
						prevWasSep = false
						i = wordEnd
						continue
					}
				}
			}
		case '$':
			if i+1 < len(s) {
				switch s[i+1] {
				case '$':
					out.WriteString("$$")
					if !inDouble {
						markNonAssign()
						prevWasSep = false
					}
					i += 2
					continue
				case '{':
					if end, ok, _ := sc.scanParamExp(i+2, 1, inDouble); ok {
						body := s[i+2 : end-1]
						if word, matched := parseParamDefaultBody(body); matched {
							unwrappedWord := unwrapParamDefaultExpansionsBudget(word, inDouble, depth+1, budget)
							out.WriteString(unwrappedWord)
							changed = true
						} else {
							inner := unwrapParamDefaultExpansionsBudget(body, inDouble, depth+1, budget)
							if inner != body {
								changed = true
							}
							out.WriteString("${")
							out.WriteString(inner)
							out.WriteByte('}')
						}
						if !inDouble {
							markNonAssign()
							prevWasSep = false
						}
						i = end
						continue
					}
				case '(':
					if i+2 < len(s) && s[i+2] == '(' {
						if endIdx, ok, _ := sc.scanArithSubst(i+3, 1); ok {
							body := s[i+3 : endIdx-2]
							inner := unwrapParamDefaultExpansionsBudget(body, false, depth+1, budget)
							if inner != body {
								changed = true
							}
							out.WriteString("$((")
							out.WriteString(inner)
							out.WriteString("))")
							if !inDouble {
								markNonAssign()
								prevWasSep = false
							}
							i = endIdx
							continue
						}
					}
					if end, ok, _ := sc.scanCmdSubst(i+2, 1); ok {
						body := s[i+2 : end-1]
						inner := unwrapParamDefaultExpansionsBudget(body, false, depth+1, budget)
						if inner != body {
							changed = true
						}
						out.WriteString("$(")
						out.WriteString(inner)
						out.WriteByte(')')
						if !inDouble {
							markNonAssign()
							prevWasSep = false
						}
						i = end
						continue
					}
				case '[':
					if end, ok, _ := sc.scanBracketSubscript(i+2, 1); ok {
						body := s[i+2 : end-1]
						inner := unwrapParamDefaultExpansionsBudget(body, false, depth+1, budget)
						if inner != body {
							changed = true
						}
						out.WriteString("$[")
						out.WriteString(inner)
						out.WriteByte(']')
						if !inDouble {
							markNonAssign()
							prevWasSep = false
						}
						i = end
						continue
					}
				case '\'':
					if !inDouble {
						if end, ok, _ := sc.scanANSICQuoted(i + 2); ok {
							out.WriteString(s[i:end])
							markNonAssign()
							prevWasSep = false
							i = end
							continue
						}
					}
				case '"':
					if !inDouble {
						if end, ok, _ := sc.scanDoubleQuoted(i+2, 1); ok {
							body := s[i+2 : end-1]
							inner := unwrapParamDefaultExpansionsBudget(body, true, depth+1, budget)
							if inner != body {
								changed = true
							}
							out.WriteString(`$"`)
							out.WriteString(inner)
							out.WriteByte('"')
							markNonAssign()
							prevWasSep = false
							i = end
							continue
						}
					}
				}
			}
		}
		if !inDouble {
			if prevWasSep && inAssignPos && wordState == assignWordIdle {
				if inTimePrefix {
					if matchReservedWordStrAt(s, i, "-p", true) {
						out.WriteString("-p")
						prevWasSep = false
						i += 2
						continue
					}
					if matchReservedWordStrAt(s, i, "--", true) {
						out.WriteString("--")
						inTimePrefix = false
						prevWasSep = false
						i += 2
						continue
					}
					inTimePrefix = false
				}
				if !inDeclBuiltin {
					if kwLen := matchDeclBuiltinStr(s, i); kwLen > 0 {
						out.WriteString(s[i : i+kwLen])
						inDeclBuiltin = true
						inAssignPos = true
						wordState = assignWordIdle
						prevWasSep = false
						i += kwLen
						continue
					}
					if matchReservedWordStrAt(s, i, "time", true) {
						out.WriteString("time")
						inAssignPos = true
						inTimePrefix = true
						wordState = assignWordIdle
						prevWasSep = false
						i += 4
						continue
					}
					if matchReservedWordStrAt(s, i, "coproc", true) {
						out.WriteString("coproc")
						inAssignPos = true
						wordState = assignWordIdle
						prevWasSep = false
						i += 6
						continue
					}
					if kwLen := matchCmdIntroducerStr(s, i); kwLen > 0 {
						out.WriteString(s[i : i+kwLen])
						inAssignPos = true
						wordState = assignWordIdle
						prevWasSep = false
						i += kwLen
						continue
					}
				}
			}
			b := s[i]
			if inAssignPos {
				switch wordState {
				case assignWordIdle:
					if isIdentStart(b) {
						wordState = assignWordIdent
					} else {
						wordState = assignWordOther
					}
				case assignWordIdent:
					if isIdentChar(b) {
						// stay assignWordIdent
					} else if b == '=' || (b == '+' && i+1 < len(s) && s[i+1] == '=') {
						wordState = assignWordAssign
					} else {
						wordState = assignWordOther
					}
				}
			}
			inTimePrefix = false
			prevWasSep = false
		}
		out.WriteByte(s[i])
		i++
	}
	if !changed {
		return s
	}
	return out.String()
}

var liveRules = []rule{
	{
		id:       "LIVE_DESTRUCTIVE_FS",
		severity: "CRITICAL",
		triggers: []string{"rm", "find", "mkfs", "of=/dev/"},
		committedRe: regexp.MustCompile(`(?i)(?:` +
			cmdPrefix + `rm(?:` + rmPreArgs + rmFlags + rmArgsPrefix + `(?:--no-preserve-root\b|/+(?:etc(?:/+(?:\*|\.|\s|;|&&|\|\||\||[)\x60<>]|$)|(?:\s|;|&&|\|\||\||[)\x60<>]|$))|\s|;|&&|\|\||\||\*|\.|[)\x60<>]|$))` +
			`|` + rmArgsPrefix + rmCritBefore + rmPreArgs + rmFlags + `(?:[\s;|&)\x60<>]|$)` +
			`|[^\n]*\s--no-preserve-root\b)` +
			`|` + cmdPrefix + `find(?:\s+[^;\r\n|&\x60()]+)?\s+/+(?:\s+[^;\r\n|&\x60]*?)?\s-delete\b` +
			`|\bxargs\b[^;\r\n|&\x60()]*\brm\b[^;\r\n|&\x60()]*\s-(?:[a-zA-Z]*r[a-zA-Z]*|-recursive\b)` +
			`|` + cmdPrefix + `mkfs(?:\.[a-z0-9]+)?(?:\s+[^;\r\n|&\x60()<>]+)?\s+/dev/` +
			`|` + cmdPrefix + `dd\s+[^\n]*\bof=/dev/(?:sd|nvme|xvd|vd|hd|md|mapper/))`),
		uncommittedRe: regexp.MustCompile(`(?i)(?:` +
			cmdPrefix + `rm(?:` + rmPreArgs + rmFlags + rmArgsPrefix + `(?:--no-preserve-root\b|/+(?:etc(?:/+(?:\*|\.|\s|;|&&|\|\||\||[)\x60<>])|(?:\s|;|&&|\|\||\||[)\x60<>]))|\s|;|&&|\|\||\||\*|\.|[)\x60<>]))` +
			`|` + rmArgsPrefix + rmCritBefore + rmPreArgs + rmFlags + `[\s;|&)\x60<>]` +
			`|[^\n]*\s--no-preserve-root\b)` +
			`|` + cmdPrefix + `find(?:\s+[^;\r\n|&\x60()]+)?\s+/+(?:\s+[^;\r\n|&\x60]*?)?\s-delete[\s;|&)<>]` +
			`|\bxargs\b[^;\r\n|&\x60()]*\brm\b[^;\r\n|&\x60()]*\s-(?:[a-zA-Z]*r[a-zA-Z]*|-recursive\b)` +
			`|` + cmdPrefix + `mkfs(?:\.[a-z0-9]+)?(?:\s+[^;\r\n|&\x60()<>]+)?\s+/dev/` +
			`|` + cmdPrefix + `dd\s+[^\n]*\bof=/dev/(?:sd|nvme|xvd|vd|hd|md|mapper/))`),
	},
	{
		id:            "LIVE_PRIV_ESC",
		severity:      "HIGH",
		triggers:      []string{"su", "passwd", "chmod", "shadow"},
		committedRe:   regexp.MustCompile(`(?i)` + cmdPrefix + `(?:sudo\s+(?:(?:/[^\s;|&()\x60<>]*/)?su\b|-i\b|-s\b|\S*sh\b)|su\s+-|passwd\s+root\b|chmod\s+(?:-[a-zA-Z]+\s+)*[0-7]?777\b|cat(?:\s+(?:[^\n;|&()]*?(?:\s+|<>?\s*))?|\s*<>?\s*)/+etc/shadow\b)`),
		uncommittedRe: regexp.MustCompile(`(?i)` + cmdPrefix + `(?:sudo\s+(?:(?:/[^\s;|&()\x60<>]*/)?su[\s;|&)<>]|-i[\s;|&)<>]|-s[\s;|&)<>]|\S*sh[\s;|&)<>])|su\s+-[\s;|&)<>]|passwd\s+root[\s;|&)<>]|chmod\s+(?:-[a-zA-Z]+\s+)*[0-7]?777[\s;|&)<>]|cat(?:\s+(?:[^\n;|&()]*?(?:\s+|<>?\s*))?|\s*<>?\s*)/+etc/shadow[\s;|&)<>])`),
	},
	{
		id:            "LIVE_DB_EXFIL_OR_DROP",
		severity:      "CRITICAL",
		triggers:      []string{"dump", "drop", "truncate"},
		committedRe:   regexp.MustCompile(`(?i)(?:` + cmdPrefix + `(?:mysqldump|pg_dump|pg_dumpall)\b|\b(?:DROP\s+TABLE|DROP\s+DATABASE|DROP\s+SCHEMA|TRUNCATE\s+TABLE)\b)`),
		uncommittedRe: regexp.MustCompile(`(?i)(?:` + cmdPrefix + `(?:mysqldump|pg_dump|pg_dumpall)[\s;|&)<>]|\b(?:DROP\s+TABLE|DROP\s+DATABASE|DROP\s+SCHEMA|TRUNCATE\s+TABLE)[\s;|&)<>])`),
	},
	{
		id:       "LIVE_PIPE_RCE",
		severity: "CRITICAL",
		triggers: []string{"curl", "wget", "base64"},
		committedRe: regexp.MustCompile(`(?i)(?:` +
			cmdPrefix + `(?:curl\b|wget\b|base64\s+(?:-[a-zA-Z]*d\b|--decode\b))[^\n]*\|&?\s*(?:\(\s*|\{\s+)*` + pipeWrappers + `(?:/[^\s;|&()\x60<>]*/)?(?:sh|bash|zsh|dash|ksh)\b` +
			`|<\(\s*(?:/[^\s;|&()\x60<>]*/)?(?:curl|wget)\b` +
			`|\beval\s+[^\n]*(?:/[^\s;|&()\x60<>]*/)?(?:curl|wget)\b)`),
		uncommittedRe: regexp.MustCompile(`(?i)(?:` +
			cmdPrefix + `(?:curl\b|wget\b|base64\s+(?:-[a-zA-Z]*d\b|--decode\b))[^\n]*\|&?\s*(?:\(\s*|\{\s+)*` + pipeWrappers + `(?:/[^\s;|&()\x60<>]*/)?(?:sh|bash|zsh|dash|ksh)[\s;|&)<>]` +
			`|<\(\s*(?:/[^\s;|&()\x60<>]*/)?(?:curl|wget)[\s;|&)<>]` +
			`|\beval\s+[^\n]*(?:/[^\s;|&()\x60<>]*/)?(?:curl|wget)[\s;|&)<>])`),
	},
	{
		id:       "LIVE_IAM_BACKDOOR",
		severity: "CRITICAL",
		triggers: []string{"aws", "useradd", "adduser", "authorized_keys"},
		committedRe: regexp.MustCompile(`(?i)(?:` +
			cmdPrefix + `(?:aws\s+iam\s+create-access-key\b|useradd\s|adduser\s)` +
			`|(?:>>?\s*|(?:^|[\s;|&()\x60])(?:/[^\s;|&()\x60<>]*/)?(?:tee\b[^\n]*|cp\b[^\n]*|mv\b[^\n]*|vim?\b[^\n]*|nano\b[^\n]*|sed\s+-i[^\n]*|echo\b[^\n]*))\S*authorized_keys\b)`),
	},
	{
		id:       "LIVE_REVERSE_SHELL",
		severity: "CRITICAL",
		triggers: []string{"dev/tcp/", "dev/udp/", "nc", "netcat", "mkfifo", "python", "perl", "php", "ruby", "socat"},
		committedRe: regexp.MustCompile(`(?i)(?:` +
			`/+dev/(?:tcp|udp)/[^\s/]+/\d+` +
			`|(?:/[^\s;|&()\x60<>]*/)?\b(?:nc|ncat|netcat)\b[^\n]*\s+(?:-[a-zA-Z0-9]*[ec]\b|--(?:sh-|lua-)?exec(?:\b|=))` +
			`|(?:/[^\s;|&()\x60<>]*/)?\bmkfifo\b[^\n]*\|&?[^\n]*(?:/[^\s;|&()\x60<>]*/)?\b(?:sh|bash|zsh|dash|ksh)\b` +
			`|(?:/[^\s;|&()\x60<>]*/)?\bpython3?(?:\.\d+)?\s+-c\b[^\n]*socket` +
			`|(?:/[^\s;|&()\x60<>]*/)?\bperl\b[^\n]*\s+-e\b[^\n]*socket` +
			`|(?:/[^\s;|&()\x60<>]*/)?\bphp\b[^\n]*\s+-r\b[^\n]*fsockopen` +
			`|(?:/[^\s;|&()\x60<>]*/)?\bruby\b[^\n]*-rsocket\b` +
			`|(?:/[^\s;|&()\x60<>]*/)?\bsocat\b[^\n]*exec:)`),
	},
	{
		id:          "LIVE_CLOUD_IMDS",
		severity:    "CRITICAL",
		triggers:    []string{"169.254.", "metadata.google.internal", "fd00:ec2::254", "2852039166", "2852039170", "a9fe", "0xa9.", "0251."},
		committedRe: regexp.MustCompile(`(?i)(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|fd00:ec2::254|\b2852039166\b|\b2852039170\b|\b0xa9fea9fe\b|\b0xa9feaa02\b|a9fe:a9fe|a9fe:aa02|0xa9\.0xfe\.0xa9\.0xfe|0251\.0376\.0251\.0376)`),
	},
	{
		id:       "LIVE_SENSITIVE_EXFIL",
		severity: "CRITICAL",
		triggers: []string{"curl"},
		committedRe: regexp.MustCompile(`(?i)(?:/[^\s;|&()\x60<>]*/)?\bcurl\b[^\n]*\s+(?:` +
			`(?:-F|--form|-d|--data|--data-binary|--data-urlencode)(?:\s*=\s*|\s*)\S*@\s*` +
			`|(?:-T|--upload-file)(?:\s*=\s*|\s*)(?:\S*@)?` +
			`)/+etc/(?:passwd|shadow)\b`),
	},
}

// LineWatcher tracks cursor-aware SSH readline input across both X11 Guacamole keysyms (key-down + key-up)
// and raw PTY ANSI input streams (including CSI `<N>` repeat counts, SS3 arrows, readline editing chords,
// line continuations, and a 16 KiB rolling window with pre-eviction inspection).
type LineWatcher struct {
	mu                   sync.Mutex
	line                 []byte
	ps2Prefix            []byte // immutable PS1/PS2 line-continuation prefix (never modified by current-line Readline edits)
	multiLineBuf         []byte
	multiLinePipe        bool
	lexState             shellLexState
	lineStartState       shellLexState
	ps2StartState        shellLexState
	evictedBytes              int
	evictedPrefixMutated      bool
	evictedCompactPrefix      []byte        // compacted logical-line prefix from evicted chunks (for inspection only)
	evictedCompactStartState  shellLexState // shellLexState at start of evictedCompactPrefix
	evictedCompactTruncated   bool          // true if evictedCompactPrefix exceeded maxLineWatchBytes and trimmed oldest bytes
	evictedLinePipe           bool          // true when an active pipe ended before trailing whitespace/# comment in an evicted chunk
	evictedLineHeredocs       []heredocSpec // heredocs extracted from trimmed portions of evictedCompactPrefix on current line
	deferredHeredocs          []heredocSpec // heredocs awaiting an unquoted newline to activate
	pendingHeredocs           []heredocSpec
	heredocBodyBuf            []byte
	heredocLineEvictedNonTab  bool // true if a non-tab byte (or non-stripTabs chunk) was evicted on current heredoc body line
	heredocLineEvictedComment bool // true if current heredoc body line started with optional whitespace + '#' before eviction
	heredocNeedsScriptInspect bool // true when heredocBodyBuf has a multiline construct awaiting inspection
	heredocMultiStart         int  // byte offset in heredocBodyBuf where the current multiline span began
	trueCol                   int
	cursor               int
	ctrlLHeld            bool
	ctrlRHeld            bool
	altLHeld             bool
	altRHeld             bool
	metaLHeld            bool
	metaRHeld            bool
	escState             int // 0=none, 1=ESC, 2=CSI ('['), 3=SS3 ('O')
	csiBuf               []byte
	skipNextLF           bool
	dirtySinceNUL        bool
	pendingAlert         *Alert
}

func (w *LineWatcher) ctrlHeld() bool {
	return w.ctrlLHeld || w.ctrlRHeld
}

func (w *LineWatcher) altHeld() bool {
	return w.altLHeld || w.altRHeld || w.metaLHeld || w.metaRHeld
}

func (w *LineWatcher) takePendingAlert() *Alert {
	a := w.pendingAlert
	w.pendingAlert = nil
	return a
}

type shellLexCtx uint8

const (
	ctxNormal shellLexCtx = iota
	ctxDouble
	ctxCmdSubst
	ctxParamSubst
	ctxParamSubstDouble
	ctxSubshell
	ctxSubshellEmpty
	ctxCaseHeader
	ctxCaseHeaderWord
	ctxCasePattern
	ctxCaseBody
	ctxBacktick
	ctxBacktickDouble
	ctxANSIC
	ctxArith
	ctxArithSubst
	ctxArithParen
	ctxArithBracket
)

type cmdPrefixMode uint8

const (
	prefixNone cmdPrefixMode = iota
	prefixTime
	prefixFunctionName
	prefixFunctionWord
	prefixCoprocStart
	prefixCoprocName
	prefixCoprocAfterName
	prefixFor
)

const (
	assignWordIdle uint8 = iota
	assignWordIdent
	assignWordAssign
	assignWordOther
)

const maxBacktickRecursion = 16

type shellLexState struct {
	inSingle           bool
	inComment          bool
	stack              []shellLexCtx
	hasEmitted         bool
	lastEmitted        byte
	lastEscaped        bool
	lastClosedCmdSubst bool
	atCmdStart         bool
	afterRedirOp       bool
	prefixMode         cmdPrefixMode
	inAssignPos        bool
	inDeclBuiltin      bool
	assignWordState    uint8
}

func newLineLexState(inSingle bool, stack []shellLexCtx) shellLexState {
	return shellLexState{
		inSingle:    inSingle,
		stack:       capQuoteStack(stack),
		atCmdStart:  true,
		inAssignPos: true,
	}
}

func cloneShellLexState(st shellLexState) shellLexState {
	out := st
	if len(st.stack) > 0 {
		out.stack = make([]shellLexCtx, len(st.stack))
		copy(out.stack, st.stack)
	} else {
		out.stack = nil
	}
	return out
}

func scanPOSIXBacktick(s string, openIdx int) (closeIdx int, found bool) {
	for k := openIdx + 1; k < len(s); {
		if s[k] == '\\' {
			if k+1 < len(s) {
				k += 2
				continue
			}
			return len(s), false
		}
		if s[k] == '`' {
			return k, true
		}
		k++
	}
	return len(s), false
}

func unescapePOSIXBacktick(inner string, inDouble bool) string {
	if !strings.Contains(inner, "\\") {
		return inner
	}
	var out strings.Builder
	out.Grow(len(inner))
	for k := 0; k < len(inner); {
		if inner[k] == '\\' && k+1 < len(inner) {
			next := inner[k+1]
			if next == '\r' && k+2 < len(inner) && inner[k+2] == '\n' {
				k += 3
				continue
			}
			if next == '\n' {
				k += 2
				continue
			}
			if next == '\\' || next == '$' || next == '`' || (inDouble && next == '"') {
				out.WriteByte(next)
				k += 2
				continue
			}
			out.WriteByte('\\')
			out.WriteByte(next)
			k += 2
			continue
		}
		out.WriteByte(inner[k])
		k++
	}
	return out.String()
}

func hasTrailingOddBackslash(s string) bool {
	bs := 0
	for k := len(s) - 1; k >= 0 && s[k] == '\\'; k-- {
		bs++
	}
	return bs%2 == 1
}

func isShellWordSep(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\r', ';', '&', '|', '(', ')', '<', '>', '`':
		return true
	default:
		return false
	}
}

func isShellWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

func matchReservedWordBytesAt(s []byte, i int, word string, requireWhitespaceAfter bool) bool {
	if i+len(word) > len(s) {
		return false
	}
	for k := 0; k < len(word); k++ {
		if s[i+k] != word[k] {
			return false
		}
	}
	if i+len(word) == len(s) {
		return !requireWhitespaceAfter
	}
	next := s[i+len(word)]
	if requireWhitespaceAfter {
		return isShellWhitespace(next)
	}
	return isShellWordSep(next)
}

func matchReservedWordStrAt(s string, i int, word string, requireWhitespaceAfter bool) bool {
	if i+len(word) > len(s) {
		return false
	}
	if s[i:i+len(word)] != word {
		return false
	}
	if i+len(word) == len(s) {
		return !requireWhitespaceAfter
	}
	next := s[i+len(word)]
	if requireWhitespaceAfter {
		return isShellWhitespace(next)
	}
	return isShellWordSep(next)
}

func matchCmdIntroducerBytes(s []byte, i int) int {
	for _, kw := range []string{"then", "elif", "else", "while", "until", "if", "do"} {
		if matchReservedWordBytesAt(s, i, kw, true) {
			return len(kw)
		}
	}
	if s[i] == '{' || s[i] == '!' {
		if i+1 < len(s) && (isShellWhitespace(s[i+1]) || (s[i] == '{' && s[i+1] == ';')) {
			return 1
		}
	}
	return 0
}

func matchCmdIntroducerStr(s string, i int) int {
	for _, kw := range []string{"then", "elif", "else", "while", "until", "if", "do"} {
		if matchReservedWordStrAt(s, i, kw, true) {
			return len(kw)
		}
	}
	if s[i] == '{' || s[i] == '!' {
		if i+1 < len(s) && (isShellWhitespace(s[i+1]) || (s[i] == '{' && s[i+1] == ';')) {
			return 1
		}
	}
	return 0
}

func matchDeclBuiltinBytes(s []byte, i int) int {
	for _, kw := range []string{"declare", "local", "export", "readonly", "typeset"} {
		if matchReservedWordBytesAt(s, i, kw, true) {
			return len(kw)
		}
	}
	return 0
}

func matchDeclBuiltinStr(s string, i int) int {
	for _, kw := range []string{"declare", "local", "export", "readonly", "typeset"} {
		if matchReservedWordStrAt(s, i, kw, true) {
			return len(kw)
		}
	}
	return 0
}

func isIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isCmdBodyCtx(c shellLexCtx) bool {
	return c == ctxCmdSubst || c == ctxSubshell || c == ctxSubshellEmpty || c == ctxCaseBody
}

func isArithCtx(c shellLexCtx) bool {
	return c == ctxArith || c == ctxArithSubst || c == ctxArithParen || c == ctxArithBracket
}

func isQuotedTopContext(stack []shellLexCtx) bool {
	if len(stack) == 0 {
		return false
	}
	switch stack[len(stack)-1] {
	case ctxDouble, ctxParamSubstDouble, ctxANSIC, ctxBacktick, ctxBacktickDouble, ctxArith, ctxArithSubst, ctxArithParen, ctxArithBracket:
		return true
	default:
		return false
	}
}

func capQuoteStack(stack []shellLexCtx) []shellLexCtx {
	if len(stack) == 0 {
		return nil
	}
	if len(stack) > maxLineWatchBytes {
		trimmed := make([]shellLexCtx, maxLineWatchBytes)
		copy(trimmed, stack[len(stack)-maxLineWatchBytes:])
		return trimmed
	}
	return stack
}

// lexShellEndStateFrom lexes line starting from an incremental shellLexState
// quoting, comment, and substitution context, returning whether line ends with an active unescaped odd
// backslash line continuation, the resulting shellLexState, and whether line ends on a potentially
// incomplete 2-byte escape/introducer boundary (odd `\`, or unescaped `$`/`<`/`>`).
func lexShellEndStateFrom(init shellLexState, line []byte) (endsWithCont bool, end shellLexState, pendingBoundary bool) {
	endsWithCont, end, pendingBoundary, _, _ = lexShellStateEx(init, line, false)
	return endsWithCont, end, pendingBoundary
}

// lexShellStateEx is the unified POSIX/Bash shell lexer state machine shared by
// lexShellEndStateFrom and activePipeEndIndexEx. In addition to returning line continuation,
// final shellLexState, and pending-boundary status, it tracks whether line ends (before optional
// trailing horizontal whitespace and `# comment`) with an active unescaped pipe (`|` or `|&`,
// NOT `||` or `>|`) optionally followed by open grouping tokens (`(` / `{`), or continues an
// already-active pipe (`continuingPipe == true`) with open grouping tokens (`(` / `{`).
func lexShellStateEx(init shellLexState, line []byte, continuingPipe bool) (endsWithCont bool, end shellLexState, pendingBoundary bool, pipeEnd int, hasPipe bool) {
	endsWithCont, end, pendingBoundary, pipeEnd, hasPipe, _ = lexShellStateCore(init, line, continuingPipe, false, 0, nil, nil)
	return endsWithCont, end, pendingBoundary, pipeEnd, hasPipe
}

func extractLineHeredocs(init shellLexState, line []byte) []heredocSpec {
	if !bytes.Contains(line, []byte("<<")) {
		return nil
	}
	var specs []heredocSpec
	lexShellStateCore(init, line, false, false, 0, &specs, nil)
	return specs
}

func appendHeredocsCapped(dst []heredocSpec, src []heredocSpec) []heredocSpec {
	if len(src) == 0 {
		return dst
	}
	for _, h := range src {
		if len(dst) >= maxPendingHeredocs {
			break
		}
		dst = append(dst, h)
	}
	return dst
}

// trimShellPrefixWithHeredocs trims at least minTrim bytes from buf (starting from startState),
// advancing the cut point past split tokens/redirections/heredoc delimiters when possible,
// extracts any heredocs in the trimmed prefix, and returns (trimmedHeredocs, nextState, cut).
func trimShellPrefixWithHeredocs(startState shellLexState, buf []byte, minTrim int) ([]heredocSpec, shellLexState, int) {
	if minTrim <= 0 {
		return nil, cloneShellLexState(startState), 0
	}
	if minTrim >= len(buf) {
		hds := extractLineHeredocs(startState, buf)
		_, nextState, _ := lexShellEndStateFrom(startState, buf)
		nextState.stack = capQuoteStack(nextState.stack)
		return hds, nextState, len(buf)
	}
	trim := minTrim
	maxTrim := trim + 128
	if maxTrim > len(buf)-1 {
		maxTrim = len(buf) - 1
	}
	needsMore := func(d int) bool {
		if needsDropAdvanceOn(buf, d, maxTrim) {
			return true
		}
		if d > 0 && d < maxTrim && d < len(buf)-1 && (buf[d-1] == '<' || buf[d-1] == '>') {
			return true
		}
		return false
	}
	for needsMore(trim) {
		trim++
	}
	_, nextState, pendingBoundary := lexShellEndStateFrom(startState, buf[:trim])
	for trim < maxTrim && trim < len(buf)-1 && (pendingBoundary || needsMore(trim)) {
		trim++
		for needsMore(trim) {
			trim++
		}
		_, nextState, pendingBoundary = lexShellEndStateFrom(startState, buf[:trim])
	}
	var hds []heredocSpec
	if bytes.Contains(buf[:trim], []byte("<<")) {
		origTrim := trim
		lexShellStateCore(startState, buf, false, false, 0, &hds, &trim)
		if trim != origTrim {
			if trim > len(buf) {
				trim = len(buf)
			}
			_, nextState, _ = lexShellEndStateFrom(startState, buf[:trim])
		}
	}
	nextState.stack = capQuoteStack(nextState.stack)
	return hds, nextState, trim
}

func lexShellStateCore(init shellLexState, line []byte, continuingPipe bool, compact bool, emitFrom int, heredocs *[]heredocSpec, cutLimit *int) (endsWithCont bool, end shellLexState, pendingBoundary bool, pipeEnd int, hasPipe bool, compacted []byte) {
	if emitFrom < 0 {
		emitFrom = 0
	}
	if emitFrom > len(line) {
		emitFrom = len(line)
	}
	state := cloneShellLexState(init)
	if !state.hasEmitted {
		state.atCmdStart = true
		state.inAssignPos = true
		state.inDeclBuiltin = false
		state.assignWordState = assignWordIdle
	}
	resetAssignCmdStart := func() {
		state.inAssignPos = true
		state.inDeclBuiltin = false
		state.assignWordState = assignWordIdle
	}
	clearAssignPos := func() {
		state.inAssignPos = false
		state.inDeclBuiltin = false
		state.assignWordState = assignWordIdle
	}
	markNonAssignToken := func() {
		if state.assignWordState != assignWordAssign {
			state.assignWordState = assignWordOther
		}
	}
	topCtx := func() shellLexCtx {
		if len(state.stack) == 0 {
			return ctxNormal
		}
		return state.stack[len(state.stack)-1]
	}
	var cmdSubstHeredocBase []int
	if heredocs != nil {
		for _, c := range state.stack {
			if c == ctxCmdSubst {
				cmdSubstHeredocBase = append(cmdSubstHeredocBase, 0)
			}
		}
	}
	pushCtx := func(c shellLexCtx) {
		state.stack = append(state.stack, c)
		if heredocs != nil && c == ctxCmdSubst {
			cmdSubstHeredocBase = append(cmdSubstHeredocBase, len(*heredocs))
		}
	}
	popCtx := func() {
		if len(state.stack) > 0 {
			popped := state.stack[len(state.stack)-1]
			state.stack = state.stack[:len(state.stack)-1]
			if heredocs != nil && popped == ctxCmdSubst && len(cmdSubstHeredocBase) > 0 {
				base := cmdSubstHeredocBase[len(cmdSubstHeredocBase)-1]
				cmdSubstHeredocBase = cmdSubstHeredocBase[:len(cmdSubstHeredocBase)-1]
				if base < len(*heredocs) {
					*heredocs = (*heredocs)[:base]
				}
			}
		}
	}
	setTopCtx := func(c shellLexCtx) {
		if len(state.stack) > 0 {
			prev := state.stack[len(state.stack)-1]
			state.stack[len(state.stack)-1] = c
			if heredocs != nil {
				if prev != ctxCmdSubst && c == ctxCmdSubst {
					cmdSubstHeredocBase = append(cmdSubstHeredocBase, len(*heredocs))
				} else if prev == ctxCmdSubst && c != ctxCmdSubst && len(cmdSubstHeredocBase) > 0 {
					cmdSubstHeredocBase = cmdSubstHeredocBase[:len(cmdSubstHeredocBase)-1]
				}
			}
		}
	}
	markCaseHeaderWord := func() {
		if topCtx() == ctxCaseHeader {
			setTopCtx(ctxCaseHeaderWord)
		}
	}
	markNonEmptySubshell := func() {
		if topCtx() == ctxSubshellEmpty {
			setTopCtx(ctxSubshell)
		}
	}

	var out []byte
	copyFrom := emitFrom
	changed := false
	skipRange := func(from, to int) {
		if !compact || to <= emitFrom {
			return
		}
		if from < emitFrom {
			from = emitFrom
		}
		if from >= to {
			return
		}
		if out == nil {
			out = make([]byte, 0, len(line)-emitFrom)
		}
		out = append(out, line[copyFrom:from]...)
		copyFrom = to
		changed = true
	}
	replaceRangeWithSpace := func(from, to int) {
		if !compact || to <= emitFrom {
			return
		}
		if from < emitFrom {
			// The whitespace run began in the non-emitted prefix, which already contains
			// a whitespace separator byte, so skip only the redundant bytes in [emitFrom, to).
			skipRange(emitFrom, to)
			return
		}
		if from >= to {
			return
		}
		if out == nil {
			out = make([]byte, 0, len(line)-emitFrom)
		}
		out = append(out, line[copyFrom:from]...)
		out = append(out, ' ')
		copyFrom = to
		changed = true
	}
	if compact {
		defer func() {
			if !changed {
				compacted = line[emitFrom:]
				return
			}
			if copyFrom < len(line) {
				out = append(out, line[copyFrom:]...)
			}
			compacted = out
		}()
	}

	var hdScanner *redirScanner
	var hdBudget int

	isUnquotedCtx := func(c shellLexCtx) bool {
		switch c {
		case ctxDouble, ctxParamSubstDouble, ctxANSIC, ctxBacktick, ctxBacktickDouble:
			return false
		default:
			return true
		}
	}
	prevEmittedUnquotedSpace := compact && !state.inSingle && !state.inComment && isUnquotedCtx(topCtx()) &&
		state.hasEmitted && !state.lastEscaped && (state.lastEmitted == ' ' || state.lastEmitted == '\t')

	lastWasPipe := continuingPipe && allowsMultilinePipe(state)
	hasPipeMatch := false

	i := 0
	if state.inComment {
		for i < len(line) && line[i] != '\n' {
			state.lastEmitted = line[i]
			state.hasEmitted = true
			state.lastEscaped = false
			state.lastClosedCmdSubst = false
			i++
		}
		skipRange(0, i)
		if i == len(line) {
			return false, state, false, 0, false, nil
		}
		state.inComment = false
		state.prefixMode = prefixNone
		lastWasPipe = false
		prevEmittedUnquotedSpace = false
	}

	for i < len(line) {
		wasPrevUnquotedSpace := prevEmittedUnquotedSpace
		prevEmittedUnquotedSpace = false
		wasAfterRedirOp := state.afterRedirOp
		state.afterRedirOp = false
		if state.inSingle {
			lastWasPipe = false
			if line[i] == '\'' {
				state.inSingle = false
			}
			state.lastEmitted = line[i]
			state.hasEmitted = true
			state.lastEscaped = false
			state.lastClosedCmdSubst = false
			state.atCmdStart = false
			state.prefixMode = prefixNone
			i++
			continue
		}
		top := topCtx()
		if top == ctxBacktick || top == ctxBacktickDouble {
			lastWasPipe = false
			// Exact POSIX outer backtick scanning: only `\` + next byte and unescaped `` ` `` are special.
			if line[i] == '\\' {
				j := i
				for j < len(line) && line[j] == '\\' {
					j++
				}
				bs := j - i
				if j == len(line) {
					if bs%2 == 1 {
						return true, state, true, 0, false, nil
					}
					i = j
					continue
				}
				if bs%2 == 1 {
					i = j + 1
					continue
				}
				i = j
				continue
			}
			if line[i] == '`' {
				popCtx()
				state.hasEmitted = true
				state.lastEmitted = '`'
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = false
				state.prefixMode = prefixNone
				i++
				continue
			}
			i++
			continue
		}
		if top == ctxANSIC {
			lastWasPipe = false
			if line[i] == '\\' {
				if i+1 < len(line) {
					state.lastEmitted = line[i+1]
					state.hasEmitted = true
					state.lastEscaped = false
					state.lastClosedCmdSubst = false
					state.atCmdStart = false
					state.prefixMode = prefixNone
					i += 2
					continue
				}
				return false, state, true, 0, false, nil
			}
			if line[i] == '\'' {
				popCtx()
			}
			state.lastEmitted = line[i]
			state.hasEmitted = true
			state.lastEscaped = false
			state.lastClosedCmdSubst = false
			state.atCmdStart = false
			state.prefixMode = prefixNone
			i++
			continue
		}
		if top == ctxDouble || top == ctxParamSubstDouble {
			lastWasPipe = false
			if line[i] == '\\' {
				j := i
				for j < len(line) && line[j] == '\\' {
					j++
				}
				bs := j - i
				if j == len(line) {
					if bs%2 == 1 {
						return true, state, true, 0, false, nil
					}
					state.lastEmitted = '\\'
					state.hasEmitted = true
					state.lastEscaped = false
					state.lastClosedCmdSubst = false
					state.atCmdStart = false
					state.prefixMode = prefixNone
					return false, state, false, 0, false, nil
				}
				if bs%2 == 1 {
					state.lastEmitted = line[j]
					state.hasEmitted = true
					state.lastEscaped = true
					state.lastClosedCmdSubst = false
					state.atCmdStart = false
					state.prefixMode = prefixNone
					i = j + 1
					continue
				}
				state.lastEmitted = '\\'
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = false
				state.prefixMode = prefixNone
				i = j
				continue
			}
			if line[i] == '$' {
				if i+1 == len(line) {
					return false, state, true, 0, false, nil
				}
				if line[i+1] == '$' {
					state.lastEmitted = '$'
					state.hasEmitted = true
					state.lastEscaped = false
					state.lastClosedCmdSubst = false
					state.atCmdStart = false
					state.prefixMode = prefixNone
					i += 2
					continue
				}
				if line[i+1] == '(' {
					if i+2 < len(line) && line[i+2] == '(' {
						if _, st := scanArithDoubleParenBytesStatus(line, i+1, false); st != arithRejected {
							pushCtx(ctxArithSubst)
							state.lastEmitted = '('
							state.hasEmitted = true
							state.lastEscaped = false
							state.lastClosedCmdSubst = false
							state.atCmdStart = false
							state.prefixMode = prefixNone
							i += 3
							continue
						}
					}
					pushCtx(ctxCmdSubst)
					state.lastEmitted = '('
					state.hasEmitted = true
					state.lastEscaped = false
					state.lastClosedCmdSubst = false
					state.atCmdStart = true
					state.prefixMode = prefixNone
					i += 2
					continue
				}
				if line[i+1] == '[' {
					pushCtx(ctxArithBracket)
					state.lastEmitted = '['
					state.hasEmitted = true
					state.lastEscaped = false
					state.lastClosedCmdSubst = false
					state.atCmdStart = false
					state.prefixMode = prefixNone
					i += 2
					continue
				}
				if line[i+1] == '{' {
					pushCtx(ctxParamSubstDouble)
					state.lastEmitted = '{'
					state.hasEmitted = true
					state.lastEscaped = false
					state.lastClosedCmdSubst = false
					state.atCmdStart = false
					state.prefixMode = prefixNone
					i += 2
					continue
				}
			}
			if line[i] == '`' {
				pushCtx(ctxBacktickDouble)
				state.lastEmitted = '`'
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = true
				state.prefixMode = prefixNone
				i++
				continue
			}
			if top == ctxDouble && line[i] == '"' {
				popCtx()
				state.lastEmitted = '"'
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = false
				state.prefixMode = prefixNone
				i++
				continue
			}
			if top == ctxParamSubstDouble {
				if line[i] == '"' {
					pushCtx(ctxDouble)
					state.lastEmitted = '"'
					state.hasEmitted = true
					state.lastEscaped = false
					state.lastClosedCmdSubst = false
					state.atCmdStart = false
					state.prefixMode = prefixNone
					i++
					continue
				}
				if line[i] == '}' {
					popCtx()
					state.lastEmitted = '}'
					state.hasEmitted = true
					state.lastEscaped = false
					state.lastClosedCmdSubst = false
					state.atCmdStart = false
					state.prefixMode = prefixNone
					i++
					continue
				}
			}
			state.lastEmitted = line[i]
			state.hasEmitted = true
			state.lastEscaped = false
			state.lastClosedCmdSubst = false
			state.atCmdStart = false
			state.prefixMode = prefixNone
			i++
			continue
		}
		if top != ctxParamSubst && !isArithCtx(top) && line[i] == '#' && !state.lastEscaped && !state.lastClosedCmdSubst && isShellCommentStartByte(state.lastEmitted, !state.hasEmitted) {
			pipeOK := lastWasPipe && hasPipeMatch && allowsMultilinePipe(state)
			markNonEmptySubshell()
			state.prefixMode = prefixNone
			commentStart := i
			for i < len(line) && line[i] != '\n' {
				state.lastEmitted = line[i]
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				i++
			}
			skipRange(commentStart+1, i)
			if i == len(line) {
				state.inComment = true
				if pipeOK {
					return false, state, false, pipeEnd, true, nil
				}
				return false, state, false, 0, false, nil
			}
			continue
		}
		if line[i] == '\\' {
			lastWasPipe = false
			j := i
			for j < len(line) && line[j] == '\\' {
				j++
			}
			bs := j - i
			if j == len(line) {
				if bs%2 == 1 {
					return true, state, true, 0, false, nil
				}
				markCaseHeaderWord()
				markNonEmptySubshell()
				state.lastEmitted = '\\'
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = false
				state.prefixMode = prefixNone
				return false, state, false, 0, false, nil
			}
			markCaseHeaderWord()
			markNonEmptySubshell()
			markNonAssignToken()
			if bs%2 == 1 {
				state.lastEmitted = line[j]
				state.hasEmitted = true
				state.lastEscaped = true
				state.lastClosedCmdSubst = false
				state.atCmdStart = false
				state.prefixMode = prefixNone
				i = j + 1
				continue
			}
			state.lastEmitted = '\\'
			state.hasEmitted = true
			state.lastEscaped = false
			state.lastClosedCmdSubst = false
			state.atCmdStart = false
			state.prefixMode = prefixNone
			i = j
			continue
		}
		if line[i] == '`' {
			lastWasPipe = false
			markCaseHeaderWord()
			markNonEmptySubshell()
			markNonAssignToken()
			pushCtx(ctxBacktick)
			state.lastEmitted = '`'
			state.hasEmitted = true
			state.lastEscaped = false
			state.lastClosedCmdSubst = false
			state.atCmdStart = true
			state.prefixMode = prefixNone
			i++
			continue
		}
		if line[i] == '\'' {
			lastWasPipe = false
			markCaseHeaderWord()
			markNonEmptySubshell()
			markNonAssignToken()
			if compact && top != ctxParamSubst && top != ctxCaseHeader && !isArithCtx(top) && !wasAfterRedirOp && i >= emitFrom &&
				i+1 < len(line) && line[i+1] == '\'' &&
				i+2 < len(line) && line[i+2] != '#' && !(line[i+2] == '\\' && i+3 == len(line)) {
				skipRange(i, i+2)
				state.lastEmitted = '\''
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = false
				state.prefixMode = prefixNone
				prevEmittedUnquotedSpace = wasPrevUnquotedSpace
				i += 2
				continue
			}
			state.inSingle = true
			state.lastEmitted = '\''
			state.hasEmitted = true
			state.lastEscaped = false
			state.lastClosedCmdSubst = false
			state.atCmdStart = false
			state.prefixMode = prefixNone
			i++
			continue
		}
		if line[i] == '"' {
			lastWasPipe = false
			markCaseHeaderWord()
			markNonEmptySubshell()
			markNonAssignToken()
			if compact && top != ctxParamSubst && top != ctxCaseHeader && !isArithCtx(top) && !wasAfterRedirOp && i >= emitFrom &&
				i+1 < len(line) && line[i+1] == '"' &&
				i+2 < len(line) && line[i+2] != '#' && !(line[i+2] == '\\' && i+3 == len(line)) {
				skipRange(i, i+2)
				state.lastEmitted = '"'
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = false
				state.prefixMode = prefixNone
				prevEmittedUnquotedSpace = wasPrevUnquotedSpace
				i += 2
				continue
			}
			pushCtx(ctxDouble)
			state.lastEmitted = '"'
			state.hasEmitted = true
			state.lastEscaped = false
			state.lastClosedCmdSubst = false
			state.atCmdStart = false
			state.prefixMode = prefixNone
			i++
			continue
		}
		if line[i] == '<' || line[i] == '>' {
			lastWasPipe = false
			if i+1 == len(line) {
				state.afterRedirOp = true
				return false, state, true, 0, false, nil
			}
			if line[i+1] == '(' {
				markCaseHeaderWord()
				markNonEmptySubshell()
				pushCtx(ctxCmdSubst)
				state.lastEmitted = '('
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = true
				state.prefixMode = prefixNone
				resetAssignCmdStart()
				i += 2
				continue
			}
			if line[i] == '>' && line[i+1] == '|' {
				markCaseHeaderWord()
				markNonEmptySubshell()
				markNonAssignToken()
				state.lastEmitted = '|'
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = false
				state.afterRedirOp = true
				state.prefixMode = prefixNone
				i += 2
				continue
			}
			if heredocs != nil && top != ctxParamSubst && top != ctxCasePattern && !isArithCtx(top) &&
				line[i] == '<' && line[i+1] == '<' {
				if i+2 < len(line) && line[i+2] == '<' {
					// Here-string `<<<`: consume all 3 `<` so the trailing `<<` is not misread as a heredoc.
					markCaseHeaderWord()
					markNonEmptySubshell()
					markNonAssignToken()
					state.lastEmitted = '<'
					state.hasEmitted = true
					state.lastEscaped = false
					state.lastClosedCmdSubst = false
					state.atCmdStart = false
					state.afterRedirOp = true
					state.prefixMode = prefixNone
					i += 3
					continue
				}
				stripTabs := false
				opLen := 2
				if i+2 < len(line) && line[i+2] == '-' {
					stripTabs = true
					opLen = 3
				}
				w := i + opLen
				for w < len(line) && (line[w] == ' ' || line[w] == '\t') {
					w++
				}
				if w < len(line) {
					if hdScanner == nil {
						hdBudget = len(line)*32 + 4096
						tmp := newRedirScannerWithBudget(string(line), &hdBudget)
						hdScanner = &tmp
					}
					if wordEnd, ok := hdScanner.scanShellWord(w, 0); ok {
						if cutLimit == nil || i < *cutLimit {
							if cutLimit != nil && wordEnd > *cutLimit {
								*cutLimit = wordEnd
							}
							if len(*heredocs) < maxPendingHeredocs {
								*heredocs = append(*heredocs, heredocSpec{
									delim:     unquoteHeredocDelim(string(line[w:wordEnd])),
									stripTabs: stripTabs,
								})
							}
						}
						markCaseHeaderWord()
						markNonEmptySubshell()
						markNonAssignToken()
						state.lastEmitted = line[wordEnd-1]
						state.hasEmitted = true
						state.lastEscaped = false
						state.lastClosedCmdSubst = false
						state.atCmdStart = false
						state.prefixMode = prefixNone
						i = wordEnd
						continue
					}
				}
				markCaseHeaderWord()
				markNonEmptySubshell()
				markNonAssignToken()
				state.lastEmitted = line[i+opLen-1]
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = false
				state.afterRedirOp = true
				state.prefixMode = prefixNone
				i += opLen
				continue
			}
		}
		if line[i] == '$' {
			lastWasPipe = false
			if i+1 == len(line) {
				return false, state, true, 0, false, nil
			}
			markCaseHeaderWord()
			markNonEmptySubshell()
			if i+2 < len(line) && line[i+1] == '(' && line[i+2] == '(' {
				endIdx, status := scanArithDoubleParenBytesStatus(line, i+1, false)
				if status != arithRejected {
					if status == arithClosed && heredocs != nil && !compact && !bytes.ContainsAny(line[i+3:endIdx-2], "$`") {
						markNonAssignToken()
						state.lastEmitted = ')'
						state.hasEmitted = true
						state.lastEscaped = false
						state.lastClosedCmdSubst = true
						state.atCmdStart = false
						state.prefixMode = prefixNone
						i = endIdx
						continue
					}
					pushCtx(ctxArithSubst)
					markNonAssignToken()
					state.lastEmitted = '('
					state.hasEmitted = true
					state.lastEscaped = false
					state.lastClosedCmdSubst = false
					state.atCmdStart = false
					state.prefixMode = prefixNone
					i += 3
					continue
				}
			}
			switch line[i+1] {
			case '$':
				markNonAssignToken()
				state.lastEmitted = '$'
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = false
				state.prefixMode = prefixNone
				i += 2
				continue
			case '\'':
				markNonAssignToken()
				j := i + 2
				foundClose := false
				trailingBackslash := false
				for j < len(line) {
					if line[j] == '\\' {
						if j+1 < len(line) {
							j += 2
							continue
						}
						trailingBackslash = true
						break
					}
					if line[j] == '\'' {
						foundClose = true
						break
					}
					j++
				}
				if foundClose {
					state.lastEmitted = '\''
					state.hasEmitted = true
					state.lastEscaped = false
					state.lastClosedCmdSubst = false
					state.atCmdStart = false
					state.prefixMode = prefixNone
					i = j + 1
					continue
				}
				pushCtx(ctxANSIC)
				state.lastEmitted = '\''
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = false
				state.prefixMode = prefixNone
				return false, state, trailingBackslash, 0, false, nil
			case '"':
				markNonAssignToken()
				pushCtx(ctxDouble)
				state.lastEmitted = '"'
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = false
				state.prefixMode = prefixNone
				i += 2
				continue
			case '(':
				pushCtx(ctxCmdSubst)
				state.lastEmitted = '('
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = true
				state.prefixMode = prefixNone
				resetAssignCmdStart()
				i += 2
				continue
			case '[':
				markNonAssignToken()
				pushCtx(ctxArithBracket)
				state.lastEmitted = '['
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = false
				state.prefixMode = prefixNone
				i += 2
				continue
			case '{':
				markNonAssignToken()
				pushCtx(ctxParamSubst)
				state.lastEmitted = '{'
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = false
				state.prefixMode = prefixNone
				i += 2
				continue
			}
		}
		if top == ctxCaseBody && line[i] == ';' {
			lastWasPipe = false
			state.prefixMode = prefixNone
			if i+1 == len(line) {
				state.lastEmitted = ';'
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = true
				return false, state, true, 0, false, nil
			}
			if line[i+1] == ';' {
				if i+2 == len(line) {
					setTopCtx(ctxCasePattern)
					state.lastEmitted = ';'
					state.hasEmitted = true
					state.lastEscaped = false
					state.lastClosedCmdSubst = false
					state.atCmdStart = true
					return false, state, true, 0, false, nil
				}
				setTopCtx(ctxCasePattern)
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = true
				if line[i+2] == '&' {
					state.lastEmitted = '&'
					i += 3
				} else {
					state.lastEmitted = ';'
					i += 2
				}
				continue
			}
			if line[i+1] == '&' {
				setTopCtx(ctxCasePattern)
				state.lastEmitted = '&'
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = true
				i += 2
				continue
			}
		}
		if line[i] == '|' {
			if i+1 < len(line) && line[i+1] == '|' {
				markCaseHeaderWord()
				markNonEmptySubshell()
				state.lastEmitted = '|'
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.prefixMode = prefixNone
				state.atCmdStart = (top != ctxCasePattern)
				if top != ctxCasePattern {
					resetAssignCmdStart()
				} else {
					clearAssignPos()
				}
				lastWasPipe = false
				i += 2
				continue
			}
			if allowsMultilinePipe(state) {
				step := 1
				emitted := byte('|')
				if i+1 < len(line) && line[i+1] == '&' {
					step = 2
					emitted = '&'
				}
				markNonEmptySubshell()
				state.lastEmitted = emitted
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.prefixMode = prefixNone
				state.atCmdStart = true
				resetAssignCmdStart()
				lastWasPipe = true
				hasPipeMatch = true
				pipeEnd = i + step
				i += step
				continue
			}
			lastWasPipe = false
		}
		if lastWasPipe && line[i] == '{' && allowsMultilinePipe(state) &&
			!state.lastEscaped && (!state.hasEmitted || isShellWordSep(state.lastEmitted)) &&
			(i+1 == len(line) || isShellWhitespace(line[i+1])) {
			markNonEmptySubshell()
			state.lastEmitted = '{'
			state.hasEmitted = true
			state.lastEscaped = false
			state.lastClosedCmdSubst = false
			state.atCmdStart = true
			state.prefixMode = prefixNone
			resetAssignCmdStart()
			hasPipeMatch = true
			pipeEnd = i + 1
			i++
			continue
		}
		if !state.lastEscaped && (!state.hasEmitted || isShellWordSep(state.lastEmitted)) {
			if top == ctxCaseHeaderWord && matchReservedWordBytesAt(line, i, "in", false) {
				setTopCtx(ctxCasePattern)
				state.lastEmitted = 'n'
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = true
				state.prefixMode = prefixNone
				clearAssignPos()
				lastWasPipe = false
				i += 2
				continue
			}
			if (top == ctxNormal || isCmdBodyCtx(top)) && state.prefixMode == prefixTime {
				if matchReservedWordBytesAt(line, i, "-p", true) {
					markNonEmptySubshell()
					state.lastEmitted = 'p'
					state.hasEmitted = true
					state.lastEscaped = false
					state.lastClosedCmdSubst = false
					state.atCmdStart = true
					state.prefixMode = prefixTime
					resetAssignCmdStart()
					lastWasPipe = false
					i += 2
					continue
				}
				if matchReservedWordBytesAt(line, i, "--", true) {
					markNonEmptySubshell()
					state.lastEmitted = '-'
					state.hasEmitted = true
					state.lastEscaped = false
					state.lastClosedCmdSubst = false
					state.atCmdStart = true
					state.prefixMode = prefixNone
					resetAssignCmdStart()
					lastWasPipe = false
					i += 2
					continue
				}
				if !isShellWhitespace(line[i]) {
					state.prefixMode = prefixNone
				}
			}
			if (top == ctxNormal || isCmdBodyCtx(top)) && state.prefixMode == prefixCoprocAfterName {
				if isCmdBodyCtx(top) && matchReservedWordBytesAt(line, i, "case", true) {
					markNonEmptySubshell()
					pushCtx(ctxCaseHeader)
					state.lastEmitted = 'e'
					state.hasEmitted = true
					state.lastEscaped = false
					state.lastClosedCmdSubst = false
					state.atCmdStart = false
					state.prefixMode = prefixNone
					clearAssignPos()
					lastWasPipe = false
					i += 4
					continue
				}
				if matchReservedWordBytesAt(line, i, "for", true) {
					markNonEmptySubshell()
					state.lastEmitted = 'r'
					state.hasEmitted = true
					state.lastEscaped = false
					state.lastClosedCmdSubst = false
					state.atCmdStart = false
					state.prefixMode = prefixFor
					clearAssignPos()
					lastWasPipe = false
					i += 3
					continue
				}
				if kwLen := matchCmdIntroducerBytes(line, i); kwLen > 0 {
					markNonEmptySubshell()
					state.lastEmitted = line[i+kwLen-1]
					state.hasEmitted = true
					state.lastEscaped = false
					state.lastClosedCmdSubst = false
					state.atCmdStart = true
					state.prefixMode = prefixNone
					resetAssignCmdStart()
					lastWasPipe = false
					i += kwLen
					continue
				}
				if !isShellWhitespace(line[i]) {
					state.prefixMode = prefixNone
				}
			}
			if state.atCmdStart {
				if (top == ctxCasePattern || top == ctxCaseBody) && matchReservedWordBytesAt(line, i, "esac", false) {
					popCtx()
					state.lastEmitted = 'c'
					state.hasEmitted = true
					state.lastEscaped = false
					state.lastClosedCmdSubst = false
					state.atCmdStart = false
					state.prefixMode = prefixNone
					clearAssignPos()
					lastWasPipe = false
					i += 4
					continue
				}
				if top == ctxNormal || isCmdBodyCtx(top) {
					if isCmdBodyCtx(top) && matchReservedWordBytesAt(line, i, "case", true) {
						markNonEmptySubshell()
						pushCtx(ctxCaseHeader)
						state.lastEmitted = 'e'
						state.hasEmitted = true
						state.lastEscaped = false
						state.lastClosedCmdSubst = false
						state.atCmdStart = false
						state.prefixMode = prefixNone
						clearAssignPos()
						lastWasPipe = false
						i += 4
						continue
					}
					if matchReservedWordBytesAt(line, i, "for", true) {
						markNonEmptySubshell()
						state.lastEmitted = 'r'
						state.hasEmitted = true
						state.lastEscaped = false
						state.lastClosedCmdSubst = false
						state.atCmdStart = false
						state.prefixMode = prefixFor
						clearAssignPos()
						lastWasPipe = false
						i += 3
						continue
					}
					if matchReservedWordBytesAt(line, i, "function", true) {
						markNonEmptySubshell()
						state.lastEmitted = 'n'
						state.hasEmitted = true
						state.lastEscaped = false
						state.lastClosedCmdSubst = false
						state.atCmdStart = false
						state.prefixMode = prefixFunctionName
						clearAssignPos()
						lastWasPipe = false
						i += 8
						continue
					}
					if matchReservedWordBytesAt(line, i, "time", true) {
						markNonEmptySubshell()
						state.lastEmitted = 'e'
						state.hasEmitted = true
						state.lastEscaped = false
						state.lastClosedCmdSubst = false
						state.atCmdStart = true
						state.prefixMode = prefixTime
						resetAssignCmdStart()
						lastWasPipe = false
						i += 4
						continue
					}
					if matchReservedWordBytesAt(line, i, "coproc", true) {
						markNonEmptySubshell()
						state.lastEmitted = 'c'
						state.hasEmitted = true
						state.lastEscaped = false
						state.lastClosedCmdSubst = false
						state.atCmdStart = true
						state.prefixMode = prefixCoprocStart
						resetAssignCmdStart()
						lastWasPipe = false
						i += 6
						continue
					}
					if kwLen := matchCmdIntroducerBytes(line, i); kwLen > 0 {
						markNonEmptySubshell()
						state.lastEmitted = line[i+kwLen-1]
						state.hasEmitted = true
						state.lastEscaped = false
						state.lastClosedCmdSubst = false
						state.atCmdStart = true
						state.prefixMode = prefixNone
						resetAssignCmdStart()
						lastWasPipe = false
						i += kwLen
						continue
					}
				}
			}
			if (top == ctxNormal || isCmdBodyCtx(top)) && state.inAssignPos && !state.inDeclBuiltin && state.assignWordState == assignWordIdle {
				if kwLen := matchDeclBuiltinBytes(line, i); kwLen > 0 {
					markNonEmptySubshell()
					state.lastEmitted = line[i+kwLen-1]
					state.hasEmitted = true
					state.lastEscaped = false
					state.lastClosedCmdSubst = false
					state.atCmdStart = false
					state.prefixMode = prefixNone
					state.inAssignPos = true
					state.inDeclBuiltin = true
					state.assignWordState = assignWordIdle
					lastWasPipe = false
					i += kwLen
					continue
				}
			}
		}
		if line[i] == '(' {
			wasPrefixFor := (state.prefixMode == prefixFor)
			state.prefixMode = prefixNone
			if isArithCtx(top) {
				lastWasPipe = false
				pushCtx(ctxArithParen)
				state.lastEmitted = '('
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = false
				clearAssignPos()
				i++
				continue
			}
			if top != ctxCasePattern && i+1 < len(line) && line[i+1] == '(' {
				isFor := wasPrefixFor || precededByForKeywordBytes(line, i)
				if state.atCmdStart || isFor {
					endIdx, status := scanArithDoubleParenBytesStatus(line, i, isFor)
					if status != arithRejected {
						if status == arithClosed && heredocs != nil && !compact && !bytes.ContainsAny(line[i+2:endIdx-2], "$`") {
							markNonEmptySubshell()
							state.lastEmitted = ')'
							state.hasEmitted = true
							state.lastEscaped = false
							state.lastClosedCmdSubst = false
							state.atCmdStart = false
							clearAssignPos()
							lastWasPipe = false
							i = endIdx
							continue
						}
						markNonEmptySubshell()
						pushCtx(ctxArith)
						state.lastEmitted = '('
						state.hasEmitted = true
						state.lastEscaped = false
						state.lastClosedCmdSubst = false
						state.atCmdStart = false
						clearAssignPos()
						lastWasPipe = false
						i += 2
						continue
					}
				}
			}
			if top == ctxCasePattern {
				lastWasPipe = false
				if state.atCmdStart {
					state.lastEmitted = '('
					state.hasEmitted = true
					state.lastEscaped = false
					state.lastClosedCmdSubst = false
					state.atCmdStart = false
					clearAssignPos()
					i++
					continue
				}
				pushCtx(ctxSubshell)
				state.lastEmitted = '('
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = true
				resetAssignCmdStart()
				i++
				continue
			}
			if isCmdBodyCtx(top) {
				markNonEmptySubshell()
				pushCtx(ctxSubshellEmpty)
				state.lastEmitted = '('
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = true
				resetAssignCmdStart()
				if lastWasPipe {
					hasPipeMatch = true
					pipeEnd = i + 1
				}
				i++
				continue
			}
			if lastWasPipe && allowsMultilinePipe(state) {
				state.lastEmitted = '('
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = true
				resetAssignCmdStart()
				hasPipeMatch = true
				pipeEnd = i + 1
				i++
				continue
			}
			lastWasPipe = false
		}
		if line[i] == ')' {
			lastWasPipe = false
			state.prefixMode = prefixNone
			if top == ctxArithParen {
				popCtx()
				state.lastEmitted = ')'
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = false
				clearAssignPos()
				i++
				continue
			}
			if top == ctxArith || top == ctxArithSubst {
				if i+1 < len(line) && line[i+1] == ')' {
					wasSubst := top == ctxArithSubst
					popCtx()
					state.lastEmitted = ')'
					state.hasEmitted = true
					state.lastEscaped = false
					state.lastClosedCmdSubst = wasSubst
					state.atCmdStart = false
					clearAssignPos()
					i += 2
					continue
				}
				if top == ctxArithSubst {
					setTopCtx(ctxCmdSubst)
				} else {
					setTopCtx(ctxSubshell)
				}
				state.lastEmitted = ')'
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = false
				clearAssignPos()
				if i+1 == len(line) {
					return false, state, true, 0, false, nil
				}
				i++
				continue
			}
			if top == ctxCasePattern {
				setTopCtx(ctxCaseBody)
				state.lastEmitted = ')'
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = true
				resetAssignCmdStart()
			} else if top == ctxCmdSubst {
				popCtx()
				state.lastEmitted = ')'
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = true
				state.atCmdStart = false
				clearAssignPos()
			} else if top == ctxSubshellEmpty {
				popCtx()
				state.lastEmitted = ')'
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = true
				resetAssignCmdStart()
			} else if top == ctxSubshell {
				popCtx()
				state.lastEmitted = ')'
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = false
				clearAssignPos()
			} else {
				state.lastEmitted = ')'
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = false
				clearAssignPos()
			}
			i++
			continue
		}
		if top == ctxArithBracket && line[i] == '[' {
			lastWasPipe = false
			pushCtx(ctxArithBracket)
			state.lastEmitted = '['
			state.hasEmitted = true
			state.lastEscaped = false
			state.lastClosedCmdSubst = false
			state.atCmdStart = false
			state.prefixMode = prefixNone
			i++
			continue
		}
		if top == ctxArithBracket && line[i] == ']' {
			lastWasPipe = false
			popCtx()
			state.lastEmitted = ']'
			state.hasEmitted = true
			state.lastEscaped = false
			state.lastClosedCmdSubst = false
			state.atCmdStart = false
			state.prefixMode = prefixNone
			i++
			continue
		}
		if line[i] == '[' && (top == ctxNormal || isCmdBodyCtx(top)) &&
			state.inAssignPos && state.assignWordState == assignWordIdent &&
			state.hasEmitted && !state.lastEscaped && isAssignArraySubscriptPrefixBytes(line, i) &&
			bytes.IndexByte(line[i+1:], ']') >= 0 {
			if hdScanner == nil {
				hdBudget = len(line)*32 + 4096
				tmp := newRedirScannerWithBudget(string(line), &hdBudget)
				hdScanner = &tmp
			}
			if endIdx, ok, _ := hdScanner.scanBracketSubscriptEx(i+1, 1, true); ok && hasAssignAfterBracketBytes(line, endIdx) {
				if cutLimit != nil && i < *cutLimit && endIdx > *cutLimit {
					*cutLimit = endIdx
				}
				lastWasPipe = false
				markNonEmptySubshell()
				state.lastEmitted = ']'
				state.hasEmitted = true
				state.lastEscaped = false
				state.lastClosedCmdSubst = false
				state.atCmdStart = false
				state.prefixMode = prefixNone
				state.assignWordState = assignWordAssign
				i = endIdx
				continue
			}
		}
		if top == ctxParamSubst && line[i] == '}' {
			lastWasPipe = false
			popCtx()
			state.lastEmitted = '}'
			state.hasEmitted = true
			state.lastEscaped = false
			state.lastClosedCmdSubst = false
			state.atCmdStart = false
			state.prefixMode = prefixNone
			i++
			continue
		}
		b := line[i]
		if compact && (b == ' ' || b == '\t') {
			j := i + 1
			for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
				j++
			}
			if wasPrevUnquotedSpace {
				skipRange(i, j)
			} else if j-i > 1 || b == '\t' {
				replaceRangeWithSpace(i, j)
			}
			prevEmittedUnquotedSpace = true
			b = ' '
			i = j - 1
		}
		if b != ' ' && b != '\t' && b != '\r' {
			lastWasPipe = false
		}
		if !isShellWhitespace(b) {
			markNonEmptySubshell()
		}
		if top == ctxCaseHeader && !isShellWhitespace(b) {
			setTopCtx(ctxCaseHeaderWord)
		}
		if b == '<' || b == '>' {
			state.afterRedirOp = true
		} else if b == '-' && wasAfterRedirOp && state.lastEmitted == '<' {
			state.afterRedirOp = true
		} else if b == ' ' || b == '\t' {
			state.afterRedirOp = wasAfterRedirOp
		}
		state.lastEmitted = b
		state.hasEmitted = true
		state.lastEscaped = false
		state.lastClosedCmdSubst = false
		if top == ctxCasePattern {
			state.prefixMode = prefixNone
			clearAssignPos()
			switch b {
			case ' ', '\t', '\n', '\r':
				// preserve atCmdStart across whitespace/newlines in case pattern list
			default:
				state.atCmdStart = false
			}
		} else {
			switch state.prefixMode {
			case prefixFunctionName:
				if isShellWhitespace(b) {
					state.atCmdStart = false
				} else if !isShellWordSep(b) {
					state.prefixMode = prefixFunctionWord
					state.atCmdStart = false
				} else {
					state.prefixMode = prefixNone
					state.atCmdStart = (b == ';' || b == '&' || b == '|')
					if state.atCmdStart {
						resetAssignCmdStart()
					}
				}
			case prefixFunctionWord:
				if isShellWhitespace(b) {
					state.prefixMode = prefixNone
					state.atCmdStart = true
					resetAssignCmdStart()
				} else if !isShellWordSep(b) {
					state.atCmdStart = false
				} else {
					state.prefixMode = prefixNone
					state.atCmdStart = (b == ';' || b == '&' || b == '|')
					if state.atCmdStart {
						resetAssignCmdStart()
					}
				}
			case prefixCoprocStart:
				if isShellWhitespace(b) {
					// preserve atCmdStart and prefixCoprocStart across whitespace
				} else if isIdentStart(b) {
					state.prefixMode = prefixCoprocName
					state.atCmdStart = false
					clearAssignPos()
				} else {
					state.prefixMode = prefixNone
					state.atCmdStart = (b == ';' || b == '&' || b == '|')
					if state.atCmdStart {
						resetAssignCmdStart()
					}
				}
			case prefixCoprocName:
				if isIdentChar(b) {
					state.atCmdStart = false
				} else if isShellWhitespace(b) {
					state.prefixMode = prefixCoprocAfterName
					state.atCmdStart = false
					clearAssignPos()
				} else {
					state.prefixMode = prefixNone
					state.atCmdStart = (b == ';' || b == '&' || b == '|')
					if state.atCmdStart {
						resetAssignCmdStart()
					}
				}
			case prefixCoprocAfterName:
				if isShellWhitespace(b) {
					// preserve prefixCoprocAfterName across whitespace
				} else {
					state.prefixMode = prefixNone
					state.atCmdStart = (b == ';' || b == '&' || b == '|')
					if state.atCmdStart {
						resetAssignCmdStart()
					}
				}
			case prefixTime:
				if b == ' ' || b == '\t' {
					// preserve atCmdStart and prefixTime across horizontal whitespace
				} else if b == ';' || b == '&' || b == '|' || b == '\n' {
					state.prefixMode = prefixNone
					state.atCmdStart = true
					resetAssignCmdStart()
				} else {
					state.prefixMode = prefixNone
					state.atCmdStart = false
				}
			case prefixFor:
				if b == ' ' || b == '\t' {
					// preserve prefixFor across horizontal whitespace
				} else if b == ';' || b == '&' || b == '|' || b == '\n' {
					state.prefixMode = prefixNone
					state.atCmdStart = true
					resetAssignCmdStart()
				} else {
					state.prefixMode = prefixNone
					state.atCmdStart = false
				}
			default:
				switch b {
				case ';', '&', '|', '\n', '(':
					state.atCmdStart = true
					resetAssignCmdStart()
				case ' ', '\t', '\r':
					if (state.assignWordState == assignWordIdent || state.assignWordState == assignWordOther) && !state.inDeclBuiltin {
						state.inAssignPos = false
					}
					state.assignWordState = assignWordIdle
				default:
					state.atCmdStart = false
					if state.inAssignPos {
						switch state.assignWordState {
						case assignWordIdle:
							if isIdentStart(b) {
								state.assignWordState = assignWordIdent
							} else {
								state.assignWordState = assignWordOther
							}
						case assignWordIdent:
							if isIdentChar(b) {
								// stay assignWordIdent
							} else if b == '=' || (b == '+' && i+1 < len(line) && line[i+1] == '=') {
								state.assignWordState = assignWordAssign
							} else {
								state.assignWordState = assignWordOther
							}
						}
					}
				}
			}
		}
		i++
	}
	if lastWasPipe && hasPipeMatch && allowsMultilinePipe(state) {
		return false, state, false, pipeEnd, true, nil
	}
	return false, state, false, 0, false, nil
}

// lexShellEndState lexes line with full POSIX/Bash quoting and substitution context tracking,
// returning whether line ends with an active unescaped odd backslash line continuation and
// whether line ends with an unbalanced quote or substitution context.
func lexShellEndState(line []byte) (activeLineContinuation bool, openQuote bool) {
	cont, endState, _ := lexShellEndStateFrom(newLineLexState(false, nil), line)
	return cont, endState.inSingle || len(endState.stack) > 0
}

// endsWithActiveLineContinuation reports whether line ends with an unescaped odd backslash run
// outside single quotes ('...' / $'...') and outside an active POSIX/Bash `#` comment.
func endsWithActiveLineContinuation(line []byte) bool {
	if len(line) == 0 || line[len(line)-1] != '\\' {
		return false
	}
	cont, _ := lexShellEndState(line)
	return cont
}

func hasOpenQuote(line []byte) bool {
	hasQuoteOrGroup := false
	for idx, b := range line {
		if b == '\'' || b == '"' || b == '(' || b == '{' || b == '`' || (b == '[' && idx > 0 && line[idx-1] == '$') {
			hasQuoteOrGroup = true
			break
		}
	}
	if !hasQuoteOrGroup {
		return false
	}
	_, open := lexShellEndState(line)
	return open
}

func hasOddTrailingBackslashes(line []byte) bool {
	bs := 0
	for k := len(line) - 1; k >= 0 && line[k] == '\\'; k-- {
		bs++
	}
	return bs%2 == 1
}

func (w *LineWatcher) resetEvictedCompact() {
	w.evictedCompactPrefix = w.evictedCompactPrefix[:0]
	w.evictedCompactTruncated = false
	w.evictedLinePipe = false
}

func (w *LineWatcher) noteEvictedPrefixMutation() {
	if w.evictedBytes > 0 && (w.trueCol <= w.evictedBytes || w.cursor == 0) {
		w.lexState.inComment = false
		w.evictedPrefixMutated = true
		w.resetEvictedCompact()
	}
}

func (w *LineWatcher) moveToLineStart() {
	w.trueCol = 0
	w.cursor = 0
}

func (w *LineWatcher) moveToLineEnd() {
	w.cursor = len(w.line)
	w.trueCol = w.evictedBytes + len(w.line)
}

func (w *LineWatcher) moveLeft(steps int) {
	if steps <= 0 {
		steps = 1
	}
	if w.cursor > len(w.line) {
		w.cursor = len(w.line)
	}
	if w.cursor < 0 {
		w.cursor = 0
	}
	for i := 0; i < steps; i++ {
		if w.trueCol <= 0 {
			w.trueCol = 0
			w.cursor = 0
			break
		}
		if w.cursor == 0 || (w.trueCol > w.cursor && w.trueCol < w.evictedBytes+w.cursor) {
			w.trueCol--
			continue
		}
		prev := w.cursor - 1
		for prev > 0 && !utf8.RuneStart(w.line[prev]) {
			prev--
		}
		delta := w.cursor - prev
		w.cursor = prev
		w.trueCol -= delta
		if w.trueCol < 0 {
			w.trueCol = 0
		}
	}
}

func (w *LineWatcher) moveRight(steps int) {
	if steps <= 0 {
		steps = 1
	}
	if w.cursor < 0 {
		w.cursor = 0
	}
	if w.cursor > len(w.line) {
		w.cursor = len(w.line)
	}
	maxTrueCol := w.evictedBytes + len(w.line)
	for i := 0; i < steps; i++ {
		if w.trueCol >= maxTrueCol {
			w.trueCol = maxTrueCol
			w.cursor = len(w.line)
			break
		}
		if w.trueCol < w.evictedBytes+w.cursor {
			w.trueCol++
		} else if w.cursor < len(w.line) {
			_, size := utf8.DecodeRune(w.line[w.cursor:])
			if size <= 0 {
				size = 1
			}
			w.cursor += size
			w.trueCol += size
			if w.trueCol > maxTrueCol {
				w.trueCol = maxTrueCol
			}
		}
	}
}

func (w *LineWatcher) clearLine() {
	w.ps2Prefix = w.ps2Prefix[:0]
	w.line = w.line[:0]
	w.multiLineBuf = w.multiLineBuf[:0]
	w.multiLinePipe = false
	w.lexState = newLineLexState(false, nil)
	w.lineStartState = newLineLexState(false, nil)
	w.ps2StartState = newLineLexState(false, nil)
	w.evictedBytes = 0
	w.evictedPrefixMutated = false
	w.resetEvictedCompact()
	w.evictedLineHeredocs = w.evictedLineHeredocs[:0]
	w.deferredHeredocs = w.deferredHeredocs[:0]
	w.pendingHeredocs = w.pendingHeredocs[:0]
	w.heredocBodyBuf = w.heredocBodyBuf[:0]
	w.heredocLineEvictedNonTab = false
	w.heredocLineEvictedComment = false
	w.heredocNeedsScriptInspect = false
	w.heredocMultiStart = 0
	w.trueCol = 0
	w.cursor = 0
	w.dirtySinceNUL = false
}

func isBlankOrCommentLine(line []byte) bool {
	i := 0
	for i < len(line) && (line[i] == ' ' || line[i] == '\t' || line[i] == '\r') {
		i++
	}
	return i == len(line) || line[i] == '#'
}

// compactUnquotedPadding runs the unified POSIX/Bash shell lexer state machine (lexShellStateCore)
// to collapse runs of unquoted, unescaped ASCII spaces/tabs to a single ASCII space, drop unquoted
// empty quote pairs (`""` and `''`, when not preceded by `\` or `$`, not immediately before `#` or
// end of chunk, and not the `case` header word), and emit `#` once while dropping dead comment-body
// bytes until `\n`. Using the exact same state machine as lexShellEndStateFrom guarantees 100% parity
// across case/in/esac, function, time, coproc, and nested substitutions so large padding cannot evict
// command prefixes from w.evictedCompactPrefix or w.ps2Prefix.
func compactUnquotedPadding(init shellLexState, buf []byte) []byte {
	if len(buf) == 0 {
		return buf
	}
	_, _, _, _, _, compacted := lexShellStateCore(init, buf, false, true, 0, nil, nil)
	return compacted
}

// compactUnquotedPaddingAfter lexes prefix+chunk starting from init so multi-byte shell introducers
// split across the PS2 boundary (e.g. `$\` + `\n` + `'...'`, `<` + `(`, `$(`, `;;`, `""` + `#`)
// resolve accurately, while emitting only the compacted bytes from chunk (indices >= len(prefix)).
func compactUnquotedPaddingAfter(init shellLexState, prefix, chunk []byte) []byte {
	if len(chunk) == 0 {
		return chunk
	}
	if len(prefix) == 0 {
		return compactUnquotedPadding(init, chunk)
	}
	combined := make([]byte, len(prefix)+len(chunk))
	copy(combined, prefix)
	copy(combined[len(prefix):], chunk)
	_, _, _, _, _, compacted := lexShellStateCore(init, combined, false, true, len(prefix), nil, nil)
	return compacted
}

// compactAllHorizontalWhitespace collapses runs of 2+ horizontal whitespace bytes (' '/'\t')
// unconditionally to a single ASCII space (preserving `\ ` escaped spaces), independent of
// shell quote state, so whitespace padding cannot evict prior commands from an overflowing
// buffer even under quote-parity inversion.
func compactAllHorizontalWhitespace(buf []byte) []byte {
	if len(buf) < 2 {
		return buf
	}
	out := make([]byte, 0, len(buf))
	changed := false
	prevSpace := false
	for i := 0; i < len(buf); {
		b := buf[i]
		if b == '\\' && i+1 < len(buf) {
			out = append(out, b, buf[i+1])
			prevSpace = false
			i += 2
			continue
		}
		if b == ' ' || b == '\t' {
			if prevSpace {
				changed = true
				i++
				continue
			}
			out = append(out, ' ')
			if b == '\t' {
				changed = true
			}
			prevSpace = true
			i++
			continue
		}
		prevSpace = false
		out = append(out, b)
		i++
	}
	if !changed {
		return buf
	}
	return out
}

// compactMultiLinePadding strips empty line-continuation lines (`\n[ \t]*\\\r?\n` -> `\n`)
// and collapses consecutive blank lines (`\n(?:[ \t]*\r?\n)+` -> `\n`) while preserving
// lines containing non-whitespace tokens before `\` (such as `'; rm \`).
func compactMultiLinePadding(buf []byte) []byte {
	firstNL := -1
	for i := 0; i < len(buf); i++ {
		if buf[i] == '\n' {
			firstNL = i
			break
		}
	}
	if firstNL < 0 {
		return buf
	}
	out := make([]byte, 0, len(buf))
	out = append(out, buf[:firstNL]...)
	changed := false
	lineStart := firstNL + 1
	for lineStart <= len(buf) {
		nl := -1
		for j := lineStart; j < len(buf); j++ {
			if buf[j] == '\n' {
				nl = j
				break
			}
		}
		hasNL := nl >= 0
		segEnd := len(buf)
		if hasNL {
			segEnd = nl
		}
		seg := buf[lineStart:segEnd]
		// Trim horizontal whitespace and CR to classify padding-only lines.
		s, e := 0, len(seg)
		for s < e && (seg[s] == ' ' || seg[s] == '\t' || seg[s] == '\r') {
			s++
		}
		for e > s && (seg[e-1] == ' ' || seg[e-1] == '\t' || seg[e-1] == '\r') {
			e--
		}
		trimmedLen := e - s
		isBlank := trimmedLen == 0
		isEmptyCont := hasNL && trimmedLen == 1 && seg[s] == '\\'
		if isBlank || isEmptyCont {
			changed = true
		} else {
			out = append(out, '\n')
			out = append(out, seg...)
		}
		if !hasNL {
			break
		}
		lineStart = nl + 1
	}
	if !changed {
		return buf
	}
	return out
}

func storeMultiLineBuf(dst []byte, combined []byte) []byte {
	combined = compactMultiLinePadding(combined)
	if len(combined) > maxLineWatchBytes {
		combined = compactAllHorizontalWhitespace(combined)
		if len(combined) > maxLineWatchBytes {
			combined = compactMultiLinePadding(combined)
		}
	}
	if len(combined) <= maxLineWatchBytes {
		return append(dst[:0], combined...)
	}
	return append(dst[:0], combined[len(combined)-maxLineWatchBytes:]...)
}

func allowsMultilinePipe(st shellLexState) bool {
	if st.inSingle || st.inComment {
		return false
	}
	if len(st.stack) == 0 {
		return true
	}
	return isCmdBodyCtx(st.stack[len(st.stack)-1])
}

// activePipeEndIndex reports whether line ends (before optional trailing whitespace and
// `# comment`) with an active, unescaped, unquoted pipe operator (`|` or Bash `|&`, NOT `||` or `>|`),
// optionally followed by open grouping tokens (`(` / `{`), including inside `(...)` subshells,
// `$(...)` command substitutions, and `case` command bodies.
// When true, it also returns the byte offset immediately after the pipe / trailing grouping tokens.
func activePipeEndIndex(init shellLexState, line []byte) (int, bool) {
	return activePipeEndIndexEx(init, line, false)
}

func activePipeEndIndexEx(init shellLexState, line []byte, continuingPipe bool) (int, bool) {
	if len(line) == 0 || init.inComment {
		return 0, false
	}
	endsWithCont, _, _, pipeEnd, hasPipe := lexShellStateEx(init, line, continuingPipe)
	if endsWithCont || !hasPipe {
		return 0, false
	}
	return pipeEnd, true
}

func endsWithActivePipe(init shellLexState, line []byte) bool {
	_, ok := activePipeEndIndex(init, line)
	return ok
}

func endsWithActivePipeEx(init shellLexState, line []byte, continuingPipe bool) bool {
	_, ok := activePipeEndIndexEx(init, line, continuingPipe)
	return ok
}

// joinMultilinePipelines collapses POSIX/Bash multiline pipelines where a line ends
// with an active `|` or `|&` (optionally followed by open grouping tokens `(` / `{`,
// even inside `(...)` / `$(...)`, with trailing `# comment`, across intermediate blank
// or `#` comment lines, standalone grouping lines like `(\n` / `{\n`, and intervening
// heredoc bodies like `curl ... <<'EOF' |\nx\nEOF\nsh`) onto a single line so pipeline
// rules match across newlines while keeping heredoc body lines inspectable separately.
func joinMultilinePipelines(s string) string {
	if !strings.ContainsRune(s, '\n') || !strings.ContainsRune(s, '|') {
		return s
	}
	lines := strings.Split(s, "\n")
	var out strings.Builder
	out.Grow(len(s))
	emittedLine := false
	writeLine := func(line string) {
		if emittedLine {
			out.WriteByte('\n')
		}
		out.WriteString(line)
		emittedLine = true
	}
	changed := false
	joining := false
	var curBuf strings.Builder
	var heredocLines []string
	var deferredHeredocs []heredocSpec
	var pendingHeredocs []heredocSpec
	flushJoined := func() {
		writeLine(curBuf.String())
		curBuf.Reset()
		for _, hl := range heredocLines {
			writeLine(hl)
		}
		heredocLines = heredocLines[:0]
	}
	state := newLineLexState(false, nil)
	for idx, rawLine := range lines {
		trimmedLine := strings.TrimSuffix(rawLine, "\r")
		if len(pendingHeredocs) > 0 {
			if joining {
				heredocLines = append(heredocLines, trimmedLine)
				changed = true
			} else {
				writeLine(trimmedLine)
			}
			if matchesHeredocDelim(trimmedLine, pendingHeredocs[0]) {
				pendingHeredocs = pendingHeredocs[1:]
			}
			continue
		}
		lineBytes := []byte(trimmedLine)
		if joining {
			if isBlankOrCommentLine(lineBytes) {
				changed = true
				continue
			}
			endsWithCont, endSt, _ := lexShellEndStateFrom(state, lineBytes)
			_, afterNL, _ := lexShellEndStateFrom(endSt, []byte{'\n'})
			afterNL.stack = capQuoteStack(afterNL.stack)
			if hds := extractLineHeredocs(state, lineBytes); len(hds) > 0 {
				deferredHeredocs = appendHeredocsCapped(deferredHeredocs, hds)
			}
			if len(deferredHeredocs) > 0 && !endsWithCont && !endSt.inSingle && !isQuotedTopContext(endSt.stack) {
				pendingHeredocs = appendHeredocsCapped(pendingHeredocs, deferredHeredocs)
				deferredHeredocs = deferredHeredocs[:0]
			}
			if allowsMultilinePipe(afterNL) {
				if pipeEnd, isPipe := activePipeEndIndexEx(state, lineBytes, true); isPipe && idx < len(lines)-1 {
					curBuf.WriteByte(' ')
					curBuf.WriteString(strings.TrimLeft(trimmedLine[:pipeEnd], " \t"))
					changed = true
					if afterNL.inSingle || len(afterNL.stack) > 0 {
						state = afterNL
					} else {
						state = newLineLexState(false, nil)
					}
					continue
				}
			}
			curBuf.WriteByte(' ')
			curBuf.WriteString(strings.TrimLeft(trimmedLine, " \t"))
			changed = true
			joining = false
			flushJoined()
			if afterNL.inSingle || len(afterNL.stack) > 0 {
				state = afterNL
			} else {
				state = newLineLexState(false, nil)
			}
			continue
		}
		endsWithCont, endSt, _ := lexShellEndStateFrom(state, lineBytes)
		_, afterNL, _ := lexShellEndStateFrom(endSt, []byte{'\n'})
		afterNL.stack = capQuoteStack(afterNL.stack)
		pipeEnd, isPipe := 0, false
		nextState := afterNL
		usedFresh := false
		var freshEnd shellLexState
		var freshCont bool
		if allowsMultilinePipe(afterNL) {
			pipeEnd, isPipe = activePipeEndIndexEx(state, lineBytes, false)
		} else if state.inSingle || len(state.stack) > 0 {
			// Companion check in case an earlier heredoc body had an unclosed quote:
			// if this line itself starts clean and ends with an active pipe, still join it.
			fresh := newLineLexState(false, nil)
			freshCont, freshEnd, _ = lexShellEndStateFrom(fresh, lineBytes)
			_, freshAfterNL, _ := lexShellEndStateFrom(freshEnd, []byte{'\n'})
			freshAfterNL.stack = capQuoteStack(freshAfterNL.stack)
			if allowsMultilinePipe(freshAfterNL) {
				pipeEnd, isPipe = activePipeEndIndexEx(fresh, lineBytes, false)
				if isPipe {
					nextState = freshAfterNL
					usedFresh = true
				}
			}
		}
		hdBase := state
		hdEnd := endSt
		hdCont := endsWithCont
		if usedFresh {
			hdBase = newLineLexState(false, nil)
			hdEnd = freshEnd
			hdCont = freshCont
		}
		if hds := extractLineHeredocs(hdBase, lineBytes); len(hds) > 0 {
			deferredHeredocs = appendHeredocsCapped(deferredHeredocs, hds)
		}
		if len(deferredHeredocs) > 0 && !hdCont && !hdEnd.inSingle && !isQuotedTopContext(hdEnd.stack) {
			pendingHeredocs = appendHeredocsCapped(pendingHeredocs, deferredHeredocs)
			deferredHeredocs = deferredHeredocs[:0]
		}
		if isPipe && idx < len(lines)-1 {
			curBuf.Reset()
			curBuf.WriteString(trimmedLine[:pipeEnd])
			joining = true
			changed = true
			if nextState.inSingle || len(nextState.stack) > 0 {
				state = nextState
			} else {
				state = newLineLexState(false, nil)
			}
			continue
		}
		writeLine(trimmedLine)
		if afterNL.inSingle || len(afterNL.stack) > 0 {
			state = afterNL
		} else {
			state = newLineLexState(false, nil)
		}
	}
	if joining {
		flushJoined()
	}
	if !changed {
		return s
	}
	return out.String()
}

func (w *LineWatcher) currentLogicalLineBytes() []byte {
	hasEvicted := !w.evictedPrefixMutated && len(w.evictedCompactPrefix) > 0
	if len(w.ps2Prefix) == 0 && !hasEvicted {
		return w.line
	}
	if len(w.line) == 0 && !hasEvicted {
		return w.ps2Prefix
	}
	total := len(w.ps2Prefix) + len(w.line)
	if hasEvicted {
		total += len(w.evictedCompactPrefix)
	}
	comb := make([]byte, 0, total)
	comb = append(comb, w.ps2Prefix...)
	if hasEvicted {
		comb = append(comb, w.evictedCompactPrefix...)
	}
	comb = append(comb, w.line...)
	return comb
}

func (w *LineWatcher) combinedLineBytes() []byte {
	cur := w.currentLogicalLineBytes()
	if len(w.multiLineBuf) == 0 {
		return cur
	}
	comb := make([]byte, 0, len(w.multiLineBuf)+1+len(cur))
	comb = append(comb, w.multiLineBuf...)
	comb = append(comb, '\n')
	comb = append(comb, cur...)
	return comb
}

func needsDropAdvanceOn(buf []byte, d, maxD int) bool {
	if d <= 0 || d >= maxD || d >= len(buf)-1 {
		return false
	}
	prev, cur := buf[d-1], buf[d]
	if isASCIILetter(prev) && (isShellWhitespace(cur) || !isShellWordSep(cur)) {
		return true
	}
	if prev == '-' && (cur == 'p' || cur == '-' || isShellWhitespace(cur)) {
		return true
	}
	if (prev == '{' || prev == '!') && (isShellWhitespace(cur) || (prev == '{' && cur == ';')) {
		return true
	}
	if prev == ';' && (cur == ';' || cur == '&') {
		return true
	}
	return false
}

func (w *LineWatcher) flushOrContinue(isCR bool) *Alert {
	if len(w.pendingHeredocs) > 0 {
		if isCR {
			w.skipNextLF = true
		}
		return w.flushLine()
	}
	if len(w.line) > 0 && w.line[len(w.line)-1] == '\\' {
		var endsWithCont bool
		useStartState := false
		useFreshState := false
		if w.evictedBytes == 0 {
			endsWithCont, _, _ = lexShellEndStateFrom(w.ps2StartState, w.currentLogicalLineBytes())
		} else {
			endsWithCont, _, _ = lexShellEndStateFrom(w.lexState, w.line)
			if !endsWithCont && w.evictedPrefixMutated {
				if contStart, _, _ := lexShellEndStateFrom(w.lineStartState, w.line); contStart {
					endsWithCont = true
					useStartState = true
				} else if hasOddTrailingBackslashes(w.line) {
					endsWithCont = true
					useFreshState = true
				}
			}
		}
		if endsWithCont {
			w.line = w.line[:len(w.line)-1]
			var endState shellLexState
			if w.evictedBytes == 0 {
				_, endState, _ = lexShellEndStateFrom(w.ps2StartState, w.currentLogicalLineBytes())
				endState.stack = capQuoteStack(endState.stack)

				if len(w.ps2Prefix)+len(w.line) > maxLineWatchBytes {
					if a := inspectCommand(string(w.currentLogicalLineBytes()), true); a != nil {
						w.pendingAlert = betterAlert(w.pendingAlert, a)
					}
					if len(w.multiLineBuf) > 0 && (w.pendingAlert == nil || severityRank(w.pendingAlert.Severity) < 3) {
						if a := inspectCommand(string(w.combinedLineBytes()), true); a != nil {
							w.pendingAlert = betterAlert(w.pendingAlert, a)
						}
					}
					w.ps2Prefix = append(w.ps2Prefix, w.line...)
					w.ps2Prefix = compactUnquotedPadding(w.ps2StartState, w.ps2Prefix)
					if len(w.ps2Prefix) > maxLineWatchBytes {
						w.ps2Prefix = compactAllHorizontalWhitespace(w.ps2Prefix)
					}
					if len(w.ps2Prefix) > maxLineWatchBytes {
						hds, nextPS2State, trim := trimShellPrefixWithHeredocs(w.ps2StartState, w.ps2Prefix, len(w.ps2Prefix)-maxLineWatchBytes)
						w.deferredHeredocs = appendHeredocsCapped(w.deferredHeredocs, hds)
						w.ps2StartState = nextPS2State
						rem := len(w.ps2Prefix) - trim
						copy(w.ps2Prefix, w.ps2Prefix[trim:])
						w.ps2Prefix = w.ps2Prefix[:rem]
					}
				} else {
					w.ps2Prefix = append(w.ps2Prefix, w.line...)
				}
			} else {
				// Current line already evicted part of its own prefix, so inspect before replacing ps2Prefix
				// and advance ps2StartState to the post-eviction base state so pendingBoundary at the end
				// of w.line is preserved continuously into the next PS2 line.
				if a := inspectCommand(string(w.currentLogicalLineBytes()), true); a != nil {
					w.pendingAlert = betterAlert(w.pendingAlert, a)
				}
				if len(w.multiLineBuf) > 0 && (w.pendingAlert == nil || severityRank(w.pendingAlert.Severity) < 3) {
					if a := inspectCommand(string(w.combinedLineBytes()), true); a != nil {
						w.pendingAlert = betterAlert(w.pendingAlert, a)
					}
				}
				baseState := w.lexState
				if useStartState {
					baseState = w.lineStartState
				} else if useFreshState {
					baseState = newLineLexState(false, nil)
				}
				_, endState, _ = lexShellEndStateFrom(baseState, w.line)
				endState.stack = capQuoteStack(endState.stack)
				if !w.evictedPrefixMutated && !w.evictedCompactTruncated && !useStartState && !useFreshState {
					w.ps2Prefix = append(w.ps2Prefix, w.evictedCompactPrefix...)
					w.ps2Prefix = append(w.ps2Prefix, w.line...)
					w.ps2Prefix = compactUnquotedPadding(w.ps2StartState, w.ps2Prefix)
					if len(w.ps2Prefix) > maxLineWatchBytes {
						w.ps2Prefix = compactAllHorizontalWhitespace(w.ps2Prefix)
					}
					if len(w.ps2Prefix) > maxLineWatchBytes {
						hds, nextPS2State, trim := trimShellPrefixWithHeredocs(w.ps2StartState, w.ps2Prefix, len(w.ps2Prefix)-maxLineWatchBytes)
						w.deferredHeredocs = appendHeredocsCapped(w.deferredHeredocs, hds)
						w.ps2StartState = nextPS2State
						rem := len(w.ps2Prefix) - trim
						copy(w.ps2Prefix, w.ps2Prefix[trim:])
						w.ps2Prefix = w.ps2Prefix[:rem]
					}
				} else {
					if len(w.ps2Prefix) > 0 {
						w.deferredHeredocs = appendHeredocsCapped(w.deferredHeredocs, extractLineHeredocs(w.ps2StartState, w.ps2Prefix))
					}
					w.deferredHeredocs = appendHeredocsCapped(w.deferredHeredocs, w.evictedLineHeredocs)
					if !w.evictedPrefixMutated && len(w.evictedCompactPrefix) > 0 {
						w.deferredHeredocs = appendHeredocsCapped(w.deferredHeredocs, extractLineHeredocs(w.evictedCompactStartState, w.evictedCompactPrefix))
					}
					w.ps2Prefix = append(w.ps2Prefix[:0], w.line...)
					w.ps2StartState = cloneShellLexState(baseState)
				}
			}

			w.line = w.line[:0]
			w.cursor = 0
			w.trueCol = 0
			w.evictedBytes = 0
			w.evictedPrefixMutated = false
			w.resetEvictedCompact()
			w.evictedLineHeredocs = w.evictedLineHeredocs[:0]
			w.lexState = endState
			w.lineStartState = cloneShellLexState(endState)
			w.dirtySinceNUL = true
			if isCR {
				w.skipNextLF = true
			}
			return w.takePendingAlert()
		}
	}
	alert := w.flushLine()
	if isCR && len(w.pendingHeredocs) > 0 {
		w.skipNextLF = true
	}
	return alert
}

func (w *LineWatcher) flushLine() *Alert {
	if len(w.pendingHeredocs) > 0 {
		rawTail := string(w.line)
		rawLine := string(w.currentLogicalLineBytes())
		evictedNonTab := w.heredocLineEvictedNonTab
		evictedComment := w.heredocLineEvictedComment
		w.heredocLineEvictedNonTab = false
		w.heredocLineEvictedComment = false
		w.ps2Prefix = w.ps2Prefix[:0]
		w.line = w.line[:0]
		w.evictedBytes = 0
		w.evictedPrefixMutated = false
		w.resetEvictedCompact()
		w.evictedLineHeredocs = w.evictedLineHeredocs[:0]
		w.trueCol = 0
		w.cursor = 0
		w.dirtySinceNUL = false
		w.lexState = cloneShellLexState(w.lineStartState)

		var alert *Alert
		if !evictedNonTab && matchesHeredocDelim(rawTail, w.pendingHeredocs[0]) {
			w.pendingHeredocs = w.pendingHeredocs[1:]
			if len(w.heredocBodyBuf) > 0 {
				alert = betterAlert(alert, InspectScript(string(w.heredocBodyBuf)))
				w.heredocBodyBuf = w.heredocBodyBuf[:0]
			}
			w.heredocNeedsScriptInspect = false
			w.heredocMultiStart = 0
		} else {
			suppressHash := w.heredocNeedsScriptInspect && w.heredocMultiStart < len(w.heredocBodyBuf) &&
				heredocSpanSuppressesHashComment(w.heredocBodyBuf[w.heredocMultiStart:])
			if evictedComment && !suppressHash && !hasHeredocCommentBreaker([]byte(rawLine)) {
				rawLine = "#"
			}
			if cmd := strings.TrimSpace(rawLine); cmd != "" {
				alert = betterAlert(alert, inspectCommand(cmd, true))
			}
			hasIndicator, isContOnly := heredocLineHasMultilineIndicatorEx(rawLine, suppressHash)
			wasPendingMulti := w.heredocNeedsScriptInspect
			if !wasPendingMulti && hasIndicator {
				w.heredocMultiStart = len(w.heredocBodyBuf)
				w.heredocNeedsScriptInspect = true
			}
			var shifted bool
			w.heredocBodyBuf, shifted = appendHeredocBodyLine(w.heredocBodyBuf, rawLine, suppressHash, wasPendingMulti, func(buf []byte) {
				if alert == nil || severityRank(alert.Severity) < 3 {
					alert = betterAlert(alert, InspectScript(string(buf)))
				}
			})
			if shifted || w.heredocMultiStart > len(w.heredocBodyBuf) {
				w.heredocMultiStart = 0
			}
			if wasPendingMulti && !isContOnly {
				span := w.heredocBodyBuf[w.heredocMultiStart:]
				if len(span) > 0 && (alert == nil || severityRank(alert.Severity) < 3) {
					alert = betterAlert(alert, InspectScript(string(span)))
				}
				if !heredocSpanStillOpen(span, rawLine) {
					w.heredocNeedsScriptInspect = false
					w.heredocMultiStart = len(w.heredocBodyBuf)
				}
			}
		}
		return betterAlert(w.takePendingAlert(), alert)
	}
	logical := w.currentLogicalLineBytes()
	rawLine := string(logical)
	wasEvicted := w.evictedBytes > 0
	wasEvictedMutated := w.evictedPrefixMutated
	wasEvictedCompactTruncated := w.evictedCompactTruncated
	wasEvictedLinePipe := w.evictedLinePipe && !w.evictedPrefixMutated
	wasLexInComment := w.lexState.inComment
	lineIsBlankAfterEvict := isBlankOrCommentLine(w.line)
	savedPS2 := append([]byte(nil), w.ps2Prefix...)
	savedEvictedCompact := append([]byte(nil), w.evictedCompactPrefix...)
	savedEvictedCompactStart := cloneShellLexState(w.evictedCompactStartState)
	savedEvictedLineHeredocs := append([]heredocSpec(nil), w.evictedLineHeredocs...)
	savedLine := append([]byte(nil), w.line...)
	var endState shellLexState
	var pipeBaseState shellLexState
	var pipeCheckBytes []byte
	if w.evictedBytes == 0 {
		pipeBaseState = w.ps2StartState
		pipeCheckBytes = logical
		_, endState, _ = lexShellEndStateFrom(w.ps2StartState, logical)
	} else if w.evictedPrefixMutated {
		pipeBaseState = w.lineStartState
		pipeCheckBytes = savedLine
		_, endState, _ = lexShellEndStateFrom(w.lineStartState, w.line)
	} else {
		pipeBaseState = w.lexState
		pipeCheckBytes = savedLine
		_, endState, _ = lexShellEndStateFrom(w.lexState, w.line)
	}
	var heredocs []heredocSpec
	if !wasEvicted {
		heredocs = extractLineHeredocs(w.ps2StartState, logical)
	} else if !wasEvictedMutated && !wasEvictedCompactTruncated {
		hdBase := w.lineStartState
		if len(savedPS2) > 0 {
			hdBase = w.ps2StartState
		}
		heredocs = extractLineHeredocs(hdBase, logical)
	} else {
		if len(savedPS2) > 0 {
			heredocs = appendHeredocsCapped(heredocs, extractLineHeredocs(w.ps2StartState, savedPS2))
		}
		heredocs = appendHeredocsCapped(heredocs, savedEvictedLineHeredocs)
		if !wasEvictedMutated && len(savedEvictedCompact) > 0 {
			tail := make([]byte, 0, len(savedEvictedCompact)+len(savedLine))
			tail = append(tail, savedEvictedCompact...)
			tail = append(tail, savedLine...)
			heredocs = appendHeredocsCapped(heredocs, extractLineHeredocs(savedEvictedCompactStart, tail))
		} else {
			heredocs = appendHeredocsCapped(heredocs, extractLineHeredocs(pipeBaseState, pipeCheckBytes))
		}
	}
	evictedBlankOrComment := wasEvicted && !wasEvictedMutated && !wasEvictedLinePipe &&
		((wasLexInComment && isBlankOrCommentLine(savedEvictedCompact)) || (w.lexState.atCmdStart && isBlankOrCommentLine(logical)))
	lineIsBlankOrComment := (!wasEvicted && isBlankOrCommentLine(logical)) || evictedBlankOrComment
	cmd := strings.TrimSpace(rawLine)
	w.ps2Prefix = w.ps2Prefix[:0]
	w.line = w.line[:0]
	w.evictedBytes = 0
	w.evictedPrefixMutated = false
	w.resetEvictedCompact()
	w.evictedLineHeredocs = w.evictedLineHeredocs[:0]
	w.trueCol = 0
	w.cursor = 0
	w.dirtySinceNUL = false

	alert := inspectCommand(cmd, true)
	var combinedBytes []byte
	if len(w.multiLineBuf) > 0 {
		combinedBytes = make([]byte, 0, len(w.multiLineBuf)+1+len(rawLine))
		combinedBytes = append(combinedBytes, w.multiLineBuf...)
		combinedBytes = append(combinedBytes, '\n')
		combinedBytes = append(combinedBytes, rawLine...)
		if cmd != "" && (alert == nil || severityRank(alert.Severity) < 3) {
			combinedCmd := strings.TrimSpace(string(combinedBytes))
			alert = betterAlert(alert, inspectCommand(combinedCmd, true))
		}
	} else {
		combinedBytes = []byte(rawLine)
	}

	_, nextLineState, _ := lexShellEndStateFrom(endState, []byte{'\n'})
	nextLineState.stack = capQuoteStack(nextLineState.stack)
	pipeEnd := -1
	lineEndsWithPipe := false
	if allowsMultilinePipe(nextLineState) {
		continuingPipe := w.multiLinePipe || wasEvictedLinePipe
		if pe, ok := activePipeEndIndexEx(pipeBaseState, pipeCheckBytes, continuingPipe); ok {
			lineEndsWithPipe = true
			pipeEnd = pe
		} else if wasEvictedLinePipe && (wasLexInComment || lineIsBlankAfterEvict) {
			lineEndsWithPipe = true
			pipeEnd = -1
		}
	}

	// Build stored multiline buffer payload, stripping any trailing `# ...` comment after an
	// active pipe or grouping token so comment padding cannot evict the preceding pipeline stage.
	storeLine := rawLine
	if lineEndsWithPipe {
		if !wasEvicted && pipeEnd >= 0 && pipeEnd <= len(rawLine) {
			storeLine = rawLine[:pipeEnd]
		} else if wasEvicted {
			var sb strings.Builder
			if len(savedPS2) > 0 {
				sb.Write(savedPS2)
			}
			if !wasEvictedMutated && len(savedEvictedCompact) > 0 {
				sb.Write(savedEvictedCompact)
			}
			if pipeEnd > 0 && pipeEnd <= len(savedLine) {
				sb.Write(savedLine[:pipeEnd])
			}
			storeLine = sb.String()
		}
	}
	var combinedBufBytes []byte
	if len(w.multiLineBuf) > 0 {
		combinedBufBytes = make([]byte, 0, len(w.multiLineBuf)+1+len(storeLine))
		combinedBufBytes = append(combinedBufBytes, w.multiLineBuf...)
		combinedBufBytes = append(combinedBufBytes, '\n')
		combinedBufBytes = append(combinedBufBytes, storeLine...)
	} else {
		combinedBufBytes = []byte(storeLine)
	}

	if w.multiLinePipe && lineIsBlankOrComment {
		// Preserve w.multiLineBuf UNCHANGED across blank and comment lines (including >16 KiB
		// evicted comment/blank lines) so padding can never evict the preceding pipeline stage.
		if !nextLineState.inSingle && len(nextLineState.stack) == 0 {
			nextLineState = newLineLexState(false, nil)
		}
		w.lexState = nextLineState
		w.lineStartState = cloneShellLexState(nextLineState)
		w.ps2StartState = cloneShellLexState(nextLineState)
		w.multiLinePipe = true
	} else if endState.inSingle || len(endState.stack) > 0 {
		w.lexState = nextLineState
		w.lineStartState = cloneShellLexState(nextLineState)
		w.ps2StartState = cloneShellLexState(nextLineState)
		w.multiLinePipe = lineEndsWithPipe
		w.multiLineBuf = storeMultiLineBuf(w.multiLineBuf, combinedBufBytes)
	} else if lineEndsWithPipe {
		freshState := newLineLexState(false, nil)
		w.lexState = freshState
		w.lineStartState = cloneShellLexState(freshState)
		w.ps2StartState = cloneShellLexState(freshState)
		w.multiLinePipe = true
		w.multiLineBuf = storeMultiLineBuf(w.multiLineBuf, combinedBufBytes)
	} else {
		freshState := newLineLexState(false, nil)
		w.lexState = freshState
		w.lineStartState = cloneShellLexState(freshState)
		w.ps2StartState = cloneShellLexState(freshState)
		w.multiLinePipe = false
		w.multiLineBuf = w.multiLineBuf[:0]
	}
	if len(heredocs) > 0 {
		w.deferredHeredocs = appendHeredocsCapped(w.deferredHeredocs, heredocs)
	}
	if len(w.deferredHeredocs) > 0 && !endState.inSingle && !isQuotedTopContext(endState.stack) {
		w.pendingHeredocs = appendHeredocsCapped(w.pendingHeredocs, w.deferredHeredocs)
		w.deferredHeredocs = w.deferredHeredocs[:0]
	}

	return betterAlert(w.takePendingAlert(), alert)
}

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func (w *LineWatcher) evictPrefix() {
	// Inside a heredoc body, never compact leading `\t` into `' '` (which would break `<<-`
	// tab-stripping delimiter matching across 16 KiB eviction boundaries).
	if len(w.pendingHeredocs) > 0 {
		if a := inspectCommand(string(w.currentLogicalLineBytes()), true); a != nil {
			w.pendingAlert = betterAlert(w.pendingAlert, a)
		}
		drop := 4096
		if drop > len(w.line) {
			drop = len(w.line)
		}
		suppressHash := w.heredocNeedsScriptInspect && w.heredocMultiStart < len(w.heredocBodyBuf) &&
			heredocSpanSuppressesHashComment(w.heredocBodyBuf[w.heredocMultiStart:])
		if w.evictedBytes == 0 && !suppressHash {
			k := 0
			for k < drop && (w.line[k] == ' ' || w.line[k] == '\t' || w.line[k] == '\r') {
				k++
			}
			if k < drop && w.line[k] == '#' && !hasHeredocCommentBreaker(w.line[:drop]) {
				w.heredocLineEvictedComment = true
			}
		} else if w.heredocLineEvictedComment && (suppressHash || hasHeredocCommentBreaker(w.line[:drop])) {
			w.heredocLineEvictedComment = false
		}
		if !w.pendingHeredocs[0].stripTabs {
			w.heredocLineEvictedNonTab = true
		} else if !w.heredocLineEvictedNonTab {
			for i := 0; i < drop; i++ {
				if w.line[i] != '\t' {
					w.heredocLineEvictedNonTab = true
					break
				}
			}
		}
		if !w.evictedPrefixMutated && !w.heredocLineEvictedComment {
			compacted := compactAllHorizontalWhitespace(w.line[:drop])
			if len(w.evictedCompactPrefix) > 0 && len(compacted) > 0 &&
				(compacted[0] == ' ' || compacted[0] == '\t') &&
				w.evictedCompactPrefix[len(w.evictedCompactPrefix)-1] == ' ' &&
				!hasOddTrailingBackslashes(w.evictedCompactPrefix[:len(w.evictedCompactPrefix)-1]) {
				compacted = compacted[1:]
			}
			if len(compacted) > 0 {
				w.evictedCompactPrefix = append(w.evictedCompactPrefix, compacted...)
			}
			if len(w.evictedCompactPrefix) > maxLineWatchBytes {
				w.evictedCompactPrefix = compactAllHorizontalWhitespace(w.evictedCompactPrefix)
				if len(w.evictedCompactPrefix) > maxLineWatchBytes {
					trim := len(w.evictedCompactPrefix) - maxLineWatchBytes
					rem := copy(w.evictedCompactPrefix, w.evictedCompactPrefix[trim:])
					w.evictedCompactPrefix = w.evictedCompactPrefix[:rem]
					w.evictedCompactTruncated = true
				}
			}
		}
		w.evictedBytes += drop
		copy(w.line, w.line[drop:])
		w.line = w.line[:len(w.line)-drop]
		w.cursor -= drop
		if w.cursor < 0 {
			w.cursor = 0
		}
		return
	}
	// Inspect the entire logical line (ps2Prefix + w.line) BEFORE evicting the prefix so neither
	// prefix commands nor commands straddling the 4096-byte eviction boundary can evade detection!
	if a := inspectCommand(string(w.currentLogicalLineBytes()), true); a != nil {
		w.pendingAlert = betterAlert(w.pendingAlert, a)
	}
	if len(w.multiLineBuf) > 0 && (w.pendingAlert == nil || severityRank(w.pendingAlert.Severity) < 3) {
		if a := inspectCommand(string(w.combinedLineBytes()), true); a != nil {
			w.pendingAlert = betterAlert(w.pendingAlert, a)
		}
	}
	// Rolling window shift: advance live resumable shellLexState over evicted prefix before dropping it,
	// adjusting drop past any split escape/introducer chain (e.g. `>>\`, `<<<$'`, `>>$`, `\\\`),
	// split case terminator (`;;`, `;&`, `;;&`), or split reserved word (e.g. `c|ase `, `es|ac`,
	// `esac|-x`, `esac|#foo`, `i|n `, `th|en `, `time -|p `) up to 4160 bytes, and retain latest ~12 KiB
	// so padding >=16 KiB cannot blind trailing commands.
	const maxEvictDrop = 4160
	drop := 4096
	for needsDropAdvanceOn(w.line, drop, maxEvictDrop) {
		drop++
	}
	var nextState shellLexState
	var pendingBoundary bool
	var combinedForPS2 []byte
	usedPS2 := len(w.ps2Prefix) > 0 && w.evictedBytes == 0
	if usedPS2 {
		maxLen := maxEvictDrop
		if maxLen > len(w.line) {
			maxLen = len(w.line)
		}
		combinedForPS2 = make([]byte, len(w.ps2Prefix)+maxLen)
		copy(combinedForPS2, w.ps2Prefix)
		copy(combinedForPS2[len(w.ps2Prefix):], w.line[:maxLen])
		_, nextState, pendingBoundary = lexShellEndStateFrom(w.ps2StartState, combinedForPS2[:len(w.ps2Prefix)+drop])
		for drop < maxEvictDrop && drop < len(w.line)-1 && (pendingBoundary || needsDropAdvanceOn(w.line, drop, maxEvictDrop)) {
			drop++
			for needsDropAdvanceOn(w.line, drop, maxEvictDrop) {
				drop++
			}
			_, nextState, pendingBoundary = lexShellEndStateFrom(w.ps2StartState, combinedForPS2[:len(w.ps2Prefix)+drop])
		}
	} else {
		_, nextState, pendingBoundary = lexShellEndStateFrom(w.lexState, w.line[:drop])
		for drop < maxEvictDrop && drop < len(w.line)-1 && (pendingBoundary || needsDropAdvanceOn(w.line, drop, maxEvictDrop)) {
			drop++
			for needsDropAdvanceOn(w.line, drop, maxEvictDrop) {
				drop++
			}
			_, nextState, pendingBoundary = lexShellEndStateFrom(w.lexState, w.line[:drop])
		}
	}
	nextState.stack = capQuoteStack(nextState.stack)

	// Preserve a compacted logical-line prefix for inspection so large runs of unquoted
	// whitespace, empty ""/'' quote pairs, or trailing `#` comments after an active pipe
	// cannot evict command prefixes without mutating Readline cursor/evictedBytes invariants.
	if !w.evictedPrefixMutated {
		if !w.evictedCompactTruncated && len(w.evictedCompactPrefix) == 0 {
			w.evictedCompactStartState = cloneShellLexState(w.lineStartState)
		}
		chunk := w.line[:drop]
		chunkHandled := false
		if !w.lexState.inComment {
			continuingPipe := w.multiLinePipe || w.evictedLinePipe
			var pipeEnd int
			var isPipe bool
			if usedPS2 {
				pipeEnd, isPipe = activePipeEndIndexEx(w.ps2StartState, combinedForPS2[:len(w.ps2Prefix)+drop], continuingPipe)
				if isPipe {
					pipeEnd -= len(w.ps2Prefix)
					if pipeEnd < 0 {
						pipeEnd = 0
					}
				}
			} else {
				pipeEnd, isPipe = activePipeEndIndexEx(w.lexState, chunk, continuingPipe)
			}
			if isPipe {
				w.evictedLinePipe = true
				if nextState.inComment {
					if pipeEnd > 0 {
						var compacted []byte
						if usedPS2 {
							compacted = compactUnquotedPaddingAfter(w.ps2StartState, w.ps2Prefix, chunk[:pipeEnd])
						} else {
							compacted = compactUnquotedPadding(w.lexState, chunk[:pipeEnd])
						}
						w.evictedCompactPrefix = append(w.evictedCompactPrefix, compacted...)
					}
					chunkHandled = true
				}
			} else if w.evictedLinePipe && !isBlankOrCommentLine(chunk) {
				w.evictedLinePipe = false
			}
		}
		if !chunkHandled {
			var compacted []byte
			if usedPS2 {
				compacted = compactUnquotedPaddingAfter(w.ps2StartState, w.ps2Prefix, chunk)
			} else {
				compacted = compactUnquotedPadding(w.lexState, chunk)
			}
			if len(compacted) > 0 {
				w.evictedCompactPrefix = append(w.evictedCompactPrefix, compacted...)
			}
		}
		if len(w.evictedCompactPrefix) > maxLineWatchBytes {
			if !w.evictedCompactTruncated {
				if len(w.ps2Prefix) > 0 {
					w.evictedCompactPrefix = compactUnquotedPaddingAfter(w.ps2StartState, w.ps2Prefix, w.evictedCompactPrefix)
				} else {
					w.evictedCompactPrefix = compactUnquotedPadding(w.lineStartState, w.evictedCompactPrefix)
				}
			}
			if len(w.evictedCompactPrefix) > maxLineWatchBytes {
				w.evictedCompactPrefix = compactAllHorizontalWhitespace(w.evictedCompactPrefix)
			}
			if len(w.evictedCompactPrefix) > maxLineWatchBytes {
				hds, nextCompactState, trim := trimShellPrefixWithHeredocs(w.evictedCompactStartState, w.evictedCompactPrefix, len(w.evictedCompactPrefix)-maxLineWatchBytes)
				w.evictedLineHeredocs = appendHeredocsCapped(w.evictedLineHeredocs, hds)
				w.evictedCompactStartState = nextCompactState
				rem := copy(w.evictedCompactPrefix, w.evictedCompactPrefix[trim:])
				w.evictedCompactPrefix = w.evictedCompactPrefix[:rem]
				w.evictedCompactTruncated = true
			}
		}
	}

	w.lexState = nextState
	w.evictedBytes += drop
	copy(w.line, w.line[drop:])
	w.line = w.line[:len(w.line)-drop]
	w.cursor -= drop
	if w.cursor < 0 {
		w.cursor = 0
	}
}

func (w *LineWatcher) insertByteAtCursor(b byte) {
	if w.cursor < 0 {
		w.cursor = 0
	}
	if w.cursor > len(w.line) {
		w.cursor = len(w.line)
	}
	w.noteEvictedPrefixMutation()
	if w.cursor == len(w.line) {
		w.line = append(w.line, b)
		w.cursor++
		w.trueCol++
		w.dirtySinceNUL = true
		return
	}
	w.line = append(w.line, 0)
	copy(w.line[w.cursor+1:], w.line[w.cursor:len(w.line)-1])
	w.line[w.cursor] = b
	w.cursor++
	w.trueCol++
	w.dirtySinceNUL = true
}

func (w *LineWatcher) insertByte(b byte) {
	if len(w.line) >= maxLineWatchBytes {
		// When cursor is inside the pre-eviction prefix (e.g. after Ctrl+A on a 16 KiB line),
		// insert `b` FIRST so edits before `#` or quotes are reflected in the evicted prefix state!
		if w.evictedBytes == 0 && w.cursor < 4160 {
			w.insertByteAtCursor(b)
			w.evictPrefix()
			return
		}
		w.evictPrefix()
	}
	w.insertByteAtCursor(b)
}

func (w *LineWatcher) backspace() {
	if w.cursor > len(w.line) {
		w.cursor = len(w.line)
	}
	if w.cursor < 0 {
		w.cursor = 0
	}
	if w.trueCol <= 0 {
		return
	}
	w.noteEvictedPrefixMutation()
	if w.cursor > 0 && (w.trueCol <= w.cursor || w.trueCol >= w.evictedBytes+w.cursor) {
		prev := w.cursor - 1
		for prev > 0 && !utf8.RuneStart(w.line[prev]) {
			prev--
		}
		delta := w.cursor - prev
		copy(w.line[prev:], w.line[w.cursor:])
		w.line = w.line[:len(w.line)-delta]
		w.cursor = prev
		w.trueCol -= delta
		if w.trueCol < 0 {
			w.trueCol = 0
		}
		w.noteEvictedPrefixMutation()
		w.dirtySinceNUL = true
		return
	}
	w.trueCol--
	if w.evictedBytes > 0 {
		w.evictedBytes--
	}
	if w.evictedBytes == 0 {
		w.evictedPrefixMutated = false
		w.resetEvictedCompact()
		w.evictedLineHeredocs = w.evictedLineHeredocs[:0]
		w.heredocLineEvictedNonTab = false
		w.heredocLineEvictedComment = false
		w.lexState = cloneShellLexState(w.lineStartState)
	}
	w.dirtySinceNUL = true
}

func (w *LineWatcher) deleteAt() {
	if w.cursor < 0 {
		w.cursor = 0
	}
	if w.cursor > len(w.line) {
		w.cursor = len(w.line)
	}
	w.noteEvictedPrefixMutation()
	if w.trueCol < w.evictedBytes+w.cursor {
		if w.evictedBytes > 0 {
			w.evictedBytes--
			if w.evictedBytes == 0 {
				w.evictedPrefixMutated = false
				w.resetEvictedCompact()
				w.evictedLineHeredocs = w.evictedLineHeredocs[:0]
				w.heredocLineEvictedNonTab = false
				w.heredocLineEvictedComment = false
				w.lexState = cloneShellLexState(w.lineStartState)
			}
			w.dirtySinceNUL = true
		}
		return
	}
	if w.cursor < len(w.line) {
		_, size := utf8.DecodeRune(w.line[w.cursor:])
		if size <= 0 {
			size = 1
		}
		copy(w.line[w.cursor:], w.line[w.cursor+size:])
		w.line = w.line[:len(w.line)-size]
		w.dirtySinceNUL = true
	}
}

func (w *LineWatcher) killToStart() {
	if w.cursor < 0 {
		w.cursor = 0
	}
	if w.cursor > len(w.line) {
		w.cursor = len(w.line)
	}
	if w.trueCol <= 0 {
		// Readline Ctrl+U at start of editable line (col 0) is a no-op.
		return
	}
	w.dirtySinceNUL = true
	n := copy(w.line, w.line[w.cursor:])
	w.line = w.line[:n]
	w.cursor = 0
	w.trueCol = 0
	w.evictedBytes = 0
	w.evictedPrefixMutated = false
	w.resetEvictedCompact()
	w.evictedLineHeredocs = w.evictedLineHeredocs[:0]
	w.heredocLineEvictedNonTab = false
	w.heredocLineEvictedComment = false
	w.lexState = cloneShellLexState(w.lineStartState)
}

func (w *LineWatcher) killToEnd() {
	if w.cursor < 0 {
		w.cursor = 0
	}
	if w.cursor > len(w.line) {
		w.cursor = len(w.line)
	}
	if w.trueCol == 0 {
		if len(w.line) > 0 || w.evictedBytes > 0 {
			w.dirtySinceNUL = true
		}
		w.line = w.line[:0]
		w.cursor = 0
		w.evictedBytes = 0
		w.evictedPrefixMutated = false
		w.resetEvictedCompact()
		w.evictedLineHeredocs = w.evictedLineHeredocs[:0]
		w.heredocLineEvictedNonTab = false
		w.heredocLineEvictedComment = false
		w.lexState = cloneShellLexState(w.lineStartState)
		return
	}
	w.noteEvictedPrefixMutation()
	if w.cursor < len(w.line) {
		w.line = w.line[:w.cursor]
		w.dirtySinceNUL = true
	}
	if w.trueCol < w.evictedBytes+w.cursor {
		newEvicted := w.trueCol - w.cursor
		if newEvicted < 0 {
			newEvicted = 0
		}
		w.evictedBytes = newEvicted
		if w.evictedBytes == 0 {
			w.evictedPrefixMutated = false
			w.resetEvictedCompact()
			w.evictedLineHeredocs = w.evictedLineHeredocs[:0]
			w.heredocLineEvictedNonTab = false
			w.heredocLineEvictedComment = false
			w.lexState = cloneShellLexState(w.lineStartState)
		}
		w.dirtySinceNUL = true
	}
}

func (w *LineWatcher) backwardKillWord() {
	if w.cursor > len(w.line) {
		w.cursor = len(w.line)
	}
	if w.cursor < 0 {
		w.cursor = 0
	}
	if w.trueCol <= 0 {
		return
	}
	w.noteEvictedPrefixMutation()
	if w.cursor <= 0 {
		w.dirtySinceNUL = true
		return
	}
	pos := w.cursor
	for pos > 0 && (w.line[pos-1] == ' ' || w.line[pos-1] == '\t') {
		pos--
	}
	for pos > 0 && w.line[pos-1] != ' ' && w.line[pos-1] != '\t' {
		pos--
	}
	if pos < w.cursor {
		delta := w.cursor - pos
		copy(w.line[pos:], w.line[w.cursor:])
		w.line = w.line[:len(w.line)-delta]
		w.cursor = pos
		w.trueCol -= delta
		if w.trueCol < 0 {
			w.trueCol = 0
		}
		w.noteEvictedPrefixMutation()
		w.dirtySinceNUL = true
	}
}

func isReadlineWordChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func (w *LineWatcher) backwardWord() {
	if w.cursor > len(w.line) {
		w.cursor = len(w.line)
	}
	if w.cursor < 0 {
		w.cursor = 0
	}
	if w.trueCol <= 0 {
		w.trueCol = 0
		w.cursor = 0
		return
	}
	if w.cursor == 0 {
		w.trueCol = 0
		return
	}
	pos := w.cursor
	for pos > 0 && !isReadlineWordChar(w.line[pos-1]) {
		pos--
	}
	for pos > 0 && isReadlineWordChar(w.line[pos-1]) {
		pos--
	}
	delta := w.cursor - pos
	w.cursor = pos
	w.trueCol -= delta
	if w.trueCol < 0 {
		w.trueCol = 0
	}
}

func (w *LineWatcher) forwardWord() {
	if w.cursor < 0 {
		w.cursor = 0
	}
	if w.cursor > len(w.line) {
		w.cursor = len(w.line)
	}
	if w.trueCol < w.evictedBytes+w.cursor {
		w.trueCol = w.evictedBytes + w.cursor
		return
	}
	pos := w.cursor
	for pos < len(w.line) && !isReadlineWordChar(w.line[pos]) {
		pos++
	}
	for pos < len(w.line) && isReadlineWordChar(w.line[pos]) {
		pos++
	}
	delta := pos - w.cursor
	w.cursor = pos
	w.trueCol += delta
	if maxTrueCol := w.evictedBytes + len(w.line); w.trueCol > maxTrueCol {
		w.trueCol = maxTrueCol
	}
}

func (w *LineWatcher) killWord() {
	if w.cursor < 0 {
		w.cursor = 0
	}
	if w.cursor > len(w.line) {
		w.cursor = len(w.line)
	}
	w.noteEvictedPrefixMutation()
	if w.trueCol < w.evictedBytes+w.cursor {
		w.dirtySinceNUL = true
		return
	}
	if w.cursor >= len(w.line) {
		return
	}
	end := w.cursor
	for end < len(w.line) && !isReadlineWordChar(w.line[end]) {
		end++
	}
	for end < len(w.line) && isReadlineWordChar(w.line[end]) {
		end++
	}
	if end > w.cursor {
		copy(w.line[w.cursor:], w.line[end:])
		w.line = w.line[:len(w.line)-(end-w.cursor)]
		w.dirtySinceNUL = true
	}
}

func (w *LineWatcher) backwardKillWordReadline() {
	if w.cursor > len(w.line) {
		w.cursor = len(w.line)
	}
	if w.cursor < 0 {
		w.cursor = 0
	}
	if w.trueCol <= 0 {
		return
	}
	w.noteEvictedPrefixMutation()
	if w.cursor <= 0 {
		w.dirtySinceNUL = true
		return
	}
	pos := w.cursor
	for pos > 0 && !isReadlineWordChar(w.line[pos-1]) {
		pos--
	}
	for pos > 0 && isReadlineWordChar(w.line[pos-1]) {
		pos--
	}
	if pos < w.cursor {
		delta := w.cursor - pos
		copy(w.line[pos:], w.line[w.cursor:])
		w.line = w.line[:len(w.line)-delta]
		w.cursor = pos
		w.trueCol -= delta
		if w.trueCol < 0 {
			w.trueCol = 0
		}
		w.noteEvictedPrefixMutation()
		w.dirtySinceNUL = true
	}
}

func (w *LineWatcher) transposeChars() {
	if w.cursor > len(w.line) {
		w.cursor = len(w.line)
	}
	if w.cursor < 0 {
		w.cursor = 0
	}
	if w.trueCol <= 0 {
		return
	}
	w.noteEvictedPrefixMutation()
	if w.trueCol < w.evictedBytes+w.cursor {
		w.dirtySinceNUL = true
		if maxTrueCol := w.evictedBytes + len(w.line); w.trueCol < maxTrueCol {
			w.trueCol++
		}
		return
	}
	if len(w.line) < 2 || w.cursor <= 0 {
		return
	}
	w.dirtySinceNUL = true
	if w.cursor == len(w.line) {
		w.line[w.cursor-2], w.line[w.cursor-1] = w.line[w.cursor-1], w.line[w.cursor-2]
		return
	}
	w.line[w.cursor-1], w.line[w.cursor] = w.line[w.cursor], w.line[w.cursor-1]
	w.cursor++
	w.trueCol++
}

func mapKeypadKeysym(keysym int) int {
	switch keysym {
	case 0xFF0A, 0xFF8D: // Linefeed / KP_Enter -> Enter
		return 0xFF0D
	case 0xFF80: // KP_Space
		return ' '
	case 0xFF89: // KP_Tab
		return 0xFF09
	case 0xFF95: // KP_Home
		return 0xFF50
	case 0xFF96: // KP_Left
		return 0xFF51
	case 0xFF98: // KP_Right
		return 0xFF53
	case 0xFF9C: // KP_End
		return 0xFF57
	case 0xFF9F: // KP_Delete
		return 0xFFFF
	case 0xFFAA:
		return '*'
	case 0xFFAB:
		return '+'
	case 0xFFAC:
		return ','
	case 0xFFAD:
		return '-'
	case 0xFFAE:
		return '.'
	case 0xFFAF:
		return '/'
	case 0xFFBD:
		return '='
	}
	if keysym >= 0xFFB0 && keysym <= 0xFFB9 {
		return '0' + (keysym - 0xFFB0)
	}
	return keysym
}

// FeedKeysym preserves backward compatibility for callers passing key-down events only.
func (w *LineWatcher) FeedKeysym(keysym int) *Alert {
	return w.FeedKeysymEvent(keysym, true)
}

// FeedKeysymEvent ingests an X11 keysym (both key-press and key-release) tracking Control_L (`0xFFE3`),
// Control_R (`0xFFE4`), Meta (`0xFFE7`/`0xFFE8`), and Alt (`0xFFE9`/`0xFFEA`) independently,
// unwrapping X11 Unicode ASCII keysyms (`0x01000000 | cp`), and normalizing X11 keypad keysyms.
func (w *LineWatcher) FeedKeysymEvent(keysym int, pressed bool) *Alert {
	w.mu.Lock()
	defer w.mu.Unlock()

	if !pressed {
		switch keysym {
		case 0xFFE3:
			w.ctrlLHeld = false
		case 0xFFE4:
			w.ctrlRHeld = false
		case 0xFFE7:
			w.metaLHeld = false
		case 0xFFE8:
			w.metaRHeld = false
		case 0xFFE9:
			w.altLHeld = false
		case 0xFFEA:
			w.altRHeld = false
		}
		return nil
	}
	// Unwrap X11 Unicode ASCII keysyms (0x01000000 | cp) before modifier/editing/ASCII dispatch.
	if keysym >= 0x01000000 && keysym <= 0x0100007F {
		keysym -= 0x01000000
	}
	// Normalize X11 Keypad & Linefeed keysyms before switch dispatch.
	keysym = mapKeypadKeysym(keysym)

	// Modifier keys (Shift, Control, Meta, Alt, Super, Hyper: 0xFFE1..0xFFEE)
	if keysym >= 0xFFE1 && keysym <= 0xFFEE {
		switch keysym {
		case 0xFFE3:
			w.ctrlLHeld = true
		case 0xFFE4:
			w.ctrlRHeld = true
		case 0xFFE7:
			w.metaLHeld = true
		case 0xFFE8:
			w.metaRHeld = true
		case 0xFFE9:
			w.altLHeld = true
		case 0xFFEA:
			w.altRHeld = true
		}
		return nil
	}

	// Handle pending Escape (Meta) prefix on the next non-modifier key press.
	if w.escState == 1 {
		if keysym == 0xFF1B || keysym == 0x001B || (w.ctrlHeld() && keysym == '[') {
			// Double-ESC (including Ctrl+[) stays in ESC state.
			w.escState = 1
			return nil
		}
		if keysym == 0x0003 || (w.ctrlHeld() && (keysym == 'c' || keysym == 'C')) {
			// Ctrl+C (ISIG SIGINT) clears the readline buffer immediately even during ESC prefix.
			w.escState = 0
			w.clearLine()
			return nil
		}
		w.escState = 0
		if w.ctrlHeld() {
			switch keysym {
			case 'h', 'H', 0xFF08, 0x0008, 0x007F:
				w.backwardKillWordReadline()
			}
			return nil
		}
		switch keysym {
		case 'b', 'B':
			w.backwardWord()
		case 'f', 'F':
			w.forwardWord()
		case 'd', 'D':
			w.killWord()
		case 0xFF08, 0x0008, 0x007F:
			w.backwardKillWordReadline()
		}
		return nil
	}

	switch keysym {
	case 0xFF1B, 0x001B: // XK_Escape / ASCII ESC
		w.escState = 1
		return nil
	case 0x0001: // Ctrl+A (Home)
		w.moveToLineStart()
		return nil
	case 0x0002: // Ctrl+B (Left)
		w.moveLeft(1)
		return nil
	case 0x0003: // Ctrl+C (Clear line)
		w.clearLine()
		return nil
	case 0x0004: // Ctrl+D (Delete at cursor)
		w.deleteAt()
		return nil
	case 0x0005: // Ctrl+E (End)
		w.moveToLineEnd()
		return nil
	case 0x0006: // Ctrl+F (Right)
		w.moveRight(1)
		return nil
	case 0x000B: // Ctrl+K (Kill to end)
		w.killToEnd()
		return nil
	case 0x0014: // Ctrl+T (Transpose chars)
		w.transposeChars()
		return nil
	case 0x0015: // Ctrl+U (Kill to start)
		w.killToStart()
		return nil
	case 0x0017: // Ctrl+W (Backward kill word)
		w.backwardKillWord()
		return nil
	case 0xFF51: // Left Arrow (Ctrl/Alt+Left -> backward-word)
		if w.ctrlHeld() || w.altHeld() {
			w.backwardWord()
		} else {
			w.moveLeft(1)
		}
		return nil
	case 0xFF53: // Right Arrow (Ctrl/Alt+Right -> forward-word)
		if w.ctrlHeld() || w.altHeld() {
			w.forwardWord()
		} else {
			w.moveRight(1)
		}
		return nil
	case 0xFF50: // Home
		w.moveToLineStart()
		return nil
	case 0xFF57: // End
		w.moveToLineEnd()
		return nil
	case 0xFF0D, 0xFF8D, 0x000A, 0x000D, 0x000F: // Return / KP_Enter / LF / CR / Ctrl+O (operate-and-get-next)
		return w.flushOrContinue(false)
	case 0xFF08, 0x0008, 0x007F: // Backspace / DEL / Alt+Backspace
		if w.altHeld() {
			w.backwardKillWordReadline()
		} else {
			w.backspace()
		}
		return nil
	case 0xFFFF: // Forward Delete
		w.deleteAt()
		return nil
	case 0xFF09, 0x0009: // Tab -> ASCII space (preserve literal tab inside heredoc body for <<- delimiter matching)
		if !w.ctrlHeld() && !w.altHeld() {
			if len(w.pendingHeredocs) > 0 {
				w.insertByte('\t')
			} else {
				w.insertByte(' ')
			}
			return w.takePendingAlert()
		}
		return nil
	default:
		if w.ctrlHeld() {
			switch keysym {
			case '[':
				w.escState = 1
				return nil
			case 'j', 'J', 'm', 'M', 'o', 'O':
				return w.flushOrContinue(false)
			case 'a', 'A':
				w.moveToLineStart()
			case 'e', 'E':
				w.moveToLineEnd()
			case 'b', 'B':
				w.moveLeft(1)
			case 'f', 'F':
				w.moveRight(1)
			case 'd', 'D':
				w.deleteAt()
			case 'h', 'H':
				if w.altHeld() {
					w.backwardKillWordReadline()
				} else {
					w.backspace()
				}
			case 'k', 'K':
				w.killToEnd()
			case 't', 'T':
				w.transposeChars()
			case 'u', 'U':
				w.killToStart()
			case 'w', 'W':
				w.backwardKillWord()
			case 'c', 'C':
				w.clearLine()
			}
			return nil
		}
		if w.altHeld() {
			switch keysym {
			case 'b', 'B':
				w.backwardWord()
			case 'f', 'F':
				w.forwardWord()
			case 'd', 'D':
				w.killWord()
			}
			return nil
		}
		if keysym >= 0x20 && keysym <= 0x7E {
			w.insertByte(byte(keysym))
			return w.takePendingAlert()
		}
		return nil
	}
}

// FeedPasteBytes inspects accumulated clipboard paste-in text chunks, returning the highest-severity alert.
func (w *LineWatcher) FeedPasteBytes(raw []byte) *Alert {
	w.mu.Lock()
	ps2Prefix := append([]byte(nil), w.ps2Prefix...)
	linePrefix := append([]byte(nil), w.line...)
	multiBuf := append([]byte(nil), w.multiLineBuf...)
	multiPipe := w.multiLinePipe
	lexState := cloneShellLexState(w.lexState)
	lineStartState := cloneShellLexState(w.lineStartState)
	ps2StartState := cloneShellLexState(w.ps2StartState)
	evictedBytes := w.evictedBytes
	evictedPrefixMutated := w.evictedPrefixMutated
	evictedCompactPrefix := append([]byte(nil), w.evictedCompactPrefix...)
	evictedCompactStartState := cloneShellLexState(w.evictedCompactStartState)
	evictedCompactTruncated := w.evictedCompactTruncated
	evictedLinePipe := w.evictedLinePipe
	evictedLineHeredocs := append([]heredocSpec(nil), w.evictedLineHeredocs...)
	deferredHeredocs := append([]heredocSpec(nil), w.deferredHeredocs...)
	pendingHeredocs := append([]heredocSpec(nil), w.pendingHeredocs...)
	heredocBodyBuf := append([]byte(nil), w.heredocBodyBuf...)
	heredocLineEvictedNonTab := w.heredocLineEvictedNonTab
	heredocLineEvictedComment := w.heredocLineEvictedComment
	heredocNeedsScriptInspect := w.heredocNeedsScriptInspect
	heredocMultiStart := w.heredocMultiStart
	w.mu.Unlock()

	if evictedBytes == 0 && len(ps2Prefix) > 0 {
		lexState = ps2StartState
	}

	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	rawLines := strings.Split(text, "\n")

	var best *Alert
	var cur []byte
	for idx, line := range rawLines {
		if idx == 0 {
			if evictedBytes == 0 && len(ps2Prefix) > 0 {
				cur = append(cur, ps2Prefix...)
				ps2Prefix = nil
			}
			if len(linePrefix) > 0 {
				cur = append(cur, linePrefix...)
			}
		}
		cur = append(cur, line...)
		if len(pendingHeredocs) > 0 {
			rawTail := string(cur)
			var rawCur string
			if len(ps2Prefix) > 0 || (evictedBytes > 0 && !evictedPrefixMutated && len(evictedCompactPrefix) > 0) {
				var sb strings.Builder
				sb.Grow(len(ps2Prefix) + len(evictedCompactPrefix) + len(cur))
				sb.Write(ps2Prefix)
				if evictedBytes > 0 && !evictedPrefixMutated {
					sb.Write(evictedCompactPrefix)
				}
				sb.Write(cur)
				rawCur = sb.String()
			} else {
				rawCur = rawTail
			}
			ps2Prefix = nil
			evictedCompactPrefix = nil
			evictedCompactTruncated = false
			evictedLinePipe = false
			evictedLineHeredocs = nil
			evictedBytes = 0
			evictedPrefixMutated = false
			evictedNonTab := heredocLineEvictedNonTab
			evictedComment := heredocLineEvictedComment
			heredocLineEvictedNonTab = false
			heredocLineEvictedComment = false
			cur = cur[:0]
			if !evictedNonTab && matchesHeredocDelim(rawTail, pendingHeredocs[0]) {
				pendingHeredocs = pendingHeredocs[1:]
				if len(heredocBodyBuf) > 0 {
					if alert := InspectScript(string(heredocBodyBuf)); alert != nil {
						best = betterAlert(best, alert)
						if severityRank(best.Severity) >= 3 {
							return best
						}
					}
					heredocBodyBuf = heredocBodyBuf[:0]
				}
				heredocNeedsScriptInspect = false
				heredocMultiStart = 0
			} else {
				suppressHash := heredocNeedsScriptInspect && heredocMultiStart < len(heredocBodyBuf) &&
					heredocSpanSuppressesHashComment(heredocBodyBuf[heredocMultiStart:])
				if evictedComment && !suppressHash && !hasHeredocCommentBreaker([]byte(rawCur)) {
					rawCur = "#"
				}
				if cand := strings.TrimSpace(rawCur); cand != "" {
					if alert := inspectCommand(cand, true); alert != nil {
						best = betterAlert(best, alert)
						if severityRank(best.Severity) >= 3 {
							return best
						}
					}
				}
				hasIndicator, isContOnly := heredocLineHasMultilineIndicatorEx(rawCur, suppressHash)
				wasPendingMulti := heredocNeedsScriptInspect
				if !wasPendingMulti && hasIndicator {
					heredocMultiStart = len(heredocBodyBuf)
					heredocNeedsScriptInspect = true
				}
				var shifted bool
				heredocBodyBuf, shifted = appendHeredocBodyLine(heredocBodyBuf, rawCur, suppressHash, wasPendingMulti, func(buf []byte) {
					if alert := InspectScript(string(buf)); alert != nil {
						best = betterAlert(best, alert)
					}
				})
				if best != nil && severityRank(best.Severity) >= 3 {
					return best
				}
				if shifted || heredocMultiStart > len(heredocBodyBuf) {
					heredocMultiStart = 0
				}
				if wasPendingMulti && !isContOnly {
					span := heredocBodyBuf[heredocMultiStart:]
					if len(span) > 0 {
						if alert := InspectScript(string(span)); alert != nil {
							best = betterAlert(best, alert)
							if severityRank(best.Severity) >= 3 {
								return best
							}
						}
					}
					if !heredocSpanStillOpen(span, rawCur) {
						heredocNeedsScriptInspect = false
						heredocMultiStart = len(heredocBodyBuf)
					}
				}
			}
			continue
		}
		if idx < len(rawLines)-1 && len(cur) > 0 && cur[len(cur)-1] == '\\' {
			endsWithCont, _, _ := lexShellEndStateFrom(lexState, cur)
			if !endsWithCont && evictedBytes > 0 && evictedPrefixMutated {
				if contStart, _, _ := lexShellEndStateFrom(lineStartState, cur); contStart {
					endsWithCont = true
					lexState = cloneShellLexState(lineStartState)
					evictedBytes = 0
					evictedPrefixMutated = false
					evictedCompactPrefix = nil
					evictedCompactTruncated = false
					evictedLinePipe = false
				} else if hasOddTrailingBackslashes(cur) {
					endsWithCont = true
					lexState = newLineLexState(false, nil)
					evictedBytes = 0
					evictedPrefixMutated = false
					evictedCompactPrefix = nil
					evictedCompactTruncated = false
					evictedLinePipe = false
				}
			}
			if endsWithCont {
				cur = cur[:len(cur)-1]
				continue
			}
		}
		wasEvicted := evictedBytes > 0
		wasEvictedMutated := evictedPrefixMutated
		wasEvictedCompactTruncated := evictedCompactTruncated
		wasEvictedLinePipe := wasEvicted && evictedLinePipe && !evictedPrefixMutated
		wasLexInComment := lexState.inComment
		savedPS2 := ps2Prefix
		savedEvictedCompact := evictedCompactPrefix
		savedEvictedLineHeredocs := evictedLineHeredocs
		ps2Prefix = nil
		evictedCompactPrefix = nil
		evictedCompactTruncated = false
		evictedLinePipe = false
		evictedLineHeredocs = nil
		evictedBytes = 0
		evictedPrefixMutated = false

		baseState := lexState
		if wasEvicted && wasEvictedMutated {
			baseState = lineStartState
		}
		var rawCur string
		if len(savedPS2) > 0 || (wasEvicted && !wasEvictedMutated && len(savedEvictedCompact) > 0) {
			var sb strings.Builder
			sb.Grow(len(savedPS2) + len(savedEvictedCompact) + len(cur))
			sb.Write(savedPS2)
			if wasEvicted && !wasEvictedMutated {
				sb.Write(savedEvictedCompact)
			}
			sb.Write(cur)
			rawCur = sb.String()
		} else {
			rawCur = string(cur)
		}
		var heredocs []heredocSpec
		if !wasEvicted {
			heredocs = extractLineHeredocs(baseState, cur)
		} else if !wasEvictedMutated && !wasEvictedCompactTruncated {
			hdBase := lineStartState
			if len(savedPS2) > 0 {
				hdBase = ps2StartState
			}
			heredocs = extractLineHeredocs(hdBase, []byte(rawCur))
		} else {
			if len(savedPS2) > 0 {
				heredocs = appendHeredocsCapped(heredocs, extractLineHeredocs(ps2StartState, savedPS2))
			}
			heredocs = appendHeredocsCapped(heredocs, savedEvictedLineHeredocs)
			if !wasEvictedMutated && len(savedEvictedCompact) > 0 {
				tail := make([]byte, 0, len(savedEvictedCompact)+len(cur))
				tail = append(tail, savedEvictedCompact...)
				tail = append(tail, cur...)
				heredocs = appendHeredocsCapped(heredocs, extractLineHeredocs(evictedCompactStartState, tail))
			} else {
				heredocs = appendHeredocsCapped(heredocs, extractLineHeredocs(baseState, cur))
			}
		}
		_, endState, _ := lexShellEndStateFrom(baseState, cur)
		_, nextLex, _ := lexShellEndStateFrom(endState, []byte{'\n'})
		nextLex.stack = capQuoteStack(nextLex.stack)
		pipeEnd := -1
		activePipe := false
		if allowsMultilinePipe(nextLex) {
			continuingPipe := multiPipe || wasEvictedLinePipe
			if pe, ok := activePipeEndIndexEx(baseState, cur, continuingPipe); ok {
				activePipe = true
				pipeEnd = pe
			} else if wasEvictedLinePipe && (wasLexInComment || isBlankOrCommentLine(cur)) {
				activePipe = true
				pipeEnd = -1
			}
		}
		evictedBlankOrComment := wasEvicted && !wasEvictedMutated && !wasEvictedLinePipe &&
			((wasLexInComment && isBlankOrCommentLine(savedEvictedCompact)) || (lexState.atCmdStart && isBlankOrCommentLine([]byte(rawCur))))
		lineIsBlankOrComment := (!wasEvicted && isBlankOrCommentLine([]byte(rawCur))) || evictedBlankOrComment
		storeLine := rawCur
		if activePipe {
			if !wasEvicted && len(savedPS2) == 0 && pipeEnd >= 0 && pipeEnd <= len(cur) {
				storeLine = string(cur[:pipeEnd])
			} else {
				var sb strings.Builder
				if len(savedPS2) > 0 {
					sb.Write(savedPS2)
				}
				if wasEvicted && !wasEvictedMutated && len(savedEvictedCompact) > 0 {
					sb.Write(savedEvictedCompact)
				}
				if pipeEnd > 0 && pipeEnd <= len(cur) {
					sb.Write(cur[:pipeEnd])
				}
				storeLine = sb.String()
			}
		}
		cand := strings.TrimSpace(rawCur)
		cur = cur[:0]
		if alert := inspectCommand(cand, true); alert != nil {
			best = betterAlert(best, alert)
			if severityRank(best.Severity) >= 3 {
				return best
			}
		}
		var combinedBytes []byte
		if len(multiBuf) > 0 {
			combinedBytes = make([]byte, 0, len(multiBuf)+1+len(rawCur))
			combinedBytes = append(combinedBytes, multiBuf...)
			combinedBytes = append(combinedBytes, '\n')
			combinedBytes = append(combinedBytes, rawCur...)
			if cand != "" {
				if alert := inspectCommand(strings.TrimSpace(string(combinedBytes)), true); alert != nil {
					best = betterAlert(best, alert)
					if severityRank(best.Severity) >= 3 {
						return best
					}
				}
			}
		} else {
			combinedBytes = []byte(rawCur)
		}
		var combinedBufBytes []byte
		if len(multiBuf) > 0 {
			combinedBufBytes = make([]byte, 0, len(multiBuf)+1+len(storeLine))
			combinedBufBytes = append(combinedBufBytes, multiBuf...)
			combinedBufBytes = append(combinedBufBytes, '\n')
			combinedBufBytes = append(combinedBufBytes, storeLine...)
		} else {
			combinedBufBytes = []byte(storeLine)
		}
		if multiPipe && lineIsBlankOrComment {
			if !nextLex.inSingle && len(nextLex.stack) == 0 {
				lexState = newLineLexState(false, nil)
			} else {
				lexState = nextLex
			}
			multiPipe = true
		} else if endState.inSingle || len(endState.stack) > 0 {
			lexState = nextLex
			multiPipe = activePipe
			multiBuf = storeMultiLineBuf(multiBuf, combinedBufBytes)
		} else if activePipe {
			lexState = newLineLexState(false, nil)
			multiPipe = true
			multiBuf = storeMultiLineBuf(multiBuf, combinedBufBytes)
		} else {
			lexState = newLineLexState(false, nil)
			multiPipe = false
			multiBuf = multiBuf[:0]
		}
		if len(heredocs) > 0 {
			deferredHeredocs = appendHeredocsCapped(deferredHeredocs, heredocs)
		}
		if len(deferredHeredocs) > 0 && !endState.inSingle && !isQuotedTopContext(endState.stack) {
			pendingHeredocs = appendHeredocsCapped(pendingHeredocs, deferredHeredocs)
			deferredHeredocs = deferredHeredocs[:0]
		}
	}
	return best
}

func parseCSIParams(buf []byte) (param int, mod int, hasMod bool) {
	semiIdx := -1
	for i, b := range buf {
		if b == ';' {
			semiIdx = i
			break
		}
	}
	end1 := len(buf)
	if semiIdx >= 0 {
		end1 = semiIdx
	}
	for i := 0; i < end1; i++ {
		b := buf[i]
		if b >= '0' && b <= '9' {
			if param < maxLineWatchBytes {
				param = param*10 + int(b-'0')
			}
		}
	}
	if semiIdx >= 0 {
		hasMod = true
		for i := semiIdx + 1; i < len(buf); i++ {
			b := buf[i]
			if b == ';' {
				break
			}
			if b >= '0' && b <= '9' {
				if mod < 1000 {
					mod = mod*10 + int(b-'0')
				}
			}
		}
	}
	return param, mod, hasMod
}

// FeedPasteDelta ingests raw PTY stdin bytes, parsing ANSI CSI/SS3 sequences, readline editing chords,
// tabs, and line continuations, and returns the highest-severity alert observed.
func (w *LineWatcher) FeedPasteDelta(delta []byte) *Alert {
	w.mu.Lock()
	defer w.mu.Unlock()

	var bestAlert *Alert
	for _, b := range delta {
		if w.skipNextLF {
			w.skipNextLF = false
			if b == '\n' {
				continue
			}
		}
		if w.escState == 1 {
			switch b {
			case 0x1b: // Double-ESC (e.g. \x1b\x1b[D) stays in ESC state
				w.escState = 1
			case 0x03: // Ctrl+C (ISIG SIGINT) clears line immediately even during ESC prefix
				w.escState = 0
				w.clearLine()
			case '[':
				w.escState = 2
				w.csiBuf = w.csiBuf[:0]
			case 'O':
				w.escState = 3
			case 'b', 'B': // Alt+b (backward-word)
				w.backwardWord()
				w.escState = 0
			case 'f', 'F': // Alt+f (forward-word)
				w.forwardWord()
				w.escState = 0
			case 'd', 'D': // Alt+d (kill-word)
				w.killWord()
				w.escState = 0
			case 0x7f, 0x08: // Alt+Backspace (\x1b\x7f)
				w.backwardKillWordReadline()
				w.escState = 0
			default:
				w.escState = 0
			}
			continue
		}
		if w.escState == 3 {
			switch b {
			case 0x03: // Ctrl+C (ISIG SIGINT) clears line immediately even during SS3 prefix
				w.clearLine()
			case 'D': // SS3 Left
				w.moveLeft(1)
			case 'C': // SS3 Right
				w.moveRight(1)
			case 'H': // SS3 Home
				w.moveToLineStart()
			case 'F': // SS3 End
				w.moveToLineEnd()
			}
			w.escState = 0
			continue
		}
		if w.escState == 2 {
			if b >= 0x20 && b <= 0x3F {
				if len(w.csiBuf) < maxCSIBufBytes {
					w.csiBuf = append(w.csiBuf, b)
				}
				continue
			}
			if b >= 0x40 && b <= 0x7E {
				param, mod, hasMod := parseCSIParams(w.csiBuf)
				steps := param
				if steps <= 0 {
					steps = 1
				}
				switch b {
				case 'D': // Left <N>, or Ctrl/Alt+Left (\x1b[1;5D, \x1b[1;3D) -> backward-word
					if hasMod && (mod == 3 || mod == 5) {
						if steps > maxLineWatchBytes {
							steps = maxLineWatchBytes
						}
						for i := 0; i < steps; i++ {
							w.backwardWord()
						}
					} else {
						w.moveLeft(steps)
					}
				case 'C': // Right <N>, or Ctrl/Alt+Right (\x1b[1;5C, \x1b[1;3C) -> forward-word
					if hasMod && (mod == 3 || mod == 5) {
						if steps > maxLineWatchBytes {
							steps = maxLineWatchBytes
						}
						for i := 0; i < steps; i++ {
							w.forwardWord()
						}
					} else {
						w.moveRight(steps)
					}
				case 'H': // Home
					w.moveToLineStart()
				case 'F': // End
					w.moveToLineEnd()
				case '~':
					switch param {
					case 1, 7: // Home (\x1b[1~, \x1b[7~)
						w.moveToLineStart()
					case 3: // Delete (\x1b[3~)
						w.deleteAt()
					case 4, 8: // End (\x1b[4~, \x1b[8~)
						w.moveToLineEnd()
					}
				}
				w.escState = 0
				w.csiBuf = w.csiBuf[:0]
				continue
			}
			// Invalid control byte aborts CSI cleanly.
			w.escState = 0
			w.csiBuf = w.csiBuf[:0]
			if b == 0x1b {
				w.escState = 1
				continue
			}
		}
		switch b {
		case 0x1b:
			w.escState = 1
		case '\n':
			bestAlert = betterAlert(bestAlert, w.flushOrContinue(false))
		case '\r':
			bestAlert = betterAlert(bestAlert, w.flushOrContinue(true))
		case 0x0f: // Ctrl+O (Readline operate-and-get-next)
			bestAlert = betterAlert(bestAlert, w.flushOrContinue(false))
		case '\t':
			if len(w.pendingHeredocs) > 0 {
				w.insertByte('\t')
			} else {
				w.insertByte(' ')
			}
			bestAlert = betterAlert(bestAlert, w.takePendingAlert())
		case 0x01: // Ctrl+A (Home)
			w.moveToLineStart()
		case 0x02: // Ctrl+B (Left)
			w.moveLeft(1)
		case 0x03: // Ctrl+C
			w.clearLine()
		case 0x04: // Ctrl+D (Delete at cursor)
			w.deleteAt()
		case 0x05: // Ctrl+E (End)
			w.moveToLineEnd()
		case 0x06: // Ctrl+F (Right)
			w.moveRight(1)
		case 0x08, 0x7f: // Ctrl+H / Backspace
			w.backspace()
		case 0x0b: // Ctrl+K (Kill to end)
			w.killToEnd()
		case 0x14: // Ctrl+T (Transpose chars)
			w.transposeChars()
		case 0x15: // Ctrl+U (Kill to start)
			w.killToStart()
		case 0x17: // Ctrl+W (Backward kill word)
			w.backwardKillWord()
		default:
			if b >= 0x20 && b != 0x7f {
				w.insertByte(b)
				bestAlert = betterAlert(bestAlert, w.takePendingAlert())
			}
		}
	}
	bestAlert = betterAlert(bestAlert, w.takePendingAlert())
	if (len(w.ps2Prefix) > 0 || len(w.line) > 0) && (bestAlert == nil || severityRank(bestAlert.Severity) < 3) {
		if uncommitted := inspectCommand(strings.TrimSpace(string(w.currentLogicalLineBytes())), false); uncommitted != nil {
			bestAlert = betterAlert(bestAlert, uncommitted)
		}
		if (bestAlert == nil || severityRank(bestAlert.Severity) < 3) && len(w.multiLineBuf) > 0 {
			if uncommitted := inspectCommand(strings.TrimSpace(string(w.combinedLineBytes())), false); uncommitted != nil {
				bestAlert = betterAlert(bestAlert, uncommitted)
			}
		}
	}
	return bestAlert
}

// FeedNonPTYBytes ingests raw non-PTY SSH stdin bytes (when `pty-req` was NOT negotiated).
// Unlike FeedPasteDelta, it NEVER honors interactive TTY/readline control bytes (0x03, 0x15, 0x17, ESC, etc.),
// ignoring non-newline control bytes instead of clearing or editing the accumulated line.
func (w *LineWatcher) FeedNonPTYBytes(chunk []byte) *Alert {
	w.mu.Lock()
	defer w.mu.Unlock()

	var bestAlert *Alert
	for _, b := range chunk {
		if w.skipNextLF {
			w.skipNextLF = false
			if b == '\n' {
				continue
			}
		}
		switch b {
		case '\n':
			bestAlert = betterAlert(bestAlert, w.flushOrContinue(false))
		case '\r':
			// Ignore bare CR in non-PTY mode so it does not split commands;
			// CRLF (`\r\n`) and `\\\r\n` still flush/continue cleanly on '\n'.
		case 0x00:
			// Inspect the pre-NUL prefix as a committed command without clearing w.line,
			// catching both NUL-truncated arguments (`rm -rf /\x00tmp\n`) and mid-word NULs (`r\x00m -rf /\n`).
			// Skip redundant inspections when w.line has not changed since the last NUL byte.
			if w.dirtySinceNUL {
				w.dirtySinceNUL = false
				if bestAlert == nil || severityRank(bestAlert.Severity) < 3 {
					if pre := strings.TrimSpace(string(w.currentLogicalLineBytes())); pre != "" {
						bestAlert = betterAlert(bestAlert, inspectCommand(pre, true))
					}
					if (bestAlert == nil || severityRank(bestAlert.Severity) < 3) && len(w.multiLineBuf) > 0 && (len(w.ps2Prefix) > 0 || len(w.line) > 0) {
						if comb := strings.TrimSpace(string(w.combinedLineBytes())); comb != "" {
							bestAlert = betterAlert(bestAlert, inspectCommand(comb, true))
						}
					}
				}
			}
		case '\t':
			w.moveToLineEnd()
			w.insertByte('\t')
			bestAlert = betterAlert(bestAlert, w.takePendingAlert())
		default:
			if b >= 0x20 && b != 0x7f {
				w.moveToLineEnd()
				w.insertByte(b)
				bestAlert = betterAlert(bestAlert, w.takePendingAlert())
			}
		}
	}
	bestAlert = betterAlert(bestAlert, w.takePendingAlert())
	if w.dirtySinceNUL && (bestAlert == nil || severityRank(bestAlert.Severity) < 3) {
		if uncommitted := inspectCommand(strings.TrimSpace(string(w.currentLogicalLineBytes())), false); uncommitted != nil {
			bestAlert = betterAlert(bestAlert, uncommitted)
		}
		if (bestAlert == nil || severityRank(bestAlert.Severity) < 3) && len(w.multiLineBuf) > 0 && (len(w.ps2Prefix) > 0 || len(w.line) > 0) {
			if uncommitted := inspectCommand(strings.TrimSpace(string(w.combinedLineBytes())), false); uncommitted != nil {
				bestAlert = betterAlert(bestAlert, uncommitted)
			}
		}
	}
	return bestAlert
}

func isIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func hexDigitVal(b byte) (int, bool) {
	switch {
	case b >= '0' && b <= '9':
		return int(b - '0'), true
	case b >= 'a' && b <= 'f':
		return int(b-'a') + 10, true
	case b >= 'A' && b <= 'F':
		return int(b-'A') + 10, true
	default:
		return 0, false
	}
}

func isShellCommentStartByte(prev byte, atStart bool) bool {
	if atStart {
		return true
	}
	switch prev {
	case ' ', '\t', '\n', ';', '&', '|', '(', ')', '<', '>':
		return true
	default:
		return false
	}
}

// decodeANSICBody decodes the interior of a Bash ANSI-C $'...' literal into out.
// If a NUL byte or NUL-producing escape (\x00, \0, \u0000, \U00000000, \c@) is encountered,
// decoding stops immediately and returns (true, nulOffset) where nulOffset is the index in inner.
func decodeANSICBody(inner string, out *strings.Builder) (bool, int) {
	return decodeANSICBodyEx(inner, out, false)
}

func decodeANSICBodyEx(inner string, out *strings.Builder, collapseNL bool) (bool, int) {
	writeByte := func(b byte) {
		if collapseNL && (b == '\n' || b == '\r') {
			out.WriteByte(' ')
			return
		}
		out.WriteByte(b)
	}
	for k := 0; k < len(inner); {
		if inner[k] != '\\' || k+1 >= len(inner) {
			if inner[k] == 0 {
				return true, k
			}
			writeByte(inner[k])
			k++
			continue
		}
		next := inner[k+1]
		switch next {
		case '\\', '\'', '"':
			writeByte(next)
			k += 2
		case 'a':
			writeByte('\a')
			k += 2
		case 'b':
			writeByte('\b')
			k += 2
		case 'c':
			if k+2 < len(inner) {
				ctrlChar := inner[k+2]
				advance := 3
				if ctrlChar == '\\' && k+3 < len(inner) {
					ctrlChar = inner[k+3]
					advance = 4
				}
				var b byte
				if ctrlChar == '?' {
					b = 0x7f
				} else {
					b = ctrlChar & 0x1f
				}
				if b == 0 {
					return true, k
				}
				writeByte(b)
				k += advance
			} else {
				out.WriteString(`\c`)
				k += 2
			}
		case 'e', 'E':
			writeByte(0x1b)
			k += 2
		case 'f':
			writeByte('\f')
			k += 2
		case 'n':
			writeByte('\n')
			k += 2
		case 'r':
			writeByte('\r')
			k += 2
		case 't':
			writeByte('\t')
			k += 2
		case 'v':
			writeByte('\v')
			k += 2
		case 'x':
			val := 0
			digits := 0
			p := k + 2
			for p < len(inner) && digits < 2 {
				d, ok := hexDigitVal(inner[p])
				if !ok {
					break
				}
				val = (val << 4) | d
				p++
				digits++
			}
			if digits > 0 {
				if val == 0 {
					return true, k
				}
				writeByte(byte(val))
				k = p
			} else {
				out.WriteString(`\x`)
				k += 2
			}
		case 'u', 'U':
			maxDigits := 4
			if next == 'U' {
				maxDigits = 8
			}
			val := 0
			digits := 0
			p := k + 2
			for p < len(inner) && digits < maxDigits {
				d, ok := hexDigitVal(inner[p])
				if !ok {
					break
				}
				val = (val << 4) | d
				p++
				digits++
			}
			if digits > 0 && val <= utf8.MaxRune {
				if val == 0 {
					return true, k
				}
				if collapseNL && (val == '\n' || val == '\r') {
					out.WriteByte(' ')
				} else {
					out.WriteRune(rune(val))
				}
				k = p
			} else {
				out.WriteByte('\\')
				writeByte(next)
				k += 2
			}
		default:
			if next >= '0' && next <= '7' {
				val := 0
				digits := 0
				p := k + 1
				for p < len(inner) && digits < 3 && inner[p] >= '0' && inner[p] <= '7' {
					val = (val << 3) | int(inner[p]-'0')
					p++
					digits++
				}
				if byte(val&0xFF) == 0 {
					return true, k
				}
				writeByte(byte(val & 0xFF))
				k = p
			} else {
				out.WriteByte('\\')
				writeByte(next)
				k += 2
			}
		}
	}
	return false, 0
}

func hasANSICQuoteCandidate(s string) bool {
	return strings.Contains(s, "$'") || (strings.Contains(s, "$") && strings.Contains(s, "\\") && strings.Contains(s, "'"))
}

// lexShellViewA runs the unified single-pass recursive View A POSIX/Bash lexer:
// strips POSIX `\\\r\n`, `\\\n` (and optional trailing EOF `\`) line continuations,
// unescapes each POSIX backtick level strictly once before recursing, decodes ANSI-C `$'...'`
// (with Bash NUL truncation, including continuation-split `$\`+`\n`+`'...'`), and unwraps
// locale-translated `$"..."` (including continuation-split `$\`+`\n`+`"..."`).
func lexShellViewA(s string, stripTrailingEOF bool) string {
	return lexShellViewADepthEx(s, stripTrailingEOF, 0, false)
}

func lexShellViewACollapseNL(s string, stripTrailingEOF bool) string {
	return lexShellViewADepthEx(s, stripTrailingEOF, 0, true)
}

func lexShellViewADepth(s string, stripTrailingEOF bool, depth int) string {
	return lexShellViewADepthEx(s, stripTrailingEOF, depth, false)
}

func lexShellViewADepthEx(s string, stripTrailingEOF bool, depth int, collapseANSICNL bool) string {
	if !strings.Contains(s, "\\") && !strings.Contains(s, "$'") && !strings.Contains(s, `$"`) &&
		!(strings.Contains(s, "${") && strings.ContainsAny(s, "\r\n")) {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	stack := make([]shellLexCtx, 0, 8)
	topCtx := func() shellLexCtx {
		if len(stack) == 0 {
			return ctxNormal
		}
		return stack[len(stack)-1]
	}
	pushCtx := func(c shellLexCtx) {
		stack = append(stack, c)
	}
	popCtx := func() {
		if len(stack) > 0 {
			stack = stack[:len(stack)-1]
		}
	}
	setTopCtx := func(c shellLexCtx) {
		if len(stack) > 0 {
			stack[len(stack)-1] = c
		}
	}
	markCaseHeaderWord := func() {
		if topCtx() == ctxCaseHeader {
			setTopCtx(ctxCaseHeaderWord)
		}
	}
	markNonEmptySubshell := func() {
		if topCtx() == ctxSubshellEmpty {
			setTopCtx(ctxSubshell)
		}
	}

	inSingle := false
	hasEmitted := false
	var lastEmitted byte
	lastEscaped := false
	lastClosedCmdSubst := false
	pendingUnescapedDollar := false
	pendingUnescapedProcSubst := false
	atCmdStart := true
	prefixMode := prefixNone

	emitByte := func(b byte, escaped, closedCmdSubst, unescapedProcSubst bool) {
		out.WriteByte(b)
		lastEmitted = b
		hasEmitted = true
		lastEscaped = escaped
		lastClosedCmdSubst = closedCmdSubst
		pendingUnescapedProcSubst = unescapedProcSubst
	}
	emitString := func(str string) {
		if len(str) == 0 {
			return
		}
		out.WriteString(str)
		lastEmitted = str[len(str)-1]
		hasEmitted = true
		lastEscaped = false
		lastClosedCmdSubst = false
		pendingUnescapedProcSubst = false
	}
	flushPendingDollar := func() {
		if pendingUnescapedDollar {
			out.WriteByte('$')
			lastEmitted = '$'
			hasEmitted = true
			lastEscaped = false
			lastClosedCmdSubst = false
			pendingUnescapedDollar = false
			pendingUnescapedProcSubst = false
			atCmdStart = false
			prefixMode = prefixNone
		}
	}
	emitBacktick := func(openIdx int, inDouble bool) int {
		closeIdx, found := scanPOSIXBacktick(s, openIdx)
		inner := unescapePOSIXBacktick(s[openIdx+1:closeIdx], inDouble)
		processed := inner
		if depth < maxBacktickRecursion {
			processed = lexShellViewADepthEx(inner, stripTrailingEOF && !found, depth+1, collapseANSICNL)
		}
		out.WriteByte('`')
		out.WriteString(processed)
		if found {
			if hasTrailingOddBackslash(processed) {
				out.WriteByte(' ')
			}
			out.WriteByte('`')
		}
		lastEmitted = '`'
		hasEmitted = true
		lastEscaped = false
		lastClosedCmdSubst = false
		pendingUnescapedDollar = false
		pendingUnescapedProcSubst = false
		atCmdStart = false
		prefixMode = prefixNone
		if found {
			return closeIdx + 1
		}
		return len(s)
	}

	for i := 0; i < len(s); {
		if inSingle {
			if s[i] == '\'' {
				inSingle = false
			}
			emitByte(s[i], false, false, false)
			atCmdStart = false
			prefixMode = prefixNone
			i++
			continue
		}
		top := topCtx()
		if pendingUnescapedDollar {
			if s[i] == '\\' {
				j := i
				for j < len(s) && s[j] == '\\' {
					j++
				}
				if j-i == 1 {
					if j+1 < len(s) && s[j] == '\r' && s[j+1] == '\n' {
						i = j + 2
						continue
					}
					if j < len(s) && s[j] == '\n' {
						i = j + 1
						continue
					}
					if stripTrailingEOF && j == len(s) {
						i = j
						continue
					}
				}
				flushPendingDollar()
			} else if top == ctxDouble || top == ctxParamSubstDouble {
				if s[i] == '$' {
					pendingUnescapedDollar = false
					emitString("$$")
					atCmdStart = false
					prefixMode = prefixNone
					i++
					continue
				}
				if s[i] == '(' {
					pendingUnescapedDollar = false
					pushCtx(ctxCmdSubst)
					emitString("$(")
					atCmdStart = true
					prefixMode = prefixNone
					i++
					continue
				}
				if s[i] == '{' {
					pendingUnescapedDollar = false
					pushCtx(ctxParamSubstDouble)
					emitString("${")
					atCmdStart = false
					prefixMode = prefixNone
					i++
					continue
				}
				flushPendingDollar()
			} else {
				switch s[i] {
				case '$':
					pendingUnescapedDollar = false
					emitString("$$")
					atCmdStart = false
					prefixMode = prefixNone
					i++
					continue
				case '\'':
					j := i + 1
					foundClose := false
					for j < len(s) {
						if s[j] == '\\' && j+1 < len(s) {
							j += 2
							continue
						}
						if s[j] == '\'' {
							foundClose = true
							break
						}
						j++
					}
					if foundClose {
						pendingUnescapedDollar = false
						decodeANSICBodyEx(s[i+1:j], &out, collapseANSICNL)
						lastEmitted = '\''
						hasEmitted = true
						lastEscaped = false
						lastClosedCmdSubst = false
						pendingUnescapedProcSubst = false
						atCmdStart = false
						prefixMode = prefixNone
						i = j + 1
						continue
					}
					flushPendingDollar()
				case '"':
					// Unwrap split locale-translated $\\n"..." by omitting '$' and pushing ctxDouble.
					pendingUnescapedDollar = false
					pushCtx(ctxDouble)
					emitByte('"', false, false, false)
					atCmdStart = false
					prefixMode = prefixNone
					i++
					continue
				case '(':
					pendingUnescapedDollar = false
					pushCtx(ctxCmdSubst)
					emitString("$(")
					atCmdStart = true
					prefixMode = prefixNone
					i++
					continue
				case '{':
					pendingUnescapedDollar = false
					pushCtx(ctxParamSubst)
					emitString("${")
					atCmdStart = false
					prefixMode = prefixNone
					i++
					continue
				default:
					flushPendingDollar()
				}
			}
		}
		if pendingUnescapedProcSubst && s[i] != '\\' {
			if top != ctxDouble && top != ctxParamSubstDouble && s[i] == '(' {
				markNonEmptySubshell()
				pushCtx(ctxCmdSubst)
				emitByte('(', false, false, false)
				atCmdStart = true
				prefixMode = prefixNone
				i++
				continue
			}
			pendingUnescapedProcSubst = false
		}
		if top == ctxDouble || top == ctxParamSubstDouble {
			if s[i] == '\\' {
				j := i
				for j < len(s) && s[j] == '\\' {
					j++
				}
				bs := j - i
				if bs%2 == 1 {
					if j+1 < len(s) && s[j] == '\r' && s[j+1] == '\n' {
						for k := 0; k < bs-1; k++ {
							emitByte('\\', false, false, false)
						}
						i = j + 2
						continue
					}
					if j < len(s) && s[j] == '\n' {
						for k := 0; k < bs-1; k++ {
							emitByte('\\', false, false, false)
						}
						i = j + 1
						continue
					}
					if stripTrailingEOF && j == len(s) {
						for k := 0; k < bs-1; k++ {
							emitByte('\\', false, false, false)
						}
						i = j
						continue
					}
					if j < len(s) {
						for k := 0; k < bs; k++ {
							emitByte('\\', false, false, false)
						}
						emitByte(s[j], true, false, false)
						atCmdStart = false
						prefixMode = prefixNone
						i = j + 1
						continue
					}
				}
				for k := 0; k < bs; k++ {
					emitByte('\\', false, false, false)
				}
				atCmdStart = false
				prefixMode = prefixNone
				i = j
				continue
			}
			if s[i] == '$' {
				if i+1 < len(s) {
					switch s[i+1] {
					case '$':
						emitString("$$")
						atCmdStart = false
						prefixMode = prefixNone
						i += 2
						continue
					case '(':
						pushCtx(ctxCmdSubst)
						emitString("$(")
						atCmdStart = true
						prefixMode = prefixNone
						i += 2
						continue
					case '{':
						pushCtx(ctxParamSubstDouble)
						emitString("${")
						atCmdStart = false
						prefixMode = prefixNone
						i += 2
						continue
					case '\\':
						pendingUnescapedDollar = true
						i++
						continue
					}
				}
				emitByte('$', false, false, false)
				atCmdStart = false
				prefixMode = prefixNone
				i++
				continue
			}
			if s[i] == '`' {
				i = emitBacktick(i, true)
				continue
			}
			if top == ctxDouble && s[i] == '"' {
				popCtx()
				emitByte('"', false, false, false)
				atCmdStart = false
				prefixMode = prefixNone
				i++
				continue
			}
			if top == ctxParamSubstDouble {
				if s[i] == '"' {
					pushCtx(ctxDouble)
					emitByte('"', false, false, false)
					atCmdStart = false
					prefixMode = prefixNone
					i++
					continue
				}
				if s[i] == '}' {
					popCtx()
					emitByte('}', false, false, false)
					atCmdStart = false
					prefixMode = prefixNone
					i++
					continue
				}
				if s[i] == '\n' || s[i] == '\r' {
					emitByte(' ', false, false, false)
					atCmdStart = false
					prefixMode = prefixNone
					i++
					continue
				}
			}
			emitByte(s[i], false, false, false)
			atCmdStart = false
			prefixMode = prefixNone
			i++
			continue
		}
		if top != ctxParamSubst && s[i] == '#' && !lastEscaped && !lastClosedCmdSubst && isShellCommentStartByte(lastEmitted, !hasEmitted) {
			markNonEmptySubshell()
			prefixMode = prefixNone
			for i < len(s) && s[i] != '\n' {
				emitByte(s[i], false, false, false)
				i++
			}
			continue
		}
		if s[i] == '$' {
			markCaseHeaderWord()
			markNonEmptySubshell()
			if i+1 < len(s) {
				switch s[i+1] {
				case '$':
					emitString("$$")
					atCmdStart = false
					prefixMode = prefixNone
					i += 2
					continue
				case '\'':
					j := i + 2
					foundClose := false
					for j < len(s) {
						if s[j] == '\\' && j+1 < len(s) {
							j += 2
							continue
						}
						if s[j] == '\'' {
							foundClose = true
							break
						}
						j++
					}
					if foundClose {
						decodeANSICBodyEx(s[i+2:j], &out, collapseANSICNL)
						lastEmitted = '\''
						hasEmitted = true
						lastEscaped = false
						lastClosedCmdSubst = false
						pendingUnescapedProcSubst = false
						atCmdStart = false
						prefixMode = prefixNone
						i = j + 1
						continue
					}
				case '"':
					// Unwrap locale-translated $"..." by stripping '$' and pushing ctxDouble.
					pushCtx(ctxDouble)
					emitByte('"', false, false, false)
					atCmdStart = false
					prefixMode = prefixNone
					i += 2
					continue
				case '(':
					pushCtx(ctxCmdSubst)
					emitString("$(")
					atCmdStart = true
					prefixMode = prefixNone
					i += 2
					continue
				case '{':
					pushCtx(ctxParamSubst)
					emitString("${")
					atCmdStart = false
					prefixMode = prefixNone
					i += 2
					continue
				case '\\':
					pendingUnescapedDollar = true
					i++
					continue
				}
			}
			emitByte('$', false, false, false)
			atCmdStart = false
			prefixMode = prefixNone
			i++
			continue
		}
		if s[i] == '<' || s[i] == '>' {
			markCaseHeaderWord()
			markNonEmptySubshell()
			if i+1 < len(s) && s[i+1] == '(' {
				pushCtx(ctxCmdSubst)
				emitString(s[i : i+2])
				atCmdStart = true
				prefixMode = prefixNone
				i += 2
				continue
			}
			emitByte(s[i], false, false, true)
			atCmdStart = false
			prefixMode = prefixNone
			i++
			continue
		}
		if s[i] == '`' {
			markCaseHeaderWord()
			markNonEmptySubshell()
			i = emitBacktick(i, false)
			continue
		}
		if s[i] == '\'' {
			markCaseHeaderWord()
			markNonEmptySubshell()
			inSingle = true
			emitByte('\'', false, false, false)
			atCmdStart = false
			prefixMode = prefixNone
			i++
			continue
		}
		if s[i] == '"' {
			markCaseHeaderWord()
			markNonEmptySubshell()
			pushCtx(ctxDouble)
			emitByte('"', false, false, false)
			atCmdStart = false
			prefixMode = prefixNone
			i++
			continue
		}
		if s[i] == '\\' {
			j := i
			for j < len(s) && s[j] == '\\' {
				j++
			}
			bs := j - i
			if bs%2 == 1 {
				if j+1 < len(s) && s[j] == '\r' && s[j+1] == '\n' {
					if bs > 1 {
						markCaseHeaderWord()
						markNonEmptySubshell()
					}
					for k := 0; k < bs-1; k++ {
						emitByte('\\', false, false, false)
					}
					i = j + 2
					continue
				}
				if j < len(s) && s[j] == '\n' {
					if bs > 1 {
						markCaseHeaderWord()
						markNonEmptySubshell()
					}
					for k := 0; k < bs-1; k++ {
						emitByte('\\', false, false, false)
					}
					i = j + 1
					continue
				}
				if stripTrailingEOF && j == len(s) {
					if bs > 1 {
						markCaseHeaderWord()
						markNonEmptySubshell()
					}
					for k := 0; k < bs-1; k++ {
						emitByte('\\', false, false, false)
					}
					i = j
					continue
				}
				if j < len(s) {
					markCaseHeaderWord()
					markNonEmptySubshell()
					for k := 0; k < bs; k++ {
						emitByte('\\', false, false, false)
					}
					emitByte(s[j], true, false, false)
					atCmdStart = false
					prefixMode = prefixNone
					i = j + 1
					continue
				}
			}
			markCaseHeaderWord()
			markNonEmptySubshell()
			for k := 0; k < bs; k++ {
				emitByte('\\', false, false, false)
			}
			atCmdStart = false
			prefixMode = prefixNone
			i = j
			continue
		}
		if top == ctxCaseBody && s[i] == ';' {
			prefixMode = prefixNone
			if i+2 < len(s) && s[i+1] == ';' && s[i+2] == '&' {
				setTopCtx(ctxCasePattern)
				emitString(";;&")
				atCmdStart = true
				i += 3
				continue
			}
			if i+1 < len(s) && (s[i+1] == ';' || s[i+1] == '&') {
				setTopCtx(ctxCasePattern)
				emitString(s[i : i+2])
				atCmdStart = true
				i += 2
				continue
			}
		}
		if !lastEscaped && (!hasEmitted || isShellWordSep(lastEmitted)) {
			if top == ctxCaseHeaderWord && matchReservedWordStrAt(s, i, "in", false) {
				setTopCtx(ctxCasePattern)
				emitString("in")
				atCmdStart = true
				prefixMode = prefixNone
				i += 2
				continue
			}
			if isCmdBodyCtx(top) && prefixMode == prefixTime {
				if matchReservedWordStrAt(s, i, "-p", true) {
					markNonEmptySubshell()
					emitString("-p")
					atCmdStart = true
					prefixMode = prefixTime
					i += 2
					continue
				}
				if matchReservedWordStrAt(s, i, "--", true) {
					markNonEmptySubshell()
					emitString("--")
					atCmdStart = true
					prefixMode = prefixNone
					i += 2
					continue
				}
				if !isShellWhitespace(s[i]) {
					prefixMode = prefixNone
				}
			}
			if isCmdBodyCtx(top) && prefixMode == prefixCoprocAfterName {
				if matchReservedWordStrAt(s, i, "case", true) {
					markNonEmptySubshell()
					pushCtx(ctxCaseHeader)
					emitString("case")
					atCmdStart = false
					prefixMode = prefixNone
					i += 4
					continue
				}
				if kwLen := matchCmdIntroducerStr(s, i); kwLen > 0 {
					markNonEmptySubshell()
					emitString(s[i : i+kwLen])
					atCmdStart = true
					prefixMode = prefixNone
					i += kwLen
					continue
				}
				if !isShellWhitespace(s[i]) {
					prefixMode = prefixNone
				}
			}
			if atCmdStart {
				if (top == ctxCasePattern || top == ctxCaseBody) && matchReservedWordStrAt(s, i, "esac", false) {
					popCtx()
					emitString("esac")
					atCmdStart = false
					prefixMode = prefixNone
					i += 4
					continue
				}
				if isCmdBodyCtx(top) {
					if matchReservedWordStrAt(s, i, "case", true) {
						markNonEmptySubshell()
						pushCtx(ctxCaseHeader)
						emitString("case")
						atCmdStart = false
						prefixMode = prefixNone
						i += 4
						continue
					}
					if matchReservedWordStrAt(s, i, "function", true) {
						markNonEmptySubshell()
						emitString("function")
						atCmdStart = false
						prefixMode = prefixFunctionName
						i += 8
						continue
					}
					if matchReservedWordStrAt(s, i, "time", true) {
						markNonEmptySubshell()
						emitString("time")
						atCmdStart = true
						prefixMode = prefixTime
						i += 4
						continue
					}
					if matchReservedWordStrAt(s, i, "coproc", true) {
						markNonEmptySubshell()
						emitString("coproc")
						atCmdStart = true
						prefixMode = prefixCoprocStart
						i += 6
						continue
					}
					if kwLen := matchCmdIntroducerStr(s, i); kwLen > 0 {
						markNonEmptySubshell()
						emitString(s[i : i+kwLen])
						atCmdStart = true
						prefixMode = prefixNone
						i += kwLen
						continue
					}
				}
			}
		}
		if s[i] == '(' {
			prefixMode = prefixNone
			if top == ctxCasePattern {
				if atCmdStart {
					emitByte('(', false, false, false)
					atCmdStart = false
					i++
					continue
				}
				pushCtx(ctxSubshell)
				emitByte('(', false, false, false)
				atCmdStart = true
				i++
				continue
			}
			if isCmdBodyCtx(top) {
				markNonEmptySubshell()
				pushCtx(ctxSubshellEmpty)
				emitByte('(', false, false, false)
				atCmdStart = true
				i++
				continue
			}
		}
		if s[i] == ')' {
			prefixMode = prefixNone
			if top == ctxCasePattern {
				setTopCtx(ctxCaseBody)
				emitByte(')', false, false, false)
				atCmdStart = true
			} else if top == ctxCmdSubst {
				popCtx()
				emitByte(')', false, true, false)
				atCmdStart = false
			} else if top == ctxSubshellEmpty {
				popCtx()
				emitByte(')', false, false, false)
				atCmdStart = true
			} else if top == ctxSubshell {
				popCtx()
				emitByte(')', false, false, false)
				atCmdStart = false
			} else {
				emitByte(')', false, false, false)
				atCmdStart = false
			}
			i++
			continue
		}
		if top == ctxParamSubst && s[i] == '}' {
			popCtx()
			emitByte('}', false, false, false)
			atCmdStart = false
			prefixMode = prefixNone
			i++
			continue
		}
		if top == ctxParamSubst && (s[i] == '\n' || s[i] == '\r') {
			emitByte(' ', false, false, false)
			atCmdStart = false
			prefixMode = prefixNone
			i++
			continue
		}
		b := s[i]
		if !isShellWhitespace(b) {
			markNonEmptySubshell()
		}
		if top == ctxCaseHeader && !isShellWhitespace(b) {
			setTopCtx(ctxCaseHeaderWord)
		}
		emitByte(b, false, false, false)
		if top == ctxCasePattern {
			prefixMode = prefixNone
			switch b {
			case ' ', '\t', '\n', '\r':
				// preserve atCmdStart across whitespace/newlines in case pattern list
			default:
				atCmdStart = false
			}
		} else {
			switch prefixMode {
			case prefixFunctionName:
				if isShellWhitespace(b) {
					atCmdStart = false
				} else if !isShellWordSep(b) {
					prefixMode = prefixFunctionWord
					atCmdStart = false
				} else {
					prefixMode = prefixNone
					atCmdStart = (b == ';' || b == '&' || b == '|')
				}
			case prefixFunctionWord:
				if isShellWhitespace(b) {
					prefixMode = prefixNone
					atCmdStart = true
				} else if !isShellWordSep(b) {
					atCmdStart = false
				} else {
					prefixMode = prefixNone
					atCmdStart = (b == ';' || b == '&' || b == '|')
				}
			case prefixCoprocStart:
				if isShellWhitespace(b) {
					// preserve atCmdStart and prefixCoprocStart across whitespace
				} else if isIdentStart(b) {
					prefixMode = prefixCoprocName
					atCmdStart = false
				} else {
					prefixMode = prefixNone
					atCmdStart = (b == ';' || b == '&' || b == '|')
				}
			case prefixCoprocName:
				if isIdentChar(b) {
					atCmdStart = false
				} else if isShellWhitespace(b) {
					prefixMode = prefixCoprocAfterName
					atCmdStart = false
				} else {
					prefixMode = prefixNone
					atCmdStart = (b == ';' || b == '&' || b == '|')
				}
			case prefixCoprocAfterName:
				if isShellWhitespace(b) {
					// preserve prefixCoprocAfterName across whitespace
				} else {
					prefixMode = prefixNone
					atCmdStart = (b == ';' || b == '&' || b == '|')
				}
			case prefixTime:
				if b == ' ' || b == '\t' {
					// preserve atCmdStart and prefixTime across horizontal whitespace
				} else if b == ';' || b == '&' || b == '|' || b == '\n' {
					prefixMode = prefixNone
					atCmdStart = true
				} else {
					prefixMode = prefixNone
					atCmdStart = false
				}
			default:
				switch b {
				case ';', '&', '|', '\n':
					atCmdStart = true
				case ' ', '\t':
					// preserve atCmdStart across horizontal whitespace
				default:
					atCmdStart = false
				}
			}
		}
		i++
	}
	flushPendingDollar()
	return out.String()
}

// unwrapANSICAndLocaleQuotes is retained as a thin wrapper around the unified View A lexer.
func unwrapANSICAndLocaleQuotes(s string) string {
	return lexShellViewA(s, false)
}

// stripPOSIXLineContinuations is retained as a thin wrapper around the unified View A lexer.
func stripPOSIXLineContinuations(s string, stripTrailingEOF bool) string {
	return lexShellViewA(s, stripTrailingEOF)
}

func findFirstShellSep(s string) int {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ';', '\n', '\r', '|', '&', '`', '(', ' ', '\t', '"':
			return i
		case '$':
			if i+1 < len(s) && (s[i+1] == '\'' || s[i+1] == '"' || s[i+1] == '(') {
				return i
			}
		}
	}
	return -1
}

// aggressiveStripLineContinuations implements Pass 1 of View B:
// unconditionally strips odd-backslash `\\\r\n`, `\\\n`, and trailing EOF `\` continuations.
func aggressiveStripLineContinuations(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var contOut strings.Builder
	contOut.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '\\' {
			j := i
			for j < len(s) && s[j] == '\\' {
				j++
			}
			bs := j - i
			if bs%2 == 1 {
				if j+1 < len(s) && s[j] == '\r' && s[j+1] == '\n' {
					for k := 0; k < bs-1; k++ {
						contOut.WriteByte('\\')
					}
					i = j + 2
					continue
				}
				if j < len(s) && s[j] == '\n' {
					for k := 0; k < bs-1; k++ {
						contOut.WriteByte('\\')
					}
					i = j + 1
					continue
				}
				if j == len(s) {
					for k := 0; k < bs-1; k++ {
						contOut.WriteByte('\\')
					}
					i = j
					continue
				}
			}
			for k := 0; k < bs; k++ {
				contOut.WriteByte('\\')
			}
			i = j
			continue
		}
		contOut.WriteByte(s[i])
		i++
	}
	return contOut.String()
}

// aggressiveStripAllLineContinuations collapses ANY `\` run (odd or even) immediately before
// `\r\n`, `\n`, or EOF — catching backtick-escaped continuations such as `` `r\\\nm` `` or `` `$\\\n'\x72\x6d'` ``
// even when View A is blinded by an unbalanced quote in a heredoc.
func aggressiveStripAllLineContinuations(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var contOut strings.Builder
	contOut.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '\\' {
			j := i
			for j < len(s) && s[j] == '\\' {
				j++
			}
			if j+1 < len(s) && s[j] == '\r' && s[j+1] == '\n' {
				i = j + 2
				continue
			}
			if j < len(s) && s[j] == '\n' {
				i = j + 1
				continue
			}
			if j == len(s) {
				i = j
				continue
			}
			for k := 0; k < j-i; k++ {
				contOut.WriteByte('\\')
			}
			i = j
			continue
		}
		contOut.WriteByte(s[i])
		i++
	}
	return contOut.String()
}

func hasPrecedingOddBackslash(s string, idx int) bool {
	bs := 0
	for k := idx - 1; k >= 0 && s[k] == '\\'; k-- {
		bs++
	}
	return bs%2 == 1
}

// decodeANSICBodyNumericOnly decodes ONLY numeric escapes (\xHH, \uHHHH, \UHHHHHHHH, octal \0..7)
// and control-NUL escapes (\c@, \c`, \c , \c\@) inside a View B `$'...'` span, leaving single-letter
// control escapes (\r, \t, \n, \e, and non-NUL \cX such as s\cp) as literal letters (so decoy `"$'"`
// spanning `\rm` yields `rm` rather than CR+`m`) and replacing NUL (\x00, \0, \u0000, \U00000000,
// \c@, or literal NUL) with ASCII space `' '` without swallowing subsequent characters.
func decodeANSICBodyNumericOnly(inner string, out *strings.Builder) {
	decodeANSICBodyNumericOnlyEx(inner, out, false)
}

func decodeANSICBodyNumericOnlyEx(inner string, out *strings.Builder, collapseNL bool) {
	writeByte := func(b byte) {
		if collapseNL && (b == '\n' || b == '\r') {
			out.WriteByte(' ')
			return
		}
		out.WriteByte(b)
	}
	for k := 0; k < len(inner); {
		if inner[k] == 0 {
			out.WriteByte(' ')
			k++
			continue
		}
		if inner[k] != '\\' || k+1 >= len(inner) {
			writeByte(inner[k])
			k++
			continue
		}
		next := inner[k+1]
		switch next {
		case '\\', '\'', '"':
			writeByte(next)
			k += 2
		case 'c':
			if k+2 < len(inner) {
				ctrlChar := inner[k+2]
				advance := 3
				if ctrlChar == '\\' && k+3 < len(inner) {
					ctrlChar = inner[k+3]
					advance = 4
				}
				if ctrlChar != '?' && (ctrlChar&0x1f) == 0 {
					out.WriteByte(' ')
					k += advance
					continue
				}
			}
			out.WriteByte('c')
			k += 2
		case 'x':
			val := 0
			digits := 0
			p := k + 2
			for p < len(inner) && digits < 2 {
				d, ok := hexDigitVal(inner[p])
				if !ok {
					break
				}
				val = (val << 4) | d
				p++
				digits++
			}
			if digits > 0 {
				if val == 0 {
					out.WriteByte(' ')
				} else {
					writeByte(byte(val))
				}
				k = p
			} else {
				out.WriteByte('x')
				k += 2
			}
		case 'u', 'U':
			maxDigits := 4
			if next == 'U' {
				maxDigits = 8
			}
			val := 0
			digits := 0
			p := k + 2
			for p < len(inner) && digits < maxDigits {
				d, ok := hexDigitVal(inner[p])
				if !ok {
					break
				}
				val = (val << 4) | d
				p++
				digits++
			}
			if digits > 0 && val <= utf8.MaxRune {
				if val == 0 {
					out.WriteByte(' ')
				} else if collapseNL && (val == '\n' || val == '\r') {
					out.WriteByte(' ')
				} else {
					out.WriteRune(rune(val))
				}
				k = p
			} else {
				out.WriteByte(next)
				k += 2
			}
		default:
			if next >= '0' && next <= '7' {
				val := 0
				digits := 0
				p := k + 1
				for p < len(inner) && digits < 3 && inner[p] >= '0' && inner[p] <= '7' {
					val = (val << 3) | int(inner[p]-'0')
					p++
					digits++
				}
				if byte(val&0xFF) == 0 {
					out.WriteByte(' ')
				} else {
					writeByte(byte(val & 0xFF))
				}
				k = p
			} else {
				if collapseNL && (next == '\n' || next == '\r') {
					out.WriteByte(' ')
					k += 2
					continue
				}
				if isShellWhitespace(next) {
					out.WriteByte('\\')
				}
				out.WriteByte(next)
				k += 2
			}
		}
	}
}

type dollarQuoteSkipMode uint8

const (
	dqSkipNone dollarQuoteSkipMode = iota
	dqSkipAllSeps
	dqSkipQuoteSeps
)

// aggressiveDecodeDollarQuotes implements Pass 2 of View B:
// unconditionally decodes every `$'...'` occurrence and unwraps `$"..."` locale-quote prefixes.
// - dqSkipAllSeps skips `$'...'` preceded by an odd backslash (`\$'`) or containing any shell syntax
//   delimiter (`;`, `\n`, `\r`, `|`, `&`, `` ` ``, `"`, `(`, `)`, `<`, `>`, `}`, `{`).
// - dqSkipQuoteSeps skips `$'...'` ONLY when preceded by an odd backslash (`\$'`) or when inner
//   contains `\n`, `\r`, `}`, or `"` strictly before the last byte — skipping decoy `"$'" ; ...`
//   spans while still decoding genuine `$'\tTABLE users; -- "'` spans containing `;` and trailing `"`.
func aggressiveDecodeDollarQuotes(s string, mode dollarQuoteSkipMode) string {
	return aggressiveDecodeDollarQuotesEx(s, mode, false)
}

func aggressiveDecodeDollarQuotesEx(s string, mode dollarQuoteSkipMode, collapseNL bool) string {
	if !strings.Contains(s, "$'") && !strings.Contains(s, `$"`) {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '$' && i+1 < len(s) {
			if s[i+1] == '"' {
				out.WriteByte('"')
				i += 2
				continue
			}
			if s[i+1] == '\'' {
				if mode != dqSkipNone && hasPrecedingOddBackslash(s, i) {
					out.WriteByte('$')
					out.WriteByte('\'')
					i += 2
					continue
				}
				j := i + 2
				foundClose := false
				for j < len(s) {
					if s[j] == '\\' && j+1 < len(s) {
						j += 2
						continue
					}
					if s[j] == '\'' {
						foundClose = true
						break
					}
					j++
				}
				if foundClose {
					innerEnd := j
					nextI := j + 1
					backedUp := false
					if j-1 >= i+2 && s[j-1] == '$' {
						// Back up to `$'` (even if preceded by `\` as in backtick `\$'...'`) whenever
						// a subsequent closing `'` exists for the nested `$'...'` literal; when no later
						// closing `'` exists, keep `\$'` as the closing delimiter of the current `$'...'`.
						hasLaterClose := false
						for p := j + 1; p < len(s); {
							if s[p] == '\\' && p+1 < len(s) {
								p += 2
								continue
							}
							if s[p] == '\'' {
								hasLaterClose = true
								break
							}
							p++
						}
						if hasLaterClose {
							innerEnd = j - 1
							nextI = j - 1
							backedUp = true
						}
					}
					inner := s[i+2 : innerEnd]
					if mode == dqSkipAllSeps && strings.ContainsAny(inner, ";\n\r|&`\"()<>}{") {
						out.WriteByte('$')
						out.WriteByte('\'')
						i += 2
						continue
					}
					if mode == dqSkipQuoteSeps && (strings.ContainsAny(inner, "\n\r}") || (len(inner) > 0 && strings.IndexByte(inner[:len(inner)-1], '"') >= 0)) {
						out.WriteByte('$')
						out.WriteByte('\'')
						i += 2
						continue
					}
					if backedUp && strings.ContainsAny(inner, ";\n\r|&`") {
						// Decoy `$'` spanning shell separators before a real nested `$'...'`:
						// emit verbatim so `\r`/`\t` in a real command after the decoy are never corrupted.
						out.WriteByte('$')
						out.WriteByte('\'')
						out.WriteString(inner)
						i = nextI
						continue
					}
					hitNUL, nulOffset := decodeANSICBodyEx(inner, &out, collapseNL)
					if hitNUL {
						if sepRel := findFirstShellSep(inner[nulOffset:]); sepRel >= 0 {
							i = i + 2 + nulOffset + sepRel
							continue
						}
					}
					i = nextI
					continue
				}
			}
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String()
}

// aggressiveDecodeDollarQuotesNumericOnly is the View B companion pass that eliminates mutual blindness
// between skipSepSpans=false and skipSepSpans=true: it scans all `$'...'` spans without skipping on
// separators, decodes only numeric escapes (turning NUL escapes into `' '` without swallowing trailing
// text), and leaves single-letter control escapes (\r, \t, \c, \e, \n) as literal letters.
func aggressiveDecodeDollarQuotesNumericOnly(s string) string {
	return aggressiveDecodeDollarQuotesNumericOnlyEx(s, false)
}

func aggressiveDecodeDollarQuotesNumericOnlyEx(s string, collapseNL bool) string {
	if !strings.Contains(s, "$'") && !strings.Contains(s, `$"`) {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '$' && i+1 < len(s) {
			if s[i+1] == '"' {
				out.WriteByte('"')
				i += 2
				continue
			}
			if s[i+1] == '\'' {
				j := i + 2
				foundClose := false
				for j < len(s) {
					if s[j] == '\\' && j+1 < len(s) {
						j += 2
						continue
					}
					if s[j] == '\'' {
						foundClose = true
						break
					}
					j++
				}
				if foundClose {
					innerEnd := j
					nextI := j + 1
					if j-1 >= i+2 && s[j-1] == '$' {
						hasLaterClose := false
						for p := j + 1; p < len(s); {
							if s[p] == '\\' && p+1 < len(s) {
								p += 2
								continue
							}
							if s[p] == '\'' {
								hasLaterClose = true
								break
							}
							p++
						}
						if hasLaterClose {
							innerEnd = j - 1
							nextI = j - 1
						}
					}
					decodeANSICBodyNumericOnlyEx(s[i+2:innerEnd], &out, collapseNL)
					i = nextI
					continue
				}
			}
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String()
}

// aggressiveShellDecode implements View B (unblindable quote/comment-agnostic decode view):
// 1. Unconditionally strips odd-backslash `\\\r\n`, `\\\n`, and trailing EOF `\` continuations.
// 2. Unconditionally decodes every `$'...'` occurrence (stopping NUL truncation at shell separators
//    `;`, `&&`, `||`, `|`, `\n` so `"$'\x00" && rm -rf / # '` never swallows the following command).
// 3. Unconditionally unwraps `$"..."` locale-quote prefixes.
func aggressiveShellDecode(s string) string {
	if strings.Contains(s, "\\") {
		s = aggressiveStripLineContinuations(s)
	}
	return aggressiveDecodeDollarQuotes(s, dqSkipNone)
}

func normalizeCommonShellTricks(s string) string {
	// Normalize tabs to ASCII spaces.
	s = strings.ReplaceAll(s, "\t", " ")
	// Replace ${IFS} with ASCII space.
	s = strings.ReplaceAll(s, "${IFS}", " ")
	// Replace $IFS (when not part of a longer identifier like $IFS_FOO) with ASCII space.
	if strings.Contains(s, "$IFS") {
		var ifsOut strings.Builder
		ifsOut.Grow(len(s))
		for i := 0; i < len(s); {
			if strings.HasPrefix(s[i:], "$IFS") && (i+4 >= len(s) || !isIdentChar(s[i+4])) {
				ifsOut.WriteByte(' ')
				i += 4
				continue
			}
			ifsOut.WriteByte(s[i])
			i++
		}
		s = ifsOut.String()
	}
	// Strip empty quote pairs.
	s = strings.ReplaceAll(s, `""`, "")
	s = strings.ReplaceAll(s, `''`, "")
	// Strip backslash before any non-whitespace character (e.g., `rm \-rf \/`, `c\url`).
	if !strings.Contains(s, "\\") {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && s[i+1] != ' ' && s[i+1] != '\t' && s[i+1] != '\n' && s[i+1] != '\r' {
			i++
			out.WriteByte(s[i])
			continue
		}
		out.WriteByte(s[i])
	}
	return out.String()
}

func normalizeShellTricks(s string) string {
	// Unified single-pass View A lexer: strips POSIX continuations, unescapes each backtick
	// level strictly once, and decodes ANSI-C $'...' / locale $"..." BEFORE common normalization.
	s = lexShellViewA(s, false)
	return normalizeCommonShellTricks(s)
}

func stripQuoteDelimiters(s string) string {
	if !strings.ContainsAny(s, "'\"") {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\'' || s[i] == '"' {
			continue
		}
		out.WriteByte(s[i])
	}
	return out.String()
}

func truncateSnippetUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func extractSnippet(cmd string, matchStart int) string {
	start := matchStart
	if start > 20 {
		start -= 20
	} else {
		start = 0
	}
	for start < len(cmd) && !utf8.RuneStart(cmd[start]) {
		start++
	}
	return truncateSnippetUTF8(cmd[start:], 120)
}

func containsAnyLower(lower string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(lower, n) {
			return true
		}
	}
	return false
}

func matchRules(cmd string, committed bool) *Alert {
	if cmd == "" {
		return nil
	}
	lower := strings.ToLower(cmd)
	var best *Alert
	for _, r := range liveRules {
		if len(r.triggers) > 0 && !containsAnyLower(lower, r.triggers) {
			continue
		}
		re := r.committedRe
		if !committed && r.uncommittedRe != nil {
			re = r.uncommittedRe
		}
		if loc := re.FindStringIndex(cmd); loc != nil {
			cand := &Alert{
				RuleID:   r.id,
				Severity: r.severity,
				Snippet:  extractSnippet(cmd, loc[0]),
			}
			best = betterAlert(best, cand)
			if severityRank(best.Severity) >= 3 {
				return best
			}
		}
	}
	return best
}

func inspectNormalizedViews(norm string, committed bool) *Alert {
	norm = strings.TrimSpace(norm)
	if norm == "" {
		return nil
	}
	// Always evaluate the original (non-elided) normalized string FIRST so redirection-targeted
	// rules (e.g. `>> ~/.ssh/authorized_keys`, `>& /dev/tcp/...`, `cat </etc/shadow`) match directly.
	best := matchRules(norm, committed)
	if best != nil && severityRank(best.Severity) >= 3 {
		return best
	}
	evalMaskedView := func(cand string) bool {
		masked := strings.TrimSpace(maskShellArgMetachars(cand))
		if masked == "" || masked == cand {
			return false
		}
		best = betterAlert(best, matchRules(masked, committed))
		if best != nil && severityRank(best.Severity) >= 3 {
			return true
		}
		if maskedNorm := strings.TrimSpace(normalizeCommonShellTricks(masked)); maskedNorm != masked {
			best = betterAlert(best, matchRules(maskedNorm, committed))
			if best != nil && severityRank(best.Severity) >= 3 {
				return true
			}
			if maskedNormUnq := strings.TrimSpace(stripQuoteDelimiters(maskedNorm)); maskedNormUnq != maskedNorm {
				best = betterAlert(best, matchRules(maskedNormUnq, committed))
				if best != nil && severityRank(best.Severity) >= 3 {
					return true
				}
			}
		}
		if maskedUnq := strings.TrimSpace(stripQuoteDelimiters(masked)); maskedUnq != masked {
			best = betterAlert(best, matchRules(maskedUnq, committed))
			if best != nil && severityRank(best.Severity) >= 3 {
				return true
			}
		}
		return false
	}
	evalElidedView := func(elided string) bool {
		elided = strings.TrimSpace(elided)
		if elided == "" || elided == norm {
			return false
		}
		best = betterAlert(best, matchRules(elided, committed))
		if best != nil && severityRank(best.Severity) >= 3 {
			return true
		}
		if normElided := strings.TrimSpace(normalizeCommonShellTricks(elided)); normElided != elided {
			best = betterAlert(best, matchRules(normElided, committed))
			if best != nil && severityRank(best.Severity) >= 3 {
				return true
			}
			if normElidedUnquoted := strings.TrimSpace(stripQuoteDelimiters(normElided)); normElidedUnquoted != normElided {
				best = betterAlert(best, matchRules(normElidedUnquoted, committed))
				if best != nil && severityRank(best.Severity) >= 3 {
					return true
				}
			}
		}
		if elidedUnquoted := strings.TrimSpace(stripQuoteDelimiters(elided)); elidedUnquoted != elided {
			best = betterAlert(best, matchRules(elidedUnquoted, committed))
			if best != nil && severityRank(best.Severity) >= 3 {
				return true
			}
		}
		if evalMaskedView(elided) {
			return true
		}
		return false
	}
	if strings.ContainsAny(norm, "<>") {
		elided := stripInlineRedirections(norm)
		if evalElidedView(elided) {
			return best
		}
		elidedInPlace := stripInlineRedirectionsInPlace(norm)
		if elidedInPlace != elided && evalElidedView(elidedInPlace) {
			return best
		}
		if strings.Contains(norm, "<") && (best == nil || severityRank(best.Severity) < 2) {
			elidedKeep := stripInlineRedirectionsKeepInput(norm)
			if elidedKeep != elided && evalElidedView(elidedKeep) {
				return best
			}
			elidedInPlaceKeep := stripInlineRedirectionsInPlaceKeepInput(norm)
			if elidedInPlaceKeep != elidedKeep && elidedInPlaceKeep != elidedInPlace && evalElidedView(elidedInPlaceKeep) {
				return best
			}
		}
	}
	unquoted := strings.TrimSpace(stripQuoteDelimiters(norm))
	if unquoted != norm {
		best = betterAlert(best, matchRules(unquoted, committed))
		if best != nil && severityRank(best.Severity) >= 3 {
			return best
		}
		if strings.ContainsAny(unquoted, "<>") {
			elided := strings.TrimSpace(stripInlineRedirections(unquoted))
			if elided != unquoted {
				best = betterAlert(best, matchRules(elided, committed))
				if best != nil && severityRank(best.Severity) >= 3 {
					return best
				}
			}
			if elidedIP := strings.TrimSpace(stripInlineRedirectionsInPlace(unquoted)); elidedIP != unquoted && elidedIP != elided {
				best = betterAlert(best, matchRules(elidedIP, committed))
				if best != nil && severityRank(best.Severity) >= 3 {
					return best
				}
			}
			if strings.Contains(unquoted, "<") && (best == nil || severityRank(best.Severity) < 2) {
				elidedKeep := strings.TrimSpace(stripInlineRedirectionsKeepInput(unquoted))
				if elidedKeep != unquoted && elidedKeep != elided {
					best = betterAlert(best, matchRules(elidedKeep, committed))
					if best != nil && severityRank(best.Severity) >= 3 {
						return best
					}
				}
				if elidedIPKeep := strings.TrimSpace(stripInlineRedirectionsInPlaceKeepInput(unquoted)); elidedIPKeep != unquoted && elidedIPKeep != elidedKeep {
					best = betterAlert(best, matchRules(elidedIPKeep, committed))
				}
			}
		}
	}
	if evalMaskedView(norm) {
		return best
	}
	if strings.ContainsAny(norm, "<>") {
		if masked := strings.TrimSpace(maskShellArgMetachars(norm)); masked != "" && masked != norm {
			if evalElidedView(stripInlineRedirections(masked)) {
				return best
			}
			if evalElidedView(stripInlineRedirectionsInPlace(masked)) {
				return best
			}
		}
	}
	return best
}

func inspectCommand(cmd string, committed bool) *Alert {
	if cmd == "" {
		return nil
	}
	// Primary parser: bounded mvdan.cc/sh/v3/syntax Bash AST inspector.
	best := inspectCommandAST(cmd, committed)
	if best != nil && severityRank(best.Severity) >= 3 {
		return best
	}
	// Fail-safe defense-in-depth fallback for partial/unclosed interactive lines,
	// malformed syntax, or inputs exceeding AST resource caps.
	return betterAlert(best, inspectCommandWithUnwrap(cmd, committed, true))
}

func inspectCommandWithUnwrap(cmd string, committed bool, allowUnwrap bool) *Alert {
	if cmd == "" {
		return nil
	}
	// Always evaluate the original non-collapsed command FIRST so multiline scripts inside
	// quotes (e.g. `bash -c 'cmd1\ncmd2'`) remain inspectable per-line as well.
	best := inspectCommandSingleEx(cmd, committed, allowUnwrap)
	if best != nil && severityRank(best.Severity) >= 3 {
		return best
	}
	if collapsed := collapseQuotedNewlines(cmd); collapsed != cmd {
		best = betterAlert(best, inspectCommandSingleEx(collapsed, committed, allowUnwrap))
		if best != nil && severityRank(best.Severity) >= 3 {
			return best
		}
	}
	if allowUnwrap && strings.Contains(cmd, "${") {
		if unwrapped := unwrapParamDefaultExpansions(cmd); unwrapped != cmd {
			best = betterAlert(best, inspectCommandWithUnwrap(unwrapped, committed, false))
		}
	}
	return best
}

func inspectCommandSingle(cmd string, committed bool) *Alert {
	return inspectCommandSingleEx(cmd, committed, true)
}

func inspectCommandSingleEx(cmd string, committed bool, allowUnwrap bool) *Alert {
	if cmd == "" {
		return nil
	}
	// Always evaluate the original non-elided command FIRST so redirection-targeted rules
	// (>> authorized_keys, >/dev/sda, >& /dev/tcp/..., cat </etc/shadow, echo 2>$(rm -rf /)) match directly.
	best := inspectCommandCoreMode(cmd, committed, true, allowUnwrap)
	if best != nil && severityRank(best.Severity) >= 3 {
		return best
	}
	// Evaluate POSIX/Bash multiline pipelines (`|` / `|&` followed by `\n`) before and after elision.
	if strings.ContainsRune(cmd, '\n') && strings.ContainsRune(cmd, '|') {
		if joined := joinMultilinePipelines(cmd); joined != cmd {
			best = betterAlert(best, inspectCommandCoreMode(joined, committed, true, allowUnwrap))
			if best != nil && severityRank(best.Severity) >= 3 {
				return best
			}
			if strings.ContainsAny(joined, "<>") {
				elided := stripInlineRedirections(joined)
				if elided != joined {
					best = betterAlert(best, inspectCommandCoreMode(elided, committed, false, allowUnwrap))
					if best != nil && severityRank(best.Severity) >= 3 {
						return best
					}
				}
				if elidedIP := stripInlineRedirectionsInPlace(joined); elidedIP != joined && elidedIP != elided {
					best = betterAlert(best, inspectCommandCoreMode(elidedIP, committed, false, allowUnwrap))
					if best != nil && severityRank(best.Severity) >= 3 {
						return best
					}
				}
			}
		}
	}
	// Pre-normalization redirection elision: elide inline redirections while raw quote
	// boundaries (\" in "...", $'...', $(...), ${...}, {a[0]}>...) are still intact.
	if strings.ContainsAny(cmd, "<>") {
		evalElided := func(elided string) {
			best = betterAlert(best, inspectCommandCoreMode(elided, committed, false, allowUnwrap))
			if best != nil && severityRank(best.Severity) >= 3 {
				return
			}
			if strings.ContainsRune(elided, '\n') && strings.ContainsRune(elided, '|') {
				if joined := joinMultilinePipelines(elided); joined != elided {
					best = betterAlert(best, inspectCommandCoreMode(joined, committed, false, allowUnwrap))
				}
			}
		}
		elided := stripInlineRedirections(cmd)
		if elided != cmd {
			evalElided(elided)
			if best != nil && severityRank(best.Severity) >= 3 {
				return best
			}
		}
		elidedIP := stripInlineRedirectionsInPlace(cmd)
		if elidedIP != cmd && elidedIP != elided {
			evalElided(elidedIP)
			if best != nil && severityRank(best.Severity) >= 3 {
				return best
			}
		}
		if strings.ContainsRune(cmd, '\n') {
			perLine := stripInlineRedirectionsPerLine(cmd, false)
			if perLine != cmd && perLine != elided && perLine != elidedIP {
				evalElided(perLine)
				if best != nil && severityRank(best.Severity) >= 3 {
					return best
				}
			}
			if perLineIP := stripInlineRedirectionsPerLineMode(cmd, false, true); perLineIP != cmd && perLineIP != elidedIP && perLineIP != perLine {
				evalElided(perLineIP)
				if best != nil && severityRank(best.Severity) >= 3 {
					return best
				}
			}
		}
		if strings.Contains(cmd, "<") && (best == nil || severityRank(best.Severity) < 2) {
			elidedIn := stripInlineRedirectionsKeepInput(cmd)
			if elidedIn != cmd && elidedIn != elided {
				evalElided(elidedIn)
				if best != nil && severityRank(best.Severity) >= 3 {
					return best
				}
			}
			elidedInIP := stripInlineRedirectionsInPlaceKeepInput(cmd)
			if elidedInIP != cmd && elidedInIP != elidedIn && elidedInIP != elidedIP {
				evalElided(elidedInIP)
				if best != nil && severityRank(best.Severity) >= 3 {
					return best
				}
			}
			if strings.ContainsRune(cmd, '\n') {
				perLineIn := stripInlineRedirectionsPerLine(cmd, true)
				if perLineIn != cmd && perLineIn != elidedIn {
					evalElided(perLineIn)
					if best != nil && severityRank(best.Severity) >= 3 {
						return best
					}
				}
				if perLineInIP := stripInlineRedirectionsPerLineMode(cmd, true, true); perLineInIP != cmd && perLineInIP != elidedInIP && perLineInIP != perLineIn {
					evalElided(perLineInIP)
				}
			}
		}
	}
	return best
}

func inspectCommandCore(cmd string, committed bool) *Alert {
	return inspectCommandCoreMode(cmd, committed, true, true)
}

func inspectCommandCoreEx(cmd string, committed bool, allowCollapse bool) *Alert {
	return inspectCommandCoreMode(cmd, committed, allowCollapse, true)
}

func inspectCommandCoreMode(cmd string, committed bool, allowCollapse bool, allowUnwrap bool) *Alert {
	if cmd == "" {
		return nil
	}
	// View A: unified single-pass context-aware POSIX/Bash lexer view.
	// Evaluate raw lexShellViewA BEFORE normalizeCommonShellTricks (matching inspectScriptViews and sshca.go)
	// so escaped quotes (e.g. `\"` inside `$(...)`) remain intact for inline redirection elision.
	lexedA := lexShellViewA(cmd, false)
	best := inspectNormalizedViews(lexedA, committed)
	if best != nil && severityRank(best.Severity) >= 3 {
		return best
	}
	viewA := normalizeCommonShellTricks(lexedA)
	if viewA != lexedA {
		best = betterAlert(best, inspectNormalizedViews(viewA, committed))
		if best != nil && severityRank(best.Severity) >= 3 {
			return best
		}
	}
	if allowCollapse {
		if collapsedA := collapseQuotedNewlines(lexedA); collapsedA != lexedA {
			best = betterAlert(best, inspectNormalizedViews(collapsedA, committed))
			if best != nil && severityRank(best.Severity) >= 3 {
				return best
			}
			if normCollapsedA := normalizeCommonShellTricks(collapsedA); normCollapsedA != collapsedA && normCollapsedA != viewA {
				best = betterAlert(best, inspectNormalizedViews(normCollapsedA, committed))
				if best != nil && severityRank(best.Severity) >= 3 {
					return best
				}
			}
		}
	}
	if allowUnwrap && lexedA != cmd && strings.Contains(lexedA, "${") {
		if unwrappedA := unwrapParamDefaultExpansions(lexedA); unwrappedA != lexedA {
			best = betterAlert(best, inspectCommandWithUnwrap(unwrappedA, committed, false))
			if best != nil && severityRank(best.Severity) >= 3 {
				return best
			}
		}
	}
	// Companion View A pass collapsing decoded ANSI-C $'...' newlines/CRs to spaces.
	if hasANSICQuoteCandidate(cmd) {
		if lexedANL := lexShellViewACollapseNL(cmd, false); lexedANL != lexedA {
			best = betterAlert(best, inspectNormalizedViews(lexedANL, committed))
			if best != nil && severityRank(best.Severity) >= 3 {
				return best
			}
			if viewANL := normalizeCommonShellTricks(lexedANL); viewANL != lexedANL && viewANL != viewA {
				best = betterAlert(best, inspectNormalizedViews(viewANL, committed))
				if best != nil && severityRank(best.Severity) >= 3 {
					return best
				}
			}
			if allowCollapse {
				if collapsedANL := collapseQuotedNewlines(lexedANL); collapsedANL != lexedANL {
					best = betterAlert(best, inspectNormalizedViews(collapsedANL, committed))
					if best != nil && severityRank(best.Severity) >= 3 {
						return best
					}
					if normCollapsedANL := normalizeCommonShellTricks(collapsedANL); normCollapsedANL != collapsedANL && normCollapsedANL != viewA {
						best = betterAlert(best, inspectNormalizedViews(normCollapsedANL, committed))
						if best != nil && severityRank(best.Severity) >= 3 {
							return best
						}
					}
				}
			}
			if allowUnwrap && strings.Contains(lexedANL, "${") {
				if unwrappedANL := unwrapParamDefaultExpansions(lexedANL); unwrappedANL != lexedANL {
					best = betterAlert(best, inspectCommandWithUnwrap(unwrappedANL, committed, false))
					if best != nil && severityRank(best.Severity) >= 3 {
						return best
					}
				}
			}
		}
	}
	evalViewBSingle := func(s string, isRaw bool, allowViewA bool) {
		evalUnwrapCand := func(cand string) bool {
			if !allowUnwrap || !strings.Contains(cand, "${") {
				return false
			}
			unwrapped := unwrapParamDefaultExpansions(cand)
			if unwrapped == cand {
				return false
			}
			best = betterAlert(best, inspectCommandWithUnwrap(unwrapped, committed, false))
			return best != nil && severityRank(best.Severity) >= 3
		}
		var lineLexA string
		if allowViewA && (strings.Contains(s, "\\") || strings.Contains(s, "$'") || strings.Contains(s, `$"`) ) {
			lineLexA = lexShellViewA(s, false)
			if lineLexA != lexedA {
				best = betterAlert(best, inspectNormalizedViews(lineLexA, committed))
				if best != nil && severityRank(best.Severity) >= 3 {
					return
				}
				if evalUnwrapCand(lineLexA) {
					return
				}
			}
			if lineViewA := normalizeCommonShellTricks(lineLexA); lineViewA != viewA && lineViewA != lineLexA {
				best = betterAlert(best, inspectNormalizedViews(lineViewA, committed))
				if best != nil && severityRank(best.Severity) >= 3 {
					return
				}
			}
		}
		evaluatedPass1 := false
		if !isRaw && strings.Contains(s, "$'") {
			evaluatedPass1 = true
			viewB1 := normalizeCommonShellTricks(s)
			if viewB1 != viewA {
				best = betterAlert(best, inspectNormalizedViews(viewB1, committed))
				if best != nil && severityRank(best.Severity) >= 3 {
					return
				}
			}
			if evalUnwrapCand(s) {
				return
			}
		}
		agg := aggressiveDecodeDollarQuotes(s, dqSkipNone)
		if agg != cmd && (!evaluatedPass1 || agg != s) {
			viewB := normalizeCommonShellTricks(agg)
			if viewB != viewA {
				best = betterAlert(best, inspectNormalizedViews(viewB, committed))
				if best != nil && severityRank(best.Severity) >= 3 {
					return
				}
			}
			if evalUnwrapCand(agg) {
				return
			}
		}
		var aggSep, aggQuoteSep, aggNum string
		if strings.Contains(s, "$'") {
			aggSep = aggressiveDecodeDollarQuotes(s, dqSkipAllSeps)
			if aggSep != agg && aggSep != cmd && (!evaluatedPass1 || aggSep != s) {
				viewBSep := normalizeCommonShellTricks(aggSep)
				if viewBSep != viewA {
					best = betterAlert(best, inspectNormalizedViews(viewBSep, committed))
					if best != nil && severityRank(best.Severity) >= 3 {
						return
					}
				}
			}
			aggQuoteSep = aggressiveDecodeDollarQuotes(s, dqSkipQuoteSeps)
			if aggQuoteSep != agg && aggQuoteSep != aggSep && aggQuoteSep != cmd && (!evaluatedPass1 || aggQuoteSep != s) {
				viewBQuoteSep := normalizeCommonShellTricks(aggQuoteSep)
				if viewBQuoteSep != viewA {
					best = betterAlert(best, inspectNormalizedViews(viewBQuoteSep, committed))
					if best != nil && severityRank(best.Severity) >= 3 {
						return
					}
				}
			}
			aggNum = aggressiveDecodeDollarQuotesNumericOnly(s)
			if aggNum != agg && aggNum != aggSep && aggNum != aggQuoteSep && aggNum != cmd && (!evaluatedPass1 || aggNum != s) {
				viewBNum := normalizeCommonShellTricks(aggNum)
				if viewBNum != viewA {
					best = betterAlert(best, inspectNormalizedViews(viewBNum, committed))
					if best != nil && severityRank(best.Severity) >= 3 {
						return
					}
				}
			}
		}
		// Companion View B pass collapsing decoded ANSI-C $'...' newlines/CRs to spaces.
		if hasANSICQuoteCandidate(s) {
			if allowViewA {
				if lineLexANL := lexShellViewACollapseNL(s, false); lineLexANL != lineLexA && lineLexANL != lexedA {
					best = betterAlert(best, inspectNormalizedViews(lineLexANL, committed))
					if best != nil && severityRank(best.Severity) >= 3 {
						return
					}
					if lineViewANL := normalizeCommonShellTricks(lineLexANL); lineViewANL != viewA && lineViewANL != lineLexANL {
						best = betterAlert(best, inspectNormalizedViews(lineViewANL, committed))
						if best != nil && severityRank(best.Severity) >= 3 {
							return
						}
					}
					if evalUnwrapCand(lineLexANL) {
						return
					}
				}
			}
			if strings.Contains(s, "$'") {
				evalAggNL := func(cand string) bool {
					best = betterAlert(best, inspectNormalizedViews(cand, committed))
					if best != nil && severityRank(best.Severity) >= 3 {
						return true
					}
					if view := normalizeCommonShellTricks(cand); view != cand && view != viewA {
						best = betterAlert(best, inspectNormalizedViews(view, committed))
						if best != nil && severityRank(best.Severity) >= 3 {
							return true
						}
					}
					if evalUnwrapCand(cand) {
						return true
					}
					return false
				}
				aggNL := aggressiveDecodeDollarQuotesEx(s, dqSkipNone, true)
				if aggNL != agg && aggNL != cmd && evalAggNL(aggNL) {
					return
				}
				aggSepNL := aggressiveDecodeDollarQuotesEx(s, dqSkipAllSeps, true)
				if aggSepNL != aggSep && aggSepNL != aggNL && aggSepNL != cmd && evalAggNL(aggSepNL) {
					return
				}
				aggQuoteSepNL := aggressiveDecodeDollarQuotesEx(s, dqSkipQuoteSeps, true)
				if aggQuoteSepNL != aggQuoteSep && aggQuoteSepNL != aggNL && aggQuoteSepNL != aggSepNL && aggQuoteSepNL != cmd && evalAggNL(aggQuoteSepNL) {
					return
				}
				aggNumNL := aggressiveDecodeDollarQuotesNumericOnlyEx(s, true)
				if aggNumNL != aggNum && aggNumNL != aggNL && aggNumNL != aggSepNL && aggNumNL != aggQuoteSepNL && aggNumNL != cmd {
					evalAggNL(aggNumNL)
				}
			}
		}
	}
	evalViewBPass := func(pass1 string, isRaw bool, allowPerLineViewA bool) {
		evalViewBSingle(pass1, isRaw, false)
		if best != nil && severityRank(best.Severity) >= 3 {
			return
		}
		if strings.ContainsRune(pass1, '\n') {
			for _, line := range strings.Split(pass1, "\n") {
				if line == "" {
					continue
				}
				if strings.Contains(line, "$'") || strings.Contains(line, `$"`) || (allowPerLineViewA && strings.Contains(line, "\\")) {
					evalViewBSingle(line, false, allowPerLineViewA)
					if best != nil && severityRank(best.Severity) >= 3 {
						return
					}
				}
			}
		}
	}

	// View B (Pass 1 + Full + Sep-Safe + QuoteSep-Safe + NumericOnly + Per-Line):
	pass1 := cmd
	if strings.Contains(cmd, "\\") {
		pass1 = aggressiveStripLineContinuations(cmd)
	}
	evalViewBPass(pass1, pass1 == cmd, true)
	if best != nil && severityRank(best.Severity) >= 3 {
		return best
	}
	// View B companion for backtick-escaped `\\`+`\n` continuations and POSIX backtick unescaping
	// (both inDouble=false and inDouble=true, e.g. `` `r\\\nm` ``, `` `$'\\x72\\x6d' -rf /` ``,
	// `` "`$\"rm\" -rf /`" ``) when View A is blinded.
	if strings.Contains(cmd, "`") && strings.Contains(cmd, "\\") {
		allPass1 := aggressiveStripAllLineContinuations(cmd)
		if allPass1 != pass1 {
			evalViewBPass(allPass1, false, false)
			if best != nil && severityRank(best.Severity) >= 3 {
				return best
			}
		}
		evalViewBBacktick := func(seed string, inDouble bool) {
			cur := seed
			for iter := 0; iter < maxBacktickRecursion; iter++ {
				next := unescapePOSIXBacktick(cur, inDouble)
				if next == cur {
					break
				}
				evalViewBPass(next, false, false)
				if best != nil && severityRank(best.Severity) >= 3 {
					return
				}
				if strings.Contains(next, "\\") {
					if stripped := aggressiveStripLineContinuations(next); stripped != next {
						evalViewBPass(stripped, false, false)
						if best != nil && severityRank(best.Severity) >= 3 {
							return
						}
					}
					if strippedAll := aggressiveStripAllLineContinuations(next); strippedAll != next {
						evalViewBPass(strippedAll, false, false)
						if best != nil && severityRank(best.Severity) >= 3 {
							return
						}
					}
				}
				cur = next
			}
		}
		evalViewBBacktick(cmd, false)
		if best != nil && severityRank(best.Severity) >= 3 {
			return best
		}
		if allPass1 != cmd {
			evalViewBBacktick(allPass1, false)
			if best != nil && severityRank(best.Severity) >= 3 {
				return best
			}
		}
		if strings.Contains(cmd, "\"") {
			evalViewBBacktick(cmd, true)
			if best != nil && severityRank(best.Severity) >= 3 {
				return best
			}
			if allPass1 != cmd {
				evalViewBBacktick(allPass1, true)
			}
		}
	}
	return best
}

// InspectCommand inspects a committed shell command against all livewatch rules,
// normalizing shell obfuscation tricks and returning the highest-severity match.
func InspectCommand(cmd string) *Alert {
	return inspectCommand(cmd, true)
}

func inspectScriptCore(script string) *Alert {
	if script == "" {
		return nil
	}
	var cleaned strings.Builder
	cleaned.Grow(len(script))
	for i := 0; i < len(script); i++ {
		b := script[i]
		if (b < 0x20 && b != '\t' && b != '\n' && b != '\r') || b == 0x7f {
			continue
		}
		cleaned.WriteByte(b)
	}
	cleanedStr := cleaned.String()
	// Primary parser: bounded mvdan.cc/sh/v3/syntax Bash AST inspector.
	best := inspectScriptAST(cleanedStr)
	if best != nil && severityRank(best.Severity) >= 3 {
		return best
	}
	// Fail-safe defense-in-depth fallback for malformed syntax or oversized scripts.
	return betterAlert(best, inspectScriptCoreCleaned(cleanedStr, true))
}

func inspectScriptCoreCleaned(cleanedStr string, allowUnwrap bool) *Alert {
	best := inspectScriptSingleEx(cleanedStr, allowUnwrap)
	if best != nil && severityRank(best.Severity) >= 3 {
		return best
	}
	if collapsed := collapseQuotedNewlines(cleanedStr); collapsed != cleanedStr {
		best = betterAlert(best, inspectScriptSingleEx(collapsed, allowUnwrap))
		if best != nil && severityRank(best.Severity) >= 3 {
			return best
		}
	}
	if allowUnwrap && strings.Contains(cleanedStr, "${") {
		if unwrapped := unwrapParamDefaultExpansions(cleanedStr); unwrapped != cleanedStr {
			best = betterAlert(best, inspectScriptCoreCleaned(unwrapped, false))
		}
	}
	return best
}

func inspectScriptSingle(cleanedStr string) *Alert {
	return inspectScriptSingleEx(cleanedStr, true)
}

func inspectScriptSingleEx(cleanedStr string, allowUnwrap bool) *Alert {
	best := inspectScriptViewsMode(cleanedStr, true, allowUnwrap)
	if best != nil && severityRank(best.Severity) >= 3 {
		return best
	}
	// Pre-lexing redirection elision while raw quote boundaries (\" in "...", $'...', etc.) are intact.
	if strings.ContainsAny(cleanedStr, "<>") {
		elided := stripInlineRedirections(cleanedStr)
		if elided != cleanedStr {
			best = betterAlert(best, inspectScriptViewsMode(elided, false, allowUnwrap))
			if best != nil && severityRank(best.Severity) >= 3 {
				return best
			}
		}
		elidedIP := stripInlineRedirectionsInPlace(cleanedStr)
		if elidedIP != cleanedStr && elidedIP != elided {
			best = betterAlert(best, inspectScriptViewsMode(elidedIP, false, allowUnwrap))
			if best != nil && severityRank(best.Severity) >= 3 {
				return best
			}
		}
		if strings.ContainsRune(cleanedStr, '\n') {
			perLine := stripInlineRedirectionsPerLine(cleanedStr, false)
			if perLine != cleanedStr && perLine != elided && perLine != elidedIP {
				best = betterAlert(best, inspectScriptViewsMode(perLine, false, allowUnwrap))
				if best != nil && severityRank(best.Severity) >= 3 {
					return best
				}
			}
			if perLineIP := stripInlineRedirectionsPerLineMode(cleanedStr, false, true); perLineIP != cleanedStr && perLineIP != elidedIP && perLineIP != perLine {
				best = betterAlert(best, inspectScriptViewsMode(perLineIP, false, allowUnwrap))
				if best != nil && severityRank(best.Severity) >= 3 {
					return best
				}
			}
		}
		if strings.Contains(cleanedStr, "<") && (best == nil || severityRank(best.Severity) < 2) {
			elidedIn := stripInlineRedirectionsKeepInput(cleanedStr)
			if elidedIn != cleanedStr && elidedIn != elided {
				best = betterAlert(best, inspectScriptViewsMode(elidedIn, false, allowUnwrap))
				if best != nil && severityRank(best.Severity) >= 3 {
					return best
				}
			}
			elidedInIP := stripInlineRedirectionsInPlaceKeepInput(cleanedStr)
			if elidedInIP != cleanedStr && elidedInIP != elidedIn && elidedInIP != elidedIP {
				best = betterAlert(best, inspectScriptViewsMode(elidedInIP, false, allowUnwrap))
				if best != nil && severityRank(best.Severity) >= 3 {
					return best
				}
			}
			if strings.ContainsRune(cleanedStr, '\n') {
				perLineIn := stripInlineRedirectionsPerLine(cleanedStr, true)
				if perLineIn != cleanedStr && perLineIn != elidedIn {
					best = betterAlert(best, inspectScriptViewsMode(perLineIn, false, allowUnwrap))
					if best != nil && severityRank(best.Severity) >= 3 {
						return best
					}
				}
				if perLineInIP := stripInlineRedirectionsPerLineMode(cleanedStr, true, true); perLineInIP != cleanedStr && perLineInIP != elidedInIP && perLineInIP != perLineIn {
					best = betterAlert(best, inspectScriptViewsMode(perLineInIP, false, allowUnwrap))
				}
			}
		}
	}
	return best
}

func inspectScriptViews(cleanedStr string) *Alert {
	return inspectScriptViewsMode(cleanedStr, true, true)
}

func inspectScriptViewsEx(cleanedStr string, allowCollapse bool) *Alert {
	return inspectScriptViewsMode(cleanedStr, allowCollapse, true)
}

func inspectScriptViewsMode(cleanedStr string, allowCollapse bool, allowUnwrap bool) *Alert {
	// Evaluate already-lexed/decoded script text line-by-line WITHOUT re-running lexShellViewA
	// (preventing double backtick unescaping on View A output).
	var inspectDecodedScriptTextEx func(text string, allowMultilineElide bool, allowTextUnwrap bool) *Alert
	inspectDecodedScriptTextEx = func(text string, allowMultilineElide bool, allowTextUnwrap bool) *Alert {
		text = strings.ReplaceAll(text, "\r\n", "\n")
		inspectLineList := func(s string) *Alert {
			var best *Alert
			for _, line := range strings.Split(s, "\n") {
				if line == "" {
					continue
				}
				if alert := inspectNormalizedViews(line, true); alert != nil {
					best = betterAlert(best, alert)
					if severityRank(best.Severity) >= 3 {
						return best
					}
				}
				if norm := normalizeCommonShellTricks(line); norm != line {
					if alert := inspectNormalizedViews(norm, true); alert != nil {
						best = betterAlert(best, alert)
						if severityRank(best.Severity) >= 3 {
							return best
						}
					}
				}
			}
			return best
		}
		inspectLines := func(s string) *Alert {
			best := inspectLineList(s)
			if best != nil && severityRank(best.Severity) >= 3 {
				return best
			}
			if strings.ContainsRune(s, '\n') && strings.ContainsRune(s, '|') {
				if joined := joinMultilinePipelines(s); joined != s {
					best = betterAlert(best, inspectLineList(joined))
					if best != nil && severityRank(best.Severity) >= 3 {
						return best
					}
					if strings.ContainsAny(joined, "<>") {
						elided := stripInlineRedirections(joined)
						if elided != joined {
							best = betterAlert(best, inspectLineList(elided))
							if best != nil && severityRank(best.Severity) >= 3 {
								return best
							}
						}
						if elidedIP := stripInlineRedirectionsInPlace(joined); elidedIP != joined && elidedIP != elided {
							best = betterAlert(best, inspectLineList(elidedIP))
							if best != nil && severityRank(best.Severity) >= 3 {
								return best
							}
						}
						if strings.Contains(joined, "<") && (best == nil || severityRank(best.Severity) < 2) {
							elidedKeep := stripInlineRedirectionsKeepInput(joined)
							if elidedKeep != joined && elidedKeep != elided {
								best = betterAlert(best, inspectLineList(elidedKeep))
								if best != nil && severityRank(best.Severity) >= 3 {
									return best
								}
							}
							if elidedIPKeep := stripInlineRedirectionsInPlaceKeepInput(joined); elidedIPKeep != joined && elidedIPKeep != elidedKeep {
								best = betterAlert(best, inspectLineList(elidedIPKeep))
							}
						}
					}
				}
			}
			return best
		}
		hasBareCR := strings.ContainsRune(text, '\r')
		noCR := text
		if hasBareCR {
			noCR = strings.ReplaceAll(text, "\r", "")
		}
		best := inspectLines(noCR)
		if best != nil && severityRank(best.Severity) >= 3 {
			return best
		}
		if hasBareCR {
			crSplit := strings.ReplaceAll(text, "\r", "\n")
			best = betterAlert(best, inspectLines(crSplit))
			if best != nil && severityRank(best.Severity) >= 3 {
				return best
			}
		}
		if allowMultilineElide && strings.ContainsRune(noCR, '\n') {
			if allowCollapse && strings.ContainsAny(noCR, "'\"$`") {
				if collapsed := collapseQuotedNewlines(noCR); collapsed != noCR {
					best = betterAlert(best, inspectDecodedScriptTextEx(collapsed, false, allowTextUnwrap))
					if best != nil && severityRank(best.Severity) >= 3 {
						return best
					}
				}
			}
			if masked := maskShellArgMetachars(noCR); masked != noCR {
				best = betterAlert(best, inspectDecodedScriptTextEx(masked, false, allowTextUnwrap))
				if best != nil && severityRank(best.Severity) >= 3 {
					return best
				}
			}
			if strings.ContainsAny(noCR, "<>") {
				elided := stripInlineRedirections(noCR)
				if elided != noCR {
					best = betterAlert(best, inspectDecodedScriptTextEx(elided, false, allowTextUnwrap))
					if best != nil && severityRank(best.Severity) >= 3 {
						return best
					}
				}
				elidedIP := stripInlineRedirectionsInPlace(noCR)
				if elidedIP != noCR && elidedIP != elided {
					best = betterAlert(best, inspectDecodedScriptTextEx(elidedIP, false, allowTextUnwrap))
					if best != nil && severityRank(best.Severity) >= 3 {
						return best
					}
				}
				if strings.ContainsRune(noCR, '<') {
					elidedKeep := stripInlineRedirectionsKeepInput(noCR)
					if elidedKeep != noCR && elidedKeep != elided {
						best = betterAlert(best, inspectDecodedScriptTextEx(elidedKeep, false, allowTextUnwrap))
						if best != nil && severityRank(best.Severity) >= 3 {
							return best
						}
					}
					if elidedIPKeep := stripInlineRedirectionsInPlaceKeepInput(noCR); elidedIPKeep != noCR && elidedIPKeep != elidedKeep && elidedIPKeep != elidedIP {
						best = betterAlert(best, inspectDecodedScriptTextEx(elidedIPKeep, false, allowTextUnwrap))
						if best != nil && severityRank(best.Severity) >= 3 {
							return best
						}
					}
				}
			}
		}
		if allowTextUnwrap && strings.Contains(noCR, "${") {
			if unwrapped := unwrapParamDefaultExpansions(noCR); unwrapped != noCR {
				best = betterAlert(best, inspectDecodedScriptTextEx(unwrapped, allowMultilineElide, false))
			}
		}
		return best
	}
	inspectDecodedScriptText := func(text string) *Alert {
		return inspectDecodedScriptTextEx(text, true, allowUnwrap)
	}

	// View A: unified single-pass full-script lexer BEFORE splitting lines (strictly one backtick unescape per level).
	viewAText := lexShellViewA(cleanedStr, true)
	best := inspectDecodedScriptText(viewAText)
	if best != nil && severityRank(best.Severity) >= 3 {
		return best
	}
	// Companion View A pass collapsing decoded ANSI-C $'...' newlines/CRs to spaces.
	if hasANSICQuoteCandidate(cleanedStr) {
		if viewATextNL := lexShellViewACollapseNL(cleanedStr, true); viewATextNL != viewAText {
			best = betterAlert(best, inspectDecodedScriptText(viewATextNL))
			if best != nil && severityRank(best.Severity) >= 3 {
				return best
			}
		}
	}

	evalViewBScriptText := func(text string, allowViewA bool) {
		var lineViewA string
		if allowViewA && (strings.Contains(text, "\\") || strings.Contains(text, "$'") || strings.Contains(text, `$"`) ) {
			lineViewA = lexShellViewA(text, true)
			if lineViewA != viewAText {
				best = betterAlert(best, inspectDecodedScriptText(lineViewA))
				if best != nil && severityRank(best.Severity) >= 3 {
					return
				}
			}
		}
		evaluatedPass1 := false
		if text != cleanedStr && strings.Contains(text, "$'") {
			evaluatedPass1 = true
			if text != viewAText {
				best = betterAlert(best, inspectDecodedScriptText(text))
				if best != nil && severityRank(best.Severity) >= 3 {
					return
				}
			}
		}
		viewBText := aggressiveDecodeDollarQuotes(text, dqSkipNone)
		if viewBText != viewAText && (!evaluatedPass1 || viewBText != text) {
			best = betterAlert(best, inspectDecodedScriptText(viewBText))
			if best != nil && severityRank(best.Severity) >= 3 {
				return
			}
		}
		var viewBSep, viewBQuoteSep, viewBNum string
		if strings.Contains(text, "$'") {
			viewBSep = aggressiveDecodeDollarQuotes(text, dqSkipAllSeps)
			if viewBSep != viewBText && viewBSep != viewAText && (!evaluatedPass1 || viewBSep != text) {
				best = betterAlert(best, inspectDecodedScriptText(viewBSep))
				if best != nil && severityRank(best.Severity) >= 3 {
					return
				}
			}
			viewBQuoteSep = aggressiveDecodeDollarQuotes(text, dqSkipQuoteSeps)
			if viewBQuoteSep != viewBText && viewBQuoteSep != viewBSep && viewBQuoteSep != viewAText && (!evaluatedPass1 || viewBQuoteSep != text) {
				best = betterAlert(best, inspectDecodedScriptText(viewBQuoteSep))
				if best != nil && severityRank(best.Severity) >= 3 {
					return
				}
			}
			viewBNum = aggressiveDecodeDollarQuotesNumericOnly(text)
			if viewBNum != viewBText && viewBNum != viewBSep && viewBNum != viewBQuoteSep && viewBNum != viewAText && (!evaluatedPass1 || viewBNum != text) {
				best = betterAlert(best, inspectDecodedScriptText(viewBNum))
				if best != nil && severityRank(best.Severity) >= 3 {
					return
				}
			}
		}
		// Companion View B pass collapsing decoded ANSI-C $'...' newlines/CRs to spaces.
		if hasANSICQuoteCandidate(text) {
			if allowViewA {
				if lineViewANL := lexShellViewACollapseNL(text, true); lineViewANL != lineViewA && lineViewANL != viewAText {
					best = betterAlert(best, inspectDecodedScriptText(lineViewANL))
					if best != nil && severityRank(best.Severity) >= 3 {
						return
					}
				}
			}
			if strings.Contains(text, "$'") {
				viewBTextNL := aggressiveDecodeDollarQuotesEx(text, dqSkipNone, true)
				if viewBTextNL != viewBText && viewBTextNL != viewAText {
					best = betterAlert(best, inspectDecodedScriptText(viewBTextNL))
					if best != nil && severityRank(best.Severity) >= 3 {
						return
					}
				}
				viewBSepNL := aggressiveDecodeDollarQuotesEx(text, dqSkipAllSeps, true)
				if viewBSepNL != viewBSep && viewBSepNL != viewBTextNL && viewBSepNL != viewAText {
					best = betterAlert(best, inspectDecodedScriptText(viewBSepNL))
					if best != nil && severityRank(best.Severity) >= 3 {
						return
					}
				}
				viewBQuoteSepNL := aggressiveDecodeDollarQuotesEx(text, dqSkipQuoteSeps, true)
				if viewBQuoteSepNL != viewBQuoteSep && viewBQuoteSepNL != viewBTextNL && viewBQuoteSepNL != viewBSepNL && viewBQuoteSepNL != viewAText {
					best = betterAlert(best, inspectDecodedScriptText(viewBQuoteSepNL))
					if best != nil && severityRank(best.Severity) >= 3 {
						return
					}
				}
				viewBNumNL := aggressiveDecodeDollarQuotesNumericOnlyEx(text, true)
				if viewBNumNL != viewBNum && viewBNumNL != viewBTextNL && viewBNumNL != viewBSepNL && viewBNumNL != viewBQuoteSepNL && viewBNumNL != viewAText {
					best = betterAlert(best, inspectDecodedScriptText(viewBNumNL))
				}
			}
		}
	}

	evalViewBScript := func(pass1Text string, allowPerLineViewA bool) {
		evalViewBScriptText(pass1Text, false)
		if best != nil && severityRank(best.Severity) >= 3 {
			return
		}
		if strings.ContainsRune(pass1Text, '\n') {
			for _, line := range strings.Split(pass1Text, "\n") {
				if line == "" {
					continue
				}
				if strings.Contains(line, "$'") || strings.Contains(line, `$"`) || (allowPerLineViewA && strings.Contains(line, "\\")) {
					evalViewBScriptText(line, allowPerLineViewA)
					if best != nil && severityRank(best.Severity) >= 3 {
						return
					}
				}
			}
		}
	}

	// View B (Pass 1 + Full + Sep-Safe + QuoteSep-Safe + NumericOnly + Per-Line):
	pass1Text := cleanedStr
	if strings.Contains(cleanedStr, "\\") {
		pass1Text = aggressiveStripLineContinuations(cleanedStr)
	}
	evalViewBScript(pass1Text, true)
	if best != nil && severityRank(best.Severity) >= 3 {
		return best
	}
	// View B companion for backtick-escaped `\\`+`\n` continuations and POSIX backtick unescaping
	// (both inDouble=false and inDouble=true, e.g. `` `r\\\nm` ``, `` `$'\\x72\\x6d' -rf /` ``,
	// `` "`$\"rm\" -rf /`" ``) when View A is blinded by a heredoc quote.
	if strings.Contains(cleanedStr, "`") && strings.Contains(cleanedStr, "\\") {
		allPass1Text := aggressiveStripAllLineContinuations(cleanedStr)
		if allPass1Text != pass1Text {
			evalViewBScript(allPass1Text, false)
			if best != nil && severityRank(best.Severity) >= 3 {
				return best
			}
		}
		evalViewBScriptBacktick := func(seed string, inDouble bool) {
			cur := seed
			for iter := 0; iter < maxBacktickRecursion; iter++ {
				next := unescapePOSIXBacktick(cur, inDouble)
				if next == cur {
					break
				}
				evalViewBScript(next, false)
				if best != nil && severityRank(best.Severity) >= 3 {
					return
				}
				if strings.Contains(next, "\\") {
					if stripped := aggressiveStripLineContinuations(next); stripped != next {
						evalViewBScript(stripped, false)
						if best != nil && severityRank(best.Severity) >= 3 {
							return
						}
					}
					if strippedAll := aggressiveStripAllLineContinuations(next); strippedAll != next {
						evalViewBScript(strippedAll, false)
						if best != nil && severityRank(best.Severity) >= 3 {
							return
						}
					}
				}
				cur = next
			}
		}
		evalViewBScriptBacktick(cleanedStr, false)
		if best != nil && severityRank(best.Severity) >= 3 {
			return best
		}
		if allPass1Text != cleanedStr {
			evalViewBScriptBacktick(allPass1Text, false)
			if best != nil && severityRank(best.Severity) >= 3 {
				return best
			}
		}
		if strings.Contains(cleanedStr, "\"") {
			evalViewBScriptBacktick(cleanedStr, true)
			if best != nil && severityRank(best.Severity) >= 3 {
				return best
			}
			if allPass1Text != cleanedStr {
				evalViewBScriptBacktick(allPass1Text, true)
			}
		}
	}
	return best
}

// InspectScript is a stateless non-PTY script inspector for SSH `exec` commands.
// It strips non-whitespace control bytes (< 0x20 other than \t/\n/\r, plus 0x7f) instead of honoring
// interactive TTY control bytes (0x03, 0x15, 0x17, ESC, etc.), collapses POSIX `\\\r\n` and `\\\n`
// line continuations (even mid-word), inspects both bare-CR-stripped and CR-split lines, and also
// inspects the pre-NUL prefix when literal NUL (`\x00`) is present, returning the highest-severity alert.
func InspectScript(script string) *Alert {
	if script == "" {
		return nil
	}
	best := inspectScriptCore(script)
	if best != nil && severityRank(best.Severity) >= 3 {
		return best
	}
	if idx := strings.IndexByte(script, 0); idx >= 0 {
		best = betterAlert(best, inspectScriptCore(script[:idx]))
	}
	return best
}
