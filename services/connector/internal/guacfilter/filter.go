package guacfilter

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	MaxInstructionBytes            = 64 * 1024
	MaxClientInstructionTotalBytes = 256 * 1024
	MaxServerInstructionBytes      = 4 * 1024 * 1024 // Supports large RDP PNG/WebP tile blobs while failing closed on malformed frames
	MaxServerInstructionTotalBytes = 8 * 1024 * 1024
	MaxInstructionElements         = 64
	MaxAllowedServerStreams        = 512
	MaxPasteBytes                  = 32 * 1024
	MaxKeysym                      = 0x10FFFFFF
	MaxStreamIndex                 = 0x7FFFFFFF
	MinWidth                       = 320
	MaxWidth                       = 3840
	MinHeight                      = 240
	MaxHeight                      = 2160
	MinDPI                         = 72
	MaxDPI                         = 300
)

// ParsedEvent carries a sanitized instruction ready to forward to guacd plus optional livewatch telemetry.
type ParsedEvent struct {
	Raw         []byte
	Opcode      string
	Keysym      int
	KeyPressed  bool
	HasKeyEvent bool
	PasteBytes  []byte
	PasteDelta  []byte
}

// StreamFilter is a stateful browser -> guacd Guacamole protocol firewall.
// It reassembles split or batched instructions, enforces a strict opcode allowlist, bounds `size`
// instructions (preventing guacd OOM), enforces fail-closed `key` parsing, isolates at most one active
// client clipboard stream with a strict 32KB paste cap, and extracts every keystroke and paste chunk
// for livewatch inspection.
type StreamFilter struct {
	AllowPaste       bool
	buf              bytes.Buffer
	pasteBuf         bytes.Buffer
	activeClipStream string
	hasActiveClip    bool
}

func (f *StreamFilter) clearActiveClipboard() {
	f.hasActiveClip = false
	f.activeClipStream = ""
	f.pasteBuf.Reset()
}

// Reset clears partial instruction and active stream state across Wi-Fi reconnects.
func (f *StreamFilter) Reset() {
	f.buf.Reset()
	f.clearActiveClipboard()
}

// ClampDisplay bounds initial width, height, and DPI safely before guacd handshake.
func ClampDisplay(w, h, dpi int) (int, int, int) {
	if w <= 0 {
		w = 1280
	}
	if w < MinWidth {
		w = MinWidth
	} else if w > MaxWidth {
		w = MaxWidth
	}
	if h <= 0 {
		h = 720
	}
	if h < MinHeight {
		h = MinHeight
	} else if h > MaxHeight {
		h = MaxHeight
	}
	if dpi <= 0 {
		dpi = 96
	}
	if dpi < MinDPI {
		dpi = MinDPI
	} else if dpi > MaxDPI {
		dpi = MaxDPI
	}
	return w, h, dpi
}

// parseCanonicalUint parses a strict canonical non-negative ASCII base-10 integer in [0, max].
// Leading zeros (except "0"), signs (+/-), whitespace, and non-ASCII digits are rejected.
func parseCanonicalUint(s string, max int) (int, bool) {
	if len(s) == 0 {
		return 0, false
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		d := int(c - '0')
		if n > (max-d)/10 {
			return 0, false
		}
		n = n*10 + d
	}
	return n, true
}

func encodeGuacElement(b *bytes.Buffer, s string) {
	b.WriteString(strconv.Itoa(utf8.RuneCountInString(s)))
	b.WriteByte('.')
	b.WriteString(s)
}

func encodeAck(streamID, message, status string) []byte {
	var b bytes.Buffer
	encodeGuacElement(&b, "ack")
	b.WriteByte(',')
	encodeGuacElement(&b, streamID)
	b.WriteByte(',')
	encodeGuacElement(&b, message)
	b.WriteByte(',')
	encodeGuacElement(&b, status)
	b.WriteByte(';')
	return b.Bytes()
}

func encodeEnd(streamID string) []byte {
	var b bytes.Buffer
	encodeGuacElement(&b, "end")
	b.WriteByte(',')
	encodeGuacElement(&b, streamID)
	b.WriteByte(';')
	return b.Bytes()
}

// Feed ingests raw bytes from the browser WebSocket frame and returns all allowed, complete
// Guacamole instructions (dropping forbidden opcodes such as file, pipe, argv, audio, video, filesystem).
func (f *StreamFilter) Feed(chunk []byte) ([]ParsedEvent, error) {
	if f.buf.Len()+len(chunk) > MaxClientInstructionTotalBytes*2 {
		f.Reset()
		return nil, errors.New("guacamole instruction buffer limit exceeded")
	}
	f.buf.Write(chunk)

	var out []ParsedEvent
	for {
		data := f.buf.Bytes()
		if len(data) == 0 {
			break
		}
		elems, consumed, complete, err := parseOneInstructionWithLimits(data, MaxInstructionBytes, MaxClientInstructionTotalBytes)
		if err != nil {
			f.Reset()
			return out, err
		}
		if !complete {
			if len(data) > MaxClientInstructionTotalBytes {
				f.Reset()
				return out, errors.New("incomplete guacamole instruction exceeds client byte limit")
			}
			break
		}
		raw := append([]byte(nil), data[:consumed]...)
		f.buf.Next(consumed)
		if len(elems) == 0 {
			continue
		}
		op := elems[0]
		switch op {
		case "key":
			// Fail closed on malformed key instructions so uninspected keystrokes NEVER reach guacd.
			if len(elems) != 3 || (elems[2] != "0" && elems[2] != "1") {
				continue
			}
			ks, ok := parseCanonicalUint(elems[1], MaxKeysym)
			if !ok {
				continue
			}
			out = append(out, ParsedEvent{
				Raw:         raw,
				Opcode:      op,
				Keysym:      ks,
				KeyPressed:  elems[2] == "1",
				HasKeyEvent: true,
			})
		case "mouse", "sync", "nop", "ack", "disconnect":
			out = append(out, ParsedEvent{Raw: raw, Opcode: op})
		case "size":
			if len(elems) == 3 {
				w, okW := parseCanonicalUint(elems[1], MaxWidth)
				h, okH := parseCanonicalUint(elems[2], MaxHeight)
				if okW && okH && w >= MinWidth && h >= MinHeight {
					out = append(out, ParsedEvent{Raw: raw, Opcode: op})
				}
			}
		case "clipboard":
			if !f.AllowPaste || len(elems) != 3 {
				continue
			}
			if _, ok := parseCanonicalUint(elems[1], MaxStreamIndex); !ok {
				continue
			}
			if !strings.HasPrefix(strings.ToLower(elems[2]), "text/plain") {
				continue
			}
			// Enforce at most 1 active client clipboard stream at a time so concurrent or duplicate
			// clipboard opens can NEVER reset pasteBuf or interleave livewatch state.
			if f.hasActiveClip {
				continue
			}
			f.hasActiveClip = true
			f.activeClipStream = elems[1]
			f.pasteBuf.Reset()
			out = append(out, ParsedEvent{Raw: raw, Opcode: op})
		case "blob":
			if !f.AllowPaste || !f.hasActiveClip || len(elems) != 3 || elems[1] != f.activeClipStream {
				continue
			}
			decoded, decErr := base64.StdEncoding.DecodeString(elems[2])
			if decErr != nil {
				// Emit synthetic end so guacd never leaks the open stream slot, clear state, and fail closed.
				streamID := f.activeClipStream
				f.clearActiveClipboard()
				out = append(out, ParsedEvent{Raw: encodeEnd(streamID), Opcode: "end"})
				return out, errors.New("invalid base64 in client clipboard blob")
			}
			if f.pasteBuf.Len()+len(decoded) > MaxPasteBytes {
				// Hard-drop paste chunk exceeding 32KB and emit synthetic `end` so guacd closes the stream cleanly.
				streamID := f.activeClipStream
				f.clearActiveClipboard()
				out = append(out, ParsedEvent{Raw: encodeEnd(streamID), Opcode: "end"})
				continue
			}
			if len(decoded) > 0 {
				f.pasteBuf.Write(decoded)
			}
			ev := ParsedEvent{
				Raw:        raw,
				Opcode:     op,
				PasteBytes: append([]byte(nil), f.pasteBuf.Bytes()...),
				PasteDelta: append([]byte(nil), decoded...),
			}
			out = append(out, ev)
		case "end":
			if f.AllowPaste && f.hasActiveClip && len(elems) == 2 && elems[1] == f.activeClipStream {
				f.clearActiveClipboard()
				out = append(out, ParsedEvent{Raw: raw, Opcode: op})
			}
		default:
			// Drop forbidden client opcodes: file, pipe, argv, audio, video, filesystem, nest, etc.
		}
	}
	return out, nil
}

// ServerStreamFilter statefully enforces guacd -> browser DLP using a strict opcode allowlist
// and a fail-closed allowlist of permitted server-initiated stream indices (`img`, `audio`, `video`,
// and `clipboard` only when `AllowCopyOut` is enabled). All other opcodes (including `nest`, `file`,
// `pipe`, `filesystem`, `argv`, and unknown opcodes) and any `blob`/`end` referencing an unapproved
// stream index are dropped.
type ServerStreamFilter struct {
	AllowCopyOut   bool
	allowedStreams map[string]bool
}

var allowedServerDisplayOpcodes = map[string]bool{
	"sync":       true,
	"nop":        true,
	"size":       true,
	"png":        true,
	"rect":       true,
	"cfill":      true,
	"copy":       true,
	"transfer":   true,
	"move":       true,
	"cursor":     true,
	"dispose":    true,
	"distort":    true,
	"arc":        true,
	"curve":      true,
	"line":       true,
	"lcap":       true,
	"ljoin":      true,
	"lfill":      true,
	"lstroke":    true,
	"cstroke":    true,
	"start":      true,
	"pop":        true,
	"push":       true,
	"reset":      true,
	"set":        true,
	"shade":      true,
	"clip":       true,
	"close":      true,
	"identity":   true,
	"transform":  true,
	"name":       true,
	"ack":        true,
	"disconnect": true,
	"error":      true,
	"mouse":      true,
	"key":        true,
}

func (sf *ServerStreamFilter) registerAllowedStream(streamID string) (bool, []byte) {
	if sf.allowedStreams == nil {
		sf.allowedStreams = make(map[string]bool)
	}
	if !sf.allowedStreams[streamID] && len(sf.allowedStreams) >= MaxAllowedServerStreams {
		// Fail closed without clearing existing state so stream flooding can never unlock blocked streams.
		return false, encodeAck(streamID, "Unsupported", "519")
	}
	sf.allowedStreams[streamID] = true
	return true, nil
}

// AllowWithAck returns (true, nil) ONLY if the guacd -> browser instruction is well-formed and permitted
// by the strict allowlist and DLP policy. When a forbidden server stream-opening instruction
// (`clipboard` when `!AllowCopyOut`, `file`, `pipe`, `argv`) with a valid canonical stream
// index is blocked, it evicts any stale allowed stream with that index and returns (false, rejectAck)
// containing a Guacamole `ack` status 519 (`Unsupported`) so the caller can immediately abort the stream
// cleanly on guacd. Object-creation instructions such as `filesystem` and `body` return (false, nil).
func (sf *ServerStreamFilter) AllowWithAck(raw []byte) (allowed bool, rejectAck []byte) {
	elems, consumed, complete, err := parseOneInstructionWithLimits(raw, MaxServerInstructionBytes, MaxServerInstructionTotalBytes)
	// Fail CLOSED on malformed, oversized, incomplete, or trailing-garbage instructions!
	if err != nil || !complete || consumed != len(raw) || len(elems) == 0 {
		return false, nil
	}
	op := elems[0]
	if allowedServerDisplayOpcodes[op] {
		return true, nil
	}
	switch op {
	case "img", "audio", "video":
		if len(elems) < 2 {
			return false, nil
		}
		if _, ok := parseCanonicalUint(elems[1], MaxStreamIndex); !ok {
			return false, nil
		}
		return sf.registerAllowedStream(elems[1])
	case "clipboard":
		if len(elems) < 2 {
			return false, nil
		}
		if _, ok := parseCanonicalUint(elems[1], MaxStreamIndex); !ok {
			return false, nil
		}
		if !sf.AllowCopyOut {
			delete(sf.allowedStreams, elems[1])
			return false, encodeAck(elems[1], "Unsupported", "519")
		}
		return sf.registerAllowedStream(elems[1])
	case "file", "pipe", "argv":
		if len(elems) >= 2 {
			if _, ok := parseCanonicalUint(elems[1], MaxStreamIndex); ok {
				delete(sf.allowedStreams, elems[1])
				return false, encodeAck(elems[1], "Unsupported", "519")
			}
		}
		return false, nil
	case "filesystem":
		// Object-creation instruction (not a stream): reject fail-closed without emitting a bogus stream ack.
		return false, nil
	case "blob":
		if len(elems) != 3 {
			return false, nil
		}
		if _, ok := parseCanonicalUint(elems[1], MaxStreamIndex); !ok {
			return false, nil
		}
		if sf.allowedStreams[elems[1]] {
			return true, nil
		}
		return false, nil
	case "end":
		if len(elems) != 2 {
			return false, nil
		}
		if _, ok := parseCanonicalUint(elems[1], MaxStreamIndex); !ok {
			return false, nil
		}
		if sf.allowedStreams[elems[1]] {
			delete(sf.allowedStreams, elems[1])
			return true, nil
		}
		return false, nil
	default:
		// Explicitly reject `nest` and every unknown opcode fail-closed!
		return false, nil
	}
}

// Allow returns true ONLY if the guacd -> browser instruction is well-formed and permitted by DLP policy.
func (sf *ServerStreamFilter) Allow(raw []byte) bool {
	allowed, _ := sf.AllowWithAck(raw)
	return allowed
}

// AllowServerInstruction filters a single guacd -> browser instruction (fail-closed).
func AllowServerInstruction(instr []byte) bool {
	return AllowServerInstructionWithPolicy(instr, false)
}

// AllowServerInstructionWithPolicy filters a single guacd -> browser instruction (fail-closed).
func AllowServerInstructionWithPolicy(instr []byte, allowCopyOut bool) bool {
	sf := ServerStreamFilter{AllowCopyOut: allowCopyOut}
	return sf.Allow(instr)
}

func parseOneInstruction(data []byte) (elems []string, consumed int, complete bool, err error) {
	return parseOneInstructionWithLimits(data, MaxInstructionBytes, MaxClientInstructionTotalBytes)
}

func parseOneInstructionWithLimit(data []byte, maxElemBytes int) (elems []string, consumed int, complete bool, err error) {
	maxTotal := MaxClientInstructionTotalBytes
	if maxElemBytes > maxTotal {
		maxTotal = MaxServerInstructionTotalBytes
	}
	return parseOneInstructionWithLimits(data, maxElemBytes, maxTotal)
}

func parseOneInstructionWithLimits(data []byte, maxElemRunes int, maxInstrBytes int) (elems []string, consumed int, complete bool, err error) {
	pos := 0
	for {
		if len(elems) >= MaxInstructionElements {
			return nil, 0, false, errors.New("guacamole instruction exceeds maximum element count")
		}
		dot := bytes.IndexByte(data[pos:], '.')
		if dot < 0 {
			if len(data) > maxInstrBytes {
				return nil, 0, false, errors.New("guacamole instruction exceeds maximum byte limit")
			}
			return nil, 0, false, nil
		}
		if pos+dot+1 > maxInstrBytes {
			return nil, 0, false, errors.New("guacamole instruction exceeds maximum byte limit")
		}
		lenStr := string(data[pos : pos+dot])
		runeLen, ok := parseCanonicalUint(lenStr, maxElemRunes)
		if !ok {
			return nil, 0, false, errors.New("invalid guacamole element length")
		}
		pos += dot + 1
		// Advance runeLen Unicode code points (Guacamole protocol counts code points, not UTF-8 bytes)
		// while validating strict UTF-8 continuation bytes, surrogates, and overlong encodings.
		startVal := pos
		count := 0
		for count < runeLen {
			if pos >= len(data) {
				if len(data) > maxInstrBytes {
					return nil, 0, false, errors.New("guacamole instruction exceeds maximum byte limit")
				}
				return nil, 0, false, nil
			}
			if !utf8.FullRune(data[pos:]) {
				if len(data) > maxInstrBytes {
					return nil, 0, false, errors.New("guacamole instruction exceeds maximum byte limit")
				}
				return nil, 0, false, nil
			}
			r, step := utf8.DecodeRune(data[pos:])
			if r == utf8.RuneError && step == 1 {
				return nil, 0, false, errors.New("invalid UTF-8 in guacamole instruction")
			}
			pos += step
			if pos > maxInstrBytes {
				return nil, 0, false, errors.New("guacamole instruction exceeds maximum byte limit")
			}
			count++
		}
		elems = append(elems, string(data[startVal:pos]))
		if pos >= len(data) {
			if len(data) > maxInstrBytes {
				return nil, 0, false, errors.New("guacamole instruction exceeds maximum byte limit")
			}
			return nil, 0, false, nil
		}
		sep := data[pos]
		pos++
		if pos > maxInstrBytes {
			return nil, 0, false, errors.New("guacamole instruction exceeds maximum byte limit")
		}
		if sep == ';' {
			return elems, pos, true, nil
		}
		if sep != ',' {
			return nil, 0, false, errors.New("invalid guacamole separator: " + strings.TrimSpace(string(sep)))
		}
	}
}
