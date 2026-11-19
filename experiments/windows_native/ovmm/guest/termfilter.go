// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

package guest

import (
	"bytes"
	"fmt"
	"sort"
	"strconv"
)

// TermFilter is sandbox-helper's term_filter.rs, line for line: what an
// interactive harness's output may do to the developer's terminal. Output
// passes an allow-list (text, and what a TUI draws with); every other
// sequence is dropped whole and counted, and nothing a terminal answers gets
// through. The states are the VT500-series parser's, so a sequence split
// across reads is judged as one, and after each byte emitted the host
// terminal is back in its ground state. termfilter_test.go holds it to the
// Rust filter's tests and to its output on the same noise.
type TermFilter struct {
	state     filterState
	str       strKind
	seq       []byte
	utf8      []byte
	utf8Len   int
	stringLen int
	modes     map[uint16]bool
	dropped   map[string]uint64
}

const (
	tfESC = 0x1b
	tfCAN = 0x18
	tfSUB = 0x1a
	tfBEL = 0x07
	// The longest control sequence passed on; a longer one is dropped.
	maxSequence = 128
	// The largest number a passed sequence may carry.
	maxParameter = 9999
	maxEscape    = 16
	// After this many bytes of an unterminated control string, what
	// follows is read as text again.
	maxString = 1 << 20
)

// decModes are the DEC private modes a TUI may set and reset.
var decModes = map[uint16]bool{1: true, 6: true, 7: true, 12: true, 25: true, 47: true, 1000: true, 1002: true, 1003: true,
	1004: true, 1006: true, 1007: true, 1047: true, 1048: true, 1049: true, 2004: true, 2026: true}

// notReplayed: 1048 saves the cursor once, and 2026 lasts one frame.
var notReplayed = map[uint16]bool{1048: true, 2026: true}

type filterState int

const (
	stGround filterState = iota
	stEscape
	stCsi
	stCsiIgnore
	stString
)

type strKind int

const (
	strOsc strKind = iota
	strOther
)

type verdict int

const (
	vPass verdict = iota
	vQuery
	vDrop
)

// Feed appends to out what of input may reach the developer's terminal.
func (f *TermFilter) Feed(input []byte, out *[]byte) {
	for _, b := range input {
		f.byte(b, out)
	}
}

// Replay is the modes the harness left set or reset, as sequences that do it
// again, for a client that attaches after the harness drew its screen.
func (f *TermFilter) Replay() []byte {
	modes := make([]int, 0, len(f.modes))
	for m := range f.modes {
		modes = append(modes, int(m))
	}
	sort.Ints(modes)
	var out []byte
	for _, m := range modes {
		if notReplayed[uint16(m)] {
			continue
		}
		c := byte('l')
		if f.modes[uint16(m)] {
			c = 'h'
		}
		out = append(out, fmt.Sprintf("\x1b[?%d%c", m, c)...)
	}
	return out
}

// Dropped is what was dropped, counted by kind.
func (f *TermFilter) Dropped() map[string]uint64 {
	out := make(map[string]uint64, len(f.dropped))
	for k, v := range f.dropped {
		out[k] = v
	}
	return out
}

func (f *TermFilter) count(kind string) {
	if f.dropped == nil {
		f.dropped = map[string]uint64{}
	}
	f.dropped[kind]++
}

func (f *TermFilter) byte(b byte, out *[]byte) {
	if f.state == stGround && len(f.utf8) > 0 {
		if f.continues(b) {
			f.utf8 = append(f.utf8, b)
			if len(f.utf8) == f.utf8Len {
				f.finishChar(out)
			}
			return
		}
		f.count("invalid_utf8")
		f.utf8 = f.utf8[:0]
	}
	switch f.state {
	case stGround:
		f.ground(b, out)
	case stEscape:
		f.escape(b, out)
	case stCsi:
		f.csi(b, out)
	case stCsiIgnore:
		f.csiIgnore(b, out)
	case stString:
		f.string(b)
	}
}

// control: the few C0 controls a TUI draws with pass, wherever they come.
func (f *TermFilter) control(b byte, out *[]byte) {
	switch b {
	case tfBEL, 0x08, 0x09, 0x0a, 0x0d:
		*out = append(*out, b)
	default:
		f.count("c0")
	}
}

func (f *TermFilter) ground(b byte, out *[]byte) {
	switch {
	case b >= 0x20 && b <= 0x7e:
		*out = append(*out, b)
	case b == tfESC:
		f.beginEscape()
	case b == 0x7f:
	case b <= 0x1f:
		f.control(b, out)
	case b >= 0xc2 && b <= 0xdf:
		f.beginChar(b, 2)
	case b >= 0xe0 && b <= 0xef:
		f.beginChar(b, 3)
	case b >= 0xf0 && b <= 0xf4:
		f.beginChar(b, 4)
	case b >= 0x80 && b <= 0x9f:
		f.count("c1")
	default:
		f.count("invalid_utf8")
	}
}

func (f *TermFilter) beginChar(b byte, n int) {
	f.utf8 = append(f.utf8[:0], b)
	f.utf8Len = n
}

// continues: whether b continues the character, refusing overlong forms and
// surrogates.
func (f *TermFilter) continues(b byte) bool {
	lo, hi := byte(0x80), byte(0xbf)
	if len(f.utf8) == 1 {
		switch f.utf8[0] {
		case 0xe0:
			lo, hi = 0xa0, 0xbf
		case 0xed:
			lo, hi = 0x80, 0x9f
		case 0xf0:
			lo, hi = 0x90, 0xbf
		case 0xf4:
			lo, hi = 0x80, 0x8f
		}
	}
	return b >= lo && b <= hi
}

// finishChar: U+0080 to U+009F are C1 controls, which a terminal may obey
// even when they arrive as UTF-8 (U+009B is CSI).
func (f *TermFilter) finishChar(out *[]byte) {
	if f.utf8[0] == 0xc2 && f.utf8[1] <= 0x9f {
		f.count("c1")
	} else {
		*out = append(*out, f.utf8...)
	}
	f.utf8 = f.utf8[:0]
}

func (f *TermFilter) beginEscape() {
	f.seq = append(f.seq[:0], tfESC)
	f.state = stEscape
}

func (f *TermFilter) backToGround() {
	f.seq = f.seq[:0]
	f.state = stGround
}

func (f *TermFilter) escape(b byte, out *[]byte) {
	first := len(f.seq) == 1
	switch {
	case b == tfESC:
		f.count("esc")
		f.beginEscape()
	case b == tfCAN || b == tfSUB:
		f.backToGround()
	case b <= 0x1f:
		f.control(b, out)
	case b == 0x7f:
	case b >= 0x20 && b <= 0x2f:
		if len(f.seq) < maxEscape {
			f.seq = append(f.seq, b)
		}
	case b == '[' && first:
		f.seq = append(f.seq, b)
		f.state = stCsi
	case b == ']' && first:
		f.beginString(strOsc, "osc")
	case b == 'P' && first:
		f.beginString(strOther, "dcs")
	case (b == 'X' || b == '^' || b == '_') && first:
		f.beginString(strOther, "apc_pm_sos")
	case b >= 0x30 && b <= 0x7e:
		f.seq = append(f.seq, b)
		if escapeAllowed(f.seq) {
			*out = append(*out, f.seq...)
		} else if !bytes.Equal(f.seq, []byte{tfESC, '\\'}) {
			// ESC \ alone is a control string's end, already dropped.
			f.count("esc")
		}
		f.backToGround()
	default:
		f.count("esc")
		f.backToGround()
		f.ground(b, out)
	}
}

func (f *TermFilter) beginString(kind strKind, name string) {
	f.count(name)
	f.seq = f.seq[:0]
	f.stringLen = 0
	f.state, f.str = stString, kind
}

// string drops everything up to the string's end. ESC ends it, as it does in
// a terminal, and ESC \ is then its terminator; an OSC also ends at BEL.
func (f *TermFilter) string(b byte) {
	switch {
	case b == tfESC:
		f.beginEscape()
	case b == tfCAN || b == tfSUB || (b == tfBEL && f.str == strOsc):
		f.backToGround()
	default:
		f.stringLen++
		if f.stringLen >= maxString {
			f.count("unterminated")
			f.backToGround()
		}
	}
}

func (f *TermFilter) csi(b byte, out *[]byte) {
	switch {
	case b == tfESC:
		f.count("csi")
		f.beginEscape()
	case b == tfCAN || b == tfSUB:
		f.backToGround()
	case b <= 0x1f:
		f.control(b, out)
	case b == 0x7f:
	case b >= 0x30 && b <= 0x3f:
		// A private marker comes first, and parameters before intermediates.
		marker := b == '<' || b == '=' || b == '>' || b == '?'
		afterIntermediate := false
		for _, c := range f.seq[2:] {
			if c >= 0x20 && c <= 0x2f {
				afterIntermediate = true
			}
		}
		if (marker && len(f.seq) > 2) || afterIntermediate {
			f.state = stCsiIgnore
		} else {
			f.pushCsi(b)
		}
	case b >= 0x20 && b <= 0x2f:
		f.pushCsi(b)
	case b >= 0x40 && b <= 0x7e:
		f.seq = append(f.seq, b)
		switch csiVerdict(f.seq[2:]) {
		case vPass:
			*out = append(*out, f.seq...)
			f.trackModes()
		case vQuery:
			f.count("csi_query")
		case vDrop:
			f.count("csi")
		}
		f.backToGround()
	default:
		f.count("csi")
		f.backToGround()
		f.ground(b, out)
	}
}

func (f *TermFilter) pushCsi(b byte) {
	if len(f.seq) >= maxSequence {
		f.state = stCsiIgnore
	} else {
		f.seq = append(f.seq, b)
	}
}

func (f *TermFilter) csiIgnore(b byte, out *[]byte) {
	switch {
	case b == tfESC:
		f.count("csi")
		f.beginEscape()
	case b == tfCAN || b == tfSUB || (b >= 0x40 && b <= 0x7e):
		f.count("csi")
		f.backToGround()
	case b <= 0x1f:
		f.control(b, out)
	case b >= 0x80:
		f.count("csi")
		f.backToGround()
		f.ground(b, out)
	}
}

// trackModes, after a passed CSI ? Pm h or l: what to set again on attach.
func (f *TermFilter) trackModes() {
	body := f.seq[2:]
	if len(body) < 2 || body[0] != '?' {
		return
	}
	last := body[len(body)-1]
	if last != 'h' && last != 'l' {
		return
	}
	if modes, ok := numbers(body[1 : len(body)-1]); ok {
		if f.modes == nil {
			f.modes = map[uint16]bool{}
		}
		for _, m := range modes {
			f.modes[m] = last == 'h'
		}
	}
}

func escapeAllowed(seq []byte) bool {
	switch len(seq) {
	case 2:
		// DECSC, DECRC, the keypad modes, RI, IND, NEL, HTS.
		switch seq[1] {
		case '7', '8', '=', '>', 'M', 'D', 'E', 'H':
			return true
		}
	case 3:
		// G0 and G1 as ASCII or DEC line drawing.
		return (seq[1] == '(' || seq[1] == ')') && (seq[2] == 'B' || seq[2] == '0')
	}
	return false
}

// numbers parses ;-separated decimal parameters, an empty one as 0; false for
// sub-parameters (:) or a value past uint16.
func numbers(params []byte) ([]uint16, bool) {
	if len(params) == 0 {
		return nil, true
	}
	var out []uint16
	for _, field := range bytes.Split(params, []byte{';'}) {
		for _, c := range field {
			if c < '0' || c > '9' {
				return nil, false
			}
		}
		if len(field) == 0 {
			out = append(out, 0)
			continue
		}
		n, err := strconv.ParseUint(string(field), 10, 16)
		if err != nil {
			return nil, false
		}
		out = append(out, uint16(n))
	}
	return out, true
}

// numberTooLarge: whether a run of digits in params is a number past
// maxParameter.
func numberTooLarge(params []byte) bool {
	n := 0
	for _, c := range params {
		if c < '0' || c > '9' {
			n = 0
			continue
		}
		n = n*10 + int(c-'0')
		if n > maxParameter {
			return true
		}
	}
	return false
}

// csiVerdict judges a CSI without its ESC [: parameters, intermediates, final.
func csiVerdict(body []byte) verdict {
	if len(body) == 0 {
		return vDrop
	}
	last, rest := body[len(body)-1], body[:len(body)-1]
	if numberTooLarge(rest) {
		return vDrop
	}
	split := len(rest)
	for i, c := range rest {
		if c >= 0x20 && c <= 0x2f {
			split = i
			break
		}
	}
	params, inter := rest[:split], rest[split:]
	var private byte
	if len(params) > 0 && (params[0] == '<' || params[0] == '=' || params[0] == '>' || params[0] == '?') {
		private, params = params[0], params[1:]
	}
	nums, numsOK := numbers(params)
	count := func(atMost int) bool { return numsOK && len(nums) <= atMost }
	noInter := len(inter) == 0
	switch {
	// SGR; the cursor, erasing, inserting and deleting, tab stops.
	case private == 0 && noInter && (last == 'm' || (last >= 'A' && last <= 'H') || bytes.IndexByte([]byte("IJKLMPXZ@`adefg"), last) >= 0):
		return vPass
	// DECSCUSR, the cursor's shape.
	case private == 0 && bytes.Equal(inter, []byte{' '}) && last == 'q':
		return vPass
	// DECSED and DECSEL.
	case private == '?' && noInter && (last == 'J' || last == 'K'):
		return vPass
	// Scrolling, the scroll region, the saved cursor, insert mode.
	case private == 0 && noInter && (last == 'S' || last == 'T') && count(1):
		return vPass
	case private == 0 && noInter && last == 'r' && count(2):
		return vPass
	case private == 0 && noInter && (last == 's' || last == 'u') && len(params) == 0:
		return vPass
	case private == 0 && noInter && (last == 'h' || last == 'l') && numsOK && len(nums) == 1 && nums[0] == 4:
		return vPass
	case private == '?' && noInter && (last == 'h' || last == 'l') && numsOK && len(nums) > 0 && allDecModes(nums):
		return vPass
	// What the terminal would answer by typing: DSR, DA, XTWINOPS,
	// DECREQTPARM, DECRQM, XTVERSION, kitty's flags.
	case noInter && (last == 'n' || last == 'c' || last == 't' || last == 'x'),
		bytes.Equal(inter, []byte{'$'}) && last == 'p',
		private == '>' && noInter && last == 'q',
		private == '?' && noInter && last == 'u':
		return vQuery
	}
	return vDrop
}

func allDecModes(nums []uint16) bool {
	for _, m := range nums {
		if !decModes[m] {
			return false
		}
	}
	return true
}
