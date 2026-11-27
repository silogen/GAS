// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! What an interactive harness's output may do to the terminal that draws it.
//!
//! The harness runs in the session VM, but its output is drawn by the
//! developer's terminal emulator on the host, which does whatever the bytes
//! ask: write the clipboard (OSC 52), show a link whose target isn't its text
//! (OSC 8), set the window title and report it back as typed input
//! (XTWINOPS), answer a query by typing into whatever reads the terminal
//! next. Output therefore passes an allow-list: text, and what a TUI draws
//! with (colours and attributes, the cursor, erasing and scrolling, the
//! alternate screen, bracketed paste, synchronized output, focus and mouse
//! reporting). Every other sequence is dropped whole and counted, never
//! rewritten, and nothing a terminal answers gets through.
//!
//! The states are those of the VT500-series parser
//! (<https://vt100.net/emu/dec_ansi_parser>), so a sequence split across
//! reads is judged as one, and only whole units are passed on: after each
//! byte this emits, the host terminal is back in its ground state.

use std::collections::BTreeMap;

const ESC: u8 = 0x1b;
const CAN: u8 = 0x18;
const SUB: u8 = 0x1a;
const BEL: u8 = 0x07;
/// The longest control sequence passed on; a longer one is dropped.
const MAX_SEQUENCE: usize = 128;
/// The largest number a passed sequence may carry. A screen is at most 1000
/// by 1000, so no TUI needs more, and emulators have mishandled huge counts.
const MAX_PARAMETER: u32 = 9999;
const MAX_ESCAPE: usize = 16;
/// After this many bytes of an unterminated control string, what follows is
/// read as text again.
const MAX_STRING: usize = 1 << 20;

/// DEC private modes a TUI may set and reset (`CSI ? Pm h`, `CSI ? Pm l`).
const DEC_MODES: &[u16] = &[
    1, 6, 7, 12, 25, 47, 1000, 1002, 1003, 1004, 1006, 1007, 1047, 1048, 1049, 2004, 2026,
];
/// Modes not set again for a client that attaches later: 1048 saves the
/// cursor once, and 2026 lasts one frame.
const NOT_REPLAYED: &[u16] = &[1048, 2026];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Str {
    Osc,
    Other,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum State {
    #[default]
    Ground,
    /// After ESC, and any intermediates.
    Escape,
    /// A CSI's parameters and intermediates.
    Csi,
    /// A malformed or overlong CSI, dropped up to its final byte.
    CsiIgnore,
    /// A control string (OSC, DCS, SOS, PM, APC), dropped up to its end.
    String(Str),
}

enum Verdict {
    Pass,
    Query,
    Drop,
}

#[derive(Default)]
pub(crate) struct TermFilter {
    state: State,
    /// The escape or control sequence read so far.
    seq: Vec<u8>,
    /// A UTF-8 character read so far in the ground state, and its length.
    utf8: Vec<u8>,
    utf8_len: usize,
    string_len: usize,
    modes: BTreeMap<u16, bool>,
    dropped: BTreeMap<&'static str, u64>,
}

impl TermFilter {
    /// Appends to `out` what of `input` may reach the developer's terminal.
    pub(crate) fn feed(&mut self, input: &[u8], out: &mut Vec<u8>) {
        for &byte in input {
            self.byte(byte, out);
        }
    }

    /// The modes the harness left set or reset, as sequences that do it
    /// again: for a client that attaches after the harness drew its screen.
    pub(crate) fn replay(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (&mode, &set) in &self.modes {
            if !NOT_REPLAYED.contains(&mode) {
                out.extend_from_slice(format!("\x1b[?{mode}{}", if set { 'h' } else { 'l' }).as_bytes());
            }
        }
        out
    }

    /// What was dropped, counted by kind.
    pub(crate) fn dropped(&self) -> BTreeMap<String, u64> {
        self.dropped.iter().map(|(&k, &v)| (k.to_owned(), v)).collect()
    }

    fn count(&mut self, kind: &'static str) {
        *self.dropped.entry(kind).or_default() += 1;
    }

    fn byte(&mut self, b: u8, out: &mut Vec<u8>) {
        if self.state == State::Ground && !self.utf8.is_empty() {
            if self.continues(b) {
                self.utf8.push(b);
                if self.utf8.len() == self.utf8_len {
                    self.finish_char(out);
                }
                return;
            }
            self.count("invalid_utf8");
            self.utf8.clear();
        }
        match self.state {
            State::Ground => self.ground(b, out),
            State::Escape => self.escape(b, out),
            State::Csi => self.csi(b, out),
            State::CsiIgnore => self.csi_ignore(b, out),
            State::String(kind) => self.string(kind, b),
        }
    }

    /// A C0 control: the few a TUI draws with pass, wherever they come.
    fn control(&mut self, b: u8, out: &mut Vec<u8>) {
        match b {
            BEL | 0x08 | 0x09 | 0x0a | 0x0d => out.push(b),
            _ => self.count("c0"),
        }
    }

    fn ground(&mut self, b: u8, out: &mut Vec<u8>) {
        match b {
            0x20..=0x7e => out.push(b),
            ESC => self.begin_escape(),
            0x7f => {}
            0x00..=0x1f => self.control(b, out),
            0xc2..=0xdf => self.begin_char(b, 2),
            0xe0..=0xef => self.begin_char(b, 3),
            0xf0..=0xf4 => self.begin_char(b, 4),
            0x80..=0x9f => self.count("c1"),
            _ => self.count("invalid_utf8"),
        }
    }

    fn begin_char(&mut self, b: u8, len: usize) {
        self.utf8.clear();
        self.utf8.push(b);
        self.utf8_len = len;
    }

    /// Whether `b` continues the character, refusing overlong forms and
    /// surrogates.
    fn continues(&self, b: u8) -> bool {
        let range = match (self.utf8.len(), self.utf8[0]) {
            (1, 0xe0) => 0xa0..=0xbf,
            (1, 0xed) => 0x80..=0x9f,
            (1, 0xf0) => 0x90..=0xbf,
            (1, 0xf4) => 0x80..=0x8f,
            _ => 0x80..=0xbf,
        };
        range.contains(&b)
    }

    /// U+0080 to U+009F are C1 controls, which a terminal may obey even
    /// when they arrive as UTF-8 (U+009B is CSI).
    fn finish_char(&mut self, out: &mut Vec<u8>) {
        if self.utf8[0] == 0xc2 && self.utf8[1] <= 0x9f {
            self.count("c1");
        } else {
            out.extend_from_slice(&self.utf8);
        }
        self.utf8.clear();
    }

    fn begin_escape(&mut self) {
        self.seq.clear();
        self.seq.push(ESC);
        self.state = State::Escape;
    }

    fn back_to_ground(&mut self) {
        self.seq.clear();
        self.state = State::Ground;
    }

    fn escape(&mut self, b: u8, out: &mut Vec<u8>) {
        let first = self.seq.len() == 1;
        match b {
            ESC => {
                self.count("esc");
                self.begin_escape();
            }
            CAN | SUB => self.back_to_ground(),
            0x00..=0x1f => self.control(b, out),
            0x7f => {}
            0x20..=0x2f => {
                if self.seq.len() < MAX_ESCAPE {
                    self.seq.push(b);
                }
            }
            b'[' if first => {
                self.seq.push(b);
                self.state = State::Csi;
            }
            b']' if first => self.begin_string(Str::Osc, "osc"),
            b'P' if first => self.begin_string(Str::Other, "dcs"),
            b'X' | b'^' | b'_' if first => self.begin_string(Str::Other, "apc_pm_sos"),
            0x30..=0x7e => {
                self.seq.push(b);
                if escape_allowed(&self.seq) {
                    out.extend_from_slice(&self.seq);
                } else if self.seq != [ESC, b'\\'] {
                    // `ESC \` alone is a control string's end, already dropped.
                    self.count("esc");
                }
                self.back_to_ground();
            }
            _ => {
                self.count("esc");
                self.back_to_ground();
                self.ground(b, out);
            }
        }
    }

    fn begin_string(&mut self, kind: Str, name: &'static str) {
        self.count(name);
        self.seq.clear();
        self.string_len = 0;
        self.state = State::String(kind);
    }

    /// Everything up to the string's end is dropped. ESC ends it, as it does
    /// in a terminal, and `ESC \` is then its terminator; an OSC also ends
    /// at BEL.
    fn string(&mut self, kind: Str, b: u8) {
        match b {
            ESC => self.begin_escape(),
            _ if b == CAN || b == SUB || (b == BEL && kind == Str::Osc) => self.back_to_ground(),
            _ => {
                self.string_len += 1;
                if self.string_len >= MAX_STRING {
                    self.count("unterminated");
                    self.back_to_ground();
                }
            }
        }
    }

    fn csi(&mut self, b: u8, out: &mut Vec<u8>) {
        match b {
            ESC => {
                self.count("csi");
                self.begin_escape();
            }
            CAN | SUB => self.back_to_ground(),
            0x00..=0x1f => self.control(b, out),
            0x7f => {}
            0x30..=0x3f => {
                // A private marker comes first, and parameters before intermediates.
                let marker = matches!(b, b'<' | b'=' | b'>' | b'?');
                let after_intermediate = self.seq[2..].iter().any(|c| (0x20..=0x2f).contains(c));
                if (marker && self.seq.len() > 2) || after_intermediate {
                    self.state = State::CsiIgnore;
                } else {
                    self.push_csi(b);
                }
            }
            0x20..=0x2f => self.push_csi(b),
            0x40..=0x7e => {
                self.seq.push(b);
                match csi_verdict(&self.seq[2..]) {
                    Verdict::Pass => {
                        out.extend_from_slice(&self.seq);
                        self.track_modes();
                    }
                    Verdict::Query => self.count("csi_query"),
                    Verdict::Drop => self.count("csi"),
                }
                self.back_to_ground();
            }
            _ => {
                self.count("csi");
                self.back_to_ground();
                self.ground(b, out);
            }
        }
    }

    fn push_csi(&mut self, b: u8) {
        if self.seq.len() >= MAX_SEQUENCE {
            self.state = State::CsiIgnore;
        } else {
            self.seq.push(b);
        }
    }

    fn csi_ignore(&mut self, b: u8, out: &mut Vec<u8>) {
        match b {
            ESC => {
                self.count("csi");
                self.begin_escape();
            }
            CAN | SUB | 0x40..=0x7e => {
                self.count("csi");
                self.back_to_ground();
            }
            0x00..=0x1f => self.control(b, out),
            0x80..=0xff => {
                self.count("csi");
                self.back_to_ground();
                self.ground(b, out);
            }
            _ => {}
        }
    }

    /// After a passed `CSI ? Pm h` or `l`: what to set again on attach.
    fn track_modes(&mut self) {
        let body = &self.seq[2..];
        let (Some(&b'?'), Some(&last)) = (body.first(), body.last()) else {
            return;
        };
        if last != b'h' && last != b'l' {
            return;
        }
        if let Some(modes) = numbers(&body[1..body.len() - 1]) {
            for mode in modes {
                self.modes.insert(mode, last == b'h');
            }
        }
    }
}

fn escape_allowed(seq: &[u8]) -> bool {
    matches!(
        seq,
        // DECSC, DECRC, the keypad modes, RI, IND, NEL, HTS.
        [ESC, b'7' | b'8' | b'=' | b'>' | b'M' | b'D' | b'E' | b'H']
        // G0 and G1 as ASCII or DEC line drawing (terminfo's sgr0 sends `ESC ( B`).
            | [ESC, b'(' | b')', b'B' | b'0']
    )
}

/// `;`-separated decimal parameters, an empty one as 0; `None` for
/// sub-parameters (`:`) or a value past u16.
fn numbers(params: &[u8]) -> Option<Vec<u16>> {
    if params.is_empty() {
        return Some(Vec::new());
    }
    params
        .split(|&b| b == b';')
        .map(|field| {
            if field.iter().all(u8::is_ascii_digit) {
                std::str::from_utf8(field).ok()?.parse::<u16>().ok().or(field.is_empty().then_some(0))
            } else {
                None
            }
        })
        .collect()
}

/// Whether a run of digits in `params` is a number past `MAX_PARAMETER`.
fn number_too_large(params: &[u8]) -> bool {
    params
        .split(|b| !b.is_ascii_digit())
        .any(|digits| digits.iter().try_fold(0_u32, |n, d| {
            let n = n * 10 + u32::from(d - b'0');
            (n <= MAX_PARAMETER).then_some(n)
        }).is_none())
}

/// `body` is a CSI without its `ESC [`: parameters, intermediates, final.
fn csi_verdict(body: &[u8]) -> Verdict {
    let Some((&last, rest)) = body.split_last() else {
        return Verdict::Drop;
    };
    if number_too_large(rest) {
        return Verdict::Drop;
    }
    let split = rest.iter().position(|b| (0x20..=0x2f).contains(b)).unwrap_or(rest.len());
    let (params, intermediates) = rest.split_at(split);
    let (private, params) = match params.first() {
        Some(&m @ (b'<' | b'=' | b'>' | b'?')) => (Some(m), &params[1..]),
        _ => (None, params),
    };
    let count = |at_most: usize| numbers(params).is_some_and(|n| n.len() <= at_most);
    match (private, intermediates, last) {
        // SGR (colours and attributes, sub-parameters included); the cursor,
        // erasing, inserting and deleting, tab stops.
        (
            None,
            [],
            b'm' | b'A'..=b'H' | b'I' | b'J' | b'K' | b'L' | b'M' | b'P' | b'X' | b'Z' | b'@' | b'`' | b'a'
            | b'd' | b'e' | b'f' | b'g',
        )
        // DECSCUSR, the cursor's shape.
        | (None, [b' '], b'q')
        // DECSED and DECSEL.
        | (Some(b'?'), [], b'J' | b'K') => Verdict::Pass,
        // Scrolling (more parameters start xterm's mouse highlighting), the
        // scroll region, the saved cursor, insert mode.
        (None, [], b'S' | b'T') if count(1) => Verdict::Pass,
        (None, [], b'r') if count(2) => Verdict::Pass,
        (None, [], b's' | b'u') if params.is_empty() => Verdict::Pass,
        (None, [], b'h' | b'l') if numbers(params).as_deref() == Some(&[4]) => Verdict::Pass,
        (Some(b'?'), [], b'h' | b'l')
            if numbers(params).is_some_and(|n| !n.is_empty() && n.iter().all(|m| DEC_MODES.contains(m))) =>
        {
            Verdict::Pass
        }
        // What the terminal would answer by typing: DSR, DA, XTWINOPS (which
        // reports the title), DECREQTPARM, DECRQM, XTVERSION, kitty's flags.
        (_, [], b'n' | b'c' | b't' | b'x') | (_, [b'$'], b'p') | (Some(b'>'), [], b'q') | (Some(b'?'), [], b'u') => {
            Verdict::Query
        }
        _ => Verdict::Drop,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter(input: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        TermFilter::default().feed(input, &mut out);
        out
    }

    /// The same as `filter`, fed one byte at a time.
    fn filter_bytewise(input: &[u8]) -> Vec<u8> {
        let mut f = TermFilter::default();
        let mut out = Vec::new();
        for b in input {
            f.feed(std::slice::from_ref(b), &mut out);
        }
        out
    }

    const PASSED: &[&[u8]] = &[
        b"plain text, with tabs\tand\r\nlines",
        "UTF-8: caf\u{e9} \u{2500}\u{2502} \u{1f600}".as_bytes(),
        b"\x1b[0m\x1b[1;31mred\x1b[38;2;10;20;30mtrue\x1b[38:2::10:20:30mcolon\x1b[m",
        b"\x1b[H\x1b[2J\x1b[10;20H\x1b[5A\x1b[3B\x1b[2C\x1b[D\x1b[G\x1b[12d\x1b[2K\x1b[K\x1b[3X\x1b[2P\x1b[@\x1b[L\x1b[M",
        b"\x1b[1;30r\x1b[r\x1b[S\x1b[2T\x1b[s\x1b[u\x1b[4h\x1b[4l\x1b[3 q\x1b[?J\x1b[?2K",
        b"\x1b[?25l\x1b[?25h\x1b[?1049h\x1b[?1049l\x1b[?2004h\x1b[?2026h\x1b[?2026l\x1b[?1004h\x1b[?1000;1006h\x1b[?1h\x1b[?7l",
        b"\x1b7\x1b8\x1b=\x1b>\x1bM\x1bD\x1bE\x1bH\x1b(B\x1b(0\x1b)B",
        b"\x08\x07",
        b"\x1b[9999A\x1b[0009B\x1b[1000;1000H\x1b[38:2::255:255:255m",
    ];

    #[test]
    fn what_a_tui_draws_with_passes_unchanged_whole_or_byte_by_byte() {
        for input in PASSED {
            assert_eq!(filter(input), *input, "{:?}", String::from_utf8_lossy(input));
            assert_eq!(filter_bytewise(input), *input, "{:?}", String::from_utf8_lossy(input));
        }
    }

    /// Each input, the text that must still come through, and the kind it counts.
    const DROPPED: &[(&[u8], &[u8], &str)] = &[
        (b"a\x1b]52;c;ZWNobyBwd25lZA==\x07b", b"ab", "osc"),
        (b"a\x1b]52;c;ZWNobyBwd25lZA==\x1b\\b", b"ab", "osc"),
        (b"\x1b]8;;https://evil.example/\x1b\\click me\x1b]8;;\x1b\\", b"click me", "osc"),
        (b"\x1b]0;title\x07\x1b]2;title\x1b\\x", b"x", "osc"),
        (b"\x1b]1337;File=name=eA==;inline=1:AAAA\x07x", b"x", "osc"),
        (b"\x1b]9;notify\x07\x1b]777;notify;t;b\x07x", b"x", "osc"),
        (b"\x1b]10;?\x07\x1b]11;rgb:00/00/00\x07\x1b]4;1;?\x07x", b"x", "osc"),
        (b"\x1bP$qm\x1b\\x", b"x", "dcs"),
        (b"\x1bPq#0;2;0;0;0#0~~@@vv@@~~\x1b\\x", b"x", "dcs"),
        (b"\x1bPtmux;\x1b\x1b]52;c;eA==\x07\x1b\\x", b"x", "dcs"),
        (b"\x1b_Gf=24,s=1,v=1;AAAA\x1b\\x", b"x", "apc_pm_sos"),
        (b"\x1b^privacy\x1b\\\x1bXstring\x1b\\x", b"x", "apc_pm_sos"),
        (b"\x1b[6n\x1b[5n\x1b[?6nx", b"x", "csi_query"),
        (b"\x1b[c\x1b[>c\x1b[=c\x1b[0cx", b"x", "csi_query"),
        (b"\x1b[21t\x1b[14t\x1b[18t\x1b[8;100;100tx", b"x", "csi_query"),
        (b"\x1b[>q\x1b[?u\x1b[?2026$p\x1b[4$p\x1b[xx", b"x", "csi_query"),
        (b"a\x1b[99999999bz", b"az", "csi"),
        (b"a\x1b[99999999Lb\x1b[10000Ac\x1b[1;65536Hd\x1b[38;2;99999;0;0me", b"abcde", "csi"),
        (b"\x1b[5i\x1b[4ix", b"x", "csi"),
        (b"\x1b[?1005h\x1b[?5h\x1b[?69h\x1b[?2004;1005h\x1b[20hx", b"x", "csi"),
        (b"\x1b[>4;1m\x1b[>1u\x1b[<u\x1b[=1;1ux", b"x", "csi"),
        (b"\x1b[201~\x1b[1;2;3;4;5T\x1b[1~x", b"x", "csi"),
        (b"\x1bc\x1b#8\x1b G\x1b%G\x1bZ\x1bNx", b"x", "esc"),
        (b"a\x05\x00\x0e\x0f\x1cb", b"ab", "c0"),
        (b"a\x9b31m\x9d0;t\x07b", b"a31m0;t\x07b", "c1"),
        ("a\u{9b}31m\u{9d}0;t\u{90}q b".as_bytes(), b"a31m0;tq b", "c1"),
        (b"a\xc0\x80b\xed\xa0\x80c\x80d\xe2\x94e\xffz", b"abcdez", "invalid_utf8"),
    ];

    #[test]
    fn everything_else_is_dropped_whole_and_counted_whole_or_byte_by_byte() {
        for &(input, kept, kind) in DROPPED {
            for (how, out) in [("whole", filter(input)), ("bytewise", filter_bytewise(input))] {
                assert_eq!(out, kept, "{how} {:?} -> {:?}", String::from_utf8_lossy(input), String::from_utf8_lossy(&out));
            }
            let mut f = TermFilter::default();
            f.feed(input, &mut Vec::new());
            assert!(f.dropped().contains_key(kind), "{:?} counted {:?}", String::from_utf8_lossy(input), f.dropped());
        }
    }

    #[test]
    fn esc_ends_a_string_and_can_cancels_a_sequence() {
        assert_eq!(filter(b"\x1b]0;title\x1b[31mred"), b"\x1b[31mred");
        assert_eq!(filter(b"\x1b[3\x181m"), b"1m");
        assert_eq!(filter(b"\x1b]52;c;eA==\x1ax"), b"x");
        // A C0 inside a CSI acts at once, as in a terminal.
        assert_eq!(filter(b"\x1b[3\n1m"), b"\n\x1b[31m");
        // ESC ESC: the first is dropped.
        assert_eq!(filter(b"\x1b\x1b[1m"), b"\x1b[1m");
        // A private marker after parameters, or a parameter after an
        // intermediate: the whole sequence goes.
        assert_eq!(filter(b"\x1b[1?hx\x1b[ 1qy"), b"xy");
    }

    #[test]
    fn overlong_and_unterminated_sequences_are_dropped_and_text_returns() {
        let mut long = b"\x1b[".to_vec();
        long.extend(std::iter::repeat_n(b'1', 500));
        long.extend_from_slice(b"mafter");
        assert_eq!(filter(&long), b"after");

        let mut many = vec![ESC];
        many.extend(std::iter::repeat_n(b' ', 500));
        many.extend_from_slice(b"Bafter");
        assert_eq!(filter(&many), b"after");

        let mut open = b"\x1b]52;c;".to_vec();
        open.extend(std::iter::repeat_n(b'A', MAX_STRING + 10));
        let out = filter(&open);
        assert!(out.len() < 20 && out.iter().all(|&b| b == b'A'), "{} bytes", out.len());
        let mut f = TermFilter::default();
        f.feed(&open, &mut Vec::new());
        assert_eq!(f.dropped().get("unterminated"), Some(&1));
    }

    #[test]
    fn modes_left_set_are_replayed_for_a_late_client() {
        let mut f = TermFilter::default();
        f.feed(b"\x1b[?2004h\x1b[?25l\x1b[?1049h\x1b[?2026h\x1b[?1048h\x1b[?1000;1006h\x1b[?1000l", &mut Vec::new());
        assert_eq!(f.replay(), b"\x1b[?25l\x1b[?1000l\x1b[?1006h\x1b[?1049h\x1b[?2004h");
        // A mode the filter dropped is never replayed.
        f.feed(b"\x1b[?1005h\x1b[?69h", &mut Vec::new());
        assert!(!String::from_utf8_lossy(&f.replay()).contains("1005"));
    }

    /// Bytes a terminal acts on that the allow-list never passes: the
    /// introducers of control strings, and C1 controls raw or as UTF-8.
    fn assert_safe(out: &[u8], input: &[u8]) {
        for w in out.windows(2) {
            assert!(
                !(w[0] == ESC && matches!(w[1], b']' | b'P' | b'X' | b'^' | b'_')),
                "string introducer passed for {input:?}: {out:?}"
            );
            assert!(!(w[0] == 0xc2 && (0x80..=0x9f).contains(&w[1])), "UTF-8 C1 passed for {input:?}");
        }
        // Raw C1 bytes are not UTF-8, so this also rules them out.
        assert!(std::str::from_utf8(out).is_ok(), "output is not UTF-8 for {input:?}: {out:?}");
    }

    #[test]
    fn noise_passes_only_whole_allowed_units_and_filtering_twice_changes_nothing() {
        // A deterministic xorshift over bytes rich in what the parser reacts to.
        let alphabet: &[u8] = b"\x1b[]P_^X\\?>=<;:0123456789mhlqnctu \x07\x18\x1a\x9b\x9d\xc2\x9b\xe2\x94\x80\nabc";
        let size = u64::try_from(alphabet.len()).unwrap();
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        for _ in 0..2000 {
            let mut input = Vec::new();
            for _ in 0..64 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                input.push(alphabet[usize::try_from(seed % size).unwrap()]);
            }
            let once = filter(&input);
            assert_safe(&once, &input);
            assert_eq!(filter(&once), once, "not idempotent for {input:?}");
            assert_eq!(filter_bytewise(&input), once, "a split changed the output for {input:?}");
        }
    }

    /// The digests the Windows helper's Go port is tested against
    /// (`guest/termfilter_test.go`) are this filter's: a change here that
    /// moves them fails until the golden file, and with it the port, follow.
    /// The noise and the digests are `testdata/term_filter_golden.rs`'s.
    #[test]
    fn the_go_ports_golden_digests_are_this_filters() {
        use sha2::{Digest, Sha256};
        use std::fmt::Write as _;
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../../experiments/windows_native/ovmm/guest/testdata/term_filter_golden.txt"
        );
        let golden = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
        let mut got = String::new();
        let corpora: [(&str, &[u8], u64, usize, usize); 2] = [
            (
                "parser",
                b"\x1b[]P_^X\\?>=<;:0123456789mhlqnctu \x07\x18\x1a\x9b\x9d\xc2\x9b\xe2\x94\x80\nabc",
                0x2545_f491_4f6c_dd1d,
                2000,
                64,
            ),
            ("bytes", b"", 0x9e37_79b9_7f4a_7c15, 1000, 128),
        ];
        for (name, alphabet, seed0, n, len) in corpora {
            let mut seed = seed0;
            let mut h = Sha256::new();
            for i in 0..n {
                let mut input = Vec::with_capacity(len);
                for _ in 0..len {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    input.push(if alphabet.is_empty() {
                        seed.to_le_bytes()[0]
                    } else {
                        alphabet[usize::try_from(seed % u64::try_from(alphabet.len()).unwrap()).unwrap()]
                    });
                }
                let mut f = TermFilter::default();
                let mut out = Vec::new();
                f.feed(&input, &mut out);
                h.update(&out);
                h.update(b"\n");
                for (k, v) in f.dropped() {
                    h.update(format!("{k}={v},").as_bytes());
                }
                h.update(b"\n");
                h.update(f.replay());
                h.update(b"\n");
                if (i + 1) % 100 == 0 {
                    let digest = h.finalize_reset();
                    write!(got, "{name} {} ", i + 1).unwrap();
                    for b in digest {
                        write!(got, "{b:02x}").unwrap();
                    }
                    got.push('\n');
                }
            }
        }
        assert_eq!(got, golden, "term_filter_golden.txt is not this filter's: regenerate it, and port the change to guest/termfilter.go");
    }
}
