// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

package guest

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"unicode/utf8"
)

func filter(input []byte) []byte {
	var out []byte
	(&TermFilter{}).Feed(input, &out)
	return out
}

func filterBytewise(input []byte) []byte {
	var f TermFilter
	var out []byte
	for i := range input {
		f.Feed(input[i:i+1], &out)
	}
	return out
}

// The vectors below are term_filter.rs's tests, unchanged.

var passed = []string{
	"plain text, with tabs\tand\r\nlines",
	"UTF-8: caf\u00e9 \u2500\u2502 \U0001f600",
	"\x1b[0m\x1b[1;31mred\x1b[38;2;10;20;30mtrue\x1b[38:2::10:20:30mcolon\x1b[m",
	"\x1b[H\x1b[2J\x1b[10;20H\x1b[5A\x1b[3B\x1b[2C\x1b[D\x1b[G\x1b[12d\x1b[2K\x1b[K\x1b[3X\x1b[2P\x1b[@\x1b[L\x1b[M",
	"\x1b[1;30r\x1b[r\x1b[S\x1b[2T\x1b[s\x1b[u\x1b[4h\x1b[4l\x1b[3 q\x1b[?J\x1b[?2K",
	"\x1b[?25l\x1b[?25h\x1b[?1049h\x1b[?1049l\x1b[?2004h\x1b[?2026h\x1b[?2026l\x1b[?1004h\x1b[?1000;1006h\x1b[?1h\x1b[?7l",
	"\x1b7\x1b8\x1b=\x1b>\x1bM\x1bD\x1bE\x1bH\x1b(B\x1b(0\x1b)B",
	"\x08\x07",
	"\x1b[9999A\x1b[0009B\x1b[1000;1000H\x1b[38:2::255:255:255m",
}

func TestTermFilterPassesWhatATUIDrawsWith(t *testing.T) {
	for _, in := range passed {
		if got := filter([]byte(in)); string(got) != in {
			t.Errorf("whole %q -> %q", in, got)
		}
		if got := filterBytewise([]byte(in)); string(got) != in {
			t.Errorf("bytewise %q -> %q", in, got)
		}
	}
}

var droppedCases = []struct{ in, kept, kind string }{
	{"a\x1b]52;c;ZWNobyBwd25lZA==\x07b", "ab", "osc"},
	{"a\x1b]52;c;ZWNobyBwd25lZA==\x1b\\b", "ab", "osc"},
	{"\x1b]8;;https://evil.example/\x1b\\click me\x1b]8;;\x1b\\", "click me", "osc"},
	{"\x1b]0;title\x07\x1b]2;title\x1b\\x", "x", "osc"},
	{"\x1b]1337;File=name=eA==;inline=1:AAAA\x07x", "x", "osc"},
	{"\x1b]9;notify\x07\x1b]777;notify;t;b\x07x", "x", "osc"},
	{"\x1b]10;?\x07\x1b]11;rgb:00/00/00\x07\x1b]4;1;?\x07x", "x", "osc"},
	{"\x1bP$qm\x1b\\x", "x", "dcs"},
	{"\x1bPq#0;2;0;0;0#0~~@@vv@@~~\x1b\\x", "x", "dcs"},
	{"\x1bPtmux;\x1b\x1b]52;c;eA==\x07\x1b\\x", "x", "dcs"},
	{"\x1b_Gf=24,s=1,v=1;AAAA\x1b\\x", "x", "apc_pm_sos"},
	{"\x1b^privacy\x1b\\\x1bXstring\x1b\\x", "x", "apc_pm_sos"},
	{"\x1b[6n\x1b[5n\x1b[?6nx", "x", "csi_query"},
	{"\x1b[c\x1b[>c\x1b[=c\x1b[0cx", "x", "csi_query"},
	{"\x1b[21t\x1b[14t\x1b[18t\x1b[8;100;100tx", "x", "csi_query"},
	{"\x1b[>q\x1b[?u\x1b[?2026$p\x1b[4$p\x1b[xx", "x", "csi_query"},
	{"a\x1b[99999999bz", "az", "csi"},
	{"a\x1b[99999999Lb\x1b[10000Ac\x1b[1;65536Hd\x1b[38;2;99999;0;0me", "abcde", "csi"},
	{"\x1b[5i\x1b[4ix", "x", "csi"},
	{"\x1b[?1005h\x1b[?5h\x1b[?69h\x1b[?2004;1005h\x1b[20hx", "x", "csi"},
	{"\x1b[>4;1m\x1b[>1u\x1b[<u\x1b[=1;1ux", "x", "csi"},
	{"\x1b[201~\x1b[1;2;3;4;5T\x1b[1~x", "x", "csi"},
	{"\x1bc\x1b#8\x1b G\x1b%G\x1bZ\x1bNx", "x", "esc"},
	{"a\x05\x00\x0e\x0f\x1cb", "ab", "c0"},
	{"a\x9b31m\x9d0;t\x07b", "a31m0;t\x07b", "c1"},
	{"a\u009b31m\u009d0;t\u0090q b", "a31m0;tq b", "c1"},
	{"a\xc0\x80b\xed\xa0\x80c\x80d\xe2\x94e\xffz", "abcdez", "invalid_utf8"},
}

func TestTermFilterDropsEverythingElseWholeAndCountsIt(t *testing.T) {
	for _, c := range droppedCases {
		for how, got := range map[string][]byte{"whole": filter([]byte(c.in)), "bytewise": filterBytewise([]byte(c.in))} {
			if string(got) != c.kept {
				t.Errorf("%s %q -> %q, want %q", how, c.in, got, c.kept)
			}
		}
		var f TermFilter
		var sink []byte
		f.Feed([]byte(c.in), &sink)
		if f.Dropped()[c.kind] == 0 {
			t.Errorf("%q counted %v, want %s", c.in, f.Dropped(), c.kind)
		}
	}
}

func TestTermFilterEscEndsAStringAndCanCancelsASequence(t *testing.T) {
	for in, want := range map[string]string{
		"\x1b]0;title\x1b[31mred": "\x1b[31mred",
		"\x1b[3\x181m":            "1m",
		"\x1b]52;c;eA==\x1ax":     "x",
		"\x1b[3\n1m":              "\n\x1b[31m",
		"\x1b\x1b[1m":             "\x1b[1m",
		"\x1b[1?hx\x1b[ 1qy":      "xy",
	} {
		if got := filter([]byte(in)); string(got) != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}

func TestTermFilterDropsOverlongAndUnterminatedSequences(t *testing.T) {
	long := "\x1b[" + strings.Repeat("1", 500) + "mafter"
	if got := filter([]byte(long)); string(got) != "after" {
		t.Errorf("long CSI -> %q", got)
	}
	many := "\x1b" + strings.Repeat(" ", 500) + "Bafter"
	if got := filter([]byte(many)); string(got) != "after" {
		t.Errorf("long escape -> %q", got)
	}
	open := []byte("\x1b]52;c;" + strings.Repeat("A", maxString+10))
	out := filter(open)
	if len(out) >= 20 || strings.Trim(string(out), "A") != "" {
		t.Errorf("unterminated OSC let %d bytes through", len(out))
	}
	var f TermFilter
	var sink []byte
	f.Feed(open, &sink)
	if f.Dropped()["unterminated"] != 1 {
		t.Errorf("dropped %v", f.Dropped())
	}
}

func TestTermFilterReplaysModesForALateClient(t *testing.T) {
	var f TermFilter
	var sink []byte
	f.Feed([]byte("\x1b[?2004h\x1b[?25l\x1b[?1049h\x1b[?2026h\x1b[?1048h\x1b[?1000;1006h\x1b[?1000l"), &sink)
	if got := string(f.Replay()); got != "\x1b[?25l\x1b[?1000l\x1b[?1006h\x1b[?1049h\x1b[?2004h" {
		t.Errorf("replay %q", got)
	}
	f.Feed([]byte("\x1b[?1005h\x1b[?69h"), &sink)
	if strings.Contains(string(f.Replay()), "1005") {
		t.Errorf("a dropped mode was replayed: %q", f.Replay())
	}
}

func xorshift(seed *uint64) uint64 {
	*seed ^= *seed << 13
	*seed ^= *seed >> 7
	*seed ^= *seed << 17
	return *seed
}

const parserAlphabet = "\x1b[]P_^X\\?>=<;:0123456789mhlqnctu \x07\x18\x1a\x9b\x9d\xc2\x9b\xe2\x94\x80\nabc"

func noise(alphabet string, seed uint64, n, size int, each func(i int, input []byte)) {
	for i := 0; i < n; i++ {
		input := make([]byte, size)
		for j := range input {
			r := xorshift(&seed)
			if alphabet == "" {
				input[j] = byte(r)
			} else {
				input[j] = alphabet[r%uint64(len(alphabet))]
			}
		}
		each(i, input)
	}
}

func TestTermFilterNoisePassesOnlyWholeAllowedUnits(t *testing.T) {
	noise(parserAlphabet, 0x2545_f491_4f6c_dd1d, 2000, 64, func(_ int, input []byte) {
		once := filter(input)
		for i := 0; i+1 < len(once); i++ {
			if once[i] == tfESC && bytes.IndexByte([]byte("]PX^_"), once[i+1]) >= 0 {
				t.Fatalf("string introducer passed for %q: %q", input, once)
			}
			if once[i] == 0xc2 && once[i+1] >= 0x80 && once[i+1] <= 0x9f {
				t.Fatalf("UTF-8 C1 passed for %q", input)
			}
		}
		if !utf8.Valid(once) {
			t.Fatalf("output is not UTF-8 for %q: %q", input, once)
		}
		if again := filter(once); !bytes.Equal(again, once) {
			t.Fatalf("not idempotent for %q", input)
		}
		if split := filterBytewise(input); !bytes.Equal(split, once) {
			t.Fatalf("a split changed the output for %q", input)
		}
	})
}

// TestTermFilterMatchesTheRustFilter feeds the noise
// testdata/term_filter_golden.rs fed term_filter.rs, and compares each
// hundred inputs' output, counts and replay by digest.
func TestTermFilterMatchesTheRustFilter(t *testing.T) {
	file, err := os.Open("testdata/term_filter_golden.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	want := map[string]string{}
	scan := bufio.NewScanner(file)
	for scan.Scan() {
		f := strings.Fields(scan.Text())
		if len(f) == 3 {
			want[f[0]+" "+f[1]] = f[2]
		}
	}
	if len(want) != 30 {
		t.Fatalf("%d golden digests, want 30", len(want))
	}
	for _, c := range []struct {
		name, alphabet string
		seed           uint64
		n, size        int
	}{
		{"parser", parserAlphabet, 0x2545_f491_4f6c_dd1d, 2000, 64},
		{"bytes", "", 0x9e37_79b9_7f4a_7c15, 1000, 128},
	} {
		h := sha256.New()
		noise(c.alphabet, c.seed, c.n, c.size, func(i int, input []byte) {
			var f TermFilter
			var out []byte
			f.Feed(input, &out)
			h.Write(out)
			h.Write([]byte("\n"))
			dropped := f.Dropped()
			kinds := make([]string, 0, len(dropped))
			for k := range dropped {
				kinds = append(kinds, k)
			}
			sort.Strings(kinds)
			for _, k := range kinds {
				fmt.Fprintf(h, "%s=%d,", k, dropped[k])
			}
			h.Write([]byte("\n"))
			h.Write(f.Replay())
			h.Write([]byte("\n"))
			if (i+1)%100 == 0 {
				key := fmt.Sprintf("%s %d", c.name, i+1)
				if got := fmt.Sprintf("%x", h.Sum(nil)); got != want[key] {
					t.Errorf("%s: the Go filter differs from term_filter.rs in inputs %d-%d", key, i-98, i+1)
				}
				h.Reset()
			}
		})
	}
}
