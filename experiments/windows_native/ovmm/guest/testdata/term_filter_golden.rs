// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Writes term_filter_golden.txt: sandbox-helper's term_filter.rs on the noise
// termfilter_test.go feeds the Go port. In a scratch cargo package with sha2,
// next to a copy of term_filter.rs (its pub(crate) made pub):
//   cargo run -q --release > term_filter_golden.txt
// term_filter.rs's the_go_ports_golden_digests_are_this_filters fails while
// the file is not what this writes from the filter as it is.

#![allow(dead_code)]
mod term_filter;
use sha2::{Digest, Sha256};
use term_filter::TermFilter;

fn xorshift(seed: &mut u64) -> u64 { *seed ^= *seed << 13; *seed ^= *seed >> 7; *seed ^= *seed << 17; *seed }

fn corpus(name: &str, alphabet: &[u8], seed0: u64, n: usize, len: usize) {
    let mut seed = seed0;
    let mut h = Sha256::new();
    for i in 0..n {
        let mut input = Vec::with_capacity(len);
        for _ in 0..len {
            let r = xorshift(&mut seed);
            input.push(if alphabet.is_empty() { (r & 0xff) as u8 } else { alphabet[(r % alphabet.len() as u64) as usize] });
        }
        let mut f = TermFilter::default();
        let mut out = Vec::new();
        f.feed(&input, &mut out);
        h.update(&out);
        h.update(b"\n");
        for (k, v) in f.dropped() { h.update(format!("{k}={v},").as_bytes()); }
        h.update(b"\n");
        h.update(&f.replay());
        h.update(b"\n");
        if (i + 1) % 100 == 0 {
            println!("{name} {} {:x}", i + 1, h.finalize_reset());
        }
    }
}

fn main() {
    corpus("parser", b"\x1b[]P_^X\\?>=<;:0123456789mhlqnctu \x07\x18\x1a\x9b\x9d\xc2\x9b\xe2\x94\x80\nabc", 0x2545_f491_4f6c_dd1d, 2000, 64);
    corpus("bytes", b"", 0x9e37_79b9_7f4a_7c15, 1000, 128);
}
