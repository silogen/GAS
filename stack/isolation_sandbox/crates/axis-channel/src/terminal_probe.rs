// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! `axis-channel terminal-probe`: the harness halo_claude_terminal_e2e.sh
//! starts on a terminal in the session VM, under the harness profile like any
//! harness. Like a TUI it draws its screen again on each SIGWINCH, so a client
//! that attaches (the helper signals the harness then) sees it: whether it
//! leads its own session on a pty and the pty's size, then each hostile
//! sequence between `H<i><` and `>H<i>`, and each allowed one between `P<i><`
//! and `>P<i>` (terminal_probe_cases.py, given here in hex). It reads one
//! line, then exits 7 on the next SIGWINCH, printing its size.
//!
//!   terminal-probe --hostile HEX,HEX,... --allowed HEX,HEX,...

use std::{
    io::{self, Write},
    sync::atomic::{AtomicBool, Ordering},
};

static WINCH: AtomicBool = AtomicBool::new(false);

extern "C" fn on_winch(_: libc::c_int) {
    WINCH.store(true, Ordering::SeqCst);
}

pub fn main(mut args: impl Iterator<Item = String>) -> i32 {
    let (mut hostile, mut allowed) = (Vec::new(), Vec::new());
    while let Some(flag) = args.next() {
        let list = match flag.as_str() {
            "--hostile" => &mut hostile,
            "--allowed" => &mut allowed,
            _ => return usage(),
        };
        let Some(value) = args.next() else { return usage() };
        for hex in value.split(',').filter(|hex| !hex.is_empty()) {
            let Some(bytes) = decode_hex(hex) else { return usage() };
            list.push(bytes);
        }
    }
    // SAFETY: the handler only stores to an atomic; `action` is a zeroed
    // sigaction filled in here.
    unsafe {
        let handler: extern "C" fn(libc::c_int) = on_winch;
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = handler as libc::sighandler_t;
        libc::sigemptyset(&raw mut action.sa_mask);
        libc::sigaction(libc::SIGWINCH, &raw const action, std::ptr::null_mut());
    }
    let mut out = io::stdout().lock();
    draw(&mut out, &hostile, &allowed);
    let mut armed = false;
    let mut line = Vec::new();
    loop {
        if WINCH.swap(false, Ordering::SeqCst) {
            if armed {
                let (rows, cols) = size();
                let _ = write!(out, "winch size={rows}x{cols}\r\n");
                let _ = out.flush();
                return 7;
            }
            draw(&mut out, &hostile, &allowed);
        }
        // Once armed it only waits for the signal, so a key does not wake it.
        let mut stdin = libc::pollfd {
            fd: 0,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: at most the one pollfd, owned here; a signal ends the wait.
        let ready = unsafe { libc::poll(&raw mut stdin, libc::nfds_t::from(!armed), 50) };
        if ready <= 0 || armed {
            continue;
        }
        let mut chunk = [0_u8; 256];
        // SAFETY: reads at most the chunk's length into it. Not through std's
        // stdin, whose buffer poll cannot see.
        let read = unsafe { libc::read(0, chunk.as_mut_ptr().cast(), chunk.len()) };
        let Ok(read) = usize::try_from(read) else { continue };
        if read == 0 {
            return 0;
        }
        line.extend_from_slice(&chunk[..read]);
        if let Some(end) = line.iter().position(|&byte| byte == b'\n') {
            let got = String::from_utf8_lossy(&line[..end]).trim().to_owned();
            let _ = write!(out, "got:{got}\r\narmed\r\n");
            let _ = out.flush();
            armed = true;
        }
    }
}

fn draw(out: &mut impl Write, hostile: &[Vec<u8>], allowed: &[Vec<u8>]) {
    // SAFETY: getsid and getpid take no pointers.
    let leader = unsafe { libc::getsid(0) == libc::getpid() };
    let tty = std::fs::read_link("/proc/self/fd/0").is_ok_and(|path| path.starts_with("/dev/pts"));
    let (rows, cols) = size();
    let _ = out.write_all(&screen(leader, tty, (rows, cols), hostile, allowed));
    let _ = out.flush();
}

fn screen(leader: bool, tty: bool, (rows, cols): (u16, u16), hostile: &[Vec<u8>], allowed: &[Vec<u8>]) -> Vec<u8> {
    let mut screen = format!("leader={} tty={} size={rows}x{cols}\r\n", u8::from(leader), u8::from(tty)).into_bytes();
    for (marker, list) in [('H', hostile), ('P', allowed)] {
        for (i, seq) in list.iter().enumerate() {
            screen.extend_from_slice(format!("{marker}{i}<").as_bytes());
            screen.extend_from_slice(seq);
            screen.extend_from_slice(format!(">{marker}{i}\r\n").as_bytes());
        }
    }
    screen.extend_from_slice(b"\x1b[0m\x1b[?25hprobe-ready\r\n");
    screen
}

fn size() -> (u16, u16) {
    let mut size = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCGWINSZ writes one winsize through the pointer.
    unsafe { libc::ioctl(0, libc::TIOCGWINSZ, &raw mut size) };
    (size.ws_row, size.ws_col)
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(hex.get(at..at + 2)?, 16).ok())
        .collect()
}

fn usage() -> i32 {
    eprintln!("terminal-probe --hostile HEX,HEX,... --allowed HEX,HEX,...");
    2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_decodes_to_bytes_and_rejects_the_rest() {
        assert_eq!(decode_hex("1b5d3532"), Some(b"\x1b]52".to_vec()));
        assert_eq!(decode_hex(""), Some(Vec::new()));
        assert_eq!(decode_hex("1b5"), None);
        assert_eq!(decode_hex("zz"), None);
    }

    #[test]
    fn the_screen_puts_each_case_between_its_markers() {
        let hostile = vec![b"\x1b[6n".to_vec(), b"\x9b".to_vec()];
        let allowed = vec![b"\x1b[0m".to_vec()];
        let screen = screen(true, true, (24, 80), &hostile, &allowed);
        let expected: &[u8] =
            b"leader=1 tty=1 size=24x80\r\nH0<\x1b[6n>H0\r\nH1<\x9b>H1\r\nP0<\x1b[0m>P0\r\n\x1b[0m\x1b[?25hprobe-ready\r\n";
        assert_eq!(screen, expected);
    }
}
