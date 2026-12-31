// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

#![allow(unsafe_code)]

use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use axis_channel::mint::{parse_cookie_hex, recv_minted_fd, serve_mint, write_wrap_pid, MintServer};
use sandbox_protocol::HARNESS_VSOCK_PORT;

mod apply;
mod harness_attack;
mod harness_probe;
mod terminal_probe;

fn usage() -> ! {
    eprintln!(
        "usage:\n  axis-channel serve --http-sock PATH --mint-sock PATH --cookie-file PATH --wrap-pid-file PATH\n  axis-channel write-wrap-pid PATH\n  axis-channel mint --mint-sock PATH --cookie HEX\n  axis-channel tcp-get [--host 127.0.0.1] [--port 13400]\n  axis-channel messages-probe [--host 127.0.0.1] [--port 13400]\n  axis-channel connect-probe --host HOST --port PORT [--timeout-ms 3000]\n  axis-channel guest-proxy [--listen 127.0.0.1:13400] [--vsock-cid 2] [--vsock-port {HARNESS_VSOCK_PORT}]\n  axis-channel harness-probe open|cat|write|put|puthex|rm|mkdir|chmod|symlink|link|mkfifo|hold|env|post|exec|exec-memfd|procs|profile|view|say|attack|call|completions ...\n  axis-channel terminal-probe --hostile HEX,... --allowed HEX,...\n  axis-channel apply   (a commit's files on stdin, into the working directory)"
    );
    std::process::exit(2);
}

fn main() {
    let mut args = env::args().skip(1);
    let cmd = args.next().unwrap_or_else(|| usage());
    match cmd.as_str() {
        "serve" => serve(args),
        "write-wrap-pid" => {
            let path = PathBuf::from(args.next().unwrap_or_else(|| usage()));
            write_wrap_pid(&path).expect("write wrap pid");
        }
        "mint" => mint_cli(args),
        "guest-proxy" => guest_proxy(args),
        "tcp-get" => tcp_get(args),
        "messages-probe" => messages_probe(args),
        "connect-probe" => connect_probe(args),
        "harness-probe" => std::process::exit(harness_probe::main(args)),
        "apply" => std::process::exit(apply::main()),
        "terminal-probe" => std::process::exit(terminal_probe::main(args)),
        _ => usage(),
    }
}

fn serve(mut args: impl Iterator<Item = String>) {
    let mut http_sock = None;
    let mut mint_sock = None;
    let mut cookie_file = None;
    let mut wrap_pid_file = None;
    while let Some(flag) = args.next() {
        let value = args.next().unwrap_or_else(|| usage());
        match flag.as_str() {
            "--http-sock" => http_sock = Some(PathBuf::from(value)),
            "--mint-sock" => mint_sock = Some(PathBuf::from(value)),
            "--cookie-file" => cookie_file = Some(PathBuf::from(value)),
            "--wrap-pid-file" => wrap_pid_file = Some(PathBuf::from(value)),
            _ => usage(),
        }
    }
    let http_sock = http_sock.unwrap_or_else(|| usage());
    let mint_sock = mint_sock.unwrap_or_else(|| usage());
    let cookie_file = cookie_file.unwrap_or_else(|| usage());
    let wrap_pid_file = wrap_pid_file.unwrap_or_else(|| usage());
    let cookie = parse_cookie_hex(&fs::read_to_string(&cookie_file).expect("cookie")).expect("cookie");
    eprintln!(
        "[axis-channel] mint on {} http={}",
        mint_sock.display(),
        http_sock.display()
    );
    serve_mint(
        &mint_sock,
        &MintServer {
            http_sock,
            cookie,
            wrap_pid: 0,
            wrap_starttime: 0,
            wrap_pid_file: Some(wrap_pid_file),
        },
    )
    .expect("serve");
}

fn mint_cli(mut args: impl Iterator<Item = String>) {
    let mut mint_sock = None;
    let mut cookie_hex = None;
    while let Some(flag) = args.next() {
        let value = args.next().unwrap_or_else(|| usage());
        match flag.as_str() {
            "--mint-sock" => mint_sock = Some(PathBuf::from(value)),
            "--cookie" => cookie_hex = Some(value),
            _ => usage(),
        }
    }
    let mint_sock = mint_sock.unwrap_or_else(|| usage());
    let cookie = parse_cookie_hex(&cookie_hex.unwrap_or_else(|| usage())).expect("cookie");
    let fd = recv_minted_fd(&mint_sock, &cookie).expect("mint");
    let mut stream = UnixStream::from(fd);
    let mut body = Vec::new();
    io::stdin().read_to_end(&mut body).expect("stdin");
    if body.is_empty() {
        body.extend_from_slice(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    }
    stream.write_all(&body).expect("write");
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut out = Vec::new();
    stream.read_to_end(&mut out).expect("read");
    io::stdout().write_all(&out).expect("stdout");
}

fn tcp_get(mut args: impl Iterator<Item = String>) {
    let mut host = "127.0.0.1".to_string();
    let mut port: u16 = 13400;
    while let Some(flag) = args.next() {
        let value = args.next().unwrap_or_else(|| usage());
        match flag.as_str() {
            "--host" => host = value,
            "--port" => port = value.parse().expect("port"),
            _ => usage(),
        }
    }
    let mut stream = TcpStream::connect((host.as_str(), port)).expect("tcp connect");
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .expect("write");
    let _ = stream.shutdown(std::net::Shutdown::Write);
    io::copy(&mut stream, &mut io::stdout()).expect("read");
}

fn messages_probe(mut args: impl Iterator<Item = String>) {
    let mut host = "127.0.0.1".to_string();
    let mut port: u16 = 13400;
    while let Some(flag) = args.next() {
        let value = args.next().unwrap_or_else(|| usage());
        match flag.as_str() {
            "--host" => host = value,
            "--port" => port = value.parse().expect("port"),
            _ => usage(),
        }
    }
    let body = br#"{"model":"claude-sonnet-4.6","max_tokens":8,"messages":[{"role":"user","content":"ping"}]}"#;
    // The harness's own key, as Claude Code sends it: under the gateway's model
    // auth that is the session's token.
    let key = env::var("ANTHROPIC_API_KEY")
        .ok()
        .filter(|k| !k.is_empty() && !k.contains(&['\r', '\n'][..]))
        .map(|k| format!("x-api-key: {k}\r\n"))
        .unwrap_or_default();
    let request = format!(
        "POST /v1/messages HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nAccept: application/json\r\n{key}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut stream = TcpStream::connect((host.as_str(), port)).expect("tcp connect");
    stream.write_all(request.as_bytes()).expect("write headers");
    stream.write_all(body).expect("write body");
    let _ = stream.shutdown(std::net::Shutdown::Write);
    io::copy(&mut stream, &mut io::stdout()).expect("read");
}

fn connect_probe(mut args: impl Iterator<Item = String>) {
    let mut host = None;
    let mut port: Option<u16> = None;
    let mut timeout_ms: u64 = 3000;
    while let Some(flag) = args.next() {
        let value = args.next().unwrap_or_else(|| usage());
        match flag.as_str() {
            "--host" => host = Some(value),
            "--port" => port = Some(value.parse().expect("port")),
            "--timeout-ms" => timeout_ms = value.parse().expect("timeout-ms"),
            _ => usage(),
        }
    }
    let host = host.unwrap_or_else(|| usage());
    let port = port.unwrap_or_else(|| usage());
    let timeout = Duration::from_millis(timeout_ms);
    let addrs = match (host.as_str(), port).to_socket_addrs() {
        Ok(addrs) => addrs.collect::<Vec<_>>(),
        Err(error) => {
            eprintln!("resolve {host}: {error}");
            std::process::exit(1);
        }
    };
    if addrs.is_empty() {
        eprintln!("resolve {host}: no addresses");
        std::process::exit(1);
    }
    let mut last = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(_) => {
                println!("connect {host}:{port} ok");
                return;
            }
            Err(error) => last = Some(error),
        }
    }
    eprintln!(
        "connect {host}:{port} failed: {}",
        last.map_or_else(|| "unknown".into(), |e| e.to_string())
    );
    std::process::exit(1);
}

fn guest_proxy(mut args: impl Iterator<Item = String>) {
    let mut listen = "127.0.0.1:13400".to_string();
    let mut cid: u32 = 2;
    let mut port: u32 = HARNESS_VSOCK_PORT;
    while let Some(flag) = args.next() {
        let value = args.next().unwrap_or_else(|| usage());
        match flag.as_str() {
            "--listen" => listen = value,
            "--vsock-cid" => cid = value.parse().expect("cid"),
            "--vsock-port" => port = value.parse().expect("port"),
            _ => usage(),
        }
    }
    let listener = TcpListener::bind(&listen).expect("listen");
    eprintln!("[axis-channel] guest-proxy {listen} -> vsock cid {cid} port {port}");
    for incoming in listener.incoming() {
        let Ok(tcp) = incoming else { continue };
        thread::spawn(move || {
            if let Err(error) = proxy_one(tcp, cid, port) {
                eprintln!("[axis-channel] guest-proxy: {error}");
            }
        });
    }
}

fn proxy_one(tcp: TcpStream, cid: u32, port: u32) -> io::Result<()> {
    let vsock = vsock_connect(cid, port)?;
    tcp.set_nodelay(true)?;
    relay(OwnedFd::from(tcp), OwnedFd::from(vsock), HARNESS_CLOSED_GRACE)
}

/// How long the gateway's answer may take once the harness has closed its
/// side. Firecracker does not pass a half-close on to the host, so neither the
/// helper nor the gateway learns of it, and an answer the gateway keeps open
/// (an idle MCP event stream, which Claude Code drops every 6 minutes) would
/// hold the connection, and one of the helper's relay slots, until the gateway
/// next writes.
const HARNESS_CLOSED_GRACE: Duration = Duration::from_secs(10);

/// Copies between two sockets both ways. A direction that ends shuts down the
/// other socket's write side: the gateway closes an idle keep-alive
/// connection (Node's default is 5 s, less than a slow model's answer), and
/// the harness has to see that close then, not as a reset on its next request.
/// Once `a` (the harness) has ended, `b` gets `grace` to end too; then it is
/// shut down both ways, which the host does see.
fn relay(a: OwnedFd, b: OwnedFd, grace: Duration) -> io::Result<()> {
    let (mut a_rd, a_wr) = (fs::File::from(a.try_clone()?), fs::File::from(a));
    let b_end = b.try_clone()?;
    let (mut b_rd, b_wr) = (fs::File::from(b.try_clone()?), fs::File::from(b));
    let (down_done, down_ended) = mpsc::channel::<()>();
    let up = thread::spawn(move || {
        let copied = copy_then_shutdown(&mut a_rd, b_wr);
        if down_ended.recv_timeout(grace) == Err(mpsc::RecvTimeoutError::Timeout) {
            let _ = nix::sys::socket::shutdown(b_end.as_raw_fd(), nix::sys::socket::Shutdown::Both);
        }
        copied
    });
    let down = copy_then_shutdown(&mut b_rd, a_wr);
    let _ = down_done.send(());
    let up = up.join().unwrap_or_else(|_| Err(io::Error::other("relay thread panicked")));
    down.and(up)
}

fn copy_then_shutdown(from: &mut fs::File, mut to: fs::File) -> io::Result<()> {
    let copied = io::copy(from, &mut to);
    let _ = nix::sys::socket::shutdown(to.as_raw_fd(), nix::sys::socket::Shutdown::Write);
    copied.map(drop)
}

fn vsock_connect(cid: u32, port: u32) -> io::Result<std::fs::File> {
    // SAFETY: AF_VSOCK socket we create, connect, and own; `from_raw_fd` takes that fd.
    unsafe {
        let fd = libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut addr: libc::sockaddr_vm = std::mem::zeroed();
        addr.svm_family = u16::try_from(libc::AF_VSOCK).expect("AF_VSOCK fits sa_family_t");
        addr.svm_port = port;
        addr.svm_cid = cid;
        let rc = libc::connect(
            fd,
            std::ptr::addr_of!(addr).cast::<libc::sockaddr>(),
            u32::try_from(std::mem::size_of::<libc::sockaddr_vm>()).expect("sockaddr_vm fits socklen_t"),
        );
        if rc != 0 {
            let err = io::Error::last_os_error();
            libc::close(fd);
            return Err(err);
        }
        Ok(std::fs::File::from_raw_fd(fd))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A relay between a harness's socket pair and a gateway's, as guest-proxy
    /// runs one; returns the harness's and the gateway's ends.
    fn relayed() -> (UnixStream, UnixStream, thread::JoinHandle<io::Result<()>>) {
        relayed_within(HARNESS_CLOSED_GRACE)
    }

    fn relayed_within(grace: Duration) -> (UnixStream, UnixStream, thread::JoinHandle<io::Result<()>>) {
        let (harness, near) = UnixStream::pair().unwrap();
        let (far, gateway) = UnixStream::pair().unwrap();
        let relay = thread::spawn(move || relay(OwnedFd::from(near), OwnedFd::from(far), grace));
        for end in [&harness, &gateway] {
            end.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        }
        (harness, gateway, relay)
    }

    fn read_to_end(mut s: &UnixStream) -> Vec<u8> {
        let mut got = Vec::new();
        s.read_to_end(&mut got).expect("EOF within 2 s");
        got
    }

    #[test]
    fn a_gateway_that_closes_an_idle_connection_closes_the_harness_one() {
        let (harness, mut gateway, relay) = relayed();
        (&harness).write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
        let mut request = [0_u8; 18];
        gateway.read_exact(&mut request).unwrap();
        gateway.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        drop(gateway);
        assert_eq!(read_to_end(&harness), b"HTTP/1.1 200 OK\r\n\r\n");
        drop(harness);
        relay.join().unwrap().unwrap();
    }

    #[test]
    fn a_harness_that_half_closes_still_gets_the_answer() {
        let (harness, mut gateway, relay) = relayed();
        (&harness).write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
        harness.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(read_to_end(&gateway), b"GET / HTTP/1.1\r\n\r\n");
        gateway.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        drop(gateway);
        assert_eq!(read_to_end(&harness), b"HTTP/1.1 200 OK\r\n\r\n");
        relay.join().unwrap().unwrap();
    }

    #[test]
    fn a_harness_that_closes_ends_an_answer_the_gateway_keeps_open() {
        let (harness, mut gateway, relay) = relayed_within(Duration::from_millis(200));
        (&harness).write_all(b"GET /mcp HTTP/1.1\r\n\r\n").unwrap();
        let mut request = [0_u8; 21];
        gateway.read_exact(&mut request).unwrap();
        let head = b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\r\n";
        gateway.write_all(head).unwrap();
        let mut got = [0_u8; 52];
        (&harness).read_exact(&mut got).unwrap();
        assert_eq!(&got, head);
        drop(harness);
        thread::sleep(Duration::from_millis(50));
        assert!(!relay.is_finished(), "the answer gets its grace");
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !relay.is_finished() {
            assert!(std::time::Instant::now() < deadline, "the relay outlived the closed harness");
            thread::sleep(Duration::from_millis(10));
        }
        relay.join().unwrap().unwrap();
        assert!(
            gateway.write_all(b"data: late\n\n").is_err(),
            "closed both ways, as the host sees it"
        );
    }
}
