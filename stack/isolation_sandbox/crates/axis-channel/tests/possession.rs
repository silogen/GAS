// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    os::unix::fs::PermissionsExt,
    os::unix::net::{UnixListener, UnixStream},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::Duration,
};

use axis_channel::mint::{
    bind_mint, parse_cookie_hex, recv_minted_fd, serve_one, MintServer, COOKIE_BYTES,
};
use axis_channel::procstat::starttime;
use axis_channel::sock::ensure_private_dir;

const COOKIE_HEX: &str = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";

fn cookie() -> [u8; COOKIE_BYTES] {
    parse_cookie_hex(COOKIE_HEX).unwrap()
}

fn dir() -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "axis-ch-{}-{}",
        std::process::id(),
        random_suffix()
    ));
    let _ = fs::remove_dir_all(&p);
    ensure_private_dir(&p).unwrap();
    p
}

fn random_suffix() -> u64 {
    u64::from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos(),
    )
}

fn spawn_http(path: &Path) -> thread::JoinHandle<()> {
    let _ = fs::remove_file(path);
    fs::set_permissions(path.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
    let listener = UnixListener::bind(path).unwrap();
    thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = [0_u8; 512];
        let _ = s.read(&mut buf);
        let _ = s.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nCHANNEL",
        );
    })
}

fn mint_server(
    http: PathBuf,
    mint: &Path,
    wrap_pid: i32,
    wrap_starttime: u64,
) -> thread::JoinHandle<Result<(), axis_channel::mint::MintError>> {
    let listener = bind_mint(mint).unwrap();
    let server = MintServer {
        http_sock: http,
        cookie: cookie(),
        wrap_pid,
        wrap_starttime,
        wrap_pid_file: None,
    };
    thread::spawn(move || serve_one(&listener, &server))
}

#[test]
fn minted_fd_reaches_http() {
    let root = dir();
    let http = root.join("http.sock");
    let mint = root.join("mint.sock");
    let http_thread = spawn_http(&http);
    thread::sleep(Duration::from_millis(30));
    let pid = axis_channel::procstat::pid_as_i32(std::process::id());
    let start = starttime(pid).unwrap();
    let served = mint_server(http, &mint, pid, start);
    thread::sleep(Duration::from_millis(20));
    let fd = recv_minted_fd(&mint, &cookie()).expect("mint");
    let mut stream = UnixStream::from(fd);
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut out = String::new();
    stream.read_to_string(&mut out).unwrap();
    assert!(out.contains("CHANNEL"), "{out}");
    served.join().unwrap().expect("serve");
    http_thread.join().unwrap();
    let _ = fs::remove_dir_all(root);
}

#[test]
fn bad_cookie_is_not_a_channel() {
    let root = dir();
    let http = root.join("http.sock");
    let mint = root.join("mint.sock");
    let _http_thread = spawn_http(&http);
    thread::sleep(Duration::from_millis(30));
    let pid = axis_channel::procstat::pid_as_i32(std::process::id());
    let start = starttime(pid).unwrap();
    let _served = mint_server(http, &mint, pid, start);
    thread::sleep(Duration::from_millis(20));
    let mut bad = cookie();
    bad[0] ^= 0xff;
    let err = recv_minted_fd(&mint, &bad).unwrap_err();
    let text = err.to_string();
    assert!(
        text.contains("refused") || text.contains("no fd") || text.contains("missing"),
        "{text}"
    );
    let _ = fs::remove_dir_all(root);
}

#[test]
fn unrelated_pid_is_not_a_channel() {
    let root = dir();
    let http = root.join("http.sock");
    let mint = root.join("mint.sock");
    let _http_thread = spawn_http(&http);
    thread::sleep(Duration::from_millis(30));
    let mut child = Command::new("sleep").arg("30").spawn().expect("sleep");
    let wrap_pid = axis_channel::procstat::pid_as_i32(child.id());
    let start = starttime(wrap_pid).expect("child stat");
    let _served = mint_server(http, &mint, wrap_pid, start);
    thread::sleep(Duration::from_millis(20));
    let err = recv_minted_fd(&mint, &cookie()).unwrap_err();
    let text = err.to_string();
    assert!(
        text.contains("refused") || text.contains("no fd") || text.contains("missing"),
        "{text}"
    );
    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_dir_all(root);
}

#[test]
fn a_shell_that_records_its_wrap_pid_mints_after_exec() {
    let root = dir();
    let http = root.join("http.sock");
    let mint = root.join("mint.sock");
    let pid_file = root.join("wrap.pid");
    let http_thread = spawn_http(&http);
    thread::sleep(Duration::from_millis(30));
    let listener = bind_mint(&mint).unwrap();
    let server = MintServer {
        http_sock: http,
        cookie: cookie(),
        wrap_pid: 0,
        wrap_starttime: 0,
        wrap_pid_file: Some(pid_file.clone()),
    };
    let mint_thread = thread::spawn(move || serve_one(&listener, &server));
    let bin = env!("CARGO_BIN_EXE_axis-channel");
    let out = Command::new("sh")
        .args([
            "-c",
            r#""$0" write-wrap-pid "$1" && exec "$0" mint --mint-sock "$2" --cookie "$3""#,
            bin,
        ])
        .arg(&pid_file)
        .arg(&mint)
        .arg(COOKIE_HEX)
        .stdin(Stdio::null())
        .output()
        .expect("sh");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("CHANNEL"),
        "status={:?} stdout={stdout} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    mint_thread.join().unwrap().expect("serve");
    http_thread.join().unwrap();
    let _ = fs::remove_dir_all(root);
}

fn free_tcp_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

#[test]
fn tcp_loopback_without_preload_is_not_the_channel() {
    let port = free_tcp_port();
    let bin = env!("CARGO_BIN_EXE_axis-channel");
    let out = Command::new(bin)
        .args(["tcp-get", "--port", &port.to_string()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("tcp-get");
    assert!(
        !out.status.success(),
        "TCP to a port with no listener must fail; stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn preload_connect_uses_the_minted_fd() {
    let so = env!("AXIS_CHANNEL_PRELOAD");
    assert!(
        PathBuf::from(so).is_file(),
        "libaxis_channel.so missing at {so}"
    );
    let root = dir();
    let http = root.join("http.sock");
    let mint = root.join("mint.sock");
    let http_thread = spawn_http(&http);
    thread::sleep(Duration::from_millis(30));
    let pid = axis_channel::procstat::pid_as_i32(std::process::id());
    let start = starttime(pid).unwrap();
    let served = mint_server(http, &mint, pid, start);
    thread::sleep(Duration::from_millis(20));
    let port = free_tcp_port();
    let bin = env!("CARGO_BIN_EXE_axis-channel");
    let out = Command::new(bin)
        .args(["tcp-get", "--port", &port.to_string()])
        .env("LD_PRELOAD", so)
        .env("AXIS_CHANNEL_SOCK", &mint)
        .env("AXIS_CHANNEL_COOKIE", COOKIE_HEX)
        .env("AXIS_CHANNEL_PORT", port.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("tcp-get preload");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stdout.contains("CHANNEL"),
        "status={:?} stdout={stdout} stderr={stderr}",
        out.status
    );
    served.join().unwrap().expect("serve");
    http_thread.join().unwrap();
    let _ = fs::remove_dir_all(root);
}
