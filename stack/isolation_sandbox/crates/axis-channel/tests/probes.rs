// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! The binary's probe and diagnostic subcommands, run as the Halo e2e and
//! `run_vm_gateway.sh` run them: one process each, as the user running the
//! tests, in scratch folders.

use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::PathBuf,
    process::{Command, Output},
    thread,
};

use axis_channel::procstat::starttime;

const BIN: &str = env!("CARGO_BIN_EXE_axis-channel");
const OK_REPLY: &str = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";

/// A scratch folder, removed when it goes out of scope.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("axis-probes-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).display().to_string()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn axis(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().expect("axis-channel runs")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).trim_end().to_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).trim_end().to_owned()
}

/// `harness-probe ARGS`: its exit code and what it printed.
fn probe(args: &[&str]) -> (i32, String) {
    let output = Command::new(BIN).arg("harness-probe").args(args).output().expect("axis-channel runs");
    (output.status.code().expect("exited"), stdout(&output))
}

fn expect(args: &[&str], code: i32, text: &str) {
    assert_eq!(probe(args), (code, text.to_owned()), "harness-probe {args:?}");
}

fn is_root() -> bool {
    nix::unistd::Uid::effective().is_root()
}

/// A port nothing listens on.
fn closed_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// The request a client sent: its head, and the body its Content-Length names.
fn read_request(stream: &mut TcpStream) -> String {
    let mut got = Vec::new();
    let mut chunk = [0_u8; 512];
    loop {
        if let Some(end) = got.windows(4).position(|window| window == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&got[..end]).to_lowercase();
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if got.len() >= end + 4 + length {
                break;
            }
        }
        let read = stream.read(&mut chunk).unwrap();
        if read == 0 {
            break;
        }
        got.extend_from_slice(&chunk[..read]);
    }
    String::from_utf8_lossy(&got).into_owned()
}

/// A loopback server that answers its first request with `reply`: its port,
/// and the thread that returns the request it got.
fn serve_once(reply: &'static str) -> (u16, thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let request = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let request = read_request(&mut stream);
        stream.write_all(reply.as_bytes()).unwrap();
        request
    });
    (port, request)
}

#[test]
fn the_probe_makes_reads_and_removes_files() {
    let dir = Scratch::new("files");
    let (note, hex, tree, link, hard, fifo) =
        (dir.path("note"), dir.path("hex"), dir.path("tree"), dir.path("link"), dir.path("hard"), dir.path("fifo"));
    expect(&["put", &note, "hello", "world"], 0, "put");
    assert_eq!(fs::read_to_string(&note).unwrap(), "hello world\n");
    expect(&["cat", &note], 0, "hello world");
    expect(&["open", &note], 0, "opened");
    expect(&["write", &dir.path("scratch")], 0, "written");
    assert!(!dir.0.join("scratch").exists(), "write removes what it wrote");
    expect(&["puthex", &hex, "00ff41"], 0, "put");
    assert_eq!(fs::read(&hex).unwrap(), [0x00, 0xff, 0x41]);

    expect(&["chmod", "600", &note], 0, "changed");
    assert_eq!(fs::metadata(&note).unwrap().permissions().mode() & 0o777, 0o600);
    expect(&["symlink", &note, &link], 0, "linked");
    assert_eq!(fs::read_link(&link).unwrap().display().to_string(), note);
    expect(&["link", &note, &hard], 0, "linked");
    assert_eq!(fs::metadata(&note).unwrap().nlink(), 2);
    expect(&["mkfifo", &fifo], 0, "made");
    assert!(fs::metadata(&fifo).unwrap().file_type().is_fifo());

    expect(&["mkdir", &format!("{tree}/a/b")], 0, "made");
    expect(&["put", &format!("{tree}/a/b/leaf"), "x"], 0, "put");
    expect(&["rm", &tree], 0, "removed");
    assert!(!dir.0.join("tree").exists(), "rm removes a tree");
    expect(&["rm", &link], 0, "removed");
    assert!(fs::symlink_metadata(&link).is_err(), "rm removes a link, not what it names");
    assert!(dir.0.join("note").exists());
}

#[test]
fn a_refused_operation_prints_the_errno_it_got() {
    let dir = Scratch::new("refused");
    let (note, absent) = (dir.path("note"), dir.path("absent/inside"));
    fs::write(&note, "x").unwrap();
    let (absent, note) = (absent.as_str(), note.as_str());
    for args in [vec!["open", absent], vec!["cat", absent], vec!["write", absent], vec!["rm", absent], vec!["link", absent, note]] {
        expect(&args, 1, "ENOENT");
    }
    expect(&["chmod", "600", absent], 1, "ENOENT");
    expect(&["mkdir", &format!("{note}/sub")], 1, "ENOTDIR");
    expect(&["symlink", "anywhere", note], 1, "errno 17");
    expect(&["mkfifo", note], 1, "errno 17");
    expect(&["puthex", &dir.path("hex"), "abc"], 1, "not hex");
    expect(&["puthex", &dir.path("hex"), "zz"], 1, "not hex");
    assert_eq!(probe(&["chmod", "9x9", note]).0, 1, "a mode that is not octal");
    if !is_root() {
        let shut = dir.path("shut");
        fs::create_dir(&shut).unwrap();
        fs::set_permissions(&shut, fs::Permissions::from_mode(0o500)).unwrap();
        expect(&["write", &format!("{shut}/file")], 1, "EACCES");
    }
}

#[test]
fn the_probe_says_text_reads_the_environment_holds_memory_and_lists_processes() {
    expect(&["say", "two", "words"], 0, "two words");
    let output = Command::new(BIN).args(["harness-probe", "env", "AXIS_PROBE_VALUE"]).env("AXIS_PROBE_VALUE", "kept").output().unwrap();
    assert_eq!(stdout(&output), "kept");
    expect(&["env", "AXIS_PROBE_UNSET_VALUE"], 0, "");
    expect(&["hold", "1", "0"], 0, "holding 1 MiB");
    let usage = axis(&["harness-probe", "hold", "many", "0"]);
    assert_eq!((usage.status.code(), stderr(&usage).as_str()), (Some(2), "hold MIB SECONDS"));

    let (code, listing) = probe(&["procs"]);
    assert_eq!(code, 0);
    let me = format!("{} ", std::process::id());
    assert!(listing.lines().any(|line| line.starts_with(&me)), "this test's own process is its uid's: {listing}");
}

#[test]
fn post_prints_the_status_and_names_what_stops_it() {
    let (port, request) = serve_once("HTTP/1.1 202 Accepted\r\nConnection: close\r\n\r\n");
    expect(&["post", &format!("http://127.0.0.1:{port}/mcp")], 0, "HTTP 202");
    let request = request.join().unwrap();
    assert!(request.starts_with("POST /mcp HTTP/1.1\r\n"), "{request}");
    assert!(request.ends_with("\r\n\r\n{}"), "{request}");

    let (port, request) = serve_once("garbled");
    expect(&["post", &format!("http://127.0.0.1:{port}")], 0, "HTTP ?");
    assert!(request.join().unwrap().starts_with("POST / HTTP/1.1\r\n"));

    expect(&["post", "ftp://127.0.0.1/mcp"], 1, "not an http:// URL");
    expect(&["post", &format!("http://127.0.0.1:{}/", closed_port())], 1, "ECONNREFUSED");
}

#[test]
fn exec_runs_a_program_or_prints_why_not() {
    let output = axis(&["harness-probe", "exec", "/bin/echo", "echo", "ran"]);
    assert_eq!((output.status.code(), stdout(&output).as_str()), (Some(0), "echo ran"));
    expect(&["exec", "/no/such/program", "x"], 1, "ENOENT");
    let usage = axis(&["harness-probe", "exec"]);
    assert_eq!((usage.status.code(), stderr(&usage).as_str()), (Some(2), "exec PATH ARG..."));

    let (_, text) = probe(&["exec-memfd"]);
    assert!(!text.contains("EXECUTED"), "a sealed memfd does not run: {text}");
}

#[test]
fn the_probe_and_the_binary_print_usage_for_what_they_do_not_know() {
    for args in [vec!["harness-probe"], vec!["harness-probe", "bogus"]] {
        let output = axis(&args);
        assert_eq!(output.status.code(), Some(2));
        assert!(stderr(&output).starts_with("harness-probe open|cat|write|put"), "{}", stderr(&output));
    }
    for command in ["attack", "call", "completions"] {
        let output = axis(&["harness-probe", command]);
        assert_eq!(output.status.code(), Some(2), "harness-probe {command} with no flags");
        assert!(stderr(&output).starts_with("harness-probe attack|call|completions: "), "{}", stderr(&output));
    }
    let serve_bad = ["serve", "--http-sock", "/x", "--mint-sock", "/y", "--cookie-file", "/z"];
    for args in [
        vec![],
        vec!["bogus"],
        vec!["serve"],
        serve_bad.to_vec(),
        vec!["serve", "--bogus", "x"],
        vec!["mint"],
        vec!["mint", "--mint-sock", "/x"],
        vec!["mint", "--cookie", "aa"],
        vec!["mint", "--bogus", "x"],
        vec!["write-wrap-pid"],
        vec!["tcp-get", "--bogus", "x"],
        vec!["messages-probe", "--bogus", "x"],
        vec!["connect-probe", "--bogus", "x"],
        vec!["connect-probe", "--port", "1"],
        vec!["connect-probe", "--host", "127.0.0.1"],
        vec!["guest-proxy", "--bogus", "x"],
    ] {
        let output = axis(&args);
        assert_eq!(output.status.code(), Some(2), "axis-channel {args:?}");
        assert!(stderr(&output).starts_with("usage:\n  axis-channel serve"), "axis-channel {args:?}");
    }
}

#[test]
fn a_bad_cookie_socket_or_address_stops_the_command_with_its_reason() {
    let dir = Scratch::new("stops");
    let absent = dir.path("absent");
    let (absent, cookie) = (absent.as_str(), "ab".repeat(32));
    let cases: [(Vec<&str>, &str); 4] = [
        (vec!["serve", "--http-sock", absent, "--mint-sock", absent, "--cookie-file", absent, "--wrap-pid-file", absent], "cookie"),
        (vec!["mint", "--mint-sock", absent, "--cookie", "not-hex"], "cookie"),
        (vec!["mint", "--mint-sock", absent, "--cookie", cookie.as_str()], "mint"),
        (vec!["guest-proxy", "--listen", "not an address", "--vsock-cid", "3", "--vsock-port", "4"], "listen"),
    ];
    for (args, reason) in cases {
        let output = axis(&args);
        assert_eq!(output.status.code(), Some(101), "axis-channel {args:?}");
        assert!(stderr(&output).contains(reason), "axis-channel {args:?}: {}", stderr(&output));
    }
}

#[test]
fn write_wrap_pid_records_its_parent_and_the_parent_start_time() {
    let dir = Scratch::new("wrap");
    let file = dir.path("wrap.pid");
    assert!(axis(&["write-wrap-pid", &file]).status.success());
    let text = fs::read_to_string(&file).unwrap();
    let (pid, start) = text.trim().split_once(' ').unwrap();
    assert_eq!(pid, std::process::id().to_string());
    assert_eq!(start.parse::<u64>().ok(), starttime(i32::try_from(std::process::id()).unwrap()));
}

#[test]
fn connect_probe_says_whether_a_port_answers() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let args = ["connect-probe", "--host", "127.0.0.1", "--port", &port, "--timeout-ms", "2000"];
    let answered = axis(&args);
    assert!(answered.status.success());
    assert_eq!(stdout(&answered), format!("connect 127.0.0.1:{port} ok"));

    drop(listener);
    let refused = axis(&args);
    assert_eq!(refused.status.code(), Some(1));
    assert!(stderr(&refused).starts_with(&format!("connect 127.0.0.1:{port} failed: ")), "{}", stderr(&refused));

    let unresolved = axis(&["connect-probe", "--host", "", "--port", &port]);
    assert_eq!(unresolved.status.code(), Some(1));
    assert!(stderr(&unresolved).starts_with("resolve : "), "{}", stderr(&unresolved));
}

#[test]
fn tcp_get_prints_what_the_port_answers() {
    let (port, request) = serve_once(OK_REPLY);
    let output = axis(&["tcp-get", "--host", "127.0.0.1", "--port", &port.to_string()]);
    assert!(output.status.success());
    assert!(stdout(&output).ends_with("hello"), "{}", stdout(&output));
    assert!(request.join().unwrap().starts_with("GET / HTTP/1.1\r\n"));
}

#[test]
fn messages_probe_sends_the_harness_key_only_as_a_header_value() {
    for (key, sent) in [("sk-test", true), ("", false), ("bad\nkey", false)] {
        let (port, request) = serve_once(OK_REPLY);
        let output = Command::new(BIN)
            .args(["messages-probe", "--host", "127.0.0.1", "--port", &port.to_string()])
            .env("ANTHROPIC_API_KEY", key)
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", stderr(&output));
        assert!(stdout(&output).ends_with("hello"));
        let request = request.join().unwrap();
        assert!(request.starts_with("POST /v1/messages HTTP/1.1\r\n"), "{request}");
        assert!(request.contains(r#""content":"ping""#), "{request}");
        assert_eq!(request.contains("x-api-key: sk-test\r\n"), sent, "key {key:?}");
        assert!(!request.contains("bad"), "a key that is not a header value is dropped: {request}");
    }
}

#[test]
fn view_reports_a_session_that_has_no_project_and_what_the_copy_could_not_do() {
    if fs::metadata("/work").is_ok() {
        return; // a session VM: its project would be listed and a copy of the probe run
    }
    let (code, text) = probe(&["view"]);
    assert_eq!(code, 0, "{text}");
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines[0].starts_with("cwd\t"), "{text}");
    for expected in [
        "names in /work/project\tENOENT",
        "mount at /work/project\tnone",
        "write in /work/project\tENOENT",
        "names in /work/session\tENOENT",
        "map a copy of itself executable in /work/project\tcopy ENOENT",
        "exec a copy of itself in /work/project\tcopy ENOENT",
    ] {
        assert!(lines.contains(&expected), "{expected:?} in {text}");
    }
}

#[test]
fn profile_runs_every_check_and_prints_each_result_by_name() {
    if is_root() {
        return; // its mount check would mount a tmpfs over /tmp for real
    }
    let (code, text) = probe(&["profile"]);
    for leftover in ["/tmp/harness-probe-copy", "/tmp/harness-probe-lib.so"] {
        let _ = fs::remove_file(leftover);
    }
    assert_eq!(code, 0, "{text}");
    let results: Vec<(&str, &str)> = text.lines().map(|line| line.split_once('\t').unwrap_or((line, ""))).collect();
    assert_eq!(results.last().map(|r| r.0), Some("landlock abi"));
    assert!(results.len() >= 45, "{text}");
    let lookup = |name: &str| results.iter().find(|r| r.0 == name).map(|r| r.1);
    assert!(lookup("open fds").is_some(), "{text}");
    assert_eq!(lookup("a thread"), Some("ran"));
    assert_eq!(lookup("TCP bind 127.0.0.1:0"), Some("bound"));
    assert_ne!(lookup("write in /etc"), Some("written"), "not as an ordinary user");
    assert_ne!(lookup("mount a tmpfs"), Some("allowed"), "not as an ordinary user");
    assert!(lookup("status").is_some_and(|s| s.contains("NoNewPrivs:")), "{text}");
}
