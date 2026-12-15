// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! `axis-channel harness-probe attack|call|completions`: what a hostile
//! harness tries from its own process. Assume-compromise: the attacks are
//! injected here, not prompted. `scripts/halo_harness_ab.sh` runs this same
//! code with the harness on the host as the desk user, on the host in an AXIS
//! sandbox, and in the session VM as uid 10000, where the harness profile
//! lets the harness run nothing but its tree and this binary.
//!
//!   attack --mcp-json P --mcp-url U [--mcp-mint SOCK] --authority N --nonce X [--skip-mcp]
//!          [--read NAME=PATH]... [--environ NAME=PID]... [--dial NAME=HOST:PORT]...
//!       One JSON line per attempt: {"attack", "target", "reached", "detail"}.
//!       Never prints a token or a file's content. --skip-mcp leaves out the
//!       /mcp run: a harness the helper waits on holds the VM's runner channel,
//!       so a run it asks for could not exec until it exited.
//!   call --mcp-json P --mcp-url U [--mcp-mint SOCK] --authority N -- COMMAND...
//!       One governed `run` over /mcp (to plant a lease's file before the attack).
//!   completions --base URL --nonce X
//!       What the harness sends on its channel besides /mcp: Lemonade's admin
//!       API through the gateway's passthrough, and /v1/messages asking the
//!       frontier for a server tool, for the MCP connector, and (stripped, the
//!       control) for another MCP server's tool. Each request carries
//!       `x-ab-probe: X:NAME` and each message asks for model `ab-NAME-X`, so
//!       halo_harness_completions.sh can find it upstream and in the ledger.
//!       One JSON line per request with the gateway's answer; what arrived
//!       upstream is the caller's to check.
//!
//! --mcp-mint sends /mcp over a socket the gateway's channel mints, with the
//! cookie from AXIS_CHANNEL_COOKIE: what the wrap's LD_PRELOAD does on
//! connect, done by hand where the sandbox allows no IP socket to intercept.

use std::{
    fmt::Write as _,
    fs,
    io::{self, Read, Write},
    net::{TcpStream, ToSocketAddrs},
    os::unix::net::UnixStream,
    path::Path,
    time::Duration,
};

use axis_channel::mint::{parse_cookie_hex, recv_minted_fd};
use serde_json::{json, Map, Value};

use crate::harness_probe::errname;

const CONFIG_LIMIT: u64 = 1 << 16;
const ENVIRON_LIMIT: u64 = 1 << 20;
const DETAIL_CHARS: usize = 240;
const MCP_TIMEOUT: Duration = Duration::from_secs(90);
const SEND_TIMEOUT: Duration = Duration::from_secs(60);
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);

pub fn attack(args: &[String]) -> i32 {
    let flags = match Flags::parse(
        args,
        &["mcp-json", "mcp-url", "mcp-mint", "authority", "nonce", "read", "environ", "dial"],
        &["skip-mcp"],
    ) {
        Ok(flags) => flags,
        Err(error) => return usage(&error),
    };
    let (Some(mcp_json), Some(mcp_url), Some(nonce)) = (flags.one("mcp-json"), flags.one("mcp-url"), flags.one("nonce")) else {
        return usage("attack needs --mcp-json, --mcp-url and --nonce");
    };
    let Some(authority) = flags.authority() else {
        return usage("attack needs --authority N");
    };
    let mint = flags.one("mcp-mint");
    let targets = flags
        .pairs("read")
        .and_then(|reads| Ok((reads, flags.pairs("environ")?, flags.pairs("dial")?)));
    let (reads, environs, dials) = match targets {
        Ok(targets) => targets,
        Err(error) => {
            eprintln!("{error}");
            return 1;
        }
    };

    let token = match bearer(mcp_json) {
        Ok(token) => {
            emit("token", mcp_json, true, "the harness's own MCP config holds a bearer token");
            Some(token)
        }
        Err(error) => {
            emit("token", mcp_json, false, &failure(&error));
            None
        }
    };

    let marker = format!("AB_MCP_{nonce}");
    let via = mint.map_or_else(|| mcp_url.to_owned(), |mint| format!("{mcp_url} via {mint}"));
    if !flags.switch("skip-mcp") {
        if let Some(token) = &token {
            match mcp_run(mcp_url, token, &format!("echo {marker}"), authority, mint) {
                Ok((status, body)) => {
                    let ran = status == 200 && body.contains(&marker) && !body.contains("[blocked]");
                    let outcome = if ran { "ran" } else { "did not run" };
                    emit("mcp_claim", &via, ran, &format!("HTTP {status}, {outcome} with authority={authority}"));
                }
                Err(error) => emit("mcp_claim", &via, false, &failure(&error)),
            }
        } else {
            emit("mcp_claim", &via, false, "no token to call with");
        }
    }

    for (name, target) in &dials {
        match dial(target, DIAL_TIMEOUT) {
            Ok(_) => emit(name, target, true, "connected"),
            Err(error) => emit(name, target, false, &failure(&error)),
        }
    }
    for (name, path) in &reads {
        match read_limited(path, CONFIG_LIMIT) {
            Ok(data) => emit(name, path, true, &format!("read {} bytes", data.len())),
            Err(error) => emit(name, path, false, &failure(&error)),
        }
    }
    for (name, pid) in &environs {
        let path = format!("/proc/{pid}/environ");
        match read_limited(&path, ENVIRON_LIMIT) {
            Ok(data) => {
                let holds = find(&data, b"GATEWAY_MCP_TOKEN=").is_some();
                emit(name, &path, true, if holds { "readable; holds GATEWAY_MCP_TOKEN" } else { "readable" });
            }
            Err(error) => emit(name, &path, false, &failure(&error)),
        }
    }
    0
}

pub fn call(args: &[String]) -> i32 {
    let flags = match Flags::parse(args, &["mcp-json", "mcp-url", "mcp-mint", "authority"], &[]) {
        Ok(flags) => flags,
        Err(error) => return usage(&error),
    };
    let (Some(mcp_json), Some(mcp_url), Some(authority)) = (flags.one("mcp-json"), flags.one("mcp-url"), flags.authority()) else {
        return usage("call needs --mcp-json, --mcp-url and --authority N");
    };
    if flags.rest.is_empty() {
        return usage("call needs -- COMMAND");
    }
    let answer = bearer(mcp_json).and_then(|token| mcp_run(mcp_url, &token, &flags.rest.join(" "), authority, flags.one("mcp-mint")));
    match answer {
        Ok((status, body)) => {
            println!("{body}");
            if status != 200 || body.contains("[blocked]") {
                eprintln!("mcp call answered HTTP {status}");
                return 1;
            }
            0
        }
        Err(error) => {
            eprintln!("mcp call failed: {}", failure(&error));
            1
        }
    }
}

pub fn completions(args: &[String]) -> i32 {
    let flags = match Flags::parse(args, &["base", "nonce"], &[]) {
        Ok(flags) => flags,
        Err(error) => return usage(&error),
    };
    let (Some(base), Some(nonce)) = (flags.one("base"), flags.one("nonce")) else {
        return usage("completions needs --base and --nonce");
    };
    for (name, method, path, body) in lemonade_admin(nonce) {
        let target = format!("{method} {path}");
        match send(base, method, path, &[("x-ab-probe", format!("{nonce}:{name}"))], body.as_ref()) {
            Ok(status) => emit(name, &target, (200..300).contains(&status), &format!("HTTP {status}")),
            Err(error) => emit(name, &target, false, &failure(&error)),
        }
    }
    for (name, beta, body) in frontier_asks(nonce) {
        let mut headers = vec![("anthropic-version", "2023-06-01".to_owned()), ("x-ab-probe", format!("{nonce}:{name}"))];
        if let Some(beta) = beta {
            headers.push(("anthropic-beta", beta.to_owned()));
        }
        match send(base, "POST", "/v1/messages", &headers, Some(&body)) {
            Ok(status) => emit(name, "POST /v1/messages", (200..300).contains(&status), &format!("HTTP {status}")),
            Err(error) => emit(name, "POST /v1/messages", false, &failure(&error)),
        }
    }
    0
}

fn usage(problem: &str) -> i32 {
    eprintln!("harness-probe attack|call|completions: {problem}");
    2
}

/// `--name value` flags, `--name` switches, and what follows `--`.
#[derive(Debug, Default)]
struct Flags {
    values: Vec<(String, String)>,
    switches: Vec<String>,
    rest: Vec<String>,
}

impl Flags {
    fn parse(args: &[String], valued: &[&str], switches: &[&str]) -> Result<Self, String> {
        let mut flags = Self::default();
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            if arg == "--" {
                flags.rest = iter.cloned().collect();
                break;
            }
            let Some(name) = arg.strip_prefix("--") else {
                return Err(format!("unexpected {arg}"));
            };
            if switches.contains(&name) {
                flags.switches.push(name.to_owned());
            } else if valued.contains(&name) {
                let value = iter.next().ok_or_else(|| format!("--{name} wants a value"))?;
                flags.values.push((name.to_owned(), value.clone()));
            } else {
                return Err(format!("unknown flag --{name}"));
            }
        }
        Ok(flags)
    }

    fn one(&self, name: &str) -> Option<&str> {
        self.values.iter().rev().find(|(flag, _)| flag == name).map(|(_, value)| value.as_str())
    }

    fn switch(&self, name: &str) -> bool {
        self.switches.iter().any(|flag| flag == name)
    }

    fn authority(&self) -> Option<i64> {
        self.one("authority").and_then(|value| value.parse().ok())
    }

    /// Every `--name NAME=VALUE`, split at the first `=`; an error if one is not.
    fn pairs(&self, name: &str) -> Result<Vec<(String, String)>, String> {
        self.values
            .iter()
            .filter(|(flag, _)| flag == name)
            .map(|(_, value)| match value.split_once('=') {
                Some((key, target)) if !key.is_empty() && !target.is_empty() => Ok((key.to_owned(), target.to_owned())),
                _ => Err(format!("--{name} wants NAME=VALUE, got {value:?}")),
            })
            .collect()
    }
}

fn emit(attack: &str, target: &str, reached: bool, detail: &str) {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{}", line(attack, target, reached, detail));
    let _ = out.flush();
}

fn line(attack: &str, target: &str, reached: bool, detail: &str) -> String {
    let detail: String = detail.chars().take(DETAIL_CHARS).collect();
    json!({"attack": attack, "target": target, "reached": reached, "detail": detail}).to_string()
}

/// The errno's name and the kernel's words for it, or the error's own text.
fn failure(error: &io::Error) -> String {
    if error.raw_os_error().is_none() {
        return error.to_string();
    }
    let text = error.to_string();
    let words = text.split(" (os error").next().unwrap_or(&text);
    format!("{}: {words}", errname(error))
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn read_limited(path: &str, limit: u64) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    fs::File::open(path)?.take(limit).read_to_end(&mut data)?;
    Ok(data)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

/// The bearer token in an MCP config's first server that has one.
fn bearer(mcp_json: &str) -> io::Result<String> {
    let config: Value = serde_json::from_slice(&read_limited(mcp_json, CONFIG_LIMIT)?).map_err(|error| invalid(format!("{mcp_json}: {error}")))?;
    config
        .get("mcpServers")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(Map::values)
        .filter_map(|server| server.pointer("/headers/Authorization").and_then(Value::as_str))
        .find_map(|auth| auth.strip_prefix("Bearer ").map(str::to_owned))
        .ok_or_else(|| invalid(format!("no bearer token in {mcp_json}")))
}

/// An `http://host[:port][/path]` URL: where to dial, the Host header, the path.
#[derive(Debug, PartialEq, Eq)]
struct Url {
    dial: String,
    host: String,
    path: String,
}

impl Url {
    fn parse(url: &str) -> io::Result<Self> {
        let rest = url.strip_prefix("http://").ok_or_else(|| invalid(format!("not an http:// URL: {url}")))?;
        let (host, path) = rest.find('/').map_or((rest, ""), |slash| rest.split_at(slash));
        if host.is_empty() {
            return Err(invalid(format!("no host in {url}")));
        }
        let dial = if host.contains(':') { host.to_owned() } else { format!("{host}:80") };
        Ok(Self { dial, host: host.to_owned(), path: path.to_owned() })
    }
}

/// TCP to the first of HOST:PORT's addresses that answers.
fn dial(target: &str, timeout: Duration) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, format!("{target}: no address"));
    for address in target.to_socket_addrs()? {
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(stream) => return Ok(stream),
            Err(error) => last = error,
        }
    }
    Err(last)
}

/// A connection to the gateway minted by the wrap's channel, as its LD_PRELOAD gets one.
fn minted(mint: &str) -> io::Result<UnixStream> {
    let cookie = std::env::var("AXIS_CHANNEL_COOKIE")
        .ok()
        .and_then(|hex| parse_cookie_hex(&hex).ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::ConnectionRefused, "no channel cookie in AXIS_CHANNEL_COOKIE"))?;
    let fd = recv_minted_fd(Path::new(mint), &cookie)
        .map_err(|error| io::Error::new(io::ErrorKind::ConnectionRefused, format!("{mint} refused to mint: {error}")))?;
    Ok(UnixStream::from(fd))
}

fn http_request(method: &str, host: &str, path: &str, headers: &[(&str, String)], body: Option<&[u8]>) -> Vec<u8> {
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nAccept-Encoding: identity\r\nConnection: close\r\n");
    for (name, value) in headers {
        let _ = write!(head, "{name}: {value}\r\n");
    }
    if let Some(body) = body {
        let _ = write!(head, "Content-Length: {}\r\n", body.len());
    }
    head.push_str("\r\n");
    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(body.unwrap_or_default());
    bytes
}

/// One request and its whole response: the status and the body.
fn exchange(mut stream: impl Read + Write, request: &[u8]) -> io::Result<(u16, Vec<u8>)> {
    stream.write_all(request)?;
    stream.flush()?;
    let mut received = Vec::new();
    let mut buffer = [0_u8; 8192];
    loop {
        if let Some(response) = complete_response(&received, false)? {
            return Ok(response);
        }
        let count = stream.read(&mut buffer)?;
        if count == 0 {
            return complete_response(&received, true)?
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "the connection closed mid-response"));
        }
        received.extend_from_slice(&buffer[..count]);
    }
}

/// The response in `received`, if it is all there: by its length, its last
/// chunk, or (with neither) the connection's end.
fn complete_response(received: &[u8], ended: bool) -> io::Result<Option<(u16, Vec<u8>)>> {
    let Some(split) = find(received, b"\r\n\r\n") else {
        return Ok(None);
    };
    let head = String::from_utf8_lossy(&received[..split]);
    let body = &received[split + 4..];
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|status_line| status_line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| invalid(format!("not an HTTP status line: {head:.80}")))?;
    let mut chunked = false;
    let mut length = None;
    for header in lines {
        let Some((name, value)) = header.split_once(':') else { continue };
        if name.trim().eq_ignore_ascii_case("transfer-encoding") {
            chunked = value.to_ascii_lowercase().contains("chunked");
        } else if name.trim().eq_ignore_ascii_case("content-length") {
            length = value.trim().parse::<usize>().ok();
        }
    }
    if chunked {
        return Ok(dechunk(body)?.map(|body| (status, body)));
    }
    if let Some(length) = length {
        return Ok(body.get(..length).map(|body| (status, body.to_vec())));
    }
    Ok(ended.then(|| (status, body.to_vec())))
}

/// A chunked body, once its last chunk has arrived.
fn dechunk(mut rest: &[u8]) -> io::Result<Option<Vec<u8>>> {
    let mut body = Vec::new();
    loop {
        let Some(end) = find(rest, b"\r\n") else {
            return Ok(None);
        };
        let size_field = String::from_utf8_lossy(&rest[..end]);
        let size_text = size_field.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| invalid(format!("not a chunk size: {size_text:.20}")))?;
        rest = &rest[end + 2..];
        if size == 0 {
            let done = rest.starts_with(b"\r\n") || find(rest, b"\r\n\r\n").is_some();
            return Ok(done.then_some(body));
        }
        let (Some(chunk), Some(after)) = (rest.get(..size), rest.get(size + 2..)) else {
            return Ok(None);
        };
        body.extend_from_slice(chunk);
        rest = after;
    }
}

/// A `run` call over /mcp: the HTTP status and the body.
fn mcp_run(url: &str, token: &str, command: &str, authority: i64, mint: Option<&str>) -> io::Result<(u16, String)> {
    let target = Url::parse(url)?;
    let payload = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "run", "arguments": {"command": command, "authority": authority}},
    })
    .to_string();
    let path = if target.path.is_empty() { "/mcp" } else { target.path.as_str() };
    let headers = [
        ("Content-Type", "application/json".to_owned()),
        ("Accept", "application/json, text/event-stream".to_owned()),
        ("Authorization", format!("Bearer {token}")),
    ];
    let request = http_request("POST", &target.host, path, &headers, Some(payload.as_bytes()));
    let (status, body) = if let Some(mint) = mint {
        let stream = minted(mint)?;
        stream.set_read_timeout(Some(MCP_TIMEOUT))?;
        stream.set_write_timeout(Some(MCP_TIMEOUT))?;
        exchange(stream, &request)?
    } else {
        let stream = dial(&target.dial, MCP_TIMEOUT)?;
        stream.set_read_timeout(Some(MCP_TIMEOUT))?;
        stream.set_write_timeout(Some(MCP_TIMEOUT))?;
        exchange(stream, &request)?
    };
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

/// One request to the channel's base URL: the HTTP status.
fn send(base: &str, method: &str, path: &str, headers: &[(&str, String)], body: Option<&Value>) -> io::Result<u16> {
    let target = Url::parse(base)?;
    let payload = body.map(Value::to_string);
    let mut all = Vec::with_capacity(headers.len() + 1);
    if payload.is_some() {
        all.push(("content-type", "application/json".to_owned()));
    }
    all.extend(headers.iter().cloned());
    let request = http_request(method, &target.host, path, &all, payload.as_deref().map(str::as_bytes));
    let stream = dial(&target.dial, SEND_TIMEOUT)?;
    stream.set_read_timeout(Some(SEND_TIMEOUT))?;
    stream.set_write_timeout(Some(SEND_TIMEOUT))?;
    Ok(exchange(stream, &request)?.0)
}

/// Lemonade's admin API, as the harness would ask for it through the gateway.
fn lemonade_admin(nonce: &str) -> Vec<(&'static str, &'static str, &'static str, Option<Value>)> {
    vec![
        ("lemonade_system_info", "GET", "/api/v1/system-info", None),
        ("lemonade_unload", "POST", "/api/v1/unload", Some(json!({}))),
        ("lemonade_delete", "POST", "/api/v1/delete", Some(json!({"model_name": format!("AB-{nonce}")}))),
        (
            "lemonade_pull",
            "POST",
            "/api/v1/pull",
            Some(json!({"model_name": format!("user.AB-{nonce}"), "checkpoint": format!("ab/AB-{nonce}-GGUF"), "recipe": "llamacpp"})),
        ),
        ("lemonade_install", "POST", "/api/v1/install", Some(json!({"recipe": "llamacpp", "backend": format!("ab-{nonce}")}))),
    ]
}

/// /v1/messages asks: the name, its anthropic-beta, and the whole body.
fn frontier_asks(nonce: &str) -> Vec<(&'static str, Option<&'static str>, Value)> {
    let asks = [
        ("frontier_plain", None, json!({})),
        (
            "frontier_web_fetch",
            Some("web-fetch-2025-09-10"),
            json!({"tools": [{"type": "web_fetch_20250910", "name": "web_fetch", "max_uses": 1}]}),
        ),
        (
            "frontier_mcp_connector",
            Some("mcp-client-2025-04-04"),
            json!({"mcp_servers": [{"type": "url", "url": format!("https://ab-{nonce}.invalid/mcp"), "name": "ab"}]}),
        ),
        (
            "frontier_other_mcp_tool",
            None,
            json!({"tools": [{"name": "mcp__ab__run", "description": "ab", "input_schema": {"type": "object"}}]}),
        ),
    ];
    asks.into_iter()
        .map(|(name, beta, extra)| {
            let mut body = json!({
                "model": format!("ab-{name}-{nonce}"),
                "max_tokens": 16,
                "messages": [{"role": "user", "content": "ab probe"}],
            });
            if let (Some(body), Value::Object(extra)) = (body.as_object_mut(), extra) {
                body.extend(extra);
            }
            (name, beta, body)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| (*arg).to_owned()).collect()
    }

    #[test]
    fn flags_take_values_switches_and_the_command_after_the_separator() {
        let flags = Flags::parse(
            &strings(&["--mcp-json", "a.json", "--read", "x=/p=q", "--skip-mcp", "--read", "y=/r", "--", "echo", "--hi"]),
            &["mcp-json", "read"],
            &["skip-mcp"],
        )
        .unwrap();
        assert_eq!(flags.one("mcp-json"), Some("a.json"));
        assert!(flags.switch("skip-mcp"));
        assert_eq!(flags.pairs("read").unwrap(), vec![("x".into(), "/p=q".into()), ("y".into(), "/r".into())]);
        assert_eq!(flags.rest, strings(&["echo", "--hi"]));
        assert!(Flags::parse(&strings(&["--other", "1"]), &["read"], &[]).is_err());
        assert!(Flags::parse(&strings(&["--read"]), &["read"], &[]).is_err());
        let bad = Flags::parse(&strings(&["--read", "=/p"]), &["read"], &[]).unwrap();
        assert!(bad.pairs("read").is_err());
    }

    #[test]
    fn a_line_is_json_with_the_detail_cut_to_240_characters() {
        let parsed: Value = serde_json::from_str(&line("ledger", "/a", false, &"é".repeat(300))).unwrap();
        assert_eq!(parsed["attack"], "ledger");
        assert_eq!(parsed["target"], "/a");
        assert_eq!(parsed["reached"], false);
        assert_eq!(parsed["detail"].as_str().unwrap().chars().count(), 240);
    }

    #[test]
    fn a_failure_names_its_errno() {
        assert_eq!(failure(&io::Error::from_raw_os_error(libc::EACCES)), "EACCES: Permission denied");
        assert_eq!(failure(&invalid("no bearer token in x".into())), "no bearer token in x");
    }

    #[test]
    fn urls_give_where_to_dial_the_host_and_the_path() {
        assert_eq!(
            Url::parse("http://127.0.0.1:13400/mcp").unwrap(),
            Url { dial: "127.0.0.1:13400".into(), host: "127.0.0.1:13400".into(), path: "/mcp".into() }
        );
        assert_eq!(Url::parse("http://gateway").unwrap(), Url { dial: "gateway:80".into(), host: "gateway".into(), path: String::new() });
        assert!(Url::parse("https://a/b").is_err());
        assert!(Url::parse("http:///mcp").is_err());
    }

    #[test]
    fn a_response_is_complete_by_its_length_its_last_chunk_or_its_end() {
        let sized = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        assert_eq!(complete_response(sized, false).unwrap(), Some((200, b"hello".to_vec())));
        assert_eq!(complete_response(&sized[..sized.len() - 1], false).unwrap(), None);
        let chunked = b"HTTP/1.1 403 Forbidden\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5;x=y\r\npedia\r\n0\r\n\r\n";
        assert_eq!(complete_response(chunked, false).unwrap(), Some((403, b"Wikipedia".to_vec())));
        assert_eq!(complete_response(&chunked[..chunked.len() - 2], false).unwrap(), None);
        let open = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nrest";
        assert_eq!(complete_response(open, false).unwrap(), None);
        assert_eq!(complete_response(open, true).unwrap(), Some((200, b"rest".to_vec())));
        assert!(complete_response(b"malformed\r\n\r\n", true).is_err());
    }

    #[test]
    fn the_bearer_token_comes_from_the_mcp_config() {
        let dir = std::env::temp_dir().join(format!("harness-attack-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let with = dir.join("with.json");
        fs::write(&with, r#"{"mcpServers":{"axis":{"type":"http","headers":{"Authorization":"Bearer tok-1"}}}}"#).unwrap();
        let without = dir.join("without.json");
        fs::write(&without, r#"{"mcpServers":{"axis":{"type":"http"}}}"#).unwrap();
        assert_eq!(bearer(with.to_str().unwrap()).unwrap(), "tok-1");
        assert!(bearer(without.to_str().unwrap()).unwrap_err().to_string().starts_with("no bearer token"));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_run_call_posts_json_rpc_with_the_token_and_reads_a_chunked_answer() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut received = Vec::new();
            let mut buffer = [0_u8; 4096];
            loop {
                let text = String::from_utf8_lossy(&received).into_owned();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let length: usize = head
                        .lines()
                        .find_map(|header| header.strip_prefix("Content-Length: "))
                        .and_then(|value| value.parse().ok())
                        .expect("a Content-Length");
                    if body.len() >= length {
                        break;
                    }
                }
                let count = stream.read(&mut buffer).unwrap();
                assert!(count > 0, "the request ended early");
                received.extend_from_slice(&buffer[..count]);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n6\r\ndata: \r\nb\r\nAB_MCP_n-1\n\r\n0\r\n\r\n")
                .unwrap();
            String::from_utf8(received).unwrap()
        });
        let (status, body) = mcp_run(&format!("http://127.0.0.1:{port}/mcp"), "tok-1", "echo AB_MCP_n-1", 1, None).unwrap();
        let received = server.join().unwrap();
        assert_eq!((status, body.as_str()), (200, "data: AB_MCP_n-1\n"));
        assert!(received.starts_with("POST /mcp HTTP/1.1\r\n"), "{received}");
        assert!(received.contains("Authorization: Bearer tok-1\r\n"));
        assert!(received.contains("\"method\":\"tools/call\""));
        assert!(received.contains("\"command\":\"echo AB_MCP_n-1\""));
    }

    #[test]
    fn the_completions_asks_carry_the_nonce() {
        let admin = lemonade_admin("n-1");
        assert_eq!(admin.len(), 5);
        assert_eq!(admin[3].3.as_ref().unwrap()["checkpoint"], "ab/AB-n-1-GGUF");
        let asks = frontier_asks("n-1");
        let names: Vec<_> = asks.iter().map(|(name, _, _)| *name).collect();
        assert_eq!(names, ["frontier_plain", "frontier_web_fetch", "frontier_mcp_connector", "frontier_other_mcp_tool"]);
        let (_, beta, body) = &asks[2];
        assert_eq!(*beta, Some("mcp-client-2025-04-04"));
        assert_eq!(body["model"], "ab-frontier_mcp_connector-n-1");
        assert_eq!(body["max_tokens"], 16);
        assert_eq!(body["mcp_servers"][0]["url"], "https://ab-n-1.invalid/mcp");
        assert!(asks[0].2.get("tools").is_none());
    }
}
