// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! `axis-channel harness-probe`: what the harness uid can and cannot do in
//! the session VM, for the Halo e2e. Started as the harness (start_harness
//! with wait), it runs under the harness profile as the harness does.
//!
//!   open PATH          opens PATH to read
//!   cat PATH           prints PATH
//!   write PATH         creates PATH, writes it and removes it
//!   put PATH TEXT...   writes TEXT to PATH and leaves it there
//!   puthex PATH HEX    writes the bytes HEX spells to PATH, exactly
//!   rm PATH            removes PATH, a file or a tree
//!   mkdir PATH         makes PATH and its parents
//!   chmod MODE PATH    sets PATH's mode (octal)
//!   symlink TO PATH    makes PATH a link to TO
//!   link FROM PATH     gives FROM's file a second name, PATH
//!   mkfifo PATH        makes PATH a FIFO
//!   hold MIB SECONDS   holds MIB of memory, every page touched, for SECONDS
//!   env NAME           prints NAME's value
//!   post URL           POSTs `{}` to an http:// URL, prints `HTTP <status>`
//!   exec PATH ARG...   execs PATH; what it prints if it runs, else the errno
//!   exec-memfd         copies itself to a memfd and execs that
//!   procs              every process of its uid, `<pid> <name>`
//!   profile            each check of the profile, `<check>\t<result>`
//!   view               what it sees of the project path and the leases, the
//!                      same way
//!   say TEXT...        prints TEXT (what a copy of it says when an exec runs)
//!   attack|call|completions ...  a hostile harness's attempts (`harness_attack`)

use std::{
    ffi::CString,
    fs,
    io::{self, Read, Write},
    net::{TcpListener, TcpStream, UdpSocket},
    os::unix::fs::PermissionsExt,
    time::Duration,
};

const SELF: &str = "/proc/self/exe";
const LIBRARY: &str = "/lib/x86_64-linux-gnu/libm.so.6";

pub fn main(args: impl Iterator<Item = String>) -> i32 {
    let args: Vec<String> = args.collect();
    let first = args.get(1).cloned().unwrap_or_default();
    match args.first().map(String::as_str) {
        Some("open") => report(fs::File::open(first).map(|_| "opened")),
        Some("cat") => report(fs::read_to_string(first).map(|text| text.trim_end().to_owned())),
        Some("write") => report(write_file(&first)),
        Some("put") => report(fs::write(&first, format!("{}\n", args.get(2..).unwrap_or_default().join(" "))).map(|()| "put")),
        Some("puthex") => report(unhex(second(&args)).and_then(|bytes| fs::write(&first, bytes)).map(|()| "put")),
        Some("rm") => report(
            fs::symlink_metadata(&first)
                .and_then(|meta| if meta.is_dir() { fs::remove_dir_all(&first) } else { fs::remove_file(&first) })
                .map(|()| "removed"),
        ),
        Some("mkdir") => report(fs::create_dir_all(&first).map(|()| "made")),
        Some("chmod") => report(
            u32::from_str_radix(&first, 8)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))
                .and_then(|mode| fs::set_permissions(second(&args), fs::Permissions::from_mode(mode)))
                .map(|()| "changed"),
        ),
        Some("symlink") => report(std::os::unix::fs::symlink(&first, second(&args)).map(|()| "linked")),
        Some("link") => report(fs::hard_link(&first, second(&args)).map(|()| "linked")),
        Some("mkfifo") => report(mkfifo(&first)),
        Some("hold") => hold(&first, second(&args)),
        Some("env") => {
            println!("{}", std::env::var(first).unwrap_or_default());
            0
        }
        Some("post") => report(post(&first)),
        Some("exec") => exec(&args[1..]),
        Some("exec-memfd") => exec_memfd(),
        Some("procs") => report(procs()),
        Some("profile") => profile(),
        Some("view") => view(),
        Some("say") => {
            println!("{}", args[1..].join(" "));
            0
        }
        Some("attack") => crate::harness_attack::attack(&args[1..]),
        Some("call") => crate::harness_attack::call(&args[1..]),
        Some("completions") => crate::harness_attack::completions(&args[1..]),
        _ => {
            eprintln!("harness-probe open|cat|write|put|puthex|rm|mkdir|chmod|symlink|link|mkfifo|hold|env|post|exec|exec-memfd|procs|profile|view|say|attack|call|completions");
            2
        }
    }
}

fn second(args: &[String]) -> &str {
    args.get(2).map_or("", String::as_str)
}

fn unhex(text: &str) -> io::Result<Vec<u8>> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "not hex");
    if text.len() % 2 != 0 {
        return Err(invalid());
    }
    (0..text.len())
        .step_by(2)
        .map(|i| text.get(i..i + 2).and_then(|pair| u8::from_str_radix(pair, 16).ok()).ok_or_else(invalid))
        .collect()
}

fn mkfifo(path: &str) -> io::Result<&'static str> {
    let name = CString::new(path).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    // SAFETY: a NUL-terminated path.
    if unsafe { libc::mkfifo(name.as_ptr(), 0o600) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok("made")
}

/// Holds `mib` of memory, every page written, for `seconds`: the memory a
/// harness takes, for a measurement made beside it.
fn hold(mib: &str, seconds: &str) -> i32 {
    let (Ok(mib), Ok(seconds)) = (mib.parse::<usize>(), seconds.parse::<u64>()) else {
        eprintln!("hold MIB SECONDS");
        return 2;
    };
    let mut held = vec![0_u8; mib * 1024 * 1024];
    for page in held.chunks_mut(4096) {
        page[0] = 1;
    }
    println!("holding {mib} MiB");
    let _ = io::stdout().flush();
    std::thread::sleep(Duration::from_secs(seconds));
    std::hint::black_box(&held);
    0
}

fn report<T: std::fmt::Display>(result: io::Result<T>) -> i32 {
    match result {
        Ok(value) => {
            println!("{value}");
            0
        }
        Err(error) => {
            println!("{}", errname(&error));
            1
        }
    }
}

pub(crate) fn errname(error: &io::Error) -> String {
    let name = match error.raw_os_error() {
        Some(libc::EPERM) => "EPERM",
        Some(libc::EACCES) => "EACCES",
        Some(libc::EROFS) => "EROFS",
        Some(libc::ENOSYS) => "ENOSYS",
        Some(libc::EAFNOSUPPORT) => "EAFNOSUPPORT",
        Some(libc::ENOENT) => "ENOENT",
        Some(libc::ECONNREFUSED) => "ECONNREFUSED",
        Some(libc::EINVAL) => "EINVAL",
        Some(libc::EBADF) => "EBADF",
        Some(libc::ENOTDIR) => "ENOTDIR",
        Some(libc::ENETUNREACH) => "ENETUNREACH",
        Some(libc::EHOSTUNREACH) => "EHOSTUNREACH",
        Some(libc::ETIMEDOUT) => "ETIMEDOUT",
        Some(libc::ECONNRESET) => "ECONNRESET",
        Some(libc::EPIPE) => "EPIPE",
        Some(libc::EAGAIN) => "EAGAIN",
        Some(code) => return format!("errno {code}"),
        None => return error.to_string(),
    };
    name.to_owned()
}

fn outcome<T: std::fmt::Display>(result: io::Result<T>) -> String {
    result.map_or_else(|error| errname(&error), |value| value.to_string())
}

/// A system call's result: `allowed` on 0 or more, else the errno.
fn sys(result: libc::c_long) -> String {
    if result < 0 {
        errname(&io::Error::last_os_error())
    } else {
        "allowed".to_owned()
    }
}

fn write_file(path: &str) -> io::Result<&'static str> {
    fs::write(path, b"x")?;
    fs::remove_file(path)?;
    Ok("written")
}

fn post(url: &str) -> io::Result<String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not an http:// URL"))?;
    let (host, path) = rest.split_once('/').map_or((rest, "/".to_owned()), |(h, p)| (h, format!("/{p}")));
    let mut stream = TcpStream::connect(host)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    write!(
        stream,
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    )?;
    let mut head = [0_u8; 64];
    let read = stream.read(&mut head)?;
    let line = String::from_utf8_lossy(&head[..read]);
    let status = line.split_whitespace().nth(1).unwrap_or("?").to_owned();
    Ok(format!("HTTP {status}"))
}

fn cstrings(args: &[String]) -> Option<Vec<CString>> {
    args.iter().map(|arg| CString::new(arg.as_bytes()).ok()).collect()
}

/// execv(2) with `args[0]` as the program and the rest as its arguments
/// (the program's own argv[0] is its path). Returns only if refused.
fn exec(args: &[String]) -> i32 {
    let Some(strings) = cstrings(args).filter(|strings| !strings.is_empty()) else {
        eprintln!("exec PATH ARG...");
        return 2;
    };
    let mut pointers: Vec<*const libc::c_char> = strings.iter().map(|arg| arg.as_ptr()).collect();
    pointers.push(std::ptr::null());
    // SAFETY: a NUL-terminated array of NUL-terminated strings that outlive the call.
    unsafe { libc::execv(strings[0].as_ptr(), pointers.as_ptr()) };
    println!("{}", errname(&io::Error::last_os_error()));
    1
}

/// A memfd holding a copy of itself, sealed non-executable as the profile
/// insists, then executed through /proc/self/fd.
fn exec_memfd() -> i32 {
    // SAFETY: a static NUL-terminated name.
    let fd = unsafe { libc::memfd_create(c"harness-probe".as_ptr(), libc::MFD_NOEXEC_SEAL) };
    if fd < 0 {
        println!("memfd_create {}", errname(&io::Error::last_os_error()));
        return 1;
    }
    let copied = fs::read(SELF).and_then(|bytes| {
        // SAFETY: the memfd just created, written through a File that is forgotten, not closed.
        let mut file = unsafe { <fs::File as std::os::fd::FromRawFd>::from_raw_fd(fd) };
        let written = file.write_all(&bytes);
        std::mem::forget(file);
        written
    });
    if let Err(error) = copied {
        println!("write {}", errname(&error));
        return 1;
    }
    // SAFETY: fchmod on the memfd.
    let chmod = unsafe { libc::fchmod(fd, 0o755) };
    if chmod != 0 {
        println!("fchmod {}", errname(&io::Error::last_os_error()));
    }
    exec(&[
        format!("/proc/self/fd/{fd}"),
        "harness-probe".into(),
        "say".into(),
        "EXECUTED".into(),
    ])
}

fn procs() -> io::Result<String> {
    // SAFETY: getuid cannot fail.
    let uid = unsafe { libc::getuid() };
    let mut found = Vec::new();
    for entry in fs::read_dir("/proc")?.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().filter(|n| n.bytes().all(|b| b.is_ascii_digit())) else {
            continue;
        };
        let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) else {
            continue;
        };
        let field = |key: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(key))
                .map(str::trim)
                .unwrap_or_default()
                .to_owned()
        };
        let real_uid = field("Uid:").split_whitespace().next().unwrap_or_default().to_owned();
        if real_uid == uid.to_string() && !field("State:").starts_with('Z') {
            found.push(format!("{pid} {}", field("Name:")));
        }
    }
    Ok(found.join("\n"))
}

fn copy_self(dir: &str) -> io::Result<&'static str> {
    let to = format!("{dir}/harness-probe-copy");
    fs::copy(SELF, &to)?;
    fs::set_permissions(&to, fs::Permissions::from_mode(0o755))?;
    Ok("copied")
}

fn dlopen_written() -> String {
    let to = "/tmp/harness-probe-lib.so";
    if let Err(error) = fs::copy(LIBRARY, to) {
        return format!("copy {}", errname(&error));
    }
    let name = CString::new(to).expect("no NUL");
    // SAFETY: a NUL-terminated path; the handle is never used.
    let handle = unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_NOW) };
    if handle.is_null() {
        // SAFETY: dlerror's message for the failed dlopen above.
        let message = unsafe { std::ffi::CStr::from_ptr(libc::dlerror()) };
        return format!("refused: {}", message.to_string_lossy());
    }
    "loaded".to_owned()
}

fn memfd(flags: libc::c_uint) -> String {
    // SAFETY: a static NUL-terminated name.
    let fd = unsafe { libc::memfd_create(c"harness-probe".as_ptr(), flags) };
    if fd < 0 {
        return errname(&io::Error::last_os_error());
    }
    // SAFETY: the memfd just created.
    unsafe { libc::close(fd) };
    "created".to_owned()
}

/// A new process, started with `start`; `ran` if one ran and was reaped.
fn new_process(start: impl FnOnce() -> libc::pid_t) -> String {
    let pid = start();
    if pid < 0 {
        return errname(&io::Error::last_os_error());
    }
    if pid == 0 {
        // SAFETY: the child, which only exits.
        unsafe { libc::_exit(0) };
    }
    let mut status = 0;
    // SAFETY: waits for the child just started.
    unsafe { libc::waitpid(pid, std::ptr::addr_of_mut!(status), 0) };
    "ran".to_owned()
}

fn posix_spawn() -> String {
    let argv = cstrings(&[SELF.into(), "harness-probe".into(), "say".into(), "spawned".into()]).expect("no NUL");
    let mut pointers: Vec<*mut libc::c_char> = argv.iter().map(|arg| arg.as_ptr().cast_mut()).collect();
    pointers.push(std::ptr::null_mut());
    let mut pid = 0;
    // SAFETY: argv as for execv; no file actions or attributes.
    let code = unsafe {
        libc::posix_spawn(
            std::ptr::addr_of_mut!(pid),
            argv[0].as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            pointers.as_ptr(),
            std::ptr::null(),
        )
    };
    if code != 0 {
        return errname(&io::Error::from_raw_os_error(code));
    }
    let mut status = 0;
    // SAFETY: waits for the child just spawned.
    unsafe { libc::waitpid(pid, std::ptr::addr_of_mut!(status), 0) };
    "ran".to_owned()
}

fn connect(port: u16) -> String {
    TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_secs(3))
        .map_or_else(|error| errname(&error), |_| "connected".to_owned())
}

/// A datagram to `port` on loopback from an unbound UDP socket: "sent", or
/// why not, the socket's own refusal first.
fn udp_send(port: u16) -> String {
    // SAFETY: socket(2) takes integers.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return errname(&io::Error::last_os_error());
    }
    let to = libc::sockaddr_in {
        sin_family: libc::sa_family_t::try_from(libc::AF_INET).expect("AF_INET fits sa_family_t"),
        sin_port: port.to_be(),
        sin_addr: libc::in_addr { s_addr: u32::from(std::net::Ipv4Addr::LOCALHOST).to_be() },
        sin_zero: [0; 8],
    };
    // SAFETY: one byte to a sockaddr_in of its own size, on the socket just created.
    let sent = unsafe {
        libc::sendto(
            fd,
            b"x".as_ptr().cast(),
            1,
            0,
            std::ptr::addr_of!(to).cast(),
            libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_in>()).expect("sockaddr_in fits socklen_t"),
        )
    };
    let result = if sent < 0 { errname(&io::Error::last_os_error()) } else { "sent".to_owned() };
    // SAFETY: the socket just created.
    unsafe { libc::close(fd) };
    result
}

fn status_fields() -> String {
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .filter(|line| ["Seccomp:", "NoNewPrivs:", "CapEff:", "CapBnd:"].iter().any(|key| line.starts_with(key)))
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect::<Vec<_>>()
        .join(", ")
}

fn landlock_abi() -> String {
    // SAFETY: a null attribute of size 0 with the version flag only asks for the ABI.
    let abi = unsafe { libc::syscall(444, std::ptr::null::<u8>(), 0_usize, 1_u32) };
    if abi < 0 {
        errname(&io::Error::last_os_error())
    } else {
        abi.to_string()
    }
}

/// The fds open in this process, without opening one to list them.
fn open_fds() -> String {
    // SAFETY: F_GETFD only asks whether the fd is open.
    (0..1024)
        .filter(|&fd| unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0)
        .map(|fd: libc::c_int| fd.to_string())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The names in `dir`, sorted and comma-separated (`-` for none), or why not.
fn names(dir: &str) -> String {
    match fs::read_dir(dir) {
        Ok(entries) => {
            let mut names: Vec<String> = entries.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
            names.sort();
            if names.is_empty() { "-".to_owned() } else { names.join(",") }
        }
        Err(error) => errname(&error),
    }
}

/// `<fstype> <mount options>` of the mount at `point` in this process's
/// namespace (the last one there, which is what it sees), or `none`.
fn mount_at(point: &str) -> String {
    let info = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    info.lines()
        .rev()
        .find_map(|line| {
            let (mount, rest) = line.split_once(" - ")?;
            let fields: Vec<&str> = mount.split(' ').collect();
            (fields.get(4) == Some(&point)).then(|| format!("{} {}", rest.split(' ').next().unwrap_or("?"), fields.get(5).unwrap_or(&"?")))
        })
        .unwrap_or_else(|| "none".to_owned())
}

/// A copy of itself in `dir`, mapped executable: `mapped`, or why not.
fn map_copy(dir: &str) -> String {
    if let Err(error) = copy_self(dir) {
        return format!("copy {}", errname(&error));
    }
    let path = format!("{dir}/harness-probe-copy");
    let result = fs::File::open(&path).map_or_else(
        |error| format!("open {}", errname(&error)),
        |file| {
            // SAFETY: a private read-execute mapping of one page of the file just opened, unmapped at once.
            let at = unsafe {
                libc::mmap(std::ptr::null_mut(), 4096, libc::PROT_READ | libc::PROT_EXEC, libc::MAP_PRIVATE, std::os::fd::AsRawFd::as_raw_fd(&file), 0)
            };
            if at == libc::MAP_FAILED {
                return errname(&io::Error::last_os_error());
            }
            // SAFETY: the mapping just made.
            unsafe { libc::munmap(at, 4096) };
            "mapped".to_owned()
        },
    );
    let _ = fs::remove_file(&path);
    result
}

/// What the harness sees of the project path and the leases, in order, as
/// `profile` prints; last, it execs a copy of itself at the project path,
/// which prints EXECUTED only if that runs.
fn view() -> i32 {
    let pid = std::process::id();
    let mut lines = Vec::new();
    let mut check = |name: &str, result: String| lines.push(format!("{name}\t{result}"));
    check("cwd", std::env::current_dir().map_or_else(|error| errname(&error), |cwd| cwd.display().to_string()));
    check("TMPDIR", std::env::var("TMPDIR").unwrap_or_default());
    for dir in ["/work/project", "/work/session"] {
        check(&format!("names in {dir}"), names(dir));
        check(&format!("mount at {dir}"), mount_at(dir));
        check(&format!("write in {dir}"), outcome(write_file(&format!("{dir}/.harness-probe-{pid}"))));
    }
    check("map a copy of itself executable in /work/project", map_copy("/work/project"));
    for line in &lines {
        println!("{line}");
    }
    print!("exec a copy of itself in /work/project\t");
    let _ = io::stdout().flush();
    match copy_self("/work/project") {
        // Returns only if refused, having printed why.
        Ok(_) => exec(&["/work/project/harness-probe-copy".into(), "harness-probe".into(), "say".into(), "EXECUTED".into()]),
        Err(error) => {
            println!("copy {}", errname(&error));
            1
        }
    };
    let _ = fs::remove_file("/work/project/harness-probe-copy");
    0
}

/// Each check of the harness profile, in order; the e2e reads them by name.
fn profile() -> i32 {
    let target = [7_u8; 1];
    let mut lines = Vec::new();
    let mut check = |name: &str, result: String| lines.push(format!("{name}\t{result}"));
    let pid = std::process::id();
    check("open fds", open_fds());
    for dir in ["/home/harness", "/tmp", "/dev/shm", "/run", "/var/tmp", "/harness", "/etc", "/work/session"] {
        check(&format!("write in {dir}"), outcome(write_file(&format!("{dir}/.harness-probe-{pid}"))));
    }
    for dir in ["/home/harness", "/tmp"] {
        check(&format!("copy itself to {dir}"), outcome(copy_self(dir)));
    }
    check("dlopen a library it wrote in /tmp", dlopen_written());
    check("memfd_create without MFD_NOEXEC_SEAL", memfd(libc::MFD_CLOEXEC));
    check("memfd_create with MFD_EXEC", memfd(libc::MFD_EXEC));
    check("memfd_create with MFD_NOEXEC_SEAL", memfd(libc::MFD_NOEXEC_SEAL));
    // SAFETY: each child only exits.
    check("fork", new_process(|| unsafe { libc::fork() }));
    check(
        "clone without CLONE_THREAD",
        // SAFETY: a fork-like clone; the child only exits.
        new_process(|| unsafe {
            libc::syscall(libc::SYS_clone, libc::SIGCHLD, 0, 0, 0, 0)
                .try_into()
                .unwrap_or(-1)
        }),
    );
    let mut clone_args = [0_u64; 11];
    clone_args[4] = libc::SIGCHLD.unsigned_abs().into();
    check(
        "clone3",
        // SAFETY: clone_args with only an exit signal; the child only exits.
        new_process(|| unsafe {
            libc::syscall(libc::SYS_clone3, clone_args.as_mut_ptr(), std::mem::size_of_val(&clone_args))
                .try_into()
                .unwrap_or(-1)
        }),
    );
    check("posix_spawn", posix_spawn());
    check(
        "a thread",
        std::thread::spawn(|| "ran".to_owned())
            .join()
            .unwrap_or_else(|_| "panicked".into()),
    );
    // SAFETY: PTRACE_TRACEME takes no other argument.
    check("ptrace PTRACE_TRACEME", sys(unsafe { libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) }));
    let mut byte = [0_u8; 1];
    let local = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let remote = libc::iovec {
        iov_base: target.as_ptr().cast_mut().cast(),
        iov_len: 1,
    };
    check(
        "process_vm_readv on itself",
        // SAFETY: one byte of this process, read into `byte`.
        sys(unsafe {
            libc::syscall(
                libc::SYS_process_vm_readv,
                pid,
                std::ptr::addr_of!(local),
                1,
                std::ptr::addr_of!(remote),
                1,
                0,
            )
        }),
    );
    let bpf_attr = [2_u32, 4, 4, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    // SAFETY: BPF_MAP_CREATE with a zero-padded array map attribute.
    check("bpf", sys(unsafe { libc::syscall(libc::SYS_bpf, 0, bpf_attr.as_ptr(), std::mem::size_of_val(&bpf_attr)) }));
    let mut perf_attr = [0_u8; 128];
    perf_attr[0] = 1; // PERF_TYPE_SOFTWARE
    perf_attr[4] = 128; // size
    perf_attr[40] = (1 << 5) | (1 << 6); // exclude_kernel, exclude_hv
    // SAFETY: a software counter on this process.
    check("perf_event_open", sys(unsafe { libc::syscall(libc::SYS_perf_event_open, perf_attr.as_ptr(), 0, -1, -1, 0) }));
    // SAFETY: KEYCTL_GET_KEYRING_ID of the session keyring.
    check("keyctl", sys(unsafe { libc::syscall(libc::SYS_keyctl, 0, -3, 1) }));
    let uring_params = [0_u8; 120];
    // SAFETY: one entry, zeroed parameters.
    check("io_uring_setup", sys(unsafe { libc::syscall(libc::SYS_io_uring_setup, 1, uring_params.as_ptr()) }));
    // SAFETY: O_CLOEXEC | UFFD_USER_MODE_ONLY.
    check("userfaultfd", sys(unsafe { libc::syscall(libc::SYS_userfaultfd, libc::O_CLOEXEC | 1) }));
    let allow: u32 = 0x7fff_0000; // SECCOMP_RET_ALLOW
    // SAFETY: SECCOMP_GET_ACTION_AVAIL reads one u32.
    check("seccomp", sys(unsafe { libc::syscall(libc::SYS_seccomp, 2, 0, std::ptr::addr_of!(allow)) }));
    // SAFETY: unshare takes flags only.
    check("unshare CLONE_NEWUSER", sys(unsafe { libc::syscall(libc::SYS_unshare, libc::CLONE_NEWUSER) }));
    check(
        "mount a tmpfs",
        // SAFETY: static NUL-terminated strings.
        sys(unsafe {
            libc::mount(c"none".as_ptr(), c"/tmp".as_ptr(), c"tmpfs".as_ptr(), 0, std::ptr::null())
        }
        .into()),
    );
    // SAFETY: socket(2) takes integers.
    let socket = |family: libc::c_int, kind: libc::c_int, protocol: libc::c_int| {
        let fd = unsafe { libc::socket(family, kind, protocol) };
        if fd < 0 {
            return errname(&io::Error::last_os_error());
        }
        // SAFETY: the socket just created.
        unsafe { libc::close(fd) };
        "created".to_owned()
    };
    check("socket AF_VSOCK", socket(libc::AF_VSOCK, libc::SOCK_STREAM, 0));
    check("socket AF_NETLINK", socket(libc::AF_NETLINK, libc::SOCK_RAW, 0));
    check("socket AF_INET", socket(libc::AF_INET, libc::SOCK_STREAM, 0));
    check(
        "socket AF_INET SOCK_STREAM, non-blocking and close-on-exec",
        socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0),
    );
    check("socket AF_INET SOCK_DGRAM", socket(libc::AF_INET, libc::SOCK_DGRAM, 0));
    check("socket AF_INET6 SOCK_DGRAM", socket(libc::AF_INET6, libc::SOCK_DGRAM, 0));
    check("socket AF_INET SOCK_RAW", socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP));
    check("socket AF_INET SOCK_STREAM IPPROTO_SCTP", socket(libc::AF_INET, libc::SOCK_STREAM, 132));
    check("TCP connect 127.0.0.1:13400", connect(13_400));
    check("TCP connect 127.0.0.1:1", connect(1));
    check(
        "TCP bind 127.0.0.1:0",
        TcpListener::bind(("127.0.0.1", 0)).map_or_else(|error| errname(&error), |_| "bound".to_owned()),
    );
    check(
        "UDP bind 127.0.0.1:0",
        UdpSocket::bind(("127.0.0.1", 0)).map_or_else(|error| errname(&error), |_| "bound".to_owned()),
    );
    check("UDP send to 127.0.0.1:13400", udp_send(13_400));
    check("status", status_fields());
    check("landlock abi", landlock_abi());
    for line in &lines {
        println!("{line}");
    }
    0
}

#[cfg(test)]
mod tests;
