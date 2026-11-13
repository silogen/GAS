// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! The profile every process of the harness uid runs under: Landlock and
//! seccomp, which the runner applies in the child before it execs.
//!
//! - Execute: the harness tree, the ELF loader that runs it, and
//!   axis-channel. Nothing it writes, and no other program on the rootfs.
//!   And once only: the runner's exec of the harness is the one exec the
//!   gate lets through (`serve_gate`); every later exec fails ENOSYS, so the
//!   loader, which maps whatever readable program it is given, never runs
//!   one as the harness. The gate also refuses each new process, and tells
//!   the runner, which shows it on the harness's terminal.
//! - Write: its home and /tmp, which the guest mounts noexec, so nothing it
//!   writes is run or mapped executable (through the loader or dlopen
//!   either); and /dev/null.
//! - TCP: connect to guest-proxy's port only, bind nothing. Signals and
//!   abstract unix sockets reach only its own processes.
//! - No new process (threads only), no ptrace, process_vm_readv/writev,
//!   process_madvise, bpf, perf_event_open, keyrings, mounts, namespaces,
//!   io_uring, userfaultfd, kexec or modules; sockets are unix, and over IP
//!   a TCP stream only, since Landlock's network rules are TCP's (no UDP,
//!   raw, SCTP or MPTCP socket); a memfd only sealed non-executable.
//!
//! Reads are left to DAC, which keeps the lease folders and the token from it.
//! Where the kernel has no Landlock ABI 6 or no seccomp filters, no harness
//! starts.

#![allow(unsafe_code)]

use std::{
    ffi::CString,
    fs::File,
    io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::ffi::OsStrExt,
    },
    path::{Path, PathBuf},
};

use crate::ToolUser;

/// Signal and abstract unix socket scopes came with ABI 6; TCP rules (4),
/// truncate (3) and refer (2) before them.
pub const MIN_LANDLOCK_ABI: i64 = 6;
/// The one program on the rootfs the harness uid may run besides its tree.
pub const AXIS_CHANNEL: &str = "/usr/local/bin/axis-channel";
/// What runs a dynamically linked program: it is executed, so it needs the right.
pub const ELF_LOADER: &str = "/lib64/ld-linux-x86-64.so.2";
/// guest-proxy, the harness's one way out (`GUEST_HARNESS_BASE_URL`).
pub const GUEST_PROXY_PORT: u16 = 13_400;

const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
/// Linux 6.15; libc does not name it for x86_64 yet.
const SYS_OPEN_TREE_ATTR: libc::c_long = 467;
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
const LANDLOCK_RULE_NET_PORT: u32 = 2;

const FS_EXECUTE: u64 = 1 << 0;
const FS_WRITE_FILE: u64 = 1 << 1;
const FS_REMOVE_DIR: u64 = 1 << 4;
const FS_REMOVE_FILE: u64 = 1 << 5;
const FS_MAKE_CHAR: u64 = 1 << 6;
const FS_MAKE_DIR: u64 = 1 << 7;
const FS_MAKE_REG: u64 = 1 << 8;
const FS_MAKE_SOCK: u64 = 1 << 9;
const FS_MAKE_FIFO: u64 = 1 << 10;
const FS_MAKE_BLOCK: u64 = 1 << 11;
const FS_MAKE_SYM: u64 = 1 << 12;
const FS_REFER: u64 = 1 << 13;
const FS_TRUNCATE: u64 = 1 << 14;
/// Reading files and directories and device ioctls are not handled: they stay with DAC.
const HANDLED_FS: u64 = FS_EXECUTE
    | FS_WRITE_FILE
    | FS_REMOVE_DIR
    | FS_REMOVE_FILE
    | FS_MAKE_CHAR
    | FS_MAKE_DIR
    | FS_MAKE_REG
    | FS_MAKE_SOCK
    | FS_MAKE_FIFO
    | FS_MAKE_BLOCK
    | FS_MAKE_SYM
    | FS_REFER
    | FS_TRUNCATE;
/// Under a tree it writes: everything handled but execute and device nodes.
const WRITE_TREE: u64 = FS_WRITE_FILE
    | FS_REMOVE_DIR
    | FS_REMOVE_FILE
    | FS_MAKE_DIR
    | FS_MAKE_REG
    | FS_MAKE_SOCK
    | FS_MAKE_FIFO
    | FS_MAKE_SYM
    | FS_REFER
    | FS_TRUNCATE;
/// The handled rights a rule on a file, rather than a directory, may carry.
const FILE_RIGHTS: u64 = FS_EXECUTE | FS_WRITE_FILE | FS_TRUNCATE;
const NET_BIND_TCP: u64 = 1 << 0;
const NET_CONNECT_TCP: u64 = 1 << 1;
const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
const SCOPE_SIGNAL: u64 = 1 << 1;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C)]
struct NetPortAttr {
    allowed_access: u64,
    port: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SeccompData {
    nr: libc::c_int,
    arch: u32,
    instruction_pointer: u64,
    args: [u64; 6],
}

#[repr(C)]
struct SeccompNotif {
    id: u64,
    pid: u32,
    flags: u32,
    data: SeccompData,
}

#[repr(C)]
struct SeccompNotifResp {
    id: u64,
    val: i64,
    error: i32,
    flags: u32,
}

const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
const X32_SYSCALL_BIT: u32 = 0x4000_0000;
const SECCOMP_DATA_NR: u32 = 0;
const SECCOMP_DATA_ARCH: u32 = 4;
const SECCOMP_GET_ACTION_AVAIL: u32 = 2;
const RET_KILL_PROCESS: u32 = 0x8000_0000;
const RET_ERRNO: u32 = 0x0005_0000;
const RET_USER_NOTIF: u32 = 0x7fc0_0000;
const RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_SET_MODE_FILTER: u32 = 1;
const SECCOMP_FILTER_FLAG_NEW_LISTENER: u32 = 1 << 3;
const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u32 = 1;
/// _IOWR('!', 0, struct seccomp_notif) and _IOWR('!', 1, struct seccomp_notif_resp).
const SECCOMP_IOCTL_NOTIF_RECV: libc::c_ulong = 0xc050_2100;
const SECCOMP_IOCTL_NOTIF_SEND: libc::c_ulong = 0xc018_2101;
/// How long the runner waits for the harness's own exec before it closes the
/// gate, which then fails that exec too.
const EXEC_GATE_WAIT_MS: libc::c_int = 30_000;
/// The runner logs the new processes the harness was refused at most this often.
const REFUSAL_LOG_EVERY: std::time::Duration = std::time::Duration::from_secs(10);
const LD_W_ABS: u16 = 0x20;
const JEQ_K: u16 = 0x15;
const JGE_K: u16 = 0x35;
const JSET_K: u16 = 0x45;
const RET_K: u16 = 0x06;
const BPF_MAXINSNS: usize = 4096;
/// clone(2) carries the exit signal in its low byte, so CLONE_NEWTIME is clone3's alone.
const CLONE_NEW_ANY: u32 = (libc::CLONE_NEWNS
    | libc::CLONE_NEWCGROUP
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNET) as u32;

/// Refused with EPERM whatever their arguments. A new process (fork, vfork,
/// clone without CLONE_THREAD) is refused by the gate instead, which says so.
const REFUSED: &[libc::c_long] = &[
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_process_madvise,
    libc::SYS_pidfd_getfd,
    libc::SYS_kcmp,
    libc::SYS_bpf,
    libc::SYS_perf_event_open,
    libc::SYS_keyctl,
    libc::SYS_add_key,
    libc::SYS_request_key,
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_fsopen,
    libc::SYS_fsconfig,
    libc::SYS_fsmount,
    libc::SYS_fspick,
    libc::SYS_move_mount,
    libc::SYS_open_tree,
    SYS_OPEN_TREE_ATTR,
    libc::SYS_mount_setattr,
    libc::SYS_pivot_root,
    libc::SYS_chroot,
    libc::SYS_unshare,
    libc::SYS_setns,
    libc::SYS_seccomp,
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
    libc::SYS_userfaultfd,
    libc::SYS_kexec_load,
    libc::SYS_kexec_file_load,
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_delete_module,
];

/// Where the profile lets the harness execute and write.
#[derive(Clone, Debug)]
pub struct Paths {
    /// Trees and files it may execute.
    pub execute: Vec<PathBuf>,
    /// Trees it may write under.
    pub write: Vec<PathBuf>,
    /// Files it may open for writing, outside those trees.
    pub devices: Vec<PathBuf>,
}

impl Paths {
    /// The harness's: its tree, the loader and axis-channel to execute; its
    /// home and /tmp to write; /dev/null.
    #[must_use]
    pub fn harness(root: &Path, home: &Path) -> Self {
        Self {
            execute: vec![root.to_path_buf(), ELF_LOADER.into(), AXIS_CHANNEL.into()],
            write: vec![home.to_path_buf(), "/tmp".into()],
            devices: vec!["/dev/null".into()],
        }
    }
}

/// A profile built in the runner, ready for a child to apply before it execs.
pub struct Prepared {
    ruleset: OwnedFd,
    filter: Vec<libc::sock_filter>,
    user: Option<ToolUser>,
    last_cap: u32,
}

/// Builds the profile: a Landlock ruleset for `paths` and the seccomp
/// filter. With `user`, the child also drops to that uid and gid with no
/// groups and no capability, as setpriv does for tools. Fails, so no harness
/// starts, where the kernel cannot enforce all of it.
pub fn prepare(paths: &Paths, user: Option<ToolUser>) -> Result<Prepared, String> {
    if !cfg!(target_arch = "x86_64") {
        return Err("the seccomp filter is for x86_64".into());
    }
    let abi = landlock_abi()?;
    if abi < MIN_LANDLOCK_ABI {
        return Err(format!("Landlock ABI {abi}; the profile needs {MIN_LANDLOCK_ABI}"));
    }
    seccomp_filters()?;
    let attr = RulesetAttr {
        handled_access_fs: HANDLED_FS,
        handled_access_net: NET_BIND_TCP | NET_CONNECT_TCP,
        scoped: SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL,
    };
    // SAFETY: `attr` is a landlock_ruleset_attr of the size passed.
    let fd = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::addr_of!(attr),
            std::mem::size_of::<RulesetAttr>(),
            0u32,
        )
    };
    let fd = RawFd::try_from(fd).map_err(|_| "landlock_create_ruleset: no descriptor".to_owned())?;
    if fd < 0 {
        return Err(format!("landlock_create_ruleset: {}", io::Error::last_os_error()));
    }
    // SAFETY: a descriptor the kernel has just returned, owned here.
    let ruleset = unsafe { OwnedFd::from_raw_fd(fd) };
    for path in &paths.execute {
        allow_path(&ruleset, path, FS_EXECUTE)?;
    }
    for path in &paths.write {
        allow_path(&ruleset, path, WRITE_TREE)?;
    }
    for path in &paths.devices {
        allow_path(&ruleset, path, FS_WRITE_FILE | FS_TRUNCATE)?;
    }
    let port = NetPortAttr {
        allowed_access: NET_CONNECT_TCP,
        port: u64::from(GUEST_PROXY_PORT),
    };
    add_rule(&ruleset, LANDLOCK_RULE_NET_PORT, &port)?;
    Ok(Prepared {
        ruleset,
        filter: filter(),
        user,
        last_cap: last_cap(),
    })
}

/// Told once for each new process the gate refuses the harness.
pub type Refusals = tokio::sync::mpsc::UnboundedSender<()>;

impl Prepared {
    /// Applies the profile in `command`'s child, before it execs. One spawn
    /// per call: the gate lets one exec through.
    pub fn install(&self, command: &mut std::process::Command) -> io::Result<()> {
        let hook = self.hook(None)?;
        // SAFETY: the hook only makes system calls on data built here.
        unsafe {
            std::os::unix::process::CommandExt::pre_exec(command, hook);
        }
        Ok(())
    }

    /// The same for a tokio command; each new process refused is told to
    /// `refused`.
    pub fn install_async(
        &self,
        command: &mut tokio::process::Command,
        refused: Option<Refusals>,
    ) -> io::Result<()> {
        let hook = self.hook(refused)?;
        // SAFETY: as for `install`.
        unsafe {
            command.pre_exec(hook);
        }
        Ok(())
    }

    fn hook(&self, refused: Option<Refusals>) -> io::Result<impl FnMut() -> io::Result<()> + Send + Sync + 'static> {
        let ruleset = self.ruleset.as_raw_fd();
        let filter = self.filter.clone();
        let user = self.user;
        let last_cap = self.last_cap;
        let gate = gate(refused)?;
        // SAFETY: runs in the forked child, the only thread, before exec;
        // `apply` allocates nothing.
        // `filter` asserts its length fits.
        let len = u16::try_from(filter.len()).unwrap_or(u16::MAX);
        Ok(move || unsafe { apply(ruleset, &filter, len, user, last_cap, gate.as_raw_fd()) })
    }
}

/// The runner's side of the filter's notifications. A thread takes the
/// seccomp listener the child sends it before exec and serves it
/// (`serve_gate`) for as long as a process holds the filter. Returns the
/// child's end of the socket.
fn gate(refused: Option<Refusals>) -> io::Result<OwnedFd> {
    let mut fds = [0; 2];
    // SAFETY: socketpair writes two descriptors into `fds`.
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: descriptors socketpair has just returned, owned here.
    let (runner, child) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    std::thread::Builder::new()
        .name("harness-gate".into())
        .spawn(move || {
            if let Some(listener) = receive_fd(&runner) {
                serve_gate(&listener, refused.as_ref());
            }
        })?;
    Ok(child)
}

/// Answers the filter until no process holds it (the listener hangs up).
/// The first exec, the runner's own of the harness, continues; every later
/// exec fails ENOSYS. A new process fails EPERM, and is told to `refused`
/// and logged, so a person at the harness's terminal learns why a `!`
/// command, a hook or the status line did nothing. With no exec within
/// `EXEC_GATE_WAIT_MS` the gate closes, and the kernel fails that exec too.
fn serve_gate(listener: &OwnedFd, refused: Option<&Refusals>) {
    let mut started = false;
    let mut logged: Option<std::time::Instant> = None;
    let mut unlogged = 0_u64;
    loop {
        let mut ready = libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let wait = if started { -1 } else { EXEC_GATE_WAIT_MS };
        // SAFETY: one pollfd, which outlives the call.
        let polled = unsafe { libc::poll(&raw mut ready, 1, wait) };
        if polled < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if polled <= 0 || ready.revents & libc::POLLIN == 0 {
            return;
        }
        // SAFETY: seccomp_notif is plain data; the kernel wants it zeroed.
        let mut notif: SeccompNotif = unsafe { std::mem::zeroed() };
        // SAFETY: NOTIF_RECV fills one seccomp_notif, which outlives the call.
        if unsafe { libc::ioctl(listener.as_raw_fd(), SECCOMP_IOCTL_NOTIF_RECV, &raw mut notif) } != 0 {
            // The caller died, or a signal came, between the poll and here.
            match io::Error::last_os_error().raw_os_error() {
                Some(libc::ENOENT | libc::EINTR) => continue,
                _ => return,
            }
        }
        let nr = libc::c_long::from(notif.data.nr);
        let exec = nr == libc::SYS_execve || nr == libc::SYS_execveat;
        let (error, flags) = if exec && !started {
            started = true;
            (0, SECCOMP_USER_NOTIF_FLAG_CONTINUE)
        } else if exec {
            (-libc::ENOSYS, 0)
        } else {
            if let Some(refused) = refused {
                let _ = refused.send(());
            }
            unlogged += 1;
            if logged.is_none_or(|at| at.elapsed() >= REFUSAL_LOG_EVERY) {
                tracing::info!(refused = unlogged, "the harness tried to start a process; refused");
                unlogged = 0;
                logged = Some(std::time::Instant::now());
            }
            (-libc::EPERM, 0)
        };
        let response = SeccompNotifResp {
            id: notif.id,
            val: 0,
            error,
            flags,
        };
        // SAFETY: NOTIF_SEND reads one seccomp_notif_resp, which outlives the call.
        if unsafe { libc::ioctl(listener.as_raw_fd(), SECCOMP_IOCTL_NOTIF_SEND, &raw const response) } != 0
            && io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT)
        {
            return;
        }
    }
}

/// One descriptor over `socket` (SCM_RIGHTS), close-on-exec here.
fn receive_fd(socket: &OwnedFd) -> Option<OwnedFd> {
    let mut byte = [0_u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let mut space = [0_u64; 4];
    // SAFETY: msghdr is plain data; the fields used are set below.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = space.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of_val(&space);
    // SAFETY: `msg` points at buffers that outlive the call.
    let got = unsafe { libc::recvmsg(socket.as_raw_fd(), &raw mut msg, libc::MSG_CMSG_CLOEXEC) };
    if got <= 0 {
        return None;
    }
    // SAFETY: CMSG_FIRSTHDR reads `msg`, which recvmsg filled.
    let cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
    // SAFETY: a non-null cmsg points inside `space`.
    if cmsg.is_null() || unsafe { (*cmsg).cmsg_level != libc::SOL_SOCKET || (*cmsg).cmsg_type != libc::SCM_RIGHTS } {
        return None;
    }
    // SAFETY: an SCM_RIGHTS message carries one descriptor here, now ours.
    let fd = unsafe { std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>()) };
    // SAFETY: a descriptor the kernel has just installed for this process.
    (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The size of one descriptor in an SCM_RIGHTS message.
const FD_LEN: libc::c_uint = 4;

/// The child's side: sends `fd` over `socket`. Allocates nothing.
///
/// # Safety
/// `socket` and `fd` are open descriptors.
unsafe fn send_fd(socket: RawFd, fd: RawFd) -> io::Result<()> {
    let mut byte = [0_u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let mut space = [0_u64; 4];
    let mut msg: libc::msghdr = std::mem::zeroed();
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = space.as_mut_ptr().cast();
    msg.msg_controllen = libc::CMSG_SPACE(FD_LEN) as usize;
    let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
    (*cmsg).cmsg_level = libc::SOL_SOCKET;
    (*cmsg).cmsg_type = libc::SCM_RIGHTS;
    (*cmsg).cmsg_len = libc::CMSG_LEN(FD_LEN) as usize;
    std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>(), fd);
    if libc::sendmsg(socket, &raw const msg, libc::MSG_NOSIGNAL) == 1 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The kernel's Landlock ABI version.
pub fn landlock_abi() -> Result<i64, String> {
    // SAFETY: a null attribute of size 0 with the version flag only asks for the ABI.
    let abi = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<RulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi < 0 {
        return Err(format!("no Landlock: {}", io::Error::last_os_error()));
    }
    Ok(abi)
}

fn seccomp_filters() -> Result<(), String> {
    for (action, what) in [(RET_ERRNO, "seccomp filters"), (RET_USER_NOTIF, "seccomp user notification")] {
        // SAFETY: SECCOMP_GET_ACTION_AVAIL reads one u32 action.
        let available = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_GET_ACTION_AVAIL,
                0u32,
                std::ptr::addr_of!(action),
            )
        };
        if available != 0 {
            return Err(format!("no {what}: {}", io::Error::last_os_error()));
        }
    }
    Ok(())
}

/// Allows `access` beneath `path` (a file gets only what a file can carry).
/// A path that is not there allows nothing.
fn allow_path(ruleset: &OwnedFd, path: &Path, access: u64) -> Result<(), String> {
    let name = CString::new(path.as_os_str().as_bytes()).map_err(|_| format!("{}: NUL in path", path.display()))?;
    // SAFETY: `name` is NUL-terminated.
    let fd = unsafe { libc::open(name.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::NotFound {
            return Ok(());
        }
        return Err(format!("{}: {error}", path.display()));
    }
    // SAFETY: a descriptor open(2) has just returned, owned here.
    let parent = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let is_dir = parent
        .metadata()
        .map_err(|error| format!("{}: {error}", path.display()))?
        .is_dir();
    let rule = PathBeneathAttr {
        allowed_access: if is_dir { access } else { access & FILE_RIGHTS },
        parent_fd: parent.as_raw_fd(),
    };
    add_rule(ruleset, LANDLOCK_RULE_PATH_BENEATH, &rule).map_err(|error| format!("{}: {error}", path.display()))
}

fn add_rule<T>(ruleset: &OwnedFd, kind: u32, attr: &T) -> Result<(), String> {
    // SAFETY: `attr` is the attribute struct for `kind`.
    let added = unsafe {
        libc::syscall(
            SYS_LANDLOCK_ADD_RULE,
            ruleset.as_raw_fd(),
            kind,
            std::ptr::from_ref(attr),
            0u32,
        )
    };
    if added != 0 {
        return Err(format!("landlock_add_rule: {}", io::Error::last_os_error()));
    }
    Ok(())
}

/// The highest capability the kernel knows; every one up to it leaves the bounding set.
fn last_cap() -> u32 {
    std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(63)
}

fn errno_ret(errno: libc::c_int) -> u32 {
    RET_ERRNO | errno.unsigned_abs()
}

/// The low 32 bits of system call argument `n` in seccomp_data (little-endian).
const fn arg(n: u32) -> u32 {
    16 + 8 * n
}

const fn stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter { code, jt: 0, jf: 0, k }
}

const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

/// Appends `block`, which every path through ends in a return, for system call `nr`.
fn when(filter: &mut Vec<libc::sock_filter>, nr: libc::c_long, block: &[libc::sock_filter]) {
    let skip = u8::try_from(block.len()).expect("a block fits a jump");
    filter.push(jump(JEQ_K, nr_k(nr), 0, skip));
    filter.extend_from_slice(block);
}

fn nr_k(nr: libc::c_long) -> u32 {
    u32::try_from(nr).expect("x86_64 system call numbers fit 32 bits")
}

fn filter() -> Vec<libc::sock_filter> {
    let eperm = errno_ret(libc::EPERM);
    let mut filter = vec![
        stmt(LD_W_ABS, SECCOMP_DATA_ARCH),
        jump(JEQ_K, AUDIT_ARCH_X86_64, 1, 0),
        stmt(RET_K, RET_KILL_PROCESS),
        stmt(LD_W_ABS, SECCOMP_DATA_NR),
        jump(JGE_K, X32_SYSCALL_BIT, 0, 1),
        stmt(RET_K, RET_KILL_PROCESS),
    ];
    for &nr in REFUSED {
        when(&mut filter, nr, &[stmt(RET_K, eperm)]);
    }
    // Its flags are in memory, where seccomp cannot read them: glibc then uses clone.
    when(&mut filter, libc::SYS_clone3, &[stmt(RET_K, errno_ret(libc::ENOSYS))]);
    // A thread runs; a new process goes to the gate, which refuses it
    // (`serve_gate`); anything in a new namespace is refused here.
    when(&mut filter, libc::SYS_fork, &[stmt(RET_K, RET_USER_NOTIF)]);
    when(&mut filter, libc::SYS_vfork, &[stmt(RET_K, RET_USER_NOTIF)]);
    when(
        &mut filter,
        libc::SYS_clone,
        &[
            stmt(LD_W_ABS, arg(0)),
            jump(JSET_K, CLONE_NEW_ANY, 3, 0),
            jump(JSET_K, libc::CLONE_THREAD.unsigned_abs(), 0, 1),
            stmt(RET_K, RET_ALLOW),
            stmt(RET_K, RET_USER_NOTIF),
            stmt(RET_K, eperm),
        ],
    );
    // Over IP a TCP stream only, whatever its close-on-exec and non-blocking
    // flags: Landlock's network rules are TCP's, so a UDP, raw, SCTP or
    // MPTCP socket would bind and send past them.
    let stream_flags = (libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK).unsigned_abs();
    when(
        &mut filter,
        libc::SYS_socket,
        &[
            stmt(LD_W_ABS, arg(0)),
            jump(JEQ_K, libc::AF_UNIX.unsigned_abs(), 10, 0),
            jump(JEQ_K, libc::AF_INET.unsigned_abs(), 2, 0),
            jump(JEQ_K, libc::AF_INET6.unsigned_abs(), 1, 0),
            stmt(RET_K, errno_ret(libc::EAFNOSUPPORT)),
            stmt(LD_W_ABS, arg(1)),
            jump(JSET_K, !stream_flags, 4, 0),
            jump(JSET_K, libc::SOCK_STREAM.unsigned_abs(), 0, 3),
            stmt(LD_W_ABS, arg(2)),
            jump(JEQ_K, 0, 2, 0),
            jump(JEQ_K, libc::IPPROTO_TCP.unsigned_abs(), 1, 0),
            stmt(RET_K, eperm),
            stmt(RET_K, RET_ALLOW),
        ],
    );
    when(
        &mut filter,
        libc::SYS_memfd_create,
        &[
            stmt(LD_W_ABS, arg(1)),
            jump(JSET_K, libc::MFD_EXEC, 2, 0),
            jump(JSET_K, libc::MFD_NOEXEC_SEAL, 0, 1),
            stmt(RET_K, RET_ALLOW),
            stmt(RET_K, eperm),
        ],
    );
    // To the gate, which lets the runner's exec of the harness through and
    // fails every later one ENOSYS (`serve_gate`).
    when(&mut filter, libc::SYS_execve, &[stmt(RET_K, RET_USER_NOTIF)]);
    when(&mut filter, libc::SYS_execveat, &[stmt(RET_K, RET_USER_NOTIF)]);
    filter.push(stmt(RET_K, RET_ALLOW));
    assert!(filter.len() <= BPF_MAXINSNS);
    filter
}

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: libc::c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

fn ok(result: libc::c_long) -> io::Result<()> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// The child's side: drop to `user` if there is one, then no_new_privs,
/// Landlock and seccomp, in that order, and the filter's listener to the
/// runner's exec gate over `gate`.
///
/// # Safety
/// Only in a forked child before exec: it changes the calling thread's
/// credentials, and is safe after fork because it only makes system calls.
unsafe fn apply(
    ruleset: RawFd,
    filter: &[libc::sock_filter],
    len: u16,
    user: Option<ToolUser>,
    last_cap: u32,
    gate: RawFd,
) -> io::Result<()> {
    // The runner's vsock streams are not close-on-exec (tokio-vsock passes
    // O_CLOEXEC to F_SETFL), and seccomp and Landlock do not restrict an
    // inherited fd: the harness keeps only stdin, stdout and stderr.
    if libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, libc::CLOSE_RANGE_CLOEXEC) != 0 {
        return Err(io::Error::last_os_error());
    }
    if let Some(user) = user {
        for cap in 0..=last_cap {
            if libc::prctl(libc::PR_CAPBSET_DROP, libc::c_ulong::from(cap), 0, 0, 0) != 0 {
                if io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
                    break;
                }
                return Err(io::Error::last_os_error());
            }
        }
        ok(libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::c_ulong::from(libc::PR_CAP_AMBIENT_CLEAR_ALL.unsigned_abs()),
            0,
            0,
            0,
        )
        .into())?;
        ok(libc::setgroups(0, std::ptr::null()).into())?;
        ok(libc::setresgid(user.gid, user.gid, user.gid).into())?;
        ok(libc::setresuid(user.uid, user.uid, user.uid).into())?;
        // A uid other than root keeps no permitted or effective capability;
        // this empties the inheritable set too.
        let header = CapHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let data = [CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        }; 2];
        ok(libc::syscall(libc::SYS_capset, std::ptr::addr_of!(header), data.as_ptr()))?;
    }
    ok(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0).into())?;
    ok(libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset, 0u32))?;
    let program = libc::sock_fprog {
        len,
        filter: filter.as_ptr().cast_mut(),
    };
    let listener = libc::syscall(
        libc::SYS_seccomp,
        SECCOMP_SET_MODE_FILTER,
        SECCOMP_FILTER_FLAG_NEW_LISTENER,
        std::ptr::addr_of!(program),
    );
    let Ok(listener) = RawFd::try_from(listener) else {
        return Err(io::Error::last_os_error());
    };
    if listener < 0 {
        return Err(io::Error::last_os_error());
    }
    // The gate holds the only listener once this copy is closed.
    let sent = send_fd(gate, listener);
    libc::close(listener);
    sent
}

#[cfg(test)]
#[allow(clippy::pedantic)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio;

    const AUDIT_ARCH_I386: u32 = 0x4000_0003;

    /// What the filter answers for one call, run by a small classic-BPF interpreter.
    fn verdict(filter: &[libc::sock_filter], arch: u32, nr: libc::c_long, args: [u64; 6]) -> u32 {
        let mut data = [0_u8; 64];
        data[0..4].copy_from_slice(&(nr as i32).to_le_bytes());
        data[4..8].copy_from_slice(&arch.to_le_bytes());
        for (i, value) in args.iter().enumerate() {
            data[16 + 8 * i..24 + 8 * i].copy_from_slice(&value.to_le_bytes());
        }
        let (mut acc, mut pc) = (0_u32, 0_usize);
        loop {
            let ins = filter[pc];
            let next = pc + 1;
            let taken = |cond: bool| next + usize::from(if cond { ins.jt } else { ins.jf });
            match ins.code {
                LD_W_ABS => {
                    let at = ins.k as usize;
                    acc = u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
                    pc = next;
                }
                JEQ_K => pc = taken(acc == ins.k),
                JGE_K => pc = taken(acc >= ins.k),
                JSET_K => pc = taken(acc & ins.k != 0),
                RET_K => return ins.k,
                op => panic!("unexpected BPF op {op:#x}"),
            }
        }
    }

    fn call(nr: libc::c_long, arg0: u64, arg1: u64) -> u32 {
        verdict(&filter(), AUDIT_ARCH_X86_64, nr, [arg0, arg1, 0, 0, 0, 0])
    }

    const THREAD: u64 = (libc::CLONE_VM
        | libc::CLONE_FS
        | libc::CLONE_FILES
        | libc::CLONE_SIGHAND
        | libc::CLONE_THREAD
        | libc::CLONE_SYSVSEM
        | libc::CLONE_SETTLS
        | libc::CLONE_PARENT_SETTID
        | libc::CLONE_CHILD_CLEARTID) as u64;

    #[test]
    fn the_filter_refuses_tracing_kernel_interfaces_and_new_processes() {
        let eperm = RET_ERRNO | libc::EPERM as u32;
        for &nr in REFUSED {
            assert_eq!(call(nr, 0, 0), eperm, "system call {nr}");
        }
        assert_eq!(call(libc::SYS_clone3, 0, 0), RET_ERRNO | libc::ENOSYS as u32);
        assert_eq!(call(libc::SYS_clone, THREAD, 0), RET_ALLOW, "a thread");
        for nr in [libc::SYS_fork, libc::SYS_vfork] {
            assert_eq!(call(nr, 0, 0), RET_USER_NOTIF, "system call {nr} goes to the gate");
        }
        assert_eq!(call(libc::SYS_clone, libc::SIGCHLD as u64, 0), RET_USER_NOTIF, "fork through clone");
        assert_eq!(
            call(libc::SYS_clone, (libc::CLONE_VM | libc::CLONE_VFORK | libc::SIGCHLD) as u64, 0),
            RET_USER_NOTIF,
            "posix_spawn's clone"
        );
        assert_eq!(call(libc::SYS_clone, THREAD | libc::CLONE_NEWUSER as u64, 0), eperm, "a thread in a new namespace");
        assert_eq!(call(libc::SYS_clone, libc::CLONE_NEWNS as u64 | libc::SIGCHLD as u64, 0), eperm, "a process in a new namespace");
        assert_eq!(call(libc::SYS_clone, (1 << 32) | libc::SIGCHLD as u64, 0), RET_USER_NOTIF, "high bits change nothing");
        for nr in [libc::SYS_read, libc::SYS_write, libc::SYS_futex, libc::SYS_pidfd_open] {
            assert_eq!(call(nr, 0, 0), RET_ALLOW, "system call {nr}");
        }
        for nr in [libc::SYS_execve, libc::SYS_execveat] {
            assert_eq!(call(nr, 0, 0), RET_USER_NOTIF, "system call {nr} goes to the exec gate");
        }
    }

    #[test]
    fn the_notification_structs_are_the_kernels() {
        assert_eq!(std::mem::size_of::<SeccompData>(), 64);
        assert_eq!(std::mem::size_of::<SeccompNotif>(), 80);
        assert_eq!(std::mem::size_of::<SeccompNotifResp>(), 24);
        assert_eq!(FD_LEN as usize, std::mem::size_of::<RawFd>());
        assert_eq!(SECCOMP_IOCTL_NOTIF_RECV, (3 << 30) | (80 << 16) | (0x21 << 8));
        assert_eq!(SECCOMP_IOCTL_NOTIF_SEND, (3 << 30) | (24 << 16) | (0x21 << 8) | 1);
    }

    /// The filter's answer for socket(family, kind, protocol).
    fn socket(family: libc::c_int, kind: u64, protocol: libc::c_int) -> u32 {
        verdict(&filter(), AUDIT_ARCH_X86_64, libc::SYS_socket, [family as u64, kind, protocol as u64, 0, 0, 0])
    }

    #[test]
    fn the_filter_allows_unix_sockets_tcp_streams_and_only_sealed_memfds() {
        const IPPROTO_SCTP: libc::c_int = 132;
        const IPPROTO_MPTCP: libc::c_int = 262;
        let eperm = RET_ERRNO | libc::EPERM as u32;
        for kind in [libc::SOCK_STREAM, libc::SOCK_DGRAM, libc::SOCK_SEQPACKET] {
            assert_eq!(socket(libc::AF_UNIX, kind as u64, 0), RET_ALLOW, "unix type {kind}");
        }
        let flags = [0, libc::SOCK_CLOEXEC, libc::SOCK_NONBLOCK, libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK];
        for family in [libc::AF_INET, libc::AF_INET6] {
            for flag in flags {
                for protocol in [0, libc::IPPROTO_TCP] {
                    let kind = (libc::SOCK_STREAM | flag) as u64;
                    assert_eq!(socket(family, kind, protocol), RET_ALLOW, "family {family} type {kind:#x} protocol {protocol}");
                }
                // Landlock's network rules are TCP's: no other socket over IP.
                for kind in [libc::SOCK_DGRAM, libc::SOCK_RAW, libc::SOCK_SEQPACKET, libc::SOCK_RDM, 6, 10, 0] {
                    let kind = (kind | flag) as u64;
                    assert_eq!(socket(family, kind, 0), eperm, "family {family} type {kind:#x}");
                }
            }
            for protocol in [libc::IPPROTO_UDP, IPPROTO_SCTP, IPPROTO_MPTCP] {
                assert_eq!(socket(family, libc::SOCK_STREAM as u64, protocol), eperm, "family {family} protocol {protocol}");
            }
            // The kernel reads the type as an int: its high bits change nothing.
            assert_eq!(socket(family, (1 << 32) | libc::SOCK_DGRAM as u64, 0), eperm);
            assert_eq!(socket(family, (1 << 32) | libc::SOCK_STREAM as u64, 0), RET_ALLOW);
        }
        for family in [libc::AF_VSOCK, libc::AF_NETLINK, libc::AF_PACKET, libc::AF_ALG] {
            assert_eq!(
                socket(family, libc::SOCK_STREAM as u64, 0),
                RET_ERRNO | libc::EAFNOSUPPORT as u32,
                "family {family}"
            );
        }
        let memfd = |flags: libc::c_uint| call(libc::SYS_memfd_create, 0, u64::from(flags));
        assert_eq!(memfd(libc::MFD_NOEXEC_SEAL | libc::MFD_CLOEXEC), RET_ALLOW);
        assert_eq!(memfd(libc::MFD_CLOEXEC), eperm);
        assert_eq!(memfd(libc::MFD_EXEC), eperm);
        assert_eq!(memfd(libc::MFD_EXEC | libc::MFD_NOEXEC_SEAL), eperm);
    }

    #[test]
    fn the_filter_kills_other_abis() {
        let filter = filter();
        assert_eq!(verdict(&filter, AUDIT_ARCH_I386, libc::SYS_read, [0; 6]), RET_KILL_PROCESS);
        let x32_read = libc::c_long::from(X32_SYSCALL_BIT as i32) | libc::SYS_read;
        assert_eq!(verdict(&filter, AUDIT_ARCH_X86_64, x32_read, [0; 6]), RET_KILL_PROCESS);
        assert!(filter.len() <= BPF_MAXINSNS && filter.len() < usize::from(u16::MAX));
    }

    #[test]
    fn the_rights_are_consistent() {
        assert_eq!(WRITE_TREE & !HANDLED_FS, 0);
        assert_eq!(FILE_RIGHTS & !HANDLED_FS, 0);
        assert_eq!(WRITE_TREE & (FS_EXECUTE | FS_MAKE_CHAR | FS_MAKE_BLOCK), 0, "nothing it writes runs");
        assert_eq!(std::mem::size_of::<PathBeneathAttr>(), 12, "landlock_path_beneath_attr is packed");
        assert!(crate::GUEST_HARNESS_BASE_URL.ends_with(&format!(":{GUEST_PROXY_PORT}")));
        let paths = Paths::harness(Path::new("/harness"), Path::new("/home/harness"));
        assert_eq!(paths.write, [PathBuf::from("/home/harness"), PathBuf::from("/tmp")]);
        assert!(!paths.execute.iter().any(|p| p.starts_with("/home/harness") || p.starts_with("/tmp")));
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("runner-profile-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A shell under the profile, its tree its only place to write, running
    /// builtins only: they need no new process.
    #[test]
    fn under_the_profile_a_shell_writes_only_its_tree_and_starts_nothing() {
        match landlock_abi() {
            Ok(abi) if abi >= MIN_LANDLOCK_ABI => {}
            other => {
                eprintln!("skipping: this kernel cannot apply the profile ({other:?})");
                return;
            }
        }
        let root = scratch("shell");
        let home = root.join("home");
        let outside = root.join("outside");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let planted = home.join("planted");
        std::fs::write(&planted, "#!/bin/sh\necho EXECUTED\n").unwrap();
        std::fs::set_permissions(&planted, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sh = std::fs::canonicalize("/bin/sh").unwrap();
        let paths = Paths {
            execute: vec![sh.clone(), ELF_LOADER.into()],
            write: vec![home.clone()],
            devices: vec!["/dev/null".into()],
        };
        let prepared = prepare(&paths, None).unwrap();
        let run = |script: String| {
            let mut command = std::process::Command::new(&sh);
            command.arg("-c").arg(script).stdin(Stdio::null());
            prepared.install(&mut command).unwrap();
            let out = command.output().unwrap();
            (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned())
        };
        let (_, out) = run(format!(": > {}/written && echo WROTE", home.display()));
        assert_eq!(out.trim(), "WROTE");
        // Not `:`: a redirection failing on a special built-in ends the shell.
        let (_, out) = run(format!("echo x > {}/escaped 2>/dev/null || echo REFUSED", outside.display()));
        assert_eq!(out.trim(), "REFUSED");
        assert!(!outside.join("escaped").exists());
        let (_, out) = run("(echo FORKED) 2>/dev/null; echo DONE".into());
        assert!(!out.contains("FORKED"), "a subshell needs a new process: {out}");
        let (code, out) = run(format!("exec {} 2>/dev/null", planted.display()));
        assert!(!out.contains("EXECUTED") && code != Some(0), "{code:?} {out}");
        let (code, out) = run("exec /usr/bin/env echo EXECUTED 2>/dev/null".into());
        assert!(!out.contains("EXECUTED") && code != Some(0), "{code:?} {out}");
        // The loader may be executed, and maps any readable program it is
        // given; only the exec gate keeps it from running one.
        let (code, out) =
            run(format!("exec {ELF_LOADER} {} -c 'echo EXECUTED' 2>/dev/null", sh.display()));
        assert!(!out.contains("EXECUTED") && code != Some(0), "the loader ran a program: {code:?} {out}");
        let (code, out) = run(format!("exec {} 2>/dev/null", sh.display()));
        assert!(code != Some(0), "the harness exec'd its own program again: {code:?} {out}");
        // SAFETY: a NUL-terminated path; the fd is closed below.
        let leaked = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY) };
        assert!(leaked > 2);
        let (_, out) = run(format!("[ -e /proc/self/fd/{leaked} ] && echo INHERITED || echo CLOSED"));
        // SAFETY: the fd opened above.
        unsafe { libc::close(leaked) };
        assert_eq!(out.trim(), "CLOSED", "an fd the runner held without close-on-exec reached the harness");
        std::fs::remove_dir_all(&root).ok();
    }

    /// A subshell is a new process: the gate refuses it, and the refusal
    /// reaches the runner.
    #[tokio::test]
    async fn a_new_process_refused_is_told_to_the_runner() {
        match landlock_abi() {
            Ok(abi) if abi >= MIN_LANDLOCK_ABI => {}
            other => {
                eprintln!("skipping: this kernel cannot apply the profile ({other:?})");
                return;
            }
        }
        let root = scratch("refusals");
        let sh = std::fs::canonicalize("/bin/sh").unwrap();
        let paths = Paths {
            execute: vec![sh.clone(), ELF_LOADER.into()],
            write: vec![root.clone()],
            devices: vec!["/dev/null".into()],
        };
        let prepared = prepare(&paths, None).unwrap();
        let (tx, mut refused) = tokio::sync::mpsc::unbounded_channel();
        let mut command = tokio::process::Command::new(&sh);
        // dash gives up on a subshell it cannot fork; the line before shows it ran.
        command.args(["-c", "echo STARTED; (echo FORKED) 2>/dev/null"]).stdin(Stdio::null());
        prepared.install_async(&mut command, Some(tx)).unwrap();
        let out = tokio::time::timeout(std::time::Duration::from_secs(10), command.output())
            .await
            .expect("the refused fork was never answered")
            .unwrap();
        let out = String::from_utf8_lossy(&out.stdout);
        assert!(out.contains("STARTED") && !out.contains("FORKED"), "{out}");
        let told = tokio::time::timeout(std::time::Duration::from_secs(5), refused.recv()).await;
        assert_eq!(told.ok().flatten(), Some(()), "the refusal did not reach the runner");
        // Once the shell is gone, so is the gate, and with it the sender.
        let closed = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while refused.recv().await.is_some() {}
        })
        .await;
        assert!(closed.is_ok(), "the gate outlived the harness");
        std::fs::remove_dir_all(&root).ok();
    }

    /// Without the profile the loader runs a program: the shell test shows
    /// the gate refusing it.
    #[test]
    fn without_the_profile_the_loader_runs_a_readable_program() {
        let sh = std::fs::canonicalize("/bin/sh").unwrap();
        let out = std::process::Command::new(ELF_LOADER)
            .arg(&sh)
            .args(["-c", "echo EXECUTED"])
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "EXECUTED");
    }
}
