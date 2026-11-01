// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

use std::{
    fs,
    io::{self, IoSlice, IoSliceMut, Read, Write},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    os::unix::net::{UnixListener, UnixStream},
    path::{Path, PathBuf},
};

use nix::sys::socket::{
    getsockopt, recvmsg, sendmsg, sockopt::PeerCredentials, ControlMessage, ControlMessageOwned,
    MsgFlags, UnixAddr,
};

use crate::procstat::is_descendant;
use crate::sock::bind_private;

pub const MINT_MAGIC: &[u8; 5] = b"AXCH1";
pub const COOKIE_BYTES: usize = 32;

#[derive(Debug, thiserror::Error)]
pub enum MintError {
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("nix: {0}")]
    Nix(#[from] nix::Error),
    #[error("refused: {0}")]
    Refused(&'static str),
}

pub struct MintServer {
    pub http_sock: PathBuf,
    pub cookie: [u8; COOKIE_BYTES],
    pub wrap_pid: i32,
    pub wrap_starttime: u64,
    pub wrap_pid_file: Option<PathBuf>,
}

pub fn parse_cookie_hex(hex: &str) -> Result<[u8; COOKIE_BYTES], MintError> {
    let hex = hex.trim();
    if hex.len() != COOKIE_BYTES * 2 {
        return Err(MintError::Refused("cookie length"));
    }
    let mut out = [0_u8; COOKIE_BYTES];
    for i in 0..COOKIE_BYTES {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| MintError::Refused("cookie hex"))?;
    }
    Ok(out)
}

pub fn load_wrap_pid(path: &Path) -> Result<(i32, u64), MintError> {
    let text = fs::read_to_string(path)?;
    let mut parts = text.split_whitespace();
    let pid: i32 = parts
        .next()
        .ok_or(MintError::Refused("wrap pid"))?
        .parse()
        .map_err(|_| MintError::Refused("wrap pid"))?;
    let start: u64 = parts
        .next()
        .ok_or(MintError::Refused("wrap starttime"))?
        .parse()
        .map_err(|_| MintError::Refused("wrap starttime"))?;
    Ok((pid, start))
}

pub fn serve_mint(mint_path: &Path, server: &MintServer) -> Result<(), MintError> {
    let _ = fs::remove_file(mint_path);
    let listener = bind_private(mint_path)?;
    listener.set_nonblocking(false)?;
    loop {
        let (stream, _) = listener.accept()?;
        if let Err(error) = handle_client(&stream, server) {
            eprintln!("[axis-channel] mint refused: {error}");
        }
    }
}

fn handle_client(mut stream: &UnixStream, server: &MintServer) -> Result<(), MintError> {
    let cred = getsockopt(stream, PeerCredentials)?;
    let (wrap_pid, wrap_start) = if let Some(path) = &server.wrap_pid_file {
        load_wrap_pid(path)?
    } else {
        (server.wrap_pid, server.wrap_starttime)
    };
    if !is_descendant(cred.pid() as i32, wrap_pid, wrap_start) {
        // Drain the request so the client write is not EPIPE, then refuse.
        let mut head = [0_u8; 5 + COOKIE_BYTES];
        let _ = stream.read_exact(&mut head);
        refuse(stream);
        return Err(MintError::Refused("not wrap descendant"));
    }
    let mut head = [0_u8; 5 + COOKIE_BYTES];
    stream.read_exact(&mut head)?;
    if &head[..5] != MINT_MAGIC {
        refuse(stream);
        return Err(MintError::Refused("magic"));
    }
    if !constant_time_eq(&head[5..], &server.cookie) {
        refuse(stream);
        return Err(MintError::Refused("cookie"));
    }
    let gateway = UnixStream::connect(&server.http_sock)?;
    send_fd(stream.as_raw_fd(), gateway.as_raw_fd())?;
    drop(gateway);
    Ok(())
}

fn refuse(mut stream: &UnixStream) {
    let _ = stream.write(b"N");
}

fn closed_or_io(err: io::Error) -> MintError {
    match err.kind() {
        io::ErrorKind::BrokenPipe
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::UnexpectedEof => MintError::Refused("closed"),
        _ => err.into(),
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn send_fd(sock: RawFd, pass: RawFd) -> Result<(), MintError> {
    let iov = [IoSlice::new(b"Y")];
    sendmsg(
        sock,
        &iov,
        &[ControlMessage::ScmRights(&[pass])],
        MsgFlags::empty(),
        None::<&UnixAddr>,
    )?;
    Ok(())
}

pub fn recv_minted_fd(mint_path: &Path, cookie: &[u8; COOKIE_BYTES]) -> Result<OwnedFd, MintError> {
    let mut stream = UnixStream::connect(mint_path)?;
    let mut req = [0_u8; 5 + COOKIE_BYTES];
    req[..5].copy_from_slice(MINT_MAGIC);
    req[5..].copy_from_slice(cookie);
    stream.write_all(&req).map_err(closed_or_io)?;
    let mut buf = [0_u8; 1];
    let mut cmsg = nix::cmsg_space!(RawFd);
    let mut got: Option<RawFd> = None;
    {
        let mut iov = [IoSliceMut::new(&mut buf)];
        let msg = recvmsg::<UnixAddr>(
            stream.as_raw_fd(),
            &mut iov,
            Some(&mut cmsg),
            MsgFlags::empty(),
        )
        .map_err(|e| closed_or_io(io::Error::from(e)))?;
        for c in msg.cmsgs()? {
            if let ControlMessageOwned::ScmRights(fds) = c {
                for fd in fds {
                    if got.is_none() {
                        got = Some(fd);
                    } else {
                        // SAFETY: extra SCM_RIGHTS fds we will not take ownership of.
                        unsafe { libc::close(fd) };
                    }
                }
            }
        }
    }
    if buf[0] != b'Y' {
        if let Some(fd) = got.take() {
            // SAFETY: discarded SCM_RIGHTS fd from a refused mint.
            unsafe { libc::close(fd) };
        }
        return Err(MintError::Refused("no fd"));
    }
    let raw = got.ok_or(MintError::Refused("missing scm rights"))?;
    // SAFETY: `raw` is an fd the kernel copied to us with SCM_RIGHTS.
    unsafe {
        libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC);
        Ok(OwnedFd::from_raw_fd(raw))
    }
}

/// Records the caller: the wrap shell runs this, then execs axis, so the
/// harness descends from the caller and never from this short-lived process.
pub fn write_wrap_pid(path: &Path) -> Result<(), MintError> {
    let pid = crate::procstat::pid_as_i32(std::os::unix::process::parent_id());
    let start = crate::procstat::starttime(pid).ok_or(MintError::Refused("wrap stat"))?;
    fs::write(path, format!("{pid} {start}\n"))?;
    Ok(())
}

/// Bind a mint socket for tests. Caller accepts via [`serve_one`].
pub fn bind_mint(path: &Path) -> Result<UnixListener, MintError> {
    let _ = fs::remove_file(path);
    Ok(bind_private(path)?)
}

pub fn serve_one(listener: &UnixListener, server: &MintServer) -> Result<(), MintError> {
    let (stream, _) = listener.accept()?;
    handle_client(&stream, server)
}
