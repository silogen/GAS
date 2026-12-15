// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! Byte-splice from the harness vsock (Firecracker `<uds>_<PORT>`) to the
//! gateway HTTP unix socket. No HTTP parse here — the gateway owns the
//! request syntax. The helper still sees attacker-controlled bytes; tests
//! below send the splice malformed bytes, floods, and short reads.

use std::path::{Path, PathBuf};

use sandbox_protocol::HARNESS_VSOCK_PORT;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
};

use crate::{
    backend::{bind_private, SocketDir},
    HelperError,
};

/// Cap so a hostile guest cannot grow the helper without bound.
pub const MAX_HARNESS_BYTES: u64 = 64 * 1024 * 1024;

pub(crate) fn start(sockets: &SocketDir, http_unix: &Path) -> Result<(), HelperError> {
    let listener = bind_private(sockets, &format!("vsock.sock_{HARNESS_VSOCK_PORT}"))?;
    let http = http_unix.to_path_buf();
    tokio::spawn(async move {
        accept_loop(listener, http).await;
    });
    Ok(())
}

async fn accept_loop(listener: UnixListener, http: PathBuf) {
    loop {
        match listener.accept().await {
            Ok((guest, _)) => {
                let http = http.clone();
                tokio::spawn(async move {
                    if let Err(error) = forward(guest, &http).await {
                        tracing::debug!(%error, "harness vsock splice ended");
                    }
                });
            }
            Err(error) => {
                tracing::warn!(%error, "harness vsock accept");
                break;
            }
        }
    }
}

async fn forward(guest: UnixStream, http: &Path) -> std::io::Result<()> {
    let gateway = UnixStream::connect(http).await?;
    splice_limited(guest, gateway, MAX_HARNESS_BYTES).await?;
    Ok(())
}

/// Copy both directions until EOF or `max` bytes on either side.
pub async fn splice_limited(
    mut a: UnixStream,
    mut b: UnixStream,
    max: u64,
) -> std::io::Result<(u64, u64)> {
    let (mut ar, mut aw) = a.split();
    let (mut br, mut bw) = b.split();
    let ab = copy_upto(&mut ar, &mut bw, max);
    let ba = copy_upto(&mut br, &mut aw, max);
    tokio::try_join!(ab, ba)
}

async fn copy_upto<R, W>(reader: &mut R, writer: &mut W, max: u64) -> std::io::Result<u64>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let mut buf = vec![0_u8; 16 * 1024];
    let mut total = 0_u64;
    while total < max {
        let remain = max - total;
        let want = buf.len().min(usize::try_from(remain).unwrap_or(buf.len()));
        let n = reader.read(&mut buf[..want]).await?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n]).await?;
        total += n as u64;
    }
    let _ = writer.shutdown().await;
    Ok(total)
}

#[cfg(test)]
#[allow(clippy::pedantic)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt, time::Duration};
    use tokio::net::UnixListener;

    async fn pair() -> (UnixStream, UnixStream, PathBuf) {
        // Tests run in parallel in one process: a pid alone is not a unique dir.
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("hfwd-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("p.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let client = UnixStream::connect(&path).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, server, dir)
    }

    #[tokio::test]
    async fn malformed_bytes_from_guest_are_spliced_not_parsed() {
        let (mut guest, helper_guest, dir) = pair().await;
        let (mut gw_server, helper_gw, dir2) = pair().await;
        let join = tokio::spawn(async move { splice_limited(helper_guest, helper_gw, 1024).await });
        guest.write_all(&[0xff, 0x00, 0x7f, b'{', 0x00]).await.unwrap();
        guest.shutdown().await.unwrap();
        let mut got = vec![];
        gw_server.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, vec![0xff, 0x00, 0x7f, b'{', 0x00]);
        drop(guest);
        drop(gw_server);
        tokio::time::timeout(Duration::from_secs(2), join)
            .await
            .expect("splice hung")
            .unwrap()
            .unwrap();
        let _ = fs::remove_dir_all(dir);
        let _ = fs::remove_dir_all(dir2);
    }

    #[tokio::test]
    async fn empty_connect_then_close() {
        let (guest, helper_guest, dir) = pair().await;
        let (mut gw_server, helper_gw, dir2) = pair().await;
        drop(guest);
        let join = tokio::spawn(async move { splice_limited(helper_guest, helper_gw, 1024).await });
        let n = tokio::time::timeout(Duration::from_secs(2), gw_server.read_to_end(&mut Vec::new()))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0);
        drop(gw_server);
        tokio::time::timeout(Duration::from_secs(2), join)
            .await
            .expect("splice hung")
            .unwrap()
            .unwrap();
        let _ = fs::remove_dir_all(dir);
        let _ = fs::remove_dir_all(dir2);
    }

    #[test]
    fn guest_initiated_vsock_listens_on_10241() {
        assert_eq!(HARNESS_VSOCK_PORT, 10_241);
        let path = Path::new("/state/sbx-1").join(format!("vsock.sock_{HARNESS_VSOCK_PORT}"));
        assert_eq!(path.file_name().unwrap(), "vsock.sock_10241");
    }

    #[tokio::test]
    async fn flood_stops_at_max() {
        let (mut guest, helper_guest, dir) = pair().await;
        let (mut gw_server, helper_gw, dir2) = pair().await;
        let join = tokio::spawn(async move { splice_limited(helper_guest, helper_gw, 64).await });
        guest.write_all(&[b'A'; 200]).await.unwrap();
        let mut got = vec![];
        let _ = tokio::time::timeout(Duration::from_secs(2), gw_server.read_to_end(&mut got)).await;
        assert!(got.len() <= 64, "{}", got.len());
        drop(guest);
        drop(gw_server);
        tokio::time::timeout(Duration::from_secs(2), join)
            .await
            .expect("splice hung")
            .ok();
        let _ = fs::remove_dir_all(dir);
        let _ = fs::remove_dir_all(dir2);
    }

    fn xorshift64(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    async fn pair_named(name: &str) -> (UnixStream, UnixStream, PathBuf) {
        let dir = std::env::temp_dir().join(format!("hfwd-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("p.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let client = UnixStream::connect(&path).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, server, dir)
    }

    /// Standing fuzz (Phase D, isolation_sandbox owner): random payloads must be
    /// byte-copied with no HTTP parse, truncated at `max`, both directions.
    #[tokio::test]
    async fn standing_fuzz_random_payloads_copy_exactly_upto_max() {
        let mut rng = 0xC0FF_EE42_u64;
        for i in 0..48_u32 {
            let len = 1 + (usize::try_from(xorshift64(&mut rng)).unwrap_or(0) % 2048);
            let cap = 1 + (xorshift64(&mut rng) % 1024);
            let mut payload = vec![0_u8; len];
            for b in &mut payload {
                *b = u8::try_from(xorshift64(&mut rng) & 0xff).unwrap_or(0);
            }
            let (mut guest, helper_guest, dir) = pair_named(&format!("fuzz-{i}-g")).await;
            let (mut gw_server, helper_gw, dir2) = pair_named(&format!("fuzz-{i}-w")).await;
            let join =
                tokio::spawn(async move { splice_limited(helper_guest, helper_gw, cap).await });
            guest.write_all(&payload).await.unwrap();
            guest.shutdown().await.unwrap();
            let mut got = vec![];
            tokio::time::timeout(Duration::from_secs(2), gw_server.read_to_end(&mut got))
                .await
                .unwrap_or_else(|_| panic!("iter {i} gateway read timed out"))
                .unwrap();
            let expect = payload.len().min(usize::try_from(cap).unwrap_or(payload.len()));
            assert_eq!(&got[..], &payload[..expect], "iter {i} len={len} cap={cap}");
            drop(guest);
            drop(gw_server);
            tokio::time::timeout(Duration::from_secs(2), join)
                .await
                .unwrap_or_else(|_| panic!("iter {i} splice hung"))
                .unwrap()
                .ok();
            let _ = fs::remove_dir_all(dir);
            let _ = fs::remove_dir_all(dir2);
        }
    }

    #[tokio::test]
    async fn standing_fuzz_gateway_to_guest_is_spliced() {
        let mut rng = 0xBAD_C0DE_u64;
        for i in 0..16_u32 {
            let len = 1 + (usize::try_from(xorshift64(&mut rng)).unwrap_or(0) % 512);
            let mut payload = vec![0_u8; len];
            for b in &mut payload {
                *b = u8::try_from(xorshift64(&mut rng) & 0xff).unwrap_or(0);
            }
            let (mut guest, helper_guest, dir) = pair_named(&format!("rev-{i}-g")).await;
            let (mut gw_server, helper_gw, dir2) = pair_named(&format!("rev-{i}-w")).await;
            let join =
                tokio::spawn(async move { splice_limited(helper_guest, helper_gw, 4096).await });
            gw_server.write_all(&payload).await.unwrap();
            gw_server.shutdown().await.unwrap();
            let mut got = vec![];
            tokio::time::timeout(Duration::from_secs(2), guest.read_to_end(&mut got))
                .await
                .unwrap_or_else(|_| panic!("reverse iter {i} guest read timed out"))
                .unwrap();
            assert_eq!(got, payload, "reverse iter {i}");
            drop(guest);
            drop(gw_server);
            tokio::time::timeout(Duration::from_secs(2), join)
                .await
                .unwrap_or_else(|_| panic!("reverse iter {i} splice hung"))
                .unwrap()
                .ok();
            let _ = fs::remove_dir_all(dir);
            let _ = fs::remove_dir_all(dir2);
        }
    }
}
