// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! Byte-splice from the harness vsock (Firecracker `<uds>_<PORT>`) to the
//! gateway HTTP unix socket. No HTTP parse here — the gateway owns the
//! request syntax. The helper still sees attacker-controlled bytes; tests
//! below send the splice malformed bytes, floods, and short reads.

use std::{
    future::Future,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use sandbox_protocol::HARNESS_VSOCK_PORT;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::Semaphore,
    task::JoinSet,
    time::sleep,
};

use crate::{
    backend::{bind_private, SocketDir},
    terminal::AbortOnDrop,
    HelperError,
};

/// Cap so a hostile guest cannot grow the helper without bound.
pub const MAX_HARNESS_BYTES: u64 = 64 * 1024 * 1024;
/// Relayed connections one sandbox may hold at once; each holds two of the
/// helper's descriptors. Claude Code in the VM peaked at 3, including with
/// 17 tool calls in one turn; it runs at most 10 tools at once, plus the
/// model stream and the MCP stream. A connection the harness closes frees its
/// slot only once guest-proxy shuts the vsock down both ways (axis-channel's
/// `HARNESS_CLOSED_GRACE`): Firecracker does not pass a half-close on.
pub const MAX_RELAY_CONNECTIONS: usize = 32;
/// At most one warning per interval about connections refused over the cap.
const REFUSED_WARN_EVERY: Duration = Duration::from_secs(10);

/// One sandbox's relay. Dropping it closes the listener and every
/// connection still relayed.
pub(crate) struct HarnessRelay {
    _accept: AbortOnDrop,
}

pub(crate) fn start(sockets: &SocketDir, http_unix: &Path) -> Result<HarnessRelay, HelperError> {
    let listener = bind_private(sockets, &format!("vsock.sock_{HARNESS_VSOCK_PORT}"))?;
    Ok(spawn(listener, http_unix.to_path_buf(), MAX_RELAY_CONNECTIONS))
}

fn spawn(listener: impl Incoming, http: PathBuf, max: usize) -> HarnessRelay {
    HarnessRelay {
        _accept: AbortOnDrop(tokio::spawn(accept_loop(listener, http, max))),
    }
}

trait Incoming: Send + 'static {
    fn next(&mut self) -> impl Future<Output = std::io::Result<UnixStream>> + Send;
}

impl Incoming for UnixListener {
    async fn next(&mut self) -> std::io::Result<UnixStream> {
        self.accept().await.map(|(stream, _)| stream)
    }
}

/// Runs until its `HarnessRelay` is dropped, which aborts it; the
/// connections it spawned are aborted with it.
async fn accept_loop(mut listener: impl Incoming, http: PathBuf, max: usize) {
    let slots = Arc::new(Semaphore::new(max));
    let mut connections = JoinSet::new();
    let mut refused = RefusedLog::default();
    loop {
        let guest = match listener.next().await {
            Ok(guest) => guest,
            Err(error) => {
                tracing::warn!(%error, "harness vsock accept failed");
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        while connections.try_join_next().is_some() {}
        let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
            drop(guest);
            if let Some(count) = refused.refused(Instant::now()) {
                tracing::warn!(
                    refused = count,
                    limit = max,
                    "harness vsock: connections over this sandbox's limit were closed"
                );
            }
            continue;
        };
        let http = http.clone();
        connections.spawn(async move {
            if let Err(error) = forward(guest, &http).await {
                tracing::debug!(%error, "harness vsock splice ended");
            }
            drop(slot);
        });
    }
}

/// Counts refused connections and says when to warn about them.
#[derive(Default)]
struct RefusedLog {
    warned: Option<Instant>,
    since: u64,
}

impl RefusedLog {
    /// Records one refusal; the count to warn about, when a warning is due.
    fn refused(&mut self, now: Instant) -> Option<u64> {
        self.since += 1;
        if self
            .warned
            .is_some_and(|warned| now.duration_since(warned) < REFUSED_WARN_EVERY)
        {
            return None;
        }
        self.warned = Some(now);
        Some(std::mem::take(&mut self.since))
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
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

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

    /// A gateway that echoes every connection, and a relay of at most `max`
    /// connections to it: the relay, the path a guest dials, the temp dir.
    async fn relay(name: &str, max: usize) -> (HarnessRelay, PathBuf, PathBuf) {
        relay_on(name, max, 0).await
    }

    /// As `relay`, with the listener's first `accept_errors` accepts failing.
    async fn relay_on(name: &str, max: usize, accept_errors: usize) -> (HarnessRelay, PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("hfwd-{}-relay-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let gateway_path = dir.join("gateway.sock");
        let gateway = UnixListener::bind(&gateway_path).unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = gateway.accept().await {
                tokio::spawn(async move {
                    let (mut read, mut write) = stream.into_split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        });
        let guest_path = dir.join(format!("vsock.sock_{HARNESS_VSOCK_PORT}"));
        let listener = Flaky {
            listener: UnixListener::bind(&guest_path).unwrap(),
            errors: accept_errors,
        };
        (spawn(listener, gateway_path, max), guest_path, dir)
    }

    /// A listener whose first `errors` accepts fail as they would at the
    /// descriptor limit.
    struct Flaky {
        listener: UnixListener,
        errors: usize,
    }

    impl Incoming for Flaky {
        async fn next(&mut self) -> std::io::Result<UnixStream> {
            if self.errors > 0 {
                self.errors -= 1;
                return Err(std::io::Error::from_raw_os_error(24));
            }
            self.listener.next().await
        }
    }

    async fn echoes(stream: &mut UnixStream) -> bool {
        if stream.write_all(b"ping").await.is_err() {
            return false;
        }
        let mut got = [0_u8; 4];
        matches!(
            tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut got)).await,
            Ok(Ok(_))
        ) && &got == b"ping"
    }

    /// The relay closed `stream`: its read ends rather than waiting.
    async fn closed(stream: &mut UnixStream) -> bool {
        let mut got = [0_u8; 16];
        matches!(
            tokio::time::timeout(Duration::from_secs(2), stream.read(&mut got)).await,
            Ok(Ok(0) | Err(_))
        )
    }

    #[tokio::test]
    async fn over_the_limit_a_new_connection_is_closed_and_the_others_still_relay() {
        let (_relay, path, dir) = relay("cap", 2).await;
        let mut first = UnixStream::connect(&path).await.unwrap();
        let mut second = UnixStream::connect(&path).await.unwrap();
        assert!(echoes(&mut first).await);
        assert!(echoes(&mut second).await);
        for _ in 0..5 {
            let mut over = UnixStream::connect(&path).await.unwrap();
            assert!(closed(&mut over).await, "a connection over the limit was relayed");
        }
        assert!(echoes(&mut first).await);
        assert!(echoes(&mut second).await);
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn closing_a_connection_frees_its_slot() {
        let (_relay, path, dir) = relay("slot", 1).await;
        let mut first = UnixStream::connect(&path).await.unwrap();
        assert!(echoes(&mut first).await);
        let mut over = UnixStream::connect(&path).await.unwrap();
        assert!(closed(&mut over).await, "a connection over the limit was relayed");
        drop(first);
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let mut next = UnixStream::connect(&path).await.unwrap();
            if echoes(&mut next).await {
                break;
            }
            assert!(Instant::now() < deadline, "the closed connection's slot was not freed");
            sleep(Duration::from_millis(20)).await;
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn the_relay_still_serves_after_accept_errors() {
        let (_relay, path, dir) = relay_on("accept-errors", 2, 3).await;
        let mut guest = UnixStream::connect(&path).await.unwrap();
        assert!(echoes(&mut guest).await, "the relay stopped after an accept error");
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn dropping_the_relay_closes_its_listener_and_its_connections() {
        let (relay, path, dir) = relay("drop", 4).await;
        let mut guest = UnixStream::connect(&path).await.unwrap();
        assert!(echoes(&mut guest).await);
        drop(relay);
        assert!(closed(&mut guest).await, "a relayed connection outlived its relay");
        let deadline = Instant::now() + Duration::from_secs(2);
        while UnixStream::connect(&path).await.is_ok() {
            assert!(Instant::now() < deadline, "the relay's listener outlived it");
            sleep(Duration::from_millis(20)).await;
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn refusals_are_warned_about_once_per_interval_with_their_count() {
        let mut log = RefusedLog::default();
        let start = Instant::now();
        assert_eq!(log.refused(start), Some(1));
        for i in 1..1000 {
            assert_eq!(log.refused(start + Duration::from_millis(i)), None);
        }
        assert_eq!(log.refused(start + REFUSED_WARN_EVERY), Some(1000));
        assert_eq!(log.refused(start + REFUSED_WARN_EVERY), None);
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
