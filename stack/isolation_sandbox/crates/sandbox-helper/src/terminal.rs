// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! An interactive harness's terminal, on the host.
//!
//! The runner dials the sandbox's terminal port when it starts a harness with
//! a `tty`. Any process in the guest can dial that port, so a connection is
//! the terminal only if its hello carries this sandbox's runner token and the
//! request id of the start that is waiting for it; any other is dropped. The
//! pty's output passes the filter (`term_filter`) on its way to one attached
//! client at a time, and keys and sizes go the other way. With no client
//! attached the output is still read and filtered, then discarded, so the
//! harness never blocks on a full pty and the filter never loses its place.

use std::{
    sync::{Arc, Mutex, MutexGuard, PoisonError, Weak},
    time::{Duration, Instant},
};

use sandbox_protocol::{
    read_json_line, read_terminal_frame, write_terminal_frame, TerminalFrame, TerminalHello,
    TerminalReport, TtySize, RUNNER_PROTOCOL_VERSION,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, BufReader},
    net::{
        unix::{OwnedReadHalf, OwnedWriteHalf},
        UnixListener,
    },
    sync::{mpsc, Semaphore},
    task::JoinHandle,
    time::{sleep, timeout},
};

use crate::HelperError;

/// How long a connection on the terminal port has to say hello, and how
/// long an attach waits for a harness that is still starting.
const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HELLO: usize = 4096;
/// Connections whose hello is still awaited; more are dropped at once.
const PENDING_HELLOS: usize = 4;
/// Frames queued to a client or to the runner before the sender waits.
const QUEUE: usize = 64;

pub(crate) struct Terminal {
    token: String,
    inner: Mutex<Inner>,
    accept: Mutex<Option<AbortOnDrop>>,
}

pub(crate) struct AbortOnDrop(pub(crate) JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Default)]
struct Inner {
    /// The `start_harness` whose runner may connect.
    awaiting: Option<String>,
    /// To the runner: keys and sizes.
    to_guest: Option<mpsc::Sender<TerminalFrame>>,
    /// To the attached client: filtered output, then the exit and the report.
    to_client: Option<mpsc::Sender<TerminalFrame>>,
    pid: i32,
    ended: Option<i32>,
    filter: crate::term_filter::TermFilter,
    bytes_out: u64,
    bytes_in: u64,
    refused: u64,
}

impl Inner {
    fn report(&self) -> TerminalReport {
        TerminalReport {
            bytes_out: self.bytes_out,
            bytes_in: self.bytes_in,
            dropped: self.filter.dropped(),
            refused: self.refused,
        }
    }
}

/// A client's place on the terminal, until `serve_client` ends.
pub(crate) struct Attach {
    pub(crate) pid: i32,
    terminal: Arc<Terminal>,
    rx: mpsc::Receiver<TerminalFrame>,
    tx: mpsc::Sender<TerminalFrame>,
}

impl Terminal {
    /// Accepts the runner's end on `listener`, the sandbox's terminal port,
    /// until the terminal is dropped with its sandbox.
    pub(crate) fn listen(token: &str, listener: UnixListener) -> Arc<Self> {
        let terminal = Arc::new(Self {
            token: token.to_owned(),
            inner: Mutex::default(),
            accept: Mutex::new(None),
        });
        let task = tokio::spawn(accept_loop(Arc::downgrade(&terminal), listener));
        *terminal.accept.lock().unwrap_or_else(PoisonError::into_inner) = Some(AbortOnDrop(task));
        terminal
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Before a `start_harness` with a `tty`: the runner answering
    /// `request_id` may connect. A harness that ended leaves room for another.
    pub(crate) fn expect(&self, request_id: &str) -> Result<(), HelperError> {
        let mut inner = self.lock();
        if inner.awaiting.is_some() || inner.to_guest.is_some() {
            return Err(HelperError::Rejected(
                "this sandbox already has a harness on a terminal".into(),
            ));
        }
        *inner = Inner {
            awaiting: Some(request_id.to_owned()),
            ..Inner::default()
        };
        Ok(())
    }

    /// The start answered with the harness's pid.
    pub(crate) fn started(&self, pid: i32) {
        self.lock().pid = pid;
    }

    /// The start failed: its runner may no longer connect.
    pub(crate) fn cancel(&self, request_id: &str) {
        let mut inner = self.lock();
        if inner.awaiting.as_deref() == Some(request_id) {
            inner.awaiting = None;
        }
    }

    /// A harness was started on this terminal, whether or not it still runs.
    pub(crate) fn in_use(&self) -> bool {
        let inner = self.lock();
        inner.awaiting.is_some() || inner.to_guest.is_some() || inner.ended.is_some()
    }

    /// The runner's hello: its token and the start it answers. On success the
    /// terminal is live, and the queue of keys and sizes for the runner is
    /// returned.
    fn admit(&self, hello: &TerminalHello) -> Option<mpsc::Receiver<TerminalFrame>> {
        let mut inner = self.lock();
        let ok = hello.version == RUNNER_PROTOCOL_VERSION
            && same(&hello.token, &self.token)
            && inner.awaiting.as_deref() == Some(hello.request_id.as_str());
        if !ok {
            return None;
        }
        let (tx, rx) = mpsc::channel(QUEUE);
        inner.awaiting = None;
        inner.to_guest = Some(tx);
        Some(rx)
    }

    /// Output read from the pty: what of it may be shown, and to whom.
    fn output(&self, bytes: &[u8]) -> (Vec<u8>, Option<mpsc::Sender<TerminalFrame>>) {
        let mut inner = self.lock();
        inner.bytes_out += u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let mut shown = Vec::new();
        inner.filter.feed(bytes, &mut shown);
        (shown, inner.to_client.clone())
    }

    /// New processes the harness was refused: counted, and to whom to say so.
    fn refused(&self, count: u32) -> Option<mpsc::Sender<TerminalFrame>> {
        let mut inner = self.lock();
        inner.refused += u64::from(count);
        inner.to_client.clone()
    }

    fn end(&self, exit: i32) -> (Option<mpsc::Sender<TerminalFrame>>, TerminalReport) {
        let mut inner = self.lock();
        inner.ended = Some(exit);
        inner.to_guest = None;
        (inner.to_client.take(), inner.report())
    }

    fn to_guest(&self, keys: usize) -> Option<mpsc::Sender<TerminalFrame>> {
        let mut inner = self.lock();
        inner.bytes_in += u64::try_from(keys).unwrap_or(u64::MAX);
        inner.to_guest.clone()
    }

    fn detach(&self, client: &mpsc::Sender<TerminalFrame>) {
        let mut inner = self.lock();
        if inner.to_client.as_ref().is_some_and(|c| c.same_channel(client)) {
            inner.to_client = None;
        }
    }

    /// Attaches a client of this size, waiting up to `HELLO_TIMEOUT` for a
    /// harness that is still starting. One client at a time.
    pub(crate) async fn attach(self: &Arc<Self>, size: TtySize) -> Result<Attach, HelperError> {
        let deadline = Instant::now() + HELLO_TIMEOUT;
        loop {
            if let Some((attach, guest)) = self.try_attach()? {
                // A size, even an unchanged one, makes the harness draw its
                // screen again for the new client.
                let _ = guest.send(TerminalFrame::Resize(size)).await;
                return Ok(attach);
            }
            if Instant::now() >= deadline {
                return Err(HelperError::Unavailable(
                    "the harness's terminal did not connect".into(),
                ));
            }
            sleep(Duration::from_millis(50)).await;
        }
    }

    fn try_attach(self: &Arc<Self>) -> Result<Option<(Attach, mpsc::Sender<TerminalFrame>)>, HelperError> {
        let mut inner = self.lock();
        if let Some(code) = inner.ended {
            return Err(HelperError::Rejected(format!(
                "the harness on this terminal has ended (exit {code})"
            )));
        }
        let Some(guest) = inner.to_guest.clone() else {
            return if inner.awaiting.is_some() {
                Ok(None)
            } else {
                Err(HelperError::NotFound(
                    "no harness was started on a terminal in this sandbox".into(),
                ))
            };
        };
        if inner.to_client.as_ref().is_some_and(|client| !client.is_closed()) {
            return Err(HelperError::Rejected(
                "another client is attached to this terminal".into(),
            ));
        }
        let (tx, rx) = mpsc::channel(QUEUE);
        // The modes the harness set before this client came, ahead of
        // anything it draws after: the queue is new, so this cannot fail.
        let replay = inner.filter.replay();
        if !replay.is_empty() {
            let _ = tx.try_send(TerminalFrame::Data(replay));
        }
        inner.to_client = Some(tx.clone());
        let attach = Attach {
            pid: inner.pid,
            terminal: Arc::clone(self),
            rx,
            tx,
        };
        Ok(Some((attach, guest)))
    }
}

/// Equal tokens, compared in time that depends only on their length.
fn same(presented: &str, expected: &str) -> bool {
    presented.len() == expected.len()
        && presented
            .bytes()
            .zip(expected.bytes())
            .fold(0_u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

async fn accept_loop(terminal: Weak<Terminal>, listener: UnixListener) {
    let pending = Arc::new(Semaphore::new(PENDING_HELLOS));
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) => {
                tracing::warn!(%error, "terminal port accept failed");
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(terminal) = terminal.upgrade() else {
            return;
        };
        let Ok(permit) = Arc::clone(&pending).try_acquire_owned() else {
            tracing::warn!("terminal port: too many connections awaiting their hello; dropped one");
            continue;
        };
        tokio::spawn(async move {
            let (read, write) = stream.into_split();
            let mut read = BufReader::new(read);
            let hello = match timeout(HELLO_TIMEOUT, read_json_line(&mut read, MAX_HELLO)).await {
                Ok(Ok(line)) => serde_json::from_slice::<TerminalHello>(&line).ok(),
                _ => None,
            };
            drop(permit);
            if let Some(keys) = hello.as_ref().and_then(|hello| terminal.admit(hello)) {
                serve_guest(terminal, read, write, keys).await;
            } else {
                tracing::warn!(
                    "a connection on the terminal port was not this sandbox's runner answering a start; dropped"
                );
            }
        });
    }
}

/// The runner's end: output through the filter to the client, keys and sizes
/// to the runner, until the harness exits or the connection ends.
async fn serve_guest(
    terminal: Arc<Terminal>,
    mut read: BufReader<OwnedReadHalf>,
    mut write: OwnedWriteHalf,
    mut keys: mpsc::Receiver<TerminalFrame>,
) {
    let writer = tokio::spawn(async move {
        while let Some(frame) = keys.recv().await {
            if write_terminal_frame(&mut write, &frame).await.is_err() {
                break;
            }
        }
    });
    let exit = loop {
        match read_terminal_frame(&mut read).await {
            Ok(Some(TerminalFrame::Data(bytes))) => {
                let (shown, client) = terminal.output(&bytes);
                if let (false, Some(client)) = (shown.is_empty(), client) {
                    let _ = client.send(TerminalFrame::Data(shown)).await;
                }
            }
            Ok(Some(TerminalFrame::Refused(count))) => {
                if let Some(client) = terminal.refused(count) {
                    let _ = client.send(TerminalFrame::Refused(count)).await;
                }
            }
            Ok(Some(TerminalFrame::Exit(code))) => break code,
            Ok(None) => break -1,
            Ok(Some(frame)) => {
                tracing::warn!(?frame, "the runner sent a frame only a client sends; terminal closed");
                break -1;
            }
            Err(error) => {
                tracing::warn!(%error, "terminal from the runner failed");
                break -1;
            }
        }
    };
    writer.abort();
    let (client, report) = terminal.end(exit);
    tracing::info!(
        exit,
        bytes_out = report.bytes_out,
        bytes_in = report.bytes_in,
        dropped = ?report.dropped,
        refused = report.refused,
        "harness terminal ended"
    );
    if let Some(client) = client {
        let _ = client.send(TerminalFrame::Exit(exit)).await;
        let _ = client.send(TerminalFrame::Report(report)).await;
    }
}

/// Serves an attached client until it leaves or the harness ends. Only keys
/// and sizes are read from it.
pub(crate) async fn serve_client<S>(attach: Attach, stream: S)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Attach {
        terminal, mut rx, tx, ..
    } = attach;
    let (mut read, mut write) = tokio::io::split(stream);
    let to_client = async {
        while let Some(frame) = rx.recv().await {
            let last = matches!(frame, TerminalFrame::Report(_));
            if write_terminal_frame(&mut write, &frame).await.is_err() || last {
                break;
            }
        }
    };
    let from_client = async {
        loop {
            let frame = match read_terminal_frame(&mut read).await {
                Ok(Some(frame @ (TerminalFrame::Data(_) | TerminalFrame::Resize(_)))) => frame,
                Ok(None) => break,
                Ok(Some(_)) | Err(_) => {
                    tracing::warn!("a terminal client sent something other than keys or a size; detached");
                    break;
                }
            };
            let keys = if let TerminalFrame::Data(bytes) = &frame { bytes.len() } else { 0 };
            let Some(guest) = terminal.to_guest(keys) else {
                break;
            };
            if guest.send(frame).await.is_err() {
                break;
            }
        }
    };
    tokio::select! {
        () = to_client => {}
        () = from_client => {}
    }
    terminal.detach(&tx);
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use sandbox_protocol::write_json_line;
    use tokio::{
        io::{duplex, AsyncReadExt, DuplexStream},
        net::UnixStream,
    };

    use super::*;

    const SIZE: TtySize = TtySize { rows: 24, cols: 80 };

    fn port() -> (Arc<Terminal>, PathBuf) {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "sbx-terminal-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("terminal.sock");
        (Terminal::listen("secret", UnixListener::bind(&path).unwrap()), path)
    }

    async fn dial(path: &PathBuf, token: &str, request_id: &str) -> UnixStream {
        let mut stream = UnixStream::connect(path).await.unwrap();
        let hello = TerminalHello {
            version: RUNNER_PROTOCOL_VERSION,
            token: token.into(),
            request_id: request_id.into(),
        };
        write_json_line(&mut stream, &hello).await.unwrap();
        stream
    }

    async fn closed(stream: &mut UnixStream) -> bool {
        let mut byte = [0_u8; 1];
        matches!(timeout(Duration::from_secs(5), stream.read(&mut byte)).await, Ok(Ok(0) | Err(_)))
    }

    /// A client attached on an in-memory stream; the other end is the test's.
    async fn client(terminal: &Arc<Terminal>) -> Result<DuplexStream, HelperError> {
        let attach = terminal.attach(SIZE).await?;
        let (ours, theirs) = duplex(1 << 20);
        tokio::spawn(serve_client(attach, theirs));
        Ok(ours)
    }

    async fn next(stream: &mut (impl AsyncRead + Unpin)) -> TerminalFrame {
        timeout(Duration::from_secs(5), read_terminal_frame(stream))
            .await
            .expect("a frame in time")
            .unwrap()
            .expect("a frame, not the end")
    }

    #[tokio::test]
    async fn only_the_runner_answering_the_waiting_start_is_the_terminal() {
        let (terminal, path) = port();
        // Nothing is waiting yet: even the right token is dropped.
        assert!(closed(&mut dial(&path, "secret", "r1").await).await);
        terminal.expect("r1").unwrap();
        assert!(closed(&mut dial(&path, "not-the-token", "r1").await).await);
        assert!(closed(&mut dial(&path, "secret", "r2").await).await);
        let mut malformed = UnixStream::connect(&path).await.unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut malformed, b"{\"version\":1}\n").await.unwrap();
        assert!(closed(&mut malformed).await);
        assert!(terminal.lock().to_guest.is_none());

        let _runner = dial(&path, "secret", "r1").await;
        let _client = client(&terminal).await.unwrap();
        // A second runner for the same start is not the terminal either.
        assert!(closed(&mut dial(&path, "secret", "r1").await).await);
        assert!(terminal.expect("r3").is_err(), "a live terminal takes no second start");
    }

    #[tokio::test]
    async fn output_is_filtered_keys_and_sizes_reach_the_runner_and_the_exit_ends_it() {
        let (terminal, path) = port();
        terminal.expect("r1").unwrap();
        terminal.started(42);
        let mut runner = dial(&path, "secret", "r1").await;
        let mut client = client(&terminal).await.unwrap();
        // The attach's size reaches the runner first, so the harness redraws.
        assert_eq!(next(&mut runner).await, TerminalFrame::Resize(SIZE));

        write_terminal_frame(&mut runner, &TerminalFrame::Data(b"\x1b]52;c;eA==\x07hi \x1b[31mred\x1b[0m".to_vec()))
            .await
            .unwrap();
        assert_eq!(next(&mut client).await, TerminalFrame::Data(b"hi \x1b[31mred\x1b[0m".to_vec()));

        write_terminal_frame(&mut client, &TerminalFrame::Data(b"ls\r".to_vec())).await.unwrap();
        assert_eq!(next(&mut runner).await, TerminalFrame::Data(b"ls\r".to_vec()));
        let bigger = TtySize { rows: 50, cols: 200 };
        write_terminal_frame(&mut client, &TerminalFrame::Resize(bigger)).await.unwrap();
        assert_eq!(next(&mut runner).await, TerminalFrame::Resize(bigger));
        // The runner's count of refused processes reaches the client as is.
        write_terminal_frame(&mut runner, &TerminalFrame::Refused(2)).await.unwrap();
        assert_eq!(next(&mut client).await, TerminalFrame::Refused(2));

        write_terminal_frame(&mut runner, &TerminalFrame::Exit(3)).await.unwrap();
        assert_eq!(next(&mut client).await, TerminalFrame::Exit(3));
        let TerminalFrame::Report(report) = next(&mut client).await else {
            panic!("expected the report");
        };
        assert_eq!(report.bytes_in, 3);
        assert_eq!(report.dropped.get("osc"), Some(&1));
        assert_eq!(report.refused, 2);
        assert!(read_terminal_frame(&mut client).await.unwrap().is_none(), "the connection ends after the report");
        let ended = terminal.attach(SIZE).await.err().unwrap();
        assert!(ended.to_string().contains("ended (exit 3)"), "{ended}");
        // A harness that ended leaves room for another start.
        terminal.expect("r9").unwrap();
    }

    #[tokio::test]
    async fn one_client_at_a_time_and_a_late_one_gets_the_modes_set_before_it() {
        let (terminal, path) = port();
        terminal.expect("r1").unwrap();
        let mut runner = dial(&path, "secret", "r1").await;
        // Before anyone attaches, output is read and filtered, then discarded.
        write_terminal_frame(&mut runner, &TerminalFrame::Data(b"\x1b[?2004h\x1b[?25lbefore".to_vec()))
            .await
            .unwrap();
        let mut first = client(&terminal).await.unwrap();
        assert_eq!(next(&mut first).await, TerminalFrame::Data(b"\x1b[?25l\x1b[?2004h".to_vec()));
        assert_eq!(next(&mut runner).await, TerminalFrame::Resize(SIZE));
        let busy = client(&terminal).await.err().unwrap();
        assert!(busy.to_string().contains("another client"), "{busy}");

        drop(first);
        // The detach is seen once the first client's relay notices it left.
        let mut second = loop {
            match client(&terminal).await {
                Ok(second) => break second,
                Err(_) => sleep(Duration::from_millis(20)).await,
            }
        };
        assert_eq!(next(&mut second).await, TerminalFrame::Data(b"\x1b[?25l\x1b[?2004h".to_vec()));
        write_terminal_frame(&mut runner, &TerminalFrame::Data(b"after".to_vec())).await.unwrap();
        assert_eq!(next(&mut second).await, TerminalFrame::Data(b"after".to_vec()));
    }

    #[tokio::test]
    async fn an_attach_waits_for_a_starting_harness_and_refuses_when_none_was_started() {
        let (terminal, path) = port();
        let none = terminal.attach(SIZE).await.err().unwrap();
        assert!(matches!(none, HelperError::NotFound(_)), "{none}");
        terminal.expect("r1").unwrap();
        let waiting = tokio::spawn({
            let terminal = Arc::clone(&terminal);
            async move { terminal.attach(SIZE).await.map(|attach| attach.pid) }
        });
        sleep(Duration::from_millis(200)).await;
        terminal.started(7);
        let _runner = dial(&path, "secret", "r1").await;
        assert_eq!(waiting.await.unwrap().unwrap(), 7);

        // A start that failed leaves nothing to attach to.
        let (failed, _path) = port();
        failed.expect("r1").unwrap();
        failed.cancel("r1");
        let refused = failed.attach(SIZE).await.err().unwrap();
        assert!(matches!(refused, HelperError::NotFound(_)), "{refused}");
    }

    #[tokio::test]
    async fn a_client_sending_anything_but_keys_or_a_size_is_detached() {
        let (terminal, path) = port();
        terminal.expect("r1").unwrap();
        let mut runner = dial(&path, "secret", "r1").await;
        let mut first = client(&terminal).await.unwrap();
        assert_eq!(next(&mut runner).await, TerminalFrame::Resize(SIZE));
        write_terminal_frame(&mut first, &TerminalFrame::Exit(0)).await.unwrap();
        assert!(read_terminal_frame(&mut first).await.unwrap().is_none());
        // The terminal itself goes on, and takes the next client.
        let mut second = loop {
            match client(&terminal).await {
                Ok(second) => break second,
                Err(_) => sleep(Duration::from_millis(20)).await,
            }
        };
        write_terminal_frame(&mut runner, &TerminalFrame::Data(b"still here".to_vec())).await.unwrap();
        assert_eq!(next(&mut second).await, TerminalFrame::Data(b"still here".to_vec()));
    }

    #[test]
    fn tokens_compare_exactly() {
        assert!(same("secret", "secret"));
        assert!(!same("secreT", "secret"));
        assert!(!same("secre", "secret"));
        assert!(!same("", "secret"));
    }
}
