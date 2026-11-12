// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! An interactive harness's terminal.
//!
//! When the helper starts a harness with a `tty`, the runner opens a pty for
//! it, dials the helper on [`TERMINAL_VSOCK_PORT`], sends one
//! [`TerminalHello`] line and then [`TerminalFrame`]s: the pty's output, the
//! new processes the harness was refused and its exit up, keys and the
//! terminal's size down. A client that
//! attaches with [`crate::ControlOperation::AttachTerminal`] speaks the same
//! frames to the helper once its request is answered, and reads the output
//! only as the helper's filter passed it.

use std::{borrow::Cow, collections::BTreeMap, io};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Guest port the runner dials for a harness's terminal (vsock CID 2). Not
/// the runner's control port, nor the harness's HTTP.
pub const TERMINAL_VSOCK_PORT: u32 = 10_242;

/// The most one frame carries. A longer frame ends the stream.
pub const MAX_TERMINAL_FRAME: usize = 64 * 1024;

/// Rows and columns are each between 1 and this.
pub const MAX_TTY_SIDE: u16 = 1000;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TtySize {
    pub rows: u16,
    pub cols: u16,
}

impl TtySize {
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.rows >= 1 && self.rows <= MAX_TTY_SIDE && self.cols >= 1 && self.cols <= MAX_TTY_SIDE
    }
}

/// First line on the terminal port: the runner's one-time token, and the
/// `start_harness` request this terminal belongs to.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalHello {
    pub version: u16,
    pub token: String,
    pub request_id: String,
}

/// What passed through a terminal, sent to the client last.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalReport {
    /// Bytes the harness wrote to its terminal.
    pub bytes_out: u64,
    /// Bytes clients sent as keys.
    pub bytes_in: u64,
    /// What the filter dropped, counted by kind.
    pub dropped: BTreeMap<String, u64>,
    /// New processes the harness's profile refused it.
    #[serde(default)]
    pub refused: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TerminalFrame {
    /// The pty's output (up), or keys (down).
    Data(Vec<u8>),
    /// The client's terminal size (down).
    Resize(TtySize),
    /// The harness's exit status (up): its exit code, or 128 plus the signal
    /// that ended it.
    Exit(i32),
    /// Helper to client, last: what passed through the terminal.
    Report(TerminalReport),
    /// Up: the harness was refused this many new processes (a `!` command,
    /// a hook, the status line) since the last such frame. A count, not
    /// text: the client says what it means.
    Refused(u32),
}

const DATA: u8 = 1;
const RESIZE: u8 = 2;
const EXIT: u8 = 3;
const REPORT: u8 = 4;
const REFUSED: u8 = 5;

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// Reads one frame: a kind byte, a big-endian u32 length and the payload.
/// `None` at an end of stream that falls between frames.
pub async fn read_terminal_frame(
    reader: &mut (impl AsyncRead + Unpin),
) -> io::Result<Option<TerminalFrame>> {
    let mut header = [0_u8; 5];
    if reader.read(&mut header[..1]).await? == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut header[1..]).await?;
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    let len = usize::try_from(len).unwrap_or(usize::MAX);
    if len > MAX_TERMINAL_FRAME {
        return Err(invalid(format!(
            "terminal frame of {len} bytes, more than {MAX_TERMINAL_FRAME}"
        )));
    }
    let mut payload = vec![0_u8; len];
    reader.read_exact(&mut payload).await?;
    let four = |payload: &[u8]| -> io::Result<[u8; 4]> {
        payload
            .try_into()
            .map_err(|_| invalid(format!("terminal frame {} needs 4 bytes", header[0])))
    };
    match header[0] {
        DATA => Ok(Some(TerminalFrame::Data(payload))),
        RESIZE => {
            let b = four(&payload)?;
            let size = TtySize {
                rows: u16::from_be_bytes([b[0], b[1]]),
                cols: u16::from_be_bytes([b[2], b[3]]),
            };
            if !size.is_valid() {
                return Err(invalid(format!(
                    "terminal size {}x{} is outside 1..={MAX_TTY_SIDE}",
                    size.rows, size.cols
                )));
            }
            Ok(Some(TerminalFrame::Resize(size)))
        }
        EXIT => Ok(Some(TerminalFrame::Exit(i32::from_be_bytes(four(&payload)?)))),
        REFUSED => Ok(Some(TerminalFrame::Refused(u32::from_be_bytes(four(&payload)?)))),
        REPORT => serde_json::from_slice(&payload)
            .map(|report| Some(TerminalFrame::Report(report)))
            .map_err(|error| invalid(format!("terminal report: {error}"))),
        other => Err(invalid(format!("unknown terminal frame kind {other}"))),
    }
}

/// Writes one frame and flushes it.
pub async fn write_terminal_frame(
    writer: &mut (impl AsyncWrite + Unpin),
    frame: &TerminalFrame,
) -> io::Result<()> {
    let (kind, payload): (u8, Cow<'_, [u8]>) = match frame {
        TerminalFrame::Data(bytes) => (DATA, Cow::Borrowed(bytes)),
        TerminalFrame::Resize(size) => {
            let mut b = size.rows.to_be_bytes().to_vec();
            b.extend_from_slice(&size.cols.to_be_bytes());
            (RESIZE, Cow::Owned(b))
        }
        TerminalFrame::Exit(code) => (EXIT, Cow::Owned(code.to_be_bytes().to_vec())),
        TerminalFrame::Report(report) => (REPORT, Cow::Owned(serde_json::to_vec(report)?)),
        TerminalFrame::Refused(count) => (REFUSED, Cow::Owned(count.to_be_bytes().to_vec())),
    };
    if payload.len() > MAX_TERMINAL_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("terminal frame of {} bytes, more than {MAX_TERMINAL_FRAME}", payload.len()),
        ));
    }
    let len = u32::try_from(payload.len()).map_err(|_| invalid("frame length"))?;
    let mut encoded = Vec::with_capacity(5 + payload.len());
    encoded.push(kind);
    encoded.extend_from_slice(&len.to_be_bytes());
    encoded.extend_from_slice(&payload);
    writer.write_all(&encoded).await?;
    writer.flush().await
}

#[cfg(test)]
mod tests {
    use tokio::io::duplex;

    use super::*;

    async fn round_trip(frame: TerminalFrame) -> TerminalFrame {
        let (mut a, mut b) = duplex(MAX_TERMINAL_FRAME * 2);
        write_terminal_frame(&mut a, &frame).await.unwrap();
        read_terminal_frame(&mut b).await.unwrap().unwrap()
    }

    #[tokio::test]
    async fn frames_round_trip() {
        let report = TerminalReport {
            bytes_out: 12,
            bytes_in: 3,
            dropped: BTreeMap::from([("osc".to_owned(), 2)]),
            refused: 1,
        };
        for frame in [
            TerminalFrame::Data(b"hello \x1b[31mred\x1b[0m".to_vec()),
            TerminalFrame::Data(Vec::new()),
            TerminalFrame::Resize(TtySize { rows: 40, cols: 120 }),
            TerminalFrame::Exit(0),
            TerminalFrame::Exit(128 + 9),
            TerminalFrame::Refused(3),
            TerminalFrame::Report(report),
        ] {
            assert_eq!(round_trip(frame.clone()).await, frame);
        }
    }

    #[tokio::test]
    async fn end_of_stream_between_frames_is_none_and_inside_one_is_an_error() {
        let (a, mut b) = duplex(64);
        drop(a);
        assert!(read_terminal_frame(&mut b).await.unwrap().is_none());

        let (mut a, mut b) = duplex(64);
        a.write_all(&[DATA, 0, 0, 0, 9, b'x']).await.unwrap();
        drop(a);
        let error = read_terminal_frame(&mut b).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn refuses_oversized_unknown_and_malformed_frames() {
        let too_long = u32::try_from(MAX_TERMINAL_FRAME + 1).unwrap().to_be_bytes();
        for bytes in [
            vec![DATA, too_long[0], too_long[1], too_long[2], too_long[3]],
            vec![6, 0, 0, 0, 0],
            vec![RESIZE, 0, 0, 0, 2, 0, 1],
            vec![RESIZE, 0, 0, 0, 4, 0, 0, 0, 80],
            vec![RESIZE, 0, 0, 0, 4, 0x27, 0x11, 0, 80],
            vec![EXIT, 0, 0, 0, 1, 0],
            vec![REFUSED, 0, 0, 0, 2, 0, 1],
            vec![REPORT, 0, 0, 0, 2, b'{', b'x'],
        ] {
            let (mut a, mut b) = duplex(64);
            a.write_all(&bytes).await.unwrap();
            let error = read_terminal_frame(&mut b).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{bytes:?}");
        }
        let (mut a, _b) = duplex(64);
        let error = write_terminal_frame(&mut a, &TerminalFrame::Data(vec![0; MAX_TERMINAL_FRAME + 1]))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn sizes_and_hello_are_checked() {
        assert!(TtySize { rows: 1, cols: 1 }.is_valid());
        assert!(TtySize { rows: MAX_TTY_SIDE, cols: MAX_TTY_SIDE }.is_valid());
        assert!(!TtySize { rows: 0, cols: 80 }.is_valid());
        assert!(!TtySize { rows: 24, cols: MAX_TTY_SIDE + 1 }.is_valid());
        let extra = r#"{"version":1,"token":"t","request_id":"r1","uid":0}"#;
        assert!(serde_json::from_str::<TerminalHello>(extra).is_err());
        let extra = r#"{"rows":24,"cols":80,"xpixel":0}"#;
        assert!(serde_json::from_str::<TtySize>(extra).is_err());
    }
}
