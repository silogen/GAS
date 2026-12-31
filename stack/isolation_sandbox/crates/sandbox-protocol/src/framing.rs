// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

use std::io;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Reads one `\n`-terminated frame of at most `max_bytes` (terminator excluded).
///
/// Takes a buffered reader that the caller keeps for the life of the stream, so
/// bytes after the terminator (e.g. a raw export payload) stay buffered.
pub async fn read_json_line(
    reader: &mut (impl AsyncBufRead + Unpin),
    max_bytes: usize,
) -> io::Result<Vec<u8>> {
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut line = Vec::new();
    let read = (&mut *reader)
        .take(limit)
        .read_until(b'\n', &mut line)
        .await?;
    if read == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "empty JSON line",
        ));
    }
    if line.last() != Some(&b'\n') {
        return Err(io::Error::new(
            if line.len() > max_bytes {
                io::ErrorKind::InvalidData
            } else {
                io::ErrorKind::UnexpectedEof
            },
            "unterminated or oversized JSON line",
        ));
    }
    line.pop();
    Ok(line)
}

/// `read_json_line` for a read that may be dropped part way, as in a
/// `select!`: what it took of a frame is kept, and the next read goes on from
/// there. Bytes after a frame's terminator stay in the reader.
#[derive(Debug, Default)]
pub struct FrameReader {
    pending: Vec<u8>,
}

impl FrameReader {
    /// The next frame, as `read_json_line` returns it.
    pub async fn next(
        &mut self,
        reader: &mut (impl AsyncBufRead + Unpin),
        max_bytes: usize,
    ) -> io::Result<Vec<u8>> {
        loop {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                let message = if self.pending.is_empty() {
                    "empty JSON line"
                } else {
                    "unterminated or oversized JSON line"
                };
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, message));
            }
            let end = available.iter().position(|&byte| byte == b'\n');
            let take = end.map_or(available.len(), |at| at + 1);
            if self.pending.len() + take > max_bytes.saturating_add(1) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unterminated or oversized JSON line",
                ));
            }
            self.pending.extend_from_slice(&available[..take]);
            reader.consume(take);
            if end.is_some() {
                let mut line = std::mem::take(&mut self.pending);
                line.pop();
                return Ok(line);
            }
        }
    }
}

/// Serializes `value` as one JSON line.
pub async fn write_json_line(
    stream: &mut (impl AsyncWrite + Unpin),
    value: &impl serde::Serialize,
) -> io::Result<()> {
    let mut encoded = serde_json::to_vec(value)?;
    encoded.push(b'\n');
    stream.write_all(&encoded).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use tokio::io::{duplex, AsyncWriteExt, BufReader};

    use super::*;

    #[tokio::test]
    async fn rejects_oversized_input() {
        let (mut writer, reader) = duplex(64);
        writer.write_all(b"12345\n").await.unwrap();
        drop(writer);
        let error = read_json_line(&mut BufReader::new(reader), 4)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn requires_terminator() {
        let (mut writer, reader) = duplex(64);
        writer.write_all(b"{}").await.unwrap();
        drop(writer);
        let error = read_json_line(&mut BufReader::new(reader), 16)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn keeps_bytes_after_terminator_buffered() {
        let (mut writer, reader) = duplex(64);
        writer.write_all(b"{}\nRAW").await.unwrap();
        drop(writer);
        let mut reader = BufReader::new(reader);
        assert_eq!(read_json_line(&mut reader, 16).await.unwrap(), b"{}");
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"RAW");
    }

    #[tokio::test]
    async fn a_frame_reader_dropped_mid_frame_loses_nothing() {
        let (mut writer, reader) = duplex(64);
        let mut reader = BufReader::new(reader);
        let mut frames = FrameReader::default();
        writer.write_all(b"{\"a\":").await.unwrap();
        let dropped = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            frames.next(&mut reader, 16),
        )
        .await;
        assert!(dropped.is_err(), "no frame yet");
        writer.write_all(b"1}\n{}\nRAW").await.unwrap();
        drop(writer);
        assert_eq!(frames.next(&mut reader, 16).await.unwrap(), b"{\"a\":1}");
        assert_eq!(frames.next(&mut reader, 16).await.unwrap(), b"{}");
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"RAW");
        let error = frames.next(&mut reader, 16).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn a_frame_reader_refuses_what_read_json_line_refuses() {
        for (input, kind) in [
            (&b"12345\n"[..], io::ErrorKind::InvalidData),
            (b"{}", io::ErrorKind::UnexpectedEof),
        ] {
            let (mut writer, reader) = duplex(64);
            writer.write_all(input).await.unwrap();
            drop(writer);
            let mut reader = BufReader::new(reader);
            let error = FrameReader::default().next(&mut reader, 4).await.unwrap_err();
            assert_eq!(error.kind(), kind, "{input:?}");
        }
        let (mut writer, reader) = duplex(64);
        writer.write_all(b"1234\n").await.unwrap();
        assert_eq!(
            FrameReader::default().next(&mut BufReader::new(reader), 4).await.unwrap(),
            b"1234",
            "max_bytes excludes the terminator"
        );
    }
}
