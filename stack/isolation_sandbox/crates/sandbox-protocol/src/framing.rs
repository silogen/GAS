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
}
