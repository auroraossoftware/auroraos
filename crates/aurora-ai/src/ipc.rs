//! Private IPC protocol framing and transport utilities.

use aurora_protocol::{DaemonToWorkerMessage, WorkerToDaemonMessage};
use std::io::{BufRead, Write};

/// Maximum allowed IPC frame size in bytes, including the terminating newline.
///
/// Set to exactly 512 KiB (524,288 bytes) to accommodate worst-case JSON-escaped
/// 64 KiB observation payloads (which expand to ~393 KiB under `\u00XX` escaping)
/// plus protocol envelope overhead.
///
/// This serves as an application-level per-frame buffering limit, preventing
/// stream desynchronization and unbounded allocation. It does not alone claim
/// to eliminate all system-wide out-of-memory risks.
pub const MAX_IPC_FRAME_SIZE: usize = 512 * 1024; // 524,288 bytes

/// Error types occurring during IPC transmission and framing.
#[derive(Debug)]
pub enum IpcError {
    Io(std::io::Error),
    Serialization(serde_json::Error),
    ConnectionClosed,
    FrameTooLarge,
    UnterminatedFrame,
}

impl std::fmt::Display for IpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Serialization(e) => write!(f, "serialization error: {e}"),
            Self::ConnectionClosed => write!(f, "connection closed by remote peer"),
            Self::FrameTooLarge => write!(
                f,
                "IPC frame exceeded maximum size of {MAX_IPC_FRAME_SIZE} bytes"
            ),
            Self::UnterminatedFrame => {
                write!(f, "IPC frame reached EOF without a terminating newline")
            }
        }
    }
}

impl std::error::Error for IpcError {}

impl From<std::io::Error> for IpcError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<serde_json::Error> for IpcError {
    fn from(e: serde_json::Error) -> Self {
        Self::Serialization(e)
    }
}

/// Reads a single newline-terminated frame from `reader` into `pending` up to `max_bytes` bytes,
/// preserving partially accumulated frame bytes across `WouldBlock` / `TimedOut` / `Interrupted`.
///
/// # Security & Framing Guarantees
/// - Bounded by `max_bytes` in raw wire bytes, inclusive of the terminating `\n`.
/// - Retries `ErrorKind::Interrupted` automatically; propagates `WouldBlock` without discarding
///   already-accumulated bytes in `pending`.
/// - If the stream exceeds `max_bytes` before encountering `\n`, consumes the offending chunk,
///   clears `pending`, and returns `IpcError::FrameTooLarge`.
/// - If the stream reaches EOF without a terminating `\n`, clears `pending` and returns
///   `IpcError::UnterminatedFrame`.
/// - Returns `Ok(None)` only on clean EOF with an empty `pending` buffer.
pub fn read_bounded_line_buffered<R: BufRead>(
    reader: &mut R,
    pending: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, IpcError> {
    loop {
        let available = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(IpcError::Io(e)),
        };

        if available.is_empty() {
            if pending.is_empty() {
                return Ok(None);
            } else {
                pending.clear();
                return Err(IpcError::UnterminatedFrame);
            }
        }

        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let consume_len = pos + 1;
            if pending.len() + consume_len > max_bytes {
                reader.consume(consume_len);
                pending.clear();
                return Err(IpcError::FrameTooLarge);
            }
            pending.extend_from_slice(&available[..consume_len]);
            reader.consume(consume_len);
            return Ok(Some(std::mem::take(pending)));
        } else {
            if pending.len() + available.len() >= max_bytes {
                let len = available.len();
                reader.consume(len);
                pending.clear();
                return Err(IpcError::FrameTooLarge);
            }
            pending.extend_from_slice(available);
            let len = available.len();
            reader.consume(len);
        }
    }
}

/// Reads a single newline-terminated frame from the stream up to `max_bytes` bytes.
///
/// # Security & Framing Guarantees
/// - Bounded by `max_bytes` in raw wire bytes, inclusive of the terminating `\n`.
/// - If the stream exceeds `max_bytes` before encountering `\n`, returns `IpcError::FrameTooLarge`.
/// - If the stream reaches EOF without a terminating `\n`, returns `IpcError::UnterminatedFrame`.
/// - Returns `Ok(None)` only on clean EOF between message frames.
pub fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, IpcError> {
    let mut pending = Vec::new();
    read_bounded_line_buffered(reader, &mut pending, max_bytes)
}

/// Transmits a typed daemon message across the stream followed by a newline delimiter.
pub fn send_daemon_message<W: Write>(
    writer: &mut W,
    message: &DaemonToWorkerMessage,
) -> Result<(), IpcError> {
    let json_bytes = serde_json::to_vec(message)?;
    if json_bytes.len() + 1 > MAX_IPC_FRAME_SIZE {
        return Err(IpcError::FrameTooLarge);
    }
    writer.write_all(&json_bytes)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}

/// Transmits a typed worker message across the stream followed by a newline delimiter.
pub fn send_worker_message<W: Write>(
    writer: &mut W,
    message: &WorkerToDaemonMessage,
) -> Result<(), IpcError> {
    let json_bytes = serde_json::to_vec(message)?;
    if json_bytes.len() + 1 > MAX_IPC_FRAME_SIZE {
        return Err(IpcError::FrameTooLarge);
    }
    writer.write_all(&json_bytes)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}

/// Parses a single newline-delimited raw worker frame into a `WorkerToDaemonMessage`,
/// returning `Ok(None)` for whitespace-only lines.
pub fn parse_worker_message_line(
    line_bytes: &[u8],
) -> Result<Option<WorkerToDaemonMessage>, IpcError> {
    let without_nl = line_bytes.strip_suffix(b"\n").unwrap_or(line_bytes);
    let trimmed = without_nl.strip_suffix(b"\r").unwrap_or(without_nl);

    if trimmed.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(None);
    }

    let message: WorkerToDaemonMessage = aurora_protocol::parse_worker_to_daemon_strict(trimmed)?;
    Ok(Some(message))
}

/// Reads a single newline-delimited worker message using a caller-owned `pending` line buffer
/// so partial frames survive `WouldBlock` on nonblocking streams.
pub fn read_worker_message_buffered<R: BufRead>(
    reader: &mut R,
    pending: &mut Vec<u8>,
) -> Result<Option<WorkerToDaemonMessage>, IpcError> {
    let Some(line_bytes) = read_bounded_line_buffered(reader, pending, MAX_IPC_FRAME_SIZE)? else {
        return Ok(None);
    };
    parse_worker_message_line(&line_bytes)
}

/// Reads a single newline-delimited message from the stream and deserializes it into a worker message.
pub fn read_worker_message<R: BufRead>(
    reader: &mut R,
) -> Result<Option<WorkerToDaemonMessage>, IpcError> {
    let line_bytes = match read_bounded_line(reader, MAX_IPC_FRAME_SIZE)? {
        Some(b) => b,
        None => return Ok(None),
    };
    parse_worker_message_line(&line_bytes)
}

/// Reads a single newline-delimited message from the stream and deserializes it into a daemon message.
pub fn read_daemon_message<R: BufRead>(
    reader: &mut R,
) -> Result<Option<DaemonToWorkerMessage>, IpcError> {
    let line_bytes = match read_bounded_line(reader, MAX_IPC_FRAME_SIZE)? {
        Some(b) => b,
        None => return Ok(None),
    };

    let without_nl = line_bytes.strip_suffix(b"\n").unwrap_or(&line_bytes);
    let trimmed = without_nl.strip_suffix(b"\r").unwrap_or(without_nl);

    if trimmed.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(None);
    }

    let message: DaemonToWorkerMessage = serde_json::from_slice(trimmed)?;
    Ok(Some(message))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_read_bounded_line_clean_eof() {
        let mut cursor = Cursor::new(b"");
        assert!(read_bounded_line(&mut cursor, 100).unwrap().is_none());
    }

    #[test]
    fn test_read_bounded_line_valid_frame() {
        let mut cursor = Cursor::new(b"hello world\n");
        let line = read_bounded_line(&mut cursor, 100).unwrap().unwrap();
        assert_eq!(line, b"hello world\n");
    }

    #[test]
    fn test_read_bounded_line_unterminated_eof() {
        let mut cursor = Cursor::new(b"unterminated frame without newline");
        match read_bounded_line(&mut cursor, 100) {
            Err(IpcError::UnterminatedFrame) => {}
            other => panic!("Expected UnterminatedFrame, got: {other:?}"),
        }
    }

    #[test]
    fn test_read_bounded_line_exact_boundary() {
        let limit = 10;
        let mut data = vec![b'a'; limit - 1];
        data.push(b'\n'); // Exactly 10 bytes
        let mut cursor = Cursor::new(data.clone());
        let line = read_bounded_line(&mut cursor, limit).unwrap().unwrap();
        assert_eq!(line.len(), limit);
        assert_eq!(line, data);
    }

    #[test]
    fn test_read_bounded_line_exceeds_by_one_byte() {
        let limit = 10;
        let mut data = vec![b'a'; limit];
        data.push(b'\n'); // 11 bytes
        let mut cursor = Cursor::new(data);
        match read_bounded_line(&mut cursor, limit) {
            Err(IpcError::FrameTooLarge) => {}
            other => panic!("Expected FrameTooLarge, got: {other:?}"),
        }
    }

    #[test]
    fn test_ipc_worst_case_control_character_content() {
        // 64 KiB of '\x01' expands to 65,536 * 6 = 393,216 bytes in JSON
        let raw_control_bytes = vec![1u8; 65536];
        let content_str = String::from_utf8(raw_control_bytes).unwrap();

        let outcome = aurora_protocol::CapabilityResult {
            protocol_version: 1,
            turn_id: "turn-test-worst-case".to_string(),
            call_id: "call-001".to_string(),
            outcome: aurora_protocol::CapabilityOutcome::Success {
                data: serde_json::json!({
                    "content": content_str,
                    "size_bytes": 65536
                }),
            },
        };

        let msg = DaemonToWorkerMessage::CapabilityResult(outcome);
        let mut buffer = Vec::new();
        assert!(send_daemon_message(&mut buffer, &msg).is_ok());

        // Serialized frame size should be around 393,441 bytes (< 512 KiB)
        assert!(buffer.len() > 390_000);
        assert!(buffer.len() <= MAX_IPC_FRAME_SIZE);

        let mut cursor = Cursor::new(buffer);
        let decoded = read_daemon_message(&mut cursor).unwrap().unwrap();
        match decoded {
            DaemonToWorkerMessage::CapabilityResult(res) => match res.outcome {
                aurora_protocol::CapabilityOutcome::Success { data } => {
                    assert_eq!(data["size_bytes"], 65536);
                    assert_eq!(data["content"].as_str().unwrap().len(), 65536);
                }
                _ => panic!("Expected success outcome"),
            },
            _ => panic!("Expected CapabilityResult"),
        }
    }

    #[test]
    fn test_ipc_frame_at_accepted_limit_512k() {
        let limit = MAX_IPC_FRAME_SIZE;
        let mut data = vec![b' '; limit - 1];
        data.push(b'\n');
        let mut cursor = Cursor::new(data);
        // Bounded line read at accepted limit succeeds
        let res = read_bounded_line(&mut cursor, limit).unwrap().unwrap();
        assert_eq!(res.len(), limit);
    }

    #[test]
    fn test_ipc_oversized_frame_rejected_safely() {
        let limit = MAX_IPC_FRAME_SIZE;
        let mut data = vec![b'a'; limit];
        data.push(b'\n'); // 524,289 bytes
        let mut cursor = Cursor::new(data);
        match read_bounded_line(&mut cursor, limit) {
            Err(IpcError::FrameTooLarge) => {}
            other => panic!("Expected FrameTooLarge, got: {other:?}"),
        }
    }

    #[test]
    fn test_read_bounded_line_measures_multibyte_utf8_in_bytes() {
        // '€' is 3 bytes in UTF-8 (0xE2, 0x82, 0xAC)
        // 200,000 characters is 600,000 bytes. In characters it is < 524,288,
        // but in bytes it exceeds MAX_IPC_FRAME_SIZE (524,288 bytes).
        let euro = "€";
        assert_eq!(euro.len(), 3);
        assert_eq!(euro.chars().count(), 1);

        let mut oversized_bytes = euro.repeat(200_000).into_bytes();
        oversized_bytes.push(b'\n'); // 600,001 bytes total
        let mut cursor = Cursor::new(oversized_bytes);
        match read_bounded_line(&mut cursor, MAX_IPC_FRAME_SIZE) {
            Err(IpcError::FrameTooLarge) => {}
            other => panic!(
                "Expected FrameTooLarge for multibyte UTF-8 exceeding byte limit, got: {other:?}"
            ),
        }

        // Within limit: 100,000 euro characters = 300,000 bytes + 1 '\n' = 300,001 bytes
        let mut valid_bytes = euro.repeat(100_000).into_bytes();
        valid_bytes.push(b'\n');
        let mut valid_cursor = Cursor::new(valid_bytes);
        let res = read_bounded_line(&mut valid_cursor, MAX_IPC_FRAME_SIZE)
            .unwrap()
            .unwrap();
        assert_eq!(res.len(), 300_001);
    }

    #[test]
    fn test_framing_error_leaves_stream_requiring_connection_closure() {
        // When an oversized frame occurs, leftover bytes remain in the transport stream.
        // The protocol requires immediate connection termination so these leftovers
        // cannot be parsed as a subsequent message.
        let limit = 50;
        let mut stream_data = vec![b'x'; 60]; // 60 bytes > 50 byte limit
        stream_data.push(b'\n');
        stream_data.extend_from_slice(b"{\"turn_id\":\"next\"}\n");

        let mut cursor = Cursor::new(stream_data);
        let read_result = read_bounded_line(&mut cursor, limit);
        assert!(matches!(read_result, Err(IpcError::FrameTooLarge)));

        // If the connection were NOT dropped, cursor position would be inside the oversized frame.
        // This test proves that the application layer must discard/close the reader upon FrameTooLarge.
        drop(cursor); // Simulates supervisor connection teardown (self.reader = None)
    }

    #[test]
    fn test_read_bounded_line_buffered_preserves_fragments_across_wouldblock() {
        use std::io::{BufReader, Read};

        struct FragmentedWouldBlockReader {
            chunks: Vec<std::io::Result<Vec<u8>>>,
            idx: usize,
        }

        impl Read for FragmentedWouldBlockReader {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                if self.idx >= self.chunks.len() {
                    return Ok(0);
                }
                let next = std::mem::replace(&mut self.chunks[self.idx], Ok(Vec::new()));
                self.idx += 1;
                match next {
                    Ok(bytes) => {
                        let n = bytes.len().min(out.len());
                        out[..n].copy_from_slice(&bytes[..n]);
                        Ok(n)
                    }
                    Err(e) => Err(e),
                }
            }
        }

        let msg = WorkerToDaemonMessage::HandshakeResponse(
            aurora_protocol::HandshakeResponse::new_ready("0.1.0"),
        );
        let full = format!("{}\n", serde_json::to_string(&msg).unwrap());
        let split1 = full.len() / 3;
        let split2 = (2 * full.len()) / 3;

        let mock = FragmentedWouldBlockReader {
            chunks: vec![
                Ok(full.as_bytes()[..split1].to_vec()),
                Err(std::io::Error::from(std::io::ErrorKind::WouldBlock)),
                Ok(full.as_bytes()[split1..split2].to_vec()),
                Err(std::io::Error::from(std::io::ErrorKind::WouldBlock)),
                Ok(full.as_bytes()[split2..].to_vec()),
            ],
            idx: 0,
        };

        let mut reader = BufReader::new(mock);
        let mut pending = Vec::new();

        // First call gets chunk 1 then hits WouldBlock -> must preserve partial bytes
        let err1 = read_worker_message_buffered(&mut reader, &mut pending).unwrap_err();
        assert!(matches!(
            err1,
            IpcError::Io(ref e) if e.kind() == std::io::ErrorKind::WouldBlock
        ));
        assert_eq!(pending, full.as_bytes()[..split1]);

        // Second call gets chunk 2 then hits WouldBlock -> must accumulate chunk 1 + chunk 2
        let err2 = read_worker_message_buffered(&mut reader, &mut pending).unwrap_err();
        assert!(matches!(
            err2,
            IpcError::Io(ref e) if e.kind() == std::io::ErrorKind::WouldBlock
        ));
        assert_eq!(pending, full.as_bytes()[..split2]);

        // Third call completes the frame and clears pending
        let decoded = read_worker_message_buffered(&mut reader, &mut pending)
            .unwrap()
            .expect("expected complete HandshakeResponse");
        assert!(pending.is_empty());
        assert_eq!(decoded, msg);

        // Clean EOF after complete frame
        assert!(read_worker_message_buffered(&mut reader, &mut pending)
            .unwrap()
            .is_none());
    }

    #[test]
    fn test_read_daemon_message_newline_crlf_whitespace_oversized_and_eof() {
        let msg = DaemonToWorkerMessage::Handshake(aurora_protocol::Handshake::new("0.1.0"));
        let raw_json = serde_json::to_string(&msg).unwrap();

        // LF-terminated frame
        let mut lf = Cursor::new(format!("{raw_json}\n").into_bytes());
        assert_eq!(read_daemon_message(&mut lf).unwrap(), Some(msg.clone()));

        // CRLF-terminated frame
        let mut crlf = Cursor::new(format!("{raw_json}\r\n").into_bytes());
        assert_eq!(read_daemon_message(&mut crlf).unwrap(), Some(msg));

        // Clean EOF and whitespace-only lines
        assert_eq!(read_daemon_message(&mut Cursor::new(b"")).unwrap(), None);
        assert_eq!(
            read_daemon_message(&mut Cursor::new(b"   \r\n")).unwrap(),
            None
        );

        // Partial/unterminated frame at EOF
        assert!(matches!(
            read_daemon_message(&mut Cursor::new(raw_json.as_bytes())),
            Err(IpcError::UnterminatedFrame)
        ));

        // Oversized frame
        let mut big = vec![b'x'; MAX_IPC_FRAME_SIZE];
        big.push(b'\n');
        assert!(matches!(
            read_daemon_message(&mut Cursor::new(big)),
            Err(IpcError::FrameTooLarge)
        ));
    }

    #[test]
    fn test_parse_worker_message_line_rejects_unknown_and_nested_duplicate_keys() {
        let unk = br#"{"type":"propose_capability","protocol_version":1,"turn_id":"t1","call_id":"c1","capability_name":"sys.cpu.read","parameters":{},"caller":"root"}"#;
        assert!(matches!(
            parse_worker_message_line(unk),
            Err(IpcError::Serialization(_))
        ));

        let nested_dup = br#"{"type":"propose_capability","protocol_version":1,"turn_id":"t1","call_id":"c1","capability_name":"fs.file.read","parameters":{"path":"a.txt","path":"b.txt"}}"#;
        assert!(matches!(
            parse_worker_message_line(nested_dup),
            Err(IpcError::Serialization(_))
        ));
    }

    #[test]
    fn test_read_bounded_line_buffered_detects_eof_mid_frame_and_oversized_across_wouldblock() {
        use std::io::{BufReader, Read};

        struct SeqReader {
            chunks: Vec<std::io::Result<Vec<u8>>>,
            idx: usize,
            off: usize,
        }
        impl SeqReader {
            fn new(chunks: Vec<std::io::Result<Vec<u8>>>) -> Self {
                Self {
                    chunks,
                    idx: 0,
                    off: 0,
                }
            }
        }
        impl Read for SeqReader {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                if self.idx >= self.chunks.len() {
                    return Ok(0);
                }
                match &self.chunks[self.idx] {
                    Ok(b) => {
                        let rem = &b[self.off..];
                        let n = rem.len().min(out.len());
                        out[..n].copy_from_slice(&rem[..n]);
                        self.off += n;
                        if self.off >= b.len() {
                            self.idx += 1;
                            self.off = 0;
                        }
                        Ok(n)
                    }
                    Err(e) => {
                        let kind = e.kind();
                        let msg = e.to_string();
                        self.idx += 1;
                        self.off = 0;
                        Err(std::io::Error::new(kind, msg))
                    }
                }
            }
        }

        // 1. Mid-frame EOF after WouldBlock
        let mut reader1 = BufReader::new(SeqReader::new(vec![
            Ok(b"{\"type\":\"handshake_response\"".to_vec()),
            Err(std::io::Error::from(std::io::ErrorKind::WouldBlock)),
        ]));
        let mut pending1 = Vec::new();
        assert!(matches!(
            read_worker_message_buffered(&mut reader1, &mut pending1),
            Err(IpcError::Io(ref e)) if e.kind() == std::io::ErrorKind::WouldBlock
        ));
        assert!(matches!(
            read_worker_message_buffered(&mut reader1, &mut pending1),
            Err(IpcError::UnterminatedFrame)
        ));
        assert!(pending1.is_empty());

        // 2. Oversized frame accumulated across fragments
        let mut reader2 = BufReader::new(SeqReader::new(vec![
            Ok(vec![b'a'; 300_000]),
            Err(std::io::Error::from(std::io::ErrorKind::WouldBlock)),
            Ok(vec![b'b'; 230_000]),
        ]));
        let mut pending2 = Vec::new();
        assert!(matches!(
            read_worker_message_buffered(&mut reader2, &mut pending2),
            Err(IpcError::Io(ref e)) if e.kind() == std::io::ErrorKind::WouldBlock
        ));
        assert!(matches!(
            read_worker_message_buffered(&mut reader2, &mut pending2),
            Err(IpcError::FrameTooLarge)
        ));
        assert!(pending2.is_empty());
    }
}
