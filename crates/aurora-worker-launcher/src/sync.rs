//! Bounded binary synchronization protocol over FD 3 (`sync_pipe`) and FD 5 (`boot_ack`).
//!
//! Frame format (8-byte fixed header + up to 518-byte payload, max complete frame 526 bytes):
//! - Bytes `0..2`: `magic = [0x41, 0x53]` (`"AS"`)
//! - Byte `2`: `version = 0x01`
//! - Byte `3`: `msg_type` (`0x01` WORKER_FORKED, `0x02` SANDBOX_READY, `0x03` SANDBOX_FAILED)
//! - Bytes `4..6`: `payload_len` (`u16` BE, max `518`)
//! - Bytes `6..8`: `reserved = 0x0000` (`u16` BE)

use std::os::unix::io::RawFd;

/// Magic header prefix `"AS"`.
pub const SYNC_MAGIC: [u8; 2] = [0x41, 0x53];

/// Wire protocol version.
pub const SYNC_VERSION: u8 = 0x01;

/// Fixed frame header length in bytes.
pub const SYNC_HEADER_BYTES: usize = 8;

/// Maximum payload length in bytes.
pub const MAX_SYNC_PAYLOAD_BYTES: usize = 518;

/// Maximum complete serialized frame length in bytes (`8 + 518 = 526`).
pub const MAX_SYNC_FRAME_BYTES: usize = SYNC_HEADER_BYTES + MAX_SYNC_PAYLOAD_BYTES;

/// Linux `PIPE_BUF` atomic write guarantee (`4096` bytes).
pub const LINUX_PIPE_BUF_BYTES: usize = 4096;

// Compile-time guarantee that every complete FD 3 frame fits in a single atomic kernel pipe write.
const _: () = assert!(MAX_SYNC_FRAME_BYTES <= LINUX_PIPE_BUF_BYTES);

/// Frame message types on FD 3.
pub const SYNC_MSG_WORKER_FORKED: u8 = 0x01;
pub const SYNC_MSG_SANDBOX_READY: u8 = 0x02;
pub const SYNC_MSG_SANDBOX_FAILED: u8 = 0x03;

/// `SANDBOX_FAILED` failure stage markers.
pub const FAILURE_STAGE_PRE_READINESS: u8 = 0x01;
pub const FAILURE_STAGE_EXEC_HANDOFF: u8 = 0x02;

/// Fixed prefix size inside `SANDBOX_FAILED` payload:
/// `err_code(4) + failure_stage(1) + reserved_flags(1) + os_errno(4) + diag_len(2) = 12`.
pub const SANDBOX_FAILED_PREFIX_BYTES: usize = 12;

/// Maximum UTF-8 diagnostic byte length inside `SANDBOX_FAILED` (`518 - 12 = 506`).
pub const MAX_FAILURE_DIAG_BYTES: usize = MAX_SYNC_PAYLOAD_BYTES - SANDBOX_FAILED_PREFIX_BYTES;

/// Phase 3 LauncherProbe positive bootstrap entry token sent on FD 5 (`boot_ack_write`).
pub const BOOT_ACK_ENTERED: u8 = 0x02;

/// Phase 4 production FD 5 token: Python bootstrap initialized (`mm->dumpable == 1`);
/// supervisor may perform `/proc/<Pw>/exe` verification before releasing seal.
pub const BOOT_PRE_SEAL_READY: u8 = 0x01;

/// Phase 4 production FD 5 token: Supervisor verified executable identity;
/// Python bootstrap may load `aurora_seal.so`, set `dumpable = 0`, and apply Stage 2.
pub const BOOT_RELEASE_SEAL: u8 = 0x02;

/// Phase 4 production FD 5 token: Python bootstrap completed `PR_SET_DUMPABLE(0)`,
/// verified `PR_GET_DUMPABLE == 0`, installed Seccomp Stage 2, and registered `SIGTERM`.
pub const BOOT_ACK_SEALED: u8 = 0x03;

/// Decoded FD 3 synchronization message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncMessage {
    WorkerForked {
        worker_pid: u32,
    },
    SandboxReady {
        status_code: u32,
        landlock_abi: u32,
    },
    SandboxFailed {
        err_code: u32,
        failure_stage: u8,
        os_errno: i32,
        diagnostic: String,
    },
}

/// Errors returned by FD 3 sync frame encoding, atomic writing, or decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncCodecError {
    InvalidMagic([u8; 2]),
    UnsupportedVersion(u8),
    InvalidMessageType(u8),
    NonZeroReserved(u16),
    PayloadTooLarge(usize),
    InvalidPayloadLength {
        msg_type: u8,
        expected: &'static str,
        actual: usize,
    },
    InvalidWorkerPid(u32),
    InvalidFailureStage(u8),
    NonZeroFailureFlags(u8),
    InvalidUtf8Diagnostic,
    IncompleteBuffer,
    WriteFailed(i32),
    PartialWrite {
        expected: usize,
        written: usize,
    },
}

impl std::fmt::Display for SyncCodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(f, "invalid sync magic: {m:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported sync version: 0x{v:02x}"),
            Self::InvalidMessageType(t) => write!(f, "invalid sync msg_type: 0x{t:02x}"),
            Self::NonZeroReserved(r) => write!(f, "nonzero sync reserved field: 0x{r:04x}"),
            Self::PayloadTooLarge(n) => {
                write!(
                    f,
                    "sync payload length {n} exceeds max {MAX_SYNC_PAYLOAD_BYTES}"
                )
            }
            Self::InvalidPayloadLength {
                msg_type,
                expected,
                actual,
            } => write!(
                f,
                "invalid payload_len {actual} for msg_type 0x{msg_type:02x} (expected {expected})"
            ),
            Self::InvalidWorkerPid(pid) => write!(f, "invalid zero worker PID: {pid}"),
            Self::InvalidFailureStage(s) => write!(f, "invalid SANDBOX_FAILED stage: 0x{s:02x}"),
            Self::NonZeroFailureFlags(fl) => {
                write!(f, "nonzero SANDBOX_FAILED flags: 0x{fl:02x}")
            }
            Self::InvalidUtf8Diagnostic => {
                write!(f, "SANDBOX_FAILED diagnostic is not valid UTF-8")
            }
            Self::IncompleteBuffer => write!(f, "incomplete sync frame buffer"),
            Self::WriteFailed(errno) => write!(f, "atomic sync write failed: errno {errno}"),
            Self::PartialWrite { expected, written } => write!(
                f,
                "partial sync frame write rejected: wrote {written} of {expected} bytes"
            ),
        }
    }
}

impl std::error::Error for SyncCodecError {}

/// Truncates a UTF-8 string cleanly on a character boundary to at most `max_bytes`.
pub fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Encodes a `SyncMessage` into a stack buffer `[u8; MAX_SYNC_FRAME_BYTES]` and returns the byte count.
pub fn encode_sync_frame(
    msg: &SyncMessage,
    out: &mut [u8; MAX_SYNC_FRAME_BYTES],
) -> Result<usize, SyncCodecError> {
    out[0..2].copy_from_slice(&SYNC_MAGIC);
    out[2] = SYNC_VERSION;
    out[6..8].copy_from_slice(&0u16.to_be_bytes());

    match msg {
        SyncMessage::WorkerForked { worker_pid } => {
            if *worker_pid == 0 {
                return Err(SyncCodecError::InvalidWorkerPid(0));
            }
            out[3] = SYNC_MSG_WORKER_FORKED;
            out[4..6].copy_from_slice(&(4u16).to_be_bytes());
            out[8..12].copy_from_slice(&worker_pid.to_be_bytes());
            Ok(SYNC_HEADER_BYTES + 4)
        }
        SyncMessage::SandboxReady {
            status_code,
            landlock_abi,
        } => {
            out[3] = SYNC_MSG_SANDBOX_READY;
            out[4..6].copy_from_slice(&(8u16).to_be_bytes());
            out[8..12].copy_from_slice(&status_code.to_be_bytes());
            out[12..16].copy_from_slice(&landlock_abi.to_be_bytes());
            Ok(SYNC_HEADER_BYTES + 8)
        }
        SyncMessage::SandboxFailed {
            err_code,
            failure_stage,
            os_errno,
            diagnostic,
        } => {
            if *failure_stage != FAILURE_STAGE_PRE_READINESS
                && *failure_stage != FAILURE_STAGE_EXEC_HANDOFF
            {
                return Err(SyncCodecError::InvalidFailureStage(*failure_stage));
            }
            let diag_trimmed = truncate_utf8(diagnostic, MAX_FAILURE_DIAG_BYTES);
            let diag_bytes = diag_trimmed.as_bytes();
            let payload_len = SANDBOX_FAILED_PREFIX_BYTES + diag_bytes.len();
            if payload_len > MAX_SYNC_PAYLOAD_BYTES {
                return Err(SyncCodecError::PayloadTooLarge(payload_len));
            }
            out[3] = SYNC_MSG_SANDBOX_FAILED;
            out[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
            out[8..12].copy_from_slice(&err_code.to_be_bytes());
            out[12] = *failure_stage;
            out[13] = 0x00;
            out[14..18].copy_from_slice(&os_errno.to_be_bytes());
            out[18..20].copy_from_slice(&(diag_bytes.len() as u16).to_be_bytes());
            out[20..20 + diag_bytes.len()].copy_from_slice(diag_bytes);
            Ok(SYNC_HEADER_BYTES + payload_len)
        }
    }
}

/// Validates an 8-byte sync frame header and returns `(msg_type, payload_len)`.
pub fn decode_sync_header(header: &[u8; SYNC_HEADER_BYTES]) -> Result<(u8, usize), SyncCodecError> {
    if header[0..2] != SYNC_MAGIC {
        return Err(SyncCodecError::InvalidMagic([header[0], header[1]]));
    }
    if header[2] != SYNC_VERSION {
        return Err(SyncCodecError::UnsupportedVersion(header[2]));
    }
    let msg_type = header[3];
    if msg_type != SYNC_MSG_WORKER_FORKED
        && msg_type != SYNC_MSG_SANDBOX_READY
        && msg_type != SYNC_MSG_SANDBOX_FAILED
    {
        return Err(SyncCodecError::InvalidMessageType(msg_type));
    }
    let payload_len = u16::from_be_bytes([header[4], header[5]]) as usize;
    if payload_len > MAX_SYNC_PAYLOAD_BYTES {
        return Err(SyncCodecError::PayloadTooLarge(payload_len));
    }
    let reserved = u16::from_be_bytes([header[6], header[7]]);
    if reserved != 0 {
        return Err(SyncCodecError::NonZeroReserved(reserved));
    }
    match msg_type {
        SYNC_MSG_WORKER_FORKED if payload_len != 4 => Err(SyncCodecError::InvalidPayloadLength {
            msg_type,
            expected: "4",
            actual: payload_len,
        }),
        SYNC_MSG_SANDBOX_READY if payload_len != 8 => Err(SyncCodecError::InvalidPayloadLength {
            msg_type,
            expected: "8",
            actual: payload_len,
        }),
        SYNC_MSG_SANDBOX_FAILED if payload_len < SANDBOX_FAILED_PREFIX_BYTES => {
            Err(SyncCodecError::InvalidPayloadLength {
                msg_type,
                expected: ">= 12",
                actual: payload_len,
            })
        }
        _ => Ok((msg_type, payload_len)),
    }
}

/// Decodes a validated `msg_type` + exact `payload` slice into a `SyncMessage`.
pub fn decode_sync_payload(msg_type: u8, payload: &[u8]) -> Result<SyncMessage, SyncCodecError> {
    match msg_type {
        SYNC_MSG_WORKER_FORKED => {
            if payload.len() != 4 {
                return Err(SyncCodecError::InvalidPayloadLength {
                    msg_type,
                    expected: "4",
                    actual: payload.len(),
                });
            }
            let worker_pid = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
            if worker_pid == 0 {
                return Err(SyncCodecError::InvalidWorkerPid(0));
            }
            Ok(SyncMessage::WorkerForked { worker_pid })
        }
        SYNC_MSG_SANDBOX_READY => {
            if payload.len() != 8 {
                return Err(SyncCodecError::InvalidPayloadLength {
                    msg_type,
                    expected: "8",
                    actual: payload.len(),
                });
            }
            let status_code = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
            let landlock_abi = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
            Ok(SyncMessage::SandboxReady {
                status_code,
                landlock_abi,
            })
        }
        SYNC_MSG_SANDBOX_FAILED => {
            if payload.len() < SANDBOX_FAILED_PREFIX_BYTES {
                return Err(SyncCodecError::InvalidPayloadLength {
                    msg_type,
                    expected: ">= 12",
                    actual: payload.len(),
                });
            }
            let err_code = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
            let failure_stage = payload[4];
            if failure_stage != FAILURE_STAGE_PRE_READINESS
                && failure_stage != FAILURE_STAGE_EXEC_HANDOFF
            {
                return Err(SyncCodecError::InvalidFailureStage(failure_stage));
            }
            let flags = payload[5];
            if flags != 0 {
                return Err(SyncCodecError::NonZeroFailureFlags(flags));
            }
            let os_errno = i32::from_be_bytes([payload[6], payload[7], payload[8], payload[9]]);
            let diag_len = u16::from_be_bytes([payload[10], payload[11]]) as usize;
            if SANDBOX_FAILED_PREFIX_BYTES + diag_len != payload.len() {
                return Err(SyncCodecError::InvalidPayloadLength {
                    msg_type,
                    expected: "12 + diag_len",
                    actual: payload.len(),
                });
            }
            let diag_str = std::str::from_utf8(&payload[12..12 + diag_len])
                .map_err(|_| SyncCodecError::InvalidUtf8Diagnostic)?
                .to_string();
            Ok(SyncMessage::SandboxFailed {
                err_code,
                failure_stage,
                os_errno,
                diagnostic: diag_str,
            })
        }
        other => Err(SyncCodecError::InvalidMessageType(other)),
    }
}

/// Decodes a complete raw frame from a single slice (for unit/mock verification).
pub fn decode_sync_frame(buf: &[u8]) -> Result<SyncMessage, SyncCodecError> {
    if buf.len() < SYNC_HEADER_BYTES {
        return Err(SyncCodecError::IncompleteBuffer);
    }
    let mut header = [0u8; SYNC_HEADER_BYTES];
    header.copy_from_slice(&buf[..SYNC_HEADER_BYTES]);
    let (msg_type, payload_len) = decode_sync_header(&header)?;
    if buf.len() != SYNC_HEADER_BYTES + payload_len {
        return Err(SyncCodecError::InvalidPayloadLength {
            msg_type,
            expected: "exact frame length",
            actual: buf.len().saturating_sub(SYNC_HEADER_BYTES),
        });
    }
    decode_sync_payload(msg_type, &buf[SYNC_HEADER_BYTES..])
}

/// Writes one complete sync frame atomically to `fd` (`<= LINUX_PIPE_BUF_BYTES`).
///
/// Retries on `EINTR` before any byte is transferred; fails closed on any error or partial write.
pub fn write_sync_frame_atomic(fd: RawFd, msg: &SyncMessage) -> Result<(), SyncCodecError> {
    let mut buf = [0u8; MAX_SYNC_FRAME_BYTES];
    let frame_len = encode_sync_frame(msg, &mut buf)?;

    loop {
        let written = unsafe {
            libc::write(
                fd,
                buf.as_ptr() as *const libc::c_void,
                frame_len as libc::size_t,
            )
        };
        if written == frame_len as isize {
            return Ok(());
        }
        if written < 0 {
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if errno == libc::EINTR {
                continue;
            }
            return Err(SyncCodecError::WriteFailed(errno));
        }
        return Err(SyncCodecError::PartialWrite {
            expected: frame_len,
            written: written as usize,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_frame_roundtrip_and_pipe_buf_bounds() {
        let mut buf = [0u8; MAX_SYNC_FRAME_BYTES];

        let forked = SyncMessage::WorkerForked { worker_pid: 4242 };
        let n1 = encode_sync_frame(&forked, &mut buf).unwrap();
        assert_eq!(n1, 12);
        assert_eq!(decode_sync_frame(&buf[..n1]).unwrap(), forked);

        let ready = SyncMessage::SandboxReady {
            status_code: 0,
            landlock_abi: 4,
        };
        let n2 = encode_sync_frame(&ready, &mut buf).unwrap();
        assert_eq!(n2, 16);
        assert_eq!(decode_sync_frame(&buf[..n2]).unwrap(), ready);

        let long_diag = "x".repeat(700);
        let failed = SyncMessage::SandboxFailed {
            err_code: 78,
            failure_stage: FAILURE_STAGE_EXEC_HANDOFF,
            os_errno: libc::ENOENT,
            diagnostic: long_diag,
        };
        let n3 = encode_sync_frame(&failed, &mut buf).unwrap();
        assert_eq!(n3, MAX_SYNC_FRAME_BYTES);
        assert!(n3 <= LINUX_PIPE_BUF_BYTES);
        match decode_sync_frame(&buf[..n3]).unwrap() {
            SyncMessage::SandboxFailed {
                err_code,
                failure_stage,
                os_errno,
                diagnostic,
            } => {
                assert_eq!(err_code, 78);
                assert_eq!(failure_stage, FAILURE_STAGE_EXEC_HANDOFF);
                assert_eq!(os_errno, libc::ENOENT);
                assert_eq!(diagnostic.len(), MAX_FAILURE_DIAG_BYTES);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn test_reject_malformed_headers_and_payloads() {
        let mut buf = [0u8; MAX_SYNC_FRAME_BYTES];
        let n = encode_sync_frame(&SyncMessage::WorkerForked { worker_pid: 99 }, &mut buf).unwrap();

        let mut bad_magic = buf;
        bad_magic[0] = 0x00;
        assert!(matches!(
            decode_sync_frame(&bad_magic[..n]),
            Err(SyncCodecError::InvalidMagic(_))
        ));

        let mut bad_reserved = buf;
        bad_reserved[7] = 0x01;
        assert!(matches!(
            decode_sync_frame(&bad_reserved[..n]),
            Err(SyncCodecError::NonZeroReserved(1))
        ));

        let mut bad_pid = buf;
        bad_pid[8..12].copy_from_slice(&0u32.to_be_bytes());
        assert!(matches!(
            decode_sync_frame(&bad_pid[..n]),
            Err(SyncCodecError::InvalidWorkerPid(0))
        ));
    }

    #[test]
    fn test_boot_fd5_tokens_preserve_phase3_and_define_phase4() {
        assert_eq!(BOOT_ACK_ENTERED, 0x02);
        assert_eq!(BOOT_PRE_SEAL_READY, 0x01);
        assert_eq!(BOOT_RELEASE_SEAL, 0x02);
        assert_eq!(BOOT_ACK_SEALED, 0x03);
        assert_ne!(BOOT_PRE_SEAL_READY, BOOT_RELEASE_SEAL);
        assert_ne!(BOOT_RELEASE_SEAL, BOOT_ACK_SEALED);
        assert_ne!(BOOT_PRE_SEAL_READY, BOOT_ACK_SEALED);
    }
}
