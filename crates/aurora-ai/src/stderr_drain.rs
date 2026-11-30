//! Bounded synchronous stderr pipe drainage thread (`std::thread`, no Tokio).
//!
//! Continuously drains FD 2 (`log_r`) until EOF so the worker process never stalls on `write(2)`,
//! while enforcing strict memory bounds:
//! - Maximum `1000` retained lines.
//! - Maximum `4096` bytes per retained line (truncating oversized lines while continuing to drain
//!   and discard trailing bytes up to `\n`).
//! - Maximum `262,144` bytes (`256 KiB`) total retained buffer size.

use std::collections::VecDeque;
use std::io::Read;
use std::os::unix::io::OwnedFd;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

pub const MAX_STDERR_LINES: usize = 1000;
pub const MAX_STDERR_LINE_BYTES: usize = 4096;
pub const MAX_STDERR_TOTAL_BYTES: usize = 262_144; // 256 KiB

#[derive(Debug, Default)]
pub struct StderrRingBuffer {
    lines: VecDeque<String>,
    total_bytes: usize,
    truncated_lines: usize,
    total_bytes_drained: u64,
}

impl StderrRingBuffer {
    pub fn push_line(&mut self, line: String, was_truncated: bool) {
        if was_truncated {
            self.truncated_lines += 1;
        }
        let byte_len = line.len();
        self.lines.push_back(line);
        self.total_bytes += byte_len;

        while self.lines.len() > MAX_STDERR_LINES || self.total_bytes > MAX_STDERR_TOTAL_BYTES {
            if let Some(evicted) = self.lines.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(evicted.len());
            } else {
                break;
            }
        }
    }

    pub fn snapshot(&self) -> Vec<String> {
        self.lines.iter().cloned().collect()
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn line_count(&self) -> usize {
        self.lines.len()
    }

    pub fn truncated_lines(&self) -> usize {
        self.truncated_lines
    }

    pub fn total_bytes_drained(&self) -> u64 {
        self.total_bytes_drained
    }
}

/// Active worker-scoped stderr reader thread handle and shared bounded buffer.
pub struct StderrDrain {
    handle: Option<JoinHandle<()>>,
    buffer: Arc<Mutex<StderrRingBuffer>>,
}

impl StderrDrain {
    /// Spawns the dedicated synchronous reader thread taking exclusive ownership of `log_r`.
    pub fn spawn(log_r: OwnedFd) -> std::io::Result<Self> {
        let buffer = Arc::new(Mutex::new(StderrRingBuffer::default()));
        let shared = Arc::clone(&buffer);

        let handle = thread::Builder::new()
            .name("aurora-stderr-drain".to_string())
            .spawn(move || drain_pipe_until_eof(log_r, shared))?;

        Ok(Self {
            handle: Some(handle),
            buffer,
        })
    }

    /// Returns whether the reader thread is still active (not yet joined).
    pub fn is_active(&self) -> bool {
        self.handle.is_some()
    }

    /// Returns a snapshot of currently retained bounded stderr lines.
    pub fn snapshot(&self) -> Vec<String> {
        self.buffer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot()
    }

    /// Returns shared buffer reference for retention/byte-bound inspection.
    pub fn buffer(&self) -> &Arc<Mutex<StderrRingBuffer>> {
        &self.buffer
    }

    /// Joins the reader thread deterministically after worker write ends have closed.
    pub fn join_deterministic(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for StderrDrain {
    fn drop(&mut self) {
        self.join_deterministic();
    }
}

fn drain_pipe_until_eof(log_r: OwnedFd, shared: Arc<Mutex<StderrRingBuffer>>) {
    let mut reader = std::fs::File::from(log_r);
    let mut chunk = [0u8; 4096];
    let mut current_line: Vec<u8> = Vec::with_capacity(256);
    let mut current_truncated = false;

    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                {
                    let mut guard = shared.lock().unwrap_or_else(|e| e.into_inner());
                    guard.total_bytes_drained += n as u64;
                }
                for &b in &chunk[..n] {
                    if b == b'\n' {
                        let s = String::from_utf8_lossy(&current_line).into_owned();
                        {
                            let mut guard = shared.lock().unwrap_or_else(|e| e.into_inner());
                            guard.push_line(s, current_truncated);
                        }
                        current_line.clear();
                        current_truncated = false;
                    } else if current_line.len() < MAX_STDERR_LINE_BYTES {
                        current_line.push(b);
                    } else {
                        current_truncated = true;
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }

    if !current_line.is_empty() {
        let s = String::from_utf8_lossy(&current_line).into_owned();
        let mut guard = shared.lock().unwrap_or_else(|e| e.into_inner());
        guard.push_line(s, current_truncated);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::io::FromRawFd;

    fn make_pipe() -> (OwnedFd, OwnedFd) {
        let mut fds = [-1; 2];
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    #[test]
    fn test_stderr_burst_over_128k_and_oversized_single_line_bounded_and_joined() {
        let (r, w) = make_pipe();
        let mut drain = StderrDrain::spawn(r).unwrap();

        let mut writer = std::fs::File::from(w);
        // Write > 64 KiB single line without newline
        let huge = vec![b'X'; 70 * 1024];
        writer.write_all(&huge).unwrap();
        writer.write_all(b"\n").unwrap();

        // Write 1500 lines (> 1000 line limit)
        for i in 0..1500 {
            writeln!(writer, "line-{i:04}: {}", "y".repeat(64)).unwrap();
        }
        drop(writer); // Closes write end -> EOF

        drain.join_deterministic();
        assert!(!drain.is_active());

        let guard = drain.buffer().lock().unwrap();
        assert!(guard.line_count() <= MAX_STDERR_LINES);
        assert!(guard.total_bytes() <= MAX_STDERR_TOTAL_BYTES);
        assert_eq!(guard.truncated_lines(), 1);
        assert!(guard.total_bytes_drained() > 128 * 1024);
    }
}
