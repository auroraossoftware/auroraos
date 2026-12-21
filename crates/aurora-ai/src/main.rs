//! Aurora OS Core System Daemon (`aurora-ai`) - Milestone 5 Vertical Slice Entry Point
//!
//! Pursuant to ADR-001 and ADR-002, `aurora-ai` is the central system daemon
//! responsible for policy enforcement, capability mediation, and worker process supervision.
//!
//! Milestone 5:
//! 1. Initializes runtime daemon state.
//! 2. Starts the isolated Python AI worker stub as an unprivileged child process.
//! 3. Establishes the private Unix domain socket channel and performs handshake.
//! 4. Exercises the complete end-to-end request flow (caller -> daemon -> worker -> proposal
//!    -> policy -> provider -> outcome -> worker synthesis -> complete turn -> caller).
//! 5. Monitors worker health and shuts down cleanly without resource leaks.

use aurora_ai::{
    CallerIdentity, SandboxMode, SupervisorConfig, SupervisorError, WorkerStatus, WorkerSupervisor,
};
use std::ffi::OsStr;
use std::path::PathBuf;
use std::time::Duration;

struct ParsedCli {
    config: SupervisorConfig,
    test_handshake_only: bool,
    duration_secs: Option<u64>,
    request_prompt: Option<String>,
    caller_name: Option<String>,
    unauthorized: bool,
    anonymous: bool,
}

enum CliAction {
    Help,
    Run(Box<ParsedCli>),
}

fn help_text() -> &'static str {
    concat!(
        "Usage: aurora-ai [OPTIONS]\n",
        "Options:\n",
        "  --request <PROMPT>       Execute an end-to-end request turn and print output\n",
        "  --caller <NAME>          Set caller principal identity (default: 'desktop-user')\n",
        "  --unauthorized           Simulate ungranted caller (policy denial test)\n",
        "  --anonymous              Simulate unauthenticated anonymous caller\n",
        "  --socket-path <PATH>     Custom private Unix domain socket path\n",
        "  --app-dir <PATH>         Explicit application bundle root containing worker/\n",
        "  --test-handshake-only    Perform startup handshake and exit\n",
        "  --duration <SECS>        Run daemon supervision loop for N seconds\n",
        "  --permissive             Explicitly opt into permissive mode (no cgroup containment)\n",
        "  --help, -h               Show this help message\n",
    )
}

fn print_help() {
    print!("{}", help_text());
}

/// Escapes untrusted terminal-control characters at the CLI presentation boundary (M10d F-06).
///
/// Preserves ordinary printable text, `\n`, and `\t`. Escapes `\r`, `ESC` (neutralizing CSI, OSC,
/// DCS, APC, PM, SOS sequences), all other C0 controls (`< 0x20`), `DEL` (`0x7f`), C1 controls
/// (`U+0080`–`U+009F`), and Unicode bidirectional control/override characters.
fn sanitize_terminal_output(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\n' | '\t' => out.push(ch),
            '\r' => out.push_str("\\r"),
            '\x1b' => out.push_str("\\x1b"),
            '\x00'..='\x1f' => out.push_str(&format!("\\x{:02x}", ch as u32)),
            '\x7f' => out.push_str("\\x7f"),
            '\u{0080}'..='\u{009f}' => out.push_str(&format!("\\u{{{:04x}}}", ch as u32)),
            '\u{061c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}' => out.push_str(&format!("\\u{{{:04x}}}", ch as u32)),
            other => out.push(other),
        }
    }
    out
}

fn require_cli_value<'a>(
    args: &'a [String],
    idx: usize,
    flag: &str,
    reject_flag_like: bool,
) -> Result<&'a str, SupervisorError> {
    let Some(val) = args.get(idx) else {
        return Err(SupervisorError::SandboxUnavailable(format!(
            "{flag} requires a value argument"
        )));
    };
    if val.is_empty() {
        return Err(SupervisorError::SandboxUnavailable(format!(
            "{flag} requires a non-empty value argument"
        )));
    }
    if reject_flag_like && val.starts_with("--") {
        return Err(SupervisorError::SandboxUnavailable(format!(
            "{flag} received flag-like value '{val}'"
        )));
    }
    Ok(val.as_str())
}

fn parse_cli_args(args: &[String]) -> Result<CliAction, SupervisorError> {
    let mut config = SupervisorConfig::default();

    let mut test_handshake_only = false;
    let mut duration_secs = None;
    let mut request_prompt = None;
    let mut caller_name = None;
    let mut unauthorized = false;
    let mut anonymous = false;
    let mut permissive_requested = false;
    let mut help_requested = false;
    let mut probe_harness: Option<PathBuf> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--socket-path" => {
                let val = require_cli_value(args, i + 1, "--socket-path", true)?;
                config = config.with_socket_path(PathBuf::from(val));
                i += 1;
            }
            "--app-dir" => {
                let val = require_cli_value(args, i + 1, "--app-dir", true)?;
                config = config.with_app_dir(PathBuf::from(val));
                i += 1;
            }
            "--test-handshake-only" => {
                test_handshake_only = true;
            }
            "--request" => {
                let val = require_cli_value(args, i + 1, "--request", false)?;
                request_prompt = Some(val.to_string());
                i += 1;
            }
            "--caller" => {
                let val = require_cli_value(args, i + 1, "--caller", true)?;
                caller_name = Some(val.to_string());
                i += 1;
            }
            "--unauthorized" => {
                unauthorized = true;
            }
            "--anonymous" => {
                anonymous = true;
            }
            "--duration" => {
                let val = require_cli_value(args, i + 1, "--duration", true)?;
                let parsed = val.parse::<u64>().map_err(|_| {
                    SupervisorError::SandboxUnavailable(format!(
                        "--duration requires a valid non-negative integer, got '{val}'"
                    ))
                })?;
                duration_secs = Some(parsed);
                i += 1;
            }
            "--permissive" => {
                permissive_requested = true;
                config = config.with_sandbox_mode(SandboxMode::Permissive);
            }
            "--test-probe-harness" => {
                let val = require_cli_value(args, i + 1, "--test-probe-harness", true)?;
                probe_harness = Some(PathBuf::from(val));
                i += 1;
            }
            "--help" | "-h" => {
                help_requested = true;
            }
            unknown => {
                return Err(SupervisorError::SandboxUnavailable(format!(
                    "unrecognized option '{unknown}'"
                )));
            }
        }
        i += 1;
    }

    if help_requested {
        return Ok(CliAction::Help);
    }

    if let Some(ref probe_path) = probe_harness {
        if !permissive_requested || probe_path.file_name() != Some(OsStr::new("aurora-dummy-probe"))
        {
            return Err(SupervisorError::SandboxUnavailable(
                "--test-probe-harness requires --permissive and strictly targets aurora-dummy-probe"
                    .to_string(),
            ));
        }
        config = config.with_test_probe_harness(
            probe_path.clone(),
            vec!["phase3-harness".to_string(), "ready".to_string()],
        );
    }

    Ok(CliAction::Run(Box::new(ParsedCli {
        config,
        test_handshake_only,
        duration_secs,
        request_prompt,
        caller_name,
        unauthorized,
        anonymous,
    })))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Single-threaded daemon supervision model:
    // Block SIGINT and SIGTERM immediately on the initial thread before any operations
    // or potential runtime worker threads are created, ensuring the blocked mask is inherited.
    unsafe {
        let mut mask: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut mask);
        libc::sigaddset(&mut mask, libc::SIGINT);
        libc::sigaddset(&mut mask, libc::SIGTERM);
        libc::pthread_sigmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut());
    }

    let args: Vec<String> = std::env::args().collect();
    println!("Starting aurora-ai core daemon (M5 vertical slice)...");

    let ParsedCli {
        config,
        test_handshake_only,
        duration_secs,
        request_prompt,
        caller_name,
        unauthorized,
        anonymous,
    } = match parse_cli_args(&args)? {
        CliAction::Help => {
            print_help();
            return Ok(());
        }
        CliAction::Run(parsed) => *parsed,
    };

    println!("Socket path: {}", config.socket_path.display());
    let mut supervisor = WorkerSupervisor::new(config);

    // If running a request, configure policy grants accordingly
    let caller = if anonymous {
        CallerIdentity::anonymous()
    } else {
        let name = caller_name.unwrap_or_else(|| "desktop-user".to_string());
        CallerIdentity::principal(&name)
    };

    if !unauthorized && caller.is_authenticated() {
        supervisor
            .policy_engine_mut()
            .grant(caller.clone(), "sys.cpu.read");
        supervisor
            .policy_engine_mut()
            .grant(caller.clone(), "sys.memory.read");
        supervisor
            .policy_engine_mut()
            .grant(caller.clone(), "proc.list");
        supervisor
            .policy_engine_mut()
            .grant(caller.clone(), "fs.file.read");
    }

    println!("Starting worker process and establishing private IPC channel...");
    supervisor.start()?;
    println!(
        "Worker connected and verified. Protocol version compatible, reported worker version: {:?}",
        supervisor.worker_version().unwrap_or("unknown")
    );
    if let Some(pid) = supervisor.worker_pid() {
        println!("Worker child PID: {pid}");
    }

    if test_handshake_only {
        println!("Handshake verified successfully. Shutting down cleanly...");
        supervisor.shutdown()?;
        println!("Clean shutdown complete.");
        return Ok(());
    }

    if let Some(prompt) = request_prompt {
        println!(
            "Dispatching request turn for caller '{}' with prompt: '{}'",
            caller.id().unwrap_or("anonymous"),
            prompt
        );
        match supervisor.execute_turn(&caller, &prompt) {
            Ok(complete_turn) => {
                println!(
                    "Turn execution completed with status: {:?}",
                    complete_turn.status
                );
                println!(
                    "Response:\n{}",
                    sanitize_terminal_output(&complete_turn.response_text)
                );
            }
            Err(e) => {
                eprintln!("Turn execution failed with error: {e}");
                if let Err(ce) = supervisor.shutdown() {
                    eprintln!("Shutdown cleanup failed: {ce}");
                }
                std::process::exit(1);
            }
        }
        supervisor.shutdown()?;
        println!("Clean shutdown complete.");
        return Ok(());
    }

    println!("Entering daemon supervision loop (press Ctrl+C or wait for worker termination)...");

    let start_time = std::time::Instant::now();
    loop {
        if let Some(limit) = duration_secs {
            if start_time.elapsed() >= Duration::from_secs(limit) {
                println!("Specified run duration elapsed. Shutting down...");
                break;
            }
        }

        match supervisor.poll_status() {
            Ok(WorkerStatus::Running | WorkerStatus::RunningDegradedIsolation) => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Ok(WorkerStatus::Terminated(exit_code)) => {
                println!(
                    "Worker terminated with exit code: {exit_code:?}. Daemon shutting down safely."
                );
                break;
            }
            Ok(WorkerStatus::Disconnected) => {
                println!("Worker disconnected from IPC socket. Daemon shutting down safely.");
                break;
            }
            Ok(WorkerStatus::Degraded) => {
                eprintln!("Worker supervisor degraded due to repeated restart failures. Daemon shutting down.");
                break;
            }
            Err(SupervisorError::Interrupted) => {
                println!("Daemon received interrupt signal. Shutting down safely.");
                break;
            }
            Err(e) => {
                eprintln!("Health check error: {e}");
                break;
            }
        }
    }

    supervisor.shutdown()?;
    println!("aurora-ai daemon stopped cleanly.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn test_cli_app_dir_wiring_and_distinction_from_auto_discovery() {
        let auto = parse_cli_args(&args(&["aurora-ai", "--permissive"])).unwrap();
        match auto {
            CliAction::Run(parsed) => {
                assert!(parsed.config.app_dir.is_none());
                assert!(!parsed.config.has_explicit_app_dir());
                assert_eq!(parsed.config.sandbox_mode, SandboxMode::Permissive);
            }
            CliAction::Help => panic!("unexpected Help action"),
        }

        let explicit = parse_cli_args(&args(&[
            "aurora-ai",
            "--app-dir",
            "/opt/aurora/staged",
            "--caller",
            "alice",
            "--request",
            "status",
            "--unauthorized",
            "--duration",
            "3",
        ]))
        .unwrap();
        match explicit {
            CliAction::Run(parsed) => {
                assert_eq!(
                    parsed.config.app_dir.as_deref(),
                    Some(PathBuf::from("/opt/aurora/staged").as_path())
                );
                assert!(parsed.config.has_explicit_app_dir());
                assert_eq!(parsed.caller_name.as_deref(), Some("alice"));
                assert_eq!(parsed.request_prompt.as_deref(), Some("status"));
                assert!(parsed.unauthorized);
                assert_eq!(parsed.duration_secs, Some(3));
            }
            CliAction::Help => panic!("unexpected Help action"),
        }
    }

    #[test]
    fn test_cli_app_dir_missing_and_empty_errors_and_duplicate_convention() {
        let missing = parse_cli_args(&args(&["aurora-ai", "--app-dir"]));
        assert!(
            matches!(missing, Err(SupervisorError::SandboxUnavailable(ref m)) if m.contains("--app-dir"))
        );

        let empty = parse_cli_args(&args(&["aurora-ai", "--app-dir", ""]));
        assert!(
            matches!(empty, Err(SupervisorError::SandboxUnavailable(ref m)) if m.contains("--app-dir"))
        );

        // Consistent with --socket-path / --caller / --request in aurora-ai CLI: last wins.
        let dup = parse_cli_args(&args(&[
            "aurora-ai",
            "--app-dir",
            "/first/path",
            "--app-dir",
            "/second/path",
            "--socket-path",
            "/tmp/first.sock",
            "--socket-path",
            "/tmp/second.sock",
        ]))
        .unwrap();
        match dup {
            CliAction::Run(parsed) => {
                assert_eq!(
                    parsed.config.app_dir.as_deref(),
                    Some(PathBuf::from("/second/path").as_path())
                );
                assert_eq!(parsed.config.socket_path, PathBuf::from("/tmp/second.sock"));
            }
            CliAction::Help => panic!("unexpected Help action"),
        }
    }

    #[test]
    fn test_cli_help_documents_app_dir() {
        assert!(help_text().contains("--app-dir <PATH>"));
        let help = parse_cli_args(&args(&["aurora-ai", "--help"])).unwrap();
        assert!(matches!(help, CliAction::Help));
    }

    #[test]
    fn test_cli_rejects_unknown_flags_even_with_help_and_flag_like_values() {
        assert!(parse_cli_args(&args(&["aurora-ai", "--bogus-unknown-flag"])).is_err());
        assert!(parse_cli_args(&args(&["aurora-ai", "--bogus-unknown-flag", "--help"])).is_err());
        assert!(parse_cli_args(&args(&["aurora-ai", "--app-dir", "--permissive"])).is_err());
        assert!(parse_cli_args(&args(&["aurora-ai", "--duration", "abc"])).is_err());
        assert!(parse_cli_args(&args(&["aurora-ai", "--request"])).is_err());
    }

    #[test]
    fn test_sanitize_terminal_output_escapes_controls_and_preserves_newlines_tabs() {
        let raw = "ok\n\tline\r\x1b[2J\x1b]52;c;AAAA\x07\x7f\u{009b}31m\u{202e}bidi";
        let clean = sanitize_terminal_output(raw);
        assert!(clean.starts_with("ok\n\tline\\r\\x1b[2J"));
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\x07'));
        assert!(!clean.contains('\x7f'));
        assert!(!clean.contains('\r'));
        assert!(!clean.contains('\u{009b}'));
        assert!(!clean.contains('\u{202e}'));
    }
}
