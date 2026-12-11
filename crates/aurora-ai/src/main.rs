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

fn parse_cli_args(args: &[String]) -> Result<CliAction, SupervisorError> {
    let mut config = SupervisorConfig::default();

    let mut test_handshake_only = false;
    let mut duration_secs = None;
    let mut request_prompt = None;
    let mut caller_name = None;
    let mut unauthorized = false;
    let mut anonymous = false;
    let mut permissive_requested = false;
    let mut probe_harness: Option<PathBuf> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--socket-path" => {
                if i + 1 < args.len() {
                    config = config.with_socket_path(PathBuf::from(&args[i + 1]));
                    i += 1;
                }
            }
            "--app-dir" => {
                let Some(val) = args.get(i + 1) else {
                    return Err(SupervisorError::SandboxUnavailable(
                        "--app-dir requires a path argument".to_string(),
                    ));
                };
                if val.is_empty() {
                    return Err(SupervisorError::SandboxUnavailable(
                        "--app-dir requires a non-empty path argument".to_string(),
                    ));
                }
                config = config.with_app_dir(PathBuf::from(val));
                i += 1;
            }
            "--test-handshake-only" => {
                test_handshake_only = true;
            }
            "--request" => {
                if i + 1 < args.len() {
                    request_prompt = Some(args[i + 1].clone());
                    i += 1;
                }
            }
            "--caller" => {
                if i + 1 < args.len() {
                    caller_name = Some(args[i + 1].clone());
                    i += 1;
                }
            }
            "--unauthorized" => {
                unauthorized = true;
            }
            "--anonymous" => {
                anonymous = true;
            }
            "--duration" => {
                if i + 1 < args.len() {
                    duration_secs = args[i + 1].parse::<u64>().ok();
                    i += 1;
                }
            }
            "--permissive" => {
                permissive_requested = true;
                config = config.with_sandbox_mode(SandboxMode::Permissive);
            }
            "--test-probe-harness" => {
                if i + 1 < args.len() {
                    probe_harness = Some(PathBuf::from(&args[i + 1]));
                    i += 1;
                }
            }
            "--help" | "-h" => {
                return Ok(CliAction::Help);
            }
            _ => {}
        }
        i += 1;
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
                println!("Response:\n{}", complete_turn.response_text);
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
}
