//! Controlled dummy probe binary for verifying Phase 1 & Phase 2 launcher isolation invariants.

use aurora_worker_launcher::bpf::BpfBuilder;
use aurora_worker_launcher::caps::{PR_GET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN, PR_SET_MDWE};
use aurora_worker_launcher::seccomp::{
    AUDIT_ARCH_X86_64, CLONE_ALLOWED_THREAD_MASK, PR_CAP_AMBIENT, PR_GET_DUMPABLE, PR_GET_NAME,
    PR_SET_DUMPABLE, PR_SET_NAME, PR_SET_PDEATHSIG, SECCOMP_DATA_ARCH_OFFSET,
    SECCOMP_DATA_NR_OFFSET, SECCOMP_FILTER_FLAG_TSYNC, SECCOMP_SET_MODE_FILTER, X32_SYSCALL_BIT,
};
use std::env;
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process;
use std::thread;
use std::time::Duration;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: aurora-dummy-probe <probe_name> [arg]");
        process::exit(1);
    }

    let probe_name = &args[1];
    match probe_name.as_str() {
        "pid1" => probe_pid1(),
        "id" => probe_id(),
        "caps" => probe_caps(),
        "locks" => probe_locks(),
        "procfs" => probe_procfs(),
        "rootfs" => probe_rootfs(),
        "rootfs-nested" => probe_rootfs_nested(),
        "devices" => probe_devices(),
        "network" => probe_network(),
        "sigterm" => probe_sigterm(),
        "sleep-forever" => probe_sleep_forever(),
        "landlock-fs" => probe_landlock_fs(),
        "seccomp-clone-ok" => probe_seccomp_clone_ok(),
        "seccomp-clone-kill" => {
            let mode = args.get(2).map(|s| s.as_str()).unwrap_or("");
            probe_seccomp_clone_kill(mode);
        }
        "seccomp-kill" => {
            let mode = args.get(2).map(|s| s.as_str()).unwrap_or("");
            probe_seccomp_kill(mode);
        }
        "seccomp-eperm" => probe_seccomp_eperm(),
        "seccomp-audit-eperm" => probe_seccomp_audit_eperm(),
        "seccomp-prctl-ok" => probe_seccomp_prctl_ok(),
        "seccomp-ipc-compat" => probe_seccomp_ipc_compat(),
        "seccomp-stage2-stack" => probe_seccomp_stage2_stack(),
        "mdwe-wx" => probe_mdwe_wx(),
        "python-exec-check" => probe_python_exec_check(),
        "phase3-harness" => {
            let mode = args.get(2).map(|s| s.as_str()).unwrap_or("ready");
            probe_phase3_harness(mode);
        }
        other => {
            eprintln!("Unknown probe: {other}");
            process::exit(2);
        }
    }
}

/// Asserts process is PID 1 in its namespace and has no parent.
fn probe_pid1() {
    let pid = unsafe { libc::getpid() };
    let ppid = unsafe { libc::getppid() };
    if pid == 1 && ppid == 0 {
        println!("PROBE_PID1_OK: pid=1, ppid=0");
        process::exit(0);
    } else {
        eprintln!("PROBE_PID1_FAIL: pid={pid}, ppid={ppid}");
        process::exit(1);
    }
}

/// Asserts UID and GID are mapped to 1000.
fn probe_id() {
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    if uid == 1000 && gid == 1000 {
        println!("PROBE_ID_OK: uid=1000, gid=1000");
        process::exit(0);
    } else {
        eprintln!("PROBE_ID_FAIL: uid={uid}, gid={gid}");
        process::exit(1);
    }
}

/// Verifies that all 5 capability sets in /proc/self/status are zeroed.
fn probe_caps() {
    let status = fs::read_to_string("/proc/self/status").expect("Failed to read /proc/self/status");
    let mut cap_inh = None;
    let mut cap_prm = None;
    let mut cap_eff = None;
    let mut cap_bnd = None;
    let mut cap_amb = None;

    for line in status.lines() {
        if let Some(val) = line.strip_prefix("CapInh:\t") {
            cap_inh = Some(val.trim().to_string());
        } else if let Some(val) = line.strip_prefix("CapPrm:\t") {
            cap_prm = Some(val.trim().to_string());
        } else if let Some(val) = line.strip_prefix("CapEff:\t") {
            cap_eff = Some(val.trim().to_string());
        } else if let Some(val) = line.strip_prefix("CapBnd:\t") {
            cap_bnd = Some(val.trim().to_string());
        } else if let Some(val) = line.strip_prefix("CapAmb:\t") {
            cap_amb = Some(val.trim().to_string());
        }
    }

    let is_zero = |s: &Option<String>| match s {
        Some(val) => !val.is_empty() && val.chars().all(|c| c == '0'),
        None => false,
    };

    if is_zero(&cap_inh)
        && is_zero(&cap_prm)
        && is_zero(&cap_eff)
        && is_zero(&cap_bnd)
        && is_zero(&cap_amb)
    {
        println!("PROBE_CAPS_OK: all 5 capability sets zeroed");
        process::exit(0);
    } else {
        eprintln!(
            "PROBE_CAPS_FAIL: Inh={cap_inh:?}, Prm={cap_prm:?}, Eff={cap_eff:?}, Bnd={cap_bnd:?}, Amb={cap_amb:?}"
        );
        process::exit(1);
    }
}

/// Verifies `NoNewPrivs: 1` persists post-exec in `/proc/self/status`.
///
/// Note: Under Linux `execve()`, `mm->dumpable` is reset to 1 for non-SUID binaries;
/// pre-exec `PR_SET_DUMPABLE(0)` verification occurs before `execve()` in `caps::apply_security_locks()`.
fn probe_locks() {
    let status = fs::read_to_string("/proc/self/status").expect("Failed to read /proc/self/status");
    let mut no_new_privs = None;

    for line in status.lines() {
        if let Some(val) = line.strip_prefix("NoNewPrivs:\t") {
            no_new_privs = Some(val.trim() == "1");
        }
    }

    if no_new_privs == Some(true) {
        println!("PROBE_LOCKS_OK: NoNewPrivs=1");
        process::exit(0);
    } else {
        eprintln!("PROBE_LOCKS_FAIL: NoNewPrivs={no_new_privs:?}");
        process::exit(1);
    }
}

/// Verifies private procfs mounted with `subset=pid` hides host telemetry.
fn probe_procfs() {
    let self_exists = Path::new("/proc/self").exists();
    let one_exists = Path::new("/proc/1").exists();

    let stat_exists = Path::new("/proc/stat").exists();
    let meminfo_exists = Path::new("/proc/meminfo").exists();
    let cpuinfo_exists = Path::new("/proc/cpuinfo").exists();

    if self_exists && one_exists && !stat_exists && !meminfo_exists && !cpuinfo_exists {
        println!("PROBE_PROCFS_OK: subset=pid active, /proc/stat returns ENOENT");
        process::exit(0);
    } else {
        eprintln!(
            "PROBE_PROCFS_FAIL: self={self_exists}, 1={one_exists}, stat={stat_exists}, meminfo={meminfo_exists}, cpuinfo={cpuinfo_exists}"
        );
        process::exit(1);
    }
}

/// Verifies `/proc/self/mountinfo`, read-only enforcement on `/usr` and `/app`, `/tmp` `noexec`,
/// absence of host paths, and zero unexpected inherited FDs.
fn probe_rootfs() {
    // 1. Parse /proc/self/mountinfo
    let mountinfo =
        fs::read_to_string("/proc/self/mountinfo").expect("Failed to read /proc/self/mountinfo");

    let mut seen_root = false;
    let mut seen_usr_ro = false;
    let mut seen_app_ro = false;
    let mut seen_tmp_noexec = false;
    let mut seen_dev_noexec = false;
    let mut seen_proc_noexec = false;

    for line in mountinfo.lines() {
        let parts: Vec<&str> = line.split(" - ").collect();
        if parts.len() != 2 {
            eprintln!("PROBE_ROOTFS_FAIL: malformed mountinfo line: {line}");
            process::exit(1);
        }
        let pre: Vec<&str> = parts[0].split_whitespace().collect();
        let post: Vec<&str> = parts[1].split_whitespace().collect();
        if pre.len() < 6 || post.is_empty() {
            eprintln!("PROBE_ROOTFS_FAIL: short mountinfo line: {line}");
            process::exit(1);
        }
        let mount_point = pre[4];
        let opts = pre[5];
        let fs_type = post[0];

        let has_opt = |needle: &str| opts.split(',').any(|o| o == needle);

        // Ensure no host-root /put_old or unexpected host paths remain mounted
        if mount_point == "/put_old"
            || mount_point.starts_with("/home")
            || mount_point.starts_with("/workspaces")
            || mount_point.starts_with("/var")
            || mount_point.starts_with("/etc")
            || mount_point.starts_with("/sys")
        {
            eprintln!("PROBE_ROOTFS_FAIL: unexpected mount exposed: {mount_point} ({fs_type})");
            process::exit(1);
        }

        match mount_point {
            "/" => {
                if fs_type != "tmpfs" || !has_opt("nosuid") || !has_opt("nodev") {
                    eprintln!("PROBE_ROOTFS_FAIL: invalid root mount: {line}");
                    process::exit(1);
                }
                seen_root = true;
            }
            "/usr" => {
                if !has_opt("ro") || !has_opt("nosuid") || !has_opt("nodev") {
                    eprintln!("PROBE_ROOTFS_FAIL: /usr not ro,nosuid,nodev: {line}");
                    process::exit(1);
                }
                seen_usr_ro = true;
            }
            "/app" => {
                if !has_opt("ro") || !has_opt("nosuid") || !has_opt("nodev") {
                    eprintln!("PROBE_ROOTFS_FAIL: /app not ro,nosuid,nodev: {line}");
                    process::exit(1);
                }
                seen_app_ro = true;
            }
            "/tmp" => {
                if fs_type != "tmpfs"
                    || !has_opt("rw")
                    || !has_opt("nosuid")
                    || !has_opt("nodev")
                    || !has_opt("noexec")
                {
                    eprintln!(
                        "PROBE_ROOTFS_FAIL: /tmp missing tmpfs/rw/nosuid/nodev/noexec: {line}"
                    );
                    process::exit(1);
                }
                seen_tmp_noexec = true;
            }
            "/dev" => {
                if fs_type != "tmpfs" || !has_opt("rw") || !has_opt("nosuid") || !has_opt("noexec")
                {
                    eprintln!("PROBE_ROOTFS_FAIL: /dev missing tmpfs/rw/nosuid/noexec: {line}");
                    process::exit(1);
                }
                seen_dev_noexec = true;
            }
            "/proc" => {
                if fs_type != "proc"
                    || !has_opt("nosuid")
                    || !has_opt("nodev")
                    || !has_opt("noexec")
                {
                    eprintln!("PROBE_ROOTFS_FAIL: /proc missing proc/nosuid/nodev/noexec: {line}");
                    process::exit(1);
                }
                seen_proc_noexec = true;
            }
            _ => {}
        }
    }

    if !seen_root
        || !seen_usr_ro
        || !seen_app_ro
        || !seen_tmp_noexec
        || !seen_dev_noexec
        || !seen_proc_noexec
    {
        eprintln!(
            "PROBE_ROOTFS_FAIL: missing expected mounts: root={seen_root}, usr={seen_usr_ro}, app={seen_app_ro}, tmp={seen_tmp_noexec}, dev={seen_dev_noexec}, proc={seen_proc_noexec}\n{mountinfo}"
        );
        process::exit(1);
    }

    // 2. Verify writes to /usr and /app fail with EROFS or EACCES
    for ro_dir in &["/usr", "/app"] {
        let test_path = format!("{ro_dir}/.probe_write_deny");
        match OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&test_path)
        {
            Ok(_) => {
                let _ = fs::remove_file(&test_path);
                eprintln!("PROBE_ROOTFS_FAIL: write unexpectedly succeeded on {ro_dir}");
                process::exit(1);
            }
            Err(e) => {
                let raw = e.raw_os_error();
                if raw != Some(libc::EROFS) && raw != Some(libc::EACCES) {
                    eprintln!("PROBE_ROOTFS_FAIL: expected EROFS/EACCES on {ro_dir}, got {e:?}");
                    process::exit(1);
                }
            }
        }
    }

    // 3. Verify /tmp is writable, but execution from /tmp is denied (EACCES via noexec + Landlock)
    // Uses direct execve() without fork/clone so Seccomp Stage 1 process-creation kills are not triggered.
    let tmp_exec_path = "/tmp/probe_noexec_test";
    {
        let mut f = fs::File::create(tmp_exec_path).expect("Failed to write to /tmp");
        f.write_all(b"#!/bin/sh\necho PWNED\n")
            .expect("Failed to write bytes to /tmp");
    }
    fs::set_permissions(tmp_exec_path, fs::Permissions::from_mode(0o755))
        .expect("Failed to chmod /tmp/probe_noexec_test");

    let tmp_exec_c = CString::new(tmp_exec_path).unwrap();
    let argv = [tmp_exec_c.as_ptr(), std::ptr::null()];
    let envp = [std::ptr::null()];
    unsafe { libc::execve(tmp_exec_c.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
    let exec_errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    let _ = fs::remove_file(tmp_exec_path);
    if exec_errno != libc::EACCES {
        eprintln!(
            "PROBE_ROOTFS_FAIL: expected EACCES from direct execve(/tmp), got errno {exec_errno}"
        );
        process::exit(1);
    }

    // 4. Verify host paths are inaccessible (ENOENT)
    for absent in &["/put_old", "/home", "/etc/shadow", "/root", "/sys"] {
        if Path::new(absent).exists() {
            eprintln!("PROBE_ROOTFS_FAIL: host path {absent} unexpectedly exists");
            process::exit(1);
        }
    }

    // 5. Verify no unexpected inherited FDs exist in /proc/self/fd (only 0, 1, 2 allowed)
    verify_clean_fd_table();

    println!(
        "PROBE_ROOTFS_OK: mountinfo verified, /usr & /app RO, /tmp noexec, host paths absent, FDs clean"
    );
    process::exit(0);
}

/// Verifies nested child mounts under `/app`, octal-escaped path decoding,
/// `ro,nosuid,nodev` enforcement, and preservation of `noexec`, `nosymfollow`, and `noatime`.
fn probe_rootfs_nested() {
    use aurora_worker_launcher::rootfs::{enumerate_subtree_mounts, parse_mountinfo, AtimeMode};

    let mountinfo =
        fs::read_to_string("/proc/self/mountinfo").expect("Failed to read /proc/self/mountinfo");
    let entries = parse_mountinfo(&mountinfo).expect("Failed to parse /proc/self/mountinfo");
    let app_subtree = enumerate_subtree_mounts(&entries, Path::new("/app"), true)
        .expect("Failed to enumerate /app subtree");

    let app_root = app_subtree
        .iter()
        .find(|m| m.mount_point == Path::new("/app"))
        .expect("Missing /app mount");
    if !app_root.options.read_only || !app_root.options.nosuid || !app_root.options.nodev {
        eprintln!("PROBE_ROOTFS_NESTED_FAIL: /app missing ro/nosuid/nodev: {app_root:?}");
        process::exit(1);
    }

    let nested_path = Path::new("/app/nested ro data");
    let nested = app_subtree
        .iter()
        .find(|m| m.mount_point == nested_path)
        .expect("Missing /app/nested ro data mount");

    if !nested.options.read_only
        || !nested.options.nosuid
        || !nested.options.nodev
        || !nested.options.noexec
        || !nested.options.nosymfollow
        || nested.options.atime != AtimeMode::Noatime
    {
        eprintln!("PROBE_ROOTFS_NESTED_FAIL: nested mount options mismatch: {nested:?}");
        process::exit(1);
    }

    // Verify statvfs independently on nested child mount
    let nested_c = CString::new("/app/nested ro data").unwrap();
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(nested_c.as_ptr(), &mut st) } != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        eprintln!("PROBE_ROOTFS_NESTED_FAIL: statvfs failed: errno {errno}");
        process::exit(1);
    }
    const ST_NOEXEC_FLAG: libc::c_ulong = 8;
    const ST_NOSYMFOLLOW_FLAG: libc::c_ulong = 8192;
    let required = libc::ST_RDONLY as libc::c_ulong
        | libc::ST_NOSUID as libc::c_ulong
        | libc::ST_NODEV as libc::c_ulong
        | ST_NOEXEC_FLAG
        | ST_NOSYMFOLLOW_FLAG;
    if (st.f_flag & required) != required {
        eprintln!(
            "PROBE_ROOTFS_NESTED_FAIL: nested statvfs missing flags: got=0x{:x}, expected=0x{:x}",
            st.f_flag, required
        );
        process::exit(1);
    }

    // Verify writes fail with EROFS or EACCES on both /app and /app/nested ro data
    for dir in &["/app", "/app/nested ro data"] {
        let test_path = format!("{dir}/.probe_nested_ro");
        match OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&test_path)
        {
            Ok(_) => {
                let _ = fs::remove_file(&test_path);
                eprintln!("PROBE_ROOTFS_NESTED_FAIL: write unexpectedly succeeded on {dir}");
                process::exit(1);
            }
            Err(e) => {
                let raw = e.raw_os_error();
                if raw != Some(libc::EROFS) && raw != Some(libc::EACCES) {
                    eprintln!(
                        "PROBE_ROOTFS_NESTED_FAIL: expected EROFS/EACCES on {dir}, got {e:?}"
                    );
                    process::exit(1);
                }
            }
        }
    }

    verify_clean_fd_table();

    println!(
        "PROBE_ROOTFS_NESTED_OK: /app and nested child mount verified with ro,nosuid,nodev,noexec,nosymfollow,noatime"
    );
    process::exit(0);
}

/// Scans `/proc/self/fd` using `opendir`/`dirfd` so the directory stream FD itself can be excluded,
/// verifying that only FDs 0, 1, and 2 remain open.
fn verify_clean_fd_table() {
    let dir_c = CString::new("/proc/self/fd").unwrap();
    let dirp = unsafe { libc::opendir(dir_c.as_ptr()) };
    if dirp.is_null() {
        eprintln!("PROBE_ROOTFS_FAIL: failed to opendir /proc/self/fd");
        process::exit(1);
    }
    let dir_fd = unsafe { libc::dirfd(dirp) };
    let mut extra_fds = Vec::new();

    loop {
        let entry = unsafe { libc::readdir(dirp) };
        if entry.is_null() {
            break;
        }
        let name_c = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) };
        if let Ok(name) = name_c.to_str() {
            if name == "." || name == ".." {
                continue;
            }
            if let Ok(fd) = name.parse::<libc::c_int>() {
                if fd != dir_fd && fd > 2 {
                    extra_fds.push(fd);
                }
            }
        }
    }
    unsafe { libc::closedir(dirp) };

    if !extra_fds.is_empty() {
        eprintln!("PROBE_ROOTFS_FAIL: unexpected open FDs crossed execve: {extra_fds:?}");
        process::exit(1);
    }
}

/// Verifies device open/read/write invariants and mount flags:
/// - `/dev/null` is read-write (writable, lacks `ST_RDONLY` and `ST_NODEV`)
/// - `/dev/zero`, `/dev/urandom`, and `/dev/random` are readable
/// - `/dev/zero` and `/dev/urandom` bind mounts enforce `ST_RDONLY | ST_NOSUID` without `ST_NODEV`,
///   and metadata writes (`utimensat`) on `/dev/zero`, `/dev/urandom`, and `/dev/random` fail with
///   `EROFS` (Linux `may_open` exempts `S_ISCHR` `open(O_WRONLY)` from `EROFS`; Phase 2 Landlock
///   enforces `WRITE_FILE` denial on device nodes).
fn probe_devices() {
    // 1. /dev/null must be read-write and lack ST_RDONLY / ST_NODEV
    match OpenOptions::new().read(true).write(true).open("/dev/null") {
        Ok(mut f) => {
            if let Err(e) = f.write_all(b"aurora-null-test") {
                eprintln!("PROBE_DEVICES_FAIL: write to /dev/null failed: {e}");
                process::exit(1);
            }
        }
        Err(e) => {
            eprintln!("PROBE_DEVICES_FAIL: open /dev/null for r/w failed: {e}");
            process::exit(1);
        }
    }

    // 2. /dev/zero must be readable (all zeros)
    {
        let mut f = match OpenOptions::new().read(true).open("/dev/zero") {
            Ok(f) => f,
            Err(e) => {
                eprintln!("PROBE_DEVICES_FAIL: open /dev/zero for read failed: {e}");
                process::exit(1);
            }
        };
        let mut buf = [0xAAu8; 16];
        if let Err(e) = f.read_exact(&mut buf) {
            eprintln!("PROBE_DEVICES_FAIL: read /dev/zero failed: {e}");
            process::exit(1);
        }
        if buf != [0u8; 16] {
            eprintln!("PROBE_DEVICES_FAIL: /dev/zero returned non-zero bytes");
            process::exit(1);
        }
    }

    // 3. /dev/urandom and /dev/random must be readable
    for dev in &["/dev/urandom", "/dev/random"] {
        let mut f = match OpenOptions::new().read(true).open(dev) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("PROBE_DEVICES_FAIL: open {dev} for read failed: {e}");
                process::exit(1);
            }
        };
        let mut buf = [0u8; 16];
        if let Err(e) = f.read_exact(&mut buf) {
            eprintln!("PROBE_DEVICES_FAIL: read {dev} failed: {e}");
            process::exit(1);
        }
    }

    // 4. Verify statvfs flags and EROFS on metadata write (utimensat) for /dev/zero, /dev/urandom, /dev/random
    for ro_dev in &["/dev/zero", "/dev/urandom", "/dev/random"] {
        let dev_c = CString::new(*ro_dev).unwrap();
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(dev_c.as_ptr(), &mut st) } != 0 {
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            eprintln!("PROBE_DEVICES_FAIL: statvfs({ro_dev}) failed: errno {errno}");
            process::exit(1);
        }
        if (st.f_flag & libc::ST_RDONLY as libc::c_ulong) == 0
            || (st.f_flag & libc::ST_NOSUID as libc::c_ulong) == 0
            || (st.f_flag & libc::ST_NODEV as libc::c_ulong) != 0
        {
            eprintln!(
                "PROBE_DEVICES_FAIL: unexpected statvfs flags on {ro_dev}: 0x{:x}",
                st.f_flag
            );
            process::exit(1);
        }

        let ret = unsafe { libc::utimensat(libc::AT_FDCWD, dev_c.as_ptr(), std::ptr::null(), 0) };
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if ret == 0 || errno != libc::EROFS {
            eprintln!(
                "PROBE_DEVICES_FAIL: expected EROFS from utimensat({ro_dev}), got ret={ret}, errno={errno}"
            );
            process::exit(1);
        }
    }

    println!(
        "PROBE_DEVICES_OK: /dev/null RW; /dev/zero, /dev/urandom, /dev/random readable & RO mount verified"
    );
    process::exit(0);
}

/// Verifies Seccomp Stage 1 socket blocking under full launcher confinement (`EPERM`).
/// Independent `CLONE_NEWNET` (`lo` DOWN, `ENETUNREACH`) and Landlock TCP (`EACCES`) are tested
/// in dedicated isolated test helpers in `landlock_seccomp_tests.rs`.
fn probe_network() {
    for (label, domain, ty) in [
        ("AF_INET/SOCK_DGRAM", libc::AF_INET, libc::SOCK_DGRAM),
        ("AF_INET/SOCK_STREAM", libc::AF_INET, libc::SOCK_STREAM),
        ("AF_INET6/SOCK_STREAM", libc::AF_INET6, libc::SOCK_STREAM),
    ] {
        let fd = unsafe { libc::socket(domain, ty, 0) };
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if fd >= 0 {
            unsafe { libc::close(fd) };
            eprintln!("PROBE_NETWORK_FAIL: socket({label}) unexpectedly succeeded");
            process::exit(1);
        }
        if errno != libc::EPERM {
            eprintln!("PROBE_NETWORK_FAIL: expected EPERM from socket({label}), got errno {errno}");
            process::exit(1);
        }
    }

    let mut sv = [-1; 2];
    let ret = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) };
    let sp_errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    if ret == 0 {
        unsafe {
            libc::close(sv[0]);
            libc::close(sv[1]);
        }
        eprintln!("PROBE_NETWORK_FAIL: socketpair(AF_UNIX) unexpectedly succeeded");
        process::exit(1);
    }
    if sp_errno != libc::EPERM {
        eprintln!("PROBE_NETWORK_FAIL: expected EPERM from socketpair, got errno {sp_errno}");
        process::exit(1);
    }

    println!("PROBE_NETWORK_OK: socket and socketpair blocked with EPERM under Seccomp Stage 1");
    process::exit(0);
}

/// Registers SIGTERM handler, flushes PROBE_SIGTERM_READY, and exits with 143 upon receiving SIGTERM.
fn probe_sigterm() {
    extern "C" fn handle_sigterm(_sig: libc::c_int) {
        unsafe { libc::_exit(143) };
    }

    unsafe {
        libc::signal(libc::SIGTERM, handle_sigterm as *const () as usize);
    }

    println!("PROBE_SIGTERM_READY");
    let _ = std::io::stdout().flush();
    loop {
        thread::sleep(Duration::from_millis(50));
    }
}

/// Flushes PROBE_SLEEPING and sleeps indefinitely to test parent-death SIGKILL termination.
fn probe_sleep_forever() {
    println!("PROBE_SLEEPING");
    let _ = std::io::stdout().flush();
    loop {
        thread::sleep(Duration::from_millis(100));
    }
}

/// Verifies Landlock filesystem read/write/device/execution rules inside the confined sandbox.
fn probe_landlock_fs() {
    // 1. Read access succeeds on required runtime files and directories
    for file_path in [
        "/usr/bin/python3",
        "/lib64/ld-linux-x86-64.so.2",
        "/proc/self/status",
        "/dev/zero",
        "/dev/urandom",
        "/dev/random",
    ] {
        let mut f = fs::File::open(file_path).unwrap_or_else(|e| {
            eprintln!("PROBE_LANDLOCK_FAIL: read open failed on {file_path}: {e}");
            process::exit(1);
        });
        let mut buf = [0u8; 4];
        f.read_exact(&mut buf).unwrap_or_else(|e| {
            eprintln!("PROBE_LANDLOCK_FAIL: read failed on {file_path}: {e}");
            process::exit(1);
        });
    }

    for dir_path in ["/usr", "/lib", "/lib64", "/app", "/proc"] {
        if let Err(e) = fs::read_dir(dir_path) {
            eprintln!("PROBE_LANDLOCK_FAIL: read_dir failed on {dir_path}: {e}");
            process::exit(1);
        }
    }

    // 2. Writes denied outside /tmp (and at root "/")
    for ro_target in [
        "/root_write_deny",
        "/usr/landlock_deny",
        "/app/landlock_deny",
        "/dev/landlock_deny",
    ] {
        match OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(ro_target)
        {
            Ok(_) => {
                let _ = fs::remove_file(ro_target);
                eprintln!("PROBE_LANDLOCK_FAIL: write unexpectedly succeeded on {ro_target}");
                process::exit(1);
            }
            Err(e) => {
                let raw = e.raw_os_error();
                if raw != Some(libc::EACCES) && raw != Some(libc::EROFS) {
                    eprintln!(
                        "PROBE_LANDLOCK_FAIL: expected EACCES/EROFS on {ro_target}, got {e:?}"
                    );
                    process::exit(1);
                }
            }
        }
    }

    // 3. O_WRONLY on /dev/zero, /dev/urandom, /dev/random must fail with EACCES (Landlock WRITE_FILE denial)
    for ro_dev in ["/dev/zero", "/dev/urandom", "/dev/random"] {
        let c = CString::new(ro_dev).unwrap();
        let fd = unsafe { libc::open(c.as_ptr(), libc::O_WRONLY) };
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if fd >= 0 {
            unsafe { libc::close(fd) };
            eprintln!("PROBE_LANDLOCK_FAIL: O_WRONLY unexpectedly succeeded on {ro_dev}");
            process::exit(1);
        }
        if errno != libc::EACCES {
            eprintln!(
                "PROBE_LANDLOCK_FAIL: expected EACCES for O_WRONLY on {ro_dev}, got errno {errno}"
            );
            process::exit(1);
        }
    }

    // 4. /dev/null supports O_WRONLY | O_TRUNC and writing
    {
        let mut null_f = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open("/dev/null")
            .unwrap_or_else(|e| {
                eprintln!("PROBE_LANDLOCK_FAIL: open /dev/null O_WRONLY|O_TRUNC failed: {e}");
                process::exit(1);
            });
        null_f.write_all(b"ok").unwrap_or_else(|e| {
            eprintln!("PROBE_LANDLOCK_FAIL: write /dev/null failed: {e}");
            process::exit(1);
        });
    }

    // 5. /tmp allows create/write/truncate/mkdir/remove, denies symlink/FIFO/mknod (EACCES)
    {
        let f_path = "/tmp/ll_scratch.txt";
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(f_path)
            .unwrap_or_else(|e| {
                eprintln!("PROBE_LANDLOCK_FAIL: create in /tmp failed: {e}");
                process::exit(1);
            });
        f.write_all(b"scratch-data").unwrap();
        f.set_len(7).unwrap();
        drop(f);
        fs::remove_file(f_path).unwrap();

        let sub_dir = "/tmp/ll_sub";
        fs::create_dir(sub_dir).unwrap();
        fs::remove_dir(sub_dir).unwrap();

        // MAKE_SYM must be denied by Landlock (EACCES)
        if let Ok(()) = std::os::unix::fs::symlink("/tmp", "/tmp/ll_sym") {
            let _ = fs::remove_file("/tmp/ll_sym");
            eprintln!("PROBE_LANDLOCK_FAIL: symlink in /tmp unexpectedly succeeded");
            process::exit(1);
        }
    }

    // 6. Direct execve denial from /tmp (EACCES) AND independent Landlock EXECUTE denial on /usr/bin/*
    let tmp_bin = "/tmp/ll_exec_deny";
    fs::write(tmp_bin, b"#!/bin/sh\necho x\n").unwrap();
    fs::set_permissions(tmp_bin, fs::Permissions::from_mode(0o755)).unwrap();
    let tmp_c = CString::new(tmp_bin).unwrap();
    let argv_tmp = [tmp_c.as_ptr(), std::ptr::null()];
    let envp = [std::ptr::null()];
    unsafe { libc::execve(tmp_c.as_ptr(), argv_tmp.as_ptr(), envp.as_ptr()) };
    let tmp_errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    let _ = fs::remove_file(tmp_bin);
    if tmp_errno != libc::EACCES {
        eprintln!("PROBE_LANDLOCK_FAIL: expected EACCES executing /tmp binary, got {tmp_errno}");
        process::exit(1);
    }

    // Find an unapproved executable under /usr/bin (mounted WITHOUT noexec!) to prove Landlock EXECUTE denial
    let mut non_approved_usr_bin = None;
    for candidate in [
        "/usr/bin/env",
        "/usr/bin/true",
        "/usr/bin/sh",
        "/usr/bin/ls",
    ] {
        if Path::new(candidate).exists() {
            non_approved_usr_bin = Some(candidate);
            break;
        }
    }
    let usr_bin = non_approved_usr_bin.unwrap_or_else(|| {
        eprintln!("PROBE_LANDLOCK_FAIL: no standard /usr/bin test executable found");
        process::exit(1);
    });
    let usr_c = CString::new(usr_bin).unwrap();
    let argv_usr = [usr_c.as_ptr(), std::ptr::null()];
    unsafe { libc::execve(usr_c.as_ptr(), argv_usr.as_ptr(), envp.as_ptr()) };
    let usr_errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    if usr_errno != libc::EACCES {
        eprintln!(
            "PROBE_LANDLOCK_FAIL: expected EACCES from Landlock EXECUTE denial on {usr_bin}, got errno {usr_errno}"
        );
        process::exit(1);
    }

    println!("PROBE_LANDLOCK_FS_OK: read/write/device/tmp/execve rules enforced");
    process::exit(0);
}

/// Verifies `SYS_clone3` returns `ENOSYS` and `pthread_create` (`std::thread::spawn`) succeeds.
fn probe_seccomp_clone_ok() {
    let mut fake_args = [0u64; 11];
    let ret = unsafe { libc::syscall(libc::SYS_clone3, fake_args.as_mut_ptr(), 88usize) };
    let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    if ret != -1 || errno != libc::ENOSYS {
        eprintln!("PROBE_CLONE_OK_FAIL: expected clone3=-1/ENOSYS, got ret={ret}, errno={errno}");
        process::exit(1);
    }

    let handle = thread::Builder::new()
        .name("probe-worker".to_string())
        .spawn(|| 42u32)
        .unwrap_or_else(|e| {
            eprintln!("PROBE_CLONE_OK_FAIL: thread spawn failed: {e}");
            process::exit(1);
        });
    let val = handle.join().unwrap_or_else(|_| {
        eprintln!("PROBE_CLONE_OK_FAIL: thread join panicked");
        process::exit(1);
    });
    if val != 42 {
        eprintln!("PROBE_CLONE_OK_FAIL: unexpected thread return {val}");
        process::exit(1);
    }

    println!("PROBE_SECCOMP_CLONE_OK: clone3->ENOSYS and pthread_create succeeded");
    process::exit(0);
}

/// Triggers each of the four `SYS_clone` rejection conditions (expected to die with SIGSYS).
fn probe_seccomp_clone_kill(mode: &str) {
    let valid_flags: u64 = (libc::CLONE_VM
        | libc::CLONE_FS
        | libc::CLONE_FILES
        | libc::CLONE_SIGHAND
        | libc::CLONE_THREAD
        | libc::CLONE_SYSVSEM
        | libc::CLONE_SETTLS
        | libc::CLONE_PARENT_SETTID
        | libc::CLONE_CHILD_CLEARTID) as u64;

    let bad_flags: u64 = match mode {
        "upper-bits" => valid_flags | (1u64 << 32),
        "missing-thread" => valid_flags & !(libc::CLONE_THREAD as u64),
        "missing-vm" => valid_flags & !(libc::CLONE_VM as u64),
        "disallowed-userns" => valid_flags | (libc::CLONE_NEWUSER as u64),
        "disallowed-child-settid" => {
            const CLONE_CHILD_SETTID: u64 = 0x0100_0000;
            assert_eq!(CLONE_ALLOWED_THREAD_MASK as u64 & CLONE_CHILD_SETTID, 0);
            valid_flags | CLONE_CHILD_SETTID
        }
        "exit-signal" => valid_flags | (libc::SIGCHLD as u64),
        other => {
            eprintln!("Unknown seccomp-clone-kill mode: {other}");
            process::exit(2);
        }
    };

    // Invoke raw SYS_clone with invalid flags (must be killed by SECCOMP_RET_KILL_PROCESS)
    unsafe {
        libc::syscall(libc::SYS_clone, bad_flags, 0usize, 0usize, 0usize, 0usize);
    }
    eprintln!("PROBE_CLONE_KILL_FAIL: SYS_clone({mode}) survived unexpectedly!");
    process::exit(1);
}

/// Triggers fatal Seccomp kills for forbidden syscalls and forbidden `prctl` variants.
fn probe_seccomp_kill(mode: &str) {
    unsafe {
        match mode {
            "fork" => {
                libc::syscall(libc::SYS_fork);
            }
            "vfork" => {
                libc::syscall(libc::SYS_vfork);
            }
            "unshare" => {
                libc::unshare(libc::CLONE_NEWUSER);
            }
            "setns" => {
                libc::syscall(libc::SYS_setns, -1, 0);
            }
            "x32" => {
                libc::syscall(
                    (X32_SYSCALL_BIT as libc::c_long) | libc::SYS_getpid,
                    0,
                    0,
                    0,
                );
            }
            "prctl-pdeathsig" => {
                libc::syscall(
                    libc::SYS_prctl,
                    PR_SET_PDEATHSIG as libc::c_long,
                    0,
                    0,
                    0,
                    0,
                );
            }
            "prctl-pdeathsig-upper" => {
                libc::syscall(
                    libc::SYS_prctl,
                    ((1u64 << 32) | (PR_SET_PDEATHSIG as u64)) as libc::c_long,
                    0,
                    0,
                    0,
                    0,
                );
            }
            "prctl-cap-ambient" => {
                libc::syscall(
                    libc::SYS_prctl,
                    PR_CAP_AMBIENT as libc::c_long,
                    libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_long,
                    0,
                    0,
                    0,
                );
            }
            "prctl-dumpable-1" => {
                libc::syscall(libc::SYS_prctl, PR_SET_DUMPABLE as libc::c_long, 1, 0, 0, 0);
            }
            "prctl-dumpable-upper" => {
                libc::syscall(
                    libc::SYS_prctl,
                    PR_SET_DUMPABLE as libc::c_long,
                    (1u64 << 32) as libc::c_long,
                    0,
                    0,
                    0,
                );
            }
            "prctl-mdwe-get-upper" => {
                libc::syscall(
                    libc::SYS_prctl,
                    ((1u64 << 32) | (PR_GET_MDWE as u64)) as libc::c_long,
                    0,
                    0,
                    0,
                    0,
                );
            }
            "prctl-mdwe-set-upper" => {
                libc::syscall(
                    libc::SYS_prctl,
                    ((1u64 << 32) | (PR_SET_MDWE as u64)) as libc::c_long,
                    PR_MDWE_REFUSE_EXEC_GAIN as libc::c_long,
                    0,
                    0,
                    0,
                );
            }
            "seccomp-op-upper" => {
                libc::syscall(
                    libc::SYS_seccomp,
                    ((1u64 << 32) | (SECCOMP_SET_MODE_FILTER as u64)) as libc::c_long,
                    SECCOMP_FILTER_FLAG_TSYNC as libc::c_long,
                    0usize,
                );
            }
            "seccomp-flags-upper" => {
                libc::syscall(
                    libc::SYS_seccomp,
                    SECCOMP_SET_MODE_FILTER as libc::c_long,
                    ((1u64 << 32) | (SECCOMP_FILTER_FLAG_TSYNC as u64)) as libc::c_long,
                    0usize,
                );
            }
            other => {
                eprintln!("Unknown seccomp-kill mode: {other}");
                process::exit(2);
            }
        }
    }
    eprintln!("PROBE_SECCOMP_KILL_FAIL: mode '{mode}' survived unexpectedly!");
    process::exit(1);
}

/// Verifies all `EPERM` denials (sockets, accept/accept4, msg passing, io_uring, unapproved prctl).
fn probe_seccomp_eperm() {
    let check_eperm = |name: &str, ret: libc::c_long| {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if ret != -1 || errno != libc::EPERM {
            eprintln!(
                "PROBE_EPERM_FAIL: {name} returned ret={ret}, errno={errno} (expected -1/EPERM)"
            );
            process::exit(1);
        }
    };

    unsafe {
        check_eperm(
            "socket",
            libc::syscall(libc::SYS_socket, libc::AF_INET, libc::SOCK_STREAM, 0),
        );
        let mut sv = [-1; 2];
        check_eperm(
            "socketpair",
            libc::syscall(
                libc::SYS_socketpair,
                libc::AF_UNIX,
                libc::SOCK_STREAM,
                0,
                sv.as_mut_ptr(),
            ),
        );
        check_eperm("connect", libc::syscall(libc::SYS_connect, 0, 0, 0));
        check_eperm("bind", libc::syscall(libc::SYS_bind, 0, 0, 0));
        check_eperm("listen", libc::syscall(libc::SYS_listen, 0, 1));
        check_eperm("accept", libc::syscall(libc::SYS_accept, 0, 0, 0));
        check_eperm("accept4", libc::syscall(libc::SYS_accept4, 0, 0, 0, 0));
        check_eperm("sendmsg", libc::syscall(libc::SYS_sendmsg, 0, 0, 0));
        check_eperm("sendmmsg", libc::syscall(libc::SYS_sendmmsg, 0, 0, 0, 0));
        check_eperm("recvmsg", libc::syscall(libc::SYS_recvmsg, 0, 0, 0));
        check_eperm("recvmmsg", libc::syscall(libc::SYS_recvmmsg, 0, 0, 0, 0, 0));
        check_eperm(
            "io_uring_setup",
            libc::syscall(libc::SYS_io_uring_setup, 8, 0),
        );
        check_eperm(
            "io_uring_enter",
            libc::syscall(libc::SYS_io_uring_enter, -1, 0, 0, 0, 0, 0),
        );
        check_eperm(
            "io_uring_register",
            libc::syscall(libc::SYS_io_uring_register, -1, 0, 0, 0),
        );
        // Unapproved prctl options (e.g., PR_SET_TIMERSLACK=29, PR_GET_NO_NEW_PRIVS=39)
        check_eperm(
            "prctl(PR_SET_TIMERSLACK)",
            libc::syscall(libc::SYS_prctl, 29, 1000, 0, 0, 0),
        );
        check_eperm(
            "prctl(PR_GET_NO_NEW_PRIVS)",
            libc::syscall(libc::SYS_prctl, 39, 0, 0, 0, 0),
        );
        check_eperm(
            "prctl(PR_SET_MDWE)",
            libc::syscall(
                libc::SYS_prctl,
                PR_SET_MDWE,
                PR_MDWE_REFUSE_EXEC_GAIN,
                0,
                0,
                0,
            ),
        );

        // Alternative W^X / shared memory / protection-key syscalls -> EPERM
        let memfd_name = CString::new("aurora_probe_memfd").unwrap();
        check_eperm(
            "memfd_create",
            libc::syscall(libc::SYS_memfd_create, memfd_name.as_ptr(), 0),
        );
        check_eperm(
            "shmget",
            libc::syscall(libc::SYS_shmget, libc::IPC_PRIVATE, 4096usize, 0o600),
        );
        check_eperm("shmat", libc::syscall(libc::SYS_shmat, -1, 0usize, 0));
        check_eperm(
            "shmctl",
            libc::syscall(libc::SYS_shmctl, -1, libc::IPC_RMID, 0usize),
        );
        check_eperm(
            "pkey_mprotect",
            libc::syscall(
                libc::SYS_pkey_mprotect,
                0usize,
                4096usize,
                libc::PROT_READ,
                -1,
            ),
        );
        check_eperm("pkey_alloc", libc::syscall(libc::SYS_pkey_alloc, 0, 0));

        // Disallowed SYS_seccomp operations and flag combinations -> EPERM
        for op in [0u64, 2, 3] {
            check_eperm(
                "seccomp(bad_op)",
                libc::syscall(
                    libc::SYS_seccomp,
                    op as libc::c_long,
                    SECCOMP_FILTER_FLAG_TSYNC as libc::c_long,
                    0usize,
                ),
            );
        }
        for bad_flags in [
            0u64,
            1 << 1, // LOG
            1 << 2, // SPEC_ALLOW
            1 << 3, // NEW_LISTENER
            1 << 4, // TSYNC_ESRCH
            1 << 5, // WAIT_KILLABLE_RECV
            (SECCOMP_FILTER_FLAG_TSYNC as u64) | (1 << 2),
        ] {
            check_eperm(
                "seccomp(bad_flags)",
                libc::syscall(
                    libc::SYS_seccomp,
                    SECCOMP_SET_MODE_FILTER as libc::c_long,
                    bad_flags as libc::c_long,
                    0usize,
                ),
            );
        }

        // SYS_fcntl must remain allowed
        let fd_flags = libc::syscall(libc::SYS_fcntl, 1, libc::F_GETFD);
        if fd_flags < 0 {
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            eprintln!("PROBE_EPERM_FAIL: fcntl(F_GETFD) failed unexpectedly: errno={errno}");
            process::exit(1);
        }
    }

    println!(
        "PROBE_SECCOMP_EPERM_OK: all denied syscalls returned EPERM and fcntl remains allowed"
    );
    process::exit(0);
}

/// Verifies Stage 1 `EPERM` denials for `ptrace`, `bpf`, `process_vm_writev/readv`, and `userfaultfd`,
/// explicitly distinguishing Seccomp Stage 1 enforcement from kernel/LSM/sysctl denials.
fn probe_seccomp_audit_eperm() {
    let check_eperm = |name: &str, ret: libc::c_long| {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if ret != -1 || errno != libc::EPERM {
            eprintln!(
                "PROBE_AUDIT_EPERM_FAIL: {name} returned ret={ret}, errno={errno} (expected -1/EPERM)"
            );
            process::exit(1);
        }
    };

    unsafe {
        // Confirm post-exec dumpability is 1 (before any Phase 4 PR_SET_DUMPABLE(0)),
        // proving PTRACE_TRACEME is blocked by Seccomp Stage 1 rather than dumpability/Yama.
        let dumpable = libc::prctl(PR_GET_DUMPABLE as libc::c_int, 0, 0, 0, 0);
        if dumpable != 1 {
            eprintln!(
                "PROBE_AUDIT_EPERM_FAIL: expected post-exec PR_GET_DUMPABLE == 1, got {dumpable}"
            );
            process::exit(1);
        }
        check_eperm(
            "ptrace(PTRACE_TRACEME while dumpable=1)",
            libc::syscall(libc::SYS_ptrace, libc::PTRACE_TRACEME, 0, 0, 0),
        );
        check_eperm(
            "ptrace(PTRACE_ATTACH self)",
            libc::syscall(libc::SYS_ptrace, libc::PTRACE_ATTACH, libc::getpid(), 0, 0),
        );
        check_eperm(
            "ptrace(PTRACE_SEIZE self)",
            libc::syscall(libc::SYS_ptrace, libc::PTRACE_SEIZE, libc::getpid(), 0, 0),
        );
        // Nonexistent PID 999_999 would return ESRCH from kernel if not intercepted by Seccomp.
        check_eperm(
            "ptrace(PTRACE_ATTACH nonexistent)",
            libc::syscall(libc::SYS_ptrace, libc::PTRACE_ATTACH, 999_999, 0, 0),
        );
        check_eperm(
            "ptrace(PTRACE_SEIZE nonexistent)",
            libc::syscall(libc::SYS_ptrace, libc::PTRACE_SEIZE, 999_999, 0, 0),
        );

        // Valid writable RW buffers (would succeed with ret=8 if not blocked by Seccomp)
        let mut src = [0x41u8; 8];
        let mut dst = [0u8; 8];
        let local_iov = libc::iovec {
            iov_base: src.as_mut_ptr() as *mut libc::c_void,
            iov_len: src.len(),
        };
        let remote_iov = libc::iovec {
            iov_base: dst.as_mut_ptr() as *mut libc::c_void,
            iov_len: dst.len(),
        };
        check_eperm(
            "process_vm_writev(RW)",
            libc::syscall(
                libc::SYS_process_vm_writev,
                libc::getpid(),
                &local_iov as *const libc::iovec,
                1usize,
                &remote_iov as *const libc::iovec,
                1usize,
                0usize,
            ),
        );
        check_eperm(
            "process_vm_readv(RW)",
            libc::syscall(
                libc::SYS_process_vm_readv,
                libc::getpid(),
                &remote_iov as *const libc::iovec,
                1usize,
                &local_iov as *const libc::iovec,
                1usize,
                0usize,
            ),
        );

        // Both flags=0 and UFFD_USER_MODE_ONLY=1 must be rejected by Seccomp Stage 1
        check_eperm("userfaultfd(0)", libc::syscall(libc::SYS_userfaultfd, 0));
        check_eperm(
            "userfaultfd(UFFD_USER_MODE_ONLY)",
            libc::syscall(libc::SYS_userfaultfd, 1),
        );

        // Invalid cmd=9999 would return EINVAL from kernel BPF dispatcher if not blocked by Seccomp
        check_eperm(
            "bpf(BPF_MAP_CREATE)",
            libc::syscall(libc::SYS_bpf, 0, 0usize, 0usize),
        );
        check_eperm(
            "bpf(invalid_cmd)",
            libc::syscall(libc::SYS_bpf, 9999, 0usize, 0usize),
        );
    }

    println!(
        "PROBE_SECCOMP_AUDIT_EPERM_OK: ptrace, bpf, process_vm_writev/readv, and userfaultfd blocked by Seccomp Stage 1"
    );
    process::exit(0);
}

/// Verifies permitted `prctl` operations (`PR_SET_DUMPABLE(0)`, `PR_GET_DUMPABLE`, `PR_SET_NAME`, `PR_GET_NAME`).
fn probe_seccomp_prctl_ok() {
    unsafe {
        if libc::prctl(PR_SET_DUMPABLE as libc::c_int, 0, 0, 0, 0) != 0 {
            eprintln!("PROBE_PRCTL_OK_FAIL: PR_SET_DUMPABLE(0) failed");
            process::exit(1);
        }
        let d = libc::prctl(PR_GET_DUMPABLE as libc::c_int, 0, 0, 0, 0);
        if d != 0 {
            eprintln!("PROBE_PRCTL_OK_FAIL: PR_GET_DUMPABLE returned {d}, expected 0");
            process::exit(1);
        }
        let name = b"aurora-probe\0";
        if libc::prctl(PR_SET_NAME as libc::c_int, name.as_ptr(), 0, 0, 0) != 0 {
            eprintln!("PROBE_PRCTL_OK_FAIL: PR_SET_NAME failed");
            process::exit(1);
        }
        let mut out_name = [0u8; 16];
        if libc::prctl(PR_GET_NAME as libc::c_int, out_name.as_mut_ptr(), 0, 0, 0) != 0 {
            eprintln!("PROBE_PRCTL_OK_FAIL: PR_GET_NAME failed");
            process::exit(1);
        }
        if !out_name.starts_with(b"aurora-probe\0") {
            eprintln!("PROBE_PRCTL_OK_FAIL: PR_GET_NAME mismatch: {out_name:?}");
            process::exit(1);
        }
        let mdwe = libc::prctl(PR_GET_MDWE, 0, 0, 0, 0);
        if mdwe != PR_MDWE_REFUSE_EXEC_GAIN as libc::c_int {
            eprintln!(
                "PROBE_PRCTL_OK_FAIL: post-exec PR_GET_MDWE returned {mdwe}, expected {}",
                PR_MDWE_REFUSE_EXEC_GAIN
            );
            process::exit(1);
        }
    }

    println!("PROBE_SECCOMP_PRCTL_OK: PR_SET_DUMPABLE(0), PR_GET_DUMPABLE, PR_GET_MDWE(1), PR_SET_NAME, PR_GET_NAME succeeded");
    process::exit(0);
}

/// Verifies scalar stream I/O works over inherited IPC socketpair on FD 0 while `sendmsg` (`SCM_RIGHTS`) fails with `EPERM`.
fn probe_seccomp_ipc_compat() {
    let mut sa: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut sa_len: libc::socklen_t =
        std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    if unsafe { libc::getsockname(0, &mut sa as *mut _ as *mut libc::sockaddr, &mut sa_len) } != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        eprintln!("PROBE_IPC_FAIL: getsockname(0) failed: errno {errno}");
        process::exit(1);
    }

    // Read ping over recvfrom / read on FD 0
    let mut buf = [0u8; 64];
    let n = unsafe {
        libc::recvfrom(
            0,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if n <= 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        eprintln!("PROBE_IPC_FAIL: recvfrom(0) failed: n={n}, errno={errno}");
        process::exit(1);
    }

    // Attempt SCM_RIGHTS via sendmsg -> must return EPERM
    let mut iov_buf = b"x".to_vec();
    let mut iov = libc::iovec {
        iov_base: iov_buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: 1,
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    let sm_ret = unsafe { libc::sendmsg(0, &msg, 0) };
    let sm_errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    if sm_ret != -1 || sm_errno != libc::EPERM {
        eprintln!("PROBE_IPC_FAIL: expected sendmsg EPERM, got ret={sm_ret}, errno={sm_errno}");
        process::exit(1);
    }

    // Echo reply using sendto (scalar stream syscall)
    let reply = b"PONG_IPC_OK\n";
    let sent = unsafe {
        libc::sendto(
            0,
            reply.as_ptr() as *const libc::c_void,
            reply.len(),
            0,
            std::ptr::null(),
            0,
        )
    };
    if sent != reply.len() as isize {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        eprintln!("PROBE_IPC_FAIL: sendto(0) failed: sent={sent}, errno={errno}");
        process::exit(1);
    }

    println!("PROBE_SECCOMP_IPC_OK: bidirectional scalar stream IPC works and sendmsg blocked");
    process::exit(0);
}

/// Verifies a child filter can be stacked via `SYS_seccomp(TSYNC)` (Phase 4 compatibility) without weakening Stage 1.
fn probe_seccomp_stage2_stack() {
    let mut b = BpfBuilder::new();
    let lbl_deny = b.new_label();
    let lbl_allow = b.new_label();

    b.ld_abs_w(SECCOMP_DATA_ARCH_OFFSET).unwrap();
    b.jump_if(
        libc::BPF_JEQ as u16,
        AUDIT_ARCH_X86_64,
        None,
        Some(lbl_deny),
    )
    .unwrap();
    b.ld_abs_w(SECCOMP_DATA_NR_OFFSET).unwrap();
    b.jump_if(
        libc::BPF_JEQ as u16,
        libc::SYS_execveat as u32,
        Some(lbl_deny),
        Some(lbl_allow),
    )
    .unwrap();

    b.bind_label(lbl_deny).unwrap();
    b.ret_k(libc::SECCOMP_RET_ERRNO | (libc::EACCES as u32))
        .unwrap();
    b.bind_label(lbl_allow).unwrap();
    b.ret_k(libc::SECCOMP_RET_ALLOW).unwrap();

    let mut insns = b.build().unwrap();
    let prog = libc::sock_fprog {
        len: insns.len() as u16,
        filter: insns.as_mut_ptr(),
    };

    let ret = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER as libc::c_ulong,
            libc::SECCOMP_FILTER_FLAG_TSYNC,
            &prog as *const libc::sock_fprog,
        )
    };
    if ret != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        eprintln!("PROBE_STAGE2_STACK_FAIL: seccomp(TSYNC) failed: ret={ret}, errno={errno}");
        process::exit(1);
    }

    // Stage 2 restriction active (execveat returns EACCES)
    let path_c = CString::new("/usr/bin/python3").unwrap();
    let argv = [path_c.as_ptr(), std::ptr::null()];
    let envp: [*const libc::c_char; 1] = [std::ptr::null()];
    unsafe {
        libc::syscall(
            libc::SYS_execveat,
            libc::AT_FDCWD,
            path_c.as_ptr(),
            argv.as_ptr(),
            envp.as_ptr(),
            0,
        )
    };
    let exec_errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    if exec_errno != libc::EACCES {
        eprintln!(
            "PROBE_STAGE2_STACK_FAIL: expected EACCES from stacked execveat, got {exec_errno}"
        );
        process::exit(1);
    }

    // Stage 1 restriction remains intact (cannot be weakened by Stage 2's default ALLOW)
    let sock_fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    let sock_errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    if sock_fd >= 0 || sock_errno != libc::EPERM {
        eprintln!("PROBE_STAGE2_STACK_FAIL: Stage 1 socket restriction weakened!");
        process::exit(1);
    }

    println!(
        "PROBE_SECCOMP_STAGE2_STACK_OK: child filter stacked cleanly without weakening Stage 1"
    );
    process::exit(0);
}

/// Verifies MDWE W^X enforcement, non-bypassability of `/dev/shm` & `MS_NOEXEC` / RO mounts, and `fcntl`.
fn probe_mdwe_wx() {
    unsafe {
        // 1. Confirm MDWE survived execve()
        let mdwe = libc::prctl(PR_GET_MDWE, 0, 0, 0, 0);
        if mdwe != PR_MDWE_REFUSE_EXEC_GAIN as libc::c_int {
            eprintln!("PROBE_MDWE_FAIL: post-exec PR_GET_MDWE={mdwe}, expected 1");
            process::exit(1);
        }

        // 2. Direct anonymous RWX mmap -> EACCES
        let rwx = libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        let rwx_errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if rwx != libc::MAP_FAILED || rwx_errno != libc::EACCES {
            eprintln!("PROBE_MDWE_FAIL: mmap(RWX) unexpected rwx={rwx:?}, errno={rwx_errno}");
            process::exit(1);
        }

        // 3. Anonymous RW mmap + mprotect(RW -> RX) -> EACCES
        let rw = libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        if rw == libc::MAP_FAILED {
            eprintln!("PROBE_MDWE_FAIL: mmap(RW) failed");
            process::exit(1);
        }
        std::ptr::write_bytes(rw as *mut u8, 0xC3, 1);
        let mp_rx = libc::mprotect(rw, 4096, libc::PROT_READ | libc::PROT_EXEC);
        let mp_rx_errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        libc::munmap(rw, 4096);
        if mp_rx != -1 || mp_rx_errno != libc::EACCES {
            eprintln!("PROBE_MDWE_FAIL: mprotect(RW->RX) ret={mp_rx}, errno={mp_rx_errno}");
            process::exit(1);
        }

        // 4. Anonymous PROT_READ mmap + mprotect(R -> RX) -> EACCES
        let ro = libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        if ro == libc::MAP_FAILED {
            eprintln!("PROBE_MDWE_FAIL: mmap(R) failed");
            process::exit(1);
        }
        let mp_r_to_rx = libc::mprotect(ro, 4096, libc::PROT_READ | libc::PROT_EXEC);
        let mp_r_to_rx_errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        libc::munmap(ro, 4096);
        if mp_r_to_rx != -1 || mp_r_to_rx_errno != libc::EACCES {
            eprintln!(
                "PROBE_MDWE_FAIL: mprotect(R->RX) ret={mp_r_to_rx}, errno={mp_r_to_rx_errno}"
            );
            process::exit(1);
        }
    }

    // 5. /dev/shm does not exist and cannot be created/written inside sandbox rootfs
    if Path::new("/dev/shm").exists() {
        eprintln!("PROBE_MDWE_FAIL: /dev/shm unexpectedly exists inside sandbox rootfs");
        process::exit(1);
    }
    if let Ok(()) = fs::create_dir("/dev/shm") {
        eprintln!("PROBE_MDWE_FAIL: creating /dev/shm succeeded unexpectedly");
        process::exit(1);
    }

    // 6. /tmp is mounted MS_NOEXEC -> file-backed MAP_SHARED PROT_EXEC fails with EPERM
    let tmp_path = Path::new("/tmp/mdwe_noexec.bin");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(tmp_path)
            .expect("Failed to create /tmp/mdwe_noexec.bin");
        f.write_all(&[0xC3; 64]).unwrap();
    }
    let tmp_ro = fs::File::open(tmp_path).expect("Failed to reopen /tmp/mdwe_noexec.bin");
    use std::os::unix::io::AsRawFd;
    let tmp_rx = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_EXEC,
            libc::MAP_SHARED,
            tmp_ro.as_raw_fd(),
            0,
        )
    };
    let tmp_rx_errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    drop(tmp_ro);
    let _ = fs::remove_file(tmp_path);
    if tmp_rx != libc::MAP_FAILED || tmp_rx_errno != libc::EPERM {
        eprintln!(
            "PROBE_MDWE_FAIL: /tmp MAP_SHARED|PROT_EXEC unexpected ptr={tmp_rx:?}, errno={tmp_rx_errno}"
        );
        process::exit(1);
    }

    // 7. Read-only /usr cannot be opened read-write to forge writable alias
    if OpenOptions::new()
        .read(true)
        .write(true)
        .open("/usr/bin/python3")
        .is_ok()
    {
        eprintln!("PROBE_MDWE_FAIL: opened /usr/bin/python3 for writing unexpectedly");
        process::exit(1);
    }

    println!(
        "PROBE_MDWE_WX_OK: MDWE enforces W^X and /dev/shm + MS_NOEXEC + RO mounts block aliases"
    );
    process::exit(0);
}

/// Executes `/usr/bin/python3 -I -S -B` inside the sandboxed environment to prove Python startup, stdlib imports, & threading work under MDWE + Stage 1.
fn probe_python_exec_check() {
    let py = CString::new("/usr/bin/python3").unwrap();
    let a0 = CString::new("python3").unwrap();
    let a1 = CString::new("-I").unwrap();
    let a2 = CString::new("-S").unwrap();
    let a3 = CString::new("-B").unwrap();
    let a4 = CString::new("-c").unwrap();
    let a5 = CString::new("import json, hashlib, ssl, socket, importlib.util, threading; assert hashlib.sha256(b'aurora').hexdigest(); assert json.loads('{\"ok\":true}')['ok']; t = threading.Thread(target=lambda: None, name='py-worker'); t.start(); t.join(); print('PROBE_PYTHON_EXEC_OK')").unwrap();
    let argv = [
        a0.as_ptr(),
        a1.as_ptr(),
        a2.as_ptr(),
        a3.as_ptr(),
        a4.as_ptr(),
        a5.as_ptr(),
        std::ptr::null(),
    ];
    let e0 = CString::new("PYTHONUNBUFFERED=1").unwrap();
    let e1 = CString::new("LC_ALL=C.UTF-8").unwrap();
    let e2 = CString::new("LANG=C.UTF-8").unwrap();
    let envp = [e0.as_ptr(), e1.as_ptr(), e2.as_ptr(), std::ptr::null()];
    unsafe { libc::execve(py.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
    let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    eprintln!("PROBE_PYTHON_EXEC_FAIL: execve(/usr/bin/python3) failed: errno {errno}");
    process::exit(1);
}

/// Fixed in-tree Phase 3 test harness implementing Milestone 3 boot-ack (FD 5), FD 3 closure
/// self-verification, worker-child RLIMIT inspection, bounded stderr stress, SIGTERM -> 143
/// exit handling, and ADR-003 JSON-line IPC over FD 0 (no production bootstrap bypass).
fn probe_phase3_harness(mode: &str) {
    use std::io::BufRead;
    use std::os::unix::io::FromRawFd;
    use std::os::unix::net::UnixStream;

    extern "C" fn handle_sigterm(_sig: libc::c_int) {
        unsafe { libc::_exit(143) };
    }

    // Install PID 1 SIGTERM handler returning 143 for escalation verification
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_sigterm as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
    }

    // 1. Confirm FD 3 (sync_write) was atomically closed by FD_CLOEXEC across execve()
    if unsafe { libc::fcntl(3, libc::F_GETFD) } != -1 {
        eprintln!("PHASE3_HARNESS_FAIL: FD 3 remained open across execve");
        process::exit(10);
    }

    // 2. Duplicate FD 0 without hardcoding target FD number, then redirect FD 0 -> /dev/null
    let ipc_fd = unsafe { libc::fcntl(0, libc::F_DUPFD_CLOEXEC, 3) };
    if ipc_fd < 3 {
        eprintln!("PHASE3_HARNESS_FAIL: F_DUPFD_CLOEXEC(0) failed");
        process::exit(11);
    }
    let dev_null_c = CString::new("/dev/null").unwrap();
    let null_fd = unsafe { libc::open(dev_null_c.as_ptr(), libc::O_RDONLY) };
    if null_fd >= 0 {
        unsafe {
            libc::dup2(null_fd, 0);
            if null_fd != 0 {
                libc::close(null_fd);
            }
        }
    }

    // 3. Optional RLIMIT verification
    if mode == "check-rlimits" {
        let mut rl: libc::rlimit = unsafe { std::mem::zeroed() };
        for (res, expected, name) in [
            (libc::RLIMIT_CORE, 0u64, "RLIMIT_CORE"),
            (libc::RLIMIT_NOFILE, 64u64, "RLIMIT_NOFILE"),
            (libc::RLIMIT_FSIZE, 100 * 1024 * 1024, "RLIMIT_FSIZE"),
        ] {
            if unsafe { libc::getrlimit(res, &mut rl) } != 0 || rl.rlim_cur != expected {
                eprintln!(
                    "PHASE3_HARNESS_FAIL: {name} expected {expected}, got cur={} max={}",
                    rl.rlim_cur, rl.rlim_max
                );
                process::exit(12);
            }
        }
    }

    // 4. Exercise FD 5 boot acknowledgement (0x02 + close(5))
    if mode == "boot-ack-fail" {
        eprintln!("PHASE3_HARNESS_BOOT_ACK_FAIL_SIMULATED");
        process::exit(13);
    }
    if mode != "no-boot-ack" {
        let tok = [aurora_worker_launcher::sync::BOOT_ACK_ENTERED];
        let w = unsafe { libc::write(5, tok.as_ptr() as *const libc::c_void, 1) };
        unsafe { libc::close(5) };
        if w != 1 {
            eprintln!("PHASE3_HARNESS_FAIL: FD 5 boot ack write returned {w}");
            process::exit(14);
        }
    } else {
        unsafe { libc::close(5) };
    }

    if let Some(code_str) = mode.strip_prefix("exit-") {
        let code = code_str.parse::<i32>().unwrap_or(42);
        process::exit(code);
    }

    // 5. Optional stderr flooding stress before handshake (> 128 KiB + > 64 KiB single line)
    if mode == "stderr-flood" {
        let stderr = std::io::stderr();
        let mut lock = stderr.lock();
        let long_line = format!("{}\n", "A".repeat(70 * 1024));
        let _ = lock.write_all(long_line.as_bytes());
        for i in 0..1500u32 {
            let line = format!("flood-line-{i:04}: {}\n", "B".repeat(96));
            let _ = lock.write_all(line.as_bytes());
        }
        let _ = lock.flush();
    }

    let mut stream = unsafe { UnixStream::from_raw_fd(ipc_fd) };
    let clone_stream = match stream.try_clone() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("PHASE3_HARNESS_FAIL: try_clone ipc stream: {e}");
            process::exit(15);
        }
    };
    let mut reader = std::io::BufReader::new(clone_stream);

    // 6. ADR-003 Handshake
    let mut hs_line = String::new();
    match reader.read_line(&mut hs_line) {
        Ok(0) => process::exit(0),
        Ok(_) => {}
        Err(e) => {
            eprintln!("PHASE3_HARNESS_FAIL: handshake read error: {e}");
            process::exit(16);
        }
    }

    let hs_status = if mode == "incompatible-version" {
        "incompatible_version"
    } else {
        "ready"
    };
    let hs_resp = format!(
        "{{\"type\":\"handshake_response\",\"protocol_version\":1,\"worker_version\":\"0.1.0\",\"status\":\"{hs_status}\"}}\n"
    );
    if stream.write_all(hs_resp.as_bytes()).is_err() || stream.flush().is_err() {
        process::exit(17);
    }
    if mode == "incompatible-version" {
        process::exit(2);
    }

    // 7. Turn loop (or hang-ipc / crash-mid-turn / ignore-sigterm-and-hang simulation)
    if mode == "ignore-eof-hang" {
        loop {
            thread::sleep(Duration::from_secs(60));
        }
    }

    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => return,
            Ok(_) => {
                if mode == "hang-ipc" {
                    thread::sleep(Duration::from_secs(10));
                    continue;
                }
                if mode == "crash-mid-turn" {
                    eprintln!("PHASE3_HARNESS_CRASH_MID_TURN");
                    process::exit(42);
                }
                let turn_id = extract_json_string_field(&line, "turn_id")
                    .unwrap_or_else(|| "turn-unknown".to_string());
                let prompt = extract_json_string_field(&line, "prompt").unwrap_or_default();
                let response_text =
                    if let Some(workload_out) = run_phase3_workload_if_requested(mode, &prompt) {
                        workload_out
                    } else {
                        format!("phase3-harness-ok:{turn_id}")
                    };
                let resp = format!(
                    "{{\"type\":\"complete_turn\",\"protocol_version\":1,\"turn_id\":\"{turn_id}\",\"status\":\"success\",\"response_text\":\"{response_text}\"}}\n"
                );
                if stream.write_all(resp.as_bytes()).is_err() || stream.flush().is_err() {
                    return;
                }
            }
            Err(_) => return,
        }
    }
}

fn extract_json_string_field(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let start = json.find(&needle)? + needle.len();
    let rest = &json[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn run_phase3_workload_if_requested(mode: &str, prompt: &str) -> Option<String> {
    if let Some(ms_str) = prompt.strip_prefix("workload:cpu-burn:") {
        let ms = ms_str.trim().parse::<u64>().unwrap_or(500).clamp(10, 3000);
        let dur = Duration::from_millis(ms);
        let mut handles = Vec::new();
        for _ in 0..2 {
            handles.push(thread::spawn(move || {
                let start = std::time::Instant::now();
                let mut acc: u64 = 1;
                while start.elapsed() < dur {
                    for i in 1..1024u64 {
                        acc = acc.wrapping_mul(6364136223846793005).wrapping_add(i);
                    }
                    std::hint::black_box(acc);
                }
            }));
        }
        for h in handles {
            let _ = h.join();
        }
        return Some(format!("cpu-burn-ok:ms={ms}"));
    }

    if let Some(cnt_str) = prompt.strip_prefix("workload:pids-saturate:") {
        let target = cnt_str.trim().parse::<usize>().unwrap_or(40).clamp(1, 64);
        let gate = std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let mut handles = Vec::new();
        let mut failed: usize = 0;
        for _ in 0..target {
            let g = std::sync::Arc::clone(&gate);
            match thread::Builder::new().spawn(move || {
                let (lock, cv) = &*g;
                let mut ready = lock.lock().unwrap();
                while !*ready {
                    ready = cv.wait(ready).unwrap();
                }
            }) {
                Ok(h) => handles.push(h),
                Err(_) => failed += 1,
            }
        }
        thread::sleep(Duration::from_millis(50));
        {
            let (lock, cv) = &*gate;
            let mut ready = lock.lock().unwrap();
            *ready = true;
            cv.notify_all();
        }
        let spawned = handles.len();
        for h in handles {
            let _ = h.join();
        }
        return Some(format!(
            "pids-saturate-ok:spawned={spawned},failed={failed}"
        ));
    }

    if let Some(mib_str) = prompt.strip_prefix("workload:mem-touch:") {
        let mib = mib_str.trim().parse::<usize>().unwrap_or(16).clamp(1, 64);
        let bytes = mib * 1024 * 1024;
        let mut buf = vec![0u8; bytes];
        for off in (0..bytes).step_by(4096) {
            unsafe {
                std::ptr::write_volatile(buf.as_mut_ptr().add(off), 0x5A);
            }
        }
        std::hint::black_box(&buf);
        drop(buf);
        return Some(format!("mem-touch-ok:mib={mib}"));
    }

    if let Some(mib_str) = prompt.strip_prefix("workload:oom-exhaust:") {
        if mode != "destructive-oom" {
            return Some("oom-refused:mode-not-destructive-oom".to_string());
        }
        let Ok(cg) = fs::read_to_string("/proc/self/cgroup") else {
            return Some("oom-refused:unreadable-proc-cgroup".to_string());
        };
        let v2_line = cg
            .lines()
            .find(|l| l.starts_with("0::"))
            .unwrap_or("")
            .trim();
        if v2_line == "0::/" || !v2_line.contains("aurora-worker-") {
            return Some(format!("oom-refused:unexpected-cgroup:{v2_line}"));
        }

        let target_mib = mib_str
            .trim()
            .parse::<usize>()
            .unwrap_or(640)
            .clamp(1, 2048);
        // Companion thread proves OOMPolicy=kill / memory.oom.group=1 terminates all tasks together.
        let _companion = thread::spawn(|| loop {
            thread::sleep(Duration::from_secs(60));
        });
        let mut chunks: Vec<Vec<u8>> = Vec::with_capacity(target_mib);
        for _ in 0..target_mib {
            let mut chunk = vec![0u8; 1024 * 1024];
            for off in (0..chunk.len()).step_by(4096) {
                unsafe {
                    std::ptr::write_volatile(chunk.as_mut_ptr().add(off), 0xA5);
                }
            }
            chunks.push(chunk);
        }
        std::hint::black_box(&chunks);
        return Some(format!("oom-exhaust-finished:mib={target_mib}"));
    }

    None
}
