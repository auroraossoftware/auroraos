//! Version-aware Landlock LSM probing, ruleset assembly, and enforcement.
//!
//! ABI support:
//! - ABI < 4 or unavailable: fail closed (`LauncherError::SecurityLock`).
//! - ABI v4 (baseline): 15 filesystem rights + 2 TCP network rights (16-byte `ruleset_attr`).
//! - ABI v5: adds `LANDLOCK_ACCESS_FS_IOCTL_DEV` (16-byte `ruleset_attr`).
//! - ABI v6: adds `scoped` (`LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL`,
//!   24-byte `ruleset_attr`).
//! - ABI v7: optional logging flags intentionally unused; retains ABI 6 ruleset layout.
//! - ABI v8: passes `LANDLOCK_RESTRICT_SELF_TSYNC` (`1 << 3`) to `landlock_restrict_self`.
//! - ABI v11: `LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS` intentionally unused (Phase 1 already sets
//!   and verifies `PR_SET_NO_NEW_PRIVS(1)` prior to Landlock enforcement).
//! - ABI 9, 10, 12: outside current M10c Phase 2 scope (not claimed as enforced).

use crate::seccomp::assert_single_threaded;
use crate::LauncherError;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::mem;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};

/// Minimum supported Landlock ABI version.
pub const MIN_LANDLOCK_ABI: u32 = 4;

/// `landlock_create_ruleset` flag to probe ABI version.
pub const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;

/// `landlock_add_rule` rule type for path hierarchies.
pub const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

// Filesystem access rights (ABI v1–v4: bits 0..=14; ABI v5: bit 15)
pub const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
pub const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
pub const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
pub const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
pub const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
pub const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
pub const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
pub const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
pub const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
pub const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
pub const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
pub const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
pub const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
pub const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
pub const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;
pub const LANDLOCK_ACCESS_FS_IOCTL_DEV: u64 = 1 << 15;

pub const HANDLED_ACCESS_FS_V4: u64 = LANDLOCK_ACCESS_FS_EXECUTE
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_READ_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_CHAR
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_BLOCK
    | LANDLOCK_ACCESS_FS_MAKE_SYM
    | LANDLOCK_ACCESS_FS_REFER
    | LANDLOCK_ACCESS_FS_TRUNCATE;

pub const HANDLED_ACCESS_FS_V5: u64 = HANDLED_ACCESS_FS_V4 | LANDLOCK_ACCESS_FS_IOCTL_DEV;

// Network access rights (ABI v4+)
pub const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
pub const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;
pub const HANDLED_ACCESS_NET_V4: u64 =
    LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP;

// IPC scoping flags (ABI v6+)
pub const LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
pub const LANDLOCK_SCOPE_SIGNAL: u64 = 1 << 1;
pub const HANDLED_SCOPED_V6: u64 = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL;

// `landlock_restrict_self` flags (ABI v8+)
pub const LANDLOCK_RESTRICT_SELF_TSYNC: u32 = 1 << 3;

/// Ruleset attributes for ABI v4 and v5 (16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LandlockRulesetAttrV4 {
    pub handled_access_fs: u64,
    pub handled_access_net: u64,
}

/// Ruleset attributes for ABI v6+ (24 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LandlockRulesetAttrV6 {
    pub handled_access_fs: u64,
    pub handled_access_net: u64,
    pub scoped: u64,
}

/// Path-beneath rule payload (must be packed per Linux UAPI `landlock_path_beneath_attr`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub struct LandlockPathBeneathAttr {
    pub allowed_access: u64,
    pub parent_fd: i32,
}

const _: () = {
    assert!(mem::size_of::<LandlockRulesetAttrV4>() == 16);
    assert!(mem::size_of::<LandlockRulesetAttrV6>() == 24);
    assert!(mem::size_of::<LandlockPathBeneathAttr>() == 12);
};

/// Computed version-aware Landlock policy parameters for a given ABI version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LandlockRulesetSpec {
    pub abi: u32,
    pub attr_size: usize,
    pub handled_access_fs: u64,
    pub handled_access_net: u64,
    pub scoped: u64,
    pub restrict_flags: u32,
}

impl LandlockRulesetSpec {
    /// Builds the exact ruleset parameters for probed Landlock `abi`.
    /// Fails closed if `abi < MIN_LANDLOCK_ABI`.
    pub fn for_abi(abi: u32) -> Result<Self, LauncherError> {
        if abi < MIN_LANDLOCK_ABI {
            return Err(LauncherError::SecurityLock(format!(
                "Landlock ABI v{abi} is below minimum required baseline v{MIN_LANDLOCK_ABI}"
            )));
        }

        let handled_access_fs = if abi >= 5 {
            HANDLED_ACCESS_FS_V5
        } else {
            HANDLED_ACCESS_FS_V4
        };
        let (attr_size, scoped) = if abi >= 6 {
            (mem::size_of::<LandlockRulesetAttrV6>(), HANDLED_SCOPED_V6)
        } else {
            (mem::size_of::<LandlockRulesetAttrV4>(), 0)
        };
        // ABI 7 logging flags and ABI 11 NO_NEW_PRIVS are intentionally unused.
        let restrict_flags = if abi >= 8 {
            LANDLOCK_RESTRICT_SELF_TSYNC
        } else {
            0
        };

        Ok(Self {
            abi,
            attr_size,
            handled_access_fs,
            handled_access_net: HANDLED_ACCESS_NET_V4,
            scoped,
            restrict_flags,
        })
    }

    /// Allowed rights for read-only directory hierarchies (`/usr`, `/lib`, `/lib64`, `/app`, `/proc`).
    pub const fn ro_dir_access(&self) -> u64 {
        LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR
    }

    /// Allowed rights for approved executable files (`/usr/bin/python3`, ELF `PT_INTERP`, test probe).
    pub const fn exec_file_access(&self) -> u64 {
        LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE
    }

    /// Allowed rights for `/tmp` scratch space (explicitly no EXECUTE, REFER, or special objects).
    pub const fn tmp_dir_access(&self) -> u64 {
        LANDLOCK_ACCESS_FS_READ_FILE
            | LANDLOCK_ACCESS_FS_WRITE_FILE
            | LANDLOCK_ACCESS_FS_READ_DIR
            | LANDLOCK_ACCESS_FS_MAKE_REG
            | LANDLOCK_ACCESS_FS_MAKE_DIR
            | LANDLOCK_ACCESS_FS_REMOVE_FILE
            | LANDLOCK_ACCESS_FS_REMOVE_DIR
            | LANDLOCK_ACCESS_FS_TRUNCATE
    }

    /// Allowed rights for `/dev/null` (includes `IOCTL_DEV` on ABI v5+).
    pub const fn dev_null_access(&self) -> u64 {
        let base = LANDLOCK_ACCESS_FS_READ_FILE
            | LANDLOCK_ACCESS_FS_WRITE_FILE
            | LANDLOCK_ACCESS_FS_TRUNCATE;
        if self.abi >= 5 {
            base | LANDLOCK_ACCESS_FS_IOCTL_DEV
        } else {
            base
        }
    }

    /// Allowed rights for `/dev/zero`, `/dev/urandom`, `/dev/random` (no `WRITE_FILE`).
    pub const fn dev_ro_access(&self) -> u64 {
        if self.abi >= 5 {
            LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_IOCTL_DEV
        } else {
            LANDLOCK_ACCESS_FS_READ_FILE
        }
    }
}

/// Probes the running Linux kernel for the supported Landlock ABI version.
pub fn probe_landlock_abi() -> Result<u32, LauncherError> {
    let ret = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if ret < 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(LauncherError::SecurityLock(format!(
            "Landlock unsupported or disabled (landlock_create_ruleset version probe failed: errno {errno})"
        )));
    }
    u32::try_from(ret).map_err(|_| {
        LauncherError::SecurityLock(format!("Invalid Landlock ABI probe return: {ret}"))
    })
}

/// Extracts the exact ELF64 `PT_INTERP` dynamic linker path from `binary_path`.
pub fn parse_elf64_pt_interp(binary_path: &Path) -> Result<PathBuf, LauncherError> {
    let mut file = File::open(binary_path).map_err(|e| {
        LauncherError::SecurityLock(format!(
            "Failed to open ELF binary {} for PT_INTERP inspection: {e}",
            binary_path.display()
        ))
    })?;

    let mut ehdr = [0u8; 64];
    file.read_exact(&mut ehdr).map_err(|e| {
        LauncherError::SecurityLock(format!(
            "Failed to read ELF64 header from {}: {e}",
            binary_path.display()
        ))
    })?;

    if &ehdr[0..4] != b"\x7fELF" || ehdr[4] != 2 || ehdr[5] != 1 {
        return Err(LauncherError::SecurityLock(format!(
            "Binary {} is not a little-endian ELF64 executable",
            binary_path.display()
        )));
    }

    let e_phoff = u64::from_le_bytes(ehdr[32..40].try_into().unwrap());
    let e_phentsize = u16::from_le_bytes(ehdr[54..56].try_into().unwrap());
    let e_phnum = u16::from_le_bytes(ehdr[56..58].try_into().unwrap());

    if e_phentsize != 56 || e_phnum == 0 || e_phnum > 512 {
        return Err(LauncherError::SecurityLock(format!(
            "Unexpected ELF64 program header geometry in {} (phentsize={e_phentsize}, phnum={e_phnum})",
            binary_path.display()
        )));
    }

    file.seek(SeekFrom::Start(e_phoff)).map_err(|e| {
        LauncherError::SecurityLock(format!(
            "Failed to seek program headers in {}: {e}",
            binary_path.display()
        ))
    })?;

    for _ in 0..e_phnum {
        let mut phdr = [0u8; 56];
        file.read_exact(&mut phdr).map_err(|e| {
            LauncherError::SecurityLock(format!(
                "Failed to read ELF64 program header in {}: {e}",
                binary_path.display()
            ))
        })?;
        let p_type = u32::from_le_bytes(phdr[0..4].try_into().unwrap());
        if p_type == 3 {
            // PT_INTERP
            let p_offset = u64::from_le_bytes(phdr[8..16].try_into().unwrap());
            let p_filesz = u64::from_le_bytes(phdr[32..40].try_into().unwrap());
            if p_filesz == 0 || p_filesz > 4096 {
                return Err(LauncherError::SecurityLock(format!(
                    "Invalid PT_INTERP size {p_filesz} in {}",
                    binary_path.display()
                )));
            }
            let mut interp_bytes = vec![0u8; p_filesz as usize];
            file.seek(SeekFrom::Start(p_offset)).map_err(|e| {
                LauncherError::SecurityLock(format!(
                    "Failed to seek PT_INTERP in {}: {e}",
                    binary_path.display()
                ))
            })?;
            file.read_exact(&mut interp_bytes).map_err(|e| {
                LauncherError::SecurityLock(format!(
                    "Failed to read PT_INTERP in {}: {e}",
                    binary_path.display()
                ))
            })?;
            while interp_bytes.last() == Some(&0) {
                interp_bytes.pop();
            }
            let interp_str = std::str::from_utf8(&interp_bytes).map_err(|_| {
                LauncherError::SecurityLock(format!(
                    "Non-UTF-8 PT_INTERP in {}",
                    binary_path.display()
                ))
            })?;
            let interp_path = PathBuf::from(interp_str);
            if !interp_path.is_absolute() {
                return Err(LauncherError::SecurityLock(format!(
                    "Non-absolute PT_INTERP '{interp_str}' in {}",
                    binary_path.display()
                )));
            }
            return Ok(interp_path);
        }
    }

    Err(LauncherError::SecurityLock(format!(
        "Missing PT_INTERP program header in {}",
        binary_path.display()
    )))
}

/// Safely resolves symlinks for `path` and verifies the canonical target remains within `/`
/// and is either a regular file (`expect_file == true`) or directory (`expect_file == false`).
fn resolve_sandbox_path(path: &Path, expect_file: bool) -> Result<PathBuf, LauncherError> {
    let resolved = fs::canonicalize(path).map_err(|e| {
        LauncherError::SecurityLock(format!(
            "Failed to canonicalize required Landlock path {}: {e}",
            path.display()
        ))
    })?;
    if !resolved.is_absolute() {
        return Err(LauncherError::SecurityLock(format!(
            "Resolved Landlock path {} is not absolute",
            resolved.display()
        )));
    }
    let meta = fs::metadata(&resolved).map_err(|e| {
        LauncherError::SecurityLock(format!(
            "Failed to stat resolved Landlock path {}: {e}",
            resolved.display()
        ))
    })?;
    if expect_file && !meta.is_file() {
        return Err(LauncherError::SecurityLock(format!(
            "Expected regular executable file at {} (resolved to {})",
            path.display(),
            resolved.display()
        )));
    }
    if !expect_file && !meta.is_dir() {
        return Err(LauncherError::SecurityLock(format!(
            "Expected directory at {} (resolved to {})",
            path.display(),
            resolved.display()
        )));
    }
    Ok(resolved)
}

fn open_path_fd(path: &Path) -> Result<OwnedFd, LauncherError> {
    let s = path.to_str().ok_or_else(|| {
        LauncherError::SecurityLock(format!("Non-UTF-8 path: {}", path.display()))
    })?;
    let c_path = CString::new(s).map_err(|_| {
        LauncherError::SecurityLock(format!("Path contains interior NUL: {}", path.display()))
    })?;
    let raw = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if raw < 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(LauncherError::SecurityLock(format!(
            "open({}, O_PATH | O_CLOEXEC) failed: errno {errno}",
            path.display()
        )));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

fn create_ruleset_fd(spec: &LandlockRulesetSpec) -> Result<OwnedFd, LauncherError> {
    let raw = if spec.abi >= 6 {
        let attr = LandlockRulesetAttrV6 {
            handled_access_fs: spec.handled_access_fs,
            handled_access_net: spec.handled_access_net,
            scoped: spec.scoped,
        };
        unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &attr as *const LandlockRulesetAttrV6,
                spec.attr_size,
                0u32,
            )
        }
    } else {
        let attr = LandlockRulesetAttrV4 {
            handled_access_fs: spec.handled_access_fs,
            handled_access_net: spec.handled_access_net,
        };
        unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &attr as *const LandlockRulesetAttrV4,
                spec.attr_size,
                0u32,
            )
        }
    };

    if raw < 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(LauncherError::SecurityLock(format!(
            "landlock_create_ruleset(abi={}) failed: errno {errno}",
            spec.abi
        )));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw as libc::c_int) })
}

fn add_path_rule(
    ruleset_fd: &OwnedFd,
    path: &Path,
    allowed_access: u64,
    handled_fs: u64,
) -> Result<(), LauncherError> {
    let masked = allowed_access & handled_fs;
    if masked == 0 {
        return Err(LauncherError::SecurityLock(format!(
            "Empty Landlock allowed_access mask for {}",
            path.display()
        )));
    }
    let parent_fd = open_path_fd(path)?;
    let rule = LandlockPathBeneathAttr {
        allowed_access: masked,
        parent_fd: parent_fd.as_raw_fd(),
    };
    let ret = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset_fd.as_raw_fd(),
            LANDLOCK_RULE_PATH_BENEATH,
            &rule as *const LandlockPathBeneathAttr,
            0u32,
        )
    };
    drop(parent_fd);
    if ret != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(LauncherError::SecurityLock(format!(
            "landlock_add_rule({}) failed (allowed=0x{masked:x}): errno {errno}",
            path.display()
        )));
    }
    Ok(())
}

/// Applies the complete version-aware Landlock filesystem, device, scope, and TCP ruleset.
///
/// `allow_probe_target` must be `true` **only** when `config.probe_exe.is_some()` (already
/// CLI-restricted to `aurora-dummy-probe`). Normal production launches pass `false`.
pub fn apply_landlock(allow_probe_target: bool) -> Result<LandlockRulesetSpec, LauncherError> {
    assert_single_threaded("Landlock ruleset enforcement")?;

    let nnp = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
    if nnp != 1 {
        return Err(LauncherError::SecurityLock(format!(
            "PR_GET_NO_NEW_PRIVS must be 1 before Landlock enforcement, got {nnp}"
        )));
    }

    let abi = probe_landlock_abi()?;
    let spec = LandlockRulesetSpec::for_abi(abi)?;
    let ruleset_fd = create_ruleset_fd(&spec)?;

    // 1. Read-only runtime directories (no EXECUTE, no WRITE_FILE)
    let ro_dir = spec.ro_dir_access();
    for dir in ["/usr", "/lib", "/lib64", "/app", "/proc"] {
        let p = resolve_sandbox_path(Path::new(dir), false)?;
        add_path_rule(&ruleset_fd, &p, ro_dir, spec.handled_access_fs)?;
    }

    // 2. Scoped binary execution: exact /usr/bin/python3 + its exact ELF PT_INTERP dynamic linker
    let exec_access = spec.exec_file_access();
    let python_exe = resolve_sandbox_path(Path::new("/usr/bin/python3"), true)?;
    add_path_rule(
        &ruleset_fd,
        &python_exe,
        exec_access,
        spec.handled_access_fs,
    )?;

    let python_interp_raw = parse_elf64_pt_interp(&python_exe)?;
    let python_interp = resolve_sandbox_path(&python_interp_raw, true)?;
    add_path_rule(
        &ruleset_fd,
        &python_interp,
        exec_access,
        spec.handled_access_fs,
    )?;

    // 3. Conditional controlled test-probe executable (strictly gated on aurora-dummy-probe)
    if allow_probe_target {
        let probe_path = resolve_sandbox_path(Path::new("/probe_bin/probe_target"), true)?;
        add_path_rule(
            &ruleset_fd,
            &probe_path,
            exec_access,
            spec.handled_access_fs,
        )?;

        let probe_interp_raw = parse_elf64_pt_interp(&probe_path)?;
        let probe_interp = resolve_sandbox_path(&probe_interp_raw, true)?;
        if probe_interp != python_interp {
            add_path_rule(
                &ruleset_fd,
                &probe_interp,
                exec_access,
                spec.handled_access_fs,
            )?;
        }
    }

    // 4. Writable scratch space at /tmp (no EXECUTE, no REFER, no special-object creation)
    let tmp_dir = resolve_sandbox_path(Path::new("/tmp"), false)?;
    add_path_rule(
        &ruleset_fd,
        &tmp_dir,
        spec.tmp_dir_access(),
        spec.handled_access_fs,
    )?;

    // 5. Device nodes: /dev/null (RW + TRUNCATE), /dev/zero & /dev/urandom & /dev/random (RO only)
    add_path_rule(
        &ruleset_fd,
        Path::new("/dev/null"),
        spec.dev_null_access(),
        spec.handled_access_fs,
    )?;
    for ro_dev in ["/dev/zero", "/dev/urandom", "/dev/random"] {
        add_path_rule(
            &ruleset_fd,
            Path::new(ro_dev),
            spec.dev_ro_access(),
            spec.handled_access_fs,
        )?;
    }

    // 6. Enforce ruleset (handled_access_net has no port rules -> all TCP bind/connect denied)
    let ret = unsafe {
        libc::syscall(
            libc::SYS_landlock_restrict_self,
            ruleset_fd.as_raw_fd(),
            spec.restrict_flags,
        )
    };
    let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    drop(ruleset_fd);

    if ret != 0 {
        return Err(LauncherError::SecurityLock(format!(
            "landlock_restrict_self(abi={}, flags=0x{:x}) failed: errno {errno}",
            spec.abi, spec.restrict_flags
        )));
    }

    Ok(spec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_abi_below_v4_rejected_fail_closed() {
        for abi in 0..MIN_LANDLOCK_ABI {
            let err = LandlockRulesetSpec::for_abi(abi).unwrap_err();
            assert!(
                err.to_string().contains("below minimum required baseline"),
                "Unexpected error for ABI {abi}: {err}"
            );
        }
    }

    #[test]
    fn test_abi_v4_v5_v6_v7_v8_v11_specs_and_struct_sizes() {
        // ABI v4: 16-byte struct, 15 FS bits, no IOCTL_DEV, no scoped, flags=0
        let v4 = LandlockRulesetSpec::for_abi(4).unwrap();
        assert_eq!(v4.attr_size, 16);
        assert_eq!(v4.handled_access_fs, HANDLED_ACCESS_FS_V4);
        assert_eq!(v4.handled_access_fs & LANDLOCK_ACCESS_FS_IOCTL_DEV, 0);
        assert_eq!(v4.handled_access_net, HANDLED_ACCESS_NET_V4);
        assert_eq!(v4.scoped, 0);
        assert_eq!(v4.restrict_flags, 0);
        assert_eq!(v4.dev_null_access() & LANDLOCK_ACCESS_FS_IOCTL_DEV, 0);
        assert_eq!(v4.dev_ro_access(), LANDLOCK_ACCESS_FS_READ_FILE);

        // ABI v5: 16-byte struct, 16 FS bits including IOCTL_DEV, no scoped, flags=0
        let v5 = LandlockRulesetSpec::for_abi(5).unwrap();
        assert_eq!(v5.attr_size, 16);
        assert_eq!(v5.handled_access_fs, HANDLED_ACCESS_FS_V5);
        assert_ne!(v5.handled_access_fs & LANDLOCK_ACCESS_FS_IOCTL_DEV, 0);
        assert_eq!(v5.scoped, 0);
        assert_eq!(v5.restrict_flags, 0);
        assert_ne!(v5.dev_null_access() & LANDLOCK_ACCESS_FS_IOCTL_DEV, 0);
        assert_eq!(
            v5.dev_ro_access(),
            LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_IOCTL_DEV
        );
        assert_eq!(v5.dev_ro_access() & LANDLOCK_ACCESS_FS_WRITE_FILE, 0);

        // ABI v6: 24-byte struct, scoped flags active, flags=0
        let v6 = LandlockRulesetSpec::for_abi(6).unwrap();
        assert_eq!(v6.attr_size, 24);
        assert_eq!(v6.handled_access_fs, HANDLED_ACCESS_FS_V5);
        assert_eq!(v6.scoped, HANDLED_SCOPED_V6);
        assert_eq!(v6.restrict_flags, 0);

        // ABI v7: logging flags intentionally unused -> identical to ABI v6
        let v7 = LandlockRulesetSpec::for_abi(7).unwrap();
        assert_eq!(v7.attr_size, 24);
        assert_eq!(v7.scoped, HANDLED_SCOPED_V6);
        assert_eq!(v7.restrict_flags, 0);

        // ABI v8: LANDLOCK_RESTRICT_SELF_TSYNC enabled
        let v8 = LandlockRulesetSpec::for_abi(8).unwrap();
        assert_eq!(v8.attr_size, 24);
        assert_eq!(v8.scoped, HANDLED_SCOPED_V6);
        assert_eq!(v8.restrict_flags, LANDLOCK_RESTRICT_SELF_TSYNC);

        // ABI v11: LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS intentionally unused
        let v11 = LandlockRulesetSpec::for_abi(11).unwrap();
        assert_eq!(v11.restrict_flags, LANDLOCK_RESTRICT_SELF_TSYNC);
    }

    #[test]
    fn test_parse_elf64_pt_interp_on_python3() {
        let python = Path::new("/usr/bin/python3");
        if python.exists() {
            let interp = parse_elf64_pt_interp(python).unwrap();
            assert!(interp.is_absolute());
            let interp_str = interp.to_string_lossy();
            assert!(
                interp_str.contains("ld-linux"),
                "Unexpected PT_INTERP for /usr/bin/python3: {interp_str}"
            );
            let resolved = resolve_sandbox_path(&interp, true).unwrap();
            assert!(resolved.is_file());
        }
    }
}
