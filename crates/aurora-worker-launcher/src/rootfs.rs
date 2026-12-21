//! Minimal root filesystem construction, read-only bind mounts, procfs subset=pid, and atomic pivot_root.

use crate::sha256::{to_hex, Sha256};
use crate::LauncherError;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs;
use std::mem;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Component, Path, PathBuf};

#[repr(C)]
struct MountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

const SYS_MOUNT_SETATTR: libc::c_long = 442;
const MOUNT_ATTR_RDONLY: u64 = 0x0000_0001;
const MOUNT_ATTR_NOSUID: u64 = 0x0000_0002;
const MOUNT_ATTR_NODEV: u64 = 0x0000_0004;
const AT_RECURSIVE: libc::c_int = 0x8000;

const MS_NOSYMFOLLOW_FLAG: libc::c_ulong = 256;
const MS_NOATIME_FLAG: libc::c_ulong = 1024;
const MS_NODIRATIME_FLAG: libc::c_ulong = 2048;
const MS_RELATIME_FLAG: libc::c_ulong = 1 << 21;
const MS_STRICTATIME_FLAG: libc::c_ulong = 1 << 24;

const ST_NOEXEC_FLAG: libc::c_ulong = 8;
const ST_NOSYMFOLLOW_FLAG: libc::c_ulong = 8192;

/// Canonical production application bundle directory (strictly root-owned).
pub const CANONICAL_PRODUCTION_APP_DIR: &str = "/usr/lib/aurora-ai";

/// Exact set of runtime artifacts required inside `<app_dir>/worker`.
pub const REQUIRED_WORKER_BUNDLE_FILES: [&str; 5] = [
    "__init__.py",
    "bootstrap.py",
    "aurora_seal.so",
    "main.py",
    "protocol.py",
];

/// Returns `true` when `app_dir` identifies the canonical production installation (`/usr/lib/aurora-ai`).
pub fn is_canonical_production_app_dir(app_dir: &Path) -> bool {
    app_dir == Path::new(CANONICAL_PRODUCTION_APP_DIR)
}

const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EV_CURRENT_BYTE: u8 = 1;
const EV_CURRENT_U32: u32 = 1;
const ET_DYN: u16 = 3;
const EM_X86_64: u16 = 62;
const ELF64_EHDR_SIZE: usize = 64;
const ELF64_PHDR_SIZE: u16 = 56;
const ELF64_SHDR_SIZE: u16 = 64;

/// Scratch `/tmp` tmpfs bounds enforced by `F-05`.
pub const MIN_TMPFS_SCRATCH_BYTES: u64 = 1024 * 1024; // 1 MiB
pub const MAX_TMPFS_SCRATCH_BYTES: u64 = 128 * 1024 * 1024; // 128 MiB
pub const DEFAULT_TMPFS_SCRATCH_BYTES: u64 = MAX_TMPFS_SCRATCH_BYTES; // 128 MiB

/// Maximum permitted size for a single pinned worker bundle artifact copied into private tmpfs.
const MAX_BUNDLE_FILE_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB

/// Validates a requested `/tmp` scratch tmpfs limit (1 MiB..=128 MiB, page-aligned).
pub fn validate_tmpfs_scratch_bytes(bytes: u64) -> Result<u64, LauncherError> {
    if !(MIN_TMPFS_SCRATCH_BYTES..=MAX_TMPFS_SCRATCH_BYTES).contains(&bytes) {
        return Err(LauncherError::InvalidArgs(format!(
            "tmpfs_scratch_bytes ({bytes}) must be in range {MIN_TMPFS_SCRATCH_BYTES}..={MAX_TMPFS_SCRATCH_BYTES}"
        )));
    }
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page_size <= 0 {
        return Err(LauncherError::RootfsAssembly(
            "Unable to query host page size via sysconf(_SC_PAGESIZE)".to_string(),
        ));
    }
    if !bytes.is_multiple_of(page_size as u64) {
        return Err(LauncherError::InvalidArgs(format!(
            "tmpfs_scratch_bytes ({bytes}) must be page-aligned (page size {page_size})"
        )));
    }
    Ok(bytes)
}

/// Kernel inode/size/mtime/ctime fingerprint captured from a pinned file descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileIdentity {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub ctime_sec: i64,
    pub ctime_nsec: i64,
}

/// Validated, FD-pinned production worker bundle (`<app_dir>/worker` + required files).
#[derive(Debug)]
pub struct PinnedWorkerBundle {
    pub worker_dir_fd: OwnedFd,
    pub file_fds: [OwnedFd; 5],
    pub worker_id: FileIdentity,
    pub file_ids: [FileIdentity; 5],
    pub file_sha256: [[u8; 32]; 5],
}

/// Explicit root filesystem target mode for `construct_and_pivot_rootfs_for_mode`.
pub enum RootfsTarget<'a> {
    Production {
        app_dir: &'a Path,
        pinned_bundle: Box<PinnedWorkerBundle>,
    },
    LauncherProbe {
        app_dir: Option<&'a Path>,
        probe_exe: &'a Path,
        force_mount_fallback: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtimeMode {
    Relatime,
    Noatime,
    Strict,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuperblockOptions {
    pub raw: String,
    pub synchronous: bool,
    pub dirsync: bool,
    pub mandlock: bool,
    pub lazytime: bool,
}

impl SuperblockOptions {
    /// Parses superblock options from `/proc/self/mountinfo` after the ` - ` separator
    /// (tracking `sync`, `dirsync`, `mand`, `lazytime` separately from Field 6 per-mount flags).
    pub fn parse(raw: &str) -> Self {
        let mut synchronous = false;
        let mut dirsync = false;
        let mut mandlock = false;
        let mut lazytime = false;
        for token in raw.split(',') {
            match token {
                "sync" => synchronous = true,
                "dirsync" => dirsync = true,
                "mand" => mandlock = true,
                "lazytime" => lazytime = true,
                _ => {}
            }
        }
        Self {
            raw: raw.to_string(),
            synchronous,
            dirsync,
            mandlock,
            lazytime,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MountOptions {
    pub read_only: bool,
    pub nosuid: bool,
    pub nodev: bool,
    pub noexec: bool,
    pub nodiratime: bool,
    pub nosymfollow: bool,
    pub atime: AtimeMode,
}

impl MountOptions {
    /// Parses per-mount options from `/proc/self/mountinfo` Field 6.
    /// Rejects superblock-only or unknown/unpreservable options (such as `idmapped`).
    pub fn parse(raw: &str, mount_point: &Path) -> Result<Self, LauncherError> {
        let mut opts = Self {
            read_only: false,
            nosuid: false,
            nodev: false,
            noexec: false,
            nodiratime: false,
            nosymfollow: false,
            atime: AtimeMode::Strict,
        };
        let mut seen_rw_or_ro = false;
        let mut seen_atime: Option<AtimeMode> = None;

        for token in raw.split(',') {
            if token.is_empty() {
                return Err(LauncherError::RootfsAssembly(format!(
                    "Empty mount option token on {}",
                    mount_point.display()
                )));
            }
            match token {
                "ro" => {
                    opts.read_only = true;
                    seen_rw_or_ro = true;
                }
                "rw" => {
                    opts.read_only = false;
                    seen_rw_or_ro = true;
                }
                "nosuid" => opts.nosuid = true,
                "nodev" => opts.nodev = true,
                "noexec" => opts.noexec = true,
                "nodiratime" => opts.nodiratime = true,
                "nosymfollow" => opts.nosymfollow = true,
                "relatime" => {
                    if let Some(prev) = seen_atime {
                        if prev != AtimeMode::Relatime {
                            return Err(LauncherError::RootfsAssembly(format!(
                                "Conflicting atime options on {}",
                                mount_point.display()
                            )));
                        }
                    }
                    seen_atime = Some(AtimeMode::Relatime);
                    opts.atime = AtimeMode::Relatime;
                }
                "noatime" => {
                    if let Some(prev) = seen_atime {
                        if prev != AtimeMode::Noatime {
                            return Err(LauncherError::RootfsAssembly(format!(
                                "Conflicting atime options on {}",
                                mount_point.display()
                            )));
                        }
                    }
                    seen_atime = Some(AtimeMode::Noatime);
                    opts.atime = AtimeMode::Noatime;
                }
                "strictatime" => {
                    if let Some(prev) = seen_atime {
                        if prev != AtimeMode::Strict {
                            return Err(LauncherError::RootfsAssembly(format!(
                                "Conflicting atime options on {}",
                                mount_point.display()
                            )));
                        }
                    }
                    seen_atime = Some(AtimeMode::Strict);
                    opts.atime = AtimeMode::Strict;
                }
                other => {
                    return Err(LauncherError::RootfsAssembly(format!(
                        "Unknown or unpreservable mount option '{other}' on {}",
                        mount_point.display()
                    )));
                }
            }
        }

        if !seen_rw_or_ro {
            return Err(LauncherError::RootfsAssembly(format!(
                "Mountinfo options missing ro/rw on {}: '{raw}'",
                mount_point.display()
            )));
        }

        Ok(opts)
    }

    /// Builds `MS_BIND | MS_REMOUNT` flags enforcing read-only and `nosuid` (and `MS_NODEV`
    /// when `enforce_nodev` is true) while preserving all existing non-conflicting per-mount
    /// attributes. Never includes superblock flags or `MS_REC`.
    pub fn to_remount_flags(&self, enforce_nodev: bool) -> libc::c_ulong {
        let mut flags = libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID;
        if enforce_nodev {
            flags |= libc::MS_NODEV;
        }
        if self.noexec {
            flags |= libc::MS_NOEXEC;
        }
        if self.nodiratime {
            flags |= MS_NODIRATIME_FLAG;
        }
        if self.nosymfollow {
            flags |= MS_NOSYMFOLLOW_FLAG;
        }
        flags |= match self.atime {
            AtimeMode::Relatime => MS_RELATIME_FLAG,
            AtimeMode::Noatime => MS_NOATIME_FLAG,
            AtimeMode::Strict => MS_STRICTATIME_FLAG,
        };
        flags
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountInfoEntry {
    pub mount_id: u64,
    pub parent_id: u64,
    pub mount_point: PathBuf,
    pub options: MountOptions,
    pub super_options: SuperblockOptions,
    pub fs_type: String,
}

/// Decodes `/proc/self/mountinfo` octal path escapes (such as `\040`, `\011`, `\012`, `\134`).
pub fn decode_mountinfo_path(raw: &str) -> Result<PathBuf, LauncherError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 3 >= bytes.len() {
                return Err(LauncherError::RootfsAssembly(format!(
                    "Truncated octal escape in mountinfo path '{raw}'"
                )));
            }
            let d0 = bytes[i + 1];
            let d1 = bytes[i + 2];
            let d2 = bytes[i + 3];
            if !(b'0'..=b'7').contains(&d0)
                || !(b'0'..=b'7').contains(&d1)
                || !(b'0'..=b'7').contains(&d2)
            {
                return Err(LauncherError::RootfsAssembly(format!(
                    "Invalid octal escape in mountinfo path '{raw}'"
                )));
            }
            let decoded = (d0 - b'0') * 64 + (d1 - b'0') * 8 + (d2 - b'0');
            if decoded == 0 {
                return Err(LauncherError::RootfsAssembly(format!(
                    "Interior NUL byte decoded in mountinfo path '{raw}'"
                )));
            }
            out.push(decoded);
            i += 4;
        } else {
            if bytes[i] == 0 {
                return Err(LauncherError::RootfsAssembly(format!(
                    "Interior NUL byte in mountinfo path '{raw}'"
                )));
            }
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(PathBuf::from(OsString::from_vec(out)))
}

/// Parses complete `/proc/self/mountinfo` contents, failing closed on any malformed entry
/// or unrecognized per-mount option.
pub fn parse_mountinfo(content: &str) -> Result<Vec<MountInfoEntry>, LauncherError> {
    let mut entries = Vec::new();
    for line in content.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let (left, right) = line.split_once(" - ").ok_or_else(|| {
            LauncherError::RootfsAssembly(format!("Malformed mountinfo line: '{line}'"))
        })?;
        let pre: Vec<&str> = left.split(' ').collect();
        let post: Vec<&str> = right.split(' ').collect();
        if pre.len() < 6 || post.len() < 3 || post[0].is_empty() {
            return Err(LauncherError::RootfsAssembly(format!(
                "Incomplete mountinfo fields in line: '{line}'"
            )));
        }
        let mount_id = pre[0].parse::<u64>().map_err(|_| {
            LauncherError::RootfsAssembly(format!("Invalid mount_id '{}' in mountinfo", pre[0]))
        })?;
        let parent_id = pre[1].parse::<u64>().map_err(|_| {
            LauncherError::RootfsAssembly(format!("Invalid parent_id '{}' in mountinfo", pre[1]))
        })?;
        let mount_point = decode_mountinfo_path(pre[4])?;
        let options = MountOptions::parse(pre[5], &mount_point)?;
        let super_options = SuperblockOptions::parse(post[2]);
        entries.push(MountInfoEntry {
            mount_id,
            parent_id,
            mount_point,
            options,
            super_options,
            fs_type: post[0].to_string(),
        });
    }
    Ok(entries)
}

fn strip_trailing_slash(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        normalized.push(comp);
    }
    normalized
}

/// Enumerates all mounts within `target` (matching path component boundaries via `Path::starts_with`),
/// verifying `target` itself exists and detecting duplicate/stacked mountpoints.
pub fn enumerate_subtree_mounts(
    entries: &[MountInfoEntry],
    target: &Path,
    recursive: bool,
) -> Result<Vec<MountInfoEntry>, LauncherError> {
    let norm_target = strip_trailing_slash(target);
    let mut subtree = Vec::new();
    let mut seen_paths = BTreeSet::new();
    let mut seen_root = false;

    for entry in entries {
        let norm_mp = strip_trailing_slash(&entry.mount_point);
        let in_subtree = if norm_mp == norm_target {
            seen_root = true;
            true
        } else {
            recursive && norm_mp.starts_with(&norm_target)
        };

        if in_subtree {
            if !seen_paths.insert(norm_mp.clone()) {
                return Err(LauncherError::RootfsAssembly(format!(
                    "Ambiguous stacked or duplicate mountpoint detected at {}",
                    norm_mp.display()
                )));
            }
            let mut normalized = entry.clone();
            normalized.mount_point = norm_mp;
            subtree.push(normalized);
        }
    }

    if !seen_root || subtree.is_empty() {
        return Err(LauncherError::RootfsAssembly(format!(
            "Target mountpoint {} not found in /proc/self/mountinfo",
            norm_target.display()
        )));
    }

    Ok(subtree)
}

/// Abstraction over kernel mount syscalls and verification checks to allow deterministic unit
/// testing of error injection, mount-tree mutation, and fallback paths alongside real execution.
pub trait MountOps {
    fn read_mountinfo(&self) -> Result<String, LauncherError>;
    fn mount_setattr_ro(
        &self,
        target: &Path,
        recursive: bool,
        nodev: bool,
    ) -> Result<(), (i32, String)>;
    fn remount_bind_single(&self, target: &Path, flags: libc::c_ulong)
        -> Result<(), LauncherError>;
    fn verify_statvfs(
        &self,
        target: &Path,
        expect_nodev: bool,
        expect_noexec: bool,
        expect_nosymfollow: bool,
    ) -> Result<(), LauncherError>;
    fn verify_write_rejected(&self, target: &Path) -> Result<(), LauncherError>;
}

pub struct RealMountOps;

impl MountOps for RealMountOps {
    fn read_mountinfo(&self) -> Result<String, LauncherError> {
        fs::read_to_string("/proc/self/mountinfo").map_err(|e| {
            LauncherError::RootfsAssembly(format!("Failed to read /proc/self/mountinfo: {e}"))
        })
    }

    fn mount_setattr_ro(
        &self,
        target: &Path,
        recursive: bool,
        nodev: bool,
    ) -> Result<(), (i32, String)> {
        let target_c = path_to_cstring(target).map_err(|e| (libc::EINVAL, e.to_string()))?;
        let mut attr_set = MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID;
        if nodev {
            attr_set |= MOUNT_ATTR_NODEV;
        }
        let attr = MountAttr {
            attr_set,
            attr_clr: 0,
            propagation: 0,
            userns_fd: 0,
        };
        let flags = if recursive { AT_RECURSIVE } else { 0 };
        let ret = unsafe {
            libc::syscall(
                SYS_MOUNT_SETATTR,
                libc::AT_FDCWD,
                target_c.as_ptr(),
                flags as libc::c_uint,
                &attr as *const MountAttr,
                mem::size_of::<MountAttr>(),
            )
        };
        if ret == 0 {
            return Ok(());
        }
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        Err((
            errno,
            format!("mount_setattr({}) failed: errno {errno}", target.display()),
        ))
    }

    fn remount_bind_single(
        &self,
        target: &Path,
        flags: libc::c_ulong,
    ) -> Result<(), LauncherError> {
        let target_c = path_to_cstring(target)?;
        let ret = unsafe {
            libc::mount(
                std::ptr::null(),
                target_c.as_ptr(),
                std::ptr::null(),
                flags,
                std::ptr::null(),
            )
        };
        if ret != 0 {
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            return Err(LauncherError::RootfsAssembly(format!(
                "Read-only remount of {} failed (flags 0x{flags:x}): errno {errno}",
                target.display()
            )));
        }
        Ok(())
    }

    fn verify_statvfs(
        &self,
        target: &Path,
        expect_nodev: bool,
        expect_noexec: bool,
        expect_nosymfollow: bool,
    ) -> Result<(), LauncherError> {
        verify_mount_flags(
            target,
            true,
            true,
            expect_nodev,
            expect_noexec,
            expect_nosymfollow,
        )
    }

    fn verify_write_rejected(&self, target: &Path) -> Result<(), LauncherError> {
        if target.is_dir() {
            let probe_file = target.join(".probe_ro_check");
            let probe_c = path_to_cstring(&probe_file)?;
            let fd = unsafe {
                libc::open(
                    probe_c.as_ptr(),
                    libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC,
                    0o644,
                )
            };
            if fd >= 0 {
                unsafe {
                    libc::close(fd);
                    libc::unlink(probe_c.as_ptr());
                }
                return Err(LauncherError::RootfsAssembly(format!(
                    "Write succeeded on supposedly read-only directory mount at {}",
                    target.display()
                )));
            }
        } else {
            let target_c = path_to_cstring(target)?;
            let fd = unsafe { libc::open(target_c.as_ptr(), libc::O_WRONLY | libc::O_NONBLOCK) };
            if fd >= 0 {
                unsafe { libc::close(fd) };
                return Err(LauncherError::RootfsAssembly(format!(
                    "Write open succeeded on supposedly read-only mount at {}",
                    target.display()
                )));
            }
        }
        Ok(())
    }
}

fn path_to_cstring(path: &Path) -> Result<CString, LauncherError> {
    let s = path.to_str().ok_or_else(|| {
        LauncherError::RootfsAssembly(format!("Non-UTF-8 path: {}", path.display()))
    })?;
    CString::new(s).map_err(|_| {
        LauncherError::RootfsAssembly(format!("Path contains interior NUL: {}", path.display()))
    })
}

fn should_fallback_from_mount_setattr(errno: i32) -> bool {
    errno == libc::ENOSYS || errno == libc::EOPNOTSUPP
}

/// Applies read-only, `nosuid`, and optional `nodev` across `target` (and all descendant mounts
/// when `recursive` is true), either via `mount_setattr(AT_RECURSIVE)` or via per-mount
/// enumeration and individual remounting without `MS_REC`, then re-reads `/proc/self/mountinfo`
/// and verifies every mount in the subtree.
pub fn apply_ro_bind_subtree(
    ops: &dyn MountOps,
    target: &Path,
    recursive: bool,
    nodev: bool,
    write_check: bool,
    force_fallback: bool,
) -> Result<(), LauncherError> {
    let pre_raw = ops.read_mountinfo()?;
    let pre_entries = parse_mountinfo(&pre_raw)?;
    let pre_subtree = enumerate_subtree_mounts(&pre_entries, target, recursive)?;

    let mut run_fallback = force_fallback;
    if !force_fallback {
        if let Err((errno, msg)) = ops.mount_setattr_ro(target, recursive, nodev) {
            if should_fallback_from_mount_setattr(errno) {
                run_fallback = true;
            } else {
                return Err(LauncherError::RootfsAssembly(msg));
            }
        }
    }

    if run_fallback {
        for mount in &pre_subtree {
            let remount_flags = mount.options.to_remount_flags(nodev);
            ops.remount_bind_single(&mount.mount_point, remount_flags)?;
        }
    }

    let post_raw = ops.read_mountinfo()?;
    let post_entries = parse_mountinfo(&post_raw)?;
    let post_subtree = enumerate_subtree_mounts(&post_entries, target, recursive)?;

    if pre_subtree.len() != post_subtree.len() {
        return Err(LauncherError::RootfsAssembly(format!(
            "Mount-tree changed under {} during read-only enforcement (pre={}, post={})",
            target.display(),
            pre_subtree.len(),
            post_subtree.len()
        )));
    }

    let post_by_id: BTreeMap<u64, &MountInfoEntry> =
        post_subtree.iter().map(|m| (m.mount_id, m)).collect();

    for pre in &pre_subtree {
        let Some(post) = post_by_id.get(&pre.mount_id) else {
            return Err(LauncherError::RootfsAssembly(format!(
                "Mount ID {} ({}) missing from post-modification mountinfo",
                pre.mount_id,
                pre.mount_point.display()
            )));
        };

        if post.parent_id != pre.parent_id || post.mount_point != pre.mount_point {
            return Err(LauncherError::RootfsAssembly(format!(
                "Mount ID {} topology changed under {}: pre=({}, {}), post=({}, {})",
                pre.mount_id,
                target.display(),
                pre.parent_id,
                pre.mount_point.display(),
                post.parent_id,
                post.mount_point.display()
            )));
        }

        if !post.options.read_only
            || !post.options.nosuid
            || post.options.nodev != nodev
            || post.options.noexec != pre.options.noexec
            || post.options.nosymfollow != pre.options.nosymfollow
            || post.options.nodiratime != pre.options.nodiratime
            || post.options.atime != pre.options.atime
        {
            return Err(LauncherError::RootfsAssembly(format!(
                "Post-modification mount flags mismatch on {} (pre={:?}, post={:?}, expected_nodev={nodev})",
                post.mount_point.display(),
                pre.options,
                post.options
            )));
        }

        if post.super_options != pre.super_options {
            return Err(LauncherError::RootfsAssembly(format!(
                "Superblock options changed unexpectedly on {} (pre='{}', post='{}')",
                post.mount_point.display(),
                pre.super_options.raw,
                post.super_options.raw
            )));
        }

        ops.verify_statvfs(
            &post.mount_point,
            nodev,
            post.options.noexec,
            post.options.nosymfollow,
        )?;
        if write_check {
            ops.verify_write_rejected(&post.mount_point)?;
        }
    }

    Ok(())
}

/// Sets a mount (and subtree when `recursive`) read-only and verifies all resulting mounts.
fn set_mount_readonly(
    target: &Path,
    recursive: bool,
    nodev: bool,
    write_check: bool,
    force_fallback: bool,
) -> Result<(), LauncherError> {
    apply_ro_bind_subtree(
        &RealMountOps,
        target,
        recursive,
        nodev,
        write_check,
        force_fallback,
    )
}

/// Verifies mount flags via `statvfs` (`ST_RDONLY`, `ST_NOSUID`, `ST_NODEV`, `ST_NOEXEC`, `ST_NOSYMFOLLOW`).
fn verify_mount_flags(
    target: &Path,
    expect_ro: bool,
    expect_nosuid: bool,
    expect_nodev: bool,
    expect_noexec: bool,
    expect_nosymfollow: bool,
) -> Result<(), LauncherError> {
    let target_c = path_to_cstring(target)?;
    let mut st: libc::statvfs = unsafe { mem::zeroed() };
    let ret = unsafe { libc::statvfs(target_c.as_ptr(), &mut st) };
    if ret != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(LauncherError::Os("statvfs", errno));
    }

    if expect_ro && (st.f_flag & libc::ST_RDONLY as libc::c_ulong) == 0 {
        return Err(LauncherError::RootfsAssembly(format!(
            "Mount at {} missing ST_RDONLY (flags: 0x{:x})",
            target.display(),
            st.f_flag
        )));
    }
    if expect_nosuid && (st.f_flag & libc::ST_NOSUID as libc::c_ulong) == 0 {
        return Err(LauncherError::RootfsAssembly(format!(
            "Mount at {} missing ST_NOSUID (flags: 0x{:x})",
            target.display(),
            st.f_flag
        )));
    }
    if expect_nodev && (st.f_flag & libc::ST_NODEV as libc::c_ulong) == 0 {
        return Err(LauncherError::RootfsAssembly(format!(
            "Mount at {} missing ST_NODEV (flags: 0x{:x})",
            target.display(),
            st.f_flag
        )));
    }
    if !expect_nodev && (st.f_flag & libc::ST_NODEV as libc::c_ulong) != 0 {
        return Err(LauncherError::RootfsAssembly(format!(
            "Mount at {} unexpectedly has ST_NODEV set (flags: 0x{:x})",
            target.display(),
            st.f_flag
        )));
    }
    if expect_noexec && (st.f_flag & ST_NOEXEC_FLAG) == 0 {
        return Err(LauncherError::RootfsAssembly(format!(
            "Mount at {} missing ST_NOEXEC (flags: 0x{:x})",
            target.display(),
            st.f_flag
        )));
    }
    if expect_nosymfollow && (st.f_flag & ST_NOSYMFOLLOW_FLAG) == 0 {
        return Err(LauncherError::RootfsAssembly(format!(
            "Mount at {} missing ST_NOSYMFOLLOW (flags: 0x{:x})",
            target.display(),
            st.f_flag
        )));
    }

    Ok(())
}

/// Mounts a host directory read-only at `dst` and validates every mount in the resulting subtree.
fn mount_bind_readonly(src: &Path, dst: &Path, force_fallback: bool) -> Result<(), LauncherError> {
    let src_c = path_to_cstring(src)?;
    let dst_c = path_to_cstring(dst)?;

    // 1. Initial recursive bind mount
    let ret = unsafe {
        libc::mount(
            src_c.as_ptr(),
            dst_c.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND | libc::MS_REC,
            std::ptr::null(),
        )
    };
    if ret != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(LauncherError::RootfsAssembly(format!(
            "Initial bind mount of {} -> {} failed: errno {errno}",
            src.display(),
            dst.display()
        )));
    }

    // 2. Enforce and verify ro, nosuid, nodev across entire bound subtree
    set_mount_readonly(dst, true, true, true, force_fallback)
}

/// Creates a unique temporary directory under /tmp using mkdtemp.
pub fn create_unique_sandbox_root() -> Result<PathBuf, LauncherError> {
    let template = CString::new("/tmp/aurora_root_XXXXXX")
        .map_err(|e| LauncherError::RootfsAssembly(e.to_string()))?;
    let raw = template.into_raw();
    let ptr = unsafe { libc::mkdtemp(raw) };
    if ptr.is_null() {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        unsafe { drop(CString::from_raw(raw)) };
        return Err(LauncherError::Os("mkdtemp", errno));
    }
    let cstr = unsafe { CStr::from_ptr(ptr) };
    let path_str = cstr
        .to_str()
        .map_err(|e| LauncherError::RootfsAssembly(e.to_string()))?;
    let path = PathBuf::from(path_str);
    unsafe {
        drop(CString::from_raw(raw));
    }
    Ok(path)
}

/// Validates a supervisor-supplied `--sandbox-root` host directory.
///
/// Requires: absolute path, real directory (not a symlink via `symlink_metadata`),
/// owned by effective UID, no group/world write bits, and empty.
pub fn validate_sandbox_root(dir: &Path) -> Result<PathBuf, LauncherError> {
    if !dir.is_absolute() {
        return Err(LauncherError::RootfsAssembly(format!(
            "sandbox_root must be an absolute path: {}",
            dir.display()
        )));
    }
    let meta = fs::symlink_metadata(dir).map_err(|e| {
        LauncherError::RootfsAssembly(format!(
            "sandbox_root {} metadata inspection failed: {e}",
            dir.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(LauncherError::RootfsAssembly(format!(
            "sandbox_root {} must be a real non-symlink directory",
            dir.display()
        )));
    }
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid {
        return Err(LauncherError::RootfsAssembly(format!(
            "sandbox_root {} must be owned by UID {euid}, found {}",
            dir.display(),
            meta.uid()
        )));
    }
    let mode = meta.permissions().mode();
    if (mode & 0o022) != 0 {
        return Err(LauncherError::RootfsAssembly(format!(
            "sandbox_root {} must not have group/world write permissions (mode {:o})",
            dir.display(),
            mode & 0o777
        )));
    }
    let mut entries = fs::read_dir(dir).map_err(LauncherError::Io)?;
    if entries
        .next()
        .transpose()
        .map_err(LauncherError::Io)?
        .is_some()
    {
        return Err(LauncherError::RootfsAssembly(format!(
            "sandbox_root {} must be empty",
            dir.display()
        )));
    }
    Ok(dir.to_path_buf())
}

/// Relocates `fd` to descriptor `>= 20` with `FD_CLOEXEC` so bundle descriptors never collide
/// with reserved supervisor/pdeath descriptors (`0..=9`).
fn stage_fd_above_20(fd: OwnedFd) -> Result<OwnedFd, LauncherError> {
    let raw = fd.as_raw_fd();
    if raw >= 20 {
        return Ok(fd);
    }
    let dup = unsafe { libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 20) };
    if dup < 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(LauncherError::Os("fcntl(F_DUPFD_CLOEXEC, 20)", errno));
    }
    drop(fd);
    Ok(unsafe { OwnedFd::from_raw_fd(dup) })
}

fn fstat_raw(fd: RawFd, label: &str) -> Result<libc::stat, LauncherError> {
    let mut st: libc::stat = unsafe { mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(LauncherError::RootfsAssembly(format!(
            "fstat failed on {label}: errno {errno}"
        )));
    }
    Ok(st)
}

fn identity_from_stat(st: &libc::stat) -> FileIdentity {
    FileIdentity {
        dev: st.st_dev,
        ino: st.st_ino,
        size: st.st_size as u64,
        mtime_sec: st.st_mtime,
        mtime_nsec: st.st_mtime_nsec,
        ctime_sec: st.st_ctime,
        ctime_nsec: st.st_ctime_nsec,
    }
}

/// Computes SHA-256 of an open regular file via `pread` starting at offset 0, enforcing
/// exact length equality against `expected_size` and `<= MAX_BUNDLE_FILE_BYTES`.
fn compute_sha256_fd(
    fd: RawFd,
    expected_size: u64,
    label: &str,
) -> Result<[u8; 32], LauncherError> {
    if expected_size > MAX_BUNDLE_FILE_BYTES {
        return Err(LauncherError::RootfsAssembly(format!(
            "Bundle artifact {label} exceeds max permitted size ({expected_size} > {MAX_BUNDLE_FILE_BYTES})"
        )));
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    let mut offset: u64 = 0;
    loop {
        let remaining = expected_size.saturating_sub(offset);
        let to_read = if remaining == 0 {
            1 // Probe for unexpected growth beyond expected_size
        } else {
            remaining.min(buf.len() as u64) as usize
        };
        let n = unsafe {
            libc::pread(
                fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                to_read,
                offset as libc::off_t,
            )
        };
        if n < 0 {
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if errno == libc::EINTR {
                continue;
            }
            return Err(LauncherError::RootfsAssembly(format!(
                "pread failed hashing {label}: errno {errno}"
            )));
        }
        if n == 0 {
            break;
        }
        let got = n as u64;
        if remaining == 0 {
            return Err(LauncherError::RootfsAssembly(format!(
                "Bundle artifact {label} grew concurrently during SHA-256 verification"
            )));
        }
        hasher.update(&buf[..n as usize]);
        offset += got;
    }
    if offset != expected_size {
        return Err(LauncherError::RootfsAssembly(format!(
            "Bundle artifact {label} size changed during SHA-256 verification (read {offset}, expected {expected_size})"
        )));
    }
    Ok(hasher.finalize())
}

fn verify_no_noexec_on_fd(fd: RawFd, label: &str) -> Result<(), LauncherError> {
    let mut vfs: libc::statvfs = unsafe { mem::zeroed() };
    if unsafe { libc::fstatvfs(fd, &mut vfs) } != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(LauncherError::RootfsAssembly(format!(
            "fstatvfs failed on {label}: errno {errno}"
        )));
    }
    if (vfs.f_flag & ST_NOEXEC_FLAG) != 0 {
        return Err(LauncherError::RootfsAssembly(format!(
            "Bundle filesystem at {label} is mounted noexec (flags: 0x{:x}); cannot load aurora_seal.so",
            vfs.f_flag
        )));
    }
    Ok(())
}

fn open_dir_nofollow(
    parent_fd: Option<RawFd>,
    name: &CStr,
    label: &str,
) -> Result<OwnedFd, LauncherError> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let raw = match parent_fd {
        Some(pfd) => unsafe { libc::openat(pfd, name.as_ptr(), flags) },
        None => unsafe { libc::open(name.as_ptr(), flags) },
    };
    if raw < 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let mut is_symlink = errno == libc::ELOOP;
        if errno == libc::ENOTDIR {
            let mut lst: libc::stat = unsafe { mem::zeroed() };
            let rc = match parent_fd {
                Some(pfd) => unsafe {
                    libc::fstatat(pfd, name.as_ptr(), &mut lst, libc::AT_SYMLINK_NOFOLLOW)
                },
                None => unsafe { libc::lstat(name.as_ptr(), &mut lst) },
            };
            if rc == 0 && (lst.st_mode & libc::S_IFMT) == libc::S_IFLNK {
                is_symlink = true;
            }
        }
        let detail = if is_symlink {
            "symlink encountered (O_NOFOLLOW rejected)"
        } else if errno == libc::ENOTDIR {
            "expected directory, found non-directory"
        } else if errno == libc::ENOENT {
            "path does not exist"
        } else {
            "openat failed"
        };
        return Err(LauncherError::RootfsAssembly(format!(
            "Untrusted bundle path component {label}: {detail} (errno {errno})"
        )));
    }
    stage_fd_above_20(unsafe { OwnedFd::from_raw_fd(raw) })
}

fn reject_if_not_regular_file(st: &libc::stat, label: &str) -> Result<(), LauncherError> {
    let fmt = st.st_mode & libc::S_IFMT;
    if fmt == libc::S_IFREG {
        return Ok(());
    }
    let kind = match fmt {
        libc::S_IFIFO => "FIFO",
        libc::S_IFSOCK => "socket",
        libc::S_IFCHR => "character device",
        libc::S_IFBLK => "block device",
        libc::S_IFDIR => "directory",
        libc::S_IFLNK => "symlink",
        _ => "non-regular file",
    };
    Err(LauncherError::RootfsAssembly(format!(
        "Invalid bundle file {label}: expected regular file, found {kind}"
    )))
}

fn open_file_nofollow(
    parent_fd: RawFd,
    name: &CStr,
    label: &str,
) -> Result<OwnedFd, LauncherError> {
    // Step 1: Open without following symlinks using O_PATH so FIFOs/devices/sockets never block or trigger driver opens.
    let path_flags = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let raw_path_fd = unsafe { libc::openat(parent_fd, name.as_ptr(), path_flags) };
    if raw_path_fd < 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let detail = if errno == libc::ELOOP {
            "symlink encountered (O_NOFOLLOW rejected)"
        } else if errno == libc::ENOENT {
            "required bundle file missing"
        } else {
            "openat(O_PATH) failed"
        };
        return Err(LauncherError::RootfsAssembly(format!(
            "Invalid bundle file {label}: {detail} (errno {errno})"
        )));
    }
    let path_fd = stage_fd_above_20(unsafe { OwnedFd::from_raw_fd(raw_path_fd) })?;

    // Step 2 & 3: Inspect type via fstat and reject anything other than a regular file.
    let path_st = fstat_raw(path_fd.as_raw_fd(), label)?;
    reject_if_not_regular_file(&path_st, label)?;

    // Step 4: Open verified regular file for read-only inspection with O_NONBLOCK safeguard.
    let read_flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let raw_read_fd = unsafe { libc::openat(parent_fd, name.as_ptr(), read_flags) };
    if raw_read_fd < 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let detail = if errno == libc::ELOOP {
            "symlink encountered (O_NOFOLLOW rejected)"
        } else if errno == libc::ENOENT {
            "required bundle file missing"
        } else {
            "openat(O_RDONLY | O_NONBLOCK) failed"
        };
        return Err(LauncherError::RootfsAssembly(format!(
            "Invalid bundle file {label}: {detail} (errno {errno})"
        )));
    }
    let read_fd = stage_fd_above_20(unsafe { OwnedFd::from_raw_fd(raw_read_fd) })?;

    // Step 5: Verify readable FD is still a regular file and matches the O_PATH object's identity.
    let read_st = fstat_raw(read_fd.as_raw_fd(), label)?;
    reject_if_not_regular_file(&read_st, label)?;
    if identity_from_stat(&read_st) != identity_from_stat(&path_st)
        || read_st.st_uid != path_st.st_uid
        || read_st.st_mode != path_st.st_mode
    {
        return Err(LauncherError::RootfsAssembly(format!(
            "TOCTOU mismatch opening bundle file {label}: descriptor identity changed"
        )));
    }

    drop(path_fd);
    Ok(read_fd)
}

/// Descriptor-based directory enumeration enforcing that `<app_dir>/worker` contains
/// strictly the 5 approved runtime artifacts in `REQUIRED_WORKER_BUNDLE_FILES`.
fn verify_bundle_allowlist_fd(dir_fd: RawFd, label: &str) -> Result<(), LauncherError> {
    struct DirGuard(*mut libc::DIR);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            unsafe {
                libc::closedir(self.0);
            }
        }
    }

    let dup_fd = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 20) };
    if dup_fd < 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(LauncherError::Os(
            "fcntl(F_DUPFD_CLOEXEC, 20) for bundle allowlist",
            errno,
        ));
    }
    if unsafe { libc::lseek(dup_fd, 0, libc::SEEK_SET) } < 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        unsafe { libc::close(dup_fd) };
        return Err(LauncherError::RootfsAssembly(format!(
            "lseek failed enumerating bundle {label}: errno {errno}"
        )));
    }
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        unsafe { libc::close(dup_fd) };
        return Err(LauncherError::RootfsAssembly(format!(
            "fdopendir failed on bundle {label}: errno {errno}"
        )));
    }
    let _guard = DirGuard(dirp);

    let mut seen: BTreeSet<&'static str> = BTreeSet::new();
    loop {
        unsafe {
            *libc::__errno_location() = 0;
        }
        let ent = unsafe { libc::readdir(dirp) };
        if ent.is_null() {
            let errno = unsafe { *libc::__errno_location() };
            if errno != 0 {
                return Err(LauncherError::RootfsAssembly(format!(
                    "readdir failed on bundle {label}: errno {errno}"
                )));
            }
            break;
        }
        let name_bytes = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) }.to_bytes();
        if name_bytes == b"." || name_bytes == b".." {
            continue;
        }
        let matched = REQUIRED_WORKER_BUNDLE_FILES
            .iter()
            .copied()
            .find(|approved| approved.as_bytes() == name_bytes);
        match matched {
            Some(approved) => {
                if !seen.insert(approved) {
                    return Err(LauncherError::RootfsAssembly(format!(
                        "Duplicate entry '{approved}' in worker bundle {label}"
                    )));
                }
            }
            None => {
                return Err(LauncherError::RootfsAssembly(format!(
                    "Unapproved entry '{}' in worker bundle {label}; only the 5 approved runtime artifacts are permitted",
                    String::from_utf8_lossy(name_bytes)
                )));
            }
        }
    }

    for required in REQUIRED_WORKER_BUNDLE_FILES {
        if !seen.contains(required) {
            return Err(LauncherError::RootfsAssembly(format!(
                "Invalid bundle file {label}/{required}: required bundle file missing"
            )));
        }
    }

    Ok(())
}

fn check_trusted_dir_stat(
    st: &libc::stat,
    trusted_uid: libc::uid_t,
    require_root_owner: bool,
    allow_sticky_root_tmp: bool,
    label: &str,
) -> Result<(), LauncherError> {
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(LauncherError::RootfsAssembly(format!(
            "Bundle path {label} is not a directory"
        )));
    }
    if require_root_owner {
        if st.st_uid != 0 {
            return Err(LauncherError::RootfsAssembly(format!(
                "Untrusted ownership on canonical production path {label}: uid={}, expected 0 (root)",
                st.st_uid
            )));
        }
    } else if st.st_uid != 0 && st.st_uid != trusted_uid {
        return Err(LauncherError::RootfsAssembly(format!(
            "Untrusted ownership on {label}: uid={}, expected 0 or {trusted_uid}",
            st.st_uid
        )));
    }
    let perm = st.st_mode & 0o7777;
    if (perm & 0o022) != 0 {
        let sticky_root_dir = allow_sticky_root_tmp
            && !require_root_owner
            && st.st_uid == 0
            && (perm & libc::S_ISVTX) != 0;
        if !sticky_root_dir {
            return Err(LauncherError::RootfsAssembly(format!(
                "Untrusted group/world write permission on {label} (mode {:o})",
                perm
            )));
        }
    }
    Ok(())
}

/// Validates an ELF64 little-endian x86_64 shared object (`ET_DYN`, `EM_X86_64`) using `pread`
/// on a pinned file descriptor (never re-resolving pathnames).
pub fn validate_elf64_shared_object_fd(
    fd: RawFd,
    file_size: u64,
    label: &str,
) -> Result<(), LauncherError> {
    if file_size < ELF64_EHDR_SIZE as u64 {
        return Err(LauncherError::RootfsAssembly(format!(
            "{label} is empty or truncated ({file_size} bytes < {ELF64_EHDR_SIZE})"
        )));
    }

    let mut ehdr = [0u8; ELF64_EHDR_SIZE];
    let mut off = 0usize;
    while off < ehdr.len() {
        let n = unsafe {
            libc::pread(
                fd,
                ehdr[off..].as_mut_ptr() as *mut libc::c_void,
                ehdr.len() - off,
                off as libc::off_t,
            )
        };
        if n < 0 {
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if errno == libc::EINTR {
                continue;
            }
            return Err(LauncherError::RootfsAssembly(format!(
                "Failed reading ELF64 header of {label}: errno {errno}"
            )));
        }
        if n == 0 {
            return Err(LauncherError::RootfsAssembly(format!(
                "{label} truncated while reading ELF64 header"
            )));
        }
        off += n as usize;
    }

    if ehdr[0..4] != ELF_MAGIC {
        return Err(LauncherError::RootfsAssembly(format!(
            "{label} has invalid ELF magic"
        )));
    }
    if ehdr[4] != ELFCLASS64 {
        return Err(LauncherError::RootfsAssembly(format!(
            "{label} is not ELF64 (class={})",
            ehdr[4]
        )));
    }
    if ehdr[5] != ELFDATA2LSB {
        return Err(LauncherError::RootfsAssembly(format!(
            "{label} is not little-endian ELF (data={})",
            ehdr[5]
        )));
    }
    if ehdr[6] != EV_CURRENT_BYTE {
        return Err(LauncherError::RootfsAssembly(format!(
            "{label} has invalid ELF ident version ({})",
            ehdr[6]
        )));
    }

    let e_type = u16::from_le_bytes(ehdr[16..18].try_into().unwrap());
    let e_machine = u16::from_le_bytes(ehdr[18..20].try_into().unwrap());
    let e_version = u32::from_le_bytes(ehdr[20..24].try_into().unwrap());
    let e_phoff = u64::from_le_bytes(ehdr[32..40].try_into().unwrap());
    let e_shoff = u64::from_le_bytes(ehdr[40..48].try_into().unwrap());
    let e_ehsize = u16::from_le_bytes(ehdr[52..54].try_into().unwrap());
    let e_phentsize = u16::from_le_bytes(ehdr[54..56].try_into().unwrap());
    let e_phnum = u16::from_le_bytes(ehdr[56..58].try_into().unwrap());
    let e_shentsize = u16::from_le_bytes(ehdr[58..60].try_into().unwrap());
    let e_shnum = u16::from_le_bytes(ehdr[60..62].try_into().unwrap());

    if e_type != ET_DYN {
        return Err(LauncherError::RootfsAssembly(format!(
            "{label} must be ET_DYN shared object (e_type={e_type})"
        )));
    }
    if e_machine != EM_X86_64 {
        return Err(LauncherError::RootfsAssembly(format!(
            "{label} must target EM_X86_64 (e_machine={e_machine})"
        )));
    }
    if e_version != EV_CURRENT_U32 || e_ehsize != ELF64_EHDR_SIZE as u16 {
        return Err(LauncherError::RootfsAssembly(format!(
            "{label} has invalid ELF64 version/ehsize ({e_version}/{e_ehsize})"
        )));
    }
    if e_phoff < ELF64_EHDR_SIZE as u64 || e_phnum == 0 || e_phentsize != ELF64_PHDR_SIZE {
        return Err(LauncherError::RootfsAssembly(format!(
            "{label} has invalid ELF64 program header table (phoff={e_phoff}, phentsize={e_phentsize}, phnum={e_phnum})"
        )));
    }
    let ph_end = e_phoff
        .checked_add((e_phnum as u64) * (ELF64_PHDR_SIZE as u64))
        .ok_or_else(|| LauncherError::RootfsAssembly(format!("{label} phdr size overflow")))?;
    if ph_end > file_size {
        return Err(LauncherError::RootfsAssembly(format!(
            "{label} is truncated (phdr end {ph_end} > file size {file_size})"
        )));
    }
    if e_shnum > 0 {
        if e_shentsize != ELF64_SHDR_SIZE || e_shoff < ELF64_EHDR_SIZE as u64 {
            return Err(LauncherError::RootfsAssembly(format!(
                "{label} has invalid ELF64 section header table (shoff={e_shoff}, shentsize={e_shentsize}, shnum={e_shnum})"
            )));
        }
        let sh_end = e_shoff
            .checked_add((e_shnum as u64) * (ELF64_SHDR_SIZE as u64))
            .ok_or_else(|| LauncherError::RootfsAssembly(format!("{label} shdr size overflow")))?;
        if sh_end > file_size {
            return Err(LauncherError::RootfsAssembly(format!(
                "{label} is truncated (shdr end {sh_end} > file size {file_size})"
            )));
        }
    }

    Ok(())
}

/// Walks `app_dir` component-by-component from `/` using `openat(..., O_DIRECTORY | O_NOFOLLOW)`
/// down to `<app_dir>/worker` and returns the pinned directory descriptor for `worker`.
fn traverse_and_pin_worker_dir(
    app_dir: &Path,
    trusted_uid: Option<libc::uid_t>,
    require_root_owner: bool,
) -> Result<OwnedFd, LauncherError> {
    if !app_dir.is_absolute() {
        return Err(LauncherError::RootfsAssembly(format!(
            "app_dir must be an absolute path: {}",
            app_dir.display()
        )));
    }

    let mut normal_parts: Vec<CString> = Vec::new();
    for comp in app_dir.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(part) => {
                let c = CString::new(part.as_bytes()).map_err(|_| {
                    LauncherError::RootfsAssembly(format!(
                        "app_dir contains interior NUL: {}",
                        app_dir.display()
                    ))
                })?;
                normal_parts.push(c);
            }
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err(LauncherError::RootfsAssembly(format!(
                    "app_dir contains disallowed path component: {}",
                    app_dir.display()
                )));
            }
        }
    }

    if normal_parts.is_empty() {
        return Err(LauncherError::RootfsAssembly(
            "app_dir cannot be '/'".to_string(),
        ));
    }

    let slash_c = CString::new("/").unwrap();
    let mut cur_fd = open_dir_nofollow(None, &slash_c, "/")?;
    if let Some(uid) = trusted_uid {
        let root_st = fstat_raw(cur_fd.as_raw_fd(), "/")?;
        check_trusted_dir_stat(&root_st, uid, require_root_owner, !require_root_owner, "/")?;
    }

    let mut traversed = PathBuf::from("/");
    for (idx, part_c) in normal_parts.iter().enumerate() {
        let part_os = OsStr::from_bytes(part_c.as_bytes());
        traversed.push(Path::new(part_os));
        let label = traversed.display().to_string();
        let next_fd = open_dir_nofollow(Some(cur_fd.as_raw_fd()), part_c, &label)?;
        if let Some(uid) = trusted_uid {
            let st = fstat_raw(next_fd.as_raw_fd(), &label)?;
            let is_app_dir = idx + 1 == normal_parts.len();
            check_trusted_dir_stat(
                &st,
                uid,
                require_root_owner,
                !require_root_owner && !is_app_dir,
                &label,
            )?;
        }
        cur_fd = next_fd;
    }

    let worker_c = CString::new("worker").unwrap();
    let worker_label = app_dir.join("worker").display().to_string();
    let worker_fd = open_dir_nofollow(Some(cur_fd.as_raw_fd()), &worker_c, &worker_label)?;
    if let Some(uid) = trusted_uid {
        let worker_st = fstat_raw(worker_fd.as_raw_fd(), &worker_label)?;
        check_trusted_dir_stat(&worker_st, uid, require_root_owner, false, &worker_label)?;
    }

    Ok(worker_fd)
}

/// Validates and pins the production worker bundle (`<app_dir>/worker`) and all 5 required
/// runtime artifacts in the host user namespace *before* `unshare_user_ns()`.
///
/// Canonical `/usr/lib/aurora-ai` enforces strict root (`uid == 0`) ownership across every
/// directory component and bundle file; explicitly selected development staging directories
/// permit `uid == 0` or `trusted_uid` (developer/supervisor EUID).
pub fn validate_and_pin_worker_bundle(
    app_dir: &Path,
    trusted_uid: libc::uid_t,
) -> Result<PinnedWorkerBundle, LauncherError> {
    let require_root_owner = is_canonical_production_app_dir(app_dir);
    validate_and_pin_worker_bundle_with_policy(app_dir, trusted_uid, require_root_owner)
}

fn check_trusted_file_stat(
    st: &libc::stat,
    trusted_uid: libc::uid_t,
    require_root_owner: bool,
    file_label: &str,
) -> Result<(), LauncherError> {
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(LauncherError::RootfsAssembly(format!(
            "Bundle artifact {file_label} is not a regular file"
        )));
    }
    if require_root_owner {
        if st.st_uid != 0 {
            return Err(LauncherError::RootfsAssembly(format!(
                "Untrusted ownership on canonical production artifact {file_label}: uid={}, expected 0 (root)",
                st.st_uid
            )));
        }
    } else if st.st_uid != 0 && st.st_uid != trusted_uid {
        return Err(LauncherError::RootfsAssembly(format!(
            "Untrusted ownership on {file_label}: uid={}, expected 0 or {trusted_uid}",
            st.st_uid
        )));
    }
    let perm = st.st_mode & 0o7777;
    if (perm & 0o022) != 0 {
        return Err(LauncherError::RootfsAssembly(format!(
            "Untrusted group/world write permission on {file_label} (mode {:o})",
            perm
        )));
    }
    if st.st_size <= 0 {
        return Err(LauncherError::RootfsAssembly(format!(
            "Bundle artifact {file_label} must not be empty"
        )));
    }
    Ok(())
}

fn validate_and_pin_worker_bundle_with_policy(
    app_dir: &Path,
    trusted_uid: libc::uid_t,
    require_root_owner: bool,
) -> Result<PinnedWorkerBundle, LauncherError> {
    let worker_dir_fd =
        traverse_and_pin_worker_dir(app_dir, Some(trusted_uid), require_root_owner)?;
    let worker_label = app_dir.join("worker").display().to_string();
    let worker_st = fstat_raw(worker_dir_fd.as_raw_fd(), &worker_label)?;
    let worker_id = identity_from_stat(&worker_st);

    verify_no_noexec_on_fd(worker_dir_fd.as_raw_fd(), &worker_label)?;
    verify_bundle_allowlist_fd(worker_dir_fd.as_raw_fd(), &worker_label)?;

    let mut file_fds_vec = Vec::with_capacity(REQUIRED_WORKER_BUNDLE_FILES.len());
    let mut file_ids_vec = Vec::with_capacity(REQUIRED_WORKER_BUNDLE_FILES.len());
    let mut file_sha256_vec = Vec::with_capacity(REQUIRED_WORKER_BUNDLE_FILES.len());

    for name in REQUIRED_WORKER_BUNDLE_FILES {
        let name_c = CString::new(name).unwrap();
        let file_label = format!("{worker_label}/{name}");
        let file_fd = open_file_nofollow(worker_dir_fd.as_raw_fd(), &name_c, &file_label)?;
        let st = fstat_raw(file_fd.as_raw_fd(), &file_label)?;
        check_trusted_file_stat(&st, trusted_uid, require_root_owner, &file_label)?;
        if name == "aurora_seal.so" {
            validate_elf64_shared_object_fd(file_fd.as_raw_fd(), st.st_size as u64, &file_label)?;
        }
        let id_before = identity_from_stat(&st);
        let digest = compute_sha256_fd(file_fd.as_raw_fd(), id_before.size, &file_label)?;
        let st_after = fstat_raw(file_fd.as_raw_fd(), &file_label)?;
        if identity_from_stat(&st_after) != id_before {
            return Err(LauncherError::RootfsAssembly(format!(
                "TOCTOU mismatch on {file_label}: metadata changed during initial SHA-256 verification"
            )));
        }
        file_ids_vec.push(id_before);
        file_sha256_vec.push(digest);
        file_fds_vec.push(file_fd);
    }

    let file_fds: [OwnedFd; 5] = file_fds_vec.try_into().map_err(|_| {
        LauncherError::RootfsAssembly("Internal bundle file FD count mismatch".into())
    })?;
    let file_ids: [FileIdentity; 5] = file_ids_vec.try_into().map_err(|_| {
        LauncherError::RootfsAssembly("Internal bundle file ID count mismatch".into())
    })?;
    let file_sha256: [[u8; 32]; 5] = file_sha256_vec.try_into().map_err(|_| {
        LauncherError::RootfsAssembly("Internal bundle file SHA-256 count mismatch".into())
    })?;

    Ok(PinnedWorkerBundle {
        worker_dir_fd,
        file_fds,
        worker_id,
        file_ids,
        file_sha256,
    })
}

fn verify_worker_dir_matches_pinned(
    dir_fd: RawFd,
    pinned: &PinnedWorkerBundle,
    label: &str,
) -> Result<(), LauncherError> {
    let dir_st = fstat_raw(dir_fd, label)?;
    if (dir_st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(LauncherError::RootfsAssembly(format!(
            "{label} is no longer a directory"
        )));
    }
    if (dir_st.st_mode & 0o022) != 0 {
        return Err(LauncherError::RootfsAssembly(format!(
            "{label} gained group/world write permissions (mode {:o})",
            dir_st.st_mode & 0o7777
        )));
    }
    let dir_id = identity_from_stat(&dir_st);
    if dir_id.dev != pinned.worker_id.dev || dir_id.ino != pinned.worker_id.ino {
        return Err(LauncherError::RootfsAssembly(format!(
            "TOCTOU mismatch on {label}: expected (dev={}, ino={}), got (dev={}, ino={})",
            pinned.worker_id.dev, pinned.worker_id.ino, dir_id.dev, dir_id.ino
        )));
    }
    verify_no_noexec_on_fd(dir_fd, label)?;
    verify_bundle_allowlist_fd(dir_fd, label)?;

    for (idx, name) in REQUIRED_WORKER_BUNDLE_FILES.iter().enumerate() {
        let name_c = CString::new(*name).unwrap();
        let file_label = format!("{label}/{name}");
        let fd = open_file_nofollow(dir_fd, &name_c, &file_label)?;
        let st = fstat_raw(fd.as_raw_fd(), &file_label)?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(LauncherError::RootfsAssembly(format!(
                "TOCTOU mismatch: {file_label} is not a regular file"
            )));
        }
        if (st.st_mode & 0o022) != 0 {
            return Err(LauncherError::RootfsAssembly(format!(
                "TOCTOU mismatch: {file_label} gained group/world write permissions (mode {:o})",
                st.st_mode & 0o7777
            )));
        }
        let fid = identity_from_stat(&st);
        let expected = pinned.file_ids[idx];
        if fid != expected {
            return Err(LauncherError::RootfsAssembly(format!(
                "TOCTOU mismatch on {file_label}: expected {expected:?}, got {fid:?}"
            )));
        }
        let digest = compute_sha256_fd(fd.as_raw_fd(), fid.size, &file_label)?;
        if digest != pinned.file_sha256[idx] {
            return Err(LauncherError::RootfsAssembly(format!(
                "SHA-256 mismatch on {file_label}: expected {}, got {}",
                to_hex(&pinned.file_sha256[idx]),
                to_hex(&digest)
            )));
        }
        if *name == "aurora_seal.so" {
            validate_elf64_shared_object_fd(fd.as_raw_fd(), st.st_size as u64, &file_label)?;
        }
    }

    Ok(())
}

/// Re-opens `<app_dir>/worker` inside the child's private mount namespace via component-wise
/// `O_NOFOLLOW` traversal so the descriptor belongs to `current->nsproxy->mnt_ns`, and
/// verifies every pinned `(st_dev, st_ino, st_size, mtime)` identity matches `pinned`.
pub fn repin_and_verify_in_mount_ns(
    app_dir: &Path,
    pinned: &PinnedWorkerBundle,
) -> Result<OwnedFd, LauncherError> {
    let worker_fd = traverse_and_pin_worker_dir(app_dir, None, false)?;
    let label = app_dir.join("worker").display().to_string();
    verify_worker_dir_matches_pinned(worker_fd.as_raw_fd(), pinned, &label)?;
    Ok(worker_fd)
}

/// Verifies the mounted read-only `/app/worker` directory via FD-pinned `O_NOFOLLOW` checks,
/// `fstatvfs` (`ST_RDONLY | ST_NOSUID | ST_NODEV` and `!ST_NOEXEC`), inode/size/mtime equality
/// against `pinned`, and ELF64 validation of `aurora_seal.so`.
pub fn verify_mounted_worker_bundle(
    mounted_worker_dir: &Path,
    pinned: &PinnedWorkerBundle,
) -> Result<(), LauncherError> {
    let path_c = path_to_cstring(mounted_worker_dir)?;
    let label = mounted_worker_dir.display().to_string();
    let mounted_fd = open_dir_nofollow(None, &path_c, &label)?;

    let mut vfs: libc::statvfs = unsafe { mem::zeroed() };
    if unsafe { libc::fstatvfs(mounted_fd.as_raw_fd(), &mut vfs) } != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(LauncherError::RootfsAssembly(format!(
            "fstatvfs failed on mounted {label}: errno {errno}"
        )));
    }
    let required = (libc::ST_RDONLY | libc::ST_NOSUID | libc::ST_NODEV) as libc::c_ulong;
    if (vfs.f_flag & required) != required {
        return Err(LauncherError::RootfsAssembly(format!(
            "Mounted bundle {label} missing ro/nosuid/nodev flags (flags: 0x{:x})",
            vfs.f_flag
        )));
    }
    if (vfs.f_flag & ST_NOEXEC_FLAG) != 0 {
        return Err(LauncherError::RootfsAssembly(format!(
            "Mounted bundle {label} unexpectedly has ST_NOEXEC (flags: 0x{:x})",
            vfs.f_flag
        )));
    }

    verify_worker_dir_matches_pinned(mounted_fd.as_raw_fd(), pinned, &label)
}

fn copy_and_verify_fd_to_dir(
    src_fd: RawFd,
    dst_dir_fd: RawFd,
    name: &str,
    expected_id: FileIdentity,
    expected_sha256: &[u8; 32],
    mode: libc::mode_t,
    label: &str,
) -> Result<(), LauncherError> {
    if expected_id.size > MAX_BUNDLE_FILE_BYTES {
        return Err(LauncherError::RootfsAssembly(format!(
            "Bundle artifact {label} exceeds max permitted size ({} > {MAX_BUNDLE_FILE_BYTES})",
            expected_id.size
        )));
    }
    let name_c = CString::new(name).unwrap();
    let dst_raw = unsafe {
        libc::openat(
            dst_dir_fd,
            name_c.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if dst_raw < 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(LauncherError::RootfsAssembly(format!(
            "openat create failed for private bundle file {label}: errno {errno}"
        )));
    }
    let dst_fd = unsafe { OwnedFd::from_raw_fd(dst_raw) };

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    let mut offset: u64 = 0;
    loop {
        let remaining = expected_id.size.saturating_sub(offset);
        let to_read = if remaining == 0 {
            1
        } else {
            remaining.min(buf.len() as u64) as usize
        };
        let n = unsafe {
            libc::pread(
                src_fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                to_read,
                offset as libc::off_t,
            )
        };
        if n < 0 {
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if errno == libc::EINTR {
                continue;
            }
            return Err(LauncherError::RootfsAssembly(format!(
                "pread failed copying pinned bundle artifact {label}: errno {errno}"
            )));
        }
        if n == 0 {
            break;
        }
        if remaining == 0 {
            return Err(LauncherError::RootfsAssembly(format!(
                "Pinned bundle artifact {label} grew concurrently during copy"
            )));
        }
        let slice = &buf[..n as usize];
        hasher.update(slice);
        let mut written = 0usize;
        while written < slice.len() {
            let w = unsafe {
                libc::write(
                    dst_fd.as_raw_fd(),
                    slice[written..].as_ptr() as *const libc::c_void,
                    slice.len() - written,
                )
            };
            if w < 0 {
                let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if errno == libc::EINTR {
                    continue;
                }
                return Err(LauncherError::RootfsAssembly(format!(
                    "write failed copying private bundle artifact {label}: errno {errno}"
                )));
            }
            if w == 0 {
                return Err(LauncherError::RootfsAssembly(format!(
                    "zero-byte write copying private bundle artifact {label}"
                )));
            }
            written += w as usize;
        }
        offset += n as u64;
    }

    if offset != expected_id.size {
        return Err(LauncherError::RootfsAssembly(format!(
            "Pinned bundle artifact {label} truncated during copy (copied {offset}, expected {})",
            expected_id.size
        )));
    }
    let src_after = fstat_raw(src_fd, label)?;
    if identity_from_stat(&src_after) != expected_id {
        return Err(LauncherError::RootfsAssembly(format!(
            "TOCTOU mismatch on {label}: source metadata changed during private copy"
        )));
    }
    let digest = hasher.finalize();
    if &digest != expected_sha256 {
        return Err(LauncherError::RootfsAssembly(format!(
            "SHA-256 mismatch copying {label}: expected {}, got {}",
            to_hex(expected_sha256),
            to_hex(&digest)
        )));
    }
    if unsafe { libc::fchmod(dst_fd.as_raw_fd(), mode) } != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(LauncherError::RootfsAssembly(format!(
            "fchmod({mode:o}) failed on private bundle file {label}: errno {errno}"
        )));
    }
    drop(dst_fd);
    Ok(())
}

/// Verifies the private read-only `/app/worker` tmpfs copy against pinned SHA-256 digests,
/// exact sizes, file allowlist, mount flags (`ST_RDONLY | ST_NOSUID | ST_NODEV` and `!ST_NOEXEC`),
/// and ELF64 validation of `aurora_seal.so`.
pub fn verify_private_worker_bundle(
    mounted_worker_dir: &Path,
    pinned: &PinnedWorkerBundle,
) -> Result<(), LauncherError> {
    let path_c = path_to_cstring(mounted_worker_dir)?;
    let label = mounted_worker_dir.display().to_string();
    let mounted_fd = open_dir_nofollow(None, &path_c, &label)?;

    let mut vfs: libc::statvfs = unsafe { mem::zeroed() };
    if unsafe { libc::fstatvfs(mounted_fd.as_raw_fd(), &mut vfs) } != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(LauncherError::RootfsAssembly(format!(
            "fstatvfs failed on private {label}: errno {errno}"
        )));
    }
    let required = (libc::ST_RDONLY | libc::ST_NOSUID | libc::ST_NODEV) as libc::c_ulong;
    if (vfs.f_flag & required) != required {
        return Err(LauncherError::RootfsAssembly(format!(
            "Private bundle {label} missing ro/nosuid/nodev flags (flags: 0x{:x})",
            vfs.f_flag
        )));
    }
    if (vfs.f_flag & ST_NOEXEC_FLAG) != 0 {
        return Err(LauncherError::RootfsAssembly(format!(
            "Private bundle {label} unexpectedly has ST_NOEXEC (flags: 0x{:x})",
            vfs.f_flag
        )));
    }

    verify_bundle_allowlist_fd(mounted_fd.as_raw_fd(), &label)?;
    for (idx, name) in REQUIRED_WORKER_BUNDLE_FILES.iter().enumerate() {
        let name_c = CString::new(*name).unwrap();
        let file_label = format!("{label}/{name}");
        let fd = open_file_nofollow(mounted_fd.as_raw_fd(), &name_c, &file_label)?;
        let st = fstat_raw(fd.as_raw_fd(), &file_label)?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(LauncherError::RootfsAssembly(format!(
                "Private bundle {file_label} is not a regular file"
            )));
        }
        if (st.st_mode & 0o022) != 0 {
            return Err(LauncherError::RootfsAssembly(format!(
                "Private bundle {file_label} has group/world write bits (mode {:o})",
                st.st_mode & 0o7777
            )));
        }
        let size = st.st_size as u64;
        if size != pinned.file_ids[idx].size {
            return Err(LauncherError::RootfsAssembly(format!(
                "Private bundle {file_label} size mismatch: expected {}, got {size}",
                pinned.file_ids[idx].size
            )));
        }
        let digest = compute_sha256_fd(fd.as_raw_fd(), size, &file_label)?;
        if digest != pinned.file_sha256[idx] {
            return Err(LauncherError::RootfsAssembly(format!(
                "Private bundle {file_label} SHA-256 mismatch: expected {}, got {}",
                to_hex(&pinned.file_sha256[idx]),
                to_hex(&digest)
            )));
        }
        if *name == "aurora_seal.so" {
            validate_elf64_shared_object_fd(fd.as_raw_fd(), size, &file_label)?;
        }
    }
    Ok(())
}

/// Mounts a private `tmpfs` onto `<sandbox>/app/worker`, copies ONLY the exact SHA-256-verified
/// bytes from the host-pinned descriptors `pinned.file_fds[0..5]` (closing host bind-mount
/// mutability races completely), remounts read-only (`MS_RDONLY | MS_NOSUID | MS_NODEV`, keeping
/// exec allowed for `aurora_seal.so`), locks `/app` and `/app/worker` to `0555`, and verifies
/// the resulting private bundle.
fn mount_production_worker_bundle(
    sandbox_path: &Path,
    app_dir: &Path,
    pinned: PinnedWorkerBundle,
) -> Result<(), LauncherError> {
    // Defense-in-depth check that host path still matches pinned identity & hashes before copy.
    let worker_mnt_fd = repin_and_verify_in_mount_ns(app_dir, &pinned)?;
    drop(worker_mnt_fd);

    let sandbox_app = sandbox_path.join("app");
    fs::set_permissions(&sandbox_app, fs::Permissions::from_mode(0o755))
        .map_err(LauncherError::Io)?;
    let sandbox_worker = sandbox_app.join("worker");
    fs::create_dir(&sandbox_worker).map_err(LauncherError::Io)?;

    // Mount private tmpfs (24 MiB >= 5 * MAX_BUNDLE_FILE_BYTES, nosuid, nodev; NO noexec so dlopen(aurora_seal.so) succeeds).
    let tmpfs_c =
        CString::new("tmpfs").map_err(|e| LauncherError::RootfsAssembly(e.to_string()))?;
    let worker_opts = CString::new("size=24M,mode=0755")
        .map_err(|e| LauncherError::RootfsAssembly(e.to_string()))?;
    let dst_c = path_to_cstring(&sandbox_worker)?;
    let ret = unsafe {
        libc::mount(
            tmpfs_c.as_ptr(),
            dst_c.as_ptr(),
            tmpfs_c.as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            worker_opts.as_ptr() as *const libc::c_void,
        )
    };
    if ret != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(LauncherError::RootfsAssembly(format!(
            "Mount private tmpfs on {} failed: errno {errno}",
            sandbox_worker.display()
        )));
    }

    let dst_dir_fd = open_dir_nofollow(None, &dst_c, &sandbox_worker.display().to_string())?;
    for (idx, name) in REQUIRED_WORKER_BUNDLE_FILES.iter().enumerate() {
        let mode: libc::mode_t = if *name == "aurora_seal.so" {
            0o555
        } else {
            0o444
        };
        let label = format!("{}/{name}", sandbox_worker.display());
        copy_and_verify_fd_to_dir(
            pinned.file_fds[idx].as_raw_fd(),
            dst_dir_fd.as_raw_fd(),
            name,
            pinned.file_ids[idx],
            &pinned.file_sha256[idx],
            mode,
            &label,
        )?;
    }
    if unsafe { libc::fchmod(dst_dir_fd.as_raw_fd(), 0o555) } != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(LauncherError::RootfsAssembly(format!(
            "fchmod(0555) failed on private bundle dir {}: errno {errno}",
            sandbox_worker.display()
        )));
    }
    drop(dst_dir_fd);

    set_mount_readonly(&sandbox_worker, false, true, true, false)?;
    fs::set_permissions(&sandbox_app, fs::Permissions::from_mode(0o555))
        .map_err(LauncherError::Io)?;
    verify_private_worker_bundle(&sandbox_worker, &pinned)?;
    drop(pinned);
    Ok(())
}

/// Assembles the minimal root filesystem with default fallback selection (legacy/probe entry point).
pub fn construct_and_pivot_rootfs(
    strict_mode: bool,
    sandbox_path: &Path,
    app_dir: Option<&Path>,
    probe_exe: Option<&Path>,
) -> Result<(), LauncherError> {
    construct_and_pivot_rootfs_with_options(strict_mode, sandbox_path, app_dir, probe_exe, false)
}

/// Assembles the minimal root filesystem for legacy/probe callers with optional mount fallback.
pub fn construct_and_pivot_rootfs_with_options(
    strict_mode: bool,
    sandbox_path: &Path,
    app_dir: Option<&Path>,
    probe_exe: Option<&Path>,
    force_mount_fallback: bool,
) -> Result<(), LauncherError> {
    construct_and_pivot_rootfs_impl(
        strict_mode,
        sandbox_path,
        None,
        app_dir,
        probe_exe,
        force_mount_fallback,
        &[],
        DEFAULT_TMPFS_SCRATCH_BYTES,
    )
}

/// Assembles the minimal root filesystem for an explicit `RootfsTarget` mode,
/// preserving `preserve_fds` when purging intermediate setup descriptors `>= 10`.
pub fn construct_and_pivot_rootfs_for_mode(
    strict_mode: bool,
    sandbox_path: &Path,
    target: RootfsTarget<'_>,
    preserve_fds: &[RawFd],
) -> Result<(), LauncherError> {
    construct_and_pivot_rootfs_for_mode_with_tmpfs(
        strict_mode,
        sandbox_path,
        target,
        preserve_fds,
        DEFAULT_TMPFS_SCRATCH_BYTES,
    )
}

/// Assembles the minimal root filesystem with an explicit validated `/tmp` scratch tmpfs size.
pub fn construct_and_pivot_rootfs_for_mode_with_tmpfs(
    strict_mode: bool,
    sandbox_path: &Path,
    target: RootfsTarget<'_>,
    preserve_fds: &[RawFd],
    tmpfs_scratch_bytes: u64,
) -> Result<(), LauncherError> {
    let validated_tmpfs = validate_tmpfs_scratch_bytes(tmpfs_scratch_bytes)?;
    match target {
        RootfsTarget::Production {
            app_dir,
            pinned_bundle,
        } => construct_and_pivot_rootfs_impl(
            strict_mode,
            sandbox_path,
            Some((app_dir, *pinned_bundle)),
            None,
            None,
            false,
            preserve_fds,
            validated_tmpfs,
        ),
        RootfsTarget::LauncherProbe {
            app_dir,
            probe_exe,
            force_mount_fallback,
        } => construct_and_pivot_rootfs_impl(
            strict_mode,
            sandbox_path,
            None,
            app_dir,
            Some(probe_exe),
            force_mount_fallback,
            preserve_fds,
            validated_tmpfs,
        ),
    }
}

/// Assembles the minimal root filesystem, procfs, minimal /dev, private /tmp,
/// executes pivot_root, detaches the old root, and purges setup file descriptors >= 10
/// (excluding `preserve_fds`).
#[allow(clippy::too_many_arguments)]
fn construct_and_pivot_rootfs_impl(
    strict_mode: bool,
    sandbox_path: &Path,
    production_bundle: Option<(&Path, PinnedWorkerBundle)>,
    probe_app_dir: Option<&Path>,
    probe_exe: Option<&Path>,
    force_mount_fallback: bool,
    preserve_fds: &[RawFd],
    tmpfs_scratch_bytes: u64,
) -> Result<(), LauncherError> {
    // 1. Ensure private mount propagation on "/"
    let slash = CString::new("/").map_err(|e| LauncherError::RootfsAssembly(e.to_string()))?;
    let ret = unsafe {
        libc::mount(
            std::ptr::null(),
            slash.as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    };
    if ret != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(LauncherError::RootfsAssembly(format!(
            "mount(NULL, '/', MS_REC | MS_PRIVATE) failed: errno {errno}"
        )));
    }

    // 2. Mount tmpfs on sandbox root (size=64M, mode=0755, nosuid, nodev)
    let root_c = path_to_cstring(sandbox_path)?;
    let tmpfs_c =
        CString::new("tmpfs").map_err(|e| LauncherError::RootfsAssembly(e.to_string()))?;
    let root_opts = CString::new("size=64M,mode=0755")
        .map_err(|e| LauncherError::RootfsAssembly(e.to_string()))?;
    let ret = unsafe {
        libc::mount(
            tmpfs_c.as_ptr(),
            root_c.as_ptr(),
            tmpfs_c.as_ptr(),
            libc::MS_NODEV | libc::MS_NOSUID,
            root_opts.as_ptr() as *const libc::c_void,
        )
    };
    if ret != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(LauncherError::RootfsAssembly(format!(
            "Mount tmpfs on sandbox root failed: errno {errno}"
        )));
    }
    verify_mount_flags(sandbox_path, false, true, true, false, false)?;

    // 3. Create approved directory skeleton
    for dir in &["usr", "dev", "proc", "tmp", "app", "put_old"] {
        fs::create_dir_all(sandbox_path.join(dir)).map_err(LauncherError::Io)?;
    }

    // 4. Bind-mount /usr read-only
    let host_usr = Path::new("/usr");
    if !host_usr.exists() {
        return Err(LauncherError::RootfsAssembly(
            "Host /usr directory does not exist".to_string(),
        ));
    }
    mount_bind_readonly(host_usr, &sandbox_path.join("usr"), force_mount_fallback)?;

    // Handle /bin, /lib, /lib64 (symlinks on merged-usr hosts, read-only bind mounts otherwise)
    for link_name in &["bin", "lib", "lib64"] {
        let host_p = Path::new("/").join(link_name);
        let target_p = sandbox_path.join(link_name);
        if host_p.is_symlink() {
            let dest = fs::read_link(&host_p).map_err(LauncherError::Io)?;
            symlink(&dest, &target_p).map_err(LauncherError::Io)?;
        } else if host_p.is_dir() {
            fs::create_dir_all(&target_p).map_err(LauncherError::Io)?;
            mount_bind_readonly(&host_p, &target_p, force_mount_fallback)?;
        } else {
            return Err(LauncherError::RootfsAssembly(format!(
                "Required system path {} missing on host",
                host_p.display()
            )));
        }
    }

    // 5. Mount application directory:
    //    - Production mode: mount ONLY FD-pinned `<app_dir>/worker` read-only at `/app/worker`.
    //    - LauncherProbe mode: preserve Phase 1-3 `/app` bind-mount compatibility.
    if let Some((prod_app_dir, pinned_bundle)) = production_bundle {
        mount_production_worker_bundle(sandbox_path, prod_app_dir, pinned_bundle)?;
    } else if let Some(app) = probe_app_dir {
        if !app.exists() {
            return Err(LauncherError::RootfsAssembly(format!(
                "Configured app_dir {} does not exist",
                app.display()
            )));
        }
        mount_bind_readonly(app, &sandbox_path.join("app"), force_mount_fallback)?;
    } else {
        let host_app = Path::new("/app");
        if host_app.exists() {
            mount_bind_readonly(host_app, &sandbox_path.join("app"), force_mount_fallback)?;
        }
    }

    // 6. Bind-mount controlled Phase 1 dummy probe binary if in test-probe mode
    if let Some(p_exe) = probe_exe {
        if !p_exe.exists() {
            return Err(LauncherError::RootfsAssembly(format!(
                "Probe executable {} does not exist",
                p_exe.display()
            )));
        }
        let probe_dir = sandbox_path.join("probe_bin");
        fs::create_dir_all(&probe_dir).map_err(LauncherError::Io)?;
        let target_dest = probe_dir.join("probe_target");
        fs::File::create(&target_dest).map_err(LauncherError::Io)?;
        let src_c = path_to_cstring(p_exe)?;
        let dst_c = path_to_cstring(&target_dest)?;
        let ret = unsafe {
            libc::mount(
                src_c.as_ptr(),
                dst_c.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            )
        };
        if ret != 0 {
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            return Err(LauncherError::RootfsAssembly(format!(
                "Bind mount of probe_exe failed: errno {errno}"
            )));
        }
        set_mount_readonly(&target_dest, false, true, true, force_mount_fallback)?;
    }

    // 7. Minimal /dev tmpfs (no MS_NODEV so character devices /dev/null, /dev/zero, /dev/urandom work)
    let dev_path = sandbox_path.join("dev");
    let dev_c = path_to_cstring(&dev_path)?;
    let dev_opts = CString::new("size=64k,mode=0755")
        .map_err(|e| LauncherError::RootfsAssembly(e.to_string()))?;
    let ret = unsafe {
        libc::mount(
            tmpfs_c.as_ptr(),
            dev_c.as_ptr(),
            tmpfs_c.as_ptr(),
            libc::MS_NOSUID | libc::MS_NOEXEC,
            dev_opts.as_ptr() as *const libc::c_void,
        )
    };
    if ret != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(LauncherError::RootfsAssembly(format!(
            "Mount tmpfs on /dev failed: errno {errno}"
        )));
    }
    verify_mount_flags(&dev_path, false, true, false, true, false)?;

    // Bind-mount character devices: /dev/null (RW), /dev/zero (RO, dev allowed), /dev/urandom (RO, dev allowed)
    for (dev_name, ro) in &[("null", false), ("zero", true), ("urandom", true)] {
        let host_dev = format!("/dev/{dev_name}");
        let target_dev = dev_path.join(dev_name);
        fs::File::create(&target_dev).map_err(LauncherError::Io)?;

        let h_c = CString::new(host_dev.as_str())
            .map_err(|e| LauncherError::RootfsAssembly(e.to_string()))?;
        let t_c = path_to_cstring(&target_dev)?;
        let ret = unsafe {
            libc::mount(
                h_c.as_ptr(),
                t_c.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            )
        };
        if ret != 0 {
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            return Err(LauncherError::RootfsAssembly(format!(
                "Bind mount of /dev/{dev_name} failed: errno {errno}"
            )));
        }

        if *ro {
            // Preserve read-only and nosuid, while NOT setting nodev on character device bind mounts
            set_mount_readonly(&target_dev, false, false, false, force_mount_fallback)?;
        }
    }
    // Symlink /dev/random -> urandom
    symlink("urandom", dev_path.join("random")).map_err(LauncherError::Io)?;

    // 8. Dedicated scratch storage at /tmp (validated size, mode=0700, nosuid, nodev, noexec)
    let tmp_path = sandbox_path.join("tmp");
    let tmp_c = path_to_cstring(&tmp_path)?;
    let tmp_opts_str = format!("size={tmpfs_scratch_bytes},mode=0700");
    let tmp_opts =
        CString::new(tmp_opts_str).map_err(|e| LauncherError::RootfsAssembly(e.to_string()))?;
    let ret = unsafe {
        libc::mount(
            tmpfs_c.as_ptr(),
            tmp_c.as_ptr(),
            tmpfs_c.as_ptr(),
            libc::MS_NODEV | libc::MS_NOSUID | libc::MS_NOEXEC,
            tmp_opts.as_ptr() as *const libc::c_void,
        )
    };
    if ret != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(LauncherError::RootfsAssembly(format!(
            "Mount scratch tmpfs on /tmp failed: errno {errno}"
        )));
    }
    verify_mount_flags(&tmp_path, false, true, true, true, false)?;
    // Verify effective mounted capacity matches requested tmpfs_scratch_bytes (F-05).
    let mut tmp_vfs: libc::statvfs = unsafe { mem::zeroed() };
    if unsafe { libc::statvfs(tmp_c.as_ptr(), &mut tmp_vfs) } != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(LauncherError::RootfsAssembly(format!(
            "statvfs on /tmp scratch tmpfs failed: errno {errno}"
        )));
    }
    let mounted_bytes = (tmp_vfs.f_blocks as u64).checked_mul(tmp_vfs.f_frsize as u64);
    if mounted_bytes != Some(tmpfs_scratch_bytes) {
        return Err(LauncherError::RootfsAssembly(format!(
            "Mounted /tmp scratch tmpfs size mismatch: requested {tmpfs_scratch_bytes} bytes, got {mounted_bytes:?} (f_blocks={}, f_frsize={})",
            tmp_vfs.f_blocks, tmp_vfs.f_frsize
        )));
    }

    // 9. Mount private procfs with subset=pid
    let proc_path = sandbox_path.join("proc");
    let proc_c = path_to_cstring(&proc_path)?;
    let proc_type =
        CString::new("proc").map_err(|e| LauncherError::RootfsAssembly(e.to_string()))?;
    let proc_flags = libc::MS_NODEV | libc::MS_NOSUID | libc::MS_NOEXEC;
    let subset_pid_data =
        CString::new("subset=pid").map_err(|e| LauncherError::RootfsAssembly(e.to_string()))?;

    let ret = unsafe {
        libc::mount(
            proc_type.as_ptr(),
            proc_c.as_ptr(),
            proc_type.as_ptr(),
            proc_flags,
            subset_pid_data.as_ptr() as *const libc::c_void,
        )
    };

    if ret != 0 {
        if strict_mode {
            return Err(LauncherError::ProcfsSubsetPidUnsupported);
        }

        // Permissive fallback: mount standard procfs and mask telemetry files read-only with /dev/null
        let ret_fallback = unsafe {
            libc::mount(
                proc_type.as_ptr(),
                proc_c.as_ptr(),
                proc_type.as_ptr(),
                proc_flags,
                std::ptr::null(),
            )
        };
        if ret_fallback != 0 {
            let fallback_errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            return Err(LauncherError::RootfsAssembly(format!(
                "Fallback mount of procfs failed: errno {fallback_errno}"
            )));
        }

        // Bind-mount /dev/null over /proc/stat, /proc/meminfo, /proc/cpuinfo and lock read-only
        let dev_null =
            CString::new("/dev/null").map_err(|e| LauncherError::RootfsAssembly(e.to_string()))?;
        for file in &["stat", "meminfo", "cpuinfo"] {
            let target_file = proc_path.join(file);
            if target_file.exists() {
                let tf_c = path_to_cstring(&target_file)?;
                let ret = unsafe {
                    libc::mount(
                        dev_null.as_ptr(),
                        tf_c.as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND,
                        std::ptr::null(),
                    )
                };
                if ret != 0 {
                    let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                    return Err(LauncherError::RootfsAssembly(format!(
                        "Failed to mask /proc/{file} in permissive fallback: errno {errno}"
                    )));
                }
                set_mount_readonly(&target_file, false, true, false, force_mount_fallback)?;
            }
        }
    }
    verify_mount_flags(&proc_path, false, true, true, true, false)?;

    // 10. Atomic pivot_root
    let put_old_path = sandbox_path.join("put_old");
    let put_old_c = path_to_cstring(&put_old_path)?;

    let ret = unsafe { libc::syscall(libc::SYS_pivot_root, root_c.as_ptr(), put_old_c.as_ptr()) };
    if ret != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(LauncherError::RootfsAssembly(format!(
            "pivot_root failed: errno {errno}"
        )));
    }

    // chdir to new root "/"
    let ret = unsafe { libc::chdir(slash.as_ptr()) };
    if ret != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(LauncherError::RootfsAssembly(format!(
            "chdir('/') failed: errno {errno}"
        )));
    }

    // Detach and remove /put_old
    let old_root_c =
        CString::new("/put_old").map_err(|e| LauncherError::RootfsAssembly(e.to_string()))?;
    let ret = unsafe { libc::umount2(old_root_c.as_ptr(), libc::MNT_DETACH) };
    if ret != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return Err(LauncherError::RootfsAssembly(format!(
            "umount2('/put_old', MNT_DETACH) failed: errno {errno}"
        )));
    }
    fs::remove_dir("/put_old").map_err(LauncherError::Io)?;

    // 11. Purge intermediate setup file descriptors >= 10 while preserving explicit survivor FDs
    purge_fds_except(10, preserve_fds);

    Ok(())
}

/// Closes an inclusive descriptor range `[first_fd, last_fd]` using `close_range(2)` with fallback.
pub fn purge_fd_range(first_fd: u32, last_fd: u32) {
    if first_fd > last_fd {
        return;
    }
    let ret = unsafe { libc::syscall(libc::SYS_close_range, first_fd, last_fd, 0) };
    if ret != 0 {
        let max_fd = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
        let sys_limit = if max_fd > 0 && max_fd < 65536 {
            max_fd as u32
        } else {
            4096
        };
        let end = last_fd.min(sys_limit.saturating_sub(1));
        for fd in first_fd..=end {
            unsafe { libc::close(fd as libc::c_int) };
        }
    }
}

/// Closes all file descriptors >= `min_fd` using `close_range(2)` with fallback loop.
pub fn purge_setup_fds(min_fd: u32) {
    purge_fd_range(min_fd, u32::MAX);
}

/// Selectively closes all descriptors `>= min_fd` except explicitly preserved descriptors.
pub fn purge_fds_except(min_fd: u32, preserve: &[RawFd]) {
    let mut keep: Vec<u32> = preserve
        .iter()
        .copied()
        .filter(|&fd| fd >= min_fd as RawFd)
        .map(|fd| fd as u32)
        .collect();
    keep.sort_unstable();
    keep.dedup();

    let mut cursor = min_fd;
    for fd in keep {
        if cursor < fd {
            purge_fd_range(cursor, fd - 1);
        }
        cursor = fd.saturating_add(1);
    }
    if cursor < u32::MAX {
        purge_fd_range(cursor, u32::MAX);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct MockMountOps {
        pre_mountinfo: String,
        post_mountinfo: RefCell<String>,
        mount_setattr_res: Result<(), (i32, String)>,
        remount_calls: RefCell<Vec<(PathBuf, libc::c_ulong)>>,
        fail_remount_on: Option<PathBuf>,
        fail_statvfs_on: Option<PathBuf>,
        fail_write_check_on: Option<PathBuf>,
        fail_read_count: Option<usize>,
        read_counter: RefCell<usize>,
    }

    impl MockMountOps {
        fn new(pre: &str, post: &str) -> Self {
            Self {
                pre_mountinfo: pre.to_string(),
                post_mountinfo: RefCell::new(post.to_string()),
                mount_setattr_res: Ok(()),
                remount_calls: RefCell::new(Vec::new()),
                fail_remount_on: None,
                fail_statvfs_on: None,
                fail_write_check_on: None,
                fail_read_count: None,
                read_counter: RefCell::new(0),
            }
        }
    }

    impl MountOps for MockMountOps {
        fn read_mountinfo(&self) -> Result<String, LauncherError> {
            let mut cnt = self.read_counter.borrow_mut();
            *cnt += 1;
            if self.fail_read_count == Some(*cnt) {
                return Err(LauncherError::RootfsAssembly(
                    "Injected mountinfo enumeration failure".to_string(),
                ));
            }
            if *cnt == 1 {
                Ok(self.pre_mountinfo.clone())
            } else {
                Ok(self.post_mountinfo.borrow().clone())
            }
        }

        fn mount_setattr_ro(
            &self,
            _target: &Path,
            _recursive: bool,
            _nodev: bool,
        ) -> Result<(), (i32, String)> {
            self.mount_setattr_res.clone()
        }

        fn remount_bind_single(
            &self,
            target: &Path,
            flags: libc::c_ulong,
        ) -> Result<(), LauncherError> {
            assert_eq!(
                flags & libc::MS_REC,
                0,
                "MS_REC must NEVER be passed to MS_BIND | MS_REMOUNT"
            );
            self.remount_calls
                .borrow_mut()
                .push((target.to_path_buf(), flags));
            if self.fail_remount_on.as_deref() == Some(target) {
                return Err(LauncherError::RootfsAssembly(format!(
                    "Injected remount failure on {}",
                    target.display()
                )));
            }
            Ok(())
        }

        fn verify_statvfs(
            &self,
            target: &Path,
            _expect_nodev: bool,
            _expect_noexec: bool,
            _expect_nosymfollow: bool,
        ) -> Result<(), LauncherError> {
            if self.fail_statvfs_on.as_deref() == Some(target) {
                return Err(LauncherError::RootfsAssembly(format!(
                    "Injected statvfs verification failure on {}",
                    target.display()
                )));
            }
            Ok(())
        }

        fn verify_write_rejected(&self, target: &Path) -> Result<(), LauncherError> {
            if self.fail_write_check_on.as_deref() == Some(target) {
                return Err(LauncherError::RootfsAssembly(format!(
                    "Injected write rejection failure on {}",
                    target.display()
                )));
            }
            Ok(())
        }
    }

    #[test]
    fn test_decode_mountinfo_escapes_and_rejects_malformed() {
        let p = decode_mountinfo_path(r"/app/dir\040name\011tab\012nl\134slash").unwrap();
        assert_eq!(p, PathBuf::from("/app/dir name\ttab\nnl\\slash"));

        assert!(decode_mountinfo_path(r"/app/bad\999").is_err());
        assert!(decode_mountinfo_path(r"/app/trunc\04").is_err());
        assert!(decode_mountinfo_path(r"/app/nul\000byte").is_err());
    }

    #[test]
    fn test_component_boundary_matching_and_stacked_detection() {
        let mi = "\
10 1 0:1 / /sandbox/usr rw,relatime - tmpfs tmpfs rw
11 10 0:2 / /sandbox/usr/lib rw,noexec,noatime,nosymfollow - tmpfs tmpfs rw
12 1 0:3 / /sandbox/usr2 rw,relatime - tmpfs tmpfs rw
";
        let entries = parse_mountinfo(mi).unwrap();
        let sub = enumerate_subtree_mounts(&entries, Path::new("/sandbox/usr"), true).unwrap();
        assert_eq!(sub.len(), 2);
        assert!(sub
            .iter()
            .all(|e| e.mount_point != Path::new("/sandbox/usr2")));

        // Stacked duplicate mountpoint must fail closed
        let stacked_mi = "\
10 1 0:1 / /sandbox/app rw,relatime - tmpfs tmpfs rw
11 10 0:2 / /sandbox/app/sub rw,relatime - tmpfs tmpfs rw
12 11 0:3 / /sandbox/app/sub rw,noexec,relatime - tmpfs tmpfs rw
";
        let stacked_entries = parse_mountinfo(stacked_mi).unwrap();
        let err = enumerate_subtree_mounts(&stacked_entries, Path::new("/sandbox/app"), true)
            .unwrap_err();
        assert!(err.to_string().contains("stacked"));
    }

    #[test]
    fn test_unknown_and_misplaced_mount_options_fail_closed() {
        let idmapped = "10 1 0:1 / /sandbox/app rw,relatime,idmapped - tmpfs tmpfs rw\n";
        let err = parse_mountinfo(idmapped).unwrap_err();
        assert!(err.to_string().contains("Unknown or unpreservable"));

        // Superblock flags must not be accepted in Field 6 per-mount options
        for sb_flag in ["sync", "dirsync", "mand", "lazytime"] {
            let line = format!("10 1 0:1 / /sandbox/app rw,relatime,{sb_flag} - tmpfs tmpfs rw\n");
            let err = parse_mountinfo(&line).unwrap_err();
            assert!(
                err.to_string().contains("Unknown or unpreservable"),
                "Expected Field 6 rejection for superblock flag {sb_flag}: {err}"
            );
        }
    }

    #[test]
    fn test_superblock_options_separated_from_per_mount_remount_flags() {
        const MS_SYNCHRONOUS: libc::c_ulong = 16;
        const MS_MANDLOCK: libc::c_ulong = 64;
        const MS_DIRSYNC: libc::c_ulong = 128;
        const MS_LAZYTIME: libc::c_ulong = 1 << 25;

        let pre = "\
10 1 0:1 / /sandbox/app rw,relatime - ext4 /dev/sda1 rw,sync,dirsync,mand,lazytime
11 10 0:2 / /sandbox/app/sub rw,noexec,noatime,nosymfollow - tmpfs tmpfs rw,lazytime,size=1024k
";
        let post = "\
10 1 0:1 / /sandbox/app ro,nosuid,nodev,relatime - ext4 /dev/sda1 rw,sync,dirsync,mand,lazytime
11 10 0:2 / /sandbox/app/sub ro,nosuid,nodev,noexec,noatime,nosymfollow - tmpfs tmpfs rw,lazytime,size=1024k
";
        let entries = parse_mountinfo(pre).unwrap();
        assert!(entries[0].super_options.synchronous);
        assert!(entries[0].super_options.dirsync);
        assert!(entries[0].super_options.mandlock);
        assert!(entries[0].super_options.lazytime);
        assert_eq!(
            entries[0].super_options.raw,
            "rw,sync,dirsync,mand,lazytime"
        );
        assert!(entries[1].super_options.lazytime);
        assert!(!entries[1].super_options.synchronous);

        let mut ops = MockMountOps::new(pre, post);
        ops.mount_setattr_res = Err((libc::ENOSYS, "ENOSYS".to_string()));
        apply_ro_bind_subtree(&ops, Path::new("/sandbox/app"), true, true, true, false).unwrap();

        let calls = ops.remount_calls.borrow();
        assert_eq!(calls.len(), 2);
        for (_path, flags) in calls.iter() {
            assert_eq!(
                flags & (MS_SYNCHRONOUS | MS_DIRSYNC | MS_MANDLOCK | MS_LAZYTIME),
                0,
                "Superblock flags must never be emitted in MS_BIND | MS_REMOUNT flags: 0x{flags:x}"
            );
            assert_eq!(flags & libc::MS_REC, 0);
        }

        // Verify post-modification superblock option mutation fails closed
        let post_sb_changed = "\
10 1 0:1 / /sandbox/app ro,nosuid,nodev,relatime - ext4 /dev/sda1 rw,dirsync,mand,lazytime
11 10 0:2 / /sandbox/app/sub ro,nosuid,nodev,noexec,noatime,nosymfollow - tmpfs tmpfs rw,lazytime,size=1024k
";
        let mut ops_sb_changed = MockMountOps::new(pre, post_sb_changed);
        ops_sb_changed.mount_setattr_res = Err((libc::ENOSYS, "ENOSYS".to_string()));
        let err = apply_ro_bind_subtree(
            &ops_sb_changed,
            Path::new("/sandbox/app"),
            true,
            true,
            true,
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("Superblock options changed"));
    }

    #[test]
    fn test_mount_setattr_unexpected_error_does_not_fallback() {
        let pre = "10 1 0:1 / /sandbox/app rw,relatime - tmpfs tmpfs rw\n";
        let mut ops = MockMountOps::new(pre, pre);
        ops.mount_setattr_res = Err((libc::EPERM, "mount_setattr EPERM".to_string()));
        let err = apply_ro_bind_subtree(&ops, Path::new("/sandbox/app"), true, true, true, false)
            .unwrap_err();
        assert!(err.to_string().contains("EPERM"));
        assert!(ops.remount_calls.borrow().is_empty());
    }

    #[test]
    fn test_enosys_fallback_individually_remounts_and_preserves_flags_without_ms_rec() {
        let pre = "\
10 1 0:1 / /sandbox/app rw,relatime - tmpfs tmpfs rw
11 10 0:2 / /sandbox/app/sub\\040dir rw,noexec,nodiratime,noatime,nosymfollow - tmpfs tmpfs rw
";
        let post = "\
10 1 0:1 / /sandbox/app ro,nosuid,nodev,relatime - tmpfs tmpfs rw
11 10 0:2 / /sandbox/app/sub\\040dir ro,nosuid,nodev,noexec,nodiratime,noatime,nosymfollow - tmpfs tmpfs rw
";
        let mut ops = MockMountOps::new(pre, post);
        ops.mount_setattr_res = Err((libc::ENOSYS, "ENOSYS".to_string()));

        apply_ro_bind_subtree(&ops, Path::new("/sandbox/app"), true, true, true, false).unwrap();

        let calls = ops.remount_calls.borrow();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, PathBuf::from("/sandbox/app"));
        assert_eq!(calls[1].0, PathBuf::from("/sandbox/app/sub dir"));

        let child_flags = calls[1].1;
        assert_ne!(child_flags & libc::MS_BIND, 0);
        assert_ne!(child_flags & libc::MS_REMOUNT, 0);
        assert_ne!(child_flags & libc::MS_RDONLY, 0);
        assert_ne!(child_flags & libc::MS_NOSUID, 0);
        assert_ne!(child_flags & libc::MS_NODEV, 0);
        assert_ne!(child_flags & libc::MS_NOEXEC, 0);
        assert_ne!(child_flags & MS_NOSYMFOLLOW_FLAG, 0);
        assert_ne!(child_flags & MS_NOATIME_FLAG, 0);
        assert_ne!(child_flags & MS_NODIRATIME_FLAG, 0);
        assert_eq!(child_flags & libc::MS_REC, 0);
    }

    #[test]
    fn test_failure_injections_enumeration_remount_verification_and_tree_mutation() {
        let pre = "\
10 1 0:1 / /sandbox/app rw,relatime - tmpfs tmpfs rw
11 10 0:2 / /sandbox/app/sub rw,noexec,noatime,nosymfollow - tmpfs tmpfs rw
";
        let post_ok = "\
10 1 0:1 / /sandbox/app ro,nosuid,nodev,relatime - tmpfs tmpfs rw
11 10 0:2 / /sandbox/app/sub ro,nosuid,nodev,noexec,noatime,nosymfollow - tmpfs tmpfs rw
";

        // 1. Enumeration failure
        let mut ops_enum = MockMountOps::new(pre, post_ok);
        ops_enum.fail_read_count = Some(1);
        assert!(apply_ro_bind_subtree(
            &ops_enum,
            Path::new("/sandbox/app"),
            true,
            true,
            true,
            true
        )
        .is_err());

        // 2. Remount failure on child mount
        let mut ops_remount = MockMountOps::new(pre, post_ok);
        ops_remount.mount_setattr_res = Err((libc::ENOSYS, "ENOSYS".to_string()));
        ops_remount.fail_remount_on = Some(PathBuf::from("/sandbox/app/sub"));
        assert!(apply_ro_bind_subtree(
            &ops_remount,
            Path::new("/sandbox/app"),
            true,
            true,
            true,
            false
        )
        .is_err());

        // 3. Statvfs verification failure
        let mut ops_statvfs = MockMountOps::new(pre, post_ok);
        ops_statvfs.fail_statvfs_on = Some(PathBuf::from("/sandbox/app/sub"));
        assert!(apply_ro_bind_subtree(
            &ops_statvfs,
            Path::new("/sandbox/app"),
            true,
            true,
            true,
            false
        )
        .is_err());

        // 4. Write rejection verification failure
        let mut ops_write = MockMountOps::new(pre, post_ok);
        ops_write.fail_write_check_on = Some(PathBuf::from("/sandbox/app/sub"));
        assert!(apply_ro_bind_subtree(
            &ops_write,
            Path::new("/sandbox/app"),
            true,
            true,
            true,
            false
        )
        .is_err());

        // 5. Preserved flag weakened (noexec dropped) in post mountinfo
        let post_weakened = "\
10 1 0:1 / /sandbox/app ro,nosuid,nodev,relatime - tmpfs tmpfs rw
11 10 0:2 / /sandbox/app/sub ro,nosuid,nodev,noatime,nosymfollow - tmpfs tmpfs rw
";
        let ops_weak = MockMountOps::new(pre, post_weakened);
        assert!(apply_ro_bind_subtree(
            &ops_weak,
            Path::new("/sandbox/app"),
            true,
            true,
            true,
            false
        )
        .is_err());

        // 6. Mount-tree mutation / missing mount ID / new child mount appeared
        let post_missing_id = "\
10 1 0:1 / /sandbox/app ro,nosuid,nodev,relatime - tmpfs tmpfs rw
99 10 0:2 / /sandbox/app/sub ro,nosuid,nodev,noexec,noatime,nosymfollow - tmpfs tmpfs rw
";
        let ops_mutated = MockMountOps::new(pre, post_missing_id);
        let err = apply_ro_bind_subtree(
            &ops_mutated,
            Path::new("/sandbox/app"),
            true,
            true,
            true,
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("missing from post-modification"));
    }

    fn minimal_valid_elf64_so() -> Vec<u8> {
        let mut buf = vec![0u8; 120];
        buf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        buf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        buf[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        buf
    }

    fn make_bundle_temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "aurora-rootfs-bundle-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let worker = root.join("worker");
        fs::create_dir_all(&worker).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&worker, fs::Permissions::from_mode(0o755)).unwrap();
        for name in REQUIRED_WORKER_BUNDLE_FILES {
            let p = worker.join(name);
            if name == "aurora_seal.so" {
                fs::write(&p, minimal_valid_elf64_so()).unwrap();
            } else {
                fs::write(&p, b"# stub\n").unwrap();
            }
            fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        }
        root
    }

    #[test]
    fn test_bundle_validation_accepts_valid_minimal_and_rejects_defects() {
        let euid = unsafe { libc::geteuid() };

        // 1. Valid minimal bundle succeeds
        let ok_root = make_bundle_temp_dir("ok");
        let pinned = validate_and_pin_worker_bundle(&ok_root, euid).unwrap();
        assert!(pinned.worker_dir_fd.as_raw_fd() >= 20);
        for f in &pinned.file_fds {
            assert!(f.as_raw_fd() >= 20);
        }
        drop(pinned);
        let _ = fs::remove_dir_all(&ok_root);

        // 2. Missing each required file fails closed
        for missing in REQUIRED_WORKER_BUNDLE_FILES {
            let root = make_bundle_temp_dir("missing");
            fs::remove_file(root.join("worker").join(missing)).unwrap();
            let err = validate_and_pin_worker_bundle(&root, euid).unwrap_err();
            assert!(
                err.to_string().contains("missing") || err.to_string().contains("Untrusted"),
                "Unexpected err for missing {missing}: {err}"
            );
            let _ = fs::remove_dir_all(&root);
        }

        // 3. Symlinked directory and symlinked file fail closed
        let sym_root = make_bundle_temp_dir("sym");
        let real_worker = sym_root.join("real_worker");
        fs::rename(sym_root.join("worker"), &real_worker).unwrap();
        symlink(&real_worker, sym_root.join("worker")).unwrap();
        let err_sym_dir = validate_and_pin_worker_bundle(&sym_root, euid).unwrap_err();
        assert!(err_sym_dir.to_string().contains("symlink"));
        let _ = fs::remove_dir_all(&sym_root);

        let sym_file_root = make_bundle_temp_dir("symfile");
        let boot_p = sym_file_root.join("worker/bootstrap.py");
        fs::remove_file(&boot_p).unwrap();
        symlink(sym_file_root.join("worker/main.py"), &boot_p).unwrap();
        let err_sym_file = validate_and_pin_worker_bundle(&sym_file_root, euid).unwrap_err();
        assert!(err_sym_file.to_string().contains("symlink"));
        let _ = fs::remove_dir_all(&sym_file_root);

        // 4. Wrong file type (directory instead of regular file)
        let dir_file_root = make_bundle_temp_dir("wrongtype");
        let proto_p = dir_file_root.join("worker/protocol.py");
        fs::remove_file(&proto_p).unwrap();
        fs::create_dir(&proto_p).unwrap();
        let err_type = validate_and_pin_worker_bundle(&dir_file_root, euid).unwrap_err();
        assert!(err_type.to_string().contains("directory"));
        let _ = fs::remove_dir_all(&dir_file_root);

        // 5. Group/world writable permissions on file, worker dir, app_dir, and non-sticky parent
        let perm_root = make_bundle_temp_dir("perms");
        let main_p = perm_root.join("worker/main.py");
        fs::set_permissions(&main_p, fs::Permissions::from_mode(0o664)).unwrap();
        assert!(validate_and_pin_worker_bundle(&perm_root, euid)
            .unwrap_err()
            .to_string()
            .contains("write permission"));
        fs::set_permissions(&main_p, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(perm_root.join("worker"), fs::Permissions::from_mode(0o775)).unwrap();
        assert!(validate_and_pin_worker_bundle(&perm_root, euid)
            .unwrap_err()
            .to_string()
            .contains("write permission"));
        fs::set_permissions(perm_root.join("worker"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&perm_root, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(validate_and_pin_worker_bundle(&perm_root, euid)
            .unwrap_err()
            .to_string()
            .contains("write permission"));
        let _ = fs::remove_dir_all(&perm_root);

        // 6. Untrusted ownership check
        let mut fake_stat: libc::stat = unsafe { mem::zeroed() };
        fake_stat.st_mode = libc::S_IFDIR | 0o755;
        fake_stat.st_uid = euid.saturating_add(999);
        assert!(
            check_trusted_dir_stat(&fake_stat, euid, false, false, "/untrusted")
                .unwrap_err()
                .to_string()
                .contains("Untrusted ownership")
        );
        assert!(
            check_trusted_dir_stat(&fake_stat, euid, true, false, "/usr/lib/aurora-ai")
                .unwrap_err()
                .to_string()
                .contains("expected 0 (root)")
        );
    }

    #[test]
    fn test_elf64_shared_object_validation_and_toctou_resistance() {
        let euid = unsafe { libc::geteuid() };
        let root = make_bundle_temp_dir("elf_toctou");
        let seal_p = root.join("worker/aurora_seal.so");

        // 1. Empty aurora_seal.so rejected
        fs::write(&seal_p, b"").unwrap();
        assert!(validate_and_pin_worker_bundle(&root, euid).is_err());

        // 2. Truncated ELF header / truncated phdr rejected
        let mut trunc = minimal_valid_elf64_so();
        trunc.truncate(80); // smaller than phoff(64) + 56 = 120
        fs::write(&seal_p, &trunc).unwrap();
        assert!(validate_and_pin_worker_bundle(&root, euid)
            .unwrap_err()
            .to_string()
            .contains("truncated"));

        // 3. Malformed ELF magic rejected
        let mut bad_magic = minimal_valid_elf64_so();
        bad_magic[0] = b'X';
        fs::write(&seal_p, &bad_magic).unwrap();
        assert!(validate_and_pin_worker_bundle(&root, euid)
            .unwrap_err()
            .to_string()
            .contains("magic"));

        // 4. Wrong architecture (EM_AARCH64 = 183) and wrong e_type (ET_EXEC = 2) rejected
        let mut wrong_arch = minimal_valid_elf64_so();
        wrong_arch[18..20].copy_from_slice(&183u16.to_le_bytes());
        fs::write(&seal_p, &wrong_arch).unwrap();
        assert!(validate_and_pin_worker_bundle(&root, euid)
            .unwrap_err()
            .to_string()
            .contains("EM_X86_64"));

        let mut wrong_type = minimal_valid_elf64_so();
        wrong_type[16..18].copy_from_slice(&2u16.to_le_bytes());
        fs::write(&seal_p, &wrong_type).unwrap();
        assert!(validate_and_pin_worker_bundle(&root, euid)
            .unwrap_err()
            .to_string()
            .contains("ET_DYN"));

        // 5. TOCTOU resistance: restore valid bundle, pin it, then swap worker dir or file
        fs::write(&seal_p, minimal_valid_elf64_so()).unwrap();
        let pinned = validate_and_pin_worker_bundle(&root, euid).unwrap();
        assert!(repin_and_verify_in_mount_ns(&root, &pinned).is_ok());

        // Swap a required file with a newly created file between pin and mount repin
        let boot_p = root.join("worker/bootstrap.py");
        fs::remove_file(&boot_p).unwrap();
        fs::write(&boot_p, b"# replaced!\n").unwrap();
        fs::set_permissions(&boot_p, fs::Permissions::from_mode(0o644)).unwrap();
        let err_swap_file = repin_and_verify_in_mount_ns(&root, &pinned).unwrap_err();
        assert!(
            err_swap_file.to_string().contains("TOCTOU mismatch"),
            "got: {err_swap_file}"
        );

        // Swap entire worker directory with a fresh directory
        let old_worker = root.join("worker_old");
        fs::rename(root.join("worker"), &old_worker).unwrap();
        fs::create_dir(root.join("worker")).unwrap();
        fs::set_permissions(root.join("worker"), fs::Permissions::from_mode(0o755)).unwrap();
        let err_swap_dir = repin_and_verify_in_mount_ns(&root, &pinned).unwrap_err();
        assert!(
            err_swap_dir.to_string().contains("TOCTOU mismatch"),
            "got: {err_swap_dir}"
        );

        drop(pinned);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_bundle_allowlist_rejects_unapproved_entries() {
        let euid = unsafe { libc::geteuid() };

        // Exact 5 approved files pass
        let ok_root = make_bundle_temp_dir("allowlist-ok");
        let pinned = validate_and_pin_worker_bundle(&ok_root, euid).unwrap();
        drop(pinned);
        let _ = fs::remove_dir_all(&ok_root);

        // Any extra file, bytecode artifact, source file, test file, or directory is rejected
        for extra in [
            "test_worker.py",
            "aurora_seal.c",
            "Makefile",
            "bootstrap.pyc",
            "notes.txt",
        ] {
            let root = make_bundle_temp_dir("allowlist-extra-file");
            let extra_p = root.join("worker").join(extra);
            fs::write(&extra_p, b"unapproved\n").unwrap();
            fs::set_permissions(&extra_p, fs::Permissions::from_mode(0o644)).unwrap();
            let err = validate_and_pin_worker_bundle(&root, euid).unwrap_err();
            assert!(
                err.to_string().contains("Unapproved entry"),
                "Expected Unapproved entry for {extra}, got: {err}"
            );
            let _ = fs::remove_dir_all(&root);
        }

        for extra_dir in ["__pycache__", "subdir"] {
            let root = make_bundle_temp_dir("allowlist-extra-dir");
            let d = root.join("worker").join(extra_dir);
            fs::create_dir(&d).unwrap();
            fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
            let err = validate_and_pin_worker_bundle(&root, euid).unwrap_err();
            assert!(
                err.to_string().contains("Unapproved entry"),
                "Expected Unapproved entry for {extra_dir}, got: {err}"
            );
            let _ = fs::remove_dir_all(&root);
        }

        // Unapproved symlink inside worker dir is rejected
        let sym_root = make_bundle_temp_dir("allowlist-extra-sym");
        symlink(
            sym_root.join("worker/main.py"),
            sym_root.join("worker/extra_link.py"),
        )
        .unwrap();
        let err_sym = validate_and_pin_worker_bundle(&sym_root, euid).unwrap_err();
        assert!(err_sym.to_string().contains("Unapproved entry"));
        let _ = fs::remove_dir_all(&sym_root);
    }

    #[test]
    fn test_open_file_nofollow_rejects_special_files_promptly() {
        use std::os::unix::net::UnixListener;

        let euid = unsafe { libc::geteuid() };

        // 1. FIFO (must fail promptly without writer and without blocking)
        let fifo_root = make_bundle_temp_dir("fifo");
        let fifo_p = fifo_root.join("worker/protocol.py");
        fs::remove_file(&fifo_p).unwrap();
        let fifo_c = CString::new(fifo_p.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o644) }, 0);
        let err_fifo = validate_and_pin_worker_bundle(&fifo_root, euid).unwrap_err();
        assert!(
            err_fifo.to_string().contains("FIFO"),
            "Expected FIFO rejection, got: {err_fifo}"
        );
        let _ = fs::remove_dir_all(&fifo_root);

        // 2. Unix domain socket
        let sock_root = make_bundle_temp_dir("sock");
        let sock_p = sock_root.join("worker/protocol.py");
        fs::remove_file(&sock_p).unwrap();
        let _listener = UnixListener::bind(&sock_p).unwrap();
        fs::set_permissions(&sock_p, fs::Permissions::from_mode(0o644)).unwrap();
        let err_sock = validate_and_pin_worker_bundle(&sock_root, euid).unwrap_err();
        assert!(
            err_sock.to_string().contains("socket"),
            "Expected socket rejection, got: {err_sock}"
        );
        drop(_listener);
        let _ = fs::remove_dir_all(&sock_root);

        // 3. Directory and Symlink via open_file_nofollow
        let dir_root = make_bundle_temp_dir("dir-special");
        let dir_p = dir_root.join("worker/main.py");
        fs::remove_file(&dir_p).unwrap();
        fs::create_dir(&dir_p).unwrap();
        fs::set_permissions(&dir_p, fs::Permissions::from_mode(0o755)).unwrap();
        let err_dir = validate_and_pin_worker_bundle(&dir_root, euid).unwrap_err();
        assert!(
            err_dir.to_string().contains("directory"),
            "Expected directory rejection, got: {err_dir}"
        );
        let _ = fs::remove_dir_all(&dir_root);

        let sym_root = make_bundle_temp_dir("sym-special");
        let sym_p = sym_root.join("worker/main.py");
        fs::remove_file(&sym_p).unwrap();
        symlink(sym_root.join("worker/bootstrap.py"), &sym_p).unwrap();
        let err_sym = validate_and_pin_worker_bundle(&sym_root, euid).unwrap_err();
        assert!(
            err_sym.to_string().contains("symlink"),
            "Expected symlink rejection, got: {err_sym}"
        );
        let _ = fs::remove_dir_all(&sym_root);

        // 4. Real character device (/dev/null) via O_PATH + fstat inspection
        let dev_c = CString::new("/dev").unwrap();
        let dev_fd = open_dir_nofollow(None, &dev_c, "/dev").unwrap();
        let null_c = CString::new("null").unwrap();
        let err_chr = open_file_nofollow(dev_fd.as_raw_fd(), &null_c, "/dev/null").unwrap_err();
        assert!(
            err_chr.to_string().contains("character device"),
            "Expected character device rejection, got: {err_chr}"
        );

        // 5. Block device: test real /dev/loop0 if present (O_PATH succeeds even without read perms),
        //    and always verify reject_if_not_regular_file on S_IFBLK.
        if Path::new("/dev/loop0").exists() {
            let loop_c = CString::new("loop0").unwrap();
            let err_blk =
                open_file_nofollow(dev_fd.as_raw_fd(), &loop_c, "/dev/loop0").unwrap_err();
            assert!(
                err_blk.to_string().contains("block device"),
                "Expected block device rejection, got: {err_blk}"
            );
        }
        for (mode, expected) in [
            (libc::S_IFIFO | 0o644, "FIFO"),
            (libc::S_IFSOCK | 0o644, "socket"),
            (libc::S_IFCHR | 0o644, "character device"),
            (libc::S_IFBLK | 0o644, "block device"),
            (libc::S_IFDIR | 0o755, "directory"),
            (libc::S_IFLNK | 0o777, "symlink"),
        ] {
            let mut st: libc::stat = unsafe { mem::zeroed() };
            st.st_mode = mode;
            let err = reject_if_not_regular_file(&st, "/synthetic").unwrap_err();
            assert!(
                err.to_string().contains(expected),
                "Expected '{expected}', got: {err}"
            );
        }
    }

    #[test]
    fn test_canonical_production_bundle_enforces_root_ownership_vs_dev_staging() {
        assert!(is_canonical_production_app_dir(Path::new(
            "/usr/lib/aurora-ai"
        )));
        assert!(is_canonical_production_app_dir(Path::new(
            "/usr/lib/aurora-ai/"
        )));
        assert!(!is_canonical_production_app_dir(Path::new(
            "/tmp/dev-aurora-ai"
        )));

        let euid = unsafe { libc::geteuid() };
        let dev_root = make_bundle_temp_dir("canon-ownership");
        if euid != 0 {
            // Development staging policy permits caller UID (`trusted_uid`)
            let pinned = validate_and_pin_worker_bundle(&dev_root, euid).unwrap();
            drop(pinned);

            // Canonical production policy rejects sticky world-writable parents such as `/tmp`
            let err_tmp =
                validate_and_pin_worker_bundle_with_policy(&dev_root, euid, true).unwrap_err();
            assert!(
                err_tmp.to_string().contains("write permission"),
                "Expected sticky parent rejection under canonical policy, got: {err_tmp}"
            );

            // Non-root directory under workspace is rejected strictly when require_root_owner = true
            let manifest_meta = fs::metadata(env!("CARGO_MANIFEST_DIR")).unwrap();
            if manifest_meta.uid() != 0 {
                let err_ws = validate_and_pin_worker_bundle_with_policy(
                    Path::new(env!("CARGO_MANIFEST_DIR")),
                    euid,
                    true,
                )
                .unwrap_err();
                assert!(
                    err_ws.to_string().contains("expected 0 (root)"),
                    "Expected strict root ownership failure, got: {err_ws}"
                );
            }
        }

        // Verify directory, regular file, and sticky-parent checks for canonical vs dev policies
        let mut nonroot_dir: libc::stat = unsafe { mem::zeroed() };
        nonroot_dir.st_mode = libc::S_IFDIR | 0o755;
        nonroot_dir.st_uid = 1000;
        let err_dir =
            check_trusted_dir_stat(&nonroot_dir, 1000, true, true, "/usr/lib/aurora-ai/worker")
                .unwrap_err();
        assert!(err_dir.to_string().contains("expected 0 (root)"));
        assert!(
            check_trusted_dir_stat(&nonroot_dir, 1000, false, false, "/tmp/dev/worker").is_ok()
        );

        let mut nonroot_file: libc::stat = unsafe { mem::zeroed() };
        nonroot_file.st_mode = libc::S_IFREG | 0o644;
        nonroot_file.st_uid = 1000;
        nonroot_file.st_size = 64;
        let err_file = check_trusted_file_stat(
            &nonroot_file,
            1000,
            true,
            "/usr/lib/aurora-ai/worker/bootstrap.py",
        )
        .unwrap_err();
        assert!(err_file.to_string().contains("expected 0 (root)"));
        assert!(check_trusted_file_stat(
            &nonroot_file,
            1000,
            false,
            "/tmp/dev/worker/bootstrap.py"
        )
        .is_ok());

        let mut sticky_root_dir: libc::stat = unsafe { mem::zeroed() };
        sticky_root_dir.st_mode = libc::S_IFDIR | libc::S_ISVTX | 0o1777;
        sticky_root_dir.st_uid = 0;
        // Canonical path forbids sticky world-writable parents; dev staging permits `/tmp`
        assert!(check_trusted_dir_stat(&sticky_root_dir, 1000, true, true, "/usr/lib").is_err());
        assert!(check_trusted_dir_stat(&sticky_root_dir, 1000, false, true, "/tmp").is_ok());

        let _ = fs::remove_dir_all(&dev_root);
    }
}
