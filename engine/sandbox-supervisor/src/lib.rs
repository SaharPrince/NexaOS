//! Fail-closed launch authorization boundary for NexaOS.
//!
//! This crate intentionally does not spawn processes. A launch permit can only
//! be issued by an in-crate backend after it returns a complete enforcement
//! receipt. The current Linux backend is unavailable and always blocks launch.
//! This prevents callers from treating a validated policy or detected tool as
//! proof that kernel isolation is active.

use std::path::{Path, PathBuf};

/// Fixed in-sandbox location for the pinned application executable.
pub const SANDBOX_EXECUTABLE_PATH: &str = "/tmp/nexa-app/program.exe";

/// Close every inherited descriptor above stdin/stdout/stderr.
/// There is deliberately no /proc fallback: if close_range is unavailable,
/// the helper must refuse to reach READY or exec the runtime.
#[cfg(target_os = "linux")]
pub fn close_unapproved_descriptors() -> Result<(), GateError> {
    let result =
        unsafe { libc::syscall(libc::SYS_close_range as libc::c_long, 3u32, u32::MAX, 0u32) };
    if result != 0 {
        return Err(GateError::DescriptorHandoffFailed);
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn close_unapproved_descriptors() -> Result<(), GateError> {
    Err(GateError::BackendUnavailable)
}

/// Apply the mandatory Landlock filesystem policy from a dedicated, single-threaded
/// launcher helper immediately before exec. This must not run in the supervisor.
#[cfg(target_os = "linux")]
pub fn enforce_landlock_filesystem_policy() -> Result<(), GateError> {
    use landlock::{
        Access, AccessFs, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset, RulesetAttr,
        RulesetCreatedAttr, RulesetStatus, ABI,
    };

    // Landlock restrict_self() applies to the calling thread. Requiring exactly
    // one thread makes the subsequent exec inherit the only restricted thread.
    let task_count = std::fs::read_dir("/proc/self/task")
        .map_err(|_| GateError::LandlockEnforcementFailed)?
        .count();
    if task_count != 1 {
        return Err(GateError::LandlockEnforcementFailed);
    }

    // These paths are part of the fixed Bubblewrap layout, not caller input.
    for path in [Path::new("/home/nexa"), Path::new("/tmp")] {
        let metadata =
            std::fs::symlink_metadata(path).map_err(|_| GateError::LandlockEnforcementFailed)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(GateError::LandlockEnforcementFailed);
        }
    }

    // ABI V5 is the minimum: it includes cross-directory reference,
    // truncation, and device-ioctl rights in addition to basic file access.
    // HardRequirement rejects kernels that cannot enforce every selected bit.
    let abi = ABI::V5;
    let read_execute = AccessFs::from_read(abi) | AccessFs::Execute;
    let private_write = AccessFs::WriteFile
        | AccessFs::RemoveDir
        | AccessFs::RemoveFile
        | AccessFs::MakeDir
        | AccessFs::MakeReg
        | AccessFs::MakeSock
        | AccessFs::MakeFifo
        | AccessFs::MakeSym
        | AccessFs::Refer
        | AccessFs::Truncate;
    let status = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(abi))
        .map_err(|_| GateError::LandlockEnforcementFailed)?
        .create()
        .map_err(|_| GateError::LandlockEnforcementFailed)?
        .no_new_privs(true)
        .add_rule(PathBeneath::new(
            PathFd::new("/").map_err(|_| GateError::LandlockEnforcementFailed)?,
            read_execute,
        ))
        .map_err(|_| GateError::LandlockEnforcementFailed)?
        .add_rule(PathBeneath::new(
            PathFd::new("/home/nexa").map_err(|_| GateError::LandlockEnforcementFailed)?,
            private_write,
        ))
        .map_err(|_| GateError::LandlockEnforcementFailed)?
        .add_rule(PathBeneath::new(
            PathFd::new("/tmp").map_err(|_| GateError::LandlockEnforcementFailed)?,
            private_write,
        ))
        .map_err(|_| GateError::LandlockEnforcementFailed)?
        .restrict_self()
        .map_err(|_| GateError::LandlockEnforcementFailed)?;

    if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
        return Err(GateError::LandlockEnforcementFailed);
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn enforce_landlock_filesystem_policy() -> Result<(), GateError> {
    Err(GateError::BackendUnavailable)
}

/// Load the reviewed baseline seccomp filter in the dedicated single-threaded
/// helper before it execs Wine. The default action remains Allow for compatibility;
/// high-risk kernel interfaces are explicitly denied with EPERM. This is a
/// defense-in-depth denylist, not a strict syscall allowlist.
#[cfg(target_os = "linux")]
pub fn enforce_seccomp_syscall_policy() -> Result<(), GateError> {
    use libseccomp::{
        ScmpAction, ScmpArch, ScmpArgCompare, ScmpCompareOp, ScmpFilterContext, ScmpSyscall,
    };

    let task_count = std::fs::read_dir("/proc/self/task")
        .map_err(|_| GateError::SeccompEnforcementFailed)?
        .count();
    if task_count != 1 {
        return Err(GateError::SeccompEnforcementFailed);
    }

    const DENIED_SYSCALLS: &[&str] = &[
        "ptrace",
        "process_vm_readv",
        "process_vm_writev",
        "bpf",
        "perf_event_open",
        "userfaultfd",
        "io_uring_setup",
        "io_uring_enter",
        "io_uring_register",
        "open_by_handle_at",
        "name_to_handle_at",
        "mount",
        "umount2",
        "pivot_root",
        "chroot",
        "setns",
        "unshare",
        "open_tree",
        "move_mount",
        "fsopen",
        "fsconfig",
        "fsmount",
        "fspick",
        "mount_setattr",
        "kexec_load",
        "kexec_file_load",
        "init_module",
        "finit_module",
        "delete_module",
        "reboot",
        "swapon",
        "swapoff",
        "acct",
        "iopl",
        "ioperm",
        "keyctl",
        "add_key",
        "request_key",
        "fanotify_init",
    ];

    // The helper and packaged Wine host binaries currently support only the
    // kernel's native Linux syscall ABI. PE32 support is a separate Wine/PE
    // compatibility question and does not authorize a 32-bit Linux compat ABI.
    // A future compat ABI must be added before any rules and receive the full
    // deny policy plus dedicated integration tests.
    let mut filter = ScmpFilterContext::new(ScmpAction::Allow)
        .map_err(|_| GateError::SeccompEnforcementFailed)?;
    filter
        .set_act_badarch(ScmpAction::KillProcess)
        .map_err(|_| GateError::SeccompEnforcementFailed)?;
    if !filter
        .is_arch_present(ScmpArch::Native)
        .map_err(|_| GateError::SeccompEnforcementFailed)?
    {
        return Err(GateError::SeccompEnforcementFailed);
    }
    filter
        .set_ctl_nnp(true)
        .map_err(|_| GateError::SeccompEnforcementFailed)?;
    filter
        .set_ctl_optimize(2)
        .map_err(|_| GateError::SeccompEnforcementFailed)?;

    for name in DENIED_SYSCALLS {
        let syscall =
            ScmpSyscall::from_name(name).map_err(|_| GateError::SeccompEnforcementFailed)?;
        filter
            .add_rule(ScmpAction::Errno(libc::EPERM), syscall)
            .map_err(|_| GateError::SeccompEnforcementFailed)?;
    }

    // Block attempts to create nested namespaces through clone flags as well
    // as the direct unshare/setns interfaces. Wine's ordinary thread/process
    // creation remains available when no CLONE_NEW* flag is present.
    let clone = ScmpSyscall::from_name("clone").map_err(|_| GateError::SeccompEnforcementFailed)?;
    let namespace_flags = [
        libc::CLONE_NEWCGROUP as u64,
        libc::CLONE_NEWIPC as u64,
        libc::CLONE_NEWNET as u64,
        libc::CLONE_NEWNS as u64,
        libc::CLONE_NEWPID as u64,
        libc::CLONE_NEWUSER as u64,
        libc::CLONE_NEWUTS as u64,
        0x0000_0080u64, // CLONE_NEWTIME from the Linux UAPI.
    ];
    for flag in namespace_flags {
        filter
            .add_rule_conditional(
                ScmpAction::Errno(libc::EPERM),
                clone,
                &[ScmpArgCompare::new(
                    0,
                    ScmpCompareOp::MaskedEqual(flag),
                    flag,
                )],
            )
            .map_err(|_| GateError::SeccompEnforcementFailed)?;
    }

    // clone3 stores flags behind a pointer, which seccomp cannot safely
    // dereference. Return ENOSYS so common libc runtimes can use clone fallback.
    let clone3 =
        ScmpSyscall::from_name("clone3").map_err(|_| GateError::SeccompEnforcementFailed)?;
    filter
        .add_rule(ScmpAction::Errno(libc::ENOSYS), clone3)
        .map_err(|_| GateError::SeccompEnforcementFailed)?;

    filter
        .load()
        .map_err(|_| GateError::SeccompEnforcementFailed)?;

    // Verify the kernel reports filter mode 2 for this process after load.
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|_| GateError::SeccompEnforcementFailed)?;
    let seccomp_mode = status
        .lines()
        .find_map(|line| line.strip_prefix("Seccomp:"))
        .and_then(|value| value.trim().parse::<u8>().ok());
    if seccomp_mode != Some(2) {
        return Err(GateError::SeccompEnforcementFailed);
    }

    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn enforce_seccomp_syscall_policy() -> Result<(), GateError> {
    Err(GateError::BackendUnavailable)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchSpec {
    app_id: String,
    executable: PathBuf,
}

impl LaunchSpec {
    pub fn new(app_id: impl Into<String>, executable: PathBuf) -> Result<Self, GateError> {
        let app_id = app_id.into();
        if app_id.is_empty()
            || app_id.len() > 64
            || !app_id.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_' || b == b'.'
            })
        {
            return Err(GateError::InvalidApplicationId);
        }
        // Validate Linux-rooted paths consistently on Linux and Windows CI.
        if !executable.as_os_str().to_string_lossy().starts_with("/") {
            return Err(GateError::ExecutablePathMustBeAbsolute);
        }
        if executable
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
        {
            return Err(GateError::ExecutablePathContainsTraversal);
        }
        if !executable
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case(std::ffi::OsStr::new("exe")))
        {
            return Err(GateError::UnsupportedExecutableType);
        }
        Ok(Self { app_id, executable })
    }

    pub fn app_id(&self) -> &str {
        &self.app_id
    }

    /// Lexical request path only; a real backend must resolve and pin the file
    /// through trusted directory descriptors before authorizing execution.
    pub fn executable_path(&self) -> &Path {
        &self.executable
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RequiredControl {
    UserNamespace,
    MountNamespace,
    PidNamespace,
    IpcNamespace,
    NetworkNamespace,
    ReadOnlyRuntimeView,
    PrivateApplicationState,
    DescriptorHygiene,
    MinimalEnvironment,
    LandlockFilesystemPolicy,
    SeccompSyscallPolicy,
    ResourceLimits,
    NetworkDefaultDeny,
    ProcessTreeSupervision,
}

pub const REQUIRED_CONTROLS: [RequiredControl; 14] = [
    RequiredControl::UserNamespace,
    RequiredControl::MountNamespace,
    RequiredControl::PidNamespace,
    RequiredControl::IpcNamespace,
    RequiredControl::NetworkNamespace,
    RequiredControl::ReadOnlyRuntimeView,
    RequiredControl::PrivateApplicationState,
    RequiredControl::DescriptorHygiene,
    RequiredControl::MinimalEnvironment,
    RequiredControl::LandlockFilesystemPolicy,
    RequiredControl::SeccompSyscallPolicy,
    RequiredControl::ResourceLimits,
    RequiredControl::NetworkDefaultDeny,
    RequiredControl::ProcessTreeSupervision,
];

/// Helper-to-supervisor launch gate protocol. READY is emitted only after
/// Landlock and seccomp report full enforcement. The helper then requires GO.
pub const SUPERVISOR_READY_TOKEN: &[u8] = b"NEXAOS_LAUNCH_READY_V1\n";
pub const SUPERVISOR_GO_TOKEN: &[u8] = b"NEXAOS_LAUNCH_GO_V1\n";

/// Read the fixed helper READY token without allowing a stalled or partial
/// child write to block the supervisor indefinitely. The original descriptor
/// status flags are restored before returning.
#[cfg(target_os = "linux")]
#[allow(dead_code)] // Consumed by the future in-crate helper supervisor, not exposed as a public API.
fn read_helper_ready<R: std::os::fd::AsRawFd>(
    stream: &mut R,
    timeout: std::time::Duration,
) -> Result<[u8; SUPERVISOR_READY_TOKEN.len()], GateError> {
    use std::time::Instant;

    if timeout.is_zero() {
        return Err(GateError::DescriptorHandoffFailed);
    }

    let fd = stream.as_raw_fd();
    let original_flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if original_flags == -1 {
        return Err(GateError::DescriptorHandoffFailed);
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, original_flags | libc::O_NONBLOCK) } == -1 {
        return Err(GateError::DescriptorHandoffFailed);
    }

    struct RestoreFlags {
        fd: std::os::fd::RawFd,
        flags: libc::c_int,
    }
    impl Drop for RestoreFlags {
        fn drop(&mut self) {
            // Best effort restoration; this pipe read descriptor is owned by
            // the caller and is not reused while this function is running.
            unsafe {
                libc::fcntl(self.fd, libc::F_SETFL, self.flags);
            }
        }
    }
    let _restore = RestoreFlags {
        fd,
        flags: original_flags,
    };

    let deadline = Instant::now() + timeout;
    let mut token = [0u8; SUPERVISOR_READY_TOKEN.len()];
    let mut filled = 0usize;
    while filled < token.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(GateError::DescriptorHandoffFailed);
        }
        let timeout_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
        let mut descriptor = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let poll_result = unsafe { libc::poll(&mut descriptor, 1, timeout_ms) };
        if poll_result == 0 {
            return Err(GateError::DescriptorHandoffFailed);
        }
        if poll_result < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(GateError::DescriptorHandoffFailed);
        }
        if descriptor.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
            return Err(GateError::DescriptorHandoffFailed);
        }
        if descriptor.revents & (libc::POLLIN | libc::POLLHUP) == 0 {
            continue;
        }

        let read_result = unsafe {
            libc::read(
                fd,
                token[filled..].as_mut_ptr().cast(),
                token.len() - filled,
            )
        };
        if read_result > 0 {
            filled += read_result as usize;
            continue;
        }
        if read_result == 0 {
            return Err(GateError::DescriptorHandoffFailed);
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted
            || error.kind() == std::io::ErrorKind::WouldBlock
        {
            continue;
        }
        return Err(GateError::DescriptorHandoffFailed);
    }

    Ok(token)
}

/// Release the helper only after the caller has collected the exact READY
/// token with a bounded read and its live-process verification succeeds.
/// The release pipe is consumed and dropped on every return path, so a failed
/// verification leaves the helper with EOF instead of a GO token.
#[cfg(target_os = "linux")]
#[allow(dead_code)] // Used by the future in-crate supervisor lifecycle; never exposed as a public release API.
fn release_verified_helper<W, F>(
    ready_token: &[u8],
    release_pipe: W,
    verify: F,
) -> Result<(), GateError>
where
    W: std::io::Write,
    F: FnOnce() -> Result<(), GateError>,
{
    if ready_token != SUPERVISOR_READY_TOKEN {
        return Err(GateError::DescriptorHandoffFailed);
    }

    verify()?;

    let mut release_pipe = release_pipe;
    release_pipe
        .write_all(SUPERVISOR_GO_TOKEN)
        .and_then(|()| release_pipe.flush())
        .map_err(|_| GateError::DescriptorHandoffFailed)?;
    // Drop closes the one-shot pipe. The helper requires EOF immediately
    // after GO and refuses to exec if any bytes follow the release token.
    drop(release_pipe);
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateError {
    InvalidApplicationId,
    ExecutablePathMustBeAbsolute,
    UnsupportedExecutableType,
    ExecutablePathContainsTraversal,
    BackendUnavailable,
    EnforcementIncomplete,
    InvalidSandboxLayout,
    InvalidResourcePolicy,
    ResourceVerificationFailed,
    LandlockEnforcementFailed,
    SeccompEnforcementFailed,
    DescriptorHandoffFailed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchPermit {
    app_id: String,
    controls: Vec<RequiredControl>,
}

impl LaunchPermit {
    pub fn app_id(&self) -> &str {
        &self.app_id
    }

    pub fn enforced_controls(&self) -> &[RequiredControl] {
        &self.controls
    }
}

/// Private construction prevents callers from manufacturing an enforcement
/// receipt from config, environment variables, or detected binaries.
#[derive(Debug)]
struct EnforcementReceipt {
    controls: Vec<RequiredControl>,
}

impl EnforcementReceipt {
    fn validate(self) -> Result<Vec<RequiredControl>, GateError> {
        let mut controls = self.controls;
        controls.sort_unstable();
        controls.dedup();
        if REQUIRED_CONTROLS
            .iter()
            .all(|required| controls.contains(required))
        {
            Ok(controls)
        } else {
            Err(GateError::EnforcementIncomplete)
        }
    }
}

trait EnforcementBackend {
    fn enforce(&self, spec: &LaunchSpec) -> Result<EnforcementReceipt, GateError>;
}

/// Placeholder until namespace, mount, Landlock, seccomp, cgroup/resource,
/// descriptor, and lifecycle enforcement is implemented and integration-tested.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxBackend;

impl EnforcementBackend for LinuxBackend {
    fn enforce(&self, _spec: &LaunchSpec) -> Result<EnforcementReceipt, GateError> {
        Err(GateError::BackendUnavailable)
    }
}

/// Establish the complete sandbox before a permit can exist. No process is
/// created by this API; the current backend always fails closed.
pub fn authorize_launch(spec: &LaunchSpec) -> Result<LaunchPermit, GateError> {
    let receipt = LinuxBackend.enforce(spec)?;
    let controls = receipt.validate()?;
    Ok(LaunchPermit {
        app_id: spec.app_id.clone(),
        controls,
    })
}

/// Fixed, argument-vector-only Bubblewrap profile for NexaOS Wine launches.
///
/// This is deliberately a *plan*, not a launch permit: the current backend
/// remains disabled until descriptor-pinned executable binding, Landlock,
/// seccomp, cgroup limits, and process-tree supervision are wired and tested.
/// Paths are passed as individual arguments; no shell is involved.
/// Open a regular file beneath an already trusted root using Linux openat2.
/// Every path component is resolved by the kernel relative to the root FD;
/// symlinks, magic links, mount crossings, and escapes are rejected. There is
/// deliberately no pathname-based fallback when openat2 is unavailable.
#[cfg(target_os = "linux")]
fn open_file_beneath(root: &Path, candidate: &Path) -> Result<std::fs::File, GateError> {
    use rustix::fs::{openat2, Mode, OFlags, ResolveFlags};

    let relative = candidate
        .strip_prefix(root)
        .map_err(|_| GateError::InvalidSandboxLayout)?;
    if relative.as_os_str().is_empty()
        || relative
            .components()
            .any(|part| !matches!(part, std::path::Component::Normal(_)))
    {
        return Err(GateError::InvalidSandboxLayout);
    }

    // The root itself is provisioned by the trusted installer. Once opened,
    // all untrusted descendant lookup is anchored to this stable directory FD.
    let root_fd = std::fs::File::open(root).map_err(|_| GateError::InvalidSandboxLayout)?;
    let fd = openat2(
        &root_fd,
        relative,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        ResolveFlags::BENEATH
            | ResolveFlags::NO_SYMLINKS
            | ResolveFlags::NO_MAGICLINKS
            | ResolveFlags::NO_XDEV,
    )
    .map_err(|_| GateError::InvalidSandboxLayout)?;
    let file = std::fs::File::from(fd);
    if !file
        .metadata()
        .map_err(|_| GateError::InvalidSandboxLayout)?
        .is_file()
    {
        return Err(GateError::InvalidSandboxLayout);
    }
    Ok(file)
}

/// Open a path inside the pinned runtime root. RESOLVE_IN_ROOT makes absolute
/// symlink targets relative to the runtime root, while NO_MAGICLINKS and
/// NO_XDEV prevent procfs magic-link traversal and mount-point escapes.
#[cfg(target_os = "linux")]
fn open_runtime_entry(
    root_fd: &std::fs::File,
    relative: &Path,
    flags: rustix::fs::OFlags,
) -> Result<std::fs::File, GateError> {
    use rustix::fs::{openat2, Mode, OFlags, ResolveFlags};

    if relative.as_os_str().is_empty()
        || relative
            .components()
            .any(|part| !matches!(part, std::path::Component::Normal(_)))
    {
        return Err(GateError::InvalidSandboxLayout);
    }

    let fd = openat2(
        root_fd,
        relative,
        flags | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV,
    )
    .map_err(|_| GateError::InvalidSandboxLayout)?;
    Ok(std::fs::File::from(fd))
}

/// Open a regular runtime executable while resolving only inside the pinned
/// runtime root. This allows normal internal ELF/runtime symlinks safely.
#[cfg(target_os = "linux")]
fn open_file_in_runtime(root: &Path, candidate: &Path) -> Result<std::fs::File, GateError> {
    use rustix::fs::OFlags;

    let relative = candidate
        .strip_prefix(root)
        .map_err(|_| GateError::InvalidSandboxLayout)?;
    let root_fd = std::fs::File::open(root).map_err(|_| GateError::InvalidSandboxLayout)?;
    let file = open_runtime_entry(&root_fd, relative, OFlags::RDONLY)?;
    if !file
        .metadata()
        .map_err(|_| GateError::InvalidSandboxLayout)?
        .is_file()
    {
        return Err(GateError::InvalidSandboxLayout);
    }
    Ok(file)
}

/// Open a directory beneath a trusted root using descriptor-relative openat2.
/// The returned descriptor pins the directory inode for a later Bubblewrap bind.
#[cfg(target_os = "linux")]
fn open_directory_beneath(root: &Path, candidate: &Path) -> Result<std::fs::File, GateError> {
    use rustix::fs::{openat2, Mode, OFlags, ResolveFlags};

    let relative = candidate
        .strip_prefix(root)
        .map_err(|_| GateError::InvalidSandboxLayout)?;
    if relative.as_os_str().is_empty()
        || relative
            .components()
            .any(|part| !matches!(part, std::path::Component::Normal(_)))
    {
        return Err(GateError::InvalidSandboxLayout);
    }

    let root_fd = std::fs::File::open(root).map_err(|_| GateError::InvalidSandboxLayout)?;
    let fd = openat2(
        &root_fd,
        relative,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        ResolveFlags::BENEATH
            | ResolveFlags::NO_SYMLINKS
            | ResolveFlags::NO_MAGICLINKS
            | ResolveFlags::NO_XDEV,
    )
    .map_err(|_| GateError::InvalidSandboxLayout)?;
    let directory = std::fs::File::from(fd);
    if !directory
        .metadata()
        .map_err(|_| GateError::InvalidSandboxLayout)?
        .is_dir()
    {
        return Err(GateError::InvalidSandboxLayout);
    }
    Ok(directory)
}

/// Verify each directory leading to a protected runtime path.
///
/// Root-owned sticky ancestors (notably /tmp in tests) are allowed because the
/// sticky bit prevents an untrusted user from replacing another owner's entry.
/// The final directory and every other ancestor must be owned by the trusted UID
/// or root and must not be group/world writable.
#[cfg(target_os = "linux")]
fn validate_trusted_directory_chain(path: &Path, trusted_uid: u32) -> Result<(), GateError> {
    use std::os::unix::fs::MetadataExt;

    if !path.is_absolute()
        || path.components().any(|component| {
            !matches!(
                component,
                std::path::Component::RootDir | std::path::Component::Normal(_)
            )
        })
    {
        return Err(GateError::InvalidSandboxLayout);
    }

    let mut current = PathBuf::from("/");
    for component in path.components() {
        let std::path::Component::Normal(part) = component else {
            continue;
        };
        current.push(part);
        let metadata =
            std::fs::symlink_metadata(&current).map_err(|_| GateError::InvalidSandboxLayout)?;
        let is_final = current == path;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(GateError::InvalidSandboxLayout);
        }

        let owner_is_trusted = metadata.uid() == trusted_uid || (!is_final && metadata.uid() == 0);
        let safe_sticky_parent = !is_final && metadata.uid() == 0 && metadata.mode() & 0o1000 != 0;
        if !owner_is_trusted || (metadata.mode() & 0o022 != 0 && !safe_sticky_parent) {
            return Err(GateError::InvalidSandboxLayout);
        }
    }
    Ok(())
}

/// Validate the complete runtime image, including internal symlinks.
///
/// Every real file and directory must be trusted-owned, non-writable by
/// group/world, non-setuid/setgid and on the runtime root's filesystem.
/// Symlinks are accepted only when openat2 can resolve their target inside the
/// pinned runtime root without magic links or mount crossings. Traversal is
/// bounded to 250,000 entries and 64 directory levels.
#[cfg(target_os = "linux")]
fn validate_trusted_runtime_tree(root: &Path, trusted_uid: u32) -> Result<(), GateError> {
    use std::os::unix::fs::MetadataExt;

    validate_trusted_directory_chain(root, trusted_uid)?;
    let root_fd = std::fs::File::open(root).map_err(|_| GateError::InvalidSandboxLayout)?;
    let root_metadata = root_fd
        .metadata()
        .map_err(|_| GateError::InvalidSandboxLayout)?;
    let path_metadata =
        std::fs::symlink_metadata(root).map_err(|_| GateError::InvalidSandboxLayout)?;
    if !root_metadata.is_dir()
        || path_metadata.file_type().is_symlink()
        || path_metadata.dev() != root_metadata.dev()
        || path_metadata.ino() != root_metadata.ino()
        || root_metadata.uid() != trusted_uid
        || root_metadata.mode() & 0o022 != 0
        || root_metadata.mode() & 0o6000 != 0
    {
        return Err(GateError::InvalidSandboxLayout);
    }
    let root_device = root_metadata.dev();
    let mut visited = 0usize;

    fn visit(
        root: &Path,
        root_fd: &std::fs::File,
        directory: &Path,
        root_device: u64,
        trusted_uid: u32,
        depth: usize,
        visited: &mut usize,
    ) -> Result<(), GateError> {
        use rustix::fs::OFlags;
        use std::os::unix::fs::MetadataExt;

        if depth > 64 {
            return Err(GateError::InvalidSandboxLayout);
        }
        for entry in std::fs::read_dir(directory).map_err(|_| GateError::InvalidSandboxLayout)? {
            let entry = entry.map_err(|_| GateError::InvalidSandboxLayout)?;
            *visited = visited
                .checked_add(1)
                .ok_or(GateError::InvalidSandboxLayout)?;
            if *visited > 250_000 {
                return Err(GateError::InvalidSandboxLayout);
            }

            let path = entry.path();
            let metadata =
                std::fs::symlink_metadata(&path).map_err(|_| GateError::InvalidSandboxLayout)?;
            if metadata.dev() != root_device || metadata.uid() != trusted_uid {
                return Err(GateError::InvalidSandboxLayout);
            }

            if metadata.file_type().is_symlink() {
                let relative = path
                    .strip_prefix(root)
                    .map_err(|_| GateError::InvalidSandboxLayout)?;
                let target = open_runtime_entry(root_fd, relative, OFlags::PATH)?;
                let target_metadata = target
                    .metadata()
                    .map_err(|_| GateError::InvalidSandboxLayout)?;
                if target_metadata.dev() != root_device
                    || target_metadata.uid() != trusted_uid
                    || target_metadata.mode() & 0o022 != 0
                    || target_metadata.mode() & 0o6000 != 0
                    || !(target_metadata.is_dir() || target_metadata.is_file())
                {
                    return Err(GateError::InvalidSandboxLayout);
                }
                continue;
            }

            if metadata.mode() & 0o022 != 0 || metadata.mode() & 0o6000 != 0 {
                return Err(GateError::InvalidSandboxLayout);
            }
            if metadata.is_dir() {
                visit(
                    root,
                    root_fd,
                    &path,
                    root_device,
                    trusted_uid,
                    depth + 1,
                    visited,
                )?;
            } else if !metadata.is_file() {
                // Devices, sockets, FIFOs, and other special files are not
                // part of the immutable application runtime image.
                return Err(GateError::InvalidSandboxLayout);
            }
        }
        Ok(())
    }

    visit(
        root,
        &root_fd,
        root,
        root_device,
        trusted_uid,
        0,
        &mut visited,
    )
}

/// A host tool must be a trusted executable in a trusted, non-writable path.
#[cfg(target_os = "linux")]
fn validate_trusted_executable_path(path: &Path, trusted_uid: u32) -> Result<(), GateError> {
    use std::os::unix::fs::MetadataExt;

    let parent = path.parent().ok_or(GateError::InvalidSandboxLayout)?;
    validate_trusted_directory_chain(parent, trusted_uid)?;
    let metadata = std::fs::symlink_metadata(path).map_err(|_| GateError::InvalidSandboxLayout)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != trusted_uid
        || metadata.mode() & 0o111 == 0
        || metadata.mode() & 0o6022 != 0
    {
        return Err(GateError::InvalidSandboxLayout);
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn open_directory_beneath(_root: &Path, _candidate: &Path) -> Result<std::fs::File, GateError> {
    Err(GateError::InvalidSandboxLayout)
}

#[cfg(not(target_os = "linux"))]
fn open_file_beneath(_root: &Path, _candidate: &Path) -> Result<std::fs::File, GateError> {
    // Bubblewrap's Linux security profile must never degrade to a weaker
    // pathname-based open on another Unix platform.
    Err(GateError::InvalidSandboxLayout)
}

/// Validated, descriptor-pinned Bubblewrap plan.
///
/// Its executable and argument vector are intentionally private. External
/// callers may hold a plan, but cannot mutate the command after its inputs
/// have been validated.
///
/// ```compile_fail
/// use nexa_sandbox_supervisor::BubblewrapPlan;
/// fn rewrite(plan: &mut BubblewrapPlan) {
///     plan.args.clear();
/// }
/// ```
#[cfg(unix)]
#[derive(Debug)]
pub struct BubblewrapPlan {
    // Immutable outside this crate: callers must not rewrite arguments
    // after the pinned descriptors have been validated.
    args: Vec<std::ffi::OsString>,
    app_id: String,
    // Keeping this File alive pins the executable inode while the plan exists.
    // A future spawner must deliberately pass this FD through exec to bwrap.
    _pinned_executable: std::fs::File,
    // Pins the host Bubblewrap executable for the systemd-run child handoff.
    _pinned_bubblewrap: std::fs::File,
    // Pins the per-app writable state directory used by --bind-fd.
    _pinned_state: std::fs::File,
    // Pins the verified, dedicated Landlock helper bound into the sandbox.
    _pinned_landlock_helper: std::fs::File,
    // Pins the verified Wine runtime file, not just its mutable pathname.
    _pinned_wine: std::fs::File,
    // Pins the complete read-only runtime root as a directory descriptor.
    _pinned_runtime: std::fs::File,
}

#[cfg(target_os = "linux")]
impl BubblewrapPlan {
    /// The exact source descriptors referenced by the fixed Bubblewrap args.
    /// These are the only descriptors that may survive the systemd-run exec.
    fn pinned_source_fds(&self) -> [std::os::fd::RawFd; 6] {
        use std::os::fd::AsRawFd;
        [
            self._pinned_executable.as_raw_fd(),
            self._pinned_state.as_raw_fd(),
            self._pinned_landlock_helper.as_raw_fd(),
            self._pinned_wine.as_raw_fd(),
            self._pinned_runtime.as_raw_fd(),
            self._pinned_bubblewrap.as_raw_fd(),
        ]
    }

    fn pinned_bubblewrap_fd(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsRawFd;
        self._pinned_bubblewrap.as_raw_fd()
    }

    /// Find the direct child created by systemd-run by matching its live
    /// executable inode against the pinned Bubblewrap descriptor.
    #[allow(dead_code)] // Used by the feature-gated harmless QEMU supervisor smoke test.
    fn find_bubblewrap_child_pid(&self, parent_pid: u32) -> Result<u32, GateError> {
        use std::os::unix::fs::MetadataExt;
        use std::time::{Duration, Instant};

        let expected = self
            ._pinned_bubblewrap
            .metadata()
            .map_err(|_| GateError::ResourceVerificationFailed)?;
        let deadline = Instant::now() + Duration::from_secs(3);

        loop {
            let task_root = format!("/proc/{parent_pid}/task");
            let tasks =
                std::fs::read_dir(task_root).map_err(|_| GateError::ResourceVerificationFailed)?;
            let mut child_pids = Vec::new();

            // Linux records a child under the specific thread that created it.
            // A Rust supervisor may spawn systemd-run from a worker thread, so
            // inspect every task rather than assuming the thread-group leader.
            for task in tasks {
                let task = task.map_err(|_| GateError::ResourceVerificationFailed)?;
                let thread_id = task.file_name();
                let children_path = format!(
                    "/proc/{parent_pid}/task/{}/children",
                    thread_id.to_string_lossy()
                );
                let children = match std::fs::read_to_string(children_path) {
                    Ok(children) => children,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(_) => return Err(GateError::ResourceVerificationFailed),
                };
                for token in children.split_whitespace() {
                    let pid = token
                        .parse::<u32>()
                        .map_err(|_| GateError::ResourceVerificationFailed)?;
                    child_pids.push(pid);
                }
            }
            child_pids.sort_unstable();
            child_pids.dedup();

            let mut matches = Vec::new();
            for pid in child_pids {
                let exe_path = format!("/proc/{pid}/exe");
                let Ok(executable) = std::fs::File::open(exe_path) else {
                    continue;
                };
                let actual = executable
                    .metadata()
                    .map_err(|_| GateError::ResourceVerificationFailed)?;
                if actual.dev() == expected.dev() && actual.ino() == expected.ino() {
                    matches.push(pid);
                }
            }

            if matches.len() > 1 {
                return Err(GateError::ResourceVerificationFailed);
            }
            if let Some(pid) = matches.first() {
                return Ok(*pid);
            }
            if Instant::now() >= deadline {
                return Err(GateError::ResourceVerificationFailed);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

#[cfg(unix)]
#[derive(Debug, Clone)]
pub struct BubblewrapLayout {
    pub bubblewrap: PathBuf,
    pub runtime_root: PathBuf,
    pub apps_root: PathBuf,
    pub app_state_root: PathBuf,
    /// Absolute path to Wine *inside* runtime_root, e.g. /usr/bin/wine.
    pub wine_in_sandbox: PathBuf,
}

#[cfg(unix)]
impl BubblewrapLayout {
    /// Build a restrictive baseline profile. Runtime and host Bubblewrap
    /// content must be owned by root and immutable to unprivileged users.
    /// This method never creates directories and has no pathname fallback.
    #[cfg(target_os = "linux")]
    pub fn plan(&self, spec: &LaunchSpec) -> Result<BubblewrapPlan, GateError> {
        self.plan_with_trusted_uid(spec, 0)
    }

    /// Unit-test fixtures live in the unprivileged CI workspace, so their
    /// owner is used only by tests. Production planning always requires UID 0.
    #[cfg(all(test, target_os = "linux"))]
    fn plan_for_test(&self, spec: &LaunchSpec) -> Result<BubblewrapPlan, GateError> {
        let trusted_uid = unsafe { libc::geteuid() };
        self.plan_with_trusted_uid(spec, trusted_uid)
    }

    #[cfg(target_os = "linux")]
    fn plan_with_trusted_uid(
        &self,
        spec: &LaunchSpec,
        trusted_uid: u32,
    ) -> Result<BubblewrapPlan, GateError> {
        use std::ffi::OsString;

        let canonical_file = |path: &Path| {
            path.canonicalize()
                .map_err(|_| GateError::InvalidSandboxLayout)
        };
        let bwrap = canonical_file(&self.bubblewrap)?;
        validate_trusted_executable_path(&bwrap, trusted_uid)?;
        let bwrap_parent = bwrap.parent().ok_or(GateError::InvalidSandboxLayout)?;
        let pinned_bubblewrap = open_file_beneath(bwrap_parent, &bwrap)?;
        let runtime = canonical_file(&self.runtime_root)?;
        validate_trusted_runtime_tree(&runtime, trusted_uid)?;
        let pinned_runtime =
            std::fs::File::open(&runtime).map_err(|_| GateError::InvalidSandboxLayout)?;
        use std::os::unix::fs::MetadataExt;
        let runtime_metadata = pinned_runtime
            .metadata()
            .map_err(|_| GateError::InvalidSandboxLayout)?;
        let runtime_path_metadata =
            std::fs::symlink_metadata(&runtime).map_err(|_| GateError::InvalidSandboxLayout)?;
        if !runtime_metadata.is_dir()
            || runtime_path_metadata.file_type().is_symlink()
            || runtime_path_metadata.dev() != runtime_metadata.dev()
            || runtime_path_metadata.ino() != runtime_metadata.ino()
        {
            return Err(GateError::InvalidSandboxLayout);
        }
        let apps = canonical_file(&self.apps_root)?;
        validate_trusted_directory_chain(&apps, trusted_uid)?;
        let state_root = canonical_file(&self.app_state_root)?;
        let pinned_executable = open_file_beneath(&apps, spec.executable_path())?;
        let pinned_metadata = pinned_executable
            .metadata()
            .map_err(|_| GateError::InvalidSandboxLayout)?;
        let bwrap_metadata = pinned_bubblewrap
            .metadata()
            .map_err(|_| GateError::InvalidSandboxLayout)?;
        let apps_metadata = apps
            .metadata()
            .map_err(|_| GateError::InvalidSandboxLayout)?;
        let state_root_metadata = state_root
            .metadata()
            .map_err(|_| GateError::InvalidSandboxLayout)?;
        let state_path = state_root.join(spec.app_id());
        let pinned_state = open_directory_beneath(&state_root, &state_path)?;
        let state_metadata = pinned_state
            .metadata()
            .map_err(|_| GateError::InvalidSandboxLayout)?;
        let landlock_helper_path = runtime.join("usr/lib/nexaos/nexa-landlock-exec");
        let pinned_landlock_helper = open_file_in_runtime(&runtime, &landlock_helper_path)?;
        let landlock_helper_metadata = pinned_landlock_helper
            .metadata()
            .map_err(|_| GateError::InvalidSandboxLayout)?;

        if !pinned_metadata.is_file()
            || bwrap_metadata.mode() & 0o111 == 0
            || bwrap_metadata.uid() != trusted_uid
            || bwrap_metadata.mode() & 0o6022 != 0
            || runtime_metadata.uid() != trusted_uid
            || runtime_metadata.mode() & 0o022 != 0
            || apps_metadata.uid() != trusted_uid
            || apps_metadata.mode() & 0o022 != 0
            || pinned_metadata.uid() != trusted_uid
            || state_root_metadata.mode() & 0o022 != 0
            || pinned_metadata.mode() & 0o6022 != 0
            || !landlock_helper_metadata.is_file()
            || landlock_helper_metadata.mode() & 0o111 == 0
            || landlock_helper_metadata.mode() & 0o6022 != 0
            || state_metadata.mode() & 0o077 != 0
            || !bwrap.is_file()
            || !runtime.is_dir()
            || !apps.is_dir()
            || !state_root.is_dir()
        {
            return Err(GateError::InvalidSandboxLayout);
        }

        // The helper's exec target is intentionally fixed. A caller cannot
        // select a different runtime binary while the helper still execs Wine
        // from its fixed /usr/bin/wine path.
        if self.wine_in_sandbox != Path::new("/usr/bin/wine") {
            return Err(GateError::InvalidSandboxLayout);
        }
        let wine_host_path = runtime.join(
            self.wine_in_sandbox
                .strip_prefix("/")
                .map_err(|_| GateError::InvalidSandboxLayout)?,
        );
        let wine = open_file_in_runtime(&runtime, &wine_host_path)?;
        let wine_metadata = wine
            .metadata()
            .map_err(|_| GateError::InvalidSandboxLayout)?;
        if !wine_metadata.is_file()
            || wine_metadata.mode() & 0o111 == 0
            || wine_metadata.mode() & 0o6022 != 0
        {
            return Err(GateError::InvalidSandboxLayout);
        }

        let sandbox_exe = Path::new(SANDBOX_EXECUTABLE_PATH);
        let mut args: Vec<OsString> = Vec::new();
        macro_rules! arg {
            ($value:expr) => {
                args.push(OsString::from($value));
            };
        }
        // Bubblewrap always creates a fresh mount namespace. These namespace
        // flags are mandatory (never the permissive *-try variants).
        arg!("--die-with-parent");
        arg!("--new-session");
        arg!("--unshare-user");
        arg!("--unshare-pid");
        arg!("--unshare-ipc");
        arg!("--unshare-net");
        arg!("--unshare-uts");
        arg!("--ro-bind-fd");
        args.push(std::ffi::OsString::from(
            std::os::fd::AsRawFd::as_raw_fd(&pinned_runtime).to_string(),
        ));
        arg!("/");
        // Bind the already-opened helper inode read-only; no path lookup occurs
        // when Bubblewrap installs the executable that applies Landlock.
        arg!("--ro-bind-fd");
        args.push(std::ffi::OsString::from(
            std::os::fd::AsRawFd::as_raw_fd(&pinned_landlock_helper).to_string(),
        ));
        arg!("/usr/lib/nexaos/nexa-landlock-exec");
        // Pin Wine's executable inode too; the read-only runtime bind alone
        // does not prevent replacement between planning and the eventual bind.
        arg!("--ro-bind-fd");
        args.push(std::ffi::OsString::from(
            std::os::fd::AsRawFd::as_raw_fd(&wine).to_string(),
        ));
        args.push(self.wine_in_sandbox.as_os_str().to_owned());
        arg!("--dir");
        arg!("/proc");
        arg!("--proc");
        arg!("/proc");
        // Bubblewrap --dev creates its own destination directory and mounts
        // a fresh writable tmpfs. Do not pre-create /dev separately: that
        // can leave the recursively bound host device mount visible.
        arg!("--dev");
        arg!("/dev");
        // Bounded private temporary storage: 256 MiB maximum, sticky 1777.
        arg!("--perms");
        arg!("1777");
        arg!("--size");
        arg!("268435456");
        arg!("--tmpfs");
        arg!("/tmp");
        arg!("--dir");
        arg!("/tmp/nexa-app");
        arg!("--ro-bind-fd");
        args.push(std::ffi::OsString::from(
            std::os::fd::AsRawFd::as_raw_fd(&pinned_executable).to_string(),
        ));
        args.push(sandbox_exe.as_os_str().to_owned());
        arg!("--tmpfs");
        arg!("/home");
        arg!("--dir");
        arg!("/home/nexa");
        arg!("--bind-fd");
        args.push(std::ffi::OsString::from(
            std::os::fd::AsRawFd::as_raw_fd(&pinned_state).to_string(),
        ));
        arg!("/home/nexa");
        arg!("--chdir");
        arg!("/home/nexa");
        arg!("--clearenv");
        arg!("--setenv");
        arg!("HOME");
        arg!("/home/nexa");
        arg!("--setenv");
        arg!("WINEPREFIX");
        arg!("/home/nexa/.wine");
        arg!("--setenv");
        arg!("PATH");
        arg!("/usr/bin:/bin");
        arg!("--setenv");
        arg!("LANG");
        arg!("C.UTF-8");
        arg!("--");
        arg!("/usr/lib/nexaos/nexa-landlock-exec");
        args.push(self.wine_in_sandbox.as_os_str().to_owned());
        args.push(sandbox_exe.as_os_str().to_owned());

        Ok(BubblewrapPlan {
            args,
            app_id: spec.app_id().to_owned(),
            _pinned_executable: pinned_executable,
            _pinned_bubblewrap: pinned_bubblewrap,
            _pinned_state: pinned_state,
            _pinned_landlock_helper: pinned_landlock_helper,
            _pinned_wine: wine,
            _pinned_runtime: pinned_runtime,
        })
    }
}

/// Bounded per-application resource policy for a future systemd transient scope.
///
/// This only constructs an argument vector. It does not contact systemd or prove
/// that a cgroup was created; launch authorization remains unavailable.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemdResourceLimits {
    memory_max_bytes: u64,
    cpu_quota_percent: u32,
    tasks_max: u32,
    io_weight: u16,
}

#[cfg(unix)]
impl SystemdResourceLimits {
    pub fn new(
        memory_max_bytes: u64,
        cpu_quota_percent: u32,
        tasks_max: u32,
        io_weight: u16,
    ) -> Result<Self, GateError> {
        const MIN_MEMORY: u64 = 64 * 1024 * 1024;
        const MAX_MEMORY: u64 = 64 * 1024 * 1024 * 1024;
        if !(MIN_MEMORY..=MAX_MEMORY).contains(&memory_max_bytes)
            || !(1..=1000).contains(&cpu_quota_percent)
            || !(1..=4096).contains(&tasks_max)
            || !(1..=10_000).contains(&io_weight)
        {
            return Err(GateError::InvalidResourcePolicy);
        }
        Ok(Self {
            memory_max_bytes,
            cpu_quota_percent,
            tasks_max,
            io_weight,
        })
    }
}

/// Parse a trusted `systemctl show` property response. Duplicate, malformed,
/// missing, or empty properties are rejected.
#[cfg(unix)]
fn parse_systemd_scope_properties(
    output: &str,
) -> Result<std::collections::BTreeMap<String, String>, GateError> {
    let mut properties = std::collections::BTreeMap::new();
    for (line_index, line) in output.lines().enumerate() {
        let Some((key, value)) = line.split_once('=') else {
            eprintln!(
                "systemd property read-back rejected malformed_line={}",
                line_index + 1
            );
            return Err(GateError::ResourceVerificationFailed);
        };
        if key.is_empty() {
            eprintln!(
                "systemd property read-back rejected empty_key line={}",
                line_index + 1
            );
            return Err(GateError::ResourceVerificationFailed);
        }
        if value.is_empty() {
            eprintln!("systemd property read-back rejected empty_value property={key}");
            return Err(GateError::ResourceVerificationFailed);
        }
        if properties
            .insert(key.to_string(), value.to_string())
            .is_some()
        {
            eprintln!("systemd property read-back rejected duplicate_property={key}");
            return Err(GateError::ResourceVerificationFailed);
        }
    }
    Ok(properties)
}

#[cfg(unix)]
fn parse_systemd_usec_timespan(value: &str) -> Option<u64> {
    // systemctl show formats time-typed *USec properties as timespans
    // (for example, 1s or 190ms), not as raw integers. The policy caps
    // CPUQuota at 1000%, so its value is always below one minute.
    let mut total_usec = 0u64;
    let mut previous_unit_usec = u64::MAX;
    let mut found_component = false;

    for component in value.split_whitespace() {
        let (number, unit_usec) = if let Some(number) = component.strip_suffix("ms") {
            (number, 1_000u64)
        } else if let Some(number) = component.strip_suffix("us") {
            (number, 1u64)
        } else {
            let number = component.strip_suffix('s')?;
            (number, 1_000_000u64)
        };

        // format_timespan emits units from largest to smallest. Reject
        // repeated or reordered units rather than accepting ambiguous input.
        if number.is_empty() || unit_usec >= previous_unit_usec {
            return None;
        }

        let mut number_parts = number.split('.');
        let whole = number_parts.next()?.parse::<u64>().ok()?;
        let fraction = number_parts.next();
        if number_parts.next().is_some() {
            return None;
        }

        let fractional_usec = match fraction {
            Some(digits)
                if !digits.is_empty()
                    && digits.len() <= 6
                    && digits.bytes().all(|byte| byte.is_ascii_digit()) =>
            {
                let denominator = 10u64.checked_pow(digits.len() as u32)?;
                let numerator = digits.parse::<u64>().ok()?.checked_mul(unit_usec)?;
                if numerator % denominator != 0 {
                    return None;
                }
                numerator / denominator
            }
            Some(_) => return None,
            None => 0,
        };

        let component_usec = whole.checked_mul(unit_usec)?.checked_add(fractional_usec)?;
        if component_usec == 0 {
            return None;
        }
        total_usec = total_usec.checked_add(component_usec)?;
        previous_unit_usec = unit_usec;
        found_component = true;
    }

    (found_component && total_usec > 0).then_some(total_usec)
}

#[cfg(unix)]
fn verify_systemd_scope_properties(
    output: &str,
    limits: SystemdResourceLimits,
    expected_unit_name: &str,
) -> Result<(), GateError> {
    let properties = parse_systemd_scope_properties(output)?;
    let expected_cpu_quota = u64::from(limits.cpu_quota_percent) * 10_000;
    let expected = [
        ("ActiveState", "active".to_string()),
        ("SubState", "running".to_string()),
        ("MemoryMax", limits.memory_max_bytes.to_string()),
        ("TasksMax", limits.tasks_max.to_string()),
        ("IOWeight", limits.io_weight.to_string()),
        ("MemoryAccounting", "yes".to_string()),
        ("CPUAccounting", "yes".to_string()),
        ("TasksAccounting", "yes".to_string()),
        ("KillMode", "control-group".to_string()),
        ("SendSIGKILL", "yes".to_string()),
        ("CollectMode", "inactive-or-failed".to_string()),
    ];
    for (key, value) in expected {
        match properties.get(key).map(String::as_str) {
            Some(actual) if actual == value => {}
            Some(actual) => {
                eprintln!(
                    "systemd property read-back mismatch property={key} expected={value} actual={actual}"
                );
                return Err(GateError::ResourceVerificationFailed);
            }
            None => {
                eprintln!("systemd property read-back missing_property={key}");
                return Err(GateError::ResourceVerificationFailed);
            }
        }
    }

    let actual_cpu_value = properties.get("CPUQuotaPerSecUSec");
    let actual_cpu_usec = actual_cpu_value.and_then(|value| parse_systemd_usec_timespan(value));
    if actual_cpu_usec != Some(expected_cpu_quota) {
        eprintln!(
            "systemd property read-back mismatch property=CPUQuotaPerSecUSec expected_usec={expected_cpu_quota} actual={} parsed_usec={actual_cpu_usec:?}",
            actual_cpu_value.map(String::as_str).unwrap_or("<missing>")
        );
        return Err(GateError::ResourceVerificationFailed);
    }

    let cgroup = properties.get("ControlGroup").ok_or_else(|| {
        eprintln!("systemd property read-back missing_property=ControlGroup");
        GateError::ResourceVerificationFailed
    })?;
    if !cgroup.starts_with('/') || cgroup == "/" {
        eprintln!("systemd property read-back rejected invalid_control_group_root");
        return Err(GateError::ResourceVerificationFailed);
    }
    if cgroup.split('/').any(|part| part == "..") {
        eprintln!("systemd property read-back rejected control_group_traversal");
        return Err(GateError::ResourceVerificationFailed);
    }
    if !cgroup.ends_with(expected_unit_name) {
        eprintln!("systemd property read-back rejected control_group_unit_mismatch");
        return Err(GateError::ResourceVerificationFailed);
    }
    Ok(())
}

/// Verify the kernel's effective cgroup-v2 controls and the actual process
/// membership. These checks are intentionally separate from systemd's
/// configuration-property read-back.
#[cfg(target_os = "linux")]
fn verify_cgroup_v2_files(
    cgroup_dir: &Path,
    expected_cgroup_path: &str,
    process_id: u32,
    process_cgroup: &str,
    process_status: &str,
    limits: SystemdResourceLimits,
) -> Result<(), GateError> {
    let read_value = |name: &str| {
        std::fs::read_to_string(cgroup_dir.join(name))
            .map_err(|_| GateError::ResourceVerificationFailed)
    };

    let memory_max = read_value("memory.max")?
        .trim()
        .parse::<u64>()
        .map_err(|_| GateError::ResourceVerificationFailed)?;
    let tasks_max = read_value("pids.max")?
        .trim()
        .parse::<u32>()
        .map_err(|_| GateError::ResourceVerificationFailed)?;
    let cpu_values: Vec<_> = read_value("cpu.max")?
        .split_whitespace()
        .map(str::to_string)
        .collect();
    if cpu_values.len() != 2 {
        return Err(GateError::ResourceVerificationFailed);
    }
    let cpu_quota = cpu_values[0]
        .parse::<u64>()
        .map_err(|_| GateError::ResourceVerificationFailed)?;
    let cpu_period = cpu_values[1]
        .parse::<u64>()
        .map_err(|_| GateError::ResourceVerificationFailed)?;
    let cpu_matches = u128::from(cpu_quota) * 100
        == u128::from(cpu_period) * u128::from(limits.cpu_quota_percent);

    let io_weight = match std::fs::read_to_string(cgroup_dir.join("io.weight")) {
        Ok(contents) => Some(
            contents
                .lines()
                .find_map(|line| {
                    let mut fields = line.split_whitespace();
                    (fields.next() == Some("default"))
                        .then(|| fields.next()?.parse::<u16>().ok())
                        .flatten()
                })
                .ok_or(GateError::ResourceVerificationFailed)?,
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let parent = cgroup_dir
                .parent()
                .ok_or(GateError::ResourceVerificationFailed)?;
            let delegated = std::fs::read_to_string(parent.join("cgroup.subtree_control"))
                .map_err(|_| GateError::ResourceVerificationFailed)?;
            if delegated
                .split_whitespace()
                .any(|controller| controller == "io")
            {
                return Err(GateError::ResourceVerificationFailed);
            }
            None
        }
        Err(_) => return Err(GateError::ResourceVerificationFailed),
    };

    let process_list = read_value("cgroup.procs")?;
    let process_is_member = process_list
        .lines()
        .any(|line| line.trim().parse::<u32>().ok() == Some(process_id));
    let reported_cgroup = process_cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .ok_or(GateError::ResourceVerificationFailed)?;
    let no_new_privs = process_status
        .lines()
        .find_map(|line| line.strip_prefix("NoNewPrivs:"))
        .is_some_and(|value| value.trim() == "1");

    if memory_max != limits.memory_max_bytes
        || !cpu_matches
        || tasks_max != limits.tasks_max
        || io_weight.is_some_and(|weight| weight != limits.io_weight)
        || !process_is_member
        || reported_cgroup != expected_cgroup_path
        || !no_new_privs
    {
        return Err(GateError::ResourceVerificationFailed);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn verify_cgroup_v2_effective_controls(
    cgroup_path: &str,
    process_id: u32,
    limits: SystemdResourceLimits,
) -> Result<(), GateError> {
    let cgroup_dir = resolve_cgroup_v2_directory(cgroup_path)?;
    let process_cgroup = std::fs::read_to_string(format!("/proc/{process_id}/cgroup"))
        .map_err(|_| GateError::ResourceVerificationFailed)?;
    let process_status = std::fs::read_to_string(format!("/proc/{process_id}/status"))
        .map_err(|_| GateError::ResourceVerificationFailed)?;
    verify_cgroup_v2_files(
        &cgroup_dir,
        cgroup_path,
        process_id,
        &process_cgroup,
        &process_status,
        limits,
    )
}

#[cfg(target_os = "linux")]
fn resolve_cgroup_v2_directory(cgroup_path: &str) -> Result<PathBuf, GateError> {
    let root = Path::new("/sys/fs/cgroup");
    if !root.join("cgroup.controllers").is_file() {
        return Err(GateError::ResourceVerificationFailed);
    }
    let relative = Path::new(cgroup_path)
        .strip_prefix("/")
        .map_err(|_| GateError::ResourceVerificationFailed)?;
    if relative.as_os_str().is_empty()
        || relative
            .components()
            .any(|part| !matches!(part, std::path::Component::Normal(_)))
    {
        return Err(GateError::ResourceVerificationFailed);
    }
    let canonical_root = root
        .canonicalize()
        .map_err(|_| GateError::ResourceVerificationFailed)?;
    let cgroup_dir = root
        .join(relative)
        .canonicalize()
        .map_err(|_| GateError::ResourceVerificationFailed)?;
    if !cgroup_dir.starts_with(&canonical_root) || !cgroup_dir.is_dir() {
        return Err(GateError::ResourceVerificationFailed);
    }
    Ok(cgroup_dir)
}

#[cfg(target_os = "linux")]
#[allow(dead_code)] // Used by the feature-gated harmless QEMU supervisor smoke test.
fn find_pinned_process_in_cgroup(
    cgroup_path: &str,
    pinned_executable: &std::fs::File,
) -> Result<u32, GateError> {
    use std::os::unix::fs::MetadataExt;
    use std::time::{Duration, Instant};

    let cgroup_dir = resolve_cgroup_v2_directory(cgroup_path)?;
    let expected = pinned_executable
        .metadata()
        .map_err(|_| GateError::ResourceVerificationFailed)?;
    let deadline = Instant::now() + Duration::from_secs(3);

    loop {
        let process_list = std::fs::read_to_string(cgroup_dir.join("cgroup.procs"))
            .map_err(|_| GateError::ResourceVerificationFailed)?;
        let mut process_ids = std::collections::BTreeSet::new();
        let mut matches = Vec::new();

        for line in process_list.lines() {
            let pid = line
                .trim()
                .parse::<u32>()
                .map_err(|_| GateError::ResourceVerificationFailed)?;
            if pid == 0 || !process_ids.insert(pid) {
                return Err(GateError::ResourceVerificationFailed);
            }
            let executable = match std::fs::File::open(format!("/proc/{pid}/exe")) {
                Ok(executable) => executable,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => return Err(GateError::ResourceVerificationFailed),
            };
            let actual = executable
                .metadata()
                .map_err(|_| GateError::ResourceVerificationFailed)?;
            if actual.dev() == expected.dev() && actual.ino() == expected.ino() {
                matches.push(pid);
            }
        }

        if matches.len() > 1 {
            return Err(GateError::ResourceVerificationFailed);
        }
        if let Some(pid) = matches.first() {
            return Ok(*pid);
        }
        if Instant::now() >= deadline {
            return Err(GateError::ResourceVerificationFailed);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(target_os = "linux")]
fn parse_proc_status_fields(
    status: &str,
) -> Result<std::collections::BTreeMap<String, String>, GateError> {
    let mut fields = std::collections::BTreeMap::new();
    for line in status.lines().filter(|line| !line.trim().is_empty()) {
        let (key, value) = line
            .split_once(":")
            .ok_or(GateError::ResourceVerificationFailed)?;
        let key = key.trim();
        if key.is_empty()
            || fields
                .insert(key.to_owned(), value.trim().to_owned())
                .is_some()
        {
            return Err(GateError::ResourceVerificationFailed);
        }
    }
    Ok(fields)
}

#[cfg(target_os = "linux")]
fn verify_helper_descriptor_numbers(descriptors: &[u32]) -> Result<(), GateError> {
    let mut seen = std::collections::BTreeSet::new();
    for descriptor in descriptors {
        if *descriptor > 2 || !seen.insert(*descriptor) {
            eprintln!("helper security verification failed check=descriptor_hygiene");
            return Err(GateError::ResourceVerificationFailed);
        }
    }
    // stdin and stdout are the one-shot READY/GO protocol channels. stderr
    // may be present (or closed) depending on the launcher's logging policy.
    if !seen.contains(&0) || !seen.contains(&1) {
        eprintln!(
            "helper security verification failed check=descriptor_hygiene missing_protocol_stream"
        );
        return Err(GateError::ResourceVerificationFailed);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn verify_helper_descriptor_hygiene(pid: u32) -> Result<(), GateError> {
    let directory = std::fs::read_dir(format!("/proc/{pid}/fd")).map_err(|_| {
        eprintln!("helper security verification failed check=descriptor_directory_read");
        GateError::ResourceVerificationFailed
    })?;
    let mut descriptors = Vec::new();
    for entry in directory {
        let entry = entry.map_err(|_| GateError::ResourceVerificationFailed)?;
        let name = entry.file_name();
        let descriptor = name
            .to_str()
            .and_then(|value| value.parse::<u32>().ok())
            .ok_or(GateError::ResourceVerificationFailed)?;
        descriptors.push(descriptor);
    }
    verify_helper_descriptor_numbers(&descriptors)
}

#[cfg(target_os = "linux")]
fn verify_helper_proc_status(status: &str) -> Result<(), GateError> {
    let fields = parse_proc_status_fields(status).inspect_err(|_| {
        eprintln!("helper security verification failed check=proc_status_parse");
    })?;
    let checks = [
        (
            "NoNewPrivs",
            fields.get("NoNewPrivs").map(String::as_str) == Some("1"),
        ),
        (
            "Seccomp",
            fields.get("Seccomp").map(String::as_str) == Some("2"),
        ),
        (
            "Threads",
            fields
                .get("Threads")
                .and_then(|value| value.parse::<u32>().ok())
                == Some(1),
        ),
        (
            "Seccomp_filters",
            fields
                .get("Seccomp_filters")
                .and_then(|value| value.parse::<u32>().ok())
                .is_some_and(|count| count > 0),
        ),
    ];
    for (property, passed) in checks {
        if !passed {
            eprintln!("helper security verification failed check=proc_status property={property}");
            return Err(GateError::ResourceVerificationFailed);
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn verify_helper_namespace_isolation(pid: u32) -> Result<(), GateError> {
    use std::os::unix::fs::MetadataExt;

    for namespace in ["user", "mnt", "pid", "ipc", "net", "uts"] {
        let helper = std::fs::metadata(format!("/proc/{pid}/ns/{namespace}")).map_err(|_| {
            eprintln!(
                "helper security verification failed check=namespace_read namespace={namespace}"
            );
            GateError::ResourceVerificationFailed
        })?;
        let host = std::fs::metadata(format!("/proc/self/ns/{namespace}")).map_err(|_| {
            eprintln!(
                "helper security verification failed check=host_namespace_read namespace={namespace}"
            );
            GateError::ResourceVerificationFailed
        })?;
        if helper.dev() == host.dev() && helper.ino() == host.ino() {
            eprintln!(
                "helper security verification failed check=namespace_isolation namespace={namespace}"
            );
            return Err(GateError::ResourceVerificationFailed);
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq, Eq)]
struct ProcMountInfoEntry {
    mount_id: u64,
    parent_id: u64,
    mount_point: String,
    options: std::collections::BTreeSet<String>,
    fs_type: String,
}

#[cfg(target_os = "linux")]
fn parse_proc_mountinfo(input: &str) -> Result<Vec<ProcMountInfoEntry>, GateError> {
    let mut entries = Vec::new();
    let mut mount_ids = std::collections::BTreeSet::new();
    for line in input.lines().filter(|line| !line.trim().is_empty()) {
        let fields: Vec<_> = line.split_whitespace().collect();
        let separator = fields
            .iter()
            .position(|field| *field == "-")
            .ok_or(GateError::ResourceVerificationFailed)?;
        if separator < 6 || fields.len() < separator + 4 {
            return Err(GateError::ResourceVerificationFailed);
        }
        let mount_id = fields[0]
            .parse::<u64>()
            .map_err(|_| GateError::ResourceVerificationFailed)?;
        let parent_id = fields[1]
            .parse::<u64>()
            .map_err(|_| GateError::ResourceVerificationFailed)?;
        if mount_id == 0 || !mount_ids.insert(mount_id) || !fields[4].starts_with("/") {
            return Err(GateError::ResourceVerificationFailed);
        }
        let options = fields[5]
            .split(",")
            .filter(|option| !option.is_empty())
            .map(str::to_owned)
            .collect();
        let fs_type = fields[separator + 1].to_owned();
        entries.push(ProcMountInfoEntry {
            mount_id,
            parent_id,
            mount_point: fields[4].to_owned(),
            options,
            fs_type,
        });
    }
    if entries.is_empty() {
        return Err(GateError::ResourceVerificationFailed);
    }
    Ok(entries)
}

#[cfg(target_os = "linux")]
fn mount_path_is_ancestor(ancestor: &str, path: &str) -> bool {
    if ancestor == "/" {
        path != "/"
    } else {
        path.strip_prefix(ancestor)
            .is_some_and(|suffix| suffix.starts_with("/"))
    }
}

/// Return only mount records that are visible through the process root.
///
/// Linux mountinfo includes mount layers that are hidden beneath a later mount.
/// A newly stacked mount points to the layer it covers through parent_id. For
/// nested mountpoints, however, a mount below an obsolete parent layer is not
/// visible even if it is the only record at its own pathname. Resolve each
/// pathname from its visible parent: select the unique base layer attached to
/// that parent, then follow same-path child layers to the visible top layer.
#[cfg(target_os = "linux")]
fn visible_proc_mounts<'a>(
    entries: &'a [ProcMountInfoEntry],
) -> Result<Vec<&'a ProcMountInfoEntry>, GateError> {
    use std::collections::{BTreeMap, BTreeSet};

    let mut by_id = BTreeMap::new();
    let mut by_path: BTreeMap<&str, Vec<&ProcMountInfoEntry>> = BTreeMap::new();
    for entry in entries {
        if by_id.insert(entry.mount_id, entry).is_some() {
            return Err(GateError::ResourceVerificationFailed);
        }
        by_path
            .entry(entry.mount_point.as_str())
            .or_default()
            .push(entry);
    }

    // Process ancestors before descendants so every mountpoint is resolved
    // against the mount that actually covers its nearest mounted parent.
    let mut groups: Vec<_> = by_path.into_iter().collect();
    groups.sort_by(|left, right| {
        left.0
            .len()
            .cmp(&right.0.len())
            .then_with(|| left.0.cmp(right.0))
    });

    let mut visible_by_path: BTreeMap<&str, &'a ProcMountInfoEntry> = BTreeMap::new();
    for (mount_point, group) in groups {
        let group_ids: BTreeSet<u64> = group.iter().map(|entry| entry.mount_id).collect();

        let base_layers: Vec<_> = if mount_point == "/" {
            // The process root's parent can be outside its visible root and
            // therefore absent from mountinfo. A root stack has one base layer
            // whose parent is not another layer at "/".
            group
                .iter()
                .copied()
                .filter(|entry| !group_ids.contains(&entry.parent_id))
                .collect()
        } else {
            let nearest_parent = visible_by_path
                .iter()
                .filter(|(ancestor_path, _)| mount_path_is_ancestor(ancestor_path, mount_point))
                .max_by_key(|(ancestor_path, _)| ancestor_path.len())
                .map(|(_, entry)| entry.mount_id);

            let Some(nearest_parent) = nearest_parent else {
                // No visible ancestor means this path is underneath a hidden
                // mount tree and cannot be reached from the process root.
                continue;
            };
            group
                .iter()
                .copied()
                .filter(|entry| entry.parent_id == nearest_parent)
                .collect()
        };

        if base_layers.is_empty() {
            // This record belongs to a hidden ancestor mount, not the visible
            // tree. Required visible paths are checked after this traversal.
            continue;
        }
        if base_layers.len() != 1 {
            eprintln!(
                "helper mount verification failed check=mount_stack_ambiguous path={mount_point}"
            );
            return Err(GateError::ResourceVerificationFailed);
        }

        // Starting at the visible base, follow mounts stacked at this exact
        // pathname. Reject ambiguous branches instead of choosing by file order.
        let mut current = base_layers[0];
        let mut visited = BTreeSet::new();
        loop {
            if !visited.insert(current.mount_id) {
                eprintln!(
                    "helper mount verification failed check=mount_stack_cycle path={mount_point}"
                );
                return Err(GateError::ResourceVerificationFailed);
            }
            let next_layers: Vec<_> = group
                .iter()
                .copied()
                .filter(|entry| entry.parent_id == current.mount_id)
                .collect();
            if next_layers.is_empty() {
                break;
            }
            if next_layers.len() != 1 {
                eprintln!(
                    "helper mount verification failed check=mount_stack_branch path={mount_point}"
                );
                return Err(GateError::ResourceVerificationFailed);
            }
            current = next_layers[0];
        }

        visible_by_path.insert(mount_point, current);
    }

    if !visible_by_path.contains_key("/") {
        return Err(GateError::ResourceVerificationFailed);
    }

    Ok(visible_by_path.into_values().collect())
}

#[cfg(target_os = "linux")]
fn mount_access_summary<'a>(options: impl IntoIterator<Item = &'a String>) -> &'static str {
    let (mut has_rw, mut has_ro) = (false, false);
    for option in options {
        has_rw |= option == "rw";
        has_ro |= option == "ro";
    }
    match (has_rw, has_ro) {
        (true, false) => "rw",
        (false, true) => "ro",
        (true, true) => "rw+ro",
        (false, false) => "unspecified",
    }
}

#[cfg(target_os = "linux")]
fn verify_helper_mount_layout_with_profile(
    mountinfo: &str,
    require_wine_mount: bool,
) -> Result<(), GateError> {
    // Bubblewrap --dev creates /dev/pts. --proc may also bind selected
    // sensitive procfs subtrees read-only when the kernel exposes them writable.
    const EXPECTED: [(&str, &str, Option<&str>, bool); 21] = [
        ("/", "ro", None, true),
        (SANDBOX_EXECUTABLE_PATH, "ro", None, true),
        ("/usr/lib/nexaos/nexa-landlock-exec", "ro", None, true),
        ("/usr/bin/wine", "ro", None, true),
        ("/home", "rw", Some("tmpfs"), true),
        ("/home/nexa", "rw", None, true),
        ("/tmp", "rw", Some("tmpfs"), true),
        ("/proc", "rw", Some("proc"), true),
        ("/dev", "rw", Some("tmpfs"), true),
        ("/dev/pts", "rw", Some("devpts"), true),
        ("/dev/null", "rw", None, true),
        ("/dev/zero", "rw", None, true),
        ("/dev/full", "rw", None, true),
        ("/dev/random", "rw", None, true),
        ("/dev/urandom", "rw", None, true),
        ("/dev/tty", "rw", None, true),
        ("/dev/console", "rw", None, false),
        ("/proc/sys", "ro", Some("proc"), false),
        ("/proc/sysrq-trigger", "ro", Some("proc"), false),
        ("/proc/irq", "ro", Some("proc"), false),
        ("/proc/bus", "ro", Some("proc"), false),
    ];
    let entries = parse_proc_mountinfo(mountinfo).inspect_err(|_| {
        eprintln!("helper mount verification failed check=parse_mountinfo");
    })?;
    let visible_entries = visible_proc_mounts(&entries).inspect_err(|_| {
        eprintln!("helper mount verification failed check=visible_mount_tree");
    })?;
    let observed_paths: std::collections::BTreeSet<&str> = visible_entries
        .iter()
        .map(|entry| entry.mount_point.as_str())
        .collect();

    for entry in &visible_entries {
        if !require_wine_mount && entry.mount_point == "/usr/bin/wine" {
            eprintln!("helper mount verification failed check=unexpected_wine_mount");
            return Err(GateError::ResourceVerificationFailed);
        }
        // The smoke-only runtime uses the host root as a read-only fixture.
        // Mask inherited host mounts at /sys and /run with private tmpfs mounts;
        // these two mounts are never accepted by the production Wine profile.
        if !require_wine_mount && matches!(entry.mount_point.as_str(), "/sys" | "/run") {
            if entry.fs_type != "tmpfs"
                || !entry.options.contains("rw")
                || entry.options.contains("ro")
            {
                eprintln!(
                    "helper mount verification failed check=smoke_mask_mount path={}",
                    entry.mount_point
                );
                return Err(GateError::ResourceVerificationFailed);
            }
            continue;
        }
        let Some((expected_path, access, fs_type, _)) = EXPECTED
            .iter()
            .find(|(path, _, _, _)| *path == entry.mount_point)
        else {
            eprintln!("helper mount verification failed check=unexpected_mountpoint");
            return Err(GateError::ResourceVerificationFailed);
        };
        if !entry.options.contains(*access)
            || entry
                .options
                .contains(if *access == "ro" { "rw" } else { "ro" })
            || fs_type.is_some_and(|expected| entry.fs_type != expected)
            || entry.mount_point != *expected_path
        {
            eprintln!(
                "helper mount verification failed check=mount_policy path={} expected={}/{} actual={}/{}",
                expected_path,
                access,
                fs_type.unwrap_or("any"),
                mount_access_summary(&entry.options),
                entry.fs_type
            );
            return Err(GateError::ResourceVerificationFailed);
        }
    }

    for (path, _, _, required) in EXPECTED {
        let required = required && (require_wine_mount || path != "/usr/bin/wine");
        if required && !observed_paths.contains(path) {
            eprintln!("helper mount verification failed check=required_mount_missing path={path}");
            return Err(GateError::ResourceVerificationFailed);
        }
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
fn verify_helper_mount_layout(mountinfo: &str) -> Result<(), GateError> {
    verify_helper_mount_layout_with_profile(mountinfo, true)
}

#[cfg(target_os = "linux")]
fn open_process_pidfd(pid: u32) -> Result<std::os::fd::OwnedFd, GateError> {
    use std::os::fd::FromRawFd;

    let pid = libc::pid_t::try_from(pid).map_err(|_| GateError::ResourceVerificationFailed)?;
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open as libc::c_long, pid, 0u32) };
    if fd < 0 {
        return Err(GateError::ResourceVerificationFailed);
    }
    let fd = i32::try_from(fd).map_err(|_| GateError::ResourceVerificationFailed)?;
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

#[cfg(target_os = "linux")]
fn ensure_pidfd_alive(pidfd: &std::os::fd::OwnedFd) -> Result<(), GateError> {
    use std::os::fd::AsRawFd;

    let mut descriptor = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let result = unsafe { libc::poll(&mut descriptor, 1, 0) };
    if result == 0 && descriptor.revents == 0 {
        Ok(())
    } else {
        Err(GateError::ResourceVerificationFailed)
    }
}

#[cfg(target_os = "linux")]
fn verify_pidfd_executable(
    pid: u32,
    pidfd: &std::os::fd::OwnedFd,
    pinned_executable: &std::fs::File,
) -> Result<(), GateError> {
    use std::os::unix::fs::MetadataExt;

    ensure_pidfd_alive(pidfd)?;
    let actual_executable = std::fs::File::open(format!("/proc/{pid}/exe"))
        .map_err(|_| GateError::ResourceVerificationFailed)?;
    let actual = actual_executable
        .metadata()
        .map_err(|_| GateError::ResourceVerificationFailed)?;
    let expected = pinned_executable
        .metadata()
        .map_err(|_| GateError::ResourceVerificationFailed)?;
    if actual.dev() != expected.dev() || actual.ino() != expected.ino() {
        return Err(GateError::ResourceVerificationFailed);
    }
    ensure_pidfd_alive(pidfd)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn pin_process_executable(
    pid: u32,
    pinned_executable: &std::fs::File,
) -> Result<std::os::fd::OwnedFd, GateError> {
    let pidfd = open_process_pidfd(pid)?;
    verify_pidfd_executable(pid, &pidfd, pinned_executable)?;
    Ok(pidfd)
}

#[cfg(target_os = "linux")]
fn verify_process_descends_from(pid: u32, ancestor_pid: u32) -> Result<(), GateError> {
    if pid == 0 || ancestor_pid == 0 || pid == ancestor_pid {
        return Err(GateError::ResourceVerificationFailed);
    }
    let mut current = pid;
    let mut visited = std::collections::BTreeSet::new();
    for _ in 0..32 {
        if !visited.insert(current) {
            return Err(GateError::ResourceVerificationFailed);
        }
        let status = std::fs::read_to_string(format!("/proc/{current}/status"))
            .map_err(|_| GateError::ResourceVerificationFailed)?;
        let fields = parse_proc_status_fields(&status)?;
        let parent = fields
            .get("PPid")
            .and_then(|value| value.parse::<u32>().ok())
            .ok_or(GateError::ResourceVerificationFailed)?;
        if parent == ancestor_pid {
            return Ok(());
        }
        if parent == 0 || parent == current {
            return Err(GateError::ResourceVerificationFailed);
        }
        current = parent;
    }
    Err(GateError::ResourceVerificationFailed)
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
#[allow(dead_code)] // Held across READY/GO to prevent PID reuse and detect exec substitution.
struct VerifiedHelperProcess {
    pid: u32,
    bubblewrap_pid: u32,
    cgroup_path: String,
    require_wine_mount: bool,
    helper_pidfd: std::os::fd::OwnedFd,
    bubblewrap_pidfd: std::os::fd::OwnedFd,
}

#[cfg(target_os = "linux")]
#[allow(dead_code)]
impl VerifiedHelperProcess {
    fn pid(&self) -> u32 {
        self.pid
    }

    fn ensure_alive(&self) -> Result<(), GateError> {
        ensure_pidfd_alive(&self.helper_pidfd)?;
        ensure_pidfd_alive(&self.bubblewrap_pidfd)
    }

    /// Wait until the PIDFD-pinned helper process exits. The same PIDFD remains
    /// attached when the helper execs Wine, so this observes the application
    /// process without trusting a reusable numeric PID.
    fn wait_for_exit(&self, timeout: Option<std::time::Duration>) -> Result<(), GateError> {
        use std::os::fd::AsRawFd;

        let deadline = timeout.map(|duration| {
            if duration.is_zero() {
                std::time::Instant::now()
            } else {
                std::time::Instant::now() + duration
            }
        });
        if deadline.is_some_and(|deadline| deadline <= std::time::Instant::now()) {
            eprintln!("supervisor lifecycle wait_for_exit rejected expired deadline");
            return Err(GateError::ResourceVerificationFailed);
        }
        let mut descriptor = libc::pollfd {
            fd: self.helper_pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            let timeout_ms = match deadline {
                Some(deadline) => {
                    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                    if remaining.is_zero() {
                        eprintln!("supervisor lifecycle wait_for_exit timed out");
                        return Err(GateError::ResourceVerificationFailed);
                    }
                    remaining.as_millis().clamp(1, i32::MAX as u128) as i32
                }
                None => -1,
            };
            descriptor.revents = 0;
            let result = unsafe { libc::poll(&mut descriptor, 1, timeout_ms) };
            if result > 0 && descriptor.revents & libc::POLLIN != 0 {
                return Ok(());
            }
            if result == 0 {
                eprintln!("supervisor lifecycle wait_for_exit poll timed out");
                return Err(GateError::ResourceVerificationFailed);
            }
            if result < 0
                && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
            {
                continue;
            }
            eprintln!(
                "supervisor lifecycle wait_for_exit poll failed result={result} revents={:#x} error={}",
                descriptor.revents,
                std::io::Error::last_os_error()
            );
            return Err(GateError::ResourceVerificationFailed);
        }
    }

    /// Recheck both pinned executable inodes and the live scope immediately
    /// before GO. PIDFDs prevent PID reuse, but do not prevent execve replacing
    /// the executable image of the same process.
    fn ensure_matches(&self, scope: &SystemdScopePlan) -> Result<(), GateError> {
        self.ensure_alive()?;
        verify_pidfd_executable(
            self.pid,
            &self.helper_pidfd,
            &scope._bubblewrap._pinned_landlock_helper,
        )?;
        verify_pidfd_executable(
            self.bubblewrap_pid,
            &self.bubblewrap_pidfd,
            &scope._bubblewrap._pinned_bubblewrap,
        )?;
        verify_process_descends_from(self.pid, self.bubblewrap_pid)?;

        let current_cgroup = scope.read_verified_control_group()?;
        if current_cgroup != self.cgroup_path {
            return Err(GateError::ResourceVerificationFailed);
        }
        verify_cgroup_v2_effective_controls(&self.cgroup_path, self.bubblewrap_pid, scope.limits)?;
        verify_cgroup_v2_effective_controls(&self.cgroup_path, self.pid, scope.limits)?;

        // Re-read the helper's enforced state and mount namespace immediately
        // before release; this also catches an exec or namespace change after
        // the first membership verification.
        let rechecked_pidfd = verify_helper_process_security(
            self.pid,
            &scope._bubblewrap._pinned_landlock_helper,
            self.require_wine_mount,
        )?;
        drop(rechecked_pidfd);
        self.ensure_alive()
    }
}

#[cfg(target_os = "linux")]
fn cgroup_wait_requires_scope_termination(
    result: Result<(), CgroupWaitError>,
) -> Result<bool, GateError> {
    match result {
        Ok(()) => Ok(false),
        Err(CgroupWaitError::TimedOut) => Ok(true),
        Err(CgroupWaitError::VerificationFailed) => Err(GateError::ResourceVerificationFailed),
    }
}

/// Wait for the application process to exit, then verify that its complete
/// systemd cgroup is empty. A lingering descendant triggers whole-scope
/// termination and a second bounded emptiness check. The returned status is
/// the status propagated by systemd-run for the Bubblewrap command; no
/// fabricated status is accepted.
#[cfg(target_os = "linux")]
#[allow(dead_code)] // Reserved for the production backend; QEMU exercises the same path.
fn supervise_scope_exit(
    child: &mut std::process::Child,
    scope: &SystemdScopePlan,
    verified: &VerifiedHelperProcess,
    application_exit_timeout: Option<std::time::Duration>,
) -> Result<(std::process::ExitStatus, bool), GateError> {
    verified
        .wait_for_exit(application_exit_timeout)
        .map_err(|error| {
            eprintln!("supervisor lifecycle failed waiting for application PIDFD: {error:?}");
            error
        })?;

    let descendants_terminated = cgroup_wait_requires_scope_termination(wait_for_cgroup_empty(
        &verified.cgroup_path,
        std::time::Duration::from_secs(2),
    ))?;
    if descendants_terminated {
        // Only a verified, still-populated cgroup authorizes whole-scope
        // termination. Unreadable or malformed state fails closed.
        eprintln!("supervisor lifecycle result=application_exited_descendants_remain");
        stop_scope_bounded(&scope.unit_name);
        wait_for_cgroup_empty(&verified.cgroup_path, std::time::Duration::from_secs(5))
            .map_err(|_| GateError::ResourceVerificationFailed)?;
        eprintln!("supervisor lifecycle result=scope_empty_after_termination");
    }

    // Once the cgroup is empty, systemd-run must finish promptly and return
    // the command status. A stuck client is not allowed to outlive the gate.
    let status = wait_child_bounded(child, std::time::Duration::from_secs(5))?;
    eprintln!("supervisor lifecycle result=application_exit_status_preserved status={status}");
    Ok((status, descendants_terminated))
}
#[cfg(target_os = "linux")]
fn verify_helper_process_security(
    pid: u32,
    pinned_helper: &std::fs::File,
    require_wine_mount: bool,
) -> Result<std::os::fd::OwnedFd, GateError> {
    let pidfd = pin_process_executable(pid, pinned_helper).inspect_err(|_| {
        eprintln!("helper security verification failed check=executable_identity");
    })?;

    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).map_err(|error| {
        eprintln!("helper security verification failed check=proc_status_read");
        let _ = error;
        GateError::ResourceVerificationFailed
    })?;
    verify_helper_proc_status(&status)?;
    // The helper must have closed every inherited pinned runtime/app FD before
    // READY. Check the live table independently rather than trusting its claim.
    verify_helper_descriptor_hygiene(pid)?;
    verify_helper_namespace_isolation(pid)?;
    let mountinfo = std::fs::read_to_string(format!("/proc/{pid}/mountinfo")).map_err(|error| {
        eprintln!("helper security verification failed check=mountinfo_read");
        let _ = error;
        GateError::ResourceVerificationFailed
    })?;
    verify_helper_mount_layout_with_profile(&mountinfo, require_wine_mount)?;
    // The pinned helper emits READY only after its hard-requirement Landlock
    // policy and seccomp filter both succeed.
    ensure_pidfd_alive(&pidfd).inspect_err(|_| {
        eprintln!("helper security verification failed check=pidfd_alive");
    })?;
    Ok(pidfd)
}

/// Argument-vector-only systemd scope wrapper around a Bubblewrap plan.
/// The caller must later verify the resulting cgroup properties before any
/// enforcement receipt can be issued; these arguments alone are not evidence.
/// Validated systemd scope plan. Command identity and arguments remain
/// private so an external caller cannot rewrite the resource-control request.
///
/// ```compile_fail
/// use nexa_sandbox_supervisor::SystemdScopePlan;
/// fn rewrite(plan: &mut SystemdScopePlan) {
///     plan.args.clear();
///     plan.program = "/bin/sh".into();
///     plan.unit_name = "unrelated.scope".into();
/// }
/// ```
#[cfg(unix)]
#[derive(Debug)]
pub struct SystemdScopePlan {
    // Keep the executable, command vector, and unit identity immutable outside
    // this crate so the validated scope plan cannot be rewritten by callers.
    program: PathBuf,
    args: Vec<std::ffi::OsString>,
    unit_name: String,
    limits: SystemdResourceLimits,
    // Keep the complete Bubblewrap plan and its pinned descriptors alive.
    _bubblewrap: BubblewrapPlan,
}

/// Validate the unprivileged systemd user's private runtime directory and bus socket.
#[cfg(target_os = "linux")]
fn validate_user_runtime_dir(path: &Path) -> Result<PathBuf, GateError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    if !path.is_absolute()
        || path.components().any(|component| {
            !matches!(
                component,
                std::path::Component::RootDir | std::path::Component::Normal(_)
            )
        })
    {
        return Err(GateError::ResourceVerificationFailed);
    }

    let metadata =
        std::fs::symlink_metadata(path).map_err(|_| GateError::ResourceVerificationFailed)?;
    let effective_uid = unsafe { libc::geteuid() };
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != effective_uid
        || metadata.mode() & 0o077 != 0
    {
        return Err(GateError::ResourceVerificationFailed);
    }

    let canonical = path
        .canonicalize()
        .map_err(|_| GateError::ResourceVerificationFailed)?;
    if canonical != path {
        return Err(GateError::ResourceVerificationFailed);
    }

    let bus_socket = canonical.join("bus");
    let bus_metadata = std::fs::symlink_metadata(&bus_socket)
        .map_err(|_| GateError::ResourceVerificationFailed)?;
    if !bus_metadata.file_type().is_socket() || bus_metadata.uid() != effective_uid {
        return Err(GateError::ResourceVerificationFailed);
    }
    Ok(canonical)
}

/// Configure a child process so only an explicit descriptor allowlist survives exec.
/// This function must only be used for the immediately-following spawn; it does not
/// change the parent process's FD flags.
#[cfg(target_os = "linux")]
fn install_descriptor_handoff(
    command: &mut std::process::Command,
    descriptors: [std::os::fd::RawFd; 6],
) -> Result<(), GateError> {
    // Validate the whitelist in the parent before installing a pre-exec hook.
    for (index, fd) in descriptors.iter().enumerate() {
        if *fd < 3
            || descriptors[..index].iter().any(|previous| previous == fd)
            || unsafe { libc::fcntl(*fd, libc::F_GETFD) } == -1
        {
            return Err(GateError::DescriptorHandoffFailed);
        }
    }

    use std::os::unix::process::CommandExt;
    // close_range(CLOEXEC) prevents every unrelated descriptor from crossing
    // exec. Only the pinned Bubblewrap executable and five input descriptors
    // (app, state, helper, Wine, and runtime root) are made inheritable.
    // There is intentionally no fallback on kernels
    // that lack close_range(CLOSE_RANGE_CLOEXEC).
    unsafe {
        command.pre_exec(move || {
            let result = libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            );
            if result == -1 {
                return Err(std::io::Error::last_os_error());
            }
            // A systemd .scope groups processes that the client already
            // created; systemd's NoNewPrivileges unit property does not set
            // this irreversible process flag for them. Set it on the client
            // child before exec so systemd-run and its Bubblewrap child inherit it.
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            for fd in descriptors {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_command_bounded(
    command: &mut std::process::Command,
    timeout: std::time::Duration,
    capture_stderr: bool,
) -> Result<std::process::Output, GateError> {
    use std::process::Stdio;
    use std::time::Instant;

    if timeout.is_zero() {
        return Err(GateError::ResourceVerificationFailed);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(if capture_stderr {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    let mut child = command
        .spawn()
        .map_err(|_| GateError::ResourceVerificationFailed)?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                return child
                    .wait_with_output()
                    .map_err(|_| GateError::ResourceVerificationFailed);
            }
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Ok(None) => {
                eprintln!("supervisor lifecycle systemd-run client exceeded bounded wait");
                let _ = child.kill();
                let _ = child.wait();
                return Err(GateError::ResourceVerificationFailed);
            }
            Err(error) => {
                eprintln!("supervisor lifecycle failed waiting for systemd-run client: {error}");
                let _ = child.kill();
                let _ = child.wait();
                return Err(GateError::ResourceVerificationFailed);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn wait_child_bounded(
    child: &mut std::process::Child,
    timeout: std::time::Duration,
) -> Result<std::process::ExitStatus, GateError> {
    use std::time::{Duration, Instant};

    if timeout.is_zero() {
        return Err(GateError::ResourceVerificationFailed);
    }
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(GateError::ResourceVerificationFailed);
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(GateError::ResourceVerificationFailed);
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CgroupWaitError {
    TimedOut,
    VerificationFailed,
}

#[cfg(target_os = "linux")]
fn wait_for_cgroup_empty(
    cgroup_path: &str,
    timeout: std::time::Duration,
) -> Result<(), CgroupWaitError> {
    use std::time::{Duration, Instant};

    let relative = Path::new(cgroup_path).strip_prefix("/").map_err(|error| {
        eprintln!("cgroup wait rejected path without root prefix: {error}");
        CgroupWaitError::VerificationFailed
    })?;
    if relative.as_os_str().is_empty()
        || relative
            .components()
            .any(|part| !matches!(part, std::path::Component::Normal(_)))
    {
        eprintln!("cgroup wait rejected unsafe relative path");
        return Err(CgroupWaitError::VerificationFailed);
    }
    let directory = Path::new("/sys/fs/cgroup").join(relative);
    let deadline = Instant::now() + timeout;
    loop {
        let events = match std::fs::read_to_string(directory.join("cgroup.events")) {
            Ok(events) => events,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                eprintln!("cgroup wait failed reading cgroup.events: {error}");
                return Err(CgroupWaitError::VerificationFailed);
            }
        };
        let processes = match std::fs::read_to_string(directory.join("cgroup.procs")) {
            Ok(processes) => processes,
            Err(error) => {
                eprintln!("cgroup wait failed reading cgroup.procs: {error}");
                return Err(CgroupWaitError::VerificationFailed);
            }
        };
        if cgroup_is_empty(&events, &processes).map_err(|error| {
            eprintln!("cgroup wait rejected state snapshot: {error:?}");
            CgroupWaitError::VerificationFailed
        })? {
            return Ok(());
        }
        if Instant::now() >= deadline {
            eprintln!("cgroup wait timed out while cgroup remained populated");
            return Err(CgroupWaitError::TimedOut);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}
#[cfg(target_os = "linux")]
fn parse_cgroup_process_ids(processes: &str) -> Result<std::collections::BTreeSet<u32>, GateError> {
    let mut process_ids = std::collections::BTreeSet::new();
    for line in processes.lines() {
        let pid = line
            .trim()
            .parse::<u32>()
            .map_err(|_| GateError::ResourceVerificationFailed)?;
        if pid == 0 || !process_ids.insert(pid) {
            return Err(GateError::ResourceVerificationFailed);
        }
    }
    Ok(process_ids)
}

#[cfg(target_os = "linux")]
fn cgroup_is_empty(events: &str, processes: &str) -> Result<bool, GateError> {
    let mut populated = None;
    for line in events.lines() {
        if let Some(value) = line.strip_prefix("populated ") {
            if populated.is_some() {
                return Err(GateError::ResourceVerificationFailed);
            }
            let value = value
                .parse::<u8>()
                .map_err(|_| GateError::ResourceVerificationFailed)?;
            if value > 1 {
                return Err(GateError::ResourceVerificationFailed);
            }
            populated = Some(value);
        }
    }
    let populated = populated.ok_or(GateError::ResourceVerificationFailed)?;
    let process_ids = parse_cgroup_process_ids(processes)?;
    Ok(populated == 0 && process_ids.is_empty())
}

#[cfg(target_os = "linux")]
fn run_scope_stop_requests<K, S>(
    unit_name: &str,
    kill: K,
    stop: S,
) -> (Result<(), String>, Result<(), String>)
where
    K: FnOnce(&str) -> Result<(), String>,
    S: FnOnce(&str) -> Result<(), String>,
{
    // Evaluate both independently: one failure must never suppress the other.
    let kill_result = kill(unit_name);
    let stop_result = stop(unit_name);
    (kill_result, stop_result)
}

#[cfg(all(target_os = "linux", feature = "qemu-smoke"))]
fn stop_then_verify_empty(
    stop: impl FnOnce(),
    verify_empty: impl FnOnce() -> Result<(), GateError>,
) -> Result<(), GateError> {
    stop();
    verify_empty()
}

#[cfg(target_os = "linux")]
fn stop_scope_bounded(unit_name: &str) {
    let (kill_result, stop_result) = run_scope_stop_requests(
        unit_name,
        |unit_name| {
            let mut command = std::process::Command::new("/usr/bin/systemctl");
            command.args([
                "--user",
                "kill",
                "--signal=SIGKILL",
                "--kill-whom=all",
                unit_name,
            ]);
            let output =
                run_command_bounded(&mut command, std::time::Duration::from_secs(3), false)
                    .map_err(|error| format!("{error:?}"))?;
            if output.status.success() {
                Ok(())
            } else {
                Err(format!("status={}", output.status))
            }
        },
        |unit_name| {
            let mut command = std::process::Command::new("/usr/bin/systemctl");
            command.args(["--user", "--no-block", "stop", unit_name]);
            let output =
                run_command_bounded(&mut command, std::time::Duration::from_secs(3), false)
                    .map_err(|error| format!("{error:?}"))?;
            if output.status.success() {
                Ok(())
            } else {
                Err(format!("status={}", output.status))
            }
        },
    );

    if let Err(error) = kill_result {
        eprintln!("supervisor cleanup step=kill_scope error={error}");
    }
    if let Err(error) = stop_result {
        eprintln!("supervisor cleanup step=stop_scope error={error}");
    }
}

#[cfg(all(target_os = "linux", feature = "qemu-smoke"))]
fn stop_scope_and_verify_empty(scope: &SystemdScopePlan) -> Result<(), GateError> {
    // Capture the scope's verified cgroup while systemd still exposes its
    // effective resource properties. A successful kill/stop request alone is
    // not proof that every process in the scope has exited.
    let cgroup_path = scope.read_verified_control_group()?;
    stop_then_verify_empty(
        || stop_scope_bounded(&scope.unit_name),
        || {
            wait_for_cgroup_empty(&cgroup_path, std::time::Duration::from_secs(5))
                .map_err(|_| GateError::ResourceVerificationFailed)
        },
    )
}

#[cfg(all(target_os = "linux", feature = "qemu-smoke"))]
struct ScopeCleanupGuard {
    unit_name: String,
    armed: bool,
}

#[cfg(all(target_os = "linux", feature = "qemu-smoke"))]
impl ScopeCleanupGuard {
    fn new(unit_name: String) -> Self {
        Self {
            unit_name,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }

    fn verify_and_disarm(
        &mut self,
        verify: impl FnOnce() -> Result<(), GateError>,
    ) -> Result<(), GateError> {
        verify()?;
        self.disarm();
        Ok(())
    }
}

#[cfg(all(target_os = "linux", feature = "qemu-smoke"))]
impl Drop for ScopeCleanupGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        // Drop cannot wait on D-Bus. Issue asynchronous whole-scope teardown
        // as a last-resort fallback; normal error paths use stop_scope_bounded.
        let _ = std::process::Command::new("/usr/bin/systemctl")
            .args([
                "--user",
                "kill",
                "--signal=SIGKILL",
                "--kill-whom=all",
                &self.unit_name,
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
        let _ = std::process::Command::new("/usr/bin/systemctl")
            .args(["--user", "--no-block", "stop", &self.unit_name])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
}

#[cfg(unix)]
impl SystemdScopePlan {
    /// Prepare the systemd-run command with strict descriptor inheritance.
    /// No process is started by this method; callers must still verify the
    /// created scope and its child process before any launch permit is issued.
    #[cfg(target_os = "linux")]
    #[allow(dead_code)] // Reserved for the in-crate supervisor orchestrator; not a public spawn API.
    fn prepare_command(&self) -> Result<std::process::Command, GateError> {
        let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .ok_or(GateError::ResourceVerificationFailed)?;
        self.prepare_command_with_runtime_dir(&runtime_dir)
    }

    #[cfg(target_os = "linux")]
    fn prepare_command_with_runtime_dir(
        &self,
        runtime_dir: &Path,
    ) -> Result<std::process::Command, GateError> {
        let runtime_dir = validate_user_runtime_dir(runtime_dir)?;
        let bus_path = runtime_dir.join("bus");
        let bus_address = format!(
            "unix:path={}",
            bus_path
                .to_str()
                .ok_or(GateError::ResourceVerificationFailed)?
        );

        let mut command = std::process::Command::new(&self.program);
        command
            .args(&self.args)
            .env_clear()
            .env("XDG_RUNTIME_DIR", &runtime_dir)
            .env("DBUS_SESSION_BUS_ADDRESS", bus_address)
            .env("PATH", "/usr/bin:/bin")
            .env("LANG", "C.UTF-8")
            // The pinned helper emits READY on stdout and waits for GO on
            // stdin. Only the future in-crate supervisor may consume these pipes.
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());
        install_descriptor_handoff(&mut command, self._bubblewrap.pinned_source_fds())?;
        Ok(command)
    }

    /// Re-read systemd's effective unit properties. The result is tied to
    /// this plan's deterministic unit name and exact resource policy.
    #[cfg(target_os = "linux")]
    fn read_verified_control_group(&self) -> Result<String, GateError> {
        let mut command = std::process::Command::new("/usr/bin/systemctl");
        command.args([
            "--user",
            "show",
            "--no-pager",
            "--property=ActiveState",
            "--property=SubState",
            "--property=ControlGroup",
            "--property=MemoryMax",
            "--property=CPUQuotaPerSecUSec",
            "--property=TasksMax",
            "--property=IOWeight",
            "--property=MemoryAccounting",
            "--property=CPUAccounting",
            "--property=TasksAccounting",
            "--property=KillMode",
            "--property=SendSIGKILL",
            "--property=CollectMode",
            &self.unit_name,
        ]);
        let output = run_command_bounded(&mut command, std::time::Duration::from_secs(5), true)
            .map_err(|error| {
                eprintln!("systemd property read-back command failed error={error:?}");
                error
            })?;
        if !output.status.success() {
            let stderr: String = String::from_utf8_lossy(&output.stderr)
                .chars()
                .filter(|character| !character.is_control())
                .take(160)
                .collect();
            eprintln!(
                "systemd property read-back command exit_status={} stderr={stderr}",
                output.status.code().unwrap_or(-1)
            );
            return Err(GateError::ResourceVerificationFailed);
        }
        let properties = String::from_utf8(output.stdout).map_err(|_| {
            eprintln!("systemd property read-back returned non_utf8_stdout");
            GateError::ResourceVerificationFailed
        })?;
        verify_systemd_scope_properties(&properties, self.limits, &self.unit_name)?;
        let properties = parse_systemd_scope_properties(&properties)?;
        Ok(properties
            .get("ControlGroup")
            .ok_or_else(|| {
                eprintln!("systemd property read-back missing_property=ControlGroup");
                GateError::ResourceVerificationFailed
            })?
            .clone())
    }

    #[cfg(target_os = "linux")]
    fn report_verification_failure<T>(
        step: &str,
        result: Result<T, GateError>,
    ) -> Result<T, GateError> {
        result.map_err(|error| {
            eprintln!("supervisor process verification step={step} error={error:?}");
            error
        })
    }

    /// Verify the Bubblewrap monitor and pinned Landlock helper in the exact
    /// systemd scope. Both process identities are PIDFD-pinned before READY/GO.
    #[cfg(target_os = "linux")]
    #[allow(dead_code)] // Called only by the feature-gated harmless QEMU smoke runner.
    fn verify_process_membership(
        &self,
        systemd_run_pid: u32,
        require_wine_mount: bool,
    ) -> Result<VerifiedHelperProcess, GateError> {
        let bubblewrap_pid = Self::report_verification_failure(
            "find_bubblewrap_child_pid",
            self._bubblewrap.find_bubblewrap_child_pid(systemd_run_pid),
        )?;
        let bubblewrap_pidfd = Self::report_verification_failure(
            "pin_bubblewrap_executable",
            pin_process_executable(bubblewrap_pid, &self._bubblewrap._pinned_bubblewrap),
        )?;
        let cgroup_path = Self::report_verification_failure(
            "read_verified_control_group",
            self.read_verified_control_group(),
        )?;
        Self::report_verification_failure(
            "verify_bubblewrap_cgroup_controls",
            verify_cgroup_v2_effective_controls(&cgroup_path, bubblewrap_pid, self.limits),
        )?;
        let helper_pid = Self::report_verification_failure(
            "find_pinned_helper_in_cgroup",
            find_pinned_process_in_cgroup(&cgroup_path, &self._bubblewrap._pinned_landlock_helper),
        )?;
        if helper_pid == bubblewrap_pid {
            eprintln!(
                "supervisor process verification step=distinct_helper_identity error=ResourceVerificationFailed"
            );
            return Err(GateError::ResourceVerificationFailed);
        }
        Self::report_verification_failure(
            "verify_helper_ancestry",
            verify_process_descends_from(helper_pid, bubblewrap_pid),
        )?;
        Self::report_verification_failure(
            "verify_helper_cgroup_controls",
            verify_cgroup_v2_effective_controls(&cgroup_path, helper_pid, self.limits),
        )?;
        let helper_pidfd = Self::report_verification_failure(
            "verify_helper_security_and_mounts",
            verify_helper_process_security(
                helper_pid,
                &self._bubblewrap._pinned_landlock_helper,
                require_wine_mount,
            ),
        )?;
        Self::report_verification_failure(
            "confirm_bubblewrap_pidfd_alive",
            ensure_pidfd_alive(&bubblewrap_pidfd),
        )?;
        Ok(VerifiedHelperProcess {
            pid: helper_pid,
            bubblewrap_pid,
            cgroup_path,
            require_wine_mount,
            helper_pidfd,
            bubblewrap_pidfd,
        })
    }

    pub fn from_bubblewrap(limits: SystemdResourceLimits, bubblewrap: BubblewrapPlan) -> Self {
        use std::ffi::OsString;
        let unit_name = format!("nexa-app-{}.scope", bubblewrap.app_id);
        let mut args = vec![
            OsString::from("--user"),
            OsString::from("--scope"),
            // In --scope mode, systemd-run is the direct parent of the
            // command, so stdin/stdout are inherited normally. Do not add
            // --pipe here: systemd-run rejects it together with --scope.
            OsString::from("--quiet"),
            OsString::from(format!("--unit={unit_name}")),
            OsString::from(format!("--property=MemoryMax={}", limits.memory_max_bytes)),
            OsString::from(format!("--property=CPUQuota={}%", limits.cpu_quota_percent)),
            OsString::from(format!("--property=TasksMax={}", limits.tasks_max)),
            OsString::from(format!("--property=IOWeight={}", limits.io_weight)),
            // Ask systemd to account for each resource and reap the entire
            // transient scope when its main process exits.
            OsString::from("--property=MemoryAccounting=yes"),
            OsString::from("--property=CPUAccounting=yes"),
            OsString::from("--property=TasksAccounting=yes"),
            OsString::from("--property=KillMode=control-group"),
            OsString::from("--property=SendSIGKILL=yes"),
            OsString::from("--property=CollectMode=inactive-or-failed"),
            OsString::from("--"),
            OsString::from(format!(
                "/proc/self/fd/{}",
                bubblewrap.pinned_bubblewrap_fd()
            )),
        ];
        args.extend(bubblewrap.args.iter().cloned());
        Self {
            program: PathBuf::from("/usr/bin/systemd-run"),
            args,
            unit_name,
            limits,
            _bubblewrap: bubblewrap,
        }
    }
}

#[cfg(all(target_os = "linux", feature = "qemu-smoke"))]
struct SmokeStateDirectory {
    path: PathBuf,
}

#[cfg(all(target_os = "linux", feature = "qemu-smoke"))]
impl Drop for SmokeStateDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Return true only while systemd has published exactly one, still-empty
/// ControlGroup property for a transient scope that is not ready yet.
#[cfg(all(target_os = "linux", feature = "qemu-smoke"))]
fn has_transient_empty_control_group(output: &str) -> bool {
    let values: Vec<_> = output
        .lines()
        .filter_map(|line| line.strip_prefix("ControlGroup="))
        .collect();
    values.len() == 1 && values[0].is_empty()
}

/// Exercise teardown against a genuinely populated, disposable user scope.
/// This runs only the fixed smoke binary's parent/child sleep fixture in QEMU.
#[cfg(all(target_os = "linux", feature = "qemu-smoke"))]
fn run_populated_scope_cleanup_smoke(pid: u32) -> Result<(), GateError> {
    use std::time::{Duration, Instant};

    let unit_name = format!("nexa-cleanup-smoke-{pid}.scope");
    let mut command = std::process::Command::new("/usr/bin/systemd-run");
    command.args([
        "--user",
        "--scope",
        "--quiet",
        &format!("--unit={unit_name}"),
        "--property=MemoryMax=67108864",
        "--property=CPUQuota=100%",
        "--property=TasksMax=16",
        "--property=IOWeight=500",
        "--property=MemoryAccounting=yes",
        "--property=CPUAccounting=yes",
        "--property=TasksAccounting=yes",
        "--property=KillMode=control-group",
        "--property=SendSIGKILL=yes",
        "--property=CollectMode=inactive-or-failed",
        "--",
    ]);
    let fixture = std::env::current_exe().map_err(|_| GateError::ResourceVerificationFailed)?;
    command.arg(fixture).arg("--scope-fixture");
    command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::inherit());
    let mut child = command.spawn().map_err(|error| {
        eprintln!("supervisor cleanup smoke phase=spawn_scope error={error}");
        GateError::ResourceVerificationFailed
    })?;
    let mut cleanup = ScopeCleanupGuard::new(unit_name.clone());

    let deadline = Instant::now() + Duration::from_secs(10);
    let cgroup_path = loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|_| GateError::ResourceVerificationFailed)?
        {
            eprintln!("supervisor cleanup smoke phase=scope_exited_early status={status}");
            return Err(GateError::ResourceVerificationFailed);
        }

        let mut show = std::process::Command::new("/usr/bin/systemctl");
        show.args([
            "--user",
            "show",
            "--no-pager",
            "--property=ActiveState",
            "--property=SubState",
            "--property=ControlGroup",
            &unit_name,
        ]);
        if let Ok(output) = run_command_bounded(&mut show, Duration::from_secs(2), false) {
            if output.status.success() {
                let properties = String::from_utf8(output.stdout)
                    .map_err(|_| GateError::ResourceVerificationFailed)?;

                // A transient scope can be visible to systemd before its
                // ControlGroup property is populated. Treat exactly one empty
                // ControlGroup as "not ready yet" and keep polling within the
                // existing deadline. Duplicate or malformed properties, and
                // every other empty value, still fail closed in the parser.
                if has_transient_empty_control_group(&properties) {
                    // Wait for systemd to publish the scope's cgroup path.
                } else {
                    let properties = parse_systemd_scope_properties(&properties)?;
                    if properties.get("ActiveState").map(String::as_str) == Some("active")
                        && properties.get("SubState").map(String::as_str) == Some("running")
                    {
                        let path = properties
                            .get("ControlGroup")
                            .ok_or(GateError::ResourceVerificationFailed)?;
                        if !path.starts_with("/")
                            || path == "/"
                            || !path.ends_with(&unit_name)
                            || path.split('/').any(|part| part == "..")
                        {
                            return Err(GateError::ResourceVerificationFailed);
                        }
                        break path.clone();
                    }
                }
            }
        }

        if Instant::now() >= deadline {
            eprintln!("supervisor cleanup smoke phase=wait_scope_active timeout=true");
            return Err(GateError::ResourceVerificationFailed);
        }
        std::thread::sleep(Duration::from_millis(50));
    };

    let relative = Path::new(&cgroup_path)
        .strip_prefix("/")
        .map_err(|_| GateError::ResourceVerificationFailed)?;
    if relative.as_os_str().is_empty()
        || relative
            .components()
            .any(|part| !matches!(part, std::path::Component::Normal(_)))
    {
        return Err(GateError::ResourceVerificationFailed);
    }
    let cgroup_dir = Path::new("/sys/fs/cgroup").join(relative);
    let events = std::fs::read_to_string(cgroup_dir.join("cgroup.events"))
        .map_err(|_| GateError::ResourceVerificationFailed)?;
    let processes = std::fs::read_to_string(cgroup_dir.join("cgroup.procs"))
        .map_err(|_| GateError::ResourceVerificationFailed)?;
    let process_ids = parse_cgroup_process_ids(&processes)?;
    if !events.lines().any(|line| line == "populated 1") || process_ids.len() < 2 {
        eprintln!(
            "supervisor cleanup smoke phase=confirm_populated_scope failed=true process_count={}",
            process_ids.len()
        );
        return Err(GateError::ResourceVerificationFailed);
    }

    cleanup.verify_and_disarm(|| {
        // Exercise the same whole-scope kill + stop path used by the supervisor.
        stop_scope_bounded(&unit_name);
        wait_for_cgroup_empty(&cgroup_path, Duration::from_secs(5))
            .map_err(|_| GateError::ResourceVerificationFailed)
    })?;
    // systemd-run may report a signal-derived non-zero status after its scope
    // main process is deliberately terminated. The invariant is bounded exit.
    let _ = wait_child_bounded(&mut child, Duration::from_secs(5))?;
    eprintln!("supervisor cleanup smoke result=populated_scope_emptied");
    Ok(())
}

/// Execute only the fixed helper self-test through the real supervisor
/// protocol. The mounted /usr/bin/true fixture is never executed and no PE,
/// Wine process, caller-selected command, or public launch permit is involved.
#[cfg(all(target_os = "linux", feature = "qemu-smoke"))]
pub fn run_supervisor_smoke() -> Result<(), GateError> {
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    let pid = std::process::id();
    let app_id = format!("qemu-smoke-{pid}");
    let state_root = PathBuf::from(format!("/tmp/nexa-supervisor-smoke-{pid}"));
    if state_root.exists() {
        return Err(GateError::InvalidSandboxLayout);
    }
    std::fs::create_dir(&state_root).map_err(|_| GateError::InvalidSandboxLayout)?;
    std::fs::set_permissions(&state_root, std::fs::Permissions::from_mode(0o700))
        .map_err(|_| GateError::InvalidSandboxLayout)?;
    let state_guard = SmokeStateDirectory {
        path: state_root.clone(),
    };
    let app_state = state_root.join(&app_id);
    std::fs::create_dir(&app_state).map_err(|_| GateError::InvalidSandboxLayout)?;
    std::fs::set_permissions(&app_state, std::fs::Permissions::from_mode(0o700))
        .map_err(|_| GateError::InvalidSandboxLayout)?;

    let pinned_bubblewrap = open_smoke_executable(Path::new("/usr/bin/bwrap"))?;
    let pinned_executable = open_smoke_executable(Path::new("/usr/bin/true"))?;
    let pinned_wine = open_smoke_executable(Path::new("/usr/bin/true"))?;
    let pinned_helper = open_smoke_executable(Path::new("/usr/lib/nexaos/nexa-landlock-exec"))?;
    let pinned_state = open_directory_beneath(Path::new("/tmp"), &app_state)?;
    let pinned_runtime = std::fs::File::open("/").map_err(|_| GateError::InvalidSandboxLayout)?;

    let mut args = Vec::<std::ffi::OsString>::new();
    macro_rules! arg {
        ($value:expr) => {
            args.push(std::ffi::OsString::from($value));
        };
    }
    use std::os::fd::AsRawFd;
    arg!("--die-with-parent");
    arg!("--new-session");
    arg!("--unshare-user");
    arg!("--unshare-pid");
    arg!("--unshare-ipc");
    arg!("--unshare-net");
    arg!("--unshare-uts");
    arg!("--ro-bind-fd");
    arg!(pinned_runtime.as_raw_fd().to_string());
    arg!("/");
    arg!("--tmpfs");
    arg!("/sys");
    arg!("--tmpfs");
    arg!("/run");
    arg!("--ro-bind-fd");
    arg!(pinned_helper.as_raw_fd().to_string());
    arg!("/usr/lib/nexaos/nexa-landlock-exec");
    // The smoke profile intentionally has no Wine mount. The pinned sixth
    // descriptor remains in the supervisor's fixed six-FD allowlist so this
    // test exercises the same descriptor hygiene contract as production.
    arg!("--dir");
    arg!("/proc");
    arg!("--proc");
    arg!("/proc");
    // Bubblewrap --dev creates its own destination directory and mounts
    // a fresh writable tmpfs. Do not pre-create /dev separately: that
    // can leave the recursively bound host device mount visible.
    arg!("--dev");
    arg!("/dev");
    arg!("--perms");
    arg!("1777");
    arg!("--size");
    arg!("268435456");
    arg!("--tmpfs");
    arg!("/tmp");
    arg!("--dir");
    arg!("/tmp/nexa-app");
    arg!("--ro-bind-fd");
    arg!(pinned_executable.as_raw_fd().to_string());
    arg!(SANDBOX_EXECUTABLE_PATH);
    arg!("--tmpfs");
    arg!("/home");
    arg!("--dir");
    arg!("/home/nexa");
    arg!("--bind-fd");
    arg!(pinned_state.as_raw_fd().to_string());
    arg!("/home/nexa");
    arg!("--chdir");
    arg!("/home/nexa");
    arg!("--clearenv");
    arg!("--setenv");
    arg!("HOME");
    arg!("/home/nexa");
    arg!("--setenv");
    arg!("PATH");
    arg!("/usr/bin:/bin");
    arg!("--setenv");
    arg!("LANG");
    arg!("C.UTF-8");
    arg!("--");
    arg!("/usr/lib/nexaos/nexa-landlock-exec");
    arg!("--supervisor-self-test");

    let bubblewrap = BubblewrapPlan {
        args,
        app_id,
        _pinned_executable: pinned_executable,
        _pinned_bubblewrap: pinned_bubblewrap,
        _pinned_state: pinned_state,
        _pinned_landlock_helper: pinned_helper,
        _pinned_wine: pinned_wine,
        _pinned_runtime: pinned_runtime,
    };
    let limits = SystemdResourceLimits::new(256 * 1024 * 1024, 100, 64, 500)?;
    let scope = SystemdScopePlan::from_bubblewrap(limits, bubblewrap);
    let unit_name = scope.unit_name.clone();
    let mut command = scope.prepare_command().map_err(|error| {
        eprintln!("supervisor smoke phase=prepare_command error={error:?}");
        error
    })?;
    // Preserve diagnostics from systemd-run and Bubblewrap in the QEMU report.
    // stdin/stdout remain the protocol channels; stderr is never parsed as READY.
    command.stderr(std::process::Stdio::inherit());
    let mut child = command.spawn().map_err(|error| {
        eprintln!("supervisor smoke phase=spawn_systemd_run error={error}");
        GateError::ResourceVerificationFailed
    })?;
    let mut cleanup = ScopeCleanupGuard::new(unit_name.clone());

    let result = (|| {
        let mut stdout = child.stdout.take().ok_or_else(|| {
            eprintln!("supervisor smoke phase=take_stdout error=missing_pipe");
            GateError::DescriptorHandoffFailed
        })?;
        let stdin = child.stdin.take().ok_or_else(|| {
            eprintln!("supervisor smoke phase=take_stdin error=missing_pipe");
            GateError::DescriptorHandoffFailed
        })?;
        let ready = read_helper_ready(&mut stdout, Duration::from_secs(15)).map_err(|error| {
            eprintln!("supervisor smoke phase=read_ready error={error:?}");
            error
        })?;
        drop(stdout);

        let verified = scope
            .verify_process_membership(child.id(), false)
            .map_err(|error| {
                eprintln!("supervisor smoke phase=verify_process_membership error={error:?}");
                error
            })?;
        release_verified_helper(&ready, stdin, || verified.ensure_matches(&scope)).map_err(
            |error| {
                eprintln!("supervisor smoke phase=release_go error={error:?}");
                error
            },
        )?;

        let report =
            supervise_scope_exit(&mut child, &scope, &verified, Some(Duration::from_secs(15)))
                .map_err(|error| {
                    eprintln!("supervisor smoke phase=supervise_scope_exit error={error:?}");
                    error
                })?;
        let (status, scope_termination_required) = report;
        // Bubblewrap's PID namespace can reap every process in that namespace
        // when its namespace init exits. In that valid case the verified systemd
        // cgroup is already empty and an extra systemd kill is neither needed
        // nor expected. supervise_scope_exit has already verified emptiness;
        // the separate populated-scope smoke below exercises explicit
        // systemd whole-scope termination when descendants remain.
        if scope_termination_required {
            eprintln!("supervisor smoke result=lingering_scope_terminated");
        } else {
            eprintln!("supervisor smoke result=scope_empty_after_helper_exit");
        }
        if status.code() != Some(23) {
            eprintln!(
                "supervisor smoke phase=systemd_run_exit expected_code=23 actual_status={status}"
            );
            return Err(GateError::ResourceVerificationFailed);
        }
        eprintln!("supervisor smoke result=scope_cleanup_and_exit_status_verified");
        Ok(())
    })();

    match result {
        Ok(()) => {
            cleanup.disarm();
            drop(scope);
            run_populated_scope_cleanup_smoke(pid)?;
            drop(state_guard);
            Ok(())
        }
        Err(error) => {
            let cleanup_result = cleanup.verify_and_disarm(|| stop_scope_and_verify_empty(&scope));
            let cleanup_failed = match cleanup_result {
                Ok(()) => false,
                Err(cleanup_error) => {
                    eprintln!(
                        "supervisor smoke phase=verify_error_cleanup original_error={error:?} cleanup_error={cleanup_error:?}"
                    );
                    true
                }
            };
            let _ = child.kill();
            let _ = wait_child_bounded(&mut child, Duration::from_secs(3));
            if cleanup_failed {
                // Keep the cleanup guard armed: its Drop implementation makes
                // a final asynchronous whole-scope termination request.
                return Err(GateError::ResourceVerificationFailed);
            }
            Err(error)
        }
    }
}

#[cfg(all(target_os = "linux", feature = "qemu-smoke"))]
fn open_smoke_executable(path: &Path) -> Result<std::fs::File, GateError> {
    use std::os::unix::fs::MetadataExt;

    let parent = path.parent().ok_or(GateError::InvalidSandboxLayout)?;
    validate_trusted_executable_path(path, 0)?;
    let file = open_file_beneath(parent, path)?;
    let metadata = file
        .metadata()
        .map_err(|_| GateError::InvalidSandboxLayout)?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o111 == 0
        || metadata.mode() & 0o6022 != 0
    {
        return Err(GateError::InvalidSandboxLayout);
    }
    Ok(file)
}

#[cfg(all(test, target_os = "linux", feature = "qemu-smoke"))]
mod scope_cleanup_tests {
    use super::*;

    #[test]
    fn only_a_single_empty_control_group_is_treated_as_transient() {
        assert!(has_transient_empty_control_group(
            "ActiveState=activating\nControlGroup=\n"
        ));
        assert!(!has_transient_empty_control_group(
            "ActiveState=activating\n"
        ));
        assert!(!has_transient_empty_control_group(
            "ControlGroup=\nControlGroup=\n"
        ));
        assert!(!has_transient_empty_control_group(
            "ControlGroup=/user.slice/nexa-cleanup-smoke.scope\n"
        ));
    }

    #[test]
    fn stop_request_is_attempted_even_when_kill_request_fails() {
        let mut kill_calls = 0;
        let mut stop_calls = 0;
        let (kill_result, stop_result) = run_scope_stop_requests(
            "nexa-test.scope",
            |unit| {
                assert_eq!(unit, "nexa-test.scope");
                kill_calls += 1;
                Err("injected kill failure".to_owned())
            },
            |unit| {
                assert_eq!(unit, "nexa-test.scope");
                stop_calls += 1;
                Ok(())
            },
        );

        assert_eq!(kill_calls, 1);
        assert_eq!(stop_calls, 1);
        assert_eq!(kill_result, Err("injected kill failure".to_owned()));
        assert_eq!(stop_result, Ok(()));
    }

    #[test]
    fn kill_request_is_still_attempted_when_stop_request_fails() {
        let mut kill_calls = 0;
        let mut stop_calls = 0;
        let (kill_result, stop_result) = run_scope_stop_requests(
            "nexa-test.scope",
            |_| {
                kill_calls += 1;
                Ok(())
            },
            |_| {
                stop_calls += 1;
                Err("injected stop failure".to_owned())
            },
        );

        assert_eq!(kill_calls, 1);
        assert_eq!(stop_calls, 1);
        assert_eq!(kill_result, Ok(()));
        assert_eq!(stop_result, Err("injected stop failure".to_owned()));
    }

    #[test]
    fn cgroup_process_list_rejects_zero_duplicate_and_malformed_pids() {
        assert_eq!(parse_cgroup_process_ids("1234\n5678\n").unwrap().len(), 2);
        assert_eq!(
            parse_cgroup_process_ids("1234\n1234\n"),
            Err(GateError::ResourceVerificationFailed)
        );
        assert_eq!(
            parse_cgroup_process_ids("0\n"),
            Err(GateError::ResourceVerificationFailed)
        );
        assert_eq!(
            parse_cgroup_process_ids("not-a-pid\n"),
            Err(GateError::ResourceVerificationFailed)
        );
    }

    #[test]
    fn cgroup_verification_rejects_populated_or_malformed_state() {
        assert_eq!(cgroup_is_empty("populated 0\nfrozen 0\n", ""), Ok(true));
        assert_eq!(
            cgroup_is_empty("populated 1\nfrozen 0\n", "1234\n"),
            Ok(false)
        );
        assert_eq!(
            cgroup_is_empty("populated 0\nfrozen 0\n", "1234\n"),
            Ok(false)
        );
        assert_eq!(cgroup_is_empty("populated 1\nfrozen 0\n", ""), Ok(false));
        assert_eq!(
            cgroup_is_empty("populated 2\nfrozen 0\n", ""),
            Err(GateError::ResourceVerificationFailed)
        );
        assert_eq!(
            cgroup_is_empty("frozen 0\n", ""),
            Err(GateError::ResourceVerificationFailed)
        );
        assert_eq!(
            cgroup_is_empty("populated invalid\n", ""),
            Err(GateError::ResourceVerificationFailed)
        );
        assert_eq!(
            cgroup_is_empty("populated 0\npopulated 0\n", ""),
            Err(GateError::ResourceVerificationFailed)
        );
    }

    #[test]
    fn cgroup_check_runs_after_stop_requests_even_if_they_report_failure() {
        let mut stop_attempted = false;
        let mut verification_attempted = false;
        let result = stop_then_verify_empty(
            || {
                stop_attempted = true;
            },
            || {
                verification_attempted = true;
                Err(GateError::ResourceVerificationFailed)
            },
        );

        assert!(stop_attempted);
        assert!(verification_attempted);
        assert_eq!(result, Err(GateError::ResourceVerificationFailed));
    }

    #[test]
    fn cleanup_guard_disarms_only_after_successful_verification() {
        let mut failed_guard = ScopeCleanupGuard::new("nexa-test-failed.scope".to_owned());
        let failed = failed_guard.verify_and_disarm(|| Err(GateError::ResourceVerificationFailed));
        assert_eq!(failed, Err(GateError::ResourceVerificationFailed));
        assert!(failed_guard.armed);
        // Avoid invoking the real systemctl fallback in this unit test.
        std::mem::forget(failed_guard);

        let mut verified_guard = ScopeCleanupGuard::new("nexa-test-verified.scope".to_owned());
        assert_eq!(verified_guard.verify_and_disarm(|| Ok(())), Ok(()));
        assert!(!verified_guard.armed);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod cgroup_wait_decision_tests {
    use super::*;

    #[test]
    fn empty_cgroup_does_not_request_scope_termination() {
        assert_eq!(cgroup_wait_requires_scope_termination(Ok(())), Ok(false));
    }

    #[test]
    fn verified_populated_timeout_requests_scope_termination() {
        assert_eq!(
            cgroup_wait_requires_scope_termination(Err(CgroupWaitError::TimedOut)),
            Ok(true)
        );
    }

    #[test]
    fn unverifiable_cgroup_state_fails_closed_without_scope_termination() {
        assert_eq!(
            cgroup_wait_requires_scope_termination(Err(CgroupWaitError::VerificationFailed)),
            Err(GateError::ResourceVerificationFailed)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn spec() -> LaunchSpec {
        LaunchSpec::new("demo-app", PathBuf::from("/opt/nexa/apps/demo.exe")).unwrap()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn find_bubblewrap_child_pid_matches_pinned_executable_inode() {
        use std::process::{Command, Stdio};

        let root = std::env::temp_dir().join(format!("nexa-child-inode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let layout_root = root.join("layout");
        let (layout, request) = create_symlink_test_layout(&layout_root);
        let mut plan = layout.plan_for_test(&request).unwrap();

        // Use a stable, harmless OS utility directly. The parent-child scan
        // is scoped to this test process, so only this test's sleep child can
        // match its pinned executable inode; avoid copying/executing temp ELF
        // files, which can be intermittently ETXTBSY on overlay filesystems.
        let sleep_path = PathBuf::from("/usr/bin/sleep");
        plan._pinned_bubblewrap = std::fs::File::open(&sleep_path).unwrap();

        let mut child = Command::new(&sleep_path)
            .arg("5")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let child_pid = plan.find_bubblewrap_child_pid(std::process::id()).unwrap();
        assert_eq!(child_pid, child.id());
        child.kill().unwrap();
        let _ = child.wait();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn descriptor_inheritance_child_probe() {
        use std::io::Read;

        let Ok(allowed) = std::env::var("NEXA_TEST_HANDOFF_ALLOWED_FDS") else {
            return;
        };
        let denied: i32 = std::env::var("NEXA_TEST_HANDOFF_DENIED_FD")
            .unwrap()
            .parse()
            .unwrap();
        let allowed: Vec<i32> = allowed
            .split(',')
            .map(|value| value.parse().unwrap())
            .collect();
        assert_eq!(allowed.len(), 6);
        for fd in &allowed {
            assert!(
                unsafe { libc::fcntl(*fd, libc::F_GETFD) } >= 0,
                "whitelisted descriptor {fd} did not survive exec"
            );
        }
        let mut contents = String::new();
        std::fs::File::open(format!("/proc/self/fd/{}", allowed[0]))
            .unwrap()
            .read_to_string(&mut contents)
            .unwrap();
        assert_eq!(contents, "approved descriptor");
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        assert!(
            status.lines().any(|line| line.trim() == "NoNewPrivs:\t1"),
            "no_new_privs must be set before exec"
        );
        assert_eq!(unsafe { libc::fcntl(denied, libc::F_GETFD) }, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EBADF),
            "unapproved descriptor must be closed during exec"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn descriptor_handoff_keeps_only_the_six_pinned_sources() {
        use std::io::Write;
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::process::Command;

        let root = std::env::temp_dir().join(format!("nexa-fd-handoff-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let approved_path = root.join("approved.txt");
        let mut approved_source = std::fs::File::create(&approved_path).unwrap();
        approved_source.write_all(b"approved descriptor").unwrap();
        approved_source.sync_all().unwrap();
        let mut other_sources = Vec::new();
        for index in 0..5 {
            let path = root.join(format!("approved-{index}.txt"));
            other_sources.push(std::fs::File::create(path).unwrap());
        }
        let denied_path = root.join("not-approved.txt");
        let denied_source = std::fs::File::create(denied_path).unwrap();

        let mut pinned = Vec::new();
        for (index, source_fd) in [
            approved_source.as_raw_fd(),
            other_sources[0].as_raw_fd(),
            other_sources[1].as_raw_fd(),
            other_sources[2].as_raw_fd(),
            other_sources[3].as_raw_fd(),
            other_sources[4].as_raw_fd(),
        ]
        .into_iter()
        .enumerate()
        {
            let fd = unsafe {
                libc::fcntl(
                    source_fd,
                    libc::F_DUPFD_CLOEXEC,
                    10_000 + index as libc::c_int,
                )
            };
            assert!(fd >= 0, "could not duplicate approved descriptor");
            pinned.push(unsafe { std::fs::File::from_raw_fd(fd) });
        }
        let denied_fd =
            unsafe { libc::fcntl(denied_source.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 10_010) };
        assert!(denied_fd >= 0, "could not duplicate unapproved descriptor");
        let denied = unsafe { std::fs::File::from_raw_fd(denied_fd) };

        let allowed_fds = pinned
            .iter()
            .map(|file| file.as_raw_fd().to_string())
            .collect::<Vec<_>>()
            .join(",");
        let denied_fd = denied.as_raw_fd();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "tests::descriptor_inheritance_child_probe",
                "--nocapture",
            ])
            .env("NEXA_TEST_HANDOFF_ALLOWED_FDS", allowed_fds)
            .env("NEXA_TEST_HANDOFF_DENIED_FD", denied_fd.to_string());
        install_descriptor_handoff(
            &mut command,
            [
                pinned[0].as_raw_fd(),
                pinned[1].as_raw_fd(),
                pinned[2].as_raw_fd(),
                pinned[3].as_raw_fd(),
                pinned[4].as_raw_fd(),
                pinned[5].as_raw_fd(),
            ],
        )
        .unwrap();

        let status = command.status().unwrap();
        assert!(
            status.success(),
            "descriptor-handoff child failed: {status}"
        );
        // The whitelist is applied only in the forked child; the supervisor's
        // own descriptors retain Rust's CLOEXEC default after spawning.
        for file in &pinned {
            let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
            assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
        }
        let denied_flags = unsafe { libc::fcntl(denied.as_raw_fd(), libc::F_GETFD) };
        assert!(denied_flags >= 0 && denied_flags & libc::FD_CLOEXEC != 0);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn bubblewrap_plan_uses_mandatory_isolation_and_no_shell() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("nexa-bwrap-plan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let runtime = root.join("runtime");
        let apps = root.join("apps");
        let state_root = root.join("state");
        std::fs::create_dir_all(runtime.join("usr/bin")).unwrap();
        std::fs::create_dir_all(runtime.join("usr/lib/nexaos")).unwrap();
        std::fs::create_dir_all(&apps).unwrap();
        std::fs::create_dir_all(state_root.join("demo-app")).unwrap();
        std::fs::set_permissions(
            state_root.join("demo-app"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let bwrap = root.join("bwrap");
        let wine = runtime.join("usr/bin/wine");
        let landlock_helper = runtime.join("usr/lib/nexaos/nexa-landlock-exec");
        let exe = apps.join("demo.exe");
        for path in [&bwrap, &wine, &landlock_helper, &exe] {
            std::fs::write(path, b"fixture").unwrap();
            let mut permissions = std::fs::metadata(path).unwrap().permissions();
            permissions.set_mode(0o755);
            std::fs::set_permissions(path, permissions).unwrap();
        }
        let layout = BubblewrapLayout {
            bubblewrap: bwrap,
            runtime_root: runtime,
            apps_root: apps,
            app_state_root: state_root,
            wine_in_sandbox: PathBuf::from("/usr/bin/wine"),
        };
        let launch = LaunchSpec::new("demo-app", exe).unwrap();
        let plan = layout.plan_for_test(&launch).unwrap();
        let args: Vec<String> = plan
            .args
            .iter()
            .map(|v| v.to_string_lossy().into_owned())
            .collect();
        for required in [
            "--unshare-user",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-net",
            "--unshare-uts",
            "--ro-bind-fd",
            "--bind-fd",
            "/usr/lib/nexaos/nexa-landlock-exec",
            "/usr/bin/wine",
            "--clearenv",
            "--die-with-parent",
            "--new-session",
            "--perms",
            "1777",
            "--size",
            "268435456",
        ] {
            assert!(args.iter().any(|arg| arg == required), "missing {required}");
        }
        assert!(!args.iter().any(|arg| arg == "sh" || arg == "-c"));
        assert!(
            args.windows(2).any(|pair| pair == ["--dev", "/dev"]),
            "Bubblewrap must create its private /dev tmpfs"
        );
        assert!(
            !args.windows(2).any(|pair| pair == ["--dir", "/dev"]),
            "do not pre-create /dev over the inherited host device mount"
        );
        assert!(!args.iter().any(|arg| arg.contains("state/demo-app")));
        assert_eq!(
            args.iter().filter(|arg| *arg == "--ro-bind-fd").count(),
            4,
            "runtime root, app executable, helper, and Wine must be bound from pinned descriptors"
        );
        assert_eq!(
            args.iter().filter(|arg| *arg == "--bind-fd").count(),
            1,
            "private app state must be bound from its pinned directory descriptor"
        );
        let private_tmp = args
            .windows(2)
            .position(|pair| pair == ["--tmpfs", "/tmp"])
            .expect("private /tmp tmpfs must exist");
        let app_directory = args
            .windows(2)
            .position(|pair| pair == ["--dir", "/tmp/nexa-app"])
            .expect("application directory must be created under private /tmp");
        assert!(app_directory > private_tmp);
        let tmpfs = args.iter().position(|arg| arg == "--tmpfs").unwrap();
        assert_eq!(
            &args[tmpfs - 4..tmpfs],
            ["--perms", "1777", "--size", "268435456"]
        );
        assert_eq!(args[tmpfs + 1], "/tmp");
        assert_eq!(
            args.last().map(String::as_str),
            Some(SANDBOX_EXECUTABLE_PATH)
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn trusted_runtime_tree_allows_internal_symlinks_and_rejects_escaping_targets() {
        use std::io::Read;
        use std::os::unix::fs::{symlink, PermissionsExt};

        let root = std::env::temp_dir().join(format!("nexa-runtime-trust-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (_layout, _) = create_symlink_test_layout(&root);
        let runtime = root.join("runtime");
        let trusted_uid = unsafe { libc::geteuid() };

        let wine = runtime.join("usr/bin/wine");
        let wine_real = runtime.join("usr/bin/wine-real");
        std::fs::rename(&wine, &wine_real).unwrap();
        symlink("/usr/bin/wine-real", &wine).unwrap();

        let helper = runtime.join("usr/lib/nexaos/nexa-landlock-exec");
        let helper_real = runtime.join("usr/lib/nexaos/nexa-landlock-exec-real");
        std::fs::rename(&helper, &helper_real).unwrap();
        symlink("nexa-landlock-exec-real", &helper).unwrap();

        assert_eq!(validate_trusted_runtime_tree(&runtime, trusted_uid), Ok(()));

        let mut pinned_wine = open_file_in_runtime(&runtime, &wine).unwrap();
        let mut contents = Vec::new();
        pinned_wine.read_to_end(&mut contents).unwrap();
        assert_eq!(contents, b"non-executable test fixture");

        assert_eq!(
            validate_trusted_runtime_tree(&runtime, trusted_uid.wrapping_add(1)),
            Err(GateError::InvalidSandboxLayout)
        );

        let nested = runtime.join("usr/lib/nexaos");
        std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            validate_trusted_runtime_tree(&runtime, trusted_uid),
            Err(GateError::InvalidSandboxLayout)
        );
        std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o755)).unwrap();

        let outside = root.join("outside-runtime-file");
        std::fs::write(&outside, b"not part of the runtime").unwrap();
        symlink(&outside, runtime.join("usr/bin/outside-link")).unwrap();
        assert_eq!(
            validate_trusted_runtime_tree(&runtime, trusted_uid),
            Err(GateError::InvalidSandboxLayout)
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bubblewrap_plan_rejects_non_fixed_wine_target() {
        let root =
            std::env::temp_dir().join(format!("nexa-bwrap-wine-target-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (mut layout, request) = create_symlink_test_layout(&root);
        layout.wine_in_sandbox = PathBuf::from("/usr/local/bin/wine");
        assert!(matches!(
            layout.plan_for_test(&request),
            Err(GateError::InvalidSandboxLayout)
        ));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn bubblewrap_plan_rejects_executable_outside_managed_apps_root() {
        let root = std::env::temp_dir().join(format!("nexa-bwrap-outside-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let runtime = root.join("runtime");
        let apps = root.join("apps");
        let state_root = root.join("state");
        std::fs::create_dir_all(runtime.join("usr/bin")).unwrap();
        std::fs::create_dir_all(&apps).unwrap();
        std::fs::create_dir_all(state_root.join("demo-app")).unwrap();
        let bwrap = root.join("bwrap");
        let wine = runtime.join("usr/bin/wine");
        let outside = root.join("outside.exe");
        for path in [&bwrap, &wine, &outside] {
            std::fs::write(path, b"fixture").unwrap();
        }
        let layout = BubblewrapLayout {
            bubblewrap: bwrap,
            runtime_root: runtime,
            apps_root: apps,
            app_state_root: state_root,
            wine_in_sandbox: PathBuf::from("/usr/bin/wine"),
        };
        let launch = LaunchSpec::new("demo-app", outside).unwrap();
        assert!(matches!(
            layout.plan_for_test(&launch),
            Err(GateError::InvalidSandboxLayout)
        ));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn systemd_resource_policy_rejects_unbounded_or_out_of_range_values() {
        assert!(SystemdResourceLimits::new(64 * 1024 * 1024, 100, 128, 100).is_ok());
        assert!(SystemdResourceLimits::new(1, 100, 128, 100).is_err());
        assert!(SystemdResourceLimits::new(65 * 1024 * 1024 * 1024, 100, 128, 100).is_err());
        assert!(SystemdResourceLimits::new(512 * 1024 * 1024, 0, 128, 100).is_err());
        assert!(SystemdResourceLimits::new(512 * 1024 * 1024, 1001, 128, 100).is_err());
        assert!(SystemdResourceLimits::new(512 * 1024 * 1024, 100, 0, 100).is_err());
        assert!(SystemdResourceLimits::new(512 * 1024 * 1024, 100, 4097, 100).is_err());
        assert!(SystemdResourceLimits::new(512 * 1024 * 1024, 100, 128, 0).is_err());
        assert!(SystemdResourceLimits::new(512 * 1024 * 1024, 100, 128, 10_001).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn systemd_cpu_quota_timespan_parser_accepts_only_exact_bounded_values() {
        assert_eq!(parse_systemd_usec_timespan("1s"), Some(1_000_000));
        assert_eq!(parse_systemd_usec_timespan("190ms"), Some(190_000));
        assert_eq!(parse_systemd_usec_timespan("1.500s"), Some(1_500_000));
        assert_eq!(parse_systemd_usec_timespan("1s 500ms"), Some(1_500_000));
        assert_eq!(parse_systemd_usec_timespan("10s"), Some(10_000_000));

        assert_eq!(parse_systemd_usec_timespan("infinity"), None);
        assert_eq!(parse_systemd_usec_timespan("1000000"), None);
        assert_eq!(parse_systemd_usec_timespan("1.0000001s"), None);
        assert_eq!(parse_systemd_usec_timespan("1s 1s"), None);
        assert_eq!(parse_systemd_usec_timespan("1ms 1s"), None);
        assert_eq!(parse_systemd_usec_timespan("0s"), None);
    }

    #[cfg(unix)]
    #[test]
    fn systemd_scope_readback_requires_exact_active_resource_controls() {
        let limits = SystemdResourceLimits::new(512 * 1024 * 1024, 150, 256, 500).unwrap();
        let output = concat!(
            "ActiveState=active\n",
            "SubState=running\n",
            "ControlGroup=/user.slice/user-1000.slice/app.slice/nexa-app-demo-app.scope\n",
            "MemoryMax=536870912\n",
            "CPUQuotaPerSecUSec=1.500s\n",
            "TasksMax=256\n",
            "IOWeight=500\n",
            "KillMode=control-group\n",
            "MemoryAccounting=yes\nCPUAccounting=yes\nTasksAccounting=yes\n",
            "SendSIGKILL=yes\nCollectMode=inactive-or-failed\n",
        );
        assert_eq!(
            verify_systemd_scope_properties(output, limits, "nexa-app-demo-app.scope"),
            Ok(())
        );
    }

    #[cfg(unix)]
    #[test]
    fn systemd_scope_readback_rejects_missing_duplicate_and_weak_properties() {
        let limits = SystemdResourceLimits::new(512 * 1024 * 1024, 150, 256, 500).unwrap();
        let missing = "ActiveState=active\nSubState=running\n";
        assert_eq!(
            verify_systemd_scope_properties(missing, limits, "nexa-app-demo-app.scope"),
            Err(GateError::ResourceVerificationFailed)
        );

        let duplicate = concat!(
            "ActiveState=active\nActiveState=active\n",
            "SubState=running\nControlGroup=/user.slice/nexa-app-demo-app.scope\n",
            "MemoryMax=536870912\nCPUQuotaPerSecUSec=1.500s\n",
            "TasksMax=256\nIOWeight=500\nKillMode=control-group\n",
            "MemoryAccounting=yes\nCPUAccounting=yes\nTasksAccounting=yes\n",
            "SendSIGKILL=yes\nCollectMode=inactive-or-failed\n",
        );
        assert_eq!(
            verify_systemd_scope_properties(duplicate, limits, "nexa-app-demo-app.scope"),
            Err(GateError::ResourceVerificationFailed)
        );

        let weak = concat!(
            "ActiveState=active\nSubState=running\n",
            "ControlGroup=/user.slice/nexa.scope\n",
            "MemoryMax=1073741824\nCPUQuotaPerSecUSec=1.500s\n",
            "TasksMax=256\nIOWeight=500\nKillMode=process\n",
            "MemoryAccounting=yes\nCPUAccounting=yes\nTasksAccounting=yes\n",
            "SendSIGKILL=yes\nCollectMode=inactive-or-failed\n",
        );
        assert_eq!(
            verify_systemd_scope_properties(weak, limits, "nexa-app-demo-app.scope"),
            Err(GateError::ResourceVerificationFailed)
        );

        let wrong_unit = concat!(
            "ActiveState=active\nSubState=running\n",
            "ControlGroup=/user.slice/nexa-app-another-app.scope\n",
            "MemoryMax=536870912\nCPUQuotaPerSecUSec=1.500s\n",
            "TasksMax=256\nIOWeight=500\nKillMode=control-group\n",
        );
        assert_eq!(
            verify_systemd_scope_properties(wrong_unit, limits, "nexa-app-demo-app.scope"),
            Err(GateError::ResourceVerificationFailed)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cgroup_v2_verifier_requires_effective_limits_and_process_membership() {
        let root = std::env::temp_dir().join(format!("nexa-cgroup-verify-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let limits = SystemdResourceLimits::new(512 * 1024 * 1024, 150, 256, 500).unwrap();
        let expected_path = "/user.slice/nexa-app-demo-app.scope";
        let process_id = 4242;
        let process_cgroup = format!("0::{expected_path}\n");
        let process_status = "Name:\tbwrap\nNoNewPrivs:\t1\n";

        std::fs::write(root.join("memory.max"), "536870912\n").unwrap();
        std::fs::write(root.join("cpu.max"), "150000 100000\n").unwrap();
        std::fs::write(root.join("pids.max"), "256\n").unwrap();
        std::fs::write(root.join("io.weight"), "default 500\n8:0 100\n").unwrap();
        std::fs::write(root.join("cgroup.procs"), "4242\n").unwrap();
        assert_eq!(
            verify_cgroup_v2_files(
                &root,
                expected_path,
                process_id,
                &process_cgroup,
                process_status,
                limits,
            ),
            Ok(())
        );

        std::fs::write(root.join("memory.max"), "max\n").unwrap();
        assert_eq!(
            verify_cgroup_v2_files(
                &root,
                expected_path,
                process_id,
                &process_cgroup,
                process_status,
                limits,
            ),
            Err(GateError::ResourceVerificationFailed)
        );
        std::fs::write(root.join("memory.max"), "536870912\n").unwrap();

        std::fs::write(root.join("cpu.max"), "max 100000\n").unwrap();
        assert_eq!(
            verify_cgroup_v2_files(
                &root,
                expected_path,
                process_id,
                &process_cgroup,
                process_status,
                limits,
            ),
            Err(GateError::ResourceVerificationFailed)
        );
        std::fs::write(root.join("cpu.max"), "150000 100000\n").unwrap();

        std::fs::write(root.join("pids.max"), "max\n").unwrap();
        assert_eq!(
            verify_cgroup_v2_files(
                &root,
                expected_path,
                process_id,
                &process_cgroup,
                process_status,
                limits,
            ),
            Err(GateError::ResourceVerificationFailed)
        );
        std::fs::write(root.join("pids.max"), "256\n").unwrap();

        std::fs::write(root.join("io.weight"), "default 100\n").unwrap();
        assert_eq!(
            verify_cgroup_v2_files(
                &root,
                expected_path,
                process_id,
                &process_cgroup,
                process_status,
                limits,
            ),
            Err(GateError::ResourceVerificationFailed)
        );
        std::fs::write(root.join("io.weight"), "default 500\n").unwrap();

        std::fs::write(root.join("cgroup.procs"), "9999\n").unwrap();
        assert_eq!(
            verify_cgroup_v2_files(
                &root,
                expected_path,
                process_id,
                &process_cgroup,
                process_status,
                limits,
            ),
            Err(GateError::ResourceVerificationFailed)
        );
        std::fs::write(root.join("cgroup.procs"), "4242\n").unwrap();

        assert_eq!(
            verify_cgroup_v2_files(
                &root,
                expected_path,
                process_id,
                "0::/user.slice/nexa-app-other.scope\n",
                process_status,
                limits,
            ),
            Err(GateError::ResourceVerificationFailed)
        );
        assert_eq!(
            verify_cgroup_v2_files(
                &root,
                expected_path,
                process_id,
                &process_cgroup,
                "NoNewPrivs:\t0\n",
                limits,
            ),
            Err(GateError::ResourceVerificationFailed)
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cgroup_v2_verifier_allows_unavailable_io_controller_but_rejects_missing_delegated_file() {
        let root =
            std::env::temp_dir().join(format!("nexa-cgroup-io-optional-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let parent = root.join("parent");
        let child = parent.join("scope");
        std::fs::create_dir_all(&child).unwrap();
        let limits = SystemdResourceLimits::new(512 * 1024 * 1024, 150, 256, 500).unwrap();
        let expected_path = "/user.slice/nexa-app-demo-app.scope";
        let process_id = 4242;
        let process_cgroup = format!("0::{expected_path}\n");
        let process_status = "Name:\tbwrap\nNoNewPrivs:\t1\n";

        std::fs::write(parent.join("cgroup.subtree_control"), "cpu memory pids\n").unwrap();
        std::fs::write(child.join("memory.max"), "536870912\n").unwrap();
        std::fs::write(child.join("cpu.max"), "150000 100000\n").unwrap();
        std::fs::write(child.join("pids.max"), "256\n").unwrap();
        std::fs::write(child.join("cgroup.procs"), "4242\n").unwrap();
        assert_eq!(
            verify_cgroup_v2_files(
                &child,
                expected_path,
                process_id,
                &process_cgroup,
                process_status,
                limits,
            ),
            Ok(())
        );

        std::fs::write(
            parent.join("cgroup.subtree_control"),
            "cpu io memory pids\n",
        )
        .unwrap();
        assert_eq!(
            verify_cgroup_v2_files(
                &child,
                expected_path,
                process_id,
                &process_cgroup,
                process_status,
                limits,
            ),
            Err(GateError::ResourceVerificationFailed)
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn user_runtime_dir_must_be_private_and_own_the_bus_socket() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        use std::os::unix::net::UnixListener;

        let root =
            std::env::temp_dir().join(format!("nexa-user-runtime-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let bus_path = root.join("bus");
        let bus = UnixListener::bind(&bus_path).unwrap();

        assert_eq!(validate_user_runtime_dir(&root), Ok(root.clone()));

        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            validate_user_runtime_dir(&root),
            Err(GateError::ResourceVerificationFailed)
        );
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

        drop(bus);
        std::fs::remove_file(&bus_path).unwrap();
        std::fs::write(&bus_path, b"not a socket").unwrap();
        assert_eq!(
            validate_user_runtime_dir(&root),
            Err(GateError::ResourceVerificationFailed)
        );
        std::fs::remove_file(&bus_path).unwrap();

        let link = root.with_extension("link");
        let _ = std::fs::remove_file(&link);
        symlink(&root, &link).unwrap();
        assert_eq!(
            validate_user_runtime_dir(&link),
            Err(GateError::ResourceVerificationFailed)
        );

        std::fs::remove_file(link).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn systemd_scope_plan_wraps_bubblewrap_without_a_shell() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("nexa-systemd-plan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (layout, request) = create_symlink_test_layout(&root);
        let bwrap = layout.plan_for_test(&request).unwrap();
        let limits = SystemdResourceLimits::new(512 * 1024 * 1024, 150, 256, 500).unwrap();
        let plan = SystemdScopePlan::from_bubblewrap(limits, bwrap);
        let runtime_dir = root.join("xdg-runtime");
        std::fs::create_dir_all(&runtime_dir).unwrap();
        std::fs::set_permissions(&runtime_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _bus = std::os::unix::net::UnixListener::bind(runtime_dir.join("bus")).unwrap();
        let prepared = plan.prepare_command_with_runtime_dir(&runtime_dir).unwrap();
        assert_eq!(prepared.get_program(), "/usr/bin/systemd-run");
        let prepared_env: Vec<_> = prepared
            .get_envs()
            .map(|(key, value)| {
                (
                    key.to_string_lossy().into_owned(),
                    value.map(|item| item.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert_eq!(prepared_env.len(), 4);
        assert!(prepared_env.iter().any(|(key, _)| key == "XDG_RUNTIME_DIR"));
        assert!(prepared_env.iter().any(|(key, value)| {
            key == "DBUS_SESSION_BUS_ADDRESS"
                && value
                    .as_deref()
                    .is_some_and(|value| value.starts_with("unix:path="))
        }));
        assert!(prepared_env
            .iter()
            .any(|(key, value)| { key == "PATH" && value.as_deref() == Some("/usr/bin:/bin") }));
        assert!(prepared_env
            .iter()
            .any(|(key, value)| { key == "LANG" && value.as_deref() == Some("C.UTF-8") }));
        assert!(!prepared_env
            .iter()
            .any(|(key, _)| key == "HOME" || key == "AWS_SECRET_ACCESS_KEY"));
        let prepared_args: Vec<String> = prepared
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        let bubblewrap_fd = plan._bubblewrap.pinned_bubblewrap_fd();
        assert!(
            prepared_args
                .iter()
                .any(|arg| arg == &format!("/proc/self/fd/{bubblewrap_fd}")),
            "systemd-run command must execute the pinned Bubblewrap inode"
        );
        for fd in plan
            ._bubblewrap
            .pinned_source_fds()
            .into_iter()
            .filter(|fd| *fd != bubblewrap_fd)
        {
            assert!(
                prepared_args.iter().any(|arg| arg == &fd.to_string()),
                "systemd-run args must retain pinned descriptor {fd}"
            );
        }
        let args: Vec<String> = plan
            .args
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert_eq!(plan.program, PathBuf::from("/usr/bin/systemd-run"));
        assert_eq!(plan.unit_name, "nexa-app-demo-app.scope");
        assert!(args.contains(&"--unit=nexa-app-demo-app.scope".to_string()));
        assert!(args.contains(&"--user".to_string()));
        assert!(args.contains(&"--scope".to_string()));
        assert!(!args.contains(&"--pipe".to_string()));
        assert!(args.contains(&"--property=MemoryMax=536870912".to_string()));
        assert!(args.contains(&"--property=CPUQuota=150%".to_string()));
        assert!(args.contains(&"--property=TasksMax=256".to_string()));
        assert!(args.contains(&"--property=IOWeight=500".to_string()));
        assert!(args.contains(&"--property=MemoryAccounting=yes".to_string()));
        assert!(args.contains(&"--property=CPUAccounting=yes".to_string()));
        assert!(args.contains(&"--property=TasksAccounting=yes".to_string()));
        assert!(args.contains(&"--property=KillMode=control-group".to_string()));
        assert!(args.contains(&"--property=SendSIGKILL=yes".to_string()));
        assert!(args.contains(&"--property=CollectMode=inactive-or-failed".to_string()));
        assert!(args.contains(&"--".to_string()));
        assert!(args.iter().all(|arg| arg != "sh" && arg != "-c"));
        assert_eq!(
            args.last().map(String::as_str),
            Some(SANDBOX_EXECUTABLE_PATH)
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn validates_stable_application_ids() {
        assert!(LaunchSpec::new("demo-app", PathBuf::from("/tmp/a.exe")).is_ok());
        for invalid in ["", "../escape", "UPPER", "app/name", "app name"] {
            assert_eq!(
                LaunchSpec::new(invalid, PathBuf::from("/tmp/a.exe")).unwrap_err(),
                GateError::InvalidApplicationId
            );
        }
    }

    #[test]
    fn accepts_only_absolute_exe_paths() {
        assert_eq!(
            LaunchSpec::new("demo", PathBuf::from("relative.exe")).unwrap_err(),
            GateError::ExecutablePathMustBeAbsolute
        );
        assert_eq!(
            LaunchSpec::new("demo", PathBuf::from("/tmp/program.sh")).unwrap_err(),
            GateError::UnsupportedExecutableType
        );
        assert_eq!(
            LaunchSpec::new("demo", PathBuf::from("/tmp/../outside.exe")).unwrap_err(),
            GateError::ExecutablePathContainsTraversal
        );
        assert!(LaunchSpec::new("demo", PathBuf::from("/tmp/APP.EXE")).is_ok());
    }

    #[test]
    fn unavailable_linux_backend_blocks_every_launch() {
        assert_eq!(
            authorize_launch(&spec()),
            Err(GateError::BackendUnavailable)
        );
    }

    #[test]
    fn incomplete_receipts_cannot_authorize_launch() {
        let receipt = EnforcementReceipt {
            controls: vec![
                RequiredControl::UserNamespace,
                RequiredControl::MountNamespace,
                RequiredControl::NetworkDefaultDeny,
            ],
        };
        assert_eq!(receipt.validate(), Err(GateError::EnforcementIncomplete));
    }

    #[test]
    fn complete_receipt_is_deduplicated_and_validated() {
        let mut controls = REQUIRED_CONTROLS.to_vec();
        controls.push(RequiredControl::MountNamespace);
        let validated = EnforcementReceipt { controls }.validate().unwrap();
        assert_eq!(validated.len(), REQUIRED_CONTROLS.len());
        assert!(REQUIRED_CONTROLS
            .iter()
            .all(|control| validated.contains(control)));
    }

    #[cfg(unix)]
    fn create_symlink_test_layout(root: &Path) -> (BubblewrapLayout, LaunchSpec) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(root.join("runtime/usr/bin")).unwrap();
        std::fs::create_dir_all(root.join("runtime/usr/lib/nexaos")).unwrap();
        std::fs::create_dir_all(root.join("apps")).unwrap();
        std::fs::create_dir_all(root.join("state/demo-app")).unwrap();
        std::fs::set_permissions(
            root.join("state/demo-app"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();

        let bwrap = root.join("bwrap");
        let wine = root.join("runtime/usr/bin/wine");
        let landlock_helper = root.join("runtime/usr/lib/nexaos/nexa-landlock-exec");
        let exe = root.join("apps/demo.exe");
        for path in [&bwrap, &wine, &landlock_helper, &exe] {
            std::fs::write(path, b"non-executable test fixture").unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        (
            BubblewrapLayout {
                bubblewrap: bwrap,
                runtime_root: root.join("runtime"),
                apps_root: root.join("apps"),
                app_state_root: root.join("state"),
                wine_in_sandbox: PathBuf::from("/usr/bin/wine"),
            },
            LaunchSpec::new("demo-app", exe).unwrap(),
        )
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn openat2_pins_executable_inode_across_path_replacement() {
        use std::io::Read;
        use std::os::unix::fs::MetadataExt;

        let root = std::env::temp_dir().join(format!("nexa-openat2-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let apps = root.join("apps");
        std::fs::create_dir_all(&apps).unwrap();
        let executable = apps.join("demo.exe");
        std::fs::write(&executable, b"original pinned fixture").unwrap();

        let mut pinned = open_file_beneath(&apps, &executable).unwrap();
        let pinned_inode = pinned.metadata().unwrap().ino();
        let replacement = apps.join("replacement.exe");
        std::fs::write(&replacement, b"replacement fixture").unwrap();
        std::fs::rename(&replacement, &executable).unwrap();

        assert_ne!(pinned_inode, std::fs::metadata(&executable).unwrap().ino());
        let mut contents = Vec::new();
        pinned.read_to_end(&mut contents).unwrap();
        assert_eq!(contents, b"original pinned fixture");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn openat2_pins_wine_runtime_inode_across_path_replacement() {
        use std::io::Read;
        use std::os::unix::fs::MetadataExt;

        let root =
            std::env::temp_dir().join(format!("nexa-openat2-wine-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let runtime = root.join("runtime");
        std::fs::create_dir_all(runtime.join("usr/bin")).unwrap();
        let wine = runtime.join("usr/bin/wine");
        std::fs::write(&wine, b"original pinned Wine fixture").unwrap();

        let mut pinned = open_file_beneath(&runtime, &wine).unwrap();
        let pinned_inode = pinned.metadata().unwrap().ino();
        let replacement = runtime.join("usr/bin/replacement");
        std::fs::write(&replacement, b"replacement Wine fixture").unwrap();
        std::fs::rename(&replacement, &wine).unwrap();

        assert_ne!(pinned_inode, std::fs::metadata(&wine).unwrap().ino());
        let mut contents = Vec::new();
        pinned.read_to_end(&mut contents).unwrap();
        assert_eq!(contents, b"original pinned Wine fixture");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn openat2_pins_app_state_directory_across_path_replacement() {
        use std::os::unix::fs::MetadataExt;

        let root =
            std::env::temp_dir().join(format!("nexa-openat2-state-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let state_root = root.join("state");
        let app_state = state_root.join("demo-app");
        std::fs::create_dir_all(&app_state).unwrap();
        let pinned = open_directory_beneath(&state_root, &app_state).unwrap();
        let pinned_inode = pinned.metadata().unwrap().ino();

        let replacement = state_root.join("replacement");
        std::fs::create_dir(&replacement).unwrap();
        std::fs::rename(&app_state, state_root.join("old-state")).unwrap();
        std::fs::rename(&replacement, &app_state).unwrap();

        assert_ne!(pinned_inode, std::fs::metadata(&app_state).unwrap().ino());
        assert_eq!(pinned.metadata().unwrap().ino(), pinned_inode);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn openat2_rejects_symlinked_descendant_components() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!("nexa-openat2-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let apps = root.join("apps");
        let outside = root.join("outside");
        std::fs::create_dir_all(&apps).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("demo.exe"), b"outside fixture").unwrap();
        symlink(&outside, apps.join("linked")).unwrap();

        assert!(matches!(
            open_file_beneath(&apps, &apps.join("linked/demo.exe")),
            Err(GateError::InvalidSandboxLayout)
        ));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn bubblewrap_plan_rejects_executable_symlink_escape() {
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(format!("nexa-bwrap-exe-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (layout, _) = create_symlink_test_layout(&root);
        std::fs::remove_file(root.join("apps/demo.exe")).unwrap();
        let outside = root.join("outside.exe");
        std::fs::write(&outside, b"outside fixture").unwrap();
        symlink(&outside, root.join("apps/demo.exe")).unwrap();
        let request = LaunchSpec::new("demo-app", root.join("apps/demo.exe")).unwrap();

        assert!(matches!(
            layout.plan_for_test(&request),
            Err(GateError::InvalidSandboxLayout)
        ));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn bubblewrap_plan_rejects_wine_symlink_escape() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let root =
            std::env::temp_dir().join(format!("nexa-bwrap-wine-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (layout, request) = create_symlink_test_layout(&root);
        let wine = root.join("runtime/usr/bin/wine");
        std::fs::remove_file(&wine).unwrap();
        let outside = root.join("outside-wine");
        std::fs::write(&outside, b"outside fixture").unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&outside, &wine).unwrap();

        assert!(matches!(
            layout.plan_for_test(&request),
            Err(GateError::InvalidSandboxLayout)
        ));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn bubblewrap_plan_rejects_application_state_symlink_escape() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let root =
            std::env::temp_dir().join(format!("nexa-bwrap-state-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (layout, request) = create_symlink_test_layout(&root);
        let app_state = root.join("state/demo-app");
        std::fs::remove_dir(&app_state).unwrap();
        let outside_state = root.join("outside-state");
        std::fs::create_dir(&outside_state).unwrap();
        std::fs::set_permissions(&outside_state, std::fs::Permissions::from_mode(0o700)).unwrap();
        symlink(&outside_state, &app_state).unwrap();

        assert!(matches!(
            layout.plan_for_test(&request),
            Err(GateError::InvalidSandboxLayout)
        ));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn bubblewrap_plan_rejects_group_or_world_writable_app_store() {
        use std::os::unix::fs::PermissionsExt;
        let root =
            std::env::temp_dir().join(format!("nexa-bwrap-writable-apps-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (layout, request) = create_symlink_test_layout(&root);
        std::fs::set_permissions(root.join("apps"), std::fs::Permissions::from_mode(0o777))
            .unwrap();

        assert!(matches!(
            layout.plan_for_test(&request),
            Err(GateError::InvalidSandboxLayout)
        ));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn bubblewrap_plan_rejects_setuid_bubblewrap_binary() {
        use std::os::unix::fs::PermissionsExt;
        let root =
            std::env::temp_dir().join(format!("nexa-bwrap-setuid-bwrap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (layout, request) = create_symlink_test_layout(&root);
        let binary = root.join("bwrap");
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o4755)).unwrap();

        assert!(matches!(
            layout.plan_for_test(&request),
            Err(GateError::InvalidSandboxLayout)
        ));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn bubblewrap_plan_rejects_setgid_wine_binary() {
        use std::os::unix::fs::PermissionsExt;
        let root =
            std::env::temp_dir().join(format!("nexa-bwrap-setgid-wine-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (layout, request) = create_symlink_test_layout(&root);
        let wine = root.join("runtime/usr/bin/wine");
        std::fs::set_permissions(&wine, std::fs::Permissions::from_mode(0o2755)).unwrap();

        assert!(matches!(
            layout.plan_for_test(&request),
            Err(GateError::InvalidSandboxLayout)
        ));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn bubblewrap_plan_rejects_setuid_landlock_helper() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!(
            "nexa-bwrap-setuid-landlock-helper-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let (layout, request) = create_symlink_test_layout(&root);
        let helper = root.join("runtime/usr/lib/nexaos/nexa-landlock-exec");
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o4755)).unwrap();

        assert!(matches!(
            layout.plan_for_test(&request),
            Err(GateError::InvalidSandboxLayout)
        ));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn bubblewrap_plan_rejects_setuid_application_executable() {
        use std::os::unix::fs::PermissionsExt;
        let root =
            std::env::temp_dir().join(format!("nexa-bwrap-setuid-app-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (layout, request) = create_symlink_test_layout(&root);
        let executable = root.join("apps/demo.exe");
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o4755)).unwrap();

        assert!(matches!(
            layout.plan_for_test(&request),
            Err(GateError::InvalidSandboxLayout)
        ));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn bubblewrap_plan_rejects_group_or_world_writable_runtime() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!(
            "nexa-bwrap-writable-runtime-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let (layout, request) = create_symlink_test_layout(&root);
        std::fs::set_permissions(root.join("runtime"), std::fs::Permissions::from_mode(0o777))
            .unwrap();

        assert!(matches!(
            layout.plan_for_test(&request),
            Err(GateError::InvalidSandboxLayout)
        ));
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(all(test, target_os = "linux"))]
mod supervisor_helper_protocol_tests {
    #[test]
    fn ready_reader_accepts_exact_token_within_deadline_and_restores_flags() {
        use super::read_helper_ready;
        use std::io::Write;
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        let original_flags = unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_GETFL) };
        writer.write_all(SUPERVISOR_READY_TOKEN).unwrap();
        let token = read_helper_ready(&mut reader, Duration::from_secs(1)).unwrap();
        let restored_flags = unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(&token, SUPERVISOR_READY_TOKEN);
        assert_eq!(restored_flags, original_flags);
    }

    #[test]
    fn ready_reader_rejects_partial_token_on_timeout() {
        use super::read_helper_ready;
        use std::io::Write;
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        writer
            .write_all(&SUPERVISOR_READY_TOKEN[..SUPERVISOR_READY_TOKEN.len() - 1])
            .unwrap();
        assert_eq!(
            read_helper_ready(&mut reader, Duration::from_millis(20)),
            Err(GateError::DescriptorHandoffFailed)
        );
    }

    #[test]
    fn ready_reader_rejects_eof_before_token_is_complete() {
        use super::read_helper_ready;
        use std::io::Write;
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        writer.write_all(b"READY").unwrap();
        drop(writer);
        assert_eq!(
            read_helper_ready(&mut reader, Duration::from_secs(1)),
            Err(GateError::DescriptorHandoffFailed)
        );
    }

    use super::{release_verified_helper, GateError, SUPERVISOR_GO_TOKEN, SUPERVISOR_READY_TOKEN};
    use std::io::Read;
    use std::os::unix::net::UnixStream;

    #[test]
    fn emits_go_only_after_exact_ready_and_successful_verification_then_closes_pipe() {
        let (mut go_reader, go_writer) = UnixStream::pair().unwrap();

        let mut verified = false;
        release_verified_helper(SUPERVISOR_READY_TOKEN, go_writer, || {
            verified = true;
            Ok(())
        })
        .unwrap();

        assert!(verified);
        let mut received = Vec::new();
        go_reader.read_to_end(&mut received).unwrap();
        assert_eq!(received, SUPERVISOR_GO_TOKEN);
    }

    #[test]
    fn malformed_ready_token_never_releases_helper() {
        let (mut go_reader, go_writer) = UnixStream::pair().unwrap();
        let wrong_token = vec![b'X'; SUPERVISOR_READY_TOKEN.len()];

        let mut verified = false;
        assert_eq!(
            release_verified_helper(&wrong_token, go_writer, || {
                verified = true;
                Ok(())
            }),
            Err(GateError::DescriptorHandoffFailed)
        );

        assert!(!verified);
        let mut received = Vec::new();
        go_reader.read_to_end(&mut received).unwrap();
        assert!(received.is_empty());
    }

    #[test]
    fn short_ready_token_never_releases_helper() {
        let (mut go_reader, go_writer) = UnixStream::pair().unwrap();
        let short_token = &SUPERVISOR_READY_TOKEN[..SUPERVISOR_READY_TOKEN.len() - 1];

        assert_eq!(
            release_verified_helper(short_token, go_writer, || Ok(())),
            Err(GateError::DescriptorHandoffFailed)
        );

        let mut received = Vec::new();
        go_reader.read_to_end(&mut received).unwrap();
        assert!(received.is_empty());
    }

    #[test]
    fn verification_failure_closes_pipe_without_sending_go() {
        let (mut go_reader, go_writer) = UnixStream::pair().unwrap();

        assert_eq!(
            release_verified_helper(SUPERVISOR_READY_TOKEN, go_writer, || {
                Err(GateError::ResourceVerificationFailed)
            }),
            Err(GateError::ResourceVerificationFailed)
        );

        let mut received = Vec::new();
        go_reader.read_to_end(&mut received).unwrap();
        assert!(received.is_empty());
    }
}

#[cfg(all(test, target_os = "linux"))]
mod helper_process_verification_tests {
    use super::*;

    #[test]
    fn pidfd_pins_the_exact_live_executable_inode() {
        use std::os::unix::fs::MetadataExt;

        let executable = std::env::current_exe().unwrap();
        let pinned = std::fs::File::open(&executable).unwrap();
        let expected = pinned.metadata().unwrap();
        let pidfd = pin_process_executable(std::process::id(), &pinned).unwrap();

        ensure_pidfd_alive(&pidfd).unwrap();
        let actual = std::fs::File::open(format!("/proc/{}/exe", std::process::id())).unwrap();
        let actual = actual.metadata().unwrap();
        assert_eq!(
            (actual.dev(), actual.ino()),
            (expected.dev(), expected.ino())
        );
    }

    #[test]
    fn pidfd_rejects_a_different_executable_inode() {
        let executable = std::env::current_exe().unwrap();
        let wrong = std::env::temp_dir().join(format!(
            "nexa-pidfd-wrong-executable-{}",
            std::process::id()
        ));
        std::fs::write(&wrong, b"not the current test executable").unwrap();
        let pinned_wrong = std::fs::File::open(&wrong).unwrap();

        assert_eq!(
            pin_process_executable(std::process::id(), &pinned_wrong).unwrap_err(),
            GateError::ResourceVerificationFailed
        );

        drop(pinned_wrong);
        std::fs::remove_file(wrong).unwrap();
        assert!(executable.is_file());
    }

    fn valid_status() -> String {
        [
            "Name:\thelper",
            "State:\tS (sleeping)",
            "Pid:\t200",
            "PPid:\t100",
            "Threads:\t1",
            "NoNewPrivs:\t1",
            "Seccomp:\t2",
            "Seccomp_filters:\t1",
        ]
        .join("\n")
    }

    fn valid_mountinfo() -> String {
        [
            "1 0 8:1 / / ro - ext4 /dev/root ro",
            "2 6 8:1 /program.exe /tmp/nexa-app/program.exe ro - ext4 /dev/root ro",
            "3 1 8:1 /helper /usr/lib/nexaos/nexa-landlock-exec ro - ext4 /dev/root ro",
            "4 1 8:1 /wine /usr/bin/wine ro - ext4 /dev/root ro",
            "16 1 0:44 / /home rw - tmpfs tmpfs rw",
            "5 16 8:1 /state /home/nexa rw - ext4 /dev/root rw",
            "6 1 0:40 / /tmp rw - tmpfs tmpfs rw",
            "7 1 0:41 / /proc rw - proc proc rw",
            "8 1 0:42 / /dev rw - tmpfs tmpfs rw",
            "9 8 0:43 / /dev/pts rw - devpts devpts rw",
            "10 8 0:5 /null /dev/null rw - devtmpfs devtmpfs rw",
            "11 8 0:5 /zero /dev/zero rw - devtmpfs devtmpfs rw",
            "12 8 0:5 /full /dev/full rw - devtmpfs devtmpfs rw",
            "13 8 0:5 /random /dev/random rw - devtmpfs devtmpfs rw",
            "14 8 0:5 /urandom /dev/urandom rw - devtmpfs devtmpfs rw",
            "15 8 0:5 /tty /dev/tty rw - devtmpfs devtmpfs rw",
        ]
        .join("\n")
    }

    #[test]
    fn mount_access_summary_reports_read_write_and_conflicting_flags() {
        assert_eq!(mount_access_summary(&["rw".to_owned()]), "rw");
        assert_eq!(mount_access_summary(&["ro".to_owned()]), "ro");
        assert_eq!(
            mount_access_summary(&["rw".to_owned(), "ro".to_owned()]),
            "rw+ro"
        );
        assert_eq!(mount_access_summary(&[]), "unspecified");
        let production_options = std::collections::BTreeSet::from(["rw".to_owned()]);
        assert_eq!(mount_access_summary(&production_options), "rw");
    }

    #[test]
    fn helper_descriptor_hygiene_allows_only_protocol_standard_streams() {
        assert_eq!(verify_helper_descriptor_numbers(&[0, 1, 2]), Ok(()));
        assert_eq!(verify_helper_descriptor_numbers(&[0, 1]), Ok(()));
        for descriptors in [
            &[0, 1, 3][..],
            &[0, 1, 65_536][..],
            &[0, 1, 1][..],
            &[1, 2][..],
        ] {
            assert_eq!(
                verify_helper_descriptor_numbers(descriptors),
                Err(GateError::ResourceVerificationFailed)
            );
        }
    }

    #[test]
    fn helper_status_requires_nnp_seccomp_filter_and_single_thread() {
        assert_eq!(verify_helper_proc_status(&valid_status()), Ok(()));
        assert_eq!(
            verify_helper_proc_status(&valid_status().replace("Seccomp:\t2", "Seccomp:\t0"))
                .unwrap_err(),
            GateError::ResourceVerificationFailed
        );
        assert_eq!(
            verify_helper_proc_status(&valid_status().replace("Threads:\t1", "Threads:\t2"))
                .unwrap_err(),
            GateError::ResourceVerificationFailed
        );
        assert_eq!(
            verify_helper_proc_status(
                &valid_status().replace("Seccomp_filters:\t1", "Seccomp_filters:\t0")
            )
            .unwrap_err(),
            GateError::ResourceVerificationFailed
        );
    }

    #[test]
    fn helper_mount_layout_accepts_only_required_and_documented_optional_mounts() {
        assert_eq!(verify_helper_mount_layout(&valid_mountinfo()), Ok(()));
        let writable_root = valid_mountinfo().replace(" / / ro ", " / / rw ");
        assert_eq!(
            verify_helper_mount_layout(&writable_root),
            Err(GateError::ResourceVerificationFailed)
        );
        let extra_mount = format!(
            "{}\n20 1 8:1 / /run rw - ext4 /dev/root rw",
            valid_mountinfo()
        );
        assert_eq!(
            verify_helper_mount_layout(&extra_mount),
            Err(GateError::ResourceVerificationFailed)
        );
        let missing_app = valid_mountinfo().replace(
            "2 6 8:1 /program.exe /tmp/nexa-app/program.exe ro - ext4 /dev/root ro\n",
            "",
        );
        assert_eq!(
            verify_helper_mount_layout(&missing_app),
            Err(GateError::ResourceVerificationFailed)
        );
        let optional_proc_mounts = format!(
            "{}\n17 7 0:41 /sys /proc/sys ro - proc proc rw\n18 7 0:41 /irq /proc/irq ro - proc proc rw\n19 8 0:5 /console /dev/console rw - devtmpfs devtmpfs rw",
            valid_mountinfo()
        );
        assert_eq!(verify_helper_mount_layout(&optional_proc_mounts), Ok(()));
    }

    #[test]
    fn helper_mount_layout_selects_visible_mounts_from_stacked_mountinfo() {
        let stacked = valid_mountinfo()
            .replace(
                "8 1 0:42 / /dev rw - tmpfs tmpfs rw",
                concat!(
                    "8 1 0:42 / /dev ro - devtmpfs udev ro\n",
                    "20 8 0:52 / /dev rw - tmpfs tmpfs rw"
                ),
            )
            .replace(
                "9 8 0:43 / /dev/pts rw - devpts devpts rw",
                concat!(
                    "9 8 0:43 / /dev/pts rw - devpts devpts rw\n",
                    "21 20 0:53 / /dev/pts rw - devpts devpts rw"
                ),
            )
            .replace("10 8 0:5", "10 20 0:5")
            .replace("11 8 0:5", "11 20 0:5")
            .replace("12 8 0:5", "12 20 0:5")
            .replace("13 8 0:5", "13 20 0:5")
            .replace("14 8 0:5", "14 20 0:5")
            .replace("15 8 0:5", "15 20 0:5")
            .replace(
                "16 1 0:44 / /home rw - tmpfs tmpfs rw",
                concat!(
                    "16 1 0:44 / /home rw - tmpfs tmpfs rw\n",
                    "22 8 0:54 / /dev/shm rw - tmpfs tmpfs rw"
                ),
            );
        assert_eq!(verify_helper_mount_layout(&stacked), Ok(()));

        let exposed_host_dev = stacked.replace(
            "20 8 0:52 / /dev rw - tmpfs tmpfs rw",
            "20 8 0:52 / /dev ro - devtmpfs udev ro",
        );
        assert_eq!(
            verify_helper_mount_layout(&exposed_host_dev),
            Err(GateError::ResourceVerificationFailed)
        );

        let ambiguous_stack = format!(
            "{}\n20 1 0:52 / /dev rw - tmpfs tmpfs rw",
            valid_mountinfo()
        );
        assert_eq!(
            verify_helper_mount_layout(&ambiguous_stack),
            Err(GateError::ResourceVerificationFailed)
        );
    }

    #[test]
    fn smoke_mount_profile_accepts_only_private_sys_and_run_overlays_without_wine() {
        let without_wine =
            valid_mountinfo().replace("4 1 8:1 /wine /usr/bin/wine ro - ext4 /dev/root ro\n", "");
        let smoke_layout = format!(
            "{}\n17 1 0:50 / /sys rw - tmpfs tmpfs rw\n18 1 0:51 / /run rw - tmpfs tmpfs rw",
            without_wine
        );
        assert_eq!(
            verify_helper_mount_layout_with_profile(&smoke_layout, false),
            Ok(())
        );
        assert_eq!(
            verify_helper_mount_layout(&smoke_layout),
            Err(GateError::ResourceVerificationFailed)
        );

        let wrong_sys = smoke_layout.replace(
            "17 1 0:50 / /sys rw - tmpfs tmpfs rw",
            "17 1 0:50 / /sys rw - sysfs sysfs rw",
        );
        assert_eq!(
            verify_helper_mount_layout_with_profile(&wrong_sys, false),
            Err(GateError::ResourceVerificationFailed)
        );
        let unexpected_mount = format!("{}\n19 1 0:52 / /media rw - tmpfs tmpfs rw", smoke_layout);
        assert_eq!(
            verify_helper_mount_layout_with_profile(&unexpected_mount, false),
            Err(GateError::ResourceVerificationFailed)
        );
    }

    #[test]
    fn mountinfo_parser_rejects_duplicate_ids_and_malformed_lines() {
        let duplicate_id = format!(
            "{}\n{}",
            valid_mountinfo(),
            "1 0 8:1 / /run rw - ext4 /dev/root rw"
        );
        assert_eq!(
            parse_proc_mountinfo(&duplicate_id).unwrap_err(),
            GateError::ResourceVerificationFailed
        );
        assert_eq!(
            parse_proc_mountinfo("not a mount record").unwrap_err(),
            GateError::ResourceVerificationFailed
        );
    }
}
