//! Minimal single-threaded Landlock launcher.
//!
//! The production invocation is fixed to the NexaOS Wine binary and selected
//! PE mount. It applies the filesystem policy before replacing itself with Wine.
//! --self-test is a harmless CI probe; it never starts Wine or executes a PE.
use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn await_supervisor_release<R, W>(input: &mut R, output: &mut W) -> Result<(), String>
where
    R: std::io::Read,
    W: std::io::Write,
{
    output
        .write_all(nexa_sandbox_supervisor::SUPERVISOR_READY_TOKEN)
        .map_err(|_| "could not emit launch-ready marker".to_string())?;
    output
        .flush()
        .map_err(|_| "could not flush launch-ready marker".to_string())?;

    let mut release = [0u8; nexa_sandbox_supervisor::SUPERVISOR_GO_TOKEN.len()];
    input
        .read_exact(&mut release)
        .map_err(|_| "supervisor release token was incomplete".to_string())?;
    if release.as_slice() != nexa_sandbox_supervisor::SUPERVISOR_GO_TOKEN {
        return Err("supervisor release token was invalid".to_string());
    }

    // The supervisor closes the one-shot GO pipe after writing the token. EOF
    // prevents accidental extra protocol bytes from being inherited by Wine.
    let mut trailing = [0u8; 1];
    if input
        .read(&mut trailing)
        .map_err(|_| "could not validate supervisor release pipe".to_string())?
        != 0
    {
        return Err("unexpected data after supervisor release token".to_string());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn inject_qemu_descriptor_leak() -> Result<(), String> {
    use std::os::fd::IntoRawFd;

    // Deliberately leave one extra descriptor open. The helper's mandatory
    // close_range step must remove it before the supervisor inspects /proc.
    let descriptor = std::fs::File::open("/dev/null")
        .map_err(|error| format!("open leak fixture: {error}"))?
        .into_raw_fd();
    if descriptor <= 2 {
        return Err("leak fixture did not receive a non-standard descriptor".to_string());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    use std::ffi::OsStr;
    use std::os::unix::process::CommandExt;

    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == OsStr::new("--self-test") {
        if let Err(error) = nexa_sandbox_supervisor::close_unapproved_descriptors() {
            eprintln!("NexaOS refused helper start: descriptor cleanup failed: {error:?}");
            return ExitCode::FAILURE;
        }
        return match self_test() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("NexaOS Landlock self-test failed: {error}");
                ExitCode::FAILURE
            }
        };
    }
    if args.len() == 1 && args[0] == OsStr::new("--supervisor-self-test") {
        if let Err(error) = inject_qemu_descriptor_leak() {
            eprintln!("NexaOS QEMU descriptor-leak fixture failed: {error}");
            return ExitCode::FAILURE;
        }
        if let Err(error) = nexa_sandbox_supervisor::close_unapproved_descriptors() {
            eprintln!("NexaOS refused helper start: descriptor cleanup failed: {error:?}");
            return ExitCode::FAILURE;
        }
        return match supervisor_self_test() {
            Ok(status) => status,
            Err(error) => {
                eprintln!("NexaOS supervisor self-test refused release: {error}");
                ExitCode::FAILURE
            }
        };
    }

    // Do not accept caller-selected commands or paths. The launcher and app
    // mount are fixed by Bubblewrap's reviewed profile.
    if args.len() != 2
        || args[0] != OsStr::new("/usr/bin/wine")
        || args[1] != OsStr::new(nexa_sandbox_supervisor::SANDBOX_EXECUTABLE_PATH)
    {
        eprintln!("usage: nexa-landlock-exec /usr/bin/wine <fixed sandbox executable>");
        return ExitCode::FAILURE;
    }

    if let Err(error) = nexa_sandbox_supervisor::close_unapproved_descriptors() {
        eprintln!("NexaOS refused launch: descriptor cleanup failed: {error:?}");
        return ExitCode::FAILURE;
    }

    if let Err(error) = nexa_sandbox_supervisor::enforce_landlock_filesystem_policy() {
        eprintln!("NexaOS refused launch: required Landlock policy was not enforced: {error:?}");
        return ExitCode::FAILURE;
    }

    if let Err(error) = nexa_sandbox_supervisor::enforce_seccomp_syscall_policy() {
        eprintln!("NexaOS refused launch: required seccomp policy was not enforced: {error:?}");
        return ExitCode::FAILURE;
    }

    // Wine cannot start until the supervisor has verified the restricted
    // helper process and returned the exact one-shot GO token.
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut input = stdin.lock();
    let mut output = stdout.lock();
    let release = await_supervisor_release(&mut input, &mut output);
    drop(output);
    drop(input);
    if let Err(error) = release {
        eprintln!("NexaOS refused launch: {error}");
        return ExitCode::FAILURE;
    }

    // exec() replaces this single-threaded helper. No intermediate shell or
    // extra process is created, and Wine inherits the Landlock restrictions.
    let error = std::process::Command::new("/usr/bin/wine")
        .arg(nexa_sandbox_supervisor::SANDBOX_EXECUTABLE_PATH)
        .exec();
    eprintln!("NexaOS could not exec the fixed Wine runtime: {error}");
    ExitCode::FAILURE
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    eprintln!("nexa-landlock-exec is available only on Linux");
    ExitCode::FAILURE
}

#[cfg(target_os = "linux")]
struct PolicyProbePaths {
    state_file: std::path::PathBuf,
    tmp_file: std::path::PathBuf,
    denied_file: std::path::PathBuf,
}

#[cfg(target_os = "linux")]
fn prepare_policy_probe() -> Result<PolicyProbePaths, String> {
    use std::fs;
    use std::path::PathBuf;

    let home_state = PathBuf::from("/home/nexa");
    let private_tmp = PathBuf::from("/tmp");
    let denied_root = PathBuf::from("/dev/shm");
    let metadata =
        fs::symlink_metadata(&denied_root).map_err(|error| format!("inspect /dev/shm: {error}"))?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err("/dev/shm is not a real directory".to_string());
    }

    let suffix = std::process::id();
    let state_file = home_state.join(format!(".nexa-landlock-state-{suffix}"));
    let tmp_file = private_tmp.join(format!(".nexa-landlock-tmp-{suffix}"));
    let denied_dir = denied_root.join(format!("nexa-landlock-deny-{suffix}"));
    let denied_file = denied_dir.join("after-policy");

    if denied_dir.exists() || state_file.exists() || tmp_file.exists() {
        return Err("a self-test path already exists".to_string());
    }
    fs::create_dir(&denied_dir).map_err(|error| format!("prepare denied path: {error}"))?;
    fs::write(denied_dir.join("before-policy"), b"prepared")
        .map_err(|error| format!("prepare denied fixture: {error}"))?;

    Ok(PolicyProbePaths {
        state_file,
        tmp_file,
        denied_file,
    })
}

#[cfg(target_os = "linux")]
fn verify_policy_probe(paths: &PolicyProbePaths) -> Result<(), String> {
    use std::fs;
    use std::io::ErrorKind;

    let name_handle_result = unsafe {
        libc::syscall(
            libc::SYS_name_to_handle_at as libc::c_long,
            -1 as libc::c_int,
            std::ptr::null::<libc::c_char>(),
            std::ptr::null_mut::<libc::c_void>(),
            std::ptr::null_mut::<libc::c_int>(),
            0 as libc::c_int,
        )
    };
    if name_handle_result != -1
        || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
    {
        return Err("seccomp did not deny name_to_handle_at with EPERM".to_string());
    }

    let clone3_result = unsafe {
        libc::syscall(
            libc::SYS_clone3 as libc::c_long,
            std::ptr::null::<libc::c_void>(),
            0usize,
        )
    };
    if clone3_result != -1 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOSYS) {
        return Err("seccomp did not make clone3 unavailable with ENOSYS".to_string());
    }

    fs::write(&paths.state_file, b"state")
        .map_err(|error| format!("app-state write should be allowed: {error}"))?;
    fs::write(&paths.tmp_file, b"temporary")
        .map_err(|error| format!("private /tmp write should be allowed: {error}"))?;
    let state_contents =
        fs::read(&paths.state_file).map_err(|error| format!("read app state: {error}"))?;
    if state_contents != b"state" {
        return Err("app-state read returned unexpected contents".to_string());
    }

    match fs::write(&paths.denied_file, b"must be denied") {
        Err(error) if error.kind() == ErrorKind::PermissionDenied => {}
        Err(error) => {
            return Err(format!(
                "outside-path denial returned unexpected error: {error}"
            ))
        }
        Ok(()) => {
            return Err(
                "Landlock unexpectedly permitted a write outside approved paths".to_string(),
            )
        }
    }

    fs::remove_file(&paths.state_file)
        .map_err(|error| format!("remove app-state probe: {error}"))?;
    fs::remove_file(&paths.tmp_file).map_err(|error| format!("remove /tmp probe: {error}"))?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn self_test() -> Result<(), String> {
    let paths = prepare_policy_probe()?;
    nexa_sandbox_supervisor::enforce_landlock_filesystem_policy()
        .map_err(|error| format!("apply required policy: {error:?}"))?;
    nexa_sandbox_supervisor::enforce_seccomp_syscall_policy()
        .map_err(|error| format!("apply required seccomp policy: {error:?}"))?;
    verify_policy_probe(&paths)?;
    println!("Landlock enforced: app state and /tmp writable; /dev/shm write denied");
    Ok(())
}

#[cfg(target_os = "linux")]
fn supervisor_self_test() -> Result<ExitCode, String> {
    let paths = prepare_policy_probe()?;

    // Create the harmless QEMU-only descendant before applying Landlock.
    // The helper's filesystem policy intentionally does not grant execute
    // access to arbitrary host binaries such as /usr/bin/sleep. Spawning it
    // after confinement therefore correctly fails with EACCES. Starting it
    // first keeps the fixture in the same systemd cgroup while the helper
    // itself is subsequently confined and verified by the supervisor.
    let descendant = std::process::Command::new("/usr/bin/sleep")
        .arg("30")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|error| format!("spawn lifecycle descendant fixture: {error}"))?;

    // Do not infer cgroup inheritance merely from fork semantics: verify the
    // live fixture's kernel-reported cgroup before allowing the helper to exit.
    let unified_cgroup = |contents: &str| -> Result<&str, String> {
        let mut entries = contents.lines().filter_map(|line| {
            line.strip_prefix("0::")
        });
        let path = entries
            .next()
            .ok_or_else(|| "unified cgroup entry is missing".to_string())?;
        if entries.next().is_some() || !path.starts_with("/") {
            return Err("unified cgroup entry is duplicated or malformed".to_string());
        }
        Ok(path)
    };
    let helper_cgroup = std::fs::read_to_string("/proc/self/cgroup")
        .map_err(|error| format!("read helper cgroup membership: {error}"))?;
    let descendant_cgroup = std::fs::read_to_string(format!("/proc/{}/cgroup", descendant.id()))
        .map_err(|error| format!("read descendant cgroup membership: {error}"))?;
    if unified_cgroup(&helper_cgroup)? != unified_cgroup(&descendant_cgroup)? {
        return Err("lifecycle descendant is outside the helper cgroup".to_string());
    }
    eprintln!(
        "supervisor fixture result=descendant_cgroup_membership_verified pid={}",
        descendant.id()
    );
    drop(descendant);

    nexa_sandbox_supervisor::enforce_landlock_filesystem_policy()
        .map_err(|error| format!("apply required Landlock policy: {error:?}"))?;
    nexa_sandbox_supervisor::enforce_seccomp_syscall_policy()
        .map_err(|error| format!("apply required seccomp policy: {error:?}"))?;

    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut input = stdin.lock();
    let mut output = stdout.lock();
    let release = await_supervisor_release(&mut input, &mut output);
    drop(output);
    drop(input);
    release?;
    verify_policy_probe(&paths)?;

    // The helper now exits with a known non-zero status while the harmless
    // descendant remains in its systemd cgroup. The supervisor must detect
    // and terminate the whole scope while preserving this exit status.
    Ok(ExitCode::from(23))
}

#[cfg(all(test, target_os = "linux"))]
mod handshake_tests {
    use super::await_supervisor_release;
    use std::io::Cursor;

    #[test]
    fn emits_ready_and_accepts_exact_go_token_followed_by_eof() {
        let mut input = Cursor::new(nexa_sandbox_supervisor::SUPERVISOR_GO_TOKEN.to_vec());
        let mut output = Vec::new();
        assert_eq!(await_supervisor_release(&mut input, &mut output), Ok(()));
        assert_eq!(output, nexa_sandbox_supervisor::SUPERVISOR_READY_TOKEN);
    }

    #[test]
    fn refuses_eof_without_supervisor_release() {
        let mut input = Cursor::new(Vec::<u8>::new());
        let mut output = Vec::new();
        assert!(await_supervisor_release(&mut input, &mut output).is_err());
        assert_eq!(output, nexa_sandbox_supervisor::SUPERVISOR_READY_TOKEN);
    }

    #[test]
    fn refuses_malformed_release_tokens_and_trailing_bytes() {
        let mut malformed = Cursor::new(b"GO\n".to_vec());
        let mut output = Vec::new();
        assert!(await_supervisor_release(&mut malformed, &mut output).is_err());

        let mut trailing =
            Cursor::new([nexa_sandbox_supervisor::SUPERVISOR_GO_TOKEN, b"X"].concat());
        let mut output = Vec::new();
        assert!(await_supervisor_release(&mut trailing, &mut output).is_err());
    }
}
