//! CI-only driver for the fixed, harmless supervisor READY/GO integration test.
use std::process::ExitCode;

fn run_scope_fixture() -> ExitCode {
    // Keep both a parent and child alive until systemd tears down the whole
    // scope. If only one process is terminated, the cgroup-empty assertion
    // in the caller must time out rather than silently pass.
    let child = std::process::Command::new("/usr/bin/sleep")
        .arg("30")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    let mut child = match child {
        Ok(child) => child,
        Err(error) => {
            eprintln!("scope fixture could not spawn child: {error}");
            return ExitCode::FAILURE;
        }
    };

    std::thread::sleep(std::time::Duration::from_secs(30));
    match child.wait() {
        Ok(status) if status.success() => ExitCode::SUCCESS,
        Ok(status) => {
            eprintln!("scope fixture child exited unexpectedly: {status}");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("scope fixture could not reap child: {error}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    match args.next() {
        None => {}
        Some(arg) if arg == "--scope-fixture" && args.next().is_none() => {
            return run_scope_fixture();
        }
        Some(_) => {
            eprintln!("nexa-supervisor-smoke accepts only the internal scope fixture mode");
            return ExitCode::FAILURE;
        }
    }

    match nexa_sandbox_supervisor::run_supervisor_smoke() {
        Ok(()) => {
            println!("NEXAOS_SUPERVISOR_LIFECYCLE_OK");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("NexaOS supervisor lifecycle smoke test failed: {error:?}");
            ExitCode::FAILURE
        }
    }
}
