//! CI-only driver for the fixed, harmless supervisor READY/GO integration test.
use std::process::ExitCode;

fn main() -> ExitCode {
    if std::env::args_os().len() != 1 {
        eprintln!("nexa-supervisor-smoke accepts no arguments");
        return ExitCode::FAILURE;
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
