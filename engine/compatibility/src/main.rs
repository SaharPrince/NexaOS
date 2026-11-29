use nexa_compatibility::{plan_executable, probe_current_linux_host, LaunchPlan, SecurityGates};
use std::{
    env, fs,
    io::{self, Read},
    process,
};

const MAX_INPUT_FILE_SIZE: usize = 512 * 1024 * 1024;

fn read_limited<R: Read>(reader: R, max_size: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(max_size as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > max_size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("input file exceeds the configured planning limit of {max_size} bytes"),
        ));
    }
    Ok(bytes)
}

fn parse_args(args: &[String]) -> Option<(bool, &str)> {
    if args.first().map(String::as_str) != Some("plan") {
        return None;
    }
    match args {
        [_, path] if !path.starts_with('-') => Some((false, path)),
        [_, flag, path] if flag == "--json" && !path.starts_with('-') => Some((true, path)),
        _ => None,
    }
}

fn parse_host_check_args(args: &[String]) -> Option<bool> {
    match args {
        [command] if command == "host-check" => Some(false),
        [command, flag] if command == "host-check" && flag == "--json" => Some(true),
        _ => None,
    }
}

fn print_host_check(json: bool) {
    let host = probe_current_linux_host();
    if json {
        let value = serde_json::json!({
            "command": "host-check",
            "kernel_release": host.kernel_release.map(|release| serde_json::json!({
                "major": release.major,
                "minor": release.minor,
                "patch": release.patch
            })),
            "kernel_release_supported": host.kernel_release_supported,
            "cgroup_v2_present": host.cgroup_v2_present,
            "missing_cgroup_controllers": &host.missing_cgroup_controllers,
            "seccomp_filter_interface_present": host.seccomp_filter_interface_present,
            "user_namespaces_configured": host.user_namespaces_configured,
            "probe_errors": &host.probe_errors,
            "coarse_prerequisites_present": host.coarse_prerequisites_present(),
            "execution_authorized": host.grants_execution_authorization(),
            "blockers": host.blockers()
        });
        match serde_json::to_string_pretty(&value) {
            Ok(output) => println!("{output}"),
            Err(error) => {
                eprintln!("Unable to serialize host preflight: {error}");
                process::exit(1);
            }
        }
        return;
    }

    println!("Nexa Linux Host Preflight (read-only)");
    println!("Kernel: {:?}", host.kernel_release);
    println!(
        "Kernel baseline supported: {}",
        host.kernel_release_supported
    );
    println!("cgroup v2 visible: {}", host.cgroup_v2_present);
    println!(
        "Missing cgroup controllers: {:?}",
        host.missing_cgroup_controllers
    );
    println!(
        "seccomp filter interface visible: {}",
        host.seccomp_filter_interface_present
    );
    println!(
        "User namespaces configured: {}",
        host.user_namespaces_configured
    );
    println!(
        "Coarse prerequisites present: {}",
        host.coarse_prerequisites_present()
    );
    println!(
        "Execution authorized: {}",
        host.grants_execution_authorization()
    );
    println!("Notes:");
    for blocker in host.blockers() {
        println!("  - {blocker}");
    }
}

fn usage() {
    eprintln!("Nexa Compatibility Planner — non-executing PE assessment");
    eprintln!("Usage: nexa-plan plan [--json] <file.exe>");
    eprintln!("       nexa-plan host-check [--json]");
    eprintln!("Execution: DISABLED — inspection and planning only");
}

fn print_plan(plan: &LaunchPlan, path: &str, json: bool) {
    // Read-only diagnostics; this report is never launch authorization.
    let host = probe_current_linux_host();
    if json {
        let value = serde_json::json!({
            "file": path,
            "machine": plan.machine,
            "pe_format": plan.pe_format,
            "subsystem": plan.subsystem,
            "runtime_profile": plan.runtime_profile.map(|profile| format!("{profile:?}")),
            "disposition": format!("{:?}", plan.disposition),
            "catalogue_status": plan.catalogue_status.map(|status| format!("{status:?}")),
            "catalogue_evidence": plan.catalogue_evidence,
            "catalogue_limitations": plan.catalogue_limitations,
            "dependency_hints": plan.dependency_hints.iter().map(|hint| serde_json::json!({
                "family": hint.family,
                "libraries": &hint.libraries,
                "note": hint.note
            })).collect::<Vec<_>>(),
            "blockers": plan.blockers,
            "execution_attempted": plan.execution_attempted,
            "execution_enabled": false,
            "host_preflight": {
                "kernel_release": host.kernel_release.map(|release| serde_json::json!({
                    "major": release.major,
                    "minor": release.minor,
                    "patch": release.patch
                })),
                "kernel_release_supported": host.kernel_release_supported,
                "cgroup_v2_present": host.cgroup_v2_present,
                "missing_cgroup_controllers": &host.missing_cgroup_controllers,
                "seccomp_filter_interface_present": host.seccomp_filter_interface_present,
                "user_namespaces_configured": host.user_namespaces_configured,
                "probe_errors": &host.probe_errors,
                "coarse_prerequisites_present": host.coarse_prerequisites_present(),
                "execution_authorized": host.grants_execution_authorization(),
                "blockers": host.blockers()
            }
        });
        match serde_json::to_string_pretty(&value) {
            Ok(output) => println!("{output}"),
            Err(error) => {
                eprintln!("Unable to serialize plan: {error}");
                process::exit(1);
            }
        }
        return;
    }

    println!("Nexa Compatibility Planner");
    println!("File: {path}");
    println!("Machine: {}", plan.machine);
    println!("PE format: {}", plan.pe_format);
    println!("Subsystem: {}", plan.subsystem);
    println!("Runtime profile: {:?}", plan.runtime_profile);
    println!("Disposition: {:?}", plan.disposition);
    println!("Execution: DISABLED (planning only)");
    println!("Static import hints (not proof of missing dependencies):");
    for hint in &plan.dependency_hints {
        println!("  {}: {}", hint.family, hint.libraries.join(", "));
        println!("    {}", hint.note);
    }
    println!("Linux host preflight (informational only):");
    println!("  Kernel: {:?}", host.kernel_release);
    println!(
        "  Kernel baseline supported: {}",
        host.kernel_release_supported
    );
    println!("  cgroup v2 visible: {}", host.cgroup_v2_present);
    println!(
        "  Missing cgroup controllers: {:?}",
        host.missing_cgroup_controllers
    );
    println!(
        "  seccomp interface visible: {}",
        host.seccomp_filter_interface_present
    );
    println!(
        "  User namespaces configured: {}",
        host.user_namespaces_configured
    );
    println!(
        "  Coarse prerequisites present: {}",
        host.coarse_prerequisites_present()
    );
    println!(
        "  Execution authorized: {}",
        host.grants_execution_authorization()
    );
    for blocker in host.blockers() {
        println!("  - Host: {blocker}");
    }
    println!("Plan blockers:");
    for blocker in &plan.blockers {
        println!("  - {blocker}");
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.len() == 1 && (args[0] == "--help" || args[0] == "-h") {
        usage();
        return;
    }

    if let Some(json) = parse_host_check_args(&args) {
        print_host_check(json);
        return;
    }

    let (json, path) = match parse_args(&args) {
        Some(parsed) => parsed,
        None => {
            usage();
            process::exit(2);
        }
    };

    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) => {
            eprintln!("Unable to open {path}: {error}");
            process::exit(1);
        }
    };
    let bytes = match read_limited(file, MAX_INPUT_FILE_SIZE) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("Unable to read {path}: {error}");
            process::exit(1);
        }
    };

    match plan_executable(&bytes, SecurityGates::default()) {
        Ok(plan) => print_plan(&plan, path, json),
        Err(error) => {
            eprintln!("Planning failed: {error}");
            eprintln!("Execution: NOT ATTEMPTED");
            process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_args, parse_host_check_args, read_limited};
    use std::io::{self, Cursor};

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| (*arg).to_owned()).collect()
    }

    #[test]
    fn parses_plain_plan_arguments() {
        assert_eq!(
            parse_args(&strings(&["plan", "sample.exe"])),
            Some((false, "sample.exe"))
        );
    }

    #[test]
    fn parses_json_plan_arguments() {
        assert_eq!(
            parse_args(&strings(&["plan", "--json", "sample.exe"])),
            Some((true, "sample.exe"))
        );
    }

    #[test]
    fn rejects_malformed_arguments() {
        for args in [
            strings(&[]),
            strings(&["plan"]),
            strings(&["plan", "sample.exe", "extra.exe"]),
            strings(&["plan", "--json", "--json", "sample.exe"]),
            strings(&["other", "sample.exe"]),
            strings(&["plan", "--json"]),
        ] {
            assert_eq!(parse_args(&args), None);
        }
    }

    #[test]
    fn parses_host_check_arguments() {
        assert_eq!(
            parse_host_check_args(&strings(&["host-check"])),
            Some(false)
        );
        assert_eq!(
            parse_host_check_args(&strings(&["host-check", "--json"])),
            Some(true)
        );
        assert_eq!(
            parse_host_check_args(&strings(&["host-check", "extra"])),
            None
        );
        assert_eq!(
            parse_host_check_args(&strings(&["host-check", "--json", "extra"])),
            None
        );
    }

    #[test]
    fn reads_at_limit_and_rejects_over_limit() {
        let accepted = vec![0x5a; 16];
        assert_eq!(
            read_limited(Cursor::new(accepted.clone()), 16).unwrap(),
            accepted
        );

        let rejected = vec![0x5a; 17];
        let error = read_limited(Cursor::new(rejected), 16).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}
