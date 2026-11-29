//! Read-only Linux host preflight for the future NCE sandbox adapter.
//!
//! This reports coarse prerequisites only. It does not prove that namespaces can
//! be created, cgroups can be delegated, Landlock is usable, or seccomp filters
//! can be installed. A passing report is never launch authorization.

use std::{
    fs::File,
    io::{self, Read},
    path::Path,
};

pub const MINIMUM_KERNEL_MAJOR: u32 = 6;
pub const MINIMUM_KERNEL_MINOR: u32 = 6;
pub const MAX_PROC_VALUE_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct KernelRelease {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelReleaseError {
    InvalidFormat,
    ComponentOverflow,
}

impl KernelRelease {
    /// Parse the numeric X.Y.Z prefix of a Linux release string. Distribution
    /// suffixes such as "-generic" and "+vendor" are intentionally ignored.
    pub fn parse(value: &str) -> Result<Self, KernelReleaseError> {
        if value.contains("-rc") {
            return Err(KernelReleaseError::InvalidFormat);
        }
        let numeric = value.split(['-', '+']).next().unwrap_or_default();
        let mut parts = numeric.split('.');
        let major = parse_component(parts.next())?;
        let minor = parse_component(parts.next())?;
        let patch = parse_component(parts.next())?;
        if parts.next().is_some() {
            return Err(KernelReleaseError::InvalidFormat);
        }
        Ok(Self {
            major,
            minor,
            patch,
        })
    }

    pub const fn meets_minimum(self) -> bool {
        self.major > MINIMUM_KERNEL_MAJOR
            || (self.major == MINIMUM_KERNEL_MAJOR && self.minor >= MINIMUM_KERNEL_MINOR)
    }
}

fn parse_component(value: Option<&str>) -> Result<u32, KernelReleaseError> {
    let value = value.ok_or(KernelReleaseError::InvalidFormat)?;
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(KernelReleaseError::InvalidFormat);
    }
    value
        .parse()
        .map_err(|_| KernelReleaseError::ComponentOverflow)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxHostPreflight {
    pub kernel_release: Option<KernelRelease>,
    pub kernel_release_supported: bool,
    pub cgroup_v2_present: bool,
    pub missing_cgroup_controllers: Vec<&'static str>,
    pub seccomp_filter_interface_present: bool,
    pub user_namespaces_configured: bool,
    pub probe_errors: Vec<&'static str>,
}

impl LinuxHostPreflight {
    /// Coarse prerequisite result only. Never use this as execution permission.
    pub fn coarse_prerequisites_present(&self) -> bool {
        self.kernel_release_supported
            && self.cgroup_v2_present
            && self.missing_cgroup_controllers.is_empty()
            && self.seccomp_filter_interface_present
            && self.user_namespaces_configured
            && self.probe_errors.is_empty()
    }

    pub const fn grants_execution_authorization(&self) -> bool {
        false
    }

    pub fn blockers(&self) -> Vec<String> {
        let mut blockers = Vec::new();
        if !self.kernel_release_supported {
            blockers.push(format!(
                "Linux kernel must be at least {}.{}; detected {:?}",
                MINIMUM_KERNEL_MAJOR, MINIMUM_KERNEL_MINOR, self.kernel_release
            ));
        }
        if !self.cgroup_v2_present {
            blockers.push("cgroup v2 is not visible at /sys/fs/cgroup".into());
        }
        for controller in &self.missing_cgroup_controllers {
            blockers.push(format!(
                "required cgroup v2 controller is unavailable: {controller}"
            ));
        }
        if !self.seccomp_filter_interface_present {
            blockers.push("seccomp filter interface is not visible".into());
        }
        if !self.user_namespaces_configured {
            blockers.push("user namespaces appear disabled or unavailable".into());
        }
        for error in &self.probe_errors {
            blockers.push(format!("host preflight could not verify {error}"));
        }
        blockers.push("Landlock ABI and actual namespace/cgroup setup permissions still require active adapter probes".into());
        blockers.push("Host preflight is not sandbox enforcement or launch authorization".into());
        blockers
    }
}

/// Inspect only read-only kernel interfaces. Missing or malformed data is
/// represented as a blocker; there is no optimistic fallback.
pub fn probe_current_linux_host() -> LinuxHostPreflight {
    let mut probe_errors = Vec::new();

    let release_text = read_bounded("/proc/sys/kernel/osrelease")
        .ok()
        .map(|value| value.trim().to_owned());
    let kernel_release =
        release_text
            .as_deref()
            .and_then(|value| match KernelRelease::parse(value) {
                Ok(release) => Some(release),
                Err(_) => {
                    probe_errors.push("kernel release");
                    None
                }
            });
    if release_text.is_none() {
        probe_errors.push("kernel release");
    }

    let controllers = read_bounded("/sys/fs/cgroup/cgroup.controllers");
    let cgroup_v2_present = controllers.is_ok();
    let mut missing_cgroup_controllers = Vec::new();
    match controllers {
        Ok(value) => {
            missing_cgroup_controllers = missing_required_controllers(&value);
        }
        Err(_) => probe_errors.push("cgroup v2 controller list"),
    }

    let seccomp_filter_interface_present = read_bounded("/proc/sys/kernel/seccomp/actions_avail")
        .map(|value| seccomp_filter_available(&value))
        .unwrap_or(false);
    if !seccomp_filter_interface_present {
        probe_errors.push("seccomp action list");
    }

    let user_namespaces_configured = read_bounded("/proc/sys/user/max_user_namespaces")
        .map(|value| user_namespaces_available(&value))
        .unwrap_or(false);
    if !user_namespaces_configured {
        probe_errors.push("user namespace configuration");
    }

    LinuxHostPreflight {
        kernel_release_supported: kernel_release.is_some_and(KernelRelease::meets_minimum),
        kernel_release,
        cgroup_v2_present,
        missing_cgroup_controllers,
        seccomp_filter_interface_present,
        user_namespaces_configured,
        probe_errors,
    }
}

fn missing_required_controllers(value: &str) -> Vec<&'static str> {
    ["cpu", "memory", "pids"]
        .into_iter()
        .filter(|required| !value.split_ascii_whitespace().any(|item| item == *required))
        .collect()
}

fn seccomp_filter_available(value: &str) -> bool {
    value
        .split_ascii_whitespace()
        .any(|item| item == "kill_process")
}

fn user_namespaces_available(value: &str) -> bool {
    value.trim().parse::<u64>().is_ok_and(|maximum| maximum > 0)
}

fn read_bounded(path: &str) -> io::Result<String> {
    let mut file = File::open(Path::new(path))?;
    let mut bytes = Vec::new();
    file.by_ref()
        .take((MAX_PROC_VALUE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_PROC_VALUE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "kernel value exceeds limit",
        ));
    }
    String::from_utf8(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "kernel value is not UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_supported_kernel_release_prefixes() {
        assert_eq!(
            KernelRelease::parse("6.6.0-21-generic"),
            Ok(KernelRelease {
                major: 6,
                minor: 6,
                patch: 0
            })
        );
        assert_eq!(
            KernelRelease::parse("6.12.4+vendor"),
            Ok(KernelRelease {
                major: 6,
                minor: 12,
                patch: 4
            })
        );
    }

    #[test]
    fn rejects_malformed_and_overflowing_kernel_releases() {
        for value in ["", "6", "6.6", "6.x.0", "6.6.0.1", " 6.6.0", "6.6.0-rc1"] {
            assert_eq!(
                KernelRelease::parse(value),
                Err(KernelReleaseError::InvalidFormat)
            );
        }
        assert_eq!(
            KernelRelease::parse("999999999999.6.0"),
            Err(KernelReleaseError::ComponentOverflow)
        );
    }

    #[test]
    fn minimum_kernel_is_major_minor_not_patch_specific() {
        assert!(!KernelRelease {
            major: 6,
            minor: 5,
            patch: 99
        }
        .meets_minimum());
        assert!(KernelRelease {
            major: 6,
            minor: 6,
            patch: 0
        }
        .meets_minimum());
        assert!(KernelRelease {
            major: 6,
            minor: 6,
            patch: 1
        }
        .meets_minimum());
        assert!(KernelRelease {
            major: 7,
            minor: 0,
            patch: 0
        }
        .meets_minimum());
    }

    #[test]
    fn parses_required_cgroup_controllers_exactly() {
        assert!(missing_required_controllers("cpu memory pids").is_empty());
        assert_eq!(missing_required_controllers("cpu memory"), vec!["pids"]);
        assert_eq!(
            missing_required_controllers("cpu_extra memory pids_extra"),
            vec!["cpu", "pids"]
        );
        assert_eq!(
            missing_required_controllers("   "),
            vec!["cpu", "memory", "pids"]
        );
    }

    #[test]
    fn detects_seccomp_filter_action_without_substring_matches() {
        assert!(seccomp_filter_available("kill_thread kill_process trap"));
        assert!(!seccomp_filter_available("kill_process_extra trap"));
        assert!(!seccomp_filter_available(""));
    }

    #[test]
    fn validates_user_namespace_limit_as_a_positive_integer() {
        assert!(user_namespaces_available("  65536\n"));
        assert!(!user_namespaces_available("0"));
        assert!(!user_namespaces_available("-1"));
        assert!(!user_namespaces_available("unlimited"));
    }

    #[test]
    fn coarse_probe_can_never_grant_execution_authorization() {
        let probe = LinuxHostPreflight {
            kernel_release: Some(KernelRelease {
                major: 7,
                minor: 0,
                patch: 0,
            }),
            kernel_release_supported: true,
            cgroup_v2_present: true,
            missing_cgroup_controllers: Vec::new(),
            seccomp_filter_interface_present: true,
            user_namespaces_configured: true,
            probe_errors: Vec::new(),
        };
        assert!(probe.coarse_prerequisites_present());
        assert!(!probe.grants_execution_authorization());
        assert!(probe
            .blockers()
            .iter()
            .any(|item| item.contains("Landlock ABI")));
    }

    #[test]
    fn missing_host_capabilities_are_blockers() {
        let probe = LinuxHostPreflight {
            kernel_release: None,
            kernel_release_supported: false,
            cgroup_v2_present: false,
            missing_cgroup_controllers: vec!["memory", "pids"],
            seccomp_filter_interface_present: false,
            user_namespaces_configured: false,
            probe_errors: vec!["kernel release"],
        };
        assert!(!probe.coarse_prerequisites_present());
        assert!(!probe.blockers().is_empty());
    }
}
