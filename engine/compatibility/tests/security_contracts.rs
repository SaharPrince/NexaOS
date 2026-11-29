use nexa_compatibility::{
    build_launch_environment, compile_sandbox_plan, BrokerPolicy, FilesystemAccess,
    HostEnvironmentMode, LaunchEnvironmentInput, LinuxHostPreflight, NetworkMode,
    ResourceLimits, RuntimeInvocationPlan, SandboxProfile, SANDBOX_POLICY_VERSION,
};

fn sandbox_profile() -> SandboxProfile {
    SandboxProfile {
        version: SANDBOX_POLICY_VERSION,
        network: NetworkMode::None,
        environment: HostEnvironmentMode::EmptyAllowlist,
        filesystem: vec![
            FilesystemAccess::PrivateAppData,
            FilesystemAccess::ReadOnlyRuntime,
        ],
        limits: ResourceLimits {
            memory_bytes: 512 * 1024 * 1024,
            cpu_quota_micros: 50_000,
            cpu_period_micros: 100_000,
            process_count: 32,
            open_file_descriptors: 256,
        },
        app_data_directory: "/var/lib/nexa/apps/security-test".into(),
        runtime_directory: "/usr/lib/nexa/runtime/wine".into(),
    }
}

#[test]
fn invocation_keeps_shell_metacharacters_as_data() {
    let hostile_looking_value = "value;$(touch /tmp/should-not-exist)";
    let plan = RuntimeInvocationPlan::new(
        "/usr/lib/nexa/runtime/wine",
        "/var/lib/nexa/apps/security-test",
        "/var/lib/nexa/apps/security-test/input.exe",
        &[hostile_looking_value.into()],
    )
    .expect("bounded argument data should be accepted");

    assert_eq!(plan.arguments().len(), 2);
    assert_eq!(plan.arguments()[0], hostile_looking_value);
    assert_eq!(
        plan.arguments()[1],
        "/var/lib/nexa/apps/security-test/input.exe"
    );
}

#[test]
fn invocation_rejects_relative_and_traversal_paths() {
    for executable in [
        "input.exe",
        "/var/lib/nexa/apps/../outside/input.exe",
        "/var/lib//nexa/apps/input.exe",
        "/var/lib/nexa/apps/./input.exe",
    ] {
        assert!(
            RuntimeInvocationPlan::new(
                "/usr/lib/nexa/runtime/wine",
                "/var/lib/nexa/apps/security-test",
                executable,
                &[],
            )
            .is_err(),
            "accepted unsafe lexical path: {executable}"
        );
    }
}

#[test]
fn child_environment_contains_only_explicit_non_secret_values() {
    let environment = build_launch_environment(&LaunchEnvironmentInput {
        private_home: "/var/lib/nexa/apps/security-test/home".into(),
        private_temp: "/var/lib/nexa/apps/security-test/tmp".into(),
        locale: Some("en_US.UTF-8".into()),
        timezone: Some("UTC".into()),
    })
    .expect("private environment should validate");

    let allowed = ["HOME", "TMPDIR", "TMP", "TEMP", "LANG", "TZ"];
    assert!(environment.keys().all(|key| allowed.contains(&key.as_str())));
    for sensitive in [
        "SSH_AUTH_SOCK",
        "DBUS_SESSION_BUS_ADDRESS",
        "XAUTHORITY",
        "WAYLAND_DISPLAY",
        "DISPLAY",
        "AWS_ACCESS_KEY_ID",
        "GITHUB_TOKEN",
        "PASSWORD",
    ] {
        assert!(!environment.contains_key(sensitive));
    }
}

#[test]
fn compiled_sandbox_plan_does_not_grant_execution_authorization() {
    let app = nexa_compatibility::AppId::new("nexa.security-test").unwrap();
    let mut broker = BrokerPolicy::default();
    broker.register_application(app.clone());

    let plan = compile_sandbox_plan(&app, &sandbox_profile(), &broker)
        .expect("least-privilege sandbox plan should validate");

    assert_eq!(plan.app, app);
    assert_eq!(plan.network, NetworkMode::None);
    assert!(plan.grants_execution_authorization() == false);
}

#[test]
fn even_ideal_coarse_host_preflight_is_not_launch_authorization() {
    let report = LinuxHostPreflight {
        kernel_release: Some(nexa_compatibility::KernelRelease {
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

    assert!(report.coarse_prerequisites_present());
    assert!(!report.grants_execution_authorization());
    assert!(report.blockers().iter().any(|blocker| {
        blocker.contains("Landlock ABI")
            || blocker.contains("not sandbox enforcement")
    }));
}
