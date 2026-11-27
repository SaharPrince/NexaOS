# NCE launch assessment host checks

The non-executing launch coordinator now runs the read-only Linux host
preflight and attaches its complete report to `LaunchAssessment`. Its
blockers are included in the assessment so the UI/CLI can explain missing
kernel prerequisites alongside the existing runtime-authentication,
sandbox-enforcement, broker, privacy, and review blockers.

This integration is diagnostic only:

- It does not create namespaces or cgroups.
- It does not install seccomp or Landlock rules.
- It does not authenticate runtime files or launch records.
- It does not create a process or grant execution permission.
- `execution_enabled` remains unconditionally false.

The probe may report unavailable interfaces when the planner runs outside a
supported Linux host. That is intentional: an unknown host is not treated as
supported. A future real adapter must actively attempt each required setup
operation and abort on any failure; this report cannot stand in for those
attempts.
