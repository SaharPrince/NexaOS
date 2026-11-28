# NCE Linux host preflight

## Status and scope

The compatibility crate exposes a read-only host preflight. It is an early
screen for obvious host incompatibilities, **not** a sandbox implementation
and never grants launch authorization. Windows executable execution remains
disabled.

The current minimum kernel baseline is Linux **6.6**. The version check is
coarse and must not be treated as proof that a distribution kernel has every
required feature enabled or backported correctly.

## Read-only checks

The probe reads bounded values from:

- `/proc/sys/kernel/osrelease` for the minimum kernel release;
- `/sys/fs/cgroup/cgroup.controllers` for cgroup v2 visibility and the
  `cpu`, `memory`, and `pids` controllers;
- `/proc/sys/kernel/seccomp/actions_avail` for the seccomp action interface;
- `/proc/sys/user/max_user_namespaces` for user-namespace configuration.

Missing, malformed, oversized, or inaccessible values become blockers. The
probe does not change host configuration, create namespaces, write cgroup
controls, install seccomp filters, or alter process credentials.

## What remains unproven

A passing coarse preflight does not establish:

- permission to create the required user, mount, PID, IPC, UTS, and network
  namespaces;
- cgroup delegation and the ability to enforce each requested limit;
- Landlock syscall availability or the required Landlock ABI;
- the ability to install the architecture-specific seccomp policy;
- descriptor-safe mount construction, process identity binding, or descendant
  cleanup.

Those checks must be performed by the real enforcement adapter in a controlled
setup phase. Any failed or unavailable mandatory operation must abort launch.
There must be no unsandboxed fallback. This preflight is informational input
to that adapter only; it must never be used as a substitute for enforcement or
the independent NCE-007B acceptance suite.

## CLI visibility

The `nexa-plan plan [--json] <file.exe>` command includes the read-only
preflight summary alongside the PE assessment. JSON output exposes the detected
kernel release, coarse cgroup/seccomp/user-namespace observations, missing
controllers, probe errors, and explanatory blockers. It also emits an explicit
`execution_authorized: false` field. Human-readable output labels these as
informational host diagnostics and keeps host blockers separate from PE/runtime
planning blockers.

These fields are diagnostics, not a security decision. In particular, a
positive coarse result does not prove that the current user can create the
required namespaces, enforce cgroup controls, apply Landlock, or install the
final seccomp policy. The actual enforcement adapter must perform those
operations and abort on any mandatory failure.

## Standalone diagnostic command

The compatibility planner also exposes:

```text
nexa-plan host-check
nexa-plan host-check --json
```

This command runs the same read-only preflight without requiring a PE file.
The JSON form is intended for future desktop integration and support bundles.
Both forms explicitly report that execution is not authorized. They do not
create namespaces, write cgroup controls, install filters, or change host
configuration.
