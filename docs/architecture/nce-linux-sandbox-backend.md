# NCE Linux sandbox backend: implementation design

## Decision

Use Bubblewrap as the initial namespace and mount-construction backend, with independently enforced Landlock restrictions, seccomp policy, cgroup-v2 resource controls, and a NexaOS supervisor. Do not reimplement namespace/mount setup in unsafe Rust or handwritten syscall glue as the first implementation.

This is a design decision for the first implementation slice, not an assertion that NexaOS currently has an enforced sandbox.

## Why this split

- Bubblewrap is an unprivileged sandbox tool that constructs a new mount namespace and can additionally isolate user, IPC, PID, network, and UTS namespaces. Its maintainers document that the exact resources and mounts exposed to the sandbox determine the boundary.
- Landlock is a separate, stackable kernel access-control layer. It can only add restrictions; it cannot grant rights that ordinary permissions deny.
- seccomp filters syscalls and complements object/path-oriented access controls. It is not a substitute for filesystem policy.
- cgroup v2 enforces CPU, memory, and process limits. It is not an identity or filesystem sandbox.
- The supervisor owns process identity, launch authorization, child lifetime, and cleanup. Bubblewrap must not become an independent authority that accepts arbitrary desktop-supplied commands.

## Backend responsibilities

### Supervisor (trusted NexaOS component)

- Accept a structured launch request, never a shell command.
- Resolve the app ID to a supervisor-owned installation record.
- Resolve runtime and app-data roots from trusted directory descriptors.
- Authenticate the runtime manifest and verify payload digests before any runtime is eligible.
- Build a fixed, typed Bubblewrap argument plan from policy; do not concatenate user strings into command fragments.
- Spawn Bubblewrap with a fixed executable path using an argument vector and a minimal environment; never invoke a shell.
- Retain the child handle and wait/reap it; do not report terminal failure until process termination is confirmed.
- Remove per-launch cgroups and temporary resources only after descendants are gone.
- Fail closed on every setup, policy, authentication, timeout, or cleanup error.

### Bubblewrap boundary

- Require unprivileged operation and user-namespace support; do not add a setuid fallback.
- Start with a new mount namespace and an empty/minimal root view.
- Add only explicitly enumerated runtime/system mounts; runtime assets are read-only.
- Mount only the current app's private data as writable.
- Do not expose the host home directory, browser profiles, keyrings, SSH material, host /run, arbitrary D-Bus sockets, or the host network namespace by default.
- Create a private PID namespace and ensure its init/reaper behavior is part of the supervisor's lifecycle design.
- Use a private network namespace by default. Any network exception must be brokered and separately authorized.
- Avoid exposing powerful device nodes or host service sockets. /dev must be constructed from a minimal allowlist rather than blindly inherited.

### Landlock layer

- Probe the running kernel's Landlock ABI and supported rights at runtime.
- Build the ruleset from the exact profile; handle every access right the policy intends to restrict.
- Apply Landlock before untrusted runtime/application code runs, and verify every required operation succeeds.
- Treat unsupported required rights as a launch blocker. Do not silently downgrade to a weaker policy.
- Do not assume the newest ABI is present on every supported NexaOS kernel. The November 2026 kernel documentation describes ABI v12 capability and namespace permissions; these must be reviewed as distinct policy dimensions before use.
- Combine PR_SET_NO_NEW_PRIVS with relevant Landlock controls. Do not assume one replaces the other.

### seccomp layer

- Use architecture-specific, reviewed syscall profiles for the exact Wine/Proton build and graphics stack.
- Install filters only after required setup syscalls are complete, but before untrusted code executes.
- Default-deny high-risk operations not required by the profile; record explicit compatibility exceptions.
- Treat a syscall profile as versioned runtime metadata. A Wine/Proton update must not inherit an old filter without compatibility and security review.
- Test both expected application workflows and deliberate syscall-denial cases.

### cgroup-v2 layer

- Use only controllers already delegated to the NexaOS service.
- Never modify ancestor controller delegation as part of an app launch.
- Create one cgroup per launch or per explicitly isolated app instance.
- Apply and read back memory, CPU, and process-count limits before releasing the child.
- Keep descriptor limits as a pre-exec process limit, not a cgroup control.
- On partial setup, clean up the still-empty cgroup and preserve both the original and cleanup errors.
- Do not claim a resource limit is active merely because a plan object was generated.

## Launch transaction

1. Parse and inspect the PE as data.
2. Resolve exact compatibility evidence and an exact locally installed runtime version.
3. Authenticate the signed runtime manifest and verify every payload digest and immutable install path.
4. Validate the sandbox profile against the documented kernel/hardware baseline.
5. Prepare the cgroup and read back every requested control.
6. Ask the supervisor to spawn Bubblewrap with a fixed executable and typed argument vector; hold the application behind the launch gate.
7. Establish namespace and mount isolation; verify expected namespace identities and mount view.
8. Apply Landlock and seccomp; verify required ABI/features and successful enforcement.
9. Attach the child to the prepared cgroup while it is still held.
10. Bind authenticated broker state to the supervisor-owned launch record.
11. Release the child only after every required gate has passed.
12. Supervise, cancel, terminate, reap descendants, and clean up. Any failure before release aborts launch; any failure after release triggers controlled termination and confirmed reap.

## Security invariants

- No unsandboxed fallback.
- No shell invocation.
- No arbitrary desktop-supplied Bubblewrap options.
- No host-home bind mount.
- No inherited host environment.
- No ambient network access.
- No writable shared runtime.
- No cross-app writable data.
- No process release before cgroup, namespace, mount, Landlock, seccomp, runtime-authentication, and broker-identity gates pass.
- No terminal supervisor failure state before confirmed child termination/reap.
- No claim of sandbox enforcement from policy validation or dry-run plans.

## Required integration tests

Run on every supported NexaOS kernel baseline after implementation:

- User namespaces disabled, denied, or unavailable.
- Bubblewrap missing, replaced, wrong owner/mode, or unsupported version.
- Landlock unavailable and each required ABI feature missing.
- Seccomp unavailable or filter installation denied.
- cgroup v2 absent, controllers not delegated, controller write/readback mismatch, and cleanup failure.
- Symlink replacement, mount crossing, hard-link and descriptor-reuse attacks against app-data/runtime resolution.
- Host home, browser profile, keyring, SSH/API canary, host service socket, and unrelated app-data access attempts.
- Network namespace isolation and broker-only access.
- Descendant spawning, cancellation, crash, forced termination, process-reap races, and repeated launch cleanup.
- Resource ceilings under memory, CPU, and process pressure.
- Runtime payload substitution and manifest/signature failure.

## Current implementation boundary

The repository currently has declarative sandbox validation, a cgroup-v2 backend contract, runtime metadata/selection models, and a supervisor lifecycle state model. These are useful foundations but do not perform the operations above. Bubblewrap, Landlock, seccomp, cgroup enforcement, runtime authentication, authenticated broker transport, and process launch remain unimplemented. The execution gate must stay closed.

## Upstream documentation

- Bubblewrap project and security model: https://github.com/containers/bubblewrap
- Bubblewrap command reference: https://github.com/containers/bubblewrap/blob/main/bwrap.xml
- Landlock user API (November 2026): https://origin.kernel.org/doc/html/latest/userspace-api/landlock.html
- Landlock kernel design: https://www.kernel.org/doc/html/latest/security/landlock.html
- cgroup v2: https://docs.kernel.org/admin-guide/cgroup-v2.html
- seccomp filter documentation: https://docs.kernel.org/userspace-api/seccomp_filter.html
- openat2: https://man7.org/linux/man-pages/man2/openat2.2.html

## Cgroup backend identity and rollback requirements

The cgroup adapter contract is intentionally stricter than a path-based helper. A production backend must read controller delegation from the trusted parent, create groups exclusively (never adopt an existing name), use pre-opened trusted directory descriptors for control writes/readbacks, and guarantee that a failed create leaves no partial group. Cleanup may remove only the empty group created by the current transaction and must refuse populated groups or nested cgroups.

Process attachment must be bound to the supervisor-owned child identity, not merely a numeric PID that could be reused. The backend should retain/validate a pidfd or equivalent stable kernel process handle and perform the held-state check plus attachment as one serialized operation. The current Rust trait and fake tests specify this contract only; no production cgroup filesystem backend or pidfd integration exists.

## Bounded supervisor lifecycle diagnostics

The lifecycle model can now apply transitions through a bounded in-memory event log. Records contain only sequence number, typed event, previous/next phase, and failure-pending state; they intentionally omit paths, command arguments, environment values, and process command lines. Capacity and sequence availability are checked before lifecycle mutation, and invalid transitions are not recorded. The log evicts oldest entries at capacity and is not persistent, tamper-evident, or a substitute for OS audit facilities. Events remain assertions from the trusted adapter, not proof that process operations occurred.


## Broker peer-identity validation boundary

The compatibility crate now models the exact comparison between a kernel-reported peer credential tuple (PID, UID, GID) and the supervisor-owned launch identity. The resulting binding takes its app ID only from the launch record; mismatched PID, UID, or GID fails closed. This prevents a parsed request's app ID from becoming the authorization identity.

This is a pure validation model, not an authenticated transport. The production adapter must obtain credentials directly from the kernel (for example, Unix-domain socket peer credentials), retain a stable process handle such as a pidfd, and ensure the launch record belongs to the held child. A numeric PID can be reused and does not prove ancestry, executable identity, or that the peer is still the same process. Do not enable broker operations based on this model alone; socket authentication, stable process identity, transport lifecycle, and supervisor integration remain required.
