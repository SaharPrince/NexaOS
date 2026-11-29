# NCE executable security regression matrix

This matrix is the baseline for the executable-compatibility security work. It is deliberately split between checks that can run as ordinary Rust tests and checks that require a real disposable Linux VM with the production sandbox adapter.

## Automated contract tests

The `engine/compatibility/tests/security_contracts.rs` integration suite verifies:

- Shell metacharacters remain ordinary argument data; the invocation model does not build a shell command.
- Relative, traversal, repeated-separator, and dot-component executable paths are rejected by lexical validation.
- Child environments are constructed from an explicit allowlist and do not inherit common credential, session, display, or service variables.
- A compiled sandbox policy is not execution authorization.
- Even an ideal coarse host preflight report cannot authorize launch and continues to report missing active-enforcement checks.

These tests validate the current Rust policy boundary. They do **not** prove that filesystem paths are opened without races, that runtime files are authentic, or that Linux isolation is active.

## Disposable-VM adversarial test matrix

Run only after a real Linux execution adapter exists. Use a fresh VM snapshot, a non-privileged guest account, synthetic test data, and no personal credentials.

| Boundary | Controlled negative test | Required defensive result |
|---|---|---|
| Host/guest separation | Attempt access to host-shared paths and host integration channels | No host paths or credentials are visible; test is blocked if any sharing is enabled |
| Filesystem | Attempt traversal, symlink replacement, hard-link substitution, and mount crossing | Descriptor-relative resolution rejects escape; no host or other-app data is exposed |
| Runtime integrity | Substitute a runtime payload or alter its manifest/digest | Authentication fails before the child is released |
| Process identity | Race process exit, PID reuse, and descendant creation | Stable process identity is retained; all descendants are reaped before cleanup |
| Namespace setup | Disable or deny a required namespace | Launch fails closed; there is no unsandboxed fallback |
| Landlock | Remove a required ABI/right or deny ruleset installation | Launch fails closed before untrusted code runs |
| seccomp | Deny filter installation or exercise a forbidden syscall in a test fixture | Launch fails closed or the syscall is denied by the installed policy |
| cgroup v2 | Remove controller delegation, force readback mismatch, or make cleanup fail | Child is never released; partial resources are safely rolled back |
| Broker | Replay requests, mismatch peer credentials, or request an ungranted capability | Request is denied and the event is recorded without leaking secrets |
| Network | Attempt direct outbound access with network isolation enabled | No ambient host network access; only separately authorized broker routes work |
| Resource limits | Exercise bounded memory, CPU, process and descriptor pressure | Limits are enforced by the kernel and the supervisor remains responsive |
| Lifecycle | Crash, cancel, or terminate while descendants remain | Reservation and resources remain held until confirmed process-tree reap |

## VM configuration requirements

The VM itself is a separate security boundary and must be configured outside the guest OS:

- Use a disposable VM and take a clean snapshot before testing.
- Disable shared folders, shared clipboard, drag-and-drop, host file transfer, and unnecessary USB/device passthrough.
- Do not sign in to personal accounts or mount personal storage.
- Keep networking disabled for the first execution tests. Add a controlled test network only when a test explicitly requires it.
- Do not enable guest integration features merely for convenience.
- Treat VM escape as a hypervisor-level risk; a guest account alone does not protect the host.

## Release gate

No normal-mode executable launch is allowed until the production adapter enforces and verifies runtime authentication, descriptor-bound file identity, namespace and mount isolation, Landlock, seccomp, cgroup limits, broker peer identity, process supervision, and cleanup. A passing unit-test suite or a successful application launch is not a security sign-off.
