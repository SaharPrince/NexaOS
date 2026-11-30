# NCE-007C1 — Fail-closed supervisor boundary

## Delivered

- Add the `nexa-sandbox-supervisor` crate to the Rust workspace.
- Validate stable application IDs and absolute `.exe` candidate paths.
- Centralize the mandatory isolation-control list and prevent fabricated enforcement receipts.
- Add a Bubblewrap profile planner using a fixed argument vector (never a shell string) with mandatory user/PID/IPC/network/UTS isolation, a read-only runtime tree, a per-app writable state directory, private temporary storage, and a cleared minimal environment.
- Pin the selected executable by opening it and bind its file descriptor read-only with Bubblewrap's `--ro-bind-fd` option. The plan retains the open file so the inode remains pinned.
- Validate that the executable is inside the managed app store, the Wine binary is inside the runtime tree, the Bubblewrap/Wine binaries are executable, and the per-app state directory has no group/other permissions.
- Include Bubblewrap in the live image and require it in desktop CI; the QEMU smoke test checks that the installed binary runs.

## Execution boundary

The profile is still a plan, not a runnable launcher or enforcement receipt. The file descriptor is opened close to validation and retained, but no process is spawned. A future spawner must deliberately pass the descriptor through exec to Bubblewrap (Rust opens it close-on-exec by default), then verify the actual mount and namespace state. It must not simply call `Command::spawn` with the current plan.

## Remaining enforcement gates

1. Implement a reviewed seccomp filter and pass it through Bubblewrap's seccomp-FD interface before Wine starts.
2. Apply Landlock filesystem restrictions before the untrusted Windows program starts.
3. Apply and verify per-app CPU, memory, process-count, and I/O limits through a trusted cgroup manager.
4. Close unintended inherited descriptors and supervise the complete process tree, including Wine helper processes.
5. Verify the actual namespaces, mounts, network isolation, seccomp, Landlock, and cgroup state before producing an enforcement receipt.
6. Add a secure GUI/audio integration path (do not expose the host X11 socket or broad desktop session credentials directly).
7. Test benign purpose-built fixtures in disposable Linux VMs before considering Wine integration.

## Explicit limitations

This is not a completed security boundary. It does not execute Bubblewrap, spawn Wine, launch a Windows executable, install Landlock or seccomp, apply cgroup limits, or supervise process trees. The current Linux launch backend remains unavailable; all launches stay blocked. The desktop remains preview-only. No unsandboxed fallback is allowed.


## Reuse-first component review — 2026-11-30

NexaOS will prefer maintained upstream components over implementing low-level isolation mechanisms itself. The following options were reviewed before selecting the next integration work:

| Concern | Reuse candidate | Decision |
| --- | --- | --- |
| Namespaces and filesystem view | [Bubblewrap](https://github.com/containers/bubblewrap) | Keep as the namespace/mount construction layer. Its own security policy documentation makes clear that the caller remains responsible for the actual policy. |
| Complete desktop sandbox architecture | [Flatpak sandbox model](https://github.com/flatpak/flatpak/wiki/Sandbox) | Use as a reference for combining Bubblewrap, seccomp, transient systemd scopes, PID-namespace reaping, and filtered desktop IPC. Do not assume Flatpak's generic syscall policy is automatically compatible with Wine. |
| Wine + Bubblewrap wrapper | [Sandwine](https://github.com/hartwork/sandwine) | Evaluated, not selected as the security backend. Its documented limitations include no seccomp filtering, no CPU/memory/disk resource limits, no known external security audit, and an explicit warning that it is not intended for known-malicious software. It is GPL-3.0-or-later, so no code is copied into this MIT-licensed workspace. |
| Filesystem restrictions | [Rust Landlock](https://github.com/landlock-lsm/rust-landlock) | Preferred maintained Rust API instead of writing Landlock syscalls and ABI handling from scratch. Kernel support and the exact policy still need runtime verification. |
| Syscall filtering | [libseccomp](https://github.com/seccomp/libseccomp) and its Rust bindings | Prefer the established libseccomp filter compiler/API and Bubblewrap's seccomp-FD support. The Wine syscall profile must be reviewed and compatibility-tested; no permissive fallback. |
| CPU, memory, process and I/O limits | [systemd resource control](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control) | Prefer systemd-managed cgroup controls (including MemoryHigh/MemoryMax, CPUQuota, TasksMax and I/O limits) over a custom cgroup manager. Fail closed when required controllers or a trusted user manager are unavailable. |
| Process-tree lifecycle | Bubblewrap PID namespace plus a systemd transient scope | Prefer existing PID-namespace reaping and systemd cgroup lifecycle management over a new process-tree manager. The combined behavior still requires integration tests. |

### Implementation boundary

- Do not copy or vendor Sandwine code. Its limitations do not meet NexaOS's required security baseline.
- Do not write a custom seccomp BPF compiler, Landlock syscall wrapper, or cgroup controller.
- Custom Rust should be limited to NexaOS-specific policy, safe descriptor handoff, composing the upstream tools, and verifying the resulting runtime state.
- The Flatpak model is a reference architecture, not proof that its default syscall policy works for Wine or Windows games.
- GUI, audio, GPU, controller, and Wayland integration must use narrowly scoped portals or mediated interfaces. Broad host desktop sockets and credentials remain prohibited.
- All integrations remain non-executable until verified in disposable Linux VMs using benign purpose-built fixtures. Missing kernel features, systemd controllers, Bubblewrap options, or policy checks must block launch rather than silently weaken isolation.

### Upstream references

- [Bubblewrap security model](https://github.com/containers/bubblewrap/blob/main/SECURITY.md)
- [Flatpak sandbox architecture](https://github.com/flatpak/flatpak/wiki/Sandbox)
- [Rust Landlock crate documentation](https://docs.rs/landlock/latest/landlock/)
- [libseccomp documentation](https://docs.rs/libseccomp/latest/libseccomp/)
- [systemd resource-control documentation](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control)


### Additional blocker found during review: executable path pinning

The current planner canonicalizes the executable path and then opens it by pathname. Retaining the resulting file descriptor prevents the file contents from being swapped after it is opened, but the canonicalize-then-open sequence is still vulnerable to a concurrent directory/symlink replacement before the open. The metadata comparison does not make that lookup atomic.

Before any launcher is implemented, replace this with capability-based, directory-relative opening under the already-open managed app-store directory. Prefer a maintained API such as [cap-std](https://docs.rs/cap-std/latest/cap_std/fs/struct.Dir.html), which resolves paths relative to a directory capability and prevents traversal/symlink escapes, or [rustix openat2](https://docs.rs/rustix/latest/rustix/fs/fn.openat2.html) with strict resolution flags. Keep the returned file descriptor pinned and pass that descriptor to Bubblewrap. Add regression tests for symlink escapes and concurrent path replacement. If the required kernel/API guarantee is unavailable, reject the launch.


### Filesystem escape regression coverage

The supervisor planner now has explicit regression tests for three static escape attempts:

- An application executable symlink resolving outside the managed applications directory.
- A Wine binary symlink resolving outside the dedicated runtime root.
- A per-application writable-state symlink resolving outside the managed state root.

These tests exercise the existing canonical-path containment checks. They do **not** close the concurrent canonicalize-then-open race; capability-based directory-relative opening remains a separate mandatory gate before launch is enabled.


### Bubblewrap runtime capability checks

The live-session smoke test now checks the installed Bubblewrap help output for both `--ro-bind-fd` (descriptor-based executable binding) and `--seccomp` (seccomp filter descriptor support), rather than treating a successful `bwrap --version` as proof that the required options exist. The guest report and host-side validator both require this capability evidence.

This is an option-presence check only. It does not prove that a seccomp policy is loaded, that the filter is correct, or that an actual isolated launch is safe.


### Writable-path hardening

The planner now rejects group- or world-writable runtime, app-store, and state-root directories, and rejects group- or world-writable Bubblewrap, Wine, and selected executable files. Per-app writable state remains restricted to owner-only permissions. Regression tests cover writable app-store and runtime roots.

This is a permission-mode check, not a complete trust/ownership proof. The installer must still establish trusted ownership, immutable or verified runtime contents, and safe update semantics before the planner can be used by a launcher.


### Bounded systemd resource-scope planning

The supervisor now has a typed, bounded resource-policy value and an argument-vector-only `systemd-run --user --scope` plan that wraps the existing Bubblewrap plan. The policy bounds memory (64 MiB–64 GiB), CPU quota (1–1000%), task count (1–4096), and systemd I/O weight (1–10000). Invalid or effectively unbounded values are rejected before a plan is constructed.

This is **planning only**: it does not invoke systemd, create a transient scope, or verify that the requested cgroup controllers and properties were applied. `IOWeight` is a relative weight, not a hard bandwidth cap. Before any future launcher is enabled, integration must confirm the active cgroup path and read back the effective memory, CPU, task and I/O controls. If the user manager, cgroup v2, or required controllers are unavailable, launch must remain blocked. The resource plan is not an enforcement receipt.


### Systemd scope accounting and resource read-back

The transient-scope plan now requests systemd accounting for memory, CPU and tasks, plus control-group process killing, forced final SIGKILL, inactive/failed unit collection, and `NoNewPrivileges`. A strict property parser checks a future trusted `systemctl show` response for an active/running scope, the requested MemoryMax, CPU quota, TasksMax and IOWeight, control-group kill mode, `NoNewPrivileges=yes`, and a non-root cgroup path. Duplicate, missing, empty, or mismatched properties are rejected.

This is still not a systemd client and does not query the manager. The parser only validates supplied read-back text; a future backend must obtain that text from the correct transient unit, verify that the launched Bubblewrap/Wine process belongs to the returned cgroup, and confirm the effective cgroup-v2 controller files. Until those checks are wired into the private enforcement receipt, the Linux backend remains unavailable and launch stays blocked. `IOWeight` remains a relative I/O priority, not a hard throughput limit.


The transient scope now receives a deterministic per-app unit name (`nexa-app-<validated-app-id>.scope`). The read-back verifier requires the returned cgroup path to end in that exact unit name, preventing a successful response for an unrelated scope from satisfying this check. The caller must still verify the actual process membership and effective cgroup-v2 files; matching a unit name alone is not proof that the intended process is contained.


### Descriptor-relative executable and Wine lookup

The planner now uses the maintained `rustix` `openat2` API on Linux for both the selected application executable and the Wine binary. Lookup is anchored to an opened managed-root directory descriptor and requests `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`; the final file is opened read-only with close-on-exec and no-follow flags, then retained by the plan. There is no fallback to ordinary pathname opening if the kernel lacks `openat2` or rejects the requested resolution policy. The same descriptor-relative approach is now used for the per-app state directory, whose opened directory descriptor is retained and supplied to Bubblewrap with `--bind-fd`. Regression coverage verifies that replacing the state-directory pathname does not change the pinned inode. Other bind sources still require equivalent trusted provisioning and descriptor handling before a launcher can be enabled.

Regression tests cover symlinked descendant components and replacement of the pathname after the file descriptor has been opened: the retained descriptor continues to reference the originally opened inode. This proves descriptor pinning after successful resolution, not the trustworthiness of the root directory itself. The installer must provision root directories with trusted ownership and non-writable parent paths; state-directory lookup/bind still needs equivalent descriptor-relative handling.

The dependency is Linux-targeted, so Windows builds do not compile or link Linux syscall APIs. The non-Linux Unix planner path fails closed rather than reverting to pathname-based opening.


### Privilege-bit rejection

The planner rejects setuid and setgid mode bits on the Bubblewrap executable, the Wine runtime binary, and the selected application executable, in addition to rejecting group- or world-writable permissions. Regression tests set these bits on benign text fixtures and verify that planning fails closed; no fixture is executed. These checks are defense-in-depth and do not replace trusted ownership, immutable runtime provisioning, or runtime enforcement.


### Landlock enforcement contract (implementation gate remains closed)

Landlock must be applied by a dedicated, single-threaded launcher helper inside the Bubblewrap mount namespace, immediately before it replaces itself with Wine. The multithreaded desktop/supervisor process must not call `restrict_self()`: Landlock restrictions apply to the calling thread unless the kernel ABI and explicit all-thread mode support broader application. A single-threaded helper avoids depending on that newer behavior; it must verify that `/proc/self/task` contains exactly one thread before applying policy and must not create threads afterwards.

The helper policy is deliberately strict:

- Use the maintained `landlock` Rust crate and `CompatLevel::HardRequirement`; do not implement Landlock syscalls directly or silently downgrade.
- Require Landlock ABI V5. This covers the filesystem access rights introduced through device-ioctl mediation; systems that cannot enforce the selected ABI fail closed.
- Handle every filesystem access right available through ABI V5. The root rule permits read and execute access; app state and private `/tmp` receive only the required file-write, create, remove, rename/reference, and truncate rights. Device-node creation and device-ioctl rights are not granted.
- Require the returned status to report `RulesetStatus::FullyEnforced` and `no_new_privs == true`. Any unsupported ABI, missing path, rule error, partial enforcement, or unexpected thread state aborts before Wine starts.
- The dedicated `nexa-landlock-exec` binary checks that it is single-threaded, applies the ruleset, then uses a shell-free `exec` of only `/usr/bin/wine /app/program.exe`. It rejects any other command or path.
- The Bubblewrap planner opens and pins the helper beneath the dedicated runtime root and binds that exact descriptor read-only at `/usr/lib/nexaos/nexa-landlock-exec`; the profile invokes the helper instead of invoking Wine directly.
- The helper's `--self-test` is run in the disposable Ubuntu CI job. It verifies that app-state and `/tmp` writes succeed and that writing beneath `/var/tmp` is denied. It never launches Wine or executes a Windows application sample.

Landlock rules are attached to filesystem hierarchies and are inherited by child processes; access is granted when a matching rule on the path allows it, while other policy layers and ordinary filesystem permissions remain in force. The helper must therefore apply the policy after Bubblewrap has constructed the final mount tree, not against host paths before namespace setup.

**Current status:** the Landlock library policy, single-threaded helper, Bubblewrap helper invocation, runtime-helper descriptor binding, live-image staging, and disposable-Linux allow/deny self-test are implemented. This still does not authorize a Windows launch: the Linux backend returns `BackendUnavailable`, the runtime root must be provisioned with the staged helper and reviewed Wine contents, seccomp is not yet enforced, descriptor inheritance across the future systemd-run/Bubblewrap spawner is not implemented, and live cgroup/process-tree verification remains outstanding. The Landlock control must not be added to an enforcement receipt until the helper self-test passes on the target kernels and all remaining controls are wired and verified.
