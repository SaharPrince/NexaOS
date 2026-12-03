# NCE-007C1 — Fail-closed supervisor boundary

## Delivered

- Add the `nexa-sandbox-supervisor` crate to the Rust workspace.
- Validate stable application IDs and absolute `.exe` candidate paths.
- Centralize the mandatory isolation-control list and prevent fabricated enforcement receipts.
- Add a Bubblewrap profile planner using a fixed argument vector (never a shell string) with mandatory user/PID/IPC/network/UTS isolation, a read-only runtime tree, a per-app writable state directory, private temporary storage, and a cleared minimal environment.
- Pin the selected executable, host Bubblewrap binary, Wine binary, Landlock helper, and per-app state directory using Linux `openat2` descriptor-relative lookup. The planner rejects symlinks, magic links, mount crossings, and path escapes, and binds the exact file/directory descriptors into Bubblewrap.
- Apply Landlock ABI V5 from the dedicated single-threaded helper immediately before Wine exec. The helper refuses partial enforcement and requires `no_new_privs`.
- Apply a maintained `libseccomp` denylist in that helper; the self-test verifies a selected blocked syscall returns `EPERM`.
- Construct a deterministic systemd user-scope command, preserve six pinned descriptors through the first exec, and identify Bubblewrap and the sandbox helper by their pinned executable inodes rather than trusting the systemd-run wrapper PID.
- Set `PR_SET_NO_NEW_PRIVS` before execing `systemd-run`; do not rely on the service-only `NoNewPrivileges=` property for an externally created scope process.
- Query systemd and inspect effective cgroup-v2 memory, CPU, PID, I/O, process-membership, and `NoNewPrivs` state. The private helper verifier additionally checks the pinned helper inode, parentage, PIDFD liveness, namespaces, mount allowlist, single-thread state, and seccomp status.
- Include Bubblewrap and the libseccomp runtime in the live image, and stage the dedicated Rust Landlock/seccomp helper into the runtime tree.

## Execution boundary

The Linux backend remains a plan-only API and does not spawn production application launches. `SystemdScopePlan::prepare_command` constructs the fixed argument vector and close-on-exec allowlist for six pinned descriptors: Bubblewrap, app executable, app-state directory, Landlock helper, Wine runtime binary, and runtime root. The feature-gated QEMU-only driver is separate from that backend: it now starts a harmless systemd/Bubblewrap/helper chain, uses piped stdin/stdout for READY/GO (stderr closed), and exercises live PIDFD identity, parentage, namespaces, mount allowlist, descriptor hygiene, and cgroup checks. The smoke fixture never executes the mounted `/usr/bin/true` file or Wine. This validates the test lifecycle, not a production app-launch lifecycle or public enforcement receipt.

## Remaining enforcement gates

1. The feature-gated QEMU smoke test now passes the real systemd user-scope + Bubblewrap + packaged helper chain with a harmless fixture, including READY/GO, PIDFD identity, parentage, namespace and mount verification, descriptor hygiene, and effective cgroup checks. Keep this as a test-only path; do not connect it to the production backend.
2. Add production process lifecycle supervision for Wine descendants, including bounded shutdown, scope-wide termination, and reliable exit-status collection. The QEMU fixture's scope-empty wait is not yet a production Wine lifecycle.
3. Provision and verify an immutable Wine runtime image, loader/library dependencies, trusted root ownership, per-app state ownership, and secure update semantics.
4. Design mediated GUI/audio/GPU/controller interfaces. Do not expose the host X11 socket, broad desktop-session credentials, or unrestricted host IPC.
5. Review and compatibility-test the syscall denylist against ordinary Wine behavior. Publisher-supported anti-cheat requirements must be met without bypassing or tampering with anti-cheat; incompatible titles remain unsupported.
6. Add disposable-VM failure-injection coverage for scope teardown, stalled/malformed READY/GO, supervisor death, helper death, and cgroup cleanup.
7. Only after these production gates pass may the private Linux enforcement backend produce a complete receipt. Until then, it must keep returning `BackendUnavailable`.

## Explicit limitations

The feature-gated QEMU smoke driver now wires the helper into a live, harmless Bubblewrap/systemd READY/GO lifecycle and validates pinned process identity, PIDFD liveness, parentage, namespaces, mount allowlist, descriptor hygiene, NoNewPrivs/seccomp state, effective cgroup controls, and scope-empty teardown. This is integration-test coverage only: the fixture is inert, no Wine process or Windows executable is started, and the production Linux backend does not spawn this chain. The backend remains `BackendUnavailable`; no reviewed Wine runtime, mediated desktop IPC, or production descendant-lifecycle policy is available. No unsandboxed fallback is allowed.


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


### Resolved blocker: descriptor-relative executable pinning

An earlier planner used canonicalize-then-open, which left a race between pathname validation and opening. That implementation is no longer current. The Linux planner now uses the maintained `rustix` `openat2` API with strict `RESOLVE_BENEATH`, `RESOLVE_NO_SYMLINKS`, `RESOLVE_NO_MAGICLINKS`, and `RESOLVE_NO_XDEV` resolution for files that must not follow symlinks. Runtime-internal symlinks use a separate root-pinned `RESOLVE_IN_ROOT` path. The opened files and directories remain pinned by descriptors and are passed to Bubblewrap by FD; there is no pathname fallback if the required kernel API is unavailable. Regression tests cover symlink escapes and inode stability after a pathname is replaced.


### Filesystem escape regression coverage

The supervisor planner now has explicit regression tests for three static escape attempts:

- An application executable symlink resolving outside the managed applications directory.
- A Wine binary symlink resolving outside the dedicated runtime root.
- A per-application writable-state symlink resolving outside the managed state root.

The Linux regression tests exercise descriptor-relative lookup, reject symlinked descendant components, and prove that an opened executable, Wine runtime file, and app-state directory remain pinned when their original path is replaced. They validate descriptor behavior in tests; trusted installer ownership and safe update semantics for the roots remain separate requirements.


### Bubblewrap runtime capability checks

The live-session smoke test now checks the installed Bubblewrap help output for both `--ro-bind-fd` (descriptor-based executable binding) and `--seccomp` (seccomp filter descriptor support), rather than treating a successful `bwrap --version` as proof that the required options exist. The guest report and host-side validator both require this capability evidence.

This is an option-presence check only. It does not prove that a seccomp policy is loaded, that the filter is correct, or that an actual isolated launch is safe.


### Writable-path hardening

The planner now rejects group- or world-writable runtime, app-store, and state-root directories, and rejects group- or world-writable Bubblewrap, Wine, and selected executable files. Per-app writable state remains restricted to owner-only permissions. Regression tests cover writable app-store and runtime roots.

This is a permission-mode check, not a complete trust/ownership proof. The installer must still establish trusted ownership, immutable or verified runtime contents, and safe update semantics before the planner can be used by a launcher.


### Bounded systemd resource-scope planning

The supervisor now has a typed, bounded resource-policy value and an argument-vector-only `systemd-run --user --scope` plan that wraps the existing Bubblewrap plan. The policy bounds memory (64 MiB–64 GiB), CPU quota (1–1000%), task count (1–4096), and systemd I/O weight (1–10000). Invalid or effectively unbounded values are rejected before a plan is constructed.

The resource-policy value and `SystemdScopePlan` remain planning APIs for production launches. Separately, the feature-gated QEMU smoke driver has exercised a disposable real user scope and read back its effective memory, CPU, task and available I/O controls for the harmless test process. This proves the tested VM's smoke path only; it does not turn a constructed production plan into an enforcement receipt. If the user manager, cgroup v2, or required controllers are unavailable, any future production launch must remain blocked. `IOWeight` is a relative weight, not a hard bandwidth cap.


### Systemd scope accounting and effective cgroup verification

The scope plan requests memory, CPU and task accounting; bounded `MemoryMax`, `CPUQuota`, `TasksMax`, and `IOWeight`; `KillMode=control-group`; `SendSIGKILL=yes`; and `CollectMode=inactive-or-failed`. Because a systemd `.scope` groups a process created by its caller, the systemd `NoNewPrivileges=` execution property is not treated as evidence for that process. Instead, the supervisor sets `PR_SET_NO_NEW_PRIVS` in the pre-exec child immediately before `systemd-run`; the flag is inherited by systemd-run, Bubblewrap, and descendants. The runtime verifier queries the exact deterministic user-scope unit with `systemctl --user show`, validates its active state, memory/CPU/task accounting, kill mode, forced-kill and collection properties, then checks the effective cgroup-v2 files (`memory.max`, `cpu.max`, `pids.max`, and `io.weight`). It also verifies the Bubblewrap PID is listed in `cgroup.procs`, its `/proc/<pid>/cgroup` path matches the systemd unit, and `NoNewPrivs: 1` is present in its status.

A regression test builds fixture cgroup files and confirms that unlimited/weak memory, CPU, task, or I/O controls; wrong process membership; wrong cgroup path; or missing `NoNewPrivs` evidence are rejected. The live-session QEMU smoke test now exercises the actual harmless Bubblewrap/helper READY/GO chain in a user scope and checks process membership, descriptor hygiene, and effective controls. This smoke-only driver is not the production launcher; the Linux backend remains unavailable until immutable runtime provisioning, mediated desktop interfaces, production process-tree supervision, and remaining failure-injection gates are implemented and reviewed. `IOWeight` is a relative I/O priority, not a hard throughput limit.


The transient scope now receives a deterministic per-app unit name (`nexa-app-<validated-app-id>.scope`). The read-back verifier requires the returned cgroup path to end in that exact unit name, preventing a successful response for an unrelated scope from satisfying this check. The caller must still verify the actual process membership and effective cgroup-v2 files; matching a unit name alone is not proof that the intended process is contained.


### Descriptor-relative lookup and pinned execution inputs

The Linux planner uses the maintained `rustix` `openat2` API with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV` for the application executable, per-app state directory, and host Bubblewrap executable. Runtime-internal executables are opened relative to the pinned runtime-root descriptor with `RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`. It retains six descriptors: application executable, state directory, Landlock helper, Wine, runtime root, and host Bubblewrap. The systemd scope command executes Bubblewrap through `/proc/self/fd/<pinned-bwrap-fd>`, avoiding a second host pathname lookup after planning.

The verifier first identifies the direct Bubblewrap child created by systemd-run by matching its executable device/inode to the pinned Bubblewrap descriptor. It then scans the scope cgroup for the exact pinned Landlock-helper inode, requires the helper to descend from Bubblewrap, and retains PIDFDs for both processes to guard against PID reuse during the later handshake. The helper checks require distinct user, mount, PID, IPC, network, and UTS namespaces; `NoNewPrivs: 1`; seccomp filter mode with at least one filter; a single thread; and a strict mount allowlist. The allowlist includes the profile mounts, Bubblewrap's standard `/dev` device binds and `/dev/pts`, plus only the optional read-only procfs protections Bubblewrap creates. Before command preparation, the supervisor validates the private user runtime directory and bus socket. It clears the inherited environment and passes only `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`, a fixed `PATH`, and `LANG`; stdin/stdout are reserved for the READY/GO pipes and stderr is closed. The feature-gated QEMU driver now wires these checks into the live harmless READY/GO lifecycle. Before emitting READY, the helper closes every descriptor numbered 3 or higher with close_range; there is no /proc or older-kernel fallback. The supervisor independently enumerates /proc/<pid>/fd while the single-threaded helper is blocked at READY and rejects any descriptor above 2 or any unreadable/ambiguous table. The QEMU fixture deliberately opens an extra /dev/null descriptor before cleanup, proving that the helper removes an unexpected descriptor before GO. These checks do not enable the production backend.

The root directories still require trusted installer ownership and safe update semantics. Descriptor pinning protects the selected inode after successful resolution; it does not by itself prove that a writable or attacker-controlled root directory was trustworthy at the moment it was opened.

The `rustix` dependency is Linux-targeted, so Windows builds do not compile or link Linux syscall APIs. The non-Linux Unix planner path fails closed rather than reverting to pathname-based opening.


### Privilege-bit rejection

The planner rejects setuid and setgid mode bits on the Bubblewrap executable, the Wine runtime binary, and the selected application executable, in addition to rejecting group- or world-writable permissions. Regression tests set these bits on benign text fixtures and verify that planning fails closed; no fixture is executed. These checks are defense-in-depth and do not replace trusted ownership, immutable runtime provisioning, or runtime enforcement.


### Seccomp hardening baseline

The helper uses the maintained Rust `libseccomp` bindings and requires filter installation to succeed. The current compatibility-conscious profile has a default `Allow` action and explicitly denies selected high-risk interfaces, including ptrace/process-memory access, BPF, perf events, userfaultfd, io_uring, mount/namespace changes, kernel-module loading, key-management syscalls, and fanotify initialization. It also applies conditional seccomp rules to `clone` so any `CLONE_NEW*` namespace flag is denied, while normal thread/process creation without namespace flags remains available. `clone3` is returned as `ENOSYS` because its flags are held behind a pointer that seccomp cannot dereference; compatible runtimes can then fall back to the filtered `clone` interface. The helper verifies that the kernel reports seccomp filter mode after installation. CI invokes harmless probes and requires `name_to_handle_at` to fail with `EPERM` and `clone3` to fail with `ENOSYS`.



#### Linux host syscall ABI support

The current helper and seccomp policy support only the native Linux syscall ABI of the running NexaOS host. The filter explicitly sets the bad-architecture action to KillProcess and verifies that the native architecture is present; it does not register compatibility ABIs. No 32-bit Linux compatibility syscall ABI is currently supported or implied by the ability to run a 32-bit Windows PE. PE bitness and the Unix-side Wine host ABI are separate. A future 32-bit Unix-side Wine loader or other compatibility ABI requires adding that architecture before any seccomp rules, applying the complete deny policy to it, and adding architecture-specific CI/QEMU probes before it can be supported. Unsupported syscall ABIs terminate the helper process rather than bypassing the native filter.

This is a denylist, not a default-deny syscall allowlist. It is useful defense-in-depth but must not be described as a complete syscall sandbox. Some titles or publisher-supported anti-cheat components may rely on interfaces this profile blocks; those titles remain unsupported until a reviewed, explicit per-app policy is designed and compatibility-tested. NexaOS will not bypass or tamper with anti-cheat protections.


### Landlock enforcement contract (implementation gate remains closed)

Landlock must be applied by a dedicated, single-threaded launcher helper inside the Bubblewrap mount namespace, immediately before it replaces itself with Wine. The multithreaded desktop/supervisor process must not call `restrict_self()`: Landlock restrictions apply to the calling thread unless the kernel ABI and explicit all-thread mode support broader application. A single-threaded helper avoids depending on that newer behavior; it must verify that `/proc/self/task` contains exactly one thread before applying policy and must not create threads afterwards.

The helper policy is deliberately strict:

- Use the maintained `landlock` Rust crate and `CompatLevel::HardRequirement`; do not implement Landlock syscalls directly or silently downgrade.
- Require Landlock ABI V5. This covers the filesystem access rights introduced through device-ioctl mediation; systems that cannot enforce the selected ABI fail closed.
- Handle every filesystem access right available through ABI V5. The root rule permits read and execute access; app state and private `/tmp` receive only the required file-write, create, remove, rename/reference, and truncate rights. Device-node creation and device-ioctl rights are not granted.
- Require the returned status to report `RulesetStatus::FullyEnforced` and `no_new_privs == true`. Any unsupported ABI, missing path, rule error, partial enforcement, or unexpected thread state aborts before Wine starts.
- The dedicated `nexa-landlock-exec` binary checks that it is single-threaded, applies the ruleset, then uses a shell-free `exec` of only `/usr/bin/wine /tmp/nexa-app/program.exe`. It rejects any other command or path.
- The Bubblewrap planner opens and pins the helper beneath the dedicated runtime root and binds that exact descriptor read-only at `/usr/lib/nexaos/nexa-landlock-exec`; the profile invokes the helper instead of invoking Wine directly.
- The helper's `--self-test` is run in the disposable Ubuntu CI job. It verifies that app-state and `/tmp` writes succeed and that writing beneath `/var/tmp` is denied. It never launches Wine or executes a Windows application sample.

Landlock rules are attached to filesystem hierarchies and are inherited by child processes; access is granted when a matching rule on the path allows it, while other policy layers and ordinary filesystem permissions remain in force. The helper must therefore apply the policy after Bubblewrap has constructed the final mount tree, not against host paths before namespace setup.

**Current status:** the dedicated helper applies Landlock ABI V5 and seccomp before its fixed Wine `exec`. CI tests verify approved writes in app state and private `/tmp`, denial of an outside write, and a selected blocked syscall returning `EPERM`. The Bubblewrap plan pins the helper and Wine descriptors. The live image packages the helper and libseccomp runtime. The feature-gated QEMU test has also exercised the complete harmless Bubblewrap/helper READY/GO chain and its live namespace, mount, descriptor, PIDFD, seccomp, and cgroup checks. The production Linux backend still returns `BackendUnavailable`: it does not launch Wine or Windows applications. Production runtime provisioning, desktop IPC mediation, and descendant lifecycle controls remain gates.


### Live-session Landlock/seccomp helper probe

The interactive Debian live-session QEMU check now runs the packaged
`nexa-landlock-exec --self-test` inside a disposable Bubblewrap user/PID/IPC/
network/UTS namespace. The helper and app-state directory are passed by pinned
file descriptors; the rest of the runtime root is read-only; Bubblewrap
provides a private `/home` parent tmpfs, private `/dev` (including `/dev/shm`),
and private `/tmp`. The production profile uses the same private `/home`
parent before binding the pinned per-app state at `/home/nexa`. The helper
must prove that app-state and `/tmp` writes succeed, a write under `/dev/shm`
is denied by Landlock, and the selected seccomp probes return their expected
errors. The guest report and host-side report validator both require this
check.

This is a harmless policy self-test, not a launch test: it never starts Wine
or executes a PE. It validates that the packaged helper and policy work inside
a real disposable mount namespace. It does not validate the future production
READY/GO lifecycle or enable the Linux backend.

## Trusted runtime and helper release gate

Production planning requires a root-owned runtime directory and a curated
runtime tree of root-owned regular files, directories, and internal
symlinks, all on one filesystem, with no special files, group/world write
permissions, or setuid/setgid bits. openat2 resolves absolute and relative
symlink targets relative to the runtime-root descriptor, rejects magic links
and mount crossings, and cannot resolve outside the root. Validation is
bounded to 250,000 entries and 64 directory levels. The host Bubblewrap binary and all its ancestor directories
are checked for trusted ownership and non-writable permissions. The managed
application store and selected executable are also required to be owned by
the trusted installer; per-application writable state remains private to the
logged-in user.

The complete read-only runtime root is passed to Bubblewrap using a pinned
directory FD, not a mutable path argument. The descriptor allowlist now holds
six descriptors: application executable, app state, Landlock helper, Wine,
runtime root, and Bubblewrap itself.

Wine is fixed to /usr/bin/wine to match the helper's only permitted exec path.
The sandbox /tmp is capped at 256 MiB and uses mode 1777 with the sticky bit.

After applying Landlock and seccomp, the helper emits
NEXAOS_LAUNCH_READY_V1 and waits for exactly one NEXAOS_LAUNCH_GO_V1 token
followed by EOF on its one-shot control pipe. Missing, malformed, partial, or
extra data fails closed. The private supervisor code now has a bounded READY-token
reader, a verifier that locates and checks the pinned helper in its systemd
scope, PIDFD handles retained for the helper and Bubblewrap processes, and a
release primitive that writes GO only after a caller-supplied verification
callback succeeds. The feature-gated QEMU smoke driver now spawns the harmless systemd/Bubblewrap scope, connects READY/GO, checks helper and Bubblewrap identity, ancestry, namespaces, mount layout, descriptor hygiene, NoNewPrivs/seccomp state, and effective cgroup controls, then waits for the scope to empty. The test fixture injects an extra descriptor and requires it to be closed before READY. This is not a production application launch. The backend remains unavailable; no Wine or Windows application launching is enabled.

IOWeight remains a systemd scheduling preference, not a bandwidth cap.
Systemd property readback must match the requested value. The effective
io.weight file is required only when the parent cgroup delegates the io
controller; when it does not, no kernel cgroup file exists and IOWeight is not
represented as an effective hard resource limit.



### Full supervisor READY/GO lifecycle smoke test

The QEMU session smoke image conditionally includes a feature-gated
`nexa-supervisor-smoke` driver. It creates a private temporary app-state
directory, pins the installed Bubblewrap binary, the packaged helper, the
runtime root and a harmless `/usr/bin/true` file fixture, then starts the
real `systemd-run --user --scope` + Bubblewrap chain. The helper applies
Landlock and seccomp before emitting the fixed READY token and blocks until
the supervisor has checked its PIDFD-pinned executable identity, parentage,
namespaces, mount allowlist, NoNewPrivs/seccomp state, and effective cgroup
controls. The supervisor rechecks the helper and Bubblewrap executable
inodes and live scope immediately before sending the one-shot GO token.

After GO, the helper runs only its filesystem/syscall policy self-test and
exits. The `/usr/bin/true` fixture is mounted as inert test data and is never
executed. No Wine process, Windows executable, or public launch permit is
created. Any failure closes the release pipe and requests whole-scope
termination; normal completion also waits for the cgroup to become empty.
The runner is built and staged only when `NEXAOS_SESSION_SMOKE=1`.

The QEMU test also proves descriptor cleanup and independent descriptor-table
verification at the READY boundary. This is a live test of the actual Rust
supervisor READY/GO orchestration, not authorization for application launches. The Linux backend remains
`BackendUnavailable`; the production profile still requires and verifies its
pinned Wine mount, while this smoke-only profile deliberately omits Wine.


The pinned application executable is mounted read-only at
`/tmp/nexa-app/program.exe`, beneath the private 256 MiB `/tmp` tmpfs.
Its parent directory is therefore created on a writable private mount, not
inside the read-only runtime root. The executable itself remains a read-only
bind mount from its already-open descriptor; other temporary writes continue
to follow the existing Landlock and tmpfs policy.
