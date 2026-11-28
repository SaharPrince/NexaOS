# NCE-007B Linux sandbox enforcement contract

## Status

**Policy-validation foundation only. No Linux sandbox enforcement is implemented.** The policy type validates requested restrictions; it does not create a process, namespace, mount, cgroup, seccomp filter, or Landlock ruleset. Windows executable launch remains disabled. Profiles must explicitly include both private per-app data and a read-only runtime; optional user-granted downloads cannot substitute for either requirement.

## Required launch boundary

The future enforcement adapter must run without ambient privilege and fail closed. A missing kernel feature, denied setup operation, invalid profile, partial setup, or broker failure must abort launch; there is no unsandboxed fallback.

Before the first untrusted instruction executes, the adapter must:

1. Create a dedicated per-app identity and private mount/filesystem view. App data is writable only in that app's data directory; shared runtime assets are immutable and read-only.
2. Use user, mount, PID, IPC, UTS and network namespaces where supported by the documented kernel baseline. Network defaults to none; approved access is mediated by the broker.
3. Apply cgroup v2 memory, CPU and process limits. Validate requested values against both policy and host ceilings; never silently weaken a requested policy.
4. Set no-new-privileges, drop supplementary groups and capabilities, close non-allowlisted file descriptors, and construct a minimal environment from an explicit allowlist.
5. Apply architecture-aware seccomp after setup and Landlock (or a reviewed equivalent) for filesystem defense in depth. No permissive fallback is allowed.
6. Bind the child to a supervisor-authenticated launch record before broker access. An app ID supplied in a message is not identity proof.
7. Execute only a reviewed runtime entry point with a fixed argument structure; never interpolate user-controlled paths into shell commands.

## Filesystem and race resistance

Lexical path checks are insufficient. Resolve app-data and runtime roots from trusted directory descriptors. Use descriptor-relative operations, reject symlinks and mount crossings as policy requires, and use `openat2` resolution constraints (or a reviewed equivalent) to prevent traversal and time-of-check/time-of-use races. Never authorize a path by string-prefix comparison.

## Broker requirements

Use a local Unix-domain socket with restrictive ownership and permissions, authenticate peers with kernel-provided credentials, and bind each connection to a supervisor-created launch record. Use bounded length-delimited frames, deadlines, cancellation, replay protection, structured errors and reauthorization at point of use. The existing JSON parser and pure policy evaluator are neither transport nor enforcement.

## Adversarial acceptance suite

- Cross-app reads/writes, symlink swaps, hard-link attacks, mount escapes and descriptor reuse.
- Inherited environment, secret canaries, credential files, browser profiles, keyrings and SSH/API material.
- Namespace setup failure, cgroup exhaustion, OOM, PID exhaustion, seccomp denial and broker crash.
- Descendant cleanup, orphan prevention, descriptor leakage and resource-limit bypass.
- Network denial by default, exact endpoint grants, DNS rebinding, active-use revocation and broker restart.
- Unsupported kernel/configuration blocks launch deterministically.
- Repeated launch/exit cycles do not leak namespaces, cgroups, mounts, sockets or memory.

## Exit criteria

NCE-007B remains open until the adapter is implemented, independently reviewed, run on every supported kernel baseline, and passes adversarial tests. Policy unit tests alone do not close this gate. NCE-007C authenticated IPC, NCE-007D privacy canaries and NCE-007E execution review remain separate mandatory gates.

## Cgroup-v2 setup transaction

The compatibility crate now defines a backend-neutral setup transaction. It checks that the cpu, memory and pids controllers are already available in the delegated parent, creates an empty per-app group, writes each planned limit, and reads every value back before returning a prepared-group token. A mismatch or write/read error triggers removal of the still-empty group; if cleanup also fails, both errors are retained.

Process attachment is a separate operation. The backend now exposes one serialized attach-if-held operation rather than a check-then-attach pair, eliminating the race created by splitting those calls. The supervisor must retain exclusive control of the child's stop/resume lifecycle throughout that operation; the backend must not resume it. This interface-level improvement does not itself prove PID identity or kernel enforcement. The caller must keep the process behind a supervisor-controlled launch gate until all other isolation, runtime-authentication and authorization checks have passed. RLIMIT_NOFILE remains a separate pre-exec process limit, not a cgroup controller.

This code is an orchestration contract with a fake backend test suite, not a Linux implementation. No cgroup files are opened or written. A production backend remains blocked until it uses trusted pre-opened directory descriptors, race-resistant descriptor-relative operations, verifies cgroup-v2 mount identity and delegation, prevents parent-controller changes, and proves cleanup under process-exit and partial-failure races. A plain path-based std::fs implementation is not an acceptable substitute.
