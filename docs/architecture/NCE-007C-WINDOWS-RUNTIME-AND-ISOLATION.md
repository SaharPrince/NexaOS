# NCE-007C: Windows Runtime and Enforced Isolation Architecture

## Status
Architecture decision proposal only. It does not enable executable launch or prove a sandbox exists. PE inspection, image preparation, and the desktop launch controller remain disconnected from process creation.

## Decision
Use a maintained Windows user-mode compatibility runtime (Wine as the initial baseline; evaluate Proton-derived components only where licensing and upstream support fit). NexaOS should focus its original engineering on OS integration, per-app identity/state, permission brokering, runtime supervision, compatibility reporting, and enforced isolation.

Do not build a second general-purpose PE loader as the primary Windows runtime. The existing PE inspector and image-preparation code remain useful for inspection, diagnostics, metadata, and narrowly scoped future components, but they do not implement Windows process semantics, DLL loading, system APIs, graphics, audio, or input.

## Rationale
- **Compatibility:** Wine already implements a broad, maintained Windows user-mode API and runtime surface. A bespoke loader would duplicate years of work while still missing most application behavior.
- **Security:** Wine does not make applications safe. Every application remains untrusted and must run inside an independently enforced host boundary.
- **Performance:** a native compatibility runtime avoids the overhead of a full Windows guest for ordinary applications; sandbox setup overhead must be measured, not used as an excuse to disable controls.
- **Reliability:** pin a maintained runtime and test upgrades rather than owning a large custom loader.
- **Anti-cheat:** kernel-driver and publisher-controlled requirements remain external dependencies. Use only official supported paths; never bypass or spoof anti-cheat.

## Intended launch path
1. The desktop sends a stable application ID to an unprivileged broker; it does not supply a shell command.
2. The broker resolves the registered manifest and executable through trusted directory handles. It rejects symlink escapes, path replacement, ambiguous identities, and untrusted runtime overrides.
3. A supervisor creates fresh per-app state and a minimal environment. No host browser profile, keyring, SSH material, launcher tokens, clipboard, or ambient home-directory access is inherited.
4. The supervisor creates and verifies the sandbox before starting Wine. No untrusted process runs before all mandatory controls are active.
5. Wine is started with structured argv and a minimal environment. Never concatenate user-controlled paths or text into shell syntax.
6. Permissions expose only specific files/devices/capabilities with clear access mode and revocation behavior.
7. Diagnostics are bounded and privacy-preserving; never log secrets, file contents, cookies, or environment values.

Prefer an entirely unprivileged supervisor using user namespaces and unprivileged Landlock where supported. Any privileged helper requires a separate protocol, narrow operations, independent review, and a dedicated threat model.

## Mandatory enforcement layers
A production launch is blocked unless every required control succeeds:
- **User namespace:** map the app to an unprivileged identity with no host capabilities.
- **Mount namespace:** expose only a minimal runtime view, private prefix, bounded scratch, and explicit grants. Never bind-mount the host home directory.
- **PID/IPC/UTS namespaces:** isolate process visibility and IPC where compatible.
- **Landlock:** default-deny filesystem rules applied after descriptor-based path resolution and before untrusted execution. Document minimum ABI and rights.
- **Seccomp:** reviewed, architecture-aware syscall policy derived from measured Wine behavior and tested for compatibility.
- **Resources:** bound memory, CPU, process count, descriptors, and writable scratch; use safely delegated cgroup v2 where available.
- **Descriptor/environment hygiene:** close unintended descriptors, use close-on-exec, and construct a minimal environment.
- **Network:** disabled by default; explicit network grant is separate from filesystem permissions.
- **GUI/devices:** expose only required render/input/audio interfaces. Prefer Wayland with a scoped proxy over direct full X11 access. Treat GPU device access as a significant residual attack surface.
- **Lifecycle:** supervise the complete process tree, enforce limits, terminate contained processes on revocation, and clean temporary state without following attacker-controlled symlinks.

Bubblewrap may be evaluated for namespace/mount setup, but it is not by itself proof of complete isolation. It must be combined with and verified alongside the other controls. No unsandboxed fallback is permitted.

## Baseline requirements
Before implementation, CI and release metadata must identify supported kernel versions/configuration, user-namespace policy, minimum Landlock ABI, seccomp architecture, cgroup v2 delegation, GUI/audio requirements, exact Wine build, architectures, and dependency provenance. Missing mandatory features produce a clear unsupported-environment error and refuse launch.

## Implementation gates
### NCE-007C1 — Runtime inventory and reproducible build
Pin a supported Wine runtime and dependencies with verifiable provenance. Build benign console/GUI compatibility fixtures. Record architecture, runtime version, API requirements, and limitations. Do not run unknown samples.

### NCE-007C2 — Sandbox supervisor prototype
Implement a non-privileged supervisor for namespaces, mount view, descriptor hygiene, minimal environment, Landlock, seccomp, and resource limits. Use descriptor-based path resolution; lexical checks are insufficient. Setup is transactional: any failure prevents process creation. Emit a machine-readable report of controls actually installed.

### NCE-007C3 — Adversarial integration tests
In disposable Linux VMs only (snapshots; no shared folders, clipboard, USB, host credentials; test network disabled), use purpose-built benign fixtures to verify host-path and symlink-race confinement, app-to-app isolation, descriptor/environment canaries, process/privilege boundaries, network default-deny, resource limits, teardown, revocation, and failure atomicity.

### NCE-007C4 — Controlled Windows execution
Only after independent review and every mandatory isolation gate passes, run benign purpose-built PE32/PE32+ console and GUI fixtures inside disposable VMs. Then expand to curated apps and record launch, filesystem, network, process, resource, and crash behavior. Never use personal credentials or production accounts.

### NCE-007C5 — Compatibility expansion
Expand by tested application/version and feature matrix. Pursue official publisher/anti-cheat support. Never bypass protected processes, kernel-driver requirements, DRM, or anti-cheat.

## Release blockers
Do not enable user-facing .exe execution while policy is descriptive only; kernel controls are unavailable/unverified; paths are authorized only by string comparison; host credentials/descriptors are inherited; app-to-app or host-file isolation is unproven; network/resource controls are missing; GUI/GPU access is too broad; setup failure can fall back to unsandboxed execution; or testing is not isolated and disposable.

## Current state
- PE inspection and image preparation are data-only.
- Desktop .exe activation creates a preview record only.
- NCE-007B adds a policy data model, not kernel enforcement.
- NexaOS does not start Wine and does not authorize Windows executable launch.

This is the fastest maintainable path to real .exe compatibility without pretending PE parsing or a policy object is a secure runtime.
