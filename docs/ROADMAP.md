# NexaOS Product and Engineering Roadmap

## Product contract

NexaOS is intended to be a complete, customizable, Windows-familiar operating system built on Linux, integrating maintained upstream compatibility runtimes such as Wine and Proton, with Rust-first NexaOS application, desktop, and lifecycle management.

The project has five co-equal product requirements:

1. **Broad Windows compatibility:** run the widest practical range of modern Windows applications and games, including anti-cheat-protected multiplayer titles where providers and publishers offer an approved path.
2. **Performance and efficiency:** deliver responsive operation, low idle CPU/RAM use, efficient storage and graphics paths, and good behavior on modest hardware.
3. **Customization and usability:** provide a polished desktop with meaningful control over appearance, layout, panels, taskbar, windows, shortcuts, and optional components.
4. **Security and resilience:** contain application failures and compromise, minimize privilege, protect system integrity, and provide trustworthy updates and recovery.
5. **Privacy and account protection:** keep personal files, credentials, browser sessions, gaming sessions, and private activity outside applications' ambient reach.

**Optimization rule: keep the features; improve the engineering.** Do not remove useful capabilities merely to improve a benchmark. Prefer efficient algorithms, bounded caches, lazy initialization, on-demand services, shared components where safe, hardware acceleration, and measured resource management. Any trade-off must be documented and must not silently weaken security, compatibility, privacy, accessibility, or user choice.

Linux provides the kernel, driver ecosystem, process and memory management, filesystems, networking, and isolation primitives. Rust is the primary language for new system-critical components because it combines low-level control with memory-safety guarantees in safe code. Use existing mature components or C/C++ interop where that is safer or more compatible than rewriting them. Neither Linux nor Rust automatically provides Windows API compatibility: that must be implemented and tested.

Anti-cheat is a first-class compatibility workstream, but only through provider/publisher-approved support, certification, signing, and documented configurations. Never bypass, spoof, disable, tamper with, or evade anti-cheat, DRM, protected processes, or security drivers. Do not claim universal compatibility or zero vulnerabilities.

## Current state and sequencing

This roadmap reflects the repository direction as of December 6, 2026.

- **NCE-005 — PE evidence:** the Rust inspection and non-executing image-preparation pipeline has synthetic, compiler-produced, and pinned real-PE fixture coverage. Its remaining evidence decisions are useful for future NCE work but do not block the upstream Wine/Proton compatibility path.
- **NCE-006 — desktop:** the Debian/LXQt preview includes the Welcome hub, read-only NexaOS Task Manager, one Windows Applications manager, and a NexaCompat runtime status view. The desktop still needs broader interactive and physical-device validation.
- **NCE-007 — security and privacy:** the threat model and design requirements are documented. Full per-app isolation and privacy hardening are still future work; current Wine applications run as the logged-in user and a Wine prefix is not a sandbox.
- **Compatibility-first direction:** reuse upstream Wine/Proton, DXVK, VKD3D-Proton, and established Windows runtime components. NexaOS builds the compatibility control plane, integration, diagnostics, and broad API test coverage. Third-party games may be compatibility workloads, but NexaOS does not develop games, distribute game content, or build game-specific features.

Compatibility development proceeds first on the upstream runtime path. The custom NCE PE loader remains data-only until its own execution and security design is approved. Later hardening must not bypass publisher controls, anti-cheat, DRM, or host integrity requirements.

## NexaCompat delivery order (authoritative)

The Windows compatibility platform follows a strict sequence:

1. Build one integrated compatibility layer for legacy and modern Windows
   software: Win32/COM/.NET behavior, system libraries, installers,
   networking, multimedia, graphics translation, runtime dependencies, and
   documented publisher-approved anti-cheat compatibility. Existing games
   are test workloads; game development and game content are out of scope.
2. Run comprehensive real-world compatibility testing and fix discovered
   defects until the supported compatibility matrix meets its acceptance
   criteria.
3. Optimize NexaOS resource use and responsiveness without removing features
   or regressing the validated compatibility matrix.
4. Complete security, privacy, reliability, and loophole hardening; fix bugs
   while preserving both compatibility and the measured performance budgets.
5. Complete internal release-readiness validation, then provide the ISO and
   open-source code to developers/publishers for independent evaluation.

Developer or publisher handoff is the final stage, not an early feedback loop.
The project will not ask external developers to evaluate an incomplete
compatibility layer or an unoptimized/unhardened system. Publisher decisions
remain title- and service-specific. The sequence does not imply that every
Windows program can be guaranteed to work or that a system can be proven
perfectly secure; release claims must be backed by reproducible evidence.

## Milestones

### Gate 0 — Close NCE-005 evidence decisions

**Purpose:** finish the evidence needed to make sound PE inspection and image-preparation decisions without turning this work into an open-ended benchmark project.

Acceptance criteria:
- Every retained third-party PE sample has recorded source, revision/version where available, license review, architecture, and cryptographic hash.
- The sample set covers the specific unresolved layout and metadata cases identified by NCE-005, or documents why a case cannot be sourced.
- Tests distinguish specification requirements, observed real-world layouts, and deliberate current planner behavior.
- Any planner-policy change is justified by evidence and has focused regression tests.
- Benchmark reports identify host, toolchain, fixture, iterations, and limitations; synthetic microbenchmarks are not presented as whole-OS or application performance.
- NCE-005 explicitly records remaining unknowns and is closed only when its own acceptance criteria are met.

### Gate 1 — Validate the desktop foundation (NCE-006)

**Purpose:** turn the current preview into a usable desktop with one integrated Windows Applications experience and automatic internal runtime management.

Acceptance criteria:
- The live image boots to a usable desktop session in automated VM testing, with assertions for session readiness rather than merely a nonblank framebuffer.
- Keyboard, pointer, panel, application menu, file manager, settings, notifications, window management, and logout/shutdown paths have smoke or integration coverage.
- The file browser never launches files. The dedicated Windows Applications manager passes explicitly selected executable and installer paths as individual Wine process arguments; it never constructs shell command strings.
- File-manager enumeration and file operations have explicit path, symlink, permission, and error-handling tests.
- A physical-device test record covers at least one representative low-memory machine and one graphics/device configuration; untested hardware limitations are documented.
- A graphical task manager provides read-only process/performance monitoring. Future application-management actions are restricted to explicitly registered NexaOS-managed application instances, with OS-enforced protection for system, session, and security components; no general-purpose process killer or broad privileged helper is allowed. Any future startup controls are limited to user-owned autostart entries and cannot modify system services or security components.
- Desktop customization has a user-facing settings design for themes, icons, wallpaper, panel/taskbar layout, shortcuts, window behavior, and optional widgets/components.
- The default experience stays efficient, while optional customization remains available without loading every optional component at startup.
- Compatibility claims are tied to exact applications, builds, Wine/Proton versions, and tested workflows; opening a window alone is not a compatibility pass.

### Gate 2 — Complete the NCE-007 security and privacy design

**Purpose:** complete the deeper isolation, privacy, and recovery hardening after broad application and game compatibility has been established. These requirements apply to the future production security model and custom NCE execution path; they do not prevent the current upstream Wine integration from being used as an ordinary unprivileged user.

Acceptance criteria:
- NCE-007A documents protected assets, attacker capabilities, trust boundaries, sensitive data flows, assumptions, and residual risks.
- NCE-007B demonstrates unprivileged per-application process and filesystem isolation with adversarial tests for path traversal, symlink races, descriptor leakage, inherited environment, and cross-app access.
- NCE-007C defines bounded, authenticated IPC with message limits, timeouts, cancellation, replay handling, and broker crash behavior.
- NCE-007D proves by synthetic secret-canary tests that browser cookies, password stores, MFA material, keyrings, SSH/API keys, game sessions, and secrets do not leak into app prefixes, arguments, environment, logs, crash reports, or telemetry.
- Telemetry is off by default; optional diagnostics are opt-in, minimized, redacted, bounded, and revocable.
- The future production sandbox fails closed. No unsandboxed fallback is allowed for the custom NCE execution path. Current Wine-launched programs remain explicitly documented as running with the user's normal permissions until this hardening work is complete.
- Linux mechanisms are selected against a documented supported kernel baseline and tested in the actual target environment; enabling one primitive alone is not accepted as proof of a secure sandbox.
- NCE-007E runtime execution remains a separate design/review gate. No real PE execution is authorized merely by completing the design document.
- NCE-007F defines authenticated updates, rollback protection, interrupted-update recovery, and trust-root handling.
- NCE-007G records official anti-cheat/provider paths and blockers without implementing bypasses.
- NCE-007H defines vulnerability disclosure, triage, patching, supported release policy, and recovery exercises.

### Gate 3 — Establish whole-OS performance budgets (NXP-001)

**Purpose:** create repeatable baselines before adding more always-running services or runtime complexity.

Acceptance criteria:
- Define representative hardware tiers from measured devices, including a modest/low-memory target; do not invent minimum specifications.
- Publish reproducible measurements for cold boot to usable session, login/session readiness, shutdown, idle CPU, idle RAM, memory pressure, storage footprint, background service count, and desktop interaction latency.
- Measure the desktop alone, desktop plus task manager, compatibility runtime idle, and representative active workloads separately.
- Record cold and warm application launch latency once a safe test application path exists.
- Record GPU/compositor frame pacing and input responsiveness on supported graphics configurations.
- Every measurement includes device/CPU/RAM/storage/GPU, kernel, driver, desktop session, power mode, tool versions, test duration, and repetitions.
- Use repeated runs and report median plus spread/percentiles; separate hosted CI results from physical-device results.
- Set resource budgets only after baseline measurements and user-experience requirements are reviewed.
- CI catches material regressions with stable, non-flaky thresholds; noisy hardware metrics are reported as artifacts rather than used as false precision gates.
- Optimizations preserve feature behavior and pass security, compatibility, accessibility, and regression tests.

### Gate 4 — Deliver the customizable desktop experience (NXP-002)

**Purpose:** provide a complete and coherent desktop, not merely a bootable preview.

Acceptance criteria:
- Deliver a graphical task manager with process/resource views, startup entries where safely supported, and permission-aware process actions.
- Deliver central settings for appearance, themes, icons, wallpaper, panels/taskbar, keyboard shortcuts, window behavior, display, and accessibility.
- Support multiple coherent desktop presets without fragmenting the core UI or duplicating background services.
- Settings persist safely and can be reset; invalid configuration must not make the desktop unbootable.
- Optional widgets and components are on-demand and have bounded resource use.
- Keyboard navigation, readable scaling, screen-reader semantics where supported, and reduced-motion options are tested.
- Compare idle and active resource measurements against NXP-001 baselines.
- No feature is removed merely to meet a resource target; improve implementation or document an evidence-based trade-off.

### Gate 5 — Custom NCE execution slice (future NCE-008)

**Purpose:** decide whether NexaOS needs its own PE execution path beyond the upstream Wine integration, and if so, implement only evidence-backed gaps. This is not a prerequisite for ordinary Wine or Proton application execution.

A custom NCE execution path remains blocked until its threat model, execution design, and required security gates are reviewed. Do not duplicate Wine's existing loader or Windows API implementations just to claim that NexaOS has its own loader.

Acceptance criteria:
- A separate implementation plan specifies loader, executable memory, process lifecycle, dependency policy, and rollback/cleanup behavior.
- The first executable test is a tiny project-owned, reproducibly built, non-networked test program—not an unknown third-party binary.
- The test runs under an unprivileged identity with per-app filesystem and process isolation.
- W^X and executable-memory transitions are explicitly reviewed and tested; no writable-and-executable mapping is accepted as a shortcut.
- No ambient access to host credentials, browser profiles, keyrings, unrelated app data, or primary user sessions exists.
- Failure, cancellation, malformed input, missing dependency, and sandbox setup failure leave no unsandboxed process or leaked resources.
- End-to-end tests verify process exit, signals, memory cleanup, file boundaries, and host responsiveness.
- Real-world application compatibility claims remain absent until separate application/version tests pass.

### Gate 6 — Expand real application and API coverage (NCE-009)

**Purpose:** grow practical Windows compatibility by testing upstream Wine-family runtimes against real Windows applications and other third-party workloads. Use shared API, runtime, and graphics tests to identify gaps; fill only proven gaps with NexaOS integration or upstream contributions. Games may be test workloads, not development targets.

Acceptance criteria:
- Maintain a versioned application/API coverage matrix tied to exact test applications, builds, and observed failures.
- Prefer upstream Wine, Proton/UMU, DXVK, VKD3D-Proton, and established Windows runtime components over private reimplementations. Do not add separate NexaOS game launchers, game libraries, or game-store features.
- Classify failures before changing code: application bug, Wine API gap, missing redistributable, installer behavior, graphics driver/translation issue, launcher issue, or publisher/anti-cheat restriction.
- Contribute general compatibility fixes upstream where practical; keep NexaOS patches small, documented, and license-compliant.
- Track installation, activation, core workflow, saving, updating, crash recovery, and uninstall separately.
- Add reproducible real-app tests and appropriately licensed test fixtures; do not use a synthetic API stub as proof of a real application's compatibility.
- Use the custom NCE engine only for capabilities that cannot reasonably be supplied by the maintained upstream runtime.

### Gate 7 — Graphics, devices, and publisher-approved anti-cheat (NCE-010)

**Purpose:** expand the Windows graphics and device compatibility paths used by existing applications and games across real hardware, Wine/Proton graphics backends, and publisher-approved anti-cheat configurations. This gate does not add game-development or game-store features.

Acceptance criteria:
- Document supported graphics APIs, translation layers, driver combinations, and hardware capabilities.
- Test rendering correctness, GPU/CPU utilization, frame-time distributions, input latency, audio, controllers, display modes, suspend/resume, and stability.
- Compare representative workloads against a documented reference environment using repeatable settings; do not claim performance parity without measurements.
- Where a game is used as a compatibility workload, record its exact version, hardware, driver, online mode, anti-cheat provider/version, publisher approval status, test date, and limitations. This is evidence tracking, not a game catalogue or implementation feature.
- Anti-cheat tests use provider/publisher-approved arrangements only. If no approved path exists, mark the title blocked or unsupported and state why.
- Never bypass, spoof, disable, tamper with, or evade anti-cheat, DRM, protected processes, or security drivers.

### Gate 8 — Installable, updateable, recoverable release (NXP-003)

**Purpose:** make the system safe to install, update, troubleshoot, and maintain.

Acceptance criteria:
- Reproducible image/package builds include a software bill of materials and verified package provenance.
- Installer validates target selection and provides a clear recovery path; destructive disk operations require explicit user confirmation.
- Updates are authenticated, atomic or recoverable, rollback-protected, and tested under interruption and low-storage conditions.
- Secure boot and trust-chain behavior are documented for supported hardware; unsupported configurations are stated.
- Hardware support matrix covers boot, graphics, networking, audio, Bluetooth, input, storage, suspend/resume, and multiple displays.
- Accessibility, localization, diagnostics consent, privacy defaults, vulnerability response, and supported update windows are documented.
- Release claims are limited to tested hardware, applications, games, and security properties.

## Cross-cutting engineering rules

- **Rust-first, not Rust-only:** use Rust for new system-critical code where it improves safety and maintainability; use mature existing components and FFI where they provide better compatibility or reliability.
- **No premature hardware claims:** Linux driver availability is a foundation, not proof that every device works.
- **No feature-count optimization:** retain useful functionality and optimize algorithms, allocation, service lifecycle, rendering, and data movement.
- **On-demand by default:** avoid unnecessary resident daemons and load optional components only when needed, without breaking responsiveness or security.
- **No security downgrade for compatibility:** fail closed when a required boundary cannot be established.
- **No unverified marketing claims:** compatibility, security, privacy, resource usage, and performance statements must link to reproducible evidence.
- **Reviewable increments:** each milestone has a focused branch/PR, explicit acceptance criteria, CI evidence, and documented residual issues. Do not merge without project-owner approval.

## Immediate next actions

1. Complete the NexaCompat compatibility core: runtime detection, reliable
   Windows API coverage, graphics/runtime selection, verified dependencies,
   application setup, diagnostics, and integration with maintained upstream
   runtimes. Do not build a game store or game-specific features.
2. Expand coverage for old and current Windows applications and third-party
   software across 32-bit/64-bit runtimes, Win32/COM/.NET APIs, networking,
   multimedia, Direct3D, Vulkan, devices, and approved anti-cheat paths.
3. Run genuine applications and selected third-party game workloads using
   permitted copies/accounts and representative physical hardware. Build the
   failure matrix and fix shared compatibility defects before declaring the
   compatibility stage complete.
4. Once compatibility acceptance criteria are met, measure and optimize
   whole-OS resource usage. Run the compatibility regression suite after each
   material optimization and reject regressions.
5. After optimization is stable, complete security, privacy, loophole,
   reliability, and vulnerability hardening. Fix defects while preserving both
   compatibility behavior and performance budgets; rerun all three regression
   suites.
6. Only after internal release-readiness validation, prepare the ISO/source
   developer package and invite publishers/providers to independently test
   and decide on support.
