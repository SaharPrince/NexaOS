# NCE compatibility, performance, and desktop integration research

**Research date:** 2026-11-28  
**Status:** research-backed engineering decisions; no new runtime execution, driver installation, or sandbox enforcement is enabled.

## Executive decisions

1. **Use upstream Wine as the general Windows API compatibility foundation and Proton as a Steam-oriented compatibility distribution, not as interchangeable drop-in packages.** Keep separate, versioned runtime profiles and exact dependency/submodule manifests.
2. **Prioritize Wine 11's completed new WoW64 mode for broad 32-bit/64-bit Windows application coverage.** Treat NTSYNC as an optional kernel capability that can improve Windows synchronization behavior, not as a requirement that makes an app launchable.
3. **Use the host's supported Vulkan/OpenGL driver stack.** Treat DXVK and VKD3D-Proton as user-space translation components paired with compatible runtime releases; do not bundle or replace host kernel GPU drivers.
4. **Build a user-consent portal model for sensitive desktop capabilities.** Apps should receive narrow, revocable access to selected files or services, not broad host-home or session-bus access.
5. **Make resource management pressure-aware rather than assigning aggressive fixed limits.** Use cgroup v2 accounting/limits and PSI pressure signals to adapt background work, while protecting the desktop and keeping hard limits as a last safety boundary.
6. **Keep compatibility policy honest.** A successful PE inspection, Wine version match, or runtime manifest lookup is not proof that an application or game works. Anti-cheat support must be explicitly enabled by the game publisher and must never be bypassed.

## 1. Windows compatibility: reuse upstream, avoid a home-grown Windows layer

### Evidence

Wine describes itself as a compatibility layer that translates Windows API calls to the host operating system rather than emulating a complete Windows machine. Wine 11.0's release notes report the new WoW64 mode as fully supported, with support for 16-bit applications in that mode. The new mode uses a single `wine` loader and pure 32-bit prefixes are deprecated in this mode.

Wine 11.0 also uses the Linux NTSync driver when available for Windows synchronization primitives. The kernel documentation describes NTSync as a compatibility interface for NT emulators, implemented in software, with semaphore, mutex, and event objects. It is not a general-purpose synchronization API and should not replace futex/poll for NexaOS-native code.

### NexaOS decision

- Make Wine 11.x a candidate baseline for the general desktop runtime, subject to exact source revision, patch, security, provenance, license and compatibility review.
- Prefer a 64-bit prefix using new WoW64 where supported. Keep explicit compatibility profiles for older applications that require legacy behavior; do not make deprecated pure 32-bit prefixes the default.
- Probe `/dev/ntsync` and the relevant kernel interface at runtime. If unavailable, let Wine use its supported fallback. Do not make NTSync availability a hard launch requirement.
- Keep Wine prefix data per application by default. Avoid one shared writable prefix across unrelated apps because one app can alter another app's registry, DLL overrides, installed components and state.
- Record architecture, prefix mode, Wine revision, runtime profile, graphics stack and required kernel capabilities in a compatibility report.
- Do not patch Windows APIs or publisher security components to force compatibility.

### Proton integration boundary

Proton is a compatibility tool for Steam Play based on Wine and additional components. Its source repository has a Steam-oriented packaging and compatibility-tool layout, including submodules. NexaOS should consume a reviewed Proton release as a cohesive, pinned compatibility stack for Steam games rather than mixing random versions of Wine, DXVK, VKD3D-Proton and helper libraries.

Use:
- a **Wine desktop profile** for general Windows desktop apps;
- a **Proton gaming profile** for Steam titles where the supported Steam integration is present;
- separate per-title overrides only when based on documented compatibility evidence and stored as user-visible settings.

Do not assume Proton can be used as a universal runtime manager for all non-Steam apps. Do not silently rewrite launch options or inject environment overrides globally.

## 2. Graphics architecture: host driver, user-space translation

### Evidence

Mesa's RADV documentation describes RADV as a Vulkan userspace driver for AMD GPUs that works with the amdgpu kernel driver. The documentation explains the split between kernel-mode driver responsibilities (display, memory management, GPU command submission) and user-mode driver responsibilities (API implementation, shader compilation and command recording).

This illustrates a key architecture rule: graphics translation layers and GPU kernel drivers are separate responsibilities.

### NexaOS decision

- Keep the distribution's kernel DRM/KMS driver and supported Mesa/Vulkan userspace driver stack as the host graphics foundation.
- Select DXVK (D3D9/10/11 to Vulkan) and VKD3D-Proton (D3D12 to Vulkan) as compatibility components within the runtime manifest, pinned to a tested Proton/Wine family.
- Do not combine arbitrary newest translation-layer versions with an older Proton release. Treat Proton's pinned submodule/dependency graph as a unit unless upstream explicitly documents a supported override.
- Detect the available Vulkan device, API version, required extensions, driver identity and device memory capabilities before selecting a graphics profile.
- Provide a clear compatibility status: native Vulkan available, translation available, software rendering fallback, or unsupported. Never label software rendering as equivalent performance.
- Keep GPU driver installation and kernel module updates in the OS update/recovery system, not inside an application runtime or compatibility prefix.

### Performance implications

Shader compilation and cache churn can cause first-run stutter and disk usage. Use per-runtime/per-GPU cache namespaces, bounded cache sizes, safe cleanup of stale cache entries, and user-visible cache reset controls. Avoid sharing caches across incompatible driver/runtime revisions.

The current RADV evidence is AMD-specific. NexaOS must separately validate Intel and NVIDIA driver stacks and should not infer support for all GPUs from one driver's documentation.

## 3. NTSync: useful optional acceleration, not a compatibility switch

Wine 11.0 uses NTSync when available. The kernel's NTSync interface provides Windows-like synchronization primitives in a kernel-backed compatibility interface. It is available from Linux kernel 6.14 onward according to the Wine 11 release notes.

NexaOS implementation requirements:
- Probe kernel version and actual device/interface availability; version numbers alone are insufficient.
- Keep the Wine fallback path available.
- Measure performance on representative workloads with and without NTSync.
- Include a compatibility test matrix for wait-any, mutex ownership/abandonment, event reset semantics and timeouts through upstream Wine test suites.
- Never expose raw NTSync handles to untrusted desktop apps as a general API.

Do not enable a privileged module-loading path merely to make NTSync available. The OS image/kernel configuration owns driver availability.

## 4. App permissions: portal broker instead of broad filesystem access

### Evidence

The XDG Desktop Portal security model treats the desktop session and portal services as trusted and sandboxed apps as untrusted. The portal frontend validates untrusted D-Bus input, enforces permissions, and isolates apps before forwarding requests. Its goals include least privilege, user consent, and app-to-app isolation.

The FileChooser portal lets an app request user-selected files through a trusted chooser rather than granting broad access to the host filesystem.

### NexaOS decision

Build a narrow, typed permission broker around desktop portals and compatible APIs:

- File open/save: user chooses specific file(s); grant only the required read/write capability.
- Folder access: explicit folder grant, scoped to that folder and revocable.
- Notifications: app identity and user-controlled enable/disable.
- Screen capture: explicit user-mediated session and visible indicator.
- Clipboard: short-lived user gesture/session policy; no silent background clipboard scraping.
- Microphone/camera: explicit per-app permission and visible activity state.
- Network: default policy should be explicit and understandable; do not imply that filesystem sandboxing also isolates network access.
- D-Bus/session services: expose only approved portal interfaces; do not bind the entire session bus into app sandboxes.

Security requirements:
- Treat every portal request as hostile input. Validate app identity, arguments, options, file descriptors, object paths, URI schemes, sizes and timeouts.
- Never trust an app-supplied display name as its identity.
- Avoid path-string grants when an opened file descriptor or portal-managed document handle can represent the capability more safely.
- Make grants revocable and persistent grants separately visible from one-time grants.
- Log denials and grants without logging document contents, secrets or unnecessary full paths.
- Test malformed D-Bus messages, descriptor confusion, replay, concurrency, timeout and cross-app access attempts.
- Do not let a portal become a confused deputy that uses its own authority on behalf of an untrusted app without checking the user's intent.

## 5. Performance management: cgroup v2 plus PSI

### Evidence

Cgroup v2 organizes processes hierarchically and provides resource controllers. Its memory controller has different semantics:
- `memory.low`: best-effort protection;
- `memory.high`: throttling/reclaim pressure boundary;
- `memory.max`: hard limit that can trigger cgroup OOM handling;
- `io.max`: per-device bandwidth/IOPS controls;
- `pids.max`: process-count limit.

Pressure Stall Information (PSI) reports time lost to CPU, memory and I/O contention. It exposes system-wide files under `/proc/pressure/` and supports event-driven triggers through pollable file descriptors. PSI is more useful than CPU percentage alone for detecting that a system is actually stalling.

### NexaOS decision

- Keep per-app cgroups and read back every configured controller value before releasing a process from the launch hold.
- Use `memory.high` as the primary reclaim/throttle control for managed workloads; use `memory.max` as a hard containment boundary only when a justified profile needs it.
- Use `memory.low` sparingly to protect critical desktop services. It is best-effort and hierarchical, not a hard reservation.
- Use `cpu.weight` for relative scheduling preference rather than forcing a low fixed CPU quota on every application.
- Use `io.max` only for workloads that demonstrably need an I/O ceiling; do not apply a universal disk throttle that makes installs or app startup feel broken.
- Use `pids.max` to contain fork bombs and runaway child-process creation, with enough headroom for real applications.
- Monitor PSI events to detect real memory/I/O/CPU stalls and adjust *background* activity first: indexing, update downloads, cache cleanup, thumbnail generation and optional telemetry.
- Keep the desktop shell, input, audio, and recovery services outside untrusted app resource groups, with appropriate protection.
- Do not kill foreground apps merely because CPU usage is high. Use pressure duration, foreground state, app importance, memory reclaim, user notification and graceful shutdown before any terminal action.
- Do not run a busy polling loop. Use PSI triggers or low-frequency snapshots and measure monitoring overhead.

### Low-end hardware profile

Do not hard-code one global memory budget based only on installed RAM. Calculate safe defaults from available memory, swap/zram policy, system service baseline, GPU memory pressure and current PSI. Apply conservative soft boundaries first, expose a clear per-app resource view, and retain user control. The low-end profile should reduce background work and cache pressure before disabling features.

## 6. Compatibility and anti-cheat truthfulness

- A Windows PE file can be structurally valid but still require unsupported APIs, drivers, DRM, codecs, graphics features or services.
- Compatibility should be reported as separate dimensions: PE inspection, runtime availability, API coverage evidence, graphics capability, dependency availability, publisher anti-cheat status, and actual launch/test result.
- For games, anti-cheat support is only considered supported when the publisher enables and supports the Linux/Proton path for that title and the required service configuration.
- Never bypass, spoof, patch, disable, or tamper with anti-cheat, DRM or integrity checks.
- Keep a per-title compatibility catalogue with source links, tested runtime revision, date, GPU/driver, kernel, result and known limitations. Expire stale evidence when relevant runtime or driver components change.

## 7. Implementation sequence

### Priority A — design and low-risk foundations
1. Extend compatibility capability reporting for WoW64 mode, NTSync presence, Vulkan API/extensions, driver identity and translation-layer requirements.
2. Add a portal permission model to the desktop-shell architecture: grant type, scope, expiry, revocation and app identity.
3. Extend resource-plan models to distinguish soft memory pressure, hard ceilings, CPU weights, I/O limits and PID limits.
4. Add PSI observation types and a deterministic policy model for reducing background work. Keep real event subscriptions disabled until the platform adapter is reviewed.
5. Extend runtime manifests to bind Proton/Wine and graphics translation components to exact compatible revisions and submodule commits.

### Priority B — implementation after dependency/platform review
1. Implement capability probes using maintained Rust/Linux bindings after reviewing Cargo MSRV, dependency tree, supported architectures and license policy.
2. Implement descriptor-safe portal/file access and authenticated broker transport.
3. Implement cgroup v2 adapter writes with readback, delegated-controller checks, cleanup and failure rollback.
4. Implement PSI event monitoring with bounded descriptors and shutdown behavior.
5. Integrate a signed, provenance-verified runtime package only after TUF/update trust and safe extraction gates are complete.

### Priority C — measured compatibility
1. Test common Win32/Win64 desktop apps under Wine 11 new WoW64.
2. Test Steam titles under pinned Proton builds.
3. Test DXVK and VKD3D-Proton by GPU vendor and Vulkan capability.
4. Validate publisher-approved anti-cheat titles only; record unsupported titles honestly.
5. Benchmark low-end 4 GB and mainstream 8 GB devices for boot, idle memory, launch latency, frame pacing, cache growth, PSI stalls and recovery.

## 8. Explicit non-goals

- No custom Windows kernel or replacement NT kernel.
- No home-grown DirectX implementation when mature translation layers exist.
- No arbitrary combination of upstream runtime libraries.
- No automatic privilege escalation or setuid sandbox fallback.
- No unsandboxed execution when a sandbox feature is unavailable.
- No hidden application access to home directories, browser profiles, credentials, keyrings or unrestricted D-Bus.
- No publisher security bypasses.
- No claims that a declarative policy model is already enforced by the operating system.

## Sources

### Wine and Proton
- Wine 11.0 release notes: https://www.winehq.org/news/2026011301
- Wine 11.0 announcement details: https://list.winehq.org/hyperkitty/list/wine-releases%40list.winehq.org/message/UL6L2GJ55VYUJ5KUMBZ3TZSXRFJ52QG6/
- Valve Proton repository and runtime layout: https://github.com/ValveSoftware/Proton

### Linux kernel
- NTSync userspace API: https://www.kernel.org/doc/html/latest/userspace-api/ntsync.html
- Landlock security documentation: https://docs.kernel.org/security/landlock.html
- Cgroup v2: https://docs.kernel.org/admin-guide/cgroup-v2.html
- Pressure Stall Information: https://docs.kernel.org/accounting/psi.html
- openat2 path resolution: https://man7.org/linux/man-pages/man2/openat2.2.html

### Desktop and graphics
- XDG Desktop Portal security model: https://flatpak.github.io/xdg-desktop-portal/docs/security-model.html
- XDG FileChooser portal: https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.impl.portal.FileChooser.html
- Flatpak sandbox permissions and portals: https://flatpak-docs.readthedocs.io/en/latest/sandbox-permissions.html
- Mesa RADV driver architecture: https://docs.mesa3d.org/drivers/radv.html

## Current implementation boundary

This document records research and design decisions only. It does not add a Wine/Proton runtime, enable NTSync, install GPU drivers, create portal services, enforce cgroup limits, monitor PSI, or launch Windows executables. Existing declarative models must not be represented as OS-enforced controls until their platform adapters are implemented and tested.
