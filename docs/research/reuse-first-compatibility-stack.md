# Reuse-first Windows compatibility and sandbox research

**Research snapshot:** 2026-11-28  
**Purpose:** choose mature upstream building blocks for NexaOS instead of reimplementing large compatibility and isolation stacks.

This document summarizes public technical documentation in original wording. It does not copy upstream source code. Links point to the authoritative project or kernel documentation. A public repository or permissive-looking top-level license does not automatically grant permission to redistribute every bundled dependency.

## Executive decisions

1. **Use Wine as the Windows user-mode compatibility foundation.** Wine already implements a broad Windows API compatibility layer for POSIX systems. NexaOS should orchestrate and package a reviewed Wine build rather than attempt to recreate Win32/NT behavior.
2. **Evaluate Proton as a gaming-focused integration, not as a universal drop-in runtime.** Proton is built around Wine plus additional components and Steam-specific integration. Reuse selected compatible components only after independent packaging, licensing, and integration review.
3. **Prefer established graphics translation components.** Evaluate DXVK for Direct3D 9/10/11-to-Vulkan and VKD3D-Proton for Direct3D 12-to-Vulkan; validate Vulkan driver capability and hardware support before choosing a profile.
4. **Use a layered sandbox assembled from existing Linux primitives.** Bubblewrap is a strong reference/possible execution boundary for unprivileged namespaces and mount construction; Landlock adds unprivileged filesystem/network restrictions; seccomp limits syscalls; cgroup v2 controls resource consumption. No single component replaces the others.
5. **Use descriptor-relative filesystem operations.** For trusted roots and attacker-controlled paths, use openat2 resolution constraints (or a reviewed equivalent) rather than string-prefix checks or path-only validation.
6. **Keep the launch gate closed until enforcement is real.** Existing NexaOS policy/planning modules are not an OS sandbox. A failed or unavailable isolation primitive must block execution, never fall back to an unsandboxed launch.
7. **Treat anti-cheat as publisher-controlled compatibility.** NexaOS must not bypass, spoof, patch, disable, or tamper with anti-cheat. A title is supported only where its publisher and the relevant anti-cheat provider officially enable the Linux/Proton path, and the exact game configuration is verified.

## Component evaluation

| Area | Mature candidate | NexaOS use | Important boundary |
|---|---|---|---|
| Windows API layer | Wine | Primary user-mode compatibility engine | App compatibility is not universal; inspect architecture, subsystem, dependencies, and known app-specific behavior |
| Gaming integration | Valve Proton | Reference and selectively packaged gaming stack | Proton is designed for Steam Play; its build includes many separately versioned components and licenses |
| D3D 9/10/11 | DXVK | Vulkan translation where GPU/driver supports it | Must test driver features, shader compilation, and frame pacing |
| D3D 12 | VKD3D-Proton | Vulkan translation where supported | Requires appropriate Vulkan capabilities; do not promise all DX12 titles |
| Namespace and mount isolation | Bubblewrap | Candidate unprivileged sandbox construction tool or reference | Security depends on exact arguments and exposed mounts/sockets; review every bind and permission |
| Filesystem/network policy | Landlock | Additional per-process restrictions | Probe ABI/features at runtime; unsupported required policy blocks launch |
| Syscall filtering | seccomp | Architecture-aware syscall allow/deny layer | Filter must be tested against the selected runtime; avoid permissive catch-all rules |
| Resource limits | cgroup v2 | CPU, memory, and process-count limits | Use only already-delegated controllers; do not modify parent delegation |
| Safe path resolution | openat2 | Resolve paths relative to trusted directory descriptors | Kernel support must be detected; fail closed or use a reviewed equivalent |
| Rust Linux syscall wrapper | rustix | Candidate safe API wrapper | Pin a reviewed version and confirm required features/MSRV before adding it |

## What the sources establish

### Wine and Proton

Wine describes itself as a compatibility layer that translates Windows API calls for POSIX systems rather than emulating a full Windows machine. That makes it a better fit for NexaOS's lightweight desktop goal than building a Windows VM for every application.

Valve describes Proton as a Steam Play compatibility tool based on Wine and additional components. Its upstream repository includes multiple subprojects and instructs redistributors to observe the licenses for the individual components. Therefore, NexaOS should pin a specific upstream revision and produce a component-level software bill of materials and redistribution review; copying a single top-level license label is not enough.

### Sandboxing

Bubblewrap's documentation describes construction of a new mount namespace and optional user, IPC, PID, network, and UTS namespaces. It also explains that the protection depends on the arguments and resources exposed to the sandbox. Passing a D-Bus socket, broad host filesystem access, or other powerful host interfaces can undermine isolation.

Flatpak's permission guidance reinforces a least-privilege approach: expose only necessary directories, prefer read-only access, and use portals for user-mediated access rather than granting broad home-directory access. NexaOS should adopt that model for file access and brokered capabilities.

Landlock lets an unprivileged process restrict ambient rights for itself and future child processes. Its ABI evolves, so the launcher must detect supported features and explicitly define which rights are handled. If a required policy cannot be enforced, launch must fail.

Seccomp and namespaces are complementary, not substitutes for filesystem permissions. cgroup v2 is for resource control, not filesystem isolation or process identity. The existing cgroup setup contract remains only an abstract backend interface until a real, reviewed Linux implementation exists.

### Race-resistant paths

The openat2 interface supports resolution constraints such as staying beneath a trusted directory, rejecting symbolic links, and preventing mount-point traversal. These are useful building blocks for safe runtime and per-app data directory handling. NexaOS must still define which constraints are appropriate for each operation; rejecting all symlinks indiscriminately can break legitimate filesystem layouts.

## Integration plan for NexaOS

### Phase A — inventory and pinning

- Inventory target CPU architectures and minimum supported Linux kernel.
- Select exact Wine and Proton candidate revisions, plus exact DXVK/VKD3D-Proton versions where applicable.
- Record upstream commit IDs, source archives, build instructions, patches, submodules, license files, copyright notices, and redistribution obligations.
- Generate an SBOM and a signed manifest for each immutable runtime payload.
- Do not bundle Microsoft redistributables unless the exact package's redistribution terms have been verified.

### Phase B — runtime packaging

- Build from pinned upstream source in a reproducible build environment.
- Separate general desktop application profiles from gaming profiles.
- Keep each app's Wine prefix/private data separate; do not share writable prefixes across unrelated apps.
- Keep runtime files immutable and read-only to launched applications.
- Do not download executable runtime components at launch time; use authenticated OS updates.

### Phase C — security adapter

- Create the sandbox before releasing the child process.
- Use a dedicated mount view, minimal environment, closed inherited descriptors, no-new-privileges, dropped capabilities, and least-privilege device/socket exposure.
- Apply namespace isolation, cgroup limits, seccomp, and Landlock as independent layers.
- Authenticate the broker peer with kernel credentials and bind it to a supervisor-owned launch record.
- Use trusted directory descriptors and race-resistant path resolution.
- Retain process supervision until the child and all descendants are confirmed reaped.
- Add adversarial tests for symlink swaps, mount escapes, credential canaries, inherited descriptors, broker failures, resource exhaustion, and cleanup races.

### Phase D — compatibility and user experience

- Inspect PE files as data before selecting a runtime.
- Select profiles from exact, versioned compatibility evidence; never infer support from file extension alone.
- Open unsupported apps with a clear explanation and no execution attempt.
- Register a structured desktop open action only after the secure execution gate is accepted.
- Keep publisher-supported anti-cheat as an explicit per-title compatibility condition; never promise that every multiplayer game will work.

## Performance strategy

- Reuse system libraries and a shared immutable runtime where license and ABI boundaries allow; isolate writable app prefixes.
- Avoid a full VM for ordinary user-mode Windows applications.
- Use per-app resource profiles with explicit ceilings and measure startup, resident memory, CPU overhead, graphics performance, and disk footprint on low-end hardware.
- Avoid enabling every optional sandbox feature blindly; choose a documented baseline, test compatibility, and fail closed when a required control is unavailable.
- Cache shader/runtime artifacts per app without sharing writable security-sensitive state.

## Legal and provenance checklist

For every bundled component, record:
- upstream project and exact source revision;
- SPDX license identifier for the exact component and all submodules;
- source offer/source distribution obligations, notices, attribution, and patch publication obligations;
- build provenance, checksums, SBOM, and signed release manifest;
- whether binary redistribution is permitted and under what conditions;
- whether the component includes separately licensed fonts, codecs, firmware, or Microsoft-supplied files.

This is an engineering checklist, not legal advice. Obtain a qualified review before publishing an image containing third-party runtime binaries.

## Upstream references

- Wine overview: https://www.winehq.org/about
- Wine FAQ and current release information: https://www.winehq.org/?page=faq
- Valve Proton source and redistribution notes: https://github.com/ValveSoftware/Proton
- Proton graphics requirements: https://github.com/ValveSoftware/Proton/wiki/Requirements
- Bubblewrap design and security considerations: https://github.com/containers/bubblewrap
- Flatpak sandbox permissions and portals: https://docs.flatpak.org/en/latest/sandbox-permissions.html
- Flatpak sandbox concepts: https://docs.flatpak.org/en/latest/basic-concepts.html
- Linux Landlock documentation: https://docs.kernel.org/userspace-api/landlock.html
- Linux cgroup v2 documentation: https://docs.kernel.org/admin-guide/cgroup-v2.html
- openat2 manual: https://man7.org/linux/man-pages/man2/openat2.2.html
- rustix API documentation: https://docs.rs/rustix/latest/rustix/

## Current NexaOS status after this research

This research does not add Wine/Proton binaries, a production sandbox backend, authenticated runtime verification, broker transport, or an executable launcher. The current planner and lifecycle models remain non-executing. The next implementation work should start with a pinned runtime inventory and the production Linux isolation adapter, not with an unsafe launch shortcut.
