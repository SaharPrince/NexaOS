# Nexa Compatibility Engine — Unified Runtime Architecture

## Product contract

The intended installed-system experience is:

1. A user installs NexaOS once.
2. The OS image includes the compatibility components NexaOS is legally permitted to redistribute.
3. The user double-clicks a supported Windows executable in the file manager or application launcher.
4. NexaOS inspects the file, selects an integrated runtime profile, prepares a private application environment, checks permissions, and launches through the approved compatibility backend.
5. The user is not asked to separately find, download, install, or configure Wine, Proton, DLL packs, prefixes, or compatibility utilities.

This is the product target, not current functionality. The repository currently has a data-only PE inspector and a non-executing compatibility planner. It does not yet launch Windows programs.

"Built in" means included in the NexaOS installation or delivered through authenticated NexaOS system updates. It does not mean every third-party application can run offline: applications may still require their own network services, account sign-in, content downloads, licenses, or publisher authorization.

## Design principle: one Nexa experience, mature backends

NCE is the orchestration, integration, security, packaging, and compatibility-reporting layer. It should not reimplement the entire Windows API surface before users can benefit from mature technology.

- Evaluate Wine as the primary user-mode Windows compatibility foundation.
- Integrate selected Proton-derived gaming components and configuration only where their licenses, upstream design, and application requirements justify it. Proton is Steam-oriented; it is not a universal OS runtime to copy wholesale.
- Evaluate DXVK for supported Direct3D 8/9/10/11 paths and VKD3D-Proton for supported Direct3D 12 paths, with exact upstream versions and licenses recorded.
- Use the platform Vulkan loader and hardware driver stack where available.
- Keep the backend choice invisible for ordinary launch workflows. NCE chooses a profile based on inspected metadata, app policy, hardware capabilities, and verified compatibility data.

No dependency is approved for redistribution merely because its source is public. Every shipped version requires a component-level review of its license, notices, source obligations, trademarks, build provenance, patches, and redistribution conditions. Microsoft runtime packages require separate product-specific redistribution review; do not bundle them by assumption.

## Component boundaries

| Component | Responsibility | Initial implementation status |
|---|---|---|
| Desktop file association | Route a user-initiated executable open to NCE without shell interpolation | Not implemented |
| PE inspection | Bounded, data-only architecture and image metadata inspection | Implemented in nexa-inspect |
| Compatibility planner | Select a candidate x86/AMD64 user-mode profile, attach exact catalogue evidence, and report blockers | Initial non-executing Rust slice with exact evidence lookup |
| Compatibility catalogue | Exact app/version/backend/host/driver claims with bounded schema validation | Initial schema, validation, and exact-claim lookup implemented; signed production catalogue not implemented |
| Runtime integration | Launch through a reviewed, packaged Wine-based backend | Not implemented |
| Prefix and registry manager | Isolated per-app state, deterministic setup and cleanup | Not implemented |
| Dependency resolver | Resolve only verified, approved app/runtime dependencies | Not implemented |
| Permission broker | Narrow, authenticated, revocable access to host resources | NCE-007C design gate; implementation not complete |
| Sandbox | Unprivileged process and filesystem isolation | NCE-007B design gate; implementation not complete |
| Graphics/audio/input | Backend translation and host device integration | Not implemented |
| Installer/update | Signed component manifest, provenance, integrity, rollback and recovery | Not implemented |

The planner is intentionally incapable of executing a PE. It now attaches evidence only when app version, architecture, backend, host, execution mode, and graphics driver all match exactly; partial, blocked, untested, and missing records remain distinct. Its unconditional runtime-not-integrated blocker must remain until a separate runtime implementation and review are complete.

The planner also groups selected statically imported DLL names into conservative hints
for common runtime families such as Visual C++/UCRT, .NET bootstrap, Direct3D,
DirectX input/audio, Windows multimedia, COM/shell integration, and Windows core
APIs. These hints are not dependency resolution: an import does not prove a DLL
will be loaded, a runtime is absent, a package is safe to install, or an app will
run. Dynamically loaded DLLs and runtime behavior require separate analysis and
controlled testing. Unknown imports are retained by the PE inspector but are not
guessed into a dependency family.

## Double-click launch sequence

1. **User intent:** the desktop receives a structured file-open event. It never builds a shell command from a file path.
2. **Safe inspection:** NCE opens the selected file as data, applies parser resource limits, and records architecture, PE format, subsystem, imports, and validation errors.
3. **Compatibility decision:** NCE consults a versioned catalogue. Unknown or unsupported configurations are reported honestly; no reputation score alone authorizes execution.
4. **Profile selection:** choose an installed and verified runtime profile for the executable architecture and required features. Missing components are an OS packaging/update defect, not a prompt for the user to hunt for downloads.
5. **Dependency resolution:** resolve only dependencies from the app's private environment, verified system runtime assets, or an explicit user-authorized import path. Do not search arbitrary host directories or globally replace DLLs.
6. **Security authorization:** establish per-app identity, sandbox, broker policy, secret boundaries, resource limits, and scoped device/filesystem grants. Any setup failure denies launch.
7. **Runtime launch:** only after NCE-007B/C/D acceptance and separate NCE-007E approval may the reviewed backend create the application process.
8. **Lifecycle:** track app state, resource use, logs, crash cleanup, update compatibility, and revocation without exposing unrelated host data.

## Isolation and dependency policy

- One private prefix/registry and writable state directory per application identity.
- Share only verified, immutable runtime assets where the security and compatibility review permits it.
- Never copy arbitrary DLLs into global system directories.
- Never inherit the user's complete environment, browser profile, keyring, or gaming-session credentials.
- No implicit administrator elevation and no unsandboxed fallback.
- Fail closed on missing policy, invalid identity, broker failure, sandbox setup failure, or uncertain dependency provenance.
- Bound caches, process counts, memory, disk use, IPC message sizes, and diagnostic retention.
- Load optional compatibility subsystems on demand; avoid an always-running daemon unless measurements prove it necessary.

## Compatibility scope and truthful reporting

The first planner profile is limited to x86 PE32 and AMD64 PE32+ Windows GUI/console user-mode images. This is only a metadata classification, not an assertion that their APIs or dependencies are supported. ARM64, native subsystem images, kernel drivers, and unsupported PE variants remain outside this initial profile.

Compatibility must be reported per exact application version, architecture, runtime version, GPU/driver, graphics API, online mode, and anti-cheat/provider configuration. Installing or opening a launcher is not a complete compatibility pass. Installation, core workflow, rendering, input, audio, networking, updates, suspend/resume, stability, and multiplayer integrity are distinct test dimensions.

Anti-cheat support is pursued only through documented vendor/publisher-approved configurations. A user-mode compatibility layer cannot replace an arbitrary Windows kernel driver, and NCE must not bypass, spoof, disable, or tamper with anti-cheat or DRM.

## Packaging and update requirements

- Maintain a machine-readable manifest with component name, exact version, architecture, upstream source, source revision, license identifier, notices, patches, build recipe, cryptographic digest, and redistribution review.
- Produce reproducible or verifiably traceable packages and sign the manifest and payload metadata.
- Include approved runtime assets in the installation image so common supported launch paths work without post-install compatibility downloads.
- Deliver security fixes and compatibility updates through authenticated NexaOS updates with anti-rollback and recovery.
- Do not ship a component while its redistribution rights or security provenance are unresolved.
- Keep the installation image larger if required for a complete, lawful, useful built-in runtime; optimize storage through deduplication and compression rather than silently dropping required functionality.

## Performance requirements

Measure the desktop alone, runtime idle, and representative active applications separately. Prefer on-demand processes, lazy initialization, bounded caches, and safe sharing of immutable assets. Record cold/warm launch latency, incremental RAM, idle CPU, disk growth, frame pacing, and behavior under memory pressure on documented hardware. No numerical budget is set until NXP-001 baselines exist.

## Current implementation boundary

The new nexa-compatibility crate is a planning-only layer over nexa-inspect. It classifies x86/AMD64 PE metadata, exposes explicit NCE-007 gate state, and always returns an inspection-only result with an unconditional runtime-not-integrated blocker. It has no process, memory-mapping, DLL-loading, privilege, or broker APIs.
