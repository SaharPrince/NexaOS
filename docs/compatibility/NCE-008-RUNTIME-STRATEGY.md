# NCE-008: Compatibility Runtime Strategy

## Decision

NexaOS should not attempt to recreate the entire Windows user-mode API, graphics stack, Steam runtime, and anti-cheat ecosystem before it can run useful software. That would duplicate decades of upstream work and delay meaningful application testing.

Build NexaOS as an integrated compatibility platform:
- Reuse and track upstream Wine for general Windows desktop applications.
- Integrate Valve Proton for Steam games, using the Steam-supported runtime path.
- Reuse the matching upstream graphics components shipped by the selected runtime: DXVK for Direct3D 8-11 and VKD3D-Proton for Direct3D 12.
- Use native Linux applications for native workloads. Web applications such as Microsoft 365 for the web run in a supported Linux browser; they are not Windows PE applications and must be tested as a separate compatibility class.
- Keep Nexa's original Rust work focused on orchestration, application metadata, runtime selection, per-app configuration, desktop integration, diagnostics, compatibility reporting, and carefully scoped host integration.

This is a reuse-first strategy, not a claim that Wine or Proton already supports every application. NexaOS must pin and validate exact upstream versions and must not silently substitute community patches or unreviewed DLLs.

## Compatibility classes and intended execution paths

| Workload | Intended path | What a passing test means |
|---|---|---|
| Native Linux application | Native Linux | Install, launch, workflow, update and uninstall work on NexaOS |
| Browser-based application (including Microsoft 365 web) | Native supported Linux browser | Browser rendering, sign-in flow, document workflow, save/export and supported collaboration work |
| General Windows desktop application | Wine-based runtime | Exact application build installs and completes its declared core workflows |
| Steam Windows game | Valve Proton | Exact game build launches and passes the applicable game test profile |
| Non-Steam Windows game or launcher | Wine or a compatible Proton integration, selected per title | Launcher, install/update, game start and required online features work |
| Direct3D 8/9/10/11 workload | DXVK when supported by the selected runtime and GPU driver | Rendering and frame-time tests pass on the recorded hardware |
| Direct3D 12 workload | VKD3D-Proton when supported by the selected runtime and GPU driver | Rendering and frame-time tests pass on the recorded hardware |
| Vulkan or OpenGL workload | Native runtime graphics path | Rendering and input tests pass on the recorded hardware |

Do not route a web application through Wine merely because it resembles a Windows productivity application. Do not claim Microsoft 365 desktop support based on a successful Microsoft 365 web test, or vice versa.

## Anti-cheat support policy

Anti-cheat is an explicit compatibility target, but support is title-specific and controlled by the anti-cheat provider and game publisher.

- Easy Anti-Cheat and BattlEye have documented Proton support paths, but game publishers must enable/configure support for each title. Provider support alone is not proof that a particular game works.
- Treat every game as a separate compatibility record. Record game build, anti-cheat provider and module version when known, publisher enablement evidence, runtime version, GPU/driver, online mode and test date.
- A game with no publisher-approved Linux/Proton path is **blocked / not supported**, even if its launcher opens.
- Kernel-mode anti-cheat or a required Windows kernel driver is **unsupported unless the vendor provides an official Linux-compatible path**. A user-mode compatibility layer cannot transparently replace arbitrary Windows kernel drivers.
- Never bypass, spoof, patch, disable, evade or tamper with anti-cheat, DRM, protected processes, game memory or security drivers. Do not weaken NexaOS protections to make a title launch.
- Distinguish **verified**, **partially verified**, **blocked by publisher/provider**, **not tested**, and **regressed**. Never label unknown status as compatible.

## Compatibility evidence model

A compatibility result is tied to a complete test identity, not just an application name:

- Application/game name, publisher, exact version/build and architecture.
- Distribution channel and installer/update version.
- Runtime family and exact runtime build.
- OS image/build, kernel, desktop session and relevant system libraries.
- CPU, GPU, GPU driver, Vulkan capabilities and display configuration.
- For games: graphics API, anti-cheat provider/module, publisher enablement evidence, online/multiplayer mode and launcher.
- Test date, test harness version, logs/artifact references and reproducible steps.

Test dimensions separately. A process starting or a window appearing is only a launch smoke test, not a compatibility pass.

### Desktop application test profile

1. Installer starts and completes without modifying unrelated host files.
2. First launch and subsequent launch work.
3. Sign-in/activation works through the application's supported flow.
4. Core workflow works (for a document editor: create, edit, save, reopen, export/print where applicable).
5. File dialogs, clipboard, fonts, localization, display scaling and multi-monitor behavior work.
6. Network features and application updates work where applicable.
7. Crash recovery, clean uninstall and per-app state cleanup work.

### Browser application test profile

1. Supported Linux browser launches and reports its version.
2. Application landing page and authenticated app shell load.
3. Sign-in is tested manually or in a dedicated authorized test account; no personal credentials or session cookies are stored in CI.
4. Core workflow is tested (create/edit/autosave/reopen/export for office suites).
5. Upload/download, clipboard, printing, accessibility, media and collaboration are tested when in scope.
6. Browser version, OS, GPU acceleration and test date are recorded.

### Game test profile

1. Store/launcher install and update work.
2. Anti-cheat initialization is confirmed through the publisher-approved path.
3. Offline launch and online authentication are recorded separately.
4. Rendering, input, audio, controllers, display modes and suspend/resume are tested.
5. Multiplayer matchmaking/session participation is tested only where the title/provider permits it.
6. Stability and frame-time distributions are measured across a documented play session.
7. Anti-cheat/provider or publisher updates trigger revalidation.

## Phased implementation

### NCE-008A — Runtime inventory and packaging
- Identify supported Wine and Proton distribution/licensing requirements.
- Pin upstream sources and record component licenses and provenance.
- Determine architecture support (x86, x86-64 and any future ARM64 path).
- Inventory required 32-bit and 64-bit graphics libraries and Vulkan driver dependencies.
- Do not download or execute arbitrary runtime builds during metadata inspection.

### NCE-008B — Compatibility planner
- Add typed workload metadata and explicit runtime selection.
- Separate native, browser, Wine and Proton workloads.
- Require title-specific publisher approval evidence before classifying anti-cheat games as eligible.
- Produce a clear reason for unsupported, unknown or blocked configurations.
- Keep planning separate from process execution.

### NCE-008C — Controlled runtime integration
- Depends on the accepted launch/isolation gate. No application process is launched by this planning milestone.
- Integrate the selected upstream runtime through a narrow, testable interface.
- Keep each application's prefix/configuration isolated and reproducible.
- Do not expose host credentials or unrelated user data to application prefixes.

### NCE-008D — Real application validation
- Start with harmless, reproducibly obtainable applications and a small set of real-world desktop applications.
- Test Microsoft 365 web separately in a Linux browser; test the Windows desktop edition as a separate Wine workload only when an authorized test environment is available.
- Expand to real games only after runtime integration is approved and title-specific anti-cheat status is verified.
- Run tests in batches and rebuild the live ISO only when desktop packaging or boot behavior changes.

## Upstream references

- Wine project: https://www.winehq.org/
- Valve Proton: https://github.com/ValveSoftware/Proton
- Steamworks Proton and anti-cheat documentation: https://partner.steamgames.com/doc/steamdeck/proton
- Valve DXVK: https://github.com/ValveSoftware/dxvk
- VKD3D-Proton: https://github.com/HansKristian-Work/vkd3d-proton

## Current status

This document records the proposed compatibility direction and test contract. It does not add a Windows execution path, claim that any Windows application or game has been tested on NexaOS, or authorize bypassing the existing launch gate. Current PR #36 remains separate and unchanged.
