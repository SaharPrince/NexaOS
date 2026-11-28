# NCE Windows Compatibility, Gaming Runtime, and Desktop Integration Research — 2026-11-28

## Status and scope

Research and architecture guidance only. This document does not add a Wine/Proton runtime, enable Windows executable launch, install dependencies, change host services, or alter security policy. All implementation and release gates remain closed until the corresponding code is implemented and tested.

Research uses publicly accessible upstream documentation and project repositories. It does not imply access to private networks, restricted services, or hidden parts of the internet.

## Executive decisions

1. Treat Windows compatibility as a set of independently reported capabilities, not a single supported/unsupported flag.
2. Use upstream Wine as the general Windows application compatibility foundation; use Valve Proton as a separately versioned Steam gaming profile, not as a universal replacement for Wine.
3. Prefer upstream-maintained components and exact, reproducible version sets. Do not mix independently selected graphics components into a Proton build without validating the matching upstream profile.
4. Use host-native Linux services for desktop integration: PipeWire with a PulseAudio-compatible interface for broad application compatibility, and XDG Desktop Portals for explicit access to sensitive desktop capabilities.
5. Use Steam Runtime / pressure-vessel only for the Steam path where its integration contract applies. Do not assume its container is a drop-in security boundary for every NexaOS application.
6. Keep .NET runtime selection application-specific. A Linux .NET installation is not a universal substitute for Windows .NET Framework, Windows Desktop APIs, or Windows-specific native dependencies.
7. Never promise compatibility for kernel-level drivers, unsupported anti-cheat, DRM, or publisher-restricted games. Report evidence and unknowns honestly.

## 1. Windows application compatibility is multidimensional

An executable's PE format and architecture are only the first inspection step. A useful compatibility assessment should independently record:

- PE format, machine architecture, bitness, subsystem, imports, and declared metadata.
- Required Windows API families and whether the selected Wine build implements them sufficiently.
- Runtime dependencies: Visual C++ runtime, .NET Framework, modern .NET, Java, DirectX, media codecs, browser runtimes, and vendor SDKs.
- Installer type and whether it can be safely handled in an isolated per-app prefix.
- Graphics API path and the host GPU's actual Vulkan/OpenGL capabilities.
- Audio, input, display, font, printing, camera, and device requirements.
- Service, kernel-driver, anti-tamper, DRM, and anti-cheat dependencies.
- App-specific upstream compatibility evidence, including version, test date, and confidence.
- Actual launch outcome and observed failure stage, which must never be inferred from static inspection.

The UI should distinguish **inspected**, **dependencies identified**, **runtime available**, **host capability available**, **publisher status known**, and **launch tested**. A successful PE inspection must not be presented as proof that an application will run.

## 2. Wine and Proton: separate products and profiles

Wine describes itself as a compatibility layer that translates Windows API calls to the host operating system rather than running a complete Windows virtual machine. This is the right general foundation for ordinary Windows desktop applications.

Wine 11.0 is the stable release identified in the research window. The new WoW64 architecture is fully supported in that release, and Wine 11.23 (November 27, 2026) is a development release. The development branch contains active changes; it should not be silently substituted for a validated stable runtime.

Recommended policy:

- General desktop apps: a NexaOS-managed Wine stable profile, pinned by exact source revision and package digest.
- Steam games: the Proton version selected and managed through the Steam client, with its matching Steam Runtime dependencies.
- Non-Steam games: a separate Wine gaming profile only where the title's requirements and tested configuration justify it.
- Never share mutable prefixes across unrelated apps. Use a separate prefix and app-data boundary per application.
- Do not automatically upgrade an existing prefix's Wine version in place. Preserve rollback and migration metadata.
- Keep development/nightly builds opt-in and clearly marked experimental.

Proton is explicitly a Steam Play compatibility tool based on Wine and additional components. Valve's repository describes local custom builds as an advanced-user workflow and documents licensing obligations for redistribution. NexaOS should prefer Steam's own Proton selection rather than independently rebuilding or patching Proton.

## 3. Steam Runtime and container compatibility

Valve's Steam Runtime documentation says Proton 11 and newer use Steam Runtime 4 (steamrt4), while Proton 8–10 use Steam Runtime 3 (sniper), and older generations use older runtime families. Therefore the runtime version is coupled to the Proton generation.

Design implications:

- Preserve the complete Proton release and submodule/component set; do not replace bundled components casually.
- Keep the Steam Runtime container and its library set matched to the Proton version.
- Treat the host graphics driver as a special integration boundary: graphics driver interfaces and their required libraries must be compatible with the container runtime.
- Avoid globally changing host library paths or injecting arbitrary host libraries into the game environment.
- Record the exact Steam Runtime family in diagnostics.
- Respect Steam's expected library, shared-memory, IPC, display, and audio integration rather than exposing the entire host session.

Steam's own documentation describes pressure-vessel as the container-launching tool used by the Steam Linux container runtime. This is a valuable reference for the Steam path, but it is not evidence that a generic NexaOS application sandbox is already implemented or secure.

## 4. Graphics API and hardware capability tiers

Direct3D translation is not one interchangeable layer:

| Windows graphics API | Candidate path | Key constraint |
|---|---|---|
| Direct3D 8/9/10/11 | DXVK | Vulkan driver features and DXVK-version-specific requirements |
| Direct3D 12 | VKD3D-Proton in the Proton path | More demanding Vulkan feature requirements; keep it matched to Proton |
| OpenGL-based Wine path | Wine's OpenGL implementation | May be useful where Vulkan is unavailable, but performance and feature coverage differ |

The VKD3D-Proton upstream README documents modern Vulkan requirements, including Vulkan 1.3 and descriptor-indexing capabilities for the current project line. This makes a universal Direct3D 12 promise unrealistic on older GPUs.

The DXVK upstream driver-support documentation lists required Vulkan features and separate optional optimizations. It also documents older DXVK versions for older Vulkan drivers. Therefore NexaOS should maintain a capability matrix, not force the newest DXVK version onto every device.

Recommended capability tiers:

- **Tier A — modern Vulkan:** use a validated current DXVK/VKD3D-Proton pair where the host reports all required features.
- **Tier B — older Vulkan:** use an older, still-supported DXVK profile only when its security and compatibility status are reviewed; D3D12 may remain unavailable.
- **Tier C — no suitable Vulkan:** expose the available Wine/OpenGL path where supported and clearly mark Direct3D translation limitations.
- **Tier D — unsupported hardware/API:** fail closed with a readable explanation rather than silently installing an incompatible graphics stack.

At runtime, inspect actual Vulkan physical-device features and driver versions. Do not infer them from GPU model names alone. Keep host kernel GPU drivers and Mesa/vendor driver packages managed by the OS, not bundled inside an app compatibility prefix.

## 5. .NET and application runtime dependencies

A Windows program may depend on different and non-interchangeable technologies:

- Windows .NET Framework (legacy Windows desktop applications).
- Modern .NET (formerly .NET Core), which has native Linux distributions for supported target frameworks.
- Windows Desktop technologies and Windows-specific APIs.
- Native DLLs, COM components, Visual C++ redistributables, browser engines, and vendor runtimes.

Microsoft's Linux installation documentation describes supported Linux .NET packages and installation methods. That does not mean installing Linux .NET automatically satisfies a Windows application's Windows-targeted runtime or desktop API dependencies.

NexaOS should:

1. Detect declared and observable dependencies where possible.
2. Distinguish Windows .NET Framework from modern .NET and native Linux .NET applications.
3. Prefer application-vendor-supported Linux builds when available.
4. For Windows-only applications, select only a documented and tested Wine-compatible runtime strategy.
5. Never download or execute arbitrary runtime installers as a side effect of opening an executable.
6. Present required dependencies, publisher/source, license, version, digest, and install scope before a separately authorized installation.
7. Keep runtimes isolated by app or by a narrowly justified compatible profile; do not accumulate global DLL overrides.

Do not promise complete .NET Framework or Windows Desktop compatibility based only on the presence of Wine Mono or a Linux .NET SDK.

## 6. Audio, video, and device integration

PipeWire is a graph-based multimedia framework supporting audio, video, and MIDI, with low-latency processing and flexible routing. Its documentation describes compatibility with PulseAudio and JACK use cases. Valve's Steam Runtime known-issues guidance identifies PulseAudio as the recommended audio framework and says PipeWire emulating a PulseAudio server should also work.

Recommended NexaOS approach:

- Use PipeWire as the native multimedia service where supported.
- Provide and test the PulseAudio compatibility interface for Wine/Proton and legacy applications.
- Use the host session manager for device discovery and routing; do not let an application directly reconfigure global audio policy.
- Keep per-app volume, output selection, microphone permissions, and mute state in the desktop UI.
- Avoid forcing JACK or direct ALSA paths for general Windows compatibility unless a specific validated workload requires them.
- Test microphone capture, Bluetooth transitions, hotplug, suspend/resume, multiple simultaneous streams, and latency-sensitive workloads.

For camera, screen capture, and remote input, use portal-mediated sessions where the application model supports them. A portal grant must be scoped, revocable, visible, and tied to a session lifecycle.

## 7. Input, clipboard, screen capture, and desktop portals

The XDG RemoteDesktop portal provides a session model for remote input. It lets the user select devices, starts through a user-mediated request, and supports clipboard integration. The InputCapture portal separates enabled from active capture; the compositor controls activation and can deactivate capture. Clipboard access is granted through a compatible session rather than assumed globally.

NexaOS should use these mechanisms for sensitive desktop access:

- File/folder selection: FileChooser portal.
- Screen capture: ScreenCast portal.
- Remote keyboard/pointer/touch control: RemoteDesktop portal.
- Input capture: InputCapture portal, with compositor-controlled activation.
- Clipboard sharing: only when explicitly granted through a compatible session.
- Camera and microphone: use the relevant portal/device permission path supported by the host stack.

Do not hand applications the session D-Bus socket, unrestricted host input devices, or broad home-directory mounts as a shortcut. Avoid a custom permission dialog that claims to enforce access unless the underlying OS service actually enforces it.

## 8. Installer and dependency handling

Installers are untrusted application code, not trusted package metadata. MSI, setup executables, self-extracting archives, and vendor bootstrapper programs can all execute arbitrary code.

A safe installer workflow should:

1. Inspect the installer and identify the source and expected application.
2. Verify a signed package manifest and payload digest before installation.
3. Create a disposable staging prefix and a restricted install sandbox.
4. Give access only to the selected installer file and staging destination.
5. Deny host credentials, browser profiles, unrelated app data, broad home access, and privileged system services.
6. Ask separately before network access or sensitive device access.
7. Record files created, runtime dependencies, requested permissions, and installer result.
8. Publish the staged app only after validation; otherwise discard the staging area.
9. Keep uninstall and rollback scoped to that app's owned files and data.

Never run an installer with host administrator privileges simply because its UI requests elevation. Windows UAC prompts do not translate into authority to modify the NexaOS host.

## 9. Compatibility and trust reporting

Every compatibility claim should carry provenance:

- Upstream project and exact release/revision.
- Package digest and signature-verification result.
- Runtime profile and dependency versions.
- Host CPU architecture, kernel, GPU, Vulkan features, driver, audio stack, and desktop session.
- App version and installer identity.
- Compatibility database/report source and its age.
- Test method: static inspection, dependency resolution, sandboxed launch, interactive test, or long-duration test.
- Result, failure stage, and known limitations.

Use confidence labels such as **verified on this device**, **upstream-reported**, **community-reported**, **not tested**, and **unsupported**. A report from a different GPU, driver, Wine build, or app version is evidence, not a guarantee.

## 10. Anti-cheat, DRM, and publisher policy

Some anti-cheat and DRM systems depend on Windows kernel drivers, platform-specific security guarantees, or publisher authorization. A compatibility layer cannot safely or legitimately promise support for these systems.

NexaOS policy:

- Support only games whose publishers explicitly support the Linux/Proton environment in question.
- Never bypass, spoof, patch, disable, or tamper with anti-cheat or DRM.
- Do not disguise NexaOS or its runtime as Windows to evade publisher checks.
- If publisher support is unknown, report **not confirmed**; do not advise the user to risk an account.
- Keep anti-cheat status separate from graphics/API compatibility.

## 11. Performance policy for low-memory systems

The runtime and desktop must not compete blindly for limited memory or CPU:

- Use cgroup v2 controls only after confirming delegated controllers and reading back applied values.
- Use PSI pressure signals to reduce background indexing, downloads, shader-cache maintenance, and update work before affecting the foreground application.
- Avoid aggressive fixed memory limits that cause game crashes or terminate the desktop.
- Cache shaders and compatibility metadata with bounded size, age, and per-app ownership.
- Do not preload every runtime, graphics layer, codec, or service at boot.
- Start optional services on demand and release idle resources.
- Keep the desktop compositor and input path responsive under memory pressure.
- Provide a diagnostic explanation when a compatibility profile is unavailable due to hardware limits.

The objective is a full-featured desktop that adapts background work to available resources, not a feature-reduced desktop.

## 12. Implementation order

1. **Inventory and diagnostics:** enrich PE/dependency inspection and compatibility evidence without executing files.
2. **Hardware capability detection:** CPU architecture, Vulkan feature set, GPU driver, audio server, portal versions, and cgroup delegation.
3. **Runtime trust:** TUF-authorized metadata, provenance/signature policy, payload digest verification, anti-rollback state, and license review.
4. **Safe runtime installation:** descriptor-relative extraction, staging, atomic publication, and rollback.
5. **Sandbox enforcement:** namespaces, Landlock, seccomp, cgroup controls, portal broker, and authenticated IPC.
6. **Wine desktop profile:** pinned stable runtime, per-app prefixes, minimal environment, and supervised launch.
7. **Steam integration:** Steam-managed Proton and matching Steam Runtime; do not repackage or patch without a complete compliance review.
8. **Desktop integration:** file chooser, notifications, audio routing, clipboard, screen capture, input, and device permissions.
9. **Compatibility test matrix:** common application classes, installer types, GPU vendors, audio devices, low-memory machines, and publisher-supported games.
10. **User-facing reporting:** clear supported/unknown/untested states, reasons, rollback, and permission controls.

## 13. Explicit non-goals and current implementation boundary

This research does not implement or enable:

- Wine or Proton binaries, Windows API execution, or arbitrary EXE launch.
- .NET runtime installation or Windows runtime dependency resolution.
- DXVK/VKD3D-Proton packaging or GPU-driver installation.
- Steam client, pressure-vessel, or Steam Runtime integration.
- PipeWire configuration changes or portal broker services.
- Installer execution, archive extraction, or dependency downloads.
- Anti-cheat/DRM compatibility claims.
- Real OS sandbox enforcement, process supervision, or cgroup writes.

All of these require separate implementation, security review, provenance and licensing review, and the planned full test cycle before they can be considered usable.

## Sources

- WineHQ news and release history: https://www.winehq.org/news/
- Wine 11.0 release announcement: https://list.winehq.org/hyperkitty/list/wine-releases%40list.winehq.org/2026/1/?page=1&view=threads
- Wine overview / FAQ: https://www.winehq.org/?page=faq
- Valve Proton repository and documentation: https://github.com/ValveSoftware/Proton
- Valve Steam Runtime documentation: https://github.com/ValveSoftware/steam-runtime
- Valve Steam Runtime bug-reporting and container notes: https://github.com/ValveSoftware/steam-runtime/blob/master/doc/reporting-steamlinuxruntime-bugs.md
- DXVK driver support: https://github.com/doitsujin/dxvk/wiki/Driver-support
- VKD3D-Proton README: https://github.com/HansKristian-Work/vkd3d-proton
- Microsoft .NET on Linux: https://learn.microsoft.com/en-us/dotnet/core/install/linux
- PipeWire documentation: https://docs.pipewire.org/
- PipeWire overview: https://docs.pipewire.org/devel/page_overview.html
- XDG RemoteDesktop portal: https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.RemoteDesktop.html
- XDG InputCapture portal: https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.InputCapture.html
- XDG Clipboard portal: https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.Clipboard.html
- XDG portal security model: https://flatpak.github.io/xdg-desktop-portal/docs/security-model.html
