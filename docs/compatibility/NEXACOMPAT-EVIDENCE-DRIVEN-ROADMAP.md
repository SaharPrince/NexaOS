# NexaCompat — evidence-driven full-compatibility research and implementation roadmap

**Research baseline:** PR #37 production branch at `115ee6534d11965e1b2d9271401dd344680c30fe`  
**Research date:** 2026-12-17  
**Product ambition:** the broadest practical Windows application and game compatibility through one integrated NexaOS compatibility platform. “100%” remains the aspiration; it is not a current support claim.

## 1. Executive decision

Do not replace NexaCompat, add another application/game launcher, or fork Wine/Proton/DXVK/VKD3D. NexaOS already has a substantial production architecture: PE inspection, API-family requirements, native-runtime dependency detection, a Rust compatibility planner, per-application prefixes, Wine/UMU execution adapters, graphics-path selection, anti-cheat policy checks, and a project-owned compatibility test lab.

The main improvement is to make these capabilities work as one evidence-driven system. Runtime choice, dependency repair, API profiling, real application observations, and support reporting must share the same application profile and exact runtime identity. The system must never turn an imported DLL, installed package, or successful smoke test into a blanket compatibility claim.

This research roadmap is designed to support large, connected implementation batches while preserving the last validated production baseline.

## 2. Repository audit: existing capabilities and concrete gaps

### Already present on the protected baseline

- One canonical `windows_application` workload model and Rust policy planner.
- Read-only PE inspection for x86/x64, normal and delay imports, CLR/runtime metadata, and selected Windows API-set information.
- Python PE-derived API-family hints and dynamic-loader indicators.
- Managed and native runtime dependency assessment; reviewed Winetricks mappings for many Visual C++, .NET, XML, DirectX helper, audio, and legacy runtime families.
- Per-application Wine prefixes, EXE/MSI installation, installed-executable discovery, and unified Wine/UMU execution paths.
- DXVK and VKD3D-Proton staging, with Vulkan-aware graphics selection.
- UMU/Proton support using the selected NexaOS prefix.
- Anti-cheat classifications, publisher-evidence checks, and explicit fail-closed treatment for unsupported kernel-mode requirements.
- Project-owned x86/x64 API, MSI, graphics, networking, COM, audio-device, and dynamic-module fixtures.

### Confirmed integration gap fixed in this branch

The Python PE inspector emits 46 API-family labels, including `common_controls`, `common_dialogs`, `gdi_plus`, `media_foundation`, `webview2_loader`, `xml_services`, Direct3D 8, D3D compiler helpers, and XACT. The Rust `WindowsApiFamily` enum did not accept several of those values. Separately, Rust already exposed an `assess-profile` command, but the Python NexaCompat bridge did not expose it.

This branch:
1. Aligns the Rust family enum with every current Python PE-inspector family label.
2. Adds an exhaustive serialization/deserialization parity test.
3. Adds a bounded Python bridge to `assess-profile`.
4. Validates the evidence schema and exact runtime target before invoking the fixed helper.
5. Preserves `unverified` when there is no exact-runtime evidence. The assessment is diagnostic and does not alter launch permission.

**Important remaining step:** the bridge is not yet wired to application launch or a persistent evidence store. That must happen only after NexaOS can obtain trustworthy, version-scoped evidence from reproducible tests. Do not seed the store with guessed “available” values.

## 3. Upstream runtime research and candidate test matrix

### Wine

As of 2026-12-17, WineHQ lists Wine 11.0 as the stable release and Wine 12.0-rc2 as the current release candidate. Wine 11.0 includes the completed new WoW64 architecture and NTSYNC support. Wine 12.0-rc2 is in bug-fix-only code freeze and includes fixes relevant to real application behavior, including MSXML handling, CNG encryption, and Microsoft Word 2016 DOCX corruption.

**Decision:** keep the Debian Trixie Wine 10.0 baseline unchanged until a complete comparison is available. Run the same full NexaOS fixture and real-application suite against:
- Current production baseline: Debian Trixie Wine 10.0 with its matching Trixie graphics packages.
- Stable candidate: Wine 11.0 from Debian testing (Forky). Debian Sid has already advanced to Wine 12.0-rc2 in the observed CI package index, so the Wine 11.0 packages are no longer available from Sid under the old `11.0~repack-3` pin.
- Release-candidate research lane: Wine 12.0-rc2 from Sid, which needs a separate package-layout-aware candidate setup.

Compare x86 and x64, WoW64, MSI lifecycle, .NET, crypto, XML, GUI behavior, Direct3D, real applications, clean shutdown, and performance. A one-feature CNG smoke is not sufficient to promote a runtime. Do not import Debian testing/Sid packages into the production Trixie image merely to get a newer version. Record the associated DXVK/VKD3D and other system package versions in the candidate result: a newer distro suite changes more than Wine alone, so its full-stack result must not be misrepresented as a single-variable Wine-only comparison.

### Wine Mono and .NET

The runtime currently pins Wine Mono 10.4.1. Wine Mono is a replacement for .NET Framework 4.8.1 and earlier; it is not a universal replacement for modern .NET. The standalone Wine Mono GitHub releases page currently identifies 11.2.0 as its latest tagged MSI release. Separately, Wine 11.16's release notes describe an updated Mono engine at 11.3.0; do not confuse that bundled engine version with a separately published standalone MSI.

**Decision:** evaluate the verified standalone Wine Mono 11.2.0 MSI as a candidate with Wine 11.x, but first verify the exact published asset, signature/hash, and install behavior. Keep modern .NET Desktop runtimes separate from .NET Framework/Wine Mono. Do not silently replace the production MSI or claim WPF/WinForms parity from a successful runtime install.

### Direct3D 8–11: DXVK

DXVK translates Direct3D 8/9/10/11 to Vulkan. The Debian Trixie baseline resolves the distribution-managed DXVK 2.6 package line; the Wine 11/Forky candidate job actually installed `dxvk`, `dxvk-wine32`, and `dxvk-wine64` version `3.2+ds-1` together with Mesa Vulkan drivers `26.3.2-2`.

**Important upstream correction from Gemini's proposal:** DXVK 3.x is not accurately described by a generic Vulkan 1.3 minimum. Its current driver guidance requires Vulkan 1.4 (with a note for some older AMD GCN hardware) and specific Vulkan extensions/features, including depth-clip enable, maintenance5/6, load-store-op-none, robustness2, transform feedback, descriptor indexing, scalar block layout, 8/16/64-bit integer types, and at least 256 bytes of push constants. Wine 10.1 or newer is needed for winevulkan support. The 2.x Trixie baseline and 3.x candidate therefore need different capability profiles.

**Decision:** retain the Trixie DXVK 2.6 path, and test the Forky DXVK 3.2 candidate separately. Gate each DXVK generation on its own runtime/driver requirements, record the selected physical device and its extensions/features, and preserve a WineD3D fallback only when the application's graphics requirements allow it. A successful D3D10 render without a backend log is not proof that DXVK was used. The Wine 11 candidate currently has this exact D3D10 evidence gap on both architectures; diagnostic capture has been added without weakening the assertion.

### Direct3D 12: VKD3D-Proton

VKD3D-Proton implements Direct3D 12 on Vulkan and shares DXGI implementation with DXVK. Its upstream requirements include Vulkan 1.3, at least 1,000,000 update-after-bind descriptors for each supported descriptor type other than uniform buffers, the descriptor-indexing feature set, `samplerMirrorClampToEdge`, `shaderDrawParameters`, `VK_EXT_robustness2`, and `VK_KHR_push_descriptor`; current driver guidance is hardware- and vendor-dependent.

**Confirmed repository gap:** `NexaRuntimeManager.host_supports_vulkan_13()` currently runs `vulkaninfo --summary` and checks only whether any reported physical device has API version 1.3 or newer. `host_supports_dxvk()` and the runtime inventory build on that result. This does not prove the device exposes VKD3D-Proton's required extensions, feature bits, or descriptor-indexing capacities; it can therefore overstate D3D12 readiness and does not bind the result to the GPU selected for a workload.

**Decision:** a simple Vulkan-version check is not a sufficient D3D12 capability verdict. NexaCompat must distinguish:
- Vulkan API version and physical-device identity.
- Required Vulkan device extensions.
- Required feature bits queried through the physical-device feature chain.
- Descriptor-indexing capacities, including the relevant update-after-bind descriptor limits.
- DXVK shared DXGI path availability and the actual DXVK runtime version.
- The GPU chosen for the application.
- A real D3D12 fixture passing on this exact driver/runtime/device tuple.

The first implementation step should be a small, reviewed Vulkan capability probe using the Vulkan API's physical-device properties/features/extensions queries, with bounded JSON output and unit-testable parsing. Do not rely on `vulkaninfo --json` until the exact packaged command is verified; output format and JSON support must not be assumed. A result from one GPU must not silently authorize a different GPU. Unsupported hardware should select an honest fallback only when the app's requirements permit it. Never report D3D12 as available solely because Vulkan 1.3 or the VKD3D-Proton files are present.

### UMU and Proton

UMU supports explicit `WINEPREFIX`, `PROTONPATH`, `GAMEID`, `STORE`, and runtime update control. UMU's documentation explains that Proton builds are designed for the Steam Linux Runtime; choosing a random system Proton directory can violate those runtime assumptions.

**Decision:** keep UMU internal to the single NexaCompat experience. Record the actual Proton build, Steam Linux Runtime build, UMU version, prefix identity, game metadata revision, and environment allowlist for every test. The production baseline currently pins the UMU launcher package, but the UMU-managed Proton runtime is not pinned as a complete product component. Runtime updates need a controlled candidate/rollback plan before becoming automatic.

### Kernel synchronization and NTSYNC

**Already implemented in NexaOS:** `desktop/nexaos-welcome/nexaos_ntsync.py` performs bounded, read-only host inspection of the running kernel release/config, `/sys/module/ntsync`, the type/owner of `/dev/ntsync`, and current-user read/write accessibility. `desktop/nexaos-welcome/nexaos_compatibility.py` includes that report in the existing single NexaCompat Runtime dialog. Unit tests cover built-in/module configurations, unavailable modules, missing/invalid device nodes, denied access, and the distinction between host availability and actual runtime use.

**Remaining integration gap:** the NTSYNC report is currently presented in the runtime diagnostics view; it is not yet part of the exact runtime identity attached to each compatibility test or app evidence record. Add the observed `NtsyncHostStatus` fields to test-run evidence (kernel release, kernel config state, module loaded, device accessible). Where the Wine/Proton runtime exposes a documented way to report whether NTSYNC was actually selected, record that separately. Do not infer runtime use from kernel version or device presence.

Wine 11.0 includes NTSYNC support, but do not infer that a machine supports it only from `uname -r` being 6.14 or newer. The driver may be absent, disabled, unavailable in a container, or inaccessible to the user. Missing or inaccessible device must leave Wine's normal synchronization path available; it must not block launching an otherwise compatible application. NexaOS must not load the module, change device permissions, create device nodes, or upgrade the kernel automatically.

## 4. Compatibility domains that need full, explicit coverage

| Domain | Current direction | Required expansion |
|---|---|---|
| Win32 / NT / NTDLL | PE imports + project-owned fixtures | Broader versioned API/function tests; runtime dynamic import traces; WOW64 differences |
| Shell, COM, common controls/dialogs | Existing fixtures and PE family hints | COM activation/registration, shell namespace, dialogs, accessibility, per-user vs machine registry views |
| Services and administration | Limited service and system compatibility work | SCM lifecycle, service accounts/permissions, Task Scheduler, Event Log, WMI, PDH/performance counters, Group Policy and policy-backed APIs |
| Registry and filesystem | Prefix-based Wine registry/filesystem | WOW64 views, ACL/permissions mapping, junctions/reparse points, file locking, case handling, long paths, installer rollback |
| Networking/security APIs | Winsock, WinHTTP/WinINet, crypto/TLS tests | More protocol/TLS versions, Schannel, CNG/NCrypt, DPAPI, certificate stores, proxy behavior, firewall boundaries |
| .NET | Wine Mono plus detected modern runtimes | Legacy .NET Framework, modern .NET Desktop, WPF/WinForms, COM interop, native hosting and runtime roll-forward |
| Media/audio/input | API fixtures and device discovery | Real playback/capture, codecs, Media Foundation, WASAPI, DirectSound, MIDI, XInput, Raw Input, HID and controller tests |
| Graphics | DXVK and VKD3D-Proton paths | D3D8–12, DXGI edge cases, shader compilers, Vulkan feature gating, multi-GPU and older-GPU fallbacks |
| Installation/update | EXE/MSI paths and dependency setup | Bootstrapper chains, repair/modify/uninstall, reboot requests, per-user installs, offline prerequisites, app self-updaters |
| Gaming services | Steam/UMU integration | Store launch/authentication/entitlement flows, overlays, controller focus, cloud saves, anti-cheat publisher states |
| Enterprise/modern apps | PE/runtime profile support | WebView2, Edge WebView runtime, MSIX/AppX boundary research, UWP/WinRT dependencies, Windows App SDK and packaged identity |

The table is a research and test scope, not a statement that these APIs are already fully implemented.

## 5. Security and anti-cheat boundaries

A Wine prefix isolates Windows registry/filesystem state; it is not an operating-system security sandbox. The existing normal Wine path runs with the logged-in user's permissions. UMU/pressure-vessel's default container also exposes the user's home directory, so it must not be treated as a private per-application host-filesystem boundary. Before broad external installer testing, NexaOS needs a carefully reviewed isolation boundary for untrusted installers and applications, with explicit host file, network, D-Bus, device, GPU, and audio permissions. Keep the production desktop UX simple; the security mechanism should be managed internally. Do not blindly wrap every Proton launch in a second container: preserve Steam Linux Runtime integration and validate device/graphics/audio handoff with the selected runtime.

Publisher-controlled anti-cheat is a special boundary. Valve's Steamworks documentation says EAC requires publisher-side Linux-client enablement and an activated Linux module; BattlEye requires title-specific configuration. Valve also states kernel-space anti-cheat is not currently supported by Proton. NexaOS may support publisher-approved user-mode integrations, but must not bypass anti-cheat, spoof platform identity, tamper with DRM, or load unsupported Windows kernel drivers.

## 6. Current real-application evidence and gaps

The Debian Trixie Wine 10.0 / DXVK 2.6 baseline fixture run reported 82 total, 78 passed, 4 skipped, and 0 failed. Its broader real-application section ended with 10 passed, 2 skipped, and 2 failed: a LibreOffice Calc CSV import dialog flow and a VS Code visible-window/GUI flow in the 64-bit WoW64 lane. KeePass was skipped because that path requires .NET Framework 4.5 or later and the lane provisions Wine Mono rather than Microsoft .NET Framework. The first full Wine 11.0 / Forky / DXVK 3.2 candidate run reported 82 total, 76 passed, 4 skipped, and 2 failed; both failures were D3D10 backend-log verification gaps on x86 and x64 after the rendering fixtures emitted their success markers. That does not prove DXVK was active, so the tests remain failed pending loader/log diagnostics. These results must remain visible in the support matrix.

**Decision:** do not describe the baseline as universally compatible. Reproduce failures with saved logs and exact application/runtime identities, then compare candidate versions against the same tests.

## 7. Implementation sequence

1. **Evidence contract:** keep Python PE family labels and Rust evidence families in parity; expose a strict, bounded assessment bridge. (This branch starts this work.)
2. **Runtime identity:** obtain exact Wine, Proton, UMU, SLR, DXVK, VKD3D-Proton, Wine Mono, architecture, and driver identities. No evidence is reusable across a different target.
3. **Evidence generation:** have each fixture emit machine-readable results tied to a runtime build, API/function family, architecture, test ID, and reproducible log/artifact reference. A family is not “available” merely because one sample passes.
4. **Evidence-backed launch diagnostics:** pass PE-derived requirement profiles and exact runtime identity through the assessment bridge. Show covered/partial/blocked/unverified reasons. Missing evidence remains unknown; diagnostic state must not weaken the current safe launch policy.
5. **Version candidate matrix:** run Wine 11 and Wine 12 RC2 candidates, newer Wine Mono, DXVK 3.2.1, and compatible VKD3D-Proton builds against the same full regression suite. Promote only after broad application tests and rollback evidence.
6. **Dependency and system API expansion:** prioritize .NET, WebView2, Media Foundation, COM, services, scheduled tasks, event log, WMI, security/crypto, registry and filesystem gaps based on PE imports plus actual runtime traces.
7. **Isolation and reliability:** add a reviewed sandbox boundary, per-app resource policy, runtime repair/update/rollback, offline component cache, integrity verification, and recovery tests.
8. **Hardware and developer validation:** test low-end Intel hardware, AMD/NVIDIA/Intel graphics paths, Wayland/X11, old and new applications, and real VM installs before release claims.

## 8. Acceptance criteria for compatibility claims

Every result must identify:
- Application name, exact version/build, installer SHA-256, installed executable SHA-256.
- Runtime backend and exact version/build (Wine or Proton), UMU and Steam Linux Runtime versions when used.
- Prefix architecture, Windows version setting, and prefix configuration.
- GPU model, kernel, graphics driver, Vulkan API version, extensions/features, DXVK/VKD3D versions.
- Dependency/installer state, API requirements and dynamic-load observations.
- Install, first launch, representative workflows, responsiveness, audio/input/network where relevant, update/repair, clean close, and uninstall status.
- Reproducible logs/artifacts with no unsupported “pass” inference.

A support claim is scoped to this exact tuple. A green smoke test is not blanket compatibility.

## 9. Upstream references reviewed

- Wine status and current releases: https://www.winehq.org/
- Wine 11.0 release: https://www.winehq.org/news/2026011301
- Wine 12.0-rc2 announcement and bug fixes: https://list.winehq.org/hyperkitty/list/wine-releases%40list.winehq.org/message/45TBDIAW45RNXGIAB74KYUBFG3HNM5PO/
- Wine Mono scope and source: https://github.com/wine-mono/wine-mono
- Wine Mono releases: https://github.com/wine-mono/wine-mono/releases
- DXVK release history: https://github.com/doitsujin/dxvk/releases
- VKD3D-Proton requirements and usage: https://github.com/HansKristian-Work/vkd3d-proton
- UMU CLI and environment variables: https://github.com/Open-Wine-Components/umu-launcher/blob/main/docs/umu.1.scd
- UMU/Proton Steam Linux Runtime FAQ: https://github.com/Open-Wine-Components/umu-launcher/wiki/Frequently-asked-questions-%28FAQ%29
- Valve's Proton and anti-cheat publisher requirements: https://partner.steamgames.com/doc/steamhardware/proton
