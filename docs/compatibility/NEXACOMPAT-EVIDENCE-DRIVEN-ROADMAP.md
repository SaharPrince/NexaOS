# NexaCompat — evidence-driven full-compatibility research and implementation roadmap

**Research baseline:** PR #37 production branch at `115ee6534d11965e1b2d9271401dd344680c30fe`  
**Research date:** 2026-12-18  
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

As of 2026-12-18, Wine 11.0 is the latest stable major release and Wine 12.0-rc2 is the current release candidate. Wine 11.0 includes NTSYNC support and the newer WoW64 implementation; Wine 12.0-rc2 is the selected source candidate for this branch. Do not infer that its release-candidate status means it fixes the current NexaOS application failures.

**Decision:** keep the Debian Trixie Wine 10.0 production baseline unchanged. Maintain the Debian Forky Wine 11.0 packaged candidate as a full-stack comparison, and add a source-built Wine-Staging 12.0-rc2 candidate using immutable source identities:
- Upstream Wine 12.0-rc2 commit: `a2dbe4e6354dfa797077a08d9674ddd274530a98`.
- Wine-Staging `v12.0-rc2` commit: `dc3d298800f5e78ab6f44b0ab8c2f1da93473216`; its `staging/upstream-commit` must match the Wine commit above.
- Apply the complete patch series with the Wine-Staging project's `staging/patchinstall.py DESTDIR=<wine-tree> --all`. The official 12.0-rc2 announcement describes 283 Staging patches; this is a candidate patch set, not an assertion that every patch improves application compatibility.
- Build the multi-architecture PE configuration with `--enable-archs=i386,x86_64` and test x86 and x64 applications from one 64-bit Unix prefix. This is the newer WoW64 model; it must not be combined with `--enable-win64`.
- Keep the source build and pinned Forky graphics dependencies in an isolated CI workflow. No candidate binaries or packages enter the production Trixie image.

Compare x86 and x64, WoW64, MSI lifecycle, .NET, crypto, XML, GUI behavior, Direct3D, real applications, clean shutdown, and performance. A one-feature CNG smoke is not sufficient to promote a runtime. Do not import Debian testing/Sid packages into the production Trixie image merely to get a newer version. Record the associated DXVK/VKD3D and other system package versions in the candidate result: a newer distro suite changes more than Wine alone, so its full-stack result must not be misrepresented as a single-variable Wine-only comparison.

### Wine Mono and .NET

The runtime currently pins Wine Mono 10.4.1. Wine Mono is a replacement for .NET Framework 4.8.1 and earlier; it is not a universal replacement for modern .NET. The standalone Wine Mono GitHub releases page currently identifies 11.2.0 as its latest tagged MSI release. Separately, Wine 11.16's release notes describe an updated Mono engine at 11.3.0; do not confuse that bundled engine version with a separately published standalone MSI.

**Decision:** evaluate the verified standalone Wine Mono 11.2.0 MSI as a candidate with Wine 11.x, but first verify the exact published asset, signature/hash, and install behavior. Keep modern .NET Desktop runtimes separate from .NET Framework/Wine Mono. Do not silently replace the production MSI or claim WPF/WinForms parity from a successful runtime install.

### Direct3D 8–11: DXVK

DXVK translates Direct3D 8/9/10/11 to Vulkan. The Debian Trixie baseline resolves the distribution-managed DXVK 2.6 package line; the Wine 11/Forky candidate job actually installed `dxvk`, `dxvk-wine32`, and `dxvk-wine64` version `3.2+ds-1` together with Mesa Vulkan drivers `26.3.2-2`.

**Important upstream correction from Gemini's proposal:** DXVK 3.x is not accurately described by a generic Vulkan 1.3 minimum. Its current driver guidance requires Vulkan 1.4 (with a note for some older AMD GCN hardware) and specific Vulkan extensions/features, including depth-clip enable, maintenance5/6, load-store-op-none, robustness2, transform feedback, descriptor indexing, scalar block layout, 8/16/64-bit integer types, and at least 256 bytes of push constants. Wine 10.1 or newer is needed for winevulkan support. The 2.x Trixie baseline and 3.x candidate therefore need different capability profiles.

**Decision:** retain the Trixie DXVK 2.6 path and test Forky DXVK 3.2 separately. Gate each generation on its own runtime/driver requirements, record the selected physical device and features, and preserve WineD3D fallback only where the application permits it. The Wine 11 run #595 D3D10 fixtures emitted their render/readback markers, loaded `d3d10core.dll`, `d3d11.dll`, and `dxgi.dll` as native modules, and created a D3D11 device through the D3D10 backend. The verifier nevertheless searched for the `DXVK:` version banner in the per-application log, although that banner and the D3D11 device trace were in Wine's captured process output while the per-app log held Vulkan device/driver/extension details. This branch now verifies both channels and all three native DLL loads. This corrects the evidence contract; it does not mark the previous failed run as a pass. The updated assertion still needs a new CI result.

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

### Latest completed full matrix: Windows compatibility run `50243864696`

The workflow is **overall failed**, because the Debian Trixie / Wine 10.0 baseline's real-application stage still has two failures. Do not describe the complete matrix as green. Several independent candidate and integration jobs did pass.

**Debian Forky / Wine 11.0 / DXVK 3.2 candidate** — job `154962770614` passed:
- Project-owned fixtures: 82 total, 78 passed, 4 skipped, 0 failed.
- Real-application checks: 15 total, 12 passed, 3 skipped, 0 failed.
- VS Code 1.151.0 GUI editor startup and document interaction passed in both the normal DirectComposition arm and the `--disable-direct-composition` arm.
- LibreOffice 26.8.3 blank Calc sheet and CSV import workflows passed. The CSV main window became responsive 406 ms after the Text Import dialog was accepted.
- 7-Zip 26.06, Notepad++ 8.9.9.1, SumatraPDF 3.6.1, Firefox stable, LibreOffice Writer/Calc, and OpenTTD 15.3 passed their exercised workflows.
- The x86 applications 7-Zip, Notepad++, SumatraPDF, and OpenTTD also passed in the same 64-bit WoW64 prefix.
- Three checks were skipped: Chrome because its moving download URL did not provide a pinned SHA-256; KeePass because Microsoft .NET Framework 4.5+ was not provisioned; and Calc XLSX export because the headless export did not produce a file before timeout. XLSX export remains unverified.

**Debian Trixie / Wine 10.0 / DXVK 2.6 baseline** — job `154962770773` failed only in real-app checks:
- Project-owned fixtures: 82 total, 78 passed, 4 skipped, 0 failed. The corrected dual-format D3D10 verifier passed against the Trixie DXVK 2.6 logs.
- Real-application checks: 14 total, 10 passed, 2 skipped, 2 failed.
- LibreOffice Calc blank-sheet GUI startup, visible-window detection, responsiveness, and close passed after removing the conflicting `--nodefault` option from the `--calc` command.
- The Calc CSV workflow remains a confirmed failure on Trixie. The Text Import modal was visible and foregrounded; the helper sent both Enter key events; the modal then closed and the main `SALFRAME` window became visible. However, the main window did not respond to `WM_NULL` during the 15,010 ms check (44 attempts, last error 1460), while `soffice.bin` remained alive. This is an application responsiveness failure after import acceptance, not a missing-window or missing-input event.
- VS Code 1.151.0 still failed to produce a visible editor window. Its process tree remained alive. The normal and `--disable-direct-composition` arms did not restore the editor. `Code.exe` SHA-256: `39ed7e2a1dd2b0fe610b7880c2f8a642c2a0f170c4acc0a5b8d6d2144d3b6d9c`.
- Chrome and KeePass remain skipped for the reasons above.

**Other jobs in the same matrix**: Wine 11 extended-CNG, UMU-managed Proton smoke, Rust checks, and desktop no-ISO validation all passed. No ISO was produced.

### Interpretation and decisions

The Wine 11/Forky candidate is a substantial compatibility improvement in the tested matrix: it passed the VS Code GUI A/B, Calc CSV responsiveness, and exercised x86 applications. However, this is not a controlled Wine-only version comparison. The candidate also changes the Debian release and graphics/runtime package stack (Forky/DXVK 3.2 versus Trixie/DXVK 2.6). The results establish that the *candidate stack* works for these tests, not that Wine 11 alone caused the improvements. Keep Trixie/Wine 10 as the production baseline until a more controlled comparison and broader evidence support a promotion decision.

The D3D10 verifier now accepts both observed DXVK log generations while retaining cross-channel checks for a numeric DXVK version, device/driver/extensions, D3D10 adapter/device markers, and native `d3d10core.dll`, `d3d11.dll`, and `dxgi.dll` loads. Trixie passing these checks confirms the earlier failure was an evidence-parser mismatch, not a reported D3D10 render failure.

A separate source-built Wine-Staging 12.0-rc2 / new-WoW64 candidate is still building in workflow `50243785485`. It has not completed and contributes no pass evidence yet.

**Decision:** retain exact per-app outcomes and runtime identities. Do not label the baseline universally compatible, do not attribute Forky results to Wine version alone, and do not promote a candidate runtime or change production defaults on the strength of this matrix alone.

## 7. Implementation sequence

1. **Evidence contract:** keep Python PE family labels and Rust evidence families in parity; expose a strict, bounded assessment bridge. (This branch starts this work.)
2. **Runtime identity:** obtain exact Wine, Proton, UMU, SLR, DXVK, VKD3D-Proton, Wine Mono, architecture, and driver identities. No evidence is reusable across a different target.
3. **Evidence generation:** have each fixture emit machine-readable results tied to a runtime build, API/function family, architecture, test ID, and reproducible log/artifact reference. A family is not “available” merely because one sample passes.
4. **Evidence-backed launch diagnostics:** pass PE-derived requirement profiles and exact runtime identity through the assessment bridge. Show covered/partial/blocked/unverified reasons. Missing evidence remains unknown; diagnostic state must not weaken the current safe launch policy.
5. **Version candidate matrix:** compare the Debian Wine 11 packaged lane and source-built Wine-Staging 12.0-rc2/new-WoW64 lane using the same full fixture and real-app suite. Evaluate newer Wine Mono, DXVK and VKD3D-Proton separately. Promote only after broad application tests, exact runtime identity, and rollback evidence.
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

- Wine 11.0 release: https://www.winehq.org/news/2026011301
- Wine 11.0 release: https://www.winehq.org/news/2026011301
- Wine 12.0-rc2 announcement and bug fixes: https://list.winehq.org/hyperkitty/list/wine-releases%40list.winehq.org/message/45TBDIAW45RNXGIAB74KYUBFG3HNM5PO/
- Wine Mono scope and source: https://github.com/wine-mono/wine-mono
- Wine Mono releases: https://github.com/wine-mono/wine-mono/releases
- DXVK release history: https://github.com/doitsujin/dxvk/releases
- VKD3D-Proton requirements and usage: https://github.com/HansKristian-Work/vkd3d-proton
- UMU CLI and environment variables: https://github.com/Open-Wine-Components/umu-launcher/blob/main/docs/umu.1.scd
- UMU/Proton Steam Linux Runtime FAQ: https://github.com/Open-Wine-Components/umu-launcher/wiki/Frequently-asked-questions-%28FAQ%29
- Valve's Proton and anti-cheat publisher requirements: https://partner.steamgames.com/doc/steamhardware/proton


## 10. Unified Windows runner update (December 18, 2026)

Registered UMU games and built-in known game profiles now enter the same
profile-driven NexaCompat path as explicit `category = "game"` profiles.
The generated game profile selects Proton 11.0-3 via UMU, requires WoW64,
and pins the complete SHA-256-verified Proton bundle for both prefix
initialization and application launch. Desktop applications continue to
select Wine 11 through the Rust profile policy. No separate game launcher or
store has been added.

Publisher enablement is not a user-editable registry property. The UI no
longer presents publisher-enabled status as a choice; older registry records
containing that value remain readable but are downgraded to
`publisher_enablement_required` unless an exact trusted title profile
supplies publisher evidence. Games without trusted title-specific metadata
are treated as anti-cheat unknown even when a local record says
`not_required`, and fail closed. The bridge preserves the effective,
most-restrictive anti-cheat decision.

One runtime manager instance is shared across planning and launch. After a
full Proton bundle SHA-256 verification, later lookups re-check the root-owned
manifest identity and every payload's type, owner, permissions, inode, size,
mtime, and ctime before reusing the digest result. Changed file metadata
invalidates the cache and triggers a full hash pass.

**Remaining boundaries:** runtime inventory is still collected by the
NexaOS package-verified desktop detector rather than owned by the NexaCompat
daemon; the next service integration must move that trust boundary. The
current inventory also does not expose Vulkan device-local memory budgets, so
automatic low-VRAM integrated-GPU detection and automatic descriptor-heap
fallback remain unclaimed. A profile may explicitly request
`no_descriptor_heap`. This update does not rebuild or replace an ISO.
