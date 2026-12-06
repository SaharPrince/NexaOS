# Initial Wine and Proton compatibility integration

## Scope

The first compatibility slice uses maintained upstream components instead of
creating a private Wine or Proton fork:

- Debian 13 Trixie's packaged Wine runtime, with amd64 and i386 loaders.
- Winetricks for user-requested, per-prefix runtime components.
- Debian's Steam installer and Steam device integration; Steam manages the Proton versions it downloads.
- Debian's Lutris client for supported non-Steam game libraries and upstream runner integrations.
- Mesa Vulkan libraries for both architectures where available.
- Proton is acquired, selected, and updated by the official Steam client. NexaOS
  does not bundle or silently replace Valve's Proton distribution.

The desktop image enables Debian's `main`, `contrib`, `non-free`, and
`non-free-firmware` archive areas because Winetricks and Steam are in
`contrib`. Package entries such as `wine32:i386` let live-build discover and
enable the required foreign architecture automatically; no shell command is
embedded in the generated package list. Steam-managed Proton remains
account-scoped: Steam downloads compatibility tools into the logged-in user's
Steam library.

## Desktop integration

NexaOS Welcome includes a Windows Compatibility view. It detects Wine, Steam,
Lutris, and Proton installations in Steam's standard per-user locations,
including `compatibilitytools.d`. It can open only the package-managed Steam
and Lutris clients.

The Windows Applications manager has an automatic setup path. The user chooses
an EXE/MSI installer once; NexaOS allocates a unique, dedicated 64-bit prefix,
initializes it, runs the installer, waits for it to finish, scans bounded common
Windows application installation locations without following symlinks, ranks
likely application entry points, registers the selected executable, and offers
to launch it. The user does not manually create a prefix, select it for each
operation, or browse for the installed executable afterwards. When multiple
executables are plausible, NexaOS asks the user to confirm the main entry point;
when no common entry point is found, it retains the ready prefix for recovery
instead of deleting application data. A manual prefix and executable workflow
remains available for unusual installers and custom paths.

The manager also opens Wine's uninstaller and configuration tools. Its
**Windows components (Winetricks)** action opens the upstream Winetricks GUI
with the selected prefix in `WINEPREFIX`, so supported redistributables,
fonts, DLLs, and configuration verbs can be installed using Winetricks' own
catalog and license prompts. NexaOS does not bundle third-party DLL files or
maintain a parallel installer catalog. It passes paths as individual process
arguments and never builds shell command strings. Users can create separate
32-bit and 64-bit prefixes; the automatic path defaults to 64-bit because many
32-bit applications run in a 64-bit Wine environment. A prefix is not a
security sandbox: Windows applications currently run with the logged-in Linux
user's permissions. Per-application filesystem and process isolation remains a
later security-hardening milestone.

Installer license, account, activation, and other publisher-specific prompts
remain interactive when the installer requires them. These cannot be accepted
or bypassed by NexaOS on the user's behalf.

Steam downloads and updates Proton for Steam-managed games. Lutris is the
upstream game-library manager for supported non-Steam sources and runner
configurations. NexaOS does not fork either project or replace their installers,
store clients, update mechanisms, or game-specific configuration logic.

The separate Compatibility Test Lab still runs only the fixed NexaOS-owned
fixture suite and does not accept arbitrary executable paths.

The Wine Prefix Manager creates, lists, configures, repairs, resets, and removes
NexaOS-managed 32-bit and 64-bit prefixes under a private per-user data directory.
Its Configure action opens the packaged `winecfg` interface for the selected ready
prefix, including the settings exposed by the installed Wine build for Windows
version, graphics, drives, audio, and DLL/library behavior. The manager launches
only the system Wine configuration utility, not user-provided Windows applications.

The Compatibility Test Lab has no file picker and runs only the twenty-six
project-owned PE fixture binaries and two fixed, project-owned MSI packages
through the fixed runner.
The fixed Compatibility Test Lab remains separate from the normal Windows
Applications manager. CI uses only fixed, checksum-pinned real-app fixtures;
desktop users choose their own installers and applications explicitly in the
Windows Applications manager.

## Repeatable Wine validation

### Real Windows application smoke tests (CI-only)

The Windows-compatibility workflow stages three real upstream applications after
verifying pinned SHA-256 digests. These binaries are not included in the live
image, desktop launcher, or user's Wine prefixes.

- **7-Zip 26.06:** official x86 and x64 installers run silently in the matching
  disposable prefixes. The installed Windows 7z.exe creates a 7z archive,
  tests its integrity, extracts it, and the runner compares extracted bytes
  with the original file.
- **Notepad++ 8.9.9.1:** official x86 and x64 installers are SHA-256 verified
  and run silently into dedicated folders in the matching Wine prefixes. This
  release links its Scintilla editor component into Notepad++.exe, so the
  smoke test does not require a separate SciLexer.dll. A project-owned Windows
  helper starts the installed editor, opens a known text document, verifies a
  visible window owned by that process whose title contains the document name,
  sends WM_CLOSE, and checks that the editor exits cleanly.
- **SumatraPDF 3.6.1:** official x86 and x64 portable ZIP releases are
  SHA-256-verified and extracted only inside the matching disposable Wine
  prefixes. The runner disables update checks, opens a fixed one-page PDF
  fixture, verifies a visible document window, sends WM_CLOSE, and checks for
  clean shutdown. This tests document-open GUI behavior, not full PDF
  rendering fidelity.

These add six real-application checks: three applications across x86 and x64.
All executions remain inside disposable Wine prefixes, Xvfb, and the
unprivileged CI account. The fixed downloader accepts no caller-provided URL or
executable path, and app payloads are not shipped in the ISO. This is
representative application evidence, not a claim of universal Windows
software compatibility. The desktop Compatibility Test Lab continues to run
only NexaOS-owned fixtures unless CI explicitly stages the app payload.


`scripts/build-wine-compatibility-fixtures.sh` compiles project-owned 32-bit
and 64-bit Windows PE test programs with MinGW-w64, managed assemblies with
`mono-mcs`, and two minimal MSI packages with Debian's `wixl` on the
image-builder or CI host. The final image does not contain those compilers or
the MSI authoring tool. The image builder and CI also download the Wine Mono 10.4.1
installer and verify its pinned SHA-256 before staging it at
`/usr/share/wine/mono/wine-mono-10.4.1-x86.msi`. The live image contains twenty-six project-owned PE test programs, two fixed
GUI helper binaries, two MSI package fixtures, and this runtime installer, not
the compiler or MSI authoring toolchain. `scripts/run-wine-compatibility-fixtures.sh`
runs the fixed fixture list from `/usr/share/nexaos/compat-tests` in separate
temporary Wine prefixes on a private Xvfb display; it installs Wine Mono into
those temporary prefixes only. The CI workflow stages the same runtime and
fixtures before invoking the runner as an unprivileged user; the desktop lab
invokes the same runner from the installed image. The twenty-six project-owned
PE test programs and two MSI packages produce thirty-four baseline runtime
checks across the two architectures. The two fixed GUI helper binaries support
the additional CI-only application checks. The fixed one-page PDF is an input
fixture for the SumatraPDF smoke test. The CI suite adds six real-app checks to
the thirty-four project-owned runtime checks. The desktop runner, without
CI-only app payloads, records six explicit skips for this layer while still
running the thirty-four baseline checks. The suite currently checks:

Anti-cheat game compatibility is a separate target area and is not enabled by
this initial Wine/Proton packaging slice. Its publisher-approval rules, title
catalogue, test requirements, and dedicated gaming boot profile are documented
in [ANTI-CHEAT-COMPATIBILITY-ROADMAP.md](ANTI-CHEAT-COMPATIBILITY-ROADMAP.md).

- Windows Installer lifecycle using two project-owned x86/x64 MSI packages.
  Each package contains only a fixed text marker file and has no custom actions
  or executable payloads. The runner installs the matching package with
  `msiexec`, verifies the installed marker content, deletes that installed
  marker, and repairs it with `msiexec /i` plus `REINSTALL=ALL` and
  `REINSTALLMODE=amus`. This exercises the package-based repair engine while
  avoiding Wine's currently incomplete `/f` command-line dispatch: its
  ProductCode branch is unfinished, and its package-path branch passes the
  package path to an API that expects a ProductCode. The runner verifies the
  marker is restored with the expected content, uninstalls by ProductCode, and
  verifies that the marker file is removed from the disposable prefix. It does
  not claim validation of Wine's `/f` switch itself.
- Basic executable startup and clean process exit.
- Win32 temporary-file create, write, seek, read, compare, and delete.
- HKCU registry key/value create, query, validation, and cleanup.
- Thread creation and event-based synchronization.
- Child-process creation and exit-status propagation.
- WinSock 2.2 TCP socket creation, bind/listen/connect/accept, and two-way
  payload verification over IPv4 loopback only; no external host is contacted.
- GUI window creation, visibility, message-loop shutdown, standard edit and
  button controls, button notification delivery, and common-controls list-view
  column/item insertion and retrieval.
- GDI device-context and bitmap creation, object selection/cleanup, rectangle and
  line drawing, font selection, Unicode text measurement/rendering, and pixel
  read/write round-tripping.
- Shell and COM behavior: legacy and known-folder app-data discovery, COM
  apartment initialization, Windows Shell Link creation, persistence, reload,
  and target-path verification.
- Direct3D 9 device creation, render-target clear, off-screen readback, pixel
  verification, and presentation in both 32-bit and 64-bit Wine prefixes.
- Direct3D 10 device creation, render-target clear, staging-resource copy,
  and pixel readback when the active Wine graphics backend exposes the capability.
- Direct3D 11 device creation, off-screen render-target setup, runtime HLSL
  compilation through `d3dcompiler_47.dll`, vertex/pixel shader creation and
  binding, vertex-buffer/input-layout setup, triangle draw, staging-resource
  copy, and pixel verification. It intentionally avoids a window and DXGI
  swap-chain so core rendering is independent of X11, display EDID, and
  headless CI presentation support. The fixture uses Shader Model 4.0 to
  exercise a programmable pipeline without implying compatibility with every
  modern HLSL feature.
- Direct3D 12 through VKD3D-Proton 3.2: D3D12 device/direct queue and command
  list creation, target resource/RTV creation, clear, resource transition,
  texture-to-readback copy, fence synchronization, and pixel verification.
  This off-screen test does not claim shader/PSO, DXR, swap-chain or game support.
- WinMM audio API discovery: waveform input/output device counts, device
  capability queries when devices exist, and multimedia timer capabilities.
  A zero input/output device count is accepted as a legitimate headless result;
  this does not validate audio playback, recording quality, latency, or routing.
- COM/OLE Automation behavior: COM apartment initialization, BSTR allocation,
  VARIANT string-to-integer conversion, SAFEARRAY element write/read, and an
  in-memory IStream write/seek/read round-trip.
- A managed .NET Framework 4.x fixture that exercises managed file I/O, HKCU
  registry access, and thread synchronization. The image builder compiles the
  managed assemblies with Debian's `mono-mcs`; that compiler is not installed
  in the final image. The image builder and CI fetch the official Wine Mono
  10.4.1 x86 MSI from the
  [Wine Mono 10.4.1 release](https://github.com/wine-mono/wine-mono/releases/tag/wine-mono-10.4.1)
  and verify its pinned SHA-256
  `071f4b2887e1c97a11d791ff3d65be9429eed6dec4c2708888bfd546ba358e23`.
  The verified 85,504,000-byte installer is staged at
  `/usr/share/wine/mono/wine-mono-10.4.1-x86.msi`. The lab installs it only
  into its own temporary 32-bit and 64-bit Wine prefixes before running the
  managed fixture; it does not modify the user's managed prefixes. This
  exercises selected .NET Framework 4.x APIs, not modern .NET 6/7/8+.
- The image and CI stage official VKD3D-Proton 3.2 release files from
  `https://github.com/HansKristian-Work/vkd3d-proton/releases/tag/v3.2` and
  verify archive SHA-256
  `48c7bec7ce0846d045d97998a66a9d1a34bc7643ef6dae75a3cb81e810d08d9b`.
  The release includes x86/x64 `d3d12.dll` and `d3d12core.dll`. The lab
  copies x64 DLLs directly into `system32` and x86 DLLs into `syswow64` for
  disposable 64-bit Wine prefixes (or x86 into `system32` for 32-bit prefixes),
  then sets and verifies native DLL overrides. This avoids Wine path
  discovery/redirection ambiguity. Steam-managed Proton and user Wine prefixes
  remain untouched. VKD3D-Proton shares DXGI with DXVK 2.1+.
- VKD3D-Proton 3.2 requires Vulkan 1.3 and additional device features including
  descriptor-indexing limits, `VK_EXT_robustness2`, `VK_KHR_push_descriptor`,
  `samplerMirrorClampToEdge`, and `shaderDrawParameters`. Vulkan 1.3 alone is
  insufficient. Explicit upstream missing-feature diagnostics are capability
  skips; other runtime failures remain failures. Hardware support must be
  established on the target device/driver before claiming D3D12 compatibility.
- When `dxvk-setup` and a Vulkan 1.3-or-newer device are available, the runner
  installs Debian's packaged DXVK into the disposable prefix after baseline
  WineD3D and .NET checks, then re-runs the D3D9, D3D10-core, and D3D11 off-screen render/readback
  fixtures. Each re-run must emit the fixture's pixel-verification marker and
  create the corresponding per-API DXVK log containing DXVK's startup marker.
  This prevents a WineD3D pass from being misreported as a DXVK pass. The
  DXVK suite covers D3D9, D3D10, and D3D11 in both architectures. Debian's
  DXVK 2.6+ds-1 does not ship the D3D10 front-end DLLs; its D3D10 path is
  provided through `d3d10core.dll` alongside `d3d11.dll` and `dxgi.dll`.
  The owned D3D10 fixture therefore resolves `CreateDXGIFactory` from
  `dxgi.dll`, enumerates an adapter, and calls the documented
  `D3D10CoreCreateDevice` export from `d3d10core.dll` directly. It has no
  static import on `d3d10.dll`, so it tests the actual DXVK D3D10 core path
  without relying on the missing front-end. DXVK routes this core through its
  D3D11 implementation, whose per-process startup log is named
  `<fixture>_d3d11.log`; the runner checks that exact log for the `DXVK:`
  startup marker when the fixture is labelled D3D10. In the baseline prefix,
  Wine supplies the same core entry point.
  Missing Vulkan prerequisites produce explicit skips; an attempted DXVK test
  that fails to render or produce its DXVK log is a failure.

The Windows-compatibility CI job installs Debian Trixie's `wixl` build tool,
DXVK packages for both architectures, Mesa Vulkan drivers, the Vulkan loader,
and Vulkan tools. `wixl` is used only to author the fixed test packages and
is not added to the desktop image.
It sets `NEXAOS_REQUIRE_DXVK=1`, so CI fails rather than silently skipping if
the required DXVK/Vulkan test environment is unavailable. DXVK is not added
to the default desktop package list in this step; no ISO build is triggered.


The GitHub Actions job runs these applications inside a disposable Debian
Trixie container as an unprivileged CI user. On the desktop, the lab uses
user-owned temporary prefixes and a private virtual X server, and removes its
temporary cache when the run finishes. The project-owned fixtures use temporary files and a dedicated test registry
key. The WinSock fixture communicates only over the IPv4 loopback interface and
makes no external network requests. The project-owned fixtures do not access
personal data or third-party software; third-party application executions are
limited to the fixed, checksum-pinned CI-only smoke tests described above.

This test suite measures only the listed APIs and Wine build. A skipped .NET
test means the pinned Wine Mono payload was unavailable and does not mean
managed applications are supported. Passing the managed fixture is evidence
only for the APIs it exercises, not all .NET Framework versions or modern .NET.
The Direct3D tests cover only the explicit D3D9 and D3D10-core operations, the basic D3D11 Shader Model 4.0 pipeline, and the limited D3D12 command/resource/readback path above.
The HLSL fixture does not cover all modern shader-language features, and the D3D12 fixture does not compile shader pipelines or present a swap-chain. The tests do not prove broad game compatibility, anti-cheat support, full
audio playback/recording, or compatibility on physical GPUs. Those require
separate project-owned fixtures and hardware-specific evidence.

## Proton and graphics caveats

Steam downloads the selected Proton version after the user enables Steam Play.
Proton uses Wine plus additional components; graphics translation depends on
the GPU, Mesa or vendor driver, Vulkan support, and the selected Proton build.
The baseline Direct3D tests exercise Wine's built-in wined3d path. The
optional DXVK checks run separately in disposable prefixes and verify both
rendering/readback and the presence of DXVK's own API logs. Steam-managed Proton
maintains its own DXVK components; these tests cover Debian's standalone DXVK
integration with plain Wine. DXVK 2.6 needs a Vulkan 1.3-capable driver. Older
integrated GPUs may lack a supported Vulkan path, and a successful virtual-
display smoke test is not evidence that a game will render correctly on
physical hardware. The runner does not change the user's managed prefixes.

NexaOS only reports compatibility that has actually been tested. Anti-cheat
support is restricted to vendor- and publisher-approved configurations. No
anti-cheat bypass, protected-process tampering, or unsandboxed production
fallback is permitted.

## Current implementation boundary

Implemented by this slice:
- Wine and Steam package selection in the Debian 13 live image.
- i386 package architecture and 32-bit graphics libraries for Steam/Wine.
- Windows Compatibility status UI and Proton installation discovery.
- NexaOS-managed Wine prefix lifecycle and UI.
- Project-owned 32-bit and 64-bit Wine API, GUI, GDI, Shell/COM, and Direct3D
  9 smoke applications.
- Optional Direct3D 11 rendering/readback capability checks.
- Optional VKD3D-Proton 3.2 D3D12 command/resource/readback checks in
  disposable x86/x64 Wine prefixes when required Vulkan features are available.
- Optional managed .NET Framework fixture build and Wine Mono runtime detection.
- Optional DXVK-backed Direct3D 9/10/11 render/readback checks with DXVK log
  verification in isolated 32-bit and 64-bit prefixes when Vulkan 1.3+ is
  available; CI requires these checks rather than allowing an implicit skip.
- WinMM audio device discovery and multimedia timer API checks.
- CI-only x86/x64 real-application smoke checks for 7-Zip, Notepad++, and SumatraPDF.
- COM/OLE Automation VARIANT, BSTR, SAFEARRAY, and IStream round-trip checks.
- WinSock 2.2 local-loopback TCP client/server round-trip checks in both architectures.
- Windows Installer install/uninstall lifecycle checks for project-owned x86/x64 MSI packages.

Still required for mature production hardening and broader compatibility:
- Per-application process/filesystem isolation and descriptor hygiene.
- Runtime verification of namespaces, mounts, seccomp, Landlock, and resource
  controls, without breaking Wine/Proton behavior or publisher requirements.
- Application lifecycle, prefix ownership, per-app data boundaries, diagnostics,
  crash recovery, and failure cleanup.
- Proton and game testing on physical GPUs and supported driver combinations.
- Publisher-approved anti-cheat integration and per-title verification. No
  community catalogue result or desktop launch test substitutes for that evidence.
