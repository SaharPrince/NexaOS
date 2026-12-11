# NexaOS Welcome

The first graphical NexaOS desktop application for the Debian 13 + LXQt preview.

## Included in this prototype

- A compact Qt 6 welcome hub exposed through the LXQt application menu.
- A home-confined file browser with folder navigation, hidden-file toggle, folder-first sorting, bounded directory listings, and a narrowly scoped **New folder** operation.
- Appearance, display, keyboard/mouse, and system-settings shortcuts.
- A Windows Applications manager exposed directly from Welcome. Its default flow selects an EXE/MSI installer, prepares the fixed Wine/DXVK runtime from configured signed Debian repositories when required, verifies and repairs the pinned Wine Mono 10.4.1, VKD3D-Proton 3.2, and UMU 1.4.4 components through a fixed root-owned helper, creates a dedicated prefix, installs verified Wine Mono, discovers the installed executable, registers it, and offers one-click launch. Manual prefix operations remain available only as an advanced recovery function inside the manager.
- Per-prefix Wine configuration, uninstaller, and upstream Winetricks component management.
- NexaCompat's single Windows-workload policy and internal runtime inventory. The runtime status view reports verified Wine, DXVK/Vulkan packages, Wine Mono, VKD3D-Proton, and UMU components. Before launch, the read-only PE inspector detects executable architecture and statically imported Direct3D libraries. The planner prefers Wine when it satisfies the profile and selects UMU/Proton when Wine lacks a required graphics path and UMU can supply it. UMU is called with the selected private `WINEPREFIX`, a neutral `GAMEID=0`, and the documented `umu-run ""` prefix initialization step; UMU manages its Proton runtime. Static imports are hints only; applications can load APIs dynamically. Desktop installs and launches use the canonical `windows_application` plan; older workload labels are accepted only as compatibility aliases. There are no separate Steam/Lutris launcher controls, game-library UI, or anti-cheat game catalogue in Welcome.
- A Compatibility Test Lab that runs only the NexaOS-owned 32-bit and 64-bit Windows fixture suite.
- A headless self-test mode used by CI to construct the UI and verify the file browser and Compatibility Test Lab entry point.

## Security boundary

- Settings utilities are started only through a fixed allowlist of absolute system executable paths and passed as argument arrays to subprocess.Popen.
- The built-in browser starts in the logged-in user's canonical home folder and refuses navigation outside that root. It walks directories with descriptor-relative O_NOFOLLOW opens, does not follow symbolic links, and caps each visible listing at 1,000 entries.
- No shell is invoked; application paths and installer paths are passed as separate process arguments.
- The browser does not open, modify, rename, delete, copy, move, or execute existing files. Double-clicking a folder navigates; selecting a regular file only shows a status message; a .exe selection uses the preview-only Rust controller.
- The sole write operation is creating a new child folder in the current directory. The name must be one valid path component; creation is descriptor-relative, does not follow symbolic links, and never overwrites an existing item.
- The Compatibility Test Lab has no file picker or caller-supplied executable or installer path. It runs only NexaOS-owned PE fixtures and two fixed MSI packages from a system fixture directory.
- The automatic Windows application setup asks the user to select an installer and confirm the operation, then creates a dedicated prefix, initializes Wine, runs the installer, scans common installation locations, registers the likely main executable, and offers to launch it. License, account, activation, and publisher-specific prompts remain interactive when the installer requires them. Programs run with the logged-in user's normal Linux permissions; a Wine prefix is not a sandbox. Per-application isolation is a later hardening milestone.
- No file association is registered for .exe files.
- The Python browser calls a fixed, unprivileged Rust controller helper using bounded JSON, a structured argument array, closed inherited file descriptors, and a short timeout. The helper remains preview-only and never starts a process.
- Before launching a registered application, the runner calls the root-owned `nexa-inspect` helper through `nexaos_app_inspector.py` with a bounded, read-only JSON request. The helper inspects static PE imports only and explicitly reports `NOT_ATTEMPTED`; it never executes the Windows file. Detected x64 executables are not launched from a 32-bit prefix. A missing static Direct3D import does not prove that the program will never load Direct3D dynamically.
- The Windows app runner calls the fixed NexaCompat policy CLI using a bounded, versioned JSON request. Runtime preparation uses an allowlisted package manifest, fixed absolute package-manager paths, `pkexec` authorization, and a post-repair check of every required component. A root-owned repair helper accepts only the identifiers `wine-mono`, `vkd3d-proton`, and `umu`; it invokes checksum-pinned upstream fetchers and verifies the installed artifacts. Neither the manager nor helper accepts arbitrary package names, URLs, filesystem destinations, shell commands, or environment overrides. Missing, malformed, blocked, or timed-out plans fail closed. The policy CLI plans only and never starts the selected Windows program.
- Lab runs use disposable Wine prefixes under `/tmp`, a private virtual X display, and remove temporary data when finished. They do not use the user's managed Wine prefixes.
- Normal app launches do not elevate privileges. Runtime repair requests administrator authorization only when a required package or pinned upstream component is missing or fails verification. It changes only the fixed compatibility package manifest and three allowlisted upstream runtime components; it does not change security policy.

## Build

The live image installs Debian's python3 and python3-pyqt6 packages. The canonical application modules are staged by scripts/build-live-image.sh into the live-build chroot overlay and launched by the NexaOS Welcome desktop entry.

Run the non-interactive UI smoke test on a system with PyQt6 installed:

```sh
QT_QPA_PLATFORM=offscreen python3 desktop/nexaos-welcome/nexaos_welcome.py --self-test
```

This is an early graphical integration slice, not a complete custom desktop shell, installer, or guarantee of broad Windows compatibility. Windows applications and games are treated as the same Windows workload. Wine, UMU/Proton, DXVK, and VKD3D-Proton are internal runtime components selected by NexaCompat.

## Planned desktop work

The graphical task manager is specified separately in [NCE-006C](../../docs/milestones/NCE-006C-task-manager.md). Its first stage is read-only process and performance monitoring; process termination is explicitly excluded until a separate safety review.


## Read-only task manager (NCE-006C.1)

The NexaOS Task Manager is an on-demand Qt application opened from NexaOS Welcome and the desktop application menu. Its first stage reads bounded Linux procfs summaries to show process names, PIDs, owners, CPU usage, resident memory, state, and basic system CPU/memory/swap information.

- Sampling runs only while the task-manager window is visible and stops when it is hidden, minimized, or closed.
- Process filtering uses the in-memory snapshot; it does not rescan procfs for each keystroke.
- The collector caps process enumeration and record sizes, handles processes disappearing during reads, and does not read command lines, environment variables, process memory, credentials, or browser data.
- The NexaOS Task Manager is read-only: it has no kill, suspend, priority, startup, or service controls.
- The existing Debian QPS utility remains a separate upstream application in the preview image and appears as **QPS Process Monitor**. It retains upstream process controls and runs with the current user's privileges; the NexaOS read-only guarantee applies only to the separate NexaOS Task Manager.
- Resource use must still be measured on a documented low-memory physical device before making performance claims.


## Wine Prefix Manager

NexaOS creates and manages its application prefixes automatically as part of Windows program setup. Prefixes are stored in the logged-in user's private data directory and identified by a validated ownership marker. Wine initializes the normal prefix with system `wineboot`; when graphics policy selects UMU/Proton, UMU initializes Proton's runtime state against that same explicit `WINEPREFIX` before the application is started. Prefix data is not a security sandbox. Advanced prefix recovery remains available inside the Windows Applications manager.

## Optional Windows VM fallback

The Windows Applications window also exposes a single optional **Windows VM /
RemoteApp** workflow. It uses only a user-supplied Windows ISO with an explicit
license attestation; NexaOS does not download, bundle, or validate a Windows
license. The host needs KVM, QEMU, libvirt session support, `qemu-img`,
`passt`, `swtpm`, FreeRDP 3, and `virt-viewer`. The conservative host gate
requires at least 6 GiB currently available RAM, 88 GiB free storage, and four
logical CPU threads. These tools are not installed in the default image.
The default 4 GiB guest allocation and 80 GiB fully preallocated disk are
intended for capable hardware, not low-memory laptops.

The VM path uses UEFI Secure Boot, TPM 2.0, a private per-user disk, and
loopback-only RDP forwarding. RemoteApp requires an appropriately licensed
Windows RDS/VDI host that has actually published the selected alias. The UI
does not configure RDS roles or licensing. NLA and certificate
trust-on-first-use are required; passwords travel through FreeRDP's stdin
argument channel and are not stored by NexaOS. Clipboard redirection is off
by default.

This fallback is for ordinary desktop applications with no declared
Direct3D 8–12 or anti-cheat requirement. Unknown anti-cheat, publisher-gated
games, kernel-mode anti-cheat, and declared Direct3D workloads are blocked
before the RDP login. A successful host check or remote login is not proof
that the selected app works.

## Wine and Proton compatibility

The desktop image includes Debian Wine with 32-bit support, Winetricks, the required i386 graphics userspace packages, and the pinned UMU launcher package. Wine Mono and VKD3D-Proton are staged from checksum-pinned upstream releases. NexaCompat verifies the staged Mono MSI, VKD3D-Proton payload, and installed UMU package version. UMU provisions its managed Proton/Steam Linux Runtime distribution as required; its active runtime build is not currently pinned by NexaOS, so runtime build identity must be recorded in compatibility evidence. Steam remains an upstream account/entitlement dependency for Steam-owned software, not a separate NexaOS game launcher. Lutris is not packaged or exposed.

The image build compiles project-owned 32-bit and 64-bit PE fixtures and two
minimal x86/x64 MSI packages on the build host; MinGW, Mono C#, and the Wixl MSI
authoring tool are not installed on the desktop. The MSI packages contain only
a text marker file and no custom actions or executable payloads. It also includes the pinned
Wine Mono 10.4.1 installer (SHA-256 verified) so the Compatibility Test Lab
can install the Windows .NET Framework runtime into disposable test prefixes,
without changing the user's managed prefixes. The lab runs the fixtures
through Wine on a private Xvfb display. It also installs and uninstalls the
fixed MSI fixture in disposable 32-bit and 64-bit prefixes, verifying
installation, missing-file repair, and uninstall cleanup. The suite checks Direct3D 9 and
optionally Direct3D 10/11 render/readback in both architectures. When the
packaged DXVK setup tool and a Vulkan 1.3+ device are available, it also runs
owned D3D9/10/11 fixtures through DXVK in disposable prefixes and requires
matching DXVK logs. WinMM audio-device discovery and multimedia timer APIs are
tested, but actual audio playback and recording require separate hardware
testing. A separate COM/OLE fixture checks BSTR/VARIANT conversion, SAFEARRAY
access, and IStream read/write/seek round-tripping. The managed fixture tests
only selected .NET Framework 4.x APIs; this is not broad application/game
compatibility. The Welcome hub still does not launch arbitrary EXE files.

See [the Wine/Proton integration notes](../../docs/compatibility/WINE-PROTON-INITIAL-INTEGRATION.md).
