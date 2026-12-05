# Initial Wine and Proton compatibility integration

## Scope

The first compatibility slice uses maintained upstream components instead of
creating a private Wine or Proton fork:

- Debian 13 Trixie's packaged Wine runtime, with amd64 and i386 loaders.
- Winetricks for user-requested, per-prefix runtime components.
- Debian's Steam installer and Steam device integration.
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

NexaOS Welcome includes a Windows Compatibility view. It detects the installed
Wine and Steam launchers and looks for Proton installations in Steam's standard
per-user locations, including `compatibilitytools.d`. It can open only the
package-managed Steam client. The separate Compatibility Test Lab runs only
the fixed NexaOS-owned fixture suite and does not accept arbitrary executable
paths.

The Wine Prefix Manager creates, lists, configures, repairs, resets, and removes
NexaOS-managed 32-bit and 64-bit prefixes under a private per-user data directory.
Its Configure action opens the packaged `winecfg` interface for the selected ready
prefix, including the settings exposed by the installed Wine build for Windows
version, graphics, drives, audio, and DLL/library behavior. The manager launches
only the system Wine configuration utility, not user-provided Windows applications.

The Compatibility Test Lab has no file picker and runs only the sixteen
project-owned, image-installed fixture binaries through the fixed runner.
Compatibility packaging and testing can progress independently of general
application launch; normal desktop launch of arbitrary Windows programs
remains disabled. No unknown installers are used as compatibility probes.

## Repeatable Wine validation

`scripts/build-wine-compatibility-fixtures.sh` compiles project-owned 32-bit
and 64-bit Windows PE test programs with MinGW-w64 on the image-builder or CI
host. The live image contains only the ten resulting fixture binaries, not the
compiler toolchain. `scripts/run-wine-compatibility-fixtures.sh` runs the fixed
fixture list from `/usr/share/nexaos/compat-tests` in separate temporary Wine
prefixes on a private Xvfb display. The CI workflow stages the fixtures in that
same fixed location before invoking the runner as an unprivileged user; the
desktop lab invokes the same runner from the installed image. The suite
currently checks:

- Basic executable startup and clean process exit.
- Win32 temporary-file create, write, seek, read, compare, and delete.
- HKCU registry key/value create, query, validation, and cleanup.
- Thread creation and event-based synchronization.
- Child-process creation and exit-status propagation.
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
- Direct3D 11 device creation, render-target clear, staging-resource copy, and
  pixel readback when Wine and the active OpenGL renderer expose that capability.
- A managed .NET Framework 4.x fixture that exercises managed file I/O, HKCU
  registry access, and thread synchronization. The image builder compiles the
  managed assemblies with Debian's `mono-mcs`; that compiler is not installed
  in the final image. The runner installs Wine Mono into each temporary prefix
  only when a root-owned system Wine Mono MSI is present. Otherwise it reports
  the .NET test as **SKIP**, not as a pass.

The GitHub Actions job runs these applications inside a disposable Debian
Trixie container as an unprivileged CI user. On the desktop, the lab uses
user-owned temporary prefixes and a private virtual X server, and removes its
temporary cache when the run finishes. The fixtures use temporary files and a
dedicated test registry key, make no network requests, and do not access
personal data or third-party software.

This test suite measures only the listed APIs and Wine build. A skipped .NET
test means no system Wine Mono runtime payload was available; it does not mean
managed applications are supported. The Direct3D tests cover only the explicit
D3D9 and D3D11 operations above. They do not prove D3D10/12, broad game
compatibility, anti-cheat support, or compatibility on physical GPUs. Those
require separate project-owned fixtures and hardware-specific evidence.

## Proton and graphics caveats

Steam downloads the selected Proton version after the user enables Steam Play.
Proton uses Wine plus additional components; graphics translation depends on
the GPU, Mesa or vendor driver, Vulkan support, and the selected Proton build.
The first Direct3D tests exercise Wine's built-in wined3d path and do not
require installing DXVK or another Vulkan translation layer. Older integrated
GPUs may lack a supported Vulkan path, and a successful virtual-display smoke
test is not evidence that a game will render correctly on physical hardware.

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
- Optional managed .NET Framework fixture build and Wine Mono runtime detection.

Still required before normal Windows app launch:
- Reviewed per-application process/filesystem isolation and descriptor hygiene.
- Runtime verification of namespaces, mounts, seccomp, Landlock, and resource
  controls.
- Application lifecycle, prefix ownership, per-app data boundaries, logs, and
  failure cleanup.
- Proton/game testing on physical GPUs and supported driver combinations.
