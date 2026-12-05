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
`contrib`. The image adds i386 as a foreign architecture before refreshing
package indexes and installing 32-bit packages. Steam-managed Proton remains
account-scoped: Steam downloads compatibility tools into the logged-in user's
Steam library.

## Desktop integration

NexaOS Welcome includes a Windows Compatibility view. It detects the installed
Wine and Steam launchers and looks for Proton installations in Steam's standard
per-user locations, including `compatibilitytools.d`. It can open only the
package-managed Steam client. Detection does not execute Proton or any
user-selected Windows executable.

The existing .exe preview remains non-executing. Compatibility packaging and
testing can progress before the full NexaOS application-isolation milestone,
but normal desktop launch of arbitrary Windows programs remains disabled until
a minimum reviewed execution boundary is available. This is not a plan to
discover security defects on the host after running unknown installers.

## Repeatable Wine validation

`scripts/test-wine-compatibility.sh` compiles two project-owned console
programs into 64-bit and 32-bit PE files using MinGW-w64. It creates temporary
Wine prefixes and checks that both programs execute and return the expected
marker. The GitHub Actions job runs the test inside a disposable Debian Trixie
container as an unprivileged CI user. The fixture makes no network requests,
does not access user data, and is not a third-party application.

This smoke test proves only that the tested Wine packages can start two small
console programs. It does not prove GUI, .NET, installer, Direct3D, anti-cheat,
or game compatibility. Those require a versioned application test matrix and
hardware-specific evidence.

## Proton and graphics caveats

Steam downloads the selected Proton version after the user enables Steam Play.
Proton uses Wine plus additional components; graphics translation depends on
the GPU, Mesa or vendor driver, Vulkan support, and the selected Proton build.
Older integrated GPUs may lack a supported Vulkan path, and a successful Wine
smoke test is not evidence that a game will render correctly.

NexaOS only reports compatibility that has actually been tested. Anti-cheat
support is restricted to vendor- and publisher-approved configurations. No
anti-cheat bypass, protected-process tampering, or unsandboxed production
fallback is permitted.

## Current implementation boundary

Implemented by this slice:
- Wine and Steam package selection in the Debian 13 live image.
- i386 package architecture and 32-bit graphics libraries for Steam/Wine.
- Windows Compatibility status UI and Proton installation discovery.
- 32-bit and 64-bit Wine smoke tests in CI.

Still required before normal Windows app launch:
- Reviewed per-application process/filesystem isolation and descriptor hygiene.
- Runtime verification of namespaces, mounts, seccomp, Landlock, and resource
  controls.
- Application lifecycle, prefix ownership, per-app data boundaries, logs, and
  failure cleanup.
- Proton/game testing on physical GPUs and supported driver combinations.
