# NexaCompat: unified Windows compatibility platform

## Product direction

NexaCompat is the single general-purpose Windows compatibility platform
presented by NexaOS. Its purpose is to make existing third-party Windows
applications and games run as reliably as possible through one compatibility
control plane. NexaOS does not develop games, distribute game content, or
build title-specific game features. Every Windows executable is handled as one workload type. Apps and games
exercise the same Windows APIs, runtimes, graphics translation, device
interfaces, and system services; NexaCompat does not need separate product
categories or user-facing game management.

Users should not need to choose between separate Wine, Proton, DXVK, VKD3D,
Winetricks, or separate launcher workflows. Those mature upstream components remain
replaceable internal execution adapters, while NexaCompat owns detection,
selection, compatibility policy, provisioning, diagnostics, and evidence.

NexaCompat does not pretend that a new user interface is a replacement for the
Windows API implementation and graphics runtimes maintained by upstream
projects. Reimplementing those components before delivering useful
compatibility would duplicate decades of work and delay real compatibility.

## Architecture

1. **NexaCompat API and policy core** — workload profiles, runtime inventory,
   backend selection, graphics requirements, compatibility evidence, launch
   policy, per-app environment and lifecycle.
2. **Runtime adapter manager** — installs, updates, verifies, and invokes
   internal runtime components using trusted OS package sources or verified
   upstream releases. Components are not exposed as separate products in the
   NexaOS UI.
3. **Windows application runtime** — delegates Windows API compatibility to a
   Wine-family implementation behind a stable NexaCompat adapter.
4. **Optional Proton handoff** — when a Windows workload requires Proton,
   NexaCompat can delegate internally to a verified Steam-managed Proton tool
   or UMU. This is runtime integration only; NexaOS does not implement games,
   game content, game stores, game launchers, or title-specific gameplay features.
5. **Graphics translation** — automatically chooses a verified available path:
   WineD3D's legacy Direct3D 8 path, DXVK for Direct3D 9/10/11,
   VKD3D-Proton for Direct3D 12, or WineD3D for other appropriate workloads.
   GPU and driver capability checks are mandatory. The owned x86/x64 Direct3D 8
   fixture resolves d3d8.dll with LoadLibraryW/GetProcAddress, then validates
   device creation, clear, surface copy, pixel readback, and presentation
   through WineD3D; it is not a DXVK test.
6. **Compatibility intelligence** — exact application/game identifiers,
   version/build, architecture, runtime build, GPU/driver, required components,
   anti-cheat state, test evidence, source URL, and last verification date.
7. **One compatibility experience** — one Windows-workload registration and
   execution path, automatic setup, diagnostics, recovery, and clear
   evidence-based support status. NexaOS does not build a game launcher,
   game library, store, or title-specific gameplay features.

The read-only `nexa-inspect` binary provides PE architecture, ordinary import,
and delay-load import metadata through `nexaos_app_inspector.py`. Before a
registered program launches, NexaOS checks the PE machine type and looks for
Direct3D 8–12 libraries in both PE import tables. A detected Direct3D 8 import
requests the legacy Direct3D 8–11 policy path; the owned x86/x64 test fixture
exercises Direct3D 8 rendering through WineD3D; detected Direct3D 9/10/11
imports request the Direct3D 9–11 policy path; a detected Direct3D 12 import requests
VKD3D-Proton.
An x64 executable cannot be launched from a 32-bit prefix. The helper uses a
fixed executable path, an absolute selected-file path, bounded input/output,
and a timeout; its report must explicitly state `NOT_ATTEMPTED`.

These observations are compatibility hints, not a complete API trace. Windows
programs can load graphics libraries dynamically (for example through
LoadLibrary/GetProcAddress) or use other APIs; an absent ordinary or delay-load
import is not proof that a graphics runtime is unnecessary. The Compatibility
Test Lab verifies module-load observability on a controlled x86/x64 fixture
using Wine `+loaddll` with a 1 MiB output cap and 45-second timeout. This is not
a general runtime trace of arbitrary applications or individual API calls.
Exact support still requires running the program and collecting versioned test
evidence on relevant hardware.

The same read-only inspector maps known Visual C++ redistributable DLL imports
to runtime families and checks whether each imported DLL is present in the
application directory or the architecture-correct selected Wine prefix
directory. It uses bounded, case-insensitive directory lookup and rejects
symlinked or unsafe prefix/file paths. The result is attached to the launch
diagnostics, not treated as a guarantee or automatic install instruction.
Missing DLL imports do not yet trigger provisioning: app-local dependencies,
dynamic loading, package provenance, and post-install behavior require separate
verification. Runtime installers must not be guessed from import names; the
future resolver needs a reviewed publisher-sourced manifest, pinned hashes,
architecture mapping, explicit authorization, and rollback.


The Rust policy crate in `engine/nexa-compat` exposes a bounded, versioned
JSON planner command and one canonical `windows_application` workload type.
Backend selection is capability-aware: it evaluates available graphics paths
before choosing Wine or UMU/Proton, rather than choosing Wine unconditionally
and then reporting a false graphics failure.
Legacy workload strings deserialize to that same type during migration.

The read-only PE inspector also derives an API-family dependency profile from
ordinary and delay-load DLL imports. Recognized families include the NT and
Win32 bases, GUI/GDI/GDI+, shell and COM, XML services (MSXML), WebView2 loader,
Direct3D/DXGI, Media Foundation, sockets and HTTP, CryptoAPI, CNG, DPAPI,
Schannel, Windows Installer, .NET, audio, services, registry, printing, and
accessibility. The profile records the imported DLLs behind each family; it is
an import-table hint, not proof that an API is called. In particular,
WebView2Loader.dll is the application-side loader library, not proof that the
Edge WebView2 runtime is installed in the prefix. These new subsystem labels
are diagnostics only: they do not select a native override or run an upstream
installer recipe.
Unknown imports remain in the complete import list, and dynamic
LoadLibrary/GetProcAddress dependencies still require runtime observation.

The PE inspector's lower-level resolver also understands the Windows API Set
namespace v6. A caller supplies the schema blob and importing module name;
NexaOS validates the schema's bounded binary layout and redirects API-set
contracts to the correct importer-specific or default host before resolving
exports from the caller-supplied module catalogue. Missing mappings fail
closed. This currently produces an offline, module-relative resolution plan;
it does not yet acquire the schema from the selected Wine/Proton process or
perform live module loading and IAT writes.

The nexa-compat assess-profile command evaluates supplied API-family evidence
against an exact runtime name, runtime version, and architecture. Evidence for
other runtime builds or architectures is excluded. Missing evidence, duplicate
matching records, unknown states, or evidence without a reference remain
unverified; partial support stays partial and an unavailable required family
blocks the profile. The desktop launch diagnostics retain and display the
static import-family hints without presenting them as a compatibility
certification.

NexaOS Welcome calls the fixed system helper through
`nexaos_compat_runtime.py` before installing or launching a registered
Windows program. Internal adapters are selected from the detected inventory;
missing, invalid, timed-out, or blocked plans fail closed. The helper itself
never starts a program.

`nexaos_runtime_manager.py` checks a fixed amd64/i386 Wine, DXVK, Vulkan,
`curl`, and `zstd` package manifest. If packages are missing, it requests
administrator authorization through `pkexec`, uses fixed absolute APT/dpkg
commands and configured signed repositories, and verifies the installed
package state before continuing.

The root-owned `nexaos-runtime-repair` helper restores only three pinned
upstream components: Wine Mono 10.4.1, VKD3D-Proton 3.2, and UMU 1.4.4-1. It
accepts only fixed component identifiers, calls the existing release fetchers,
checks their pinned SHA-256 values and package metadata, installs the verified
UMU Debian package with APT, and then lets the unprivileged runtime manager
re-check artifact ownership, paths, file completeness, and Wine Mono hash.
The helper cannot accept arbitrary URLs, package names, paths, or shell
commands. A repair failure or incomplete post-repair check blocks the Windows
program launch.

This is pinned-component repair, not yet a complete runtime lifecycle system.
Automatic component version upgrades, atomic updates/rollback, offline cache
policy, architecture expansion beyond amd64+i386, and profile-specific
dependency resolution remain follow-up work.

The runtime detector verifies the exact installed UMU package and the
fixed root-owned `umu-run` executable before including UMU in the direct
adapter inventory. When Wine cannot satisfy a declared graphics requirement
but UMU/Proton can, the policy selects UMU. The desktop runner supplies the
selected private prefix through `WINEPREFIX`, uses neutral `GAMEID=0` so it
does not apply an unrelated title-specific Proton fix, and runs the documented
empty-executable prefix initialization step before installation or launch.
UMU manages its Proton and Steam Linux Runtime distribution. That managed
Proton build is currently updated by UMU rather than pinned to a NexaOS
release; the active build identity must therefore be captured in reproducible
compatibility evidence. These are internal execution components, not separate
user-facing launcher products. Any per-title anti-cheat fact remains
evidence-driven and requires publisher confirmation where applicable.

## Optional Windows VM host preflight
## Managed Windows guest and RemoteApp path

The optional VM integration now creates a per-user libvirt guest through
`qemu:///session`. It uses a user-supplied Windows installation ISO and
requires an explicit confirmation that the user has the right to install and
use that media. The created disk and profile metadata are held beneath a
private 0700 directory in the user's home and are not shared with other users.
The guest is configured with UEFI Secure Boot, enrolled Secure Boot keys,
TPM 2.0 via the per-guest `swtpm` emulator, a bounded CPU/memory allocation,
and a fully preallocated qcow2 disk. NexaOS does not download or redistribute
Windows installation media and does not store guest credentials.

The guest network uses libvirt's `passt` userspace backend with an explicit
TCP forward bound to `127.0.0.1` only. The RDP listener is therefore not
published on the LAN or the public network. The installation console is
opened with `virt-viewer` using the same unprivileged session connection.
No host folder sharing, clipboard forwarding, USB passthrough, or host-device
passthrough is enabled by default. The guest installer and initial Windows
configuration remain user-controlled; the user must install a Windows edition
that can host incoming Remote Desktop connections, enable NLA, and configure
the intended application service.

The RemoteApp client requires FreeRDP 3's `/args-from:stdin` channel. Username,
password, and domain arguments are sent over a private stdin pipe rather than
being placed in the process command line. NLA is mandatory and certificate
trust uses explicit trust-on-first-use; certificate verification cannot be
disabled. RDP clipboard and file-clipboard redirection are explicitly disabled
by default. The only accepted RemoteApp target is a restricted server-published
alias of the form `||Alias`; arbitrary command lines and paths are rejected.
The guest must publish the application using a Windows edition and Remote
Desktop Services configuration that is properly licensed. Ordinary RDP
authentication does not prove that a particular RemoteApp alias is published
or that the application works.

The Rust policy planner exposes the VM as an internal backend only after the
caller reports an authenticated guest session. It is eligible only for
workloads with no declared Direct3D requirement and an explicit
`not_required` anti-cheat policy. It is never considered for unknown,
publisher-enabled, EAC, or kernel-mode anti-cheat states, and it cannot satisfy
Direct3D 8–12 workloads. A successful RDP login is a launch prerequisite, not
a compatibility certification. Per-title tests remain necessary.

This integration is optional and is not added to the default desktop package
set. A host that lacks KVM, QEMU, libvirt session support, `qemu-img`,
`passt`, `swtpm`, FreeRDP 3, or `virt-viewer`, or that falls below the
resource bounds, cannot create a managed guest. The host preflight reserves
88 GiB of free space for the default 80 GiB fully preallocated disk plus
headroom. This is not a substitute for ongoing storage monitoring.


The read-only host preflight checks the KVM device, fixed-name QEMU/libvirt
tools, an existing per-user libvirt socket, FreeRDP 3, available memory, free
storage, and logical CPU capacity. It also queries the active `qemu:///session`
daemon version rather than trusting only the local `virsh` client version.
The passt network backend used for loopback-only RDP forwarding requires
libvirt 9.0.0 or newer; an unknown or older daemon version blocks VM guest
creation before disk allocation. The host thresholds are conservative
screening values (6 GiB available memory, 88 GiB free storage, and four
logical CPU threads); they are not universal Windows requirements or a
performance guarantee. The optional host tools are not included in the
default NexaOS image and are not installed automatically.

The VM manager uses a user-provided ISO and records an explicit user
attestation that the user has the right to install and use it. NexaOS does
not verify Windows license entitlement or inspect the ISO to certify the
edition. The guest is created with its disk first in the boot order and the
installer ISO as fallback. After Windows setup, `finish_installation()`
ejects the ISO from the live and persistent guest configuration so future
reboots use the installed disk; the original ISO file is not deleted.

A published RemoteApp alias must actually exist in the guest's appropriately
licensed Microsoft Remote Desktop Services/VDI deployment. Publishing a
RemoteApp is a Windows-side deployment action; a regular desktop installation
or successful RDP login alone does not create a published app. Microsoft
documents RemoteApp publishing as part of an RDS collection and provides
management commands to create and enumerate published applications.

There is an important OS distinction: Microsoft's current supported-configuration
guidance lists Windows Server 2016, 2019, and 2022 as operating systems that can
serve RemoteApp, RD Gateway, and RD Web Access. Windows 10/11 Pro and Enterprise
are listed as PCs that RDP clients may connect to, not as supported RemoteApp
hosts. Therefore the individual-app adapter requires a supported Windows Server
RDS deployment with RD Session Host, the app published into the collection,
an active compatible RDS licensing server, and valid per-user or per-device
RDS CALs. A standard Windows 10/11 Pro/Enterprise guest may provide a full
desktop RDP session, but it is not treated as a RemoteApp provider by NexaCompat.
The guest must also accept incoming RDP connections, support Network Level
Authentication, and present a certificate the user explicitly trusts.
Windows Home is not supported as an incoming RDP host. NexaOS does not install
Windows RDS roles, create RDS collections, issue RDS Client Access Licenses,
or bypass Windows or application licensing.

The managed guest has bounded CPU/memory allocations, a fully preallocated
qcow2 disk, UEFI Secure Boot, and a TPM 2.0 emulator. Its network is
user-mode `passt` with an explicit RDP forwarding port bound to
`127.0.0.1`; the RDP listener is not exposed to the LAN or public network.
The installation console uses the same unprivileged `qemu:///session`
connection. Host folder sharing, clipboard forwarding, USB passthrough, and
host-device passthrough are absent by default. Guest credentials are not
saved by NexaOS.

The RemoteApp client requires FreeRDP 3's `/args-from:stdin` channel.
Username, password, and domain arguments go through the child process's
private stdin channel rather than its process command line. NLA is mandatory
and certificate trust requires explicit trust-on-first-use. Only a restricted
published alias of the form `||Alias` is accepted; arbitrary command lines and
paths are rejected. A launch plan is a prerequisite decision, not a claim that
the requested remote app exists or that it has passed compatibility testing.

The Rust policy planner exposes the VM as an internal backend only after the
caller reports an authenticated guest session. It is eligible only for
workloads with no declared Direct3D requirement and an explicit
`not_required` anti-cheat policy. Unknown, publisher-enabled, EAC, and
kernel-mode anti-cheat states are never routed to the VM. It cannot satisfy
Direct3D 8–12 workloads, and no VM mode is used to evade publisher or
virtualization restrictions. Per-title tests remain necessary.

A successful host preflight does not attest that the VM backend will run on a
particular machine. Guest creation also requires the full preallocated disk
plus headroom, enough currently available memory, enough logical CPUs, and
valid libvirt session support. This is not a substitute for an operating-system
security review, ongoing storage monitoring, or publisher approval.

Upstream references:
- QEMU security and least-privilege guidance:
  https://www.qemu.org/docs/master/system/security.html
- libvirt QEMU/KVM driver and per-user session connections:
  https://www.libvirt.org/drvqemu.html
- libvirt domain XML documents the passt backend as available since 9.0.0:
  https://www.libvirt.org/formatdomain
- libvirt virsh version reports the connected daemon version with --daemon:
  https://www.libvirt.org/manpages/virsh.html
- Microsoft: supported RemoteApp host operating systems and RDP client targets:
  https://learn.microsoft.com/windows-server/remote/remote-desktop-services/remotepc/remote-desktop-supported-config
- Microsoft: RDS client access license requirements and compatibility:
  https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/rds-client-access-license
- Microsoft: create an RDS collection and publish RemoteApp programs:
  https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/rds-create-collection
- Microsoft: RemoteApp publication command:
  https://learn.microsoft.com/en-us/powershell/module/rdmgmt/new-rdremoteapp
- FreeRDP: stdin argument-channel documentation:
  https://github.com/FreeRDP/FreeRDP/blob/master/client/common/cmdline.h

## Runtime selection policy

NexaCompat's runtime-status view performs a read-only NTSYNC host probe. It
checks the running kernel configuration when available, the sysfs module state,
and whether a root-owned character device at `/dev/ntsync` is accessible to
the current user. NTSYNC is optional and does not affect core runtime readiness.
The presence of the device does not prove that a selected Wine or Proton build
has engaged the kernel backend. NexaOS does not load the module, alter device
permissions, add a boot-time module rule, or upgrade the kernel automatically.
When NTSYNC is unavailable, the normal Wine/Proton synchronization fallback
remains in place.

There is one workload type: `windows_application`. The Rust policy core
evaluates the graphics requirement against each adapter and selects the first
adapter that can satisfy it: Wine first, then UMU/Proton. The desktop runner
supports the corresponding install and launch handoff. Wine remains preferred
when both adapters meet the requirement; UMU is not selected merely because
it is installed. A backend is an implementation detail and is never a
separate user setup workflow. Store-owned or library-owned handoffs are
legacy integration points only; do not expand them into NexaOS game-launcher,
store, or profile features.

The runtime inventory must be detected from actual installed, verified
components. A missing adapter is a missing prerequisite, not a reason to run a
random executable or silently switch to an untested engine. Runtime selection
will become profile- and capability-aware as verified evidence is added.

For Direct3D 9–11, prefer DXVK when installed and usable; WineD3D is an explicit
fallback. Direct3D 12 requires a usable VKD3D-Proton path. Selecting a graphics
path does not prove that a game renders correctly on a particular GPU. Runtime
and physical hardware tests must supply that evidence.

## Anti-cheat policy

Anti-cheat status is a per-title publisher/vendor fact, not a property that
NexaOS can make true by installing a library.

- User-mode anti-cheat is eligible only when the specific publisher/vendor has
  enabled and documented the Linux/Wine/Proton client module for that title.
- If publisher enablement is required or evidence is missing, NexaCompat must
  label the title as requiring verification/enablement and must not claim it is
  supported.
- A title requiring a Windows kernel-mode anti-cheat driver is blocked unless
  its publisher supplies a legitimate Linux-compatible implementation.
- No bypass, spoofing, tampering, protected-process manipulation, or unsupported
  kernel-driver loading is part of NexaCompat.

A passing EAC host preflight, a catalogue record, or a successful game launch
without a verified protected multiplayer session is not proof of anti-cheat
compatibility.

## Evidence and compatibility claims

Compatibility must be represented as evidence, not a generic working/not
working guess. Each test result should be keyed to the exact title/build and
include runtime version, architecture, graphics path, GPU/driver where
applicable, test environment, outcome, log/artifact reference, source, and
timestamp.

Use separate states for:
- not evaluated;
- launch prerequisites available;
- smoke test passed;
- physical-hardware test passed;
- publisher-confirmed anti-cheat support;
- known incompatibility.

A launch plan being ready is not a claim that a title passed any of these
tests. No app or game should be marked verified based on a test fixture or a
different title/version.

## Open-source and copyright compliance

NexaOS code is independently authored and licensed under the repository's MIT
license. External projects remain separately copyrighted and governed by
their own licenses and trademarks. Open source does not mean copyright-free.

NexaCompat may reuse, call, package, or modify an upstream project only after
recording and meeting its specific license, notices, source-offer, attribution,
trademark, and redistribution requirements. Review each submodule and bundled
component separately; a top-level license does not override subcomponent
licenses. Do not copy prose, screenshots, artwork, proprietary SDKs, game files,
or code from documentation. Use public technical facts and interface
specifications to produce independent implementation and summaries, cite
sources in project documentation, and preserve third-party notices. Do not
redistribute Steam client files or game content unless their terms explicitly
permit it.

The Valve Proton repository itself notes that its submodules and components
have their own license files and must be respected when distributing builds.
No NexaOS contribution will be made to the Proton or Wine upstream repositories
as part of this work; NexaCompat integration code is maintained in NexaOS.

## Delivery sequence — compatibility first, developer evaluation last

This is the controlling delivery order for NexaCompat and the Windows
compatibility experience. Developer or publisher evaluation packages must not
be sent during the early compatibility build. The NexaOS team completes and
validates the platform in the following order first.

### Stage 1 — build the complete integrated compatibility platform
- Complete the unified Windows-workload installer, runtime manager,
  profile service, graphics selection, dependency provisioning, updates,
  diagnostics, recovery, and lifecycle management.
- Integrate the necessary upstream Windows API and game runtime components
  behind NexaCompat adapters. Backends remain internal; users operate one
  NexaOS compatibility system.
- Cover legacy and current Windows applications and games, 32-bit and 64-bit
  software, installers, common frameworks, graphics APIs, input, audio,
  networking, launchers, and game services as far as technically supported.
- Add title-specific anti-cheat state and approved integration paths. Do not
  bypass anti-cheat, DRM, publisher controls, or license checks.
- Resolve compatibility defects discovered during real tests as part of this
  stage. Keep a versioned evidence matrix and do not treat a window opening as
  a successful application test.

### Stage 2 — comprehensive real-world compatibility validation
- Test genuine applications and games using permitted copies, legitimate
  accounts, publisher-approved configurations, and appropriate hardware.
- Cover clean install, first launch, core workflow/gameplay, save/load,
  graphics, audio, input/controllers, networking, updates, uninstall, and
  recovery.
- Test representative older and current releases, 32-bit and 64-bit software,
  and real supported graphics hardware.
- Record exact title/version, runtime profile, driver/GPU, settings, results,
  reproducible logs, known limitations, and evidence sources.
- Fix defects and re-run regression suites until the supported compatibility
  matrix meets the NexaOS acceptance criteria.
- Keep titles blocked or unverified where publisher approval, hardware, or
  technical support is unavailable. Do not advertise untested titles as
  working.

### Stage 3 — optimize NexaOS without reducing compatibility
- Establish repeatable whole-OS and per-workload performance baselines.
- Optimize boot, memory, idle CPU, storage, process lifecycle, graphics,
  runtime launch, caching, and background services based on measurements.
- Keep features and compatibility behavior intact; do not remove runtime
  components, APIs, services, or user-facing functionality merely to improve
  benchmark numbers.
- Re-run the full application/game compatibility regression suite after each
  material optimization. Reject or revise any optimization that causes
  compatibility, stability, frame pacing, or responsiveness regressions.
- Measure on representative physical hardware, including modest devices.
  Hosted CI numbers alone are not release performance evidence.

### Stage 4 — security, privacy, reliability, and loophole hardening
- Perform the full threat-model and attack-surface review of NexaOS, NexaCompat,
  runtime adapters, installers, update mechanisms, IPC, application data, and
  publisher integrations.
- Implement per-app isolation, least privilege, filesystem/process boundaries,
  credential protection, secure updates, integrity verification, logging
  privacy, recovery, and vulnerability response.
- Test adversarial path handling, symlink races, descriptor/environment
  leakage, privilege boundaries, malformed inputs, dependency provenance,
  update rollback, crash recovery, and cross-app data access.
- Fix security bugs and functional defects without breaking the validated
  application/game matrix or reversing performance improvements.
- Re-run compatibility, performance, security, and reliability regression
  suites after changes. Resolve trade-offs in favor of safe, documented
  behavior; never silently disable a required compatibility or security
  control.
- Do not claim perfect security or zero vulnerabilities. Publish the evidence,
  tested threat assumptions, residual risks, and supported configurations.

### Stage 5 — internal release-readiness gate
- Freeze the candidate source revision and produce a reproducible release
  candidate ISO with checksums and a software bill of materials.
- Validate installation, boot, updates, rollback, recovery, hardware support,
  application/game regressions, performance budgets, security controls,
  privacy defaults, and release documentation.
- Resolve release-blocking bugs. Record and approve any remaining limitations.
- Confirm all included upstream components meet their license, notice,
  attribution, trademark, and redistribution requirements.

### Stage 6 — developer and publisher evaluation
- Only after Stages 1–5 are complete, prepare the developer handoff containing
  the release ISO, source revision, reproducible build instructions, hardware
  matrix, full compatibility evidence, performance results, security
  documentation, known limitations, and a clear test/approval request.
- Submit the package to relevant application/game developers and anti-cheat
  providers for their own testing and decision.
- A publisher may approve, reject, or request changes to support a specific
  title or service. Their decision is independent; NexaOS must not claim
  endorsement or support before written confirmation.
- Incorporate approved feedback, rerun regression tests, and document the
  exact titles/builds/providers covered by each approval.

No ISO/source evaluation handoff is planned before the internal release
readiness gate. This sequencing avoids asking developers to assess an unstable
platform and keeps their testing separate from our own compatibility,
optimization, and security engineering.

## Detailed engineering workstreams

The stages above define the order. The following technical workstreams provide
the implementation detail and can inform stage planning, but they do not move
optimization, full security hardening, or developer evaluation ahead of the
compatibility and real-world validation stages.

### Workstream A — core policy and runtime inventory (current)
- Add the Rust NexaCompat policy crate.
- Model workloads, internal adapters, graphics paths, and anti-cheat gates.
- Add deterministic unit tests for selection and fail-closed policy.
- Expose the policy through a bounded JSON CLI and connect desktop application
  install/launch to it.
- Detect actual engine/runtime versions and architecture support.
- Keep the current tested installer workflow functioning during migration.

### Workstream B — verified application profiles and runtime provisioning
- Define a versioned compatibility-profile schema for existing Windows
  applications and other supported Windows workloads. Profiles are technical
  metadata and test evidence, not a game store or content catalogue.
- Record architecture, runtime requirements, graphics interfaces, dependency
  provenance, known limitations, and exact test evidence.
- Make one reliable setup path for user-provided EXE/MSI desktop applications.
- Let NexaCompat provision and update verified internal runtime components
  without asking users to manage engine-specific settings.
- Preserve publishers' installers, sign-in, license prompts, and user consent.
- Never install arbitrary DLLs or Winetricks verbs from untrusted profile data.

### Workstream C — shared compatibility and real-world validation
- Route existing Windows application execution through NexaCompat.
- Improve shared Win32, COM, .NET, graphics, networking, multimedia, and
  system-library behavior through maintained upstream runtimes and NexaOS
  integration tests.
- Run genuine, permitted third-party applications and games as compatibility
  workloads; do not develop game content or title-specific gameplay features.
- Test supported GPU/driver combinations on physical hardware.
- Record publisher-confirmed anti-cheat facts separately from host preflight
  and ordinary program launch results.

### Workstream D — later optimization and hardening
- Measure before optimizing and preserve the full validated compatibility
  suite.
- Add per-app isolation, lifecycle supervision, rollback, crash recovery,
  diagnostics, resource controls, and runtime integrity verification after
  compatibility coverage and performance optimization stages are established.
- Retest all compatibility and performance requirements after security fixes.

### Workstream E — final external evaluation
- Prepare the ISO/source handoff only after the internal compatibility,
  optimization, security, privacy, reliability, and release-readiness gates
  have passed.

## Upstream references

- Wine project overview: https://www.winehq.org/about
- Valve Proton repository and component/license notes:
  https://github.com/ValveSoftware/Proton
- Steamworks Proton and anti-cheat developer guidance:
  https://partner.steamgames.com/doc/steamdeck/proton
- Epic Online Services anti-cheat Linux/Wine/Proton support:
  https://dev.epicgames.com/docs/epic-online-services/trust-and-safety/anti-cheat-interfaces/anti-cheat-interfaces
- UMU launcher documentation:
  https://github.com/Open-Wine-Components/umu-launcher
- Linux NTSYNC kernel interface:
  https://docs.kernel.org/userspace-api/ntsync.html
- Debian Wine NTSYNC guidance:
  https://wiki.debian.org/Wine/NtsyncHowto
- Wine and NTSYNC integration notes:
  https://wiki.archlinux.org/title/Wine
