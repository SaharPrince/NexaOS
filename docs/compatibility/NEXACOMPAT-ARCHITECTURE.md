# NexaCompat: unified Windows compatibility platform

## Product direction

NexaCompat is the single Windows application and game compatibility platform
presented by NexaOS. Users install, configure, launch, update, and troubleshoot
Windows software through one NexaCompat experience. Users should not need to
choose between separate Wine, Proton, DXVK, VKD3D, Winetricks, or Lutris
workflows.

NexaCompat owns the control plane and keeps execution engines behind internal
adapters. It does not pretend that a new user interface is a replacement for
the Windows API implementation and graphics runtimes maintained by upstream
projects. Reimplementing those components before delivering useful app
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
4. **Game runtime** — delegates Steam titles to Steam-managed Proton and
   non-Steam Proton-capable titles to a standardized runtime adapter such as
   UMU, with Lutris installer integration where useful.
5. **Graphics translation** — automatically chooses a verified available path:
   DXVK for Direct3D 9/10/11, VKD3D-Proton for Direct3D 12, or WineD3D where
   appropriate. GPU and driver capability checks are mandatory.
6. **Compatibility intelligence** — exact application/game identifiers,
   version/build, architecture, runtime build, GPU/driver, required components,
   anti-cheat state, test evidence, source URL, and last verification date.
7. **One UI and launcher** — a single app/game library, automatic setup,
   per-title settings, updates, logs, recovery, and clear support status.

The Rust policy crate in `engine/nexa-compat` exposes a bounded, versioned
JSON planner command. NexaOS Welcome calls that fixed system helper through
`nexaos_compat_runtime.py` before installing or launching a registered
desktop application. The Python adapter supplies the Wine availability
snapshot; the policy core returns the backend and launch decision. Missing,
invalid, timed-out, or blocked plans fail closed. The helper itself never
starts a program.

The runtime detector also discovers a complete Steam-managed Proton tool,
UMU's `umu-run` entry point, and Lutris plus the Wine runtime. It can submit
Steam and non-Steam game plans through the same Rust policy core. Game plans
default anti-cheat to `unknown`, which blocks launch permission until a
source-backed title profile supplies verified publisher state. Game launching
and unified game-library integration are not yet connected.

## Runtime selection policy

| Workload | Internal preferred adapter |
|---|---|
| Windows desktop application | Wine-family desktop adapter |
| Steam game | Steam-managed Proton adapter |
| Non-Steam game | UMU/Proton adapter, then Lutris integration |

The order is internal policy, not a user-facing engine selector. The runtime
inventory must be detected from actual installed, verified components. A
missing adapter is a missing prerequisite, not a reason to run a random
executable or silently switch to an untested engine.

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

## Migration plan

### Phase 1 — core policy (current)
- Add the Rust NexaCompat policy crate.
- Model workloads, internal adapters, graphics paths, and anti-cheat gates.
- Add deterministic unit tests for selection and fail-closed policy.
- Expose the policy through a bounded JSON CLI and connect desktop application
  install/launch to it.
- Keep the current tested installer workflow functioning during migration.

### Phase 2 — runtime inventory and verified profiles
- Detect actual engine/runtime versions and architecture support.
- Define a versioned local application profile schema.
- Add source-backed profiles for a small high-value app/game set.
- Record the profile source, compatibility evidence, and last validation date.
- Never install arbitrary DLLs or Winetricks verbs from untrusted profile data.

### Phase 3 — unified provisioning and lifecycle
- Make one installer/setup path for EXE/MSI desktop apps and supported game
  sources.
- Let NexaCompat provision and update internal runtime components without
  asking users to manage prefixes or engine settings.
- Generate one application/game library and desktop launchers.
- Preserve account sign-in, purchases, publisher prompts, and license consent
  as user-controlled steps.

### Phase 4 — integration and real compatibility validation
- Route the existing Windows Applications manager through NexaCompat (initial
  launch/install planning hook now exists; complete profile and provisioning
  lifecycle remains).
- Add Steam and non-Steam game integration behind the same API.
- Run actual, legally obtained applications and games only where permitted.
- Test supported GPU/driver combinations on physical hardware.
- Maintain a title-specific anti-cheat evidence ledger and publisher approval.

### Phase 5 — hardening and optimization
- Add per-app isolation and lifecycle supervision without breaking supported
  runtimes or publisher requirements.
- Add rollback, crash recovery, diagnostics, resource controls, and runtime
  integrity verification.
- Optimize after broad correctness is measured.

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
