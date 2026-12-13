# Windows system compatibility scope

## Goal

NexaCompat should provide the Windows system interfaces that ordinary desktop applications
reasonably depend on, while keeping NexaOS's host administration and security controls native.
This is a compatibility target, not a copy of the Windows source code or a bundle of Windows
system binaries.

The initial scope is deliberately limited to the essential, user-mode surfaces:

1. Registry behavior through the selected Wine prefix.
2. Local registry-backed policy values with machine/user scope.
3. Windows Service Control Manager (SCM) API behavior for ordinary user-mode services.
4. Truthful Windows-facing security status backed by a real host protection provider.

## Registry

Wine remains the implementation of the Windows registry APIs and per-prefix registry storage.
NexaOS must not create a second registry database or directly edit a live Wine prefix's registry
files. The compatibility adapter should use the runtime's supported registry interface, serialize
writes, and keep every operation scoped to the selected application prefix.

The existing x86/x64 fixture covers Unicode registry names, REG_SZ, REG_QWORD and REG_BINARY,
value enumeration, exact type/byte readback, key metadata and end-of-list behavior. Remaining
registry tests should cover 32-bit and 64-bit views in a 64-bit prefix, access-denied behavior,
key/value deletion, persistence across Wine process restarts, and change notifications.

## Local Group Policy minimum

Windows Administrative Template policies are definitions that map a policy setting to registry
keys and values. NexaCompat's initial compatibility layer therefore compiles a reviewed local
policy catalogue into typed registry mutations under Software\\Policies.

The new `engine/nexa-compat/src/windows_system.rs` module provides:

- Separate LocalMachine and CurrentUser policy scopes.
- The Windows three-state model: Not Configured, Enabled and Disabled.
- Typed REG_SZ, REG_EXPAND_SZ, REG_MULTI_SZ, REG_DWORD, REG_QWORD and REG_BINARY values.
- An allowlisted policy-root check, duplicate/unknown assignment rejection, and fail-closed
  handling when a policy definition lacks its Enabled or Disabled value.
- Not Configured removes only the specific catalogue-owned value; it does not delete a whole
  key or unrelated application preferences.

This is a local policy-value layer only. It does not yet parse arbitrary ADMX files or implement
Active Directory/domain processing, site/domain/OU inheritance, WMI filters, script extensions,
security extensions, MDM enrollment, or Resultant Set of Policy. Those features are not required
for the first compatibility milestone and should not be added until an actual tested application
or enterprise-management requirement justifies them.

The next integration step is a prefix-bound registry adapter that applies the planner's mutations
with an audit record and rollback on partial failure. Policy catalogues must be reviewed and
versioned; untrusted application profiles must never supply arbitrary registry paths or commands.

## Windows services

The existing SCM fixture validates read-only OpenSCManager, EnumServicesStatusEx, OpenService and
QueryServiceStatusEx behavior in disposable x86/x64 Wine prefixes. The latest completed project-owned
fixture phase on PR #37 (2026-12-13) passed the read-only SCM, WMI, SetupAPI, token and game-input
checks in both architectures. That is useful API evidence, but it does not establish complete service
compatibility.

A fixture-owned service-lifecycle test exercises CreateService, QueryServiceConfig,
StartService, QueryServiceStatusEx, ControlService(STOP), DeleteService, and post-delete lookup.
It passed in both x86 and x64 disposable Wine prefixes in completed PR #37 workflow run
`49131728862` (head `e2904760`, 2026-12-13). The service binary is copied into the disposable
prefix and launched by its own SCM command line. The Wine instance and its service processes run
under the unprivileged CI host account; any Windows service-account semantics are those implemented
by Wine and do not grant Linux root privileges. The test does not invoke host service managers,
modify host services, or install/load Windows kernel drivers. An explicit upstream
ERROR_CALL_NOT_IMPLEMENTED is recorded as unsupported, not as a pass.

NexaCompat should delegate SCM semantics to Wine rather than maintain a parallel service database.
A passing fixture proves only the operations and runtime tested; it does not prove that arbitrary
Windows service executables, drivers, or protected services can run on Linux.

## Microsoft Defender and host security

Windows Defender Antivirus is not a portable Windows service that can be copied into a Linux OS.
Its Windows implementation depends on Windows-specific services, platform integration and kernel
components. NexaOS must not ship copied Windows Defender binaries/drivers, claim that WinDefend is
running when it is not, or make a compatibility shim report protection that the host does not
actually provide.

NexaCompat now has a provider-neutral host-protection contract. A Windows-facing antivirus status
may be reported Active only when the selected provider is healthy and verifies all three minimum
conditions:

- Real-time file scanning is enabled.
- Threat remediation is enabled.
- Security intelligence is current.

An absent or unhealthy provider reports Unavailable; a healthy provider missing one of the
required protections reports Inactive. Additional capabilities such as network protection,
behavior monitoring, controlled-folder access and tamper protection are separate flags and must
not be inferred from a provider's name.

Microsoft Defender for Endpoint on Linux, where separately installed and properly enrolled, is
represented as its own Linux provider identity. It must not be labelled as the Windows Defender
Antivirus engine. The current code defines the status contract only; host-agent detection,
health polling, scanning, remediation and Windows Security Center/WMI status bridging are not
implemented yet.

## Evidence and completion criteria

The minimum milestone is not complete until:

- x86/x64 registry-view and persistence tests pass on the supported Wine builds.
- Local policy compilation tests pass and a prefix-bound adapter applies/reverts only reviewed
  policy values.
- A disposable user-mode service lifecycle passes in both architectures, or unsupported SCM
  operations are explicitly reported as unsupported rather than silently accepted.
- Host protection status comes from a real provider and remains truthful when the provider is
  missing, degraded, stale or disabled.
- All results identify the exact Wine/Proton runtime and architecture tested.

A passing fixture is evidence for that tested behavior only. It is not a claim that every Windows
registry extension, Group Policy feature, service or Defender feature is supported.


For the wider administration surface—including Task Scheduler, WMI, Event Log, performance counters, device enumeration, firewall status, security provider status, tokens, power state, and boot-integrity evidence—see [WINDOWS-ADMIN-API-COVERAGE.md](WINDOWS-ADMIN-API-COVERAGE.md). That catalogue separates upstream API implementation from host integration and security attestation.
