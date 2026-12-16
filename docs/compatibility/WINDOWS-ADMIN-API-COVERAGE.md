# Windows administration API compatibility catalogue

## Why this exists

A Windows administration *tool* such as Services, Task Scheduler, Event Viewer, Device Manager,
Group Policy Editor, Windows Firewall, or Performance Monitor is usually a user interface over
one or more APIs, COM services, kernel interfaces, or host services. Copying a console executable
or recreating its window does not make the underlying API work for an application.

NexaCompat therefore targets documented API behavior and uses maintained upstream Wine/Proton
implementations wherever possible. It does not copy proprietary Windows binaries, invent status
data, or create a parallel Windows kernel.

This catalogue distinguishes:
- **Compatibility API**: a user-mode Windows API or COM interface that an application calls.
- **Host adapter**: a safe mapping to an actual NexaOS/Linux service or data source.
- **Evidence**: a test tied to exact runtime version, architecture, and host configuration.
- **Attestation**: a security statement that must come from the real firmware, kernel, device, or
  publisher—not a compatibility shim.

## Prioritized minimum catalogue

| Windows tool users recognize | Application-facing APIs | NexaCompat direction | Initial boundary |
|---|---|---|---|
| Registry Editor | Win32 Registry APIs | Continue through Wine's per-prefix registry; test x86/x64 views, persistence, notifications, and access rights | No second registry database and no edits to live registry files |
| Services | Service Control Manager (SCM) APIs | Existing read-only enumeration/status fixture; next test a fixture-owned user-mode service lifecycle | No host service modification and no Windows kernel-driver loading |
| Group Policy Editor | Local registry-backed policy values and documented policy APIs | Extend the reviewed local machine/user policy planner already in `windows_system.rs` | Not Active Directory/domain policy, WMI filters, MDM, or arbitrary scripts |
| Task Scheduler | Task Scheduler 2.0 COM (`ITaskService`, `ITaskFolder`, `IRegisteredTask`, triggers/actions) | Test the upstream Wine COM surface; start with connect, enumerate, and query | No SYSTEM/elevated task imitation; only a future explicitly scoped user-task adapter |
| Event Viewer | Windows Event Log (`wevtapi.dll`: `EvtQuery`, `EvtNext`, `EvtRender`, `EvtSubscribe`) | Test read-only queries and event rendering; later map app-scoped events to a documented virtual channel | Do not clear/delete host logs or pretend Linux journal entries are native Windows events |
| Computer Management / WMI | WMI COM (`IWbemLocator`, `IWbemServices`, `IEnumWbemClassObject`) | Prioritize read-only, common CIM classes such as OS, process, service, processor, and computer-system inventory | Report real host facts; do not spoof device, driver, OS, or process inventory |
| Performance Monitor / Resource Monitor | PDH and direct process/system information APIs | Use Wine where implemented; provide host-backed CPU, memory, process, disk and network measurements through a bounded adapter | Never invent counter values; preserve counter names, units, freshness, and unsupported status |
| Device Manager | SetupAPI and Configuration Manager (CfgMgr32) | Test safe device enumeration and property reads; translate only genuine host device descriptors | No Windows driver package installation, kernel driver loading, or fabricated PnP state |
| Windows Firewall with Advanced Security | Firewall COM (`INetFwPolicy2`), Windows Filtering Platform APIs | Initially report read-only host firewall status when an exact supported backend exists | No application-controlled host firewall weakening, rule injection, or false claim that a Windows filter driver exists |
| Windows Security Center | WSC (`WscGetSecurityProviderHealth`, change notifications) | Use the real NexaOS host-protection provider contract in `windows_system.rs` | Never report Windows Defender as active unless a real supported provider is verified |
| Local Security Policy / account tools | Token, SID, LSA, account and privilege APIs | Preserve Wine's user-mode semantics and report only actual process identity/permissions | Never fake elevation, administrator membership, privileges, credentials, or LSA trust |
| Power Options | Power and system-status APIs | Map to real host power/battery state through supported Linux interfaces | Return unavailable for data that the host cannot establish |
| Secure Boot / Device Health | Firmware, TPM, measured-boot and kernel code-integrity evidence | Expose only independently verified host evidence and explicit unsupported states | Not a Windows attestation emulator; no synthetic Secure Boot, TPM, IOMMU, driver-signing, or kernel-integrity passes |

## Research findings from upstream implementation

The upstream source review on 2026-12-12 found these important gaps:

- **Task Scheduler**: Wine has a `taskschd` COM implementation and tests, but methods are not uniformly implemented. The existence of an IDL, class factory, or service entry does not prove full scheduling or task execution. A small read-only contract test should precede any write support.
- **WMI**: Wine's `wbemprox` provides built-in WMI/CIM-style classes and tests, including service/process related queries. This is a promising integration target. Its class coverage and exact properties still need x86/x64 tests against the runtime NexaOS ships.
- **Event Log**: the reviewed Wine `wevtapi` source leaves `EvtQuery`, `EvtSubscribe`, and channel enumeration as stubs returning no handle; `EvtNext` and `EvtRender` explicitly set `ERROR_CALL_NOT_IMPLEMENTED`. Event Log is therefore not supported by this upstream path today. It remains unverified until upstream behavior is implemented or a separately designed, real host-backed event adapter is tested.
- **Performance counters**: Wine's `pdh` implementation is partial and includes stubs. Prefer a genuine, documented host-backed provider for core resource metrics, and report unsupported Windows counter sets precisely.
- **Device enumeration**: Wine has SetupAPI implementation and tests. Read-only host device information is a reasonable target; Windows driver installation and the Windows PnP driver stack are not.
- **Firewall**: Wine's `hnetcfg` COM implementation exposes interface definitions, but important `INetFwPolicy2` functionality remains incomplete. Do not treat COM object creation as a working host firewall.
- **SCM**: NexaOS already has a read-only fixture for opening SCM, enumerating services, and querying status. It does not yet prove create/configure/start/stop/delete semantics.

Useful upstream source locations:
- Wine Task Scheduler: https://github.com/wine-mirror/wine/tree/master/dlls/taskschd
- Wine WMI: https://github.com/wine-mirror/wine/tree/master/dlls/wbemprox
- Wine Event Log: https://github.com/wine-mirror/wine/tree/master/dlls/wevtapi
- Wine PDH: https://github.com/wine-mirror/wine/tree/master/dlls/pdh
- Wine SetupAPI: https://github.com/wine-mirror/wine/tree/master/dlls/setupapi
- Wine Firewall COM: https://github.com/wine-mirror/wine/tree/master/dlls/hnetcfg

## What matters for anti-cheat compatibility

Administrative interfaces are one part of a wider operating-system contract. A title may query services,
processes, hardware, firmware, security providers, and privilege state. Some anti-cheat products also
require a vendor-approved Linux/Proton path; others depend on Windows kernel drivers or Windows boot
and code-integrity facilities.

Windows kernel-mode code integrity verifies the signature and trust of kernel code and drivers. Secure
Boot and Trusted Boot establish a trust chain beginning in firmware and continuing through the
bootloader and kernel. A user-mode compatibility process cannot recreate that trust chain merely by
returning a Windows-like answer. See Microsoft's documentation:

- Kernel-mode code signing and integrity:
  https://learn.microsoft.com/en-us/windows/security/operating-system-security/driver-security/kernel-mode-code-signing-and-integrity
- Secure Boot and Trusted Boot:
  https://learn.microsoft.com/en-us/windows/security/trusted-boot
- Driver security checklist:
  https://learn.microsoft.com/en-us/windows-hardware/drivers/driversecurity/driver-security-checklist

NexaCompat will implement genuine documented user-mode APIs and real host-backed data. It will not
spoof security checks, impersonate a Windows kernel, conceal that the host is Linux, modify anti-cheat
components, or claim unsupported protected multiplayer compatibility. Publisher confirmation remains
a separate prerequisite.

## Current implementation increment

Four read-only fixtures have now been added to the x86/x64 Wine test payload:

- **WMI**: connects to `ROOT\\CIMV2`, queries `Win32_OperatingSystem` and `Win32_Process`,
  and verifies non-empty returned string properties. It performs no WMI method calls or writes.
- **SetupAPI**: enumerates present device records and reads bounded device-description properties.
  It also queries present HID, disk, keyboard, and mouse device-interface paths. It never installs a
  driver, changes a device, or writes to the device registry.
- **Process token APIs**: reads the current process SID, group SIDs and privilege inventory, then
  queries real Administrators-group membership. It does not enable/disable privileges, impersonate,
  alter group membership, or elevate the process.
- **Game input APIs**: activates DirectInput 8 and enumerates attached devices, enumerates Raw Input
  device types and names, and queries XInput state/capabilities for the documented controller slots.
  The fixture never injects input or actuates controller vibration.

These fixtures are wired into the same unprivileged Wine run as the existing SCM fixture.
On PR #37 head `0d946157`, the project-owned fixture phase completed on 2026-12-13 with
**80 total; 76 passed; 4 explicitly skipped; 0 failed**. WMI, SetupAPI, process-token, and game-input
fixtures passed in both the 32-bit and 64-bit Wine prefixes. The later real-application phase of that
workflow was cancelled while LibreOffice testing was still running; it does not change the completed
fixture result. Chrome Enterprise MSI recorded an INSTALL transaction but produced no `chrome.exe`
in the prefix, so Chrome remains failed/unverified rather than being counted as compatible.

The fixture-owned user-mode SCM lifecycle is now **passing in both x86 and x64**. The completed
Wine job `49131728862` on PR #37 head `e2904760` reported the create/configure/start/RUNNING/STOP/
STOPPED/delete/post-delete sequence as passing in each architecture. The overall project-owned
fixture phase reported **82 total; 78 passed; 4 explicitly skipped; 0 failed**. The Wine runtime
identity is recorded by the workflow; subsequent runs should retain the exact package version with
the result. No host service is created or modified.

The remaining admin work is not complete: service dependency metadata/access-right edge cases,
registry WOW64 views and persistence, prefix-bound local policy apply/rollback, host-backed
performance metrics, and query-only firewall/Security Center adapters still need independent
evidence. Event Log and Task Scheduler remain unimplemented/unsupported on the reviewed Wine path.

Event Log is deliberately not included in this passing test matrix yet. The reviewed Wine upstream
implementation exposes the DLL but its core query/enumeration/render APIs are stubs. We must not turn
a stub's ERROR_CALL_NOT_IMPLEMENTED or null handle into a passing compatibility result.

The existing Task Scheduler test coverage is also deferred: Wine's current
`ITaskFolder::GetTasks` implementation is explicitly a stub, and `ITaskService::Connect` depends
on the `Schedule` service being available. We should not mark Task Scheduler supported just because
its COM class activates.

## Implementation sequence

1. The x86/x64 WMI, SetupAPI, token, and game-input read-only fixtures now pass in CI on the
   current PR branch. Continue adding fixtures only for documented operations and retain explicit
   unsupported states.
2. Add a bounded host-backed performance data provider for metrics NexaOS can measure reliably.
3. Add query-only firewall and Security Center integrations backed by real host providers.
4. Validate the new fixture-owned SCM service lifecycle in both architectures, then extend reviewed
   local policy fixtures only when their prefix-bound apply/rollback adapter is ready.
5. Revisit Event Log only when the upstream APIs or a separately designed host bridge can provide
   truthful channel/query/event semantics.
6. Keep kernel drivers, Secure Boot/TPM attestation, Windows Defender engine behavior, and publisher
   anti-cheat approval as explicit, non-emulated capability gates.

## Acceptance criteria

Every claimed administrative capability must identify:
- API/COM interface and operations actually exercised;
- Wine/Proton name and exact version/build;
- x86/x64 architecture and prefix configuration;
- host distro/kernel/device/driver facts where applicable;
- reproducible test artifact or CI log;
- known missing methods and whether they fail, skip, or return unsupported.

A compatibility library exporting a function is not evidence that its behavior is correct. A management
tool opening is not evidence that the underlying API works. A passing read-only fixture is not evidence
that a security-sensitive write operation is supported.
