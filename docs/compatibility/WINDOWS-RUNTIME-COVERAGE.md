# Windows runtime compatibility test coverage

## Scope

NexaOS is developing a general-purpose compatibility platform for existing
Windows software. It does not develop games or distribute third-party software
content. Games may be used as compatibility workloads, but the engineering
targets are shared Windows APIs, runtime components, graphics interfaces, and
system behavior.

## Automated fixture coverage

The Wine compatibility fixture suite builds owned Windows executables for both
32-bit and 64-bit architectures. Current baseline coverage includes:

| Compatibility area | Covered behavior |
|---|---|
| Win32 file and process APIs | Temporary file I/O, registry `REG_SZ`/`REG_DWORD`/`REG_QWORD`/`REG_BINARY` create/query/enumeration with Unicode names and exact byte/type readback, key metadata and end-of-list behavior, threads, events, and `CreateProcessA` child creation/exit-status verification |
| Win32 memory and synchronization | x86/x64 fixture verifies `VirtualAlloc`/`VirtualProtect`/`VirtualQuery`, private heap allocate/reallocate/free, SRW lock and condition-variable thread handoff, `InitOnceExecuteOnce`, and interlocked operations |
| I/O completion ports | x86/x64 fixture associates an overlapped temporary file with an I/O completion port; verifies asynchronous write/read completion bytes, completion key and `OVERLAPPED` identity, `PostQueuedCompletionStatus`, data round-trip, and empty-queue timeout semantics |
| Windows thread pool | x86/x64 fixture submits eight work callbacks and verifies all complete before the work object closes; a one-shot thread-pool timer must signal within a bounded wait and is explicitly disarmed/drained before cleanup |
| COM in-process registration | Native Windows: x86/x64 fixture creates a temporary per-user HKCU Software Classes CLSID InprocServer32 registration, activates the owned DLL through CoCreateInstance, checks stable IUnknown identity, then removes its keys. Wine: records the upstream HKCU-to-HKCR merge gap as a skip and separately validates DLL activation through the disposable prefix machine Classes hive. |
| Windows Job Objects | An x86/x64 fixture creates a suspended child, assigns it to a job, verifies `IsProcessInJob` and basic accounting, then verifies that closing the last job handle terminates the child. Extended-limit flag readback is tested separately and is reported as an explicit skip when the Wine implementation returns a zero-filled structure |
| Unicode and file mapping | Wide-character file paths and environment variables, file-backed mappings, map/unmap/flush/readback |
| Thread and timer APIs | TLS allocation/set/get/free, waitable timer signaling, and x86/x64 SRW/condition-variable synchronization |
| Windows CNG | SHA-256 hashing; HMAC-SHA256 RFC 4231 known-answer; PBKDF2-HMAC-SHA1 RFC 6070 derivation; AES-CBC and authenticated AES-GCM known-answer encryption/decryption; Wine 10 x86/x64 RSA-2048 PKCS#1/PSS and ECDSA P-256/P-384 signing, public-key export/import, verification and tamper rejection; separate pinned Wine 11.0 x86/x64 lane for ECDSA P-521/SHA-384 and ECDH P-256/P-384/P-521 public-key export/import, reciprocal shared-secret agreement, SHA-256 KDF equality, and independent-peer separation (new lane pending CI) |
| DPAPI | User-context protect/unprotect with optional entropy, description preservation, and plaintext round-trip verification |
| WinINet | Direct HTTP GET, status query, and bounded response read against a local loopback server |
| Legacy CryptoAPI | `PROV_RSA_AES` SHA-256 provider, hash update, and known-answer verification through CryptoAPI |
| Certificate and SSL policy | Test-only root in an in-memory exclusive trust store, offline two-certificate chain construction, server-auth EKU, matching hostname acceptance, and exact `CERT_E_CN_NO_MATCH` rejection for a mismatched hostname; no TLS handshake |
| Schannel SSPI | Full in-process TLS 1.2 client/server SSPI handshake, server certificate validation against a private in-memory root, wrong-hostname rejection, and bidirectional encrypted application-data round-trips (x86/x64 Wine CI passed on commit 2e942b709e079101fa42b89ddbf6cb65501684cc) |
| Service Control Manager | Read-only SCM open, bounded service enumeration, and query of a returned service status; no service creation, configuration changes, start/stop, or deletion (x86/x64 Wine CI passed) |
| WMI / CIM inventory | New x86/x64 read-only fixture connects to `ROOT\\CIMV2`, queries `Win32_OperatingSystem` and `Win32_Process`, and checks required string properties; CI result pending |
| SetupAPI device inventory | x86/x64 fixture enumerates present device records, bounded descriptions, and present HID/disk/keyboard/mouse device-interface paths; no driver install or device mutation; CI execution pending |
| Process token identity and privileges | x86/x64 fixture reads the process SID, group SIDs, privilege inventory, and actual Administrators-group membership; no privilege mutation or elevation; latest Wine run's fixture build passed but execution was skipped by a later publisher-signature/CRL failure |
| DirectInput / Raw Input / XInput | New x86/x64 fixture activates DirectInput 8 and enumerates attached devices, enumerates Raw Input keyboard/mouse/HID device records and names, and queries all XInput controller slots/capabilities; CI execution pending |
| Windows Event Log (`wevtapi`) | Unavailable in the reviewed upstream Wine implementation: `EvtQuery`, `EvtSubscribe` and channel enumeration return no handle; `EvtNext` and `EvtRender` report `ERROR_CALL_NOT_IMPLEMENTED`. Not claimed as supported; requires upstream implementation or a separately designed real host-backed event adapter |
| WinHTTP | HTTP GET/200 response and bounded body read through a local loopback server with proxy disabled |
| GUI and controls | Window creation, edit/button/list-view controls, events and message-loop shutdown |
| GDI | Drawing, fonts, text and pixel readback |
| Shell | Known-folder APIs and shell-link save/load round-trip |
| COM/OLE | Automation variants, BSTR conversion, SAFEARRAY, IStream read/write/seek, shell COM objects; custom local class-object registration/activation, QueryInterface, method dispatch and revocation (x86/x64 Wine CI passed on 2026-12-08) |
| Networking | Winsock 2.2 local TCP client/server round-trip; named-pipe duplex byte-mode IPC, state discovery, bidirectional payload round-trip and disconnect (x86/x64 Wine CI passed) |
| Dynamic module loading | Owned x86/x64 executables call `LoadLibraryW`/`GetProcAddress` for a companion DLL; Wine `+loaddll` must report the module, with a 1 MiB log cap and 45-second timeout; no API relay trace |
| Multimedia | WinMM audio-device capability discovery and multimedia timer APIs |
| Graphics | Direct3D 8–12 device/render/readback; Direct3D 8 uses WineD3D, DXVK covers Direct3D 9/10/11, and VKD3D-Proton covers Direct3D 12 where device and driver capabilities support it |
| Managed runtime | CLR metadata, bounded modern `.runtimeconfig.json`, legacy `.exe.config` `supportedRuntime`/SKU choices, architecture-aware prefix-local Wine Mono checks, selected `.deps.json` summaries, and a checksum-pinned KeePass 2.62 WinForms startup/shutdown smoke in x86/x64 Wine Mono prefixes |
| Installer lifecycle | Owned MSI install, repair and uninstall fixtures |

The Unicode file/mapping, Unicode environment, TLS, waitable timer, CNG
SHA-256, DPAPI, WinHTTP, WinINet, legacy CryptoAPI SHA-256, and offline
certificate-chain/SSL hostname-policy cases passed in both x86 and x64 Wine
prefixes on commit `1c313ba2355d1f25651efb9e654eb8f1a235d31f`.
The Wine job reported **50 passed, 0 skipped, 0 failed** in run
https://github.com/SaharPrince/NexaOS/actions/runs/47635394523.
The runner sets `C.UTF-8` explicitly so the Unicode path fixture exercises
wide-character conversion under a deterministic UTF-8 locale.

The new CNG fixture uses deterministic known-answer checks. The CBC and GCM
vectors are also present in the Wine 10.0 bcrypt conformance suite; the HMAC
and PBKDF2 checks follow RFC 4231 and RFC 6070 vectors. Microsoft documents
CBC and GCM as supported CNG modes, with GCM requiring Vista SP1 or later.
The fixture verifies implementation behavior; it is not a cryptographic
module certification or a claim of FIPS validation. Current-head execution
results must be recorded separately from the earlier SHA-256-only baseline.
See [Wine 10.0 bcrypt tests](https://github.com/wine-mirror/wine/blob/b073859675060c9211fcbccfd90e4e87520dc2c2/dlls/bcrypt/tests/bcrypt.c),
[Microsoft CNG modes](https://learn.microsoft.com/en-us/windows/win32/seccng/cng-features),
and [Microsoft PBKDF2](https://learn.microsoft.com/en-us/windows/desktop/api/bcrypt/nf-bcrypt-bcryptderivekeypbkdf2).

The offline certificate-chain and SSL hostname-policy fixture uses only an
embedded test root in a private in-memory store; it does not alter the host
trust store or open a network connection. It is a certificate-policy test,
not a Schannel TLS handshake.

The duplex named-pipe IPC fixture passed in both x86 and x64 Wine
prefixes. It verified a local duplex connection, byte-mode handle state,
buffer metadata, exact bidirectional payloads, server completion, and clean
disconnect.

## Latest validated CNG symmetric-crypto batch

On commit `6262ec8cc7bcc4ed18f8a0bd359eea962e959ac3`, the Wine job reported
**64 total; 62 passed; 2 skipped; 0 failed**. The CNG known-answer suite
passed in both x86 and x64 prefixes, including HMAC-SHA256,
PBKDF2-HMAC-SHA1, AES-CBC, and AES-GCM. The two skips are the documented
Job Object extended-limit readback gap, not CNG failures. This is runtime
compatibility evidence, not cryptographic module certification or FIPS validation.

## CNG RSA signature and public-key-import coverage

A separate x86/x64 fixture generates an ephemeral 2048-bit RSA key pair using
CNG, hashes a fixed test message with SHA-256, signs the digest with RSA
PKCS#1 v1.5, exports only the public key as `BCRYPT_RSAPUBLIC_BLOB`, imports
that public key into a separate key handle, and verifies the signature with
that imported key. It then changes the digest and requires signature
verification to reject it. The private key is never exported or persisted;
all key handles and temporary buffers are released and sensitive buffers are
cleared on exit. This is a compatibility test of CNG asymmetric operations,
not a production key-management design, cryptographic-module certification,
or a FIPS validation claim. The RSA portion passed on both x86 and x64 Wine on commit `6ebb48a3f60697ccbfb1171d008264446a3f3cca`; the Wine run reported 70 total, 68 passed, 2 skipped, and 0 failed. The two skips were the Job Object extended-limit readback diagnostic. The ECDSA P-256 fixture passed on both x86 and x64 Wine on commit `941470409af32620d9a5c7b93f6fe62b55747e63`; the Wine job reported 70 total, 68 passed, 2 skipped, and 0 failed. The two skips remain the Job Object extended-limit readback diagnostic.

## CNG RSA-PSS SHA-256 coverage

The same x86/x64 RSA fixture now also signs the precomputed SHA-256 digest
with RSA-PSS using `BCRYPT_PSS_PADDING_INFO`, `BCRYPT_PAD_PSS`, and an
explicit 32-byte salt. It verifies the signature with the separately imported
public key and requires a modified digest to be rejected. This extends the
existing RSA-2048 PKCS#1 v1.5 path without exporting or persisting the private
key. The RSA-PSS path passed both x86 and x64 Wine on commit
`44bbc3363a2360449ccdf865ac397c6554009f78`; each signature verified with the
imported public key and rejected a modified digest.


The flow follows Microsoft's documented [`BCryptGenerateKeyPair`](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptgeneratekeypair),
[`BCryptFinalizeKeyPair`](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptfinalizekeypair),
[`BCryptSignHash`](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptsignhash),
[`BCryptExportKey`](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptexportkey),
[`BCryptImportKeyPair`](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptimportkeypair),
and [`BCryptVerifySignature`](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptverifysignature).


## CNG ECDSA P-256 signature and public-key-import coverage

The x86/x64 asymmetric-signature fixture also generates an ephemeral
ECDSA P-256 key pair, hashes a fixed message with SHA-256, creates a
64-byte ECDSA signature, exports the public key as
`BCRYPT_ECCPUBLIC_BLOB`, imports it into a separate key handle, and verifies
the signature. It then changes the digest and requires verification to reject
it. The fixture validates the P-256 public-blob magic and 32-byte coordinate
size, never exports or persists the private key, and clears the temporary
signature, public blob, and digest buffers. This is an API compatibility
smoke, not cryptographic-module certification or FIPS validation. The P-256 leg passed on both x86
and x64 Wine in the compatibility run for commit
`2e942b709e079101fa42b89ddbf6cb65501684cc`.

The flow uses Microsoft's documented
[`BCryptGenerateKeyPair`](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptgeneratekeypair),
[`BCryptFinalizeKeyPair`](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptfinalizekeypair),
[`BCryptSignHash`](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptsignhash),
[`BCryptExportKey`](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptexportkey),
[`BCryptImportKeyPair`](https://learn.microsoft.com/en-us/windows/desktop/api/bcrypt/nf-bcrypt-bcryptimportkeypair),
and [`BCryptVerifySignature`](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptverifysignature).

## CNG ECDSA P-384 SHA-384 coverage

The x86/x64 asymmetric-signature fixture now also generates an ephemeral
ECDSA P-384 key pair, hashes the test message with SHA-384, signs the digest,
exports only the public key as `BCRYPT_ECCPUBLIC_BLOB`, imports it into a
separate key handle, and verifies the signature. The fixture checks the
P-384 public-blob magic, 48-byte coordinate size, and 96-byte signature,
then changes the digest and requires verification to reject it. Private keys
are never exported or persisted; temporary buffers are cleared during cleanup.
The P-384 fixture passed on both x86 and x64 Wine on commit
`4e77b0bfd9f0522043e259333b4ad309eedb19b8`. The combined Wine run reported
**72 total; 70 passed; 2 skipped; 0 failed**. Both skips were the Wine 10.0
Job Object extended-limit readback diagnostic; the behavioral kill-on-close
checks passed in both architectures.

### P-521 backend limitation

The main Wine compatibility lane remains pinned to Debian Wine 10.0 and
does not claim ECDSA P-521 support. A separate lane now uses official,
APT-signature-verified Debian forky packages pinned to Wine
`11.0~repack-1`; it does not add a third-party Wine repository or signing key.
The new lane is isolated from the Wine 10 baseline and tests P-521 and ECDH
curve behavior in both Windows architectures. See the
[Wine bcrypt 10.0-to-11.0 source comparison](https://fossies.org/diffs/wine/10.0_vs_11.0/dlls/bcrypt/bcrypt_main.c-diff.html).

### Wine 11.0 extended CNG lane (validated)

The project-owned fixture exercises ECDSA P-521 with SHA-384, a 132-byte raw
signature, public-only ECC blob export/import, verification, and modified
digest rejection. SHA-384 is intentionally used for the complete round-trip:
the pinned Wine 11.0 `key_asymmetric_verify` implementation accepts 20-, 32-,
and 48-byte digests but returns `STATUS_INVALID_SIGNATURE` for a 64-byte
digest, although its signing path accepts 64 bytes. This is an upstream Wine
verifier limitation, not a NexaOS assertion failure; the Wine 11.0 upstream
P-521 verification test also uses a 32-byte digest. Therefore this lane does
not claim P-521/SHA-512 verification support. See the [Wine 11.0 verifier and
signer](https://github.com/wine-mirror/wine/blob/wine-11.0/dlls/bcrypt/gnutls.c#L2310-L2335),
[Wine 11.0 ECDSA signing path](https://github.com/wine-mirror/wine/blob/wine-11.0/dlls/bcrypt/gnutls.c#L2487-L2520),
and [Wine 11.0 P-521 conformance test](https://github.com/wine-mirror/wine/blob/wine-11.0/dlls/bcrypt/tests/bcrypt.c#L2358-L2388).
It also exercises ECDH P-256, P-384, and P-521: three
independent ephemeral keypairs per curve, public-only blob export/import,
reciprocal secret agreement, SHA-256 hash-KDF equality for both peers, and
separation from a third independent peer. Private keys are never exported or
persisted. The fixture is compiled and run in fresh 64-bit and 32-bit prefixes
under unprivileged Wine 11.0.

The Wine 11.0 CI lane passed on commit
`caf2e10e9f1302fc8c29297d97b7a53aa25008c9` for both 64-bit and 32-bit
prefixes. ECDSA P-521/SHA-384 and ECDH P-256/P-384/P-521 checks emitted the
required success marker in each architecture. The existing Wine 10 baseline
is unchanged. This remains fixture-level evidence for the pinned Wine build,
not a universal CNG or application-compatibility claim.

## Schannel TLS client/server handshake and message protection

The new x86/x64 fixture performs a complete TLS 1.2 handshake between two
Schannel SSPI contexts in the same process. It relays the opaque client and
server tokens through a bounded eight-round exchange, requests confidentiality,
integrity, and stream semantics on both peers, and requires both contexts to
finish successfully. The fixture requires the confidentiality and stream
return attributes; it does not require a standalone `*_RET_INTEGRITY` bit,
because the TLS record-protection path is exercised directly through the
bidirectional `EncryptMessage`/`DecryptMessage` round-trips. This fixture does
not yet test rejection of deliberately modified TLS records.

The server certificate is generated at runtime with a short-lived RSA-2048
CryptoAPI key container and an `AT_KEYEXCHANGE` key, as required for Schannel
server credentials. After certificate creation, the transient key handle is
destroyed and the provider context is released before Schannel credential
acquisition so the named private-key container is persisted and can be
reopened by Schannel. The container is process-specific and deleted during
cleanup; the private key is not written to the repository or exported. The
client uses manual credential validation, retrieves the remote certificate,
builds a chain using only a private in-memory exclusive-root store containing
the fixture certificate, accepts the expected
`nexaos-compat.local` hostname, and requires SSL policy to reject a different
hostname. No system certificate store is changed and no network access is
used by this fixture.

After the handshake, the client encrypts a bounded application payload and
the server decrypts and compares it byte-for-byte. The server then performs
the reverse exchange. Both use `SECPKG_ATTR_STREAM_SIZES`,
`EncryptMessage`, and `DecryptMessage`; this is actual Schannel record
protection, not only ClientHello construction. The test does not cover OS-wide
trust-store policy, CRL/OCSP revocation, client certificates/mutual TLS,
renegotiation, or all cipher suites. Current-head Wine execution is pending.

The earlier ClientHello-only fixture remains separate: it acquires outbound
TLS 1.2 credentials and validates the bounded first-leg handshake record.
That smoke is useful as a small diagnostic but does not substitute for the
full client/server and data-protection flow above.

## Process-management coverage and known Wine gap

The owned x86/x64 Job Object fixture verifies `SetInformationJobObject` accepts
`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, assigns a suspended child, checks
membership with `IsProcessInJob`, verifies basic process accounting, resumes
the child, and confirms that closing the final job handle terminates it. This
covers real process-group lifecycle behavior beyond the basic
`CreateProcess` smoke.

Extended-limit readback is tested as a separate optional diagnostic so that
the behavioral test remains independent of a known Wine implementation gap.
Wine 10.0's `NtQueryInformationJobObject` implementation zero-fills the
output for `JobObjectExtendedLimitInformation` and returns success, while
`NtSetInformationJobObject` forwards the limit flags to the server and the
server uses `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` when the final handle closes.
This is confirmed directly in the
[Wine 10.0 query implementation](https://github.com/wine-mirror/wine/blob/b073859675060c9211fcbccfd90e4e87520dc2c2/dlls/ntdll/unix/sync.c#L748-L839),
[Wine 10.0 job-handle close path](https://github.com/wine-mirror/wine/blob/b073859675060c9211fcbccfd90e4e87520dc2c2/server/process.c#L414-L424),
and [Wine's own kill-on-close conformance test](https://github.com/wine-mirror/wine/blob/b073859675060c9211fcbccfd90e4e87520dc2c2/dlls/kernel32/tests/process.c#L2974-L3010).
Microsoft documents the query function as retrieving limit and job-state
information
([QueryInformationJobObject](https://learn.microsoft.com/en-us/windows/win32/api/jobapi2/nf-jobapi2-queryinformationjobobject)).
The runner therefore reports the readback case as **SKIP**, with the returned
flags in the log, rather than treating the known zero-filled result as proof
that kill-on-close itself failed. A future Wine version that returns the
configured flags will make this diagnostic pass automatically. This remains
a real compatibility gap to track, not a claim of full Job Object support.

This batch does not test CPU, memory, I/O, nested-job, breakaway, completion-port,
or job notification policies. Those remain separate compatibility work.

## Baseline evidence and limitations

The prior validated checkpoint before the ECDSA expansion was
`6ebb48a3f60697ccbfb1171d008264446a3f3cca`. Its real Wine 32-bit/64-bit
smoke passed **70 total; 68 passed; 2 skipped; 0 failed**. This included the
Win32/API and COM fixtures, CNG symmetric known-answer tests, RSA-2048
PKCS#1 signing/public-key export-import/verification, DPAPI, WinHTTP, WinINet,
CryptoAPI and certificate-policy fixtures, Schannel ClientHello generation,
MSI lifecycle checks, Direct3D 9/10/11/12, DXVK, and VKD3D-Proton 3.2.
The two skips were only the documented Job Object extended-limit readback
diagnostic in each architecture; the behavioral kill-on-close tests passed.

The subsequent ECDSA P-384 expansion was validated on commit
`4e77b0bfd9f0522043e259333b4ad309eedb19b8`: its fixture passed in both x86
and x64 Wine, and the combined Wine run reported **72 total; 70 passed; 2
skipped; 0 failed**. Both skips were the documented Job Object extended-limit
readback diagnostic; the behavioral kill-on-close checks passed. This head
also passed all seven required PR workflows: desktop validation, Rust checks,
PE parser fuzz smoke, dependency security audit, anti-cheat compatibility
preflight, real-world PE corpus validation, and Windows compatibility smoke.
The pinned UMU job also passed with UMU 1.4.4-1, UMU-Proton-11.0-2e, and Steam
Linux Runtime 4 build 4.0.20261110.268882, including execution of the x64
Windows GUI fixture in a private Proton prefix.

This is CI evidence for the listed software versions and test environment. It
does not establish universal Windows API coverage, every .NET version, every
Direct3D feature, Windows kernel drivers, UWP/MSIX, all services, every
GPU/driver combination, or publisher approval for protected online software.
Audio coverage currently checks WinMM device discovery and timers, not physical
audio playback. Physical-hardware and publisher-confirmed results must be
tracked separately.

## Legacy Direct3D 8 path

The PE profiler classifies direct or delay-loaded `d3d8.dll` imports as
`direct3d8_to11`. NexaCompat routes that requirement through the shared
DXVK/WineD3D policy. When DXVK is selected, the managed-prefix verifier
requires both `d3d8.dll` and its D3D9 dependency `d3d9.dll` in each
architecture-specific Windows system directory. A package that lacks the
D3D8 component therefore cannot be marked ready for this workload. Rendering
and application behavior still require compatibility-matrix validation on
the relevant host driver and hardware.

## Legacy DirectX helper, input, and audio prerequisites

The PE profiler now records imported legacy helper DLL families separately from
the core Direct3D device paths: D3DX 9/10/11 helpers, versioned D3D shader
compiler DLLs, DirectInput 8, XInput 1.3, XACT Engine 3, and XAudio 2.9.
Static and delay-load imports are both considered. This remains dependency
evidence only; runtime-loaded dependencies can still be absent from the PE
tables, and an import does not prove that the code path executes.

For Wine prefixes, a missing supported DLL can map only to a fixed reviewed
Winetricks verb. XACT chooses its 32-bit or 64-bit verb from the inspected PE
architecture. Before any repair is started, NexaCompat queries the installed
Winetricks list-all catalogue and refuses to run if the command fails, the
catalogue is malformed, or any required verb is unavailable. Setup remains
visible and requires user consent; no quiet or licence-bypass flags are used.
UMU/Proton prefixes are not modified by this Wine-only repair path. These
components still require application-level testing after provisioning.

## Next shared API gaps

The read-only PE inspector reports ordinary imports, the PE Delay Import
Descriptor table (including RVA-based and legacy VA-based descriptors), and
the CLR/COM descriptor plus bounded CLR metadata-root version and flags. A CLR
header proves only that the PE declares the CLR execution model; its metadata
version is not an exact .NET Framework target.

The desktop inspector reads the adjacent `.runtimeconfig.json` (maximum
1 MiB), legacy `.exe.config` XML (maximum 256 KiB, with DTD/entity declarations
rejected), and selected `.deps.json` manifest (maximum 4 MiB). Sidecars must
be regular non-symlink files. Duplicate JSON keys, unsafe dependency asset
paths, invalid XML structures, and excessive metadata counts are rejected.
Runtime profile schema version 1 distinguishes modern framework-dependent
and self-contained declarations, and represents legacy `supportedRuntime`
entries as ordered fallback choices rather than simultaneous dependencies.

For legacy .NET Framework applications, the target SKU is retained separately
from the CLR version. In particular, CLR `v4.0` is shared by .NET Framework
4.0 through 4.8.1; the optional SKU identifies the specific target. This
follows Microsoft's documented `supportedRuntime` semantics: the SKU names
the Framework release, while the CLR version is shared across the 4.x family.
The launch assessment checks the selected prefix for the architecture-
appropriate Wine Mono DLL under
`C:\windows\mono\mono-2.0\bin`. This confirms that Wine Mono runtime files
for that architecture exist in that prefix; it does not guarantee that every
Framework API or application will work. It also does not infer a precise
installed Wine Mono version from the directory name.

The dependency-manifest reader selects only the manifest's declared
`runtimeTarget` and reports that target's library, managed runtime asset, and
native asset counts plus a bounded list of relative asset names. It never
loads, extracts, resolves, or executes those assets. A dependency manifest
without a matching runtime configuration remains an unresolved target hint;
it does not prove a shared runtime is installed. The Wine Mono runtime
directory check follows Wine's built-in `mscoree` lookup for local Mono files.

The Wine CI stages the official KeePass 2.62 portable Windows release using
the publisher-published SHA-256 and archive size. In disposable x86 and x64
Wine prefixes it installs the pinned Wine Mono runtime, disables updater
checks, triggers and plug-ins through KeePass' documented enforced
configuration, then starts the real WinForms application under Wine. A
dedicated native window probe verifies that KeePass creates its visible main
window and closes cleanly. The smoke opens no database and supplies no
credentials. This tests actual managed desktop startup; it does not claim
that every KeePass feature, plug-in, auto-type path, or every other .NET
Framework application works under Wine Mono.

The Compatibility Test Lab also runs a controlled x86/x64
`LoadLibraryW`/`GetProcAddress` fixture and verifies Wine `+loaddll` reports
the separate DLL. That trace is limited to the owned fixture (1 MiB, 45
seconds); it is not a general trace of arbitrary applications or individual
API calls. User-initiated real-application module profiling remains follow-up
work.

These profiles and prefix checks are diagnostic only. They do not install or
modify runtimes, emulate the complete .NET host/framework resolution algorithm,
verify every API, or prove that Wine can run the specific application.

## API-family dependency profiles and evidence assessment

The read-only PE inspector now groups recognized ordinary and delay-load DLL
imports into broad API-family hints. It recognizes classic NT/Win32 libraries
and known Windows API-set contract prefixes for core file/synchronization,
User32/GDI, shell/COM, networking, and UCRT families. It also recognizes
Direct3D 9/10/11/12 and DXGI, Winsock, WinHTTP/WinINet, CryptoAPI/CNG/DPAPI,
Schannel, MSI, CLR, audio, registry and service-control libraries, printing,
and accessibility. API-set classification identifies a dependency family; it
does not resolve the OS API-set namespace to its forwarded host DLL. Every family retains
the DLL names that caused the classification. Unknown DLL names are not
guessed into a family.

These profiles are dependency hints only. An imported DLL does not prove a
specific API executes, and APIs resolved at runtime can be missing from import
tables. The Windows application launch status reports the families derived
from the selected executable's static and delay-load imports, alongside the
existing managed-runtime and native dependency assessments.

The Rust nexa-compat policy helper exposes assess-profile in addition to
the runtime planning command. A profile is scoped to one exact runtime name,
runtime version, and architecture. Evidence for another Wine/Proton build or
the other PE architecture cannot satisfy it. Missing, ambiguous, unknown, or
unreferenced evidence is unverified; partial support is not promoted to
available; an unavailable required family blocks the profile. A fully covered
API-family profile is still not proof that the complete application works:
application-level behavior, dynamic dependencies, graphics hardware, services,
drivers, and protected sessions require their own tests.

## Windows API-set namespace and import resolution

The PE inspector now parses caller-supplied Windows API Set namespace schema
version 6 using bounded offsets, sizes, counts, UTF-16 validation, and hash
index checks. It resolves a contract to an importer-specific implementation
host when one is present, otherwise to the default host. Contract names are
not treated as physical DLL filenames. Unknown contracts and contracts with
no applicable host mapping fail explicitly; the resolver never guesses a
target from the contract name.

The resolve_imports_with_api_sets function applies this redirection to
direct imports and at every hop while following forwarded exports. It uses
the same caller-supplied export catalogue, applies importer-specific mappings
before default mappings, and preserves the original importing library in
diagnostics. The result is a symbolic, module-relative resolution plan. A separate
caller-controlled binding stage can receive loaded-module names, base
addresses, and image sizes, validate every export RVA and IAT destination,
then write the corresponding 64-bit target pointers as one failure-atomic
operation. The PE preparation request can optionally supply the API Set schema and
importing module name, so ordinary API-set imports are mapped before the
symbolic IAT plan is built. The API resolver also handles API-set contracts
inside forwarded exports. The PE preparation API exposes IAT binding as
`PreparedImage::bind_imports`; its caller must load and verify dependency
modules and supply their actual mapped ranges. This path does not discover or
load DLLs, map the importing image into a process, assign memory protections,
or execute the image.

This is a schema-v6 parser and offline resolution stage, not yet live API-set
namespace acquisition from a running process, support for every historical
schema version, or a complete Windows loader. The import resolver and symbolic IAT binder accept consistent 4-byte
PE32 and 8-byte PE32+ pointer slots, reject mixed-width plans, and check
32-bit module address ranges before writing pointers. The bounded
`prepare_image` pipeline now prepares PE32 x86 images with HIGHLOW
relocations and PE32+ AMD64 images with DIR64 relocations. It still produces
non-executable image data and does not discover or load dependencies, map the
image into a live process, assign executable page protections, or start the
program. Runtime integration must supply the correct schema for the selected
compatibility environment and validate the actual host module before launch.

## Native Visual C++ dependency assessment

The read-only PE inspector also identifies known Visual C++ runtime DLL
families from ordinary and delay-load imports (2005, 2008, 2010, 2012, 2013,
and 2015 and later (v14 family)). This is a dependency hint, not proof that a redistributable
package is required: applications may ship app-local DLLs, and dynamic
LoadLibrary/GetProcAddress use is not necessarily represented in the import
tables.

Before a registered application launches, NexaOS now performs a bounded,
read-only check for each detected DLL in the executable's application directory
and the architecture-correct selected prefix directory (system32 for x64 or
win32 prefixes; syswow64 for x86 workloads in a win64 prefix). DLL names are
matched case-insensitively. Prefix and directory paths must be owned by the
current user, non-symlinked, and not group/world writable; candidate files must
be regular, non-symlinked, non-empty, user-owned files without group/world write
permission. Directory enumeration is capped at 4096 entries.

The assessment is surfaced in the Windows application launch diagnostics. A
missing import is reported but does not currently trigger an automatic
redistributable download or installation, and does not by itself block launch:
app-local loading, dynamic resolution, and publisher-specific setup still need
runtime evidence. No unverified installer is executed. A future provisioning
resolver must use a reviewed, architecture-aware prerequisite manifest with
publisher provenance, pinned integrity metadata, explicit user/admin consent
where needed, per-prefix rollback, and post-install verification. Presence is
not a security attestation or proof of compatibility.


After this batch is validated, expand the shared compatibility matrix around
system trust-store and revocation behavior, Schannel client-certificate/mutual-TLS handling, renegotiation and cipher-suite coverage,
additional CNG signature modes, key-import edge cases, and KDFs after the Wine 11.0 extended-curve lane is validated; extended job-limit
query semantics, persistent COM registry/DLL activation, service-control
behavior where supported, display/input/audio
devices, and suspend/resume.
Prioritize APIs used by many applications rather than implementing features
for individual titles.
