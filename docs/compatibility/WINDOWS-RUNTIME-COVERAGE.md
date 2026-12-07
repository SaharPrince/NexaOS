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
| Win32 file and process APIs | Temporary file I/O, registry create/query/delete, threads, events, process creation and exit status |
| Unicode and file mapping | Wide-character file paths and environment variables, file-backed mappings, map/unmap/flush/readback |
| Thread and timer APIs | TLS allocation/set/get/free and waitable timer signaling |
| Windows CNG | SHA-256 provider discovery, object/hash length queries, hash lifecycle and known-answer verification |
| DPAPI | User-context protect/unprotect with optional entropy, description preservation, and plaintext round-trip verification |
| WinINet | Direct HTTP GET, status query, and bounded response read against a local loopback server |
| Legacy CryptoAPI | `PROV_RSA_AES` SHA-256 provider, hash update, and known-answer verification through CryptoAPI |
| Certificate and SSL policy | Test-only root in an in-memory exclusive trust store, offline two-certificate chain construction, server-auth EKU, matching hostname acceptance, and exact `CERT_E_CN_NO_MATCH` rejection for a mismatched hostname; no TLS handshake |
| WinHTTP | HTTP GET/200 response and bounded body read through a local loopback server with proxy disabled |
| GUI and controls | Window creation, edit/button/list-view controls, events and message-loop shutdown |
| GDI | Drawing, fonts, text and pixel readback |
| Shell | Known-folder APIs and shell-link save/load round-trip |
| COM/OLE | Automation variants, BSTR conversion, SAFEARRAY, IStream read/write/seek, shell COM objects; custom local class-object registration/activation, QueryInterface, method dispatch and revocation (new fixture pending CI) |
| Networking | Winsock 2.2 local TCP client/server round-trip; named-pipe duplex byte-mode IPC, state discovery, bidirectional payload round-trip and disconnect (x86/x64 Wine CI passed) |
| Dynamic module loading | Owned x86/x64 executables call `LoadLibraryW`/`GetProcAddress` for a companion DLL; Wine `+loaddll` must report the module, with a 1 MiB log cap and 45-second timeout; no API relay trace |
| Multimedia | WinMM audio-device capability discovery and multimedia timer APIs |
| Graphics | Direct3D 9/10/11/12 device/render/readback; DXVK and VKD3D-Proton paths where available |
| Managed runtime | CLR descriptor/flags are extracted from PE32/PE32+; an adjacent, bounded `.runtimeconfig.json` produces versioned profile v1 with TFM, framework dependencies, deployment declaration and roll-forward setting; no managed file is executed during inspection |
| Installer lifecycle | Owned MSI install, repair and uninstall fixtures |

The Unicode file/mapping, Unicode environment, TLS, waitable timer, CNG
SHA-256, DPAPI, WinHTTP, WinINet, legacy CryptoAPI SHA-256, and offline
certificate-chain/SSL hostname-policy cases passed in both x86 and x64 Wine
prefixes on commit `1c313ba2355d1f25651efb9e654eb8f1a235d31f`.
The Wine job reported **50 passed, 0 skipped, 0 failed** in run
https://github.com/SaharPrince/NexaOS/actions/runs/47635394523.
The runner sets `C.UTF-8` explicitly so the Unicode path fixture exercises
wide-character conversion under a deterministic UTF-8 locale.

The offline certificate-chain and SSL hostname-policy fixture uses only an
embedded test root in a private in-memory store; it does not alter the host
trust store or open a network connection. It is a certificate-policy test,
not a Schannel TLS handshake.

The duplex named-pipe IPC fixture passed in both x86 and x64 Wine
prefixes. It verified a local duplex connection, byte-mode handle state,
buffer metadata, exact bidirectional payloads, server completion, and clean
disconnect.

## Baseline evidence and limitations

The latest fully validated commit is
`c23fa3e3e646bd911a650f821a7dad97ac6550e3`. Its real Wine 32-bit/64-bit
smoke passed **52/52 checks, 0 skipped, 0 failed**, including checksum-pinned
7-Zip 26.06, Notepad++ 8.9.9.1, SumatraPDF 3.6.1, owned Win32/API and named
pipe IPC fixtures, DPAPI, WinHTTP, WinINet, CryptoAPI and certificate-policy
fixtures, MSI lifecycle checks, Direct3D 9/10/11/12, DXVK, and
VKD3D-Proton 3.2.

The same commit passed desktop validation without building an ISO, Linux and
Windows Rust tests, formatting, Clippy with warnings denied, external PE layout
validation, Linux and Windows PE corpus validation, parser fuzz smoke,
dependency audit, and read-only EAC Linux v2 host preflight.

This is CI evidence for the listed software versions and test environment. It
does not establish universal Windows API coverage, every .NET version, every
Direct3D feature, Windows kernel drivers, UWP/MSIX, all services, every
GPU/driver combination, or publisher approval for protected online software.
Audio coverage currently checks WinMM device discovery and timers, not physical
audio playback. Physical-hardware and publisher-confirmed results must be
tracked separately.

## Next shared API gaps

The read-only PE inspector now reports ordinary imports, the PE Delay Import
Descriptor table (including RVA-based and legacy VA-based descriptors), and
the CLR/COM descriptor plus bounded CLR metadata-root version and flags. A CLR
header is evidence that the PE declares the CLR execution model; its metadata
version is not an exact .NET Framework target and does not prove that a
compatible runtime is installed. The desktop inspector also reads only the
executable's adjacent `.runtimeconfig.json` file (maximum 1 MiB, regular
non-symlink file, duplicate JSON keys rejected). Profile schema version 1
distinguishes framework-dependent declarations from `includedFrameworks`
self-contained declarations and preserves the TFM, framework names/versions,
and `rollForward` value. This is metadata evidence only: it does not verify
that a framework is installed, that self-contained files exist, or that Wine
can run the specific .NET application. A CLR-only executable without a
runtimeconfig remains an unknown deployment/runtime target rather than being
assigned a guessed .NET Framework version. The Compatibility Test Lab also
runs a controlled x86/x64 `LoadLibraryW`/`GetProcAddress` fixture and verifies Wine
`+loaddll` reports the separate DLL. That trace is limited to the owned fixture
(1 MiB, 45 seconds); it is not a general trace of arbitrary applications or
individual API calls. User-initiated real-application module profiling remains
follow-up work.

The desktop launch path now performs a read-only managed-runtime assessment
for the selected Wine prefix. For framework-dependent .NET apps it checks
the standard prefix-local shared-framework directories under
`Program Files\dotnet\shared` and, for 32-bit workloads in a 64-bit prefix,
`Program Files (x86)\dotnet\shared`. It reports exact requested versions
separately from other installed versions and validates directory/file types,
ownership, and writable permissions before counting a runtime payload.
Self-contained declarations are reported only when the expected host/runtime
files are present beside the application; this is not a compatibility test.

The assessment intentionally does not emulate .NET roll-forward selection,
enumerate custom `DOTNET_ROOT` or registry install locations, verify publisher
signatures of app-local frameworks, or prove a runtime will execute correctly
under Wine. Alternate versions are not labelled compatible. The assessment is
diagnostic only: it neither blocks a launch on a negative default-location
scan nor downloads, installs, or modifies a runtime or Wine prefix.

After this batch is validated, expand the shared compatibility matrix around
full Schannel TLS handshakes and system trust-store/revocation behavior,
additional CNG primitives, process/job semantics, persistent COM registry/DLL activation, service-control
behavior where supported, display/input/audio
devices, and suspend/resume.
Prioritize APIs used by many applications rather than implementing features
for individual titles.
