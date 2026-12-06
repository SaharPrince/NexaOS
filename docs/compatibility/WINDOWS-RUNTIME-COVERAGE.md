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
| WinHTTP | HTTP GET/200 response and bounded body read through a local loopback server with proxy disabled |
| GUI and controls | Window creation, edit/button/list-view controls, events and message-loop shutdown |
| GDI | Drawing, fonts, text and pixel readback |
| Shell | Known-folder APIs and shell-link save/load round-trip |
| COM/OLE | Automation variants, BSTR conversion, SAFEARRAY, IStream read/write/seek, shell COM objects |
| Networking | Winsock 2.2 local TCP client/server round-trip |
| Multimedia | WinMM audio-device capability discovery and multimedia timer APIs |
| Graphics | Direct3D 9/10/11/12 device/render/readback; DXVK and VKD3D-Proton paths where available |
| Managed runtime | .NET Framework smoke application through the installed Wine-compatible runtime |
| Installer lifecycle | Owned MSI install, repair and uninstall fixtures |

The Unicode file/mapping, Unicode environment, TLS, waitable timer, and CNG
SHA-256 additions are part of the current PR change. DPAPI and WinHTTP loopback
fixtures are added as separate x86/x64 test programs. These cases remain
pending until the corresponding Wine execution workflow passes.

## Baseline evidence and limitations

The last fully validated compatibility baseline, commit
`09de75e3978f630cbb7afd00daaa1d9a1229e3e6`, passed the real Wine 32-bit/64-bit
smoke: 40 passed, 0 skipped, 0 failed. It also passed the desktop, Rust, PE
corpus, parser fuzz, dependency audit, and read-only anti-cheat host-preflight
workflows. Subsequent Unicode, memory-mapping, timer, CNG, DPAPI, and WinHTTP
fixture additions are not part of that baseline and must pass a fresh run
before being counted as validated.

Two intermediate expanded-fixture runs reported 38 passed and 2 failed,
both at the Unicode-file test in x86 and x64. The current fixture uses a
pre-created temporary file and a Unicode rename; the Wine test runner now also
sets an explicit UTF-8 locale. That validation remains pending. It also does not establish universal Windows API coverage, support for
every .NET version, every Direct3D feature, Windows kernel drivers, UWP/MSIX,
all services, every GPU/driver combination, or publisher approval for protected
online software. Physical-hardware and publisher-confirmed results must be
tracked separately.

## Next shared API gaps

After this batch is validated, expand the shared compatibility matrix around
WinINet, certificate/TLS and trust-store behavior, additional CNG primitives,
process/job semantics, COM registration and activation, service-control
behavior where supported, display/input/audio devices, and suspend/resume.
Prioritize APIs used by many applications rather than implementing features
for individual titles.
