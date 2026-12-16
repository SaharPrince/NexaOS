# NexaCompat Windows application test lab

**Initial matrix expansion:** 2026-12-12  
**Workflow:** `.github/workflows/windows-compatibility.yml`  
**Purpose:** reproducible regression tests for selected Windows applications under Wine in an isolated CI environment.

## Real application matrix

| Application | Fixture and provenance | Test performed | Important limits |
|---|---|---|---|
| 7-Zip 26.06 | Publisher release, SHA-256 pinned | x86/x64 install, archive creation, integrity check and extraction round-trip | Not a full feature/format certification |
| Notepad++ 8.9.9.1 | Publisher release, SHA-256 pinned | x86/x64 install, opens a test document window, clean close | No plug-in or updater certification |
| SumatraPDF 3.6.1 | Publisher release, SHA-256 pinned | x86/x64 portable launch, opens a fixed local PDF, clean close | No full PDF-format conformance claim |
| KeePass 2.62 | Publisher portable release, SHA-256 and size pinned | x86/x64 .NET/Mono WinForms window startup and clean close | No password database or credential is created |
| Google Chrome stable | Google Enterprise MSI, Authenticode signer checked | x64 MSI install, local headless DOM and JavaScript marker | Uses `--no-sandbox` only in an unprivileged disposable CI prefix; this does not certify Chrome's production sandbox on Wine |
| Mozilla Firefox stable | Mozilla stable MSI, Authenticode signer checked; resolved version/hash printed in CI | x64 MSI install and headless local-page screenshot | Does not certify online sign-in, extensions, DRM or production sandbox behaviour |
| LibreOffice 26.8.3 | Document Foundation stable Windows x64 MSI, SHA-256 pinned | MSI install, Writer text-to-PDF and Calc CSV-to-XLSX workflows | This is LibreOffice, **not Microsoft Office**; it does not establish Office MSI or Click-to-Run compatibility |
| OpenTTD 15.3 + OpenGFX 8.0 | Official Windows x86/x64 game archives and official open-source graphics set, all SHA-256 pinned | Windows command-line startup, offline OpenGFX-backed new-game window startup and clean close | No long gameplay session, audio or multiplayer certification | 
| Visual Studio Code stable | Official Microsoft Windows x64 archive; Code.exe Authenticode signer verified | Version/bootstrap query and opens a local UTF-8 text file in its Windows editor window | Uses `--no-sandbox` and disables extensions only in an unprivileged disposable CI prefix; no extensions, sign-in or updates are certified |

## Microsoft Office and commercial games

Microsoft Office is intentionally not replaced by LibreOffice in the compatibility claims. Office MSI-era editions and Microsoft 365 Click-to-Run are separate deployment/runtime targets. Meaningful testing requires a legally obtained installer, a supported test license/activation route, exact edition/build, and evidence for Word, Excel, PowerPoint, sign-in and update workflows. The CI workflow must not store product keys, account credentials or user documents.

Commercial games with store entitlements or publisher-controlled anti-cheat cannot be certified by launching a generic executable. Each supported title needs a lawful distribution/entitlement path and separate evidence for launch, graphics, input, networking, anti-cheat initialization and protected online play. No anti-cheat bypass or unsupported Windows kernel driver is part of this lab.

## Diagnostic evidence

The existing Wine compatibility job now writes its complete console output and application-specific MSI/browser/game logs to a GitHub Actions artifact named `nexaos-windows-compatibility-logs-<run-id>`. Artifacts are retained for 14 days. CI checks that the log directory is writable, stores it inside the workspace volume, and copies MSI verbose logs out of disposable prefixes before cleanup. Moving-channel Firefox, Chrome and VS Code binaries are checked by Authenticode signer; fixed releases and OpenGFX assets are checksum-verified before execution.

All application tests run as an unprivileged CI user in disposable x86/x64 Wine prefixes under a private Xvfb display. Test inputs are fixed and project-controlled. The fixture downloader does not accept caller-provided executable paths or arbitrary installer URLs.

## Interpreting results

A passing test means only the workflow stated in its row passed in the CI Wine environment. It does not prove full application compatibility, hardware performance, NexaOS ISO integration, or support for every release/build. The Windows compatibility test count is not a Windows compatibility percentage. Failures should be tied to the exact application build, prefix architecture, installer log and Wine/runtime versions.