# Wine COM LocalService buffer defect

## Finding

The Chrome Enterprise MSI failure is caused, at least in the observed updater
activation path, by a fixed-size buffer in Wine's COM service activation code.

Wine's \`dlls/combase/rpc.c:create_local_service()\` reads the AppID
\`LocalService\` registry value into \`WCHAR buf[CHARS_IN_GUID]\`. The constant
is 39, which is appropriate for a brace-form GUID plus its null terminator,
but \`LocalService\` contains a Windows service name, not a GUID.

The pinned Google Updater service name in the CI fixture is:

\`\`\`text
GoogleUpdaterInternalService159.0.8140.0
\`\`\`

It requires 41 UTF-16 code units including its terminator. With a 39-character
buffer, \`RegQueryValueExW\` returns 234 (\`ERROR_MORE_DATA\`) and reports 82
required bytes. Wine's current code accepts the value only when that call
returns \`ERROR_SUCCESS\` and the type is \`REG_SZ\`; otherwise it emits the
misleading warning \`No LocalService value\` and returns
\`REGDB_E_CLASSNOTREG\`.

The same registry key and value are readable through the relevant 32-bit
registry view. A size-query followed by a dynamically sized read succeeds.
This isolates the immediate failure from a missing registry value or a
general WOW64 registry-view read failure.

## Evidence

The controlled diagnostic workflow on commit
\`4c8bbd46a8cde29b7e7131c2fe284eae0fc3ea65\` completed all three runtime lanes
successfully:

- Wine 10 / Debian Trixie: the 39-character probe returns
  \`ERROR_MORE_DATA\` (234); a dynamically sized read returns the expected
  service name.
- Wine 12.0 RC2 / Debian Experimental: the same 39-character and dynamic-read
  results are reproduced; x86 COM activation returns \`0x80004002\`.
- Wine 11 / Debian Sid: Chrome's MSI custom action fails earlier, before the
  updater registration is available, so this lane does not independently
  exercise the same LocalService value.

The x86 probe can read the CLSID, AppID, and LocalService value from the
32-bit view. The x64 probe sees that registration in the explicit 32-bit
view, not its default 64-bit view. This is expected for this x86 updater
service and is not a reason to copy or spoof registrations into another view.

## Upstream source state

The defect is present in Wine's 12.0-rc2 source commit
\`a2dbe4e6354dfa797077a08d9674ddd274530a98\` and the current Wine upstream
\`dlls/combase/rpc.c\` retrieved during this investigation. The relevant code
uses the GUID-sized buffer and treats every non-success result as if the
LocalService value were absent.

- [Wine 12.0-rc2 source at the investigated commit](https://github.com/wine-mirror/wine/blob/a2dbe4e6354dfa797077a08d9674ddd274530a98/dlls/combase/rpc.c)
- [Current Wine upstream source](https://github.com/wine-mirror/wine/blob/master/dlls/combase/rpc.c)

## Candidate patch

\`patches/wine/0001-combase-read-localservice-using-registry-size.patch\`
replaces the GUID-sized stack buffer with a dynamically allocated buffer.
It first queries the registry value size, bounds the allocation, validates
the value type and byte count, and appends a terminating WCHAR before calling
\`start_local_service\`.

This is a candidate downstream/upstream patch, not yet a shipped NexaOS
runtime fix. NexaOS currently installs Debian's \`wine\` and \`wine32:i386\`
packages from the configured archive; the live-build path does not compile
Wine from source or apply local Wine patches. The patch must not be described
as active in the ISO until a reproducible patched-runtime build, package
integration, and real-app test have passed.

The diagnostic fixture itself is intentionally read-only: it does not
rewrite updater registry entries, create fake services, or modify the
installed application. The experimental source patch changes Wine's generic
COM string handling, not Chrome-specific identifiers.

## Remaining compatibility failures

The latest Windows compatibility smoke run remains a failure with three
separate real-app failures:

1. Chrome Enterprise MSI exits with Wine code 91 and no confirmed MSI
   transaction. The LocalService buffer defect explains the updater COM
   activation failure observed in the controlled diagnostic.
2. LibreOffice Calc accepts the CSV import dialog and creates a visible
   \`SALFRAME\`, but that frame has an empty title. The current strict test
   cannot prove the document title/content and should not be weakened merely
   to turn the test green.
3. Visual Studio Code starts a child \`Code.exe\` process but does not produce
   a visible editor window in the Debian Trixie Wine 10 smoke environment.
   A separate Wine 11 / Debian Sid diagnostic did produce an editor window,
   but the operating-system base and Wine version both differ, so that result
   does not isolate the cause.

The project-owned runtime suite remains 78 passed, 4 skipped, and 0 failed;
the optional real-app suite reports 10 passed, 1 skipped, and 3 failed.
These figures are evidence for the tested CI environment, not a universal
Windows-compatibility percentage.
