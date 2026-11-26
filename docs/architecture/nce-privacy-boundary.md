# NCE application privacy and credential boundary

## Security objective

A Windows application running through NCE must not inherit the user's general
session secrets merely because it was launched from the desktop. Compatibility
must not turn a single untrusted EXE into access to browser profiles, SSH keys,
cloud tokens, password stores, personal documents, or other applications'
private data.

This document defines the NCE-007D acceptance contract. It is a design and
implementation checklist, not evidence that the boundary is already enforced.

## Required defaults

- No inherited environment variables except an explicit, minimal allowlist
  required by the runtime. Strip tokens, cloud credentials, proxy credentials,
  SSH agent sockets, desktop portal secrets, and unrelated application state.
- No broad mount or bind access to the user's home directory.
- Each Windows application receives a stable app identity and separate
  writable data/cache/config directories.
- One app's writable data must not be visible to another app by default.
- Runtime shared files are immutable and read-only to applications.
- No automatic access to browser cookies, password stores, SSH/GPG keys,
  host credential agents, or desktop keyrings.
- Clipboard, notifications, downloads, camera, microphone, removable media,
  and network access require separate explicit capabilities.
- Secrets must never be placed in command-line arguments, logs, crash reports,
  environment variables, or compatibility prefixes.
- A permission denial must not silently fall back to a broader host path.

## Credential access model

NCE should not pass host credentials directly into the compatibility process.
Where an integration genuinely needs an authenticated operation, expose a
narrow brokered action with a specific purpose, destination, and lifetime.
The broker should perform the operation on behalf of the app and return only
the minimum result required. It must not return reusable refresh tokens or
general-purpose credential material.

The first implementation should deny all host credential access. Any later
exception requires a separate threat model, explicit user consent, auditable
scope, revocation, and independent security review.

## App data lifecycle

- App identity is stable across launches but not user-controlled through an
  untrusted broker message.
- Data directories are created with restrictive ownership and permissions.
- Directory access is descriptor-based; string prefix checks are not a
  containment boundary.
- Uninstall removes executable/runtime references but should offer a clear
  choice before deleting user-created app data.
- Resetting an app must affect only that app's state.
- Backup and sync must be opt-in and must preserve the app isolation boundary.

## Desktop integration

Use desktop portals or a similarly mediated API for file pickers, open/save
dialogs, notifications, and other host interactions. A selected file should be
passed as a narrowly scoped file descriptor or portal handle, not by granting
the app broad access to the containing directory.

## Acceptance tests

NCE-007D cannot be accepted until automated tests demonstrate:

1. A launched process receives no unexpected host secrets or credential
   environment variables.
2. It cannot read browser profile directories, SSH/GPG material, host keyrings,
   unrelated app data, or arbitrary home-directory files.
3. Per-app data isolation holds across two apps and across restart/uninstall.
4. File-picker grants expose only the selected object and are revocable.
5. Clipboard, notification, downloads, and network capabilities are denied
   unless independently granted.
6. Denials and crash reports do not disclose secret values or sensitive file
   contents.
7. Broker restart, app crash, user logout, and system suspend revoke transient
   handles and grants safely.

No Windows runtime may be connected to the host desktop session until these
properties are implemented and independently reviewed.
