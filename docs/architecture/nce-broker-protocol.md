# NCE broker request protocol (data-only foundation)

## Implemented parser boundary

The compatibility crate now defines protocol version 1 and a bounded JSON
request parser. It accepts only a small set of typed operations: app-data and
downloads read/write, exact network endpoint requests, clipboard read/write,
and notifications. Unknown fields and operations are rejected. Frames larger
than 64 KiB, zero request IDs, unsupported versions, malformed app IDs,
unsafe relative paths, and invalid endpoints fail closed.

This is a pure parser. It does not open a socket, implement stream framing,
authenticate a peer, persist grants, or execute an operation. The request's
app_id field is untrusted input and must never be treated as proof of identity.

## Required transport contract

A production transport must be a local Unix-domain socket with restrictive
filesystem permissions and kernel peer credentials (for example,
SO_PEERCRED). The broker must bind the kernel-authenticated peer PID/UID and
the NCE-created launch record to an app identity. A caller-supplied app_id
alone is never sufficient.

The transport must:

- Use length-delimited frames with a hard maximum before allocating payloads.
- Enforce protocol version negotiation and reject unknown mandatory fields.
- Authenticate the peer on every connection and bind it to a live launch record.
- Apply per-request deadlines, cancellation, and bounded concurrency.
- Prevent request replay where an operation is not naturally idempotent.
- Close the connection on malformed framing or repeated protocol violations.
- Return structured, bounded errors without disclosing host paths or secrets.
- Recheck authorization at the moment an operation is performed.
- Fail closed if the policy store, peer credentials, or launch record is unavailable.

## Operations deliberately excluded

There is no generic command execution, shell invocation, arbitrary host path,
arbitrary file descriptor request, process spawning, privilege escalation,
dynamic library injection, or unrestricted socket operation in the protocol.

File-picker integration should use a separate portal-mediated flow and return
a narrowly scoped handle. It must not be represented as a general path grant.

## NCE-007C acceptance remains blocked

The parser tests are not broker tests. NCE-007C requires a real authenticated
transport, launch-record binding, authorization-at-use, revocation behavior,
timeouts, cancellation, restart semantics, adversarial malformed-frame tests,
and independent review. Until then, the compatibility planner must not enable
runtime execution or host-resource access.
