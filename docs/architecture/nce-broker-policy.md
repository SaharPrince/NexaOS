# NCE broker policy and enforcement contract

## Scope

The compatibility engine needs a narrow, auditable boundary between an
untrusted Windows application and host resources. The first Rust policy module
is intentionally a pure decision engine: it maps an authenticated application
identity and a typed operation to allow/deny. It does not perform I/O, create
processes, open files, create sockets, or claim to provide a sandbox.

## Policy invariants

- Deny by default. An unknown application has no capabilities.
- Permissions are independent. Read access never implies write access.
- No wildcard capability and no arbitrary host path grant.
- Network permission is an exact normalized host and port pair. No wildcard
  host, implicit subdomain, or implicit port range.
- App identifiers are opaque stable IDs, never PIDs, usernames, or paths.
- Malformed paths and endpoints fail closed.
- Revocation affects subsequent policy decisions immediately.
- The broker must authenticate the peer using kernel-provided process identity
  and a trusted launch record. It must never trust an app ID supplied only in
  an untrusted IPC message.

## Required Linux enforcement before NCE-007B can be accepted

The policy result is not a security boundary until an enforcement adapter is
implemented and tested. The adapter must:

1. Create an unprivileged per-app execution identity and avoid ambient
   capabilities, supplementary groups, and inherited sensitive file handles.
2. Use mount/user/PID/network namespaces where supported, with explicit
   namespace ownership and teardown.
3. Set no_new_privs; apply a reviewed seccomp profile after required runtime
   initialization; deny unexpected syscalls.
4. Apply Landlock or an equivalently reviewed filesystem boundary, with
   per-app data directories and no broad home-directory mount.
5. Use descriptor-relative filesystem access. Resolve paths beneath already
   opened directory descriptors and reject symlinks/mount escapes; lexical
   traversal checks alone are insufficient.
6. Apply cgroup resource ceilings for memory, CPU, process count, and I/O where
   supported. Resource-control failure must not silently create an unrestricted
   process.
7. Keep host networking disabled unless policy grants it. Enforce destination
   restrictions at the network boundary; DNS resolution and IP changes must
   not create a policy bypass.
8. Use a small typed IPC protocol with message-size limits, versioning,
   request deadlines, peer authentication, and strict parsing.
9. Ensure broker failure, timeout, malformed messages, and policy-store
   corruption all fail closed.
10. Record auditable decisions without logging credentials, message contents,
    or sensitive paths.

## Important limitation of exact host grants

A hostname/port check in the policy layer is not sufficient network
containment. The enforcement adapter must resolve and pin approved addresses
for a connection, prevent DNS rebinding and redirect-based policy expansion,
and revalidate every connection. Redirects, proxies, QUIC, raw sockets, and
IPv6 must have explicit policy. Until then, network access remains disabled
for compatibility applications.

## Adversarial validation gate

Before runtime execution is considered, test at minimum:

- Path traversal, absolute paths, Windows drive paths, UNC paths, symlinks,
  hard links, bind mounts, procfs/sysfs exposure, and race conditions.
- Forged app identities, PID reuse, descriptor passing, malformed IPC,
  oversized frames, replayed requests, broker restarts, and timeouts.
- Namespace escape attempts, privilege transitions, setuid/setgid files,
  capabilities, ptrace, process injection, and unexpected child processes.
- Network DNS rebinding, redirects, alternate IP families, proxy variables,
  raw sockets, and attempts to contact loopback, link-local, and private
  addresses.
- Memory exhaustion, fork bombs, CPU starvation, file descriptor exhaustion,
  and cleanup after forced termination.

NCE-007B/C remain unaccepted until implementation evidence and independent
security review exist. The policy module is a foundation for that work, not a
claim that isolation is already active.


## Typed request parser

A version-1 bounded JSON parser now exists in the compatibility crate. It
rejects unknown operations/fields, oversized frames, invalid app identifiers,
invalid relative paths, and malformed endpoints. It does not authenticate the
request's app ID or perform I/O. Production transport requirements and the
remaining NCE-007C gate are documented in
`nce-broker-protocol.md`.

## Bounded decision diagnostics

The compatibility crate now offers an optional in-memory decision log. A
record contains only a monotonic local sequence, stable app ID, broker request
ID, and the typed allow/deny result. It intentionally excludes paths, clipboard
data, notification bodies, credentials, and network payloads.

The log has a caller-selected capacity bounded to 4,096 records. When full, it
evicts the oldest record and increments an eviction counter. This makes memory
use predictable, but means it is diagnostic telemetry rather than a durable
or complete security audit trail. Production audit requirements still need a
separately reviewed protected persistence adapter, explicit retention policy,
tamper-evidence, and failure handling.

The recorded authorization path consumes the request sequence before policy
evaluation and records both allow and deny decisions. A replay is rejected
before another record is created. If recording fails, the method returns an
error and callers must not perform the requested operation.