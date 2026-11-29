# NCE-007C authenticated broker IPC contract

## Status

**Design contract only. No authenticated broker transport is implemented.** The current JSON parser produces untrusted request data, and `BrokerPolicy` is a pure evaluator. Neither establishes the identity of the process making a request. Windows executable launch remains disabled.

This document defines the minimum boundary that a future implementation must satisfy. It is not evidence that peer authentication, replay protection, or broker enforcement currently works.

## Trust model

The broker must never derive application identity, permissions, or launch authority from fields supplied by the client. In particular, `BrokerRequest.app_id` is an untrusted claim. A valid JSON frame, a nonzero request ID, and a syntactically valid app ID prove nothing about the sender.

The only authority for a connection is a launch record created by the trusted supervisor after it has completed all launch checks. The record must bind:

- A cryptographically random, single-use launch identifier and connection challenge.
- The canonical application ID selected by the supervisor, not copied from a client request.
- The inspected executable's SHA-256 digest and immutable file identity.
- The selected runtime component IDs, versions, and authenticated payload digests.
- The validated sandbox profile digest and policy epoch.
- The expected UID/GID and child PID, plus a pidfd held by the supervisor for the child's lifetime.
- The connection's creation time, expiry/deadline, and revocation state.

A record is not valid merely because a client knows its identifier. It must remain private to the supervisor and broker, be bound to the kernel-authenticated peer, and be invalidated on child exit, timeout, policy change, or explicit revocation.

## Connection authentication

1. The supervisor creates the launch record only after the security gates and sandbox setup succeed.
2. The broker accepts a local Unix-domain stream connection and obtains peer credentials from the kernel (for Linux, `SO_PEERCRED`). It must reject missing, malformed, unexpected, or mismatched credentials.
3. The broker matches the peer PID and expected UID/GID to exactly one live supervisor launch record. The supervisor-held pidfd is used to track that exact process lifetime; a numeric PID alone is not a durable identity because PIDs can be reused.
4. The broker verifies that the record is active, unexpired, not revoked, and bound to the expected executable/runtime/sandbox digests. The broker must not accept a client-selected launch ID as proof.
5. The connection is bound to that record for its lifetime. Reconnects require a fresh authenticated connection and a fresh connection challenge. Ambiguous matches fail closed.

The socket directory must be owned by the trusted broker, have restrictive permissions, reject symlink substitution, and be created/resolved relative to trusted directory descriptors. Socket cleanup must not unlink a path that has been replaced by another object.

## Request processing and replay resistance

- Retain the existing bounded, versioned, strict JSON parser as a syntax layer only. Keep unknown fields and unknown operations rejected.
- Associate each accepted connection with one authenticated launch record. Ignore the request's claimed app ID for authorization; reject it if it differs from the record's canonical app ID.
- Require strictly increasing per-connection sequence numbers in addition to request IDs. Reject duplicate, stale, zero, or out-of-order values. A reconnect starts a new sequence space only after fresh authentication.
- Bound frame size, outstanding requests, response size, queue depth, and processing time. Apply read/write deadlines and cancellation; disconnect on framing errors or protocol violations.
- Reauthorize every operation against the current policy epoch at the moment it is used. Revocation must affect already-open connections and in-flight work; do not rely only on authorization performed at connect time.
- Bind filesystem operations to pre-opened trusted directory descriptors and kernel-enforced resolution constraints. A validated relative path is not authorization to follow symlinks or cross mounts.
- Resolve network requests only through the broker's constrained network path. Exact hostname/port policy alone is not sufficient protection against DNS rebinding or connecting to disallowed resolved addresses; validate the actual destination at connection time and define redirect behavior.
- Return structured, bounded errors that do not disclose host paths, credentials, or unrelated application state.

## Failure and lifecycle rules

Any credential mismatch, missing launch record, pidfd exit, record expiry, replay, policy-epoch mismatch, broker restart, malformed frame, timeout, or partial enforcement failure must deny the operation. There is no fallback to trusting the client-supplied app ID and no direct host-access fallback.

On child exit or revocation, stop accepting requests for the record, cancel in-flight operations, close broker-owned descriptors, and invalidate the record. The supervisor remains responsible for process-tree cleanup and sandbox resource teardown; broker disconnect is not proof that descendants have exited.

## Required adversarial acceptance tests

- A client claims another app ID or guesses/replays another launch identifier.
- A process with the same UID but a different PID attempts to use the connection.
- PID exit and reuse occur while a connection or request is active.
- A child reconnects after its record expires or is revoked.
- Duplicate, reordered, stale, and concurrent request sequence numbers arrive.
- Policy changes or permission revocation occur during an in-flight operation.
- Socket path replacement, symlink races, stale sockets, and broker restart occur.
- A malicious client floods frames, stalls mid-frame, exceeds limits, or disconnects during an operation.
- DNS answers change between authorization and connection, including private, loopback, link-local, and otherwise prohibited destinations.
- Child exit, descendant survival, cancellation, and broker restart do not leak descriptors or preserve stale authority.

## Exit criteria

NCE-007C remains open until the transport, kernel peer authentication, supervisor launch-record binding, replay controls, point-of-use authorization, revocation, lifecycle cleanup, and adversarial tests are implemented and independently reviewed on every supported kernel baseline. Parser and policy unit tests do not close this gate.


## Implemented pure identity-binding model (not transport authentication)

The planner now has a pure BrokerPeerCredentials value, a supervisor-owned BrokerLaunchIdentity, and exact PID/UID/GID comparison producing a BrokerPeerBinding. BrokerSession::from_peer_credentials consumes that binding and derives the session app ID from the launch record. The previous direct BrokerSession::new(app_id) constructor is now test-only, so production callers cannot create a broker session by supplying an app ID alone.

This narrows the API but does not establish credential provenance: only a future Linux adapter can prove that the credential tuple came directly from the kernel. It must also retain a pidfd or equivalent stable process handle and revoke the session when that process exits. Until that adapter exists, the NCE-007C gate remains open and no broker operation may be exposed to an untrusted process.



## Session binding and terminal revocation model

Every `BrokerSession` now contains a `BrokerPeerBinding`; the type no longer permits an unbound session state. The binding accessor returns a required reference rather than an optional value. This is an internal invariant only: it does not prove that the adapter obtained the credential tuple from the kernel.

A session also exposes a terminal `revoke()` transition. After revocation, request acceptance, ordinary authorization, and logged authorization all fail with `PeerRevoked`, without advancing the request sequence or appending a decision record. The transition is idempotent. The trusted transport/supervisor adapter must invoke it after pidfd/process-exit notification, disconnect, expiry, or other loss of authority; this pure session object does not monitor those events or cancel already-running OS operations.

The production integration must serialize revocation with request dispatch and cancel/close any in-flight broker work and descriptors. The session API now also provides `revoke_if_supervisor_terminal(&SupervisorLifecycle)`: it performs an idempotent local revocation only after the supplied lifecycle has reached `Exited` or `Failed`. For a running child, the trusted adapter must not advance to either terminal phase until it has observed exit and completed the platform-specific wait/reap operation. A termination request or a `Terminating` phase is not sufficient.

This helper does not authenticate the lifecycle event, monitor a pidfd, close descriptors, cancel in-flight operations, or make revocation atomic with a real transport dispatcher. Those remain responsibilities of the future trusted adapter. A caller that can fabricate lifecycle events can fabricate terminal state; the pure model is not a security boundary. NCE-007C remains open until that adapter and lifecycle enforcement exist.
