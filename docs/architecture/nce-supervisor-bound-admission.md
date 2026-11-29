# Supervisor-bound runtime admission

## Purpose

NCE now couples a validated sandbox/resource admission to one supervisor lifecycle handle. This prevents a second session for the same application from replacing the budget reservation underneath the first session.

## Lifecycle and accounting

- Admission compiles the sandbox plan and reserves all resource dimensions before registering an active session.
- Each session owns a non-cloneable handle, app identity, lifecycle state, and bounded diagnostic event log.
- Stop and termination requests do not release accounting.
- A running failure enters termination-pending state and keeps its reservation.
- Accounting is released once only after the lifecycle accepts ProcessExited and reaches Exited or Failed.
- Invalid lifecycle events leave accounting and the event log unchanged.
- A completed session cannot transition or release again.
- A second active session for the same app is rejected rather than replacing its reservation.

## Security boundary and limitations

This is orchestration of an in-memory accounting model, not a process supervisor. ProcessExited is still an assertion from the caller. The future Linux adapter must authenticate its invocation path, bind the session to a supervisor-owned child identity (preferably a pidfd or child handle), wait for and reap the entire process tree, and only then submit the terminal event.

The module does not prove peer credentials, observe kernel process state, enforce cgroups, persist reservations across crashes, or reserve physical resources. If the supervisor disappears without a terminal event, the reservation remains allocated in this model; this conservative leak is preferable to prematurely admitting more workloads. The next production step is a trusted Linux process adapter with explicit child ownership and crash-recovery semantics.

## Validation

Unit tests are authored for normal exit, failure/reap ordering, duplicate active admission, invalid events, repeated completion, and failed admission. They have not been executed in this implementation phase.
