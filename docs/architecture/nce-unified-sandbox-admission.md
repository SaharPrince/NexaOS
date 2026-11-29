# Unified sandbox planning and aggregate resource admission

This batch adds two connected planning layers.

## Sandbox plan compiler

`compile_sandbox_plan` validates a sandbox profile against the exact app's
broker grants, derives deterministic cgroup-v2 settings, emits only private
app-data and read-only-runtime mount intents, and carries exact broker network
endpoints. User Downloads are represented as broker-mediated directory scopes
with separate read/write booleans; they are deliberately not converted into
direct filesystem mounts, which could widen permissions.

The plan contains logical mount kinds rather than host path strings or file
descriptors. A production supervisor must open trusted roots, resolve mounts
without symlink or mount escapes, apply cgroup and per-process limits, and
verify every applied setting. The plan never grants execution authorization.

## Aggregate resource budget

`ResourceBudget` tracks concurrent app reservations across memory, normalized
milli-core CPU, process count, and file-descriptor limits. Reservation updates
are transactional: the candidate aggregate is checked before replacing the
current map, so a rejected app or profile update preserves previous usage.
CPU reservations round upward to avoid under-accounting fractional capacity.

This is an in-memory admission model, not a kernel reservation. The supervisor
must reconcile reservations with actual process lifecycle events and enforce
per-app limits through cgroup v2 and rlimits. A crash-safe production scheduler
will also need persistent ownership records and protection against stale reservations.
