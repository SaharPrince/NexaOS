# NCE-007C1 — Fail-closed supervisor boundary

## Delivered

The `nexa-sandbox-supervisor` workspace crate establishes a typed launch-authorization boundary:

- Stable application IDs and absolute `.exe` candidate paths are validated.
- The mandatory isolation controls are enumerated centrally.
- A launch permit cannot be constructed by callers.
- A permit can only be produced after an in-crate backend returns a complete enforcement receipt.
- Incomplete receipts are rejected.
- The current Linux backend returns `BackendUnavailable` for every request.
- The crate does not spawn processes, invoke a shell, or start Wine.

## Why execution remains blocked

This is the first implementation slice, not the completed sandbox. No kernel controls are installed yet. In particular, the crate does not create namespaces, mount a filesystem view, install Landlock or seccomp, apply cgroup limits, pin executable file descriptors, or supervise process trees. It therefore cannot issue a valid enforcement receipt.

The desktop must continue to treat `.exe` activation as preview-only. Do not add an unsandboxed fallback and do not treat the presence of Bubblewrap, Wine, or a kernel feature as proof of enforcement.

## Next implementation slices

1. Implement descriptor-based executable and grant resolution.
2. Implement namespace and mount setup in a dedicated Linux backend.
3. Apply Landlock and seccomp before any untrusted process can execute.
4. Apply resource limits and descriptor/environment hygiene.
5. Add process-tree supervision and transactional teardown.
6. Produce enforcement receipts only from the code path that successfully applied and verified every mandatory control.
7. Exercise the backend using benign fixtures in disposable Linux VMs before wiring Wine into the desktop.

## Test invariants

- Invalid application IDs and non-absolute/non-EXE paths are rejected.
- An unavailable backend blocks launch.
- A partial enforcement receipt cannot authorize launch.
- A complete receipt must contain every mandatory control, with duplicates removed.
- No public API can manufacture a permit or receipt.
