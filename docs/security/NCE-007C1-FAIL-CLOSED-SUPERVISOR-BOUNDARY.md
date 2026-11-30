# NCE-007C1 — Fail-closed supervisor boundary

## Delivered
- Add the `nexa-sandbox-supervisor` crate to the Rust workspace.
- Validate stable application IDs and absolute `.exe` candidate paths.
- Centralize the mandatory isolation-control list.
- Make enforcement receipts and launch-permit construction private to the crate.
- Reject incomplete enforcement receipts.
- Keep the Linux backend unavailable so every launch remains blocked until real enforcement exists.

## Explicit limitations
This is the first implementation slice, not a completed sandbox. It does not create namespaces, mount a filesystem view, install Landlock or seccomp, apply cgroup limits, securely pin executable file descriptors, supervise process trees, spawn processes, or start Wine. The desktop must remain preview-only. No unsandboxed fallback is allowed.

## Next engineering gates
1. Implement descriptor-based executable and grant resolution.
2. Implement namespace and mount setup in a dedicated Linux backend.
3. Apply Landlock and seccomp before untrusted code can run.
4. Apply resource limits, descriptor/environment hygiene, and process-tree supervision.
5. Produce enforcement receipts only after every mandatory control is successfully installed and verified.
6. Test benign fixtures in disposable Linux VMs before integrating Wine.
