# NexaOS isolation-policy model

This crate defines and validates the structured filesystem policy that a future
Linux isolation backend may consume. It is intentionally non-executing.

## Current behavior

- Validates stable application and user-grant identifiers.
- Requires absolute, lexically normalized host paths and rejects the filesystem root.
- Rejects overlapping host paths and duplicate grant identifiers.
- Produces a deterministic mount plan with private state, scratch space,
  read-only runtime roots, and individually scoped user grants.
- Defaults the proposed environment to clear-and-rebuild and networking to
  disabled.

## Critical limitation

**A SandboxPlan is not a sandbox and does not authorize process launch.**
The crate performs lexical validation only. It does not resolve symlinks,
pin file descriptors, prevent TOCTOU races, apply Landlock or namespaces,
filter syscalls, change process identity, or execute a child process.

The next implementation must use descriptor-based path resolution, a reviewed
supported-kernel baseline, kernel-enforced filesystem/process boundaries,
resource limits, inherited-descriptor checks, and adversarial Linux integration
tests. If any required control is unavailable, startup must fail closed.
No unsandboxed fallback is permitted.
