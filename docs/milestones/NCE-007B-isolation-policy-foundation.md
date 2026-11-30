# NCE-007B: Unprivileged isolation policy foundation

## Status

**First policy-model increment implemented on a review branch; kernel enforcement is not implemented.** This increment does not satisfy NCE-007B acceptance criteria and does not authorize process creation or Windows executable launch.

## Scope of this increment

The nexa-isolation-policy crate establishes a small, deterministic Rust representation of the proposed per-application filesystem view:

- Stable, restricted application and grant identifiers.
- Lexically validated absolute host paths; filesystem root and traversal components are rejected.
- Explicit private-state, scratch, read-only runtime, and user-grant mount purposes.
- Read-only runtime roots and exact access modes for individual user grants.
- Rejection of overlapping host paths, duplicate grant IDs, and excessive policy entries.
- A cleared-and-rebuilt environment policy and disabled-by-default network policy.

## Security limitations

The model validates path syntax, not filesystem identity. It does not resolve symlinks, prevent races, pin file descriptors, apply namespaces, Landlock, seccomp, cgroups, or create an isolated process. The generated plan is descriptive data only.

A future backend must:
1. Select and document the supported Linux kernel baseline and required Landlock ABI.
2. Resolve resources through file descriptors and reject symlink/path replacement races.
3. Establish user/mount/PID namespaces or a reviewed equivalent without privilege escalation.
4. Apply filesystem restrictions before untrusted code can run.
5. Clear environment and close unintended inherited descriptors.
6. Apply bounded CPU, memory, process, and file-descriptor limits.
7. Fail closed if any mandatory control is unavailable.
8. Demonstrate adversarial cross-app, host-path, symlink-race, descriptor, and environment-canary tests in Linux integration CI.

The backend must be reviewed independently before it is connected to any launcher. No PE execution is enabled by this milestone increment.

## Validation

Unit tests cover identifier validation, path-shape rejection, root-path rejection, overlap detection, duplicate grants, bounded policy size, read-only runtime roots, and deterministic grant destinations. Passing these tests validates the policy model only; it is not evidence of operating-system isolation.
