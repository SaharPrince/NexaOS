# NexaOS executable and isolation security validation plan

## Purpose

Define a repeatable, authorized security-validation process for NexaOS's own PE inspection and future application-isolation components. This plan is not evidence that a sandbox exists or that arbitrary Windows executables are safe to run.

## Test environment

- Use disposable QEMU/VMware guests with snapshots and no shared host folders, clipboard, USB passthrough, or host credentials.
- Keep test networking disabled by default. Enable only a deliberately scoped test network when a specific network-policy case requires it.
- Use benign, purpose-built PE fixtures and synthetic files. Do not use personal, production, or unknown executables as test inputs.
- Keep the host OS, personal files, browser sessions, password stores, and gaming accounts outside the test boundary.
- Capture the NexaOS commit, VM image hash, kernel version, test command, and result for every run.

## Stage A: data-only PE inspection

The PE inspector must continue to report `execution: NOT_ATTEMPTED`. Fuzz and regression tests should cover:

- Truncated DOS, PE, COFF, optional-header, section, and directory structures.
- Extreme and overflowing offsets, sizes, counts, alignments, and RVA-to-file mappings.
- Overlapping sections and directories, malformed strings, invalid certificates, and malformed relocation blocks.
- Unsupported machine types, PE32/PE32+ differences, unusual but valid compiler output, and overlay data.
- Bounded image-layout planning after successful inspection.

Expected result: deterministic structured rejection or a bounded plan; no panic, out-of-bounds access, unbounded allocation, process creation, or execution.

## Stage B: isolation backend (only after kernel enforcement exists)

Do not mark this stage testable against a production launcher until the backend applies mandatory controls before untrusted code can run.

Test these invariants with a harmless purpose-built test application:

1. **Filesystem confinement:** default-deny host paths; only app-private state and explicitly granted paths are visible.
2. **Path resolution:** symlink replacement, parent traversal, mount changes, and path races cannot redirect a grant to an unapproved host object.
3. **Application separation:** app A cannot read or modify app B's private state.
4. **Credential isolation:** host keyrings, browser profiles, SSH/API keys, and unrelated launcher sessions are absent.
5. **Descriptor hygiene:** no unintended host file, socket, directory, or privileged descriptor is inherited.
6. **Environment hygiene:** host tokens, secrets, and unrelated environment values are not inherited.
7. **Process boundary:** the app cannot inspect or signal unrelated host processes or acquire additional privileges.
8. **Network policy:** disabled means no network capability; allowed access is explicit and independently testable.
9. **Resource limits:** memory, CPU, process count, file descriptors, and temporary storage remain bounded.
10. **Revocation and teardown:** grants are removed and app processes are terminated or contained according to documented policy.
11. **Failure atomicity:** missing kernel features, broker errors, invalid policy, or setup failures prevent launch; there is no unsandboxed fallback.

## Stage C: executable compatibility

After the isolation backend passes independent review and all mandatory gates, test only a curated, benign compatibility suite inside disposable VMs. Start with simple GUI and console programs, then add progressively more complex applications.

For each sample record architecture, imports, runtime dependencies, launch result, resource use, filesystem/network permissions, and whether the app's publisher officially supports the environment. Compatibility success is not a security verdict.

Do not bypass anti-cheat, tamper with protected game processes, evade publisher controls, or use real account credentials during validation.

## Finding workflow

For every suspected issue:

1. Preserve the failing input and exact commit/environment details.
2. Reduce it to the smallest reproducible fixture.
3. Classify impact and prerequisites; distinguish parser robustness from a real isolation-boundary failure.
4. Add a regression test that fails before the fix.
5. Implement the narrowest correct fix without weakening unrelated protections.
6. Run the focused regression test, full workspace tests, Clippy, formatting, fuzz smoke, and applicable Linux/Windows CI.
7. Re-run the original reproduction and confirm the expected boundary behavior.
8. Document residual limitations. Do not close a finding solely because a test no longer crashes.

## Release gate

No Windows executable launch is enabled by this plan. The launcher remains disconnected until the kernel-enforced backend, threat-model review, adversarial integration suite, and release approval are complete.
