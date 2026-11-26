# NCE child environment and privacy boundary

## Current implementation

The compatibility crate provides a pure environment constructor that accepts only supervisor-owned, typed values: a private per-app home directory, a private per-app temporary directory, an optional policy-selected locale, and an optional policy-selected timezone. It does not read the host process environment and does not launch a child.

The initial allowlist is intentionally small: `HOME`, `TMPDIR`, `TMP`, `TEMP`, optional `LANG`, and optional `TZ`. It excludes loader overrides, shell search paths, SSH agent sockets, session-bus addresses, display credentials, and arbitrary user variables. Graphics/display access must be provisioned separately through a reviewed broker/sandbox design; an environment variable alone must never be treated as authorization.

## Integration requirements

- The supervisor must create app-private directories and pass their trusted canonical paths.
- The eventual launcher must construct the actual child environment from this API rather than inherit `std::env::vars()`.
- Runtime-specific required variables must be added only through a reviewed, documented allowlist with explicit tests.
- Environment values must be encoded without shell interpolation; process creation must use structured argv and a fixed executable path.
- NCE-007D must seed host-side canary values for common credential/session variables and prove they do not appear in the child environment or accessible filesystem view.

## Limits

This module is a policy helper, not a sandbox. It cannot prevent the child from reading host files, reaching inherited descriptors, or accessing IPC endpoints. Those protections require NCE-007B enforcement and NCE-007C authenticated broker isolation. No execution gate is closed by this module alone.
