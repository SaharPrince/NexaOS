# NCE launch preparation orchestration

NCE now has a single non-executing preparation API that composes the existing PE inspector, exact runtime component selector, sandbox-profile validator, and minimal child-environment constructor.

The coordinator performs these steps in order:

1. Inspect the PE image without executing it.
2. Derive the required runtime architecture from the inspected PE metadata and reject a mismatched runtime request.
3. Resolve exact, locally-described, redistribution-approved runtime components.
4. Validate the declared sandbox profile and bounded per-app directories/resource limits.
5. Construct the child environment from the explicit allowlist.
6. Return a launch assessment with the evidence, selected component identities, sandbox declaration, child environment, and blockers.

A successful assessment is **not** launch authorization. The result hardcodes `execution_enabled = false` and records outstanding payload authentication, installed-image verification, Linux enforcement, authenticated broker, privacy-canary, independent review, and process-launch-adapter requirements.

This API deliberately does not accept arbitrary shell strings, download components, verify cryptographic signatures, read host environment variables, create namespaces, mount filesystems, configure cgroups, install seccomp/Landlock rules, open broker sockets, or create processes.

## Shell-free invocation integration

The coordinator also exposes a combined preparation entry point that returns the normal launch assessment together with a bounded RuntimeInvocationPlan. Runtime entrypoint, working directory, executable path, and fixed runtime arguments are validated as separate values; callers must pass them directly to a process API and must never join them into a shell command. This closes the data-model gap between launch assessment and invocation description, but it does not validate filesystem object identity, open paths safely, authenticate the runtime binary, enforce the sandbox, or authorize process creation. The combined result continues to report execution disabled.
