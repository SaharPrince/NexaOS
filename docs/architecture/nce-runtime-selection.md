# NCE runtime selection and offline packaging

NexaOS's compatibility layer is intended to ship its supported runtime components as part of the OS image or signed OS updates. A normal user should not need to download or configure a separate compatibility stack after installation.

The current runtime selector is deliberately limited to deterministic package planning:

- Desktop application workloads require an exact, locally-described Wine component.
- Game workloads require an exact, locally-described Proton component.
- Additional components (for example graphics translation or audio/input bridges) must be explicitly listed as exact ID/version/kind requirements.
- Architecture must match exactly.
- Only components marked redistribution-approved with a legal-review reference and included notices are selectable.
- Missing, ambiguous, unreviewed, wrong-backend, or wrong-architecture components fail closed.
- There is no network lookup, latest-version fallback, install operation, runtime loading, or process execution in this module.

## Packaging pipeline still required

1. Pin exact upstream source revisions and patches for every component.
2. Complete per-component and per-file license review; package all required notices and corresponding source offers/source archives where required.
3. Build reproducibly in a controlled environment and record provenance.
4. Produce signed manifests and authenticate them against a pinned trust root.
5. Verify downloaded/update payload hashes and signatures before installation.
6. Include the approved runtime set in the install image; stage updates atomically with rollback.
7. Keep immutable shared runtime assets read-only and isolate mutable per-app prefixes/data.
8. Test application and game compatibility on the supported hardware/driver matrix before publishing claims.

A valid metadata manifest is not proof that a runtime payload is authentic, installed, secure, or compatible. No actual Wine/Proton binaries are integrated yet, and the selector does not enable execution.
