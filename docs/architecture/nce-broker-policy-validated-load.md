# Validated broker policy loading

The broker policy store now validates every backend-provided snapshot before exposing it to a caller. Schema version, non-zero revision, policy bounds, application identifiers, endpoint grants, and path scopes are checked through the same validation path used for writes.

An empty store remains distinct from an invalid store. Invalid or unsupported persisted data returns an error; callers must fail closed and must not silently reuse stale in-memory grants.

This does not make a backend trustworthy. The production implementation still needs privileged ownership, descriptor-relative filesystem access, atomic durable replacement, anti-rollback protection, and authenticated broker-only writes. The in-memory backend remains test-only.

Tests are authored for valid load, absent policy, zero revision, and unsupported schema. They have not been run.
