# Broker policy audit correlation

Reviewed broker policy commits can use an audit-aware transaction method. It preflights audit capacity and sequence availability, performs the existing revision compare-and-swap, then records the exact policy diff against the resulting revision. Failed policy commits do not create success records.

The bounded in-memory log retains at most 1,024 records and 8,192 change entries, evicting oldest records and tracking eviction counts. A single record is capped at 8,192 changes. It excludes app runtime data and user identity.

## Security boundary

This is operational diagnostic history, not a security-grade audit trail. It is volatile, can be lost on process crash, is not tamper-evident, and does not authenticate who approved a change. Production still requires protected durable storage, authenticated actor identity, a monotonic anti-rollback anchor, and a tamper-evident append design. The policy backend remains an interface contract; no privileged filesystem adapter is implemented.

Tests are authored for revision correlation, failed-commit behavior, ordering, bounded eviction, and size limits. They have not been run.
