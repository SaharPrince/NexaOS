# Broker policy transaction no-op protection

Transactions now reject commits whose deterministic diff is empty. This prevents empty transactions and idempotent permission operations from advancing the revision or generating empty audit records. The caller can inspect `has_changes()` before asking for review.

The backend contract is also explicit about production durability requirements: cross-process writer serialization, durable file and directory synchronization, trusted broker-only writes, and rollback protection anchored outside the replaceable policy file. A simple JSON file with atomic rename is not sufficient by itself to prevent replay of an older valid snapshot.

No privileged filesystem backend is introduced here. Tests are authored for empty transactions, idempotent grants, unchanged persisted revision, and absence of audit entries. They have not been run.
