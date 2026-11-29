# Monotonic broker policy audit revisions

The in-memory broker policy audit now enforces a contiguous revision sequence. The first recorded commit must be revision 1; every subsequent record must be exactly the previous revision plus one. Duplicate, skipped, and rolled-back revisions are rejected before audit state changes.

The reviewed transaction preflights its expected next revision before attempting policy persistence, then appends the matching committed revision. This catches accidental audit-log reuse with a mismatched policy history. It does not solve crash consistency between two independent stores: production must commit policy and audit through one durable transaction or a recoverable write-ahead protocol, and anchor the sequence against rollback.

Tests are authored for revision gaps, duplicates, rollback, and successful continuation. They have not been run.
