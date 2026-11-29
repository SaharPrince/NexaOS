# Reviewable broker permission transactions

Broker permission updates can now be staged against a specific versioned
snapshot. The caller can grant or revoke capabilities, exact network endpoints,
and Downloads directory scopes on a private copy, then preview a deterministic
diff before persistence. Commit writes only the next revision through the
existing compare-and-swap backend contract; stale transactions are rejected.

The transaction helper does not itself provide durable storage or authenticate
the user approving a change. Production UI must show the complete diff and
obtain explicit consent before calling commit. The backend must remain protected
against modification and rollback. The policy diff is a review aid, not a
cryptographic audit record.
