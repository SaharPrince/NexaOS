# Resuming policy audit after existing revisions

A fresh in-memory audit log can now be initialized with a trusted baseline policy revision. This lets an installation whose current policy is already at revision N record the next policy change at N+1, rather than incorrectly requiring the history to start at revision 1.

The baseline is an anchor supplied by the caller after validating the persisted policy. It does not restore older audit records, prove the baseline is authentic, or provide durable crash recovery. A production backend must load policy and audit state from a protected, transactionally consistent source.
