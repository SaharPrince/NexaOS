# Broker policy review gate

Broker policy transactions now require confirmation of the exact deterministic change list before persistence. Any subsequent mutation invalidates that confirmation. Commit also remains revision-bound and uses the backend's atomic compare-and-swap contract.

This is a user-interface workflow guard: it prevents accidental commits that skipped or changed the displayed preview. It is not a cryptographic approval, identity check, or substitute for an authenticated consent UI. A production UI must render the complete change list (including app identity, capability grants/revocations, network endpoints, and Downloads scopes), obtain an explicit user action, and call confirmation only for the exact list shown.

The transaction store still requires a production backend with privileged ownership, durable atomic replacement, and anti-replay protection. The in-memory test backend is not suitable for system policy storage.

Tests have been authored for missing confirmation, mismatched preview, invalidation after further mutation, successful reviewed commit, and stale revision conflict. Tests have not been executed.
