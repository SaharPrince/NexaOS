# Sandbox profile and broker Downloads grant integration

The declarative sandbox profile can now be validated against the broker policy
for a specific application. If a profile requests the user-granted Downloads
mount, validation requires both a Downloads read or write capability and at
least one explicit path scope for the same app identity. Grants belonging to
another application cannot satisfy the check.

This is a cross-policy consistency check only. The Linux sandbox adapter must
still mount only the approved subtrees through trusted directory descriptors
and enforce path resolution against symlink and mount escapes. The check does
not create a mount, authorize a broker request, or enable process execution.
