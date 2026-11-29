# Versioned broker policy persistence contract

Broker grants now have a versioned snapshot envelope with a monotonically
increasing revision and a compare-and-swap backend interface. The codec rejects
unknown envelope fields, unsupported schema versions, zero revisions, invalid
policy contents, and inputs beyond the bounded snapshot size.

The commit helper accepts only revision 1 for an empty store and exactly the
next revision thereafter. A backend must make the compare-and-swap atomic and
durable; a successful return must mean the replacement survives a crash.

This remains an interface plus in-memory test backend, not production storage.
It does not authenticate the snapshot, prevent an attacker from restoring an
older valid revision, or enforce filesystem permissions. Production must anchor
the revision in protected storage (or a hardware-backed monotonic mechanism),
restrict backend access to the broker, and provide crash-safe atomic replacement.
