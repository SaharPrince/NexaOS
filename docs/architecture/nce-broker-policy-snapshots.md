# Broker permission snapshot format

The compatibility broker now has a bounded JSON snapshot format for its in-memory
permission policy. The format uses deterministic ordered maps/sets, rejects unknown
struct fields, enforces a 64 KiB input/output ceiling, caps application and
per-application endpoint counts, and revalidates app identifiers and exact
host/port grants after parsing.

This is **not** a secure persistence backend. JSON has no signature or MAC and
does not prevent rollback. A production adapter must store snapshots atomically
under privileged ownership, serialize concurrent updates, authenticate the
requesting application through kernel peer credentials, and protect the storage
against untrusted modification and replay. The snapshot parser must never be
treated as proof of authorization by itself.

Network endpoints remain exact lowercase DNS host and nonzero port pairs;
wildcards and implicit subdomains are not supported. Path permissions remain
capability-level only and still require descriptor-relative, symlink-safe
filesystem enforcement in the Linux broker.
