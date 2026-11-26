# NCE release-manifest metadata model

The compatibility crate now defines a strict, bounded metadata model for future NexaOS OS/runtime releases. It validates schema version, product/channel/architecture identity, nonzero release sequence and security epoch, package count, unique package IDs, exact SHA-256 text shape, package size, SBOM/provenance references, dependency references, dependency cycles, and signature-envelope metadata.

This is deliberately **not** cryptographic verification. The signature field is untrusted text until a separately reviewed trust-store implementation verifies it against an authenticated release key. Likewise, digest syntax validation does not hash any payload. The module does not download, install, modify trusted version state, switch boot slots, or recover a failed update.

The next implementation gate must add maintained cryptographic verification, authenticated key rotation/revocation, persistent anti-rollback state, payload hashing, safe archive extraction, transaction staging, A/B or equivalent recovery, and power-loss tests. Until then, no update package is trusted by this parser.
