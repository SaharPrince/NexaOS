# EAC Linux v2 read-only preflight

## Purpose

NexaOS includes a read-only diagnostic for the host requirements documented by
Epic for Easy Anti-Cheat Linux v2. It is a compatibility readiness check, not
an anti-cheat implementation, attestation result, publisher approval, or game
launch permission.

Run it with:

```sh
python3 scripts/nexaos_anticheat_preflight.py
python3 scripts/nexaos_anticheat_preflight.py --json
```

## Observable checks

The diagnostic inspects only local kernel and firmware-exposed state:

- UEFI Secure Boot efivar value.
- TPM major version exposed by sysfs.
- IOMMU groups and explicit kernel command-line passthrough options.
- Kernel Lockdown mode.
- `kexec_load_disabled`.
- Active Linux Security Modules, including BPF.

It performs no writes, does not invoke privileged commands, does not change
firmware or boot settings, and does not launch Steam, Wine, Proton, a game, or
an anti-cheat process.

## Checks intentionally left unknown

Two requirements cannot be reliably certified by these local file checks:

- Whether the active kernel and any out-of-tree modules are signed by a key
  currently accepted by Epic.
- Whether the current boot produced measured-boot evidence that Epic accepts.

Those remain **unknown** until verified through the vendor's documented
attestation path. The report therefore never grants launch authorization.
A publisher must also enable the relevant anti-cheat path for each individual
game; the community catalogue cannot establish that approval.

## Status meanings

- `blocked`: at least one observable mandatory prerequisite failed.
- `needs_vendor_verification`: no observed failure, but one or more
  requirements still need trustworthy vendor verification.
- `ready_for_vendor_verification`: all modeled checks passed. This is still
  not a game launch authorization or a guarantee of anti-cheat acceptance.

Epic's requirements can change. Keep this diagnostic aligned with the current
Epic documentation and treat vendor attestation as authoritative.

Reference:
https://onlineservices.epicgames.com/news/introducing-easy-anti-cheat-linux-v2
