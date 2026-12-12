# Easy Anti-Cheat Linux v2 integration gate

## Purpose

NexaCompat supports two distinct anti-cheat compatibility routes:

- Legacy publisher-enabled Easy Anti-Cheat and BattlEye user-mode integrations use the maintained Proton/UMU path. The Windows Applications manager exposes this as an explicit per-game profile. NexaOS selects UMU/Proton only when the user indicates that the publisher enabled Linux/Proton support; the game and anti-cheat still perform their own vendor checks, and NexaOS does not bypass them.
- Easy Anti-Cheat Linux v2 is a separate Linux-native security path used by selected publisher-enabled Proton titles. It uses existing Linux security controls, eBPF and Epic's on-demand system service; it does not install a Windows-style kernel anti-cheat driver.

The Rust policy module is engine/nexa-compat/src/anti_cheat.rs. It is a fail-closed decision layer, not a host detector or an installer.

## EAC Linux v2 host requirements represented

The host readiness record carries separate pass/fail/unknown evidence for:

1. UEFI Secure Boot enabled.
2. The Secure Boot and module-signing certificates are on Epic's currently recognized list.
3. The running kernel is signed by a recognized key.
4. Every loaded kernel module, including out-of-tree drivers, is signed by a recognized key.
5. TPM 2.0 present and enabled.
6. Measured boot records available and suitable for vendor attestation.
7. IOMMU enabled.
8. IOMMU passthrough disabled.
9. Kernel Lockdown integrity mode active.
10. Kexec disabled.
11. BPF LSM active.
12. systemd available for the vendor service.
13. Epic's vendor service installed through its supported setup.

An unknown result never passes. A recognized key is not inferred from a distribution name, key subject string, or Secure Boot being enabled. The detector currently reports kernel and loaded-module signing as unknown because it does not yet validate every signature and signer against Epic's current list. Those are deliberate launch blockers, not assumed passes.

The missing vendor service has its own needs_eac_linux_v2_service_setup state. NexaOS does not create a replacement service, download a substitute binary, or replace vendor-owned eBPF logic. The supported game/launcher setup must install and maintain the official service.

## Title-specific publisher gate

A host that satisfies every Linux requirement is still not enough. The publisher must enable EAC Linux v2 for the exact title/build. A confirmed record therefore requires:

- a stable title identifier;
- an exact game build/version;
- an HTTPS evidence reference reviewed from the publisher/vendor.

Community catalogue statuses such as Supported or Running are discovery signals only. They cannot populate a confirmed publisher-enablement record automatically.

## Planner behavior

RuntimeInventory::plan_eac_linux_v2 authorizes an attempt only when:

- the request explicitly selects the EAC Linux v2 anti-cheat mode;
- publisher enablement is confirmed for the exact title/build;
- every host gate is pass;
- the official vendor service is installed; and
- the common planner selects UMU/Proton or Steam Proton with the requested graphics capability.

The bounded JSON planner accepts an optional eac_linux_v2 object containing the host snapshot and the title-specific publisher evidence. It returns explicit blocked, verification-needed, publisher-enablement-needed, and vendor-service-setup-needed outcomes. Calling the ordinary planner with an EAC Linux v2 request does not authorize launch; the readiness-aware input is required.

No step changes firmware settings, enrolls keys, modifies the bootloader/kernel, changes IOMMU policy, disables protections, starts a game, or bypasses anti-cheat validation.

## Validation boundary

Rust unit tests exercise the readiness and policy decisions with synthetic evidence. They do not emulate TPM attestation, verify Epic's real signing-key list, install the vendor service, or prove a protected online game works. A launch attempt is not the same as successful anti-cheat initialization, authentication, matchmaking, gameplay, or tournament eligibility.

## Official references

- Epic, https://onlineservices.epicgames.com/news/introducing-easy-anti-cheat-linux-v2 (October 14, 2026; updated December 2, 2026).
- Epic, https://onlineservices.epicgames.com/news/eac-linux-v2-brings-fortnite-to-linux-in-beta (December 2, 2026).
- Valve, https://partner.steamgames.com/doc/steamhardware/proton.
