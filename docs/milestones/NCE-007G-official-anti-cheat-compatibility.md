# NCE-007G: Official anti-cheat and publisher compatibility

## Status

**Research and evidence policy only. No anti-cheat bypass, compatibility shim, kernel-driver loader, or provider integration is implemented or authorized.**

NexaOS treats game compatibility as an important product goal, but publisher trust and player-account safety are hard constraints. Only provider- and publisher-approved configurations may be implemented or advertised.

## Required evidence record

Each title/provider combination must be tracked as a separate, versioned record containing:
- game title and exact game build/version;
- publisher and anti-cheat provider;
- anti-cheat client/service version where published;
- runtime backend and exact component revisions;
- host kernel, distribution release, graphics driver, GPU, and relevant device details;
- online/offline mode and tested game features;
- official provider/publisher documentation or written approval reference;
- certification/signing requirements and whether NexaOS meets them;
- test date, tester/build provenance, outcome, limitations, and expiration/retest trigger.

A passing offline launch does not imply online multiplayer support. A game that opens successfully does not prove matchmaking, account safety, anti-cheat acceptance, or long-session stability.

## Allowed engineering path

1. Review current official provider and publisher support documentation.
2. Contact the provider/publisher when the supported configuration is unclear.
3. Obtain written authorization or follow a published Linux/runtime compatibility path.
4. Meet required signing, certification, kernel, and distribution requirements without weakening NexaOS security.
5. Validate with provider-approved test accounts and test environments where available.
6. Record the exact supported configuration and limitations.
7. Revalidate after game, provider, runtime, kernel, or graphics-driver updates.

## Explicit prohibitions

NexaOS will not:
- disable, bypass, spoof, evade, patch, or tamper with anti-cheat or DRM;
- hide a compatibility layer or manipulate integrity signals;
- inject into, modify, or read protected game process memory;
- load unsupported or unsigned kernel drivers as a compatibility workaround;
- falsify hardware, kernel, device, or process identity;
- recommend account-risking workarounds or claim that a ban cannot happen;
- treat a community workaround as publisher authorization.

If a title requires an unsupported kernel driver or provider-controlled exception, its online mode remains **blocked/unsupported** until an official path exists. The user receives a clear reason rather than a dangerous workaround.

## Status vocabulary

- **Approved and verified:** documented provider/publisher-approved configuration and reproducible test evidence exist for the exact versions.
- **Official support documented, not verified:** an official path exists but NexaOS has not completed its own exact configuration tests.
- **Offline only:** a documented offline workflow passed; online anti-cheat behavior is not supported or claimed.
- **Blocked by provider/publisher:** required support, signing, certification, or authorization is absent.
- **Untested:** no reliable evidence exists.
- **Unsupported:** a known technical or policy requirement cannot be met safely.

No status may be inferred from a successful process launch, a forum post, a generic Wine/Proton report, or an unrelated game version.

## User communication

Explain support status before users rely on a game for online play. State the exact game/provider version, test date, and limitations. Never guarantee account outcomes; publishers control enforcement decisions. Do not encourage users to test unsupported anti-cheat behavior on valuable accounts.

## Acceptance

NCE-007G remains open until the evidence catalogue, official approval workflow, release blocking rules, and user-facing status reporting are implemented and independently reviewed.
