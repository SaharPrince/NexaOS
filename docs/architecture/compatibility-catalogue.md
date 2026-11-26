# NCE Compatibility Catalogue

## Purpose

The catalogue records what NexaOS has actually tested for a precise application build and host/runtime combination. It is not a download list, application reputation database, malware verdict, or permission grant. A catalogue entry never overrides sandbox policy or the NCE-007 security gates.

The first schema is version 1 and is parsed with a 1 MiB input bound and a 10,000-record bound. Unknown schema versions, duplicate app/runtime records, duplicate test dimensions, malformed identifiers, and unsupported claims are rejected.

## Record identity

A record is keyed by the complete tested combination:

- Stable lowercase application identifier and exact application version/build.
- Exact runtime backend identifier and version.
- Architecture and exact NexaOS release/kernel baseline.
- Execution mode and exact GPU/driver combination (including an explicit no-graphics-driver value).

This permits separate evidence for different hosts and GPUs without conflating their results. A result cannot be generalized beyond the exact environment that was tested.

## Status semantics

- **untested:** no completed compatibility run supports a positive claim.
- **partial:** some workflows passed, but one or more declared requirements remain untested, blocked, or failed.
- **supported:** installation, launch, core workflow, and stability all passed, with evidence references. Online multiplayer additionally requires a passed anti-cheat authorization test and explicit publisher/provider approval.
- **blocked:** a known dependency, technical limitation, policy, or publisher restriction prevents the declared workflow.

A supported result is scoped to the exact record. It is not a promise that another version, GPU, driver, operating system release, game mode, or network service will work.

## Test dimensions

Installation, launch, core workflow, rendering, input, audio, networking, updates, stability, and anti-cheat authorization are distinct dimensions. Each dimension may appear once per record and must point to a stable evidence identifier. Evidence IDs are references into test reports; the catalogue does not embed logs, credentials, home-directory paths, or personal data.

## Anti-cheat policy

The catalogue cannot mark online multiplayer as supported unless the test record explicitly records publisher/provider-approved anti-cheat authorization and a passed test result. Merely reaching a game menu, launching a client, or observing a process start is insufficient. NexaOS must never bypass, spoof, disable, or tamper with anti-cheat or DRM.

## Lifecycle and trust

A future production catalogue must be generated from signed, reviewable test evidence and distributed through authenticated NexaOS updates. Catalogue authenticity, freshness, rollback handling, and schema migration are release gates. The current Rust crate validates catalogue structure and claim consistency only; exact lookup returns a matching support claim, not a cryptographically authenticated trust verdict. It does not yet verify signatures, load a production catalogue, launch applications, or establish that any third-party app works.

No real application is listed as supported by the initial implementation. An empty catalogue is the correct state until repeatable tests produce evidence.
