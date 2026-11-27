# NexaOS installer safety contract

## Current implementation boundary

The current desktop image is a live preview, not an installer. The `nexaos_installation.py` preflight helper reports only CPU architecture, firmware mode, and total memory. It does not enumerate block devices, inspect partition tables, mount filesystems, request privileges, or write to storage. Its `installer_available` and `disk_operations_performed` fields are explicit machine-readable false values.

The Rust desktop-shell crate also contains a pure installation-plan preview model. It consumes facts supplied by a separate caller; it does not discover host facts itself. The model always reports `preview_only`, no selected target, target discovery unavailable, installer backend unavailable, and no disk operations performed. It does not define minimum RAM requirements because a validated installation requirement has not yet been established. Unknown facts are warnings; unsupported architecture is a blocker.

Do not present this preflight report or plan preview as proof that a machine is installable or that its hardware is supported.

## Required installer architecture

A future installer must be split into independently reviewable phases:

1. **Environment discovery:** identify boot mode, architecture, memory, display/input availability, network state, and live-media status. Storage discovery must be read-only.
2. **Target presentation:** show each candidate disk's stable identity, model, capacity, transport, current partitions, mount state, and whether it contains the running live system. Never preselect a destructive target.
3. **Install plan:** construct a deterministic plan without applying it. Show every partition create/delete/resize operation, filesystem, mount point, bootloader target, and expected data-loss boundary.
4. **Explicit authorization:** require the user to choose a target and confirm the exact rendered plan. A generic 'Continue' confirmation is insufficient for destructive changes.
5. **Execution:** use a narrowly scoped privileged helper with typed operations, revalidation immediately before each write, exclusive device access, bounded timeouts, and structured progress/errors. Never pass user-controlled shell text.
6. **Recovery:** preserve logs that exclude secrets, detect interrupted operations, and provide a documented recovery path. Do not claim rollback where partition/filesystem changes cannot be safely reversed.
7. **Post-install validation:** verify the installed system, boot entries, initramfs, and recovery path before declaring success.

## Non-negotiable safeguards

- No automatic disk selection, formatting, repartitioning, or bootloader installation.
- Never target the live boot medium or a mounted system volume without an explicit, separately validated workflow.
- Re-read device identity and geometry before writes to mitigate device-order changes and time-of-check/time-of-use errors.
- Fail closed on ambiguous device identity, unsupported firmware/storage layouts, encryption, RAID, or missing recovery prerequisites.
- Do not collect or upload partition labels, filesystem contents, personal filenames, or device identifiers as telemetry.
- Keep the installer separate from the Windows compatibility broker; neither component receives broad authority over the other.
- A UI preview or simulated plan is not an installer, and a successful plan is not proof that disk writes or boot are reliable.

## Acceptance gates before enabling disk writes

- Threat model and independent security review of the privileged helper.
- Automated tests using disposable virtual disks for UEFI and legacy boot paths.
- Fault injection for power loss, device removal, short writes, full disks, and malformed partition metadata.
- Confirmation that the live medium and all unrelated disks remain untouched.
- Successful install, reboot, recovery, and upgrade tests on supported physical hardware.
- Clear supported/unsupported hardware and filesystem policy.

Until those gates are complete, keep installation non-destructive and label the image as a preview.
