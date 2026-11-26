# NCE update transaction state machine

The compatibility crate now defines a pure, bounded update-transaction state machine. It models the required sequence from metadata authentication, payload verification, inactive-slot staging, reboot, candidate boot, and health acceptance. Failed candidate boots are bounded; after the configured maximum, the transaction enters a terminal rollback state. The prior slot remains the required bootable fallback until health acceptance.

This is a state-transition contract, not an updater. It does not authenticate metadata, verify payload bytes, persist transaction state, write slots, change bootloader configuration, or perform rollback. Production implementation must make each persisted transition crash-consistent, bind it to verified release metadata, preserve the previous slot, and test power loss at every boundary. A state-machine test is not evidence that a real machine can recover.
