//! Bounded, privacy-minimal supervisor lifecycle diagnostics.
//!
//! Records only typed lifecycle events and phase transitions. It deliberately
//! excludes executable paths, command arguments, environment values, process
//! command lines, and application data. This in-memory ring is diagnostic
//! context, not a durable or tamper-evident security audit trail.

use crate::{SupervisorEvent, SupervisorPhase};
use std::collections::VecDeque;
use std::fmt;

pub const MAX_SUPERVISOR_EVENT_LOG_CAPACITY: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SupervisorEventLogError {
    InvalidCapacity,
    SequenceExhausted,
}

impl fmt::Display for SupervisorEventLogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCapacity => {
                f.write_str("supervisor event log capacity is outside the permitted range")
            }
            Self::SequenceExhausted => f.write_str("supervisor event log sequence is exhausted"),
        }
    }
}
impl std::error::Error for SupervisorEventLogError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupervisorEventRecord {
    pub sequence: u64,
    pub previous_phase: SupervisorPhase,
    pub event: SupervisorEvent,
    pub next_phase: SupervisorPhase,
    pub failure_pending: bool,
}

#[derive(Debug, Clone)]
pub struct SupervisorEventLog {
    capacity: usize,
    next_sequence: u64,
    records: VecDeque<SupervisorEventRecord>,
    evicted_records: u64,
}

impl SupervisorEventLog {
    pub fn new(capacity: usize) -> Result<Self, SupervisorEventLogError> {
        if capacity == 0 || capacity > MAX_SUPERVISOR_EVENT_LOG_CAPACITY {
            return Err(SupervisorEventLogError::InvalidCapacity);
        }
        Ok(Self {
            capacity,
            next_sequence: 1,
            records: VecDeque::with_capacity(capacity),
            evicted_records: 0,
        })
    }

    pub fn records(&self) -> &VecDeque<SupervisorEventRecord> {
        &self.records
    }

    pub fn evicted_records(&self) -> u64 {
        self.evicted_records
    }

    pub(crate) fn ensure_recordable(&self) -> Result<(), SupervisorEventLogError> {
        self.next_sequence
            .checked_add(1)
            .map(|_| ())
            .ok_or(SupervisorEventLogError::SequenceExhausted)
    }

    pub(crate) fn record(
        &mut self,
        previous_phase: SupervisorPhase,
        event: SupervisorEvent,
        next_phase: SupervisorPhase,
        failure_pending: bool,
    ) -> Result<(), SupervisorEventLogError> {
        self.ensure_recordable()?;
        if self.records.len() == self.capacity {
            self.records.pop_front();
            self.evicted_records = self.evicted_records.saturating_add(1);
        }
        self.records.push_back(SupervisorEventRecord {
            sequence: self.next_sequence,
            previous_phase,
            event,
            next_phase,
            failure_pending,
        });
        self.next_sequence += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_capacity_and_evicts_oldest_records() {
        assert!(matches!(
            SupervisorEventLog::new(0),
            Err(SupervisorEventLogError::InvalidCapacity)
        ));
        assert!(matches!(
            SupervisorEventLog::new(MAX_SUPERVISOR_EVENT_LOG_CAPACITY + 1),
            Err(SupervisorEventLogError::InvalidCapacity)
        ));
        let mut log = SupervisorEventLog::new(2).unwrap();
        log.record(
            SupervisorPhase::Prepared,
            SupervisorEvent::BindProcessIdentity,
            SupervisorPhase::IdentityBound,
            false,
        )
        .unwrap();
        log.record(
            SupervisorPhase::IdentityBound,
            SupervisorEvent::IsolationEstablished,
            SupervisorPhase::IsolationEstablished,
            false,
        )
        .unwrap();
        log.record(
            SupervisorPhase::IsolationEstablished,
            SupervisorEvent::RuntimeAuthenticated,
            SupervisorPhase::RuntimeAuthenticated,
            false,
        )
        .unwrap();
        assert_eq!(log.records().len(), 2);
        assert_eq!(log.records()[0].sequence, 2);
        assert_eq!(log.evicted_records(), 1);
    }
}
