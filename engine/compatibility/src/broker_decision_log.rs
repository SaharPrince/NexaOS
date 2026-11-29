//! Bounded, in-memory broker decision diagnostics.
//!
//! This is deliberately not a durable security audit log. It records only
//! app identity, request sequence, and the policy outcome; it never stores
//! paths, clipboard contents, notification bodies, or network payloads.
//! Capacity eviction is explicit and callers must not treat this log as
//! evidence of complete historical coverage.

use crate::{AppId, BrokerDecision};
use std::collections::VecDeque;
use std::fmt;

pub const MAX_BROKER_DECISION_LOG_CAPACITY: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerDecisionLogError {
    InvalidCapacity,
    SequenceExhausted,
}

impl fmt::Display for BrokerDecisionLogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCapacity => {
                f.write_str("broker decision log capacity is outside the permitted range")
            }
            Self::SequenceExhausted => f.write_str("broker decision log sequence is exhausted"),
        }
    }
}
impl std::error::Error for BrokerDecisionLogError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerDecisionRecord {
    pub sequence: u64,
    pub app_id: AppId,
    pub request_id: u64,
    pub decision: BrokerDecision,
}

#[derive(Debug, Clone)]
pub struct BrokerDecisionLog {
    capacity: usize,
    next_sequence: u64,
    records: VecDeque<BrokerDecisionRecord>,
    evicted_records: u64,
}

impl BrokerDecisionLog {
    pub fn new(capacity: usize) -> Result<Self, BrokerDecisionLogError> {
        if capacity == 0 || capacity > MAX_BROKER_DECISION_LOG_CAPACITY {
            return Err(BrokerDecisionLogError::InvalidCapacity);
        }
        Ok(Self {
            capacity,
            next_sequence: 1,
            records: VecDeque::with_capacity(capacity),
            evicted_records: 0,
        })
    }

    pub fn records(&self) -> &VecDeque<BrokerDecisionRecord> {
        &self.records
    }

    pub fn evicted_records(&self) -> u64 {
        self.evicted_records
    }

    /// Append one policy outcome. Oldest entries are evicted at capacity;
    /// sequence numbers never repeat, and overflow fails closed.
    pub fn record(
        &mut self,
        app_id: AppId,
        request_id: u64,
        decision: BrokerDecision,
    ) -> Result<(), BrokerDecisionLogError> {
        let following = self
            .next_sequence
            .checked_add(1)
            .ok_or(BrokerDecisionLogError::SequenceExhausted)?;
        if self.records.len() == self.capacity {
            self.records.pop_front();
            self.evicted_records = self.evicted_records.saturating_add(1);
        }
        self.records.push_back(BrokerDecisionRecord {
            sequence: self.next_sequence,
            app_id,
            request_id,
            decision,
        });
        self.next_sequence = following;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Capability, DenyReason};

    fn app() -> AppId {
        AppId::new("publisher.editor").unwrap()
    }

    #[test]
    fn rejects_zero_and_excessive_capacity() {
        assert_eq!(
            BrokerDecisionLog::new(0).err(),
            Some(BrokerDecisionLogError::InvalidCapacity)
        );
        assert_eq!(
            BrokerDecisionLog::new(MAX_BROKER_DECISION_LOG_CAPACITY + 1).err(),
            Some(BrokerDecisionLogError::InvalidCapacity)
        );
    }

    #[test]
    fn retains_only_the_newest_records_and_counts_evictions() {
        let mut log = BrokerDecisionLog::new(2).unwrap();
        log.record(
            app(),
            1,
            BrokerDecision::Deny(DenyReason::UnknownApplication),
        )
        .unwrap();
        log.record(app(), 2, BrokerDecision::Allow(Capability::ReadClipboard))
            .unwrap();
        log.record(
            app(),
            3,
            BrokerDecision::Deny(DenyReason::CapabilityNotGranted),
        )
        .unwrap();

        assert_eq!(log.records().len(), 2);
        assert_eq!(log.records()[0].sequence, 2);
        assert_eq!(log.records()[1].sequence, 3);
        assert_eq!(log.evicted_records(), 1);
    }

    #[test]
    fn records_policy_outcomes_without_request_payloads() {
        let mut log = BrokerDecisionLog::new(4).unwrap();
        log.record(app(), 9, BrokerDecision::Deny(DenyReason::InvalidPath))
            .unwrap();
        let record = &log.records()[0];
        assert_eq!(record.app_id, app());
        assert_eq!(record.request_id, 9);
        assert_eq!(
            record.decision,
            BrokerDecision::Deny(DenyReason::InvalidPath)
        );
    }
}
