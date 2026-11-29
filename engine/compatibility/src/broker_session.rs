//! Per-peer broker request sequencing.
//!
//! Construct a session only after a platform transport has authenticated the
//! connecting peer with kernel-provided credentials and bound that peer to an
//! application identity. This module does not authenticate sockets, users, PIDs,
//! or credentials. It prevents request replay and app-identity substitution
//! within an already authenticated session.

use crate::{AppId, BrokerRequest};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerSessionError {
    ApplicationIdentityMismatch,
    ReplayedOrOutOfOrderRequest { previous: u64, received: u64 },
}

impl fmt::Display for BrokerSessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ApplicationIdentityMismatch => f.write_str("broker request application identity does not match the authenticated peer binding"),
            Self::ReplayedOrOutOfOrderRequest { previous, received } => write!(f, "broker request ID {received} is not greater than the last accepted ID {previous}"),
        }
    }
}
impl std::error::Error for BrokerSessionError {}

/// Monotonic request guard for one authenticated transport session.
/// A new instance is required for each newly authenticated peer connection.
#[derive(Debug, Clone)]
pub struct BrokerSession {
    bound_app: AppId,
    last_request_id: u64,
}

impl BrokerSession {
    /// The bound app must come from a trusted launch record after transport
    /// authentication. Never bind it from request JSON.
    pub fn new(bound_app: AppId) -> Self {
        Self { bound_app, last_request_id: 0 }
    }

    pub fn bound_app(&self) -> &AppId {
        &self.bound_app
    }

    pub fn last_request_id(&self) -> u64 {
        self.last_request_id
    }

    /// Accept a request identity once. IDs must increase strictly; gaps are
    /// allowed so clients can recover from requests lost before transmission.
    ///
    /// The ID is consumed before policy evaluation, including when a later
    /// authorization decision denies the operation. This prevents replay of a
    /// denied request with altered surrounding transport state.
    pub fn accept(&mut self, request: &BrokerRequest) -> Result<(), BrokerSessionError> {
        if request.app_id != self.bound_app {
            return Err(BrokerSessionError::ApplicationIdentityMismatch);
        }
        if request.request_id <= self.last_request_id {
            return Err(BrokerSessionError::ReplayedOrOutOfOrderRequest {
                previous: self.last_request_id,
                received: request.request_id,
            });
        }
        self.last_request_id = request.request_id;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{parse_broker_request, BrokerOperation};

    fn request(id: u64, app: &str) -> BrokerRequest {
        BrokerRequest {
            request_id: id,
            app_id: AppId::new(app).unwrap(),
            operation: BrokerOperation::ReadClipboard,
        }
    }

    #[test]
    fn accepts_strictly_increasing_ids_and_allows_gaps() {
        let mut session = BrokerSession::new(AppId::new("vendor.editor").unwrap());
        assert_eq!(session.accept(&request(1, "vendor.editor")), Ok(()));
        assert_eq!(session.accept(&request(4, "vendor.editor")), Ok(()));
        assert_eq!(session.last_request_id(), 4);
    }

    #[test]
    fn rejects_replayed_and_out_of_order_ids_without_mutation() {
        let mut session = BrokerSession::new(AppId::new("vendor.editor").unwrap());
        session.accept(&request(8, "vendor.editor")).unwrap();
        assert_eq!(
            session.accept(&request(8, "vendor.editor")),
            Err(BrokerSessionError::ReplayedOrOutOfOrderRequest { previous: 8, received: 8 })
        );
        assert_eq!(
            session.accept(&request(7, "vendor.editor")),
            Err(BrokerSessionError::ReplayedOrOutOfOrderRequest { previous: 8, received: 7 })
        );
        assert_eq!(session.last_request_id(), 8);
    }

    #[test]
    fn rejects_request_app_identity_substitution() {
        let mut session = BrokerSession::new(AppId::new("vendor.editor").unwrap());
        assert_eq!(
            session.accept(&request(1, "vendor.other")),
            Err(BrokerSessionError::ApplicationIdentityMismatch)
        );
        assert_eq!(session.last_request_id(), 0);
    }

    #[test]
    fn accepts_only_already_parsed_typed_requests() {
        let parsed = parse_broker_request(
            br#"{"protocol_version":1,"request_id":3,"app_id":"vendor.editor","operation":{"op":"read_clipboard"}}"#,
        ).unwrap();
        let mut session = BrokerSession::new(AppId::new("vendor.editor").unwrap());
        assert_eq!(session.accept(&parsed), Ok(()));
    }
}
