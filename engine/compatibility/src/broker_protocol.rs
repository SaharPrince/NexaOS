//! Versioned, bounded, data-only broker request parsing.
//!
//! Parsing is not peer authentication. The future broker must bind each
//! request to kernel-authenticated peer credentials and a trusted launch
//! record before using the app identity for authorization.

use crate::broker_policy::valid_relative_path;
use crate::{AppId, BrokerOperation, NetworkEndpoint, PolicyInputError};
use serde::Deserialize;
use std::fmt;

pub const BROKER_PROTOCOL_VERSION: u16 = 1;
pub const MAX_BROKER_FRAME_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerRequest {
    pub request_id: u64,
    pub app_id: AppId,
    pub operation: BrokerOperation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerProtocolError {
    FrameTooLarge,
    InvalidJson(String),
    UnsupportedVersion(u16),
    InvalidRequestId,
    InvalidAppId,
    InvalidPath,
    InvalidEndpoint,
}

impl fmt::Display for BrokerProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FrameTooLarge => write!(f, "broker frame exceeds the size limit"),
            Self::InvalidJson(error) => write!(f, "invalid broker request JSON: {error}"),
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported broker protocol version: {version}")
            }
            Self::InvalidRequestId => write!(f, "broker request ID must be nonzero"),
            Self::InvalidAppId => write!(f, "invalid broker application identity"),
            Self::InvalidPath => write!(f, "invalid app-relative path"),
            Self::InvalidEndpoint => write!(f, "invalid network endpoint"),
        }
    }
}
impl std::error::Error for BrokerProtocolError {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRequest {
    protocol_version: u16,
    request_id: u64,
    app_id: String,
    operation: WireOperation,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyOperation {}

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum WireOperation {
    ReadAppData { relative_path: String },
    WriteAppData { relative_path: String },
    ReadDownloads { relative_path: String },
    WriteDownloads { relative_path: String },
    Connect { host: String, port: u16 },
    ReadClipboard(EmptyOperation),
    WriteClipboard(EmptyOperation),
    SendNotification(EmptyOperation),
}

/// Parse one complete JSON frame. Stream framing and peer authentication are
/// responsibilities of the transport adapter, not this pure parser.
pub fn parse_broker_request(input: &[u8]) -> Result<BrokerRequest, BrokerProtocolError> {
    if input.len() > MAX_BROKER_FRAME_BYTES {
        return Err(BrokerProtocolError::FrameTooLarge);
    }

    let wire: WireRequest = serde_json::from_slice(input)
        .map_err(|error| BrokerProtocolError::InvalidJson(error.to_string()))?;
    if wire.protocol_version != BROKER_PROTOCOL_VERSION {
        return Err(BrokerProtocolError::UnsupportedVersion(
            wire.protocol_version,
        ));
    }
    if wire.request_id == 0 {
        return Err(BrokerProtocolError::InvalidRequestId);
    }
    let app_id =
        AppId::new(wire.app_id).map_err(|_: PolicyInputError| BrokerProtocolError::InvalidAppId)?;

    let operation = match wire.operation {
        WireOperation::ReadAppData { relative_path } => {
            validate_path(&relative_path)?;
            BrokerOperation::ReadAppData { relative_path }
        }
        WireOperation::WriteAppData { relative_path } => {
            validate_path(&relative_path)?;
            BrokerOperation::WriteAppData { relative_path }
        }
        WireOperation::ReadDownloads { relative_path } => {
            validate_path(&relative_path)?;
            BrokerOperation::ReadDownloads { relative_path }
        }
        WireOperation::WriteDownloads { relative_path } => {
            validate_path(&relative_path)?;
            BrokerOperation::WriteDownloads { relative_path }
        }
        WireOperation::Connect { host, port } => {
            let endpoint = NetworkEndpoint::new(host, port)
                .map_err(|_| BrokerProtocolError::InvalidEndpoint)?;
            BrokerOperation::Connect {
                host: endpoint.host().to_owned(),
                port: endpoint.port(),
            }
        }
        WireOperation::ReadClipboard(_) => BrokerOperation::ReadClipboard,
        WireOperation::WriteClipboard(_) => BrokerOperation::WriteClipboard,
        WireOperation::SendNotification(_) => BrokerOperation::SendNotification,
    };

    Ok(BrokerRequest {
        request_id: wire.request_id,
        app_id,
        operation,
    })
}

fn validate_path(path: &str) -> Result<(), BrokerProtocolError> {
    if valid_relative_path(path) {
        Ok(())
    } else {
        Err(BrokerProtocolError::InvalidPath)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_valid_typed_request() {
        let request = parse_broker_request(
            br#"{"protocol_version":1,"request_id":7,"app_id":"vendor.editor","operation":{"op":"read_app_data","relative_path":"settings.json"}}"#,
        ).unwrap();
        assert_eq!(request.request_id, 7);
        assert_eq!(request.app_id.as_str(), "vendor.editor");
        assert_eq!(
            request.operation,
            BrokerOperation::ReadAppData {
                relative_path: "settings.json".into()
            }
        );
    }

    #[test]
    fn rejects_unknown_fields_and_operations() {
        let unknown_field = br#"{"protocol_version":1,"request_id":1,"app_id":"vendor.editor","extra":true,"operation":{"op":"read_clipboard"}}"#;
        assert!(matches!(
            parse_broker_request(unknown_field),
            Err(BrokerProtocolError::InvalidJson(_))
        ));
        let unknown_op = br#"{"protocol_version":1,"request_id":1,"app_id":"vendor.editor","operation":{"op":"run_command","command":"id"}}"#;
        assert!(matches!(
            parse_broker_request(unknown_op),
            Err(BrokerProtocolError::InvalidJson(_))
        ));
        let extra_operation_field = br#"{"protocol_version":1,"request_id":1,"app_id":"vendor.editor","operation":{"op":"read_clipboard","path":"/etc/passwd"}}"#;
        assert!(matches!(
            parse_broker_request(extra_operation_field),
            Err(BrokerProtocolError::InvalidJson(_))
        ));
    }

    #[test]
    fn rejects_unsupported_versions_and_zero_request_ids() {
        let version = br#"{"protocol_version":2,"request_id":1,"app_id":"vendor.editor","operation":{"op":"read_clipboard"}}"#;
        assert_eq!(
            parse_broker_request(version),
            Err(BrokerProtocolError::UnsupportedVersion(2))
        );
        let zero = br#"{"protocol_version":1,"request_id":0,"app_id":"vendor.editor","operation":{"op":"read_clipboard"}}"#;
        assert_eq!(
            parse_broker_request(zero),
            Err(BrokerProtocolError::InvalidRequestId)
        );
    }

    #[test]
    fn rejects_invalid_app_ids_paths_and_network_endpoints() {
        let bad_app = br#"{"protocol_version":1,"request_id":1,"app_id":"../user","operation":{"op":"read_clipboard"}}"#;
        assert_eq!(
            parse_broker_request(bad_app),
            Err(BrokerProtocolError::InvalidAppId)
        );
        let bad_path = br#"{"protocol_version":1,"request_id":1,"app_id":"vendor.editor","operation":{"op":"read_app_data","relative_path":"../../secret"}}"#;
        assert_eq!(
            parse_broker_request(bad_path),
            Err(BrokerProtocolError::InvalidPath)
        );
        let bad_host = br#"{"protocol_version":1,"request_id":1,"app_id":"vendor.editor","operation":{"op":"connect","host":"example.com/path","port":443}}"#;
        assert_eq!(
            parse_broker_request(bad_host),
            Err(BrokerProtocolError::InvalidEndpoint)
        );
        let zero_port = br#"{"protocol_version":1,"request_id":1,"app_id":"vendor.editor","operation":{"op":"connect","host":"example.com","port":0}}"#;
        assert_eq!(
            parse_broker_request(zero_port),
            Err(BrokerProtocolError::InvalidEndpoint)
        );
        let backslash_path = br#"{"protocol_version":1,"request_id":1,"app_id":"vendor.editor","operation":{"op":"read_app_data","relative_path":"folder\\secret.txt"}}"#;
        assert_eq!(
            parse_broker_request(backslash_path),
            Err(BrokerProtocolError::InvalidPath)
        );
    }

    #[test]
    fn rejects_duplicate_json_fields() {
        let duplicate_id = br#"{"protocol_version":1,"request_id":1,"request_id":2,"app_id":"vendor.editor","operation":{"op":"read_clipboard"}}"#;
        assert!(matches!(
            parse_broker_request(duplicate_id),
            Err(BrokerProtocolError::InvalidJson(_))
        ));
    }

    #[test]
    fn rejects_oversized_frames_before_json_parsing() {
        let frame = vec![b' '; MAX_BROKER_FRAME_BYTES + 1];
        assert_eq!(
            parse_broker_request(&frame),
            Err(BrokerProtocolError::FrameTooLarge)
        );
    }

    #[test]
    fn never_treats_a_request_app_id_as_authenticated_peer_identity() {
        // This parser only produces typed data. Transport peer authentication
        // must happen separately before a caller invokes BrokerPolicy::authorize.
        let request = parse_broker_request(
            br#"{"protocol_version":1,"request_id":1,"app_id":"vendor.editor","operation":{"op":"read_clipboard"}}"#,
        ).unwrap();
        assert_eq!(request.app_id.as_str(), "vendor.editor");
    }
}
