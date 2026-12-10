//! Bounded JSON command-line boundary for the NexaCompat policy core.
use std::io::{self, Read};

use nexa_compat::{
    capabilities::{ApiCapabilityEvidence, ApiCompatibilityProfile},
    anti_cheat::{EacLinuxV2HostReadiness, PublisherEnablement},
    CompatibilityRequest, RuntimeInventory,
};
use serde::Deserialize;
use serde_json::{json, Value};

const MAX_REQUEST_BYTES: usize = 64 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanInput {
    protocol_version: u32,
    request: CompatibilityRequest,
    inventory: RuntimeInventory,
    #[serde(default)]
    eac_linux_v2: Option<EacLinuxV2PlanInput>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EacLinuxV2PlanInput {
    host: EacLinuxV2HostReadiness,
    publisher: PublisherEnablement,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssessProfileInput {
    protocol_version: u32,
    profile: ApiCompatibilityProfile,
    evidence: Vec<ApiCapabilityEvidence>,
}

fn handle(input: &[u8]) -> Result<Value, &'static str> {
    let command: PlanInput = serde_json::from_slice(input).map_err(|_| "invalid_request_json")?;
    if command.protocol_version != 1 {
        return Err("unsupported_protocol_version");
    }

    let plan = match command.eac_linux_v2 {
        Some(eac) => command.inventory.plan_eac_linux_v2(
            command.request,
            eac.host,
            &eac.publisher,
        ),
        None => command.inventory.plan(command.request),
    };
    serde_json::to_value(plan)
        .map(|plan| json!({"protocol_version": 1, "plan": plan}))
        .map_err(|_| "response_serialization_failed")
}

fn handle_assessment(input: &[u8]) -> Result<Value, &'static str> {
    let command: AssessProfileInput =
        serde_json::from_slice(input).map_err(|_| "invalid_request_json")?;
    if command.protocol_version != 1 {
        return Err("unsupported_protocol_version");
    }

    let assessment = command.profile.assess(&command.evidence);
    serde_json::to_value(assessment)
        .map(|assessment| json!({"protocol_version": 1, "assessment": assessment}))
        .map_err(|_| "response_serialization_failed")
}

fn main() {
    let mut arguments = std::env::args();
    let _program = arguments.next();
    let command = arguments.next();
    if !matches!(command.as_deref(), Some("plan" | "assess-profile")) || arguments.next().is_some()
    {
        println!(
            "{}",
            json!({"protocol_version": 1, "status": "error", "error": "unsupported_command"})
        );
        std::process::exit(2);
    }

    let mut input = Vec::new();
    let read_result = io::stdin()
        .take((MAX_REQUEST_BYTES + 1) as u64)
        .read_to_end(&mut input);
    let result = match read_result {
        Err(_) => Err("request_read_failed"),
        Ok(_) if input.len() > MAX_REQUEST_BYTES => Err("request_too_large"),
        Ok(_) => match command.as_deref() {
            Some("plan") => handle(&input),
            Some("assess-profile") => handle_assessment(&input),
            _ => Err("unsupported_command"),
        },
    };

    match result {
        Ok(response) => println!("{response}"),
        Err(code) => {
            println!(
                "{}",
                json!({"protocol_version": 1, "status": "error", "error": code})
            );
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assessment_command_scopes_evidence_to_the_requested_runtime_build() {
        let input = json!({
            "protocol_version": 1,
            "profile": {
                "required": ["cng"],
                "target": {
                    "runtime": "wine",
                    "runtime_version": "11.0",
                    "architecture": "x86_64"
                }
            },
            "evidence": [
                {
                    "family": "cng",
                    "status": "unavailable",
                    "runtime": "wine",
                    "runtime_version": "10.0",
                    "architecture": "x86_64",
                    "evidence_ref": "ci://old-run"
                },
                {
                    "family": "cng",
                    "status": "available",
                    "runtime": "wine",
                    "runtime_version": "11.0",
                    "architecture": "x86_64",
                    "evidence_ref": "ci://current-run"
                }
            ]
        });
        let response = handle_assessment(&serde_json::to_vec(&input).unwrap()).unwrap();
        assert_eq!(response["protocol_version"], 1);
        assert_eq!(response["assessment"]["state"], "fully_covered");
        assert_eq!(response["assessment"]["covered"][0], "cng");
    }

    #[test]
    fn assessment_command_does_not_treat_missing_evidence_as_support() {
        let input = json!({
            "protocol_version": 1,
            "profile": {
                "required": ["direct3d12"],
                "target": {
                    "runtime": "umu_proton",
                    "runtime_version": "test-build",
                    "architecture": "x86_64"
                }
            },
            "evidence": []
        });
        let response = handle_assessment(&serde_json::to_vec(&input).unwrap()).unwrap();
        assert_eq!(response["assessment"]["state"], "unverified");
        assert_eq!(response["assessment"]["unverified"][0], "direct3d12");
    }

    #[test]
    fn planner_command_returns_a_ready_wine_plan() {
        let input = json!({
            "protocol_version": 1,
            "request": {
                "workload": "windows_application",
                "graphics": "none",
                "anti_cheat": "not_required"
            },
            "inventory": {
                "backends": [{
                    "kind": "wine",
                    "wine_d3d_available": true,
                    "dxvk_available": false,
                    "vkd3d_proton_available": false
                }]
            }
        });
        let response = handle(&serde_json::to_vec(&input).unwrap()).unwrap();
        assert_eq!(response["protocol_version"], 1);
        assert_eq!(response["plan"]["status"], "ready");
        assert_eq!(response["plan"]["backend"], "wine");
        assert_eq!(response["plan"]["launch_permitted"], true);
    }

    #[test]
    fn planner_command_fails_closed_when_wine_is_missing() {
        let input = json!({
            "protocol_version": 1,
            "request": {
                "workload": "windows_application",
                "graphics": "none",
                "anti_cheat": "not_required"
            },
            "inventory": {"backends": []}
        });
        let response = handle(&serde_json::to_vec(&input).unwrap()).unwrap();
        assert_eq!(response["plan"]["status"], "backend_unavailable");
        assert_eq!(response["plan"]["launch_permitted"], false);
    }

    #[test]
    fn planner_command_rejects_unknown_fields_and_protocol_versions() {
        let extra = br#"{"protocol_version":1,"request":{"workload":"desktop_application","graphics":"none","anti_cheat":"not_required","unexpected":true},"inventory":{"backends":[]}}"#;
        assert_eq!(handle(extra), Err("invalid_request_json"));

        let version = br#"{"protocol_version":2,"request":{"workload":"desktop_application","graphics":"none","anti_cheat":"not_required"},"inventory":{"backends":[]}}"#;
        assert_eq!(handle(version), Err("unsupported_protocol_version"));
    }
}
