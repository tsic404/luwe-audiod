//! M-R1 audio device policy production entry.
//!
//! `luwe-audio-device-policy` issues and revokes managed ALSA capture grants:
//! it allocates fresh `grant`, `device_instance`, `actual_input` and
//! microphone `source` identifiers, opens the concrete ALSA nodes to derive
//! their kernel identity, and publishes both the protected device grant record
//! and the protected backend authorization result under the co-ordered write
//! protocol.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use luwe_audiod::device_policy::{
    load_device_grants, primary_gid_for_uid, CaptureDeviceRequest, CaptureInputRequest,
    DevicePolicy, DevicePolicyConfig, IdSource, InputCapabilityProbe, RandomIdSource,
    SystemInputCapabilityProbe,
};
use luwe_audiod::graph_bindings::{
    DeviceGrantRecordDocument, NodeOpener, ProducerDeploymentConfig, SystemNodeOpener,
    DEFAULT_PRODUCER_CONFIG_PATH,
};
use luwe_audiod::physical_gate::DeviceCapability;
use luwe_audiod::supervisor::ENV_SUPERVISOR_GROUP;

const ENV_CONFIG: &str = "LUWE_AUDIOD_GRAPH_PRODUCER_CONFIG";

fn usage() -> ExitCode {
    eprintln!(
        "usage: luwe-audio-device-policy [--config <path>] (grant --card <control-node> --input <capability>:<node-path>... | revoke <grant> | revalidate | list)"
    );
    ExitCode::from(2)
}

fn parse_input(value: &str) -> Result<CaptureInputRequest, String> {
    let Some((capability, node_path)) = value.split_once(':') else {
        return Err(format!(
            "input must be <capability>:<node-path>, got {value}"
        ));
    };
    let capability = DeviceCapability::parse(capability)
        .ok_or_else(|| format!("unsupported capture capability {capability}"))?;
    Ok(CaptureInputRequest {
        node_path: node_path.to_string(),
        capability,
    })
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut config_path = std::env::var(ENV_CONFIG)
        .ok()
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_PRODUCER_CONFIG_PATH));
    let mut index = 0;
    if args.get(index).map(String::as_str) == Some("--config") {
        index += 1;
        let Some(value) = args.get(index) else {
            return usage();
        };
        config_path = PathBuf::from(value);
        index += 1;
    }
    let Some(command) = args.get(index).map(String::as_str) else {
        return usage();
    };
    index += 1;
    let group_generation = match std::env::var(ENV_SUPERVISOR_GROUP) {
        Ok(value) if !value.is_empty() => value,
        _ => {
            eprintln!(
                "luwe-audio-device-policy: {ENV_SUPERVISOR_GROUP} is not set by the managed group environment"
            );
            return ExitCode::FAILURE;
        }
    };
    let config = match ProducerDeploymentConfig::load(Path::new(&config_path)) {
        Ok(config) => config,
        Err(error) => {
            eprintln!(
                "luwe-audio-device-policy: protected deployment config rejected: {}",
                error.detail
            );
            return ExitCode::FAILURE;
        }
    };
    let owner_uid = unsafe { libc::geteuid() };
    if owner_uid != 0 {
        eprintln!(
            "luwe-audio-device-policy: must run as root to own the protected device grant records"
        );
        return ExitCode::FAILURE;
    }
    let authorization_gid = match primary_gid_for_uid(config.producer.uid) {
        Ok(gid) => gid,
        Err(error) => {
            eprintln!("luwe-audio-device-policy: {error:?}");
            return ExitCode::FAILURE;
        }
    };
    let policy_config = match DevicePolicyConfig::new(
        &config.device_grants_path,
        &config.backend_authorization_path,
        &group_generation,
        owner_uid,
        authorization_gid,
    ) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("luwe-audio-device-policy: {error:?}");
            return ExitCode::FAILURE;
        }
    };
    if command == "list" {
        let grants = match load_device_grants(&policy_config) {
            Ok(grants) => grants,
            Err(error) => {
                eprintln!("luwe-audio-device-policy: list failed: {error:?}");
                return ExitCode::FAILURE;
            }
        };
        return match DeviceGrantRecordDocument::from_record(&grants) {
            Ok(document) => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&document).unwrap_or_default()
                );
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("luwe-audio-device-policy: list failed: {error:?}");
                ExitCode::FAILURE
            }
        };
    }
    let ids: Box<dyn IdSource> = Box::new(RandomIdSource);
    let opener: std::sync::Arc<dyn NodeOpener> = std::sync::Arc::new(SystemNodeOpener);
    let capability_probe: std::sync::Arc<dyn InputCapabilityProbe> =
        std::sync::Arc::new(SystemInputCapabilityProbe::new());
    let mut policy = match DevicePolicy::start(policy_config, ids, opener, capability_probe) {
        Ok(policy) => policy,
        Err(error) => {
            eprintln!("luwe-audio-device-policy: startup revalidation failed: {error:?}");
            return ExitCode::FAILURE;
        }
    };
    match command {
        "grant" => {
            let mut card_node = None;
            let mut inputs = Vec::new();
            while index < args.len() {
                match args[index].as_str() {
                    "--card" => {
                        index += 1;
                        match args.get(index) {
                            Some(value) => card_node = Some(value.clone()),
                            None => return usage(),
                        }
                    }
                    "--input" => {
                        index += 1;
                        let Some(value) = args.get(index) else {
                            return usage();
                        };
                        match parse_input(value) {
                            Ok(input) => inputs.push(input),
                            Err(error) => {
                                eprintln!("luwe-audio-device-policy: {error}");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    other => {
                        eprintln!("luwe-audio-device-policy: unknown argument {other}");
                        return usage();
                    }
                }
                index += 1;
            }
            let Some(card_node) = card_node else {
                return usage();
            };
            match policy.grant(CaptureDeviceRequest { card_node, inputs }) {
                Ok(granted) => {
                    println!(
                        "{}",
                        serde_json::json!({
                            "grant": granted.grant,
                            "device_instance": granted.device_instance,
                            "card_node": granted.card_node,
                            "inputs": granted.inputs.iter().map(|input| serde_json::json!({
                                "actual_input": input.actual_input,
                                "capability": input.capability.as_str(),
                                "source": input.source,
                                "node_path": input.node_path,
                            })).collect::<Vec<_>>(),
                        })
                    );
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("luwe-audio-device-policy: grant rejected: {error:?}");
                    ExitCode::FAILURE
                }
            }
        }
        "revoke" => {
            let Some(grant) = args.get(index) else {
                return usage();
            };
            match policy.revoke(grant) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("luwe-audio-device-policy: revoke failed: {error:?}");
                    ExitCode::FAILURE
                }
            }
        }
        "revalidate" => match policy.revalidate() {
            Ok(withdrawn) => {
                println!("{}", serde_json::json!({ "withdrawn_grants": withdrawn }));
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("luwe-audio-device-policy: revalidate failed: {error:?}");
                ExitCode::FAILURE
            }
        },
        _ => usage(),
    }
}
