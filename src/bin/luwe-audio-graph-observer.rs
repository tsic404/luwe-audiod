//! Managed PipeWire backend graph observer.
//!
//! Run as the `luwe-audio-graph-observer.service` unit carried by the managed
//! PipeWire backend generation. The observer derives object-level proven graph
//! bindings from the actual managed graph and the M-R1 authorization, reports
//! them to the graph registrar over the protected backend channel and serves
//! the protected before-change seal gate.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use luwe_audiod::graph_bindings::{
    ObjectOpenProof, ProducerDeploymentConfig, SystemObjectOpenProof, DEFAULT_PRODUCER_CONFIG_PATH,
};
use luwe_audiod::graph_observer::{ObserverRuntime, ObserverSettings, SystemdObserverEnvironment};
use luwe_audiod::physical_gate::SystemctlProbe;
use luwe_audiod::supervisor::ENV_SUPERVISOR_GROUP;

const ENV_CONFIG: &str = "LUWE_AUDIOD_GRAPH_PRODUCER_CONFIG";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut config_path = std::env::var(ENV_CONFIG)
        .ok()
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_PRODUCER_CONFIG_PATH));
    let mut once = false;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--config" => {
                index += 1;
                let Some(value) = args.get(index) else {
                    eprintln!("luwe-audio-graph-observer: --config needs a path");
                    return ExitCode::from(2);
                };
                config_path = PathBuf::from(value);
            }
            "--once" => once = true,
            other => {
                eprintln!("luwe-audio-graph-observer: unknown argument {other}");
                return ExitCode::from(2);
            }
        }
        index += 1;
    }
    match run(Path::new(&config_path), once) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("luwe-audio-graph-observer: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(config_path: &Path, once: bool) -> Result<(), String> {
    let group_generation = std::env::var(ENV_SUPERVISOR_GROUP)
        .ok()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            format!("{ENV_SUPERVISOR_GROUP} is not set by the managed group environment")
        })?;
    let config = ProducerDeploymentConfig::load(config_path).map_err(|error| error.detail)?;
    let settings = ObserverSettings::from_producer_config(&config, &group_generation);
    let probe = Arc::new(SystemctlProbe::default());
    let env = Arc::new(SystemdObserverEnvironment::new(probe, &config));
    let proof: Arc<dyn ObjectOpenProof> = Arc::new(SystemObjectOpenProof);
    let mut runtime = ObserverRuntime::start(settings, env, proof).map_err(|error| error.detail)?;
    if once {
        runtime.observe_and_report().map_err(|error| error.detail)?;
        return Ok(());
    }
    loop {
        if let Err(error) = runtime.poll_once(Duration::from_millis(50)) {
            eprintln!("luwe-audio-graph-observer: {}", error.detail);
        }
    }
}
