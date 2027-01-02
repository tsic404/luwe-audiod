use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use luwe_audio_mic_gate::config::{load_protected_registrar_config, DEFAULT_REGISTRAR_CONFIG_PATH};
use luwe_audio_mic_gate::device_grants::ProtectedFileDeviceGrants;
use luwe_audio_mic_gate::graph_bindings::GraphBindingRecord;
use luwe_audio_mic_gate::ids::{OpaqueId, OsIdGenerator};
use luwe_audio_mic_gate::instance::SystemdManager;
use luwe_audio_mic_gate::registrar::{
    GraphRegistrar, RegistrarClose, RegistrarDeps, RegistrarIdentity, RegistrarObserver,
};

const GROUP_ENV: &str = "LUWE_AUDIOD_SUPERVISOR_GROUP";

struct JournalObserver;

impl RegistrarObserver for JournalObserver {
    fn bindings_withdrawn(&self, reason: RegistrarClose, record: Option<&GraphBindingRecord>) {
        match record {
            Some(record) => eprintln!(
                "luwe-audio-graph-registrar: bindings withdrawn reason={} remaining_cards={} remaining_inputs={}",
                reason.as_str(),
                record.cards.len(),
                record.inputs.len()
            ),
            None => eprintln!(
                "luwe-audio-graph-registrar: bindings withdrawn reason={}",
                reason.as_str()
            ),
        }
    }

    fn bindings_registered(&self, record: &GraphBindingRecord) {
        eprintln!(
            "luwe-audio-graph-registrar: bindings registered group_generation={} registrar_generation={} cards={} inputs={}",
            record.group_generation,
            record.registrar_generation,
            record.cards.len(),
            record.inputs.len()
        );
    }
}

fn main() -> ExitCode {
    if std::env::args_os().len() > 1 {
        eprintln!(
            "luwe-audio-graph-registrar takes no arguments; it reads the protected config at {DEFAULT_REGISTRAR_CONFIG_PATH}"
        );
        return ExitCode::from(2);
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("luwe-audio-graph-registrar: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let effective_uid = unsafe { libc::geteuid() };
    let config = load_protected_registrar_config(Path::new(DEFAULT_REGISTRAR_CONFIG_PATH), 0)?;
    let group_generation = OpaqueId::parse(
        std::env::var(GROUP_ENV)
            .map_err(|_| format!("{GROUP_ENV} is not set by the protected group environment"))?
            .as_str(),
    )?;
    let device_grants = ProtectedFileDeviceGrants::new(&config.device_grants_path, 0);
    let deps = RegistrarDeps {
        device_grants: Box::new(device_grants),
        manager: Arc::new(SystemdManager::new()),
        id_generator: Arc::new(OsIdGenerator),
        observer: Some(Arc::new(JournalObserver)),
    };
    let registrar = GraphRegistrar::start(
        deps,
        config,
        RegistrarIdentity {
            self_pid: std::process::id(),
            self_uid: effective_uid,
        },
        group_generation,
    )?;
    registrar.run_until(Arc::new(std::sync::atomic::AtomicBool::new(false)))?;
    Ok(())
}
