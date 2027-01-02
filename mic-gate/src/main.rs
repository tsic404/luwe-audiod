use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use luwe_audio_mic_gate::catalog::CatalogSnapshot;
use luwe_audio_mic_gate::clock::BoottimeClock;
use luwe_audio_mic_gate::config::{ProtectedFileConfig, DEFAULT_CONFIG_PATH};
use luwe_audio_mic_gate::gate::SystemGateReader;
use luwe_audio_mic_gate::ids::Reference;
use luwe_audio_mic_gate::instance::SystemdManager;
use luwe_audio_mic_gate::protocol::StatePacket;
use luwe_audio_mic_gate::server::{
    CatalogLoss, ConnectionClose, PublisherObserver, RuntimeIdentity, Server, ServerDeps,
};
use luwe_audio_mic_gate::socket::PeerCredentials;

struct JournalObserver;

impl PublisherObserver for JournalObserver {
    fn published(&self, peer: PeerCredentials, packet: &StatePacket) {
        eprintln!(
            "luwe-audio-mic-gate: published pid={} uid={} packet={}",
            peer.pid,
            peer.uid,
            String::from_utf8_lossy(&packet.to_json_bytes())
        );
    }

    fn closed(&self, peer: PeerCredentials, target: Option<&Reference>, reason: ConnectionClose) {
        let endpoint = target
            .map(|reference| {
                format!(
                    "{}:{}:{}",
                    reference.kind, reference.id, reference.generation
                )
            })
            .unwrap_or_else(|| "-".into());
        eprintln!(
            "luwe-audio-mic-gate: closed reason={} pid={} uid={} endpoint={}",
            reason.as_str(),
            peer.pid,
            peer.uid,
            endpoint
        );
    }

    fn catalog_published(&self, snapshot: &CatalogSnapshot) {
        eprintln!(
            "luwe-audio-mic-gate: catalog revision={} group_generation={} graph_revision={} cards={} endpoints={}",
            snapshot.revision,
            snapshot.group_generation,
            snapshot.graph_revision,
            snapshot.cards.len(),
            snapshot.endpoints.len()
        );
    }

    fn catalog_lost(&self, reason: CatalogLoss) {
        eprintln!(
            "luwe-audio-mic-gate: catalog_lost reason={}",
            reason.as_str()
        );
    }
}

fn main() -> ExitCode {
    if std::env::args_os().len() > 1 {
        eprintln!(
            "luwe-audio-mic-gate takes no arguments; it reads the protected config at {DEFAULT_CONFIG_PATH}"
        );
        return ExitCode::from(2);
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("luwe-audio-mic-gate: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let effective_uid = unsafe { libc::geteuid() };
    let identity = RuntimeIdentity {
        self_pid: std::process::id(),
        self_uid: effective_uid,
    };
    let deps = ServerDeps {
        config: Box::new(ProtectedFileConfig::new(Path::new(DEFAULT_CONFIG_PATH), 0)),
        protected_owner_uid: 0,
        gate: Arc::new(SystemGateReader),
        clock: Arc::new(BoottimeClock),
        manager: Arc::new(SystemdManager::new()),
        observer: Some(Arc::new(JournalObserver)),
    };
    let server = Server::start(deps, identity)?;
    server.run()?;
    Ok(())
}
