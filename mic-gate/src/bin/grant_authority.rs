use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use luwe_audio_mic_gate::authority::{
    AuthorityClose, AuthorityDeps, AuthorityObserver, AuthorityServer, RuntimeIdentity,
};
use luwe_audio_mic_gate::catalog::CatalogSnapshot;
use luwe_audio_mic_gate::clock::BoottimeClock;
use luwe_audio_mic_gate::config::{ProtectedFileAuthorityConfig, DEFAULT_AUTHORITY_CONFIG_PATH};
use luwe_audio_mic_gate::exchange::ErrorCode;
use luwe_audio_mic_gate::ids::{OpaqueId, OsIdGenerator};
use luwe_audio_mic_gate::instance::SystemdManager;
use luwe_audio_mic_gate::socket::PeerCredentials;

struct JournalObserver;

impl AuthorityObserver for JournalObserver {
    fn catalog_registered(&self, snapshot: &CatalogSnapshot) {
        eprintln!(
            "luwe-audio-grant-authority: catalog revision={} group_generation={} graph_revision={} cards={} endpoints={}",
            snapshot.revision,
            snapshot.group_generation,
            snapshot.graph_revision,
            snapshot.cards.len(),
            snapshot.endpoints.len()
        );
    }

    fn catalog_withdrawn(&self, reason: AuthorityClose) {
        eprintln!(
            "luwe-audio-grant-authority: catalog withdrawn reason={}",
            reason.as_str()
        );
    }

    fn candidate_rejected(&self, id: OpaqueId, code: ErrorCode) {
        eprintln!(
            "luwe-audio-grant-authority: candidate rejected id={id} code={}",
            code.as_str()
        );
    }

    fn connection_closed(&self, peer: PeerCredentials, reason: AuthorityClose) {
        eprintln!(
            "luwe-audio-grant-authority: closed reason={} pid={} uid={}",
            reason.as_str(),
            peer.pid,
            peer.uid
        );
    }
}

fn main() -> ExitCode {
    if std::env::args_os().len() > 1 {
        eprintln!(
            "luwe-audio-grant-authority takes no arguments; it reads the protected config at {DEFAULT_AUTHORITY_CONFIG_PATH}"
        );
        return ExitCode::from(2);
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("luwe-audio-grant-authority: {error}");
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
    let deps = AuthorityDeps {
        config: Box::new(ProtectedFileAuthorityConfig::new(
            Path::new(DEFAULT_AUTHORITY_CONFIG_PATH),
            0,
        )),
        manager: Arc::new(SystemdManager::new()),
        clock: Arc::new(BoottimeClock),
        id_generator: Arc::new(OsIdGenerator),
        observer: Some(Arc::new(JournalObserver)),
        protected_owner_uid: 0,
    };
    let server = AuthorityServer::start(deps, identity)?;
    server.run()?;
    Ok(())
}
