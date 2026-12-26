//! The real managed switch entry: every production Profile or route change is
//! executed through `luwe-audio-graph-change`, which seals the affected graph
//! bindings first, verifies the protected readback and only then runs the
//! actual graph command.
//!
//! The precheck here refuses to even start a change when the protected
//! `graph_bindings_path` record is missing or invalid: an unreadable record is
//! not proof that the affected paths are sealed.

use std::path::{Path, PathBuf};

use crate::graph_bindings::{
    load_graph_bindings_record, ProducerDeploymentConfig, DEFAULT_CHANGE_ENTRY_PATH,
    DEFAULT_PRODUCER_CONFIG_PATH,
};
use crate::physical_gate::GraphBindingsRecord;
use crate::protocol::ERR_AUTHORITY_UNAVAILABLE;

use crate::adapters::BackendError;

pub const ENV_PRODUCER_CONFIG: &str = "LUWE_AUDIOD_GRAPH_PRODUCER_CONFIG";
pub const ENV_CHANGE_ENTRY: &str = "LUWE_AUDIOD_GRAPH_CHANGE_ENTRY";

/// The configured managed switch entry and the protected record it guards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedGraphChange {
    pub entry_program: String,
    pub graph_bindings_path: PathBuf,
    pub registrar_uid: Option<u32>,
}

impl ManagedGraphChange {
    pub fn from_producer_config(config: &ProducerDeploymentConfig) -> Self {
        Self {
            entry_program: std::env::var(ENV_CHANGE_ENTRY)
                .ok()
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| DEFAULT_CHANGE_ENTRY_PATH.to_string()),
            graph_bindings_path: PathBuf::from(&config.graph_bindings_path),
            registrar_uid: Some(config.registrar.uid),
        }
    }

    pub fn for_test(entry_program: &str, graph_bindings_path: &Path, registrar_uid: u32) -> Self {
        Self {
            entry_program: entry_program.to_string(),
            graph_bindings_path: graph_bindings_path.to_path_buf(),
            registrar_uid: Some(registrar_uid),
        }
    }

    /// Read the current protected graph binding record and verify its schema.
    /// A missing, mis-owned or malformed record fails closed.
    pub fn verified_bindings(&self) -> Result<GraphBindingsRecord, BackendError> {
        load_graph_bindings_record(&self.graph_bindings_path, self.registrar_uid).map_err(|error| {
            BackendError {
                code: ERR_AUTHORITY_UNAVAILABLE,
                detail: format!(
                    "managed change refused: protected graph bindings are unreadable: {}",
                    error.detail
                ),
            }
        })
    }

    /// The arguments for `luwe-audio-graph-change`: the affected serials and
    /// the actual graph command it may run only after the seal readback holds.
    pub fn wrapped_arguments(
        &self,
        cards: &[u64],
        inputs: &[u64],
        apply_program: &str,
        apply_args: &[String],
    ) -> Vec<String> {
        let mut args = vec![
            "--cards".to_string(),
            join_serials(cards),
            "--inputs".to_string(),
            join_serials(inputs),
            "--".to_string(),
            apply_program.to_string(),
        ];
        args.extend(apply_args.iter().cloned());
        args
    }

    /// The card/input serials a Profile switch affects. The card serial and
    /// every capture input currently bound to that card are sealed so the old
    /// binding is withdrawn before the new Profile is applied.
    pub fn profile_affected_serials(
        record: &GraphBindingsRecord,
        card_serial: u64,
    ) -> (Vec<u64>, Vec<u64>) {
        let inputs: Vec<u64> = record
            .inputs
            .iter()
            .filter(|input| input.card_serial == card_serial)
            .map(|input| input.serial)
            .collect();
        (vec![card_serial], inputs)
    }
}

fn join_serials(serials: &[u64]) -> String {
    let mut sorted: Vec<u64> = serials.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    sorted
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// Resolve the managed switch entry from the protected deployment config when
/// one is installed. Unconfigured deployments keep the legacy direct path.
pub fn managed_change_from_environment() -> Option<ManagedGraphChange> {
    let path = std::env::var(ENV_PRODUCER_CONFIG)
        .ok()
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_PRODUCER_CONFIG_PATH));
    if !path.exists() {
        return None;
    }
    match ProducerDeploymentConfig::load(&path) {
        Ok(config) => Some(ManagedGraphChange::from_producer_config(&config)),
        Err(error) => {
            eprintln!(
                "luwe-audiod: protected graph producer configuration at {} rejected: {}",
                path.display(),
                error.detail
            );
            Some(ManagedGraphChange {
                entry_program: std::env::var(ENV_CHANGE_ENTRY)
                    .ok()
                    .filter(|value| !value.is_empty())
                    .unwrap_or_else(|| DEFAULT_CHANGE_ENTRY_PATH.to_string()),
                graph_bindings_path: PathBuf::from("/"),
                registrar_uid: None,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapped_arguments_sort_and_deduplicate_serials() {
        let change = ManagedGraphChange::for_test(
            "/usr/bin/luwe-audio-graph-change",
            Path::new("/run/luwe/audio-graph/bindings.json"),
            904,
        );
        let args = change.wrapped_arguments(
            &[30, 10, 30],
            &[203, 201],
            "/usr/bin/pw-cli",
            &["set-param".into(), "42".into()],
        );
        assert_eq!(
            args,
            vec![
                "--cards",
                "10,30",
                "--inputs",
                "201,203",
                "--",
                "/usr/bin/pw-cli",
                "set-param",
                "42"
            ]
        );
    }

    #[test]
    fn empty_serial_lists_are_still_passed_as_flags() {
        let change = ManagedGraphChange::for_test(
            "/usr/bin/luwe-audio-graph-change",
            Path::new("/run/luwe/audio-graph/bindings.json"),
            904,
        );
        let args = change.wrapped_arguments(&[], &[], "/usr/bin/pw-cli", &["info".into()]);
        assert_eq!(
            args[..7],
            [
                "--cards",
                "",
                "--inputs",
                "",
                "--",
                "/usr/bin/pw-cli",
                "info"
            ]
        );
    }
}
