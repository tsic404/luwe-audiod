use std::path::Path;
use std::process::ExitCode;

use luwe_audio_mic_gate::config::{load_protected_producer_config, DEFAULT_PRODUCER_CONFIG_PATH};
use luwe_audio_mic_gate::graph_change::run_managed_graph_change_entry;

fn parse_serials(value: &str) -> Result<Vec<u64>, String> {
    if value.is_empty() {
        return Ok(Vec::new());
    }
    value
        .split(',')
        .map(|part| {
            part.trim()
                .parse::<u64>()
                .map_err(|_| format!("invalid serial: {part}"))
        })
        .collect()
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: luwe-audio-graph-change [--cards <csv>] [--inputs <csv>] -- <apply-command> [args...]"
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(separator) = args.iter().position(|arg| arg == "--") else {
        return usage();
    };
    let mut cards = Vec::new();
    let mut inputs = Vec::new();
    let mut index = 0;
    while index < separator {
        match args[index].as_str() {
            "--cards" => {
                index += 1;
                let Some(value) = args.get(index) else {
                    return usage();
                };
                cards = match parse_serials(value) {
                    Ok(cards) => cards,
                    Err(error) => {
                        eprintln!("luwe-audio-graph-change: {error}");
                        return usage();
                    }
                };
            }
            "--inputs" => {
                index += 1;
                let Some(value) = args.get(index) else {
                    return usage();
                };
                inputs = match parse_serials(value) {
                    Ok(inputs) => inputs,
                    Err(error) => {
                        eprintln!("luwe-audio-graph-change: {error}");
                        return usage();
                    }
                };
            }
            other => {
                eprintln!("luwe-audio-graph-change: unknown argument {other}");
                return usage();
            }
        }
        index += 1;
    }
    let apply_command = &args[separator + 1..];
    if apply_command.is_empty() {
        return usage();
    }
    let config = match load_protected_producer_config(Path::new(DEFAULT_PRODUCER_CONFIG_PATH), 0) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("luwe-audio-graph-change: protected config rejected: {error}");
            return ExitCode::FAILURE;
        }
    };
    let effective_uid = unsafe { libc::geteuid() };
    if effective_uid != config.audiod.uid {
        eprintln!(
            "luwe-audio-graph-change: must run as the managed audio daemon uid {}, found {}",
            config.audiod.uid, effective_uid
        );
        return ExitCode::FAILURE;
    }
    match run_managed_graph_change_entry(&config, &cards, &inputs, apply_command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("luwe-audio-graph-change: {error}");
            ExitCode::FAILURE
        }
    }
}
