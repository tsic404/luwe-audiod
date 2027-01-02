use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::process::ExitCode;

use luwe_audio_mic_gate::clock::{BoottimeClock, MonotonicClock};
use luwe_audio_mic_gate::ids::{OpaqueId, Reference};
use luwe_audio_mic_gate::protocol::{encode_watch, parse_state, ParsedWatch, StatePacket};
use luwe_audio_mic_gate::socket::{
    connect_seqpacket, poll_fds, recv_packet, send_packet, RecvOutcome,
};

struct Options {
    socket: PathBuf,
    watch: ParsedWatch,
    count: Option<u64>,
}

fn main() -> ExitCode {
    let options = match parse_options() {
        Ok(options) => options,
        Err(message) => {
            eprintln!("luwe-audio-mic-gate-watch: {message}");
            return ExitCode::from(2);
        }
    };
    match observe(options) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("luwe-audio-mic-gate-watch: {message}");
            ExitCode::from(1)
        }
    }
}

fn observe(options: Options) -> Result<(), String> {
    let fd = connect_seqpacket(&options.socket)
        .map_err(|error| format!("connect {}: {error}", options.socket.display()))?;
    send_packet(fd.as_raw_fd(), &encode_watch(&options.watch))
        .map_err(|error| format!("send watch: {error}"))?;
    let clock = BoottimeClock;
    let stdout = io::stdout();
    let mut output = stdout.lock();
    let mut expected_sequence = 1u64;
    let mut previous_observed: Option<u64> = None;
    let mut received_count = 0u64;
    loop {
        if let Some(limit) = options.count {
            if received_count >= limit {
                break;
            }
        }
        let mut poll_entry = [libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        }];
        poll_fds(&mut poll_entry, 500).map_err(|error| format!("poll: {error}"))?;
        match recv_packet(fd.as_raw_fd()).map_err(|error| format!("receive: {error}"))? {
            RecvOutcome::WouldBlock => continue,
            RecvOutcome::Closed => break,
            RecvOutcome::Packet(packet) => {
                if !packet.fds.is_empty() {
                    return Err("publisher sent an fd; v1 delivery is packet-only".into());
                }
                let received_boottime_ns = clock.now_ns().ok_or("CLOCK_BOOTTIME unavailable")?;
                let state = parse_state(&packet.payload)
                    .map_err(|error| format!("invalid state packet: {error}"))?;
                validate_packet(
                    &options.watch,
                    &state,
                    received_boottime_ns,
                    expected_sequence,
                    previous_observed,
                )?;
                expected_sequence += 1;
                previous_observed = Some(state.observed_at_ns);
                received_count += 1;
                writeln!(
                    output,
                    "{{\"received_boottime_ns\":{received_boottime_ns},\"packet\":{}}}",
                    String::from_utf8_lossy(&packet.payload)
                )
                .map_err(|error| format!("write output: {error}"))?;
                output.flush().map_err(|error| format!("flush: {error}"))?;
            }
        }
    }
    Ok(())
}

fn validate_packet(
    watch: &ParsedWatch,
    state: &StatePacket,
    received_boottime_ns: u64,
    expected_sequence: u64,
    previous_observed: Option<u64>,
) -> Result<(), String> {
    if state.card != watch.card || state.endpoint != watch.endpoint || state.source != watch.source
    {
        return Err("state packet does not match the watched target".into());
    }
    if state.sequence != expected_sequence {
        return Err(format!(
            "sequence gap: expected {expected_sequence}, received {}",
            state.sequence
        ));
    }
    if state.observed_at_ns > received_boottime_ns {
        return Err("observed_at_ns is later than the receive time".into());
    }
    if let Some(previous) = previous_observed {
        if state.observed_at_ns < previous {
            return Err("observed_at_ns regressed on the same connection".into());
        }
    }
    Ok(())
}

fn parse_options() -> Result<Options, String> {
    let mut socket = None;
    let mut card_id = None;
    let mut card_generation = None;
    let mut endpoint_id = None;
    let mut endpoint_generation = None;
    let mut source = None;
    let mut count = None;
    let mut arguments = std::env::args().skip(1);
    while let Some(flag) = arguments.next() {
        let mut value = |name: &str| -> Result<String, String> {
            arguments
                .next()
                .ok_or_else(|| format!("{name} requires a value"))
        };
        match flag.as_str() {
            "--socket" => socket = Some(PathBuf::from(value("--socket")?)),
            "--card-id" => card_id = Some(value("--card-id")?),
            "--card-generation" => card_generation = Some(value("--card-generation")?),
            "--endpoint-id" => endpoint_id = Some(value("--endpoint-id")?),
            "--endpoint-generation" => endpoint_generation = Some(value("--endpoint-generation")?),
            "--source" => source = Some(value("--source")?),
            "--count" => {
                let raw = value("--count")?;
                let parsed: u64 = raw
                    .parse()
                    .map_err(|_| "--count must be a positive integer")?;
                if parsed == 0 {
                    return Err("--count must be a positive integer".into());
                }
                count = Some(parsed);
            }
            "--help" | "-h" => {
                return Err(usage());
            }
            other => return Err(format!("unknown argument {other}\n{}", usage())),
        }
    }
    let watch = ParsedWatch {
        card: Reference::audio_card(
            OpaqueId::parse(&card_id.ok_or("missing --card-id")?)
                .map_err(|error| format!("--card-id: {error}"))?,
            OpaqueId::parse(&card_generation.ok_or("missing --card-generation")?)
                .map_err(|error| format!("--card-generation: {error}"))?,
        ),
        endpoint: Reference::capture_endpoint(
            OpaqueId::parse(&endpoint_id.ok_or("missing --endpoint-id")?)
                .map_err(|error| format!("--endpoint-id: {error}"))?,
            OpaqueId::parse(&endpoint_generation.ok_or("missing --endpoint-generation")?)
                .map_err(|error| format!("--endpoint-generation: {error}"))?,
        ),
        source: OpaqueId::parse(&source.ok_or("missing --source")?)
            .map_err(|error| format!("--source: {error}"))?,
    };
    Ok(Options {
        socket: socket.ok_or("missing --socket")?,
        watch,
        count,
    })
}

fn usage() -> String {
    "usage: luwe-audio-mic-gate-watch --socket PATH --card-id HEX32 --card-generation HEX32 --endpoint-id HEX32 --endpoint-generation HEX32 --source HEX32 [--count N]".into()
}
