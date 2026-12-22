use std::process::ExitCode;
use std::sync::Arc;

use luwe_audio_supervisor::config::SupervisorConfig;
use luwe_audio_supervisor::coordinator::Coordinator;
use luwe_audio_supervisor::kernel::{monotonic_now_ns, RealKernelView};
use luwe_audio_supervisor::runtime::{install_signal_handlers, Runtime};
use luwe_audio_supervisor::server::SocketServer;
use luwe_audio_supervisor::systemd::SystemctlManager;

const USAGE: &str = "\
luwe-audio-supervisor - serial supervisor for the LUWE system audio failure group

USAGE:
    luwe-audio-supervisor
    luwe-audio-supervisor --version
    luwe-audio-supervisor --now-ns

ENVIRONMENT:
    INVOCATION_ID   systemd invocation of luwe-audio-supervisor.service (required)

POLICY:
    /etc/luwe/audio-supervisor.json  optional root-owned policy file
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--version") | Some("-V") => {
            println!("luwe-audio-supervisor {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Some("--help") | Some("-h") => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Some("--now-ns") => {
            println!("{}", monotonic_now_ns());
            return ExitCode::SUCCESS;
        }
        Some(other) => {
            eprintln!("luwe-audio-supervisor: unknown argument {other}\n\n{USAGE}");
            return ExitCode::from(2);
        }
        None => {}
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("luwe-audio-supervisor: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let config = SupervisorConfig::production()?;
    let kernel = Arc::new(RealKernelView::host());
    let systemd = Arc::new(SystemctlManager::production());
    let coordinator = Coordinator::new(config.clone(), kernel, systemd)?;
    let server = SocketServer::bind(&config)?;
    install_signal_handlers();
    let tick_interval = config.policy.tick_interval();
    Runtime::new(coordinator, server, tick_interval).run()
}
