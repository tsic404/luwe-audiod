fn main() {
    if std::env::args().any(|arg| arg == "--version" || arg == "-V") {
        println!(
            "luwe-audiod {} (protocol {}.{})",
            env!("CARGO_PKG_VERSION"),
            luwe_audiod::PROTOCOL_MAJOR,
            luwe_audiod::PROTOCOL_MINOR
        );
        return;
    }

    let config = match luwe_audiod::daemon::DaemonConfig::from_env() {
        Ok(config) => config,
        Err(error) => {
            eprintln!("luwe-audiod configuration failed: {error}");
            std::process::exit(1);
        }
    };

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    if let Err(error) = runtime.block_on(luwe_audiod::daemon::run(config)) {
        eprintln!("luwe-audiod failed: {error}");
        std::process::exit(1);
    }
}
