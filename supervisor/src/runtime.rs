//! Event loop wiring the coordinator, the private socket server and process
//! signals. Requests are handled immediately; launch, monitoring and stop
//! progress advance on bounded ticks.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::coordinator::Coordinator;
use crate::server::SocketServer;

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_shutdown_signal(_signal: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

pub fn install_signal_handlers() {
    // SAFETY: sigaction with a valid handler and zeroed mask is well-defined;
    // the handler only performs an atomic store.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = handle_shutdown_signal as *const () as usize;
        libc::sigemptyset(&mut action.sa_mask);
        libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut());
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

pub fn shutdown_requested() -> bool {
    SHUTDOWN_REQUESTED.load(Ordering::SeqCst)
}

pub struct Runtime {
    coordinator: Coordinator,
    server: SocketServer,
    tick_interval: Duration,
}

impl Runtime {
    pub fn new(coordinator: Coordinator, server: SocketServer, tick_interval: Duration) -> Self {
        Self {
            coordinator,
            server,
            tick_interval: tick_interval.max(Duration::from_millis(5)),
        }
    }

    pub fn run(self) -> Result<(), String> {
        self.run_with_flag(None)
    }

    pub fn run_with_flag(
        mut self,
        external_stop: Option<std::sync::Arc<AtomicBool>>,
    ) -> Result<(), String> {
        self.coordinator.start()?;
        loop {
            let external_stop = external_stop
                .as_ref()
                .map(|flag| flag.load(Ordering::SeqCst))
                .unwrap_or(false);
            if (shutdown_requested() || external_stop) && !self.coordinator.is_shutting_down() {
                self.coordinator.handle_shutdown();
            }
            if self.coordinator.shutdown_complete() {
                break;
            }
            let wait = if self.coordinator.is_shutting_down() {
                self.tick_interval.min(Duration::from_millis(25))
            } else {
                self.tick_interval
            };
            if let Some(event) = self.server.recv_timeout(wait) {
                let response =
                    self.coordinator
                        .handle_request(&event.payload, event.peer, event.message_cred);
                let _ = event.reply.send(response);
            }
            self.coordinator.tick();
        }
        self.server.shutdown();
        Ok(())
    }
}
