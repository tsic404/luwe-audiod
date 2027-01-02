//! luwe-audiod: system audio authority, routing policy and revocable media leases.

pub mod adapters;
pub mod audio;
pub mod authorization;
pub mod client;
pub mod daemon;
pub mod device_policy;
pub mod graph_bindings;
pub mod graph_change;
pub mod graph_observer;
pub mod identity;
pub mod ipc;
pub mod lease;
pub mod model;
pub mod physical_gate;
pub mod protocol;
pub mod supervisor;

pub const PROTOCOL_MAJOR: u16 = 1;
pub const PROTOCOL_MINOR: u16 = 0;
