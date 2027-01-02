//! Graph backend boundary. The authority owns policy; the backend owns the
//! real hardware/graph links and reports closing evidence.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use crate::graph_change::ManagedGraphChange;
use crate::lease::reference_id;
use crate::model::{
    AudioCard, AudioPort, AudioProfile, CaptureEndpoint, Direction, HardwareControl,
    MonitorEndpoint, PlaybackEndpoint, StreamCategory,
};
use crate::protocol::{
    Ref, ERR_AUTHORITY_UNAVAILABLE, ERR_CONFLICT, ERR_INVALID_ARGUMENT, ERR_NOT_AVAILABLE,
    ERR_STALE_GENERATION,
};
use crate::supervisor::StopReason;

/// Process-local provenance for a published graph object. It carries the
/// verified PipeWire `object.serial` and whether the active profile was
/// confirmed from a device `Profile` parameter, which `merge_graph` needs to
/// tell a confirmed object from a placeholder or a new instance. It never
/// enters the wire protocol or a client-visible projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphObjectProvenance {
    pub reference: Ref,
    pub serial: Option<u64>,
    pub profile_confirmed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphSnapshot {
    pub cards: Vec<AudioCard>,
    pub profiles: Vec<AudioProfile>,
    pub ports: Vec<AudioPort>,
    pub playback_endpoints: Vec<PlaybackEndpoint>,
    pub capture_endpoints: Vec<CaptureEndpoint>,
    pub monitor_endpoints: Vec<MonitorEndpoint>,
    pub hardware_controls: Vec<HardwareControl>,
    #[serde(default)]
    pub provenance: Vec<GraphObjectProvenance>,
    #[serde(default, skip_serializing)]
    pub raw_nodes: Vec<RawGraphNode>,
    #[serde(default, skip_serializing)]
    pub raw_links: Vec<RawGraphLink>,
    #[serde(default, skip_serializing)]
    pub raw_enumeration_complete: bool,
}

impl GraphSnapshot {
    pub fn empty() -> Self {
        Self {
            cards: Vec::new(),
            profiles: Vec::new(),
            ports: Vec::new(),
            playback_endpoints: Vec::new(),
            capture_endpoints: Vec::new(),
            monitor_endpoints: Vec::new(),
            hardware_controls: Vec::new(),
            provenance: Vec::new(),
            raw_nodes: Vec::new(),
            raw_links: Vec::new(),
            raw_enumeration_complete: false,
        }
    }

    pub fn provenance_for(&self, reference: &Ref) -> Option<&GraphObjectProvenance> {
        self.provenance
            .iter()
            .find(|item| item.reference == *reference)
    }

    pub fn set_provenance(
        &mut self,
        reference: &Ref,
        serial: Option<u64>,
        profile_confirmed: bool,
    ) {
        let entry = GraphObjectProvenance {
            reference: reference.clone(),
            serial,
            profile_confirmed,
        };
        if let Some(existing) = self
            .provenance
            .iter_mut()
            .find(|item| item.reference == *reference)
        {
            *existing = entry;
        } else {
            self.provenance.push(entry);
        }
    }

    pub fn rekey_provenance(&mut self, from: &Ref, to: &Ref) {
        if from == to {
            return;
        }
        for entry in &mut self.provenance {
            if entry.reference == *from {
                entry.reference = to.clone();
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.cards.is_empty()
            && self.profiles.is_empty()
            && self.ports.is_empty()
            && self.playback_endpoints.is_empty()
            && self.capture_endpoints.is_empty()
            && self.monitor_endpoints.is_empty()
            && self.hardware_controls.is_empty()
            && self.provenance.is_empty()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RawGraphNode {
    pub node_id: u64,
    pub media_class: String,
    #[serde(default)]
    pub device_id: Option<u64>,
    #[serde(default)]
    pub serial: Option<u64>,
    #[serde(default)]
    pub input_ports: u32,
    #[serde(default)]
    pub output_ports: u32,
    #[serde(default)]
    pub self_generated: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RawGraphLink {
    pub output_node_id: u64,
    #[serde(default)]
    pub output_port_id: u64,
    pub input_node_id: u64,
    #[serde(default)]
    pub input_port_id: u64,
}

impl Default for GraphSnapshot {
    fn default() -> Self {
        Self::empty()
    }
}

#[derive(Debug, Clone)]
pub struct BackendError {
    pub code: &'static str,
    pub detail: String,
}

impl BackendError {
    pub fn unavailable(detail: impl Into<String>) -> Self {
        Self {
            code: ERR_AUTHORITY_UNAVAILABLE,
            detail: detail.into(),
        }
    }

    pub fn failed(detail: impl Into<String>) -> Self {
        Self {
            code: "failed",
            detail: detail.into(),
        }
    }

    pub fn with_code(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

#[derive(Debug)]
pub struct GraphHandle {
    pub fd: OwnedFd,
    pub service_fd: OwnedFd,
    pub link_id: String,
    pub evidence: String,
}

#[derive(Debug, Clone)]
pub struct ClosingEvidence {
    pub link_closed: bool,
    pub buffered_closed: bool,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct GraphSwitchResult {
    pub verified: bool,
    pub link_id: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyGateReadback {
    pub policy_blocked: bool,
    pub physical_blocked: Option<bool>,
    pub capture_allowed: bool,
}

pub trait AudioGraphBackend: Send + Sync {
    fn read_graph(&self) -> Result<GraphSnapshot, BackendError>;
    fn read_graph_until(&self, deadline: Instant) -> Result<GraphSnapshot, BackendError> {
        let _ = deadline;
        self.read_graph()
    }
    fn open_stream(
        &self,
        stream_id: &str,
        endpoint: &Ref,
        category: StreamCategory,
    ) -> Result<GraphHandle, BackendError>;

    /// Opens a stream bound to the public C-R2 Ref that authorized it. The
    /// media submission gate uses the bound Ref/generation so evidence for a
    /// newer generation cannot authorize an older pump.
    fn open_stream_for_binding(
        &self,
        stream_id: &str,
        endpoint: &Ref,
        category: StreamCategory,
        _public_endpoint: Option<&Ref>,
    ) -> Result<GraphHandle, BackendError> {
        self.open_stream(stream_id, endpoint, category)
    }
    fn commit_stream(&self, stream_id: &str) -> Result<GraphSwitchResult, BackendError>;
    fn close_stream(&self, stream_id: &str) -> Result<ClosingEvidence, BackendError>;
    fn close_stream_until(
        &self,
        stream_id: &str,
        deadline: Instant,
    ) -> Result<ClosingEvidence, BackendError> {
        let _ = deadline;
        self.close_stream(stream_id)
    }
    fn begin_group_fence(&self, stream_ids: &[String]) {
        let _ = stream_ids;
    }
    fn switch_route(
        &self,
        stream_id: &str,
        endpoint: &Ref,
    ) -> Result<GraphSwitchResult, BackendError>;
    fn set_session_default(
        &self,
        route_id: &str,
        direction: Direction,
        endpoint: &Ref,
    ) -> Result<GraphSwitchResult, BackendError>;
    fn set_hardware_level(
        &self,
        control: &Ref,
        value: Json,
    ) -> Result<HardwareControl, BackendError>;
    fn set_profile(&self, card: &Ref, profile: &Ref) -> Result<GraphSnapshot, BackendError>;
    fn set_privacy_block(
        &self,
        endpoint: &Ref,
        blocked: bool,
    ) -> Result<PrivacyGateReadback, BackendError>;
    fn install_media_submit_gate(&self, _gate: Option<MediaSubmitGate>) {}
    fn restart(&self) -> Result<GraphSnapshot, BackendError>;
    fn restart_until(&self, deadline: Instant) -> Result<GraphSnapshot, BackendError> {
        let _ = deadline;
        self.restart()
    }
}

/// System supervisor disposition entry for C-R5 stop requests.
pub trait SupervisorDisposition: Send + Sync {
    fn request_stop(&self, reason: &str);

    /// Stops that already know the protocol reason and absolute deadline carry
    /// both through the disposition so the daemon does not create a second
    /// budget when it observes the event.
    fn request_stop_until(&self, reason: &str, stop_reason: StopReason, deadline: Instant) {
        let _ = (stop_reason, deadline);
        self.request_stop(reason);
    }
}

static SUPERVISOR: RwLock<Option<Arc<dyn SupervisorDisposition>>> = RwLock::new(None);

pub fn install_supervisor_disposition(supervisor: Arc<dyn SupervisorDisposition>) {
    *SUPERVISOR.write().unwrap() = Some(supervisor);
}

pub fn request_supervisor_stop(reason: &str) -> bool {
    let supervisor = SUPERVISOR.read().unwrap().clone();
    match supervisor {
        Some(supervisor) => {
            supervisor.request_stop(reason);
            true
        }
        None => false,
    }
}

pub fn request_supervisor_stop_until(
    reason: &str,
    stop_reason: StopReason,
    deadline: Instant,
) -> bool {
    let supervisor = SUPERVISOR.read().unwrap().clone();
    match supervisor {
        Some(supervisor) => {
            supervisor.request_stop_until(reason, stop_reason, deadline);
            true
        }
        None => false,
    }
}

pub struct FixtureBackend {
    state: Mutex<FixtureState>,
    submit_gate: Mutex<Option<MediaSubmitGate>>,
}

type CloseHook = Arc<dyn Fn(&str) + Send + Sync>;

struct FixtureState {
    graph: GraphSnapshot,
    read_graph_failure: Option<String>,
    read_graph_calls: usize,
    open_streams: BTreeMap<String, OpenFixtureStream>,
    session_defaults: BTreeMap<String, Ref>,
    session_default_calls: usize,
    profile_failure: Option<String>,
    close_failure: Option<String>,
    close_failure_stream: Option<String>,
    ignore_link_close: bool,
    buffer_closed: bool,
    close_delay: Option<Duration>,
    close_hook: Option<CloseHook>,
    open_stream_delay: Option<Duration>,
    open_stream_calls: usize,
    commit_stream_delay: Option<Duration>,
    commit_stream_calls: usize,
    hardware_level_delay: Option<Duration>,
    privacy_block_delay: Option<Duration>,
    hardware_level_calls: usize,
    restart_delay: Option<Duration>,
    restart_failure: Option<String>,
}

struct OpenFixtureStream {
    service_end: OwnedFd,
    link_id: String,
    committed: bool,
    endpoint: Ref,
    binding_endpoint: Option<Ref>,
    category: StreamCategory,
}

impl FixtureBackend {
    pub fn new(graph: GraphSnapshot) -> Self {
        Self {
            state: Mutex::new(FixtureState {
                graph,
                read_graph_failure: None,
                read_graph_calls: 0,
                open_streams: BTreeMap::new(),
                session_defaults: BTreeMap::new(),
                session_default_calls: 0,
                profile_failure: None,
                close_failure: None,
                close_failure_stream: None,
                ignore_link_close: false,
                buffer_closed: true,
                close_delay: None,
                close_hook: None,
                open_stream_delay: None,
                open_stream_calls: 0,
                commit_stream_delay: None,
                commit_stream_calls: 0,
                hardware_level_delay: None,
                privacy_block_delay: None,
                hardware_level_calls: 0,
                restart_delay: None,
                restart_failure: None,
            }),
            submit_gate: Mutex::new(None),
        }
    }

    pub fn install_media_submit_gate(&self, gate: Option<MediaSubmitGate>) {
        *self.submit_gate.lock().unwrap() = gate;
    }

    pub fn set_profile_failure(&self, failure: Option<&str>) {
        self.state.lock().unwrap().profile_failure = failure.map(str::to_string);
    }

    pub fn set_graph(&self, graph: GraphSnapshot) {
        self.state.lock().unwrap().graph = graph;
    }

    pub fn set_read_graph_failure(&self, failure: Option<&str>) {
        self.state.lock().unwrap().read_graph_failure = failure.map(str::to_string);
    }

    pub fn read_graph_calls(&self) -> usize {
        self.state.lock().unwrap().read_graph_calls
    }

    pub fn set_close_failure(&self, failure: Option<&str>) {
        self.state.lock().unwrap().close_failure = failure.map(str::to_string);
    }

    pub fn set_close_failure_for_stream(&self, stream_id: Option<&str>) {
        self.state.lock().unwrap().close_failure_stream = stream_id.map(str::to_string);
    }

    pub fn set_link_close_ignored(&self, ignored: bool) {
        self.state.lock().unwrap().ignore_link_close = ignored;
    }

    pub fn set_buffer_closed(&self, closed: bool) {
        self.state.lock().unwrap().buffer_closed = closed;
    }

    pub fn set_close_delay(&self, delay: Option<Duration>) {
        self.state.lock().unwrap().close_delay = delay;
    }

    pub fn set_close_hook(&self, hook: Option<CloseHook>) {
        self.state.lock().unwrap().close_hook = hook;
    }

    pub fn set_open_stream_delay(&self, delay: Option<Duration>) {
        self.state.lock().unwrap().open_stream_delay = delay;
    }

    pub fn set_commit_stream_delay(&self, delay: Option<Duration>) {
        self.state.lock().unwrap().commit_stream_delay = delay;
    }

    pub fn set_hardware_level_delay(&self, delay: Option<Duration>) {
        self.state.lock().unwrap().hardware_level_delay = delay;
    }

    pub fn set_privacy_block_delay(&self, delay: Option<Duration>) {
        self.state.lock().unwrap().privacy_block_delay = delay;
    }

    pub fn set_restart_delay(&self, delay: Option<Duration>) {
        self.state.lock().unwrap().restart_delay = delay;
    }

    pub fn set_restart_failure(&self, failure: Option<&str>) {
        self.state.lock().unwrap().restart_failure = failure.map(str::to_string);
    }

    pub fn open_stream_calls(&self) -> usize {
        self.state.lock().unwrap().open_stream_calls
    }

    pub fn commit_stream_calls(&self) -> usize {
        self.state.lock().unwrap().commit_stream_calls
    }

    pub fn hardware_level_calls(&self) -> usize {
        self.state.lock().unwrap().hardware_level_calls
    }

    pub fn hardware_percent(&self, control_id: &str) -> Option<u8> {
        self.state
            .lock()
            .unwrap()
            .graph
            .hardware_controls
            .iter()
            .find(|item| item.reference.id == control_id)
            .map(|item| item.percent)
    }

    pub fn open_stream_count(&self) -> usize {
        self.state.lock().unwrap().open_streams.len()
    }

    pub fn committed_stream_count(&self) -> usize {
        self.state
            .lock()
            .unwrap()
            .open_streams
            .values()
            .filter(|item| item.committed)
            .count()
    }

    pub fn session_default(&self, route_id: &str) -> Option<Ref> {
        self.state
            .lock()
            .unwrap()
            .session_defaults
            .get(route_id)
            .cloned()
    }

    pub fn session_default_calls(&self) -> usize {
        self.state.lock().unwrap().session_default_calls
    }

    /// Simulates graph output delivered to the client endpoint.
    pub fn write_graph_output(&self, stream_id: &str, data: &[u8]) -> Result<(), BackendError> {
        let state = self.state.lock().unwrap();
        let stream = state
            .open_streams
            .get(stream_id)
            .ok_or_else(|| BackendError::failed("no open fixture stream"))?;
        let sent = unsafe {
            libc::send(
                stream.service_end.as_raw_fd(),
                data.as_ptr().cast(),
                data.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        if sent < 0 || sent as usize != data.len() {
            return Err(BackendError::failed("graph output delivery failed"));
        }
        Ok(())
    }

    /// Reads client input received by the graph side of the fixture stream.
    pub fn read_client_input(
        &self,
        stream_id: &str,
        timeout: std::time::Duration,
    ) -> Result<Vec<u8>, BackendError> {
        let fd = {
            let state = self.state.lock().unwrap();
            let stream = state
                .open_streams
                .get(stream_id)
                .ok_or_else(|| BackendError::failed("no open fixture stream"))?;
            stream.service_end.as_raw_fd()
        };
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err(BackendError::failed("client input timeout"));
            }
            let mut poll_fd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let millis = remaining.as_millis().min(i32::MAX as u128) as libc::c_int;
            // SAFETY: poll_fd is a valid poll descriptor.
            let ready = unsafe { libc::poll(&mut poll_fd, 1, millis) };
            if ready < 0 {
                return Err(BackendError::failed("client input poll failed"));
            }
            if ready == 0 {
                continue;
            }
            let mut buffer = vec![0u8; 65536];
            // SAFETY: buffer is valid writable storage for recv.
            let received = unsafe { libc::recv(fd, buffer.as_mut_ptr().cast(), buffer.len(), 0) };
            if received < 0 {
                return Err(BackendError::failed("client input recv failed"));
            }
            if received == 0 {
                return Err(BackendError::failed("client input closed"));
            }
            buffer.truncate(received as usize);
            return Ok(buffer);
        }
    }
}

fn dup_fd(fd: &OwnedFd) -> Result<OwnedFd, BackendError> {
    // SAFETY: fd is a valid open descriptor; F_DUPFD_CLOEXEC returns a new owned fd.
    let duplicated = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if duplicated < 0 {
        return Err(BackendError::unavailable("dup media endpoint failed"));
    }
    // SAFETY: duplicated is a fresh descriptor owned by this process.
    Ok(unsafe { OwnedFd::from_raw_fd(duplicated) })
}

impl AudioGraphBackend for FixtureBackend {
    fn read_graph(&self) -> Result<GraphSnapshot, BackendError> {
        let mut state = self.state.lock().unwrap();
        state.read_graph_calls += 1;
        if let Some(failure) = &state.read_graph_failure {
            return Err(BackendError::unavailable(failure.clone()));
        }
        Ok(state.graph.clone())
    }

    fn install_media_submit_gate(&self, gate: Option<MediaSubmitGate>) {
        FixtureBackend::install_media_submit_gate(self, gate);
    }

    fn open_stream(
        &self,
        stream_id: &str,
        endpoint: &Ref,
        category: StreamCategory,
    ) -> Result<GraphHandle, BackendError> {
        let open_delay = {
            let mut state = self.state.lock().unwrap();
            state.open_stream_calls += 1;
            state.open_stream_delay
        };
        if let Some(delay) = open_delay {
            std::thread::sleep(delay);
        }
        let (client_end, service_end) = bounded_socket_pair()?;
        let service_fd = dup_fd(&service_end)?;
        let link_id = format!("link-{}", reference_id());
        let mut state = self.state.lock().unwrap();
        state.open_streams.insert(
            stream_id.to_string(),
            OpenFixtureStream {
                service_end,
                link_id: link_id.clone(),
                committed: false,
                endpoint: endpoint.clone(),
                binding_endpoint: None,
                category,
            },
        );
        Ok(GraphHandle {
            fd: client_end,
            service_fd,
            link_id: link_id.clone(),
            evidence: format!("fixture media endpoint {link_id} prepared"),
        })
    }

    fn open_stream_for_binding(
        &self,
        stream_id: &str,
        endpoint: &Ref,
        category: StreamCategory,
        public_endpoint: Option<&Ref>,
    ) -> Result<GraphHandle, BackendError> {
        let handle = self.open_stream(stream_id, endpoint, category)?;
        if let Some(public_endpoint) = public_endpoint {
            if let Some(stream) = self.state.lock().unwrap().open_streams.get_mut(stream_id) {
                stream.binding_endpoint = Some(public_endpoint.clone());
            }
        }
        Ok(handle)
    }

    fn commit_stream(&self, stream_id: &str) -> Result<GraphSwitchResult, BackendError> {
        let commit_delay = {
            let mut state = self.state.lock().unwrap();
            state.commit_stream_calls += 1;
            state.commit_stream_delay
        };
        if let Some(delay) = commit_delay {
            std::thread::sleep(delay);
        }
        let (endpoint, binding_endpoint, category, service_fd) = {
            let state = self.state.lock().unwrap();
            let Some(stream) = state.open_streams.get(stream_id) else {
                return Err(BackendError::unavailable("no prepared media endpoint"));
            };
            (
                stream.endpoint.clone(),
                stream.binding_endpoint.clone(),
                stream.category,
                dup_fd(&stream.service_end)?,
            )
        };
        let mut submitted = false;
        if category == StreamCategory::Capture {
            if let Some(gate) = self.submit_gate.lock().unwrap().clone() {
                let request = MediaSubmitRequest {
                    endpoint: binding_endpoint.unwrap_or(endpoint),
                    category,
                };
                let sample = b"media";
                let outcome = gate(&request, service_fd.as_raw_fd(), sample);
                if outcome == MediaSubmitOutcome::WouldBlock {
                    // A seal landed during commit preparation. Do not deliver
                    // this sample; the graph link still commits and the caller's
                    // post-commit gate rolls the whole capture back.
                    let mut state = self.state.lock().unwrap();
                    let link_id = if let Some(stream) = state.open_streams.get_mut(stream_id) {
                        stream.committed = true;
                        stream.link_id.clone()
                    } else {
                        stream_id.to_string()
                    };
                    drop(state);
                    return Ok(GraphSwitchResult {
                        verified: true,
                        link_id,
                        evidence: "fixture graph link committed; media sample withheld by seal"
                            .to_string(),
                    });
                }
                if outcome != MediaSubmitOutcome::Sent(sample.len()) {
                    return Err(BackendError::unavailable(
                        "capture physical gate is not open at media submission",
                    ));
                }
                submitted = true;
            }
        }
        let mut state = self.state.lock().unwrap();
        let Some(stream) = state.open_streams.get_mut(stream_id) else {
            return Err(BackendError::unavailable("no prepared media endpoint"));
        };
        if !stream.committed && !submitted {
            let sample = b"media";
            // SAFETY: service_end is a valid owned descriptor and sample is 5 bytes.
            // A concurrent seal may already have shut the media delivery; the
            // graph link itself can still commit and the authority's
            // post-commit gate owns rolling it back.
            let _ = unsafe {
                libc::write(
                    stream.service_end.as_raw_fd(),
                    sample.as_ptr().cast(),
                    sample.len(),
                )
            };
        }
        stream.committed = true;
        Ok(GraphSwitchResult {
            verified: true,
            link_id: stream.link_id.clone(),
            evidence: format!("fixture graph link {} committed", stream.link_id),
        })
    }

    fn close_stream(&self, stream_id: &str) -> Result<ClosingEvidence, BackendError> {
        self.close_stream_until(stream_id, Instant::now() + CLOSE_EVIDENCE_WINDOW)
    }

    fn close_stream_until(
        &self,
        stream_id: &str,
        deadline: Instant,
    ) -> Result<ClosingEvidence, BackendError> {
        let (close_delay, close_hook) = {
            let state = self.state.lock().unwrap();
            (state.close_delay, state.close_hook.clone())
        };
        if let Some(hook) = close_hook {
            hook(stream_id);
        }
        if let Some(delay) = close_delay {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if delay >= remaining {
                if !remaining.is_zero() {
                    std::thread::sleep(remaining);
                }
                return Err(BackendError::unavailable(format!(
                    "fixture close for {stream_id} exceeded the close evidence deadline"
                )));
            }
            std::thread::sleep(delay);
        }
        let mut state = self.state.lock().unwrap();
        let failure = match (&state.close_failure_stream, state.close_failure.clone()) {
            (Some(target), Some(_)) if target != stream_id => None,
            (_, failure) => failure,
        };
        if let Some(failure) = failure {
            return Err(BackendError::failed(failure));
        }
        let ignore_link = state.ignore_link_close;
        let buffer_closed = state.buffer_closed;
        let removed = if ignore_link {
            state
                .open_streams
                .get(stream_id)
                .map(|stream| (stream.link_id.clone(), stream.committed))
        } else {
            state
                .open_streams
                .remove(stream_id)
                .map(|stream| (stream.link_id, stream.committed))
        };
        Ok(ClosingEvidence {
            link_closed: removed.is_some() && !ignore_link,
            buffered_closed: removed.is_some() && buffer_closed,
            detail: match &removed {
                Some((link_id, committed)) => format!(
                    "fixture link {link_id} closed={} buffered_closed={buffer_closed} (committed={committed})",
                    removed.is_some() && !ignore_link
                ),
                None => "stream had no open graph link".to_string(),
            },
        })
    }

    fn switch_route(
        &self,
        stream_id: &str,
        endpoint: &Ref,
    ) -> Result<GraphSwitchResult, BackendError> {
        let state = self.state.lock().unwrap();
        if !state
            .open_streams
            .get(stream_id)
            .map(|item| item.committed)
            .unwrap_or(false)
        {
            return Ok(GraphSwitchResult {
                verified: false,
                link_id: String::new(),
                evidence: format!("no committed link for {stream_id}"),
            });
        }
        Ok(GraphSwitchResult {
            verified: true,
            link_id: format!("link-{stream_id}-{}", endpoint.id),
            evidence: format!("fixture link {stream_id} now targets {}", endpoint.id),
        })
    }

    fn set_session_default(
        &self,
        route_id: &str,
        _direction: Direction,
        endpoint: &Ref,
    ) -> Result<GraphSwitchResult, BackendError> {
        let mut state = self.state.lock().unwrap();
        state.session_default_calls += 1;
        state
            .session_defaults
            .insert(route_id.to_string(), endpoint.clone());
        Ok(GraphSwitchResult {
            verified: true,
            link_id: format!("default-{route_id}"),
            evidence: format!(
                "fixture session default {route_id} resolved to {}",
                endpoint.id
            ),
        })
    }

    fn set_hardware_level(
        &self,
        control: &Ref,
        value: Json,
    ) -> Result<HardwareControl, BackendError> {
        let mut state = self.state.lock().unwrap();
        state.hardware_level_calls += 1;
        let delay = state.hardware_level_delay;
        let entry = state
            .graph
            .hardware_controls
            .iter_mut()
            .find(|item| item.reference == *control)
            .ok_or_else(|| {
                BackendError::with_code(
                    ERR_STALE_GENERATION,
                    "hardware control generation disappeared",
                )
            })?;
        if let Some(percent) = value.get("percent").and_then(Json::as_u64) {
            entry.percent = percent as u8;
        }
        if let Some(muted) = value.get("muted").and_then(Json::as_bool) {
            entry.muted = muted;
        }
        let level = crate::model::HardwareLevel {
            percent: entry.percent,
            muted: entry.muted,
        };
        let response = entry.clone();
        for endpoint in &mut state.graph.playback_endpoints {
            if endpoint.control_ref.as_ref() == Some(control) {
                endpoint.hardware_level = Some(level);
            }
        }
        for endpoint in &mut state.graph.capture_endpoints {
            if endpoint.control_ref.as_ref() == Some(control) {
                endpoint.hardware_level = Some(level);
            }
        }
        drop(state);
        if let Some(delay) = delay {
            std::thread::sleep(delay);
        }
        Ok(response)
    }

    fn set_profile(&self, card: &Ref, profile: &Ref) -> Result<GraphSnapshot, BackendError> {
        let mut state = self.state.lock().unwrap();
        if let Some(failure) = state.profile_failure.clone() {
            return Err(BackendError::failed(failure));
        }
        let target = state
            .graph
            .profiles
            .iter()
            .find(|item| item.reference == *profile && item.card == *card)
            .cloned()
            .ok_or_else(|| BackendError::failed("profile not present on card"))?;
        if let Some(card_entry) = state
            .graph
            .cards
            .iter_mut()
            .find(|item| item.reference == *card)
        {
            card_entry.active_profile = Some(target.reference.clone());
        }
        let old_endpoints = state
            .graph
            .playback_endpoints
            .iter()
            .filter(|item| item.card.as_ref() == Some(card))
            .map(|item| item.reference.id.clone())
            .chain(
                state
                    .graph
                    .capture_endpoints
                    .iter()
                    .filter(|item| item.card.as_ref() == Some(card))
                    .map(|item| item.reference.id.clone()),
            )
            .collect::<Vec<_>>();
        let mut rekeyed = Vec::new();
        for id in old_endpoints {
            let new_generation = reference_id();
            if let Some(item) = state
                .graph
                .playback_endpoints
                .iter_mut()
                .find(|item| item.reference.id == id)
            {
                let old_ref = item.reference.clone();
                item.reference.generation = new_generation.clone();
                item.profile = Some(profile.clone());
                item.is_available = target.endpoints.iter().any(|endpoint| endpoint.id == id);
                rekeyed.push((old_ref, item.reference.clone()));
            }
            if let Some(item) = state
                .graph
                .capture_endpoints
                .iter_mut()
                .find(|item| item.reference.id == id)
            {
                let old_ref = item.reference.clone();
                item.reference.generation = new_generation;
                item.profile = Some(profile.clone());
                item.is_available = target.endpoints.iter().any(|endpoint| endpoint.id == id);
                rekeyed.push((old_ref, item.reference.clone()));
            }
        }
        for (old_ref, new_ref) in rekeyed {
            state.graph.rekey_provenance(&old_ref, &new_ref);
        }
        for endpoint_id in &target.endpoints {
            if let Some(item) = state
                .graph
                .playback_endpoints
                .iter_mut()
                .find(|item| item.reference.id == endpoint_id.id)
            {
                item.is_available = true;
                item.profile = Some(profile.clone());
            }
            if let Some(item) = state
                .graph
                .capture_endpoints
                .iter_mut()
                .find(|item| item.reference.id == endpoint_id.id)
            {
                item.is_available = true;
                item.profile = Some(profile.clone());
            }
        }
        for endpoint in &mut state.graph.capture_endpoints {
            if endpoint.card.as_ref() == Some(card) {
                endpoint.policy_blocked = false;
                endpoint.physical_blocked = Some(false);
                endpoint.is_capture_allowed = true;
            }
        }
        Ok(state.graph.clone())
    }

    fn set_privacy_block(
        &self,
        endpoint: &Ref,
        blocked: bool,
    ) -> Result<PrivacyGateReadback, BackendError> {
        if let Some(delay) = self.state.lock().unwrap().privacy_block_delay {
            std::thread::sleep(delay);
        }
        let state = self.state.lock().unwrap();
        let physical = state
            .graph
            .capture_endpoints
            .iter()
            .find(|item| item.reference.id == endpoint.id)
            .and_then(|item| item.physical_blocked);
        Ok(PrivacyGateReadback {
            policy_blocked: blocked,
            physical_blocked: physical,
            capture_allowed: !blocked && physical == Some(false),
        })
    }

    fn restart(&self) -> Result<GraphSnapshot, BackendError> {
        self.restart_until(Instant::now() + CLOSE_EVIDENCE_WINDOW)
    }

    fn restart_until(&self, deadline: Instant) -> Result<GraphSnapshot, BackendError> {
        let mut state = self.state.lock().unwrap();
        if let Some(delay) = state.restart_delay {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if delay >= remaining {
                if !remaining.is_zero() {
                    std::thread::sleep(remaining);
                }
                return Err(BackendError::unavailable(
                    "fixture graph restart exceeded the close evidence deadline",
                ));
            }
            std::thread::sleep(delay);
        }
        if let Some(failure) = state.restart_failure.clone() {
            return Err(BackendError::failed(failure));
        }
        state.open_streams.clear();
        let mut rekeyed = Vec::new();
        for card in &mut state.graph.cards {
            let old_ref = card.reference.clone();
            card.reference.generation = reference_id();
            card.hardware_generation = reference_id();
            rekeyed.push((old_ref, card.reference.clone()));
        }
        for profile in &mut state.graph.profiles {
            let old_ref = profile.reference.clone();
            profile.reference.generation = reference_id();
            rekeyed.push((old_ref, profile.reference.clone()));
        }
        for port in &mut state.graph.ports {
            let old_ref = port.reference.clone();
            port.reference.generation = reference_id();
            rekeyed.push((old_ref, port.reference.clone()));
        }
        for endpoint in &mut state.graph.playback_endpoints {
            let old_ref = endpoint.reference.clone();
            endpoint.reference.generation = reference_id();
            rekeyed.push((old_ref, endpoint.reference.clone()));
        }
        for endpoint in &mut state.graph.capture_endpoints {
            let old_ref = endpoint.reference.clone();
            endpoint.reference.generation = reference_id();
            rekeyed.push((old_ref, endpoint.reference.clone()));
        }
        for endpoint in &mut state.graph.monitor_endpoints {
            let old_ref = endpoint.reference.clone();
            endpoint.reference.generation = reference_id();
            rekeyed.push((old_ref, endpoint.reference.clone()));
        }
        for control in &mut state.graph.hardware_controls {
            let old_ref = control.reference.clone();
            control.reference.generation = reference_id();
            rekeyed.push((old_ref, control.reference.clone()));
        }
        for (old_ref, new_ref) in rekeyed {
            state.graph.rekey_provenance(&old_ref, &new_ref);
        }
        Ok(state.graph.clone())
    }
}

const POLICY_METADATA_NAME: &str = "settings";
const POLICY_KEY_PREFIX: &str = "luwe.audio.";
const MANAGED_NODE_PREFIX: &str = "luwe-stream-";
const MANAGED_NODE_PROP: &str = "luwe.audiod.managed";
const MANAGED_STREAM_PROP: &str = "luwe.audiod.stream";
// The managed graph marks a source that produces only its own samples. The
// node shape alone (no device, zero inputs, no incoming link) cannot prove
// that an external audio source is not feeding the node out of band.
const SELF_GENERATED_SOURCE_PROP: &str = "luwe.audiod.self_generated";

#[derive(Debug, Clone)]
pub struct CommandOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

pub trait PipeWireCommandRunner: Send + Sync {
    fn run(
        &self,
        program: &str,
        args: &[String],
        env: &BTreeMap<String, String>,
    ) -> Result<CommandOutput, BackendError>;

    fn run_until(
        &self,
        program: &str,
        args: &[String],
        env: &BTreeMap<String, String>,
        deadline: Instant,
    ) -> Result<CommandOutput, BackendError> {
        if Instant::now() >= deadline {
            return Err(BackendError::unavailable(format!(
                "{program} skipped: close evidence deadline exhausted"
            )));
        }
        self.run(program, args, env)
    }

    fn run_until_cancellable(
        &self,
        program: &str,
        args: &[String],
        env: &BTreeMap<String, String>,
        deadline: Instant,
        cancelled: &AtomicBool,
    ) -> Result<CommandOutput, BackendError> {
        let _ = cancelled;
        self.run_until(program, args, env, deadline)
    }
}

pub struct ProcessRunner;

const MAX_COMMAND_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
const MAX_PIPE_DRAIN_BYTES_PER_ROUND: usize = 256 * 1024;
const COMMAND_REAP_GRACE: Duration = Duration::from_millis(100);

fn kill_process_group(pid: u32) {
    let pgid = pid as libc::pid_t;
    // SAFETY: the child was spawned as its own process group leader.
    unsafe {
        if libc::kill(-pgid, libc::SIGKILL) != 0 {
            libc::kill(pgid, libc::SIGKILL);
        }
    }
}

fn set_nonblocking(fd: RawFd) -> std::io::Result<()> {
    // SAFETY: fd is an open pipe descriptor owned by the process.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DrainStatus {
    Idle,
    RoundLimit,
    Stop,
}

fn drain_pipe_bounded<R: Read>(
    pipe: &mut Option<R>,
    buffer: &mut Vec<u8>,
    deadline: Instant,
    cancelled: &AtomicBool,
) -> Result<DrainStatus, BackendError> {
    let Some(reader) = pipe.as_mut() else {
        return Ok(DrainStatus::Idle);
    };
    let mut chunk = [0u8; 4096];
    let mut drained = 0usize;
    loop {
        if cancelled.load(Ordering::SeqCst) || Instant::now() >= deadline {
            return Ok(DrainStatus::Stop);
        }
        match reader.read(&mut chunk) {
            Ok(0) => {
                *pipe = None;
                return Ok(DrainStatus::Idle);
            }
            Ok(count) => {
                if buffer.len().saturating_add(count) > MAX_COMMAND_OUTPUT_BYTES {
                    return Err(BackendError::unavailable(
                        "command output exceeded the close evidence output limit",
                    ));
                }
                buffer.extend_from_slice(&chunk[..count]);
                drained += count;
                if drained >= MAX_PIPE_DRAIN_BYTES_PER_ROUND {
                    return Ok(DrainStatus::RoundLimit);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                return Ok(DrainStatus::Idle)
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => {
                *pipe = None;
                return Ok(DrainStatus::Idle);
            }
        }
    }
}

trait ManagedProcess: Send + 'static {
    fn id(&self) -> u32;
    fn terminate(&mut self);
    fn try_wait_owned(&mut self) -> std::io::Result<Option<()>>;
}

struct ChildProcess {
    child: Child,
    pid: u32,
}

impl ChildProcess {
    fn new(child: Child) -> Self {
        let pid = child.id();
        Self { child, pid }
    }
}

impl ManagedProcess for ChildProcess {
    fn id(&self) -> u32 {
        self.pid
    }

    fn terminate(&mut self) {
        kill_process_group(self.pid);
    }

    fn try_wait_owned(&mut self) -> std::io::Result<Option<()>> {
        self.child.try_wait().map(|status| status.map(|_| ()))
    }
}

struct ManagedReapState {
    owned: bool,
    finished: bool,
    escalated: bool,
}

struct ManagedReapTracker {
    state: Mutex<ManagedReapState>,
}

impl ManagedReapTracker {
    fn new() -> Self {
        Self {
            state: Mutex::new(ManagedReapState {
                owned: true,
                finished: false,
                escalated: false,
            }),
        }
    }

    fn mark_finished(&self) {
        let mut state = self.state.lock().unwrap();
        state.owned = false;
        state.finished = true;
    }

    fn mark_escalated(&self) {
        let mut state = self.state.lock().unwrap();
        state.escalated = true;
    }

    #[cfg(test)]
    fn is_owned(&self) -> bool {
        self.state.lock().unwrap().owned
    }

    #[cfg(test)]
    fn is_finished(&self) -> bool {
        self.state.lock().unwrap().finished
    }

    #[cfg(test)]
    fn is_escalated(&self) -> bool {
        self.state.lock().unwrap().escalated
    }
}

struct ManagedReapEntry {
    process: Box<dyn ManagedProcess>,
    handed_at: Instant,
    next_attempt: Instant,
    escalated: bool,
    tracker: Arc<ManagedReapTracker>,
}

const MANAGED_REAP_POLL: Duration = Duration::from_millis(10);
const MANAGED_REAP_ESCALATION_WINDOW: Duration = Duration::from_secs(2);

struct ManagedReaper {
    queue: Mutex<Vec<ManagedReapEntry>>,
    escalation_window: Duration,
    supervisor: Arc<dyn Fn(&str) + Send + Sync>,
}

impl ManagedReaper {
    fn new(escalation_window: Duration, supervisor: Arc<dyn Fn(&str) + Send + Sync>) -> Self {
        Self {
            queue: Mutex::new(Vec::new()),
            escalation_window,
            supervisor,
        }
    }

    fn hand_off(&self, process: Box<dyn ManagedProcess>) -> Arc<ManagedReapTracker> {
        let tracker = Arc::new(ManagedReapTracker::new());
        let now = Instant::now();
        self.queue.lock().unwrap().push(ManagedReapEntry {
            process,
            handed_at: now,
            next_attempt: now,
            escalated: false,
            tracker: tracker.clone(),
        });
        tracker
    }

    #[cfg(test)]
    fn handed_off_count(&self) -> usize {
        self.queue.lock().unwrap().len()
    }

    fn drive_once(&self) {
        let entries = {
            let mut queue = self.queue.lock().unwrap();
            std::mem::take(&mut *queue)
        };
        if entries.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut retained = Vec::new();
        for mut entry in entries {
            if now < entry.next_attempt {
                retained.push(entry);
                continue;
            }
            entry.process.terminate();
            match entry.process.try_wait_owned() {
                Ok(Some(())) => {
                    drop(entry.process);
                    entry.tracker.mark_finished();
                }
                Ok(None) | Err(_) => {
                    if !entry.escalated
                        && now.saturating_duration_since(entry.handed_at) >= self.escalation_window
                    {
                        entry.escalated = true;
                        (self.supervisor)(&format!(
                            "managed audio process {} could not be reaped within {} ms; require system supervisor stop of remaining instances",
                            entry.process.id(),
                            self.escalation_window.as_millis()
                        ));
                        entry.tracker.mark_escalated();
                    }
                    entry.next_attempt = now + MANAGED_REAP_POLL;
                    retained.push(entry);
                }
            }
        }
        if !retained.is_empty() {
            let mut queue = self.queue.lock().unwrap();
            queue.extend(retained);
        }
    }
}

fn global_managed_reaper() -> &'static Arc<ManagedReaper> {
    static REAPER: OnceLock<Arc<ManagedReaper>> = OnceLock::new();
    REAPER.get_or_init(|| {
        Arc::new(ManagedReaper::new(
            MANAGED_REAP_ESCALATION_WINDOW,
            Arc::new(|reason| {
                let _ = request_supervisor_stop(reason);
            }),
        ))
    })
}

pub fn ensure_managed_reaper_coordinator() -> bool {
    static STARTED: AtomicBool = AtomicBool::new(false);
    static START_LOCK: Mutex<()> = Mutex::new(());
    if STARTED.load(Ordering::SeqCst) {
        return true;
    }
    let _guard = START_LOCK.lock().unwrap();
    if STARTED.load(Ordering::SeqCst) {
        return true;
    }
    let reaper = global_managed_reaper().clone();
    match std::thread::Builder::new()
        .name("luwe-managed-reaper".into())
        .spawn(move || loop {
            reaper.drive_once();
            std::thread::sleep(MANAGED_REAP_POLL);
        }) {
        Ok(_) => {
            STARTED.store(true, Ordering::SeqCst);
            true
        }
        Err(_) => false,
    }
}

fn terminate_and_reap_bounded<P: ManagedProcess>(
    mut process: P,
    grace: Duration,
) -> Result<(), Box<dyn ManagedProcess>> {
    process.terminate();
    let deadline = Instant::now() + grace;
    loop {
        match process.try_wait_owned() {
            Ok(Some(())) => return Ok(()),
            Err(_) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }
    Err(Box::new(process))
}

fn terminate_and_reap_child(child: Child) {
    if terminate_and_reap_managed(
        ChildProcess::new(child),
        COMMAND_REAP_GRACE,
        global_managed_reaper().as_ref(),
    )
    .is_some()
    {
        ensure_managed_reaper_coordinator();
    }
}

fn terminate_and_reap_managed<P: ManagedProcess>(
    process: P,
    grace: Duration,
    reaper: &ManagedReaper,
) -> Option<Arc<ManagedReapTracker>> {
    terminate_and_reap_bounded(process, grace)
        .err()
        .map(|unreaped| reaper.hand_off(unreaped))
}

impl PipeWireCommandRunner for ProcessRunner {
    fn run(
        &self,
        program: &str,
        args: &[String],
        env: &BTreeMap<String, String>,
    ) -> Result<CommandOutput, BackendError> {
        let output = Command::new(program)
            .args(args)
            .env_clear()
            .envs(env)
            .output()
            .map_err(|error| {
                BackendError::unavailable(format!("{program} unavailable: {error}"))
            })?;
        Ok(CommandOutput {
            exit_code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }

    fn run_until(
        &self,
        program: &str,
        args: &[String],
        env: &BTreeMap<String, String>,
        deadline: Instant,
    ) -> Result<CommandOutput, BackendError> {
        let cancelled = AtomicBool::new(false);
        self.run_until_cancellable(program, args, env, deadline, &cancelled)
    }

    fn run_until_cancellable(
        &self,
        program: &str,
        args: &[String],
        env: &BTreeMap<String, String>,
        deadline: Instant,
        cancelled: &AtomicBool,
    ) -> Result<CommandOutput, BackendError> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(BackendError::unavailable(format!(
                "{program} skipped: close evidence deadline exhausted"
            )));
        }
        let mut child = Command::new(program)
            .args(args)
            .env_clear()
            .envs(env)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .map_err(|error| {
                BackendError::unavailable(format!("{program} unavailable: {error}"))
            })?;
        let mut stdout = child.stdout.take();
        let mut stderr = child.stderr.take();
        if let Some(pipe) = stdout.as_ref() {
            if let Err(error) = set_nonblocking(pipe.as_raw_fd()) {
                terminate_and_reap_child(child);
                return Err(BackendError::unavailable(format!(
                    "{program} stdout nonblocking setup failed: {error}"
                )));
            }
        }
        if let Some(pipe) = stderr.as_ref() {
            if let Err(error) = set_nonblocking(pipe.as_raw_fd()) {
                terminate_and_reap_child(child);
                return Err(BackendError::unavailable(format!(
                    "{program} stderr nonblocking setup failed: {error}"
                )));
            }
        }
        let mut stdout_buffer = Vec::new();
        let mut stderr_buffer = Vec::new();
        let mut status = None;
        let outcome = loop {
            if cancelled.load(Ordering::SeqCst) || Instant::now() >= deadline {
                break Err(BackendError::unavailable(format!(
                    "{program} exceeded the close evidence deadline"
                )));
            }
            let stdout_status =
                match drain_pipe_bounded(&mut stdout, &mut stdout_buffer, deadline, cancelled) {
                    Ok(status) => status,
                    Err(error) => break Err(error),
                };
            let stderr_status =
                match drain_pipe_bounded(&mut stderr, &mut stderr_buffer, deadline, cancelled) {
                    Ok(status) => status,
                    Err(error) => break Err(error),
                };
            if status.is_none() {
                match child.try_wait() {
                    Ok(Some(finished)) => status = Some(finished),
                    Ok(None) => {}
                    Err(error) => {
                        break Err(BackendError::unavailable(format!(
                            "{program} wait failed: {error}"
                        )));
                    }
                }
            }
            if status.is_some() {
                let mut stdout_status = match drain_pipe_bounded(
                    &mut stdout,
                    &mut stdout_buffer,
                    deadline,
                    cancelled,
                ) {
                    Ok(status) => status,
                    Err(error) => break Err(error),
                };
                let mut stderr_status = match drain_pipe_bounded(
                    &mut stderr,
                    &mut stderr_buffer,
                    deadline,
                    cancelled,
                ) {
                    Ok(status) => status,
                    Err(error) => break Err(error),
                };
                let final_drain: Result<(), BackendError> = loop {
                    if stdout_status == DrainStatus::Stop || stderr_status == DrainStatus::Stop {
                        break Err(BackendError::unavailable(format!(
                            "{program} exceeded the close evidence deadline"
                        )));
                    }
                    if stdout_status == DrainStatus::Idle && stderr_status == DrainStatus::Idle {
                        break Ok(());
                    }
                    if Instant::now() >= deadline || cancelled.load(Ordering::SeqCst) {
                        break Err(BackendError::unavailable(format!(
                            "{program} exceeded the close evidence deadline"
                        )));
                    }
                    if stdout_status != DrainStatus::Idle {
                        stdout_status = match drain_pipe_bounded(
                            &mut stdout,
                            &mut stdout_buffer,
                            deadline,
                            cancelled,
                        ) {
                            Ok(status) => status,
                            Err(error) => break Err(error),
                        };
                    }
                    if stderr_status != DrainStatus::Idle {
                        stderr_status = match drain_pipe_bounded(
                            &mut stderr,
                            &mut stderr_buffer,
                            deadline,
                            cancelled,
                        ) {
                            Ok(status) => status,
                            Err(error) => break Err(error),
                        };
                    }
                };
                final_drain?;
                break Ok(());
            }
            if stdout_status == DrainStatus::Stop || stderr_status == DrainStatus::Stop {
                break Err(BackendError::unavailable(format!(
                    "{program} exceeded the close evidence deadline"
                )));
            }
            let sleep_step =
                Duration::from_millis(2).min(deadline.saturating_duration_since(Instant::now()));
            std::thread::sleep(sleep_step);
        };
        if let Err(error) = outcome {
            terminate_and_reap_child(child);
            return Err(error);
        }
        let status = status.expect("child status must be observed before exit");
        Ok(CommandOutput {
            exit_code: status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&stdout_buffer).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_buffer).into_owned(),
        })
    }
}

#[derive(Debug, Clone)]
pub struct PipeWireTools {
    pub pw_dump: String,
    pub pw_cli: String,
    pub pw_link: String,
    pub pw_metadata: String,
    pub pw_cat: String,
}

impl PipeWireTools {
    pub fn from_environment() -> Self {
        let bin_dir = std::env::var_os("LUWE_AUDIOD_PIPEWIRE_BIN_DIR").map(PathBuf::from);
        Self {
            pw_dump: resolve_tool("pw-dump", bin_dir.as_deref()),
            pw_cli: resolve_tool("pw-cli", bin_dir.as_deref()),
            pw_link: resolve_tool("pw-link", bin_dir.as_deref()),
            pw_metadata: resolve_tool("pw-metadata", bin_dir.as_deref()),
            pw_cat: resolve_tool("pw-cat", bin_dir.as_deref()),
        }
    }

    pub fn commands() -> Self {
        Self {
            pw_dump: "pw-dump".into(),
            pw_cli: "pw-cli".into(),
            pw_link: "pw-link".into(),
            pw_metadata: "pw-metadata".into(),
            pw_cat: "pw-cat".into(),
        }
    }
}

fn resolve_tool(name: &str, bin_dir: Option<&Path>) -> String {
    if let Some(dir) = bin_dir {
        return dir.join(name).to_string_lossy().into_owned();
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return candidate.to_string_lossy().into_owned();
            }
        }
    }
    for dir in ["/usr/bin", "/usr/local/bin", "/bin"] {
        let candidate = Path::new(dir).join(name);
        if candidate.is_file() {
            return candidate.to_string_lossy().into_owned();
        }
    }
    name.to_string()
}

fn default_runtime_dir() -> Option<PathBuf> {
    [
        "LUWE_AUDIOD_PIPEWIRE_RUNTIME_DIR",
        "PIPEWIRE_RUNTIME_DIR",
        "XDG_RUNTIME_DIR",
    ]
    .into_iter()
    .find_map(|key| {
        std::env::var_os(key)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    })
}

/// Resolves the private PipeWire graph socket exactly as the configured
/// backend environment does, so the certified PipeWire instance can be bound
/// to the actual endpoint used by `pw-dump` and the media bridge.
pub fn configured_pipewire_socket_path() -> Option<PathBuf> {
    let remote = std::env::var("LUWE_AUDIOD_PIPEWIRE_REMOTE")
        .ok()
        .filter(|value| !value.is_empty());
    if let Some(remote) = remote.as_deref() {
        let candidate = Path::new(remote);
        if candidate.is_absolute() {
            return Some(candidate.to_path_buf());
        }
    }
    default_runtime_dir().map(|dir| dir.join(remote.as_deref().unwrap_or("pipewire-0")))
}

fn json_u64(value: &Json) -> Option<u64> {
    match value {
        Json::Number(number) => number
            .as_u64()
            .or_else(|| number.as_i64().and_then(|item| u64::try_from(item).ok())),
        Json::String(text) => text.parse().ok(),
        _ => None,
    }
}

fn json_f64(value: &Json) -> Option<f64> {
    match value {
        Json::Number(number) => number.as_f64(),
        Json::String(text) => text.parse().ok(),
        _ => None,
    }
}

fn json_bool(value: &Json) -> Option<bool> {
    match value {
        Json::Bool(value) => Some(*value),
        Json::String(text) => match text.as_str() {
            "true" | "yes" => Some(true),
            "false" | "no" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn object_id(obj: &Json) -> Option<u64> {
    obj.get("id").and_then(json_u64)
}

fn object_type(obj: &Json) -> Option<&str> {
    obj.get("type").and_then(Json::as_str)
}

fn props_of(obj: &Json) -> Option<&Json> {
    obj.get("info")
        .and_then(|info| info.get("props"))
        .or_else(|| obj.get("props"))
}

fn params_of(obj: &Json) -> Option<&Json> {
    obj.get("info").and_then(|info| info.get("params"))
}

fn flatten_param_value(value: &Json) -> Vec<Json> {
    match value {
        Json::Object(map) => vec![Json::Object(map.clone())],
        Json::Array(items) => {
            if !items.is_empty() && items.iter().all(Json::is_object) {
                return items.clone();
            }
            if items.len() >= 2 && items.len() % 2 == 0 && items.iter().all(Json::is_string) {
                let mut map = serde_json::Map::new();
                for pair in items.chunks(2) {
                    if let Some(key) = pair[0].as_str() {
                        map.insert(key.to_string(), pair[1].clone());
                    }
                }
                return vec![Json::Object(map)];
            }
            let mut result = Vec::new();
            for item in items {
                if item.is_object() {
                    result.push(item.clone());
                } else if item.is_array() {
                    result.extend(flatten_param_value(item));
                }
            }
            result
        }
        _ => Vec::new(),
    }
}

fn param_dicts(obj: &Json, name: &str) -> Vec<Json> {
    let Some(value) = params_of(obj).and_then(|params| params.get(name)) else {
        return Vec::new();
    };
    flatten_param_value(value)
}

fn sanitize_token(text: &str) -> String {
    let mut out = String::new();
    for ch in text.chars() {
        if out.len() >= 64 {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "x".into()
    } else {
        out
    }
}

fn visible_name(props: Option<&Json>, keys: &[&str], fallback: String) -> String {
    if let Some(props) = props {
        for key in keys {
            if let Some(value) = props.get(*key).and_then(Json::as_str) {
                let trimmed = value.trim();
                if !trimmed.is_empty() {
                    return trimmed.chars().take(128).collect();
                }
            }
        }
    }
    fallback
}

fn metadata_string(value: &Json) -> Option<String> {
    match value {
        Json::String(text) => Some(text.clone()),
        Json::Bool(value) => Some(value.to_string()),
        Json::Number(value) => Some(value.to_string()),
        _ => None,
    }
}

fn link_value(obj: &Json, keys: &[&str]) -> Option<u64> {
    for candidate in [obj.get("info"), obj.get("props")].into_iter().flatten() {
        for key in keys {
            if let Some(value) = candidate.get(*key).and_then(json_u64) {
                return Some(value);
            }
            if let Some(value) = candidate
                .get("props")
                .and_then(|props| props.get(*key))
                .and_then(json_u64)
            {
                return Some(value);
            }
        }
    }
    None
}

fn hardware_props(node: &Json) -> (Option<f64>, Option<bool>) {
    let mut volume = None;
    let mut muted = None;
    for entry in param_dicts(node, "Props") {
        if volume.is_none() {
            volume = entry.get("volume").and_then(json_f64);
        }
        if muted.is_none() {
            muted = entry.get("mute").and_then(json_bool);
        }
    }
    (volume, muted)
}

#[derive(Clone)]
struct BuiltProfile {
    reference: Ref,
    name: String,
    index: u64,
    raw_name: String,
}

#[derive(Clone)]
struct ParsedDevice {
    id: u64,
    card_ref: Ref,
    card_name: String,
    active_index: Option<u64>,
    verified_serial: Option<u64>,
    raw_serial: Option<u64>,
    profile_confirmed: bool,
    profiles: Vec<BuiltProfile>,
}

#[derive(Clone)]
struct EndpointRecord {
    reference: Ref,
    kind: StreamCategory,
    node_id: u64,
    serial: String,
    verified_serial: Option<u64>,
    raw_node_id: u64,
    display_name: String,
    device_id: Option<u64>,
    active_index: Option<u64>,
    is_available: bool,
    control_ref: Option<Ref>,
    hardware_level: Option<crate::model::HardwareLevel>,
    port_ref: Option<Ref>,
    profile_ref: Option<Ref>,
    card_ref: Option<Ref>,
}

#[derive(Clone)]
struct PortInfo {
    node_id: u64,
    node_name: String,
    // Global PipeWire object id; links reference ports by this id.
    port_id: u64,
    // Node-local `port.id`; only used to order ports within a node.
    port_index: u64,
    name: String,
    is_output: bool,
    is_monitor: bool,
}

#[derive(Clone)]
struct LinkInfo {
    link_id: u64,
    output_node_id: u64,
    output_port_id: u64,
    input_node_id: u64,
    input_port_id: u64,
}

#[derive(Clone)]
struct ManagedNode {
    node_id: u64,
    node_name: String,
    stream_id: Option<String>,
}

#[derive(Clone)]
struct DeviceBinding {
    device_id: u64,
    card_ref: Ref,
    active_profile_index: Option<u64>,
    serial: Option<u64>,
}

#[derive(Clone)]
struct ProfileBinding {
    profile_ref: Ref,
    index: u64,
    device_id: u64,
    card_ref: Ref,
}

#[derive(Clone)]
struct EndpointBinding {
    reference: Ref,
    kind: StreamCategory,
    node_id: Option<u64>,
    is_available: bool,
    serial: Option<u64>,
    card_ref: Option<Ref>,
}

#[derive(Clone)]
struct ControlBinding {
    reference: Ref,
    node_id: u64,
    percent: u8,
    muted: bool,
}

#[derive(Default)]
struct SystemInventory {
    graph: GraphSnapshot,
    devices: BTreeMap<String, DeviceBinding>,
    profiles: BTreeMap<String, ProfileBinding>,
    endpoints: BTreeMap<String, EndpointBinding>,
    controls: BTreeMap<String, ControlBinding>,
    managed_nodes: Vec<ManagedNode>,
    node_names: BTreeMap<u64, String>,
    ports: Vec<PortInfo>,
    links: Vec<LinkInfo>,
    metadata: BTreeMap<String, Json>,
}

fn parse_inventory(objects: &[Json]) -> SystemInventory {
    fn opaque_locator(label: &str) -> String {
        let mut first: u64 = 0xcbf29ce484222325;
        let mut second: u64 = 0x84222325cbf29ce4;
        for byte in label.bytes() {
            first ^= byte as u64;
            first = first.wrapping_mul(0x100000001b3);
            second = second.rotate_left(7) ^ (first ^ byte as u64);
            second = second.wrapping_mul(0x100000001b3);
        }
        format!("{first:016x}{second:016x}")
    }

    let mut metadata = BTreeMap::new();
    for obj in objects {
        if object_type(obj) != Some("PipeWire:Interface:Metadata") {
            continue;
        }
        let Some(name) = props_of(obj)
            .and_then(|props| props.get("metadata.name"))
            .and_then(Json::as_str)
        else {
            continue;
        };
        if name != POLICY_METADATA_NAME {
            continue;
        }
        if let Some(entries) = obj.get("metadata").and_then(Json::as_array) {
            for entry in entries {
                let Some(key) = entry.get("key").and_then(Json::as_str) else {
                    continue;
                };
                if !key.starts_with(POLICY_KEY_PREFIX) {
                    continue;
                }
                if let Some(value) = entry.get("value") {
                    metadata.insert(key.to_string(), value.clone());
                }
            }
        }
    }

    let mut devices: Vec<ParsedDevice> = Vec::new();
    for obj in objects {
        if object_type(obj) != Some("PipeWire:Interface:Device") {
            continue;
        }
        let Some(id) = object_id(obj) else {
            continue;
        };
        let props = props_of(obj);
        let media_class = props
            .and_then(|item| item.get("media.class"))
            .and_then(Json::as_str)
            .unwrap_or("");
        let device_api = props
            .and_then(|item| item.get("device.api"))
            .and_then(Json::as_str)
            .unwrap_or("");
        let has_profiles = params_of(obj)
            .and_then(|params| params.get("EnumProfile"))
            .is_some();
        let audio_device = media_class == "Audio/Device"
            || (has_profiles && (media_class.contains("Audio") || device_api == "alsa"));
        if !audio_device {
            continue;
        }
        let verified_serial = props
            .and_then(|item| item.get("object.serial"))
            .and_then(json_u64);
        let raw_identity = verified_serial
            .map(|serial| format!("serial-{serial}-device-{id}"))
            .unwrap_or_else(|| format!("device-{id}"));
        let card_id = opaque_locator(&format!("raw-card:{raw_identity}"));
        let card_generation = opaque_locator(&format!("raw-card-generation:{raw_identity}"));
        let card_ref = Ref::new("audio_card", &card_id, &card_generation);
        let card_name = visible_name(
            props,
            &["device.description", "device.nick", "api.alsa.card.name"],
            format!("Audio Card {id}"),
        );

        let mut profiles = Vec::new();
        for (position, entry) in param_dicts(obj, "EnumProfile").iter().enumerate() {
            let index = entry
                .get("index")
                .and_then(json_u64)
                .unwrap_or(position as u64);
            let raw_name = entry
                .get("name")
                .and_then(Json::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let fallback_name = if raw_name.is_empty() {
                format!("profile-{index}")
            } else {
                raw_name
            };
            let display = entry
                .get("description")
                .and_then(Json::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| fallback_name.clone());
            let generation = opaque_locator(&format!("raw-profile:{raw_identity}:{index}"));
            let reference = Ref::new(
                "audio_profile",
                &opaque_locator(&format!("raw-profile-id:{raw_identity}:{index}")),
                &generation,
            );
            profiles.push(BuiltProfile {
                reference,
                name: display,
                index,
                raw_name: fallback_name,
            });
        }

        let mut active_index = None;
        for entry in param_dicts(obj, "Profile") {
            if let Some(index) = entry.get("index").and_then(json_u64) {
                active_index = Some(index);
                break;
            }
            if let Some(name) = entry.get("name").and_then(Json::as_str) {
                if let Some(profile) = profiles.iter().find(|profile| profile.raw_name == name) {
                    active_index = Some(profile.index);
                    break;
                }
            }
        }
        let profile_confirmed = active_index
            .and_then(|index| profiles.iter().find(|profile| profile.index == index))
            .is_some();
        devices.push(ParsedDevice {
            id,
            card_ref,
            card_name,
            active_index,
            verified_serial,
            profile_confirmed,
            raw_serial: verified_serial,
            profiles,
        });
    }
    devices.sort_by_key(|device| device.id);
    let mut device_by_id: BTreeMap<u64, ParsedDevice> = BTreeMap::new();
    for device in &devices {
        device_by_id.insert(device.id, device.clone());
    }

    let mut node_names: BTreeMap<u64, String> = BTreeMap::new();
    let mut managed_nodes: Vec<ManagedNode> = Vec::new();
    let mut endpoint_records: Vec<EndpointRecord> = Vec::new();
    let mut raw_nodes: Vec<RawGraphNode> = Vec::new();
    let mut self_generated_nodes: BTreeSet<u64> = BTreeSet::new();
    let mut raw_enumeration_complete = true;
    for obj in objects {
        if object_type(obj) != Some("PipeWire:Interface:Node") {
            continue;
        }
        let Some(id) = object_id(obj) else {
            raw_enumeration_complete = false;
            continue;
        };
        let props = props_of(obj);
        let raw_node_name = props
            .and_then(|item| item.get("node.name"))
            .and_then(Json::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let raw_node_name = if raw_node_name.is_empty() {
            format!("node-{id}")
        } else {
            raw_node_name
        };
        node_names.insert(id, raw_node_name.clone());
        let media_class = props
            .and_then(|item| item.get("media.class"))
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_string();
        let raw_serial = props
            .and_then(|item| item.get("object.serial"))
            .and_then(json_u64);
        let raw_device_id = props
            .and_then(|item| item.get("device.id"))
            .and_then(json_u64);
        let node_info = RawGraphNode {
            node_id: id,
            media_class: media_class.clone(),
            device_id: raw_device_id,
            serial: raw_serial,
            input_ports: 0,
            output_ports: 0,
            self_generated: false,
        };
        let self_generated_proven = props
            .and_then(|item| item.get(SELF_GENERATED_SOURCE_PROP))
            .and_then(json_bool)
            .unwrap_or(false);
        if self_generated_proven {
            self_generated_nodes.insert(id);
        }
        let advertised_managed = props
            .and_then(|item| item.get(MANAGED_NODE_PROP))
            .and_then(json_bool)
            .unwrap_or(false)
            || raw_node_name.starts_with(MANAGED_NODE_PREFIX);
        if advertised_managed {
            managed_nodes.push(ManagedNode {
                node_id: id,
                node_name: raw_node_name,
                stream_id: props
                    .and_then(|item| item.get(MANAGED_STREAM_PROP))
                    .and_then(Json::as_str)
                    .map(str::to_string),
            });
            raw_nodes.push(node_info);
            continue;
        }
        raw_nodes.push(node_info);
        let kind = match media_class.as_str() {
            "Audio/Sink" | "Audio/Output" => StreamCategory::Playback,
            "Audio/Source" | "Audio/Source/Virtual" | "Audio/Input" => StreamCategory::Capture,
            _ => continue,
        };
        let state = obj
            .get("info")
            .and_then(|info| info.get("state"))
            .and_then(Json::as_str)
            .or_else(|| {
                props
                    .and_then(|item| item.get("node.state"))
                    .and_then(Json::as_str)
            })
            .unwrap_or("");
        let is_available = !matches!(state, "error" | "removed");
        let verified_serial = props
            .and_then(|item| item.get("object.serial"))
            .and_then(json_u64);
        let serial = verified_serial
            .or_else(|| {
                props
                    .and_then(|item| item.get("object.id"))
                    .and_then(json_u64)
            })
            .unwrap_or(id)
            .to_string();
        let device_id = props
            .and_then(|item| item.get("device.id"))
            .and_then(json_u64);
        let device = device_id.and_then(|device_id| device_by_id.get(&device_id));
        let active_index = device.and_then(|item| item.active_index);
        let active_profile = device.and_then(|item| {
            item.profiles
                .iter()
                .find(|profile| Some(profile.index) == item.active_index)
                .map(|profile| profile.reference.clone())
        });
        let card_ref = device.map(|item| item.card_ref.clone());
        let (endpoint_id, endpoint_kind, port_suffix) = match kind {
            StreamCategory::Playback => (format!("sink-{id}"), "playback_endpoint", "out"),
            StreamCategory::Capture => {
                let identity = verified_serial
                    .map(|serial| format!("serial-{serial}-device-{}", device_id.unwrap_or(0)))
                    .unwrap_or_else(|| format!("node-{id}"));
                (
                    opaque_locator(&format!("raw-capture:{identity}")),
                    "capture_endpoint",
                    "in",
                )
            }
            StreamCategory::Monitor => continue,
        };
        let generation = match kind {
            StreamCategory::Capture => {
                let identity = verified_serial
                    .map(|serial| format!("serial-{serial}-device-{}", device_id.unwrap_or(0)))
                    .unwrap_or_else(|| format!("node-{id}"));
                opaque_locator(&format!(
                    "raw-capture-generation:{identity}:p{}",
                    active_index.unwrap_or(0)
                ))
            }
            _ => format!("pw-{id}-{serial}-p{}", active_index.unwrap_or(0)),
        };
        let reference = Ref::new(endpoint_kind, &endpoint_id, &generation);
        let display_name = visible_name(
            props,
            &["node.description", "node.nick"],
            match kind {
                StreamCategory::Playback => format!("Audio Sink {id}"),
                _ => format!("Audio Source {id}"),
            },
        );
        let (volume, muted) = hardware_props(obj);
        let hardware_level = volume.map(|volume| crate::model::HardwareLevel {
            percent: ((volume.clamp(0.0, 1.0)) * 100.0).round() as u8,
            muted: muted.unwrap_or(false),
        });
        let control_ref = hardware_level.as_ref().map(|_| {
            Ref::new(
                "hardware_control",
                &format!("control-{id}"),
                &format!("pw-{id}-{serial}"),
            )
        });
        let port_ref = card_ref.as_ref().map(|_| {
            Ref::new(
                "audio_port",
                &format!("port-{id}-{port_suffix}"),
                &format!("pw-port-{id}-{serial}-p{}", active_index.unwrap_or(0)),
            )
        });
        endpoint_records.push(EndpointRecord {
            reference,
            kind,
            node_id: id,
            serial,
            verified_serial,
            raw_node_id: id,
            display_name,
            device_id,
            active_index,
            is_available,
            control_ref,
            hardware_level,
            port_ref,
            profile_ref: active_profile,
            card_ref,
        });
    }

    let mut ports = Vec::new();
    for obj in objects {
        if object_type(obj) != Some("PipeWire:Interface:Port") {
            continue;
        }
        let props = props_of(obj);
        let Some(node_id) = props
            .and_then(|item| item.get("node.id"))
            .and_then(json_u64)
        else {
            raw_enumeration_complete = false;
            continue;
        };
        let Some(node_name) = node_names.get(&node_id).cloned() else {
            raw_enumeration_complete = false;
            continue;
        };
        let Some(port_id) = object_id(obj) else {
            raw_enumeration_complete = false;
            continue;
        };
        let port_index = props
            .and_then(|item| item.get("port.id"))
            .and_then(json_u64)
            .unwrap_or(port_id);
        let name = props
            .and_then(|item| item.get("port.name"))
            .and_then(Json::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if name.is_empty() {
            raw_enumeration_complete = false;
            continue;
        }
        let direction = props
            .and_then(|item| item.get("port.direction"))
            .and_then(Json::as_str)
            .unwrap_or("");
        let is_output = matches!(direction, "out" | "output" | "Output");
        let is_monitor = props
            .and_then(|item| item.get("port.monitor"))
            .and_then(json_bool)
            .unwrap_or(false)
            || name.starts_with("monitor_")
            || name.contains(".monitor");
        ports.push(PortInfo {
            node_id,
            node_name,
            port_id,
            port_index,
            name,
            is_output,
            is_monitor,
        });
    }
    ports.sort_by_key(|port| (port.node_id, port.port_index, port.port_id));
    for port in &ports {
        if port.is_monitor {
            continue;
        }
        if let Some(node) = raw_nodes
            .iter_mut()
            .find(|node| node.node_id == port.node_id)
        {
            if port.is_output {
                node.output_ports += 1;
            } else {
                node.input_ports += 1;
            }
        }
    }

    let mut links = Vec::new();
    for obj in objects {
        if object_type(obj) != Some("PipeWire:Interface:Link") {
            continue;
        }
        let Some(link_id) = object_id(obj) else {
            raw_enumeration_complete = false;
            continue;
        };
        let Some(output_node_id) = link_value(
            obj,
            &["output-node-id", "link.output-node-id", "link.output.node"],
        ) else {
            raw_enumeration_complete = false;
            continue;
        };
        let Some(output_port_id) = link_value(
            obj,
            &["output-port-id", "link.output-port-id", "link.output.port"],
        ) else {
            raw_enumeration_complete = false;
            continue;
        };
        let Some(input_node_id) = link_value(
            obj,
            &["input-node-id", "link.input-node-id", "link.input.node"],
        ) else {
            raw_enumeration_complete = false;
            continue;
        };
        let Some(input_port_id) = link_value(
            obj,
            &["input-port-id", "link.input-port-id", "link.input.port"],
        ) else {
            raw_enumeration_complete = false;
            continue;
        };
        links.push(LinkInfo {
            link_id,
            output_node_id,
            output_port_id,
            input_node_id,
            input_port_id,
        });
    }

    let node_ids: BTreeSet<u64> = raw_nodes.iter().map(|node| node.node_id).collect();
    let port_ids: BTreeSet<u64> = ports.iter().map(|port| port.port_id).collect();
    for link in &links {
        if !node_ids.contains(&link.output_node_id)
            || !node_ids.contains(&link.input_node_id)
            || !port_ids.contains(&link.output_port_id)
            || !port_ids.contains(&link.input_port_id)
        {
            raw_enumeration_complete = false;
        }
    }
    let incoming_nodes: BTreeSet<u64> = links.iter().map(|link| link.input_node_id).collect();
    for node in &mut raw_nodes {
        node.self_generated = raw_enumeration_complete
            && self_generated_nodes.contains(&node.node_id)
            && node.device_id.is_none()
            && node.input_ports == 0
            && !incoming_nodes.contains(&node.node_id)
            && matches!(
                node.media_class.as_str(),
                "Audio/Source" | "Audio/Source/Virtual" | "Audio/Input"
            );
    }
    let mut graph = GraphSnapshot::empty();
    graph.raw_nodes = raw_nodes;
    graph.raw_links = links
        .iter()
        .map(|link| RawGraphLink {
            output_node_id: link.output_node_id,
            output_port_id: link.output_port_id,
            input_node_id: link.input_node_id,
            input_port_id: link.input_port_id,
        })
        .collect();
    graph.raw_enumeration_complete = raw_enumeration_complete;
    let mut device_bindings: BTreeMap<String, DeviceBinding> = BTreeMap::new();
    let mut profile_bindings: BTreeMap<String, ProfileBinding> = BTreeMap::new();
    for device in &devices {
        let active_profile = device.active_index.and_then(|index| {
            device
                .profiles
                .iter()
                .find(|profile| profile.index == index)
                .map(|profile| profile.reference.clone())
        });
        graph.cards.push(AudioCard {
            reference: device.card_ref.clone(),
            name: device.card_name.clone(),
            active_profile,
            hardware_generation: device.card_ref.generation.clone(),
            raw_serial: device.raw_serial,
        });
        graph.set_provenance(
            &device.card_ref,
            device.verified_serial,
            device.profile_confirmed,
        );
        for profile in &device.profiles {
            let binding = ProfileBinding {
                profile_ref: profile.reference.clone(),
                index: profile.index,
                device_id: device.id,
                card_ref: device.card_ref.clone(),
            };
            profile_bindings.insert(profile.reference.id.clone(), binding.clone());
            graph.set_provenance(
                &profile.reference,
                device.verified_serial,
                device.profile_confirmed,
            );
        }
        device_bindings.insert(
            device.card_ref.id.clone(),
            DeviceBinding {
                device_id: device.id,
                card_ref: device.card_ref.clone(),
                active_profile_index: device.active_index,
                serial: device.verified_serial,
            },
        );
    }

    let mut ports_by_node: BTreeMap<u64, Vec<PortInfo>> = BTreeMap::new();
    for port in &ports {
        ports_by_node
            .entry(port.node_id)
            .or_default()
            .push(port.clone());
    }
    let mut endpoint_bindings: BTreeMap<String, EndpointBinding> = BTreeMap::new();
    let mut controls_by_id: BTreeMap<String, HardwareControl> = BTreeMap::new();
    let mut control_bindings: BTreeMap<String, ControlBinding> = BTreeMap::new();
    let mut card_ports: BTreeMap<String, Vec<Ref>> = BTreeMap::new();
    let mut card_endpoints: BTreeMap<String, Vec<Ref>> = BTreeMap::new();
    let mut playback_records: Vec<EndpointRecord> = Vec::new();

    for record in &endpoint_records {
        if let (Some(card_ref), Some(port_ref)) = (&record.card_ref, &record.port_ref) {
            let profile_refs = record
                .device_id
                .and_then(|device_id| device_by_id.get(&device_id))
                .map(|device| {
                    device
                        .profiles
                        .iter()
                        .map(|profile| profile.reference.clone())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            graph.ports.push(AudioPort {
                reference: port_ref.clone(),
                name: format!(
                    "{} {}",
                    record.display_name,
                    if record.kind == StreamCategory::Playback {
                        "Output"
                    } else {
                        "Input"
                    }
                ),
                card: card_ref.clone(),
                direction: match record.kind {
                    StreamCategory::Playback => Direction::Playback,
                    _ => Direction::Capture,
                },
                is_available: record.is_available,
                profiles: profile_refs,
            });
            graph.set_provenance(
                port_ref,
                record.verified_serial,
                record.profile_ref.is_some(),
            );
            card_ports
                .entry(card_ref.id.clone())
                .or_default()
                .push(port_ref.clone());
        }
        let privacy_key = format!("{POLICY_KEY_PREFIX}privacy.{}", record.reference.id);
        let privacy_blocked = record.kind == StreamCategory::Capture
            && metadata
                .get(&privacy_key)
                .and_then(metadata_string)
                .as_deref()
                == Some("blocked");
        match record.kind {
            StreamCategory::Playback => {
                graph.playback_endpoints.push(PlaybackEndpoint {
                    reference: record.reference.clone(),
                    name: record.display_name.clone(),
                    card: record.card_ref.clone(),
                    profile: record.profile_ref.clone(),
                    port: record.port_ref.clone(),
                    control_ref: record.control_ref.clone(),
                    hardware_level: record.hardware_level,
                    scope: Some("system".into()),
                    is_available: record.is_available,
                });
                graph.set_provenance(
                    &record.reference,
                    record.verified_serial,
                    record.profile_ref.is_some(),
                );
                playback_records.push(record.clone());
            }
            StreamCategory::Capture => {
                graph.capture_endpoints.push(CaptureEndpoint {
                    reference: record.reference.clone(),
                    name: record.display_name.clone(),
                    card: record.card_ref.clone(),
                    profile: record.profile_ref.clone(),
                    port: record.port_ref.clone(),
                    control_ref: record.control_ref.clone(),
                    hardware_level: record.hardware_level,
                    scope: Some("system".into()),
                    is_available: record.is_available,
                    policy_blocked: privacy_blocked,
                    physical_blocked: None,
                    is_capture_allowed: false,
                    physical_gate_applicability: None,
                    raw_serial: record.verified_serial,
                    raw_node_id: Some(record.raw_node_id),
                });
                graph.set_provenance(
                    &record.reference,
                    record.verified_serial,
                    record.profile_ref.is_some(),
                );
            }
            StreamCategory::Monitor => {}
        }
        if let Some(card_ref) = &record.card_ref {
            card_endpoints
                .entry(card_ref.id.clone())
                .or_default()
                .push(record.reference.clone());
        }
        if let (Some(control_ref), Some(level)) = (&record.control_ref, record.hardware_level) {
            graph.set_provenance(
                control_ref,
                record.verified_serial,
                record.profile_ref.is_some(),
            );
            controls_by_id
                .entry(control_ref.id.clone())
                .or_insert_with(|| HardwareControl {
                    reference: control_ref.clone(),
                    percent: level.percent,
                    muted: level.muted,
                });
            control_bindings
                .entry(control_ref.id.clone())
                .or_insert_with(|| ControlBinding {
                    reference: control_ref.clone(),
                    node_id: record.node_id,
                    percent: level.percent,
                    muted: level.muted,
                });
        }
        endpoint_bindings.insert(
            record.reference.id.clone(),
            EndpointBinding {
                reference: record.reference.clone(),
                kind: record.kind,
                node_id: Some(record.node_id),
                is_available: record.is_available,
                serial: record.verified_serial,
                card_ref: record.card_ref.clone(),
            },
        );
    }

    for device in &devices {
        let device_ports = card_ports
            .get(&device.card_ref.id)
            .cloned()
            .unwrap_or_default();
        let device_endpoints = card_endpoints
            .get(&device.card_ref.id)
            .cloned()
            .unwrap_or_default();
        for profile in &device.profiles {
            graph.profiles.push(AudioProfile {
                reference: profile.reference.clone(),
                name: profile.name.clone(),
                card: device.card_ref.clone(),
                ports: device_ports.clone(),
                endpoints: device_endpoints.clone(),
            });
        }
    }

    for playback in &playback_records {
        let has_monitor_port = ports_by_node
            .get(&playback.node_id)
            .map(|node_ports| {
                node_ports
                    .iter()
                    .any(|port| port.is_output && port.is_monitor)
            })
            .unwrap_or(false);
        if !has_monitor_port {
            continue;
        }
        let generation = format!(
            "pw-mon-{}-{}-p{}",
            playback.node_id,
            playback.serial,
            playback.active_index.unwrap_or(0)
        );
        let reference = Ref::new(
            "monitor_endpoint",
            &format!("monitor-{}", playback.node_id),
            &generation,
        );
        let audience = metadata
            .get(&format!(
                "{POLICY_KEY_PREFIX}monitor.{}.audience",
                playback.node_id
            ))
            .and_then(metadata_string)
            .unwrap_or_default();
        graph.monitor_endpoints.push(MonitorEndpoint {
            reference: reference.clone(),
            name: format!("{} Monitor", playback.display_name),
            playback_endpoint: playback.reference.clone(),
            audience,
            is_available: playback.is_available,
        });
        graph.set_provenance(
            &reference,
            playback.verified_serial,
            playback.profile_ref.is_some(),
        );
        endpoint_bindings.insert(
            reference.id.clone(),
            EndpointBinding {
                reference,
                kind: StreamCategory::Monitor,
                node_id: Some(playback.node_id),
                is_available: playback.is_available,
                serial: playback.verified_serial,
                card_ref: playback.card_ref.clone(),
            },
        );
    }

    graph.hardware_controls = controls_by_id.into_values().collect();
    managed_nodes.sort_by_key(|node| node.node_id);

    SystemInventory {
        graph,
        devices: device_bindings,
        profiles: profile_bindings,
        endpoints: endpoint_bindings,
        controls: control_bindings,
        managed_nodes,
        node_names,
        ports,
        links,
        metadata,
    }
}

fn trim_detail(text: &str) -> &str {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        "no stderr"
    } else {
        trimmed
    }
}

// pw-cat writes PCM to its stdout pipe in blocks up to this size. The record
// pump splits each block into bounded SEQPACKET messages so every message can
// be gated and sent atomically without exceeding the socket's send limit.
const MEDIA_PUMP_BLOCK_BYTES: usize = 8192;
const MEDIA_MESSAGE_BYTES: usize = 4096;
// Keep the bounded channel able to queue a handful of media messages so a
// briefly delayed reader does not turn the next non-blocking send into
// EAGAIN, while queued media stays well inside the C-R5 close window.
const MEDIA_CHANNEL_SEND_BUFFER_BYTES: libc::c_int = (8 * MEDIA_MESSAGE_BYTES) as libc::c_int;
// Playback clients send one message per block into the first end. Keeping that
// end at the original limit rejects a message larger than the pump's receive
// buffer with EMSGSIZE instead of letting recv truncate it.
const MEDIA_PLAYBACK_SEND_BUFFER_BYTES: libc::c_int = 4096;

fn bounded_socket_pair() -> Result<(OwnedFd, OwnedFd), BackendError> {
    let mut fds = [0 as RawFd; 2];
    // SAFETY: `fds` is valid mutable storage for two descriptors written by socketpair(2).
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return Err(BackendError::unavailable(
            "socketpair for confined media channel failed",
        ));
    }
    // SAFETY: socketpair returned two valid descriptors owned by this process.
    let first = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let second = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    let limits = [
        MEDIA_PLAYBACK_SEND_BUFFER_BYTES,
        MEDIA_CHANNEL_SEND_BUFFER_BYTES,
    ];
    for (fd, limit) in [first.as_raw_fd(), second.as_raw_fd()]
        .into_iter()
        .zip(limits)
    {
        // SAFETY: fd is an open socket and `limit` is a valid c_int for SO_SNDBUF.
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                std::ptr::addr_of!(limit).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        let enable: libc::c_int = 1;
        // SAFETY: fd is an open socket and `enable` is a valid c_int for SO_PASSCRED.
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PASSCRED,
                std::ptr::addr_of!(enable).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    Ok((first, second))
}

fn link_matches(
    link: &LinkInfo,
    output_node_id: u64,
    output_port_id: u64,
    input_node_id: u64,
    input_port_id: u64,
) -> bool {
    link.output_node_id == output_node_id
        && link.output_port_id == output_port_id
        && link.input_node_id == input_node_id
        && link.input_port_id == input_port_id
}

fn choose_link_ports(
    inventory: &SystemInventory,
    category: StreamCategory,
    stream_node_id: u64,
    target: &EndpointBinding,
) -> Result<(PortInfo, PortInfo), BackendError> {
    let target_node_id = target.node_id.ok_or_else(|| {
        BackendError::failed(format!(
            "route target endpoint {} has no system graph node",
            target.reference.id
        ))
    })?;
    let mut outputs: Vec<PortInfo> = inventory
        .ports
        .iter()
        .filter(|port| {
            port.is_output
                && match category {
                    StreamCategory::Playback => port.node_id == stream_node_id && !port.is_monitor,
                    StreamCategory::Capture => port.node_id == target_node_id && !port.is_monitor,
                    StreamCategory::Monitor => port.node_id == target_node_id && port.is_monitor,
                }
        })
        .cloned()
        .collect();
    let mut inputs: Vec<PortInfo> = inventory
        .ports
        .iter()
        .filter(|port| {
            !port.is_output
                && match category {
                    StreamCategory::Playback => port.node_id == target_node_id,
                    StreamCategory::Capture | StreamCategory::Monitor => {
                        port.node_id == stream_node_id
                    }
                }
        })
        .cloned()
        .collect();
    outputs.sort_by_key(|port| (port.port_index, port.port_id));
    inputs.sort_by_key(|port| (port.port_index, port.port_id));
    let Some(output) = outputs.into_iter().next() else {
        return Err(BackendError::failed(format!(
            "no linkable PipeWire output port for {} stream {stream_node_id}",
            category.as_str()
        )));
    };
    let Some(input) = inputs.into_iter().next() else {
        return Err(BackendError::failed(format!(
            "no linkable PipeWire input port for {} stream {stream_node_id}",
            category.as_str()
        )));
    };
    Ok((output, input))
}

pub trait MediaBridgeSession: Send + Sync {
    /// Starts fencing the media gate without waiting for close evidence.
    fn begin_shutdown(&self) {}

    /// Returns true only when endpoint shutdown, child reap and pump joins are
    /// all proven before `deadline`; late or missing evidence must return false.
    fn shutdown_until(&self, deadline: Instant) -> bool;

    fn shutdown(&self) -> bool {
        self.shutdown_until(Instant::now() + BRIDGE_CLOSE_WINDOW)
    }
}

#[derive(Debug, Clone)]
pub struct MediaSubmitRequest {
    pub endpoint: Ref,
    pub category: StreamCategory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaSubmitOutcome {
    Sent(usize),
    WouldBlock,
    Denied,
}

pub type MediaSubmitGate =
    Arc<dyn Fn(&MediaSubmitRequest, RawFd, &[u8]) -> MediaSubmitOutcome + Send + Sync>;

pub type MediaPumpSubmit = Arc<dyn Fn(RawFd, &[u8]) -> MediaSubmitOutcome + Send + Sync>;

pub trait MediaBridge: Send + Sync {
    fn start(
        &self,
        category: StreamCategory,
        node_name: &str,
        media_peer: &OwnedFd,
    ) -> Result<Box<dyn MediaBridgeSession>, BackendError> {
        self.start_with_gate(category, node_name, media_peer, None)
    }
    fn start_with_gate(
        &self,
        category: StreamCategory,
        node_name: &str,
        media_peer: &OwnedFd,
        gate: Option<MediaPumpSubmit>,
    ) -> Result<Box<dyn MediaBridgeSession>, BackendError>;
}

fn pipewire_environment(
    runtime_dir: Option<PathBuf>,
    remote: Option<&str>,
) -> Result<BTreeMap<String, String>, BackendError> {
    let runtime_dir = runtime_dir.or_else(default_runtime_dir).ok_or_else(|| {
        BackendError::unavailable(
            "PipeWire runtime directory is not configured (set LUWE_AUDIOD_PIPEWIRE_RUNTIME_DIR)",
        )
    })?;
    let directory = runtime_dir.to_string_lossy().into_owned();
    let mut env = BTreeMap::new();
    env.insert("XDG_RUNTIME_DIR".into(), directory.clone());
    env.insert("PIPEWIRE_RUNTIME_DIR".into(), directory);
    env.insert("LC_ALL".into(), "C".into());
    if let Some(remote) = remote {
        env.insert("PIPEWIRE_REMOTE".into(), remote.to_string());
    }
    Ok(env)
}

/// Production media bridge: spawns `pw-cat` against the confined managed node
/// and pumps datagrams between the client media endpoint and PipeWire.
pub struct PipeWireMediaBridge {
    pw_cat: String,
    runtime_dir: Option<PathBuf>,
    remote: Option<String>,
}

impl PipeWireMediaBridge {
    pub fn new(
        tools: &PipeWireTools,
        runtime_dir: Option<PathBuf>,
        remote: Option<String>,
    ) -> Self {
        Self {
            pw_cat: tools.pw_cat.clone(),
            runtime_dir,
            remote,
        }
    }
}

// C-R5 caps close evidence at 500 ms. Keep response and graph-teardown margin
// inside that cap while bounding bridge cleanup strictly.
pub(crate) const CLOSE_EVIDENCE_WINDOW: Duration = Duration::from_millis(450);
const BRIDGE_CLOSE_WINDOW: Duration = Duration::from_millis(350);
const BRIDGE_START_REAP_TIMEOUT: Duration = Duration::from_secs(2);
const BRIDGE_POLL_STEP: Duration = Duration::from_millis(5);

fn bridge_close_deadline(close_deadline: Instant) -> Instant {
    let graph_margin = CLOSE_EVIDENCE_WINDOW.saturating_sub(BRIDGE_CLOSE_WINDOW);
    close_deadline
        .checked_sub(graph_margin)
        .unwrap_or(close_deadline)
        .min(Instant::now() + BRIDGE_CLOSE_WINDOW)
}

fn incomplete_close_evidence(
    stream_id: &str,
    stage: &str,
    bridge_ok: bool,
    reason: &str,
) -> ClosingEvidence {
    ClosingEvidence {
        link_closed: false,
        buffered_closed: false,
        detail: format!(
            "close evidence for stream {stream_id} could not be collected within the {} ms C-R5 window during {stage} (bridge_ok={bridge_ok}): {reason}; quarantine required",
            CLOSE_EVIDENCE_WINDOW.as_millis()
        ),
    }
}

fn reap_bridge_child(child: &mut Child, timeout: Duration) -> bool {
    let _ = child.kill();
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => {
                if Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(BRIDGE_POLL_STEP);
            }
            Err(_) => return false,
        }
    }
}

#[derive(Default)]
struct BridgeCleanupTracker {
    pending: Mutex<usize>,
    idle: Condvar,
    escalated: AtomicBool,
}

impl BridgeCleanupTracker {
    fn begin(&self) {
        *self.pending.lock().unwrap() += 1;
    }

    fn end(&self) {
        let mut pending = self.pending.lock().unwrap();
        *pending = pending.saturating_sub(1);
        if *pending == 0 {
            self.idle.notify_all();
        }
    }

    fn mark_escalated(&self) {
        self.escalated.store(true, Ordering::SeqCst);
    }

    #[cfg(test)]
    fn is_idle(&self) -> bool {
        *self.pending.lock().unwrap() == 0
    }

    #[cfg(test)]
    fn is_escalated(&self) -> bool {
        self.escalated.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    fn wait_idle(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut pending = self.pending.lock().unwrap();
        while *pending > 0 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let (guard, wait) = self.idle.wait_timeout(pending, remaining).unwrap();
            pending = guard;
            if wait.timed_out() && *pending > 0 {
                return false;
            }
        }
        true
    }
}

struct BridgeCleanupJob {
    child: Option<Child>,
    pumps: Vec<std::thread::JoinHandle<()>>,
    shutdown_fd: Option<OwnedFd>,
}

type BridgeCleanupSpawner = Arc<
    dyn Fn(Box<dyn FnOnce() + Send>) -> std::io::Result<std::thread::JoinHandle<()>> + Send + Sync,
>;

fn default_bridge_cleanup_spawner() -> BridgeCleanupSpawner {
    Arc::new(|task| {
        std::thread::Builder::new()
            .name("pw-cat-cleanup".into())
            .spawn(task)
    })
}

struct PendingBridgeCleanup {
    job: Option<BridgeCleanupJob>,
    tracker: Arc<BridgeCleanupTracker>,
    spawner: BridgeCleanupSpawner,
    queued_at: Instant,
    next_attempt: Instant,
    attempts: u32,
    escalated: bool,
}

type BridgeCleanupCoordinatorSpawner = Arc<
    dyn Fn(Box<dyn FnOnce() + Send>) -> std::io::Result<std::thread::JoinHandle<()>> + Send + Sync,
>;

const BRIDGE_CLEANUP_TICK: Duration = Duration::from_millis(10);
const BRIDGE_CLEANUP_RETRY_BASE: Duration = Duration::from_millis(10);
const BRIDGE_CLEANUP_RETRY_MAX: Duration = Duration::from_millis(100);
const BRIDGE_CLEANUP_ESCALATION_WINDOW: Duration = Duration::from_secs(2);

fn bridge_cleanup_retry_delay(attempts: u32) -> Duration {
    let shift = attempts.min(4);
    BRIDGE_CLEANUP_RETRY_BASE
        .saturating_mul(1u32 << shift)
        .min(BRIDGE_CLEANUP_RETRY_MAX)
}

fn cleanup_bridge_job_bounded(job: BridgeCleanupJob) -> Option<BridgeCleanupJob> {
    cleanup_bridge_job_bounded_with(job, |child| child.try_wait())
}

fn cleanup_bridge_job_bounded_with<W>(
    mut job: BridgeCleanupJob,
    mut wait: W,
) -> Option<BridgeCleanupJob>
where
    W: FnMut(&mut Child) -> std::io::Result<Option<std::process::ExitStatus>>,
{
    if let Some(fd) = job.shutdown_fd.take() {
        // SAFETY: shutdown_fd is a duplicate of the session's socket.
        unsafe {
            libc::shutdown(fd.as_raw_fd(), libc::SHUT_RDWR);
        }
    }
    if let Some(process) = job.child.as_mut() {
        let _ = process.kill();
        if let Ok(Some(_)) = wait(process) {
            job.child = None;
        }
    }
    let mut remaining_pumps = Vec::new();
    for pump in job.pumps.drain(..) {
        if pump.is_finished() {
            let _ = pump.join();
        } else {
            remaining_pumps.push(pump);
        }
    }
    job.pumps = remaining_pumps;
    if job.child.is_none() && job.pumps.is_empty() {
        None
    } else {
        Some(job)
    }
}

struct BridgeCleanupRuntime {
    sender: std::sync::mpsc::Sender<PendingBridgeCleanup>,
    receiver: Mutex<Option<std::sync::mpsc::Receiver<PendingBridgeCleanup>>>,
    coordinator_started: AtomicBool,
    coordinator_start_lock: Mutex<()>,
    coordinator_spawner: BridgeCleanupCoordinatorSpawner,
    supervisor: Arc<dyn Fn(&str) + Send + Sync>,
}

impl BridgeCleanupRuntime {
    fn new(
        coordinator_spawner: BridgeCleanupCoordinatorSpawner,
        supervisor: Arc<dyn Fn(&str) + Send + Sync>,
    ) -> Arc<Self> {
        let (sender, receiver) = std::sync::mpsc::channel();
        Arc::new(Self {
            sender,
            receiver: Mutex::new(Some(receiver)),
            coordinator_started: AtomicBool::new(false),
            coordinator_start_lock: Mutex::new(()),
            coordinator_spawner,
            supervisor,
        })
    }

    fn enqueue(
        self: &Arc<Self>,
        job: BridgeCleanupJob,
        tracker: Arc<BridgeCleanupTracker>,
        spawner: BridgeCleanupSpawner,
    ) {
        if job.child.is_none() && job.pumps.is_empty() {
            return;
        }
        tracker.begin();
        let now = Instant::now();
        let _ = self.sender.send(PendingBridgeCleanup {
            job: Some(job),
            tracker,
            spawner,
            queued_at: now,
            next_attempt: now,
            attempts: 0,
            escalated: false,
        });
        self.ensure_coordinator();
    }

    fn ensure_coordinator(self: &Arc<Self>) -> bool {
        if self.coordinator_started.load(Ordering::SeqCst) {
            return true;
        }
        let _guard = self.coordinator_start_lock.lock().unwrap();
        if self.coordinator_started.load(Ordering::SeqCst) {
            return true;
        }
        let runtime = self.clone();
        let task: Box<dyn FnOnce() + Send> = Box::new(move || {
            let receiver = match runtime.receiver.lock() {
                Ok(mut slot) => slot.take(),
                Err(poisoned) => poisoned.into_inner().take(),
            };
            if let Some(receiver) = receiver {
                runtime.run_coordinator(receiver);
            }
        });
        if (self.coordinator_spawner)(task).is_ok() {
            self.coordinator_started.store(true, Ordering::SeqCst);
            true
        } else {
            false
        }
    }

    fn run_coordinator(self: Arc<Self>, receiver: std::sync::mpsc::Receiver<PendingBridgeCleanup>) {
        let mut pending: Vec<PendingBridgeCleanup> = Vec::new();
        loop {
            while let Ok(entry) = receiver.try_recv() {
                pending.push(entry);
            }
            if !pending.is_empty() {
                let mut retained = Vec::new();
                for mut entry in pending.drain(..) {
                    if entry.job.is_none() {
                        continue;
                    }
                    let now = Instant::now();
                    if !entry.escalated
                        && now.saturating_duration_since(entry.queued_at)
                            >= BRIDGE_CLEANUP_ESCALATION_WINDOW
                    {
                        entry.escalated = true;
                        (self.supervisor)(&format!(
                            "pw-cat cleanup did not complete within {} ms; require system supervisor stop of managed audio instances",
                            BRIDGE_CLEANUP_ESCALATION_WINDOW.as_millis()
                        ));
                        entry.tracker.mark_escalated();
                    }
                    if now < entry.next_attempt {
                        retained.push(entry);
                        continue;
                    }
                    let Some(job) = entry.job.take() else {
                        continue;
                    };
                    match spawn_bridge_cleanup_worker(
                        self.clone(),
                        job,
                        entry.tracker.clone(),
                        &entry.spawner,
                        entry.queued_at,
                        entry.attempts,
                        entry.escalated,
                    ) {
                        Ok(()) => {}
                        Err(job) => {
                            entry.attempts += 1;
                            match cleanup_bridge_job_bounded(job) {
                                None => entry.tracker.end(),
                                Some(job) => {
                                    entry.job = Some(job);
                                    entry.next_attempt =
                                        Instant::now() + bridge_cleanup_retry_delay(entry.attempts);
                                    retained.push(entry);
                                }
                            }
                        }
                    }
                }
                pending = retained;
            }
            let wait = if pending.is_empty() {
                BRIDGE_CLEANUP_TICK
            } else {
                let earliest = pending
                    .iter()
                    .map(|entry| entry.next_attempt)
                    .min()
                    .unwrap_or_else(Instant::now);
                earliest
                    .saturating_duration_since(Instant::now())
                    .min(BRIDGE_CLEANUP_TICK)
            };
            match receiver.recv_timeout(wait) {
                Ok(entry) => pending.push(entry),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
            }
        }
    }
}

fn global_bridge_cleanup_runtime() -> Arc<BridgeCleanupRuntime> {
    static RUNTIME: OnceLock<Arc<BridgeCleanupRuntime>> = OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            BridgeCleanupRuntime::new(
                Arc::new(|task| {
                    std::thread::Builder::new()
                        .name("pw-cat-cleanup-driver".into())
                        .spawn(task)
                }),
                Arc::new(|reason| {
                    let _ = request_supervisor_stop(reason);
                }),
            )
        })
        .clone()
}

pub fn ensure_bridge_cleanup_coordinator() -> bool {
    global_bridge_cleanup_runtime().ensure_coordinator()
}

fn spawn_bridge_cleanup_worker(
    runtime: Arc<BridgeCleanupRuntime>,
    job: BridgeCleanupJob,
    tracker: Arc<BridgeCleanupTracker>,
    spawner: &BridgeCleanupSpawner,
    queued_at: Instant,
    attempts: u32,
    escalated: bool,
) -> Result<(), BridgeCleanupJob> {
    let slot = Arc::new(Mutex::new(Some(job)));
    let thread_slot = slot.clone();
    let thread_tracker = tracker.clone();
    let thread_spawner = spawner.clone();
    let task: Box<dyn FnOnce() + Send> = Box::new(move || {
        let job = match thread_slot.lock() {
            Ok(mut guard) => guard.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        if let Some(job) = job {
            match cleanup_bridge_job_bounded(job) {
                None => thread_tracker.end(),
                Some(job) => {
                    let next_attempt = Instant::now() + bridge_cleanup_retry_delay(attempts + 1);
                    let _ = runtime.sender.send(PendingBridgeCleanup {
                        job: Some(job),
                        tracker: thread_tracker,
                        spawner: thread_spawner,
                        queued_at,
                        next_attempt,
                        attempts: attempts + 1,
                        escalated,
                    });
                }
            }
        }
    });
    if spawner(task).is_ok() {
        return Ok(());
    }
    let job = match slot.lock() {
        Ok(mut guard) => guard.take(),
        Err(poisoned) => poisoned.into_inner().take(),
    };
    match job {
        Some(job) => Err(job),
        None => Ok(()),
    }
}

fn defer_bridge_cleanup(
    runtime: &Arc<BridgeCleanupRuntime>,
    child: Option<Child>,
    pumps: Vec<std::thread::JoinHandle<()>>,
    shutdown_fd: Option<OwnedFd>,
    tracker: Arc<BridgeCleanupTracker>,
    spawner: &BridgeCleanupSpawner,
) {
    if child.is_none() && pumps.is_empty() {
        return;
    }
    runtime.enqueue(
        BridgeCleanupJob {
            child,
            pumps,
            shutdown_fd,
        },
        tracker,
        spawner.clone(),
    );
}

fn start_bridge_transaction<T, F>(child: Child, prepare: F) -> Result<(Child, T), BackendError>
where
    F: FnOnce(&mut Child) -> Result<T, BackendError>,
{
    start_bridge_transaction_with_reaper(
        child,
        prepare,
        |child| reap_bridge_child(child, BRIDGE_START_REAP_TIMEOUT),
        &global_bridge_cleanup_runtime(),
        &default_bridge_cleanup_spawner(),
    )
}

fn start_bridge_transaction_with_reaper<T, F, R>(
    mut child: Child,
    prepare: F,
    reap: R,
    runtime: &Arc<BridgeCleanupRuntime>,
    spawner: &BridgeCleanupSpawner,
) -> Result<(Child, T), BackendError>
where
    F: FnOnce(&mut Child) -> Result<T, BackendError>,
    R: FnOnce(&mut Child) -> bool,
{
    match prepare(&mut child) {
        Ok(value) => Ok((child, value)),
        Err(error) => {
            if !reap(&mut child) {
                let pid = child.id();
                defer_bridge_cleanup(
                    runtime,
                    Some(child),
                    Vec::new(),
                    None,
                    Arc::new(BridgeCleanupTracker::default()),
                    spawner,
                );
                return Err(BackendError::unavailable(format!(
                    "{}; failed to reap pw-cat process {} within {} ms; handed to managed cleanup",
                    error.detail,
                    pid,
                    BRIDGE_START_REAP_TIMEOUT.as_millis()
                )));
            }
            Err(error)
        }
    }
}

struct PipeWireBridgeSession {
    child: Mutex<Option<Child>>,
    stop: Arc<AtomicBool>,
    endpoint_closed: AtomicBool,
    media_fd: OwnedFd,
    pumps: Mutex<Vec<std::thread::JoinHandle<()>>>,
    unresolved: AtomicBool,
    cleanup: Arc<BridgeCleanupTracker>,
    cleanup_runtime: Arc<BridgeCleanupRuntime>,
    cleanup_spawner: BridgeCleanupSpawner,
}

impl PipeWireBridgeSession {
    fn close_endpoint(&self) -> bool {
        if self.endpoint_closed.load(Ordering::SeqCst) {
            return true;
        }
        // SAFETY: media_fd is an open socket owned by this session.
        let rc = unsafe { libc::shutdown(self.media_fd.as_raw_fd(), libc::SHUT_RDWR) };
        if rc == 0 {
            self.endpoint_closed.store(true, Ordering::SeqCst);
            true
        } else {
            false
        }
    }

    fn begin_shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.close_endpoint();
        match self.child.lock() {
            Ok(mut guard) => {
                if let Some(process) = guard.as_mut() {
                    let _ = process.kill();
                }
            }
            Err(poisoned) => {
                if let Some(process) = poisoned.into_inner().as_mut() {
                    let _ = process.kill();
                }
            }
        }
    }

    fn close_until(&self, deadline: Instant) -> bool {
        if self.unresolved.load(Ordering::SeqCst) {
            return false;
        }
        self.begin_shutdown();
        let endpoint_closed = self.close_endpoint();
        let mut child = match self.child.lock() {
            Ok(mut guard) => guard.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        let mut pumps = match self.pumps.lock() {
            Ok(mut guard) => std::mem::take(&mut *guard),
            Err(poisoned) => std::mem::take(&mut *poisoned.into_inner()),
        };
        if let Some(process) = child.as_mut() {
            let _ = process.kill();
        }
        let mut child_reaped = child.is_none();
        let mut pumps_joined = pumps.is_empty();
        let mut pump_panicked = false;
        let mut evidence_within_deadline = false;
        loop {
            if !child_reaped {
                match child.as_mut().map(|process| process.try_wait()) {
                    Some(Ok(Some(_))) | None => {
                        child = None;
                        child_reaped = true;
                    }
                    Some(Ok(None)) | Some(Err(_)) => {}
                }
            }
            if !pumps_joined && pumps.iter().all(|pump| pump.is_finished()) {
                pumps_joined = true;
            }
            if child_reaped && pumps_joined {
                evidence_within_deadline = Instant::now() < deadline;
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            std::thread::sleep(BRIDGE_POLL_STEP.min(remaining));
        }
        if pumps_joined {
            for pump in pumps.drain(..) {
                if pump.join().is_err() {
                    pump_panicked = true;
                }
            }
        }
        let complete = endpoint_closed
            && child_reaped
            && pumps_joined
            && !pump_panicked
            && evidence_within_deadline;
        if child.is_some() || !pumps.is_empty() {
            let shutdown_fd = dup_fd(&self.media_fd).ok();
            defer_bridge_cleanup(
                &self.cleanup_runtime,
                child,
                pumps,
                shutdown_fd,
                self.cleanup.clone(),
                &self.cleanup_spawner,
            );
        }
        if !complete {
            self.unresolved.store(true, Ordering::SeqCst);
        }
        complete
    }
}

impl MediaBridgeSession for PipeWireBridgeSession {
    fn begin_shutdown(&self) {
        PipeWireBridgeSession::begin_shutdown(self);
    }

    fn shutdown_until(&self, deadline: Instant) -> bool {
        self.close_until(deadline)
    }
}

impl Drop for PipeWireBridgeSession {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.close_endpoint();
        let mut child = match self.child.lock() {
            Ok(mut guard) => guard.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        let pumps = match self.pumps.lock() {
            Ok(mut guard) => std::mem::take(&mut *guard),
            Err(poisoned) => std::mem::take(&mut *poisoned.into_inner()),
        };
        if child.is_some() || !pumps.is_empty() {
            if let Some(process) = child.as_mut() {
                let _ = process.kill();
            }
            let shutdown_fd = dup_fd(&self.media_fd).ok();
            defer_bridge_cleanup(
                &self.cleanup_runtime,
                child,
                pumps,
                shutdown_fd,
                self.cleanup.clone(),
                &self.cleanup_spawner,
            );
        }
    }
}

impl MediaBridge for PipeWireMediaBridge {
    fn start_with_gate(
        &self,
        category: StreamCategory,
        node_name: &str,
        media_peer: &OwnedFd,
        submit_gate: Option<MediaPumpSubmit>,
    ) -> Result<Box<dyn MediaBridgeSession>, BackendError> {
        let env = pipewire_environment(self.runtime_dir.clone(), self.remote.as_deref())?;
        let mode = match category {
            StreamCategory::Playback => "--playback",
            StreamCategory::Capture | StreamCategory::Monitor => "--record",
        };
        let mut command = Command::new(&self.pw_cat);
        command
            .args([mode, "--target", node_name])
            .env_clear()
            .envs(&env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let child = command
            .spawn()
            .map_err(|error| BackendError::unavailable(format!("pw-cat unavailable: {error}")))?;
        let stop = Arc::new(AtomicBool::new(false));
        let (child, (media_fd, pump)) = start_bridge_transaction(child, |child| {
            let thread_fd = dup_fd(media_peer)?;
            let media_fd = dup_fd(media_peer)?;
            let pump =
                match category {
                    StreamCategory::Playback => {
                        let mut stdin = child.stdin.take().ok_or_else(|| {
                            BackendError::failed("pw-cat playback stdin unavailable")
                        })?;
                        let stop = stop.clone();
                        std::thread::Builder::new()
                            .name("pw-cat-playback".into())
                            .spawn(move || {
                                let mut buffer = vec![0u8; MEDIA_PUMP_BLOCK_BYTES];
                                while !stop.load(Ordering::SeqCst) {
                                    // SAFETY: thread_fd is an open socket descriptor owned by this thread.
                                    let received = unsafe {
                                        libc::recv(
                                            thread_fd.as_raw_fd(),
                                            buffer.as_mut_ptr().cast(),
                                            buffer.len(),
                                            0,
                                        )
                                    };
                                    if received <= 0 {
                                        break;
                                    }
                                    if stdin.write_all(&buffer[..received as usize]).is_err() {
                                        break;
                                    }
                                    let _ = stdin.flush();
                                }
                            })
                            .map_err(|error| {
                                BackendError::unavailable(format!(
                                    "pw-cat playback pump unavailable: {error}"
                                ))
                            })?
                    }
                    StreamCategory::Capture | StreamCategory::Monitor => {
                        let mut stdout = child.stdout.take().ok_or_else(|| {
                            BackendError::failed("pw-cat record stdout unavailable")
                        })?;
                        let stop = stop.clone();
                        std::thread::Builder::new()
                            .name("pw-cat-record".into())
                            .spawn(move || {
                                let mut buffer = vec![0u8; MEDIA_PUMP_BLOCK_BYTES];
                                while !stop.load(Ordering::SeqCst) {
                                    let Ok(count) = stdout.read(&mut buffer) else {
                                        break;
                                    };
                                    if count == 0 {
                                        break;
                                    }
                                    let mut delivered = true;
                                    for segment in buffer[..count].chunks(MEDIA_MESSAGE_BYTES) {
                                        if let Some(gate) = submit_gate.as_ref() {
                                            match gate(thread_fd.as_raw_fd(), segment) {
                                                MediaSubmitOutcome::Sent(sent)
                                                    if sent == segment.len() => {}
                                                _ => {
                                                    delivered = false;
                                                    break;
                                                }
                                            }
                                        } else {
                                            // SAFETY: thread_fd is an open socket descriptor owned by this thread.
                                            let sent = unsafe {
                                                libc::send(
                                                    thread_fd.as_raw_fd(),
                                                    segment.as_ptr().cast(),
                                                    segment.len(),
                                                    libc::MSG_NOSIGNAL,
                                                )
                                            };
                                            if sent <= 0 {
                                                delivered = false;
                                                break;
                                            }
                                        }
                                    }
                                    if !delivered {
                                        break;
                                    }
                                }
                            })
                            .map_err(|error| {
                                BackendError::unavailable(format!(
                                    "pw-cat record pump unavailable: {error}"
                                ))
                            })?
                    }
                };
            Ok((media_fd, pump))
        })?;
        Ok(Box::new(PipeWireBridgeSession {
            child: Mutex::new(Some(child)),
            stop,
            endpoint_closed: AtomicBool::new(false),
            media_fd,
            pumps: Mutex::new(vec![pump]),
            unresolved: AtomicBool::new(false),
            cleanup: Arc::new(BridgeCleanupTracker::default()),
            cleanup_runtime: global_bridge_cleanup_runtime(),
            cleanup_spawner: default_bridge_cleanup_spawner(),
        }))
    }
}

struct RecordingSession {
    peer: OwnedFd,
    stop: Arc<AtomicBool>,
    received: Arc<Mutex<Vec<Vec<u8>>>>,
    pump: Mutex<Option<std::thread::JoinHandle<()>>>,
}

struct RecordingSessionHandle {
    session: Arc<RecordingSession>,
    shutdowns: Arc<AtomicUsize>,
}

impl MediaBridgeSession for RecordingSessionHandle {
    fn begin_shutdown(&self) {
        self.session.stop.store(true, Ordering::SeqCst);
        // SAFETY: peer is an open socket owned by the session.
        unsafe {
            libc::shutdown(self.session.peer.as_raw_fd(), libc::SHUT_RDWR);
        }
    }

    fn shutdown_until(&self, _deadline: Instant) -> bool {
        self.begin_shutdown();
        if let Some(pump) = self.session.pump.lock().unwrap().take() {
            let _ = pump.join();
        }
        self.shutdowns.fetch_add(1, Ordering::SeqCst);
        true
    }
}

/// Test media bridge that records starts and lets tests inject graph output or
/// inspect client input received from the media socket.
pub struct RecordingMediaBridge {
    sessions: Mutex<BTreeMap<String, Arc<RecordingSession>>>,
    start_log: Mutex<Vec<(StreamCategory, String)>>,
    shutdowns: Arc<AtomicUsize>,
}

impl Default for RecordingMediaBridge {
    fn default() -> Self {
        Self {
            sessions: Mutex::new(BTreeMap::new()),
            start_log: Mutex::new(Vec::new()),
            shutdowns: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl RecordingMediaBridge {
    pub fn starts(&self) -> Vec<(StreamCategory, String)> {
        self.start_log.lock().unwrap().clone()
    }

    pub fn shutdowns(&self) -> usize {
        self.shutdowns.load(Ordering::SeqCst)
    }

    pub fn deliver(&self, node_name: &str, data: &[u8]) -> Result<(), BackendError> {
        let session = self
            .sessions
            .lock()
            .unwrap()
            .get(node_name)
            .cloned()
            .ok_or_else(|| BackendError::failed("no recorded media session"))?;
        // SAFETY: peer is an open socket owned by the session.
        let sent = unsafe {
            libc::send(
                session.peer.as_raw_fd(),
                data.as_ptr().cast(),
                data.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        if sent < 0 || sent as usize != data.len() {
            return Err(BackendError::failed("recording bridge delivery failed"));
        }
        Ok(())
    }

    pub fn received(&self, node_name: &str) -> Vec<Vec<u8>> {
        self.sessions
            .lock()
            .unwrap()
            .get(node_name)
            .map(|session| session.received.lock().unwrap().clone())
            .unwrap_or_default()
    }
}

impl MediaBridge for RecordingMediaBridge {
    fn start_with_gate(
        &self,
        category: StreamCategory,
        node_name: &str,
        media_peer: &OwnedFd,
        _submit_gate: Option<MediaPumpSubmit>,
    ) -> Result<Box<dyn MediaBridgeSession>, BackendError> {
        let thread_fd = dup_fd(media_peer)?;
        let peer = dup_fd(media_peer)?;
        let stop = Arc::new(AtomicBool::new(false));
        let received = Arc::new(Mutex::new(Vec::new()));
        let thread_received = received.clone();
        let thread_stop = stop.clone();
        let pump = std::thread::spawn(move || {
            let mut buffer = vec![0u8; 8192];
            while !thread_stop.load(Ordering::SeqCst) {
                // SAFETY: thread_fd is an open socket descriptor owned by this thread.
                let count = unsafe {
                    libc::recv(
                        thread_fd.as_raw_fd(),
                        buffer.as_mut_ptr().cast(),
                        buffer.len(),
                        0,
                    )
                };
                if count <= 0 {
                    break;
                }
                thread_received
                    .lock()
                    .unwrap()
                    .push(buffer[..count as usize].to_vec());
            }
        });
        let session = Arc::new(RecordingSession {
            peer,
            stop,
            received,
            pump: Mutex::new(Some(pump)),
        });
        self.sessions
            .lock()
            .unwrap()
            .insert(node_name.to_string(), session.clone());
        self.start_log
            .lock()
            .unwrap()
            .push((category, node_name.to_string()));
        Ok(Box::new(RecordingSessionHandle {
            session,
            shutdowns: self.shutdowns.clone(),
        }))
    }
}

struct SystemStream {
    node_id: u64,
    node_name: String,
    endpoint: Ref,
    binding_endpoint: Option<Ref>,
    category: StreamCategory,
    committed: bool,
    media_peer: Option<OwnedFd>,
    bridge: Option<Box<dyn MediaBridgeSession>>,
}

#[derive(Default)]
struct SystemState {
    streams: BTreeMap<String, SystemStream>,
}

/// The card and input serials a route switch must seal: the hardware capture
/// endpoints being switched and the cards that own them.
fn route_affected_serials(
    inventory: &SystemInventory,
    old_endpoint: Option<&Ref>,
    new_endpoint: &Ref,
) -> (Vec<u64>, Vec<u64>) {
    let mut cards = Vec::new();
    let mut inputs = Vec::new();
    for endpoint in [old_endpoint, Some(new_endpoint)].into_iter().flatten() {
        let Some(binding) = inventory
            .endpoints
            .get(&endpoint.id)
            .filter(|item| item.reference == *endpoint && item.kind == StreamCategory::Capture)
        else {
            continue;
        };
        if let Some(serial) = binding.serial {
            if !inputs.contains(&serial) {
                inputs.push(serial);
            }
        }
        if let Some(card_ref) = &binding.card_ref {
            if let Some(device) = inventory.devices.get(&card_ref.id) {
                if let Some(serial) = device.serial {
                    if !cards.contains(&serial) {
                        cards.push(serial);
                    }
                }
            }
        }
    }
    (cards, inputs)
}

/// PipeWire graph adapter. It controls the system graph only through fixed
/// tools against a confined runtime directory and verifies every write with a
/// fresh `pw-dump` readback. No raw graph address is handed to clients.
pub struct SystemBackend {
    tools: PipeWireTools,
    runner: Arc<dyn PipeWireCommandRunner>,
    runtime_dir: Option<PathBuf>,
    remote: Option<String>,
    media_bridge: Arc<dyn MediaBridge>,
    recording_bridge: Option<Arc<RecordingMediaBridge>>,
    submit_gate: Mutex<Option<MediaSubmitGate>>,
    managed_change: Option<ManagedGraphChange>,
    state: Mutex<SystemState>,
}

impl SystemBackend {
    pub fn new() -> Self {
        let remote = std::env::var("LUWE_AUDIOD_PIPEWIRE_REMOTE")
            .ok()
            .filter(|value| !value.is_empty());
        let tools = PipeWireTools::from_environment();
        let runtime_dir = default_runtime_dir();
        let media_bridge = Arc::new(PipeWireMediaBridge::new(
            &tools,
            runtime_dir.clone(),
            remote.clone(),
        ));
        Self {
            tools,
            runner: Arc::new(ProcessRunner),
            runtime_dir,
            remote,
            media_bridge,
            recording_bridge: None,
            submit_gate: Mutex::new(None),
            managed_change: crate::graph_change::managed_change_from_environment(),
            state: Mutex::new(SystemState::default()),
        }
    }

    pub fn with_runner(
        tools: PipeWireTools,
        runner: Arc<dyn PipeWireCommandRunner>,
        runtime_dir: Option<PathBuf>,
    ) -> Self {
        let recording = Arc::new(RecordingMediaBridge::default());
        Self::with_runner_and_bridge(tools, runner, runtime_dir, recording)
    }

    pub fn with_runner_and_bridge(
        tools: PipeWireTools,
        runner: Arc<dyn PipeWireCommandRunner>,
        runtime_dir: Option<PathBuf>,
        recording: Arc<RecordingMediaBridge>,
    ) -> Self {
        Self {
            tools,
            runner,
            runtime_dir,
            remote: None,
            media_bridge: recording.clone(),
            recording_bridge: Some(recording),
            submit_gate: Mutex::new(None),
            managed_change: None,
            state: Mutex::new(SystemState::default()),
        }
    }

    pub fn with_runner_and_media_bridge(
        tools: PipeWireTools,
        runner: Arc<dyn PipeWireCommandRunner>,
        runtime_dir: Option<PathBuf>,
        media_bridge: Arc<dyn MediaBridge>,
    ) -> Self {
        Self {
            tools,
            runner,
            runtime_dir,
            remote: None,
            media_bridge,
            recording_bridge: None,
            submit_gate: Mutex::new(None),
            managed_change: None,
            state: Mutex::new(SystemState::default()),
        }
    }

    pub fn with_managed_change(mut self, change: ManagedGraphChange) -> Self {
        self.managed_change = Some(change);
        self
    }

    pub fn install_managed_graph_change(&mut self, change: Option<ManagedGraphChange>) {
        self.managed_change = change;
    }

    pub fn managed_graph_change(&self) -> Option<&ManagedGraphChange> {
        self.managed_change.as_ref()
    }

    pub fn install_media_submit_gate(&self, gate: Option<MediaSubmitGate>) {
        *self.submit_gate.lock().unwrap() = gate;
    }

    pub fn recording_bridge(&self) -> Option<Arc<RecordingMediaBridge>> {
        self.recording_bridge.clone()
    }

    fn environment(&self) -> Result<BTreeMap<String, String>, BackendError> {
        pipewire_environment(self.runtime_dir.clone(), self.remote.as_deref())
    }

    fn run_program(&self, program: &str, args: &[String]) -> Result<CommandOutput, BackendError> {
        let env = self.environment()?;
        self.runner.run(program, args, &env)
    }

    fn run_program_until(
        &self,
        program: &str,
        args: &[String],
        deadline: Instant,
    ) -> Result<CommandOutput, BackendError> {
        let env = self.environment()?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(BackendError::unavailable(format!(
                "{program} skipped: close evidence deadline exhausted"
            )));
        }
        let runner = self.runner.clone();
        let program_owned = program.to_string();
        let args_owned = args.to_vec();
        let cancelled = Arc::new(AtomicBool::new(false));
        let worker_cancelled = cancelled.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("pw-close-command".into())
            .spawn(move || {
                let result = runner.run_until_cancellable(
                    &program_owned,
                    &args_owned,
                    &env,
                    deadline,
                    &worker_cancelled,
                );
                let _ = tx.send(result);
            })
            .map_err(|error| {
                BackendError::unavailable(format!(
                    "failed to spawn bounded {program} runner: {error}"
                ))
            })?;
        match rx.recv_timeout(remaining) {
            Ok(result) => result,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                cancelled.store(true, Ordering::SeqCst);
                Err(BackendError::unavailable(format!(
                    "{program} exceeded the close evidence deadline"
                )))
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(BackendError::unavailable(
                format!("{program} bounded runner disconnected before returning"),
            )),
        }
    }

    fn run_write(
        &self,
        program: &str,
        args: &[String],
        action: &str,
    ) -> Result<String, BackendError> {
        let output = self.run_program(program, args)?;
        if output.exit_code != 0 {
            return Err(BackendError::failed(format!(
                "{action}: command exited {}: {}",
                output.exit_code,
                trim_detail(&output.stderr)
            )));
        }
        Ok(output.stdout)
    }

    /// Run one graph mutation directly in legacy deployments, or through the
    /// managed `luwe-audio-graph-change` entry when configured: the entry
    /// seals the affected bindings first, verifies the protected readback and
    /// only then runs the actual command.
    fn run_change_aware(
        &self,
        change: Option<&ManagedGraphChange>,
        cards: &[u64],
        inputs: &[u64],
        program: &str,
        args: &[String],
    ) -> Result<CommandOutput, BackendError> {
        match change {
            Some(change) => {
                change.verified_bindings()?;
                let wrapped = change.wrapped_arguments(cards, inputs, program, args);
                let stdout =
                    self.run_write(&change.entry_program, &wrapped, "managed graph change")?;
                Ok(CommandOutput {
                    exit_code: 0,
                    stdout,
                    stderr: String::new(),
                })
            }
            None => self.run_program(program, args),
        }
    }

    fn parse_inventory_output(output: CommandOutput) -> Result<SystemInventory, BackendError> {
        if output.exit_code != 0 {
            return Err(BackendError::unavailable(format!(
                "pw-dump exited {}: {}",
                output.exit_code,
                trim_detail(&output.stderr)
            )));
        }
        let parsed: Json = serde_json::from_str(&output.stdout)
            .map_err(|error| BackendError::unavailable(format!("pw-dump invalid json: {error}")))?;
        let objects = parsed
            .as_array()
            .ok_or_else(|| BackendError::unavailable("pw-dump returned a non-array document"))?;
        Ok(parse_inventory(objects))
    }

    fn inventory(&self) -> Result<SystemInventory, BackendError> {
        let output = self.run_program(&self.tools.pw_dump, &[])?;
        Self::parse_inventory_output(output)
    }

    fn inventory_until(&self, deadline: Instant) -> Result<SystemInventory, BackendError> {
        let output = self.run_program_until(&self.tools.pw_dump, &[], deadline)?;
        Self::parse_inventory_output(output)
    }

    fn metadata_write(&self, key: &str, value: &str) -> Result<(), BackendError> {
        let args = vec![
            "-n".to_string(),
            POLICY_METADATA_NAME.to_string(),
            "0".to_string(),
            key.to_string(),
            value.to_string(),
            "s".to_string(),
        ];
        self.run_write(&self.tools.pw_metadata, &args, "write policy metadata")?;
        Ok(())
    }

    fn managed_node_name(stream_id: &str) -> String {
        format!("{MANAGED_NODE_PREFIX}{}", sanitize_token(stream_id))
    }

    fn collect_close_evidence(
        &self,
        stream_id: &str,
        known_node_id: Option<u64>,
        stream_node_name: &str,
        had_stream: bool,
        bridge_ok: bool,
        close_deadline: Instant,
    ) -> ClosingEvidence {
        if Instant::now() >= close_deadline {
            return ClosingEvidence {
                link_closed: false,
                buffered_closed: false,
                detail: format!(
                    "close evidence for stream {stream_id} exceeded the {} ms C-R5 window during media bridge shutdown (bridge_ok={bridge_ok}); quarantine required",
                    CLOSE_EVIDENCE_WINDOW.as_millis()
                ),
            };
        }
        let inventory = match self.inventory_until(close_deadline) {
            Ok(inventory) => inventory,
            Err(error) => {
                return incomplete_close_evidence(
                    stream_id,
                    "graph inventory",
                    bridge_ok,
                    &error.detail,
                )
            }
        };
        if Instant::now() >= close_deadline {
            return ClosingEvidence {
                link_closed: false,
                buffered_closed: false,
                detail: format!(
                    "close evidence for stream {stream_id} exceeded the {} ms C-R5 window during graph inventory (bridge_ok={bridge_ok}); quarantine required",
                    CLOSE_EVIDENCE_WINDOW.as_millis()
                ),
            };
        }
        let node_id = inventory
            .managed_nodes
            .iter()
            .find(|node| {
                known_node_id == Some(node.node_id)
                    || node.node_name == stream_node_name
                    || node.stream_id.as_deref() == Some(sanitize_token(stream_id).as_str())
            })
            .map(|node| node.node_id);
        let Some(node_id) = node_id else {
            if Instant::now() >= close_deadline {
                return ClosingEvidence {
                    link_closed: false,
                    buffered_closed: false,
                    detail: format!(
                        "close evidence for stream {stream_id} exceeded the {} ms C-R5 window before graph readback (bridge_ok={bridge_ok}); quarantine required",
                        CLOSE_EVIDENCE_WINDOW.as_millis()
                    ),
                };
            }
            return ClosingEvidence {
                link_closed: had_stream,
                buffered_closed: bridge_ok,
                detail: if bridge_ok {
                    format!(
                        "no managed system graph media node remains for stream {stream_id}; had_stream={had_stream} buffered_closed=true"
                    )
                } else {
                    format!(
                        "no managed system graph media node remains for stream {stream_id}; had_stream={had_stream} buffered_closed=false; media bridge close evidence incomplete; quarantine required"
                    )
                },
            };
        };
        let links: Vec<LinkInfo> = inventory
            .links
            .iter()
            .filter(|link| link.output_node_id == node_id || link.input_node_id == node_id)
            .cloned()
            .collect();
        let mut failures = Vec::new();
        for link in &links {
            let args = vec!["-d".to_string(), link.link_id.to_string()];
            match self.run_program_until(&self.tools.pw_link, &args, close_deadline) {
                Ok(output) if output.exit_code == 0 => {}
                Ok(output) => failures.push(format!(
                    "pw-link -d {} exited {}: {}",
                    link.link_id,
                    output.exit_code,
                    trim_detail(&output.stderr)
                )),
                Err(error) => {
                    return incomplete_close_evidence(
                        stream_id,
                        "link removal",
                        bridge_ok,
                        &error.detail,
                    )
                }
            }
            if Instant::now() >= close_deadline {
                return ClosingEvidence {
                    link_closed: false,
                    buffered_closed: false,
                    detail: format!(
                        "close evidence for stream {stream_id} exceeded the {} ms C-R5 window during link removal (bridge_ok={bridge_ok}); quarantine required",
                        CLOSE_EVIDENCE_WINDOW.as_millis()
                    ),
                };
            }
        }
        let destroy_args = vec!["destroy".to_string(), node_id.to_string()];
        match self.run_program_until(&self.tools.pw_cli, &destroy_args, close_deadline) {
            Ok(output) if output.exit_code == 0 => {}
            Ok(output) => failures.push(format!(
                "pw-cli destroy {node_id} exited {}: {}",
                output.exit_code,
                trim_detail(&output.stderr)
            )),
            Err(error) => {
                return incomplete_close_evidence(
                    stream_id,
                    "managed node destroy",
                    bridge_ok,
                    &error.detail,
                )
            }
        }
        if Instant::now() >= close_deadline {
            return ClosingEvidence {
                link_closed: false,
                buffered_closed: false,
                detail: format!(
                    "close evidence for stream {stream_id} exceeded the {} ms C-R5 window during managed node destroy (bridge_ok={bridge_ok}); quarantine required",
                    CLOSE_EVIDENCE_WINDOW.as_millis()
                ),
            };
        }
        let confirmed = match self.inventory_until(close_deadline) {
            Ok(confirmed) => confirmed,
            Err(error) => {
                return incomplete_close_evidence(
                    stream_id,
                    "final graph readback",
                    bridge_ok,
                    &error.detail,
                )
            }
        };
        if Instant::now() >= close_deadline {
            return ClosingEvidence {
                link_closed: false,
                buffered_closed: false,
                detail: format!(
                    "close evidence for stream {stream_id} exceeded the {} ms C-R5 window during final graph readback (bridge_ok={bridge_ok}); quarantine required",
                    CLOSE_EVIDENCE_WINDOW.as_millis()
                ),
            };
        }
        let node_absent = !confirmed.node_names.contains_key(&node_id);
        let links_absent = confirmed
            .links
            .iter()
            .all(|link| link.output_node_id != node_id && link.input_node_id != node_id);
        let link_closed = node_absent && links_absent;
        let mut detail = if link_closed {
            if bridge_ok {
                format!(
                    "pw-dump verified managed node {stream_node_name} (id {node_id}) and its links are closed; confined media channel closed"
                )
            } else {
                format!(
                    "pw-dump verified managed node {stream_node_name} (id {node_id}) and its links are closed; media bridge did not prove endpoint, child and pump shutdown before the deadline; quarantine required"
                )
            }
        } else {
            format!(
                "pw-dump still observes managed node {stream_node_name} (id {node_id}) or its links; quarantine required"
            )
        };
        if !failures.is_empty() {
            detail.push_str("; ");
            detail.push_str(&failures.join("; "));
        }
        ClosingEvidence {
            link_closed,
            buffered_closed: bridge_ok,
            detail,
        }
    }
}

impl Default for SystemBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl AudioGraphBackend for SystemBackend {
    fn install_media_submit_gate(&self, gate: Option<MediaSubmitGate>) {
        SystemBackend::install_media_submit_gate(self, gate);
    }

    fn read_graph(&self) -> Result<GraphSnapshot, BackendError> {
        Ok(self.inventory()?.graph)
    }

    fn read_graph_until(&self, deadline: Instant) -> Result<GraphSnapshot, BackendError> {
        Ok(self.inventory_until(deadline)?.graph)
    }

    fn open_stream(
        &self,
        stream_id: &str,
        endpoint: &Ref,
        category: StreamCategory,
    ) -> Result<GraphHandle, BackendError> {
        {
            let state = self.state.lock().unwrap();
            if state.streams.contains_key(stream_id) {
                return Err(BackendError::with_code(
                    ERR_CONFLICT,
                    format!("system media stream {stream_id} is already open"),
                ));
            }
        }
        let inventory = self.inventory()?;
        let target = inventory.endpoints.get(&endpoint.id).ok_or_else(|| {
            BackendError::with_code(
                ERR_NOT_AVAILABLE,
                format!(
                    "endpoint {} is not present in the system graph",
                    endpoint.id
                ),
            )
        })?;
        if target.reference != *endpoint {
            return Err(BackendError::with_code(
                ERR_STALE_GENERATION,
                format!("endpoint {} generation is stale", endpoint.id),
            ));
        }
        if !target.is_available {
            return Err(BackendError::with_code(
                ERR_NOT_AVAILABLE,
                format!("endpoint {} is unavailable", endpoint.id),
            ));
        }
        let stream_token = sanitize_token(stream_id);
        let node_name = Self::managed_node_name(stream_id);
        let media_class = match category {
            StreamCategory::Playback => "Stream/Output/Audio",
            StreamCategory::Capture | StreamCategory::Monitor => "Stream/Input/Audio",
        };
        let props = format!(
            "{{ factory.name=support.null-audio-sink node.name={node_name} media.class={media_class} object.linger=true audio.position=[ FL FR ] {MANAGED_NODE_PROP}=true {MANAGED_STREAM_PROP}={stream_token} }}"
        );
        let args = vec!["create-node".to_string(), "adapter".to_string(), props];
        self.run_write(
            &self.tools.pw_cli,
            &args,
            "create confined system media node",
        )?;
        let after = self.inventory()?;
        let created = after
            .managed_nodes
            .iter()
            .find(|node| node.node_name == node_name)
            .ok_or_else(|| {
                BackendError::failed(format!(
                    "created system media node {node_name} was not observed in pw-dump"
                ))
            })?;
        let (client_fd, media_peer) = bounded_socket_pair()?;
        let service_fd = dup_fd(&media_peer)?;
        let node_id = created.node_id;
        let link_id = node_name.clone();
        self.state.lock().unwrap().streams.insert(
            stream_id.to_string(),
            SystemStream {
                node_id,
                node_name: node_name.clone(),
                endpoint: endpoint.clone(),
                binding_endpoint: None,
                category,
                committed: false,
                media_peer: Some(media_peer),
                bridge: None,
            },
        );
        Ok(GraphHandle {
            fd: client_fd,
            service_fd,
            link_id,
            evidence: format!(
                "pw-cli created confined node {node_name} id {node_id}; bounded SOCK_SEQPACKET channel allocated; graph link pending confirm"
            ),
        })
    }

    fn open_stream_for_binding(
        &self,
        stream_id: &str,
        endpoint: &Ref,
        category: StreamCategory,
        public_endpoint: Option<&Ref>,
    ) -> Result<GraphHandle, BackendError> {
        let handle = self.open_stream(stream_id, endpoint, category)?;
        if let Some(public_endpoint) = public_endpoint {
            if let Some(stream) = self.state.lock().unwrap().streams.get_mut(stream_id) {
                stream.binding_endpoint = Some(public_endpoint.clone());
            }
        }
        Ok(handle)
    }

    fn commit_stream(&self, stream_id: &str) -> Result<GraphSwitchResult, BackendError> {
        let record = {
            let state = self.state.lock().unwrap();
            state.streams.get(stream_id).map(|stream| {
                (
                    stream.node_id,
                    stream.node_name.clone(),
                    stream.endpoint.clone(),
                    stream.binding_endpoint.clone(),
                    stream.category,
                )
            })
        };
        let Some((stream_node_id, stream_node_name, endpoint, binding_endpoint, category)) = record
        else {
            return Err(BackendError::failed(format!(
                "no prepared system media node for stream {stream_id}"
            )));
        };
        let inventory = self.inventory()?;
        let target = inventory
            .endpoints
            .get(&endpoint.id)
            .filter(|binding| binding.reference == endpoint && binding.is_available)
            .cloned()
            .ok_or_else(|| {
                BackendError::failed(format!(
                    "route endpoint {} is absent or unavailable in the system graph",
                    endpoint.id
                ))
            })?;
        if inventory
            .node_names
            .get(&stream_node_id)
            .map(|name| name != &stream_node_name)
            .unwrap_or(true)
        {
            return Err(BackendError::failed(format!(
                "confined stream node {stream_node_name} is absent from the system graph before commit"
            )));
        }
        let (output, input) = choose_link_ports(&inventory, category, stream_node_id, &target)?;
        let output_ref = format!("{}:{}", output.node_name, output.name);
        let input_ref = format!("{}:{}", input.node_name, input.name);
        let linked = self.run_program(
            &self.tools.pw_link,
            &[output_ref.clone(), input_ref.clone()],
        )?;
        if linked.exit_code != 0 {
            return Err(BackendError::failed(format!(
                "pw-link {output_ref} {input_ref} failed: {}",
                trim_detail(&linked.stderr)
            )));
        }
        let after_link = self.inventory()?;
        let Some(link) = after_link
            .links
            .iter()
            .find(|link| {
                link_matches(
                    link,
                    output.node_id,
                    output.port_id,
                    input.node_id,
                    input.port_id,
                )
            })
            .cloned()
        else {
            return Err(BackendError::failed(format!(
                "pw-link reported success but link {output_ref} -> {input_ref} is absent from pw-dump"
            )));
        };
        let policy_key = format!(
            "{POLICY_KEY_PREFIX}stream.{}.route",
            sanitize_token(stream_id)
        );
        let policy_value = format!("{}@{}", endpoint.id, endpoint.generation);
        self.metadata_write(&policy_key, &policy_value)?;
        let confirmed = self.inventory()?;
        let policy_ok = confirmed
            .metadata
            .get(&policy_key)
            .and_then(metadata_string)
            .as_deref()
            == Some(policy_value.as_str());
        if !policy_ok {
            return Err(BackendError::failed(format!(
                "policy metadata {policy_key} readback mismatch after media commit"
            )));
        }
        let existing_bridge = self
            .state
            .lock()
            .unwrap()
            .streams
            .get(stream_id)
            .map(|stream| stream.bridge.is_some())
            .unwrap_or(false);
        let bridge_session = if existing_bridge {
            None
        } else {
            let media_peer = {
                let state = self.state.lock().unwrap();
                let stream = state
                    .streams
                    .get(stream_id)
                    .ok_or_else(|| BackendError::failed("prepared media endpoint disappeared"))?;
                dup_fd(
                    stream
                        .media_peer
                        .as_ref()
                        .ok_or_else(|| BackendError::failed("media endpoint unavailable"))?,
                )?
            };
            Some(self.media_bridge.start_with_gate(
                category,
                &stream_node_name,
                &media_peer,
                if category == StreamCategory::Capture {
                    self.submit_gate.lock().unwrap().clone().map(|gate| {
                        let request = MediaSubmitRequest {
                            endpoint: binding_endpoint.unwrap_or(endpoint.clone()),
                            category,
                        };
                        Arc::new(move |fd: RawFd, bytes: &[u8]| gate(&request, fd, bytes))
                            as MediaPumpSubmit
                    })
                } else {
                    None
                },
            )?)
        };
        if let Some(stream) = self.state.lock().unwrap().streams.get_mut(stream_id) {
            if let Some(session) = bridge_session {
                stream.bridge = Some(session);
            }
            stream.committed = true;
        }
        Ok(GraphSwitchResult {
            verified: true,
            link_id: format!("pw-link-{}", link.link_id),
            evidence: format!(
                "pw-link {output_ref} -> {input_ref} (link {}) verified by pw-dump; policy {policy_key}={policy_value} read back; {} media bridge attached to {stream_node_name}",
                link.link_id,
                category.as_str()
            ),
        })
    }

    fn close_stream(&self, stream_id: &str) -> Result<ClosingEvidence, BackendError> {
        self.close_stream_until(stream_id, Instant::now() + CLOSE_EVIDENCE_WINDOW)
    }

    fn close_stream_until(
        &self,
        stream_id: &str,
        close_deadline: Instant,
    ) -> Result<ClosingEvidence, BackendError> {
        let bridge_deadline = bridge_close_deadline(close_deadline);
        let mut record = self.state.lock().unwrap().streams.remove(stream_id);
        let (known_node_id, stream_node_name, had_stream, bridge_ok) = match record.as_mut() {
            Some(stream) => {
                if let Some(peer) = stream.media_peer.as_ref() {
                    // SAFETY: peer is a valid open socket descriptor owned by this record.
                    unsafe {
                        libc::shutdown(peer.as_raw_fd(), libc::SHUT_RDWR);
                    }
                }
                let mut bridge_ok = true;
                if let Some(bridge) = stream.bridge.as_ref() {
                    bridge.begin_shutdown();
                    bridge_ok = bridge.shutdown_until(bridge_deadline);
                }
                (
                    Some(stream.node_id),
                    stream.node_name.clone(),
                    true,
                    bridge_ok,
                )
            }
            None => (None, Self::managed_node_name(stream_id), false, true),
        };
        let evidence = self.collect_close_evidence(
            stream_id,
            known_node_id,
            &stream_node_name,
            had_stream,
            bridge_ok,
            close_deadline,
        );
        if !(evidence.link_closed && evidence.buffered_closed) {
            if let Some(stream) = record {
                self.state
                    .lock()
                    .unwrap()
                    .streams
                    .insert(stream_id.to_string(), stream);
            }
        }
        Ok(evidence)
    }

    fn begin_group_fence(&self, stream_ids: &[String]) {
        let state = self.state.lock().unwrap();
        for stream_id in stream_ids {
            let Some(stream) = state.streams.get(stream_id) else {
                continue;
            };
            if let Some(peer) = stream.media_peer.as_ref() {
                // SAFETY: peer is a valid open socket descriptor owned by this record.
                unsafe {
                    libc::shutdown(peer.as_raw_fd(), libc::SHUT_RDWR);
                }
            }
            if let Some(bridge) = stream.bridge.as_ref() {
                bridge.begin_shutdown();
            }
        }
    }

    fn switch_route(
        &self,
        stream_id: &str,
        endpoint: &Ref,
    ) -> Result<GraphSwitchResult, BackendError> {
        let record = {
            let state = self.state.lock().unwrap();
            state.streams.get(stream_id).map(|stream| {
                (
                    stream.node_id,
                    stream.node_name.clone(),
                    stream.category,
                    stream.committed,
                    stream.endpoint.clone(),
                )
            })
        };
        let Some((stream_node_id, stream_node_name, category, committed, previous_endpoint)) =
            record
        else {
            return Ok(GraphSwitchResult {
                verified: false,
                link_id: String::new(),
                evidence: format!("no committed system graph link for stream {stream_id}"),
            });
        };
        if !committed {
            return Ok(GraphSwitchResult {
                verified: false,
                link_id: String::new(),
                evidence: format!("stream {stream_id} has no committed system graph link"),
            });
        }
        let mut inventory = self.inventory()?;
        let target = inventory
            .endpoints
            .get(&endpoint.id)
            .filter(|binding| binding.reference == *endpoint && binding.is_available)
            .cloned()
            .ok_or_else(|| {
                BackendError::failed(format!(
                    "route target endpoint {} is absent or unavailable in the system graph",
                    endpoint.id
                ))
            })?;
        if inventory
            .node_names
            .get(&stream_node_id)
            .map(|name| name != &stream_node_name)
            .unwrap_or(true)
        {
            return Ok(GraphSwitchResult {
                verified: false,
                link_id: String::new(),
                evidence: format!(
                    "confined stream node {stream_node_name} is absent from the system graph"
                ),
            });
        }
        // Capture route switches seal the affected hardware capture bindings
        // before the first graph mutation. The first mutation runs through the
        // managed change entry; later mutations of the same switch stay direct.
        let (cards, inputs) = match (self.managed_graph_change(), &category) {
            (Some(change), StreamCategory::Capture) => {
                change.verified_bindings()?;
                route_affected_serials(&inventory, Some(&previous_endpoint), endpoint)
            }
            _ => (Vec::new(), Vec::new()),
        };
        let mut pending_change = self.managed_graph_change();
        let old_links: Vec<LinkInfo> = inventory
            .links
            .iter()
            .filter(|link| {
                link.output_node_id == stream_node_id || link.input_node_id == stream_node_id
            })
            .cloned()
            .collect();
        for link in &old_links {
            let args = vec!["-d".to_string(), link.link_id.to_string()];
            let output = self.run_change_aware(
                pending_change.take(),
                &cards,
                &inputs,
                &self.tools.pw_link,
                &args,
            )?;
            if output.exit_code != 0 {
                return Ok(GraphSwitchResult {
                    verified: false,
                    link_id: format!("pw-link-{}", link.link_id),
                    evidence: format!(
                        "failed to disconnect old link {}: {}",
                        link.link_id,
                        trim_detail(&output.stderr)
                    ),
                });
            }
        }
        inventory = self.inventory()?;
        let leftover = inventory
            .links
            .iter()
            .find(|link| {
                link.output_node_id == stream_node_id || link.input_node_id == stream_node_id
            })
            .cloned();
        if let Some(link) = leftover {
            return Ok(GraphSwitchResult {
                verified: false,
                link_id: format!("pw-link-{}", link.link_id),
                evidence: format!(
                    "old link {} still present in pw-dump after disconnect; refusing to create a new link",
                    link.link_id
                ),
            });
        }
        let (output_port, input_port) =
            match choose_link_ports(&inventory, category, stream_node_id, &target) {
                Ok(ports) => ports,
                Err(error) => {
                    return Ok(GraphSwitchResult {
                        verified: false,
                        link_id: String::new(),
                        evidence: error.detail,
                    })
                }
            };
        let output_ref = format!("{}:{}", output_port.node_name, output_port.name);
        let input_ref = format!("{}:{}", input_port.node_name, input_port.name);
        let linked = self.run_change_aware(
            pending_change.take(),
            &cards,
            &inputs,
            &self.tools.pw_link,
            &[output_ref.clone(), input_ref.clone()],
        )?;
        if linked.exit_code != 0 {
            return Ok(GraphSwitchResult {
                verified: false,
                link_id: String::new(),
                evidence: format!(
                    "pw-link {output_ref} -> {input_ref} failed: {}",
                    trim_detail(&linked.stderr)
                ),
            });
        }
        inventory = self.inventory()?;
        let Some(link) = inventory
            .links
            .iter()
            .find(|link| {
                link_matches(
                    link,
                    output_port.node_id,
                    output_port.port_id,
                    input_port.node_id,
                    input_port.port_id,
                )
            })
            .cloned()
        else {
            return Ok(GraphSwitchResult {
                verified: false,
                link_id: String::new(),
                evidence: format!(
                    "new link {output_ref} -> {input_ref} was not observed in pw-dump"
                ),
            });
        };
        let policy_key = format!(
            "{POLICY_KEY_PREFIX}stream.{}.route",
            sanitize_token(stream_id)
        );
        let policy_value = format!("{}@{}", endpoint.id, endpoint.generation);
        if let Err(error) = self.metadata_write(&policy_key, &policy_value) {
            return Ok(GraphSwitchResult {
                verified: false,
                link_id: format!("pw-link-{}", link.link_id),
                evidence: format!(
                    "graph link switched to {output_ref} -> {input_ref} but policy metadata write failed: {}",
                    error.detail
                ),
            });
        }
        let confirmed = self.inventory()?;
        let link_ok = confirmed.links.iter().any(|item| {
            link_matches(
                item,
                output_port.node_id,
                output_port.port_id,
                input_port.node_id,
                input_port.port_id,
            )
        });
        let policy_ok = confirmed
            .metadata
            .get(&policy_key)
            .and_then(metadata_string)
            .as_deref()
            == Some(policy_value.as_str());
        if !link_ok || !policy_ok {
            return Ok(GraphSwitchResult {
                verified: false,
                link_id: format!("pw-link-{}", link.link_id),
                evidence: format!(
                    "route switch {output_ref} -> {input_ref} readback incomplete: link_ok={link_ok} policy_ok={policy_ok}"
                ),
            });
        }
        if let Some(stream) = self.state.lock().unwrap().streams.get_mut(stream_id) {
            stream.endpoint = endpoint.clone();
        }
        Ok(GraphSwitchResult {
            verified: true,
            link_id: format!("pw-link-{}", link.link_id),
            evidence: format!(
                "pw-dump confirmed switched link {output_ref} -> {input_ref} (link {}) and policy {policy_key}={policy_value}",
                link.link_id
            ),
        })
    }

    fn set_session_default(
        &self,
        route_id: &str,
        direction: Direction,
        endpoint: &Ref,
    ) -> Result<GraphSwitchResult, BackendError> {
        let inventory = self.inventory()?;
        let target = inventory
            .endpoints
            .get(&endpoint.id)
            .filter(|binding| binding.reference == *endpoint && binding.is_available)
            .cloned()
            .ok_or_else(|| {
                BackendError::failed(format!(
                    "session default target {} is absent or unavailable in the system graph",
                    endpoint.id
                ))
            })?;
        let key = format!(
            "{POLICY_KEY_PREFIX}route.{}.{}",
            sanitize_token(route_id),
            direction.as_str()
        );
        let value = format!("{}@{}", endpoint.id, endpoint.generation);
        match self.managed_graph_change() {
            Some(change) => {
                change.verified_bindings()?;
                let (cards, inputs) = if direction == Direction::Capture {
                    route_affected_serials(&inventory, None, endpoint)
                } else {
                    (Vec::new(), Vec::new())
                };
                let args = vec![
                    "-n".to_string(),
                    POLICY_METADATA_NAME.to_string(),
                    "0".to_string(),
                    key.clone(),
                    value.clone(),
                    "s".to_string(),
                ];
                self.run_change_aware(
                    Some(change),
                    &cards,
                    &inputs,
                    &self.tools.pw_metadata,
                    &args,
                )?;
            }
            None => self.metadata_write(&key, &value)?,
        }
        let confirmed = self.inventory()?;
        let readback = confirmed.metadata.get(&key).and_then(metadata_string);
        let target_still = confirmed
            .endpoints
            .get(&endpoint.id)
            .map(|binding| binding.reference == *endpoint && binding.is_available)
            .unwrap_or(false);
        let link_id = format!("session-default-{route_id}-{}", direction.as_str());
        if readback.as_deref() != Some(value.as_str()) || !target_still {
            return Ok(GraphSwitchResult {
                verified: false,
                link_id,
                evidence: format!(
                    "session default policy {key} readback did not confirm endpoint {} (target_still={target_still})",
                    endpoint.id
                ),
            });
        }
        Ok(GraphSwitchResult {
            verified: true,
            link_id,
            evidence: format!(
                "pw-metadata settings {key}={value} verified by pw-dump for node {:?}",
                target.node_id
            ),
        })
    }

    fn set_hardware_level(
        &self,
        control: &Ref,
        value: Json,
    ) -> Result<HardwareControl, BackendError> {
        let payload = value.as_object().ok_or_else(|| {
            BackendError::with_code(
                ERR_INVALID_ARGUMENT,
                "hardware level payload must be an object",
            )
        })?;
        let percent = payload.get("percent").and_then(json_u64);
        let muted = payload.get("muted").and_then(json_bool);
        if percent.is_some() == muted.is_some() {
            return Err(BackendError::with_code(
                ERR_INVALID_ARGUMENT,
                "hardware level requires exactly one of percent or muted",
            ));
        }
        let requested_percent = match percent {
            Some(value) => Some(
                u8::try_from(value)
                    .ok()
                    .filter(|item| *item <= 100)
                    .ok_or_else(|| {
                        BackendError::with_code(
                            ERR_INVALID_ARGUMENT,
                            "hardware percent must be 0..=100",
                        )
                    })?,
            ),
            None => None,
        };
        let inventory = self.inventory()?;
        let binding = inventory
            .controls
            .get(&control.id)
            .filter(|binding| binding.reference == *control)
            .cloned()
            .ok_or_else(|| {
                BackendError::with_code(
                    ERR_STALE_GENERATION,
                    format!(
                        "hardware control {} is not present in the system graph",
                        control.id
                    ),
                )
            })?;
        let props = if let Some(percent) = requested_percent {
            serde_json::json!({"volume": f64::from(percent) / 100.0, "mute": false})
        } else {
            serde_json::json!({"mute": muted.unwrap_or(false)})
        };
        let args = vec![
            "set-param".to_string(),
            binding.node_id.to_string(),
            "Props".to_string(),
            props.to_string(),
        ];
        self.run_write(&self.tools.pw_cli, &args, "set PipeWire hardware level")?;
        let confirmed = self.inventory()?;
        let actual = confirmed
            .controls
            .get(&control.id)
            .filter(|item| item.reference.generation == binding.reference.generation)
            .cloned()
            .ok_or_else(|| {
                BackendError::failed(format!(
                    "hardware control {} disappeared or changed generation after write",
                    control.id
                ))
            })?;
        let matched = match (requested_percent, muted) {
            (Some(percent), _) => actual.percent == percent && !actual.muted,
            (_, Some(muted)) => actual.muted == muted,
            _ => false,
        };
        if !matched {
            return Err(BackendError::failed(format!(
                "hardware level readback mismatch for {}: requested percent={:?} muted={:?}, observed percent={} muted={}",
                control.id, requested_percent, muted, actual.percent, actual.muted
            )));
        }
        Ok(HardwareControl {
            reference: binding.reference,
            percent: actual.percent,
            muted: actual.muted,
        })
    }

    fn set_profile(&self, card: &Ref, profile: &Ref) -> Result<GraphSnapshot, BackendError> {
        let inventory = self.inventory()?;
        let device = inventory
            .devices
            .get(&card.id)
            .filter(|binding| binding.card_ref == *card)
            .cloned()
            .ok_or_else(|| {
                BackendError::with_code(
                    ERR_STALE_GENERATION,
                    format!("audio card {} is not present in the system graph", card.id),
                )
            })?;
        let profile_binding = inventory
            .profiles
            .get(&profile.id)
            .filter(|binding| {
                binding.profile_ref == *profile
                    && binding.card_ref == *card
                    && binding.device_id == device.device_id
            })
            .cloned()
            .ok_or_else(|| {
                BackendError::with_code(
                    ERR_NOT_AVAILABLE,
                    format!(
                        "audio profile {} does not belong to card {}",
                        profile.id, card.id
                    ),
                )
            })?;
        let args = vec![
            "set-param".to_string(),
            device.device_id.to_string(),
            "Profile".to_string(),
            serde_json::json!({"index": profile_binding.index}).to_string(),
        ];
        // A managed deployment seals the card and its capture inputs through
        // the real change entry before applying the new Profile. A card with
        // no PipeWire object.serial cannot be sealed, so the switch fails
        // closed instead of changing the profile unproven.
        let (cards, inputs) = match self.managed_graph_change() {
            Some(change) => {
                let record = change.verified_bindings()?;
                let Some(card_serial) = device.serial else {
                    return Err(BackendError::unavailable(format!(
                        "audio card {} has no PipeWire object.serial to seal through the managed change entry",
                        card.id
                    )));
                };
                let mut inputs =
                    ManagedGraphChange::profile_affected_serials(&record, card_serial).1;
                for binding in inventory.endpoints.values() {
                    if binding.kind != StreamCategory::Capture || binding.serial.is_none() {
                        continue;
                    }
                    if binding
                        .card_ref
                        .as_ref()
                        .map(|item| item.id == card.id)
                        .unwrap_or(false)
                        && !inputs.contains(&binding.serial.expect("checked serial"))
                    {
                        inputs.push(binding.serial.expect("checked serial"));
                    }
                }
                inputs.sort_unstable();
                inputs.dedup();
                (vec![card_serial], inputs)
            }
            None => (Vec::new(), Vec::new()),
        };
        self.run_change_aware(
            self.managed_graph_change(),
            &cards,
            &inputs,
            &self.tools.pw_cli,
            &args,
        )?;
        let confirmed = self.inventory()?;
        let observed = confirmed
            .devices
            .get(&card.id)
            .filter(|binding| {
                binding.device_id == device.device_id
                    && binding.card_ref.generation == card.generation
            })
            .and_then(|binding| binding.active_profile_index);
        if observed != Some(profile_binding.index) {
            return Err(BackendError::failed(format!(
                "profile readback mismatch on card {}: expected profile {} (index {}), observed active index {:?}",
                card.id, profile.id, profile_binding.index, observed
            )));
        }
        Ok(confirmed.graph)
    }

    fn set_privacy_block(
        &self,
        endpoint: &Ref,
        blocked: bool,
    ) -> Result<PrivacyGateReadback, BackendError> {
        let inventory = self.inventory()?;
        let binding = inventory
            .endpoints
            .get(&endpoint.id)
            .filter(|binding| {
                binding.reference == *endpoint && binding.kind == StreamCategory::Capture
            })
            .cloned()
            .ok_or_else(|| {
                BackendError::with_code(
                    ERR_STALE_GENERATION,
                    format!(
                        "capture endpoint {} is not present in the system graph",
                        endpoint.id
                    ),
                )
            })?;
        let key = format!("{POLICY_KEY_PREFIX}privacy.{}", endpoint.id);
        let value = if blocked { "blocked" } else { "open" };
        self.metadata_write(&key, value)?;
        let confirmed = self.inventory()?;
        let readback = confirmed.metadata.get(&key).and_then(metadata_string);
        let endpoint_still = confirmed
            .endpoints
            .get(&endpoint.id)
            .map(|item| item.reference == binding.reference)
            .unwrap_or(false);
        if readback.as_deref() != Some(value) || !endpoint_still {
            return Err(BackendError::failed(format!(
                "privacy policy metadata {key} readback mismatch for endpoint {}",
                endpoint.id
            )));
        }
        let physical = confirmed
            .graph
            .capture_endpoints
            .iter()
            .find(|item| item.reference.id == endpoint.id)
            .and_then(|item| item.physical_blocked);
        Ok(PrivacyGateReadback {
            policy_blocked: blocked,
            physical_blocked: physical,
            capture_allowed: !blocked && physical == Some(false),
        })
    }

    fn restart(&self) -> Result<GraphSnapshot, BackendError> {
        self.restart_until(Instant::now() + CLOSE_EVIDENCE_WINDOW)
    }

    fn restart_until(&self, deadline: Instant) -> Result<GraphSnapshot, BackendError> {
        let bridge_deadline = bridge_close_deadline(deadline);
        let mut bridges: Vec<(String, Box<dyn MediaBridgeSession>)> = Vec::new();
        {
            let mut state = self.state.lock().unwrap();
            for (stream_id, stream) in state.streams.iter_mut() {
                if let Some(peer) = stream.media_peer.as_ref() {
                    // SAFETY: peer is a valid open socket descriptor owned by this record.
                    unsafe {
                        libc::shutdown(peer.as_raw_fd(), libc::SHUT_RDWR);
                    }
                }
                if let Some(bridge) = stream.bridge.take() {
                    bridge.begin_shutdown();
                    bridges.push((stream_id.clone(), bridge));
                }
            }
        }
        let mut bridge_failures = Vec::new();
        for (stream_id, bridge) in bridges {
            if !bridge.shutdown_until(bridge_deadline) {
                bridge_failures.push(stream_id.clone());
                let mut state = self.state.lock().unwrap();
                if let Some(stream) = state.streams.get_mut(&stream_id) {
                    stream.bridge = Some(bridge);
                }
            }
        }
        let inventory = self.inventory_until(deadline)?;
        let managed = inventory.managed_nodes;
        let target_ids: BTreeSet<u64> = managed.iter().map(|node| node.node_id).collect();
        let links: Vec<LinkInfo> = inventory
            .links
            .iter()
            .filter(|link| {
                target_ids.contains(&link.output_node_id)
                    || target_ids.contains(&link.input_node_id)
            })
            .cloned()
            .collect();
        for link in &links {
            let args = vec!["-d".to_string(), link.link_id.to_string()];
            let output = self.run_program_until(&self.tools.pw_link, &args, deadline)?;
            if output.exit_code != 0 {
                return Err(BackendError::failed(format!(
                    "failed to disconnect managed link {} during restart: {}",
                    link.link_id,
                    trim_detail(&output.stderr)
                )));
            }
        }
        for node in &managed {
            let args = vec!["destroy".to_string(), node.node_id.to_string()];
            let output = self.run_program_until(&self.tools.pw_cli, &args, deadline)?;
            if output.exit_code != 0 {
                return Err(BackendError::failed(format!(
                    "failed to destroy managed node {} (id {}) during restart: {}",
                    node.node_name,
                    node.node_id,
                    trim_detail(&output.stderr)
                )));
            }
        }
        let confirmed = self.inventory_until(deadline)?;
        if !confirmed.managed_nodes.is_empty() {
            let remaining = confirmed
                .managed_nodes
                .iter()
                .map(|node| format!("{}:{}", node.node_name, node.node_id))
                .collect::<Vec<_>>()
                .join(", ");
            return Err(BackendError::failed(format!(
                "managed PipeWire nodes remained after restart: {remaining}"
            )));
        }
        let remaining_links = confirmed
            .links
            .iter()
            .filter(|link| {
                target_ids.contains(&link.output_node_id)
                    || target_ids.contains(&link.input_node_id)
            })
            .count();
        if remaining_links > 0 {
            return Err(BackendError::failed(format!(
                "{remaining_links} managed PipeWire links remained after restart"
            )));
        }
        if !bridge_failures.is_empty() {
            return Err(BackendError::unavailable(format!(
                "managed media bridge close evidence incomplete for {} during restart; quarantine required",
                bridge_failures.join(", ")
            )));
        }
        self.state.lock().unwrap().streams.clear();
        Ok(confirmed.graph)
    }
}

pub type SharedBackend = std::sync::Arc<dyn AudioGraphBackend>;

#[cfg(test)]
mod bridge_tests {
    use super::*;

    static CLEANUP_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn lock_cleanup_tests() -> std::sync::MutexGuard<'static, ()> {
        CLEANUP_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn failing_cleanup_spawner() -> BridgeCleanupSpawner {
        Arc::new(|_| {
            Err(std::io::Error::other(
                "injected cleanup thread spawn failure",
            ))
        })
    }

    fn counting_failing_spawner(attempts: Arc<AtomicUsize>) -> BridgeCleanupSpawner {
        Arc::new(move |_| {
            attempts.fetch_add(1, Ordering::SeqCst);
            Err(std::io::Error::other(
                "injected cleanup thread spawn failure",
            ))
        })
    }

    fn test_runtime(supervisor: Arc<dyn Fn(&str) + Send + Sync>) -> Arc<BridgeCleanupRuntime> {
        BridgeCleanupRuntime::new(
            Arc::new(|task| {
                std::thread::Builder::new()
                    .name("test-cleanup-driver".into())
                    .spawn(task)
            }),
            supervisor,
        )
    }

    fn silent_runtime() -> Arc<BridgeCleanupRuntime> {
        test_runtime(Arc::new(|_| {}))
    }

    fn test_session(
        child: Option<Child>,
        media_fd: OwnedFd,
        pumps: Vec<std::thread::JoinHandle<()>>,
    ) -> PipeWireBridgeSession {
        test_session_with_spawner(child, media_fd, pumps, default_bridge_cleanup_spawner())
    }

    fn test_session_with_spawner(
        child: Option<Child>,
        media_fd: OwnedFd,
        pumps: Vec<std::thread::JoinHandle<()>>,
        cleanup_spawner: BridgeCleanupSpawner,
    ) -> PipeWireBridgeSession {
        test_session_with_runtime(silent_runtime(), child, media_fd, pumps, cleanup_spawner)
    }

    fn test_session_with_runtime(
        cleanup_runtime: Arc<BridgeCleanupRuntime>,
        child: Option<Child>,
        media_fd: OwnedFd,
        pumps: Vec<std::thread::JoinHandle<()>>,
        cleanup_spawner: BridgeCleanupSpawner,
    ) -> PipeWireBridgeSession {
        PipeWireBridgeSession {
            child: Mutex::new(child),
            stop: Arc::new(AtomicBool::new(false)),
            endpoint_closed: AtomicBool::new(false),
            media_fd,
            pumps: Mutex::new(pumps),
            unresolved: AtomicBool::new(false),
            cleanup: Arc::new(BridgeCleanupTracker::default()),
            cleanup_runtime,
            cleanup_spawner,
        }
    }

    fn assert_process_gone(pid: u32) {
        // SAFETY: signal 0 checks process existence without delivering a signal.
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 {
            panic!("child process {pid} is still alive after bridge cleanup");
        }
        let error = std::io::Error::last_os_error();
        assert_eq!(
            error.raw_os_error(),
            Some(libc::ESRCH),
            "unexpected kill(0) error for {pid}: {error}"
        );
    }

    #[test]
    fn bridge_start_transaction_reaps_child_on_prepare_failure() {
        let _guard = lock_cleanup_tests();
        let child = Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep child");
        let pid = child.id();
        let error = start_bridge_transaction(child, |_| -> Result<(), BackendError> {
            Err(BackendError::failed("injected post-spawn setup failure"))
        })
        .expect_err("prepare failure must fail the start transaction");
        assert_eq!(error.code, "failed");
        assert_process_gone(pid);
    }

    #[test]
    fn bounded_media_channel_queues_media_messages_within_its_bound() {
        let (client, service) = bounded_socket_pair().expect("socket pair");
        let block: Vec<u8> = (0..MEDIA_PUMP_BLOCK_BYTES)
            .map(|index| (index % 251) as u8)
            .collect();
        for segment in block.chunks(MEDIA_MESSAGE_BYTES) {
            // SAFETY: service is an open socket descriptor owned by this test.
            let sent = unsafe {
                libc::send(
                    service.as_raw_fd(),
                    segment.as_ptr().cast(),
                    segment.len(),
                    libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
                )
            };
            assert_eq!(
                sent as usize,
                segment.len(),
                "one media segment must fit a single SEQPACKET message"
            );
        }
        let mut received = Vec::new();
        while received.len() < block.len() {
            let mut buffer = vec![0u8; MEDIA_MESSAGE_BYTES];
            // SAFETY: client is an open socket descriptor owned by this test.
            let count = unsafe {
                libc::recv(
                    client.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            assert!(count > 0, "queued media segments must be readable");
            received.extend_from_slice(&buffer[..count as usize]);
        }
        assert_eq!(
            received, block,
            "a full pw-cat block must arrive intact across bounded media messages"
        );

        let mut effective: libc::c_int = 0;
        let mut size = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: service is the capture sender; effective and size are valid out storage.
        let rc = unsafe {
            libc::getsockopt(
                service.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                std::ptr::addr_of_mut!(effective).cast(),
                &mut size,
            )
        };
        assert_eq!(rc, 0);
        assert!(
            effective as usize > MEDIA_MESSAGE_BYTES,
            "send buffer {effective} cannot carry one media message plus overhead"
        );
        assert!(
            effective as usize <= MEDIA_CHANNEL_SEND_BUFFER_BYTES as usize * 4,
            "send buffer {effective} grew past the bounded channel limit"
        );

        let mut playback: libc::c_int = 0;
        let mut size = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: client is the playback sender; playback and size are valid out storage.
        let rc = unsafe {
            libc::getsockopt(
                client.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                std::ptr::addr_of_mut!(playback).cast(),
                &mut size,
            )
        };
        assert_eq!(rc, 0);
        assert!(
            playback as usize <= MEDIA_PLAYBACK_SEND_BUFFER_BYTES as usize * 4,
            "playback send buffer {playback} was raised past its original limit"
        );
        let oversize = vec![0u8; MEDIA_PUMP_BLOCK_BYTES * 2];
        // SAFETY: client is an open socket descriptor owned by this test.
        let sent = unsafe {
            libc::send(
                client.as_raw_fd(),
                oversize.as_ptr().cast(),
                oversize.len(),
                libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
            )
        };
        assert_eq!(sent, -1, "an oversize playback message must be rejected");
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EMSGSIZE),
            "an oversize playback message must fail with EMSGSIZE, not be truncated"
        );

        let mut queued = 0usize;
        loop {
            // SAFETY: service is an open socket descriptor owned by this test.
            let sent = unsafe {
                libc::send(
                    service.as_raw_fd(),
                    block[..MEDIA_MESSAGE_BYTES].as_ptr().cast(),
                    MEDIA_MESSAGE_BYTES,
                    libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
                )
            };
            if sent < 0 {
                let code = std::io::Error::last_os_error().raw_os_error();
                assert!(
                    code == Some(libc::EAGAIN) || code == Some(libc::EWOULDBLOCK),
                    "unexpected error while filling the bounded media channel: {code:?}"
                );
                break;
            }
            queued += 1;
            assert!(
                queued <= 64,
                "bounded media channel accepted {queued} unread messages"
            );
        }
        assert!(
            queued >= 1,
            "bounded media channel must queue at least one message before refusing"
        );
    }

    #[test]
    fn bridge_shutdown_requires_closed_endpoint_and_joined_pumps() {
        let _guard = lock_cleanup_tests();
        let (left, _right) = bounded_socket_pair().expect("socket pair");
        let panic_pump = std::thread::spawn(|| panic!("injected pump failure"));
        let pump_failed = test_session(None, left, vec![panic_pump]);
        assert!(
            !pump_failed.shutdown(),
            "a panicked pump must not be reported as joined"
        );

        let not_a_socket: OwnedFd = std::fs::File::open("/dev/null")
            .expect("open /dev/null")
            .into();
        let endpoint_failed = test_session(None, not_a_socket, Vec::new());
        assert!(
            !endpoint_failed.shutdown(),
            "a failed endpoint shutdown must not report buffered_closed"
        );
    }

    #[test]
    fn bridge_shutdown_bounds_blocked_pump_and_managed_cleanup_joins_it() {
        let _guard = lock_cleanup_tests();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let (finished_tx, finished_rx) = std::sync::mpsc::channel::<()>();
        let pump = std::thread::spawn(move || {
            let _ = release_rx.recv_timeout(Duration::from_millis(1200));
            let _ = finished_tx.send(());
        });
        let (left, _right) = bounded_socket_pair().expect("socket pair");
        let session = test_session(None, left, vec![pump]);
        let started = Instant::now();
        assert!(
            !session.shutdown(),
            "a blocked pump must not be reported as complete close evidence"
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "shutdown must return inside the C-R5 window, took {elapsed:?}"
        );
        assert!(
            !session.cleanup.is_idle(),
            "the unjoined pump must remain with managed cleanup"
        );
        assert!(
            !session.shutdown(),
            "repeated shutdown must not turn incomplete evidence into success"
        );
        release_tx.send(()).expect("release blocked pump");
        assert!(
            session.cleanup.wait_idle(Duration::from_secs(2)),
            "managed cleanup must join the released pump"
        );
        finished_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("pump must run to completion before cleanup becomes idle");
    }

    #[test]
    fn bridge_shutdown_defers_unreaped_child_to_managed_cleanup_on_deadline() {
        let _guard = lock_cleanup_tests();
        let child = Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep child");
        let pid = child.id();
        let (left, _right) = bounded_socket_pair().expect("socket pair");
        let session = test_session(Some(child), left, Vec::new());
        let started = Instant::now();
        assert!(
            !session.close_until(Instant::now()),
            "an expired deadline must not report child exit evidence"
        );
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "an expired deadline must return without waiting on the child"
        );
        assert!(
            session.cleanup.wait_idle(Duration::from_secs(2)),
            "managed cleanup must reap the unreaped child"
        );
        assert_process_gone(pid);
        assert!(
            !session.shutdown(),
            "failure to reap before the deadline must remain incomplete evidence"
        );
    }

    #[test]
    fn bridge_drop_hands_off_without_waiting_for_pump() {
        let _guard = lock_cleanup_tests();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let pump = std::thread::spawn(move || {
            let _ = release_rx.recv_timeout(Duration::from_millis(1200));
        });
        let (left, _right) = bounded_socket_pair().expect("socket pair");
        let session = test_session(None, left, vec![pump]);
        let cleanup = session.cleanup.clone();
        let started = Instant::now();
        drop(session);
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "Drop must not block on bridge cleanup, took {elapsed:?}"
        );
        assert!(
            !cleanup.is_idle(),
            "Drop must leave unjoined work with managed cleanup"
        );
        release_tx.send(()).expect("release blocked pump");
        assert!(
            cleanup.wait_idle(Duration::from_secs(2)),
            "managed cleanup must join the pump after Drop"
        );
    }

    #[test]
    fn bridge_shutdown_kills_and_reaps_child_with_full_evidence() {
        let _guard = lock_cleanup_tests();
        let child = Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep child");
        let pid = child.id();
        let (left, _right) = bounded_socket_pair().expect("socket pair");
        let session = test_session(Some(child), left, Vec::new());
        assert!(
            session.shutdown(),
            "closed endpoint, reaped child and joined pumps are complete evidence"
        );
        assert_process_gone(pid);
        assert!(
            session.shutdown(),
            "repeated shutdown must not lose already verified evidence"
        );
    }

    #[test]
    fn bridge_drop_with_spawn_failure_keeps_blocked_pump_under_managed_cleanup() {
        let _guard = lock_cleanup_tests();
        let spawn_attempts = Arc::new(AtomicUsize::new(0));
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let pump = std::thread::spawn(move || {
            let _ = release_rx.recv_timeout(Duration::from_millis(1200));
        });
        let (left, _right) = bounded_socket_pair().expect("socket pair");
        let session = test_session_with_spawner(
            None,
            left,
            vec![pump],
            counting_failing_spawner(spawn_attempts.clone()),
        );
        let cleanup = session.cleanup.clone();
        let started = Instant::now();
        drop(session);
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "Drop with failed cleanup spawn must stay bounded, took {elapsed:?}"
        );
        assert!(
            !cleanup.is_idle(),
            "unjoined pump must remain under managed cleanup when spawn fails"
        );
        let retry_deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if spawn_attempts.load(Ordering::SeqCst) >= 2 {
                break;
            }
            assert!(
                Instant::now() < retry_deadline,
                "managed cleanup driver must retry failed spawns and retain the job without new media traffic"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        release_tx.send(()).expect("release blocked pump");
        assert!(
            cleanup.wait_idle(Duration::from_secs(2)),
            "managed cleanup driver must join the retained pump without new media traffic"
        );
    }

    #[test]
    fn bridge_start_failure_with_spawn_failure_is_bounded_and_reaps_child() {
        let _guard = lock_cleanup_tests();
        let child = Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep child");
        let pid = child.id();
        let started = Instant::now();
        let runtime = silent_runtime();
        let error = start_bridge_transaction_with_reaper(
            child,
            |_| -> Result<(), BackendError> {
                Err(BackendError::failed("injected post-spawn setup failure"))
            },
            |_| false,
            &runtime,
            &failing_cleanup_spawner(),
        )
        .expect_err("prepare failure must fail the start transaction");
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "start failure handoff with failed cleanup spawn must stay bounded, took {elapsed:?}"
        );
        assert!(
            error.detail.contains("handed to managed cleanup"),
            "start failure must retain cleanup responsibility: {}",
            error.detail
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            // SAFETY: signal 0 checks process existence without delivering a signal.
            let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
            if rc != 0 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "child process {pid} was not reaped after bounded start-failure handoff"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn bridge_cleanup_escalates_permanently_blocked_pump_without_new_traffic() {
        let _guard = lock_cleanup_tests();
        let requests = Arc::new(Mutex::new(Vec::<String>::new()));
        let captured = requests.clone();
        let runtime = test_runtime(Arc::new(move |reason| {
            captured.lock().unwrap().push(reason.to_string());
        }));
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let pump = std::thread::spawn(move || {
            let _ = release_rx.recv();
        });
        let (left, _right) = bounded_socket_pair().expect("socket pair");
        let session = test_session_with_runtime(
            runtime,
            None,
            left,
            vec![pump],
            default_bridge_cleanup_spawner(),
        );
        let cleanup = session.cleanup.clone();
        drop(session);
        let deadline = Instant::now() + Duration::from_secs(4);
        while !cleanup.is_escalated() {
            assert!(
                Instant::now() < deadline,
                "a permanently blocked pump must be handed to supervised disposition"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            !cleanup.is_idle(),
            "escalation must not report the blocked pump as cleaned up"
        );
        let requests = requests.lock().unwrap().clone();
        assert_eq!(
            requests.len(),
            1,
            "the system supervisor stop request must be issued once: {requests:?}"
        );
        assert!(
            requests[0].contains("system supervisor stop"),
            "escalation must name the supervisor stop disposition: {}",
            requests[0]
        );
        release_tx.send(()).expect("release pump for test teardown");
        assert!(
            cleanup.wait_idle(Duration::from_secs(2)),
            "released pump must still finish under managed cleanup after escalation"
        );
    }

    #[test]
    fn bridge_drop_does_not_drain_cleanup_queue_on_caller_thread() {
        let _guard = lock_cleanup_tests();
        let caller = std::thread::current().id();
        let spawned_on_caller = Arc::new(AtomicBool::new(false));
        let attempts = Arc::new(AtomicUsize::new(0));
        let flag = spawned_on_caller.clone();
        let counter = attempts.clone();
        let spawner: BridgeCleanupSpawner = Arc::new(move |_task| {
            counter.fetch_add(1, Ordering::SeqCst);
            if std::thread::current().id() == caller {
                flag.store(true, Ordering::SeqCst);
            }
            Err(std::io::Error::other(
                "injected cleanup thread spawn failure",
            ))
        });
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let pump = std::thread::spawn(move || {
            let _ = release_rx.recv_timeout(Duration::from_millis(1200));
        });
        let (left, _right) = bounded_socket_pair().expect("socket pair");
        let session = test_session_with_spawner(None, left, vec![pump], spawner);
        let cleanup = session.cleanup.clone();
        let started = Instant::now();
        drop(session);
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "Drop must stay inside the C-R5 window, took {:?}",
            started.elapsed()
        );
        let attempt_deadline = Instant::now() + Duration::from_secs(1);
        while attempts.load(Ordering::SeqCst) == 0 {
            assert!(
                Instant::now() < attempt_deadline,
                "managed cleanup driver must attempt cleanup without new media traffic"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            !spawned_on_caller.load(Ordering::SeqCst),
            "Drop must not spawn or drain cleanup backlog on the caller thread"
        );
        release_tx.send(()).expect("release blocked pump");
        assert!(
            cleanup.wait_idle(Duration::from_secs(2)),
            "managed cleanup driver must finish the released pump"
        );
    }

    #[test]
    fn bridge_cleanup_first_coordinator_spawn_failure_recovers_without_new_traffic() {
        let _guard = lock_cleanup_tests();
        let attempts = Arc::new(AtomicUsize::new(0));
        let counter = attempts.clone();
        let runtime = BridgeCleanupRuntime::new(
            Arc::new(move |task| {
                let attempt = counter.fetch_add(1, Ordering::SeqCst);
                if attempt == 0 {
                    return Err(std::io::Error::other(
                        "injected first coordinator spawn failure",
                    ));
                }
                std::thread::Builder::new()
                    .name("test-cleanup-driver".into())
                    .spawn(task)
            }),
            Arc::new(|_| {}),
        );
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let pump = std::thread::spawn(move || {
            let _ = release_rx.recv_timeout(Duration::from_millis(1200));
        });
        let (left, _right) = bounded_socket_pair().expect("socket pair");
        let session = test_session_with_runtime(
            runtime.clone(),
            None,
            left,
            vec![pump],
            default_bridge_cleanup_spawner(),
        );
        let cleanup = session.cleanup.clone();
        let started = Instant::now();
        drop(session);
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "Drop must stay bounded when the first coordinator spawn fails"
        );
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "the first spawn attempt must have failed"
        );
        assert!(
            !cleanup.is_idle(),
            "failed coordinator startup must retain ownership of the pump"
        );

        // No new media traffic is created: this is the continuous driver tick
        // that production wiring invokes every interval.
        assert!(
            runtime.ensure_coordinator(),
            "a later coordinator startup tick must recover after spawn failure"
        );
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        release_tx.send(()).expect("release blocked pump");
        assert!(
            cleanup.wait_idle(Duration::from_secs(2)),
            "recovered coordinator must join the retained pump without new media traffic"
        );
        assert!(
            runtime.ensure_coordinator(),
            "started coordinator must stay idempotent"
        );
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn bridge_drop_is_independent_of_blocked_coordinator_and_backlog() {
        let _guard = lock_cleanup_tests();
        let runtime = silent_runtime();
        let first_spawn = Arc::new(AtomicBool::new(true));
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = Mutex::new(release_rx);
        let blocking_spawner: BridgeCleanupSpawner = Arc::new(move |_task| {
            if first_spawn.swap(false, Ordering::SeqCst) {
                let _ = entered_tx.send(());
                let _ = release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(1));
            }
            Err(std::io::Error::other(
                "injected blocked coordinator worker spawn",
            ))
        });

        let mut release_senders = Vec::new();
        let (first_release_tx, first_release_rx) = std::sync::mpsc::channel::<()>();
        release_senders.push(first_release_tx);
        let first_pump = std::thread::spawn(move || {
            let _ = first_release_rx.recv_timeout(Duration::from_millis(1200));
        });
        let (left, _right) = bounded_socket_pair().expect("socket pair");
        let first = test_session_with_runtime(
            runtime.clone(),
            None,
            left,
            vec![first_pump],
            blocking_spawner,
        );
        let first_cleanup = first.cleanup.clone();
        drop(first);
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("coordinator must block in the injected spawner");

        let mut backlog_cleanups = Vec::new();
        for index in 0..24 {
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            release_senders.push(tx);
            let pump = std::thread::spawn(move || {
                let _ = rx.recv_timeout(Duration::from_millis(1200));
            });
            let (left, _right) = bounded_socket_pair().expect("socket pair");
            let session = test_session_with_runtime(
                runtime.clone(),
                None,
                left,
                vec![pump],
                default_bridge_cleanup_spawner(),
            );
            backlog_cleanups.push(session.cleanup.clone());
            let started = Instant::now();
            drop(session);
            let elapsed = started.elapsed();
            assert!(
                elapsed < Duration::from_millis(100),
                "Drop {index} must be independent of coordinator delay and backlog length, took {elapsed:?}"
            );
        }
        assert!(
            !first_cleanup.is_idle(),
            "the blocked coordinator must not have reported the first job cleaned"
        );

        release_tx.send(()).expect("release blocked coordinator");
        for tx in release_senders {
            let _ = tx.send(());
        }
        assert!(
            first_cleanup.wait_idle(Duration::from_secs(5)),
            "the first retained pump must finish after coordinator recovery"
        );
        for (index, cleanup) in backlog_cleanups.iter().enumerate() {
            assert!(
                cleanup.wait_idle(Duration::from_secs(5)),
                "backlog cleanup {index} must retain and finish its pump"
            );
        }
    }

    #[test]
    fn bridge_cleanup_escalation_reaches_installed_system_supervisor() {
        let _guard = lock_cleanup_tests();
        let supervisor = Arc::new(crate::daemon::SystemSupervisor::new());
        install_supervisor_disposition(supervisor.clone());
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let pump = std::thread::spawn(move || {
            let _ = release_rx.recv();
        });
        let (left, _right) = bounded_socket_pair().expect("socket pair");
        let session = test_session_with_runtime(
            global_bridge_cleanup_runtime(),
            None,
            left,
            vec![pump],
            default_bridge_cleanup_spawner(),
        );
        let cleanup = session.cleanup.clone();
        drop(session);
        let deadline = Instant::now() + Duration::from_secs(4);
        while !cleanup.is_escalated() {
            assert!(
                Instant::now() < deadline,
                "a blocked pump must escalate through the installed supervisor disposition"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            supervisor.stop_requested(),
            "escalation must reach the production system supervisor stop entry"
        );
        let reason = supervisor.stop_reason().expect("supervisor stop reason");
        assert!(
            reason.contains("system supervisor stop"),
            "supervisor stop reason must name the disposition: {reason}"
        );
        assert!(
            !cleanup.is_idle(),
            "supervisor escalation must not report the blocked pump as cleaned"
        );
        release_tx.send(()).expect("release pump for test teardown");
        assert!(
            cleanup.wait_idle(Duration::from_secs(2)),
            "managed cleanup must still finish the pump after escalation"
        );
    }

    #[test]
    fn bridge_cleanup_job_keeps_child_when_try_wait_fails() {
        let _guard = lock_cleanup_tests();
        let child = Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep child");
        let pid = child.id();
        let job = BridgeCleanupJob {
            child: Some(child),
            pumps: Vec::new(),
            shutdown_fd: None,
        };
        let started = Instant::now();
        let retained = cleanup_bridge_job_bounded_with(job, |_| {
            Err(std::io::Error::other("injected try_wait error"))
        })
        .expect("try_wait error must retain the child instead of dropping it");
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "failed wait must stay bounded, took {:?}",
            started.elapsed()
        );
        assert!(
            retained.child.is_some(),
            "a try_wait error must not drop the unreaped child handle"
        );
        let mut retained = Some(retained);
        let deadline = Instant::now() + Duration::from_secs(1);
        while let Some(job) = retained.take() {
            retained = cleanup_bridge_job_bounded(job);
            if retained.is_some() {
                assert!(
                    Instant::now() < deadline,
                    "the real waiter must reap the retained child"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        assert_process_gone(pid);
    }
}

#[cfg(test)]
mod command_runner_tests {
    use super::*;

    #[test]
    fn system_backend_run_program_until_cancels_worker_and_reaps_continuous_child() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "luwe-audiod-bounded-runner-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).expect("create bounded runner temp dir");
        let pid_file = root.join("command.pid");
        let script = root.join("continuous-command");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\necho $$ > {}\nfor i in 1 2 3 4 5 6 7 8; do cat /dev/zero & done\nwait\n",
                pid_file.display()
            ),
        )
        .expect("write continuous command script");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
            .expect("make bounded runner script executable");
        let tools = PipeWireTools {
            pw_dump: script.to_string_lossy().into_owned(),
            pw_cli: "pw-cli".into(),
            pw_link: "pw-link".into(),
            pw_metadata: "pw-metadata".into(),
            pw_cat: "pw-cat".into(),
        };
        let backend = SystemBackend {
            tools,
            runner: Arc::new(ProcessRunner),
            runtime_dir: Some(root.clone()),
            remote: None,
            media_bridge: Arc::new(RecordingMediaBridge::default()),
            recording_bridge: None,
            submit_gate: Mutex::new(None),
            managed_change: None,
            state: Mutex::new(SystemState::default()),
        };
        let started = Instant::now();
        let result = backend.run_program_until(
            &script.to_string_lossy(),
            &[],
            started + Duration::from_millis(150),
        );
        assert!(
            result.is_err(),
            "bounded runner must fail on continuous output: {result:?}"
        );
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "outer close timeout must return promptly, took {:?}",
            started.elapsed()
        );
        let pid: i32 = std::fs::read_to_string(&pid_file)
            .expect("continuous command must record its pid")
            .trim()
            .parse()
            .expect("valid pid");
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            // SAFETY: signal 0 checks process existence without delivering a signal.
            let rc = unsafe { libc::kill(pid, 0) };
            if rc != 0 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "outer timeout must cancel the worker and reap child {pid}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn process_runner_run_until_kills_stuck_command_at_deadline() {
        let pid_file = std::env::temp_dir().join(format!(
            "luwe-audiod-stuck-command-{}-{}.pid",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let runner = ProcessRunner;
        let script = format!("echo $$ > {}; exec sleep 30", pid_file.to_string_lossy());
        let started = Instant::now();
        let result = runner.run_until(
            "/bin/sh",
            &["-c".to_string(), script],
            &BTreeMap::new(),
            started + Duration::from_millis(150),
        );
        let elapsed = started.elapsed();
        assert!(
            result.is_err(),
            "stuck command must return a timeout error: {result:?}"
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "stuck command must be bounded by the deadline, took {elapsed:?}"
        );
        let pid: i32 = std::fs::read_to_string(&pid_file)
            .expect("stuck command must record its pid")
            .trim()
            .parse()
            .expect("valid pid");
        let reap_deadline = Instant::now() + Duration::from_secs(2);
        loop {
            // SAFETY: signal 0 checks process existence without delivering a signal.
            let rc = unsafe { libc::kill(pid, 0) };
            if rc != 0 {
                break;
            }
            assert!(
                Instant::now() < reap_deadline,
                "stuck command {pid} was not killed and reaped at the deadline"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = std::fs::remove_file(&pid_file);
    }

    #[test]
    fn process_runner_run_until_bounds_continuous_output_and_reaps_child() {
        let pid_file = std::env::temp_dir().join(format!(
            "luwe-audiod-continuous-output-{}-{}.pid",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let runner = ProcessRunner;
        let script = format!(
            "echo $$ > {}; for i in 1 2 3 4 5 6 7 8; do cat /dev/zero & done; wait",
            pid_file.to_string_lossy()
        );
        let started = Instant::now();
        let result = runner.run_until(
            "/bin/sh",
            &["-c".to_string(), script],
            &BTreeMap::new(),
            started + Duration::from_millis(150),
        );
        let elapsed = started.elapsed();
        assert!(
            result.is_err(),
            "continuous output must fail instead of starving the deadline: {result:?}"
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "continuous output must be bounded by the deadline, took {elapsed:?}"
        );
        let pid: i32 = std::fs::read_to_string(&pid_file)
            .expect("continuous output command must record its pid")
            .trim()
            .parse()
            .expect("valid pid");
        // SAFETY: signal 0 checks process existence without delivering a signal.
        let rc = unsafe { libc::kill(pid, 0) };
        if rc == 0 {
            panic!("continuous output process {pid} is still alive after the runner returned");
        }
        let error = std::io::Error::last_os_error();
        assert_eq!(
            error.raw_os_error(),
            Some(libc::ESRCH),
            "unexpected kill(0) error for {pid}: {error}"
        );
        let _ = std::fs::remove_file(&pid_file);
    }

    #[test]
    fn process_runner_run_until_cancellation_stops_worker_and_reaps_child() {
        let pid_file = std::env::temp_dir().join(format!(
            "luwe-audiod-cancelled-command-{}-{}.pid",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let script = format!("echo $$ > {}; exec sleep 30", pid_file.to_string_lossy());
        let cancelled = Arc::new(AtomicBool::new(false));
        let worker_cancelled = cancelled.clone();
        let worker = std::thread::spawn(move || {
            ProcessRunner.run_until_cancellable(
                "/bin/sh",
                &["-c".to_string(), script],
                &BTreeMap::new(),
                Instant::now() + Duration::from_secs(30),
                &worker_cancelled,
            )
        });
        let pid_deadline = Instant::now() + Duration::from_secs(2);
        while !pid_file.exists() {
            assert!(
                Instant::now() < pid_deadline,
                "cancelled command must start before cancellation"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let started = Instant::now();
        cancelled.store(true, Ordering::SeqCst);
        let result = worker
            .join()
            .expect("cancelled runner thread must exit")
            .expect_err("cancelled command must return an error");
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "cancelled runner must exit promptly, took {:?}",
            started.elapsed()
        );
        assert!(
            result.detail.contains("deadline") || result.detail.contains("cancel"),
            "unexpected cancellation error: {}",
            result.detail
        );
        let pid: i32 = std::fs::read_to_string(&pid_file)
            .expect("cancelled command must record its pid")
            .trim()
            .parse()
            .expect("valid pid");
        // SAFETY: signal 0 checks process existence without delivering a signal.
        let rc = unsafe { libc::kill(pid, 0) };
        if rc == 0 {
            panic!("cancelled command process {pid} is still alive after runner exit");
        }
        let _ = std::fs::remove_file(&pid_file);
    }
}

#[cfg(test)]
mod managed_reap_tests {
    use super::*;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum FakeWait {
        Pending,
        Error,
        Finished,
    }

    struct FakeReapState {
        wait: FakeWait,
        terminate_calls: usize,
    }

    struct FakeManagedProcess {
        id: u32,
        state: Arc<Mutex<FakeReapState>>,
        dropped: Arc<AtomicBool>,
    }

    impl ManagedProcess for FakeManagedProcess {
        fn id(&self) -> u32 {
            self.id
        }

        fn terminate(&mut self) {
            self.state.lock().unwrap().terminate_calls += 1;
        }

        fn try_wait_owned(&mut self) -> std::io::Result<Option<()>> {
            match self.state.lock().unwrap().wait {
                FakeWait::Pending => Ok(None),
                FakeWait::Error => Err(std::io::Error::other("injected try_wait error")),
                FakeWait::Finished => Ok(Some(())),
            }
        }
    }

    impl Drop for FakeManagedProcess {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn unreaped_process_is_handed_to_managed_reaper_without_extending_close_deadline() {
        for initial in [FakeWait::Pending, FakeWait::Error] {
            let state = Arc::new(Mutex::new(FakeReapState {
                wait: initial,
                terminate_calls: 0,
            }));
            let dropped = Arc::new(AtomicBool::new(false));
            let process = FakeManagedProcess {
                id: 4242,
                state: state.clone(),
                dropped: dropped.clone(),
            };
            let reasons = Arc::new(Mutex::new(Vec::<String>::new()));
            let captured = reasons.clone();
            let reaper = ManagedReaper::new(
                Duration::from_millis(40),
                Arc::new(move |reason| captured.lock().unwrap().push(reason.to_string())),
            );
            let started = Instant::now();
            let tracker = terminate_and_reap_managed(process, Duration::from_millis(80), &reaper)
                .expect("unfinished or failed reap must be handed to the managed reaper");
            let elapsed = started.elapsed();
            assert!(
                elapsed < Duration::from_millis(300),
                "managed handoff ({initial:?}) must not extend the close deadline, took {elapsed:?}"
            );
            assert!(
                state.lock().unwrap().terminate_calls >= 1,
                "the process group must be terminated before handoff"
            );
            assert!(
                !dropped.load(Ordering::SeqCst),
                "an unreaped process handle must not be dropped before managed handoff"
            );
            assert!(
                tracker.is_owned(),
                "managed reaper must own the unreaped process"
            );
            assert!(!tracker.is_finished());
            assert_eq!(reaper.handed_off_count(), 1);
            assert!(
                !dropped.load(Ordering::SeqCst),
                "handoff must preserve the child handle"
            );

            state.lock().unwrap().wait = FakeWait::Error;
            reaper.drive_once();
            assert!(tracker.is_owned());
            std::thread::sleep(Duration::from_millis(55));
            state.lock().unwrap().wait = FakeWait::Error;
            reaper.drive_once();
            assert!(
                tracker.is_escalated(),
                "persistent reap failure must escalate to the system supervisor"
            );
            assert!(
                !reasons.lock().unwrap().is_empty(),
                "managed reaper must dispatch a supervisor stop request"
            );
            assert!(
                tracker.is_owned() && !dropped.load(Ordering::SeqCst),
                "escalation must keep the unreaped process under managed ownership"
            );

            state.lock().unwrap().wait = FakeWait::Finished;
            std::thread::sleep(Duration::from_millis(15));
            reaper.drive_once();
            assert!(
                tracker.is_finished(),
                "managed reaper must finalize the process only after a confirmed reap"
            );
            assert!(!tracker.is_owned());
            assert!(
                dropped.load(Ordering::SeqCst),
                "the process handle must be dropped after confirmed reaping"
            );
            assert_eq!(reaper.handed_off_count(), 0);
        }
    }
}

#[cfg(test)]
mod managed_route_change_tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    const ENTRY: &str = "/usr/bin/luwe-audio-graph-change";

    fn route_test_root(name: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("managed-route-tests")
            .join(format!(
                "{name}-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::SeqCst)
            ));
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    fn route_graph() -> Vec<Json> {
        vec![
            json!({
                "id": 1,
                "type": "PipeWire:Interface:Metadata",
                "props": {"metadata.name": "settings", "object.serial": 1},
                "metadata": []
            }),
            json!({
                "id": 10,
                "type": "PipeWire:Interface:Device",
                "info": {
                    "props": {
                        "media.class": "Audio/Device",
                        "device.api": "alsa",
                        "device.sysfs.path": "/devices/pci0000:00/0000:00:04.0/sound/card0",
                        "api.alsa.card": 0,
                        "api.alsa.path": "hw:0",
                        "object.serial": 100
                    },
                    "params": {
                        "EnumProfile": [{"index": 1, "name": "output:analog-stereo"}],
                        "Profile": [{"index": 1, "name": "output:analog-stereo", "save": false}]
                    }
                }
            }),
            json!({
                "id": 21,
                "type": "PipeWire:Interface:Node",
                "info": {
                    "state": "running",
                    "props": {
                        "media.class": "Audio/Source",
                        "device.class": "sound",
                        "device.api": "alsa",
                        "device.id": 10,
                        "object.serial": 200,
                        "alsa.card": 0,
                        "alsa.device": 0,
                        "api.alsa.pcm.card": 0,
                        "api.alsa.pcm.stream": "capture",
                        "api.alsa.path": "front:0",
                        "device.profile.name": "analog-stereo",
                        "card.profile.device": 0,
                        "object.path": "alsa:acp:Intel:0:capture",
                        "node.name": "alsa_input.pci0.analog-stereo"
                    },
                    "params": {"Props": [{"volume": 0.5, "mute": false}]}
                }
            }),
            json!({
                "id": 31,
                "type": "PipeWire:Interface:Port",
                "info": {"props": {"node.id": 21, "port.id": 1, "port.name": "capture_FL", "port.direction": "out"}}
            }),
            json!({
                "id": 50,
                "type": "PipeWire:Interface:Node",
                "info": {
                    "state": "running",
                    "props": {
                        "media.class": "Stream/Input/Audio",
                        "node.name": "luwe-stream-s1",
                        "object.serial": 500,
                        "luwe.audiod.managed": true,
                        "luwe.audiod.stream": "s1"
                    }
                }
            }),
            json!({
                "id": 32,
                "type": "PipeWire:Interface:Port",
                "info": {"props": {"node.id": 50, "port.id": 2, "port.name": "input_FL", "port.direction": "in"}}
            }),
        ]
    }

    struct RouteState {
        objects: Vec<Json>,
        events: Vec<String>,
    }

    struct RouteRunner {
        state: Mutex<RouteState>,
    }

    impl RouteRunner {
        fn new() -> Self {
            Self {
                state: Mutex::new(RouteState {
                    objects: route_graph(),
                    events: Vec::new(),
                }),
            }
        }

        fn events(&self) -> Vec<String> {
            self.state.lock().unwrap().events.clone()
        }
    }

    fn node_id(objects: &[Json], name: &str) -> Option<u64> {
        objects.iter().find_map(|object| {
            if object.get("type").and_then(Json::as_str) != Some("PipeWire:Interface:Node") {
                return None;
            }
            let actual = object
                .pointer("/info/props/node.name")
                .and_then(Json::as_str)?;
            (actual == name).then(|| object.get("id").and_then(Json::as_u64))?
        })
    }

    fn port_id(objects: &[Json], node: u64, name: &str, direction: &str) -> Option<u64> {
        objects.iter().find_map(|object| {
            if object.get("type").and_then(Json::as_str) != Some("PipeWire:Interface:Port") {
                return None;
            }
            let props = object.pointer("/info/props")?;
            let matches = props.get("node.id").and_then(Json::as_u64) == Some(node)
                && props.get("port.name").and_then(Json::as_str) == Some(name)
                && props.get("port.direction").and_then(Json::as_str) == Some(direction);
            matches.then(|| object.get("id").and_then(Json::as_u64))?
        })
    }

    fn run_apply(state: &mut RouteState, program: &str, args: &[String]) -> CommandOutput {
        match program {
            "pw-link" => {
                if args.first().map(String::as_str) == Some("-d") {
                    let link_id = args.get(1).and_then(|value| value.parse::<u64>().ok());
                    state.objects.retain(|object| {
                        !(object.get("type").and_then(Json::as_str)
                            == Some("PipeWire:Interface:Link")
                            && Some(object.get("id").and_then(Json::as_u64).unwrap_or(0))
                                == link_id)
                    });
                    return CommandOutput {
                        exit_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    };
                }
                let (output_node, output_port) = args[0].split_once(':').unwrap_or(("", ""));
                let (input_node, input_port) = args[1].split_once(':').unwrap_or(("", ""));
                let (Some(output_node_id), Some(input_node_id)) = (
                    node_id(&state.objects, output_node),
                    node_id(&state.objects, input_node),
                ) else {
                    return CommandOutput {
                        exit_code: 1,
                        stdout: String::new(),
                        stderr: "unknown node".into(),
                    };
                };
                let (Some(output_port_id), Some(input_port_id)) = (
                    port_id(&state.objects, output_node_id, output_port, "out"),
                    port_id(&state.objects, input_node_id, input_port, "in"),
                ) else {
                    return CommandOutput {
                        exit_code: 1,
                        stdout: String::new(),
                        stderr: "unknown port".into(),
                    };
                };
                state.objects.push(json!({
                    "id": 90,
                    "type": "PipeWire:Interface:Link",
                    "info": {
                        "output-node-id": output_node_id,
                        "output-port-id": output_port_id,
                        "input-node-id": input_node_id,
                        "input-port-id": input_port_id,
                        "state": "active"
                    }
                }));
                CommandOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                }
            }
            "pw-metadata" => {
                let key = args.get(3).cloned().unwrap_or_default();
                let value = args.get(4).cloned().unwrap_or_default();
                if let Some(metadata) = state.objects.iter_mut().find(|object| {
                    object.get("type").and_then(Json::as_str) == Some("PipeWire:Interface:Metadata")
                }) {
                    let entries = metadata["metadata"].as_array_mut().unwrap();
                    entries.retain(|entry| {
                        entry.get("key").and_then(Json::as_str) != Some(key.as_str())
                    });
                    entries.push(
                        json!({"id": 1, "key": key, "value": value, "type": "Spa:String:JSON"}),
                    );
                }
                CommandOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                }
            }
            _ => CommandOutput {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            },
        }
    }

    impl PipeWireCommandRunner for RouteRunner {
        fn run(
            &self,
            program: &str,
            args: &[String],
            _env: &BTreeMap<String, String>,
        ) -> Result<CommandOutput, BackendError> {
            let mut state = self.state.lock().unwrap();
            if program == ENTRY {
                let separator = args.iter().position(|arg| arg == "--").unwrap();
                let cards = args.get(1).cloned().unwrap_or_default();
                let inputs = args.get(3).cloned().unwrap_or_default();
                state
                    .events
                    .push(format!("entry cards={cards} inputs={inputs}"));
                let apply = &args[separator + 1..];
                return Ok(run_apply(&mut state, &apply[0], &apply[1..]));
            }
            match program {
                "pw-dump" => Ok(CommandOutput {
                    exit_code: 0,
                    stdout: serde_json::to_string(&state.objects).unwrap(),
                    stderr: String::new(),
                }),
                "pw-link" | "pw-metadata" => {
                    state
                        .events
                        .push(format!("direct {program} {}", args.join(" ")));
                    Ok(run_apply(&mut state, program, args))
                }
                _ => Ok(CommandOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                }),
            }
        }
    }

    fn write_bindings(path: &Path) {
        let record = json!({
            "v": 1,
            "group_generation": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "registrar_generation": "cccccccccccccccccccccccccccccccc",
            "cards": [{
                "serial": 100,
                "grant": "11111111111111111111111111111111",
                "device_instance": "22222222222222222222222222222222",
                "binding_generation": "44444444444444444444444444444444"
            }],
            "inputs": [{
                "serial": 200,
                "card_serial": 100,
                "actual_input": "33333333333333333333333333333333",
                "binding_generation": "44444444444444444444444444444444"
            }]
        });
        std::fs::write(path, serde_json::to_vec_pretty(&record).unwrap()).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o640)).unwrap();
    }

    fn committed_backend(runner: Arc<RouteRunner>, bindings: &Path) -> SystemBackend {
        let backend = SystemBackend::with_runner(PipeWireTools::commands(), runner, None)
            .with_managed_change(ManagedGraphChange::for_test(ENTRY, bindings, unsafe {
                libc::geteuid()
            }));
        let graph = backend.read_graph().expect("read graph");
        let endpoint = graph.capture_endpoints[0].reference.clone();
        backend.state.lock().unwrap().streams.insert(
            "s1".to_string(),
            SystemStream {
                node_id: 50,
                node_name: "luwe-stream-s1".to_string(),
                endpoint,
                binding_endpoint: None,
                category: StreamCategory::Capture,
                committed: true,
                media_peer: None,
                bridge: None,
            },
        );
        backend
    }

    #[test]
    fn capture_route_switch_seals_before_the_first_link_write() {
        let root = route_test_root("switch-route");
        let bindings = root.join("graph-bindings.json");
        write_bindings(&bindings);
        let runner = Arc::new(RouteRunner::new());
        let backend = committed_backend(runner.clone(), &bindings);
        let graph = backend.read_graph().expect("read graph");
        let endpoint = graph.capture_endpoints[0].reference.clone();

        let result = backend
            .switch_route("s1", &endpoint)
            .expect("managed route switch");
        assert!(
            result.verified,
            "route switch verified: {}",
            result.evidence
        );
        let events = runner.events();
        assert_eq!(events.len(), 2, "events: {events:?}");
        assert_eq!(events[0], "entry cards=100 inputs=200");
        assert!(
            events[1].starts_with("direct pw-metadata -n settings 0 luwe.audio.stream.s1.route ")
                && events[1].ends_with(" s"),
            "events: {events:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn capture_route_switch_refuses_before_any_link_write_when_the_record_is_missing() {
        let root = route_test_root("switch-route-missing");
        let bindings = root.join("graph-bindings.json");
        let runner = Arc::new(RouteRunner::new());
        let backend = committed_backend(runner.clone(), &bindings);
        let graph = backend.read_graph().expect("read graph");
        let endpoint = graph.capture_endpoints[0].reference.clone();

        let error = backend
            .switch_route("s1", &endpoint)
            .expect_err("missing record must refuse the route switch");
        assert_eq!(error.code, ERR_AUTHORITY_UNAVAILABLE);
        assert!(
            runner.events().is_empty(),
            "no link or metadata write may run: {:?}",
            runner.events()
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
