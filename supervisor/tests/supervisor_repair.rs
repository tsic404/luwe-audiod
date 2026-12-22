mod common;

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, ThreadId};
use std::time::{Duration, Instant};

use common::*;
use luwe_audio_supervisor::config::{Policy, AUDIOD_UNIT, MAX_QUARANTINE_WINDOW_MS};
use luwe_audio_supervisor::coordinator::Coordinator;
use luwe_audio_supervisor::fixtures::{
    active_unit, anonymous_socket, closed_substream, inactive_unit, job, listener_socket,
    open_substream, FakeKernelView, FakeSystemd, ManualClock,
};
use luwe_audio_supervisor::kernel::{
    AlsaSubstream, FdEntry, KernelView, RealKernelView, UnixSocket,
};
use luwe_audio_supervisor::protocol::{ERR_AUTHORITY_UNAVAILABLE, ERR_NOT_AUTHORIZED};
use luwe_audio_supervisor::systemd::{JobEntry, SystemdManager, UnitState};

#[test]
fn admission_requires_real_slice_cgroup_hierarchy() {
    let h = Harness::new("repair-slice");
    let mut coordinator = h.coordinator(&h.config);
    coordinator.start().expect("start");
    let group = coordinator
        .record()
        .current_group
        .clone()
        .expect("candidate");

    let invocation = new_id();
    let env = h.process_env(&group, SUPERVISOR, &invocation);
    let wrong = "/luwe-audio.slice/luwe-audiod.service";
    h.systemd
        .activate(AUDIOD_UNIT, &invocation, AUDIOD_PID, wrong);
    h.kernel
        .add_process(AUDIOD_PID, 100, "luwe-audiod", env, wrong);
    h.kernel.set_cgroup(wrong, 1, vec![AUDIOD_PID]);
    let rejected = parse_response(&coordinator.handle_request(
        &admission_request(&new_id(), BOOT, &group),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_error(&rejected, ERR_NOT_AUTHORIZED);

    h.kernel.remove_process(AUDIOD_PID);
    h.kernel.remove_cgroup(wrong);
    h.activate_group(&group);
    h.clock.advance_ms(20);
    coordinator.tick();
    assert_eq!(coordinator.lifecycle_name(), "active");
    let verified = parse_response(&coordinator.handle_request(
        &admission_request(&new_id(), BOOT, &group),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(verified["status"], "verified", "{verified}");
}

#[test]
fn launch_env_exposes_private_graph_runtime_dir() {
    let h = Harness::new("repair-env");
    let mut coordinator = h.coordinator(&h.config);
    coordinator.start().expect("start");
    let content = h.current_group_env().expect("environment file");
    for expected in [
        "LUWE_AUDIOD_PIPEWIRE_RUNTIME_DIR=/run/luwe-audio",
        "PIPEWIRE_RUNTIME_DIR=/run/luwe-audio",
        "XDG_RUNTIME_DIR=/run/luwe-audio",
    ] {
        assert!(content.contains(expected), "{content}");
    }
}

#[test]
fn quarantine_window_cannot_be_configured_past_the_five_hundred_ms_bound() {
    let mut policy = Policy::default();
    assert_eq!(policy.quarantine_window_ms, MAX_QUARANTINE_WINDOW_MS);
    assert_eq!(policy.quarantine_deadline_window_ms(), 500);

    policy.quarantine_window_ms = MAX_QUARANTINE_WINDOW_MS + 1;
    let error = policy
        .validate()
        .expect_err("config must not extend the quarantine deadline");
    assert!(error.contains("quarantine_window_ms"), "{error}");

    policy.quarantine_window_ms = 300;
    policy.stop_window_ms = 800;
    policy.kill_window_ms = 200;
    policy
        .validate()
        .expect("an earlier quarantine window is allowed");
    assert_eq!(
        policy.quarantine_deadline_window_ms(),
        300,
        "a configured window shorter than 500 ms must apply"
    );

    policy.quarantine_window_ms = 500;
    policy.stop_window_ms = 100;
    policy.kill_window_ms = 100;
    assert_eq!(
        policy.quarantine_deadline_window_ms(),
        200,
        "declared stop/kill windows may only shorten the quarantine deadline"
    );

    let h = Harness::new("repair-quarantine-config");
    let mut config = h.config.clone();
    config.policy.quarantine_window_ms = MAX_QUARANTINE_WINDOW_MS + 1;
    let error = Coordinator::new(
        config,
        Arc::new(h.kernel.clone()),
        Arc::new(h.systemd.clone()),
    )
    .err()
    .expect("coordinator must reject a later quarantine deadline");
    assert!(error.contains("quarantine_window_ms"), "{error}");
}

#[test]
fn blocked_manager_quarantines_at_the_c_r5_deadline_before_a_long_stop_window() {
    let h = Harness::new("repair-quarantine-blocked");
    let mut config = h.config.clone();
    config.policy.stop_window_ms = 800;
    config.policy.kill_window_ms = 200;
    assert_eq!(config.policy.quarantine_deadline_window_ms(), 500);

    let gate = Gate::new();
    let manager = Arc::new(BlockingJobs {
        inner: h.systemd.clone(),
        gate: gate.clone(),
    });
    let mut coordinator =
        Coordinator::new(config, Arc::new(h.kernel.clone()), manager).expect("coordinator");
    let group = h.launch(&mut coordinator);

    gate.set_blocked(true);
    let request_id = new_id();
    let accepted = parse_response(&coordinator.handle_request(
        &stop_request(&request_id, BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(accepted["status"], "accepted", "{accepted}");
    assert!(!h.env_file_exists());

    let handle = thread::spawn(move || {
        coordinator.tick();
        coordinator
    });
    gate.wait_entered(Duration::from_secs(2));

    h.clock.advance_ms(450);
    thread::sleep(Duration::from_millis(30));
    let before_deadline = read_json(&h.record_path());
    assert_eq!(before_deadline["phase"], "stopping", "{before_deadline}");
    assert_eq!(before_deadline["groups"][0]["stop"]["status"], "accepted");
    assert!(
        !handle.is_finished(),
        "main loop should still be blocked in list_jobs"
    );

    h.clock.advance_ms(60);
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let persisted = read_json(&h.record_path());
        if persisted["phase"] == "quarantined" {
            assert!(persisted["current_group"].is_null(), "{persisted}");
            assert_eq!(persisted["groups"][0]["phase"], "quarantined");
            let stop = &persisted["groups"][0]["stop"];
            assert_eq!(stop["request_id"], request_id);
            assert_eq!(stop["status"], "quarantined");
            assert_eq!(stop["stage"], "watchdog_deadline");
            let reasons = stop["result_reasons"].as_array().expect("stop reasons");
            assert!(
                reasons.iter().any(|reason| reason
                    .as_str()
                    .unwrap_or("")
                    .contains("quarantine deadline")),
                "{reasons:?}"
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "watchdog did not persist quarantine at the 500 ms deadline: {persisted}"
        );
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        fixed_unit_kills(&h.systemd.calls()).is_empty(),
        "quarantine must not wait for the 800 ms stop window or SIGKILL escalation"
    );
    assert!(!handle.is_finished(), "main loop should still be blocked");

    gate.set_blocked(false);
    let mut coordinator = handle.join().expect("tick thread");
    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    assert_eq!(coordinator.record().phase, "quarantined");
    assert!(coordinator.record().current_group.is_none());
    let entry = coordinator.record().group(&group).expect("group record");
    assert_eq!(entry.phase, "quarantined");
    let stop = entry.stop.as_ref().expect("stop record");
    assert_eq!(stop.request_id, request_id);
    assert_eq!(stop.status, "quarantined");
    assert!(stop
        .result_reasons
        .iter()
        .any(|reason| reason.contains("quarantine deadline")));

    coordinator.tick();
    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    assert_eq!(
        group_target_starts(&h.systemd.calls()),
        1,
        "the same group generation must not restart after the deadline"
    );
    let admission = parse_response(&coordinator.handle_request(
        &admission_request(&new_id(), BOOT, &group),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_error(
        &admission,
        luwe_audio_supervisor::protocol::ERR_STALE_GENERATION,
    );
    let persisted = read_json(&h.record_path());
    assert_eq!(persisted["phase"], "quarantined");
    assert_eq!(persisted["groups"][0]["stop"]["status"], "quarantined");
}

#[test]
fn missing_stop_evidence_at_the_c_r5_deadline_quarantines_before_the_kill_window() {
    let h = Harness::new("repair-quarantine-evidence");
    let mut config = h.config.clone();
    config.policy.stop_window_ms = 800;
    config.policy.kill_window_ms = 200;
    let mut coordinator = h.coordinator(&config);
    let group = h.launch(&mut coordinator);

    h.kernel.set_alsa(vec![
        open_substream(0, 0, 0, "playback", PIPEWIRE_PID),
        closed_substream(0, 0, 0, "capture"),
    ]);
    h.clock.advance_ms(10);
    coordinator.tick();

    let request_id = new_id();
    let accepted = parse_response(&coordinator.handle_request(
        &stop_request(&request_id, BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(accepted["status"], "accepted", "{accepted}");
    coordinator.tick();

    h.stop_units(&[
        AUDIOD_UNIT,
        "luwe-audio-pipewire.service",
        "luwe-audio-wireplumber.service",
    ]);
    h.kernel.remove_process(AUDIOD_PID);
    h.kernel.remove_process(PIPEWIRE_PID);
    h.kernel.remove_process(WIREPLUMBER_PID);

    h.clock.advance_ms(300);
    coordinator.tick();
    assert_eq!(
        coordinator.lifecycle_name(),
        "stopping",
        "missing evidence before the deadline must not quarantine early"
    );

    h.clock.advance_ms(220);
    coordinator.tick();
    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    assert_eq!(coordinator.record().phase, "quarantined");
    let entry = coordinator.record().group(&group).expect("group record");
    assert_eq!(entry.phase, "quarantined");
    let stop = entry.stop.as_ref().expect("stop record");
    assert_eq!(stop.request_id, request_id);
    assert_eq!(stop.status, "quarantined");
    assert!(
        stop.result_reasons
            .iter()
            .any(|reason| reason.contains("quarantine deadline")),
        "{:?}",
        stop.result_reasons
    );
    assert!(
        stop.result_reasons
            .iter()
            .any(|reason| reason.contains("ALSA substream")),
        "{:?}",
        stop.result_reasons
    );

    h.kernel.set_alsa(vec![
        closed_substream(0, 0, 0, "playback"),
        closed_substream(0, 0, 0, "capture"),
    ]);
    h.clock.advance_ms(600);
    coordinator.tick();
    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    assert_eq!(coordinator.record().phase, "quarantined");
    let entry = coordinator.record().group(&group).expect("group record");
    assert_eq!(entry.phase, "quarantined");
    assert_eq!(
        entry.stop.as_ref().map(|stop| stop.status.as_str()),
        Some("quarantined"),
        "later closure evidence must not promote a quarantined stop to stopped"
    );
    assert_eq!(coordinator.record().previous_group, None);
    assert_eq!(group_target_starts(&h.systemd.calls()), 1);
}

#[test]
fn serial_deadline_persists_quarantine_before_blocked_forensics_returns() {
    let h = Harness::new("repair-quarantine-race");
    let mut config = h.config.clone();
    config.policy.stop_window_ms = 800;
    config.policy.kill_window_ms = 200;
    assert_eq!(config.policy.quarantine_deadline_window_ms(), 500);

    let gate = Gate::new();
    let manager = Arc::new(BlockingJobs {
        inner: h.systemd.clone(),
        gate: gate.clone(),
    });
    let kernel = Arc::new(WatchdogFrozenKernel::new(
        h.kernel.clone(),
        thread::current().id(),
    ));
    let mut coordinator = Coordinator::new(config, kernel.clone(), manager).expect("coordinator");
    let group = h.launch(&mut coordinator);

    let request_id = new_id();
    let accepted = parse_response(&coordinator.handle_request(
        &stop_request(&request_id, BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(accepted["status"], "accepted", "{accepted}");

    // Pin the race: the serial loop observes the deadline while the watchdog
    // thread still sees the pre-deadline clock.
    kernel.freeze_watchdog(h.clock.now_ns());
    gate.set_blocked(true);
    h.clock.advance_ms(550);

    let probe = thread::spawn({
        let gate = gate.clone();
        let record_path = h.record_path();
        let group = group.clone();
        let request_id = request_id.clone();
        move || {
            gate.wait_entered(Duration::from_secs(2));
            let _release = GateRelease(gate.clone());
            let persisted = read_json(&record_path);
            assert_eq!(persisted["phase"], "quarantined", "{persisted}");
            assert!(persisted["current_group"].is_null(), "{persisted}");
            assert_eq!(persisted["groups"][0]["group"], group, "{persisted}");
            assert_eq!(
                persisted["groups"][0]["phase"], "quarantined",
                "{persisted}"
            );
            let stop = &persisted["groups"][0]["stop"];
            assert_eq!(stop["request_id"], request_id, "{persisted}");
            assert_eq!(stop["status"], "quarantined", "{persisted}");
            let reasons = stop["result_reasons"].as_array().expect("stop reasons");
            assert!(
                reasons.iter().any(|reason| reason
                    .as_str()
                    .unwrap_or("")
                    .contains("quarantine deadline")),
                "{reasons:?}"
            );
            persisted
        }
    });

    // The expired branch must block only inside forensics, after persistence.
    coordinator.tick();
    let persisted_during_forensics = match probe.join() {
        Ok(persisted) => persisted,
        Err(payload) => std::panic::resume_unwind(payload),
    };
    assert_eq!(persisted_during_forensics["phase"], "quarantined");

    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    assert_eq!(coordinator.record().phase, "quarantined");
    assert!(coordinator.record().current_group.is_none());
    let entry = coordinator.record().group(&group).expect("group record");
    assert_eq!(entry.phase, "quarantined");
    let stop = entry.stop.as_ref().expect("stop record");
    assert_eq!(stop.request_id, request_id);
    assert_eq!(stop.status, "quarantined");
    assert!(stop
        .result_reasons
        .iter()
        .any(|reason| reason.contains("quarantine deadline")));

    coordinator.tick();
    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    assert_eq!(group_target_starts(&h.systemd.calls()), 1);
    let admission = parse_response(&coordinator.handle_request(
        &admission_request(&new_id(), BOOT, &group),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_error(
        &admission,
        luwe_audio_supervisor::protocol::ERR_STALE_GENERATION,
    );
    let persisted = read_json(&h.record_path());
    assert_eq!(persisted["phase"], "quarantined");
    assert!(persisted["current_group"].is_null(), "{persisted}");
    assert_eq!(persisted["groups"][0]["stop"]["status"], "quarantined");
}

#[test]
fn watchdog_persists_quarantine_while_kill_manager_call_is_blocked() {
    let h = Harness::new("repair-quarantine-blocked-kill");
    let mut config = h.config.clone();
    config.policy.stop_window_ms = 300;
    config.policy.kill_window_ms = 200;
    assert_eq!(config.policy.quarantine_deadline_window_ms(), 500);

    let gate = Gate::new();
    let manager = Arc::new(BlockingShowUnit {
        inner: h.systemd.clone(),
        gate: gate.clone(),
    });
    let mut coordinator =
        Coordinator::new(config, Arc::new(h.kernel.clone()), manager).expect("coordinator");
    let group = h.launch(&mut coordinator);

    let request_id = new_id();
    let accepted = parse_response(&coordinator.handle_request(
        &stop_request(&request_id, BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(accepted["status"], "accepted", "{accepted}");

    gate.set_blocked(true);
    h.clock.advance_ms(310);
    gate.wait_entered(Duration::from_secs(2));
    let release = GateRelease(gate.clone());

    // Keep the manager call blocked across the 500 ms C-R5 deadline; the
    // persisted record must already be quarantined while it is still blocked.
    h.clock.advance_ms(500);
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let persisted = read_json(&h.record_path());
        if persisted["phase"] == "quarantined" {
            assert!(persisted["current_group"].is_null(), "{persisted}");
            assert_eq!(persisted["groups"][0]["group"], group, "{persisted}");
            assert_eq!(
                persisted["groups"][0]["phase"], "quarantined",
                "{persisted}"
            );
            let stop = &persisted["groups"][0]["stop"];
            assert_eq!(stop["request_id"], request_id, "{persisted}");
            assert_eq!(stop["status"], "quarantined", "{persisted}");
            let reasons = stop["result_reasons"].as_array().expect("stop reasons");
            assert!(
                reasons.iter().any(|reason| reason
                    .as_str()
                    .unwrap_or("")
                    .contains("quarantine deadline")),
                "{reasons:?}"
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "watchdog did not persist quarantine while kill verification was blocked: {persisted}"
        );
        thread::sleep(Duration::from_millis(5));
    }

    drop(release);
    let deadline = Instant::now() + Duration::from_secs(2);
    while fixed_unit_kills(&h.systemd.calls()).len() < 3 {
        assert!(
            Instant::now() < deadline,
            "verified SIGKILL escalation did not resume after the manager call returned"
        );
        thread::sleep(Duration::from_millis(5));
    }
    assert!(fixed_unit_kills(&h.systemd.calls())
        .iter()
        .all(|(_, signal)| signal == "SIGKILL"));

    let persisted = read_json(&h.record_path());
    assert_eq!(persisted["phase"], "quarantined");
    assert!(persisted["current_group"].is_null(), "{persisted}");
    assert_eq!(persisted["groups"][0]["stop"]["status"], "quarantined");

    coordinator.tick();
    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    assert!(coordinator.record().current_group.is_none());
    assert_eq!(group_target_starts(&h.systemd.calls()), 1);
}

#[test]
fn timely_stop_with_delayed_manager_and_representative_descriptors_ends_stopped() {
    let h = Harness::new("repair-budget-stop");
    let mut config = h.config.clone();
    config.policy.stop_window_ms = 800;
    config.policy.kill_window_ms = 200;
    assert_eq!(config.policy.quarantine_deadline_window_ms(), 500);

    let manager = Arc::new(TimedSystemd::new(h.systemd.clone(), h.clock.clone(), 10));
    let kernel = Arc::new(TimedDescriptorKernel::new(
        h.kernel.clone(),
        h.clock.clone(),
    ));
    let mut coordinator = Coordinator::new(config, kernel, manager).expect("coordinator");
    let group = h.launch(&mut coordinator);

    // Descriptor scale comparable to the QA VM: 64 ordinary processes with
    // 32 descriptors each plus one large process with 512 descriptors. The
    // deciding tick must scan them once instead of repeating the scan for
    // the probe and for the evidence files.
    for index in 0..64u32 {
        let pid = 4000 + index;
        h.kernel.add_process(
            pid,
            500,
            "session-daemon",
            BTreeMap::new(),
            "/user.slice/session.scope",
        );
        h.kernel.set_process_fds(
            pid,
            (0..32)
                .map(|fd| format!("/run/user/1000/descriptor-{fd}"))
                .collect(),
        );
    }
    h.kernel.add_process(
        5000,
        500,
        "browser",
        BTreeMap::new(),
        "/user.slice/browser.scope",
    );
    h.kernel.set_process_fds(
        5000,
        (0..512)
            .map(|fd| format!("/run/user/1000/large-descriptor-{fd}"))
            .collect(),
    );

    let request_id = new_id();
    let accepted = parse_response(&coordinator.handle_request(
        &stop_request(&request_id, BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(accepted["status"], "accepted", "{accepted}");

    // Members exit promptly while the delayed manager answers and the
    // supervisor scans the representative descriptor population.
    coordinator.tick();
    h.stop_group_units();
    h.clock.advance_ms(10);
    coordinator.tick();

    assert_eq!(coordinator.lifecycle_name(), "stopped");
    assert_eq!(coordinator.record().phase, "stopped");
    assert!(coordinator.record().current_group.is_none());
    assert_eq!(
        coordinator.record().previous_group.as_deref(),
        Some(group.as_str())
    );
    assert!(coordinator.record().quarantine_reasons.is_empty());
    let entry = coordinator.record().group(&group).expect("group record");
    assert_eq!(entry.phase, "stopped");
    let stop = entry.stop.as_ref().expect("stop record");
    assert_eq!(stop.request_id, request_id);
    assert_eq!(stop.status, "stopped");
    assert!(stop.result_reasons.is_empty(), "{:?}", stop.result_reasons);
    assert_eq!(
        group_target_starts(&h.systemd.calls()),
        1,
        "a requested stop does not launch the next generation"
    );
    assert!(
        fixed_unit_kills(&h.systemd.calls()).is_empty(),
        "a completed stop must not escalate to SIGKILL"
    );

    let persisted = read_json(&h.record_path());
    assert_eq!(persisted["phase"], "stopped", "{persisted}");
    assert!(persisted["quarantine_reasons"]
        .as_array()
        .expect("quarantine reasons")
        .is_empty());
    let refs = &persisted["groups"][0]["last_evidence"];
    for category in ["members", "devices", "connections"] {
        let path = refs[category].as_str().expect("evidence reference");
        assert!(
            evidence_complete(std::path::Path::new(path)),
            "{category} evidence at {path} is incomplete"
        );
    }
}

#[test]
fn qa_grade_descriptor_load_settles_stopped_within_the_c_r5_deadline() {
    // Calibrated from a fresh QA-class 4-vCPU KVM Arch VM (systemd 262,
    // release Rust probe): 100 x 32 `/dev/null` fds + one 800-fd socket
    // holder (4313 descriptors) took 23.7-38.4 ms serially; systemd show
    // ~9.7 ms and list-jobs ~5.5 ms; graceful member termination took
    // ~230 ms. The fixture charges the measured serial descriptor cost in
    // full and ignores no work when the fixed four-worker scan is observed
    // in parallel. A serial regression is recorded as serialized and fails
    // this same test; the old 1291 ms capture path had no usable fd
    // distribution and is not reused here.
    let h = Harness::new("repair-qa-grade-stop");
    let mut config = h.config.clone();
    config.policy.stop_window_ms = 800;
    config.policy.kill_window_ms = 200;
    assert_eq!(config.policy.quarantine_deadline_window_ms(), 500);

    for index in 0..100u32 {
        let pid = 4000 + index;
        h.kernel.add_process(
            pid,
            500,
            "session-daemon",
            BTreeMap::new(),
            "/user.slice/session.scope",
        );
        h.kernel.set_process_fds(
            pid,
            (0..32)
                .map(|fd| format!("/run/user/1000/descriptor-{fd}"))
                .collect(),
        );
    }
    h.kernel.add_process(
        5000,
        500,
        "pipewire-client",
        BTreeMap::new(),
        "/user.slice/media.scope",
    );
    h.kernel.set_process_fds(
        5000,
        (0..800)
            .map(|inode| format!("socket:[{}]", 900_000 + inode))
            .collect(),
    );

    let manager = Arc::new(DelayedSystemd::new_segmented(
        h.systemd.clone(),
        h.clock.clone(),
        10,
        6,
    ));
    let kernel = Arc::new(TimedDescriptorKernel::new(
        h.kernel.clone(),
        h.clock.clone(),
    ));
    let mut coordinator = Coordinator::new(config, kernel.clone(), manager).expect("coordinator");
    let group = h.launch(&mut coordinator);

    let request_id = new_id();
    let accepted = parse_response(&coordinator.handle_request(
        &stop_request(&request_id, BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(accepted["status"], "accepted", "{accepted}");
    coordinator.tick();
    h.stop_group_units();
    h.clock.advance_ms(230);
    kernel.reset_meta_calls();
    coordinator.tick();

    assert_eq!(coordinator.lifecycle_name(), "stopped");
    assert_eq!(coordinator.record().phase, "stopped");
    assert!(coordinator.record().current_group.is_none());
    assert_eq!(
        coordinator.record().previous_group.as_deref(),
        Some(group.as_str())
    );
    assert!(coordinator.record().quarantine_reasons.is_empty());
    let entry = coordinator.record().group(&group).expect("group record");
    assert_eq!(entry.phase, "stopped");
    let stop = entry.stop.as_ref().expect("stop record");
    assert_eq!(stop.request_id, request_id);
    assert_eq!(stop.status, "stopped");
    assert!(stop.result_reasons.is_empty(), "{:?}", stop.result_reasons);
    let elapsed_ns = h.clock.now_ns().saturating_sub(stop.accepted_at_ns);
    assert!(
        elapsed_ns < 500_000_000,
        "QA-grade deciding tick spent {elapsed_ns} ns, past the 500 ms budget"
    );
    assert_eq!(group_target_starts(&h.systemd.calls()), 1);
    assert!(
        fixed_unit_kills(&h.systemd.calls()).is_empty(),
        "a completed stop must not escalate to SIGKILL"
    );
    assert_eq!(
        kernel.meta_calls(),
        2 * 101,
        "process metadata must be captured once per scanned process, not once per socket holder or builder"
    );
    assert_eq!(
        kernel.serialized_calls(),
        0,
        "the QA-grade descriptor scan must run the fixed four-worker batch"
    );
    let refs = entry.last_evidence.as_ref().expect("stop evidence");
    for reference in [&refs.members, &refs.devices, &refs.connections] {
        assert!(
            evidence_complete(std::path::Path::new(reference)),
            "evidence at {reference} is incomplete"
        );
    }
    let persisted = read_json(&h.record_path());
    assert_eq!(persisted["phase"], "stopped", "{persisted}");
    assert!(persisted["quarantine_reasons"]
        .as_array()
        .expect("quarantine reasons")
        .is_empty());
}

#[test]
fn late_authority_confirmation_past_the_c_r5_deadline_quarantines_without_new_generation() {
    let h = Harness::new("repair-late-confirmation");
    let mut config = h.config.clone();
    config.policy.stop_window_ms = 300;
    config.policy.kill_window_ms = 200;
    config
        .policy
        .device_confirmation
        .require_authority_confirmation = true;
    let fifo_path = h.root.join("confirmation.fifo");
    config.policy.device_confirmation.confirmation_path = Some(fifo_path.clone());
    assert_eq!(config.policy.quarantine_deadline_window_ms(), 500);

    // Keep the watchdog pinned before the deadline so only the serial thread
    // observes the late, still-affirmative authority confirmation.
    let kernel = Arc::new(WatchdogFrozenKernel::new(
        h.kernel.clone(),
        thread::current().id(),
    ));
    let mut coordinator =
        Coordinator::new(config, kernel.clone(), Arc::new(h.systemd.clone())).expect("coordinator");
    let group = h.launch(&mut coordinator);
    h.kernel.set_alsa(vec![
        open_substream(0, 0, 0, "playback", PIPEWIRE_PID),
        closed_substream(0, 0, 0, "capture"),
    ]);
    h.clock.advance_ms(10);
    coordinator.tick();
    let entry = coordinator.record().group(&group).expect("group record");
    assert_eq!(entry.granted_devices.len(), 1);

    let request_id = new_id();
    let accepted = parse_response(&coordinator.handle_request(
        &stop_request(&request_id, BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(accepted["status"], "accepted", "{accepted}");
    coordinator.tick();
    h.stop_group_units();
    h.clock.advance_ms(10);

    kernel.freeze_watchdog(h.clock.now_ns());
    let payload = confirmation_payload(&group, h.clock.now_ns());
    let fifo = ConfirmationFifo::new(fifo_path, h.clock.clone(), 550, payload);
    coordinator.tick();
    fifo.assert_delivered_once();
    drop(fifo);

    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    assert_eq!(coordinator.record().phase, "quarantined");
    assert!(coordinator.record().current_group.is_none());
    assert_eq!(group_target_starts(&h.systemd.calls()), 1);
    let entry = coordinator.record().group(&group).expect("group record");
    assert_eq!(entry.phase, "quarantined");
    let stop = entry.stop.as_ref().expect("stop record");
    assert_eq!(stop.request_id, request_id);
    assert_eq!(stop.status, "quarantined");
    assert!(
        stop.result_reasons
            .iter()
            .any(|reason| reason.contains("quarantine deadline")),
        "{:?}",
        stop.result_reasons
    );
    let persisted = read_json(&h.record_path());
    assert_eq!(persisted["phase"], "quarantined", "{persisted}");
    assert!(persisted["current_group"].is_null(), "{persisted}");
    assert_eq!(persisted["groups"][0]["phase"], "quarantined");
    assert_eq!(persisted["groups"][0]["stop"]["status"], "quarantined");
    let admission = parse_response(&coordinator.handle_request(
        &admission_request(&new_id(), BOOT, &group),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(admission["status"], "error", "{admission}");
    assert!(admission.get("evidence").is_none(), "{admission}");
}

#[test]
fn in_deadline_authority_confirmation_still_settles_stopped() {
    let h = Harness::new("repair-in-deadline-confirmation");
    let mut config = h.config.clone();
    config.policy.stop_window_ms = 800;
    config.policy.kill_window_ms = 200;
    config
        .policy
        .device_confirmation
        .require_authority_confirmation = true;
    let fifo_path = h.root.join("confirmation.fifo");
    config.policy.device_confirmation.confirmation_path = Some(fifo_path.clone());
    assert_eq!(config.policy.quarantine_deadline_window_ms(), 500);

    let mut coordinator = h.coordinator(&config);
    let group = h.launch(&mut coordinator);
    h.kernel.set_alsa(vec![
        open_substream(0, 0, 0, "playback", PIPEWIRE_PID),
        closed_substream(0, 0, 0, "capture"),
    ]);
    h.clock.advance_ms(10);
    coordinator.tick();
    let entry = coordinator.record().group(&group).expect("group record");
    assert_eq!(entry.granted_devices.len(), 1);

    let request_id = new_id();
    let accepted = parse_response(&coordinator.handle_request(
        &stop_request(&request_id, BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(accepted["status"], "accepted", "{accepted}");
    coordinator.tick();
    h.stop_group_units();
    h.clock.advance_ms(10);

    let payload = confirmation_payload(&group, h.clock.now_ns());
    let fifo = ConfirmationFifo::new(fifo_path, h.clock.clone(), 0, payload);
    coordinator.tick();
    fifo.assert_delivered_once();
    drop(fifo);

    assert_eq!(coordinator.lifecycle_name(), "stopped");
    assert_eq!(coordinator.record().phase, "stopped");
    assert!(coordinator.record().current_group.is_none());
    assert_eq!(
        coordinator.record().previous_group.as_deref(),
        Some(group.as_str())
    );
    assert!(coordinator.record().quarantine_reasons.is_empty());
    let entry = coordinator.record().group(&group).expect("group record");
    assert_eq!(entry.phase, "stopped");
    let stop = entry.stop.as_ref().expect("stop record");
    assert_eq!(stop.request_id, request_id);
    assert_eq!(stop.status, "stopped");
    assert!(stop.result_reasons.is_empty(), "{:?}", stop.result_reasons);
    assert_eq!(group_target_starts(&h.systemd.calls()), 1);
    let refs = entry.last_evidence.as_ref().expect("stop evidence");
    for reference in [&refs.members, &refs.devices, &refs.connections] {
        assert!(
            evidence_complete(std::path::Path::new(reference)),
            "evidence at {reference} is incomplete"
        );
    }
}

#[test]
fn unreadable_descriptor_scan_inside_the_c_r5_deadline_quarantines() {
    let h = Harness::new("repair-unreadable-descriptors");
    let mut config = h.config.clone();
    config.policy.stop_window_ms = 300;
    config.policy.kill_window_ms = 200;
    assert_eq!(config.policy.quarantine_deadline_window_ms(), 500);
    let mut coordinator = h.coordinator(&config);
    let group = h.launch(&mut coordinator);
    h.kernel.add_process(
        4000,
        500,
        "unrelated",
        BTreeMap::new(),
        "/user.slice/unrelated.scope",
    );

    let request_id = new_id();
    let accepted = parse_response(&coordinator.handle_request(
        &stop_request(&request_id, BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(accepted["status"], "accepted", "{accepted}");
    coordinator.tick();
    h.stop_group_units();
    h.kernel.state().unreadable_fd_pids.insert(4000);
    h.clock.advance_ms(10);
    coordinator.tick();
    assert_eq!(
        coordinator.lifecycle_name(),
        "stopping",
        "an unreadable descriptor table is missing closure evidence and must not finish before the deadline"
    );

    h.clock.advance_ms(500);
    coordinator.tick();

    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    assert_eq!(coordinator.record().phase, "quarantined");
    assert!(coordinator.record().current_group.is_none());
    assert_eq!(group_target_starts(&h.systemd.calls()), 1);
    let entry = coordinator.record().group(&group).expect("group record");
    assert_eq!(entry.phase, "quarantined");
    let stop = entry.stop.as_ref().expect("stop record");
    assert_eq!(stop.request_id, request_id);
    assert_eq!(stop.status, "quarantined");
    assert!(
        stop.result_reasons
            .iter()
            .any(|reason| reason.contains("cannot prove absence of open descriptors")),
        "{:?}",
        stop.result_reasons
    );
    assert!(
        stop.result_reasons
            .iter()
            .any(|reason| reason.contains("quarantine deadline")),
        "{:?}",
        stop.result_reasons
    );
    let persisted = read_json(&h.record_path());
    assert_eq!(persisted["phase"], "quarantined", "{persisted}");
    assert!(persisted["current_group"].is_null(), "{persisted}");
    assert_eq!(persisted["groups"][0]["phase"], "quarantined");
    assert_eq!(persisted["groups"][0]["stop"]["status"], "quarantined");
    let admission = parse_response(&coordinator.handle_request(
        &admission_request(&new_id(), BOOT, &group),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(admission["status"], "error", "{admission}");
    assert!(admission.get("evidence").is_none(), "{admission}");
}

#[test]
fn open_alsa_status_with_kernel_separator_quarantines_with_residual_device_evidence() {
    let h = Harness::new("repair-alsa-status-separator");
    let proc_root = h.root.join("proc-root");
    let playback_status = proc_root.join("proc/asound/card0/pcm0p/sub0/status");
    fs::create_dir_all(playback_status.parent().unwrap()).unwrap();
    fs::write(
        &playback_status,
        "state: RUNNING\n\
owner_pid   : 11064\n\
trigger_time: 428.509792917\n\
tstamp      : 431.484839853\n\
delay       : 2732\n\
avail       : 2732\n\
avail_max   : 3510\n\
-----\n\
hw_ptr      : 141996\n\
appl_ptr    : 139264\n",
    )
    .unwrap();
    let capture_status = proc_root.join("proc/asound/card0/pcm0c/sub0/status");
    fs::create_dir_all(capture_status.parent().unwrap()).unwrap();
    fs::write(&capture_status, "closed\n").unwrap();
    let parsed = RealKernelView::new(proc_root)
        .alsa_substreams()
        .expect("real kernel open status with separator parses");
    assert_eq!(parsed.len(), 2);

    let mut coordinator = h.coordinator(&h.config);
    let group = h.launch(&mut coordinator);
    h.kernel.set_alsa(parsed);
    h.clock.advance_ms(10);
    coordinator.tick();
    assert_eq!(
        coordinator
            .record()
            .group(&group)
            .map(|entry| entry.granted_devices.len()),
        Some(1),
        "the open playback substream must be recorded as a granted device"
    );

    let request_id = new_id();
    let accepted = parse_response(&coordinator.handle_request(
        &stop_request(&request_id, BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(accepted["status"], "accepted", "{accepted}");
    coordinator.tick();
    h.stop_units(&[
        AUDIOD_UNIT,
        "luwe-audio-pipewire.service",
        "luwe-audio-wireplumber.service",
    ]);
    h.kernel.remove_process(AUDIOD_PID);
    h.kernel.remove_process(PIPEWIRE_PID);
    h.kernel.remove_process(WIREPLUMBER_PID);
    h.clock.advance_ms(70);
    coordinator.tick();

    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    let entry = coordinator.record().group(&group).expect("group record");
    let stop = entry.stop.as_ref().expect("stop record");
    assert_eq!(stop.request_id, request_id);
    assert_eq!(stop.status, "quarantined");
    assert!(
        stop.result_reasons
            .iter()
            .any(|reason| reason.contains("ALSA substream") && reason.contains("still RUNNING")),
        "{:?}",
        stop.result_reasons
    );
    assert!(
        stop.result_reasons.iter().all(|reason| {
            !reason.contains("unrecognized status line")
                && !reason.contains("ALSA substream status unavailable")
        }),
        "{:?}",
        stop.result_reasons
    );
    let refs = entry
        .last_evidence
        .as_ref()
        .expect("quarantine devices evidence");
    let devices = read_json(std::path::Path::new(&refs.devices));
    assert_eq!(devices["complete"], false, "{devices}");
    let observation = devices["observations"]
        .as_array()
        .expect("device observations")
        .iter()
        .find(|item| item["node"] == "/dev/snd/pcmC0D0p")
        .expect("open playback observation");
    assert_eq!(observation["state"], "RUNNING");
    assert_eq!(observation["closed"], false);
    assert!(
        observation["reasons"]
            .as_array()
            .expect("observation reasons")
            .iter()
            .any(|reason| reason.as_str().unwrap_or("").contains("still RUNNING")),
        "{observation}"
    );
}

#[test]
fn blocked_closure_capture_quarantines_at_the_c_r5_deadline_without_new_generation() {
    let h = Harness::new("repair-blocked-closure-capture");
    let mut config = h.config.clone();
    config.policy.stop_window_ms = 300;
    config.policy.kill_window_ms = 200;
    let gate = Gate::new();
    let blocking = BlockingProcessFds::new(h.kernel.clone(), gate.clone());
    let mut coordinator = Coordinator::new(
        config,
        Arc::new(blocking.clone()),
        Arc::new(h.systemd.clone()),
    )
    .expect("coordinator");
    let group = h.launch(&mut coordinator);
    h.kernel.add_process(
        4000,
        500,
        "unrelated",
        BTreeMap::new(),
        "/user.slice/unrelated.scope",
    );

    let request_id = new_id();
    let accepted = parse_response(&coordinator.handle_request(
        &stop_request(&request_id, BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(accepted["status"], "accepted", "{accepted}");
    coordinator.tick();
    h.stop_group_units();
    h.clock.advance_ms(10);

    blocking.allow_next(0);
    gate.set_blocked(true);
    let handle = thread::spawn(move || {
        coordinator.tick();
        coordinator
    });
    gate.wait_entered(Duration::from_secs(2));

    h.clock.advance_ms(550);
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let persisted = read_json(&h.record_path());
        if persisted["phase"] == "quarantined" {
            assert!(persisted["current_group"].is_null(), "{persisted}");
            assert_eq!(persisted["groups"][0]["group"], group.as_str());
            assert_eq!(persisted["groups"][0]["phase"], "quarantined");
            let stop = &persisted["groups"][0]["stop"];
            assert_eq!(stop["request_id"], request_id, "{persisted}");
            assert_eq!(stop["status"], "quarantined", "{persisted}");
            let reasons = stop["result_reasons"].as_array().expect("stop reasons");
            assert!(
                reasons.iter().any(|reason| reason
                    .as_str()
                    .unwrap_or("")
                    .contains("quarantine deadline")),
                "{reasons:?}"
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "watchdog did not persist quarantine while the closure capture was blocked: {persisted}"
        );
        thread::sleep(Duration::from_millis(5));
    }

    gate.set_blocked(false);
    let mut coordinator = handle.join().expect("tick thread");
    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    assert_eq!(coordinator.record().phase, "quarantined");
    assert!(coordinator.record().current_group.is_none());
    assert_eq!(group_target_starts(&h.systemd.calls()), 1);
    let entry = coordinator.record().group(&group).expect("group record");
    assert_eq!(entry.phase, "quarantined");
    let stop = entry.stop.as_ref().expect("stop record");
    assert_eq!(stop.request_id, request_id);
    assert_eq!(stop.status, "quarantined");
    assert!(
        stop.result_reasons
            .iter()
            .any(|reason| reason.contains("quarantine deadline")),
        "{:?}",
        stop.result_reasons
    );
    let persisted = read_json(&h.record_path());
    assert_eq!(persisted["phase"], "quarantined", "{persisted}");
    assert!(persisted["current_group"].is_null(), "{persisted}");
    assert_eq!(persisted["groups"][0]["stop"]["status"], "quarantined");
    let admission = parse_response(&coordinator.handle_request(
        &admission_request(&new_id(), BOOT, &group),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(admission["status"], "error", "{admission}");
    assert!(
        admission.get("evidence").is_none(),
        "quarantined group must not produce admission evidence: {admission}"
    );
}

#[test]
fn supervisor_restart_recovers_from_quarantine_after_residue_clears() {
    let h = Harness::new("repair-quarantine-recovery");
    let mut first = h.coordinator(&h.config);
    let old_group = h.launch(&mut first);
    h.kernel.set_alsa(vec![
        open_substream(0, 0, 0, "playback", PIPEWIRE_PID),
        closed_substream(0, 0, 0, "capture"),
    ]);
    h.clock.advance_ms(10);
    first.tick();
    assert_eq!(
        first
            .record()
            .group(&old_group)
            .expect("group record")
            .granted_devices
            .len(),
        1
    );

    let request_id = new_id();
    let accepted = parse_response(&first.handle_request(
        &stop_request(&request_id, BOOT, &old_group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(accepted["status"], "accepted", "{accepted}");
    first.tick();
    h.stop_group_units();
    h.kernel.set_alsa(vec![
        open_substream(0, 0, 0, "playback", PIPEWIRE_PID),
        closed_substream(0, 0, 0, "capture"),
    ]);
    h.clock.advance_ms(60);
    first.tick();
    assert_eq!(first.lifecycle_name(), "quarantined");
    let persisted = read_json(&h.record_path());
    assert_eq!(persisted["phase"], "quarantined", "{persisted}");
    assert!(persisted["current_group"].is_null(), "{persisted}");
    let original_stop = first
        .record()
        .group(&old_group)
        .and_then(|entry| entry.stop.clone())
        .expect("original stop record");
    assert_eq!(original_stop.request_id, request_id);
    assert_eq!(original_stop.status, "quarantined");
    assert!(
        original_stop
            .result_reasons
            .iter()
            .any(|reason| reason.contains("ALSA substream")),
        "{:?}",
        original_stop.result_reasons
    );

    h.kernel.set_alsa(vec![
        closed_substream(0, 0, 0, "playback"),
        closed_substream(0, 0, 0, "capture"),
    ]);
    let mut next_config = h.config.clone();
    next_config.supervisor_invocation = SUPERVISOR_NEXT.to_string();
    let mut second = h.coordinator(&next_config);
    second.start().expect("restart");
    assert_eq!(second.lifecycle_name(), "stopping");
    assert_eq!(
        second.record().current_group.as_deref(),
        Some(old_group.as_str())
    );
    let reconciling = second.record().group(&old_group).expect("old group");
    assert_eq!(
        reconciling.phase, "quarantined",
        "reconciliation must not reopen or rewrite the settled stop"
    );
    assert_eq!(reconciling.stop.as_ref(), Some(&original_stop));
    let recovery = reconciling.recovery.as_ref().expect("recovery record");
    assert_eq!(recovery.supervisor, SUPERVISOR_NEXT);
    assert_eq!(recovery.status, "reconciling");
    h.clock.advance_ms(1);
    second.tick();

    assert_eq!(second.lifecycle_name(), "launching");
    assert_eq!(second.record().phase, "starting");
    let new_group = second
        .record()
        .current_group
        .clone()
        .expect("new candidate");
    assert_ne!(new_group, old_group);
    assert_eq!(
        second.record().previous_group.as_deref(),
        Some(old_group.as_str())
    );
    assert!(second.record().quarantine_reasons.is_empty());
    assert_eq!(group_target_starts(&h.systemd.calls()), 2);
    let old_entry = second.record().group(&old_group).expect("old group");
    assert_eq!(
        old_entry.phase, "quarantined",
        "the original quarantine verdict and reasons must be preserved"
    );
    let old_stop = old_entry.stop.as_ref().expect("old stop");
    assert_eq!(old_stop, &original_stop);
    let recovery = old_entry.recovery.as_ref().expect("recovery record");
    assert_eq!(recovery.supervisor, SUPERVISOR_NEXT);
    assert_eq!(recovery.status, "completed");
    assert_eq!(recovery.stage, "final");
    assert!(recovery.reasons.is_empty(), "{:?}", recovery.reasons);
    assert!(recovery.evidence.is_some());
    assert!(old_entry.last_evidence.is_some());
    let persisted = read_json(&h.record_path());
    assert_eq!(persisted["phase"], "starting", "{persisted}");
    assert_eq!(
        persisted["current_group"],
        new_group.as_str(),
        "{persisted}"
    );
    assert_eq!(persisted["groups"][0]["phase"], "quarantined");
    assert_eq!(persisted["groups"][0]["stop"]["status"], "quarantined");
    assert_eq!(
        persisted["groups"][0]["stop"]["result_reasons"],
        serde_json::json!(original_stop.result_reasons)
    );
    assert_eq!(persisted["groups"][0]["recovery"]["status"], "completed");

    second.tick();
    assert_eq!(
        group_target_starts(&h.systemd.calls()),
        2,
        "recovery must start only one new candidate generation"
    );

    h.activate_group(&new_group);
    h.clock.advance_ms(20);
    second.tick();
    assert_eq!(second.lifecycle_name(), "active");
    assert_eq!(group_target_starts(&h.systemd.calls()), 2);
    let old_admission = parse_response(&second.handle_request(
        &admission_request(&new_id(), BOOT, &old_group),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_error(
        &old_admission,
        luwe_audio_supervisor::protocol::ERR_STALE_GENERATION,
    );
    let new_admission = parse_response(&second.handle_request(
        &admission_request(&new_id(), BOOT, &new_group),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(new_admission["status"], "verified", "{new_admission}");
}

#[test]
fn supervisor_restart_seals_stale_gate_and_waits_for_old_evidence() {
    let h = Harness::new("repair-restart");
    let mut first = h.coordinator(&h.config);
    let first_group = h.launch(&mut first);
    assert!(h.env_file_exists());

    let mut next_config = h.config.clone();
    next_config.supervisor_invocation = SUPERVISOR_NEXT.to_string();
    let mut second = h.coordinator(&next_config);
    assert!(
        !h.env_file_exists(),
        "a new supervisor invocation must seal a stale gate immediately"
    );
    fs::write(h.config.env_file(), b"STALE").expect("write stale gate");
    second.start().expect("restart");
    assert_eq!(second.lifecycle_name(), "stopping");
    assert!(!h.env_file_exists());
    assert_eq!(group_target_starts(&h.systemd.calls()), 1);
    second.tick();
    assert_eq!(group_target_starts(&h.systemd.calls()), 1);
    assert_eq!(second.lifecycle_name(), "stopping");

    h.stop_group_units();
    h.clock.advance_ms(60);
    second.tick();
    assert_eq!(second.lifecycle_name(), "launching");
    assert_eq!(group_target_starts(&h.systemd.calls()), 2);
    assert_ne!(
        second.record().current_group.as_deref(),
        Some(first_group.as_str())
    );
}

#[test]
fn same_name_replacement_request_before_tick_is_not_adopted_and_quarantines() {
    let h = Harness::new("repair-sub-request");
    let mut coordinator = h.coordinator(&h.config);
    let group = h.launch(&mut coordinator);
    let old_member = coordinator
        .record()
        .group(&group)
        .and_then(|entry| entry.member(AUDIOD_UNIT))
        .cloned()
        .expect("recorded audiod");

    let new_invocation = new_id();
    let env = h.process_env(&group, SUPERVISOR, &new_invocation);
    h.systemd
        .activate(AUDIOD_UNIT, &new_invocation, AUDIOD_PID, CGROUP_AUDIOD);
    h.kernel.remove_process(AUDIOD_PID);
    h.kernel
        .add_process(AUDIOD_PID, 777, "luwe-audiod", env, CGROUP_AUDIOD);

    let response = parse_response(&coordinator.handle_request(
        &admission_request(&new_id(), BOOT, &group),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(response["status"], "error", "{response}");
    let member = coordinator
        .record()
        .group(&group)
        .and_then(|entry| entry.member(AUDIOD_UNIT))
        .cloned()
        .expect("recorded audiod");
    assert_eq!(member.invocation, old_member.invocation);
    assert_eq!(member.main_pid, old_member.main_pid);
    assert_eq!(member.main_start_time, old_member.main_start_time);
    assert_eq!(coordinator.lifecycle_name(), "stopping");

    h.clock.advance_ms(50);
    coordinator.tick();
    assert!(!fixed_unit_stops(&h.systemd.calls()).contains(&AUDIOD_UNIT.to_string()));
    h.stop_units(&[
        "luwe-audio-pipewire.service",
        "luwe-audio-wireplumber.service",
    ]);
    h.kernel.remove_process(PIPEWIRE_PID);
    h.kernel.remove_process(WIREPLUMBER_PID);
    h.clock.advance_ms(30);
    coordinator.tick();
    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    let kills = fixed_unit_kills(&h.systemd.calls());
    assert!(
        kills.iter().all(|(unit, _)| unit != AUDIOD_UNIT),
        "{kills:?}"
    );
    let member = coordinator
        .record()
        .group(&group)
        .and_then(|entry| entry.member(AUDIOD_UNIT))
        .cloned()
        .expect("recorded audiod");
    assert_eq!(member.invocation, old_member.invocation);
    assert!(h
        .systemd
        .state()
        .units
        .get(AUDIOD_UNIT)
        .map(UnitState::is_active)
        .unwrap_or(false));
}

#[test]
fn same_name_replacement_with_in_flight_job_is_not_stopped() {
    let h = Harness::new("repair-sub-job");
    let mut coordinator = h.coordinator(&h.config);
    let group = h.launch(&mut coordinator);
    let old_invocation = coordinator
        .record()
        .group(&group)
        .and_then(|entry| entry.member(AUDIOD_UNIT))
        .and_then(|member| member.invocation.clone());

    let new_invocation = new_id();
    let env = h.process_env(&group, SUPERVISOR, &new_invocation);
    h.systemd
        .activate(AUDIOD_UNIT, &new_invocation, AUDIOD_PID, CGROUP_AUDIOD);
    h.kernel.remove_process(AUDIOD_PID);
    h.kernel
        .add_process(AUDIOD_PID, 777, "luwe-audiod", env, CGROUP_AUDIOD);
    h.systemd
        .set_jobs(vec![job(AUDIOD_UNIT, "start", "running")]);

    h.clock.advance_ms(10);
    coordinator.tick();
    assert_eq!(coordinator.lifecycle_name(), "stopping");
    h.clock.advance_ms(50);
    coordinator.tick();
    let stops = fixed_unit_stops(&h.systemd.calls());
    assert!(!stops.contains(&AUDIOD_UNIT.to_string()), "{stops:?}");
    let kills = fixed_unit_kills(&h.systemd.calls());
    assert!(
        kills.iter().all(|(unit, _)| unit != AUDIOD_UNIT),
        "{kills:?}"
    );
    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    let member = coordinator
        .record()
        .group(&group)
        .and_then(|entry| entry.member(AUDIOD_UNIT))
        .cloned()
        .expect("recorded audiod");
    assert_eq!(member.invocation, old_invocation);
    assert!(h
        .systemd
        .state()
        .units
        .get(AUDIOD_UNIT)
        .map(UnitState::is_active)
        .unwrap_or(false));
}

#[test]
fn same_name_replacement_with_missing_invocation_is_not_killed() {
    let h = Harness::new("repair-sub-missing");
    let mut coordinator = h.coordinator(&h.config);
    let group = h.launch(&mut coordinator);
    let old_invocation = coordinator
        .record()
        .group(&group)
        .and_then(|entry| entry.member(AUDIOD_UNIT))
        .and_then(|member| member.invocation.clone());
    let mut state = active_unit(AUDIOD_UNIT, "", AUDIOD_PID, CGROUP_AUDIOD);
    state.invocation_id = None;
    h.systemd.set_unit(state);

    let accepted = parse_response(&coordinator.handle_request(
        &stop_request(&new_id(), BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(accepted["status"], "accepted");
    coordinator.tick();
    h.clock.advance_ms(45);
    coordinator.tick();
    let kills = fixed_unit_kills(&h.systemd.calls());
    assert!(
        kills.iter().all(|(unit, _)| unit != AUDIOD_UNIT),
        "{kills:?}"
    );
    h.clock.advance_ms(30);
    coordinator.tick();
    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    let member = coordinator
        .record()
        .group(&group)
        .and_then(|entry| entry.member(AUDIOD_UNIT))
        .cloned()
        .expect("recorded audiod");
    assert_eq!(member.invocation, old_invocation);
}

#[test]
fn replacement_request_while_stopping_does_not_overwrite_record() {
    let h = Harness::new("repair-sub-stopping");
    let mut coordinator = h.coordinator(&h.config);
    let group = h.launch(&mut coordinator);
    let old_invocation = coordinator
        .record()
        .group(&group)
        .and_then(|entry| entry.member(AUDIOD_UNIT))
        .and_then(|member| member.invocation.clone());
    let accepted = parse_response(&coordinator.handle_request(
        &stop_request(&new_id(), BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(accepted["status"], "accepted");

    let new_invocation = new_id();
    let env = h.process_env(&group, SUPERVISOR, &new_invocation);
    h.systemd
        .activate(AUDIOD_UNIT, &new_invocation, AUDIOD_PID, CGROUP_AUDIOD);
    h.kernel.remove_process(AUDIOD_PID);
    h.kernel
        .add_process(AUDIOD_PID, 777, "luwe-audiod", env, CGROUP_AUDIOD);
    let response = parse_response(&coordinator.handle_request(
        &admission_request(&new_id(), BOOT, &group),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(response["status"], "error", "{response}");
    let member = coordinator
        .record()
        .group(&group)
        .and_then(|entry| entry.member(AUDIOD_UNIT))
        .cloned()
        .expect("recorded audiod");
    assert_eq!(member.invocation, old_invocation);
    coordinator.tick();
    assert!(!fixed_unit_stops(&h.systemd.calls()).contains(&AUDIOD_UNIT.to_string()));
    let reasons = coordinator
        .record()
        .group(&group)
        .and_then(|entry| entry.stop.as_ref())
        .map(|stop| stop.result_reasons.clone())
        .unwrap_or_default();
    assert!(
        reasons.iter().any(|reason| reason.contains("substitution")),
        "{reasons:?}"
    );
}

#[test]
fn stop_group_never_accepts_when_start_gate_seal_fails() {
    let h = Harness::new("repair-seal-fail");
    let mut coordinator = h.coordinator(&h.config);
    let group = h.launch(&mut coordinator);
    fs::remove_file(h.config.env_file()).expect("remove env file");
    fs::create_dir(h.config.env_file()).expect("replace gate with directory");

    let request_id = new_id();
    let response = parse_response(&coordinator.handle_request(
        &stop_request(&request_id, BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_error(&response, ERR_AUTHORITY_UNAVAILABLE);
    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    assert_eq!(coordinator.record().phase, "quarantined");
    assert!(coordinator.record().current_group.is_none());
    assert!(coordinator
        .record()
        .group(&group)
        .and_then(|entry| entry.stop.as_ref())
        .is_none());
    let replay = parse_response(&coordinator.handle_request(
        &stop_request(&request_id, BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(replay["status"], "error", "{replay}");
    assert_eq!(group_target_starts(&h.systemd.calls()), 1);
}

#[test]
fn stop_group_never_accepts_when_registration_persist_fails() {
    let h = Harness::new("repair-persist-fail");
    let mut coordinator = h.coordinator(&h.config);
    let group = h.launch(&mut coordinator);
    fs::remove_dir_all(&h.config.durable_dir).expect("remove durable dir");
    fs::write(&h.config.durable_dir, b"not a directory").expect("block durable dir");

    let request_id = new_id();
    let response = parse_response(&coordinator.handle_request(
        &stop_request(&request_id, BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_error(&response, ERR_AUTHORITY_UNAVAILABLE);
    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    assert!(coordinator.record().current_group.is_none());
    assert!(coordinator
        .record()
        .group(&group)
        .and_then(|entry| entry.stop.as_ref())
        .is_none());
    assert!(
        !h.env_file_exists(),
        "the start gate must be sealed even when registration persistence fails"
    );
    let replay = parse_response(&coordinator.handle_request(
        &stop_request(&request_id, BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(replay["status"], "error", "{replay}");
    assert_eq!(group_target_starts(&h.systemd.calls()), 1);
}

#[test]
fn residual_descriptor_holder_quarantines_at_the_c_r5_deadline() {
    let h = Harness::new("repair-residual-holder");
    let mut config = h.config.clone();
    config.policy.stop_window_ms = 300;
    config.policy.kill_window_ms = 200;
    assert_eq!(config.policy.quarantine_deadline_window_ms(), 500);
    let mut coordinator = h.coordinator(&config);
    let group = h.launch(&mut coordinator);

    h.kernel.set_alsa(vec![
        open_substream(0, 0, 0, "playback", PIPEWIRE_PID),
        closed_substream(0, 0, 0, "capture"),
    ]);
    h.clock.advance_ms(10);
    coordinator.tick();
    let entry = coordinator.record().group(&group).expect("group record");
    assert_eq!(entry.granted_devices.len(), 1);
    assert_eq!(entry.granted_devices[0].node, "/dev/snd/pcmC0D0p");

    h.kernel.add_process(
        4000,
        500,
        "holder",
        BTreeMap::new(),
        "/user.slice/holder.scope",
    );
    h.kernel
        .set_process_fds(4000, vec!["/dev/snd/pcmC0D0p".into()]);

    let request_id = new_id();
    let accepted = parse_response(&coordinator.handle_request(
        &stop_request(&request_id, BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(accepted["status"], "accepted", "{accepted}");
    coordinator.tick();
    h.stop_group_units();
    h.clock.advance_ms(10);
    coordinator.tick();
    assert_eq!(
        coordinator.lifecycle_name(),
        "stopping",
        "a residual descriptor holder must prevent closure proof before the deadline"
    );

    h.clock.advance_ms(490);
    coordinator.tick();
    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    assert_eq!(coordinator.record().phase, "quarantined");
    assert!(coordinator.record().current_group.is_none());
    assert_eq!(group_target_starts(&h.systemd.calls()), 1);
    let entry = coordinator.record().group(&group).expect("group record");
    assert_eq!(entry.phase, "quarantined");
    let stop = entry.stop.as_ref().expect("stop record");
    assert_eq!(stop.request_id, request_id);
    assert_eq!(stop.status, "quarantined");
    assert!(
        stop.result_reasons
            .iter()
            .any(|reason| reason.contains("old handles or copies still reference")),
        "{:?}",
        stop.result_reasons
    );
    let persisted = read_json(&h.record_path());
    assert_eq!(persisted["phase"], "quarantined", "{persisted}");
    assert!(persisted["current_group"].is_null(), "{persisted}");
    assert_eq!(persisted["groups"][0]["phase"], "quarantined");
    assert_eq!(persisted["groups"][0]["stop"]["status"], "quarantined");
}

#[test]
fn slow_descriptor_holder_readback_quarantines_at_the_c_r5_deadline() {
    let h = Harness::new("repair-slow-holder-readback");
    let mut config = h.config.clone();
    config.policy.stop_window_ms = 800;
    config.policy.kill_window_ms = 200;
    assert_eq!(config.policy.quarantine_deadline_window_ms(), 500);

    let gate = Gate::new();
    let blocking = BlockingProcessFds::new(h.kernel.clone(), gate.clone());
    let mut coordinator = Coordinator::new(
        config,
        Arc::new(blocking.clone()),
        Arc::new(h.systemd.clone()),
    )
    .expect("coordinator");
    let group = h.launch(&mut coordinator);
    h.kernel.add_process(
        4000,
        500,
        "unrelated",
        BTreeMap::new(),
        "/user.slice/unrelated.scope",
    );

    let request_id = new_id();
    let accepted = parse_response(&coordinator.handle_request(
        &stop_request(&request_id, BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(accepted["status"], "accepted", "{accepted}");
    coordinator.tick();
    h.stop_group_units();
    h.clock.advance_ms(10);

    // The closure probe blocks reading the surviving process's descriptors.
    blocking.allow_next(0);
    gate.set_blocked(true);
    let handle = thread::spawn(move || {
        coordinator.tick();
        coordinator
    });
    gate.wait_entered(Duration::from_secs(2));

    h.clock.advance_ms(600);
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let persisted = read_json(&h.record_path());
        if persisted["phase"] == "quarantined" {
            assert!(persisted["current_group"].is_null(), "{persisted}");
            assert_eq!(persisted["groups"][0]["group"], group.as_str());
            assert_eq!(persisted["groups"][0]["phase"], "quarantined");
            let stop = &persisted["groups"][0]["stop"];
            assert_eq!(stop["request_id"], request_id, "{persisted}");
            assert_eq!(stop["status"], "quarantined", "{persisted}");
            let reasons = stop["result_reasons"].as_array().expect("stop reasons");
            assert!(
                reasons.iter().any(|reason| reason
                    .as_str()
                    .unwrap_or("")
                    .contains("quarantine deadline")),
                "{reasons:?}"
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "slow holder readback must still persist quarantine at the C-R5 deadline: {persisted}"
        );
        thread::sleep(Duration::from_millis(5));
    }

    gate.set_blocked(false);
    let mut coordinator = handle.join().expect("tick thread");
    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    assert_eq!(coordinator.record().phase, "quarantined");
    assert!(coordinator.record().current_group.is_none());
    assert_eq!(group_target_starts(&h.systemd.calls()), 1);
    let entry = coordinator.record().group(&group).expect("group record");
    assert_eq!(entry.phase, "quarantined");
    let stop = entry.stop.as_ref().expect("stop record");
    assert_eq!(stop.status, "quarantined");
    assert!(
        stop.result_reasons
            .iter()
            .any(|reason| reason.contains("quarantine deadline")),
        "{:?}",
        stop.result_reasons
    );
    let admission = parse_response(&coordinator.handle_request(
        &admission_request(&new_id(), BOOT, &group),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(admission["status"], "error", "{admission}");
    assert!(admission.get("evidence").is_none(), "{admission}");
}

#[test]
fn slow_manager_queries_still_stop_within_the_c_r5_deadline() {
    let h = Harness::new("repair-slow-manager-stop");
    let mut config = h.config.clone();
    config.policy.stop_window_ms = 800;
    config.policy.kill_window_ms = 200;
    assert_eq!(config.policy.quarantine_deadline_window_ms(), 500);
    let manager = Arc::new(DelayedSystemd::new(h.systemd.clone(), h.clock.clone(), 30));
    let mut coordinator =
        Coordinator::new(config, Arc::new(h.kernel.clone()), manager).expect("coordinator");
    let group = h.launch(&mut coordinator);

    let request_id = new_id();
    let accepted = parse_response(&coordinator.handle_request(
        &stop_request(&request_id, BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(accepted["status"], "accepted", "{accepted}");
    coordinator.tick();
    h.stop_group_units();
    coordinator.tick();

    assert_eq!(coordinator.lifecycle_name(), "stopped");
    assert_eq!(coordinator.record().phase, "stopped");
    assert!(coordinator.record().current_group.is_none());
    assert_eq!(
        coordinator.record().previous_group.as_deref(),
        Some(group.as_str())
    );
    assert!(coordinator.record().quarantine_reasons.is_empty());
    let entry = coordinator.record().group(&group).expect("group record");
    assert_eq!(entry.phase, "stopped");
    let stop = entry.stop.as_ref().expect("stop record");
    assert_eq!(stop.request_id, request_id);
    assert_eq!(stop.status, "stopped");
    assert!(stop.result_reasons.is_empty(), "{:?}", stop.result_reasons);
    assert_eq!(group_target_starts(&h.systemd.calls()), 1);
    let refs = entry.last_evidence.as_ref().expect("stop evidence");
    for reference in [&refs.members, &refs.devices, &refs.connections] {
        assert!(
            evidence_complete(std::path::Path::new(reference)),
            "evidence at {reference} is incomplete"
        );
    }
}

#[test]
fn slow_manager_queries_quarantine_when_evidence_misses_the_c_r5_deadline() {
    let h = Harness::new("repair-slow-manager-timeout");
    let mut config = h.config.clone();
    config.policy.stop_window_ms = 300;
    config.policy.kill_window_ms = 200;
    assert_eq!(config.policy.quarantine_deadline_window_ms(), 500);
    // Every manager query succeeds but one observation round already spends
    // more than the 500 ms accounting deadline: the stop must quarantine
    // rather than wait for closure evidence that cannot arrive in time.
    let manager = Arc::new(DelayedSystemd::new(h.systemd.clone(), h.clock.clone(), 130));
    let mut coordinator =
        Coordinator::new(config, Arc::new(h.kernel.clone()), manager).expect("coordinator");
    let group = h.launch(&mut coordinator);

    let request_id = new_id();
    let accepted = parse_response(&coordinator.handle_request(
        &stop_request(&request_id, BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(accepted["status"], "accepted", "{accepted}");
    coordinator.tick();

    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    assert_eq!(coordinator.record().phase, "quarantined");
    assert!(coordinator.record().current_group.is_none());
    assert_eq!(group_target_starts(&h.systemd.calls()), 1);
    let entry = coordinator.record().group(&group).expect("group record");
    assert_eq!(entry.phase, "quarantined");
    let stop = entry.stop.as_ref().expect("stop record");
    assert_eq!(stop.request_id, request_id);
    assert_eq!(stop.status, "quarantined");
    assert!(
        stop.result_reasons
            .iter()
            .any(|reason| reason.contains("quarantine deadline")),
        "{:?}",
        stop.result_reasons
    );
    let persisted = read_json(&h.record_path());
    assert_eq!(persisted["phase"], "quarantined", "{persisted}");
    assert!(persisted["current_group"].is_null(), "{persisted}");
    assert_eq!(persisted["groups"][0]["stop"]["status"], "quarantined");
    let admission = parse_response(&coordinator.handle_request(
        &admission_request(&new_id(), BOOT, &group),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(admission["status"], "error", "{admission}");
    assert!(admission.get("evidence").is_none(), "{admission}");
}

#[test]
fn late_complete_closure_after_budget_quarantines_without_new_generation() {
    let h = Harness::new("repair-late-complete-evidence");
    let mut config = h.config.clone();
    config.policy.stop_window_ms = 300;
    config.policy.kill_window_ms = 200;
    assert_eq!(config.policy.quarantine_deadline_window_ms(), 500);

    let gate = Gate::new();
    let blocking = BlockingProcessFds::new(h.kernel.clone(), gate.clone());
    let kernel = Arc::new(WatchdogFrozenKernel::new(
        blocking.clone(),
        thread::current().id(),
    ));
    let mut coordinator =
        Coordinator::new(config, kernel.clone(), Arc::new(h.systemd.clone())).expect("coordinator");
    let group = h.launch(&mut coordinator);
    h.kernel.add_process(
        4000,
        500,
        "unrelated",
        BTreeMap::new(),
        "/user.slice/unrelated.scope",
    );

    let request_id = new_id();
    let accepted = parse_response(&coordinator.handle_request(
        &stop_request(&request_id, BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(accepted["status"], "accepted", "{accepted}");
    coordinator.tick();
    h.stop_group_units();
    h.clock.advance_ms(10);

    // Keep the watchdog pinned before the deadline so only the serial thread
    // observes the late, complete closure snapshot.
    kernel.freeze_watchdog(h.clock.now_ns());
    blocking.allow_next(0);
    gate.set_blocked(true);
    let clock = h.clock.clone();
    let helper = thread::spawn(move || {
        gate.wait_entered(Duration::from_secs(2));
        clock.advance_ms(550);
        thread::sleep(Duration::from_millis(30));
        gate.set_blocked(false);
    });

    coordinator.tick();
    helper.join().expect("clock helper");

    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    assert_eq!(coordinator.record().phase, "quarantined");
    assert!(coordinator.record().current_group.is_none());
    assert_eq!(group_target_starts(&h.systemd.calls()), 1);
    let entry = coordinator.record().group(&group).expect("group record");
    assert_eq!(entry.phase, "quarantined");
    let stop = entry.stop.as_ref().expect("stop record");
    assert_eq!(stop.request_id, request_id);
    assert_eq!(stop.status, "quarantined");
    assert!(
        stop.result_reasons
            .iter()
            .any(|reason| reason.contains("quarantine deadline")),
        "{:?}",
        stop.result_reasons
    );
    let persisted = read_json(&h.record_path());
    assert_eq!(persisted["phase"], "quarantined", "{persisted}");
    assert!(persisted["current_group"].is_null(), "{persisted}");
    assert_eq!(persisted["groups"][0]["phase"], "quarantined");
    assert_eq!(persisted["groups"][0]["stop"]["status"], "quarantined");
    let admission = parse_response(&coordinator.handle_request(
        &admission_request(&new_id(), BOOT, &group),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(admission["status"], "error", "{admission}");
    assert!(admission.get("evidence").is_none(), "{admission}");
}

#[test]
fn stop_decision_and_evidence_share_one_manager_observation() {
    let h = Harness::new("repair-single-observation");
    let mut config = h.config.clone();
    config.policy.stop_window_ms = 800;
    config.policy.kill_window_ms = 200;
    let manager = Arc::new(CountingSystemd::new(h.systemd.clone()));
    let mut coordinator =
        Coordinator::new(config, Arc::new(h.kernel.clone()), manager.clone()).expect("coordinator");
    let group = h.launch(&mut coordinator);

    let request_id = new_id();
    let accepted = parse_response(&coordinator.handle_request(
        &stop_request(&request_id, BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(accepted["status"], "accepted", "{accepted}");
    coordinator.tick();
    assert_eq!(coordinator.lifecycle_name(), "stopping");

    // The deciding tick both proves closure and writes the evidence files.
    // It must read each fixed unit and the job table exactly once.
    h.stop_group_units();
    h.clock.advance_ms(10);
    manager.reset();
    coordinator.tick();

    assert_eq!(coordinator.lifecycle_name(), "stopped");
    assert_eq!(
        manager.snapshot(),
        (3, 1, 0),
        "one observation of the three fixed units and the job table must serve both the decision and the evidence"
    );
    let entry = coordinator.record().group(&group).expect("group record");
    let stop = entry.stop.as_ref().expect("stop record");
    assert_eq!(stop.status, "stopped");
    let refs = entry.last_evidence.as_ref().expect("evidence refs");
    for reference in [&refs.members, &refs.devices, &refs.connections] {
        assert!(
            evidence_complete(std::path::Path::new(reference)),
            "evidence at {reference} is incomplete"
        );
    }
}

/// Launches a group where two members start but the wireplumber member is
/// never recorded as started, then lets the launch window expire so the
/// supervisor enters a stop for that partial group.
fn launch_partial_group_with_unrecorded_wireplumber(
    h: &Harness,
    coordinator: &mut Coordinator,
) -> String {
    coordinator.start().expect("start coordinator");
    let group = coordinator
        .record()
        .current_group
        .clone()
        .expect("candidate group");
    h.activate_group_for(&group, &h.config.supervisor_invocation);
    h.kernel.remove_process(WIREPLUMBER_PID);
    h.kernel.set_cgroup(CGROUP_WIREPLUMBER, 0, Vec::new());
    {
        let mut state = h.systemd.state();
        state.units.insert(
            "luwe-audio-wireplumber.service".to_string(),
            inactive_unit("luwe-audio-wireplumber.service"),
        );
        state
            .started_this_boot
            .remove("luwe-audio-wireplumber.service");
        state
            .last_invocations
            .remove("luwe-audio-wireplumber.service");
    }
    h.clock.advance_ms(200);
    coordinator.tick();
    assert_eq!(coordinator.lifecycle_name(), "stopping");
    let entry = coordinator.record().group(&group).expect("group record");
    let member = entry
        .member("luwe-audio-wireplumber.service")
        .expect("wireplumber member");
    assert!(
        !member.started,
        "wireplumber must stay unrecorded as started"
    );
    group
}

#[test]
fn unrecorded_member_journal_activity_quarantines_at_the_c_r5_deadline() {
    let h = Harness::new("repair-unrecorded-journal-activity");
    let mut config = h.config.clone();
    config.policy.stop_window_ms = 300;
    config.policy.kill_window_ms = 200;
    assert_eq!(config.policy.quarantine_deadline_window_ms(), 500);
    let mut coordinator = h.coordinator(&config);
    let group = launch_partial_group_with_unrecorded_wireplumber(&h, &mut coordinator);

    coordinator.tick();
    h.stop_group_units();
    h.systemd
        .mark_journal_activity("luwe-audio-wireplumber.service");
    h.clock.advance_ms(10);
    coordinator.tick();
    assert_eq!(
        coordinator.lifecycle_name(),
        "stopping",
        "journal history for an unrecorded member must be judged inside the 500 ms deadline"
    );

    h.clock.advance_ms(520);
    coordinator.tick();
    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    assert_eq!(coordinator.record().phase, "quarantined");
    assert!(coordinator.record().current_group.is_none());
    assert_eq!(group_target_starts(&h.systemd.calls()), 1);
    let entry = coordinator.record().group(&group).expect("group record");
    assert_eq!(entry.phase, "quarantined");
    let stop = entry.stop.as_ref().expect("stop record");
    assert_eq!(stop.status, "quarantined");
    assert!(
        stop.result_reasons
            .iter()
            .any(|reason| reason
                .contains("journal shows activity for luwe-audio-wireplumber.service")),
        "{:?}",
        stop.result_reasons
    );
    assert!(
        stop.result_reasons
            .iter()
            .any(|reason| reason.contains("quarantine deadline")),
        "{:?}",
        stop.result_reasons
    );
    let persisted = read_json(&h.record_path());
    assert_eq!(persisted["phase"], "quarantined", "{persisted}");
    assert!(persisted["current_group"].is_null(), "{persisted}");
    assert_eq!(persisted["groups"][0]["stop"]["status"], "quarantined");
}

#[test]
fn blocked_journal_probe_for_unrecorded_member_quarantines_at_the_c_r5_deadline() {
    let h = Harness::new("repair-blocked-unrecorded-journal");
    let mut config = h.config.clone();
    config.policy.stop_window_ms = 300;
    config.policy.kill_window_ms = 200;
    assert_eq!(config.policy.quarantine_deadline_window_ms(), 500);
    let gate = Gate::new();
    let manager = Arc::new(BlockingJournal {
        inner: h.systemd.clone(),
        gate: gate.clone(),
    });
    let mut coordinator =
        Coordinator::new(config, Arc::new(h.kernel.clone()), manager).expect("coordinator");
    let group = launch_partial_group_with_unrecorded_wireplumber(&h, &mut coordinator);

    coordinator.tick();
    h.stop_group_units();
    h.clock.advance_ms(10);

    // The unrecorded member's journal readback is decision-bearing and must
    // not hand the stop over to a later evidence stage.
    gate.set_blocked(true);
    let handle = thread::spawn(move || {
        coordinator.tick();
        coordinator
    });
    gate.wait_entered(Duration::from_secs(2));
    h.clock.advance_ms(550);

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let persisted = read_json(&h.record_path());
        if persisted["phase"] == "quarantined" {
            assert!(persisted["current_group"].is_null(), "{persisted}");
            assert_eq!(persisted["groups"][0]["phase"], "quarantined");
            let stop = &persisted["groups"][0]["stop"];
            assert_eq!(stop["status"], "quarantined", "{persisted}");
            let reasons = stop["result_reasons"].as_array().expect("stop reasons");
            assert!(
                reasons.iter().any(|reason| reason
                    .as_str()
                    .unwrap_or("")
                    .contains("quarantine deadline")),
                "{reasons:?}"
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "watchdog did not persist quarantine while the journal readback was blocked: {persisted}"
        );
        thread::sleep(Duration::from_millis(5));
    }

    gate.set_blocked(false);
    let mut coordinator = handle.join().expect("tick thread");
    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    assert_eq!(coordinator.record().phase, "quarantined");
    assert!(coordinator.record().current_group.is_none());
    assert_eq!(group_target_starts(&h.systemd.calls()), 1);
    let admission = parse_response(&coordinator.handle_request(
        &admission_request(&new_id(), BOOT, &group),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(admission["status"], "error", "{admission}");
    assert!(admission.get("evidence").is_none(), "{admission}");
}

fn confirmation_payload(group: &str, observed_at_ns: u64) -> String {
    format!(
        "{{\"source\":\"alsa-driver-confirmation\",\"boot\":\"{BOOT}\",\"previous_group\":\"{group}\",\"all_handles_closed\":true,\"copies_reclaimed\":true,\"close_stops_immediately\":true,\"observed_at_ns\":{observed_at_ns}}}"
    )
}

/// Serves the authority-confirmation FIFO with a bounded one-payload
/// handshake. All opens are non-blocking, so a regression that skips the
/// read cannot park the helper or `Drop`. The affirmative document is
/// written exactly once; after the first reader closes (observed through
/// `ENXIO`), any later reader is closed immediately without a second
/// document, so a duplicate read gets EOF instead of a second JSON copy.
struct ConfirmationFifo {
    state: Arc<ConfirmationFifoState>,
    stopped: Arc<StopSignal>,
    handle: Option<thread::JoinHandle<()>>,
    path: std::path::PathBuf,
}

struct ConfirmationFifoState {
    payload_writes: AtomicUsize,
    second_reads: AtomicUsize,
}

struct StopSignal {
    stop: AtomicBool,
    done: Mutex<bool>,
    done_cv: Condvar,
}

impl ConfirmationFifo {
    fn new(
        path: std::path::PathBuf,
        clock: Arc<ManualClock>,
        first_advance_ms: u64,
        payload: String,
    ) -> Self {
        let c_path = CString::new(path.as_os_str().as_bytes()).expect("fifo path");
        let result = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(
            result,
            0,
            "mkfifo {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
        let state = Arc::new(ConfirmationFifoState {
            payload_writes: AtomicUsize::new(0),
            second_reads: AtomicUsize::new(0),
        });
        let stopped = Arc::new(StopSignal {
            stop: AtomicBool::new(false),
            done: Mutex::new(false),
            done_cv: Condvar::new(),
        });
        let worker_state = state.clone();
        let worker_stopped = stopped.clone();
        let fifo_path = path.clone();
        let handle = thread::spawn(move || {
            let mut first_closed = false;
            while !worker_stopped.stop.load(Ordering::SeqCst) {
                let mut file = match fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&fifo_path)
                {
                    Ok(file) => file,
                    Err(error) if error.raw_os_error() == Some(libc::ENXIO) => {
                        if worker_state.payload_writes.load(Ordering::SeqCst) > 0 {
                            first_closed = true;
                        }
                        thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(_) => break,
                };
                let first = worker_state
                    .payload_writes
                    .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok();
                if first {
                    if first_advance_ms > 0 {
                        clock.advance_ms(first_advance_ms);
                    }
                    if file.write_all(payload.as_bytes()).is_err() || file.flush().is_err() {
                        break;
                    }
                    drop(file);
                    thread::sleep(Duration::from_millis(5));
                    continue;
                }
                let was_closed = first_closed;
                drop(file);
                if was_closed {
                    worker_state.second_reads.fetch_add(1, Ordering::SeqCst);
                }
                thread::sleep(Duration::from_millis(5));
            }
            let mut done = worker_stopped.done.lock().unwrap();
            *done = true;
            worker_stopped.done_cv.notify_all();
        });
        Self {
            state,
            stopped,
            handle: Some(handle),
            path,
        }
    }

    fn payload_writes(&self) -> usize {
        self.state.payload_writes.load(Ordering::SeqCst)
    }

    fn second_reads(&self) -> usize {
        self.state.second_reads.load(Ordering::SeqCst)
    }

    fn assert_delivered_once(&self) {
        assert_eq!(
            self.payload_writes(),
            1,
            "confirmation FIFO did not deliver exactly one document"
        );
        assert_eq!(
            self.second_reads(),
            0,
            "confirmation FIFO observed a duplicate reader"
        );
    }
}

impl Drop for ConfirmationFifo {
    fn drop(&mut self) {
        self.stopped.stop.store(true, Ordering::SeqCst);
        {
            let done = self.stopped.done.lock().unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            let (done, _) = self
                .stopped
                .done_cv
                .wait_timeout_while(
                    done,
                    deadline.saturating_duration_since(Instant::now()),
                    |done| !*done,
                )
                .unwrap();
            assert!(*done, "confirmation FIFO helper did not stop boundedly");
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.path);
    }
}

struct Gate {
    block: Mutex<bool>,
    entered: Mutex<bool>,
    block_cv: Condvar,
    entered_cv: Condvar,
}

impl Gate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            block: Mutex::new(false),
            entered: Mutex::new(false),
            block_cv: Condvar::new(),
            entered_cv: Condvar::new(),
        })
    }

    fn set_blocked(&self, value: bool) {
        let mut block = self.block.lock().unwrap();
        *block = value;
        self.block_cv.notify_all();
    }

    fn wait_entered(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut entered = self.entered.lock().unwrap();
        while !*entered {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "manager call did not block in time");
            let (guard, _) = self.entered_cv.wait_timeout(entered, remaining).unwrap();
            entered = guard;
        }
    }

    fn enter_and_wait(&self) {
        let mut block = self.block.lock().unwrap();
        if !*block {
            return;
        }
        {
            let mut entered = self.entered.lock().unwrap();
            *entered = true;
            self.entered_cv.notify_all();
        }
        while *block {
            let (guard, _) = self
                .block_cv
                .wait_timeout(block, Duration::from_millis(50))
                .unwrap();
            block = guard;
        }
    }
}

struct BlockingJobs {
    inner: FakeSystemd,
    gate: Arc<Gate>,
}

impl SystemdManager for BlockingJobs {
    fn show_unit(&self, unit: &str) -> Result<UnitState, String> {
        self.inner.show_unit(unit)
    }

    fn list_jobs(&self) -> Result<Vec<JobEntry>, String> {
        self.gate.enter_and_wait();
        self.inner.list_jobs()
    }

    fn start_unit(&self, unit: &str) -> Result<(), String> {
        self.inner.start_unit(unit)
    }

    fn stop_unit(&self, unit: &str) -> Result<(), String> {
        self.inner.stop_unit(unit)
    }

    fn kill_unit(&self, unit: &str, signal: &str) -> Result<(), String> {
        self.inner.kill_unit(unit, signal)
    }

    fn unit_was_started_this_boot(&self, unit: &str) -> Result<bool, String> {
        self.inner.unit_was_started_this_boot(unit)
    }

    fn unit_has_journal_activity(&self, unit: &str) -> Result<bool, String> {
        self.inner.unit_has_journal_activity(unit)
    }

    fn last_invocation_id(&self, unit: &str) -> Option<String> {
        self.inner.last_invocation_id(unit)
    }
}

struct BlockingShowUnit {
    inner: FakeSystemd,
    gate: Arc<Gate>,
}

impl SystemdManager for BlockingShowUnit {
    fn show_unit(&self, unit: &str) -> Result<UnitState, String> {
        self.gate.enter_and_wait();
        self.inner.show_unit(unit)
    }

    fn list_jobs(&self) -> Result<Vec<JobEntry>, String> {
        self.inner.list_jobs()
    }

    fn start_unit(&self, unit: &str) -> Result<(), String> {
        self.inner.start_unit(unit)
    }

    fn stop_unit(&self, unit: &str) -> Result<(), String> {
        self.inner.stop_unit(unit)
    }

    fn kill_unit(&self, unit: &str, signal: &str) -> Result<(), String> {
        self.inner.kill_unit(unit, signal)
    }

    fn unit_was_started_this_boot(&self, unit: &str) -> Result<bool, String> {
        self.inner.unit_was_started_this_boot(unit)
    }

    fn unit_has_journal_activity(&self, unit: &str) -> Result<bool, String> {
        self.inner.unit_has_journal_activity(unit)
    }

    fn last_invocation_id(&self, unit: &str) -> Option<String> {
        self.inner.last_invocation_id(unit)
    }
}

/// System manager whose read queries consume simulated monotonic time, and
/// which hides the invocation symlink while still advertising the last
/// invocation through `show_unit` (the state that used to trigger an extra
/// serial `show_unit` probe per member).
struct DelayedSystemd {
    inner: FakeSystemd,
    clock: Arc<ManualClock>,
    show_delay_ms: u64,
    jobs_delay_ms: u64,
    hide_invocation_symlink: bool,
}

impl DelayedSystemd {
    fn new(inner: FakeSystemd, clock: Arc<ManualClock>, delay_ms: u64) -> Self {
        Self::new_segmented(inner, clock, delay_ms, delay_ms)
    }

    fn new_segmented(
        inner: FakeSystemd,
        clock: Arc<ManualClock>,
        show_delay_ms: u64,
        jobs_delay_ms: u64,
    ) -> Self {
        Self {
            inner,
            clock,
            show_delay_ms,
            jobs_delay_ms,
            hide_invocation_symlink: true,
        }
    }

    fn show_delay(&self) {
        self.clock.advance_ms(self.show_delay_ms);
    }

    fn jobs_delay(&self) {
        self.clock.advance_ms(self.jobs_delay_ms);
    }

    fn delayed_show(&self, unit: &str) -> Result<UnitState, String> {
        self.show_delay();
        let mut state = self.inner.show_unit(unit)?;
        if self.hide_invocation_symlink && state.invocation_id.is_none() {
            state.invocation_id = self.inner.last_invocation_id(unit);
        }
        Ok(state)
    }
}

impl SystemdManager for DelayedSystemd {
    fn show_unit(&self, unit: &str) -> Result<UnitState, String> {
        self.delayed_show(unit)
    }

    fn list_jobs(&self) -> Result<Vec<JobEntry>, String> {
        self.jobs_delay();
        self.inner.list_jobs()
    }

    fn start_unit(&self, unit: &str) -> Result<(), String> {
        self.inner.start_unit(unit)
    }

    fn stop_unit(&self, unit: &str) -> Result<(), String> {
        self.inner.stop_unit(unit)
    }

    fn kill_unit(&self, unit: &str, signal: &str) -> Result<(), String> {
        self.inner.kill_unit(unit, signal)
    }

    fn unit_was_started_this_boot(&self, unit: &str) -> Result<bool, String> {
        if self.hide_invocation_symlink {
            let state = self.delayed_show(unit)?;
            return Ok(state.was_started_this_boot());
        }
        self.inner.unit_was_started_this_boot(unit)
    }

    fn unit_has_journal_activity(&self, unit: &str) -> Result<bool, String> {
        self.inner.unit_has_journal_activity(unit)
    }

    fn last_invocation_id(&self, unit: &str) -> Option<String> {
        if self.hide_invocation_symlink {
            None
        } else {
            self.inner.last_invocation_id(unit)
        }
    }
}

/// System manager whose read queries consume simulated monotonic time so the
/// C-R5 budget can be exercised with representative workloads.
struct TimedSystemd {
    inner: FakeSystemd,
    clock: Arc<ManualClock>,
    query_delay_ms: u64,
}

impl TimedSystemd {
    fn new(inner: FakeSystemd, clock: Arc<ManualClock>, query_delay_ms: u64) -> Self {
        Self {
            inner,
            clock,
            query_delay_ms,
        }
    }
}

impl SystemdManager for TimedSystemd {
    fn show_unit(&self, unit: &str) -> Result<UnitState, String> {
        self.clock.advance_ms(self.query_delay_ms);
        self.inner.show_unit(unit)
    }

    fn list_jobs(&self) -> Result<Vec<JobEntry>, String> {
        self.clock.advance_ms(self.query_delay_ms);
        self.inner.list_jobs()
    }

    fn start_unit(&self, unit: &str) -> Result<(), String> {
        self.inner.start_unit(unit)
    }

    fn stop_unit(&self, unit: &str) -> Result<(), String> {
        self.inner.stop_unit(unit)
    }

    fn kill_unit(&self, unit: &str, signal: &str) -> Result<(), String> {
        self.inner.kill_unit(unit, signal)
    }

    fn unit_was_started_this_boot(&self, unit: &str) -> Result<bool, String> {
        self.inner.unit_was_started_this_boot(unit)
    }

    fn unit_has_journal_activity(&self, unit: &str) -> Result<bool, String> {
        self.inner.unit_has_journal_activity(unit)
    }

    fn last_invocation_id(&self, unit: &str) -> Option<String> {
        self.inner.last_invocation_id(unit)
    }
}

/// Production scans the descriptor table with a fixed worker count so the
/// C-R5 timing model is host-independent. The production scan runs
/// on worker threads whenever it uses the parallel batch; the serial
/// fallback runs inline on the coordinator thread. This fixture charges the
/// measured serial descriptor cost divided by the fixed batch size for a
/// parallel batch and in full for a serial batch, so a serial regression is
/// recorded and fails this same test.
const DESCRIPTOR_SCAN_WORKERS: usize = 4;

/// Fresh QA-class 4-vCPU KVM Arch VM (systemd 262, release Rust probe):
/// 100 x 32 `/dev/null` fds plus one 800-fd socket holder (4313 descriptors
/// total) took 23.7-38.4 ms serially, so the conservative per-fd cost is
/// 8.9 us. Manager segments were ~9.7 ms show / 5.5 ms list-jobs / 3.6 ms
/// journal, and graceful member termination with a 200 ms handler took
/// 228-231 ms. The old 1291 ms figure was a different capture path without
/// a usable fd distribution and is not reused as a per-fd constant.
const QA_SERIAL_FD_NS: u64 = 8_900;

struct TimedDescriptorKernel {
    inner: FakeKernelView,
    clock: Arc<ManualClock>,
    owner_thread: ThreadId,
    meta_calls: Arc<AtomicUsize>,
    call_index: AtomicUsize,
    off_owner_calls: AtomicUsize,
    scanned_serial_ns: AtomicU64,
    charged_serial_ns: AtomicU64,
    serialized_calls: AtomicUsize,
}

impl TimedDescriptorKernel {
    fn new(inner: FakeKernelView, clock: Arc<ManualClock>) -> Self {
        Self {
            inner,
            clock,
            owner_thread: thread::current().id(),
            meta_calls: Arc::new(AtomicUsize::new(0)),
            call_index: AtomicUsize::new(0),
            off_owner_calls: AtomicUsize::new(0),
            scanned_serial_ns: AtomicU64::new(0),
            charged_serial_ns: AtomicU64::new(0),
            serialized_calls: AtomicUsize::new(0),
        }
    }

    fn reset_meta_calls(&self) {
        self.meta_calls.store(0, Ordering::SeqCst);
    }

    fn meta_calls(&self) -> usize {
        self.meta_calls.load(Ordering::SeqCst)
    }

    fn serialized_calls(&self) -> usize {
        self.serialized_calls.load(Ordering::SeqCst)
    }
}

impl KernelView for TimedDescriptorKernel {
    fn boot_id(&self) -> Result<String, String> {
        self.inner.boot_id()
    }

    fn monotonic_now_ns(&self) -> u64 {
        self.inner.monotonic_now_ns()
    }

    fn process_start_time(&self, pid: u32) -> Option<u64> {
        self.meta_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.process_start_time(pid)
    }

    fn process_comm(&self, pid: u32) -> Option<String> {
        self.inner.process_comm(pid)
    }

    fn process_environ(&self, pid: u32) -> Option<BTreeMap<String, String>> {
        self.inner.process_environ(pid)
    }

    fn process_cgroup(&self, pid: u32) -> Option<String> {
        self.meta_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.process_cgroup(pid)
    }

    fn all_pids(&self) -> Result<Vec<u32>, String> {
        self.inner.all_pids()
    }

    fn cgroup_populated(&self, cgroup: &str) -> Result<Option<u64>, String> {
        self.inner.cgroup_populated(cgroup)
    }

    fn cgroup_procs(&self, cgroup: &str) -> Result<Vec<u32>, String> {
        self.inner.cgroup_procs(cgroup)
    }

    fn alsa_substreams(&self) -> Result<Vec<AlsaSubstream>, String> {
        self.inner.alsa_substreams()
    }

    fn process_fds(&self, pid: u32) -> Result<Vec<FdEntry>, String> {
        let fds = self.inner.process_fds(pid)?;
        let total_pids = self
            .inner
            .all_pids()
            .map(|pids| pids.len())
            .unwrap_or(1)
            .max(1);
        if thread::current().id() != self.owner_thread {
            self.off_owner_calls.fetch_add(1, Ordering::SeqCst);
        }
        let index = self.call_index.fetch_add(1, Ordering::SeqCst);
        let serial_ns = (fds.len() as u64).saturating_mul(QA_SERIAL_FD_NS);
        let workers = DESCRIPTOR_SCAN_WORKERS.min(total_pids) as u64;
        let share_ns = serial_ns / workers.max(1);
        self.scanned_serial_ns
            .fetch_add(serial_ns, Ordering::SeqCst);
        self.charged_serial_ns.fetch_add(share_ns, Ordering::SeqCst);
        self.clock.advance_ns(share_ns);
        if index + 1 == total_pids {
            if self.off_owner_calls.load(Ordering::SeqCst) == 0 {
                let shortfall = self
                    .scanned_serial_ns
                    .load(Ordering::SeqCst)
                    .saturating_sub(self.charged_serial_ns.load(Ordering::SeqCst));
                self.clock.advance_ns(shortfall);
                self.serialized_calls
                    .fetch_add(total_pids, Ordering::SeqCst);
            }
            self.call_index.store(0, Ordering::SeqCst);
            self.scanned_serial_ns.store(0, Ordering::SeqCst);
            self.charged_serial_ns.store(0, Ordering::SeqCst);
            self.off_owner_calls.store(0, Ordering::SeqCst);
        }
        Ok(fds)
    }

    fn unix_sockets(&self) -> Result<Vec<UnixSocket>, String> {
        self.inner.unix_sockets()
    }
}

/// System manager that blocks only on journal history probes, so a blocked
/// unrecorded-member history read can be observed at the quarantine deadline.
struct BlockingJournal {
    inner: FakeSystemd,
    gate: Arc<Gate>,
}

impl SystemdManager for BlockingJournal {
    fn show_unit(&self, unit: &str) -> Result<UnitState, String> {
        self.inner.show_unit(unit)
    }

    fn list_jobs(&self) -> Result<Vec<JobEntry>, String> {
        self.inner.list_jobs()
    }

    fn start_unit(&self, unit: &str) -> Result<(), String> {
        self.inner.start_unit(unit)
    }

    fn stop_unit(&self, unit: &str) -> Result<(), String> {
        self.inner.stop_unit(unit)
    }

    fn kill_unit(&self, unit: &str, signal: &str) -> Result<(), String> {
        self.inner.kill_unit(unit, signal)
    }

    fn unit_was_started_this_boot(&self, unit: &str) -> Result<bool, String> {
        self.inner.unit_was_started_this_boot(unit)
    }

    fn unit_has_journal_activity(&self, unit: &str) -> Result<bool, String> {
        self.gate.enter_and_wait();
        self.inner.unit_has_journal_activity(unit)
    }

    fn last_invocation_id(&self, unit: &str) -> Option<String> {
        self.inner.last_invocation_id(unit)
    }
}

/// System manager that counts each read so a stop tick can prove it did not
/// repeat the member, job or journal observations between decision and
/// evidence.
struct CountingSystemd {
    inner: FakeSystemd,
    show_calls: AtomicUsize,
    job_calls: AtomicUsize,
    journal_calls: AtomicUsize,
}

impl CountingSystemd {
    fn new(inner: FakeSystemd) -> Self {
        Self {
            inner,
            show_calls: AtomicUsize::new(0),
            job_calls: AtomicUsize::new(0),
            journal_calls: AtomicUsize::new(0),
        }
    }

    fn reset(&self) {
        self.show_calls.store(0, Ordering::SeqCst);
        self.job_calls.store(0, Ordering::SeqCst);
        self.journal_calls.store(0, Ordering::SeqCst);
    }

    fn snapshot(&self) -> (usize, usize, usize) {
        (
            self.show_calls.load(Ordering::SeqCst),
            self.job_calls.load(Ordering::SeqCst),
            self.journal_calls.load(Ordering::SeqCst),
        )
    }
}

impl SystemdManager for CountingSystemd {
    fn show_unit(&self, unit: &str) -> Result<UnitState, String> {
        self.show_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.show_unit(unit)
    }

    fn list_jobs(&self) -> Result<Vec<JobEntry>, String> {
        self.job_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.list_jobs()
    }

    fn start_unit(&self, unit: &str) -> Result<(), String> {
        self.inner.start_unit(unit)
    }

    fn stop_unit(&self, unit: &str) -> Result<(), String> {
        self.inner.stop_unit(unit)
    }

    fn kill_unit(&self, unit: &str, signal: &str) -> Result<(), String> {
        self.inner.kill_unit(unit, signal)
    }

    fn unit_was_started_this_boot(&self, unit: &str) -> Result<bool, String> {
        self.inner.unit_was_started_this_boot(unit)
    }

    fn unit_has_journal_activity(&self, unit: &str) -> Result<bool, String> {
        self.journal_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.unit_has_journal_activity(unit)
    }

    fn last_invocation_id(&self, unit: &str) -> Option<String> {
        self.inner.last_invocation_id(unit)
    }
}

struct GateRelease(Arc<Gate>);

impl Drop for GateRelease {
    fn drop(&mut self) {
        self.0.set_blocked(false);
    }
}

struct WatchdogFrozenKernel {
    inner: Arc<dyn KernelView>,
    observer: ThreadId,
    freeze: AtomicBool,
    frozen_ns: AtomicU64,
}

impl WatchdogFrozenKernel {
    fn new(inner: impl KernelView + 'static, observer: ThreadId) -> Self {
        Self {
            inner: Arc::new(inner),
            observer,
            freeze: AtomicBool::new(false),
            frozen_ns: AtomicU64::new(0),
        }
    }

    fn freeze_watchdog(&self, now_ns: u64) {
        self.frozen_ns.store(now_ns, Ordering::SeqCst);
        self.freeze.store(true, Ordering::SeqCst);
    }
}

impl KernelView for WatchdogFrozenKernel {
    fn boot_id(&self) -> Result<String, String> {
        self.inner.boot_id()
    }

    fn monotonic_now_ns(&self) -> u64 {
        if self.freeze.load(Ordering::SeqCst) && thread::current().id() != self.observer {
            return self.frozen_ns.load(Ordering::SeqCst);
        }
        self.inner.monotonic_now_ns()
    }

    fn process_start_time(&self, pid: u32) -> Option<u64> {
        self.inner.process_start_time(pid)
    }

    fn process_comm(&self, pid: u32) -> Option<String> {
        self.inner.process_comm(pid)
    }

    fn process_environ(&self, pid: u32) -> Option<BTreeMap<String, String>> {
        self.inner.process_environ(pid)
    }

    fn process_cgroup(&self, pid: u32) -> Option<String> {
        self.inner.process_cgroup(pid)
    }

    fn all_pids(&self) -> Result<Vec<u32>, String> {
        self.inner.all_pids()
    }

    fn cgroup_populated(&self, cgroup: &str) -> Result<Option<u64>, String> {
        self.inner.cgroup_populated(cgroup)
    }

    fn cgroup_procs(&self, cgroup: &str) -> Result<Vec<u32>, String> {
        self.inner.cgroup_procs(cgroup)
    }

    fn alsa_substreams(&self) -> Result<Vec<AlsaSubstream>, String> {
        self.inner.alsa_substreams()
    }

    fn process_fds(&self, pid: u32) -> Result<Vec<FdEntry>, String> {
        self.inner.process_fds(pid)
    }

    fn unix_sockets(&self) -> Result<Vec<UnixSocket>, String> {
        self.inner.unix_sockets()
    }
}

/// Forwarding kernel view that gates the all-process descriptor scan once the
/// armed number of reads has been consumed, so tests can slow the closure
/// probe or the full evidence capture at a chosen point.
#[derive(Clone)]
struct BlockingProcessFds {
    inner: FakeKernelView,
    gate: Arc<Gate>,
    allowed_calls: Arc<AtomicUsize>,
    calls: Arc<AtomicUsize>,
}

impl BlockingProcessFds {
    fn new(inner: FakeKernelView, gate: Arc<Gate>) -> Self {
        Self {
            inner,
            gate,
            allowed_calls: Arc::new(AtomicUsize::new(usize::MAX)),
            calls: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn allow_next(&self, count: usize) {
        let base = self.calls.load(Ordering::SeqCst);
        self.allowed_calls.store(base + count, Ordering::SeqCst);
    }
}

impl KernelView for BlockingProcessFds {
    fn boot_id(&self) -> Result<String, String> {
        self.inner.boot_id()
    }

    fn monotonic_now_ns(&self) -> u64 {
        self.inner.monotonic_now_ns()
    }

    fn process_start_time(&self, pid: u32) -> Option<u64> {
        self.inner.process_start_time(pid)
    }

    fn process_comm(&self, pid: u32) -> Option<String> {
        self.inner.process_comm(pid)
    }

    fn process_environ(&self, pid: u32) -> Option<BTreeMap<String, String>> {
        self.inner.process_environ(pid)
    }

    fn process_cgroup(&self, pid: u32) -> Option<String> {
        self.inner.process_cgroup(pid)
    }

    fn all_pids(&self) -> Result<Vec<u32>, String> {
        self.inner.all_pids()
    }

    fn cgroup_populated(&self, cgroup: &str) -> Result<Option<u64>, String> {
        self.inner.cgroup_populated(cgroup)
    }

    fn cgroup_procs(&self, cgroup: &str) -> Result<Vec<u32>, String> {
        self.inner.cgroup_procs(cgroup)
    }

    fn alsa_substreams(&self) -> Result<Vec<AlsaSubstream>, String> {
        self.inner.alsa_substreams()
    }

    fn process_fds(&self, pid: u32) -> Result<Vec<FdEntry>, String> {
        let index = self.calls.fetch_add(1, Ordering::SeqCst);
        if index >= self.allowed_calls.load(Ordering::SeqCst) {
            self.gate.enter_and_wait();
        }
        self.inner.process_fds(pid)
    }

    fn unix_sockets(&self) -> Result<Vec<UnixSocket>, String> {
        self.inner.unix_sockets()
    }
}

#[test]
fn stop_seal_and_watchdog_stay_bounded_when_manager_hangs() {
    let h = Harness::new("repair-watchdog");
    let gate = Gate::new();
    let manager = Arc::new(BlockingJobs {
        inner: h.systemd.clone(),
        gate: gate.clone(),
    });
    let mut coordinator = Coordinator::new(h.config.clone(), Arc::new(h.kernel.clone()), manager)
        .expect("coordinator");
    let group = h.launch(&mut coordinator);

    gate.set_blocked(true);
    let accepted = parse_response(&coordinator.handle_request(
        &stop_request(&new_id(), BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(accepted["status"], "accepted", "{accepted}");
    assert!(!h.env_file_exists());
    assert!(fixed_unit_stops(&h.systemd.calls()).is_empty());

    let handle = thread::spawn(move || {
        coordinator.tick();
        coordinator
    });
    gate.wait_entered(Duration::from_secs(2));

    h.clock.advance_ms(45);
    let deadline = Instant::now() + Duration::from_secs(3);
    while fixed_unit_kills(&h.systemd.calls()).len() < 3 {
        assert!(
            Instant::now() < deadline,
            "watchdog did not issue SIGKILL while the main loop was blocked"
        );
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        !handle.is_finished(),
        "main loop should still be blocked in list_jobs"
    );

    h.clock.advance_ms(30);
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let persisted = fs::read_to_string(h.record_path())
            .ok()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok());
        if let Some(value) = persisted {
            if value["phase"] == "quarantined" {
                assert_eq!(value["groups"][0]["stop"]["status"], "quarantined");
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "watchdog did not persist quarantine while the main loop was blocked"
        );
        thread::sleep(Duration::from_millis(5));
    }

    gate.set_blocked(false);
    let coordinator = handle.join().expect("tick thread");
    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    assert_eq!(coordinator.record().phase, "quarantined");
    assert_eq!(fixed_unit_kills(&h.systemd.calls()).len(), 3);
}

#[test]
fn active_snapshot_records_listener_and_group_server_sockets() {
    let h = Harness::new("repair-connections");
    let mut coordinator = h.coordinator(&h.config);
    let group = h.launch(&mut coordinator);
    let endpoint = h.config.root.join("pipewire-0");
    let endpoint_string = endpoint.to_string_lossy().into_owned();
    h.kernel.set_unix_sockets(vec![
        listener_socket(9001, &endpoint_string),
        anonymous_socket(9003),
    ]);
    h.kernel
        .set_process_fds(PIPEWIRE_PID, vec!["socket:[9003]".into()]);
    h.clock.advance_ms(10);
    coordinator.tick();

    let entry = coordinator.record().group(&group).expect("group record");
    assert!(entry
        .channels
        .iter()
        .any(|channel| channel.kind == "listener"
            && channel.inode == Some(9001)
            && channel.path.as_deref() == Some(endpoint_string.as_str())));
    assert!(entry
        .channels
        .iter()
        .any(|channel| channel.kind == "group_socket"
            && channel.inode == Some(9003)
            && channel.path.is_none()));

    let accepted = parse_response(&coordinator.handle_request(
        &stop_request(&new_id(), BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(accepted["status"], "accepted");
    coordinator.tick();
    h.kernel.set_unix_sockets(vec![anonymous_socket(9003)]);
    h.stop_units(&[
        AUDIOD_UNIT,
        "luwe-audio-pipewire.service",
        "luwe-audio-wireplumber.service",
    ]);
    h.kernel.remove_process(AUDIOD_PID);
    h.kernel.remove_process(PIPEWIRE_PID);
    h.kernel.remove_process(WIREPLUMBER_PID);
    h.clock.advance_ms(60);
    coordinator.tick();
    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    let entry = coordinator.record().group(&group).expect("group record");
    let reasons = &entry.stop.as_ref().expect("stop record").result_reasons;
    assert!(
        reasons
            .iter()
            .any(|reason| reason.contains("server/bridge socket")),
        "{reasons:?}"
    );
}

#[test]
fn cold_start_rejects_unverifiable_history_and_allows_clean_new_boot() {
    let h = Harness::new("repair-history-journal");
    h.systemd.fail_journal_probe("luwe-audiod.service");
    let mut coordinator = h.coordinator(&h.config);
    coordinator.start().expect("start");
    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    assert_eq!(group_target_starts(&h.systemd.calls()), 0);
    assert!(coordinator
        .record()
        .quarantine_reasons
        .iter()
        .any(|reason| reason.contains("journal probe")));

    let h = Harness::new("repair-history-marker");
    fs::create_dir_all(&h.config.durable_dir).unwrap();
    fs::write(h.config.durable_dir.join("last-launch-boot"), b"garbage\n").unwrap();
    let mut coordinator = h.coordinator(&h.config);
    coordinator.start().expect("start");
    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    assert_eq!(group_target_starts(&h.systemd.calls()), 0);
    assert!(coordinator
        .record()
        .quarantine_reasons
        .iter()
        .any(|reason| reason.contains("unreadable or malformed")));

    let h = Harness::new("repair-history-old-boot");
    luwe_audio_supervisor::record::write_durable_last_launch_boot(
        &h.config.durable_dir,
        "22222222222222222222222222222222",
    )
    .expect("previous boot marker");
    let mut coordinator = h.coordinator(&h.config);
    coordinator.start().expect("start");
    assert_eq!(coordinator.lifecycle_name(), "launching");
    assert_eq!(group_target_starts(&h.systemd.calls()), 1);
}

#[test]
fn durable_record_path_matches_scripts_and_survives_supervisor_restart() {
    let h = Harness::new("repair-record");
    let mut coordinator = h.coordinator(&h.config);
    let group = h.launch(&mut coordinator);
    let stop_id = new_id();
    let accepted = parse_response(&coordinator.handle_request(
        &stop_request(&stop_id, BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(accepted["status"], "accepted");
    coordinator.tick();
    h.stop_group_units();
    h.clock.advance_ms(60);
    coordinator.tick();
    assert_eq!(coordinator.lifecycle_name(), "stopped");

    let record_path = h.record_path();
    assert!(record_path.exists());
    assert!(!h.config.root.join("state/deployment.json").exists());
    assert_eq!(
        fs::metadata(&h.config.durable_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&record_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let record: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&record_path).unwrap()).unwrap();
    assert_eq!(record["boot"], BOOT);
    assert_eq!(record["supervisor"], SUPERVISOR);
    let requests = record["requests"].as_array().expect("request audit");
    assert!(requests.iter().any(|request| {
        request["request_id"] == stop_id
            && request["outcome"] == "accepted"
            && request["boot"] == BOOT
            && request["supervisor"] == SUPERVISOR
    }));
    let entry = &record["groups"][0];
    assert_eq!(entry["stop"]["request_id"], stop_id);
    assert_eq!(entry["stop"]["status"], "stopped");
    assert!(entry["last_evidence"].is_object());

    let mut next_config = h.config.clone();
    next_config.supervisor_invocation = SUPERVISOR_NEXT.to_string();
    let second = h.coordinator(&next_config);
    assert_eq!(second.record().groups.len(), 1);
    assert_eq!(second.record().boot, BOOT);

    if std::process::Command::new("jq")
        .arg("--version")
        .output()
        .is_ok()
    {
        let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../fixtures/audio-restart/supervisor-request-audit.sh");
        let output = std::process::Command::new("sh")
            .arg(&script)
            .arg(&record_path)
            .output()
            .expect("run audit script");
        assert!(
            output.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains(&stop_id), "{stdout}");
        assert!(stdout.contains("\"status\": \"stopped\""), "{stdout}");
    }
}
