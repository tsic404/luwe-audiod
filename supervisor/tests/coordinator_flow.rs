mod common;

use std::fs;

use common::*;
use luwe_audio_supervisor::config::{AUDIOD_UNIT, FIXED_UNITS, GROUP_TARGET_UNIT};
use luwe_audio_supervisor::fixtures::{listener_socket, open_substream};
use luwe_audio_supervisor::protocol::{
    ERR_AUTHORITY_UNAVAILABLE, ERR_CONFLICT, ERR_INVALID_ARGUMENT, ERR_NOT_AUTHORIZED,
    ERR_STALE_GENERATION, ERR_UNAUTHENTICATED,
};
use luwe_audio_supervisor::systemd::SystemdCall;
use serde_json::json;

#[test]
fn cold_start_launches_and_admission_returns_verified_cold_evidence() {
    let h = Harness::new("cold-start");
    let mut coordinator = h.coordinator(&h.config);
    let group = h.launch(&mut coordinator);
    assert_eq!(group_target_starts(&h.systemd.calls()), 1);

    let id = new_id();
    let response = parse_response(&coordinator.handle_request(
        &admission_request(&id, BOOT, &group),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(response["v"], 1);
    assert_eq!(response["op"], "ReadAdmission");
    assert_eq!(response["id"], id);
    assert_eq!(response["boot"], BOOT);
    assert_eq!(response["group"], group);
    assert_eq!(response["supervisor"], SUPERVISOR);
    assert_eq!(response["status"], "verified");
    let evidence = &response["evidence"];
    assert!(evidence["previous_group"].is_null(), "{evidence}");
    assert!(evidence["observed_at_ns"].as_u64().unwrap() > 0);
    for field in ["members", "devices", "connections"] {
        let path = evidence[field].as_str().expect("evidence path string");
        assert!(!path.is_empty());
        let document = read_json(std::path::Path::new(path));
        assert_eq!(document["category"], field);
        assert_eq!(document["boot"], BOOT);
        assert!(document["previous_group"].is_null());
        assert_eq!(document["candidate_group"], group);
        assert_eq!(document["complete"], true);
        assert_eq!(document["observed_at_ns"], evidence["observed_at_ns"]);
    }

    let second_id = new_id();
    let second = parse_response(&coordinator.handle_request(
        &admission_request(&second_id, BOOT, &group),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(second["status"], "verified");
    assert_eq!(
        second["evidence"]["observed_at_ns"],
        evidence["observed_at_ns"]
    );
    let admission = coordinator
        .record()
        .group(&group)
        .and_then(|entry| entry.admission.clone())
        .expect("admission recorded");
    assert_eq!(admission.request_id, second_id);
    assert_eq!(admission.supervisor, SUPERVISOR);
}

#[test]
fn read_admission_verifies_during_launch_for_live_audiod() {
    let h = Harness::new("launch-admission");
    let mut coordinator = h.coordinator(&h.config);
    coordinator.start().expect("start");
    let group = coordinator
        .record()
        .current_group
        .clone()
        .expect("candidate");
    assert_eq!(coordinator.lifecycle_name(), "launching");

    let invocation = new_id();
    let env = h.process_env(&group, SUPERVISOR, &invocation);
    h.systemd
        .activate(AUDIOD_UNIT, &invocation, AUDIOD_PID, CGROUP_AUDIOD);
    h.kernel
        .add_process(AUDIOD_PID, 100, "luwe-audiod", env, CGROUP_AUDIOD);
    h.kernel.set_cgroup(CGROUP_AUDIOD, 1, vec![AUDIOD_PID]);

    let id = new_id();
    let response = parse_response(&coordinator.handle_request(
        &admission_request(&id, BOOT, &group),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(response["status"], "verified", "{response}");
    assert_eq!(response["group"], group);
    assert!(response["evidence"]["previous_group"].is_null());
    assert_eq!(
        coordinator
            .record()
            .group(&group)
            .and_then(|entry| entry.member(AUDIOD_UNIT))
            .map(|member| member.started),
        Some(true)
    );
}

#[test]
fn authentication_rejects_unknown_uid_graph_components_and_mismatched_messages() {
    let h = Harness::new("auth");
    let mut coordinator = h.coordinator(&h.config);
    let group = h.launch(&mut coordinator);

    let malformed = parse_response(&coordinator.handle_request(
        b"not json",
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_error(&malformed, ERR_INVALID_ARGUMENT);

    let wrong_version = parse_response(
        &coordinator.handle_request(
            &serde_json::to_vec(&json!({
                "v": 2,
                "op": "ReadAdmission",
                "id": new_id(),
                "boot": BOOT,
                "group": group,
            }))
            .unwrap(),
            h.audiod_peer(),
            Some(h.audiod_peer()),
        ),
    );
    assert_error(&wrong_version, ERR_INVALID_ARGUMENT);

    let wrong_boot = parse_response(&coordinator.handle_request(
        &admission_request(&new_id(), "ffffffffffffffffffffffffffffffff", &group),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_error(&wrong_boot, ERR_STALE_GENERATION);

    let wrong_group = parse_response(&coordinator.handle_request(
        &admission_request(&new_id(), BOOT, "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_error(&wrong_group, ERR_STALE_GENERATION);

    let graph_env = h.process_env(&group, SUPERVISOR, &new_id());
    h.kernel
        .add_process(GRAPH_PID, 500, "pipewire", graph_env, CGROUP_PIPEWIRE);
    let graph_response = parse_response(&coordinator.handle_request(
        &admission_request(&new_id(), BOOT, &group),
        h.peer(GRAPH_PID, h.config.audiod_uid),
        Some(h.peer(GRAPH_PID, h.config.audiod_uid)),
    ));
    assert_error(&graph_response, ERR_NOT_AUTHORIZED);

    let other_uid_peer = h.peer(AUDIOD_PID, h.config.audiod_uid.wrapping_add(1));
    let other_uid = parse_response(&coordinator.handle_request(
        &admission_request(&new_id(), BOOT, &group),
        other_uid_peer,
        Some(other_uid_peer),
    ));
    assert_error(&other_uid, ERR_UNAUTHENTICATED);

    let missing_credentials = parse_response(&coordinator.handle_request(
        &admission_request(&new_id(), BOOT, &group),
        h.audiod_peer(),
        None,
    ));
    assert_error(&missing_credentials, ERR_UNAUTHENTICATED);

    let mismatched = parse_response(&coordinator.handle_request(
        &admission_request(&new_id(), BOOT, &group),
        h.audiod_peer(),
        Some(h.peer(GRAPH_PID, h.config.audiod_uid)),
    ));
    assert_error(&mismatched, ERR_UNAUTHENTICATED);

    let unknown_process = parse_response(&coordinator.handle_request(
        &admission_request(&new_id(), BOOT, &group),
        h.peer(9999, h.config.audiod_uid),
        Some(h.peer(9999, h.config.audiod_uid)),
    ));
    assert_error(&unknown_process, ERR_UNAUTHENTICATED);
}

#[test]
fn stop_group_accepts_once_replays_and_rejects_changed_parameters() {
    let h = Harness::new("stop-group");
    let mut coordinator = h.coordinator(&h.config);
    let group = h.launch(&mut coordinator);

    let graph_env = h.process_env(&group, SUPERVISOR, &new_id());
    h.kernel
        .add_process(GRAPH_PID, 500, "wireplumber", graph_env, CGROUP_WIREPLUMBER);
    let graph_stop = parse_response(&coordinator.handle_request(
        &stop_request(&new_id(), BOOT, &group, "graph_failed"),
        h.peer(GRAPH_PID, h.config.audiod_uid),
        Some(h.peer(GRAPH_PID, h.config.audiod_uid)),
    ));
    assert_error(&graph_stop, ERR_NOT_AUTHORIZED);

    let request_id = new_id();
    let accepted = parse_response(&coordinator.handle_request(
        &stop_request(&request_id, BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(accepted["v"], 1);
    assert_eq!(accepted["op"], "StopGroup");
    assert_eq!(accepted["id"], request_id);
    assert_eq!(accepted["boot"], BOOT);
    assert_eq!(accepted["group"], group);
    assert_eq!(accepted["supervisor"], SUPERVISOR);
    assert_eq!(accepted["status"], "accepted");
    assert_eq!(coordinator.lifecycle_name(), "stopping");
    assert!(fixed_unit_stops(&h.systemd.calls()).is_empty());
    assert!(
        !h.env_file_exists(),
        "start path must be sealed before reply"
    );

    let replay = parse_response(&coordinator.handle_request(
        &stop_request(&request_id, BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(replay["status"], "accepted");
    assert_eq!(replay["id"], request_id);
    assert_eq!(replay["group"], group);

    let changed_reason = parse_response(&coordinator.handle_request(
        &stop_request(&request_id, BOOT, &group, "authority_lost"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_error(&changed_reason, ERR_CONFLICT);

    let second_id = parse_response(&coordinator.handle_request(
        &stop_request(&new_id(), BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_error(&second_id, ERR_CONFLICT);

    let blocked = parse_response(&coordinator.handle_request(
        &admission_request(&new_id(), BOOT, &group),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(blocked["status"], "blocked", "{blocked}");
    assert_eq!(blocked["code"], ERR_AUTHORITY_UNAVAILABLE);
    assert!(blocked.get("evidence").is_none());

    coordinator.tick();
    let mut stopped = fixed_unit_stops(&h.systemd.calls());
    stopped.sort();
    let mut expected = FIXED_UNITS.to_vec();
    expected.sort();
    assert_eq!(stopped, expected);

    h.stop_group_units_keeping_audiod();
    h.clock.advance_ms(50);
    coordinator.tick();

    assert_eq!(coordinator.lifecycle_name(), "stopped");
    assert_eq!(coordinator.record().phase, "stopped");
    assert_eq!(
        coordinator.record().previous_group.as_deref(),
        Some(group.as_str())
    );
    let entry = coordinator.record().group(&group).expect("group record");
    assert_eq!(entry.phase, "stopped");
    let stop = entry.stop.as_ref().expect("stop record");
    assert_eq!(stop.status, "stopped");
    assert_eq!(stop.request_id, request_id);
    let refs = entry.last_evidence.as_ref().expect("stop evidence");
    assert_eq!(refs.previous_group.as_deref(), Some(group.as_str()));
    assert!(evidence_complete(std::path::Path::new(&refs.members)));
    assert!(evidence_complete(std::path::Path::new(&refs.devices)));
    assert!(evidence_complete(std::path::Path::new(&refs.connections)));

    let replay_after_stop = parse_response(&coordinator.handle_request(
        &stop_request(&request_id, BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(replay_after_stop["status"], "accepted");

    let new_request = parse_response(&coordinator.handle_request(
        &stop_request(&new_id(), BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_error(&new_request, ERR_STALE_GENERATION);
}

#[test]
fn stop_escalates_to_sigkill_then_quarantines_when_residue_remains() {
    let h = Harness::new("kill-quarantine");
    let mut coordinator = h.coordinator(&h.config);
    let group = h.launch(&mut coordinator);

    let accepted = parse_response(&coordinator.handle_request(
        &stop_request_with_close_timing(
            &new_id(),
            BOOT,
            &group,
            "close_unproven",
            h.clock.now_ns(),
            h.clock.now_ns() + 500_000_000,
        ),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(accepted["status"], "accepted");
    coordinator.tick();
    assert_eq!(fixed_unit_stops(&h.systemd.calls()).len(), 3);
    assert!(fixed_unit_kills(&h.systemd.calls()).is_empty());

    h.clock.advance_ms(45);
    coordinator.tick();
    let kills = fixed_unit_kills(&h.systemd.calls());
    assert_eq!(kills.len(), 3);
    assert!(kills.iter().all(|(_, signal)| signal == "SIGKILL"));
    let stage = coordinator
        .record()
        .group(&group)
        .and_then(|entry| entry.stop.as_ref())
        .map(|stop| stop.stage.clone());
    assert_eq!(stage.as_deref(), Some("kill_issued"));

    h.clock.advance_ms(20);
    coordinator.tick();
    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    assert_eq!(coordinator.record().phase, "quarantined");
    assert_eq!(coordinator.record().previous_group, None);
    let entry = coordinator.record().group(&group).expect("group record");
    assert_eq!(entry.phase, "quarantined");
    let stop = entry.stop.as_ref().expect("stop record");
    assert_eq!(stop.status, "quarantined");
    assert!(!stop.result_reasons.is_empty());
}

#[test]
fn same_name_substitution_quarantines_without_stopping_the_substitute() {
    let h = Harness::new("substitution");
    let mut coordinator = h.coordinator(&h.config);
    let group = h.launch(&mut coordinator);

    let new_invocation = new_id();
    let env = h.process_env(&group, SUPERVISOR, &new_invocation);
    h.systemd
        .activate(AUDIOD_UNIT, &new_invocation, AUDIOD_PID, CGROUP_AUDIOD);
    h.kernel.remove_process(AUDIOD_PID);
    h.kernel
        .add_process(AUDIOD_PID, 777, "luwe-audiod", env, CGROUP_AUDIOD);

    h.clock.advance_ms(10);
    coordinator.tick();
    assert_eq!(coordinator.lifecycle_name(), "stopping");

    coordinator.tick();
    let stops = fixed_unit_stops(&h.systemd.calls());
    assert!(stops.contains(&"luwe-audio-pipewire.service".to_string()));
    assert!(stops.contains(&"luwe-audio-wireplumber.service".to_string()));
    assert!(!stops.contains(&AUDIOD_UNIT.to_string()));

    h.stop_units(&[
        "luwe-audio-pipewire.service",
        "luwe-audio-wireplumber.service",
    ]);
    h.kernel.remove_process(PIPEWIRE_PID);
    h.kernel.remove_process(WIREPLUMBER_PID);
    h.clock.advance_ms(50);
    coordinator.tick();

    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    assert_eq!(coordinator.record().phase, "quarantined");
    let entry = coordinator.record().group(&group).expect("group record");
    assert_eq!(entry.phase, "quarantined");
    assert_eq!(
        entry.stop.as_ref().map(|stop| stop.status.as_str()),
        Some("quarantined")
    );
    assert!(fixed_unit_kills(&h.systemd.calls()).is_empty());
    assert!(h
        .systemd
        .state()
        .units
        .get(AUDIOD_UNIT)
        .map(|unit| unit.is_active())
        .unwrap_or(false));
}

#[test]
fn member_exit_stops_whole_group_without_audiod_request() {
    let h = Harness::new("member-exit");
    let mut coordinator = h.coordinator(&h.config);
    let group = h.launch(&mut coordinator);

    h.stop_and_remove_units(&["luwe-audio-wireplumber.service"]);
    h.clock.advance_ms(10);
    coordinator.tick();
    assert_eq!(coordinator.lifecycle_name(), "stopping");

    coordinator.tick();
    let stops = fixed_unit_stops(&h.systemd.calls());
    assert!(stops.contains(&AUDIOD_UNIT.to_string()));
    assert!(stops.contains(&"luwe-audio-pipewire.service".to_string()));
    assert!(!stops.contains(&"luwe-audio-wireplumber.service".to_string()));

    h.stop_group_units();
    h.clock.advance_ms(50);
    coordinator.tick();
    assert_eq!(coordinator.lifecycle_name(), "stopped");
    assert_eq!(coordinator.record().phase, "stopped");
    let entry = coordinator.record().group(&group).expect("group record");
    assert_eq!(entry.phase, "stopped");
    let stop = entry.stop.as_ref().expect("synthetic stop record");
    assert_eq!(stop.reason, "graph_failed");
    assert!(stop.request_id.is_empty());
    assert_eq!(stop.status, "stopped");
    assert_eq!(
        coordinator.record().previous_group.as_deref(),
        Some(group.as_str())
    );
}

#[test]
fn supervisor_restart_reconciles_old_group_then_launches_next_generation() {
    let h = Harness::new("supervisor-restart");
    let mut first = h.coordinator(&h.config);
    let first_group = h.launch(&mut first);

    let mut next_config = h.config.clone();
    next_config.supervisor_invocation = SUPERVISOR_NEXT.to_string();
    let mut second = h.coordinator(&next_config);
    second.start().expect("restart supervisor");
    assert_eq!(second.lifecycle_name(), "stopping");
    assert_eq!(
        second.record().current_group.as_deref(),
        Some(first_group.as_str())
    );
    assert_eq!(second.record().groups.len(), 1);

    second.tick();
    let mut stops = fixed_unit_stops(&h.systemd.calls());
    stops.sort();
    let mut expected = FIXED_UNITS.to_vec();
    expected.sort();
    assert_eq!(stops, expected);

    h.stop_group_units();
    h.clock.advance_ms(50);
    second.tick();

    assert_eq!(second.lifecycle_name(), "launching");
    let new_group = second
        .record()
        .current_group
        .clone()
        .expect("new candidate group");
    assert_ne!(new_group, first_group);
    assert_eq!(
        second.record().previous_group.as_deref(),
        Some(first_group.as_str())
    );
    assert!(!second.record().cold_start);
    assert_eq!(second.record().groups.len(), 2);
    assert_eq!(
        second
            .record()
            .group(&first_group)
            .map(|entry| entry.phase.as_str()),
        Some("stopped")
    );
    assert_eq!(
        second
            .record()
            .group(&new_group)
            .and_then(|entry| entry.previous_group.as_deref()),
        Some(first_group.as_str())
    );

    h.activate_group_for(&new_group, SUPERVISOR_NEXT);
    h.clock.advance_ms(20);
    second.tick();
    assert_eq!(second.lifecycle_name(), "active");

    let response = parse_response(&second.handle_request(
        &admission_request(&new_id(), BOOT, &new_group),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(response["status"], "verified", "{response}");
    assert_eq!(response["supervisor"], SUPERVISOR_NEXT);
    assert_eq!(response["group"], new_group);
    assert_eq!(response["evidence"]["previous_group"], first_group);
    for field in ["members", "devices", "connections"] {
        let document = read_json(std::path::Path::new(
            response["evidence"][field].as_str().expect("evidence path"),
        ));
        assert_eq!(document["category"], field);
        assert_eq!(document["boot"], BOOT);
        assert_eq!(document["previous_group"], first_group);
        assert_eq!(document["candidate_group"], new_group);
        assert_eq!(document["complete"], true);
    }
}

#[test]
fn corrupt_or_missing_record_never_falls_back_to_cold_start() {
    let corrupt = Harness::new("corrupt-record");
    fs::create_dir_all(&corrupt.config.durable_dir).expect("durable dir");
    fs::write(corrupt.record_path(), b"{not valid json").expect("write corrupt record");
    let mut coordinator = corrupt.coordinator(&corrupt.config);
    coordinator.start().expect("start");
    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    assert_eq!(coordinator.record().phase, "quarantined");
    assert!(coordinator.record().record_lost);
    assert_eq!(group_target_starts(&corrupt.systemd.calls()), 0);
    assert!(!coordinator.record().quarantine_reasons.is_empty());

    let marker = Harness::new("durable-marker");
    write_last_launch_marker(&marker.config);
    let mut coordinator = marker.coordinator(&marker.config);
    coordinator.start().expect("start");
    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    assert_eq!(coordinator.record().phase, "quarantined");
    assert_eq!(group_target_starts(&marker.systemd.calls()), 0);
    assert!(coordinator
        .record()
        .quarantine_reasons
        .iter()
        .any(|reason| reason.contains("durable launch marker")));

    let started = Harness::new("started-this-boot");
    started.systemd.activate(
        "luwe-audio-pipewire.service",
        &new_id(),
        PIPEWIRE_PID,
        CGROUP_PIPEWIRE,
    );
    started.systemd.deactivate("luwe-audio-pipewire.service");
    started.kernel.set_cgroup(CGROUP_PIPEWIRE, 0, Vec::new());
    let mut coordinator = started.coordinator(&started.config);
    coordinator.start().expect("start");
    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    assert_eq!(coordinator.record().phase, "quarantined");
    assert_eq!(group_target_starts(&started.systemd.calls()), 0);
    assert!(coordinator
        .record()
        .quarantine_reasons
        .iter()
        .any(|reason| reason.contains("started this boot")));
}

#[test]
fn tampered_evidence_blocks_admission_and_stops_candidate() {
    let h = Harness::new("tampered-evidence");
    let mut coordinator = h.coordinator(&h.config);
    let group = h.launch(&mut coordinator);

    let first = parse_response(&coordinator.handle_request(
        &admission_request(&new_id(), BOOT, &group),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(first["status"], "verified");
    let members_path = first["evidence"]["members"].as_str().expect("members path");
    let mut document = read_json(std::path::Path::new(members_path));
    document["complete"] = json!(false);
    fs::write(
        members_path,
        serde_json::to_vec_pretty(&document).expect("serialize tampered evidence"),
    )
    .expect("tamper evidence");

    let blocked = parse_response(&coordinator.handle_request(
        &admission_request(&new_id(), BOOT, &group),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(blocked["status"], "blocked", "{blocked}");
    assert_eq!(blocked["code"], ERR_AUTHORITY_UNAVAILABLE);
    assert!(blocked.get("evidence").is_none());
    assert_eq!(coordinator.lifecycle_name(), "stopping");
    assert_eq!(coordinator.record().phase, "stopping");
    let entry = coordinator.record().group(&group).expect("group record");
    assert_eq!(
        entry.stop.as_ref().map(|stop| stop.reason.as_str()),
        Some("authority_lost")
    );
}

#[test]
fn launch_timeout_stops_partial_group_and_records_previous_generation() {
    let h = Harness::new("launch-timeout");
    let mut coordinator = h.coordinator(&h.config);
    coordinator.start().expect("start");
    let group = coordinator
        .record()
        .current_group
        .clone()
        .expect("candidate");
    assert_eq!(coordinator.lifecycle_name(), "launching");

    let invocation = new_id();
    let env = h.process_env(&group, SUPERVISOR, &invocation);
    h.systemd.activate(
        "luwe-audio-pipewire.service",
        &invocation,
        PIPEWIRE_PID,
        CGROUP_PIPEWIRE,
    );
    h.kernel
        .add_process(PIPEWIRE_PID, 200, "pipewire", env, CGROUP_PIPEWIRE);
    h.kernel.set_cgroup(CGROUP_PIPEWIRE, 1, vec![PIPEWIRE_PID]);

    h.clock.advance_ms(110);
    coordinator.tick();
    assert_eq!(coordinator.lifecycle_name(), "stopping");
    let entry = coordinator.record().group(&group).expect("group record");
    assert_eq!(
        entry
            .member("luwe-audio-pipewire.service")
            .map(|member| member.started),
        Some(true)
    );
    assert_eq!(
        entry.member(AUDIOD_UNIT).map(|member| member.started),
        Some(false)
    );

    coordinator.tick();
    let stops = fixed_unit_stops(&h.systemd.calls());
    assert_eq!(stops, vec!["luwe-audio-pipewire.service".to_string()]);

    h.stop_and_remove_units(&["luwe-audio-pipewire.service"]);
    h.clock.advance_ms(50);
    coordinator.tick();
    assert_eq!(coordinator.lifecycle_name(), "stopped");
    assert_eq!(coordinator.record().phase, "stopped");
    assert_eq!(
        coordinator.record().previous_group.as_deref(),
        Some(group.as_str())
    );
    assert_eq!(
        coordinator
            .record()
            .group(&group)
            .and_then(|entry| entry.stop.as_ref())
            .map(|stop| stop.status.as_str()),
        Some("stopped")
    );
}

#[test]
fn active_monitor_records_devices_and_connections_and_evidence_proves_closure() {
    let h = Harness::new("device-evidence");
    let mut coordinator = h.coordinator(&h.config);
    let group = h.launch(&mut coordinator);

    let device_node = "/dev/snd/pcmC0D0p";
    h.kernel.set_alsa(vec![
        open_substream(0, 0, 0, "playback", PIPEWIRE_PID),
        luwe_audio_supervisor::fixtures::closed_substream(0, 0, 0, "capture"),
    ]);
    let endpoint = h.config.root.join("pipewire-0");
    h.kernel
        .set_unix_sockets(vec![listener_socket(9001, &endpoint.to_string_lossy())]);
    h.clock.advance_ms(10);
    coordinator.tick();

    let entry = coordinator.record().group(&group).expect("group record");
    assert_eq!(entry.granted_devices.len(), 1);
    assert_eq!(entry.granted_devices[0].node, device_node);
    assert_eq!(entry.channels.len(), 1);
    assert_eq!(
        entry.channels[0].path.as_deref(),
        Some(endpoint.to_string_lossy().as_ref())
    );

    let accepted = parse_response(&coordinator.handle_request(
        &stop_request(&new_id(), BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(accepted["status"], "accepted");
    coordinator.tick();
    h.stop_group_units();
    h.clock.advance_ms(50);
    coordinator.tick();

    assert_eq!(coordinator.lifecycle_name(), "stopped");
    let entry = coordinator.record().group(&group).expect("group record");
    let refs = entry.last_evidence.as_ref().expect("stop evidence");
    let devices = read_json(std::path::Path::new(&refs.devices));
    assert_eq!(devices["complete"], true, "{devices}");
    assert_eq!(devices["previous_group"], group);
    let observation = devices["observations"]
        .as_array()
        .expect("device observations")
        .iter()
        .find(|item| item["node"] == device_node)
        .expect("recorded device observation");
    assert_eq!(observation["recorded"], true);
    assert_eq!(observation["closed"], true);

    let connections = read_json(std::path::Path::new(&refs.connections));
    assert_eq!(connections["complete"], true, "{connections}");
    let channel = connections["observations"]
        .as_array()
        .expect("connection observations")
        .iter()
        .find(|item| item["path"] == endpoint.to_string_lossy().as_ref())
        .expect("recorded connection observation");
    assert_eq!(channel["sockets"].as_array().map(Vec::len), Some(0));
}

#[test]
fn residual_alsa_substream_quarantines_stop() {
    let h = Harness::new("residual-alsa");
    let mut coordinator = h.coordinator(&h.config);
    let group = h.launch(&mut coordinator);

    h.kernel.set_alsa(vec![
        open_substream(0, 0, 0, "playback", PIPEWIRE_PID),
        luwe_audio_supervisor::fixtures::closed_substream(0, 0, 0, "capture"),
    ]);
    h.clock.advance_ms(10);
    coordinator.tick();
    assert_eq!(
        coordinator
            .record()
            .group(&group)
            .map(|entry| entry.granted_devices.len()),
        Some(1)
    );

    let accepted = parse_response(&coordinator.handle_request(
        &stop_request(&new_id(), BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(accepted["status"], "accepted");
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
    assert_eq!(entry.phase, "quarantined");
    let stop = entry.stop.as_ref().expect("stop record");
    assert_eq!(stop.status, "quarantined");
    assert!(
        stop.result_reasons
            .iter()
            .any(|reason| reason.contains("ALSA substream")),
        "{:?}",
        stop.result_reasons
    );
}

#[test]
fn cold_start_rejects_external_substitute_and_journal_activity() {
    let h = Harness::new("external-substitute");
    let mut config = h.config.clone();
    config
        .policy
        .external_substitute_units
        .push("pipewire.service".to_string());
    h.systemd.activate(
        "pipewire.service",
        &new_id(),
        PIPEWIRE_PID,
        "/system.slice/pipewire.service",
    );
    let mut coordinator = h.coordinator(&config);
    coordinator.start().expect("start");
    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    assert_eq!(group_target_starts(&h.systemd.calls()), 0);
    assert!(coordinator
        .record()
        .quarantine_reasons
        .iter()
        .any(|reason| reason.contains("pipewire.service")));

    let journal = Harness::new("journal-activity");
    let mut config = journal.config.clone();
    config.policy.cold_start_journal_check = true;
    journal
        .systemd
        .mark_journal_activity("luwe-audio-wireplumber.service");
    let mut coordinator = journal.coordinator(&config);
    coordinator.start().expect("start");
    assert_eq!(coordinator.lifecycle_name(), "quarantined");
    assert_eq!(group_target_starts(&journal.systemd.calls()), 0);
    assert!(coordinator
        .record()
        .quarantine_reasons
        .iter()
        .any(|reason| reason.contains("journal shows activity")));
}

#[test]
fn stop_group_rejects_unknown_boot_and_group() {
    let h = Harness::new("stop-generation");
    let mut coordinator = h.coordinator(&h.config);
    let group = h.launch(&mut coordinator);

    let wrong_boot = parse_response(&coordinator.handle_request(
        &stop_request(
            &new_id(),
            "ffffffffffffffffffffffffffffffff",
            &group,
            "graph_failed",
        ),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_error(&wrong_boot, ERR_STALE_GENERATION);

    let wrong_group = parse_response(&coordinator.handle_request(
        &stop_request(
            &new_id(),
            BOOT,
            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            "graph_failed",
        ),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_error(&wrong_group, ERR_STALE_GENERATION);

    assert_eq!(coordinator.lifecycle_name(), "active");
    assert!(fixed_unit_stops(&h.systemd.calls()).is_empty());
}

#[test]
fn group_target_is_the_only_started_unit() {
    let h = Harness::new("start-path");
    let mut coordinator = h.coordinator(&h.config);
    let _group = h.launch(&mut coordinator);
    let starts: Vec<String> = h
        .systemd
        .calls()
        .into_iter()
        .filter_map(|call| match call {
            SystemdCall::Start(unit) => Some(unit),
            _ => None,
        })
        .collect();
    assert_eq!(starts, vec![GROUP_TARGET_UNIT.to_string()]);
}
