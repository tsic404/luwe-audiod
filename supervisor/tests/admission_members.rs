mod common;

use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use common::*;
use luwe_audio_supervisor::admission_members::{
    start_ticks_to_ns, ADMISSION_MEMBERS_EPOCH_FILE, ADMISSION_MEMBERS_FILE, PIPEWIRE_UNIT,
    WIREPLUMBER_UNIT,
};
use luwe_audio_supervisor::config::{AUDIOD_UNIT, FIXED_UNITS};
use serde_json::Value as Json;

fn read_epoch(root: &Path) -> u64 {
    let bytes = fs::read(root.join(ADMISSION_MEMBERS_EPOCH_FILE)).expect("epoch file");
    assert_eq!(bytes.len(), 8);
    u64::from_le_bytes(bytes.try_into().unwrap())
}

fn replace_epoch_file(root: &Path, value: u64) {
    let path = root.join(ADMISSION_MEMBERS_EPOCH_FILE);
    let replacement = root.join(".replacement-epoch");
    let _ = fs::remove_file(&replacement);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .open(&replacement)
        .expect("create replacement epoch");
    file.write_all(&value.to_le_bytes())
        .expect("write replacement epoch");
    file.set_permissions(fs::Permissions::from_mode(0o640))
        .expect("protect replacement epoch");
    drop(file);
    fs::rename(&replacement, &path).expect("replace epoch path");
}

fn write_failure_flag() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}

fn read_projection(root: &Path) -> Json {
    serde_json::from_slice(&fs::read(root.join(ADMISSION_MEMBERS_FILE)).expect("projection"))
        .expect("projection json")
}

#[test]
fn active_group_publishes_exact_member_projection_and_fixed_epoch_port() {
    let h = Harness::new("admission-publish");
    let mut coordinator = h.coordinator(&h.config);
    let group = h.launch(&mut coordinator);

    assert_eq!(read_epoch(&h.root), 2);
    let projection = read_projection(&h.root);
    let object = projection.as_object().expect("projection object");
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        vec![
            "audiod",
            "boot",
            "epoch",
            "group",
            "pipewire",
            "supervisor",
            "v",
            "wireplumber"
        ]
    );
    assert_eq!(projection["v"], 1);
    assert_eq!(projection["boot"], BOOT);
    assert_eq!(projection["group"], group);
    assert_eq!(projection["supervisor"], SUPERVISOR);
    assert_eq!(projection["epoch"], 2);

    let members = [
        ("audiod", AUDIOD_UNIT, AUDIOD_PID),
        ("wireplumber", WIREPLUMBER_UNIT, WIREPLUMBER_PID),
        ("pipewire", PIPEWIRE_UNIT, PIPEWIRE_PID),
    ];
    let kernel = h.kernel.state();
    for (field, unit, pid) in members {
        let entry = &projection[field];
        let entry_object = entry.as_object().expect("member object");
        let mut member_keys: Vec<&str> = entry_object.keys().map(String::as_str).collect();
        member_keys.sort_unstable();
        assert_eq!(
            member_keys,
            vec![
                "cgroup",
                "cgroup_id",
                "invocation_id",
                "main_pid",
                "start_ns",
                "unit"
            ]
        );
        assert_eq!(entry["unit"], unit);
        assert_eq!(entry["invocation_id"], h.current_invocation(unit).unwrap());
        assert_eq!(entry["main_pid"], pid);
        let cgroup = cgroup_for(unit);
        assert_eq!(entry["cgroup"], cgroup);
        assert_eq!(
            entry["cgroup_id"],
            kernel.cgroups.get(&cgroup).expect("fake cgroup").id
        );
        let start_ticks = kernel.processes.get(&pid).expect("fake process").start_time;
        assert_eq!(entry["start_ns"], start_ticks_to_ns(start_ticks).unwrap());
    }
    drop(kernel);

    let members_path = h.root.join(ADMISSION_MEMBERS_FILE);
    let epoch_path = h.root.join(ADMISSION_MEMBERS_EPOCH_FILE);
    for path in [&members_path, &epoch_path] {
        let metadata = fs::metadata(path).unwrap();
        assert_eq!(metadata.mode() & 0o777, 0o640);
        // SAFETY: geteuid has no preconditions.
        assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
        // SAFETY: getegid has no preconditions.
        assert_eq!(metadata.gid(), unsafe { libc::getegid() });
    }
    let epoch_inode = fs::metadata(&epoch_path).unwrap().ino();
    let projection_bytes = fs::read(&members_path).unwrap();

    let response = parse_response(&coordinator.handle_request(
        &admission_request(&new_id(), BOOT, &group),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(response["status"], "verified");
    h.clock.advance_ms(20);
    coordinator.tick();
    assert_eq!(fs::read(&members_path).unwrap(), projection_bytes);
    assert_eq!(read_epoch(&h.root), 2);
    assert_eq!(fs::metadata(&epoch_path).unwrap().ino(), epoch_inode);
}

#[test]
fn stop_registration_invalidates_the_epoch_before_returning() {
    let h = Harness::new("admission-stop-invalidate");
    let mut coordinator = h.coordinator(&h.config);
    let group = h.launch(&mut coordinator);
    let epoch_path = h.root.join(ADMISSION_MEMBERS_EPOCH_FILE);
    let epoch_inode = fs::metadata(&epoch_path).unwrap().ino();
    assert_eq!(read_epoch(&h.root), 2);

    let response = parse_response(&coordinator.handle_request(
        &stop_request(&new_id(), BOOT, &group, "graph_failed"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(response["status"], "accepted");
    assert_eq!(read_epoch(&h.root), 3);
    assert_eq!(fs::metadata(&epoch_path).unwrap().ino(), epoch_inode);
    let projection = read_projection(&h.root);
    assert_eq!(projection["epoch"], 2);
}

#[test]
fn projection_is_not_published_until_all_members_are_confirmed() {
    let h = Harness::new("admission-not-before-active");
    let mut coordinator = h.coordinator(&h.config);
    coordinator.start().expect("start");
    let group = coordinator
        .record()
        .current_group
        .clone()
        .expect("candidate group");
    assert_eq!(read_epoch(&h.root), 0);
    assert!(!h.root.join(ADMISSION_MEMBERS_FILE).exists());

    h.activate_group(&group);
    h.clock.advance_ms(20);
    coordinator.tick();
    assert_eq!(coordinator.lifecycle_name(), "active");
    assert_eq!(read_epoch(&h.root), 2);
    assert_eq!(read_projection(&h.root)["group"], group);
}

#[test]
fn projection_is_not_published_when_a_member_cgroup_instance_is_unavailable() {
    let h = Harness::new("admission-missing-cgroup");
    let mut coordinator = h.coordinator(&h.config);
    coordinator.start().expect("start");
    let group = coordinator
        .record()
        .current_group
        .clone()
        .expect("candidate group");
    h.activate_group(&group);
    h.kernel.remove_cgroup(CGROUP_PIPEWIRE);
    h.clock.advance_ms(20);
    coordinator.tick();
    assert_eq!(coordinator.lifecycle_name(), "active");
    assert!(!h.root.join(ADMISSION_MEMBERS_FILE).exists());
    assert_eq!(read_epoch(&h.root), 0);
}

#[test]
fn supervisor_restart_invalidates_old_projection_and_uses_the_next_epoch() {
    let h = Harness::new("admission-supervisor-restart");
    let mut first = h.coordinator(&h.config);
    let first_group = h.launch(&mut first);
    let epoch_path = h.root.join(ADMISSION_MEMBERS_EPOCH_FILE);
    let epoch_inode = fs::metadata(&epoch_path).unwrap().ino();
    assert_eq!(read_epoch(&h.root), 2);
    assert_eq!(read_projection(&h.root)["group"], first_group);

    let mut next_config = h.config.clone();
    next_config.supervisor_invocation = SUPERVISOR_NEXT.to_string();
    let mut second = h.coordinator(&next_config);
    assert_eq!(read_epoch(&h.root), 3);
    assert_eq!(fs::metadata(&epoch_path).unwrap().ino(), epoch_inode);

    second.start().expect("restart supervisor");
    assert_eq!(second.lifecycle_name(), "stopping");
    second.tick();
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
    assert_eq!(FIXED_UNITS.len(), 3);

    h.activate_group_for(&new_group, SUPERVISOR_NEXT);
    h.clock.advance_ms(20);
    second.tick();
    assert_eq!(second.lifecycle_name(), "active");
    assert_eq!(read_epoch(&h.root), 4);
    assert_eq!(fs::metadata(&epoch_path).unwrap().ino(), epoch_inode);
    let projection = read_projection(&h.root);
    assert_eq!(projection["group"], new_group);
    assert_eq!(projection["supervisor"], SUPERVISOR_NEXT);
    assert_eq!(projection["epoch"], 4);
}

#[test]
fn missing_epoch_file_is_not_recreated_late_in_the_same_boot() {
    let h = Harness::new("admission-missing-epoch");
    let mut first = h.coordinator(&h.config);
    h.launch(&mut first);
    let epoch_path = h.root.join(ADMISSION_MEMBERS_EPOCH_FILE);
    fs::remove_file(&epoch_path).unwrap();

    let second = h.coordinator(&h.config);
    assert!(!epoch_path.exists());
    assert_eq!(second.lifecycle_name(), "reconcile");
}

#[test]
fn epoch_invalidation_write_failure_revokes_projection_and_still_stops_group() {
    let h = Harness::new("admission-invalidation-failure-stop");
    let failure = write_failure_flag();
    let mut config = h.config.clone();
    config.epoch_write_failure = Some(failure.clone());
    let mut coordinator = h.coordinator(&config);
    let group = h.launch(&mut coordinator);
    let members_path = h.root.join(ADMISSION_MEMBERS_FILE);
    let epoch_path = h.root.join(ADMISSION_MEMBERS_EPOCH_FILE);
    let epoch_inode = fs::metadata(&epoch_path).unwrap().ino();
    assert_eq!(read_epoch(&h.root), 2);
    assert!(members_path.exists());

    failure.store(true, Ordering::SeqCst);
    assert_eq!(read_epoch(&h.root), 2);
    assert_eq!(fs::metadata(&epoch_path).unwrap().ino(), epoch_inode);

    let request_id = new_id();
    let response = parse_response(&coordinator.handle_request(
        &stop_request(&request_id, BOOT, &group, "graph_failed"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(response["status"], "accepted");
    assert_eq!(coordinator.lifecycle_name(), "stopping");
    assert!(
        !members_path.exists(),
        "a failed epoch invalidation must remove the old projection"
    );
    assert_eq!(read_epoch(&h.root), 2);
    assert_eq!(fs::metadata(&epoch_path).unwrap().ino(), epoch_inode);

    coordinator.tick();
    let mut stopped = fixed_unit_stops(&h.systemd.calls());
    stopped.sort();
    let mut expected = FIXED_UNITS.to_vec();
    expected.sort();
    assert_eq!(stopped, expected);
    assert_eq!(group_target_starts(&h.systemd.calls()), 1);

    h.stop_group_units_keeping_audiod();
    h.clock.advance_ms(50);
    coordinator.tick();
    assert_eq!(coordinator.lifecycle_name(), "stopped");
    assert_eq!(coordinator.record().groups.len(), 1);
    assert_eq!(group_target_starts(&h.systemd.calls()), 1);
}

#[test]
fn epoch_invalidation_failure_blocks_candidate_preparation() {
    let h = Harness::new("admission-invalidation-failure-candidate");
    let mut first = h.coordinator(&h.config);
    let group = h.launch(&mut first);
    let request_id = new_id();
    let accepted = parse_response(&first.handle_request(
        &stop_request(&request_id, BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(accepted["status"], "accepted");
    first.tick();
    h.stop_group_units_keeping_audiod();
    h.clock.advance_ms(50);
    first.tick();
    assert_eq!(first.lifecycle_name(), "stopped");
    assert_eq!(read_epoch(&h.root), 3);
    let members_path = h.root.join(ADMISSION_MEMBERS_FILE);
    assert!(members_path.exists());

    let mut second = h.coordinator(&h.config);
    assert_eq!(read_epoch(&h.root), 3);
    replace_epoch_file(&h.root, 2);
    assert_eq!(read_epoch(&h.root), 2);
    assert!(
        members_path.exists(),
        "the injected path now exposes the old epoch/projection pair"
    );
    let starts_before = group_target_starts(&h.systemd.calls());

    second.start().expect("start");
    assert_eq!(second.lifecycle_name(), "quarantined");
    assert!(second.record().quarantine_reasons.iter().any(|reason| {
        reason
            .contains("cannot invalidate admission member projection before preparing a candidate")
    }));
    assert!(!members_path.exists());
    assert_eq!(group_target_starts(&h.systemd.calls()), starts_before);
    assert_eq!(second.record().groups.len(), 1);
}

#[test]
fn startup_reconcile_invalidation_failure_stops_old_group_without_relaunch() {
    let h = Harness::new("admission-invalidation-failure-reconcile");
    let mut first = h.coordinator(&h.config);
    h.launch(&mut first);
    let members_path = h.root.join(ADMISSION_MEMBERS_FILE);
    assert_eq!(read_epoch(&h.root), 2);
    assert!(members_path.exists());

    let mut second = h.coordinator(&h.config);
    assert_eq!(read_epoch(&h.root), 3);
    replace_epoch_file(&h.root, 2);
    assert!(members_path.exists());
    let starts_before = group_target_starts(&h.systemd.calls());

    second.start().expect("restart supervisor");
    assert_eq!(second.lifecycle_name(), "stopping");
    assert!(!members_path.exists());
    second.tick();
    h.stop_group_units();
    h.clock.advance_ms(50);
    second.tick();
    assert_eq!(second.lifecycle_name(), "stopped");
    assert_eq!(second.record().groups.len(), 1);
    assert_eq!(group_target_starts(&h.systemd.calls()), starts_before);
}

#[test]
fn epoch_write_failure_blocks_candidate_preparation_with_identity_intact() {
    let h = Harness::new("admission-write-failure-candidate");
    let mut first = h.coordinator(&h.config);
    let group = h.launch(&mut first);
    let request_id = new_id();
    let accepted = parse_response(&first.handle_request(
        &stop_request(&request_id, BOOT, &group, "close_unproven"),
        h.audiod_peer(),
        Some(h.audiod_peer()),
    ));
    assert_eq!(accepted["status"], "accepted");
    first.tick();
    h.stop_group_units_keeping_audiod();
    h.clock.advance_ms(50);
    first.tick();
    assert_eq!(first.lifecycle_name(), "stopped");
    assert_eq!(read_epoch(&h.root), 3);
    let members_path = h.root.join(ADMISSION_MEMBERS_FILE);
    let epoch_path = h.root.join(ADMISSION_MEMBERS_EPOCH_FILE);
    assert!(members_path.exists());

    let failure = write_failure_flag();
    let mut second_config = h.config.clone();
    second_config.epoch_write_failure = Some(failure.clone());
    let mut second = h.coordinator(&second_config);
    let epoch_inode = fs::metadata(&epoch_path).unwrap().ino();
    assert_eq!(read_epoch(&h.root), 3);
    let starts_before = group_target_starts(&h.systemd.calls());
    failure.store(true, Ordering::SeqCst);

    second.start().expect("start");
    assert_eq!(second.lifecycle_name(), "quarantined");
    assert!(second.record().quarantine_reasons.iter().any(|reason| {
        reason
            .contains("cannot invalidate admission member projection before preparing a candidate")
    }));
    assert!(!members_path.exists());
    assert_eq!(read_epoch(&h.root), 3);
    assert_eq!(fs::metadata(&epoch_path).unwrap().ino(), epoch_inode);
    assert_eq!(group_target_starts(&h.systemd.calls()), starts_before);
    assert_eq!(second.record().groups.len(), 1);
}

#[test]
fn startup_reconcile_write_failure_stops_old_group_without_relaunch() {
    let h = Harness::new("admission-write-failure-reconcile");
    let mut first = h.coordinator(&h.config);
    h.launch(&mut first);
    let members_path = h.root.join(ADMISSION_MEMBERS_FILE);
    assert_eq!(read_epoch(&h.root), 2);
    assert!(members_path.exists());

    let failure = write_failure_flag();
    let mut second_config = h.config.clone();
    second_config.epoch_write_failure = Some(failure.clone());
    let mut second = h.coordinator(&second_config);
    let epoch_path = h.root.join(ADMISSION_MEMBERS_EPOCH_FILE);
    let epoch_inode = fs::metadata(&epoch_path).unwrap().ino();
    assert_eq!(read_epoch(&h.root), 3);
    let starts_before = group_target_starts(&h.systemd.calls());
    failure.store(true, Ordering::SeqCst);

    second.start().expect("restart supervisor");
    assert_eq!(second.lifecycle_name(), "stopping");
    assert!(!members_path.exists());
    assert_eq!(read_epoch(&h.root), 3);
    assert_eq!(fs::metadata(&epoch_path).unwrap().ino(), epoch_inode);
    second.tick();
    h.stop_group_units();
    h.clock.advance_ms(50);
    second.tick();
    assert_eq!(second.lifecycle_name(), "stopped");
    assert_eq!(second.record().groups.len(), 1);
    assert_eq!(group_target_starts(&h.systemd.calls()), starts_before);
}
