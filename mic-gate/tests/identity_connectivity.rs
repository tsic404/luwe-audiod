use std::env;
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use luwe_audio_mic_gate::graph_bindings::{
    write_protected_graph_bindings_in_user_namespace, GraphBindingRecord,
    GRAPH_BINDING_RECORD_VERSION,
};
use luwe_audio_mic_gate::ids::OpaqueId;
use luwe_audio_mic_gate::socket::{
    accept_peer, bind_seqpacket_listener, connect_seqpacket, poll_fds, recv_packet, send_packet,
    RecvOutcome, SOCKET_DIRECTORY_MODE, SOCKET_FILE_MODE,
};

const PROBE_MODE: &str = "LUWE_IDENTITY_PROBE_MODE";
const PROBE_TARGET: &str = "LUWE_IDENTITY_TARGET";
const PROBE_DIR: &str = "LUWE_IDENTITY_DIR";
const PROBE_EXE: &str = "LUWE_IDENTITY_EXE";

fn current_group_name() -> String {
    let group_id = unsafe { libc::getegid() };
    let entry = unsafe { libc::getgrgid(group_id) };
    assert!(!entry.is_null(), "current group must exist");
    let name = unsafe { std::ffi::CStr::from_ptr((*entry).gr_name) };
    name.to_string_lossy().into_owned()
}

fn user_name() -> String {
    let output = Command::new("id").arg("-un").output().expect("run id -un");
    assert!(output.status.success(), "id -un failed");
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn subid_range(path: &str, owner: &str) -> Option<u32> {
    let text = fs::read_to_string(path).ok()?;
    for line in text.lines() {
        let mut fields = line.split(':');
        let name = fields.next()?;
        let start = fields.next()?.parse::<u32>().ok()?;
        let count = fields.next()?.parse::<u32>().ok()?;
        if name == owner && count >= 16 {
            return Some(start);
        }
    }
    None
}

fn helper_args() -> [&'static str; 4] {
    [
        "--ignored",
        "--exact",
        "identity_probe_helper",
        "--nocapture",
    ]
}

fn user_namespace_command(euid: u32, egid: u32, subuid: u32, subgid: u32) -> Command {
    let mut command = Command::new("unshare");
    command.args([
        "--user",
        "--map-users",
        &format!("0:{euid}:1"),
        "--map-users",
        &format!("1:{subuid}:16"),
        "--map-groups",
        &format!("{egid}:{egid}:1"),
        "--map-groups",
        &format!("1:{subgid}:16"),
        "--setgroups",
        "allow",
        "--",
    ]);
    command
}

fn user_namespace_available(euid: u32, egid: u32, subuid: u32, subgid: u32) -> bool {
    user_namespace_command(euid, egid, subuid, subgid)
        .arg("/bin/true")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

fn reexec_as_root(test_name: &str) -> bool {
    let exe = env::current_exe()
        .expect("current test binary")
        .to_string_lossy()
        .into_owned();
    Command::new("sudo")
        .args(["-n", exe.as_str(), test_name, "--exact", "--nocapture"])
        .stdin(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

fn spawn_probe(
    mode: &str,
    target: Option<&Path>,
    directory: Option<&Path>,
    uid: u32,
    gid: u32,
    groups: Vec<u32>,
) -> Child {
    let exe = env::var_os(PROBE_EXE)
        .map(PathBuf::from)
        .unwrap_or_else(|| env::current_exe().expect("current test binary"));
    let mut command = Command::new(exe);
    command.args(helper_args());
    command.env(PROBE_MODE, mode);
    if let Some(target) = target {
        command.env(PROBE_TARGET, target);
    }
    if let Some(directory) = directory {
        command.env(PROBE_DIR, directory);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        command.pre_exec(move || {
            if libc::setgroups(groups.len(), groups.as_ptr()) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::setgid(gid) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::setuid(uid) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command.spawn().expect("spawn identity probe")
}

fn wait_for_probe(child: Child, label: &str) {
    let output = child.wait_with_output().expect("wait for identity probe");
    assert!(
        output.status.success(),
        "identity probe {label} failed: status={} stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn run_in_identity_namespace(test_name: &str, server_mode: &str) {
    if env::var_os(PROBE_MODE).is_some() {
        return;
    }
    let euid = unsafe { libc::geteuid() };
    let egid = unsafe { libc::getegid() };
    if euid == 0 {
        wait_for_probe(
            spawn_probe(server_mode, None, None, 0, egid, vec![egid]),
            "root server",
        );
        return;
    }
    let owner = user_name();
    let Some(subuid) = subid_range("/etc/subuid", &owner) else {
        assert!(
            reexec_as_root(test_name),
            "identity connectivity probe needs subuid/subgid or passwordless sudo"
        );
        return;
    };
    let Some(subgid) = subid_range("/etc/subgid", &owner) else {
        assert!(
            reexec_as_root(test_name),
            "identity connectivity probe needs subuid/subgid or passwordless sudo"
        );
        return;
    };
    if !user_namespace_available(euid, egid, subuid, subgid) {
        assert!(
            reexec_as_root(test_name),
            "identity connectivity probe needs user namespaces or passwordless sudo"
        );
        return;
    }
    let exe = env::current_exe().expect("current test binary");
    let mut command = user_namespace_command(euid, egid, subuid, subgid);
    command.arg(exe).args(helper_args());
    command.env(PROBE_MODE, server_mode);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let output = command
        .output()
        .expect("run identity probe inside user namespace");
    assert!(
        output.status.success(),
        "identity probe failed: status={} stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn consumer_group_can_connect_but_unrelated_identity_and_directory_writes_are_denied() {
    run_in_identity_namespace(
        "consumer_group_can_connect_but_unrelated_identity_and_directory_writes_are_denied",
        "server",
    );
}

#[test]
fn graph_bindings_group_reads_but_cannot_write_or_replace_the_protected_record() {
    run_in_identity_namespace(
        "graph_bindings_group_reads_but_cannot_write_or_replace_the_protected_record",
        "graph-bindings-server",
    );
}

#[test]
#[ignore = "invoked as a subprocess by the consumer group connectivity probe"]
fn identity_probe_helper() {
    match env::var(PROBE_MODE).as_deref() {
        Ok("server") => run_probe_server(),
        Ok("graph-bindings-server") => run_graph_bindings_probe_server(),
        Ok("connect") => run_probe_connect(true),
        Ok("deny_connect") => run_probe_connect(false),
        Ok("deny_write") => run_probe_write(),
        Ok("graph-read") => run_graph_bindings_read(true),
        Ok("graph-deny-read") => run_graph_bindings_read(false),
        Ok("graph-deny-write-file") => run_graph_bindings_deny_write_file(),
        Ok("graph-deny-dir-write") => run_graph_bindings_deny_dir_write(),
        other => panic!("unexpected identity probe mode: {other:?}"),
    }
}

fn run_graph_bindings_probe_server() {
    let base = if Path::new("/tmp").is_dir() {
        PathBuf::from("/tmp")
    } else {
        env::temp_dir()
    };
    let dir = base.join(format!(
        "luwe-graph-bindings-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    ));
    let bin_dir = dir.with_extension("bin");
    fs::create_dir_all(&bin_dir).expect("create probe binary directory");
    fs::set_permissions(&bin_dir, fs::Permissions::from_mode(0o755))
        .expect("probe binary directory mode");
    let probe_exe = bin_dir.join("identity-probe");
    fs::copy(env::current_exe().expect("current test binary"), &probe_exe)
        .expect("copy probe binary to traversable location");
    fs::set_permissions(&probe_exe, fs::Permissions::from_mode(0o755)).expect("probe binary mode");
    env::set_var(PROBE_EXE, &probe_exe);

    fs::create_dir_all(&dir).expect("create probe directory");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o750)).expect("directory mode");
    // Inside the namespace uid 0 is the registrar (namespace root), and group 1
    // is the shared audio reader group; the directory must let the group read
    // and traverse but never write or replace entries.
    assert_eq!(
        unsafe { libc::chown(c_path(&dir).as_ptr(), 0, 1) },
        0,
        "chown dir"
    );

    let path = dir.join("bindings.json");
    let record = GraphBindingRecord {
        v: GRAPH_BINDING_RECORD_VERSION,
        group_generation: OpaqueId::random().expect("id"),
        registrar_generation: OpaqueId::random().expect("id"),
        cards: Vec::new(),
        inputs: Vec::new(),
    };
    write_protected_graph_bindings_in_user_namespace(&path, 0, &record).expect("registrar write");
    assert_eq!(
        unsafe { libc::chown(c_path(&path).as_ptr(), 0, 1) },
        0,
        "chown file"
    );
    let metadata = fs::symlink_metadata(&path).expect("metadata");
    assert_eq!(metadata.mode() & 0o777, 0o640);
    assert_eq!(metadata.gid(), 1);
    assert_eq!(metadata.uid(), 0);

    wait_for_probe(
        spawn_probe("graph-read", Some(&path), None, 1, 1, vec![1]),
        "audio reader group read",
    );
    wait_for_probe(
        spawn_probe(
            "graph-deny-write-file",
            Some(&path),
            Some(&dir),
            1,
            1,
            vec![1],
        ),
        "audio reader group file write",
    );
    wait_for_probe(
        spawn_probe(
            "graph-deny-dir-write",
            Some(&path),
            Some(&dir),
            1,
            1,
            vec![1],
        ),
        "audio reader group directory write",
    );
    wait_for_probe(
        spawn_probe("graph-deny-read", Some(&path), None, 2, 2, vec![2]),
        "unrelated identity read",
    );
    // The registrar (namespace root) may replace the record atomically.
    let replacement = GraphBindingRecord {
        registrar_generation: OpaqueId::random().expect("id"),
        ..record
    };
    write_protected_graph_bindings_in_user_namespace(&path, 0, &replacement)
        .expect("registrar replace");
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&bin_dir);
}

fn c_path(path: &Path) -> std::ffi::CString {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(path.as_os_str().as_bytes()).expect("path")
}

fn run_graph_bindings_read(expect_success: bool) {
    let target = PathBuf::from(env::var(PROBE_TARGET).expect("probe target"));
    match fs::read(&target) {
        Ok(bytes) => {
            assert!(
                expect_success,
                "an unrelated identity read the protected binding record"
            );
            let value: serde_json::Value = serde_json::from_slice(&bytes).expect("record json");
            assert_eq!(value["v"], 1);
        }
        Err(error) => {
            assert!(
                !expect_success,
                "reader group could not read the protected binding record: {error}"
            );
            assert!(
                matches!(error.raw_os_error(), Some(libc::EACCES) | Some(libc::EPERM)),
                "unexpected read failure: {error}"
            );
        }
    }
}

fn run_graph_bindings_deny_write_file() {
    let target = PathBuf::from(env::var(PROBE_TARGET).expect("probe target"));
    match fs::OpenOptions::new().write(true).open(&target) {
        Ok(_) => panic!("reader group wrote the protected binding record"),
        Err(error) => assert!(
            matches!(error.raw_os_error(), Some(libc::EACCES) | Some(libc::EPERM)),
            "unexpected file write failure: {error}"
        ),
    }
}

fn run_graph_bindings_deny_dir_write() {
    let dir = PathBuf::from(env::var(PROBE_DIR).expect("probe directory"));
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dir.join("replacement"))
    {
        Ok(_) => panic!("reader group replaced an entry in the registrar directory"),
        Err(error) => assert!(
            matches!(error.raw_os_error(), Some(libc::EACCES) | Some(libc::EPERM)),
            "unexpected directory write failure: {error}"
        ),
    }
    match fs::rename(dir.join("bindings.json"), dir.join("replaced.json")) {
        Ok(()) => panic!("reader group renamed the protected binding record"),
        Err(error) => assert!(
            matches!(error.raw_os_error(), Some(libc::EACCES) | Some(libc::EPERM)),
            "unexpected rename failure: {error}"
        ),
    }
}

fn run_probe_server() {
    let configured_group_name = current_group_name();
    let configured_group_id = unsafe { libc::getegid() };
    // Give the publisher a primary group that differs from socket.group, as in
    // the production unit (luwe-mic-gate versus luwe-audiod), so the check
    // proves the listener hands the directory and socket to socket.group.
    unsafe {
        let supplementary = [configured_group_id];
        assert_eq!(
            libc::setgroups(1, supplementary.as_ptr()),
            0,
            "set publisher supplementary group"
        );
        assert_eq!(libc::setgid(2), 0, "set publisher primary group");
    }
    // The child identities must be able to traverse every ancestor of the
    // socket directory; use the world-traversable /tmp rather than a private
    // TMPDIR hierarchy.
    let base = if Path::new("/tmp").is_dir() {
        PathBuf::from("/tmp")
    } else {
        env::temp_dir()
    };
    let dir = base.join(format!(
        "luwe-identity-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    ));
    let bin_dir = dir.with_extension("bin");
    fs::create_dir_all(&bin_dir).expect("create probe binary directory");
    fs::set_permissions(&bin_dir, fs::Permissions::from_mode(0o755))
        .expect("probe binary directory mode");
    let probe_exe = bin_dir.join("identity-probe");
    fs::copy(env::current_exe().expect("current test binary"), &probe_exe)
        .expect("copy probe binary to traversable location");
    fs::set_permissions(&probe_exe, fs::Permissions::from_mode(0o755)).expect("probe binary mode");
    env::set_var(PROBE_EXE, &probe_exe);

    fs::create_dir_all(&dir).expect("create probe directory");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("probe directory mode");
    let path = dir.join("control.sock");
    let listener =
        bind_seqpacket_listener(&path, &configured_group_name).expect("bind probe socket");

    let directory_metadata = fs::symlink_metadata(&dir).expect("directory metadata");
    assert_eq!(
        directory_metadata.mode() & 0o7777,
        SOCKET_DIRECTORY_MODE,
        "socket directory must be publisher-owned and traversable only by the consumer group"
    );
    assert_eq!(directory_metadata.mode() & 0o7777, 0o710);
    assert_eq!(
        directory_metadata.gid(),
        configured_group_id,
        "socket directory must be handed to the configured consumer group"
    );
    let socket_metadata = fs::symlink_metadata(&path).expect("socket metadata");
    assert_eq!(socket_metadata.mode() & 0o7777, SOCKET_FILE_MODE);
    assert_eq!(socket_metadata.mode() & 0o7777, 0o660);
    assert_eq!(
        socket_metadata.gid(),
        configured_group_id,
        "socket must be handed to the configured consumer group"
    );
    let consumer_group = directory_metadata.gid();

    let mut connect = Some(spawn_probe(
        "connect",
        Some(&path),
        None,
        1,
        1,
        vec![consumer_group],
    ));
    let mut poll_entry = [libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    }];
    let deadline = Instant::now() + Duration::from_secs(5);
    let (peer_socket, peer) = loop {
        if let Some(status) = connect
            .as_mut()
            .expect("probe child present")
            .try_wait()
            .expect("wait for probe child")
        {
            let output = connect
                .take()
                .expect("probe child present")
                .wait_with_output()
                .expect("collect exited probe output");
            panic!(
                "consumer probe exited before connecting: status={status} stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        poll_fds(&mut poll_entry, 100).expect("poll listener");
        if poll_entry[0].revents & libc::POLLIN != 0 {
            match accept_peer(&listener) {
                Ok(pair) => break pair,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => panic!("accept probe connection: {error}"),
            }
        }
        assert!(
            Instant::now() < deadline,
            "consumer-group identity could not reach the listener"
        );
    };
    assert_eq!(peer.uid, 1, "consumer probe must not run as the publisher");
    match recv_packet(peer_socket.as_raw_fd()).expect("receive probe packet") {
        RecvOutcome::Packet(packet) => assert_eq!(packet.payload, b"ready"),
        other => panic!("expected probe packet, got {other:?}"),
    }
    wait_for_probe(
        connect.take().expect("probe child present"),
        "consumer group connect",
    );

    wait_for_probe(
        spawn_probe("deny_connect", Some(&path), None, 2, 2, vec![2]),
        "unrelated identity connect",
    );
    wait_for_probe(
        spawn_probe("deny_write", None, Some(&dir), 1, 1, vec![consumer_group]),
        "consumer group directory write",
    );
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&bin_dir);
}

fn run_probe_connect(expect_success: bool) {
    let target = PathBuf::from(env::var(PROBE_TARGET).expect("probe target"));
    match connect_seqpacket(&target) {
        Ok(descriptor) => {
            assert!(
                expect_success,
                "an unrelated identity connected to the consumer socket"
            );
            send_packet(descriptor.as_raw_fd(), b"ready").expect("send probe packet");
        }
        Err(error) => {
            assert!(
                !expect_success,
                "consumer-group identity could not connect: {error}"
            );
            assert!(
                matches!(error.raw_os_error(), Some(libc::EACCES) | Some(libc::EPERM)),
                "unexpected connect failure for unrelated identity: {error}"
            );
        }
    }
}

fn run_probe_write() {
    let dir = PathBuf::from(env::var(PROBE_DIR).expect("probe directory"));
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dir.join("write-probe"))
    {
        Ok(_) => panic!("consumer group identity wrote into the protected socket directory"),
        Err(error) => assert!(
            matches!(error.raw_os_error(), Some(libc::EACCES) | Some(libc::EPERM)),
            "unexpected directory write failure: {error}"
        ),
    }
}
