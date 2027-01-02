use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FdEntry {
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlsaSubstream {
    pub card: u32,
    pub pcm: u32,
    pub sub: u32,
    pub direction: String,
    pub node: String,
    pub state: String,
    pub owner_pid: Option<u32>,
    pub delay: Option<u64>,
    pub avail: Option<u64>,
    pub status_path: String,
}

impl AlsaSubstream {
    pub fn is_closed(&self) -> bool {
        self.state.eq_ignore_ascii_case("closed")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnixSocket {
    pub inode: Option<u64>,
    pub flags: u64,
    pub socket_type: String,
    pub state: String,
    pub path: Option<String>,
}

impl UnixSocket {
    pub fn is_listening(&self) -> bool {
        self.flags & 0x1_0000 != 0
    }
}

pub trait KernelView: Send + Sync {
    fn boot_id(&self) -> Result<String, String>;
    fn monotonic_now_ns(&self) -> u64;
    fn process_start_time(&self, pid: u32) -> Option<u64>;
    fn process_comm(&self, pid: u32) -> Option<String>;
    fn process_environ(&self, pid: u32) -> Option<BTreeMap<String, String>>;
    fn process_cgroup(&self, pid: u32) -> Option<String>;
    fn all_pids(&self) -> Result<Vec<u32>, String>;
    fn cgroup_populated(&self, cgroup: &str) -> Result<Option<u64>, String>;
    fn cgroup_procs(&self, cgroup: &str) -> Result<Vec<u32>, String>;
    fn cgroup_id(&self, cgroup: &str) -> Result<Option<u64>, String>;
    fn alsa_substreams(&self) -> Result<Vec<AlsaSubstream>, String>;
    fn process_fds(&self, pid: u32) -> Result<Vec<FdEntry>, String>;
    fn unix_sockets(&self) -> Result<Vec<UnixSocket>, String>;
}

#[derive(Debug, Clone)]
pub struct RealKernelView {
    root: PathBuf,
}

impl RealKernelView {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn host() -> Self {
        Self::new(PathBuf::from("/"))
    }

    fn root_path(&self, absolute: &str) -> PathBuf {
        self.root.join(absolute.trim_start_matches('/'))
    }
}

impl KernelView for RealKernelView {
    fn boot_id(&self) -> Result<String, String> {
        read_kernel_boot_id(&self.root)
    }

    fn monotonic_now_ns(&self) -> u64 {
        monotonic_now_ns()
    }

    fn process_start_time(&self, pid: u32) -> Option<u64> {
        read_process_start_time(&self.root, pid)
    }

    fn process_comm(&self, pid: u32) -> Option<String> {
        fs::read_to_string(self.root_path(&format!("/proc/{pid}/comm")))
            .ok()
            .map(|value| value.trim().to_string())
    }

    fn process_environ(&self, pid: u32) -> Option<BTreeMap<String, String>> {
        read_process_environ(&self.root, pid)
    }

    fn process_cgroup(&self, pid: u32) -> Option<String> {
        read_process_cgroup(&self.root, pid)
    }

    fn all_pids(&self) -> Result<Vec<u32>, String> {
        let proc_dir = self.root_path("/proc");
        let entries = fs::read_dir(&proc_dir)
            .map_err(|error| format!("cannot read {}: {error}", proc_dir.display()))?;
        let mut pids = Vec::new();
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(format!("cannot scan {}: {error}", proc_dir.display())),
            };
            if let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
            {
                pids.push(pid);
            }
        }
        pids.sort_unstable();
        Ok(pids)
    }

    fn cgroup_populated(&self, cgroup: &str) -> Result<Option<u64>, String> {
        let relative = cgroup.trim_start_matches('/');
        let dir = self.root_path("/sys/fs/cgroup").join(relative);
        if !dir.exists() {
            return Ok(None);
        }
        let events = dir.join("cgroup.events");
        let raw = match fs::read_to_string(&events) {
            Ok(raw) => raw,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(format!("{} is missing cgroup.events", dir.display()));
            }
            Err(error) => return Err(format!("cannot read {}: {error}", events.display())),
        };
        for line in raw.lines() {
            let mut fields = line.split_whitespace();
            if fields.next() == Some("populated") {
                return fields
                    .next()
                    .and_then(|value| value.parse::<u64>().ok())
                    .map(Some)
                    .ok_or_else(|| format!("malformed populated line in {}", events.display()));
            }
        }
        Err(format!("{} has no populated line", events.display()))
    }

    fn cgroup_procs(&self, cgroup: &str) -> Result<Vec<u32>, String> {
        let relative = cgroup.trim_start_matches('/');
        let dir = self.root_path("/sys/fs/cgroup").join(relative);
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let procs = dir.join("cgroup.procs");
        let raw = match fs::read_to_string(&procs) {
            Ok(raw) => raw,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(format!("{} is missing cgroup.procs", dir.display()));
            }
            Err(error) => return Err(format!("cannot read {}: {error}", procs.display())),
        };
        let mut pids = Vec::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let pid = trimmed
                .parse::<u32>()
                .map_err(|_| format!("malformed pid in {}", procs.display()))?;
            pids.push(pid);
        }
        pids.sort_unstable();
        Ok(pids)
    }

    fn cgroup_id(&self, cgroup: &str) -> Result<Option<u64>, String> {
        let relative = cgroup.trim_start_matches('/');
        let dir = self.root_path("/sys/fs/cgroup").join(relative);
        match fs::metadata(&dir) {
            Ok(metadata) if metadata.is_dir() => Ok(Some(metadata.ino())),
            Ok(_) => Ok(None),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(format!(
                "cannot read cgroup metadata {}: {error}",
                dir.display()
            )),
        }
    }

    fn alsa_substreams(&self) -> Result<Vec<AlsaSubstream>, String> {
        read_alsa_substreams(&self.root)
    }

    fn process_fds(&self, pid: u32) -> Result<Vec<FdEntry>, String> {
        let fd_dir = self.root_path(&format!("/proc/{pid}/fd"));
        let entries = match fs::read_dir(&fd_dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(format!("cannot read {}: {error}", fd_dir.display())),
        };
        let mut targets = Vec::new();
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(format!("cannot scan {}: {error}", fd_dir.display())),
            };
            match fs::read_link(entry.path()) {
                Ok(target) => targets.push(FdEntry {
                    target: target.to_string_lossy().into_owned(),
                }),
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(format!(
                        "cannot read fd link in {}: {error}",
                        fd_dir.display()
                    ));
                }
            }
        }
        Ok(targets)
    }

    fn unix_sockets(&self) -> Result<Vec<UnixSocket>, String> {
        let path = self.root_path("/proc/net/unix");
        let raw = fs::read_to_string(&path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        Ok(parse_unix_sockets(&raw))
    }
}

pub fn read_kernel_boot_id(root: &Path) -> Result<String, String> {
    let path = root.join("proc/sys/kernel/random/boot_id");
    let raw = fs::read_to_string(&path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let normalized = raw.trim().replace('-', "").to_ascii_lowercase();
    if !crate::protocol::valid_opaque_id(&normalized) {
        return Err(format!(
            "{} is not a 128-bit kernel boot id",
            path.display()
        ));
    }
    Ok(normalized)
}

pub fn read_process_start_time(root: &Path, pid: u32) -> Option<u64> {
    let path = root.join(format!("proc/{pid}/stat"));
    let raw = fs::read_to_string(path).ok()?;
    parse_process_start_time(&raw)
}

pub fn read_process_environ(root: &Path, pid: u32) -> Option<BTreeMap<String, String>> {
    let path = root.join(format!("proc/{pid}/environ"));
    let raw = fs::read(path).ok()?;
    let mut values = BTreeMap::new();
    for entry in raw.split(|byte| *byte == 0) {
        if entry.is_empty() {
            continue;
        }
        if let Some(index) = entry.iter().position(|byte| *byte == b'=') {
            let key = String::from_utf8_lossy(&entry[..index]).into_owned();
            let value = String::from_utf8_lossy(&entry[index + 1..]).into_owned();
            values.insert(key, value);
        }
    }
    Some(values)
}

pub fn read_process_cgroup(root: &Path, pid: u32) -> Option<String> {
    let path = root.join(format!("proc/{pid}/cgroup"));
    let raw = fs::read_to_string(path).ok()?;
    parse_process_cgroup(&raw)
}

pub fn parse_process_cgroup(raw: &str) -> Option<String> {
    for line in raw.lines() {
        if let Some(path) = line.strip_prefix("0::") {
            let path = path.trim();
            if !path.is_empty() {
                return Some(path.to_string());
            }
        }
    }
    None
}

pub fn parse_process_start_time(raw: &str) -> Option<u64> {
    let close = raw.rfind(')')?;
    let rest = raw.get(close + 1..)?;
    rest.split_whitespace().nth(19)?.parse::<u64>().ok()
}

pub fn monotonic_now_ns() -> u64 {
    let mut timestamp = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: timestamp is a valid writable timespec; CLOCK_MONOTONIC reads
    // only process-independent kernel time.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut timestamp) };
    if rc != 0 {
        return 0;
    }
    (timestamp.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(timestamp.tv_nsec as u64)
}

pub fn parse_unix_sockets(raw: &str) -> Vec<UnixSocket> {
    let mut sockets = Vec::new();
    for line in raw.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 7 {
            continue;
        }
        let flags = u64::from_str_radix(fields[3], 16).unwrap_or(0);
        let socket_type = fields[4].to_string();
        let state = fields[5].to_string();
        let inode = fields[6].parse::<u64>().ok();
        let path = fields.get(7).map(|value| (*value).to_string());
        sockets.push(UnixSocket {
            inode,
            flags,
            socket_type,
            state,
            path,
        });
    }
    sockets
}

fn read_alsa_substreams(root: &Path) -> Result<Vec<AlsaSubstream>, String> {
    let asound = root.join("proc/asound");
    let cards = match fs::read_dir(&asound) {
        Ok(cards) => cards,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("cannot read {}: {error}", asound.display())),
    };
    let mut substreams = Vec::new();
    for card_entry in cards {
        let card_entry =
            card_entry.map_err(|error| format!("cannot scan {}: {error}", asound.display()))?;
        let Some(card) = parse_prefixed_number(&card_entry.file_name(), "card") else {
            continue;
        };
        let card_dir = card_entry.path();
        let pcms = match fs::read_dir(&card_dir) {
            Ok(pcms) => pcms,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(format!("cannot read {}: {error}", card_dir.display()));
            }
        };
        for pcm_entry in pcms {
            let pcm_entry = pcm_entry
                .map_err(|error| format!("cannot scan {}: {error}", card_dir.display()))?;
            let name = pcm_entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let Some(rest) = name.strip_prefix("pcm") else {
                continue;
            };
            let (number_part, suffix) = rest.split_at(rest.len().saturating_sub(1));
            let direction = match suffix {
                "p" => "playback",
                "c" => "capture",
                _ => continue,
            };
            let Ok(pcm) = number_part.parse::<u32>() else {
                continue;
            };
            let pcm_dir = pcm_entry.path();
            let subs = match fs::read_dir(&pcm_dir) {
                Ok(subs) => subs,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(format!("cannot read {}: {error}", pcm_dir.display()));
                }
            };
            for sub_entry in subs {
                let sub_entry = sub_entry
                    .map_err(|error| format!("cannot scan {}: {error}", pcm_dir.display()))?;
                let Some(sub) = parse_prefixed_number(&sub_entry.file_name(), "sub") else {
                    continue;
                };
                let status_path = sub_entry.path().join("status");
                let raw = match fs::read_to_string(&status_path) {
                    Ok(raw) => raw,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                    Err(error) => {
                        return Err(format!("cannot read {}: {error}", status_path.display()));
                    }
                };
                let fields = parse_alsa_status(&raw)
                    .map_err(|error| format!("{}: {error}", status_path.display()))?;
                let state = fields
                    .get("state")
                    .cloned()
                    .ok_or_else(|| format!("{} has no state line", status_path.display()))?;
                let marker = if direction == "playback" { 'p' } else { 'c' };
                substreams.push(AlsaSubstream {
                    card,
                    pcm,
                    sub,
                    direction: direction.to_string(),
                    node: format!("/dev/snd/pcmC{card}D{pcm}{marker}"),
                    state,
                    owner_pid: fields
                        .get("owner_pid")
                        .and_then(|value| value.parse::<i64>().ok())
                        .filter(|value| *value > 0)
                        .map(|value| value as u32),
                    delay: fields
                        .get("delay")
                        .and_then(|value| value.parse::<u64>().ok()),
                    avail: fields
                        .get("avail")
                        .and_then(|value| value.parse::<u64>().ok()),
                    status_path: status_path.to_string_lossy().into_owned(),
                });
            }
        }
    }
    substreams.sort_by(|left, right| {
        (left.card, left.pcm, left.sub, left.direction.clone()).cmp(&(
            right.card,
            right.pcm,
            right.sub,
            right.direction.clone(),
        ))
    });
    Ok(substreams)
}

fn parse_prefixed_number(name: &std::ffi::OsStr, prefix: &str) -> Option<u32> {
    name.to_str()?.strip_prefix(prefix)?.parse::<u32>().ok()
}

fn parse_alsa_status(raw: &str) -> Result<BTreeMap<String, String>, String> {
    let mut fields = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Open substreams include a "-----" section separator before the
        // pointer fields; it carries no state, so skip the separator instead
        // of rejecting the kernel's status document as malformed.
        if trimmed.chars().all(|character| character == '-') {
            continue;
        }
        if trimmed.eq_ignore_ascii_case("closed") {
            fields.insert("state".to_string(), "CLOSED".to_string());
            continue;
        }
        if let Some((key, value)) = trimmed.split_once(':') {
            let value = value.trim();
            if value.is_empty() {
                return Err(format!("empty value for {}", key.trim()));
            }
            fields.insert(key.trim().to_string(), value.to_string());
        } else {
            return Err(format!("unrecognized status line {trimmed:?}"));
        }
    }
    if !fields.contains_key("state") {
        return Err("status has neither closed nor state".into());
    }
    Ok(fields)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_root(label: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "luwe-audio-supervisor-kernel-{label}-{}-{stamp}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create temp root");
        root
    }

    #[test]
    fn parses_process_start_time_after_comm_with_spaces() {
        let raw = "123 (my process) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 987654 20";
        assert_eq!(parse_process_start_time(raw), Some(987654));
        assert_eq!(parse_process_start_time("garbage"), None);
    }

    #[test]
    fn reads_process_environment_and_cgroup_from_procfs_root() {
        let root = temp_root("environ");
        let proc_dir = root.join("proc/4242");
        fs::create_dir_all(&proc_dir).unwrap();
        fs::write(
            proc_dir.join("environ"),
            b"A=1\0INVOCATION_ID=0123456789abcdef0123456789abcdef\0WITH_EQ=a=b\0",
        )
        .unwrap();
        fs::write(
            proc_dir.join("cgroup"),
            "0::/luwe.slice/luwe-audio.slice/luwe-audiod.service\n",
        )
        .unwrap();
        let values = read_process_environ(&root, 4242).expect("environ");
        assert_eq!(values.get("A").map(String::as_str), Some("1"));
        assert_eq!(
            values.get("INVOCATION_ID").map(String::as_str),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert_eq!(values.get("WITH_EQ").map(String::as_str), Some("a=b"));
        assert_eq!(
            read_process_cgroup(&root, 4242).as_deref(),
            Some("/luwe.slice/luwe-audio.slice/luwe-audiod.service")
        );
        assert_eq!(read_process_cgroup(&root, 9999), None);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parses_unix_sockets_and_listener_flag() {
        let raw = "Num       RefCount Protocol Flags    Type St Inode Path\n\
0000000000000000: 00000002 00000000 00010000 0005 01 4321 /run/luwe-audiod/control.sock\n\
0000000000000000: 00000002 00000000 00000000 0001 03 4322 /run/other\n";
        let sockets = parse_unix_sockets(raw);
        assert_eq!(sockets.len(), 2);
        assert_eq!(sockets[0].inode, Some(4321));
        assert!(sockets[0].is_listening());
        assert_eq!(
            sockets[0].path.as_deref(),
            Some("/run/luwe-audiod/control.sock")
        );
        assert!(!sockets[1].is_listening());
    }

    #[test]
    fn reads_alsa_substreams_and_closed_state_from_procfs_root() {
        let root = temp_root("alsa");
        let status = root.join("proc/asound/card0/pcm1c/sub0/status");
        fs::create_dir_all(status.parent().unwrap()).unwrap();
        fs::write(&status, "closed\n").unwrap();
        let open = root.join("proc/asound/card0/pcm0p/sub0/status");
        fs::create_dir_all(open.parent().unwrap()).unwrap();
        fs::write(
            &open,
            "state: RUNNING\nowner_pid   : 77\ndelay: 12\navail: 4096\n",
        )
        .unwrap();

        let view = RealKernelView::new(root.clone());
        let substreams = view.alsa_substreams().expect("substreams");
        assert_eq!(substreams.len(), 2);
        let playback = substreams
            .iter()
            .find(|item| item.direction == "playback")
            .unwrap();
        assert_eq!(playback.node, "/dev/snd/pcmC0D0p");
        assert_eq!(playback.state, "RUNNING");
        assert_eq!(playback.owner_pid, Some(77));
        assert!(!playback.is_closed());
        let capture = substreams
            .iter()
            .find(|item| item.direction == "capture")
            .unwrap();
        assert_eq!(capture.node, "/dev/snd/pcmC0D1c");
        assert!(capture.is_closed());
        assert_eq!(capture.owner_pid, None);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn malformed_alsa_status_without_closed_or_state_is_an_error() {
        let root = temp_root("alsa-malformed");
        let status = root.join("proc/asound/card0/pcm0p/sub0/status");
        fs::create_dir_all(status.parent().unwrap()).unwrap();
        fs::write(&status, "owner_pid: 12\ndelay: 0\n").unwrap();
        let view = RealKernelView::new(root.clone());
        let error = view.alsa_substreams().expect_err("missing state must fail");
        assert!(error.contains("neither closed nor state"), "{error}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn open_alsa_status_with_kernel_separator_is_parsed() {
        let root = temp_root("alsa-open");
        let status = root.join("proc/asound/card0/pcm0p/sub0/status");
        fs::create_dir_all(status.parent().unwrap()).unwrap();
        fs::write(
            &status,
            "state: RUNNING\n\
owner_pid   : 11064\n\
trigger_time: 428.509792917\n\
tstamp      : 431.484839853\n\
delay       : -144905\n\
avail       : 161289\n\
avail_max   : 161289\n\
-----\n\
hw_ptr      : 144905\n\
appl_ptr    : 0\n",
        )
        .unwrap();
        let view = RealKernelView::new(root.clone());
        let substreams = view.alsa_substreams().expect("open substreams");
        assert_eq!(substreams.len(), 1);
        let playback = &substreams[0];
        assert_eq!(playback.node, "/dev/snd/pcmC0D0p");
        assert_eq!(playback.state, "RUNNING");
        assert_eq!(playback.owner_pid, Some(11064));
        assert_eq!(playback.avail, Some(161289));
        assert!(!playback.is_closed());
        let fields = parse_alsa_status(&fs::read_to_string(&status).unwrap()).unwrap();
        assert_eq!(fields.get("hw_ptr").map(String::as_str), Some("144905"));
        assert_eq!(fields.get("appl_ptr").map(String::as_str), Some("0"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn alsa_status_still_rejects_unknown_non_separator_lines() {
        let error = parse_alsa_status("state: RUNNING\ngarbage\n").expect_err("unknown line");
        assert!(
            error.contains("unrecognized status line \"garbage\""),
            "{error}"
        );
    }

    #[test]
    fn reads_cgroup_population_and_treats_missing_cgroup_as_destroyed() {
        let root = temp_root("cgroup");
        let cgroup = root.join("sys/fs/cgroup/luwe.slice/luwe-audio.slice/luwe-audiod.service");
        fs::create_dir_all(&cgroup).unwrap();
        fs::write(cgroup.join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();
        fs::write(cgroup.join("cgroup.procs"), "").unwrap();
        let view = RealKernelView::new(root.clone());
        assert_eq!(
            view.cgroup_populated("/luwe.slice/luwe-audio.slice/luwe-audiod.service")
                .unwrap(),
            Some(0)
        );
        assert_eq!(
            view.cgroup_populated("/luwe.slice/luwe-audio.slice/missing.service")
                .unwrap(),
            None
        );
        fs::write(cgroup.join("cgroup.events"), "populated 2\nfrozen 0\n").unwrap();
        assert_eq!(
            view.cgroup_populated("/luwe.slice/luwe-audio.slice/luwe-audiod.service")
                .unwrap(),
            Some(2)
        );
        let _ = fs::remove_dir_all(&root);
    }
}
