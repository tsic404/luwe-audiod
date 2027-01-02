//! Protected supervisor publication of the current admission's member
//! projection. The JSON document and the fixed eight-byte epoch port are
//! written only by the supervisor; audiod consumes them read-only.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::config::{is_fixed_unit_cgroup, unit_cgroup_path, AUDIOD_UNIT};
use crate::protocol::valid_opaque_id;

pub const ADMISSION_MEMBERS_FILE: &str = "admission-members.json";
pub const ADMISSION_MEMBERS_EPOCH_FILE: &str = "admission-members.epoch";
pub const ADMISSION_MEMBERS_VERSION: u64 = 1;
pub const WIREPLUMBER_UNIT: &str = "luwe-audio-wireplumber.service";
pub const PIPEWIRE_UNIT: &str = "luwe-audio-pipewire.service";
const PROTECTED_FILE_MODE: u32 = 0o640;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionMemberInstance {
    pub unit: String,
    pub invocation_id: String,
    pub main_pid: u32,
    pub start_ns: u64,
    pub cgroup: String,
    pub cgroup_id: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionMembersProjection {
    pub v: u64,
    pub boot: String,
    pub group: String,
    pub supervisor: String,
    pub epoch: u64,
    pub audiod: AdmissionMemberInstance,
    pub wireplumber: AdmissionMemberInstance,
    pub pipewire: AdmissionMemberInstance,
}

pub fn start_ticks_to_ns(ticks: u64) -> Result<u64, String> {
    // SAFETY: sysconf has no pointer arguments and _SC_CLK_TCK is a valid name.
    let ticks_per_second = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if ticks_per_second <= 0 {
        return Err("the kernel clock tick rate is unavailable".into());
    }
    let value = (ticks as u128).saturating_mul(1_000_000_000u128) / (ticks_per_second as u128);
    u64::try_from(value).map_err(|_| "process start time exceeds uint64 nanoseconds".to_string())
}

fn current_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and reads only process credentials.
    unsafe { libc::geteuid() }
}

fn protected_file_metadata(
    file: &File,
    path: &Path,
    reader_gid: u32,
) -> Result<fs::Metadata, String> {
    let metadata = file
        .metadata()
        .map_err(|error| format!("{} metadata is unavailable: {error}", path.display()))?;
    if !metadata.file_type().is_file()
        || metadata.uid() != current_uid()
        || metadata.gid() != reader_gid
        || metadata.mode() & 0o777 != PROTECTED_FILE_MODE
        || metadata.len() != 8
    {
        return Err(format!(
            "{} is not a protected eight-byte admission epoch file",
            path.display()
        ));
    }
    Ok(metadata)
}

fn protect_file(file: &File, gid: u32) -> Result<(), String> {
    // SAFETY: file is an open descriptor; fchown with uid -1 changes only the group.
    let rc = unsafe { libc::fchown(file.as_raw_fd(), u32::MAX, gid) };
    if rc != 0 {
        return Err(format!(
            "cannot set admission file group to {gid}: {}",
            std::io::Error::last_os_error()
        ));
    }
    file.set_permissions(fs::Permissions::from_mode(PROTECTED_FILE_MODE))
        .map_err(|error| format!("cannot protect admission file: {error}"))
}

fn open_epoch_file(path: &Path, allow_create: bool, gid: u32) -> Result<(File, u64), String> {
    if !allow_create {
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let mut file = match options.open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(format!(
                    "{} was removed after this boot already used admission state",
                    path.display()
                ))
            }
            Err(error) => return Err(format!("cannot open {}: {error}", path.display())),
        };
        let metadata = protected_file_metadata(&file, path, gid)?;
        let path_metadata = fs::symlink_metadata(path)
            .map_err(|error| format!("{} metadata is unavailable: {error}", path.display()))?;
        if !path_metadata.file_type().is_file()
            || (metadata.dev(), metadata.ino()) != (path_metadata.dev(), path_metadata.ino())
        {
            return Err(format!("{} identity changed", path.display()));
        }
        let mut bytes = [0u8; 8];
        file.seek(SeekFrom::Start(0))
            .map_err(|error| format!("cannot seek {}: {error}", path.display()))?;
        file.read_exact(&mut bytes)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        return Ok((file, u64::from_le_bytes(bytes)));
    }
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create_new(true)
        .mode(PROTECTED_FILE_MODE)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    match options.open(path) {
        Ok(mut file) => {
            protect_file(&file, gid)?;
            let zero = 0u64.to_le_bytes();
            file.write_all(&zero)
                .map_err(|error| format!("cannot initialize {}: {error}", path.display()))?;
            file.sync_all()
                .map_err(|error| format!("cannot sync {}: {error}", path.display()))?;
            protected_file_metadata(&file, path, gid)?;
            Ok((file, 0))
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let mut options = OpenOptions::new();
            options
                .read(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
            let mut file = options
                .open(path)
                .map_err(|error| format!("cannot open {}: {error}", path.display()))?;
            let metadata = protected_file_metadata(&file, path, gid)?;
            if metadata.dev()
                != fs::symlink_metadata(path)
                    .map_err(|error| {
                        format!("{} metadata is unavailable: {error}", path.display())
                    })?
                    .dev()
                || metadata.ino()
                    != fs::symlink_metadata(path)
                        .map_err(|error| {
                            format!("{} metadata is unavailable: {error}", path.display())
                        })?
                        .ino()
            {
                return Err(format!("{} identity changed", path.display()));
            }
            let mut bytes = [0u8; 8];
            file.seek(SeekFrom::Start(0))
                .map_err(|error| format!("cannot seek {}: {error}", path.display()))?;
            file.read_exact(&mut bytes)
                .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
            Ok((file, u64::from_le_bytes(bytes)))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // Preserve the fixed-object rule if another creation raced us.
            open_epoch_file(path, false, gid)
        }
        Err(error) => Err(format!("cannot open {}: {error}", path.display())),
    }
}

fn write_all_at(file: &File, bytes: &[u8]) -> Result<(), String> {
    let mut offset = 0usize;
    while offset < bytes.len() {
        let written = file
            .write_at(&bytes[offset..], offset as u64)
            .map_err(|error| format!("cannot write admission epoch: {error}"))?;
        if written == 0 {
            return Err("short write to admission epoch".into());
        }
        offset += written;
    }
    file.sync_data()
        .map_err(|error| format!("cannot sync admission epoch: {error}"))
}

pub struct AdmissionMembersPublisher {
    root: PathBuf,
    members_path: PathBuf,
    epoch_path: PathBuf,
    epoch_file: Option<File>,
    epoch_identity: Option<(u64, u64)>,
    reader_gid: u32,
    epoch_write_failure: Option<Arc<std::sync::atomic::AtomicBool>>,
    last_epoch: u64,
    published: Option<AdmissionMembersProjection>,
    failure: Option<String>,
}

impl AdmissionMembersPublisher {
    pub fn new(
        root: PathBuf,
        allow_create: bool,
        reader_gid: u32,
        epoch_write_failure: Option<Arc<std::sync::atomic::AtomicBool>>,
    ) -> Self {
        let members_path = root.join(ADMISSION_MEMBERS_FILE);
        let epoch_path = root.join(ADMISSION_MEMBERS_EPOCH_FILE);
        let mut publisher = Self {
            root,
            members_path,
            epoch_path,
            epoch_file: None,
            epoch_identity: None,
            reader_gid,
            epoch_write_failure,
            last_epoch: 0,
            published: None,
            failure: None,
        };
        if let Err(error) = publisher.initialize(allow_create) {
            publisher.failure = Some(error);
            let _ = publisher.remove_members_file();
        }
        publisher
    }

    pub fn failure(&self) -> Option<&str> {
        self.failure.as_deref()
    }

    pub fn published(&self) -> Option<&AdmissionMembersProjection> {
        self.published.as_ref()
    }

    fn initialize(&mut self, allow_create: bool) -> Result<(), String> {
        let root_metadata = match fs::symlink_metadata(&self.root) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir_all(&self.root).map_err(|error| {
                    format!(
                        "cannot create admission runtime directory {}: {error}",
                        self.root.display()
                    )
                })?;
                fs::set_permissions(&self.root, fs::Permissions::from_mode(0o755)).map_err(
                    |error| {
                        format!(
                            "cannot protect admission runtime directory {}: {error}",
                            self.root.display()
                        )
                    },
                )?;
                fs::symlink_metadata(&self.root).map_err(|error| {
                    format!(
                        "admission runtime directory {} is unavailable: {error}",
                        self.root.display()
                    )
                })?
            }
            Err(error) => {
                return Err(format!(
                    "admission runtime directory {} is unavailable: {error}",
                    self.root.display()
                ))
            }
        };
        if !root_metadata.file_type().is_dir()
            || root_metadata.uid() != current_uid()
            || root_metadata.mode() & 0o022 != 0
        {
            return Err(format!(
                "admission runtime directory {} is not protected",
                self.root.display()
            ));
        }
        let (file, value) = open_epoch_file(&self.epoch_path, allow_create, self.reader_gid)?;
        let metadata = protected_file_metadata(&file, &self.epoch_path, self.reader_gid)?;
        self.epoch_identity = Some((metadata.dev(), metadata.ino()));
        self.epoch_file = Some(file);
        self.last_epoch = value;
        // A proof left by a previous supervisor instance is never valid for
        // this instance; revoke it before any admission work begins.
        if value != 0 && value % 2 == 0 {
            self.write_epoch_value(
                value
                    .checked_add(1)
                    .ok_or_else(|| "admission epoch exhausted".to_string())?,
            )?;
        }
        Ok(())
    }

    fn write_epoch_value(&mut self, value: u64) -> Result<(), String> {
        if let Some(failure) = &self.failure {
            return Err(failure.clone());
        }
        self.ensure_epoch_identity()?;
        if self
            .epoch_write_failure
            .as_ref()
            .map(|flag| flag.load(Ordering::SeqCst))
            .unwrap_or(false)
        {
            return Err("injected admission epoch write failure".into());
        }
        let file = self
            .epoch_file
            .as_ref()
            .ok_or_else(|| "admission epoch file is unavailable".to_string())?;
        write_all_at(file, &value.to_le_bytes())?;
        self.last_epoch = value;
        Ok(())
    }

    fn ensure_epoch_identity(&self) -> Result<(), String> {
        let identity = self
            .epoch_identity
            .ok_or_else(|| "admission epoch file is unavailable".to_string())?;
        let path_metadata = fs::symlink_metadata(&self.epoch_path).map_err(|error| {
            format!(
                "admission epoch {} is unavailable: {error}",
                self.epoch_path.display()
            )
        })?;
        if !path_metadata.file_type().is_file()
            || (path_metadata.dev(), path_metadata.ino()) != identity
        {
            return Err("admission epoch file identity changed".into());
        }
        Ok(())
    }

    fn remove_members_file(&self) -> Result<(), String> {
        match fs::remove_file(&self.members_path) {
            Ok(()) => {
                if let Ok(directory) = File::open(&self.root) {
                    let _ = directory.sync_all();
                }
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(format!(
                "cannot remove admission member projection {}: {error}",
                self.members_path.display()
            )),
        }
    }

    fn fail<T>(&mut self, error: String) -> Result<T, String> {
        self.failure = Some(error.clone());
        self.published = None;
        Err(error)
    }

    pub fn invalidate(&mut self) -> Result<(), String> {
        if let Some(failure) = &self.failure {
            self.published = None;
            let _ = self.remove_members_file();
            return Err(failure.clone());
        }
        if let Err(error) = self.ensure_epoch_identity() {
            let _ = self.remove_members_file();
            return self.fail(error);
        }
        let invalidation_value = if self.last_epoch == 0 {
            None
        } else if self.last_epoch % 2 == 0 {
            Some(
                self.last_epoch
                    .checked_add(1)
                    .ok_or_else(|| "admission epoch exhausted".to_string())?,
            )
        } else {
            Some(self.last_epoch)
        };
        if let Some(next) = invalidation_value {
            if let Err(error) = self.write_epoch_value(next) {
                let removal = self.remove_members_file();
                let error = match removal {
                    Ok(()) => error,
                    Err(removal_error) => {
                        format!("{error}; {removal_error}")
                    }
                };
                return self.fail(error);
            }
        }
        self.published = None;
        Ok(())
    }

    fn validate_projection(&self, projection: &AdmissionMembersProjection) -> Result<(), String> {
        if projection.v != ADMISSION_MEMBERS_VERSION {
            return Err("admission member projection version must be 1".into());
        }
        for (label, value) in [
            ("boot", &projection.boot),
            ("group", &projection.group),
            ("supervisor", &projection.supervisor),
        ] {
            if !valid_opaque_id(value) {
                return Err(format!("admission member projection {label} is invalid"));
            }
        }
        if projection.epoch == 0 || projection.epoch % 2 != 0 {
            return Err("admission member projection epoch must be a nonzero even value".into());
        }
        for (member, expected_unit) in [
            (&projection.audiod, AUDIOD_UNIT),
            (&projection.wireplumber, WIREPLUMBER_UNIT),
            (&projection.pipewire, PIPEWIRE_UNIT),
        ] {
            if member.unit != expected_unit
                || !valid_opaque_id(&member.invocation_id)
                || member.main_pid == 0
                || member.cgroup_id == 0
                || !is_fixed_unit_cgroup(&member.cgroup, expected_unit)
                || member.cgroup != unit_cgroup_path(expected_unit)
            {
                return Err(format!(
                    "admission member projection entry for {expected_unit} is invalid"
                ));
            }
        }
        Ok(())
    }

    pub fn publish(&mut self, mut projection: AdmissionMembersProjection) -> Result<u64, String> {
        if let Some(failure) = &self.failure {
            return Err(failure.clone());
        }
        if let Err(error) = self.ensure_epoch_identity() {
            let _ = self.remove_members_file();
            return self.fail(error);
        }
        if self.last_epoch != 0 && self.last_epoch % 2 == 0 {
            self.invalidate()?;
        }
        let epoch = if self.last_epoch == 0 {
            2
        } else {
            self.last_epoch
                .checked_add(1)
                .ok_or_else(|| "admission epoch exhausted".to_string())?
        };
        if epoch == 0 || epoch % 2 != 0 || epoch <= self.last_epoch {
            return Err("admission epoch cannot advance without wrapping".into());
        }
        projection.v = ADMISSION_MEMBERS_VERSION;
        projection.epoch = epoch;
        self.validate_projection(&projection)?;
        let bytes = serde_json::to_vec(&projection)
            .map_err(|error| format!("cannot serialize admission member projection: {error}"))?;
        if let Err(error) = self.write_members_atomic(&bytes) {
            return self.fail(error);
        }
        if let Err(error) = self.write_epoch_value(epoch) {
            let _ = self.remove_members_file();
            return self.fail(error);
        }
        self.published = Some(projection);
        Ok(epoch)
    }

    fn write_members_atomic(&self, bytes: &[u8]) -> Result<(), String> {
        let mut last_error = None;
        let mut temp_path = None;
        for _ in 0..32 {
            let sequence = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
            let candidate = self.root.join(format!(
                ".{}.tmp.{}.{sequence}",
                ADMISSION_MEMBERS_FILE,
                std::process::id()
            ));
            let mut options = OpenOptions::new();
            options
                .write(true)
                .create_new(true)
                .mode(PROTECTED_FILE_MODE)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
            match options.open(&candidate) {
                Ok(mut file) => {
                    protect_file(&file, self.reader_gid).map_err(|error| {
                        format!("cannot protect {}: {error}", candidate.display())
                    })?;
                    file.write_all(bytes).map_err(|error| {
                        format!("cannot write {}: {error}", candidate.display())
                    })?;
                    file.sync_all()
                        .map_err(|error| format!("cannot sync {}: {error}", candidate.display()))?;
                    temp_path = Some(candidate);
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    last_error = Some(error.to_string());
                }
                Err(error) => {
                    return Err(format!(
                        "cannot create admission projection temporary file: {error}"
                    ))
                }
            }
        }
        let temp_path = temp_path.ok_or_else(|| {
            format!(
                "cannot create admission projection temporary file: {}",
                last_error.unwrap_or_else(|| "exhausted retries".into())
            )
        })?;
        if let Err(error) = fs::rename(&temp_path, &self.members_path) {
            let _ = fs::remove_file(&temp_path);
            return Err(format!(
                "cannot publish admission member projection: {error}"
            ));
        }
        if let Ok(directory) = File::open(&self.root) {
            let _ = directory.sync_all();
        }
        Ok(())
    }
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
            "luwe-supervisor-admission-{label}-{}-{stamp}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create root");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).expect("root mode");
        root
    }

    fn gid() -> u32 {
        // SAFETY: getegid has no preconditions.
        unsafe { libc::getegid() }
    }

    fn member(
        unit: &str,
        id: &str,
        pid: u32,
        start_ns: u64,
        cgroup_id: u64,
    ) -> AdmissionMemberInstance {
        AdmissionMemberInstance {
            unit: unit.to_string(),
            invocation_id: id.to_string(),
            main_pid: pid,
            start_ns,
            cgroup: unit_cgroup_path(unit),
            cgroup_id,
        }
    }

    fn projection(boot: &str, group: &str, supervisor: &str) -> AdmissionMembersProjection {
        AdmissionMembersProjection {
            v: ADMISSION_MEMBERS_VERSION,
            boot: boot.to_string(),
            group: group.to_string(),
            supervisor: supervisor.to_string(),
            epoch: 0,
            audiod: member(AUDIOD_UNIT, &"1".repeat(32), 1000, 100, 11),
            wireplumber: member(WIREPLUMBER_UNIT, &"2".repeat(32), 1002, 200, 12),
            pipewire: member(PIPEWIRE_UNIT, &"3".repeat(32), 1001, 300, 13),
        }
    }

    #[test]
    fn publication_replaces_json_atomically_and_reuses_the_fixed_epoch_inode() {
        let root = temp_root("publish");
        let mut publisher = AdmissionMembersPublisher::new(root.clone(), true, gid(), None);
        assert!(publisher.failure().is_none(), "{:?}", publisher.failure());
        let epoch_path = root.join(ADMISSION_MEMBERS_EPOCH_FILE);
        let members_path = root.join(ADMISSION_MEMBERS_FILE);
        let epoch_inode = fs::metadata(&epoch_path).unwrap().ino();

        let epoch = publisher
            .publish(projection(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "cccccccccccccccccccccccccccccccc",
            ))
            .expect("publish");
        assert_eq!(epoch, 2);
        let epoch_bytes = fs::read(&epoch_path).unwrap();
        assert_eq!(epoch_bytes, 2u64.to_le_bytes());
        let document: serde_json::Value =
            serde_json::from_slice(&fs::read(&members_path).unwrap()).unwrap();
        assert_eq!(document["v"], 1);
        assert_eq!(document["epoch"], 2);
        assert_eq!(document["group"], "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        assert_eq!(document["audiod"]["cgroup"], unit_cgroup_path(AUDIOD_UNIT));
        assert_eq!(fs::metadata(&epoch_path).unwrap().ino(), epoch_inode);
        assert_eq!(
            fs::metadata(&epoch_path).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert_eq!(
            fs::metadata(&members_path).unwrap().permissions().mode() & 0o777,
            0o640
        );

        publisher.invalidate().expect("invalidate");
        assert_eq!(fs::read(&epoch_path).unwrap(), 3u64.to_le_bytes());
        assert_eq!(fs::metadata(&epoch_path).unwrap().ino(), epoch_inode);
        assert!(publisher.published().is_none());

        let next = publisher
            .publish(projection(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "dddddddddddddddddddddddddddddddd",
                "cccccccccccccccccccccccccccccccc",
            ))
            .expect("republish");
        assert_eq!(next, 4);
        assert_eq!(fs::metadata(&epoch_path).unwrap().ino(), epoch_inode);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn restart_invalidates_a_live_epoch_and_never_recreates_a_missing_file_late_in_the_boot() {
        let root = temp_root("restart");
        let mut first = AdmissionMembersPublisher::new(root.clone(), true, gid(), None);
        assert!(first.failure().is_none());
        let epoch = first
            .publish(projection(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "cccccccccccccccccccccccccccccccc",
            ))
            .expect("publish");
        assert_eq!(epoch, 2);
        drop(first);

        let second = AdmissionMembersPublisher::new(root.clone(), true, gid(), None);
        assert!(second.failure().is_none(), "{:?}", second.failure());
        assert_eq!(
            fs::read(root.join(ADMISSION_MEMBERS_EPOCH_FILE)).unwrap(),
            3u64.to_le_bytes()
        );

        let epoch_path = root.join(ADMISSION_MEMBERS_EPOCH_FILE);
        fs::remove_file(&epoch_path).unwrap();
        let missing = AdmissionMembersPublisher::new(root.clone(), false, gid(), None);
        assert!(missing
            .failure()
            .unwrap()
            .contains("removed after this boot"));
        assert!(!epoch_path.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn start_ticks_convert_to_floor_nanoseconds() {
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as u64;
        assert_eq!(start_ticks_to_ns(hz).unwrap(), 1_000_000_000);
        assert_eq!(
            start_ticks_to_ns(1).unwrap(),
            1_000_000_000u128.div_euclid(hz as u128) as u64
        );
    }
}
