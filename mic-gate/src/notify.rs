use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// Parent-directory inotify watch used to notice atomic replacement, removal
/// or permission changes of a protected record without polling it.
pub struct PathNotify {
    descriptor: OwnedFd,
}

impl PathNotify {
    pub fn for_path(path: &Path) -> Option<Self> {
        let parent = path.parent()?;
        let raw_fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if raw_fd < 0 {
            return None;
        }
        let descriptor = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let parent_c = CString::new(parent.as_os_str().as_bytes()).ok()?;
        let mask = libc::IN_CLOSE_WRITE
            | libc::IN_MOVED_TO
            | libc::IN_MOVED_FROM
            | libc::IN_CREATE
            | libc::IN_DELETE
            | libc::IN_ATTRIB;
        let watch_descriptor =
            unsafe { libc::inotify_add_watch(descriptor.as_raw_fd(), parent_c.as_ptr(), mask) };
        if watch_descriptor < 0 {
            return None;
        }
        Some(Self { descriptor })
    }

    pub fn raw_fd(&self) -> RawFd {
        self.descriptor.as_raw_fd()
    }

    pub fn drain(&self) {
        let mut buffer = [0u8; 4096];
        loop {
            let read = unsafe {
                libc::read(
                    self.descriptor.as_raw_fd(),
                    buffer.as_mut_ptr() as *mut libc::c_void,
                    buffer.len(),
                )
            };
            if read <= 0 {
                break;
            }
        }
    }
}
