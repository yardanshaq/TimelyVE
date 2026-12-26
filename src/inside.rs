//! Small files on the disk of a container.
//!
//! Whoever is root in a container decides what is on its disk. Paths are looked
//! up as the container sees them: a link there leads to a place on that disk,
//! never to one of the host.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

/// Settings are small; anything larger is not what is looked for.
const MAX: u64 = 1 << 20;

pub struct Inside(File);

fn c_path(path: &str) -> Option<std::ffi::CString> {
    std::ffi::CString::new(if path.is_empty() { "." } else { path }).ok()
}

impl Inside {
    /// `root`: where the disk is mounted.
    pub fn open(root: &Path) -> Option<Self> {
        std::fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH | libc::O_DIRECTORY).open(root).ok().map(Self)
    }

    fn open_at(&self, path: &str, flags: i32, mode: u32) -> Option<File> {
        let c = c_path(path)?;
        let mut how: libc::open_how = unsafe { std::mem::zeroed() };
        // A FIFO would hold up whoever opens it.
        how.flags = (flags | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY) as u64;
        how.mode = u64::from(mode);
        how.resolve = libc::RESOLVE_IN_ROOT | libc::RESOLVE_NO_MAGICLINKS | libc::RESOLVE_NO_XDEV;
        if flags & libc::O_PATH != 0 {
            how.flags = (flags | libc::O_CLOEXEC) as u64;
        }
        let fd = unsafe { libc::syscall(libc::SYS_openat2, self.0.as_raw_fd(), c.as_ptr(), &how, std::mem::size_of::<libc::open_how>()) };
        (fd >= 0).then(|| unsafe { File::from_raw_fd(fd as i32) })
    }

    /// A regular file.
    pub fn read(&self, path: &str) -> Option<String> {
        let file = self.open_at(path, libc::O_RDONLY, 0)?;
        if !file.metadata().ok()?.is_file() {
            return None;
        }
        let mut text = String::new();
        file.take(MAX).read_to_string(&mut text).ok()?;
        Some(text)
    }

    /// Replace the content, or make the file. `owner` is for both user and group.
    pub fn write(&self, path: &str, text: &str, mode: Option<u32>, owner: Option<u32>) -> bool {
        let Some(mut file) = self.open_at(path, libc::O_WRONLY | libc::O_CREAT, 0o644) else { return false };
        // Another name for the same file would change with it.
        if !file.metadata().is_ok_and(|m| m.is_file() && m.nlink() == 1) || file.set_len(0).is_err() || file.write_all(text.as_bytes()).is_err() {
            return false;
        }
        if let Some(mode) = mode {
            unsafe { libc::fchmod(file.as_raw_fd(), mode) };
        }
        if let Some(id) = owner {
            unsafe { libc::fchown(file.as_raw_fd(), id, id) };
        }
        true
    }

    pub fn is_dir(&self, path: &str) -> bool {
        self.open_at(path, libc::O_PATH | libc::O_DIRECTORY, 0).is_some()
    }

    /// Names in a directory.
    pub fn list(&self, path: &str) -> Vec<String> {
        let Some(dir) = self.open_at(path, libc::O_RDONLY | libc::O_DIRECTORY, 0) else { return Vec::new() };
        std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))
            .into_iter()
            .flatten()
            .flatten()
            .take(4096)
            .filter_map(|e| e.file_name().into_string().ok())
            .collect()
    }

    /// Remove one name in a directory; a link itself, not where it leads.
    pub fn remove(&self, dir: &str, name: &str) {
        if name.contains('/') {
            return;
        }
        if let (Some(dir), Some(name)) = (self.open_at(dir, libc::O_RDONLY | libc::O_DIRECTORY, 0), c_path(name)) {
            unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    #[test]
    fn nothing_leads_out_of_the_disk() {
        let base = std::env::temp_dir().join(format!("timely-inside-{}", crate::auth::random_hex(4)));
        let root = base.join("root");
        fs::create_dir_all(root.join("etc/net")).unwrap();
        fs::write(base.join("secret"), "host").unwrap();
        symlink(base.join("secret"), root.join("etc/absolute")).unwrap();
        symlink("../../secret", root.join("etc/relative")).unwrap();
        symlink(&base, root.join("etc/dir")).unwrap();
        symlink("/etc/real", root.join("etc/own")).unwrap();
        fs::write(root.join("etc/real"), "x").unwrap();
        let disk = Inside::open(&root).unwrap();
        for path in ["etc/absolute", "etc/relative", "etc/dir/secret", "../secret", "/../secret"] {
            assert_ne!(disk.read(path).as_deref(), Some("host"), "{path}");
            disk.write(path, "changed", None, None);
            assert_eq!(fs::read_to_string(base.join("secret")).unwrap(), "host", "{path}");
        }
        disk.remove("etc/dir", "secret");
        disk.remove("etc", "../../secret");
        assert!(base.join("secret").exists() && disk.list("etc/dir").is_empty());
        // Its own links work as in the container.
        assert!(disk.write("etc/own", "new", Some(0o600), None));
        assert_eq!(fs::read_to_string(root.join("etc/real")).unwrap(), "new");
        assert_eq!(disk.read("etc/own").as_deref(), Some("new"));
        // Other kinds of files are left alone, and nothing waits for them.
        let fifo = std::ffi::CString::new(root.join("etc/fifo").to_str().unwrap()).unwrap();
        unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) };
        assert_eq!((disk.read("etc/fifo"), disk.write("etc/fifo", "x", None, None)), (None, false));
        assert!(disk.is_dir("etc/net") && !disk.is_dir("etc/real"));
        disk.remove("etc", "own");
        assert!(!root.join("etc/own").is_symlink() && root.join("etc/real").exists());
        assert!(disk.write("etc/net/a", "1", None, None) && disk.list("etc/net") == ["a"]);
        let _ = fs::remove_dir_all(&base);
    }
}
