//! The disk of a container: an ext4 image, which is also its size limit.
//!
//! There is no way around it: without an image a container could fill the disk
//! of the host, and nobody would notice before it did.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::workdir::MountedVolume;

/// An image that is being filled. Removed again unless it is finished.
pub struct NewImage {
    path: PathBuf,
    mount: Option<MountedVolume>,
    keep: bool,
}

fn run(program: &str, package: &str, args: &[&str]) -> Result<(), String> {
    let out = Command::new(program).args(args).output().map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => format!("{program} is not installed (package {package})"),
        _ => format!("{program}: {e}"),
    })?;
    if out.status.success() {
        return Ok(());
    }
    Err(format!("{program}: {}", String::from_utf8_lossy(&out.stderr).trim()))
}

fn mount(image: &Path, options: &str) -> Result<MountedVolume, String> {
    let _ = Command::new("modprobe").args(["-q", "loop"]).status();
    MountedVolume::mount(&image.to_string_lossy(), "", options).map_err(|e| {
        let hint = if e.contains("loop") { " Containers need loop devices; is the module 'loop' loaded?" } else { "" };
        format!("The disk image cannot be mounted: {}.{hint}", e.trim_end_matches('.'))
    })
}

/// Whether this host can make images at all, to be asked before a long
/// download.
pub fn check_host() -> Result<(), String> {
    run("mkfs.ext4", "e2fsprogs", &["-V"])?;
    let _ = Command::new("modprobe").args(["-q", "loop"]).status();
    run("losetup", "mount", &["-f"]).map_err(|e| format!("There is no free loop device, which the disk of a container needs ({e})"))
}

/// Free bytes for root on the file system of `dir`.
fn free_bytes(dir: &Path) -> Option<u64> {
    let out = Command::new("df").args(["--output=avail", "-B1"]).arg(dir).output().ok()?;
    String::from_utf8_lossy(&out.stdout).lines().nth(1)?.trim().parse().ok()
}

/// What the files below `dir` take on the disk.
pub fn used_bytes(dir: &Path) -> Result<u64, String> {
    let out = Command::new("du").args(["-sx", "-B1"]).arg(dir).output().map_err(|e| format!("du: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout);
    text.split_whitespace().next().and_then(|n| n.parse().ok()).ok_or_else(|| format!("The size of {} cannot be read: {}", dir.display(), String::from_utf8_lossy(&out.stderr).trim()))
}

const GIB: u64 = 1024 * 1024 * 1024;

/// An image is sparse, so a full host disk would only show while it is filled,
/// and then as damaged files. Room for metadata is included.
pub(crate) fn require_space(dir: &Path, bytes: u64) -> Result<(), String> {
    let need = bytes + bytes / 20 + 128 * 1024 * 1024;
    match free_bytes(dir) {
        Some(free) if free < need => Err(format!(
            "Not enough space in {}: the copy needs {:.1} GiB, {:.1} GiB are free",
            dir.display(),
            need as f64 / GIB as f64,
            free as f64 / GIB as f64
        )),
        _ => Ok(()),
    }
}

impl NewImage {
    /// `path` must not exist: it could be the disk of a container whose
    /// settings are gone.
    pub fn create(path: &Path, size_gb: u64) -> Result<Self, String> {
        if path.exists() {
            return Err(format!("There is already a disk image {}. Move or remove it, or choose another name", path.display()));
        }
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).map_err(|e| format!("{} cannot be created: {e}", dir.display()))?;
        }
        let mut image = Self { path: path.to_path_buf(), mount: None, keep: false };
        let file = path.to_string_lossy().to_string();
        run("truncate", "coreutils", &["-s", &format!("{}G", size_gb.clamp(1, 4096)), &file])?;
        run("mkfs.ext4", "e2fsprogs", &["-q", "-F", "-m", "1", &file])?;
        image.mount = Some(mount(path, "loop")?);
        Ok(image)
    }

    /// Where it is mounted.
    pub fn dir(&self) -> &Path {
        self.mount.as_ref().map(MountedVolume::base).unwrap_or(Path::new("/nonexistent"))
    }

    /// Copy a tree into it.
    pub fn fill(&self, from: &Path) -> Result<(), String> {
        require_space(self.path.parent().unwrap_or(Path::new("/")), used_bytes(from)?)?;
        crate::lxc::copy_rootfs_tree(&from.to_string_lossy(), &self.dir().to_string_lossy())
    }

    /// Write everything to the disk and unmount. Errors of a full host disk
    /// only show here.
    pub fn finish(mut self) -> Result<PathBuf, String> {
        write_out(self.dir())?;
        self.mount = None;
        write_out(&self.path)?;
        self.keep = true;
        Ok(self.path.clone())
    }
}

impl Drop for NewImage {
    fn drop(&mut self) {
        self.mount = None;
        if !self.keep {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn write_out(path: &Path) -> Result<(), String> {
    let failed = |e: std::io::Error| format!("{} could not be written to the disk: {e}", path.display());
    let file = fs::File::open(path).map_err(failed)?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        if unsafe { libc::syncfs(file.as_raw_fd()) } != 0 {
            return Err(failed(std::io::Error::last_os_error()));
        }
    }
    file.sync_all().map_err(failed)
}

/// Pack a directory into a new image. The directory stays.
pub fn from_dir(dir: &Path, path: &Path, size_gb: u64) -> Result<(), String> {
    let image = NewImage::create(path, size_gb)?;
    image.fill(dir)?;
    image.finish().map(|_| ())
}

/// The same for a rootfs that will be removed: compared file by file with what
/// is really on the disk. Nothing has the name `path` before that.
pub fn from_dir_checked(dir: &Path, path: &Path, size_gb: u64) -> Result<(), String> {
    if path.exists() {
        return Err(format!("There is already a disk image {}. Move or remove it first", path.display()));
    }
    // One of an interrupted conversion; no container refers to it.
    let part = path.with_extension("raw.part");
    let _ = fs::remove_file(&part);
    from_dir(dir, &part, size_gb)?;
    let checked = mount(&part, "loop,ro").and_then(|copy| compare(dir, copy.base()));
    let done = checked.and_then(|()| fs::rename(&part, path).map_err(|e| format!("{} cannot be renamed: {e}", part.display())));
    if done.is_err() {
        let _ = fs::remove_file(&part);
    }
    done?;
    path.parent().map_or(Ok(()), write_out)
}

#[cfg(unix)]
fn xattrs(path: &Path) -> std::io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let read = |call: &dyn Fn(*mut libc::c_char, usize) -> isize| -> std::io::Result<Vec<u8>> {
        loop {
            let size = call(std::ptr::null_mut(), 0);
            if size < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let mut buf = vec![0u8; size as usize];
            let got = call(buf.as_mut_ptr().cast(), buf.len());
            if got >= 0 {
                buf.truncate(got as usize);
                return Ok(buf);
            }
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::ERANGE) {
                return Err(e);
            }
        }
    };
    let names = match read(&|buf, len| unsafe { libc::llistxattr(c.as_ptr(), buf, len) }) {
        Err(e) if e.raw_os_error() == Some(libc::ENOTSUP) => return Ok(Vec::new()),
        other => other?,
    };
    let mut out = Vec::new();
    for name in names.split(|b| *b == 0).filter(|n| !n.is_empty()) {
        // Set by the host for every file, and not the same on every file system.
        if name.starts_with(b"security.selinux") || name.starts_with(b"trusted.") || name.starts_with(b"system.nfs4") {
            continue;
        }
        let n = std::ffi::CString::new(name)?;
        out.push((name.to_vec(), read(&|buf, len| unsafe { libc::lgetxattr(c.as_ptr(), n.as_ptr(), buf.cast(), len) })?));
    }
    out.sort();
    Ok(out)
}

/// Every file with its type, owner, mode, time, links, attributes and content.
#[cfg(unix)]
pub fn compare(old: &Path, new: &Path) -> Result<(), String> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let device = fs::symlink_metadata(old).map_err(|e| e.to_string())?.dev();
    // Files with several names: which file they are in the other tree.
    let mut twins: HashMap<u64, u64> = HashMap::new();
    let mut todo = vec![PathBuf::new()];
    while let Some(rel) = todo.pop() {
        let (a, b) = (old.join(&rel), new.join(&rel));
        let differs = |what: &str| format!("The copy of /{} differs ({what}). Nothing was removed", rel.display());
        let unreadable = |e: std::io::Error| format!("/{} cannot be compared: {e}. Nothing was removed", rel.display());
        let ma = fs::symlink_metadata(&a).map_err(unreadable)?;
        // Removing the old tree would empty it.
        if ma.dev() != device {
            return Err(format!("Another file system is mounted at /{} of the container. Unmount it first", rel.display()));
        }
        if ma.file_type().is_socket() {
            // Made by its program, and tar leaves it out.
            continue;
        }
        let mb = fs::symlink_metadata(&b).map_err(|_| differs("it is missing"))?;
        if ma.mode() != mb.mode() || (ma.uid(), ma.gid()) != (mb.uid(), mb.gid()) {
            return Err(differs("owner or mode"));
        }
        if ma.rdev() != mb.rdev() && (ma.file_type().is_char_device() || ma.file_type().is_block_device()) {
            return Err(differs("device number"));
        }
        if !rel.as_os_str().is_empty() && ma.mtime() != mb.mtime() && !ma.is_dir() {
            return Err(differs("time"));
        }
        if xattrs(&a).map_err(unreadable)? != xattrs(&b).map_err(unreadable)? {
            return Err(differs("attributes"));
        }
        if ma.is_dir() {
            let mut names = 0;
            for entry in fs::read_dir(&a).map_err(unreadable)? {
                todo.push(rel.join(entry.map_err(unreadable)?.file_name()));
                names += 1;
            }
            let there = fs::read_dir(&b).map_err(unreadable)?.flatten().filter(|e| !(rel.as_os_str().is_empty() && e.file_name() == "lost+found")).count();
            if there > names {
                return Err(differs("more files"));
            }
        } else if ma.is_symlink() {
            if fs::read_link(&a).ok() != fs::read_link(&b).ok() {
                return Err(differs("link"));
            }
        } else if ma.is_file() {
            if ma.nlink() > 1 {
                if let Some(ino) = twins.insert(ma.ino(), mb.ino()) {
                    if ino != mb.ino() {
                        return Err(differs("hard link"));
                    }
                    continue;
                }
            }
            if ma.len() != mb.len() || !same_content(&a, &b).map_err(unreadable)? {
                return Err(differs("content"));
            }
        }
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn compare(_old: &Path, _new: &Path) -> Result<(), String> {
    Err("Only on Linux".into())
}

fn same_content(a: &Path, b: &Path) -> std::io::Result<bool> {
    use std::io::Read;
    let (mut a, mut b) = (fs::File::open(a)?, fs::File::open(b)?);
    let (mut x, mut y) = (vec![0u8; 1 << 17], vec![0u8; 1 << 17]);
    loop {
        let n = a.read(&mut x)?;
        if n == 0 {
            return Ok(b.read(&mut y)? == 0);
        }
        if b.read_exact(&mut y[..n]).is_err() || x[..n] != y[..n] {
            return Ok(false);
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn tree(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("timely-img-{tag}-{}", crate::auth::random_hex(4)));
        fs::create_dir_all(dir.join("etc")).unwrap();
        fs::write(dir.join("etc/a"), "one").unwrap();
        fs::hard_link(dir.join("etc/a"), dir.join("etc/b")).unwrap();
        symlink("a", dir.join("etc/link")).unwrap();
        fs::set_permissions(dir.join("etc/a"), fs::Permissions::from_mode(0o640)).unwrap();
        dir
    }

    #[test]
    fn a_copy_keeps_everything_and_every_difference_is_found() {
        let old = tree("a");
        let copy = |tag: &str| {
            let new = std::env::temp_dir().join(format!("timely-img-{tag}-{}", crate::auth::random_hex(4)));
            fs::create_dir_all(&new).unwrap();
            crate::lxc::copy_rootfs_tree(&old.to_string_lossy(), &new.to_string_lossy()).unwrap();
            new
        };
        let same = copy("same");
        compare(&old, &same).unwrap();
        let changes: [(&str, &dyn Fn(&Path)); 6] = [
            ("content", &|p| {
                let time = fs::metadata(p.join("etc/a")).unwrap().modified().unwrap();
                fs::write(p.join("etc/a"), "two").unwrap();
                fs::File::options().write(true).open(p.join("etc/a")).unwrap().set_modified(time).unwrap();
            }),
            ("missing", &|p| fs::remove_file(p.join("etc/link")).unwrap()),
            ("more files", &|p| fs::write(p.join("etc/c"), "").unwrap()),
            ("owner or mode", &|p| fs::set_permissions(p.join("etc/a"), fs::Permissions::from_mode(0o600)).unwrap()),
            ("link", &|p| {
                fs::remove_file(p.join("etc/link")).unwrap();
                symlink("b", p.join("etc/link")).unwrap();
            }),
            ("hard link", &|p| {
                let time = fs::metadata(p.join("etc/a")).unwrap().modified().unwrap();
                fs::remove_file(p.join("etc/b")).unwrap();
                fs::write(p.join("etc/b"), "one").unwrap();
                fs::set_permissions(p.join("etc/b"), fs::Permissions::from_mode(0o640)).unwrap();
                fs::File::options().write(true).open(p.join("etc/b")).unwrap().set_modified(time).unwrap();
            }),
        ];
        for (what, change) in changes {
            let new = copy("x");
            change(&new);
            let err = compare(&old, &new).expect_err(what);
            assert!(err.contains(what) || (what == "link" && err.contains("time")), "{what}: {err}");
            let _ = fs::remove_dir_all(new);
        }
        let _ = fs::remove_dir_all(old);
        let _ = fs::remove_dir_all(same);
    }

    #[test]
    fn an_image_that_exists_is_left_alone() {
        let file = std::env::temp_dir().join(format!("timely-img-{}.raw", crate::auth::random_hex(4)));
        fs::write(&file, "disk").unwrap();
        assert!(NewImage::create(&file, 1).err().unwrap().contains("already a disk image"));
        assert!(from_dir_checked(Path::new("/etc"), &file, 1).is_err());
        assert_eq!(fs::read_to_string(&file).unwrap(), "disk");
        let _ = fs::remove_file(&file);
    }

    #[test]
    fn missing_programs_and_space_are_named() {
        assert!(run("no-such-mkfs", "e2fsprogs", &[]).unwrap_err().contains("not installed (package e2fsprogs)"));
        let err = require_space(Path::new("/"), u64::MAX / 4).unwrap_err();
        assert!(err.contains("Not enough space in /"), "{err}");
    }
}
