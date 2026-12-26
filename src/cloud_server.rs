//! What a customer can do with a server through the web panel, beyond starting
//! and stopping it. The caller has checked whose server it is and holds its
//! lock.
//!
//! The customer is root in the server. Commands that run in there can be
//! replaced by the customer, and only get what the customer may know. The host
//! never follows a path on the disk of a server.

use std::collections::HashMap;
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::process::Stdio;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::cloud::{self, Backup, NewServer, Server};
use crate::ct_image::NewImage;
use crate::lxc::{container_action, is_ct_running_live, ContainerView};
use crate::set_aside::SetAside;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const PATHS: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

// --- commands in the server -------------------------------------------------

/// Run a shell command as root of the server. Its output is only read up to
/// `limit`, and it does not get more time than usual commands need.
async fn run_in(name: &str, script: &str, input: &[u8], limit: u64) -> Result<Vec<u8>, String> {
    let mut child = tokio::process::Command::new("lxc-attach")
        .args(["-n", name, "--clear-env", "-v", PATHS, "--", "/bin/sh", "-c", script])
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("lxc-attach: {e}"))?;
    let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else { return Err("lxc-attach has no input".into()) };
    let work = async {
        let mut out = Vec::new();
        let give = async {
            let _ = stdin.write_all(input).await;
            drop(stdin);
        };
        let mut from = stdout.take(limit);
        let take = from.read_to_end(&mut out);
        let _ = tokio::join!(give, take);
        drop(from);
        let status = child.wait().await.map_err(|e| e.to_string())?;
        if status.success() { Ok(out) } else { Err("The server did not accept the change".to_string()) }
    };
    tokio::time::timeout(Duration::from_secs(20), work).await.map_err(|_| "The server did not answer in time".to_string())?
}

/// Set the password of root. It goes in through a pipe: no list of processes
/// and no log shows it.
pub async fn set_password(name: &str, password: &str) -> Result<(), String> {
    cloud::check_password(password)?;
    run_in(name, "exec chpasswd", format!("root:{password}\n").as_bytes(), 0).await.map(|_| ())
}

const KEYS_BEGIN: &str = "# Timely Cloud: keys from the website";
const KEYS_END: &str = "# Timely Cloud: end";

/// The file with other keys between the two marks. What stands outside is the
/// customer's own. Without the second mark nothing is known to be ours.
pub fn with_keys(file: &str, keys: &[String]) -> String {
    let lines: Vec<&str> = file.lines().collect();
    let begin = lines.iter().position(|l| l.trim() == KEYS_BEGIN);
    let end = begin.and_then(|b| lines[b..].iter().position(|l| l.trim() == KEYS_END).map(|n| b + n));
    let mut out: Vec<&str> = match (begin, end) {
        (Some(b), Some(e)) => lines[..b].iter().chain(&lines[e + 1..]).copied().collect(),
        _ => lines.into_iter().filter(|l| l.trim() != KEYS_BEGIN).collect(),
    };
    if !keys.is_empty() {
        out.push(KEYS_BEGIN);
        out.extend(keys.iter().map(|k| k.trim()));
        out.push(KEYS_END);
    }
    out.iter().map(|l| format!("{l}\n")).collect()
}

const KEY_FILE_MAX: u64 = 256 * 1024;

pub async fn set_ssh_keys(name: &str, keys: &[String]) -> Result<(), String> {
    if keys.len() > 50 {
        return Err("A server can have 50 keys from here".into());
    }
    keys.iter().try_for_each(|k| cloud::check_ssh_key(k.trim()))?;
    let file = run_in(name, "[ ! -e /root/.ssh/authorized_keys ] || cat /root/.ssh/authorized_keys", b"", KEY_FILE_MAX).await?;
    if file.len() as u64 >= KEY_FILE_MAX {
        return Err("The file with the keys of this server is too large".into());
    }
    let file = String::from_utf8(file).map_err(|_| "The file with the keys of this server is not text")?;
    let new = with_keys(&file, keys);
    // Only a complete file takes the place of the old one.
    let script = format!("umask 077; d=/root/.ssh; mkdir -p $d && cat > $d/.timely-keys && [ $(wc -c < $d/.timely-keys) -eq {} ] && mv -f $d/.timely-keys $d/authorized_keys", new.len());
    run_in(name, &script, new.as_bytes(), 0).await.map(|_| ())
}

// --- setup ------------------------------------------------------------------

pub const SCRIPT_MAX: usize = 64 * 1024;
const SCRIPT_MINUTES: u64 = 30;
const LOG_LINES: usize = 200;
const LINE_MAX: usize = 1000;

/// The last lines a script wrote. Only the web panel gets them; they can hold
/// passwords.
#[derive(Default)]
pub struct SetupLog {
    lines: std::collections::VecDeque<String>,
    open: String,
}

impl SetupLog {
    fn feed(&mut self, text: &str) {
        for c in text.chars() {
            match c {
                '\n' => {
                    let line = plain(&std::mem::take(&mut self.open));
                    self.lines.push_back(line);
                    if self.lines.len() > LOG_LINES {
                        self.lines.pop_front();
                    }
                }
                c if self.open.len() < LINE_MAX => self.open.push(c),
                // Goes back to the start of the line, like a progress bar.
                '\r' => self.open.clear(),
                _ => {}
            }
        }
    }

    pub fn text(&self) -> String {
        let open = plain(&self.open);
        let skip = (self.lines.len() + usize::from(!open.is_empty())).saturating_sub(LOG_LINES);
        self.lines.iter().chain(Some(&open).filter(|o| !o.is_empty())).skip(skip).cloned().collect::<Vec<_>>().join("\n")
    }
}

/// Without colours and what a progress bar wrote before.
fn plain(line: &str) -> String {
    let line = line.trim_end_matches('\r');
    let mut rest = line.rsplit('\r').next().unwrap_or(line);
    let mut out = String::new();
    while let Some(i) = rest.find('\x1b') {
        out.push_str(&rest[..i]);
        rest = &rest[i + crate::console::escape_len(&rest[i..]).unwrap_or(rest.len() - i)..];
    }
    out.push_str(rest);
    out.chars().filter(|c| *c == '\t' || !c.is_control()).collect()
}

pub fn check_script(script: &str) -> Result<(), String> {
    if script.trim().is_empty() || script.len() > SCRIPT_MAX || script.contains('\0') {
        return Err("A script is text of at most 64 KiB".into());
    }
    Ok(())
}

/// Run a script as root of the server. Neither it nor what it writes is seen
/// on the host.
pub async fn set_up(name: &str, script: &str, log: std::sync::Arc<Mutex<SetupLog>>) -> Result<(), String> {
    check_script(script)?;
    // A new server installs SSH at its first start, and two programs cannot
    // install packages at the same time. Then the script runs as a file, so
    // that it can have any interpreter and nothing in it reads the rest of it.
    let size = script.len();
    let seconds = SCRIPT_MINUTES * 60;
    let wrapper = format!(
        "umask 077; f=/root/.timely-setup; rm -f $f; cat > $f; [ $(wc -c < $f) -eq {size} ] || exit 1; chmod 700 $f\n\
         if command -v systemctl >/dev/null 2>&1; then timeout 300 systemctl is-system-running --wait >/dev/null 2>&1; fi\n\
         umask 022; cd /root; timeout -k 10 {seconds} $f </dev/null; c=$?; rm -f $f; exit $c"
    );
    let mut child = tokio::process::Command::new("lxc-attach")
        .args(["-n", name, "--clear-env", "-v", PATHS, "-v", "HOME=/root", "-v", "USER=root", "-v", "LANG=C.UTF-8", "-v", "TERM=dumb"])
        .args(["--", "/bin/sh", "-c", &format!("exec 2>&1\n{wrapper}")])
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("lxc-attach: {e}"))?;
    let (Some(mut stdin), Some(mut stdout)) = (child.stdin.take(), child.stdout.take()) else { return Err("lxc-attach has no input".into()) };
    let reader = tokio::spawn(async move {
        let (mut buf, mut decode) = ([0u8; 8192], crate::console::Utf8Stream::default());
        while let Ok(n @ 1..) = stdout.read(&mut buf).await {
            let text = decode.feed(&buf[..n]);
            log.lock().unwrap_or_else(|e| e.into_inner()).feed(&text);
        }
    });
    let started = Instant::now();
    let work = async {
        let _ = stdin.write_all(script.as_bytes()).await;
        drop(stdin);
        child.wait().await
    };
    // `timeout` belongs to the server and may do something else.
    let ended = tokio::time::timeout(Duration::from_secs(seconds + 360), work).await;
    // What the script left running may still have the output open.
    let reading = reader.abort_handle();
    let _ = tokio::time::timeout(Duration::from_secs(1), reader).await;
    reading.abort();
    let too_long = || format!("The script took longer than {SCRIPT_MINUTES} minutes and was stopped");
    match ended {
        Err(_) => Err(too_long()),
        Ok(Err(e)) => Err(e.to_string()),
        Ok(Ok(status)) if status.success() => Ok(()),
        Ok(Ok(status)) if matches!(status.code(), Some(124 | 137)) && started.elapsed().as_secs() >= seconds => Err(too_long()),
        Ok(Ok(status)) => Err(match status.code() {
            Some(code) => format!("The script ended with error {code}"),
            None => "The script was ended".into(),
        }),
    }
}

// --- size -------------------------------------------------------------------

/// Give the server the size it is counted with. Returns whether it has to be
/// restarted for all of it.
pub fn apply_size(want: &Server, now: &ContainerView) -> Result<bool, String> {
    let name = want.id.as_str();
    let running = is_ct_running_live(name);
    if want.memory_mb < now.memory_max_mb && running {
        let busy = crate::lxc::ct_busy_memory_mb(name);
        if busy + 32 > want.memory_mb {
            return Err(format!("The server uses {busy} MiB of memory now. Stop it first, or leave it more"));
        }
    }
    let mut change = serde_json::Map::new();
    if want.cores != now.cores {
        change.insert("cores".into(), want.cores.into());
    }
    if want.memory_mb != now.memory_max_mb {
        change.insert("memory_mb".into(), want.memory_mb.into());
    }
    if want.disk_gb > now.disk_gb {
        crate::lxc::resize_ct_disk_opts(name, want.disk_gb, "set")?;
    }
    if !change.is_empty() {
        let req = serde_json::from_value(change.into()).map_err(|e| e.to_string())?;
        crate::lxc::update_container(name, req)?;
    }
    Ok(running && want.cores != now.cores && !crate::lxc::follow_cores_live(name))
}

type Sample = (Instant, u64, Option<f64>);

/// Percent of its own cores that a server uses, since it was last asked for.
pub fn cpu_percent(ct: &ContainerView) -> Option<f64> {
    static LAST: Mutex<Option<HashMap<String, Sample>>> = Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    let all = last.get_or_insert_with(HashMap::new);
    if ct.state != "running" {
        all.remove(&ct.name);
        return None;
    }
    let (now, used) = (Instant::now(), ct.cpu_usage_usec);
    let next = usage(all.get(&ct.name), now, used, ct.cores);
    let shown = next.2;
    all.insert(ct.name.clone(), next);
    all.retain(|_, (at, ..)| now.duration_since(*at) < Duration::from_secs(3600));
    shown
}

fn usage(before: Option<&Sample>, now: Instant, used: u64, cores: u32) -> Sample {
    match before {
        // Two that ask at the same time get the same answer.
        Some(b) if now.duration_since(b.0) < Duration::from_secs(1) => *b,
        // It was started again in between, or nobody asked for long.
        Some((at, before, _)) if used >= *before && now.duration_since(*at) < Duration::from_secs(300) => {
            let share = (used - before) as f64 / now.duration_since(*at).as_micros() as f64 / f64::from(cores.max(1)) * 100.0;
            (now, used, Some((share.clamp(0.0, 100.0) * 10.0).round() / 10.0))
        }
        _ => (now, used, None),
    }
}

// --- another system in its place --------------------------------------------

fn config_path(name: &str) -> std::path::PathBuf {
    Path::new("/var/lib/lxc").join(name).join("config")
}

/// The disk of the server, if it is one image and nothing else.
fn only_disk(name: &str) -> Result<std::path::PathBuf, String> {
    match &crate::lxc::ct_disk_files(name)[..] {
        [disk] => Ok(disk.clone()),
        _ => Err("This works only for a server whose disk is one image file".into()),
    }
}

/// Whether servers on this storage can be made anew and restored.
pub fn can_replace(storage: &str) -> bool {
    !crate::storage_pools::list_pools().iter().any(|p| p.id == storage && p.kind == "zfs")
}

fn stop(name: &str) -> Result<(), String> {
    if is_ct_running_live(name) {
        let _ = container_action(name, "stop");
    }
    if is_ct_running_live(name) {
        container_action(name, "kill")?;
    }
    Ok(())
}

/// Put something else in the place of a server. If that does not work, the
/// server is what it was before, and runs if it did.
fn replace(name: &str, start: bool, make: impl FnOnce(u32, &str, &Path) -> Result<(), String>) -> Result<(), String> {
    let config = fs::read_to_string(config_path(name)).map_err(|_| format!("Server '{name}' not found"))?;
    let id = crate::lxc::ct_id(name).ok_or("The server has no ID")?;
    let disk = only_disk(name)?;
    let running = is_ct_running_live(name);
    stop(name)?;
    let old = SetAside::new(name, vec![disk.clone()])?;
    let done = make(id, &config, &disk).and_then(|()| if start || running { container_action(name, "start") } else { Ok(()) });
    let Err(why) = done else {
        old.discard();
        return Ok(());
    };
    let _ = stop(name);
    // It may have been made on another storage.
    crate::lxc::ct_disk_files(name).iter().filter(|f| **f != disk).for_each(|f| drop(fs::remove_file(f)));
    drop(old);
    if running {
        if let Err(e) = container_action(name, "start") {
            return Err(format!("{why}. The old system is still there, but did not start: {e}"));
        }
    }
    Err(format!("{why}. The server is as it was"))
}

/// A new system from an image, with the same name, size and addresses.
pub fn reinstall(server: &Server, net: Option<u16>, storage: &str, want: &NewServer, stage: &dyn Fn(&str)) -> Result<(), String> {
    replace(&server.id, true, |id, config, _| {
        let mut req = want.container(server, net.filter(|_| !server.ip.is_empty()), storage);
        if server.ip.is_empty() {
            // Its address follows from this one.
            if let Some(mac) = config.lines().find_map(|l| l.trim().strip_prefix("lxc.net.0.hwaddr")?.trim_start().strip_prefix('=')) {
                req["mac_addr"] = mac.trim().into();
            }
        }
        crate::lxc::create_in_place(serde_json::from_value(req).map_err(|e| e.to_string())?, id, stage)
    })
}

// --- backups ----------------------------------------------------------------

/// Kept at most, and made by the customer at most.
pub const NIGHTLY_KEPT: usize = 3;
pub const MANUAL_MAX: usize = 3;

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

pub async fn back_up(customer: &str, server: &Server, storage: &str, nightly: bool) -> Result<Backup, String> {
    let name = &server.id;
    let used = crate::lxc::list_containers()?.into_iter().find(|c| c.name == *name).ok_or_else(|| format!("Server '{name}' not found"))?.disk_used_bytes;
    let dir = crate::backup::backups_dir_for(Some(storage));
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    // Customers must not fill the disk of the host with backups.
    crate::ct_image::require_space(&dir, used + (1 << 30)).map_err(|_| "There is not enough space for a backup now".to_string())?;
    // The name of the file ends with the second it was made in.
    if server.backups.iter().any(|b| b.made_at + 1 >= now()) {
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    let made = crate::backup::create_ct_backup_opts(name, Some(storage), "zstd", "snapshot");
    // One with endless empty files would run for days.
    let file = tokio::time::timeout(Duration::from_secs(4 * 3600), made).await.map_err(|_| "The backup took too long".to_string())??;
    let mut backup = Backup { id: crate::auth::random_hex(8), file, storage: storage.into(), made_at: now(), size_bytes: 0, nightly, image: server.image.clone() };
    backup.size_bytes = fs::metadata(backup.path()).map_or(0, |m| m.len());
    let kept = cloud::edit_server(customer, name, |s| {
        s.backups.push(backup.clone());
        if nightly {
            s.nightly_at = backup.made_at;
        }
        Ok(too_many(&s.backups))
    });
    let old = match kept {
        Ok(old) => old,
        Err(e) => {
            let _ = crate::backup::delete_backup_in(Some(storage), &backup.file);
            return Err(e);
        }
    };
    for id in old {
        delete_backup(customer, name, &id)?;
    }
    Ok(backup)
}

/// The oldest nightly ones above the number that is kept.
fn too_many(all: &[Backup]) -> Vec<String> {
    let mut nightly: Vec<&Backup> = all.iter().filter(|b| b.nightly).collect();
    nightly.sort_by_key(|b| std::cmp::Reverse(b.made_at));
    nightly.into_iter().skip(NIGHTLY_KEPT).map(|b| b.id.clone()).collect()
}

/// Those whose file is still there, the newest first.
pub fn backups(server: &Server) -> Vec<Backup> {
    let mut all: Vec<Backup> = server.backups.iter().filter(|b| b.path().is_file()).cloned().collect();
    all.sort_by_key(|b| std::cmp::Reverse(b.made_at));
    all
}

pub fn delete_backup(customer: &str, server: &str, id: &str) -> Result<(), String> {
    let backup = cloud::edit_server(customer, server, |s| s.backups.iter().find(|b| b.id == id).cloned().ok_or_else(|| format!("Backup '{id}' not found")))?;
    if backup.path().exists() {
        crate::backup::delete_backup_in(Some(&backup.storage), &backup.file)?;
    }
    cloud::edit_server(customer, server, |s| {
        s.backups.retain(|b| b.id != id);
        Ok(())
    })
}

/// The disk comes from the backup. Name, size, network and limits stay what
/// they are now: nothing the archive says about them is used.
pub fn restore(server: &Server, backup: &Backup) -> Result<(), String> {
    let archive = backup.path();
    if !archive.is_file() {
        return Err(format!("Backup '{}' not found", backup.id));
    }
    let dir = archive.parent().unwrap_or(Path::new("/"));
    let report = crate::backup::verify_backup_in_dir(dir, &backup.file)?;
    if !report.ok {
        return Err("This backup is damaged".into());
    }
    let size_gb = (fs::metadata(only_disk(&server.id)?).map_err(|e| e.to_string())?.len() >> 30).max(1);
    replace(&server.id, false, |_, config, disk| {
        let image = NewImage::create(disk, size_gb)?;
        let out = std::process::Command::new("tar")
            .args(crate::backup::ATTRIBUTES)
            .args(["--numeric-owner", "--exclude=./etc/vzdump", "-xpaf"])
            .arg(&archive)
            .arg("-C")
            .arg(image.dir())
            .output()
            .map_err(|e| format!("tar: {e}"))?;
        if !out.status.success() {
            eprintln!("Restoring {}: {}", backup.file, String::from_utf8_lossy(&out.stderr).lines().next_back().unwrap_or(""));
            return Err("The backup could not be unpacked".into());
        }
        image.finish()?;
        let path = config_path(&server.id);
        fs::create_dir_all(path.parent().unwrap_or(Path::new("/"))).map_err(|e| e.to_string())?;
        crate::state::save_text(path, config)
    })
}

/// The last time it was two o'clock at night here.
fn last_night(now: u64) -> u64 {
    let mut at: libc::tm = unsafe { std::mem::zeroed() };
    let t = now as libc::time_t;
    unsafe { libc::localtime_r(&t, &mut at) };
    let early = at.tm_hour < 2;
    (at.tm_hour, at.tm_min, at.tm_sec, at.tm_isdst) = (2, 0, 0, -1);
    if early {
        at.tm_mday -= 1;
    }
    u64::try_from(unsafe { libc::mktime(&mut at) }).unwrap_or(now)
}

fn is_due(s: &Server, now: u64, night: u64) -> bool {
    s.nightly && s.made_by_cloud && !s.making && s.nightly_at < night && s.nightly_tried + 3600 <= now
}

/// Servers whose nightly backup is missing, with their customers.
pub fn due_tonight() -> Vec<(String, Server)> {
    let (now, night) = (now(), last_night(now()));
    let all = cloud::load().customers.into_iter().filter(|c| !c.suspended);
    all.flat_map(|c| c.servers.into_iter().filter(|s| is_due(s, now, night)).map(|s| (c.id.clone(), s)).collect::<Vec<_>>()).collect()
}

pub fn tried_tonight(customer: &str, server: &str) {
    let _ = cloud::edit_server(customer, server, |s| {
        s.nightly_tried = now();
        Ok(())
    });
}

/// The first one is made in the next night.
pub fn set_nightly(customer: &str, server: &str, on: bool) -> Result<(), String> {
    cloud::edit_server(customer, server, |s| {
        if on && !s.nightly {
            (s.nightly_at, s.nightly_tried) = (now(), 0);
        }
        s.nightly = on;
        Ok(())
    })
}

// --- terminal ---------------------------------------------------------------

/// A shell in the server on a terminal of its own.
pub struct Terminal {
    master: tokio::io::unix::AsyncFd<OwnedFd>,
    child: tokio::process::Child,
}

fn last_error() -> String {
    std::io::Error::last_os_error().to_string()
}

fn open_pty() -> Result<(OwnedFd, OwnedFd), String> {
    unsafe {
        let master = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC);
        if master < 0 {
            return Err(last_error());
        }
        let master = OwnedFd::from_raw_fd(master);
        let mut name = [0 as libc::c_char; 64];
        if libc::grantpt(master.as_raw_fd()) != 0 || libc::unlockpt(master.as_raw_fd()) != 0 || libc::ptsname_r(master.as_raw_fd(), name.as_mut_ptr(), name.len()) != 0 {
            return Err(last_error());
        }
        let slave = libc::open(name.as_ptr(), libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC);
        if slave < 0 {
            return Err(last_error());
        }
        let flags = libc::fcntl(master.as_raw_fd(), libc::F_GETFL);
        libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
        Ok((master, OwnedFd::from_raw_fd(slave)))
    }
}

impl Terminal {
    pub fn open(name: &str) -> Result<Self, String> {
        let failed = |e: String| format!("No terminal could be opened: {e}");
        let (master, slave) = open_pty().map_err(failed)?;
        let copy = || slave.try_clone().map(Stdio::from).map_err(|e| failed(e.to_string()));
        let shell = "cd /root 2>/dev/null || cd /; if [ -x /bin/bash ]; then exec /bin/bash -l; fi; exec /bin/sh -l";
        let mut cmd = tokio::process::Command::new("lxc-attach");
        cmd.args(["-n", name, "--clear-env", "-v", "TERM=xterm-256color", "-v", "HOME=/root", "-v", "USER=root", "-v", "LOGNAME=root", "-v", PATHS])
            .args(["--", "/bin/sh", "-c", shell])
            .current_dir("/")
            .stdin(copy()?)
            .stdout(copy()?)
            .stderr(copy()?)
            .kill_on_drop(true);
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = cmd.spawn().map_err(|e| failed(e.to_string()))?;
        // It is non-blocking, and stays open as long as this owns it.
        let term = Self { master: unsafe { tokio::io::unix::AsyncFd::register(master) }.map_err(|e| failed(e.to_string()))?, child };
        term.resize(80, 24);
        Ok(term)
    }

    pub fn resize(&self, cols: u16, rows: u16) {
        let size = libc::winsize { ws_row: rows.clamp(5, 200), ws_col: cols.clamp(20, 400), ws_xpixel: 0, ws_ypixel: 0 };
        unsafe { libc::ioctl(self.master.as_raw_fd(), libc::TIOCSWINSZ, &size) };
    }

    /// Nothing read means that the shell has ended.
    pub async fn read(&self, buf: &mut [u8]) -> usize {
        loop {
            let Ok(mut ready) = self.master.readable().await else { return 0 };
            let got = ready.try_io(|fd| {
                let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                if n < 0 { Err(std::io::Error::last_os_error()) } else { Ok(n as usize) }
            });
            match got {
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::Interrupted => {}
                // The other end is closed.
                Ok(res) => return res.unwrap_or(0),
                Err(_) => {}
            }
        }
    }

    pub async fn write(&self, mut data: &[u8]) -> bool {
        while !data.is_empty() {
            let Ok(mut ready) = self.master.writable().await else { return false };
            let put = ready.try_io(|fd| {
                let n = unsafe { libc::write(fd.as_raw_fd(), data.as_ptr().cast(), data.len()) };
                if n < 0 { Err(std::io::Error::last_os_error()) } else { Ok(n as usize) }
            });
            match put {
                Ok(Ok(n)) => data = &data[n..],
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Ok(Err(_)) => return false,
                Err(_) => {}
            }
        }
        true
    }

    /// The shell loses its terminal, and ends with it.
    pub async fn end(mut self) {
        let _ = self.child.kill().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_keys_from_the_website_are_replaced() {
        let keys = |list: &[&str]| list.iter().map(|k| k.to_string()).collect::<Vec<_>>();
        let first = with_keys("ssh-rsa MINE me\n", &keys(&["ssh-ed25519 A a", "ssh-ed25519 B b"]));
        assert_eq!(first, format!("ssh-rsa MINE me\n{KEYS_BEGIN}\nssh-ed25519 A a\nssh-ed25519 B b\n{KEYS_END}\n"));
        // One the customer wrote stays, also when it is the same as ours.
        let more = format!("{first}ssh-ed25519 A a\n");
        assert_eq!(with_keys(&more, &keys(&["ssh-ed25519 C c"])), format!("ssh-rsa MINE me\nssh-ed25519 A a\n{KEYS_BEGIN}\nssh-ed25519 C c\n{KEYS_END}\n"));
        assert_eq!(with_keys(&more, &[]), "ssh-rsa MINE me\nssh-ed25519 A a\n");
        assert_eq!(with_keys(&with_keys(&more, &[]), &[]), with_keys(&more, &[]));
        // Cut short by hand: what is left belongs to the customer.
        assert_eq!(with_keys(&format!("{KEYS_BEGIN}\nssh-rsa X\n"), &[]), "ssh-rsa X\n");
        assert_eq!(with_keys("", &[]), "");
    }

    #[test]
    fn a_log_has_the_last_lines_as_plain_text() {
        let mut log = SetupLog::default();
        log.feed("\x1b[32mGet:1\x1b[0m http\r\n 10%\r 50%\r100% done\npart");
        assert_eq!(log.text(), "Get:1 http\n100% done\npart");
        log.feed("ly\n");
        (0..300).for_each(|i| log.feed(&format!("line {i}\n")));
        let text = log.text();
        assert_eq!((text.lines().count(), text.lines().next(), text.lines().last()), (200, Some("line 100"), Some("line 299")));
        // A line without an end does not fill the memory.
        log.feed(&"x".repeat(1 << 20));
        assert!(log.text().len() < 5000 && log.text().lines().count() == 200);
        log.feed("\u{1b}");
        assert!(check_script("echo hi").is_ok() && check_script(" \n").is_err() && check_script(&"a".repeat(SCRIPT_MAX + 1)).is_err());
    }

    #[test]
    fn cpu_is_a_share_of_the_own_cores() {
        let start = Instant::now();
        let after = |secs| start + Duration::from_secs(secs);
        let first = usage(None, start, 1_000_000, 2);
        assert_eq!(first.2, None);
        assert_eq!(usage(Some(&first), after(10), 11_000_000, 2).2, Some(50.0));
        assert_eq!(usage(Some(&first), after(10), 99_000_000, 2).2, Some(100.0));
        assert_eq!(usage(Some(&first), after(10), 5, 2).2, None, "started again");
        assert_eq!(usage(Some(&first), start, 2_000_000, 2), first);
        assert_eq!(usage(Some(&first), after(4000), 2_000_000, 2).2, None);
    }

    fn server(backups: Vec<Backup>) -> Server {
        let mut s: Server = serde_json::from_value(serde_json::json!({ "kind": "ct", "id": "ann-a", "label": "a", "cores": 1, "memory_mb": 512, "disk_gb": 5, "made_by_cloud": true })).unwrap();
        s.backups = backups;
        s
    }

    #[test]
    fn three_nightly_backups_are_kept() {
        let b = |id: &str, made_at, nightly| Backup { id: id.into(), file: id.into(), storage: "local".into(), made_at, size_bytes: 1, nightly, image: String::new() };
        let all = [b("m", 1, false), b("a", 2, true), b("d", 9, true), b("b", 3, true), b("c", 4, true)];
        assert_eq!(too_many(&all), ["a"]);
        assert!(too_many(&all[..3]).is_empty());
        assert!(super::backups(&server(all.to_vec())).is_empty(), "without files");
    }

    #[test]
    fn a_nightly_backup_is_made_once_and_tried_again_later() {
        let now = 1_800_000_000;
        let night = last_night(now);
        assert!(night <= now && now - night < 90_000 && last_night(night) == night && last_night(night - 1) < night);
        let mut s = server(Vec::new());
        assert!(!is_due(&s, now, night));
        s.nightly = true;
        assert!(is_due(&s, now, night));
        s.nightly_tried = now - 60;
        assert!(!is_due(&s, now, night));
        (s.nightly_tried, s.nightly_at) = (0, night + 5);
        assert!(!is_due(&s, now, night));
        (s.nightly_at, s.made_by_cloud) = (0, false);
        assert!(!is_due(&s, now, night));
    }
}
