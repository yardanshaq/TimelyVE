use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::kvm::{
    ensure_dirs, get_vm_config, list_vms, qga_fsfreeze, vm_config_path, vm_disk_path_for, DATA_ROOT,
};
use crate::workdir::{MountedVolume, RemoveOnDrop, WorkDir};
use crate::storage::sanitize_filename;

const SCHEDULES_FILE: &str = "/etc/timely/backup-schedules.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupSchedule {
    pub id: u64,
    /// Marks the archives of this schedule. The ID of a removed schedule is
    /// given to a new one.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mark: String,
    #[serde(default = "default_target_type")]
    pub target_type: String,
    #[serde(default)]
    pub node: Option<String>,
    #[serde(default = "default_sel_mode")]
    pub selection_mode: String,
    #[serde(default)]
    pub pool: Option<String>,
    pub vmid: Option<u32>,
    #[serde(default)]
    pub ct_name: Option<String>,
    #[serde(default = "default_local_storage")]
    pub target_storage: String,
    #[serde(default = "default_zstd")]
    pub compression: String,
    pub interval_hours: u64,
    #[serde(default = "default_keep_last")]
    pub keep_last: usize,
    #[serde(default)]
    pub keep_daily: usize,
    #[serde(default)]
    pub keep_weekly: usize,
    #[serde(default)]
    pub keep_monthly: usize,
    #[serde(default)]
    pub keep_yearly: usize,
    #[serde(default = "default_sched_mode")]
    pub mode: String,
    #[serde(default)]
    pub start_time: String,
    pub enabled: bool,
    /// Unix time of the last *successful* run (0 = never). Failure does not
    /// advance this, so a broken job stays visibly overdue instead of
    /// silently waiting a full interval.
    pub last_run: u64,
    #[serde(default)]
    pub last_attempt: u64,
    #[serde(default)]
    pub last_success: u64,
    /// "never" | "ok" | "failed"
    #[serde(default)]
    pub last_status: String,
    #[serde(default)]
    pub last_error: String,
    #[serde(default)]
    pub last_created: Vec<String>,
}

fn default_sel_mode() -> String {
    "include".into()
}

fn default_sched_mode() -> String {
    "snapshot".into()
}

fn default_keep_last() -> usize {
    5
}
fn default_target_type() -> String {
    "vm".into()
}
fn default_local_storage() -> String {
    "local".into()
}
fn default_zstd() -> String {
    "zstd".into()
}

#[derive(Debug, Deserialize)]
pub struct AddScheduleRequest {
    pub target_type: Option<String>,
    #[serde(default)]
    pub node: Option<String>,
    #[serde(default)]
    pub selection_mode: Option<String>,
    #[serde(default)]
    pub pool: Option<String>,
    pub vmid: Option<u32>,
    pub ct_name: Option<String>,
    pub target_storage: Option<String>,
    pub compression: Option<String>,
    pub interval_hours: u64,
    pub keep_last: Option<usize>,
    pub keep_daily: Option<usize>,
    pub keep_weekly: Option<usize>,
    pub keep_monthly: Option<usize>,
    #[serde(default)]
    pub keep_yearly: Option<usize>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub start_time: Option<String>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupEntry {
    pub name: String,
    pub size_bytes: u64,
    pub modified_at: u64,
    pub protected: bool,
    pub notes: String,
    /// SHA-256 recorded in the `<name>.sha256` sidecar, if present.
    pub sha256: Option<String>,
    /// Unix time of the last verify, 0 = never verified.
    pub verified_at: u64,
    pub verify_ok: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyReport {
    pub name: String,
    pub ok: bool,
    pub sha256: String,
    pub size_bytes: u64,
    pub checked_at: u64,
    /// True when no checksum sidecar existed and this verify established
    /// the baseline (archive integrity was still fully checked).
    pub baseline_created: bool,
    pub error: String,
}

pub fn backups_dir() -> PathBuf {
    Path::new(DATA_ROOT).join("backups")
}

pub fn backups_dir_for(storage: Option<&str>) -> PathBuf {
    crate::storage_pools::pool_root(storage).join("backups")
}

pub fn list_backups() -> Result<Vec<BackupEntry>, String> {
    list_backups_in(None)
}

/// Says which schedule made an archive.
const SCHEDULE_MARK: &str = ".schedule";

pub fn list_backups_in_dir(dir: &Path) -> Result<Vec<BackupEntry>, String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let entries = fs::read_dir(dir).map_err(|e| e.to_string())?;
    for entry in entries.flatten() {
        if let Ok(meta) = entry.metadata() {
            if meta.is_file() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.ends_with(".protected")
                    || name.ends_with(".notes")
                    || name.ends_with(".sha256")
                    || name.ends_with(".verify.json")
                    || name.ends_with(SCHEDULE_MARK)
                {
                    continue;
                }
                let modified_at = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let protected = dir.join(format!("{name}.protected")).exists();
                let notes = fs::read_to_string(dir.join(format!("{name}.notes")))
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                let sha256 = fs::read_to_string(dir.join(format!("{name}.sha256")))
                    .ok()
                    .and_then(|t| t.split_whitespace().next().map(str::to_string))
                    .filter(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()));
                let (verified_at, verify_ok) =
                    match fs::read_to_string(dir.join(format!("{name}.verify.json")))
                        .ok()
                        .and_then(|t| serde_json::from_str::<VerifyReport>(&t).ok())
                    {
                        Some(r) => (r.checked_at, Some(r.ok)),
                        None => (0, None),
                    };
                out.push(BackupEntry {
                    name,
                    size_bytes: meta.len(),
                    modified_at,
                    protected,
                    notes,
                    sha256,
                    verified_at,
                    verify_ok,
                });
            }
        }
    }
    out.sort_by(|a, b| b.modified_at.cmp(&a.modified_at));
    Ok(out)
}

pub fn list_backups_in(storage: Option<&str>) -> Result<Vec<BackupEntry>, String> {
    list_backups_in_dir(&backups_dir_for(storage))
}

pub fn set_backup_protection_in_dir(
    dir: &Path,
    name: &str,
    protected: Option<bool>,
    notes: Option<String>,
) -> Result<BackupEntry, String> {
    let clean = sanitize_filename(name)?;
    if !dir.join(&clean).is_file() {
        return Err(format!("Backup '{clean}' not found"));
    }
    if let Some(p) = protected {
        let ppath = dir.join(format!("{clean}.protected"));
        if p {
            let _ = fs::write(ppath, "1\n");
        } else {
            let _ = fs::remove_file(ppath);
        }
    }
    if let Some(n) = notes {
        let npath = dir.join(format!("{clean}.notes"));
        let trimmed = n.trim();
        if trimmed.is_empty() {
            let _ = fs::remove_file(npath);
        } else {
            let _ = fs::write(npath, format!("{trimmed}\n"));
        }
    }
    list_backups_in_dir(dir)?
        .into_iter()
        .find(|e| e.name == clean)
        .ok_or_else(|| format!("Backup '{clean}' not found"))
}

pub fn set_backup_protection_in(
    storage: Option<&str>,
    name: &str,
    protected: Option<bool>,
    notes: Option<String>,
) -> Result<BackupEntry, String> {
    set_backup_protection_in_dir(&backups_dir_for(storage), name, protected, notes)
}

// ---- Backup integrity: SHA-256 sidecar + verify ---------------------------
// Pure-Rust SHA-256 (no new dependency; the daemon must build offline).
// Verified against the FIPS 180-4 "abc" test vector in unit tests.

struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }
    fn compress(&mut self, block: &[u8]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([block[i * 4], block[i * 4 + 1], block[i * 4 + 2], block[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g; g = f; f = e;
            e = d.wrapping_add(t1);
            d = c; c = b; b = a;
            a = t1.wrapping_add(t2);
        }
        for (s, v) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    }
    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            self.compress(&data[..64]);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }
    fn finalize_hex(mut self) -> String {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buf_len != 56 {
            self.update(&[0]);
        }
        // Append length without counting it in total_len.
        let len_bytes = bit_len.to_be_bytes();
        self.buf[56..64].copy_from_slice(&len_bytes);
        let block = self.buf;
        self.compress(&block);
        self.state.iter().map(|v| format!("{v:08x}")).collect()
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize_hex()
}

fn sha256_file_hex(path: &Path) -> Result<String, String> {
    use std::io::Read;
    let mut f = fs::File::open(path).map_err(|e| e.to_string())?;
    let mut h = Sha256::new();
    let mut chunk = [0u8; 128 * 1024];
    loop {
        let n = f.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        h.update(&chunk[..n]);
    }
    Ok(h.finalize_hex())
}

/// Record `<name>.sha256` next to a freshly created/uploaded archive.
pub fn write_checksum_sidecar_in_dir(dir: &Path, name: &str) -> Result<String, String> {
    let clean = sanitize_filename(name)?;
    let path = dir.join(&clean);
    if !path.is_file() {
        return Err(format!("Backup '{clean}' not found"));
    }
    let hex = sha256_file_hex(&path)?;
    crate::state::save_text(dir.join(format!("{clean}.sha256")), &format!("{hex}  {clean}\n"))
        .map_err(|e| format!("write checksum sidecar failed: {e}"))?;
    Ok(hex)
}

pub fn write_checksum_sidecar_in(storage: Option<&str>, name: &str) -> Result<String, String> {
    write_checksum_sidecar_in_dir(&backups_dir_for(storage), name)
}

/// Full archive-integrity probe: stream the whole archive through its
/// decompressor / tar listing so truncation and bit-rot surface here,
/// not during a real restore. `.enc` archives can only be checksum-
/// verified without the encryption key.
fn archive_integrity_ok(path: &Path, name: &str) -> Result<(), String> {
    let p = path.to_string_lossy().to_string();
    let run = |bin: &str, args: &[&str]| -> Result<(), String> {
        let out = std::process::Command::new(bin)
            .args(args)
            .stdout(std::process::Stdio::null())
            .output()
            .map_err(|e| format!("{bin} failed to run: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!(
                "archive integrity check failed ({bin}): {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    };
    if name.ends_with(".enc") {
        return Ok(());
    }
    if name.ends_with(".tar.zst") || name.ends_with(".tar.gz") || name.ends_with(".tar.xz") {
        // `tar -tf` auto-detects compression and reads every member header.
        return run("tar", &["-tf", &p]);
    }
    if name.ends_with(".vma.zst") {
        return run("zstd", &["-t", "-q", &p]);
    }
    if name.ends_with(".vma.gz") {
        return run("gzip", &["-t", &p]);
    }
    if name.ends_with(".vma") {
        use std::io::Read;
        let mut magic = [0u8; 4];
        fs::File::open(path)
            .and_then(|mut f| f.read_exact(&mut magic))
            .map_err(|e| e.to_string())?;
        if &magic != b"VMA\0" {
            return Err("archive integrity check failed: bad VMA magic".into());
        }
        return Ok(());
    }
    Err(format!("unsupported archive format for verify: {name}"))
}

/// Verify one backup: SHA-256 against its sidecar (establishing the
/// baseline for legacy archives that have none) plus a full archive
/// integrity pass. The result is persisted to `<name>.verify.json`.
/// Returns Err only when the backup does not exist; a corrupt archive
/// is Ok(report) with `ok == false`.
pub fn verify_backup_in_dir(dir: &Path, name: &str) -> Result<VerifyReport, String> {
    let clean = sanitize_filename(name)?;
    let path = dir.join(&clean);
    if !path.is_file() {
        return Err(format!("Backup '{clean}' not found"));
    }
    let size_bytes = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    let expected = fs::read_to_string(dir.join(format!("{clean}.sha256")))
        .ok()
        .and_then(|t| t.split_whitespace().next().map(str::to_string))
        .filter(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()));
    let mut report = VerifyReport {
        name: clean.clone(),
        ok: false,
        sha256: String::new(),
        size_bytes,
        checked_at: now_secs(),
        baseline_created: false,
        error: String::new(),
    };
    match sha256_file_hex(&path) {
        Ok(hex) => {
            report.sha256 = hex.clone();
            if let Some(exp) = &expected {
                if !exp.eq_ignore_ascii_case(&hex) {
                    report.error = format!("checksum mismatch: sidecar {exp}, actual {hex}");
                }
            }
            if report.error.is_empty() {
                if let Err(e) = archive_integrity_ok(&path, &clean) {
                    report.error = e;
                }
            }
            if report.error.is_empty() && expected.is_none() {
                match crate::state::save_text(
                    dir.join(format!("{clean}.sha256")),
                    &format!("{hex}  {clean}\n"),
                ) {
                    Ok(()) => report.baseline_created = true,
                    Err(e) => report.error = format!("write checksum sidecar failed: {e}"),
                }
            }
        }
        Err(e) => report.error = format!("read archive failed: {e}"),
    }
    report.ok = report.error.is_empty();
    if let Ok(json) = serde_json::to_string_pretty(&report) {
        let _ = fs::write(dir.join(format!("{clean}.verify.json")), json);
    }
    Ok(report)
}

pub async fn verify_backup_in(storage: Option<&str>, name: &str) -> Result<VerifyReport, String> {
    let dir = backups_dir_for(storage);
    let name = name.to_string();
    tokio::task::spawn_blocking(move || verify_backup_in_dir(&dir, &name))
        .await
        .map_err(|e| format!("verify task failed: {e}"))?
}

pub async fn create_vm_backup(id: u32) -> Result<String, String> {
    create_vm_backup_in(id, None, "zstd").await
}

pub async fn create_vm_backup_in(
    id: u32,
    target_storage: Option<&str>,
    compression: &str,
) -> Result<String, String> {
    create_vm_backup_opts(id, target_storage, compression, "snapshot").await
}

async fn qmp_run_drive_backup(id: u32, dev_id: &str, dst_path: &Path) -> Result<(), String> {
    #[cfg(not(unix))]
    {
        let _ = (id, dev_id, dst_path);
        return Err("Live QMP backup requires Linux".into());
    }
    #[cfg(unix)]
    {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    let mut reader = crate::kvm::qmp_connect_handshake(id).await?;
    let qmp_cmd = serde_json::json!({
        "execute": "drive-backup",
        "arguments": {
            "device": dev_id,
            "target": dst_path.to_string_lossy(),
            "sync": "full",
            "format": "qcow2"
        }
    });
    reader
        .get_mut()
        .write_all(format!("{qmp_cmd}\n").as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let _ = reader.get_mut().flush().await;

    // Wait for drive-backup command reply within 15s (fail fast on error; skip interim events)
    let mut completed = false;
    let ack_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
    let mut line = String::new();
    let mut got_ack = false;
    while tokio::time::Instant::now() < ack_deadline {
        line.clear();
        let rem = ack_deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(rem, reader.read_line(&mut line)).await {
            Ok(Ok(0)) => return Err("QMP connection closed during drive-backup".into()),
            Ok(Ok(_)) => {
                if line.contains("BLOCK_JOB_COMPLETED") {
                    completed = true;
                } else if line.contains("BLOCK_JOB_ERROR") || line.contains("BLOCK_JOB_CANCELLED") {
                    return Err(format!("QMP drive-backup aborted for {dev_id}: {}", line.trim()));
                }
                if let Some(res) = crate::kvm::classify_qmp_reply_line(&line) {
                    res.map_err(|e| format!("QMP drive-backup error for {dev_id}: {e}"))?;
                    got_ack = true;
                    break;
                }
            }
            Ok(Err(e)) => return Err(format!("QMP read failed: {e}")),
            Err(_) => break,
        }
    }
    if !got_ack {
        return Err(format!("QMP drive-backup reply timed out for {dev_id}"));
    }
    if completed {
        return if dst_path.exists() {
            Ok(())
        } else {
            Err(format!("QMP drive-backup completed without output file for {dev_id}"))
        };
    }

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(600);
    let mut idle_ticks = 0u32;
    while tokio::time::Instant::now() < deadline {
        line.clear();
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(rem.min(std::time::Duration::from_millis(500)), reader.read_line(&mut line)).await {
            Ok(Ok(0)) => return Err("QMP connection closed while running drive-backup".into()),
            Ok(Ok(_)) => {
                idle_ticks = 0;
                if line.contains("BLOCK_JOB_COMPLETED") {
                    return if dst_path.exists() {
                        Ok(())
                    } else {
                        Err(format!("QMP drive-backup completed without output file for {dev_id}"))
                    };
                }
                if line.contains("BLOCK_JOB_ERROR") || line.contains("BLOCK_JOB_CANCELLED") {
                    return Err(format!("QMP drive-backup aborted for {dev_id}: {}", line.trim()));
                }
                continue;
            }
            Ok(Err(e)) => return Err(format!("QMP read failed: {e}")),
            Err(_) => {
                idle_ticks += 1;
            }
        }
        if idle_ticks < 4 {
            continue;
        }
        idle_ticks = 0;
        reader
            .get_mut()
            .write_all(b"{\"execute\":\"query-block-jobs\"}\n")
            .await
            .map_err(|e| format!("QMP query-block-jobs failed: {e}"))?;
        let _ = reader.get_mut().flush().await;
        let ret = crate::kvm::qmp_read_reply(&mut reader, std::time::Duration::from_secs(5)).await?;
        if let Some(arr) = ret.as_array() {
            let active = arr.iter().any(|j| j.get("device").and_then(|d| d.as_str()) == Some(dev_id));
            if !active {
                return if dst_path.exists() {
                    Ok(())
                } else {
                    Err(format!("QMP drive-backup ended without output file for {dev_id}"))
                };
            }
        }
    }
    let cancel = serde_json::json!({ "execute": "block-job-cancel", "arguments": { "device": dev_id } });
    let _ = reader.get_mut().write_all(format!("{cancel}\n").as_bytes()).await;
    let _ = reader.get_mut().flush().await;
    Err(format!("QMP drive-backup timed out on {dev_id}"))
    }
}

/// How long a guest may take to shut down for a `stop` mode backup.
const GUEST_SHUTDOWN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);
/// Delay before a shutdown request is repeated over ACPI.
const SHUTDOWN_RETRY_AFTER: std::time::Duration = std::time::Duration::from_secs(60);

/// What a backup did to a running guest, and therefore has to undo.
#[derive(Clone, Debug, PartialEq, Eq)]
enum GuestHold {
    /// vCPUs paused.
    Paused(u32),
    /// Guest shut down.
    Stopped(u32),
    /// Guest file systems frozen while these drives are copied.
    FsFrozen(u32, Vec<String>),
    /// Container processes frozen.
    CtFrozen(String),
}

impl GuestHold {
    async fn undo(self) -> Result<(), String> {
        match self {
            Self::Paused(id) => crate::kvm::qmp_simple_action(id, "resume").await.map(|_| ()),
            Self::Stopped(id) => {
                // The guest may act on the request late, or not at all: then
                // it simply keeps running.
                if !crate::kvm::wait_vm_exit(id, GUEST_SHUTDOWN_TIMEOUT).await {
                    return Ok(());
                }
                tokio::task::spawn_blocking(move || {
                    if crate::kvm::read_running_pid(id).is_none() {
                        // Leftovers (tap, TPM) of the finished QEMU.
                        crate::kvm::cleanup_vm_runtime(id);
                    }
                    crate::kvm::start_vm(id)
                })
                .await
                .map_err(|e| e.to_string())?
            }
            Self::FsFrozen(id, drives) => {
                for drive in &drives {
                    qmp_cancel_block_job(id, drive).await;
                }
                qga_fsfreeze(id, false).await;
                Ok(())
            }
            Self::CtFrozen(name) => {
                let out = tokio::process::Command::new("lxc-unfreeze")
                    .args(["-n", &name])
                    .output()
                    .await
                    .map_err(|e| e.to_string())?;
                if out.status.success() {
                    Ok(())
                } else {
                    Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
                }
            }
        }
    }
}

/// Undoes a [`GuestHold`] on every way out, including a cancelled task.
struct HoldGuard(Option<GuestHold>);

impl HoldGuard {
    fn disarm(mut self) {
        self.0 = None;
    }

    async fn finish(mut self) -> Result<(), String> {
        match self.0.take() {
            // Own task, so that cancelling the backup now cannot stop it.
            Some(hold) => tokio::spawn(hold.undo()).await.map_err(|e| e.to_string())?,
            None => Ok(()),
        }
    }
}

impl Drop for HoldGuard {
    fn drop(&mut self) {
        if let (Some(hold), Ok(rt)) = (self.0.take(), tokio::runtime::Handle::try_current()) {
            rt.spawn(async move {
                if let Err(e) = hold.clone().undo().await {
                    eprintln!("Backup cleanup: {hold:?} could not be undone: {e}");
                }
            });
        }
    }
}

async fn qmp_cancel_block_job(id: u32, drive: &str) {
    #[cfg(unix)]
    if let Ok(mut reader) = crate::kvm::qmp_connect_handshake(id).await {
        use tokio::io::AsyncWriteExt;
        let cancel = serde_json::json!({ "execute": "block-job-cancel", "arguments": { "device": drive } });
        let _ = reader.get_mut().write_all(format!("{cancel}\n").as_bytes()).await;
        let _ = crate::kvm::qmp_read_reply(&mut reader, std::time::Duration::from_secs(5)).await;
    }
    #[cfg(not(unix))]
    let _ = (id, drive);
}

/// Shut a guest down cleanly and wait for it. A guest that does not comply is
/// never killed: the backup fails and the guest keeps running. The returned
/// guard starts it again.
async fn shutdown_guest_for_backup(id: u32, timeout: std::time::Duration) -> Result<HoldGuard, String> {
    // From the first request on the guest may go down at any time.
    let guard = HoldGuard(Some(GuestHold::Stopped(id)));
    let requested = crate::kvm::request_guest_shutdown(id).await;
    let mut down = false;
    if requested.is_ok() {
        let first = timeout.min(SHUTDOWN_RETRY_AFTER);
        down = crate::kvm::wait_vm_exit(id, first).await;
        if !down && timeout > first {
            let _ = crate::kvm::acpi_powerdown(id).await;
            down = crate::kvm::wait_vm_exit(id, timeout - first).await;
        }
    }
    if down {
        return Ok(guard);
    }
    if requested.is_err() {
        guard.disarm();
    }
    // Otherwise dropping the guard watches for a late shutdown and starts the
    // guest again.
    Err(match requested {
        Err(e) => format!("Stop mode backup not possible, VM {id} cannot be asked to shut down: {e}"),
        Ok(()) => format!(
            "VM {id} did not shut down within {} s; it was left running and no backup was made (check the guest agent/ACPI support, or use snapshot mode)",
            timeout.as_secs()
        ),
    })
}

/// One disk to copy: source, its format, and the target inside the work dir.
struct DiskCopy {
    label: String,
    drive_id: String,
    source: String,
    format: &'static str,
    target: PathBuf,
}

async fn convert_disk(disk: &DiskCopy, share_lock: bool) -> Result<(), String> {
    let mut cmd = tokio::process::Command::new("qemu-img");
    cmd.arg("convert");
    if share_lock {
        // The paused QEMU still holds the image lock.
        cmd.arg("-U");
    }
    let out = cmd
        .args(["-f", disk.format, "-O", "qcow2", &disk.source])
        .arg(&disk.target)
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|e| format!("qemu-img convert {} failed: {e}", disk.label))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("Copying {} failed: {}", disk.label, String::from_utf8_lossy(&out.stderr).trim()))
    }
}

/// Copy all disks, holding the guest as `mode` asks for, and undo the hold
/// whatever happens in between.
async fn copy_vm_disks(id: u32, mode: &str, disks: &[DiskCopy]) -> Result<(), String> {
    let live = crate::kvm::read_running_pid(id).is_some();
    let paused_by_user = live && crate::kvm::is_vm_paused(id);
    if live && mode == "snapshot" {
        // Point-in-time copy by QEMU itself, one quiesce for all disks.
        let drives: Vec<String> = disks.iter().map(|d| d.drive_id.clone()).collect();
        let frozen = !paused_by_user && qga_fsfreeze(id, true).await;
        let guard = HoldGuard(Some(GuestHold::FsFrozen(id, drives)));
        for disk in disks {
            qmp_run_drive_backup(id, &disk.drive_id, &disk.target)
                .await
                .map_err(|e| format!("Live copy of {} failed: {e}", disk.label))?;
        }
        if frozen {
            guard.finish().await?;
        } else {
            guard.disarm();
        }
        return Ok(());
    }

    let hold = if !live || paused_by_user {
        HoldGuard(None)
    } else if mode == "stop" {
        shutdown_guest_for_backup(id, GUEST_SHUTDOWN_TIMEOUT).await?
    } else {
        let guard = HoldGuard(Some(GuestHold::Paused(id)));
        crate::kvm::qmp_simple_action(id, "pause").await.map_err(|e| format!("Could not pause VM {id}: {e}"))?;
        guard
    };
    let must_stay_paused = crate::kvm::read_running_pid(id).is_some();
    let mut copied = Ok(());
    for disk in disks {
        if must_stay_paused && !matches!(crate::kvm::qmp_vcpus_running(id).await, Ok(false)) {
            copied = Err(format!("VM {id} is not paused; its disks cannot be copied consistently"));
            break;
        }
        copied = convert_disk(disk, must_stay_paused).await;
        if copied.is_err() {
            break;
        }
    }
    if copied.is_ok() && must_stay_paused && !matches!(crate::kvm::qmp_vcpus_running(id).await, Ok(false)) {
        copied = Err(format!("VM {id} was resumed while its disks were copied; the copy is not consistent"));
    }
    match (copied, hold.finish().await) {
        (copied, Ok(())) => copied,
        (Ok(()), Err(e)) => Err(format!("VM {id} could not be brought back after the copy: {e}")),
        (Err(c), Err(e)) => Err(format!("{c}; VM {id} could not be brought back either: {e}")),
    }
}

fn mark_as_made_by(dir: &Path, name: &str, mark: &str) {
    if let Err(e) = crate::state::save_text(dir.join(format!("{name}{SCHEDULE_MARK}")), &format!("{mark}\n")) {
        eprintln!("{e}");
    }
}

fn is_made_by(dir: &Path, name: &str, mark: &str) -> bool {
    !mark.is_empty() && fs::read_to_string(dir.join(format!("{name}{SCHEDULE_MARK}"))).is_ok_and(|m| m.trim() == mark)
}

/// Schedules from before archives were marked get their mark once.
fn with_mark(sched: &BackupSchedule) -> BackupSchedule {
    let _lock = crate::state::lock();
    let mut list = list_schedules();
    let Some(saved) = list.iter_mut().find(|s| s.id == sched.id) else { return sched.clone() };
    if saved.mark.is_empty() {
        saved.mark = crate::auth::random_hex(8);
        let marked = saved.clone();
        if let Err(e) = save_schedules(&list) {
            eprintln!("{e}");
        }
        return marked;
    }
    saved.clone()
}

/// Beside a backup that leaves the guest running it can also be started or
/// changed; see `busy`.
pub fn backup_label(mode: &str) -> &'static str {
    if mode == "snapshot" { "a backup" } else { "a backup with the guest stopped or paused" }
}

pub async fn create_vm_backup_opts(
    id: u32,
    target_storage: Option<&str>,
    compression: &str,
    mode: &str,
) -> Result<String, String> {
    ensure_dirs()?;
    crate::storage_pools::require_mounted(target_storage)?;
    let bdir = backups_dir_for(target_storage);
    fs::create_dir_all(&bdir).map_err(|e| e.to_string())?;
    let cfg_path = vm_config_path(id);
    let vm_cfg = get_vm_config(id)?;

    let ts = now_secs();
    let (flag, ext) = if compression == "gzip" { ("-z", "tar.gz") } else { ("--zstd", "tar.zst") };
    let archive_name = format!("timely-backup-vm-{id}-{ts}.{ext}");
    let archive_path = bdir.join(&archive_name);

    let stage = WorkDir::new(&format!("timely-bak-vm-{id}"))?;
    for sub in ["vms", "images"] {
        fs::create_dir(stage.path().join(sub)).map_err(|e| e.to_string())?;
    }
    let mut tar_members = vec![format!("vms/{id}.json"), format!("images/vm-{id}.qcow2")];
    fs::copy(&cfg_path, stage.path().join(&tar_members[0])).map_err(|e| format!("copy VM config failed: {e}"))?;

    let (source, format) = if !vm_cfg.volume_uri.is_empty() {
        (vm_cfg.volume_uri.clone(), "raw")
    } else {
        (vm_disk_path_for(id, &vm_cfg.storage).to_string_lossy().to_string(), "qcow2")
    };
    let mut disks = vec![DiskCopy {
        label: "primary disk".into(),
        drive_id: match vm_cfg.disk_bus.as_str() {
            "scsi" => "drive-scsi0",
            "sata" => "drive-sata0",
            _ => "drive-virtio0",
        }
        .into(),
        source,
        format,
        target: stage.path().join(&tar_members[1]),
    }];
    for z_idx in 0..vm_cfg.extra_disks.len() {
        if vm_cfg.extra_disk_meta.get(z_idx).map(|m| !m.backup).unwrap_or(false) {
            continue;
        }
        let d_idx = z_idx + 1;
        // Without an image the VM runs without this disk as well.
        let Some((source, format)) = crate::kvm::extra_disk_source(id, &vm_cfg, z_idx) else {
            eprintln!("Backup of VM {id}: extra disk {d_idx} has no image, skipped");
            continue;
        };
        let member = format!("images/vm-{id}-disk-{d_idx}.qcow2");
        disks.push(DiskCopy {
            label: format!("extra disk {d_idx}"),
            drive_id: format!("drive-extra{d_idx}"),
            source,
            format,
            target: stage.path().join(&member),
        });
        tar_members.push(member);
    }

    let efivars_q = crate::kvm::vm_efivars_path(id);
    let efivars_raw = crate::kvm::vm_efivars_legacy_path(id);
    if efivars_q.is_file() {
        let member = format!("vms/vm-{id}-efivars.qcow2");
        if fs::copy(&efivars_q, stage.path().join(&member)).is_ok() {
            tar_members.push(member);
        }
    } else if efivars_raw.is_file() {
        let member = format!("vms/vm-{id}-efivars.fd");
        if fs::copy(&efivars_raw, stage.path().join(&member)).is_ok() {
            tar_members.push(member);
        }
    }

    copy_vm_disks(id, mode, &disks).await?;

    let unfinished = RemoveOnDrop::new(&archive_path);
    let out = tokio::process::Command::new("tar")
        .args([flag, "-cf"])
        .arg(&archive_path)
        .arg("-C")
        .arg(stage.path())
        .args(&tar_members)
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|e| format!("tar backup failed: {e}"))?;
    drop(stage);
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    unfinished.keep();
    // Record the integrity baseline immediately; a backup without a
    // checksum cannot be verified later. Failure fails the job (the
    // archive stays on disk for inspection, retention is not pruned).
    {
        let dir = bdir.clone();
        let name = archive_name.clone();
        tokio::task::spawn_blocking(move || write_checksum_sidecar_in_dir(&dir, &name))
            .await
            .map_err(|e| format!("checksum task failed: {e}"))??;
    }
    Ok(archive_name)
}

/// Mount a container image privately at `<temp dir>/<rel>`. An image that is
/// in use is reached through its loop device: that shares the live file system
/// instead of reading a stale second copy, and never follows paths inside the
/// container.
async fn mount_image_for_backup(image: &str, rel: &str) -> Result<MountedVolume, String> {
    if !Path::new(image).is_file() {
        return Err("image file not found".into());
    }
    let (image, rel) = (image.to_string(), rel.to_string());
    tokio::task::spawn_blocking(move || match crate::lxc::find_loop_for_file(&image) {
        Some(dev) => MountedVolume::mount_shared(&dev, &rel),
        None => MountedVolume::mount(&image, &rel, "loop,ro"),
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Kernel and runtime directories left out of a live container backup, unless
/// a volume is mounted below one of them (tar applies excludes to it too).
fn live_ct_excludes(volume_paths: &[&str]) -> Vec<String> {
    ["proc", "sys", "dev", "run"]
        .iter()
        .filter(|top| !volume_paths.iter().any(|p| p.split('/').next() == Some(**top)))
        .map(|top| format!("--exclude=./{top}/*"))
        .collect()
}

pub async fn create_ct_backup(name: &str) -> Result<String, String> {
    create_ct_backup_in(name, None, "zstd").await
}

pub async fn create_ct_backup_in(
    name: &str,
    target_storage: Option<&str>,
    compression: &str,
) -> Result<String, String> {
    create_ct_backup_opts(name, target_storage, compression, "snapshot").await
}

pub async fn create_ct_backup_opts(
    name: &str,
    target_storage: Option<&str>,
    compression: &str,
    mode: &str,
) -> Result<String, String> {
    let clean = crate::kvm::sanitize_tag(name)?;
    ensure_dirs()?;
    crate::storage_pools::require_mounted(target_storage)?;
    let bdir = backups_dir_for(target_storage);
    fs::create_dir_all(&bdir).map_err(|e| e.to_string())?;
    let ct_dir = format!("/var/lib/lxc/{clean}");
    let cfg_path = format!("{ct_dir}/config");
    if !Path::new(&cfg_path).exists() {
        return Err(format!("Container {clean} not found"));
    }
    let lxc_cfg = fs::read_to_string(&cfg_path).unwrap_or_default();
    let mut rootfs_path = format!("{ct_dir}/rootfs");
    let mut mem_mb = 512u64;
    let mut swap_mb = 0u64;
    let mut cores = 1u32;
    let mut bridge = "vmbr0".to_string();
    let mut ip4 = String::new();
    let mut gw4 = String::new();
    let mut ip6 = String::new();
    let mut gw6 = String::new();
    let mut hwaddr = String::new();
    let mut arch = "amd64".to_string();
    let mut onboot = false;
    let mut nesting = false;
    let mut unpriv = false;
    let mut protection = false;
    let mut ctid_opt: Option<u32> = None;
    let mut tags = String::new();
    let mut dns = String::new();
    let mut searchdomain = String::new();
    let mut startup_order = String::new();
    let mut vlan = String::new();
    let mut rate = String::new();
    let mut raw_mps: Vec<(String, String)> = Vec::new();
    for l in lxc_cfg.lines() {
        let t = l.trim();
        if t == "# timely-protection: 1" {
            protection = true;
            continue;
        }
        if let Some(rest) = t.strip_prefix("# timely-ctid:") {
            ctid_opt = rest.trim().parse::<u32>().ok();
            continue;
        }
        if let Some(rest) = t.strip_prefix("# timely-tags:") {
            tags = rest.trim().to_string();
            continue;
        }
        if let Some(rest) = t.strip_prefix("# timely-dns:") {
            dns = rest.trim().to_string();
            continue;
        }
        if let Some(rest) = t.strip_prefix("# timely-searchdomain:") {
            searchdomain = rest.trim().to_string();
            continue;
        }
        if let Some(rest) = t.strip_prefix("# timely-order:") {
            startup_order = rest.trim().to_string();
            continue;
        }
        if let Some(rest) = t.strip_prefix("# timely-vlan:") {
            vlan = rest.trim().to_string();
            continue;
        }
        if let Some(rest) = t.strip_prefix("# timely-rate:") {
            rate = rest.trim().to_string();
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            let k = k.trim();
            let v = v.trim();
            match k {
                "lxc.rootfs.path" => {
                    rootfs_path = v.strip_prefix("dir:").or_else(|| v.strip_prefix("loop:")).unwrap_or(v).to_string();
                }
                "lxc.cgroup2.memory.max" => mem_mb = v.trim_end_matches('M').parse().unwrap_or(512),
                "lxc.cgroup2.memory.swap.max" => swap_mb = v.trim_end_matches('M').parse().unwrap_or(0),
                "lxc.cgroup2.cpu.max" => {
                    if let Some(q) = v.split_whitespace().next().and_then(|s| s.parse::<u32>().ok()) {
                        cores = (q / 100_000).max(1);
                    }
                }
                "lxc.net.0.link" => bridge = v.to_string(),
                "lxc.net.0.ipv4.address" => ip4 = v.to_string(),
                "lxc.net.0.ipv4.gateway" => gw4 = v.to_string(),
                "lxc.net.0.ipv6.address" => ip6 = v.to_string(),
                "lxc.net.0.ipv6.gateway" => gw6 = v.to_string(),
                "lxc.net.0.hwaddr" => hwaddr = v.to_string(),
                "lxc.arch" => arch = v.to_string(),
                "lxc.start.auto" => onboot = v == "1",
                "lxc.apparmor.allow_nesting" => nesting = v == "1",
                "lxc.idmap" => unpriv = true,
                "lxc.mount.entry" => {
                    let cols: Vec<&str> = v.split_whitespace().collect();
                    if cols.len() >= 2 && cols[0].starts_with('/') && cols[0].ends_with(".raw") {
                        raw_mps.push((cols[0].to_string(), cols[1].trim_start_matches('/').to_string()));
                    }
                }
                _ => {}
            }
        }
    }

    let disk_gb = if rootfs_path.ends_with(".raw") {
        fs::metadata(&rootfs_path).map(|m| (m.len() / (1024 * 1024 * 1024)).max(1)).unwrap_or(8)
    } else {
        8
    };
    let mut net0 = format!("name=eth0,bridge={bridge}");
    if !ip4.is_empty() {
        net0.push_str(&format!(",ip={ip4}"));
        if !gw4.is_empty() {
            net0.push_str(&format!(",gw={gw4}"));
        }
    } else {
        net0.push_str(",ip=dhcp");
    }
    if !ip6.is_empty() {
        net0.push_str(&format!(",ip6={ip6}"));
        if !gw6.is_empty() {
            net0.push_str(&format!(",gw6={gw6}"));
        }
    }
    if !hwaddr.is_empty() {
        net0.push_str(&format!(",hwaddr={hwaddr}"));
    }
    if !vlan.is_empty() {
        net0.push_str(&format!(",tag={vlan}"));
    }
    if !rate.is_empty() {
        net0.push_str(&format!(",rate={rate}"));
    }
    let (_, f_keyctl, f_fuse, _, extra_nics) = crate::lxc::read_ct_extended_meta(&clean);
    let mut feats = Vec::new();
    if nesting { feats.push("nesting=1"); }
    if f_keyctl { feats.push("keyctl=1"); }
    if f_fuse { feats.push("fuse=1"); }
    let features_line = if feats.is_empty() {
        String::new()
    } else {
        format!("features: {}\n", feats.join(","))
    };
    let mut pct_conf = format!(
        "arch: {arch}\ncores: {cores}\nhostname: {clean}\nmemory: {mem_mb}\nswap: {swap_mb}\nonboot: {}\nrootfs: local:ct-{clean}.raw,size={disk_gb}G\nnet0: {net0}\n{}{}{}{}{}{}",
        if onboot { 1 } else { 0 },
        features_line,
        if unpriv { "unprivileged: 1\n" } else { "" },
        if protection { "protection: 1\n" } else { "" },
        if !tags.is_empty() { format!("tags: {tags}\n") } else { String::new() },
        if !dns.is_empty() { format!("nameserver: {dns}\n") } else { String::new() },
        if let Some(cid) = ctid_opt { format!("# timely-ctid: {cid}\n") } else { String::new() }
    );
    if !searchdomain.is_empty() {
        pct_conf.push_str(&format!("searchdomain: {searchdomain}\n"));
    }
    if !startup_order.is_empty() {
        pct_conf.push_str(&format!("startup: order={startup_order}\n"));
    }
    for nic in extra_nics {
        let cols: Vec<&str> = nic.split('|').collect();
        if cols.len() >= 7 {
            let mut s = format!("name={},bridge={}", cols[1], cols[2]);
            if !cols[3].is_empty() { s.push_str(&format!(",ip={}", cols[3])); }
            if !cols[4].is_empty() { s.push_str(&format!(",gw={}", cols[4])); }
            if !cols[5].is_empty() { s.push_str(&format!(",tag={}", cols[5])); }
            if !cols[6].is_empty() { s.push_str(&format!(",hwaddr={}", cols[6])); }
            pct_conf.push_str(&format!("{}: {s}\n", cols[0]));
        }
    }
    for (i, (mp_src, mp_rel)) in raw_mps.iter().enumerate() {
        let mgb = fs::metadata(mp_src)
            .map(|m| m.len().div_ceil(1024 * 1024 * 1024).max(1))
            .map_err(|e| format!("Volume mp{i} ({mp_src}) cannot be included in the backup: {e}"))?;
        pct_conf.push_str(&format!("mp{i}: local:ct-{clean}-mp{i}.raw,mp=/{mp_rel},size={mgb}G\n"));
    }

    let ts = now_secs();
    let (flag, ext) = if compression == "gzip" { ("-z", "tar.gz") } else { ("--zstd", "tar.zst") };
    // Proxmox-compatible vzdump-lxc archive format (includes .raw disk contents + mpN + etc/vzdump/pct.conf)
    let archive_name = format!("vzdump-lxc-{clean}-{ts}.{ext}");
    let archive_path = bdir.join(&archive_name);

    let meta_stage = WorkDir::new(&format!("timely-ctbak-{clean}"))?;
    let vz_dir = meta_stage.path().join("etc/vzdump");
    fs::create_dir_all(&vz_dir).map_err(|e| e.to_string())?;
    fs::write(vz_dir.join("pct.conf"), pct_conf).map_err(|e| e.to_string())?;

    let pid_opt = tokio::process::Command::new("lxc-info")
        .args(["-n", &clean, "-pH"])
        .output()
        .await
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u32>().ok())
        .filter(|p| *p > 1 && Path::new(&format!("/proc/{p}/root")).exists());
    let running_ct = pid_opt.is_some();
    let mut root_mount: Option<MountedVolume> = None;
    let src_root = if let Some(pid) = pid_opt {
        PathBuf::from(format!("/proc/{pid}/root"))
    } else if rootfs_path.ends_with(".raw") {
        let mounted = mount_image_for_backup(&rootfs_path, "")
            .await
            .map_err(|e| format!("Failed mounting {rootfs_path} read-only for CT backup: {e}"))?;
        root_mount.insert(mounted).base().to_path_buf()
    } else {
        PathBuf::from(&rootfs_path)
    };
    // The rootfs pass stays on one file system, so every extra volume is
    // mounted privately and added by name.
    let mut volumes: Vec<(MountedVolume, String)> = Vec::new();
    for (i, (mp_src, mp_rel)) in raw_mps.iter().enumerate() {
        let mounted = mount_image_for_backup(mp_src, mp_rel)
            .await
            .map_err(|e| format!("Volume mp{i} ({mp_src}) cannot be included in the backup: {e}"))?;
        volumes.push((mounted, format!("./{mp_rel}")));
    }

    let mp_paths: Vec<&str> = raw_mps.iter().map(|(_, rel)| rel.as_str()).collect();
    let mut tar = tokio::process::Command::new("tar");
    tar.args(["--numeric-owner", "--one-file-system"]).args(ATTRIBUTES);
    if running_ct {
        tar.args(live_ct_excludes(&mp_paths));
    }
    tar.args([flag, "-cf"]).arg(&archive_path);
    tar.arg("-C").arg(meta_stage.path()).arg("./etc/vzdump/pct.conf");
    tar.arg("-C").arg(&src_root).arg(".");
    for (mounted, member) in &volumes {
        tar.arg("-C").arg(mounted.base()).arg(member);
    }

    let mut freeze = HoldGuard(None);
    if running_ct && mode == "suspend" {
        freeze.0 = Some(GuestHold::CtFrozen(clean.clone()));
        let _ = tokio::process::Command::new("lxc-freeze").args(["-n", &clean]).status().await;
    }
    let unfinished = RemoveOnDrop::new(&archive_path);
    let out = tar.kill_on_drop(true).output().await;
    let thawed = freeze.finish().await;
    drop(volumes);
    drop(root_mount);
    drop(meta_stage);
    let out = out.map_err(|e| format!("tar ct backup failed: {e}"))?;

    if !out.status.success() && out.status.code() != Some(1) {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    if out.status.code() == Some(1) {
        eprintln!("Warning: tar exited with code 1 (files changed during live CT backup '{}')", clean);
    }
    thawed.map_err(|e| format!("Container {clean} could not be unfrozen after the backup: {e}"))?;
    unfinished.keep();
    // Record the integrity baseline immediately; a backup without a
    // checksum cannot be verified later. Failure fails the job (the
    // archive stays on disk for inspection, retention is not pruned).
    {
        let dir = bdir.clone();
        let name = archive_name.clone();
        tokio::task::spawn_blocking(move || write_checksum_sidecar_in_dir(&dir, &name))
            .await
            .map_err(|e| format!("checksum task failed: {e}"))??;
    }
    Ok(archive_name)
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RestoreOptions {
    pub target_storage: Option<String>,
    pub target_id: Option<u32>,
    pub target_name: Option<String>,
    pub bridge: Option<String>,
    #[serde(default)]
    pub disk_gb: Option<u64>,
    #[serde(default)]
    pub force: Option<bool>,
    /// Restore on behalf of an Administrator. Never read from a request; the
    /// caller sets it after checking the role.
    #[serde(skip)]
    pub trusted: bool,
}

pub async fn restore_backup(name: &str) -> Result<String, String> {
    restore_backup_in(None, name).await
}

pub async fn restore_backup_in(storage: Option<&str>, name: &str) -> Result<String, String> {
    restore_backup_opts(storage, name, RestoreOptions::default()).await
}

pub async fn restore_backup_opts(
    storage: Option<&str>,
    name: &str,
    opts: RestoreOptions,
) -> Result<String, String> {
    restore_backup_opts_ext(storage, name, opts).await.map(|(msg, _)| msg)
}

pub async fn restore_backup_opts_ext(
    storage: Option<&str>,
    name: &str,
    opts: RestoreOptions,
) -> Result<(String, Option<u32>), String> {
    let clean = sanitize_filename(name)?;
    crate::storage_pools::require_mounted(storage)?;
    crate::storage_pools::require_mounted(opts.target_storage.as_deref())?;
    let archive_path = backups_dir_for(storage).join(&clean);
    if !archive_path.exists() {
        return Err(format!("Backup {clean} not found"));
    }
    // Never restore an archive whose recorded checksum no longer matches.
    // Legacy archives without a sidecar restore as before.
    if backups_dir_for(storage).join(format!("{clean}.sha256")).exists() {
        let report = verify_backup_in(storage, &clean).await?;
        if !report.ok {
            return Err(format!(
                "Refusing to restore {clean}: verify failed ({})",
                report.error
            ));
        }
    }

    if clean.ends_with(".enc") {
        let cfg = get_remote_backup_config();
        let pass = cfg.encryption_key;
        if pass.trim().is_empty() {
            return Err("Encrypted backup requires Backup Encryption Key configured under Datacenter -> Backup".into());
        }
        let stem_base = clean.trim_end_matches(".enc");
        let tmp_dec = PathBuf::from(format!("/var/tmp/timely-dec-{}-{}.tmp", now_secs(), std::process::id()));
        let out = tokio::process::Command::new("openssl")
            .env("TIMELY_BAK_KEY", pass.trim())
            .args([
                "enc", "-d", "-aes-256-cbc", "-pbkdf2",
                "-in", &archive_path.to_string_lossy(),
                "-out", &tmp_dec.to_string_lossy(),
                "-pass", "env:TIMELY_BAK_KEY",
            ])
            .output()
            .await
            .map_err(|e| format!("openssl decrypt failed: {e}"))?;
        if !out.status.success() {
            let _ = fs::remove_file(&tmp_dec);
            return Err("Backup decryption failed (wrong encryption key?)".into());
        }
        let in_use = fs::File::open(&tmp_dec).ok();
        let _ = in_use.as_ref().map(fs::File::try_lock);
        let res = restore_backup_from_path(&tmp_dec, stem_base, opts).await;
        let _ = fs::remove_file(&tmp_dec);
        return res;
    }

    restore_backup_from_path(&archive_path, &clean, opts).await
}

/// Archives come from outside. Only plain files and directories are expected
/// in one; a link could point at any file of the host.
fn reject_special_files(dir: &Path) -> Result<(), String> {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in fs::read_dir(&d).map_err(|e| e.to_string())?.flatten() {
            let meta = entry.path().symlink_metadata().map_err(|e| e.to_string())?;
            if meta.is_dir() {
                stack.push(entry.path());
            } else if !meta.is_file() {
                return Err(format!(
                    "Refusing backup archive: '{}' is not a regular file",
                    entry.file_name().to_string_lossy()
                ));
            }
        }
    }
    Ok(())
}

/// A disk image in a backup is always self-contained. One that refers to
/// another file (backing file, external data file) would expose that file of
/// this host to the guest.
async fn check_restored_image(image: &Path) -> Result<(), String> {
    let out = tokio::process::Command::new("qemu-img")
        .args(["info", "-f", "qcow2", "--output=json"])
        .arg(image)
        .output()
        .await
        .map_err(|e| format!("qemu-img info failed: {e}"))?;
    let name = image.file_name().unwrap_or_default().to_string_lossy();
    if !out.status.success() {
        return Err(format!("Invalid disk image {name}: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    let info: serde_json::Value = serde_json::from_slice(&out.stdout).map_err(|e| format!("qemu-img info: {e}"))?;
    let external = info.get("backing-filename").is_some()
        || info.get("full-backing-filename").is_some()
        || info.pointer("/format-specific/data/data-file").is_some();
    if external {
        return Err(format!("Refusing disk image {name}: it refers to another file"));
    }
    Ok(())
}

fn read_vm_config(path: &Path) -> Option<crate::kvm::VmConfig> {
    serde_json::from_str(&fs::read_to_string(path).ok()?).ok()
}

#[derive(Debug, PartialEq, Eq)]
enum ArchiveKind {
    Vm,
    RawContainer,
    /// vzdump layout or a plain root file system.
    Container,
}

/// Tell archives apart by their first entries, not by name: files get
/// renamed, and older versions named them differently.
fn archive_kind(first_entries: &str) -> ArchiveKind {
    let entries: Vec<&str> = first_entries.lines().map(|l| l.trim_start_matches("./")).filter(|l| !l.is_empty()).collect();
    if entries.iter().any(|e| e.strip_prefix("vms/").is_some_and(|f| f.ends_with(".json"))) {
        return ArchiveKind::Vm;
    }
    if let Some(top) = entries.first().and_then(|e| e.split('/').next()) {
        let raw = entries.iter().any(|e| {
            e.strip_prefix(top).is_some_and(|r| r == "/config" || r == "/rootfs" || r.starts_with("/rootfs/"))
        });
        if raw {
            return ArchiveKind::RawContainer;
        }
    }
    ArchiveKind::Container
}

async fn read_archive_kind(archive: &Path) -> Result<ArchiveKind, String> {
    use tokio::io::AsyncBufReadExt;
    let mut child = tokio::process::Command::new("tar")
        .args(["--quoting-style=literal", "-tf"])
        .arg(archive)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("tar failed: {e}"))?;
    let stdout = child.stdout.take().ok_or("tar without output")?;
    let mut lines = tokio::io::BufReader::new(stdout).lines();
    let mut first = String::new();
    for _ in 0..20 {
        match lines.next_line().await {
            Ok(Some(l)) => {
                first.push_str(&l);
                first.push('\n');
            }
            _ => break,
        }
    }
    if first.is_empty() {
        return Err("The backup archive is empty or cannot be read".into());
    }
    Ok(archive_kind(&first))
}

async fn restore_vm_archive(
    archive_path: &Path,
    clean: &str,
    zflag: &str,
    opts: RestoreOptions,
) -> Result<(String, Option<u32>), String> {
    let work = WorkDir::new("timely-vmrest")?;
    let stage = work.path();
    let out = tokio::process::Command::new("tar")
        .args([zflag, "--no-same-owner", "--no-same-permissions", "-xf"])
        .arg(archive_path)
        .arg("-C")
        .arg(stage)
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|e| format!("tar restore failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    reject_special_files(stage)?;
    let (cfg_file, mut cfg) = fs::read_dir(stage.join("vms"))
        .map(|entries| {
            entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
                .find_map(|p| read_vm_config(&p).map(|c| (p, c)))
        })
        .ok()
        .flatten()
        .ok_or_else(|| format!("No VM config found in {clean}"))?;
    let orig_id = cfg.id;
    let new_id = opts.target_id.unwrap_or(orig_id);
    if crate::kvm::read_running_pid(new_id).is_some() {
        return Err(format!("Stop running VM {new_id} before restoring over it"));
    }
    // Held until the VM is complete.
    let (_new, _lock);
    if !vm_config_path(new_id).exists() && !opts.force.unwrap_or(false) {
        _new = crate::new_guest::claim_vm(Some(new_id)).map_err(|e| format!("{e} (or enable force overwrite)"))?;
    } else if !opts.force.unwrap_or(false) {
        return Err(format!("Guest ID {new_id} is already used by VM {new_id} (or enable force overwrite)"));
    } else {
        _lock = crate::busy::begin(&crate::forget::GuestRef::Vm(new_id), "a restore")?;
        // Before the disks are replaced: the new settings could not be saved.
        let path = vm_config_path(new_id);
        if crate::state::check_json::<crate::kvm::VmConfig>(&path).is_err() {
            // Replacing damaged settings is what a restore is for.
            fs::rename(&path, path.with_extension(format!("json.damaged-{}", now_secs()))).map_err(|e| e.to_string())?;
        }
    }
    crate::kvm::sanitize_restored_config(&mut cfg, opts.trusted);
    if crate::foreign::vm_needs_conversion(&cfg) {
        crate::foreign::ensure_vm_file(&format!("Backup {clean}"), &cfg_file)?;
        cfg.share_tag = read_vm_config(&cfg_file).and_then(|c| c.share_tag);
    }
    if let Some(n) = opts.target_name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        cfg.name = n.to_string();
    }
    if let Some(br) = opts.bridge.as_deref().and_then(|b| crate::kvm::sanitize_tag(b).ok()) {
        crate::known::bridge(&br)?;
        cfg.bridge = br;
    }
    if let Some(st) = opts.target_storage.as_deref().and_then(|s| crate::kvm::sanitize_tag(s).ok()) {
        cfg.storage = st;
    }
    crate::storage_pools::require_mounted(Some(&cfg.storage))?;
    cfg.id = new_id;
    cfg.vnc_port = 5900 + ((new_id % 900) as u16);
    if new_id != orig_id {
        crate::kvm::own_addresses(&mut cfg, crate::kvm::guest_id_in_use(orig_id).is_some());
    }

    // Volumes named in the archive are only trusted when an Administrator
    // restores over the VM they belong to.
    let keep_volumes = opts.trusted && new_id == orig_id;
    let mut provisioned = Vec::new();
    if let Err(e) = restore_vm_images(stage, orig_id, &mut cfg, keep_volumes, &mut provisioned).await {
        for uri in &provisioned {
            crate::storage_pools::destroy_block_volume(uri);
        }
        return Err(e);
    }
    let src_efi_q = stage.join(format!("vms/vm-{orig_id}-efivars.qcow2"));
    let src_efi_raw = stage.join(format!("vms/vm-{orig_id}-efivars.fd"));
    if src_efi_q.is_file() {
        check_restored_image(&src_efi_q).await?;
        let _ = fs::copy(&src_efi_q, crate::kvm::vm_efivars_path(new_id));
    } else if src_efi_raw.is_file() {
        let _ = fs::copy(&src_efi_raw, crate::kvm::vm_efivars_legacy_path(new_id));
    }
    crate::state::save_secret_json(vm_config_path(new_id), &cfg)?;
    if let Some(ci) = cfg.cloudinit.clone().filter(|_| new_id != orig_id) {
        let _ = crate::kvm::generate_cloudinit_iso(new_id, ci);
    }
    let notes = crate::new_guest::take_notes(&crate::forget::GuestRef::Vm(new_id));
    Ok((format!("Restored VM {new_id} ('{}') from {clean}{notes}", cfg.name), Some(new_id)))
}

/// Move the unpacked images onto `cfg.storage` and point the config at them.
/// New block volumes are listed in `provisioned`.
async fn restore_vm_images(
    stage: &Path,
    orig_id: u32,
    cfg: &mut crate::kvm::VmConfig,
    keep_volumes: bool,
    provisioned: &mut Vec<String>,
) -> Result<(), String> {
    let new_id = cfg.id;
    let storage = cfg.storage.clone();
    let primary = stage.join(format!("images/vm-{orig_id}.qcow2"));
    if primary.exists() {
        cfg.volume_uri = place_restored_image(
            &primary,
            &storage,
            &format!("vm-{new_id}-disk-0"),
            cfg.disk_gb,
            &vm_disk_path_for(new_id, &storage),
            provisioned,
        )
        .await?;
    } else if !keep_volumes {
        cfg.volume_uri.clear();
    }
    for (z_idx, size_gb) in cfg.extra_disks.clone().into_iter().enumerate() {
        let d_idx = z_idx + 1;
        let image = stage.join(format!("images/vm-{orig_id}-disk-{d_idx}.qcow2"));
        let restored = if image.exists() {
            let uri = place_restored_image(
                &image,
                &storage,
                &format!("vm-{new_id}-disk-{d_idx}"),
                size_gb,
                &crate::kvm::vm_extra_disk_path_for(new_id, d_idx, &storage),
                provisioned,
            )
            .await?;
            Some(uri)
        } else {
            None
        };
        while restored.is_some() && cfg.extra_disk_meta.len() <= z_idx {
            cfg.extra_disk_meta.push(crate::kvm::ExtraDiskMeta::default());
        }
        let Some(m) = cfg.extra_disk_meta.get_mut(z_idx) else { continue };
        match restored {
            Some(uri) => {
                m.volume_uri = uri;
                m.storage = storage.clone();
            }
            // Excluded from the backup: the disk stays where it was.
            None if keep_volumes => {}
            None => {
                m.volume_uri.clear();
                m.storage = storage.clone();
            }
        }
    }
    Ok(())
}

/// Returns the volume URI on block storage, or "" for an image file.
async fn place_restored_image(
    image: &Path,
    storage: &str,
    volume: &str,
    size_gb: u64,
    file_target: &Path,
    provisioned: &mut Vec<String>,
) -> Result<String, String> {
    check_restored_image(image).await?;
    let Some(uri) = crate::storage_pools::provision_block_volume(storage, volume, size_gb.max(1))? else {
        if let Some(parent) = file_target.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if fs::rename(image, file_target).is_err() {
            fs::copy(image, file_target).map_err(|e| format!("copy {volume} failed: {e}"))?;
        }
        return Ok(String::new());
    };
    provisioned.push(uri.clone());
    let conv = tokio::process::Command::new("qemu-img")
        .args(["convert", "-f", "qcow2", "-O", "raw"])
        .arg(image)
        .arg(&uri)
        .output()
        .await
        .map_err(|e| format!("restore of {volume} failed: {e}"))?;
    if !conv.status.success() {
        return Err(format!("restore of {volume} failed: {}", String::from_utf8_lossy(&conv.stderr).trim()));
    }
    Ok(uri)
}

/// The one container directory a legacy archive holds.
fn legacy_ct_archive_name(listing: &str) -> Result<String, String> {
    let mut names: Vec<&str> = listing
        .lines()
        .map(|l| l.trim_start_matches("./"))
        .filter_map(|l| l.split('/').next())
        .filter(|n| !n.is_empty())
        .collect();
    names.sort_unstable();
    names.dedup();
    match names.as_slice() {
        [one] => crate::kvm::sanitize_tag(one).map_err(|_| format!("Unexpected entry '{one}' in container archive")),
        _ => Err("Container archive must hold exactly one container directory".into()),
    }
}

/// Archives of very early versions carry the raw LXC config, which can run
/// anything on the host, so only an Administrator may restore one.
async fn restore_raw_ct_archive(
    archive_path: &Path,
    clean: &str,
    zflag: &str,
    opts: RestoreOptions,
) -> Result<(String, Option<u32>), String> {
    if !opts.trusted {
        return Err(format!("Administrator role required to restore {clean}: this archive format contains the raw container configuration"));
    }
    let list = tokio::process::Command::new("tar")
        .args([zflag, "--quoting-style=literal", "-tf"])
        .arg(archive_path)
        .output()
        .await
        .map_err(|e| format!("tar ct restore failed: {e}"))?;
    if !list.status.success() {
        return Err(String::from_utf8_lossy(&list.stderr).trim().to_string());
    }
    let name = legacy_ct_archive_name(&String::from_utf8_lossy(&list.stdout))?;
    let target = Path::new("/var/lib/lxc").join(&name);
    if crate::lxc::is_ct_running_live(&name) {
        return Err(format!("Stop running container '{name}' before restoring over it"));
    }
    let _lock = crate::busy::begin(&crate::forget::GuestRef::Ct(name.clone(), None), "a restore")?;
    let exists = target.symlink_metadata().is_ok();
    if exists && !opts.force.unwrap_or(false) {
        return Err(format!("Container '{name}' already exists (enable force overwrite or destroy it first)"));
    }
    // Unpack next to the target, so a broken archive leaves the old one alone.
    fs::create_dir_all("/var/lib/lxc").map_err(|e| e.to_string())?;
    let work = WorkDir::new_in(Path::new("/var/lib/lxc"), ".timely-ctrest")?;
    let out = tokio::process::Command::new("tar")
        .args(["--numeric-owner", zflag, "-xf"])
        .arg(archive_path)
        .arg("-C")
        .arg(work.path())
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|e| format!("tar ct restore failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    crate::foreign::ensure_ct_file(&format!("Backup {clean}"), &work.path().join(&name).join("config"))?;
    if exists {
        fs::rename(&target, work.path().join(".replaced")).map_err(|e| format!("replace '{name}' failed: {e}"))?;
    }
    if let Err(e) = fs::rename(work.path().join(&name), &target) {
        if exists {
            let _ = fs::rename(work.path().join(".replaced"), &target);
        }
        return Err(format!("restore '{name}' failed: {e}"));
    }
    // Archives of this old format hold the directory of the container as it was.
    let limited = fs::read_to_string(target.join("config")).is_ok_and(|c| c.lines().any(|l| l.trim().starts_with("lxc.rootfs.path") && l.trim().ends_with(".raw")));
    let note = if limited { "" } else { ". Its files are in a directory without a size limit. Resize its disk to give it one" };
    Ok((format!("Restored LXC backup {clean}{note}"), opts.target_id))
}

async fn restore_backup_from_path(
    archive_path_ref: &Path,
    logical_name: &str,
    opts: RestoreOptions,
) -> Result<(String, Option<u32>), String> {
    let archive_path = archive_path_ref.to_path_buf();
    let clean = logical_name.to_string();

    if clean.ends_with(".vma") || clean.ends_with(".vma.zst") || clean.ends_with(".vma.gz") || clean.ends_with(".vma.lzo") {
        let (msg, vmid) = restore_proxmox_vma(&archive_path, &clean, opts.target_id).await?;
        // Apply post-restore overrides if requested
        if let Ok(mut cfg) = get_vm_config(vmid) {
            if let Some(n) = opts.target_name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                cfg.name = n.to_string();
            }
            if let Some(br) = opts.bridge.as_deref().and_then(|b| crate::kvm::sanitize_tag(b).ok()) {
                cfg.bridge = br;
            }
            crate::state::save_secret_json_or_log(vm_config_path(cfg.id), &cfg);
            if let Some(dst_st) = opts.target_storage.as_deref().filter(|s| !s.is_empty() && *s != "local") {
                let _ = crate::kvm::move_vm_disk(cfg.id, dst_st);
            }
        }
        return Ok((msg, Some(vmid)));
    }

    let zflag = if clean.ends_with(".gz") { "-z" } else { "--zstd" };
    match read_archive_kind(&archive_path).await? {
        ArchiveKind::Vm => return restore_vm_archive(&archive_path, &clean, zflag, opts).await,
        ArchiveKind::RawContainer => return restore_raw_ct_archive(&archive_path, &clean, zflag, opts).await,
        ArchiveKind::Container => {}
    }

    // Proxmox vzdump-lxc-*.tar.{zst,gz,xz} or generic LXC rootfs archive
    let ct_name = opts
        .target_name
        .as_deref()
        .and_then(|n| crate::kvm::sanitize_tag(n).ok())
        .unwrap_or_else(|| derive_vzdump_ct_name(&clean));
    let ct_dir = PathBuf::from("/var/lib/lxc").join(&ct_name);

    // Peek Proxmox pct.conf early (usually first tar member) so we can extract directly into a sized .raw disk
    let peek_pct = match peek_vzdump_pct_conf(&archive_path).await {
        // Checked before anything is unpacked.
        Some(conf) => Some(crate::foreign::current_ct_config(&format!("Backup {clean}"), conf)?),
        None => None,
    };
    if let Some(br) = opts.bridge.as_deref().map(str::trim).filter(|b| !b.is_empty()) {
        crate::known::bridge(br)?;
    }
    let archived_id = peek_pct.as_deref().and_then(ct_id_in);
    let original = derive_vzdump_ct_name(&clean);
    let guest = crate::forget::GuestRef::Ct(ct_name.clone(), None);
    if ct_dir.exists() {
        if !opts.force.unwrap_or(false) {
            return Err(format!("Container '{ct_name}' already exists; enable force overwrite, destroy it first or specify a new Target Name"));
        }
        let _lock = crate::busy::begin(&guest, "a restore")?;
        if crate::lxc::is_ct_running_live(&ct_name) {
            return Err(format!("Stop running container '{ct_name}' before restoring over it"));
        }
        // It stays what it is for the rest of the settings: same ID.
        let id = fs::read_to_string(ct_dir.join("config")).ok().and_then(|c| ct_id_in(&c)).or(archived_id).unwrap_or(100);
        let old = crate::set_aside::SetAside::new(&ct_name, crate::lxc::ct_disk_files(&ct_name))?;
        let identity = CtIdentity { id, renew: archived_id.is_some_and(|a| a != id), original_exists: ct_name != original && Path::new("/var/lib/lxc").join(&original).exists() };
        let done = unpack_ct_archive(&archive_path, &clean, &ct_name, peek_pct, identity, opts).await?;
        old.discard();
        return Ok(done);
    }
    let renamed = ct_name != original;
    let wanted = opts.target_id.or(archived_id.filter(|id| !renamed && crate::kvm::vm_id_taken(*id).is_none()));
    let new = crate::new_guest::claim_ct(&ct_name, wanted)?;
    let identity = CtIdentity {
        id: new.id,
        renew: renamed || archived_id.is_some_and(|a| a != new.id),
        original_exists: renamed && Path::new("/var/lib/lxc").join(&original).exists(),
    };
    let (msg, id) = unpack_ct_archive(&archive_path, &clean, &ct_name, peek_pct, identity, opts).await?;
    Ok((format!("{msg}{}", crate::new_guest::take_notes(&guest)), id))
}

/// For tar, which leaves all of this out otherwise: programs in a restored
/// container would have lost their capabilities.
pub(crate) const ATTRIBUTES: [&str; 4] = ["--acls", "--xattrs", "--xattrs-include=security.capability", "--xattrs-include=user.*"];

fn ct_id_in(config: &str) -> Option<u32> {
    config.lines().find_map(|l| l.trim().strip_prefix("# timely-ctid:")?.trim().parse().ok())
}

/// Which container the archive becomes.
struct CtIdentity {
    id: u32,
    /// Not the one it was made from: it gets addresses of its own.
    renew: bool,
    original_exists: bool,
}

async fn unpack_ct_archive(
    archive_path: &Path,
    clean: &str,
    ct_name: &str,
    peek_pct: Option<String>,
    identity: CtIdentity,
    opts: RestoreOptions,
) -> Result<(String, Option<u32>), String> {
    let ct_dir = PathBuf::from("/var/lib/lxc").join(ct_name);
    let rootfs_dir = ct_dir.join("rootfs");
    fs::create_dir_all(&ct_dir).map_err(|e| format!("mkdir ct dir failed: {e}"))?;
    let pct_size_gb = peek_pct.as_deref().and_then(parse_pct_rootfs_gb);
    let target_gb = opts.disk_gb.filter(|g| *g >= 1).or(pct_size_gb);

    let images_dir = crate::storage_pools::pool_root(opts.target_storage.as_deref()).join("images");
    let _ = fs::create_dir_all(&images_dir);
    let raw_img = images_dir.join(format!("ct-{ct_name}.raw"));
    let raw_str = raw_img.to_string_lossy().to_string();
    let mut image: Option<crate::ct_image::NewImage> = None;

    // Straight into an image if the archive says how large it was. Without an
    // image there is no container: a directory would have no size limit.
    let mut used_raw = false;
    let mut restore_volumes: Vec<RestoreVolume> = Vec::new();
    let mut final_disk_gb: Option<u64> = None;
    let target_extract_dir = if let Some(sz_gb) = target_gb {
        let alloc_gb = sz_gb.clamp(1, 4096);
        let path = raw_img.clone();
        let made = tokio::task::spawn_blocking(move || crate::ct_image::NewImage::create(&path, alloc_gb)).await.map_err(|e| e.to_string())?;
        let new_image = made.map_err(|e| {
            let _ = fs::remove_dir_all(&ct_dir);
            format!("The disk of the container could not be made. {e}")
        })?;
        let tmp_mnt = new_image.dir().to_path_buf();
        image = Some(new_image);
        used_raw = true;
        final_disk_gb = Some(alloc_gb);
        // Volumes can be larger than the rootfs: unpack straight into them.
        match mount_restore_volumes(peek_pct.as_deref().unwrap_or(""), &tmp_mnt, &images_dir, ct_name).await {
            Ok(list) => restore_volumes = list,
            Err(e) => {
                drop(image);
                let _ = fs::remove_dir_all(&ct_dir);
                return Err(e);
            }
        }
        tmp_mnt
    } else {
        fs::create_dir_all(&rootfs_dir).map_err(|e| format!("mkdir rootfs failed: {e}"))?;
        rootfs_dir.clone()
    };

    let out = tokio::process::Command::new("tar")
        .args(ATTRIBUTES)
        .args([
            "--numeric-owner",
            "-xpaf",
            &archive_path.to_string_lossy(),
            "-C",
            &target_extract_dir.to_string_lossy(),
        ])
        .output()
        .await
        .map_err(|e| format!("tar vzdump restore failed: {e}"))?;

    if !out.status.success() {
        let raws: Vec<PathBuf> = restore_volumes.iter().map(|v| v.raw.clone()).collect();
        while restore_volumes.pop().is_some() {}
        for raw in raws {
            let _ = fs::remove_file(raw);
        }
        drop(image);
        let _ = fs::remove_dir_all(&ct_dir);
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }

    let pct_conf_path = target_extract_dir.join("etc/vzdump/pct.conf");
    let pct_raw = peek_pct.or_else(|| fs::read_to_string(&pct_conf_path).ok()).unwrap_or_default();
    if let Some(vz) = dir_inside(&target_extract_dir, "etc/vzdump") {
        let _ = fs::remove_dir_all(vz);
    }

    // Shift rootfs UIDs by +100000 only if not already unprivileged-shifted (< 100000)
    let is_unpriv_pct = pct_raw.lines().any(|l| {
        let t = l.trim();
        t == "unprivileged: 1" || t.starts_with("lxc.idmap")
    });
    if is_unpriv_pct {
        #[cfg(unix)]
        let needs_shift = {
            use std::os::unix::fs::MetadataExt;
            let probe = if target_extract_dir.join("etc").exists() {
                target_extract_dir.join("etc")
            } else {
                target_extract_dir.clone()
            };
            fs::metadata(&probe).map(|m| m.uid() < 100_000).unwrap_or(true)
        };
        #[cfg(not(unix))]
        let needs_shift = true;
        if needs_shift {
            crate::lxc::shift_dir_uids(&target_extract_dir, 100_000);
        }
    }

    // Extract pct.conf mp0..mp7 directories into separate allocated .raw loop volumes before packing rootfs
    let mut restored_mp_lines: Vec<String> = Vec::new();
    // Images of volumes that were made here, to be removed if this fails.
    let mut volume_images: Vec<PathBuf> = restore_volumes.iter().map(|v| v.raw.clone()).collect();
    for vol in parse_pct_volumes(&pct_raw) {
        let mp_raw = images_dir.join(format!("ct-{ct_name}-mp{}.raw", vol.idx));
        let filled = if restore_volumes.iter().any(|v| v.raw == mp_raw) {
            true
        } else if let Some(src) = dir_inside(&target_extract_dir, &vol.path) {
            if let Err(e) = pack_volume(&src, &mp_raw, vol.size_gb) {
                while restore_volumes.pop().is_some() {}
                drop(image);
                volume_images.iter().for_each(|raw| drop(fs::remove_file(raw)));
                let _ = fs::remove_dir_all(&ct_dir);
                return Err(format!("Volume mp{} could not be made. {e}", vol.idx));
            }
            volume_images.push(mp_raw.clone());
            true
        } else {
            false
        };
        if filled {
            restored_mp_lines.push(format!("lxc.mount.entry = {} {} ext4 loop,create=dir 0 0", mp_raw.display(), vol.path));
        }
    }
    // Innermost mount first.
    while restore_volumes.pop().is_some() {}

    // Always pack directory rootfs into an isolated .raw ext4 loop disk so df -h and quota match CT disk size
    if !used_raw {
        let requested_gb = opts
            .disk_gb
            .filter(|g| *g >= 1)
            .or_else(|| parse_pct_rootfs_gb(&pct_raw));
        let src_clone = rootfs_dir.clone();
        let raw_clone = raw_img.clone();
        let packed_gb = tokio::task::spawn_blocking(move || {
            let rootfs_str = src_clone.to_string_lossy().to_string();
            let used_kb = std::process::Command::new("du")
                .args(["-skx", rootfs_str.as_str()])
                .output()
                .ok()
                .and_then(|o| {
                    String::from_utf8_lossy(&o.stdout)
                        .split_whitespace()
                        .next()?
                        .parse::<u64>()
                        .ok()
                })
                .unwrap_or(1_048_576);
            let min_fit_gb = used_kb.div_ceil(1_048_576).saturating_add(1);
            let auto_gb = requested_gb
                .map(|g| g.max(min_fit_gb))
                .unwrap_or_else(|| used_kb.div_ceil(1_048_576).saturating_add(4).max(8))
                .clamp(1, 4096);
            crate::ct_image::from_dir(&src_clone, &raw_clone, auto_gb).map(|()| {
                let _ = fs::remove_dir_all(&src_clone);
                auto_gb
            })
        })
        .await
        .map_err(|e| e.to_string())
        .and_then(|r| r);
        match packed_gb {
            Ok(gb) => {
                used_raw = true;
                final_disk_gb = Some(gb);
            }
            Err(e) => {
                volume_images.iter().for_each(|raw| drop(fs::remove_file(raw)));
                let _ = fs::remove_dir_all(&ct_dir);
                return Err(format!("The disk of the container could not be made. {e}"));
            }
        }
    }
    if let Some(done) = image.take() {
        let written = tokio::task::spawn_blocking(move || done.finish()).await.map_err(|e| e.to_string()).and_then(|r| r);
        if let Err(e) = written {
            volume_images.iter().for_each(|raw| drop(fs::remove_file(raw)));
            let _ = fs::remove_dir_all(&ct_dir);
            return Err(e);
        }
    }

    let mut cfg = build_lxc_config_from_pct(&ct_name, &pct_raw);
    if used_raw {
        let lines: Vec<String> = cfg
            .lines()
            .map(|l| {
                if l.trim().starts_with("lxc.rootfs.path") {
                    format!("lxc.rootfs.path = loop:{raw_str}")
                } else {
                    l.to_string()
                }
            })
            .collect();
        cfg = format!("{}\n", lines.join("\n"));
    }
    {
        let mut lines: Vec<String> = cfg.lines().filter(|l| !l.trim().starts_with("lxc.uts.name")).map(String::from).collect();
        lines.push(format!("lxc.uts.name = {ct_name}"));
        if identity.renew {
            crate::lxc::own_identity(&mut lines, ct_name, identity.id, identity.original_exists);
        } else {
            crate::lxc::set_ct_id(&mut lines, identity.id);
        }
        cfg = format!("{}\n", lines.join("\n"));
    }
    for ml in &restored_mp_lines {
        cfg.push_str(&format!("{ml}\n"));
    }
    if let Some(br) = opts.bridge.as_deref().and_then(|b| crate::kvm::sanitize_tag(b).ok()) {
        let mut lines: Vec<String> = cfg
            .lines()
            .filter(|l| !l.trim().starts_with("lxc.net.0.link"))
            .map(String::from)
            .collect();
        lines.push(format!("lxc.net.0.link = {br}"));
        cfg = format!("{}\n", lines.join("\n"));
    }
    crate::state::save_text(ct_dir.join("config"), &cfg).map_err(|e| format!("write lxc config failed: {e}"))?;

    let disk_note = if used_raw {
        let gb = final_disk_gb
            .or_else(|| fs::metadata(&raw_img).ok().map(|m| (m.len() / (1024 * 1024 * 1024)).max(1)))
            .unwrap_or(8);
        format!(" (.raw {gb} GiB)")
    } else {
        String::new()
    };
    Ok((format!("Restored LXC container '{ct_name}'{disk_note} from {clean}"), Some(identity.id)))
}

/// One `mpN` line of a pct.conf.
#[derive(Debug, PartialEq, Eq)]
struct PctVolume {
    idx: usize,
    /// Mount point below the container root, without leading slash.
    path: String,
    size_gb: u64,
}

fn parse_pct_volumes(pct_conf: &str) -> Vec<PctVolume> {
    let mut out: Vec<PctVolume> = Vec::new();
    for line in pct_conf.lines() {
        let Some((key, rest)) = line.trim().split_once(':') else { continue };
        let Some(idx) = key.strip_prefix("mp").and_then(|n| n.parse::<usize>().ok()).filter(|n| *n < 256) else {
            continue;
        };
        let mut path = String::new();
        let mut size_gb = 8;
        for kv in rest.split(',').map(str::trim) {
            if let Some(p) = kv.strip_prefix("mp=") {
                path = p.trim().trim_matches('/').to_string();
            } else if let Some(gb) = kv.strip_prefix("size=").and_then(parse_pct_size_gb) {
                size_gb = gb.clamp(1, 4096);
            }
        }
        let safe = !path.is_empty()
            && !path.chars().any(|c| c.is_whitespace() || c.is_control())
            && path.split('/').all(|seg| !matches!(seg, "" | "." | ".."));
        if safe && !out.iter().any(|v| v.idx == idx || v.path == path) {
            out.push(PctVolume { idx, path, size_gb });
        }
    }
    out
}

/// `root/rel` when it is a real directory below `root`. The tree comes from
/// an archive, so a link in it may lead anywhere on the host.
fn dir_inside(root: &Path, rel: &str) -> Option<PathBuf> {
    let root = fs::canonicalize(root).ok()?;
    let dir = fs::canonicalize(root.join(rel)).ok()?;
    (dir.is_dir() && dir != root && dir.starts_with(&root)).then_some(dir)
}

struct RestoreVolume {
    raw: PathBuf,
    _mount: crate::workdir::MountPoint,
}

/// Create the volumes of a container and mount them below its still empty
/// rootfs. Outer mount points come first.
async fn mount_restore_volumes(
    pct_conf: &str,
    rootfs: &Path,
    images_dir: &Path,
    ct_name: &str,
) -> Result<Vec<RestoreVolume>, String> {
    let mut volumes = parse_pct_volumes(pct_conf);
    volumes.sort_by_key(|v| v.path.split('/').count());
    for vol in &volumes {
        let raw = images_dir.join(format!("ct-{ct_name}-mp{}.raw", vol.idx));
        if raw.exists() {
            return Err(format!("There is already a disk image {}. Move or remove it, or choose another name", raw.display()));
        }
    }
    let (rootfs, images_dir, ct_name) = (rootfs.to_path_buf(), images_dir.to_path_buf(), ct_name.to_string());
    tokio::task::spawn_blocking(move || {
        let mut out: Vec<RestoreVolume> = Vec::new();
        for vol in &volumes {
            let raw = images_dir.join(format!("ct-{ct_name}-mp{}.raw", vol.idx));
            let res = (|| {
                run_tool("truncate", &["-s", &format!("{}G", vol.size_gb), &raw.to_string_lossy()])?;
                run_tool("mkfs.ext4", &["-q", "-F", "-m", "1", &raw.to_string_lossy()])?;
                let target = rootfs.join(&vol.path);
                fs::create_dir_all(&target).map_err(|e| e.to_string())?;
                crate::workdir::MountPoint::mount(&raw.to_string_lossy(), &target, "loop")
            })();
            match res {
                Ok(mount) => out.push(RestoreVolume { raw, _mount: mount }),
                Err(e) => {
                    let mut raws: Vec<PathBuf> = out.iter().map(|v| v.raw.clone()).collect();
                    raws.push(raw);
                    while out.pop().is_some() {}
                    for r in raws {
                        let _ = fs::remove_file(r);
                    }
                    return Err(format!("Creating volume mp{} failed: {e}", vol.idx));
                }
            }
        }
        Ok(out)
    })
    .await
    .map_err(|e| e.to_string())?
}

fn run_tool(program: &str, args: &[&str]) -> Result<(), String> {
    let out = std::process::Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("{program}: {}", String::from_utf8_lossy(&out.stderr).trim()))
    }
}

async fn peek_vzdump_pct_conf(archive_path: &Path) -> Option<String> {
    for member in ["./etc/vzdump/pct.conf", "etc/vzdump/pct.conf"] {
        let out = tokio::process::Command::new("tar")
            .args([
                "-xaf",
                &archive_path.to_string_lossy(),
                "--occurrence=1",
                "-O",
                member,
            ])
            .output()
            .await
            .ok()?;
        if out.status.success() && !out.stdout.is_empty() {
            return Some(String::from_utf8_lossy(&out.stdout).to_string());
        }
    }
    None
}

/// Move a directory of an unpacked archive into a volume of its own. The empty
/// directory stays as the mount point.
fn pack_volume(dir: &Path, image: &Path, size_gb: u64) -> Result<(), String> {
    crate::ct_image::from_dir(dir, image, size_gb)?;
    fs::remove_dir_all(dir).and_then(|()| fs::create_dir_all(dir)).map_err(|e| e.to_string())
}

/// `8G`, `512M`, `1.5T` in whole GiB, rounded up.
fn parse_pct_size_gb(raw: &str) -> Option<u64> {
    let s = raw.trim();
    let (num, factor) = match s.chars().last()? {
        'G' | 'g' => (&s[..s.len() - 1], 1.0),
        'T' | 't' => (&s[..s.len() - 1], 1024.0),
        'M' | 'm' => (&s[..s.len() - 1], 1.0 / 1024.0),
        _ => return None,
    };
    let v = num.parse::<f64>().ok().filter(|v| v.is_finite() && *v > 0.0)?;
    Some(((v * factor).ceil() as u64).max(1))
}

pub fn parse_pct_rootfs_gb(pct_conf: &str) -> Option<u64> {
    pct_conf
        .lines()
        .filter_map(|l| l.trim().strip_prefix("rootfs:"))
        .flat_map(|rest| rest.split(','))
        .find_map(|kv| parse_pct_size_gb(kv.trim().strip_prefix("size=")?))
}

pub fn derive_vzdump_ct_name(filename: &str) -> String {
    let mut s = filename.trim();
    for ext in [".tar.zst", ".tar.gz", ".tar.xz", ".tar.lzo", ".tgz", ".tar"] {
        if let Some(stripped) = s.strip_suffix(ext) {
            s = stripped;
            break;
        }
    }
    if let Some(rest) = s.strip_prefix("vzdump-lxc-") {
        s = rest;
    }
    // Strip trailing -YYYY_MM_DD-HH_MM_SS timestamp if present
    let parts: Vec<&str> = s.rsplitn(3, '-').collect();
    if parts.len() == 3
        && parts[0].len() == 8
        && parts[1].len() == 10
        && parts[0].chars().all(|c| c.is_ascii_digit() || c == '_')
        && parts[1].chars().all(|c| c.is_ascii_digit() || c == '_')
    {
        s = parts[2];
    } else if let Some((name, time)) = s.rsplit_once('-') {
        // Our own archives: seconds since 1970.
        if time.len() == 10 && time.bytes().all(|c| c.is_ascii_digit()) {
            s = name;
        }
    }
    crate::kvm::sanitize_tag(s).unwrap_or_else(|_| "ct-restored".into())
}

pub fn build_lxc_config_from_pct(ct_name: &str, pct_conf: &str) -> String {
    let mut hostname = ct_name.to_string();
    let mut arch = "amd64".to_string();
    let mut memory_mb: u64 = 512;
    let mut swap_mb: Option<u64> = None;
    let mut cores: u32 = 2;
    let mut bridge = "vmbr0".to_string();
    let mut net_name = "eth0".to_string();
    let mut ipv4_cidr: Option<String> = None;
    let mut ipv4_gw: Option<String> = None;
    let mut ipv6_cidr: Option<String> = None;
    let mut ipv6_gw: Option<String> = None;
    let mut hwaddr: Option<String> = None;
    let mut vlan_tag: Option<u16> = None;
    let mut rate_mbps: Option<u32> = None;
    let mut nesting = false;
    let mut keyctl = false;
    let mut fuse = false;
    let mut unprivileged = false;
    let mut protection = false;
    let mut onboot = false;
    let mut ctid_hint: Option<u32> = None;
    let mut tags_hint = String::new();
    let mut dns_hint = String::new();
    let mut searchdomain_hint = String::new();
    let mut startup_order: Option<u32> = None;
    let mut extra_nets: Vec<String> = Vec::new();

    for line in pct_conf.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("# timely-ctid:") {
            ctid_hint = rest.trim().parse::<u32>().ok();
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            let v = v.trim();
            match k {
                "hostname" => {
                    if let Ok(clean) = crate::kvm::sanitize_tag(v) {
                        hostname = clean;
                    }
                }
                "arch" => {
                    if let Ok(clean) = crate::kvm::sanitize_tag(v) {
                        arch = clean;
                    }
                }
                "memory" => {
                    if let Ok(m) = v.parse::<u64>() {
                        memory_mb = m.max(128);
                    }
                }
                "swap" => {
                    if let Ok(s) = v.parse::<u64>() {
                        swap_mb = Some(s);
                    }
                }
                "cores" => {
                    if let Ok(c) = v.parse::<u32>() {
                        cores = c.clamp(1, 64);
                    }
                }
                "onboot" => onboot = v == "1",
                "unprivileged" => unprivileged = v == "1",
                "protection" => protection = v == "1",
                "tags" => tags_hint = v.replace(';', ","),
                "nameserver" => dns_hint = v.replace(',', " "),
                "searchdomain" => searchdomain_hint = v.to_string(),
                "startup" => {
                    if let Some(ord) = v.split(',').find_map(|p| p.trim().strip_prefix("order=")) {
                        startup_order = ord.parse::<u32>().ok();
                    }
                }
                "features" => {
                    if v.contains("nesting=1") {
                        nesting = true;
                    }
                    if v.contains("keyctl=1") {
                        keyctl = true;
                    }
                    if v.contains("fuse=1") {
                        fuse = true;
                    }
                }
                k_net if k_net.starts_with("net") && k_net.len() == 4 && k_net != "net0" => {
                    if let Ok(idx) = k_net[3..].parse::<usize>() {
                        if (1..=7).contains(&idx) {
                            let mut iface = format!("eth{idx}");
                            let mut br = "vmbr0".to_string();
                            let mut ip4 = None;
                            let mut gw4 = None;
                            let mut hw = None;
                            let mut tag_v = None;
                            for kv in v.split(',') {
                                let kv = kv.trim();
                                if let Some(b) = kv.strip_prefix("bridge=").and_then(|x| crate::kvm::sanitize_tag(x).ok()) {
                                    br = b;
                                } else if let Some(n) = kv.strip_prefix("name=").and_then(|x| crate::kvm::sanitize_tag(x).ok()) {
                                    iface = n;
                                } else if let Some(ip) = kv.strip_prefix("ip=").filter(|x| x.contains('/')) {
                                    ip4 = Some(ip.to_string());
                                } else if let Some(gw) = kv.strip_prefix("gw=").filter(|x| !x.is_empty()) {
                                    gw4 = Some(gw.to_string());
                                } else if let Some(mac) = kv.strip_prefix("hwaddr=").filter(|m| m.len() == 17) {
                                    hw = Some(mac.to_string());
                                } else if let Some(tg) = kv.strip_prefix("tag=").and_then(|x| x.parse::<u16>().ok()) {
                                    tag_v = Some(tg);
                                }
                            }
                            let veth_id = ctid_hint.unwrap_or(100);
                            extra_nets.push(format!("lxc.net.{idx}.type = veth\nlxc.net.{idx}.name = {iface}\nlxc.net.{idx}.link = {br}\nlxc.net.{idx}.flags = up\nlxc.net.{idx}.veth.pair = veth{veth_id}i{idx}"));
                            if let Some(ip) = ip4 { extra_nets.push(format!("lxc.net.{idx}.ipv4.address = {ip}")); }
                            if let Some(gw) = gw4 { extra_nets.push(format!("lxc.net.{idx}.ipv4.gateway = {gw}")); }
                            if let Some(mac) = hw { extra_nets.push(format!("lxc.net.{idx}.hwaddr = {mac}")); }
                            if let Some(tg) = tag_v { extra_nets.push(format!("# timely-net{idx}-vlan: {tg}")); }
                        }
                    }
                }
                "net0" => {
                    for kv in v.split(',') {
                        let kv = kv.trim();
                        if let Some(br) = kv.strip_prefix("bridge=") {
                            if let Ok(clean) = crate::kvm::sanitize_tag(br) {
                                bridge = clean;
                            }
                        } else if let Some(nm) = kv.strip_prefix("name=") {
                            if let Ok(clean) = crate::kvm::sanitize_tag(nm) {
                                net_name = clean;
                            }
                        } else if let Some(ip) = kv.strip_prefix("ip=") {
                            let ip = ip.trim();
                            if ip.contains('/') && ip.chars().all(|c| c.is_ascii_digit() || matches!(c, '.' | '/')) {
                                ipv4_cidr = Some(ip.to_string());
                            }
                        } else if let Some(gw) = kv.strip_prefix("gw=") {
                            let gw = gw.trim();
                            if !gw.is_empty() && gw.chars().all(|c| c.is_ascii_digit() || c == '.') {
                                ipv4_gw = Some(gw.to_string());
                            }
                        } else if let Some(ip6) = kv.strip_prefix("ip6=") {
                            let ip6 = ip6.trim();
                            if ip6.contains('/') {
                                ipv6_cidr = Some(ip6.to_string());
                            }
                        } else if let Some(gw6) = kv.strip_prefix("gw6=") {
                            let gw6 = gw6.trim();
                            if !gw6.is_empty() && gw6 != "auto" {
                                ipv6_gw = Some(gw6.to_string());
                            }
                        } else if let Some(mac) = kv.strip_prefix("hwaddr=") {
                            let mac = mac.trim();
                            if mac.len() == 17 && mac.chars().all(|c| c.is_ascii_hexdigit() || c == ':') {
                                hwaddr = Some(mac.to_string());
                            }
                        } else if let Some(tg) = kv.strip_prefix("tag=") {
                            vlan_tag = tg.trim().parse::<u16>().ok().filter(|n| (1..=4094).contains(n));
                        } else if let Some(rt) = kv.strip_prefix("rate=") {
                            rate_mbps = rt.trim().parse::<u32>().ok().filter(|r| *r > 0);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    if !Path::new(&format!("/sys/class/net/{bridge}")).exists() {
        for cand in ["vmbr0", "lxcbr0"] {
            if Path::new(&format!("/sys/class/net/{cand}")).exists() {
                bridge = cand.to_string();
                break;
            }
        }
    }

    let mut cfg = format!(
        "lxc.include = /usr/share/lxc/config/common.conf\n\
         lxc.arch = {arch}\n\
         lxc.rootfs.path = dir:/var/lib/lxc/{ct_name}/rootfs\n\
         lxc.uts.name = {hostname}\n\
         lxc.net.0.type = veth\n\
         lxc.net.0.name = {net_name}\n\
         lxc.net.0.link = {bridge}\n\
         lxc.net.0.flags = up\n\
         lxc.cgroup2.memory.max = {memory_mb}M\n\
         lxc.cgroup2.cpu.max = {}00000 100000\n",
        cores
    );
    if let Some(ip) = ipv4_cidr {
        cfg.push_str(&format!("lxc.net.0.ipv4.address = {ip}\n"));
    }
    if let Some(gw) = ipv4_gw {
        cfg.push_str(&format!("lxc.net.0.ipv4.gateway = {gw}\n"));
    }
    if let Some(ip6) = ipv6_cidr {
        cfg.push_str(&format!("lxc.net.0.ipv6.address = {ip6}\n"));
    }
    if let Some(gw6) = ipv6_gw {
        cfg.push_str(&format!("lxc.net.0.ipv6.gateway = {gw6}\n"));
    }
    if let Some(mac) = hwaddr {
        cfg.push_str(&format!("lxc.net.0.hwaddr = {mac}\n"));
    }
    if let Some(v) = vlan_tag {
        cfg.push_str(&format!("# timely-vlan: {v}\n"));
    }
    if let Some(r) = rate_mbps {
        cfg.push_str(&format!("# timely-rate: {r}\n"));
    }
    if let Some(sw) = swap_mb {
        cfg.push_str(&format!("lxc.cgroup2.memory.swap.max = {sw}M\n"));
    }
    if onboot {
        cfg.push_str("lxc.start.auto = 1\n");
    }
    if unprivileged {
        cfg.push_str("lxc.idmap = u 0 100000 65536\nlxc.idmap = g 0 100000 65536\n");
    }
    if protection {
        cfg.push_str("# timely-protection: 1\n");
    }
    if !tags_hint.is_empty() {
        cfg.push_str(&format!("# timely-tags: {tags_hint}\n"));
    }
    if let Some(cid) = ctid_hint {
        cfg.push_str(&format!("# timely-ctid: {cid}\nlxc.net.0.veth.pair = veth{cid}i0\n"));
    }
    if !dns_hint.is_empty() {
        cfg.push_str(&format!("# timely-dns: {dns_hint}\n"));
    }
    if !searchdomain_hint.is_empty() {
        cfg.push_str(&format!("# timely-searchdomain: {searchdomain_hint}\n"));
    }
    if let Some(ord) = startup_order {
        cfg.push_str(&format!("# timely-order: {ord}\n"));
    }
    if nesting {
        cfg.push_str("lxc.apparmor.allow_nesting = 1\n");
    }
    if keyctl {
        cfg.push_str("# timely-features-keyctl: 1\n");
    }
    if fuse {
        cfg.push_str("lxc.cgroup2.devices.allow = c 10:229 rwm\nlxc.mount.entry = /dev/fuse dev/fuse none bind,optional,create=file\n");
    }
    for l in extra_nets {
        cfg.push_str(&l);
        cfg.push('\n');
    }
    if !crate::lxc::has_lxc_apparmor_profile() {
        cfg.push_str("lxc.apparmor.profile = unconfined\n");
    }
    cfg
}

pub fn delete_backup(name: &str) -> Result<(), String> {
    delete_backup_in(None, name)
}

pub fn delete_backup_in_dir(dir: &Path, name: &str) -> Result<(), String> {
    let clean = sanitize_filename(name)?;
    if dir.join(format!("{clean}.protected")).exists() {
        return Err(format!("Backup '{clean}' is protected: unlock it before deleting"));
    }
    for suffix in [".notes", ".sha256", ".verify.json", ".protected", SCHEDULE_MARK] {
        let _ = fs::remove_file(dir.join(format!("{clean}{suffix}")));
    }
    fs::remove_file(dir.join(clean)).map_err(|e| e.to_string())
}

pub fn delete_backup_in(storage: Option<&str>, name: &str) -> Result<(), String> {
    delete_backup_in_dir(&backups_dir_for(storage), name)
}

pub fn inspect_backup_config(storage: Option<&str>, name: &str) -> Result<String, String> {
    let clean = sanitize_filename(name)?;
    let path = backups_dir_for(storage).join(&clean);
    if !path.exists() {
        return Err(format!("Backup '{clean}' not found"));
    }
    let path_str = path.to_string_lossy().to_string();
    if clean.ends_with(".tar.zst") || clean.ends_with(".tar.gz") || clean.ends_with(".tar.xz") {
        let targets: Vec<&str> = if clean.contains("vzdump-lxc") {
            vec!["./etc/vzdump/pct.conf", "etc/vzdump/pct.conf"]
        } else {
            vec!["./config.json", "config.json"]
        };
        for cand in targets {
            let out = std::process::Command::new("tar")
                .args(["-xOf", &path_str, cand])
                .output();
            if let Ok(o) = out {
                if o.status.success() && !o.stdout.is_empty() {
                    return Ok(String::from_utf8_lossy(&o.stdout).to_string());
                }
            }
        }
        if let Ok(list_out) = std::process::Command::new("tar").args(["-tf", &path_str]).output() {
            if let Some(member) = String::from_utf8_lossy(&list_out.stdout)
                .lines()
                .find(|l| {
                    let t = l.trim().trim_start_matches("./");
                    (t.starts_with("vms/") && t.ends_with(".json")) || t == "qemu-server.conf" || t.ends_with("/config")
                })
                .map(str::to_string)
            {
                if let Ok(o) = std::process::Command::new("tar").args(["-xOf", &path_str, &member]).output() {
                    if o.status.success() && !o.stdout.is_empty() {
                        return Ok(String::from_utf8_lossy(&o.stdout).to_string());
                    }
                }
            }
        }
        return Err(format!("No embedded configuration found inside {clean}"));
    }
    if clean.contains(".vma") {
        use std::io::Read;
        // Read only first 128 KiB (header) without buffering multi-GB VMA payload into RAM
        let mut slice = Vec::with_capacity(131072);
        if clean.ends_with(".vma.zst") || clean.ends_with(".vma.gz") {
            let bin = if clean.ends_with(".vma.zst") { "zstd" } else { "gzip" };
            if let Ok(mut child) = std::process::Command::new(bin)
                .args(["-dc", &path_str])
                .stdout(std::process::Stdio::piped())
                .spawn()
            {
                if let Some(mut stdout) = child.stdout.take() {
                    let mut handle = stdout.by_ref().take(131072);
                    let _ = handle.read_to_end(&mut slice);
                }
                let _ = child.kill();
                let _ = child.wait();
            }
        } else if let Ok(f) = fs::File::open(&path) {
            let mut handle = f.take(131072);
            let _ = handle.read_to_end(&mut slice);
        }
        let lines: Vec<String> = String::from_utf8_lossy(&slice)
            .split('\0')
            .filter(|s| s.contains(": ") && (s.contains("cores:") || s.contains("memory:") || s.contains("name:")))
            .map(str::to_string)
            .collect();
        if !lines.is_empty() {
            return Ok(lines.join("\n"));
        }
        return Err("Unable to extract VMA qemu-server config".into());
    }
    Err(format!("Unsupported archive format for inspection: {clean}"))
}

fn unix_year_month(ts: u64) -> (i64, u32) {
    let days = (ts / 86400) as i64;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = y + if m <= 2 { 1 } else { 0 };
    (y, m)
}

pub fn select_gfs_to_delete(
    entries: &[BackupEntry],
    keep_last: usize,
    keep_daily: usize,
    keep_weekly: usize,
    keep_monthly: usize,
) -> Vec<String> {
    select_gfs_to_delete_ext(entries, keep_last, keep_daily, keep_weekly, keep_monthly, 0)
}

pub fn select_gfs_to_delete_ext(
    entries: &[BackupEntry],
    keep_last: usize,
    keep_daily: usize,
    keep_weekly: usize,
    keep_monthly: usize,
    keep_yearly: usize,
) -> Vec<String> {
    let mut sorted: Vec<&BackupEntry> = entries.iter().filter(|b| !b.protected).collect();
    sorted.sort_by(|a, b| b.modified_at.cmp(&a.modified_at));

    let mut keep_names = std::collections::HashSet::new();
    for b in sorted.iter().take(keep_last) {
        keep_names.insert(b.name.clone());
    }
    if keep_daily > 0 {
        let mut days = std::collections::HashSet::new();
        for b in &sorted {
            let d = b.modified_at / 86400;
            if days.len() < keep_daily && days.insert(d) {
                keep_names.insert(b.name.clone());
            }
        }
    }
    if keep_weekly > 0 {
        let mut weeks = std::collections::HashSet::new();
        for b in &sorted {
            let w = (b.modified_at / 86400 + 3) / 7;
            if weeks.len() < keep_weekly && weeks.insert(w) {
                keep_names.insert(b.name.clone());
            }
        }
    }
    if keep_monthly > 0 {
        let mut months = std::collections::HashSet::new();
        for b in &sorted {
            let ym = unix_year_month(b.modified_at);
            if months.len() < keep_monthly && months.insert(ym) {
                keep_names.insert(b.name.clone());
            }
        }
    }
    if keep_yearly > 0 {
        let mut years = std::collections::HashSet::new();
        for b in &sorted {
            let (y, _) = unix_year_month(b.modified_at);
            if years.len() < keep_yearly && years.insert(y) {
                keep_names.insert(b.name.clone());
            }
        }
    }
    sorted
        .into_iter()
        .filter(|b| !keep_names.contains(&b.name))
        .map(|b| b.name.clone())
        .collect()
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn list_schedules() -> Vec<BackupSchedule> {
    fs::read_to_string(SCHEDULES_FILE)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_schedules(list: &[BackupSchedule]) -> Result<(), String> {
    let _ = fs::create_dir_all("/etc/timely");
    crate::state::save_json(SCHEDULES_FILE, &list.to_vec())
}

pub fn add_schedule(req: AddScheduleRequest) -> Result<BackupSchedule, String> {
    let _lock = crate::state::lock();
    let mut list = list_schedules();
    let id = list.iter().map(|s| s.id).max().unwrap_or(0) + 1;
    let ttype = match req.target_type.as_deref().unwrap_or("vm") {
        "ct" => "ct".into(),
        "all" => "all".into(),
        _ => "vm".into(),
    };
    let sel_mode = match req.selection_mode.as_deref() {
        Some("all") => "all",
        Some("pool") => "pool",
        _ => "include",
    }
    .to_string();
    let item = BackupSchedule {
        mark: crate::auth::random_hex(8),
        id,
        target_type: ttype,
        node: req.node.and_then(|s| crate::kvm::sanitize_tag(&s).ok()),
        selection_mode: sel_mode,
        pool: req.pool.and_then(|s| crate::kvm::sanitize_tag(&s).ok()),
        vmid: req.vmid,
        ct_name: req.ct_name.and_then(|n| crate::kvm::sanitize_tag(&n).ok()),
        target_storage: req
            .target_storage
            .as_deref()
            .and_then(|s| crate::kvm::sanitize_tag(s).ok())
            .unwrap_or_else(|| "local".into()),
        compression: if req.compression.as_deref() == Some("gzip") { "gzip".into() } else { "zstd".into() },
        interval_hours: req.interval_hours.clamp(1, 720),
        keep_last: req.keep_last.unwrap_or(5).clamp(1, 100),
        keep_daily: req.keep_daily.unwrap_or(0).min(365),
        keep_weekly: req.keep_weekly.unwrap_or(0).min(52),
        keep_monthly: req.keep_monthly.unwrap_or(0).min(24),
        keep_yearly: req.keep_yearly.unwrap_or(0).min(20),
        mode: match req.mode.as_deref() {
            Some("stop") => "stop".into(),
            Some("suspend") => "suspend".into(),
            _ => "snapshot".into(),
        },
        start_time: req.start_time.unwrap_or_default().trim().chars().take(5).collect(),
        enabled: req.enabled.unwrap_or(true),
        last_run: 0,
        last_attempt: 0,
        last_success: 0,
        last_status: "never".into(),
        last_error: String::new(),
        last_created: Vec::new(),
    };
    list.push(item.clone());
    save_schedules(&list)?;
    Ok(item)
}

pub fn delete_schedule(id: u64) -> Result<(), String> {
    let _lock = crate::state::lock();
    let mut list = list_schedules();
    list.retain(|s| s.id != id);
    save_schedules(&list)
}

/// Remove the schedules that back up only this guest.
pub fn forget_guest(guest: &crate::forget::GuestRef) -> Result<(), String> {
    let _lock = crate::state::lock();
    use crate::forget::GuestRef;
    let mut list = list_schedules();
    let before = list.len();
    list.retain(|s| {
        s.selection_mode != "include"
            || match guest {
                GuestRef::Vm(id) => s.target_type != "vm" || s.vmid != Some(*id),
                GuestRef::Ct(name, _) => s.target_type != "ct" || s.ct_name.as_deref() != Some(name),
            }
    });
    if list.len() == before { Ok(()) } else { save_schedules(&list) }
}

pub fn schedule_is_due(now: u64, last_run: u64, interval_hours: u64, start_time: &str) -> bool {
    let interval_secs = interval_hours.max(1).saturating_mul(3600);
    let st = start_time.trim();
    if let Some((hh, mm)) = st.split_once(':') {
        if let (Ok(h), Ok(m)) = (hh.parse::<u64>(), mm.parse::<u64>()) {
            if h < 24 && m < 60 && interval_hours >= 24 {
                let day_start = (now / 86400) * 86400;
                let target_ts = day_start + h * 3600 + m * 60;
                return now >= target_ts
                    && last_run < target_ts
                    && now.saturating_sub(last_run) >= interval_secs.saturating_sub(300);
            }
        }
    }
    now.saturating_sub(last_run) >= interval_secs
}

/// Outcome of one schedule execution, persisted on the schedule so the
/// panel/CLI can show the last result instead of a bare timestamp.
pub struct ScheduleOutcome {
    pub created: Vec<String>,
    pub pruned: Vec<String>,
    pub errors: Vec<String>,
}

impl ScheduleOutcome {
    fn summary(&self, id: u64) -> String {
        format!(
            "Backup job #{} completed ({} archive(s) created+verified, {} pruned by retention)",
            id,
            self.created.len(),
            self.pruned.len()
        )
    }
}

/// Retention prune for one guest. Only ever called after that guest's new
/// backup was created AND verified: pruning after a failed backup could
/// delete the last good archives.
///
/// Only archives of this schedule count and are deleted. Those made by hand
/// stay, and so do the ones from before archives were marked.
fn prune_guest_backups(
    sched: &BackupSchedule,
    prefixes: &[String],
    outcome: &mut ScheduleOutcome,
) {
    let st = Some(sched.target_storage.as_str());
    let dir = backups_dir_for(st);
    match list_backups_in(st) {
        Ok(all) => {
            let matching: Vec<_> = all
                .into_iter()
                .filter(|b| prefixes.iter().any(|p| b.name.starts_with(p.as_str())))
                .filter(|b| is_made_by(&dir, &b.name, &sched.mark))
                .collect();
            let to_del = select_gfs_to_delete_ext(
                &matching,
                sched.keep_last,
                sched.keep_daily,
                sched.keep_weekly,
                sched.keep_monthly,
                sched.keep_yearly,
            );
            for old_name in to_del {
                match delete_backup_in(st, &old_name) {
                    Ok(()) => outcome.pruned.push(old_name),
                    Err(e) => outcome
                        .errors
                        .push(format!("Retention prune {old_name}: {e}")),
                }
            }
        }
        Err(e) => outcome.errors.push(format!("Retention list failed: {e}")),
    }
}

async fn execute_schedule(sched: &BackupSchedule, rcfg: &RemoteBackupConfig) -> ScheduleOutcome {
    let sched = &with_mark(sched);
    let st = Some(sched.target_storage.as_str());
    let mut outcome = ScheduleOutcome {
        created: Vec::new(),
        pruned: Vec::new(),
        errors: Vec::new(),
    };
    let pool_members: Option<(Vec<u32>, Vec<String>)> = if sched.selection_mode == "pool" {
        sched.pool.as_deref().map(|pn| {
            crate::auth::list_resource_pools()
                .into_iter()
                .find(|p| p.id == pn)
                .map(|p| (p.vms, p.cts))
                .unwrap_or_default()
        })
    } else {
        None
    };
    if sched.target_type == "ct" || sched.target_type == "all" {
        let ct_targets: Vec<String> = match (&sched.ct_name, &pool_members) {
            (Some(n), _) if sched.selection_mode != "all" => vec![n.clone()],
            (_, Some((_, ct_names))) => ct_names.clone(),
            _ => crate::lxc::list_containers()
                .unwrap_or_default()
                .into_iter()
                .map(|c| c.name)
                .collect(),
        };
        for ct in ct_targets {
            let was_running = sched.mode == "stop"
                && crate::lxc::list_containers()
                    .unwrap_or_default()
                    .iter()
                    .any(|c| c.name == ct && c.state == "running");
            if was_running {
                let _ = crate::lxc::container_action(&ct, "stop");
            }
            let guest = crate::forget::GuestRef::Ct(ct.clone(), None);
            let created = match crate::busy::begin(&guest, backup_label(&sched.mode)) {
                Ok(_lock) => create_ct_backup_opts(&ct, st, &sched.compression, &sched.mode).await,
                Err(e) => Err(e),
            };
            if was_running {
                let _ = crate::lxc::container_action(&ct, "start");
            }
            match created {
                Ok(fname) => match verify_backup_in(st, &fname).await {
                    Ok(rep) if rep.ok => {
                        mark_as_made_by(&backups_dir_for(st), &fname, &sched.mark);
                        outcome.created.push(fname);
                        prune_guest_backups(
                            sched,
                            &[
                                format!("vzdump-lxc-{ct}-"),
                                format!("timely-backup-ct-{ct}-"),
                            ],
                            &mut outcome,
                        );
                    }
                    Ok(rep) => outcome
                        .errors
                        .push(format!("CT {ct}: verify failed for {fname}: {}", rep.error)),
                    Err(e) => outcome
                        .errors
                        .push(format!("CT {ct}: verify failed for {fname}: {e}")),
                },
                Err(e) => outcome.errors.push(format!("CT {ct}: {e}")),
            }
        }
    }
    if sched.target_type != "ct" {
        let targets: Vec<u32> = match (sched.vmid, &pool_members) {
            (Some(id), _) if sched.selection_mode != "all" => vec![id],
            (_, Some((vm_ids, _))) => list_vms()
                .unwrap_or_default()
                .into_iter()
                .filter(|v| vm_ids.contains(&v.config.id))
                .map(|v| v.config.id)
                .collect(),
            _ => list_vms()
                .unwrap_or_default()
                .into_iter()
                .map(|v| v.config.id)
                .collect(),
        };
        for vmid in targets {
            let made = match crate::busy::begin(&crate::forget::GuestRef::Vm(vmid), backup_label(&sched.mode)) {
                Ok(_lock) => create_vm_backup_opts(vmid, st, &sched.compression, &sched.mode).await,
                Err(e) => Err(e),
            };
            match made {
                Ok(fname) => match verify_backup_in(st, &fname).await {
                    Ok(rep) if rep.ok => {
                        mark_as_made_by(&backups_dir_for(st), &fname, &sched.mark);
                        outcome.created.push(fname);
                        prune_guest_backups(
                            sched,
                            &[format!("timely-backup-vm-{vmid}-")],
                            &mut outcome,
                        );
                    }
                    Ok(rep) => outcome
                        .errors
                        .push(format!("VM {vmid}: verify failed for {fname}: {}", rep.error)),
                    Err(e) => outcome
                        .errors
                        .push(format!("VM {vmid}: verify failed for {fname}: {e}")),
                },
                Err(e) => outcome.errors.push(format!("VM {vmid}: {e}")),
            }
        }
    }
    let mut final_files: Vec<String> = Vec::new();
    for mut f in outcome.created.clone() {
        let mut plain = false;
        match encrypt_new_backup(st, f.clone()).await {
            Ok(name) => f = name,
            Err(e) => {
                plain = true;
                outcome.errors.push(e);
            }
        }
        // What should be encrypted does not leave the host without it.
        if rcfg.auto_sync && !plain {
            if let Err(e) = sync_backup_to_remote(st, &f).await {
                outcome.errors.push(format!("Remote sync {f}: {e}"));
            }
        }
        final_files.push(f);
    }
    outcome.created = final_files;
    let ncfg = crate::system::get_notification_config();
    if ncfg.notify_on_backup {
        if outcome.errors.is_empty() {
            // Stage 2: routine success stays silent unless opted in.
            if ncfg.notify_backup_success {
                let body = format!(
                    "Backup job #{} ({}) on storage '{}': {} archive(s) created and verified [{}], {} pruned",
                    sched.id,
                    sched.mode,
                    sched.target_storage,
                    outcome.created.len(),
                    outcome.created.join(", "),
                    outcome.pruned.len()
                );
                let _ = crate::system::dispatch_notification("Scheduled Backup Completed", &body).await;
            }
        } else {
            let verify_failed = outcome.errors.iter().any(|e| e.contains("verify failed"));
            let (event, title) = if verify_failed {
                ("backup-verify-failed", "Backup verify failed")
            } else {
                ("backup-failed", "Scheduled Backup Failed")
            };
            let body = format!(
                "Backup job #{} had {} error(s): {}",
                sched.id,
                outcome.errors.len(),
                outcome.errors.join("; ")
            );
            let _ = crate::system::dispatch_alert(
                event,
                "error",
                &format!("{event}:{}", sched.id),
                title,
                &body,
            )
            .await;
        }
    }
    outcome
}

/// Merge one execution result into the stored schedule. Re-reads the file
/// so a concurrent add/delete from the panel is not clobbered, and only
/// advances last_run/last_success on success.
fn record_schedule_outcome(id: u64, attempt_at: u64, outcome: &ScheduleOutcome) {
    let _lock = crate::state::lock();
    let mut list = list_schedules();
    if let Some(s) = list.iter_mut().find(|s| s.id == id) {
        s.last_attempt = attempt_at;
        s.last_created = outcome.created.clone();
        if outcome.errors.is_empty() {
            s.last_status = "ok".into();
            s.last_error = String::new();
            s.last_run = attempt_at;
            s.last_success = attempt_at;
        } else {
            s.last_status = "failed".into();
            s.last_error = outcome.errors.join("; ");
        }
        let _ = save_schedules(&list);
    }
}

pub async fn run_schedule_now(id: u64) -> Result<String, String> {
    let sched = list_schedules()
        .into_iter()
        .find(|s| s.id == id)
        .ok_or_else(|| format!("Schedule #{id} not found"))?;
    let rcfg = get_remote_backup_config();
    let attempt_at = now_secs();
    let outcome = execute_schedule(&sched, &rcfg).await;
    record_schedule_outcome(id, attempt_at, &outcome);
    if outcome.errors.is_empty() {
        Ok(outcome.summary(id))
    } else {
        Err(outcome.errors.join("; "))
    }
}

/// Failed jobs retry after a 1-hour backoff instead of hammering every
/// scheduler tick or waiting a full interval in silence.
pub fn schedule_should_run(now: u64, sched: &BackupSchedule) -> bool {
    if !sched.enabled {
        return false;
    }
    if sched.last_status == "failed"
        && sched.last_attempt > 0
        && now.saturating_sub(sched.last_attempt) < 3600
    {
        return false;
    }
    schedule_is_due(now, sched.last_run, sched.interval_hours, &sched.start_time)
}

pub async fn run_due_schedules() {
    let now = now_secs();
    let local_host = fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "timelyve".into());
    let rcfg = get_remote_backup_config();
    for sched in list_schedules() {
        if let Some(ref target_node) = sched.node {
            if !target_node.trim().is_empty() && target_node.trim() != local_host {
                continue;
            }
        }
        if !schedule_should_run(now, &sched) {
            continue;
        }
        let outcome = execute_schedule(&sched, &rcfg).await;
        if !outcome.errors.is_empty() {
            eprintln!(
                "Scheduled backup job #{} failed: {}",
                sched.id,
                outcome.errors.join("; ")
            );
        }
        record_schedule_outcome(sched.id, now, &outcome);
    }
}

/// Pure-Rust Proxmox VMA (.vma / .vma.zst / .vma.gz / .vma.lzo) multi-disk extractor & VM restorer.
pub async fn restore_proxmox_vma(
    archive_path: &Path,
    filename: &str,
    target_id: Option<u32>,
) -> Result<(String, u32), String> {
    ensure_dirs()?;
    let work_dir = WorkDir::new("timely-vma")?;
    let work = work_dir.path().to_path_buf();
    let vma_file = if filename.ends_with(".zst") {
        let p = work.join("image.vma");
        let out = tokio::process::Command::new("zstd")
            .args(["-d", "-f", "-o", &p.to_string_lossy(), &archive_path.to_string_lossy()])
            .output()
            .await
            .map_err(|e| format!("zstd decompress failed: {e}"))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        p
    } else if filename.ends_with(".gz") || filename.ends_with(".lzo") {
        let p = work.join("image.vma");
        let bin = if filename.ends_with(".gz") { "gzip" } else { "lzop" };
        let out_file = fs::File::create(&p).map_err(|e| e.to_string())?;
        let out = tokio::process::Command::new(bin)
            .arg("-dc")
            .arg(archive_path)
            .stdout(std::process::Stdio::from(out_file))
            .output()
            .await
            .map_err(|e| format!("{bin} decompress failed: {e}"))?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        p
    } else {
        archive_path.to_path_buf()
    };

    let (qemu_conf, disks) = extract_vma_disks(&vma_file, &work)?;
    let primary_bytes = disks.first().map(|(_, sz)| *sz).unwrap_or(1024 * 1024 * 1024);
    let wanted = target_id.filter(|id| *id >= 100 && crate::kvm::vm_id_taken(*id).is_none());
    let new = crate::new_guest::claim_vm(wanted)?;
    let vmid = new.id;
    let mut cfg = parse_vma_qemu_conf(vmid, filename, &qemu_conf, primary_bytes);
    crate::kvm::normalize_config_strings(&mut cfg);

    for (idx, (raw_path, sz_bytes)) in disks.iter().enumerate() {
        let dst_qcow2 = if idx == 0 {
            vm_disk_path_for(vmid, &cfg.storage)
        } else {
            crate::kvm::vm_extra_disk_path_for(vmid, idx, &cfg.storage)
        };
        if let Some(parent) = dst_qcow2.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let conv = tokio::process::Command::new("qemu-img")
            .args(["convert", "-f", "raw", "-O", "qcow2", &raw_path.to_string_lossy(), &dst_qcow2.to_string_lossy()])
            .output()
            .await
            .map_err(|e| format!("qemu-img convert failed: {e}"))?;
        if !conv.status.success() {
            let _ = fs::remove_file(&dst_qcow2);
            return Err(String::from_utf8_lossy(&conv.stderr).trim().to_string());
        }
        if idx > 0 {
            cfg.extra_disks.push((*sz_bytes / (1024 * 1024 * 1024)).max(1));
        }
    }
    drop(work_dir);
    crate::state::save_secret_json(vm_config_path(vmid), &cfg)?;
    Ok((format!("Restored Proxmox VMA VM {vmid} ('{}', {} disk(s)) from {filename}", cfg.name, disks.len()), vmid))
}

pub fn extract_vma_disks(vma_path: &Path, out_dir: &Path) -> Result<(String, Vec<(PathBuf, u64)>), String> {
    use std::collections::BTreeMap;
    use std::io::{Read, Seek, SeekFrom, Write};
    let mut f = fs::File::open(vma_path).map_err(|e| format!("open vma failed: {e}"))?;
    let mut head = [0u8; 64];
    f.read_exact(&mut head).map_err(|_| "VMA file truncated".to_string())?;
    if &head[0..4] != b"VMA\0" {
        return Err("Invalid VMA header magic (expected VMA\\0)".into());
    }
    let header_size = u32::from_be_bytes([head[56], head[57], head[58], head[59]]) as usize;
    let blob_off = u32::from_be_bytes([head[48], head[49], head[50], head[51]]) as usize;
    let blob_size = u32::from_be_bytes([head[52], head[53], head[54], head[55]]) as usize;
    if header_size < 12288 || header_size > 16 * 1024 * 1024 {
        return Err(format!("Unsupported VMA header size: {header_size}"));
    }
    let mut full_head = vec![0u8; header_size];
    f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    f.read_exact(&mut full_head).map_err(|_| "VMA header truncated".to_string())?;

    let mut qemu_conf = String::new();
    let read_blob = |ptr: u32| -> Option<&[u8]> {
        let p = ptr as usize;
        if p == 0 || blob_off + p + 2 > full_head.len() || p >= blob_size {
            return None;
        }
        let blen = u16::from_le_bytes([full_head[blob_off + p], full_head[blob_off + p + 1]]) as usize;
        let start = blob_off + p + 2;
        if start + blen <= full_head.len() {
            Some(&full_head[start..start + blen])
        } else {
            None
        }
    };
    for i in 0..256 {
        let noff = 2044 + i * 4;
        let doff = 3068 + i * 4;
        let nptr = u32::from_be_bytes([full_head[noff], full_head[noff + 1], full_head[noff + 2], full_head[noff + 3]]);
        let dptr = u32::from_be_bytes([full_head[doff], full_head[doff + 1], full_head[doff + 2], full_head[doff + 3]]);
        if nptr == 0 || dptr == 0 {
            continue;
        }
        if let (Some(nb), Some(db)) = (read_blob(nptr), read_blob(dptr)) {
            let cname = String::from_utf8_lossy(nb).trim_end_matches('\0').to_string();
            if cname.contains("qemu-server.conf") {
                qemu_conf = String::from_utf8_lossy(db).to_string();
            }
        }
    }

    // Discover up to 8 disks (dev_id = 1..=8) from VMA dev_info table (vma_spec.txt: offset 4096 + dev_id * 32)
    let mut files: BTreeMap<u8, (PathBuf, fs::File, u64)> = BTreeMap::new();
    for dev_id in 1u8..=8 {
        let d = 4096 + (dev_id as usize) * 32;
        if d + 16 > full_head.len() {
            break;
        }
        let sz = u64::from_be_bytes([
            full_head[d + 8], full_head[d + 9], full_head[d + 10], full_head[d + 11],
            full_head[d + 12], full_head[d + 13], full_head[d + 14], full_head[d + 15],
        ]);
        if sz > 0 || dev_id == 1 {
            let p = out_dir.join(format!("disk-{dev_id}.raw"));
            let out = fs::File::create(&p).map_err(|e| e.to_string())?;
            if sz > 0 {
                let _ = out.set_len(sz);
            }
            files.insert(dev_id, (p, out, sz));
        }
    }

    let mut ext_hdr = [0u8; 512];
    let mut blk = [0u8; 4096];
    while f.read_exact(&mut ext_hdr).is_ok() {
        if &ext_hdr[0..4] != b"VMAE" {
            break;
        }
        let block_count = u16::from_be_bytes([ext_hdr[6], ext_hdr[7]]) as usize;
        let mut blocks_read = 0usize;
        for entry in 0..59 {
            let eoff = 40 + entry * 8;
            let mask = u16::from_be_bytes([ext_hdr[eoff], ext_hdr[eoff + 1]]);
            let dev_id = ext_hdr[eoff + 3];
            let cluster_num = u32::from_be_bytes([ext_hdr[eoff + 4], ext_hdr[eoff + 5], ext_hdr[eoff + 6], ext_hdr[eoff + 7]]) as u64;
            if dev_id == 0 {
                continue;
            }
            for bit in 0..16u64 {
                if (mask & (1 << bit)) != 0 {
                    if blocks_read >= block_count {
                        break;
                    }
                    f.read_exact(&mut blk).map_err(|_| "VMA extent truncated".to_string())?;
                    blocks_read += 1;
                    if let Some((_, out, sz)) = files.get_mut(&dev_id) {
                        let byte_off = cluster_num * 65536 + bit * 4096;
                        out.seek(SeekFrom::Start(byte_off)).map_err(|e| e.to_string())?;
                        out.write_all(&blk).map_err(|e| e.to_string())?;
                        *sz = (*sz).max(byte_off + 4096);
                    }
                }
            }
        }
        while blocks_read < block_count {
            f.read_exact(&mut blk).map_err(|_| "VMA skip truncated".to_string())?;
            blocks_read += 1;
        }
    }
    let result: Vec<(PathBuf, u64)> = files
        .into_values()
        .map(|(p, _, sz)| (p, sz.max(1024 * 1024 * 1024)))
        .collect();
    Ok((qemu_conf, result))
}

pub fn extract_vma_file(vma_path: &Path, raw_disk_out: &Path) -> Result<(String, u64), String> {
    let dir = raw_disk_out.parent().unwrap_or_else(|| Path::new("/tmp"));
    let (conf, disks) = extract_vma_disks(vma_path, dir)?;
    if let Some((first_path, sz)) = disks.first() {
        let _ = fs::rename(first_path, raw_disk_out);
        Ok((conf, *sz))
    } else {
        Err("No disks found in VMA archive".into())
    }
}

fn parse_vma_qemu_conf(vmid: u32, filename: &str, conf: &str, disk_bytes: u64) -> crate::kvm::VmConfig {
    let mut name = format!("vma-vm-{vmid}");
    let mut cores = 2u32;
    let mut sockets = 1u32;
    let mut memory_mb = 2048u64;
    let mut bios = "seabios".to_string();
    let mut machine = "q35".to_string();
    let mut disk_bus = "virtio".to_string();
    let mut bridge = "vmbr0".to_string();
    let mut vlan: Option<u16> = None;
    let mut net0_rate_mbps: u32 = 0;
    let mut onboot = false;
    let mut tpm2 = false;
    let mut secure_boot = false;
    let mut agent = true;
    let mut boot_order = "c".to_string();
    for line in conf.lines() {
        if let Some((k, v)) = line.trim().split_once(':') {
            let k = k.trim();
            let v = v.trim();
            match k {
                "name" if !v.is_empty() => name = v.to_string(),
                "cores" => if let Ok(n) = v.parse::<u32>() { cores = n.clamp(1, 128); },
                "sockets" => if let Ok(n) = v.parse::<u32>() { sockets = n.clamp(1, 4); },
                "memory" => if let Ok(n) = v.parse::<u64>() { memory_mb = n.max(256); },
                "bios" if v.eq_ignore_ascii_case("ovmf") => bios = "ovmf".into(),
                "machine" if v.starts_with("pc") && !v.contains("q35") => machine = "pc".into(),
                "scsihw" if v.contains("scsi") => disk_bus = "scsi".into(),
                "efidisk0" => {
                    bios = "ovmf".into();
                    if v.contains("pre-enrolled-keys=1") {
                        secure_boot = true;
                    }
                }
                "tpmstate0" => tpm2 = true,
                "agent" => agent = !v.starts_with('0'),
                "boot" => {
                    if let Some(order) = v.split(',').find_map(|p| p.trim().strip_prefix("order=")) {
                        if order.contains("ide") || order.contains("sata") || order.contains("cd") {
                            boot_order = "dc".into();
                        }
                    }
                }
                "onboot" => onboot = v == "1",
                "net0" => {
                    for kv in v.split(',') {
                        let kv = kv.trim();
                        if let Some(br) = kv.strip_prefix("bridge=") {
                            if Path::new(&format!("/sys/class/net/{br}")).exists() {
                                bridge = br.to_string();
                            }
                        } else if let Some(tg) = kv.strip_prefix("tag=") {
                            vlan = tg.trim().parse::<u16>().ok().filter(|n| (1..=4094).contains(n));
                        } else if let Some(rt) = kv.strip_prefix("rate=") {
                            net0_rate_mbps = rt.trim().parse::<u32>().unwrap_or(0);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let _ = filename;
    crate::kvm::VmConfig {
        id: vmid,
        name,
        sockets,
        cores,
        cpu_type: "host".into(),
        memory_mb,
        balloon_min_mb: 0,
        numa: false,
        cpu_limit: 0.0,
        cpu_units: 1024,
        disk_gb: (disk_bytes / (1024 * 1024 * 1024)).max(1),
        storage: "local".into(),
        disk_bus,
        iso: None,
        bridge,
        net_mode: "bridge".into(),
        vlan,
        net0_rate_mbps,
        bios,
        machine,
        onboot,
        vnc_port: 5900 + ((vmid % 900) as u16),
        cloudinit: None,
        is_template: false,
        hibernated: false,
        extra_disks: Vec::new(),
        extra_nics: Vec::new(),
        pci_devices: Vec::new(),
        tpm2,
        agent,
        boot_order,
        display: "std".into(),
        usb_devices: Vec::new(),
        virtiofs_shares: Vec::new(),
        discard: true,
        io_mbps: 0,
        io_iops: 0,
        volume_uri: String::new(),
        disk_cache: String::new(),
        iothread: true,
        nic_model: "virtio".into(),
        mac_addr: crate::kvm::default_mac_for_id(vmid, 0),
        startup_order: 0,
        startup_delay: 0,
        tags: Vec::new(),
        pending: std::collections::BTreeMap::new(),
        os_type: "linux".into(),
        secure_boot,
        protection: false,
        rng: true,
        tablet: true,
        localtime: false,
        extra_disk_meta: Vec::new(),
        hookscript: String::new(),
        share_tag: None,
        hibernate_snapshot: None,
        pending_orig: None,
    }
}

const REMOTE_BACKUP_FILE: &str = "/etc/timely/remote-backup.json";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RemoteBackupConfig {
    #[serde(default)]
    pub kind: String, // "none" | "s3" | "ssh" | "rclone" | "pbs"
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub bucket_or_path: String,
    #[serde(default)]
    pub access_key: String,
    #[serde(default)]
    pub secret_key: String,
    #[serde(default)]
    pub encryption_key: String,
    #[serde(default)]
    pub auto_encrypt: bool,
    #[serde(default)]
    pub auto_sync: bool,
    #[serde(default)]
    pub tls_verify: bool,
    #[serde(default)]
    pub ca_cert_path: String,
}

pub fn get_remote_backup_config() -> RemoteBackupConfig {
    fs::read_to_string(REMOTE_BACKUP_FILE)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_remote_backup_config(mut cfg: RemoteBackupConfig) -> Result<RemoteBackupConfig, String> {
    let _lock = crate::state::lock();
    cfg.ca_cert_path = crate::auth::validate_ca_cert_path(&cfg.ca_cert_path)?;
    if cfg.auto_encrypt && cfg.encryption_key.trim().is_empty() {
        return Err("Enter an encryption passphrase to encrypt backups automatically".into());
    }
    crate::state::save_secret_json(REMOTE_BACKUP_FILE, &cfg)?;
    Ok(cfg)
}

/// Encrypt a backup that was just made, if backups are to be encrypted. The
/// plain archive goes only once the encrypted one could be read back. If that
/// fails it stays, since it may be the only copy, and the error says so.
pub async fn encrypt_new_backup(storage: Option<&str>, name: String) -> Result<String, String> {
    if !get_remote_backup_config().auto_encrypt {
        return Ok(name);
    }
    let left = |e: String| format!("Backup {name} was made but is NOT encrypted: {e}");
    let enc = encrypt_backup_in(storage, &name).await.map_err(left)?;
    let same = async {
        let report = verify_backup_in(storage, &enc).await?;
        if !report.ok {
            return Err(report.error);
        }
        decrypts_to(storage, &enc, &name).await
    };
    if let Err(e) = same.await {
        let _ = delete_backup_in(storage, &enc);
        return Err(left(e));
    }
    let dir = backups_dir_for(storage);
    if dir.join(format!("{name}{SCHEDULE_MARK}")).exists() {
        let _ = fs::copy(dir.join(format!("{name}{SCHEDULE_MARK}")), dir.join(format!("{enc}{SCHEDULE_MARK}")));
    }
    delete_backup_in(storage, &name).map_err(left)?;
    Ok(enc)
}

/// Decrypt `enc` without storing it and compare it with the plain archive.
async fn decrypts_to(storage: Option<&str>, enc: &str, plain: &str) -> Result<(), String> {
    let dir = backups_dir_for(storage);
    let out = tokio::process::Command::new("bash")
        .env("TIMELY_BAK_KEY", get_remote_backup_config().encryption_key.trim())
        .args(["-c", "set -o pipefail; openssl enc -d -aes-256-cbc -pbkdf2 -in \"$1\" -pass env:TIMELY_BAK_KEY | cmp -s - \"$2\"", "cmp"])
        .args([dir.join(enc), dir.join(plain)])
        .status()
        .await
        .map_err(|e| e.to_string())?;
    if out.success() { Ok(()) } else { Err("the encrypted copy cannot be read back".into()) }
}

pub async fn encrypt_backup_in(storage: Option<&str>, name: &str) -> Result<String, String> {
    let clean = sanitize_filename(name)?;
    crate::storage_pools::require_mounted(storage)?;
    let cfg = get_remote_backup_config();
    if cfg.encryption_key.trim().is_empty() {
        return Err("Set Backup Encryption Key first under Datacenter -> Backup".into());
    }
    let dir = backups_dir_for(storage);
    let src = dir.join(&clean);
    if !src.exists() {
        return Err(format!("Backup '{clean}' not found"));
    }
    let enc_name = format!("{clean}.enc");
    let dst = dir.join(&enc_name);
    let out = tokio::process::Command::new("openssl")
        .env("TIMELY_BAK_KEY", cfg.encryption_key.trim())
        .args([
            "enc", "-aes-256-cbc", "-pbkdf2", "-salt",
            "-in", &src.to_string_lossy(),
            "-out", &dst.to_string_lossy(),
            "-pass", "env:TIMELY_BAK_KEY",
        ])
        .output()
        .await
        .map_err(|e| format!("openssl encrypt failed: {e}"))?;
    if !out.status.success() {
        let _ = fs::remove_file(&dst);
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    write_checksum_sidecar_in_dir(&dir, &enc_name)?;
    Ok(enc_name)
}

pub async fn sync_backup_to_remote(storage: Option<&str>, name: &str) -> Result<String, String> {
    let clean = sanitize_filename(name)?;
    let cfg = get_remote_backup_config();
    let src = backups_dir_for(storage).join(&clean);
    if !src.exists() {
        return Err(format!("Backup '{clean}' not found"));
    }
    if cfg.bucket_or_path.trim().starts_with('-') || cfg.endpoint.trim().starts_with('-') {
        return Err("Remote backup bucket/path/endpoint cannot start with '-'".into());
    }
    match cfg.kind.as_str() {
        "s3" => {
            let mut cmd = tokio::process::Command::new("aws");
            cmd.env("AWS_ACCESS_KEY_ID", &cfg.access_key)
                .env("AWS_SECRET_ACCESS_KEY", &cfg.secret_key);
            if !cfg.endpoint.trim().is_empty() {
                cmd.args(["--endpoint-url", cfg.endpoint.trim()]);
            }
            let dest = format!("s3://{}/{clean}", cfg.bucket_or_path.trim().trim_matches('/'));
            let out = cmd.args(["s3", "cp", &src.to_string_lossy(), &dest]).output().await.map_err(|e| format!("aws cli failed: {e}"))?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            Ok(format!("Uploaded {clean} to {dest}"))
        }
        "rclone" => {
            let dest = cfg.bucket_or_path.trim();
            let out = tokio::process::Command::new("rclone")
                .args(["copy", &src.to_string_lossy(), dest])
                .output()
                .await
                .map_err(|e| format!("rclone failed: {e}"))?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            Ok(format!("Synced {clean} via rclone to {dest}"))
        }
        "ssh" => {
            let dest = format!("{}/{clean}", cfg.bucket_or_path.trim().trim_end_matches('/'));
            let out = tokio::process::Command::new("scp")
                .args(["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", &src.to_string_lossy(), &dest])
                .output()
                .await
                .map_err(|e| format!("scp failed: {e}"))?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            Ok(format!("Synced {clean} via SSH to {dest}"))
        }
        "pbs" => {
            let repo = cfg.bucket_or_path.trim();
            if repo.is_empty() {
                return Err("Set PBS Repository (e.g. user@pbs@host:datastore) in Bucket / Remote Path".into());
            }
            let stem = clean.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') { c } else { '_' }).collect::<String>();
            let spec = format!("{stem}.blob:{}", src.to_string_lossy());
            let mut cmd = tokio::process::Command::new("proxmox-backup-client");
            cmd.env("PBS_REPOSITORY", repo);
            if !cfg.secret_key.trim().is_empty() {
                cmd.env("PBS_PASSWORD", cfg.secret_key.trim());
            }
            let out = cmd.args(["backup", &spec]).output().await.map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    "proxmox-backup-client not installed on host".to_string()
                } else {
                    format!("proxmox-backup-client failed: {e}")
                }
            })?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            Ok(format!("Synced {clean} to PBS repository {repo}"))
        }
        _ => Err("Configure a remote backup target (S3, rclone, SSH, or PBS) first".into()),
    }
}

pub fn prune_backups_in(
    storage: Option<&str>,
    dry_run: bool,
    keep_last: usize,
    keep_daily: usize,
    keep_weekly: usize,
    keep_monthly: usize,
    keep_yearly: usize,
) -> Result<(Vec<String>, Vec<String>), String> {
    let entries = list_backups_in(storage)?;
    let to_delete = select_gfs_to_delete_ext(
        &entries,
        keep_last,
        keep_daily,
        keep_weekly,
        keep_monthly,
        keep_yearly,
    );
    let del_set: std::collections::HashSet<&str> = to_delete.iter().map(String::as_str).collect();
    let kept: Vec<String> = entries
        .iter()
        .filter(|e| !del_set.contains(e.name.as_str()))
        .map(|e| e.name.clone())
        .collect();
    if !dry_run {
        for name in &to_delete {
            delete_backup_in(storage, name)?;
        }
    }
    Ok((to_delete, kept))
}

pub async fn list_pbs_snapshots() -> serde_json::Value {
    let cfg = get_remote_backup_config();
    if cfg.kind != "pbs" {
        return serde_json::json!({
            "installed": false,
            "configured": false,
            "snapshots": [],
            "message": "Set Remote Kind to 'PBS (Proxmox Backup Server)' and save first."
        });
    }
    let repo = cfg.bucket_or_path.trim();
    if repo.is_empty() || repo.starts_with('-') {
        return serde_json::json!({
            "installed": false,
            "configured": false,
            "snapshots": [],
            "message": "Set a valid PBS Repository (e.g. user@pbs@host:datastore) in Bucket / Remote Path."
        });
    }
    let mut cmd = tokio::process::Command::new("proxmox-backup-client");
    cmd.env("PBS_REPOSITORY", repo);
    if !cfg.secret_key.trim().is_empty() {
        cmd.env("PBS_PASSWORD", cfg.secret_key.trim());
    }
    match cmd.args(["snapshot", "list", "--output-format", "json"]).output().await {
        Ok(o) if o.status.success() => {
            let parsed: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap_or_else(|_| serde_json::json!([]));
            serde_json::json!({
                "installed": true,
                "configured": true,
                "repository": repo,
                "snapshots": parsed,
                "message": "ok"
            })
        }
        Ok(o) => serde_json::json!({
            "installed": true,
            "configured": true,
            "repository": repo,
            "snapshots": [],
            "message": String::from_utf8_lossy(&o.stderr).trim().to_string()
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => serde_json::json!({
            "installed": false,
            "configured": true,
            "repository": repo,
            "snapshots": [],
            "message": "proxmox-backup-client not installed on host"
        }),
        Err(e) => serde_json::json!({
            "installed": false,
            "configured": true,
            "repository": repo,
            "snapshots": [],
            "message": format!("proxmox-backup-client failed: {e}")
        }),
    }
}

const PBS_JOBS_FILE: &str = "/etc/timely/pbs-jobs.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PbsJob {
    pub id: u64,
    pub kind: String, // "verify" | "prune" | "gc" | "sync"
    #[serde(default)]
    pub repository: String,
    #[serde(default)]
    pub namespace: String,
    #[serde(default)]
    pub source_repo: String,
    #[serde(default)]
    pub keep_last: usize,
    #[serde(default)]
    pub keep_daily: usize,
    #[serde(default)]
    pub keep_weekly: usize,
    #[serde(default)]
    pub keep_monthly: usize,
    #[serde(default = "default_pbs_interval")]
    pub interval_hours: u64,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub last_run: u64,
    #[serde(default)]
    pub last_status: String,
    #[serde(default)]
    pub last_message: String,
}

fn default_pbs_interval() -> u64 { 24 }
fn default_true() -> bool { true }

#[derive(Debug, Deserialize)]
pub struct AddPbsJobRequest {
    pub kind: String,
    pub repository: Option<String>,
    pub namespace: Option<String>,
    pub source_repo: Option<String>,
    pub keep_last: Option<usize>,
    pub keep_daily: Option<usize>,
    pub keep_weekly: Option<usize>,
    pub keep_monthly: Option<usize>,
    pub interval_hours: Option<u64>,
    pub enabled: Option<bool>,
}

pub fn parse_pbs_repo(repo: &str) -> Option<(String, String, String)> {
    let r = repo.trim();
    if r.is_empty() || r.starts_with('-') || r.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    if let Some(rest) = r.strip_prefix("https://").or_else(|| r.strip_prefix("http://")) {
        let (host, store) = rest.split_once('/')?;
        let store = store.trim_matches('/');
        if host.is_empty() || store.is_empty() || store.contains("..") {
            return None;
        }
        return Some((String::new(), host.to_string(), store.to_string()));
    }
    let (left, store) = r.rsplit_once(':')?;
    let store = store.trim();
    if store.is_empty() || store.contains('/') || store.contains("..") {
        return None;
    }
    let (user, host) = match left.rsplit_once('@') {
        Some((u, h)) => (u.to_string(), h.to_string()),
        None => (String::new(), left.to_string()),
    };
    if host.is_empty() {
        return None;
    }
    Some((user, host, store.to_string()))
}

fn validate_pbs_job_req(req: &AddPbsJobRequest) -> Result<PbsJob, String> {
    let kind = req.kind.trim().to_ascii_lowercase();
    if !matches!(kind.as_str(), "verify" | "prune" | "gc" | "sync") {
        return Err("PBS job kind must be verify, prune, gc, or sync".into());
    }
    let cfg = get_remote_backup_config();
    let repo = req.repository.as_deref().map(str::trim).filter(|s| !s.is_empty()).unwrap_or(cfg.bucket_or_path.trim()).to_string();
    if repo.is_empty() {
        return Err("PBS repository is required (e.g. user@pbs@host:datastore)".into());
    }
    if parse_pbs_repo(&repo).is_none() {
        return Err("Invalid PBS repository format".into());
    }
    let ns = req.namespace.as_deref().unwrap_or("").trim().to_string();
    if ns.starts_with('-') || ns.contains("..") || ns.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("Invalid PBS namespace".into());
    }
    let src = req.source_repo.as_deref().unwrap_or("").trim().to_string();
    if src.starts_with('-') || src.contains("..") || src.chars().any(|c| c.is_control()) {
        return Err("Invalid PBS source_repo".into());
    }
    let interval_hours = req.interval_hours.unwrap_or(24).max(1);
    Ok(PbsJob {
        id: 0,
        kind,
        repository: repo,
        namespace: ns,
        source_repo: src,
        keep_last: req.keep_last.unwrap_or(5),
        keep_daily: req.keep_daily.unwrap_or(0),
        keep_weekly: req.keep_weekly.unwrap_or(0),
        keep_monthly: req.keep_monthly.unwrap_or(0),
        interval_hours,
        enabled: req.enabled.unwrap_or(true),
        last_run: 0,
        last_status: String::new(),
        last_message: String::new(),
    })
}

pub fn list_pbs_jobs() -> Vec<PbsJob> {
    fs::read_to_string(PBS_JOBS_FILE)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_pbs_jobs(jobs: &[PbsJob]) -> Result<(), String> {
    let dir = Path::new(PBS_JOBS_FILE).parent().unwrap_or_else(|| Path::new("/etc/timely"));
    let _ = fs::create_dir_all(dir);
    crate::state::save_json(PBS_JOBS_FILE, &jobs.to_vec())
}

pub fn add_pbs_job(req: AddPbsJobRequest) -> Result<PbsJob, String> {
    let _lock = crate::state::lock();
    let mut job = validate_pbs_job_req(&req)?;
    let mut jobs = list_pbs_jobs();
    job.id = jobs.iter().map(|j| j.id).max().unwrap_or(0) + 1;
    jobs.push(job.clone());
    save_pbs_jobs(&jobs)?;
    Ok(job)
}

pub fn delete_pbs_job(id: u64) -> Result<(), String> {
    let _lock = crate::state::lock();
    let mut jobs = list_pbs_jobs();
    let before = jobs.len();
    jobs.retain(|j| j.id != id);
    if jobs.len() == before {
        return Err(format!("PBS job {id} not found"));
    }
    save_pbs_jobs(&jobs)
}

async fn execute_pbs_job(job: &PbsJob) -> Result<String, String> {
    let cfg = get_remote_backup_config();
    let (user, host, store) = parse_pbs_repo(&job.repository).ok_or_else(|| "Invalid PBS repository format".to_string())?;
    match job.kind.as_str() {
        "prune" => {
            let mut cmd = tokio::process::Command::new("proxmox-backup-client");
            cmd.env("PBS_REPOSITORY", &job.repository);
            if !cfg.secret_key.trim().is_empty() {
                cmd.env("PBS_PASSWORD", cfg.secret_key.trim());
            }
            let mut args = vec!["prune".to_string()];
            if !job.namespace.is_empty() {
                args.push("--ns".into());
                args.push(job.namespace.clone());
            }
            if job.keep_last > 0 { args.extend(["--keep-last".into(), job.keep_last.to_string()]); }
            if job.keep_daily > 0 { args.extend(["--keep-daily".into(), job.keep_daily.to_string()]); }
            if job.keep_weekly > 0 { args.extend(["--keep-weekly".into(), job.keep_weekly.to_string()]); }
            if job.keep_monthly > 0 { args.extend(["--keep-monthly".into(), job.keep_monthly.to_string()]); }
            let out = cmd.args(&args).output().await.map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    "proxmox-backup-client not installed on host".to_string()
                } else {
                    format!("proxmox-backup-client prune failed: {e}")
                }
            })?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            Ok(format!("PBS prune completed on {}", job.repository))
        }
        "verify" | "gc" | "sync" => {
            let base = if host.contains(':') { format!("https://{host}") } else { format!("https://{host}:8007") };
            let ep = match job.kind.as_str() {
                "gc" => format!("{base}/api2/json/admin/datastore/{store}/gc"),
                "verify" => format!("{base}/api2/json/admin/datastore/{store}/verify"),
                _ => format!("{base}/api2/json/admin/datastore/{store}/sync"),
            };
            let token_id = if !cfg.access_key.trim().is_empty() { cfg.access_key.trim() } else { user.as_str() };
            let secret = cfg.secret_key.trim();
            if token_id.is_empty() || secret.is_empty() || !token_id.contains('!') {
                return Err("Set PBS API token ID (user@pbs!token) in Access Key and secret in Secret Key under Remote Backup Target".into());
            }
            let auth_hdr = format!("Authorization: PBSAPIToken={token_id}:{secret}");
            let mut body_json = serde_json::json!({});
            if job.kind == "verify" && !job.namespace.is_empty() {
                body_json["ns"] = serde_json::json!(job.namespace);
            }
            if job.kind == "sync" {
                if job.source_repo.is_empty() {
                    return Err("PBS sync job requires source_repo (remote id or local storage)".into());
                }
                body_json["remote"] = serde_json::json!(job.source_repo);
                body_json["remote-store"] = serde_json::json!(store);
                if !job.namespace.is_empty() {
                    body_json["ns"] = serde_json::json!(job.namespace);
                }
            }
            let payload = body_json.to_string();
            let mut ccmd = tokio::process::Command::new("curl");
            ccmd.args(["-fsS", "--max-time", "30", "-X", "POST", "-H", "Content-Type: application/json", "-H", "@-"]);
            let ca = cfg.ca_cert_path.trim();
            if !ca.is_empty() {
                if !Path::new(ca).is_file() {
                    return Err(format!("PBS CA certificate file not found: {ca}"));
                }
                ccmd.args(["--cacert", ca]);
            } else if !cfg.tls_verify {
                ccmd.arg("-k");
            }
            let out = ccmd
                .args(["-d", &payload, &ep])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn();
            let mut child = out.map_err(|e| format!("curl failed to spawn: {e}"))?;
            if let Some(mut stdin) = child.stdin.take() {
                use tokio::io::AsyncWriteExt;
                let _ = stdin.write_all(format!("{auth_hdr}\n").as_bytes()).await;
            }
            let res = child.wait_with_output().await.map_err(|e| format!("PBS API call failed: {e}"))?;
            if !res.status.success() {
                return Err(String::from_utf8_lossy(&res.stderr).trim().to_string());
            }
            Ok(format!("PBS {} triggered on {host}:{store}", job.kind))
        }
        _ => Err("Unsupported PBS job kind".into()),
    }
}

pub async fn run_pbs_job_now(id: u64) -> Result<String, String> {
    let job = list_pbs_jobs().into_iter().find(|j| j.id == id).ok_or_else(|| format!("PBS job {id} not found"))?;
    let res = execute_pbs_job(&job).await;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let _lock = crate::state::lock();
    let mut jobs = list_pbs_jobs();
    if let Some(j) = jobs.iter_mut().find(|j| j.id == id) {
        j.last_run = now;
        match &res {
            Ok(msg) => { j.last_status = "ok".into(); j.last_message = msg.clone(); }
            Err(err) => { j.last_status = "error".into(); j.last_message = err.clone(); }
        }
        let _ = save_pbs_jobs(&jobs);
    }
    res
}

pub async fn run_due_pbs_jobs() {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    for job in list_pbs_jobs() {
        if !job.enabled { continue; }
        let due = job.last_run == 0 || now.saturating_sub(job.last_run) >= job.interval_hours.max(1) * 3600;
        if due {
            let _ = run_pbs_job_now(job.id).await;
        }
    }
}

/// File-Level Restore: list files inside a .tar.zst / .tar.gz backup archive (up to 500 entries).
pub async fn list_backup_files(storage: Option<&str>, name: &str) -> Result<Vec<String>, String> {
    let clean = sanitize_filename(name)?;
    let path = backups_dir_for(storage).join(&clean);
    if !path.exists() {
        return Err(format!("Backup '{clean}' not found"));
    }
    let zflag = if clean.ends_with(".gz") { "-z" } else { "--zstd" };
    let out = tokio::process::Command::new("tar")
        .args([zflag, "-tf", &path.to_string_lossy()])
        .output()
        .await
        .map_err(|e| format!("tar list failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.ends_with('/'))
        .take(500)
        .map(String::from)
        .collect())
}

pub fn validate_archive_inner_path(inner_path: &str) -> Result<&str, String> {
    let inner = inner_path.trim();
    if inner.is_empty()
        || inner.contains("..")
        || inner.starts_with('/')
        || inner.starts_with('-')
        || inner.contains('\\')
        || inner.contains('\0')
    {
        return Err("Invalid file path inside backup archive".into());
    }
    Ok(inner)
}

/// File-Level Restore: extract a single file from a backup archive into memory for download.
pub async fn extract_backup_file(storage: Option<&str>, name: &str, inner_path: &str) -> Result<Vec<u8>, String> {
    let clean = sanitize_filename(name)?;
    let inner = validate_archive_inner_path(inner_path)?;
    let path = backups_dir_for(storage).join(&clean);
    if !path.exists() {
        return Err(format!("Backup '{clean}' not found"));
    }
    let zflag = if clean.ends_with(".gz") { "-z" } else { "--zstd" };
    let out = tokio::process::Command::new("tar")
        .args([zflag, "-xOf", &path.to_string_lossy(), "--", inner])
        .output()
        .await
        .map_err(|e| format!("tar extract failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(out.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Needs root, QEMU and a running VM that ignores the power button:
    /// `TIMELY_TEST_VMID=<id> cargo test -- --ignored unresponsive_guest`.
    #[tokio::test]
    #[ignore]
    async fn unresponsive_guest_is_not_killed() {
        let id: u32 = std::env::var("TIMELY_TEST_VMID").unwrap().parse().unwrap();
        let pid = crate::kvm::read_running_pid(id);
        assert!(pid.is_some());
        let res = shutdown_guest_for_backup(id, std::time::Duration::from_secs(4)).await;
        assert!(res.err().unwrap().contains("did not shut down"));
        assert_eq!(crate::kvm::read_running_pid(id), pid);
    }

    #[test]
    fn parses_vzdump_lxc_name_and_pct_conf() {
        assert_eq!(
            derive_vzdump_ct_name("vzdump-lxc-Hermes-Agent-2026_12_13-20_25_03.tar.zst"),
            "Hermes-Agent"
        );
        assert_eq!(
            derive_vzdump_ct_name("vzdump-lxc-web-1-1798046986.tar.zst"),
            "web-1"
        );
        assert_eq!(
            derive_vzdump_ct_name("vzdump-lxc-101-2026_01_02-03_04_05.tar.gz"),
            "101"
        );
        let cfg = build_lxc_config_from_pct(
            "Hermes-Agent",
            "arch: amd64\ncores: 4\nhostname: hermes\nmemory: 2048\nrootfs: local-lvm:vm-100-disk-0,size=20G\nfeatures: nesting=1\nnet0: name=eth0,bridge=vmbr0,ip=192.168.100.12/24,gw=192.168.100.1\nonboot: 1\n",
        );
        assert_eq!(parse_pct_rootfs_gb("rootfs: local-lvm:vm-100-disk-0,size=20G\n"), Some(20));
        assert_eq!(parse_pct_rootfs_gb("rootfs: local:101,size=20.5G\n"), Some(21));
        assert_eq!(parse_pct_rootfs_gb("rootfs: tank:subvol-101,size=4096M\n"), Some(4));
        assert_eq!(parse_pct_rootfs_gb("rootfs: tank:subvol-101,size=1T\n"), Some(1024));
        assert!(cfg.contains("lxc.uts.name = hermes"));
        assert!(cfg.contains("lxc.cgroup2.memory.max = 2048M"));
        assert!(cfg.contains("lxc.cgroup2.cpu.max = 400000 100000"));
        assert!(cfg.contains("lxc.net.0.name = eth0"));
        assert!(cfg.contains("lxc.net.0.ipv4.address = 192.168.100.12/24"));
        assert!(cfg.contains("lxc.net.0.ipv4.gateway = 192.168.100.1"));
        assert!(cfg.contains("lxc.apparmor.allow_nesting = 1"));
        assert!(cfg.contains("lxc.start.auto = 1"));
    }

    #[test]
    fn extracts_minimal_proxmox_vma_header_and_extent() {
        let dir = std::env::temp_dir().join("timely_vma_unit_test");
        let _ = fs::create_dir_all(&dir);
        let vma = dir.join("test.vma");
        let raw = dir.join("disk.raw");

        let mut hdr = vec![0u8; 16384];
        hdr[0..4].copy_from_slice(b"VMA\0");
        hdr[56..60].copy_from_slice(&(16384u32).to_be_bytes());
        let blob_off = 12288usize;
        hdr[48..52].copy_from_slice(&(blob_off as u32).to_be_bytes());
        hdr[52..56].copy_from_slice(&(2048u32).to_be_bytes());
        // Write blob 1 (config name) at ptr=1, blob 2 (config body) at ptr=32
        let cname = b"qemu-server.conf\0";
        hdr[blob_off + 1..blob_off + 3].copy_from_slice(&(cname.len() as u16).to_le_bytes());
        hdr[blob_off + 3..blob_off + 3 + cname.len()].copy_from_slice(cname);
        let cbody = b"name: migrated-win\ncores: 4\nmemory: 4096\nbios: ovmf\n";
        hdr[blob_off + 32..blob_off + 34].copy_from_slice(&(cbody.len() as u16).to_le_bytes());
        hdr[blob_off + 34..blob_off + 34 + cbody.len()].copy_from_slice(cbody);
        hdr[2044..2048].copy_from_slice(&1u32.to_be_bytes());
        hdr[3068..3072].copy_from_slice(&32u32.to_be_bytes());
        // dev_id = 1 size = 4096 at 4096 + dev_id * 32
        hdr[4096 + 32 + 8..4096 + 32 + 16].copy_from_slice(&4096u64.to_be_bytes());

        let mut ext = vec![0u8; 512 + 4096];
        ext[0..4].copy_from_slice(b"VMAE");
        ext[6..8].copy_from_slice(&1u16.to_be_bytes());
        ext[40..42].copy_from_slice(&1u16.to_be_bytes()); // mask bit 0 at blockinfo[0]
        ext[43] = 1; // dev_id = 1
        ext[512..516].copy_from_slice(b"DATA");

        let mut bytes = hdr;
        bytes.extend_from_slice(&ext);
        fs::write(&vma, bytes).unwrap();

        let (conf, sz) = extract_vma_file(&vma, &raw).unwrap();
        assert!(conf.contains("name: migrated-win"));
        assert!(sz >= 4096);
        let disk_head = fs::read(&raw).unwrap();
        assert_eq!(&disk_head[0..4], b"DATA");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn preserves_pct_protection_tags_and_enforces_backup_lock() {
        let cfg = build_lxc_config_from_pct(
            "app1",
            "arch: amd64\ncores: 2\nmemory: 1024\nunprivileged: 1\nprotection: 1\ntags: prod;web\n# timely-ctid: 105\nnet0: name=eth0,bridge=vmbr0,ip=10.0.0.5/24,ip6=fd00::5/64,tag=20,rate=50\n",
        );
        assert!(cfg.contains("lxc.idmap = u 0 100000 65536"));
        assert!(cfg.contains("# timely-protection: 1"));
        assert!(cfg.contains("# timely-tags: prod,web"));
        assert!(cfg.contains("# timely-ctid: 105"));
        assert!(cfg.contains("lxc.net.0.ipv6.address = fd00::5/64"));
        assert!(cfg.contains("# timely-vlan: 20"));
        assert!(cfg.contains("# timely-rate: 50"));

        let dir = std::env::temp_dir().join("timely_bak_protect_test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("test-bak.tar.zst"), b"dummy").unwrap();
        let locked = set_backup_protection_in_dir(&dir, "test-bak.tar.zst", Some(true), Some("keep gold".into())).unwrap();
        assert!(locked.protected);
        assert_eq!(locked.notes, "keep gold");
        assert!(delete_backup_in_dir(&dir, "test-bak.tar.zst").is_err());
        let unlocked = set_backup_protection_in_dir(&dir, "test-bak.tar.zst", Some(false), None).unwrap();
        assert!(!unlocked.protected);
        assert!(delete_backup_in_dir(&dir, "test-bak.tar.zst").is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_container_volumes_of_a_pct_conf() {
        let conf = "rootfs: local:ct-a.raw,size=8G\nmp1: local:b.raw,mp=/data/sub/,size=1.5T\nmp0: local:a.raw,mp=/data,size=512M\n\
                    mp2: x,mp=/../etc,size=1G\nmp3: x,mp=/a b,size=1G\nmp4: x,mp=/data,size=1G\nmpx: x,mp=/z\n";
        let vols = parse_pct_volumes(conf);
        assert_eq!(
            vols,
            vec![
                PctVolume { idx: 1, path: "data/sub".into(), size_gb: 1536 },
                PctVolume { idx: 0, path: "data".into(), size_gb: 1 },
            ]
        );
        assert_eq!(parse_pct_rootfs_gb(conf), Some(8));
    }

    #[test]
    fn live_excludes_never_hide_a_volume() {
        assert_eq!(live_ct_excludes(&["mnt/data"]).len(), 4);
        let ex = live_ct_excludes(&["run/data", "dev"]);
        assert_eq!(ex, vec!["--exclude=./proc/*", "--exclude=./sys/*"]);
    }

    #[test]
    fn restore_trust_is_never_read_from_a_request() {
        let o: RestoreOptions = serde_json::from_str(r#"{"force":true,"trusted":true}"#).unwrap();
        assert!(!o.trusted && o.force == Some(true));
    }

    #[test]
    fn archives_are_recognised_by_content() {
        assert_eq!(archive_kind("vms/100.json\nimages/vm-100.qcow2\n"), ArchiveKind::Vm);
        assert_eq!(archive_kind("./etc/vzdump/pct.conf\n./\n./bin\n"), ArchiveKind::Container);
        assert_eq!(archive_kind("web/\nweb/config\nweb/rootfs/\n"), ArchiveKind::RawContainer);
        assert_eq!(archive_kind("web/\nweb/rootfs/\nweb/rootfs/etc/\n"), ArchiveKind::RawContainer);
        assert_eq!(archive_kind("./\n./bin/\n./etc/\n./etc/config/\n"), ArchiveKind::Container);
    }

    #[test]
    fn legacy_container_archive_holds_one_container() {
        assert_eq!(legacy_ct_archive_name("web/\nweb/config\n./web/rootfs/etc/\n").as_deref(), Ok("web"));
        for bad in ["", "web/config\ndb/config\n", "../x/config\n", ".hidden/config\n"] {
            assert!(legacy_ct_archive_name(bad).is_err(), "{bad:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn links_in_an_archive_do_not_leave_it() {
        let dir = std::env::temp_dir().join(format!("timely-links-{}", crate::auth::random_hex(6)));
        fs::create_dir_all(dir.join("data")).unwrap();
        assert!(reject_special_files(&dir).is_ok());
        assert!(dir_inside(&dir, "data").is_some());
        std::os::unix::fs::symlink("/etc", dir.join("link")).unwrap();
        assert!(reject_special_files(&dir).is_err());
        assert!(dir_inside(&dir, "link").is_none());
        assert!(dir_inside(&dir, "missing").is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn enforces_gfs_calendar_retention() {
        let day = 86400u64;
        let base = 1_700_000_000u64;
        let items = vec![
            BackupEntry { name: "b0".into(), size_bytes: 1, modified_at: base, protected: false, notes: String::new(), sha256: None, verified_at: 0, verify_ok: None },
            BackupEntry { name: "b1".into(), size_bytes: 1, modified_at: base - 10, protected: false, notes: String::new(), sha256: None, verified_at: 0, verify_ok: None },
            BackupEntry { name: "b2".into(), size_bytes: 1, modified_at: base - day, protected: false, notes: String::new(), sha256: None, verified_at: 0, verify_ok: None },
            BackupEntry { name: "b3".into(), size_bytes: 1, modified_at: base - 10 * day, protected: false, notes: String::new(), sha256: None, verified_at: 0, verify_ok: None },
            BackupEntry { name: "b4".into(), size_bytes: 1, modified_at: base - 45 * day, protected: false, notes: String::new(), sha256: None, verified_at: 0, verify_ok: None },
        ];
        let del = select_gfs_to_delete(&items, 1, 2, 1, 1);
        assert!(del.contains(&"b1".to_string()));
        assert!(!del.contains(&"b0".to_string()));
        assert!(!del.contains(&"b2".to_string()));
    }

    #[test]
    fn evaluates_schedule_start_time_window() {
        let day0 = 1_700_000_000u64 / 86400 * 86400;
        assert!(!schedule_is_due(day0 + 3600, 0, 24, "02:00"));
        assert!(schedule_is_due(day0 + 7200, 0, 24, "02:00"));
        assert!(!schedule_is_due(day0 + 7300, day0 + 7205, 24, "02:00"));
        assert!(schedule_is_due(day0 + 86400 + 7200, day0 + 7205, 24, "02:00"));
        assert!(!schedule_is_due(day0 + 86400 + 7200, day0 + 7205, 168, "02:00"));
        assert!(schedule_is_due(day0 + 7 * 86400 + 7200, day0 + 7205, 168, "02:00"));
        assert!(schedule_is_due(day0 + 6 * 3600, day0, 6, "02:00"));
    }

    #[test]
    fn parses_pbs_repo_and_validates_jobs() {
        assert_eq!(
            parse_pbs_repo("backup@pbs!timely@10.0.0.5:datastore1"),
            Some(("backup@pbs!timely".into(), "10.0.0.5".into(), "datastore1".into()))
        );
        assert_eq!(
            parse_pbs_repo("https://pbs.lan:8007/main"),
            Some(("".into(), "pbs.lan:8007".into(), "main".into()))
        );
        assert!(parse_pbs_repo("--evil@host:ds").is_none());
        assert!(parse_pbs_repo("host:../escape").is_none());
        let bad_kind = AddPbsJobRequest {
            kind: "shell".into(), repository: Some("a@b:c".into()), namespace: None, source_repo: None,
            keep_last: None, keep_daily: None, keep_weekly: None, keep_monthly: None, interval_hours: None, enabled: None,
        };
        assert!(validate_pbs_job_req(&bad_kind).is_err());
        let bad_ns = AddPbsJobRequest {
            kind: "verify".into(), repository: Some("a@b:c".into()), namespace: Some("--flag".into()), source_repo: None,
            keep_last: None, keep_daily: None, keep_weekly: None, keep_monthly: None, interval_hours: Some(12), enabled: Some(true),
        };
        assert!(validate_pbs_job_req(&bad_ns).is_err());
        let ok = AddPbsJobRequest {
            kind: "gc".into(), repository: Some("user@pbs@10.0.0.2:ds".into()), namespace: Some("prod".into()), source_repo: None,
            keep_last: Some(5), keep_daily: Some(7), keep_weekly: None, keep_monthly: None, interval_hours: Some(0), enabled: Some(true),
        };
        let j = validate_pbs_job_req(&ok).unwrap();
        assert_eq!(j.interval_hours, 1);
    }

    #[test]
    fn rejects_tar_option_injection_and_traversal() {
        assert!(validate_archive_inner_path("--to-command=id").is_err());
        assert!(validate_archive_inner_path("-x").is_err());
        assert!(validate_archive_inner_path("../etc/passwd").is_err());
        assert!(validate_archive_inner_path("/etc/passwd").is_err());
        assert!(validate_archive_inner_path("etc\\passwd").is_err());
        assert_eq!(validate_archive_inner_path("./etc/hostname").unwrap(), "./etc/hostname");
    }
    #[test]
    fn sha256_matches_fips_vectors() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // Multi-block + padding boundary (1,000,000 x 'a', FIPS example).
        assert_eq!(
            sha256_hex(&vec![b'a'; 1_000_000]),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn verify_detects_corruption_and_persists_report() {
        let dir = std::env::temp_dir().join(format!("timely_verify_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // Real tar.gz archive so the integrity pass has something to read.
        let payload = dir.join("payload.txt");
        fs::write(&payload, b"restore-drill-marker\n").unwrap();
        let name = "vzdump-lxc-dummy-1.tar.gz";
        let st = std::process::Command::new("tar")
            .args(["-czf", &dir.join(name).to_string_lossy(), "-C", &dir.to_string_lossy(), "payload.txt"])
            .status()
            .unwrap();
        assert!(st.success());
        fs::remove_file(&payload).unwrap();

        // Legacy archive without sidecar: baseline is established.
        let rep = verify_backup_in_dir(&dir, name).unwrap();
        assert!(rep.ok, "{}", rep.error);
        assert!(rep.baseline_created);
        assert_eq!(rep.sha256.len(), 64);
        let listed = list_backups_in_dir(&dir).unwrap();
        assert_eq!(listed.len(), 1, "sidecars must not list as backups");
        assert_eq!(listed[0].verify_ok, Some(true));
        assert_eq!(listed[0].sha256.as_deref(), Some(rep.sha256.as_str()));

        // Bit-rot after baseline: verify must fail and persist the failure.
        let mut bytes = fs::read(dir.join(name)).unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0xff;
        fs::write(dir.join(name), bytes).unwrap();
        let rep2 = verify_backup_in_dir(&dir, name).unwrap();
        assert!(!rep2.ok);
        assert!(rep2.error.contains("checksum mismatch"), "{}", rep2.error);
        let listed2 = list_backups_in_dir(&dir).unwrap();
        assert_eq!(listed2[0].verify_ok, Some(false));

        // Delete removes archive + all sidecars.
        delete_backup_in_dir(&dir, name).unwrap();
        assert!(list_backups_in_dir(&dir).unwrap().is_empty());
        assert!(!dir.join(format!("{name}.sha256")).exists());
        assert!(!dir.join(format!("{name}.verify.json")).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_schedule_retries_after_backoff_not_full_interval() {
        let mut sched: BackupSchedule = serde_json::from_str(
            r#"{"id":1,"vmid":null,"interval_hours":24,"enabled":true,"last_run":1000}"#,
        )
        .unwrap();
        // Legacy schedule JSON (no status fields) still parses.
        assert_eq!(sched.last_status, "");
        let due_at = 1000 + 24 * 3600;
        assert!(schedule_should_run(due_at, &sched));
        sched.last_status = "failed".into();
        sched.last_attempt = due_at;
        // Within 1h of the failed attempt: no hammering.
        assert!(!schedule_should_run(due_at + 600, &sched));
        // After backoff: retry even though last success is a day old and
        // the next regular slot is a day away.
        assert!(schedule_should_run(due_at + 3600, &sched));
        sched.enabled = false;
        assert!(!schedule_should_run(due_at + 7200, &sched));
    }

}
