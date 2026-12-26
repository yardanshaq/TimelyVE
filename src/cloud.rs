//! For a public web panel (Timely Cloud) where people manage their own
//! servers without an account in this panel.
//!
//! That web panel has a key of its own, which works for nothing but this: with
//! it, it reaches the servers of its customers, and no other guest and no
//! setting of the host. How much a customer may use is checked here, not there.

use serde::{Deserialize, Serialize};
use std::fs;

use crate::forget::GuestRef;

const CLOUD_FILE: &str = "/etc/timely/cloud.json";

/// What a customer may have, over all servers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Limits {
    pub servers: u32,
    pub cores: u32,
    pub memory_mb: u64,
    pub disk_gb: u64,
}

/// What this host has, for limits that fit it.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Host {
    pub cores: u32,
    pub memory_mb: u64,
    /// Free on the disk of the host.
    pub disk_gb: u64,
}

impl Host {
    pub fn read() -> Self {
        let memory = fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let memory_kb: u64 = memory.lines().find_map(|l| l.strip_prefix("MemTotal:")?.split_whitespace().next()?.parse().ok()).unwrap_or(0);
        let mut disk: libc::statvfs = unsafe { std::mem::zeroed() };
        let read = unsafe { libc::statvfs(c"/var/lib".as_ptr(), &mut disk) } == 0;
        Self {
            cores: std::thread::available_parallelism().map_or(1, |n| n.get() as u32),
            memory_mb: memory_kb / 1024,
            disk_gb: if read { disk.f_bavail.saturating_mul(disk.f_frsize) >> 30 } else { 0 },
        }
    }

    /// For all customers together: the host keeps a part for itself.
    fn total(self) -> Limits {
        Limits { servers: 10, cores: self.cores.max(1), memory_mb: (self.memory_mb * 3 / 4 / 256 * 256).max(512), disk_gb: (self.disk_gb * 7 / 10).max(5) }
    }

    fn customer(self) -> Limits {
        let all = self.total();
        Limits { servers: 2, cores: all.cores.min(2), memory_mb: (all.memory_mb / 2 / 128 * 128).min(2048), disk_gb: (all.disk_gb / 2).clamp(3, 20) }
    }
}

impl Limits {
    const NONE: Limits = Limits { servers: 0, cores: 0, memory_mb: 0, disk_gb: 0 };

    fn plus(&self, more: &Limits) -> Limits {
        Limits {
            servers: self.servers.saturating_add(more.servers),
            cores: self.cores.saturating_add(more.cores),
            memory_mb: self.memory_mb.saturating_add(more.memory_mb),
            disk_gb: self.disk_gb.saturating_add(more.disk_gb),
        }
    }

    /// `whose` is for the message.
    fn require_room(&self, used: &Limits, want: &Limits, whose: &str) -> Result<(), String> {
        if want.servers > 0 && used.servers >= self.servers {
            return Err(format!("The limit of {} servers for {whose} is reached", self.servers));
        }
        for (what, used, want, max) in [
            ("CPU cores", used.cores as u64, want.cores as u64, self.cores as u64),
            ("MiB of memory", used.memory_mb, want.memory_mb, self.memory_mb),
            ("GiB of disk", used.disk_gb, want.disk_gb, self.disk_gb),
        ] {
            // Above the limit already, and nothing more of it: that may stay.
            if want > 0 && used.saturating_add(want) > max {
                return Err(format!("Not enough {what} left for {whose}: {} of {max} are free, {want} are needed", max.saturating_sub(used)));
            }
        }
        Ok(())
    }

    fn check(&self) -> Result<(), String> {
        if self.servers > 1000 || self.cores > 4096 || self.memory_mb > 64 << 20 || self.disk_gb > 1 << 20 {
            return Err("A limit is too high".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Server {
    /// `ct` or `vm`.
    pub kind: String,
    /// The name of the container, or the ID of the VM.
    pub id: String,
    /// What the customer calls it.
    pub label: String,
    pub cores: u32,
    pub memory_mb: u64,
    pub disk_gb: u64,
    /// Made through the web panel, which may also remove it. An administrator
    /// can hand over a guest that is there already; that one stays.
    #[serde(default)]
    pub made_by_cloud: bool,
    /// Counted already, but the guest is not there yet.
    #[serde(default)]
    pub making: bool,
    /// Counted with a new size that the guest does not have yet.
    #[serde(default)]
    pub resizing: bool,
    #[serde(default)]
    pub image: String,
    /// In the network of the customer. Empty for guests in another network.
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub backups: Vec<Backup>,
    #[serde(default)]
    pub nightly: bool,
    /// When the last nightly backup was made, and when it was tried.
    #[serde(default)]
    pub nightly_at: u64,
    #[serde(default)]
    pub nightly_tried: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Backup {
    /// The web panel never sees the name of a file.
    pub id: String,
    pub file: String,
    pub storage: String,
    pub made_at: u64,
    pub size_bytes: u64,
    pub nightly: bool,
    /// What the server ran then.
    pub image: String,
}

impl Backup {
    pub fn path(&self) -> std::path::PathBuf {
        crate::backup::backups_dir_for(Some(&self.storage)).join(&self.file)
    }

    fn delete(&self) {
        if let Err(e) = crate::backup::delete_backup_in(Some(&self.storage), &self.file) {
            eprintln!("Backup {} of a removed server: {e}", self.file);
        }
    }
}

impl Server {
    pub fn guest(&self) -> Option<GuestRef> {
        match self.kind.as_str() {
            "vm" => self.id.parse().ok().map(GuestRef::Vm),
            _ => Some(GuestRef::Ct(self.id.clone(), None)),
        }
    }

    fn is(&self, guest: &GuestRef) -> bool {
        match guest {
            GuestRef::Vm(id) => self.kind == "vm" && self.id == id.to_string(),
            GuestRef::Ct(name, _) => self.kind == "ct" && self.id == *name,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Customer {
    pub id: String,
    #[serde(default)]
    pub name: String,
    /// Cannot start or create servers.
    #[serde(default)]
    pub suspended: bool,
    #[serde(default = "for_customer")]
    pub limits: Limits,
    #[serde(default)]
    pub servers: Vec<Server>,
    /// The number of its network, once it has a server.
    #[serde(default)]
    pub net: Option<u16>,
    /// So that a request that is sent twice makes one server.
    #[serde(default)]
    requests: Vec<Request>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Request {
    id: String,
    server: String,
    job: String,
    /// The server was there. It may have been removed since.
    #[serde(default)]
    done: bool,
}

/// A server that an administrator took back. It keeps its network and address.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Kept {
    name: String,
    net: u16,
    ip: String,
}

/// The ports of this host that customers get.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PortRange {
    pub from: u16,
    pub to: u16,
}

impl Default for PortRange {
    fn default() -> Self {
        Self { from: 20000, to: 20999 }
    }
}

impl PortRange {
    fn check(&self) -> Result<(), String> {
        if self.from < 1024 || self.to < self.from {
            return Err("The ports for customers begin at 1024 or higher, and the last one is not before the first".into());
        }
        Ok(())
    }
}

impl Customer {
    pub fn used(&self) -> Limits {
        self.servers.iter().fold(Limits::NONE, |sum, s| sum.plus(&Limits { servers: 1, cores: s.cores, memory_mb: s.memory_mb, disk_gb: s.disk_gb }))
    }

    pub fn server(&self, id: &str) -> Result<&Server, String> {
        self.servers.iter().find(|s| s.id == id).ok_or_else(|| format!("Server '{id}' not found"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Cloud {
    #[serde(default)]
    pub enabled: bool,
    /// Only the hash; the key is shown once.
    #[serde(default)]
    key: String,
    /// Where new servers are stored.
    #[serde(default = "local")]
    pub storage: String,
    /// `debian/trixie`, or the file name of a local template.
    #[serde(default)]
    pub images: Vec<String>,
    /// For new customers.
    #[serde(default = "for_customer")]
    pub limits: Limits,
    /// For all customers together. The web panel sets the limits of a customer,
    /// but not this one: a stolen key cannot use up the host.
    #[serde(default = "total")]
    pub total: Limits,
    #[serde(default)]
    pub customers: Vec<Customer>,
    /// Under which name or address people reach their servers.
    #[serde(default)]
    pub public_host: String,
    #[serde(default)]
    pub ports: PortRange,
    #[serde(default)]
    kept: Vec<Kept>,
}

fn total() -> Limits {
    Host::read().total()
}

fn for_customer() -> Limits {
    Host::read().customer()
}

fn local() -> String {
    "local".into()
}

impl Default for Cloud {
    fn default() -> Self {
        Self {
            enabled: false,
            key: String::new(),
            storage: local(),
            images: vec!["debian/trixie".into(), "ubuntu/noble".into()],
            limits: for_customer(),
            total: total(),
            customers: Vec::new(),
            public_host: String::new(),
            ports: PortRange::default(),
            kept: Vec::new(),
        }
    }
}

impl Cloud {
    pub fn has_key(&self) -> bool {
        !self.key.is_empty()
    }

    pub fn customer(&self, id: &str) -> Result<&Customer, String> {
        self.customers.iter().find(|c| c.id == id).ok_or_else(|| format!("Customer '{id}' not found"))
    }

    fn customer_mut(&mut self, id: &str) -> Result<&mut Customer, String> {
        self.customers.iter_mut().find(|c| c.id == id).ok_or_else(|| format!("Customer '{id}' not found"))
    }

    fn owner_of(&self, guest: &GuestRef) -> Option<&Customer> {
        self.customers.iter().find(|c| c.servers.iter().any(|s| s.is(guest)))
    }

    /// Guests can be changed in this panel; limits count what they are now.
    fn learn_sizes(&mut self, guests: &[Size]) {
        for s in self.customers.iter_mut().flat_map(|c| &mut c.servers).filter(|s| !s.resizing) {
            if let Some(now) = guests.iter().find(|g| s.is(&g.guest)) {
                (s.cores, s.memory_mb, s.disk_gb) = (now.cores, now.memory_mb, now.disk_gb);
            }
        }
    }

    fn reserve(&mut self, customer: &str, want: &NewServer, guests: &[Size]) -> Result<Server, String> {
        want.check()?;
        if !self.images.contains(&want.image) {
            return Err(format!("The image '{}' is not offered", want.image));
        }
        self.learn_sizes(guests);
        let (total, all) = (self.total.clone(), self.customers.iter().fold(Limits::NONE, |sum, c| sum.plus(&c.used())));
        let c = self.customer_mut(customer)?;
        if c.suspended {
            return Err("This customer is suspended".into());
        }
        let more = Limits { servers: 1, cores: want.cores, memory_mb: want.memory_mb, disk_gb: want.disk_gb };
        c.limits.require_room(&c.used(), &more, "this customer")?;
        total.require_room(&all, &more, "all customers")?;
        let id = format!("{}-{}", c.id, want.label);
        let there = GuestRef::Ct(id.clone(), None);
        if c.servers.iter().any(|s| s.is(&there)) || guests.iter().any(|g| matches!(&g.guest, GuestRef::Ct(n, _) if *n == id)) {
            return Err(format!("There is already a server '{}'", want.label));
        }
        let new = Server {
            kind: "ct".into(),
            id,
            label: want.label.clone(),
            cores: want.cores,
            memory_mb: want.memory_mb,
            disk_gb: want.disk_gb,
            made_by_cloud: true,
            making: true,
            resizing: false,
            image: want.image.clone(),
            ip: String::new(),
            backups: Vec::new(),
            nightly: false,
            nightly_at: 0,
            nightly_tried: 0,
        };
        c.servers.push(new.clone());
        Ok(new)
    }

    fn nets(&self) -> Vec<u16> {
        let mut all: Vec<u16> = self.customers.iter().filter_map(|c| c.net).chain(self.kept.iter().map(|k| k.net)).collect();
        all.sort_unstable();
        all.dedup();
        all
    }

    fn addresses(&self, net: u16) -> Vec<String> {
        let servers = self.customers.iter().filter(|c| c.net == Some(net)).flat_map(|c| &c.servers).map(|s| s.ip.clone());
        servers.chain(self.kept.iter().filter(|k| k.net == net).map(|k| k.ip.clone())).filter(|ip| !ip.is_empty()).collect()
    }

    /// `free` finds a number for a customer that has no network yet.
    fn give_address(&mut self, customer: &str, server: &str, free: impl FnOnce(&[u16]) -> Result<u16, String>) -> Result<(u16, String), String> {
        let net = match self.customer(customer)?.net {
            Some(net) => net,
            None => free(&self.nets())?,
        };
        let ip = crate::cloud_net::free_address(net, &self.addresses(net))?.to_string();
        let c = self.customer_mut(customer)?;
        c.net = Some(net);
        c.servers.iter_mut().filter(|s| s.id == server).for_each(|s| s.ip = ip.clone());
        Ok((net, ip))
    }

    /// Counts a new size before the server gets it. Returns the server with it.
    fn resize(&mut self, customer: &str, server: &str, want: &NewSize, guests: &[Size]) -> Result<Server, String> {
        self.learn_sizes(guests);
        let (total, all) = (self.total.clone(), self.customers.iter().fold(Limits::NONE, |sum, c| sum.plus(&c.used())));
        let c = self.customer_mut(customer)?;
        let used = c.used();
        let limits = c.limits.clone();
        let s = c.servers.iter_mut().find(|s| s.id == server).ok_or_else(|| format!("Server '{server}' not found"))?;
        let (cores, memory_mb, disk_gb) = (want.cores.unwrap_or(s.cores), want.memory_mb.unwrap_or(s.memory_mb), want.disk_gb.unwrap_or(s.disk_gb));
        if cores < 1 || memory_mb < 128 {
            return Err("A server needs at least 1 CPU core, 128 MiB of memory and 1 GiB of disk".into());
        }
        if disk_gb < s.disk_gb {
            return Err(format!("A disk can only grow. This one has {} GiB", s.disk_gb));
        }
        let more = Limits { servers: 0, cores: cores.saturating_sub(s.cores), memory_mb: memory_mb.saturating_sub(s.memory_mb), disk_gb: disk_gb - s.disk_gb };
        limits.require_room(&used, &more, "this customer")?;
        total.require_room(&all, &more, "all customers")?;
        (s.cores, s.memory_mb, s.disk_gb, s.resizing) = (cores, memory_mb, disk_gb, true);
        Ok(s.clone())
    }

    /// The answer to a request that was sent before. One that failed counts as
    /// long as the web panel can still ask why.
    fn answered(&mut self, customer: &str, request: &str, job_known: impl Fn(&str) -> bool) -> Result<Option<(String, String)>, String> {
        let c = self.customer_mut(customer)?;
        let making: Vec<String> = c.servers.iter().filter(|s| s.making).map(|s| s.id.clone()).collect();
        c.requests.retain(|r| r.id != request || r.done || making.contains(&r.server) || job_known(&r.job));
        Ok(c.requests.iter().find(|r| r.id == request).map(|r| (r.server.clone(), r.job.clone())))
    }

    fn remember(&mut self, customer: &str, request: &str, server: &str, job: &str) -> Result<(), String> {
        let c = self.customer_mut(customer)?;
        c.requests.push(Request { id: request.into(), server: server.into(), job: job.into(), done: false });
        let old = c.requests.len().saturating_sub(100);
        c.requests.drain(..old);
        Ok(())
    }

    /// Takes a guest from its customer.
    fn take(&mut self, guest: &GuestRef) -> Option<(Option<u16>, Server)> {
        self.customers.iter_mut().find_map(|c| c.servers.iter().position(|s| s.is(guest)).map(|i| (c.net, c.servers.remove(i))))
    }

    /// Servers that were being made are there now, or are dropped.
    fn settle(&mut self, which: impl Fn(&Server) -> bool, there: impl Fn(&Server) -> bool) {
        for c in &mut self.customers {
            c.servers.retain(|s| !(s.making && which(s)) || there(s));
            let ready: Vec<String> = c.servers.iter().filter(|s| s.making && which(s)).map(|s| s.id.clone()).collect();
            c.requests.iter_mut().filter(|r| ready.contains(&r.server)).for_each(|r| r.done = true);
            c.servers.iter_mut().filter(|s| which(s)).for_each(|s| s.making = false);
        }
    }

    fn give(&mut self, customer: &str, guest: &Size) -> Result<(), String> {
        if let Some(owner) = self.owner_of(&guest.guest) {
            return Err(format!("This guest already belongs to customer '{}'", owner.id));
        }
        let (kind, id) = match &guest.guest {
            GuestRef::Vm(id) => ("vm", id.to_string()),
            GuestRef::Ct(name, _) => ("ct", name.clone()),
        };
        let ip = self.kept.iter().find(|k| kind == "ct" && k.name == id).map_or(String::new(), |k| k.ip.clone());
        let c = self.customer_mut(customer)?;
        if guest.net.is_some() && guest.net != c.net {
            return Err("This guest is in the network of another customer. Choose another network in its settings first".into());
        }
        c.servers.push(Server {
            kind: kind.into(),
            label: guest.name.clone(),
            id,
            cores: guest.cores,
            memory_mb: guest.memory_mb,
            disk_gb: guest.disk_gb,
            made_by_cloud: false,
            making: false,
            resizing: false,
            image: String::new(),
            ip,
            backups: Vec::new(),
            nightly: false,
            nightly_at: 0,
            nightly_tried: 0,
        });
        self.kept.retain(|k| kind != "ct" || k.name != id_of(&guest.guest));
        Ok(())
    }
}

fn id_of(guest: &GuestRef) -> String {
    match guest {
        GuestRef::Vm(id) => id.to_string(),
        GuestRef::Ct(name, _) => name.clone(),
    }
}

/// A guest as it is now.
pub struct Size {
    /// The network of a customer that it is in.
    pub net: Option<u16>,
    pub guest: GuestRef,
    pub name: String,
    pub cores: u32,
    pub memory_mb: u64,
    pub disk_gb: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct NewSize {
    pub cores: Option<u32>,
    pub memory_mb: Option<u64>,
    pub disk_gb: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NewServer {
    /// `ct`, or nothing.
    #[serde(default)]
    pub kind: Option<String>,
    /// The same one makes no second server.
    #[serde(default)]
    pub request_id: Option<String>,
    pub label: String,
    pub image: String,
    pub cores: u32,
    pub memory_mb: u64,
    pub disk_gb: u64,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub ssh_key: Option<String>,
}

pub const NO_VM: &str = "This works for containers only, not for virtual machines yet";

/// What a new system is entered with.
pub fn check_login(password: Option<&str>, ssh_key: Option<&str>) -> Result<(), String> {
    let (password, ssh_key) = (password.unwrap_or(""), ssh_key.unwrap_or("").trim());
    if password.is_empty() && ssh_key.is_empty() {
        return Err("Set a password or an SSH key, or nobody can log in".into());
    }
    if !password.is_empty() {
        check_password(password)?;
    }
    if !ssh_key.is_empty() {
        check_ssh_key(ssh_key)?;
    }
    Ok(())
}

pub fn check_password(password: &str) -> Result<(), String> {
    if password.chars().count() < 8 || password.len() > 256 || password.chars().any(char::is_control) {
        return Err("Password must be at least 8 characters".into());
    }
    Ok(())
}

/// One line that begins like a public key.
pub fn check_ssh_key(key: &str) -> Result<(), String> {
    if key.len() > 8192 || key.chars().any(char::is_control) {
        return Err("The SSH key must be one line".into());
    }
    let kind = key.split_whitespace().next().unwrap_or("");
    if !["ssh-", "ecdsa-", "sk-"].iter().any(|p| kind.starts_with(p)) || key.split_whitespace().count() < 2 {
        return Err("This is not a public SSH key. It begins like ssh-ed25519 AAAA…".into());
    }
    Ok(())
}

impl NewServer {
    fn check(&self) -> Result<(), String> {
        let l = &self.label;
        if l.is_empty()
            || l.len() > 30
            || !l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || l.starts_with('-')
            || l.ends_with('-')
        {
            return Err("The name of a server has 1 to 30 lowercase letters, digits or '-', and no '-' at its ends".into());
        }
        if self.cores < 1 || self.memory_mb < 128 || self.disk_gb < 1 {
            return Err("A server needs at least 1 CPU core, 128 MiB of memory and 1 GiB of disk".into());
        }
        if self.kind.as_deref().is_some_and(|k| k != "ct") {
            return Err(NO_VM.into());
        }
        if self.request_id.as_deref().is_some_and(|r| !(1..=64).contains(&r.len()) || !r.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')) {
            return Err("A request_id has 1 to 64 letters, digits or '-'".into());
        }
        check_login(self.password.as_deref(), self.ssh_key.as_deref())
    }

    /// What the web panel cannot choose is fixed here: no privileged
    /// containers, and only the network of the customer behind this host.
    pub fn container(&self, server: &Server, net: Option<u16>, storage: &str) -> serde_json::Value {
        let mut req = serde_json::json!({
            "name": server.id, "dist": "", "release": "", "storage": storage,
            "cores": self.cores, "memory_mb": self.memory_mb, "swap_mb": 0, "disk_gb": self.disk_gb,
            "net_mode": "nat", "unprivileged": true, "nesting": true, "onboot": true,
            "password": self.password, "tags": ["cloud"], "pids_max": 4096,
        });
        // Marked, so that the web panel can replace it later.
        if let Some(key) = self.ssh_key.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
            req["authorized_keys"] = crate::cloud_server::with_keys("", &[key.to_string()]).into();
        }
        if let (Some(net), Ok(ip)) = (net, server.ip.parse()) {
            req["net_mode"] = "bridge".into();
            req["bridge"] = crate::cloud_net::bridge(net).into();
            req["mac_addr"] = crate::cloud_net::mac(ip).into();
        }
        match self.image.split_once('/') {
            Some((dist, release)) => {
                req["dist"] = dist.into();
                req["release"] = release.into();
            }
            None => req["local_template"] = self.image.as_str().into(),
        }
        req
    }
}

fn valid_image(image: &str) -> bool {
    let ok = |s: &str| !s.is_empty() && !s.starts_with('.') && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b));
    image.len() <= 160 && match image.split_once('/') {
        Some((dist, release)) => ok(dist) && ok(release),
        None => ok(image),
    }
}

pub fn load() -> Cloud {
    fs::read_to_string(CLOUD_FILE).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn edit<T>(change: impl FnOnce(&mut Cloud) -> Result<T, String>) -> Result<T, String> {
    let _lock = crate::state::lock();
    let mut cloud = load();
    let out = change(&mut cloud)?;
    let _ = fs::create_dir_all("/etc/timely");
    crate::state::save_secret_json(CLOUD_FILE, &cloud)?;
    Ok(out)
}

/// Whether this is the key of the web panel, while it is switched on.
pub fn is_key(key: &str) -> bool {
    let cloud = load();
    cloud.enabled && cloud.has_key() && crate::auth::verify_secret_or_hash(key, &cloud.key)
}

/// A new key. The one before stops working.
pub fn new_key() -> Result<String, String> {
    let key = crate::auth::random_hex(32);
    edit(|c| {
        c.key = crate::auth::hash_secret_sha256(&key);
        Ok(())
    })?;
    Ok(key)
}

#[derive(Debug, Deserialize)]
pub struct Settings {
    pub enabled: bool,
    pub storage: String,
    pub images: Vec<String>,
    pub limits: Limits,
    pub total: Limits,
    /// Left out by programs that do not know them.
    #[serde(default)]
    pub public_host: Option<String>,
    #[serde(default)]
    pub ports: Option<PortRange>,
}

/// A name or an address, without port and path.
fn valid_host(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_ok()
        || host.len() <= 253 && host.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

pub fn save_settings(new: Settings) -> Result<(), String> {
    new.limits.check()?;
    new.total.check()?;
    let host = new.public_host.map(|h| h.trim().to_ascii_lowercase());
    if let Some(bad) = host.as_deref().filter(|h| !h.is_empty() && !valid_host(h)) {
        return Err(format!("'{bad}' is not a host name or an address. Write it like cloud.example.com"));
    }
    if let Some(ports) = &new.ports {
        ports.check()?;
    }
    crate::known::storage(&new.storage)?;
    let images: Vec<String> = new.images.iter().map(|i| i.trim().to_string()).filter(|i| !i.is_empty()).collect();
    if let Some(bad) = images.iter().find(|i| !valid_image(i)) {
        return Err(format!("'{bad}' is not an image. Write it like debian/trixie, or the file name of a local template"));
    }
    edit(|c| {
        c.enabled = new.enabled;
        c.storage = new.storage;
        c.images = images;
        c.limits = new.limits;
        c.total = new.total;
        c.public_host = host.unwrap_or_else(|| c.public_host.clone());
        c.ports = new.ports.unwrap_or(c.ports);
        Ok(())
    })
}

#[derive(Debug, Deserialize)]
pub struct CustomerRequest {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub suspended: Option<bool>,
    #[serde(default)]
    pub limits: Option<Limits>,
}

fn change_customer(c: &mut Customer, req: CustomerRequest) -> Result<(), String> {
    if let Some(limits) = req.limits {
        limits.check()?;
        c.limits = limits;
    }
    if let Some(name) = req.name {
        c.name = name.chars().filter(|ch| !ch.is_control()).take(80).collect::<String>().trim().to_string();
    }
    c.suspended = req.suspended.unwrap_or(c.suspended);
    Ok(())
}

pub fn add_customer(req: CustomerRequest) -> Result<(), String> {
    // No '-', which separates it from the name of the server.
    if !(2..=20).contains(&req.id.len()) || !req.id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) {
        return Err("The ID of a customer has 2 to 20 lowercase letters or digits".into());
    }
    edit(|c| {
        if c.customer(&req.id).is_ok() {
            return Err(format!("Customer '{}' exists already", req.id));
        }
        let mut new = Customer { id: req.id.clone(), name: String::new(), suspended: false, limits: c.limits.clone(), servers: Vec::new(), net: None, requests: Vec::new() };
        change_customer(&mut new, req)?;
        c.customers.push(new);
        Ok(())
    })
}

pub fn update_customer(req: CustomerRequest) -> Result<(), String> {
    edit(|c| change_customer(c.customer_mut(&req.id)?, req))
}

pub fn remove_customer(id: &str) -> Result<(), String> {
    edit(|c| {
        let n = c.customer(id)?.servers.len();
        if n > 0 {
            return Err(format!("Customer '{id}' still has {n} server(s). Remove them or take them back first"));
        }
        c.customers.retain(|c| c.id != id);
        Ok(())
    })
}

pub enum Reserved {
    /// To be made now, in this network and on this storage.
    New { server: Server, net: u16, storage: String },
    /// The request was sent before: the server and its job.
    Before(String, String),
}

/// Counts the server before it is made, so that two requests at the same time
/// cannot both take what is left.
pub fn reserve(customer: &str, want: &NewServer, guests: &[Size], job: &str, job_known: impl Fn(&str) -> bool) -> Result<Reserved, String> {
    edit(|c| {
        if let Some(id) = &want.request_id {
            if let Some((server, job)) = c.answered(customer, id, job_known)? {
                return Ok(Reserved::Before(server, job));
            }
        }
        let mut server = c.reserve(customer, want, guests)?;
        let (net, ip) = c.give_address(customer, &server.id, crate::cloud_net::free_number)?;
        server.ip = ip;
        if let Some(id) = &want.request_id {
            c.remember(customer, id, &server.id, job)?;
        }
        Ok(Reserved::New { server, net, storage: c.storage.clone() })
    })
}

/// The server of a request could not be prepared: neither counts any more, and
/// the request can be sent again.
pub fn give_up(customer: &str, server: &str) -> Result<(), String> {
    edit(|c| {
        let c = c.customer_mut(customer)?;
        c.servers.retain(|s| !(s.id == server && s.making));
        c.requests.retain(|r| r.server != server || r.done);
        Ok(())
    })
}

/// Counts a new size. [`resized`] has to follow, whatever comes of it.
pub fn resize(customer: &str, server: &str, want: &NewSize, guests: &[Size]) -> Result<Server, String> {
    edit(|c| c.resize(customer, server, want, guests))
}

/// The server has the size that `guests` says.
pub fn resized(server: &str, guests: &[Size]) -> Result<(), String> {
    edit(|c| {
        c.customers.iter_mut().flat_map(|c| &mut c.servers).filter(|s| s.id == server).for_each(|s| s.resizing = false);
        c.learn_sizes(guests);
        Ok(())
    })
}

/// Change what is remembered about a server, if this customer still has it.
pub fn edit_server<T>(customer: &str, server: &str, change: impl FnOnce(&mut Server) -> Result<T, String>) -> Result<T, String> {
    edit(|c| change(c.customer_mut(customer)?.servers.iter_mut().find(|s| s.id == server).ok_or_else(|| format!("Server '{server}' not found"))?))
}

/// Numbers of all networks that customers have.
pub fn networks() -> Vec<u16> {
    load().nets()
}

/// Addresses that are given out in a network.
pub fn addresses(net: u16) -> Vec<String> {
    load().addresses(net)
}

/// Stands for the key without telling it, to notice a new one.
pub fn key_mark() -> Option<String> {
    let cloud = load();
    (cloud.enabled && cloud.has_key()).then_some(cloud.key)
}

/// Hands a guest that is there to a customer.
pub fn give(customer: &str, guest: &Size) -> Result<(), String> {
    edit(|c| c.give(customer, guest))
}

/// Takes a guest from its customer. The guest itself stays, with its address
/// and its backups.
pub fn take_back(guest: &GuestRef) -> Result<(), String> {
    edit(|c| {
        if let Some((Some(net), s)) = c.take(guest).filter(|(_, s)| !s.ip.is_empty() && !s.making) {
            c.kept.push(Kept { name: s.id, net, ip: s.ip });
        }
        Ok(())
    })
}

/// The guest of a reserved server is there now, or could not be made.
pub fn made(guest: &GuestRef, ok: bool) -> Result<(), String> {
    if !ok {
        return take_back(guest);
    }
    edit(|c| {
        c.settle(|s| s.is(guest), |_| true);
        Ok(())
    })
}

/// At the start of the daemon: nothing is being made any more.
pub fn after_restart(guests: &[Size]) {
    let servers = |c: &Cloud| c.customers.iter().flat_map(|c| c.servers.clone()).collect::<Vec<_>>();
    let before = servers(&load());
    if !before.iter().any(|s| s.making || s.resizing) {
        return;
    }
    let done = edit(|c| {
        c.settle(|_| true, |s| guests.iter().any(|g| s.is(&g.guest)));
        c.customers.iter_mut().flat_map(|c| &mut c.servers).for_each(|s| s.resizing = false);
        c.learn_sizes(guests);
        Ok(servers(c))
    });
    match done {
        // The next server gets the address, and must not get the port with it.
        Ok(left) => {
            for s in before.iter().filter(|s| !left.iter().any(|l| l.id == s.id && l.kind == s.kind)) {
                crate::nat::delete_rules_for_guest(&s.id, &s.ip);
            }
        }
        Err(e) => eprintln!("{CLOUD_FILE}: {e}"),
    }
}

/// The guest was removed, or a new one takes its ID or name. A server that is
/// just being made is that new one and stays. Its backups go with it.
pub fn forget_guest(guest: &GuestRef) -> Result<(), String> {
    if !has_guest(guest) {
        return Ok(());
    }
    let gone = edit(|c| {
        c.kept.retain(|k| !matches!(guest, GuestRef::Ct(name, _) if *name == k.name));
        Ok(c.take(guest))
    })?;
    gone.iter().flat_map(|(_, s)| &s.backups).for_each(Backup::delete);
    Ok(())
}

pub fn has_guest(guest: &GuestRef) -> bool {
    let cloud = load();
    cloud.customers.iter().flat_map(|c| &c.servers).any(|s| s.is(guest) && !s.making) || cloud.kept.iter().any(|k| matches!(guest, GuestRef::Ct(name, _) if *name == k.name))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits { servers: 2, cores: 2, memory_mb: 2048, disk_gb: 20 };

    fn want(label: &str, cores: u32, memory_mb: u64, disk_gb: u64) -> NewServer {
        NewServer { kind: None, request_id: None, label: label.into(), image: "debian/trixie".into(), cores, memory_mb, disk_gb, password: Some("long enough".into()), ssh_key: None }
    }

    fn cloud() -> Cloud {
        let customer = |id: &str| Customer { id: id.into(), name: String::new(), suspended: false, limits: LIMITS, servers: Vec::new(), net: None, requests: Vec::new() };
        let total = Limits { servers: 10, cores: 10, memory_mb: 10240, disk_gb: 100 };
        Cloud { total, limits: LIMITS,  customers: vec![customer("ann"), customer("bob")], ..Cloud::default() }
    }

    fn size(guest: GuestRef, cores: u32, memory_mb: u64, disk_gb: u64) -> Size {
        Size { net: None, guest, name: "x".into(), cores, memory_mb, disk_gb }
    }

    #[test]
    fn limits_count_all_servers() {
        let mut c = cloud();
        c.reserve("ann", &want("a", 1, 1024, 10), &[]).unwrap();
        for (w, why) in [(want("b", 2, 512, 5), "CPU"), (want("b", 1, 1025, 5), "memory"), (want("b", 1, 1024, 11), "disk")] {
            let e = c.reserve("ann", &w, &[]).unwrap_err();
            assert!(e.contains(why), "{e}");
        }
        // Exactly what is left.
        c.reserve("ann", &want("b", 1, 1024, 10), &[]).unwrap();
        assert!(c.reserve("ann", &want("c", 1, 128, 1), &[]).unwrap_err().contains("limit of 2 servers"));
        // Another customer has limits of their own.
        assert_eq!(c.reserve("bob", &want("a", 2, 2048, 20), &[]).unwrap().id, "bob-a");
        assert_eq!(c.customer("ann").unwrap().used(), LIMITS);
    }

    #[test]
    fn all_customers_share_what_the_host_gives() {
        let mut c = cloud();
        c.total = Limits { servers: 9, cores: 3, memory_mb: 9000, disk_gb: 900 };
        c.reserve("ann", &want("a", 2, 512, 5), &[]).unwrap();
        // The web panel can raise this, and gets no further with it.
        c.customer_mut("bob").unwrap().limits = Limits { servers: 1000, cores: 4096, memory_mb: 1 << 20, disk_gb: 1 << 20 };
        assert!(c.reserve("bob", &want("a", 2, 512, 5), &[]).unwrap_err().contains("all customers"));
        c.reserve("bob", &want("a", 1, 512, 5), &[]).unwrap();
    }

    #[test]
    fn huge_numbers_do_not_wrap_around() {
        let mut c = cloud();
        c.reserve("ann", &want("a", 1, 1024, 10), &[]).unwrap();
        assert!(c.reserve("ann", &want("b", u32::MAX, u64::MAX, u64::MAX), &[]).is_err());
        assert!(c.reserve("ann", &want("b", 1, u64::MAX, 1), &[]).is_err());
    }

    #[test]
    fn what_the_administrator_changed_counts() {
        let mut c = cloud();
        c.reserve("ann", &want("a", 1, 512, 5), &[]).unwrap();
        let bigger = [size(GuestRef::Ct("ann-a".into(), Some(101)), 1, 2048, 5)];
        assert!(c.reserve("ann", &want("b", 1, 512, 5), &bigger).unwrap_err().contains("memory"));
    }

    #[test]
    fn names_images_and_logins_are_checked() {
        let mut c = cloud();
        for bad in ["", "-a", "a-", "A", "a_b", "a b", "../x", "ä", &"a".repeat(31)] {
            assert!(c.reserve("ann", &want(bad, 1, 512, 5), &[]).is_err(), "{bad}");
        }
        assert!(c.reserve("ann", &NewServer { image: "debian/sid".into(), ..want("a", 1, 512, 5) }, &[]).unwrap_err().contains("not offered"));
        assert!(c.reserve("ann", &NewServer { password: None, ..want("a", 1, 512, 5) }, &[]).is_err());
        assert!(c.reserve("ann", &NewServer { password: Some("root:x\nbob:y".into()), ..want("a", 1, 512, 5) }, &[]).is_err());
        assert!(c.reserve("ann", &NewServer { ssh_key: Some("ssh-ed25519 A\nssh-ed25519 B".into()), ..want("a", 1, 512, 5) }, &[]).is_err());
        let mine = [size(GuestRef::Ct("ann-a".into(), Some(101)), 1, 512, 5)];
        assert!(c.reserve("ann", &want("a", 1, 512, 5), &mine).unwrap_err().contains("already"), "a guest of the administrator");
        assert!(c.reserve("eve", &want("a", 1, 512, 5), &[]).is_err());
        for (image, ok) in [("debian/trixie", true), ("my_app-1.0.tar.zst", true), ("../x", false), ("a/../b", false), ("a/b/c", false), ("", false), (".x", false)] {
            assert_eq!(valid_image(image), ok, "{image}");
        }
    }

    #[test]
    fn a_suspended_customer_gets_nothing_new() {
        let mut c = cloud();
        c.customer_mut("ann").unwrap().suspended = true;
        assert!(c.reserve("ann", &want("a", 1, 512, 5), &[]).unwrap_err().contains("suspended"));
    }

    #[test]
    fn a_server_that_was_never_finished_is_dropped() {
        let mut c = cloud();
        c.reserve("ann", &want("a", 1, 512, 5), &[]).unwrap();
        c.reserve("ann", &want("b", 1, 512, 5), &[]).unwrap();
        c.settle(|_| true, |s| s.id == "ann-b");
        let left = &c.customer("ann").unwrap().servers;
        assert_eq!(left.iter().map(|s| (s.id.as_str(), s.making)).collect::<Vec<_>>(), [("ann-b", false)]);
        // A finished one stays, also when its guest is gone for now.
        c.settle(|_| true, |_| false);
        assert_eq!(c.customer("ann").unwrap().servers.len(), 1);
    }

    #[test]
    fn a_guest_has_one_owner() {
        let mut c = cloud();
        let vm = size(GuestRef::Vm(100), 4, 8192, 100);
        c.give("ann", &vm).unwrap();
        assert!(c.give("bob", &vm).unwrap_err().contains("ann"));
        assert!(!c.customer("ann").unwrap().server("100").unwrap().made_by_cloud);
        assert!(c.customer("bob").unwrap().server("100").is_err());
        // More than the limits, because an administrator said so. Nothing fits beside it.
        assert!(c.reserve("ann", &want("a", 1, 512, 5), &[]).is_err());
    }

    #[test]
    fn a_new_server_is_unprivileged_and_behind_the_host() {
        let w = want("a", 1, 512, 5);
        let s = cloud().reserve("ann", &w, &[]).unwrap();
        let req: crate::lxc::CreateContainerRequest = serde_json::from_value(w.container(&s, None, "local")).unwrap();
        assert_eq!((req.unprivileged, req.net_mode.as_deref(), req.bridge), (Some(true), Some("nat"), None));
        assert_eq!((req.dist.as_str(), req.release.as_str(), req.local_template), ("debian", "trixie", None));
        let local = NewServer { image: "x.tar.zst".into(), ..w };
        assert_eq!(local.container(&s, None, "local")["local_template"], "x.tar.zst");
    }

    #[test]
    fn a_customer_has_a_network_and_servers_have_addresses() {
        let mut c = cloud();
        for label in ["a", "b"] {
            c.reserve("ann", &want(label, 1, 512, 5), &[]).unwrap();
            c.give_address("ann", &format!("ann-{label}"), |used| { assert!(used.is_empty()); Ok(1) }).unwrap();
        }
        assert_eq!(c.addresses(1), ["10.201.1.10", "10.201.1.11"]);
        c.reserve("bob", &want("a", 1, 512, 5), &[]).unwrap();
        assert_eq!(c.give_address("bob", "bob-a", |used| { assert_eq!(used, [1]); Ok(2) }).unwrap(), (2, "10.201.2.10".into()));
        let s = c.customer("bob").unwrap().server("bob-a").unwrap().clone();
        let req: crate::lxc::CreateContainerRequest = serde_json::from_value(want("a", 1, 512, 5).container(&s, Some(2), "local")).unwrap();
        assert_eq!((req.net_mode.as_deref(), req.bridge.as_deref(), req.mac_addr.as_deref()), (Some("bridge"), Some("tcloud2"), Some("52:54:C1:C9:02:0A")));
        // Handed to somebody else, a guest would be in the network of the first.
        let mut guest = size(GuestRef::Ct("x".into(), Some(105)), 1, 512, 5);
        guest.net = Some(2);
        assert!(c.give("ann", &guest).unwrap_err().contains("another customer"));
        c.give("bob", &guest).unwrap();
    }

    #[test]
    fn a_new_size_counts_before_the_server_has_it() {
        let mut c = cloud();
        c.reserve("ann", &want("a", 1, 512, 5), &[]).unwrap();
        c.reserve("ann", &want("b", 1, 512, 5), &[]).unwrap();
        let now = [size(GuestRef::Ct("ann-a".into(), Some(101)), 1, 512, 5), size(GuestRef::Ct("ann-b".into(), Some(102)), 1, 512, 5)];
        let to = |cores, memory_mb, disk_gb| NewSize { cores, memory_mb, disk_gb };
        assert!(c.resize("ann", "ann-a", &to(Some(2), None, None), &now).unwrap_err().contains("CPU"));
        assert!(c.resize("ann", "ann-a", &to(None, None, Some(4)), &now).unwrap_err().contains("only grow"));
        assert!(c.resize("ann", "ann-a", &to(Some(0), None, None), &now).is_err());
        assert!(c.resize("bob", "ann-a", &to(None, None, None), &now).unwrap_err().ends_with("not found"));
        let s = c.resize("ann", "ann-a", &to(None, Some(1536), Some(15)), &now).unwrap();
        assert_eq!((s.cores, s.memory_mb, s.disk_gb), (1, 1536, 15));
        // Another request at this moment sees it, although the guest is still small.
        assert!(c.resize("ann", "ann-b", &to(None, Some(513), None), &now).unwrap_err().contains("memory"));
        // Less than before is always possible, also above a limit that was lowered.
        c.customer_mut("ann").unwrap().limits.memory_mb = 256;
        c.resize("ann", "ann-b", &to(None, Some(256), None), &now).unwrap();
        c.total.disk_gb = 20;
        assert!(c.resize("ann", "ann-b", &to(None, None, Some(6)), &now).is_err());
    }

    #[test]
    fn a_request_that_is_sent_twice_makes_one_server() {
        let mut c = cloud();
        assert_eq!(c.answered("ann", "r1", |_| true).unwrap(), None);
        c.reserve("ann", &want("a", 1, 512, 5), &[]).unwrap();
        c.remember("ann", "r1", "ann-a", "cj1").unwrap();
        let first = Some(("ann-a".to_string(), "cj1".to_string()));
        assert_eq!(c.answered("ann", "r1", |_| false).unwrap(), first, "still being made");
        assert_eq!(c.answered("bob", "r1", |_| true).unwrap(), None);
        // Removed later: a request that comes late does not bring it back.
        c.settle(|_| true, |_| true);
        c.take(&GuestRef::Ct("ann-a".into(), None));
        assert_eq!(c.answered("ann", "r1", |_| false).unwrap(), first);
        // One that failed can be repeated when nobody can ask about it any more.
        c.remember("ann", "r2", "ann-b", "cj2").unwrap();
        assert!(c.answered("ann", "r2", |_| true).unwrap().is_some());
        assert_eq!(c.answered("ann", "r2", |_| false).unwrap(), None);
        for bad in ["", "a b", "x/y", &"a".repeat(65)] {
            assert!(NewServer { request_id: Some(bad.into()), ..want("a", 1, 512, 5) }.check().is_err(), "{bad}");
        }
        assert_eq!(NewServer { kind: Some("vm".into()), ..want("a", 1, 512, 5) }.check().unwrap_err(), NO_VM);
    }

    #[test]
    fn limits_fit_the_host() {
        let small = Host { cores: 2, memory_mb: 3800, disk_gb: 40 };
        assert_eq!(small.total(), Limits { servers: 10, cores: 2, memory_mb: 2816, disk_gb: 28 });
        assert_eq!(small.customer(), Limits { servers: 2, cores: 2, memory_mb: 1408, disk_gb: 14 });
        let large = Host { cores: 64, memory_mb: 256_000, disk_gb: 4000 };
        assert_eq!(large.customer(), LIMITS);
        let tiny = Host { cores: 1, memory_mb: 0, disk_gb: 0 };
        assert!(tiny.customer().memory_mb >= 128 && tiny.total().disk_gb >= tiny.customer().disk_gb);
        // What was saved stays, and files of 1.1.0 are read.
        let old: Cloud = serde_json::from_str(r#"{"enabled":true,"key":"x","storage":"local","images":[],"limits":{"servers":1,"cores":9,"memory_mb":9,"disk_gb":9},"total":{"servers":10,"cores":10,"memory_mb":10240,"disk_gb":100},"customers":[{"id":"ann","name":"","suspended":false,"limits":{"servers":1,"cores":1,"memory_mb":1,"disk_gb":1},"servers":[{"kind":"ct","id":"ann-a","label":"a","cores":1,"memory_mb":1,"disk_gb":1,"made_by_cloud":true,"making":false}]}]}"#).unwrap();
        assert_eq!((old.total.cores, old.limits.cores, old.ports), (10, 9, PortRange { from: 20000, to: 20999 }));
        assert!(old.nets().is_empty() && old.customers[0].servers[0].ip.is_empty());
    }

    #[test]
    fn hosts_ports_and_keys_are_checked() {
        for (host, ok) in [("cloud.example.com", true), ("203.0.113.5", true), ("2001:db8::1", true), ("https://x", false), ("a b", false), ("x:22", false), ("-a.b", false), ("a..b", false)] {
            assert_eq!(valid_host(host), ok, "{host}");
        }
        for (from, to, ok) in [(20000, 20999, true), (80, 90, false), (3000, 2000, false), (5000, 5000, true)] {
            assert_eq!(PortRange { from, to }.check().is_ok(), ok, "{from}");
        }
        for (key, ok) in [("ssh-ed25519 AAAA me", true), ("ssh-ed25519", false), ("command=\"x\" ssh-rsa A", false), ("ssh-rsa A\nssh-rsa B", false)] {
            assert_eq!(check_ssh_key(key).is_ok(), ok, "{key}");
        }
        assert!(check_password("a:b#c d$e").is_ok() && check_password("short").is_err() && check_password("long enough\nroot2:x").is_err());
    }
}
