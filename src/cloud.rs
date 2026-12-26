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

impl Default for Limits {
    fn default() -> Self {
        Self { servers: 2, cores: 2, memory_mb: 2048, disk_gb: 20 }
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
    fn require_room(&self, used: &Limits, want: &NewServer, whose: &str) -> Result<(), String> {
        if used.servers >= self.servers {
            return Err(format!("The limit of {} servers for {whose} is reached", self.servers));
        }
        for (what, used, want, max) in [
            ("CPU cores", used.cores as u64, want.cores as u64, self.cores as u64),
            ("MiB of memory", used.memory_mb, want.memory_mb, self.memory_mb),
            ("GiB of disk", used.disk_gb, want.disk_gb, self.disk_gb),
        ] {
            if used.saturating_add(want) > max {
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
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub servers: Vec<Server>,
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
    #[serde(default)]
    pub limits: Limits,
    /// For all customers together. The web panel sets the limits of a customer,
    /// but not this one: a stolen key cannot use up the host.
    #[serde(default = "total")]
    pub total: Limits,
    #[serde(default)]
    pub customers: Vec<Customer>,
}

fn total() -> Limits {
    Limits { servers: 10, cores: 10, memory_mb: 10240, disk_gb: 100 }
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
            limits: Limits::default(),
            total: total(),
            customers: Vec::new(),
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
        for s in self.customers.iter_mut().flat_map(|c| &mut c.servers) {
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
        c.limits.require_room(&c.used(), want, "this customer")?;
        total.require_room(&all, want, "all customers")?;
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
        };
        c.servers.push(new.clone());
        Ok(new)
    }

    /// Servers that were being made are there now, or are dropped.
    fn settle(&mut self, which: impl Fn(&Server) -> bool, there: impl Fn(&Server) -> bool) {
        for c in &mut self.customers {
            c.servers.retain(|s| !(s.making && which(s)) || there(s));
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
        self.customer_mut(customer)?.servers.push(Server {
            kind: kind.into(),
            label: guest.name.clone(),
            id,
            cores: guest.cores,
            memory_mb: guest.memory_mb,
            disk_gb: guest.disk_gb,
            made_by_cloud: false,
            making: false,
        });
        Ok(())
    }
}

/// A guest as it is now.
pub struct Size {
    pub guest: GuestRef,
    pub name: String,
    pub cores: u32,
    pub memory_mb: u64,
    pub disk_gb: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NewServer {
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
        let password = self.password.as_deref().unwrap_or("");
        let ssh_key = self.ssh_key.as_deref().unwrap_or("").trim();
        if password.is_empty() && ssh_key.is_empty() {
            return Err("Set a password or an SSH key, or nobody can log in".into());
        }
        if !password.is_empty() && (password.len() < 8 || password.chars().any(char::is_control)) {
            return Err("Password must be at least 8 characters".into());
        }
        if ssh_key.len() > 8192 || ssh_key.chars().any(char::is_control) {
            return Err("The SSH key must be one line".into());
        }
        Ok(())
    }

    /// What the web panel cannot choose is fixed here: no privileged
    /// containers, and only the private network behind this host.
    pub fn container(&self, server: &Server, storage: &str) -> serde_json::Value {
        let mut req = serde_json::json!({
            "name": server.id, "dist": "", "release": "", "storage": storage,
            "cores": self.cores, "memory_mb": self.memory_mb, "swap_mb": 0, "disk_gb": self.disk_gb,
            "net_mode": "nat", "unprivileged": true, "nesting": true, "onboot": true,
            "password": self.password, "ssh_key": self.ssh_key, "tags": ["cloud"],
        });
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
}

pub fn save_settings(new: Settings) -> Result<(), String> {
    new.limits.check()?;
    new.total.check()?;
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
        let mut new = Customer { id: req.id.clone(), name: String::new(), suspended: false, limits: c.limits.clone(), servers: Vec::new() };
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

/// Counts the server before it is made, so that two requests at the same time
/// cannot both take what is left. Returns it and the storage for it.
pub fn reserve(customer: &str, want: &NewServer, guests: &[Size]) -> Result<(Server, String), String> {
    edit(|c| Ok((c.reserve(customer, want, guests)?, c.storage.clone())))
}

/// Hands a guest that is there to a customer.
pub fn give(customer: &str, guest: &Size) -> Result<(), String> {
    edit(|c| c.give(customer, guest))
}

/// Takes a guest from its customer. The guest itself stays.
pub fn take_back(guest: &GuestRef) -> Result<(), String> {
    edit(|c| {
        for customer in &mut c.customers {
            customer.servers.retain(|s| !s.is(guest));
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
    if load().customers.iter().flat_map(|c| &c.servers).any(|s| s.making) {
        let done = edit(|c| {
            c.settle(|_| true, |s| guests.iter().any(|g| s.is(&g.guest)));
            Ok(())
        });
        if let Err(e) = done {
            eprintln!("{CLOUD_FILE}: {e}");
        }
    }
}

/// The guest was removed, or a new one takes its ID or name. A server that is
/// just being made is that new one and stays.
pub fn forget_guest(guest: &GuestRef) -> Result<(), String> {
    if has_guest(guest) { take_back(guest) } else { Ok(()) }
}

pub fn has_guest(guest: &GuestRef) -> bool {
    load().customers.iter().flat_map(|c| &c.servers).any(|s| s.is(guest) && !s.making)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn want(label: &str, cores: u32, memory_mb: u64, disk_gb: u64) -> NewServer {
        NewServer { label: label.into(), image: "debian/trixie".into(), cores, memory_mb, disk_gb, password: Some("long enough".into()), ssh_key: None }
    }

    fn cloud() -> Cloud {
        let customer = |id: &str| Customer { id: id.into(), name: String::new(), suspended: false, limits: Limits::default(), servers: Vec::new() };
        Cloud { customers: vec![customer("ann"), customer("bob")], ..Cloud::default() }
    }

    fn size(guest: GuestRef, cores: u32, memory_mb: u64, disk_gb: u64) -> Size {
        Size { guest, name: "x".into(), cores, memory_mb, disk_gb }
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
        assert_eq!(c.customer("ann").unwrap().used(), Limits::default());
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
        let req: crate::lxc::CreateContainerRequest = serde_json::from_value(w.container(&s, "local")).unwrap();
        assert_eq!((req.unprivileged, req.net_mode.as_deref(), req.bridge), (Some(true), Some("nat"), None));
        assert_eq!((req.dist.as_str(), req.release.as_str(), req.local_template), ("debian", "trixie", None));
        let local = NewServer { image: "x.tar.zst".into(), ..w };
        assert_eq!(local.container(&s, "local")["local_template"], "x.tar.zst");
    }
}
