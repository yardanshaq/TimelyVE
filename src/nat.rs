//! NAT gateway mini control panel backend.
//!
//! Port-forwarding logic adapted from the Timely port-allocation design:
//! anti-collision public port allocation (check listening sockets, existing
//! NAT rules, and our own DB), Timely ranges (normal 1000-2500, Minecraft
//! Java 10000-10500, Bedrock UDP 10501-10600), DNAT + FORWARD accept +
//! MASQUERADE. SSH gets a 2201-style sequential allocation.
//!
//! Managed rules persist in /etc/timely/nat-gateway.json and are re-applied
//! by the daemon on startup, so they survive reboot. Pre-existing DNAT rules
//! not created here (e.g. Batam shaq-guest-fw 2201/80/443/8080/3000) are
//! shown as "external" and never modified.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::process::Command;

const CONFIG_FILE: &str = "/etc/timely/nat-gateway.json";
const COMMENT_PREFIX: &str = "timely-nat:";
/// Ports that must never be forwarded (panel itself).
const RESERVED_PORTS: [u16; 1] = [8006];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NatRule {
    pub id: String,
    #[serde(default)]
    pub guest_kind: String, // ct | vm | manual
    #[serde(default)]
    pub guest_name: String,
    pub guest_ip: String,
    pub public_port: u16,
    pub guest_port: u16,
    #[serde(default = "default_proto")]
    pub proto: String, // tcp | udp
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub label: String,
    /// `ssh` or `port`: made through Timely Cloud for the server of a customer.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cloud: String,
    /// managed (ours, in config) | external (pre-existing host DNAT)
    #[serde(default = "default_source")]
    pub source: String,
    /// live iptables state: active | inactive | external
    #[serde(default)]
    pub status: String,
    /// guest no longer exists (IP/name not among current guests)
    #[serde(default)]
    pub orphan: bool,
}

fn default_proto() -> String { "tcp".into() }
fn default_true() -> bool { true }
fn default_source() -> String { "managed".into() }

#[derive(Debug, Clone, Deserialize)]
pub struct AddNatRuleRequest {
    #[serde(default)]
    pub guest_kind: String,
    #[serde(default)]
    pub guest_name: String,
    pub guest_ip: String,
    /// 0 or absent = auto-allocate (Timely ranges / 2201-style for SSH)
    #[serde(default)]
    pub public_port: u16,
    pub guest_port: u16,
    #[serde(default = "default_proto")]
    pub proto: String,
    #[serde(default)]
    pub label: String,
    /// Set by the panel only.
    #[serde(skip)]
    pub cloud: Option<(String, crate::cloud::PortRange)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NatGuest {
    pub kind: String,
    pub name: String,
    pub id: u32,
    pub state: String,
    pub ipv4: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct NatOverview {
    pub wan_ipv4: String,
    pub public_ipv4: String,
    pub ipv4_cgnat: bool,
    pub iface: String,
    pub ip_forward: bool,
    pub rules: Vec<NatRule>,
    pub guests: Vec<NatGuest>,
}

fn load_rules() -> Vec<NatRule> {
    fs::read_to_string(CONFIG_FILE)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_rules(rules: &[NatRule]) -> Result<(), String> {
    crate::state::save_secret_json(CONFIG_FILE, &rules.to_vec())
}

fn run(cmd: &str, args: &[&str]) -> (bool, String) {
    match Command::new(cmd).args(args).output() {
        Ok(o) => (
            o.status.success(),
            format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)),
        ),
        Err(e) => (false, e.to_string()),
    }
}

fn iptables_bin() -> &'static str {
    if run("iptables", &["-t", "nat", "-S", "PREROUTING"]).0 {
        "iptables"
    } else {
        "iptables-legacy"
    }
}

pub fn is_private_ipv4(ip: &str) -> bool {
    let p: Vec<u8> = ip.split('.').filter_map(|x| x.parse().ok()).collect();
    if p.len() != 4 || ip.split('.').count() != 4 {
        return false;
    }
    p[0] == 10 || (p[0] == 172 && (16..=31).contains(&p[1])) || (p[0] == 192 && p[1] == 168)
}

/// Parse live DNAT rules from iptables: (proto, public_port, guest_ip, guest_port, comment)
fn live_dnat() -> Vec<(String, u16, String, u16, String)> {
    let mut out = Vec::new();
    for bin in ["iptables", "iptables-legacy"] {
        let (ok, text) = run(bin, &["-t", "nat", "-S", "PREROUTING"]);
        if !ok {
            continue;
        }
        for line in text.lines() {
            if !line.contains("DNAT") {
                continue;
            }
            let toks: Vec<&str> = line.split_whitespace().collect();
            let get = |flag: &str| toks.windows(2).find(|w| w[0] == flag).map(|w| w[1].to_string());
            let proto = get("-p").unwrap_or_else(|| "tcp".into());
            let dport: u16 = get("--dport").and_then(|v| v.parse().ok()).unwrap_or(0);
            let dest = get("--to-destination").unwrap_or_default();
            let comment = get("--comment").unwrap_or_default().trim_matches('"').to_string();
            if dport == 0 {
                continue;
            }
            let (gip, gport) = match dest.rsplit_once(':') {
                Some((ip, port)) => (ip.to_string(), port.parse().unwrap_or(dport)),
                None => (dest.clone(), dport),
            };
            let entry = (proto, dport, gip, gport, comment);
            if !out.contains(&entry) {
                out.push(entry);
            }
        }
        if !out.is_empty() {
            break;
        }
    }
    out
}

/// Listening host ports (tcp+udp) via ss, Timely anti-collision check.
fn listening_ports() -> HashSet<(String, u16)> {
    let mut set = HashSet::new();
    let (ok, text) = run("ss", &["-lntu"]);
    if !ok {
        return set;
    }
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 5 {
            continue;
        }
        let proto = if cols[0].starts_with("udp") { "udp" } else { "tcp" };
        if let Some(port) = cols[4].rsplit(':').next().and_then(|p| p.parse::<u16>().ok()) {
            set.insert((proto.into(), port));
        }
    }
    set
}

fn detect_iface() -> String {
    let (_, text) = run("ip", &["route", "show", "default"]);
    for line in text.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if let Some(i) = toks.iter().position(|t| *t == "dev") {
            if let Some(dev) = toks.get(i + 1) {
                return dev.to_string();
            }
        }
    }
    String::new()
}

fn ip_forward_enabled() -> bool {
    fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
        .map(|s| s.trim() == "1")
        .unwrap_or(false)
}

fn ensure_ip_forward() {
    if !ip_forward_enabled() {
        let _ = fs::write("/proc/sys/net/ipv4/ip_forward", "1");
        let _ = fs::write("/etc/sysctl.d/99-timely-nat.conf", "net.ipv4.ip_forward=1\n");
    }
}

/// Timely allocation ranges; SSH is 2201-style sequential.
fn alloc_range(guest_port: u16, proto: &str) -> (u16, u16) {
    // Native Timely ranges: normal targets (incl. SSH) random free
    // 1000-2500, Minecraft Java 10000-10500, Bedrock UDP 10501-10600.
    match (guest_port, proto) {
        (25565, _) => (10000, 10500),
        (19132, "udp") => (10501, 10600),
        _ => (1000, 2500),
    }
}

/// Full Timely target set (normal app ports + Minecraft Java + Bedrock).
pub const TIMELY_PORT_TARGETS: &[(u16, &str)] = &[
    (22, "tcp"), (3000, "tcp"), (3300, "tcp"), (4000, "tcp"), (5000, "tcp"),
    (5173, "tcp"), (5432, "tcp"), (6379, "tcp"), (8000, "tcp"), (8080, "tcp"),
    (8800, "tcp"), (8888, "tcp"), (3030, "tcp"), (25565, "tcp"), (19132, "udp"),
];

/// Legacy Timely allocation DB (/etc/portsetup.db):
/// public_ip,public_port,guest_ip,guest_port,iface per line.
fn legacy_allocations() -> Vec<(u16, String, u16)> {
    let mut out = Vec::new();
    if let Ok(text) = fs::read_to_string("/etc/portsetup.db") {
        for line in text.lines() {
            let f: Vec<&str> = line.trim().split(',').collect();
            if f.len() >= 4 {
                if let (Ok(pp), Ok(gp)) = (f[1].parse::<u16>(), f[3].parse::<u16>()) {
                    out.push((pp, f[2].to_string(), gp));
                }
            }
        }
    }
    out
}

fn port_taken(proto: &str, port: u16, rules: &[NatRule], live: &[(String, u16, String, u16, String)], listening: &HashSet<(String, u16)>) -> bool {
    RESERVED_PORTS.contains(&port)
        || listening.contains(&(proto.into(), port))
        || rules.iter().any(|r| r.proto == proto && r.public_port == port)
        || live.iter().any(|(p, d, ..)| p == proto && *d == port)
        || legacy_allocations().iter().any(|(pp, ..)| *pp == port)
}

fn allocate_port(req: &AddNatRuleRequest, rules: &[NatRule]) -> Result<u16, String> {
    let (start, end) = req.cloud.as_ref().map_or_else(|| alloc_range(req.guest_port, &req.proto), |(_, ports)| (ports.from, ports.to));
    let live = live_dnat();
    let listening = listening_ports();
    // Deterministic pseudo-random start (Timely used RANDOM) so repeated
    // guests spread across the range instead of clustering at the bottom.
    let seed = req.guest_ip.bytes().fold(0u32, |a, b| a.wrapping_mul(31).wrapping_add(b as u32))
        ^ (req.guest_port as u32).wrapping_mul(2654435761);
    let span = u32::from(end - start) + 1;
    for i in 0..span {
        let port = start + ((seed.wrapping_add(i)) % span) as u16;
        if !port_taken(&req.proto, port, rules, &live, &listening) {
            return Ok(port);
        }
    }
    if req.cloud.is_some() {
        return Err(format!("No port is free any more. An administrator can allow more than {start} to {end} under Timely Cloud"));
    }
    Err(format!("no free public port in range {start}-{end} for {}/{}", req.guest_port, req.proto))
}

/// What people reach a server of a customer by.
pub fn cloud_rules() -> Vec<NatRule> {
    load_rules().into_iter().filter(|r| r.enabled && !r.cloud.is_empty()).collect()
}

/// Ports a customer may open for one server, besides SSH.
const CLOUD_PORTS: usize = 10;

/// Open a port of the server of a customer. Which one of this host it gets is
/// decided here.
pub fn add_cloud_rule(server: &str, ip: &str, port: u16, proto: &str, label: &str, ports: crate::cloud::PortRange) -> Result<NatRule, String> {
    let _lock = crate::state::lock();
    let kind = if label.is_empty() && port == 22 && proto == "tcp" { "ssh" } else { "port" };
    let own: Vec<NatRule> = load_rules().into_iter().filter(|r| r.guest_name == server && r.guest_ip == ip).collect();
    if let Some(there) = own.iter().find(|r| r.guest_port == port && r.proto == proto) {
        return Err(format!("Port {port}/{proto} is open already, as port {}", there.public_port));
    }
    if kind == "port" && own.iter().filter(|r| r.cloud == "port").count() >= CLOUD_PORTS {
        return Err(format!("A server can have {CLOUD_PORTS} open ports"));
    }
    add_rule(&AddNatRuleRequest {
        guest_kind: "ct".into(),
        guest_name: server.into(),
        guest_ip: ip.into(),
        public_port: 0,
        guest_port: port,
        proto: proto.into(),
        label: label.into(),
        cloud: Some((kind.into(), ports)),
    })
}

/// Close a port again, if it is one of this server.
pub fn remove_cloud_rule(server: &str, id: &str) -> Result<(), String> {
    let _lock = crate::state::lock();
    if !load_rules().iter().any(|r| r.id == id && r.guest_name == server && r.cloud == "port") {
        return Err(format!("Port '{id}' not found"));
    }
    delete_rule(id)
}

fn validate(req: &AddNatRuleRequest, rules: &[NatRule]) -> Result<u16, String> {
    if !is_private_ipv4(&req.guest_ip) {
        return Err(format!("guest IP {} is not a private IPv4 address", req.guest_ip));
    }
    if req.guest_port == 0 {
        return Err("guest port required".into());
    }
    if req.proto != "tcp" && req.proto != "udp" {
        return Err("proto must be tcp or udp".into());
    }
    if req.public_port == 0 {
        return allocate_port(req, rules);
    }
    if RESERVED_PORTS.contains(&req.public_port) {
        return Err(format!("public port {} is reserved for the TimelyVE panel", req.public_port));
    }
    let live = live_dnat();
    let listening = listening_ports();
    if listening.contains(&(req.proto.clone(), req.public_port)) {
        return Err(format!("public port {}/{} is already used by a host service", req.public_port, req.proto));
    }
    if rules.iter().any(|r| r.proto == req.proto && r.public_port == req.public_port) {
        return Err(format!("public port {}/{} already forwarded by another NAT rule", req.public_port, req.proto));
    }
    if live.iter().any(|(p, d, ..)| p == &req.proto && *d == req.public_port) {
        return Err(format!("public port {}/{} already has a DNAT rule on this host", req.public_port, req.proto));
    }
    Ok(req.public_port)
}

fn rule_args(rule: &NatRule, iface: &str) -> Vec<Vec<String>> {
    let dest = format!("{}:{}", rule.guest_ip, rule.guest_port);
    let comment = format!("{COMMENT_PREFIX}{}", rule.id);
    let mut dnat = vec!["-t".into(), "nat".into(), "PREROUTING".into()];
    if !iface.is_empty() {
        dnat.push("-i".into());
        dnat.push(iface.into());
    }
    dnat.extend([
        "-p".into(), rule.proto.clone(),
        "--dport".into(), rule.public_port.to_string(),
        "-m".into(), "comment".into(), "--comment".into(), comment,
        "-j".into(), "DNAT".into(), "--to-destination".into(), dest,
    ]);
    vec![
        dnat,
        vec!["FORWARD".into(), "-p".into(), rule.proto.clone(), "-d".into(), rule.guest_ip.clone(),
             "--dport".into(), rule.guest_port.to_string(), "-j".into(), "ACCEPT".into()],
        vec!["FORWARD".into(), "-p".into(), rule.proto.clone(), "-s".into(), rule.guest_ip.clone(),
             "--sport".into(), rule.guest_port.to_string(), "-j".into(), "ACCEPT".into()],
    ]
}

fn apply_rule(rule: &NatRule) -> Result<(), String> {
    ensure_ip_forward();
    let bin = iptables_bin();
    let iface = detect_iface();
    for args in rule_args(rule, &iface) {
        let check: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        let mut check_args = check.clone();
        // insert -C after table selection: [ -t nat ] CHAIN ...
        let pos = if check_args.first() == Some(&"-t") { 2 } else { 0 };
        check_args.insert(pos, "-C");
        if run(bin, &check_args).0 {
            continue;
        }
        let mut add_args = check;
        add_args.insert(pos, "-A");
        let (ok, out) = run(bin, &add_args);
        if !ok {
            return Err(format!("iptables apply failed: {}", out.trim()));
        }
    }
    // MASQUERADE for guest egress (Timely pattern), idempotent. The networks of
    // customers have it already.
    if !iface.is_empty() && rule.cloud.is_empty() {
        let masq = ["-t", "nat", "-C", "POSTROUTING", "-s", &rule.guest_ip, "-o", &iface, "-j", "MASQUERADE"];
        if !run(bin, &masq).0 {
            let add = ["-t", "nat", "-A", "POSTROUTING", "-s", &rule.guest_ip, "-o", &iface, "-j", "MASQUERADE"];
            let _ = run(bin, &add);
        }
    }
    Ok(())
}

fn remove_rule_iptables(rule: &NatRule) {
    let bin = iptables_bin();
    let iface = detect_iface();
    for args in rule_args(rule, &iface) {
        // Delete repeatedly in case of duplicates; FORWARD accepts may be
        // shared with external rules for same guest, only delete DNAT here
        // plus FORWARD when no other managed rule needs it (caller checks).
        loop {
            let mut del: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
            let pos = if del.first() == Some(&"-t") { 2 } else { 0 };
            del.insert(pos, "-D");
            if !run(bin, &del).0 {
                break;
            }
        }
    }
}

/// Re-apply all enabled managed rules. Called on daemon startup (reboot
/// persistence) and after every change.
pub fn apply_all() {
    for rule in load_rules().iter().filter(|r| r.enabled) {
        let _ = apply_rule(rule);
    }
}

pub fn overview(guests: Vec<NatGuest>) -> NatOverview {
    let (wan, public, cgnat, _forwards) = crate::telemetry::detect_ipv4_access();
    let live = live_dnat();
    let mut rules = load_rules();
    for r in rules.iter_mut() {
        r.source = "managed".into();
        let active = live.iter().any(|(p, d, ip, gp, _)| {
            p == &r.proto && *d == r.public_port && ip == &r.guest_ip && *gp == r.guest_port
        });
        r.status = if !r.enabled {
            "disabled".into()
        } else if active {
            "active".into()
        } else {
            "inactive".into()
        };
    }
    // Import pre-existing DNAT (e.g. shaq-guest-fw) as external, read-only.
    for (proto, dport, gip, gport, comment) in &live {
        let managed = rules.iter().any(|r| &r.proto == proto && r.public_port == *dport);
        if managed || comment.starts_with(COMMENT_PREFIX) {
            continue;
        }
        let guest_name = guests
            .iter()
            .find(|g| &g.ipv4 == gip)
            .map(|g| g.name.clone())
            .unwrap_or_default();
        rules.push(NatRule {
            id: format!("ext-{proto}-{dport}"),
            guest_kind: String::new(),
            guest_name,
            guest_ip: gip.clone(),
            public_port: *dport,
            guest_port: *gport,
            proto: proto.clone(),
            enabled: true,
            cloud: String::new(),
            label: if legacy_allocations().iter().any(|(pp, ip, gp)| pp == dport && ip == gip && gp == gport) {
                "legacy allocation (portsetup.db)".into()
            } else {
                "existing host rule".into()
            },
            source: "external".into(),
            status: "external".into(),
            orphan: false,
        });
    }
    for r in rules.iter_mut() {
        r.orphan = !guests.iter().any(|g| (!g.ipv4.is_empty() && g.ipv4 == r.guest_ip)
            || (!r.guest_name.is_empty() && g.name == r.guest_name));
    }
    rules.sort_by_key(|r| (r.public_port, r.proto.clone()));
    NatOverview {
        wan_ipv4: wan,
        public_ipv4: public,
        ipv4_cgnat: cgnat,
        iface: detect_iface(),
        ip_forward: ip_forward_enabled(),
        rules,
        guests,
    }
}

pub fn add_rule(req: &AddNatRuleRequest) -> Result<NatRule, String> {
    let _lock = crate::state::lock();
    if req.proto == "all" {
        // TCP+UDP pair on the same public/guest port; collision-checked both.
        let rules = load_rules();
        let port = if req.public_port != 0 {
            for proto in ["tcp", "udp"] {
                let mut r = req.clone(); r.proto = proto.into();
                validate(&r, &rules)?;
            }
            req.public_port
        } else {
            let (start, end) = alloc_range(req.guest_port, "tcp");
            let live = live_dnat(); let listening = listening_ports();
            let seed = req.guest_ip.bytes().fold(0u32, |a, b| a.wrapping_mul(31).wrapping_add(b as u32))
                ^ (req.guest_port as u32).wrapping_mul(2654435761);
            let span = (end - start + 1) as u32;
            let mut found = None;
            for i in 0..span {
                let cand = start + ((seed + i) % span) as u16;
                if !port_taken("tcp", cand, &rules, &live, &listening)
                    && !port_taken("udp", cand, &rules, &live, &listening) { found = Some(cand); break; }
            }
            found.ok_or_else(|| format!("no free public port in range {start}-{end} for {}/all", req.guest_port))?
        };
        let mut first = None;
        for proto in ["tcp", "udp"] {
            let mut r = req.clone(); r.proto = proto.into(); r.public_port = port;
            match add_rule(&r) {
                Ok(rule) => { if first.is_none() { first = Some(rule); } }
                Err(e) => {
                    if let Some(f) = &first { let _ = delete_rule(&f.id); }
                    return Err(e);
                }
            }
        }
        let mut rule = first.unwrap();
        rule.proto = "all".into();
        return Ok(rule);
    }
    let mut rules = load_rules();
    let public_port = validate(req, &rules)?;
    let id = format!(
        "nat-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0)
    );
    let rule = NatRule {
        id,
        guest_kind: req.guest_kind.clone(),
        guest_name: req.guest_name.clone(),
        guest_ip: req.guest_ip.clone(),
        public_port,
        guest_port: req.guest_port,
        proto: req.proto.clone(),
        enabled: true,
        label: req.label.clone(),
        cloud: req.cloud.as_ref().map_or(String::new(), |(kind, _)| kind.clone()),
        source: "managed".into(),
        status: "active".into(),
        orphan: false,
    };
    apply_rule(&rule)?;
    rules.push(rule.clone());
    if let Err(e) = save_rules(&rules) {
        remove_rule_iptables(&rule);
        return Err(e);
    }
    Ok(rule)
}

pub fn set_rule_enabled(id: &str, enabled: bool) -> Result<NatRule, String> {
    let _lock = crate::state::lock();
    let mut rules = load_rules();
    let idx = rules.iter().position(|r| r.id == id).ok_or("NAT rule not found (external rules are read-only)")?;
    rules[idx].enabled = enabled;
    let rule = rules[idx].clone();
    if enabled {
        apply_rule(&rule)?;
    } else {
        remove_rule_iptables(&rule);
    }
    save_rules(&rules)?;
    Ok(rule)
}

/// Allocate the full Timely port pack for one guest in one go. Existing
/// forwards for the same guest+port (managed, external, or legacy DB) are
/// kept as-is, exactly like Port.sh re-runs.
pub fn add_timely_port_bundle(kind: &str, name: &str, guest_ip: &str) -> Result<Vec<NatRule>, String> {
    if !is_private_ipv4(guest_ip) {
        return Err(format!("guest IP {guest_ip} is not a private IPv4 address"));
    }
    let live = live_dnat();
    let legacy = legacy_allocations();
    let mut created = Vec::new();
    for (guest_port, proto) in TIMELY_PORT_TARGETS {
        let managed = load_rules();
        let exists = managed.iter().any(|r| r.guest_ip == guest_ip && r.guest_port == *guest_port && r.proto == *proto)
            || live.iter().any(|(p, _, ip, gp, _)| p == proto && ip == guest_ip && gp == guest_port)
            || legacy.iter().any(|(_, ip, gp)| ip == guest_ip && gp == guest_port);
        if exists {
            continue;
        }
        let req = AddNatRuleRequest {
            guest_kind: kind.into(),
            guest_name: name.into(),
            guest_ip: guest_ip.into(),
            public_port: 0,
            guest_port: *guest_port,
            proto: proto.to_string(),
            label: "timely port pack".into(),
            cloud: None,
        };
        created.push(add_rule(&req)?);
    }
    Ok(created)
}

#[derive(Debug, Clone, Serialize)]
pub struct DeleteGuestResult {
    pub guest_ip: String,
    pub deleted: usize,
    /// Live DNAT rules for this guest that are NOT managed here (pre-existing
    /// host / legacy rules). They are never touched; reported honestly.
    pub external_remaining: usize,
}

/// Delete every managed port forward for one guest at once. External /
/// legacy host rules for the same guest IP are left untouched and counted
/// in the result so the UI can report a partial delete honestly.
pub fn delete_guest_rules(guest_ip: &str) -> Result<DeleteGuestResult, String> {
    let _lock = crate::state::lock();
    if !is_private_ipv4(guest_ip) {
        return Err(format!("guest IP {guest_ip} is not a private IPv4 address"));
    }
    let mut rules = load_rules();
    let (mine, keep): (Vec<NatRule>, Vec<NatRule>) =
        rules.drain(..).partition(|r| r.guest_ip == guest_ip);
    let deleted = mine.len();
    for rule in &mine {
        remove_rule_iptables(rule);
    }
    save_rules(&keep)?;
    let external_remaining = live_dnat()
        .iter()
        .filter(|(_, dport, ip, _, comment)| {
            ip == guest_ip
                && !comment.starts_with(COMMENT_PREFIX)
                && !keep.iter().any(|r| r.public_port == *dport)
        })
        .count();
    Ok(DeleteGuestResult { guest_ip: guest_ip.into(), deleted, external_remaining })
}

/// Guest-delete hook: remove managed forwards belonging to a deleted
/// guest, matched by name or IP. External/legacy rules stay untouched.
pub fn delete_rules_for_guest(name: &str, guest_ip: &str) -> usize {
    let _lock = crate::state::lock();
    let mut rules = load_rules();
    let (mine, keep): (Vec<NatRule>, Vec<NatRule>) = rules.drain(..).partition(|r| {
        (!name.is_empty() && r.guest_name == name)
            || (!guest_ip.is_empty() && r.guest_ip == guest_ip)
    });
    let n = mine.len();
    for rule in &mine { remove_rule_iptables(rule); }
    if n > 0 { let _ = save_rules(&keep); }
    n
}

pub fn delete_rule(id: &str) -> Result<(), String> {
    let _lock = crate::state::lock();
    let mut rules = load_rules();
    let idx = rules.iter().position(|r| r.id == id).ok_or("NAT rule not found (external rules are read-only)")?;
    let rule = rules.remove(idx);
    remove_rule_iptables(&rule);
    save_rules(&rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_ip_validation() {
        assert!(is_private_ipv4("10.99.0.156"));
        assert!(is_private_ipv4("192.168.18.26"));
        assert!(is_private_ipv4("172.16.0.5"));
        assert!(!is_private_ipv4("168.110.211.45"));
        assert!(!is_private_ipv4("172.32.0.1"));
        assert!(!is_private_ipv4("10.1.2"));
        assert!(!is_private_ipv4("abc"));
    }

    #[test]
    fn timely_port_ranges() {
        assert_eq!(alloc_range(22, "tcp"), (1000, 2500));
        assert_eq!(alloc_range(25565, "tcp"), (10000, 10500));
        assert_eq!(alloc_range(19132, "udp"), (10501, 10600));
        assert_eq!(alloc_range(8080, "tcp"), (1000, 2500));
    }

    #[test]
    fn reserved_panel_port_rejected() {
        let req = AddNatRuleRequest {
            guest_kind: "ct".into(), guest_name: "x".into(), guest_ip: "10.0.0.5".into(),
            public_port: 8006, guest_port: 80, proto: "tcp".into(), label: String::new(), cloud: None,
        };
        assert!(validate(&req, &[]).is_err());
    }

    #[test]
    fn delete_guest_rejects_public_ip() {
        assert!(delete_guest_rules("8.8.8.8").is_err());
    }

    #[test]
    fn public_guest_ip_rejected() {
        let req = AddNatRuleRequest {
            guest_kind: "ct".into(), guest_name: "x".into(), guest_ip: "8.8.8.8".into(),
            public_port: 2201, guest_port: 22, proto: "tcp".into(), label: String::new(), cloud: None,
        };
        assert!(validate(&req, &[]).is_err());
    }
}
