use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::guest_dhcp::Service;
use crate::kvm::sanitize_tag;

pub const NAT_BRIDGE: &str = "timelynat0";
const NAT_BRIDGE_FILE: &str = "/run/timely/nat-bridge";

/// Bridge of the NAT guests. A bridge that already has guests attached cannot
/// be renamed under them, so an upgrade records its name until the next boot.
pub fn nat_bridge() -> String {
    fs::read_to_string(NAT_BRIDGE_FILE)
        .ok()
        .and_then(|s| sanitize_tag(&s).ok())
        .unwrap_or_else(|| NAT_BRIDGE.into())
}

pub fn is_nat_bridge(name: &str) -> bool {
    name == NAT_BRIDGE || name == nat_bridge()
}

pub fn normalize_net_mode(mode: Option<&str>) -> Result<String, String> {
    match mode.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") | Some("bridge") => Ok("bridge".into()),
        Some("nat") => Ok("nat".into()),
        Some("none") => Ok("none".into()),
        Some(other) => Err(format!("Invalid net_mode '{other}'; expected bridge, nat, or none")),
    }
}

pub(crate) fn host_dns_servers_csv() -> String {
    dns_servers_csv(&fs::read_to_string("/etc/resolv.conf").unwrap_or_default())
}

/// For a host without resolvers of its own.
pub(crate) const PUBLIC_DNS: &str = "1.1.1.1,8.8.8.8";

/// Networks NAT guests never reach: link-local (cloud metadata) and
/// carrier-grade NAT / overlay networks.
const BLOCKED_FOR_NAT: &str = "100.64.0.0/10, 169.254.0.0/16";
/// The isolated guest network is kept off the private LAN ranges as well.
const BLOCKED_FOR_ISOLATED: &str = "10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16";

/// nftables lines that keep guests of `bridge` out of the `blocked` networks.
/// DNS to the servers DHCP hands out stays open, because those are often on
/// such a network, and so do replies to connections made to the guest.
fn guest_isolation_rules(bridge: &str, own_net: &str, blocked: &str, dns_csv: &str) -> String {
    let dns = dns_csv.replace(',', ", ");
    [
        "ct state related,established accept".to_string(),
        format!("ip daddr {{ {dns} }} udp dport 53 accept"),
        format!("ip daddr {{ {dns} }} tcp dport 53 accept"),
        format!("ip daddr {{ {blocked} }} ip daddr != {own_net} drop"),
    ]
    .iter()
    .map(|rule| format!("    iifname \"{bridge}\" {rule}\n"))
    .collect()
}

/// Command line of the DHCP server behind `pid_file`, when it still runs.
fn dhcp_server_cmdline(pid_file: &str) -> Option<String> {
    let pid = fs::read_to_string(pid_file).ok()?.trim().parse::<u32>().ok()?;
    let raw = String::from_utf8_lossy(&fs::read(format!("/proc/{pid}/cmdline")).ok()?).into_owned();
    raw.contains(pid_file.trim_start_matches("/run/").trim_end_matches(".pid")).then_some(raw)
}

/// DNS servers guests may use: what a running DHCP server hands out (the host
/// may have changed since it started) plus the current ones.
fn allowed_dns_csv(dhcp_cmdline: Option<&str>, current: &str) -> String {
    let handed_out = dhcp_cmdline
        .into_iter()
        .flat_map(|c| c.split('\0'))
        .find_map(|a| a.strip_prefix("--dhcp-option=option:dns-server,"))
        .unwrap_or("");
    let mut ips: Vec<&str> = Vec::new();
    for ip in handed_out.split(',').chain(current.split(',')) {
        if ip.parse::<std::net::Ipv4Addr>().is_ok() && !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    ips.join(",")
}

fn dns_servers_csv(resolv_conf: &str) -> String {
    let ips: Vec<&str> = resolv_conf
        .lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .map(str::trim)
        .filter(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok() && !ip.starts_with("127."))
        .take(3)
        .collect();
    if ips.is_empty() { PUBLIC_DNS.into() } else { ips.join(",") }
}

/// Interfaces with a default route, from the text of /proc/net/route.
fn default_route_interfaces(table: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in table.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if let [iface, "00000000", ..] = cols[..] {
            if !out.iter().any(|i| i == iface) {
                out.push(iface.to_string());
            }
        }
    }
    out
}

/// Keeps forwarding on for the uplink and the bridges of NAT guests.
///
/// ifupdown2 turns it off for a bridge without a static address, which is
/// vmbr0 with DHCP. Answers from outside are then dropped, and guests behind
/// NAT have no network. Writing 1 to ip_forward does not help when it is 1
/// already, so each interface is checked. ifupdown2 may run after the daemon
/// started and again at any `ifreload`, so this is repeated.
pub fn keep_nat_forwarding() {
    let guest_bridges: Vec<String> = [nat_bridge(), "vmbr1".to_string()]
        .into_iter()
        .chain(crate::cloud_net::bridges())
        .filter(|b| Path::new("/sys/class/net").join(b).exists())
        .collect();
    let on = |path: &str| fs::read_to_string(path).is_ok_and(|v| v.trim() == "1");
    if guest_bridges.is_empty() || !on("/proc/sys/net/ipv4/ip_forward") {
        return;
    }
    let uplinks = default_route_interfaces(&fs::read_to_string("/proc/net/route").unwrap_or_default());
    for iface in uplinks.iter().chain(&guest_bridges) {
        let path = format!("/proc/sys/net/ipv4/conf/{iface}/forwarding");
        if Path::new(&path).exists() && !on(&path) {
            match fs::write(&path, "1") {
                Ok(()) => println!("Forwarding turned on for {iface}: guests behind NAT need it"),
                Err(e) => eprintln!("Forwarding could not be turned on for {iface}: {e}"),
            }
        }
    }
}

/// Load rules, given as text.
pub(crate) fn load_nft(rules: &str) -> Result<(), String> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("nft: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(rules.as_bytes());
    }
    let out = child.wait_with_output().map_err(|e| format!("nft: {e}"))?;
    if out.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&out.stderr).trim().to_string()) }
}

const NAT_PID_FILE: &str = "/run/timely-nat-dnsmasq.pid";
const GUEST_PID_FILE: &str = "/run/timely-guest-dnsmasq.pid";

fn nat_service(bridge: String) -> Service {
    Service {
        bridge,
        address: Some((std::net::Ipv4Addr::new(10, 10, 200, 1), 24)),
        range: "10.10.200.50,10.10.200.250,255.255.255.0".into(),
        pid_file: NAT_PID_FILE.into(),
        lease_file: "/run/timely-nat-dnsmasq.leases".into(),
        only: None,
    }
}

fn vmbr1_service() -> Service {
    Service {
        bridge: "vmbr1".into(),
        address: Some((std::net::Ipv4Addr::new(10, 10, 10, 1), 24)),
        range: "10.10.10.100,10.10.10.200,255.255.255.0".into(),
        pid_file: GUEST_PID_FILE.into(),
        lease_file: "/run/timely-guest-dnsmasq.leases".into(),
        only: None,
    }
}

/// The bridges of this module that TimelyVE set up on this host.
pub(crate) fn guest_services() -> Vec<Service> {
    let mut out = Vec::new();
    let nat = nat_bridge();
    if has_address(&nat, NAT_ADDRESS) {
        out.push(nat_service(nat));
    }
    if serves_vmbr1() {
        out.push(vmbr1_service());
    }
    out
}

const NAT_ADDRESS: &str = "10.10.200.1/24";

fn has_address(bridge: &str, cidr: &str) -> bool {
    Command::new("ip")
        .args(["-4", "-o", "addr", "show", "dev", bridge])
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).split_whitespace().any(|w| w == cidr))
}

/// Ensure host NAT bridge `timelynat0` (10.10.200.1/24), MASQUERADE nftables rule,
/// DHCP and DNS are active for NAT containers.
pub fn ensure_nat_bridge() -> Result<(), String> {
    let bridge = nat_bridge();
    let bridge = bridge.as_str();
    if !Path::new(&format!("/sys/class/net/{bridge}")).exists() {
        let out = Command::new("ip")
            .args(["link", "add", "name", bridge, "type", "bridge"])
            .output()
            .map_err(|e| format!("Failed creating NAT bridge {bridge}: {e}"))?;
        if !out.status.success() && !Path::new(&format!("/sys/class/net/{bridge}")).exists() {
            return Err(format!(
                "Failed creating NAT bridge {bridge}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }
    if !has_address(bridge, NAT_ADDRESS) {
        let out = Command::new("ip")
            .args(["addr", "replace", NAT_ADDRESS, "dev", bridge])
            .output()
            .map_err(|e| format!("Failed assigning NAT IP on {bridge}: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "Failed assigning NAT IP on {bridge}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }
    let up = Command::new("ip")
        .args(["link", "set", bridge, "up"])
        .output()
        .map_err(|e| format!("Failed bringing up {bridge}: {e}"))?;
    if !up.status.success() {
        return Err(format!(
            "Failed bringing up {bridge}: {}",
            String::from_utf8_lossy(&up.stderr).trim()
        ));
    }
    let _ = fs::write("/proc/sys/net/ipv4/ip_forward", "1");

    let running_dhcp = dhcp_server_cmdline(NAT_PID_FILE);
    let dns = allowed_dns_csv(running_dhcp.as_deref(), &host_dns_servers_csv());
    let nft_rules = format!(
        "table ip timely_nat\ndelete table ip timely_nat\ntable ip timely_nat {{\n  chain forward {{\n    type filter hook forward priority filter - 5; policy accept;\n{}    iifname \"{bridge}\" accept\n    oifname \"{bridge}\" ct state related,established accept\n  }}\n  chain postrouting {{\n    type nat hook postrouting priority srcnat; policy accept;\n    ip saddr 10.10.200.0/24 oifname != \"{bridge}\" masquerade\n  }}\n}}\n",
        guest_isolation_rules(bridge, "10.10.200.0/24", BLOCKED_FOR_NAT, &dns)
    );
    load_nft(&nft_rules).map_err(|e| format!("Failed configuring nftables NAT: {e}"))?;
    // Another DHCP server on the bridge, or none, is no reason not to start.
    if let Err(e) = crate::guest_dhcp::update(&nat_service(bridge.to_string())) {
        eprintln!("{e}");
    }
    Ok(())
}


fn guest_nat_ruleset(dns_csv: &str) -> String {
    let isolation = guest_isolation_rules("vmbr1", "10.10.10.0/24", BLOCKED_FOR_ISOLATED, dns_csv);
    format!(
        "table ip timely_guest_nat\ndelete table ip timely_guest_nat\ntable ip timely_guest_nat {{\n  chain input {{\n    type filter hook input priority filter - 5; policy accept;\n    iifname \"vmbr1\" udp dport {{ 53, 67 }} accept\n    iifname \"vmbr1\" tcp dport 53 accept\n    iifname \"vmbr1\" icmp type echo-request accept\n    iifname \"vmbr1\" ct state related,established accept\n    iifname \"vmbr1\" drop\n  }}\n  chain forward {{\n    type filter hook forward priority filter - 5; policy accept;\n{isolation}    iifname \"vmbr1\" accept\n    oifname \"vmbr1\" ct state related,established accept\n  }}\n  chain postrouting {{\n    type nat hook postrouting priority srcnat; policy accept;\n    ip saddr 10.10.10.0/24 oifname != \"vmbr1\" masquerade\n  }}\n}}\n"
    )
}

/// Bridges on which this host is the DHCP and DNS server of the guests.
pub fn guest_bridges() -> Vec<String> {
    let mut out = vec![nat_bridge()];
    if serves_vmbr1() {
        out.push("vmbr1".into());
    }
    out.extend(crate::sdn::list_vnets().into_iter().filter(|v| !v.dhcp_range.is_empty()).map(|v| v.name));
    out.extend(crate::cloud_net::bridges());
    out
}

/// Isolated guest NAT on vmbr1 (10.10.10.1/24), if our settings for that bridge
/// are there (see [`crate::vmbr1`]). Guests default to vmbr1, get DHCP and DNS from here
/// and NAT out via the host, so NAT Gateway forwards always have a private
/// guest IP, even on Hyper-V where guest MACs on vmbr0 are dropped by port
/// security.
pub fn ensure_guest_nat() -> Result<(), String> {
    if !crate::vmbr1::is_served() {
        return Ok(());
    }
    if !Path::new("/sys/class/net/vmbr1").exists() {
        let out = Command::new("ip")
            .args(["link", "add", "name", "vmbr1", "type", "bridge"])
            .output()
            .map_err(|e| format!("Failed creating vmbr1: {e}"))?;
        if !out.status.success() && !Path::new("/sys/class/net/vmbr1").exists() {
            return Err(format!(
                "Failed creating vmbr1: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }
    let _ = Command::new("ip")
        .args(["addr", "replace", crate::vmbr1::ADDRESS, "dev", "vmbr1"])
        .output();
    let _ = Command::new("ip").args(["link", "set", "vmbr1", "up"]).output();
    let _ = fs::write("/proc/sys/net/ipv4/ip_forward", "1");

    // Guests may use the NAT also if another server gives them their address.
    let running_dhcp = dhcp_server_cmdline(GUEST_PID_FILE);
    let nft_rules = guest_nat_ruleset(&allowed_dns_csv(running_dhcp.as_deref(), &host_dns_servers_csv()));
    load_nft(&nft_rules).map_err(|e| format!("Failed configuring nftables guest NAT: {e}"))?;
    crate::guest_dhcp::update(&vmbr1_service())
}

/// Also without our settings, if a DHCP server of ours still runs from before
/// they were removed and guests are on the bridge: it stays until the host is
/// restarted or another server is there.
pub(crate) fn serves_vmbr1() -> bool {
    crate::vmbr1::is_served() || (crate::guest_dhcp::runs(&vmbr1_service()) && crate::vmbr1::has_guests())
}

/// End a DHCP server on vmbr1 that nobody needs any more.
pub(crate) fn tidy_vmbr1() {
    if Path::new(GUEST_PID_FILE).exists() && !serves_vmbr1() {
        crate::guest_dhcp::forget(&vmbr1_service());
    }
}

/// Stop serving vmbr1.
pub(crate) fn leave_vmbr1() {
    crate::guest_dhcp::forget(&vmbr1_service());
    let _ = Command::new("nft").args(["delete", "table", "ip", "timely_guest_nat"]).output();
}

#[derive(Debug, Clone, Serialize)]
pub struct NetInterfaceView {
    pub name: String,
    pub kind: String,
    pub state: String,
    pub mac: String,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub gateway: String,
    pub ipv6_gateway: String,
    pub dhcp: bool,
    pub ports: String,
    pub autostart: bool,
    pub vlan_aware: bool,
    pub mtu: Option<u32>,
    pub comment: String,
    /// Whether TimelyVE serves guests on this bridge, and if not, why: a code
    /// that the UI has a text for, and a detail.
    pub guest_service: String,
    pub guest_service_detail: String,
    /// The file with settings of somebody else for a bridge that TimelyVE
    /// serves.
    pub guest_service_conflict: String,
}

#[derive(Debug, Deserialize)]
pub struct UpdateInterfaceRequest {
    pub cidr: Option<String>,
    pub gateway: Option<String>,
    pub ipv6_cidr: Option<String>,
    pub ipv6_gateway: Option<String>,
    pub dhcp: Option<bool>,
    pub ports: Option<String>,
    pub vlan_aware: Option<bool>,
    pub autostart: Option<bool>,
    pub mtu: Option<u32>,
    pub comment: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateBridgeRequest {
    pub name: String,
    pub ports: Option<String>,
    pub cidr: Option<String>,
    pub gateway: Option<String>,
    pub ipv6_cidr: Option<String>,
    pub vlan_aware: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct CreateBondRequest {
    pub name: String,
    pub slaves: String,
    pub mode: Option<String>,
    pub cidr: Option<String>,
    pub gateway: Option<String>,
    pub xmit_hash_policy: Option<String>,
    pub lacp_rate: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateVlanRequest {
    pub name: String,
    pub raw_device: Option<String>,
    pub cidr: Option<String>,
    pub gateway: Option<String>,
}

#[derive(Default)]
struct IfaceConfigMeta {
    autostart: bool,
    gateway: String,
    ipv6_gateway: String,
    dhcp: bool,
    ports: String,
    vlan_aware: bool,
    mtu: Option<u32>,
    comment: String,
}

fn parse_interfaces_meta() -> std::collections::HashMap<String, IfaceConfigMeta> {
    parse_interfaces_meta_str(&read_staged_or_active())
}

fn parse_interfaces_meta_str(raw: &str) -> std::collections::HashMap<String, IfaceConfigMeta> {
    let mut map: std::collections::HashMap<String, IfaceConfigMeta> = std::collections::HashMap::new();
    let mut current: Option<(String, bool)> = None;
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(name) = t.strip_prefix("auto ").map(str::trim) {
            for iface in name.split_whitespace() {
                map.entry(iface.to_string()).or_default().autostart = true;
            }
            continue;
        }
        if let Some(rest) = t.strip_prefix("iface ") {
            let mut cols = rest.split_whitespace();
            if let Some(iface) = cols.next() {
                let family = cols.next().unwrap_or("");
                let method = cols.next().unwrap_or("");
                let is_v6 = family == "inet6";
                let entry = map.entry(iface.to_string()).or_default();
                if !is_v6 && method == "dhcp" {
                    entry.dhcp = true;
                }
                current = Some((iface.to_string(), is_v6));
            }
            continue;
        }
        if t.starts_with("source") || t.starts_with("mapping ") || t.starts_with("allow-") {
            current = None;
            continue;
        }
        if let Some((ref cur, is_v6)) = current {
            let meta = map.entry(cur.clone()).or_default();
            if let Some(v) = t.strip_prefix("gateway ") {
                if is_v6 {
                    meta.ipv6_gateway = v.trim().to_string();
                } else {
                    meta.gateway = v.trim().to_string();
                }
            } else if let Some(v) = t.strip_prefix("bridge-ports ").or_else(|| t.strip_prefix("bond-slaves ")) {
                meta.ports = v.trim().to_string();
            } else if let Some(v) = t.strip_prefix("bridge-vlan-aware ") {
                meta.vlan_aware = v.trim() == "yes";
            } else if let Some(v) = t.strip_prefix("mtu ") {
                meta.mtu = v.trim().parse::<u32>().ok();
            } else if let Some(v) = t.strip_prefix("#") {
                if meta.comment.is_empty() {
                    meta.comment = v.trim().to_string();
                }
            }
        }
    }
    map
}

pub fn list_interfaces() -> Vec<NetInterfaceView> {
    let Ok(out) = Command::new("ip").args(["-j", "addr"]).output() else {
        return Vec::new();
    };
    let Ok(raw) = serde_json::from_slice::<Vec<serde_json::Value>>(&out.stdout) else {
        return Vec::new();
    };
    let cfg_meta = parse_interfaces_meta();
    let mut list = Vec::new();
    for item in raw {
        let name = item.get("ifname").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if name.is_empty() || name == "lo" {
            continue;
        }
        let state = item.get("operstate").and_then(|v| v.as_str()).unwrap_or("UNKNOWN").to_string();
        let mac = item.get("address").and_then(|v| v.as_str()).unwrap_or("-").to_string();
        let live_mtu = item.get("mtu").and_then(|v| v.as_u64()).map(|v| v as u32);
        let kind = if Path::new(&format!("/sys/class/net/{name}/bridge")).is_dir() {
            "bridge"
        } else if Path::new(&format!("/sys/class/net/{name}/bonding")).is_dir() {
            "bond"
        } else if name.contains('.') {
            "vlan"
        } else {
            "nic"
        }
        .to_string();
        let mut ipv4 = Vec::new();
        let mut ipv6 = Vec::new();
        if let Some(addrs) = item.get("addr_info").and_then(|v| v.as_array()) {
            for a in addrs {
                let fam = a.get("family").and_then(|v| v.as_str());
                if let (Some(local), Some(prefix)) = (
                    a.get("local").and_then(|v| v.as_str()),
                    a.get("prefixlen").and_then(|v| v.as_u64()),
                ) {
                    if fam == Some("inet") {
                        ipv4.push(format!("{local}/{prefix}"));
                    } else if fam == Some("inet6") && !local.starts_with("fe80:") {
                        ipv6.push(format!("{local}/{prefix}"));
                    }
                }
            }
        }
        let meta = cfg_meta.get(&name);
        let (guest_service, guest_service_detail) = crate::vmbr1::note(&name).or_else(|| crate::guest_dhcp::note(&name)).unwrap_or_default();
        list.push(NetInterfaceView {
            guest_service: guest_service.into(),
            guest_service_detail,
            guest_service_conflict: crate::vmbr1::conflict(&name).unwrap_or_default(),
            name,
            kind,
            state,
            mac,
            ipv4,
            ipv6,
            gateway: meta.map(|m| m.gateway.clone()).unwrap_or_default(),
            ipv6_gateway: meta.map(|m| m.ipv6_gateway.clone()).unwrap_or_default(),
            dhcp: meta.map(|m| m.dhcp).unwrap_or(false),
            ports: meta.map(|m| m.ports.clone()).unwrap_or_default(),
            autostart: meta.map(|m| m.autostart).unwrap_or(false),
            vlan_aware: meta.map(|m| m.vlan_aware).unwrap_or(false),
            mtu: meta.and_then(|m| m.mtu).or(live_mtu),
            comment: meta.map(|m| m.comment.clone()).unwrap_or_default(),
        });
    }
    list
}

const NET_ACTIVE: &str = "/etc/network/interfaces";
const NET_STAGED: &str = "/etc/network/interfaces.new";

fn read_staged_or_active() -> String {
    if std::path::Path::new(NET_STAGED).exists() {
        fs::read_to_string(NET_STAGED).unwrap_or_default()
    } else {
        fs::read_to_string(NET_ACTIVE).unwrap_or_default()
    }
}

pub fn get_network_pending_diff() -> String {
    if !std::path::Path::new(NET_STAGED).exists() {
        return String::new();
    }
    if let Ok(out) = Command::new("diff").args(["-u", NET_ACTIVE, NET_STAGED]).output() {
        let txt = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !txt.is_empty() {
            return txt;
        }
    }
    fs::read_to_string(NET_STAGED).unwrap_or_default()
}

pub fn revert_network_pending() -> Result<(), String> {
    if std::path::Path::new(NET_STAGED).exists() {
        fs::remove_file(NET_STAGED).map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub fn add_bridge(req: CreateBridgeRequest) -> Result<(), String> {
    let _lock = crate::state::lock();
    let name = sanitize_tag(&req.name)?;
    if !name.starts_with("vmbr") && !name.starts_with("br") {
        return Err("Bridge name must start with 'vmbr' or 'br' (e.g. vmbr1)".into());
    }
    let existing = read_staged_or_active();
    if existing.contains(&format!("iface {name} ")) {
        return Err(format!("Interface {name} already exists"));
    }

    let ports = req.ports.as_deref().unwrap_or("none").trim();
    let ports_clean = if ports.is_empty() { "none" } else { ports };
    let valid_token = |s: &str| {
        s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '/' | '-' | '_' | ' '))
    };
    if !valid_token(ports_clean) {
        return Err("Invalid bridge ports value".into());
    }

    let mut stanza = format!("\nauto {name}\n");
    if let Some(cidr) = req.cidr.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if !valid_token(cidr) {
            return Err("Invalid CIDR address".into());
        }
        stanza.push_str(&format!("iface {name} inet static\n    address {cidr}\n"));
        if let Some(gw) = req.gateway.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if !valid_token(gw) {
                return Err("Invalid gateway address".into());
            }
            stanza.push_str(&format!("    gateway {gw}\n"));
        }
    } else {
        stanza.push_str(&format!("iface {name} inet manual\n"));
    }
    stanza.push_str(&format!(
        "    bridge-ports {ports_clean}\n    bridge-stp off\n    bridge-fd 0\n"
    ));
    if req.vlan_aware.unwrap_or(false) {
        stanza.push_str("    bridge-vlan-aware yes\n    bridge-vids 2-4094\n");
    }
    if let Some(v6) = req.ipv6_cidr.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if !valid_token(v6) {
            return Err("Invalid IPv6 CIDR address".into());
        }
        stanza.push_str(&format!("\niface {name} inet6 static\n    address {v6}\n"));
    }

    let mut updated = existing;
    updated.push_str(&stanza);
    crate::state::save_text(NET_STAGED, &updated).map_err(|e| format!("Failed writing {NET_STAGED}: {e}"))?;
    Ok(())
}

pub fn add_bond(req: CreateBondRequest) -> Result<(), String> {
    let _lock = crate::state::lock();
    let name = sanitize_tag(&req.name)?;
    if !name.starts_with("bond") {
        return Err("Bond name must start with 'bond' (e.g. bond0)".into());
    }
    let mode = match req.mode.as_deref().unwrap_or("802.3ad") {
        m @ ("802.3ad" | "active-backup" | "balance-rr" | "balance-xor" | "balance-tlb" | "balance-alb") => m,
        _ => return Err("Unsupported bond mode".into()),
    };
    let slaves = req.slaves.trim();
    if slaves.is_empty() || !slaves.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.')) {
        return Err("Invalid bond slaves list".into());
    }
    let existing = read_staged_or_active();
    if existing.contains(&format!("iface {name} ")) {
        return Err(format!("Interface {name} already exists"));
    }
    let valid_token = |s: &str| {
        !s.contains('\n')
            && !s.contains('\r')
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '/' | '-' | '_' | ' '))
    };
    let mut stanza = format!("\nauto {name}\n");
    if let Some(cidr) = req.cidr.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if !valid_token(cidr) {
            return Err("Invalid CIDR address".into());
        }
        stanza.push_str(&format!("iface {name} inet static\n    address {cidr}\n"));
        if let Some(gw) = req.gateway.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if !valid_token(gw) {
                return Err("Invalid gateway address".into());
            }
            stanza.push_str(&format!("    gateway {gw}\n"));
        }
    } else {
        stanza.push_str(&format!("iface {name} inet manual\n"));
    }
    stanza.push_str(&format!("    bond-slaves {slaves}\n    bond-miimon 100\n    bond-mode {mode}\n"));
    if let Some(policy) = req.xmit_hash_policy.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if !matches!(policy, "layer2" | "layer2+3" | "layer3+4" | "encap2+3" | "encap3+4") {
            return Err("Invalid bond-xmit-hash-policy".into());
        }
        stanza.push_str(&format!("    bond-xmit-hash-policy {policy}\n"));
    }
    if let Some(rate) = req.lacp_rate.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if !matches!(rate, "slow" | "fast" | "0" | "1") {
            return Err("Invalid bond-lacp-rate".into());
        }
        stanza.push_str(&format!("    bond-lacp-rate {rate}\n"));
    }
    crate::state::save_text(NET_STAGED, &format!("{existing}{stanza}")).map_err(|e| e.to_string())
}

pub fn add_vlan(req: CreateVlanRequest) -> Result<(), String> {
    let _lock = crate::state::lock();
    let name = req.name.trim();
    if name.is_empty() || !name.contains('.') || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')) {
        return Err("VLAN interface must look like vmbr0.10 or enp0s3.20".into());
    }
    let existing = read_staged_or_active();
    if existing.contains(&format!("iface {name} ")) {
        return Err(format!("Interface {name} already exists"));
    }
    let valid_token = |s: &str| {
        !s.contains('\n')
            && !s.contains('\r')
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '/' | '-' | '_' | ' '))
    };
    let mut stanza = format!("\nauto {name}\n");
    if let Some(cidr) = req.cidr.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if !valid_token(cidr) {
            return Err("Invalid CIDR address".into());
        }
        stanza.push_str(&format!("iface {name} inet static\n    address {cidr}\n"));
        if let Some(gw) = req.gateway.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if !valid_token(gw) {
                return Err("Invalid gateway address".into());
            }
            stanza.push_str(&format!("    gateway {gw}\n"));
        }
    } else {
        stanza.push_str(&format!("iface {name} inet manual\n"));
    }
    if let Some(raw) = req.raw_device.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if !raw.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')) {
            return Err("Invalid raw device name".into());
        }
        stanza.push_str(&format!("    vlan-raw-device {raw}\n"));
    }
    crate::state::save_text(NET_STAGED, &format!("{existing}{stanza}")).map_err(|e| e.to_string())
}

pub fn update_interface(name: &str, req: UpdateInterfaceRequest) -> Result<(), String> {
    let _lock = crate::state::lock();
    let clean = name.trim();
    if clean.is_empty() || clean == "lo" || !clean.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')) {
        return Err("Invalid interface name".into());
    }
    let valid_token = |s: &str| {
        !s.contains('\n')
            && !s.contains('\r')
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '/' | '-' | '_' | ' '))
    };
    let existing = read_staged_or_active();
    let mut kept_lines = Vec::new();
    let mut old_block = Vec::new();
    let mut in_target = false;
    let mut in_target_v6 = false;
    for line in existing.lines() {
        let t = line.trim();
        if let Some(auto_rest) = t.strip_prefix("auto ") {
            let mut others: Vec<&str> = auto_rest.split_whitespace().collect();
            if others.contains(&clean) {
                others.retain(|x| *x != clean);
                if !others.is_empty() {
                    kept_lines.push(format!("auto {}", others.join(" ")));
                }
                continue;
            }
        }
        if t.starts_with(&format!("iface {clean} inet6 ")) {
            in_target = false;
            in_target_v6 = true;
            if req.ipv6_cidr.is_none() {
                kept_lines.push(line.to_string());
            }
            continue;
        }
        if t.starts_with(&format!("iface {clean} ")) {
            in_target_v6 = false;
            in_target = true;
            old_block.push(line.to_string());
            continue;
        }
        if in_target_v6 {
            if t.is_empty() {
                in_target_v6 = false;
                continue;
            }
            if t.starts_with("auto ") || t.starts_with("iface ") || t.starts_with("source") {
                in_target_v6 = false;
                if t.starts_with(&format!("iface {clean} ")) {
                    in_target = true;
                    old_block.push(line.to_string());
                } else {
                    kept_lines.push(line.to_string());
                }
                continue;
            }
            if req.ipv6_cidr.is_none() {
                kept_lines.push(line.to_string());
            }
            continue;
        }
        if in_target && (t.starts_with("auto ") || t.starts_with("iface ") || t.starts_with("source") || t.is_empty()) {
            in_target = false;
        }
        if in_target {
            old_block.push(line.to_string());
        } else {
            kept_lines.push(line.to_string());
        }
    }

    let is_bridge = clean.starts_with("vmbr") || clean.starts_with("br") || old_block.iter().any(|l| l.contains("bridge-ports"));
    let is_bond = clean.starts_with("bond") || old_block.iter().any(|l| l.contains("bond-slaves"));
    let mut new_stanza = String::new();
    if req.autostart.unwrap_or(true) {
        new_stanza.push_str(&format!("\nauto {clean}\n"));
    } else {
        new_stanza.push('\n');
    }

    let cidr = req.cidr.as_deref().map(str::trim).unwrap_or("");
    if !cidr.is_empty() {
        if !valid_token(cidr) {
            return Err("Invalid CIDR address".into());
        }
        new_stanza.push_str(&format!("iface {clean} inet static\n    address {cidr}\n"));
        if let Some(gw) = req.gateway.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if !valid_token(gw) {
                return Err("Invalid gateway address".into());
            }
            new_stanza.push_str(&format!("    gateway {gw}\n"));
        }
    } else if req.dhcp.unwrap_or(false) {
        new_stanza.push_str(&format!("iface {clean} inet dhcp\n"));
    } else {
        new_stanza.push_str(&format!("iface {clean} inet manual\n"));
    }

    if let Some(mtu) = req.mtu.filter(|m| *m >= 576 && *m <= 65536) {
        new_stanza.push_str(&format!("    mtu {mtu}\n"));
    }
    if is_bridge {
        let old_ports = old_block
            .iter()
            .find_map(|l| l.trim().strip_prefix("bridge-ports ").map(|s| s.trim().to_string()));
        let old_vlan_aware = old_block
            .iter()
            .any(|l| l.trim().starts_with("bridge-vlan-aware ") && l.trim().ends_with("yes"));
        let ports = req
            .ports
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .or(old_ports)
            .unwrap_or_else(|| "none".into());
        if !valid_token(&ports) {
            return Err("Invalid bridge ports value".into());
        }
        new_stanza.push_str(&format!("    bridge-ports {ports}\n    bridge-stp off\n    bridge-fd 0\n"));
        if req.vlan_aware.unwrap_or(old_vlan_aware) {
            new_stanza.push_str("    bridge-vlan-aware yes\n    bridge-vids 2-4094\n");
        }
    } else if is_bond {
        for l in &old_block {
            let t = l.trim();
            if t.starts_with("bond-") {
                new_stanza.push_str(&format!("    {t}\n"));
            }
        }
    }
    for l in &old_block {
        let t = l.trim();
        if t.starts_with("vlan-raw-device ") || t.starts_with("dns-") || t.starts_with("up ") || t.starts_with("post-up ") || t.starts_with("pre-down ") {
            new_stanza.push_str(&format!("    {t}\n"));
        }
    }
    if let Some(cmt) = req.comment.as_deref().map(str::trim).filter(|s| !s.is_empty() && !s.contains('\n') && !s.contains('\r')) {
        new_stanza.push_str(&format!("    # {cmt}\n"));
    }
    if let Some(v6) = req.ipv6_cidr.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if !valid_token(v6) {
            return Err("Invalid IPv6 CIDR address".into());
        }
        new_stanza.push_str(&format!("\niface {clean} inet6 static\n    address {v6}\n"));
        if let Some(gw6) = req.ipv6_gateway.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if !valid_token(gw6) {
                return Err("Invalid IPv6 gateway address".into());
            }
            new_stanza.push_str(&format!("    gateway {gw6}\n"));
        }
    }

    let mut result = kept_lines.join("\n");
    result.push_str(&new_stanza);
    crate::state::save_text(NET_STAGED, &result).map_err(|e| format!("Failed writing {NET_STAGED}: {e}"))
}

pub fn delete_interface(name: &str) -> Result<(), String> {
    let _lock = crate::state::lock();
    let clean = name.trim();
    if clean.is_empty() || clean == "lo" || clean == "vmbr0" {
        return Err("Refusing to delete primary management interface (lo/vmbr0)".into());
    }
    let existing = read_staged_or_active();
    let mut out: Vec<String> = Vec::new();
    let mut skip = false;
    for line in existing.lines() {
        let t = line.trim();
        if let Some(auto_rest) = t.strip_prefix("auto ") {
            let mut others: Vec<&str> = auto_rest.split_whitespace().collect();
            if others.contains(&clean) {
                others.retain(|x| *x != clean);
                if !others.is_empty() {
                    out.push(format!("auto {}", others.join(" ")));
                }
                continue;
            }
        }
        if t.starts_with(&format!("iface {clean} ")) {
            skip = true;
            continue;
        }
        if skip && (t.starts_with("auto ") || t.starts_with("iface ") || t.starts_with("source")) {
            skip = false;
        }
        if !skip {
            out.push(line.to_string());
        }
    }
    crate::state::save_text(NET_STAGED, &format!("{}\n", out.join("\n"))).map_err(|e| e.to_string())
}

/// Returns the guests whose bridge the change took away.
pub fn apply_network() -> Result<Vec<String>, String> {
    let (res, lost) = crate::guest_ports::across(reload_network);
    match res {
        Ok(()) => Ok(lost),
        Err(e) if lost.is_empty() => Err(e),
        Err(e) => Err(format!("{e}. These guests have lost their bridge: {}", lost.join(", "))),
    }
}

fn reload_network() -> Result<(), String> {
    let bak_path = "/etc/network/interfaces.timely.bak";
    let had_bak = if std::path::Path::new(NET_STAGED).exists() {
        let backed = std::path::Path::new(NET_ACTIVE).exists() && fs::copy(NET_ACTIVE, bak_path).is_ok();
        fs::copy(NET_STAGED, NET_ACTIVE).map_err(|e| format!("Failed promoting {NET_STAGED}: {e}"))?;
        let _ = fs::remove_file(NET_STAGED);
        backed
    } else {
        false
    };
    // ifupdown2 keeps a file in there and fails without the directory, which
    // Debian 13 does not have.
    let _ = fs::create_dir_all("/etc/iproute2/rt_tables.d");
    let out = Command::new("ifreload")
        .arg("-a")
        .output()
        .map_err(|e| format!("ifreload failed: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if had_bak {
            let _ = fs::copy(bak_path, NET_ACTIVE);
            let _ = Command::new("ifreload").arg("-a").output();
        }
        return Err(err);
    }
    let _ = fs::remove_file(bak_path);
    let _ = Command::new("/usr/sbin/timely-banner").status();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_rules_keep_handed_out_dns_and_block_the_rest() {
        let rules = guest_nat_ruleset("192.168.1.1,169.254.169.253");
        let forward = &rules[rules.find("chain forward").unwrap()..];
        let dns = forward.find("ip daddr { 192.168.1.1, 169.254.169.253 } udp dport 53 accept").unwrap();
        let drop = forward.find("169.254.0.0/16, 172.16.0.0/12").unwrap();
        assert!(dns < drop && drop < forward.find("iifname \"vmbr1\" accept").unwrap());
        assert!(forward.contains("100.64.0.0/10") && forward.contains("tcp dport 53 accept"));
        let nat = guest_isolation_rules(NAT_BRIDGE, "10.10.200.0/24", BLOCKED_FOR_NAT, "1.1.1.1");
        assert!(nat.contains("ip daddr { 100.64.0.0/10, 169.254.0.0/16 } ip daddr != 10.10.200.0/24 drop"));
    }

    #[test]
    fn dns_servers_come_from_the_host_and_the_running_dhcp_server() {
        assert_eq!(dns_servers_csv("nameserver 192.168.1.1\nnameserver 127.0.0.53\nnameserver fe80::1\n"), "192.168.1.1");
        assert_eq!(dns_servers_csv("nameserver 127.0.0.53\n"), "1.1.1.1,8.8.8.8");
        let cmd = "dnsmasq\0--port=0\0--dhcp-option=option:dns-server,192.168.1.1,10.0.0.2\0--x";
        assert_eq!(allowed_dns_csv(Some(cmd), "10.0.0.2,9.9.9.9"), "192.168.1.1,10.0.0.2,9.9.9.9");
        assert_eq!(allowed_dns_csv(None, "9.9.9.9"), "9.9.9.9");
    }

    #[test]
    fn parses_ipv4_and_ipv6_gateways_and_dhcp_without_clobber() {
        let ifaces = "\
auto vmbr0
iface vmbr0 inet static
    address 192.168.100.10/24
    gateway 192.168.100.1
    bridge-ports eth0

iface vmbr0 inet6 static
    address fd00::10/64
    gateway fd00::1

iface eth1 inet dhcp
";
        let meta = parse_interfaces_meta_str(ifaces);
        let vmbr0 = meta.get("vmbr0").unwrap();
        assert_eq!(vmbr0.gateway, "192.168.100.1");
        assert_eq!(vmbr0.ipv6_gateway, "fd00::1");
        assert!(!vmbr0.dhcp);
        assert!(meta.get("eth1").unwrap().dhcp);
    }

    #[test]
    fn normalizes_net_mode_variants() {
        assert_eq!(normalize_net_mode(None).unwrap(), "bridge");
        assert_eq!(normalize_net_mode(Some("")).unwrap(), "bridge");
        assert_eq!(normalize_net_mode(Some("bridge")).unwrap(), "bridge");
        assert_eq!(normalize_net_mode(Some(" NAT ")).unwrap(), "nat");
        assert_eq!(normalize_net_mode(Some("none")).unwrap(), "none");
        assert!(normalize_net_mode(Some("macvlan")).is_err());
    }

    #[test]
    fn finds_the_interfaces_with_a_default_route() {
        let table = "Iface\tDestination\tGateway\tFlags\nvmbr0\t00000000\t0202000A\t0003\nvmbr0\t0002000A\t00000000\t0001\nwg0\t00000000\t00000000\t0001\nvmbr1\t000A0A0A\t00000000\t0001\n";
        assert_eq!(default_route_interfaces(table), ["vmbr0", "wg0"]);
        assert!(default_route_interfaces("Iface\tDestination\n").is_empty());
    }
}
