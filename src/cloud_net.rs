//! The networks of Timely Cloud customers.
//!
//! Every customer has a bridge and addresses of their own. Their servers reach
//! each other and the internet, and nothing else: no server of another customer,
//! no other guest, nothing that listens on this host, and no network that the
//! host is in. The rules are in a table of their own, so that other settings of
//! the firewall or of NAT cannot take them away, and a bridge without rules is
//! closed.

use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;

use crate::guest_dhcp::Service;

const PREFIX: &str = "tcloud";
/// 10.201.0.0/24 and the following ones.
const FIRST: u32 = u32::from_be_bytes([10, 201, 0, 0]);
const NETS: u16 = 2000;
/// The first address for a server; the ones before are for the host.
const FIRST_HOST: u8 = 10;
const LAST_HOST: u8 = 250;

/// What no customer reaches: private, link-local, shared, reserved and multicast
/// addresses. The networks this host is in are added.
const CLOSED: &str = "0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3";

pub fn bridge(net: u16) -> String {
    format!("{PREFIX}{net}")
}

/// The number in the name of a bridge, if it is one of these.
pub fn number(bridge: &str) -> Option<u16> {
    bridge.trim().strip_prefix(PREFIX)?.parse().ok().filter(|n| (1..=NETS).contains(n))
}

fn base(net: u16) -> u32 {
    FIRST + u32::from(net) * 256
}

fn address(net: u16, host: u8) -> Ipv4Addr {
    Ipv4Addr::from(base(net) + u32::from(host))
}

fn gateway(net: u16) -> Ipv4Addr {
    address(net, 1)
}

/// Follows from the address, so that it stays when the server is made anew.
pub fn mac(ip: Ipv4Addr) -> String {
    let [_, b, c, d] = ip.octets();
    format!("52:54:C1:{b:02X}:{c:02X}:{d:02X}")
}

/// The next free address in a network.
pub fn free_address(net: u16, used: &[String]) -> Result<Ipv4Addr, String> {
    (FIRST_HOST..=LAST_HOST)
        .map(|host| address(net, host))
        .find(|ip| !used.iter().any(|u| *u == ip.to_string()))
        .ok_or_else(|| "There is no free address left for this customer".into())
}

/// `10.1.2.0/24` or `10.1.2.3`, as first and last address.
fn range(text: &str) -> Option<(u32, u32)> {
    let (ip, len) = text.split_once('/').unwrap_or((text, "32"));
    let (ip, len) = (u32::from(ip.parse::<Ipv4Addr>().ok()?), len.parse::<u32>().ok().filter(|l| *l <= 32)?);
    let host = if len == 0 { u32::MAX } else { (1u64 << (32 - len)) as u32 - 1 };
    Some((ip & !host, ip | host))
}

/// Networks this host is in or has a route to, from `ip -4 route show`. The
/// default route is not one of them.
fn routed(routes: &str) -> Vec<String> {
    let mut out: Vec<String> = routes
        .lines()
        .filter(|l| !l.contains(&format!("dev {PREFIX}")))
        .filter_map(|l| {
            let mut words = l.split_whitespace();
            let first = words.next()?;
            let net = if matches!(first, "unreachable" | "blackhole" | "prohibit") { words.next()? } else { first };
            range(net).filter(|(from, to)| to - from < 1 << 24).map(|_| net.to_string())
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

fn host_routes() -> Vec<String> {
    let out = Command::new("ip").args(["-4", "route", "show"]).output().map(|o| o.stdout).unwrap_or_default();
    routed(&String::from_utf8_lossy(&out))
}

/// A number for a new customer. No network of the host may have its addresses.
pub fn free_number(used: &[u16]) -> Result<u16, String> {
    choose(used, &host_routes())
}

fn choose(used: &[u16], routes: &[String]) -> Result<u16, String> {
    let taken: Vec<(u32, u32)> = routes.iter().filter_map(|r| range(r)).collect();
    (1..=NETS)
        .filter(|n| !used.contains(n))
        .find(|n| !taken.iter().any(|(from, to)| *from <= base(*n) + 255 && *to >= base(*n)))
        .ok_or_else(|| "There is no free network left for a new customer".into())
}

fn ruleset(nets: &[u16], routes: &[String]) -> String {
    let own: String = nets
        .iter()
        .map(|n| {
            let (b, net, gw) = (bridge(*n), format!("{}/24", address(*n, 0)), gateway(*n));
            format!(
                "    iifname \"{b}\" ip daddr {{ 255.255.255.255, {gw} }} udp dport 67 accept\n\
                 \x20   iifname \"{b}\" ip saddr {net} ip daddr {gw} meta l4proto {{ tcp, udp }} th dport 53 accept\n\
                 \x20   iifname \"{b}\" ip saddr {net} ip daddr {gw} icmp type echo-request accept\n"
            )
        })
        .collect();
    // With br_netfilter also what stays on a bridge comes along here.
    let same: String = nets.iter().map(|n| bridge(*n)).map(|b| format!("    iifname \"{b}\" oifname \"{b}\" accept\n")).collect();
    let sources: String = nets.iter().map(|n| format!("    iifname \"{}\" ip saddr != {}/24 drop\n", bridge(*n), address(*n, 0))).collect();
    let masquerade: String = nets.iter().map(|n| format!("    ip saddr {}/24 oifname != \"{PREFIX}*\" masquerade\n", address(*n, 0))).collect();
    let closed = std::iter::once(CLOSED.to_string()).chain(routes.iter().cloned()).collect::<Vec<_>>().join(", ");
    format!(
        "table inet timely_cloud\ndelete table inet timely_cloud\ntable inet timely_cloud {{\n\
         \x20 set closed {{ type ipv4_addr; flags interval; auto-merge; elements = {{ {closed} }} }}\n\
         \x20 chain input {{\n    type filter hook input priority filter - 10; policy accept;\n    iifname \"{PREFIX}*\" jump to_host\n  }}\n\
         \x20 chain to_host {{\n    ct state established,related accept\n{own}    drop\n  }}\n\
         \x20 chain forward {{\n    type filter hook forward priority filter - 10; policy accept;\n{same}    iifname \"{PREFIX}*\" jump going_out\n    oifname \"{PREFIX}*\" jump coming_in\n  }}\n\
         \x20 chain going_out {{\n    meta nfproto != ipv4 drop\n{sources}    ct state established,related accept\n    ip daddr @closed drop\n    oifname \"{PREFIX}*\" drop\n  }}\n\
         \x20 chain coming_in {{\n    ct state established,related accept\n    ct status dnat accept\n    drop\n  }}\n\
         \x20 chain postrouting {{\n    type nat hook postrouting priority srcnat; policy accept;\n{masquerade}  }}\n}}\n"
    )
}

/// Load the rules if they are not in place, or not for these networks. Returns
/// whether somebody had taken them away.
fn protect(nets: &[u16], always: bool) -> Result<bool, String> {
    static DONE: Mutex<String> = Mutex::new(String::new());
    let rules = ruleset(nets, &host_routes());
    let mut done = DONE.lock().unwrap_or_else(|e| e.into_inner());
    let there = || Command::new("nft").args(["list", "table", "inet", "timely_cloud"]).output().is_ok_and(|o| o.status.success());
    let gone = !done.is_empty() && !there();
    if always || *done != rules || gone {
        crate::network::load_nft(&rules).map_err(|e| format!("The rules that keep customers apart could not be loaded: {e}"))?;
        *done = rules;
    }
    Ok(gone)
}

fn exists(net: u16) -> bool {
    Path::new("/sys/class/net").join(bridge(net)).exists()
}

fn ip(args: &[&str]) -> Result<(), String> {
    let out = Command::new("ip").args(args).output().map_err(|e| format!("ip: {e}"))?;
    if out.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&out.stderr).trim().to_string()) }
}

/// Before a server of the network starts: the rules first, then the bridge.
/// Without the rules there is no network, and the server does not start.
pub fn ensure(net: u16) -> Result<(), String> {
    let nets = crate::cloud::networks();
    if !nets.contains(&net) {
        return Err(format!("The network {} belongs to no Timely Cloud customer of this host. Choose another network in the settings of the container", bridge(net)));
    }
    let name = bridge(net);
    let lock = crate::state::lock();
    protect(&nets, true)?;
    let new = !exists(net);
    let failed = |e: String| format!("The network of this customer could not be made: {e}");
    if new {
        ip(&["link", "add", "name", &name, "type", "bridge"]).map_err(failed)?;
    }
    // Nothing of the host answers over IPv6 there.
    let _ = fs::write(format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6"), "1");
    ip(&["addr", "replace", &format!("{}/24", gateway(net)), "dev", &name]).map_err(failed)?;
    ip(&["link", "set", &name, "up"]).map_err(failed)?;
    let _ = fs::write("/proc/sys/net/ipv4/ip_forward", "1");
    drop(lock);
    // A firewall of the administrator that refuses what it does not know has to
    // know the bridge, or there is no DHCP.
    if new && crate::firewall::get_fw_options().enabled {
        if let Err(e) = crate::firewall::apply_nftables() {
            eprintln!("Firewall: {e}");
        }
    }
    if let Some(service) = service(net) {
        crate::guest_dhcp::update(&service)?;
    }
    Ok(())
}

/// DHCP hands out only the addresses that belong to the servers.
fn service(net: u16) -> Option<Service> {
    exists(net).then(|| Service {
        bridge: bridge(net),
        address: Some((gateway(net), 24)),
        range: format!("{},static,255.255.255.0", address(net, 0)),
        pid_file: format!("/run/timely-cloud{net}-dnsmasq.pid"),
        lease_file: format!("/run/timely-cloud{net}-dnsmasq.leases"),
        only: Some(crate::cloud::addresses(net).iter().filter_map(|a| a.parse().ok()).map(|a| (mac(a), a)).collect()),
    })
}

pub(crate) fn guest_services() -> Vec<Service> {
    crate::cloud::networks().into_iter().filter_map(service).collect()
}

pub(crate) fn bridges() -> Vec<String> {
    crate::cloud::networks().into_iter().filter(|n| exists(*n)).map(bridge).collect()
}

/// Called every few seconds: somebody may have emptied nftables, and the host
/// may be in another network now.
pub fn keep() {
    let nets = crate::cloud::networks();
    let there: Vec<u16> = fs::read_dir("/sys/class/net").into_iter().flatten().flatten().filter_map(|e| number(&e.file_name().to_string_lossy())).collect();
    if nets.is_empty() && there.is_empty() {
        return;
    }
    let _lock = crate::state::lock();
    match protect(&nets, false) {
        Ok(false) => {}
        Ok(true) => {
            println!("The rules that keep customers apart were gone and are loaded again");
            // The ports of the servers went with them.
            crate::nat::apply_all();
        }
        Err(e) => eprintln!("{e}"),
    }
    // Of customers that are gone. One that still has a server on it stays.
    for net in there.into_iter().filter(|n| !nets.contains(n)) {
        let name = bridge(net);
        let empty = fs::read_dir(format!("/sys/class/net/{name}/brif")).is_ok_and(|mut d| d.next().is_none());
        if empty {
            if let Some(service) = service(net) {
                crate::guest_dhcp::forget(&service);
            }
            let _ = ip(&["link", "del", &name]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_addresses() {
        assert_eq!((bridge(3), number("tcloud3"), number("vmbr1"), number("tcloud0"), number("tcloudx")), ("tcloud3".into(), Some(3), None, None, None));
        assert_eq!((gateway(1).to_string(), gateway(300).to_string()), ("10.201.1.1".into(), "10.202.44.1".into()));
        assert_eq!(free_address(1, &["10.201.1.10".into()]).unwrap().to_string(), "10.201.1.11");
        let all: Vec<String> = (0..=255).map(|h| address(1, h).to_string()).collect();
        assert!(free_address(1, &all).is_err());
        let m = mac("10.201.1.10".parse().unwrap());
        assert_eq!(m, "52:54:C1:C9:01:0A");
        assert!(crate::kvm::valid_mac(&m));
        // As many bridges as there are names for: 15 characters at most.
        assert!(bridge(NETS).len() <= 15 && gateway(NETS).is_private());
    }

    #[test]
    fn a_network_of_the_host_is_not_used_twice() {
        let routes = routed("default via 192.168.1.1 dev vmbr0\n10.201.0.0/22 dev wg0 scope link\n192.168.1.0/24 dev vmbr0 proto kernel\n10.201.9.0/24 dev tcloud9 proto kernel\nblackhole 10.9.0.0/16\n10.201.5.7 dev x\n128.0.0.0/1 dev tun0\n");
        assert_eq!(routes, ["10.201.0.0/22", "10.201.5.7", "10.9.0.0/16", "192.168.1.0/24"]);
        assert_eq!(choose(&[], &routes).unwrap(), 4);
        assert_eq!(choose(&[4], &routes).unwrap(), 6);
        assert_eq!(range("0.0.0.0/0"), Some((0, u32::MAX)));
        assert_eq!(range("10.0.0.5"), Some((0x0a000005, 0x0a000005)));
    }

    #[test]
    fn a_bridge_without_rules_is_closed() {
        let rules = ruleset(&[1, 2], &["203.0.113.0/24".into()]);
        let chain = |name: &str| rules.split(&format!("chain {name} {{")).nth(1).unwrap().split("  }\n").next().unwrap().to_string();
        assert!(chain("to_host").trim_end().ends_with("drop") && chain("coming_in").trim_end().ends_with("drop"));
        assert!(rules.contains("iifname \"tcloud*\" jump to_host") && rules.contains("203.0.113.0/24"));
        // The address of the sender is checked before anything is let through.
        let out = chain("going_out");
        assert!(out.find("saddr != 10.201.2.0/24 drop").unwrap() < out.find("established").unwrap());
        assert!(!chain("to_host").contains("8006"));
    }
}
