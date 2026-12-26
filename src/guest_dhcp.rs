//! DHCP and DNS for the guests on the bridges that TimelyVE serves.
//!
//! Two DHCP servers on one bridge answer the same guests, and whoever is
//! faster decides about their DNS. So this one stays away while there is
//! another one, and this is looked at again and again, because the other one
//! may start later. Guests get the address of the bridge as DNS server: the
//! resolvers of the host are often in the LAN, where guests may not go.

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long another server has to be gone before this one takes over. A
/// restart of it, or a start of the host, must not be enough.
const GONE: Duration = Duration::from_secs(300);
/// The same for a DNS server of the host. It could not start again with ours on
/// its port.
const PORT_FREE: Duration = Duration::from_secs(30);
/// Remembers other servers over a restart. At the start of the host they may
/// come later than the panel.
const SEEN_FILE: &str = "/var/lib/timely/other-dhcp.json";
const LOCK_FILE: &str = "/run/timely/guest-dhcp.lock";

#[derive(Debug, Clone, PartialEq)]
pub struct Service {
    pub bridge: String,
    /// Of the bridge, with the prefix length.
    pub address: Option<(Ipv4Addr, u8)>,
    /// As dnsmasq takes it, without the lease time.
    pub range: String,
    pub pid_file: String,
    pub lease_file: String,
    /// Only these guests get an address, always the same one. Such a network is
    /// closed: its guests learn no names of the LAN and get no resolver there.
    pub only: Option<Vec<(String, Ipv4Addr)>>,
}

/// Who answers the DNS queries of the guests.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Dns {
    /// Our server, on the address of the bridge only.
    Own,
    /// One of the host, which answers on that address already.
    Host,
    /// Port 53 is taken by a server that does not answer guests: they get the
    /// resolvers of the host.
    Upstream,
}

#[derive(Debug, Clone, PartialEq)]
enum State {
    Serving(Dns),
    Other(String),
    /// The other server is not there at the moment.
    Waiting(String),
    Failed(String),
}

#[derive(Debug, Clone)]
struct Memory {
    state: State,
    gone_since: Option<Instant>,
    /// Port 53, while the DNS server of the host is restarted or gone.
    free_since: Option<Instant>,
    asked: Option<Instant>,
}

static MEMORY: Mutex<BTreeMap<String, Memory>> = Mutex::new(BTreeMap::new());

/// Empty if it cannot be read.
fn read(path: impl AsRef<Path>) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

fn run(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program).args(args).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

// --- other DHCP servers -----------------------------------------------------

/// A process with a socket on the DHCP port.
#[derive(Debug, Clone, PartialEq)]
struct Listener {
    /// The interface it is bound to, if it is.
    device: Option<String>,
    address: String,
    pid: u32,
}

/// From `ss -Hulnp`: `UNCONN 0 0 0.0.0.0%vmbr1:67 0.0.0.0:* users:(("dnsmasq",pid=5,fd=4))`.
fn parse_listeners(ss: &str) -> Vec<Listener> {
    let mut out = Vec::new();
    for line in ss.lines() {
        let Some(local) = line.split_whitespace().nth(3).and_then(|l| l.strip_suffix(":67")) else { continue };
        let (address, device) = match local.split_once('%') {
            Some((a, d)) => (a, Some(d.to_string())),
            None => (local, None),
        };
        let mut pids: Vec<u32> = line.split("pid=").skip(1).filter_map(|p| p.split(',').next()?.parse().ok()).collect();
        pids.dedup();
        if pids.is_empty() {
            pids.push(0);
        }
        out.extend(pids.into_iter().map(|pid| Listener { device: device.clone(), address: address.trim_matches(['[', ']']).into(), pid }));
    }
    out
}

fn command_line(pid: u32) -> Vec<String> {
    let raw = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    raw.split(|b| *b == 0).filter(|a| !a.is_empty()).map(|a| String::from_utf8_lossy(a).into_owned()).collect()
}

/// dnsmasq of the panel, of any version.
fn is_ours(args: &[String]) -> bool {
    args.iter().any(|a| a.strip_prefix("--pid-file=/run/timely-").is_some_and(|rest| rest.ends_with(".pid")))
}

/// The settings of a DHCP server that can be found: its arguments, the files
/// they name, and the usual places. `root` is where the process sees `/`.
fn settings_of(args: &[String], root: &Path) -> String {
    let mut files: Vec<PathBuf> = Vec::new();
    let mut dirs: Vec<PathBuf> = Vec::new();
    let program = args.first().and_then(|a| a.rsplit('/').next()).unwrap_or("").to_string();
    let mut text = args.join("\n");
    let mut named = false;
    let mut rest = args.iter().skip(1);
    while let Some(arg) = rest.next() {
        let value = |long: &str, short: &str, next: Option<&String>| -> Option<String> {
            if let Some(v) = arg.strip_prefix(long) {
                return v.strip_prefix('=').map(String::from).or_else(|| next.cloned());
            }
            arg.strip_prefix(short).map(|v| if v.is_empty() { next.cloned().unwrap_or_default() } else { v.to_string() })
        };
        let next = rest.clone().next();
        if let Some(f) = value("--conf-file", "-C", next).or_else(|| (arg == "-cf" || arg == "-c").then(|| next.cloned()).flatten()) {
            files.push(f.into());
            named = true;
        } else if let Some(d) = value("--conf-dir", "-7", next) {
            dirs.push(d.split(',').next().unwrap_or("").into());
        }
    }
    let usual: &[&str] = match program.as_str() {
        "dnsmasq" if named => &[],
        "dnsmasq" => &["/etc/dnsmasq.conf"],
        p if p.starts_with("pihole") => &["/etc/pihole/pihole.toml", "/etc/pihole/setupVars.conf"],
        p if p.starts_with("dhcpd") => &["/etc/default/isc-dhcp-server", "/etc/dhcp/dhcpd.conf"],
        p if p.starts_with("kea") => &["/etc/kea/kea-dhcp4.conf"],
        p if p.starts_with("udhcpd") => &["/etc/udhcpd.conf"],
        _ => &[],
    };
    files.extend(usual.iter().map(PathBuf::from));
    let inside = |p: &Path| root.join(p.strip_prefix("/").unwrap_or(p));
    let mut depth = 0;
    while (!files.is_empty() || !dirs.is_empty()) && depth < 100 {
        depth += 1;
        if let Some(dir) = dirs.pop() {
            files.extend(fs::read_dir(inside(&dir)).into_iter().flatten().flatten().map(|e| dir.join(e.file_name())));
            continue;
        }
        let Some(file) = files.pop() else { break };
        for line in read(inside(&file)).lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if let Some(f) = line.strip_prefix("conf-file=") {
                files.push(f.trim().into());
            } else if let Some(d) = line.strip_prefix("conf-dir=") {
                dirs.push(d.split(',').next().unwrap_or("").trim().into());
            }
            text.push('\n');
            text.push_str(line);
        }
    }
    text
}

fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '*'))).filter(|w| !w.is_empty())
}

/// Whether a server with these settings serves the bridge, when its socket
/// does not say. `None` if the settings do not either.
fn settings_name(text: &str, bridge: &str, net: Option<(Ipv4Addr, u8)>, interfaces: &[String]) -> Option<bool> {
    let excluded: Vec<&str> = text
        .lines()
        .filter_map(|l| l.trim_start_matches('-').strip_prefix("no-dhcp-interface=").or_else(|| l.trim_start_matches('-').strip_prefix("except-interface=")))
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .collect();
    if excluded.contains(&bridge) {
        return Some(false);
    }
    let named = |w: &str, iface: &str| w == iface || w.strip_suffix('*').is_some_and(|p| !p.is_empty() && iface.starts_with(p));
    if words(text).any(|w| named(w, bridge)) {
        return Some(true);
    }
    if interfaces.iter().any(|i| i != bridge && !excluded.contains(&i.as_str()) && words(text).any(|w| named(w, i))) {
        return Some(false);
    }
    // No interface: the addresses tell.
    let ranges: Vec<Ipv4Addr> = text
        .lines()
        .filter(|l| ["dhcp-range", "range", "subnet", "pool", "start", "dhcp.start", "dhcp_start"].iter().any(|k| l.trim_start_matches(['-', ' ', '"', '{']).to_ascii_lowercase().starts_with(k)))
        .flat_map(words)
        .filter_map(|w| w.parse().ok())
        .collect();
    let (address, prefix) = net?;
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix.min(32))) };
    if ranges.is_empty() {
        return None;
    }
    Some(ranges.iter().any(|r| u32::from(*r) & mask == u32::from(address) & mask))
}

/// Interfaces of the host, without those of guests.
fn host_interfaces() -> Vec<String> {
    fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n != "lo" && !n.starts_with("tap") && !n.starts_with("veth"))
        .collect()
}

fn describe(args: &[String], pid: u32) -> String {
    let mut line = args.join(" ");
    if line.is_empty() {
        line = "unknown program".into();
    }
    if let Some((at, _)) = line.char_indices().nth(120) {
        line.truncate(at);
        line.push('…');
    }
    if pid == 0 { line } else { format!("{line} (process {pid})") }
}

/// Another DHCP server that serves the bridge now.
fn running_server(service: &Service) -> Option<String> {
    let sockets = parse_listeners(&run("ss", &["-Hulnp", "sport = :67"])?);
    let interfaces = host_interfaces();
    sockets.into_iter().find_map(|s| {
        let args = command_line(s.pid);
        if is_ours(&args) {
            return None;
        }
        let serves = match (&s.device, s.address.parse::<Ipv4Addr>()) {
            (Some(device), _) => *device == service.bridge,
            (None, Ok(ip)) if !ip.is_unspecified() => service.address.is_some_and(|(a, _)| a == ip),
            // On all addresses. One that says nothing about itself may well
            // be there for the guests.
            _ => {
                let text = settings_of(&args, Path::new(&format!("/proc/{}/root", s.pid)));
                settings_name(&text, &service.bridge, service.address, &interfaces).unwrap_or(true)
            }
        };
        serves.then(|| describe(&args, s.pid))
    })
}

/// One that is set up to start with the host and serves the bridge: dnsmasq of
/// the distribution, or a service of the administrator.
fn configured_server(service: &Service) -> Option<String> {
    let interfaces = host_interfaces();
    let mut units: Vec<PathBuf> = Vec::new();
    for wants in fs::read_dir("/etc/systemd/system").into_iter().flatten().flatten().filter(|e| e.file_name().to_string_lossy().ends_with(".wants")) {
        units.extend(fs::read_dir(wants.path()).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "service")));
    }
    units.iter().find_map(|unit| {
        let name = unit.file_name()?.to_string_lossy().into_owned();
        if name.starts_with("timely-") {
            return None;
        }
        let start = read(unit).lines().filter_map(|l| l.trim().strip_prefix("ExecStart=").map(|c| c.trim_start_matches(['-', '@', '+', '!', ':']).to_string())).next()?;
        let args: Vec<String> = if name == "dnsmasq.service" {
            vec!["dnsmasq".into(), "-7".into(), "/etc/dnsmasq.d".into()]
        } else {
            start.split_whitespace().map(String::from).collect()
        };
        let program = args.first()?.rsplit('/').next()?.to_string();
        if !["dnsmasq", "dhcpd", "kea-dhcp4", "udhcpd"].contains(&program.as_str()) {
            return None;
        }
        let text = settings_of(&args, Path::new("/"));
        let dhcp = program != "dnsmasq" || text.lines().any(|l| l.trim_start_matches('-').starts_with("dhcp-range"));
        (dhcp && settings_name(&text, &service.bridge, service.address, &interfaces) == Some(true)).then_some(name)
    })
}

fn seen() -> BTreeMap<String, String> {
    serde_json::from_str(&read(SEEN_FILE)).unwrap_or_default()
}

fn remember(bridge: &str, who: Option<&str>) {
    let _lock = crate::state::lock();
    let mut all = seen();
    let before = all.clone();
    match who {
        // The process number changes, the server does not.
        Some(w) => all.insert(bridge.into(), w.split(" (process ").next().unwrap_or(w).into()),
        None => all.remove(bridge),
    };
    if all != before {
        crate::state::save_json_or_log(SEEN_FILE, &all);
    }
}

// --- DNS --------------------------------------------------------------------

/// Nameservers in resolv.conf, of any kind.
fn has_resolver(resolv_conf: &str) -> bool {
    resolv_conf.lines().filter_map(|l| l.trim().strip_prefix("nameserver")).any(|ip| ip.trim().split('%').next().is_some_and(|i| i.parse::<IpAddr>().is_ok()))
}

fn port_is_free(address: Ipv4Addr) -> bool {
    let at = SocketAddr::from((address, 53));
    UdpSocket::bind(at).is_ok() && TcpListener::bind(at).is_ok()
}

const TYPE_A: u8 = 1;
const TYPE_TXT: u8 = 16;
const CLASS_IN: u8 = 1;
const CLASS_CHAOS: u8 = 3;

fn query(name: [&str; 2], kind: u8, class: u8) -> Vec<u8> {
    let mut q = vec![0x54, 0x4d, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name {
        q.push(label.len() as u8);
        q.extend(label.as_bytes());
    }
    q.extend([0, 0, kind, 0, class]);
    q
}

/// The result code of a reply to [`query`].
fn result_code(reply: &[u8]) -> Option<u8> {
    (reply.len() >= 12 && reply[..2] == [0x54, 0x4d] && reply[2] & 0x80 != 0).then(|| reply[3] & 0x0f)
}

/// Whether the replies come from a server that resolves names for guests. It
/// may have no connection at the moment, as at the start of the host: found, no
/// such name and "failed" all come from one that tries. dnsmasq without a
/// connection refuses or says nothing, but it does tell its name.
fn resolves(reply: Option<&[u8]>, name: impl FnOnce() -> Option<Vec<u8>>) -> bool {
    match reply.and_then(result_code) {
        Some(0 | 2 | 3) => true,
        _ => name().is_some_and(|n| result_code(&n) == Some(0) && n.windows(7).any(|w| w == b"dnsmasq")),
    }
}

/// Whether a DNS server on the address of the bridge answers. The query comes
/// from the network of the guests, since many servers go by that.
fn answers_guests(address: Ipv4Addr) -> bool {
    let ask = |query: Vec<u8>| -> Option<Vec<u8>> {
        let socket = UdpSocket::bind((address, 0)).ok()?;
        socket.connect((address, 53)).ok()?;
        socket.set_read_timeout(Some(Duration::from_millis(1500))).ok()?;
        socket.send(&query).ok()?;
        let mut buf = vec![0u8; 1500];
        let n = socket.recv(&mut buf).ok()?;
        buf.truncate(n);
        Some(buf)
    };
    let example = || ask(query(["example", "com"], TYPE_A, CLASS_IN));
    resolves(example().or_else(example).as_deref(), || ask(query(["version", "bind"], TYPE_TXT, CLASS_CHAOS)))
}

// --- our server -------------------------------------------------------------

fn arguments(service: &Service, dns: Dns, resolver: bool, upstream: &str) -> Vec<String> {
    let mut args: Vec<String> = [
        "--conf-file=/dev/null".to_string(),
        format!("--interface={}", service.bridge),
        "--bind-interfaces".into(),
        "--except-interface=lo".into(),
        "--no-hosts".into(),
        format!("--dhcp-range={},12h", service.range),
        format!("--dhcp-leasefile={}", service.lease_file),
        format!("--pid-file={}", service.pid_file),
        "--dhcp-authoritative".into(),
    ]
    .into();
    args.push(if dns == Dns::Own { "--port=53".into() } else { "--port=0".into() });
    if let Some((address, _)) = service.address {
        args.push(format!("--dhcp-option=option:router,{address}"));
    }
    match (dns, service.address) {
        (Dns::Upstream, _) | (_, None) => args.push(format!("--dhcp-option=option:dns-server,{upstream}")),
        (_, Some((address, _))) => args.push(format!("--dhcp-option=option:dns-server,{address}")),
    }
    // It reads resolv.conf of the host and notices changes.
    if dns == Dns::Own && !resolver {
        args.push("--no-resolv".into());
        args.extend(crate::network::PUBLIC_DNS.split(',').map(|s| format!("--server={s}")));
    }
    if let Some(guests) = &service.only {
        args.extend(["--domain-needed", "--bogus-priv", "--stop-dns-rebind"].map(String::from));
        args.extend(guests.iter().map(|(mac, ip)| format!("--dhcp-host={mac},{ip}")));
    }
    args
}

/// Processes of ours for this bridge, also when the pid file is lost.
fn own_processes(service: &Service) -> Vec<(u32, Vec<String>)> {
    let wanted = format!("--pid-file={}", service.pid_file);
    let mut pids: Vec<u32> = read(&service.pid_file).trim().parse().into_iter().collect();
    pids.extend(parse_listeners(&run("ss", &["-Hulnp", "sport = :67"]).unwrap_or_default()).iter().map(|l| l.pid));
    pids.sort_unstable();
    pids.dedup();
    pids.into_iter().map(|pid| (pid, command_line(pid))).filter(|(_, args)| args.contains(&wanted)).collect()
}

pub fn runs(service: &Service) -> bool {
    !own_processes(service).is_empty()
}

fn stop(service: &Service) -> bool {
    let running = own_processes(service);
    for (pid, _) in &running {
        let _ = Command::new("kill").arg(pid.to_string()).status();
    }
    for _ in 0..30 {
        if running.iter().all(|(pid, _)| !Path::new(&format!("/proc/{pid}")).exists()) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = fs::remove_file(&service.pid_file);
    !running.is_empty()
}

/// Keep the DNS server on the address of a bridge from being reached through
/// other interfaces, i.e. from the LAN and the internet.
fn protect(services: &[Service]) -> Result<(), String> {
    let mut rules = String::new();
    for bridge in services.iter().map(|s| &s.bridge) {
        let text = run("ip", &["-o", "addr", "show", "dev", bridge]).unwrap_or_default();
        for (kind, family) in [("inet", "ip"), ("inet6", "ip6")] {
            let list: Vec<&str> = text
                .lines()
                .filter_map(|l| {
                    let mut cols = l.split_whitespace().skip(2);
                    (cols.next()? == kind).then(|| cols.next()?.split('/').next()).flatten()
                })
                .collect();
            if !list.is_empty() {
                rules.push_str(&format!("    iifname != {{ \"lo\", \"{bridge}\" }} {family} daddr {{ {} }} meta l4proto {{ tcp, udp }} th dport 53 drop\n", list.join(", ")));
            }
        }
    }
    static DONE: Mutex<Option<String>> = Mutex::new(None);
    let mut done = DONE.lock().unwrap_or_else(|e| e.into_inner());
    // Somebody may have flushed all tables.
    let in_place = run("nft", &["list", "table", "inet", "timely_guest_dns"]).is_some();
    if done.as_ref() == Some(&rules) && in_place != rules.is_empty() {
        return Ok(());
    }
    let table = if rules.is_empty() {
        String::new()
    } else {
        format!("table inet timely_guest_dns {{\n  chain input {{\n    type filter hook input priority filter - 6; policy accept;\n{rules}  }}\n}}\n")
    };
    crate::network::load_nft(&format!("table inet timely_guest_dns\ndelete table inet timely_guest_dns\n{table}"))?;
    *done = Some(rules);
    Ok(())
}

/// The DNS mode of a server of ours, from its arguments.
fn mode_of(args: &[String], service: &Service) -> Dns {
    if args.iter().any(|a| a == "--port=53") {
        return Dns::Own;
    }
    let bridge = service.address.map(|(a, _)| format!("--dhcp-option=option:dns-server,{a}"));
    if bridge.is_some_and(|b| args.contains(&b)) { Dns::Host } else { Dns::Upstream }
}

/// Which DNS the guests get. What works already is only changed for a reason
/// that lasts, so that a short failure does not reach the guests. `free` says
/// for how long nobody has had port 53 of the bridge.
fn choose_dns(current: Option<Dns>, may_own: bool, free: Option<Duration>, answers: impl FnOnce() -> bool) -> Dns {
    match (current, free) {
        (Some(Dns::Own), _) if may_own => Dns::Own,
        (Some(Dns::Host), None) => Dns::Host,
        (Some(Dns::Host), Some(time)) if time < PORT_FREE => Dns::Host,
        (_, Some(_)) if may_own => Dns::Own,
        (_, None) if answers() => Dns::Host,
        _ => Dns::Upstream,
    }
}

fn serve(service: &Service, before: Option<&Memory>, may_own: bool, next: &mut Memory) -> State {
    let running = own_processes(service);
    let mut current = running.first().map(|(_, args)| mode_of(args, service));
    // Not a decision of this version: an earlier one always gave the guests
    // the resolvers of the host.
    if current == Some(Dns::Upstream) && !before.is_some_and(|m| matches!(m.state, State::Serving(_))) {
        current = None;
    }
    let dns = match service.address {
        None => Dns::Upstream,
        Some((address, _)) => {
            if current != Some(Dns::Own) && port_is_free(address) {
                next.free_since = before.and_then(|m| m.free_since).or_else(|| Some(Instant::now()));
            }
            let ask = current.is_none() || before.and_then(|m| m.asked).is_none_or(|t| t.elapsed() > Duration::from_secs(20));
            // Not taken by somebody else, but by us.
            let free = if current == Some(Dns::Own) { Some(Duration::ZERO) } else { next.free_since.map(|t| t.elapsed()) };
            choose_dns(current, may_own, free, || {
                if ask {
                    next.asked = Some(Instant::now());
                }
                ask && answers_guests(address)
            })
        }
    };
    let upstream = if service.only.is_some() { crate::network::PUBLIC_DNS.into() } else { crate::network::host_dns_servers_csv() };
    let args = arguments(service, dns, has_resolver(&read("/etc/resolv.conf")), &upstream);
    if running.len() == 1 && running[0].1.get(1..).is_some_and(|a| a == args.as_slice()) {
        return State::Serving(dns);
    }
    stop(service);
    // Before it runs, so that there is no moment without the rules.
    if dns == Dns::Own {
        if let Err(e) = protect(&[&serving(Some(service))[..], std::slice::from_ref(service)].concat()) {
            eprintln!("DNS for guests on {} is not started, because it could not be closed to other networks: {e}", service.bridge);
            return serve_without_dns(service, &upstream);
        }
    }
    match start(&args) {
        Ok(()) => State::Serving(dns),
        // Somebody took the port in between.
        Err(_) if dns == Dns::Own => serve_without_dns(service, &upstream),
        Err(e) => State::Failed(e),
    }
}

fn serve_without_dns(service: &Service, upstream: &str) -> State {
    match start(&arguments(service, Dns::Upstream, true, upstream)) {
        Ok(()) => State::Serving(Dns::Upstream),
        Err(e) => State::Failed(e),
    }
}

fn start(args: &[String]) -> Result<(), String> {
    let _ = fs::create_dir_all("/run/timely");
    let out = Command::new("dnsmasq").args(args).output().map_err(|e| format!("dnsmasq: {e}"))?;
    if out.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&out.stderr).trim().trim_start_matches("dnsmasq: ").to_string()) }
}

/// Bridges with a DNS server of ours, without `except`.
fn serving(except: Option<&Service>) -> Vec<Service> {
    let mut all = services();
    all.retain(|s| except.is_none_or(|e| e.bridge != s.bridge) && own_processes(s).first().is_some_and(|(_, args)| mode_of(args, s) == Dns::Own));
    all
}

// --- all bridges ------------------------------------------------------------

/// Bridges with guests whose DHCP server is ours, unless there is another one.
pub fn services() -> Vec<Service> {
    let mut out = crate::network::guest_services();
    out.extend(crate::sdn::guest_services());
    out.extend(crate::cloud_net::guest_services());
    out.retain(|s| Path::new("/sys/class/net").join(&s.bridge).exists());
    out
}

/// Start, stop or leave alone, whatever is right for the bridge now. Returns
/// an error if guests are without a DHCP server.
pub fn update(service: &Service) -> Result<(), String> {
    let _ = fs::create_dir_all("/run/timely");
    // The daemon, the HA service and the command line start containers.
    let lock = fs::File::options().create(true).append(true).open(LOCK_FILE).ok();
    if let Some(l) = &lock {
        let _ = l.lock();
    }
    let memory = || MEMORY.lock().unwrap_or_else(|e| e.into_inner());
    let before = memory().get(&service.bridge).cloned();
    let before = before.as_ref();
    let mut next = Memory { state: State::Failed(String::new()), gone_since: None, free_since: None, asked: before.and_then(|m| m.asked) };
    let configured = configured_server(service);
    next.state = if let Some(who) = running_server(service) {
        remember(&service.bridge, Some(&who));
        stop(service);
        State::Other(who)
    } else if let Some(who) = configured.clone().or_else(|| seen().remove(&service.bridge)) {
        let since = before.and_then(|m| m.gone_since).unwrap_or_else(Instant::now);
        next.gone_since = Some(since);
        let ours = own_processes(service).first().map(|(_, args)| mode_of(args, service));
        if since.elapsed() >= GONE {
            remember(&service.bridge, None);
            // One that is still set up needs port 53 to be able to start.
            serve(service, before, configured.is_none(), &mut next)
        } else if let Some(dns) = ours.filter(|d| *d != Dns::Own) {
            // Does not keep the other one from starting, and the guests have
            // no other server at the moment.
            State::Serving(dns)
        } else {
            stop(service);
            State::Waiting(who)
        }
    } else {
        serve(service, before, true, &mut next)
    };
    if before.map(|m| &m.state) != Some(&next.state) {
        let bridge = &service.bridge;
        match &next.state {
            State::Other(who) => println!("No DHCP and DNS for guests on {bridge}: another DHCP server is there, {who}"),
            State::Waiting(who) => println!("No DHCP and DNS for guests on {bridge} yet: another DHCP server was there, {who}"),
            State::Serving(Dns::Own) => println!("DHCP and DNS for guests on {bridge}"),
            State::Serving(Dns::Host) => println!("DHCP for guests on {bridge}; the DNS server of this host answers them"),
            State::Serving(Dns::Upstream) => println!("DHCP for guests on {bridge}; port 53 is not available for their DNS, so they get the DNS servers of this host"),
            State::Failed(e) => eprintln!("DHCP for guests on {bridge} could not be started: {e}"),
        }
    }
    let result = if let State::Failed(e) = &next.state { Err(format!("DHCP on {} could not be started: {e}", service.bridge)) } else { Ok(()) };
    memory().insert(service.bridge.clone(), next);
    result
}

/// Look at all bridges again. Called every few seconds by the daemon.
pub fn update_all() {
    crate::network::tidy_vmbr1();
    for service in services() {
        let _ = update(&service);
    }
    if let Err(e) = protect(&serving(None)) {
        eprintln!("nftables rules for the DNS of guests: {e}");
    }
}

/// The bridge is gone or not ours any more.
pub fn forget(service: &Service) {
    stop(service);
    MEMORY.lock().unwrap_or_else(|e| e.into_inner()).remove(&service.bridge);
}

/// What the Network page says about a bridge: a code and a detail.
pub fn note(bridge: &str) -> Option<(&'static str, String)> {
    let all = MEMORY.lock().unwrap_or_else(|e| e.into_inner());
    Some(match &all.get(bridge)?.state {
        State::Serving(Dns::Own) => ("dhcp-dns", String::new()),
        State::Serving(Dns::Host) => ("dhcp-host-dns", String::new()),
        State::Serving(Dns::Upstream) => ("dhcp-upstream-dns", String::new()),
        State::Other(who) => ("other-dhcp", who.clone()),
        State::Waiting(who) => ("waiting", who.clone()),
        State::Failed(e) => ("failed", e.clone()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NET: Option<(Ipv4Addr, u8)> = Some((Ipv4Addr::new(10, 10, 10, 1), 24));

    fn service() -> Service {
        Service {
            bridge: "vmbr1".into(),
            address: NET,
            range: "10.10.10.100,10.10.10.200,255.255.255.0".into(),
            pid_file: "/run/timely-guest-dnsmasq.pid".into(),
            lease_file: "/run/timely-guest-dnsmasq.leases".into(),
            only: None,
        }
    }

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|a| a.to_string()).collect()
    }

    #[test]
    fn listeners_and_their_interfaces() {
        let ss = "UNCONN 0      0      0.0.0.0%vmbr1:67 0.0.0.0:* users:((\"dnsmasq\",pid=583,fd=4))\n\
                  UNCONN 0 0 0.0.0.0:67 0.0.0.0:* users:((\"dhcpd\",pid=9,fd=7))\n\
                  UNCONN 0 0 10.10.10.1:67 0.0.0.0:*\nUNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:((\"x\",pid=1,fd=1))\n";
        let all = parse_listeners(ss);
        assert_eq!(all.len(), 3);
        assert_eq!(all[0], Listener { device: Some("vmbr1".into()), address: "0.0.0.0".into(), pid: 583 });
        assert_eq!((all[1].device.as_deref(), all[1].pid), (None, 9));
        assert_eq!((all[2].address.as_str(), all[2].pid), ("10.10.10.1", 0));
    }

    #[test]
    fn settings_tell_which_bridge_is_served() {
        let ifaces = args(&["vmbr0", "vmbr1", "eth0", "virbr0"]);
        let of = |text: &str| settings_name(text, "vmbr1", NET, &ifaces);
        assert_eq!(of("port=0\ninterface=vmbr1\nbind-interfaces\ndhcp-range=10.10.10.100,10.10.10.200"), Some(true));
        assert_eq!(of("dnsmasq\n--interface=vmbr0\ndhcp-range=192.168.1.10,192.168.1.99"), Some(false));
        assert_eq!(of("interface=vmbr*\n"), Some(true));
        assert_eq!(of("interface=vmbr10\ndhcp-range=10.0.0.5,10.0.0.9"), Some(false));
        assert_eq!(of("dhcp-range=10.10.10.50,10.10.10.60"), Some(true));
        assert_eq!(of("dhcp-range=192.168.1.10,192.168.1.99"), Some(false));
        assert_eq!(of("except-interface=vmbr1\ndhcp-range=10.10.10.50,10.10.10.60"), Some(false));
        assert_eq!(of("INTERFACESv4=\"eth0\""), Some(false));
        assert_eq!(of("some-program"), None);
    }

    #[test]
    fn settings_come_from_the_files_that_the_arguments_name() {
        let root = std::env::temp_dir().join(format!("timely-dhcp-{}", crate::auth::random_hex(4)));
        fs::create_dir_all(root.join("etc/guest-lan/dnsmasq.d")).unwrap();
        fs::write(root.join("etc/guest-lan/dnsmasq.conf"), "# interface=eth9\ninterface=vmbr1\nconf-dir=/etc/guest-lan/dnsmasq.d\n").unwrap();
        fs::write(root.join("etc/guest-lan/dnsmasq.d/x"), "dhcp-host=aa\n").unwrap();
        fs::write(root.join("etc/dnsmasq.conf"), "interface=stock\n").unwrap();
        let text = settings_of(&args(&["/usr/sbin/dnsmasq", "--conf-file=/etc/guest-lan/dnsmasq.conf", "--no-daemon"]), &root);
        assert!(text.contains("interface=vmbr1") && text.contains("dhcp-host=aa") && !text.contains("eth9") && !text.contains("stock"));
        assert!(settings_of(&args(&["/usr/sbin/dnsmasq", "-x", "/run/x"]), &root).contains("interface=stock"));
        assert!(settings_of(&args(&["dnsmasq", "-C", "/etc/guest-lan/dnsmasq.conf"]), &root).contains("vmbr1"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn our_servers_of_all_versions_are_told_apart() {
        assert!(is_ours(&args(&["dnsmasq", "--port=0", "--pid-file=/run/timely-guest-dnsmasq.pid"])));
        assert!(is_ours(&args(&["dnsmasq", "--pid-file=/run/timely-dnsmasq-vnet1.pid"])));
        assert!(!is_ours(&args(&["/usr/sbin/dnsmasq", "--conf-file=/etc/guest-lan/dnsmasq.conf"])));
        assert_eq!(mode_of(&args(&["dnsmasq", "--port=0", "--dhcp-option=option:dns-server,192.168.18.1"]), &service()), Dns::Upstream);
        assert_eq!(mode_of(&args(&["dnsmasq", "--port=0", "--dhcp-option=option:dns-server,10.10.10.1"]), &service()), Dns::Host);
    }

    #[test]
    fn guests_get_the_bridge_as_dns_server() {
        let own = arguments(&service(), Dns::Own, true, "192.168.18.1");
        assert!(own.contains(&"--port=53".into()) && own.contains(&"--bind-interfaces".into()));
        assert!(own.contains(&"--dhcp-option=option:dns-server,10.10.10.1".into()));
        assert!(!own.iter().any(|a| a.contains("192.168.18.1") || a.starts_with("--server")));
        assert_eq!(mode_of(&own, &service()), Dns::Own);
        // The host has no resolver at all.
        assert!(arguments(&service(), Dns::Own, false, "").contains(&"--no-resolv".into()));
        let host = arguments(&service(), Dns::Host, true, "192.168.18.1");
        assert!(host.contains(&"--port=0".into()) && mode_of(&host, &service()) == Dns::Host);
        let up = arguments(&service(), Dns::Upstream, true, "192.168.18.1");
        assert!(up.contains(&"--dhcp-option=option:dns-server,192.168.18.1".into()) && mode_of(&up, &service()) == Dns::Upstream);
        let none = Service { address: None, ..service() };
        assert!(arguments(&none, Dns::Own, true, "9.9.9.9").contains(&"--dhcp-option=option:dns-server,9.9.9.9".into()));
    }

    #[test]
    fn the_dns_of_guests_changes_only_for_a_lasting_reason() {
        let short = Some(Duration::from_secs(5));
        let long = Some(PORT_FREE);
        let yes = || true;
        let never = || panic!("asked for no reason");
        assert_eq!(choose_dns(None, true, short, never), Dns::Own);
        assert_eq!(choose_dns(None, true, None, yes), Dns::Host);
        assert_eq!(choose_dns(None, true, None, || false), Dns::Upstream);
        assert_eq!(choose_dns(Some(Dns::Own), true, Some(Duration::ZERO), never), Dns::Own);
        // The server of the host is restarted, does not answer, or is gone.
        assert_eq!(choose_dns(Some(Dns::Host), true, short, never), Dns::Host);
        assert_eq!(choose_dns(Some(Dns::Host), true, None, never), Dns::Host);
        assert_eq!(choose_dns(Some(Dns::Host), true, long, never), Dns::Own);
        assert_eq!(choose_dns(Some(Dns::Upstream), true, None, yes), Dns::Host);
        // Another DHCP server is set up here and may need the port.
        assert_eq!(choose_dns(Some(Dns::Own), false, Some(Duration::ZERO), never), Dns::Upstream);
        assert_eq!(choose_dns(None, false, long, || false), Dns::Upstream);
    }

    #[test]
    fn resolvers_and_answers() {
        assert!(has_resolver("search x\nnameserver 127.0.0.53\n") && has_resolver("nameserver fe80::1%eth0\n"));
        assert!(!has_resolver("# nameserver 1.1.1.1\n") && !has_resolver(""));
        let example = query(["example", "com"], TYPE_A, CLASS_IN);
        assert_eq!(result_code(&example), None, "a query is no answer");
        assert_eq!(result_code(&[]), None);
        let reply = |code: u8| {
            let mut r = example.clone();
            (r[2], r[3]) = (0x81, 0x80 | code);
            r
        };
        for (code, good) in [(0, true), (2, true), (3, true), (5, false)] {
            assert_eq!(resolves(Some(&reply(code)), || None), good, "{code}");
        }
        let named = |name: &str| Some([reply(0), name.as_bytes().to_vec()].concat());
        // No connection yet, or no recursion for guests.
        assert!(resolves(None, || named("dnsmasq-2.91")) && resolves(Some(&reply(5)), || named("dnsmasq-pi-hole-2.90")));
        assert!(!resolves(Some(&reply(5)), || named("9.20.11-4-Debian")) && !resolves(None, || None));
    }
}
