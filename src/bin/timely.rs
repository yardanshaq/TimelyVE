use std::env;
use std::process::{Command, ExitCode};

use timely_core::busy;
use timely_core::forget::GuestRef;
use timely_core::new_guest::take_notes;
use timely_core::auth::list_audit_log;
use timely_core::backup::{
    create_ct_backup, create_vm_backup, encrypt_new_backup, list_backups, list_schedules, restore_backup_opts,
    run_schedule_now, verify_backup_in, RestoreOptions,
};
use timely_core::cluster::{list_ha_resources, load_cluster, migrate_ct_to_peer, migrate_vm_to_peer};
use timely_core::kvm::{
    clone_vm, create_snapshot, delete_vm, list_vms, move_vm_disk, qmp_hotplug_memory,
    qmp_hotplug_vcpu, qmp_nbd_export, qmp_nbd_stop, qmp_shutdown, qmp_simple_action, start_vm,
    start_vm_with_incoming, stop_vm,
};
use timely_core::lxc::{
    clone_container, container_action, create_container, create_ct_snapshot_named,
    delete_ct_snapshot, list_containers, list_ct_snapshots, resize_ct_disk,
    CreateContainerRequest,
};
use timely_core::raid::list_disks_detailed;
use timely_core::storage_pools::{ensure_remote_pools_mounted, list_pools};
use timely_core::telemetry::collect_telemetry;

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_help();
        return ExitCode::SUCCESS;
    }

    let res: Result<(), String> = match args[0].as_str() {
        "status" => {
            let t = collect_telemetry();
            println!(
                "TimelyVE v{} | host={} | kernel={} | cpu={:.1}% ({} cores) | mem={}/{} MiB | kvm={}",
                env!("CARGO_PKG_VERSION"),
                t.hostname,
                t.kernel,
                t.cpu_usage_pct,
                t.cpu_cores,
                t.mem_used_bytes / 1_048_576,
                t.mem_total_bytes / 1_048_576,
                t.kvm_available
            );
            Ok(())
        }
        // For the installation of the package.
        "setup" => match args.get(1).map(String::as_str) {
            Some("guest-identity") => {
                timely_core::lxc::ensure_guest_dmi();
                Ok(())
            }
            Some("may-make-vmbr1") => timely_core::vmbr1::may_be_made().map_err(|why| format!("TimelyVE does not set up a bridge for guests: {why}")),
            _ => Err("Usage: timely setup [guest-identity|may-make-vmbr1]".into()),
        },
        "vm" => handle_vm(&args[1..]).await,
        "ct" => handle_ct(&args[1..]).await,
        "storage" => handle_storage(&args[1..]),
        "backup" => handle_backup(&args[1..]).await,
        "cluster" => {
            if args.get(1).map(String::as_str) == Some("apply-synced") {
                let mounts = timely_core::shared_files::apply();
                println!("Applied synced cluster state ({mounts} pool(s) mounted)");
            } else if args.get(1).map(String::as_str) == Some("changed-files") {
                print!("{}", timely_core::shared_files::report());
            } else if args.get(1).map(String::as_str) == Some("use-sent-files") {
                println!("Used {} file(s) of the primary node", timely_core::shared_files::use_sent(&args[2..]));
            } else {
                match load_cluster() {
                    Some(c) => {
                        let qs = timely_core::enterprise::quorum_status();
                        println!(
                            "Cluster: {} ({} nodes, quorate={}, corosync={})",
                            c.cluster_name,
                            c.nodes.len(),
                            qs.quorate,
                            qs.corosync_installed
                        );
                        for n in c.nodes {
                            println!("  - {} ({}, {})", n.name, n.role, n.endpoint);
                        }
                    }
                    None => println!("Standalone node (no cluster configured)"),
                }
            }
            Ok(())
        }
        "ha" => {
            let list = list_ha_resources();
            if list.is_empty() {
                println!("No HA resources configured");
            } else {
                println!("{:<6} {:<6} {:<16} {:<10} {:<10} {}", "ID", "TYPE", "OWNER", "STATE", "GROUP", "ENABLED");
                for r in list {
                    println!(
                        "{:<6} {:<6} {:<16} {:<10} {:<10} {}",
                        r.vmid,
                        r.resource_type,
                        if r.owner_node.is_empty() { "-" } else { &r.owner_node },
                        r.desired_state,
                        if r.group.is_empty() { "-" } else { &r.group },
                        r.enabled
                    );
                }
            }
            Ok(())
        }
        "audit" => {
            for ev in list_audit_log(30) {
                println!("{} {:<12} {:<18} {:<16} ok={} {}", ev.ts, ev.user, ev.action, ev.target, ev.ok, ev.detail);
            }
            Ok(())
        }
        other => Err(format!("Unknown command '{other}'. Run 'timely --help'.")),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The same lock that the panel and HA take.
async fn lock_guest(guest: &GuestRef, what: &str, beside_backup: bool) -> Result<Option<busy::GuestLock>, String> {
    busy::begin_or_wait(guest, what, beside_backup).await
}

async fn follow_in_ha(guest: &GuestRef, start: bool) {
    if let Some(note) = timely_core::cluster::follow_power_action(guest, start).await {
        println!("{note}");
    }
}

fn refuse_running(name: &str, running: bool, args: &[String]) -> Result<(), String> {
    if running && !args.iter().any(|a| a == "--force") {
        return Err(format!("{name} is running. Stop it first, or remove it with --force"));
    }
    Ok(())
}

async fn handle_vm(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("list") | None => {
            println!("{:<6} {:<20} {:<10} {:<8} {:<10} {}", "VMID", "NAME", "STATUS", "CORES", "MEM(MiB)", "STORAGE");
            for v in list_vms()? {
                println!(
                    "{:<6} {:<20} {:<10} {:<8} {:<10} {}",
                    v.config.id, v.config.name, v.status, v.config.cores, v.config.memory_mb, v.config.storage
                );
            }
            Ok(())
        }
        Some("start") => {
            let id = parse_id(args.get(1))?;
            let guest = GuestRef::Vm(id);
            let _lock = lock_guest(&guest, "a start", true).await?;
            follow_in_ha(&guest, true).await;
            start_vm(id)?;
            println!("Started VM {id}");
            Ok(())
        }
        Some("stop") => {
            let id = parse_id(args.get(1))?;
            follow_in_ha(&GuestRef::Vm(id), false).await;
            stop_vm(id, true)?;
            println!("Stopped VM {id}");
            Ok(())
        }
        Some("shutdown") => {
            let id = parse_id(args.get(1))?;
            follow_in_ha(&GuestRef::Vm(id), false).await;
            qmp_shutdown(id).await?;
            println!("Sent ACPI shutdown to VM {id}");
            Ok(())
        }
        Some(act @ ("pause" | "resume" | "reset" | "hibernate")) => {
            let id = parse_id(args.get(1))?;
            let _lock = if act == "hibernate" { lock_guest(&GuestRef::Vm(id), "hibernation", false).await? } else { None };
            println!("{}", qmp_simple_action(id, act).await?);
            Ok(())
        }
        Some("move-disk") => {
            let id = parse_id(args.get(1))?;
            let dst = args.get(2).ok_or("Usage: timely vm move-disk <vmid> <storage>")?;
            let _lock = lock_guest(&GuestRef::Vm(id), "a disk move", false).await?;
            println!("{}", move_vm_disk(id, dst)?);
            Ok(())
        }
        Some("start-incoming") => {
            let id = parse_id(args.get(1))?;
            let port: u16 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(49152);
            start_vm_with_incoming(id, Some(port))?;
            println!("Started VM {id} incoming listener on TCP port {port}");
            Ok(())
        }
        Some("nbd-export") => {
            let id = parse_id(args.get(1))?;
            let port: u16 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(50152);
            let drives: Vec<String> = args.iter().skip(3).cloned().collect();
            qmp_nbd_export(id, port, &drives).await?;
            println!("Exported NBD drives on VM {id} port {port}");
            Ok(())
        }
        Some("id-free") => match timely_core::kvm::local_guest_with_id(parse_id(args.get(1))?) {
            Some(owner) => Err(format!("the ID is already used by {owner}")),
            None => Ok(()),
        },
        // Not `stop`: that is what somebody wants for the VM, wherever it runs.
        Some("drop-incoming") => timely_core::kvm::stop_vm(parse_id(args.get(1))?, true),
        Some("took-over") => {
            timely_core::kvm::wait_until_taken_over(parse_id(args.get(1))?, args.get(2).map(String::as_str) != Some("paused")).await?;
            println!("running");
            Ok(())
        }
        Some("nbd-stop") => {
            let id = parse_id(args.get(1))?;
            qmp_nbd_stop(id).await?;
            println!("Stopped NBD server on VM {id}");
            Ok(())
        }
        Some("hotplug") => {
            let id = parse_id(args.get(1))?;
            let kind = args.get(2).map(String::as_str).unwrap_or("");
            let val: u64 = args.get(3).and_then(|s| s.parse().ok()).ok_or("Usage: timely vm hotplug <vmid> <mem|vcpu> <val>")?;
            if kind == "mem" {
                println!("{}", qmp_hotplug_memory(id, val).await?);
            } else if kind == "vcpu" {
                println!("{}", qmp_hotplug_vcpu(id, val as u32).await?);
            } else {
                return Err("Usage: timely vm hotplug <vmid> <mem|vcpu> <val>".into());
            }
            Ok(())
        }
        Some("delete") => {
            let id = parse_id(args.get(1))?;
            let guest = GuestRef::Vm(id);
            let _lock = lock_guest(&guest, "a removal", false).await?;
            refuse_running(&format!("VM {id}"), timely_core::kvm::read_running_pid(id).is_some(), args)?;
            delete_vm(id)?;
            timely_core::forget::guest(&guest);
            println!("Deleted VM {id}");
            Ok(())
        }
        Some("snapshot") => {
            let id = parse_id(args.get(1))?;
            let snap = args.get(2).ok_or("Usage: timely vm snapshot <vmid> <snapname>")?;
            let _lock = lock_guest(&GuestRef::Vm(id), "a snapshot", false).await?;
            create_snapshot(id, snap)?;
            println!("Created snapshot '{snap}' on VM {id}");
            Ok(())
        }
        Some("clone") => {
            let id = parse_id(args.get(1))?;
            let new_name = args.get(2).ok_or("Usage: timely vm clone <vmid> <new_name> [target_vmid]")?;
            let tid = args.get(3).and_then(|s| s.parse::<u32>().ok());
            let _lock = lock_guest(&GuestRef::Vm(id), "a clone", false).await?;
            let v = clone_vm(id, new_name, tid)?;
            println!("Cloned VM {id} -> {} ({}){}", v.config.id, v.config.name, take_notes(&GuestRef::Vm(v.config.id)));
            Ok(())
        }
        Some("migrate") => {
            let id = parse_id(args.get(1))?;
            let node = args.get(2).ok_or("Usage: timely vm migrate <vmid> <node> [--online]")?;
            let online = args.iter().any(|a| a == "--online");
            let _lock = lock_guest(&GuestRef::Vm(id), "a migration", false).await?;
            println!("{}", migrate_vm_to_peer(id, node, online).await?);
            Ok(())
        }
        Some("backup") => {
            let id = parse_id(args.get(1))?;
            let _lock = lock_guest(&GuestRef::Vm(id), "a backup", false).await?;
            let f = encrypt_new_backup(None, create_vm_backup(id).await?).await?;
            println!("Created backup: {f}");
            Ok(())
        }
        _ => Err("Usage: timely vm [list|start|stop|shutdown|pause|resume|reset|hibernate|move-disk|delete|snapshot|clone|migrate|backup]".into()),
    }
}

async fn handle_ct(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("list") | None => {
            println!("{:<20} {:<10} {:<16} {:<8} {}", "NAME", "STATE", "IPV4", "CORES", "MEM(MiB)");
            for c in list_containers()? {
                println!("{:<20} {:<10} {:<16} {:<8} {}", c.name, c.state, c.ipv4, c.cores, c.memory_max_mb);
            }
            Ok(())
        }
        Some("create") => ct_create(&args[1..]),
        Some("info") => {
            let name = args.get(1).ok_or("Usage: timely ct info <name>")?;
            let c = list_containers()?
                .into_iter()
                .find(|c| &c.name == name)
                .ok_or_else(|| format!("CT '{name}' not found"))?;
            println!("name:      {}", c.name);
            println!("ctid:      {}", c.ctid);
            println!("state:     {}", c.state);
            println!("hostname:  {}", c.hostname);
            println!("ipv4:      {}", if c.ipv4.is_empty() { "-" } else { &c.ipv4 });
            println!("ipv6:      {}", if c.ipv6.is_empty() { "-" } else { &c.ipv6 });
            println!("mac:       {}", if c.mac_addr.is_empty() { "-" } else { &c.mac_addr });
            println!("bridge:    {} ({})", c.bridge, c.net_mode);
            println!("cores:     {}", c.cores);
            println!("memory:    {} MiB max, {} MiB used", c.memory_max_mb, c.memory_used_bytes / 1_048_576);
            println!("disk:      {} GiB ({} MiB used)", c.disk_gb, c.disk_used_bytes / 1_048_576);
            println!("rootfs:    {}", c.rootfs_path);
            println!("autostart: {}", c.autostart);
            Ok(())
        }
        Some("ssh") => {
            let name = args.get(1).ok_or("Usage: timely ct ssh <name> [user]")?;
            let user = args.get(2).map(String::as_str).unwrap_or("root");
            let c = list_containers()?
                .into_iter()
                .find(|c| &c.name == name)
                .ok_or_else(|| format!("CT '{name}' not found"))?;
            // Prefer the public IPv6; fall back to LAN IPv4.
            let pick = |raw: &str| -> Option<String> {
                raw.split(',')
                    .map(|a| a.trim().split('/').next().unwrap_or("").trim())
                    .find(|a| !a.is_empty() && *a != "-" && !a.starts_with("fe80:"))
                    .map(String::from)
            };
            let addr = if let Some(a) = pick(&c.ipv6) {
                a
            } else if let Some(a) = pick(&c.ipv4) {
                a
            } else {
                return Err(format!("CT '{name}' has no IP address yet (state: {})", c.state));
            };
            println!("ssh {user}@{addr}");
            let st = Command::new("ssh")
                .arg(format!("{user}@{addr}"))
                .status()
                .map_err(|e| format!("ssh failed: {e}"))?;
            if st.success() { Ok(()) } else { Err("ssh exited with error".into()) }
        }
        Some("console") => {
            let name = args.get(1).ok_or("Usage: timely ct console <name>")?;
            let st = Command::new("lxc-console")
                .args(["-n", name, "-t", "0"])
                .status()
                .map_err(|e| format!("lxc-console failed: {e}"))?;
            if st.success() { Ok(()) } else { Err("lxc-console exited with error".into()) }
        }
        Some("reset-password") => {
            let name = args.get(1).ok_or("Usage: timely ct reset-password <name>")?;
            // Interactive passwd inside the CT; password never touches argv.
            let st = Command::new("lxc-attach")
                .args(["-n", name, "--", "passwd", "root"])
                .status()
                .map_err(|e| format!("lxc-attach failed: {e}"))?;
            if st.success() {
                println!("Root password updated on CT '{name}'");
                Ok(())
            } else {
                Err("passwd failed (is the CT running?)".into())
            }
        }
        Some("set-mac") => {
            let name = args.get(1).ok_or("Usage: timely ct set-mac <name> [mac]")?;
            let c = list_containers()?
                .into_iter()
                .find(|c| &c.name == name)
                .ok_or_else(|| format!("CT '{name}' not found"))?;
            let mac = match args.get(2) {
                Some(m) => {
                    let m = m.trim().to_uppercase();
                    if !timely_core::kvm::valid_mac(&m) {
                        return Err(format!("Invalid MAC address '{m}'"));
                    }
                    m
                }
                None => timely_core::kvm::default_mac_for_id(c.ctid, 0),
            };
            let cfg_path = format!("/var/lib/lxc/{name}/config");
            let raw = std::fs::read_to_string(&cfg_path)
                .map_err(|e| format!("read {cfg_path} failed: {e}"))?;
            let mut lines: Vec<String> = raw
                .lines()
                .filter(|l| !l.trim().starts_with("lxc.net.0.hwaddr"))
                .map(String::from)
                .collect();
            lines.push(format!("lxc.net.0.hwaddr = {mac}"));
            let tmp_path = format!("{cfg_path}.tmp");
            std::fs::write(&tmp_path, format!("{}\n", lines.join("\n")))
                .and_then(|()| std::fs::rename(&tmp_path, &cfg_path))
                .map_err(|e| format!("write {cfg_path} failed: {e}"))?;
            println!("CT '{name}' MAC pinned to {mac} (applies on next start)");
            Ok(())
        }
        Some(act @ ("start" | "stop" | "reboot" | "restart" | "kill" | "destroy" | "delete")) => {
            let name = args.get(1).ok_or("Missing container name")?;
            let real_act = match act { "delete" => "destroy", "restart" => "reboot", a => a };
            let guest = GuestRef::Ct(name.clone(), timely_core::lxc::ct_id(name));
            let _lock = match real_act {
                "destroy" => lock_guest(&guest, "a removal", false).await?,
                "start" | "reboot" => lock_guest(&guest, "a start", true).await?,
                _ => None,
            };
            match real_act {
                "start" => follow_in_ha(&guest, true).await,
                "stop" | "kill" => follow_in_ha(&guest, false).await,
                "destroy" => refuse_running(&format!("CT {name}"), timely_core::lxc::is_ct_running_live(name), args)?,
                _ => {}
            }
            container_action(name, real_act)?;
            if real_act == "destroy" {
                timely_core::forget::guest(&guest);
            }
            println!("CT '{name}' {real_act} ok");
            Ok(())
        }
        Some("snapshot") => {
            let name = args.get(1).ok_or("Usage: timely ct snapshot <name> [list|create <snap>|delete <snap>]")?;
            match args.get(2).map(String::as_str) {
                None | Some("list") => {
                    for s in list_ct_snapshots(name) {
                        println!("{s}");
                    }
                    Ok(())
                }
                Some("delete") => {
                    let sid = args.get(3).ok_or("Usage: timely ct snapshot <name> delete <snap>")?;
                    let _lock = lock_guest(&GuestRef::Ct(name.clone(), None), "the removal of a snapshot", false).await?;
                    delete_ct_snapshot(name, sid)?;
                    println!("Deleted snapshot '{sid}' on CT '{name}'");
                    Ok(())
                }
                Some("create") => {
                    let sid = args.get(3).map(String::as_str);
                    let _lock = lock_guest(&GuestRef::Ct(name.clone(), None), "a snapshot", false).await?;
                    create_ct_snapshot_named(name, sid)?;
                    println!("Created snapshot on CT '{name}'");
                    Ok(())
                }
                Some(sid) => {
                    let _lock = lock_guest(&GuestRef::Ct(name.clone(), None), "a snapshot", false).await?;
                    create_ct_snapshot_named(name, Some(sid))?;
                    println!("Created snapshot '{sid}' on CT '{name}'");
                    Ok(())
                }
            }
        }
        Some("enter") => {
            let name = args.get(1).ok_or("Usage: timely ct enter <name>")?;
            let st = Command::new("lxc-attach")
                .args(["-n", name])
                .status()
                .map_err(|e| format!("lxc-attach failed: {e}"))?;
            if !st.success() {
                return Err("lxc-attach exited with error".into());
            }
            Ok(())
        }
        Some("resize") => {
            let name = args.get(1).ok_or("Usage: timely ct resize <name> <+GB>")?;
            let gb: u64 = args
                .get(2)
                .and_then(|s| s.trim_start_matches('+').parse().ok())
                .ok_or("Invalid GB value")?;
            let _lock = lock_guest(&GuestRef::Ct(name.clone(), None), "a disk resize", false).await?;
            println!("{}", resize_ct_disk(name, gb)?);
            Ok(())
        }
        Some("clone") => {
            let src = args.get(1).ok_or("Usage: timely ct clone <src> <dst>")?;
            let dst = args.get(2).ok_or("Usage: timely ct clone <src> <dst>")?;
            let _lock = lock_guest(&GuestRef::Ct(src.clone(), None), "a clone", false).await?;
            println!("{}{}", clone_container(src, dst)?, take_notes(&GuestRef::Ct(dst.clone(), None)));
            Ok(())
        }
        Some("migrate") => {
            let name = args.get(1).ok_or("Usage: timely ct migrate <name> <node>")?;
            let node = args.get(2).ok_or("Usage: timely ct migrate <name> <node>")?;
            let _lock = lock_guest(&GuestRef::Ct(name.clone(), None), "a migration", false).await?;
            println!("{}", migrate_ct_to_peer(name, node, true).await?);
            Ok(())
        }
        Some("backup") => {
            let name = args.get(1).ok_or("Missing container name")?;
            let _lock = lock_guest(&GuestRef::Ct(name.clone(), None), "a backup", false).await?;
            let f = encrypt_new_backup(None, create_ct_backup(name).await?).await?;
            println!("Created CT backup: {f}");
            Ok(())
        }
        _ => Err("Usage: timely ct [list|create|info|start|stop|reboot|restart|enter|console|ssh|reset-password|set-mac|resize|clone|snapshot|migrate|backup|delete]".into()),
    }
}

/// Default guest bridge: vmbr1 (isolated guest network) when it exists,
/// otherwise vmbr0. `--bridge` still overrides.
fn default_guest_bridge() -> String {
    if std::path::Path::new("/sys/class/net/vmbr1").exists() {
        "vmbr1".into()
    } else {
        "vmbr0".into()
    }
}

fn ct_create(args: &[String]) -> Result<(), String> {
    // timely ct create <name> [--dist debian] [--release trixie] [--disk 8]
    //   [--cores 1] [--mem 512] [--swap 512] [--bridge vmbr1|vmbr0] [--mac MAC]
    //   [--ssh-key-file ~/.ssh/id_ed25519.pub] [--password PW] [--ctid N]
    //   [--storage local] [--unprivileged] [--nesting] [--onboot] [--start]
    let name = args.first().ok_or(
        "Usage: timely ct create <name> [--dist debian] [--release trixie] [--disk GB] [--cores N] [--mem MiB] [--bridge vmbr1|vmbr0] [--mac MAC] [--ssh-key-file PATH] [--password PW] [--ctid N] [--storage POOL] [--unprivileged] [--nesting] [--onboot] [--start]",
    )?;
    let mut req = CreateContainerRequest {
        ctid: None,
        name: name.clone(),
        dist: "debian".into(),
        release: "trixie".into(),
        arch: None,
        storage: None,
        local_template: None,
        tpl_storage: None,
        disk_gb: Some(8),
        cores: Some(1),
        memory_mb: Some(512),
        swap_mb: Some(512),
        bridge: Some(default_guest_bridge()),
        net_mode: None,
        ip_cidr: None,
        gateway: None,
        ipv6_cidr: None,
        ipv6_gateway: None,
        vlan: None,
        mac_addr: None,
        rate_mbps: None,
        dns: None,
        password: None,
        onboot: Some(false),
        unprivileged: Some(false),
        nesting: Some(false),
        tags: None,
        startup_order: None,
        ssh_key: None,
        searchdomain: None,
        cpu_limit: None,
        cpu_units: None,
        authorized_keys: None,
        pids_max: None,
    };
    let mut start_after = false;
    let mut i = 1;
    while i < args.len() {
        let flag = args[i].as_str();
        let mut val = || -> Result<String, String> {
            i += 1;
            args.get(i).cloned().ok_or_else(|| format!("Missing value for {flag}"))
        };
        match flag {
            "--dist" => req.dist = val()?,
            "--release" => req.release = val()?,
            "--disk" => req.disk_gb = Some(val()?.parse().map_err(|_| "Invalid --disk")?),
            "--cores" => req.cores = Some(val()?.parse().map_err(|_| "Invalid --cores")?),
            "--mem" => req.memory_mb = Some(val()?.parse().map_err(|_| "Invalid --mem")?),
            "--swap" => req.swap_mb = Some(val()?.parse().map_err(|_| "Invalid --swap")?),
            "--bridge" => req.bridge = Some(val()?),
            "--mac" => req.mac_addr = Some(val()?),
            "--password" => req.password = Some(val()?),
            "--ctid" => req.ctid = Some(val()?.parse().map_err(|_| "Invalid --ctid")?),
            "--storage" => req.storage = Some(val()?),
            "--ssh-key-file" => {
                let path = val()?;
                let key = std::fs::read_to_string(&path)
                    .map_err(|e| format!("read SSH key {path} failed: {e}"))?;
                req.ssh_key = Some(key.trim().to_string());
            }
            "--unprivileged" => req.unprivileged = Some(true),
            "--nesting" => req.nesting = Some(true),
            "--onboot" => req.onboot = Some(true),
            "--start" => start_after = true,
            other => return Err(format!("Unknown flag '{other}'")),
        }
        i += 1;
    }
    create_container(req)?;
    println!("Created CT '{name}' (MAC pinned from guest ID; see 'timely ct info {name}')");
    if start_after {
        container_action(name, "start")?;
        println!("Started CT '{name}'");
    }
    Ok(())
}

fn handle_storage(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("disks") => {
            println!("{:<12} {:<8} {:<8} {:<20} {}", "DEVICE", "SIZE", "FSTYPE", "MODEL", "MOUNT");
            for d in list_disks_detailed() {
                println!("{:<12} {:<8} {:<8} {:<20} {}", d.path, d.size, d.fstype, d.model, d.mountpoint);
            }
            Ok(())
        }
        Some("sync-mounts") => {
            let n = ensure_remote_pools_mounted();
            println!("Mounted {n} remote storage pool(s)");
            Ok(())
        }
        _ => {
            println!("{:<14} {:<8} {:<28} {}", "POOL", "TYPE", "MOUNTPOINT", "USED/TOTAL(GiB)");
            for p in list_pools() {
                println!(
                    "{:<14} {:<8} {:<28} {:.1}/{:.1}",
                    p.id,
                    p.kind,
                    p.mountpoint,
                    p.used_bytes as f64 / 1073741824.0,
                    p.total_bytes as f64 / 1073741824.0
                );
            }
            Ok(())
        }
    }
}

async fn handle_backup(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("restore") => {
            // timely backup restore <filename> [--name <new-ct-name>] [--id <vmid>]
            let archive = args
                .get(1)
                .ok_or("Usage: timely backup restore <filename> [--name <new-name>] [--id <vmid>]")?;
            // The CLI runs as root on the node itself.
            let mut opts = RestoreOptions { trusted: true, ..Default::default() };
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--name" => {
                        opts.target_name = Some(
                            args.get(i + 1).ok_or("--name needs a value")?.clone(),
                        );
                        i += 2;
                    }
                    "--id" => {
                        opts.target_id = Some(
                            args.get(i + 1)
                                .and_then(|v| v.parse::<u32>().ok())
                                .ok_or("--id needs a numeric VMID")?,
                        );
                        i += 2;
                    }
                    other => return Err(format!("Unknown restore option: {other}")),
                }
            }
            println!("{}", restore_backup_opts(None, archive, opts).await?);
            Ok(())
        }
        Some("verify") => {
            let archive = args.get(1).ok_or("Usage: timely backup verify <filename>")?;
            let rep = verify_backup_in(None, archive).await?;
            if rep.ok {
                println!(
                    "OK {} sha256={} size={} baseline_created={}",
                    rep.name, rep.sha256, rep.size_bytes, rep.baseline_created
                );
                Ok(())
            } else {
                Err(format!("VERIFY FAILED {}: {}", rep.name, rep.error))
            }
        }
        Some("schedules") => {
            for s in list_schedules() {
                println!(
                    "#{:<3} type={} ct={} vm={} every={}h keep_last={} enabled={} status={} last_success={} last_attempt={} created=[{}]{}",
                    s.id,
                    s.target_type,
                    s.ct_name.as_deref().unwrap_or("-"),
                    s.vmid.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
                    s.interval_hours,
                    s.keep_last,
                    s.enabled,
                    if s.last_status.is_empty() { "never" } else { &s.last_status },
                    s.last_success,
                    s.last_attempt,
                    s.last_created.join(","),
                    if s.last_error.is_empty() {
                        String::new()
                    } else {
                        format!(" error={}", s.last_error)
                    }
                );
            }
            Ok(())
        }
        Some("run-schedule") => {
            let id: u64 = args
                .get(1)
                .and_then(|v| v.parse().ok())
                .ok_or("Usage: timely backup run-schedule <id>")?;
            println!("{}", run_schedule_now(id).await?);
            Ok(())
        }
        _ => {
            for b in list_backups()? {
                let verify = match b.verify_ok {
                    Some(true) => format!("verified@{}", b.verified_at),
                    Some(false) => format!("VERIFY-FAILED@{}", b.verified_at),
                    None => "unverified".to_string(),
                };
                println!(
                    "{:<52} {:.1} MiB {} sha256={}",
                    b.name,
                    b.size_bytes as f64 / 1_048_576.0,
                    verify,
                    b.sha256.as_deref().unwrap_or("-")
                );
            }
            Ok(())
        }
    }
}

fn parse_id(raw: Option<&String>) -> Result<u32, String> {
    raw.and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(|| "Missing or invalid numeric VMID".into())
}

fn print_help() {
    println!(
        "timely v{} - Official TimelyVE Administration CLI (replaces qm/pct/pvesm/pvecm)\n\n\
         Commands:\n\
         \x20 timely status\n\
         \x20 timely vm [list|start|stop|shutdown|pause|resume|reset|hibernate|move-disk|delete|snapshot|clone|migrate|backup] ...\n\
         \x20 timely ct [list|create|info|start|stop|reboot|restart|enter|console|ssh|reset-password|set-mac|resize|clone|snapshot|migrate|backup|delete] ...\n\
         \x20 timely storage [list|disks|sync-mounts]\n\
         \x20 timely backup [list|verify <archive>|restore <archive> [--name N] [--id N]|schedules|run-schedule <id>]\n\
         \x20 timely cluster [status|apply-synced]\n\
         \x20 timely ha status",
        env!("CARGO_PKG_VERSION")
    );
}
