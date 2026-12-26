use std::collections::HashMap;
use std::env;
use std::fs;
use std::net::SocketAddr;
use std::process::Stdio;
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};

use axum::{
    body::Body,
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        DefaultBodyLimit, Multipart, Path, Query, State,
    },
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
    routing::{delete, get, post, put},
    Json, Router,
};
use futures_util::{stream, FutureExt, SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use timely_core::auth::{
    add_acl, add_webauthn_cred, can_access_object, can_audit_host, matching_user_acls, session_acl_principal, constant_time_eq, create_token, create_user,
    delete_acl, delete_group, delete_resource_pool, delete_token, delete_user,
    delete_webauthn_cred, extract_cookie_token, get_security_policy, get_webauthn_cred,
    has_privilege, list_acls, list_audit_log, list_groups, list_resource_pools, list_roles,
    list_tokens, list_users, list_webauthn_creds, record_audit, save_security_policy,
    sync_realm, tfa_factors_for, update_user, update_webauthn_sign_count, upsert_group,
    upsert_resource_pool, user_totp_secret, verify_totp_or_recovery,
    verify_webauthn_assertion, verify_webauthn_registration, AddAclRequest, AuthStore,
    CreateTokenRequest, WebAuthnCredential,
    CreateUserRequest, SecurityPolicy, SessionInfo, UpdateUserRequest, UpsertGroupRequest,
    UpsertResourcePoolRequest,
};
use timely_core::backup::{
    add_pbs_job, add_schedule, backups_dir_for, encrypt_new_backup, create_ct_backup_opts, create_vm_backup_opts,
    delete_backup_in, delete_pbs_job, delete_schedule, encrypt_backup_in, extract_backup_file,
    get_remote_backup_config, inspect_backup_config, list_backup_files, list_backups_in,
    list_pbs_jobs, list_pbs_snapshots, list_schedules, prune_backups_in,
    restore_backup_opts_ext, run_pbs_job_now, run_schedule_now, save_remote_backup_config,
    AddPbsJobRequest,
    set_backup_protection_in, sync_backup_to_remote, verify_backup_in, write_checksum_sidecar_in, AddScheduleRequest, RemoteBackupConfig,
    RestoreOptions,
};
use timely_core::cluster::{
    add_cluster_node, create_cluster, join_existing_cluster, delete_ha_affinity, delete_ha_group, delete_ha_resource,
    evacuate_node_ha_guests, fetch_cluster_peers, get_ha_maintenance, get_watchdog_cfg,
    list_ha_affinity, list_ha_groups, list_ha_resources, load_cluster, migrate_ct_to_peer,
    migrate_vm_to_peer, proxy_peer_api, proxy_peer_download_bytes, proxy_peer_upload,
    remove_cluster_node, save_watchdog_cfg, seed_cluster_peers_from_config, set_ha_maintenance,
    sync_cluster_configs, upsert_ha_affinity, upsert_ha_group, upsert_ha_resource,
    ClusterPeerOverview, ClusterState, CreateClusterRequest, HaWatchdogConfig, JoinNodeRequest, PeerCreds,
    UpsertHaAffinityRequest, UpsertHaGroupRequest, UpsertHaRequest,
};
use timely_core::console::{has_visible_text, ConsoleHistory, Utf8Stream};
use timely_core::busy;
use timely_core::cloud;
use timely_core::forget::GuestRef;
use timely_core::esxi::{
    delete_esxi_source, import_esxi_vm, list_esxi_sources, list_esxi_vms, upsert_esxi_source,
    ImportEsxiVmRequest, UpsertEsxiSourceRequest,
};
use timely_core::enterprise::{
    add_realm, bootstrap_ceph_mon, ceph_crush_and_logs, ceph_osd_action, ceph_status, create_ceph_osd, create_ceph_pool, create_cephfs,
    delete_ceph_pool, delete_realm, get_acme_config, init_corosync, install_ceph,
    list_ceph_osds, list_ceph_pools, list_realms, quorum_status, read_or_render_corosync_conf, renew_acme_cert,
    save_acme_config, sync_ceph_to_cluster, update_ceph_pool, AcmeConfig, AddRealmRequest, UpdateCephPoolRequest,
};
use timely_core::firewall::{
    add_alias, add_ipset, add_rule, add_security_group_v2, apply_nftables, delete_alias,
    delete_ipset, delete_rule, delete_security_group, get_fw_options, get_guest_fw_options,
    get_rule_scope, list_aliases, list_ipsets, list_rules, list_security_groups, read_firewall_log,
    save_fw_options, save_guest_fw_options, update_rule, AddFirewallRuleRequest, FwGroupRule,
    FwOptions, GuestFwOptions, UpdateFirewallRuleRequest,
};
use timely_core::kvm::{
    add_vm_disk_live, change_vm_cdrom, clone_vm_full_opts, convert_to_template, create_snapshot,
    create_vm, delete_custom_cpu_model, delete_mapping, delete_snapshot, delete_vm, dump_cloudinit_config,
    hide_cloudinit_password, update_cloudinit, get_vm_config, import_vm_disk, list_custom_cpu_models, list_mappings, list_mdev_devices, list_pci_devices, list_qemu_machine_types, list_sriov_devices,
    list_snapshots, list_usb_devices, list_vms, move_vm_disk_live_opts, qga_exec,
    qmp_hotplug_disk, qmp_hotplug_memory, qmp_hotplug_nic, qmp_hotplug_vcpu,
    qmp_live_delete_snapshot, qmp_live_rollback, qmp_live_snapshot_opts, qmp_monitor_command,
    qmp_shutdown, qmp_simple_action, record_snapshot_meta, remove_vm_extra_disk,
    create_vm_staged, resize_vm_disk_idx, revert_vm_pending, rollback_snapshot, sanitize_tag, set_sriov_numvfs, start_vm, stop_vm,
    update_vm, upsert_custom_cpu_model, upsert_mapping, vm_serial_path, CloudInitConfig, CreateVmRequest, CustomCpuModel, ResourceMapping,
    UpdateVmRequest,
};
use timely_core::lxc::{
    clone_container_opts, container_action, convert_ct_to_template, create_container, create_container_staged,
    create_ct_snapshot_named, delete_ct_snapshot, delete_lxc_template_in,
    download_lxc_template_in, download_lxc_template_url_in, list_containers, list_ct_snapshots,
    list_local_lxc_templates_in, list_lxc_templates_in, move_ct_volume_opts, pull_oci_template_in,
    read_ct_extended_meta, refresh_template_catalog, resize_ct_volume_opts, rollback_ct_snapshot,
    template_catalog_stale, templates_cache_dir_for, update_container, CreateContainerRequest,
    UpdateContainerRequest,
};
use timely_core::login_limit::{ClientKey, Factor, LoginLimiter, MAX_USERNAME_LEN};
use timely_core::nat::{add_timely_port_bundle as nat_bundle, add_rule as nat_add_rule, apply_all as nat_apply_all, delete_guest_rules as nat_delete_guest, delete_rule as nat_delete_rule, overview as nat_overview, set_rule_enabled as nat_set_enabled, AddNatRuleRequest, NatGuest};
use timely_core::network::{
    add_bond, add_bridge, add_vlan, apply_network, delete_interface, get_network_pending_diff,
    ensure_guest_nat, list_interfaces, revert_network_pending, update_interface, CreateBondRequest,
    CreateBridgeRequest, CreateVlanRequest, UpdateInterfaceRequest,
};
use timely_core::raid::{
    create_raid_array, format_physical_disk, get_disk_detail, init_gpt_disk, list_disks_detailed,
    list_raid_arrays, mount_physical_disk, scan_and_import_raid, set_disk_spindown,
    sleep_disk_now, wipe_physical_disk, CreateRaidRequest, DeviceRequest, FormatDiskRequest,
    MountDiskRequest, SpindownRequest,
};
use timely_core::sdn::{
    add_replication_job, add_vnet, allocate_sdn_ip, apply_sdn, delete_replication_job, delete_vnet,
    apply_frr_live, frr_status, list_replication_jobs, list_sdn_ipam, list_vnets, AddReplicationRequest, AddVnetRequest,
};
use timely_core::smb::{
    add_share, delete_share, delete_smb_user, install_samba, set_smb_user, smb_status,
    AddShareRequest, SetSmbUserRequest,
};
use timely_core::storage::{
    delete_iso_in, delete_orphan_volume_in, delete_snippet_in, download_iso_in, isos_dir_for,
    list_block_disks, list_isos_in, list_pool_volumes_in, list_snippets_in, read_snippet_in,
    sanitize_filename, save_snippet_in, DownloadIsoRequest,
};
use timely_core::storage_pools::{
    add_pool, create_lvm_thin, create_zfs_pool_opts, create_zfs_snapshot, delete_pool,
    list_iscsi_sessions, list_lvm_thin, list_pools, list_zfs_pools, list_zfs_snapshots,
    login_iscsi, logout_iscsi, update_pool, zfs_scrub, zfs_snapshot_action, AddPoolRequest,
    UpdatePoolRequest,
};
use timely_core::system::{
    add_apt_repo, add_apt_repo_preset, alert_history, alert_login_failures, apt_upgrade_status,
    configured_notification_targets, dispatch_notification_filtered, record_test_notification,
    get_apt_changelog, get_datacenter_options, get_host_system_info, get_ksm_status, get_metric_server_config,
    get_notification_config, get_tls_cert_info, list_apt_history, list_apt_repos, list_apt_updates, list_notes,
    list_services, node_power_action, read_syslog, refresh_apt_updates,
    render_prometheus_metrics, save_datacenter_options, save_metric_server_config, save_note,
    save_notification_config, service_action, set_host_timezone, set_ksm, toggle_apt_repo,
    update_host_dns, update_host_hosts, upgrade_apt_packages, upload_custom_tls_cert,
    DatacenterOptions, MetricServerConfig, NotificationConfig,
};
use timely_core::tasks::TaskStore;
use timely_core::telemetry::{
    collect_telemetry, load_history_range, read_guest_rrd, NodeTelemetry, TELEMETRY_CACHE_PATH,
};
use timely_core::upload::{store_checked_upload, store_upload, UploadError};

#[derive(Clone)]
struct AppState {
    auth: AuthStore,
    tasks: TaskStore,
    login_limiter: Arc<Mutex<LoginLimiter>>,
    peers_cache: Arc<RwLock<Vec<ClusterPeerOverview>>>,
    spice_tickets: Arc<Mutex<HashMap<String, (u32, u16, u64)>>>,
}

#[derive(Deserialize)]
struct PeersQuery {
    fresh: Option<bool>,
}

async fn refresh_peers_cache_now(cache: Arc<RwLock<Vec<ClusterPeerOverview>>>) {
    let seeded = seed_cluster_peers_from_config();
    {
        let mut guard = cache.write().await;
        let existing: HashMap<String, ClusterPeerOverview> =
            guard.drain(..).map(|p| (p.name.clone(), p)).collect();
        *guard = seeded
            .into_iter()
            .map(|p| existing.get(&p.name).cloned().unwrap_or(p))
            .collect();
    }
    tokio::spawn(async move {
        let fresh = fetch_cluster_peers(None, None).await;
        *cache.write().await = fresh;
    });
}

#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
    totp_code: Option<String>,
    #[serde(default)]
    realm: Option<String>,
}

#[derive(Deserialize)]
struct CloneVmRequest {
    name: String,
    target_id: Option<u32>,
    linked: Option<bool>,
    target_storage: Option<String>,
}

#[derive(Deserialize)]
struct CloneCtRequest {
    name: String,
    target_id: Option<u32>,
    target_storage: Option<String>,
}

#[derive(Deserialize)]
struct AddDiskRequest {
    size_gb: u64,
    storage: Option<String>,
    bus: Option<String>,
}

#[derive(Deserialize)]
struct ResizeVmDiskRequest {
    size_gb: u64,
    disk_idx: Option<usize>,
}

#[derive(Deserialize)]
struct BackupProtectRequest {
    protected: Option<bool>,
    notes: Option<String>,
}

#[derive(Deserialize)]
struct ResizeCtRequest {
    size_gb: u64,
    mode: Option<String>,
    volume: Option<String>,
}

#[derive(Deserialize)]
struct MigrateVmRequest {
    target_node: String,
    online: Option<bool>,
}

#[derive(Deserialize)]
struct DownloadTemplateRequest {
    #[serde(default)]
    dist: String,
    #[serde(default)]
    release: String,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    filename: Option<String>,
}

#[derive(Deserialize)]
struct CephOsdRequest {
    device: String,
}

#[derive(Deserialize)]
struct SaveNoteRequest {
    key: String,
    text: String,
}

#[derive(Deserialize)]
struct DiskDetailQuery {
    device: String,
}

#[derive(Deserialize)]
struct ImportDiskRequest {
    source_path: String,
}

#[derive(Deserialize)]
struct SnapshotRequest {
    name: String,
    description: Option<String>,
    include_ram: Option<bool>,
}

#[derive(Deserialize)]
struct StorageQuery {
    storage: Option<String>,
}

#[derive(Deserialize)]
struct HistoryQuery {
    range: Option<String>,
}

#[derive(Deserialize)]
struct ZfsScrubRequest {
    pool: String,
}

#[derive(Deserialize)]
struct ZfsSnapRequest {
    dataset: String,
    name: String,
}

#[derive(Deserialize)]
struct ZfsCreateRequest {
    name: String,
    raid_level: Option<String>,
    devices: Vec<String>,
    #[serde(default)]
    ashift: Option<u8>,
    #[serde(default)]
    compression: Option<String>,
    #[serde(default)]
    checksum: Option<String>,
    #[serde(default)]
    add_storage: Option<bool>,
}

#[derive(Deserialize)]
struct LvmCreateRequest {
    name: String,
    device: String,
    #[serde(default)]
    add_storage: Option<bool>,
}

#[derive(Deserialize)]
struct MonitorRequest {
    command: String,
}

#[derive(Deserialize)]
struct MoveDiskRequest {
    storage: String,
    disk_idx: Option<usize>,
    delete_source: Option<bool>,
}

#[derive(Deserialize)]
struct BackupOptsQuery {
    storage: Option<String>,
    compression: Option<String>,
    mode: Option<String>,
}

#[derive(Deserialize)]
struct HostSysUpdateRequest {
    dns: Option<String>,
    hosts: Option<String>,
    timezone: Option<String>,
}

#[derive(Deserialize)]
struct FwAliasRequest {
    name: String,
    cidr: String,
    comment: Option<String>,
}

#[derive(Deserialize)]
struct FwGroupRequest {
    name: String,
    #[serde(default = "default_fw_group_proto")]
    protocol: String,
    #[serde(default)]
    ports: String,
    comment: Option<String>,
    #[serde(default)]
    rules: Option<Vec<FwGroupRule>>,
}

fn default_fw_group_proto() -> String {
    "tcp".into()
}

#[derive(Deserialize)]
struct PullOciRequest {
    image_ref: String,
    filename: Option<String>,
}

#[derive(Deserialize)]
struct AptPresetRequest {
    preset: String,
}

#[derive(Deserialize)]
struct PeerProxyRequest {
    node: String,
    method: String,
    path: String,
    body: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct CephBootstrapRequest {
    public_network: Option<String>,
}

#[derive(Deserialize)]
struct CephPoolRequest {
    name: String,
    pg_num: Option<u32>,
    register_storage: Option<bool>,
}

#[derive(Deserialize)]
struct CephFsRequest {
    name: String,
}

#[derive(Deserialize)]
struct IscsiRequest {
    portal: String,
    iqn: Option<String>,
}

#[derive(Deserialize)]
struct BackupFileQuery {
    storage: Option<String>,
    path: String,
}

#[derive(Deserialize)]
struct OidcStartQuery {
    realm: String,
}

#[derive(Deserialize)]
struct OidcCallbackQuery {
    code: String,
    state: String,
}

#[derive(Deserialize)]
struct HotplugRequest {
    memory_mb: Option<u64>,
    cores: Option<u32>,
    disk_gb: Option<u64>,
    nic_bridge: Option<String>,
    nic_vlan: Option<u16>,
}

#[derive(Deserialize)]
struct FwIpSetRequest {
    name: String,
    cidrs: Vec<String>,
    comment: Option<String>,
}

#[derive(Deserialize)]
struct KsmUpdateRequest {
    enabled: bool,
    pages_to_scan: Option<u64>,
    sleep_millisecs: Option<u64>,
}

#[derive(Deserialize)]
struct TestNotifyRequest {
    title: Option<String>,
    message: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    matcher: Option<String>,
}

#[derive(Deserialize)]
struct SdnAllocRequest {
    vnet: String,
}

#[derive(Deserialize)]
struct BackupVerifyRequest {
    name: String,
    #[serde(default)]
    storage: Option<String>,
}

#[derive(Deserialize)]
struct BackupPruneRequest {
    #[serde(default)]
    storage: Option<String>,
    #[serde(default = "default_true_opt")]
    dry_run: bool,
    #[serde(default)]
    keep_last: usize,
    #[serde(default)]
    keep_daily: usize,
    #[serde(default)]
    keep_weekly: usize,
    #[serde(default)]
    keep_monthly: usize,
    #[serde(default)]
    keep_yearly: usize,
}

fn default_true_opt() -> bool {
    true
}

#[derive(Deserialize)]
struct ShellQuery {
    target: Option<String>,
    cols: Option<u16>,
    rows: Option<u16>,
}

#[derive(Deserialize)]
struct VncQuery {
    node: Option<String>,
}

#[derive(Deserialize)]
struct PeerPathQuery {
    node: String,
    path: String,
}

#[derive(Deserialize)]
struct HaMaintRequest {
    node: String,
    enabled: bool,
}

#[derive(Deserialize)]
struct ZfsSnapActionRequest {
    target: String,
    action: String,
}

#[tokio::main]
async fn main() {
    // A previous daemon may have left lxc-console processes behind
    // (KillMode=process). They keep holding the container TTY, so the
    // next console attach fails with "Bad file descriptor - Denied
    // access to tty". Reap them before serving anything.
    reap_orphan_lxc_consoles(None).await;
    let bind_addr: SocketAddr = env::var("TIMELY_DAEMON_BIND")
        .unwrap_or_else(|_| "127.0.0.1:85".into())
        .parse()
        .expect("TIMELY_DAEMON_BIND must be host:port");

    let peers_cache = Arc::new(RwLock::new(seed_cluster_peers_from_config()));
    let peers_bg = Arc::clone(&peers_cache);
    tokio::spawn(async move {
        loop {
            // Own task: a panic in one round must not end the loop.
            if let Ok(fresh) = tokio::spawn(fetch_cluster_peers(None, None)).await {
                *peers_bg.write().await = fresh;
            }
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
    });

    let state = AppState {
        auth: AuthStore::new(),
        tasks: TaskStore::new(),
        login_limiter: Arc::new(Mutex::new(LoginLimiter::load(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)))),
        peers_cache,
        spice_tickets: Arc::new(Mutex::new(HashMap::new())),
    };
    timely_core::set_aside::recover();
    timely_core::lxc::ensure_guest_dmi();
    timely_core::lxc::repair_ct_configs();
    timely_core::cloud::after_restart(&guest_sizes());
    std::thread::spawn(|| loop {
        timely_core::workdir::remove_leftovers();
        std::thread::sleep(std::time::Duration::from_secs(3600));
    });
    for file in timely_core::state::damaged_files() {
        eprintln!("{file} is damaged or cannot be read; the panel shows its content as empty and does not overwrite it");
    }
    if !list_vnets().is_empty() {
        let _ = apply_sdn();
    }
    // NAT gateway: re-apply managed port forwards after reboot.
    std::thread::spawn(nat_apply_all);
    timely_core::vmbr1::settle();
    // Isolated guest NAT (vmbr1 DHCP+NAT) when installer/postinst set it up.
    std::thread::spawn(|| {
        if let Err(e) = ensure_guest_nat() {
            eprintln!("Guests on vmbr1: {e}");
        }
    });

    std::thread::spawn(|| {
        // The setup above may still be running; it turns ip_forward on.
        std::thread::sleep(std::time::Duration::from_secs(2));
        loop {
            timely_core::network::keep_nat_forwarding();
            for _ in 0..5 {
                timely_core::cloud_net::keep();
                timely_core::guest_ports::keep_attached();
                std::thread::sleep(std::time::Duration::from_secs(2));
            }
        }
    });

    std::thread::spawn(|| loop {
        std::thread::sleep(std::time::Duration::from_secs(10));
        timely_core::guest_dhcp::update_all();
    });

    tokio::spawn(cloud_nightly_backups(state.tasks.clone()));

    let app = Router::new()
        .route("/", get(|| async { serve_web_asset("/") }))
        .route("/index.html", get(|| async { serve_web_asset("/index.html") }))
        .route("/favicon.ico", get(|| async { serve_web_asset("/favicon.ico") }))
        .route("/apple-touch-icon.png", get(|| async { serve_web_asset("/apple-touch-icon.png") }))
        .route("/assets/{*path}", get(|Path(p): Path<String>| async move { serve_web_asset(&format!("/assets/{p}")) }))
        .route("/novnc/{*path}", get(serve_novnc_asset))
        .route("/xterm/{*path}", get(serve_xterm_asset))
        .route("/metrics", get(api_prometheus_metrics))
        .route("/api/v1/health", get(api_health))
        .route("/api/v1/version", get(api_version))
        .route("/api/v1/nodes", get(api_list_nodes))
        .route("/api/v1/auth/login", post(api_login))
        .route("/api/v1/auth/logout", post(api_logout))
        .route("/api/v1/auth/me", get(api_auth_me))
        .route("/api/v1/auth/session", get(api_auth_session))
        .route("/api/v1/auth/realms-public", get(api_realms_public))
        .route("/api/v1/auth/oidc/start", get(api_oidc_start))
        .route("/api/v1/auth/oidc/callback", get(api_oidc_callback))
        .route("/api/v1/auth/webauthn/credentials", get(api_list_webauthn))
        .route("/api/v1/auth/webauthn/credentials/{id}", delete(api_delete_webauthn))
        .route("/api/v1/auth/webauthn/register/start", post(api_webauthn_reg_start))
        .route("/api/v1/auth/webauthn/register/finish", post(api_webauthn_reg_finish))
        .route("/api/v1/auth/tfa", post(api_tfa_finish))
        .route("/api/v1/auth/tfa/webauthn-start", post(api_tfa_webauthn_start))
        .route("/internal/spice-ticket/{token}", get(api_internal_consume_spice_ticket))
        .route("/api/v1/security/policy", get(api_get_sec_policy).put(api_save_sec_policy))
        .route("/api/v1/audit", get(api_list_audit))
        .route("/api/v1/node/telemetry", get(api_telemetry))
        .route("/api/v1/node/history", get(api_history))
        .route("/api/v1/node/pci", get(api_list_pci))
        .route("/api/v1/node/usb", get(api_list_usb))
        .route("/api/v1/node/ksm", get(api_get_ksm).post(api_set_ksm))
        .route("/api/v1/mappings", get(api_list_mappings).post(api_upsert_mapping))
        .route("/api/v1/mappings/{id}", delete(api_delete_mapping))
        .route("/api/v1/node/services", get(api_list_services))
        .route("/api/v1/node/services/{unit}/{action}", post(api_service_action))
        .route("/api/v1/node/system-info", get(api_host_system_info).post(api_update_host_sysinfo))
        .route("/api/v1/node/power/{action}", post(api_node_power))
        .route("/api/v1/node/syslog", get(api_syslog))
        .route("/api/v1/node/updates", get(api_list_updates))
        .route("/api/v1/node/updates/refresh", post(api_refresh_updates))
        .route("/api/v1/node/updates/upgrade", post(api_upgrade_updates))
        .route("/api/v1/node/apt-repos", get(api_list_apt_repos).post(api_add_apt_repo))
        .route("/api/v1/node/apt-repos/toggle", post(api_toggle_apt_repo))
        .route("/api/v1/node/apt-repos/preset", post(api_add_apt_repo_preset))
        .route("/api/v1/node/apt-history", get(api_apt_history))
        .route("/api/v1/node/apt-changelog", get(api_apt_changelog))
        .route("/api/v1/cluster/cpu-models", get(api_list_cpu_models).post(api_upsert_cpu_model))
        .route("/api/v1/cluster/cpu-models/{id}", delete(api_delete_cpu_model))
        .route("/api/v1/datacenter/options", get(api_get_dc_options).put(api_save_dc_options))
        .route("/api/v1/node/certificates", get(api_get_certificates))
        .route("/api/v1/node/certificates/upload", post(api_upload_certificate))
        .route("/api/v1/notes", get(api_list_notes).put(api_save_note))
        .route("/api/v1/notifications", get(api_get_notifications).put(api_save_notifications))
        .route("/api/v1/notifications/test", post(api_test_notifications))
        .route("/api/v1/ceph/status", get(api_ceph_status))
        .route("/api/v1/ceph/diagnostics", get(api_ceph_diagnostics))
        .route("/api/v1/node/sriov", get(api_list_sriov).post(api_set_sriov))
        .route("/api/v1/ceph/install", post(api_ceph_install))
        .route("/api/v1/ceph/bootstrap", post(api_ceph_bootstrap))
        .route("/api/v1/ceph/join", post(api_ceph_join))
        .route("/api/v1/ceph/osd", post(api_ceph_osd))
        .route("/api/v1/ceph/osds", get(api_list_ceph_osds))
        .route("/api/v1/ceph/osds/{id}/{action}", post(api_ceph_osd_action))
        .route("/api/v1/ceph/pools", get(api_list_ceph_pools).post(api_create_ceph_pool))
        .route("/api/v1/ceph/pools/{name}", put(api_update_ceph_pool).delete(api_delete_ceph_pool))
        .route("/api/v1/ceph/fs", post(api_create_cephfs))
        .route("/api/v1/metrics/config", get(api_get_metrics_config).put(api_save_metrics_config))
        .route("/api/v1/cluster/quorum", get(api_quorum_status))
        .route("/api/v1/cluster/corosync-init", post(api_corosync_init))
        .route("/api/v1/cluster/corosync-conf", get(api_corosync_conf))
        .route("/api/v1/realms", get(api_list_realms).post(api_add_realm))
        .route("/api/v1/realms/{name}", delete(api_delete_realm))
        .route("/api/v1/realms/{name}/sync", post(api_sync_realm))
        .route("/api/v1/acme", get(api_get_acme).put(api_save_acme))
        .route("/api/v1/acme/renew", post(api_renew_acme))
        .route("/api/v1/network", get(api_list_network))
        .route("/api/v1/nat", get(api_nat_overview).post(api_nat_add))
        .route("/api/v1/nat/bundle", post(api_nat_bundle))
        .route("/api/v1/nat/delete-guest", post(api_nat_delete_guest))
        .route("/api/v1/nat/{id}", delete(api_nat_delete))
        .route("/api/v1/nat/{id}/toggle", post(api_nat_toggle))
        .route("/api/v1/network/bridge", post(api_add_bridge))
        .route("/api/v1/network/bond", post(api_add_bond))
        .route("/api/v1/network/vlan", post(api_add_vlan))
        .route("/api/v1/network/apply", post(api_apply_network))
        .route("/api/v1/network/revert", post(api_revert_network))
        .route("/api/v1/network/{name}", put(api_update_interface).delete(api_delete_interface))
        .route("/api/v1/tasks", get(api_list_tasks))
        .route("/api/v1/tasks/{id}", get(api_task_detail))
        .route("/api/v1/tasks/{id}/cancel", post(api_task_cancel))
        .route("/api/v1/cluster", get(api_get_cluster))
        .route("/api/v1/cluster/status", get(api_cluster_status))
        .route("/api/v1/cluster/resources", get(api_cluster_resources))
        .route("/api/v1/cluster/peers", get(api_cluster_peers))
        .route("/api/v1/cluster/bulk", post(api_cluster_bulk))
        .route("/api/v1/cluster/tasks", get(api_cluster_tasks))
        .route("/api/v1/cluster/proxy", post(api_cluster_proxy))
        .route("/api/v1/cluster/proxy-upload", post(api_cluster_proxy_upload).layer(DefaultBodyLimit::disable()))
        .route("/api/v1/cluster/proxy-download", get(api_cluster_proxy_download))
        .route("/api/v1/cluster/create", post(api_create_cluster))
        .route("/api/v1/cluster/join", post(api_join_cluster))
        .route("/api/v1/cluster/sync", post(api_sync_cluster))
        .route("/api/v1/cluster/nodes/{name}", delete(api_remove_cluster_node))
        .route("/api/v1/ha", get(api_list_ha).post(api_upsert_ha))
        .route("/api/v1/ha/maintenance", get(api_get_ha_maintenance).post(api_set_ha_maintenance))
        .route("/api/v1/ha/groups", get(api_list_ha_groups).post(api_upsert_ha_group))
        .route("/api/v1/ha/groups/{name}", delete(api_delete_ha_group))
        .route("/api/v1/ha/affinity", get(api_list_ha_affinity).post(api_upsert_ha_affinity))
        .route("/api/v1/ha/affinity/{name}", delete(api_delete_ha_affinity))
        .route("/api/v1/ha/watchdog", get(api_get_ha_watchdog).put(api_save_ha_watchdog).post(api_save_ha_watchdog))
        .route("/api/v1/ha/{vmid}", delete(api_delete_ha))
        .route("/api/v1/firewall", get(api_list_fw).post(api_add_fw))
        .route("/api/v1/firewall/apply", post(api_apply_fw))
        .route("/api/v1/firewall/options", get(api_get_fw_options).put(api_save_fw_options))
        .route("/api/v1/firewall/guest-options", get(api_get_guest_fw_options).put(api_save_guest_fw_options))
        .route("/api/v1/firewall/ipsets", get(api_list_fw_ipsets).post(api_add_fw_ipset))
        .route("/api/v1/firewall/ipsets/{name}", delete(api_del_fw_ipset))
        .route("/api/v1/firewall/aliases", get(api_list_fw_aliases).post(api_add_fw_alias))
        .route("/api/v1/firewall/aliases/{name}", delete(api_del_fw_alias))
        .route("/api/v1/firewall/groups", get(api_list_fw_groups).post(api_add_fw_group))
        .route("/api/v1/firewall/groups/{name}", delete(api_del_fw_group))
        .route("/api/v1/firewall/log", get(api_fw_log))
        .route("/api/v1/firewall/{id}", put(api_update_fw).delete(api_delete_fw))
        .route("/api/v1/sdn", get(api_list_sdn).post(api_add_sdn))
        .route("/api/v1/sdn/ipam", get(api_sdn_ipam))
        .route("/api/v1/sdn/ipam/allocate", post(api_sdn_ipam_allocate))
        .route("/api/v1/sdn/frr", get(api_sdn_frr))
        .route("/api/v1/sdn/frr/apply", post(api_sdn_frr_apply))
        .route("/api/v1/sdn/apply", post(api_apply_sdn))
        .route("/api/v1/sdn/{name}", delete(api_delete_sdn))
        .route("/api/v1/replication", get(api_list_rep).post(api_add_rep))
        .route("/api/v1/replication/{id}", delete(api_delete_rep))
        .route("/api/v1/schedules", get(api_list_schedules).post(api_add_schedule))
        .route("/api/v1/schedules/{id}", delete(api_delete_schedule))
        .route("/api/v1/schedules/{id}/run", post(api_run_schedule_now))
        .route("/api/v1/access/roles", get(api_list_roles))
        .route("/api/v1/users", get(api_list_users).post(api_create_user))
        .route("/api/v1/users/{username}", put(api_update_user).delete(api_delete_user))
        .route("/api/v1/groups", get(api_list_groups).post(api_upsert_group))
        .route("/api/v1/groups/{name}", delete(api_delete_group))
        .route("/api/v1/tokens", get(api_list_tokens).post(api_create_token))
        .route("/api/v1/tokens/{id}", delete(api_delete_token))
        .route("/api/v1/acls", get(api_list_acls).post(api_add_acl))
        .route("/api/v1/acls/{id}", delete(api_delete_acl))
        .route("/api/v1/resource-pools", get(api_list_rpools).post(api_upsert_rpool))
        .route("/api/v1/resource-pools/{id}", delete(api_delete_rpool))
        .route("/api/v1/cloud", get(api_get_cloud).put(api_save_cloud))
        .route("/api/v1/cloud/key", post(api_new_cloud_key))
        .route("/api/v1/cloud/info", get(api_cloud_info))
        .route("/api/v1/cloud/customers", get(api_list_customers).post(api_add_customer))
        .route("/api/v1/cloud/customers/{id}", get(api_get_customer).put(api_update_customer).delete(api_remove_customer))
        .route("/api/v1/cloud/customers/{id}/servers", post(api_create_server))
        .route("/api/v1/cloud/customers/{id}/servers/{server}", get(api_get_server).put(api_resize_server).delete(api_remove_server))
        .route("/api/v1/cloud/customers/{id}/servers/{server}/ports", post(api_open_port))
        .route("/api/v1/cloud/customers/{id}/servers/{server}/ports/{port}", delete(api_close_port))
        .route("/api/v1/cloud/customers/{id}/servers/{server}/password", post(api_server_password))
        .route("/api/v1/cloud/customers/{id}/servers/{server}/ssh-keys", put(api_server_keys))
        .route("/api/v1/cloud/customers/{id}/servers/{server}/reinstall", post(api_reinstall_server))
        .route("/api/v1/cloud/customers/{id}/servers/{server}/backups", get(api_server_backups).post(api_back_up_server))
        .route("/api/v1/cloud/customers/{id}/servers/{server}/backups/nightly", put(api_nightly_backups))
        .route("/api/v1/cloud/customers/{id}/servers/{server}/backups/{backup}", delete(api_delete_server_backup))
        .route("/api/v1/cloud/customers/{id}/servers/{server}/backups/{backup}/restore", post(api_restore_server))
        .route("/api/v1/cloud/customers/{id}/servers/{server}/console", post(api_console_ticket))
        .route("/api/v1/cloud/customers/{id}/servers/{server}/setup", post(api_set_up_server))
        .route("/api/v1/cloud/console", get(ws_cloud_console))
        .route("/api/v1/cloud/customers/{id}/servers/{server}/{action}", post(api_server_action))
        .route("/api/v1/cloud/jobs/{id}", get(api_get_cloud_job))
        .route("/api/v1/cloud/guests", post(api_give_guest))
        .route("/api/v1/shell/ws", get(ws_shell))
        .route("/api/v1/vms", get(api_list_vms).post(api_create_vm))
        .route("/api/v1/vms/machine-types", get(api_vm_machine_types))
        .route("/api/v1/vms/{id}", put(api_update_vm).delete(api_delete_vm))
        .route("/api/v1/vms/{id}/clone", post(api_clone_vm))
        .route("/api/v1/vms/{id}/template", post(api_template_vm))
        .route("/api/v1/vms/{id}/disks", post(api_add_vm_disk))
        .route("/api/v1/vms/{id}/disks/{idx}", delete(api_remove_vm_disk))
        .route("/api/v1/vms/{id}/config", get(api_get_vm_config))
        .route("/api/v1/vms/{id}/status", get(api_get_vm_status))
        .route("/api/v1/vms/{id}/cdrom", post(api_change_vm_cdrom))
        .route("/api/v1/vms/{id}/resize", post(api_resize_vm_disk))
        .route("/api/v1/vms/{id}/move-disk", post(api_move_vm_disk))
        .route("/api/v1/vms/{id}/monitor", post(api_vm_monitor))
        .route("/api/v1/vms/{id}/hotplug", post(api_vm_hotplug))
        .route("/api/v1/vms/{id}/import-disk", post(api_import_vm_disk))
        .route("/api/v1/vms/{id}/migrate", post(api_migrate_vm))
        .route("/api/v1/disks/detailed", get(api_disks_detailed))
        .route("/api/v1/disks/detail", get(api_disk_detail))
        .route("/api/v1/disks/mount", post(api_disk_mount))
        .route("/api/v1/disks/format", post(api_disk_format))
        .route("/api/v1/disks/wipe", post(api_disk_wipe))
        .route("/api/v1/disks/init-gpt", post(api_disk_init_gpt))
        .route("/api/v1/disks/spindown", post(api_disk_spindown))
        .route("/api/v1/disks/sleep", post(api_disk_sleep))
        .route("/api/v1/raid", get(api_list_raid))
        .route("/api/v1/raid/create", post(api_create_raid))
        .route("/api/v1/raid/scan", post(api_scan_raid))
        .route("/api/v1/smb", get(api_smb_status))
        .route("/api/v1/smb/install", post(api_smb_install))
        .route("/api/v1/smb/shares", post(api_smb_add_share))
        .route("/api/v1/smb/shares/{name}", delete(api_smb_del_share))
        .route("/api/v1/smb/users", post(api_smb_set_user))
        .route("/api/v1/smb/users/{username}", delete(api_smb_del_user))
        .route("/api/v1/vms/{id}/cloudinit", post(api_vm_cloudinit))
        .route("/api/v1/vms/{id}/cloudinit/dump", get(api_dump_vm_cloudinit))
        .route("/api/v1/vms/{id}/pending/revert", post(api_revert_vm_pending))
        .route("/api/v1/vms/{id}/agent/{action}", post(api_vm_agent_action))
        .route("/api/v1/vms/{id}/vnc", get(ws_vnc_proxy))
        .route("/api/v1/vms/{id}/spice-ticket", post(api_vm_spice_ticket))
        .route("/api/v1/vms/{id}/rrd", get(api_vm_rrd))
        .route("/api/v1/vms/{id}/backup", post(api_backup_vm))
        .route("/api/v1/vms/{id}/{action}", post(api_vm_action))
        .route("/api/v1/vms/{id}/snapshots", get(api_list_snaps).post(api_create_snap))
        .route("/api/v1/vms/{id}/snapshots/{name}", delete(api_delete_snap))
        .route("/api/v1/vms/{id}/snapshots/{name}/rollback", post(api_rollback_snap))
        .route("/api/v1/containers", get(api_list_cts).post(api_create_ct))
        .route("/api/v1/create-jobs/{id}", get(api_get_create_job))
        .route("/api/v1/containers/{name}", put(api_update_ct))
        .route("/api/v1/containers/{name}/config", get(api_get_ct_config))
        .route("/api/v1/containers/{name}/status", get(api_get_ct_status))
        .route("/api/v1/containers/{name}/resize", post(api_resize_ct))
        .route("/api/v1/containers/{name}/move-volume", post(api_move_ct_volume))
        .route("/api/v1/containers/{name}/clone", post(api_clone_ct))
        .route("/api/v1/containers/{name}/template", post(api_template_ct))
        .route("/api/v1/containers/{name}/migrate", post(api_migrate_ct))
        .route("/api/v1/containers/{name}/rrd", get(api_ct_rrd))
        .route("/api/v1/containers/{name}/backup", post(api_backup_ct))
        .route("/api/v1/containers/{name}/snapshots", get(api_list_ct_snaps).post(api_create_ct_snap))
        .route("/api/v1/containers/{name}/snapshots/{snap}", delete(api_delete_ct_snap))
        .route("/api/v1/containers/{name}/snapshots/{snap}/rollback", post(api_rollback_ct_snap))
        .route("/api/v1/containers/{name}/{action}", post(api_ct_action))
        .route("/api/v1/backups", get(api_list_backups))
        .route("/api/v1/backups/remote-config", get(api_get_remote_backup).put(api_save_remote_backup))
        .route("/api/v1/backups/prune", post(api_prune_backups))
        .route("/api/v1/backups/pbs-snapshots", get(api_pbs_snapshots))
        .route("/api/v1/backups/pbs-jobs", get(api_list_pbs_jobs).post(api_add_pbs_job))
        .route("/api/v1/backups/pbs-jobs/{id}", delete(api_delete_pbs_job))
        .route("/api/v1/backups/pbs-jobs/{id}/run", post(api_run_pbs_job))
        .route("/api/v1/esxi/sources", get(api_list_esxi_sources).post(api_upsert_esxi_source))
        .route("/api/v1/esxi/sources/{name}", delete(api_delete_esxi_source))
        .route("/api/v1/esxi/sources/{name}/vms", get(api_list_esxi_vms))
        .route("/api/v1/esxi/sources/{name}/import", post(api_import_esxi_vm))
        .route("/api/v1/backups/upload", post(api_upload_backup).layer(DefaultBodyLimit::disable()))
        .route("/api/v1/backups/{name}", delete(api_delete_backup))
        .route("/api/v1/backups/{name}/restore", post(api_restore_backup))
        .route("/api/v1/backups/{name}/protect", post(api_protect_backup))
        .route("/api/v1/backups/{name}/verify", post(api_verify_backup))
        .route("/api/v1/backups/{name}/encrypt", post(api_encrypt_backup))
        .route("/api/v1/backups/{name}/sync", post(api_sync_backup))
        .route("/api/v1/backups/{name}/files", get(api_list_backup_files))
        .route("/api/v1/backups/{name}/config", get(api_inspect_backup_config))
        .route("/api/v1/backups/{name}/download", get(api_download_backup))
        .route("/api/v1/backups/{name}/download-file", get(api_download_backup_file))
        .route("/api/v1/storage/pools", get(api_list_pools).post(api_add_pool))
        .route("/api/v1/storage/pools/{id}", put(api_update_pool).delete(api_delete_pool))
        .route("/api/v1/storage/zfs", get(api_list_zfs).post(api_create_zfs_pool))
        .route("/api/v1/storage/zfs/scrub", post(api_zfs_scrub))
        .route("/api/v1/storage/zfs/snapshots", get(api_list_zfs_snaps).post(api_create_zfs_snap))
        .route("/api/v1/storage/zfs/snapshots/action", post(api_zfs_snap_action))
        .route("/api/v1/storage/lvmthin", get(api_list_lvmthin).post(api_create_lvmthin))
        .route("/api/v1/storage/iscsi", get(api_list_iscsi).post(api_login_iscsi))
        .route("/api/v1/storage/iscsi/logout", post(api_logout_iscsi))
        .route("/api/v1/storage/lxc-templates", get(api_list_lxc_templates))
        .route("/api/v1/storage/lxc-templates/update", post(api_update_lxc_templates))
        .route("/api/v1/storage/lxc-templates/download", post(api_download_lxc_template))
        .route("/api/v1/storage/lxc-templates/download-url", post(api_download_lxc_template_url))
        .route("/api/v1/storage/lxc-templates/oci", post(api_pull_oci_template))
        .route("/api/v1/storage/lxc-templates/upload", post(api_upload_lxc_template).layer(DefaultBodyLimit::disable()))
        .route("/api/v1/storage/lxc-templates/{name}", delete(api_delete_lxc_template))
        .route("/api/v1/storage/isos", get(api_list_isos))
        .route("/api/v1/storage/isos/download", post(api_download_iso))
        .route("/api/v1/storage/isos/upload", post(api_upload_iso).layer(DefaultBodyLimit::disable()))
        .route("/api/v1/storage/isos/{name}", delete(api_delete_iso))
        .route("/api/v1/storage/volumes", get(api_list_pool_volumes))
        .route("/api/v1/storage/volumes/{name}", delete(api_delete_orphan_volume))
        .route("/api/v1/storage/snippets", get(api_list_snippets).post(api_save_snippet))
        .route("/api/v1/storage/snippets/{name}", get(api_read_snippet).delete(api_delete_snippet))
        .layer(axum::middleware::from_fn_with_state(state.clone(), one_operation_per_guest))
        .layer(axum::middleware::from_fn(|req: axum::extract::Request, next: axum::middleware::Next| timely_core::tasks::with_acting_user(next.run(req))))
        .layer(axum::middleware::from_fn(security_middleware))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .expect("timely-daemon failed to bind");

    println!("timely-daemon v{} listening on http://{bind_addr} (internal)", env!("CARGO_PKG_VERSION"));

    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .expect("timely-daemon error");
}

/// Security headers on every response + CSRF defense-in-depth:
/// a mutating request that carries the session cookie AND an Origin
/// header must be same-origin. API-token clients send no Origin and
/// are unaffected; SameSite=Lax already blocks most cross-site POSTs,
/// this closes the rest (e.g. same-site subdomain attacks).
async fn security_middleware(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let method = req.method().clone();
    if matches!(method, axum::http::Method::POST | axum::http::Method::PUT | axum::http::Method::DELETE | axum::http::Method::PATCH) {
        let headers = req.headers();
        let has_cookie = headers.get(header::COOKIE)
            .and_then(|v| v.to_str().ok())
            .map(|c| c.contains("TimelySession="))
            .unwrap_or(false);
        if has_cookie {
            if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
                let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
                let origin_host = origin.split("://").nth(1).unwrap_or("").split('/').next().unwrap_or("");
                if !host.is_empty() && !origin_host.eq_ignore_ascii_case(host) {
                    return (StatusCode::FORBIDDEN, Json(json!({ "error": "Cross-origin request rejected" }))).into_response();
                }
            }
        }
    }
    // A bug in one handler must not take the daemon down.
    let mut res = std::panic::AssertUnwindSafe(next.run(req)).catch_unwind().await.unwrap_or_else(|_| {
        (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "Internal error" }))).into_response()
    });
    let h = res.headers_mut();
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("SAMEORIGIN"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'self'; script-src 'self' 'unsafe-inline' https://static.cloudflareinsights.com; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self' ws: wss: https://cloudflareinsights.com; frame-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"),
    );
    res
}

// ---- NAT gateway mini control panel (admin only) ----
fn nat_guests() -> Vec<NatGuest> {
    let mut guests = Vec::new();
    if let Ok(cts) = list_containers() {
        for c in cts {
            if c.is_template { continue; }
            let ip = c.ipv4.split(',').next().unwrap_or("").trim().split('/').next().unwrap_or("").to_string();
            guests.push(NatGuest { kind: "ct".into(), name: c.name, id: c.ctid, state: c.state, ipv4: ip });
        }
    }
    if let Ok(vms) = list_vms() {
        for v in vms {
            if v.config.is_template { continue; }
            let ip = v.guest_ips.iter().find(|i| i.split('.').count() == 4).cloned().unwrap_or_default();
            guests.push(NatGuest { kind: "vm".into(), name: v.config.name, id: v.config.id, state: v.status, ipv4: ip });
        }
    }
    guests
}

async fn api_nat_overview(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let data = tokio::task::spawn_blocking(|| nat_overview(nat_guests())).await.unwrap();
    Json(json!({ "data": data })).into_response()
}

async fn api_nat_add(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<AddNatRuleRequest>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    match tokio::task::spawn_blocking(move || nat_add_rule(&req)).await.unwrap() {
        Ok(rule) => {
            record_audit(&info.username, "nat-add", &rule.id, true, &format!("{}:{}->{}/{}", rule.public_port, rule.proto, rule.guest_ip, rule.guest_port));
            Json(json!({ "data": rule })).into_response()
        }
        Err(e) => {
            record_audit(&info.username, "nat-add", "nat", false, &e);
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response()
        }
    }
}

#[derive(Deserialize)]
struct NatBundleRequest { #[serde(default)] guest_kind: String, #[serde(default)] guest_name: String, guest_ip: String }

async fn api_nat_bundle(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<NatBundleRequest>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    match tokio::task::spawn_blocking(move || nat_bundle(&req.guest_kind, &req.guest_name, &req.guest_ip)).await.unwrap() {
        Ok(rules) => {
            record_audit(&info.username, "nat-bundle", "nat", true, &format!("created={}", rules.len()));
            Json(json!({ "data": rules })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct NatToggleRequest { enabled: bool }

async fn api_nat_toggle(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>, Json(req): Json<NatToggleRequest>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    match tokio::task::spawn_blocking(move || nat_set_enabled(&id, req.enabled)).await.unwrap() {
        Ok(rule) => {
            record_audit(&info.username, "nat-toggle", &rule.id, true, &format!("enabled={}", rule.enabled));
            Json(json!({ "data": rule })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct NatDeleteGuestRequest { guest_ip: String, #[serde(default)] guest_name: String }

async fn api_nat_delete_guest(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<NatDeleteGuestRequest>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let ip = req.guest_ip.clone();
    match tokio::task::spawn_blocking(move || nat_delete_guest(&ip)).await.unwrap() {
        Ok(res) => {
            record_audit(&info.username, "nat-delete-guest", &req.guest_ip, true,
                &format!("guest={} deleted={} external_remaining={}", req.guest_name, res.deleted, res.external_remaining));
            Json(json!({ "data": res })).into_response()
        }
        Err(e) => {
            record_audit(&info.username, "nat-delete-guest", &req.guest_ip, false, &e);
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response()
        }
    }
}

async fn api_nat_delete(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let id2 = id.clone();
    match tokio::task::spawn_blocking(move || nat_delete_rule(&id2)).await.unwrap() {
        Ok(()) => {
            record_audit(&info.username, "nat-delete", &id, true, "");
            Json(json!({ "data": { "deleted": id } })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

/// Role of a request that carries the cluster token. A node marks requests it
/// proxies for a user; everyone but an Administrator is capped at PVEAdmin so
/// the checks for host-level settings also hold on the target node.
fn cluster_request_role(headers: &HeaderMap) -> &'static str {
    if cluster_header(headers, "-cluster-role").all(|v| v.as_bytes() == b"Administrator") {
        "Administrator"
    } else {
        "PVEAdmin"
    }
}

/// `x-<product>-cluster-…` headers. The product part is not checked: a node
/// that is not upgraded yet still has to learn which guests run here, or it
/// could start a second copy. Only the token itself grants access.
fn cluster_header<'a>(headers: &'a HeaderMap, suffix: &'a str) -> impl Iterator<Item = &'a HeaderValue> {
    headers
        .iter()
        .filter(move |(k, _)| k.as_str().strip_prefix("x-").is_some_and(|r| r.ends_with(suffix)))
        .map(|(_, v)| v)
}

async fn require_auth(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<SessionInfo, (StatusCode, Json<serde_json::Value>)> {
    if let Some(ctok) = cluster_header(headers, "-cluster-token").next().and_then(|v| v.to_str().ok()) {
        if let Some(cl) = load_cluster() {
            if !cl.join_token.is_empty() && constant_time_eq(ctok.trim(), &cl.join_token) {
                return Ok(SessionInfo {
                    username: "@cluster".into(),
                    role: cluster_request_role(headers).into(),
                    expires_at: 0,
                    external: false,
                    token_id: None,
                    realm: String::new(),
                });
            }
        }
    }
    let cookie = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
    let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
    if let Some(info) = state.auth.validate_request(cookie, auth).await {
        timely_core::tasks::set_acting_user(&session_acl_principal(&info));
        return Ok(info);
    }
    Err((StatusCode::UNAUTHORIZED, Json(json!({ "error": "Authentication required" }))))
}

async fn require_write(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<SessionInfo, (StatusCode, Json<serde_json::Value>)> {
    let info = require_auth(state, headers).await?;
    if !info.can_write() {
        return Err((StatusCode::FORBIDDEN, Json(json!({ "error": "Read-only role (PVEAuditor) cannot perform write operations" }))));
    }
    Ok(info)
}

async fn require_admin(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<SessionInfo, (StatusCode, Json<serde_json::Value>)> {
    let info = require_auth(state, headers).await?;
    if !info.is_admin() {
        return Err((StatusCode::FORBIDDEN, Json(json!({ "error": "Administrator role required" }))));
    }
    Ok(info)
}

async fn require_pve_admin(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<SessionInfo, (StatusCode, Json<serde_json::Value>)> {
    let info = require_auth(state, headers).await?;
    if !info.is_pve_admin() {
        return Err((StatusCode::FORBIDDEN, Json(json!({ "error": "PVEAdmin or Administrator role required" }))));
    }
    Ok(info)
}

async fn require_priv(
    state: &AppState,
    headers: &HeaderMap,
    object_path: &str,
    priv_name: &str,
) -> Result<SessionInfo, (StatusCode, Json<serde_json::Value>)> {
    let info = require_auth(state, headers).await?;
    if !has_privilege(&info, object_path, priv_name) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": format!("Permission denied: missing {priv_name} on {object_path}") })),
        ));
    }
    Ok(info)
}

fn peer_host_by_name(node_name: &str) -> Result<String, String> {
    let cl = load_cluster().ok_or_else(|| "Cluster not configured".to_string())?;
    let peer = cl
        .nodes
        .iter()
        .find(|n| n.name == node_name)
        .ok_or_else(|| format!("Cluster node '{node_name}' not found"))?;
    let stripped = peer.endpoint.trim_start_matches("https://").trim_start_matches("http://");
    let auth = stripped.split('/').next().unwrap_or("");
    let host = if let Some(rest) = auth.strip_prefix('[') {
        rest.split(']').next().unwrap_or("").to_string()
    } else {
        auth.split(':').next().unwrap_or("").to_string()
    };
    if host.is_empty() {
        return Err(format!("Peer node '{node_name}' has invalid endpoint"));
    }
    Ok(host)
}

/// Hold the lock of a guest while a request works on it.
async fn one_operation_per_guest(State(state): State<AppState>, req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {
    let Some((guest, what, beside_backup)) = busy::of_request(req.method().as_str(), req.uri().path()) else {
        return next.run(req).await;
    };
    let user = require_auth(&state, req.headers()).await.ok();
    if !takes_lock(user.as_ref(), &guest) {
        // The handler says why not.
        return next.run(req).await;
    }
    match busy::begin_or_wait(&guest, what, beside_backup).await {
        Ok(_lock) => next.run(req).await,
        Err(e) => (StatusCode::CONFLICT, Json(json!({ "error": e }))).into_response(),
    }
}

/// Who may take the lock of a guest, and so keep others waiting: a user who can
/// change it. Whoever no handler lets change it must not get in the way, and
/// whoever one does must not get past the lock.
fn takes_lock(user: Option<&SessionInfo>, guest: &GuestRef) -> bool {
    let object = match guest {
        GuestRef::Vm(id) => format!("/vms/{id}"),
        GuestRef::Ct(name, _) => format!("/cts/{name}"),
    };
    user.is_some_and(|info| timely_core::auth::may_change_guest(info, &object)) && busy::is_known(guest)
}

/// For what concerns the whole host: hardware, logs, services, addresses.
async fn require_host_audit(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<SessionInfo, (StatusCode, Json<serde_json::Value>)> {
    let info = require_auth(state, headers).await?;
    if !can_audit_host(&info) {
        return Err((StatusCode::FORBIDDEN, Json(json!({ "error": "Permission denied: missing Sys.Audit on /nodes" }))));
    }
    Ok(info)
}

/// `vm:100`, `ct:web`.
fn can_see_scope(info: &SessionInfo, scope: &str) -> bool {
    match scope.split_once(':') {
        Some(("vm", id)) if !id.is_empty() => can_access_object(info, &format!("/vms/{id}"), false),
        Some(("ct", name)) if !name.is_empty() => can_access_object(info, &format!("/cts/{name}"), false),
        _ => false,
    }
}

/// Own tasks, and those of a guest the user may see.
fn can_see_task(info: &SessionInfo, user: &str, action: &str, target: &str) -> bool {
    (user == session_acl_principal(info) && user != "@cluster")
        || timely_core::tasks::guest_path(action, target).is_some_and(|p| can_access_object(info, &p, false))
}

/// Schedules for all guests name others as well, so they stay hidden.
fn can_see_schedule(info: &SessionInfo, s: &timely_core::backup::BackupSchedule) -> bool {
    match s.selection_mode.as_str() {
        "include" if s.target_type == "ct" => s.ct_name.as_deref().is_some_and(|n| can_see_scope(info, &format!("ct:{n}"))),
        "include" => s.vmid.is_some_and(|id| can_see_scope(info, &format!("vm:{id}"))),
        "pool" => s.pool.as_deref().is_some_and(|p| can_access_object(info, &format!("/pool/{p}"), false)),
        _ => false,
    }
}

/// Other nodes with what the user may see of them.
fn peers_for(info: &SessionInfo, mut peers: Vec<ClusterPeerOverview>) -> Vec<ClusterPeerOverview> {
    for p in &mut peers {
        p.vms.iter_mut().for_each(hide_cloudinit_password);
        if can_audit_host(info) {
            continue;
        }
        p.endpoint.clear();
        p.telemetry = None;
        p.vms.retain(|v| v.get("id").and_then(|i| i.as_u64()).is_some_and(|id| can_access_object(info, &format!("/vms/{id}"), false)));
        p.containers.retain(|c| c.get("name").and_then(|n| n.as_str()).is_some_and(|n| can_access_object(info, &format!("/cts/{n}"), false)));
        p.pools.retain(|s| s.get("id").and_then(|i| i.as_str()).is_some_and(|id| can_access_storage(info, Some(id), false)));
    }
    peers
}

fn can_access_storage(info: &SessionInfo, storage: Option<&str>, write: bool) -> bool {
    info.is_pve_admin()
        || (!write && info.role == "PVEAuditor")
        || can_access_object(info, &format!("/storage/{}", storage.unwrap_or("local")), write)
}

fn is_same_origin_ws(headers: &HeaderMap) -> bool {
    let Some(orig) = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return true;
    };
    let Some(host) = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    let orig_host = orig
        .strip_prefix("https://")
        .or_else(|| orig.strip_prefix("http://"))
        .unwrap_or("")
        .split('/')
        .next()
        .unwrap_or("");
    !orig_host.is_empty() && orig_host.eq_ignore_ascii_case(host)
}

async fn api_health() -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "product": "TimelyVE",
        "architecture": "multi-daemon-rust",
        "daemons": ["timely-proxy", "timely-daemon", "timely-statd", "timely-ha"],
        "version": env!("CARGO_PKG_VERSION")
    }))
}

fn is_https_request(headers: &HeaderMap) -> bool {
    headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()).map(|s| s.eq_ignore_ascii_case("https")).unwrap_or(false)
        || headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()).map(|s| s.starts_with("https://")).unwrap_or(false)
        || headers.get(header::REFERER).and_then(|v| v.to_str().ok()).map(|s| s.starts_with("https://")).unwrap_or(false)
}

async fn api_login(State(state): State<AppState>, in_headers: HeaderMap, Json(req): Json<LoginRequest>) -> impl IntoResponse {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let client_ip = in_headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("local")
        .to_string();
    if req.username.len() > MAX_USERNAME_LEN {
        return (StatusCode::UNAUTHORIZED, HeaderMap::new(), Json(json!({ "error": "Invalid username or password (or 2FA required by policy)" })));
    }
    let client = ClientKey::parse(&client_ip);
    let inline_totp = req.totp_code.as_deref().map(str::trim).filter(|c| !c.is_empty());
    let fail_count = {
        let mut guard = state.login_limiter.lock().await;
        let first = guard.reserve(client, &req.username, Factor::Password, now);
        // A code sent along with the password is also a second-factor guess.
        let second = first.is_some()
            && (inline_totp.is_none() || guard.reserve(client, &req.username, Factor::Second, now).is_some());
        match first.filter(|_| second) {
            Some(n) => n,
            None => return (StatusCode::TOO_MANY_REQUESTS, HeaderMap::new(), Json(json!({ "error": "Too many failed login attempts; retry in 60s" }))),
        }
    };
    let auth_clone = state.auth.clone();
    let u_c = req.username.clone();
    let p_c = req.password.clone();
    let t_c = req.totp_code.clone();
    let r_c = req.realm.clone();
    let (role, ext_realm) = if inline_totp.is_some() {
        let auth_res = tokio::task::spawn_blocking(move || {
            auth_clone.verify_credentials_with_realm(&u_c, &p_c, t_c.as_deref(), r_c.as_deref())
        })
        .await
        .unwrap_or(Err("invalid"));
        match auth_res {
            Ok(res) => res,
            Err(_) => {
                tokio::spawn(alert_login_failures(req.username.clone(), client_ip.clone(), fail_count));
                record_audit(&req.username, "login-failed", "auth", false, "invalid credentials or 2FA");
                return (StatusCode::UNAUTHORIZED, HeaderMap::new(), Json(json!({ "error": "Invalid username or password (or 2FA required by policy)" })));
            }
        }
    } else {
        let first_res = tokio::task::spawn_blocking(move || {
            auth_clone.verify_first_factor(&u_c, &p_c, r_c.as_deref())
        })
        .await
        .unwrap_or(Err("invalid"));
        let Ok((role, ext_realm)) = first_res else {
            tokio::spawn(alert_login_failures(req.username.clone(), client_ip.clone(), fail_count));
            record_audit(&req.username, "login-failed", "auth", false, "invalid credentials");
            return (StatusCode::UNAUTHORIZED, HeaderMap::new(), Json(json!({ "error": "Invalid username or password (or 2FA required by policy)" })));
        };
        if ext_realm.is_none() {
            let (has_totp, recovery_count, has_webauthn) = tfa_factors_for(&req.username);
            if has_totp || has_webauthn {
                state.login_limiter.lock().await.release(client, &req.username, Factor::Password);
                let is_ext = false;
                let tfa_ticket = state
                    .auth
                    .create_tfa_ticket(&req.username, &role, "", is_ext, has_totp, recovery_count, has_webauthn)
                    .await;
                let webauthn_ch = if has_webauthn {
                    let creds = list_webauthn_creds(Some(&req.username));
                    let host_hdr = in_headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("localhost");
                    let rp_id = host_hdr.split(':').next().unwrap_or("localhost");
                    let challenge = state.auth.create_webauthn_challenge(&req.username).await;
                    let allow: Vec<_> = creds.iter().map(|c| json!({ "type": "public-key", "id": c.id })).collect();
                    Some(json!({ "challenge": challenge, "rpId": rp_id, "allowCredentials": allow, "timeout": 60000 }))
                } else {
                    None
                };
                return (
                    StatusCode::OK,
                    HeaderMap::new(),
                    Json(json!({
                        "ok": false,
                        "tfa_required": true,
                        "tfa_ticket": tfa_ticket,
                        "username": req.username,
                        "challenge": {
                            "webauthn": webauthn_ch,
                            "totp": has_totp,
                            "recovery": if has_totp || recovery_count > 0 { json!(recovery_count) } else { json!(null) }
                        }
                    })),
                );
            }
            if get_security_policy().enforce_2fa {
                record_audit(&req.username, "login-failed", "auth", false, "2FA required by policy");
                return (StatusCode::UNAUTHORIZED, HeaderMap::new(), Json(json!({ "error": "Invalid username or password (or 2FA required by policy)" })));
            }
        }
        (role, ext_realm)
    };
    state.login_limiter.lock().await.clear(client, &req.username);
    let is_external = ext_realm.is_some();
    let realm_name = ext_realm.unwrap_or_default();
    let token = state.auth.create_session_with_realm(&req.username, &role, &realm_name, is_external).await;
    record_audit(&req.username, "login", "auth", true, &format!("role={role}"));
    let mut headers = HeaderMap::new();
    let sec = if is_https_request(&in_headers) { "; Secure" } else { "" };
    let cookie = format!("TimelySession={token}; Path=/; HttpOnly; SameSite=Lax{sec}");
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        headers.insert(header::SET_COOKIE, hv);
    }
    (StatusCode::OK, headers, Json(json!({ "ok": true, "username": req.username, "role": role })))
}

async fn api_auth_me(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    match require_auth(&state, &headers).await {
        Ok(info) => Json(json!({ "username": info.username, "role": info.role })).into_response(),
        Err(e) => e.into_response(),
    }
}

/// Boot-time session probe: always 200 so an unauthenticated page load
/// produces no 401 network error in the browser console. Reveals only
/// whether the caller's own session cookie is valid.
async fn api_auth_session(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    match require_auth(&state, &headers).await {
        Ok(info) => Json(json!({ "authed": true, "username": info.username, "role": info.role })).into_response(),
        Err(_) => Json(json!({ "authed": false })).into_response(),
    }
}

async fn api_list_webauthn(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let filter = if info.is_admin() { None } else { Some(info.username.as_str()) };
    Json(json!({ "data": list_webauthn_creds(filter) })).into_response()
}

async fn api_delete_webauthn(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let owner = if info.is_admin() { None } else { Some(info.username.as_str()) };
    match delete_webauthn_cred(&id, owner) {
        Ok(()) => {
            record_audit(&info.username, "webauthn-del", &id, true, "");
            Json(json!({ "ok": true })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_webauthn_reg_start(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let host_hdr = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("localhost");
    let rp_id = host_hdr.split(':').next().unwrap_or("localhost");
    let challenge = state.auth.create_webauthn_challenge(&info.username).await;
    let uid_b64 = base64url_nopad_str(info.username.as_bytes());
    Json(json!({
        "data": {
            "challenge": challenge,
            "rp": { "name": "TimelyVE", "id": rp_id },
            "user": { "id": uid_b64, "name": info.username, "displayName": info.username },
            "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }],
            "timeout": 60000,
            "attestation": "none"
        }
    })).into_response()
}

fn base64url_nopad_str(data: &[u8]) -> String {
    const TBL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[((n >> 18) & 63) as usize] as char);
        out.push(TBL[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 { out.push(TBL[((n >> 6) & 63) as usize] as char); }
        if chunk.len() > 2 { out.push(TBL[(n & 63) as usize] as char); }
    }
    out
}

#[derive(Deserialize)]
struct WebAuthnRegFinishReq {
    label: Option<String>,
    challenge: String,
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    #[serde(rename = "attestationObject")]
    attestation_object: String,
}

async fn api_webauthn_reg_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<WebAuthnRegFinishReq>,
) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !state.auth.consume_webauthn_challenge(&req.challenge, Some(&info.username)).await {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Invalid or expired WebAuthn challenge" }))).into_response();
    }
    match verify_webauthn_registration(&req.challenge, &req.client_data_json, &req.attestation_object) {
        Ok((id, x, y, sign_count)) => {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let label = req.label.unwrap_or_else(|| "Security Key".into()).trim().chars().take(48).collect::<String>();
            let cred = WebAuthnCredential {
                id,
                label: if label.is_empty() { "Security Key".into() } else { label },
                username: info.username.clone(),
                public_key_x: x,
                public_key_y: y,
                sign_count,
                created_at: now,
            };
            match add_webauthn_cred(cred) {
                Ok(view) => {
                    record_audit(&info.username, "webauthn-add", &view.label, true, "");
                    (StatusCode::CREATED, Json(json!({ "data": view }))).into_response()
                }
                Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
            }
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct TfaWebAuthnStartReq {
    tfa_ticket: String,
}

async fn api_tfa_webauthn_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<TfaWebAuthnStartReq>,
) -> impl IntoResponse {
    let Some(pending) = state.auth.peek_tfa_ticket(&req.tfa_ticket).await else {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Invalid or expired TFA session; log in again" }))).into_response();
    };
    if !pending.has_webauthn {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "No security keys registered for this user" }))).into_response();
    }
    let creds = list_webauthn_creds(Some(&pending.username));
    if creds.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "No security keys registered for this user" }))).into_response();
    }
    let host_hdr = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("localhost");
    let rp_id = host_hdr.split(':').next().unwrap_or("localhost");
    let challenge = state.auth.create_webauthn_challenge(&pending.username).await;
    let allow: Vec<_> = creds.iter().map(|c| json!({ "type": "public-key", "id": c.id })).collect();
    Json(json!({ "data": { "challenge": challenge, "rpId": rp_id, "allowCredentials": allow, "timeout": 60000 } })).into_response()
}

#[derive(Deserialize)]
struct TfaFinishReq {
    tfa_ticket: String,
    method: String,
    code: Option<String>,
    challenge: Option<String>,
    id: Option<String>,
    #[serde(rename = "clientDataJSON")]
    client_data_json: Option<String>,
    #[serde(rename = "authenticatorData")]
    authenticator_data: Option<String>,
    signature: Option<String>,
}

async fn api_tfa_finish(
    State(state): State<AppState>,
    in_headers: HeaderMap,
    Json(req): Json<TfaFinishReq>,
) -> impl IntoResponse {
    let Some(pending) = state.auth.peek_tfa_ticket(&req.tfa_ticket).await else {
        return (StatusCode::UNAUTHORIZED, HeaderMap::new(), Json(json!({ "error": "Invalid or expired TFA session; log in again" })));
    };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let client_ip = in_headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("local")
        .to_string();
    let client = ClientKey::parse(&client_ip);
    let Some(fail_count) = state.login_limiter.lock().await.reserve(client, &pending.username, Factor::Second, now) else {
        return (StatusCode::TOO_MANY_REQUESTS, HeaderMap::new(), Json(json!({ "error": "Too many failed verification attempts; retry in 60s" })));
    };
    let verified = match req.method.as_str() {
        "totp" | "recovery" => {
            let code = req.code.as_deref().map(str::trim).unwrap_or("");
            if code.is_empty() || (!pending.has_totp && pending.recovery_count == 0) {
                Err("Invalid verification code".to_string())
            } else {
                let secret = user_totp_secret(&pending.username);
                if verify_totp_or_recovery(&pending.username, secret.as_deref().unwrap_or(""), code) {
                    Ok(())
                } else {
                    Err("Invalid verification code".to_string())
                }
            }
        }
        "webauthn" => {
            if !pending.has_webauthn {
                Err("WebAuthn is not enabled for this user".to_string())
            } else {
                let (Some(ch), Some(id), Some(cdj), Some(ad), Some(sig)) = (
                    req.challenge.as_deref(),
                    req.id.as_deref(),
                    req.client_data_json.as_deref(),
                    req.authenticator_data.as_deref(),
                    req.signature.as_deref(),
                ) else {
                    return (StatusCode::BAD_REQUEST, HeaderMap::new(), Json(json!({ "error": "Incomplete WebAuthn assertion" })));
                };
                match state.auth.consume_webauthn_challenge_user(ch).await {
                    Some(exp_user) if exp_user == pending.username => match get_webauthn_cred(id) {
                        Some(cred) if cred.username == pending.username => {
                            match verify_webauthn_assertion(&cred, ch, cdj, ad, sig) {
                                Ok(new_cnt) => {
                                    let _ = update_webauthn_sign_count(&cred.id, new_cnt);
                                    Ok(())
                                }
                                Err(e) => Err(e),
                            }
                        }
                        _ => Err("Unknown security key".to_string()),
                    },
                    _ => Err("Invalid or expired WebAuthn challenge".to_string()),
                }
            }
        }
        _ => Err("Unsupported second factor method".to_string()),
    };
    if let Err(e) = verified {
        tokio::spawn(alert_login_failures(pending.username.clone(), client_ip.clone(), fail_count));
        record_audit(&pending.username, "tfa-failed", "auth", false, &format!("method={} err={e}", req.method));
        return (StatusCode::UNAUTHORIZED, HeaderMap::new(), Json(json!({ "error": e })));
    }
    let Some(consumed) = state.auth.consume_tfa_ticket(&req.tfa_ticket).await else {
        return (StatusCode::UNAUTHORIZED, HeaderMap::new(), Json(json!({ "error": "Invalid or expired TFA session; log in again" })));
    };
    state.login_limiter.lock().await.clear(client, &consumed.username);
    let token = state.auth.create_session_with_realm(&consumed.username, &consumed.role, &consumed.realm, consumed.is_external).await;
    record_audit(&consumed.username, "login", "auth", true, &format!("role={} tfa={}", consumed.role, req.method));
    let mut headers = HeaderMap::new();
    let sec = if is_https_request(&in_headers) { "; Secure" } else { "" };
    let cookie = format!("TimelySession={token}; Path=/; HttpOnly; SameSite=Lax{sec}");
    if let Ok(hv) = HeaderValue::from_str(&cookie) { headers.insert(header::SET_COOKIE, hv); }
    (StatusCode::OK, headers, Json(json!({ "ok": true, "username": consumed.username, "role": consumed.role })))
}

async fn api_vm_spice_ticket(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Console").await {
        return e.into_response();
    }
    let vm = match timely_core::kvm::get_vm_config(id) {
        Ok(v) => v,
        Err(e) => return (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    };
    let port = 6100u16 + ((id % 500) as u16);
    let ticket = timely_core::auth::random_hex(16);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    {
        let mut guard = state.spice_tickets.lock().await;
        guard.retain(|_, (_, _, exp)| *exp > now);
        guard.insert(ticket.clone(), (id, port, now + 60));
    }
    let host_hdr = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .filter(|h| !h.is_empty() && !h.chars().any(|c| c.is_ascii_control() || c.is_whitespace()))
        .unwrap_or("127.0.0.1:8006");
    let scheme = if is_https_request(&headers) { "https" } else { "http" };
    let ca_line = if scheme == "https" {
        fs::read_to_string("/etc/timely/tls/cert.pem")
            .map(|p| format!("ca={}\n", p.trim().replace('\r', "").replace('\n', "\\n")))
            .unwrap_or_default()
    } else {
        String::new()
    };
    let safe_name = vm.name.replace(['\r', '\n'], "");
    let vv = format!(
        "[virt-viewer]\ntype=spice\nhost={ticket}.spice\nport={port}\nproxy={scheme}://{host_hdr}\n{ca_line}title=TimelyVE VM {id} ({safe_name})\ndelete-this-file=1\nfullscreen=0\n"
    );
    Json(json!({ "data": { "ticket": ticket, "port": port, "expires_in": 60, "vv": vv } })).into_response()
}

async fn api_internal_consume_spice_ticket(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(token): Path<String>,
) -> impl IntoResponse {
    // Reject any proxied external request; only direct loopback timely-proxy may consume tickets.
    if headers.contains_key("x-forwarded-for") {
        return StatusCode::FORBIDDEN.into_response();
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let mut guard = state.spice_tickets.lock().await;
    guard.retain(|_, (_, _, exp)| *exp > now);
    match guard.remove(&token.to_ascii_lowercase()) {
        Some((_vm_id, port, exp)) if exp > now => Json(json!({ "port": port })).into_response(),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn api_logout(State(state): State<AppState>, in_headers: HeaderMap) -> impl IntoResponse {
    let cookie = in_headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
    if let Some(tok) = extract_cookie_token(cookie) {
        state.auth.revoke(&tok).await;
    }
    let sec = if is_https_request(&in_headers) { "; Secure" } else { "" };
    let mut out_headers = HeaderMap::new();
    if let Ok(hv) = HeaderValue::from_str(&format!("TimelySession=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax{sec}")) {
        out_headers.append(header::SET_COOKIE, hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&format!("TimelySession=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax{sec}")) {
        out_headers.append(header::SET_COOKIE, hv);
    }
    (StatusCode::OK, out_headers, Json(json!({ "ok": true })))
}

#[derive(Deserialize, Default)]
struct TasksQuery {
    limit: Option<usize>,
    status: Option<String>,
    query: Option<String>,
}

#[derive(Deserialize, Default)]
struct AuditQuery {
    limit: Option<usize>,
    action: Option<String>,
    user: Option<String>,
}

#[derive(Deserialize, Default)]
struct ClusterResourcesQuery {
    #[serde(rename = "type")]
    kind: Option<String>,
}

fn local_hostname() -> String {
    fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "timelyve".into())
}

fn read_local_telemetry() -> NodeTelemetry {
    fs::read_to_string(TELEMETRY_CACHE_PATH)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(collect_telemetry)
}

fn node_resource_json(host: &str, t: &NodeTelemetry) -> serde_json::Value {
    json!({
        "type": "node",
        "id": format!("node/{host}"),
        "node": host,
        "name": host,
        "status": "online",
        "cpu": t.cpu_usage_pct / 100.0,
        "cpu_usage_pct": t.cpu_usage_pct,
        "maxcpu": t.cpu_cores,
        "mem": t.mem_used_bytes,
        "maxmem": t.mem_total_bytes,
        "disk": t.disk_used_bytes,
        "maxdisk": t.disk_total_bytes,
        "uptime": t.uptime_secs,
        "kernel": t.kernel,
        "kvm_available": t.kvm_available,
        "load_avg": t.load_avg,
    })
}

fn peer_node_resource_json(p: &ClusterPeerOverview) -> serde_json::Value {
    let t = p.telemetry.as_ref();
    let cpu_pct = t.and_then(|v| v.get("cpu_usage_pct")).and_then(|v| v.as_f64()).unwrap_or(0.0);
    json!({
        "type": "node",
        "id": format!("node/{}", p.name),
        "node": p.name,
        "name": p.name,
        "endpoint": p.endpoint,
        "role": p.role,
        "status": if p.online { "online" } else { "offline" },
        "cpu": cpu_pct / 100.0,
        "cpu_usage_pct": cpu_pct,
        "maxcpu": t.and_then(|v| v.get("cpu_cores")).and_then(|v| v.as_u64()).unwrap_or(0),
        "mem": t.and_then(|v| v.get("mem_used_bytes")).and_then(|v| v.as_u64()).unwrap_or(0),
        "maxmem": t.and_then(|v| v.get("mem_total_bytes")).and_then(|v| v.as_u64()).unwrap_or(0),
        "disk": t.and_then(|v| v.get("disk_used_bytes")).and_then(|v| v.as_u64()).unwrap_or(0),
        "maxdisk": t.and_then(|v| v.get("disk_total_bytes")).and_then(|v| v.as_u64()).unwrap_or(0),
        "uptime": t.and_then(|v| v.get("uptime_secs")).and_then(|v| v.as_u64()).unwrap_or(0),
    })
}

fn filter_tasks(tasks: Vec<timely_core::tasks::TaskEntry>, q: &TasksQuery) -> Vec<timely_core::tasks::TaskEntry> {
    let status_f = q.status.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_ascii_lowercase);
    let text_f = q.query.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_ascii_lowercase);
    let mut out: Vec<_> = tasks
        .into_iter()
        .filter(|t| {
            if let Some(ref s) = status_f {
                if t.status.to_ascii_lowercase() != *s {
                    return false;
                }
            }
            if let Some(ref needle) = text_f {
                let hit = t.id.to_ascii_lowercase().contains(needle)
                    || t.action.to_ascii_lowercase().contains(needle)
                    || t.target.to_ascii_lowercase().contains(needle)
                    || t.node.to_ascii_lowercase().contains(needle)
                    || t.user.to_ascii_lowercase().contains(needle)
                    || t.output.to_ascii_lowercase().contains(needle);
                if !hit {
                    return false;
                }
            }
            true
        })
        .collect();
    if let Some(limit) = q.limit {
        out.truncate(limit.clamp(1, 1000));
    }
    out
}

fn filter_audit(events: Vec<timely_core::auth::AuditEvent>, q: &AuditQuery) -> Vec<timely_core::auth::AuditEvent> {
    let action_f = q.action.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_ascii_lowercase);
    let user_f = q.user.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_ascii_lowercase);
    let mut out: Vec<_> = events
        .into_iter()
        .filter(|e| {
            if let Some(ref a) = action_f {
                if !e.action.to_ascii_lowercase().contains(a) {
                    return false;
                }
            }
            if let Some(ref u) = user_f {
                if e.user.to_ascii_lowercase() != *u {
                    return false;
                }
            }
            true
        })
        .collect();
    let limit = q.limit.unwrap_or(200).clamp(1, 1000);
    out.truncate(limit);
    out
}

async fn api_version(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({
        "data": {
            "version": env!("CARGO_PKG_VERSION"),
            "release": "1",
            "repoid": "timelyve",
        }
    })).into_response()
}

async fn api_list_nodes(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let host = local_hostname();
    let telemetry = tokio::task::spawn_blocking(read_local_telemetry).await.unwrap_or_else(|_| collect_telemetry());
    let mut nodes = vec![node_resource_json(&host, &telemetry)];
    for peer in state.peers_cache.read().await.iter() {
        if peer.name != host {
            nodes.push(peer_node_resource_json(peer));
        }
    }
    if !can_audit_host(&info) {
        for n in &mut nodes {
            *n = json!({ "type": "node", "id": n["id"], "node": n["node"], "name": n["name"], "status": n["status"] });
        }
    }
    Json(json!({ "data": nodes })).into_response()
}

/// Cluster state as this user may see it. The join token grants full
/// cluster access, so only a real Administrator gets it.
/// VM settings for an answer.
fn vm_json(value: impl serde::Serialize) -> serde_json::Value {
    let mut v = serde_json::to_value(value).unwrap_or_default();
    hide_cloudinit_password(&mut v);
    v
}

fn cluster_view_for(info: &SessionInfo, cluster: Option<ClusterState>) -> Option<ClusterState> {
    cluster.map(|mut c| {
        if !info.is_admin() || info.username == "@cluster" {
            c.join_token = "********".into();
        }
        c
    })
}

async fn api_cluster_status(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_host_audit(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let host = local_hostname();
    let cluster = cluster_view_for(&info, load_cluster());
    let mode = if cluster.is_some() { "cluster" } else { "standalone" };
    let quorum = tokio::task::spawn_blocking(quorum_status).await.ok();
    Json(json!({
        "data": {
            "node": host,
            "mode": mode,
            "cluster": cluster,
            "quorum": quorum,
        }
    })).into_response()
}

async fn api_cluster_resources(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ClusterResourcesQuery>,
) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let filter_type = match q.kind.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(s) => {
            let low = s.to_ascii_lowercase();
            if matches!(low.as_str(), "node" | "vm" | "ct" | "storage" | "pool" | "sdn") {
                Some(low)
            } else {
                return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Invalid type filter (use node|vm|ct|storage|pool|sdn)" }))).into_response();
            }
        }
    };
    let want = |k: &str| filter_type.as_deref().map(|f| f == k).unwrap_or(true);
    let priv_reader = info.is_pve_admin() || info.role == "PVEAuditor";
    let host = local_hostname();
    let peers = state.peers_cache.read().await.clone();
    let mut items = Vec::new();

    if priv_reader && want("node") {
        let telemetry = tokio::task::spawn_blocking(read_local_telemetry).await.unwrap_or_else(|_| collect_telemetry());
        items.push(node_resource_json(&host, &telemetry));
        for peer in &peers {
            if peer.name != host {
                items.push(peer_node_resource_json(peer));
            }
        }
    }
    if want("vm") {
        if let Ok(Ok(vms)) = tokio::task::spawn_blocking(list_vms).await {
            for v in vms {
                if !priv_reader && !can_access_object(&info, &format!("/vms/{}", v.config.id), false) {
                    continue;
                }
                items.push(json!({
                    "type": "vm",
                    "id": format!("vm/{}", v.config.id),
                    "vmid": v.config.id,
                    "name": v.config.name,
                    "node": host,
                    "status": v.status,
                    "template": v.config.is_template,
                    "maxcpu": v.config.sockets.saturating_mul(v.config.cores).max(1),
                    "mem": v.mem_used_bytes,
                    "maxmem": v.config.memory_mb.saturating_mul(1024 * 1024),
                    "disk": v.disk_used_bytes,
                    "maxdisk": v.config.disk_gb.saturating_mul(1024 * 1024 * 1024),
                    "uptime": v.uptime_secs,
                    "tags": v.config.tags,
                }));
            }
        }
        for peer in peers.iter().filter(|p| p.name != host) {
            for v in &peer.vms {
                let vid = v.get("id").and_then(|x| x.as_u64()).unwrap_or(0);
                if vid == 0 || (!priv_reader && !can_access_object(&info, &format!("/vms/{vid}"), false)) {
                    continue;
                }
                items.push(json!({
                    "type": "vm",
                    "id": format!("vm/{vid}"),
                    "vmid": vid,
                    "name": v.get("name").and_then(|x| x.as_str()).unwrap_or(""),
                    "node": peer.name,
                    "status": v.get("status").and_then(|x| x.as_str()).unwrap_or("unknown"),
                    "template": v.get("is_template").and_then(|x| x.as_bool()).unwrap_or(false),
                    "maxcpu": v.get("cores").and_then(|x| x.as_u64()).unwrap_or(0),
                    "mem": v.get("mem_used_bytes").and_then(|x| x.as_u64()).unwrap_or(0),
                    "maxmem": v.get("memory_mb").and_then(|x| x.as_u64()).unwrap_or(0).saturating_mul(1024 * 1024),
                    "uptime": v.get("uptime_secs").and_then(|x| x.as_u64()).unwrap_or(0),
                }));
            }
        }
    }
    if want("ct") {
        if let Ok(Ok(cts)) = tokio::task::spawn_blocking(list_containers).await {
            for c in cts {
                if !priv_reader && !can_access_object(&info, &format!("/cts/{}", c.name), false) {
                    continue;
                }
                items.push(json!({
                    "type": "ct",
                    "id": format!("ct/{}", c.name),
                    "ctid": c.ctid,
                    "name": c.name,
                    "node": host,
                    "status": c.state,
                    "template": c.is_template,
                    "maxcpu": c.cores,
                    "mem": c.memory_used_bytes,
                    "maxmem": c.memory_max_mb.saturating_mul(1024 * 1024),
                    "disk": c.disk_used_bytes,
                    "maxdisk": c.disk_total_bytes,
                    "uptime": c.uptime_secs,
                    "tags": c.tags,
                }));
            }
        }
        for peer in peers.iter().filter(|p| p.name != host) {
            for c in &peer.containers {
                let name = c.get("name").and_then(|x| x.as_str()).unwrap_or("");
                if name.is_empty() || (!priv_reader && !can_access_object(&info, &format!("/cts/{name}"), false)) {
                    continue;
                }
                items.push(json!({
                    "type": "ct",
                    "id": format!("ct/{name}"),
                    "ctid": c.get("ctid").and_then(|x| x.as_u64()).unwrap_or(0),
                    "name": name,
                    "node": peer.name,
                    "status": c.get("state").and_then(|x| x.as_str()).unwrap_or("unknown"),
                    "template": c.get("is_template").and_then(|x| x.as_bool()).unwrap_or(false),
                    "maxcpu": c.get("cores").and_then(|x| x.as_u64()).unwrap_or(0),
                    "mem": c.get("memory_used_bytes").and_then(|x| x.as_u64()).unwrap_or(0),
                    "maxmem": c.get("memory_max_mb").and_then(|x| x.as_u64()).unwrap_or(0).saturating_mul(1024 * 1024),
                    "uptime": c.get("uptime_secs").and_then(|x| x.as_u64()).unwrap_or(0),
                }));
            }
        }
    }
    if priv_reader && want("storage") {
        for p in list_pools() {
            items.push(json!({
                "type": "storage",
                "id": format!("storage/{host}/{}", p.id),
                "storage": p.id,
                "node": host,
                "status": if p.enabled { "available" } else { "disabled" },
                "plugintype": p.kind,
                "content": p.content,
                "disk": p.used_bytes,
                "maxdisk": p.total_bytes,
            }));
        }
    }
    if priv_reader && want("pool") {
        for rp in list_resource_pools() {
            items.push(json!({
                "type": "pool",
                "id": format!("pool/{}", rp.id),
                "pool": rp.id,
                "comment": rp.comment,
                "vms": rp.vms,
                "cts": rp.cts,
            }));
        }
    }
    if priv_reader && want("sdn") {
        for v in list_vnets() {
            items.push(json!({
                "type": "sdn",
                "id": format!("sdn/{host}/{}", v.name),
                "sdn": v.name,
                "zone": v.zone,
                "zone_kind": v.zone_kind,
                "vni": v.vni,
                "cidr": v.cidr,
                "node": host,
                "status": "available",
            }));
        }
    }

    Json(json!({ "data": items })).into_response()
}

async fn api_get_vm_config(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<u32>) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !(info.is_pve_admin() || info.role == "PVEAuditor" || can_access_object(&info, &format!("/vms/{id}"), false)) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Forbidden" }))).into_response();
    }
    match tokio::task::spawn_blocking(move || get_vm_config(id)).await {
        Ok(Ok(cfg)) => Json(json!({ "data": vm_json(cfg) })).into_response(),
        Ok(Err(e)) => (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": format!("get_vm_config task failed: {e}") }))).into_response(),
    }
}

async fn api_get_vm_status(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<u32>) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !(info.is_pve_admin() || info.role == "PVEAuditor" || can_access_object(&info, &format!("/vms/{id}"), false)) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Forbidden" }))).into_response();
    }
    match tokio::task::spawn_blocking(list_vms).await {
        Ok(Ok(vms)) => match vms.into_iter().find(|v| v.config.id == id) {
            Some(vm) => Json(json!({ "data": vm_json(vm) })).into_response(),
            None => (StatusCode::NOT_FOUND, Json(json!({ "error": format!("VM {id} not found") }))).into_response(),
        },
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": format!("list_vms task failed: {e}") }))).into_response(),
    }
}

async fn api_get_ct_config(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !(info.is_pve_admin() || info.role == "PVEAuditor" || can_access_object(&info, &format!("/cts/{name}"), false)) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Forbidden" }))).into_response();
    }
    let target = name.clone();
    match tokio::task::spawn_blocking(list_containers).await {
        Ok(Ok(cts)) => match cts.into_iter().find(|c| c.name == target) {
            Some(ct) => Json(json!({ "data": ct })).into_response(),
            None => (StatusCode::NOT_FOUND, Json(json!({ "error": format!("Container '{name}' not found") }))).into_response(),
        },
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": format!("list_containers task failed: {e}") }))).into_response(),
    }
}

async fn api_get_ct_status(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !(info.is_pve_admin() || info.role == "PVEAuditor" || can_access_object(&info, &format!("/cts/{name}"), false)) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Forbidden" }))).into_response();
    }
    let target = name.clone();
    match tokio::task::spawn_blocking(list_containers).await {
        Ok(Ok(cts)) => match cts.into_iter().find(|c| c.name == target) {
            Some(c) => Json(json!({
                "data": {
                    "ctid": c.ctid,
                    "name": c.name,
                    "status": c.state,
                    "state": c.state,
                    "cores": c.cores,
                    "memory_used_bytes": c.memory_used_bytes,
                    "memory_max_mb": c.memory_max_mb,
                    "swap_used_bytes": c.swap_used_bytes,
                    "swap_max_mb": c.swap_max_mb,
                    "cpu_usage_usec": c.cpu_usage_usec,
                    "disk_used_bytes": c.disk_used_bytes,
                    "disk_total_bytes": c.disk_total_bytes,
                    "disk_io_bytes": c.disk_io_bytes,
                    "net_bytes": c.net_bytes,
                    "uptime_secs": c.uptime_secs,
                    "ipv4": c.ipv4,
                    "ipv6": c.ipv6,
                }
            })).into_response(),
            None => (StatusCode::NOT_FOUND, Json(json!({ "error": format!("Container '{name}' not found") }))).into_response(),
        },
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": format!("list_containers task failed: {e}") }))).into_response(),
    }
}

async fn api_telemetry(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !can_audit_host(&info) {
        let telemetry = NodeTelemetry { hostname: local_hostname(), ..Default::default() };
        return Json(json!({ "version": env!("CARGO_PKG_VERSION"), "user": info.username, "role": info.role, "host_audit": false, "telemetry": telemetry, "disks": [] })).into_response();
    }
    let telemetry = read_local_telemetry();
    Json(json!({ "version": env!("CARGO_PKG_VERSION"), "user": info.username, "role": info.role, "host_audit": true, "damaged_files": timely_core::state::damaged_files(), "telemetry": telemetry, "disks": list_block_disks() })).into_response()
}

async fn api_list_tasks(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<TasksQuery>,
) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let mut tasks = state.tasks.list().await;
    if !can_audit_host(&info) {
        tasks.retain(|t| can_see_task(&info, &t.user, &t.action, &t.target));
    }
    Json(json!({ "data": filter_tasks(tasks, &q) })).into_response()
}

async fn serve_static_dir_asset(base_dir: &str, path: &str, missing_msg: &str) -> axum::response::Response {
    let clean = path.trim_start_matches('/');
    if clean.is_empty() || clean.contains("..") || clean.contains('\0') {
        return (StatusCode::BAD_REQUEST, "Invalid asset path").into_response();
    }
    let full = std::path::Path::new(base_dir).join(clean);
    // Canonicalize both sides so a symlink inside the asset dir cannot
    // escape it (path traversal via planted symlink).
    let (Ok(base_canon), Ok(full_canon)) = (
        std::fs::canonicalize(base_dir),
        std::fs::canonicalize(&full),
    ) else {
        return (StatusCode::NOT_FOUND, missing_msg.to_string()).into_response();
    };
    if !full_canon.starts_with(&base_canon) {
        return (StatusCode::BAD_REQUEST, "Invalid asset path").into_response();
    }
    let full = full_canon;
    let Ok(bytes) = tokio::fs::read(&full).await else {
        return (StatusCode::NOT_FOUND, missing_msg.to_string()).into_response();
    };
    let mime = match full.extension().and_then(|s| s.to_str()).unwrap_or("") {
        "js" | "mjs" | "cjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "html" => "text/html; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "json" => "application/json",
        _ => "application/octet-stream",
    };
    ([(header::CONTENT_TYPE, mime), (header::CACHE_CONTROL, "public, max-age=3600")], bytes).into_response()
}

fn serve_web_asset(path: &str) -> impl IntoResponse {
    match timely_core::web_assets::lookup_owned(path) {
        Some((ct, body, immutable)) => {
            let cc = if immutable { "public, max-age=31536000, immutable" } else { "no-store, no-cache, must-revalidate" };
            ([(header::CONTENT_TYPE, ct), (header::CACHE_CONTROL, cc)], body).into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn serve_novnc_asset(Path(path): Path<String>) -> impl IntoResponse {
    serve_static_dir_asset("/usr/share/novnc", &path, "noVNC asset not found (apt install novnc)").await
}

async fn serve_xterm_asset(Path(path): Path<String>) -> impl IntoResponse {
    serve_static_dir_asset("/usr/share/javascript/xterm", &path, "xterm asset not found (apt install libjs-xterm)").await
}

async fn ws_vnc_proxy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
    Query(q): Query<VncQuery>,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    if !is_same_origin_ws(&headers) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Cross-origin WebSocket rejected" }))).into_response();
    }
    let info = match require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Console").await {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    let wants_binary = headers
        .get("sec-websocket-protocol")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(',').any(|p| p.trim().eq_ignore_ascii_case("binary")))
        .unwrap_or(false);
    let local_host = fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()).unwrap_or_default();
    if let Some(peer_node) = q.node.as_deref().map(str::trim).filter(|n| !n.is_empty() && *n != local_host) {
        let host = match peer_host_by_name(peer_node) {
            Ok(h) => h,
            Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
        };
        let cookie = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
        let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
        let mut port = 5900 + ((id % 900) as u16);
        if let Ok(v) = proxy_peer_api(peer_node, "GET", "/api/v1/vms", None, PeerCreds { cookie, auth, on_behalf_role: Some(&info.role) }).await {
            if let Some(arr) = v.get("data").and_then(|d| d.as_array()) {
                if let Some(found) = arr.iter().find(|vm| {
                    vm.get("id").and_then(|x| x.as_u64())
                        .or_else(|| vm.get("config").and_then(|c| c.get("id")).and_then(|x| x.as_u64()))
                        == Some(id as u64)
                }) {
                    if let Some(vp) = found.get("vnc_port").and_then(|x| x.as_u64())
                        .or_else(|| found.get("config").and_then(|c| c.get("vnc_port")).and_then(|x| x.as_u64()))
                    {
                        port = vp as u16;
                    }
                }
            }
        }
        if wants_binary {
            return ws.protocols(["binary"]).on_upgrade(move |socket| handle_vnc_peer_socket(socket, host, port)).into_response();
        }
        return ws.on_upgrade(move |socket| handle_vnc_peer_socket(socket, host, port)).into_response();
    }
    let cfg = match get_vm_config(id) {
        Ok(c) => c,
        Err(e) => return (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    };
    let port = cfg.vnc_port;
    if wants_binary {
        ws.protocols(["binary"]).on_upgrade(move |socket| handle_vnc_socket(socket, port)).into_response()
    } else {
        ws.on_upgrade(move |socket| handle_vnc_socket(socket, port)).into_response()
    }
}

async fn handle_vnc_peer_socket(ws: WebSocket, host: String, vnc_port: u16) {
    let Ok(mut child) = tokio::process::Command::new("ssh")
        .args([
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=5",
            "-o", "StrictHostKeyChecking=accept-new",
            "-W", &format!("127.0.0.1:{vnc_port}"),
            &format!("root@{host}"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return;
    };
    let Some(mut sin) = child.stdin.take() else { return };
    let Some(mut sout) = child.stdout.take() else { return };
    let (mut ws_tx, mut ws_rx) = ws.split();
    let mut to_ws = tokio::spawn(async move {
        let mut buf = [0u8; 16384];
        while let Ok(n) = sout.read(&mut buf).await {
            if n == 0 || ws_tx.send(Message::Binary(buf[..n].to_vec().into())).await.is_err() { break; }
        }
    });
    let mut to_ssh = tokio::spawn(async move {
        while let Some(Ok(msg)) = ws_rx.next().await {
            match msg {
                Message::Binary(data) => { if sin.write_all(&data).await.is_err() { break; } }
                Message::Close(_) => break,
                _ => {}
            }
        }
    });
    tokio::select! {
        _ = &mut to_ws => { to_ssh.abort(); },
        _ = &mut to_ssh => { to_ws.abort(); },
    }
    let _ = child.kill().await;
}

async fn handle_vnc_socket(ws: WebSocket, vnc_port: u16) {
    let Ok(tcp) = TcpStream::connect(("127.0.0.1", vnc_port)).await else { return };
    let (mut tcp_read, mut tcp_write) = tcp.into_split();
    let (mut ws_tx, mut ws_rx) = ws.split();
    let mut to_ws = tokio::spawn(async move {
        let mut buf = [0u8; 16384];
        while let Ok(n) = tcp_read.read(&mut buf).await {
            if n == 0 || ws_tx.send(Message::Binary(buf[..n].to_vec().into())).await.is_err() { break; }
        }
    });
    let mut to_tcp = tokio::spawn(async move {
        while let Some(Ok(msg)) = ws_rx.next().await {
            match msg {
                Message::Binary(data) => { if tcp_write.write_all(&data).await.is_err() { break; } }
                Message::Close(_) => break,
                _ => {}
            }
        }
    });
    tokio::select! {
        _ = &mut to_ws => { to_tcp.abort(); },
        _ = &mut to_tcp => { to_ws.abort(); },
    }
}

async fn ws_shell(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ShellQuery>,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    if !is_same_origin_ws(&headers) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Cross-origin WebSocket rejected" }))).into_response();
    }
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let target = q.target.unwrap_or_else(|| "host".into());
    if let Some(peer_rest) = target.strip_prefix("peer:") {
        let Some((pnode, sub)) = peer_rest.split_once(':') else {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Invalid peer shell target" }))).into_response();
        };
        if sanitize_tag(pnode).is_err() {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Invalid peer node name" }))).into_response();
        }
        if let Some(ct) = sub.strip_prefix("lxc:").or_else(|| sub.strip_prefix("ct:")) {
            if !has_privilege(&info, &format!("/cts/{ct}"), "VM.Console") {
                return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /cts/{ct}") }))).into_response();
            }
        } else if let Some(vid) = sub.strip_prefix("serial:").or_else(|| sub.strip_prefix("vm:")) {
            if !has_privilege(&info, &format!("/vms/{vid}"), "VM.Console") {
                return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /vms/{vid}") }))).into_response();
            }
        } else if !info.is_admin() {
            return (StatusCode::FORBIDDEN, Json(json!({ "error": "Administrator role required for peer host shell" }))).into_response();
        }
    } else if let Some(ct) = target.strip_prefix("lxc:") {
        if !has_privilege(&info, &format!("/cts/{ct}"), "VM.Console") {
            return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /cts/{ct}") }))).into_response();
        }
    } else if let Some(vid) = target.strip_prefix("serial:") {
        if !has_privilege(&info, &format!("/vms/{vid}"), "VM.Console") {
            return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /vms/{vid}") }))).into_response();
        }
    } else if !info.is_admin() {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Administrator role required for host shell" }))).into_response();
    }
    let (cols, rows) = console_size(q.cols.unwrap_or(100), q.rows.unwrap_or(28));
    ws.on_upgrade(move |socket| handle_shell_socket(socket, target, cols, rows, info.username.clone())).into_response()
}

/// Limits of a console. console.js has the same ones: a terminal that has
/// another size than its PTY draws in the wrong places.
fn console_size(cols: u16, rows: u16) -> (u16, u16) {
    (cols.clamp(20, 400), rows.clamp(5, 200))
}

fn resize_pty_tree(root_pid: u32, cols: u16, rows: u16) {
    let mut queue = std::collections::VecDeque::from([root_pid]);
    let mut seen = std::collections::HashSet::new();
    let cols_s = cols.to_string();
    let rows_s = rows.to_string();
    while let Some(pid) = queue.pop_front() {
        if !seen.insert(pid) || seen.len() > 24 {
            continue;
        }
        if let Ok(link) = fs::read_link(format!("/proc/{pid}/fd/0")) {
            if link.to_string_lossy().contains("pts/") {
                let _ = std::process::Command::new("stty")
                    .args(["-F", &format!("/proc/{pid}/fd/0"), "cols", &cols_s, "rows", &rows_s])
                    .status();
            }
        }
        if let Ok(kids) = fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")) {
            for k in kids.split_whitespace().filter_map(|s| s.parse::<u32>().ok()) {
                queue.push_back(k);
            }
        }
    }
}

/// LXC does not hand the size on to a container's /dev/console: it would stay
/// at 80x24. The container controls the path, so no link in it is followed
/// and only a pseudo terminal is touched.
#[cfg(unix)]
fn resize_ct_console(name: &str, cols: u16, rows: u16) {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let Ok(out) = std::process::Command::new("lxc-info").args(["-n", name, "-pH"]).output() else { return };
    let Ok(pid) = String::from_utf8_lossy(&out.stdout).trim().parse::<u32>() else { return };
    let open = |path: String, flags: i32| fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH | flags).open(path);
    let console = open(format!("/proc/{pid}/root"), libc::O_DIRECTORY)
        .and_then(|root| open(format!("/proc/self/fd/{}/dev", root.as_raw_fd()), libc::O_DIRECTORY | libc::O_NOFOLLOW))
        .and_then(|dev| open(format!("/proc/self/fd/{}/console", dev.as_raw_fd()), libc::O_NOFOLLOW));
    let Ok(console) = console else { return };
    // 136 to 143 are the devices in /dev/pts.
    if !console.metadata().is_ok_and(|m| (136..=143).contains(&libc::major(m.rdev()))) {
        return;
    }
    let _ = std::process::Command::new("stty")
        .args(["-F", &format!("/proc/{}/fd/{}", std::process::id(), console.as_raw_fd())])
        .args(["cols", &cols.to_string(), "rows", &rows.to_string()])
        .stderr(Stdio::null())
        .status();
}

#[cfg(not(unix))]
fn resize_ct_console(_name: &str, _cols: u16, _rows: u16) {}

/// Drops the lxc-console banner ("Connected to tty N" / "Type <Ctrl+a q>
/// to exit...") from the head of a CT console stream. Stateful across
/// chunks; once the banner window passes, output flows untouched, so a
/// guest printing the same words later is never filtered.
struct ConsoleBannerFilter {
    active: bool,
    pending: String,
}

impl ConsoleBannerFilter {
    fn new(active: bool) -> Self {
        Self { active, pending: String::new() }
    }

    fn feed(&mut self, chunk: &str) -> String {
        if !self.active {
            return chunk.to_string();
        }
        self.pending.push_str(chunk);
        // Hold only while the partial line could still become a banner
        // line. A login prompt ("tester login: ") has no newline; holding
        // it left the console blank until the user pressed Enter.
        if !self.pending.contains('\n') && self.pending.len() < 512 {
            let partial = self.pending.trim_start_matches(['\r', '\n']);
            let could_be_banner = ["Connected to tty", "Type <Ctrl+a q> to exit", "to enter Ctrl+a itself"]
                .iter()
                .any(|b| b.starts_with(partial) || partial.starts_with(b));
            if could_be_banner {
                return String::new();
            }
            self.active = false;
            return std::mem::take(&mut self.pending);
        }
        let mut rest = std::mem::take(&mut self.pending);
        loop {
            let trimmed = rest.trim_start_matches(['\r', '\n']);
            let line_end = trimmed.find('\n');
            let line = match line_end {
                Some(i) => &trimmed[..i],
                None => trimmed,
            };
            let clean = line.trim_end_matches('\r');
            let is_banner = clean.starts_with("Connected to tty")
                || clean.starts_with("Type <Ctrl+a q> to exit")
                || clean.trim() == "to enter Ctrl+a itself";
            if is_banner {
                rest = match line_end {
                    Some(i) => trimmed[i + 1..].to_string(),
                    None => String::new(),
                };
                if rest.is_empty() {
                    // Banner consumed; stay armed in case the second
                    // banner line arrives in the next chunk.
                    return String::new();
                }
                continue;
            }
            break;
        }
        self.active = false;
        rest
    }
}


/// Persistent console sessions keyed by target. The PTY process and a
/// scrollback ring buffer survive WebSocket disconnects, so reopening a
/// console replays the last screen (prompt included) instead of a blank
/// terminal that only wakes up after Enter.
///
/// One PTY per target: `lxc-console` grants a single holder per container
/// TTY, so a second attach has to join the existing PTY instead of
/// spawning its own. What differs per attach is the caller. `owner` is the
/// username that created the PTY, and only that user may replay
/// scrollback, resize the terminal or write to stdin. Anyone else who
/// passes the same `VM.Console` ACL gets a view-only mirror of live
/// output: no inheriting another user's root session, no scrollback (H2).
struct ConsoleSession {
    stdin: Mutex<Box<dyn tokio::io::AsyncWrite + Send + Unpin>>,
    history: Mutex<ConsoleHistory>,
    subscribers: Mutex<Vec<ConsoleSubscriber>>,
    /// Container whose own console this is.
    container: Option<String>,
    /// None for a VM's serial port, which has no PTY on this side.
    child_pid: Option<u32>,
    /// Open consoles of the owner.
    owner_attached: std::sync::atomic::AtomicUsize,
    /// Ends a serial session.
    close: tokio::sync::Notify,
    alive: std::sync::atomic::AtomicBool,
    owner: String,
    /// Width the scrollback was produced at. Replaying wide-desktop
    /// output (cursor-positioned fastfetch etc.) into a narrow phone
    /// terminal clips it at the right edge, so replay is width-gated.
    cols: Mutex<u16>,
    rows: Mutex<u16>,
    /// Attach generation: only the newest attach by the owner may
    /// resize or write. A desktop tab left open and a phone attach
    /// otherwise fight over the PTY size, SIGWINCH-redrawing the
    /// prompt endlessly on the phone.
    attach_gen: std::sync::atomic::AtomicU64,
    /// Last forced-redraw time, rate-limiting the fallback below so
    /// a reconnect loop cannot Enter-spam the guest.
    last_redraw: Mutex<Option<std::time::Instant>>,
    last_resize: Mutex<Option<std::time::Instant>>,
    pending_resize: Mutex<Option<(u16, u16)>>,
}

struct ConsoleSubscriber {
    tx: tokio::sync::mpsc::UnboundedSender<String>,
    /// The attach it belongs to; 0 for another user.
    attach: u64,
}

impl ConsoleSession {
    fn active_attach(&self) -> u64 {
        self.attach_gen.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Everyone but the one who may type sees the terminal at its real size.
    async fn tell_viewers(&self) {
        let note = console_view_note(*self.cols.lock().await, *self.rows.lock().await);
        let active = self.active_attach();
        for sub in self.subscribers.lock().await.iter().filter(|s| s.attach != active) {
            let _ = sub.tx.send(note.clone());
        }
    }

    async fn resize(&self, cols: u16, rows: u16) {
        *self.cols.lock().await = cols;
        *self.rows.lock().await = rows;
        if let Some(pid) = self.child_pid {
            resize_pty_tree(pid, cols, rows);
        }
        if let Some(name) = &self.container {
            resize_ct_console(name, cols, rows);
        }
        self.tell_viewers().await;
    }

    /// Make the program draw its screen again: change the size and back.
    async fn nudge_redraw(&self) {
        let Some(pid) = self.child_pid else { return };
        let (cols, rows) = (*self.cols.lock().await, *self.rows.lock().await);
        let other = if rows > 5 { rows - 1 } else { rows + 1 };
        resize_pty_tree(pid, cols, other);
        if let Some(name) = &self.container { resize_ct_console(name, cols, other); }
        tokio::time::sleep(std::time::Duration::from_millis(180)).await;
        // The browser may have sent another size in between.
        let (cols, rows) = (*self.cols.lock().await, *self.rows.lock().await);
        resize_pty_tree(pid, cols, rows);
        if let Some(name) = &self.container { resize_ct_console(name, cols, rows); }
    }
}

/// Tells console.js that this console only watches, and its size. Terminals
/// ignore unknown OSC sequences, so an older page is not disturbed.
fn console_view_note(cols: u16, rows: u16) -> String {
    format!("\x1b]7799;view;{cols}x{rows}\x07")
}

/// How long a serial session goes on without its owner. QEMU serves one
/// client at a time, so it must not be held for good.
const SERIAL_LINGER: std::time::Duration = std::time::Duration::from_secs(300);

fn console_sessions() -> &'static Mutex<HashMap<String, Arc<ConsoleSession>>> {
    static SESSIONS: std::sync::OnceLock<Mutex<HashMap<String, Arc<ConsoleSession>>>> =
        std::sync::OnceLock::new();
    SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Last history per (owner, target), kept after a session dies so the
/// next attach by the same user replays the prompt instead of a blank
/// terminal (getty does not redraw its login prompt for a fresh console
/// attach). Keyed by owner: a different user must never receive it.
fn console_retained() -> &'static Mutex<HashMap<(String, String), (ConsoleHistory, u16)>> {
    static RETAINED: std::sync::OnceLock<Mutex<HashMap<(String, String), (ConsoleHistory, u16)>>> =
        std::sync::OnceLock::new();
    RETAINED.get_or_init(|| Mutex::new(HashMap::new()))
}

async fn console_session_output(session: &ConsoleSession, chunk: String) {
    if chunk.is_empty() { return; }
    // The history stays locked while sending: a console that is just being
    // opened gets this chunk either in its replay or live, never both.
    let mut history = session.history.lock().await;
    history.push(&chunk);
    session.subscribers.lock().await.retain(|sub| sub.tx.send(chunk.clone()).is_ok());
}

/// Read a console's output until it ends.
async fn pump_console(
    session: Arc<ConsoleSession>,
    mut from: impl tokio::io::AsyncRead + Unpin,
    mut filter: impl FnMut(&str) -> String,
) {
    let mut buf = [0u8; 4096];
    let mut text = Utf8Stream::default();
    while let Ok(n) = from.read(&mut buf).await {
        if n == 0 { break; }
        let chunk = filter(&text.feed(&buf[..n]));
        console_session_output(&session, chunk).await;
    }
    let chunk = filter(&text.finish());
    console_session_output(&session, chunk).await;
}

/// The program or the VM behind a console is gone.
async fn end_console_session(session: &Arc<ConsoleSession>, target: &str, keep_screen: bool) {
    session.alive.store(false, std::sync::atomic::Ordering::SeqCst);
    // Lets go of the port or PTY now, not when the last console closes.
    *session.stdin.lock().await = Box::new(tokio::io::sink());
    let mut history = session.history.lock().await.clone();
    if !keep_screen { history.program_ended(); }
    if history.printed() > 0 {
        let cols = *session.cols.lock().await;
        console_retained().lock().await.insert((session.owner.clone(), target.to_string()), (history, cols));
    }
    console_session_output(session, "\r\n\x1b[33m[Console disconnected - click Reconnect]\x1b[0m\r\n".to_string()).await;
    let mut map = console_sessions().lock().await;
    if map.get(target).is_some_and(|cur| Arc::ptr_eq(cur, session)) {
        map.remove(target);
    }
}

/// Kill lxc-console processes not owned by a live session. Orphans from
/// a previous daemon run keep the container TTY locked; lxc-console is
/// exclusive, so every later attach is denied until they are gone.
/// `container` limits the sweep to one CT; None sweeps all (startup).
async fn reap_orphan_lxc_consoles(container: Option<&str>) {
    #[cfg(unix)]
    {
        let owned: std::collections::HashSet<u32> = {
            let map = console_sessions().lock().await;
            map.values()
                .filter(|s| s.alive.load(std::sync::atomic::Ordering::SeqCst))
                .filter_map(|s| s.child_pid)
                .collect()
        };
        let mut victims: Vec<u32> = Vec::new();
        if let Ok(entries) = fs::read_dir("/proc") {
            for e in entries.flatten() {
                let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else { continue };
                if pid == std::process::id() || owned.contains(&pid) { continue; }
                let Ok(raw) = fs::read(format!("/proc/{pid}/cmdline")) else { continue };
                let args: Vec<String> = raw.split(|b| *b == 0)
                    .filter(|a| !a.is_empty())
                    .map(|a| String::from_utf8_lossy(a).to_string())
                    .collect();
                let is_lxc_console = args.iter().any(|a| a == "lxc-console" || a.ends_with("/lxc-console"));
                if !is_lxc_console { continue; }
                if let Some(want) = container {
                    let name = args.windows(2).find(|w| w[0] == "-n").map(|w| w[1].as_str());
                    if name != Some(want) { continue; }
                }
                // Also take the script(1) parent that owns the PTY.
                if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
                    if let Some(ppid) = stat.rsplit(") ").next()
                        .and_then(|rest| rest.split_whitespace().nth(1))
                        .and_then(|v| v.parse::<u32>().ok())
                    {
                        if ppid > 1 && !owned.contains(&ppid) { victims.push(ppid); }
                    }
                }
                victims.push(pid);
            }
        }
        if victims.is_empty() { return; }
        victims.sort_unstable();
        victims.dedup();
        for pid in &victims {
            let _ = std::process::Command::new("kill").args(["-TERM", &pid.to_string()]).status();
        }
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        for pid in &victims {
            if std::path::Path::new(&format!("/proc/{pid}")).exists() {
                let _ = std::process::Command::new("kill").args(["-KILL", &pid.to_string()]).status();
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// Translate raw lxc-console failures into a human message. Returns the
/// text to show (possibly empty) for one stderr chunk.
fn sanitize_console_error(chunk: &str) -> String {
    let mut out = String::new();
    let mut replaced = false;
    for line in chunk.split_inclusive('\n') {
        let l = line.trim();
        let raw_lxc = l.starts_with("lxc-console:")
            || l.contains("Bad file descriptor")
            || l.contains("Denied access to tty")
            || l.contains("lxc_cmd_get_tty_fd");
        if raw_lxc {
            if !replaced {
                out.push_str("\x1b[33m[Console sibuk, menyambung ulang...]\x1b[0m\r\n");
                replaced = true;
            }
            continue;
        }
        out.push_str(line);
    }
    out
}

fn process_tree_pids(root: u32) -> Vec<u32> {
    let mut queue = std::collections::VecDeque::from([root]);
    let mut seen = Vec::new();
    while let Some(pid) = queue.pop_front() {
        if seen.contains(&pid) || seen.len() > 24 { continue; }
        seen.push(pid);
        if let Ok(kids) = fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")) {
            for k in kids.split_whitespace().filter_map(|s| s.parse::<u32>().ok()) {
                queue.push_back(k);
            }
        }
    }
    seen
}

type SerialPort = (Box<dyn tokio::io::AsyncRead + Send + Unpin>, Box<dyn tokio::io::AsyncWrite + Send + Unpin>);

async fn open_serial(vid: u32) -> Result<SerialPort, String> {
    let sock_path = vm_serial_path(vid);
    #[cfg(unix)]
    {
        let stream = timely_core::kvm::connect_unix_async_timeout(&sock_path, std::time::Duration::from_secs(3)).await
            .map_err(|_| format!("Serial0 socket {} unavailable (start VM {vid} first).", sock_path.display()))?;
        let (from, to) = stream.into_split();
        Ok((Box::new(from), Box::new(to)))
    }
    #[cfg(not(unix))]
    Err(format!("Serial0 socket {} unavailable (Linux required).", sock_path.display()))
}

/// Counts an open console of the session's owner until it is dropped.
struct OwnerAttached {
    session: Arc<ConsoleSession>,
    counted: bool,
}

impl Drop for OwnerAttached {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering::SeqCst;
        if !self.counted || self.session.owner_attached.fetch_sub(1, SeqCst) != 1 || self.session.child_pid.is_some() {
            return;
        }
        let session = self.session.clone();
        let attach = session.active_attach();
        tokio::spawn(async move {
            tokio::time::sleep(SERIAL_LINGER).await;
            if session.owner_attached.load(SeqCst) == 0 && session.active_attach() == attach {
                session.close.notify_one();
            }
        });
    }
}

async fn handle_shell_socket(ws: WebSocket, target: String, cols: u16, rows: u16, viewer: String) {
    let serial_vm = match target.strip_prefix("serial:").map(str::parse::<u32>) {
        Some(Ok(id)) => Some(id),
        Some(Err(_)) => return,
        None => None,
    };
    let shell_cmd = if let Some(peer_rest) = target.strip_prefix("peer:") {
        let Some((pnode, sub)) = peer_rest.split_once(':') else { return };
        let Ok(host) = peer_host_by_name(pnode) else { return };
        if let Some(ct) = sub.strip_prefix("lxc:").or_else(|| sub.strip_prefix("ct:")) {
            let Ok(clean) = sanitize_tag(ct) else { return };
            format!(
                "stty cols {cols} rows {rows} 2>/dev/null; exec ssh -tt -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new root@{host} 'timely ct enter {clean}'"
            )
        } else if let Some(vid_s) = sub.strip_prefix("serial:").or_else(|| sub.strip_prefix("vm:")) {
            let Ok(vid) = vid_s.parse::<u32>() else { return };
            format!(
                "stty cols {cols} rows {rows} 2>/dev/null; exec ssh -tt -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new root@{host} 'if command -v socat >/dev/null 2>&1; then exec socat -,raw,echo=0 UNIX-CONNECT:/run/timely/vm-{vid}.serial; else exec nc -U /run/timely/vm-{vid}.serial; fi'"
            )
        } else {
            format!(
                "stty cols {cols} rows {rows} 2>/dev/null; exec ssh -tt -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new root@{host}"
            )
        }
    } else if let Some(ct) = target.strip_prefix("lxc:") {
        let Ok(clean) = sanitize_tag(ct) else { return };
        let (_, _, _, cmode, _) = read_ct_extended_meta(&clean);
        if cmode == "shell" {
            format!(
                "stty cols {cols} rows {rows} 2>/dev/null; exec lxc-attach -n {clean} -- /bin/sh -c 'export TERM=xterm-256color; if [ -x /bin/bash ]; then exec /bin/bash -l; else exec /bin/sh -l; fi'"
            )
        } else {
            // Use the container's real console TTY. Nesting script(1) inside
            // lxc-attach under the outer script(1) double-echoes and mangles
            // keystrokes at the login prompt ("rLogin", failed logins).
            format!(
                "stty cols {cols} rows {rows} 2>/dev/null; if command -v lxc-console >/dev/null 2>&1; then exec lxc-console -n {clean} -t 0; else exec lxc-attach -n {clean} -- /bin/sh -c 'export TERM=xterm-256color; if [ -x /bin/bash ]; then exec /bin/bash -l; else exec /bin/sh -l; fi'; fi"
            )
        }
    } else {
        format!("stty cols {cols} rows {rows} 2>/dev/null; exec /bin/bash -l")
    };
    let lxc_name = target.strip_prefix("lxc:").and_then(|ct| sanitize_tag(ct).ok());
    // One at a time: two consoles opened at once must share one session.
    static OPENING: Mutex<()> = Mutex::const_new(());
    let opening = OPENING.lock().await;
    let existing = console_sessions().lock().await.get(&target).cloned()
        .filter(|s| s.alive.load(std::sync::atomic::Ordering::SeqCst));
    // A serial session outlives its owner's console for a while. Another
    // user who comes then starts an own one, without what was on the screen.
    let existing = match existing {
        Some(sess) if serial_vm.is_some()
            && sess.owner != viewer
            && sess.owner_attached.load(std::sync::atomic::Ordering::SeqCst) == 0 =>
        {
            sess.close.notify_one();
            None
        }
        other => other,
    };
    let created_new = existing.is_none();
    let session = match existing {
        Some(sess) => sess,
        None => {
            // History is scoped to the user who owned the previous
            // session: a fresh attach by anyone else starts empty.
            let (history, history_cols) = console_retained().lock().await
                .get(&(viewer.clone(), target.clone())).cloned()
                .unwrap_or_else(|| (ConsoleHistory::default(), cols));
            let new_session = |stdin: Box<dyn tokio::io::AsyncWrite + Send + Unpin>, child_pid: Option<u32>| Arc::new(ConsoleSession {
                stdin: Mutex::new(stdin),
                history: Mutex::new(history),
                subscribers: Mutex::new(Vec::new()),
                child_pid,
                container: lxc_name.clone().filter(|_| shell_cmd.contains("lxc-console")),
                owner_attached: std::sync::atomic::AtomicUsize::new(0),
                close: tokio::sync::Notify::new(),
                alive: std::sync::atomic::AtomicBool::new(true),
                owner: viewer.clone(),
                cols: Mutex::new(history_cols),
                rows: Mutex::new(rows),
                attach_gen: std::sync::atomic::AtomicU64::new(0),
                last_redraw: Mutex::new(None),
                last_resize: Mutex::new(None),
                pending_resize: Mutex::new(None),
            });
            let sess = if let Some(vid) = serial_vm {
                match open_serial(vid).await {
                    Ok((from, to)) => {
                        let sess = new_session(to, None);
                        let (sess2, target) = (sess.clone(), target.clone());
                        tokio::spawn(async move {
                            let detached = tokio::select! {
                                _ = pump_console(sess2.clone(), from, |c| c.to_string()) => false,
                                _ = sess2.close.notified() => true,
                            };
                            end_console_session(&sess2, &target, detached).await;
                        });
                        sess
                    }
                    Err(e) => {
                        drop(opening);
                        let (mut ws_tx, _ws_rx) = ws.split();
                        let _ = ws_tx.send(Message::Text(format!("{e}\r\n").into())).await;
                        return;
                    }
                }
            } else {
                // Clear orphaned lxc-console holders before creating a session, so
                // a daemon restart never leaves the TTY locked against us.
                if let Some(name) = &lxc_name {
                    reap_orphan_lxc_consoles(Some(name)).await;
                }
                // No COLUMNS and LINES here: programs would believe them
                // instead of the PTY and never follow a resize.
                let mut cmd = tokio::process::Command::new("script");
                cmd.args(["-qfc", &shell_cmd, "/dev/null"]);
                cmd.stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .env("TERM", "xterm-256color")
                    .env_remove("COLUMNS")
                    .env_remove("LINES");
                let Ok(mut child) = cmd.spawn() else { return };
                let child_pid = child.id();
                let Some(stdin) = child.stdin.take() else { return };
                let Some(stdout) = child.stdout.take() else { return };
                let Some(stderr) = child.stderr.take() else { return };
                let sess = new_session(Box::new(stdin), child_pid);
                let mut banner = ConsoleBannerFilter::new(target.starts_with("lxc:") || target.contains(":lxc:"));
                tokio::spawn(pump_console(sess.clone(), stdout, move |c| banner.feed(c)));
                tokio::spawn(pump_console(sess.clone(), stderr, sanitize_console_error));
                {
                    let sess = sess.clone();
                    let target = target.clone();
                    tokio::spawn(async move {
                        // Track descendants while alive so nothing (notably
                        // lxc-console) is left holding the TTY after the
                        // wrapper exits, e.g. on guest stop/restart.
                        let root_pid = sess.child_pid;
                        let mut tree: Vec<u32> = Vec::new();
                        loop {
                            if let Some(pid) = root_pid {
                                for p in process_tree_pids(pid) {
                                    if !tree.contains(&p) { tree.push(p); }
                                }
                            }
                            match child.try_wait() {
                                Ok(Some(_)) => break,
                                Ok(None) => tokio::time::sleep(std::time::Duration::from_millis(500)).await,
                                Err(_) => break,
                            }
                        }
                        for pid in tree.iter().filter(|p| Some(**p) != root_pid) {
                            if std::path::Path::new(&format!("/proc/{pid}")).exists() {
                                let _ = std::process::Command::new("kill").args(["-TERM", &pid.to_string()]).status();
                            }
                        }
                        end_console_session(&sess, &target, false).await;
                    });
                }
                sess
            };
            console_sessions().lock().await.insert(target.clone(), sess.clone());
            sess
        }
    };
    if session.owner == viewer {
        session.owner_attached.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
    drop(opening);
    let _attached = OwnerAttached { session: session.clone(), counted: session.owner == viewer };
    // Only the user who owns the PTY may replay history, resize it or
    // type into it; everyone else who passed the same ACL is read-only.
    let is_owner = session.owner == viewer;
    let my_gen = if is_owner {
        session.attach_gen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1
    } else {
        0
    };

    if created_new && serial_vm.is_none() {
        // Self-heal: a fresh session that dies immediately (stale TTY
        // holder, guest mid-restart) is reaped and retried once,
        // instead of showing the user a dead console.
        tokio::time::sleep(std::time::Duration::from_millis(800)).await;
        if !session.alive.load(std::sync::atomic::Ordering::SeqCst) {
            static RETRIES: std::sync::OnceLock<Mutex<HashMap<String, std::time::Instant>>> =
                std::sync::OnceLock::new();
            let retries = RETRIES.get_or_init(|| Mutex::new(HashMap::new()));
            let may_retry = {
                let mut map = retries.lock().await;
                let last = map.get(&target).cloned();
                if last.map(|t| t.elapsed() < std::time::Duration::from_secs(15)).unwrap_or(false) {
                    false
                } else {
                    map.insert(target.clone(), std::time::Instant::now());
                    true
                }
            };
            if may_retry {
                if let Some(name) = &lxc_name {
                    reap_orphan_lxc_consoles(Some(name)).await;
                }
                return Box::pin(handle_shell_socket(ws, target, cols, rows, viewer.clone())).await;
            }
        }
    }

    let (mut ws_tx, mut ws_rx) = ws.split();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    // Replay scrollback first so the prompt is on screen immediately.
    // Owner only: another user who passed the same ACL must not inherit
    // what the owner already typed or scrolled back to.
    // Width gate: scrollback produced on a wide desktop terminal uses
    // cursor-forward positioning that a narrow phone terminal clamps at
    // the right edge (fastfetch cut in half). Only replay when this
    // terminal is about as wide as the one that produced the buffer;
    // otherwise start clean and force the guest to redraw its prompt.
    let session_cols = *session.cols.lock().await;
    let width_fits = cols.saturating_add(8) >= session_cols;
    let same_size = session_cols == cols && *session.rows.lock().await == rows;
    let (replay, full_screen, had_replay, printed) = {
        // Join while the history is locked, so nothing is missed or doubled.
        let history = session.history.lock().await;
        let replay = history.replay(is_owner && width_fits, is_owner && (same_size || serial_vm.is_some()));
        session.subscribers.lock().await.push(ConsoleSubscriber { tx, attach: my_gen });
        let had_replay = has_visible_text(&replay);
        (replay, history.full_screen(), had_replay, history.printed())
    };
    if !is_owner {
        let view = console_view_note(session_cols, *session.rows.lock().await);
        let note = format!(
            "{view}\x1b[33m[View only - this console session belongs to \"{owner}\". What you type is not sent.]\x1b[0m\r\n",
            owner = session.owner
        );
        if ws_tx.send(Message::Text(note.into())).await.is_err() { return; }
    } else if !had_replay {
        // Clean first line: clear screen + home before the redraw below.
        let _ = ws_tx.send(Message::Text("\x1b[H\x1b[2J".to_string().into())).await;
    }
    if !replay.is_empty() && ws_tx.send(Message::Text(replay.into())).await.is_err() { return; }
    if is_owner {
        // Sizes that an earlier attach still wanted no longer count.
        *session.pending_resize.lock().await = None;
        // A container's console may still have the size of an earlier one.
        if created_new || *session.cols.lock().await != cols || *session.rows.lock().await != rows {
            session.resize(cols, rows).await;
        } else {
            session.tell_viewers().await;
            if full_screen {
                // The replay may lack what was drawn long ago.
                let sess = session.clone();
                tokio::spawn(async move { sess.nudge_redraw().await });
            }
        }
    }
    // A full-screen program was asked to redraw above, and must never get
    // the keys that are sent below. A serial port has no size to change.
    let redraw_allowed = !full_screen && session.child_pid.is_some() && {
        let mut last = session.last_redraw.lock().await;
        let ok = last.map(|t| t.elapsed() > std::time::Duration::from_secs(30)).unwrap_or(true);
        if ok { *last = Some(std::time::Instant::now()); }
        ok
    };
    if is_owner && !had_replay && redraw_allowed {
        // First attach to an already-logged-in TTY: nothing will print
        // until input arrives. Force a redraw without executing
        // anything: two-step resize raises SIGWINCH (bash/getty redraw
        // the prompt); if still silent, one Ctrl+L (redraw in shells
        // and pagers, ignored at login prompts).
        let sess = session.clone();
        let target_is_lxc = target.starts_with("lxc:") || target.contains(":lxc:");
        tokio::spawn(async move {
            // Only output arriving AFTER this attach counts as a redraw.
            // The history may hold wide-desktop lines that we
            // deliberately did not replay to this narrow terminal.
            let answered = || async {
                let history = sess.history.lock().await;
                history.printed() > printed || history.full_screen()
            };
            tokio::time::sleep(std::time::Duration::from_millis(350)).await;
            if answered().await { return; }
            sess.nudge_redraw().await;
            tokio::time::sleep(std::time::Duration::from_millis(700)).await;
            if !answered().await {
                let mut stdin = sess.stdin.lock().await;
                let _ = stdin.write_all(&[0x0c]).await;
                let _ = stdin.flush().await;
                drop(stdin);
                tokio::time::sleep(std::time::Duration::from_millis(600)).await;
                // getty ignores SIGWINCH and Ctrl+L at the login
                // prompt. Ctrl+U first discards any half-typed line
                // so the Enter cannot execute it, then Enter makes
                // getty print a fresh prompt. LXC getty targets
                // only: a host shell redraws on SIGWINCH/Ctrl+L, and
                // an Enter there is exactly the repeating-prompt
                // spam seen on phones.
                if target_is_lxc && !answered().await {
                    let mut stdin = sess.stdin.lock().await;
                    let _ = stdin.write_all(&[0x15, b'\r']).await;
                    let _ = stdin.flush().await;
                }
            }
        });
    }

    let mut out_task = tokio::spawn(async move {
        while let Some(chunk) = rx.recv().await {
            if ws_tx.send(Message::Text(chunk.into())).await.is_err() { break; }
        }
    });
    let sess_in = session.clone();
    let can_write = is_owner;
    let is_active = move |sess: &ConsoleSession| {
        can_write && sess.attach_gen.load(std::sync::atomic::Ordering::SeqCst) == my_gen
    };
    let mut in_task = tokio::spawn(async move {
        while let Some(Ok(msg)) = ws_rx.next().await {
            match msg {
                Message::Text(txt) => {
                    if let Some(dim) = txt.strip_prefix("\x1btimely-resize:") {
                        // Only the newest owner attach may resize; a
                        // stale desktop tab must not fight the phone.
                        if !is_active(&sess_in) { continue; }
                        if let Some((cs, rs)) = dim.trim().split_once('x') {
                            if let (Ok(c), Ok(r)) = (cs.parse::<u16>(), rs.parse::<u16>()) {
                                let (c, r) = console_size(c, r);
                                if *sess_in.cols.lock().await == c && *sess_in.rows.lock().await == r {
                                    continue;
                                }
                                // Coalesce resize storms (mobile keyboard /
                                // visualViewport oscillation): at most one
                                // PTY resize per 800ms, latest size wins
                                // and is applied after the burst quiets.
                                // Each SIGWINCH redraws the shell prompt,
                                // so an uncoalesced storm looks like
                                // endless Enter on the phone.
                                let now = std::time::Instant::now();
                                let mut last = sess_in.last_resize.lock().await;
                                let too_soon = last.map(|t| now.duration_since(t) < std::time::Duration::from_millis(800)).unwrap_or(false);
                                if too_soon {
                                    let mut pend = sess_in.pending_resize.lock().await;
                                    let first_pending = pend.is_none();
                                    *pend = Some((c, r));
                                    drop(pend);
                                    drop(last);
                                    if first_pending {
                                        let sess2 = sess_in.clone();
                                        let gen2 = my_gen;
                                        tokio::spawn(async move {
                                            tokio::time::sleep(std::time::Duration::from_millis(850)).await;
                                            if sess2.attach_gen.load(std::sync::atomic::Ordering::SeqCst) != gen2 { return; }
                                            let pend = sess2.pending_resize.lock().await.take();
                                            if let Some((c, r)) = pend {
                                                if *sess2.cols.lock().await == c && *sess2.rows.lock().await == r { return; }
                                                *sess2.last_resize.lock().await = Some(std::time::Instant::now());
                                                sess2.resize(c, r).await;
                                            }
                                        });
                                    }
                                    continue;
                                }
                                *last = Some(now);
                                drop(last);
                                *sess_in.pending_resize.lock().await = None;
                                sess_in.resize(c, r).await;
                            }
                        }
                        continue;
                    }
                    // Read-only mirror: a viewer (or a superseded
                    // owner attach) must never reach the PTY.
                    if !is_active(&sess_in) { continue; }
                    let mut stdin = sess_in.stdin.lock().await;
                    if stdin.write_all(txt.as_bytes()).await.is_err() { break; }
                    let _ = stdin.flush().await;
                }
                Message::Binary(b) => {
                    if !is_active(&sess_in) { continue; }
                    let mut stdin = sess_in.stdin.lock().await;
                    if stdin.write_all(&b).await.is_err() { break; }
                    let _ = stdin.flush().await;
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
    });
    tokio::select! {
        _ = &mut out_task => { in_task.abort(); },
        _ = &mut in_task => { out_task.abort(); },
    }
    // Session intentionally stays alive for the next attach.
}

async fn api_list_vms(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = tokio::task::spawn_blocking(list_vms).await;
    match res {
        Ok(Ok(vms)) => {
            let filtered: Vec<_> = if info.is_pve_admin() || info.role == "PVEAuditor" {
                vms
            } else {
                vms.into_iter().filter(|v| can_access_object(&info, &format!("/vms/{}", v.config.id), false)).collect()
            };
            Json(json!({ "data": vm_json(filtered) })).into_response()
        }
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": format!("list_vms task failed: {e}") }))).into_response(),
    }
}


// ---- Staged create jobs (wizard progress: creating -> provisioning) ----
// Opt-in via ?job=1 on POST /containers and /vms; default blocking API
// behavior is unchanged for other clients. Stage values come from the real
// create path (template extract / disk provision, then identity/config).
#[derive(Clone, serde::Serialize)]
struct CreateJob {
    stage: String,
    done: bool,
    error: Option<String>,
    result_id: Option<u32>,
    #[serde(skip)]
    seq: u64,
    /// Of a script. Never in the answers for the panel, nor in the tasks.
    #[serde(skip)]
    log: Option<Arc<std::sync::Mutex<timely_core::cloud_server::SetupLog>>>,
}
static CREATE_JOBS: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<String, CreateJob>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));
static CREATE_JOB_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn create_job_new() -> String {
    let seq = CREATE_JOB_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    // Also different from those before a restart, which may still be asked for.
    let id = format!("cj{seq}-{}", timely_core::auth::random_hex(6));
    let mut map = CREATE_JOBS.lock().unwrap();
    map.retain(|_, j| !j.done || j.seq + 200 > seq);
    map.insert(id.clone(), CreateJob { stage: "creating".into(), done: false, error: None, result_id: None, seq, log: None });
    id
}
fn create_job_stage(id: &str, stage: &str) {
    if let Some(j) = CREATE_JOBS.lock().unwrap().get_mut(id) {
        if !j.done { j.stage = stage.to_string(); }
    }
}
fn create_job_finish(id: &str, error: Option<String>, result_id: Option<u32>) {
    if let Some(j) = CREATE_JOBS.lock().unwrap().get_mut(id) {
        j.done = true;
        j.error = error;
        j.result_id = result_id;
        if j.error.is_none() { j.stage = "created".into(); }
    }
}
#[derive(Deserialize, Default)]
struct CreateJobQuery { job: Option<String> }
async fn api_get_create_job(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_pve_admin(&state, &headers).await { return e.into_response(); }
    match CREATE_JOBS.lock().unwrap().get(&id).cloned() {
        Some(j) => Json(json!({ "data": j })).into_response(),
        None => (StatusCode::NOT_FOUND, Json(json!({ "error": "create job not found" }))).into_response(),
    }
}

fn created_text(kind: &str, name: &str, guest: &GuestRef) -> String {
    format!("Created {kind} {name}{}", timely_core::new_guest::take_notes(guest))
}

async fn api_create_vm(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<CreateJobQuery>, Json(req): Json<CreateVmRequest>) -> impl IntoResponse {
    let info = match require_pve_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !info.is_admin() && req.hookscript.as_deref().is_some_and(|h| !h.trim().is_empty()) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Administrator role required for hookscripts" }))).into_response();
    }
    let name = req.name.clone();
    if q.job.as_deref() == Some("1") {
        let job_id = create_job_new();
        let jid = job_id.clone();
        let tasks = state.tasks.clone();
        tokio::spawn(async move {
            let jid2 = jid.clone();
            let res = tokio::task::spawn_blocking(move || {
                create_vm_staged(req, &|s| create_job_stage(&jid2, s))
            }).await.unwrap_or_else(|e| Err(format!("vm-create task panicked: {e}")));
            match &res {
                Ok(vm) => {
                    tasks.record_result("vm-create", &format!("vm-{} ({name})", vm.config.id), &Ok(created_text("VM", &vm.config.id.to_string(), &GuestRef::Vm(vm.config.id)))).await;
                    create_job_finish(&jid, None, Some(vm.config.id));
                }
                Err(e) => {
                    tasks.record_instant("vm-create", &name, &Err(e.clone())).await;
                    create_job_finish(&jid, Some(e.clone()), None);
                }
            }
        });
        return (StatusCode::ACCEPTED, Json(json!({ "data": { "job_id": job_id } }))).into_response();
    }
    match create_vm(req) {
        Ok(vm) => { state.tasks.record_result("vm-create", &format!("vm-{} ({name})", vm.config.id), &Ok(created_text("VM", &vm.config.id.to_string(), &GuestRef::Vm(vm.config.id)))).await; (StatusCode::CREATED, Json(json!({ "data": vm_json(vm) }))).into_response() }
        Err(e) => { state.tasks.record_instant("vm-create", &name, &Err(e.clone())).await; (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response() }
    }
}

async fn api_update_vm(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<u32>, Json(req): Json<UpdateVmRequest>) -> impl IntoResponse {
    let need_priv = if req.is_cdrom_only() { "VM.Config.CDROM" } else { "VM.Config.*" };
    let info = match require_priv(&state, &headers, &format!("/vms/{id}"), need_priv).await {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    if !info.is_admin() {
        let iso_bad = req.iso.as_deref().map(|s| s.contains('/') || s.contains('\\') || s.contains("..")).unwrap_or(false);
        if req.virtiofs_shares.is_some()
            || req.pci_devices.is_some()
            || req.usb_devices.is_some()
            || req.hookscript.is_some()
            || iso_bad
        {
            return (StatusCode::FORBIDDEN, Json(json!({ "error": "Administrator role required for host device/path/hookscript assignment" }))).into_response();
        }
    }
    match update_vm(id, req) {
        Ok(cfg) => { state.tasks.record_instant("vm-config", &format!("vm-{id}"), &Ok(())).await; Json(json!({ "data": vm_json(cfg) })).into_response() }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

/// Before the action, so that HA does not act against it in between.
async fn follow_in_ha(guest: &GuestRef, action: &str) -> Option<String> {
    match action {
        "start" => timely_core::cluster::follow_power_action(guest, true).await,
        "stop" | "shutdown" | "kill" => timely_core::cluster::follow_power_action(guest, false).await,
        _ => None,
    }
}

/// Say what changed in HA, or take it back if the action failed.
async fn ha_note(guest: &GuestRef, action: &str, note: Option<String>, res: Result<(), String>) -> Result<String, String> {
    if res.is_err() && note.is_some() {
        timely_core::cluster::follow_power_action(guest, action != "start").await;
    }
    res.map(|()| note.unwrap_or_default())
}

async fn api_vm_action(State(state): State<AppState>, headers: HeaderMap, Path((id, action)): Path<(u32, String)>) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.PowerMgmt").await {
        return e.into_response();
    }
    let guest = GuestRef::Vm(id);
    let ha = follow_in_ha(&guest, &action).await;
    let res = match action.as_str() {
        "start" => start_vm(id),
        "shutdown" => qmp_shutdown(id).await,
        "stop" => stop_vm(id, true),
        "pause" | "resume" | "reset" | "hibernate" => qmp_simple_action(id, &action).await.map(|_| ()),
        _ => Err("Unsupported VM action".into()),
    };
    let res = ha_note(&guest, &action, ha, res).await;
    state.tasks.record_result(&format!("vm-{action}"), &format!("vm-{id}"), &res).await;
    match res {
        Ok(message) => Json(json!({ "ok": true, "message": message })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_vm_monitor(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<u32>, Json(req): Json<MonitorRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match qmp_monitor_command(id, &req.command).await {
        Ok(out) => Json(json!({ "ok": true, "output": out })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_move_vm_disk(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<u32>, Json(req): Json<MoveDiskRequest>) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Config.*").await {
        return e.into_response();
    }
    let res = move_vm_disk_live_opts(id, req.disk_idx.unwrap_or(0), &req.storage, req.delete_source.unwrap_or(true)).await;
    state.tasks.record_instant("vm-move-disk", &format!("vm-{id}->{}", req.storage), &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

// --- Timely Cloud: the public web panel and its customers ---

type Refusal = (StatusCode, Json<serde_json::Value>);

/// The web panel with its key, or an administrator of this panel. The key is
/// no login: every other request refuses it.
/// Says which: `true` for the key.
async fn require_cloud(state: &AppState, headers: &HeaderMap) -> Result<bool, Refusal> {
    let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or("");
    let Some(key) = auth.trim().strip_prefix("TimelyCloud=") else {
        return require_admin(state, headers).await.map(|_| false);
    };
    if !cloud::is_key(key) {
        return Err((StatusCode::UNAUTHORIZED, Json(json!({ "error": "This key does not work, or Timely Cloud is switched off" }))));
    }
    timely_core::tasks::set_acting_user("timely-cloud");
    Ok(true)
}

const STILL_MADE: &str = "The server is still being made";
const SUSPENDED: &str = "This customer is suspended";

fn conflict(why: String) -> axum::response::Response {
    (StatusCode::CONFLICT, Json(json!({ "error": why }))).into_response()
}

fn cloud_answer<T: serde::Serialize>(res: Result<T, String>) -> axum::response::Response {
    match res {
        Ok(data) => Json(json!({ "ok": true, "data": data })).into_response(),
        Err(e) if e.ends_with("not found") => (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
        Err(e) if e == STILL_MADE => conflict(e),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

/// For work with files and other programs, which would hold up other requests.
async fn aside<T: Send + 'static>(work: impl FnOnce() -> Result<T, String> + Send + 'static) -> Result<T, String> {
    tokio::task::spawn_blocking(work).await.unwrap_or_else(|e| Err(format!("task failed: {e}")))
}

fn guest_sizes() -> Vec<cloud::Size> {
    let cts = list_containers().unwrap_or_default().into_iter().map(|c| cloud::Size {
        net: timely_core::cloud_net::number(&c.bridge),
        guest: GuestRef::Ct(c.name.clone(), Some(c.ctid)),
        name: c.name,
        cores: c.cores,
        memory_mb: c.memory_max_mb,
        disk_gb: c.disk_gb,
    });
    let vms = list_vms().unwrap_or_default().into_iter().map(|v| cloud::Size {
        net: None,
        guest: GuestRef::Vm(v.config.id),
        cores: v.config.cores.saturating_mul(v.config.sockets.max(1)),
        memory_mb: v.config.memory_mb,
        disk_gb: v.config.disk_gb,
        name: v.config.name,
    });
    cts.chain(vms).collect()
}

/// Customers with what their servers do now.
fn customers_now(only: Option<&str>) -> Vec<serde_json::Value> {
    let all = cloud::load();
    let host = public_host(&all);
    let customers: Vec<_> = all.customers.into_iter().filter(|c| only.is_none_or(|id| c.id == id)).collect();
    if customers.iter().all(|c| c.servers.is_empty()) {
        return customers.iter().map(|c| customer_view(c, &[], &[], &[], &host)).collect();
    }
    let rules = timely_core::nat::cloud_rules();
    let (cts, vms) = (list_containers().unwrap_or_default(), list_vms().unwrap_or_default());
    customers.iter().map(|c| customer_view(c, &cts, &vms, &rules, &host)).collect()
}

/// Under which name or address people reach their servers: what the
/// administrator wrote, or the address this host seems to have.
fn public_host(all: &cloud::Cloud) -> String {
    if all.public_host.is_empty() { timely_core::telemetry::reachable_address() } else { all.public_host.clone() }
}

fn port_view(r: &timely_core::nat::NatRule) -> serde_json::Value {
    json!({ "id": r.id, "port": r.guest_port, "public_port": r.public_port, "protocol": r.proto, "label": r.label })
}

fn customer_view(c: &cloud::Customer, cts: &[timely_core::lxc::ContainerView], vms: &[timely_core::kvm::VmView], rules: &[timely_core::nat::NatRule], host: &str) -> serde_json::Value {
    let mut now = c.clone();
    let servers: Vec<_> = now.servers.iter_mut().map(|s| {
        let mut view = json!({ "status": if s.making { "making" } else { "missing" }, "ip": "", "memory_used_bytes": 0, "disk_used_bytes": 0, "uptime_secs": 0, "cpu_percent": null });
        if s.kind == "vm" {
            if let Some(v) = vms.iter().find(|v| v.config.id.to_string() == s.id) {
                (s.cores, s.memory_mb, s.disk_gb) = (v.config.cores.saturating_mul(v.config.sockets.max(1)), v.config.memory_mb, v.config.disk_gb);
                view = json!({ "status": v.status, "ip": v.guest_ips.first().map_or("", String::as_str), "memory_used_bytes": v.mem_used_bytes, "disk_used_bytes": v.disk_used_bytes, "uptime_secs": v.uptime_secs });
            }
        } else if let Some(v) = cts.iter().find(|v| v.name == s.id).filter(|_| !s.making) {
            (s.cores, s.memory_mb, s.disk_gb) = (v.cores, v.memory_max_mb, v.disk_gb);
            view = json!({ "status": v.state.to_lowercase(), "ip": v.ipv4.split(',').next().map(str::trim).filter(|ip| *ip != "-").unwrap_or(""), "memory_used_bytes": v.memory_used_bytes, "disk_used_bytes": v.disk_used_bytes, "uptime_secs": v.uptime_secs, "cpu_percent": timely_core::cloud_server::cpu_percent(v) });
        }
        let own = |kind: &str| rules.iter().filter(|r| s.kind == "ct" && r.guest_name == s.id && r.cloud == kind).collect::<Vec<_>>();
        let running = s.guest().filter(|g| !s.making && busy::is_known(g)).and_then(|g| busy::running(&g));
        for (key, value) in [
            ("image", json!(s.image)),
            ("ssh", own("ssh").first().map_or(json!(null), |r| json!({ "host": host, "port": r.public_port }))),
            ("ports", own("port").into_iter().map(port_view).collect()),
            ("backups_nightly", json!(s.nightly)),
            ("busy", json!(s.making || running.is_some())),
            ("private_network", json!(!s.ip.is_empty())),
        ] {
            view[key] = value;
        }
        if view["ip"] == "" && !s.making {
            view["ip"] = json!(s.ip);
        }
        for (key, value) in [("id", json!(s.id)), ("label", json!(s.label)), ("kind", json!(s.kind)), ("cores", json!(s.cores)), ("memory_mb", json!(s.memory_mb)), ("disk_gb", json!(s.disk_gb)), ("removable", json!(s.made_by_cloud))] {
            view[key] = value;
        }
        view
    }).collect();
    json!({ "id": c.id, "name": c.name, "suspended": c.suspended, "limits": c.limits, "used": now.used(), "servers": servers })
}

async fn api_get_cloud(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let c = cloud::load();
    let customers = aside(|| Ok(customers_now(None))).await.unwrap_or_default();
    Json(json!({ "data": { "enabled": c.enabled, "has_key": c.has_key(), "storage": c.storage, "images": c.images, "limits": c.limits, "total": c.total, "customers": customers, "public_host": c.public_host, "ports": c.ports, "found_host": timely_core::telemetry::reachable_address(), "host": cloud::Host::read() } })).into_response()
}

async fn api_save_cloud(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<cloud::Settings>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let what = if req.enabled { "on" } else { "off" };
    let res = cloud::save_settings(req);
    record_audit(&info.username, "cloud-settings", what, res.is_ok(), res.as_ref().err().map_or("", String::as_str));
    cloud_answer(res)
}

async fn api_new_cloud_key(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = cloud::new_key();
    record_audit(&info.username, "cloud-key", "new key", res.is_ok(), "");
    cloud_answer(res.map(|key| json!({ "header": format!("Authorization: TimelyCloud={key}") })))
}

/// What the web panel can offer to its customers with this host.
fn cloud_abilities(c: &cloud::Cloud) -> Vec<&'static str> {
    let mut all = vec!["resize", "cpu", "ports", "password", "ssh_keys", "console", "private_network", "setup"];
    if timely_core::cloud_server::can_replace(&c.storage) {
        all.extend(["reinstall", "backups"]);
    }
    all
}

async fn api_cloud_info(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_cloud(&state, &headers).await { return e.into_response(); }
    let c = cloud::load();
    Json(json!({ "data": { "version": env!("CARGO_PKG_VERSION"), "images": c.images, "limits": c.limits, "public_host": public_host(&c), "abilities": cloud_abilities(&c) } })).into_response()
}

async fn api_list_customers(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_cloud(&state, &headers).await { return e.into_response(); }
    cloud_answer(aside(|| Ok(customers_now(None))).await)
}

async fn customer_now(id: String) -> Result<serde_json::Value, String> {
    aside(move || customers_now(Some(&id)).pop().ok_or_else(|| format!("Customer '{id}' not found"))).await
}

async fn api_get_customer(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_cloud(&state, &headers).await { return e.into_response(); }
    cloud_answer(customer_now(id).await)
}

async fn api_add_customer(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<cloud::CustomerRequest>) -> impl IntoResponse {
    if let Err(e) = require_cloud(&state, &headers).await { return e.into_response(); }
    let id = req.id.clone();
    let res = cloud::add_customer(req);
    state.tasks.record_instant("cloud-customer-add", &id, &res).await;
    cloud_answer(res)
}

async fn api_update_customer(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>, Json(mut req): Json<serde_json::Value>) -> impl IntoResponse {
    if let Err(e) = require_cloud(&state, &headers).await { return e.into_response(); }
    if !req.is_object() {
        return cloud_answer::<()>(Err("An object with name, limits or suspended is expected".into()));
    }
    req["id"] = json!(id);
    let res = serde_json::from_value(req).map_err(|e| e.to_string()).and_then(cloud::update_customer);
    state.tasks.record_instant("cloud-customer-edit", &id, &res).await;
    cloud_answer(res)
}

async fn api_remove_customer(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_cloud(&state, &headers).await { return e.into_response(); }
    let res = cloud::remove_customer(&id);
    state.tasks.record_instant("cloud-customer-remove", &id, &res).await;
    cloud_answer(res)
}

/// Runs `work` as a job that the web panel can ask about, and as a task that the
/// administrator sees. The server stays locked until it is over.
fn start_cloud_job(state: &AppState, job: String, task: &'static str, name: String, lock: Option<busy::GuestLock>, work: impl std::future::Future<Output = Result<String, String>> + Send + 'static) {
    let tasks = state.tasks.clone();
    tokio::spawn(async move {
        let tid = tasks.start_as(task, &name, "timely-cloud").await;
        // A panic must not leave a job that never ends.
        let res = std::panic::AssertUnwindSafe(work).catch_unwind().await.unwrap_or_else(|_| Err("It ended unexpectedly. The log of the host says why".into()));
        drop(lock);
        tasks.finish(&tid, res.is_ok(), res.as_ref().map_or_else(Clone::clone, Clone::clone)).await;
        create_job_finish(&job, res.err(), None);
    });
}

fn accepted(server: &str, job: &str) -> axum::response::Response {
    (StatusCode::ACCEPTED, Json(json!({ "ok": true, "data": { "server": server, "job": job } }))).into_response()
}

/// Counts the server, then makes and starts it while the web panel asks how far it is.
async fn api_create_server(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>, Json(want): Json<cloud::NewServer>) -> impl IntoResponse {
    if let Err(e) = require_cloud(&state, &headers).await { return e.into_response(); }
    let job = create_job_new();
    let reserved = aside({
        let job = job.clone();
        move || {
            let refused = || CREATE_JOBS.lock().unwrap().remove(&job);
            let known = |job: &str| CREATE_JOBS.lock().unwrap().contains_key(job);
            let (server, net, storage) = match cloud::reserve(&id, &want, &guest_sizes(), &job, known).inspect_err(|_| drop(refused()))? {
                cloud::Reserved::New { server, net, storage } => (server, net, storage),
                cloud::Reserved::Before(server, before) => {
                    refused();
                    return Ok(Err((server, before)));
                }
            };
            let prepared = || -> Result<CreateContainerRequest, String> {
                let req = serde_json::from_value(want.container(&server, Some(net), &storage)).map_err(|e| e.to_string())?;
                timely_core::cloud_net::ensure(net)?;
                timely_core::nat::add_cloud_rule(&server.id, &server.ip, 22, "tcp", "", cloud::load().ports)?;
                Ok(req)
            };
            match prepared() {
                Ok(req) => Ok(Ok((server, req))),
                Err(e) => {
                    timely_core::nat::delete_rules_for_guest(&server.id, &server.ip);
                    let _ = cloud::give_up(&id, &server.id);
                    // For the same request sent at the same moment.
                    create_job_finish(&job, Some(e.clone()), None);
                    Err(e)
                }
            }
        }
    }).await;
    let (server, req) = match reserved {
        Ok(Ok(new)) => new,
        Ok(Err((server, before))) => return accepted(&server, &before),
        Err(e) => return cloud_answer::<()>(Err(e)),
    };
    let (name, stage_of, answer) = (server.id.clone(), job.clone(), accepted(&server.id, &job));
    start_cloud_job(&state, job.clone(), "ct-create", name.clone(), None, async move {
        let guest = GuestRef::Ct(name.clone(), None);
        aside({
            let guest = guest.clone();
            move || {
                let made = create_container_staged(req, &|s| create_job_stage(&stage_of, s));
                if made.is_err() {
                    timely_core::nat::delete_rules_for_guest(&server.id, &server.ip);
                }
                cloud::made(&guest, made.is_ok())?;
                made?;
                create_job_stage(&stage_of, "starting");
                container_action(&server.id, "start").map_err(|e| format!("The server is there but did not start: {e}"))
            }
        }).await?;
        Ok(created_text("container", &name, &guest))
    });
    answer
}

async fn api_get_cloud_job(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_cloud(&state, &headers).await { return e.into_response(); }
    let job = CREATE_JOBS.lock().unwrap().get(&id).cloned();
    cloud_answer(job.map(|j| {
        let mut view = json!({ "stage": j.stage, "done": j.done, "error": j.error });
        if let Some(log) = j.log {
            view["log"] = json!(log.lock().unwrap_or_else(|e| e.into_inner()).text());
        }
        view
    }).ok_or_else(|| format!("Job '{id}' not found")))
}

/// The server, if it is one of this customer.
fn server_of(customer: &str, server: &str) -> Result<(bool, cloud::Server, GuestRef), String> {
    let all = cloud::load();
    let c = all.customer(customer)?;
    let s = c.server(server)?.clone();
    let guest = s.guest().ok_or_else(|| format!("Server '{server}' not found"))?;
    if s.making {
        return Err(STILL_MADE.into());
    }
    Ok((c.suspended, s, guest))
}

async fn api_get_server(State(state): State<AppState>, headers: HeaderMap, Path((id, server)): Path<(String, String)>) -> impl IntoResponse {
    if let Err(e) = require_cloud(&state, &headers).await { return e.into_response(); }
    cloud_answer(server_now(id, server).await)
}

async fn server_now(id: String, server: String) -> Result<serde_json::Value, String> {
    customer_now(id).await.and_then(|c| {
        c["servers"].as_array().and_then(|all| all.iter().find(|s| s["id"] == server.as_str()).cloned()).ok_or_else(|| format!("Server '{server}' not found"))
    })
}

async fn api_server_action(State(state): State<AppState>, headers: HeaderMap, Path((id, server, action)): Path<(String, String, String)>) -> impl IntoResponse {
    if let Err(e) = require_cloud(&state, &headers).await { return e.into_response(); }
    let (suspended, s, guest) = match server_of(&id, &server) { Ok(x) => x, Err(e) => return cloud_answer::<()>(Err(e)) };
    if !matches!(action.as_str(), "start" | "stop" | "restart" | "kill") {
        return cloud_answer::<()>(Err("The action must be start, stop, restart or kill".into()));
    }
    if suspended && matches!(action.as_str(), "start" | "restart") {
        return cloud_answer::<()>(Err(SUSPENDED.into()));
    }
    let _lock = match action.as_str() {
        "start" | "restart" => match busy::begin_or_wait(&guest, "a start", true).await {
            Ok(lock) => lock,
            Err(e) => return (StatusCode::CONFLICT, Json(json!({ "error": e }))).into_response(),
        },
        _ => None,
    };
    let ha = follow_in_ha(&guest, &action).await;
    let res = match guest {
        GuestRef::Vm(vm) => match action.as_str() {
            "start" => aside(move || start_vm(vm)).await,
            "stop" => qmp_shutdown(vm).await,
            "kill" => aside(move || stop_vm(vm, true)).await,
            _ => qmp_simple_action(vm, "reset").await.map(|_| ()),
        },
        GuestRef::Ct(ref name, _) => {
            let (name, action) = (name.clone(), if action == "restart" { "reboot".into() } else { action.clone() });
            aside(move || container_action(&name, &action)).await
        }
    };
    let res = ha_note(&guest, &action, ha, res).await;
    state.tasks.record_result(&format!("{}-{action}", s.kind), &if s.kind == "vm" { format!("vm-{}", s.id) } else { s.id }, &res).await;
    cloud_answer(res)
}

async fn api_remove_server(State(state): State<AppState>, headers: HeaderMap, Path((id, server)): Path<(String, String)>) -> impl IntoResponse {
    let by_key = match require_cloud(&state, &headers).await { Ok(k) => k, Err(e) => return e.into_response() };
    let (suspended, s, guest) = match server_of(&id, &server) { Ok(x) => x, Err(e) => return cloud_answer::<()>(Err(e)) };
    if by_key && suspended {
        return cloud_answer::<()>(Err(SUSPENDED.into()));
    }
    if !s.made_by_cloud {
        return cloud_answer::<()>(Err("An administrator handed over this server, so only an administrator can remove it".into()));
    }
    let _lock = match busy::begin_or_wait(&guest, "a removal", false).await {
        Ok(lock) => lock,
        Err(e) => return (StatusCode::CONFLICT, Json(json!({ "error": e }))).into_response(),
    };
    let (name, target) = (s.id.clone(), s.id.clone());
    let res = aside(move || {
        let ctid = timely_core::lxc::ct_id(&name);
        if timely_core::lxc::is_ct_running_live(&name) {
            return Err("Stop the server first".into());
        }
        if std::path::Path::new("/var/lib/lxc").join(&name).exists() {
            container_action(&name, "destroy")?;
        }
        timely_core::nat::delete_rules_for_guest(&name, &s.ip);
        timely_core::forget::guest(&GuestRef::Ct(name, ctid));
        Ok(())
    }).await;
    state.tasks.record_instant("ct-destroy", &target, &res).await;
    cloud_answer(res)
}

/// A server that the web panel may change: one of this customer, made through
/// it, and the customer is not suspended.
fn own_server(customer: &str, server: &str) -> Result<cloud::Server, String> {
    let (suspended, s, _) = server_of(customer, server)?;
    if suspended {
        return Err(SUSPENDED.into());
    }
    if s.kind == "vm" {
        return Err(cloud::NO_VM.into());
    }
    if !s.made_by_cloud {
        return Err("An administrator handed over this server. It can only be started and stopped here".into());
    }
    Ok(s)
}

type Held = (cloud::Server, Option<busy::GuestLock>);

/// The same, and nothing else changes it in the meantime.
async fn hold_server(customer: &str, server: &str, what: &str, beside_backup: bool) -> Result<Held, axum::response::Response> {
    let refuse = |e| cloud_answer::<()>(Err(e));
    let s = own_server(customer, server).map_err(refuse)?;
    let lock = busy::begin_or_wait(&GuestRef::Ct(s.id, None), what, beside_backup).await.map_err(conflict)?;
    // It may have been removed while this waited.
    Ok((own_server(customer, server).map_err(refuse)?, lock))
}

fn in_own_network(s: &cloud::Server) -> Result<(), String> {
    if s.ip.is_empty() { Err("This server is not in the network of the customer, so its ports are set by an administrator".into()) } else { Ok(()) }
}

async fn api_resize_server(State(state): State<AppState>, headers: HeaderMap, Path((id, server)): Path<(String, String)>, Json(want): Json<cloud::NewSize>) -> impl IntoResponse {
    if let Err(e) = require_cloud(&state, &headers).await { return e.into_response(); }
    let (s, _lock) = match hold_server(&id, &server, "a change of size", false).await { Ok(h) => h, Err(e) => return e };
    let (customer, name) = (id.clone(), s.id.clone());
    let res = aside(move || {
        let want = cloud::resize(&customer, &name, &want, &guest_sizes())?;
        let done = list_containers().and_then(|all| all.into_iter().find(|c| c.name == name).ok_or_else(|| format!("Server '{name}' not found")))
            .and_then(|now| timely_core::cloud_server::apply_size(&want, &now));
        cloud::resized(&name, &guest_sizes())?;
        done
    }).await;
    state.tasks.record_instant("ct-config", &s.id, &res.as_ref().map(|_| ()).map_err(Clone::clone)).await;
    let restart = match res { Ok(r) => r, Err(e) => return cloud_answer::<()>(Err(e)) };
    drop(_lock);
    cloud_answer(server_now(id, server).await.map(|mut view| {
        view["restart_needed"] = json!(restart);
        view
    }))
}

#[derive(Deserialize)]
struct OpenPort {
    port: u16,
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    label: Option<String>,
}

async fn api_open_port(State(state): State<AppState>, headers: HeaderMap, Path((id, server)): Path<(String, String)>, Json(req): Json<OpenPort>) -> impl IntoResponse {
    if let Err(e) = require_cloud(&state, &headers).await { return e.into_response(); }
    let (s, _lock) = match hold_server(&id, &server, "a change of settings", true).await { Ok(h) => h, Err(e) => return e };
    let name = s.id.clone();
    let res = aside(move || {
        in_own_network(&s)?;
        let label: String = req.label.unwrap_or_default().chars().filter(|c| !c.is_control()).take(40).collect();
        let protocol = req.protocol.unwrap_or_else(|| "tcp".into());
        timely_core::nat::add_cloud_rule(&s.id, &s.ip, req.port, &protocol, label.trim(), cloud::load().ports)
    }).await;
    state.tasks.record_instant("cloud-port-open", &name, &res.as_ref().map(|_| ()).map_err(Clone::clone)).await;
    cloud_answer(res.map(|r| port_view(&r)))
}

async fn api_close_port(State(state): State<AppState>, headers: HeaderMap, Path((id, server, port)): Path<(String, String, String)>) -> impl IntoResponse {
    if let Err(e) = require_cloud(&state, &headers).await { return e.into_response(); }
    let (s, _lock) = match hold_server(&id, &server, "a change of settings", true).await { Ok(h) => h, Err(e) => return e };
    let name = s.id.clone();
    let res = aside(move || timely_core::nat::remove_cloud_rule(&s.id, &port)).await;
    state.tasks.record_instant("cloud-port-close", &name, &res).await;
    cloud_answer(res)
}

const NOT_RUNNING: &str = "The server is switched off. Start it first";

async fn is_running(name: &str) -> bool {
    let name = name.to_string();
    aside(move || Ok(timely_core::lxc::is_ct_running_live(&name))).await.unwrap_or(false)
}

#[derive(Deserialize)]
struct NewPassword {
    password: String,
}

async fn api_server_password(State(state): State<AppState>, headers: HeaderMap, Path((id, server)): Path<(String, String)>, Json(req): Json<NewPassword>) -> impl IntoResponse {
    if let Err(e) = require_cloud(&state, &headers).await { return e.into_response(); }
    let (s, _lock) = match hold_server(&id, &server, "a change of settings", true).await { Ok(h) => h, Err(e) => return e };
    let res = if is_running(&s.id).await { timely_core::cloud_server::set_password(&s.id, &req.password).await } else { Err(NOT_RUNNING.into()) };
    state.tasks.record_instant("cloud-password", &s.id, &res).await;
    cloud_answer(res)
}

#[derive(Deserialize)]
struct NewKeys {
    keys: Vec<String>,
}

async fn api_server_keys(State(state): State<AppState>, headers: HeaderMap, Path((id, server)): Path<(String, String)>, Json(req): Json<NewKeys>) -> impl IntoResponse {
    if let Err(e) = require_cloud(&state, &headers).await { return e.into_response(); }
    let (s, _lock) = match hold_server(&id, &server, "a change of settings", true).await { Ok(h) => h, Err(e) => return e };
    let res = if is_running(&s.id).await { timely_core::cloud_server::set_ssh_keys(&s.id, &req.keys).await } else { Err(NOT_RUNNING.into()) };
    state.tasks.record_instant("cloud-ssh-keys", &s.id, &res).await;
    cloud_answer(res)
}

fn require_replaceable(storage: &str) -> Result<(), String> {
    if timely_core::cloud_server::can_replace(storage) { Ok(()) } else { Err("This is not possible for servers on a ZFS storage yet".into()) }
}

#[derive(Deserialize)]
struct Reinstall {
    image: String,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    ssh_key: Option<String>,
}

async fn api_reinstall_server(State(state): State<AppState>, headers: HeaderMap, Path((id, server)): Path<(String, String)>, Json(req): Json<Reinstall>) -> impl IntoResponse {
    if let Err(e) = require_cloud(&state, &headers).await { return e.into_response(); }
    let all = cloud::load();
    let checked = cloud::check_login(req.password.as_deref(), req.ssh_key.as_deref())
        .and_then(|()| if all.images.contains(&req.image) { Ok(()) } else { Err(format!("The image '{}' is not offered", req.image)) })
        .and_then(|()| require_replaceable(&all.storage));
    if let Err(e) = checked { return cloud_answer::<()>(Err(e)); }
    let (s, lock) = match hold_server(&id, &server, "a new installation", false).await { Ok(h) => h, Err(e) => return e };
    let (job, net) = (create_job_new(), all.customer(&id).ok().and_then(|c| c.net));
    let (stage_of, name, image) = (job.clone(), s.id.clone(), req.image.clone());
    start_cloud_job(&state, job.clone(), "cloud-reinstall", s.id.clone(), lock, async move {
        aside(move || {
            let size = guest_sizes().into_iter().find(|g| g.guest == GuestRef::Ct(s.id.clone(), timely_core::lxc::ct_id(&s.id))).ok_or_else(|| format!("Server '{}' not found", s.id))?;
            let want = cloud::NewServer {
                kind: None, request_id: None, label: s.label.clone(), image: req.image, cores: size.cores, memory_mb: size.memory_mb, disk_gb: size.disk_gb,
                password: req.password, ssh_key: req.ssh_key,
            };
            timely_core::cloud_server::reinstall(&s, net, &all.storage, &want, &|stage| create_job_stage(&stage_of, stage))
        }).await?;
        cloud::edit_server(&id, &name, |s| { s.image = image; Ok(()) })?;
        Ok("New system installed".into())
    });
    accepted(&server, &job)
}

fn backup_view(b: &cloud::Backup) -> serde_json::Value {
    json!({ "id": b.id, "made_at": b.made_at, "size_bytes": b.size_bytes, "kind": if b.nightly { "nightly" } else { "manual" }, "image": b.image })
}

async fn api_server_backups(State(state): State<AppState>, headers: HeaderMap, Path((id, server)): Path<(String, String)>) -> impl IntoResponse {
    if let Err(e) = require_cloud(&state, &headers).await { return e.into_response(); }
    cloud_answer(server_of(&id, &server).map(|(_, s, _)| timely_core::cloud_server::backups(&s).iter().map(backup_view).collect::<Vec<_>>()))
}

async fn api_back_up_server(State(state): State<AppState>, headers: HeaderMap, Path((id, server)): Path<(String, String)>) -> impl IntoResponse {
    if let Err(e) = require_cloud(&state, &headers).await { return e.into_response(); }
    let storage = cloud::load().storage;
    if let Err(e) = require_replaceable(&storage) { return cloud_answer::<()>(Err(e)); }
    let (s, lock) = match hold_server(&id, &server, "a backup", false).await { Ok(h) => h, Err(e) => return e };
    if timely_core::cloud_server::backups(&s).iter().filter(|b| !b.nightly).count() >= timely_core::cloud_server::MANUAL_MAX {
        return cloud_answer::<()>(Err(format!("A server can have {} backups of its own. Delete one first", timely_core::cloud_server::MANUAL_MAX)));
    }
    let job = create_job_new();
    create_job_stage(&job, "backing up");
    start_cloud_job(&state, job.clone(), "ct-backup", s.id.clone(), lock, async move {
        timely_core::cloud_server::back_up(&id, &s, &storage, false).await.map(|b| format!("Backup {}", b.file))
    });
    accepted(&server, &job)
}

async fn api_nightly_backups(State(state): State<AppState>, headers: HeaderMap, Path((id, server)): Path<(String, String)>, Json(req): Json<Switch>) -> impl IntoResponse {
    if let Err(e) = require_cloud(&state, &headers).await { return e.into_response(); }
    let res = own_server(&id, &server).and_then(|s| {
        if req.on { require_replaceable(&cloud::load().storage)?; }
        timely_core::cloud_server::set_nightly(&id, &s.id, req.on)
    });
    state.tasks.record_instant("cloud-nightly", &server, &res).await;
    cloud_answer(res.map(|()| json!({ "on": req.on })))
}

#[derive(Deserialize)]
struct Switch {
    on: bool,
}

async fn api_delete_server_backup(State(state): State<AppState>, headers: HeaderMap, Path((id, server, backup)): Path<(String, String, String)>) -> impl IntoResponse {
    if let Err(e) = require_cloud(&state, &headers).await { return e.into_response(); }
    let (s, _lock) = match hold_server(&id, &server, "the removal of a backup", false).await { Ok(h) => h, Err(e) => return e };
    let name = s.id.clone();
    let res = aside(move || timely_core::cloud_server::delete_backup(&id, &s.id, &backup)).await;
    state.tasks.record_instant("cloud-backup-delete", &name, &res).await;
    cloud_answer(res)
}

async fn api_restore_server(State(state): State<AppState>, headers: HeaderMap, Path((id, server, backup)): Path<(String, String, String)>) -> impl IntoResponse {
    if let Err(e) = require_cloud(&state, &headers).await { return e.into_response(); }
    let (s, lock) = match hold_server(&id, &server, "a restore", false).await { Ok(h) => h, Err(e) => return e };
    let Some(b) = timely_core::cloud_server::backups(&s).into_iter().find(|b| b.id == backup) else {
        return cloud_answer::<()>(Err(format!("Backup '{backup}' not found")));
    };
    let job = create_job_new();
    create_job_stage(&job, "restoring");
    start_cloud_job(&state, job.clone(), "ct-restore", s.id.clone(), lock, async move {
        let (name, image, file) = (s.id.clone(), b.image.clone(), b.file.clone());
        aside(move || timely_core::cloud_server::restore(&s, &b)).await?;
        cloud::edit_server(&id, &name, |s| { s.image = image; Ok(()) })?;
        Ok(format!("Restored {file}"))
    });
    accepted(&server, &job)
}

/// One after the other, so that a small host is not busy with nothing else.
async fn cloud_nightly_backups(tasks: TaskStore) {
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        let due = aside(|| Ok(timely_core::cloud_server::due_tonight())).await.unwrap_or_default();
        for (customer, server) in due {
            // Busy: in the next round.
            let Ok((s, lock)) = hold_server(&customer, &server.id, "a backup", false).await else { continue };
            timely_core::cloud_server::tried_tonight(&customer, &s.id);
            let tid = tasks.start_as("ct-backup", &s.id, "timely-cloud").await;
            let storage = cloud::load().storage;
            let res = match require_replaceable(&storage) {
                Ok(()) => timely_core::cloud_server::back_up(&customer, &s, &storage, true).await,
                Err(e) => Err(e),
            };
            drop(lock);
            tasks.finish(&tid, res.is_ok(), res.map_or_else(|e| e, |b| format!("Backup {}", b.file))).await;
        }
    }
}

#[derive(Deserialize)]
struct Setup {
    script: String,
}

/// Servers in which a script runs.
static SETTING_UP: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

struct SettingUp(String);

impl SettingUp {
    fn new(server: &str) -> Option<Self> {
        let mut all = SETTING_UP.lock().unwrap_or_else(|e| e.into_inner());
        if all.iter().any(|s| s == server) {
            return None;
        }
        all.push(server.to_string());
        Some(Self(server.to_string()))
    }
}

impl Drop for SettingUp {
    fn drop(&mut self) {
        SETTING_UP.lock().unwrap_or_else(|e| e.into_inner()).retain(|s| *s != self.0);
    }
}

/// The customer could do the same in the console. The server is not locked:
/// ports, keys and size can be changed while something is being installed.
async fn api_set_up_server(State(state): State<AppState>, headers: HeaderMap, Path((id, server)): Path<(String, String)>, Json(req): Json<Setup>) -> impl IntoResponse {
    if let Err(e) = require_cloud(&state, &headers).await { return e.into_response(); }
    if let Err(e) = timely_core::cloud_server::check_script(&req.script) { return cloud_answer::<()>(Err(e)); }
    let (s, lock) = match hold_server(&id, &server, "a change of settings", true).await { Ok(h) => h, Err(e) => return e };
    drop(lock);
    if !is_running(&s.id).await {
        return cloud_answer::<()>(Err(NOT_RUNNING.into()));
    }
    let Some(mark) = SettingUp::new(&s.id) else { return conflict("Another script is running in this server".into()) };
    let (job, log) = (create_job_new(), Arc::default());
    create_job_stage(&job, "setting up");
    if let Some(j) = CREATE_JOBS.lock().unwrap().get_mut(&job) {
        j.log = Some(Arc::clone(&log));
    }
    start_cloud_job(&state, job.clone(), "cloud-setup", s.id.clone(), None, async move {
        let _mark = mark;
        timely_core::cloud_server::set_up(&s.id, &req.script, log).await.map(|()| "Setup finished".into())
    });
    accepted(&server, &job)
}

struct ConsoleTicket {
    customer: String,
    server: String,
    /// The key the web panel had then.
    key: String,
    made: std::time::Instant,
}

static CONSOLE_TICKETS: std::sync::Mutex<Option<HashMap<String, ConsoleTicket>>> = std::sync::Mutex::new(None);
const TICKET_LIFE: std::time::Duration = std::time::Duration::from_secs(30);

async fn api_console_ticket(State(state): State<AppState>, headers: HeaderMap, Path((id, server)): Path<(String, String)>) -> impl IntoResponse {
    if let Err(e) = require_cloud(&state, &headers).await { return e.into_response(); }
    let s = match own_server(&id, &server) { Ok(s) => s, Err(e) => return cloud_answer::<()>(Err(e)) };
    let Some(key) = cloud::key_mark() else { return cloud_answer::<()>(Err("Timely Cloud is switched off".into())) };
    if !is_running(&s.id).await {
        return cloud_answer::<()>(Err(NOT_RUNNING.into()));
    }
    let ticket = timely_core::auth::random_hex(32);
    {
        let mut all = CONSOLE_TICKETS.lock().unwrap_or_else(|e| e.into_inner());
        let all = all.get_or_insert_with(HashMap::new);
        all.retain(|_, t| t.made.elapsed() < TICKET_LIFE);
        if all.len() >= 500 {
            return conflict("Too many consoles are being opened. Try again in a moment".into());
        }
        all.insert(ticket.clone(), ConsoleTicket { customer: id, server: s.id, key, made: std::time::Instant::now() });
    }
    cloud_answer(Ok(json!({ "ticket": ticket })))
}

#[derive(Deserialize)]
struct TicketQuery {
    #[serde(default)]
    ticket: String,
}

/// The ticket is all that is asked for: a browser cannot send the key, and must
/// not have it.
async fn ws_cloud_console(Query(q): Query<TicketQuery>, ws: WebSocketUpgrade) -> impl IntoResponse {
    let ticket = CONSOLE_TICKETS.lock().unwrap_or_else(|e| e.into_inner()).as_mut().and_then(|all| all.remove(&q.ticket)).filter(|t| t.made.elapsed() < TICKET_LIFE);
    let Some(ticket) = ticket.filter(may_use_console) else {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "This ticket does not work any more" }))).into_response();
    };
    ws.max_message_size(256 * 1024).on_upgrade(move |socket| cloud_console(socket, ticket)).into_response()
}

fn may_use_console(t: &ConsoleTicket) -> bool {
    cloud::key_mark().as_ref() == Some(&t.key) && own_server(&t.customer, &t.server).is_ok()
}

/// Consoles that are open, for each server.
static CONSOLES_OPEN: std::sync::Mutex<Option<HashMap<String, usize>>> = std::sync::Mutex::new(None);

struct OpenConsole(String);

impl OpenConsole {
    fn new(server: &str) -> Option<Self> {
        let mut all = CONSOLES_OPEN.lock().unwrap_or_else(|e| e.into_inner());
        let n = all.get_or_insert_with(HashMap::new).entry(server.to_string()).or_insert(0);
        (*n < 5).then(|| *n += 1).map(|()| Self(server.to_string()))
    }
}

impl Drop for OpenConsole {
    fn drop(&mut self) {
        if let Some(all) = CONSOLES_OPEN.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
            if let Some(n) = all.get_mut(&self.0) {
                *n -= 1;
                if *n == 0 {
                    all.remove(&self.0);
                }
            }
        }
    }
}

async fn cloud_console(ws: WebSocket, ticket: ConsoleTicket) {
    let (mut to, mut from) = ws.split();
    let opened = OpenConsole::new(&ticket.server).ok_or_else(|| "Five consoles of this server are open already".to_string());
    let (_open, term) = match opened.and_then(|o| timely_core::cloud_server::Terminal::open(&ticket.server).map(|t| (o, t))) {
        Ok(x) => x,
        Err(e) => {
            let _ = to.send(Message::Binary(format!("{e}\r\n").into_bytes().into())).await;
            let _ = to.close().await;
            return;
        }
    };
    let show = async {
        let mut buf = vec![0u8; 16 * 1024];
        let mut alive = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            let message = tokio::select! {
                n = term.read(&mut buf) => if n == 0 { break } else { Message::Binary(buf[..n].to_vec().into()) },
                // Notices a browser that is gone.
                _ = alive.tick() => Message::Ping(Vec::new().into()),
            };
            if to.send(message).await.is_err() {
                break;
            }
        }
    };
    let type_in = async {
        while let Some(Ok(message)) = from.next().await {
            match message {
                Message::Binary(data) => if !term.write(&data).await { break },
                Message::Text(text) => if let Ok(size) = serde_json::from_str::<TerminalSize>(&text) { term.resize(size.cols, size.rows) },
                Message::Close(_) => break,
                _ => {}
            }
        }
    };
    let allowed = async {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            if !may_use_console(&ticket) {
                break;
            }
        }
    };
    tokio::select! { _ = show => {}, _ = type_in => {}, _ = allowed => {} }
    term.end().await;
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), to.close()).await;
}

#[derive(Deserialize)]
struct TerminalSize {
    cols: u16,
    rows: u16,
}

/// `customer` empty: take it back.
#[derive(Deserialize)]
struct GiveGuest {
    customer: String,
    kind: String,
    id: String,
}

async fn api_give_guest(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<GiveGuest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let target = format!("{}:{}->{}", req.kind, req.id, req.customer);
    let res = aside(move || {
        let is = |g: &GuestRef| match g {
            GuestRef::Vm(id) => req.kind == "vm" && id.to_string() == req.id,
            GuestRef::Ct(name, _) => req.kind == "ct" && *name == req.id,
        };
        if req.customer.is_empty() {
            let guest = if req.kind == "vm" { GuestRef::Vm(req.id.parse().map_err(|_| "Invalid ID")?) } else { GuestRef::Ct(req.id.clone(), None) };
            return cloud::take_back(&guest);
        }
        let all = guest_sizes();
        let size = all.iter().find(|s| is(&s.guest)).ok_or_else(|| format!("Guest '{}' not found", req.id))?;
        cloud::give(&req.customer, size)
    }).await;
    state.tasks.record_instant("cloud-guest", &target, &res).await;
    cloud_answer(res)
}

#[derive(Deserialize, Default)]
struct RemoveQuery {
    /// Remove the guest although it runs.
    #[serde(default)]
    force: Option<String>,
}

impl RemoveQuery {
    fn refuses(&self, name: &str, running: bool) -> Result<(), String> {
        if running && !matches!(self.force.as_deref(), Some("1" | "true")) {
            return Err(format!("{name} is running. Stop it first, or remove it with force=1"));
        }
        Ok(())
    }
}

async fn api_delete_vm(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<u32>, Query(q): Query<RemoveQuery>) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Allocate").await {
        return e.into_response();
    }
    let vm_guest = list_vms().ok().and_then(|vms| vms.into_iter().find(|v| v.config.id == id))
        .map(|v| (v.config.name.clone(), v.guest_ips.iter().find(|i| i.split('.').count() == 4).cloned().unwrap_or_default()));
    let running = timely_core::kvm::read_running_pid(id).is_some();
    let res = q.refuses(&format!("VM {id}"), running).and_then(|()| delete_vm(id));
    if res.is_ok() {
        if let Some((name, ip)) = vm_guest {
            let _ = tokio::task::spawn_blocking(move || timely_core::nat::delete_rules_for_guest(&name, &ip)).await;
        }
        let _ = tokio::task::spawn_blocking(move || timely_core::forget::guest(&GuestRef::Vm(id))).await;
    }
    state.tasks.record_instant("vm-delete", &format!("vm-{id}"), &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_snaps(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<u32>) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Audit").await { return e.into_response(); }
    match list_snapshots(id) {
        Ok(snaps) => Json(json!({ "data": snaps })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_create_snap(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<u32>, Json(req): Json<SnapshotRequest>) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Snapshot").await {
        return e.into_response();
    }
    let want_ram = req.include_ram.unwrap_or(true);
    let desc = req.description.unwrap_or_default();
    let mut actual_ram = false;
    let res = match sanitize_tag(&req.name) {
        Ok(clean) => {
            let running = get_vm_config(id).ok().and_then(|_| list_vms().ok()).map(|v| v.iter().any(|x| x.config.id == id && x.status == "running")).unwrap_or(false);
            let r = if running {
                match qmp_live_snapshot_opts(id, &clean, want_ram).await {
                    Ok(_) => {
                        actual_ram = want_ram;
                        Ok(())
                    }
                    Err(e) => Err(format!("Live snapshot failed on running VM {id}: {e}")),
                }
            } else {
                create_snapshot(id, &clean)
            };
            if r.is_ok() {
                record_snapshot_meta(id, &clean, &desc, actual_ram);
            }
            r
        }
        Err(e) => Err(e),
    };
    state.tasks.record_instant("snapshot-create", &format!("vm-{id}@{}", req.name), &res).await;
    match res {
        Ok(()) => (StatusCode::CREATED, Json(json!({ "ok": true }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_rollback_snap(State(state): State<AppState>, headers: HeaderMap, Path((id, name)): Path<(u32, String)>) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Snapshot").await {
        return e.into_response();
    }
    let res = match qmp_live_rollback(id, &name).await {
        Ok(_) => Ok(()),
        Err(_) => rollback_snapshot(id, &name),
    };
    state.tasks.record_instant("snapshot-rollback", &format!("vm-{id}@{name}"), &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_snap(State(state): State<AppState>, headers: HeaderMap, Path((id, name)): Path<(u32, String)>) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Snapshot").await {
        return e.into_response();
    }
    let running = list_vms()
        .ok()
        .map(|v| v.iter().any(|x| x.config.id == id && matches!(x.status.as_str(), "running" | "paused")))
        .unwrap_or(false);
    let res = if running {
        qmp_live_delete_snapshot(id, &name).await
    } else {
        delete_snapshot(id, &name)
    };
    state.tasks.record_instant("snapshot-delete", &format!("vm-{id}@{name}"), &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_backups(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !can_access_storage(&info, q.storage.as_deref(), false) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /storage/{}", q.storage.as_deref().unwrap_or("local")) }))).into_response();
    }
    match list_backups_in(q.storage.as_deref()) {
        Ok(list) => Json(json!({ "data": list })).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_backup_vm(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
    Query(q): Query<BackupOptsQuery>,
) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Backup").await {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    if !can_access_storage(&info, q.storage.as_deref(), true) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /storage/{}", q.storage.as_deref().unwrap_or("local")) }))).into_response();
    }
    let mode = q.mode.unwrap_or_else(|| "snapshot".into());
    if !busy::is_known(&GuestRef::Vm(id)) {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": format!("VM {id} not found") }))).into_response();
    }
    let lock = match busy::begin(&GuestRef::Vm(id), timely_core::backup::backup_label(&mode)) {
        Ok(lock) => lock,
        Err(e) => return (StatusCode::CONFLICT, Json(json!({ "error": e }))).into_response(),
    };
    let tasks = state.tasks.clone();
    let tid = tasks.start("backup", &format!("vm-{id}")).await;
    let st = q.storage;
    let comp = q.compression.unwrap_or_else(|| "zstd".into());
    let tid_ret = tid.clone();
    let tid_h = tid.clone();
    let tasks_h = tasks.clone();
    let jh = tokio::spawn(async move {
        let _lock = lock;
        match async { encrypt_new_backup(st.as_deref(), create_vm_backup_opts(id, st.as_deref(), &comp, &mode).await?).await }.await {
            Ok(archive) => tasks.finish(&tid, true, format!("Created {archive} ({mode})")).await,
            Err(e) => tasks.finish(&tid, false, e).await,
        }
    });
    tasks_h.attach_abort_handle(&tid_h, jh.abort_handle()).await;
    (StatusCode::ACCEPTED, Json(json!({ "ok": true, "task_id": tid_ret }))).into_response()
}

async fn upload_failed(state: &AppState, action: &str, name: &str, err: UploadError) -> axum::response::Response {
    let code = match err {
        UploadError::Exists(_) => StatusCode::CONFLICT,
        UploadError::Interrupted(_) | UploadError::Refused(_) => StatusCode::BAD_REQUEST,
        UploadError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    let msg = err.to_string();
    state.tasks.record_instant(action, name, &Err(msg.clone())).await;
    (code, Json(json!({ "error": msg }))).into_response()
}

async fn api_upload_backup(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<StorageQuery>,
    mut multipart: Multipart,
) -> impl IntoResponse {
    let info = match require_write(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !can_access_storage(&info, q.storage.as_deref(), true) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /storage/{}", q.storage.as_deref().unwrap_or("local")) }))).into_response();
    }
    if let Err(e) = timely_core::storage_pools::require_mounted(q.storage.as_deref()) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
    }
    let dir = backups_dir_for(q.storage.as_deref());
    let _ = fs::create_dir_all(&dir);
    while let Ok(Some(field)) = multipart.next_field().await {
        let Some(fname) = field.file_name().map(String::from) else { continue };
        let Ok(clean) = sanitize_filename(&fname) else {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Invalid backup filename" }))).into_response();
        };
        if let Err(e) = store_upload(&dir, &clean, field).await {
            return upload_failed(&state, "backup-upload", &clean, e).await;
        }
        {
            let st = q.storage.clone();
            let nm = clean.clone();
            let _ = tokio::task::spawn_blocking(move || {
                write_checksum_sidecar_in(st.as_deref(), &nm)
            })
            .await;
        }
        state.tasks.record_instant("backup-upload", &clean, &Ok(())).await;
        return (StatusCode::CREATED, Json(json!({ "ok": true, "name": clean }))).into_response();
    }
    (StatusCode::BAD_REQUEST, Json(json!({ "error": "No backup file uploaded" }))).into_response()
}

async fn api_restore_backup(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<StorageQuery>,
    Path(name): Path<String>,
    opts: Option<Json<RestoreOptions>>,
) -> impl IntoResponse {
    let info = match require_pve_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let tid = state.tasks.start("restore", &name).await;
    let mut ropts = opts.map(|Json(o)| o).unwrap_or_default();
    ropts.trusted = info.is_admin();
    match restore_backup_opts_ext(q.storage.as_deref(), &name, ropts).await {
        Ok((msg, vmid)) => {
            state.tasks.finish(&tid, true, msg.clone()).await;
            Json(json!({ "ok": true, "message": msg, "vmid": vmid, "task_id": tid })).into_response()
        }
        Err(e) => {
            state.tasks.finish(&tid, false, e.clone()).await;
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response()
        }
    }
}

async fn api_delete_backup(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>, Path(name): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_pve_admin(&state, &headers).await { return e.into_response(); }
    match delete_backup_in(q.storage.as_deref(), &name) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_protect_backup(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<StorageQuery>,
    Path(name): Path<String>,
    Json(req): Json<BackupProtectRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_pve_admin(&state, &headers).await { return e.into_response(); }
    match set_backup_protection_in(q.storage.as_deref(), &name, req.protected, req.notes) {
        Ok(entry) => Json(json!({ "ok": true, "data": entry })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_cts(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = tokio::task::spawn_blocking(list_containers).await;
    match res {
        Ok(Ok(cts)) => {
            let filtered: Vec<_> = if info.is_pve_admin() || info.role == "PVEAuditor" {
                cts
            } else {
                cts.into_iter().filter(|c| can_access_object(&info, &format!("/cts/{}", c.name), false)).collect()
            };
            Json(json!({ "data": filtered })).into_response()
        }
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": format!("list_containers task failed: {e}") }))).into_response(),
    }
}

async fn api_create_ct(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<CreateJobQuery>, Json(req): Json<CreateContainerRequest>) -> impl IntoResponse {
    if let Err(e) = require_pve_admin(&state, &headers).await { return e.into_response(); }
    let name = req.name.clone();
    if q.job.as_deref() == Some("1") {
        let job_id = create_job_new();
        let jid = job_id.clone();
        let tasks = state.tasks.clone();
        tokio::spawn(async move {
            let tid = tasks.start("ct-create", &name).await;
            let jid2 = jid.clone();
            let res = tokio::task::spawn_blocking(move || {
                create_container_staged(req, &|s| create_job_stage(&jid2, s))
            }).await.unwrap_or_else(|e| Err(format!("ct-create task panicked: {e}")));
            match res {
                Ok(()) => {
                    tasks.finish(&tid, true, created_text("container", &name, &GuestRef::Ct(name.clone(), None))).await;
                    create_job_finish(&jid, None, None);
                }
                Err(e) => {
                    tasks.finish(&tid, false, e.clone()).await;
                    create_job_finish(&jid, Some(e), None);
                }
            }
        });
        return (StatusCode::ACCEPTED, Json(json!({ "data": { "job_id": job_id } }))).into_response();
    }
    let tid = state.tasks.start("ct-create", &name).await;
    let res = tokio::task::spawn_blocking(move || create_container(req))
        .await
        .unwrap_or_else(|e| Err(format!("ct-create task panicked: {e}")));
    match res {
        Ok(()) => {
            state.tasks.finish(&tid, true, created_text("container", &name, &GuestRef::Ct(name.clone(), None))).await;
            (StatusCode::CREATED, Json(json!({ "ok": true }))).into_response()
        }
        Err(e) => {
            state.tasks.finish(&tid, false, e.clone()).await;
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response()
        }
    }
}

async fn api_update_ct(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<UpdateContainerRequest>,
) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, &format!("/cts/{name}"), "VM.Config.*").await { Ok(i) => i, Err(e) => return e.into_response() };
    if !info.is_admin() && (req.add_mount.is_some() || req.add_device.is_some() || req.hookscript.is_some()) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Administrator role required for host bind-mounts/devices/hookscripts" }))).into_response();
    }
    let res = update_container(&name, req);
    state.tasks.record_instant("ct-config", &name, &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_resize_ct(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>, Json(req): Json<ResizeCtRequest>) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/cts/{name}"), "VM.Config.*").await { return e.into_response(); }
    let name_c = name.clone();
    let sz = req.size_gb;
    let mode = req.mode.unwrap_or_else(|| "add".into());
    let vol = req.volume;
    let res = tokio::task::spawn_blocking(move || resize_ct_volume_opts(&name_c, vol.as_deref(), sz, &mode))
        .await
        .unwrap_or_else(|e| Err(format!("resize task panicked: {e}")));
    state.tasks.record_instant("ct-resize", &name, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct MoveStorageReq {
    storage: String,
    volume: Option<String>,
    delete_source: Option<bool>,
}

async fn api_move_ct_volume(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<MoveStorageReq>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/cts/{name}"), "VM.Config.*").await { return e.into_response(); }
    let name_c = name.clone();
    let st = req.storage.clone();
    let vol = req.volume.clone();
    let del = req.delete_source.unwrap_or(true);
    let res = tokio::task::spawn_blocking(move || move_ct_volume_opts(&name_c, vol.as_deref(), &st, del))
        .await
        .unwrap_or_else(|e| Err(format!("move-volume task panicked: {e}")));
    state.tasks.record_instant("ct-move-vol", &name, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_clone_ct(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>, Json(req): Json<CloneCtRequest>) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/cts/{name}"), "VM.Allocate").await { return e.into_response(); }
    let src_c = name.clone();
    let dst_c = req.name.clone();
    let tid = req.target_id;
    let tst = req.target_storage.clone();
    let res = tokio::task::spawn_blocking(move || clone_container_opts(&src_c, &dst_c, tid, tst.as_deref()))
        .await
        .unwrap_or_else(|e| Err(format!("ct-clone task panicked: {e}")))
        .map(|msg| format!("{msg}{}", timely_core::new_guest::take_notes(&GuestRef::Ct(req.name.clone(), None))));
    state.tasks.record_result("ct-clone", &format!("{name}->{}", req.name), &res).await;
    match res {
        Ok(msg) => (StatusCode::CREATED, Json(json!({ "ok": true, "message": msg }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_template_ct(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/cts/{name}"), "VM.Allocate").await { return e.into_response(); }
    let res = convert_ct_to_template(&name);
    state.tasks.record_instant("ct-template", &name, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_ct_action(State(state): State<AppState>, headers: HeaderMap, Path((name, action)): Path<(String, String)>, Query(q): Query<RemoveQuery>) -> impl IntoResponse {
    let need_priv = if action == "destroy" { "VM.Allocate" } else { "VM.PowerMgmt" };
    if let Err(e) = require_priv(&state, &headers, &format!("/cts/{name}"), need_priv).await {
        return e.into_response();
    }
    let ctid = timely_core::lxc::ct_id(&name);
    let guest = GuestRef::Ct(name.clone(), ctid);
    let ha = follow_in_ha(&guest, &action).await;
    let allowed = if action == "destroy" { q.refuses(&format!("CT {name}"), timely_core::lxc::is_ct_running_live(&name)) } else { Ok(()) };
    let res = allowed.and_then(|()| container_action(&name, &action));
    if action == "destroy" && res.is_ok() {
        let name = name.clone();
        let _ = tokio::task::spawn_blocking(move || timely_core::forget::guest(&GuestRef::Ct(name, ctid))).await;
    }
    let res = ha_note(&guest, &action, ha, res).await;
    state.tasks.record_result(&format!("ct-{action}"), &name, &res).await;
    match res {
        Ok(message) => Json(json!({ "ok": true, "message": message })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_isos(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let sp = format!("/storage/{}", q.storage.as_deref().unwrap_or("local"));
    if !info.is_pve_admin() && info.role != "PVEAuditor" && !can_access_object(&info, &sp, false) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for {sp}") }))).into_response();
    }
    match list_isos_in(q.storage.as_deref()) {
        Ok(isos) => Json(json!({ "data": isos })).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_download_iso(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>, Json(req): Json<DownloadIsoRequest>) -> impl IntoResponse {
    if let Err(e) = require_pve_admin(&state, &headers).await { return e.into_response(); }
    let fname = req.filename.clone();
    let tid = state.tasks.start("iso-download", &fname).await;
    match download_iso_in(q.storage.as_deref(), req).await {
        Ok(name) => { state.tasks.finish(&tid, true, format!("Downloaded {name}")).await; (StatusCode::CREATED, Json(json!({ "ok": true, "filename": name }))).into_response() }
        Err(e) => { state.tasks.finish(&tid, false, e.clone()).await; (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response() }
    }
}

async fn api_upload_iso(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>, mut multipart: Multipart) -> impl IntoResponse {
    let info = match require_write(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !can_access_storage(&info, q.storage.as_deref(), true) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /storage/{}", q.storage.as_deref().unwrap_or("local")) }))).into_response();
    }
    if let Err(e) = timely_core::storage_pools::require_mounted(q.storage.as_deref()) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
    }
    let dir = isos_dir_for(q.storage.as_deref());
    let _ = fs::create_dir_all(&dir);
    while let Ok(Some(field)) = multipart.next_field().await {
        if let Some(raw_name) = field.file_name().map(|s| s.to_string()) {
            let clean = match timely_core::storage::new_iso_filename(&raw_name) {
                Ok(n) => n,
                Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
            };
            if let Err(e) = store_checked_upload(&dir, &clean, field, timely_core::storage::require_iso_content).await {
                return upload_failed(&state, "iso-upload", &clean, e).await;
            }
            state.tasks.record_instant("iso-upload", &clean, &Ok(())).await;
            return (StatusCode::CREATED, Json(json!({ "ok": true, "filename": clean }))).into_response();
        }
    }
    (StatusCode::BAD_REQUEST, Json(json!({ "error": "No file field provided" }))).into_response()
}

async fn api_delete_iso(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>, Path(name): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_pve_admin(&state, &headers).await { return e.into_response(); }
    let res = delete_iso_in(q.storage.as_deref(), &name);
    state.tasks.record_instant("iso-delete", &name, &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct SaveSnippetReq {
    name: String,
    content: String,
}

async fn api_list_pool_volumes(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let sp = format!("/storage/{}", q.storage.as_deref().unwrap_or("local"));
    if !info.is_pve_admin() && info.role != "PVEAuditor" && !can_access_object(&info, &sp, false) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for {sp}") }))).into_response();
    }
    Json(json!({ "data": list_pool_volumes_in(q.storage.as_deref()) })).into_response()
}

async fn api_delete_orphan_volume(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>, Path(name): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_pve_admin(&state, &headers).await { return e.into_response(); }
    let res = delete_orphan_volume_in(q.storage.as_deref(), &name);
    state.tasks.record_instant("volume-delete", &name, &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_snippets(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let sp = format!("/storage/{}", q.storage.as_deref().unwrap_or("local"));
    if !info.is_pve_admin() && info.role != "PVEAuditor" && !can_access_object(&info, &sp, false) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for {sp}") }))).into_response();
    }
    Json(json!({ "data": list_snippets_in(q.storage.as_deref()) })).into_response()
}

async fn api_read_snippet(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>, Path(name): Path<String>) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let sp = format!("/storage/{}", q.storage.as_deref().unwrap_or("local"));
    if !info.is_pve_admin() && info.role != "PVEAuditor" && !can_access_object(&info, &sp, false) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for {sp}") }))).into_response();
    }
    match read_snippet_in(q.storage.as_deref(), &name) {
        Ok(content) => Json(json!({ "name": name, "content": content })).into_response(),
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_save_snippet(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>, Json(req): Json<SaveSnippetReq>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match save_snippet_in(q.storage.as_deref(), &req.name, &req.content) {
        Ok(()) => (StatusCode::CREATED, Json(json!({ "ok": true }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_snippet(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>, Path(name): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_snippet_in(q.storage.as_deref(), &name) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_get_cluster(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_host_audit(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    Json(json!({ "data": cluster_view_for(&info, load_cluster()) })).into_response()
}

async fn api_create_cluster(State(state): State<AppState>, headers: HeaderMap, Json(mut req): Json<CreateClusterRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    if req.endpoint.as_deref().unwrap_or("").trim().is_empty() {
        if let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()).map(str::trim).filter(|s| !s.is_empty()) {
            let host_only = host.strip_prefix('[').and_then(|s| s.split(']').next()).unwrap_or_else(|| host.split(':').next().unwrap_or(""));
            if !host_only.is_empty() && host_only != "localhost" && !host_only.starts_with("127.") && host_only != "::1" {
                let scheme = headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()).filter(|s| *s == "https" || *s == "http").unwrap_or("http");
                req.endpoint = Some(format!("{scheme}://{host}"));
            }
        }
    }
    match create_cluster(req) {
        Ok(c) => {
            refresh_peers_cache_now(Arc::clone(&state.peers_cache)).await;
            state.tasks.record_instant("cluster-create", &c.cluster_name, &Ok(())).await;
            (StatusCode::CREATED, Json(json!({ "data": c }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_join_cluster(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<JoinNodeRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let n = req.name.clone();
    // Reads the node's public key over SSH, which can take a few seconds.
    let res = if load_cluster().is_none() {
        join_existing_cluster(req).await
    } else {
        tokio::task::spawn_blocking(move || add_cluster_node(req))
            .await
            .unwrap_or_else(|e| Err(format!("cluster-join task failed: {e}")))
    };
    match res {
        Ok(c) => {
            refresh_peers_cache_now(Arc::clone(&state.peers_cache)).await;
            state.tasks.record_instant("cluster-join", &n, &Ok(())).await;
            Json(json!({ "data": c })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_remove_cluster_node(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match remove_cluster_node(&name) {
        Ok(c) => {
            refresh_peers_cache_now(Arc::clone(&state.peers_cache)).await;
            state.tasks.record_instant("cluster-remove", &name, &Ok(())).await;
            Json(json!({ "data": c })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_ha(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let mut list = list_ha_resources();
    if !can_audit_host(&info) {
        list.retain(|h| {
            let path = if h.resource_type == "ct" { format!("/cts/{}", h.ct_name) } else { format!("/vms/{}", h.vmid) };
            can_access_object(&info, &path, false)
        });
    }
    Json(json!({ "data": list })).into_response()
}

async fn api_upsert_ha(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<UpsertHaRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let vmid = req.vmid;
    match upsert_ha_resource(req) {
        Ok(list) => { state.tasks.record_instant("ha-policy", &format!("vm-{vmid}"), &Ok(())).await; Json(json!({ "data": list })).into_response() }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_ha(State(state): State<AppState>, headers: HeaderMap, Path(vmid): Path<u32>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_ha_resource(vmid) {
        Ok(list) => Json(json!({ "data": list })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_get_ha_watchdog(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({
        "data": get_watchdog_cfg(),
        "device_present": std::path::Path::new("/dev/watchdog").exists(),
    }))
    .into_response()
}

async fn api_save_ha_watchdog(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<HaWatchdogConfig>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = save_watchdog_cfg(req);
    state.tasks.record_instant("ha-watchdog", "watchdog", &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(saved) => Json(json!({ "data": saved })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_fw(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let mut list = list_rules();
    if !can_audit_host(&info) {
        list.retain(|r| can_see_scope(&info, &r.scope));
    }
    Json(json!({ "data": list })).into_response()
}

fn fw_iface_matches_scope(scope: &str, iface: Option<&str>) -> bool {
    let Some(ifc) = iface.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    if let Some(id) = scope.strip_prefix("vm:") {
        return ifc.starts_with(&format!("tap{id}i"));
    }
    if let Some(ct) = scope.strip_prefix("ct:") {
        if ifc.starts_with(&format!("veth{ct}i")) {
            return true;
        }
        if let Ok(cts) = list_containers() {
            if let Some(c) = cts.into_iter().find(|c| c.name == ct) {
                return ifc.starts_with(&format!("veth{}i", c.ctid));
            }
        }
        return false;
    }
    true
}

async fn api_add_fw(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<AddFirewallRuleRequest>) -> impl IntoResponse {
    let sc = req.scope.as_deref().unwrap_or("datacenter").to_string();
    let info = if let Some(id) = sc.strip_prefix("vm:") {
        match require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Config.*").await { Ok(i) => i, Err(e) => return e.into_response() }
    } else if let Some(ct) = sc.strip_prefix("ct:") {
        match require_priv(&state, &headers, &format!("/cts/{ct}"), "VM.Config.*").await { Ok(i) => i, Err(e) => return e.into_response() }
    } else {
        match require_pve_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() }
    };
    if !info.is_pve_admin() && !fw_iface_matches_scope(&sc, req.iface.as_deref()) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("Interface does not belong to {sc}") }))).into_response();
    }
    match add_rule(req) {
        Ok(rules) => { state.tasks.record_instant("firewall-add", &sc, &Ok(())).await; (StatusCode::CREATED, Json(json!({ "data": rules }))).into_response() }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_update_fw(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
    Json(req): Json<UpdateFirewallRuleRequest>,
) -> impl IntoResponse {
    let existing_scope = get_rule_scope(id).unwrap_or_else(|| "datacenter".into());
    let req_scope = req.scope.as_deref().unwrap_or(&existing_scope);
    let info = if let Some(vid) = existing_scope.strip_prefix("vm:") {
        let i = match require_priv(&state, &headers, &format!("/vms/{vid}"), "VM.Config.*").await { Ok(i) => i, Err(e) => return e.into_response() };
        if req_scope != existing_scope && !i.is_pve_admin() {
            return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for firewall rule #{id}") }))).into_response();
        }
        i
    } else if let Some(ct) = existing_scope.strip_prefix("ct:") {
        let i = match require_priv(&state, &headers, &format!("/cts/{ct}"), "VM.Config.*").await { Ok(i) => i, Err(e) => return e.into_response() };
        if req_scope != existing_scope && !i.is_pve_admin() {
            return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for firewall rule #{id}") }))).into_response();
        }
        i
    } else {
        match require_pve_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() }
    };
    if !info.is_pve_admin() && !fw_iface_matches_scope(req_scope, req.iface.as_deref()) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("Interface does not belong to {req_scope}") }))).into_response();
    }
    match update_rule(id, req) {
        Ok(rules) => Json(json!({ "data": rules })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_fw(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<u32>) -> impl IntoResponse {
    let existing_scope = get_rule_scope(id).unwrap_or_else(|| "datacenter".into());
    if let Some(vid) = existing_scope.strip_prefix("vm:") {
        if let Err(e) = require_priv(&state, &headers, &format!("/vms/{vid}"), "VM.Config.*").await { return e.into_response(); }
    } else if let Some(ct) = existing_scope.strip_prefix("ct:") {
        if let Err(e) = require_priv(&state, &headers, &format!("/cts/{ct}"), "VM.Config.*").await { return e.into_response(); }
    } else if let Err(e) = require_pve_admin(&state, &headers).await {
        return e.into_response();
    }
    match delete_rule(id) {
        Ok(rules) => Json(json!({ "data": rules })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_apply_fw(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_pve_admin(&state, &headers).await { return e.into_response(); }
    let res = apply_nftables();
    state.tasks.record_instant("firewall-apply", "nftables", &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct GuestFwScopeQuery {
    scope: String,
}

async fn api_get_guest_fw_options(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<GuestFwScopeQuery>,
) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !can_audit_host(&info) && !can_see_scope(&info, &q.scope) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for {}", q.scope) }))).into_response();
    }
    Json(json!({ "data": get_guest_fw_options(&q.scope) })).into_response()
}

async fn api_save_guest_fw_options(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<GuestFwScopeQuery>,
    Json(req): Json<GuestFwOptions>,
) -> impl IntoResponse {
    let info = if let Some(id) = q.scope.strip_prefix("vm:") {
        match require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Config.*").await { Ok(i) => i, Err(e) => return e.into_response() }
    } else if let Some(ct) = q.scope.strip_prefix("ct:") {
        match require_priv(&state, &headers, &format!("/cts/{ct}"), "VM.Config.*").await { Ok(i) => i, Err(e) => return e.into_response() }
    } else {
        match require_pve_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() }
    };
    match save_guest_fw_options(&q.scope, req) {
        Ok(opts) => {
            if info.is_pve_admin() {
                let _ = apply_nftables();
            }
            state.tasks.record_instant("firewall-guest-opts", &q.scope, &Ok(())).await;
            Json(json!({ "data": opts })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_history(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HistoryQuery>,
) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    let range = q.range.as_deref().unwrap_or("hour");
    Json(json!({ "data": load_history_range(range) })).into_response()
}

async fn api_list_network(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_interfaces(), "pending_diff": get_network_pending_diff() })).into_response()
}

async fn api_revert_network(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match revert_network_pending() {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_add_bridge(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<CreateBridgeRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let name = req.name.clone();
    let res = add_bridge(req);
    state.tasks.record_instant("network-bridge", &name, &res).await;
    match res {
        Ok(()) => (StatusCode::CREATED, Json(json!({ "ok": true }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_apply_network(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = tokio::task::spawn_blocking(apply_network)
        .await
        .unwrap_or_else(|e| Err(format!("network-apply task failed: {e}")));
    let tid = state.tasks.start("network-apply", "ifreload").await;
    let note = match &res {
        Ok(lost) if lost.is_empty() => "Network configuration applied".to_string(),
        Ok(lost) => format!("Network configuration applied. These guests have no network, their bridge is gone: {}", lost.join(", ")),
        Err(e) => e.clone(),
    };
    state.tasks.finish(&tid, res.is_ok(), note.clone()).await;
    match res {
        Ok(lost) => Json(json!({ "ok": true, "message": note, "guests_without_network": lost })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct CloudInitRequest {
    #[serde(flatten)]
    settings: CloudInitConfig,
    #[serde(default)]
    remove_password: bool,
}

async fn api_vm_cloudinit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
    Json(req): Json<CloudInitRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Config.*").await {
        return e.into_response();
    }
    let res = update_cloudinit(id, req.settings, req.remove_password);
    let mut live_reloaded = false;
    if let Ok(ref path) = res {
        if let Ok(hmp) = qmp_monitor_command(id, &format!("change cloudinit0 \"{path}\"")).await {
            let low = hmp.to_ascii_lowercase();
            if !low.contains("error") && !low.contains("could not") && !low.contains("not found") && !low.contains("failed") {
                live_reloaded = true;
            }
        }
    }
    state
        .tasks
        .record_instant("vm-cloudinit", &format!("vm/{id}"), &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(path) => Json(json!({ "ok": true, "iso": path, "live_reloaded": live_reloaded })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_schedules(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let mut list = list_schedules();
    if !can_audit_host(&info) {
        list.retain(|s| can_see_schedule(&info, s));
    }
    Json(json!({ "data": list })).into_response()
}

async fn api_add_schedule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AddScheduleRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_pve_admin(&state, &headers).await { return e.into_response(); }
    match add_schedule(req) {
        Ok(item) => {
            state.tasks.record_instant("backup-schedule-add", &format!("sched/{}", item.id), &Ok(())).await;
            (StatusCode::CREATED, Json(json!({ "data": item }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_schedule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u64>,
) -> impl IntoResponse {
    if let Err(e) = require_pve_admin(&state, &headers).await { return e.into_response(); }
    match delete_schedule(id) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_run_schedule_now(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u64>,
) -> impl IntoResponse {
    let info = match require_pve_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let tid = state.tasks.start("backup-schedule-run", &format!("sched/{id}")).await;
    match run_schedule_now(id).await {
        Ok(msg) => {
            record_audit(&info.username, "backup-schedule-run", &format!("sched/{id}"), true, &msg);
            state.tasks.finish(&tid, true, msg.clone()).await;
            Json(json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => {
            record_audit(&info.username, "backup-schedule-run", &format!("sched/{id}"), false, &e);
            state.tasks.finish(&tid, false, e.clone()).await;
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response()
        }
    }
}

async fn api_list_roles(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_roles() })).into_response()
}

async fn api_list_users(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let users: Vec<_> = if info.is_pve_admin() || info.role == "PVEAuditor" {
        list_users()
    } else {
        list_users().into_iter().filter(|u| u.username == info.username).collect()
    };
    Json(json!({ "data": users })).into_response()
}

async fn api_create_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateUserRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match create_user(req) {
        Ok((user, totp_secret, recovery_codes)) => {
            state.tasks.record_instant("user-create", &user.username, &Ok(())).await;
            (StatusCode::CREATED, Json(json!({ "data": user, "totp_secret": totp_secret, "recovery_codes": recovery_codes }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_update_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(username): Path<String>,
    Json(req): Json<UpdateUserRequest>,
) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let is_self_update = !info.external
        && info.token_id.is_none()
        && info.role != "PVEAuditor"
        && info.username == username
        && req.role.is_none()
        && req.enabled.is_none()
        && req.enable_totp != Some(false);
    if !info.is_admin() && !is_self_update {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "Administrator role required" }))).into_response();
    }
    if !info.is_admin() && (req.password.as_deref().is_some_and(|p| !p.is_empty()) || req.enable_totp.is_some()) {
        let cur = req.current_password.as_deref().unwrap_or("");
        if cur.is_empty() || !timely_core::auth::verify_local_user_password(&username, cur) {
            return (StatusCode::FORBIDDEN, Json(json!({ "error": "Current password verification required for self-update" }))).into_response();
        }
    }
    let revoke_target = req.enabled == Some(false) || req.password.as_deref().map(|p| !p.is_empty()).unwrap_or(false) || req.role.is_some();
    match update_user(&username, req) {
        Ok((user, totp_secret, recovery_codes)) => {
            if revoke_target {
                state.auth.revoke_user_sessions(&username).await;
            }
            state.tasks.record_instant("user-update", &user.username, &Ok(())).await;
            Json(json!({ "data": user, "totp_secret": totp_secret, "recovery_codes": recovery_codes })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_user(&username) {
        Ok(()) => {
            state.auth.revoke_user_sessions(&username).await;
            Json(json!({ "ok": true })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_acls(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let list = if can_audit_host(&info) { list_acls() } else { matching_user_acls(&info) };
    Json(json!({ "data": list })).into_response()
}

async fn api_add_acl(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AddAclRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match add_acl(req) {
        Ok(list) => (StatusCode::CREATED, Json(json!({ "data": list }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_acl(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u64>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_acl(id) {
        Ok(list) => Json(json!({ "data": list })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_tokens(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let toks: Vec<_> = if info.is_pve_admin() || info.role == "PVEAuditor" {
        list_tokens()
    } else {
        list_tokens().into_iter().filter(|t| t.user == info.username).collect()
    };
    Json(json!({ "data": toks })).into_response()
}

async fn api_create_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateTokenRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match create_token(req) {
        Ok(tok) => {
            state.tasks.record_instant("token-create", &tok.id, &Ok(())).await;
            (StatusCode::CREATED, Json(json!({ "data": tok }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_token(&id) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_pci(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_pci_devices() })).into_response()
}

async fn api_list_usb(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_usb_devices() })).into_response()
}

async fn api_clone_vm(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
    Json(req): Json<CloneVmRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Clone").await {
        return e.into_response();
    }
    let res = clone_vm_full_opts(id, &req.name, req.target_id, req.linked.unwrap_or(false), req.target_storage.as_deref());
    state
        .tasks
        .record_result("vm-clone", &format!("vm/{id}"), &res.as_ref().map(|vm| created_text("VM", &vm.config.id.to_string(), &GuestRef::Vm(vm.config.id))).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(vm) => (StatusCode::CREATED, Json(json!({ "data": vm_json(vm) }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_template_vm(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Config.*").await {
        return e.into_response();
    }
    let res = convert_to_template(id);
    state
        .tasks
        .record_instant("vm-template", &format!("vm/{id}"), &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(cfg) => Json(json!({ "data": vm_json(cfg) })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_add_vm_disk(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
    Json(req): Json<AddDiskRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Config.*").await {
        return e.into_response();
    }
    let res = add_vm_disk_live(id, req.size_gb, req.storage.as_deref(), req.bus.as_deref()).await;
    let tid = state.tasks.start("vm-add-disk", &format!("vm/{id}")).await;
    state.tasks.finish(&tid, res.is_ok(), res.as_ref().map(|(_, msg)| msg.clone()).unwrap_or_else(|e| e.clone())).await;
    match res {
        Ok((cfg, message)) => (StatusCode::CREATED, Json(json!({ "data": vm_json(cfg), "message": message }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_remove_vm_disk(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, idx)): Path<(u32, usize)>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Config.*").await {
        return e.into_response();
    }
    let res = remove_vm_extra_disk(id, idx);
    state
        .tasks
        .record_instant("vm-del-disk", &format!("vm/{id}/disk{}", idx + 1), &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(cfg) => Json(json!({ "data": vm_json(cfg) })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct ChangeCdromReq {
    iso: Option<String>,
}

async fn api_change_vm_cdrom(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
    Json(req): Json<ChangeCdromReq>,
) -> impl IntoResponse {
    let info = match require_write(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !can_access_object(&info, &format!("/vms/{id}"), true) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /vms/{id}") }))).into_response();
    }
    let res = change_vm_cdrom(id, req.iso).await;
    state
        .tasks
        .record_instant("vm-cdrom", &format!("vm/{id}"), &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_migrate_vm(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
    Json(req): Json<MigrateVmRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Migrate").await {
        return e.into_response();
    }
    let res = migrate_vm_to_peer(id, &req.target_node, req.online.unwrap_or(false)).await;
    state
        .tasks
        .record_instant("vm-migrate", &format!("vm/{id}->{}", req.target_node), &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_sync_cluster(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match sync_cluster_configs().await {
        Ok(n) => {
            state.tasks.record_instant("cluster-sync", &format!("{n} peers"), &Ok(())).await;
            Json(json!({ "ok": true, "synced": n })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_pools(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let mut list = list_pools();
    list.retain(|p| can_access_storage(&info, Some(&p.id), false));
    Json(json!({ "data": list })).into_response()
}

async fn api_add_pool(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AddPoolRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match add_pool(req) {
        Ok(p) => {
            state.tasks.record_instant("storage-add", &p.id, &Ok(())).await;
            (StatusCode::CREATED, Json(json!({ "data": p }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_update_pool(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<UpdatePoolRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match update_pool(&id, req) {
        Ok(p) => {
            state.tasks.record_instant("storage-update", &p.id, &Ok(())).await;
            Json(json!({ "data": p })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_pool(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_pool(&id) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_create_zfs_pool(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<ZfsCreateRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let raid = req.raid_level.as_deref().unwrap_or("single");
    let res = create_zfs_pool_opts(
        &req.name,
        raid,
        &req.devices,
        req.ashift,
        req.compression.as_deref(),
        req.checksum.as_deref(),
    );
    if res.is_ok() && req.add_storage.unwrap_or(true) {
        let _ = add_pool(AddPoolRequest {
            id: req.name.clone(),
            kind: "zfs".into(),
            target: req.name.clone(),
            content: Some("images, rootdir".into()),
            username: None,
            password: None,
        });
    }
    state.tasks.record_instant("zfs-create", &req.name, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(msg) => (StatusCode::CREATED, Json(json!({ "ok": true, "message": msg }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_lvmthin(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_lvm_thin() })).into_response()
}

async fn api_create_lvmthin(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<LvmCreateRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = create_lvm_thin(&req.name, &req.device);
    if res.is_ok() && req.add_storage.unwrap_or(true) {
        let _ = add_pool(AddPoolRequest {
            id: req.name.clone(),
            kind: "lvmthin".into(),
            target: format!("{}/thinpool", req.name),
            content: Some("images, rootdir".into()),
            username: None,
            password: None,
        });
    }
    state.tasks.record_instant("lvmthin-create", &req.name, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(msg) => (StatusCode::CREATED, Json(json!({ "ok": true, "message": msg }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_add_bond(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<CreateBondRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let name = req.name.clone();
    let res = add_bond(req);
    state.tasks.record_instant("net-bond", &name, &res).await;
    match res {
        Ok(()) => (StatusCode::CREATED, Json(json!({ "ok": true }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_add_vlan(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<CreateVlanRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let name = req.name.clone();
    let res = add_vlan(req);
    state.tasks.record_instant("net-vlan", &name, &res).await;
    match res {
        Ok(()) => (StatusCode::CREATED, Json(json!({ "ok": true }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_update_interface(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<UpdateInterfaceRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = update_interface(&name, req);
    state.tasks.record_instant("net-edit", &name, &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_interface(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = delete_interface(&name);
    state.tasks.record_instant("net-delete", &name, &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_update_host_sysinfo(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<HostSysUpdateRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    if let Some(dns) = req.dns.as_deref() {
        if let Err(e) = update_host_dns(dns) {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
        }
    }
    if let Some(hosts) = req.hosts.as_deref() {
        if let Err(e) = update_host_hosts(hosts) {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
        }
    }
    if let Some(tz) = req.timezone.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if let Err(e) = set_host_timezone(tz) {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
        }
    }
    state.tasks.record_instant("host-sysinfo", "node", &Ok(())).await;
    Json(json!({ "ok": true, "data": get_host_system_info() })).into_response()
}

async fn api_list_fw_aliases(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_aliases() })).into_response()
}

async fn api_add_fw_alias(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<FwAliasRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match add_alias(&req.name, &req.cidr, req.comment.as_deref().unwrap_or("")) {
        Ok(list) => (StatusCode::CREATED, Json(json!({ "data": list }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_del_fw_alias(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_alias(&name) {
        Ok(list) => Json(json!({ "data": list })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_fw_groups(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_security_groups() })).into_response()
}

async fn api_add_fw_group(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<FwGroupRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let rules = req.rules.unwrap_or_default();
    let (proto, ports) = if let Some(first) = rules.first() {
        (first.protocol.clone(), first.ports.clone())
    } else {
        (req.protocol, req.ports)
    };
    match add_security_group_v2(&req.name, &proto, &ports, req.comment.as_deref().unwrap_or(""), rules) {
        Ok(list) => (StatusCode::CREATED, Json(json!({ "data": list }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_del_fw_group(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_security_group(&name) {
        Ok(list) => Json(json!({ "data": list })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_fw_log(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": read_firewall_log() })).into_response()
}

async fn api_list_rpools(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let mut list = list_resource_pools();
    if !can_audit_host(&info) {
        list.retain(|p| can_access_object(&info, &format!("/pool/{}", p.id), false));
    }
    Json(json!({ "data": list })).into_response()
}

async fn api_upsert_rpool(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<UpsertResourcePoolRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match upsert_resource_pool(req) {
        Ok(list) => (StatusCode::CREATED, Json(json!({ "data": list }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_rpool(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_resource_pool(&id) {
        Ok(list) => Json(json!({ "data": list })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_zfs(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_zfs_pools(), "snapshots": list_zfs_snapshots() })).into_response()
}

async fn api_zfs_scrub(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ZfsScrubRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = zfs_scrub(&req.pool);
    state.tasks.record_instant("zfs-scrub", &req.pool, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_zfs_snaps(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_zfs_snapshots() })).into_response()
}

async fn api_create_zfs_snap(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ZfsSnapRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_pve_admin(&state, &headers).await { return e.into_response(); }
    let res = create_zfs_snapshot(&req.dataset, &req.name);
    state.tasks.record_instant("zfs-snap", &req.dataset, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(msg) => (StatusCode::CREATED, Json(json!({ "ok": true, "message": msg }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_lxc_templates(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !can_access_storage(&info, q.storage.as_deref(), false) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /storage/{}", q.storage.as_deref().unwrap_or("local")) }))).into_response();
    }
    if template_catalog_stale() {
        let _ = refresh_template_catalog().await;
    }
    Json(json!({
        "data": list_lxc_templates_in(q.storage.as_deref()),
        "local": list_local_lxc_templates_in(q.storage.as_deref())
    })).into_response()
}

async fn api_update_lxc_templates(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>) -> impl IntoResponse {
    let info = match require_pve_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = refresh_template_catalog().await;
    state
        .tasks
        .record_instant("lxc-template-update", "pveam-catalog", &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(cnt) => {
            record_audit(&info.username, "lxc-template-update", "catalog", true, &format!("{cnt} templates"));
            Json(json!({
                "ok": true,
                "count": cnt,
                "data": list_lxc_templates_in(q.storage.as_deref()),
                "local": list_local_lxc_templates_in(q.storage.as_deref())
            })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_download_lxc_template_url(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<StorageQuery>,
    Json(req): Json<DownloadIsoRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_pve_admin(&state, &headers).await { return e.into_response(); }
    let res = download_lxc_template_url_in(q.storage.as_deref(), &req.url, &req.filename).await;
    state
        .tasks
        .record_instant("lxc-template-url", &req.filename, &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(name) => (StatusCode::CREATED, Json(json!({ "ok": true, "name": name }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_upload_lxc_template(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<StorageQuery>,
    mut multipart: Multipart,
) -> impl IntoResponse {
    let info = match require_write(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !can_access_storage(&info, q.storage.as_deref(), true) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /storage/{}", q.storage.as_deref().unwrap_or("local")) }))).into_response();
    }
    if let Err(e) = timely_core::storage_pools::require_mounted(q.storage.as_deref()) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
    }
    let dir = templates_cache_dir_for(q.storage.as_deref());
    let _ = fs::create_dir_all(&dir);
    while let Ok(Some(field)) = multipart.next_field().await {
        let Some(fname) = field.file_name().map(String::from) else { continue };
        let Ok(clean) = sanitize_filename(&fname) else {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Invalid template filename" }))).into_response();
        };
        if let Err(e) = store_upload(&dir, &clean, field).await {
            return upload_failed(&state, "lxc-template-upload", &clean, e).await;
        }
        state.tasks.record_instant("lxc-template-upload", &clean, &Ok(())).await;
        return (StatusCode::CREATED, Json(json!({ "ok": true, "name": clean }))).into_response();
    }
    (StatusCode::BAD_REQUEST, Json(json!({ "error": "No file uploaded" }))).into_response()
}

async fn api_delete_lxc_template(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<StorageQuery>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_pve_admin(&state, &headers).await { return e.into_response(); }
    match delete_lxc_template_in(q.storage.as_deref(), &name) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_download_lxc_template(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<StorageQuery>,
    Json(req): Json<DownloadTemplateRequest>,
) -> impl IntoResponse {
    let info = match require_write(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !can_access_storage(&info, q.storage.as_deref(), true) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /storage/{}", q.storage.as_deref().unwrap_or("local")) }))).into_response();
    }
    let url_opt = req.url.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let fname_opt = req.filename.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let target = if let Some(f) = fname_opt { f.to_string() } else { format!("{}/{}", req.dist, req.release) };
    let tid = state.tasks.start("lxc-template-dl", &target).await;
    let res = if let (Some(u), Some(f)) = (url_opt, fname_opt) {
        download_lxc_template_url_in(q.storage.as_deref(), u, f).await
    } else {
        download_lxc_template_in(q.storage.as_deref(), &req.dist, &req.release).await
    };
    match res {
        Ok(path) => {
            record_audit(&info.username, "lxc-template-dl", &target, true, &path);
            state.tasks.finish(&tid, true, format!("Downloaded {path}")).await;
            Json(json!({ "ok": true, "path": path })).into_response()
        }
        Err(e) => {
            record_audit(&info.username, "lxc-template-dl", &target, false, &e);
            state.tasks.finish(&tid, false, e.clone()).await;
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response()
        }
    }
}

async fn api_pull_oci_template(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<StorageQuery>,
    Json(req): Json<PullOciRequest>,
) -> impl IntoResponse {
    let info = match require_pve_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let tid = state.tasks.start("lxc-template-oci", &req.image_ref).await;
    let res = pull_oci_template_in(q.storage.as_deref(), &req.image_ref, req.filename.as_deref()).await;
    match res {
        Ok(name) => {
            record_audit(&info.username, "lxc-template-oci", &req.image_ref, true, &name);
            state.tasks.finish(&tid, true, format!("Pulled {name}")).await;
            (StatusCode::CREATED, Json(json!({ "ok": true, "name": name }))).into_response()
        }
        Err(e) => {
            record_audit(&info.username, "lxc-template-oci", &req.image_ref, false, &e);
            state.tasks.finish(&tid, false, e.clone()).await;
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response()
        }
    }
}

async fn api_list_sdn(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_vnets() })).into_response()
}

async fn api_add_sdn(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AddVnetRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match add_vnet(req) {
        Ok(v) => {
            state.tasks.record_instant("sdn-add", &v.name, &Ok(())).await;
            (StatusCode::CREATED, Json(json!({ "data": v }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_sdn(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_vnet(&name) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_apply_sdn(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = apply_sdn();
    state.tasks.record_instant("sdn-apply", "vxlan", &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_rep(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_replication_jobs() })).into_response()
}

async fn api_add_rep(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AddReplicationRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match add_replication_job(req) {
        Ok(j) => {
            state.tasks.record_instant("replication-add", &j.dataset, &Ok(())).await;
            (StatusCode::CREATED, Json(json!({ "data": j }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_rep(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u64>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_replication_job(id) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_prometheus_metrics(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    (
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        render_prometheus_metrics(),
    )
        .into_response()
}

async fn api_list_services(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_services() })).into_response()
}

async fn api_service_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((unit, action)): Path<(String, String)>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = service_action(&unit, &action);
    state.tasks.record_instant(&format!("svc-{action}"), &unit, &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_syslog(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": read_syslog(120) })).into_response()
}

async fn api_list_updates(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    let (upgrading, log) = apt_upgrade_status();
    Json(json!({ "data": list_apt_updates(), "upgrading": upgrading, "log": log })).into_response()
}

async fn api_refresh_updates(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match refresh_apt_updates().await {
        Ok(n) => {
            state.tasks.record_instant("apt-update", &format!("{n} upgradable"), &Ok(())).await;
            Json(json!({ "ok": true, "upgradable": n })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_get_notifications(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_host_audit(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let mut cfg = get_notification_config();
    if !info.is_admin() {
        if !cfg.smtp_pass.is_empty() { cfg.smtp_pass = "********".into(); }
        if !cfg.gotify_token.is_empty() { cfg.gotify_token = "********".into(); }
        if !cfg.webhook_url.is_empty() { cfg.webhook_url = "********".into(); }
    }
    let configured = configured_notification_targets(&cfg);
    Json(json!({ "data": cfg, "alert_status": { "configured_targets": configured, "history": alert_history() } })).into_response()
}

async fn api_save_notifications(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut req): Json<NotificationConfig>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let prev = get_notification_config();
    if req.smtp_pass == "********" { req.smtp_pass = prev.smtp_pass; }
    if req.gotify_token == "********" { req.gotify_token = prev.gotify_token; }
    if req.webhook_url == "********" { req.webhook_url = prev.webhook_url; }
    match save_notification_config(req) {
        Ok(cfg) => {
            state.tasks.record_instant("notifications-save", "datacenter", &Ok(())).await;
            Json(json!({ "data": cfg })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_resize_vm_disk(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
    Json(req): Json<ResizeVmDiskRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Config.*").await {
        return e.into_response();
    }
    let res = resize_vm_disk_idx(id, req.size_gb, req.disk_idx.unwrap_or(0));
    state
        .tasks
        .record_instant("vm-disk-resize", &format!("vm/{id} +{}G", req.size_gb), &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(cfg) => Json(json!({ "data": vm_json(cfg) })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_upgrade_updates(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = upgrade_apt_packages().await;
    state
        .tasks
        .record_instant("apt-upgrade", "node", &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_notes(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let mut notes = list_notes();
    if !can_audit_host(&info) {
        notes.retain(|key, _| {
            let key = key.strip_prefix("timely-notes:").unwrap_or(key);
            key == "timely-tag-colors" || can_see_scope(&info, key)
        });
    }
    Json(json!({ "data": notes })).into_response()
}

async fn api_save_note(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SaveNoteRequest>,
) -> impl IntoResponse {
    let info = match require_write(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let stripped_key = req.key.strip_prefix("timely-notes:").unwrap_or(&req.key);
    let allowed = if info.is_pve_admin() {
        true
    } else if let Some(vid) = stripped_key.strip_prefix("vm:") {
        can_access_object(&info, &format!("/vms/{vid}"), true)
    } else if let Some(ct) = stripped_key.strip_prefix("ct:") {
        can_access_object(&info, &format!("/cts/{ct}"), true)
    } else {
        false
    };
    if !allowed {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for note '{}'", req.key) }))).into_response();
    }
    match save_note(&req.key, req.text) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_ceph_status(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": ceph_status() })).into_response()
}

async fn api_ceph_install(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = install_ceph().await;
    state.tasks.record_instant("ceph-install", "node", &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_ceph_osd(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CephOsdRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = create_ceph_osd(&req.device);
    state
        .tasks
        .record_instant("ceph-osd-create", &req.device, &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_quorum_status(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": quorum_status() })).into_response()
}

async fn api_corosync_init(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = init_corosync();
    state
        .tasks
        .record_instant("corosync-init", "cluster", &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(conf) => Json(json!({ "ok": true, "config": conf })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_realms(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_host_audit(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let mut list = list_realms();
    if !info.is_admin() {
        for r in &mut list {
            if !r.client_secret.is_empty() {
                r.client_secret = "********".into();
            }
        }
    }
    Json(json!({ "data": list })).into_response()
}

async fn api_add_realm(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AddRealmRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match add_realm(req) {
        Ok(r) => {
            state.tasks.record_instant("realm-add", &r.name, &Ok(())).await;
            (StatusCode::CREATED, Json(json!({ "data": r }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_realm(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_realm(&name) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize, Default)]
struct RealmSyncRequest {
    #[serde(default)]
    dry_run: bool,
    bind_dn: Option<String>,
    bind_password: Option<String>,
}

async fn api_sync_realm(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    body: Option<Json<RealmSyncRequest>>,
) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let res = sync_realm(
        &name,
        req.dry_run,
        req.bind_dn.as_deref(),
        req.bind_password.as_deref(),
    );
    state.tasks.record_instant("realm-sync", &name, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(data) => {
            record_audit(&info.username, "realm-sync", &name, true, &format!("found={} added={} dry_run={}", data.users_found, data.users_added, data.dry_run));
            Json(json!({ "data": data })).into_response()
        }
        Err(e) => {
            record_audit(&info.username, "realm-sync", &name, false, &e);
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response()
        }
    }
}

async fn api_get_acme(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_host_audit(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let mut cfg = get_acme_config();
    if !info.is_admin() && !cfg.dns_api_token.is_empty() {
        cfg.dns_api_token = "********".into();
    }
    Json(json!({ "data": cfg })).into_response()
}

async fn api_save_acme(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut req): Json<AcmeConfig>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    if req.dns_api_token == "********" {
        req.dns_api_token = get_acme_config().dns_api_token;
    }
    match save_acme_config(req) {
        Ok(c) => Json(json!({ "data": c })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_renew_acme(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = renew_acme_cert().await;
    state
        .tasks
        .record_instant("acme-renew", "tls", &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_backup_ct(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(q): Query<BackupOptsQuery>,
) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, &format!("/cts/{name}"), "VM.Backup").await {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    if !can_access_storage(&info, q.storage.as_deref(), true) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /storage/{}", q.storage.as_deref().unwrap_or("local")) }))).into_response();
    }
    let comp = q.compression.unwrap_or_else(|| "zstd".into());
    let mode = q.mode.unwrap_or_else(|| "snapshot".into());
    if !busy::is_known(&GuestRef::Ct(name.clone(), None)) {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": format!("Container '{name}' not found") }))).into_response();
    }
    let _lock = match busy::begin(&GuestRef::Ct(name.clone(), None), timely_core::backup::backup_label(&mode)) {
        Ok(lock) => lock,
        Err(e) => return (StatusCode::CONFLICT, Json(json!({ "error": e }))).into_response(),
    };
    let was_running = mode == "stop"
        && list_containers()
            .unwrap_or_default()
            .iter()
            .any(|c| c.name == name && c.state == "running");
    if was_running {
        let _ = container_action(&name, "stop");
    }
    let res = create_ct_backup_opts(&name, q.storage.as_deref(), &comp, &mode).await;
    if was_running {
        let _ = container_action(&name, "start");
    }
    let res = match res {
        Ok(archive) => encrypt_new_backup(q.storage.as_deref(), archive).await,
        e => e,
    };
    state
        .tasks
        .record_instant("ct-backup", &format!("ct/{name} ({mode})"), &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(archive) => (StatusCode::CREATED, Json(json!({ "archive": archive }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_ct_snaps(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/cts/{name}"), "VM.Audit").await { return e.into_response(); }
    Json(json!({ "data": list_ct_snapshots(&name) })).into_response()
}

#[derive(Deserialize)]
struct CreateCtSnapReq {
    name: Option<String>,
}

async fn api_create_ct_snap(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    body: Option<Json<CreateCtSnapReq>>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/cts/{name}"), "VM.Snapshot").await {
        return e.into_response();
    }
    let snap_name = body.and_then(|Json(b)| b.name);
    let name_c = name.clone();
    let res = tokio::task::spawn_blocking(move || create_ct_snapshot_named(&name_c, snap_name.as_deref()))
        .await
        .unwrap_or_else(|e| Err(format!("ct-snapshot panicked: {e}")));
    state.tasks.record_instant("ct-snapshot", &format!("ct/{name}"), &res).await;
    match res {
        Ok(()) => (StatusCode::CREATED, Json(json!({ "ok": true }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_ct_snap(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, snap)): Path<(String, String)>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/cts/{name}"), "VM.Snapshot").await {
        return e.into_response();
    }
    match delete_ct_snapshot(&name, &snap) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_rollback_ct_snap(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, snap)): Path<(String, String)>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/cts/{name}"), "VM.Snapshot").await {
        return e.into_response();
    }
    let name_c = name.clone();
    let snap_c = snap.clone();
    let res = tokio::task::spawn_blocking(move || rollback_ct_snapshot(&name_c, &snap_c))
        .await
        .unwrap_or_else(|e| Err(format!("ct-rollback panicked: {e}")));
    state
        .tasks
        .record_result("ct-rollback", &format!("ct/{name}@{snap}"), &res)
        .await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_host_system_info(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": get_host_system_info() })).into_response()
}

async fn api_node_power(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(action): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = node_power_action(&action);
    state.tasks.record_instant(&format!("node-{action}"), "host", &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_import_vm_disk(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
    Json(req): Json<ImportDiskRequest>,
) -> impl IntoResponse {
    // Reads any path on the host.
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = import_vm_disk(id, &req.source_path);
    state
        .tasks
        .record_instant("vm-import-disk", &format!("vm/{id}"), &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(cfg) => Json(json!({ "data": vm_json(cfg) })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_disks_detailed(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_disks_detailed() })).into_response()
}

async fn api_disk_detail(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<DiskDetailQuery>,
) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    match get_disk_detail(&q.device) {
        Ok(detail) => Json(json!({ "data": detail })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_disk_mount(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<MountDiskRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = mount_physical_disk(&req.device, &req.label, req.register_pool.unwrap_or(true));
    state
        .tasks
        .record_instant("disk-mount", &req.device, &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(pool) => (StatusCode::CREATED, Json(json!({ "ok": true, "pool": pool }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_disk_format(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<FormatDiskRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = format_physical_disk(&req.device, &req.fstype);
    state
        .tasks
        .record_instant("disk-format", &format!("{} ({})", req.device, req.fstype), &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_disk_spindown(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SpindownRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match set_disk_spindown(&req.device, req.timeout_mins) {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_disk_sleep(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<DeviceRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match sleep_disk_now(&req.device) {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_disk_wipe(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<DeviceRequest>,
) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = wipe_physical_disk(&req.device);
    record_audit(&info.username, "disk-wipe", &req.device, res.is_ok(), res.as_deref().unwrap_or_else(|e| e));
    state
        .tasks
        .record_instant("disk-wipe", &req.device, &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_disk_init_gpt(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<DeviceRequest>,
) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = init_gpt_disk(&req.device);
    record_audit(&info.username, "disk-init-gpt", &req.device, res.is_ok(), res.as_deref().unwrap_or_else(|e| e));
    state
        .tasks
        .record_instant("disk-init-gpt", &req.device, &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_raid(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_raid_arrays() })).into_response()
}

async fn api_create_raid(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateRaidRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let label = format!("{}/{}", req.engine, req.name);
    let res = create_raid_array(req);
    state
        .tasks
        .record_instant("raid-create", &label, &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(msg) => (StatusCode::CREATED, Json(json!({ "ok": true, "message": msg }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_scan_raid(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = scan_and_import_raid();
    state
        .tasks
        .record_instant("raid-scan", "host", &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_smb_status(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": smb_status() })).into_response()
}

async fn api_smb_install(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = install_samba().await;
    state.tasks.record_instant("smb-install", "samba", &res).await;
    match res {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_smb_add_share(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AddShareRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let name = req.name.clone();
    let res = add_share(req);
    state
        .tasks
        .record_instant("smb-share-add", &name, &res.as_ref().map(|_| ()).map_err(|e| e.clone()))
        .await;
    match res {
        Ok(s) => (StatusCode::CREATED, Json(json!({ "data": s }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_smb_del_share(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_share(&name) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_smb_set_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SetSmbUserRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = set_smb_user(&req.username, &req.password);
    state.tasks.record_instant("smb-user-set", &req.username, &res).await;
    match res {
        Ok(()) => (StatusCode::CREATED, Json(json!({ "ok": true }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_smb_del_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_smb_user(&username) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

// --- Phase C Enterprise Handlers ---

async fn api_cluster_peers(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<PeersQuery>) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if q.fresh == Some(true) {
        let cookie = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
        let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
        let fresh = fetch_cluster_peers(cookie, auth).await;
        *state.peers_cache.write().await = fresh.clone();
        return Json(json!({ "data": peers_for(&info, fresh) })).into_response();
    }
    let cached = state.peers_cache.read().await.clone();
    Json(json!({ "data": peers_for(&info, cached) })).into_response()
}

fn peer_proxy_path_allowed(info: &SessionInfo, method: &str, path: &str) -> bool {
    if info.is_admin() {
        return true;
    }
    let base_path = path.split('?').next().unwrap_or(path);
    let rel = base_path.strip_prefix("/api/v1/").unwrap_or("");
    let segs: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    let is_get = method == "GET";
    let is_post = method == "POST";
    let admin_only = matches!(
        segs.first().copied(),
        Some("cluster" | "users" | "tokens" | "realms" | "auth" | "shell" | "acme" | "metrics" | "notifications" | "raid" | "zfs" | "lvmthin" | "ha")
    ) || matches!(segs.as_slice(), ["node", "power" | "cert"] | ["disks", "wipe" | "format"])
        || (!is_get && matches!(segs.as_slice(), ["storage", "zfs" | "lvmthin" | "iscsi" | "pools" | "snippets", ..]));
    if admin_only {
        return false;
    }
    if is_get {
        let safe_read_prefix = matches!(
            segs.as_slice(),
            ["telemetry" | "rrd" | "vms" | "containers" | "backups" | "network" | "tasks" | "firewall" | "sdn" | "pools" | "volumes" | "replication" | "updates"]
                | ["node", "services" | "pcie" | "pci" | "usb" | "certificates" | "cert" | "syslog" | "logs" | "updates" | "telemetry"]
                | ["disks", ..]
                | ["storage", "pools" | "volumes" | "isos" | "lxc-templates" | "snippets", ..]
                | ["ceph", "status"]
                | ["tasks", _]
                | ["backups", _, "files" | "download"]
                | ["vms", _, "snapshots" | "rrd"]
                | ["containers", _, "snapshots" | "rrd"]
        );
        if info.role == "PVEAuditor" {
            // Auditor read access never includes backup contents.
            return safe_read_prefix
                && !matches!(segs.as_slice(), ["backups", _, "files" | "download" | "download-file" | "config"]);
        }
        if info.is_pve_admin() {
            return safe_read_prefix;
        }
        return match segs.as_slice() {
            ["vms", id] | ["vms", id, "snapshots" | "rrd"] => {
                !id.is_empty() && can_access_object(info, &format!("/vms/{id}"), false)
            }
            ["containers", ct] | ["containers", ct, "snapshots" | "rrd"] => {
                !ct.is_empty() && can_access_object(info, &format!("/cts/{ct}"), false)
            }
            _ => false,
        };
    }
    if info.is_pve_admin() {
        if matches!(segs.as_slice(), ["vms", _, "monitor"] | ["storage", "snippets", ..]) {
            return false;
        }
        return matches!(segs.first().copied(), Some("vms" | "containers" | "backups" | "tasks"));
    }
    if is_post {
        return match segs.as_slice() {
            ["vms", id, action]
                if matches!(*action, "start" | "stop" | "shutdown" | "reboot" | "reset" | "pause" | "resume" | "backup") =>
            {
                !id.is_empty() && can_access_object(info, &format!("/vms/{id}"), true)
            }
            ["containers", ct, action]
                if matches!(*action, "start" | "stop" | "kill" | "shutdown" | "reboot" | "reset" | "pause" | "resume" | "backup") =>
            {
                !ct.is_empty() && can_access_object(info, &format!("/cts/{ct}"), true)
            }
            _ => false,
        };
    }
    false
}

#[derive(Deserialize)]
struct BulkClusterRequest {
    action: String,
    #[serde(default)]
    vms: Vec<u32>,
    #[serde(default)]
    cts: Vec<String>,
    #[serde(default)]
    target_node: Option<String>,
}

async fn bulk_lock(guest: &GuestRef, action: &str) -> Result<Option<busy::GuestLock>, String> {
    if !busy::is_known(guest) {
        return Ok(None);
    }
    match action {
        "start" => busy::begin_or_wait(guest, "a start", true).await,
        "migrate" => busy::begin_or_wait(guest, "a migration", false).await,
        _ => Ok(None),
    }
}

async fn api_cluster_bulk(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BulkClusterRequest>,
) -> impl IntoResponse {
    let info = match require_write(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let act = req.action.trim().to_ascii_lowercase();
    if !matches!(act.as_str(), "start" | "stop" | "shutdown" | "reboot" | "pause" | "resume" | "migrate") {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Bulk action must be start, stop, shutdown, reboot, pause, resume, or migrate" }))).into_response();
    }
    if act == "migrate" && req.target_node.as_deref().map(str::trim).unwrap_or("").is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "target_node required for bulk migrate" }))).into_response();
    }
    let need_priv = if act == "migrate" { "VM.Migrate" } else { "VM.PowerMgmt" };
    let mut ok_count = 0usize;
    let mut errs: Vec<String> = Vec::new();
    for vid in req.vms {
        if !has_privilege(&info, &format!("/vms/{vid}"), need_priv) {
            errs.push(format!("VM {vid}: ACL denied"));
            continue;
        }
        let guest = GuestRef::Vm(vid);
        let _lock = match bulk_lock(&guest, &act).await {
            Ok(lock) => lock,
            Err(e) => {
                errs.push(e);
                continue;
            }
        };
        let ha = follow_in_ha(&guest, &act).await;
        let r = match act.as_str() {
            "start" => start_vm(vid),
            "stop" => stop_vm(vid, false),
            "shutdown" => qmp_shutdown(vid).await,
            "reboot" | "reset" => qmp_simple_action(vid, "reset").await.map(|_| ()),
            "pause" => qmp_simple_action(vid, "pause").await.map(|_| ()),
            "resume" => qmp_simple_action(vid, "resume").await.map(|_| ()),
            "migrate" => migrate_vm_to_peer(vid, req.target_node.as_deref().unwrap_or(""), false).await.map(|_| ()),
            _ => Ok(()),
        };
        match ha_note(&guest, &act, ha, r).await {
            Ok(_) => ok_count += 1,
            Err(e) => errs.push(format!("VM {vid}: {e}")),
        }
    }
    for cname in req.cts {
        if !has_privilege(&info, &format!("/cts/{cname}"), need_priv) {
            errs.push(format!("CT {cname}: ACL denied"));
            continue;
        }
        let guest = GuestRef::Ct(cname.clone(), timely_core::lxc::ct_id(&cname));
        let _lock = match bulk_lock(&guest, &act).await {
            Ok(lock) => lock,
            Err(e) => {
                errs.push(e);
                continue;
            }
        };
        let ha = follow_in_ha(&guest, &act).await;
        let r = match act.as_str() {
            "start" | "stop" | "shutdown" | "reboot" | "pause" | "resume" => {
                let c_act = if act == "shutdown" { "stop" } else { act.as_str() };
                container_action(&cname, c_act)
            }
            "migrate" => migrate_ct_to_peer(&cname, req.target_node.as_deref().unwrap_or(""), true).await.map(|_| ()),
            _ => Ok(()),
        };
        match ha_note(&guest, &act, ha, r).await {
            Ok(_) => ok_count += 1,
            Err(e) => errs.push(format!("CT {cname}: {e}")),
        }
    }
    state.tasks.record_instant("cluster-bulk", &format!("{act} ({ok_count} ok, {} err)", errs.len()), &if errs.is_empty() { Ok(()) } else { Err(errs.join("; ")) }).await;
    if errs.is_empty() {
        Json(json!({ "ok": true, "succeeded": ok_count, "errors": errs })).into_response()
    } else if ok_count > 0 {
        Json(json!({ "ok": true, "succeeded": ok_count, "errors": errs })).into_response()
    } else {
        (StatusCode::BAD_REQUEST, Json(json!({ "error": errs.join("; "), "errors": errs }))).into_response()
    }
}

async fn api_cluster_proxy(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<PeerProxyRequest>) -> impl IntoResponse {
    if let Err(e) = timely_core::cluster::validate_peer_proxy_path(&req.path) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
    }
    let method_upper = req.method.to_uppercase();
    let is_get = method_upper == "GET";
    let info = if is_get {
        match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() }
    } else {
        match require_write(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() }
    };
    if !peer_proxy_path_allowed(&info, &method_upper, &req.path) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for peer proxy {}", req.path) }))).into_response();
    }
    let cookie = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
    let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
    let res = proxy_peer_api(&req.node, &req.method, &req.path, req.body, PeerCreds { cookie, auth, on_behalf_role: Some(&info.role) }).await;
    record_audit(&info.username, "peer-proxy", &format!("{}:{}", req.node, req.path), res.is_ok(), &req.method);
    if res.is_ok() {
        // This node may be the one that hands the settings to the others.
        if let Some(guest) = GuestRef::removed_by(&method_upper, &req.path) {
            let _ = tokio::task::spawn_blocking(move || timely_core::forget::guest(&guest)).await;
        }
    }
    match res {
        // Nodes that are not upgraded yet still send it.
        Ok(val) => Json(vm_json(val)).into_response(),
        Err(e) => (StatusCode::BAD_GATEWAY, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_migrate_ct(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>, Json(req): Json<MigrateVmRequest>) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, &format!("/cts/{name}"), "VM.Migrate").await {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    let res = migrate_ct_to_peer(&name, &req.target_node, req.online.unwrap_or(true)).await;
    state.tasks.record_instant("ct-migrate", &format!("{name}->{}", req.target_node), &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    record_audit(&info.username, "ct-migrate", &name, res.is_ok(), &req.target_node);
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_ceph_bootstrap(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<CephBootstrapRequest>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = bootstrap_ceph_mon(req.public_network.as_deref().unwrap_or(""));
    state.tasks.record_instant("ceph-bootstrap", "mon+mgr", &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    record_audit(&info.username, "ceph-bootstrap", "ceph", res.is_ok(), "");
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_ceph_pools(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_ceph_pools() })).into_response()
}

async fn api_create_ceph_pool(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<CephPoolRequest>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = create_ceph_pool(&req.name, req.pg_num.unwrap_or(32), req.register_storage.unwrap_or(true));
    state.tasks.record_instant("ceph-pool", &req.name, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    record_audit(&info.username, "ceph-pool", &req.name, res.is_ok(), "");
    match res {
        Ok(msg) => (StatusCode::CREATED, Json(json!({ "ok": true, "message": msg }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_create_cephfs(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<CephFsRequest>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = create_cephfs(&req.name);
    state.tasks.record_instant("ceph-fs", &req.name, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    record_audit(&info.username, "ceph-fs", &req.name, res.is_ok(), "");
    match res {
        Ok(msg) => (StatusCode::CREATED, Json(json!({ "ok": true, "message": msg }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_iscsi(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_iscsi_sessions() })).into_response()
}

async fn api_login_iscsi(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<IscsiRequest>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = login_iscsi(&req.portal, req.iqn.as_deref());
    state.tasks.record_instant("iscsi-login", &req.portal, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    record_audit(&info.username, "iscsi-login", &req.portal, res.is_ok(), "");
    match res {
        Ok(msg) => (StatusCode::CREATED, Json(json!({ "ok": true, "message": msg }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_logout_iscsi(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<IscsiRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let iqn = req.iqn.as_deref().unwrap_or("");
    match logout_iscsi(&req.portal, iqn) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_get_remote_backup(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let mut cfg = get_remote_backup_config();
    if !cfg.secret_key.is_empty() { cfg.secret_key = "********".into(); }
    if !cfg.encryption_key.is_empty() { cfg.encryption_key = "********".into(); }
    Json(json!({ "data": cfg })).into_response()
}

async fn api_save_remote_backup(State(state): State<AppState>, headers: HeaderMap, Json(mut req): Json<RemoteBackupConfig>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let prev = get_remote_backup_config();
    if req.secret_key == "********" { req.secret_key = prev.secret_key; }
    if req.encryption_key == "********" { req.encryption_key = prev.encryption_key; }
    let res = save_remote_backup_config(req);
    record_audit(&info.username, "backup-remote-config", "backup", res.is_ok(), "");
    match res {
        Ok(_) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_verify_backup(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>, Path(name): Path<String>) -> impl IntoResponse {
    let info = match require_write(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !can_access_storage(&info, q.storage.as_deref(), true) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /storage/{}", q.storage.as_deref().unwrap_or("local")) }))).into_response();
    }
    let tid = state.tasks.start("backup-verify", &name).await;
    match verify_backup_in(q.storage.as_deref(), &name).await {
        Ok(report) => {
            let msg = if report.ok {
                format!("Verified {} (sha256 {}…)", report.name, &report.sha256[..12.min(report.sha256.len())])
            } else {
                format!("Verify FAILED for {}: {}", report.name, report.error)
            };
            state.tasks.finish(&tid, report.ok, msg).await;
            record_audit(&info.username, "backup-verify", &name, report.ok, &report.error);
            Json(json!({ "ok": report.ok, "data": report, "task_id": tid })).into_response()
        }
        Err(e) => {
            state.tasks.finish(&tid, false, e.clone()).await;
            record_audit(&info.username, "backup-verify", &name, false, &e);
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response()
        }
    }
}

async fn api_encrypt_backup(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>, Path(name): Path<String>) -> impl IntoResponse {
    let info = match require_write(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !can_access_storage(&info, q.storage.as_deref(), true) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /storage/{}", q.storage.as_deref().unwrap_or("local")) }))).into_response();
    }
    let res = encrypt_backup_in(q.storage.as_deref(), &name).await;
    state.tasks.record_instant("backup-encrypt", &name, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    record_audit(&info.username, "backup-encrypt", &name, res.is_ok(), "");
    match res {
        Ok(enc) => Json(json!({ "ok": true, "file": enc })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_sync_backup(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>, Path(name): Path<String>) -> impl IntoResponse {
    let info = match require_write(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !can_access_storage(&info, q.storage.as_deref(), true) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /storage/{}", q.storage.as_deref().unwrap_or("local")) }))).into_response();
    }
    let res = sync_backup_to_remote(q.storage.as_deref(), &name).await;
    state.tasks.record_instant("backup-sync", &name, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    record_audit(&info.username, "backup-sync", &name, res.is_ok(), "");
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_backup_files(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StorageQuery>, Path(name): Path<String>) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !can_access_storage(&info, q.storage.as_deref(), true) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /storage/{}", q.storage.as_deref().unwrap_or("local")) }))).into_response();
    }
    match list_backup_files(q.storage.as_deref(), &name).await {
        Ok(files) => Json(json!({ "data": files })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_inspect_backup_config(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<StorageQuery>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !can_access_storage(&info, q.storage.as_deref(), true) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /storage/{}", q.storage.as_deref().unwrap_or("local")) }))).into_response();
    }
    match inspect_backup_config(q.storage.as_deref(), &name) {
        Ok(cfg) => Json(json!({ "config": timely_core::kvm::hide_password_in_text(&cfg) })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_download_backup(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<StorageQuery>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let st_acl = format!("/storage/{}", q.storage.as_deref().unwrap_or("local"));
    // Backup contents are guest filesystems: read-only auditor access
    // is not enough, require write-capable storage ACL.
    if !info.is_pve_admin() && !can_access_object(&info, &st_acl, true) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for {st_acl}") }))).into_response();
    }
    let clean = match sanitize_filename(&name) {
        Ok(n) => n,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };
    let path = backups_dir_for(q.storage.as_deref()).join(&clean);
    let Ok(file) = tokio::fs::File::open(&path).await else {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": format!("Backup '{clean}' not found") }))).into_response();
    };
    let file_stream = stream::unfold(file, |mut f| async move {
        let mut buf = vec![0u8; 65536];
        match f.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok::<Vec<u8>, std::io::Error>(buf), f))
            }
            Err(e) => Some((Err(e), f)),
        }
    });
    let disp = format!("attachment; filename=\"{}\"", clean.replace('"', ""));
    let mut out_headers = HeaderMap::new();
    out_headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    if let Ok(hv) = HeaderValue::from_str(&disp) {
        out_headers.insert(header::CONTENT_DISPOSITION, hv);
    }
    (StatusCode::OK, out_headers, Body::from_stream(file_stream)).into_response()
}

#[derive(Deserialize)]
struct UploadCertRequest {
    cert_pem: String,
    key_pem: String,
}

async fn api_get_certificates(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": get_tls_cert_info() })).into_response()
}

async fn api_upload_certificate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UploadCertRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = upload_custom_tls_cert(&req.cert_pem, &req.key_pem);
    state.tasks.record_instant("node-cert-upload", "tls", &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(info) => Json(json!({ "ok": true, "data": info })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct AddAptRepoReq {
    line: String,
    filename: Option<String>,
}

#[derive(Deserialize)]
struct ToggleAptRepoReq {
    file: String,
    index: usize,
    enabled: bool,
}

async fn api_list_apt_repos(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_apt_repos() })).into_response()
}

async fn api_add_apt_repo(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AddAptRepoReq>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match add_apt_repo(&req.line, req.filename.as_deref()) {
        Ok(repos) => {
            state.tasks.record_instant("apt-repo-add", "node", &Ok(())).await;
            (StatusCode::CREATED, Json(json!({ "data": repos }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_toggle_apt_repo(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ToggleAptRepoReq>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match toggle_apt_repo(&req.file, req.index, req.enabled) {
        Ok(repos) => Json(json!({ "data": repos })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_add_apt_repo_preset(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AptPresetRequest>,
) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    match add_apt_repo_preset(&req.preset) {
        Ok(repos) => {
            record_audit(&info.username, "apt-repo-preset", &req.preset, true, "enabled DEB822 preset");
            state.tasks.record_instant("apt-repo-preset", &req.preset, &Ok(())).await;
            (StatusCode::CREATED, Json(json!({ "data": repos }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct AptChangelogQuery {
    pkg: String,
}

async fn api_apt_history(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_apt_history(100) })).into_response()
}

async fn api_apt_changelog(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AptChangelogQuery>,
) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    let pkg = q.pkg;
    let res = tokio::task::spawn_blocking(move || get_apt_changelog(&pkg)).await;
    match res {
        Ok(Ok(text)) => Json(json!({ "data": text })).into_response(),
        Ok(Err(e)) => (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_list_cpu_models(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_custom_cpu_models() })).into_response()
}

async fn api_upsert_cpu_model(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CustomCpuModel>,
) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let cid = req.id.clone();
    match upsert_custom_cpu_model(req) {
        Ok(list) => {
            record_audit(&info.username, "cpu-model-upsert", &cid, true, "");
            (StatusCode::CREATED, Json(json!({ "data": list }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_cpu_model(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    match delete_custom_cpu_model(&id) {
        Ok(list) => {
            record_audit(&info.username, "cpu-model-delete", &id, true, "");
            Json(json!({ "data": list })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_get_dc_options(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let mut opts = get_datacenter_options();
    if !can_audit_host(&info) {
        opts.migration_network.clear();
    }
    Json(json!({ "data": opts })).into_response()
}

async fn api_save_dc_options(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<DatacenterOptions>,
) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    match save_datacenter_options(req) {
        Ok(saved) => {
            record_audit(&info.username, "datacenter-options", "datacenter", true, &saved.mac_prefix);
            state.tasks.record_instant("datacenter-options", "datacenter", &Ok(())).await;
            Json(json!({ "data": saved })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_vm_rrd(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<u32>) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !can_access_object(&info, &format!("/vms/{id}"), false) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /vms/{id}") }))).into_response();
    }
    Json(json!({ "data": read_guest_rrd(&format!("vm:{id}")) })).into_response()
}

async fn api_ct_rrd(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let clean = match sanitize_tag(&name) {
        Ok(c) => c,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };
    if !can_access_object(&info, &format!("/cts/{clean}"), false) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /cts/{clean}") }))).into_response();
    }
    Json(json!({ "data": read_guest_rrd(&format!("ct:{clean}")) })).into_response()
}

async fn api_download_backup_file(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<BackupFileQuery>, Path(name): Path<String>) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let st_acl = format!("/storage/{}", q.storage.as_deref().unwrap_or("local"));
    // Backup contents are guest filesystems: read-only auditor access
    // is not enough, require write-capable storage ACL.
    if !info.is_pve_admin() && !can_access_object(&info, &st_acl, true) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for {st_acl}") }))).into_response();
    }
    match extract_backup_file(q.storage.as_deref(), &name, &q.path).await {
        Ok(bytes) => {
            let fname = q.path.rsplit('/').next().unwrap_or("restored-file");
            let disp = format!("attachment; filename=\"{}\"", fname.replace('"', ""));
            let mut out_headers = HeaderMap::new();
            out_headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
            if let Ok(hv) = HeaderValue::from_str(&disp) {
                out_headers.insert(header::CONTENT_DISPOSITION, hv);
            }
            (StatusCode::OK, out_headers, bytes).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_realms_public() -> impl IntoResponse {
    let realms: Vec<serde_json::Value> = list_realms()
        .into_iter()
        .map(|r| json!({ "name": r.name, "kind": r.kind }))
        .collect();
    Json(json!({ "data": realms, "version": env!("CARGO_PKG_VERSION") }))
}

async fn api_task_detail(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    match state.tasks.get_detail(&id).await {
        Some((entry, log)) if can_audit_host(&info) || can_see_task(&info, &entry.user, &entry.action, &entry.target) => Json(json!({ "data": entry, "log": log })).into_response(),
        _ => (StatusCode::NOT_FOUND, Json(json!({ "error": "Task not found" }))).into_response(),
    }
}

async fn api_task_cancel(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> impl IntoResponse {
    let info = match require_write(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !info.is_pve_admin() {
        let is_owner = state.tasks.get_detail(&id).await.map(|(e, _)| e.user == session_acl_principal(&info)).unwrap_or(false);
        if !is_owner {
            return (StatusCode::FORBIDDEN, Json(json!({ "error": "PVEAdmin or task owner required to cancel task" }))).into_response();
        }
    }
    match state.tasks.cancel(&id).await {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_ha_groups(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_ha_groups() })).into_response()
}

async fn api_upsert_ha_group(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<UpsertHaGroupRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match upsert_ha_group(req) {
        Ok(list) => (StatusCode::CREATED, Json(json!({ "data": list }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_ha_group(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_ha_group(&name) {
        Ok(list) => Json(json!({ "data": list })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

fn infer_redirect_uri(headers: &HeaderMap) -> String {
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("127.0.0.1:8006");
    let proto = headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()).unwrap_or("https");
    format!("{proto}://{host}/api/v1/auth/oidc/callback")
}

async fn api_oidc_start(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<OidcStartQuery>) -> impl IntoResponse {
    let redir = infer_redirect_uri(&headers);
    match state.auth.oidc_start_url(&q.realm, &redir).await {
        Ok(url) => {
            let mut out = HeaderMap::new();
            if let Ok(hv) = HeaderValue::from_str(&url) {
                out.insert(header::LOCATION, hv);
            }
            (StatusCode::FOUND, out, "").into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_oidc_callback(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<OidcCallbackQuery>) -> impl IntoResponse {
    let redir = infer_redirect_uri(&headers);
    match state.auth.oidc_complete_callback(&q.code, &q.state, &redir).await {
        Ok((tok, _, _)) => {
            let sec = if is_https_request(&headers) { "; Secure" } else { "" };
            let mut out = HeaderMap::new();
            if let Ok(hv) = HeaderValue::from_str(&format!("TimelySession={tok}; Path=/; HttpOnly; SameSite=Lax{sec}")) {
                out.insert(header::SET_COOKIE, hv);
            }
            out.insert(header::LOCATION, HeaderValue::from_static("/"));
            (StatusCode::FOUND, out, "").into_response()
        }
        Err(e) => (StatusCode::UNAUTHORIZED, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_get_sec_policy(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": get_security_policy() })).into_response()
}

async fn api_save_sec_policy(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<SecurityPolicy>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = save_security_policy(req);
    record_audit(&info.username, "security-policy", "2fa", res.is_ok(), "");
    match res {
        Ok(p) => Json(json!({ "ok": true, "data": p })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_audit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let has_filter = q.action.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false)
        || q.user.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false);
    let fetch = if has_filter { 1000 } else { q.limit.unwrap_or(200).clamp(1, 1000) };
    Json(json!({ "data": filter_audit(list_audit_log(fetch), &q) })).into_response()
}

async fn api_vm_hotplug(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<u32>, Json(req): Json<HotplugRequest>) -> impl IntoResponse {
    let info = match require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Config.*").await {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    let mut msgs = Vec::new();
    if let Some(mb) = req.memory_mb {
        match qmp_hotplug_memory(id, mb).await {
            Ok(m) => msgs.push(m),
            Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
        }
    }
    if let Some(c) = req.cores {
        match qmp_hotplug_vcpu(id, c).await {
            Ok(m) => msgs.push(m),
            Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
        }
    }
    if let Some(gb) = req.disk_gb {
        match qmp_hotplug_disk(id, gb).await {
            Ok(m) => msgs.push(m),
            Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
        }
    }
    if let Some(ref br) = req.nic_bridge {
        if !br.trim().is_empty() {
            match qmp_hotplug_nic(id, br, req.nic_vlan).await {
                Ok(m) => msgs.push(m),
                Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
            }
        }
    }
    let msg = if msgs.is_empty() { "No hotplug parameters provided".into() } else { msgs.join("; ") };
    state.tasks.record_instant("vm-hotplug", &format!("vm-{id}"), &Ok(())).await;
    record_audit(&info.username, "vm-hotplug", &format!("vm-{id}"), true, &msg);
    Json(json!({ "ok": true, "message": msg })).into_response()
}

// --- PVE 9 Parity Handlers (Mappings, IPSet/Options, SDN IPAM, HA Affinity, KSM, Groups, Notify Test) ---

async fn api_list_mappings(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_mappings() })).into_response()
}

async fn api_upsert_mapping(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<ResourceMapping>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let mid = req.id.clone();
    match upsert_mapping(req) {
        Ok(list) => {
            record_audit(&info.username, "mapping-upsert", &mid, true, "");
            (StatusCode::CREATED, Json(json!({ "data": list }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_mapping(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_mapping(&id) {
        Ok(list) => Json(json!({ "data": list })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_get_ksm(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": get_ksm_status() })).into_response()
}

async fn api_set_ksm(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<KsmUpdateRequest>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = set_ksm(req.enabled, req.pages_to_scan, req.sleep_millisecs);
    record_audit(&info.username, "node-ksm", "ksm", res.is_ok(), &format!("enabled={}", req.enabled));
    match res {
        Ok(st) => Json(json!({ "ok": true, "data": st })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_test_notifications(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Option<Json<TestNotifyRequest>>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let req = body.map(|Json(b)| b);
    let title = req.as_ref().and_then(|r| r.title.as_deref()).unwrap_or("TimelyVE Test Alert");
    let msg = req.as_ref().and_then(|r| r.message.as_deref()).unwrap_or("Notification delivery check from TimelyVE.");
    let target = req.as_ref().and_then(|r| r.target.as_deref());
    let matcher = req.as_ref().and_then(|r| r.matcher.as_deref());
    let result = dispatch_notification_filtered(title, msg, target, matcher).await;
    record_test_notification(title, &result);
    match result {
        Ok(targets) => Json(json!({ "ok": true, "delivered": targets })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_fw_ipsets(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_ipsets() })).into_response()
}

async fn api_add_fw_ipset(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<FwIpSetRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match add_ipset(&req.name, &req.cidrs, req.comment.as_deref().unwrap_or("")) {
        Ok(list) => (StatusCode::CREATED, Json(json!({ "data": list }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_del_fw_ipset(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_ipset(&name) {
        Ok(list) => Json(json!({ "data": list })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_get_fw_options(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": get_fw_options() })).into_response()
}

async fn api_save_fw_options(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<FwOptions>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match save_fw_options(req) {
        Ok(opts) => Json(json!({ "ok": true, "data": opts })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_sdn_ipam(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_sdn_ipam() })).into_response()
}

async fn api_sdn_ipam_allocate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SdnAllocRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_write(&state, &headers).await { return e.into_response(); }
    match allocate_sdn_ip(&req.vnet) {
        Ok(ip) => Json(json!({ "ok": true, "vnet": req.vnet, "ip": ip })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_sdn_frr(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": frr_status() })).into_response()
}

async fn api_sdn_frr_apply(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = apply_frr_live();
    state.tasks.record_instant("sdn-frr-apply", "frr", &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(msg) => {
            record_audit(&info.username, "sdn-frr-apply", "frr", true, &msg);
            Json(json!({ "ok": true, "message": msg, "data": frr_status() })).into_response()
        }
        Err(e) => {
            record_audit(&info.username, "sdn-frr-apply", "frr", false, &e);
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response()
        }
    }
}

#[derive(Deserialize)]
struct CephOsdActionReq {
    weight: Option<f64>,
}

async fn api_ceph_osd_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, action)): Path<(u32, String)>,
    body: Option<Json<CephOsdActionReq>>,
) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let weight = body.and_then(|b| b.weight);
    let target = format!("osd.{id}");
    let res = ceph_osd_action(id, &action, weight);
    state.tasks.record_instant(&format!("ceph-osd-{action}"), &target, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(msg) => {
            record_audit(&info.username, &format!("ceph-osd-{action}"), &target, true, &msg);
            Json(json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => {
            record_audit(&info.username, &format!("ceph-osd-{action}"), &target, false, &e);
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response()
        }
    }
}

async fn api_update_ceph_pool(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<UpdateCephPoolRequest>,
) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = update_ceph_pool(&name, req);
    state.tasks.record_instant("ceph-pool-update", &name, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(msg) => {
            record_audit(&info.username, "ceph-pool-update", &name, true, &msg);
            Json(json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => {
            record_audit(&info.username, "ceph-pool-update", &name, false, &e);
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response()
        }
    }
}

async fn api_pbs_snapshots(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_pbs_snapshots().await })).into_response()
}

async fn api_list_pbs_jobs(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_pbs_jobs() })).into_response()
}

async fn api_add_pbs_job(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<AddPbsJobRequest>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    match add_pbs_job(req) {
        Ok(j) => {
            record_audit(&info.username, "pbs-job-add", &format!("pbs-job-{}", j.id), true, &format!("kind={} repo={}", j.kind, j.repository));
            (StatusCode::CREATED, Json(json!({ "ok": true, "data": j }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_pbs_job(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<u64>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    match delete_pbs_job(id) {
        Ok(()) => {
            record_audit(&info.username, "pbs-job-del", &format!("pbs-job-{id}"), true, "");
            Json(json!({ "ok": true })).into_response()
        }
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_run_pbs_job(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<u64>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = run_pbs_job_now(id).await;
    state.tasks.record_instant("pbs-job-run", &format!("pbs-job-{id}"), &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(msg) => {
            record_audit(&info.username, "pbs-job-run", &format!("pbs-job-{id}"), true, &msg);
            Json(json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => {
            record_audit(&info.username, "pbs-job-run", &format!("pbs-job-{id}"), false, &e);
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response()
        }
    }
}

async fn api_list_esxi_sources(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_esxi_sources() })).into_response()
}

async fn api_upsert_esxi_source(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<UpsertEsxiSourceRequest>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    match upsert_esxi_source(req) {
        Ok(s) => {
            record_audit(&info.username, "esxi-source-save", &s.name, true, &format!("host={}", s.host));
            Json(json!({ "ok": true, "data": s })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_esxi_source(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    match delete_esxi_source(&name) {
        Ok(()) => {
            record_audit(&info.username, "esxi-source-del", &name, true, "");
            Json(json!({ "ok": true })).into_response()
        }
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_esxi_vms(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match list_esxi_vms(&name).await {
        Ok(vms) => Json(json!({ "data": vms })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_import_esxi_vm(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>, Json(req): Json<ImportEsxiVmRequest>) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let target_label = format!("esxi:{name}");
    let res = import_esxi_vm(&name, req).await;
    state.tasks.record_instant("esxi-import", &target_label, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(vmid) => {
            record_audit(&info.username, "esxi-import", &format!("vm-{vmid}"), true, &format!("source={name}"));
            (StatusCode::CREATED, Json(json!({ "ok": true, "vmid": vmid }))).into_response()
        }
        Err(e) => {
            record_audit(&info.username, "esxi-import", &target_label, false, &e);
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response()
        }
    }
}

async fn api_corosync_conf(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": read_or_render_corosync_conf() })).into_response()
}

async fn api_ceph_diagnostics(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": ceph_crush_and_logs() })).into_response()
}

#[derive(Deserialize)]
struct SriovRequest {
    bdf: String,
    numvfs: u32,
}

async fn api_vm_machine_types(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_qemu_machine_types() })).into_response()
}

async fn api_list_sriov(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": { "sriov": list_sriov_devices(), "mdev": list_mdev_devices() } })).into_response()
}

async fn api_set_sriov(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SriovRequest>,
) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = set_sriov_numvfs(&req.bdf, req.numvfs);
    record_audit(&info.username, "sriov-set", &req.bdf, res.is_ok(), &format!("numvfs={}", req.numvfs));
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_prune_backups(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BackupPruneRequest>,
) -> impl IntoResponse {
    let info = if req.dry_run {
        match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() }
    } else {
        match require_write(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() }
    };
    if !can_access_storage(&info, req.storage.as_deref(), !req.dry_run) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for /storage/{}", req.storage.as_deref().unwrap_or("local")) }))).into_response();
    }
    let st = req.storage.clone();
    let dry = req.dry_run;
    let res = tokio::task::spawn_blocking(move || {
        prune_backups_in(
            st.as_deref(),
            dry,
            req.keep_last,
            req.keep_daily,
            req.keep_weekly,
            req.keep_monthly,
            req.keep_yearly,
        )
    })
    .await
    .map_err(|e| e.to_string())
    .and_then(|r| r);
    if !dry {
        state.tasks.record_instant("backup-prune", req.storage.as_deref().unwrap_or("local"), &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
        record_audit(&info.username, "backup-prune", req.storage.as_deref().unwrap_or("local"), res.is_ok(), "");
    }
    match res {
        Ok((pruned, kept)) => Json(json!({ "ok": true, "dry_run": dry, "pruned": pruned, "kept": kept })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_ha_affinity(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_ha_affinity() })).into_response()
}

async fn api_upsert_ha_affinity(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<UpsertHaAffinityRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match upsert_ha_affinity(req) {
        Ok(list) => (StatusCode::CREATED, Json(json!({ "data": list }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_ha_affinity(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_ha_affinity(&name) {
        Ok(list) => Json(json!({ "data": list })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_groups(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let mut list = list_groups();
    if !can_audit_host(&info) {
        let me = session_acl_principal(&info);
        list.retain(|g| !info.external && g.members.contains(&me));
        for g in &mut list {
            g.members.retain(|m| *m == me);
        }
    }
    Json(json!({ "data": list })).into_response()
}

async fn api_upsert_group(State(state): State<AppState>, headers: HeaderMap, Json(req): Json<UpsertGroupRequest>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match upsert_group(req) {
        Ok(list) => (StatusCode::CREATED, Json(json!({ "data": list }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_group(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match delete_group(&name) {
        Ok(list) => Json(json!({ "data": list })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_cluster_proxy_upload(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<PeerPathQuery>,
    mut multipart: Multipart,
) -> impl IntoResponse {
    if let Err(e) = timely_core::cluster::validate_peer_proxy_path(&q.path) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
    }
    let info = match require_pve_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !peer_proxy_path_allowed(&info, "POST", &q.path) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for peer upload {}", q.path) }))).into_response();
    }
    let cookie = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
    let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
    while let Ok(Some(field)) = multipart.next_field().await {
        let fname = field.file_name().unwrap_or("upload.bin").to_string();
        let Ok(bytes) = field.bytes().await else {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Failed reading uploaded file bytes" }))).into_response();
        };
        let res = proxy_peer_upload(&q.node, &q.path, &bytes, &fname, PeerCreds { cookie, auth, on_behalf_role: Some(&info.role) }).await;
        record_audit(&info.username, "peer-proxy-upload", &format!("{}:{}", q.node, q.path), res.is_ok(), &fname);
        return match res {
            Ok(v) => Json(v).into_response(),
            Err(e) => (StatusCode::BAD_GATEWAY, Json(json!({ "error": e }))).into_response(),
        };
    }
    (StatusCode::BAD_REQUEST, Json(json!({ "error": "No multipart file uploaded" }))).into_response()
}

async fn api_cluster_proxy_download(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<PeerPathQuery>,
) -> impl IntoResponse {
    if let Err(e) = timely_core::cluster::validate_peer_proxy_path(&q.path) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
    }
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    if !peer_proxy_path_allowed(&info, "GET", &q.path) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": format!("ACL denied for peer download {}", q.path) }))).into_response();
    }
    let cookie = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
    let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
    match proxy_peer_download_bytes(&q.node, &q.path, PeerCreds { cookie, auth, on_behalf_role: Some(&info.role) }).await {
        Ok((bytes, ctype)) => {
            let ct = ctype.unwrap_or_else(|| "application/octet-stream".into());
            let mut hdr = HeaderMap::new();
            if let Ok(hv) = HeaderValue::from_str(&ct) {
                hdr.insert(header::CONTENT_TYPE, hv);
            }
            let base = q.path.split('?').next().unwrap_or(&q.path);
            let fname = base
                .trim_end_matches("/download")
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')))
                .unwrap_or("download.bin");
            if let Ok(disp) = HeaderValue::from_str(&format!("attachment; filename=\"{fname}\"")) {
                hdr.insert(header::CONTENT_DISPOSITION, disp);
            }
            (StatusCode::OK, hdr, Body::from(bytes)).into_response()
        }
        Err(e) => (StatusCode::BAD_GATEWAY, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_cluster_tasks(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_auth(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let local_host = fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()).unwrap_or_else(|_| "timelyve".into());
    let mut merged: Vec<serde_json::Value> = Vec::new();
    // Peers do not know who asks. They hand out all tasks to this node, and
    // it leaves out what the user may not see.
    let audit = can_audit_host(&info);
    let peer_role = if audit { info.role.as_str() } else { "PVEAuditor" };
    for t in state.tasks.list().await {
        if !audit && !can_see_task(&info, &t.user, &t.action, &t.target) {
            continue;
        }
        if let Ok(mut v) = serde_json::to_value(&t) {
            if let Some(obj) = v.as_object_mut() {
                obj.insert("node".into(), json!(local_host));
            }
            merged.push(v);
        }
    }
    if let Some(cl) = load_cluster() {
        let cookie = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
        let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
        for peer in cl.nodes.into_iter().filter(|n| n.name != local_host) {
            if let Ok(resp) = proxy_peer_api(&peer.name, "GET", "/api/v1/tasks", None, PeerCreds { cookie, auth, on_behalf_role: Some(peer_role) }).await {
                if let Some(arr) = resp.get("data").and_then(|d| d.as_array()) {
                    for item in arr {
                        let text = |k: &str| item.get(k).and_then(|v| v.as_str()).unwrap_or_default();
                        // Accounts on another node are not the ones here.
                        if !audit && !can_see_task(&info, "", text("action"), text("target")) {
                            continue;
                        }
                        let mut v = item.clone();
                        if let Some(obj) = v.as_object_mut() {
                            obj.insert("node".into(), json!(peer.name));
                        }
                        merged.push(v);
                    }
                }
            }
        }
    }
    merged.sort_by(|a, b| {
        let ta = a.get("started_at").and_then(|x| x.as_u64()).unwrap_or(0);
        let tb = b.get("started_at").and_then(|x| x.as_u64()).unwrap_or(0);
        tb.cmp(&ta)
    });
    merged.truncate(200);
    Json(json!({ "data": merged })).into_response()
}

async fn api_get_ha_maintenance(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": get_ha_maintenance() })).into_response()
}

async fn api_set_ha_maintenance(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<HaMaintRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    match set_ha_maintenance(&req.node, req.enabled) {
        Ok(st) => {
            let act = if req.enabled { "ha-maint-enable" } else { "ha-maint-disable" };
            let evacuated = if req.enabled {
                evacuate_node_ha_guests(&req.node).await
            } else {
                Vec::new()
            };
            state.tasks.record_instant(act, &req.node, &Ok(())).await;
            Json(json!({ "ok": true, "data": st, "evacuated": evacuated })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_get_metrics_config(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    let mut cfg = get_metric_server_config();
    if !cfg.token.is_empty() {
        cfg.token = "********".into();
    }
    Json(json!({ "data": cfg })).into_response()
}

async fn api_save_metrics_config(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut cfg): Json<MetricServerConfig>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    if cfg.token == "********" {
        cfg.token = get_metric_server_config().token;
    }
    match save_metric_server_config(cfg) {
        Ok(mut saved) => {
            if !saved.token.is_empty() {
                saved.token = "********".into();
            }
            Json(json!({ "ok": true, "data": saved })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_ceph_join(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = sync_ceph_to_cluster().await;
    record_audit(&info.username, "ceph-join", "cluster", res.is_ok(), "");
    match res {
        Ok(cnt) => Json(json!({ "ok": true, "message": format!("Joined {cnt} peer node(s) to Ceph cluster"), "joined": cnt })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_list_ceph_osds(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_host_audit(&state, &headers).await { return e.into_response(); }
    Json(json!({ "data": list_ceph_osds() })).into_response()
}

async fn api_delete_ceph_pool(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let info = match require_admin(&state, &headers).await { Ok(i) => i, Err(e) => return e.into_response() };
    let res = delete_ceph_pool(&name);
    record_audit(&info.username, "ceph-pool-delete", &name, res.is_ok(), "");
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_zfs_snap_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ZfsSnapActionRequest>,
) -> impl IntoResponse {
    if let Err(e) = require_admin(&state, &headers).await { return e.into_response(); }
    let res = zfs_snapshot_action(&req.target, &req.action);
    state.tasks.record_instant(&format!("zfs-snap-{}", req.action), &req.target, &res.as_ref().map(|_| ()).map_err(|e| e.clone())).await;
    match res {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_revert_vm_pending(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Config.*").await {
        return e.into_response();
    }
    match revert_vm_pending(id) {
        Ok(cfg) => Json(json!({ "ok": true, "data": vm_json(cfg) })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_vm_agent_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, action)): Path<(u32, String)>,
) -> impl IntoResponse {
    let need = if matches!(action.as_str(), "shutdown" | "reboot" | "fsfreeze" | "fsthaw" | "fstrim") {
        "VM.PowerMgmt"
    } else {
        "VM.Audit"
    };
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), need).await {
        return e.into_response();
    }
    match qga_exec(id, &action).await {
        Ok(val) => Json(json!({ "ok": true, "data": val })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_dump_vm_cloudinit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<u32>,
) -> impl IntoResponse {
    if let Err(e) = require_priv(&state, &headers, &format!("/vms/{id}"), "VM.Audit").await {
        return e.into_response();
    }
    match dump_cloudinit_config(id) {
        Ok(val) => Json(json!({ "data": val })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[cfg(test)]
mod console_banner_tests {
    use super::ConsoleBannerFilter;

    #[test]
    fn sanitizes_raw_lxc_console_errors() {
        let raw = "lxc-console: tester: ../src/lxc/commands.c: lxc_cmd_get_tty_fd: 1217 Bad file descriptor - Denied access to tty\r\n";
        let out = super::sanitize_console_error(raw);
        assert!(!out.contains("Bad file descriptor"), "{out}");
        assert!(out.contains("menyambung ulang"), "{out}");
        assert_eq!(super::sanitize_console_error("root@tester:~# "), "root@tester:~# ");
    }

    #[test]
    fn strips_lxc_console_banner() {
        let mut f = ConsoleBannerFilter::new(true);
        let out = f.feed("Connected to tty 0\r\nType <Ctrl+a q> to exit the console, <Ctrl+a Ctrl+a> to enter Ctrl+a itself\r\n\r\ntester login: ");
        assert_eq!(out, "\r\ntester login: ");
    }

    #[test]
    fn strips_banner_split_across_chunks() {
        let mut f = ConsoleBannerFilter::new(true);
        assert_eq!(f.feed("Connected to tty 0\r\n"), "");
        assert_eq!(f.feed("Type <Ctrl+a q> to exit the console\r\nlogin: "), "login: ");
    }

    #[test]
    fn prompt_after_banner_in_own_chunk_is_not_held() {
        let mut f = ConsoleBannerFilter::new(true);
        assert_eq!(f.feed("Connected to tty 0\r\nType <Ctrl+a q> to exit the console, <Ctrl+a Ctrl+a> to enter Ctrl+a itself\r\n"), "");
        assert_eq!(f.feed("tester login: "), "tester login: ");
    }

    #[test]
    fn partial_prompt_without_banner_is_not_held() {
        let mut f = ConsoleBannerFilter::new(true);
        assert_eq!(f.feed("yardanshaq login: "), "yardanshaq login: ");
    }

    #[test]
    fn later_output_is_untouched() {
        let mut f = ConsoleBannerFilter::new(true);
        assert_eq!(f.feed("login: root\r\n"), "login: root\r\n");
        assert_eq!(f.feed("Connected to tty 0\r\n"), "Connected to tty 0\r\n");
    }

    #[test]
    fn inactive_filter_passes_everything() {
        let mut f = ConsoleBannerFilter::new(false);
        assert_eq!(f.feed("Connected to tty 0\r\n"), "Connected to tty 0\r\n");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_task(id: &str, action: &str, target: &str, status: &str, user: &str, output: &str) -> timely_core::tasks::TaskEntry {
        timely_core::tasks::TaskEntry {
            id: id.into(),
            action: action.into(),
            target: target.into(),
            status: status.into(),
            started_at: 1,
            finished_at: Some(2),
            output: output.into(),
            node: "n1".into(),
            user: user.into(),
            pid: None,
        }
    }

    fn mk_audit(user: &str, action: &str, target: &str) -> timely_core::auth::AuditEvent {
        timely_core::auth::AuditEvent {
            ts: 1,
            user: user.into(),
            action: action.into(),
            target: target.into(),
            ok: true,
            detail: String::new(),
        }
    }

    fn session(username: &str, role: &str) -> SessionInfo {
        SessionInfo {
            username: username.into(),
            role: role.into(),
            expires_at: 0,
            external: false,
            token_id: None,
            realm: String::new(),
        }
    }

    #[test]
    fn join_token_is_visible_to_a_real_administrator_only() {
        let cl = ClusterState { cluster_name: "c".into(), join_token: "secret".into(), nodes: Vec::new() };
        let token = |info: SessionInfo| cluster_view_for(&info, Some(cl.clone())).unwrap().join_token;
        assert_eq!(token(session("root", "Administrator")), "secret");
        for (u, r) in [("a", "PVEAdmin"), ("b", "PVEAuditor"), ("c", "PVEVMUser"), ("@cluster", "Administrator")] {
            assert_eq!(token(session(u, r)), "********");
        }
        assert!(cluster_view_for(&session("root", "Administrator"), None).is_none());
    }

    #[test]
    fn only_who_can_change_a_guest_takes_its_lock() {
        let vm = GuestRef::Vm(4_000_000_005);
        let ct = GuestRef::Ct("zz-lock-test".into(), None);
        let admin = session("zz-admin", "PVEAdmin");
        // Nobody gets one for a guest that does not exist.
        for guest in [&vm, &ct] {
            assert!(!takes_lock(Some(&session("root", "Administrator")), guest));
            assert!(!busy::is_known(guest), "a request left a file");
        }
        let _making = busy::begin(&vm, "its creation").unwrap();
        assert!(takes_lock(Some(&session("root", "Administrator")), &vm));
        assert!(takes_lock(Some(&admin), &vm));
        // No login, only reading, and a user without rights on this guest.
        assert!(!takes_lock(None, &vm));
        assert!(!takes_lock(Some(&session("zz-reader", "PVEAuditor")), &vm));
        assert!(!takes_lock(Some(&session("zz-user", "PVEVMUser")), &vm));
        assert!(!takes_lock(Some(&SessionInfo { external: true, ..admin }), &vm));
        let _ = std::fs::remove_file("/run/timely/locks/vm-4000000005");
    }

    /// A handler with a privilege that is missing in the list would let a user
    /// who has nothing else change a guest without the lock.
    #[test]
    fn every_privilege_of_a_guest_handler_is_known_to_the_lock() {
        let source = include_str!("timely_daemon.rs").split("mod tests {").next().unwrap();
        let mut seen = 0;
        for rest in source.split("\"VM.").skip(1) {
            let name = format!("VM.{}", rest.split('"').next().unwrap());
            if !matches!(name.as_str(), "VM.Audit" | "VM.Console" | "VM.Monitor") {
                assert!(timely_core::auth::GUEST_CHANGES.contains(&name.as_str()), "{name}");
                seen += 1;
            }
        }
        assert!(seen > 20);
    }

    #[test]
    fn proxied_requests_are_capped_at_pveadmin() {
        let role = |v: Option<&str>| {
            let mut h = HeaderMap::new();
            if let Some(v) = v {
                h.insert("x-timely-cluster-role", HeaderValue::from_str(v).unwrap());
            }
            cluster_request_role(&h)
        };
        assert_eq!(role(None), "Administrator");
        assert_eq!(role(Some("Administrator")), "Administrator");
        for r in ["PVEAdmin", "PVEVMUser", "PVEAuditor", "", "administrator"] {
            assert_eq!(role(Some(r)), "PVEAdmin");
        }
        // The cap of a node with another product name in its headers counts too.
        let mut h = HeaderMap::new();
        h.insert("x-other-cluster-role", HeaderValue::from_static("PVEAdmin"));
        assert_eq!(cluster_request_role(&h), "PVEAdmin");
    }

    #[test]
    fn test_filter_tasks_status_query_limit() {
        let rows = vec![
            mk_task("UPID:1", "vm-create", "vm-100", "ok", "root", "done"),
            mk_task("UPID:2", "vm-start", "vm-100", "error", "ops", "oom"),
            mk_task("UPID:3", "ct-start", "ct-10", "error", "root", "failed"),
        ];
        let all = filter_tasks(rows.clone(), &TasksQuery::default());
        assert_eq!(all.len(), 3);
        let errs = filter_tasks(rows.clone(), &TasksQuery { status: Some("ERROR".into()), ..Default::default() });
        assert_eq!(errs.len(), 2);
        let q = filter_tasks(rows.clone(), &TasksQuery { query: Some("oom".into()), ..Default::default() });
        assert_eq!(q.len(), 1);
        assert_eq!(q[0].id, "UPID:2");
        let lim = filter_tasks(rows, &TasksQuery { status: Some("error".into()), limit: Some(1), ..Default::default() });
        assert_eq!(lim.len(), 1);
        assert_eq!(lim[0].id, "UPID:2");
    }

    #[test]
    fn test_filter_audit_action_user_limit() {
        let rows = vec![
            mk_audit("root", "login", "auth"),
            mk_audit("ops", "vm-start", "vm-100"),
            mk_audit("root", "vm-delete", "vm-100"),
        ];
        let by_user = filter_audit(rows.clone(), &AuditQuery { user: Some("ROOT".into()), ..Default::default() });
        assert_eq!(by_user.len(), 2);
        let by_act = filter_audit(rows.clone(), &AuditQuery { action: Some("vm-".into()), user: Some("root".into()), ..Default::default() });
        assert_eq!(by_act.len(), 1);
        assert_eq!(by_act[0].action, "vm-delete");
        let lim = filter_audit(rows, &AuditQuery { limit: Some(2), ..Default::default() });
        assert_eq!(lim.len(), 2);
    }

    #[test]
    fn a_limited_user_sees_own_tasks_and_no_host() {
        let who = |name: &str, role: &str, external: bool| SessionInfo {
            username: name.into(), role: role.into(), expires_at: 0, external, token_id: None, realm: "corp".into(),
        };
        for role in ["Administrator", "PVEAdmin", "PVEAuditor"] {
            assert!(can_audit_host(&who("zz-test", role, false)), "{role}");
        }
        let user = who("zz-test", "PVEVMUser", false);
        assert!(!can_audit_host(&user));
        assert!(can_see_task(&user, "zz-test", "apt-update", "3 upgradable"));
        assert!(!can_see_task(&user, "root", "vm-start", "vm-100"));
        // An account of the same name from elsewhere is someone else.
        assert!(!can_see_task(&who("zz-test", "PVEVMUser", true), "zz-test", "vm-start", "vm-100"));
        assert!(!can_see_task(&who("@cluster", "PVEVMUser", false), "@cluster", "vm-start", "vm-100"));
        assert!(!can_see_scope(&user, "vm:100") && !can_see_scope(&user, "datacenter") && !can_see_scope(&user, "vm:"));
    }
}
