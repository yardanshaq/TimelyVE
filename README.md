<p align="center">
  <img src="src/assets/og.png" alt="TimelyVE — Your Personal Cloud Hypervisor Panel" width="720">
</p>

<h1 align="center">TimelyVE</h1>

<p align="center">
  <strong>A hypervisor panel — KVM/QEMU virtual machines and
  LXC containers with a built-in NAS, in one lightweight Rust binary set
  for Debian 13 and Ubuntu hosts.</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-blue.svg" alt="License: AGPL-3.0"></a>
  <img src="https://img.shields.io/badge/backend-Rust-orange.svg" alt="Backend: Rust">
  <img src="https://img.shields.io/badge/version-1.1.0-informational.svg" alt="Version 1.1.0">
  <img src="https://img.shields.io/badge/platform-Debian%2013%20%7C%20Ubuntu-lightgrey.svg" alt="Platform: Debian 13 / Ubuntu">
  <img src="https://img.shields.io/badge/arch-x86__64-lightgrey.svg" alt="Architecture: x86_64">
</p>

<p align="center">
  <a href="#screenshots">Screenshots</a> ·
  <a href="#features">Features</a> ·
  <a href="#quick-install">Quick install</a> ·
  <a href="#requirements">Requirements</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#building-from-source">Building</a> ·
  <a href="#security-notes">Security</a> ·
  <a href="#roadmap">Roadmap</a> ·
  <a href="#license">License</a>
</p>

---

TimelyVE is a self-hosted virtualization panel that turns a homelab box, a
mini PC, a home server, or a cloud VPS into your own personal cloud. It
idles at roughly **150–250 MB of RAM**, serves a responsive web console on
`https://<host>:8006`, and manages guests, storage, networking, backups,
and access control from one place — no separate database server, no
heavyweight management stack.

Guests come up ready to use: new containers get SSH enabled with the
password from the creation wizard, report the **TimelyVE** host
identity, and can receive a full set of forwarded ports in one click when
the host sits behind a shared public IPv4 address.

## Screenshots

<p align="center">
  <img src="assets/summary-light.png" alt="TimelyVE datacenter summary with sample servers, light mode" width="860">
</p>

<p align="center">
  <img src="assets/login-light.png" alt="TimelyVE login, light mode" width="860">
</p>

## Features

| Area | What you get |
| --- | --- |
| **Virtual machines** | KVM/QEMU VMs with SeaBIOS/OVMF UEFI, cloud-init, snapshots, full/linked clones, templates, live disk resize, SPICE and noVNC consoles, ESXi import |
| **Containers** | Unprivileged LXC containers with one-click templates, first-boot SSH provisioning, staged create flow (Creating → Provisioning → Starting → Running) |
| **NAT Gateway** | Per-guest port forwarding on a shared public IPv4, one-click **full port pack** (SSH, common app/database ports, Minecraft Java & Bedrock), collision-safe random port allocation, CGNAT detection with clear in-panel warnings |
| **Guest networking** | Isolated guest bridge (`vmbr1`) with DHCP and NAT IPv4: guests on it are blocked from the host, the LAN, and link-local/CGNAT ranges (DNS excepted, which the host answers on the bridge). Created on new Debian installs unless a `vmbr1` already exists; TimelyVE stays off a bridge that another DHCP server serves. Guests bridged to `vmbr0` join the LAN directly, including its IPv6 |
| **Backups** | Scheduled backups with SHA-256 verification, retention policies, restore with checksum validation and identity regeneration, failure/overdue alerting |
| **Failure notifications** | Alarms for failed or overdue backups, disk pressure, stopped core services, stopped autostart guests, and repeated failed logins — via webhook, Gotify, or SMTP, with deduplication and delivery history |
| **Authentication** | Argon2id password hashing, **WebAuthn/FIDO2** and **TOTP** two-step login, LDAP/AD realms, RBAC, API tokens |
| **Console** | Real PTY web shell for node and containers, selection copy on desktop and mobile, light/dark design system, fully responsive layout |
| **Storage & NAS** | Directory, NFS, CIFS, ZFS, and LVM-thin pools; mdadm/Btrfs/ZFS RAID; S.M.A.R.T. monitoring; Samba (SMB) shares |
| **Cluster** | Multi-node clustering with a single-pane proxy, pinned TLS public keys between nodes (read over SSH), and atomic configuration sync |
| **API** | REST API under `/api/v1`, including an asynchronous create-job API with honest provisioning stages |
| **Timely Cloud** | Connects a public website where people manage their own servers: a key of its own, customers, and limits that this host enforces ([details](#timely-cloud)) |
| **Safety rails** | Node reboot/shutdown and bulk power actions require typing the exact node name; guest IP/SSH details with copyable connection lines on every summary page |

## Quick install

Two artifacts are published per release: a `.deb` for an existing
Debian/Ubuntu host, and a bootable `.iso` for a fresh machine. Download
them from the
[GitHub Releases](https://github.com/keyrafara/TimelyVE/releases) page
and verify your download against `SHA256SUMS` before installing:

```bash
sha256sum -c SHA256SUMS
```

### Option A — `.deb` on an existing Debian 13 / Ubuntu host

```bash
sudo apt install ./timelyve_<version>_amd64.deb
```

The panel then listens on `https://<host>:8006`. On first install a
one-time root password is generated and printed once by the package —
sign in with it and change it immediately. Reinstalling or upgrading
never overwrites your existing panel credentials or TLS certificate.

Ubuntu hosts use netplan for guest bridges instead of ifupdown; the
package accepts `netplan.io` as the alternative dependency and skips
Debian-only setup there.

### Option B — `.iso` on a fresh machine

1. Flash `timelyve-<version>-amd64.iso` to a USB drive (4 GB+).
2. Enable Intel VT-x / AMD-V in BIOS/UEFI and disable Secure Boot.
3. Boot the target machine from the USB drive and follow the installer.

> **Warning:** installation erases the selected OS disk. Back up anything
> on the target machine first.

The ISO installs fully offline (Debian 13 base, hybrid BIOS+UEFI). No
credentials, certificates, or SSH host keys are baked into the image — SSH
host keys are generated during installation, a per-machine TLS certificate
on first boot, and the console banner shows the node IP and panel URL when
it is ready.

> **Installed from an ISO up to `1.0.4+timely`?** Those images contained SSH
> host keys, so every machine installed from them shares the same ones.
> Regenerate them once on each such machine (SSH clients will then warn
> about the changed key):
>
> ```bash
> sudo sh -c 'rm -f /etc/ssh/ssh_host_* && ssh-keygen -A && systemctl restart ssh'
> ```

### First login

Open `https://<host>:8006` and sign in as `root`. Then, in order:

1. Change the root password.
2. Enroll a second factor — WebAuthn/FIDO2 security key or TOTP — under
   your user settings.
3. Create your first container or VM from the **Create** menu.
4. Configure a notification channel under **Datacenter → Notifications**
   so backup and service failures reach you outside the panel.
5. Schedule a verified backup job for anything you care about.

## Requirements

| | Minimum | Recommended |
| --- | --- | --- |
| CPU | 64-bit x86_64 with Intel VT-x or AMD-V | 4+ cores |
| RAM | 2 GB | 4 GB+ (plus guest allocations) |
| System disk | 16 GB | SSD, sized for guests and backups |
| Network | Ethernet recommended | Static IP or DHCP reservation |
| OS (`.deb`) | Debian 13 (Trixie) or Ubuntu with netplan | Debian 13 |

Cloud VPS hosts (Oracle, Azure, GCP, and similar) work well; open the
forwarded port range in the provider firewall/security group as well, or
guests stay unreachable from outside.

## Architecture

TimelyVE is a small set of Rust daemons supervised by systemd. The web UI
is embedded in the binary and served directly — there is no separate web
server to configure.

```text
Browser ──HTTPS :8006──▶ timely-proxy ──▶ timely-daemon ──▶ KVM/QEMU · LXC
                            │               │
                            │               ├─▶ storage pools · NAS/SMB
                            │               ├─▶ NAT gateway (nftables/iptables)
                            │               └─▶ backups · notifications
                            ├─▶ timely-statd   (metrics & status)
                            ├─▶ timely-ha      (watchdogs & failure alarms)
                            └─▶ timely-guests  (guest lifecycle)
```

| Component | Role |
| --- | --- |
| `timely-proxy` | HTTPS entry point on port 8006, serves the embedded panel UI, proxies API and console traffic |
| `timely-daemon` | Core API and orchestration: guests, storage, networking, backups, users |
| `timely-statd` | Host and guest metrics collection |
| `timely-ha` | Watchdogs: overdue backups, disk pressure, service and guest health, login-failure alarms |
| `timely-guests` | Guest lifecycle management |
| `timely` | Administration CLI |
| `timely-installer` | Offline TUI installer used by the ISO |

## Timely Cloud

Under **Datacenter → Timely Cloud** you connect a public website where
people manage their own servers, without an account in this panel. TimelyVE
does not include that website; it gives it a small API and keeps the limits.

- The website has **its own key**. It works for the requests below and for
  nothing else: no other guest, no user, no setting of the host. Keep it on
  the server of the website, never in the browser.
- Each **customer** has limits for servers, CPU cores, memory and disk. The
  website may set them. The limits for **all customers together** are set in
  the panel only, and follow from what the host has until you save others.
- New servers are unprivileged containers, made from the images you put on
  offer. Virtual machines cannot be made this way yet. A guest that exists
  already can be handed to a customer, who can then start and stop it, and
  nothing more.
- Every customer has **a network of their own** (`10.201.0.0/16` and the
  following ones). Servers of one customer reach each other and the internet,
  but no other customer, no other guest, not this host and not its LAN.
- Every new server gets **a port for SSH** on this host, and customers can open
  ten more. Set the public name and the range of ports in the panel. Behind a
  router, forward that range to the host.
- Backups are stored next to the servers and do not count as disk of the
  customer: up to three of their own and three nightly ones for each server.

Send `Authorization: TimelyCloud=<key>` with every request to `/api/v1/cloud`.
Answers have `data`, or `error` with a reason. `409` means that something else
is being done with the server at the moment. A suspended customer can only be
looked at, and their servers stopped.

| Request | What it does |
| --- | --- |
| `GET /info` | Version, images on offer, limits of a new customer, `public_host`, and `abilities`: what this host can do |
| `GET /customers`, `GET /customers/{id}` | Customers with limits, usage and servers |
| `POST /customers` | `{"id":"ann","name":"Ann","limits":{"servers":2,"cores":2,"memory_mb":2048,"disk_gb":20}}`; without `limits`, those of a new customer |
| `PUT /customers/{id}`, `DELETE /customers/{id}` | Change `name`, `limits`, `suspended`; remove a customer without servers |
| `POST /customers/{id}/servers` | `{"label":"web","image":"debian/trixie","cores":1,"memory_mb":512,"disk_gb":5,"password":"…","ssh_key":"…","request_id":"…"}` answers with a `job`. The same `request_id` makes no second server |
| `GET /jobs/{job}` | `stage`, `done`, `error`, and the `log` of a script |

These begin with `/customers/{id}/servers/{server}`:

| Request | What it does |
| --- | --- |
| `GET` | Status, size, address, usage, `ssh`, `ports`, `busy` |
| `PUT` | `{"cores":2,"memory_mb":1024,"disk_gb":10}`; a disk only grows. Answers with `restart_needed` |
| `DELETE` | Remove a stopped server with its disk, ports and backups |
| `POST /start`, `/stop`, `/restart`, `/kill` | |
| `POST /ports`, `DELETE /ports/{port}` | `{"port":8080,"protocol":"tcp","label":"web"}`; the host chooses the public port |
| `POST /password` | `{"password":"…"}` for root, while the server runs |
| `PUT /ssh-keys` | `{"keys":["…"]}` replaces the keys that came from the website |
| `POST /reinstall` | `{"image":"…","password":"…","ssh_key":"…"}` answers with a `job`. If it fails, the old system stays |
| `POST /setup` | `{"script":"…"}` runs it as root in the server, for up to 30 minutes, and answers with a `job` |
| `GET /backups`, `POST /backups` | List; make one, which answers with a `job` |
| `DELETE /backups/{backup}`, `POST /backups/{backup}/restore` | Restoring answers with a `job` |
| `PUT /backups/nightly` | `{"on":true}` |
| `POST /console` | `{"ticket":"…"}` for one console, valid for 30 seconds |

`GET /console?ticket=…` is a WebSocket and needs no key: binary frames are the
terminal in both directions, and a text frame `{"cols":80,"rows":24}` sets its
size.

## Building from source

You need a stable Rust toolchain and, for packaging, `dpkg-deb`. For the
ISO you additionally need root plus `mmdebstrap`, `squashfs-tools`,
`xorriso`, and GRUB EFI/PC binaries.

```bash
git clone https://github.com/keyrafara/TimelyVE.git
cd TimelyVE

sudo install -d -o "$(id -un)" /run/timely   # for the tests of the locks
cargo test --release        # unit tests
cargo build --release       # optimized binaries in target/release/

bash packaging/build-deb.sh build
# → build/timelyve_<version>_amd64.deb

sudo bash installer/build-timely-iso.sh <version> \
  build/timelyve_<version>_amd64.deb \
  target/release/timely-installer build
# → build/timelyve-<version>-amd64.iso
```

Releases are cut by pushing a `timelyve-v<version>` tag; the release
workflow builds the `.deb` and `.iso`, generates `SHA256SUMS`, and
publishes a GitHub Release automatically.

## Updating

Install the newer `.deb` over the existing one:

```bash
sudo apt install ./timelyve_<new-version>_amd64.deb
```

Panel data, guests, credentials, certificates, and NAT rules are
preserved across upgrades.

### From `timely-cloud` 1.0.6 to 1.0.9

TimelyVE 1.0.0 is the first release under its own name. It is newer than
`timely-cloud` 1.0.9, although the number is lower. Install it the same way.
`apt` says that it removes `timely-cloud` and installs `timelyve`: that is
the same panel under its new name. Guests keep running, and data, settings
and services stay where they are.

### From `timely-cloud` 1.0.5 or older

Up to 1.0.5 the package, commands, services and paths still had the name of
the project TimelyVE is based on. The upgrade to 1.0.6 moves a server to the
name `timely`; running guests keep running and nothing has to be set up
again.

> **Only `timely-cloud` 1.0.6 does this.** TimelyVE refuses to install over
> 1.0.5 or older, without changing anything: install 1.0.6 first, then
> TimelyVE. It is no longer listed under Releases; open an issue to get it.
> Before you leave 1.0.6, make new container backups. The ones made
> before the upgrade to 1.0.6 can only be restored with 1.0.6.

| | Before | Now |
|---|---|---|
| Command | `cero` | `timely` |
| Services | `cero-daemon`, `cero-proxy`, … | `timely-daemon`, `timely-proxy`, … |
| Settings | `/etc/default/cero-ve`, `CERO_…` | `/etc/default/timely`, `TIMELY_…` |
| Data | `/etc/cero-ve`, `/var/lib/cero-ve` | `/etc/timely`, `/var/lib/timely` |
| Metrics | `cero_…` | `timely_…` |
| Token header | `CeroAPIToken=` | `TimelyAPIToken=` (the old one still works) |

- The old command still works in 1.0.6 and is gone since 1.0.7.
- Links under the old paths stay, so scripts that use them keep working.
  Monitoring that reads the metrics by name has to be changed.
- Do not start the upgrade during a backup. If one runs, the upgrade waits.
- Started from the panel's own shell, the upgrade finishes in the background
  and the shell closes. The log is in `journalctl -u timely-migrate`.
- Upgrade all nodes of a cluster together. Until then guests cannot be
  migrated between old and new nodes, and failover waits.
- After an interruption, `systemctl start timely-migrate` or a reboot
  continues where it stopped.

## Security notes

- The panel is an administrative interface. Prefer reaching it over a
  VPN, a tunnel, or a firewalled network rather than exposing port 8006
  to the whole internet; if you do expose it, enable WebAuthn/TOTP and
  use a strong, unique root password.
- Only guests on the isolated `vmbr1` bridge are kept off the host and LAN;
  a guest bridged to `vmbr0` is a normal LAN member. Forwarded ports are
  public — treat every port pack entry as internet-facing.
- Cluster nodes need root SSH access to each other. A node is sent cluster
  credentials only over HTTPS and only after its public key was read over
  SSH during a sync; upgrade all nodes together.
- New containers enable root SSH password login with the wizard password
  for convenience. Switch to key-based login for anything long-lived.
- Backups are checksum-verified; still keep an off-host copy of anything
  you cannot afford to lose.
- Report security issues privately to the maintainer instead of opening
  a public issue with exploit details.

## Roadmap

- Live end-to-end verification of WebAuthn/TOTP, SPICE, ESXi import, and
  PBS jobs on production hosts
- Persistent guest identity across restore/clone in more edge cases
- Disk image import improvements
- Residual hardening: per-guest locking, honest create cancellation,
  console ownership for VM serial sessions
- ARM64 build once a target host is available

Deliberately out of scope: dedicated backup-server appliances, Ceph
clusters, SAN/multipath, and enterprise support repositories. TimelyVE
stays a personal-cloud panel, not a datacenter suite.

## Credits

TimelyVE is a fork of the open-source
[Cero VE](https://github.com/cerosphere/CeroVE) hypervisor (AGPL-3.0),
extended with its own panel design, NAT Gateway, verified
scheduled backups, failure notifications, and ready-to-use guest
provisioning. Upstream improvements are periodically ported in while
preserving these customizations.

## License

TimelyVE is licensed under the
[GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE). If you run
a modified version as a network service, the AGPL requires you to offer
the corresponding source to its users.
