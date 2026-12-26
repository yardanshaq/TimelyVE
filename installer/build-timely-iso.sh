#!/usr/bin/env bash
# TimelyVE installer ISO builder.
# Debian 13 base image (squashfs, offline) + live TUI installer,
# hybrid BIOS+UEFI GRUB. TimelyVE installer image builder.
# slimmed: no ZFS DKMS compile, no X/Chromium kiosk (TUI installer on tty1).
# Usage: build-timely-iso.sh [version] [deb-path] [installer-bin] [out-dir]
set -euo pipefail
# shellcheck source=installer/image-secrets.sh
. "$(dirname "$(readlink -f "$0")")/image-secrets.sh"

VERSION="${1:-1.1.0}"
DEB_PATH="${2:-build/timelyve_${VERSION}_amd64.deb}"
INSTALLER_BIN="${3:-target/release/timely-installer}"
OUT_DIR="${4:-build}"

if [ "$(id -u)" -ne 0 ]; then
  echo "Error: build-timely-iso.sh must run as root." >&2
  exit 1
fi
[ -f "$DEB_PATH" ] || { echo "Error: .deb not found: $DEB_PATH" >&2; exit 1; }
[ -f "$INSTALLER_BIN" ] || { echo "Error: installer binary not found: $INSTALLER_BIN" >&2; exit 1; }
DEB_PATH="$(readlink -f "$DEB_PATH")"
INSTALLER_BIN="$(readlink -f "$INSTALLER_BIN")"
mkdir -p "$OUT_DIR"; OUT_DIR="$(readlink -f "$OUT_DIR")"

WORK_DIR=$(mktemp -d "${OUT_DIR}/.timely-iso-XXXXXX")
ISO_ROOT="${WORK_DIR}/iso"
BASE_ROOT="${WORK_DIR}/base-rootfs"
LIVE_ROOT="${WORK_DIR}/live-rootfs"

cleanup() {
  for root in "$BASE_ROOT" "$LIVE_ROOT"; do
    for m in dev/shm dev/pts dev/null dev/zero dev/full dev/random dev/urandom dev/tty dev/console dev proc sys run; do
      umount -lf "${root}/${m}" 2>/dev/null || true
    done
    umount -lf "$root" 2>/dev/null || true
  done
  # Device nodes / lazy-unmounted bind mounts can stay busy on CI runners;
  # cleanup failure must never fail an otherwise successful ISO build.
  rm -rf "$WORK_DIR" 2>/dev/null || true
}
# Preserve the build's own exit status; cleanup is best-effort only.
trap 'rc=$?; cleanup || true; exit "$rc"' EXIT

# mmdebstrap apt cache dir must exist (fresh CI runner has no ~/.cache).
mkdir -p "$HOME/.cache/timely-apt/archives/partial" || true
export TMPDIR="${TMPDIR:-/tmp}"
mkdir -p "$TMPDIR" || true

mkdir -p "${ISO_ROOT}/live" "${ISO_ROOT}/boot/grub"

mount_chroot() {
  local root="$1"
  mount --bind "$root" "$root"
  mount --make-rprivate "$root"
  chmod 1777 "${root}/tmp"
  mkdir -p "${root}/run" "${root}/dev/shm" "${root}/etc/initramfs-tools/conf.d"
  touch "${root}/etc/fstab"
  ln -sf /proc/self/mounts "${root}/etc/mtab"
  echo "RESUME=none" > "${root}/etc/initramfs-tools/conf.d/resume"
  # No bind-mount of host /dev or sysfs (denied in restricted build VMs):
  # create the minimal device nodes apt/dpkg need inside the rootfs.
  mkdir -p "${root}/dev/pts" "${root}/dev/shm"
  for dev in null zero full random urandom tty console; do
    touch "${root}/dev/${dev}" 2>/dev/null || true
    mount --bind "/dev/${dev}" "${root}/dev/${dev}" 2>/dev/null || true
  done
  ln -sf pts/ptmx "${root}/dev/ptmx" 2>/dev/null || true
  ln -sf /proc/self/fd "${root}/dev/fd" 2>/dev/null || true
  mount -t devpts devpts "${root}/dev/pts" -o gid=5,mode=620 2>/dev/null || true
  mount -t tmpfs tmpfs "${root}/dev/shm"
  mount -t proc proc "${root}/proc"
  mount -t tmpfs tmpfs "${root}/run"
  printf '#!/bin/sh\nexit 101\n' > "${root}/usr/sbin/policy-rc.d"
  chmod 0755 "${root}/usr/sbin/policy-rc.d"
}

umount_chroot() {
  local root="$1"
  rm -f "${root}/usr/sbin/policy-rc.d"
  for m in dev/shm dev/pts dev/null dev/zero dev/full dev/random dev/urandom dev/tty dev/console dev proc sys run; do
    umount -lf "${root}/${m}" 2>/dev/null || true
  done
  umount -lf "$root" 2>/dev/null || true
}

seed_apt() {
  local root="$1"
  cat > "${root}/etc/apt/sources.list" <<'EOF'
deb http://deb.debian.org/debian trixie main contrib non-free non-free-firmware
deb http://deb.debian.org/debian trixie-updates main contrib non-free non-free-firmware
deb http://security.debian.org/debian-security trixie-security main contrib non-free non-free-firmware
EOF
  echo 'Acquire::ForceIPv4 "true";' > "${root}/etc/apt/apt.conf.d/99force-ipv4"
  # Build chroot: apt sandbox user cannot use the egress proxy; run as root
  # and pass the build host proxy through when present.
  echo 'APT::Sandbox::User "root";' > "${root}/etc/apt/apt.conf.d/99build-sandbox"
  if [ -n "${http_proxy:-}" ]; then
    printf 'Acquire::http::Proxy "%s";\nAcquire::https::Proxy "%s";\n' "$http_proxy" "${https_proxy:-$http_proxy}" > "${root}/etc/apt/apt.conf.d/99build-proxy"
  fi
  # Build-time DNS (e.g. egress proxy hostname); removed before squashfs.
  cp /etc/resolv.conf "${root}/etc/resolv.conf" 2>/dev/null || true
}

if [ ! -f /usr/share/debootstrap/scripts/trixie ]; then
  ln -sf /usr/share/debootstrap/scripts/sid /usr/share/debootstrap/scripts/trixie
fi

echo "=== [1/4] Bootstrapping TimelyVE base OS (Debian 13 + KVM/QEMU + LXC) ==="
# mmdebstrap runs apt on the build host (proxy-safe), unlike chroot apt.
mmdebstrap --arch=amd64 --aptopt="Dir::Cache::Archives=$HOME/.cache/timely-apt/archives" --variant=minbase \
  --components=main,contrib,non-free,non-free-firmware \
  --include=systemd,systemd-sysv,udev,dbus,kmod,procps,iputils-ping,nano,less,linux-image-amd64,initramfs-tools,zstd,xz-utils,bzip2,busybox,e2fsprogs,ca-certificates,curl,wget,gnupg,rsync,jq,openssh-server,sudo,iproute2,ifupdown2,isc-dhcp-client,bridge-utils,dnsmasq,iptables,gdisk,grub-common,grub2-common,grub-pc-bin,grub-efi-amd64-bin,efibootmgr,qemu-system-x86,qemu-utils,novnc,libjs-xterm,ovmf,swtpm,swtpm-tools,lxc,lxcfs,uidmap,nftables,genisoimage,openssl,pciutils,usbutils,nfs-common,cifs-utils,smartmontools,hdparm,mdadm,lvm2,thin-provisioning-tools,btrfs-progs,xfsprogs,ntfs-3g,samba,lzop,firmware-linux-free,firmware-misc-nonfree,intel-microcode,amd64-microcode,attr,openssh-client,parted,dosfstools,squashfs-tools \
  trixie "$BASE_ROOT" \
  "deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] http://deb.debian.org/debian trixie main contrib non-free non-free-firmware" \
  "deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] http://deb.debian.org/debian trixie-updates main contrib non-free non-free-firmware" \
  "deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] http://security.debian.org/debian-security trixie-security main contrib non-free non-free-firmware"
seed_apt "$BASE_ROOT"
echo "timelyve" > "${BASE_ROOT}/etc/hostname"
cat > "${BASE_ROOT}/etc/hosts" <<'EOF'
127.0.0.1 localhost
127.0.1.1 timelyve.local timelyve
EOF
mount_chroot "$BASE_ROOT"
chroot "$BASE_ROOT" /bin/bash -e <<'CHROOT_BASE'
export DEBIAN_FRONTEND=noninteractive
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
KVER=$(ls /lib/modules | sort -V | tail -n1)
update-initramfs -u -k "$KVER"
mkdir -p /etc/ssh/sshd_config.d
echo "PermitRootLogin yes" > /etc/ssh/sshd_config.d/99-timely-root.conf
CHROOT_BASE

cp "$DEB_PATH" "${BASE_ROOT}/tmp/timelyve.deb"
chroot "$BASE_ROOT" /bin/bash -e <<'CHROOT_TIMELY'
export DEBIAN_FRONTEND=noninteractive
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
apt-get install -y /tmp/timelyve.deb
rm -f /tmp/timelyve.deb
# First-boot: generate a per-machine TLS cert (never baked into the image)
# and refresh the console banner with the real IP, before the panel starts.
cat > /usr/local/sbin/timely-firstboot <<'FB'
#!/bin/sh
set -eu
mkdir -p /etc/timely/tls
if [ ! -f /etc/timely/tls/cert.pem ]; then
  HN=$(hostname -s 2>/dev/null || echo timelyve)
  IP=$(hostname -I 2>/dev/null | awk '{print $1}' || true)
  SAN="DNS:${HN},DNS:timelyve,DNS:localhost,IP:127.0.0.1"
  [ -n "$IP" ] && SAN="${SAN},IP:${IP}"
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout /etc/timely/tls/key.pem -out /etc/timely/tls/cert.pem \
    -days 3650 -subj "/CN=${HN}/O=TimelyVE" \
    -addext "subjectAltName=${SAN}" >/dev/null 2>&1
  chown -R timely-proxy:timely-proxy /etc/timely/tls || true
  chmod 0600 /etc/timely/tls/key.pem; chmod 0644 /etc/timely/tls/cert.pem
fi
/usr/sbin/timely-banner >/dev/null 2>&1 || true
FB
chmod 0755 /usr/local/sbin/timely-firstboot
cat > /etc/systemd/system/timely-firstboot.service <<'UNIT'
[Unit]
Description=TimelyVE first-boot TLS + console banner
After=network-online.target timely-dhcp.service
Wants=network-online.target
Before=timely-proxy.service timely-banner.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/timely-firstboot
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
UNIT
systemctl enable timely-firstboot.service
# Management network must come up by itself after install: ifupdown
# brings up vmbr0 (DHCP/static per installer choice) and timely-dhcp
# retries DHCP until vmbr0 really has an IPv4 lease (Hyper-V synthetic
# NICs can miss the first one-shot attempt), then refreshes the banner.
systemctl enable networking.service timely-dhcp.service
apt-get clean
rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/*
CHROOT_TIMELY
umount_chroot "$BASE_ROOT"
rm -f "${BASE_ROOT}/etc/resolv.conf" "${BASE_ROOT}/etc/apt/apt.conf.d/99build-proxy" "${BASE_ROOT}/etc/apt/apt.conf.d/99build-sandbox"

echo "=== [2/4] Compressing base image ==="
scrub_image_secrets "$BASE_ROOT"
# Not in /live: the live system stacks every image in there, and the one that
# is last in the alphabet would hide the installer.
mkdir -p "${ISO_ROOT}/timelyve"
mksquashfs "$BASE_ROOT" "${ISO_ROOT}/timelyve/base.squashfs" -comp zstd -b 1M -noappend -quiet
assert_image_has_no_secrets "${ISO_ROOT}/timelyve/base.squashfs"
rm -rf "$BASE_ROOT" || true

echo "=== [3/4] Bootstrapping live installer environment ==="
mmdebstrap --arch=amd64 --aptopt="Dir::Cache::Archives=$HOME/.cache/timely-apt/archives" --variant=minbase \
  --components=main,contrib,non-free,non-free-firmware \
  --include=systemd,systemd-sysv,udev,dbus,kmod,procps,linux-image-amd64,initramfs-tools,live-boot,zstd,busybox,e2fsprogs,lvm2,xfsprogs,btrfs-progs,parted,dosfstools,squashfs-tools,util-linux,eject,iproute2,kbd,ncurses-term,tzdata,efibootmgr,grub-efi-amd64-bin,grub-pc-bin,firmware-linux-free,firmware-misc-nonfree \
  trixie "$LIVE_ROOT" \
  "deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] http://deb.debian.org/debian trixie main contrib non-free non-free-firmware" \
  "deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] http://deb.debian.org/debian trixie-updates main contrib non-free non-free-firmware" \
  "deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] http://security.debian.org/debian-security trixie-security main contrib non-free non-free-firmware"
seed_apt "$LIVE_ROOT"
echo "timely-installer" > "${LIVE_ROOT}/etc/hostname"
mount_chroot "$LIVE_ROOT"
chroot "$LIVE_ROOT" /bin/bash -e <<'CHROOT_LIVE'
export DEBIAN_FRONTEND=noninteractive
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
KVER=$(ls /lib/modules | sort -V | tail -n1)
update-initramfs -u -k "$KVER"
apt-get clean
rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/*
CHROOT_LIVE
umount_chroot "$LIVE_ROOT"

install -m 0755 "$INSTALLER_BIN" "${LIVE_ROOT}/usr/bin/timely-installer"
cat > "${LIVE_ROOT}/usr/local/bin/timely-installer-launch" <<'EOF'
#!/bin/sh
export TERM=xterm-256color
if grep -q 'timely.rescue' /proc/cmdline; then
  echo "TimelyVE rescue shell. Installer image: /run/live/medium/timelyve/base.squashfs"
  exec /bin/bash -l
fi
exec /usr/bin/timely-installer
EOF
chmod 0755 "${LIVE_ROOT}/usr/local/bin/timely-installer-launch"

mkdir -p "${LIVE_ROOT}/etc/systemd/system/getty@tty1.service.d"
cat > "${LIVE_ROOT}/etc/systemd/system/getty@tty1.service.d/override.conf" <<'EOF'
[Service]
ExecStart=
ExecStart=-/usr/local/bin/timely-installer-launch
Environment=TERM=xterm-256color
StandardInput=tty
StandardOutput=tty
StandardError=tty
TTYPath=/dev/tty1
TTYReset=yes
TTYVHangup=yes
Restart=on-failure
EOF

rm -f "${LIVE_ROOT}/etc/resolv.conf" "${LIVE_ROOT}/etc/apt/apt.conf.d/99build-proxy" "${LIVE_ROOT}/etc/apt/apt.conf.d/99build-sandbox"
cp "${LIVE_ROOT}"/boot/vmlinuz-* "${ISO_ROOT}/live/vmlinuz"
cp "${LIVE_ROOT}"/boot/initrd.img-* "${ISO_ROOT}/live/initrd.img"
scrub_image_secrets "$LIVE_ROOT"
mksquashfs "$LIVE_ROOT" "${ISO_ROOT}/live/filesystem.squashfs" -comp zstd -b 1M -noappend -quiet
assert_image_has_no_secrets "${ISO_ROOT}/live/filesystem.squashfs"
rm -rf "$LIVE_ROOT" || true

echo "=== [4/4] Building hybrid BIOS+UEFI ISO ==="
cat > "${ISO_ROOT}/boot/grub/grub.cfg" <<EOF
set default=0
set timeout=5
set color_normal=light-gray/black
set color_highlight=black/light-cyan

menuentry "Install TimelyVE ${VERSION} (Debian 13, erases target disk)" {
    linux /live/vmlinuz boot=live quiet loglevel=3
    initrd /live/initrd.img
}
menuentry "TimelyVE rescue shell (no install)" {
    linux /live/vmlinuz boot=live timely.rescue
    initrd /live/initrd.img
}
EOF

for image in "${ISO_ROOT}"/live/*.squashfs; do
  [ "$image" = "${ISO_ROOT}/live/filesystem.squashfs" ] || { echo "Error: $image would hide the installer" >&2; exit 1; }
done
OUT_ISO="${OUT_DIR}/timelyve-${VERSION}-amd64.iso"
VOL_ID=$(echo "TIMELYVE_${VERSION}" | tr '[:lower:]+.-' '[:upper:]___' | cut -c1-32)
grub-mkrescue -o "$OUT_ISO" "$ISO_ROOT" -- -volid "$VOL_ID"
(cd "$OUT_DIR" && sha256sum "$(basename "$OUT_ISO")" >> SHA256SUMS.tmp && sort -u SHA256SUMS.tmp > SHA256SUMS && rm SHA256SUMS.tmp)
ls -lh "$OUT_ISO"
