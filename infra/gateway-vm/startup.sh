#!/bin/bash
# Boot script for the gateway VM (docs/design/gateway-vm-hosting.md). GCE runs
# it as root on every boot, so every step is idempotent. Configuration lives in
# instance metadata and is applied by ovs-deploy; this script only prepares the
# host. Modelled on overfolder/overfolder infra/vm/startup.sh.
set -euo pipefail

MD=http://metadata.google.internal/computeMetadata/v1/instance/attributes
md() { curl -sSf -H 'Metadata-Flavor: Google' "$MD/$1"; }

DATA_DIR=$(md ovs-config | python3 -c 'import json,sys; print(json.load(sys.stdin)["data_dir"])')

# --- Data disk -----------------------------------------------------------
# Caddy's certificates and each gateway's working files (WhatsApp's media
# cache, Telegram's working session copy) live on their own disk, so a boot
# disk rebuilt from a newer image loses nothing. Sessions are in Postgres.
DEVICE=/dev/disk/by-id/google-ovs-data
if ! mountpoint -q "$DATA_DIR"; then
  mkdir -p "$DATA_DIR"
  if ! blkid "$DEVICE" >/dev/null 2>&1; then
    mkfs.ext4 -m 0 -E lazy_itable_init=0,lazy_journal_init=0 "$DEVICE"
  fi
  mount -o defaults,noatime,nodev,nosuid "$DEVICE" "$DATA_DIR"
  grep -q "$DEVICE" /etc/fstab || echo "$DEVICE $DATA_DIR ext4 defaults,noatime,nodev,nosuid,nofail 0 2" >> /etc/fstab
fi
chmod 711 "$DATA_DIR"

# --- Packages (first boot) -----------------------------------------------
# Ubuntu's own docker.io and compose v2: archive-signed.
if ! docker compose version >/dev/null 2>&1; then
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y docker.io docker-compose-v2 python3 gnupg
fi

# gVisor (runsc), from gVisor's signed apt repository: the sandbox Cloud Run
# gave each gateway. `runsc install` registers the runtime with Docker.
if ! command -v runsc >/dev/null 2>&1; then
  curl -fsSL https://gvisor.dev/archive.key | gpg --dearmor --yes -o /usr/share/keyrings/gvisor-archive-keyring.gpg
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/gvisor-archive-keyring.gpg] https://storage.googleapis.com/gvisor/releases release main" \
    > /etc/apt/sources.list.d/gvisor.list
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y runsc
fi
DOCKER_RESTART=0
if ! grep -q '"runsc"' /etc/docker/daemon.json 2>/dev/null; then
  runsc install
  DOCKER_RESTART=1
fi

if ! dpkg -s google-cloud-ops-agent >/dev/null 2>&1; then
  # Google's documented installer; it adds Google's signed apt repository.
  tmp=$(mktemp -d)
  curl -sSfo "$tmp/add-repo.sh" https://dl.google.com/cloudagents/add-google-cloud-ops-agent-repo.sh
  bash "$tmp/add-repo.sh" --also-install
  rm -rf "$tmp"
fi

# --- OS patching ----------------------------------------------------------
# unattended-upgrades is on by default for security updates. Reboot for a
# new kernel only at a fixed quiet time: about a minute of downtime, and
# WhatsApp/Telegram hold messages for an offline device meanwhile.
cat > /etc/apt/apt.conf.d/52ovs-reboot <<'APT'
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "03:00";
APT

# --- Deploy agent --------------------------------------------------------
md ovs-deploy > /usr/local/sbin/ovs-deploy.new
chmod 755 /usr/local/sbin/ovs-deploy.new
mv /usr/local/sbin/ovs-deploy.new /usr/local/sbin/ovs-deploy

# `ovs-compose ps`, `ovs-compose logs -f whatsapp`, …: compose with exactly
# the files ovs-deploy uses. Stop ovs-deploy.timer first for anything meant
# to last — the next run converges back within a minute.
cat > /usr/local/sbin/ovs-compose <<'SH'
#!/bin/sh
exec docker compose --project-name ovs --project-directory /etc/ovs \
  -f /etc/ovs/compose.json -f /run/ovs/env.json "$@"
SH
chmod 755 /usr/local/sbin/ovs-compose

# The container firewall goes in before Docker starts, so no container that
# Docker restarts at boot ever has a moment with the metadata server in reach.
cat > /etc/systemd/system/ovs-firewall.service <<'UNIT'
[Unit]
Description=Container firewall for the gateway VM (no metadata, no private ranges)
After=network-online.target
Wants=network-online.target
Before=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/ovs-deploy --firewall-only

[Install]
WantedBy=multi-user.target
UNIT

cat > /etc/systemd/system/ovs-deploy.service <<'UNIT'
[Unit]
Description=Converge the gateway VM onto instance metadata
After=docker.service network-online.target
Wants=network-online.target
Requires=docker.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/ovs-deploy
UNIT

cat > /etc/systemd/system/ovs-deploy.timer <<'UNIT'
[Unit]
Description=Run ovs-deploy every minute

[Timer]
OnBootSec=30s
OnUnitInactiveSec=60s

[Install]
WantedBy=timers.target
UNIT

# Every image bump leaves the previous image behind on the boot disk, and
# nothing else removes it (overfolder/overfolder#906 filled its dev VM's boot
# disk this way). Weekly: unused images and build cache older than 7 days.
# `until` compares the build time, and images any container uses are always
# kept. A rollback needs nothing local: ovs-deploy pulls by digest from
# Artifact Registry. Never volumes, containers or networks. The disk alert
# (modules/gateway-vm) is the backstop.
cat > /etc/systemd/system/ovs-docker-prune.service <<'UNIT'
[Unit]
Description=Prune unused Docker images and build cache older than 7 days
After=docker.service
Requires=docker.service

[Service]
Type=oneshot
ExecStart=/usr/bin/docker image prune --all --force --filter until=168h
ExecStart=/usr/bin/docker builder prune --all --force --filter until=168h
UNIT

cat > /etc/systemd/system/ovs-docker-prune.timer <<'UNIT'
[Unit]
Description=Run ovs-docker-prune weekly

[Timer]
OnCalendar=Sun *-*-* 04:00:00
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
UNIT

mkdir -p /etc/systemd/system/docker.service.d
cat > /etc/systemd/system/docker.service.d/ovs-firewall.conf <<'UNIT'
[Unit]
Requires=ovs-firewall.service
After=ovs-firewall.service
UNIT

systemctl daemon-reload
systemctl enable ovs-firewall.service
systemctl start ovs-firewall.service
# Only when the runtime was just registered: a re-run of this script (after
# it changed) must not bounce live sessions.
if [ "$DOCKER_RESTART" = 1 ]; then
  systemctl restart docker
fi
systemctl enable --now docker
systemctl enable --now ovs-deploy.timer ovs-docker-prune.timer
# What ovs-deploy compares against to notice a newer copy of this script.
md startup-script | sha256sum | cut -c1-16 > "$DATA_DIR/startup-script.sha"
# Converge now rather than in 30s; a failure here is retried by the timer.
systemctl start ovs-deploy.service || true
