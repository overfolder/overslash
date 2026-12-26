# The hosted MCP gateways on one small GCE VM instead of Cloud Run
# (docs/design/gateway-vm-hosting.md). Modelled on Overfolder's app VM
# (overfolder/overfolder infra/iac/vm.tf).
#
# Each gateway entry with `placement != "cloudrun"` gets a site on the VM's
# Caddy, under the domain it already has:
#
#   vm_proxy  Caddy takes the domain's traffic and forwards it to the
#             gateway's Cloud Run service. Nothing of the gateway runs here.
#             This is the stage where DNS moves.
#   vm        The gateway's container runs here, on the same Postgres store,
#             and its Cloud Run service is gone. The container takes the
#             store's advisory lock as soon as Cloud Run lets go of it, so
#             one session never runs in two places.
#
# Cloud Run IAM's check (D159) moves to the edge: with `require_iam`, Caddy
# asks `idtoken-verify` (infra/gateway-vm/) for a Google ID token of the
# API's service account for `https://<domain>`, the token the API already
# sends. The API does not change.
#
# The VM converges itself: a systemd timer runs `ovs-deploy` every minute,
# which reads `ovs-config` from instance metadata, reads secrets from Secret
# Manager into tmpfs, and runs `docker compose up -d`. A change here is an
# in-place metadata update that lands within a minute, without SSH or a
# reboot.

variable "project_id" {
  type = string
}

variable "region" {
  type = string
}

variable "zone" {
  type = string
}

variable "base_prefix" {
  type = string
}

variable "deletion_protection" {
  type    = bool
  default = false
}

variable "machine_type" {
  type    = string
  default = "e2-small"
}

variable "data_disk_size_gb" {
  type        = number
  default     = 20
  description = "Caddy's certificates and each gateway's working files (WhatsApp's media cache: MEDIA_MAX_BYTES × sessions)."
}

variable "runtime" {
  type        = string
  default     = "runsc"
  description = "Docker runtime for the gateway containers: `runsc` (gVisor, as on Cloud Run) or `runc`."

  validation {
    condition     = contains(["runsc", "runc"], var.runtime)
    error_message = "runtime must be runsc or runc."
  }
}

variable "network_name" {
  type = string
}

variable "subnetwork_id" {
  type        = string
  description = "The gateways' subnet (modules/networking `gateway_subnet_id`)."
}

variable "db_network_tag" {
  type        = string
  default     = ""
  description = "Tag whose egress firewall reaches the gateway database's /32 on 5432 and no other private address (modules/cloud-sql-gateways). \"\" = no database."
}

variable "db_ip" {
  type    = string
  default = ""
}

variable "docker_hub_repository_name" {
  type        = string
  description = "Artifact Registry remote repository mirroring Docker Hub; every image on the VM is pulled through it."
}

variable "docker_hub_repository_url" {
  type = string
}

variable "api_service_account_email" {
  type        = string
  description = "The only identity whose ID token the edge accepts for a `require_iam` gateway."
}

variable "caddy_image" {
  type        = string
  description = "Docker Hub path, digest-pinned (pulled through the mirror)."
  default     = "library/caddy@sha256:c3d7ee5d2b11f9dc54f947f68a734c84e9c9666c92c88a7f30b9cba5da182adb" # 2.10
}

variable "verifier_image" {
  type        = string
  description = "Docker Hub path, digest-pinned: the Python that runs idtoken-verify.py (stdlib only)."
  default     = "library/python@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f" # 3.13-slim
}

variable "alert_channel_ids" {
  type        = list(string)
  default     = []
  description = "Notification channels for the VM's alerts (the P1 channels: modules/monitoring). Empty = no alert policy, as when alert_email is unset."
}

variable "gateways" {
  type = map(object({
    mode        = string # "proxy" | "local"
    domain      = string
    require_iam = bool
    upstream    = string # proxy: the Cloud Run service URL
    image       = string # local: fully qualified, digest-pinned
    port        = number
    env         = map(string)
    secrets     = map(string) # env name → GSM secret ID
    database    = bool
    mem_limit   = string
    data_uid    = number
  }))

  validation {
    condition     = alltrue([for k, g in var.gateways : contains(["proxy", "local"], g.mode)])
    error_message = "gateway mode must be proxy or local."
  }

  validation {
    condition     = alltrue([for k, g in var.gateways : g.mode != "proxy" || startswith(g.upstream, "https://")])
    error_message = "A proxy gateway needs its Cloud Run service URL as upstream."
  }

  validation {
    condition     = alltrue([for k, g in var.gateways : g.mode != "local" || can(regex("@sha256:[0-9a-f]{64}$", g.image))])
    error_message = "A local gateway's image must be digest-pinned."
  }
}

locals {
  name        = "${var.base_prefix}-gateways"
  network_tag = "${var.base_prefix}-gateway-vm"
  data_dir    = "/var/lib/ovs-gateways"
  registry    = split("/", var.docker_hub_repository_url)[0]
  files       = "${path.module}/../../gateway-vm"

  local_gateways = { for k, g in var.gateways : k => g if g.mode == "local" }
  any_database   = anytrue([for g in values(local.local_gateways) : g.database])

  config = jsonencode({
    project  = var.project_id
    data_dir = local.data_dir
    registry = local.registry
    runtime  = var.runtime
    db_ip    = var.db_ip
    edge = {
      caddy_image    = "${var.docker_hub_repository_url}/${var.caddy_image}"
      verifier_image = "${var.docker_hub_repository_url}/${var.verifier_image}"
      allowed_emails = [var.api_service_account_email]
    }
    gateways = {
      for k, g in var.gateways : k => {
        mode        = g.mode
        domain      = g.domain
        require_iam = g.require_iam
        upstream    = g.upstream
        image       = g.image
        port        = g.port
        env         = g.env
        secrets     = g.secrets
        database    = g.database
        mem_limit   = g.mem_limit
        data_uid    = g.data_uid
      }
    }
  })

  secret_ids = toset(flatten([for g in values(local.local_gateways) : values(g.secrets)]))
}

# --- Identity ------------------------------------------------------
#
# One account for the host. No container reaches the metadata server
# (ovs-deploy's firewall), so only the deploy loop and the Ops Agent act as
# it: they need logs, metrics, image pulls and the gateways' secrets.

resource "google_service_account" "vm" {
  account_id   = "${var.base_prefix}-gw-vm"
  project      = var.project_id
  display_name = "Gateway VM (${var.base_prefix})"
  description  = "Host of the hosted MCP gateways (docs/design/gateway-vm-hosting.md). Containers cannot use it."
}

resource "google_project_iam_member" "vm" {
  for_each = toset(["roles/logging.logWriter", "roles/monitoring.metricWriter"])

  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.vm.email}"
}

# One grant per secret (CASA 6.7.1, docs/compliance/casa/secrets-access-policy.md).
resource "google_secret_manager_secret_iam_member" "vm" {
  for_each = local.secret_ids

  project   = var.project_id
  secret_id = each.value
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.vm.email}"
}

resource "google_artifact_registry_repository_iam_member" "vm_docker_hub" {
  project    = var.project_id
  location   = var.region
  repository = var.docker_hub_repository_name
  role       = "roles/artifactregistry.reader"
  member     = "serviceAccount:${google_service_account.vm.email}"
}

# --- Network -------------------------------------------------------

resource "google_compute_address" "vm" {
  name    = "${local.name}-ip"
  project = var.project_id
  region  = var.region
}

# HTTP for the ACME challenge and the redirect, HTTPS for the gateways.
resource "google_compute_firewall" "web" {
  name    = "${local.name}-web"
  project = var.project_id
  network = var.network_name

  allow {
    protocol = "tcp"
    ports    = ["80", "443"]
  }

  source_ranges = ["0.0.0.0/0"]
  target_tags   = [local.network_tag]
}

# SSH only through IAP (OS Login); the VM has no other way in.
resource "google_compute_firewall" "iap_ssh" {
  name    = "${local.name}-iap-ssh"
  project = var.project_id
  network = var.network_name

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  source_ranges = ["35.235.240.0/20"]
  target_tags   = [local.network_tag]
}

# --- Disks ---------------------------------------------------------

resource "google_compute_disk" "data" {
  name    = "${local.name}-data"
  project = var.project_id
  type    = "pd-balanced"
  size    = var.data_disk_size_gb
  zone    = var.zone
}

# Daily snapshots of the data disk. Sessions are in Postgres (PITR), so this
# covers only Caddy's certificates and the media cache.
resource "google_compute_resource_policy" "data_snapshots" {
  name    = "${local.name}-data-snapshots"
  project = var.project_id
  region  = var.region

  snapshot_schedule_policy {
    schedule {
      daily_schedule {
        days_in_cycle = 1
        start_time    = "02:00"
      }
    }
    retention_policy {
      max_retention_days    = 7
      on_source_disk_delete = "KEEP_AUTO_SNAPSHOTS"
    }
  }
}

resource "google_compute_disk_resource_policy_attachment" "data_snapshots" {
  name    = google_compute_resource_policy.data_snapshots.name
  project = var.project_id
  disk    = google_compute_disk.data.name
  zone    = var.zone
}

# --- Instance ------------------------------------------------------

resource "google_compute_instance" "vm" {
  name         = local.name
  project      = var.project_id
  machine_type = var.machine_type
  zone         = var.zone
  # The database tag carries modules/cloud-sql-gateways' egress fence: the
  # gateway database's /32 on 5432, and no other private address.
  tags = compact([local.network_tag, local.any_database ? var.db_network_tag : ""])

  # Resizing stops and starts the VM: about a minute of downtime.
  allow_stopping_for_update = true
  deletion_protection       = var.deletion_protection

  boot_disk {
    initialize_params {
      image = "ubuntu-os-cloud/ubuntu-2404-lts-amd64"
      size  = 20
      type  = "pd-balanced"
    }
  }

  attached_disk {
    source      = google_compute_disk.data.self_link
    device_name = "ovs-data"
  }

  network_interface {
    subnetwork = var.subnetwork_id
    access_config {
      nat_ip = google_compute_address.vm.address
    }
  }

  service_account {
    email  = google_service_account.vm.email
    scopes = ["cloud-platform"]
  }

  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }

  # E2 live-migrates through host maintenance, so sockets stay open.
  scheduling {
    automatic_restart   = true
    on_host_maintenance = "MIGRATE"
  }

  # `metadata`, not `metadata_startup_script`: the latter forces a
  # replacement on change, the former updates in place.
  metadata = {
    enable-oslogin         = "TRUE"
    block-project-ssh-keys = "TRUE"
    startup-script         = file("${local.files}/startup.sh")
    ovs-deploy             = file("${local.files}/ovs-deploy")
    ovs-idtoken-verify     = file("${local.files}/idtoken-verify.py")
    ovs-ops-agent          = file("${local.files}/ops-agent.yaml")
    ovs-config             = local.config
  }

  labels = {
    role = "gateways"
  }

  lifecycle {
    # The image family resolves to a newer image over time; that must not
    # replace a running VM. The OS patches itself (unattended-upgrades).
    ignore_changes = [boot_disk[0].initialize_params[0].image]
  }

  depends_on = [
    google_project_iam_member.vm,
    google_secret_manager_secret_iam_member.vm,
    google_artifact_registry_repository_iam_member.vm_docker_hub,
  ]
}

# --- Alerts --------------------------------------------------------

# Disk over 80% for 15 minutes, on any filesystem; `device` names it. Ops
# Agent metric through a plain threshold filter, not PromQL: the metric type
# is built in, so the policy is valid on the apply that creates the VM, before
# the agent has reported anything (the "fails the first apply" trap Overfolder
# hit with PromQL policies). /dev/loop* are snap's read-only squashfs images,
# always full.
resource "google_monitoring_alert_policy" "high_disk" {
  count = length(var.alert_channel_ids) > 0 ? 1 : 0

  project      = var.project_id
  display_name = "[P1] ${var.base_prefix} Gateway VM High Disk Usage"
  combiner     = "OR"

  conditions {
    display_name = "A filesystem on the gateway VM is over 80% full"

    condition_threshold {
      filter          = "resource.type = \"gce_instance\" AND resource.labels.instance_id = \"${google_compute_instance.vm.instance_id}\" AND metric.type = \"agent.googleapis.com/disk/percent_used\" AND metric.labels.state = \"used\" AND NOT metric.labels.device = starts_with(\"/dev/loop\")"
      comparison      = "COMPARISON_GT"
      threshold_value = 80
      duration        = "900s"

      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_MEAN"
      }

      trigger {
        count = 1
      }
    }
  }

  notification_channels = var.alert_channel_ids

  alert_strategy {
    auto_close = "604800s"
  }

  documentation {
    content   = "A filesystem on the gateway VM (`${local.name}`) is over 80% full; the `device` label names it. **Boot disk:** usually old images. `ovs-docker-prune.timer` removes unused ones weekly; run it now with `sudo systemctl start ovs-docker-prune.service`. Container logs are capped (20 MB × 5 per container). **Data disk** (`/var/lib/ovs-gateways`): WhatsApp's media cache, `MEDIA_MAX_BYTES` per session. Lower it, or grow `gateway_vm.data_disk_size_gb` (pd-balanced resizes online, then `sudo resize2fs /dev/disk/by-id/google-ovs-data`). Runbook: docs/runbooks/hosted-gateways.md, \"Gateway VM\"."
    mime_type = "text/markdown"
  }
}

output "ip" {
  description = "Static address the gateways' domains point at (A records, at the registrar)."
  value       = google_compute_address.vm.address
}

output "name" {
  value = google_compute_instance.vm.name
}

output "zone" {
  value = google_compute_instance.vm.zone
}

output "service_account_email" {
  value = google_service_account.vm.email
}
