# Shared Postgres for the platform-hosted MCP gateways that keep durable state
# (docs/runbooks/hosted-gateways.md). Today that is whatsapp-mcp-docker's
# whatsmeow store: each paired session's linked-device keys and its message
# cache.
#
# A separate instance from the API's, never a database on it: every Cloud SQL
# built-in user is a member of `cloudsqlsuperuser`, which reaches every
# database on its instance. A gateway user on the API's instance could read
# the vault. Here it reaches gateway data only.
#
# Private IP only, on the deployment's VPC (modules/networking), in dev and
# prod alike. TLS is required from the first connection: the instance refuses
# plaintext (`ENCRYPTED_ONLY`) and the DSN asks for it (`sslmode=require`).
# A gateway with a database reaches it through Direct VPC egress for private
# ranges only, under `network_tag`; the firewall below lets that tag reach
# this instance's address on 5432 and nothing else private. Its internet
# traffic (WhatsApp, Telegram) still leaves directly.
#
# It is never stopped at night: a paired session stays connected, so its
# store must stay up. The API's dev instance is.
#
# One logical database and one built-in user per gateway, both named after
# the runtime key, created through the Cloud SQL Admin API (no `postgresql`
# provider, so no second root that needs network reach to the instance). The
# DSN goes into its own GSM secret, read only by that gateway's identity.
#
# Isolation between gateways on this instance is by password only: both users
# sit in `cloudsqlsuperuser`. Fine while whatsapp is the only gateway with a
# database; a second one should either get its own instance or a
# `postgresql`-provider root that revokes CONNECT from PUBLIC per database.

variable "project_id" {
  type = string
}

variable "region" {
  type = string
}

variable "base_prefix" {
  type = string
}

variable "gateways" {
  type        = set(string)
  description = "Hosted runtime keys (`whatsapp`, …) that get a database, user and DSN secret here."
}

variable "tier" {
  type    = string
  default = "db-f1-micro"
}

variable "disk_size_gb" {
  type    = number
  default = 10
}

variable "zone" {
  type    = string
  default = "europe-west1-b"
}

variable "network_id" {
  type        = string
  description = "VPC the instance gets its private IP on (service-networking peering applied)."
}

variable "network_name" {
  type        = string
  description = "Same VPC, by name, for the gateway egress firewall."
}

variable "rotation" {
  type = object({
    period             = string
    next_rotation_time = string
    topic              = string
    labels             = map(string)
  })
  description = "Rotation settings for the DSN secrets (class `database`), from modules/secret-manager's `rotation` output."
}

# Postgres 18: GA and Cloud SQL's default major. Starts a version ahead of the
# API's instance (16), which moves up in a follow-up in-place upgrade.
resource "google_sql_database_instance" "gateways" {
  name             = "${var.base_prefix}-gateway-db"
  database_version = "POSTGRES_18"
  region           = var.region
  project          = var.project_id

  # Same two locks as the API's instance (modules/cloud-sql): it holds every
  # tenant's paired session. Dropping the last database-backed gateway fails
  # here until both are lifted on purpose.
  deletion_protection = true

  settings {
    # Cloud SQL defaults Postgres 18 to ENTERPRISE_PLUS, which only takes
    # db-perf-optimized-N-* tiers. Enterprise keeps the shared-core tiers
    # (db-f1-micro, db-g1-small) and matches the API's instance.
    edition           = "ENTERPRISE"
    tier              = var.tier
    disk_size         = var.disk_size_gb
    disk_autoresize   = true
    availability_type = "ZONAL"

    deletion_protection_enabled = true

    location_preference {
      zone = var.zone
    }

    ip_configuration {
      # Private IP only. No public address, so no Auth Proxy path from the
      # internet either; operators reach it from inside the VPC.
      ipv4_enabled    = false
      private_network = var.network_id
      # Refuse plaintext from day one: every client, the gateway included,
      # must negotiate TLS (the gateway's DSN carries sslmode=require).
      ssl_mode = "ENCRYPTED_ONLY"
    }

    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
      start_time                     = "03:30"
      transaction_log_retention_days = 7

      backup_retention_settings {
        retained_backups = 7
      }
    }

    database_flags {
      name  = "log_connections"
      value = "on"
    }

    database_flags {
      name  = "log_disconnections"
      value = "on"
    }

    maintenance_window {
      day          = 7 # Sunday
      hour         = 4
      update_track = "stable"
    }
  }
}

resource "google_sql_database" "gateway" {
  for_each = var.gateways

  name     = each.key
  instance = google_sql_database_instance.gateways.name
  project  = var.project_id
}

resource "random_password" "gateway" {
  for_each = var.gateways

  length  = 32
  special = false
}

resource "google_sql_user" "gateway" {
  for_each = var.gateways

  name     = each.key
  instance = google_sql_database_instance.gateways.name
  project  = var.project_id
  password = random_password.gateway[each.key].result
}

resource "google_secret_manager_secret" "dsn" {
  for_each = var.gateways

  secret_id = "${var.base_prefix}-${each.key}-gateway-db-url"
  project   = var.project_id
  labels    = var.rotation.labels
  topics {
    name = var.rotation.topic
  }
  rotation {
    rotation_period    = var.rotation.period
    next_rotation_time = var.rotation.next_rotation_time
  }
  replication {
    auto {}
  }

  lifecycle {
    ignore_changes = [rotation[0].next_rotation_time]
  }
}

resource "google_secret_manager_secret_version" "dsn" {
  for_each = var.gateways

  secret = google_secret_manager_secret.dsn[each.key].id
  # Straight to the private IP over TLS. `require` encrypts without pinning
  # the server CA; `verify-ca` would need the instance CA mounted as a file.
  # The password has no special characters, so it needs no URL escaping.
  secret_data = "postgres://${google_sql_user.gateway[each.key].name}:${random_password.gateway[each.key].result}@${google_sql_database_instance.gateways.private_ip_address}:5432/${google_sql_database.gateway[each.key].name}?sslmode=require"

  # Rotated with `tofu apply -replace='module.gateway_db[0].random_password.gateway["<key>"]'`:
  # the user's password and a new DSN version change in one apply, then the
  # gateway needs a new revision to read `latest`.
  deletion_policy = "DISABLE"
}

# --- Gateway egress firewall ---
#
# Direct VPC egress puts the gateway on the VPC with `network_tag`. Allow it
# this instance on 5432; deny it every other private address (the API's
# database, Valkey, anything peered later). Public egress never enters the
# VPC (PRIVATE_RANGES_ONLY), so these rules don't touch WhatsApp/Telegram.

locals {
  network_tag = "${var.base_prefix}-gateway"
}

resource "google_compute_firewall" "gateway_db_allow" {
  name      = "${var.base_prefix}-gateway-db-allow"
  project   = var.project_id
  network   = var.network_name
  direction = "EGRESS"
  priority  = 900

  target_tags        = [local.network_tag]
  destination_ranges = ["${google_sql_database_instance.gateways.private_ip_address}/32"]

  allow {
    protocol = "tcp"
    ports    = ["5432"]
  }
}

resource "google_compute_firewall" "gateway_private_deny" {
  name      = "${var.base_prefix}-gateway-private-deny"
  project   = var.project_id
  network   = var.network_name
  direction = "EGRESS"
  priority  = 1000

  target_tags        = [local.network_tag]
  destination_ranges = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"]

  deny {
    protocol = "all"
  }
}

output "instance_name" {
  value = google_sql_database_instance.gateways.name
}

output "private_ip" {
  value = google_sql_database_instance.gateways.private_ip_address
}

output "network_tag" {
  description = "Network tag a gateway's Direct VPC egress must carry to reach this instance."
  value       = local.network_tag
}

output "dsn_secret_ids" {
  description = "Gateway key → GSM secret ID of its DSN. Known only once the version exists, so a gateway reading `latest` is created after it."
  value       = { for k, s in google_secret_manager_secret.dsn : k => s.secret_id }

  # Cloud Run refuses a service whose secret has no version yet, and the
  # version waits on the instance, its database and user.
  depends_on = [google_secret_manager_secret_version.dsn]
}
