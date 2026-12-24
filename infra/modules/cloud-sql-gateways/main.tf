# Shared Postgres for the platform-hosted MCP gateways that keep durable state
# (docs/runbooks/hosted-gateways.md). Today that is whatsapp-mcp-docker's
# whatsmeow store: each paired session's linked-device keys and its message
# cache.
#
# A separate instance from the API's, never a database on it:
#
# - Every Cloud SQL built-in user is a member of `cloudsqlsuperuser`, which
#   reaches every database on its instance. A gateway user on the API's
#   instance could read the vault. Here it reaches gateway data only.
# - The gateways run without a VPC connector (D39). They reach this instance
#   through Cloud Run's Cloud SQL volume over its public IP, with no
#   authorized networks: IAM (`cloudsql.client`, conditioned on this
#   instance) plus a per-gateway password.
# - It is never stopped at night: a paired session stays connected, so its
#   store must stay up. The API's dev instance is.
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

variable "public_ip_allowed" {
  type        = bool
  description = "False when the project enforces sql.managed.restrictPublicIp (use_private_vpc). The gateways have no VPC, so this instance needs a public IP."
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

resource "google_sql_database_instance" "gateways" {
  name             = "${var.base_prefix}-gateway-db"
  database_version = "POSTGRES_16"
  region           = var.region
  project          = var.project_id

  # Same two locks as the API's instance (modules/cloud-sql): it holds every
  # tenant's paired session. Dropping the last database-backed gateway fails
  # here until both are lifted on purpose.
  deletion_protection = true

  settings {
    tier              = var.tier
    disk_size         = var.disk_size_gb
    disk_autoresize   = true
    availability_type = "ZONAL"

    deletion_protection_enabled = true

    location_preference {
      zone = var.zone
    }

    ip_configuration {
      # Public IP with no authorized networks: only the Auth Proxy (Cloud
      # Run's Cloud SQL volume, `bin/db-shell.sh`-style `cloud-sql-proxy`)
      # gets in, and it is always TLS.
      ipv4_enabled = true
      ssl_mode     = "ENCRYPTED_ONLY"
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

  lifecycle {
    precondition {
      condition     = var.public_ip_allowed
      error_message = "The gateway database needs a public IP (the gateways have no VPC), and use_private_vpc enforces sql.managed.restrictPublicIp. Point the gateway at your own DSN through env_secrets instead of `database = true`."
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
  # Unix socket of Cloud Run's Cloud SQL volume. The socket is plaintext to
  # the local proxy, which carries TLS to the instance, so sslmode=disable.
  # The password has no special characters, so it needs no URL escaping.
  secret_data = "postgres://${google_sql_user.gateway[each.key].name}:${random_password.gateway[each.key].result}@/${google_sql_database.gateway[each.key].name}?host=/cloudsql/${google_sql_database_instance.gateways.connection_name}&sslmode=disable"

  # Rotated with `tofu apply -replace='module.gateway_db[0].random_password.gateway["<key>"]'`:
  # the user's password and a new DSN version change in one apply, then the
  # gateway needs a new revision to read `latest`.
  deletion_policy = "DISABLE"
}

output "instance_name" {
  value = google_sql_database_instance.gateways.name
}

output "connection_name" {
  value = google_sql_database_instance.gateways.connection_name
}

output "dsn_secret_ids" {
  description = "Gateway key → GSM secret ID of its DSN."
  value       = { for k, s in google_secret_manager_secret.dsn : k => s.secret_id }
}
