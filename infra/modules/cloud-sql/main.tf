variable "project_id" {
  type = string
}

variable "region" {
  type = string
}

variable "base_prefix" {
  type = string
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

variable "private_network_id" {
  type        = string
  default     = ""
  description = "VPC to give the instance a private IP on (service-networking peering applied). Empty = no private IP."
}

variable "public_ip" {
  type        = bool
  default     = true
  description = "Keep the instance's public IP. Off needs a private IP and clients_on_vpc."
}

variable "clients_on_vpc" {
  type        = bool
  default     = false
  description = "The API and the jobs reach the database over the VPC connector (use_private_vpc). Without it they arrive on the public IP, so it cannot be dropped."
}

variable "db_password" {
  type      = string
  sensitive = true
}

resource "google_sql_database_instance" "db" {
  name = "${var.base_prefix}-db"
  # Upgraded in place from POSTGRES_16 (docs/runbooks/cloud-sql-postgres-18.md).
  # A version change must plan as `~ update in-place`; a `-/+` replace would
  # be refused by deletion_protection below, and must never be forced.
  database_version = "POSTGRES_18"
  region           = var.region
  project          = var.project_id

  # Two separate locks. This one is Terraform's: `tofu destroy`, or a plan
  # that would replace the instance, fails before any API call. The one in
  # `settings` is the Cloud SQL API's own, so `gcloud sql instances delete`
  # and the console refuse too. Lifting either is a deliberate two-step:
  # set it false, apply, then delete.
  deletion_protection = true

  lifecycle {
    precondition {
      condition     = var.public_ip || (var.private_network_id != "" && var.clients_on_vpc)
      error_message = "Dropping the public IP needs a private IP and use_private_vpc = true: the API and the metrics exporter reach a private-only instance through the VPC connector."
    }
  }

  settings {
    # Pinned: Cloud SQL defaults Postgres 18 to ENTERPRISE_PLUS, which only
    # takes db-perf-optimized-N-* tiers. The instance has always been
    # Enterprise; the pin keeps the major upgrade from moving it.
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
      # Public IP: reached only through the Auth Proxy (IAM, zero authorized
      # networks). Private IP: on the deployment's VPC, whenever it has one.
      # Prod has private only; dev has both, so it can drop the public one
      # once its clients come in over the VPC (cloud_sql_public_ip).
      ipv4_enabled    = var.public_ip
      private_network = var.private_network_id != "" ? var.private_network_id : null
      # BigQuery federation (modules/bi) on a private-only instance.
      enable_private_path_for_google_cloud_services = var.private_network_id != "" && !var.public_ip

      # Refuse plaintext on direct connections (CASA 4.1.1). The Auth Proxy
      # is always TLS and is admitted under any mode, and it is how our
      # clients arrive: the Cloud Run API (migrations included) and the
      # metrics-exporter job via the `/cloudsql` socket volume, humans via
      # `bin/db-shell.sh`. BigQuery federation (`modules/bi`) is Google's
      # managed path, authorised by its connection's `cloudsql.client`
      # service account; the runbook smoke-tests it after apply. What this
      # closes is anything connecting straight to the IP. The client
      # certificate is not checked — that is TRUSTED_CLIENT_CERTIFICATE_REQUIRED.
      ssl_mode = "ENCRYPTED_ONLY"
    }

    # --- Built-in user password policy (CASA 1.1.1) ---
    #
    # Checked whenever a password is set: by the Admin API (google_sql_user
    # below) and by `ALTER ROLE … PASSWORD` (the API's `bi` role). Passwords
    # set before it are not re-checked. Ours are 32 random alphanumerics
    # (modules/secret-manager, modules/bi), so the length floor sits below
    # that. No complexity rule: Cloud SQL's only one demands a special
    # character, which both generators leave out on purpose (`bi`'s is spliced
    # into `ALTER ROLE` and must be alphanumeric), so it would refuse our own
    # next rotation. No minimum change interval: it would block an immediate
    # re-rotation after a bad one. No reuse rule: the API re-sets `bi` to the
    # same password on every boot (overslash_db::bi), and a refusal there
    # rolls back its grant reconcile; random 32-character values never repeat
    # anyway. No user-name rule: about 3% of random 32-character values
    # contain "bi", and that boot-time ALTER ROLE would then be refused.
    # 24 is also `bi::MIN_LEN`.
    password_validation_policy {
      enable_password_policy = true
      min_length             = 24
    }

    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
      start_time                     = "03:00"
      transaction_log_retention_days = 7

      backup_retention_settings {
        retained_backups = 7
      }
    }

    database_flags {
      name  = "max_connections"
      value = "100"
    }

    # --- Database auditing (CASA 6.7.1) ---
    #
    # Connection lifecycle goes to the postgres log. pgAudit writes to Cloud
    # Logging as Data Access audit logs, so nothing is recorded until the
    # project's audit config turns those on (TODO.md §1.6), and the extension
    # must also exist: `CREATE EXTENSION pgaudit;` once, as `overslash`
    # (docs/runbooks/cloud-sql-hardening.md). Flipping enable_pgaudit
    # restarts the instance.
    database_flags {
      name  = "log_connections"
      value = "on"
    }

    database_flags {
      name  = "log_disconnections"
      value = "on"
    }

    database_flags {
      name  = "cloudsql.enable_pgaudit"
      value = "on"
    }

    # Schema changes and privilege changes — who altered the database, not
    # what data it served. `read`/`write` would log every request the API
    # makes and duplicate what the application audit log already records.
    database_flags {
      name  = "pgaudit.log"
      value = "ddl,role"
    }

    # `role` logs the API's boot-time `ALTER ROLE bi … PASSWORD '<plaintext>'`
    # (overslash_db::bi). Masking turns every literal into `$n` before the
    # statement is written, so the password never reaches Cloud Logging.
    database_flags {
      name  = "cloudsql.pgaudit_mask_literals"
      value = "on"
    }

    maintenance_window {
      day          = 7 # Sunday
      hour         = 4
      update_track = "stable"
    }
  }
}

resource "google_sql_database" "db" {
  name     = "overslash"
  instance = google_sql_database_instance.db.name
  project  = var.project_id
}

resource "google_sql_user" "db" {
  name     = "overslash"
  instance = google_sql_database_instance.db.name
  project  = var.project_id
  password = var.db_password
}

output "connection_name" {
  value = google_sql_database_instance.db.connection_name
}

output "instance_name" {
  value = google_sql_database_instance.db.name
}

output "private_ip" {
  value = google_sql_database_instance.db.private_ip_address
}

output "db_name" {
  value = google_sql_database.db.name
}

output "db_user" {
  value = google_sql_user.db.name
}
