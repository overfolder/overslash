# Enable required GCP APIs
resource "google_project_service" "apis" {
  for_each = toset(concat(
    [
      "run.googleapis.com",
      "sqladmin.googleapis.com",
      "artifactregistry.googleapis.com",
      "cloudbuild.googleapis.com",
      "secretmanager.googleapis.com",
      "compute.googleapis.com",
      "cloudscheduler.googleapis.com",
      "monitoring.googleapis.com",
      "logging.googleapis.com",
      "billingbudgets.googleapis.com",
      "orgpolicy.googleapis.com",
      # The provider bills quota to this project (user_project_override), so
      # its own reads go through here. Enable by hand on a fresh project:
      # this list can't be read without it.
      "cloudresourcemanager.googleapis.com",
    ],
    local.vpc_enabled ? ["servicenetworking.googleapis.com"] : [],
    var.use_private_vpc ? ["vpcaccess.googleapis.com"] : [],
    var.enable_dns ? ["dns.googleapis.com"] : [],
    var.enable_api_lb ? ["certificatemanager.googleapis.com"] : [],
    var.enable_valkey ? ["memorystore.googleapis.com", "networkconnectivity.googleapis.com"] : [],
    var.enable_bi ? ["bigquery.googleapis.com", "bigqueryconnection.googleapis.com"] : [],
    # The directory service account's project must have the Admin SDK on, or
    # every Workspace read 403s with "Admin SDK API has not been used".
    var.enable_google_directory_sync ? ["admin.googleapis.com"] : [],
  ))

  service            = each.key
  disable_on_destroy = false
}

# Kept out of `apis` on purpose. Most modules depend on that resource, so a new
# entry there defers their data sources to apply time, and the API's conditional
# secretAccessor grant (modules/secret-manager) is then replaced, leaving a window
# with no access to secrets.
resource "google_project_service" "image_scanning" {
  for_each = toset([
    # Scans every image pushed to this project's Artifact Registry repos and
    # stores the findings. Billed per new digest from the moment it is on.
    # docs/runbooks/image-scanning.md.
    "containerscanning.googleapis.com",
    "containeranalysis.googleapis.com",
    # Workload Identity Federation, for the scheduled image check.
    "iam.googleapis.com",
    "iamcredentials.googleapis.com",
    "sts.googleapis.com",
  ])

  service            = each.key
  disable_on_destroy = false
}

# Kept out of `apis` for the same reason. Only the rotation topic needs it, so
# module.secret_manager takes it as a variable and not through depends_on.
resource "google_project_service" "pubsub" {
  service            = "pubsub.googleapis.com"
  disable_on_destroy = false
}

# --- Networking (private VPC, or the gateway database's private IP) ---
#
# Without use_private_vpc the VPC exists only for the gateway database: no
# connector (the gateways use Direct VPC egress), and the API's instance keeps
# its public IP next to a private one on this VPC.
module "networking" {
  count = local.vpc_enabled ? 1 : 0

  source      = "./modules/networking"
  project_id  = var.project_id
  region      = var.region
  base_prefix = local.base_prefix

  enable_connector      = var.use_private_vpc
  enable_gateway_subnet = local.gateway_subnet_enabled

  depends_on = [google_project_service.apis]
}

# --- IAM ---
module "iam" {
  source      = "./modules/iam"
  project_id  = var.project_id
  base_prefix = local.base_prefix

  enable_shortener = var.enable_shortener
  enable_overfwd   = var.enable_overfwd
  hosted_gateways  = toset(keys(local.hosted_mcp_gateways))

  depends_on = [google_project_service.apis]
}

# --- Project guardrails: default-SA Editor removal + project org policies
#     (CASA 3.1.1; docs/runbooks/project-guardrails.md) ---
module "project_guardrails" {
  source     = "./modules/project-guardrails"
  project_id = var.project_id

  vpc_connector_enabled              = var.use_private_vpc
  restrict_sql_public_ip             = !local.cloud_sql_public_ip
  allow_service_account_key_creation = var.allow_service_account_key_creation

  depends_on = [google_project_service.apis]
}

# Adopt the key-creation override set by hand on dev (2026-10-27). A no-op once
# it is in state; prod has no hand-set policy, so it imports nothing there.
import {
  for_each = var.allow_service_account_key_creation ? toset(["adopt"]) : toset([])
  to       = module.project_guardrails.google_org_policy_policy.service_account_key_creation
  id       = "projects/${var.project_id}/policies/iam.managed.disableServiceAccountKeyCreation"
}

# --- Artifact Registry ---
module "artifact_registry" {
  source      = "./modules/artifact-registry"
  project_id  = var.project_id
  region      = var.region
  base_prefix = local.base_prefix

  # overfwd and the OTel sidecar are the images we deploy but do not build. The
  # mirror keeps their pull off Docker Hub's availability and rate limits, and
  # puts them where Container Scanning can see them.
  enable_docker_hub_remote = (
    var.enable_overfwd || var.enable_metrics_sidecar || local.gateway_vm_enabled
    || anytrue([for g in values(local.hosted_mcp_gateways) : g.image_from_docker_hub])
  )

  # Scanning is on before anything is pulled through the mirror: the API's
  # revision depends on this module, and an image cached first may never be scanned.
  depends_on = [google_project_service.apis, google_project_service.image_scanning]
}

# --- Scheduled container image check (CASA 6.1.1) ---
module "image_scanning" {
  source      = "./modules/image-scanning"
  project_id  = var.project_id
  region      = var.region
  base_prefix = local.base_prefix

  github_owner     = var.github_owner
  github_repo      = var.github_repo
  repository_names = module.artifact_registry.repository_names

  depends_on = [google_project_service.image_scanning]
}

# --- Secret Manager ---
module "secret_manager" {
  source      = "./modules/secret-manager"
  project_id  = var.project_id
  base_prefix = local.base_prefix

  cloud_run_sa_email = module.iam.cloud_run_sa_email

  enable_google_login = var.enable_google_login
  enable_github_login = var.enable_github_login

  oauth_service_providers = var.oauth_service_providers

  enable_google_directory_sync = var.enable_google_directory_sync

  pagerduty_enabled = var.pagerduty_enabled
  pubsub_api        = google_project_service.pubsub.service

  hosted_gateways = toset(keys(local.hosted_mcp_gateways))

  depends_on = [google_project_service.apis]
}

# --- Google Workspace Directory sync: the instance's one service account.
#     Every org syncs through it; a Workspace admin grants its client ID
#     domain-wide delegation in admin.google.com. No IAM roles — it needs none
#     in this project — and no key here: a key minted by Terraform would sit in
#     state. It is created with gcloud and stored in the secret below
#     (docs/runbooks/google-directory.md).
resource "google_service_account" "google_directory" {
  count        = var.enable_google_directory_sync ? 1 : 0
  project      = var.project_id
  account_id   = "${local.base_prefix}-gdir"
  display_name = "Overslash Google Workspace Directory sync"
  description  = "Domain-wide delegation target for admin.directory.group.readonly. Key lives in Secret Manager."
}

output "google_directory_service_account_email" {
  value = try(google_service_account.google_directory[0].email, "")
}

output "google_directory_client_id" {
  description = "What Workspace admins enter under Domain-wide delegation (the dashboard shows it too)."
  value       = try(google_service_account.google_directory[0].unique_id, "")
}

# --- Cloud SQL ---
module "cloud_sql" {
  source      = "./modules/cloud-sql"
  project_id  = var.project_id
  region      = var.region
  base_prefix = local.base_prefix

  tier         = var.cloud_sql_tier
  disk_size_gb = var.cloud_sql_disk_size_gb
  zone         = var.cloud_sql_zone

  # A private IP wherever the deployment has a VPC: always in prod, and in
  # dev since the gateway database brought one.
  private_network_id = local.vpc_enabled ? module.networking[0].vpc_id : ""
  public_ip          = local.cloud_sql_public_ip
  clients_on_vpc     = var.use_private_vpc

  db_password = module.secret_manager.db_password_value

  # module.networking must be fully applied (not just the VPC, but the
  # google_service_networking_connection peering resource) before Cloud
  # SQL can be flipped to private_network. The implicit dep through
  # private_network_id only waits for VPC creation, which resolves before
  # the peering is established, causing NETWORK_NOT_PEERED on the SQL
  # update. Explicit depends_on forces the correct order.
  depends_on = [
    google_project_service.apis,
    module.networking,
  ]
}

# --- BI (BigQuery federation over the `bi` schema; docs/runbooks/bi.md) ---
module "bi" {
  count = var.enable_bi ? 1 : 0

  source      = "./modules/bi"
  project_id  = var.project_id
  region      = var.region
  base_prefix = local.base_prefix

  sql_connection_name = module.cloud_sql.connection_name
  sql_database        = module.cloud_sql.db_name
  bi_viewers          = var.bi_viewers
  publish_views       = var.bi_publish_views

  rotation = module.secret_manager.rotation["database"]

  depends_on = [google_project_service.apis]
}

# --- Cloud Run ---
module "cloud_run" {
  source      = "./modules/cloud-run"
  project_id  = var.project_id
  region      = var.region
  base_prefix = local.base_prefix

  service_account_email = module.iam.cloud_run_sa_email

  use_private_vpc  = var.use_private_vpc
  vpc_connector_id = var.use_private_vpc ? module.networking[0].vpc_connector_id : ""

  image = "${var.region}-docker.pkg.dev/${var.project_id}/${module.artifact_registry.repository_name}/overslash-api:latest"

  cpu           = var.cloud_run_cpu
  memory        = var.cloud_run_memory
  min_instances = var.cloud_run_min_instances
  max_instances = var.cloud_run_max_instances

  cloud_sql_connection_name = module.cloud_sql.connection_name

  # Secret references
  db_password_secret_id               = module.secret_manager.db_password_secret_id
  encryption_key_secret_id            = module.secret_manager.encryption_key_secret_id
  encryption_key_version              = var.encryption_key_version
  encryption_key_active_id            = var.encryption_key_active_id
  encryption_key_previous_version     = var.encryption_key_previous_version
  signing_key_secret_id               = module.secret_manager.signing_key_secret_id
  oauth_client_id_secret_id           = module.secret_manager.oauth_client_id_secret_id
  oauth_client_secret_secret_id       = module.secret_manager.oauth_client_secret_secret_id
  github_auth_client_id_secret_id     = module.secret_manager.github_auth_client_id_secret_id
  github_auth_client_secret_secret_id = module.secret_manager.github_auth_client_secret_secret_id
  oauth_service_client_secret_ids     = module.secret_manager.oauth_service_client_secret_ids

  # Billing
  cloud_billing                   = var.cloud_billing
  stripe_eur_lookup_key           = var.stripe_eur_lookup_key
  stripe_usd_lookup_key           = var.stripe_usd_lookup_key
  stripe_secret_key_secret_id     = module.secret_manager.stripe_secret_key_secret_id
  stripe_webhook_secret_secret_id = module.secret_manager.stripe_webhook_secret_secret_id

  # Transactional email
  email_provider          = var.email_provider
  email_from              = var.email_from
  email_reply_to          = var.email_reply_to
  email_api_key_secret_id = module.secret_manager.email_api_key_secret_id

  db_user = module.cloud_sql.db_user
  db_name = module.cloud_sql.db_name

  domain                                = var.domain
  app_host_suffix                       = var.app_host_suffix
  api_host_suffix                       = var.api_host_suffix
  session_cookie_domain                 = var.session_cookie_domain
  dashboard_origin                      = var.dashboard_origin
  mcp_extra_origins                     = var.mcp_extra_origins
  dashboard_url                         = var.dashboard_url
  enable_dev_auth                       = var.enable_dev_auth
  enable_live_map                       = var.enable_live_map
  enable_magic_link                     = var.enable_magic_link
  admin_step_up_max_age_secs            = var.admin_step_up_max_age_secs
  admin_step_up_callback_time_providers = var.admin_step_up_callback_time_providers
  enable_async_execution                = var.enable_async_execution
  extra_api_domain_mappings             = var.extra_api_domain_mappings

  overslash_env               = var.env
  vercel_preview_origin_regex = var.vercel_preview_origin_regex

  connection_return_url_hosts = var.connection_return_url_hosts

  # Behind the GCLB, the LB is the only way in, so the client address it
  # stamps (modules/api-lb custom_request_headers) can be believed: a direct
  # *.run.app caller could otherwise send that header itself.
  ingress                        = var.enable_api_lb ? "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER" : "INGRESS_TRAFFIC_ALL"
  trusted_client_ip_header       = var.enable_api_lb ? "x-overslash-edge-client-ip" : ""
  trusted_proxy_hops             = var.trusted_proxy_hops
  trusted_proxy_cidrs            = var.trusted_proxy_cidrs
  enable_trusted_proxy_secret    = var.enable_trusted_proxy_secret
  trusted_proxy_secret_secret_id = module.secret_manager.trusted_proxy_secret_secret_id
  bi_db_password_secret_id       = var.enable_bi ? module.bi[0].db_password_secret_id : ""

  google_directory_sa_key_secret_id = module.secret_manager.google_directory_sa_key_secret_id

  redis_host = var.enable_valkey && var.use_private_vpc ? module.memorystore[0].host : ""
  redis_port = var.enable_valkey && var.use_private_vpc ? module.memorystore[0].port : ""

  redis_ca_cert_secret_id = var.enable_valkey && var.use_private_vpc ? module.memorystore[0].server_ca_secret_id : ""
  redis_iam_auth          = var.enable_valkey && var.use_private_vpc

  enable_metrics_sidecar = var.enable_metrics_sidecar
  metrics_sidecar_image  = "${module.artifact_registry.docker_hub_repository_url}/${var.otel_collector_image}"
  rust_log               = var.rust_log

  read_oauth_credentials_from_env = var.read_oauth_credentials_from_env

  # oversla.sh client
  enable_shortener_client     = var.enable_shortener_client
  oversla_sh_base_url         = var.oversla_sh_base_url
  shortener_api_key_secret_id = module.secret_manager.shortener_api_key_secret_id

  # Shared Mailbox Gateway: fill the `email` template's org-source gateway slot
  # from platform config so no org has to hold the key (D39). Host-gated to the
  # deployment below, so an org pointing its instances at its own overfwd never
  # receives it.
  platform_gateway_secret_name   = var.enable_overfwd ? "overfwd_gateway_key" : ""
  platform_gateway_host          = var.enable_overfwd ? var.overfwd_domain : ""
  platform_gateway_key_secret_id = var.enable_overfwd ? module.secret_manager.overfwd_gateway_key_secret_id : ""

  # `services/email.yaml` reads its `servers[0]` host from `${MAILBOX_HOST}`
  # (D44). Derived from the SAME `overfwd_domain` that feeds
  # `platform_gateway_host` above, so the two can no longer drift — that drift
  # is exactly what made dev target the prod gateway and lose the platform key.
  # One more platform credential per hosted MCP gateway, each pinned to that
  # gateway's own domain — the same domain its template URL is derived from
  # just below, so the two cannot drift (the D44 lesson).
  platform_gateways = {
    for k, g in local.hosted_mcp_gateways : k => {
      secret_name   = "${k}_gateway_key"
      host          = g.domain
      key_secret_id = module.secret_manager.hosted_gateway_key_secret_ids[k]
      # Same entry, same domain as the gateway's `custom_audiences`
      # (module.cloud_run_mcp_gateway below), so the token the API asks for
      # is always the one Cloud Run accepts.
      iam_audience = g.require_iam ? "https://${g.domain}" : ""
    }
  }

  template_vars = merge(
    var.enable_overfwd && var.overfwd_domain != "" ? { MAILBOX_HOST = var.overfwd_domain } : {},
    { for k, g in local.hosted_mcp_gateways : "${upper(k)}_MCP_URL" => "https://${g.domain}/mcp" },
    var.template_vars,
  )

  depends_on = [
    module.cloud_sql,
    module.secret_manager,
    module.artifact_registry,
  ]
}

# --- Monitoring (dashboards always; alerts gated on alert_email) ---
module "monitoring" {
  source      = "./modules/monitoring"
  project_id  = var.project_id
  base_prefix = local.base_prefix

  alert_email                  = var.alert_email
  pagerduty_enabled            = var.pagerduty_enabled
  pagerduty_secret_id          = module.secret_manager.pagerduty_integration_key_secret_id
  oauth_refresh_alert_enabled  = var.oauth_refresh_alert_enabled
  upstream_error_alert_enabled = var.upstream_error_alert_enabled
  api_latency_alert_enabled    = var.api_latency_alert_enabled
  integrity_alert_enabled      = var.integrity_alert_enabled

  secret_rotation_alert_enabled   = var.secret_rotation_alert_enabled
  secret_rotation_subscription_id = module.secret_manager.rotation_subscription_id

  # The host the uptime check probes. Prod leaves `domain` empty (the GCLB
  # serves `api_host_suffix` and its wildcard instead of a Cloud Run domain
  # mapping), which used to leave this empty too and silently drop both the
  # uptime check and `[P0] API Down`. Without the LB and without `domain`
  # nothing public answers on `api_host_suffix`, so it stays empty there.
  api_domain              = var.domain != "" ? var.domain : (var.enable_api_lb ? var.api_host_suffix : "")
  api_service_name        = module.cloud_run.service_name
  cloud_sql_instance_name = module.cloud_sql.instance_name
  monthly_budget_usd      = var.monthly_budget_usd
  billing_account_id      = var.billing_account_id

  depends_on = [
    google_project_service.apis,
    module.cloud_run,
    module.cloud_sql,
  ]
}

# --- Audit logging (CASA 6.7.1; docs/compliance/casa/secrets-access-policy.md) ---
#
# Data Access audit logs, a retained audit bucket + sink, and an alert on
# AccessSecretVersion by anyone but the runtime. `audit_log_bucket_locked` is
# IRREVERSIBLE once applied — see the module header.
module "audit_logging" {
  source      = "./modules/audit-logging"
  project_id  = var.project_id
  region      = var.region
  base_prefix = local.base_prefix

  retention_days = var.audit_log_retention_days
  locked         = var.audit_log_bucket_locked

  # One SA per secret consumer: the API, the metrics-exporter job, and the
  # shortener and overfwd where they run. Each reads only what modules/iam
  # describes; any other principal reading a secret alerts.
  expected_secret_accessors = concat(compact([
    module.iam.cloud_run_sa_email,
    module.iam.metrics_exporter_sa_email,
    module.iam.shortener_sa_email,
    module.iam.overfwd_sa_email,
  ]), values(module.iam.hosted_gateway_sa_emails))
  terraform_operators = var.terraform_operators

  alerts_enabled        = var.alert_email != ""
  notification_channels = var.alert_email != "" ? [module.monitoring.email_channel_id] : []

  depends_on = [google_project_service.apis]
}

# --- API Load Balancer (global HTTPS LB with wildcard Certificate Manager cert) ---
#
# Required for `*.api.<apex>` routing at scale — Cloud Run's native domain
# mapping is single-domain and DNS-TXT-validated, which doesn't grow with
# tens of orgs. When `enable_api_lb=true` this module fronts Cloud Run with
# a global HTTPS LB + Certificate Manager wildcard cert (and the operator
# should leave `domain=""` on the cloud-run module).
#
# Wildcard issuance needs DNS-01, so a CNAME challenge has to live in the
# zone covering `api_apex`. When `enable_dns` is also on, we hand the api-lb
# module the zone name and the record is published automatically; otherwise
# the module exposes the record values via outputs and the operator wires
# them up in their external DNS provider.
#
# When `enable_api_lb=false` (dev), the cloud-run module instead provisions
# 1-1 `google_cloud_run_domain_mapping` resources for each entry in
# `extra_api_domain_mappings` (plus the apex `domain` if non-empty), which
# keeps the bill at zero for a small dogfood-org count.
module "api_lb" {
  count = var.enable_api_lb ? 1 : 0

  source      = "./modules/api-lb"
  project_id  = var.project_id
  region      = var.region
  base_prefix = local.base_prefix

  cloud_run_service = module.cloud_run.service_name
  api_apex          = var.api_host_suffix
  dns_zone_name     = var.enable_dns ? module.dns[0].zone_name : ""

  ssl_profile             = var.api_lb_ssl_profile
  cloud_armor_waf_preview = var.api_lb_cloud_armor_preview
  enable_ipv6             = var.api_lb_enable_ipv6

  depends_on = [
    google_project_service.apis,
    module.cloud_run,
  ]
}

# --- Cloud Build ---
module "cloud_build" {
  source      = "./modules/cloud-build"
  project_id  = var.project_id
  region      = var.region
  base_prefix = local.base_prefix
  env         = local.env

  repository_name      = module.artifact_registry.repository_name
  cache_repository_url = module.artifact_registry.build_cache_repository_url

  cloud_build_sa_id = module.iam.cloud_build_sa_id
  cloud_run_service = module.cloud_run.service_name

  # Night shutdown pauses the DB; the deploy wakes it first.
  wake_sql_instance = var.enable_infra_scheduler ? module.cloud_sql.instance_name : ""

  github_owner  = var.github_owner
  github_repo   = var.github_repo
  github_branch = var.github_branch

  depends_on = [
    module.artifact_registry,
    module.iam,
  ]
}

# --- Cloud Build source staging bucket ---
module "cloud_build_source" {
  source     = "./modules/cloud-build-source"
  project_id = var.project_id
}

# Adopt the bucket Cloud Build auto-created. A no-op once imported; a brand-new
# project has no such bucket, so drop this block for its first apply.
import {
  to = module.cloud_build_source.google_storage_bucket.source
  id = "${var.project_id}_cloudbuild"
}

# --- Metrics exporter Cloud Run Job + Scheduler trigger ---
module "metrics_exporter_job" {
  source      = "./modules/metrics-exporter-job"
  project_id  = var.project_id
  region      = var.region
  base_prefix = local.base_prefix

  service_account_email = module.iam.metrics_exporter_sa_email
  scheduler_sa_email    = module.iam.scheduler_sa_email

  image = "${var.region}-docker.pkg.dev/${var.project_id}/${module.artifact_registry.repository_name}/overslash-metrics-exporter:latest"

  cloud_sql_connection_name = module.cloud_sql.connection_name
  db_user                   = module.cloud_sql.db_user
  db_name                   = module.cloud_sql.db_name
  db_password_secret_id     = module.secret_manager.db_password_secret_id

  use_private_vpc  = var.use_private_vpc
  vpc_connector_id = var.use_private_vpc ? module.networking[0].vpc_connector_id : ""

  depends_on = [
    module.cloud_sql,
    module.secret_manager,
    module.artifact_registry,
    module.iam,
  ]
}

# --- Cloud Build trigger for the exporter image ---
module "cloud_build_metrics_exporter" {
  source      = "./modules/cloud-build-metrics-exporter"
  project_id  = var.project_id
  region      = var.region
  base_prefix = local.base_prefix

  repository_name      = module.artifact_registry.repository_name
  cache_repository_url = module.artifact_registry.build_cache_repository_url

  cloud_build_sa_id  = module.iam.cloud_build_sa_id
  cloud_run_job_name = module.metrics_exporter_job.job_name

  github_owner  = var.github_owner
  github_repo   = var.github_repo
  github_branch = var.github_branch

  depends_on = [
    module.artifact_registry,
    module.iam,
    module.metrics_exporter_job,
  ]
}

# --- Night shutdown scheduler (optional) ---
module "infra_scheduler" {
  count = var.enable_infra_scheduler ? 1 : 0

  source      = "./modules/infra-scheduler"
  project_id  = var.project_id
  region      = var.region
  base_prefix = local.base_prefix

  cloud_sql_instance_name = module.cloud_sql.instance_name
  stop_cron               = var.infra_scheduler_stop_cron
  start_cron              = var.infra_scheduler_start_cron

  scheduler_sa_email   = module.iam.scheduler_sa_email
  cloud_build_sa_email = module.iam.cloud_build_sa_email

  depends_on = [google_project_service.apis]
}

# --- DNS (optional) ---
module "dns" {
  count = var.enable_dns ? 1 : 0

  source      = "./modules/dns"
  base_prefix = local.base_prefix
  domain      = var.domain

  depends_on = [google_project_service.apis]
}

# --- Memorystore for Valkey (optional) ---
module "memorystore" {
  count = var.enable_valkey && var.use_private_vpc ? 1 : 0

  source      = "./modules/memorystore"
  project_id  = var.project_id
  region      = var.region
  base_prefix = local.base_prefix

  instance_name  = coalesce(var.cache_instance_name, "${local.base_prefix}-cache")
  engine_version = var.valkey_engine_version
  node_type      = var.valkey_node_type
  network_id     = module.networking[0].vpc_id
  subnet_id      = module.networking[0].subnet_id

  client_service_accounts = merge(
    { api = module.iam.cloud_run_sa_email },
    var.enable_shortener ? { shortener = module.iam.shortener_sa_email } : {},
  )

  depends_on = [google_project_service.apis]
}

# --- oversla.sh shortener Cloud Run service (optional) ---
# Requires `enable_valkey = true` + `use_private_vpc = true` so the service
# can reach private Memorystore via the Serverless VPC Access connector.
module "cloud_run_shortener" {
  count = var.enable_shortener ? 1 : 0

  source      = "./modules/cloud-run-shortener"
  project_id  = var.project_id
  region      = var.region
  base_prefix = local.base_prefix

  service_account_email = module.iam.shortener_sa_email
  vpc_connector_id      = var.use_private_vpc ? module.networking[0].vpc_connector_id : ""

  image = "${var.region}-docker.pkg.dev/${var.project_id}/${module.artifact_registry.repository_name}/oversla-sh:latest"

  cpu           = var.shortener_cpu
  memory        = var.shortener_memory
  max_instances = var.shortener_max_instances

  api_key_secret_id = module.secret_manager.shortener_api_key_secret_id

  valkey_host = var.enable_valkey && var.use_private_vpc ? module.memorystore[0].host : ""
  valkey_port = var.enable_valkey && var.use_private_vpc ? module.memorystore[0].port : ""

  valkey_ca_cert_secret_id = var.enable_valkey && var.use_private_vpc ? module.memorystore[0].server_ca_secret_id : ""

  base_url          = var.shortener_base_url
  domain            = var.shortener_domain
  root_redirect_url = var.shortener_root_redirect_url

  allowed_redirect_domains = var.shortener_allowed_redirect_domains

  depends_on = [
    module.memorystore,
    module.secret_manager,
    module.artifact_registry,
  ]
}

# --- overfwd Mailbox Gateway Cloud Run service (optional) ---
#
# The shared gateway behind `services/email.yaml`'s
# `servers: https://mailbox.overslash.com`. Deliberately NOT attached to the
# VPC — see the module for why. No Cloud Build trigger: this is a third-party
# image (overspiral/overfwd) pulled through the Docker Hub mirror at a pinned
# digest, not something this repo builds.
module "cloud_run_overfwd" {
  count = var.enable_overfwd ? 1 : 0

  source      = "./modules/cloud-run-overfwd"
  project_id  = var.project_id
  region      = var.region
  base_prefix = local.base_prefix

  service_account_email = module.iam.overfwd_sa_email

  image = "${module.artifact_registry.docker_hub_repository_url}/${var.overfwd_image}"

  cpu           = var.overfwd_cpu
  memory        = var.overfwd_memory
  min_instances = var.overfwd_min_instances
  max_instances = var.overfwd_max_instances
  concurrency   = var.overfwd_concurrency

  api_key_secret_id = module.secret_manager.overfwd_gateway_key_secret_id

  domain = var.overfwd_domain

  depends_on = [
    module.secret_manager,
    module.artifact_registry,
  ]
}

# --- Shared gateway database (optional) ---
#
# One Cloud SQL instance for every hosted gateway that sets `database = true`,
# with a database, user and DSN secret per gateway. Separate from the API's
# instance, private IP only, TLS required; see the module header for why.
module "gateway_db" {
  count = local.gateway_db_enabled ? 1 : 0

  source      = "./modules/cloud-sql-gateways"
  project_id  = var.project_id
  region      = var.region
  base_prefix = local.base_prefix

  gateways     = local.gateway_db_keys
  tier         = var.gateway_db.tier
  disk_size_gb = var.gateway_db.disk_size_gb
  zone         = var.gateway_db.zone

  network_id   = module.networking[0].vpc_id
  network_name = module.networking[0].vpc_name

  rotation = module.secret_manager.rotation["database"]

  # Private IP needs the service-networking peering applied, not just the VPC
  # (same NETWORK_NOT_PEERED trap as module.cloud_sql).
  depends_on = [
    google_project_service.apis,
    module.networking,
  ]
}

# --- Platform-hosted MCP gateways (optional) ---
#
# The shared WhatsApp / Telegram servers (hosted-runtimes.md, Phase 0). Like
# overfwd: images we deploy but do not build here, digest-pinned, not attached
# to the VPC, each with its own role-less identity.
module "cloud_run_mcp_gateway" {
  # Not for a gateway that runs on the gateway VM (placement = "vm").
  for_each = local.cloudrun_gateways

  source      = "./modules/cloud-run-mcp-gateway"
  project_id  = var.project_id
  region      = var.region
  base_prefix = local.base_prefix
  name        = each.key

  service_account_email = module.iam.hosted_gateway_sa_emails[each.key]

  image = each.value.image_from_docker_hub ? "${module.artifact_registry.docker_hub_repository_url}/${each.value.image}" : each.value.image

  port          = each.value.port
  probe_path    = each.value.probe_path
  key_env       = each.value.key_env
  key_secret_id = module.secret_manager.hosted_gateway_key_secret_ids[each.key]
  env           = each.value.env
  env_secrets = merge(
    each.value.env_secrets,
    each.value.database ? { (each.value.database_env) = module.gateway_db[0].dsn_secret_ids[each.key] } : {},
  )
  # Direct VPC egress (private ranges only) from the gateways' own subnet to
  # reach the database's private IP; the firewall in modules/cloud-sql-gateways
  # lets the tag reach that one address and nothing else private.
  vpc_egress = each.value.database ? {
    network    = module.networking[0].vpc_id
    subnetwork = module.networking[0].gateway_subnet_id
    tags       = [module.gateway_db[0].network_tag]
  } : null
  cpu           = each.value.cpu
  memory        = each.value.memory
  min_instances = each.value.min_instances
  max_instances = each.value.max_instances
  concurrency   = each.value.concurrency
  domain        = each.value.domain

  # Cloud Run IAM: only the API may invoke the gateway.
  require_iam                   = each.value.require_iam
  invoker_service_account_email = module.iam.cloud_run_sa_email

  # module.cloud_run first: turning `require_iam` on must not close the
  # gateway before the API revision that sends the token is serving. (The
  # API's image is not managed here — that revision must already run code
  # that reads OVERSLASH_PLATFORM_GATEWAY_<ID>_IAM_AUDIENCE; see the runbook.)
  depends_on = [
    module.secret_manager,
    module.artifact_registry,
    module.cloud_run,
  ]
}

# --- Gateway VM (optional; docs/design/gateway-vm-hosting.md) ---
#
# Gateways whose `placement` is not "cloudrun". The API is wired exactly as
# for Cloud Run (same domain, key and IAM audience): the VM serves the same
# hostnames once DNS points at `gateway_vm_ip`, and checks the same ID token.
module "gateway_vm" {
  count = local.gateway_vm_enabled ? 1 : 0

  source      = "./modules/gateway-vm"
  project_id  = var.project_id
  region      = var.region
  zone        = var.gateway_vm.zone
  base_prefix = local.base_prefix

  deletion_protection = local.env == "prod"
  machine_type        = var.gateway_vm.machine_type
  data_disk_size_gb   = var.gateway_vm.data_disk_size_gb
  runtime             = var.gateway_vm.runtime

  network_name   = module.networking[0].vpc_name
  subnetwork_id  = module.networking[0].gateway_subnet_id
  db_network_tag = local.gateway_db_enabled ? module.gateway_db[0].network_tag : ""
  db_ip          = local.gateway_db_enabled ? module.gateway_db[0].private_ip : ""

  docker_hub_repository_name = "${local.base_prefix}-dockerhub"
  docker_hub_repository_url  = module.artifact_registry.docker_hub_repository_url
  api_service_account_email  = module.iam.cloud_run_sa_email

  # P1 (email), as the rest of the infrastructure alerts.
  alert_channel_ids = compact([module.monitoring.email_channel_id])

  gateways = {
    for k, g in local.vm_gateways : k => {
      mode        = g.placement == "vm" ? "local" : "proxy"
      domain      = g.domain
      require_iam = g.require_iam
      upstream    = g.placement == "vm_proxy" ? module.cloud_run_mcp_gateway[k].service_url : ""
      image       = g.image_from_docker_hub ? "${module.artifact_registry.docker_hub_repository_url}/${g.image}" : g.image
      port        = g.port
      env         = merge(g.env, g.vm_env)
      # The same secrets the Cloud Run service reads: its gateway key, its
      # own env_secrets, and its DSN.
      secrets = merge(
        { (g.key_env) = module.secret_manager.hosted_gateway_key_secret_ids[k] },
        g.env_secrets,
        g.database ? { (g.database_env) = module.gateway_db[0].dsn_secret_ids[k] } : {},
      )
      database  = g.database
      mem_limit = g.vm_mem_limit
      data_uid  = g.vm_data_uid
    }
  }

  depends_on = [
    google_project_service.apis,
    module.artifact_registry,
  ]
}

# --- Cloud Build trigger for the shortener image (optional) ---
module "cloud_build_shortener" {
  count = var.enable_shortener ? 1 : 0

  source      = "./modules/cloud-build-shortener"
  project_id  = var.project_id
  region      = var.region
  base_prefix = local.base_prefix

  repository_name      = module.artifact_registry.repository_name
  cache_repository_url = module.artifact_registry.build_cache_repository_url

  cloud_build_sa_id = module.iam.cloud_build_sa_id
  cloud_run_service = module.cloud_run_shortener[0].service_name

  github_owner  = var.github_owner
  github_repo   = var.github_repo
  github_branch = var.github_branch

  depends_on = [
    module.artifact_registry,
    module.iam,
    module.cloud_run_shortener,
  ]
}
