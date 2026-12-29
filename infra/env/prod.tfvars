project_id = "overslash"
region     = "europe-west1"
env        = "prod"
rust_log   = "info"

# Empty `domain` skips the single-host google_cloud_run_domain_mapping in
# favor of the wildcard GCLB stack (see `enable_api_lb`).
domain = ""

# Wildcard subdomain surfaces.
app_host_suffix       = "app.overslash.com"
api_host_suffix       = "api.overslash.com"
session_cookie_domain = ".app.overslash.com"
enable_api_lb         = true

# Edge TLS + WAF on the API LB (CASA 4.1.1; docs/runbooks/lb-hardening.md).
# The SSL policy pins TLS 1.2+ with RESTRICTED ciphers. Cloud Armor's OWASP
# rules log matches only while preview is on; flip after tuning.
api_lb_ssl_profile         = "RESTRICTED"
api_lb_cloud_armor_preview = true

# Serve the API LB over IPv6 too (same proxies, so same cert/TLS/Armor).
# After apply, publish `tofu output api_lb_ipv6` as AAAA for `api` and `*.api`
# — docs/runbooks/lb-hardening.md "IPv6".
api_lb_enable_ipv6 = true

# Wildcard CORS so `<slug>.app.overslash.com` browser sessions can call the
# API cross-origin without enumerating slugs.
dashboard_origin = "https://app.overslash.com,https://*.app.overslash.com"
dashboard_url    = "https://app.overslash.com"
enable_dev_auth  = false
enable_live_map  = true
# Passwordless email magic-link login — on (email is configured below).
enable_magic_link = true
# Admin changes in a shared org need an IdP sign-in from the last hour; a
# magic link never qualifies while Google/GitHub sign-in is configured.
admin_step_up_max_age_secs = 3600
# Google omits the ID token's auth_time unless the OAuth client has "Session
# age claims" enabled; until then its callback time stands in for it (as for
# GitHub, which is not OIDC), so a step-up proves a fresh round-trip only.
admin_step_up_callback_time_providers = "github,google"
# Sign-in with Google (default) + Sign-in with GitHub. Populate the OAuth
# client secrets post-apply via `gcloud secrets versions add`.
enable_google_login = true
enable_github_login = true

# Cloud SQL — minimum viable for pre-GA
cloud_sql_tier         = "db-f1-micro"
cloud_sql_disk_size_gb = 10
cloud_sql_zone         = "europe-west1-b"

# Cloud Run — one always-warm instance (no cold starts), minimal resources
# 2Gi: the embedding backfill re-embeds every action whose source text changed,
# 32 texts per fastembed call, at boot. A template-wide edit (a service
# description, say) makes that one ~600 MiB burst on top of steady state, and
# an instance killed mid-burst never persists the vectors, so it crashloops.
# Dev hit it at 512Mi on 2026-10-02 (>=1255 MiB used); prod had already OOMed
# once at 1Gi (1173 MiB on 2026-09-28) with no burst at all.
cloud_run_cpu           = "1"
cloud_run_memory        = "2Gi"
cloud_run_min_instances = 1
cloud_run_max_instances = 3

# Networking — private VPC required for Memorystore/Valkey reachability
# (used by the oversla.sh shortener). Adds ~$7/mo for VPC connector.
use_private_vpc = true

# Cloud Build
github_owner  = "overfolder"
github_repo   = "overslash"
github_branch = "^master$"

# Prod runs 24/7 — scheduler disabled.
enable_infra_scheduler     = false
infra_scheduler_stop_cron  = "0 23 * * *"
infra_scheduler_start_cron = "0 7 * * *"

# Optional
enable_valkey    = true
enable_dns       = false
enable_shortener = true

# BI: BigQuery federation over prod Postgres (docs/runbooks/bi.md).
# Step 1 mounts OVERSLASH_BI_DB_PASSWORD; an API boot then creates the `bi` role.
enable_bi = true
# Step 2, after an API release containing overslash_db::bi is live in prod.
bi_publish_views = false

# Shared overfwd Mailbox Gateway. This hostname is what `services/email.yaml`
# ships as `servers[0]`, so every `email` instance that pins no `url` lands
# here. Needs a manual `mailbox CNAME ghs.googlehosted.com` at the registrar.
enable_overfwd = true
overfwd_domain = "mailbox.overslash.com"

# Platform-hosted MCP gateways behind `services/whatsapp.yaml` and
# `services/telegram.yaml` (docs/runbooks/hosted-gateways.md). Same shape as
# dev's entries with the prod domains; both `CNAME ghs.googlehosted.com` exist
# at the registrar. `database = true` puts each store on the private-IP
# gateway instance (modules/cloud-sql-gateways) in this VPC. `require_iam`
# stays at its default (on): the API sends the ID token since v0.31.0.
hosted_mcp_gateways = {
  whatsapp = {
    enabled  = true
    database = true
    domain   = "whatsapp.mcp.overslash.com"
    image    = "angelmanuel/whatsapp-mcp@sha256:ce271a2f5bdb4bafd237b4e8497b1711eaf14a7eeef2cc49edea124358917cc4" # 0.10.2
    env = {
      SESSION_IDLE_TTL = "720h"
      MAX_SESSIONS     = "200"
      MEDIA_MAX_BYTES  = "104857600"
      MEDIA_TTL        = "24h"
      LOCK_WAIT        = "2m"
      # The image runs as uid 1000 and Cloud Run has no writable /data. Only the
      # media cache lives here; sessions are in Postgres.
      DATA_DIR = "/tmp/whatsapp-mcp"
      # Name shown under "Linked devices" on the phone, unless pairing_start
      # passes its own device_name.
      WHATSAPP_DEVICE_NAME = "Overslash"
    }
  }
  # Our fork of fast-mcp-telegram in hosted mode. Create both secrets before
  # the apply that adds this entry (runbook, "Telegram").
  telegram = {
    enabled  = true
    database = true
    domain   = "telegram.mcp.overslash.com"
    image    = "angelmanuel/fast-mcp-telegram@sha256:fac9a171f26772aa49d2466944cd5c133ee23afe147e5e28b8efeb9e0fbd707b" # 0.47.1-overslash.2
    env = {
      HOSTED_MODE      = "true"
      SESSION_DIR      = "/tmp/sessions" # Telethon's working copy; sessions are in Postgres
      MAX_SESSIONS     = "200"
      SESSION_IDLE_TTL = "720h"
      LOCK_WAIT        = "2m"
    }
    # The deployment's Telegram application (my.telegram.org).
    env_secrets = {
      API_ID   = "overslash-prod-telegram-api-id"
      API_HASH = "overslash-prod-telegram-api-hash"
    }
  }
}

# oversla.sh shortener config
shortener_base_url          = "https://oversla.sh"
shortener_domain            = "oversla.sh"
shortener_root_redirect_url = "https://www.overslash.com"

# Let the API mint oversla.sh short links (connect/authorize, approvals, secret
# requests). Same overslash-prod-shortener-api-key secret the shortener service
# checks callers against, so it must hold a real value, never REPLACE_ME.
enable_shortener_client = true
oversla_sh_base_url     = "https://oversla.sh"

# Billing — Stripe lookup keys default to overslash_seat_eur / overslash_seat_usd.
# Set the same `lookup_key` on the corresponding Price in Stripe Dashboard so the
# server can resolve the literal price_… ID at startup. Override here only if you
# pick different lookup-key names.
# Secrets (sk_live_... and whsec_...) are populated via:
#   gcloud secrets versions add overslash-prod-stripe-secret-key --data-file=-
#   gcloud secrets versions add overslash-prod-stripe-webhook-secret --data-file=-
cloud_billing = true
# stripe_eur_lookup_key = "overslash_seat_eur"
# stripe_usd_lookup_key = "overslash_seat_usd"

# Transactional email. Disabled until the infra module wiring lands.
# Uncomment in lockstep with the Secret Manager + Cloud Run variables for
# email_provider / email_from / email_reply_to / email_api_key_secret_id.
# The Resend API key (re_live_…) is populated post-apply via:
#   gcloud secrets versions add overslash-prod-email-api-key --data-file=-
email_provider = "resend"
email_from     = "no-reply@overslash.com"
email_reply_to = "support@overslash.com"

# OAuth return_url redirect allow-list: allow Overfolder production backend to
# receive post-consent redirects after Overslash completes the code exchange.
connection_return_url_hosts = "api.overfolder.com"

pagerduty_enabled = true
alert_email       = "alert@overslash.com"

# Principals whose `tofu plan`/`apply` secret reads do not alert (their Console,
# gcloud and db-shell reads still do). factory@ is the Claude session on
# factory.angelmartin.name.
terraform_operators = [
  "amanuelmartincanto@gmail.com",
  "factory@software-factory-491814.iam.gserviceaccount.com",
]

# --- PromQL alert gates ---------------------------------------------------
# Every PromQL-based alert policy is gated, because GMP rejects a policy whose
# metric descriptor does not exist yet. The knobs are listed here even at
# `false` so the set is visible in the env file: `oauth_refresh_alert_enabled`
# and `upstream_error_alert_enabled` were previously declared only in
# variables.tf, which is how both ended up switched off in every environment
# with nothing to hint that they existed.
#
# To flip any of these on, first confirm that flag's metric descriptor exists:
#   gcloud beta monitoring metrics-descriptors list --project=overslash \
#     --filter='metric.type ~ "prometheus.googleapis.com/<metric>.*"'
# where <metric> is the series named against each flag below. Verify before
# flipping, one flag at a time.

# All three descriptors were measured present in both projects on 2026-10-27
# (`.../overslash_http_request_duration_seconds/histogram`,
# `.../overslash_oauth_events_total/counter`,
# `.../overslash_upstream_responses_total/counter`), so all three are on.
# The two ratio queries were fixed in the same change: they clamped a
# per-second denominator to 1, which at our volume made them unable to fire.
# Runbook: docs/runbooks/uptime-and-alerts.md.

# `overslash_http_request_duration_seconds` must be live as a *histogram*, not
# the summary it rendered as before the bucket set landed.
api_latency_alert_enabled = true

# `overslash_oauth_events_total` and `overslash_upstream_responses_total`.
oauth_refresh_alert_enabled  = true
upstream_error_alert_enabled = true

# `custom.googleapis.com/overslash/business/integrity_violations` — written by
# the metrics exporter, not GMP, but the descriptor rule is the same. gcloud has
# no metrics-descriptors command; check via the REST API (see the runbook).
# Runbook: docs/runbooks/data-integrity.md.
integrity_alert_enabled = true

# `[P2] Secret Rotation Overdue` / `Due` (CASA 6.7.1). Same gate: flip to true
# once the exporter's hourly sweep has written
# `custom.googleapis.com/overslash/business/secret_rotation_overdue_days`.
# Runbook: docs/runbooks/secret-rotation.md.
secret_rotation_alert_enabled = false

# Instance-wide services OAuth clients, one GSM secret pair per provider
# (`<prefix>-<provider>-services-client-{id,secret}`). Populate a new
# provider's secrets before the apply that injects them — see infra/README.md.
oauth_service_providers = ["google", "notion", "slack", "github", "hubspot"]

read_oauth_credentials_from_env = true

# Async (non-blocking) action calls. Off until validated on dev.
enable_async_execution = false

# Client-IP resolution (infra/README.md "Client IP & trusted proxies").
# Behind the GCLB the client comes from the LB-stamped
# X-Overslash-Edge-Client-Ip header (wired from enable_api_lb in infra/main.tf,
# together with the LB-only ingress that makes it unspoofable). The values
# below are only the fallback for a request that arrives without the header.
# (The 34.96.x addresses once recorded on agent rows were Cloud Run's own
# egress on the MCP loopback, not LB hops — see the README.)
# The LB IP is a literal because module.api_lb depends on module.cloud_run
# (update it if the `lb_ip` output ever changes).
trusted_proxy_hops  = 2
trusted_proxy_cidrs = "34.36.8.174/32"
# Flip after `gcloud secrets versions add overslash-prod-trusted-proxy-secret`
# and setting the same value as OVERSLASH_TRUSTED_PROXY_SECRET in Vercel (Production).
enable_trusted_proxy_secret = true


# Audit logging (CASA 6.7.1; docs/compliance/casa/secrets-access-policy.md).
# !!! audit_log_bucket_locked = true IS IRREVERSIBLE !!!
# The first apply that carries it locks overslash-prod-audit for good: 400-day
# retention fixed forever, the bucket undeletable until its contents age out,
# and no way to unlock. Apply to dev first and verify (infra/README.md
# "Audit logging") before this line reaches a prod apply.
audit_log_retention_days = 400
audit_log_bucket_locked  = true

enable_google_directory_sync = true

# --- Vault master key ---------------------------------------------------------
# Changed only by the rotation procedure in
# docs/compliance/casa/secrets-access-policy.md, never on its own. These three
# move together, and the active id never goes down.
encryption_key_version          = "1"
encryption_key_active_id        = 1
encryption_key_previous_version = ""
