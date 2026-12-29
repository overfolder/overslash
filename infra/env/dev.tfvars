project_id = "overslash-dev"
region     = "europe-west1"
env        = "dev"
rust_log   = "overslash=debug,info"

# Apex API host. Kept as a real Cloud Run domain mapping so the apex stays
# reachable when `enable_api_lb = false` (dev runs without GCLB to save cost).
domain = "api.dev.overslash.com"

app_host_suffix       = "app.dev.overslash.com"
api_host_suffix       = "api.dev.overslash.com"
session_cookie_domain = ".app.dev.overslash.com"

# Dev runs without the wildcard-cert GCLB. Per-org API subdomains are
# instead created as 1-1 Cloud Run domain mappings via
# `extra_api_domain_mappings` below, which keeps cost at zero and avoids
# provisioning a global LB just to host a couple of dogfood orgs.
enable_api_lb = false
#
# The registrar's *.api.dev wildcard CNAME already points each entry at Cloud
# Run. Add a row per entry to docs/compliance/casa/subdomain-inventory.md,
# `pending` until its certificate is issued and then `tls`, so the daily check
# notices a mapping that disappears (docs/runbooks/subdomain-inventory.md).
extra_api_domain_mappings = [
  "overfolder.api.dev.overslash.com",
  "overfolder-dev.api.dev.overslash.com",
  "reveni-dev.api.dev.overslash.com",
]

# Lets a locally-run MCP Inspector (default port 6274) complete the OAuth
# handshake against the dev API. Scoped to /mcp + /.well-known/oauth-* +
# /oauth/* only — does NOT widen CORS on /v1/*.
mcp_extra_origins = "http://localhost:6274"

dashboard_origin = "https://app.dev.overslash.com,https://*.app.dev.overslash.com"
dashboard_url    = "https://app.dev.overslash.com"
enable_dev_auth  = false
# The Live Map and its per-call `action.*` events (D58, D116).
enable_live_map = true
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

# Vercel preview-deployment OAuth handoff. Lets the dashboard's Vercel
# previews complete Google sign-in by adopting a session cookie minted on
# api.dev.overslash.com via a one-time code rather than a (cross-origin)
# Set-Cookie. Pinned to our team's preview URL pattern so a random Vercel
# tenant can't piggyback. Combined with OVERSLASH_ENV=dev (set from var.env)
# as defense-in-depth — production must NEVER set this var.
vercel_preview_origin_regex = "^https://overslash-[a-z0-9-]+-amanuelmartincanto-2204s-projects\\.vercel\\.app$"

# OAuth return_url redirect allow-list: allow Overfolder dev backend to receive
# post-consent redirects after Overslash completes the code exchange.
connection_return_url_hosts = "api-dev.overfolder.com"

# Cloud SQL — minimum viable
cloud_sql_tier         = "db-f1-micro"
cloud_sql_disk_size_gb = 10
cloud_sql_zone         = "europe-west1-b"

# Cloud Run — one warm instance (see below)
# 2Gi: the embedding backfill re-embeds every action whose source text changed,
# 32 texts per fastembed call, at boot. A template-wide edit (a service
# description, say) makes that one ~600 MiB burst on top of steady state, and
# an instance killed mid-burst never persists the vectors, so it crashloops.
# Dev hit it at 512Mi on 2026-10-02 (>=1255 MiB used); prod had already OOMed
# once at 1Gi (1173 MiB on 2026-09-28) with no burst at all.
cloud_run_cpu    = "1"
cloud_run_memory = "2Gi"
# Async execution needs an instance to exist in order to drain its queue, and
# Cloud Run's autoscaler is request-driven — a pending row creates no scale-out
# pressure. At 0 a queued job would sit until unrelated traffic warmed an
# instance, so dev keeps one warm.
cloud_run_min_instances = 1
cloud_run_max_instances = 3

# Networking — Auth Proxy mode (no VPC connector cost)
use_private_vpc = false
# The API's database also gets a private IP on the VPC the gateway database
# brought. Its public IP stays while use_private_vpc is false; to drop it, set
# both use_private_vpc = true and cloud_sql_public_ip = false
# (docs/runbooks/cloud-sql-postgres-18.md).

# Cloud Build
github_owner  = "overfolder"
github_repo   = "overslash"
github_branch = "^dev$"

# Cost saving — shut down DB on Spanish nights
enable_infra_scheduler     = true
infra_scheduler_stop_cron  = "0 23 * * *"
infra_scheduler_start_cron = "0 7 * * *"

# Optional
enable_valkey = false
enable_dns    = false

# Shared overfwd Mailbox Gateway behind `services/email.yaml`. The dev
# deployment is the one an `email` instance reaches when it pins no `url` and
# the dev API's platform rung fills `overfwd_gateway_key` for it. Needs a
# manual `mailbox.dev CNAME ghs.googlehosted.com` at the registrar (enable_dns
# is off — overslash.com's zone is not in GCP).
enable_overfwd = true
overfwd_domain = "mailbox.dev.overslash.com"

# Shared WhatsApp MCP gateway behind `services/whatsapp.yaml`
# (docs/runbooks/hosted-gateways.md). Off until the first apply: flip BOTH
# switches to true. `database = true` creates the shared gateway Cloud SQL
# instance (private IP, TLS required, db-f1-micro, never stopped at night)
# with a `whatsapp` database, user and DSN secret, plus the VPC it lives on
# (no connector). Turning `enabled` back off later keeps the database,
# so paired sessions survive. Needs a manual
# `whatsapp.mcp.dev CNAME ghs.googlehosted.com` at the registrar.
# Cloud Run IAM is on by default (`require_iam`): deploy an API build that
# sends the ID token before applying, or set `require_iam = false` here.
hosted_mcp_gateways = {
  whatsapp = {
    enabled  = true
    database = true
    domain   = "whatsapp.mcp.dev.overslash.com"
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
    # On the gateway VM the media cache goes on the data disk, not in RAM.
    vm_env = {
      DATA_DIR = "/data"
    }
    # Where it runs: "cloudrun" → "vm_proxy" (DNS moves) → "vm" (container on
    # the VM). Runbook: docs/runbooks/hosted-gateways.md, "Gateway VM".
    placement = "cloudrun"
  }
  # Shared Telegram MCP gateway behind `services/telegram.yaml`: our fork of
  # fast-mcp-telegram in hosted mode (docs/runbooks/hosted-gateways.md,
  # "Telegram"). `database = true` adds a `telegram` database and DSN secret on
  # the same gateway Cloud SQL instance. `telegram.mcp.dev CNAME
  # ghs.googlehosted.com` exists at the registrar.
  telegram = {
    enabled  = true
    database = true
    domain   = "telegram.mcp.dev.overslash.com"
    image    = "angelmanuel/fast-mcp-telegram@sha256:fac9a171f26772aa49d2466944cd5c133ee23afe147e5e28b8efeb9e0fbd707b" # 0.47.1-overslash.2
    env = {
      HOSTED_MODE      = "true"
      SESSION_DIR      = "/tmp/sessions" # Telethon's working copy; sessions are in Postgres
      MAX_SESSIONS     = "200"
      SESSION_IDLE_TTL = "720h"
      LOCK_WAIT        = "2m"
    }
    # The deployment's Telegram application (my.telegram.org). Create both
    # secrets before the apply that adds this entry (runbook, "Telegram").
    env_secrets = {
      API_ID   = "overslash-dev-telegram-api-id"
      API_HASH = "overslash-dev-telegram-api-hash"
    }
    vm_env = {
      SESSION_DIR = "/data/sessions"
    }
    placement = "cloudrun"
  }
}

# The gateway VM (docs/design/gateway-vm-hosting.md): Shielded e2-small,
# Caddy + Let's Encrypt on a static IP, gVisor per gateway. It takes no
# traffic until a gateway above leaves `placement = "cloudrun"` and its
# domain's DNS points at the `gateway_vm_ip` output.
gateway_vm = {
  enabled = true
}

# Use the prod oversla.sh shortener instead of spinning up a local one.
# The API key is copied from prod:
#   gcloud secrets versions access latest --secret=overslash-prod-shortener-api-key --project=overslash | \
#     gcloud secrets versions add overslash-dev-shortener-api-key --project=overslash-dev --data-file=-
enable_shortener_client = true
oversla_sh_base_url     = "https://oversla.sh"
# Instance-wide services OAuth clients, one GSM secret pair per provider
# (`<prefix>-<provider>-services-client-{id,secret}`). Populate a new
# provider's secrets before the apply that injects them — see infra/README.md.
oauth_service_providers = ["google", "notion", "slack", "github", "hubspot"]

read_oauth_credentials_from_env = true

# Billing — disabled in dev; enable for billing testing
cloud_billing = true
# Lookup keys default to overslash_seat_eur / overslash_seat_usd
# stripe_eur_lookup_key = "overslash_seat_eur"
# stripe_usd_lookup_key = "overslash_seat_usd"

alert_email = "alert@overspiral.com"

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
#   gcloud beta monitoring metrics-descriptors list --project=overslash-dev \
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

# Transactional email. Disabled until the infra module wiring lands.
# Uncomment in lockstep with the Secret Manager + Cloud Run variables for
# email_provider / email_from / email_reply_to / email_api_key_secret_id.
# The Resend API key is populated post-apply via:
#   echo -n "re_…" | gcloud secrets versions add overslash-dev-email-api-key --data-file=-
email_provider = "resend"
email_from     = "no-reply@dev.overslash.com"
email_reply_to = "support@overslash.com"

# Async (non-blocking) action calls. On here first; prod follows once validated.
enable_async_execution = true

# Client-IP resolution (infra/README.md "Client IP & trusted proxies").
# No GCLB on dev: Cloud Run's frontend (hop 1) appends the client directly.
trusted_proxy_hops  = 1
trusted_proxy_cidrs = ""
# Flip after `gcloud secrets versions add overslash-dev-trusted-proxy-secret`
# and setting the same value as OVERSLASH_TRUSTED_PROXY_SECRET in Vercel (Preview).
enable_trusted_proxy_secret = true

# Audit logging (CASA 6.7.1). Dev keeps its audit bucket UNLOCKED so the
# retention and the module can still be iterated on. Do not flip this here.
audit_log_retention_days = 400
audit_log_bucket_locked  = false

enable_google_directory_sync = true

# The org enforces iam.managed.disableServiceAccountKeyCreation; dev opts out so
# the Directory-sync key can be minted (docs/runbooks/project-guardrails.md).
allow_service_account_key_creation = true

# --- Vault master key ---------------------------------------------------------
# Changed only by the rotation procedure in
# docs/compliance/casa/secrets-access-policy.md, never on its own. These three
# move together, and the active id never goes down.
encryption_key_version          = "1"
encryption_key_active_id        = 1
encryption_key_previous_version = ""
