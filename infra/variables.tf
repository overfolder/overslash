variable "project_id" {
  description = "GCP project ID"
  type        = string
}

variable "region" {
  description = "GCP region for all resources"
  type        = string
  default     = "europe-west1"
}

variable "env" {
  description = "Environment name. Defaults to the current tofu workspace name."
  type        = string
  default     = ""
}

variable "domain" {
  description = "Domain name for the service (e.g. api.overslash.com)"
  type        = string
  default     = ""
}

variable "app_host_suffix" {
  description = "Apex for the dashboard subdomain surface (e.g. app.overslash.com). Empty disables wildcard routing on this surface."
  type        = string
  default     = ""
}

variable "api_host_suffix" {
  description = "Apex for the programmatic / MCP / OAuth-AS subdomain surface (e.g. api.overslash.com). Empty disables wildcard routing here."
  type        = string
  default     = ""
}

variable "session_cookie_domain" {
  description = "Domain attribute for the session cookie. Typically a leading dot + app_host_suffix (e.g. .app.overslash.com) so the cookie is shared across org subdomains."
  type        = string
  default     = ""
}

variable "enable_api_lb" {
  description = "Provision a global HTTPS LB with wildcard managed cert in front of Cloud Run (required for *.api.<apex> routing at scale)."
  type        = bool
  default     = false
}

variable "api_lb_ssl_profile" {
  description = "SSL policy profile on the API LB's HTTPS proxy (MODERN or RESTRICTED; min TLS 1.2 either way). Only used when enable_api_lb. CASA 4.1.1."
  type        = string
  default     = "RESTRICTED"
}

variable "api_lb_cloud_armor_preview" {
  description = "Run the API LB's Cloud Armor WAF rules in preview (log only, never block). Only used when enable_api_lb. Flip to false only after tuning against the preview logs — docs/runbooks/lb-hardening.md."
  type        = bool
  default     = true
}

variable "api_lb_enable_ipv6" {
  description = "Also serve the API LB on a global IPv6 address (one more address, a 443 + 80 forwarding-rule pair on the same proxies). Only used when enable_api_lb. Publish the `api_lb_ipv6` output as AAAA — docs/runbooks/lb-hardening.md \"IPv6\"."
  type        = bool
  default     = false
}

variable "extra_api_domain_mappings" {
  description = "No-LB path: list of fully-qualified hostnames to expose via 1-1 google_cloud_run_domain_mapping (e.g. [\"acme.api.dev.overslash.com\"]). Used when enable_api_lb=false to map a small set of per-org subdomains without standing up a global LB. DNS for each entry must already point at Cloud Run (CNAME ghs.googlehosted.com) and the apex must be Search-Console verified."
  type        = list(string)
  default     = []
}

variable "dashboard_origin" {
  description = "Comma-separated allowed CORS origins for the dashboard. Wildcards `https://*.app.overslash.com` allowed."
  type        = string
  default     = "*localhost*"
}

variable "mcp_extra_origins" {
  description = "Additional CORS origins allowed only on /mcp + /.well-known/oauth-* + /oauth/* (e.g. http://localhost:6274 for MCP Inspector). Does NOT widen CORS on the rest of the API."
  type        = string
  default     = ""
}

variable "dashboard_url" {
  description = "URL to redirect to after OAuth login (e.g. https://app.overslash.com)"
  type        = string
  default     = "/"
}

variable "enable_dev_auth" {
  description = "Enable DEV_AUTH bypass login on Cloud Run (dev only)"
  type        = bool
  default     = false
}

variable "enable_live_map" {
  description = "Enable the Live Map (/map) and the per-call `action.*` events it animates (OVERSLASH_LIVE_MAP). Opt-in per deployment — one durable events row per action call, pruned after 7 days. See D58, D116."
  type        = bool
  default     = false
}

variable "enable_magic_link" {
  description = "Enable passwordless email magic-link login (MAGIC_LINK_ENABLED). Default-on: it's the working login on an env with no external IdP configured."
  type        = bool
  default     = true
}

variable "admin_step_up_max_age_secs" {
  description = "How old a dashboard IdP sign-in may be and still make an admin-class change in a shared org (ADMIN_STEP_UP_MAX_AGE_SECS). Older, and the dashboard asks for a step-up sign-in. CASA 3.3.1 / 2.4.1; docs/runbooks/admin-step-up.md."
  type        = number
  default     = 3600

  validation {
    condition     = var.admin_step_up_max_age_secs > 0 && var.admin_step_up_max_age_secs <= 86400
    error_message = "admin_step_up_max_age_secs must be between 1 and 86400."
  }
}

variable "admin_step_up_callback_time_providers" {
  description = "Sign-in providers whose callback time stands in for a missing ID-token auth_time in the admin step-up (ADMIN_STEP_UP_CALLBACK_TIME_PROVIDERS; comma-separated, \"none\" for no exceptions). GitHub is not OIDC and cannot report it. Adding an OIDC provider weakens its step-up to a fresh round-trip; docs/runbooks/admin-step-up.md."
  type        = string
  default     = "github"
}

variable "enable_async_execution" {
  description = "Enable async (non-blocking) action calls (ASYNC_EXECUTION_ENABLED). Default-off. The worker only drains while an instance exists, so enable it only where cloud_run_min_instances >= 1."
  type        = bool
  default     = false
}

variable "enable_google_login" {
  description = "Provision + inject the Google LOGIN OAuth client (Sign-in with Google). Default-on to preserve existing behavior; populate the secret values post-apply."
  type        = bool
  default     = true
}

variable "enable_github_login" {
  description = "Provision + inject the GitHub LOGIN OAuth App (Sign-in with GitHub). Off by default; enable per-env via tfvars and populate the secret values post-apply."
  type        = bool
  default     = false
}

variable "oauth_service_providers" {
  description = "OAuth provider keys (the `provider:` of services/*.yaml, e.g. google, notion, slack) that get an instance-wide services OAuth client. Each one provisions `{prefix}-{provider}-services-client-{id,secret}` in GSM and injects OAUTH_{PROVIDER}_CLIENT_ID/_SECRET into the API; the API only reads them when read_oauth_credentials_from_env is on. Populate each secret before the apply that adds the provider — until then Cloud Run would inject REPLACE_ME."
  type        = list(string)
  default     = ["google"]

  validation {
    condition     = alltrue([for p in var.oauth_service_providers : can(regex("^[a-z0-9_]+$", p))])
    error_message = "oauth_service_providers entries must be lowercase provider keys ([a-z0-9_]+), matching services/*.yaml."
  }
}

variable "rust_log" {
  description = "RUST_LOG value for the API container. Defaults to `info`; set to `debug` in dev for verbose logging."
  type        = string
  default     = "info"
}

variable "vercel_preview_origin_regex" {
  description = "Regex matching Vercel preview-deployment URLs allowed to use the OAuth handoff (dev-only). Empty = feature off (production must leave it empty). Combined with OVERSLASH_ENV=dev as a defense-in-depth gate; a non-dev environment never advertises the endpoint, even if this is set by mistake."
  type        = string
  default     = ""
}

variable "trusted_proxy_hops" {
  description = "Client-IP resolution: addresses, counting the socket peer, trusted by position (OVERSLASH_TRUSTED_PROXY_HOPS). 1 on bare Cloud Run, 2 behind the GCLB (whose ingress is then LB-only). See infra/README.md \"Client IP & trusted proxies\"."
  type        = number
  default     = 0
}

variable "trusted_proxy_cidrs" {
  description = "Client-IP resolution: CIDRs trusted anywhere in X-Forwarded-For (OVERSLASH_TRUSTED_PROXIES) — the GCLB address when enable_api_lb. Empty = none."
  type        = string
  default     = ""
}

variable "enable_trusted_proxy_secret" {
  description = "Mount OVERSLASH_TRUSTED_PROXY_SECRET into Cloud Run. Set the secret's value first (>= 32 bytes); the API refuses to boot on REPLACE_ME."
  type        = bool
  default     = false
}

variable "connection_return_url_hosts" {
  description = "Comma-separated hostnames (no scheme, no path) allowed as OAuth return_url targets after the code exchange. E.g. `api-dev.overfolder.com` for the overfolder dev tenant. Empty = feature disabled (Overslash returns JSON; no redirect)."
  type        = string
  default     = ""
}

# --- Feature flags ---

variable "use_private_vpc" {
  description = "Use VPC private networking for Cloud SQL (true) or Cloud SQL Auth Proxy over public IP (false)"
  type        = bool
  default     = false
}

variable "cloud_sql_public_ip" {
  description = "Keep a public IP on the API's Cloud SQL instance. Unset = !use_private_vpc. It gets a private IP whenever the deployment has a VPC; false drops the public one, and needs use_private_vpc so the API and jobs reach the private one through the connector. False also turns on the sql.managed.restrictPublicIp org policy."
  type        = bool
  default     = null
}

variable "enable_google_directory_sync" {
  description = "Google Workspace Directory group sync: create the instance's directory service account and the Secret Manager secret its JSON key lives in, enable the Admin SDK API, and feed the key to the API as OVERSLASH_GOOGLE_DIRECTORY_SA_KEY. Populate the secret (docs/runbooks/google-directory.md) BEFORE enabling — the API refuses to boot on a key that does not parse."
  type        = bool
  default     = false
}

variable "allow_service_account_key_creation" {
  description = "Opt this project out of the org's iam.managed.disableServiceAccountKeyCreation, so a Directory-sync key can be minted with gcloud (docs/runbooks/google-directory.md). Applied by modules/project-guardrails; docs/runbooks/project-guardrails.md."
  type        = bool
  default     = false
}

variable "encryption_key_version" {
  description = "Secret version mounted as SECRETS_ENCRYPTION_KEY. Keep it a number: see the rotation procedure in docs/compliance/casa/secrets-access-policy.md."
  type        = string
  default     = "latest"
}

variable "encryption_key_active_id" {
  description = "Key id stamped on new ciphertext (SECRETS_ENCRYPTION_KEY_ACTIVE_ID). Goes up by one on every rotation and never comes back down."
  type        = number
  default     = 1
}

variable "encryption_key_previous_version" {
  description = "Secret version mounted as SECRETS_ENCRYPTION_KEY_PREVIOUS while `overslash admin reencrypt` runs. Empty outside a rotation."
  type        = string
  default     = ""
}

variable "enable_bi" {
  description = "Provision the BI surface: a BigQuery connection + overslash_bi dataset over the Postgres `bi` schema (docs/runbooks/bi.md)."
  type        = bool
  default     = false
}

variable "bi_publish_views" {
  description = "Create the overslash_bi BigQuery views. Second step after enable_bi: turn on once an API release containing overslash_db::bi has booted with enable_bi applied (docs/runbooks/bi.md)."
  type        = bool
  default     = false
}

variable "bi_viewers" {
  description = "IAM members (e.g. user:a@b.com) allowed to query overslash_bi. Project owners already can."
  type        = list(string)
  default     = []
}

variable "enable_valkey" {
  description = "Provision Memorystore for Valkey (rate limiter, resolver and session caches, oversla.sh). Requires use_private_vpc."
  type        = bool
  default     = false
}

variable "enable_dns" {
  description = "Enable Cloud DNS managed zone"
  type        = bool
  default     = false
}

variable "enable_infra_scheduler" {
  description = "Enable Cloud Scheduler to stop/start Cloud SQL on a cron (saves cost)"
  type        = bool
  default     = false
}

variable "infra_scheduler_stop_cron" {
  description = "Cron to stop Cloud SQL (Europe/Madrid timezone)"
  type        = string
  default     = "0 23 * * *"
}

variable "infra_scheduler_start_cron" {
  description = "Cron to start Cloud SQL (Europe/Madrid timezone)"
  type        = string
  default     = "0 7 * * 1-5"
}

# --- Cloud SQL ---

variable "cloud_sql_zone" {
  description = "Preferred zone for Cloud SQL (e.g. europe-west1-b)"
  type        = string
  default     = "europe-west1-b"
}

variable "cloud_sql_tier" {
  description = "Cloud SQL machine tier"
  type        = string
  default     = "db-f1-micro"
}

variable "cloud_sql_disk_size_gb" {
  description = "Cloud SQL disk size in GB"
  type        = number
  default     = 10
}

# --- Cloud Run ---

variable "cloud_run_cpu" {
  description = "Cloud Run CPU allocation (e.g. 1, 2)"
  type        = string
  default     = "1"
}

variable "cloud_run_memory" {
  description = "Cloud Run memory allocation (e.g. 256Mi, 512Mi)"
  type        = string
  default     = "512Mi"
}

variable "cloud_run_min_instances" {
  description = "Minimum Cloud Run instances"
  type        = number
  default     = 0
}

variable "cloud_run_max_instances" {
  description = "Maximum Cloud Run instances"
  type        = number
  default     = 3
}

# --- Cloud Build ---

variable "github_owner" {
  description = "GitHub repository owner for Cloud Build trigger"
  type        = string
  default     = "overfolder"
}

variable "github_repo" {
  description = "GitHub repository name for Cloud Build trigger"
  type        = string
  default     = "overslash"
}

variable "github_branch" {
  description = "Branch pattern to trigger builds"
  type        = string
  default     = "^master$"
}

# --- Valkey ---

variable "cache_instance_name" {
  description = <<-EOT
    Memorystore instance ID. Empty = "<base_prefix>-cache". Meant to be set
    from the environment (TF_VAR_cache_instance_name), not a tfvars file, so a
    one-off rename does not stick: a different name builds a second instance
    next to the current one, moves Cloud Run over, then deletes the old one.
    A -var-file value would win over the environment, so keep it out of env/.
    Keep the "<base_prefix>-" prefix: the API reads the instance's CA secret
    under its name-based secret grant (modules/secret-manager).
  EOT
  type        = string
  default     = ""
}

variable "valkey_engine_version" {
  description = "Memorystore for Valkey engine version. Upgrades happen in place; downgrades are not possible."
  type        = string
  default     = "VALKEY_9_1"
}

variable "valkey_node_type" {
  description = "Memorystore for Valkey node type. SHARED_CORE_NANO is 1.4 GB."
  type        = string
  default     = "SHARED_CORE_NANO"
}

# --- oversla.sh shortener ---

variable "read_oauth_credentials_from_env" {
  description = "Set OVERSLASH_DANGER_READ_AUTH_SECRET_FROM_ENVVARS=1 on the API Cloud Run service (tier-4 env-var fallback for the OAUTH_{PROVIDER}_* credentials of oauth_service_providers). On in dev and prod: it is how the instance-wide clients in oauth_service_providers reach the API. Orgs and users still override them via tiers 1-3."
  type        = bool
  default     = false
}

variable "enable_shortener_client" {
  description = "Wire OVERSLA_SH_BASE_URL + OVERSLA_SH_API_KEY into the API Cloud Run service so it can mint short links. Set oversla_sh_base_url to the target shortener (e.g. https://oversla.sh for prod). The secret must be populated via gcloud before apply."
  type        = bool
  default     = false
}

variable "oversla_sh_base_url" {
  description = "Base URL of the oversla.sh shortener the API client calls (e.g. https://oversla.sh). Only used when enable_shortener_client=true."
  type        = string
  default     = ""
}

variable "enable_shortener" {
  description = "Deploy the oversla.sh URL shortener Cloud Run service. Requires enable_valkey=true and use_private_vpc=true."
  type        = bool
  default     = false
}

variable "shortener_domain" {
  description = "Custom domain for the shortener (e.g. oversla.sh). Empty = no domain mapping."
  type        = string
  default     = ""
}

variable "shortener_base_url" {
  description = "Public base URL used in short_url responses (e.g. https://oversla.sh)."
  type        = string
  default     = ""
}

variable "shortener_cpu" {
  description = "Cloud Run CPU for the shortener"
  type        = string
  default     = "1"
}

variable "shortener_memory" {
  description = "Cloud Run memory for the shortener"
  type        = string
  default     = "256Mi"
}

variable "shortener_max_instances" {
  description = "Max Cloud Run instances for the shortener"
  type        = number
  default     = 3
}

variable "shortener_root_redirect_url" {
  description = "URL that `GET /` redirects to on the shortener domain. Empty = 404 on root."
  type        = string
  default     = ""
}

variable "shortener_allowed_redirect_domains" {
  description = "Comma-separated domains a short link may point at (each plus its subdomains). Empty = the binary's default, overslash.com."
  type        = string
  default     = ""
}

# --- overfwd (shared Mailbox Gateway) ---

variable "enable_overfwd" {
  description = "Deploy the shared overfwd Mailbox Gateway that backs `services/email.yaml`. Also provisions the Docker Hub pull-through mirror and wires the API's platform-credential rung so no org has to store the gateway key."
  type        = bool
  default     = false
}

variable "overfwd_image" {
  description = "overfwd image path *relative to the Docker Hub mirror*, digest-pinned (e.g. `angelmanuel/overfwd@sha256:…`). A moving tag would be an unreviewed third-party code change reaching production on the next revision roll, so a digest is required."
  type        = string
  # v0.6.0 — adds inline base64 `attachments` on POST /email/send (≤ 20 parts,
  # 10 MiB decoded by default via OVERFWD_MAX_ATTACHMENT_BYTES; the send body
  # limit rises to 16 MiB with it). Nothing in `services/email.yaml` sends
  # attachments yet; this pin is the floor the attachments feature builds on.
  #
  # Still ≥ v0.4.0 — the release where an unparseable IMAP SEARCH key returns a
  # 400 naming the fix instead of `200 []`, an empty key means ALL, and
  # /email/search answers `{results, total, truncated}` rather than a bare
  # array. The `search` action's description in `services/email.yaml`
  # documents that contract, so a downgrade would make the shipped template lie
  # to agents. And ≥ v0.3.0, which introduced OVERFWD_BLOCK_PRIVATE_ENDPOINTS —
  # the module turns that on and would fail closed against an older image.
  #
  # Multi-arch OCI index digest (amd64 + arm64), not a per-platform manifest.
  default = "angelmanuel/overfwd@sha256:6b2c426dae2639c751313015104bb0271dbb8082c8d2daf701a5e9bda24edf9f"

  validation {
    condition     = can(regex("@sha256:[0-9a-f]{64}$", var.overfwd_image))
    error_message = "overfwd_image must be digest-pinned (…@sha256:<64 hex chars>)."
  }
}

variable "overfwd_domain" {
  description = "Hostname the gateway serves (e.g. mailbox.overslash.com). Feeds BOTH the platform-key host gate and `OVERSLASH_TEMPLATE_VAR_MAILBOX_HOST`, which is what services/email.yaml's `servers[0]` resolves to (D44) — so the template and the key gate cannot drift. Empty = no domain mapping, no platform rung, and no `email` template."
  type        = string
  default     = ""
}

# Extra service-template variables beyond the ones this config derives itself
# (MAILBOX_HOST comes from overfwd_domain). Keyed WITHOUT the
# OVERSLASH_TEMPLATE_VAR_ prefix. Non-secret only — any tenant who can author a
# template can read these back. See D44.
variable "template_vars" {
  description = "Additional service-template variables, e.g. { METABASE_URL = \"https://metabase.example.com\" }. Non-secret only."
  type        = map(string)
  default     = {}
}

# --- Platform-hosted MCP gateways (docs/design/hosted-runtimes.md, Phase 0) ---
#
# The shared multi-tenant WhatsApp / Telegram servers behind
# `services/whatsapp.yaml` and `services/telegram.yaml`. Each enabled entry
# deploys one Cloud Run service, generates its gateway key, and wires the API:
# the platform credential `<key>_gateway_key` pinned to `domain`, and the
# template variable `<KEY>_MCP_URL = https://<domain>/mcp`. Leave an entry out
# (or set `enabled = false`) and that template stays "bring your own server",
# exactly as before.
#
# `require_iam` (default `true`) puts Cloud Run IAM in front of the gateway:
# only the API's service account may invoke it, with a Google-signed ID token
# for `https://<domain>` in `X-Serverless-Authorization`, so Google rejects
# anonymous traffic before it reaches the container. `X-Gateway-Key` stays.
# Needs an API build that sends the token — see the rollout order in
# docs/runbooks/hosted-gateways.md. `false` is the rollback: public ingress
# again, guarded by the gateway key alone.
#
# `placement` says where the gateway runs (docs/design/gateway-vm-hosting.md):
# `cloudrun` (default), `vm_proxy` (the gateway VM's Caddy takes the domain
# and forwards to Cloud Run, for moving DNS), or `vm` (the container runs on
# the VM against the same store, and the Cloud Run service is removed). Both
# VM placements need `gateway_vm.enabled`; `vm` also needs `database = true`,
# whose advisory lock keeps a session from running in two places during the
# move. `vm_env` is merged over `env` on the VM only (e.g. DATA_DIR on the
# data disk instead of Cloud Run's in-memory /tmp).
#
# `database = true` gives the gateway its own database and user on the shared
# gateway Cloud SQL instance (modules/cloud-sql-gateways) and injects the DSN
# as `database_env`. The database follows `database`, not `enabled`: turning a
# gateway off keeps its tenants' sessions, and turning it back on resumes them.
variable "hosted_mcp_gateways" {
  description = "Hosted runtime key (`whatsapp`, `telegram`) → its platform-hosted gateway. See docs/runbooks/hosted-gateways.md."
  type = map(object({
    # On/off switch for the gateway service, its identity, key and API wiring.
    enabled = optional(bool, true)
    # Cloud Run IAM in front of the gateway (API's service account only). On
    # the VM, the same check runs at its edge (idtoken-verify).
    require_iam = optional(bool, true)
    # Where it runs: "cloudrun", "vm_proxy" or "vm" (see above).
    placement = optional(string, "cloudrun")
    # VM only: env merged over `env`, the container's memory cap, and the uid
    # that owns its data directory (both images run as 1000).
    vm_env       = optional(map(string), {})
    vm_mem_limit = optional(string, "768m")
    vm_data_uid  = optional(number, 1000)
    # Provision a database on the shared gateway instance (kept while off).
    database     = optional(bool, false)
    database_env = optional(string, "DATABASE_URL")
    # Digest-pinned. Relative to the Docker Hub mirror unless `image_from_docker_hub = false`.
    image                 = string
    image_from_docker_hub = optional(bool, true)
    domain                = string
    port                  = optional(number, 8080)
    probe_path            = optional(string, "/healthz")
    key_env               = optional(string, "GATEWAY_KEY")
    env                   = optional(map(string), {})
    env_secrets           = optional(map(string), {})
    cpu                   = optional(string, "1")
    # Media is cached on the instance's in-memory disk even with Postgres;
    # budget it here and cap it with env MEDIA_MAX_BYTES / MEDIA_TTL.
    memory        = optional(string, "1Gi")
    min_instances = optional(number, 1)
    max_instances = optional(number, 1)
    concurrency   = optional(number, 40)
  }))
  default = {}

  validation {
    condition     = alltrue([for k in keys(var.hosted_mcp_gateways) : contains(["whatsapp", "telegram"], k)])
    error_message = "hosted_mcp_gateways keys must be hosted runtimes a shipped template reads: whatsapp, telegram."
  }

  validation {
    condition     = alltrue([for g in values(var.hosted_mcp_gateways) : can(regex("@sha256:[0-9a-f]{64}$", g.image))])
    error_message = "Every hosted_mcp_gateways image must be digest-pinned (…@sha256:<64 hex chars>)."
  }

  # whatsapp-mcp-docker keeps device keys and the session registry in SQLite
  # under /data without DATABASE_URL, and Cloud Run's disk is wiped on every
  # restart: every tenant would re-pair after each deploy.
  validation {
    condition = !try(var.hosted_mcp_gateways["whatsapp"].enabled, false) || (
      try(var.hosted_mcp_gateways["whatsapp"].database, false)
      ? try(var.hosted_mcp_gateways["whatsapp"].database_env, "DATABASE_URL") == "DATABASE_URL"
      : contains(keys(try(var.hosted_mcp_gateways["whatsapp"].env_secrets, {})), "DATABASE_URL")
    )
    error_message = "hosted_mcp_gateways.whatsapp needs Postgres: set `database = true` (shared gateway instance) or env_secrets.DATABASE_URL. Without it every session is lost on restart."
  }

  validation {
    condition = alltrue([
      for g in values(var.hosted_mcp_gateways) : !(g.database && contains(keys(g.env_secrets), g.database_env))
    ])
    error_message = "A hosted_mcp_gateways entry with `database = true` must not also set its database_env in env_secrets."
  }

  # Deleted instances close their session (`release_tool`), but a token that
  # is never used again (an abandoned pairing) only goes away through the
  # gateway's own sweep; unset, it holds a MAX_SESSIONS slot forever.
  validation {
    condition     = !try(var.hosted_mcp_gateways["whatsapp"].enabled, false) || contains(keys(try(var.hosted_mcp_gateways["whatsapp"].env, {})), "SESSION_IDLE_TTL")
    error_message = "hosted_mcp_gateways.whatsapp needs env.SESSION_IDLE_TTL (e.g. \"720h\")."
  }

  # The fork of fast-mcp-telegram runs upstream's single-tenant server unless
  # HOSTED_MODE=true: no gateway key check, and its /setup pages are open.
  validation {
    condition     = !try(var.hosted_mcp_gateways["telegram"].enabled, false) || try(var.hosted_mcp_gateways["telegram"].env["HOSTED_MODE"], "") == "true"
    error_message = "hosted_mcp_gateways.telegram needs env.HOSTED_MODE = \"true\" (the fork's multi-tenant gateway mode)."
  }

  # Without DATABASE_URL (or S3) the fork keeps sessions in SESSION_DIR, which
  # Cloud Run wipes on every restart: every tenant would re-pair.
  validation {
    condition = !try(var.hosted_mcp_gateways["telegram"].enabled, false) || (
      try(var.hosted_mcp_gateways["telegram"].database, false)
      ? try(var.hosted_mcp_gateways["telegram"].database_env, "DATABASE_URL") == "DATABASE_URL"
      : (
        contains(keys(try(var.hosted_mcp_gateways["telegram"].env_secrets, {})), "DATABASE_URL")
        || try(var.hosted_mcp_gateways["telegram"].env["S3_SESSION_STORAGE"], "") == "true"
      )
    )
    error_message = "hosted_mcp_gateways.telegram needs durable session storage: set `database = true` (shared gateway instance), env_secrets.DATABASE_URL, or env.S3_SESSION_STORAGE = \"true\" with a bucket. Without it every session is lost on restart."
  }

  # Same reason as for WhatsApp: abandoned tokens hold MAX_SESSIONS slots.
  validation {
    condition     = !try(var.hosted_mcp_gateways["telegram"].enabled, false) || contains(keys(try(var.hosted_mcp_gateways["telegram"].env, {})), "SESSION_IDLE_TTL")
    error_message = "hosted_mcp_gateways.telegram needs env.SESSION_IDLE_TTL (e.g. \"720h\")."
  }

  validation {
    condition     = alltrue([for g in values(var.hosted_mcp_gateways) : contains(["cloudrun", "vm_proxy", "vm"], g.placement)])
    error_message = "hosted_mcp_gateways placement must be cloudrun, vm_proxy or vm."
  }

  validation {
    condition     = alltrue([for g in values(var.hosted_mcp_gateways) : g.placement == "cloudrun" || var.gateway_vm.enabled])
    error_message = "A hosted_mcp_gateways entry placed on the VM (vm_proxy, vm) needs gateway_vm.enabled = true."
  }

  # The move from Cloud Run is safe because both sides use one Postgres store
  # and its advisory lock. A VM-local store would also mean pairing again.
  validation {
    condition     = alltrue([for g in values(var.hosted_mcp_gateways) : g.placement != "vm" || g.database])
    error_message = "A hosted_mcp_gateways entry with placement = \"vm\" needs database = true (the shared gateway Postgres)."
  }
}

# --- Gateway VM (docs/design/gateway-vm-hosting.md) ---
#
# One small Shielded VM that hosts the gateways placed on it
# (`hosted_mcp_gateways.*.placement`): Caddy with Let's Encrypt on a static
# IP, the Cloud Run IAM check at the edge, and each gateway in its own gVisor
# container and bridge, with no route to the metadata server or any private
# address but the gateway database. Runbook: docs/runbooks/hosted-gateways.md,
# "Gateway VM".
variable "gateway_vm" {
  description = "The gateway VM. Off by default; gateways move onto it one by one through their `placement`."
  type = object({
    enabled           = optional(bool, false)
    machine_type      = optional(string, "e2-small")
    zone              = optional(string, "europe-west1-b")
    data_disk_size_gb = optional(number, 20)
    # gVisor, as on Cloud Run. `runc` is the escape hatch if a runtime
    # misbehaves under it.
    runtime = optional(string, "runsc")
  })
  default = {}

  validation {
    condition     = contains(["runsc", "runc"], var.gateway_vm.runtime)
    error_message = "gateway_vm.runtime must be runsc or runc."
  }
}

variable "gateway_db" {
  description = "Sizing of the shared gateway Cloud SQL instance, created when any hosted_mcp_gateways entry sets `database = true`. Never stopped by infra_scheduler: paired sessions stay connected."
  type = object({
    tier         = optional(string, "db-f1-micro")
    disk_size_gb = optional(number, 10)
    zone         = optional(string, "europe-west1-b")
  })
  default = {}
}

variable "overfwd_cpu" {
  description = "Cloud Run CPU for overfwd. Keep at 1: below one vCPU Cloud Run pins concurrency to 1."
  type        = string
  default     = "1"
}

variable "overfwd_memory" {
  description = "Cloud Run memory for overfwd. ~17MiB at rest; legal below 512Mi only because the module throttles CPU when idle. Raise in lockstep with overfwd_concurrency."
  type        = string
  default     = "256Mi"
}

variable "overfwd_min_instances" {
  description = "Min Cloud Run instances for overfwd. 0 scales to zero; a mailbox call then pays a cold start."
  type        = number
  default     = 0
}

variable "overfwd_max_instances" {
  description = "Max Cloud Run instances for overfwd"
  type        = number
  default     = 3
}

variable "overfwd_concurrency" {
  description = "Requests in flight per overfwd instance. Far below Cloud Run's default 80 because each in-flight `get` can hold a whole message in memory and the limit is 256Mi."
  type        = number
  default     = 8
}

# --- Billing ---

variable "cloud_billing" {
  description = "Enable Stripe billing gate for Team org creation. Requires Stripe secrets in Secret Manager."
  type        = bool
  default     = false
}

variable "stripe_eur_lookup_key" {
  description = "Stripe lookup key for the EUR seat price. The literal price_… ID is resolved at server startup. Default: overslash_seat_eur."
  type        = string
  default     = "overslash_seat_eur"
}

variable "stripe_usd_lookup_key" {
  description = "Stripe lookup key for the USD seat price. Default: overslash_seat_usd."
  type        = string
  default     = "overslash_seat_usd"
}

# --- Transactional email ---

variable "email_provider" {
  description = "Transactional-email provider. `resend` is the only recognised value today; empty (default) keeps the API on the NoopMailer fallback. Setting this without populating the `<base_prefix>-email-api-key` secret will fail validate_env at Cloud Run boot."
  type        = string
  default     = ""
}

variable "email_from" {
  description = "From address used on all outbound transactional email (e.g. no-reply@mail.overslash.com). Required when email_provider != \"\"."
  type        = string
  default     = ""
}

variable "email_reply_to" {
  description = "Optional Reply-To address. Empty leaves the provider's default."
  type        = string
  default     = ""
}

# --- Monitoring ---

variable "alert_email" {
  description = "Email that receives every alert. Required for the monitoring module."
  type        = string
  default     = ""
}

variable "terraform_operators" {
  description = "Principals whose `tofu plan`/`apply` secret reads (google provider user agent) do not fire the unexpected-secret-access alert. Their other secret reads still do."
  type        = list(string)
  default     = []
}

variable "pagerduty_enabled" {
  description = "Enable PagerDuty paging for P0 alerts. Requires the `<base_prefix>-pagerduty-integration-key` secret (e.g. overslash-prod-pagerduty-integration-key) to be populated in Secret Manager."
  type        = bool
  default     = false
}

variable "oauth_refresh_alert_enabled" {
  description = "Enable the OAuth refresh failure rate P1 alert. Leave false until overslash_oauth_events_total has been emitted at least once (GMP rejects the policy if the metric descriptor does not exist)."
  type        = bool
  default     = false
}

variable "upstream_error_alert_enabled" {
  description = "Enable the upstream error rate P1 alert. Leave false until overslash_upstream_responses_total has been emitted at least once (GMP rejects the policy if the metric descriptor does not exist)."
  type        = bool
  default     = false
}

variable "secret_rotation_alert_enabled" {
  description = "Enable the [P2] Secret Rotation Overdue and Secret Rotation Due alerts. Leave false until the metrics exporter has written custom.googleapis.com/overslash/business/secret_rotation_overdue_days at least once (Cloud Monitoring rejects the policy if the metric descriptor does not exist). See docs/runbooks/secret-rotation.md."
  type        = bool
  default     = false
}

variable "integrity_alert_enabled" {
  description = "Enable the [P1] Data Integrity Violation alert. Leave false until the metrics exporter has written custom.googleapis.com/overslash/business/integrity_violations at least once (Cloud Monitoring rejects the policy if the metric descriptor does not exist). See docs/runbooks/data-integrity.md."
  type        = bool
  default     = false
}

variable "api_latency_alert_enabled" {
  description = "Enable the [P1] API Slow Requests alert. Leave false until a release carrying the *bucketed* overslash_http_request_duration_seconds histogram is deployed and scraped — before that the metric is a summary with no _bucket series, and GMP rejects the policy."
  type        = bool
  default     = false
}

variable "monthly_budget_usd" {
  description = "Monthly billing budget in USD. Triggers email alerts at 50%/80%/100%."
  type        = number
  default     = 200
}

variable "billing_account_id" {
  description = "GCP billing account ID. Empty = skip the billing-budget alert."
  type        = string
  default     = ""
}

# --- Audit logging (CASA 6.7.1) ---

variable "audit_log_retention_days" {
  description = "Retention of the dedicated audit log bucket. 400 = GCP's own `_Required` bucket, one CASA cycle plus slack. Cannot be changed once the bucket is locked."
  type        = number
  default     = 400
}

variable "audit_log_bucket_locked" {
  description = "IRREVERSIBLE. Lock the audit log bucket's retention. Once applied it can never be unlocked, its retention can never change, and the bucket cannot be deleted until its contents age out. Off by default; prod.tfvars turns it on."
  type        = bool
  default     = false
}

variable "enable_metrics_sidecar" {
  description = "Run the OTel sidecar that scrapes /internal/metrics into Google Managed Prometheus."
  type        = bool
  default     = true
}

variable "otel_collector_image" {
  description = "OTel collector image path *relative to the Docker Hub mirror*, digest-pinned."
  type        = string
  # 0.167.0, multi-arch index digest. Bumping: take the index digest (not a
  # per-arch one), run `otelcol-contrib validate` against the rendered
  # otel-collector-config.yaml.tftpl, and watch GMP after the dev apply.
  default = "otel/opentelemetry-collector-contrib@sha256:f563e1c93442c64c14b6922c9ec92ef611b74af509987e17014e685d64f2b8d0"

  validation {
    condition     = can(regex("@sha256:[0-9a-f]{64}$", var.otel_collector_image))
    error_message = "otel_collector_image must be digest-pinned (…@sha256:<64 hex chars>)."
  }
}
