variable "project_id" {
  type = string
}

variable "region" {
  type = string
}

variable "base_prefix" {
  type = string
}

variable "service_account_email" {
  type = string
}

variable "use_private_vpc" {
  type    = bool
  default = false
}

variable "vpc_connector_id" {
  type    = string
  default = ""
}

variable "image" {
  type = string
}

variable "cpu" {
  type    = string
  default = "1"
}

variable "memory" {
  type    = string
  default = "256Mi"
}

variable "min_instances" {
  type    = number
  default = 0
}

variable "max_instances" {
  type    = number
  default = 3
}

variable "request_timeout_seconds" {
  type    = number
  default = 120
  # `GET /v1/events/stream` holds a response open for
  # EVENTS_STREAM_MAX_CONNECTION_SECS (default 30) and only then hangs up.
  # Cloud Run counts that against the per-request timeout, so this must stay
  # comfortably above the stream ceiling or the platform cuts the response
  # first and the close stops being ours to schedule. Explicit rather than
  # riding Cloud Run's 300s default, so raising the ceiling forces a look at
  # this line.
  description = "Per-request timeout. Must exceed EVENTS_STREAM_MAX_CONNECTION_SECS — SSE responses stay open for that long by design."
}

variable "cloud_sql_connection_name" {
  type = string
}

variable "db_password_secret_id" {
  type = string
}

variable "encryption_key_secret_id" {
  type = string
}

variable "encryption_key_version" {
  type        = string
  default     = "latest"
  description = "Secret version mounted as SECRETS_ENCRYPTION_KEY. Pinned to a number in env/*.tfvars: under `latest`, adding the next key would reach any instance that starts before the rotation deploy, and that instance would write under the wrong key."
}

variable "encryption_key_active_id" {
  type        = number
  default     = 1
  description = "SECRETS_ENCRYPTION_KEY_ACTIVE_ID: the key id stamped on new ciphertext. Goes up by one on every rotation and never comes back down."

  validation {
    condition     = var.encryption_key_active_id >= 1 && var.encryption_key_active_id <= 255
    error_message = "encryption_key_active_id is a u8 and must be at least 1."
  }
}

variable "encryption_key_previous_version" {
  type        = string
  default     = ""
  description = "Secret version mounted as SECRETS_ENCRYPTION_KEY_PREVIOUS, decrypt-only, while `overslash admin reencrypt` runs. Empty outside a rotation. The API derives the previous id as active id - 1."
}

variable "signing_key_secret_id" {
  type = string
}

variable "oauth_client_id_secret_id" {
  type        = string
  default     = ""
  description = "GSM secret ID for the Google LOGIN OAuth client (Sign-in with Google). Feeds GOOGLE_AUTH_CLIENT_ID. Empty disables Google login injection."
}

variable "oauth_client_secret_secret_id" {
  type        = string
  default     = ""
  description = "GSM secret ID for the Google LOGIN OAuth client secret. Feeds GOOGLE_AUTH_CLIENT_SECRET."
}

variable "github_auth_client_id_secret_id" {
  type        = string
  default     = ""
  description = "GSM secret ID for the GitHub LOGIN OAuth App client ID (Sign-in with GitHub). Feeds GITHUB_AUTH_CLIENT_ID. Empty disables GitHub login injection."
}

variable "github_auth_client_secret_secret_id" {
  type        = string
  default     = ""
  description = "GSM secret ID for the GitHub LOGIN OAuth App client secret. Feeds GITHUB_AUTH_CLIENT_SECRET."
}

variable "oauth_service_client_secret_ids" {
  type = map(object({
    client_id     = string
    client_secret = string
  }))
  default     = {}
  description = "Per-provider GSM secret IDs for the services OAuth clients. Each entry feeds OAUTH_{PROVIDER}_CLIENT_ID/_SECRET."
}

variable "db_user" {
  type = string
}

variable "db_name" {
  type = string
}

variable "domain" {
  type        = string
  default     = ""
  description = "Apex API hostname to expose via a Cloud Run domain mapping (e.g. `api.dev.overslash.com`). Empty disables the apex mapping. Used in the no-LB path; when fronted by `module.api_lb`, leave this empty so the LB owns the cert/route."
}

variable "extra_api_domain_mappings" {
  type        = list(string)
  default     = []
  description = "Additional fully-qualified hostnames to expose via 1-1 `google_cloud_run_domain_mapping` resources. Used in the no-LB dev path to map a small set of per-org subdomains (e.g. `[\"acme.api.dev.overslash.com\"]`) without provisioning a global LB + wildcard cert. Each entry must already have a CNAME -> ghs.googlehosted.com (or A record to Cloud Run's regional IPs) and the dashboard operator must have verified the apex via Search Console."
}

variable "app_host_suffix" {
  type        = string
  default     = ""
  description = "Apex for the dashboard subdomain surface, e.g. `app.overslash.com`. Empty disables wildcard routing on this surface."
}

variable "api_host_suffix" {
  type        = string
  default     = ""
  description = "Apex for the programmatic (MCP / OAuth-AS / REST) subdomain surface, e.g. `api.overslash.com`. Empty disables wildcard routing on this surface."
}

variable "session_cookie_domain" {
  type        = string
  default     = ""
  description = "Domain attribute for the session cookie (typically `.app.overslash.com` so subdomains share the cookie). Empty leaves cookies origin-scoped."
}

variable "dashboard_origin" {
  type    = string
  default = "*localhost*"
}

variable "mcp_extra_origins" {
  type        = string
  default     = ""
  description = "Comma-separated origins allowed only on /mcp + /.well-known/oauth-* + /oauth/* (additional to dashboard_origin)."
}

variable "dashboard_url" {
  type    = string
  default = "/"
}

variable "enable_dev_auth" {
  type    = bool
  default = false
}

variable "enable_live_map" {
  type        = bool
  default     = false
  description = "Enable the Live Map (/map) and the per-call `action.*` events it animates (OVERSLASH_LIVE_MAP). Opt-in per deployment — one durable events row per action call, pruned after 7 days. See D58, D116."
}

variable "enable_magic_link" {
  type        = bool
  default     = true
  description = "Enable passwordless email magic-link login (MAGIC_LINK_ENABLED). Default-on — it's the working login with no external IdP configured."
}

variable "admin_step_up_max_age_secs" {
  type        = number
  default     = 3600
  description = "Step-up window for admin-class changes from a dashboard session (ADMIN_STEP_UP_MAX_AGE_SECS)."
}

variable "admin_step_up_callback_time_providers" {
  type        = string
  default     = "github"
  description = "Providers whose callback time stands in for a missing auth_time in the admin step-up (ADMIN_STEP_UP_CALLBACK_TIME_PROVIDERS)."
}

variable "enable_async_execution" {
  type        = bool
  default     = false
  description = "Enable async (non-blocking) action calls (ASYNC_EXECUTION_ENABLED). Default-off: it spawns a claim-and-lease worker that runs upstream calls between requests. Requires an instance to exist to drain the queue, so keep cloud_run_min_instances >= 1 wherever this is on."
}

variable "overslash_env" {
  type        = string
  default     = ""
  description = "Deployment env marker (e.g. dev/prod) propagated as OVERSLASH_ENV. Used as the env half of the Vercel preview OAuth handoff defense-in-depth gate."
}

variable "vercel_preview_origin_regex" {
  type        = string
  default     = ""
  description = "Regex matching Vercel preview-deployment URLs allowed to OAuth-handoff back to themselves (dev only). Empty = feature off; production must leave empty."
}

variable "connection_return_url_hosts" {
  type        = string
  default     = ""
  description = "Comma-separated hostnames allowed as OAuth return_url redirect targets. Empty = feature disabled (Overslash falls back to JSON)."
}

variable "redis_host" {
  type    = string
  default = ""
}

variable "redis_port" {
  type    = string
  default = ""
}

variable "redis_iam_auth" {
  type        = bool
  default     = false
  description = "Set REDIS_AUTH=gcp-iam: authenticate to Memorystore with the service account's access token (IAM_AUTH)."
}

variable "redis_ca_cert_secret_id" {
  type        = string
  default     = ""
  description = "GSM secret ID holding the Memorystore server CA bundle, surfaced as REDIS_CA_CERT. Set = REDIS_URL is rediss:// and the server is verified against it."
}

variable "cloud_billing" {
  type    = bool
  default = false
}

variable "stripe_eur_lookup_key" {
  type    = string
  default = "overslash_seat_eur"
}

variable "stripe_usd_lookup_key" {
  type    = string
  default = "overslash_seat_usd"
}

variable "stripe_secret_key_secret_id" {
  type        = string
  default     = ""
  description = "GSM secret ID for the Stripe secret key. Only used when cloud_billing=true."
}

variable "stripe_webhook_secret_secret_id" {
  type        = string
  default     = ""
  description = "GSM secret ID for the Stripe webhook signing secret. Only used when cloud_billing=true."
}

variable "email_provider" {
  type        = string
  default     = ""
  description = "Transactional-email provider key. Currently only `resend` is recognised; empty (the default) keeps the API on the NoopMailer fallback. Setting this requires email_from + the email_api_key secret to be populated, otherwise the API refuses to boot."
}

variable "email_from" {
  type        = string
  default     = ""
  description = "From address used on every outbound transactional email (e.g. `no-reply@mail.overslash.com`). Must be a domain the configured provider is authorised to send for. Required when email_provider != \"\"."
}

variable "email_reply_to" {
  type        = string
  default     = ""
  description = "Optional Reply-To address. Empty leaves the provider's default (usually From)."
}

variable "ingress" {
  type        = string
  default     = "INGRESS_TRAFFIC_ALL"
  description = "Cloud Run ingress. INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER behind the GCLB: client-IP trust counts the LB's hops by position, which only holds if nothing can reach the service around the LB."
}

variable "trusted_proxy_hops" {
  type        = number
  default     = 0
  description = "OVERSLASH_TRUSTED_PROXY_HOPS: addresses, counting the socket peer, trusted by position when resolving the client IP. 1 on bare Cloud Run (the peer is Google's frontend, which appends the client); 2 behind the GCLB, which adds a Google egress hop."
}

variable "trusted_client_ip_header" {
  type        = string
  default     = ""
  description = "OVERSLASH_TRUSTED_CLIENT_IP_HEADER: a header the edge overwrites with the client address it saw (the GCLB's {client_ip_address}). Empty = none. Sound only with ingress restricted to that edge."
}

variable "trusted_proxy_cidrs" {
  type        = string
  default     = ""
  description = "OVERSLASH_TRUSTED_PROXIES: comma-separated CIDRs trusted wherever they appear in X-Forwarded-For (the GCLB address). Empty = none."
}

variable "enable_trusted_proxy_secret" {
  type        = bool
  default     = false
  description = "Mount OVERSLASH_TRUSTED_PROXY_SECRET from trusted_proxy_secret_secret_id. Turn on only after the secret holds a real value (>= 32 bytes) — the API refuses to boot otherwise."
}

variable "trusted_proxy_secret_secret_id" {
  type        = string
  default     = ""
  description = "GSM secret ID holding the value the dashboard's Vercel middleware stamps in x-overslash-proxy-secret."
}

variable "google_directory_sa_key_secret_id" {
  type        = string
  default     = ""
  description = "GSM secret ID holding the instance's Google Workspace Directory service-account JSON key. Feeds OVERSLASH_GOOGLE_DIRECTORY_SA_KEY; empty leaves the feature off."
}

variable "bi_db_password_secret_id" {
  type        = string
  default     = ""
  description = "GSM secret ID holding the `bi` Postgres role's password (modules/bi). Mounted as OVERSLASH_BI_DB_PASSWORD; the API creates the role at boot."
}

variable "email_api_key_secret_id" {
  type        = string
  default     = ""
  description = "GSM secret ID holding the provider API key (Resend `re_…`). Only consumed when email_provider != \"\"."
}

variable "rust_log" {
  type        = string
  default     = "info"
  description = "RUST_LOG value passed to the API container. Override per-env (e.g. `debug` for dev)."
}

variable "enable_metrics_sidecar" {
  type        = bool
  default     = true
  description = "Run an OTel collector sidecar that scrapes /internal/metrics and ships to Google Managed Prometheus. Required for the Prometheus-backed dashboards and alerts."
}

variable "read_oauth_credentials_from_env" {
  type        = bool
  default     = false
  description = "Set OVERSLASH_DANGER_READ_AUTH_SECRET_FROM_ENVVARS=1, enabling the tier-4 env-var fallback in the OAuth credential cascade (OAUTH_{PROVIDER}_* picked up from Cloud Run env). Supplies the instance-wide clients of oauth_service_providers; orgs/users override via tiers 1-3."
}

variable "enable_shortener_client" {
  type        = bool
  default     = false
  description = "Inject OVERSLA_SH_BASE_URL + OVERSLA_SH_API_KEY so the API can mint short links via the oversla.sh service."
}

variable "oversla_sh_base_url" {
  type        = string
  default     = ""
  description = "Public base URL of the oversla.sh shortener (e.g. https://oversla.sh). Only used when enable_shortener_client=true."
}

variable "shortener_api_key_secret_id" {
  type        = string
  default     = ""
  description = "GSM secret ID holding the shortener API key. Only consumed when enable_shortener_client=true."
}

# --- Platform credential rung (see DECISIONS D39) ---
#
# A platform-hosted gateway can't ask every org to store its key. These three
# together fill one org-source credential slot from platform config when the
# org's vault has no secret of that name AND the request is actually landing on
# `platform_gateway_host` — an org that stores its own key, or points its
# instances at its own deployment, is unaffected. All three must be non-empty
# for the rung to exist at all.

variable "platform_gateway_secret_name" {
  type        = string
  default     = ""
  description = "Vault secret name this rung fills — `overfwd_gateway_key` for the `email` template's gateway scheme. Feeds OVERSLASH_PLATFORM_GATEWAY_SECRET_NAME."
}

variable "platform_gateway_host" {
  type        = string
  default     = ""
  description = "Host the platform key may be sent to (e.g. `mailbox.overslash.com`). Feeds OVERSLASH_PLATFORM_GATEWAY_HOST. The key is never injected on a request to any other host."
}

variable "platform_gateway_key_secret_id" {
  type        = string
  default     = ""
  description = "GSM secret ID holding the gateway key — the same secret the overfwd service reads as OVERFWD_API_KEY. Feeds OVERSLASH_PLATFORM_GATEWAY_KEY."
}

# Further platform credentials, one per platform-hosted MCP gateway
# (hosted-runtimes.md, Phase 0), keyed by hosted runtime. Each becomes the
# `OVERSLASH_PLATFORM_GATEWAY_<KEY>_{SECRET_NAME,HOST,KEY}` triple and, like
# the overfwd one above, is only ever sent to its own `host`.
variable "platform_gateways" {
  type = map(object({
    secret_name   = string
    host          = string
    key_secret_id = string
    # `https://<host>` when the gateway sits behind Cloud Run IAM: the API
    # then sends a Google-signed ID token for it as X-Serverless-Authorization.
    # "" = no token (IAM off on that gateway).
    iam_audience = optional(string, "")
  }))
  default     = {}
  description = "Hosted runtime key → platform credential (vault secret name it fills, the one host it may go to, GSM secret ID of the value, Cloud Run IAM audience or \"\")."
}

# Deployment-supplied service-template variables (D44). Each entry becomes
# `OVERSLASH_TEMPLATE_VAR_<KEY>`, which a shipped or org-authored template
# references as `${<KEY>}`. The prefix is the security boundary: a template can
# only ever name a variable an operator put here, never DATABASE_URL or a key.
#
# These are readable by any tenant who can author a template (they need only
# reference the variable and read the resolved definition back), so this map is
# for non-secret deployment facts — hostnames, base URLs. Never a credential.
variable "template_vars" {
  type        = map(string)
  default     = {}
  description = "Service-template variables, keyed WITHOUT the OVERSLASH_TEMPLATE_VAR_ prefix (e.g. `MAILBOX_HOST`). Non-secret only — tenants can read these."
}

variable "metrics_sidecar_image" {
  type        = string
  default     = "otel/opentelemetry-collector-contrib:0.167.0"
  description = "OTel collector image. Pinned to a specific tag to avoid silent breakage on `:latest`."
}

variable "container_port" {
  type        = number
  default     = 8080
  description = "Port the API container listens on. The OTel sidecar scrapes localhost:<this>/internal/metrics."
}

locals {
  env_vars = merge(
    {
      APPROVAL_EXPIRY_SECS = "1800"
      # D56 rollout pin. The app defaults to 30s, but the inline call path was
      # previously unbounded in code and bounded only by `request_timeout_seconds`
      # below — so anything currently taking 30-120s would start failing the
      # moment this deploys. Pinned at the ceiling to keep deployed behaviour
      # identical while new and self-hosted deploys get the safe default.
      #
      # Remove this line once `duration_ms` percentiles on `action.executed`
      # audit rows show nothing legitimate living above 30s; slow actions
      # should carry `x-overslash-timeout_ms` in their template by then.
      CALL_TIMEOUT_MS           = "110000"
      CLOUD_SQL_CONNECTION_NAME = var.cloud_sql_connection_name
      DASHBOARD_ORIGIN          = var.dashboard_origin
      MCP_EXTRA_ORIGINS         = var.mcp_extra_origins
      DASHBOARD_URL             = var.dashboard_url
      DB_NAME                   = var.db_name
      DB_USER                   = var.db_user
      HOST                      = "0.0.0.0"
      # Structured JSON logs so `make logs` can surface message/span fields
      # via `jsonPayload.*` instead of falling back to ANSI-coded textPayload.
      LOG_FORMAT   = "json"
      RUST_LOG     = var.rust_log
      SERVICES_DIR = "/app/services"
      # Passwordless email magic-link login. Default-on in the app; set
      # explicitly here so each env's state is visible in the plan. Disabling
      # requires a falsey value ("0"); "1" keeps it on.
      MAGIC_LINK_ENABLED = var.enable_magic_link ? "1" : "0"

      # How fresh an IdP sign-in must be for an admin-class change (CASA
      # 3.3.1 / 2.4.1). The app defaults to the same 1 h; rendered so the
      # window is citable from the plan.
      ADMIN_STEP_UP_MAX_AGE_SECS = tostring(var.admin_step_up_max_age_secs)
      # Providers whose callback time counts when the ID token carries no
      # auth_time. GitHub only: it is not OIDC.
      ADMIN_STEP_UP_CALLBACK_TIME_PROVIDERS = var.admin_step_up_callback_time_providers

      # Async (non-blocking) action calls. Rendered unconditionally, like
      # MAGIC_LINK_ENABLED, so each env's state is visible in the plan.
      # Off means `execution: "async"` is rejected and no worker is spawned.
      ASYNC_EXECUTION_ENABLED = var.enable_async_execution ? "1" : "0"

      SECRETS_ENCRYPTION_KEY_ACTIVE_ID = tostring(var.encryption_key_active_id)
    },
    var.dashboard_url != "/" ? { PUBLIC_URL = var.dashboard_url } : {},
    var.enable_dev_auth ? { DEV_AUTH = "1" } : {},
    var.enable_live_map ? { OVERSLASH_LIVE_MAP = "1" } : {},
    # The CA is what makes this a TLS endpoint: the API refuses a CA paired
    # with a plaintext URL, so the scheme follows it (CASA 6.7.1).
    var.redis_host != "" ? {
      REDIS_URL = "${var.redis_ca_cert_secret_id != "" ? "rediss" : "redis"}://${var.redis_host}:${var.redis_port}"
    } : {},
    var.redis_host != "" && var.redis_iam_auth ? { REDIS_AUTH = "gcp-iam" } : {},
    var.cloud_billing ? {
      CLOUD_BILLING         = "true"
      STRIPE_EUR_LOOKUP_KEY = var.stripe_eur_lookup_key
      STRIPE_USD_LOOKUP_KEY = var.stripe_usd_lookup_key
    } : {},
    var.email_provider != "" ? merge(
      { EMAIL_PROVIDER = var.email_provider },
      # Guarded like email_reply_to below. EMAIL_FROM is required whenever a
      # provider is set, and an empty one is caught at boot — but shipping
      # EMAIL_FROM="" makes that a crashlooping revision rather than something
      # visible in the plan.
      var.email_from != "" ? { EMAIL_FROM = var.email_from } : {},
      var.email_reply_to != "" ? { EMAIL_REPLY_TO = var.email_reply_to } : {},
    ) : {},
    var.app_host_suffix != "" ? { APP_HOST_SUFFIX = var.app_host_suffix } : {},
    var.api_host_suffix != "" ? { API_HOST_SUFFIX = var.api_host_suffix } : {},
    var.session_cookie_domain != "" ? { SESSION_COOKIE_DOMAIN = var.session_cookie_domain } : {},
    var.overslash_env != "" ? { OVERSLASH_ENV = var.overslash_env } : {},
    var.vercel_preview_origin_regex != "" ? { PREVIEW_ORIGIN_ALLOWLIST = var.vercel_preview_origin_regex } : {},
    var.connection_return_url_hosts != "" ? { OVERSLASH_CONNECTION_RETURN_URL_HOSTS = var.connection_return_url_hosts } : {},
    var.read_oauth_credentials_from_env ? { OVERSLASH_DANGER_READ_AUTH_SECRET_FROM_ENVVARS = "1" } : {},
    var.enable_shortener_client && var.oversla_sh_base_url != "" ? { OVERSLA_SH_BASE_URL = var.oversla_sh_base_url } : {},
    var.platform_gateway_secret_name != "" && var.platform_gateway_host != "" && var.platform_gateway_key_secret_id != "" ? {
      OVERSLASH_PLATFORM_GATEWAY_SECRET_NAME = var.platform_gateway_secret_name
      OVERSLASH_PLATFORM_GATEWAY_HOST        = var.platform_gateway_host
    } : {},
    { for k, g in var.platform_gateways : "OVERSLASH_PLATFORM_GATEWAY_${upper(k)}_SECRET_NAME" => g.secret_name },
    { for k, g in var.platform_gateways : "OVERSLASH_PLATFORM_GATEWAY_${upper(k)}_HOST" => g.host },
    # The shipped template each key serves (`platform_gate`): only that
    # template, or a layer derived from it, may carry the key.
    { for k, g in var.platform_gateways : "OVERSLASH_PLATFORM_GATEWAY_${upper(k)}_TEMPLATE" => k },
    # Cloud Run IAM on that gateway: the audience of the ID token to send.
    { for k, g in var.platform_gateways : "OVERSLASH_PLATFORM_GATEWAY_${upper(k)}_IAM_AUDIENCE" => g.iam_audience if g.iam_audience != "" },
    { for k, v in var.template_vars : "OVERSLASH_TEMPLATE_VAR_${k}" => v if v != "" },
    var.trusted_proxy_hops > 0 ? { OVERSLASH_TRUSTED_PROXY_HOPS = tostring(var.trusted_proxy_hops) } : {},
    var.trusted_proxy_cidrs != "" ? { OVERSLASH_TRUSTED_PROXIES = var.trusted_proxy_cidrs } : {},
    var.trusted_client_ip_header != "" ? { OVERSLASH_TRUSTED_CLIENT_IP_HEADER = var.trusted_client_ip_header } : {},
  )

  env_secrets = merge(
    var.bi_db_password_secret_id != "" ? { OVERSLASH_BI_DB_PASSWORD = var.bi_db_password_secret_id } : {},
    var.google_directory_sa_key_secret_id != "" ? {
      OVERSLASH_GOOGLE_DIRECTORY_SA_KEY = var.google_directory_sa_key_secret_id
    } : {},
    {
      DB_PASSWORD            = var.db_password_secret_id
      SECRETS_ENCRYPTION_KEY = var.encryption_key_secret_id
      SIGNING_KEY            = var.signing_key_secret_id
    },
    { for p, s in var.oauth_service_client_secret_ids : "OAUTH_${upper(p)}_CLIENT_ID" => s.client_id },
    { for p, s in var.oauth_service_client_secret_ids : "OAUTH_${upper(p)}_CLIENT_SECRET" => s.client_secret },
    var.oauth_client_id_secret_id != "" ? {
      GOOGLE_AUTH_CLIENT_ID     = var.oauth_client_id_secret_id
      GOOGLE_AUTH_CLIENT_SECRET = var.oauth_client_secret_secret_id
    } : {},
    var.github_auth_client_id_secret_id != "" ? {
      GITHUB_AUTH_CLIENT_ID     = var.github_auth_client_id_secret_id
      GITHUB_AUTH_CLIENT_SECRET = var.github_auth_client_secret_secret_id
    } : {},
    var.cloud_billing && var.stripe_secret_key_secret_id != "" ? {
      STRIPE_SECRET_KEY     = var.stripe_secret_key_secret_id
      STRIPE_WEBHOOK_SECRET = var.stripe_webhook_secret_secret_id
    } : {},
    var.email_provider != "" && var.email_api_key_secret_id != "" ? {
      EMAIL_API_KEY = var.email_api_key_secret_id
    } : {},
    var.enable_shortener_client && var.shortener_api_key_secret_id != "" ? {
      OVERSLA_SH_API_KEY = var.shortener_api_key_secret_id
    } : {},
    var.platform_gateway_secret_name != "" && var.platform_gateway_host != "" && var.platform_gateway_key_secret_id != "" ? {
      OVERSLASH_PLATFORM_GATEWAY_KEY = var.platform_gateway_key_secret_id
    } : {},
    { for k, g in var.platform_gateways : "OVERSLASH_PLATFORM_GATEWAY_${upper(k)}_KEY" => g.key_secret_id },
    var.enable_trusted_proxy_secret && var.trusted_proxy_secret_secret_id != "" ? {
      OVERSLASH_TRUSTED_PROXY_SECRET = var.trusted_proxy_secret_secret_id
    } : {},
    var.redis_host != "" && var.redis_ca_cert_secret_id != "" ? { REDIS_CA_CERT = var.redis_ca_cert_secret_id } : {},
    var.encryption_key_previous_version != "" ? { SECRETS_ENCRYPTION_KEY_PREVIOUS = var.encryption_key_secret_id } : {},
  )

  # Every other secret follows `latest`, so a rotation is a new version and a
  # revision roll. The master key is the exception: the keyring needs the key,
  # its id and the previous key to change together, in one revision.
  env_secret_versions = {
    SECRETS_ENCRYPTION_KEY          = var.encryption_key_version
    SECRETS_ENCRYPTION_KEY_PREVIOUS = var.encryption_key_previous_version
  }
}

# OTel collector config — generated from a template, stored in Secret Manager,
# mounted as a file in the sidecar container. Only created when the sidecar is
# enabled; otherwise nothing in this module touches Secret Manager.
resource "google_secret_manager_secret" "otel_config" {
  count     = var.enable_metrics_sidecar ? 1 : 0
  project   = var.project_id
  secret_id = "${var.base_prefix}-otel-collector-config"

  # A rendered config file with no credential in it. Secret Manager is only how
  # it reaches the sidecar as a file.
  labels = { rotation-class = "exempt" }

  replication {
    auto {}
  }
}

resource "google_secret_manager_secret_version" "otel_config" {
  count  = var.enable_metrics_sidecar ? 1 : 0
  secret = google_secret_manager_secret.otel_config[0].id

  secret_data = templatefile("${path.module}/otel-collector-config.yaml.tftpl", {
    project_id = var.project_id
    region     = var.region
  })
}

# No grant of its own: the name puts it under the API's `<base_prefix>-*`
# secret rule (modules/secret-manager).

resource "google_cloud_run_v2_service" "api" {
  name                 = "${var.base_prefix}-api"
  location             = var.region
  project              = var.project_id
  ingress              = var.ingress
  invoker_iam_disabled = true

  template {
    service_account = var.service_account_email
    timeout         = "${var.request_timeout_seconds}s"

    scaling {
      min_instance_count = var.min_instances
      max_instance_count = var.max_instances
    }

    # VPC access only when using private networking
    dynamic "vpc_access" {
      for_each = var.use_private_vpc ? [1] : []
      content {
        connector = var.vpc_connector_id
        egress    = "PRIVATE_RANGES_ONLY"
      }
    }

    # OTel sidecar config — mounted into the sidecar at /etc/otelcol.
    dynamic "volumes" {
      for_each = var.enable_metrics_sidecar ? [1] : []
      content {
        name = "otel-config"
        secret {
          secret = google_secret_manager_secret.otel_config[0].secret_id
          items {
            version = "latest"
            path    = "config.yaml"
          }
        }
      }
    }

    # Cloud SQL Auth Proxy (works for both public and private IP modes)
    volumes {
      name = "cloudsql"
      cloud_sql_instance {
        instances = [var.cloud_sql_connection_name]
      }
    }

    # API container. Wrapped in a `dynamic` (always one element) so it lives
    # in the same kind of block as the optional OTel sidecar below. Mixing a
    # static `containers` block with a dynamic one would put both into the
    # same list but in an order Terraform's docs don't guarantee — and the
    # `lifecycle.ignore_changes` rule below references `containers[0]` by
    # index. With both blocks dynamic, source order is the merge order, so
    # the API container is unambiguously at index 0.
    dynamic "containers" {
      for_each = [1]
      content {
        name  = "api"
        image = var.image

        ports {
          container_port = var.container_port
        }

        resources {
          limits = {
            cpu    = var.cpu
            memory = var.memory
          }
          startup_cpu_boost = true

          # Stated explicitly even though it is already the effective value.
          # The provider only defaults `cpu_idle` to true when the `resources`
          # block is ABSENT; because this block exists, an omitted `cpu_idle`
          # is sent as false (hashicorp/terraform-provider-google#17246). So
          # this API has always had always-allocated CPU — which is why it
          # sits at 512Mi/1Gi, while the shortener and overfwd modules opt
          # INTO throttling with `cpu_idle = true` and thereby earn the 256Mi
          # floor.
          #
          # Pinning it matters now that the async execution worker depends on
          # CPU between requests: a provider major bump that "fixed" the
          # default would silently throttle every background job. Note this
          # keeps the instance's CPU, not the instance — Cloud Run still
          # scales in on request load, which is why async work lives in a
          # leased DB row rather than a detached task.
          cpu_idle = false
        }

        dynamic "env" {
          for_each = local.env_vars
          content {
            name  = env.key
            value = env.value
          }
        }

        dynamic "env" {
          for_each = local.env_secrets
          content {
            name = env.key
            value_source {
              secret_key_ref {
                secret  = env.value
                version = lookup(local.env_secret_versions, env.key, "latest")
              }
            }
          }
        }

        volume_mounts {
          name       = "cloudsql"
          mount_path = "/cloudsql"
        }

        # `/livez`, not `/health`: the probes ask only "is the process up",
        # never "are its dependencies up". `/health` checks Postgres and 503s
        # when it is down, and a liveness probe on it killed every instance
        # within ~90s of a Cloud SQL stop (dev, nightly) — a replacement then
        # cannot boot either, so the probe turned a DB outage into an API one.
        # TCP is not an option for liveness: Cloud Run rejects it with a 400.
        # The startup probe loses nothing: the listener binds only after
        # `create_app` has connected, migrated and preflighted.
        # Dependency health is the uptime check's job (modules/monitoring).
        #
        # The running image must already serve `/livez` when this is applied.
        # On an older image the startup probe fails the new revision and
        # traffic stays on the previous one, so a wrong order fails the apply.
        startup_probe {
          http_get {
            path = "/livez"
            port = var.container_port
          }
          initial_delay_seconds = 5
          period_seconds        = 5
          failure_threshold     = 10
        }

        liveness_probe {
          http_get {
            path = "/livez"
            port = var.container_port
          }
          # Above the 1s default, so a busy instance is not restarted for a
          # slow answer. Only a process that stops answering should fail this.
          timeout_seconds   = 5
          period_seconds    = 30
          failure_threshold = 3
        }
      }
    }

    # OTel collector sidecar — scrapes /internal/metrics on loopback and
    # exports to Google Managed Prometheus. `depends_on` keeps Cloud Run from
    # marking the revision ready before the API container is up, which would
    # otherwise produce flaky scrape errors during cold starts.
    dynamic "containers" {
      for_each = var.enable_metrics_sidecar ? [1] : []
      content {
        name       = "otel-collector"
        image      = var.metrics_sidecar_image
        args       = ["--config=/etc/otelcol/config.yaml"]
        depends_on = ["api"]

        env {
          name  = "METRICS_PORT"
          value = tostring(var.container_port)
        }

        resources {
          limits = {
            cpu    = "250m"
            memory = "128Mi"
          }
          startup_cpu_boost = true
        }

        volume_mounts {
          name       = "otel-config"
          mount_path = "/etc/otelcol"
        }
      }
    }
  }

  traffic {
    type    = "TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST"
    percent = 100
  }

  lifecycle {
    ignore_changes = [
      template[0].containers[0].image,
      client,
      client_version,
    ]
  }
}

# Public via `invoker_iam_disabled` on the service rather than an `allUsers`
# invoker binding, which the overspiral.com org's domain-restricted sharing
# policy (iam.allowedPolicyMemberDomains) rejects. `removed` forgets the old
# binding without deleting it, so the service never flips to IAM-gated
# mid-apply; drop the leftover binding by hand afterwards.
removed {
  from = google_cloud_run_v2_service_iam_member.public

  lifecycle {
    destroy = false
  }
}

resource "google_cloud_run_domain_mapping" "domain" {
  count    = var.domain != "" ? 1 : 0
  location = var.region
  name     = var.domain
  project  = var.project_id

  metadata {
    namespace = var.project_id
  }

  spec {
    route_name = google_cloud_run_v2_service.api.name
  }
}

# 1-1 domain mappings for per-org API subdomains in the no-LB dev path.
# When the global API LB is enabled (`module.api_lb`), leave
# `extra_api_domain_mappings = []` so requests flow through the LB +
# wildcard cert. When disabled, each entry here gets its own DNS-validated
# Cloud Run domain mapping. Cloud Run's per-project mapping cap is the
# practical ceiling here — keep the list short.
resource "google_cloud_run_domain_mapping" "extra" {
  for_each = toset(var.extra_api_domain_mappings)
  location = var.region
  name     = each.value
  project  = var.project_id

  metadata {
    namespace = var.project_id
  }

  spec {
    route_name = google_cloud_run_v2_service.api.name
  }
}

output "service_url" {
  value = google_cloud_run_v2_service.api.uri
}

output "service_name" {
  value = google_cloud_run_v2_service.api.name
}
