# Overslash — Tech Debt

Known workarounds and deferred improvements.

---

## ring is still linked, only unused

The workspace pins aws-lc-rs as the rustls provider (hybrid `X25519MLKEM768`
first; `overslash-tls`), but `ring` is still compiled in: hf-hub 0.5 (via
fastembed) depends on `ureq` with default features, and ureq's default
`rustls` feature turns on `rustls/ring` so it has a fallback provider. ureq
only falls back to ring when no process default is installed, and every binary
installs one before any client exists (and refuses to boot if the default in
force is not post-quantum-first), so ring is never used for a handshake.
Removing it needs hf-hub to depend on `ureq` with `default-features = false`
(`rustls-no-provider`), or a fastembed release on hf-hub 1.x that does.
ort's build script also uses ureq+ring to download ONNX Runtime at build time;
that is build-only and carries no secrets.

Inbound is the other residue: the API load balancer (`infra/modules/api-lb`)
negotiates `X25519MLKEM768` with TLS 1.3 clients, but its
`ssl_min_tls_version` is still `TLS_1_2`, and a TLS 1.2 client gets classical
X25519 only. Raising it to `TLS_1_3` waits on checking which callers still
speak 1.2.

---

## Langfuse carries two API generations in one template

`services/langfuse.yaml` models both Langfuse read surfaces side by side: the
v4 one that Langfuse Cloud and self-hosted v4 serve (`list_observations`,
`get_metrics`, `list_scores`, `list_experiments`), and the v3 (legacy) one that
self-hosted v3.x serves (`list_traces_legacy`, `list_observations_legacy`,
`get_metrics_legacy`, `list_scores_legacy`, `list_dataset_runs_legacy`, …).
A v3 server gates the v4 reads, so they answer 501/404 there. A v4 server in
its default `events_only` write mode 404s the legacy reads, and Cloud removed
them on 2026-11-16. Neither half works everywhere.

The workaround is description routing plus a key suffix: each action names its
counterpart on the other generation, and the legacy ones carry `_legacy` and a
fixed marker that `tests/langfuse_legacy.rs` enforces. It works, but an agent
on either generation sees roughly a third of the actions as dead weight,
discovery ranks both halves for the same query, and nothing stops it trying
the wrong one first. It learns from the 501 or the `events_only` 404.

**A more principled approach: template families with versions.** Let a
template declare a family and a version — `langfuse:v3` (legacy surface),
`langfuse:v4`, with `langfuse:latest` an alias — and let an instance pin one.
Shared actions (prompts, datasets, the score and trace writes, the credential
probe) would live once in the family and be inherited per version, so the
duplication that ruled out a separate template goes away. An instance's pin
would decide which actions it exposes, and a version bump becomes an explicit
instance edit instead of an agent discovering a 404. Open questions: how pins
interact with the layered org/user templates (`service_layer`), whether
`latest` may move under a live instance, and how a probe could suggest the
right version at create time (for example, try `/api/public/v2/observations`
and fall back on 501).

When that exists, split this template along the seam already drawn in its
header comment and delete the legacy marker test.

---

## SDK pins esbuild past tsup's declared range via an npm `override`

`sdk/package.json` carries `overrides: { "esbuild": "^0.28.1" }`. It exists to
clear GHSA-g7r4-m6w7-qqqr (path traversal in esbuild's own dev server on
Windows, fixed in 0.28.1): `vite` already accepts `^0.27.0 || ^0.28.0`, but
`tsup` — 8.5.1, the latest — still declares `esbuild: "^0.27.0"`, so nothing in
the tree can resolve the patched version on its own.

We are not actually exposed. The advisory is specific to `esbuild --servedir`
on Windows; we only use esbuild through tsup's build pipeline and vite's
transform, on Linux and macOS. The override is there to keep the alert list at
zero rather than to fix a reachable bug, and it forces tsup onto a major it has
not declared support for — `npm run build`, `npm run check` and the 133-test
suite all pass on 0.28.2, but that is verification, not a guarantee from
upstream.

`esbuild` is the only key in the block, deliberately. `nanoid` needed a patch
in the same sweep (GHSA-2v37-7h3g-55p8), but its requester `postcss` already
declares `^3.3.16`, so an ordinary resolve picks up 3.3.19 and an override
there would have been dead weight. Nothing else rides on this block, so
removing it when tsup catches up is safe.

Drop the override once tsup widens its range to `^0.28.0`
(evanw/esbuild bumps land in tsup within a release or two, historically). If a
future esbuild minor breaks the tsup build before then, pin the override to the
last working `0.28.x` rather than removing it, or the alert comes back.

---

## CI seeds ort-sys binaries from a release asset (cdn.pyke.io outage)

Since 2026-07-03, `cdn.pyke.io` answers HTTP 403 (Cloudflare bot challenge) to non-browser clients, so any CI job compiling `ort-sys` 2.0.0-rc.12 (pulled in via `fastembed` for semantic search) from a cold cache fails at the build script's binary download. Workaround: `.github/actions/seed-ort-cache` pre-populates `~/.cache/ort.pyke.io` in the `lint`, `coverage`, and `e2e` jobs from the `ort-sys-cache-ms-1.24.2` release asset (the build script's own hash-verified extraction, re-hosted), which makes the build script skip the download entirely. Remove the action and the release once the CDN is reliable again, and refresh the asset + dist hash whenever `ort-sys` is bumped (`build/download/dist.txt` in the crate lists the current hashes). `release.yml` is not covered — it builds non-Linux targets too and needs per-target assets if the outage persists into a release.

---

## Display-param resolver GETs: query-param credentials and the SSRF guard

`services::param_resolver::resolve_display_params` fires an authenticated GET
per `x-overslash-resolve` declaration so approvals can name an object instead
of its id. Three gaps remain in how those GETs are made
(`routes/actions/resolve.rs`, at the `resolver_headers` construction):

1. **`in: query` credentials do not reach them.** Header-injected credentials
   now do: OAuth arrives pre-materialized as `auth_header`, and secret-backed
   apiKey schemes (Metabase's `x-api-key`) go through the same
   `resolve_credential_values` + `inject_secrets` the executor runs. But
   `inject_secrets` appends query-param credentials to the request URL, and
   the resolver builds its own URL *inside* `resolve_display_params` — so the
   injection lands on a throwaway URL and is discarded. No shipped template
   pairs a query-param credential with a resolver; the day one does, the
   resolver URL has to be built before injection rather than inside the
   resolver. Symptom if it happens: the provider 401s, resolution silently
   fails, and the disclosure shows the raw id — never an error.

2. **They bypass the SSRF guard.** Resolver GETs go out on
   `state.http_client` directly, while the executor's own call goes through
   `services::ssrf_guard`. Same host either way (the resolver reuses the
   action's resolved base), so this is not a new reachable target — but it is
   an un-guarded egress on an operator-supplied URL, and it predates any
   particular template.

3. **Their responses are not credential-scrubbed.** D127 scrubs injected
   values out of execution responses, but a resolver GET's body is read by
   `param_resolver` directly. An upstream that echoes the credential into the
   field a resolver picks (an error object rendered as the display value)
   would put it into the approval's disclosure, which approvers read. Low
   likelihood, since a resolver keeps one field from a 2xx, but the fix is
   cheap: build a `CredentialScrubber` from the same values and run it over
   the body before extraction.

All three are unchanged by the D64 cache: a hit skips the GET entirely, and a miss
makes exactly the same request it always did.

---

## Custom-OIDC login endpoints are not SSRF-checked before they are stored or dialed

`oidc_discovery::discover` runs every hop of the *discovery-document fetch* through
`ssrf_guard`, but it does not re-check the endpoint URLs the document hands back.
`routes/org_idp_configs.rs::create_idp_config` stores `authorization_endpoint`,
`token_endpoint` and `userinfo_endpoint` verbatim via `oauth_provider::create_custom`,
and the login flow later dials `token_endpoint` (`services/oauth.rs::exchange_code`) and
`userinfo_endpoint` (`routes/auth/userinfo.rs::fetch_oidc_userinfo`,
`services/oauth.rs::fetch_account_profile`) on the shared `state.http_client` — which has
reqwest's default redirect policy, no IP pin and no guard. So an **org admin** (the
endpoint is behind `AdminAcl`) can configure an IdP whose discovery document names an
internal host, and Overslash will dial it during that org's logins.

Severity is bounded by who can reach it: a privileged, authenticated, same-org actor
configuring their own org's sign-in, not an anonymous caller or a cross-tenant one, and
the deny-list the *guarded* paths enforce does not apply here. It is a genuine residual
all the same, and it is called out in the CASA SSRF scoping memo
([docs/compliance/casa/ssrf-scoping-memo.md](docs/compliance/casa/ssrf-scoping-memo.md))
as the one path the memo's controls do not cover.

The fix is the shape the MCP OAuth upstream path already uses: `routes/oauth_upstream.rs`
string-checks each advertised endpoint with `outbound_tls::check_url_resolving` before it
registers a client or mints a flow, and dials on a pinned client. The login-IdP path
should do the same — validate the three extracted endpoints in `create_idp_config` before
persisting, and route the token/userinfo dials through an SSRF-safe client — closing it
the way discovery itself was closed. Tracked here rather than fixed in the docs PR that
surfaced it.

---

## Streamed responses bypass the D127 credential scrub

D127 replaces every injected credential with `[REDACTED]` in *buffered*
upstream responses. Two paths pipe upstream bytes to the caller without
buffering, so nothing scrubs them:

- **Inline `prefer_stream`**: `routes/actions/call_stream.rs` →
  `deferred_download::stream_through`.
- **Download redemption that re-dials the upstream**: `GET /v1/downloads/{token}`
  (`routes/downloads.rs`) re-injects the credential via `open_upstream` and
  streams the reply. Tokens served from a stored D61 result are fine, because
  those bytes were scrubbed before they were stored.

An upstream that echoes the credential (`"invalid key sk-…"`, a 400 repeating
`?api_key=`) therefore hands it to whoever reads the stream: the agent, or any
holder of the capability URL. Audit capture is not affected, because D18 never
captures a streamed body. `prefer_stream` is caller-chosen, so an agent that
knows an upstream echoes its key can opt out of the scrub on purpose. Until
this is fixed, D127 protects against accidental echoes, not deliberate ones,
and must not be cited as a complete control (CASA).

This predates D127: streaming never scrubbed anything. D127 closed the
buffered path and left this one documented as out of scope.

**Fix, in two steps.**
1. **Error statuses (≥ 400).** On both paths, buffer the body up to
   `max_response_body_bytes`, scrub it, and send it. Echoes live almost
   entirely in error bodies, and those are small, so this closes the realistic
   case at almost no cost. Bodies over the cap can be cut off with an error
   rather than streamed raw.
2. **Success streams.** Scrub in flight: hold back the last
   `longest_needle − 1` bytes of each chunk, so a value split across a chunk
   boundary still matches. Downloads need the scrubber built from the values
   `open_upstream` resolves.

---

## Resolver cache: Valkey holds PII, in a keyspace shared with the shortener

`services::resolve_cache` (D64) writes resolved display names — people's names,
phone numbers, email addresses, Drive file titles — to Valkey when `REDIS_URL`
is set. The values are encrypted with the existing keyring, so what lands in
the store is ciphertext, and the key hashes everything except the org id.

Auth and TLS are on (CASA 6.7.1). `infra/modules/memorystore` is now
Memorystore for Valkey with IAM auth and `SERVER_AUTHENTICATION`; both clients
connect `rediss://` with a short-lived access token and a pinned CA from Secret
Manager ([memorystore-valkey.md](docs/runbooks/memorystore-valkey.md)).

What remains: `infra/main.tf` still points both the API's `REDIS_URL` and
`oversla-sh`'s `VALKEY_URL` at the same `module.memorystore[0]`, and both
services run as the same service account, so the public URL shortener holds an
identity that reads the API's keyspace. IAM auth only knows user `default`, so
splitting them needs either a second instance (with a second service account
for the shortener) or Memorystore's token-auth ACL users, which are Preview.

---

## `crates/overslash-api/src/lib.rs` sits exactly on the 1000-line gate

`scripts/check-line-counts.sh` fails any file under `crates/*/src` over 1000
lines, and `lib.rs` is now at 1000 exactly. Two consecutive PRs (D63's icons,
D64's resolver cache) have each had to shave their own comments to fit, which
means the file is being kept under the limit by prose golf rather than by
structure, and **the next change to it will fail CI**.

The seam is already visible: `AppState`, `TestResources`, `TestResourceResolver`
and the ~8 near-identical per-request accessors (`db`, `auth_code_store`,
`rate_limit_cache`, `free_unlimited_cache`, `rate_limiter`, `event_bus`,
`resolve_cache`, …) are one cohesive ~150-line block with a single job —
swapping process-wide resources for per-test ones — and would move to a
`state.rs` module without touching anything else. Deliberately not done inside
the D64 PR: it is a refactor of code that PR does not otherwise own, and it
would conflict with anything else in flight against `lib.rs`.

Also open, and cheaper: the cache has no single-flight, so N concurrent
identical misses still make N upstream calls. That is exactly the pre-D64
behaviour — the herd is now cross-replica but no larger — so it is a
missed optimisation, not a regression.

---

## Domain admission does not verify Google's `hd` claim, and two domain lists coexist

Migration 092 added org-wide domain admission for managed sign-in
(`orgs.managed_signin_allowed_domains`, consulted when
`require_invite_admission = false`). Two follow-ups:

1. **`hd` not honored.** Domain match splits the verified email on `@`
   (case-insensitive) in `provision_org_subdomain`
   (`crates/overslash-api/src/routes/auth.rs`). It does NOT consult Google's
   `hd`/hosted-domain claim — `OidcUserInfo` doesn't even parse it. A user
   with a personal Gmail whose *address* ends in an allowlisted domain (e.g.
   a `@reveni.io` alias not backed by Workspace) would match. Trust boundary:
   the verified-email domain, not cryptographic Workspace membership. To
   tighten, parse `hd` from the Google userinfo/ID token and require
   `hd == domain` on the managed path.

2. **Two allowlists.** The legacy per-org-IdP path still uses
   `org_idp_configs.allowed_email_domains` (per provider); the managed path
   uses the new org-wide list. The unwired cross-tenant primitive
   `OrgIdpConfigRepo::find_by_email_domain` /
   `find_idp_configs_by_email_domain`
   (`crates/overslash-db/src/repos/org_idp_config.rs`,
   `scopes/system_idp_config.rs`) only sees the per-provider list, so it is
   NOT a router for managed-signin domain admission. If we ever build generic
   domain→org routing, decide whether it should union both lists (or migrate
   the per-provider list onto `orgs`).

---

## `serde_yaml` is deprecated upstream

`overslash-core` uses `serde_yaml = "0.9"` for the registry loader and the template validator's YAML entry point. The crate was archived by dtolnay in 2024 and is no longer receiving updates. Current behavior is stable and well-tested, but we should migrate to `saphyr` / `yaml-rust2` eventually. The validator's duplicate-action-key detection parses a serde_yaml error string to extract the offending key — a drop-in replacement will need to re-derive that from whatever API the replacement exposes (probably easier, since `yaml-rust2`'s event API surfaces every key emission directly).

Scoped feature gate (`overslash-core/yaml`) already isolates the dependency so swapping it out shouldn't touch the rest of the crate.

---

## Dashboard: Identity Providers have no edit UI

The Org Settings → Identity Providers table only exposes toggle (enable/disable) and delete actions. The backend `PUT /v1/org-idp-configs/{id}` fully supports updating client_id/secret and flipping between dedicated credentials and `use_org_credentials` mode (see `CredentialsUpdate` in `crates/overslash-db/src/repos/org_idp_config.rs`), but the dashboard currently has no Edit action on existing rows — admins must delete and recreate. Add a full edit flow when we touch this page next.

---

## IdP env-var naming differs from service-OAuth env-var naming

IdP credentials fall back to `GOOGLE_AUTH_CLIENT_ID` / `GITHUB_AUTH_CLIENT_ID` (see `crates/overslash-api/src/config.rs` `env_auth_credentials`), while service OAuth (tier 3 of the SPEC §7 cascade) falls back to `OAUTH_{PROVIDER}_CLIENT_ID` / `OAUTH_{PROVIDER}_CLIENT_SECRET` (see `crates/overslash-api/src/services/client_credentials.rs`). The UI mirrors the service-OAuth naming for the new Org Settings → OAuth App Credentials section. Unifying the two env-var schemes is out of scope for the three-tier cascade PR but should happen together with a deprecation window.

---

## Dashboard: Org Groups page

- **Member and grant counts derived client-side.** The list view fetches per-group grants/members in parallel to compute counts. Add aggregated counts to `GroupResponse` (or a `/v1/groups?include=counts` query) once group volume grows.
- **"Everyone" group not implemented.** UI_SPEC §Groups specifies an always-present "Everyone" group containing all users. Backend has no concept of it yet — the dashboard does not synthesize one.

---

## Dashboard: no BYOC replacement UX — RESOLVED

~~The Create Service form surfaces user-level BYOC state via `has_user_byoc_credential`…~~

Resolved by the §6 token-vault work (`docs/design/agent-credential-provisioning.md`):
`PUT /v1/byoc-credentials/{id}` replaces the encrypted client pair **in place** so the
credential id — and every `connections` row pinned to it — survives the rotation. Because
tokens minted under the old OAuth app can't be redeemed by the new one, the replace path
proactively sets the persisted `connections.reauth_required` flag on every pinned connection;
the action auth path short-circuits a flagged connection to the existing `reauth_required`
recovery envelope, and a fresh reconnect clears the flag. The dashboard exposes this as a
**Replace** action on each app in the profile's "My OAuth apps" list, and connections render a
"Reauth required" badge. (A dual-creds overlap window remains a possible future refinement, but
is not needed for correctness.)

---

## Pending Approvals date renders as "Requested Invalid Date"

The dashboard's approvals list shows the timestamp as `Requested Invalid Date`. Backend emits approval timestamps in a serialization format the frontend parser does not accept (likely a chrono default that skips the trailing `Z` or uses space-separated date/time). Fix: pick one ISO-8601 shape at the API boundary (probably `DateTime<Utc>` → RFC 3339 with `Z`) and update dashboard parsers to match. Tracked under card `2e268`.

---

## Reusing existing Google OAuth connections fails

Choosing a previously-authorized Google connection on a newly-created Google service does not bind the service to the existing token; the connection stays unlinked and the service remains in `pending_credentials`. Suspected cause: the service-instance → connection mapping does not match by `(provider, subject)` — probably by `connection_id` only — so the dashboard's "reuse existing" picker writes a binding the backend doesn't honor. Relates to the broader 2026-04-20 review ask to support reusing connections across services sharing a provider. Tracked under card `c2575`.

---

## Manual `cargo update` is not covered by the 7-day dependency cooldown

D30 gates automated dependency bumps behind Dependabot's 7-day `cooldown`, but a manual `cargo update` on the stable toolchain can still pull a version published minutes ago. Cargo's client-side gate (`min-publish-age`, RFC 3923) is nightly-only as of 2026-07, and the forward-compatible `.cargo/config.toml` staging used in overfolder isn't possible here because `.cargo/` is gitignored (reserved for developers' local mold-linker config). When `min-publish-age` stabilizes, either commit a tracked `.cargo/config.toml` (migrating the mold convention to e.g. `.cargo/config.local.toml` isn't a thing — cargo reads a fixed filename — so this means un-ignoring the path and folding mold config in, or documenting `CARGO_*` env vars instead) or set `CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE` in CI. Low urgency: updates normally flow through Dependabot, which does enforce the window.

---

## Two SHA-pinned actions track branches, so Dependabot won't bump them

D31 pins every third-party action in `.github/workflows/*.yml` to a commit SHA so D30's `cooldown` applies. Two of those pins freeze a *moving pointer* rather than a release tag, and Dependabot's version-update logic tracks tags/releases — so it will not reliably propose bumps for either:

- `dtolnay/rust-toolchain@4be7066` — its ref is the `stable` **branch**, not a semver tag; the branch tip is what we froze. (Overfolder carries the same debt.) Note the branch name no longer selects the toolchain: every step now passes an explicit `toolchain: "1.98"` matching `rust-toolchain.toml`, so only the *action code* rides the branch.
- `rui314/setup-mold@9c9c13b` — the repo publishes no semver releases at all, only a mutable `v1` tag that moves.

Both still behave correctly at runtime — rustup installs the toolchain the step asks for; mold installs normally. Only the *action code* is frozen, so upstream fixes won't be picked up automatically and the pins can drift stale silently with no PR. Low risk (both actions are small and stable), but they're untracked pins. Ideal fix: re-pin each to its current tip by hand periodically (e.g. quarterly), or switch to a version-tagged equivalent with the same ergonomics if one appears, so Dependabot can manage it.

---

## `SecretRef::encode` is deserialized and ignored for one release

D35 replaced `x-overslash-encode` with a jq credential template, but
`ActionRequest`s persisted on approvals created *before* that deploy still
carry `encode` on their `secrets[]`. `SecretRef` keeps the field as
`#[serde(default, skip_serializing)]` — accepted on read, never written, never
applied — purely so such an approval still *deserialises* rather than failing
to parse.

It is not replayable, though, and deliberately so: applying the surviving
prefix without the dropped base64 would send `Basic user:pass` upstream, which
reads as a wrong password rather than as our bug. `resolve_credential_values`
therefore rejects any `SecretRef` still carrying `encode` with "re-issue the
call". In practice this is the one `email`/`mailbox` shape, whose instances
must be rebound to two slots anyway (see D35 rollout). Drop the field once no
pending approval predates the deploy.

## Non-JSON `requestBody` media types are parsed but never sent

`ServiceAction::request_body` records whatever media type a template declares
under `requestBody.content` (`crates/overslash-core/src/openapi/extract.rs`,
`parse_request_body`), but two places still only understand JSON:

- `collect_body_parameters` reads the schema from `content["application/json"]`
  only, so a form-encoded or multipart body extracts **zero** params — the
  action shows no body fields to agents, and validation has nothing to check.
- Routing (`crates/overslash-api/src/routes/actions/resolve.rs`) sends a body
  only when `RequestBodySpec::is_json()`, so a declared non-JSON body results in
  no body and no `Content-Type` at all.

This is latent: every shipped template in `services/` declares
`application/json`. Before, such a body would have been silently re-serialised
*as JSON* under a `Content-Type: application/json` the template never asked for;
recording the real media type at least makes the mismatch legible rather than
wrong-on-the-wire. To actually support one (a multipart attachment upload is the
likely first caller), teach `collect_body_parameters` to pick the schema for the
declared media type and give routing an encoder per type, keyed off
`RequestBodySpec::content_type`.

## SQL policy: Windows release binary ships without the parser

`sql_policy` (D42/D43) builds vendored libpg_query — a C build verified on
the Linux/macOS release runners but not on `windows-latest` (pg_query.rs uses
bindgen, and libpg_query only gained MSVC support recently). The release
matrix therefore enables the feature everywhere **except**
`x86_64-pc-windows-msvc`, where the binary fails closed: every
`risk: dynamic` action classifies write-on-unknown-tables and routes to
approval. Correct but read-path-less. To close: try
`features: embed-dashboard,sql_policy` on the Windows matrix row (LLVM is
preinstalled on the runner), and delete this entry if the build passes.

Windows is now the *only* build without the parser. The Cloud Run image
(`crates/overslash-api/Dockerfile`, which serves both dev and prod via
`infra/modules/cloud-build`) shipped without it for the whole 0.7 line — its
`cargo build` carried no `--features`, so every SQL call on the hosted
deployments classified `sql_reason:unavailable` and bubbled to approval with
no table analysis at all, while the release-binary matrix above made it look
handled. Both `cargo build` lines in that Dockerfile now pass
`--features sql_policy`, and `GET /v1/version` / `/health` report a
`sql_policy` boolean so the question is answerable without reading a build
recipe. Keep the two Dockerfile invocations identical — the first is
`cargo chef cook`, which exists only to warm the dependency layer, and a
feature mismatch between it and the real `cargo build` silently wastes it.

Two adjacent small items:

- **Metabase `{{template_vars}}` don't parse** → classify write. If agents
  want Metabase-variable queries approval-free, add a pre-parse substitution
  step (bind `native_parameters` values before classification).
- **`EXPLAIN` (without `ANALYZE`) classifies write** — a deliberate
  fail-closed simplification (`EXPLAIN ANALYZE` executes DML, so
  whitelisting bare EXPLAIN means recursing into the option list). Relax in
  `sql_policy/analyze.rs` if the prompt-noise ever matters.

## Deferred downloads don't carry the D56 timeout cascade

`GET /v1/downloads/{token}` re-dials the upstream at fetch time
(`services/deferred_download.rs`), and that request is bounded by the bare
deployment default (`CALL_TIMEOUT_MS`) rather than by the layered timeout the
original call resolved. There is no caller-supplied `timeout_ms` on a token
redemption and no action key to read the template rungs from — the request was
resolved when the token was minted, possibly under different org policy — so
the cascade has nowhere to come from without persisting the resolved budget
alongside the stored request.

Bounding the header phase at the default is already a strict improvement on
the unbounded wait it replaced, so this is a fidelity gap rather than a hole.
The fix is to store the resolved timeout on the `download_tokens` row at mint
and re-clamp it at redemption, exactly as replay does with
`StoredCallRequest::timeout_ms`.

Related: the proxied fetch is itself a request through the same 120s cap the
synchronous ceiling is sized against, so a genuinely multi-minute export is not
deliverable through this path regardless of what timeout it carries.

## `Config` has no `Default`, so every new field touches ~17 test literals

`crates/overslash-api/src/config/mod.rs` defines `Config` with no `Default`
impl, and every construction site — one in-crate (`empty_test_config`) plus
sixteen across `tests/` — is an exhaustive struct literal with no
`..Default::default()` spread. Adding a single field is therefore a
seventeen-file mechanical diff before any of it can compile.

`ServiceAction` had the same problem and D56 fixed it there by deriving
`Default` and spreading at the two real construction sites. `Config` wants the
same treatment, but it is a bigger decision than it looks: the tests are a
separate binary, so a `#[cfg(test)]` helper cannot reach them, and a public
`Config::for_tests()` is a surface worth agreeing on rather than adding in
passing.

## `ext::READS` positions are reviewed, not proven

`crates/overslash-core/src/openapi/ext.rs` records which document position reads
each `x-overslash-*` extension, and D67's lint reads that matrix to decide
whether a key is misplaced. Two of the three drift directions are closed
mechanically: `ext::get`'s `debug_assert!` fails a reader whose position is
missing from the matrix, and `no_extension_getter_bypasses_the_accessor` bans the
raw `obj.get("x-overslash-…")` spelling in `openapi/` production code.

The third is not. A matrix entry claiming a position that no extractor actually
reads would make the lint stay *silent* on precisely the no-op it exists to
catch, and nothing detects that — `ext::get` is never called at the phantom
position, so the assertion never runs. Each entry cites the reader line it
records (`// schemes.rs:95`), which makes it reviewable, and the four known
asymmetries are pinned by `position_asymmetries_are_recorded`. But the guarantee
is "someone checked", not "the compiler checked".

Closing it properly means the readers *enumerating* their positions rather than
naming one per call — e.g. a per-position extractor trait whose implementation
list is the matrix. That is a much larger refactor of `openapi::extract` than
D67 warranted, and the payoff is bounded: the entries are cited, and a phantom
position only costs a missed warning, never a false one.

## `/v1/actions/validate` never ran the deferred-flag gate it claims to

`flags::validate_resolved` carried a doc comment reading "Called from both
`/call` and `/validate`, so the dry-run can never green-light a shape the real
call refuses." Only `/call` has ever called it. The comment is now accurate
rather than aspirational, but the gap it described is real: `/v1/actions/validate`
will report a call as valid when `execution: "async"` against a
`runtime: platform` service or a binary-returning action is a 400 on the real
path.

Closing it is a behaviour change to an endpoint whose whole contract is
"answer without side effects", and it adds 400s where callers currently get a
verdict — so it wants its own decision rather than riding along with the
wait-mode rung, which is what surfaced it. Low harm in the meantime: the shapes
it misses are all refused a moment later by the call the dry-run was preparing
for.

---

## `SCHEMA.sql` drifts from the migrations

`SCHEMA.sql` is a convenience dump (`make schema`), regenerated by hand and
verified by nobody — no CI job compares it against a freshly migrated database.
As of migration 115 it is ~230 lines behind: it is missing whole columns
(`orgs.require_invite_admission` and `orgs.managed_signin_allowed_domains`,
added in 092), several `COMMENT ON COLUMN`s, and it still cites D56 where the
comments now say D59. Reading it as the schema of record will mislead you.

Migration 115 patched only the `identities` indexes it changes rather than
regenerating the file, to keep a 4-line schema change from arriving as a
230-line diff. Fixing this properly is `make schema` plus a CI job that dumps a
migrated database and fails on any difference — cheap, but it wants its own PR
so the regeneration noise is reviewable on its own.

---

## The login ID token's signature is not verified

Directory group sync (D107) reads group claims from `/userinfo` **and** the
ID token, because Entra will not release `groups` on the v2 userinfo endpoint.
`routes/auth/userinfo.rs::id_token_claims` base64-decodes the payload without
checking the signature.

This is defensible rather than sloppy: OIDC Core §3.1.3.7 explicitly permits
skipping signature validation when the ID token is received directly from the
token endpoint over TLS, which is this path — our own request, our own code,
PKCE-bound. The `nonce` claim *is* checked against the one the login minted, so
an ID token lifted from a different login is discarded rather than partially
trusted. What is missing is defence against a compromised or
man-in-the-middled token endpoint, which TLS is already the control for.

To tighten: fetch the provider's JWKS and verify RS256/ES256 before reading
claims. `oauth_providers.jwks_uri` already exists, is populated for the builtin
providers by OIDC discovery, and is currently read by nothing. The fetch must
go through `ssrf_guard::outbound_client` — the issuer-discovery surface in
TODO §1.6 is the same class of problem and should be fixed with it rather than
separately. Note the fakes mint no ID token at all, so the e2e IdP fakes would
need a JWKS endpoint and a signed payload before this can be tested end to end.

---

## The Telegram 2FA password outlives the pairing it is for

The hosted Telegram gateway needs an account's two-step verification password
exactly once, when a session is paired. Overslash has no secret with a
lifetime, so it lives as an ordinary vault secret bound to the instance's
`telegram_2fa_password` slot (`x-overslash-mcp.auth.headers`, D-NEXT "An MCP
template may send a per-instance credential in its own header") and stays
there after pairing succeeds. Anyone who can read the owner's vault and also
holds a live session could use it to change the account's 2FA settings, and
it goes stale silently when the user changes the password in Telegram (the
next pairing reports `password_invalid`; existing sessions keep working).

Ways out, any of which would retire this entry:

- **Temporary secrets**: a secret version with an expiry, deleted (not just
  hidden) when it lapses. The dashboard would store the password for, say,
  the pairing window only.
- **Service-scoped secrets**: a secret owned by the service instance rather
  than the user's vault, readable only by that instance's calls and deleted
  with it. That also removes the shared default name
  (`telegram_2fa_password`) two instances of one owner would otherwise
  collide on if both bind it.
- **Secrets with a lifetime tied to an event**: consumed on pairing (cleared
  once `pairing_complete` reports `success`, or once the minted session is
  released), or tied to the service's own lifetime.

Until then, the description on the slot tells users it is used once at
pairing, and they can unbind and delete it afterwards.

