# Overslash

Overslash is a standalone, multi-tenant actions and authentication gateway for AI agents. It handles secret management, OAuth, permission chains, human approvals, and authenticated HTTP execution via a REST API.

## Navigation

| When you need to... | Read this |
|---------------------|-----------|
| Understand the full product | [SPEC.md](SPEC.md) |
| Know what's deployed | [STATUS.md](STATUS.md) |
| Check settled decisions | [DECISIONS.md](DECISIONS.md) |
| Find what to work on | [TODO.md](TODO.md) |
| Understand a known workaround | [TECH_DEBT.md](TECH_DEBT.md) |
| Find a design doc | [docs/design/INDEX.md](docs/design/INDEX.md) |
| Know where we stand on CASA / Google restricted scopes | [docs/compliance/casa/](docs/compliance/casa/README.md) |
| Understand the UI | [UI_SPEC.md](UI_SPEC.md) |
| Visual design reference | [Figma](https://www.figma.com/design/g385jjr9vo48bWqZq2yKCi) |
| Design tokens (CSS) | [dashboard/src/lib/styles/design-tokens.css](dashboard/src/lib/styles/design-tokens.css) |
| Check production health | [status.overslash.com](https://status.overslash.com) — runbook in [docs/runbooks/status-page.md](docs/runbooks/status-page.md) |

## Tech Stack

- **Backend**: Rust + Axum
- **Database**: PostgreSQL (sqlx or refinery for migrations)
- **Dashboard**: SvelteKit
- **Encryption**: AES-256-GCM for secrets
- **Optional**: Redis for webhooks and pub/sub

## Git Conventions

- **Default branch**: `master`
- **PR target**: `dev` — PRs go to `dev`, then `dev` merges to `master` for releases
- **Decision numbers never go in commit subjects or PR titles.** A new decision is written `## D-NEXT:` and allocated on merge, so at authoring time there is no number to cite. The follow-up `chore(docs): allocate D<n> (#<pr>)` commit is the mapping from decision to PR. See [docs/runbooks/decision-numbering.md](docs/runbooks/decision-numbering.md).

## Key Concepts

- **Identity hierarchy**: User → Agent → SubAgent. Permissions checked at every level.
- **`inherit_permissions`**: Live pointer — child dynamically has parent's current + future rules.
- **Three execution modes**: Raw HTTP (Mode A), Connection-based (Mode B), Service+Action (Mode C).
- **Approval bubbling**: Gap in permission chain → approval created at gap level → ancestors can resolve.
- **Versioned secrets**: Every write creates a new version. Latest used for injection. Old versions restorable.
- **Service registry**: Global OpenAPI 3.1 YAML (shipped under `services/`) + org/user DB (custom). Templates carry `x-overslash-*` vendor extensions (or their unprefixed aliases) for risk class, permission scoping, parameter resolution, OAuth provider, and default secret name. Normalization happens on load and before persist. Deployment-specific values (the Mailbox Gateway host, a self-hosted base URL) are written as `${VAR}` / `${VAR:default}` and resolved from `OVERSLASH_TEMPLATE_VAR_*` only — never an arbitrary env var, and never a secret, since any template author can read the values back. See D44.
- **`on_behalf_of`**: Agents create secrets/connections at owner-user level so all agents share them.

## Testing

- **Split integration tests by provider.** Provider-specific tests (OAuth flows, service actions) go in their own file under `crates/overslash-api/tests/` (e.g., `oauth_x.rs`, `google_calendar.rs`). Shared helpers live in `tests/common/mod.rs`. The main `integration.rs` keeps core/generic tests only.
- **Register every new test file in `tests/api.rs`.** Those files are modules of one test binary, not targets of their own (`autotests = false` in `crates/overslash-api/Cargo.toml`) — 100+ per-file binaries meant 100+ link steps and dominated CI. Add a `mod <filename>;` line to `tests/api.rs` or the file is silently never compiled or run. Inside the file, use `use crate::common;` (not `mod common;`).
- **Backing services come from `make local-db`.** It starts Postgres *and* Valkey, mirroring the `services:` block of the CI test job. `oversla-sh`'s integration tests panic when `VALKEY_URL` is unreachable, and the API's resolver cache / rate limiter only exercise their Redis backend when `REDIS_URL` is set. In a worktree both URLs are written to `.env.local` (which `make` re-exports), so `make test` needs no manual wiring; `make test` / `make check` preflight the services and fail with a hint instead of a wall of connection errors.
- **Use `--test-threads=4`** (or similar) when running the full suite locally to avoid Postgres connection pool exhaustion.
- **PR screenshots use the scenarios library.** `dashboard/tests/scenarios/` is the canonical way to capture dashboard screenshots for PRs. Boot the real stack with `make e2e-up`, then run a `dashboard/scripts/screenshot-*.mjs` script — each one signs in via `/auth/dev/token` and seeds fixtures by hitting the real API, so the resulting PNGs reflect what the dashboard actually renders, not a hand-rolled JSON fake. Do not add new route-interception screenshot scripts; extend the scenarios library instead. See [dashboard/tests/scenarios/README.md](dashboard/tests/scenarios/README.md).

## Worktree Isolation

When running in a Kanban worktree (`.cline/worktrees/<id>/`), `make local` automatically detects the worktree context and spins up an isolated Postgres on a unique port. No manual configuration needed.

- `make local` — full dev stack (Postgres + API + dashboard); detects worktree, writes `.env.local`, creates the shared `overfolder-shared` network. `make dev` is an alias.
- `make local-db` — Postgres only; detects worktree, writes `.env.local`, isolated port (used by `e2e-up.sh`)
- `make worktree-clean` — tears down the worktree's containers and volumes
- Main repo behavior is unchanged (port 55432)

## Rules

1. **SPEC.md is the target. STATUS.md is reality.** Never confuse aspiration with current state.
2. **Parse, don't validate.** Config and API inputs are parsed into typed structs at the boundary.
3. **Secrets never leave the vault.** Encrypted at rest, injected at execution time, never returned via API.
4. **No platform-specific logic.** Overslash is a generic gateway. Telegram buttons, Slack bots, etc. are caller-side concerns.
5. **Never slice a string by a raw byte index.** `&s[..n]` panics when `n`
   lands mid-codepoint — and the strings we truncate (upstream error text,
   user-supplied names, log lines) are exactly the ones that carry non-ASCII.
   Snap down to a valid boundary with `str::floor_char_boundary(n)` (stable
   since 1.91, comfortably under our 1.100 MSRV), or iterate with
   `chars()`/`char_indices()`. Same for `split_at`/`get`. Older call sites
   hand-roll the same snap as `while !s.is_char_boundary(n) { n -= 1 }` — just
   as correct; no need to churn them.
6. **Vertical integration.** Every task that introduces new functionality must also implement the corresponding dashboard UI if it makes sense to expose it. Backend-only tasks are acceptable only when there is no user-facing surface (e.g., internal refactors, infra, CI). Do not split "build the API" and "build the dashboard page" into separate tasks — deliver them together.
7. **A stored reference to an owned resource goes through its binding
   policy — on write *and* on read.** Secret paths: `secret_paths`
   (`BindingWriter` / `readable_slot_binding`); pinned connections:
   `connection_binding` (`validate_connection_binding`, `check_pin`,
   `pinned_connection`, `usable_pins`); BYOC pins: `byoc_binding`; an
   instance's template: `instance_template`. Never call an `*_any_owner`
   getter (or read a secret value) outside the `binding_guard` allowlist —
   the test fails, and the entry you add must say why the owner check is
   already done. A new reference type gets its own policy module.

## Agent skills

### Issue tracker

Issues live as GitHub issues in `overfolder/overslash`, managed via the `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

Canonical names used verbatim: `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Two-tier: `DECISIONS.md` (short numbered decisions) + `docs/design/` (long-form, indexed by `docs/design/INDEX.md` with Status). No `docs/adr/`. New decisions are authored as `D-NEXT` and numbered at merge. See `docs/agents/domain.md`.

<!-- decision-numbering:vocabulary -->
