# Sensitive actions

**Status:** Implemented (D155). See "As built" at the end for where the
implementation differs from the proposal below.
**Date:** 2026-12-13

## Problem

Auto-approval (D53) works on one ladder, `none < read < write < admin`. The
Myself grant defaults to `auto_approve_level = read`, so an agent reads from
its owner's own services without asking. Most orgs leave reads auto-approved
because reads are cheap and approval prompts on them are noise.

Some reads are not cheap. Reading WhatsApp chats, email bodies, contacts, a
Drive file's content or DMs exposes private data, often other people's. The
action can't be undone, because the data has already left. Today a user who
wants "list my calendars without asking, but ask before you read my
WhatsApp" can't express it. Their only option is to drop the whole service
to `auto_approve_level = none`, which brings back a prompt for every
harmless read.

We want some actions to be declared **sensitive**, so that they still need a
human even when the grant's auto-approve level would otherwise cover them.

## Proposal in one paragraph

Make sensitivity a **flag on the action, orthogonal to risk**, not a new rung
on the ladder. A template marks an action `x-overslash-sensitive: true`. A
group grant gets one more column, `auto_approve_sensitive boolean NOT NULL
DEFAULT false`. The auto-approve bypass in `check_group_ceiling` becomes
`level permits risk AND (NOT sensitive OR grant.auto_approve_sensitive)`.
Nothing else in the pipeline changes. The Layer 1 ceiling ignores
sensitivity. Layer 2 rules, approvals, "Allow & Remember", deny rules and
bubbling behave exactly as they do now. A sensitive call simply doesn't get
the free pass.

## Why orthogonal, not a rung between read and write

The issue asked whether sensitive should sit between read and write or stand
apart. A rung looks simpler, but it fails in both places the ladder is used.

1. **The access ceiling (`access_level`).** If `sensitive_read` sat above
   `read`, every existing `read` grant would silently lose access to
   WhatsApp/Gmail reads. Read-only groups ("Support: gmail (read)") would
   break. Sensitivity is about whether a human must be asked, not whether
   the call may happen at all. That question belongs to the auto-approve
   column only.
2. **The auto-approve ladder.** A rung forces `write ⇒ sensitive read`.
   "This agent may post to #deploys without asking" would then also mean "it
   may read my DMs without asking". These are unrelated trust decisions. The
   inverse is just as real: someone may be happy to let an agent read their
   inbox unattended while still wanting to approve every send.
3. **Sensitivity is not only about reads.** `get_file_content` is a sensitive
   read. `export_contacts` might be a `write` (POST) that is also sensitive.
   A flag works for both. A rung only works for reads.
4. **`Risk` drives other things.** It drives HTTP-verb inference, the
   `dynamic` SQL floor, layer clamp-up and subaction defaults. Adding a fourth
   variant ripples through all of them for no gain. A separate boolean leaves
   `Risk` and `DeclaredRisk` alone.

So we have two independent questions per grant: how much may run without a
human (`auto_approve_level`), and whether that includes actions marked
sensitive (`auto_approve_sensitive`).

## Design

### 1. Declaring sensitivity (templates)

- **`x-overslash-sensitive` / `sensitive:`** (boolean, default `false`) is a
  new vendor extension. It is normalized like the other aliases (D44), and
  is allowed:
  - on an operation / MCP tool, for one action;
  - at template level (`info.x-overslash-sensitive` or the top-level
    `sensitive:` in the short form), as the default for every action in the
    template. An action can override it with `sensitive: false`. Use the
    template-level form for services like WhatsApp, where nearly every read
    is private, and then opt out `list_groups`-style metadata reads one at a
    time.
  - on a **subaction variant** (`subactions.md`). It defaults to the
    parent's value, so one variant of an overloaded tool can be sensitive
    and another not. A call is sensitive if **any** matched variant is
    sensitive, the same any-of rule that keys already follow.
- **Layers** get one new mask, `action_patch.<key>.sensitive: true`. It is
  **add-only**, like the `risk` clamp-up: a layer can mark something
  sensitive but never clear it, so `resolve(child) ⊆ resolve(base)` still
  holds. This is how an org admin says "in our org, `hubspot:get_contact` is
  sensitive" without forking the template.
- **Raw HTTP (`http` service)** carries no template, so nothing is sensitive
  there. This is acceptable because the `http` instance is admin-granted and
  normally has `auto_approve_level = none`. It is listed below as a known gap.
- **`risk: dynamic` (SQL).** Out of scope for v1. The natural follow-up is
  per-table sensitivity in `sql_databases` config (a `SELECT` touching
  `customers` would be sensitive), built on the relation enumeration D42
  already does.

The shipped templates get annotated in the same PR as the mechanism. Initial
candidates:

| Template | Sensitive |
|---|---|
| `whatsapp` | template-level `true`; opt out pure-metadata reads |
| `telegram` | message/chat-history reads |
| `gmail`, `outlook`, `email` | `get_message`, `get_thread`, attachment/body reads (not `list_labels`, `get_profile`) |
| `google_drive` | `get_file_content` (not `list_files` metadata) |
| `google_keep` | note reads |
| `slack` | DM / conversation-history reads |
| `hubspot` | contact reads (PII) |

### 2. Granting (group grants)

- Migration: `group_grants.auto_approve_sensitive boolean NOT NULL DEFAULT
  false`, plus a `CHECK (NOT auto_approve_sensitive OR auto_approve_level <>
  'none')`, because the flag only widens an auto-approve that already
  exists.
- `CeilingGrant` gains `auto_approve_sensitive: bool`. When several grants
  match, the most-permissive grant wins, as for the existing columns.
- The Myself auto-grant stays `access_level = admin, auto_approve_level =
  read` and gets `auto_approve_sensitive = false`. That is the point of the
  feature: by default, an agent reading its owner's WhatsApp asks first.
- API: the grant payloads in `routes/groups.rs` and the
  `platform_services/group_grants.rs` kernel accept and return
  `auto_approve_sensitive`. Lowering `auto_approve_level` to `none` clamps
  it to `false`, the same way lowering `access_level` clamps the level.

### 3. Enforcement

In `overslash-core/src/permissions/ceiling.rs`:

```rust
pub fn check_group_ceiling(
    service_name: &str,
    risk: Risk,
    sensitive: bool,            // new
    grants: &[CeilingGrant],
    has_groups: bool,
) -> GroupCeilingResult {
    // ... access-level check unchanged ...
    let auto_approved = matching.iter().any(|g| {
        g.auto_approve_level.is_some_and(|l| l.permits_risk(risk))
            && (!sensitive || g.auto_approve_sensitive)
    });
    GroupCeilingResult::WithinCeiling { auto_approved }
}
```

`call.rs`, `validate.rs` and `probe.rs` already compute the effective risk in
lockstep. They now pass the effective `sensitive` as well (action flag OR any
matched subaction variant OR layer mask). The flag is resolved where risk
is, so `/validate` and `/call` can't disagree.

Everything downstream is unchanged:

- **Layer 2 still applies.** A sensitive call that isn't auto-approved walks
  the permission chain. An existing rule covering its key lets it through.
  So "Allow & Remember" on `whatsapp:read_messages:chat=<jid>` works as
  expected: the user approved that chat once and it stops asking. Rules are
  explicit human decisions, so they're honored regardless of sensitivity.
- **Deny rules** still override everything.
- **Users** (identity kind `user`) are their own approvers and are never
  gated by sensitivity, the same as for risk.
- **The `x-overslash-test` probe** must stay non-sensitive, since it fires
  unattended. Template validation makes `sensitive: true` on the test action
  a hard error, next to the existing `risk: read` rule.

### 4. Surfacing

- **Discovery:** `overslash_search` / `GET /v1/services/search` rows carry
  `"sensitive": true`, so an agent knows before calling that it will likely
  get `pending_approval`.
- **Approvals:** `approvals.sensitive` (or a field in `action_detail`) is
  stored. The approval card and the MCP elicitation text show a
  "Sensitive — reads private data" badge. `pending_approval` envelopes
  include `"reason": "sensitive"` when sensitivity is the only reason the
  bypass didn't fire, so callers and the dashboard can explain why a read
  needed approval.
- **In-client approval:** a sensitive read through `overslash_read` gets the
  same MCP elicitation dialog as `overslash_call` (form on both protocol
  eras, the URL-mode approval link when the form is unavailable), so the
  reads most likely to need approval can be answered without leaving the
  client. See `mcp-elicitation-approvals.md`.
- **`/validate`:** `would_require_approval` reports the same reason.
- **Audit:** audit rows record `sensitive`, so "every sensitive read by agent
  X last week" is a single filter.
- **Dashboard (Rule 6, delivered in the same PR):**
  - Grant editor: under the auto-approve selector, a checkbox "Also
    auto-approve sensitive actions". It is disabled when the level is
    `none`, with a tooltip listing which of this service's actions are
    sensitive.
  - Service / API Explorer action list: a sensitive badge per action.
  - Layer editor: a per-action "mark sensitive" toggle (add-only).

## Rollout and compatibility

- Default `false` on both sides, so the migration alone changes nothing.
  Behavior changes only when a template marks an action sensitive.
- Shipping annotated global templates **is** a behavior change for existing
  users. An agent that read Gmail unattended yesterday gets an approval
  today. This is intended, but it goes in the changelog. Orgs that want the
  old behavior set `auto_approve_sensitive = true` on the relevant grants.
- No change to `Risk`, permission-key shape, or stored rules.

## Alternatives considered

- **A `sensitive_read` rung between read and write.** Rejected for the
  reasons above: it breaks `read` ceilings and ties unrelated trust
  decisions together.
- **Sensitivity as a per-grant action allow/deny list** ("auto-approve
  everything except these actions"). This is more flexible but pushes the
  classification onto every grant author instead of declaring it once on
  the template. Layers already give admins a per-org override.
- **Sensitive actions can't be remembered** (always prompt). Too blunt. It
  makes a daily "summarize my WhatsApp" agent unusable. Scoped rules are the
  right relief valve. A max-TTL cap is listed below as an open question.
- **A multi-valued sensitivity class** (`pii`, `comms`, `financial`, …) with
  per-class grant toggles. This is a superset of the boolean. Start with the
  boolean. The column and annotation can widen into a set later without
  breaking stored data (`true` ⇒ every class).

## Open questions

All four are resolved; see *As built* below.

1. **Cap the remember TTL for sensitive actions?** For example, the org
   setting `sensitive_rule_max_ttl` defaults to the normal TTL but could be
   set lower (or to "once only").
2. **Raw HTTP sensitivity.** Should the `http` instance accept host/path
   patterns marked sensitive (`gmail.googleapis.com/*/messages/*`), so that
   reaching Gmail through raw HTTP isn't a way around the gate? It's cheap to
   add later, but it's a second source of truth.
3. **Should existing grants on annotated services be backfilled to
   `auto_approve_sensitive = true`** to avoid surprising current users, with
   only new grants defaulting to `false`? This proposal says no
   (security-forward), but it's a product call.
4. **Should agents see the reason?** Returning `reason: sensitive` tells an
   agent that a different, non-sensitive action would go through without a
   prompt. That seems fine, since search exposes the flag anyway, but it's
   worth confirming.

## As built

Implemented as proposed, with these differences:

- **Approvals carry a tag, not a column.** A sensitive call is tagged
  `sensitive:true` (`routes/actions/tags.rs`), which already lands on the
  approval, its execution and both audit rows. The dashboard's "Sensitive"
  badge reads the tag. No `approvals.sensitive` column was needed.
- **`reason: "sensitive"`** is on the `pending_approval` envelope and on the
  `/validate` `would_require_approval` body. It appears only when sensitivity
  was the *only* reason the bypass didn't fire
  (`group_ceiling::held_for_sensitivity`).
- **The verb shape** (`service` + `method` + `path`) is matched back onto
  the template's own HTTP actions, for the sensitivity check only
  (`ServiceDefinition::verb_is_sensitive`). The match is loose on purpose,
  since a false match costs a prompt and a miss costs a bypass: methods and
  path literals compare case-insensitively after percent-decoding, `{param}`
  matches one segment (also inside mixed segments like `{id}:modify`), empty
  segments and the query are ignored, and the template matches the *tail* of
  the path so a base path in front still counts. Any sensitive match, or the
  service's `info` default, makes the call sensitive.
- **Raw HTTP** (`service: "http"`) is matched the same way against every
  shipped template whose `hosts` include the target host
  (`ServiceRegistry::raw_http_is_sensitive`), so `GET
  https://gmail.googleapis.com/gmail/v1/users/me/messages/…` is held like
  `gmail.get_message`. Org/user templates are not consulted for raw HTTP, and
  MCP-runtime templates (WhatsApp, Telegram) have no HTTP paths to match.
- **Not in v1:** `sensitive` on subaction variants. A variant inherits the
  parent action's flag, since classification doesn't touch it. HubSpot isn't
  annotated either: its CRM tools are overloaded across object types, so
  marking them would make every deal read prompt. That waits for variant-level
  marks.
- **Shipped annotations are per action.** WhatsApp marks its 15 message,
  contact, chat and media reads individually rather than using the `info`
  default, so its writes (send, react, presence) keep their existing
  behavior. Its credential probe moved from `list_all_contacts` (now
  sensitive) to `cache_sync_status`.
- **Open questions, resolved:**
  1. No TTL cap: a remembered rule for a sensitive call lasts as long as any
     other rule.
  2. Raw HTTP and the verb shape are auto-matched against known template
     actions (above) instead of adding sensitive host/path patterns — no
     second source of truth.
  3. Existing grants were *not* backfilled; they start at `false`.
  4. The reason is returned to agents.
