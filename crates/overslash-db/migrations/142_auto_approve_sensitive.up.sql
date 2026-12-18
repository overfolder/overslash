-- Sensitive actions: an opt-in for auto-approving private-data actions.
--
-- A template may mark an action `x-overslash-sensitive` (WhatsApp chats,
-- email bodies, contacts, file contents). Such an action never takes the
-- auto-approve bypass on `auto_approve_level` alone — reading someone's DMs
-- is a different trust decision from listing their calendars, even though
-- both are `risk: read`. This column is the grant's answer to "and that
-- includes the sensitive ones":
--
--     auto_approve_level      none ─ read ─ write ─ admin
--     auto_approve_sensitive  false | true   (only alongside a level)
--
-- It is orthogonal to `access_level`: sensitivity never narrows the ceiling,
-- it only asks for a human. Default `false` on every row, existing Myself
-- grants included — that is the point of the feature. The migration alone
-- changes no behaviour; only a template marking an action sensitive does.

ALTER TABLE group_grants
  ADD COLUMN auto_approve_sensitive BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE group_grants
  ADD CONSTRAINT group_grants_auto_approve_sensitive_needs_level
    CHECK (NOT auto_approve_sensitive OR auto_approve_level <> 'none');

COMMENT ON COLUMN group_grants.auto_approve_sensitive IS
  'Whether auto_approve_level also covers actions marked x-overslash-sensitive. Only meaningful (and only allowed) when auto_approve_level <> ''none''.';
