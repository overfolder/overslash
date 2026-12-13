ALTER TABLE group_grants
  DROP CONSTRAINT group_grants_auto_approve_sensitive_needs_level,
  DROP COLUMN auto_approve_sensitive;
