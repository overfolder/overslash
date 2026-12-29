# Cloud SQL — Postgres 16 → 18, private IP and password policy

`infra/modules/cloud-sql/main.tf` moves `overslash-{env}-db` to `POSTGRES_18` in place, and
in the same change:

| Change | dev | prod |
|---|---|---|
| `database_version` `POSTGRES_16` → `POSTGRES_18` (in-place major upgrade, **downtime**) | yes | yes |
| `edition = "ENTERPRISE"` pinned (already the live value; Postgres 18 would otherwise default new settings to `ENTERPRISE_PLUS`) | no-op | no-op |
| Private IP on the deployment VPC | **added** (the VPC exists for the gateway database) | already there |
| Public IP | kept (`cloud_sql_public_ip` unset = `!use_private_vpc`) | already off |
| Instance password policy (`password_validation_policy`) | **added** | **added** |

Infra is never auto-applied. This page is the human half. Do dev first, then prod in a
maintenance window.

## Checked before writing the change (2026-12-26)

- **Cloud SQL's own precheck is clean on both instances**:
  `gcloud sql instances pre-check-major-version-upgrade overslash-{dev,prod}-db
  --target-database-version=POSTGRES_18` → `PreCheckResults: []`. It covers unsupported
  extensions and flags, collation and object counts.
- **Flags.** `max_connections`, `log_connections`, `log_disconnections`,
  `cloudsql.enable_pgaudit`, `pgaudit.log`, `cloudsql.pgaudit_mask_literals` all exist on 18.
  `log_connections` became a list in 18 but still takes `on` (= receipt, authentication,
  authorization); the gateway instance already runs 18 with `log_connections=on`. None of
  the upgrade-blocking flags (`vacuum_defer_cleanup_age`, `force_parallel_mode`) is set.
- **Extensions.** `pgaudit` and `vector` (pgvector, migration 037) both ship for 18 on Cloud
  SQL. Their catalog versions are not bumped by the upgrade; see *After* below.
- **sqlx migrations.** The full test suite (`make test`, every migration from 001 up) runs
  on `pgvector/pgvector:pg18`, which is now what CI and `make local-db` use.
- **`bi` role / BigQuery federation (prod).** The role is plain `CREATE ROLE … LOGIN` plus
  column `GRANT SELECT`s (`overslash_db::bi`), nothing version-specific. The federation goes
  over Cloud SQL's managed path, which supports 18. Smoke-tested after the prod apply.
- **Metrics exporter.** Its queries (`crates/overslash-metrics-exporter/src/queries.rs`) only
  `COUNT(*)` application tables; no `pg_stat_*` views whose columns moved in 17/18.
- **Plan.** A targeted plan against dev (`-target=module.cloud_sql
  -target=module.project_guardrails`) shows one in-place update: `database_version`, the
  private network and the password policy. Nothing replaced.

## Before applying

1. **Wake dev.** The night scheduler stops it 23:00–07:00 Madrid; `bin/db-shell.sh dev -c
   'select version()'` wakes it and shows the current version.
2. **Look at the extensions** (read-only), so you know what to update after:

   ```bash
   bin/db-shell.sh $ENV -c "select extname, extversion from pg_extension order by 1;"
   ```

   Expect `pgaudit` and `vector` (plus `pg_trgm`, `plpgsql`). If `pgaudit` is missing, the
   hardening runbook's `CREATE EXTENSION` step was skipped on this instance; the *After*
   step below creates it.

3. **Take an on-demand backup** right before the upgrade. Cloud SQL also takes two
   "upgrade backups" of its own (before and after), but this one is yours to name:

   ```bash
   gcloud sql backups create --instance=overslash-$ENV-db --project=$PROJECT \
     --description="pre-postgres-18"
   gcloud sql backups list --instance=overslash-$ENV-db --project=$PROJECT --limit=3
   ```

4. **Prod only:** announce the window. Expect the API's `/ready` to fail and 5xx for the
   duration of the upgrade — minutes on an instance this size, Cloud SQL allows up to 6 h.

## Apply

The full plan may carry unrelated drift. If you only want this change, target it — prod
also needs the connector target because of a pending `moved` block:

```bash
cd infra && tofu workspace select $ENV
tofu plan -var-file=env/$ENV.tfvars -target=module.cloud_sql -target=module.project_guardrails \
  -out=$ENV.tfplan    # prod: add -target='module.networking[0].google_vpc_access_connector.connector'
# Expect: module.cloud_sql.google_sql_database_instance.db  ~ update in-place
#   database_version "POSTGRES_16" -> "POSTGRES_18"
#   + password_validation_policy { enable_password_policy = true, min_length = 24 }
#   dev only: + ip_configuration.private_network
# A `-/+` (replace) is wrong: stop. deletion_protection refuses it anyway.
tofu apply $ENV.tfplan
```

The provider sends the version change as its own patch, then the settings. Adding the
private IP on dev is a separate instance update after that; give it a minute.

## After

```bash
# Statistics are not carried over by the upgrade.
bin/db-shell.sh $ENV -c 'ANALYZE;'

# pgAudit: the flags only load the library; nothing is logged until the
# extension exists. It was never created on dev (cloud-sql-hardening.md has
# the one-off step), so create it if missing, then move both extensions to the
# versions 18 ships. Each is its own -c: psql stops a multi-statement -c at
# the first error, so one missing extension would skip the other.
bin/db-shell.sh $ENV -c 'CREATE EXTENSION IF NOT EXISTS pgaudit;'
bin/db-shell.sh $ENV -c 'ALTER EXTENSION pgaudit UPDATE;'
bin/db-shell.sh $ENV -c 'ALTER EXTENSION vector UPDATE;'
bin/db-shell.sh $ENV -c "select version(); select extname, extversion from pg_extension order by 1;"

# Instance settings.
gcloud sql instances describe overslash-$ENV-db --project=$PROJECT \
  --format='yaml(databaseVersion,settings.edition,settings.ipConfiguration,settings.passwordValidationPolicy)'
```

Smoke tests:

- API: `curl -fsS https://api.dev.overslash.com/ready` (prod: `https://api.overslash.com/ready`),
  then sign in to the dashboard and open a page that reads from the database.
- Metrics exporter: `gcloud run jobs execute overslash-$ENV-metrics-exporter --region
  europe-west1 --project=$PROJECT --wait`.
- BI (prod):

  ```bash
  bq --project_id=overslash query --use_legacy_sql=false \
    'SELECT * FROM EXTERNAL_QUERY("overslash.europe-west1.overslash-prod-pg", "SELECT version()")'
  ```

  and any view in the `overslash_bi` dataset from the BigQuery console.

## Password policy

`password_validation_policy`: enabled, minimum length 24 (also `overslash_db::bi::MIN_LEN`). It is checked whenever a password
is set — `google_sql_user` (the `overslash` user) and the API's boot-time `ALTER ROLE bi …
PASSWORD` — not retroactively. Both generators produce 32 random alphanumerics, so the next
rotation ([secret-rotation.md](secret-rotation.md)) passes.

What it deliberately leaves out, and why:

- **Complexity.** Cloud SQL's only rule demands a non-alphanumeric character, which both
  generators omit on purpose (`bi`'s is spliced into `ALTER ROLE`). It would refuse our own
  next rotation.
- **Minimum change interval.** It would block re-rotating right after a bad rotation.
- **Reuse interval.** The API runs `ALTER ROLE bi … PASSWORD` with the *same* password on
  every boot; a reuse rule could refuse that and roll back the grant reconcile in the same
  transaction, leaving BI stale. Random 32-character values never repeat anyway.
- **No user name in the password.** About 3% of random 32-character alphanumerics contain
  `bi` (case-insensitively); for those the same boot-time `ALTER ROLE` would be refused.
- **Per-user lockout and expiry** (`ENABLE_USER_PASSWORD_POLICY`). The rotation procedure
  has a window where API instances still on the old password fail to open connections;
  a failed-attempts lock would count those and lock the *new* password out too, taking the
  API down. Expiry without automated rotation is a scheduled outage. Still declined; see
  [gcp-posture.md](../compliance/casa/gcp-posture.md#password-policy-decision).

After a day or two the Recommender should drop `ENABLE_INSTANCE_PASSWORD_POLICY`; re-run the
scan in [gcp-posture.md](../compliance/casa/gcp-posture.md).

## Dev: private IP, public IP on or off

Dev now has both. Every client still comes in over the public IP through the Auth Proxy
(Cloud Run's `/cloudsql` volume, `bin/db-shell.sh`), so nothing changes for them. To drop the
public IP, set in `env/dev.tfvars`:

```hcl
use_private_vpc     = true   # the API and the exporter reach the private IP via the connector
cloud_sql_public_ip = false  # also enforces sql.managed.restrictPublicIp on the project
```

`cloud_sql_public_ip = false` without `use_private_vpc` fails at plan: nothing would be able
to reach the database. With the public IP off, `bin/db-shell.sh` needs a machine inside the
VPC (or `cloud-sql-proxy --private-ip` from one). Turning it back on is `cloud_sql_public_ip
= true`, or unsetting it with `use_private_vpc = false`.

## Rollback

There is no in-place downgrade. Before anything writes much, restore the pre-upgrade backup
into a new Postgres 16 instance and point `cloud_sql_connection_name` at it, or restore over
the instance:

```bash
gcloud sql backups list --instance=overslash-$ENV-db --project=$PROJECT
gcloud sql backups restore <BACKUP_ID> --restore-instance=overslash-$ENV-db --project=$PROJECT
```

Restoring a 16 backup onto the upgraded instance needs it back on 16 first, which only a
new instance gives you — so in practice: restore to a new instance, then move Terraform to
it deliberately. Prefer fixing forward.

## Local development

`make local-db` and CI run `pgvector/pgvector:pg18`. Postgres 18 images keep data under
`/var/lib/postgresql/18/docker`, so `docker/docker-compose.dev.yml` mounts a new `pgdata18`
volume at `/var/lib/postgresql`. Your old pg16 data stays in the `<project>_pgdata` volume;
remove it by hand when you no longer need it. `docker/docker-compose.prod.yml` (self-hosting)
stays on pg16: switching it would hand existing self-hosted pg16 volumes to 18, which does
not start on them.
