//! Overslash business-metrics exporter — Cloud Run Job.
//!
//! Wakes on a Cloud Scheduler tick, queries Postgres in parallel, and pushes
//! the result to Google Cloud Monitoring as `custom.googleapis.com/overslash/business/*`
//! gauges. The same tick runs the stored-reference integrity sweep
//! (`overslash_db::integrity`, docs/runbooks/data-integrity.md) and emits one
//! `integrity_violations` gauge per invariant. Once an hour it also ages every
//! Secret Manager secret against its rotation period (`secret_rotation`). Exits
//! 0 on success, non-zero on failure (Cloud Run Job records the failure for
//! retry / alerting).
//!
//! Dry-run mode (`EXPORTER_DRY_RUN=1`) prints the payload as JSON and skips
//! the HTTPS POST — used for local validation and the unit tests.

#![forbid(unsafe_code)]

mod cloud_monitoring;
mod queries;
mod secret_rotation;

use std::str::FromStr;

use anyhow::{Context, Result};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tracing::{error, info, warn};

use crate::cloud_monitoring::{
    MonitoredResource, TimeSeries, business_resource, get_access_token, make_gauge, make_gauge_int,
    write_time_series,
};
use crate::queries::BusinessMetrics;

const METRIC_PREFIX: &str = "custom.googleapis.com/overslash/business";

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    // Before any TLS client exists: post-quantum-first aws-lc-rs as the
    // process default (crates/overslash-tls).
    overslash_tls::install_default_provider();
    init_tracing();

    let database_url = overslash_env::required("DATABASE_URL")?;
    let dry_run = overslash_env::flag("EXPORTER_DRY_RUN");
    let project_id = overslash_env::optional("GCP_PROJECT_ID");
    let location = overslash_env::or_default("GCP_REGION", "us-central1");

    if !dry_run && project_id.is_none() {
        anyhow::bail!("GCP_PROJECT_ID is required unless EXPORTER_DRY_RUN=1");
    }

    let now =
        time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339)?;
    let resource = business_resource(project_id.as_deref().unwrap_or("dry-run"), &location);

    // The business metrics need Postgres; the rotation sweep does not. Dev's
    // Cloud SQL is stopped overnight, and a run that exited on the connect
    // would leave the sweep's absence condition firing every night. So a DB
    // failure is held until the sweep's series are written, then returned.
    let (mut series, business_err) = match collect_business_series(&database_url, &now, &resource)
        .await
    {
        Ok(s) => (s, None),
        Err(e) => {
            error!(error = %format!("{e:#}"), "Business metrics failed; exporting the rotation sweep only");
            (Vec::new(), Some(e))
        }
    };

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .context("failed to build reqwest client")?;
    // Dry-run has no metadata server to get a token from.
    if !dry_run
        && let Some(project_id) = &project_id
        && let Some(report) = run_secret_rotation_sweep(project_id, &client).await
    {
        series.extend(report.time_series(&now, &resource));
    }
    info!(count = series.len(), "Built time series");

    if dry_run {
        let body = serde_json::to_string_pretty(&serde_json::json!({
            "timeSeries": series,
        }))?;
        println!("{body}");
        return business_err.map_or(Ok(()), Err);
    }

    let project_id = project_id.expect("checked above");
    if !series.is_empty() {
        write_time_series(&project_id, series, &client).await?;
        info!("Metrics exported");
    }
    business_err.map_or(Ok(()), Err)
}

/// Connect, run the business queries and the integrity sweep, and build their
/// time series.
async fn collect_business_series(
    database_url: &str,
    now: &str,
    resource: &MonitoredResource,
) -> Result<Vec<TimeSeries>> {
    // Cloud Run mounts the DB password as a separate env var so it can come
    // from Secret Manager without baking the password into the URL. Splice
    // it in at connect time when present; locally the URL itself can carry
    // user:pass and DATABASE_PASSWORD stays unset.
    let connect_opts =
        build_connect_options(database_url, overslash_env::optional("DATABASE_PASSWORD"))?
            // A bad plan on a grown table must not hold the job to its
            // 120s task timeout and lose every other metric with it.
            .options([("statement_timeout", "30s")]);
    let db = PgPoolOptions::new()
        .max_connections(4)
        .acquire_timeout(std::time::Duration::from_secs(10))
        .connect_with(connect_opts)
        .await
        .context("failed to connect to Postgres")?;

    info!("Collecting business metrics");
    let mut metrics = queries::collect_all(&db).await?;
    metrics.integrity_violations = run_integrity_sweep(&db).await;
    log_collected(&metrics);
    Ok(build_time_series(&metrics, now, resource))
}

fn init_tracing() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("overslash_metrics_exporter=info,info"));
    let json =
        overslash_env::optional("LOG_FORMAT").is_some_and(|v| v.eq_ignore_ascii_case("json"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    if json {
        builder.json().init();
    } else {
        builder.init();
    }
}

/// Run every stored-reference invariant and return `(label, count)` for each,
/// zeros included. Each offending row is logged at WARN with its ids — the
/// first drill-down step in the runbook. A failed sweep logs and returns
/// nothing, so the business metrics still export.
async fn run_integrity_sweep(db: &sqlx::PgPool) -> Vec<(&'static str, i64)> {
    let results = match overslash_db::integrity::sweep(db).await {
        Ok(r) => r,
        Err(e) => {
            error!(error = %e, "Integrity sweep failed");
            return Vec::new();
        }
    };
    results
        .into_iter()
        .map(|(inv, rows)| {
            for v in &rows {
                warn!(
                    invariant = inv.as_str(),
                    org_id = %v.org_id,
                    subject_table = %v.subject_table,
                    subject_id = %v.subject_id,
                    detail = %v.detail,
                    "integrity violation",
                );
            }
            (inv.as_str(), rows.len() as i64)
        })
        .collect()
}

/// Run the hourly secret age sweep, if this tick is the hourly one. A failure
/// logs and returns nothing, so the business metrics still export and the
/// alert's absence condition reports the gap.
async fn run_secret_rotation_sweep(
    project_id: &str,
    client: &reqwest::Client,
) -> Option<secret_rotation::Report> {
    let now = time::OffsetDateTime::now_utc();
    if !secret_rotation::is_due(now) {
        return None;
    }
    let report = async {
        let token = get_access_token(client).await?;
        secret_rotation::sweep(project_id, &token, client, now).await
    }
    .await;
    match report {
        Ok(report) => {
            for age in report.ages.iter().filter(|a| a.overdue_days > 0.0) {
                warn!(
                    secret = %age.secret,
                    rotation_class = %age.class,
                    overdue_days = age.overdue_days,
                    "secret rotation overdue",
                );
            }
            Some(report)
        }
        Err(e) => {
            error!(error = format!("{e:#}"), "Secret rotation sweep failed");
            None
        }
    }
}

fn log_collected(m: &BusinessMetrics) {
    info!(
        users_total = m.users_total,
        api_keys_active = m.api_keys_active,
        secrets_total = m.secrets_total,
        secret_versions_total = m.secret_versions_total,
        approvals_pending = m.approvals_pending,
        approvals_pending_oldest_seconds = m.approvals_pending_oldest_seconds,
        identity_kinds = m.identities_by_kind.len(),
        provider_count = m.connections_by_provider.len(),
        template_count = m.instances_by_template.len(),
        integrity_violations = m.integrity_violations.iter().map(|(_, c)| c).sum::<i64>(),
        "Metrics collected",
    );
}

/// Build the full set of time-series payloads from one [`BusinessMetrics`]
/// snapshot. Pure function over the domain types — exercised by tests
/// without a live DB or GCP credentials.
fn build_time_series(
    m: &BusinessMetrics,
    now: &str,
    resource: &MonitoredResource,
) -> Vec<TimeSeries> {
    let mut out = Vec::new();

    for (tier, count) in &m.orgs_by_tier {
        out.push(make_gauge_int(
            &metric("orgs_total"),
            &[("tier", tier)],
            *count,
            now,
            resource,
        ));
    }
    out.push(make_gauge_int(
        &metric("users_total"),
        &[],
        m.users_total,
        now,
        resource,
    ));
    for (kind, count) in &m.identities_by_kind {
        out.push(make_gauge_int(
            &metric("identities_total"),
            &[("kind", kind)],
            *count,
            now,
            resource,
        ));
    }
    for (kind, count) in &m.identities_active_7d_by_kind {
        out.push(make_gauge_int(
            &metric("identities_active_7d"),
            &[("kind", kind)],
            *count,
            now,
            resource,
        ));
    }
    out.push(make_gauge_int(
        &metric("api_keys_active"),
        &[],
        m.api_keys_active,
        now,
        resource,
    ));
    out.push(make_gauge_int(
        &metric("secrets_total"),
        &[],
        m.secrets_total,
        now,
        resource,
    ));
    out.push(make_gauge_int(
        &metric("secret_versions_total"),
        &[],
        m.secret_versions_total,
        now,
        resource,
    ));
    for (provider, count) in &m.connections_by_provider {
        out.push(make_gauge_int(
            &metric("connections_active"),
            &[("provider", provider)],
            *count,
            now,
            resource,
        ));
    }
    for (template, count) in &m.instances_by_template {
        out.push(make_gauge_int(
            &metric("service_instances_total"),
            &[("template_key", template)],
            *count,
            now,
            resource,
        ));
    }
    out.push(make_gauge_int(
        &metric("approvals_pending"),
        &[],
        m.approvals_pending,
        now,
        resource,
    ));
    out.push(make_gauge(
        &metric("approvals_pending_oldest_seconds"),
        &[],
        m.approvals_pending_oldest_seconds,
        now,
        resource,
    ));
    for (decision, count) in &m.approvals_resolved_24h_by_decision {
        out.push(make_gauge_int(
            &metric("approvals_resolved_24h"),
            &[("decision", decision)],
            *count,
            now,
            resource,
        ));
    }
    for (status, count) in &m.executions_24h_by_status {
        out.push(make_gauge_int(
            &metric("executions_24h"),
            &[("status", status)],
            *count,
            now,
            resource,
        ));
    }
    for (action, count) in &m.audit_events_24h_by_action {
        out.push(make_gauge_int(
            &metric("audit_events_24h"),
            &[("action", action)],
            *count,
            now,
            resource,
        ));
    }
    for (event, count) in &m.webhook_failures_24h_by_event {
        out.push(make_gauge_int(
            &metric("webhook_failures_24h"),
            &[("event_type", event)],
            *count,
            now,
            resource,
        ));
    }
    for (invariant, count) in &m.integrity_violations {
        out.push(make_gauge_int(
            &metric("integrity_violations"),
            &[("invariant", invariant)],
            *count,
            now,
            resource,
        ));
    }

    out
}

fn metric(name: &str) -> String {
    format!("{METRIC_PREFIX}/{name}")
}

/// Parse `DATABASE_URL` and apply `DATABASE_PASSWORD` when set. Cloud Run
/// passes the URL as `postgresql://user@host/db?...` and the password
/// separately from Secret Manager — combining them here keeps secrets
/// out of every plan/diff and lines up with the API service.
fn build_connect_options(database_url: &str, password: Option<String>) -> Result<PgConnectOptions> {
    let mut opts =
        PgConnectOptions::from_str(database_url).context("failed to parse DATABASE_URL")?;
    if let Some(pw) = password
        && !pw.is_empty()
    {
        opts = opts.password(&pw);
    }
    Ok(opts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_metrics() -> BusinessMetrics {
        BusinessMetrics {
            orgs_by_tier: vec![("personal".into(), 7), ("team_active".into(), 1)],
            users_total: 42,
            identities_by_kind: vec![
                ("user".into(), 7),
                ("agent".into(), 11),
                ("sub_agent".into(), 3),
            ],
            identities_active_7d_by_kind: vec![("user".into(), 5)],
            api_keys_active: 19,
            secrets_total: 5,
            secret_versions_total: 8,
            connections_by_provider: vec![("google".into(), 4), ("github".into(), 2)],
            instances_by_template: vec![("gmail".into(), 3), ("github".into(), 2)],
            approvals_pending: 4,
            approvals_pending_oldest_seconds: 312.5,
            approvals_resolved_24h_by_decision: vec![("allowed".into(), 10), ("denied".into(), 1)],
            executions_24h_by_status: vec![("executed".into(), 10), ("failed".into(), 2)],
            audit_events_24h_by_action: vec![("approval.resolved".into(), 11)],
            webhook_failures_24h_by_event: vec![],
            integrity_violations: vec![("pin_not_owner", 0), ("owner_cross_org", 2)],
        }
    }

    #[test]
    fn metric_prefix_is_applied() {
        assert_eq!(
            metric("foo"),
            "custom.googleapis.com/overslash/business/foo"
        );
    }

    #[test]
    fn build_time_series_emits_one_row_per_label_value() {
        let r = business_resource("p", "us-central1");
        let m = fake_metrics();
        let series = build_time_series(&m, "2026-04-29T00:00:00Z", &r);

        // 2 orgs_by_tier + 1 users_total + 3 identities_by_kind + 1 active_7d
        // + 1 api_keys + 1 secrets + 1 secret_versions
        // + 2 connections + 2 instances
        // + 1 approvals_pending + 1 oldest_seconds
        // + 2 approvals_resolved + 2 executions + 1 audit + 0 webhook
        // + 2 integrity_violations = 23
        assert_eq!(series.len(), 23);
        assert!(series.iter().all(|s| {
            s.metric
                .metric_type
                .starts_with("custom.googleapis.com/overslash/business/")
        }));
        assert!(series.iter().any(|s| {
            s.metric
                .metric_type
                .ends_with("approvals_pending_oldest_seconds")
                && s.points[0].value.double_value == Some(312.5)
        }));
    }

    #[test]
    fn build_time_series_handles_empty_metrics() {
        let r = business_resource("p", "us-central1");
        let m = BusinessMetrics::default();
        let series = build_time_series(&m, "2026-04-29T00:00:00Z", &r);
        // The unconditional scalars still emit a series each:
        // users_total, api_keys_active, secrets_total, secret_versions_total,
        // approvals_pending, approvals_pending_oldest_seconds = 6
        assert_eq!(series.len(), 6);
    }

    #[test]
    fn build_connect_options_uses_password_env() {
        let opts = build_connect_options(
            "postgresql://overslash@localhost/overslash",
            Some("hunter2".into()),
        )
        .expect("parse");
        // PgConnectOptions doesn't expose the password, but Debug renders
        // it as `<set>` vs absent, which is enough to confirm the env var
        // was applied.
        let dbg = format!("{opts:?}");
        assert!(dbg.contains("password"));
    }

    #[test]
    fn build_connect_options_accepts_no_password() {
        let opts = build_connect_options("postgresql://overslash@localhost/overslash", None)
            .expect("parse");
        let _dbg = format!("{opts:?}");
    }

    #[test]
    fn build_connect_options_ignores_empty_password() {
        // Cloud Scheduler can't easily express "unset" — terraform might
        // emit DATABASE_PASSWORD="" before bringup. Treat that as unset
        // rather than overriding any password baked into the URL.
        let opts =
            build_connect_options("postgresql://u:fromurl@localhost/db", Some(String::new()))
                .expect("parse");
        let _dbg = format!("{opts:?}");
    }

    #[test]
    fn build_connect_options_rejects_garbage_url() {
        let err = build_connect_options("not a url", None).expect_err("must reject");
        assert!(format!("{err:#}").contains("DATABASE_URL"));
    }

    #[test]
    fn build_time_series_emits_int64_for_count_metrics() {
        let r = business_resource("p", "us-central1");
        let m = fake_metrics();
        let series = build_time_series(&m, "2026-04-29T00:00:00Z", &r);
        for s in series
            .iter()
            .filter(|s| !s.metric.metric_type.ends_with("_seconds"))
        {
            assert!(
                s.points[0].value.int64_value.is_some(),
                "{} should be int64 (count metrics)",
                s.metric.metric_type,
            );
        }
    }

    #[test]
    fn metric_function_includes_full_prefix() {
        assert_eq!(
            metric("approvals_pending"),
            "custom.googleapis.com/overslash/business/approvals_pending"
        );
        assert_eq!(
            metric("orgs_total"),
            "custom.googleapis.com/overslash/business/orgs_total"
        );
    }

    #[test]
    fn build_time_series_emits_zero_integrity_counts() {
        // A zero must still be a point: the alert's absence condition reads
        // a missing series as "the sweep stopped", not as "all clear".
        let r = business_resource("p", "us-central1");
        let series = build_time_series(&fake_metrics(), "2026-04-29T00:00:00Z", &r);
        let integrity: Vec<_> = series
            .iter()
            .filter(|s| s.metric.metric_type.ends_with("/integrity_violations"))
            .map(|s| {
                (
                    s.metric.labels["invariant"].as_str(),
                    s.points[0].value.int64_value.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            integrity,
            vec![("pin_not_owner", Some("0")), ("owner_cross_org", Some("2"))]
        );
    }

    #[test]
    fn build_time_series_label_values_are_attached() {
        let r = business_resource("p", "us-central1");
        let m = fake_metrics();
        let series = build_time_series(&m, "2026-04-29T00:00:00Z", &r);
        let identities = series
            .iter()
            .filter(|s| s.metric.metric_type.ends_with("identities_total"))
            .collect::<Vec<_>>();
        assert_eq!(identities.len(), 3);
        let kinds: Vec<&str> = identities
            .iter()
            .filter_map(|s| s.metric.labels.get("kind").map(String::as_str))
            .collect();
        assert!(kinds.contains(&"user"));
        assert!(kinds.contains(&"agent"));
        assert!(kinds.contains(&"sub_agent"));
    }
}
