use clap::{Args, Parser, Subcommand};

mod common;
mod inbox;
mod mcp;
mod mcp_login;
mod reencrypt;
mod serve;
mod services;
mod watch;
mod web;

#[derive(Parser)]
#[command(
    name = "overslash",
    bin_name = "overslash",
    version = common::version(),
    about = "Overslash — identity & authentication gateway for AI agents",
    long_about = "Overslash ships as a single binary with three integration surfaces: \
the REST API (`serve`), the API plus embedded dashboard (`web`), \
and the MCP stdio server (`mcp`)."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Start the REST API only (cloud mode — dashboard hosted separately).
    Serve {
        /// Address to bind on. Precedence: --host > HOST > 0.0.0.0.
        #[arg(long)]
        host: Option<String>,
        /// Port to bind on. Precedence: --port > PORT > 8080.
        #[arg(long)]
        port: Option<u16>,
    },
    /// Start the REST API and serve the embedded dashboard same-origin (self-hosted mode).
    Web {
        /// Address to bind on. Precedence: --host > HOST > 0.0.0.0.
        #[arg(long)]
        host: Option<String>,
        /// Port to bind on. Precedence: --port > OVERSLASH_WEB_PORT > PORT > 7171.
        #[arg(long)]
        port: Option<u16>,
    },
    /// Watch a pending approval until it resolves (or times out), then exit.
    ///
    /// Polls GET /v1/approvals/{id} and writes the final JSON to stdout.
    /// Exit code: 0 = allowed, 1 = denied/expired/timeout, 2 = error.
    Watch {
        /// Approval UUID to watch.
        approval_id: String,
        /// Maximum time to wait, e.g. "15m", "1h", "900s". Default: 15m.
        #[arg(long, default_value = "15m")]
        timeout: String,
        /// Poll interval, e.g. "3s", "10s". Default: 3s.
        #[arg(long, default_value = "3s")]
        poll: String,
        /// Profile name (reads `~/.config/overslash/mcp.<profile>.json`).
        #[arg(long)]
        profile: Option<String>,
        /// Override the config path entirely.
        #[arg(long, env = "OVERSLASH_MCP_CONFIG")]
        config: Option<std::path::PathBuf>,
    },
    /// Show everything waiting on this identity, as a JSON event array.
    ///
    /// Three event types: `approval_needed` (someone in your subtree is
    /// blocked and you can resolve it), `ready_to_call` (your approved action
    /// is waiting to be dispatched), and `result_unread` (your action already
    /// ran — fetch the output with `overslash get-result`).
    ///
    /// Exit code: 0 = ok (an empty inbox is still success), 2 = error.
    Inbox {
        /// Suppress the human-readable summary on stderr (stdout is always
        /// pure JSON regardless).
        #[arg(long)]
        quiet: bool,
        /// Profile name (reads `~/.config/overslash/mcp.<profile>.json`).
        #[arg(long)]
        profile: Option<String>,
        /// Override the config path entirely.
        #[arg(long, env = "OVERSLASH_MCP_CONFIG")]
        config: Option<std::path::PathBuf>,
    },
    /// Fetch the outcome of a previously-approved action.
    ///
    /// Dispatching it again won't work — `POST /v1/approvals/{id}/call`
    /// answers 409 once the execution is terminal. This is also the only call
    /// that marks the output as read, so it stops showing up in
    /// `overslash inbox`.
    ///
    /// A gated call made with `execution: "async"` runs on the worker once it
    /// is triggered, so it stays "in flight" for a while: poll with
    /// `until overslash get-result "$id"; do sleep 2; done`.
    ///
    /// Exit code: 0 = executed, 1 = failed/cancelled/expired or still in
    /// flight, 2 = error.
    #[command(name = "get-result")]
    GetResult {
        /// Approval UUID whose execution result to fetch.
        approval_id: String,
        /// Profile name (reads `~/.config/overslash/mcp.<profile>.json`).
        #[arg(long)]
        profile: Option<String>,
        /// Override the config path entirely.
        #[arg(long, env = "OVERSLASH_MCP_CONFIG")]
        config: Option<std::path::PathBuf>,
    },
    /// Fetch the outcome of an async action call.
    ///
    /// The id comes from the `execution_id` field of an
    /// `{"status":"accepted"}` response to a call made with
    /// `execution: "async"`. Reading it is also what marks the output as read.
    ///
    /// Exit code: 0 = executed, 1 = failed/cancelled/expired or still in
    /// flight, 2 = error. `pending` and `executing` are deliberately non-zero
    /// so `until overslash get-execution "$id"; do sleep 2; done` terminates
    /// on success and only on success.
    #[command(name = "get-execution")]
    GetExecution {
        /// Execution UUID whose outcome to fetch.
        execution_id: String,
        /// Profile name (reads `~/.config/overslash/mcp.<profile>.json`).
        #[arg(long)]
        profile: Option<String>,
        /// Override the config path entirely.
        #[arg(long, env = "OVERSLASH_MCP_CONFIG")]
        config: Option<std::path::PathBuf>,
    },
    /// MCP server and configuration helper.
    Mcp {
        #[command(subcommand)]
        command: Option<McpCommand>,
        /// Profile name (reads/writes `~/.config/overslash/mcp.<profile>.json`).
        #[arg(long, global = true)]
        profile: Option<String>,
        /// Override the config path entirely.
        #[arg(long, env = "OVERSLASH_MCP_CONFIG", global = true)]
        config: Option<std::path::PathBuf>,
    },
    /// List and call services.
    Services {
        #[command(subcommand)]
        command: ServicesCommand,
        /// Profile name (reads `~/.config/overslash/mcp.<profile>.json`).
        #[arg(long)]
        profile: Option<String>,
        /// Override the config path entirely.
        #[arg(long, env = "OVERSLASH_MCP_CONFIG")]
        config: Option<std::path::PathBuf>,
    },
    /// Call a service action (shortcut for `services call`).
    Call {
        #[command(flatten)]
        fields: CallFields,
        /// Profile name (reads `~/.config/overslash/mcp.<profile>.json`).
        #[arg(long)]
        profile: Option<String>,
        /// Override the config path entirely.
        #[arg(long, env = "OVERSLASH_MCP_CONFIG")]
        config: Option<std::path::PathBuf>,
    },
    /// Operator commands (runbook-driven, not for day-to-day use).
    Admin {
        #[command(subcommand)]
        command: AdminCommand,
    },
}

#[derive(Subcommand)]
enum AdminCommand {
    /// Re-encrypt every ciphertext at rest under the active master key.
    ///
    /// Refuses to run unless `SECRETS_ENCRYPTION_KEY_PREVIOUS` is set, so
    /// the only legitimate context is the middle step of a master-key
    /// rotation: previous deploy added the new key as active and kept the
    /// old key as previous; this command rotates ciphertext; next deploy
    /// drops the previous key. Runbook forthcoming.
    Reencrypt {
        /// Decrypt + re-encrypt in memory but never write back. Surfaces
        /// rows that would fail (e.g. tagged with a third unknown key)
        /// without mutating state.
        #[arg(long)]
        dry_run: bool,
        /// Rows fetched per batch. Default 500.
        #[arg(long, default_value_t = 500)]
        batch: usize,
    },
}

#[derive(Subcommand)]
enum ServicesCommand {
    /// List all service instances visible to this identity.
    List,
    /// Call a service action.
    Call {
        #[command(flatten)]
        fields: CallFields,
    },
}

/// Shared fields for `call` and `services call`.
#[derive(Args)]
struct CallFields {
    /// Service instance name or UUID (Mode C).
    #[arg(long)]
    service: Option<String>,
    /// Action key (Mode C).
    #[arg(long)]
    action: Option<String>,
    /// Action parameter as key=value (repeatable; value is JSON or plain string).
    #[arg(long = "param", value_name = "KEY=VALUE")]
    params: Vec<String>,
    /// Raw URL to call (Mode A).
    #[arg(long)]
    url: Option<String>,
    /// HTTP method for raw call (Mode A, default GET).
    #[arg(long)]
    method: Option<String>,
    /// Extra request header as key:value (repeatable, Mode A).
    #[arg(long = "header", value_name = "KEY:VALUE")]
    headers: Vec<String>,
    /// Raw request body string (Mode A).
    #[arg(long)]
    body: Option<String>,
    /// jq expression to filter the response body.
    #[arg(long)]
    filter: Option<String>,
}

#[derive(Subcommand)]
enum McpCommand {
    /// Authenticate against an Overslash deployment via OAuth 2.1 and
    /// persist the resulting token in `~/.config/overslash/mcp.json`.
    Login {
        /// Server URL (e.g. https://acme.overslash.dev). Prompted if omitted.
        #[arg(long)]
        server: Option<String>,
        /// Force a fresh client registration + consent even if a token is
        /// already configured.
        #[arg(long)]
        re_auth: bool,
    },
}

/// Parse a port env var, returning `None` when unset, empty or unparseable.
fn env_port(name: &str) -> Option<u16> {
    overslash_env::parse_opt(name)
}

/// Resolve the bind address: flag, then `HOST`, then the default.
///
/// Deliberately *not* clap's `env = "HOST"`. Clap treats `HOST=""` as a value
/// and lets it beat `default_value`, which binds the server to `":8080"` —
/// the same empty-means-present bug the rest of the config boundary was
/// fixed for, arriving through the argument parser instead.
fn resolve_host(flag: Option<String>) -> String {
    flag.filter(|h| !h.trim().is_empty())
        .or_else(|| overslash_env::optional("HOST"))
        .unwrap_or_else(|| "0.0.0.0".into())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Before any TLS client exists: post-quantum-first aws-lc-rs as the
    // process default (crates/overslash-tls).
    overslash_tls::install_default_provider();
    // Load .env BEFORE the args are resolved, so the env fallbacks behind
    // --host / --port (and clap's own `env = "…"` flags elsewhere) see values
    // from the dotenv file rather than only the real process env.
    //
    // Load .env.local first and .env second: dotenvy is first-wins (it never
    // overwrites an existing env var), so a worktree's .env.local (written by
    // bin/worktree-env.sh) takes precedence over the repo-default .env.
    let _ = dotenvy::from_filename(".env.local");
    let _ = dotenvy::dotenv();
    let cli = Cli::parse();
    match cli.command {
        Command::Serve { host, port } => {
            let host = resolve_host(host);
            let port = port.or_else(|| env_port("PORT")).unwrap_or(8080);
            common::bootstrap_server();
            serve::run(host, port).await
        }
        Command::Web { host, port } => {
            let host = resolve_host(host);
            common::bootstrap_server();
            // Precedence (CLI convention: explicit flag wins over env):
            //   1. --port (from the user)
            //   2. OVERSLASH_WEB_PORT — worktree-isolated port written by
            //      bin/worktree-env.sh into .env.local so the bare binary
            //      doesn't collide with sibling worktrees or the Docker API
            //      container (which uses API_HOST_PORT / internal :3000).
            //   3. PORT — legacy fallback from .env / shell env.
            //   4. 7171 default.
            let effective_port = port
                .or_else(|| env_port("OVERSLASH_WEB_PORT"))
                .or_else(|| env_port("PORT"))
                .unwrap_or(7171);
            web::run(host, effective_port).await
        }
        Command::Watch {
            approval_id,
            timeout,
            poll,
            profile,
            config,
        } => {
            common::bootstrap_cli();
            let path = mcp::resolve_config_path(profile, config)?;
            watch::run(path, approval_id, timeout, poll).await
        }
        Command::Inbox {
            quiet,
            profile,
            config,
        } => {
            common::bootstrap_cli();
            let path = mcp::resolve_config_path(profile, config)?;
            inbox::events(path, quiet).await
        }
        Command::GetResult {
            approval_id,
            profile,
            config,
        } => {
            common::bootstrap_cli();
            let path = mcp::resolve_config_path(profile, config)?;
            inbox::get_result(path, approval_id).await
        }
        Command::GetExecution {
            execution_id,
            profile,
            config,
        } => {
            common::bootstrap_cli();
            let path = mcp::resolve_config_path(profile, config)?;
            inbox::get_execution(path, execution_id).await
        }
        Command::Mcp {
            command,
            profile,
            config,
        } => {
            let path = mcp::resolve_config_path(profile, config)?;
            match command {
                None => {
                    common::bootstrap_mcp();
                    mcp::run_stdio(path).await
                }
                Some(McpCommand::Login { server, re_auth }) => {
                    common::bootstrap_cli();
                    mcp_login::run(path, server, re_auth).await
                }
            }
        }
        Command::Services {
            command,
            profile,
            config,
        } => {
            common::bootstrap_cli();
            let path = mcp::resolve_config_path(profile, config)?;
            match command {
                ServicesCommand::List => services::list(path).await,
                ServicesCommand::Call { fields } => {
                    services::call(path, fields_into_call_args(fields)?).await
                }
            }
        }
        Command::Call {
            fields,
            profile,
            config,
        } => {
            common::bootstrap_cli();
            let path = mcp::resolve_config_path(profile, config)?;
            services::call(path, fields_into_call_args(fields)?).await
        }
        Command::Admin { command } => match command {
            AdminCommand::Reencrypt { dry_run, batch } => {
                common::bootstrap_server();
                reencrypt::run(overslash_api::services::key_rotation::Options { dry_run, batch })
                    .await
            }
        },
    }
}

fn fields_into_call_args(fields: CallFields) -> anyhow::Result<services::CallArgs> {
    let params = fields
        .params
        .iter()
        .map(|s| services::parse_param(s))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let headers = fields
        .headers
        .iter()
        .map(|s| services::parse_header(s))
        .collect::<anyhow::Result<Vec<_>>>()?;
    Ok(services::CallArgs {
        service: fields.service,
        action: fields.action,
        params,
        url: fields.url,
        method: fields.method,
        headers,
        body: fields.body,
        filter: fields.filter,
    })
}

#[cfg(test)]
mod cli_tests {
    use super::*;
    use clap::Parser;
    use std::sync::Mutex;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(args).unwrap_or_else(|e| panic!("parse {args:?}: {e}"))
    }

    #[test]
    fn serve_parses_with_defaults() {
        let cli = parse(&["overslash", "serve"]);
        if let Command::Serve { host, port } = cli.command {
            // Both `None` so `HOST` / `PORT` can still participate; the
            // defaults live in `resolve_host` / the `unwrap_or` at the call.
            assert_eq!(host, None);
            assert_eq!(port, None);
        } else {
            panic!("expected Serve");
        }
    }

    #[test]
    fn serve_parses_flags() {
        let cli = parse(&[
            "overslash",
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            "9001",
        ]);
        if let Command::Serve { host, port } = cli.command {
            assert_eq!(host.as_deref(), Some("127.0.0.1"));
            assert_eq!(port, Some(9001));
        } else {
            panic!("expected Serve");
        }
    }

    #[test]
    fn web_parses() {
        let cli = parse(&["overslash", "web", "--port", "18080"]);
        if let Command::Web { port, .. } = cli.command {
            assert_eq!(port, Some(18080));
        } else {
            panic!("expected Web");
        }
    }

    #[test]
    fn web_port_defaults_to_none_so_env_can_participate() {
        let cli = parse(&["overslash", "web"]);
        if let Command::Web { port, .. } = cli.command {
            assert!(port.is_none(), "port must be None when --port is absent");
        } else {
            panic!("expected Web");
        }
    }

    // Precedence helper mirrors main(): --port > OVERSLASH_WEB_PORT > PORT > 7171.
    fn resolve_web_port(
        cli_port: Option<u16>,
        web_env: Option<&str>,
        port_env: Option<&str>,
    ) -> u16 {
        cli_port
            .or_else(|| web_env.and_then(|v| v.parse().ok()))
            .or_else(|| port_env.and_then(|v| v.parse().ok()))
            .unwrap_or(7171)
    }

    #[test]
    fn web_port_cli_flag_beats_env() {
        // The Sentry-flagged regression: an explicit --port must not be
        // silently overridden by OVERSLASH_WEB_PORT from .env.local.
        let got = resolve_web_port(Some(9001), Some("20425"), Some("3000"));
        assert_eq!(got, 9001);
    }

    #[test]
    fn web_port_overslash_web_port_beats_port_env() {
        let got = resolve_web_port(None, Some("20425"), Some("3000"));
        assert_eq!(got, 20425);
    }

    #[test]
    fn web_port_falls_back_to_port_env_then_default() {
        assert_eq!(resolve_web_port(None, None, Some("3000")), 3000);
        assert_eq!(resolve_web_port(None, None, None), 7171);
    }

    #[test]
    fn web_port_ignores_unparseable_env_values() {
        // If OVERSLASH_WEB_PORT is garbage, skip it and try PORT next.
        let got = resolve_web_port(None, Some("not-a-port"), Some("3000"));
        assert_eq!(got, 3000);
    }

    #[test]
    fn mcp_bare_has_no_subcommand() {
        let cli = parse(&["overslash", "mcp"]);
        if let Command::Mcp {
            command, profile, ..
        } = cli.command
        {
            assert!(command.is_none());
            assert!(profile.is_none());
        } else {
            panic!("expected Mcp");
        }
    }

    #[test]
    fn mcp_login_with_profile_and_server() {
        let cli = parse(&[
            "overslash",
            "mcp",
            "--profile",
            "work",
            "login",
            "--server",
            "https://x.y",
        ]);
        if let Command::Mcp {
            command, profile, ..
        } = cli.command
        {
            assert_eq!(profile.as_deref(), Some("work"));
            match command {
                Some(McpCommand::Login { server, re_auth }) => {
                    assert_eq!(server.as_deref(), Some("https://x.y"));
                    assert!(!re_auth);
                }
                _ => panic!("expected Login"),
            }
        } else {
            panic!("expected Mcp");
        }
    }

    #[test]
    fn mcp_login_reauth_flag() {
        let cli = parse(&["overslash", "mcp", "login", "--re-auth"]);
        if let Command::Mcp {
            command: Some(McpCommand::Login { re_auth, .. }),
            ..
        } = cli.command
        {
            assert!(re_auth);
        } else {
            panic!("expected Login re-auth");
        }
    }

    #[test]
    fn inbox_parses_with_defaults() {
        let cli = parse(&["overslash", "inbox"]);
        if let Command::Inbox { quiet, profile, .. } = cli.command {
            assert!(!quiet);
            assert!(profile.is_none());
        } else {
            panic!("expected Inbox");
        }
    }

    #[test]
    fn inbox_quiet_and_profile() {
        let cli = parse(&["overslash", "inbox", "--quiet", "--profile", "work"]);
        if let Command::Inbox { quiet, profile, .. } = cli.command {
            assert!(quiet);
            assert_eq!(profile.as_deref(), Some("work"));
        } else {
            panic!("expected Inbox");
        }
    }

    #[test]
    fn get_result_takes_positional_approval_id() {
        // Kebab-case on the wire, GetResult in the enum — assert the rename
        // so a future `#[command(name = …)]` drop is caught here.
        let cli = parse(&["overslash", "get-result", "abc-123"]);
        if let Command::GetResult { approval_id, .. } = cli.command {
            assert_eq!(approval_id, "abc-123");
        } else {
            panic!("expected GetResult");
        }
    }

    #[test]
    fn get_result_requires_an_approval_id() {
        assert!(Cli::try_parse_from(["overslash", "get-result"]).is_err());
    }

    #[test]
    fn bad_subcommand_errors() {
        let r = Cli::try_parse_from(["overslash", "bogus"]);
        assert!(r.is_err());
    }

    /// `resolve_host` exists because clap's `env = "HOST"` treats `HOST=""`
    /// as a value and lets it beat `default_value`, binding the server to
    /// `":8080"`. These cover the precedence it replaces that with:
    /// `--host` > `HOST` > `0.0.0.0`.
    ///
    /// Every case pins `HOST` explicitly. The function falls through to the
    /// variable whenever the flag is blank, so a `HOST` inherited from the
    /// runner's shell would otherwise decide the result.
    fn with_host<R>(host: Option<&str>, f: impl FnOnce() -> R) -> R {
        static HOST_LOCK: Mutex<()> = Mutex::new(());
        let guard = HOST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: HOST_LOCK serialises env mutation across this cohort.
        unsafe {
            match host {
                Some(v) => std::env::set_var("HOST", v),
                None => std::env::remove_var("HOST"),
            }
        }
        let out = f();
        unsafe {
            std::env::remove_var("HOST");
        }
        // Released before the caller asserts: a panic inside the guard would
        // poison the mutex and mask the real failure in every sibling.
        drop(guard);
        out
    }

    #[test]
    fn resolve_host_prefers_the_flag_over_the_variable() {
        let got = with_host(Some("10.0.0.1"), || resolve_host(Some("127.0.0.1".into())));
        assert_eq!(got, "127.0.0.1");
    }

    #[test]
    fn resolve_host_uses_the_variable_when_there_is_no_flag() {
        let got = with_host(Some("10.0.0.1"), || resolve_host(None));
        assert_eq!(got, "10.0.0.1");
    }

    #[test]
    fn resolve_host_falls_back_to_the_default_for_a_blank_flag() {
        // `--host ""` and `--host "   "` are both "the operator said nothing",
        // so the variable gets its turn — and with none set, the default.
        let (empty, spaces) = with_host(None, || {
            (
                resolve_host(Some(String::new())),
                resolve_host(Some("   ".into())),
            )
        });
        assert_eq!(empty, "0.0.0.0");
        assert_eq!(spaces, "0.0.0.0");
    }

    #[test]
    fn resolve_host_treats_an_empty_variable_as_unset() {
        // The bug this replaced: clap let `HOST=""` beat `default_value`,
        // and the server bound to ":8080".
        let got = with_host(Some(""), || resolve_host(None));
        assert_eq!(got, "0.0.0.0");
    }

    #[test]
    fn resolve_host_defaults_when_neither_flag_nor_variable_is_set() {
        let got = with_host(None, || resolve_host(None));
        assert_eq!(got, "0.0.0.0");
    }
}
