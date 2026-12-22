mod audit;
mod audit_fetches;
mod audit_javascript;
mod audit_javascript_fetches;
mod audit_packages;
mod audit_patterns;
mod audit_python;
mod audit_python_fetches;
mod audit_shell;
mod audit_source;
mod audited_actions;
mod auth;
mod config;
mod github;
mod output;
mod pin;
mod score;
mod update;
mod workflow;
mod workflow_fingerprint;

use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::Shell;
use colored::control;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Clone, Copy, PartialEq, clap::ValueEnum)]
enum ColorMode {
    Always,
    Auto,
    Never,
}

#[derive(Parser)]
#[command(
    name = "pinprick",
    about = "GitHub Actions supply chain security",
    version,
    propagate_version = true
)]
struct Cli {
    /// When to use colors
    #[arg(long, default_value = "auto", global = true)]
    color: ColorMode,

    /// Output as JSON
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Audit actions for runtime fetch risks
    Audit {
        /// Repository root
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Show every matched outbound-call pattern, including ones that
        /// passed the version check (useful for CI audit logs)
        #[arg(short, long)]
        verbose: bool,

        /// Output findings as SARIF 2.1.0 (for github/codeql-action/upload-sarif)
        #[arg(long)]
        sarif: bool,

        /// Ignore the scanned repository's .pinprick.toml and use the global
        /// config (or defaults) — for auditing repositories you don't control
        #[arg(long)]
        no_repo_config: bool,

        /// Ignore the audited-actions catalog (bundled, local cache, and
        /// remote) and scan every action fresh — for re-verifying catalog
        /// entries against the current detection rules
        #[arg(long)]
        no_audited_catalog: bool,
    },
    /// Remove locally cached audit results
    Clean,
    /// Generate shell completions
    Completions {
        /// Shell to generate completions for
        shell: Shell,
    },
    /// Pin action references to full SHAs
    Pin {
        /// Repository root
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Write changes to files (default is dry-run)
        #[arg(long = "write")]
        apply: bool,
    },
    /// Score a repository's Actions supply chain posture
    Score {
        /// Repository root
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Emit a self-contained HTML report to stdout (mutually exclusive
        /// with --json)
        #[arg(long)]
        html: bool,

        /// Emit a shields.io endpoint-badge JSON document to stdout
        /// (mutually exclusive with --json and --html)
        #[arg(long)]
        badge: bool,

        /// Ignore the scanned repository's .pinprick.toml and use the global
        /// config (or defaults) — for scoring repositories you don't control
        #[arg(long)]
        no_repo_config: bool,
    },
    /// Check for updates to pinned actions
    Update {
        /// Repository root
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Write changes to files (default is dry-run)
        #[arg(long = "write")]
        apply: bool,

        /// Only check actions whose owner/repo contains this substring
        /// (e.g., `actions/checkout`, `actions/` for the whole org)
        #[arg(long, value_name = "PATTERN")]
        only: Option<String>,
    },
    /// Fingerprint workflow context while allowing named actions' SHA updates
    WorkflowFingerprint {
        /// Repository root
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Repository-relative workflow path
        #[arg(long)]
        workflow: String,

        /// Exact owner/repo[/subpath] whose pinned revision may change (repeatable)
        #[arg(long = "ignore-action-revision", required = true)]
        actions: Vec<String>,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    if std::env::args_os()
        .nth(1)
        .is_some_and(|argument| argument == audit_javascript::WORKER_ARGUMENT)
    {
        return audit_javascript::run_worker();
    }
    if std::env::args_os()
        .nth(1)
        .is_some_and(|argument| argument == audit_python::WORKER_ARGUMENT)
    {
        return audit_python::run_worker(false);
    }
    if std::env::args_os()
        .nth(1)
        .is_some_and(|argument| argument == audit_python::FETCH_WORKER_ARGUMENT)
    {
        return audit_python::run_worker(true);
    }
    let cli = Cli::parse();

    match cli.color {
        ColorMode::Always => control::set_override(true),
        ColorMode::Never => control::set_override(false),
        ColorMode::Auto => {}
    }

    // clap can't enforce these conflicts: --json is a global arg on the parent
    // command, and conflicts_with does not reach across the subcommand boundary.
    let conflict_error = match &cli.command {
        Command::Audit { sarif: true, .. } if cli.json => {
            Some("--sarif cannot be combined with --json")
        }
        Command::Score { html: true, .. } if cli.json => {
            Some("--html cannot be combined with --json")
        }
        Command::Score { badge: true, .. } if cli.json => {
            Some("--badge cannot be combined with --json")
        }
        Command::Score {
            html: true,
            badge: true,
            ..
        } => Some("--badge cannot be combined with --html"),
        _ => None,
    };
    if let Some(message) = conflict_error {
        let err = serde_json::json!({ "error": message });
        eprintln!("{err}");
        return ExitCode::from(2);
    }

    let result = match &cli.command {
        Command::Audit {
            path,
            verbose,
            sarif,
            no_repo_config,
            no_audited_catalog,
        } => {
            let config = config::Config::load(path, !no_repo_config);
            audit::run(
                path,
                cli.json,
                *sarif,
                *verbose,
                *no_audited_catalog,
                &config,
            )
            .await
        }
        Command::Clean => clean_cache(cli.json),
        Command::Completions { shell } => {
            clap_complete::generate(
                *shell,
                &mut Cli::command(),
                "pinprick",
                &mut std::io::stdout(),
            );
            return ExitCode::SUCCESS;
        }
        Command::Pin { path, apply } => pin::run(path, cli.json, *apply).await,
        Command::Score {
            path,
            html,
            badge,
            no_repo_config,
        } => score::run(path, cli.json, *html, *badge, *no_repo_config).await,
        Command::Update { path, apply, only } => {
            update::run(path, *apply, cli.json, only.as_deref()).await
        }
        Command::WorkflowFingerprint {
            path,
            workflow,
            actions,
        } => workflow_fingerprint::run(path, workflow, actions, cli.json),
    };

    match result {
        Ok(code) => code,
        Err(e) => {
            if cli.json {
                let err = serde_json::json!({ "error": format!("{e:#}") });
                eprintln!("{err}");
            } else {
                eprintln!("error: {e:#}");
            }
            ExitCode::from(2)
        }
    }
}

fn clean_cache(json: bool) -> anyhow::Result<ExitCode> {
    let removed = match audited_actions::cache_dir() {
        Some(dir) => match std::fs::remove_dir_all(&dir) {
            Ok(()) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(anyhow::anyhow!("Could not remove audit cache: {error}")),
        },
        None => false,
    };
    if json {
        println!("{}", serde_json::json!({ "cleaned": removed }));
    } else if removed {
        println!("Cache cleaned.");
    } else {
        println!("Nothing to clean.");
    }
    Ok(ExitCode::SUCCESS)
}
