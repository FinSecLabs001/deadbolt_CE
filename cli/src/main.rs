mod config;
mod packs;

use std::{error::Error, ffi::OsString, io::Write, path::PathBuf, process::ExitCode, sync::Arc};

use clap::{Parser, Subcommand};
use config::{AppConfig, ConfigEnforcementMode};
use deadbolt_core::discovery::{ScanPaths, draft_policy, scan, sign_inventory, verify_inventory};
use deadbolt_core::{
    AuditSink, CircuitBreaker, EnforcementMode, EnvSecretBroker, JsonlHashChainSink,
    PolicyEvaluator, QuotaManager, QuotaMode, RegoEvaluator, SecretBroker, verify_audit_logs,
};
use deadbolt_http::HttpReverseProxy;
use deadbolt_mcp::McpStdioProxy;
use tokio::process::Command;
use tracing_subscriber::EnvFilter;

const NOTICE_TEXT: &str = include_str!("../../NOTICE");

#[derive(Debug, Parser)]
#[command(
    name = "deadbolt",
    version = concat!(
        env!("CARGO_PKG_VERSION"),
        "\n",
        "Deadbolt Community Edition (Apache-2.0) — Copyright © 2026 FinSec Labs Ltd. Provided AS-IS without warranty."
    ),
    about = "Policy-enforced MCP and HTTP proxy"
)]
struct Cli {
    /// Print the license and notice information.
    #[arg(long)]
    license: bool,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Generate a verified starter policy and configuration pack.
    Init {
        #[arg(long)]
        pack: String,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        force: bool,
    },
    /// Compile an AgentPolicy YAML file into validated Rego.
    Policy {
        #[command(subcommand)]
        command: PolicyCommands,
    },
    /// Run an MCP stdio server behind the policy proxy.
    WrapMcp {
        #[arg(long)]
        config: PathBuf,
        #[arg(long, value_enum)]
        mode: Option<ConfigEnforcementMode>,
        #[arg(last = true, required = true, num_args = 1..)]
        wrapped_command: Vec<OsString>,
    },
    /// Run the configured HTTP reverse proxy.
    ProxyHttp {
        #[arg(long)]
        config: PathBuf,
        #[arg(long, value_enum)]
        mode: Option<ConfigEnforcementMode>,
    },
    /// Verify every entry in a JSONL audit chain.
    VerifyAudit {
        #[arg(long, conflicts_with = "files")]
        file: Option<PathBuf>,
        #[arg(required_unless_present = "file", num_args = 1..)]
        files: Vec<PathBuf>,
    },
    /// Discover locally visible AI clients without network access or changes to discovered processes.
    /// Inventory output contains normalized executable/script paths and other secret-free pinning fields.
    Scan {
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        sign_config: Option<PathBuf>,
        /// Write an unapplied deny-by-default draft policy.
        #[arg(long)]
        draft_policy: Option<PathBuf>,
        /// Read process metadata from an alternate procfs root.
        #[arg(long)]
        proc_root: Option<PathBuf>,
    },
    /// Verify a signed scan using an independently trusted Ed25519 public key (hex).
    VerifyScan {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        public_key: String,
    },
}

#[derive(Debug, Subcommand)]
enum PolicyCommands {
    /// Compile a deadbolt.policy.yaml file to Rego.
    Compile {
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long = "out")]
        output: PathBuf,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.license {
        return print_license();
    }

    if let Err(error) = init_tracing() {
        eprintln!("deadbolt: could not initialize JSON logging: {error}");
        return ExitCode::FAILURE;
    }

    match execute(cli).await {
        Ok(code) => code,
        Err(error) => {
            eprintln!("deadbolt: {error}");
            ExitCode::FAILURE
        }
    }
}

fn print_license() -> ExitCode {
    print!("{NOTICE_TEXT}");
    ExitCode::SUCCESS
}

async fn execute(cli: Cli) -> Result<ExitCode, Box<dyn Error + Send + Sync>> {
    match cli.command.ok_or("a subcommand is required")? {
        Commands::Init { pack, out, force } => {
            let out = out.unwrap_or_else(|| PathBuf::from("."));
            let files = packs::generate(&out, &pack, force)
                .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
            for (path, digest) in files {
                println!("{path}\tsha256:{digest}");
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Policy { command } => match command {
            PolicyCommands::Compile { input, output } => {
                let yaml = std::fs::read_to_string(&input)?;
                let rego = deadbolt_compiler::compile_yaml(&yaml)?;
                std::fs::write(&output, rego)?;
                println!("compiled {} to {}", input.display(), output.display());
                Ok(ExitCode::SUCCESS)
            }
        },
        Commands::WrapMcp {
            config: config_path,
            mode,
            wrapped_command,
        } => {
            let config = AppConfig::load(&config_path)?;
            let response_scanner = config.response_scanner().with_shadow_mode(
                mode.is_some_and(|value| matches!(value, ConfigEnforcementMode::Shadow))
                    || config.enforcement_mode == ConfigEnforcementMode::Shadow,
            );
            let circuit_breaker = Arc::new(CircuitBreaker::new(
                config.circuit_breaker.clone(),
                mode.is_some_and(|value| matches!(value, ConfigEnforcementMode::Shadow))
                    || config.enforcement_mode == ConfigEnforcementMode::Shadow,
            ));
            let risk_verifier = config.risk_signal_verifier()?;
            let risk_signals_required = config.risk_signals_required();
            let quota = QuotaManager::open_default(QuotaMode::Community)?;
            let node_signer = config.node_signer(&quota)?;
            let policy_source = std::fs::read_to_string(&config.policy_path)?;
            let policy: Arc<dyn PolicyEvaluator> = Arc::new(
                RegoEvaluator::new(
                    policy_source,
                    enforcement_mode(mode.unwrap_or(config.enforcement_mode)),
                )
                .with_circuit_breaker(config.circuit_breaker.clone()),
            );
            let audit_sink: Arc<dyn AuditSink> =
                Arc::new(JsonlHashChainSink::open(&config.audit_log_path).await?);
            let secret_broker: Arc<dyn SecretBroker> =
                Arc::new(EnvSecretBroker::new(config.allowed_env_prefixes)?);
            let mut command_parts = wrapped_command.into_iter();
            let executable = command_parts
                .next()
                .ok_or("wrap-mcp requires a command after `--`")?;
            let mut child_command = Command::new(executable);
            child_command.args(command_parts);
            let mut proxy = McpStdioProxy::new(
                child_command,
                config.mcp_secret_names,
                secret_broker,
                policy,
                audit_sink,
            )
            .with_response_scanner(response_scanner)
            .with_circuit_breaker(Arc::clone(&circuit_breaker))
            .with_metadata_hygiene(
                config.strict_metadata_hygiene,
                config.pinned_tool_names.clone(),
                config.tool_name_allowlist.clone(),
            )
            .with_shadow_value_allowlist(config.shadow_value_allowlist)
            .with_allowed_roots(config.allowed_roots)
            .with_quota(quota)
            .with_node_signer(node_signer);
            if let Some(verifier) = risk_verifier {
                proxy = proxy.with_risk_signal_verifier(verifier, risk_signals_required);
            }
            proxy.run().await?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::ProxyHttp {
            config: config_path,
            mode,
        } => {
            let config = AppConfig::load(&config_path)?;
            let response_scanner = config.response_scanner().with_shadow_mode(
                mode.is_some_and(|value| matches!(value, ConfigEnforcementMode::Shadow))
                    || config.enforcement_mode == ConfigEnforcementMode::Shadow,
            );
            let circuit_breaker = Arc::new(CircuitBreaker::new(
                config.circuit_breaker.clone(),
                mode.is_some_and(|value| matches!(value, ConfigEnforcementMode::Shadow))
                    || config.enforcement_mode == ConfigEnforcementMode::Shadow,
            ));
            let risk_verifier = config.risk_signal_verifier()?;
            let risk_signals_required = config.risk_signals_required();
            let quota = QuotaManager::open_default(QuotaMode::Community)?;
            let node_signer = config.node_signer(&quota)?;
            let proxy_config = config.http_proxy_config()?;
            let policy_source = std::fs::read_to_string(&config.policy_path)?;
            let policy: Arc<dyn PolicyEvaluator> = Arc::new(
                RegoEvaluator::new(
                    policy_source,
                    enforcement_mode(mode.unwrap_or(config.enforcement_mode)),
                )
                .with_circuit_breaker(config.circuit_breaker.clone()),
            );
            let audit_sink: Arc<dyn AuditSink> =
                Arc::new(JsonlHashChainSink::open(&config.audit_log_path).await?);
            let secret_broker: Arc<dyn SecretBroker> =
                Arc::new(EnvSecretBroker::new(config.allowed_env_prefixes)?);
            let mut proxy = HttpReverseProxy::new(proxy_config, policy, audit_sink, secret_broker)?
                .with_quota(quota)
                .with_node_signer(node_signer)
                .with_response_scanner(response_scanner)
                .with_circuit_breaker(circuit_breaker)
                .with_shadow_value_allowlist(config.shadow_value_allowlist);
            if let Some(verifier) = risk_verifier {
                proxy = proxy.with_risk_signal_verifier(verifier, risk_signals_required);
            }

            tracing::info!("starting HTTP reverse proxy");
            proxy.serve_with_shutdown(shutdown_signal()).await?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::VerifyAudit { file, mut files } => {
            if let Some(file) = file {
                files.push(file);
            }
            match verify_audit_logs(&files).await {
                Ok(()) => {
                    println!("verified {} audit log(s)", files.len());
                    Ok(ExitCode::SUCCESS)
                }
                Err(error) => {
                    eprintln!("audit verification failed: {error}");
                    Ok(ExitCode::FAILURE)
                }
            }
        }
        Commands::Scan {
            out,
            sign_config,
            draft_policy: draft_path,
            proc_root,
        } => {
            if out.is_some() && out == draft_path {
                return Err("inventory and draft policy output paths must differ".into());
            }
            let mut paths = ScanPaths::from_environment()?;
            if let Some(proc_root) = proc_root {
                paths.proc_root = proc_root;
            }
            let inventory = scan(&paths)?;
            let draft = draft_path
                .as_ref()
                .map(|_| draft_policy(&inventory))
                .transpose()?;
            if let Some(draft) = &draft {
                deadbolt_compiler::compile_yaml(draft)?;
            }
            let inventory = if let Some(config) = sign_config {
                let signer = config::load_inventory_signer(&config)?;
                sign_inventory(&inventory, &signer)?
            } else {
                inventory
            };
            if let Some(path) = out {
                write_new(&path, &inventory)?;
            } else {
                std::io::stdout().lock().write_all(&inventory)?;
            }
            if let (Some(path), Some(draft)) = (draft_path, draft) {
                write_new(&path, draft.as_bytes())?;
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::VerifyScan { file, public_key } => {
            let key: [u8; 32] = hex::decode(public_key)?
                .try_into()
                .map_err(|_| "public key must be 32 bytes")?;
            let key = ed25519_dalek::VerifyingKey::from_bytes(&key)?;
            let node_id = verify_inventory(&std::fs::read(file)?, &key)?;
            println!("verified inventory signed by {node_id}");
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn write_new(path: &std::path::Path, contents: &[u8]) -> std::io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(contents)
}

fn enforcement_mode(mode: ConfigEnforcementMode) -> EnforcementMode {
    mode.into()
}

fn init_tracing() -> Result<(), Box<dyn Error + Send + Sync>> {
    let filter = match EnvFilter::try_from_default_env() {
        Ok(filter) => filter,
        Err(_) => EnvFilter::new("info"),
    };
    tracing_subscriber::fmt()
        .json()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .try_init()?;
    Ok(())
}

#[cfg(unix)]
async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};

    let ctrl_c = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::error!(%error, "could not listen for SIGINT");
            std::future::pending::<()>().await;
        }
    };
    let terminate = async {
        match signal(SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(error) => {
                tracing::error!(%error, "could not listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[cfg(not(unix))]
async fn shutdown_signal() {
    if let Err(error) = tokio::signal::ctrl_c().await {
        tracing::error!(%error, "could not listen for shutdown signal");
        std::future::pending::<()>().await;
    }
}

#[cfg(test)]
mod tests {
    use super::{Cli, NOTICE_TEXT, PolicyCommands, enforcement_mode, print_license};
    use crate::config::ConfigEnforcementMode;
    use clap::Parser;
    use deadbolt_core::EnforcementMode;
    use std::process::ExitCode;

    #[test]
    fn license_flag_parses_and_notice_contains_project_details() {
        assert!(matches!(
            Cli::try_parse_from(["deadbolt", "--license"]),
            Ok(Cli { license: true, .. })
        ));
        assert!(print_license() == ExitCode::SUCCESS);
        assert!(NOTICE_TEXT.contains("FinSec Labs Ltd."));
        assert!(NOTICE_TEXT.contains("https://app.dboltsec.tech"));
    }

    #[test]
    fn policy_compile_accepts_input_and_output_paths() {
        assert!(matches!(
            Cli::try_parse_from([
                "deadbolt",
                "policy",
                "compile",
                "--in",
                "deadbolt.policy.yaml",
                "--out",
                "deadbolt.rego"
            ]),
            Ok(Cli {
                command: Some(super::Commands::Policy {
                    command: PolicyCommands::Compile { .. }
                }),
                ..
            })
        ));
    }

    #[test]
    fn init_pack_arguments_parse() {
        assert!(matches!(
            Cli::try_parse_from([
                "deadbolt",
                "init",
                "--pack",
                "owasp-mcp-starter",
                "--out",
                "starter",
                "--force"
            ]),
            Ok(Cli {
                command: Some(super::Commands::Init { pack, force: true, .. }),
                ..
            }) if pack == "owasp-mcp-starter"
        ));
    }

    #[test]
    fn verify_audit_accepts_positional_files_and_legacy_flag() {
        assert!(matches!(
            Cli::try_parse_from(["deadbolt", "verify-audit", "node-a.jsonl", "node-b.jsonl"]),
            Ok(Cli { command: Some(super::Commands::VerifyAudit { files, file: None }), .. })
                if files.len() == 2
        ));
        assert!(matches!(
            Cli::try_parse_from(["deadbolt", "verify-audit", "--file", "legacy.jsonl"]),
            Ok(Cli {
                command: Some(super::Commands::VerifyAudit { file: Some(_), .. }),
                ..
            })
        ));
    }

    #[test]
    fn default_config_enforcement_maps_to_enforce() {
        assert!(matches!(
            enforcement_mode(ConfigEnforcementMode::default()),
            EnforcementMode::Enforce
        ));
    }
}
