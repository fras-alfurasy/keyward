use anyhow::Result;
use clap::Parser;
use keyward::api::build_router;
use keyward::cli::{Cli, Command, ConfigCommand};
use keyward::config::gitops::IdentityConfig;
use keyward::config::AppConfig;
use keyward::core::audit::AuditService;
use keyward::core::gitops::GitOpsService;
use keyward::core::telemetry::init_otel_metrics;
use keyward::core::CoreServices;
use keyward::storage::Storage;
use tokio::net::TcpListener;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("keyward=info,tower_http=info")),
        )
        .init();

    let cli = Cli::parse();
    let config = AppConfig::load(cli.config.as_deref())?;

    match cli.command.unwrap_or(Command::Serve) {
        Command::Serve => {
            let meter_provider = init_otel_metrics(config.otlp_endpoint.as_deref());
            let listen_addr = config.listen_addr;
            let issuer = config.issuer();
            let storage = Storage::connect_and_migrate(&config.database_url).await?;
            let core = CoreServices::initialize(config, storage).await?;
            if let Some(bootstrap_path) = core.config.bootstrap_config.clone() {
                let spec = IdentityConfig::load_from_file(&bootstrap_path)?;
                let res = core.gitops.apply(&spec, "startup:bootstrap_config").await?;
                info!(
                    path = %bootstrap_path.display(),
                    applied = res.applied_changes.len(),
                    unchanged = res.unchanged,
                    "Applied declarative bootstrap identity config"
                );
            }
            core.ldap.spawn_periodic_sync_loop();
            let app = build_router(core);

            let listener = TcpListener::bind(listen_addr).await?;
            info!(%listen_addr, %issuer, "Keyward server listening");
            axum::serve(listener, app).await?;
            let _ = meter_provider.shutdown();
        }
        Command::Config { action } => {
            let storage = Storage::connect_and_migrate(&config.database_url).await?;
            let audit = AuditService::new(storage.audit_logs.clone());
            let gitops = GitOpsService::new(storage, audit);

            match action {
                ConfigCommand::Diff { file, json } => {
                    let spec = IdentityConfig::load_from_file(&file)?;
                    let diff = gitops.diff(&spec).await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&diff)?);
                    } else {
                        print!("{diff}");
                    }
                }
                ConfigCommand::Apply { file, json } => {
                    let spec = IdentityConfig::load_from_file(&file)?;
                    let result = gitops.apply(&spec, "cli:config_apply").await?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&result)?);
                    } else if result.applied_changes.is_empty() {
                        println!(
                            "No changes applied ({} resources unchanged).",
                            result.unchanged
                        );
                    } else {
                        println!(
                            "Applied {} change(s) ({} unchanged).",
                            result.applied_changes.len(),
                            result.unchanged
                        );
                    }
                }
            }
        }
    }

    Ok(())
}
