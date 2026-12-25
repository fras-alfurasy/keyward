use anyhow::Result;
use clap::Parser;
use keyward::api::build_router;
use keyward::cli::{Cli, Command, ConfigCommand, ImportCommand};
use keyward::config::gitops::IdentityConfig;
use keyward::config::keycloak_import::{import_keycloak_realm_file, KeycloakImportOptions};
use keyward::config::AppConfig;
use keyward::core::audit::AuditService;
use keyward::core::gitops::GitOpsService;
use keyward::core::telemetry::init_otel_metrics;
use keyward::core::CoreServices;
use keyward::storage::Storage;
use std::net::SocketAddr;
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
            let storage = Storage::connect_and_migrate_with_max_connections(
                &config.database_url,
                config.db_max_connections,
            )
            .await?;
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
            core.spawn_background_tasks();
            let app = build_router(core);

            let listener = TcpListener::bind(listen_addr).await?;
            info!(%listen_addr, %issuer, "Keyward server listening");
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(shutdown_signal())
            .await?;
            info!("Keyward server shut down gracefully");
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
        Command::Import { source } => match source {
            ImportCommand::Keycloak {
                file,
                output,
                org_slug,
                project_slug,
                include_system_clients,
                include_secrets,
            } => {
                let outcome = import_keycloak_realm_file(
                    &file,
                    &KeycloakImportOptions {
                        org_slug_override: org_slug,
                        project_slug,
                        include_system_clients,
                        include_secrets,
                    },
                )?;
                let yaml = serde_yaml::to_string(&outcome.config)?;
                if let Some(out_path) = output {
                    std::fs::write(&out_path, &yaml)?;
                    eprintln!("Wrote Keyward GitOps YAML to {}", out_path.display());
                } else {
                    print!("{yaml}");
                }
                eprintln!(
                    "Imported {} client(s), {} role(s), {} group(s) (detected {} user(s)).",
                    outcome.imported_clients,
                    outcome.imported_roles,
                    outcome.imported_groups,
                    outcome.detected_users
                );
                if !outcome.secret_env_vars.is_empty() {
                    eprintln!(
                        "Set confidential client secret env vars before `keyward config apply`: {}",
                        outcome.secret_env_vars.join(", ")
                    );
                }
                for w in &outcome.warnings {
                    eprintln!("Warning: {w}");
                }
            }
        },
    }

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => { info!("Received SIGINT, draining in-flight requests..."); }
        _ = terminate => { info!("Received SIGTERM, draining in-flight requests..."); }
    }
}
