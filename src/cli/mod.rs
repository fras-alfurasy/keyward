use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "keyward",
    version,
    about = "Single-binary, multi-tenant Identity Provider"
)]
pub struct Cli {
    /// Path to optional TOML runtime configuration file
    #[arg(short, long, env = "KEYWARD_CONFIG", global = true)]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Start the Keyward HTTP server (default)
    Serve,
    /// Declarative GitOps configuration commands
    Config {
        #[command(subcommand)]
        action: ConfigCommand,
    },
    /// Import identity configurations from external IdPs (e.g. Keycloak)
    Import {
        #[command(subcommand)]
        source: ImportCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum ImportCommand {
    /// Convert a Keycloak realm export JSON into Keyward declarative GitOps YAML
    Keycloak {
        /// Path to Keycloak realm export JSON file (e.g. realm-export.json)
        #[arg(short, long)]
        file: PathBuf,
        /// Optional output file path for generated Keyward YAML (defaults to stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Override the generated organization slug (defaults to sanitized realm name)
        #[arg(long)]
        org_slug: Option<String>,
        /// Default project slug to group imported roles and clients
        #[arg(long, default_value = "default")]
        project_slug: String,
        /// Include Keycloak internal system clients (account, admin-cli, etc.)
        #[arg(long)]
        include_system_clients: bool,
        /// Embed plaintext client secrets directly in YAML (default uses client_secret_env)
        #[arg(long)]
        include_secrets: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Dry-run diff between a declarative YAML/TOML identity file and the database
    Diff {
        /// Path to declarative identity YAML or TOML file
        #[arg(short, long)]
        file: PathBuf,
        /// Emit machine-readable JSON diff output
        #[arg(long)]
        json: bool,
    },
    /// Idempotently reconcile the database with a declarative YAML/TOML identity file
    Apply {
        /// Path to declarative identity YAML or TOML file
        #[arg(short, long)]
        file: PathBuf,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
}
