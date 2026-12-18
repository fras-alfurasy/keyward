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
