//! `powgate` command-line entry point.

#![forbid(unsafe_code)]

use std::path::PathBuf;

use anyhow::Context as _;
use clap::Parser;
use tracing_subscriber::EnvFilter;

/// Self-hosted reverse proxy with an automatic proof-of-work gate.
#[derive(Debug, Parser)]
#[command(name = "powgate", version, about)]
struct Args {
    /// Path to the YAML configuration file (see docs/CONFIG.md).
    #[arg(long, value_name = "PATH")]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    // `RUST_LOG` overrides the default filter, e.g. `RUST_LOG=powgate=debug`.
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();

    let config = powgate::config::Config::load(&args.config)
        .with_context(|| format!("cannot load configuration {}", args.config.display()))?;

    // The server resolves the secret (`Config::load_secret`) and logs a warning when
    // it had to generate a random one.
    powgate::server::run(config).await
}
