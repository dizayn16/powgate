//! `powgate` command-line entry point.

#![forbid(unsafe_code)]

use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;
use powgate::config::{Config, SecretSource};
use tracing_subscriber::EnvFilter;

/// Self-hosted reverse proxy with an automatic proof-of-work gate.
#[derive(Debug, Parser)]
#[command(name = "powgate", version, about)]
struct Args {
    /// Path to the YAML configuration file (see docs/CONFIG.md).
    #[arg(long, value_name = "PATH")]
    config: PathBuf,

    /// Validate the configuration and the secret, print the result and exit
    /// (status 0 if valid, 1 otherwise) without starting the server.
    #[arg(long)]
    check_config: bool,
}

fn main() -> ExitCode {
    let args = Args::parse();
    if args.check_config {
        return check_config(&args.config);
    }

    // `RUST_LOG` overrides the default filter, e.g. `RUST_LOG=powgate=debug`.
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("powgate=info"));
    // Fails only if a subscriber is already installed, which nothing else does.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        // Colours only on a terminal, not in journald or container logs.
        .with_ansi(std::io::stderr().is_terminal())
        .try_init();

    let config = match Config::load(&args.config) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("powgate: {}: {error}", args.config.display());
            return ExitCode::FAILURE;
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("powgate: cannot start the async runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(powgate::server::run(config)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("powgate: {error:#}");
            ExitCode::FAILURE
        }
    }
}

/// `--check-config`: loads and validates the configuration, then resolves the secret
/// the way the server would (without printing it).
fn check_config(path: &Path) -> ExitCode {
    let config = match Config::load(path) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("{}: invalid configuration: {error}", path.display());
            return ExitCode::FAILURE;
        }
    };
    // A warning is no error: neither stdout nor the status depends on it.
    if let Some(warning) = config.mode.warning() {
        eprintln!("{}: warning: {warning}", path.display());
    }
    for warning in config.client_group_notes().warnings {
        eprintln!("{}: warning: {warning}", path.display());
    }
    match config.load_secret() {
        Ok(loaded) => {
            let secret = match loaded.source {
                SecretSource::Env => "secret from POWGATE_SECRET".to_owned(),
                SecretSource::File(file) => format!("secret from {}", file.display()),
                SecretSource::Generated => "no secret configured: a random secret would be \
                     generated at startup (tokens would not survive restarts)"
                    .to_owned(),
            };
            println!("{}: configuration OK ({secret})", path.display());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{}: {error}", path.display());
            ExitCode::FAILURE
        }
    }
}
