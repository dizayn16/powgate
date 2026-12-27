//! `powgate` command-line entry point.

#![forbid(unsafe_code)]

mod log;

use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;
use powgate::config::{Config, SecretSource, SuspectListConfig};
use powgate::network_list;

use self::log::Log;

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
    let log = match Log::start() {
        Ok(log) => log,
        Err(error) => {
            eprintln!("powgate: cannot start the thread that writes the log: {error}");
            return ExitCode::FAILURE;
        }
    };
    match serve(&args.config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // With the log, so that it comes after its last lines, and so that this does not
            // wait either if nobody reads stderr.
            log.line(&format!("powgate: {error}"));
            ExitCode::FAILURE
        }
    }
}

/// Runs powgate with the configuration file at `path` until a signal ends it. The error is
/// a message for people.
fn serve(path: &Path) -> Result<(), String> {
    let config = Config::load(path).map_err(|error| format!("{}: {error}", path.display()))?;
    run_to_end(powgate::server::run(config))
        .map_err(|error| format!("cannot start the async runtime: {error}"))?
        .map_err(|error| format!("{error:#}"))
}

/// Runs `future` to its end, and then waits for nothing that it has left running.
///
/// Dropping the runtime would do that: until every lookup of the upstream's name has come
/// back that is still on its way, which takes many seconds if the name server does not
/// answer. Neither the end of a shutdown nor a second signal may depend on it.
fn run_to_end<F: Future>(future: F) -> std::io::Result<F::Output> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let output = runtime.block_on(future);
    runtime.shutdown_background();
    Ok(output)
}

/// `--check-config`: loads and validates the configuration, reads the lists of suspects, and
/// resolves the secret the way the server would (without printing it).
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
    for list in config.suspects.iter().flat_map(|suspects| &suspects.lists) {
        check_list(path, list);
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

/// Says how many networks a list of suspects has. If something is wrong with it, that is a
/// warning, because powgate starts all the same.
fn check_list(path: &Path, SuspectListConfig { name, file }: &SuspectListConfig) {
    let read = network_list::load(file);
    let (path, file) = (path.display(), file.display());
    match read {
        Ok(list) => {
            let networks = network_list::networks(list.networks.len());
            println!("{path}: list of suspects {name}: {networks}");
            if let Some(warning) = list.warning() {
                eprintln!("{path}: warning: list of suspects {name}: {warning}");
            }
        }
        Err(error) => eprintln!(
            "{path}: warning: list of suspects {name}: {file}: {error}; the list is empty until \
             there is a good file"
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::channel;
    use std::time::{Duration, Instant};

    use super::*;

    #[test]
    fn the_end_does_not_wait_for_a_lookup_that_hangs() {
        // A lookup is a job on the runtime's blocking threads. This one takes as long as the
        // test does, or 20 s if the test has to wait for it.
        let (release, released) = channel::<()>();
        let started = Instant::now();
        let output = run_to_end(async {
            let (running, runs) = tokio::sync::oneshot::channel();
            tokio::task::spawn_blocking(move || {
                let _ = running.send(());
                let _ = released.recv_timeout(Duration::from_secs(20));
            });
            runs.await.unwrap();
            "the output"
        });
        assert_eq!(output.unwrap(), "the output");
        let waited = started.elapsed();
        drop(release);
        assert!(waited < Duration::from_secs(10), "{waited:?}");
    }
}
