//! The `powgate` binary: what `--check-config` prints and returns, and what the log says
//! at startup, about thresholds that a single client group reaches.

use std::io::{BufRead as _, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

/// A configuration file in the system's temporary directory, removed on drop.
struct ConfigFile(PathBuf);

impl ConfigFile {
    fn new(name: &str, adaptive: &str) -> ConfigFile {
        let path = std::env::temp_dir().join(format!("powgate-cli-{}-{name}", std::process::id()));
        let yaml = format!(
            "listen: \"127.0.0.1:0\"\nupstream: \"http://127.0.0.1:9\"\nadaptive: {adaptive}\n"
        );
        std::fs::write(&path, yaml).unwrap();
        ConfigFile(path)
    }

    /// `powgate --config <this file>` with a secret, so that the log has no other warning.
    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_powgate"));
        command
            .arg("--config")
            .arg(&self.0)
            .env("POWGATE_SECRET", "a secret that only the tests use")
            .env_remove("RUST_LOG");
        command
    }
}

impl Drop for ConfigFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// One visitor who opens a page with many files reaches 50 requests at once.
const LOW: &str = "{ levels: [{ bits: 16, rps: 20 }] }";
const WARNING: &str = "global: a client group is challenged by itself from 50 requests at once on \
                       (source_share 0.25 x rps 20 x window 10 s), but a browser can need 100 for \
                       a single page: ordinary visitors would be challenged in the middle of one. \
                       Raise rps, window or source_share, or set source_share: null";

#[test]
fn check_config_warns_on_stderr_and_succeeds() {
    for (name, adaptive, warns) in [("defaults", "{}", false), ("low", LOW, true)] {
        let config = ConfigFile::new(name, adaptive);
        let output = config.command().arg("--check-config").output().unwrap();
        let path = config.0.display();
        assert_eq!(output.status.code(), Some(0), "{name}");
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            format!("{path}: configuration OK (secret from POWGATE_SECRET)\n")
        );
        let expected = if warns {
            format!("{path}: warning: {WARNING}\n")
        } else {
            String::new()
        };
        assert_eq!(String::from_utf8(output.stderr).unwrap(), expected);
    }
    // Errors are what they were.
    let config = ConfigFile::new("invalid", "{ source_share: 2 }");
    let output = config.command().arg("--check-config").output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
}

#[test]
fn the_startup_log_says_from_where_on_a_group_is_gated() {
    let config = ConfigFile::new("startup", LOW);
    let mut powgate = config.command().stderr(Stdio::piped()).spawn().unwrap();
    let stderr = BufReader::new(powgate.stderr.take().unwrap());
    let (lines, log) = mpsc::channel();
    std::thread::spawn(move || {
        for line in stderr.lines().map_while(Result::ok) {
            let _ = lines.send(line);
        }
    });
    // The warning is the last line of the summary.
    let mut seen = Vec::new();
    while let Ok(line) = log.recv_timeout(Duration::from_secs(20)) {
        let last = line.contains(WARNING);
        seen.push(line);
        if last {
            break;
        }
    }
    powgate.kill().unwrap();
    powgate.wait().unwrap();
    let line = |level: &str, text: &str| {
        let found = seen
            .iter()
            .filter(|line| line.contains(&format!(" {level} ")) && line.ends_with(text));
        assert_eq!(found.count(), 1, "{level} {text}: {seen:#?}");
    };
    line(
        "INFO",
        "global: a client group gets a protection level of its own from 5 requests/s (50 at once) on",
    );
    line("WARN", WARNING);
}
