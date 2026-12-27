//! The `powgate` binary: what `--check-config` prints and returns, and what the log says
//! about thresholds that a single client group reaches, about mode `observe` and about a
//! front proxy that is missing in `trusted_proxies`.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

/// A configuration file in the system's temporary directory, removed on drop.
struct ConfigFile(PathBuf);

impl ConfigFile {
    fn new(name: &str, adaptive: &str) -> ConfigFile {
        ConfigFile::with(name, &format!("adaptive: {adaptive}\n"))
    }

    /// A configuration with these keys, whose application does not run.
    fn with(name: &str, keys: &str) -> ConfigFile {
        let path = std::env::temp_dir().join(format!("powgate-cli-{}-{name}", std::process::id()));
        let yaml = format!("listen: \"127.0.0.1:0\"\nupstream: \"http://127.0.0.1:9\"\n{keys}");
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

/// What powgate says wherever mode `observe` is set.
const DRY_RUN: &str = "mode observe is a dry run: nothing is challenged. powgate forwards what mode \
                       auto would refuse and only counts it; ratelimit routes and the resource \
                       limits apply as always";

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
    // A dry run protects nothing, which a check before an upgrade must not hide.
    let config = ConfigFile::with("observe", "mode: observe\n");
    let output = config.command().arg("--check-config").output().unwrap();
    let path = config.0.display();
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!("{path}: configuration OK (secret from POWGATE_SECRET)\n")
    );
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        format!("{path}: warning: {DRY_RUN}\n")
    );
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

/// A running powgate whose log is collected; killed on drop.
struct Powgate {
    process: Child,
    log: Arc<Mutex<Vec<String>>>,
    _config: ConfigFile,
}

impl Powgate {
    /// Starts powgate with ephemeral ports on all three listeners and these other keys.
    fn start(name: &str, keys: &str) -> Powgate {
        let config = ConfigFile::with(
            name,
            &format!("admin_listen: \"127.0.0.1:0\"\nmetrics_listen: \"127.0.0.1:0\"\n{keys}"),
        );
        let mut process = config.command().stderr(Stdio::piped()).spawn().unwrap();
        let stderr = BufReader::new(process.stderr.take().unwrap());
        let log = Arc::new(Mutex::new(Vec::new()));
        let lines = Arc::clone(&log);
        std::thread::spawn(move || {
            for line in stderr.lines().map_while(Result::ok) {
                lines.lock().unwrap().push(line);
            }
        });
        Powgate {
            process,
            log,
            _config: config,
        }
    }

    /// The log lines so far that contain `text`.
    fn lines(&self, text: &str) -> Vec<String> {
        let log = self.log.lock().unwrap();
        let lines = log.iter().filter(|line| line.contains(text));
        lines.cloned().collect()
    }

    /// Waits for the first line that contains `text`.
    fn wait_for(&self, text: &str) -> String {
        let started = Instant::now();
        loop {
            if let Some(line) = self.lines(text).into_iter().next() {
                return line;
            }
            let log = self.lines("");
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "{text:?} is not in {log:#?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The address that follows `text` in the log.
    fn addr(&self, text: &str) -> SocketAddr {
        let line = self.wait_for(text);
        let (_, rest) = line.split_once(text).unwrap();
        let end = rest.find([',', ' ']).unwrap_or(rest.len());
        rest[..end].parse().unwrap()
    }

    /// Sends a request to the proxy listener; `headers` are whole lines.
    fn send(&self, headers: &str) -> String {
        let request = format!("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{headers}\r\n");
        exchange(self.addr(" listening on "), &request)
    }

    fn set_mode(&self, mode: &str) {
        let request = format!(
            "PUT /mode HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
             Content-Length: {}\r\n\r\n{mode}",
            mode.len()
        );
        let response = exchange(self.addr("admin API on "), &request);
        assert!(response.starts_with("HTTP/1.1 204 "), "{response}");
    }
}

impl Drop for Powgate {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// Sends `request` on a new connection and reads until the other side closes it.
fn exchange(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

#[test]
fn observe_logs_what_would_happen_and_that_nothing_does() {
    // One group gets a level of its own with 10 requests at once, everybody with 40.
    let powgate = Powgate::start(
        "observing",
        "mode: observe\nadaptive: { window: 1s, cooldown: 1h, levels: [{ bits: 8, rps: 40 }] }\n",
    );
    let startup = powgate.wait_for(DRY_RUN);
    assert!(startup.contains(" WARN "), "{startup}");
    powgate.wait_for("mode observe; levels require 8 bits; ");
    let metrics = powgate.addr("/metrics and /healthz on ");
    let response = exchange(metrics, "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n");
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");

    // Requests from these clients at (nearly) the same time, over a few connections: the
    // default `trusted_proxies` let this test choose the addresses.
    let flood = |clients: std::ops::Range<u32>| {
        const AT_ONCE: usize = 10;
        std::thread::scope(|scope| {
            for first in clients.clone().take(AT_ONCE) {
                let (powgate, clients) = (&powgate, first..clients.end);
                scope.spawn(move || {
                    for i in clients.step_by(AT_ONCE) {
                        let client = if i < 100 { 0 } else { i };
                        let response =
                            powgate.send(&format!("X-Forwarded-For: 203.0.{client}.7\r\n"));
                        // The application does not run; the gate is not what refuses.
                        assert!(response.starts_with("HTTP/1.1 502 "), "{response}");
                    }
                });
            }
        });
    };
    let flood_until = |text: &str, clients: std::ops::Range<u32>| {
        let started = Instant::now();
        while powgate.lines(text).is_empty() && started.elapsed() < Duration::from_secs(15) {
            flood(clients.clone());
            // Until the next tick of the engines, more would only cost connections.
            std::thread::sleep(Duration::from_millis(300));
        }
        powgate.wait_for(text)
    };
    let observing = "WARN powgate::server: mode observe, nothing is challenged: global";
    let group = flood_until(observing, 0..30);
    assert!(
        group.contains(": 1 client group would get a protection level of its own: 203.0.0.0/24 ("),
        "{group}"
    );
    let level = flood_until("would rise", 100..200);
    assert!(
        level.contains(&format!(
            "{observing} protection level would rise from 0 to 1 (8 bits): "
        )),
        "{level}"
    );
    // No line that means a closed gate.
    for real in ["level raised", "got a", "got protection"] {
        assert_eq!(powgate.lines(real), [""; 0]);
    }

    // The level stays when the mode changes, so the gate is closed at once.
    powgate.set_mode("auto");
    powgate.wait_for("protection mode changed from observe to auto through the admin API");
    let response = powgate.send("");
    assert!(response.starts_with("HTTP/1.1 429 "), "{response}");
    assert_eq!(powgate.lines(DRY_RUN).len(), 1);
    powgate.set_mode("observe");
    powgate.wait_for("protection mode changed from auto to observe through the admin API");
    let started = Instant::now();
    while powgate.lines(DRY_RUN).len() < 2 && started.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(powgate.lines(DRY_RUN).len(), 2, "at startup and now");
}

#[test]
fn a_front_proxy_that_is_not_trusted_is_pointed_out_once() {
    const HINT: &str = "WARN powgate::server::gate: 127.0.0.1 sends X-Forwarded-For but is not in \
                        trusted_proxies, so the header is ignored. If this is your front proxy, \
                        add its address to trusted_proxies: until then all visitors count as one \
                        client, share its limits and are challenged together";
    let powgate = Powgate::start("hint", "trusted_proxies: []\n");
    let forwarded = "X-Forwarded-For: 198.51.100.7\r\n";
    powgate.send("");
    powgate.send("X-Real-IP: 198.51.100.7\r\nX-Forwarded-Proto: https\r\n");
    assert_eq!(powgate.lines("trusted_proxies, so"), [""; 0]);
    // Many requests, also at the same time, are one line.
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| (0..20).for_each(|_| drop(powgate.send(forwarded))));
        }
    });
    let hint = powgate.wait_for("trusted_proxies, so");
    assert!(hint.ends_with(HINT), "{hint}");
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(powgate.lines("trusted_proxies, so").len(), 1);
    // Nothing in the log comes from the header.
    assert_eq!(powgate.lines("198.51.100"), [""; 0]);

    // The default list has the address.
    let powgate = Powgate::start("no-hint", "");
    powgate.send(forwarded);
    powgate.set_mode("off");
    powgate.wait_for("protection mode changed");
    assert_eq!(powgate.lines("trusted_proxies, so"), [""; 0]);
}
