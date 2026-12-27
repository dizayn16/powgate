//! The `powgate` binary: what `--check-config` prints and returns, what the log says about
//! thresholds that a single client group reaches, about the modes that challenge nobody, about
//! a front proxy that is missing in `trusted_proxies`, about one whose checks are not set up
//! right and about lists of suspects; and that nothing that happens to the log can stop powgate.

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
        let yaml = format!("listen: \"127.0.0.1:0\"\nupstream: \"http://127.0.0.1:9\"\n{keys}");
        ConfigFile::complete(name, &yaml)
    }

    fn complete(name: &str, yaml: &str) -> ConfigFile {
        let path = std::env::temp_dir().join(format!("powgate-cli-{}-{name}", std::process::id()));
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
    // A route that takes every path has to do with whole pages, too.
    let config = ConfigFile::with(
        "low-route",
        &format!("routes: [{{ prefix: /, action: challenge, adaptive: {LOW} }}]\n"),
    );
    let output = config.command().arg("--check-config").output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        format!(
            "{}: warning: {}\n",
            config.0.display(),
            WARNING.replace("global:", "route 0 (/):")
        )
    );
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
        Powgate::run(ConfigFile::with(
            name,
            &format!("admin_listen: \"127.0.0.1:0\"\nmetrics_listen: \"127.0.0.1:0\"\n{keys}"),
        ))
    }

    /// The same beside the front proxy `proxy`.
    fn beside(name: &str, proxy: &str, keys: &str) -> Powgate {
        Powgate::run(ConfigFile::complete(
            name,
            &format!(
                "listen: \"127.0.0.1:0\"\nadmin_listen: \"127.0.0.1:0\"\n\
                 forward_auth: {{ listen: \"127.0.0.1:0\", proxy: {proxy} }}\n{keys}"
            ),
        ))
    }

    fn run(config: ConfigFile) -> Powgate {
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

    /// Sends a check; `headers` are whole lines. The log names the address after the proxy.
    fn ask(&self, proxy: &str, headers: &str) -> String {
        let request = format!("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{headers}\r\n");
        exchange(self.addr(&format!("checks for {proxy} on ")), &request)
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

#[test]
fn check_config_beside_a_front_proxy() {
    let check = |name: &str, yaml: &str| {
        let config = ConfigFile::complete(name, yaml);
        let output = config.command().arg("--check-config").output().unwrap();
        let path = config.0.display().to_string();
        let text = |bytes| String::from_utf8(bytes).unwrap().replace(&path, "FILE");
        (
            output.status.code(),
            text(output.stdout),
            text(output.stderr),
        )
    };
    let beside = "forward_auth: { listen: \"127.0.0.1:8081\", proxy: nginx }\n";
    let ok = "FILE: configuration OK (secret from POWGATE_SECRET)\n".to_owned();
    assert_eq!(
        check("beside", beside),
        (Some(0), ok.clone(), String::new())
    );
    // A threshold without effect is no error, but nobody may rely on it.
    let levels = "adaptive: { levels: [{ bits: 16, rps: 200, not_found_per_sec: 30 }] }\n";
    assert_eq!(
        check("beside-404", &format!("{beside}{levels}")),
        (
            Some(0),
            ok,
            "FILE: warning: global: not_found_per_sec has no effect with forward_auth, because \
             powgate does not see the answers of the application; remove it\n"
                .to_owned()
        )
    );
    for (name, yaml, error) in [
        (
            "beside-neither",
            "mode: auto\n".to_owned(),
            "upstream: is required, or forward_auth",
        ),
        (
            "beside-both",
            format!("{beside}upstream: \"http://127.0.0.1:9\"\n"),
            "forward_auth: cannot be set together with upstream",
        ),
    ] {
        let (code, stdout, stderr) = check(name, &yaml);
        assert_eq!((code, stdout), (Some(1), String::new()));
        let expected = format!("FILE: invalid configuration: {error}");
        assert!(stderr.starts_with(&expected), "{stderr}");
    }
}

/// The hints about a front proxy that is not set up right: each is a line of its own, once,
/// and nothing in it comes from a header.
#[test]
fn a_front_proxy_that_is_not_set_up_right_is_pointed_out() {
    const SECRET: &str = "198.51.100.7";
    let powgate = Powgate::beside("beside-hints", "nginx", "mode: always\n");
    powgate.wait_for(", only for /.powgate/ and the pages of refused requests");
    powgate
        .wait_for("a client group gets a protection level of its own from 50 requests/s (500 at");
    assert_eq!(powgate.lines("404s"), [""; 0]);
    let uri = |uri: &str| {
        format!("X-Forwarded-For: {SECRET}\r\nX-Original-Method: GET\r\nX-Original-URI: {uri}\r\n")
    };
    // What a correct setup can produce as well: a refusal, a target that is none (`?x` for
    // `GET http://app.example?x`), a path that Nginx resolves to another one.
    for (target, status) in [
        ("/page", 401),
        ("?x", 400),
        ("/page#fragment", 400),
        ("/<page>", 400),
        ("/.powgate/../admin", 404),
        ("/.powgate/nope", 404),
    ] {
        let response = powgate.ask("nginx", &uri(target));
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status} ")),
            "{target}: {response}"
        );
    }
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(powgate.lines(" WARN "), [""; 0]);

    let several = |headers: &str| {
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| (0..5).for_each(|_| drop(powgate.ask("nginx", headers))));
            }
        });
    };
    several(&format!(
        "X-Forwarded-Uri: /{SECRET}\r\nX-Forwarded-Method: GET\r\n"
    ));
    let line = powgate.wait_for("a check of the front proxy gets 400");
    assert!(
        line.ends_with(
            "WARN powgate::server::check: a check of the front proxy gets 400, because it has no \
             X-Original-URI. With forward_auth.proxy nginx, the proxy itself has to set exactly \
             one X-Original-URI (path and query of the request) and one X-Original-Method in every \
             check, whatever the visitor sends"
        ),
        "{line}"
    );
    several(&uri("/.powgate/challenge.js?v=1"));
    let line = powgate.wait_for("the front proxy asks about ");
    assert!(
        line.ends_with(
            "WARN powgate::server::check: the front proxy asks about /.powgate/challenge.js, so \
             nobody can solve a challenge. It has to pass everything under /.powgate/ on to \
             powgate (listen), without a check"
        ),
        "{line}"
    );
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(powgate.lines(" WARN ").len(), 2, "{:#?}", powgate.lines(""));
    assert_eq!(powgate.lines(SECRET), [""; 0]);

    let trusted = "trusted_proxies: [\"192.0.2.1\"]\n";
    let powgate = Powgate::beside("beside-stranger", "traefik", trusted);
    for _ in 0..3 {
        let response = powgate.ask("traefik", &format!("X-Forwarded-For: {SECRET}\r\n"));
        assert!(response.starts_with("HTTP/1.1 403 "), "{response}");
    }
    let line = powgate.wait_for("is not in trusted_proxies");
    assert!(
        line.ends_with(
            "WARN powgate::server::check: 127.0.0.1 asks for a check (forward_auth.listen) but is \
             not in trusted_proxies, so it gets 403. If this is your front proxy, add its address \
             to trusted_proxies: until then no request gets to an application behind it"
        ),
        "{line}"
    );
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(powgate.lines(" WARN ").len(), 1);
    assert_eq!(powgate.lines(SECRET), [""; 0]);
}

/// `listen` and the check listener have `limits.max_connections` places each. Whichever is full
/// says so, but not before, and nothing is said about the other one.
#[test]
fn a_full_listener_is_logged() {
    const CAP: &str = "limits: { max_connections: 2 }\n";
    let front = Powgate::start("full", CAP);
    let beside = Powgate::beside("beside-full", "caddy", CAP);
    for (powgate, listener, limit) in [
        (&front, " listening on ", "connection limit"),
        (&beside, " listening on ", "connection limit"),
        (
            &beside,
            "checks for caddy on ",
            "connection limit of forward_auth.listen",
        ),
    ] {
        let warning = format!(
            "WARN powgate::server: {limit} reached (limits.max_connections = 2): new connections \
             wait until one closes"
        );
        let addr = powgate.addr(listener);
        let mut first = TcpStream::connect(addr).unwrap();
        first
            .write_all(b"GET /.powgate/x HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap();
        // It is answered, so powgate waits for the next connection, and has a place for it.
        first.read_exact(&mut [0; 12]).unwrap();
        assert_eq!(powgate.lines(&warning), [""; 0]);
        let _second = TcpStream::connect(addr).unwrap();
        let line = powgate.wait_for(&warning);
        assert!(line.ends_with(&warning), "{line}");
    }
    assert_eq!(front.lines("connection limit").len(), 1);
    assert_eq!(beside.lines("connection limit").len(), 2);
}

#[test]
fn mode_off_logs_that_nothing_is_challenged() {
    // One group gets a level of its own with 10 requests at once, or a few more if they take
    // some seconds.
    let powgate = Powgate::start(
        "off",
        "mode: off\nadaptive: { window: 50s, cooldown: 1h, levels: [{ bits: 8, rps: 0.8 }] }\n",
    );
    for _ in 0..20 {
        let response = powgate.send("X-Forwarded-For: 203.0.113.7\r\n");
        // The application does not run; the gate is not what refuses.
        assert!(response.starts_with("HTTP/1.1 502 "), "{response}");
    }
    powgate.wait_for(
        "WARN powgate::server: mode off, nothing is challenged: global: 1 client group would get \
         a protection level of its own: 203.0.113.0/24 (",
    );
    // No line that means a closed gate.
    for real in ["raised", "got a", "got protection"] {
        assert_eq!(powgate.lines(real), [""; 0]);
    }
}

/// Files for lists of suspects, in a directory of its own that is removed on drop.
struct Lists(PathBuf);

impl Lists {
    fn new(name: &str) -> Lists {
        let name = format!("powgate-cli-{}-{name}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        Lists(dir)
    }

    fn put(&self, name: &str, text: &str) {
        let new = self.0.join("new");
        std::fs::write(&new, text).unwrap();
        std::fs::rename(new, self.0.join(name)).unwrap();
    }

    fn shown(&self, name: &str) -> String {
        self.0.join(name).display().to_string()
    }

    /// The key `suspects` for these files.
    fn yaml(&self, names: &[&str]) -> String {
        let list = |name: &&str| format!("{{ name: {name}, file: \"{}\" }}", self.shown(name));
        let lists: Vec<String> = names.iter().map(list).collect();
        format!("suspects: {{ lists: [{}] }}\n", lists.join(", "))
    }
}

impl Drop for Lists {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const NOT_A_LIST: &str = "<!DOCTYPE html>\n<title>Not found</title>\n";
const LEFT_OUT: &str = "networks left out because they are wider than /8 (IPv4) or /16 (IPv6): 1";

#[test]
fn check_config_reads_the_lists_of_suspects() {
    let lists = Lists::new("check-lists");
    lists.put("good", "192.0.2.1\n192.0.2.1\n2001:db8::/32 ; EXAMPLE\n");
    lists.put("one", "0.0.0.0/0\n192.0.2.0/24\n");
    lists.put("page", NOT_A_LIST);
    let yaml = lists.yaml(&["good", "one", "page", "missing"]);
    let config = ConfigFile::with("check-lists.yaml", &yaml);
    let output = config.command().arg("--check-config").output().unwrap();
    // Nothing of this is an error: powgate starts without a list, too.
    assert_eq!(output.status.code(), Some(0));
    let path = config.0.display();
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!(
            "{path}: list of suspects good: 2 networks\n\
             {path}: list of suspects one: 1 network\n\
             {path}: configuration OK (secret from POWGATE_SECRET)\n"
        )
    );
    let stderr = String::from_utf8(output.stderr).unwrap();
    let warnings: Vec<&str> = stderr.lines().collect();
    let [one, page, missing] = warnings[..] else {
        panic!("{stderr}");
    };
    assert_eq!(
        one,
        format!("{path}: warning: list of suspects one: {LEFT_OUT}")
    );
    let empty = "; the list is empty until there is a good file";
    assert_eq!(
        page,
        format!(
            "{path}: warning: list of suspects page: {}: line 1 is neither an IP address nor a \
             network in CIDR notation{empty}",
            lists.shown("page")
        )
    );
    let start = format!(
        "{path}: warning: list of suspects missing: {}: cannot be read: ",
        lists.shown("missing")
    );
    assert!(
        missing.starts_with(&start) && missing.ends_with(empty),
        "{missing}"
    );
}

/// Every list has a line when it is read, and every problem has one: not one with every look at
/// the file, and none has the address of a visitor.
#[test]
fn lists_of_suspects_are_logged_when_something_changes() {
    let lists = Lists::new("log-lists");
    lists.put("good", "203.0.113.7\n192.0.2.0/24\n0.0.0.0/0\n");
    let powgate = Powgate::start("log-lists.yaml", &lists.yaml(&["good", "late"]));
    let line = |level: &str, text: &str| {
        let line = powgate.wait_for(text);
        let start = format!(" {level} powgate::server::suspects: list of suspects ");
        assert!(line.contains(&start) && line.ends_with(text), "{line}");
    };
    // The lists are there before powgate serves anybody.
    powgate.wait_for(" listening on ");
    let log = powgate.lines("");
    let position = |text: &str| log.iter().position(|line| line.contains(text)).unwrap();
    let read = position("list of suspects good: 2 networks");
    assert!(read < position(" listening on "), "{log:#?}");
    line("INFO", "good: 2 networks");
    line("WARN", LEFT_OUT);
    let empty = "; the list is empty until there is a good file";
    line("WARN", empty);
    let late = format!("late: {}: cannot be read: ", lists.shown("late"));
    assert_eq!(powgate.lines(&late).len(), 1);
    let suspect = powgate.send("X-Forwarded-For: 203.0.113.7\r\n");
    assert!(suspect.starts_with("HTTP/1.1 429 "), "{suspect}");

    lists.put("good", NOT_A_LIST);
    let kept = "; the list from before stays in use, 2 networks";
    line("WARN", kept);
    let broken = format!(
        "good: {}: line 1 is neither an IP address nor a network in CIDR notation{kept}",
        lists.shown("good")
    );
    // Meanwhile the other file appears, and is renewed: that takes four looks.
    lists.put("late", "192.0.2.1\n");
    line("INFO", "late: now there is a good file, 1 network");
    lists.put("late", "192.0.2.1\n192.0.2.2\n");
    line("INFO", "late: renewed, 2 networks");
    assert_eq!(powgate.lines(&broken).len(), 1);
    lists.put("good", "192.0.2.0/24\n");
    line("INFO", "good: the file is good again, 1 network");
    let about_lists = powgate.lines("list of suspects");
    assert_eq!(about_lists.len(), 7, "{about_lists:#?}");
    assert_eq!(powgate.lines("203.0.113.7"), [""; 0]);
}

/// Has a process end as a service manager does.
#[cfg(unix)]
fn terminate(process: &Child) {
    let kill = format!("kill -TERM {}", process.id());
    let status = Command::new("/bin/sh").arg("-c").arg(kill).status();
    assert!(status.unwrap().success());
}

/// The exit status of `process`, for which it has a few seconds.
#[cfg(unix)]
fn exit_code(process: &mut Child) -> Option<i32> {
    let started = Instant::now();
    loop {
        if let Some(status) = process.try_wait().unwrap() {
            return status.code();
        }
        assert!(
            started.elapsed() < Duration::from_secs(8),
            "the process does not end"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A pipe that nobody writes to stands in for a file system that does not answer: whoever opens
/// it waits for ever.
#[cfg(unix)]
#[test]
fn a_list_that_cannot_be_read_holds_up_neither_the_start_nor_the_end() {
    let lists = Lists::new("hanging-list");
    lists.put("good", "203.0.113.7\n");
    let made = Command::new("mkfifo").arg(lists.shown("hangs")).status();
    assert!(made.unwrap().success());
    let mut powgate = Powgate::start("hanging-list.yaml", &lists.yaml(&["hangs", "good"]));
    let line = powgate.wait_for("list of suspects hangs: ");
    let expected = format!(
        "WARN powgate::server::suspects: list of suspects hangs: it takes long to read {}; the \
         list is empty until that is done",
        lists.shown("hangs")
    );
    assert!(line.ends_with(&expected), "{line}");
    // The application does not run; the gate is not what refuses.
    let visitor = powgate.send("X-Forwarded-For: 203.0.113.8\r\n");
    assert!(visitor.starts_with("HTTP/1.1 502 "), "{visitor}");
    let suspect = powgate.send("X-Forwarded-For: 203.0.113.7\r\n");
    assert!(suspect.starts_with("HTTP/1.1 429 "), "{suspect}");
    terminate(&powgate.process);
    assert_eq!(exit_code(&mut powgate.process), Some(0));
}

/// Nothing that happens to the log can stop powgate, and its last lines are written before
/// the process ends.
#[cfg(unix)]
mod log {
    use std::net::TcpListener;
    use std::process::ChildStderr;

    use super::*;

    /// One group gets a level of its own with 10 requests at once, and loses it after a second
    /// of calm.
    const QUICK: &str = "adaptive: { window: 1s, cooldown: 1s, levels: [{ bits: 8, rps: 40 }] }\n";

    /// A running powgate whose log is not collected: the test reads it when it wants to, or
    /// not at all. Killed on drop.
    struct Unattended {
        process: Child,
        proxy: SocketAddr,
        admin: SocketAddr,
        _config: ConfigFile,
    }

    impl Unattended {
        /// Starts powgate. The log has been read until it names the addresses.
        fn start(config: ConfigFile) -> (Unattended, BufReader<ChildStderr>) {
            let mut process = config.command().stderr(Stdio::piped()).spawn().unwrap();
            let mut log = BufReader::new(process.stderr.take().unwrap());
            let mut addr = |text: &str| -> SocketAddr {
                loop {
                    let mut line = String::new();
                    assert_ne!(log.read_line(&mut line).unwrap(), 0, "{text:?} is missing");
                    if let Some((_, rest)) = line.split_once(text) {
                        let end = rest.find([',', ' ']).unwrap_or(rest.len());
                        return rest[..end].parse().unwrap();
                    }
                }
            };
            let (proxy, admin) = (addr(" listening on "), addr("admin API on "));
            let powgate = Unattended {
                process,
                proxy,
                admin,
                _config: config,
            };
            (powgate, log)
        }

        /// With the admin API and these other keys.
        fn with(name: &str, keys: &str) -> (Unattended, BufReader<ChildStderr>) {
            let keys = format!("admin_listen: \"127.0.0.1:0\"\n{keys}");
            Unattended::start(ConfigFile::with(name, &keys))
        }

        /// Changes the mode `count` times, an even number, so that it is `auto` afterwards.
        /// Every change is a line in the log.
        fn change_mode(&self, count: usize) {
            assert_eq!(count % 2, 0);
            let mut stream = TcpStream::connect(self.admin).unwrap();
            stream.set_nodelay(true).unwrap();
            // If powgate waits for the log, the test has to fail, not to wait as well.
            let limit = Some(Duration::from_secs(20));
            stream.set_read_timeout(limit).unwrap();
            let mut answers = BufReader::new(stream.try_clone().unwrap());
            for mode in ["off", "auto"].into_iter().cycle().take(count) {
                let length = mode.len();
                let request = format!(
                    "PUT /mode HTTP/1.1\r\nHost: localhost\r\nContent-Length: {length}\r\n\r\n{mode}"
                );
                stream.write_all(request.as_bytes()).unwrap();
                let mut head = String::new();
                while !head.ends_with("\r\n\r\n") {
                    assert_ne!(answers.read_line(&mut head).unwrap(), 0, "powgate is gone");
                }
                assert!(head.starts_with("HTTP/1.1 204 "), "{head}");
            }
        }

        /// How many client groups have a level of their own, as of the last tick.
        fn gated_groups(&self) -> u64 {
            let request = "GET /status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
            let response = exchange(self.admin, request);
            let (_, body) = response.split_once("\r\n\r\n").unwrap();
            let status: serde_json::Value = serde_json::from_str(body).unwrap();
            status["global"]["sources"]["gated"].as_u64().unwrap()
        }

        /// Asserts that the engines go on: a group that floods for a moment gets a level of
        /// its own, for which there is a line in the log, and loses it again. Needs [`QUICK`].
        fn assert_ticking(&self) {
            let request = "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\
                           X-Forwarded-For: 203.0.113.7\r\n\r\n";
            // The next tick shows it. A machine that is busy with something else may need more
            // than one attempt to send so many at once.
            let gated = (0..10).any(|_| {
                for _ in 0..30 {
                    exchange(self.proxy, request);
                }
                self.has_gated_groups(1, Duration::from_millis(1500))
            });
            assert!(gated, "no group gets a level of its own: no more ticks");
            let calm = self.has_gated_groups(0, Duration::from_secs(15));
            assert!(calm, "the group does not lose its level: no more ticks");
        }

        /// Waits until `count` client groups have a level of their own, but no longer than `limit`.
        fn has_gated_groups(&self, count: u64, limit: Duration) -> bool {
            let started = Instant::now();
            while self.gated_groups() != count {
                if started.elapsed() > limit {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            true
        }

        fn terminate(&self) {
            terminate(&self.process);
        }

        /// The exit status, for which the process has a few seconds.
        fn exit_code(mut self) -> Option<i32> {
            exit_code(&mut self.process)
        }
    }

    impl Drop for Unattended {
        fn drop(&mut self) {
            let _ = self.process.kill();
            let _ = self.process.wait();
        }
    }

    /// Reads `log` from now on, to its end; hands out the lines.
    fn read(log: impl std::io::Read + Send + 'static) -> mpsc::Receiver<String> {
        let (lines, read) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(log).lines().map_while(Result::ok) {
                let _ = lines.send(line);
            }
        });
        read
    }

    /// The next line of a log that is being read; `None` at its end.
    fn next_line(log: &mpsc::Receiver<String>) -> Option<String> {
        match log.recv_timeout(Duration::from_secs(20)) {
            Ok(line) => Some(line),
            Err(mpsc::RecvTimeoutError::Disconnected) => None,
            Err(mpsc::RecvTimeoutError::Timeout) => panic!("no more lines, but no end either"),
        }
    }

    const MODE_CHANGED: &str = " WARN powgate::server::admin: protection mode changed from ";

    /// As after journald was stopped: whoever read the log is gone, and every write fails.
    #[test]
    fn a_log_that_cannot_be_written_stops_nothing() {
        let keys = format!("{QUICK}limits: {{ max_connections: 5 }}\n");
        let (powgate, log) = Unattended::with("broken-log", &keys);
        drop(log);
        powgate.assert_ticking();
        // The loop that accepts connections has something to say, too, at its limit ...
        let held: Vec<TcpStream> = (0..5)
            .map(|_| TcpStream::connect(powgate.proxy).unwrap())
            .collect();
        std::thread::sleep(Duration::from_millis(300));
        powgate.change_mode(2);
        drop(held);
        // ... and goes on.
        powgate.assert_ticking();
        powgate.terminate();
        assert_eq!(powgate.exit_code(), Some(0), "not a graceful shutdown");
    }

    /// As with a container's log driver that does not keep up: the log is still connected, but
    /// writing to it blocks. Then its reader comes back.
    #[test]
    fn a_log_that_nobody_reads_stops_nothing_and_says_what_is_missing() {
        // At 121 bytes each, more than the pipe (64 KB) and the queue (1 MB) hold.
        const CHANGES: usize = 12_000;
        let (powgate, log) = Unattended::with("unread-log", QUICK);
        powgate.change_mode(CHANGES);
        powgate.assert_ticking();

        let log = read(log);
        let mut seen = 0;
        let missing: usize = loop {
            let line = next_line(&log).expect("the number of missing lines");
            if let Some((_, rest)) =
                line.split_once(" WARN powgate::log: lines of the log missing here: ")
            {
                break rest.split(' ').next().unwrap().parse().unwrap();
            }
            seen += usize::from(line.contains(MODE_CHANGED));
        };
        // Every change of the mode, and the group that got a level of its own.
        assert_eq!(seen + missing, CHANGES + 1, "{missing} missing");
        // The log goes on where it is read again.
        powgate.change_mode(2);
        for _ in 0..2 {
            let line = next_line(&log).unwrap();
            assert!(line.contains(MODE_CHANGED), "{line}");
        }
        powgate.terminate();
        assert_eq!(powgate.exit_code(), Some(0));
    }

    /// What is still to be written when powgate ends is written, if somebody reads it.
    #[test]
    fn the_last_lines_are_written_before_the_process_ends() {
        // At 121 bytes each, more than fits into the pipe (64 KB), and less than fits into the
        // queue. Not much more, because powgate has only a second for its last lines.
        const CHANGES: usize = 800;
        let (powgate, log) = Unattended::with("last-lines", "");
        powgate.change_mode(CHANGES);
        powgate.terminate();
        let log = read(log);
        let lines: Vec<String> = std::iter::from_fn(|| next_line(&log)).collect();
        let changes = lines.iter().filter(|line| line.contains(MODE_CHANGED));
        assert_eq!(changes.count(), CHANGES);
        let last = lines.last().unwrap();
        assert!(
            last.ends_with(" INFO powgate::server: shutdown complete"),
            "{last}"
        );
        assert_eq!(powgate.exit_code(), Some(0));

        // If nobody reads it, the process ends all the same.
        let (powgate, _log) = Unattended::with("unread-last-lines", "");
        powgate.change_mode(CHANGES);
        powgate.terminate();
        assert_eq!(powgate.exit_code(), Some(0));
    }

    #[test]
    fn a_second_signal_ends_powgate_at_once_with_its_last_line() {
        // An application that takes requests and does not answer them.
        let application = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream = application.local_addr().unwrap();
        let (powgate, log) = Unattended::start(ConfigFile::complete(
            "second-signal",
            &format!(
                "listen: \"127.0.0.1:0\"\nadmin_listen: \"127.0.0.1:0\"\n\
                 upstream: \"http://{upstream}\"\n"
            ),
        ));
        let log = read(log);
        let mut client = TcpStream::connect(powgate.proxy).unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap();
        let _in_flight = application.accept().unwrap();

        powgate.terminate();
        while !next_line(&log)
            .unwrap()
            .contains("waiting up to 10 s for requests in flight")
        {}
        let second = Instant::now();
        powgate.terminate();
        let last = std::iter::from_fn(|| next_line(&log)).last().unwrap();
        assert!(
            last.ends_with("second shutdown signal: exiting without waiting for open connections"),
            "{last}"
        );
        assert_eq!(powgate.exit_code(), Some(0));
        assert!(
            second.elapsed() < Duration::from_secs(5),
            "{:?}",
            second.elapsed()
        );
    }

    #[test]
    fn an_error_at_startup_is_the_last_line_of_the_log() {
        let taken = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = taken.local_addr().unwrap();
        let yaml = format!("listen: \"{addr}\"\nupstream: \"http://127.0.0.1:9\"\n");
        let config = ConfigFile::complete("address-in-use", &yaml);
        let mut command = config.command();
        // Without a secret there is something in the log before that.
        command.env_remove("POWGATE_SECRET");
        let output = command.output().unwrap();
        assert_eq!(output.status.code(), Some(1));
        let stderr = String::from_utf8(output.stderr).unwrap();
        let lines: Vec<&str> = stderr.lines().collect();
        let [warning, error] = lines[..] else {
            panic!("{stderr}");
        };
        assert!(
            warning.contains(" WARN powgate::server: no secret configured"),
            "{stderr}"
        );
        let expected = format!("powgate: cannot listen on {addr}: ");
        assert!(error.starts_with(&expected), "{stderr}");

        // The same if stderr is stuck before powgate starts, as others write to it as well:
        // nobody sees the error then, but a supervisor sees that the process has ended.
        let (_reader, writer) = std::io::pipe().unwrap();
        let mut filler = writer.try_clone().unwrap();
        let written = Arc::new(Mutex::new(0));
        let count = Arc::clone(&written);
        std::thread::spawn(move || {
            while filler.write_all(&[b'\n'; 512]).is_ok() {
                *count.lock().unwrap() += 512;
            }
        });
        let mut before = 0;
        loop {
            std::thread::sleep(Duration::from_millis(100));
            let now = *written.lock().unwrap();
            if now > 0 && now == before {
                break;
            }
            before = now;
        }
        let mut process = command.stderr(writer).spawn().unwrap();
        assert_eq!(exit_code(&mut process), Some(1));

        // Before the start, errors are printed as ever.
        let config = ConfigFile::new("invalid-start", "{ source_share: 2 }");
        let output = config.command().output().unwrap();
        assert_eq!(output.status.code(), Some(1));
        let stderr = String::from_utf8(output.stderr).unwrap();
        let expected = format!("powgate: {}: adaptive.source_share: ", config.0.display());
        assert!(
            stderr.starts_with(&expected) && stderr.lines().count() == 1,
            "{stderr}"
        );
    }

    /// Out of file descriptors, `accept` fails ten times per second in each loop.
    #[test]
    fn failed_accepts_do_not_flood_the_log() {
        let config = ConfigFile::with(
            "descriptors",
            "metrics_listen: \"127.0.0.1:0\"\ntimeouts: { header_read: 60s }\n",
        );
        let mut process = Command::new("/bin/sh")
            .arg("-c")
            .arg("ulimit -n 40 && exec \"$0\" --config \"$1\"")
            .arg(env!("CARGO_BIN_EXE_powgate"))
            .arg(&config.0)
            .env("POWGATE_SECRET", "a secret that only the tests use")
            .env_remove("RUST_LOG")
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let log = read(process.stderr.take().unwrap());
        let wait_for = |text: &str| -> String {
            loop {
                let line = next_line(&log).expect(text);
                if let Some((_, rest)) = line.split_once(text) {
                    return rest.to_owned();
                }
            }
        };
        let addr = |text: &str| -> SocketAddr {
            let rest = wait_for(text);
            let end = rest.find([',', ' ']).unwrap_or(rest.len());
            rest[..end].parse().unwrap()
        };
        let proxy = addr(" listening on ");
        let metrics = addr("/metrics and /healthz on ");
        // The kernel accepts them all, but powgate cannot take the last ones over.
        let connect = |addr: SocketAddr| TcpStream::connect(addr).unwrap();
        let _held: Vec<TcpStream> = (0..45).map(|_| connect(proxy)).collect();
        wait_for("cannot accept a connection: Too many open files");
        let _scraper = connect(metrics);
        wait_for("cannot accept a connection to the metrics listener: Too many open files");
        // They go on failing, but that was all about it for a minute.
        std::thread::sleep(Duration::from_millis(1500));
        process.kill().unwrap();
        process.wait().unwrap();
        let rest: Vec<String> = std::iter::from_fn(|| next_line(&log)).collect();
        assert_eq!(rest, [""; 0]);
    }
}
