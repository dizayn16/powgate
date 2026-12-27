//! Test harness: a dummy upstream, an in-process powgate on ephemeral ports, and
//! small HTTP clients (hyper for ordinary requests, raw TCP for the rest).

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http::{HeaderMap, Request, Response, StatusCode};
use http_body_util::channel::Channel;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1::SendRequest;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use powgate::clientip::{ClientContext, IpBlock};
use powgate::config::{Config, Secret};
use powgate::pow::{self, Challenge, VerifyRequest};
use powgate::server::Server;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{Mutex, Notify, oneshot};
use tokio::task::JoinHandle;

use crate::scrape::Scrape;

/// Host header sent by default.
pub const HOST: &str = "app.example";

/// More time than powgate needs for what it does at once, also on a machine that is busy with
/// something else, and less than the 10 s after which the same would happen anyway
/// (`timeouts.header_read`, and the patience with requests in flight at shutdown).
pub const AT_ONCE: Duration = Duration::from_secs(5);

/// The dummy application behind powgate.
///
/// * `/sse`: `text/event-stream`; sends `data: first`, waits for
///   [`Upstream::release_sse`], sends `data: second`, ends.
/// * `/ticks?n=N&ms=M`: `text/event-stream`; N events, one every M milliseconds.
/// * `/big?mb=N`: N MiB of `x` in 64 KiB chunks (default 64), streamed; counted in
///   [`Upstream::big_streams`] while the stream is being produced.
/// * `/slow?ms=N`: answers after N milliseconds (default 3000).
/// * `/ws` with an `Upgrade` header: `101`, then echoes every byte. The response
///   reports the `Connection` and `Upgrade` lines it saw as `x-seen-connection` and
///   `x-seen-upgrade`, and the names of all headers as `x-seen-names`; counted in
///   [`Upstream::upgrades`].
/// * `/missing...`: `404` with the echo body.
/// * anything else: `200` with a JSON echo of the request (method, target, header
///   lines, body), plus hop-by-hop headers and two `Set-Cookie` lines.
pub struct Upstream {
    pub addr: SocketAddr,
    shared: Arc<Shared>,
    /// Lets `/sse` send its second event.
    pub release_sse: Arc<Notify>,
}

/// What the upstream's handlers share.
#[derive(Default)]
struct Shared {
    hits: AtomicUsize,
    big_streams: AtomicUsize,
    upgrades: AtomicUsize,
    release_sse: Arc<Notify>,
}

impl Upstream {
    pub async fn start() -> Upstream {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let shared = Arc::new(Shared::default());
        let task_shared = Arc::clone(&shared);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    continue;
                };
                let shared = Arc::clone(&task_shared);
                tokio::spawn(async move {
                    let service =
                        service_fn(move |request| upstream_handler(request, Arc::clone(&shared)));
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .with_upgrades()
                        .await;
                });
            }
        });
        Upstream {
            addr,
            release_sse: Arc::clone(&shared.release_sse),
            shared,
        }
    }

    /// Requests received.
    pub fn hits(&self) -> usize {
        self.shared.hits.load(Ordering::SeqCst)
    }

    /// `/big` streams still being produced.
    pub fn big_streams(&self) -> usize {
        self.shared.big_streams.load(Ordering::SeqCst)
    }

    /// Upgrade requests received on `/ws`.
    pub fn upgrades(&self) -> usize {
        self.shared.upgrades.load(Ordering::SeqCst)
    }
}

type UpstreamBody = BoxBody<Bytes, Infallible>;

/// The value of `key` in the query of `request`.
fn query_param(request: &Request<Incoming>, key: &str) -> Option<u64> {
    request.uri().query()?.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        (name == key).then(|| value.parse().ok()).flatten()
    })
}

/// Decrements a counter when dropped.
struct Count(Arc<Shared>);

impl Drop for Count {
    fn drop(&mut self) {
        self.0.big_streams.fetch_sub(1, Ordering::SeqCst);
    }
}

async fn upstream_handler(
    mut request: Request<Incoming>,
    shared: Arc<Shared>,
) -> Result<Response<UpstreamBody>, Infallible> {
    shared.hits.fetch_add(1, Ordering::SeqCst);
    let path = request.uri().path().to_owned();

    if path == "/sse" {
        let release_sse = Arc::clone(&shared.release_sse);
        let (mut sender, body) = Channel::<Bytes, Infallible>::new(4);
        tokio::spawn(async move {
            let _ = sender
                .send_data(Bytes::from_static(b"data: first\n\n"))
                .await;
            release_sse.notified().await;
            let _ = sender
                .send_data(Bytes::from_static(b"data: second\n\n"))
                .await;
        });
        let response = Response::builder()
            .header("content-type", "text/event-stream")
            .header("cache-control", "no-cache")
            .body(body.boxed())
            .unwrap();
        return Ok(response);
    }

    if path == "/ticks" {
        let count = query_param(&request, "n").unwrap_or(3);
        let pause = Duration::from_millis(query_param(&request, "ms").unwrap_or(1000));
        let (mut sender, body) = Channel::<Bytes, Infallible>::new(1);
        tokio::spawn(async move {
            for tick in 0..count {
                if tick > 0 {
                    tokio::time::sleep(pause).await;
                }
                let event = Bytes::from(format!("data: tick {tick}\n\n"));
                if sender.send_data(event).await.is_err() {
                    return;
                }
            }
        });
        let response = Response::builder()
            .header("content-type", "text/event-stream")
            .body(body.boxed())
            .unwrap();
        return Ok(response);
    }

    if path == "/big" {
        let mebibytes = query_param(&request, "mb").unwrap_or(64);
        let (mut sender, body) = Channel::<Bytes, Infallible>::new(1);
        shared.big_streams.fetch_add(1, Ordering::SeqCst);
        let count = Count(Arc::clone(&shared));
        tokio::spawn(async move {
            let _count = count;
            let chunk = Bytes::from(vec![b'x'; 64 * 1024]);
            for _ in 0..mebibytes * 16 {
                if sender.send_data(chunk.clone()).await.is_err() {
                    return;
                }
            }
        });
        let length = mebibytes * 1024 * 1024;
        let response = Response::builder()
            .header("content-type", "application/octet-stream")
            .header("content-length", length)
            .body(body.boxed())
            .unwrap();
        return Ok(response);
    }

    if path == "/slow" {
        let ms = request
            .uri()
            .query()
            .and_then(|query| query.strip_prefix("ms="))
            .and_then(|ms| ms.parse().ok())
            .unwrap_or(3000);
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }

    if path == "/ws" && request.headers().contains_key("upgrade") {
        shared.upgrades.fetch_add(1, Ordering::SeqCst);
        let seen = |name: &str| {
            let lines: Vec<String> = request
                .headers()
                .get_all(name)
                .iter()
                .map(|value| value.to_str().unwrap().to_owned())
                .collect();
            lines.join(" | ")
        };
        let (connection, upgrade) = (seen("connection"), seen("upgrade"));
        let names: Vec<&str> = request.headers().keys().map(|name| name.as_str()).collect();
        let names = names.join(" ");
        let on_upgrade = hyper::upgrade::on(&mut request);
        tokio::spawn(async move {
            if let Ok(upgraded) = on_upgrade.await {
                let (mut reader, mut writer) = tokio::io::split(TokioIo::new(upgraded));
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            }
        });
        let response = Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header("connection", "Upgrade")
            .header("upgrade", "websocket")
            .header("x-seen-connection", connection)
            .header("x-seen-upgrade", upgrade)
            .header("x-seen-names", names)
            .body(Full::new(Bytes::new()).boxed())
            .unwrap();
        return Ok(response);
    }

    let status = if path.starts_with("/missing") {
        StatusCode::NOT_FOUND
    } else {
        StatusCode::OK
    };
    let method = request.method().to_string();
    let target = request.uri().to_string();
    let headers: Vec<Value> = request
        .headers()
        .iter()
        .map(|(name, value)| json!([name.as_str(), String::from_utf8_lossy(value.as_bytes())]))
        .collect();
    // A client that breaks off its body does not wait for the echo.
    let body = match request.into_body().collect().await {
        Ok(body) => body.to_bytes(),
        Err(_) => Bytes::new(),
    };
    let echo = json!({
        "method": method,
        "target": target,
        "headers": headers,
        "body": String::from_utf8_lossy(&body),
    });
    let response = Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .header("x-upstream", "yes")
        .header("connection", "x-up-hop")
        .header("x-up-hop", "1")
        .header("keep-alive", "timeout=5")
        .header("set-cookie", "a=1")
        .header("set-cookie", "b=2")
        .body(Full::new(Bytes::from(echo.to_string())).boxed())
        .unwrap();
    Ok(response)
}

/// The request as the upstream saw it (the JSON echo).
pub struct Echo(pub Value);

impl Echo {
    pub fn method(&self) -> &str {
        self.0["method"].as_str().unwrap()
    }

    pub fn target(&self) -> &str {
        self.0["target"].as_str().unwrap()
    }

    pub fn body(&self) -> &str {
        self.0["body"].as_str().unwrap()
    }

    /// The names of all headers.
    pub fn names(&self) -> BTreeSet<&str> {
        let headers = self.0["headers"].as_array().unwrap().iter();
        headers.map(|pair| pair[0].as_str().unwrap()).collect()
    }

    /// Every line of header `name`.
    pub fn all(&self, name: &str) -> Vec<String> {
        self.0["headers"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|pair| pair[0] == name)
            .map(|pair| pair[1].as_str().unwrap().to_owned())
            .collect()
    }

    /// The only line of header `name`, `None` if absent; panics on several lines.
    pub fn one(&self, name: &str) -> Option<String> {
        let mut lines = self.all(name);
        assert!(lines.len() <= 1, "{name} appears {} times", lines.len());
        lines.pop()
    }
}

/// An in-process powgate in front of a dummy upstream, or beside a front proxy (see
/// [`beside`]).
pub struct Gate {
    pub addr: SocketAddr,
    /// Only with `forward_auth`.
    pub check: Option<SocketAddr>,
    pub admin: SocketAddr,
    /// Only with `metrics_listen`, see [`METRICS`].
    pub metrics: Option<SocketAddr>,
    pub upstream: Upstream,
    pub secret: Secret,
    /// The connection of [`Gate::ask`].
    asking: Mutex<Option<Connection>>,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<anyhow::Result<()>>>,
}

/// A configuration with ephemeral listeners, the admin API, `127.0.0.1` as the only
/// trusted proxy (so tests choose client addresses with `X-Forwarded-For`), and the
/// given extra top-level keys.
pub fn yaml(upstream: SocketAddr, extra: &str) -> String {
    format!(
        "listen: \"127.0.0.1:0\"\nupstream: \"http://{upstream}\"\n\
         admin_listen: \"127.0.0.1:0\"\ntrusted_proxies: [\"127.0.0.1/32\"]\n{extra}"
    )
}

/// The same for a powgate beside the front proxy `proxy`.
pub fn beside(proxy: &str, extra: &str) -> String {
    format!(
        "listen: \"127.0.0.1:0\"\nforward_auth: {{ listen: \"127.0.0.1:0\", proxy: {proxy} }}\n\
         admin_listen: \"127.0.0.1:0\"\ntrusted_proxies: [\"127.0.0.1/32\"]\n{extra}"
    )
}

/// An address (for `X-Forwarded-For`) in the `i`-th of 512 client groups (/24s).
pub fn group(i: usize) -> String {
    assert!(i < 512);
    // The block for benchmarks, 198.18.0.0/15.
    format!("198.{}.{}.1", 18 + i / 256, i % 256)
}

/// An ephemeral metrics listener.
pub const METRICS: &str = "metrics_listen: \"127.0.0.1:0\"\n";

/// Sends `count` requests concurrently, each on its own connection and from a client
/// group of its own: load that no group is to blame for.
pub async fn distributed_load(gate: &Gate, path: &str, count: usize) {
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..count {
        let client = group(i);
        let request = api(path, &[("x-forwarded-for", client.as_str())]);
        tasks.spawn(send(gate.addr, request));
    }
    while let Some(reply) = tasks.join_next().await {
        reply.unwrap();
    }
}

/// Files for lists of suspects, in a directory of its own that is removed on drop.
pub struct Lists(PathBuf);

impl Lists {
    pub fn new() -> Lists {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("powgate-lists-{}-{number}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        Lists(dir)
    }

    /// One list with this content.
    pub fn with(name: &str, text: &str) -> Lists {
        let lists = Lists::new();
        lists.put(name, text);
        lists
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// Writes a list and then puts it in the place of the one before, as
    /// docs/SUSPECT-LISTS.md says.
    pub fn put(&self, name: &str, text: &str) {
        let new = self.path(&format!("{name}.new"));
        std::fs::write(&new, text).unwrap();
        std::fs::rename(new, self.path(name)).unwrap();
    }

    pub fn remove(&self, name: &str) {
        std::fs::remove_file(self.path(name)).unwrap();
    }

    /// The key `suspects` for these lists, which are called like their files.
    pub fn yaml(&self, bits: u8, names: &[&str]) -> String {
        let list = |name: &&str| {
            let file = self.path(name);
            format!("{{ name: {name}, file: \"{}\" }}", file.display())
        };
        let lists: Vec<String> = names.iter().map(list).collect();
        let lists = lists.join(", ");
        format!("suspects: {{ bits: {bits}, lists: [{lists}] }}\n")
    }
}

impl Drop for Lists {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `mode: always` with one cheap level (8 bits), for gate tests.
pub const ALWAYS: &str = "mode: always\nadaptive:\n  levels:\n    - { bits: 8, rps: 1000000 }\n";

impl Gate {
    /// powgate with `yaml(upstream, extra)` in front of a new dummy upstream.
    pub async fn start(extra: &str) -> Gate {
        let upstream = Upstream::start().await;
        let config = yaml(upstream.addr, extra);
        Gate::start_config(upstream, &config).await
    }

    /// powgate beside `proxy`, with `beside(proxy, extra)`, and a dummy application that
    /// only a stand-in for that proxy knows.
    pub async fn start_beside(proxy: &str, extra: &str) -> Gate {
        Gate::start_config(Upstream::start().await, &beside(proxy, extra)).await
    }

    /// powgate with a complete YAML configuration.
    pub async fn start_config(upstream: Upstream, config: &str) -> Gate {
        Gate::start_with(upstream, config, Secret::generate().unwrap()).await
    }

    /// The same with this secret: instances with the same one accept each other's tokens.
    pub async fn start_with(upstream: Upstream, config: &str, secret: Secret) -> Gate {
        let config = Config::from_yaml_str(config).unwrap();
        let server = Server::bind(config, secret.clone()).await.unwrap();
        let addr = server.local_addr();
        let check = server.check_addr();
        let admin = server.admin_addr().unwrap();
        let metrics = server.metrics_addr();
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(server.serve(async {
            let _ = stopped.await;
        }));
        Gate {
            addr,
            check,
            admin,
            metrics,
            upstream,
            secret,
            asking: Mutex::new(None),
            stop: Some(stop),
            task: Some(task),
        }
    }

    /// Starts the graceful shutdown and returns the server task.
    pub fn begin_shutdown(&mut self) -> JoinHandle<anyhow::Result<()>> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        self.task.take().unwrap()
    }

    pub async fn send(&self, request: Request<Full<Bytes>>) -> Reply {
        send(self.addr, request).await
    }

    pub async fn admin(&self, request: Request<Full<Bytes>>) -> Reply {
        send(self.admin, request).await
    }

    /// Sends a request that is forwarded, and in flight until [`Gate::complete`] ends it.
    pub fn hold(&self, headers: &[(&str, &str)]) -> JoinHandle<Reply> {
        tokio::spawn(send(self.addr, api("/sse", headers)))
    }

    /// Lets the application complete the responses to all requests that are held.
    pub async fn complete(&self, held: impl IntoIterator<Item = JoinHandle<Reply>>) {
        for request in held {
            while !request.is_finished() {
                self.upstream.release_sse.notify_one();
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(request.await.unwrap().status, StatusCode::OK);
        }
    }

    /// Sends a check, see [`check`], on a connection that is kept for the next one, as every
    /// front proxy does it.
    pub async fn ask(&self, check: Request<Full<Bytes>>) -> Reply {
        let mut kept = self.asking.lock().await;
        if kept.is_none() {
            *kept = Some(Connection::open(self.check.unwrap()).await);
        }
        kept.as_mut().unwrap().send(check).await
    }

    /// The `/status` document of the admin API.
    pub async fn status(&self) -> Value {
        let reply = self
            .admin(request("GET", "/status", &[("host", "localhost")], ""))
            .await;
        assert_eq!(reply.status, StatusCode::OK);
        reply.json()
    }

    /// `PUT /mode`.
    pub async fn set_mode(&self, mode: &str) {
        let put = request("PUT", "/mode", &[("host", "localhost")], mode);
        assert_eq!(self.admin(put).await.status, StatusCode::NO_CONTENT);
    }

    /// `/metrics` of the admin listener. It includes everything that has been answered
    /// before the call, because powgate serves a text for at most 250 ms.
    pub async fn scrape(&self) -> Scrape {
        tokio::time::sleep(Duration::from_millis(260)).await;
        let reply = self
            .admin(request("GET", "/metrics", &[("host", "localhost")], ""))
            .await;
        assert_eq!(reply.status, StatusCode::OK);
        Scrape::parse(&reply.text())
    }

    /// Scrapes until `condition` holds and returns that scrape; panics after 10 s.
    pub async fn scrape_when(&self, what: &str, condition: impl Fn(&Scrape) -> bool) -> Scrape {
        let started = std::time::Instant::now();
        loop {
            let scrape = self.scrape().await;
            if condition(&scrape) {
                return scrape;
            }
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "{what}: {scrape:#?}"
            );
        }
    }

    /// Polls `/status` until `condition` holds and returns that document; panics after
    /// 10 s. Rates and levels change at the engines' one-second ticks.
    pub async fn status_when(&self, what: &str, condition: impl Fn(&Value) -> bool) -> Value {
        let started = std::time::Instant::now();
        loop {
            let status = self.status().await;
            if condition(&status) {
                return status;
            }
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "{what}: {status}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Fetches a challenge page as a navigation with `headers`, solves it and
    /// submits the solution with the same headers; returns the cookie pair
    /// (`powgate=v1...`) of the `Set-Cookie` answer.
    pub async fn obtain_token(&self, headers: &[(&str, &str)]) -> String {
        let page = self.send(navigation("/page", headers)).await;
        assert_eq!(
            page.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            page.text()
        );
        let body = solve(&challenge_json(&page.text()));
        let reply = self.send(verify_request(headers, &body)).await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.text());
        let set_cookie = reply.header("set-cookie");
        set_cookie.split(';').next().unwrap().to_owned()
    }
}

/// A response with its complete body.
#[derive(Debug)]
pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl Reply {
    /// The only line of header `name`; panics if absent or repeated.
    pub fn header(&self, name: &str) -> String {
        let mut lines = self.headers.get_all(name).iter();
        let value = lines
            .next()
            .unwrap_or_else(|| panic!("no {name} header in {:?}", self.headers));
        assert!(lines.next().is_none(), "several {name} headers");
        value.to_str().unwrap().to_owned()
    }

    pub fn has(&self, name: &str) -> bool {
        self.headers.contains_key(name)
    }

    pub fn text(&self) -> String {
        String::from_utf8(self.body.to_vec()).unwrap()
    }

    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|error| panic!("{error}: {:?}", self.body))
    }

    pub fn echo(&self) -> Echo {
        assert!(self.has("x-upstream"), "not an upstream response: {self:?}");
        Echo(self.json())
    }

    /// Asserts a powgate JSON error.
    pub fn assert_error(&self, status: StatusCode, code: &str) {
        assert_eq!(self.status, status, "{self:?}");
        assert_eq!(self.header("content-type"), "application/json");
        assert_eq!(self.header("cache-control"), "no-store");
        assert_eq!(self.header("x-content-type-options"), "nosniff");
        assert_eq!(self.text(), format!(r#"{{"error":"{code}"}}"#));
    }
}

/// Sends `request` on a new connection and reads the whole response.
pub async fn send(addr: SocketAddr, request: Request<Full<Bytes>>) -> Reply {
    Connection::open(addr).await.send(request).await
}

/// A client connection that is kept alive between requests.
pub struct Connection(SendRequest<Full<Bytes>>);

impl Connection {
    pub async fn open(addr: SocketAddr) -> Connection {
        let stream = TcpStream::connect(addr).await.unwrap();
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(connection);
        Connection(sender)
    }

    /// Sends `request` and reads the whole response.
    pub async fn send(&mut self, request: Request<Full<Bytes>>) -> Reply {
        self.0.ready().await.unwrap();
        let response = self.0.send_request(request).await.unwrap();
        let (parts, body) = response.into_parts();
        let body = body.collect().await.unwrap().to_bytes();
        Reply {
            status: parts.status,
            headers: parts.headers,
            body,
        }
    }
}

/// A request; `Host: app.example` is added unless `headers` has a `host`.
pub fn request(
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> Request<Full<Bytes>> {
    let mut builder = Request::builder().method(method).uri(target);
    if !headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("host"))
    {
        builder = builder.header("host", HOST);
    }
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder
        .body(Full::new(Bytes::from(body.to_owned())))
        .unwrap()
}

/// `GET` with `Accept: text/html` (a navigation) plus `headers`.
pub fn navigation(target: &str, headers: &[(&str, &str)]) -> Request<Full<Bytes>> {
    let mut all = vec![("accept", "text/html,application/xhtml+xml")];
    all.extend_from_slice(headers);
    request("GET", target, &all, "")
}

/// `GET` with `Accept: application/json` (not a navigation) plus `headers`.
pub fn api(target: &str, headers: &[(&str, &str)]) -> Request<Full<Bytes>> {
    let mut all = vec![("accept", "application/json")];
    all.extend_from_slice(headers);
    request("GET", target, &all, "")
}

/// The names of the headers in which `proxy` describes a request: URI and method.
pub fn description(proxy: &str) -> [&'static str; 2] {
    match proxy {
        "nginx" => ["x-original-uri", "x-original-method"],
        _ => ["x-forwarded-uri", "x-forwarded-method"],
    }
}

/// The question of `proxy` about a request with these headers.
pub fn check(
    proxy: &str,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
) -> Request<Full<Bytes>> {
    let [uri_name, method_name] = description(proxy);
    let mut all = vec![(uri_name, target), (method_name, method)];
    all.extend_from_slice(headers);
    request("GET", "/check", &all, "")
}

/// `POST /.powgate/verify` with `Content-Type: application/json`.
pub fn verify_request(headers: &[(&str, &str)], body: &str) -> Request<Full<Bytes>> {
    let mut all = vec![("content-type", "application/json")];
    all.extend_from_slice(headers);
    request("POST", "/.powgate/verify", &all, body)
}

/// The challenge JSON embedded in a challenge page, as text.
pub fn challenge_text(page: &str) -> String {
    let open = r#"<script id="powgate-challenge" type="application/json">"#;
    let start = page.find(open).unwrap() + open.len();
    let end = start + page[start..].find("</script>").unwrap();
    page[start..end].to_owned()
}

/// The challenge JSON embedded in a challenge page.
pub fn challenge_json(page: &str) -> Value {
    serde_json::from_str(&challenge_text(page)).unwrap()
}

fn decode<const N: usize>(text: &Value) -> [u8; N] {
    URL_SAFE_NO_PAD
        .decode(text.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

/// Solves a challenge with the reference solver; returns the verify body.
pub fn solve(challenge: &Value) -> String {
    let seed = decode::<32>(&challenge["seed"]);
    let bits = u8::try_from(challenge["bits"].as_u64().unwrap()).unwrap();
    VerifyRequest {
        ts: challenge["ts"].as_u64().unwrap(),
        bits,
        rand: decode::<16>(&challenge["rand"]),
        seed,
        nonces: pow::solve(&seed, bits),
    }
    .to_json()
}

/// A challenge signed with `secret` for an arbitrary `bits` (the server would only
/// issue its configured levels), as the server would compute it for `ip`, `host`
/// and `user_agent`.
pub fn craft_challenge(
    secret: &Secret,
    ip: &str,
    host: &str,
    user_agent: Option<&str>,
    bits: u8,
    ts: u64,
) -> Challenge {
    let ip: IpAddr = ip.parse().unwrap();
    let ctx = ClientContext::new(
        host.as_bytes(),
        IpBlock::new(ip, 24, 64),
        user_agent.map(str::as_bytes),
    )
    .unwrap();
    Challenge::new(secret, &ctx, bits, ts, [7; 16])
}

/// The verify body with which the client `ip` with `user_agent` gets a token of `bits`,
/// without a challenge page: that works in every mode.
pub fn solution(gate: &Gate, ip: &str, user_agent: &str, bits: u8) -> String {
    let challenge = craft_challenge(&gate.secret, ip, HOST, Some(user_agent), bits, now());
    VerifyRequest {
        ts: challenge.ts,
        bits,
        rand: challenge.rand,
        seed: challenge.seed,
        nonces: pow::solve(&challenge.seed, bits),
    }
    .to_json()
}

/// Submits a [`solution`] and returns the cookie pair with the token.
pub async fn mint_token(gate: &Gate, ip: &str, user_agent: &str, bits: u8) -> String {
    let body = solution(gate, ip, user_agent, bits);
    let headers = [("x-forwarded-for", ip), ("user-agent", user_agent)];
    let reply = gate.send(verify_request(&headers, &body)).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.text());
    let set_cookie = reply.header("set-cookie");
    set_cookie.split(';').next().unwrap().to_owned()
}

/// Unix seconds.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Writes `request` on a new connection and reads until the server closes it.
pub async fn raw(addr: SocketAddr, request: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut response))
        .await
        .expect("the server did not close the connection")
        .unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

/// Reads from `stream` until the end of a response head; returns the head.
pub async fn read_head(stream: &mut TcpStream) -> String {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut byte))
            .await
            .expect("no response head")
            .unwrap();
        assert_eq!(n, 1, "connection closed inside a response head: {head:?}");
        head.push(byte[0]);
    }
    String::from_utf8(head).unwrap()
}

/// A local address that refuses every connection at once, until the tests end.
///
/// The port stays taken: the kernel may give a free one to a parallel test at any moment,
/// and then that test's server answers. What takes it is a socket that does not listen. It
/// is connected elsewhere, because macOS lets connections to a merely bound one time out.
pub async fn closed_port() -> SocketAddr {
    let elsewhere = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let connected = socket.connect(elsewhere.local_addr().unwrap());
    let connected = connected.await.unwrap();
    let addr = connected.local_addr().unwrap();
    // Never closed: a guard for the caller to keep could be dropped too early by mistake.
    std::mem::forget((connected, elsewhere));
    addr
}

/// It depends on the operating system whether [`closed_port`] keeps its promises.
#[tokio::test]
async fn a_closed_port_refuses_connections_and_stays_taken() {
    let addr = closed_port().await;
    let connect = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr));
    let error = connect.await.expect("no answer").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ConnectionRefused);
    let error = TcpSocket::new_v4().unwrap().bind(addr).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::AddrInUse);
}

/// A limit of one request per second as a visitor sees it. Nobody knows how much time passes
/// between two requests of a test, because this machine may be busy with something else.
pub struct Limit {
    burst: u64,
    /// Before the first request.
    began: Instant,
    /// How many requests it has let through.
    pub passed: u64,
}

impl Limit {
    /// A limit that has not been used yet.
    pub fn with_burst(burst: u64) -> Limit {
        Limit {
            burst,
            began: Instant::now(),
            passed: 0,
        }
    }

    /// Repeats a request until the limit refuses it, and returns the refusal: usually after
    /// the burst, or at once if that has been used up. Every second lets one more through.
    pub async fn refusal(&mut self, ask: impl AsyncFn() -> Reply) -> Reply {
        for _ in 0..20 {
            let reply = ask().await;
            if !reply.status.is_success() {
                let most = self.burst + self.began.elapsed().as_secs();
                let passed = self.passed;
                assert!((self.burst..=most).contains(&passed), "{passed} passed");
                return reply;
            }
            self.passed += 1;
        }
        panic!("nothing is refused");
    }
}

/// Asserts that nobody listens any more where the server accepted `connection`, which it
/// has closed since. The end that is still open here keeps the port taken, so that no
/// parallel test can be listening there now.
pub async fn assert_nobody_listens(connection: &TcpStream) {
    let addr = connection.peer_addr().unwrap();
    let error = TcpStream::connect(addr).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ConnectionRefused);
}

/// Waits until the server closes `stream` (reading and discarding whatever it still
/// sends); returns how long that took. Panics if it stays open for 10 s.
pub async fn time_until_closed(stream: &mut TcpStream) -> Duration {
    let started = std::time::Instant::now();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buffer))
            .await
            .expect("the connection stayed open");
        match read {
            Ok(0) | Err(_) => return started.elapsed(),
            Ok(_) => {}
        }
    }
}

/// A connection with a receive buffer of about `size` bytes, so that powgate soon has to wait
/// for a reader that stops. Otherwise macOS lets the buffer grow, although nobody reads, and now
/// and then a whole response of 2.8 MB fits between the two ends.
pub async fn connect_with_buffer(addr: SocketAddr, size: u32) -> TcpStream {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(size).unwrap();
    socket.connect(addr).await.unwrap()
}

/// Opens a WebSocket-style tunnel to `/ws` for the client `xff` (an
/// `X-Forwarded-For` value) and returns the connection after the `101`.
pub async fn open_tunnel(addr: SocketAddr, xff: &str) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let request = format!(
        "GET /ws HTTP/1.1\r\nHost: {HOST}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         X-Forwarded-For: {xff}\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let head = read_head(&mut stream).await;
    assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
    stream
}

/// Writes `message` into a tunnel to the echoing upstream and reads it back.
pub async fn echo_through(tunnel: &mut TcpStream, message: &[u8]) {
    tunnel.write_all(message).await.unwrap();
    let mut echoed = vec![0u8; message.len()];
    tokio::time::timeout(Duration::from_secs(5), tunnel.read_exact(&mut echoed))
        .await
        .expect("no echo")
        .unwrap();
    assert_eq!(echoed, message);
}
