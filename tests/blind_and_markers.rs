//! End-to-end checks of decisions a and e, running the real binary against a
//! recording HTTP server on 127.0.0.1.
//!
//! - `custom_prefix_is_on_every_marker_carrying_request`: with
//!   `--canary-prefix`, every request FastXSS sends either carries the prefix,
//!   is a plain page fetch, or carries a built-in payload that has no marker at
//!   all. No `fxss` marker is left anywhere. With `--oast-domain`, blind
//!   payloads call `<canary>.<oast-domain>`, no listener starts, and the
//!   report's `blind_injections` records every one of them.
//! - `listener_mode_binds_loopback_and_turns_a_callback_into_a_finding`:
//!   without `--oast-domain`, the listener binds 127.0.0.1 (port 0 here, so
//!   the payloads must carry the bound port), a callback to it becomes a Blind
//!   finding, and the process still exits.
//!
//! Hermetic: the only servers are the test's own and FastXSS's loopback
//! listener; `oast.example.com` is only a name inside payloads, never
//! contacted; the child gets no proxy settings.

use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const EXIT_LIMIT: Duration = Duration::from_secs(120);
const PREFIX: &str = "i7b7da811";
const OAST: &str = "oast.example.com";

/// One request as the server saw it.
#[derive(Clone, Debug)]
struct Seen {
    method: String,
    /// The request target, as sent (still percent-encoded).
    target: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl Seen {
    /// Decoded (name, value) pairs from the query string and a form body.
    fn pairs(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        if let Some((_, q)) = self.target.split_once('?') {
            out.extend(url::form_urlencoded::parse(q.as_bytes()).into_owned());
        }
        if !self.body.is_empty() {
            out.extend(url::form_urlencoded::parse(self.body.as_bytes()).into_owned());
        }
        out
    }

    /// Everything FastXSS chose to put in the request, decoded where it was
    /// encoded: the raw target, decoded names and values, header values, body.
    fn text(&self) -> String {
        let mut t = self.target.clone();
        for (k, v) in self.pairs() {
            t.push('\n');
            t.push_str(&k);
            t.push('=');
            t.push_str(&v);
        }
        for (_, v) in &self.headers {
            t.push('\n');
            t.push_str(v);
        }
        t.push('\n');
        t.push_str(&self.body);
        t
    }
}

struct RecordingServer {
    port: u16,
    stop: Arc<AtomicBool>,
    seen: Arc<Mutex<Vec<Seen>>>,
    fired: Arc<Mutex<Vec<String>>>,
    accept_thread: Option<thread::JoinHandle<()>>,
}

impl RecordingServer {
    /// `fire_callbacks`: when a request carries a listener callback URL
    /// (`http://127.0.0.1:<port>/c/<canary>`), call it once, as a victim's
    /// browser would.
    fn start(fire_callbacks: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1:0");
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let fired = Arc::new(Mutex::new(Vec::new()));
        let accept_thread = {
            let (stop, seen, fired) = (stop.clone(), seen.clone(), fired.clone());
            thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let (seen, fired) = (seen.clone(), fired.clone());
                            thread::spawn(move || {
                                if let Ok(req) = handle(stream) {
                                    if fire_callbacks {
                                        maybe_fire(&req, &fired);
                                    }
                                    seen.lock().unwrap().push(req);
                                }
                            });
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            })
        };
        RecordingServer {
            port,
            stop,
            seen,
            fired,
            accept_thread: Some(accept_thread),
        }
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

impl Drop for RecordingServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.accept_thread.take() {
            let _ = t.join();
        }
    }
}

/// Calls the first listener callback URL a request carries, once per run.
fn maybe_fire(req: &Seen, fired: &Arc<Mutex<Vec<String>>>) {
    let re = Regex::new(r"http://127\.0\.0\.1:(\d+)/c/([a-z][a-z0-9]{8,24})").unwrap();
    let text = req.text();
    let Some(c) = re.captures(&text) else { return };
    let (port, canary) = (c[1].to_string(), c[2].to_string());
    {
        let mut f = fired.lock().unwrap();
        if !f.is_empty() {
            return;
        }
        f.push(format!("{port} {canary}"));
    }
    thread::spawn(move || {
        if let Ok(mut s) = TcpStream::connect(format!("127.0.0.1:{port}")) {
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = write!(
                s,
                "GET /c/{canary} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
                 User-Agent: test-victim\r\nConnection: close\r\n\r\n"
            );
            let mut sink = Vec::new();
            let _ = s.read_to_end(&mut sink);
        }
    });
}

/// The page: reflects `q` HTML-escaped (the alphanumeric probe canary still
/// reflects, so the reflected scanner sends its context payloads, but no
/// payload "works", so the CRLF scanner doesn't stop early on a reflected
/// `<script>` and sends every probe), and has a POST form with two text
/// fields.
fn page(q: &str) -> String {
    let q = q
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;");
    format!(
        "<!doctype html><html><head><title>t</title></head><body>\
         <p>You searched for {q}</p>\
         <form method=\"post\" action=\"/submit\">\
         <input type=\"text\" name=\"name\"><input type=\"text\" name=\"comment\">\
         <input type=\"submit\" value=\"Send\"></form></body></html>"
    )
}

fn handle(mut stream: TcpStream) -> std::io::Result<Seen> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if buf.len() > 1 << 20 {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or_default().to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    let body_len = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .unwrap_or(0)
        .min(1 << 20);
    let mut body = buf[header_end..].to_vec();
    while body.len() < body_len {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    let seen = Seen {
        method,
        target,
        headers,
        body: String::from_utf8_lossy(&body).to_string(),
    };
    let q = seen
        .pairs()
        .into_iter()
        .find(|(k, _)| k == "q")
        .map(|(_, v)| v)
        .unwrap_or_default();
    let html = page(&q);
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        html.len(),
        html
    );
    stream.write_all(response.as_bytes())?;
    stream.flush()?;
    Ok(seen)
}

struct TempFiles(Vec<PathBuf>);

impl Drop for TempFiles {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
    report: serde_json::Value,
}

/// Runs fastxss in no-crawl mode against `page_url` with `extra` arguments,
/// draining its output, and reads the JSON report.
fn run_fastxss(tag: &str, page_url: &str, extra: &[&str]) -> Run {
    let base = std::env::temp_dir().join(format!("fastxss-{tag}-{}", std::process::id()));
    let urls_file = base.with_extension("urls.txt");
    let report = base.with_extension("report.json");
    let _cleanup = TempFiles(vec![urls_file.clone(), report.clone()]);
    std::fs::write(&urls_file, format!("{page_url}\n")).unwrap();
    let _ = std::fs::remove_file(&report);

    let mut command = Command::new(env!("CARGO_BIN_EXE_fastxss"));
    command
        .arg("--target")
        .arg(page_url)
        .arg("--urls-file")
        .arg(&urls_file)
        .args(["--no-crawl", "--disable-dom", "--output-format", "json"])
        .arg("--output-file")
        .arg(&report)
        .args(extra)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for var in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "FASTXSS_COOKIE",
        "FASTXSS_BEARER_TOKEN",
    ] {
        command.env_remove(var);
    }
    command
        .env("NO_PROXY", "*")
        .env("no_proxy", "*")
        .env("NO_COLOR", "1");

    let mut child = command.spawn().expect("start the fastxss binary");
    let out = drain(child.stdout.take().unwrap());
    let err = drain(child.stderr.take().unwrap());
    let code = wait_with_limit(&mut child, EXIT_LIMIT);
    let ansi = Regex::new(r"\x1b\[[0-9;]*m").unwrap();
    let stdout = ansi.replace_all(&out.join().unwrap(), "").to_string();
    let stderr = ansi.replace_all(&err.join().unwrap(), "").to_string();
    let code = code.unwrap_or_else(|| {
        panic!("fastxss was still running after {EXIT_LIMIT:?} and was killed.\nstderr:\n{stderr}")
    });
    let text = std::fs::read_to_string(&report)
        .unwrap_or_else(|e| panic!("no report ({e}); exit {code:?}\nstderr:\n{stderr}"));
    let report = serde_json::from_str(&text).expect("the report is JSON");
    Run {
        code,
        stdout,
        stderr,
        report,
    }
}

fn drain(mut r: impl Read + Send + 'static) -> thread::JoinHandle<String> {
    thread::spawn(move || {
        let mut s = Vec::new();
        let _ = r.read_to_end(&mut s);
        String::from_utf8_lossy(&s).to_string()
    })
}

fn wait_with_limit(child: &mut Child, limit: Duration) -> Option<Option<i32>> {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            return Some(status.code());
        }
        if start.elapsed() >= limit {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// Built-in payload templates that carry no marker at all (no canary), and
/// the CRLF response-splitting probes, which carry none either.
fn markerless_payloads() -> HashSet<String> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("payloads");
    let mut out = HashSet::new();
    for f in ["reflected.txt", "polyglot.txt", "stored.txt"] {
        let text = std::fs::read_to_string(dir.join(f)).unwrap();
        for line in text.lines().map(str::trim) {
            let placeholder = line.contains("{{CANARY}}") || line.contains("{{OAST}}");
            if !line.is_empty() && !line.starts_with('#') && !placeholder {
                out.insert(line.to_string());
            }
        }
    }
    out.insert("%0d%0a%0d%0a<script>alert(1)</script>".to_string());
    out.insert(
        "%0d%0aContent-Type:%20text/html%0d%0a%0d%0a<script>alert(1)</script>".to_string(),
    );
    out
}

fn array<'a>(report: &'a serde_json::Value, key: &str) -> &'a Vec<serde_json::Value> {
    report
        .get(key)
        .and_then(|v| v.as_array())
        .unwrap_or_else(|| panic!("report has no `{key}` array: {report}"))
}

#[test]
fn custom_prefix_is_on_every_marker_carrying_request() {
    let server = RecordingServer::start(false);
    let page_url = format!("http://127.0.0.1:{}/page?q=hello", server.port);
    let run = run_fastxss(
        "markers",
        &page_url,
        &[
            "--canary-prefix",
            PREFIX,
            "--oast-domain",
            OAST,
            "--test-crlf",
            "--waf-detect",
        ],
    );
    assert!(
        matches!(run.code, Some(0) | Some(1)),
        "exit {:?}\nstderr:\n{}",
        run.code,
        run.stderr
    );
    assert!(
        !run.stdout.contains("Callback server listening"),
        "a listener started in OAST mode:\n{}",
        run.stdout
    );

    let seen = server.seen();
    assert!(seen.len() > 50, "only {} requests", seen.len());
    let plain_target = "/page?q=hello";
    let markerless = markerless_payloads();
    let mut without_prefix = Vec::new();
    for req in &seen {
        let text = req.text();
        assert!(
            !text.to_ascii_lowercase().contains("fxss"),
            "a default-prefix marker was sent: {} {}\n{text}",
            req.method,
            req.target
        );
        if text.contains(PREFIX) {
            continue;
        }
        let plain = req.method == "GET" && req.target == plain_target && req.body.is_empty();
        let markerless_payload = req.pairs().iter().any(|(_, v)| markerless.contains(v));
        if !(plain || markerless_payload) {
            without_prefix.push(format!("{} {} body={:?}", req.method, req.target, req.body));
        }
    }
    assert!(
        without_prefix.is_empty(),
        "marker-carrying requests without the prefix:\n{}",
        without_prefix.join("\n")
    );

    // Each kind of marker was actually exercised, with the prefix.
    let all: Vec<String> = seen.iter().map(Seen::text).collect();
    let any = |needle: &str| all.iter().any(|t| t.contains(needle));
    let canary = Regex::new(&format!(r"\bq={PREFIX}[a-z0-9]{{8}}\n")).unwrap();
    assert!(all.iter().any(|t| canary.is_match(t)), "no reflection probe");
    assert!(any(&format!("={PREFIX}mine1337")), "no parameter-miner marker");
    assert!(any(&format!("Injected-Header:{PREFIX}")), "no CRLF header marker");
    assert!(any(&format!("Set-Cookie:%20{PREFIX}=injected")), "no CRLF cookie marker");
    assert!(any(&format!("{PREFIX}waftest=")), "no WAF probe");
    assert!(any(&format!("{PREFIX}nocache=")), "no stored-scan cache-buster");
    assert!(!any(&format!("/c/{PREFIX}")), "a listener callback URL was sent");

    // Blind: payloads call <canary>.<oast-domain>, and every one is recorded.
    let host_re = Regex::new(&format!(r"({PREFIX}[a-z0-9]{{8}})\.oast\.example\.com")).unwrap();
    let mut sent_canaries = HashSet::new();
    for t in &all {
        for c in host_re.captures_iter(t) {
            // The stored scanner's `<script src=//{{CANARY}}.{{OAST}}>` also
            // names the OAST domain; it isn't a blind injection.
            if t[..c.get(0).unwrap().start()].ends_with("<script src=//") {
                continue;
            }
            sent_canaries.insert(c[1].to_string());
        }
    }
    assert!(!sent_canaries.is_empty(), "no blind payload named the OAST domain");

    let shape = Regex::new(&format!("^{PREFIX}[a-z0-9]{{8}}$")).unwrap();
    let headers: HashSet<&str> = [
        "User-Agent", "Referer", "X-Forwarded-For", "X-Forwarded-Host",
        "X-Original-URL", "X-Rewrite-URL", "Origin", "Accept-Language",
        "X-Client-IP", "X-Real-IP", "Forwarded", "CF-Connecting-IP",
    ]
    .into_iter()
    .collect();
    let mut recorded = HashMap::new();
    for inj in array(&run.report, "blind_injections") {
        let field = |k: &str| inj[k].as_str().unwrap_or_else(|| panic!("{k} in {inj}")).to_string();
        let canary = field("canary");
        assert!(shape.is_match(&canary), "{inj}");
        assert_eq!(field("payload_host"), format!("{canary}.{OAST}"), "{inj}");
        assert!(sent_canaries.contains(&canary), "recorded but never sent: {inj}");
        let (loc, method, point, url) =
            (field("location"), field("method"), field("injection_point"), field("url"));
        match loc.as_str() {
            "Body" => {
                assert_eq!(method, "POST", "{inj}");
                assert!(url.ends_with("/submit"), "{inj}");
                assert!(point == "name" || point == "comment", "{inj}");
            }
            "Query" => {
                assert_eq!((method.as_str(), point.as_str()), ("GET", "q"), "{inj}");
                assert_eq!(url, page_url, "{inj}");
            }
            "Header" => {
                assert_eq!(method, "GET", "{inj}");
                assert!(headers.contains(point.as_str()), "{inj}");
            }
            other => panic!("unexpected location {other}: {inj}"),
        }
        assert!(recorded.insert(canary, loc).is_none(), "canary recorded twice: {inj}");
    }
    for c in &sent_canaries {
        assert!(recorded.contains_key(c), "sent but not recorded: {c}");
    }
    for loc in ["Body", "Query", "Header"] {
        assert!(recorded.values().any(|l| l == loc), "no {loc} blind injection");
    }
}

#[test]
fn listener_mode_binds_loopback_and_turns_a_callback_into_a_finding() {
    let server = RecordingServer::start(true);
    let page_url = format!("http://127.0.0.1:{}/page?q=hello", server.port);
    let run = run_fastxss(
        "listener",
        &page_url,
        &["--callback-port", "0", "--blind-wait-secs", "3"],
    );

    let bound = Regex::new(r"Callback server listening on 127\.0\.0\.1:(\d+)")
        .unwrap()
        .captures(&run.stdout)
        .unwrap_or_else(|| panic!("no loopback listener line:\n{}", run.stdout));
    let port: u16 = bound[1].parse().unwrap();
    assert_ne!(port, 0);

    // Every listener URL in a payload names the loopback address and the
    // port actually bound.
    let url_re = Regex::new(r"http://([0-9.]+):(\d+)/c/").unwrap();
    let mut urls = 0;
    for req in server.seen() {
        for c in url_re.captures_iter(&req.text()) {
            assert_eq!(&c[1], "127.0.0.1");
            assert_eq!(c[2].parse::<u16>().unwrap(), port);
            urls += 1;
        }
    }
    assert!(urls > 0, "no blind payload named the listener");

    let fired = server.fired.lock().unwrap().clone();
    assert_eq!(fired.len(), 1, "the test never called the listener");
    let fired_canary = fired[0].split(' ').nth(1).unwrap().to_string();

    assert_eq!(run.code, Some(1), "expected findings (exit 1)\nstderr:\n{}", run.stderr);
    let blind_finding = array(&run.report, "findings")
        .iter()
        .any(|f| f["scanner_type"] == "Blind");
    assert!(blind_finding, "no Blind finding: {}", run.report);
    let recorded = array(&run.report, "blind_injections").iter().any(|i| {
        i["canary"] == fired_canary.as_str() && i["payload_host"] == "127.0.0.1"
    });
    assert!(recorded, "{fired_canary} not in blind_injections");
}
