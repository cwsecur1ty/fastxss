//! `--no-crawl` must exit once its URLs are scanned.
//!
//! main.rs used to clone the crawl channel's sender into the no-crawl feeder
//! and keep the original alive, so the scan loop never saw the channel close:
//! FastXSS sent its requests, then hung until its caller killed it, and the
//! post-scan phase and the report never ran.
//!
//! This runs the real binary the way Kanine runs it (`--urls-file`,
//! `--no-crawl`, `--disable-dom`, `--disable-blind`, a JSON report file)
//! against a small HTTP server on 127.0.0.1, and requires exit code 0 and the
//! report within a time limit. Hermetic: the only server is the one below, on
//! a loopback port the OS picks, and the child gets no proxy settings, so
//! nothing leaves the machine.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

/// Against this server a fixed scan takes a few seconds; the limit only has
/// to tell "finished" from "never exits".
const EXIT_LIMIT: Duration = Duration::from_secs(60);

/// No forms, no query parameters, and nothing from the request is echoed, so
/// FastXSS has nothing to report and should exit 0.
const PAGE: &str = "<!doctype html><html><head><title>static</title></head>\
                    <body><p>A static page.</p></body></html>";

/// Answers every request on 127.0.0.1 with `PAGE`, one connection at a time
/// per thread, and closes each connection after its response.
struct LoopbackServer {
    port: u16,
    stop: Arc<AtomicBool>,
    requests: Arc<AtomicUsize>,
    accept_thread: Option<thread::JoinHandle<()>>,
}

impl LoopbackServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1:0");
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(AtomicUsize::new(0));
        let accept_thread = {
            let stop = stop.clone();
            let requests = requests.clone();
            thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let requests = requests.clone();
                            thread::spawn(move || {
                                if answer(stream).is_ok() {
                                    requests.fetch_add(1, Ordering::SeqCst);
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
        LoopbackServer {
            port,
            stop,
            requests,
            accept_thread: Some(accept_thread),
        }
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

impl Drop for LoopbackServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.accept_thread.take() {
            let _ = t.join();
        }
    }
}

/// Reads one request (headers, then a `Content-Length` body if any) and
/// sends `PAGE` with `Connection: close`.
fn answer(mut stream: TcpStream) -> std::io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if buf.len() > 1 << 20 {
            return Ok(());
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_ascii_lowercase();
    let body_len = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0)
        .min(1 << 20);
    let mut have = buf.len() - header_end;
    while have < body_len {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        have += n;
    }
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        PAGE.len(),
        PAGE
    );
    stream.write_all(response.as_bytes())?;
    stream.flush()
}

/// Temporary files for one run, removed on drop.
struct TempFiles(Vec<PathBuf>);

impl Drop for TempFiles {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Waits up to `limit` for the child; kills it and returns `None` if it's
/// still running then.
fn wait_with_limit(child: &mut Child, limit: Duration) -> Option<std::process::ExitStatus> {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            return Some(status);
        }
        if start.elapsed() >= limit {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn no_crawl_scan_exits_and_writes_its_report() {
    let server = LoopbackServer::start();
    let target = format!("http://127.0.0.1:{}/", server.port);

    let tag = format!("fastxss-no-crawl-{}-{}", std::process::id(), server.port);
    let urls_file = std::env::temp_dir().join(format!("{tag}-urls.txt"));
    let report = std::env::temp_dir().join(format!("{tag}-report.json"));
    let _cleanup = TempFiles(vec![urls_file.clone(), report.clone()]);
    std::fs::write(&urls_file, format!("{target}\n")).unwrap();
    let _ = std::fs::remove_file(&report);

    let mut command = Command::new(env!("CARGO_BIN_EXE_fastxss"));
    command
        .arg("--target")
        .arg(&target)
        .arg("--urls-file")
        .arg(&urls_file)
        .args(["--no-crawl", "--output-format", "json", "--output-file"])
        .arg(&report)
        .args(["--disable-dom", "--disable-blind"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    // Loopback only: no proxy, and no credentials from the test's environment.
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
    command.env("NO_PROXY", "*").env("no_proxy", "*");

    let started = Instant::now();
    let mut child = command.spawn().expect("start the fastxss binary");
    let status = wait_with_limit(&mut child, EXIT_LIMIT);

    let status = status.unwrap_or_else(|| {
        panic!(
            "fastxss --no-crawl was still running after {EXIT_LIMIT:?} ({} requests served) \
             and was killed: it never exits in no-crawl mode",
            server.requests()
        )
    });
    assert!(server.requests() > 0, "fastxss never fetched {target}");
    assert_eq!(
        status.code(),
        Some(0),
        "fastxss --no-crawl exited with {status} after {:?}; expected 0 (no findings)",
        started.elapsed()
    );
    let written = std::fs::metadata(&report).map(|m| m.len()).unwrap_or(0);
    assert!(
        written > 0,
        "fastxss exited but wrote no report to {}",
        report.display()
    );
}
