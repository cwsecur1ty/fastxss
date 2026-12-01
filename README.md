<div align="center">

# FastXSS

**Advanced XSS Vulnerability Scanner**

[![build](https://img.shields.io/badge/build-passing-brightgreen)]()
[![language](https://img.shields.io/badge/language-Rust-orange)](https://www.rust-lang.org/)
[![license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Fast, cross-site scripting detection built in Rust.
Reflected, stored, DOM-based, and blind/out-of-band XSS. All in one tool.

---

</div>

## Features

- **Reflected XSS** -- Probe-first detection with context-aware payloads. Browser-verified execution confirmation.
- **Stored XSS** -- Inject via forms, revisit pages to detect persistence.
- **DOM-based XSS** -- Headless Chrome with 15+ JavaScript sink hooks.
- **Blind/OOB XSS** -- Built-in callback server with unique token tracking.
- **API & GraphQL** -- OpenAPI/Swagger spec parsing, GraphQL introspection, JSON body injection.
- **Parameter Mining** -- 200+ built-in params, JS source extraction, response-diff hidden param detection.
- **Cookie XSS** -- Cookie value reflection testing with targeted payloads.
- **Authentication** -- Form-based login with CSRF extraction, bearer token support.
- **SPA Support** -- Renders JS-heavy pages with Chrome to find React/Vue/Angular forms.
- **Resilient** -- Retry with exponential backoff, Ctrl+C cleanup, render timeouts.

## Installation

```bash
git clone https://github.com/cwsecur1ty/fastxss.git
cd fastxss
cargo build --release
```

Requires [Rust](https://rustup.rs/) 1.70+ and Chrome/Edge for DOM scanning.

## Quick Start

```bash
# Basic scan
fastxss -t https://example.com

# Reflected only (fast, no browser)
fastxss -t https://example.com --disable-dom --disable-blind --disable-stored

# Full scan with API + GraphQL discovery
fastxss -t https://example.com --test-apis --test-graphql

# HTML report
fastxss -t https://example.com --output-format html -o report.html

# Authenticated scan
fastxss -t https://example.com --auth-url https://example.com/login --auth-user admin --auth-pass secret

# With cookies, read from a file only you can read
install -m 600 /dev/null cookie.txt && printf '%s\n' "session=abc123; token=xyz" > cookie.txt
fastxss -t https://example.com --cookie-file cookie.txt

# API token auth, from the environment
FASTXSS_BEARER_TOKEN="$TOKEN" fastxss -t https://api.example.com

# A header whose value contains commas (repeat --header for more)
fastxss -t https://example.com --header "User-Agent: Example/1.0 (compatible, +https://example.com/scanner)"

# Point external-resource payloads at your own callback (OAST) domain
fastxss -t https://example.com --oast-domain oast.example.com

# Through a proxy
fastxss -t https://example.com --proxy http://127.0.0.1:8080 --insecure

# Blind XSS through the OAST server (no local listener)
fastxss -t https://example.com --oast-domain oast.example.com

# Blind XSS with the built-in loopback listener (local/lab targets)
fastxss -t https://example.com --callback-port 8844

# Prefix every marker with a run token, so requests can be attributed
fastxss -t https://example.com --canary-prefix i7b7da811
```

## Options

**Scan Scope:**
| Flag | Description |
|------|-------------|
| `-t, --target <URL>` | Target URL *(required)* |
| `-c, --concurrency <N>` | Concurrent requests (default: 50) |
| `--crawl-depth <N>` | Max crawl depth (default: 10) |
| `--scope <DOMAINS>` | Allowed domains (comma-separated) |
| `--rate-limit <N>` | Requests/sec (default: 100) |
| `--max-retries <N>` | Retry on 429/5xx (default: 3) |
| `--respect-robots` | Honor robots.txt |

**Authentication:**
| Flag | Description |
|------|-------------|
| `--auth-url <URL>` | Login page for form-based auth |
| `--auth-user <USER>` | Login username/email |
| `--auth-pass <PASS>` | Login password |
| `--bearer-token-file <PATH>` | Read the API bearer token from a file |
| `--cookie-file <PATH>` | Read the cookie header value from a file |
| `--bearer-token <TOKEN>` | API bearer token *(discouraged: see below)* |
| `--cookie <STRING>` | Cookie header value *(discouraged: see below)* |

**Credentials.** The cookie and the bearer token are each taken from the first of these that is set:

1. `--cookie` / `--bearer-token`. Still supported, but discouraged: other users on the same machine can read a process's command line (for example with `ps`).
2. `--cookie-file` / `--bearer-token-file`. On Linux and macOS the file must be mode `0600` or stricter (`0400`): FastXSS refuses a file that its group or other users can read, or that is executable. On Windows FastXSS doesn't check the file's permissions, because NTFS controls access with ACLs rather than mode bits. Keep the file somewhere only your account can read, such as your user profile.
3. The `FASTXSS_COOKIE` / `FASTXSS_BEARER_TOKEN` environment variables. An empty variable counts as unset.

A flag and its file can't be given together. Surrounding whitespace, including a trailing newline, is removed from a file or variable. If a credential can't be loaded, FastXSS exits with code `2` before sending anything, and the error names the file or variable, never the value.

**Scanner Modules:**
| Flag | Description |
|------|-------------|
| `--disable-dom` | Skip DOM scanning (no Chrome) |
| `--disable-blind` | Skip blind/OOB scanning |
| `--disable-stored` | Skip stored XSS scanning |
| `--test-apis` | Probe API endpoints + parse OpenAPI specs |
| `--test-graphql` | GraphQL introspection + argument testing |

**Output:**
| Flag | Description |
|------|-------------|
| `--output-format <FMT>` | `terminal`, `json`, or `html` |
| `-o, --output-file <PATH>` | Write report to file |
| `-v` | Verbosity (`-v` info, `-vv` debug, `-vvv` trace) |

**Advanced:**
| Flag | Description |
|------|-------------|
| `--proxy <URL>` | HTTP/SOCKS5 proxy |
| `--header <"Name: value">` | One custom header, never split, so the value may contain commas. Repeat for more. Overrides a `--headers` entry with the same name |
| `--headers <H>` | Custom headers, comma-separated. Every comma splits, so a value can't contain one: use `--header` for that |
| `--oast-domain <DOMAIN>` | Your callback (OAST) domain for payloads that load an external resource, including blind XSS (see below) |
| `--canary-prefix <PREFIX>` | Prefix every canary and marker starts with (default: `fxss`). 1-16 chars, `[a-z][a-z0-9]*` (see below) |
| `--wordlist <PATH>` | Custom XSS payload wordlist |
| `--param-wordlist <PATH>` | Parameter mining wordlist |
| `--callback-host <HOST>` | Payload host for the built-in blind listener (default: `127.0.0.1`). The listener itself always binds `127.0.0.1` |
| `--callback-port <PORT>` | Built-in blind listener port (default: 8844; `0` picks a free port) |
| `--insecure` | Accept invalid TLS certs |

**Payload hosts.** Payloads never name a real third-party domain: a stored payload can stay in the target's data after the scan and load in a real visitor's browser. Payloads that load an external resource (such as `<script src=//…>`) name `<canary>.<oast-domain>`, so a callback can be matched to the injection that caused it. Without `--oast-domain` they name `<canary>.fastxss.invalid`. Payloads that are only checked for reflection always use `fastxss.invalid`. `.invalid` is a reserved top-level domain that never resolves, so a browser that renders the payload makes no request. A custom `--wordlist` can use the same `{{OAST}}` placeholder, alongside `{{CANARY}}`.

**Blind XSS.** The callback listener never starts unless blind scanning is on (it's on by default; `--disable-blind` turns it off).

- **With `--oast-domain`:** blind payloads call back to `<canary>.<oast-domain>` — the same host scheme as the other external-resource payloads — and **no local listener starts**. The OAST server receives the callbacks; your orchestrator polls it and matches each callback to its injection by the canary. Every blind injection is recorded in the JSON report's `blind_injections` array (see [INTEGRATION.md](INTEGRATION.md)).
- **Without `--oast-domain`:** FastXSS runs its built-in listener, which **binds `127.0.0.1`** (loopback only). The payload host defaults to `127.0.0.1`, so this mode suits local and lab targets whose browser runs on the same host. `--callback-host` sets the payload host and `--callback-port` the port; the bind address is always loopback.

**Canary prefix.** Every marker FastXSS sends — the canaries in payloads, the parameter miner's reflection marker, the CRLF and WAF probe values, the DOM and cache-busting parameter names — starts with a shared prefix. It defaults to `fxss`. Pass `--canary-prefix <PREFIX>` to change it; an orchestrator can pass its run token (for example `i7b7da811`), so every marker-carrying request can be attributed to the run from the target's logs. A prefix is 1 to 16 characters, a lowercase letter followed by lowercase letters or digits. A random canary part never forms a brand string (`k9`, `kanine`, `fastxss`, `sero`); a draw that would is thrown away and redrawn.

## How It Works

```
Crawler ──> Scanner Dispatcher ──> Reflected (probe-first + browser verify)
  │              │                  Stored (inject + revisit)
  │              │                  DOM (Chrome sink hooks)
  │              │                  Blind (callback server)
  │              │
  │         Post-Scan ───────────> API Discovery (Swagger/OpenAPI)
  │                                GraphQL Introspection
  │                                Parameter Mining
  v
Reporter <── Findings Channel ──> Terminal / JSON / HTML
```

1. **Crawl** -- BFS spider discovers pages, forms, parameters, and cookies.
2. **Probe** -- Each parameter gets a canary probe. No reflection = skip (saves hundreds of requests).
3. **Target** -- Context detection (script, attribute, template literal, SVG, comment) selects relevant payloads.
4. **Verify** -- High-severity findings verified in headless Chrome for confirmed execution.
5. **Discover** -- API probing, GraphQL introspection, and hidden parameter mining expand attack surface.
6. **Report** -- Deduplicated, severity-rated findings with CSP header analysis.

## Verifying CI locally (`scripts/verify.sh`)

CI runs two gates: `cargo test --locked` and a cargo-deny licence check (`.github/workflows/ci.yml`). On a workstation where freshly built native binaries are blocked (for example Windows Smart App Control, which stops cargo's test executables from running), `scripts/verify.sh` runs those same gates inside containers, so a local pass means what CI's does.

```bash
scripts/verify.sh            # both checks
scripts/verify.sh test       # just cargo test --locked
scripts/verify.sh licences   # just the cargo-deny licence check
```

- Runs on Git Bash (Windows, Docker Desktop) and on Linux.
- Uses the pinned `rust:1.99.1-slim-trixie` image (by digest) and the pinned, checksum-verified cargo-deny `0.20.2` — the same versions CI uses.
- Mounts the repo read-only; keeps the crate registry and build artifacts in named Docker volumes so a second run is fast.
- Runs one container at a time, each capped at 4 GiB of memory; never starts a compose stack.
- Prints a `PASS`/`FAIL` line with the exit code for each check, and exits non-zero if any fails.

Requires Docker (Docker Desktop on Windows). It's a convenience for local iteration; CI remains authoritative.

## Legal

This tool is intended for **authorized security testing only**. Always obtain written permission before scanning any target.

## License

[MIT](LICENSE)
