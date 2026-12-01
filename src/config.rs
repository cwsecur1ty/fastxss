use clap::{Parser, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Clone, ValueEnum)]
pub enum OutputFormat {
    Json,
    Html,
    Terminal,
}

#[derive(Parser, Debug, Clone)]
#[command(
    name = "fastxss",
    version,
    about = "Fast XSS vulnerability scanner",
    long_about = None,
    after_help = "\x1b[1mEXAMPLES:\x1b[0m
  fastxss -t https://example.com                              Basic scan
  fastxss -t https://example.com --disable-dom --disable-blind  Reflected only (fast)
  fastxss -t https://example.com --test-apis --test-graphql   Include API scanning
  fastxss -t https://example.com --output-format html -o report.html
  fastxss -t https://example.com --cookie-file ./cookie.txt   (file mode 0600)
  FASTXSS_BEARER_TOKEN=... fastxss -t https://api.example.com
  fastxss -t https://example.com --header \"User-Agent: Example/1.0 (compatible, +https://example.com/scanner)\"
  fastxss -t https://example.com --oast-domain oast.example.com
  fastxss -t https://example.com --auth-url https://example.com/login --auth-user admin --auth-pass secret
  fastxss -t https://example.com --proxy http://127.0.0.1:8080 --insecure

  \x1b[1mIntegration (subprocess mode):\x1b[0m
  fastxss -t https://example.com --urls-file urls.txt --no-crawl --output-format json -o results.json --quiet
  fastxss -t https://example.com --urls-file urls.txt --forms-file forms.json --no-crawl --output-format json --quiet

  \x1b[1mCredentials:\x1b[0m
  The cookie and bearer token are taken from the first of: --cookie / --bearer-token,
  --cookie-file / --bearer-token-file, the FASTXSS_COOKIE / FASTXSS_BEARER_TOKEN
  environment variables. Prefer a file or the environment: other local users can
  read command-line arguments. On Unix a credential file must be mode 0600 or
  stricter, or it is refused; on Windows its permissions aren't checked."
)]
pub struct Config {
    // ── Target ──────────────────────────────────────────────
    /// Target URL to scan
    #[arg(short, long)]
    pub target: String,

    // ── Integration Mode ────────────────────────────────────
    /// File of URLs to scan (one per line), skips crawling those URLs
    #[arg(long, help_heading = "Integration")]
    pub urls_file: Option<PathBuf>,

    /// File of forms as JSON array (from external crawler)
    #[arg(long, help_heading = "Integration")]
    pub forms_file: Option<PathBuf>,

    /// Disable built-in crawler (use with --urls-file)
    #[arg(long, help_heading = "Integration")]
    pub no_crawl: bool,

    /// Suppress banner and color output (for subprocess/CI use)
    #[arg(long, help_heading = "Integration")]
    pub quiet: bool,

    // ── Scan Scope ──────────────────────────────────────────
    /// Max concurrent requests [default: 50]
    #[arg(short, long, default_value = "50")]
    pub concurrency: usize,

    /// Max crawl depth [default: 10]
    #[arg(long, default_value = "10")]
    pub crawl_depth: usize,

    /// Max pages to crawl (0 = unlimited) [default: 0]
    #[arg(long, default_value = "0")]
    pub max_pages: usize,

    /// Allowed domains (comma-separated)
    #[arg(long, value_delimiter = ',')]
    pub scope: Vec<String>,

    /// Exclude URL paths matching these patterns (comma-separated, e.g. "/logout,/static")
    #[arg(long, value_delimiter = ',')]
    pub exclude: Vec<String>,

    /// Requests per second limit [default: 100]
    #[arg(long, default_value = "100")]
    pub rate_limit: u32,

    /// Delay between requests (ms) [default: 0]
    #[arg(long, default_value = "0")]
    pub delay_ms: u64,

    /// Request timeout (seconds) [default: 30]
    #[arg(long, default_value = "30")]
    pub timeout_secs: u64,

    /// Retry attempts on 429/5xx errors [default: 3]
    #[arg(long, default_value = "3")]
    pub max_retries: u32,

    /// Honor robots.txt
    #[arg(long)]
    pub respect_robots: bool,

    // ── Authentication ──────────────────────────────────────
    /// Login page URL for form-based auth
    #[arg(long, help_heading = "Authentication")]
    pub auth_url: Option<String>,

    /// Login username/email
    #[arg(long, help_heading = "Authentication")]
    pub auth_user: Option<String>,

    /// Login password
    #[arg(long, help_heading = "Authentication")]
    pub auth_pass: Option<String>,

    /// Bearer token (adds Authorization header). Discouraged: visible to other
    /// local users; use --bearer-token-file or FASTXSS_BEARER_TOKEN
    #[arg(
        long,
        help_heading = "Authentication",
        conflicts_with = "bearer_token_file"
    )]
    pub bearer_token: Option<String>,

    /// Read the bearer token from a file (Unix: mode 0600 or stricter)
    #[arg(long, value_name = "PATH", help_heading = "Authentication")]
    pub bearer_token_file: Option<PathBuf>,

    /// Cookie string to include. Discouraged: visible to other local users;
    /// use --cookie-file or FASTXSS_COOKIE
    #[arg(long, help_heading = "Authentication", conflicts_with = "cookie_file")]
    pub cookie: Option<String>,

    /// Read the cookie string from a file (Unix: mode 0600 or stricter)
    #[arg(long, value_name = "PATH", help_heading = "Authentication")]
    pub cookie_file: Option<PathBuf>,

    // ── Scanner Modules ─────────────────────────────────────
    /// Skip DOM-based XSS (no headless browser)
    #[arg(long, help_heading = "Scanners")]
    pub disable_dom: bool,

    /// Skip blind/OOB XSS
    #[arg(long, help_heading = "Scanners")]
    pub disable_blind: bool,

    /// Skip stored XSS
    #[arg(long, help_heading = "Scanners")]
    pub disable_stored: bool,

    /// Probe API endpoints (/api/, /swagger.json, etc.)
    #[arg(long, help_heading = "Scanners")]
    pub test_apis: bool,

    /// Run GraphQL introspection + argument testing
    #[arg(long, help_heading = "Scanners")]
    pub test_graphql: bool,

    /// Test for CRLF injection in headers
    #[arg(long, help_heading = "Scanners")]
    pub test_crlf: bool,

    /// Detect and fingerprint WAF before scanning
    #[arg(long, help_heading = "Scanners")]
    pub waf_detect: bool,

    /// Use encoding chains for WAF bypass attempts
    #[arg(long, help_heading = "Scanners")]
    pub encoding_chains: bool,

    // ── Output ──────────────────────────────────────────────
    /// Output format: json, html, terminal [default: terminal]
    #[arg(long, default_value = "terminal", help_heading = "Output")]
    pub output_format: OutputFormat,

    /// Write report to file
    #[arg(short, long, help_heading = "Output")]
    pub output_file: Option<PathBuf>,

    /// Stream findings as JSON lines to file in real-time
    #[arg(long, help_heading = "Output")]
    pub json_stream: Option<PathBuf>,

    /// Verbosity (-v info, -vv debug, -vvv trace)
    #[arg(short, long, action = clap::ArgAction::Count, help_heading = "Output")]
    pub verbose: u8,

    // ── Advanced ────────────────────────────────────────────
    /// HTTP/SOCKS5 proxy
    #[arg(long, help_heading = "Advanced")]
    pub proxy: Option<String>,

    /// Custom headers ("Key: Value", comma-separated). Split on every comma, so
    /// a value can't contain one; use --header for that
    #[arg(long, value_delimiter = ',', help_heading = "Advanced")]
    pub headers: Vec<String>,

    /// One custom header, "Name: value" (repeatable). Never split, so the value
    /// may contain commas. Overrides a --headers entry with the same name
    #[arg(long, value_name = "NAME: VALUE", help_heading = "Advanced")]
    pub header: Vec<String>,

    /// Your callback (OAST) domain. Payloads that load an external resource
    /// point at <canary>.<domain>; without it they use fastxss.invalid, which
    /// never resolves
    #[arg(
        long,
        value_name = "DOMAIN",
        value_parser = crate::payloads::host::parse_oast_domain,
        help_heading = "Advanced"
    )]
    pub oast_domain: Option<String>,

    /// Prefix every canary and marker starts with [default: fxss]. 1-16
    /// characters, a lowercase letter then lowercase letters or digits. An
    /// orchestrator can pass its run token, so every marker-carrying request
    /// can be attributed to the run
    // The literal matches `canary::DEFAULT_CANARY_PREFIX`; a test below keeps
    // them in step. clap runs the default through `value_parser` too.
    #[arg(
        long,
        default_value = "fxss",
        value_name = "PREFIX",
        value_parser = crate::payloads::canary::parse_canary_prefix,
        help_heading = "Advanced"
    )]
    pub canary_prefix: String,

    /// Custom XSS payload wordlist
    #[arg(long, help_heading = "Advanced")]
    pub wordlist: Option<PathBuf>,

    /// Parameter mining wordlist
    #[arg(long, help_heading = "Advanced")]
    pub param_wordlist: Option<PathBuf>,

    /// Max mined parameters to hand off to the reflected scanner [default: 50]
    #[arg(long, default_value = "50", help_heading = "Advanced")]
    pub max_mined_params: usize,

    /// Blind XSS callback port [default: 8844]
    #[arg(long, default_value = "8844", help_heading = "Advanced")]
    pub callback_port: u16,

    /// External host for blind XSS callbacks
    #[arg(long, help_heading = "Advanced")]
    pub callback_host: Option<String>,

    /// Blind callback wait time (seconds) [default: 10]
    #[arg(long, default_value = "10", help_heading = "Advanced")]
    pub blind_wait_secs: u64,

    /// Accept invalid TLS certificates
    #[arg(long, help_heading = "Advanced")]
    pub insecure: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn canary_prefix_default_matches_the_constant() {
        assert_eq!(
            Config::command()
                .get_arguments()
                .find(|a| a.get_id() == "canary_prefix")
                .and_then(|a| a.get_default_values().first().cloned())
                .unwrap()
                .to_str()
                .unwrap(),
            crate::payloads::canary::DEFAULT_CANARY_PREFIX
        );
    }

    #[test]
    fn config_parses_with_a_canary_prefix() {
        let cfg = Config::parse_from([
            "fastxss",
            "--target",
            "https://example.com",
            "--canary-prefix",
            "i7b7da811",
        ]);
        assert_eq!(cfg.canary_prefix, "i7b7da811");
        let cfg = Config::parse_from(["fastxss", "--target", "https://example.com"]);
        assert_eq!(cfg.canary_prefix, "fxss");
    }
}
