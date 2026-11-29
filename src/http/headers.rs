//! Request headers set on every request: `--headers`, `--header`, the cookie
//! and the bearer token.
//!
//! `--header 'Name: value'` takes exactly one header per flag and is never
//! split, so its value may contain commas (a browser User-Agent, an `Accept`
//! list). Repeat the flag for more headers.
//!
//! `--headers` keeps its original behaviour for compatibility: its values are
//! split on commas, so it can't carry a value that contains one, and a piece
//! without a colon is ignored.
//!
//! Error messages identify a header by its position, never by its value,
//! because a header can carry a secret.

use reqwest::header::{HeaderMap, HeaderName, HeaderValue, AUTHORIZATION, COOKIE};

/// Why a header from the command line was rejected.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum HeaderError {
    #[error("--header #{position} is not in the form 'Name: value'")]
    MissingColon { position: usize },
    #[error("--header #{position} has an invalid header name")]
    InvalidName { position: usize },
    #[error("--header #{position} has a value that an HTTP header can't carry")]
    InvalidValue { position: usize },
    #[error("a --headers entry has an invalid header name")]
    LegacyInvalidName,
    #[error("a --headers entry has a value that an HTTP header can't carry")]
    LegacyInvalidValue,
    #[error("the cookie contains characters that an HTTP header can't carry")]
    InvalidCookie,
    #[error("the bearer token contains characters that an HTTP header can't carry")]
    InvalidBearerToken,
}

/// Parses one `--header` argument (`position` is 1-based, for messages).
pub fn parse_header_arg(
    raw: &str,
    position: usize,
) -> Result<(HeaderName, HeaderValue), HeaderError> {
    let (name, value) = raw
        .split_once(':')
        .ok_or(HeaderError::MissingColon { position })?;
    let name = HeaderName::from_bytes(name.trim().as_bytes())
        .map_err(|_| HeaderError::InvalidName { position })?;
    let value =
        HeaderValue::from_str(value.trim()).map_err(|_| HeaderError::InvalidValue { position })?;
    Ok((name, value))
}

/// Checks every `--header` argument, so a bad one stops the scan before any
/// request is sent.
pub fn check_header_args(headers: &[String]) -> Result<(), HeaderError> {
    for (i, raw) in headers.iter().enumerate() {
        parse_header_arg(raw, i + 1)?;
    }
    Ok(())
}

/// Builds the headers sent with every request. Sources are applied in this
/// order, and a later one replaces an earlier header with the same name:
///
/// 1. `--headers` entries (already split on commas by clap);
/// 2. `--header` arguments, in the order given;
/// 3. the cookie, as `Cookie`;
/// 4. the bearer token, as `Authorization: Bearer <token>`.
pub fn default_headers(
    legacy_headers: &[String],
    headers: &[String],
    cookie: Option<&str>,
    bearer_token: Option<&str>,
) -> Result<HeaderMap, HeaderError> {
    let mut map = HeaderMap::new();

    for entry in legacy_headers {
        // Unchanged behaviour: a piece without a colon is ignored.
        if let Some((name, value)) = entry.split_once(':') {
            let name = HeaderName::from_bytes(name.trim().as_bytes())
                .map_err(|_| HeaderError::LegacyInvalidName)?;
            let value =
                HeaderValue::from_str(value.trim()).map_err(|_| HeaderError::LegacyInvalidValue)?;
            map.insert(name, value);
        }
    }

    for (i, raw) in headers.iter().enumerate() {
        let (name, value) = parse_header_arg(raw, i + 1)?;
        map.insert(name, value);
    }

    if let Some(cookie) = cookie {
        let value = HeaderValue::from_str(cookie).map_err(|_| HeaderError::InvalidCookie)?;
        map.insert(COOKIE, value);
    }

    if let Some(token) = bearer_token {
        let mut value = HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|_| HeaderError::InvalidBearerToken)?;
        value.set_sensitive(true);
        map.insert(AUTHORIZATION, value);
    }

    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use clap::Parser;
    use reqwest::header::USER_AGENT;

    /// A browser-style User-Agent: it contains commas.
    const BROWSER_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
                              (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";

    fn parse(args: &[&str]) -> Config {
        let mut argv = vec!["fastxss", "-t", "https://example.com"];
        argv.extend_from_slice(args);
        Config::try_parse_from(argv).expect("arguments parse")
    }

    fn headers_for(config: &Config) -> HeaderMap {
        default_headers(&config.headers, &config.header, None, None).expect("headers build")
    }

    #[test]
    fn header_flag_keeps_commas_in_the_value() {
        let ua = format!("User-Agent: {BROWSER_UA}");
        let config = parse(&["--header", &ua]);
        assert_eq!(config.header, vec![ua.clone()]);
        let map = headers_for(&config);
        assert_eq!(map.get(USER_AGENT).unwrap(), BROWSER_UA);
    }

    #[test]
    fn header_flag_is_repeatable() {
        let config = parse(&[
            "--header",
            "Accept: text/html, application/xhtml+xml",
            "--header",
            "X-Run-Token: run-1234",
        ]);
        let map = headers_for(&config);
        assert_eq!(
            map.get("accept").unwrap(),
            "text/html, application/xhtml+xml"
        );
        assert_eq!(map.get("x-run-token").unwrap(), "run-1234");
    }

    #[test]
    fn legacy_headers_flag_still_splits_on_commas() {
        let config = parse(&["--headers", "X-One: 1,X-Two: 2"]);
        assert_eq!(config.headers, vec!["X-One: 1", "X-Two: 2"]);
        let map = headers_for(&config);
        assert_eq!(map.get("x-one").unwrap(), "1");
        assert_eq!(map.get("x-two").unwrap(), "2");
    }

    #[test]
    fn legacy_headers_flag_still_truncates_a_value_with_a_comma() {
        // Documented limitation of --headers; --header exists for this case.
        let config = parse(&["--headers", "User-Agent: Example/1.0 (a, b)"]);
        let map = headers_for(&config);
        assert_eq!(map.get(USER_AGENT).unwrap(), "Example/1.0 (a");
    }

    #[test]
    fn header_overrides_headers_and_credentials_override_both() {
        let config = parse(&[
            "--headers",
            "X-Same: from-headers",
            "--header",
            "X-Same: from-header",
            "--header",
            "Cookie: from-header",
        ]);
        let map = default_headers(
            &config.headers,
            &config.header,
            Some("session=abc"),
            Some("tok"),
        )
        .unwrap();
        assert_eq!(map.get("x-same").unwrap(), "from-header");
        assert_eq!(map.get(COOKIE).unwrap(), "session=abc");
        assert_eq!(map.get(AUTHORIZATION).unwrap(), "Bearer tok");
        assert!(map.get(AUTHORIZATION).unwrap().is_sensitive());
    }

    #[test]
    fn header_without_colon_is_rejected_without_echoing_it() {
        let err = check_header_args(&["X-Ok: 1".into(), "secret-value".into()]).unwrap_err();
        assert_eq!(err, HeaderError::MissingColon { position: 2 });
        assert!(!err.to_string().contains("secret-value"));
    }

    #[test]
    fn header_with_bad_name_or_value_is_rejected() {
        assert_eq!(
            check_header_args(&["Bad Name: 1".into()]).unwrap_err(),
            HeaderError::InvalidName { position: 1 }
        );
        assert_eq!(
            check_header_args(&[": 1".into()]).unwrap_err(),
            HeaderError::InvalidName { position: 1 }
        );
        let err = check_header_args(&["X-Token: abc\u{7f}def".into()]).unwrap_err();
        assert_eq!(err, HeaderError::InvalidValue { position: 1 });
        assert!(!err.to_string().contains("abc"));
    }

    #[test]
    fn header_value_may_be_empty_and_is_trimmed() {
        let (name, value) = parse_header_arg("X-Empty:", 1).unwrap();
        assert_eq!(name, "x-empty");
        assert_eq!(value, "");
        let (_, value) = parse_header_arg("X-Pad:   padded  ", 1).unwrap();
        assert_eq!(value, "padded");
    }

    #[test]
    fn header_and_headers_are_distinct_flags() {
        // No prefix inference: --header must not be read as --headers.
        let config = parse(&["--header", "X-A: 1, 2"]);
        assert!(config.headers.is_empty());
        assert_eq!(config.header, vec!["X-A: 1, 2"]);
    }

    /// The User-Agent given with --header reaches the wire intact, replacing
    /// the client's built-in one. Uses a one-shot listener on 127.0.0.1.
    #[tokio::test]
    async fn user_agent_from_header_flag_is_sent_intact() {
        use std::io::{Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut chunk).unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        });

        let target = format!("http://{addr}/");
        let ua = format!("User-Agent: {BROWSER_UA}");
        let config = Config::try_parse_from([
            "fastxss",
            "-t",
            target.as_str(),
            "--header",
            ua.as_str(),
            "--max-retries",
            "0",
        ])
        .unwrap();
        let client = crate::http::client::HttpClient::new(&config).unwrap();
        client.get(&target).await.unwrap();

        let request = server.join().unwrap();
        let sent: Vec<&str> = request
            .lines()
            .filter_map(|l| l.split_once(':'))
            .filter(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
            .map(|(_, value)| value.trim())
            .collect();
        assert_eq!(sent, vec![BROWSER_UA]);
    }
}
