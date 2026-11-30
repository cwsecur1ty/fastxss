//! The hosts that payloads name.
//!
//! A payload never names a real third-party domain. A stored payload can stay
//! in the target's data long after the scan and load in a real visitor's
//! browser, so any host it names must be one the operator controls, or one
//! that can't resolve at all.
//!
//! - Payloads that load an external resource use the `{{OAST}}` placeholder.
//!   It becomes the operator's own callback (OAST) domain, given with
//!   `--oast-domain`, or [`DEFAULT_PAYLOAD_HOST`] without one. Payload files
//!   put the canary in front of it (`{{CANARY}}.{{OAST}}`), so a callback can
//!   be matched to the injection that caused it.
//! - Payloads that are only checked for reflection name
//!   [`DEFAULT_PAYLOAD_HOST`] directly.
//!
//! `.invalid` is reserved (RFC 2606, RFC 6761): it never resolves, so a
//! browser that renders such a payload makes no request.

/// Placeholder in payload files for the payload host.
pub const OAST_PLACEHOLDER: &str = "{{OAST}}";

/// The payload host when no `--oast-domain` is given.
pub const DEFAULT_PAYLOAD_HOST: &str = "fastxss.invalid";

/// Longest accepted `--oast-domain`: room for a canary label in front of it
/// (`fxss` + 8 characters + `.`) within DNS's 253-character limit.
const MAX_OAST_DOMAIN_LEN: usize = 253 - 13;

/// clap value parser for `--oast-domain`: a DNS name only, without a scheme,
/// port or path. Returned lower-case, without a trailing dot.
pub fn parse_oast_domain(raw: &str) -> Result<String, String> {
    let domain = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() {
        return Err("the domain is empty".into());
    }
    if domain.contains("://") || domain.contains(['/', ':', '@', '?', '#']) {
        return Err("give a domain name only, without a scheme, port or path".into());
    }
    if domain.len() > MAX_OAST_DOMAIN_LEN {
        return Err(format!(
            "the domain is longer than {MAX_OAST_DOMAIN_LEN} characters"
        ));
    }
    for label in domain.split('.') {
        let valid = !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if !valid {
            return Err(format!("'{label}' is not a valid DNS label"));
        }
    }
    let last = domain.rsplit('.').next().unwrap_or_default();
    if last.bytes().all(|b| b.is_ascii_digit()) {
        return Err("give a domain name, not an IP address".into());
    }
    Ok(domain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_and_normalises_a_domain() {
        assert_eq!(
            parse_oast_domain("oast.example.com").unwrap(),
            "oast.example.com"
        );
        assert_eq!(
            parse_oast_domain(" OAST.Example.COM. ").unwrap(),
            "oast.example.com"
        );
        assert_eq!(
            parse_oast_domain("abc123-run.oast.example.net").unwrap(),
            "abc123-run.oast.example.net"
        );
    }

    #[test]
    fn rejects_urls_ports_and_paths() {
        for bad in [
            "https://oast.example.com",
            "oast.example.com:8080",
            "oast.example.com/path",
            "user@oast.example.com",
        ] {
            assert!(parse_oast_domain(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn rejects_ip_addresses_and_bad_labels() {
        for bad in [
            "",
            ".",
            "192.0.2.10",
            "-bad.example.com",
            "bad-.example.com",
            "a..example.com",
            "under_score.example.com",
            "spa ce.example.com",
            "[2001:db8::1]",
        ] {
            assert!(parse_oast_domain(bad).is_err(), "{bad:?}");
        }
        let long_label = format!("{}.example.com", "a".repeat(64));
        assert!(parse_oast_domain(&long_label).is_err());
    }

    #[test]
    fn leaves_room_for_the_canary_label() {
        let label = "a".repeat(60);
        let too_long = [label.as_str(); 4].join("."); // 243 characters
        assert!(parse_oast_domain(&too_long).is_err());
        let fits = [label.as_str(); 3].join(".") + ".example.com"; // 194
        assert!(parse_oast_domain(&fits).is_ok());
    }
}
