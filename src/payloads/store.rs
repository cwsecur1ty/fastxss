use std::path::Path;

const REFLECTED_PAYLOADS: &str = include_str!("../../payloads/reflected.txt");
const STORED_PAYLOADS: &str = include_str!("../../payloads/stored.txt");
const DOM_PAYLOADS: &str = include_str!("../../payloads/dom.txt");
const BLIND_PAYLOADS: &str = include_str!("../../payloads/blind.txt");
const POLYGLOT_PAYLOADS: &str = include_str!("../../payloads/polyglot.txt");
const WAF_BYPASS_PAYLOADS: &str = include_str!("../../payloads/waf_bypass.txt");
const MXSS_PAYLOADS: &str = include_str!("../../payloads/mxss.txt");

pub struct PayloadStore {
    pub reflected: Vec<String>,
    pub stored: Vec<String>,
    pub dom: Vec<String>,
    pub blind: Vec<String>,
    pub polyglot: Vec<String>,
    pub waf_bypass: Vec<String>,
    pub mxss: Vec<String>,
    pub custom: Vec<String>,
}

impl PayloadStore {
    pub fn load(custom_wordlist: Option<&Path>) -> Self {
        let mut store = Self {
            reflected: parse_payload_file(REFLECTED_PAYLOADS),
            stored: parse_payload_file(STORED_PAYLOADS),
            dom: parse_payload_file(DOM_PAYLOADS),
            blind: parse_payload_file(BLIND_PAYLOADS),
            polyglot: parse_payload_file(POLYGLOT_PAYLOADS),
            waf_bypass: parse_payload_file(WAF_BYPASS_PAYLOADS),
            mxss: parse_payload_file(MXSS_PAYLOADS),
            custom: Vec::new(),
        };

        if let Some(path) = custom_wordlist {
            if let Ok(contents) = std::fs::read_to_string(path) {
                store.custom = parse_payload_file(&contents);
            }
        }

        store
    }

    pub fn all_reflected(&self) -> Vec<&str> {
        let mut payloads: Vec<&str> = self.reflected.iter().map(|s| s.as_str()).collect();
        payloads.extend(self.polyglot.iter().map(|s| s.as_str()));
        payloads.extend(self.custom.iter().map(|s| s.as_str()));
        payloads
    }

    pub fn all_stored(&self) -> Vec<&str> {
        let mut payloads: Vec<&str> = self.stored.iter().map(|s| s.as_str()).collect();
        payloads.extend(self.polyglot.iter().map(|s| s.as_str()));
        payloads.extend(self.custom.iter().map(|s| s.as_str()));
        payloads
    }

    pub fn all_dom(&self) -> Vec<&str> {
        let mut payloads: Vec<&str> = self.dom.iter().map(|s| s.as_str()).collect();
        payloads.extend(self.custom.iter().map(|s| s.as_str()));
        payloads
    }

    pub fn all_blind(&self) -> Vec<&str> {
        let mut payloads: Vec<&str> = self.blind.iter().map(|s| s.as_str()).collect();
        payloads.extend(self.custom.iter().map(|s| s.as_str()));
        payloads
    }

    pub fn all_waf_bypass(&self) -> Vec<&str> {
        self.waf_bypass.iter().map(|s| s.as_str()).collect()
    }

    pub fn all_mxss(&self) -> Vec<&str> {
        self.mxss.iter().map(|s| s.as_str()).collect()
    }
}

fn parse_payload_file(contents: &str) -> Vec<String> {
    contents
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::payloads::host::OAST_PLACEHOLDER;

    /// Page and visitor data a shipped blind template must never read
    /// (decision 1, Cameron, 2026-12-01): his list first, then the other
    /// reads that the templates deleted with them used, then the rest of the
    /// obvious ones. Matched case-insensitively.
    const FORBIDDEN_IN_BLIND: &[&str] = &[
        "document.cookie",
        "localStorage",
        "sessionStorage",
        "document.documentElement",
        "innerHTML",
        "outerHTML",
        // Also read by templates deleted on 2026-12-01.
        "document.body",
        "document.domain",
        "location",
        "navigator",
        "WebSocket",
        // Other page or visitor data.
        "document.referrer",
        "document.title",
        "window.name",
        "indexedDB",
    ];

    /// The callback every blind template makes, before it's filled.
    const CALLBACK_URL: &str = "{{CALLBACK}}/c/{{CANARY}}";

    fn shipped_blind() -> Vec<String> {
        let templates = parse_payload_file(BLIND_PAYLOADS);
        assert!(!templates.is_empty(), "no blind templates");
        templates
    }

    #[test]
    fn no_blind_template_reads_page_or_visitor_data() {
        for t in shipped_blind() {
            let lower = t.to_ascii_lowercase();
            for needle in FORBIDDEN_IN_BLIND {
                assert!(
                    !lower.contains(&needle.to_ascii_lowercase()),
                    "a blind template reads `{needle}`: {t}"
                );
            }
        }
    }

    /// A blind payload only proves that it ran: one callback to the run's
    /// OAST host, carrying the canary, with nothing appended to it (no query
    /// string, path, request body or options).
    #[test]
    fn blind_templates_only_prove_execution() {
        for t in shipped_blind() {
            assert_eq!(t.matches("{{CALLBACK}}").count(), 1, "one callback: {t}");
            assert_eq!(t.matches("{{CANARY}}").count(), 1, "one canary: {t}");
            assert!(!t.contains(OAST_PLACEHOLDER), "an OAST placeholder: {t}");
            let at = t
                .find(CALLBACK_URL)
                .unwrap_or_else(|| panic!("no {CALLBACK_URL}: {t}"));
            let rest = &t[at + CALLBACK_URL.len()..];
            assert!(
                rest.starts_with(['\'', '"']),
                "something is appended to the callback URL: {t}"
            );
            assert!(
                !rest[1..].starts_with(','),
                "a request body or options follow the callback URL: {t}"
            );
        }
    }
}
