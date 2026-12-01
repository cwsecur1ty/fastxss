use std::path::Path;

use crate::payloads::canary;
use crate::payloads::encoder::{self, EncodingType};
use crate::payloads::host::{BlindCallback, DEFAULT_PAYLOAD_HOST, OAST_PLACEHOLDER};
use crate::payloads::store::PayloadStore;
use crate::scanner::traits::HtmlContext;

pub struct PayloadEngine {
    store: PayloadStore,
    /// Replaces `{{OAST}}` in payloads: `--oast-domain`, or
    /// `DEFAULT_PAYLOAD_HOST` without one (see `payloads::host`).
    payload_host: String,
    /// Starts every canary and marker (`--canary-prefix`; see
    /// `payloads::canary`).
    canary_prefix: String,
}

#[derive(Debug, Clone)]
pub struct GeneratedPayload {
    pub canary: String,
    pub payload: String,
    pub raw_payload: String,
    pub encoding: EncodingType,
}

impl PayloadEngine {
    /// `canary_prefix` must already be valid (`canary::parse_canary_prefix`).
    pub fn new(
        custom_wordlist: Option<&Path>,
        oast_domain: Option<&str>,
        canary_prefix: &str,
    ) -> Self {
        Self {
            store: PayloadStore::load(custom_wordlist),
            payload_host: oast_domain.unwrap_or(DEFAULT_PAYLOAD_HOST).to_string(),
            canary_prefix: canary_prefix.to_string(),
        }
    }

    /// The host that `{{OAST}}` becomes in this engine's payloads.
    pub fn payload_host(&self) -> &str {
        &self.payload_host
    }

    /// The prefix every canary and marker starts with.
    pub fn canary_prefix(&self) -> &str {
        &self.canary_prefix
    }

    /// A fresh canary: the prefix and 8 random characters that add no brand
    /// string.
    pub fn canary(&self) -> String {
        canary::new_canary(&self.canary_prefix)
    }

    /// Fills a payload template's placeholders.
    fn fill(&self, template: &str, canary: &str) -> String {
        template
            .replace(OAST_PLACEHOLDER, &self.payload_host)
            .replace("{{CANARY}}", canary)
    }

    /// Generate a single canary-only probe to test if a parameter reflects at all.
    /// This is much cheaper than sending all payloads.
    pub fn reflection_probe(&self) -> GeneratedPayload {
        let canary = self.canary();
        GeneratedPayload {
            canary: canary.clone(),
            payload: canary.clone(),
            raw_payload: canary,
            encoding: EncodingType::None,
        }
    }

    /// Generate targeted payloads based on detected context. Much smaller set than full expansion.
    pub fn reflected_payloads_for_context(&self, context: &HtmlContext) -> Vec<GeneratedPayload> {
        let all = self.store.all_reflected();
        let filtered = self.select_payloads_for_context(Some(context), &all);
        // Only use None encoding for targeted payloads - context already tells us what works
        filtered
            .iter()
            .map(|p| {
                let canary = self.canary();
                let with_canary = self.fill(p, &canary);
                GeneratedPayload {
                    canary,
                    payload: with_canary.clone(),
                    raw_payload: with_canary,
                    encoding: EncodingType::None,
                }
            })
            .collect()
    }

    /// Full payload set with encodings - used as fallback when context is unknown
    pub fn reflected_payloads(&self, context: Option<&HtmlContext>) -> Vec<GeneratedPayload> {
        let base_payloads = self.select_payloads_for_context(context, &self.store.all_reflected());
        // Limit to top payloads with minimal encodings for speed
        let top_payloads: Vec<&str> = base_payloads.into_iter().take(20).collect();
        self.expand_with_encodings(&top_payloads)
    }

    pub fn stored_payloads(&self, context: Option<&HtmlContext>) -> Vec<GeneratedPayload> {
        let base_payloads = self.select_payloads_for_context(context, &self.store.all_stored());
        let top_payloads: Vec<&str> = base_payloads.into_iter().take(10).collect();
        self.expand_with_encodings(&top_payloads)
    }

    pub fn dom_payloads(&self) -> Vec<GeneratedPayload> {
        self.store
            .all_dom()
            .into_iter()
            .map(|p| {
                let canary = self.canary();
                let payload = self.fill(p, &canary);
                GeneratedPayload {
                    canary,
                    payload: payload.clone(),
                    raw_payload: payload,
                    encoding: EncodingType::None,
                }
            })
            .collect()
    }

    /// The blind payload templates, in order. Fill each one per injection
    /// with [`Self::blind_payload`], so every injection has its own canary.
    pub fn blind_templates(&self) -> Vec<&str> {
        self.store.all_blind()
    }

    /// A blind payload from `template` with a fresh canary, calling back to
    /// `callback`.
    pub fn blind_payload(&self, template: &str, callback: &BlindCallback) -> GeneratedPayload {
        let canary = self.canary();
        let payload = self.fill(&callback.fill(template, &canary), &canary);
        GeneratedPayload {
            canary,
            payload: payload.clone(),
            raw_payload: payload,
            encoding: EncodingType::None,
        }
    }

    fn select_payloads_for_context<'a>(
        &self,
        context: Option<&HtmlContext>,
        all_payloads: &[&'a str],
    ) -> Vec<&'a str> {
        let mut selected: Vec<&'a str> = match context {
            Some(HtmlContext::AttributeValue { quote, .. }) => {
                let break_char = match quote {
                    '"' => "\"",
                    '\'' => "'",
                    _ => "\"",
                };
                all_payloads
                    .iter()
                    .filter(|p| {
                        p.contains(break_char)
                            || p.contains("onmouseover")
                            || p.contains("onfocus")
                            || p.contains("autofocus")
                            || p.contains("onclick")
                            || p.contains("onerror")
                            || p.contains("onload")
                            || p.contains("><")  // tag breaking
                    })
                    .copied()
                    .collect()
            }
            Some(HtmlContext::UnquotedAttributeValue { .. }) => {
                all_payloads
                    .iter()
                    .filter(|p| {
                        p.contains(" on") || p.contains("><") || p.contains("autofocus")
                            || p.contains("onerror") || p.contains("onload")
                    })
                    .copied()
                    .collect()
            }
            Some(HtmlContext::ScriptBlock) | Some(HtmlContext::ScriptString { .. }) => {
                all_payloads
                    .iter()
                    .filter(|p| {
                        p.contains("</script>")
                            || p.contains("alert")
                            || p.contains("eval")
                            || p.contains("confirm")
                            || p.contains("prompt")
                            || p.contains("onerror")
                            || p.contains(";")       // statement injection
                            || p.contains("throw")
                    })
                    .copied()
                    .collect()
            }
            Some(HtmlContext::TemplateLiteral) => {
                all_payloads
                    .iter()
                    .filter(|p| {
                        p.contains("${") || p.contains("`") || p.contains("alert")
                            || p.contains("</script>")
                    })
                    .copied()
                    .collect()
            }
            Some(HtmlContext::Comment) => all_payloads
                .iter()
                .filter(|p| p.contains("-->") || p.contains("--!>") || p.contains("<"))
                .copied()
                .collect(),
            _ => all_payloads.to_vec(),
        };

        // If filtering was too aggressive (fewer than 5 results), fall back to all payloads
        if selected.len() < 5 {
            selected = all_payloads.to_vec();
        }

        selected
    }

    /// WAF bypass payloads — exotic event handlers, parser abuse, obfuscation
    pub fn waf_bypass_payloads(&self) -> Vec<GeneratedPayload> {
        self.store
            .all_waf_bypass()
            .into_iter()
            .map(|p| {
                let canary = self.canary();
                let payload = self.fill(p, &canary);
                GeneratedPayload {
                    canary,
                    payload: payload.clone(),
                    raw_payload: payload,
                    encoding: EncodingType::None,
                }
            })
            .collect()
    }

    /// Mutation XSS payloads — parser differential, DOMPurify bypass, namespace confusion
    pub fn mxss_payloads(&self) -> Vec<GeneratedPayload> {
        self.store
            .all_mxss()
            .into_iter()
            .map(|p| {
                let canary = self.canary();
                let payload = self.fill(p, &canary);
                GeneratedPayload {
                    canary,
                    payload: payload.clone(),
                    raw_payload: payload,
                    encoding: EncodingType::None,
                }
            })
            .collect()
    }

    /// Payloads with encoding chains applied — for WAF bypass attempts
    pub fn chain_encoded_payloads(&self, context: Option<&HtmlContext>) -> Vec<GeneratedPayload> {
        let base = self.select_payloads_for_context(context, &self.store.all_reflected());
        let chains = encoder::evasion_chains();
        let mut result = Vec::new();

        // Take top 10 payloads, apply each chain
        for payload in base.iter().take(10) {
            let canary = self.canary();
            let with_canary = self.fill(payload, &canary);

            for chain in &chains {
                let encoded = chain.apply(&with_canary);
                result.push(GeneratedPayload {
                    canary: canary.clone(),
                    payload: encoded,
                    raw_payload: with_canary.clone(),
                    encoding: EncodingType::None,
                });
            }
        }

        result
    }

    fn expand_with_encodings(&self, base_payloads: &[&str]) -> Vec<GeneratedPayload> {
        let encodings = encoder::all_encodings();
        let mut result = Vec::new();

        for payload in base_payloads {
            let canary = self.canary();
            let with_canary = self.fill(payload, &canary);

            for &encoding in &encodings {
                let encoded = encoder::apply_encoding(&with_canary, encoding);
                result.push(GeneratedPayload {
                    canary: canary.clone(),
                    payload: encoded,
                    raw_payload: with_canary.clone(),
                    encoding,
                });
            }
        }

        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::payloads::canary::DEFAULT_CANARY_PREFIX;
    use regex::Regex;

    const OAST: &str = "oast.example.com";

    /// Hosts a payload names after `//` (URLs and scheme-relative URLs). An
    /// XML namespace identifier (`xmlns="http://…"`) is skipped: browsers
    /// never fetch it.
    fn hosts_in(payload: &str) -> Vec<String> {
        let re = Regex::new(r"//([A-Za-z0-9.\-]+)").unwrap();
        re.captures_iter(payload)
            .filter_map(|c| {
                let m = c.get(1).unwrap();
                let before = &payload[..c.get(0).unwrap().start()];
                let namespace =
                    before.ends_with("xmlns=\"http:") || before.ends_with("xmlns='http:");
                let host = m.as_str().to_ascii_lowercase();
                (host.contains('.') && !namespace).then_some(host)
            })
            .collect()
    }

    /// Every built-in payload template, filled by `engine`.
    fn all_filled(engine: &PayloadEngine) -> Vec<(&'static str, String)> {
        let s = &engine.store;
        let sets: [(&'static str, &Vec<String>); 7] = [
            ("reflected", &s.reflected),
            ("stored", &s.stored),
            ("dom", &s.dom),
            ("blind", &s.blind),
            ("polyglot", &s.polyglot),
            ("waf_bypass", &s.waf_bypass),
            ("mxss", &s.mxss),
        ];
        // Blind payloads in listener mode name the operator's callback host.
        let listener = BlindCallback::Listener {
            host: "callback.invalid".into(),
            port: 8844,
        };
        let mut out = Vec::new();
        for (name, set) in sets {
            for template in set {
                let t = listener.fill(template, "fxsstest0001");
                out.push((name, engine.fill(&t, "fxsstest0001")));
            }
        }
        out
    }

    #[test]
    fn hosts_in_finds_urls_and_skips_namespaces() {
        assert_eq!(
            hosts_in("<script src=//a.example.com></script>"),
            vec!["a.example.com"]
        );
        assert_eq!(
            hosts_in("fetch('https://b.example.org/x')"),
            vec!["b.example.org"]
        );
        assert!(hosts_in(r#"<svg xmlns="http://www.w3.org/2000/svg">"#).is_empty());
        assert!(hosts_in("alert(1)//").is_empty());
    }

    #[test]
    fn built_in_payloads_name_only_invalid_hosts_by_default() {
        let engine = PayloadEngine::new(None, None, DEFAULT_CANARY_PREFIX);
        assert_eq!(engine.payload_host(), DEFAULT_PAYLOAD_HOST);
        let mut external = 0;
        for (set, payload) in all_filled(&engine) {
            for placeholder in [OAST_PLACEHOLDER, "{{CANARY}}", "{{CALLBACK}}"] {
                assert!(
                    !payload.contains(placeholder),
                    "{set}: {placeholder} left in {payload}"
                );
            }
            for host in hosts_in(&payload) {
                assert!(host.ends_with(".invalid"), "{set}: {payload} names {host}");
                external += 1;
            }
        }
        // The external-resource payloads are still there, just harmless.
        assert!(external > 0);
    }

    #[test]
    fn no_payload_names_a_registrable_example_domain_from_before() {
        let engine = PayloadEngine::new(None, Some(OAST), DEFAULT_CANARY_PREFIX);
        for (set, payload) in all_filled(&engine) {
            for old in ["evil.com", "attacker.com"] {
                assert!(!payload.contains(old), "{set}: {payload}");
            }
        }
    }

    #[test]
    fn oast_domain_is_used_where_a_payload_loads_a_resource() {
        let engine = PayloadEngine::new(None, Some(OAST), DEFAULT_CANARY_PREFIX);
        let mut oast_hosts = 0;
        for (set, payload) in all_filled(&engine) {
            for host in hosts_in(&payload) {
                let ok = host.ends_with(".invalid") || host.ends_with(&format!(".{OAST}"));
                assert!(ok, "{set}: {payload} names {host}");
                if host.ends_with(OAST) {
                    // Only payloads that can persist use the callback domain;
                    // reflection-only payloads keep .invalid.
                    assert_ne!(set, "reflected", "{payload}");
                    assert_eq!(host, format!("fxsstest0001.{OAST}"));
                    oast_hosts += 1;
                }
            }
        }
        assert!(oast_hosts > 0);
    }

    #[test]
    fn stored_scan_sends_the_external_script_payload_with_its_canary() {
        let engine = PayloadEngine::new(None, Some(OAST), DEFAULT_CANARY_PREFIX);
        let found = engine
            .stored_payloads(None)
            .into_iter()
            .any(|gp| gp.raw_payload == format!("<script src=//{}.{OAST}></script>", gp.canary));
        assert!(found);

        let engine = PayloadEngine::new(None, None, DEFAULT_CANARY_PREFIX);
        let found = engine.stored_payloads(None).into_iter().any(|gp| {
            gp.raw_payload
                == format!(
                    "<script src=//{}.{DEFAULT_PAYLOAD_HOST}></script>",
                    gp.canary
                )
        });
        assert!(found);
    }

    #[test]
    fn oast_blind_payloads_call_back_to_their_own_canary_under_the_oast_domain() {
        let engine = PayloadEngine::new(None, Some(OAST), DEFAULT_CANARY_PREFIX);
        let callback = BlindCallback::Oast {
            domain: OAST.to_string(),
        };
        let templates = engine.blind_templates();
        assert!(!templates.is_empty());
        let mut canaries = std::collections::HashSet::new();
        for template in templates {
            let gp = engine.blind_payload(template, &callback);
            assert!(canaries.insert(gp.canary.clone()), "canary reused");
            assert!(!gp.payload.contains("{{"), "placeholder left in {}", gp.payload);
            assert!(!gp.payload.contains("/c/"), "listener path in {}", gp.payload);
            let hosts = hosts_in(&gp.payload);
            assert!(!hosts.is_empty(), "no callback host in {}", gp.payload);
            for host in hosts {
                assert_eq!(host, format!("{}.{OAST}", gp.canary), "{}", gp.payload);
            }
        }
    }

    #[test]
    fn listener_blind_payloads_call_the_listener_with_their_canary() {
        let engine = PayloadEngine::new(None, Some(OAST), DEFAULT_CANARY_PREFIX);
        let callback = BlindCallback::Listener {
            host: "127.0.0.1".into(),
            port: 8844,
        };
        for template in engine.blind_templates() {
            let gp = engine.blind_payload(template, &callback);
            assert!(
                gp.payload
                    .contains(&format!("http://127.0.0.1:8844/c/{}", gp.canary)),
                "{}",
                gp.payload
            );
            assert!(!gp.payload.contains(OAST), "{}", gp.payload);
        }
    }

    #[test]
    fn every_canary_starts_with_the_prefix() {
        let prefix = "i7b7da811";
        let engine = PayloadEngine::new(None, Some(OAST), prefix);
        assert_eq!(engine.canary_prefix(), prefix);
        let callback = BlindCallback::Oast {
            domain: OAST.to_string(),
        };
        let mut all = vec![engine.reflection_probe()];
        all.extend(engine.reflected_payloads_for_context(&HtmlContext::Plain));
        all.extend(engine.reflected_payloads(None));
        all.extend(engine.stored_payloads(None));
        all.extend(engine.dom_payloads());
        all.extend(engine.waf_bypass_payloads());
        all.extend(engine.mxss_payloads());
        all.extend(engine.chain_encoded_payloads(None));
        for template in engine.blind_templates() {
            all.push(engine.blind_payload(template, &callback));
        }
        let shape = Regex::new(&format!("^{prefix}[a-z0-9]{{8}}$")).unwrap();
        for gp in &all {
            assert!(shape.is_match(&gp.canary), "{}", gp.canary);
            assert!(!gp.canary.contains("fxss"), "{}", gp.canary);
        }
        // Wherever a template has a canary, the payload carries the prefix,
        // and no default-prefix marker is left.
        for gp in &all {
            if gp.raw_payload.contains(&gp.canary) {
                assert!(gp.raw_payload.contains(prefix));
            }
            assert!(!gp.raw_payload.contains("fxss"), "{}", gp.raw_payload);
        }
    }

    #[test]
    fn custom_wordlist_can_use_the_oast_placeholder() {
        let dir = std::env::temp_dir().join(format!("fastxss-wordlist-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("custom.txt");
        std::fs::write(&path, "# comment\n<img src=//{{OAST}}/{{CANARY}}.png>\n").unwrap();

        let engine = PayloadEngine::new(Some(&path), Some(OAST), DEFAULT_CANARY_PREFIX);
        let found = engine
            .dom_payloads()
            .into_iter()
            .any(|gp| gp.payload == format!("<img src=//{OAST}/{}.png>", gp.canary));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(found);
    }
}
