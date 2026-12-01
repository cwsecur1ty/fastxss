use async_trait::async_trait;
use tracing::{debug, info};

use crate::http::client::HttpClient;
use crate::payloads::engine::PayloadEngine;
use crate::scanner::traits::*;
use crate::utils::url::set_query_param;

/// CRLF payload templates. `{V}` is the injected-header value, replaced with
/// the canary prefix so the probe carries the run's marker (decision e).
const CRLF_PAYLOAD_TEMPLATES: &[&str] = &[
    // Basic CRLF sequences
    "%0d%0aInjected-Header:{V}",
    "%0aInjected-Header:{V}",
    "%0dInjected-Header:{V}",
    "%0d%0a%0d%0a<script>alert(1)</script>",
    // Double encoding
    "%250d%250aInjected-Header:{V}",
    // Unicode variants
    "%e5%98%8a%e5%98%8dInjected-Header:{V}",
    // Response splitting with XSS body
    "%0d%0aContent-Type:%20text/html%0d%0a%0d%0a<script>alert(1)</script>",
    // Set-Cookie injection
    "%0d%0aSet-Cookie:%20{V}=injected",
    // Line feed only (some servers)
    "\nInjected-Header:{V}",
    // Carriage return only
    "\rInjected-Header:{V}",
    // Null byte + CRLF
    "%00%0d%0aInjected-Header:{V}",
    // Tab + CRLF
    "%09%0d%0aInjected-Header:{V}",
];

const CRLF_CANARY_HEADER: &str = "Injected-Header";

pub struct CrlfScanner {
    /// The injected-header value and detection marker: the canary prefix.
    canary_value: String,
}

impl CrlfScanner {
    pub fn new(canary_prefix: &str) -> Self {
        Self {
            canary_value: canary_prefix.to_string(),
        }
    }

    fn payloads(&self) -> Vec<String> {
        CRLF_PAYLOAD_TEMPLATES
            .iter()
            .map(|t| t.replace("{V}", &self.canary_value))
            .collect()
    }
}

#[async_trait]
impl Scanner for CrlfScanner {
    fn name(&self) -> &'static str {
        "CRLF Injection Scanner"
    }

    fn scanner_type(&self) -> ScannerType {
        ScannerType::Reflected
    }

    async fn scan(
        &self,
        target: &CrawlResult,
        _payload_engine: &PayloadEngine,
        http_client: &HttpClient,
    ) -> Vec<Finding> {
        let mut findings = Vec::new();

        // Get baseline headers to avoid false positives from pre-existing headers
        let baseline_has_canary_header = if let Ok(resp) = http_client.get(target.url.as_str()).await {
            resp.headers()
                .get(CRLF_CANARY_HEADER)
                .is_some()
        } else {
            false
        };

        let crlf_payloads = self.payloads();

        // Test query parameters for CRLF injection
        for point in &target.params {
            if point.location != ParamLocation::Query {
                continue;
            }

            for payload in &crlf_payloads {
                let test_url = set_query_param(&target.url, &point.name, payload);

                let resp = match http_client.get(test_url.as_str()).await {
                    Ok(r) => r,
                    Err(_) => continue,
                };

                let status = resp.status().as_u16();
                let headers = resp.headers().clone();
                let body = resp.text().await.unwrap_or_default();

                // Check if our injected header appears (and wasn't there before)
                let header_injected = !baseline_has_canary_header
                    && headers
                        .get(CRLF_CANARY_HEADER)
                        .and_then(|v| v.to_str().ok())
                        .map_or(false, |v| v.contains(&self.canary_value));

                // Check for response body injection (response splitting)
                let body_injected = body.contains("<script>alert(1)</script>")
                    && payload.contains("script");

                // Check for Set-Cookie injection
                let cookie_injected = headers
                    .get_all("set-cookie")
                    .iter()
                    .any(|v| v.to_str().unwrap_or("").contains(&format!("{}=injected", self.canary_value)));

                if header_injected || body_injected || cookie_injected {
                    let (severity, description) = if body_injected {
                        (Severity::Critical, "HTTP response splitting with XSS body injection")
                    } else if cookie_injected {
                        (Severity::High, "CRLF injection allows Set-Cookie header injection")
                    } else {
                        (Severity::High, "CRLF injection allows arbitrary header injection")
                    };

                    info!(
                        "CRLF injection found: {} param '{}' ({})",
                        target.url, point.name, description
                    );

                    findings.push(Finding::new(
                        ScannerType::Reflected,
                        severity,
                        Confidence::Confirmed,
                        test_url.to_string(),
                        point.clone(),
                        payload.to_string(),
                        format!("CRLF: {}", description),
                        RequestRecord {
                            method: "GET".to_string(),
                            url: test_url.to_string(),
                            headers: Vec::new(),
                            body: None,
                        },
                        status,
                        None,
                    ));

                    // Found CRLF on this param, move to next
                    break;
                }
            }
        }

        // Test URL path for CRLF
        let path_payloads = [
            format!("%0d%0aInjected-Header:{}", self.canary_value),
            format!("%0aInjected-Header:{}", self.canary_value),
        ];
        for payload in &path_payloads {
            let test_url = format!("{}/{}", target.url.as_str().trim_end_matches('/'), payload);
            if let Ok(resp) = http_client.get(&test_url).await {
                let header_injected = resp
                    .headers()
                    .get(CRLF_CANARY_HEADER)
                    .and_then(|v| v.to_str().ok())
                    .map_or(false, |v| v.contains(&self.canary_value));

                if header_injected {
                    findings.push(Finding::new(
                        ScannerType::Reflected,
                        Severity::High,
                        Confidence::Confirmed,
                        test_url.clone(),
                        InjectionPoint {
                            name: "URL Path".to_string(),
                            location: ParamLocation::Path,
                            original_value: None,
                            context: None,
                        },
                        payload.to_string(),
                        "CRLF injection in URL path allows header injection".to_string(),
                        RequestRecord {
                            method: "GET".to_string(),
                            url: test_url,
                            headers: Vec::new(),
                            body: None,
                        },
                        resp.status().as_u16(),
                        None,
                    ));
                    break;
                }
            }
        }

        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crlf_markers_carry_the_prefix() {
        let scanner = CrlfScanner::new("i7b7da811");
        let payloads = scanner.payloads();
        assert_eq!(payloads.len(), CRLF_PAYLOAD_TEMPLATES.len());
        for p in &payloads {
            assert!(!p.contains("{V}"), "{p}");
            assert!(!p.contains("fxss"), "{p}");
            // Every probe except the two response-splitting bodies (which
            // carry no marker at all) carries the prefix.
            if !p.contains("<script>alert(1)</script>") {
                assert!(p.contains("i7b7da811"), "{p}");
            }
        }
        assert!(payloads.iter().any(|p| p.ends_with("Injected-Header:i7b7da811")));
        assert!(payloads.iter().any(|p| p.ends_with("Set-Cookie:%20i7b7da811=injected")));
    }
}
