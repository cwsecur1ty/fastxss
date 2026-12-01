use async_trait::async_trait;
use dashmap::DashMap;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Mutex;
use tracing::debug;

use crate::http::client::HttpClient;
use crate::payloads::engine::PayloadEngine;
use crate::payloads::host::BlindCallback;
use crate::scanner::traits::*;

pub struct BlindScanner {
    callback: BlindCallback,
    token_map: Arc<DashMap<String, BlindInjectionRecord>>,
    /// Every blind injection this scan made, for the JSON report
    /// (`blind_injections`), so an orchestrator polling the OAST server can
    /// match a callback to its injection. Kept in injection order.
    injections: Arc<Mutex<Vec<BlindInjection>>>,
}

#[derive(Debug, Clone)]
pub struct BlindInjectionRecord {
    pub url: String,
    pub injection_point: InjectionPoint,
    pub payload: String,
}

/// One recorded blind injection, serialised into the report's
/// `blind_injections` array.
#[derive(Debug, Clone, serde::Serialize)]
pub struct BlindInjection {
    /// The canary embedded in the payload; the callback carries it back.
    pub canary: String,
    /// Where the payload was injected.
    pub url: String,
    /// The parameter or form field name.
    pub injection_point: String,
    /// `Query`, `Body` or `Header`.
    pub location: ParamLocation,
    /// The HTTP method the injection used.
    pub method: String,
    /// The host the payload calls back to: `<canary>.<oast-domain>` in OAST
    /// mode, or the listener host in listener mode.
    pub payload_host: String,
}

impl BlindScanner {
    pub fn new(callback: BlindCallback) -> Self {
        Self {
            callback,
            token_map: Arc::new(DashMap::new()),
            injections: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Like [`Self::new`], sharing `token_map` with a callback listener's
    /// `TokenTracker` that was created before the listener's port was known.
    pub fn with_token_map(
        callback: BlindCallback,
        token_map: Arc<DashMap<String, BlindInjectionRecord>>,
    ) -> Self {
        Self {
            callback,
            token_map,
            injections: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn token_map(&self) -> Arc<DashMap<String, BlindInjectionRecord>> {
        self.token_map.clone()
    }

    /// The blind injections recorded so far, in injection order.
    pub async fn injections(&self) -> Vec<BlindInjection> {
        self.injections.lock().await.clone()
    }

    async fn record(
        &self,
        gp: &crate::payloads::engine::GeneratedPayload,
        url: &str,
        name: &str,
        location: ParamLocation,
        method: &str,
    ) {
        self.token_map.insert(
            gp.canary.clone(),
            BlindInjectionRecord {
                url: url.to_string(),
                injection_point: InjectionPoint {
                    name: name.to_string(),
                    location: location.clone(),
                    original_value: None,
                    context: None,
                },
                payload: gp.payload.clone(),
            },
        );
        self.injections.lock().await.push(BlindInjection {
            canary: gp.canary.clone(),
            url: url.to_string(),
            injection_point: name.to_string(),
            location,
            method: method.to_string(),
            payload_host: self.callback.host(&gp.canary),
        });
    }
}

#[async_trait]
impl Scanner for BlindScanner {
    fn name(&self) -> &'static str {
        "Blind/OOB XSS Scanner"
    }

    fn scanner_type(&self) -> ScannerType {
        ScannerType::Blind
    }

    async fn scan(
        &self,
        target: &CrawlResult,
        payload_engine: &PayloadEngine,
        http_client: &HttpClient,
    ) -> Vec<Finding> {
        // A fresh canary per injection (via blind_payload), so a callback's
        // canary names exactly one injection. In OAST mode the payload calls
        // `//<canary>.<oast-domain>`; in listener mode FastXSS's own server.
        let templates = payload_engine.blind_templates();

        // Inject blind payloads into all form fields. Each injectable field
        // gets the same template with its own canary, in the same request, so
        // a callback names the field.
        for form in &target.forms {
            let (method, location) = if form.method == "POST" {
                ("POST", ParamLocation::Body)
            } else {
                ("GET", ParamLocation::Query)
            };
            // A GET form whose action isn't a URL can't be submitted: skip it
            // before recording anything, so every record is a request sent.
            if method == "GET" && url::Url::parse(&form.action).is_err() {
                continue;
            }
            for template in templates.iter().take(15) {
                let mut form_data = HashMap::new();
                let mut canaries = Vec::new();

                for field in &form.fields {
                    if field.field_type == "text"
                        || field.field_type == "textarea"
                        || field.field_type == "hidden"
                        || field.field_type == "email"
                        || field.field_type == "search"
                    {
                        let gp = payload_engine.blind_payload(template, &self.callback);
                        form_data.insert(field.name.clone(), gp.payload.clone());
                        self.record(&gp, &form.action, &field.name, location.clone(), method)
                            .await;
                        canaries.push(gp.canary);
                    } else {
                        form_data.insert(
                            field.name.clone(),
                            field.value.clone().unwrap_or_else(|| "test".to_string()),
                        );
                    }
                }

                // Submit the form
                let result = if method == "POST" {
                    http_client.post_form(&form.action, &form_data).await
                } else {
                    let mut url = match url::Url::parse(&form.action) {
                        Ok(u) => u,
                        Err(_) => continue, // checked above; unreachable
                    };
                    for (k, v) in &form_data {
                        url.query_pairs_mut().append_pair(k, v);
                    }
                    http_client.get(url.as_str()).await
                };

                if result.is_ok() {
                    debug!(
                        "Blind XSS payload injected at {} with canaries {:?}",
                        form.action, canaries
                    );
                }
            }
        }

        // Inject via query parameters
        for point in &target.params {
            if point.location == ParamLocation::Query {
                for template in templates.iter().take(10) {
                    let gp = payload_engine.blind_payload(template, &self.callback);
                    let test_url =
                        crate::utils::url::set_query_param(&target.url, &point.name, &gp.payload);

                    // The page URL, not the payload-carrying one: the canary
                    // and the parameter name identify the injection.
                    self.record(
                        &gp,
                        target.url.as_str(),
                        &point.name,
                        ParamLocation::Query,
                        "GET",
                    )
                    .await;

                    let _ = http_client.get(test_url.as_str()).await;
                }
            }
        }

        // Inject via headers (common logging/reflection targets). Each header
        // gets its own canary in the same request, so a callback names the
        // header.
        let injectable_headers = [
            "User-Agent", "Referer", "X-Forwarded-For", "X-Forwarded-Host",
            "X-Original-URL", "X-Rewrite-URL", "Origin", "Accept-Language",
            "X-Client-IP", "X-Real-IP", "Forwarded", "CF-Connecting-IP",
        ];
        for template in templates.iter().take(10) {
            let mut headers: Vec<(String, String)> = Vec::new();
            for h in injectable_headers {
                let gp = payload_engine.blind_payload(template, &self.callback);
                self.record(&gp, target.url.as_str(), h, ParamLocation::Header, "GET")
                    .await;
                headers.push((h.to_string(), gp.payload));
            }

            let _ = http_client
                .request("GET", target.url.as_str(), Some(&headers), None)
                .await;
        }

        // Findings from blind XSS come through the callback server, not here
        Vec::new()
    }
}
