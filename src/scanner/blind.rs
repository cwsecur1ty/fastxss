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

        // Inject blind payloads into all form fields
        for form in &target.forms {
            for template in templates.iter().take(15) {
                let gp = payload_engine.blind_payload(template, &self.callback);
                let mut form_data = HashMap::new();

                for field in &form.fields {
                    if field.field_type == "text"
                        || field.field_type == "textarea"
                        || field.field_type == "hidden"
                        || field.field_type == "email"
                        || field.field_type == "search"
                    {
                        form_data.insert(field.name.clone(), gp.payload.clone());
                    } else {
                        form_data.insert(
                            field.name.clone(),
                            field.value.clone().unwrap_or_else(|| "test".to_string()),
                        );
                    }
                }

                // Track this injection, once per injectable field.
                for field in &form.fields {
                    self.record(
                        &gp,
                        &form.action,
                        &field.name,
                        ParamLocation::Body,
                        &form.method,
                    )
                    .await;
                }

                // Submit the form
                let result = if form.method == "POST" {
                    http_client.post_form(&form.action, &form_data).await
                } else {
                    let mut url = match url::Url::parse(&form.action) {
                        Ok(u) => u,
                        Err(_) => continue,
                    };
                    for (k, v) in &form_data {
                        url.query_pairs_mut().append_pair(k, v);
                    }
                    http_client.get(url.as_str()).await
                };

                if result.is_ok() {
                    debug!(
                        "Blind XSS payload injected at {} with canary {}",
                        form.action, gp.canary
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

                    self.record(
                        &gp,
                        test_url.as_str(),
                        &point.name,
                        ParamLocation::Query,
                        "GET",
                    )
                    .await;

                    let _ = http_client.get(test_url.as_str()).await;
                }
            }
        }

        // Inject via headers (common logging/reflection targets)
        let injectable_headers = [
            "User-Agent", "Referer", "X-Forwarded-For", "X-Forwarded-Host",
            "X-Original-URL", "X-Rewrite-URL", "Origin", "Accept-Language",
            "X-Client-IP", "X-Real-IP", "Forwarded", "CF-Connecting-IP",
        ];
        for template in templates.iter().take(10) {
            let gp = payload_engine.blind_payload(template, &self.callback);
            let headers: Vec<(String, String)> = injectable_headers
                .iter()
                .map(|h| (h.to_string(), gp.payload.clone()))
                .collect();

            self.record(
                &gp,
                target.url.as_str(),
                "Header",
                ParamLocation::Header,
                "GET",
            )
            .await;

            let _ = http_client
                .request("GET", target.url.as_str(), Some(&headers), None)
                .await;
        }

        // Findings from blind XSS come through the callback server, not here
        Vec::new()
    }
}
