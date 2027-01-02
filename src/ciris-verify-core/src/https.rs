//! HTTPS client for trust-root discovery (CC 5.3.4).
//!
//! ## Endpoint
//!
//! `GET /v1/trust-root/statements` answers
//! `{"statements": ["<hex>", …]}`: every row a held genesis bundle names and
//! every statement over the bundle, each a `COSE_Sign1` in lowercase hex.
//! Other members of the body are unsigned and are not read.
//!
//! | The host answers | Read as |
//! |---|---|
//! | 200 with a `statements` array | [`TrustRootAnswer::Statements`] |
//! | 200 with an empty array, or 409 | `Statements` with none: it holds no root |
//! | 404, or 200 with no `statements` array | [`TrustRootAnswer::NotServed`] |
//! | 200 with a body that is not JSON, or an element that is not hex | [`TrustRootAnswer::Malformed`] |
//!
//! Nothing is verified here. The caller reads the statements
//! ([`crate::trust_root::read_source`]).
//!
//! The paths `/v1/trust-root/bundle` and `/v1/steward-key` carry the
//! earlier JSON bundle for releases before 24.0.0. This client never asks
//! them.
//!
//! ## Platform-aware HTTP
//!
//! On Android/iOS, tokio's async I/O is broken. This module uses blocking
//! `ureq` (hopped onto the blocking pool) on mobile and async `reqwest` on
//! desktop.

use std::time::Duration;

use serde_json::Value;
use tracing::{debug, info, instrument, warn};

use crate::answer::check_status;
use crate::error::VerifyError;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use crate::http_client;
#[cfg(any(target_os = "android", target_os = "ios"))]
use crate::mobile_http;

/// The trust-root path (CC 5.3.4).
pub const TRUST_ROOT_STATEMENTS_PATH: &str = "/v1/trust-root/statements";

/// The largest trust-root body read, in bytes. The genesis is 107 KB as hex.
pub const MAX_TRUST_ROOT_BODY: usize = 4 * 1024 * 1024;

/// What one host answered at [`TRUST_ROOT_STATEMENTS_PATH`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustRootAnswer {
    /// The statements it served, unverified. None: it holds no root.
    Statements(Vec<Vec<u8>>),
    /// The host does not serve this format: nothing at the path, or a body
    /// with no `statements` array.
    NotServed(String),
    /// The body is not what the route promises.
    Malformed(String),
}

/// Read a 200 body.
#[must_use]
pub fn answer_from_body(body: &Value) -> TrustRootAnswer {
    let Some(members) = body.as_object() else {
        return TrustRootAnswer::Malformed("the trust-root body is not a JSON object".to_owned());
    };
    let Some(statements) = members.get("statements").and_then(Value::as_array) else {
        return TrustRootAnswer::NotServed(
            "the trust-root body has no `statements` array (CC 5.3.4)".to_owned(),
        );
    };
    let mut out = Vec::with_capacity(statements.len());
    for (n, statement) in statements.iter().enumerate() {
        let Some(bytes) = statement.as_str().and_then(|s| hex::decode(s).ok()) else {
            return TrustRootAnswer::Malformed(format!("statement {n} is not a hex string"));
        };
        out.push(bytes);
    }
    TrustRootAnswer::Statements(out)
}

/// Read a 200 body's bytes: [`answer_from_body`] over its JSON.
#[must_use]
pub fn answer_from_bytes(body: &[u8]) -> TrustRootAnswer {
    if body.len() > MAX_TRUST_ROOT_BODY {
        return TrustRootAnswer::Malformed(format!(
            "the trust-root body is larger than {MAX_TRUST_ROOT_BODY} bytes"
        ));
    }
    match serde_json::from_slice::<Value>(body) {
        Ok(value) => answer_from_body(&value),
        Err(e) => TrustRootAnswer::Malformed(format!("the trust-root body is not JSON: {e}")),
    }
}

/// Ask one host for its trust-root statements on the calling thread (the
/// mobile paths, where tokio's async I/O is not usable). `Err` is a host
/// that did not answer usably.
#[cfg(any(target_os = "android", target_os = "ios"))]
pub fn fetch_trust_root_blocking(
    agent: &ureq::Agent,
    base_url: &str,
) -> Result<TrustRootAnswer, VerifyError> {
    let url = format!(
        "{}{}",
        base_url.trim_end_matches('/'),
        TRUST_ROOT_STATEMENTS_PATH
    );
    let response = match agent.get(&url).call() {
        // ureq gives a status of 400 and above as an error that holds the answer.
        Ok(response) | Err(ureq::Error::Status(_, response)) => response,
        Err(e) => {
            return Err(VerifyError::HttpsError {
                message: format!("Request to {url} failed: {e}"),
            })
        },
    };
    match response.status() {
        404 => return Ok(TrustRootAnswer::NotServed(format!("HTTP 404 from {url}"))),
        // A host with no genesis in force answers 409 (CC 5.3.4).
        409 => return Ok(TrustRootAnswer::Statements(Vec::new())),
        status => check_status(status, &url, response.header("Retry-After"))?,
    }
    let body = mobile_http::read_body(response, &url, MAX_TRUST_ROOT_BODY)?;
    Ok(answer_from_bytes(&body))
}

/// HTTPS client for one trust-root host.
pub struct HttpsClient {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    client: reqwest::Client,
    #[cfg(any(target_os = "android", target_os = "ios"))]
    agent: ureq::Agent,
    /// Base URL for the API.
    base_url: String,
}

impl HttpsClient {
    /// Create a new HTTPS client (desktop).
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn new(base_url: &str, timeout: Duration) -> Result<Self, VerifyError> {
        Ok(Self {
            client: http_client::create_client(timeout)?,
            base_url: base_url.trim_end_matches('/').to_string(),
        })
    }

    /// Create a new HTTPS client (mobile - blocking ureq).
    #[cfg(any(target_os = "android", target_os = "ios"))]
    pub fn new(base_url: &str, timeout: Duration) -> Result<Self, VerifyError> {
        info!("HttpsClient: using mobile blocking HTTP (ureq)");
        Ok(Self {
            agent: mobile_http::create_tls_agent(timeout)?,
            base_url: base_url.trim_end_matches('/').to_string(),
        })
    }

    /// The host this client queries.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Ask the host for its trust-root statements (unverified). `Err` is a
    /// host that did not answer usably.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[instrument(skip(self), fields(base_url = %self.base_url))]
    pub async fn get_trust_root_statements(&self) -> Result<TrustRootAnswer, VerifyError> {
        let url = format!("{}{}", self.base_url, TRUST_ROOT_STATEMENTS_PATH);
        debug!(url = %url, "HTTPS: fetching trust-root statements");

        let response = self.client.get(&url).send().await.map_err(|e| {
            warn!(url = %url, error = %e, "HTTPS request failed");
            http_client::request_failure("Request to", &url, &e)
        })?;
        match response.status().as_u16() {
            404 => return Ok(TrustRootAnswer::NotServed(format!("HTTP 404 from {url}"))),
            // A host with no genesis in force answers 409 (CC 5.3.4).
            409 => return Ok(TrustRootAnswer::Statements(Vec::new())),
            status => check_status(status, &url, http_client::retry_after(&response))?,
        }
        let body = http_client::read_body(response, &url, MAX_TRUST_ROOT_BODY).await?;
        let answer = answer_from_bytes(&body);
        info!(url = %url, "HTTPS: trust-root answer received");
        Ok(answer)
    }

    /// Ask the host for its trust-root statements (mobile): the blocking
    /// fetch, off the runtime thread.
    #[cfg(any(target_os = "android", target_os = "ios"))]
    #[instrument(skip(self), fields(base_url = %self.base_url))]
    pub async fn get_trust_root_statements(&self) -> Result<TrustRootAnswer, VerifyError> {
        debug!(base_url = %self.base_url, "HTTPS: fetching trust-root statements (mobile)");
        let agent = self.agent.clone();
        let base_url = self.base_url.clone();
        let answer =
            mobile_http::run_blocking(move || fetch_trust_root_blocking(&agent, &base_url)).await;
        match &answer {
            Ok(_) => info!(base_url = %self.base_url, "HTTPS: trust-root answer received"),
            Err(e) => warn!(base_url = %self.base_url, error = %e, "trust-root fetch failed"),
        }
        answer
    }
}

/// Ask one trust-root host for its statements (unverified).
#[instrument(skip_all, fields(endpoint = %endpoint))]
pub async fn query_trust_root(
    endpoint: &str,
    timeout: Duration,
) -> Result<TrustRootAnswer, VerifyError> {
    HttpsClient::new(endpoint, timeout)?
        .get_trust_root_statements()
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[test]
    fn client_trims_the_base_url() {
        let client = HttpsClient::new("https://verify.ciris.ai/", Duration::from_secs(30)).unwrap();
        assert_eq!(client.base_url, "https://verify.ciris.ai");
    }

    /// A host that accepts a connection and never answers is a timeout by
    /// name, whatever digits its address holds.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_request_that_times_out_says_so() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                held.push(sock);
            }
        });

        let err = query_trust_root(&endpoint, Duration::from_millis(200))
            .await
            .expect_err("no answer");
        let text = err.to_string();
        assert!(text.contains("timed out"), "{text}");
        let (category, _) = crate::validation::categorize_error(&Some(text));
        assert_eq!(category.as_deref(), Some("timeout"));
    }

    #[test]
    fn a_body_is_read_from_its_bytes() {
        assert_eq!(
            answer_from_bytes(br#"{"statements":["00ff"]}"#),
            TrustRootAnswer::Statements(vec![vec![0x00, 0xff]])
        );
        assert!(matches!(
            answer_from_bytes(b"<html>"),
            TrustRootAnswer::Malformed(_)
        ));
        assert!(matches!(
            answer_from_bytes(&vec![b' '; MAX_TRUST_ROOT_BODY + 1]),
            TrustRootAnswer::Malformed(_)
        ));
    }

    #[test]
    fn only_the_statements_member_is_read() {
        let body = serde_json::json!({
            "statements": ["d28443", "00ff"],
            "served_by": "node",
            "statements_base64": ["0oRD"]
        });
        assert_eq!(
            answer_from_body(&body),
            TrustRootAnswer::Statements(vec![vec![0xd2, 0x84, 0x43], vec![0x00, 0xff]])
        );
    }

    #[test]
    fn an_empty_list_is_a_host_with_no_root() {
        assert_eq!(
            answer_from_body(&serde_json::json!({"statements": []})),
            TrustRootAnswer::Statements(Vec::new())
        );
    }

    #[test]
    fn the_earlier_body_is_not_served_not_unreachable() {
        for body in [
            serde_json::json!({"bundle": {"version": 4}, "bundle_fingerprint": "sha256:00"}),
            serde_json::json!({"statements": "d284"}),
            serde_json::json!({}),
        ] {
            assert!(matches!(
                answer_from_body(&body),
                TrustRootAnswer::NotServed(_)
            ));
        }
    }

    #[test]
    fn a_body_that_is_not_the_route_s_is_malformed() {
        for body in [
            serde_json::json!([1]),
            serde_json::json!({"statements": ["zz"]}),
            serde_json::json!({"statements": [7]}),
        ] {
            assert!(matches!(
                answer_from_body(&body),
                TrustRootAnswer::Malformed(_)
            ));
        }
    }
}
