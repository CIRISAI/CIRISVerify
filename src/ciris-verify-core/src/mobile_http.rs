//! Mobile HTTP client using blocking ureq.
//!
//! On Android/iOS, tokio's async I/O is broken (JNI threads, iOS getaddrinfo hangs).
//! This module provides blocking HTTP using ureq with rustls and bundled Mozilla CA certs.
//!
//! ## Blocking calls must not occupy the async runtime (CIRISVerify#212)
//!
//! These `ureq` calls are **synchronous**. Calling one directly from inside an
//! `async fn` parks the runtime thread for the whole request, which on a
//! current-thread runtime has two consequences that broke mobile startup
//! attestation:
//!
//! 1. **Timers can't fire.** `ResilientRegistryClient`'s `RACE_BUDGET` (10s) and
//!    `NOT_FOUND_GRACE` (1s) are `tokio::time` bounds — with the thread blocked,
//!    they never elapse, so neither cap is enforceable.
//! 2. **Endpoints serialize instead of racing.** `race_endpoints` drives a
//!    `FuturesUnordered`; if polling future #1 blocks to completion, #2 only
//!    starts afterwards. N endpoints × (connect + read) run back-to-back rather
//!    than in parallel — ~11s each, so a 3-endpoint fetch against a registry with
//!    no record stalled ~30s and blew the agent's 20s startup budget.
//!
//! Use the `*_async` wrappers below from async contexts: they hop the blocking
//! call onto a blocking thread (or run it inline when no runtime is present), so
//! the race budget and the not-found grace actually bound the operation.

#![cfg(any(target_os = "android", target_os = "ios"))]

use std::sync::Arc;
use std::time::Duration;

use tracing::{info, warn};

use crate::answer;
use crate::error::VerifyError;

/// Run a blocking `ureq` operation without parking the async runtime thread.
///
/// If a tokio runtime is active, the closure is moved onto the blocking pool
/// (`spawn_blocking`) so timers on the calling runtime keep firing. If no
/// runtime is present the closure runs inline — there is nothing to starve, and
/// this keeps the wrappers usable from a non-tokio executor.
///
/// **Cancellation semantics:** `spawn_blocking` tasks are not cancellable, so a
/// losing endpoint whose future is dropped (race won elsewhere, or the race
/// budget elapsed) keeps running on the blocking pool until its own `ureq`
/// time limit ends it. That is bounded (10 s and the DNS answer) and no longer
/// delays the *caller* — which is the property this bridge exists to restore.
pub(crate) async fn run_blocking<T, F>(f: F) -> Result<T, VerifyError>
where
    F: FnOnce() -> Result<T, VerifyError> + Send + 'static,
    T: Send + 'static,
{
    if tokio::runtime::Handle::try_current().is_err() {
        return f();
    }
    match tokio::task::spawn_blocking(f).await {
        Ok(result) => result,
        Err(e) => Err(VerifyError::HttpsError {
            message: format!("mobile HTTP blocking task failed: {e}"),
        }),
    }
}

/// [`get_json`] for async callers — runs off the runtime thread (#212).
///
/// # Errors
/// Propagates [`get_json`]'s errors (incl. [`VerifyError::NotFound`] on 404).
pub async fn get_json_async<T>(agent: &ureq::Agent, url: &str) -> Result<T, VerifyError>
where
    T: serde::de::DeserializeOwned + Send + 'static,
{
    let agent = agent.clone();
    let url = url.to_string();
    run_blocking(move || get_json::<T>(&agent, &url)).await
}

/// [`post_json`] for async callers — runs off the runtime thread (#212).
///
/// The body is serialized before the hop so the caller keeps its borrow.
///
/// # Errors
/// Propagates [`post_json`]'s errors, plus a serialization failure on `body`.
pub async fn post_json_async<T, B>(
    agent: &ureq::Agent,
    url: &str,
    body: &B,
) -> Result<T, VerifyError>
where
    T: serde::de::DeserializeOwned + Send + 'static,
    B: serde::Serialize,
{
    let agent = agent.clone();
    let url = url.to_string();
    let body = serde_json::to_value(body).map_err(|e| VerifyError::HttpsError {
        message: format!("mobile HTTP POST body serialize failed: {e}"),
    })?;
    run_blocking(move || post_json::<T, serde_json::Value>(&agent, &url, &body)).await
}

/// [`check_status`] for async callers — runs off the runtime thread (#212).
///
/// # Errors
/// Propagates [`check_status`]'s errors.
pub async fn check_status_async(agent: &ureq::Agent, url: &str) -> Result<bool, VerifyError> {
    let agent = agent.clone();
    let url = url.to_string();
    run_blocking(move || check_status(&agent, &url)).await
}

/// Create a TLS-enabled ureq agent with bundled Mozilla CA certificates.
pub fn create_tls_agent(timeout: Duration) -> Result<ureq::Agent, VerifyError> {
    // rustls (0.23) + webpki-roots (0.26) come from the common [dependencies].
    let root_store =
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let tls_config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(3))
        // Of the request as a whole: a limit per read never ends for a host
        // that sends a byte at a time.
        .timeout(timeout.min(Duration::from_secs(10)))
        // A redirect is then an answer of its own, which `check_status` refuses.
        .redirects(0)
        .user_agent(&format!("CIRISVerify/{}", env!("CARGO_PKG_VERSION")))
        .tls_config(Arc::new(tls_config))
        .build();

    info!("Mobile HTTP: TLS agent created with bundled Mozilla CA certs");
    Ok(agent)
}

/// Ask `url` and read its JSON.
///
/// # Errors
/// [`VerifyError::NotFound`] and [`VerifyError::RateLimited`] as the host says;
/// [`VerifyError::ResponseSchemaMismatch`] for a body that is not a `T`; else
/// [`VerifyError::HttpsError`].
pub fn get_json<T: serde::de::DeserializeOwned>(
    agent: &ureq::Agent,
    url: &str,
) -> Result<T, VerifyError> {
    info!("Mobile HTTP GET: {}", url);
    answered(agent.get(url).call(), url)
}

/// Send `body` to `url` and read the JSON of the answer.
///
/// # Errors
/// As [`get_json`].
pub fn post_json<T: serde::de::DeserializeOwned, B: serde::Serialize>(
    agent: &ureq::Agent,
    url: &str,
    body: &B,
) -> Result<T, VerifyError> {
    info!("Mobile HTTP POST: {}", url);
    answered(agent.post(url).send_json(body), url)
}

fn answered<T: serde::de::DeserializeOwned>(
    sent: Result<ureq::Response, ureq::Error>,
    url: &str,
) -> Result<T, VerifyError> {
    let response = match sent {
        // ureq gives a status of 400 and above as an error that holds the answer.
        Ok(response) | Err(ureq::Error::Status(_, response)) => response,
        Err(e) => {
            warn!("Mobile HTTP request failed: {} - {}", url, e);
            return Err(VerifyError::HttpsError {
                message: format!("Request to {url} failed: {e}"),
            });
        },
    };
    let status = response.status();
    answer::check_status(status, url, response.header("Retry-After"))?;
    answer::decode(
        &read_body(response, url, answer::MAX_REGISTRY_BODY)?,
        url,
        status,
    )
}

/// Read a body, and one byte past `max` of a longer one: the caller sees by the
/// length that it is over-long.
///
/// # Errors
/// [`VerifyError::HttpsError`] where the host stops in between.
pub(crate) fn read_body(
    response: ureq::Response,
    url: &str,
    max: usize,
) -> Result<Vec<u8>, VerifyError> {
    use std::io::Read as _;
    let mut body = Vec::new();
    response
        .into_reader()
        .take(max as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|e| VerifyError::HttpsError {
            message: format!("Read body from {url} failed: {e}"),
        })?;
    Ok(body)
}

/// Check HTTP status without parsing body — returns `true` only on
/// 2xx. Intended for health-check semantics where 401/404/500 are
/// meaningfully "not healthy."
pub fn check_status(agent: &ureq::Agent, url: &str) -> Result<bool, VerifyError> {
    match agent.get(url).call() {
        Ok(response) => Ok(response.status() >= 200 && response.status() < 300),
        Err(_) => Ok(false),
    }
}

/// Network-reachability probe (v4.8.1+, CIRISVerify#56).
///
/// Returns `true` if the TCP+TLS handshake completed and ANY HTTP
/// response came back — including 401/403/404/500. The registry
/// returns HTTP 401 from its bare hostname (auth required), which
/// **proves** the network path works: DNS resolved, TCP connected,
/// TLS handshake succeeded, server responded. That's all we need
/// from a reachability probe.
///
/// Returns `false` only on:
/// - DNS resolution failure
/// - Connect refused (ECONNREFUSED) / network unreachable (ENETUNREACH)
/// - TLS handshake failure
/// - Read/write timeout
///
/// **Distinct from [`check_status`]** which is 2xx-only and intended
/// for health-check semantics. The S21U Galaxy bug (CIRISVerify#56)
/// was that the v4.8.0 mobile probe used `check_status` and classified
/// the registry's HTTP 401 response as "unreachable" — even though
/// 401 demonstrably proves the network worked.
pub fn probe_reachability(agent: &ureq::Agent, url: &str) -> bool {
    match agent.get(url).call() {
        // 2xx — network reachable, server happy.
        Ok(_) => true,
        // Non-2xx with a structured response — network reachable, server
        // returned an HTTP-level error. That's a SUCCESS for the probe.
        Err(ureq::Error::Status(_, _)) => true,
        // Any other ureq::Error variant is a transport-level failure
        // (DNS, connect, TLS, timeout). Not reachable.
        Err(e) => {
            warn!("Mobile probe: {} unreachable ({})", url, e);
            false
        },
    }
}
