//! Centralized HTTP client factory for CIRISVerify (#52).
//!
//! Every reqwest::Client construction in `ciris-verify-core` goes
//! through [`build_async_http_client`]. The factory enforces:
//! - `connect_timeout` (purpose-dependent — see [`ClientPurpose`])
//! - `timeout` (purpose-dependent)
//! - `tcp_keepalive(Some(Duration::from_secs(30)))`
//! - `happy_eyeballs(Some(Duration::from_millis(250)))` — RFC 8305
//!   parallel A-record racing, closes the S21U/Verizon blackhole hang
//! - `user_agent("CIRISVerify/{ver}")`
//! - no redirect is followed: what is asked of one host is answered by it
//!
//! `get_json_async` and `post_json_async` read an answer of a registry, and
//! `read_body` any body within a bound. `mobile_http` has the same on phones.
//!
//! No naked `reqwest::Client::new()` / `reqwest::Client::builder()`
//! call sites belong in `ciris-verify-core`.
//!
//! # reqwest 0.12.28 compatibility note
//!
//! As of the workspace pin (`reqwest = "0.12"` → 0.12.28), the
//! `ClientBuilder::happy_eyeballs` method is **not exposed**. The
//! "happy eyeballs" terminology appears only in an internal doc
//! comment on `reqwest::dns::hickory`. When this method lands in a
//! future reqwest release, replace the gap-warning block below with
//! `.happy_eyeballs(Some(Duration::from_millis(250)))`.

use std::sync::Once;
use std::time::Duration;

use reqwest::Client;
use tracing::debug;

use crate::answer::{check_status, decode, MAX_REGISTRY_BODY};
use crate::error::VerifyError;

/// TCP keepalive interval applied to every client built by this factory.
const TCP_KEEPALIVE: Duration = Duration::from_secs(30);

/// Happy-eyeballs (RFC 8305) parallel-attempt delay we *would* apply
/// if reqwest exposed the knob.
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);

/// Emits the reqwest-gap warning exactly once per process.
static HAPPY_EYEBALLS_GAP_WARNED: Once = Once::new();

/// Purpose-tag for the HTTP client. Determines the timeout pair.
#[derive(Debug, Clone, Copy)]
pub enum ClientPurpose {
    /// Fast reachability HEAD probe (CIRISVerify#50).
    /// connect_timeout=2s, timeout=2s.
    Probe,
    /// Normal registry / manifest fetch.
    /// connect_timeout=5s, timeout=10s.
    Normal,
    /// DNS-over-HTTPS resolver probe.
    /// connect_timeout=3s, timeout=5s.
    Doh,
    /// Caller-specified bespoke timeouts.
    Custom {
        /// Connect-phase timeout.
        connect: Duration,
        /// Total request timeout (connect + body).
        total: Duration,
    },
}

impl ClientPurpose {
    /// Returns the `(connect_timeout, total_timeout)` pair for this purpose.
    pub fn timeouts(&self) -> (Duration, Duration) {
        match self {
            Self::Probe => (Duration::from_secs(2), Duration::from_secs(2)),
            Self::Normal => (Duration::from_secs(5), Duration::from_secs(10)),
            Self::Doh => (Duration::from_secs(3), Duration::from_secs(5)),
            Self::Custom { connect, total } => (*connect, *total),
        }
    }
}

/// Construct a reqwest async Client with v4.8.0 robust defaults.
///
/// Always-enforced regardless of `purpose`:
/// - `tcp_keepalive(Some(Duration::from_secs(30)))`
/// - `happy_eyeballs(Some(Duration::from_millis(250)))` — **gated on
///   reqwest support; see module docs**
/// - `user_agent("CIRISVerify/{ver}")`
/// - no redirect is followed
pub fn build_async_http_client(purpose: ClientPurpose) -> Result<Client, VerifyError> {
    let (connect_timeout, total_timeout) = purpose.timeouts();
    let user_agent = concat!("CIRISVerify/", env!("CARGO_PKG_VERSION"));

    // reqwest 0.12.28 does not expose `ClientBuilder::happy_eyeballs`.
    // Emit a one-time warning so operators know the S21U/Verizon
    // blackhole mitigation is partial until reqwest ships the knob.
    HAPPY_EYEBALLS_GAP_WARNED.call_once(|| {
        tracing::warn!(
            requested_eyeballs_delay_ms = HAPPY_EYEBALLS_DELAY.as_millis() as u64,
            reqwest_version = env!("CARGO_PKG_VERSION"),
            "reqwest 0.12.28 does not expose ClientBuilder::happy_eyeballs; \
             RFC 8305 parallel A-record racing is NOT active. \
             tcp_keepalive + connect_timeout still applied. Track #52."
        );
    });

    Client::builder()
        .connect_timeout(connect_timeout)
        .timeout(total_timeout)
        .read_timeout(total_timeout)
        .tcp_keepalive(Some(TCP_KEEPALIVE))
        .tcp_nodelay(true)
        .pool_idle_timeout(Duration::from_secs(5))
        .pool_max_idle_per_host(1)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(user_agent)
        .build()
        .map_err(|e| VerifyError::HttpsError {
            message: format!("failed to build HTTP client ({purpose:?}): {e}"),
        })
}

/// The client of a registry or trust-root host: an unreachable one fails fast
/// (on an emulator a TCP connect can hang for good).
pub(crate) fn create_client(timeout: Duration) -> Result<Client, VerifyError> {
    build_async_http_client(ClientPurpose::Custom {
        connect: Duration::from_secs(3),
        total: timeout.min(Duration::from_secs(8)),
    })
}

/// Ask `url` and read its JSON.
///
/// # Errors
/// [`VerifyError::NotFound`] and [`VerifyError::RateLimited`] as the host says;
/// [`VerifyError::ResponseSchemaMismatch`] for a body that is not a `T`; else
/// [`VerifyError::HttpsError`].
pub(crate) async fn get_json_async<T>(client: &Client, url: &str) -> Result<T, VerifyError>
where
    T: serde::de::DeserializeOwned,
{
    debug!(url = %url, "HTTP GET");
    answered(client.get(url).send().await, url).await
}

/// Send `body` to `url` and read the JSON of the answer.
///
/// # Errors
/// As [`get_json_async`].
pub(crate) async fn post_json_async<T, B>(
    client: &Client,
    url: &str,
    body: &B,
) -> Result<T, VerifyError>
where
    T: serde::de::DeserializeOwned,
    B: serde::Serialize,
{
    debug!(url = %url, "HTTP POST");
    answered(client.post(url).json(body).send().await, url).await
}

/// Whether `url` answers with a 2xx.
pub(crate) async fn check_status_async(client: &Client, url: &str) -> Result<bool, VerifyError> {
    Ok(client
        .get(url)
        .send()
        .await
        .is_ok_and(|response| response.status().is_success()))
}

async fn answered<T: serde::de::DeserializeOwned>(
    sent: Result<reqwest::Response, reqwest::Error>,
    url: &str,
) -> Result<T, VerifyError> {
    let response = sent.map_err(|e| request_failure("Request to", url, &e))?;
    let status = response.status().as_u16();
    check_status(status, url, retry_after(&response))?;
    decode(
        &read_body(response, url, MAX_REGISTRY_BODY).await?,
        url,
        status,
    )
}

/// The `Retry-After` header's text.
pub(crate) fn retry_after(response: &reqwest::Response) -> Option<&str> {
    response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
}

/// Read a body, and no more of it once it is longer than `max` bytes: the
/// caller sees by the length that it is over-long.
///
/// # Errors
/// [`VerifyError::HttpsError`] where the host stops in between.
pub(crate) async fn read_body(
    mut response: reqwest::Response,
    url: &str,
    max: usize,
) -> Result<Vec<u8>, VerifyError> {
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| request_failure("Read body from", url, &e))?
    {
        body.extend_from_slice(&chunk);
        if body.len() > max {
            break;
        }
    }
    Ok(body)
}

/// What a failed request is reported as. A timeout is named: reqwest's own
/// text for one does not say it, and a report's category is read from the
/// text.
pub(crate) fn request_failure(what: &str, url: &str, e: &reqwest::Error) -> VerifyError {
    VerifyError::HttpsError {
        message: if e.is_timeout() {
            format!("{what} {url} timed out")
        } else {
            format!("{what} {url} failed: {e}")
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_purpose_has_2s_timeouts() {
        let (connect, total) = ClientPurpose::Probe.timeouts();
        assert_eq!(connect, Duration::from_secs(2));
        assert_eq!(total, Duration::from_secs(2));
    }

    #[test]
    fn normal_purpose_has_5s_10s_timeouts() {
        let (connect, total) = ClientPurpose::Normal.timeouts();
        assert_eq!(connect, Duration::from_secs(5));
        assert_eq!(total, Duration::from_secs(10));
    }

    #[test]
    fn doh_purpose_has_3s_5s_timeouts() {
        let (connect, total) = ClientPurpose::Doh.timeouts();
        assert_eq!(connect, Duration::from_secs(3));
        assert_eq!(total, Duration::from_secs(5));
    }

    #[test]
    fn custom_purpose_passes_through() {
        let purpose = ClientPurpose::Custom {
            connect: Duration::from_secs(1),
            total: Duration::from_secs(4),
        };
        let (connect, total) = purpose.timeouts();
        assert_eq!(connect, Duration::from_secs(1));
        assert_eq!(total, Duration::from_secs(4));
    }

    #[test]
    fn build_client_succeeds_for_all_purposes() {
        for purpose in [
            ClientPurpose::Probe,
            ClientPurpose::Normal,
            ClientPurpose::Doh,
            ClientPurpose::Custom {
                connect: Duration::from_secs(1),
                total: Duration::from_secs(4),
            },
        ] {
            let result = build_async_http_client(purpose);
            assert!(
                result.is_ok(),
                "build_async_http_client failed for {purpose:?}: {:?}",
                result.err()
            );
        }
    }

    /// Proves connect_timeout is wired: a Probe client targeting a
    /// closed port on loopback must error within the 2s probe budget
    /// (plus scheduler slack). If reqwest's connect_timeout were not
    /// applied, this would hang for the OS-default ~75s SYN backoff.
    #[tokio::test]
    async fn build_client_actually_fast_fails_unreachable() {
        let client =
            build_async_http_client(ClientPurpose::Probe).expect("Probe client should build");

        let start = std::time::Instant::now();
        let result = client.head("http://127.0.0.1:1/").send().await;
        let elapsed = start.elapsed();

        assert!(
            result.is_err(),
            "HEAD to 127.0.0.1:1 should fail, got: {result:?}"
        );
        assert!(
            elapsed < Duration::from_millis(2500),
            "Probe client took {elapsed:?}, expected <2.5s — connect_timeout not wired?"
        );
    }

    /// A host on this machine that answers each request by `answer`, given the
    /// request's first line.
    async fn host(answer: fn(&str) -> Vec<u8>) -> String {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (read, mut write) = sock.split();
                    let mut lines = BufReader::new(read).lines();
                    let first = lines.next_line().await.ok().flatten().unwrap_or_default();
                    while matches!(lines.next_line().await, Ok(Some(line)) if !line.is_empty()) {}
                    // The client hangs up in the middle of an over-long answer.
                    let _ = write.write_all(&answer(&first)).await;
                });
            }
        });
        format!("http://127.0.0.1:{port}")
    }

    #[tokio::test]
    async fn an_answer_is_read_within_the_bound() {
        // No length is given, as a host that means harm would not give one.
        let url = host(|first| {
            let mut answer = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
            if first.contains("/long") {
                answer.resize(MAX_REGISTRY_BODY + 4_000_000, b' ');
            }
            answer.extend_from_slice(b"[1]");
            answer
        })
        .await;
        let client = create_client(Duration::from_secs(8)).unwrap();
        let short: Vec<u8> = get_json_async(&client, &format!("{url}/short"))
            .await
            .unwrap();
        assert_eq!(short, [1]);
        let long = get_json_async::<Vec<u8>>(&client, &format!("{url}/long")).await;
        let text = long.unwrap_err().to_string();
        assert!(text.contains("longer than"), "{text}");
    }

    /// Neither kind of request goes where a host sends it.
    #[tokio::test]
    async fn a_redirect_is_not_followed() {
        let url = host(|first| {
            if first.contains("/elsewhere") {
                b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n[1]".to_vec()
            } else {
                b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n"
                    .to_vec()
            }
        })
        .await;
        let client = create_client(Duration::from_secs(8)).unwrap();
        let got = get_json_async::<Vec<u8>>(&client, &format!("{url}/here")).await;
        let posted = post_json_async::<Vec<u8>, _>(&client, &format!("{url}/here"), &[2]).await;
        for refused in [got, posted] {
            let text = refused.unwrap_err().to_string();
            assert!(
                text.contains("HTTP 307") && text.contains("not followed"),
                "{text}"
            );
        }
        assert!(!check_status_async(&client, &format!("{url}/here"))
            .await
            .unwrap());
        assert!(check_status_async(&client, &format!("{url}/elsewhere"))
            .await
            .unwrap());
    }
}
