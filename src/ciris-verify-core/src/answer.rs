//! What a host on the network answered: its status, and its body read within a
//! bound. Shared by the async client of desktops (`http_client`) and
//! the blocking one of phones (`mobile_http`).
//!
//! A host is asked for what it holds and is not trusted with this process's
//! memory, nor with sending it elsewhere: no client here follows a redirect.

use crate::error::VerifyError;

/// The longest body read of a registry, in bytes. The longest one a registry
/// serves today, the record of an agent build, is about 200 KB.
pub(crate) const MAX_REGISTRY_BODY: usize = 16 * 1024 * 1024;

/// A body's JSON.
///
/// # Errors
/// [`VerifyError::HttpsError`] for a body longer than [`MAX_REGISTRY_BODY`];
/// [`VerifyError::ResponseSchemaMismatch`] for one that is not a `T`.
pub(crate) fn decode<T: serde::de::DeserializeOwned>(
    body: &[u8],
    url: &str,
    status: u16,
) -> Result<T, VerifyError> {
    if body.len() > MAX_REGISTRY_BODY {
        return Err(VerifyError::HttpsError {
            message: format!("the answer of {url} is longer than {MAX_REGISTRY_BODY} bytes"),
        });
    }
    serde_json::from_slice(body).map_err(|e| VerifyError::ResponseSchemaMismatch {
        url: url.to_string(),
        status,
        detail: e.to_string(),
    })
}

/// What an HTTP status means, with the value of its `Retry-After` header. Only
/// a 2xx is an answer.
///
/// # Errors
/// [`VerifyError::NotFound`] for 404: the thing is not there, and another host
/// does not help. [`VerifyError::RateLimited`] for 429: ask again after the
/// interval. [`VerifyError::HttpsError`] for any other status, a redirect
/// included.
pub(crate) fn check_status(
    status: u16,
    url: &str,
    retry_after: Option<&str>,
) -> Result<(), VerifyError> {
    let meaning = match status {
        200..=299 => return Ok(()),
        404 => {
            return Err(VerifyError::NotFound {
                url: url.to_string(),
            })
        },
        429 => {
            return Err(VerifyError::RateLimited {
                url: url.to_string(),
                retry_after_secs: retry_after.and_then(parse_retry_after),
            })
        },
        300..=399 => ": a redirect, which is not followed",
        // The routes that issue and consume a nonce are the ones that say it.
        409 => ": the nonce is already issued, consumed or expired",
        503 => ": not configured on this host, or out of service",
        _ => "",
    };
    Err(VerifyError::HttpsError {
        message: format!("HTTP {status} from {url}{meaning}"),
    })
}

/// Parse a `Retry-After` header value into seconds, per RFC 7231 §7.1.3.
///
/// Supports the integer-seconds form (`"30"`). The HTTP-date form
/// (`"Wed, 21 Oct 2015 07:28:00 GMT"`) returns `None` — too rare in
/// practice to be worth the parse-and-clock-skew complexity.
pub(crate) fn parse_retry_after(value: &str) -> Option<u64> {
    value.trim().parse::<u64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_status_is_named() {
        for ok in [200, 201, 299] {
            assert!(check_status(ok, "u", None).is_ok());
        }
        assert!(matches!(
            check_status(404, "u", None),
            Err(VerifyError::NotFound { url }) if url == "u"
        ));
        // A rate limit with no time, or one that is no number of seconds.
        for none in [None, Some("soon")] {
            assert!(matches!(
                check_status(429, "u", none),
                Err(VerifyError::RateLimited {
                    retry_after_secs: None,
                    ..
                })
            ));
        }
        assert!(matches!(
            check_status(429, "u", Some("7")),
            Err(VerifyError::RateLimited {
                retry_after_secs: Some(7),
                ..
            })
        ));
        for (status, says) in [
            (301, "not followed"),
            (307, "not followed"),
            (409, "consumed"),
            (503, "not configured"),
            (500, "HTTP 500 from u"),
        ] {
            let text = check_status(status, "u", None).unwrap_err().to_string();
            assert!(text.contains(says), "{status}: {text}");
        }
    }

    #[test]
    fn a_body_is_decoded_within_the_bound() {
        assert_eq!(decode::<Vec<u8>>(b"[1,2]", "u", 200).unwrap(), [1, 2]);
        assert!(matches!(
            decode::<Vec<u8>>(b"{}", "u", 200),
            Err(VerifyError::ResponseSchemaMismatch { status: 200, .. })
        ));
        let long = vec![b' '; MAX_REGISTRY_BODY + 1];
        let text = decode::<Vec<u8>>(&long, "u", 200).unwrap_err().to_string();
        assert!(text.contains("longer than"), "{text}");
    }

    #[test]
    fn parse_retry_after_seconds_form() {
        assert_eq!(parse_retry_after("30"), Some(30));
        assert_eq!(parse_retry_after("  10  "), Some(10));
        assert_eq!(parse_retry_after("0"), Some(0));
    }

    #[test]
    fn parse_retry_after_rejects_http_date_and_garbage() {
        // HTTP-date form (RFC 7231 §7.1.3) intentionally unsupported.
        assert_eq!(parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT"), None);
        assert_eq!(parse_retry_after(""), None);
        assert_eq!(parse_retry_after("foo"), None);
        // Negative not valid for u64.
        assert_eq!(parse_retry_after("-1"), None);
    }
}
