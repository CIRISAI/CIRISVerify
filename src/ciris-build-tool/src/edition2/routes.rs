//! The registration of an edition-2 row with a canonical over HTTP.
//!
//! **Provisional.** The server's routes are not settled (CIRISVerify#384).
//! Every path and body the tool sends is written in this module and nowhere
//! else, and `tests/fixtures/edition2_routes.json` pins them, so a change of
//! route is a change here and in that file. The shapes below follow the
//! server's branch as of 2026-12-11:
//!
//! - `POST /v1/builds` ([`REGISTER`]) with [`register_body`]:
//!   `{statement, manifest}`, each lowercase hex: the signed row and its
//!   blob. 403 is a refusal (the body's `refusal` is reported); 202 is
//!   waiting (the body's `lacks` is reported); either fails the run.
//! - `GET /v1/builds/hash/{manifest_hash}` ([`by_hash`]): the read-back,
//!   `{rows: [{row_id, stands}]}` (more than one row may cite one blob: a
//!   tree row and its approval). The run fails unless the row just posted
//!   is listed, by its row id in lowercase hex, with `stands: true`.
//! - `GET /v1/builds/manifest/{manifest_hash}` ([`manifest_by_hash`]): the
//!   blob as held. The run fails unless its SHA-256 is the blob's.
//! - `GET /v1/builds/{version}` ([`by_version`]): not used by the flow.
//!
//! `{manifest_hash}` is 64 lowercase hex digits. A bearer token is sent only
//! over `https` unless the caller allows plain HTTP. Server bodies are
//! echoed with control characters removed. The tests run against a scripted
//! transport; nothing here has run against a live server.

use anyhow::{bail, Context, Result};
use ciris_verify_core::edition2::Digest32;
use sha2::{Digest as _, Sha256};

/// `POST`: register a signed row with its blob.
pub const REGISTER: &str = "/v1/builds";

/// `GET`: the rows of a version.
#[must_use]
pub fn by_version(version: &str) -> String {
    format!("/v1/builds/{}", pct(version))
}

/// `GET`: the read-back of the row over a blob.
#[must_use]
pub fn by_hash(manifest_hash: &Digest32) -> String {
    format!("/v1/builds/hash/{}", hex::encode(manifest_hash))
}

/// `GET`: the blob as the server holds it.
#[must_use]
pub fn manifest_by_hash(manifest_hash: &Digest32) -> String {
    format!("/v1/builds/manifest/{}", hex::encode(manifest_hash))
}

/// The body of `POST` [`REGISTER`].
#[must_use]
pub fn register_body(statement: &[u8], blob: &[u8]) -> serde_json::Value {
    serde_json::json!({
        "statement": hex::encode(statement),
        "manifest": hex::encode(blob),
    })
}

/// Percent-encode a path segment: every byte outside RFC 3986's unreserved
/// set.
#[must_use]
pub fn pct(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// One HTTP answer: its status and its body's bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// The HTTP status.
    pub status: u16,
    /// The body.
    pub body: Vec<u8>,
}

impl Reply {
    /// The body as JSON: `Null` when empty, a JSON string when it is not
    /// JSON (control characters removed).
    #[must_use]
    pub fn json(&self) -> serde_json::Value {
        let text = String::from_utf8_lossy(&self.body);
        if text.trim().is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_str(&text).unwrap_or_else(|_| serde_json::Value::String(clean(&text)))
        }
    }

    fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// The two requests the flow makes, so it runs against a live server
/// ([`HttpTransport`]) or a scripted one (tests).
pub trait Transport {
    /// `POST {path}` with a JSON body.
    ///
    /// # Errors
    /// A transport failure (not an HTTP status).
    fn post_json(&self, path: &str, body: &serde_json::Value) -> Result<Reply>;
    /// `GET {path}`.
    ///
    /// # Errors
    /// A transport failure.
    fn get(&self, path: &str) -> Result<Reply>;
}

/// The live transport: blocking `reqwest` against a base URL, with an
/// optional bearer token.
pub struct HttpTransport {
    base: String,
    bearer: Option<String>,
    client: reqwest::blocking::Client,
}

impl HttpTransport {
    /// A transport to `base` (a trailing `/` is dropped). With a bearer
    /// token, `base` must be `https` unless `allow_http`.
    ///
    /// # Errors
    /// A bearer token over plain HTTP not allowed, or the client cannot be
    /// built.
    pub fn new(base: &str, bearer: Option<String>, allow_http: bool) -> Result<Self> {
        if bearer.is_some() && !allow_http && !base.starts_with("https://") {
            bail!(
                "{} is not https and a bearer token is set; refused (--allow-http sends it anyway)",
                clean(base)
            );
        }
        Ok(Self {
            base: base.trim_end_matches('/').to_owned(),
            bearer,
            client: reqwest::blocking::Client::builder()
                .build()
                .context("build reqwest client")?,
        })
    }

    fn send(&self, rb: reqwest::blocking::RequestBuilder, what: &str) -> Result<Reply> {
        let rb = match &self.bearer {
            Some(t) => rb.bearer_auth(t),
            None => rb,
        };
        let resp = rb.send().with_context(|| what.to_owned())?;
        let status = resp.status().as_u16();
        let body = resp.bytes().map(|b| b.to_vec()).unwrap_or_default();
        Ok(Reply { status, body })
    }
}

impl Transport for HttpTransport {
    fn post_json(&self, path: &str, body: &serde_json::Value) -> Result<Reply> {
        let url = format!("{}{path}", self.base);
        self.send(self.client.post(&url).json(body), &format!("POST {url}"))
    }

    fn get(&self, path: &str) -> Result<Reply> {
        let url = format!("{}{path}", self.base);
        self.send(self.client.get(&url), &format!("GET {url}"))
    }
}

/// `s` with every control character removed, for echoing what a server
/// sent.
#[must_use]
pub fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

/// A JSON value as text to echo: a string as its text, anything else in its
/// compact form, cleaned of control characters either way.
fn shown(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(t) => clean(t),
        other => clean(&other.to_string()),
    }
}

/// What a registration ended with.
#[derive(Debug, Clone, PartialEq)]
pub struct Registered {
    /// The read-back's body.
    pub read_back: serde_json::Value,
}

/// Register a checked statement (row id `row_id`) and its blob (module
/// docs), each step logged to stderr as `[k/3]`.
///
/// # Errors
/// A refused or failed step, a 202 (waiting), a read-back that does not list
/// this row as standing, or a served blob that is not this one.
pub fn register(
    t: &dyn Transport,
    statement: &[u8],
    row_id: &Digest32,
    blob: &[u8],
) -> Result<Registered> {
    let digest: Digest32 = Sha256::digest(blob).into();

    eprintln!("[1/3] POST {REGISTER}  ({} bytes of blob)", blob.len());
    let r = t.post_json(REGISTER, &register_body(statement, blob))?;
    match r.status {
        403 => {
            let b = r.json();
            bail!(
                "POST {REGISTER} refused: {}",
                shown(b.get("refusal").unwrap_or(&b))
            );
        },
        202 => {
            let b = r.json();
            bail!(
                "POST {REGISTER} answered 202 waiting; lacks {}",
                shown(b.get("lacks").unwrap_or(&b))
            );
        },
        _ if r.ok() => {},
        s => bail!("POST {REGISTER} answered {s}: {}", shown(&r.json())),
    }

    let path = by_hash(&digest);
    eprintln!("[2/3] GET {path}");
    let r = t.get(&path)?;
    if !r.ok() {
        bail!("GET {path} answered {}: {}", r.status, shown(&r.json()));
    }
    let read_back = r.json();
    let row_hex = hex::encode(row_id);
    let ours = read_back
        .get("rows")
        .and_then(serde_json::Value::as_array)
        .and_then(|rows| {
            rows.iter().find(|x| {
                x.get("row_id").and_then(serde_json::Value::as_str) == Some(row_hex.as_str())
            })
        });
    match ours {
        None => bail!(
            "the read-back does not list row {row_hex}: {}",
            shown(&read_back)
        ),
        Some(x) if x.get("stands").and_then(serde_json::Value::as_bool) != Some(true) => {
            bail!(
                "the read-back does not say row {row_hex} stands: {}",
                shown(x)
            )
        },
        Some(_) => {},
    }

    let path = manifest_by_hash(&digest);
    eprintln!("[3/3] GET {path}");
    let r = t.get(&path)?;
    if !r.ok() {
        bail!("GET {path} answered {}: the blob is not held", r.status);
    }
    let served: Digest32 = Sha256::digest(&r.body).into();
    if served != digest {
        bail!("GET {path} served other bytes than the blob");
    }
    Ok(Registered { read_back })
}
