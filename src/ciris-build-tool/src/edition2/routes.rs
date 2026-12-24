//! The registration of an edition-2 row with a canonical over HTTP.
//!
//! Every path and body the tool sends for a build row is written in this
//! module, and `tests/fixtures/edition2_routes.json` pins them, so a change of
//! route is a change here and in that file. The installer's draft body and
//! chunk paths are written in `edition2::installer`.
//!
//! ## The server 0.7.0 flow (23.16.1, CIRISVerify#384), [`register_drafted`]
//!
//! Every request body is JSON except the blob; every digest and row id is 64
//! lowercase hex digits; a bearer token (`Authorization: Bearer`) is sent
//! when one is set, and only over `https` unless the caller allows plain
//! HTTP. Bodies the server sends are echoed with control characters removed.
//!
//! 1. `POST /v1/builds/draft` ([`DRAFT`]) with [`draft_body`]: `{kind,
//!    project, version, target, manifest_hash, manifest_size,
//!    pipeline_key_id, cites}`. `kind` is `build_manifest`, `file_manifest`
//!    or `build_approval`; `pipeline_key_id` is the pipeline's identity
//!    reference (the row's `author`, `iss` and `sub`); `cites` is a list of
//!    row ids (empty unless the build composes others; an approval's names
//!    the tree row). 200 or 201: the draft, persist's `Draft::to_json`,
//!    `{protected, payload, sig_structure}` in hex
//!    ([`ServerDraft::from_json`]); the tool signs it only if it is the row
//!    the tool writes itself ([`super::sign_draft`]). 202: waiting, the
//!    body's `lacks` is reported and the draft is asked again until the
//!    deadline. 403: refused, the body's `refusal` is reported.
//! 2. `POST /v1/builds` ([`REGISTER`]) with [`statement_body`]:
//!    `{statement}`, the tag-18 `COSE_Sign1` in hex. 200 or 201: admitted
//!    (a `row_id` in the body, if any, must be the tool's). 202: admitted and
//!    waiting (`lacks` reported; the flow goes on). 403: refused.
//! 3. `PUT /v1/builds/{row_id}/manifest` ([`manifest_put`]): the blob's raw
//!    bytes, `Content-Type: application/octet-stream`. `{row_id}` is the row
//!    id of the statement just posted. Any 2xx: held. 403: refused.
//! 4. `GET /v1/builds/{project}/{version}?target={target}` ([`read_back`],
//!    each part percent-encoded), asked until the row stands or the
//!    deadline passes. 200: `{rows: [{row_id, stands, blob_held, lacks?,
//!    refusal?}]}`, every row about that project, version and target (of
//!    any of the three kinds); the tool reads the entry whose `row_id` is
//!    its own. It is done when `stands` and `blob_held` are both `true`; it
//!    fails at once on a `refusal`, or on `stands: false` with no `lacks`;
//!    it asks again while the entry has `lacks`, has `stands` without
//!    `blob_held`, or is not listed. 202 (`{lacks}`) and 404: asked again.
//!    403 (`{refusal}`): fails.
//!
//! Waiting is bounded by [`Wait`] (default 300 s, asked every 5 s); past the
//! deadline the run fails naming what the row still lacks.
//!
//! ## 23.16.0's provisional routes
//!
//! Kept for callers of the library; the CLI no longer uses them. They
//! followed the server's branch as of 2026-12-11:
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
//! `{manifest_hash}` is 64 lowercase hex digits.
//!
//! The tests run against a scripted transport and an in-process HTTP server;
//! nothing here has run against a live server 0.7.0.

use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use ciris_crypto::composite::CompositeSigningKey;
use ciris_verify_core::edition2::Digest32;
use sha2::{Digest as _, Sha256};

use super::{kind_token, sign_draft, BuildSubject, ServerDraft, SignedDraft};

/// `POST`: ask the canonical for the draft of a row.
pub const DRAFT: &str = "/v1/builds/draft";

/// `PUT`: the blob of the row `row_id`.
#[must_use]
pub fn manifest_put(row_id: &Digest32) -> String {
    format!("/v1/builds/{}/manifest", hex::encode(row_id))
}

/// `GET`: the rows about a project, version and target.
#[must_use]
pub fn read_back(project: &str, version: &str, target: &str) -> String {
    format!(
        "/v1/builds/{}/{}?target={}",
        pct(project),
        pct(version),
        pct(target)
    )
}

/// The body of `POST` [`DRAFT`] for `subject`, signed by `pipeline_key_id`
/// (the pipeline's identity reference).
#[must_use]
pub fn draft_body(subject: &BuildSubject<'_>, pipeline_key_id: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": kind_token(subject.kind),
        "project": subject.project,
        "version": subject.version,
        "target": subject.target,
        "manifest_hash": hex::encode(subject.manifest_hash()),
        "manifest_size": subject.blob.len(),
        "pipeline_key_id": pipeline_key_id,
        "cites": subject.cites.iter().map(hex::encode).collect::<Vec<_>>(),
    })
}

/// The body of `POST` [`REGISTER`] in the 0.7.0 flow.
#[must_use]
pub fn statement_body(statement: &[u8]) -> serde_json::Value {
    serde_json::json!({ "statement": hex::encode(statement) })
}

/// How long the flow waits for a draft or a standing row, and how often it
/// asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wait {
    /// The deadline, from the first ask.
    pub deadline: Duration,
    /// The pause between asks.
    pub interval: Duration,
}

impl Default for Wait {
    fn default() -> Self {
        Self {
            deadline: Duration::from_secs(300),
            interval: Duration::from_secs(5),
        }
    }
}

enum Step<T> {
    Done(T),
    Waiting(String),
}

fn poll<T>(wait: Wait, what: &str, mut ask: impl FnMut() -> Result<Step<T>>) -> Result<T> {
    let start = Instant::now();
    loop {
        match ask()? {
            Step::Done(t) => return Ok(t),
            Step::Waiting(lacks) => {
                if start.elapsed() + wait.interval > wait.deadline {
                    bail!(
                        "{what}: still waiting after {} s; lacks {lacks}",
                        start.elapsed().as_secs()
                    );
                }
                eprintln!("      waiting; lacks {lacks}");
                std::thread::sleep(wait.interval);
            },
        }
    }
}

fn lacks_of(b: &serde_json::Value) -> String {
    b.get("lacks").map_or_else(|| shown(b), shown)
}

fn refusal_of(b: &serde_json::Value) -> String {
    b.get("refusal").map_or_else(|| shown(b), shown)
}

/// Ask the canonical for the draft of `subject`'s row ([`DRAFT`]), waiting
/// on a 202.
///
/// # Errors
/// A 403 (its refusal), another status, a body that is not a draft, or a
/// wait past the deadline.
pub fn fetch_draft(
    t: &dyn Transport,
    subject: &BuildSubject<'_>,
    pipeline_key_id: &str,
    wait: Wait,
) -> Result<ServerDraft> {
    fetch_draft_of(t, &draft_body(subject, pipeline_key_id), wait)
}

/// [`fetch_draft`] with the request's body given.
///
/// # Errors
/// As [`fetch_draft`].
pub fn fetch_draft_of(
    t: &dyn Transport,
    body: &serde_json::Value,
    wait: Wait,
) -> Result<ServerDraft> {
    poll(wait, &format!("POST {DRAFT}"), || {
        let r = t.post_json(DRAFT, body)?;
        match r.status {
            200 | 201 => ServerDraft::from_json(&r.json()).map(Step::Done),
            202 => Ok(Step::Waiting(lacks_of(&r.json()))),
            403 => bail!("POST {DRAFT} refused: {}", refusal_of(&r.json())),
            s => bail!("POST {DRAFT} answered {s}: {}", shown(&r.json())),
        }
    })
}

/// Post a checked statement (row id `row_id`), put its blob, and read the
/// row back until it stands with its blob held (module docs, steps 2 to 4).
/// Returns the read-back's entry for the row.
///
/// # Errors
/// A refused or failed step, a row that does not stand, or a wait past the
/// deadline.
pub fn register_statement(
    t: &dyn Transport,
    statement: &[u8],
    row_id: &Digest32,
    blob: &[u8],
    read_back_path: &str,
    wait: Wait,
) -> Result<Registered> {
    let row_hex = hex::encode(row_id);

    eprintln!("[2/4] POST {REGISTER}  (row {row_hex})");
    let r = t.post_json(REGISTER, &statement_body(statement))?;
    match r.status {
        200 | 201 => {
            let b = r.json();
            if let Some(id) = b.get("row_id").and_then(serde_json::Value::as_str) {
                if id != row_hex {
                    bail!(
                        "POST {REGISTER} names row {}, not the row posted ({row_hex})",
                        clean(id)
                    );
                }
            }
        },
        202 => eprintln!("      admitted, waiting; lacks {}", lacks_of(&r.json())),
        403 => bail!("POST {REGISTER} refused: {}", refusal_of(&r.json())),
        s => bail!("POST {REGISTER} answered {s}: {}", shown(&r.json())),
    }

    let path = manifest_put(row_id);
    eprintln!("[3/4] PUT {path}  ({} bytes)", blob.len());
    let r = t.put_bytes(&path, blob)?;
    match r.status {
        s if (200..300).contains(&s) => {},
        403 => bail!("PUT {path} refused: {}", refusal_of(&r.json())),
        s => bail!("PUT {path} answered {s}: {}", shown(&r.json())),
    }

    eprintln!("[4/4] GET {read_back_path}");
    await_entry(t, read_back_path, row_id, wait, "blob_held")
}

/// Ask the read-back until the row's entry `stands` and says `held`
/// (`blob_held`, or an installer's `bytes_held`).
///
/// # Errors
/// A refused row, one that does not stand, or a wait past the deadline.
pub fn await_entry(
    t: &dyn Transport,
    read_back_path: &str,
    row_id: &Digest32,
    wait: Wait,
    held: &str,
) -> Result<Registered> {
    let row_hex = hex::encode(row_id);
    poll(wait, &format!("GET {read_back_path}"), || {
        let r = t.get(read_back_path)?;
        let b = r.json();
        match r.status {
            200 => {},
            202 => return Ok(Step::Waiting(lacks_of(&b))),
            404 => return Ok(Step::Waiting("the row (not found)".into())),
            403 => bail!("GET {read_back_path} refused: {}", refusal_of(&b)),
            s => bail!("GET {read_back_path} answered {s}: {}", shown(&b)),
        }
        let Some(rows) = b.get("rows").and_then(serde_json::Value::as_array) else {
            bail!("GET {read_back_path} has no rows: {}", shown(&b));
        };
        let Some(x) = rows.iter().find(|x| {
            x.get("row_id").and_then(serde_json::Value::as_str) == Some(row_hex.as_str())
        }) else {
            return Ok(Step::Waiting(format!("row {row_hex} (not listed)")));
        };
        if let Some(why) = x.get("refusal").filter(|v| !v.is_null()) {
            bail!("row {row_hex} is refused: {}", shown(why));
        }
        let flag = |k: &str| x.get(k).and_then(serde_json::Value::as_bool) == Some(true);
        let lacks = x.get("lacks").filter(|v| !v.is_null());
        match (flag("stands"), flag(held)) {
            (true, true) => Ok(Step::Done(Registered {
                read_back: x.clone(),
            })),
            (true, false) => Ok(Step::Waiting(lacks.map_or_else(|| held.to_owned(), shown))),
            (false, _) => match lacks {
                Some(l) => Ok(Step::Waiting(shown(l))),
                None => bail!("row {row_hex} does not stand: {}", shown(x)),
            },
        }
    })
}

/// The whole 0.7.0 flow for one row (module docs): draft, sign (only the
/// row the tool writes itself), post, put the blob, read back. Returns the
/// signed statement and the read-back's entry.
///
/// # Errors
/// As [`fetch_draft`], [`super::sign_draft`] and [`register_statement`].
pub fn register_drafted(
    t: &dyn Transport,
    key: &CompositeSigningKey,
    subject: &BuildSubject<'_>,
    now_ms: u64,
    max_skew_ms: u64,
    wait: Wait,
) -> Result<(SignedDraft, Registered)> {
    let pipeline = super::pipeline_of(key);
    eprintln!(
        "[1/4] POST {DRAFT}  ({} {} {} {})",
        kind_token(subject.kind),
        subject.project,
        subject.version,
        subject.target
    );
    let draft = fetch_draft(t, subject, &pipeline, wait)?;
    let signed = sign_draft(key, subject, &draft, now_ms, max_skew_ms)?;
    eprintln!(
        "      signed and checked: row {}",
        hex::encode(signed.row_id)
    );
    let reg = register_statement(
        t,
        &signed.statement,
        &signed.row_id,
        subject.blob,
        &read_back(subject.project, subject.version, subject.target),
        wait,
    )?;
    Ok((signed, reg))
}

/// The milliseconds since the POSIX epoch.
///
/// # Errors
/// A clock before 1970 or past `u64` milliseconds.
pub fn now_ms() -> Result<u64> {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| anyhow!("clock before 1970"))?
            .as_millis(),
    )
    .context("clock out of range")
}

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
    /// The `Retry-After` header, where it is a number of seconds.
    pub retry_after: Option<u64>,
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
    /// `PUT {path}` with raw bytes (`application/octet-stream`). The default
    /// refuses, so a transport written for 23.16.0 still builds.
    ///
    /// # Errors
    /// A transport failure, or a transport that cannot `PUT`.
    fn put_bytes(&self, path: &str, body: &[u8]) -> Result<Reply> {
        let _ = body;
        bail!("this transport cannot PUT {path}")
    }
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
                // One request never holds the run past the flow's own wait.
                .timeout(Duration::from_secs(120))
                // A request goes to the node it was sent to and nowhere else:
                // a redirect would send the body, a signed statement, on to
                // wherever the answer points.
                .redirect(reqwest::redirect::Policy::none())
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
        let retry_after = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse().ok());
        let body = read_bounded(resp, what)?;
        Ok(Reply {
            status,
            body,
            retry_after,
        })
    }
}

/// The most bytes of one answer the tool reads. The largest answers are a
/// version's rows and a blob listing; a node gets no more of the runner's
/// memory than this.
const LARGEST_ANSWER: u64 = 16 * 1024 * 1024;

/// Read an answer's body, refusing one longer than [`LARGEST_ANSWER`].
fn read_bounded(resp: reqwest::blocking::Response, what: &str) -> Result<Vec<u8>> {
    use std::io::Read as _;
    let mut body = Vec::new();
    // A body that breaks off mid-way reads as what arrived, as before: the
    // caller judges the status and what it can parse.
    let _ = resp.take(LARGEST_ANSWER + 1).read_to_end(&mut body);
    if body.len() as u64 > LARGEST_ANSWER {
        bail!("{what}: the answer is longer than {LARGEST_ANSWER} bytes");
    }
    Ok(body)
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

    fn put_bytes(&self, path: &str, body: &[u8]) -> Result<Reply> {
        let url = format!("{}{path}", self.base);
        self.send(
            self.client
                .put(&url)
                .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                .body(body.to_vec()),
            &format!("PUT {url}"),
        )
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
/// What a server sent, for an error: a string as it is, control characters
/// removed.
pub(super) struct ServerSaid<'a>(pub(super) &'a serde_json::Value);

impl core::fmt::Display for ServerSaid<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&shown(self.0))
    }
}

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
