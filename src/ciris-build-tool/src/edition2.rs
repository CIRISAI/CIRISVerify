//! `ciris-build-sign register-edition2`: register a build as an edition-2
//! manifest row with a canonical that reads them (CIRISVerify#384, server
//! 0.7.0), and `ciris-build-sign file-manifest`: emit the
//! `ciris-file-manifest/1` blob of a directory tree (CC 3.1.2.1, "The
//! file-tree manifest").
//!
//! ## The flow (two calls; the tool never needs persist)
//!
//! 1. `POST /v1/builds/draft` with `{project, version, target,
//!    manifest_hash, manifest_size, pipeline_key_id}` (and `family` for a
//!    file tree; see below). The server fills `refs.head` and
//!    `refs.also.stands_on` and answers the draft as `{protected, payload,
//!    sig_structure}`, each hex.
//! 2. The tool recomputes `sig_structure` from `protected` and `payload` and
//!    refuses a draft whose `sig_structure` differs; it never signs bytes it
//!    did not build. It signs with the pipeline's composite key (Ed25519 +
//!    ML-DSA-65, [`ciris_crypto::composite::CompositeSigningKey`], the signature the edition-2 row
//!    reader checks), assembles the tag-18 `COSE_Sign1`, and reads it back
//!    through Verify's own row reader
//!    ([`ciris_verify_core::edition2::build_standing::read_manifest_row`])
//!    under the pipeline's key. It refuses the draft unless the row reads
//!    Valid and names this pipeline, project, version, target, manifest
//!    digest and size. Only then `POST /v1/builds` with `{statement: hex}`.
//! 3. `PUT /v1/builds/{row}/manifest` with the blob's bytes (`{row}` the row
//!    id, lowercase hex).
//! 4. `GET /v1/builds/{project}/{version}?target={target}`: fails unless the
//!    answer says `stands: true` and `blob_held: true`.
//!
//! The server answers 403 with the refusal when the key holds no counted,
//! owner-accepted grant for the project, and 202 `waiting` with `lacks` while
//! the grant is still counted: the tool reports either and exits non-zero (on
//! 202 it still uploads the blob, so the row stands once the count lands).
//!
//! ## What is not settled
//!
//! No server 0.7.0 exists yet. The paths and the members above are the
//! issue's (CIRISVerify#384, 2026-12-08). These were chosen here and are not
//! settled with the server:
//! - `manifest_hash` is sent as 64 lowercase hex digits;
//! - a file-tree draft adds `"family": "provenance:file_manifest"`, and a
//!   build draft keeps the issue's six members exactly;
//! - the `{row}` of the PUT is the row id as 64 lowercase hex digits;
//! - the read-back's members are `stands` and `blob_held`;
//! - a 403 body's `refusal` and a 202 body's `lacks` are reported as given.
//!
//! The tests run the flow against a scripted transport. Nothing here has run
//! against a live server.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use ciris_crypto::composite::{CompositePublicKey, CompositeSigningKey};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::build_standing::{read_manifest_row, ManifestKind, Reading};
use ciris_verify_core::edition2::file_manifest::{self, FileEntry, FileManifest};
use ciris_verify_core::edition2::{identity_ref, sig_structure, thumbprint, Digest32};
use ciris_verify_core::security::build_manifest::{walk_file_tree, ExemptRules};
use sha2::{Digest as _, Sha256};

/// The tool named in a blob's `tool` member: the generator and its version,
/// and nothing about the run.
pub const TOOL: &str = concat!("ciris-build-sign/", env!("CARGO_PKG_VERSION"));

// =============================================================================
// The file-tree manifest blob
// =============================================================================

/// Walk `root` under `rules` (the same walker and rules as `sign --tree`) and
/// build its `ciris-file-manifest/1` blob: one entry per file, its path
/// relative to `root` with `/` separators, its length and its SHA-256. The
/// entries are sorted by the bytes of their paths. Returns the decoded
/// manifest and its deterministic encoding, which [`file_manifest::decode`]
/// reads back to the same value.
///
/// # Errors
///
/// A walk or read failure, a file that changed between the walk and the
/// read, or a blob the codec refuses (a path that is not relative, an empty
/// tree, a blob over 8 MiB).
pub fn emit_file_manifest(
    root: &Path,
    rules: &ExemptRules,
    project: &str,
    version: &str,
    target: &str,
) -> Result<(FileManifest, Vec<u8>)> {
    let walked =
        walk_file_tree(root, rules).map_err(|e| anyhow!("walk {}: {e}", root.display()))?;
    let mut files = Vec::with_capacity(walked.len());
    for (path, walked_hash) in &walked {
        let bytes = std::fs::read(root.join(path))
            .with_context(|| format!("read {path} under the tree"))?;
        let sha256: [u8; 32] = Sha256::digest(&bytes).into();
        if format!("sha256:{}", hex::encode(sha256)) != *walked_hash {
            bail!("{path} changed while the tree was read");
        }
        files.push(FileEntry {
            path: path.clone(),
            size: bytes.len() as u64,
            sha256,
        });
    }
    let m = FileManifest::new(project, version, target, TOOL, files)
        .map_err(|e| anyhow!("file manifest refused: {e}"))?;
    let bytes = file_manifest::encode(&m).map_err(|e| anyhow!("file manifest refused: {e}"))?;
    Ok((m, bytes))
}

// =============================================================================
// Transport
// =============================================================================

/// One HTTP answer: its status and its body as JSON (`Null` when the body is
/// empty, a JSON string when it is not JSON).
#[derive(Debug, Clone, PartialEq)]
pub struct Reply {
    /// The HTTP status.
    pub status: u16,
    /// The body.
    pub body: serde_json::Value,
}

/// The three requests the flow makes, so the flow runs against a live server
/// ([`HttpTransport`]) or a scripted one (tests).
pub trait Transport {
    /// `POST {path}` with a JSON body.
    ///
    /// # Errors
    /// A transport failure (not an HTTP status).
    fn post_json(&self, path: &str, body: &serde_json::Value) -> Result<Reply>;
    /// `PUT {path}` with `application/octet-stream` bytes.
    ///
    /// # Errors
    /// A transport failure.
    fn put_bytes(&self, path: &str, body: &[u8]) -> Result<Reply>;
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
    /// A transport to `base` (a trailing `/` is dropped).
    ///
    /// # Errors
    /// The client cannot be built.
    pub fn new(base: &str, bearer: Option<String>) -> Result<Self> {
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
        let text = resp.text().unwrap_or_default();
        let body = if text.trim().is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_str(&text).unwrap_or(serde_json::Value::String(text))
        };
        Ok(Reply { status, body })
    }
}

impl Transport for HttpTransport {
    fn post_json(&self, path: &str, body: &serde_json::Value) -> Result<Reply> {
        let url = format!("{}{path}", self.base);
        self.send(self.client.post(&url).json(body), &format!("POST {url}"))
    }

    fn put_bytes(&self, path: &str, body: &[u8]) -> Result<Reply> {
        let url = format!("{}{path}", self.base);
        self.send(
            self.client
                .put(&url)
                .header("content-type", "application/octet-stream")
                .body(body.to_vec()),
            &format!("PUT {url}"),
        )
    }

    fn get(&self, path: &str) -> Result<Reply> {
        let url = format!("{}{path}", self.base);
        self.send(self.client.get(&url), &format!("GET {url}"))
    }
}

/// Percent-encode a path segment or query value: every byte outside RFC
/// 3986's unreserved set.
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

// =============================================================================
// The flow
// =============================================================================

/// What one registration is about.
pub struct Edition2Request<'a> {
    /// The family the row is drafted under.
    pub kind: ManifestKind,
    /// The project, as the blob and the grant name it.
    pub project: &'a str,
    /// The version, as the blob names it.
    pub version: &'a str,
    /// The target: the family's `{target}`, as the blob names it.
    pub target: &'a str,
    /// The blob's bytes (`ciris-binary-manifest/1` or `ciris-file-manifest/1`).
    pub blob: &'a [u8],
    /// The pipeline's composite key.
    pub key: &'a CompositeSigningKey,
}

impl Edition2Request<'_> {
    /// The pipeline's identity reference (its key's thumbprint), sent as
    /// `pipeline_key_id` and required as the row's signer.
    #[must_use]
    pub fn pipeline(&self) -> String {
        identity_ref(&thumbprint(self.key.public_key()))
    }

    /// The blob's SHA-256.
    #[must_use]
    pub fn manifest_hash(&self) -> Digest32 {
        Sha256::digest(self.blob).into()
    }

    /// The body of `POST /v1/builds/draft`.
    #[must_use]
    pub fn draft_body(&self) -> serde_json::Value {
        let mut b = serde_json::json!({
            "project": self.project,
            "version": self.version,
            "target": self.target,
            "manifest_hash": hex::encode(self.manifest_hash()),
            "manifest_size": self.blob.len(),
            "pipeline_key_id": self.pipeline(),
        });
        if self.kind == ManifestKind::FileTree {
            b["family"] = serde_json::Value::String(self.kind.attest_family().to_owned());
        }
        b
    }
}

/// A draft as the server answers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Draft {
    /// The protected header's bytes.
    pub protected: Vec<u8>,
    /// The payload's bytes.
    pub payload: Vec<u8>,
    /// The server's `Sig_structure`, compared with the one rebuilt here.
    pub sig_structure: Vec<u8>,
}

impl Draft {
    /// Read `{protected, payload, sig_structure}`, each hex.
    ///
    /// # Errors
    /// A member absent or not hex.
    pub fn from_json(v: &serde_json::Value) -> Result<Self> {
        let h = |k: &str| -> Result<Vec<u8>> {
            let s = v
                .get(k)
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| anyhow!("draft has no {k}"))?;
            hex::decode(s).with_context(|| format!("draft {k} is not hex"))
        };
        Ok(Self {
            protected: h("protected")?,
            payload: h("payload")?,
            sig_structure: h("sig_structure")?,
        })
    }
}

/// Sign a draft and check the statement before it leaves: the server's
/// `sig_structure` must be the one rebuilt from `protected` and `payload`;
/// the signed statement must read Valid through Verify's manifest-row reader
/// under the pipeline's own key, as a row of `req.kind`, signed by the
/// pipeline, naming `req`'s project, version and target and the blob's digest
/// and length. Returns the statement's bytes and its row id.
///
/// # Errors
/// Any check above.
pub fn sign_draft(req: &Edition2Request<'_>, draft: &Draft) -> Result<(Vec<u8>, Digest32)> {
    let ss = sig_structure(&draft.protected, &draft.payload);
    if ss != draft.sig_structure {
        bail!("the draft's sig_structure is not the Sig_structure of its protected header and payload; not signed");
    }
    let sig = req
        .key
        .sign(&ss)
        .map_err(|e| anyhow!("composite sign: {e}"))?;
    let statement = cde::encode(&Value::Tag(
        18,
        Box::new(Value::Array(vec![
            Value::Bytes(draft.protected.clone()),
            Value::Map(Vec::new()),
            Value::Bytes(draft.payload.clone()),
            Value::Bytes(sig),
        ])),
    ));
    let pk: &CompositePublicKey = req.key.public_key();
    let keys: BTreeMap<Digest32, CompositePublicKey> =
        core::iter::once((thumbprint(pk), pk.clone())).collect();
    let row = match read_manifest_row(req.kind, &statement, &keys) {
        Reading::Valid(r) => r,
        other => bail!(
            "the drafted row does not read as a {} row: {}; not posted",
            req.kind.attest_family(),
            other.token()
        ),
    };
    let checks: [(&str, bool); 6] = [
        ("signer", row.pipeline() == req.pipeline()),
        ("project", row.project == req.project),
        ("version", row.version == req.version),
        ("target", row.target == req.target),
        ("manifest_hash", row.manifest_hash == req.manifest_hash()),
        (
            "manifest_size",
            u64::try_from(req.blob.len()).ok() == Some(row.manifest_size),
        ),
    ];
    if let Some((what, _)) = checks.iter().find(|(_, ok)| !ok) {
        bail!("the drafted row's {what} is not this build's; not posted");
    }
    Ok((statement, *row.row_id()))
}

/// What a registration that reached the server ended with.
#[derive(Debug, Clone, PartialEq)]
pub struct Registered {
    /// The row id.
    pub row_id: Digest32,
    /// The read-back's body.
    pub read_back: serde_json::Value,
}

fn ok_status(s: u16) -> bool {
    (200..300).contains(&s)
}

/// Run the flow (module docs) over `t`. Each step is logged to stderr as
/// `[k/4]`.
///
/// # Errors
/// A refused or failed step, a draft that does not check, a 202 (the grant is
/// still counted), or a read-back that does not say the row stands and the
/// blob is held.
pub fn register(t: &dyn Transport, req: &Edition2Request<'_>) -> Result<Registered> {
    // 1. The draft.
    eprintln!(
        "[1/4] POST /v1/builds/draft  ({} {} {} {}, {} bytes)",
        req.kind.attest_family(),
        req.project,
        req.version,
        req.target,
        req.blob.len()
    );
    let r = t.post_json("/v1/builds/draft", &req.draft_body())?;
    if !ok_status(r.status) {
        bail!("POST /v1/builds/draft answered {}: {}", r.status, r.body);
    }
    let draft = Draft::from_json(&r.body)?;

    // 2. Sign, check, post.
    let (statement, row_id) = sign_draft(req, &draft)?;
    let row_hex = hex::encode(row_id);
    eprintln!("[2/4] POST /v1/builds  (row {row_hex})");
    let r = t.post_json(
        "/v1/builds",
        &serde_json::json!({ "statement": hex::encode(&statement) }),
    )?;
    let waiting = match r.status {
        403 => bail!(
            "POST /v1/builds refused: {}",
            r.body.get("refusal").unwrap_or(&r.body)
        ),
        202 => Some(
            r.body
                .get("lacks")
                .cloned()
                .unwrap_or_else(|| r.body.clone()),
        ),
        s if ok_status(s) => None,
        s => bail!("POST /v1/builds answered {s}: {}", r.body),
    };

    // 3. The blob.
    let path = format!("/v1/builds/{row_hex}/manifest");
    eprintln!("[3/4] PUT {path}  ({} bytes)", req.blob.len());
    let r = t.put_bytes(&path, req.blob)?;
    if !ok_status(r.status) {
        bail!("PUT {path} answered {}: {}", r.status, r.body);
    }
    if let Some(lacks) = waiting {
        bail!(
            "POST /v1/builds answered 202 waiting; lacks {lacks}. The blob is uploaded; \
             the row stands once its grant is counted and accepted"
        );
    }

    // 4. Read back.
    let path = format!(
        "/v1/builds/{}/{}?target={}",
        pct(req.project),
        pct(req.version),
        pct(req.target)
    );
    eprintln!("[4/4] GET {path}");
    let r = t.get(&path)?;
    if !ok_status(r.status) {
        bail!("GET {path} answered {}: {}", r.status, r.body);
    }
    let flag = |k: &str| r.body.get(k).and_then(serde_json::Value::as_bool) == Some(true);
    if !flag("stands") || !flag("blob_held") {
        bail!(
            "the read-back does not say the row stands and its blob is held: {}",
            r.body
        );
    }
    Ok(Registered {
        row_id,
        read_back: r.body,
    })
}

/// Load the pipeline's composite key from the two 32-byte seed files `sign`
/// and `register` read (`--mldsa-secret`, `--ed25519-seed`).
///
/// # Errors
/// A file unreadable or not 32 bytes.
pub fn load_key(mldsa_seed: &Path, ed25519_seed: &Path) -> Result<CompositeSigningKey> {
    let seed = |p: &Path, what: &str| -> Result<[u8; 32]> {
        let b = crate::read_key(p)?;
        <[u8; 32]>::try_from(b.as_slice()).map_err(|_| {
            anyhow!(
                "{what} seed at {} is {} bytes, not 32",
                p.display(),
                b.len()
            )
        })
    };
    Ok(CompositeSigningKey::from_seeds(
        &seed(mldsa_seed, "ML-DSA-65")?,
        &seed(ed25519_seed, "Ed25519")?,
    ))
}
