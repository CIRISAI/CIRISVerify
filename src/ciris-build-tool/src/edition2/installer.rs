//! An installer, cut, signed and sent (CC 3.1.2.1 "An installer", CC 3.1.3.4;
//! CIRISVerify#412).
//!
//! [`cut`] reads one file once, piece by piece, and writes what the row names:
//! the `ciris-file-manifest/1` blob that lists exactly that file, and the
//! version 1 chunk manifest of its 512 KiB chunks. [`mint`] writes and signs the
//! `agent_files:installer:{platform}` row over both and reads it back through
//! Verify's own reader and checks. [`sign_draft`] does the same from a
//! canonical's draft and signs only the row it writes itself.
//!
//! ## Sending, [`send`]
//!
//! The first steps are the other rows' ([`super::routes`]): the draft (`kind`
//! `installer`, with `installer_digest` and `supersedes`), the statement, the
//! blob, and the read-back until the row stands. The bytes follow once it does:
//!
//! 1. `PUT /v1/builds/{row_id}/chunks` ([`chunks_path`]): the chunk manifest's
//!    bytes as they were hashed.
//! 2. `GET /v1/builds/{row_id}/chunks`: `{"missing": [sha256, …], "total": n}`.
//!    Asking first is what continues an interrupted upload.
//! 3. `PUT /v1/builds/{row_id}/chunks/{sha256}` ([`chunk_path`]): each missing
//!    chunk, one at a time. A 429 waits for its `Retry-After`. A 502, 503, 504
//!    or a broken connection is tried again. Any other refusal ends the run and
//!    is reported by the name the server gives.
//! 4. The read-back is asked until its entry says `bytes_held`: every chunk is
//!    there and the joined file is the one the blob lists.
//!
//! One row goes to every node: it is signed once, so the nodes hold one row and
//! not one each.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use ciris_crypto::composite::{CompositePublicKey, CompositeSigningKey};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::build_standing::{Reading, AGENT_FILES_FAMILY};
use ciris_verify_core::edition2::chunk_manifest::{Chunk, ChunkManifest, CHUNK_LEN};
use ciris_verify_core::edition2::file_manifest::{self, FileEntry, FileManifest};
use ciris_verify_core::edition2::installer::{
    check_chunk_manifest, check_installer_blob, read_installer_row, INSTALLER_ATTEST_FAMILY,
};
use ciris_verify_core::edition2::{
    hash_digest_value, row_ref, sign_row_statement, thumbprint, Digest32,
};
use sha2::{Digest as _, Sha256};

use super::routes::{self, Reply, ServerSaid, Transport, Wait};
use super::{pipeline_of, sign_draft_with, t, ServerDraft, SignedDraft, TOOL};

/// The `kind` a draft request names for an installer.
pub const KIND: &str = "installer";

/// One installer, read once: what its row names.
#[derive(Debug, Clone)]
pub struct CutInstaller {
    /// Where the file is, for sending its chunks.
    path: PathBuf,
    /// The project, version and platform, and the one file.
    tree: FileManifest,
    /// The tree blob's bytes.
    pub blob: Vec<u8>,
    /// The chunks.
    pub chunks: ChunkManifest,
}

impl CutInstaller {
    /// The blob's SHA-256, the first of the row's two digests.
    #[must_use]
    pub fn manifest_hash(&self) -> Digest32 {
        Sha256::digest(&self.blob).into()
    }

    /// The chunk manifest's SHA-256, the second.
    #[must_use]
    pub fn installer_digest(&self) -> Digest32 {
        self.chunks.digest()
    }

    /// The file as the blob lists it.
    #[must_use]
    pub fn file(&self) -> &FileEntry {
        &self.tree.files[0]
    }
}

/// Read the installer at `path` and write its blob and chunk manifest. The file
/// is listed by its own name.
///
/// # Errors
/// A path that is no regular file (a link is not followed), an empty file, a
/// name that is not UTF-8, a read failure, or a project, version or platform the
/// blob's codec refuses.
pub fn cut(path: &Path, project: &str, version: &str, platform: &str) -> Result<CutInstaller> {
    let shown = path.display();
    let meta = std::fs::symlink_metadata(path).with_context(|| format!("read {shown}"))?;
    if !meta.is_file() {
        bail!("{shown} is not a regular file");
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("{shown}: the file's name is not UTF-8"))?
        .to_owned();
    let mut file = File::open(path).with_context(|| format!("open {shown}"))?;
    let mut whole = Sha256::new();
    let mut chunks = Vec::new();
    let mut buf = vec![0u8; CHUNK_LEN];
    loop {
        let n = read_full(&mut file, &mut buf).with_context(|| format!("read {shown}"))?;
        if n == 0 {
            break;
        }
        whole.update(&buf[..n]);
        chunks.push(Chunk {
            sha256: Sha256::digest(&buf[..n]).into(),
            size: u32::try_from(n)?,
        });
    }
    let chunks = ChunkManifest::new(chunks).map_err(|_| anyhow!("{shown} is empty"))?;
    let tree = FileManifest::new(
        project,
        version,
        platform,
        TOOL,
        vec![FileEntry {
            path: name,
            size: chunks.total_size(),
            sha256: whole.finalize().into(),
        }],
    )
    .map_err(|e| anyhow!("the file list is refused: {}", e.token()))?;
    let blob = file_manifest::encode(&tree)
        .map_err(|e| anyhow!("the file list is refused: {}", e.token()))?;
    Ok(CutInstaller {
        path: path.to_owned(),
        tree,
        blob,
        chunks,
    })
}

/// Fill `buf` as far as the reader has bytes.
fn read_full(r: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {},
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// What one installer row says beside its bytes.
#[derive(Debug, Clone, Copy)]
pub struct InstallerSubject<'a> {
    /// The installer.
    pub installer: &'a CutInstaller,
    /// `refs.also.cites`: the manifest row of each build inside, at least one.
    pub cites: &'a [Digest32],
    /// The earlier installer row of the project and platform, which this one
    /// supersedes. `None` says that there is none; the signer MUST name it where
    /// there is.
    pub supersedes: Option<Digest32>,
}

/// The bundle in force, the acceptance and the instant of a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RowRefs {
    /// `refs.head`.
    pub head: Digest32,
    /// `refs.also.stands_on`.
    pub stands_on: Digest32,
    /// `asserted_at`, POSIX milliseconds.
    pub asserted_at: u64,
}

fn payload(subject: &InstallerSubject<'_>, refs: &RowRefs, pipeline: &str) -> Result<Value> {
    if subject.cites.is_empty() {
        bail!("an installer names the manifest row of each build inside (--cites)");
    }
    let mut cites: Vec<Value> = subject.cites.iter().map(row_ref).collect();
    cites.sort_by_key(cde::encode);
    cites.dedup();
    let mut r = vec![
        (t("head"), row_ref(&refs.head)),
        (
            t("also"),
            Value::Map(vec![
                (t("stands_on"), Value::Array(vec![row_ref(&refs.stands_on)])),
                (t("cites"), Value::Array(cites)),
            ]),
        ),
    ];
    if let Some(earlier) = &subject.supersedes {
        r.push((t("target"), row_ref(earlier)));
    }
    let platform = &subject.installer.tree.target;
    Ok(Value::Map(vec![
        (t("author"), t(pipeline)),
        (
            t("dimension"),
            t(&format!("{INSTALLER_ATTEST_FAMILY}:{platform}:v1")),
        ),
        (
            // A sequence: the blob first.
            t("evidence_refs"),
            Value::Array(vec![
                hash_digest_value(&subject.installer.manifest_hash()),
                hash_digest_value(&subject.installer.installer_digest()),
            ]),
        ),
        (t("cohort_scope"), t("federation")),
        (t("refs"), Value::Map(r)),
        (t("asserted_at"), Value::Uint(refs.asserted_at)),
    ]))
}

/// Write and sign the row, and read it back: through Verify's reader under the
/// pipeline's own key, its blob and its chunk manifest through Verify's checks.
/// Returns the statement and its row id.
///
/// # Errors
/// No cited row, a signing failure, or a statement that is not this installer's
/// row.
pub fn mint(
    key: &CompositeSigningKey,
    subject: &InstallerSubject<'_>,
    refs: &RowRefs,
) -> Result<(Vec<u8>, Digest32)> {
    let pipeline = pipeline_of(key);
    let row_type = if subject.supersedes.is_some() {
        "supersedes"
    } else {
        "scores"
    };
    let statement = sign_row_statement(
        key,
        &pipeline,
        &pipeline,
        row_type,
        AGENT_FILES_FAMILY,
        &payload(subject, refs, &pipeline)?,
        Vec::new(),
    )
    .map_err(|e| anyhow!("composite sign: {e}"))?;

    let pk: &CompositePublicKey = key.public_key();
    let keys: BTreeMap<Digest32, CompositePublicKey> =
        core::iter::once((thumbprint(pk), pk.clone())).collect();
    let row = match read_installer_row(&statement, &keys) {
        Reading::Valid(row) => row,
        other => bail!(
            "the statement does not read as an installer row: {}; not sent",
            other.token()
        ),
    };
    let wanted: BTreeSet<&Digest32> = subject.cites.iter().collect();
    let checks = [
        ("signer", row.pipeline() == pipeline),
        (
            "refs.also.cites",
            row.cites.iter().collect::<BTreeSet<_>>() == wanted,
        ),
        ("refs.target", row.superseding == subject.supersedes),
        ("refs.head", row.head == refs.head),
        ("refs.also.stands_on", row.stands_on == Some(refs.stands_on)),
    ];
    if let Some((what, _)) = checks.iter().find(|(_, ok)| !ok) {
        bail!("the statement's {what} is not this installer's; not sent");
    }
    let file = check_installer_blob(&row, &subject.installer.blob).map_err(|e| {
        anyhow!(
            "the file list is refused against the row: {}; not sent",
            e.token()
        )
    })?;
    check_chunk_manifest(&file, &subject.installer.chunks.encode())
        .map_err(|e| anyhow!("{e}; not sent"))?;
    Ok((statement, *row.row_id()))
}

/// Sign a canonical's draft of the row for `subject`, only if it is byte for
/// byte the row this tool writes ([`super::sign_draft`]'s rule).
///
/// # Errors
/// Any refusal of [`super::sign_draft`] or [`mint`].
pub fn sign_draft(
    key: &CompositeSigningKey,
    subject: &InstallerSubject<'_>,
    draft: &ServerDraft,
    now_ms: u64,
    max_skew_ms: u64,
) -> Result<SignedDraft> {
    sign_draft_with(draft, subject.cites, now_ms, max_skew_ms, |r| {
        mint(
            key,
            subject,
            &RowRefs {
                head: r.head,
                stands_on: r.stands_on,
                asserted_at: r.asserted_at,
            },
        )
    })
}

// =============================================================================
// Sending
// =============================================================================

/// The body of the draft request ([`routes::DRAFT`]) for an installer.
#[must_use]
pub fn draft_body(subject: &InstallerSubject<'_>, pipeline_key_id: &str) -> serde_json::Value {
    let i = subject.installer;
    serde_json::json!({
        "kind": KIND,
        "project": i.tree.project,
        "version": i.tree.version,
        "target": i.tree.target,
        "manifest_hash": hex::encode(i.manifest_hash()),
        "manifest_size": i.blob.len(),
        "installer_digest": hex::encode(i.installer_digest()),
        "supersedes": subject.supersedes.map(hex::encode),
        "pipeline_key_id": pipeline_key_id,
        "cites": subject.cites.iter().map(hex::encode).collect::<Vec<_>>(),
    })
}

/// `PUT` the chunk manifest, `GET` what is missing.
#[must_use]
pub fn chunks_path(row_id: &Digest32) -> String {
    format!("/v1/builds/{}/chunks", hex::encode(row_id))
}

/// `PUT` one chunk.
#[must_use]
pub fn chunk_path(row_id: &Digest32, sha256: &Digest32) -> String {
    format!("{}/{}", chunks_path(row_id), hex::encode(sha256))
}

/// How a send is paced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pace {
    /// How long to wait for a row to stand and for the joined file.
    pub wait: Wait,
    /// How often one request is tried where the connection breaks or the server
    /// answers 502, 503 or 504.
    pub tries: u32,
    /// The pause before the second try. It doubles with each further one.
    pub pause: Duration,
}

impl Default for Pace {
    fn default() -> Self {
        Self {
            wait: Wait::default(),
            tries: 6,
            pause: Duration::from_secs(2),
        }
    }
}

/// The longest `Retry-After` waited for at once.
const LONGEST_RETRY_AFTER: Duration = Duration::from_secs(600);

/// How long, and how many times in a row, one request is put off by 429
/// before the run gives up: a node that only ever answers "later" must not
/// hold the run for good.
const LONGEST_PUT_OFF: Duration = Duration::from_secs(3600);
const MOST_PUT_OFFS: u32 = 120;

/// What one node took.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sent {
    /// The chunks sent in this run.
    pub sent: usize,
    /// The chunks the node held already.
    pub held: usize,
}

/// Send a checked statement, its blob and its bytes to one node (module docs),
/// and wait until the node says that the row stands and the file is whole.
///
/// # Errors
/// A refusal, a node that cannot be reached within `pace`, a row that does not
/// stand, or a file that changed since it was cut. A second run with the same
/// row continues where this one stopped.
pub fn send(
    node: &dyn Transport,
    installer: &CutInstaller,
    statement: &[u8],
    row_id: &Digest32,
    pace: Pace,
) -> Result<Sent> {
    let read_back = routes::read_back(
        &installer.tree.project,
        &installer.tree.version,
        &installer.tree.target,
    );
    routes::register_statement(
        node,
        statement,
        row_id,
        &installer.blob,
        &read_back,
        pace.wait,
    )?;

    let path = chunks_path(row_id);
    eprintln!(
        "[bytes] PUT {path}  ({} chunks, {} bytes)",
        installer.chunks.chunks().len(),
        installer.chunks.total_size()
    );
    let manifest = installer.chunks.encode();
    accepted(
        &patient(pace, &format!("PUT {path}"), || {
            node.put_bytes(&path, &manifest)
        })?,
        &format!("PUT {path}"),
    )?;

    let distinct: BTreeSet<Digest32> = installer.chunks.chunks().iter().map(|c| c.sha256).collect();
    let mut file = File::open(&installer.path)
        .with_context(|| format!("open {}", installer.path.display()))?;
    let mut buf = vec![0u8; CHUNK_LEN];
    let (mut sent, mut held) = (0, None);
    // A node may drop what it was sent (a restart); two further rounds.
    for _ in 0..3 {
        let missing = missing_chunks(node, &path, &distinct, pace)?;
        held.get_or_insert(distinct.len() - missing.len());
        if missing.is_empty() {
            routes::await_entry(node, &read_back, row_id, pace.wait, "bytes_held")?;
            return Ok(Sent {
                sent,
                held: held.unwrap_or(0),
            });
        }
        let mut open = missing;
        let mut offset = 0u64;
        for chunk in installer.chunks.chunks() {
            let at = offset;
            offset += u64::from(chunk.size);
            // Once each, where the file holds the same chunk twice.
            if !open.remove(&chunk.sha256) {
                continue;
            }
            let bytes = &mut buf[..chunk.size as usize];
            file.seek(SeekFrom::Start(at))
                .and_then(|_| file.read_exact(bytes))
                .with_context(|| format!("read {}", installer.path.display()))?;
            if <Digest32>::from(Sha256::digest(&*bytes)) != chunk.sha256 {
                bail!(
                    "{} changed since it was cut and signed",
                    installer.path.display()
                );
            }
            let to = chunk_path(row_id, &chunk.sha256);
            let what = format!("PUT {to}");
            accepted(&patient(pace, &what, || node.put_bytes(&to, bytes))?, &what)?;
            sent += 1;
            if sent % 50 == 0 {
                eprintln!("        {sent} chunks sent");
            }
        }
    }
    bail!("the node still lacks chunks after they were all sent three times")
}

/// The chunks a node lacks, each one of the installer's.
fn missing_chunks(
    node: &dyn Transport,
    path: &str,
    of: &BTreeSet<Digest32>,
    pace: Pace,
) -> Result<BTreeSet<Digest32>> {
    let what = format!("GET {path}");
    let r = patient(pace, &what, || node.get(path))?;
    accepted(&r, &what)?;
    let body = r.json();
    body.get("missing")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| anyhow!("{what} has no missing list: {}", ServerSaid(&body)))?
        .iter()
        .map(|m| {
            m.as_str()
                .and_then(|s| hex::decode(s).ok())
                .and_then(|d| Digest32::try_from(d).ok())
                .filter(|d| of.contains(d))
                .ok_or_else(|| {
                    anyhow!(
                        "{what} asks for a chunk that is not this installer's: {}",
                        ServerSaid(m)
                    )
                })
        })
        .collect()
}

/// Ask again where the answer says "later" or none came.
fn patient(pace: Pace, what: &str, mut ask: impl FnMut() -> Result<Reply>) -> Result<Reply> {
    let mut pause = pace.pause;
    let mut tried = 1;
    let mut put_off = Duration::ZERO;
    let mut put_offs = 0u32;
    loop {
        let why = match ask() {
            // The server's own pace: it is no failure and is not counted as a
            // try, but it is bounded.
            Ok(r) if r.status == 429 => {
                let wait = r
                    .retry_after
                    .map_or(pause, Duration::from_secs)
                    .min(LONGEST_RETRY_AFTER);
                put_offs += 1;
                put_off = put_off.saturating_add(wait);
                if put_offs > MOST_PUT_OFFS || put_off > LONGEST_PUT_OFF {
                    bail!(
                        "{what}: asked to wait {put_offs} times in a row ({} s); gave up; \
                         the same row sent again continues from here",
                        put_off.as_secs()
                    );
                }
                eprintln!("        {what}: asked to wait {} s", wait.as_secs());
                std::thread::sleep(wait);
                continue;
            },
            Ok(r) if matches!(r.status, 502..=504) => anyhow!("{what} answered {}", r.status),
            Ok(r) => return Ok(r),
            Err(e) => e,
        };
        put_off = Duration::ZERO;
        put_offs = 0;
        if tried >= pace.tries {
            return Err(why.context(format!(
                "gave up after {tried} tries; the same row sent again continues from here"
            )));
        }
        eprintln!("        {why:#}; trying again in {} s", pause.as_secs());
        std::thread::sleep(pause);
        tried += 1;
        pause = pause.saturating_mul(2);
    }
}

fn accepted(r: &Reply, what: &str) -> Result<()> {
    if (200..300).contains(&r.status) {
        return Ok(());
    }
    let body = r.json();
    match body.get("refusal").filter(|v| !v.is_null()) {
        Some(name) => bail!("{what} refused ({}): {}", r.status, ServerSaid(name)),
        None => bail!("{what} answered {}: {}", r.status, ServerSaid(&body)),
    }
}
