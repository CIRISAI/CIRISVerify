//! Edition-2 manifest rows for `ciris-build-sign` (CIRISVerify#384): the
//! `ciris-file-manifest/1` blob of a directory tree (CC 3.1.2.1, "The
//! file-tree manifest"), the row payload, the signed `COSE_Sign1` statement,
//! and the check that the statement reads as this build's row before it
//! leaves. None of this depends on a server.
//!
//! The registration with a canonical over HTTP is [`routes`], whose paths
//! and bodies are provisional.
//!
//! ## The row
//!
//! [`row_payload`] writes the payload CC 3.1.2.1 states, as the vendored
//! standing reader reads it:
//! - `author`: the pipeline's identity reference (also the CWT `iss` and
//!   `sub`);
//! - `dimension`: `{family stem}:{target}:v1`;
//! - the descriptor: `build` (build manifest) or `tree` (file tree), each
//!   `{project, version, manifest_hash, manifest_size}`, none on an approval;
//! - `evidence_refs`: the blob's digest;
//! - `cohort_scope`: `federation`;
//! - `refs`: `head` (the bundle in force), `also.stands_on` (the owner's
//!   acceptance of the pipeline's grant), and `also.cites` (the manifest rows
//!   the row composes, CC 3.1.2.1 "Builds that compose", required on an
//!   approval);
//! - `asserted_at`: milliseconds, the caller's.
//!
//! The tool cannot learn `head` or the acceptance on its own: the operator
//! passes both, as row ids.
//!
//! [`mint_statement`] signs the whole statement with the pipeline's composite
//! key, and [`check_statement`] reads it back through Verify's row reader
//! under the pipeline's own key, refusing it unless it names this pipeline,
//! project, version, target and blob. The tool signs nothing a server
//! drafts: it writes every byte it signs. [`assemble_statement`] writes a
//! tag-18 `COSE_Sign1` from its parts.
//!
//! ## Size
//!
//! [`blob_bound`] refuses a blob over [`file_manifest::MAX_BLOB_LEN`] (8 MiB,
//! CC `file_manifest_max_bytes`) and warns over [`REPLICATION_LIMIT`]
//! (1 MiB, the replication limit, CIRISEdge#1070).

pub mod routes;

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use ciris_crypto::composite::{CompositePublicKey, CompositeSigningKey};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::build_standing::{read_manifest_row, ManifestKind, Reading};
use ciris_verify_core::edition2::file_manifest::{self, FileEntry, FileManifest};
use ciris_verify_core::edition2::{
    hash_digest_value, identity_ref, row_ref, sign_row_statement, thumbprint, Digest32,
};
use ciris_verify_core::security::build_manifest::ExemptRules;
use sha2::{Digest as _, Sha256};

/// The tool named in a blob's `tool` member: the generator and its version,
/// and nothing about the run.
pub const TOOL: &str = concat!("ciris-build-sign/", env!("CARGO_PKG_VERSION"));

/// Above this many bytes a blob is warned about: it exceeds the replication
/// limit (1 MiB, CIRISEdge#1070), so peers may not carry it.
pub const REPLICATION_LIMIT: usize = 1 << 20;

/// The `COSE_Sign1` tag.
const TAG_COSE_SIGN1: u64 = 18;

// =============================================================================
// The file-tree manifest blob
// =============================================================================

/// Walk `root` under `rules` and build its `ciris-file-manifest/1` blob: one
/// entry per file, its path relative to `root` with `/` separators, its
/// length and its SHA-256, sorted by the bytes of their paths. Returns the
/// decoded manifest and its deterministic encoding, which
/// [`file_manifest::decode`] reads back to the same value. The size bound is
/// the caller's ([`blob_bound`]).
///
/// The rules mean what they mean for `sign --tree` (include roots, exempt
/// directory names, exempt extensions), but this walk is strict where that
/// one is lenient, since `files` lists the files the build installs (CC
/// 3.1.2.1) and a silent omission or an outside file would make the list
/// wrong. `sign --tree` keeps its own walk, so the manifests of existing
/// releases do not change. Refused, each naming the path:
/// - a symbolic link anywhere in the tree (a link is not a file with bytes
///   of its own: resolve it in the tree, or exempt it by name or
///   extension), or any entry that is neither a file nor a directory;
/// - an include root that is missing, is a symbolic link, or resolves
///   outside `root`;
/// - a `root` that is a symbolic link or not a directory;
/// - a name that is not UTF-8 (it cannot be listed as itself).
///
/// # Errors
///
/// Any refusal above, a walk or read failure, or a blob the codec refuses
/// (an empty tree, a blob over 8 MiB).
pub fn emit_file_manifest(
    root: &Path,
    rules: &ExemptRules,
    project: &str,
    version: &str,
    target: &str,
) -> Result<(FileManifest, Vec<u8>)> {
    let files = walk_tree_strict(root, rules)?;
    let m = FileManifest::new(project, version, target, TOOL, files)
        .map_err(|e| anyhow!("file manifest refused: {e}"))?;
    let bytes = file_manifest::encode(&m).map_err(|e| anyhow!("file manifest refused: {e}"))?;
    Ok((m, bytes))
}

fn walk_tree_strict(root: &Path, rules: &ExemptRules) -> Result<Vec<FileEntry>> {
    let meta = std::fs::symlink_metadata(root)
        .with_context(|| format!("the tree {} cannot be read", root.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        bail!(
            "the tree {} is not a directory (a link is refused)",
            root.display()
        );
    }
    let canon_root = root
        .canonicalize()
        .with_context(|| format!("resolve {}", root.display()))?;
    let starts: Vec<std::path::PathBuf> = if rules.include_roots.is_empty() {
        vec![root.to_path_buf()]
    } else {
        let mut v = Vec::new();
        for inc in &rules.include_roots {
            let p = root.join(inc);
            let m = std::fs::symlink_metadata(&p)
                .map_err(|_| anyhow!("the include root {inc} is not in the tree"))?;
            if m.file_type().is_symlink() {
                bail!("the include root {inc} is a symbolic link; refused");
            }
            let c = p
                .canonicalize()
                .with_context(|| format!("resolve the include root {inc}"))?;
            if !c.starts_with(&canon_root) {
                bail!("the include root {inc} resolves outside the tree; refused");
            }
            v.push(p);
        }
        v
    };
    let mut files: BTreeMap<String, FileEntry> = BTreeMap::new();
    for start in starts {
        visit(&start, root, rules, &mut files)?;
    }
    Ok(files.into_values().collect())
}

fn visit(
    path: &Path,
    root: &Path,
    rules: &ExemptRules,
    out: &mut BTreeMap<String, FileEntry>,
) -> Result<()> {
    // A name that is not UTF-8 cannot be listed as itself: refused, never
    // rewritten (two such names would collapse into one path).
    let rel =
        path.strip_prefix(root)
            .map_err(|_| anyhow!("{} is not under the tree", path.display()))?
            .components()
            .map(|c| {
                c.as_os_str().to_str().map(str::to_owned).ok_or_else(|| {
                    anyhow!("{} has a name that is not UTF-8; refused", path.display())
                })
            })
            .collect::<Result<Vec<_>>>()?
            .join("/");
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let ext_exempt = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| rules.exempt_extensions.iter().any(|x| x == e));
    let ft = std::fs::symlink_metadata(path)
        .with_context(|| format!("read {rel}"))?
        .file_type();
    if ft.is_dir() {
        if path != root && rules.exempt_dirs.contains(&name) {
            return Ok(());
        }
        let mut entries: Vec<std::path::PathBuf> = std::fs::read_dir(path)
            .with_context(|| format!("read the directory {rel}"))?
            .map(|e| e.map(|e| e.path()))
            .collect::<std::io::Result<_>>()
            .with_context(|| format!("read the directory {rel}"))?;
        entries.sort();
        for e in entries {
            visit(&e, root, rules, out)?;
        }
    } else if ft.is_symlink() {
        if ext_exempt || rules.exempt_dirs.contains(&name) {
            return Ok(());
        }
        bail!(
            "{rel} is a symbolic link: the file manifest lists the files the build installs; \
             resolve it in the tree or exempt it"
        );
    } else if ft.is_file() {
        if ext_exempt {
            return Ok(());
        }
        let bytes = std::fs::read(path).with_context(|| format!("read {rel} under the tree"))?;
        out.insert(
            rel.clone(),
            FileEntry {
                path: rel,
                size: bytes.len() as u64,
                sha256: Sha256::digest(&bytes).into(),
            },
        );
    } else {
        bail!("{rel} is neither a file nor a directory; refused");
    }
    Ok(())
}

/// A `ciris-binary-manifest/1` blob given for a build row: it must decode
/// and name `project`, `version` and `target`, the build the row is signed
/// for.
///
/// # Errors
///
/// The blob does not decode, or names another project, version or target.
pub fn check_binary_blob(blob: &[u8], project: &str, version: &str, target: &str) -> Result<()> {
    let m = ciris_verify_core::edition2::build_manifest::decode(blob)
        .map_err(|e| anyhow!("the build manifest does not decode: {e}"))?;
    for (what, says, asked) in [
        ("project", m.project.as_str(), project),
        ("version", m.version.as_str(), version),
        ("target", m.target.as_str(), target),
    ] {
        if says != asked {
            bail!("the build manifest names {what} {says:?}, not {asked:?}; not signed");
        }
    }
    Ok(())
}

/// The size bound on a blob of `len` bytes: refused over
/// [`file_manifest::MAX_BLOB_LEN`] (8 MiB); over [`REPLICATION_LIMIT`]
/// (1 MiB) the warning to print; otherwise `None`.
///
/// # Errors
///
/// A blob over 8 MiB.
pub fn blob_bound(len: usize) -> Result<Option<String>> {
    if len > file_manifest::MAX_BLOB_LEN {
        bail!(
            "the blob is {len} bytes, over the 8 MiB bound ({} bytes); refused",
            file_manifest::MAX_BLOB_LEN
        );
    }
    Ok((len > REPLICATION_LIMIT).then(|| {
        format!(
            "warning: the blob is {len} bytes, over the 1 MiB replication limit \
             ({REPLICATION_LIMIT} bytes, CIRISEdge#1070); peers may not replicate it"
        )
    }))
}

// =============================================================================
// The row
// =============================================================================

/// What one row is about.
#[derive(Clone, Copy)]
pub struct RowRequest<'a> {
    /// The family the row is signed under.
    pub kind: ManifestKind,
    /// The project, as the blob and the grant name it (an approval's comes
    /// from its blob).
    pub project: &'a str,
    /// The version, as the blob names it.
    pub version: &'a str,
    /// The target: the family's `{target}`, as the blob names it.
    pub target: &'a str,
    /// The blob's bytes (`ciris-binary-manifest/1`, or `ciris-file-manifest/1`
    /// for a file tree and an approval).
    pub blob: &'a [u8],
    /// `refs.head`: the bundle in force, a row id.
    pub head: Digest32,
    /// `refs.also.stands_on`: the owner's acceptance of the pipeline's grant.
    pub stands_on: Digest32,
    /// `refs.also.cites`: the manifest rows this row composes (required on
    /// an approval: the build the agent runs on).
    pub cites: &'a [Digest32],
    /// `asserted_at`, POSIX milliseconds.
    pub asserted_at: u64,
}

impl RowRequest<'_> {
    /// The blob's SHA-256.
    #[must_use]
    pub fn manifest_hash(&self) -> Digest32 {
        Sha256::digest(self.blob).into()
    }
}

/// The pipeline's identity reference (its key's thumbprint): the row's
/// `author`, `iss` and `sub`.
#[must_use]
pub fn pipeline_of(key: &CompositeSigningKey) -> String {
    identity_ref(&thumbprint(key.public_key()))
}

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

/// The row's payload (module docs) for `pipeline`.
///
/// # Errors
///
/// An approval that cites no row.
pub fn row_payload(req: &RowRequest<'_>, pipeline: &str) -> Result<Value> {
    let digest = req.manifest_hash();
    let mut also = vec![(t("stands_on"), Value::Array(vec![row_ref(&req.stands_on)]))];
    if !req.cites.is_empty() {
        // A set: each element's deterministic encoding strictly increasing.
        let mut cites: Vec<Value> = req.cites.iter().map(row_ref).collect();
        cites.sort_by_key(cde::encode);
        cites.dedup();
        also.push((t("cites"), Value::Array(cites)));
    } else if req.kind == ManifestKind::Approval {
        bail!("an approval names the manifest row of the build the agent runs on (--cites)");
    }
    let stem = match req.kind {
        ManifestKind::Approval => "agent_files:build",
        k => k.attest_family(),
    };
    let mut p = vec![
        (t("author"), t(pipeline)),
        (t("dimension"), t(&format!("{stem}:{}:v1", req.target))),
        (
            t("evidence_refs"),
            Value::Array(vec![hash_digest_value(&digest)]),
        ),
        (t("cohort_scope"), t("federation")),
        (
            t("refs"),
            Value::Map(vec![
                (t("head"), row_ref(&req.head)),
                (t("also"), Value::Map(also)),
            ]),
        ),
        (t("asserted_at"), Value::Uint(req.asserted_at)),
    ];
    if req.kind != ManifestKind::Approval {
        p.push((
            t(req.kind.descriptor_member()),
            Value::Map(vec![
                (t("project"), t(req.project)),
                (t("version"), t(req.version)),
                (t("manifest_hash"), hash_digest_value(&digest)),
                (t("manifest_size"), Value::Uint(req.blob.len() as u64)),
            ]),
        ));
    }
    Ok(Value::Map(p))
}

/// Sign the row (a `scores` row of `req.kind`'s family, `iss` = `sub` = the
/// pipeline) and check it ([`check_statement`]). Returns the statement and
/// its row id.
///
/// # Errors
///
/// A payload that cannot be written, a signing failure, or a statement that
/// does not check.
pub fn mint_statement(
    key: &CompositeSigningKey,
    req: &RowRequest<'_>,
) -> Result<(Vec<u8>, Digest32)> {
    let pipeline = pipeline_of(key);
    let payload = row_payload(req, &pipeline)?;
    let statement = sign_row_statement(
        key,
        &pipeline,
        &pipeline,
        "scores",
        req.kind.family(),
        &payload,
        Vec::new(),
    )
    .map_err(|e| anyhow!("composite sign: {e}"))?;
    let row_id = check_statement(key, req, &statement)?;
    Ok((statement, row_id))
}

/// The tag-18 `COSE_Sign1` of a protected header, an empty unprotected map,
/// a payload and a signature.
#[must_use]
pub fn assemble_statement(protected: &[u8], payload: &[u8], signature: &[u8]) -> Vec<u8> {
    cde::encode(&Value::Tag(
        TAG_COSE_SIGN1,
        Box::new(Value::Array(vec![
            Value::Bytes(protected.to_vec()),
            Value::Map(Vec::new()),
            Value::Bytes(payload.to_vec()),
            Value::Bytes(signature.to_vec()),
        ])),
    ))
}

/// Read `statement` back through Verify's manifest-row reader under the
/// pipeline's own key, as a row of `req.kind`. It must read Valid, be signed
/// by the pipeline, and name `req`'s target and the blob's digest (in
/// `evidence_refs`); a build or tree row must also name `req`'s project and
/// version and the blob's digest and length in its descriptor, and an
/// approval must cite `req.cites`. Returns the row id.
///
/// # Errors
///
/// Any check above.
pub fn check_statement(
    key: &CompositeSigningKey,
    req: &RowRequest<'_>,
    statement: &[u8],
) -> Result<Digest32> {
    let pk: &CompositePublicKey = key.public_key();
    let keys: BTreeMap<Digest32, CompositePublicKey> =
        core::iter::once((thumbprint(pk), pk.clone())).collect();
    let row = match read_manifest_row(req.kind, statement, &keys) {
        Reading::Valid(r) => r,
        other => bail!(
            "the statement does not read as a {} row: {}; not sent",
            req.kind.family(),
            other.token()
        ),
    };
    let digest = req.manifest_hash();
    let mut checks: Vec<(&str, bool)> = vec![
        ("signer", row.pipeline() == pipeline_of(key)),
        ("target", row.target == req.target),
        ("evidence_refs", row.evidence_refs.contains(&digest)),
    ];
    if req.kind == ManifestKind::Approval {
        checks.push((
            "refs.also.cites",
            req.cites.iter().all(|c| row.cites.contains(c)),
        ));
    } else {
        checks.extend([
            ("project", row.project == req.project),
            ("version", row.version == req.version),
            ("manifest_hash", row.manifest_hash == digest),
            (
                "manifest_size",
                u64::try_from(req.blob.len()).ok() == Some(row.manifest_size),
            ),
        ]);
    }
    if let Some((what, _)) = checks.iter().find(|(_, ok)| !ok) {
        bail!("the statement's {what} is not this build's; not sent");
    }
    Ok(*row.row_id())
}

/// Read a row id given as 64 hex digits (an optional `sha256:` prefix is
/// dropped).
///
/// # Errors
///
/// Not 64 hex digits.
pub fn parse_row_id(s: &str) -> Result<Digest32> {
    let h = s.strip_prefix("sha256:").unwrap_or(s);
    hex::decode(h)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        .ok_or_else(|| anyhow!("{s} is not a row id (64 hex digits)"))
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
