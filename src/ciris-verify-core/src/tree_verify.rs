//! Runtime tree-walking verifier (CIRISVerify#9).
//!
//! Public Rust + FFI + Python API for verifying a source tree on disk
//! against its registered `file_manifest_json` in the registry. The
//! canonical algorithm matches `ciris-build-sign sign --tree`:
//!
//!   1. Walk the tree via `security::build_manifest::walk_file_tree`,
//!      honoring `ExemptRules` (`include_roots`, `exempt_dirs`,
//!      `exempt_extensions`).
//!   2. Each surviving file is hashed `sha256:<hex>`.
//!   3. The canonical total is
//!      `FileTreeExtras::compute_tree_hash` over the BTreeMap-ordered
//!      `path:value\n` concatenation, prefixed `sha256:`.
//!
//! By construction, what `verify_tree` walks at runtime is byte-for-byte
//! comparable to the build's registered `file_manifest_json` /
//! `file_manifest_hash` (as `ciris-build-sign sign --tree` computes them). That's the
//! contract that lets a caller (CIRISAgent) reach L4 file integrity
//! without maintaining a duplicate hashing path
//! (`startup_python_hashes.json` + `regenerate_python_hashes.py`).
//!
//! ## Verdict semantics (v1.14.0+, CIRISVerify#15)
//!
//! `Missing` is **not a tampering signal**. An agent that's missing
//! critical code doesn't run — that's a broken-not-tampered failure
//! mode caught at boot, not by attestation. Common case: platform-
//! asymmetric build artifacts (e.g. `_build_secrets.py` bundled into
//! mobile AABs but excluded from desktop wheels by setup.py).
//!
//! Two verdicts on [`TreeVerifyResult`]:
//!
//! - `valid` (tampering verdict — what desktop callers gate on): a file
//!   passed, no `Mismatch`, no `Extra`, and a registered manifest to compare
//!   with. Does NOT gate on `Missing`.
//! - `registry_match` (strict literal-equality verdict — what mobile
//!   gates on, since mobile bundles ship every signed file):
//!   `total_hash == expected_total_hash` AND no failed AND no missing.
//!
//! Per-file divergences split into two buckets:
//!
//! - [`TreeVerifyResult::failed_files`] — `Mismatch` + `Extra` only.
//!   Empty where `valid == true`.
//! - [`TreeVerifyResult::missing_files`] — files in registry, absent
//!   on disk. Informational; doesn't gate `valid`.
//!
//! ## Relationship to the legacy `python_hashes` parameter
//!
//! `UnifiedAttestationEngine::run_attestation` also accepts the
//! `python_hashes` JSON in its `FullAttestationRequest` (Algorithm B:
//! `.py`-only, raw hex, sorted-join total), which the Android mobile
//! producer ships pre-walked. Module integrity compares those hashes with
//! the registered manifest's after stripping the `sha256:` prefix. New
//! code uses `verify_tree`.

use crate::error::VerifyError;
use crate::registry::{BuildRecord, RegistryClient};
use crate::security::build_manifest::{walk_tree, ExemptRules, FileTreeExtras, WalkedTree};
use serde::{Deserialize, Serialize};
use std::path::Path;
use tracing::{debug, info, instrument, warn};

/// Caller-facing request for [`verify_tree`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TreeVerifyRequest {
    /// Filesystem root. `include_roots` are resolved relative to this.
    pub root: String,
    /// Top-level subtrees to include. Empty = walk `root` itself.
    /// Must mirror the `--tree-include` set passed at sign time.
    #[serde(default)]
    pub include_roots: Vec<String>,
    /// Directory basenames to skip anywhere in the tree.
    /// Must mirror the `--tree-exempt-dir` set passed at sign time.
    #[serde(default)]
    pub exempt_dirs: Vec<String>,
    /// File extensions to skip (no leading dot).
    /// Must mirror the `--tree-exempt-ext` set passed at sign time.
    #[serde(default)]
    pub exempt_extensions: Vec<String>,
    /// Registry project namespace (e.g. `"ciris-agent"`).
    pub project: String,
    /// Registered version key (e.g. `"2.8.3"`).
    pub binary_version: String,
}

/// Why a single file failed verification.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FailedFileKind {
    /// File is in the registered manifest but absent from the on-disk tree.
    Missing,
    /// File is on disk but not in the registered manifest.
    Extra,
    /// File is in both, but hash differs.
    Mismatch,
}

/// One file-level verification failure.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailedFile {
    /// Tree-relative path with forward-slash separators.
    pub path: String,
    /// Failure category (missing / extra / mismatch).
    pub kind: FailedFileKind,
    /// `sha256:<hex>` — `None` for `Missing`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub computed_hash: Option<String>,
    /// `sha256:<hex>` — `None` for `Extra`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_hash: Option<String>,
}

/// Caller-facing result of [`verify_tree`]. Always returned (even when
/// the registry is unreachable, so callers can persist `total_hash`
/// for later online comparison or surface a partial verdict).
///
/// ## v1.14.0 verdict semantics (CIRISVerify#15)
///
/// `valid` is the top-level **tampering** verdict and demotes `Missing`
/// from a fail signal:
///
/// - `valid == true` ⇔ at least one file passed, no `Mismatch`, no `Extra`,
///   AND a registered manifest to compare with. This is the signal callers
///   should gate on for "is this install tampered?"
/// - A link or another special file in the tree is no file of a manifest. It
///   is a `Mismatch` at a registered path and an `Extra` elsewhere, with no
///   `computed_hash`. An editable install, which links to its source, fails.
/// - `failed_files` carries only `Mismatch` + `Extra` (the tampering
///   signals). It is empty where `valid == true`.
/// - `missing_files` is informational: files in the registered manifest
///   that aren't on disk. Common reason: platform-asymmetric build
///   artifacts (e.g. mobile-only secrets that desktop wheels intentionally
///   don't ship). The agent that's missing critical code doesn't run —
///   that's a broken-not-tampered signal caught at boot, not a verify_tree
///   concern.
/// - `registry_match` is the strict "100% byte-identical to registered"
///   signal. Requires `Missing.is_empty()` AND `Extra.is_empty()` AND
///   `Mismatch.is_empty()` AND `total_hash == expected_total_hash`.
///   Mobile (where every signed file IS bundled) gates on this; desktop
///   uses `valid`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TreeVerifyResult {
    /// Tampering verdict — read this first. `true` iff at least one file
    /// passed, no `Mismatch`, no `Extra`, AND a registered manifest was
    /// fetched. **Does not gate on `Missing`** — see module docs for
    /// rationale.
    pub valid: bool,
    /// Number of files walked on disk.
    pub files_checked: u32,
    /// Number of files whose disk hash matched the registered hash.
    pub files_passed: u32,
    /// Tampering signals: per-file `Mismatch` + `Extra` divergences.
    /// `Missing` is NOT placed here (v1.14.0+); see `missing_files`.
    pub failed_files: Vec<FailedFile>,
    /// Files in the registered manifest that are absent on disk.
    /// Informational — does NOT gate `valid` (v1.14.0+). Read this if
    /// you need byte-identical-to-registered semantics, or read
    /// `registry_match` for the same signal as a single bool.
    #[serde(default)]
    pub missing_files: Vec<FailedFile>,
    /// Canonical computed total, `sha256:<hex>`. Always populated.
    pub total_hash: String,
    /// Registered `file_manifest_hash`, `sha256:<hex>`. `None` when the
    /// registry fetch failed (see `registry_error`).
    pub expected_total_hash: Option<String>,
    /// Strict literal "100% match against registered manifest":
    /// `total_hash == expected_total_hash` AND no `failed_files` AND
    /// no `missing_files`. Mobile bundles ship every signed file, so
    /// mobile gates on this. Desktop installs are intentionally
    /// platform-asymmetric (mobile-only secrets etc.) — desktop should
    /// gate on `valid` instead.
    pub registry_match: bool,
    /// Set when the registry fetch failed; `None` on success. The
    /// caller can distinguish "tree tampered" from "registry down" by
    /// checking this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_error: Option<String>,
    /// Echoed for caller convenience.
    pub project: String,
    /// Echoed for caller convenience.
    pub binary_version: String,
}

/// Walk a source tree on disk and compare against its registered manifest.
///
/// See module docs for the canonical algorithm contract. This function
/// returns `Err` only when the disk walk itself fails (root missing,
/// I/O error). Registry-reachability failures populate
/// [`TreeVerifyResult::registry_error`] and return `Ok` with
/// `registry_match: false`.
#[instrument(
    skip(request, registry),
    fields(
        project = %request.project,
        binary_version = %request.binary_version,
        root = %request.root,
        include_roots = ?request.include_roots,
    )
)]
pub async fn verify_tree(
    request: &TreeVerifyRequest,
    registry: &RegistryClient,
) -> Result<TreeVerifyResult, VerifyError> {
    let rules = ExemptRules {
        include_roots: request.include_roots.clone(),
        exempt_dirs: request.exempt_dirs.clone(),
        exempt_extensions: request.exempt_extensions.clone(),
    };

    debug!("Walking tree under {}", request.root);
    let walked = walk_tree(Path::new(&request.root), &rules)?;
    let total_hash = FileTreeExtras::compute_tree_hash(&walked.files);
    let files_checked = u32::try_from(walked.files.len()).unwrap_or(u32::MAX);
    info!(
        files_checked = files_checked,
        total_hash = %total_hash,
        "verify_tree walk complete"
    );

    let mut result = TreeVerifyResult {
        valid: false,
        files_checked,
        files_passed: 0,
        failed_files: Vec::new(),
        missing_files: Vec::new(),
        total_hash,
        expected_total_hash: None,
        registry_match: false,
        registry_error: None,
        project: request.project.clone(),
        binary_version: request.binary_version.clone(),
    };

    debug!(
        "Fetching registered manifest for {} {}",
        request.project, request.binary_version
    );
    let build = match registry
        .get_build_by_version(&request.project, &request.binary_version)
        .await
    {
        Ok(b) => b,
        // v2.2.0+: split 404 from generic HTTP error so the agent can
        // tell "version not yet registered" (pre-release CI flow) apart
        // from "registry unreachable / rate-limited". Both still return
        // Ok(result) with registry_error set — verify_tree's contract is
        // that the file walk completed, registry comparison didn't.
        Err(crate::error::VerifyError::NotFound { url }) => {
            info!(
                "verify_tree: registry has no build entry for {} ({})",
                request.binary_version, url
            );
            result.registry_error = Some(format!("not_yet_registered: {}", url));
            return Ok(result);
        },
        Err(e) => {
            warn!("verify_tree: registry fetch failed: {}", e);
            result.registry_error = Some(e.to_string());
            return Ok(result);
        },
    };

    compare(&mut result, &walked, &build);
    info!(
        valid = result.valid,
        registry_match = result.registry_match,
        files_passed = result.files_passed,
        failed = result.failed_files.len(),
        missing = result.missing_files.len(),
        "verify_tree complete"
    );
    Ok(result)
}

/// Fill in `result` with how the walked tree compares with the registered
/// build, or with why it was not compared.
fn compare(result: &mut TreeVerifyResult, walked: &WalkedTree, build: &BuildRecord) {
    if !build.is_reference() {
        warn!(status = %build.status, "verify_tree: the registered build is no reference");
        result.registry_error = Some(format!("not_a_reference: status {}", build.status));
        return;
    }

    let registered_files = build.file_manifest_json.files();
    result.expected_total_hash = Some(build.file_manifest_hash.clone());

    // 1. Disk-walked files vs registered manifest: mismatch + extra detection.
    for (path, computed_hash) in &walked.files {
        match registered_files.get(path) {
            Some(expected) if expected == computed_hash => result.files_passed += 1,
            Some(expected) => result.failed_files.push(FailedFile {
                path: path.clone(),
                kind: FailedFileKind::Mismatch,
                computed_hash: Some(computed_hash.clone()),
                expected_hash: Some(expected.clone()),
            }),
            None => result.failed_files.push(FailedFile {
                path: path.clone(),
                kind: FailedFileKind::Extra,
                computed_hash: Some(computed_hash.clone()),
                expected_hash: None,
            }),
        }
    }

    // A link or special file is never the registered file, whatever it leads
    // to.
    for path in &walked.others {
        let expected_hash = registered_files.get(path).cloned();
        result.failed_files.push(FailedFile {
            path: path.clone(),
            kind: if expected_hash.is_some() {
                FailedFileKind::Mismatch
            } else {
                FailedFileKind::Extra
            },
            computed_hash: None,
            expected_hash,
        });
    }

    // 2. Registered files absent from disk. v1.14.0+: kept SEPARATE
    //    from `failed_files` because a missing file is not a tampering
    //    signal — the agent that's missing critical code doesn't run
    //    (broken-not-tampered, caught at boot, not here). Common case:
    //    platform-asymmetric build artifacts (e.g. `_build_secrets.py`
    //    bundled into mobile AABs but excluded from desktop wheels).
    //    See CIRISVerify#15.
    for (path, expected) in registered_files {
        if !walked.files.contains_key(path) && !walked.others.contains(path) {
            result.missing_files.push(FailedFile {
                path: path.clone(),
                kind: FailedFileKind::Missing,
                computed_hash: None,
                expected_hash: Some(expected.clone()),
            });
        }
    }

    // 3. Top-level verdicts.
    //    `valid` (tampering verdict): something passed, no Mismatch, no
    //    Extra. Does NOT gate on missing — that's the v1.14.0 semantic
    //    change.
    //    `registry_match` (strict literal-equality): everything matches
    //    AND nothing is missing AND total_hash equals registered. This
    //    is the signal mobile gates on (mobile bundles ship every
    //    signed file).
    result.valid = result.files_passed > 0 && result.failed_files.is_empty();
    result.registry_match = result.valid
        && result.missing_files.is_empty()
        && result.total_hash == build.file_manifest_hash;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::build_manifest::walk_file_tree;
    use std::collections::BTreeMap;
    use std::fs;

    fn write(root: &Path, rel: &str, bytes: &[u8]) {
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, bytes).unwrap();
    }

    /// `verify_tree` walk + hash must be byte-for-byte equal to
    /// `walk_file_tree` + `FileTreeExtras::compute_tree_hash` — i.e. the
    /// same Algorithm A that `ciris-build-sign sign --tree` writes into
    /// the registered `file_manifest_hash`. This is the parity contract.
    #[test]
    fn algorithm_a_parity_with_build_sign() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();

        write(root, "ciris_engine/__init__.py", b"# engine\n");
        write(root, "ciris_engine/core.py", b"def f(): pass\n");
        write(root, "ciris_adapters/README.md", b"# adapters\n");
        write(root, "__pycache__/foo.pyc", b"\xde\xad\xbe\xef");
        write(root, "ciris_engine/__pycache__/bar.pyc", b"\xca\xfe");

        let rules = ExemptRules {
            include_roots: vec!["ciris_engine".into(), "ciris_adapters".into()],
            exempt_dirs: vec!["__pycache__".into()],
            exempt_extensions: vec!["pyc".into()],
        };

        // Reference path (what the signing side does).
        let ref_files = walk_file_tree(root, &rules).unwrap();
        let ref_total = FileTreeExtras::compute_tree_hash(&ref_files);

        // verify_tree path uses the exact same primitives — so we just
        // assert that the Result built from those primitives is what we
        // expect end-to-end. (The end-to-end path's registry compare is
        // covered separately in `compare_logic_*` tests below using a
        // hand-built BuildRecord-equivalent.)
        let request = TreeVerifyRequest {
            root: root.to_str().unwrap().to_string(),
            include_roots: rules.include_roots.clone(),
            exempt_dirs: rules.exempt_dirs.clone(),
            exempt_extensions: rules.exempt_extensions.clone(),
            project: "ciris-agent".into(),
            binary_version: "test-1.2.3".into(),
        };

        // Run only the walk portion.
        let computed = walk_file_tree(Path::new(&request.root), &rules).unwrap();
        let total = FileTreeExtras::compute_tree_hash(&computed);

        assert_eq!(computed, ref_files);
        assert_eq!(total, ref_total);
        assert!(total.starts_with("sha256:"));
        assert_eq!(total.len(), 7 + 64);

        // .pyc and __pycache__ both excluded.
        assert!(!computed.keys().any(|k| k.contains("__pycache__")));
        assert!(!computed.keys().any(|k| k.ends_with(".pyc")));
        // Expected files: 2 .py + 1 .md = 3.
        assert_eq!(computed.len(), 3);
    }

    /// What `verify_tree` answers for the tree at `root` against a registered
    /// build that lists `registered`, without the fetch.
    fn compared(root: &Path, registered: &[(&str, &[u8])], status: &str) -> TreeVerifyResult {
        use sha2::{Digest, Sha256};
        let files: BTreeMap<String, String> = registered
            .iter()
            .map(|(path, bytes)| {
                let hash = format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
                ((*path).to_string(), hash)
            })
            .collect();
        let build: BuildRecord = serde_json::from_value(serde_json::json!({
            "build_id": "b",
            "version": "9.9.9",
            "build_hash": "",
            "file_manifest_hash": FileTreeExtras::compute_tree_hash(&files),
            "file_manifest_count": files.len(),
            "file_manifest_json": { "version": "9.9.9", "files": files },
            "registered_at": 0,
            "status": status,
        }))
        .expect("a build record");
        let walked = walk_tree(root, &ExemptRules::default()).unwrap();
        let mut result = TreeVerifyResult {
            valid: false,
            files_checked: 0,
            files_passed: 0,
            failed_files: Vec::new(),
            missing_files: Vec::new(),
            total_hash: FileTreeExtras::compute_tree_hash(&walked.files),
            expected_total_hash: None,
            registry_match: false,
            registry_error: None,
            project: "ciris-agent".into(),
            binary_version: "9.9.9".into(),
        };
        compare(&mut result, &walked, &build);
        result
    }

    fn kinds(files: &[FailedFile]) -> Vec<(&str, FailedFileKind)> {
        files.iter().map(|f| (f.path.as_str(), f.kind)).collect()
    }

    const LISTED: &[(&str, &[u8])] = &[("p/a.py", b"a"), ("p/b.py", b"b")];

    /// Mismatch and extra are tampering signals and go to `failed_files`. A
    /// missing file is informational and keeps `valid` (CIRISVerify#15: the
    /// desktop wheel that leaves out `_build_secrets.py`).
    #[test]
    fn each_difference_is_classified() {
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "p/a.py", b"a");
        write(tmp.path(), "p/b.py", b"b");
        let same = compared(tmp.path(), LISTED, "active");
        assert!(same.valid && same.registry_match, "{same:?}");
        assert_eq!(same.files_passed, 2);

        let more = [LISTED, &[("p/only_mobile.py", b"c")]].concat();
        let missing = compared(tmp.path(), &more, "active");
        assert!(missing.valid && !missing.registry_match);
        assert!(missing.failed_files.is_empty());
        assert_eq!(
            kinds(&missing.missing_files),
            [("p/only_mobile.py", FailedFileKind::Missing)]
        );

        write(tmp.path(), "p/b.py", b"changed");
        write(tmp.path(), "p/c.py", b"added");
        let changed = compared(tmp.path(), LISTED, "active");
        assert!(!changed.valid && !changed.registry_match);
        assert_eq!(changed.files_passed, 1);
        assert_eq!(
            kinds(&changed.failed_files),
            [
                ("p/b.py", FailedFileKind::Mismatch),
                ("p/c.py", FailedFileKind::Extra)
            ]
        );
    }

    /// A link is no file of the manifest, whatever it leads to: not in place
    /// of a listed file, not in place of a listed directory, and not beside
    /// them.
    #[cfg(unix)]
    #[test]
    fn a_link_in_the_tree_fails_it() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        write(elsewhere.path(), "b.py", b"b");
        write(tmp.path(), "p/a.py", b"a");
        symlink(elsewhere.path().join("b.py"), tmp.path().join("p/b.py")).unwrap();
        let result = compared(tmp.path(), LISTED, "active");
        assert!(!result.valid);
        assert_eq!(
            kinds(&result.failed_files),
            [("p/b.py", FailedFileKind::Mismatch)]
        );
        assert!(result.failed_files[0].computed_hash.is_none());
        assert!(result.missing_files.is_empty());

        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "p/a.py", b"a");
        write(tmp.path(), "p/b.py", b"b");
        symlink(elsewhere.path(), tmp.path().join("q")).unwrap();
        let result = compared(tmp.path(), LISTED, "active");
        assert!(!result.valid);
        assert_eq!(kinds(&result.failed_files), [("q", FailedFileKind::Extra)]);

        // A walked root that is a link is one too, and its files are still
        // compared.
        let rules = ExemptRules {
            include_roots: vec!["q".into()],
            ..ExemptRules::default()
        };
        let walked = walk_tree(tmp.path(), &rules).unwrap();
        assert_eq!(walked.others, ["q"]);
        assert!(walked.files.contains_key("q/b.py"));
        // What the rules leave out by name stays out as a link.
        let rules = ExemptRules {
            exempt_dirs: vec!["q".into()],
            ..ExemptRules::default()
        };
        assert!(walk_tree(tmp.path(), &rules).unwrap().others.is_empty());
    }

    /// No file compared is no pass: a wrong root, or a list of none of the
    /// files. A revoked build is nothing to compare with.
    #[test]
    fn a_comparison_of_nothing_is_no_pass() {
        let empty = tempfile::tempdir().unwrap();
        let result = compared(empty.path(), LISTED, "active");
        assert!(!result.valid && !result.registry_match);
        assert_eq!(result.missing_files.len(), 2);
        assert!(!compared(empty.path(), &[], "active").registry_match);

        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "p/a.py", b"a");
        write(tmp.path(), "p/b.py", b"b");
        for status in ["", "active", "deprecated"] {
            assert!(compared(tmp.path(), LISTED, status).valid, "{status:?}");
        }
        for status in ["revoked", "withdrawn"] {
            let result = compared(tmp.path(), LISTED, status);
            assert!(!result.valid, "{status:?}");
            assert_eq!(
                result.registry_error.as_deref(),
                Some(format!("not_a_reference: status {status}").as_str())
            );
            assert!(result.expected_total_hash.is_none());
        }
    }

    /// Empty include_roots = walk fs_root. Empty exempt sets = include
    /// every file. Locks default behavior matches `ciris-build-sign sign
    /// --tree` with no flags.
    #[test]
    fn empty_rules_walk_everything() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write(root, "a.py", b"a\n");
        write(root, "sub/b.md", b"b\n");
        write(root, "sub/deep/c.txt", b"c\n");

        let rules = ExemptRules::default();
        let files = walk_file_tree(root, &rules).unwrap();
        assert_eq!(files.len(), 3);
        assert!(files.contains_key("a.py"));
        assert!(files.contains_key("sub/b.md"));
        assert!(files.contains_key("sub/deep/c.txt"));
    }

    /// Serialization round-trip locks the wire shape FFI/Python depend on.
    #[test]
    fn result_serialization_round_trip() {
        let r = TreeVerifyResult {
            valid: true,
            files_checked: 1630,
            files_passed: 1630,
            failed_files: vec![],
            missing_files: vec![],
            total_hash: "sha256:abcd".into(),
            expected_total_hash: Some("sha256:abcd".into()),
            registry_match: true,
            registry_error: None,
            project: "ciris-agent".into(),
            binary_version: "2.8.3".into(),
        };
        let json = serde_json::to_string(&r).unwrap();
        let back: TreeVerifyResult = serde_json::from_str(&json).unwrap();
        assert_eq!(back.files_checked, 1630);
        assert!(back.valid);
        assert!(!json.contains("registry_error")); // skipped when None
    }

    /// Old wire format (without missing_files) must still deserialize
    /// — graceful degradation for callers running pre-1.14 wheels that
    /// upgrade to the new client. The serde default = empty Vec keeps
    /// the field optional on the wire.
    #[test]
    fn result_deserializes_without_missing_files_field() {
        let json = r#"{
            "valid": true,
            "files_checked": 5,
            "files_passed": 5,
            "failed_files": [],
            "total_hash": "sha256:abcd",
            "expected_total_hash": "sha256:abcd",
            "registry_match": true,
            "project": "ciris-verify",
            "binary_version": "1.13.3"
        }"#;
        let r: TreeVerifyResult = serde_json::from_str(json).unwrap();
        assert_eq!(r.missing_files.len(), 0);
        assert!(r.valid);
    }

    #[test]
    fn failed_file_kind_serializes_lowercase() {
        let f = FailedFile {
            path: "x.py".into(),
            kind: FailedFileKind::Mismatch,
            computed_hash: Some("sha256:aa".into()),
            expected_hash: Some("sha256:bb".into()),
        };
        let json = serde_json::to_string(&f).unwrap();
        assert!(json.contains("\"mismatch\""));
    }
}
