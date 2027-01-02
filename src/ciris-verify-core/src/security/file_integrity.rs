//! Agent file integrity verification (Tripwire-style).
//!
//! Validates that the CIRISAgent's Python files have not been modified
//! since the distribution was built. CIRISRegistry stores SHA-256 hashes
//! of all files per version (starting with 2.0.0). CIRISVerify checks
//! files at runtime against a signed manifest.
//!
//! ## Rules
//!
//! - Any change to a listed file, and any Python file the list leaves out,
//!   fails the check. What follows from that is the caller's.
//! - Exceptions: `.env`, log files (`*.log`), audit files (`*.audit`)
//! - Supports full check (all files) and spot check (random subset)
//!
//! ## Manifest Format
//!
//! JSON file containing:
//! ```json
//! {
//!   "version": "2.0.0",
//!   "generated_at": "2026-02-17T00:00:00Z",
//!   "files": {
//!     "ciris_engine/__init__.py": "sha256hex...",
//!     "ciris_engine/main.py": "sha256hex..."
//!   },
//!   "manifest_hash": "sha256hex of sorted file hashes"
//! }
//! ```

use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Status of a single file check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileCheckStatus {
    /// File hash matches expected.
    Passed,
    /// File hash does not match expected.
    Failed,
    /// File not found on disk.
    Missing,
    /// File exists but could not be read.
    Unreadable,
}

impl std::fmt::Display for FileCheckStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Passed => write!(f, "passed"),
            Self::Failed => write!(f, "failed"),
            Self::Missing => write!(f, "missing"),
            Self::Unreadable => write!(f, "unreadable"),
        }
    }
}

/// Which construction, if any, reproduces a manifest's stored `manifest_hash`
/// (CIRISVerify#224).
///
/// This repository contains **three** different `manifest_hash` constructions
/// — concatenated per-file hashes (here), concatenated per-*function* hashes
/// (`ciris-manifest-tool`), and SHA-256 over serde-JSON bytes
/// (`ciris-build-tool`). A manifest produced by one and checked by another can
/// never match, by construction.
///
/// So the check tries each known construction, and an unreproduced hash is
/// reported as such rather than as tampering. Either way the per-file hashes —
/// the actual integrity control — are still checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ManifestHashCheck {
    /// Reproduced by concatenating the per-file hash strings in sorted order.
    VerifiedConcatenated,
    /// Reproduced as SHA-256 over the serde-JSON bytes of the file map.
    VerifiedJson,
    /// **Not reproduced by any construction this build knows.**
    ///
    /// Deliberately not called "mismatch": with only `files` and
    /// `manifest_hash` in hand, a fourth unknown construction is
    /// *indistinguishable* from tampering, so asserting either would be
    /// manufacturing a verdict from a measurement we cannot make
    /// (`MISSION.md` §1.4 — the same distinction v13.3.0 drew for revocation).
    ///
    /// The per-file hashes are the control that can actually answer the
    /// question, and they are now checked regardless.
    Unrecognized,
}

/// Deserialization default for [`FileIntegrityResult::manifest_hash_check`]
/// on payloads produced before CIRISVerify#224 — those carry no such field,
/// and "we do not know" is the honest value for them.
pub(crate) fn manifest_hash_check_default() -> ManifestHashCheck {
    ManifestHashCheck::Unrecognized
}

/// Result of a file integrity check.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FileIntegrityResult {
    /// Which construction reproduced the stored `manifest_hash`, if any
    /// (CIRISVerify#224). [`ManifestHashCheck::Unrecognized`] is a
    /// measurement, not a tampering verdict — read `per_file_results` for
    /// that.
    #[serde(default = "manifest_hash_check_default")]
    pub manifest_hash_check: ManifestHashCheck,
    /// Whether all checked files passed integrity verification.
    pub integrity_valid: bool,
    /// Total files in manifest.
    pub total_files: usize,
    /// Number of files checked (may be less than total for spot checks).
    pub files_checked: usize,
    /// Number of files that passed.
    pub files_passed: usize,
    /// Number of files that failed (hash mismatch).
    pub files_failed: usize,
    /// Number of files missing from disk.
    pub files_missing: usize,
    /// Number of unexpected files found (not in manifest, not exempt).
    pub files_unexpected: usize,
    /// Opaque failure reason (does not reveal which files failed).
    pub failure_reason: String,
    /// Number of files found on disk (for partial/available checks).
    pub files_found: usize,
    /// Whether this was a partial check (only available files).
    pub partial_check: bool,
    /// Per-file check results (path → status).
    /// Only populated for files that were checked.
    #[serde(default)]
    pub per_file_results: BTreeMap<String, FileCheckStatus>,
    /// List of unexpected files found (not in manifest, not exempt).
    #[serde(default)]
    pub unexpected_files: Vec<String>,
}

/// Agent file manifest loaded from JSON.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FileManifest {
    /// Agent version this manifest corresponds to.
    pub version: String,
    /// ISO 8601 timestamp when manifest was generated.
    pub generated_at: String,
    /// Map of relative file path → SHA-256 hex hash.
    pub files: BTreeMap<String, String>,
    /// SHA-256 of the sorted concatenation of all file hashes (integrity check of the manifest itself).
    pub manifest_hash: String,
}

/// File extensions and patterns exempt from integrity checking.
const EXEMPT_EXTENSIONS: &[&str] = &[
    ".env", ".log", ".audit", ".db", ".sqlite", ".sqlite3", ".pyc", ".pyo",
];

/// Directory names exempt from integrity checking.
const EXEMPT_DIRS: &[&str] = &[
    "__pycache__",
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "data",
    "logs",
    ".pytest_cache",
    ".mypy_cache",
    "dist",
    "build",
    "*.egg-info",
];

/// Whether a directory of this name is left out where the manifest lists
/// nothing in it.
fn is_exempt_directory(name: &str) -> bool {
    EXEMPT_DIRS
        .iter()
        .any(|exempt| match exempt.strip_prefix('*') {
            Some(suffix) => name.ends_with(suffix),
            None => name == *exempt,
        })
}

/// Whether a file of this name is left out of a generated manifest.
fn is_exempt_file(name: &str) -> bool {
    EXEMPT_EXTENSIONS.contains(&name)
        || name
            .rfind('.')
            .is_some_and(|dot| dot > 0 && EXEMPT_EXTENSIONS.contains(&&name[dot..]))
}

/// Where a file a manifest lists stands under `root`, or `None` for a listed
/// path that is empty, absolute or climbs out of the root. The manifest is an
/// input: it may name files of the install and no other.
pub(crate) fn listed_path(root: &Path, listed: &str) -> Option<PathBuf> {
    use std::path::Component;
    let listed = Path::new(listed);
    let mut names = 0usize;
    for component in listed.components() {
        match component {
            Component::Normal(_) => names += 1,
            Component::CurDir => {},
            _ => return None,
        }
    }
    (names > 0).then(|| root.join(listed))
}

/// The SHA-256 of a regular file in lowercase hex. A link is followed, so what
/// is hashed is what a reader of the path gets. Anything that is no regular
/// file is an error and is not opened (opening a pipe would wait for a writer).
pub(crate) fn hash_file(path: &Path) -> std::io::Result<String> {
    if !std::fs::metadata(path)?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let mut hasher = Sha256::new();
    std::io::copy(&mut std::fs::File::open(path)?, &mut hasher)?;
    Ok(hex::encode(hasher.finalize()))
}

/// Whether `actual`, the lowercase hex [`hash_file`] gives, is the digest a
/// manifest entry lists.
///
/// An entry is the 64 hex characters of a SHA-256, bare or after `sha256:`
/// (the form the nodes serve), in either case. Anything else (another
/// algorithm's prefix, another length, a character that is not hex) is the
/// digest of no file. The comparison is constant-time.
fn digest_matches(actual: &str, listed: &str) -> bool {
    let listed = listed.strip_prefix("sha256:").unwrap_or(listed);
    if listed.len() != 64 || !listed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    super::constant_time_eq(actual.as_bytes(), listed.to_ascii_lowercase().as_bytes())
}

/// Verify the manifest's own integrity (manifest_hash field).
/// Which construction reproduces the manifest's stored `manifest_hash`.
///
/// Tries every construction this repository actually produces, rather than
/// one of them — see [`ManifestHashCheck`] for why that matters.
///
/// # Errors
/// A structurally malformed manifest (no files, or an empty hash) returns
/// `None`. That IS a hard failure: it is not a disagreement about algorithms,
/// it is a document that cannot be checked at all.
fn verify_manifest_integrity(manifest: &FileManifest) -> Option<ManifestHashCheck> {
    if manifest.files.is_empty() {
        tracing::error!("manifest integrity: manifest has 0 files");
        return None;
    }
    if manifest.manifest_hash.is_empty() {
        tracing::error!("manifest integrity: manifest_hash is empty");
        return None;
    }

    let stored = manifest
        .manifest_hash
        .strip_prefix("sha256:")
        .unwrap_or(&manifest.manifest_hash);

    // Validate the DIGEST, not just the raw field. `"sha256:"` alone is
    // non-empty and passes the check above; it, a wrong-length value and a
    // non-hex value are not an unknown construction (`Unrecognized`), they are
    // a broken document, and fail hard.
    if stored.len() != 64 || !stored.bytes().all(|b| b.is_ascii_hexdigit()) {
        tracing::error!(
            stored_len = stored.len(),
            "manifest integrity: manifest_hash is not a 64-char hex digest"
        );
        return None;
    }

    // (1) concatenated per-file hash strings, sorted (BTreeMap order).
    let mut hasher = Sha256::new();
    for hash in manifest.files.values() {
        hasher.update(hash.as_bytes());
    }
    if super::constant_time_eq(hex::encode(hasher.finalize()).as_bytes(), stored.as_bytes()) {
        return Some(ManifestHashCheck::VerifiedConcatenated);
    }

    // (2) SHA-256 over the serde-JSON bytes of the `{"files": {...}}` WRAPPER
    // — the exact shape `ciris-build-tool` hashes (`register.rs:601-605`) and
    // the registry returns in `file_manifest_json`.
    //
    // The wrapper is load-bearing: an earlier revision of this fix hashed the
    // bare map, so this branch could never fire on a real manifest and #224
    // would have stayed broken while appearing fixed. The test passed because
    // it hashed the same wrong shape — a fixture agreeing with the code
    // instead of with the producer.
    if let Ok(json) = serde_json::to_vec(&serde_json::json!({ "files": &manifest.files })) {
        if super::constant_time_eq(
            hex::encode(Sha256::digest(&json)).as_bytes(),
            stored.as_bytes(),
        ) {
            return Some(ManifestHashCheck::VerifiedJson);
        }
    }

    // Neither. NOT reported as tampering: a fourth construction is
    // indistinguishable from tampering with the data in hand, and the per-file
    // hashes are what can actually answer the question.
    tracing::warn!(
        stored = %&stored[..std::cmp::min(16, stored.len())],
        files = manifest.files.len(),
        "manifest_hash not reproduced by any known construction — proceeding to \
         the per-file check, which is the control that can detect tampering"
    );
    Some(ManifestHashCheck::Unrecognized)
}

/// Load a manifest from a JSON file.
///
/// # Errors
///
/// Returns error if the file cannot be read or parsed.
pub fn load_manifest(manifest_path: &Path) -> Result<FileManifest, String> {
    let data = std::fs::read_to_string(manifest_path)
        .map_err(|e| format!("Cannot read manifest: {}", e))?;
    let manifest: FileManifest =
        serde_json::from_str(&data).map_err(|e| format!("Cannot parse manifest: {}", e))?;
    Ok(manifest)
}

/// How the listed files compare with the ones under the root.
#[derive(Default)]
struct Comparison {
    passed: usize,
    failed: usize,
    missing: usize,
    per_file: BTreeMap<String, FileCheckStatus>,
}

/// Compare each listed file with the one under `root`. A file that is there
/// and cannot be read, or a listed path that leads out of the root, counts as
/// failed and never as missing.
fn compare_files<'a>(
    listed: impl IntoIterator<Item = (&'a String, &'a String)>,
    root: &Path,
) -> Comparison {
    let mut c = Comparison::default();
    for (path, digest) in listed {
        let read = listed_path(root, path)
            .ok_or_else(|| std::io::Error::other("a listed path outside the root"))
            .and_then(|at| hash_file(&at));
        let status = match read {
            Ok(actual) if digest_matches(&actual, digest) => FileCheckStatus::Passed,
            Ok(_) => FileCheckStatus::Failed,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => FileCheckStatus::Missing,
            Err(_) => FileCheckStatus::Unreadable,
        };
        match status {
            FileCheckStatus::Passed => c.passed += 1,
            FileCheckStatus::Missing => c.missing += 1,
            FileCheckStatus::Failed | FileCheckStatus::Unreadable => c.failed += 1,
        }
        c.per_file.insert(path.clone(), status);
    }
    c
}

/// Whether a listed file that is not there fails the check.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Missing {
    Fails,
    /// The install holds part of the list (mobile). A check that found no
    /// listed file at all still fails: it compared nothing.
    Tolerated,
}

fn conclude(
    manifest_hash_check: ManifestHashCheck,
    total_files: usize,
    c: Comparison,
    unexpected_files: Vec<String>,
    missing: Missing,
) -> FileIntegrityResult {
    let found = c.passed + c.failed;
    let partial_check = missing == Missing::Tolerated;
    let failure_reason = if c.failed > 0 {
        "modified"
    } else if c.missing > 0 && (!partial_check || found == 0) {
        "missing"
    } else if !unexpected_files.is_empty() {
        "unexpected"
    } else {
        ""
    };
    FileIntegrityResult {
        manifest_hash_check,
        integrity_valid: failure_reason.is_empty(),
        total_files,
        files_checked: if partial_check {
            found
        } else {
            found + c.missing
        },
        files_passed: c.passed,
        files_failed: c.failed,
        files_missing: c.missing,
        files_unexpected: unexpected_files.len(),
        failure_reason: failure_reason.to_string(),
        files_found: found,
        partial_check,
        per_file_results: c.per_file,
        unexpected_files,
    }
}

/// The answer for a manifest that cannot be checked at all.
fn malformed(total_files: usize, missing: Missing) -> FileIntegrityResult {
    FileIntegrityResult {
        integrity_valid: false,
        failure_reason: "manifest".to_string(),
        ..conclude(
            ManifestHashCheck::Unrecognized,
            total_files,
            Comparison::default(),
            Vec::new(),
            missing,
        )
    }
}

/// Perform a FULL integrity check of all files in the manifest.
///
/// Checks every file in the manifest against its expected hash (bare hex or
/// `sha256:` followed by hex). Also detects unexpected Python files not in
/// the manifest, under the directories the manifest names (the whole root
/// where it names a file at the root's own level).
///
/// Any failure gives `integrity_valid: false`.
pub fn check_full(manifest: &FileManifest, agent_root: &Path) -> FileIntegrityResult {
    check_tree(manifest, agent_root, Missing::Fails)
}

/// Perform a PARTIAL integrity check of only files that exist on disk.
///
/// This is useful for mobile deployments (e.g., Chaquopy on Android) where
/// files are lazily extracted and not all manifest files exist at runtime.
///
/// - Only checks files that exist on disk
/// - Fails if any existing file has a hash mismatch or cannot be read
/// - Does NOT fail for missing files (reports them as `files_missing`), except
///   where no listed file was found at all
/// - Reports coverage: `files_found` / `total_files`
///
/// Security note: This provides weaker guarantees than `check_full` since
/// missing files could be maliciously removed. Use in conjunction with
/// binary integrity and Play Integrity on mobile platforms.
pub fn check_available(manifest: &FileManifest, agent_root: &Path) -> FileIntegrityResult {
    check_tree(manifest, agent_root, Missing::Tolerated)
}

fn check_tree(manifest: &FileManifest, root: &Path, missing: Missing) -> FileIntegrityResult {
    let total_files = manifest.files.len();
    // An unrecognized manifest_hash construction does not end the check: it is
    // not evidence of tampering, and the per-file check below is the control
    // that can detect it (CIRISVerify#224).
    let Some(manifest_hash_check) = verify_manifest_integrity(manifest) else {
        return malformed(total_files, missing);
    };
    let compared = compare_files(&manifest.files, root);
    let unexpected = unlisted_python_files(root, manifest.files.keys().map(String::as_str));
    let result = conclude(
        manifest_hash_check,
        total_files,
        compared,
        unexpected,
        missing,
    );
    tracing::info!(
        root = %root.display(),
        partial = result.partial_check,
        listed = total_files,
        passed = result.files_passed,
        failed = result.files_failed,
        missing = result.files_missing,
        unexpected = result.files_unexpected,
        valid = result.integrity_valid,
        "file integrity check complete"
    );
    result
}

/// Perform a SPOT CHECK of a random subset of files.
///
/// Checks `count` randomly selected files from the manifest.
/// More efficient for periodic runtime checks. It does not look for
/// unexpected files.
pub fn check_spot(manifest: &FileManifest, agent_root: &Path, count: usize) -> FileIntegrityResult {
    use rand::seq::IteratorRandom;

    let total_files = manifest.files.len();
    let Some(manifest_hash_check) = verify_manifest_integrity(manifest) else {
        return malformed(total_files, Missing::Fails);
    };
    let selected = manifest
        .files
        .iter()
        .choose_multiple(&mut rand::thread_rng(), count);
    conclude(
        manifest_hash_check,
        total_files,
        compare_files(selected, agent_root),
        Vec::new(),
        Missing::Fails,
    )
}

/// The Python files under `root` that the list does not name, as paths
/// relative to it.
///
/// What is walked follows CC 3.1.2.1: no unlisted file may stand "under a
/// directory the list occupies".
///
/// - A list that names a file at the root's own level occupies the root, and
///   the whole root is walked.
/// - Otherwise only the top-level directories the list names are walked, each
///   whole. The root is then not the list's: an install root shared with
///   other packages (a `site-packages` directory) holds their files beside
///   these, and a top-level directory or file the list does not name is not
///   looked at.
///
/// An unlisted file under a directory the list names is unexpected whoever
/// shipped it: a package that installs files its manifest leaves out fails
/// this check on every install.
///
/// A directory named in [`EXEMPT_DIRS`] is left out only where the list names
/// nothing in it. A link is followed only where the list names files through
/// it; any other link to a directory, or to a Python file, is unexpected.
pub(crate) fn unlisted_python_files<'a>(
    root: &Path,
    listed: impl IntoIterator<Item = &'a str>,
) -> Vec<String> {
    let listed = Listed::of(listed);
    let mut unexpected = Vec::new();
    if listed.occupies_root {
        listed.walk(root, "", &mut unexpected);
    } else {
        for top in listed.directories.iter().filter(|d| !d.contains('/')) {
            listed.walk(&root.join(top), top, &mut unexpected);
        }
    }
    unexpected
}

/// The paths a manifest names, and every directory that holds one.
struct Listed {
    files: BTreeSet<String>,
    directories: BTreeSet<String>,
    /// A path names a file at the root's own level, or is none that stands
    /// under it.
    occupies_root: bool,
}

impl Listed {
    fn of<'a>(paths: impl IntoIterator<Item = &'a str>) -> Self {
        let mut listed = Self {
            files: BTreeSet::new(),
            directories: BTreeSet::new(),
            occupies_root: false,
        };
        for path in paths {
            let path = path.replace('\\', "/");
            let path = path.strip_prefix("./").unwrap_or(&path);
            match path.split_once('/') {
                Some((top, rest)) if !top.is_empty() && !rest.is_empty() => {},
                _ => listed.occupies_root = true,
            }
            for (at, _) in path.match_indices('/') {
                listed.directories.insert(path[..at].to_string());
            }
            listed.files.insert(path.to_string());
        }
        listed
    }

    /// Add what `dir` (`relative` to the root) holds and the list does not
    /// name. Only a directory the list names is entered through a link, so the
    /// walk ends whatever the links lead to.
    fn walk(&self, dir: &Path, relative: &str, unexpected: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let path = entry.path();
            let relative = if relative.is_empty() {
                name.to_string()
            } else {
                format!("{relative}/{name}")
            };
            let is_link = kind.is_symlink();
            if kind.is_dir() || (is_link && path.is_dir()) {
                let named = self.directories.contains(&relative);
                if named || !(is_link || is_exempt_directory(&name)) {
                    self.walk(&path, &relative, unexpected);
                } else if is_link && !is_exempt_directory(&name) {
                    unexpected.push(relative);
                }
            } else if name.ends_with(".py") && !self.files.contains(&relative) {
                unexpected.push(relative);
            }
        }
    }
}

/// Generate a manifest for all Python files in a directory.
///
/// Used by the build/install process to create the baseline manifest.
pub fn generate_manifest(agent_root: &Path, version: &str) -> Result<FileManifest, String> {
    let mut files = BTreeMap::new();
    collect_files(agent_root, agent_root, &mut files)?;

    // Compute manifest hash
    let mut hasher = Sha256::new();
    for hash in files.values() {
        hasher.update(hash.as_bytes());
    }
    let manifest_hash = hex::encode(hasher.finalize());

    let generated_at = crate::utc::UtcDateTime::now().to_rfc3339();

    Ok(FileManifest {
        version: version.to_string(),
        generated_at,
        files,
        manifest_hash,
    })
}

/// Recursively collect all non-exempt files and their hashes.
fn collect_files(
    root: &Path,
    dir: &Path,
    files: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    let entries =
        std::fs::read_dir(dir).map_err(|e| format!("Cannot read directory {:?}: {}", dir, e))?;

    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();

        let relative = match path.strip_prefix(root) {
            Ok(r) => r.to_string_lossy().replace('\\', "/"),
            Err(_) => continue,
        };

        if path.is_dir() {
            if !is_exempt_directory(&name) {
                collect_files(root, &path, files)?;
            }
        } else if path.is_file() && !is_exempt_directory(&name) && !is_exempt_file(&name) {
            let hash = hash_file(&path).map_err(|e| format!("Cannot hash {:?}: {}", path, e))?;
            files.insert(relative, hash);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn create_test_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();

        // Create some test Python files
        let engine_dir = dir.path().join("ciris_engine");
        fs::create_dir_all(&engine_dir).unwrap();
        fs::write(engine_dir.join("__init__.py"), b"# init").unwrap();
        fs::write(engine_dir.join("main.py"), b"# main entry").unwrap();
        fs::write(engine_dir.join("engine.py"), b"# engine code").unwrap();

        // Create exempt files
        fs::write(dir.path().join(".env"), b"SECRET=123").unwrap();
        let log_dir = dir.path().join("logs");
        fs::create_dir_all(&log_dir).unwrap();
        fs::write(log_dir.join("agent.log"), b"log data").unwrap();

        // Create __pycache__ (exempt)
        let cache_dir = engine_dir.join("__pycache__");
        fs::create_dir_all(&cache_dir).unwrap();
        fs::write(cache_dir.join("main.cpython-312.pyc"), b"bytecode").unwrap();

        dir
    }

    #[test]
    fn test_generate_manifest() {
        let dir = create_test_dir();
        let manifest = generate_manifest(dir.path(), "2.0.0").unwrap();

        assert_eq!(manifest.version, "2.0.0");
        // Should include Python files but not .env, logs, or __pycache__
        assert!(manifest.files.contains_key("ciris_engine/__init__.py"));
        assert!(manifest.files.contains_key("ciris_engine/main.py"));
        assert!(manifest.files.contains_key("ciris_engine/engine.py"));
        assert!(!manifest.files.contains_key(".env"));
        assert!(!manifest.files.contains_key("logs/agent.log"));

        // Manifest hash should be non-empty
        assert!(!manifest.manifest_hash.is_empty());
    }

    #[test]
    fn test_full_check_passes_unmodified() {
        let dir = create_test_dir();
        let manifest = generate_manifest(dir.path(), "2.0.0").unwrap();
        let result = check_full(&manifest, dir.path());

        assert!(result.integrity_valid);
        assert_eq!(result.files_failed, 0);
        assert_eq!(result.files_missing, 0);
        assert_eq!(result.files_unexpected, 0);
        assert_eq!(result.files_passed, result.files_checked);
    }

    #[test]
    fn test_full_check_detects_modification() {
        let dir = create_test_dir();
        let manifest = generate_manifest(dir.path(), "2.0.0").unwrap();

        // Modify a file
        fs::write(dir.path().join("ciris_engine/main.py"), b"# TAMPERED").unwrap();

        let result = check_full(&manifest, dir.path());

        assert!(!result.integrity_valid);
        assert!(result.files_failed > 0);
        assert_eq!(result.failure_reason, "modified");
    }

    #[test]
    fn test_full_check_detects_deletion() {
        let dir = create_test_dir();
        let manifest = generate_manifest(dir.path(), "2.0.0").unwrap();

        // Delete a file
        fs::remove_file(dir.path().join("ciris_engine/engine.py")).unwrap();

        let result = check_full(&manifest, dir.path());

        assert!(!result.integrity_valid);
        assert!(result.files_missing > 0);
        assert_eq!(result.failure_reason, "missing");
    }

    #[test]
    fn test_full_check_detects_unexpected_py_file() {
        let dir = create_test_dir();
        let manifest = generate_manifest(dir.path(), "2.0.0").unwrap();

        // Add an unexpected Python file
        fs::write(
            dir.path().join("ciris_engine/backdoor.py"),
            b"# malicious code",
        )
        .unwrap();

        let result = check_full(&manifest, dir.path());

        assert!(!result.integrity_valid);
        assert!(result.files_unexpected > 0);
        assert_eq!(result.failure_reason, "unexpected");
    }

    #[test]
    fn test_exempt_files_ignored() {
        let dir = create_test_dir();
        let manifest = generate_manifest(dir.path(), "2.0.0").unwrap();

        // Modify exempt files — should NOT affect integrity
        fs::write(dir.path().join(".env"), b"NEW_SECRET=456").unwrap();
        fs::write(dir.path().join("logs/agent.log"), b"new log data here").unwrap();

        let result = check_full(&manifest, dir.path());
        assert!(result.integrity_valid);
    }

    #[test]
    fn test_spot_check() {
        let dir = create_test_dir();
        let manifest = generate_manifest(dir.path(), "2.0.0").unwrap();

        // Spot check with 2 files
        let result = check_spot(&manifest, dir.path(), 2);

        assert!(result.integrity_valid);
        assert!(result.files_checked <= 2);
        assert_eq!(result.files_failed, 0);
    }

    /// The manifest as a node serves it: every listed digest is `sha256:`
    /// followed by the hex, and the manifest hash is the one over the JSON.
    fn served_manifest(dir: &Path) -> FileManifest {
        let mut manifest = generate_manifest(dir, "2.0.0").unwrap();
        for digest in manifest.files.values_mut() {
            *digest = format!("sha256:{digest}");
        }
        let json = serde_json::to_vec(&serde_json::json!({ "files": &manifest.files })).unwrap();
        manifest.manifest_hash = format!("sha256:{}", hex::encode(Sha256::digest(&json)));
        manifest
    }

    /// A listed digest that carries the `sha256:` prefix is the same digest:
    /// an untouched install passes the full, the spot and the partial check,
    /// and a changed file is still caught.
    #[test]
    fn a_listed_digest_may_carry_the_sha256_prefix() {
        let dir = create_test_dir();
        let manifest = served_manifest(dir.path());
        assert_eq!(
            verify_manifest_integrity(&manifest),
            Some(ManifestHashCheck::VerifiedJson)
        );

        let full = check_full(&manifest, dir.path());
        assert!(full.integrity_valid, "{}", full.failure_reason);
        assert_eq!(full.files_passed, manifest.files.len());
        assert_eq!((full.files_failed, full.files_unexpected), (0, 0));

        let spot = check_spot(&manifest, dir.path(), 2);
        assert!(spot.integrity_valid, "{}", spot.failure_reason);
        assert_eq!(spot.files_failed, 0);

        let available = check_available(&manifest, dir.path());
        assert!(available.integrity_valid, "{}", available.failure_reason);
        assert_eq!(available.files_passed, manifest.files.len());

        fs::write(dir.path().join("ciris_engine/main.py"), b"# TAMPERED").unwrap();
        let full = check_full(&manifest, dir.path());
        assert!(!full.integrity_valid);
        assert_eq!(full.files_failed, 1);
        assert_eq!(full.failure_reason, "modified");
        assert!(!check_available(&manifest, dir.path()).integrity_valid);
    }

    /// What a listed digest may look like, and what matches no file.
    #[test]
    fn a_listed_digest_is_sha256_hex_bare_or_prefixed() {
        let actual = hex::encode(Sha256::digest(b"# init"));
        assert!(digest_matches(&actual, &actual));
        assert!(digest_matches(&actual, &format!("sha256:{actual}")));
        assert!(digest_matches(&actual, &actual.to_ascii_uppercase()));
        assert!(digest_matches(
            &actual,
            &format!("sha256:{}", actual.to_ascii_uppercase())
        ));

        let other = hex::encode(Sha256::digest(b"# other"));
        assert!(!digest_matches(&actual, &other));
        assert!(!digest_matches(&actual, &format!("sha256:{other}")));
        // Another algorithm's name, a second prefix, a cut value, a value
        // that is not hex, and nothing at all.
        assert!(!digest_matches(&actual, &format!("sha512:{actual}")));
        assert!(!digest_matches(&actual, &format!("SHA256:{actual}")));
        assert!(!digest_matches(&actual, &format!("sha256:sha256:{actual}")));
        assert!(!digest_matches(&actual, &actual[..63]));
        assert!(!digest_matches(&actual, &format!("{}g", &actual[..63])));
        assert!(!digest_matches(&actual, "sha256:"));
        assert!(!digest_matches(&actual, ""));
    }

    /// An install root shared with other packages: what stands beside the
    /// directories the list names is not this manifest's to answer for.
    #[test]
    fn a_strangers_package_beside_ours_is_not_unexpected() {
        let dir = create_test_dir();
        let manifest = served_manifest(dir.path());

        let stranger = dir.path().join("other_package");
        fs::create_dir_all(stranger.join("sub")).unwrap();
        fs::write(stranger.join("__init__.py"), b"# theirs").unwrap();
        fs::write(stranger.join("sub/module.py"), b"# theirs").unwrap();
        fs::write(dir.path().join("single_file_module.py"), b"# theirs").unwrap();

        let full = check_full(&manifest, dir.path());
        assert!(full.integrity_valid, "{}", full.failure_reason);
        assert_eq!(full.files_unexpected, 0, "{:?}", full.unexpected_files);
        assert_eq!(full.files_passed, manifest.files.len());

        let available = check_available(&manifest, dir.path());
        assert!(available.integrity_valid, "{}", available.failure_reason);
        assert_eq!(available.files_unexpected, 0);
    }

    /// Under a directory the list names, an unlisted file is unexpected at
    /// any depth, a stranger's package beside it or not.
    #[test]
    fn an_unlisted_file_under_a_named_directory_is_unexpected() {
        let dir = create_test_dir();
        let manifest = served_manifest(dir.path());
        fs::create_dir_all(dir.path().join("other_package")).unwrap();
        fs::write(dir.path().join("other_package/__init__.py"), b"# theirs").unwrap();

        let nested = dir.path().join("ciris_engine/tests");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("test_engine.py"), b"# shipped, not listed").unwrap();

        let full = check_full(&manifest, dir.path());
        assert!(!full.integrity_valid);
        assert_eq!(full.failure_reason, "unexpected");
        assert_eq!(full.unexpected_files, ["ciris_engine/tests/test_engine.py"]);
        assert!(!check_available(&manifest, dir.path()).integrity_valid);
    }

    /// A list that names a file at the root's own level occupies the root:
    /// everything under the root is then walked, as before.
    #[test]
    fn a_list_that_names_a_root_file_walks_the_whole_root() {
        let dir = create_test_dir();
        fs::write(dir.path().join("main.py"), b"# entry").unwrap();
        let manifest = served_manifest(dir.path());
        assert!(manifest.files.contains_key("main.py"));
        assert!(Listed::of(manifest.files.keys().map(String::as_str)).occupies_root);
        assert!(check_full(&manifest, dir.path()).integrity_valid);

        fs::create_dir_all(dir.path().join("other_package")).unwrap();
        fs::write(dir.path().join("other_package/__init__.py"), b"# theirs").unwrap();

        let full = check_full(&manifest, dir.path());
        assert!(!full.integrity_valid);
        assert_eq!(full.unexpected_files, ["other_package/__init__.py"]);
    }

    /// The directories a list names.
    #[test]
    fn the_directories_a_list_names() {
        let named = Listed::of(["a/x.py", "a/b/y.py", "./c/z.py", "d\\w.py"]);
        assert!(!named.occupies_root);
        assert_eq!(
            named.directories.iter().collect::<Vec<_>>(),
            ["a", "a/b", "c", "d"]
        );
        for with_root in [&["a/x.py", "main.py"][..], &["/abs.py"], &["a/"]] {
            assert!(
                Listed::of(with_root.iter().copied()).occupies_root,
                "{with_root:?}"
            );
        }
    }

    /// A directory named `data` is left out where the list names nothing in
    /// it, and looked at where it does.
    #[test]
    fn a_directory_is_exempt_by_name_only_where_the_list_names_nothing_in_it() {
        let dir = create_test_dir();
        let data = dir.path().join("ciris_engine/data");
        fs::create_dir_all(&data).unwrap();
        fs::write(data.join("tables.py"), b"# shipped").unwrap();
        fs::write(data.join("added.py"), b"# added").unwrap();
        let logs = dir.path().join("ciris_engine/logs");
        fs::create_dir_all(&logs).unwrap();
        fs::write(logs.join("run.py"), b"# not looked at").unwrap();

        let mut manifest = served_manifest(dir.path());
        assert!(manifest.files.keys().all(|p| !p.contains("data/")));
        assert!(check_full(&manifest, dir.path()).integrity_valid);

        let digest = hash_file(&data.join("tables.py")).unwrap();
        manifest
            .files
            .insert("ciris_engine/data/tables.py".to_string(), digest);
        let full = check_full(&manifest, dir.path());
        assert!(!full.integrity_valid);
        assert_eq!(full.unexpected_files, ["ciris_engine/data/added.py"]);
    }

    /// An unlisted link to a directory or to a Python file is reported and
    /// not followed; a listed directory may be reached through one.
    #[cfg(unix)]
    #[test]
    fn an_unlisted_link_is_unexpected_and_a_listed_directory_is_followed() {
        use std::os::unix::fs::symlink;
        let dir = create_test_dir();
        let manifest = served_manifest(dir.path());
        let engine = dir.path().join("ciris_engine");

        let elsewhere = tempfile::tempdir().unwrap();
        fs::write(elsewhere.path().join("evil.py"), b"# evil").unwrap();
        symlink(elsewhere.path(), engine.join("plugin")).unwrap();
        symlink(elsewhere.path().join("evil.py"), engine.join("one.py")).unwrap();
        symlink("no/such/file", engine.join("gone.py")).unwrap();
        symlink(".", engine.join("again")).unwrap();
        symlink(elsewhere.path(), engine.join("logs")).unwrap(); // exempt by name
        let mut full = check_full(&manifest, dir.path());
        full.unexpected_files.sort();
        assert!(!full.integrity_valid);
        assert_eq!(
            full.unexpected_files,
            [
                "ciris_engine/again",
                "ciris_engine/gone.py",
                "ciris_engine/one.py",
                "ciris_engine/plugin"
            ]
        );

        // The whole listed directory behind a link: its files are compared,
        // and an added one is found.
        let other = tempfile::tempdir().unwrap();
        let moved = create_test_dir();
        symlink(
            moved.path().join("ciris_engine"),
            other.path().join("ciris_engine"),
        )
        .unwrap();
        assert!(check_full(&manifest, other.path()).integrity_valid);
        fs::write(moved.path().join("ciris_engine/added.py"), b"# added").unwrap();
        let full = check_full(&manifest, other.path());
        assert_eq!(full.unexpected_files, ["ciris_engine/added.py"]);
    }

    /// A listed path may not lead out of the root, and what stands at a listed
    /// path has to be a file that can be read.
    #[test]
    fn a_listed_path_stays_under_the_root_and_names_a_file() {
        let root = Path::new("/srv/agent");
        assert_eq!(
            listed_path(root, "./a/b.py"),
            Some(PathBuf::from("/srv/agent/./a/b.py"))
        );
        for out in ["", ".", "/etc/passwd", "../x.py", "a/../../x.py"] {
            assert_eq!(listed_path(root, out), None, "{out:?}");
        }

        let dir = create_test_dir();
        let outside = dir.path().join("outside.py");
        fs::write(&outside, b"# theirs").unwrap();
        let root = dir.path().join("ciris_engine");
        let mut manifest = generate_manifest(&root, "2.0.0").unwrap();
        manifest
            .files
            .insert("../outside.py".into(), hash_file(&outside).unwrap());
        for result in [
            check_full(&manifest, &root),
            check_available(&manifest, &root),
        ] {
            assert!(!result.integrity_valid);
            assert_eq!(result.failure_reason, "modified");
            assert_eq!(
                result.per_file_results["../outside.py"],
                FileCheckStatus::Unreadable
            );
        }

        // A directory where a listed file should be is no missing file.
        let manifest = generate_manifest(&root, "2.0.0").unwrap();
        fs::remove_file(root.join("main.py")).unwrap();
        fs::create_dir(root.join("main.py")).unwrap();
        let result = check_available(&manifest, &root);
        assert!(!result.integrity_valid);
        assert_eq!(
            result.per_file_results["main.py"],
            FileCheckStatus::Unreadable
        );
    }

    /// A partial check that found none of the listed files compared nothing.
    #[test]
    fn a_partial_check_that_found_no_file_is_no_pass() {
        let dir = create_test_dir();
        let manifest = generate_manifest(dir.path(), "2.0.0").unwrap();
        let empty = tempfile::tempdir().unwrap();
        let result = check_available(&manifest, empty.path());
        assert!(!result.integrity_valid);
        assert_eq!(result.failure_reason, "missing");
        assert_eq!((result.files_found, result.files_checked), (0, 0));
    }

    /// **The #224 scenario itself.** A manifest whose `manifest_hash` was
    /// produced by the OTHER construction now verifies, instead of logging a
    /// tampering-shaped ERROR 14 times in four hours.
    #[test]
    fn the_json_construction_verifies_instead_of_alarming() {
        let dir = create_test_dir();
        let mut manifest = generate_manifest(dir.path(), "2.0.0").unwrap();

        // Restate the hash the way `ciris-build-tool` does: sha256 over the
        // serde-JSON bytes, rather than over concatenated file hashes.
        // Build it exactly as `ciris-build-tool` does — a wrapper, not the
        // bare map. Reproducing the producer is the whole point of the test.
        let json = serde_json::to_vec(&serde_json::json!({ "files": &manifest.files })).unwrap();
        manifest.manifest_hash = format!("sha256:{}", hex::encode(Sha256::digest(&json)));

        assert_eq!(
            verify_manifest_integrity(&manifest),
            Some(ManifestHashCheck::VerifiedJson),
            "the other construction must VERIFY, not read as tampering"
        );
        let result = check_full(&manifest, dir.path());
        assert!(result.integrity_valid);
        assert!(result.files_checked > 0);
    }

    /// **CIRISVerify#224 — a corrupt `manifest_hash` is SURFACED, not conflated
    /// with tampering, and no longer disables the real check.**
    ///
    /// This test asserted the old contract: any unmatched `manifest_hash`
    /// meant `integrity_valid: false` with `files_checked: 0`. That contract
    /// is wrong in both directions.
    ///
    /// It is too strict: three different `manifest_hash` constructions exist
    /// in this repository, so a manifest produced by one and checked by
    /// another never matched — 14 tampering-shaped ERRORs in a 4h window on
    /// `datum`, all benign.
    ///
    /// And it is too weak, which matters more: returning early meant the
    /// PER-FILE hashes were never checked, so the actual integrity control was
    /// silently skipped on every such manifest (the same symptom #176 reports
    /// as "L4 file integrity will be skipped"). A false alarm that also
    /// disabled the real alarm.
    ///
    /// Note what altering `manifest_hash` alone actually achieves: nothing.
    /// The per-file hashes are untouched, so the files are still checked
    /// against the real values — and an attacker who altered those would
    /// simply recompute `manifest_hash` to match, which this check never
    /// caught either. It is a self-consistency checksum, not an
    /// authentication; the manifest's trustworthiness comes from its
    /// signature.
    #[test]
    fn corrupt_manifest_hash_is_reported_without_skipping_the_file_check() {
        let dir = create_test_dir();
        let mut manifest = generate_manifest(dir.path(), "2.0.0").unwrap();
        manifest.manifest_hash = "0".repeat(64);

        let result = check_full(&manifest, dir.path());

        // The corruption is SURFACED …
        assert_eq!(result.manifest_hash_check, ManifestHashCheck::Unrecognized);
        // … and the control that can actually detect tampering RAN.
        assert!(
            result.files_checked > 0,
            "the per-file check must not be skipped — that is the real control"
        );
        assert_eq!(result.files_failed, 0);
    }

    /// The control that matters still fails closed: alter a FILE and the
    /// per-file check catches it, which is the thing `manifest_hash` never
    /// could.
    #[test]
    fn a_tampered_file_is_still_caught() {
        let dir = create_test_dir();
        let manifest = generate_manifest(dir.path(), "2.0.0").unwrap();
        let victim = manifest.files.keys().next().unwrap().clone();
        std::fs::write(dir.path().join(&victim), "# tampered\n").unwrap();

        let result = check_full(&manifest, dir.path());
        assert!(!result.integrity_valid, "a tampered file MUST fail");
        assert!(result.files_failed > 0);
    }

    /// A structurally malformed manifest is still a hard failure — that is not
    /// a disagreement about algorithms, it is a document that cannot be
    /// checked at all.
    #[test]
    fn a_malformed_manifest_still_fails_closed() {
        let dir = create_test_dir();
        let mut manifest = generate_manifest(dir.path(), "2.0.0").unwrap();
        manifest.manifest_hash = String::new();
        let result = check_full(&manifest, dir.path());
        assert!(!result.integrity_valid);
        assert_eq!(result.failure_reason, "manifest");
        assert_eq!(result.files_checked, 0);
    }

    #[test]
    fn what_is_exempt_by_name() {
        for file in [
            ".env",
            "prod.env",
            "agent.log",
            "ciris.db",
            "main.cpython-312.pyc",
        ] {
            assert!(is_exempt_file(file), "{file}");
        }
        for file in ["main.py", "requirements.txt", "env", "logs"] {
            assert!(!is_exempt_file(file), "{file}");
        }
        for dir in ["logs", "data", "__pycache__", "ciris_agent.egg-info"] {
            assert!(is_exempt_directory(dir), "{dir}");
        }
        for dir in ["ciris_engine", "database", "egg-info"] {
            assert!(!is_exempt_directory(dir), "{dir}");
        }
    }

    #[test]
    fn test_verify_manifest_integrity() {
        let dir = create_test_dir();
        let manifest = generate_manifest(dir.path(), "2.0.0").unwrap();
        assert_eq!(
            verify_manifest_integrity(&manifest),
            Some(ManifestHashCheck::VerifiedConcatenated)
        );
    }

    #[test]
    fn test_check_available_passes_with_all_files() {
        let dir = create_test_dir();
        let manifest = generate_manifest(dir.path(), "2.0.0").unwrap();
        let result = check_available(&manifest, dir.path());

        assert!(result.integrity_valid);
        assert!(result.partial_check);
        assert_eq!(result.files_missing, 0);
        assert_eq!(result.files_found, result.total_files);
        assert_eq!(result.files_passed, result.files_checked);
    }

    #[test]
    fn test_check_available_passes_with_missing_files() {
        let dir = create_test_dir();
        let manifest = generate_manifest(dir.path(), "2.0.0").unwrap();

        // Delete a file - this should NOT fail in partial mode
        fs::remove_file(dir.path().join("ciris_engine/engine.py")).unwrap();

        let result = check_available(&manifest, dir.path());

        // Partial check should pass even with missing files
        assert!(result.integrity_valid);
        assert!(result.partial_check);
        assert!(result.files_missing > 0);
        assert!(result.files_found < result.total_files);
        // No failure reason since missing files are tolerated
        assert_eq!(result.failure_reason, "");
    }

    #[test]
    fn test_check_available_fails_with_modified_file() {
        let dir = create_test_dir();
        let manifest = generate_manifest(dir.path(), "2.0.0").unwrap();

        // Modify a file - this SHOULD fail even in partial mode
        fs::write(dir.path().join("ciris_engine/main.py"), b"# TAMPERED").unwrap();

        let result = check_available(&manifest, dir.path());

        assert!(!result.integrity_valid);
        assert!(result.partial_check);
        assert!(result.files_failed > 0);
        assert_eq!(result.failure_reason, "modified");
    }

    #[test]
    fn test_check_available_fails_with_unexpected_file() {
        let dir = create_test_dir();
        let manifest = generate_manifest(dir.path(), "2.0.0").unwrap();

        // Add an unexpected Python file - this SHOULD fail even in partial mode
        fs::write(
            dir.path().join("ciris_engine/backdoor.py"),
            b"# malicious code",
        )
        .unwrap();

        let result = check_available(&manifest, dir.path());

        assert!(!result.integrity_valid);
        assert!(result.partial_check);
        assert!(result.files_unexpected > 0);
        assert_eq!(result.failure_reason, "unexpected");
    }

    #[test]
    fn test_check_available_reports_coverage() {
        let dir = create_test_dir();
        let manifest = generate_manifest(dir.path(), "2.0.0").unwrap();
        let total = manifest.files.len();

        // Delete 2 of 3 files
        fs::remove_file(dir.path().join("ciris_engine/main.py")).unwrap();
        fs::remove_file(dir.path().join("ciris_engine/engine.py")).unwrap();

        let result = check_available(&manifest, dir.path());

        assert!(result.integrity_valid); // Passes with available files
        assert!(result.partial_check);
        assert_eq!(result.files_found, 1); // Only __init__.py remains
        assert_eq!(result.files_missing, total - 1);
        assert_eq!(result.total_files, total);
    }
}
