//! Agent file integrity verification (Tripwire-style).
//!
//! Validates that the CIRISAgent's Python files have not been modified
//! since the distribution was built. CIRISRegistry stores SHA-256 hashes
//! of all files per version (starting with 2.0.0). CIRISVerify checks
//! files at runtime against a signed manifest.
//!
//! ## Rules
//!
//! - ANY file change triggers immediate forced shutdown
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
use std::collections::BTreeMap;
use std::path::Path;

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

/// Check if a file path is exempt from integrity checking.
fn is_exempt(relative_path: &str) -> bool {
    let path = Path::new(relative_path);

    // Check exempt extensions
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        let dot_ext = format!(".{}", ext);
        if EXEMPT_EXTENSIONS.contains(&dot_ext.as_str()) {
            return true;
        }
    }

    // Check if filename itself is exempt (e.g., ".env")
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        if EXEMPT_EXTENSIONS.contains(&name) {
            return true;
        }
    }

    // Check exempt directories
    for component in path.components() {
        if let std::path::Component::Normal(c) = component {
            if let Some(dir_name) = c.to_str() {
                for exempt in EXEMPT_DIRS {
                    if let Some(suffix) = exempt.strip_prefix('*') {
                        // Wildcard suffix match (e.g., "*.egg-info")
                        if dir_name.ends_with(suffix) {
                            return true;
                        }
                    } else if dir_name == *exempt {
                        return true;
                    }
                }
            }
        }
    }

    false
}

/// Compute SHA-256 hash of a file, returning hex string.
fn hash_file(path: &Path) -> std::io::Result<String> {
    let data = std::fs::read(path)?;
    let mut hasher = Sha256::new();
    hasher.update(&data);
    let hash = hasher.finalize();
    Ok(hex::encode(hash))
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

/// Perform a FULL integrity check of all files in the manifest.
///
/// Checks every file in the manifest against its expected hash (bare hex or
/// `sha256:` followed by hex). Also detects unexpected Python files not in
/// the manifest, under the directories the manifest names (the whole root
/// where it names a file at the root's own level).
///
/// Any failure = integrity_valid: false → agent must shut down.
pub fn check_full(manifest: &FileManifest, agent_root: &Path) -> FileIntegrityResult {
    tracing::info!(
        "check_full: starting full check, agent_root={:?}, manifest_files={}",
        agent_root,
        manifest.files.len()
    );

    // First, verify the manifest itself
    // Only a STRUCTURALLY malformed manifest short-circuits now. An
    // unrecognized manifest_hash construction does not: it is not evidence of
    // tampering, and returning early here skipped the per-file check entirely
    // — a false alarm that also disabled the real alarm (CIRISVerify#224).
    let Some(manifest_hash_check) = verify_manifest_integrity(manifest) else {
        tracing::error!("check_full: manifest is malformed (no files, or empty manifest_hash)");
        return FileIntegrityResult {
            manifest_hash_check: ManifestHashCheck::Unrecognized,
            integrity_valid: false,
            total_files: manifest.files.len(),
            files_checked: 0,
            files_passed: 0,
            files_failed: 0,
            files_missing: 0,
            files_unexpected: 0,
            failure_reason: "manifest".to_string(),
            files_found: 0,
            partial_check: false,
            per_file_results: BTreeMap::new(),
            unexpected_files: Vec::new(),
        };
    };
    tracing::info!("check_full: manifest integrity OK");

    let mut files_checked = 0usize;
    let mut files_passed = 0usize;
    let mut files_failed = 0usize;
    let mut files_missing = 0usize;
    let mut per_file_results = BTreeMap::new();

    // Check every file in the manifest
    for (relative_path, expected_hash) in &manifest.files {
        let full_path = agent_root.join(relative_path);
        files_checked += 1;

        match hash_file(&full_path) {
            Ok(actual_hash) => {
                if digest_matches(&actual_hash, expected_hash) {
                    files_passed += 1;
                    per_file_results.insert(relative_path.clone(), FileCheckStatus::Passed);
                } else {
                    files_failed += 1;
                    per_file_results.insert(relative_path.clone(), FileCheckStatus::Failed);
                }
            },
            Err(e) => {
                if e.kind() == std::io::ErrorKind::NotFound {
                    files_missing += 1;
                    per_file_results.insert(relative_path.clone(), FileCheckStatus::Missing);
                } else {
                    files_failed += 1;
                    per_file_results.insert(relative_path.clone(), FileCheckStatus::Unreadable);
                }
            },
        }
    }

    // Scan for unexpected Python files not in the manifest
    let unexpected_files = collect_unexpected_files(agent_root, &manifest.files);
    let files_unexpected = unexpected_files.len();

    let integrity_valid = files_failed == 0 && files_missing == 0 && files_unexpected == 0;

    let failure_reason = if integrity_valid {
        String::new()
    } else if files_failed > 0 {
        "modified".to_string()
    } else if files_missing > 0 {
        "missing".to_string()
    } else {
        "unexpected".to_string()
    };

    FileIntegrityResult {
        manifest_hash_check,
        integrity_valid,
        total_files: manifest.files.len(),
        files_checked,
        files_passed,
        files_failed,
        files_missing,
        files_unexpected,
        failure_reason,
        files_found: files_passed + files_failed, // files that exist on disk
        partial_check: false,
        per_file_results,
        unexpected_files,
    }
}

/// Perform a SPOT CHECK of a random subset of files.
///
/// Checks `count` randomly selected files from the manifest.
/// More efficient for periodic runtime checks.
pub fn check_spot(manifest: &FileManifest, agent_root: &Path, count: usize) -> FileIntegrityResult {
    use rand::seq::SliceRandom;

    // Verify manifest integrity first
    let Some(manifest_hash_check) = verify_manifest_integrity(manifest) else {
        return FileIntegrityResult {
            manifest_hash_check: ManifestHashCheck::Unrecognized,
            integrity_valid: false,
            total_files: manifest.files.len(),
            files_checked: 0,
            files_passed: 0,
            files_failed: 0,
            files_missing: 0,
            files_unexpected: 0,
            failure_reason: "manifest".to_string(),
            files_found: 0,
            partial_check: false,
            per_file_results: BTreeMap::new(),
            unexpected_files: Vec::new(),
        };
    };

    let file_list: Vec<(&String, &String)> = manifest.files.iter().collect();
    let check_count = count.min(file_list.len());

    let mut rng = rand::thread_rng();
    let selected: Vec<_> = file_list.choose_multiple(&mut rng, check_count).collect();

    let mut files_passed = 0usize;
    let mut files_failed = 0usize;
    let mut files_missing = 0usize;
    let mut per_file_results = BTreeMap::new();

    for (relative_path, expected_hash) in &selected {
        let full_path = agent_root.join(relative_path);

        match hash_file(&full_path) {
            Ok(actual_hash) => {
                if digest_matches(&actual_hash, expected_hash) {
                    files_passed += 1;
                    per_file_results.insert((*relative_path).clone(), FileCheckStatus::Passed);
                } else {
                    files_failed += 1;
                    per_file_results.insert((*relative_path).clone(), FileCheckStatus::Failed);
                }
            },
            Err(e) => {
                if e.kind() == std::io::ErrorKind::NotFound {
                    files_missing += 1;
                    per_file_results.insert((*relative_path).clone(), FileCheckStatus::Missing);
                } else {
                    files_failed += 1;
                    per_file_results.insert((*relative_path).clone(), FileCheckStatus::Unreadable);
                }
            },
        }
    }

    let integrity_valid = files_failed == 0 && files_missing == 0;

    let failure_reason = if integrity_valid {
        String::new()
    } else if files_failed > 0 {
        "modified".to_string()
    } else {
        "missing".to_string()
    };

    FileIntegrityResult {
        manifest_hash_check,
        integrity_valid,
        total_files: manifest.files.len(),
        files_checked: check_count,
        files_passed,
        files_failed,
        files_missing,
        files_unexpected: 0, // Spot check doesn't scan for unexpected files
        failure_reason,
        files_found: files_passed + files_failed,
        partial_check: false,
        per_file_results,
        unexpected_files: Vec::new(),
    }
}

/// Perform a PARTIAL integrity check of only files that exist on disk.
///
/// This is useful for mobile deployments (e.g., Chaquopy on Android) where
/// files are lazily extracted and not all manifest files exist at runtime.
///
/// - Only checks files that exist on disk
/// - Fails if any existing file has a hash mismatch
/// - Does NOT fail for missing files (reports them as `files_missing`)
/// - Reports coverage: `files_found` / `total_files`
///
/// Security note: This provides weaker guarantees than `check_full` since
/// missing files could be maliciously removed. Use in conjunction with
/// binary integrity and Play Integrity on mobile platforms.
pub fn check_available(manifest: &FileManifest, agent_root: &Path) -> FileIntegrityResult {
    tracing::info!(
        "check_available: === STARTING PARTIAL FILE CHECK ===\n  \
         agent_root={:?}\n  \
         manifest_files={}\n  \
         manifest_hash='{}'",
        agent_root,
        manifest.files.len(),
        &manifest.manifest_hash
    );

    // Log if agent_root exists and list first few entries
    if !agent_root.exists() {
        tracing::error!(
            "check_available: agent_root does NOT exist: {:?}",
            agent_root
        );
    } else {
        tracing::info!("check_available: agent_root exists: {:?}", agent_root);
        // Try to list first few entries
        if let Ok(entries) = std::fs::read_dir(agent_root) {
            let first_entries: Vec<_> = entries
                .take(5)
                .filter_map(|e| e.ok())
                .map(|e| e.file_name())
                .collect();
            tracing::info!(
                "check_available: agent_root contains (first 5): {:?}",
                first_entries
            );
        }
    }

    // First, verify the manifest itself
    tracing::info!("check_available: verifying manifest integrity...");
    let Some(manifest_hash_check) = verify_manifest_integrity(manifest) else {
        tracing::error!(
            "check_available: manifest is malformed (no files, or empty manifest_hash) — \
             returning files_checked=0"
        );
        return FileIntegrityResult {
            manifest_hash_check: ManifestHashCheck::Unrecognized,
            integrity_valid: false,
            total_files: manifest.files.len(),
            files_checked: 0,
            files_passed: 0,
            files_failed: 0,
            files_missing: 0,
            files_unexpected: 0,
            failure_reason: "manifest".to_string(),
            files_found: 0,
            partial_check: true,
            per_file_results: BTreeMap::new(),
            unexpected_files: Vec::new(),
        };
    };
    tracing::info!("check_available: manifest integrity PASSED, now checking files...");

    let mut files_checked = 0usize;
    let mut files_passed = 0usize;
    let mut files_failed = 0usize;
    let mut files_missing = 0usize;
    let mut files_found = 0usize;
    let mut per_file_results = BTreeMap::new();

    // Log first few paths for debugging
    let mut sample_logged = 0;

    // Check every file in the manifest, but only verify files that exist
    for (relative_path, expected_hash) in &manifest.files {
        let full_path = agent_root.join(relative_path);

        // Log first 3 paths for debugging
        if sample_logged < 3 {
            tracing::info!(
                "check_available: sample path #{}: relative={:?}, full={:?}, exists={}",
                sample_logged + 1,
                relative_path,
                full_path,
                full_path.exists()
            );
            sample_logged += 1;
        }

        // Check if file exists first
        if !full_path.exists() {
            files_missing += 1;
            per_file_results.insert(relative_path.clone(), FileCheckStatus::Missing);
            continue; // Skip missing files in partial check
        }

        files_found += 1;
        files_checked += 1;

        match hash_file(&full_path) {
            Ok(actual_hash) => {
                if digest_matches(&actual_hash, expected_hash) {
                    files_passed += 1;
                    per_file_results.insert(relative_path.clone(), FileCheckStatus::Passed);
                } else {
                    files_failed += 1;
                    per_file_results.insert(relative_path.clone(), FileCheckStatus::Failed);
                    tracing::warn!("check_available: hash mismatch for {:?}", relative_path);
                }
            },
            Err(_) => {
                // File exists but can't be read - treat as failure
                files_failed += 1;
                per_file_results.insert(relative_path.clone(), FileCheckStatus::Unreadable);
            },
        }
    }

    // Scan for unexpected Python files not in the manifest
    let unexpected_files = collect_unexpected_files(agent_root, &manifest.files);
    let files_unexpected = unexpected_files.len();

    // Only fail if files that exist have hash mismatches or there are unexpected files
    // Missing files do NOT cause failure in partial check mode
    let integrity_valid = files_failed == 0 && files_unexpected == 0;

    let failure_reason = if integrity_valid {
        String::new()
    } else if files_failed > 0 {
        "modified".to_string()
    } else {
        "unexpected".to_string()
    };

    tracing::info!(
        "check_available: complete - found={}, missing={}, passed={}, failed={}, unexpected={}, valid={}",
        files_found,
        files_missing,
        files_passed,
        files_failed,
        files_unexpected,
        integrity_valid
    );

    FileIntegrityResult {
        manifest_hash_check,
        integrity_valid,
        total_files: manifest.files.len(),
        files_checked,
        files_passed,
        files_failed,
        files_missing,
        files_unexpected,
        failure_reason,
        files_found,
        partial_check: true,
        per_file_results,
        unexpected_files,
    }
}

/// Collect Python files on disk that are NOT in the manifest and NOT exempt.
/// Returns a Vec of relative file paths.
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
fn collect_unexpected_files(
    agent_root: &Path,
    manifest_files: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut unexpected = Vec::new();
    let Some(top_directories) = listed_top_directories(manifest_files) else {
        walk_python_files(agent_root, agent_root, manifest_files, &mut unexpected);
        return unexpected;
    };
    for top in top_directories {
        let dir = agent_root.join(top);
        // The names a directory holds are skipped by `is_exempt` one level
        // up in a whole-root walk; the same holds for a named top directory.
        if is_exempt(top) || !dir.is_dir() {
            continue;
        }
        walk_python_files(agent_root, &dir, manifest_files, &mut unexpected);
    }
    unexpected
}

/// The top-level directories the manifest's paths name, or `None` where a
/// path names a file at the root's own level (the list then occupies the
/// root itself).
fn listed_top_directories(
    manifest_files: &BTreeMap<String, String>,
) -> Option<std::collections::BTreeSet<&str>> {
    let mut tops = std::collections::BTreeSet::new();
    for path in manifest_files.keys() {
        let path = path.strip_prefix("./").unwrap_or(path);
        let (top, rest) = path.split_once(['/', '\\'])?;
        if top.is_empty() || rest.is_empty() {
            return None;
        }
        tops.insert(top);
    }
    Some(tops)
}

/// Recursively walk directory for .py files not in manifest.
fn walk_python_files(
    root: &Path,
    dir: &Path,
    manifest_files: &BTreeMap<String, String>,
    unexpected: &mut Vec<String>,
) {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };

    for entry in entries.flatten() {
        let path = entry.path();

        // Get relative path
        let relative = match path.strip_prefix(root) {
            Ok(r) => r.to_string_lossy().replace('\\', "/"),
            Err(_) => continue,
        };

        // Skip exempt paths
        if is_exempt(&relative) {
            continue;
        }

        if path.is_dir() {
            walk_python_files(root, &path, manifest_files, unexpected);
        } else if path.is_file() {
            // Check .py files that aren't in manifest
            if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                if ext == "py" && !manifest_files.contains_key(&relative) {
                    unexpected.push(relative);
                }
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

        let relative = match path.strip_prefix(root) {
            Ok(r) => r.to_string_lossy().replace('\\', "/"),
            Err(_) => continue,
        };

        if is_exempt(&relative) {
            continue;
        }

        if path.is_dir() {
            collect_files(root, &path, files)?;
        } else if path.is_file() {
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
        assert!(listed_top_directories(&manifest.files).is_none());
        assert!(check_full(&manifest, dir.path()).integrity_valid);

        fs::create_dir_all(dir.path().join("other_package")).unwrap();
        fs::write(dir.path().join("other_package/__init__.py"), b"# theirs").unwrap();

        let full = check_full(&manifest, dir.path());
        assert!(!full.integrity_valid);
        assert_eq!(full.unexpected_files, ["other_package/__init__.py"]);
    }

    /// The directories a list names.
    #[test]
    fn the_top_directories_a_list_names() {
        let list = |paths: &[&str]| -> BTreeMap<String, String> {
            paths
                .iter()
                .map(|p| ((*p).to_string(), String::new()))
                .collect()
        };
        let named = list(&["a/x.py", "a/b/y.py", "./c/z.py", "d\\w.py"]);
        let tops = listed_top_directories(&named).unwrap();
        assert_eq!(tops.into_iter().collect::<Vec<_>>(), ["a", "c", "d"]);
        assert!(listed_top_directories(&list(&["a/x.py", "main.py"])).is_none());
        assert!(listed_top_directories(&list(&["/abs.py"])).is_none());
        assert!(listed_top_directories(&list(&["a/"])).is_none());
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
    fn test_is_exempt() {
        assert!(is_exempt(".env"));
        assert!(is_exempt("logs/agent.log"));
        assert!(is_exempt("data/ciris.db"));
        assert!(is_exempt("__pycache__/main.cpython-312.pyc"));
        assert!(is_exempt("ciris_engine/__pycache__/foo.pyc"));
        assert!(is_exempt("ciris_agent.egg-info/PKG-INFO"));

        assert!(!is_exempt("ciris_engine/main.py"));
        assert!(!is_exempt("ciris_engine/engine.py"));
        assert!(!is_exempt("requirements.txt"));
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
