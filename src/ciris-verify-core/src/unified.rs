//! Unified attestation engine.
//!
//! Provides a single entry point for running all verification checks:
//! - Self-verification (binary hash + function integrity) - Level 1
//! - Key attestation (hardware/Portal key verification)
//! - File integrity (full + spot checks against registry manifest)
//! - Trust-root validation (GenesisBundle from the trust-root hosts, CC 5.3.4)
//! - Audit trail integrity (hash chain + signatures)

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use tracing::{debug, error, info, instrument, warn};

use crate::audit::{AuditEntry, AuditVerificationResult, AuditVerifier};
use crate::config::VerifyConfig;
use crate::error::VerifyError;
use crate::registry::{
    compute_self_hash, current_target, BinaryManifest, BuildRecord, ResilientRegistryClient,
    FALLBACK_REGISTRY_URLS,
};
use crate::security::file_integrity::{self, FileIntegrityResult};
use crate::security::function_integrity::{self, FunctionManifest};
use crate::validation::{TrustRootValidator, ValidationResult};

// =============================================================================
// MANIFEST CACHE — survives across FFI calls so intermittent network failures
// during periodic refresh don't cause L1/L2/L4 to fail and shut down the agent.
// =============================================================================

/// Manifests kept from an earlier fetch of this process.
struct ManifestCache {
    binary: Option<Kept<BinaryManifest>>,
    function: Option<Kept<FunctionManifest>>,
    build: Option<Kept<BuildRecord>>,
    /// Baseline integrity snapshot from first successful attestation.
    /// Used to detect degradation: if a check was passing and now fails,
    /// something was tampered with (not a network issue).
    baseline: Option<IntegrityBaseline>,
}

/// Snapshot of integrity check results from first successful attestation.
#[derive(Debug, Clone)]
struct IntegrityBaseline {
    binary_valid: bool,
    functions_valid: bool,
    file_integrity_valid: bool,
    python_integrity_valid: bool,
}

/// An answer of an earlier fetch, and what was asked for.
struct Kept<T> {
    of: String,
    answer: T,
}

/// What this run compares with: what it fetched or, where no host answered,
/// the copy an earlier run kept of the same thing.
///
/// A host that answers "there is none" ends the copy: a build that was
/// withdrawn is no reference, however often it was one before.
fn fetched_or_kept<T: Clone>(
    fetched: Result<T, RegistryManifests>,
    slot: &mut Option<Kept<T>>,
    what: &str,
    of: String,
) -> Option<T> {
    match fetched {
        Ok(answer) => {
            *slot = Some(Kept {
                of,
                answer: answer.clone(),
            });
            Some(answer)
        },
        Err(RegistryManifests::NotPublished) => {
            if slot.take_if(|kept| kept.of == of).is_some() {
                warn!("VERIFY: {what} of {of} is no longer published; the kept copy is dropped");
            }
            None
        },
        Err(_) => match slot {
            Some(kept) if kept.of == of => {
                warn!("VERIFY: no host answered; using the kept {what} of {of}");
                Some(kept.answer.clone())
            },
            _ => {
                warn!("VERIFY: no host answered, and no {what} of {of} is kept");
                None
            },
        },
    }
}

/// Global manifest cache (populated on first successful fetch, used as fallback).
fn manifest_cache() -> &'static RwLock<ManifestCache> {
    static CACHE: OnceLock<RwLock<ManifestCache>> = OnceLock::new();
    CACHE.get_or_init(|| {
        RwLock::new(ManifestCache {
            binary: None,
            function: None,
            build: None,
            baseline: None,
        })
    })
}

/// Request for full attestation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FullAttestationRequest {
    /// Challenge nonce for attestation (>= 32 bytes).
    pub challenge: Vec<u8>,
    /// Agent version to verify against registry.
    #[serde(default)]
    pub agent_version: Option<String>,
    /// Agent root directory for file integrity checks.
    #[serde(default)]
    pub agent_root: Option<String>,
    /// Number of files for spot check (0 = skip spot check).
    #[serde(default)]
    pub spot_check_count: usize,
    /// Audit entries for verification (JSON array).
    #[serde(default)]
    pub audit_entries: Option<Vec<AuditEntry>>,
    /// Expected Portal key ID for audit signature verification.
    #[serde(default)]
    pub portal_key_id: Option<String>,
    /// Not read: the engine fetches as if it were `false`. To bound the
    /// network part of a call, give `network_timeout_ms`.
    #[serde(default)]
    pub skip_registry: bool,
    /// Skip file integrity checks.
    #[serde(default)]
    pub skip_file_integrity: bool,
    /// Skip audit trail verification.
    #[serde(default)]
    pub skip_audit: bool,
    /// Ed25519 key fingerprint for registry verification (SHA-256 hex, 64 chars).
    /// If provided, verifies the key against CIRISRegistry.
    #[serde(default)]
    pub key_fingerprint: Option<String>,
    /// Use partial file integrity check (only verify files that exist on disk).
    /// Useful for mobile deployments where files are lazily extracted.
    #[serde(default)]
    pub partial_file_check: bool,
    /// Python module hashes for Android/mobile code integrity verification.
    /// If provided, verifies Python modules against expected hashes.
    #[serde(default)]
    pub python_hashes: Option<PythonModuleHashes>,
    /// Expected Python total hash (SHA-256 hex) from a trusted source.
    /// If provided along with python_hashes, verifies total_hash matches.
    #[serde(default)]
    pub expected_python_hash: Option<String>,
    /// CIRIS primitive project under which the agent's build is registered.
    ///
    /// Independent of the engine's own configured project — the engine
    /// (typically `"ciris-verify"`) reads its own L1/L2 manifests under
    /// `engine.config.project`, and reads the agent's L4 build record
    /// under `agent_project`. v1.12.0 split (closes #10).
    ///
    /// Defaults to `"ciris-agent"` when None for backward compatibility
    /// with pre-v1.12.0 callers.
    #[serde(default)]
    pub agent_project: Option<String>,
    /// The build manifest of the module verify runs in and its row's
    /// standing, as the host holds them. Level 1 is decided from it and from
    /// no registry record. Absent: what the process was given
    /// ([`crate::running_build::set_host_build`]), if anything.
    #[serde(default)]
    pub host_build: Option<crate::running_build::HostBuild>,
    /// The most the call waits on the network, in milliseconds: the
    /// reachability probe and every fetch together. A fetch with no answer
    /// by then is read as one that failed and a trust-root host as one that
    /// did not answer, so a bundle that host would have served is not seen
    /// in this call; the local checks then run on what is held. Absent:
    /// each fetch runs to its own limit.
    #[serde(default)]
    pub network_timeout_ms: Option<u64>,
}

/// Result of full attestation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FullAttestationResult {
    /// Overall attestation valid.
    pub valid: bool,
    /// Attestation level (0-5 scale).
    pub level: u8,
    /// Whether level calculation is pending async checks (Play Integrity / App Attest).
    /// When true, the level may increase once platform-required checks complete.
    #[serde(default)]
    pub level_pending: bool,
    /// Self-verification result (Level 1: binary + function integrity).
    pub self_verification: Option<SelfVerificationResult>,
    /// Key attestation proof.
    pub key_attestation: Option<KeyAttestationResult>,
    /// Registry key verification status (if key_fingerprint was provided in request).
    /// One of: "active", "rotated", "revoked", "not_found", "not_checked", "error:..."
    #[serde(default)]
    pub registry_key_status: String,
    /// Device attestation result (L2: Play Integrity / App Attest).
    #[serde(default)]
    pub device_attestation: Option<DeviceAttestationCheckResult>,
    /// File integrity check results (legacy - use module_integrity instead).
    pub file_integrity: Option<IntegrityCheckResult>,
    /// Python module integrity check results (legacy - use module_integrity instead).
    pub python_integrity: Option<PythonIntegrityResult>,
    /// Unified module integrity (cross-validates disk, agent, and registry hashes).
    #[serde(default)]
    pub module_integrity: Option<ModuleIntegrityResult>,
    /// Source validation results.
    pub sources: SourceCheckResult,
    /// Audit trail verification result.
    pub audit_trail: Option<AuditVerificationResult>,
    /// Total checks passed.
    pub checks_passed: u32,
    /// Total checks run.
    pub checks_total: u32,
    /// Detailed diagnostics.
    pub diagnostics: String,
    /// Errors encountered.
    pub errors: Vec<String>,
    /// Verification timestamp.
    pub timestamp: i64,
}

/// What the registry hosts said in this run about the manifests of the running
/// verify version, which Level 1 is read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryManifests {
    /// Both manifests came.
    Found,
    /// A host answered, and at least one of the manifests is not published.
    NotPublished,
    /// No host gave a manifest or said that there is none: no network, a
    /// fault of the hosts, or no answer in the time the run had.
    NoAnswer,
}

impl RegistryManifests {
    /// The word for a fetch that brought no manifest.
    fn without(error: Option<&VerifyError>) -> Self {
        match error {
            Some(VerifyError::NotFound { .. }) => Self::NotPublished,
            _ => Self::NoAnswer,
        }
    }

    /// The word for the two fetches together.
    fn of<B, F>(binary: &Result<B, Self>, function: &Result<F, Self>) -> Self {
        match (binary.as_ref().err(), function.as_ref().err()) {
            (None, None) => Self::Found,
            (Some(Self::NotPublished), _) | (_, Some(Self::NotPublished)) => Self::NotPublished,
            _ => Self::NoAnswer,
        }
    }
}

/// Self-verification result (Level 1).
///
/// Recursive check: CIRISVerify verifies its own integrity before
/// verifying anything else ("who watches the watchmen").
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SelfVerificationResult {
    /// Binary hash matches registry manifest.
    pub binary_valid: bool,
    /// Function integrity matches registry manifest.
    pub functions_valid: bool,
    /// Combined validity.
    pub valid: bool,
    /// Binary version being verified.
    pub binary_version: String,
    /// Target triple.
    pub target: String,
    /// Computed binary hash (SHA-256).
    pub binary_hash: String,
    /// Expected binary hash from registry.
    pub expected_hash: Option<String>,
    /// Number of functions verified.
    pub functions_checked: usize,
    /// Number of functions passed.
    pub functions_passed: usize,
    /// Whether a registry manifest was read, also one kept from an earlier run.
    /// `false` says nothing of the network: [`Self::registry_manifests`] tells
    /// "not published" from "no answer".
    pub registry_reachable: bool,
    /// What the registry hosts said in this run. `None` where they were not
    /// asked (the host gave its manifest) and in payloads before 27.5.0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_manifests: Option<RegistryManifests>,
    /// Error message if failed. When verify runs embedded in a host binary
    /// that the registry has no manifest for, exactly
    /// [`EMBEDDED_NO_MANIFEST`].
    pub error: Option<String>,
    /// The file verify's code runs from, found by address
    /// (`registry::self_module_path`): the standalone library, the
    /// `ciris-verify` executable, or a host binary that folds verify in.
    /// `None` when it could not be located. Absent in payloads before 23.4.1.
    #[serde(default)]
    pub module_path: Option<String>,
    /// `module_path` is not one of verify's own artifacts
    /// (`registry::is_embedded_in_host`): verify is statically folded into a
    /// host binary (CIRISVerify#210, CIRISServer#232). `false` when
    /// `module_path` is `None`. A measurement, not a pass: `binary_valid` /
    /// `functions_valid` are unchanged by it.
    #[serde(default)]
    pub embedded_in_host: bool,
    /// The host's build manifest against the running module, where the host
    /// gave one: `binary_valid` and `functions_valid` are then read from it
    /// and from no registry record, and `binary_version` stays verify's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_build: Option<crate::running_build::HostBuildReading>,
}

/// Read the host's build manifest against the running module, off the async
/// workers: it hashes the module's whole file.
async fn read_host_build(build: crate::running_build::HostBuild) -> SelfVerificationResult {
    match tokio::task::spawn_blocking(move || build.read()).await {
        Ok(reading) => SelfVerificationResult::from_host_build(reading),
        Err(e) => {
            error!("host_build: the comparison did not finish: {e}");
            SelfVerificationResult {
                binary_version: env!("CARGO_PKG_VERSION").to_string(),
                target: current_target().to_string(),
                error: Some("host_build: the comparison did not finish".to_string()),
                ..SelfVerificationResult::default()
            }
        },
    }
}

impl SelfVerificationResult {
    /// Level 1 as the host's own build manifest gives it.
    fn from_host_build(reading: crate::running_build::HostBuildReading) -> Self {
        let (binary_valid, functions_valid) = (reading.binary_valid(), reading.functions_valid());
        let running = reading.running.as_ref();
        let count = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
        Self {
            binary_valid,
            functions_valid,
            valid: binary_valid && functions_valid,
            binary_version: env!("CARGO_PKG_VERSION").to_string(),
            target: current_target().to_string(),
            binary_hash: running
                .and_then(|r| r.measured_hash.clone())
                .unwrap_or_default(),
            expected_hash: running.map(|r| r.expected_hash.clone()),
            functions_checked: running.and_then(|r| r.functions_listed).map_or(0, count),
            functions_passed: running.map_or(0, |r| count(r.functions_matched)),
            registry_reachable: false,
            registry_manifests: None,
            error: reading.error(),
            module_path: running.and_then(|r| r.module_path.clone()),
            embedded_in_host: running.and_then(|r| r.embedded_in_host).unwrap_or(false),
            host_build: Some(reading),
        }
    }
}

/// [`SelfVerificationResult::error`] when verify is embedded in a host binary
/// and the registry, which answered, has no manifest for that binary. Not a
/// pass (`binary_valid` / `functions_valid` stay `false`), and not reported
/// as a failure of verify's own artifact either.
pub const EMBEDDED_NO_MANIFEST: &str = "embedded_in_host: no manifest for host binary";

/// Key attestation result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyAttestationResult {
    /// Key type (portal or ephemeral).
    pub key_type: String,
    /// Hardware type, as the `HardwareType` **Debug** name (`TpmFirmware`,
    /// `AndroidKeystore`, …). Retained verbatim: it is on the FFI/wheel
    /// attestation response and consumers match it.
    pub hardware_type: String,
    /// The CC registry `hardware_custody:{platform}` token for the same
    /// hardware — `tpm_firmware`, `android_keystore`, … (CIRISVerify#296).
    ///
    /// Carried as its own field rather than re-derived from
    /// [`Self::hardware_type`], because `hardware_type` is a **`Debug` name**
    /// and lowercasing it yields `tpmfirmware` — which the registry refuses.
    /// Parsing a display string back into a wire token is exactly the kind of
    /// re-derivation that produced the bug; the producer has the enum, so it
    /// states the token.
    ///
    /// `None` on a result built by something that did not supply it: the custody
    /// dimension is then **omitted** rather than guessed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_platform: Option<String>,
    /// Has valid signature over challenge.
    pub has_valid_signature: bool,
    /// Binary version.
    pub binary_version: String,
    /// Running in VM.
    pub running_in_vm: bool,
    /// Classical signature (hex).
    #[serde(default)]
    pub classical_signature: String,
    /// PQC signature available.
    pub pqc_available: bool,
    /// Whether the key is hardware-backed (Android Keystore AES wrapper, Secure Enclave, TPM).
    #[serde(default)]
    pub hardware_backed: bool,
    /// Whether the signing boundary is below the hardware-backed baseline
    /// because **no hardware secure element is present** — i.e. software-only
    /// fallback (CIRISVerify#60, v5.0.0+).
    ///
    /// This is **distinct from and orthogonal to** `hardware_trust_degraded`
    /// (in `HardwareInfo`), which is the *forced/involuntary* case —
    /// hardware was expected and is compromised (vulnerable SoC / CVE
    /// auto-downgrade / rooted / emulator). The two never both apply to the
    /// same condition:
    /// - hardware present but CVE-degraded → `hardware_trust_degraded=true,
    ///   boundary_degraded=false`
    /// - no hardware at all (community / software mode) →
    ///   `boundary_degraded=true, hardware_trust_degraded=false`
    ///
    /// Verify authors this determination (it is the only component that
    /// knows hardware-absent vs hardware-present-but-failed); the consumer
    /// surfaces it and MUST NOT re-derive it from `!hardware_backed` (a
    /// lossy proxy that conflates the two cases). Informational severity.
    #[serde(default)]
    pub boundary_degraded: bool,
    /// Where the key is kept, for people to read: "TPM", "HW-AES-256-GCM
    /// (Android Keystore)", "Secure Enclave", "Keychain", "Software" (a plain
    /// file), "Software (memory only)" or "None". A sealed key that does not
    /// open now adds ", does not open". Never what the platform could do:
    /// that is [`Self::hardware_type`].
    #[serde(default)]
    pub storage_mode: String,
    /// Ed25519 public key fingerprint (SHA-256 hex, 64 chars).
    #[serde(default)]
    pub ed25519_fingerprint: String,
    /// ML-DSA-65 public key fingerprint (SHA-256 hex, 64 chars) if available.
    #[serde(default)]
    pub mldsa_fingerprint: Option<String>,
    /// Registry key verification status.
    /// One of: "active", "rotated", "revoked", "not_found", "not_checked", "error:..."
    #[serde(default)]
    pub registry_key_status: String,
    /// Platform OS (e.g., "macos", "ios", "android", "linux", "windows").
    #[serde(default)]
    pub platform_os: String,
}

/// Device attestation result (L2: Play Integrity on Android, App Attest on iOS).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceAttestationCheckResult {
    /// Platform that was checked ("android" or "ios").
    pub platform: String,
    /// Whether the device attestation passed.
    pub verified: bool,
    /// Summary of the verification result.
    #[serde(default)]
    pub summary: String,
    /// Error message if verification failed.
    #[serde(default)]
    pub error: Option<String>,
}

/// File integrity check result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrityCheckResult {
    /// Full check result (if run).
    pub full: Option<FileCheckSummary>,
    /// Spot check result (if run).
    pub spot: Option<FileCheckSummary>,
    /// Registry reachable.
    pub registry_reachable: bool,
    /// Manifest version from registry.
    pub manifest_version: Option<String>,
}

/// Python module hashes from Android/mobile agent.
///
/// Generated at startup by hashing all Python modules (ciris_engine, etc.).
/// Used for code integrity verification on mobile where Python is embedded in APK.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PythonModuleHashes {
    /// Total hash of all module hashes concatenated (SHA-256 hex).
    pub total_hash: String,
    /// Individual module hashes (module_name -> SHA-256 hex).
    #[serde(default)]
    pub module_hashes: std::collections::BTreeMap<String, String>,
    /// Number of modules hashed.
    pub module_count: usize,
    /// Agent version that generated these hashes.
    #[serde(default)]
    pub agent_version: String,
    /// Timestamp when hashes were computed (Unix seconds).
    #[serde(default)]
    pub computed_at: i64,
}

/// Result of Python module integrity verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PythonIntegrityResult {
    /// Overall integrity valid.
    pub valid: bool,
    /// Total modules checked.
    pub modules_checked: usize,
    /// Modules that passed verification.
    pub modules_passed: usize,
    /// Modules that failed verification.
    pub modules_failed: usize,
    /// Whether the total_hash matched (quick verification).
    pub total_hash_valid: bool,
    /// Expected total hash from manifest (if available).
    #[serde(default)]
    pub expected_total_hash: Option<String>,
    /// Actual total hash from agent.
    pub actual_total_hash: String,
    /// Verification mode: `individual_modules` (compared with the registered
    /// build), `total_hash_only` (compared with the caller's expected total) or
    /// `record_only` (nothing to compare with: not checked, so not `valid`).
    pub verification_mode: String,
    /// List of modules that failed verification (path → reason).
    #[serde(default)]
    pub failed_modules: BTreeMap<String, String>,
    /// List of modules missing from manifest (in agent but not expected).
    #[serde(default)]
    pub unexpected_modules: Vec<String>,
    /// List of modules missing from agent (expected but not provided).
    #[serde(default)]
    pub missing_modules: Vec<String>,
    /// Error message if verification failed.
    #[serde(default)]
    pub error: Option<String>,
}

/// Unified module integrity result combining disk and agent hash verification.
///
/// Cross-validates hashes from three sources:
/// - Registry manifest (expected)
/// - Disk (computed by CIRISVerify from agent_root)
/// - Agent-provided (sent at startup)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleIntegrityResult {
    /// Overall integrity valid.
    pub valid: bool,
    /// Total files in registry manifest.
    pub manifest_file_count: usize,
    /// Files verified from filesystem (disk hash == registry).
    pub filesystem_verified: Vec<String>,
    /// Files verified from agent hashes (agent hash == registry, not on disk).
    pub agent_verified: Vec<String>,
    /// Files cross-validated (disk == agent == registry - strongest).
    pub cross_validated: Vec<String>,
    /// Files where disk hash != agent hash (tampering or stale agent hashes).
    pub disk_agent_mismatch: BTreeMap<String, DiskAgentMismatch>,
    /// Files where hash != registry (path → details).
    pub registry_mismatch: BTreeMap<String, RegistryMismatch>,
    /// Files missing entirely (in manifest but not found anywhere).
    pub missing: Vec<String>,
    /// Files not in manifest (found but unexpected).
    pub unexpected: Vec<String>,
    /// Excluded files (non-Python on mobile, etc.).
    pub excluded: Vec<String>,
    /// Summary counts.
    pub summary: ModuleIntegritySummary,
    /// Registry manifest version.
    pub manifest_version: Option<String>,
    /// Error if verification failed.
    pub error: Option<String>,
}

/// Details of a disk vs agent hash mismatch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskAgentMismatch {
    /// Hash computed from disk.
    pub disk_hash: String,
    /// Hash provided by agent.
    pub agent_hash: String,
    /// Registry expected hash.
    pub registry_hash: String,
    /// Which source matches registry (if any): "disk", "agent", "neither".
    pub registry_match: String,
}

/// Details of a registry hash mismatch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryMismatch {
    /// Hash from disk (if available).
    pub disk_hash: Option<String>,
    /// Hash from agent (if available).
    pub agent_hash: Option<String>,
    /// Expected hash from registry.
    pub registry_hash: String,
    /// Source of the mismatch: "disk", "agent", "both".
    pub source: String,
}

/// Summary counts for module integrity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleIntegritySummary {
    /// Total files in manifest.
    pub total_manifest: usize,
    /// Files successfully verified.
    pub verified: usize,
    /// Files with any mismatch.
    pub failed: usize,
    /// Files missing.
    pub missing: usize,
    /// Files excluded from check.
    pub excluded: usize,
    /// Files cross-validated (strongest verification).
    pub cross_validated: usize,
}

/// Summary of a file integrity check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileCheckSummary {
    /// Whether integrity is valid.
    pub valid: bool,
    /// Total files in manifest.
    pub total_files: usize,
    /// Files checked.
    pub files_checked: usize,
    /// Files passed.
    pub files_passed: usize,
    /// Files failed.
    pub files_failed: usize,
    /// Files missing.
    pub files_missing: usize,
    /// Unexpected files found.
    pub files_unexpected: usize,
    /// Which construction reproduced the manifest's aggregate `manifest_hash`
    /// (CIRISVerify#224).
    ///
    /// Carried through because an `Unrecognized` hash no longer flips
    /// `valid` — so without this field a consumer sees an ordinary pass and
    /// has no way to know the aggregate checksum was not recognized, which
    /// would make the new contract a silent downgrade rather than a
    /// clarification.
    #[serde(default = "crate::security::file_integrity::manifest_hash_check_default")]
    pub manifest_hash_check: crate::security::file_integrity::ManifestHashCheck,
    /// Failure reason (if any).
    pub failure_reason: String,
    /// Files found on disk (for partial checks, indicates coverage).
    pub files_found: usize,
    /// Whether this was a partial check (only available files).
    pub partial_check: bool,
    /// Per-file check results (path → status: passed/failed/missing/unreadable).
    #[serde(default)]
    pub per_file_results: std::collections::BTreeMap<String, String>,
    /// List of unexpected files found (not in manifest, not exempt).
    #[serde(default)]
    pub unexpected_files: Vec<String>,
}

impl From<FileIntegrityResult> for FileCheckSummary {
    fn from(r: FileIntegrityResult) -> Self {
        // Convert FileCheckStatus enum to string for JSON serialization
        let per_file_results: std::collections::BTreeMap<String, String> = r
            .per_file_results
            .into_iter()
            .map(|(k, v)| (k, v.to_string()))
            .collect();

        Self {
            valid: r.integrity_valid,
            total_files: r.total_files,
            files_checked: r.files_checked,
            files_passed: r.files_passed,
            files_failed: r.files_failed,
            files_missing: r.files_missing,
            files_unexpected: r.files_unexpected,
            manifest_hash_check: r.manifest_hash_check,
            failure_reason: r.failure_reason,
            files_found: r.files_found,
            partial_check: r.partial_check,
            per_file_results,
            unexpected_files: r.unexpected_files,
        }
    }
}

/// One trust-root host's result in a full attestation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustRootSourceCheck {
    /// The host's base URL.
    pub endpoint: String,
    /// Did the host answer?
    pub reachable: bool,
    /// Did it serve a genesis that reads Valid under this build's anchor?
    pub verified: bool,
    /// `sha256:` and the object id of the genesis it served, when one reads
    /// Valid. Equal to the root's `bundle_fingerprint` when the host serves
    /// the root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_fingerprint: Option<String>,
    /// Failure message, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The failure's category, if any. For a host that answered:
    /// `earlier_format` (it does not serve this format), `no_trust_root` (it
    /// holds none), `verification_failed`, `response_malformed`. For one that
    /// did not: a network category (`timeout`, `dns_resolution`, …).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_category: Option<String>,
}

/// Trust-root validation result in a full attestation (CC 5.3.4).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceCheckResult {
    /// One entry per configured trust-root host.
    pub sources: Vec<TrustRootSourceCheck>,
    /// The selected trust root, if one was selected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_root: Option<crate::types::TrustRootSummary>,
    /// A trust root was selected: a genesis bundle reads Valid under the
    /// build's anchor and no source showed a second one. `true` exactly when
    /// `trust_root` is present; carried so a reader need not infer it from
    /// absence. It does not depend on any other attestation level.
    #[serde(default)]
    pub trust_root_verified: bool,
    /// When two genesis bundles by the same holders both read Valid (a fork;
    /// `validation_status` is `SourcesDisagree` and no root is selected):
    /// each as `sha256:` and its object id, sorted. Empty otherwise.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forked_bundle_fingerprints: Vec<String>,
    /// Overall validation status.
    pub validation_status: String,
}

impl SourceCheckResult {
    /// A result for when validation could not run at all.
    #[must_use]
    pub fn not_run(status: &str) -> Self {
        Self {
            sources: Vec::new(),
            trust_root: None,
            trust_root_verified: false,
            forked_bundle_fingerprints: Vec::new(),
            validation_status: status.to_string(),
        }
    }

    /// A result for when no host could be asked: the root is the build's own
    /// genesis, read on the device, and no host is reported.
    #[must_use]
    pub fn no_host_asked(status: &str) -> Self {
        let trust_root = crate::validation::select_trust_root(Vec::new()).summary();
        Self {
            sources: Vec::new(),
            trust_root_verified: trust_root.is_some(),
            trust_root,
            forked_bundle_fingerprints: Vec::new(),
            validation_status: status.to_string(),
        }
    }

    /// A trust root was selected (the L3 bar). The field of the same name
    /// carries this on the wire.
    #[must_use]
    pub fn trust_root_verified(&self) -> bool {
        self.trust_root.is_some()
    }

    /// How many hosts served a genesis that reads Valid.
    #[must_use]
    pub fn verified_count(&self) -> usize {
        self.sources.iter().filter(|s| s.verified).count()
    }
}

impl From<&ValidationResult> for SourceCheckResult {
    fn from(v: &ValidationResult) -> Self {
        Self {
            sources: v
                .sources
                .iter()
                .map(|s| TrustRootSourceCheck {
                    endpoint: s.endpoint.clone(),
                    reachable: s.reachable(),
                    verified: s.verified().is_some(),
                    bundle_fingerprint: s.fingerprint(),
                    error: s.error().map(str::to_string),
                    error_category: s.error_category().0,
                })
                .collect(),
            trust_root: v.summary(),
            trust_root_verified: v.has_trust_root(),
            forked_bundle_fingerprints: v.forked_fingerprints(),
            validation_status: format!("{:?}", v.status),
        }
    }
}

/// Unified attestation engine.
///
/// Runs all verification checks and returns a comprehensive result.
pub struct UnifiedAttestationEngine {
    /// Configuration.
    config: VerifyConfig,
    /// Trust-root validator (CC 5.3.4).
    trust_root_validator: TrustRootValidator,
    /// Resilient registry client with failover.
    registry_client: Option<ResilientRegistryClient>,
}

// =============================================================================
// Time limits of one attestation (CIRISVerify#52)
// =============================================================================
//
//     ATTESTATION_TIMEOUT          (15s, the engine's outer ceiling)
//       ├─ NETWORK_PROBE_TIMEOUT   (2s, fast-fail probe before the fetches)
//       └─ run_attestation_inner
//            └─ PHASE 1: the fetches, side by side
//                 ├─ ResilientRegistryClient::RACE_BUDGET   (10s, per op)
//                 │    └─ per-endpoint connect timeout      (3s)
//                 │    └─ per-endpoint request timeout      (8s)
//                 │    └─ NotFound grace after first NF     (1s)
//                 └─ trust-root hosts, each one waited on   (8s a host)
//            └─ PHASE 2: local verification (no network)
//
// The request's `network_timeout_ms` is one limit over the probe and
// PHASE 1 together. What has not answered by then is read as not answered,
// and PHASE 2 runs on what is held, so the result keeps the local checks.
// Without it one host that accepts a connection and then says nothing holds
// PHASE 1 for its whole request timeout.
//
// The FFI entry point (`ciris_verify_run_attestation`) always gives a
// network limit, 8s at most, and cuts the whole call off at 10s with a
// result that carries no check. Through the FFI the 15s ceiling here is
// never reached.
//
// Heartbeat (`attest_heartbeat::HeartbeatGuard`) fires every 5s with
// elapsed_ms + current phase string so a hang is self-diagnosing in
// logcat / Console.app instead of producing 89.98s of silence (the
// S21U/Verizon scenario documented in #50/#52).

/// End-to-end timeout for attestation (15 seconds max).
const ATTESTATION_TIMEOUT: Duration = Duration::from_secs(15);

/// Network-unavailable fast-fail probe timeout (v4.7.0 / CIRISVerify#50).
///
/// Before launching the 5-call parallel manifest fetch, race a quick
/// DNS resolve + HTTPS HEAD against this 2s budget. If both fail,
/// short-circuit to a `network_unavailable` partial result without
/// committing to the full 10s-per-call fan-out. Closes the
/// CIRISAgent#843 budget-overshoot under CI parallel-load.
const NETWORK_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Network-unavailable fast-fail upper bound (v4.7.0).
///
/// Under any path, verify MUST return within this budget when the
/// network is unreachable. Composes with the 2s probe + a small
/// margin for the partial-result build.
const NETWORK_UNAVAILABLE_BUDGET: Duration = Duration::from_secs(10);

/// What a fetch reports when the caller's network budget ran out first.
const NO_ANSWER_IN_BUDGET: &str = "no answer within the caller's network budget";

/// What is left of the caller's network budget; `None` when the request
/// names none.
fn budget_left(deadline: Option<std::time::Instant>) -> Option<Duration> {
    deadline.map(|d| d.saturating_duration_since(std::time::Instant::now()))
}

/// `fut` under what is left of the caller's network budget: `None` when it
/// has not answered by then. With no budget it runs to its own limit.
async fn within_budget<F: std::future::Future>(
    left: Option<Duration>,
    fut: F,
) -> Option<F::Output> {
    match left {
        Some(left) => tokio::time::timeout(left, fut).await.ok(),
        None => Some(fut.await),
    }
}

/// Single-endpoint reachability probe — platform-aware (v4.8.0, #52).
///
/// Desktop: uses the `http_client::ClientPurpose::Probe` factory
/// (2s connect + 2s total + tcp_keepalive + happy_eyeballs-when-
/// available). Mobile (Android/iOS): bypasses tokio's IO driver
/// via `mobile_http::check_status` on a `spawn_blocking` task so
/// JNI / iOS getaddrinfo quirks don't stall the probe.
///
/// Returns `true` if the endpoint answered at all within the probe
/// budget (any HTTP status — we just want signal that the network
/// path works). False on connect refused / timeout / DNS error.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
async fn probe_single_endpoint(endpoint: String) -> bool {
    use crate::http_client::{build_async_http_client, ClientPurpose};
    let client = match build_async_http_client(ClientPurpose::Probe) {
        Ok(c) => c,
        Err(_) => return false,
    };
    matches!(
        tokio::time::timeout(NETWORK_PROBE_TIMEOUT, client.head(&endpoint).send()).await,
        Ok(Ok(_))
    )
}

#[cfg(any(target_os = "android", target_os = "ios"))]
async fn probe_single_endpoint(endpoint: String) -> bool {
    // v4.8.1 (#56): use `probe_reachability`, NOT `check_status`. The
    // distinction matters — the registry returns HTTP 401 (auth
    // required) on bare hostname GETs, which proves the network path
    // works. `check_status` (2xx-only) misclassified that as
    // unreachable, leaving every Android device stuck at attestation
    // level 0 even on healthy networks. See CIRISVerify#56.
    let result = tokio::time::timeout(
        NETWORK_PROBE_TIMEOUT,
        tokio::task::spawn_blocking(move || {
            let agent = crate::mobile_http::create_tls_agent(NETWORK_PROBE_TIMEOUT).ok()?;
            Some(crate::mobile_http::probe_reachability(&agent, &endpoint))
        }),
    )
    .await;
    matches!(result, Ok(Ok(Some(true))))
}

impl UnifiedAttestationEngine {
    /// Create a new unified attestation engine.
    pub fn new(config: VerifyConfig) -> Result<Self, VerifyError> {
        let trust_root_validator =
            TrustRootValidator::new(config.trust_root_endpoints(), config.timeout);

        // Use resilient client with fallback endpoints. Project is per-call
        // (v1.12.0+) — this single client serves both the engine's own
        // L1/L2 reads (config.project, typically "ciris-verify") AND the
        // agent's L4 build fetch (request.agent_project, typically
        // "ciris-agent"). See #10.
        let registry_client = ResilientRegistryClient::new(
            &config.https_endpoint,
            FALLBACK_REGISTRY_URLS,
            config.timeout,
        )
        .ok();

        Ok(Self {
            config,
            trust_root_validator,
            registry_client,
        })
    }

    /// Run full attestation with 15-second timeout.
    ///
    /// This is the main entry point for comprehensive verification.
    /// All network fetches and verification run IN PARALLEL for maximum performance.
    /// Guaranteed to return within 15 seconds regardless of network conditions.
    #[instrument(skip(self, request))]
    pub async fn run_attestation(
        &self,
        request: FullAttestationRequest,
    ) -> Result<FullAttestationResult, VerifyError> {
        // Wrap entire attestation in 15-second timeout to guarantee return
        match tokio::time::timeout(ATTESTATION_TIMEOUT, self.run_attestation_inner(request)).await {
            Ok(result) => result,
            Err(_) => {
                warn!("Attestation timed out after {:?}", ATTESTATION_TIMEOUT);
                // Return partial result on timeout
                Ok(FullAttestationResult {
                    valid: false,
                    level: 0,
                    level_pending: true,
                    self_verification: None,
                    key_attestation: None,
                    registry_key_status: "timeout".to_string(),
                    device_attestation: None,
                    file_integrity: None,
                    python_integrity: None,
                    module_integrity: None,
                    sources: SourceCheckResult::not_run("Timeout"),
                    audit_trail: None,
                    checks_passed: 0,
                    checks_total: 0,
                    diagnostics: format!("Attestation timed out after {:?}", ATTESTATION_TIMEOUT),
                    errors: vec![format!("Timeout after {:?}", ATTESTATION_TIMEOUT)],
                    timestamp: crate::utc::UtcDateTime::now().timestamp(),
                })
            },
        }
    }

    /// Race a fast HEAD-probe across primary + all fallback registry
    /// endpoints within [`NETWORK_PROBE_TIMEOUT`]. Returns `true` if
    /// ANY endpoint responded within budget regardless of HTTP status.
    ///
    /// v4.8.0 — platform-aware AND multi-endpoint racing (#52):
    /// - Desktop: each probe uses [`crate::http_client::build_async_http_client`]
    ///   with `ClientPurpose::Probe` — connect_timeout + total_timeout +
    ///   tcp_keepalive + (happy_eyeballs when reqwest supports it).
    /// - Android/iOS: each probe goes through the blocking `mobile_http`
    ///   ureq agent on a `spawn_blocking` task — bypasses tokio IO
    ///   driver quirks under JNI / iOS getaddrinfo.
    ///
    /// Endpoints raced: primary `config.https_endpoint` plus every
    /// fallback in [`registry::FALLBACK_REGISTRY_URLS`]. So a single
    /// blackholed IP on primary doesn't falsely flag the entire
    /// network unavailable when us.* / eu.* are reachable.
    ///
    /// This is the "suspenders" half of the belt-and-suspenders budget
    /// model: probe fast-fails before the 5-call parallel manifest
    /// fan-out commits to its per-call 10s sub-budgets. The outer
    /// [`ATTESTATION_TIMEOUT`] hard ceiling is the belt.
    async fn probe_network_reachability(&self) -> bool {
        let targets: Vec<String> = if let Some(ref over) = self.config.probe_targets_override {
            over.clone()
        } else {
            let mut t: Vec<String> = vec![self.config.https_endpoint.clone()];
            for url in crate::registry::FALLBACK_REGISTRY_URLS {
                if *url != self.config.https_endpoint {
                    t.push((*url).to_string());
                }
            }
            t
        };

        let futures: Vec<_> = targets
            .into_iter()
            .map(|endpoint| Box::pin(probe_single_endpoint(endpoint)))
            .collect();

        // Race: first endpoint that responds (any HTTP status) wins.
        // Map Ok(true)→Ok(()), anything else→Err(()), then use the
        // parallel_race helper. If the budget expires with no Ok, the
        // empty/budget-exceeded sentinels both collapse to false.
        let race = crate::parallel_race::race_first_ok_within_budget::<_, (), ()>(
            futures
                .into_iter()
                .map(|f| async move {
                    if f.await {
                        Ok(())
                    } else {
                        Err(())
                    }
                })
                .collect(),
            NETWORK_PROBE_TIMEOUT,
            |_| (),
            || (),
        );

        race.await.is_ok()
    }

    /// Partial result emitted when the network-reachability probe
    /// short-circuits before the manifest fan-out (CIRISVerify#50).
    ///
    /// v4.8.1 (CIRISVerify#56): `self_verification` is a LOCAL operation
    /// (hash the running binary) and MUST NOT be nulled by network
    /// state. The caller passes the locally-computed value here so the
    /// consumer sees a real hash even on a network-down path. Same
    /// conflation root as CIRISAgent#862.
    fn network_unavailable_result(
        &self,
        elapsed: Duration,
        self_verification: Option<SelfVerificationResult>,
    ) -> FullAttestationResult {
        FullAttestationResult {
            valid: false,
            level: 0,
            level_pending: true,
            self_verification,
            key_attestation: None,
            registry_key_status: "network_unavailable".to_string(),
            device_attestation: None,
            file_integrity: None,
            python_integrity: None,
            module_integrity: None,
            sources: SourceCheckResult::no_host_asked("NetworkUnavailable"),
            audit_trail: None,
            checks_passed: 0,
            checks_total: 0,
            diagnostics: format!(
                "Network unavailable - probe failed within {:?}",
                NETWORK_PROBE_TIMEOUT
            ),
            errors: vec![format!("Network unreachable (probe elapsed {:?})", elapsed)],
            timestamp: crate::utc::UtcDateTime::now().timestamp(),
        }
    }

    /// Inner attestation logic (called with timeout wrapper).
    async fn run_attestation_inner(
        &self,
        request: FullAttestationRequest,
    ) -> Result<FullAttestationResult, VerifyError> {
        let start = std::time::Instant::now();

        // The host's own build manifest, if it gave one: Level 1 is read from
        // it, with the network or without.
        let held = request
            .host_build
            .clone()
            .or_else(crate::running_build::host_build);

        // CIRISVerify#50: Network-unavailable fast-fail.
        //
        // Before committing to the 5-call manifest fan-out (each with
        // its own 10s sub-budget = ~10s wall-clock under failure),
        // race a 2s HEAD probe against the primary registry. If the
        // probe fails the inner returns immediately with a partial
        // `network_unavailable` result, keeping total wall-clock under
        // `NETWORK_UNAVAILABLE_BUDGET` instead of letting the outer
        // 15s ceiling truncate.
        //
        // v4.8.1 (CIRISVerify#56): even on the fast-fail path, run
        // `run_self_verification_with_manifests(None, None)`
        // unconditionally — the local binary-hash + version + target
        // fields populate from purely-local data, so the partial result
        // carries a real value instead of `None`. Closes the conflation
        // tracked in CIRISAgent#862 (registry-unreachable → binary check
        // null → agent classifier flips L1 binary_ok True→False).
        //
        // Closes CIRISAgent#843 budget overshoot under CI parallel load.
        //
        // The caller's network budget (`network_timeout_ms`) covers the
        // probe and the fetches together. An instant out of range is no
        // budget.
        let network_deadline = request
            .network_timeout_ms
            .and_then(|ms| start.checked_add(Duration::from_millis(ms)));
        let reachable = within_budget(
            budget_left(network_deadline),
            self.probe_network_reachability(),
        )
        .await
        .unwrap_or(false);
        if !reachable {
            let elapsed = start.elapsed();
            warn!(
                "VERIFY ATTESTATION FAST-FAIL: Network unreachable, partial result after {:?}",
                elapsed
            );
            debug_assert!(
                elapsed < NETWORK_UNAVAILABLE_BUDGET,
                "fast-fail exceeded NETWORK_UNAVAILABLE_BUDGET"
            );
            // Local-only self-verification: hashes the running binary,
            // compares against None manifests, sets binary_valid=false +
            // expected_hash=None but populates binary_hash with the real
            // local computation.
            let local_self = match held {
                Some(build) => read_host_build(build).await,
                None => {
                    self.run_self_verification_with_manifests(
                        None,
                        None,
                        RegistryManifests::NoAnswer,
                    )
                    .await
                },
            };
            return Ok(self.network_unavailable_result(elapsed, Some(local_self)));
        }

        let mut errors = Vec::new();
        let mut checks_passed = 0u32;
        let mut checks_total = 0u32;
        let mut diagnostics = String::new();

        // CIRISVerify#52 v4.8.0: self-diagnosing heartbeat. Every 5s a
        // `warn!` line lands in tracing/logcat with elapsed_ms and the
        // current phase string. Dropped (and the background task
        // aborted) when this function returns. Without this, a long
        // hang produced zero log output until the outer 15s ceiling
        // truncated — see the S21U/Verizon 90s silence in #50.
        let hb = crate::attest_heartbeat::HeartbeatGuard::spawn("attestation");
        hb.set_phase("init");

        info!(
            "VERIFY ATTESTATION STARTING: Full attestation with {} checks",
            if request.skip_file_integrity {
                "network"
            } else {
                "network+integrity"
            }
        );

        // Prepare check params
        let should_run_file_integrity = !request.skip_file_integrity
            && request.agent_version.is_some()
            && request.agent_root.is_some();
        let should_run_module_integrity = request.agent_version.is_some();
        let verify_version = env!("CARGO_PKG_VERSION");
        let target = crate::registry::current_target();

        // Project routing (v1.12.0+, closes #10):
        // - L1/L2 self-attestation reads: engine's own configured project.
        // - L4 agent build record fetch: caller-supplied agent_project,
        //   defaulting to "ciris-agent" for backward compat.
        let engine_project = self.config.project.as_str();
        let agent_project: &str = request.agent_project.as_deref().unwrap_or("ciris-agent");

        // =======================================================================
        // PHASE 1: Fetch ALL manifests + run validations IN PARALLEL
        // Critical for mobile where each network call blocks the thread
        // =======================================================================
        hb.set_phase("phase 1/2: parallel manifest fetch + consensus validation");
        // One reading for the five fetches: they run side by side.
        let left = budget_left(network_deadline);
        info!("VERIFY PHASE 1/2 STARTING: Parallel manifest fetch + validation (5 network calls)");

        let (
            binary_manifest_fresh,
            function_manifest_fresh,
            agent_build_fresh,
            validation,
            key_verification_result,
        ) = tokio::join!(
            // 1. Binary manifest (verify version) - for self-verification
            async {
                info!("VERIFY STEP 1/5 STARTING: Binary manifest fetch");
                if held.is_some() {
                    info!("VERIFY STEP 1/5 COMPLETE: SKIP (the host gave its manifest)");
                    Err(RegistryManifests::NoAnswer)
                } else if let Some(ref client) = self.registry_client {
                    match within_budget(
                        left,
                        client.get_binary_manifest(engine_project, verify_version),
                    )
                    .await
                    {
                        Some(Ok(m)) => {
                            info!(
                                "VERIFY STEP 1/5 COMPLETE: OK ({} targets)",
                                m.binaries.len()
                            );
                            Ok(m)
                        },
                        Some(Err(e)) => {
                            warn!("VERIFY STEP 1/5 COMPLETE: FAILED ({})", e);
                            Err(RegistryManifests::without(Some(&e)))
                        },
                        None => {
                            warn!("VERIFY STEP 1/5 COMPLETE: FAILED ({NO_ANSWER_IN_BUDGET})");
                            Err(RegistryManifests::without(None))
                        },
                    }
                } else {
                    info!("VERIFY STEP 1/5 COMPLETE: SKIP (no client)");
                    Err(RegistryManifests::NoAnswer)
                }
            },
            // 2. Function manifest (verify version + target) - for self-verification
            async {
                info!("VERIFY STEP 2/5 STARTING: Function manifest fetch");
                if held.is_some() {
                    info!("VERIFY STEP 2/5 COMPLETE: SKIP (the host gave its manifest)");
                    Err(RegistryManifests::NoAnswer)
                } else if let Some(ref client) = self.registry_client {
                    match within_budget(
                        left,
                        client.get_function_manifest(engine_project, verify_version, target),
                    )
                    .await
                    {
                        Some(Ok(m)) => {
                            info!(
                                "VERIFY STEP 2/5 COMPLETE: OK ({} functions)",
                                m.functions.len()
                            );
                            Ok(m)
                        },
                        Some(Err(e)) => {
                            warn!("VERIFY STEP 2/5 COMPLETE: FAILED ({})", e);
                            Err(RegistryManifests::without(Some(&e)))
                        },
                        None => {
                            warn!("VERIFY STEP 2/5 COMPLETE: FAILED ({NO_ANSWER_IN_BUDGET})");
                            Err(RegistryManifests::without(None))
                        },
                    }
                } else {
                    info!("VERIFY STEP 2/5 COMPLETE: SKIP (no client)");
                    Err(RegistryManifests::NoAnswer)
                }
            },
            // 3. Agent build record (agent version) - for file/module/python integrity.
            // CRITICAL: queries under `agent_project` (foreign project), NOT
            // engine_project (self project). Reusing the engine's own project
            // here is the v1.11.x bug closed by #10 in v1.12.0.
            async {
                info!(
                    "VERIFY STEP 3/5 STARTING: Agent build record fetch (project={})",
                    agent_project
                );
                if let Some(ref version) = request.agent_version {
                    if let Some(ref client) = self.registry_client {
                        match within_budget(
                            left,
                            client.get_build_by_version(agent_project, version),
                        )
                        .await
                        {
                            Some(Ok(b)) if !b.is_reference() => {
                                warn!(
                                    "VERIFY STEP 3/5 COMPLETE: NOT A REFERENCE (status {:?})",
                                    b.status
                                );
                                Err(RegistryManifests::NotPublished)
                            },
                            Some(Ok(b)) => {
                                info!(
                                    "VERIFY STEP 3/5 COMPLETE: OK ({} files)",
                                    b.file_manifest_json.files().len()
                                );
                                Ok(b)
                            },
                            Some(Err(e)) => {
                                warn!("VERIFY STEP 3/5 COMPLETE: FAILED ({})", e);
                                Err(RegistryManifests::without(Some(&e)))
                            },
                            None => {
                                warn!("VERIFY STEP 3/5 COMPLETE: FAILED ({NO_ANSWER_IN_BUDGET})");
                                Err(RegistryManifests::without(None))
                            },
                        }
                    } else {
                        info!("VERIFY STEP 3/5 COMPLETE: SKIP (no client)");
                        Err(RegistryManifests::NoAnswer)
                    }
                } else {
                    info!("VERIFY STEP 3/5 COMPLETE: SKIP (no agent_version)");
                    Err(RegistryManifests::NoAnswer)
                }
            },
            // 4. Trust-root validation (CC 5.3.4)
            async {
                info!("VERIFY STEP 4/5 STARTING: Trust-root validation (genesis bundle)");
                let result = self
                    .trust_root_validator
                    .validate_trust_root_within(left)
                    .await;
                info!(
                    "VERIFY STEP 4/5 COMPLETE: {}/{} trust-root hosts reachable, root {}",
                    result.reachable_count(),
                    result.sources.len(),
                    if result.has_trust_root() {
                        "selected"
                    } else {
                        "NOT selected"
                    }
                );
                result
            },
            // 5. Registry key verification
            async {
                info!("VERIFY STEP 5/5 STARTING: Registry key verification");
                if let Some(ref fingerprint) = request.key_fingerprint {
                    if let Some(ref client) = self.registry_client {
                        match within_budget(left, client.verify_key_by_fingerprint(fingerprint))
                            .await
                        {
                            Some(Ok(response)) => {
                                let status = if response.is_valid_for_signing() {
                                    "active".to_string()
                                } else if response.is_valid_rotated() {
                                    "rotated".to_string()
                                } else if response.is_revoked() {
                                    "revoked".to_string()
                                } else if !response.found {
                                    "not_found".to_string()
                                } else {
                                    format!("unknown:{}", response.status)
                                };
                                info!("VERIFY STEP 5/5 COMPLETE: {}", status);
                                status
                            },
                            Some(Err(e)) => {
                                warn!("VERIFY STEP 5/5 COMPLETE: FAILED ({})", e);
                                format!("error:{}", e)
                            },
                            None => {
                                warn!("VERIFY STEP 5/5 COMPLETE: FAILED ({NO_ANSWER_IN_BUDGET})");
                                format!("error:{NO_ANSWER_IN_BUDGET}")
                            },
                        }
                    } else {
                        info!("VERIFY STEP 5/5 COMPLETE: SKIP (no client)");
                        "error:no_client".to_string()
                    }
                } else {
                    info!("VERIFY STEP 5/5 COMPLETE: SKIP (no fingerprint)");
                    "not_checked".to_string()
                }
            }
        );

        info!("VERIFY PHASE 1/2 COMPLETE: All network fetches done");
        let registry_manifests =
            RegistryManifests::of(&binary_manifest_fresh, &function_manifest_fresh);
        // A run without an answer compares with what an earlier run fetched, so
        // that a lost connection does not lower the level of a running agent.
        let (binary_manifest_result, function_manifest_result, agent_build_result) = {
            let mut cache = manifest_cache().write().await;
            let (binary, function) = if held.is_some() {
                (None, None) // the host gave its manifest; no other is read
            } else {
                let of = format!("{engine_project} {verify_version}");
                (
                    fetched_or_kept(
                        binary_manifest_fresh,
                        &mut cache.binary,
                        "binary manifest",
                        of.clone(),
                    ),
                    fetched_or_kept(
                        function_manifest_fresh,
                        &mut cache.function,
                        "function manifest",
                        format!("{of} {target}"),
                    ),
                )
            };
            let build = request.agent_version.as_ref().and_then(|version| {
                fetched_or_kept(
                    agent_build_fresh,
                    &mut cache.build,
                    "build record",
                    format!("{agent_project} {version}"),
                )
            });
            (binary, function, build)
        };

        hb.set_phase("phase 2/2: local verification (integrity + binary self-check)");
        info!("VERIFY PHASE 2/2 STARTING: Local verification (6 checks)");

        // =======================================================================
        // PHASE 2: Run verification logic using pre-fetched manifests (NO network)
        // =======================================================================

        // Self-verification using pre-fetched binary + function manifests
        info!("VERIFY STEP 1/6 STARTING: Self-verification (binary + functions)");
        let self_verification = match held {
            Some(build) => read_host_build(build).await,
            None => {
                self.run_self_verification_with_manifests(
                    binary_manifest_result.as_ref(),
                    function_manifest_result.as_ref(),
                    registry_manifests,
                )
                .await
            },
        };
        info!(
            "VERIFY STEP 1/6 COMPLETE: {} (binary={}, functions={}/{})",
            if self_verification.valid {
                "OK"
            } else if self_verification.error.as_deref() == Some(EMBEDDED_NO_MANIFEST) {
                "EMBEDDED (no manifest for host binary)"
            } else {
                "FAILED"
            },
            if self_verification.binary_valid {
                "✓"
            } else {
                "✗"
            },
            self_verification.functions_passed,
            self_verification.functions_checked
        );

        // File integrity using pre-fetched agent build
        info!("VERIFY STEP 2/6 STARTING: File integrity check");
        let file_integrity_result = if should_run_file_integrity {
            let agent_root = request.agent_root.as_ref().unwrap();
            let result = self
                .run_file_integrity_with_build(
                    agent_build_result.as_ref(),
                    agent_root,
                    request.spot_check_count,
                    request.partial_file_check,
                )
                .await;
            match &result {
                Ok(r) => {
                    let valid = r.full.as_ref().map(|f| f.valid).unwrap_or(false);
                    let unexpected_count = r
                        .full
                        .as_ref()
                        .map(|f| f.unexpected_files.len())
                        .unwrap_or(0);
                    if unexpected_count > 0 {
                        warn!(
                            "VERIFY STEP 2/6 COMPLETE: FAILED (passed={}/{}, unexpected={})",
                            r.full.as_ref().map(|f| f.files_passed).unwrap_or(0),
                            r.full.as_ref().map(|f| f.total_files).unwrap_or(0),
                            unexpected_count
                        );
                    } else {
                        info!(
                            "VERIFY STEP 2/6 COMPLETE: {} (full={})",
                            if valid { "OK" } else { "FAILED" },
                            r.full
                                .as_ref()
                                .map(|f| format!("{}/{}", f.files_passed, f.total_files))
                                .unwrap_or_else(|| "n/a".to_string())
                        );
                    }
                },
                Err(e) => warn!("VERIFY STEP 2/6 COMPLETE: FAILED ({})", e),
            }
            Some(result)
        } else {
            info!("VERIFY STEP 2/6 COMPLETE: SKIP (disabled or no root)");
            None
        };

        // Module integrity using pre-fetched agent build
        info!("VERIFY STEP 3/6 STARTING: Module integrity check");
        let module_integrity_result = if should_run_module_integrity {
            let agent_hashes = request.python_hashes.as_ref().map(|h| &h.module_hashes);
            let result = self
                .run_module_integrity_with_build(
                    agent_build_result.as_ref(),
                    request.agent_root.as_deref(),
                    agent_hashes,
                    &[],
                )
                .await;
            match &result {
                Ok(r) => info!(
                    "VERIFY STEP 3/6 COMPLETE: {} ({}/{} verified)",
                    if r.valid { "OK" } else { "FAILED" },
                    r.summary.verified,
                    r.manifest_file_count
                ),
                Err(e) => warn!("VERIFY STEP 3/6 COMPLETE: FAILED ({})", e),
            }
            Some(result)
        } else {
            info!("VERIFY STEP 3/6 COMPLETE: SKIP (no agent_version)");
            None
        };

        // Use pre-fetched build for Python integrity too
        let build_record_for_python = agent_build_result;

        // Process self-verification results
        checks_total += 2; // Binary hash + function integrity

        if self_verification.binary_valid {
            checks_passed += 1;
        }
        if self_verification.functions_valid {
            checks_passed += 1;
        }

        // Detailed self-verification diagnostics
        let embedded_no_manifest = self_verification.error.as_deref() == Some(EMBEDDED_NO_MANIFEST);
        diagnostics.push_str("=== SELF-VERIFICATION (Level 1) ===\n");
        diagnostics.push_str(&format!(
            "  Target: {}\n  Version: {}\n",
            self_verification.target, self_verification.binary_version
        ));
        diagnostics.push_str(&format!(
            "  Module: {}{}\n",
            self_verification
                .module_path
                .as_deref()
                .unwrap_or("unknown"),
            if self_verification.embedded_in_host {
                " (embedded in host)"
            } else {
                ""
            }
        ));
        diagnostics.push_str(&format!(
            "  Binary: {} ({})\n",
            if self_verification.binary_valid {
                "✓ OK"
            } else if embedded_no_manifest {
                "- NO MANIFEST (embedded in host)"
            } else {
                "✗ FAIL"
            },
            if self_verification.host_build.is_some() {
                "manifest from the host"
            } else if self_verification.registry_reachable {
                "registry=reachable"
            } else if self_verification.registry_manifests == Some(RegistryManifests::NotPublished)
            {
                "registry=reachable, no manifest for this version"
            } else {
                "registry=UNREACHABLE"
            }
        ));
        if !self_verification.binary_valid {
            diagnostics.push_str(&format!(
                "    └─ Computed hash: {}...\n",
                &self_verification.binary_hash
                    [..std::cmp::min(32, self_verification.binary_hash.len())]
            ));
            if let Some(ref expected) = self_verification.expected_hash {
                diagnostics.push_str(&format!(
                    "    └─ Expected hash: {}...\n",
                    &expected[..std::cmp::min(32, expected.len())]
                ));
            } else if self_verification.host_build.is_none() {
                diagnostics.push_str(
                    "    └─ Expected hash: NOT IN REGISTRY (target may not be registered)\n",
                );
            }
        }
        diagnostics.push_str(&format!(
            "  Functions: {} ({}/{} passed)\n",
            if self_verification.functions_valid {
                "✓ OK"
            } else if embedded_no_manifest {
                "- SKIPPED (embedded in host)"
            } else {
                "✗ FAIL"
            },
            self_verification.functions_passed,
            self_verification.functions_checked
        ));
        if !self_verification.functions_valid
            && self_verification.functions_checked == 0
            && !embedded_no_manifest
            && self_verification.host_build.is_none()
        {
            diagnostics.push_str("    └─ No function manifest found for this target in registry\n");
        }
        if let Some(ref err) = self_verification.error {
            diagnostics.push_str(&format!("    └─ Error: {}\n", err));
        }
        diagnostics.push('\n');

        if !self_verification.valid {
            if let Some(ref err) = self_verification.error {
                errors.push(format!("Self-verification: {}", err));
            }
        }

        // Process trust-root validation results (one check: was a root selected)
        info!("VERIFY STEP 4/6 STARTING: Trust-root validation analysis");
        checks_total += 1;
        let sources = SourceCheckResult::from(&validation);
        if sources.trust_root_verified() {
            checks_passed += 1;
        }
        info!(
            "VERIFY STEP 4/6 COMPLETE: {}/{} hosts verified (status={})",
            sources.verified_count(),
            sources.sources.len(),
            sources.validation_status
        );

        diagnostics.push_str("=== TRUST ROOT (CC 5.3.4) ===\n");
        for src in &sources.sources {
            diagnostics.push_str(&format!(
                "  {}: {} (reachable={})\n",
                src.endpoint,
                if src.verified {
                    "✓ serves a verified genesis"
                } else {
                    "✗ no verified genesis"
                },
                src.reachable
            ));
            if let Some(ref err) = src.error {
                diagnostics.push_str(&format!("    └─ Error: {}\n", err));
            }
        }
        match &sources.trust_root {
            Some(root) => diagnostics.push_str(&format!(
                "  Root: {} v{} authorized by {:?} (threshold {}){}\n",
                root.bundle_fingerprint,
                root.version,
                root.authorized_by,
                root.threshold,
                if root.baked {
                    ", read from this build's own genesis"
                } else {
                    ""
                }
            )),
            None => diagnostics.push_str("  Root: none selected\n"),
        }
        diagnostics.push_str(&format!("  Status: {}\n\n", sources.validation_status));

        // Process file integrity results
        // NOTE: When module_integrity is also run, we don't count file_integrity
        // toward checks_total/checks_passed because module_integrity supersedes it.
        // We still run file_integrity for diagnostics and backwards compatibility.
        let count_file_integrity = should_run_file_integrity && !should_run_module_integrity;
        let file_integrity = if should_run_file_integrity {
            if count_file_integrity {
                checks_total += 1; // Full check
                if request.spot_check_count > 0 {
                    checks_total += 1; // Spot check
                }
            }

            diagnostics.push_str("=== FILE INTEGRITY ===\n");
            match file_integrity_result.unwrap() {
                Ok(result) => {
                    if count_file_integrity {
                        if result.full.as_ref().map(|f| f.valid).unwrap_or(false) {
                            checks_passed += 1;
                        }
                        if result.spot.as_ref().map(|s| s.valid).unwrap_or(false) {
                            checks_passed += 1;
                        }
                    }

                    diagnostics.push_str(&format!(
                        "  Registry: {} (manifest v{})\n",
                        if result.registry_reachable {
                            "reachable"
                        } else {
                            "UNREACHABLE"
                        },
                        result.manifest_version.as_deref().unwrap_or("unknown")
                    ));

                    if let Some(ref full) = result.full {
                        diagnostics.push_str(&format!(
                            "  Full check: {} ({}/{} files passed)\n",
                            if full.valid { "✓ OK" } else { "✗ FAIL" },
                            full.files_passed,
                            full.total_files
                        ));
                        diagnostics.push_str(&format!(
                            "    └─ Checked: {}, Passed: {}, Failed: {}, Missing: {}, Unexpected: {}\n",
                            full.files_checked, full.files_passed, full.files_failed, full.files_missing, full.files_unexpected
                        ));
                        if full.files_checked == 0 && full.total_files > 0 {
                            diagnostics.push_str(
                                "    └─ ⚠️  MANIFEST HASH MISMATCH - no files were checked!\n",
                            );
                            diagnostics.push_str("    └─ This means: computed hash of file hashes ≠ stored manifest_hash\n");
                            diagnostics.push_str("    └─ Likely cause: registry computes manifest_hash differently\n");
                        }
                        if !full.failure_reason.is_empty() {
                            diagnostics.push_str(&format!(
                                "    └─ Failure reason: {}\n",
                                full.failure_reason
                            ));
                        }
                        if full.partial_check {
                            diagnostics.push_str(&format!(
                                "    └─ Partial mode: {}/{} files found on disk\n",
                                full.files_found, full.total_files
                            ));
                        }
                        // List unexpected files (files on disk but not in manifest)
                        if !full.unexpected_files.is_empty() {
                            diagnostics.push_str(&format!(
                                "    └─ Unexpected files ({}):\n",
                                full.unexpected_files.len()
                            ));
                            // Show first 20 files, then summary
                            for (i, path) in full.unexpected_files.iter().enumerate() {
                                if i < 20 {
                                    diagnostics.push_str(&format!("       • {}\n", path));
                                } else if i == 20 {
                                    diagnostics.push_str(&format!(
                                        "       ... and {} more (see unexpected_files in JSON response)\n",
                                        full.unexpected_files.len() - 20
                                    ));
                                    break;
                                }
                            }
                        }
                    }

                    if let Some(ref spot) = result.spot {
                        diagnostics.push_str(&format!(
                            "  Spot check: {} ({}/{} files passed)\n",
                            if spot.valid { "✓ OK" } else { "✗ FAIL" },
                            spot.files_passed,
                            spot.files_checked
                        ));
                    }
                    diagnostics.push('\n');
                    Some(result)
                },
                Err(e) => {
                    errors.push(format!("File integrity check failed: {}", e));
                    diagnostics.push_str(&format!("  ERROR: {}\n\n", e));
                    None
                },
            }
        } else if !request.skip_file_integrity {
            diagnostics.push_str("=== FILE INTEGRITY ===\n  SKIP (no version/root provided)\n\n");
            None
        } else {
            diagnostics.push_str("=== FILE INTEGRITY ===\n  SKIP (disabled)\n\n");
            None
        };

        // 3. Python module integrity (Android/mobile)
        // NOTE: When module_integrity is also run, we don't count python_integrity
        // toward checks_total/checks_passed because module_integrity supersedes it.
        // We still run python_integrity for diagnostics and backwards compatibility.
        info!("VERIFY STEP 5/6 STARTING: Python module integrity");

        // If the caller didn't supply python_hashes (no JSON producer on this
        // platform — e.g. desktop, server) but did supply agent_root, walk the
        // tree ourselves. Algorithm parity with mobile_main.py and
        // tools/dev/regenerate_python_hashes.py — see #12.
        let synthesized_python_hashes: Option<PythonModuleHashes> = if request
            .python_hashes
            .is_none()
        {
            request.agent_root.as_deref().and_then(|root| {
                    match synthesize_python_hashes_from_disk(
                        root,
                        request.agent_version.as_deref().unwrap_or(""),
                    ) {
                        Ok(h) if h.module_count > 0 => Some(h),
                        Ok(_) => {
                            warn!("Python tree-walk produced 0 modules under {} (expected ciris_engine/ and/or ciris_adapters/ packages)", root);
                            None
                        },
                        Err(e) => {
                            warn!("Python tree-walk of {} failed: {}", root, e);
                            None
                        },
                    }
                })
        } else {
            None
        };

        let python_hashes_source: &'static str = if request.python_hashes.is_some() {
            "agent-supplied"
        } else if synthesized_python_hashes.is_some() {
            "synthesized from agent_root"
        } else {
            "none"
        };

        let active_python_hashes: Option<&PythonModuleHashes> = request
            .python_hashes
            .as_ref()
            .or(synthesized_python_hashes.as_ref());

        // Hashes with nothing to compare them with are recorded and are no
        // check: neither passed nor failed.
        let python_compared =
            build_record_for_python.is_some() || request.expected_python_hash.is_some();
        let count_python_integrity =
            active_python_hashes.is_some() && python_compared && !should_run_module_integrity;

        let python_integrity = if let Some(hashes) = active_python_hashes {
            if count_python_integrity {
                checks_total += 1;
            }

            diagnostics.push_str("=== PYTHON INTEGRITY ===\n");
            diagnostics.push_str(&format!("  Hashes source: {}\n", python_hashes_source));
            diagnostics.push_str(&format!(
                "  Modules provided: {} (total_hash: {}...)\n",
                hashes.module_count,
                &hashes.total_hash[..std::cmp::min(16, hashes.total_hash.len())]
            ));

            // Use pre-fetched build record from parallel join (no sequential network call)
            let expected_hashes: Option<std::collections::HashMap<String, String>> =
                if let Some(ref build) = build_record_for_python {
                    diagnostics.push_str(&format!(
                        "  Registry manifest: {} files (v{})\n",
                        build.file_manifest_json.files().len(),
                        build.version
                    ));
                    Some(build.file_manifest_json.files().clone())
                } else if request.agent_version.is_some() {
                    diagnostics.push_str("  Registry manifest: ✗ fetch failed (parallel)\n");
                    None
                } else {
                    diagnostics.push_str("  Registry manifest: ○ no agent_version provided\n");
                    None
                };

            // Verify total_hash if expected_python_hash provided
            let total_hash_valid = if let Some(ref expected) = request.expected_python_hash {
                let matches = hashes.total_hash == *expected;
                diagnostics.push_str(&format!(
                    "  Total hash: {} (expected: {}...)\n",
                    if matches { "✓ MATCH" } else { "✗ MISMATCH" },
                    &expected[..std::cmp::min(16, expected.len())]
                ));
                matches
            } else {
                diagnostics.push_str("  Total hash: ○ not verified (no expected_python_hash)\n");
                // Nothing expected: no failure where the modules are compared,
                // and no answer where they are not.
                expected_hashes.is_some()
            };

            // Per-module validation
            let mut modules_passed = 0usize;
            let mut modules_failed = 0usize;
            let mut failed_modules: BTreeMap<String, String> = BTreeMap::new();
            let mut unexpected_modules: Vec<String> = Vec::new();
            let mut missing_modules: Vec<String> = Vec::new();

            if let Some(ref manifest_files) = expected_hashes {
                diagnostics.push_str("  Per-module verification:\n");

                // Log sample paths from both sides for debugging path format mismatches
                let agent_sample: Vec<_> = hashes.module_hashes.keys().take(3).collect();
                let manifest_sample: Vec<_> = manifest_files
                    .keys()
                    .filter(|p| p.ends_with(".py"))
                    .take(3)
                    .collect();
                info!(
                    "Python module path formats - agent: {:?}, manifest: {:?}",
                    agent_sample, manifest_sample
                );
                diagnostics.push_str(&format!("    Agent paths (sample): {:?}\n", agent_sample));
                diagnostics.push_str(&format!(
                    "    Manifest paths (sample): {:?}\n",
                    manifest_sample
                ));

                // Helper: find manifest entry that matches agent path (handles different bases)
                // Tries: exact match, then suffix match (manifest ends with /agent_path)
                let find_manifest_hash = |agent_path: &str| -> Option<(&String, &String)> {
                    // 1. Exact match
                    if let Some(hash) = manifest_files.get(agent_path) {
                        return Some((manifest_files.get_key_value(agent_path).unwrap().0, hash));
                    }

                    // 2. Suffix match: manifest path ends with /agent_path
                    // e.g., agent="ciris_engine/core.py" matches manifest="src/ciris_engine/core.py"
                    let suffix = format!("/{}", agent_path);
                    for (manifest_path, hash) in manifest_files.iter() {
                        if manifest_path.ends_with(&suffix) {
                            return Some((manifest_path, hash));
                        }
                    }

                    // 3. Try without leading directory (agent might have extra prefix)
                    // e.g., agent="python/ciris_engine/core.py" matches manifest="ciris_engine/core.py"
                    if let Some(slash_pos) = agent_path.find('/') {
                        let without_prefix = &agent_path[slash_pos + 1..];
                        if let Some(hash) = manifest_files.get(without_prefix) {
                            return Some((
                                manifest_files.get_key_value(without_prefix).unwrap().0,
                                hash,
                            ));
                        }
                    }

                    None
                };

                // Check each module provided by agent
                for (module_path, actual_hash) in &hashes.module_hashes {
                    if let Some((matched_path, expected_hash)) = find_manifest_hash(module_path) {
                        // Strip "sha256:" prefix if present
                        let expected_clean = expected_hash
                            .strip_prefix("sha256:")
                            .unwrap_or(expected_hash);

                        if actual_hash == expected_clean {
                            modules_passed += 1;
                        } else {
                            modules_failed += 1;
                            failed_modules.insert(
                                module_path.clone(),
                                format!(
                                    "hash mismatch (manifest: {}): got {}..., expected {}...",
                                    matched_path,
                                    &actual_hash[..std::cmp::min(16, actual_hash.len())],
                                    &expected_clean[..std::cmp::min(16, expected_clean.len())]
                                ),
                            );
                            diagnostics.push_str(&format!(
                                "    ✗ {}: MISMATCH\n      got:      {}...\n      expected: {}... (manifest: {})\n",
                                module_path,
                                &actual_hash[..std::cmp::min(32, actual_hash.len())],
                                &expected_clean[..std::cmp::min(32, expected_clean.len())],
                                matched_path
                            ));
                        }
                    } else {
                        // Module not in manifest - could be dynamically generated or unexpected
                        unexpected_modules.push(module_path.clone());
                        diagnostics.push_str(&format!(
                            "    ? {}: not in manifest (unexpected)\n",
                            module_path
                        ));
                    }
                }

                // Check for modules in manifest but not provided by agent
                // Only check Python files (.py) to avoid noise from other file types
                for manifest_path in manifest_files.keys() {
                    if manifest_path.ends_with(".py")
                        && !hashes.module_hashes.contains_key(manifest_path)
                    {
                        missing_modules.push(manifest_path.clone());
                    }
                }

                if !missing_modules.is_empty() && missing_modules.len() <= 10 {
                    diagnostics.push_str(&format!(
                        "    ⚠ {} Python modules in manifest but not provided by agent\n",
                        missing_modules.len()
                    ));
                    for path in missing_modules.iter().take(5) {
                        diagnostics.push_str(&format!("      └─ {}\n", path));
                    }
                    if missing_modules.len() > 5 {
                        diagnostics.push_str(&format!(
                            "      └─ ... and {} more\n",
                            missing_modules.len() - 5
                        ));
                    }
                }

                diagnostics.push_str(&format!(
                    "    Summary: {}/{} passed, {} failed, {} unexpected\n",
                    modules_passed,
                    hashes.module_hashes.len(),
                    modules_failed,
                    unexpected_modules.len()
                ));
            } else {
                // The total covers every module, so a total that matches passes
                // them all and nothing else does.
                if total_hash_valid {
                    modules_passed = hashes.module_count;
                }
                diagnostics.push_str("  Per-module: ○ skipped (no manifest to compare)\n");
            }

            // Overall validity: all modules must pass AND total_hash must match (if provided)
            let all_modules_valid = modules_failed == 0;
            let valid = total_hash_valid && all_modules_valid && modules_passed > 0;

            if count_python_integrity && valid {
                checks_passed += 1;
            }
            let error = if valid {
                None
            } else if !python_compared {
                Some("not checked: no registered build and no expected hash".to_string())
            } else if !all_modules_valid {
                Some(format!("{modules_failed} modules failed hash verification"))
            } else if !total_hash_valid {
                Some("Total hash mismatch".to_string())
            } else {
                Some("no listed module was compared".to_string())
            };
            if let (true, Some(why)) = (python_compared, &error) {
                errors.push(format!("Python module integrity: {why}"));
            }

            diagnostics.push_str(&format!(
                "  Agent version: {}\n",
                if hashes.agent_version.is_empty() {
                    "unknown"
                } else {
                    &hashes.agent_version
                }
            ));
            if hashes.computed_at > 0 {
                diagnostics.push_str(&format!("  Computed at: {} (Unix)\n", hashes.computed_at));
            }
            diagnostics.push('\n');

            let result = PythonIntegrityResult {
                valid,
                modules_checked: hashes.module_hashes.len(),
                modules_passed,
                modules_failed,
                total_hash_valid,
                expected_total_hash: request.expected_python_hash.clone(),
                actual_total_hash: hashes.total_hash.clone(),
                verification_mode: if expected_hashes.is_some() {
                    "individual_modules".to_string()
                } else if request.expected_python_hash.is_some() {
                    "total_hash_only".to_string()
                } else {
                    "record_only".to_string()
                },
                failed_modules,
                unexpected_modules,
                missing_modules,
                error,
            };
            info!(
                "VERIFY STEP 5/6 COMPLETE: {} ({}/{} modules passed)",
                if result.valid { "OK" } else { "FAILED" },
                result.modules_passed,
                result.modules_checked
            );
            Some(result)
        } else {
            let skip_reason = if request.agent_root.is_none() {
                "no python_hashes and no agent_root"
            } else {
                "tree-walk found no python modules under agent_root"
            };
            diagnostics.push_str(&format!(
                "=== PYTHON INTEGRITY ===\n  SKIP ({})\n\n",
                skip_reason
            ));
            info!("VERIFY STEP 5/6 COMPLETE: SKIP ({})", skip_reason);
            None
        };

        // 3b. Unified module integrity (use pre-fetched result from Phase 2)
        let module_integrity = if should_run_module_integrity {
            diagnostics.push_str("=== MODULE INTEGRITY (Unified) ===\n");

            match module_integrity_result.unwrap() {
                Ok(result) => {
                    checks_total += 1;
                    if result.valid {
                        checks_passed += 1;
                    }

                    diagnostics.push_str(&format!(
                        "  Manifest: {} files (v{})\n",
                        result.manifest_file_count,
                        result.manifest_version.as_deref().unwrap_or("unknown")
                    ));
                    diagnostics.push_str(&format!(
                        "  Cross-validated: {} (disk == agent == registry)\n",
                        result.cross_validated.len()
                    ));
                    diagnostics.push_str(&format!(
                        "  Filesystem verified: {} (disk == registry)\n",
                        result.filesystem_verified.len()
                    ));
                    diagnostics.push_str(&format!(
                        "  Agent verified: {} (agent == registry)\n",
                        result.agent_verified.len()
                    ));

                    if !result.disk_agent_mismatch.is_empty() {
                        diagnostics.push_str(&format!(
                            "  ⚠️  Disk/Agent mismatch: {} (tampering?)\n",
                            result.disk_agent_mismatch.len()
                        ));
                        for (path, mismatch) in result.disk_agent_mismatch.iter().take(5) {
                            diagnostics.push_str(&format!(
                                "    └─ {}: disk={}... agent={}... registry_match={}\n",
                                path,
                                &mismatch.disk_hash[..std::cmp::min(16, mismatch.disk_hash.len())],
                                &mismatch.agent_hash
                                    [..std::cmp::min(16, mismatch.agent_hash.len())],
                                mismatch.registry_match
                            ));
                        }
                        errors.push(format!(
                            "Module integrity: {} disk/agent mismatches",
                            result.disk_agent_mismatch.len()
                        ));
                    }

                    if !result.registry_mismatch.is_empty() {
                        diagnostics.push_str(&format!(
                            "  ✗ Registry mismatch: {}\n",
                            result.registry_mismatch.len()
                        ));
                        for (path, mismatch) in result.registry_mismatch.iter().take(5) {
                            diagnostics.push_str(&format!(
                                "    └─ {}: source={}\n",
                                path, mismatch.source
                            ));
                        }
                        errors.push(format!(
                            "Module integrity: {} registry mismatches",
                            result.registry_mismatch.len()
                        ));
                    }

                    if !result.missing.is_empty() {
                        diagnostics
                            .push_str(&format!("  ✗ Missing: {} files\n", result.missing.len()));
                    }

                    diagnostics.push_str(&format!(
                        "  Summary: {}/{} verified, {} failed\n\n",
                        result.summary.verified,
                        result.summary.total_manifest - result.summary.excluded,
                        result.summary.failed
                    ));

                    Some(result)
                },
                Err(e) => {
                    diagnostics.push_str(&format!("  ✗ Error: {}\n\n", e));
                    errors.push(format!("Module integrity error: {}", e));
                    None
                },
            }
        } else {
            diagnostics.push_str("=== MODULE INTEGRITY ===\n  SKIP (no agent_version)\n\n");
            None
        };

        // 4. Audit trail verification (if provided)
        info!("VERIFY STEP 6/6 STARTING: Audit trail verification");
        let audit_trail = if !request.skip_audit {
            if let Some(ref entries) = request.audit_entries {
                checks_total += 1;

                let verifier = AuditVerifier::new(request.portal_key_id.clone());
                let result = verifier.verify_entries(entries, true);

                if result.valid {
                    checks_passed += 1;
                }
                info!(
                    "VERIFY STEP 6/6 COMPLETE: {} ({} entries, chain={})",
                    if result.valid { "OK" } else { "FAILED" },
                    result.total_entries,
                    if result.hash_chain_valid {
                        "valid"
                    } else {
                        "broken"
                    }
                );

                diagnostics.push_str("=== AUDIT TRAIL ===\n");
                diagnostics.push_str(&format!(
                    "  Status: {} ({} entries)\n",
                    if result.valid { "✓ OK" } else { "✗ FAIL" },
                    result.total_entries
                ));
                diagnostics.push_str(&format!(
                    "  Hash chain: {}\n",
                    if result.hash_chain_valid {
                        "✓ valid"
                    } else {
                        "✗ BROKEN"
                    }
                ));
                diagnostics.push_str(&format!(
                    "  Genesis: {}\n",
                    if result.genesis_valid {
                        "✓ valid"
                    } else {
                        "✗ INVALID"
                    }
                ));
                if result.portal_key_used {
                    diagnostics.push_str("  Portal key: ✓ used for signing\n");
                }
                if let Some(seq) = result.first_tampered_sequence {
                    diagnostics.push_str(&format!("  ⚠️  First tampered sequence: {}\n", seq));
                }
                if !result.errors.is_empty() {
                    for err in &result.errors {
                        diagnostics.push_str(&format!("    └─ Error: {}\n", err));
                        errors.push(format!("Audit: {}", err));
                    }
                }
                diagnostics.push('\n');

                Some(result)
            } else {
                diagnostics.push_str("=== AUDIT TRAIL ===\n  SKIP (no entries provided)\n\n");
                info!("VERIFY STEP 6/6 COMPLETE: SKIP (no entries provided)");
                None
            }
        } else {
            diagnostics.push_str("=== AUDIT TRAIL ===\n  SKIP (disabled)\n\n");
            info!("VERIFY STEP 6/6 COMPLETE: SKIP (disabled)");
            None
        };

        // 4. Registry key verification diagnostics
        diagnostics.push_str("=== REGISTRY KEY ===\n");
        if request.key_fingerprint.is_some() {
            checks_total += 1;
            let key_ok = key_verification_result == "active";
            if key_ok {
                checks_passed += 1;
            }
            let status_icon = match key_verification_result.as_str() {
                "active" => "✓ ACTIVE",
                "rotated" => "⚠️  ROTATED",
                "revoked" => "✗ REVOKED",
                "not_found" => "✗ NOT_FOUND",
                s if s.starts_with("error:") => "✗ ERROR",
                _ => "? UNKNOWN",
            };
            diagnostics.push_str(&format!("  Status: {}\n", status_icon));
            if let Some(err_msg) = key_verification_result.strip_prefix("error:") {
                diagnostics.push_str(&format!("    └─ {}\n", err_msg));
                errors.push(format!("Registry key: {}", err_msg));
            } else if key_verification_result == "revoked" {
                errors.push("Registry key: REVOKED".to_string());
            }
        } else {
            diagnostics.push_str("  Status: not_checked (no fingerprint provided)\n");
        }
        diagnostics.push('\n');

        // Calculate level as cascading tiers (any failure caps at prior level)
        // L1: Binary hash + function integrity
        // On iOS, function integrity always fails (Xcode code signing relocates addresses).
        // L1 stays yellow here; the FFI layer compensates when App Attest (L2) passes,
        // allowing L1 to pass with binary_valid alone (device attestation as trust signal).
        let l1_pass = self_verification.binary_valid && self_verification.functions_valid;
        // L2: Device attestation is injected by FFI layer from cached results
        // (Play Integrity / App Attest verified via separate FFI calls before run_attestation).
        // At the engine level, L2 does NOT pass - it requires explicit device attestation.
        // The FFI layer will set l2_pass = l1_pass && da.verified when device attestation exists.
        let l2_pass = false;
        // L3: a trust root was selected — a genesis bundle that reads Valid
        // under the baked accord holders' thumbprints (CC 5.3.4).
        let l3_pass = l2_pass && sources.trust_root_verified();
        // L4: File integrity (MUST be checked and valid - if not checked, level caps at L3)
        // Use module_integrity (unified) which properly handles server-only files.
        // Falls back to legacy file_integrity if module_integrity not available.
        let module_integrity_valid = module_integrity
            .as_ref()
            .map(|mi| mi.valid)
            .unwrap_or(false);
        let legacy_file_integrity_valid = file_integrity
            .as_ref()
            .map(|fi| fi.full.as_ref().map(|f| f.valid).unwrap_or(false))
            .unwrap_or(false);
        // Prefer module_integrity (handles server-only exclusions), fall back to legacy.
        // When module_integrity is available, it replaces BOTH file_integrity AND python_integrity
        // because it already cross-validates agent Python files against disk and registry.
        let l4_pass = if module_integrity.is_some() {
            // Unified check: module_integrity covers everything
            l3_pass && module_integrity_valid
        } else {
            // Legacy fallback: require both file_integrity AND python_integrity
            let python_valid = python_integrity
                .as_ref()
                .map(|pi| pi.valid)
                .unwrap_or(false);
            l3_pass && legacy_file_integrity_valid && python_valid
        };
        // L5: Audit trail (MUST be checked and valid) + registry key (must be active)
        let audit_valid = audit_trail.as_ref().map(|a| a.valid).unwrap_or(false);
        let key_active = key_verification_result == "active";
        info!(
            "L5 calculation: l4_pass={}, audit_valid={}, audit_present={}, key_status='{}', key_active={}",
            l4_pass, audit_valid, audit_trail.is_some(), key_verification_result, key_active
        );
        let l5_pass = l4_pass && audit_valid && key_active;

        let level = if l5_pass {
            5
        } else if l4_pass {
            4
        } else if l3_pass {
            3
        } else if l2_pass {
            2
        } else if l1_pass {
            1
        } else {
            0
        };

        let valid = checks_passed == checks_total && errors.is_empty();

        diagnostics.push_str(&format!(
            "\nSummary: {}/{} checks passed, level={}/5\n",
            checks_passed, checks_total, level
        ));
        diagnostics.push_str(&format!("Time: {}ms\n", start.elapsed().as_millis()));

        info!("VERIFY PHASE 2/2 COMPLETE: All local checks done");

        // =======================================================================
        // DEGRADATION DETECTION: Compare current results against startup baseline.
        // Only flags LOCAL integrity changes (binary tampered, HSM tampered,
        // agent files modified). Network fields are intentionally ignored.
        // =======================================================================
        // Prefer module_integrity (handles server-only exclusions properly)
        let file_integrity_valid = module_integrity
            .as_ref()
            .map(|mi| mi.valid)
            .or_else(|| {
                file_integrity
                    .as_ref()
                    .map(|fi| fi.full.as_ref().map(|f| f.valid).unwrap_or(false))
            })
            .unwrap_or(true); // true if not checked (no degradation)
                              // True if not checked: absent, or recorded with nothing to compare with.
        let python_integrity_valid = python_integrity
            .as_ref()
            .filter(|pi| pi.verification_mode != "record_only")
            .is_none_or(|pi| pi.valid);

        let current = IntegrityBaseline {
            binary_valid: self_verification.binary_valid,
            functions_valid: self_verification.functions_valid,
            file_integrity_valid,
            python_integrity_valid,
        };

        {
            let mut cache = manifest_cache().write().await;
            if let Some(ref baseline) = cache.baseline {
                // Compare against baseline — only flag if something was passing and now fails
                if baseline.binary_valid && !current.binary_valid {
                    error!(
                        "VERIFY DEGRADATION DETECTED: binary_valid was PASSING at startup, \
                         now FAILING — CIRISVerify binary may have been tampered with"
                    );
                }
                if baseline.functions_valid && !current.functions_valid {
                    error!(
                        "VERIFY DEGRADATION DETECTED: functions_valid was PASSING at startup, \
                         now FAILING — CIRISVerify FFI functions may have been tampered with"
                    );
                }
                if baseline.file_integrity_valid && !current.file_integrity_valid {
                    error!(
                        "VERIFY DEGRADATION DETECTED: file_integrity was PASSING at startup, \
                         now FAILING — agent Python files may have been modified"
                    );
                }
                if baseline.python_integrity_valid && !current.python_integrity_valid {
                    error!(
                        "VERIFY DEGRADATION DETECTED: python_integrity was PASSING at startup, \
                         now FAILING — agent Python modules may have been modified"
                    );
                }
            } else {
                // First attestation — store as baseline
                info!(
                    "VERIFY BASELINE SET: binary={}, functions={}, file_integrity={}, python={}",
                    current.binary_valid,
                    current.functions_valid,
                    current.file_integrity_valid,
                    current.python_integrity_valid,
                );
                cache.baseline = Some(current);
            }
        }

        info!(
            "VERIFY ATTESTATION COMPLETE: level={}, valid={}, checks={}/{}, time={}ms",
            level,
            valid,
            checks_passed,
            checks_total,
            start.elapsed().as_millis()
        );

        Ok(FullAttestationResult {
            valid,
            level,
            level_pending: true, // FFI layer will set to false when platform checks complete
            self_verification: Some(self_verification),
            key_attestation: None, // Filled by caller with HW signer
            registry_key_status: key_verification_result,
            device_attestation: None, // Injected by FFI layer from cached Play Integrity / App Attest results
            file_integrity,
            python_integrity,
            module_integrity,
            sources,
            audit_trail,
            checks_passed,
            checks_total,
            diagnostics,
            errors,
            timestamp: crate::utc::UtcDateTime::now().timestamp(),
        })
    }

    // =========================================================================
    // Functions that accept PRE-FETCHED data (no network calls)
    // Used by Phase 2 of run_attestation for maximum parallelism
    // =========================================================================

    /// Run self-verification using pre-fetched manifests (NO network calls).
    ///
    /// This is the fast path used after Phase 1 parallel fetch.
    async fn run_self_verification_with_manifests(
        &self,
        binary_manifest: Option<&BinaryManifest>,
        function_manifest: Option<&FunctionManifest>,
        registry_manifests: RegistryManifests,
    ) -> SelfVerificationResult {
        let version = env!("CARGO_PKG_VERSION");
        let target = current_target();

        // Which file verify runs from, and whether that is a host binary
        // that folds verify in (CIRISVerify#210).
        let module = crate::registry::self_module_path();
        let embedded_in_host = module
            .as_deref()
            .is_some_and(crate::registry::is_embedded_in_host);
        let module_path = module.map(|p| p.display().to_string());

        // Compute our own binary hash
        let binary_hash = match compute_self_hash() {
            Ok(h) => h,
            Err(e) => {
                warn!("Failed to compute self hash: {}", e);
                return SelfVerificationResult {
                    module_path,
                    embedded_in_host,
                    host_build: None,
                    binary_valid: false,
                    functions_valid: false,
                    valid: false,
                    binary_version: version.to_string(),
                    target: target.to_string(),
                    binary_hash: String::new(),
                    expected_hash: None,
                    functions_checked: 0,
                    functions_passed: 0,
                    registry_reachable: false,
                    registry_manifests: Some(registry_manifests),
                    error: Some(format!("Failed to compute self hash: {}", e)),
                };
            },
        };

        info!(
            "Self-verification (pre-fetched): version={}, target={}, hash={}...",
            version,
            target,
            &binary_hash[..std::cmp::min(16, binary_hash.len())]
        );

        // Binary hash verification using pre-fetched manifest
        let (binary_valid, expected_hash, available_targets) = if let Some(manifest) =
            binary_manifest
        {
            let available_targets: Vec<String> = manifest.binaries.keys().cloned().collect();
            if let Some(expected) = manifest.binaries.get(target) {
                let expected_clean = expected.strip_prefix("sha256:").unwrap_or(expected);
                let matches = binary_hash == expected_clean;
                info!(
                    "Binary check (pre-fetched): target={}, matches={}",
                    target, matches
                );
                (matches, Some(expected_clean.to_string()), available_targets)
            } else {
                if embedded_in_host {
                    debug!(
                            "Binary check (pre-fetched): no hash for target={}, available={:?} (embedded in host)",
                            target, available_targets
                        );
                } else {
                    warn!(
                        "Binary check (pre-fetched): no hash for target={}, available={:?}",
                        target, available_targets
                    );
                }
                (false, None, available_targets)
            }
        } else {
            warn!("Binary check (pre-fetched): no manifest available");
            (false, None, vec![])
        };

        // Embedded in a host binary the registry (which answered) has no
        // manifest for: the registry's manifests describe verify's own
        // artifact, not this file, so neither check can pass and the function
        // offsets would be read against the wrong image. Not a pass, but not
        // a FAILED of verify's artifact either (CIRISVerify#210).
        let embedded_no_manifest = embedded_in_host && !binary_valid && binary_manifest.is_some();
        if embedded_no_manifest {
            static LOGGED: std::sync::atomic::AtomicBool =
                std::sync::atomic::AtomicBool::new(false);
            if !LOGGED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                info!(
                    module_path = module_path.as_deref().unwrap_or("unknown"),
                    binary_hash = %&binary_hash[..std::cmp::min(16, binary_hash.len())],
                    "Self-verification: {}; Level 1 not passed, function check skipped",
                    EMBEDDED_NO_MANIFEST
                );
            } else {
                debug!("Self-verification: {}", EMBEDDED_NO_MANIFEST);
            }
        }

        // Function integrity verification using pre-fetched manifest
        let (functions_valid, functions_checked, functions_passed) = if embedded_no_manifest {
            (false, 0, 0)
        } else if let Some(manifest) = function_manifest {
            let result = function_integrity::verify_functions(manifest);
            info!(
                "Function check (pre-fetched): {}/{} passed, valid={}",
                result.functions_passed, result.functions_checked, result.integrity_valid
            );
            (
                result.integrity_valid,
                result.functions_checked,
                result.functions_passed,
            )
        } else {
            warn!("Function check (pre-fetched): no manifest available");
            (false, 0, 0)
        };

        let valid = binary_valid && functions_valid;

        // Build detailed error message
        let error = if valid {
            None
        } else if embedded_no_manifest {
            Some(EMBEDDED_NO_MANIFEST.to_string())
        } else {
            let mut errors = Vec::new();
            if !binary_valid {
                if expected_hash.is_none() {
                    errors.push(format!(
                        "Binary hash not in registry for target '{}'. Available: {:?}",
                        target, available_targets
                    ));
                } else {
                    errors.push("Binary hash mismatch".to_string());
                }
            }
            if !functions_valid {
                if functions_checked == 0 {
                    errors.push(format!("No function manifest for target '{}'", target));
                } else {
                    errors.push(format!(
                        "Function integrity: {}/{} passed",
                        functions_passed, functions_checked
                    ));
                }
            }
            Some(errors.join("; "))
        };

        SelfVerificationResult {
            binary_valid,
            functions_valid,
            valid,
            binary_version: version.to_string(),
            target: target.to_string(),
            binary_hash,
            expected_hash,
            functions_checked,
            functions_passed,
            registry_reachable: binary_manifest.is_some() || function_manifest.is_some(),
            registry_manifests: Some(registry_manifests),
            error,
            module_path,
            embedded_in_host,
            host_build: None,
        }
    }

    /// Run file integrity check using pre-fetched build record (NO network calls).
    async fn run_file_integrity_with_build(
        &self,
        build: Option<&BuildRecord>,
        agent_root: &str,
        spot_count: usize,
        partial_check: bool,
    ) -> Result<IntegrityCheckResult, VerifyError> {
        let build = build.ok_or_else(|| VerifyError::HttpsError {
            message: "No build record available (pre-fetch failed)".into(),
        })?;

        info!(
            "run_file_integrity (pre-fetched): version={}, files={}, agent_root={}",
            build.version,
            build.file_manifest_json.files().len(),
            agent_root
        );

        // Convert registry manifest to file_integrity manifest
        let files_btree: BTreeMap<String, String> = build
            .file_manifest_json
            .files()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        let manifest = file_integrity::FileManifest {
            version: build.file_manifest_json.version().to_string(),
            generated_at: String::new(),
            files: files_btree,
            manifest_hash: build.file_manifest_hash.clone(),
        };

        let agent_path = Path::new(agent_root);

        // Run full or partial check based on mode
        let full_result = if partial_check {
            file_integrity::check_available(&manifest, agent_path)
        } else {
            file_integrity::check_full(&manifest, agent_path)
        };

        // Run spot check if requested (only for non-partial mode)
        let spot_result = if spot_count > 0 && !partial_check {
            Some(file_integrity::check_spot(
                &manifest, agent_path, spot_count,
            ))
        } else {
            None
        };

        Ok(IntegrityCheckResult {
            full: Some(full_result.into()),
            spot: spot_result.map(|r| r.into()),
            registry_reachable: true,
            manifest_version: Some(build.version.clone()),
        })
    }

    /// Run module integrity check using pre-fetched build record (NO network calls).
    async fn run_module_integrity_with_build(
        &self,
        build: Option<&BuildRecord>,
        agent_root: Option<&str>,
        agent_hashes: Option<&BTreeMap<String, String>>,
        excluded_extensions: &[&str],
    ) -> Result<ModuleIntegrityResult, VerifyError> {
        use std::collections::HashSet;

        let build = build.ok_or_else(|| VerifyError::HttpsError {
            message: "No build record available (pre-fetch failed)".into(),
        })?;

        let registry_files = build.file_manifest_json.files();

        info!(
            "run_module_integrity (pre-fetched): version={}, files={}, agent_hashes={}",
            build.version,
            registry_files.len(),
            agent_hashes.map(|h| h.len()).unwrap_or(0)
        );

        let mut filesystem_verified = Vec::new();
        let mut agent_verified = Vec::new();
        let mut cross_validated = Vec::new();
        let mut disk_agent_mismatch: BTreeMap<String, DiskAgentMismatch> = BTreeMap::new();
        let mut registry_mismatch: BTreeMap<String, RegistryMismatch> = BTreeMap::new();
        let mut missing = Vec::new();
        let mut unexpected = Vec::new();
        let mut excluded = Vec::new();

        let mut processed_agent_paths: HashSet<String> = HashSet::new();

        let normalize_path = |p: &str| -> String {
            p.trim_start_matches("./")
                .trim_start_matches('/')
                .to_string()
        };

        let find_agent_hash = |manifest_path: &str| -> Option<String> {
            let agent_hashes = agent_hashes?;
            let normalized = normalize_path(manifest_path);

            if let Some(h) = agent_hashes.get(&normalized) {
                return Some(h.clone());
            }
            if let Some(h) = agent_hashes.get(manifest_path) {
                return Some(h.clone());
            }

            let suffix = format!("/{}", normalized);
            for (agent_path, hash) in agent_hashes {
                if agent_path.ends_with(&suffix) || normalize_path(agent_path) == normalized {
                    return Some(hash.clone());
                }
            }

            None
        };

        // `Err` where something stands at the path and is no readable file, or
        // where the manifest names a path outside the root: no missing file.
        let disk_hash_of = |manifest_path: &str| -> Result<Option<String>, std::io::Error> {
            let Some(root) = agent_root else {
                return Ok(None);
            };
            let path = file_integrity::listed_path(Path::new(root), &normalize_path(manifest_path))
                .ok_or_else(|| std::io::Error::other("a listed path outside the root"))?;
            match file_integrity::hash_file(&path) {
                Ok(hash) => Ok(Some(hash)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            }
        };

        for (manifest_path, registry_hash) in registry_files {
            if excluded_extensions
                .iter()
                .any(|ext| manifest_path.ends_with(ext))
            {
                excluded.push(manifest_path.clone());
                continue;
            }

            let registry_hash_clean = registry_hash
                .strip_prefix("sha256:")
                .unwrap_or(registry_hash);

            let agent_hash = find_agent_hash(manifest_path);

            if agent_hash.is_some() {
                processed_agent_paths.insert(normalize_path(manifest_path));
            }

            let disk_hash = match disk_hash_of(manifest_path) {
                Ok(hash) => hash,
                Err(e) => {
                    warn!(path = %manifest_path, error = %e, "a listed file cannot be read");
                    registry_mismatch.insert(
                        manifest_path.clone(),
                        RegistryMismatch {
                            disk_hash: None,
                            agent_hash,
                            registry_hash: registry_hash_clean.to_string(),
                            source: "disk".to_string(),
                        },
                    );
                    continue;
                },
            };

            match (disk_hash.as_ref(), agent_hash.as_ref()) {
                (Some(disk), Some(agent)) => {
                    let disk_matches_registry = disk == registry_hash_clean;
                    let agent_matches_registry = agent == registry_hash_clean;
                    let disk_matches_agent = disk == agent;

                    if disk_matches_registry && agent_matches_registry && disk_matches_agent {
                        cross_validated.push(manifest_path.clone());
                    } else if !disk_matches_agent {
                        disk_agent_mismatch.insert(
                            manifest_path.clone(),
                            DiskAgentMismatch {
                                disk_hash: disk.clone(),
                                agent_hash: agent.clone(),
                                registry_hash: registry_hash_clean.to_string(),
                                registry_match: if disk_matches_registry {
                                    "disk".to_string()
                                } else if agent_matches_registry {
                                    "agent".to_string()
                                } else {
                                    "neither".to_string()
                                },
                            },
                        );
                    } else if !disk_matches_registry {
                        registry_mismatch.insert(
                            manifest_path.clone(),
                            RegistryMismatch {
                                disk_hash: Some(disk.clone()),
                                agent_hash: Some(agent.clone()),
                                registry_hash: registry_hash_clean.to_string(),
                                source: "both".to_string(),
                            },
                        );
                    }
                },
                (Some(disk), None) => {
                    if disk == registry_hash_clean {
                        filesystem_verified.push(manifest_path.clone());
                    } else {
                        registry_mismatch.insert(
                            manifest_path.clone(),
                            RegistryMismatch {
                                disk_hash: Some(disk.clone()),
                                agent_hash: None,
                                registry_hash: registry_hash_clean.to_string(),
                                source: "disk".to_string(),
                            },
                        );
                    }
                },
                (None, Some(agent)) => {
                    if agent == registry_hash_clean {
                        agent_verified.push(manifest_path.clone());
                    } else {
                        registry_mismatch.insert(
                            manifest_path.clone(),
                            RegistryMismatch {
                                disk_hash: None,
                                agent_hash: Some(agent.clone()),
                                registry_hash: registry_hash_clean.to_string(),
                                source: "agent".to_string(),
                            },
                        );
                    }
                },
                (None, None) => {
                    missing.push(manifest_path.clone());
                },
            }
        }

        if let Some(agent_hashes) = agent_hashes {
            for agent_path in agent_hashes.keys() {
                let normalized = normalize_path(agent_path);
                if !processed_agent_paths.contains(&normalized) {
                    let in_manifest = registry_files.keys().any(|mp| {
                        normalize_path(mp) == normalized
                            || mp.ends_with(&format!("/{}", normalized))
                    });
                    if !in_manifest {
                        unexpected.push(agent_path.clone());
                    }
                }
            }
        }

        // CC 3.1.2.1: no unlisted file under a directory the list occupies.
        let unlisted = agent_root.map_or_else(Vec::new, |root| {
            let listed: Vec<String> = registry_files.keys().map(|p| normalize_path(p)).collect();
            file_integrity::unlisted_python_files(
                Path::new(root),
                listed.iter().map(String::as_str),
            )
        });
        let unlisted_count = unlisted.len();
        for path in unlisted {
            if !unexpected.iter().any(|p| normalize_path(p) == path) {
                unexpected.push(path);
            }
        }

        let verified_count =
            filesystem_verified.len() + agent_verified.len() + cross_validated.len();
        let failed_count = disk_agent_mismatch.len() + registry_mismatch.len();
        // Missing files (server-only, not bundled in mobile) do NOT fail integrity:
        // a hash mismatch does. A run that verified no file at all established
        // nothing, so it does not pass either (an empty manifest, a wrong
        // `agent_root`, or a tree in which every listed file is gone). A Python
        // file on disk that the manifest does not list fails it: the agent would
        // run it. One that only the caller names is reported and does not.
        let valid = failed_count == 0 && unlisted_count == 0 && verified_count > 0;

        let summary = ModuleIntegritySummary {
            total_manifest: registry_files.len(),
            verified: verified_count,
            failed: failed_count,
            missing: missing.len(),
            excluded: excluded.len(),
            cross_validated: cross_validated.len(),
        };

        info!(
            "run_module_integrity (pre-fetched): verified={}, failed={}, missing={}",
            verified_count,
            failed_count,
            missing.len()
        );

        Ok(ModuleIntegrityResult {
            valid,
            manifest_file_count: registry_files.len(),
            filesystem_verified,
            agent_verified,
            cross_validated,
            disk_agent_mismatch,
            registry_mismatch,
            missing,
            unexpected,
            excluded,
            summary,
            manifest_version: Some(build.version.clone()),
            error: if valid {
                None
            } else if failed_count > 0 {
                Some(format!("{} files failed integrity check", failed_count))
            } else if verified_count == 0 {
                Some("no file of the manifest was verified".to_string())
            } else {
                Some(format!(
                    "{unlisted_count} Python files are not in the manifest"
                ))
            },
        })
    }
}

/// Walk `{agent_root}/{ciris_engine,ciris_adapters}` and produce a
/// `PythonModuleHashes` byte-for-byte equivalent to what mobile_main.py and
/// tools/dev/regenerate_python_hashes.py emit. Used as a fallback at Step 5/6
/// when the caller didn't pass `python_hashes` (no platform JSON producer)
/// but did pass `agent_root` — see CIRISVerify#12.
///
/// Algorithm:
///   for package in ["ciris_engine", "ciris_adapters"]:
///       for py_file in rglob "{agent_root}/{package}/**/*.py":
///           rel = py_file relative to agent_root, '/'-normalized
///           module_hashes[rel] = sha256(file_bytes).hex()
///   total_hash = sha256("\n".join(sorted("{rel}:{hash}" for rel, hash in module_hashes))).hex()
fn synthesize_python_hashes_from_disk(
    agent_root: &str,
    agent_version: &str,
) -> Result<PythonModuleHashes, std::io::Error> {
    use sha2::{Digest, Sha256};

    const PACKAGES: &[&str] = &["ciris_engine", "ciris_adapters"];

    let root = Path::new(agent_root);
    let mut module_hashes: BTreeMap<String, String> = BTreeMap::new();
    let mut all_hashes: Vec<String> = Vec::new();

    for package in PACKAGES {
        let package_path = root.join(package);
        if !package_path.is_dir() {
            // Mirrors mobile producer: missing optional package isn't fatal.
            continue;
        }
        walk_py_files(&package_path, root, &mut |rel_str: String, bytes: &[u8]| {
            let mut hasher = Sha256::new();
            hasher.update(bytes);
            let file_hash = hex::encode(hasher.finalize());
            all_hashes.push(format!("{}:{}", rel_str, file_hash));
            module_hashes.insert(rel_str, file_hash);
        })?;
    }

    all_hashes.sort();
    let combined = all_hashes.join("\n");
    let mut hasher = Sha256::new();
    hasher.update(combined.as_bytes());
    let total_hash = hex::encode(hasher.finalize());

    let module_count = module_hashes.len();
    let computed_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    Ok(PythonModuleHashes {
        total_hash,
        module_hashes,
        module_count,
        agent_version: agent_version.to_string(),
        computed_at,
    })
}

fn walk_py_files(
    dir: &Path,
    root: &Path,
    visit: &mut dyn FnMut(String, &[u8]),
) -> Result<(), std::io::Error> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            walk_py_files(&path, root, visit)?;
        } else if file_type.is_file() && path.extension().and_then(|e| e.to_str()) == Some("py") {
            let rel = path.strip_prefix(root).map_err(|_| {
                std::io::Error::other(format!(
                    "path {} not under root {}",
                    path.display(),
                    root.display()
                ))
            })?;
            let rel_str = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().to_string())
                .collect::<Vec<_>>()
                .join("/");
            let bytes = std::fs::read(&path)?;
            visit(rel_str, &bytes);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `set_host_build` serves the whole process, so the tests that set it or
    /// need it unset take turns.
    static HOST_BUILD_TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn sample_self_verification() -> SelfVerificationResult {
        SelfVerificationResult {
            binary_valid: false,
            functions_valid: false,
            valid: false,
            binary_version: "23.4.1".into(),
            target: "x86_64-unknown-linux-gnu".into(),
            binary_hash: "ab".repeat(32),
            expected_hash: Some("cd".repeat(32)),
            functions_checked: 0,
            functions_passed: 0,
            registry_reachable: true,
            registry_manifests: None,
            error: Some(EMBEDDED_NO_MANIFEST.into()),
            module_path: Some("/srv/ciris_server/_native.abi3.so".into()),
            embedded_in_host: true,
            host_build: None,
        }
    }

    fn request(host_build: Option<crate::running_build::HostBuild>) -> FullAttestationRequest {
        serde_json::from_value(serde_json::json!({
            "challenge": vec![0u8; 32],
            "skip_file_integrity": true,
            "skip_audit": true,
            "host_build": host_build,
        }))
        .unwrap()
    }

    fn offline_engine() -> UnifiedAttestationEngine {
        UnifiedAttestationEngine::new(VerifyConfig {
            probe_targets_override: Some(vec!["http://127.0.0.1:1/".to_string()]),
            ..VerifyConfig::default()
        })
        .unwrap()
    }

    /// Level 1 comes from the host's manifest: it passes only where the row
    /// stands and the running module is the manifest's, and it needs no
    /// network.
    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn level_one_reads_the_hosts_manifest() {
        use crate::running_build::{set_host_build, tests::blob_of_this_module, HostBuild};
        let _turn = HOST_BUILD_TURN.lock().await;
        let engine = offline_engine();
        let good = HostBuild {
            manifest: hex::encode(blob_of_this_module()),
            stands: true,
            standing: Some("stands".into()),
            row_id: Some("ab".repeat(32)),
        };
        let run = |b: Option<HostBuild>| {
            let engine = &engine;
            async move {
                let r = engine.run_attestation(request(b)).await.unwrap();
                r.self_verification.unwrap()
            }
        };

        let sv = run(Some(good.clone())).await;
        assert!(sv.binary_valid && sv.functions_valid && sv.valid, "{sv:?}");
        assert_eq!(sv.error, None);
        assert_eq!(sv.expected_hash.as_deref(), Some(sv.binary_hash.as_str()));
        assert_eq!((sv.functions_checked, sv.functions_passed), (1, 1));
        assert!(sv.embedded_in_host, "a test binary is a host");
        assert_eq!(
            sv.host_build.as_ref().unwrap().row_id.as_deref(),
            Some("ab".repeat(32).as_str())
        );

        // The same module under a row that does not stand.
        let sv = run(Some(HostBuild {
            stands: false,
            standing: Some("waiting:bundle".into()),
            ..good.clone()
        }))
        .await;
        assert!(!sv.binary_valid && !sv.functions_valid && !sv.valid);
        assert_eq!(
            sv.error.as_deref(),
            Some("host_build: the manifest's row does not stand (waiting:bundle)")
        );
        assert_eq!(sv.binary_hash, sv.expected_hash.unwrap());

        // Bytes that are no manifest.
        for (bytes, why) in [("zz", "not_hex"), ("a0", "build_manifest_missing_member")] {
            let sv = run(Some(HostBuild {
                manifest: bytes.into(),
                ..good.clone()
            }))
            .await;
            assert!(!sv.valid);
            assert_eq!(
                sv.error,
                Some(format!("host_build: manifest refused: {why}"))
            );
        }

        // What the process was given serves a request that carries none.
        set_host_build(Some(good.clone()));
        let sv = run(None).await;
        assert!(sv.valid, "{sv:?}");
        // The request's own comes first.
        let sv = run(Some(HostBuild {
            stands: false,
            ..good
        }))
        .await;
        assert!(!sv.valid);
        set_host_build(None);
        let sv = run(None).await;
        assert!(!sv.valid && sv.host_build.is_none());
    }

    /// A request without the member reads as before it existed.
    #[test]
    fn a_request_without_a_host_build_parses() {
        let r: FullAttestationRequest =
            serde_json::from_value(serde_json::json!({"challenge": vec![0u8; 32]})).unwrap();
        assert_eq!(r.host_build, None);
        let sv = serde_json::to_value(sample_self_verification()).unwrap();
        assert!(sv.get("host_build").is_none());
    }

    /// The two measurement fields serialize under their own names and survive
    /// a round trip.
    #[test]
    fn self_verification_round_trips_with_module_fields() {
        let sv = sample_self_verification();
        let j = serde_json::to_value(&sv).unwrap();
        assert_eq!(j["module_path"], "/srv/ciris_server/_native.abi3.so");
        assert_eq!(j["embedded_in_host"], true);
        assert_eq!(j["error"], "embedded_in_host: no manifest for host binary");
        let back: SelfVerificationResult = serde_json::from_value(j).unwrap();
        assert_eq!(back.module_path, sv.module_path);
        assert!(back.embedded_in_host);
        assert!(!back.binary_valid && !back.functions_valid && !back.valid);
    }

    /// A payload from before 23.4.1 (no `module_path` / `embedded_in_host`)
    /// still parses, to `None` / `false`.
    #[test]
    fn self_verification_parses_without_module_fields() {
        let mut j = serde_json::to_value(sample_self_verification()).unwrap();
        let obj = j.as_object_mut().unwrap();
        obj.remove("module_path");
        obj.remove("embedded_in_host");
        let back: SelfVerificationResult = serde_json::from_value(j).unwrap();
        assert_eq!(back.module_path, None);
        assert!(!back.embedded_in_host);
        let again = serde_json::to_value(&back).unwrap();
        assert!(again["module_path"].is_null());
        assert_eq!(again["embedded_in_host"], false);
    }

    #[test]
    fn test_source_check_result() {
        use crate::https::TrustRootAnswer;
        use crate::validation::{select_trust_root, source_report_from_answer};
        let validation = select_trust_root(vec![
            source_report_from_answer(
                "https://a".into(),
                Ok(TrustRootAnswer::Statements(
                    crate::trust_root::baked_statements(),
                )),
            ),
            source_report_from_answer("https://b".into(), Err("timeout".into())),
            source_report_from_answer(
                "https://c".into(),
                Ok(TrustRootAnswer::NotServed("HTTP 404".into())),
            ),
        ]);
        let result = SourceCheckResult::from(&validation);
        assert!(result.trust_root_verified());
        assert_eq!(result.verified_count(), 1);
        assert_eq!(result.sources.len(), 3);
        assert!(!result.sources[1].reachable);
        assert_eq!(result.validation_status, "PartialAgreement");
        // A host that serves the root names it exactly as the root is named.
        let root = result.trust_root.as_ref().expect("a root");
        assert!(root.baked);
        assert_eq!(
            result.sources[0].bundle_fingerprint.as_deref(),
            Some(root.bundle_fingerprint.as_str())
        );
        assert_eq!(result.sources[0].error_category, None);
        assert_eq!(result.sources[1].error_category.as_deref(), Some("timeout"));
        assert_eq!(
            result.sources[2].error_category.as_deref(),
            Some("earlier_format")
        );
        // On the wire the host entries keep their names.
        let wire = serde_json::to_value(&result).unwrap();
        assert_eq!(wire["sources"][0]["verified"], true);
        assert_eq!(wire["sources"][2]["reachable"], true);
        assert_eq!(wire["sources"][2]["verified"], false);
        assert_eq!(wire["trust_root"]["baked"], true);
        assert_eq!(wire["trust_root_verified"], true);
        assert!(wire.get("forked_bundle_fingerprints").is_none());
        // The field and the method are one fact, however the result is made.
        for made in [
            result.clone(),
            SourceCheckResult::not_run("Timeout"),
            SourceCheckResult::no_host_asked("NetworkUnavailable"),
        ] {
            assert_eq!(made.trust_root_verified, made.trust_root_verified());
        }
        assert!(!SourceCheckResult::not_run("Timeout").trust_root_verified);
    }

    #[test]
    fn test_file_check_summary() {
        let integrity = FileIntegrityResult {
            manifest_hash_check:
                crate::security::file_integrity::ManifestHashCheck::VerifiedConcatenated,
            integrity_valid: true,
            total_files: 100,
            files_checked: 100,
            files_passed: 100,
            files_failed: 0,
            files_missing: 0,
            files_unexpected: 0,
            failure_reason: String::new(),
            files_found: 100,
            partial_check: false,
            per_file_results: std::collections::BTreeMap::new(),
            unexpected_files: Vec::new(),
        };

        let summary: FileCheckSummary = integrity.into();
        assert!(summary.valid);
        assert_eq!(summary.total_files, 100);
        assert_eq!(summary.files_found, 100);
        assert!(!summary.partial_check);
    }

    #[test]
    fn test_file_check_summary_partial() {
        let integrity = FileIntegrityResult {
            manifest_hash_check:
                crate::security::file_integrity::ManifestHashCheck::VerifiedConcatenated,
            integrity_valid: true,
            total_files: 100,
            files_checked: 50,
            files_passed: 50,
            files_failed: 0,
            files_missing: 50,
            files_unexpected: 0,
            failure_reason: String::new(),
            files_found: 50,
            partial_check: true,
            per_file_results: std::collections::BTreeMap::new(),
            unexpected_files: Vec::new(),
        };

        let summary: FileCheckSummary = integrity.into();
        assert!(summary.valid);
        assert_eq!(summary.total_files, 100);
        assert_eq!(summary.files_found, 50);
        assert_eq!(summary.files_missing, 50);
        assert!(summary.partial_check);
    }

    /// Algorithm parity check: synthesize_python_hashes_from_disk must produce
    /// the same module_hashes / total_hash that mobile_main.py:_save_hashes_to_file
    /// and tools/dev/regenerate_python_hashes.py emit for the same source tree.
    /// Reference algorithm:
    ///   for package in ["ciris_engine", "ciris_adapters"]:
    ///     for py_file in (root/package).rglob("*.py"):
    ///       rel = py_file.relative_to(root).replace("\\", "/")
    ///       module_hashes[rel] = sha256(file.read()).hexdigest()
    ///   total_hash = sha256("\n".join(sorted(f"{rel}:{h}" for rel,h in items))).hexdigest()
    #[test]
    fn synthesized_python_hashes_match_canonical_algorithm() {
        use sha2::{Digest, Sha256};
        use std::fs;

        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();

        let files: &[(&str, &[u8])] = &[
            ("ciris_engine/__init__.py", b"# engine init\n"),
            ("ciris_engine/core.py", b"def core():\n    return 42\n"),
            (
                "ciris_engine/logic/services.py",
                b"# nested module\nclass S: pass\n",
            ),
            ("ciris_adapters/__init__.py", b""),
            ("ciris_adapters/api.py", b"# adapter\n"),
            // Non-package files MUST be ignored (parity with mobile producer).
            ("README.md", b"# noise\n"),
            ("ciris_engine/notes.txt", b"text noise\n"),
            ("other_package/foo.py", b"# wrong package, ignore\n"),
        ];

        for (rel, contents) in files {
            let path = root.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, contents).unwrap();
        }

        let result = synthesize_python_hashes_from_disk(root.to_str().unwrap(), "test-1.2.3")
            .expect("synthesize ok");

        // Reference computation: only files under PACKAGES that end in .py.
        let mut expected_module_hashes: BTreeMap<String, String> = BTreeMap::new();
        let mut expected_all: Vec<String> = Vec::new();
        for (rel, contents) in files {
            let parts: Vec<&str> = rel.splitn(2, '/').collect();
            if parts.len() != 2 {
                continue;
            }
            let pkg = parts[0];
            if pkg != "ciris_engine" && pkg != "ciris_adapters" {
                continue;
            }
            if !rel.ends_with(".py") {
                continue;
            }
            let mut hasher = Sha256::new();
            hasher.update(contents);
            let h = hex::encode(hasher.finalize());
            expected_all.push(format!("{}:{}", rel, h));
            expected_module_hashes.insert(rel.to_string(), h);
        }
        expected_all.sort();
        let mut hasher = Sha256::new();
        hasher.update(expected_all.join("\n").as_bytes());
        let expected_total = hex::encode(hasher.finalize());

        assert_eq!(result.module_count, 5, "must hash 5 .py files in PACKAGES");
        assert_eq!(result.module_hashes.len(), 5);
        assert_eq!(result.module_hashes, expected_module_hashes);
        assert_eq!(
            result.total_hash, expected_total,
            "total_hash must match canonical algorithm byte-for-byte"
        );
        assert_eq!(result.agent_version, "test-1.2.3");
        assert!(result.computed_at > 0);

        // Non-package and non-.py files must be excluded.
        assert!(!result.module_hashes.contains_key("README.md"));
        assert!(!result.module_hashes.contains_key("ciris_engine/notes.txt"));
        assert!(!result.module_hashes.contains_key("other_package/foo.py"));
    }

    #[test]
    fn synthesize_returns_zero_modules_when_packages_absent() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        // No ciris_engine/ or ciris_adapters/ directories at all.
        std::fs::write(root.join("README.md"), b"# nothing here\n").unwrap();

        let result = synthesize_python_hashes_from_disk(root.to_str().unwrap(), "v0")
            .expect("synthesize ok");

        assert_eq!(result.module_count, 0);
        assert!(result.module_hashes.is_empty());
        // Empty input → sha256("") → known constant.
        assert_eq!(
            result.total_hash,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    /// Cross-language parity: against a real CIRISAgent source tree, our synthesizer
    /// must produce the same total_hash and module count as the canonical Python
    /// producer (tools/dev/regenerate_python_hashes.py / mobile_main.py).
    ///
    /// Ignored by default (requires CIRISAgent checkout + python-precomputed JSON).
    /// Run with: `cargo test -p ciris-verify-core --lib unified::tests::cross_language_parity_against_real_agent_tree -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn cross_language_parity_against_real_agent_tree() {
        let agent_root = "/home/emoore/CIRISAgent";
        let json_path = "/home/emoore/CIRISAgent/startup_python_hashes.json";

        if !Path::new(agent_root).exists() || !Path::new(json_path).exists() {
            eprintln!("SKIP: requires {} and {}", agent_root, json_path);
            return;
        }

        let py_json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(json_path).expect("read python json"))
                .expect("parse python json");
        let py_total = py_json["total_hash"].as_str().expect("python total_hash");
        let py_count = py_json["modules_hashed"]
            .as_u64()
            .expect("python modules_hashed") as usize;
        let py_modules = py_json["module_hashes"]
            .as_object()
            .expect("python module_hashes");

        let rust = synthesize_python_hashes_from_disk(agent_root, "parity-test")
            .expect("rust synthesize ok");

        eprintln!("python: total={} modules={}", py_total, py_count);
        eprintln!(
            "rust:   total={} modules={}",
            rust.total_hash, rust.module_count
        );

        assert_eq!(rust.module_count, py_count, "module count mismatch");
        assert_eq!(rust.total_hash, py_total, "total_hash mismatch");
        assert_eq!(rust.module_hashes.len(), py_modules.len());
        for (k, v) in py_modules {
            let py_hash = v.as_str().unwrap();
            let rust_hash = rust
                .module_hashes
                .get(k)
                .unwrap_or_else(|| panic!("rust missing module {}", k));
            assert_eq!(rust_hash, py_hash, "hash mismatch for {}", k);
        }
    }

    #[test]
    fn synthesize_handles_only_one_package() {
        use sha2::{Digest, Sha256};
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        let pkg = root.join("ciris_engine");
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::write(pkg.join("a.py"), b"x = 1\n").unwrap();

        let result = synthesize_python_hashes_from_disk(root.to_str().unwrap(), "v1")
            .expect("synthesize ok");

        assert_eq!(result.module_count, 1);
        let mut hasher = Sha256::new();
        hasher.update(b"x = 1\n");
        let file_hash = hex::encode(hasher.finalize());
        assert_eq!(
            result.module_hashes.get("ciris_engine/a.py"),
            Some(&file_hash)
        );

        let mut th = Sha256::new();
        th.update(format!("ciris_engine/a.py:{}", file_hash).as_bytes());
        assert_eq!(result.total_hash, hex::encode(th.finalize()));
    }

    /// CIRISVerify#50/#52 v4.8.0: Probe must fast-fail on a refused
    /// connection so `run_attestation` returns well under
    /// `NETWORK_UNAVAILABLE_BUDGET` instead of waiting for the outer
    /// 15s ceiling. v4.8.0 uses `probe_targets_override` so the
    /// FALLBACK_REGISTRY_URLS don't accidentally make the probe
    /// pass via real internet endpoints in CI.
    #[tokio::test]
    async fn probe_returns_false_on_refused_connection_within_budget() {
        let config = VerifyConfig {
            // All targets unreachable - kernel returns ECONNREFUSED immediately.
            probe_targets_override: Some(vec!["http://127.0.0.1:1/".to_string()]),
            ..VerifyConfig::default()
        };
        let engine = UnifiedAttestationEngine::new(config).expect("engine ok");

        let start = std::time::Instant::now();
        let reachable = engine.probe_network_reachability().await;
        let elapsed = start.elapsed();

        assert!(!reachable, "loopback:1 must not be reachable");
        assert!(
            elapsed < NETWORK_PROBE_TIMEOUT + Duration::from_millis(500),
            "fast-fail must be near-instant on ECONNREFUSED, got {:?}",
            elapsed
        );
    }

    /// CIRISVerify#50/#52 v4.8.0: Probe must time out (not hang) when
    /// an endpoint silently drops packets - bounded by
    /// `NETWORK_PROBE_TIMEOUT`.
    #[tokio::test]
    async fn probe_returns_false_within_budget_on_blackhole() {
        let config = VerifyConfig {
            // TEST-NET-1 (RFC 5737) - never routes anywhere.
            probe_targets_override: Some(vec!["http://192.0.2.1/".to_string()]),
            ..VerifyConfig::default()
        };
        let engine = UnifiedAttestationEngine::new(config).expect("engine ok");

        let start = std::time::Instant::now();
        let reachable = engine.probe_network_reachability().await;
        let elapsed = start.elapsed();

        assert!(!reachable, "TEST-NET-1 must not be reachable");
        // Allow a small grace window above the probe budget for tokio
        // scheduler overhead under CI parallel load.
        assert!(
            elapsed < NETWORK_PROBE_TIMEOUT + Duration::from_secs(1),
            "probe must time-bound at NETWORK_PROBE_TIMEOUT, got {:?}",
            elapsed
        );
    }

    /// CIRISVerify#52 v4.8.0: When one target blackholes but another
    /// is reachable on loopback, the probe must return `true` well
    /// under the probe budget (parallel race wins on first success).
    /// This is the structural fix for the S21U/Verizon scenario where
    /// `api.registry.*`'s Vultr IP blackholes but us.* / eu.* are
    /// reachable.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn probe_returns_true_when_one_of_many_targets_is_reachable() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;
        // Stand up a loopback listener that does a real HTTP read-then-write
        // half-duplex exchange. The hand-rolled "just write" version of this
        // worked on Linux but raced badly on Windows under nextest — Windows
        // requires us to consume the request bytes before the response is
        // visible to the client. Mirrors `one_shot_status_server` in registry.rs.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let (read_half, mut write_half) = sock.split();
                let mut reader = BufReader::new(read_half);
                let mut line = String::new();
                if reader.read_line(&mut line).await.is_err() {
                    return;
                }
                loop {
                    let mut h = String::new();
                    if reader.read_line(&mut h).await.is_err() {
                        return;
                    }
                    if h == "\r\n" || h.is_empty() {
                        break;
                    }
                }
                let _ = write_half
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });

        let config = VerifyConfig {
            probe_targets_override: Some(vec![
                "http://192.0.2.1/".to_string(),     // blackhole
                format!("http://127.0.0.1:{port}/"), // reachable
            ]),
            ..VerifyConfig::default()
        };
        let engine = UnifiedAttestationEngine::new(config).expect("engine ok");

        let start = std::time::Instant::now();
        let reachable = engine.probe_network_reachability().await;
        let elapsed = start.elapsed();

        assert!(
            reachable,
            "one reachable endpoint among many must win the race"
        );
        // Loopback responder should beat the blackhole's 2s probe budget
        // by a wide margin. Generous slack for Windows CI scheduler jitter.
        assert!(
            elapsed < Duration::from_millis(1500),
            "race winner should resolve fast, got {:?}",
            elapsed
        );
    }

    /// CIRISVerify#56 v4.8.1: A registry endpoint that responds HTTP 401
    /// (auth required) proves the network path works — DNS resolved,
    /// TCP connected, TLS handshake completed, server responded. The
    /// v4.8.0 mobile probe used `mobile_http::check_status` (2xx-only)
    /// and misclassified 401 as "unreachable," leaving every Android
    /// device stuck at attestation level 0 on healthy networks. This
    /// test locks the "any HTTP response = reachable" contract on the
    /// desktop probe path; the mobile-side fix is in
    /// `mobile_http::probe_reachability`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn probe_returns_true_when_endpoint_returns_401() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // Loopback responder that consumes the request then returns 401
        // (mirrors the real registry's behavior on bare-hostname GET).
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let (read_half, mut write_half) = sock.split();
                let mut reader = BufReader::new(read_half);
                let mut line = String::new();
                if reader.read_line(&mut line).await.is_err() {
                    return;
                }
                loop {
                    let mut h = String::new();
                    if reader.read_line(&mut h).await.is_err() {
                        return;
                    }
                    if h == "\r\n" || h.is_empty() {
                        break;
                    }
                }
                let _ = write_half
                    .write_all(
                        b"HTTP/1.1 401 Unauthorized\r\n\
                          WWW-Authenticate: Bearer\r\n\
                          Content-Length: 0\r\n\r\n",
                    )
                    .await;
            }
        });

        let config = VerifyConfig {
            probe_targets_override: Some(vec![format!("http://127.0.0.1:{port}/")]),
            ..VerifyConfig::default()
        };
        let engine = UnifiedAttestationEngine::new(config).expect("engine ok");

        let reachable = engine.probe_network_reachability().await;
        assert!(
            reachable,
            "HTTP 401 from the endpoint proves network reachability — \
             registry's auth-required response is NOT 'unreachable'"
        );
    }

    /// CIRISVerify#56 v4.8.1: When the network probe short-circuits to
    /// "network_unavailable," `self_verification` MUST still be populated
    /// with the locally-computed binary hash. The local check has zero
    /// dependency on registry reachability — nulling it conflates a
    /// network outage with a binary tampering signal and propagates to
    /// CIRISAgent#862's fleet-wide shutdown cascade.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn network_unavailable_preserves_local_self_verification() {
        let config = VerifyConfig {
            probe_targets_override: Some(vec!["http://127.0.0.1:1/".to_string()]),
            ..VerifyConfig::default()
        };
        let engine = UnifiedAttestationEngine::new(config).expect("engine ok");

        let request = FullAttestationRequest {
            challenge: vec![0u8; 32],
            agent_version: None,
            agent_root: None,
            spot_check_count: 0,
            audit_entries: None,
            portal_key_id: None,
            skip_registry: false,
            skip_file_integrity: true,
            skip_audit: true,
            key_fingerprint: None,
            partial_file_check: false,
            python_hashes: None,
            expected_python_hash: None,
            agent_project: None,
            host_build: None,
            network_timeout_ms: None,
        };

        let result = engine.run_attestation(request).await.expect("attestation");

        assert_eq!(
            result.registry_key_status, "network_unavailable",
            "loopback:1 must trigger the fast-fail path"
        );
        let sv = result
            .self_verification
            .expect("self_verification must NOT be None on network-unavailable path");
        assert!(
            !sv.binary_hash.is_empty(),
            "binary_hash is locally computed; network outage does not null it"
        );
        assert!(
            !sv.binary_version.is_empty(),
            "binary_version is locally known (env! CARGO_PKG_VERSION)"
        );
        assert!(
            !sv.target.is_empty(),
            "target is locally known (current_target())"
        );
        assert_eq!(
            sv.expected_hash, None,
            "expected_hash is None when manifest is unavailable — local hash stands on its own"
        );
    }

    /// A loopback host that answers one request with `200 OK`.
    async fn answering_host() -> String {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let (read_half, mut write_half) = sock.split();
                let mut reader = BufReader::new(read_half);
                // The request is read to its blank line before the answer is
                // written: Windows shows the client nothing otherwise.
                loop {
                    let mut line = String::new();
                    match reader.read_line(&mut line).await {
                        Ok(n) if n > 0 && line != "\r\n" => {},
                        _ => break,
                    }
                }
                let _ = write_half
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });
        format!("http://127.0.0.1:{port}")
    }

    /// A loopback host that accepts every connection and never answers. It
    /// reports how long each caller stayed before it hung up.
    async fn silent_host() -> (String, tokio::sync::mpsc::UnboundedReceiver<Duration>) {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (stayed, report) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let stayed = stayed.clone();
                tokio::spawn(async move {
                    let since = std::time::Instant::now();
                    let mut buf = [0u8; 1024];
                    while matches!(sock.read(&mut buf).await, Ok(n) if n > 0) {}
                    let _ = stayed.send(since.elapsed());
                });
            }
        });
        (format!("http://127.0.0.1:{port}"), report)
    }

    /// A loopback host that answers every request with `status` and no body.
    async fn host_saying(status: &'static str) -> String {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (read_half, mut write_half) = sock.split();
                    let mut reader = BufReader::new(read_half);
                    loop {
                        let mut line = String::new();
                        match reader.read_line(&mut line).await {
                            Ok(n) if n > 0 && line != "\r\n" => {},
                            _ => break,
                        }
                    }
                    let answer = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = write_half.write_all(answer.as_bytes()).await;
                });
            }
        });
        format!("http://127.0.0.1:{port}")
    }

    /// An engine that asks `host` and nothing on the internet.
    fn engine_asking(
        host: &str,
        registry_client: Option<ResilientRegistryClient>,
    ) -> UnifiedAttestationEngine {
        let config = VerifyConfig {
            probe_targets_override: Some(vec![host.to_string()]),
            ..VerifyConfig::default()
        };
        UnifiedAttestationEngine {
            trust_root_validator: TrustRootValidator::new(vec![host.to_string()], config.timeout),
            registry_client,
            config,
        }
    }

    /// "There is no manifest for this version" and "nobody answered" both
    /// leave `registry_reachable` false. The added member tells them apart.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn not_published_is_told_from_no_answer() {
        let _turn = HOST_BUILD_TURN.lock().await;
        for (status, said) in [
            ("404 Not Found", RegistryManifests::NotPublished),
            ("500 Internal Server Error", RegistryManifests::NoAnswer),
        ] {
            let host = host_saying(status).await;
            let registry = ResilientRegistryClient::new(&host, &[], Duration::from_secs(2));
            let engine = engine_asking(&host, Some(registry.unwrap()));
            let result = engine.run_attestation(request(None)).await.unwrap();
            let sv = result.self_verification.unwrap();
            assert_eq!(sv.registry_manifests, Some(said), "{status}");
            assert!(!sv.registry_reachable);
        }
    }

    #[test]
    fn one_manifest_that_is_not_published_decides() {
        use RegistryManifests::{Found, NoAnswer, NotPublished};
        let of = |binary: Result<(), _>, function: Result<(), _>| {
            RegistryManifests::of(&binary, &function)
        };
        assert_eq!(of(Ok(()), Ok(())), Found);
        assert_eq!(of(Ok(()), Err(NotPublished)), NotPublished);
        assert_eq!(of(Err(NoAnswer), Err(NotPublished)), NotPublished);
        assert_eq!(of(Ok(()), Err(NoAnswer)), NoAnswer);
        assert_eq!(
            serde_json::to_value([Found, NotPublished, NoAnswer]).unwrap(),
            serde_json::json!(["found", "not_published", "no_answer"])
        );
        // A payload of an earlier version has no such member.
        let mut earlier = serde_json::to_value(sample_self_verification()).unwrap();
        assert!(earlier.get("registry_manifests").is_none());
        earlier["registry_reachable"] = false.into();
        let read: SelfVerificationResult = serde_json::from_value(earlier).unwrap();
        assert_eq!(read.registry_manifests, None);
    }

    /// A host that accepts a connection and then says nothing holds a fetch
    /// for its whole request timeout. Under the caller's network budget it
    /// costs that fetch alone: the call returns when the budget ends, and
    /// the result keeps the local checks.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_silent_host_costs_its_fetch_and_not_the_local_checks() {
        let probe_target = answering_host().await;
        let (silent, mut report) = silent_host().await;
        let config = VerifyConfig {
            probe_targets_override: Some(vec![probe_target]),
            ..VerifyConfig::default()
        };
        let engine = UnifiedAttestationEngine {
            trust_root_validator: TrustRootValidator::new(vec![silent.clone()], config.timeout),
            // No registry client: the test asks no host on the internet.
            registry_client: None,
            config,
        };
        let request: FullAttestationRequest = serde_json::from_value(serde_json::json!({
            "challenge": vec![0u8; 32],
            "skip_file_integrity": true,
            "skip_audit": true,
            "network_timeout_ms": 300,
        }))
        .unwrap();

        let result = engine.run_attestation(request).await.expect("attestation");

        // Under its own limits the engine stays with the silent host for 8
        // seconds. The host's own clock is read, since the call's whole time
        // holds the local checks too.
        let stayed = tokio::time::timeout(Duration::from_secs(30), report.recv())
            .await
            .expect("the engine hung up")
            .expect("one caller");
        assert!(stayed < Duration::from_secs(4), "stayed {stayed:?}");
        // The probe passed, so this is not the fast-fail result.
        assert_eq!(result.registry_key_status, "not_checked");
        let host = &result.sources.sources[0];
        assert_eq!(host.endpoint, silent);
        assert!(!host.reachable);
        assert_eq!(host.error_category.as_deref(), Some("timeout"));
        // The build's own genesis is still the root.
        assert!(result.sources.trust_root_verified());
        assert!(result.self_verification.is_some(), "the local check ran");
    }

    /// The budget covers the probe as well: a probe target that says
    /// nothing is not waited on for the probe's own two seconds, and the
    /// call ends as it does with no network.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_network_budget_ends_the_probe() {
        let (probe_target, _report) = silent_host().await;
        let config = VerifyConfig {
            probe_targets_override: Some(vec![probe_target]),
            ..VerifyConfig::default()
        };
        let engine = UnifiedAttestationEngine::new(config).expect("engine ok");

        let start = std::time::Instant::now();
        let reachable = within_budget(
            Some(Duration::from_millis(200)),
            engine.probe_network_reachability(),
        )
        .await;
        let elapsed = start.elapsed();
        assert_eq!(reachable, None, "no answer within the budget");
        assert!(
            elapsed < NETWORK_PROBE_TIMEOUT - Duration::from_secs(1),
            "took {elapsed:?}"
        );

        let request: FullAttestationRequest = serde_json::from_value(serde_json::json!({
            "challenge": vec![0u8; 32],
            "skip_file_integrity": true,
            "skip_audit": true,
            "network_timeout_ms": 200,
        }))
        .unwrap();
        let result = engine.run_attestation(request).await.expect("attestation");
        assert_eq!(result.registry_key_status, "network_unavailable");
        assert!(result.self_verification.is_some(), "the local check ran");
    }

    /// The member is optional, and no value of it stops the call or
    /// panics: one past what an instant can hold is no budget, and one an
    /// instant can hold is far off.
    #[tokio::test]
    async fn the_network_budget_is_optional() {
        let request: FullAttestationRequest =
            serde_json::from_value(serde_json::json!({ "challenge": vec![0u8; 32] })).unwrap();
        assert_eq!(request.network_timeout_ms, None);
        assert_eq!(budget_left(None), None);
        assert_eq!(within_budget(None, async { 7 }).await, Some(7));

        let now = std::time::Instant::now();
        let far = now.checked_add(Duration::from_millis(u64::MAX));
        assert!(budget_left(far).is_none_or(|left| left > Duration::from_secs(3600)));
        assert_eq!(within_budget(budget_left(far), async { 7 }).await, Some(7));
        assert_eq!(
            within_budget(Some(Duration::MAX), async { 7 }).await,
            Some(7)
        );

        // A budget already spent leaves nothing, and is not negative.
        if let Some(past) = now.checked_sub(Duration::from_secs(1)) {
            assert_eq!(budget_left(Some(past)), Some(Duration::ZERO));
        }
    }

    /// CIRISVerify#50: The network_unavailable partial result must
    /// carry the canonical opaque-failure shape - same field names
    /// the timeout-fallback uses, distinct status string.
    ///
    /// v4.8.1 (CIRISVerify#56): `self_verification` field is now
    /// pass-through — callers populate it from a real local-only
    /// self-verification run before calling this. Asserting `None`
    /// here is a pure shape check (the bypass path); the
    /// `network_unavailable_preserves_local_self_verification` test
    /// covers the wired-up behavior.
    #[test]
    fn network_unavailable_result_shape_is_canonical() {
        let engine = UnifiedAttestationEngine::new(VerifyConfig::default()).expect("engine ok");
        let result = engine.network_unavailable_result(Duration::from_millis(1234), None);

        assert!(!result.valid);
        assert_eq!(result.level, 0);
        assert!(result.level_pending);
        assert_eq!(result.registry_key_status, "network_unavailable");
        assert_eq!(result.sources.validation_status, "NetworkUnavailable");
        assert!(result.sources.sources.is_empty());
        // The root is the build's own genesis: no network is needed to read
        // it, so the network being down does not take it away.
        assert!(result.sources.trust_root_verified());
        assert!(result.sources.trust_root.as_ref().is_some_and(|r| r.baked));
        assert_eq!(result.checks_passed, 0);
        assert_eq!(result.checks_total, 0);
        assert!(result.diagnostics.contains("Network unavailable"));
    }

    /// A build record over `files`, as the registry answers one.
    fn build_record(files: &[(&str, &str)]) -> BuildRecord {
        let files: serde_json::Map<String, serde_json::Value> = files
            .iter()
            .map(|(path, hash)| ((*path).to_string(), serde_json::json!(hash)))
            .collect();
        serde_json::from_value(serde_json::json!({
            "build_id": "b",
            "version": "9.9.9",
            "build_hash": "",
            "file_manifest_hash": "",
            "file_manifest_count": files.len(),
            "file_manifest_json": { "version": "9.9.9", "files": files },
            "registered_at": 0,
        }))
        .expect("a build record")
    }

    /// A kept answer stands in for a host that did not answer, and only for
    /// the same thing. A host that says there is none ends it.
    #[test]
    fn a_kept_answer_stands_in_only_for_the_same_build() {
        use RegistryManifests::{NoAnswer, NotPublished};
        let mut slot: Option<Kept<u8>> = None;
        let mut ask = |fetched, of: &str| fetched_or_kept(fetched, &mut slot, "x", of.to_string());

        assert_eq!(ask(Err(NoAnswer), "agent 1"), None);
        assert_eq!(ask(Ok(1), "agent 1"), Some(1));
        assert_eq!(ask(Err(NoAnswer), "agent 1"), Some(1));
        // Another version, or another project: nothing kept, and the kept copy
        // stays what it is.
        assert_eq!(ask(Err(NoAnswer), "agent 2"), None);
        assert_eq!(ask(Err(NotPublished), "agent 2"), None);
        assert_eq!(ask(Err(NoAnswer), "agent 1"), Some(1));
        // Withdrawn: gone for good, also once the hosts are out of reach again.
        assert_eq!(ask(Err(NotPublished), "agent 1"), None);
        assert_eq!(ask(Err(NoAnswer), "agent 1"), None);
        // The newest answer replaces the one before it.
        assert_eq!(ask(Ok(2), "agent 2"), Some(2));
        assert_eq!(ask(Ok(3), "agent 3"), Some(3));
        assert_eq!(ask(Err(NoAnswer), "agent 2"), None);
    }

    /// What stands under a directory the manifest names and is not listed
    /// fails the check: the agent would run it. So does a listed path that
    /// holds something other than a readable file.
    #[tokio::test]
    async fn module_integrity_looks_on_disk_for_what_the_manifest_leaves_out() {
        use sha2::{Digest, Sha256};

        let engine = UnifiedAttestationEngine::new(VerifyConfig::default()).expect("engine ok");
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap();
        let hash = hex::encode(Sha256::digest(b"print(1)\n"));
        std::fs::create_dir_all(dir.path().join("engine/data")).unwrap();
        std::fs::create_dir_all(dir.path().join("other_package")).unwrap();
        for path in [
            "engine/core.py",
            "engine/data/tables.py",
            "other_package/x.py",
        ] {
            std::fs::write(dir.path().join(path), b"print(1)\n").unwrap();
        }
        let build = build_record(&[
            ("engine/core.py", &hash),
            ("engine/data/tables.py", &format!("sha256:{hash}")),
        ]);
        let run = |agent: Option<BTreeMap<String, String>>| {
            let (engine, build) = (&engine, &build);
            async move {
                engine
                    .run_module_integrity_with_build(Some(build), Some(root), agent.as_ref(), &[])
                    .await
                    .unwrap()
            }
        };
        let result = run(None).await;
        assert!(result.valid, "{:?}", result.error);
        assert!(result.unexpected.is_empty(), "{:?}", result.unexpected);

        // A name only the caller sends is reported and fails nothing.
        let sent = BTreeMap::from([("engine/gone.py".to_string(), hash.clone())]);
        let result = run(Some(sent)).await;
        assert!(result.valid);
        assert_eq!(result.unexpected, ["engine/gone.py"]);

        // The same file named by the caller and found on disk is one entry.
        std::fs::write(dir.path().join("engine/data/added.py"), b"evil()\n").unwrap();
        let sent = BTreeMap::from([("./engine/data/added.py".to_string(), hash.clone())]);
        let result = run(Some(sent)).await;
        assert!(!result.valid);
        assert_eq!(result.unexpected, ["./engine/data/added.py"]);
        assert_eq!(
            result.error.as_deref(),
            Some("1 Python files are not in the manifest")
        );
        std::fs::remove_file(dir.path().join("engine/data/added.py")).unwrap();

        // A directory in the place of a listed file is no missing file.
        std::fs::remove_file(dir.path().join("engine/core.py")).unwrap();
        std::fs::create_dir(dir.path().join("engine/core.py")).unwrap();
        let sent = BTreeMap::from([("engine/core.py".to_string(), hash.clone())]);
        let result = run(Some(sent)).await;
        assert!(!result.valid);
        assert!(result.missing.is_empty() && result.agent_verified.is_empty());
        assert!(result.registry_mismatch.contains_key("engine/core.py"));
    }

    /// Hashes with nothing to compare them with are recorded: not valid, no
    /// module passed, and no check counted or failed.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn python_hashes_with_nothing_to_compare_are_not_a_pass() {
        let engine = engine_asking(&host_saying("404 Not Found").await, None);
        let run = |expected: Option<&str>| {
            let request: FullAttestationRequest = serde_json::from_value(serde_json::json!({
                "challenge": vec![0u8; 32],
                "skip_file_integrity": true,
                "skip_audit": true,
                "python_hashes": {
                    "total_hash": "ab".repeat(32),
                    "module_hashes": { "engine/core.py": "cd".repeat(32) },
                    "module_count": 1,
                    "agent_version": "9.9.9",
                    "computed_at": 0,
                },
                "expected_python_hash": expected,
            }))
            .unwrap();
            let engine = &engine;
            async move { engine.run_attestation(request).await.expect("attestation") }
        };

        let recorded = run(None).await;
        let python = recorded.python_integrity.as_ref().unwrap();
        assert_eq!(python.verification_mode, "record_only");
        assert!(!python.valid && !python.total_hash_valid);
        assert_eq!((python.modules_passed, python.modules_failed), (0, 0));
        assert!(python.error.as_deref().unwrap().starts_with("not checked"));
        assert!(
            !recorded.errors.iter().any(|e| e.contains("Python")),
            "{:?}",
            recorded.errors
        );

        let equal = "ab".repeat(32);
        let matched = run(Some(&equal)).await;
        let python = matched.python_integrity.as_ref().unwrap();
        assert_eq!(python.verification_mode, "total_hash_only");
        assert!(python.valid);
        assert_eq!(python.modules_passed, 1);
        assert_eq!(matched.checks_total, recorded.checks_total + 1);

        let other = run(Some("00")).await;
        let python = other.python_integrity.as_ref().unwrap();
        assert!(!python.valid);
        assert_eq!(python.modules_passed, 0);
        assert!(other.errors.iter().any(|e| e.contains("Total hash")));
    }

    /// The agent-file check passes only when it verified a file. Files that
    /// are absent do not fail it; a run in which nothing was verified (no file
    /// listed, or none of the listed files present) established nothing.
    #[tokio::test]
    async fn module_integrity_that_verified_nothing_does_not_pass() {
        use sha2::{Digest, Sha256};

        let engine = UnifiedAttestationEngine::new(VerifyConfig::default()).expect("engine ok");
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("present.py"), b"print(1)\n").unwrap();
        let hash = hex::encode(Sha256::digest(b"print(1)\n"));
        let root = dir.path().to_str().unwrap();

        // One listed file present and matching, one absent: passes.
        let build = build_record(&[("present.py", &hash), ("server_only.py", "00")]);
        let result = engine
            .run_module_integrity_with_build(Some(&build), Some(root), None, &[])
            .await
            .unwrap();
        assert!(result.valid, "{:?}", result.error);
        assert_eq!(result.summary.verified, 1);
        assert_eq!(result.summary.missing, 1);

        // Every listed file absent: nothing verified, so no pass.
        let build = build_record(&[("gone.py", &hash), ("also_gone.py", "00")]);
        let result = engine
            .run_module_integrity_with_build(Some(&build), Some(root), None, &[])
            .await
            .unwrap();
        assert!(!result.valid);
        assert_eq!(result.summary.verified, 0);
        assert_eq!(result.summary.failed, 0);
        assert_eq!(
            result.error.as_deref(),
            Some("no file of the manifest was verified")
        );

        // A manifest that lists no file: no pass.
        let build = build_record(&[]);
        let result = engine
            .run_module_integrity_with_build(Some(&build), Some(root), None, &[])
            .await
            .unwrap();
        assert!(!result.valid);

        // A listed file whose bytes differ: fails, and says so.
        let build = build_record(&[("present.py", "11")]);
        let result = engine
            .run_module_integrity_with_build(Some(&build), Some(root), None, &[])
            .await
            .unwrap();
        assert!(!result.valid);
        assert_eq!(result.summary.failed, 1);
    }

    /// CIRISVerify#60: `boundary_degraded` round-trips through JSON (the
    /// agent reads it off the serialized attestation result) and is a
    /// real field on `KeyAttestationResult`.
    #[test]
    fn boundary_degraded_serializes_on_key_attestation() {
        let ka = KeyAttestationResult {
            key_type: "portal".into(),
            hardware_type: "SoftwareOnly".into(),
            hardware_platform: Some(
                ciris_keyring::HardwareType::SoftwareOnly
                    .as_platform()
                    .to_string(),
            ),
            has_valid_signature: true,
            binary_version: "5.0.0".into(),
            running_in_vm: false,
            classical_signature: String::new(),
            pqc_available: true,
            hardware_backed: false,
            boundary_degraded: true,
            storage_mode: "Software".into(),
            ed25519_fingerprint: "fp".into(),
            mldsa_fingerprint: None,
            registry_key_status: "active".into(),
            platform_os: "linux".into(),
        };
        let json = serde_json::to_value(&ka).unwrap();
        assert_eq!(json["boundary_degraded"], serde_json::json!(true));
        // Legacy JSON without the field deserializes with the serde
        // default (false) — no wire break for old producers.
        let legacy: KeyAttestationResult = serde_json::from_value(serde_json::json!({
            "key_type": "portal", "hardware_type": "TPM", "has_valid_signature": true,
            "binary_version": "4.0.0", "running_in_vm": false, "pqc_available": true,
            "hardware_backed": true,
        }))
        .unwrap();
        assert!(!legacy.boundary_degraded, "missing field defaults to false");
    }

    /// CIRISVerify#60: the orthogonality contract. `boundary_degraded`
    /// (no hardware present → software baseline) and
    /// `hardware_trust_degraded` (hardware present but forced down) MUST
    /// NOT both be true for the same condition. Models the three cases
    /// the issue enumerates, using the FFI's computation rule
    /// `boundary_degraded = (hardware_type == SoftwareOnly)`.
    #[test]
    fn boundary_degraded_orthogonal_to_trust_degraded() {
        use ciris_keyring::HardwareType;
        // (hardware_type, hardware_trust_degraded) -> expected boundary_degraded
        let cases = [
            // HW present + trusted: neither degraded.
            (HardwareType::TpmFirmware, false, false),
            // HW present but CVE/emulator forced down: trust degraded,
            // boundary NOT degraded (a secure element exists).
            (HardwareType::AndroidKeystore, true, false),
            // No hardware at all (community/software): boundary degraded,
            // trust NOT degraded.
            (HardwareType::SoftwareOnly, false, true),
        ];
        for (hw_type, trust_degraded, expect_boundary) in cases {
            let boundary_degraded = matches!(hw_type, HardwareType::SoftwareOnly);
            assert_eq!(
                boundary_degraded, expect_boundary,
                "boundary_degraded for {hw_type:?}"
            );
            assert!(
                !(boundary_degraded && trust_degraded),
                "the two degradation signals must never both be true for {hw_type:?} — \
                 they encode distinct conditions (absent vs present-but-failed)"
            );
        }
    }
}
