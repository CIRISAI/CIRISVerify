//! Function-level integrity verification.
//!
//! Verifies that critical functions have not been modified since the
//! manifest was generated. Runs as part of self-verification (Level 1).
//!
//! ## Design
//!
//! The function manifest system provides fine-grained integrity verification
//! at the function level, extending the existing file manifest pattern:
//!
//! 1. **Build time**: `ciris-manifest-tool` extracts function symbols from
//!    the compiled binary and hashes their bytes.
//!
//! 2. **Runtime**: self-verification fetches the manifest from the registry,
//!    hashes each function in memory and compares. The manifest's
//!    `signature` member is read but not checked on this path.
//!
//! 3. **Result**: a mismatch is reported as a failed function check; it
//!    does not stop the process.
//!
//! ## Security Properties
//!
//! - **Opaque individual results**: Never reveals WHICH function failed (prevents targeted bypass)
//! - **Clear overall status**: Reports verified/tampered/unavailable to client
//! - **Constant-time**: All hash comparisons use `constant_time_eq()`
//! - **ASLR-safe**: Offsets relative to runtime code base
//! - **Fail-secure degradation**: Per threat model Section 7, failures → MORE restrictive modes

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::own_code::own_code;

/// Function-level integrity manifest for a specific platform.
///
/// Generated at build time by `ciris-manifest-tool`, this manifest contains
/// hashes of all critical functions (FFI exports) that are verified at runtime.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionManifest {
    /// Manifest format version.
    pub version: String,

    /// Target triple this manifest applies to (e.g., "x86_64-unknown-linux-gnu").
    pub target: String,

    /// SHA-256 hash of the entire binary file.
    pub binary_hash: String,

    /// Binary version from Cargo.toml.
    pub binary_version: String,

    /// ISO 8601 generation timestamp.
    pub generated_at: String,

    /// Critical functions with their hashes.
    /// Uses BTreeMap for deterministic ordering (matches FileManifest pattern).
    pub functions: BTreeMap<String, FunctionEntry>,

    /// SHA-256 of the canonical manifest representation (excluding signature).
    pub manifest_hash: String,

    /// Hybrid signature over the manifest.
    pub signature: ManifestSignature,

    /// Metadata about how offsets were computed (for debugging).
    #[serde(default)]
    pub metadata: ManifestMetadata,
}

/// Entry for a single function in the manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionEntry {
    /// Function name (demangled if possible).
    pub name: String,

    /// Offset from executable segment base address.
    /// Runtime calculation: ptr = code_base + offset
    /// Where code_base is the library's load address from /proc/self/maps or dl_iterate_phdr.
    pub offset: u64,

    /// Size in bytes.
    pub size: u64,

    /// SHA-256 hash of the function bytes (hex-encoded).
    pub hash: String,

    /// First 16 bytes of the function (hex-encoded, for debugging mismatches).
    /// Compare this with runtime first_bytes to identify offset calculation issues.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub first_bytes: String,
}

/// Metadata about how offsets were computed (for debugging).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ManifestMetadata {
    /// Executable segment virtual address used as offset base.
    /// Offsets are computed as: func_vaddr - exec_segment_vaddr
    #[serde(default)]
    pub exec_segment_vaddr: u64,

    /// .text section virtual address.
    #[serde(default)]
    pub text_section_vaddr: u64,

    /// .text section file offset.
    #[serde(default)]
    pub text_section_offset: u64,
}

/// Hybrid signature for the manifest.
///
/// The earlier bound pair: the PQC signature covers
/// (canonical_manifest || classical_signature).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestSignature {
    /// Classical Ed25519 signature (base64).
    pub classical: String,

    /// Classical algorithm name.
    pub classical_algorithm: String,

    /// ML-DSA-65 signature bound over (data || classical) (base64).
    pub pqc: String,

    /// PQC algorithm name.
    pub pqc_algorithm: String,

    /// Signing key identifier.
    pub key_id: String,
}

/// Code base information from runtime detection.
///
/// Contains both the memory base address and the file offset from /proc/self/maps,
/// which is needed to calculate the correct pointer adjustment.
#[deprecated(
    since = "27.7.0",
    note = "nothing makes or reads one; it goes in 28.0.0"
)]
#[derive(Debug, Clone, Copy)]
pub struct CodeBaseInfo {
    /// Memory base address where the executable segment is loaded.
    pub base: usize,
    /// File offset from /proc/self/maps (where this segment starts in the file).
    /// Used with manifest's text_section_offset to calculate adjustment.
    pub maps_file_offset: u64,
    /// Total mapped image size in bytes from the runtime base (0 if unknown).
    /// Used to bounds-check function reads — anything past this is unmapped
    /// and would fault if dereferenced.
    pub image_size: usize,
}

/// Result of function-level integrity verification.
///
/// Per FSD-001 Section "Integrity Check Opacity", we MUST NOT expose
/// which specific function failed. Only a single pass/fail and generic
/// failure category are provided.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FunctionIntegrityResult {
    /// Overall pass/fail.
    pub integrity_valid: bool,

    /// Number of functions verified.
    pub functions_checked: usize,

    /// Number that passed.
    pub functions_passed: usize,

    /// Timestamp of verification (Unix seconds).
    pub verified_at: i64,

    /// Opaque failure reason (does NOT reveal which function failed).
    /// One of: "", "signature", "mismatch", "missing", "manifest"
    pub failure_reason: String,

    // === Diagnostic fields (for debugging, not security-sensitive) ===
    /// Binary hash from the manifest (for comparison with actual).
    #[serde(default)]
    pub manifest_binary_hash: String,

    /// Target from the manifest.
    #[serde(default)]
    pub manifest_target: String,

    /// Code base address found (hex string, e.g., "0x7f1234567000").
    #[serde(default)]
    pub code_base: String,
}

impl FunctionManifest {
    /// Compute the canonical representation for signing.
    ///
    /// This excludes the signature field and produces deterministic JSON.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        // Create a copy without the signature for hashing
        let canonical = CanonicalManifest {
            version: &self.version,
            target: &self.target,
            binary_hash: &self.binary_hash,
            binary_version: &self.binary_version,
            generated_at: &self.generated_at,
            functions: &self.functions,
        };

        // Serialize to deterministic JSON (BTreeMap ensures key ordering)
        serde_json::to_vec(&canonical).unwrap_or_default()
    }

    /// Compute the manifest hash from function hashes.
    ///
    /// The manifest hash is SHA-256 of the sorted concatenation of all
    /// function hashes, providing a single value to verify integrity.
    pub fn compute_manifest_hash(&self) -> String {
        use sha2::{Digest, Sha256};

        let mut hasher = Sha256::new();

        // BTreeMap iteration is sorted by key
        for entry in self.functions.values() {
            hasher.update(entry.hash.as_bytes());
        }

        let hash = hasher.finalize();
        format!("sha256:{}", hex::encode(hash))
    }
}

/// Canonical manifest representation for signing (excludes signature).
#[derive(Serialize)]
struct CanonicalManifest<'a> {
    version: &'a str,
    target: &'a str,
    binary_hash: &'a str,
    binary_version: &'a str,
    generated_at: &'a str,
    functions: &'a BTreeMap<String, FunctionEntry>,
}

// =============================================================================
// Signature Verification
// =============================================================================

/// Steward public key for manifest signature verification.
///
/// The caller supplies the key pair a build manifest is checked against
/// (`verify_build_manifest`, `ciris-build-verify`).
pub struct StewardPublicKey {
    /// Ed25519 public key (32 bytes).
    pub ed25519: &'static [u8; 32],
    /// ML-DSA-65 public key (1952 bytes).
    pub ml_dsa_65: &'static [u8],
}

/// Verify a hybrid Ed25519 + ML-DSA-65 signature over canonical bytes.
///
/// Signature check of the earlier `BuildManifest` form. The PQC
/// signature is bound to the classical signature: it covers
/// `canonical || classical_signature`. Both signatures must verify for
/// this function to return `Ok(true)`.
///
/// Used by `verify_build_manifest` (the generic `BuildManifest` path that
/// `ciris-build-verify` runs).
pub fn verify_hybrid_signature(
    canonical: &[u8],
    signature: &ManifestSignature,
    steward_pubkey: &StewardPublicKey,
) -> Result<bool, crate::error::VerifyError> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use ciris_crypto::{ClassicalVerifier, Ed25519Verifier, MlDsa65Verifier, PqcVerifier};

    // Decode classical signature
    let classical_sig_bytes = STANDARD.decode(&signature.classical).map_err(|e| {
        crate::error::VerifyError::IntegrityError {
            message: format!("Invalid classical signature base64: {}", e),
        }
    })?;

    // Verify Ed25519 signature
    let ed25519_verifier = Ed25519Verifier::new();
    let classical_valid = ed25519_verifier
        .verify(steward_pubkey.ed25519, canonical, &classical_sig_bytes)
        .map_err(|e| crate::error::VerifyError::IntegrityError {
            message: format!("Ed25519 verification error: {}", e),
        })?;

    if !classical_valid {
        return Ok(false); // Classical signature failed
    }

    // Decode PQC signature
    let pqc_sig_bytes =
        STANDARD
            .decode(&signature.pqc)
            .map_err(|e| crate::error::VerifyError::IntegrityError {
                message: format!("Invalid PQC signature base64: {}", e),
            })?;

    // PQC signature covers (canonical || classical_sig) - bound signature
    let mut bound_data = Vec::with_capacity(canonical.len() + classical_sig_bytes.len());
    bound_data.extend_from_slice(canonical);
    bound_data.extend_from_slice(&classical_sig_bytes);

    // Verify ML-DSA-65 signature
    let mldsa_verifier = MlDsa65Verifier::new();
    let pqc_valid = mldsa_verifier
        .verify(steward_pubkey.ml_dsa_65, &bound_data, &pqc_sig_bytes)
        .map_err(|e| crate::error::VerifyError::IntegrityError {
            message: format!("ML-DSA-65 verification error: {}", e),
        })?;

    if !pqc_valid {
        return Ok(false); // PQC signature failed
    }

    Ok(true) // Both signatures verified
}

// =============================================================================
// Runtime Verification
// =============================================================================

/// Compare every function the manifest lists with this module's code in
/// memory (`own_code`).
///
/// Called by self-verification with the manifest fetched from the registry.
/// The caller reports the result; it does not stop the process. Which function
/// differs is not said, neither here nor in the log.
///
/// Every byte is read inside the code this module was loaded with: an entry
/// that reaches past it counts as a failure and is not read. An offset counts
/// from the executable segment on ELF, `__TEXT` on Mach-O and the image base
/// on PE, as `ciris-manifest-tool` writes it and as a `ciris-binary-manifest/1`
/// blob does.
///
/// `failure_reason` is `missing` (this module's code was not found or cannot
/// be read, so nothing was compared), `manifest` (the manifest lists no
/// function, or none that lies in this module), or `mismatch`.
pub fn verify_functions(manifest: &FunctionManifest) -> FunctionIntegrityResult {
    let mut result = FunctionIntegrityResult {
        integrity_valid: false,
        functions_checked: 0,
        functions_passed: 0,
        verified_at: current_timestamp(),
        failure_reason: String::new(),
        manifest_binary_hash: manifest.binary_hash.clone(),
        manifest_target: manifest.target.clone(),
        code_base: "not_found".to_string(),
    };
    let code = match own_code() {
        Ok(code) => code,
        Err(why) => {
            tracing::error!(reason = ?why, "verify_functions: this module's code cannot be read");
            result.failure_reason = "missing".to_string();
            return result;
        },
    };
    result.code_base = format!("0x{:x}", code.base());

    let listed = manifest.functions.len();
    let (mut passed, mut outside) = (0usize, 0usize);
    for entry in manifest.functions.values() {
        let Some(bytes) = code.bytes(entry.offset, entry.size) else {
            outside += 1;
            continue;
        };
        let actual = format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
        let same = super::constant_time_eq(entry.hash.as_bytes(), actual.as_bytes());
        passed += usize::from(same);
    }
    result.functions_checked = listed;
    result.functions_passed = passed;
    result.integrity_valid = listed > 0 && passed == listed;
    if !result.integrity_valid {
        let reason = if outside == listed {
            "manifest"
        } else {
            "mismatch"
        };
        result.failure_reason = reason.to_string();
    }
    tracing::info!(
        listed,
        passed,
        outside,
        valid = result.integrity_valid,
        reason = %result.failure_reason,
        "verify_functions: compared with the code in memory"
    );
    result
}
/// Get current Unix timestamp.
fn current_timestamp() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::super::own_code::self_code_address;
    use super::*;

    #[test]
    fn test_function_entry_serialization() {
        let entry = FunctionEntry {
            name: "test_function".to_string(),
            offset: 0x1000,
            size: 0x100,
            hash: "sha256:abc123".to_string(),
            first_bytes: String::new(),
        };

        let json = serde_json::to_string(&entry).unwrap();
        assert!(json.contains("test_function"));
        assert!(json.contains("4096")); // 0x1000 in decimal
    }

    #[test]
    fn test_manifest_canonical_bytes_deterministic() {
        let mut functions = BTreeMap::new();
        functions.insert(
            "func_a".to_string(),
            FunctionEntry {
                name: "func_a".to_string(),
                offset: 0,
                size: 10,
                hash: "sha256:aaa".to_string(),
                first_bytes: String::new(),
            },
        );
        functions.insert(
            "func_b".to_string(),
            FunctionEntry {
                name: "func_b".to_string(),
                offset: 10,
                size: 20,
                hash: "sha256:bbb".to_string(),
                first_bytes: String::new(),
            },
        );

        let manifest = FunctionManifest {
            version: "1.0.0".to_string(),
            target: "test".to_string(),
            binary_hash: "sha256:test".to_string(),
            binary_version: "0.1.0".to_string(),
            generated_at: "2026-01-01T00:00:00Z".to_string(),
            functions,
            manifest_hash: String::new(),
            signature: ManifestSignature {
                classical: String::new(),
                classical_algorithm: "Ed25519".to_string(),
                pqc: String::new(),
                pqc_algorithm: "ML-DSA-65".to_string(),
                key_id: "test".to_string(),
            },
            metadata: ManifestMetadata::default(),
        };

        // Call twice - should produce identical bytes
        let bytes1 = manifest.canonical_bytes();
        let bytes2 = manifest.canonical_bytes();
        assert_eq!(bytes1, bytes2);

        // Should not contain signature
        let json = String::from_utf8(bytes1).unwrap();
        assert!(!json.contains("classical"));
        assert!(!json.contains("signature"));
    }

    #[test]
    fn test_compute_manifest_hash() {
        let mut functions = BTreeMap::new();
        functions.insert(
            "func".to_string(),
            FunctionEntry {
                name: "func".to_string(),
                offset: 0,
                size: 10,
                hash: "sha256:abc123".to_string(),
                first_bytes: String::new(),
            },
        );

        let manifest = FunctionManifest {
            version: "1.0.0".to_string(),
            target: "test".to_string(),
            binary_hash: "sha256:test".to_string(),
            binary_version: "0.1.0".to_string(),
            generated_at: "2026-01-01T00:00:00Z".to_string(),
            functions,
            manifest_hash: String::new(),
            signature: ManifestSignature {
                classical: String::new(),
                classical_algorithm: "Ed25519".to_string(),
                pqc: String::new(),
                pqc_algorithm: "ML-DSA-65".to_string(),
                key_id: "test".to_string(),
            },
            metadata: ManifestMetadata::default(),
        };

        let hash = manifest.compute_manifest_hash();
        assert!(hash.starts_with("sha256:"));
        assert_eq!(hash.len(), 7 + 64); // "sha256:" + 64 hex chars
    }

    #[test]
    fn test_function_integrity_result_default() {
        let result = FunctionIntegrityResult::default();
        assert!(!result.integrity_valid);
        assert_eq!(result.functions_checked, 0);
        assert!(result.failure_reason.is_empty());
    }

    /// A manifest of this test binary: `functions` as (offset, size, hash).
    fn manifest_of(functions: &[(u64, u64, String)]) -> FunctionManifest {
        let functions = functions
            .iter()
            .enumerate()
            .map(|(i, (offset, size, hash))| {
                let name = format!("f{i}");
                let entry = FunctionEntry {
                    name: name.clone(),
                    offset: *offset,
                    size: *size,
                    hash: hash.clone(),
                    first_bytes: String::new(),
                };
                (name, entry)
            })
            .collect();
        FunctionManifest {
            version: "1.0.0".to_string(),
            target: "test".to_string(),
            binary_hash: "sha256:test".to_string(),
            binary_version: "1.0.0".to_string(),
            generated_at: "2026-04-14T00:00:00Z".to_string(),
            functions,
            manifest_hash: String::new(),
            signature: ManifestSignature {
                classical: String::new(),
                classical_algorithm: "Ed25519".to_string(),
                pqc: String::new(),
                pqc_algorithm: "ML-DSA-65".to_string(),
                key_id: "test".to_string(),
            },
            metadata: ManifestMetadata::default(),
        }
    }

    /// Genuine entries of this module: pieces of the code that holds
    /// `self_code_address`.
    fn genuine() -> Vec<(u64, u64, String)> {
        let code = own_code().expect("this module's code");
        let at = (self_code_address() - code.base()) as u64;
        [(at, 16), (at, 1), (at + 1, 15)]
            .map(|(offset, size)| {
                let bytes = code.bytes(offset, size).unwrap();
                let hash = format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
                (offset, size, hash)
            })
            .to_vec()
    }

    /// Past the end of this module's code, whatever its size.
    fn outside() -> (u64, u64, String) {
        let code = own_code().expect("this module's code");
        (code.len() as u64 + 0x1_0000, 256, "sha256:00".to_string())
    }

    #[test]
    fn the_code_in_memory_is_compared_with_every_listed_function() {
        let good = genuine();
        let r = verify_functions(&manifest_of(&good));
        assert!(r.integrity_valid, "{r:?}");
        assert_eq!((r.functions_checked, r.functions_passed), (3, 3));
        assert!(r.failure_reason.is_empty());

        for i in 0..good.len() {
            let mut changed = good.clone();
            changed[i].2 = format!("sha256:{}", "0".repeat(64));
            let r = verify_functions(&manifest_of(&changed));
            assert!(!r.integrity_valid);
            assert_eq!((r.functions_checked, r.functions_passed), (3, 2));
            assert_eq!(r.failure_reason, "mismatch");
        }
    }

    #[test]
    fn nothing_outside_this_modules_code_is_read() {
        let (far, size, hash) = outside();
        for (offset, size) in [
            (far, size),
            (0, far),           // starts inside, ends outside
            (u64::MAX - 4, 16), // the sum wraps
            (0, u64::MAX),
        ] {
            let r = verify_functions(&manifest_of(&[(offset, size, hash.clone())]));
            assert!(!r.integrity_valid, "{offset:#x}+{size:#x}");
            assert_eq!(r.functions_passed, 0);
            assert_eq!(r.failure_reason, "manifest", "{offset:#x}+{size:#x}");
        }
        // One such entry among genuine ones fails the whole table.
        let mut mixed = genuine();
        mixed.push(outside());
        let r = verify_functions(&manifest_of(&mixed));
        assert!(!r.integrity_valid);
        assert_eq!((r.functions_checked, r.functions_passed), (4, 3));
        assert_eq!(r.failure_reason, "mismatch");
    }

    #[test]
    fn a_manifest_that_lists_no_function_is_no_pass() {
        let r = verify_functions(&manifest_of(&[]));
        assert!(!r.integrity_valid);
        assert_eq!((r.functions_checked, r.functions_passed), (0, 0));
        assert_eq!(r.failure_reason, "manifest");
    }
}
