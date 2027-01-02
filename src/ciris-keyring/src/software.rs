//! Software-only signer implementation.
//!
//! WARNING: This implementation provides NO hardware binding.
//! Deployments using this signer are LIMITED to UNLICENSED_COMMUNITY tier.
//!
//! Use only for:
//! - Development and testing
//! - Platforms without hardware security (some VMs, containers)
//! - Community deployments that don't require professional features
//!
//! ## Supported Algorithms
//!
//! - `SoftwareSigner` - ECDSA P-256 (generated locally)
//! - `Ed25519SoftwareSigner` - Ed25519 (for Portal-issued keys)

use async_trait::async_trait;
use ed25519_dalek::{
    Signature as Ed25519Signature, Signer as Ed25519SignerTrait, SigningKey as Ed25519SigningKey,
};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};

use crate::error::KeyringError;
use crate::signer::{HardwareSigner, KeyGenConfig};
use crate::types::{
    ClassicalAlgorithm, HardwareType, PlatformAttestation, SoftwareAttestation, StorageDescriptor,
};

/// Software-only signer for development and fallback scenarios.
///
/// # Security Warning
///
/// This signer holds keys WITHOUT hardware protection. The private key CAN be
/// extracted by an attacker with system access. Deployments using this signer
/// are automatically limited to UNLICENSED_COMMUNITY tier.
///
/// # Storage
///
/// With the `fs` feature, `Self::new` persists keys to
/// `{key_dir}/{alias}.p256.key` as raw 32-byte scalars: on creation, the
/// signer loads an existing key or generates and saves a new one.
///
/// [`Self::from_seed_bytes`] and [`Self::generate_in_memory`] hold the key in
/// process memory only ([`StorageDescriptor::InMemory`]) and are available
/// without `fs` — the slim profile for browser and UEFI WASM nodes, where the
/// host supplies and persists the seed. Either way the signer reports
/// [`HardwareType::SoftwareOnly`] with the same software-key warning.
///
/// # Use Cases
///
/// - Development and testing
/// - CI/CD environments
/// - Containers without TPM passthrough
/// - Community deployments
/// - WASM nodes (seed supplied by the host)
pub struct SoftwareSigner {
    signing_key: Option<SigningKey>,
    alias: String,
    /// Path to the key file; `None` for an in-memory signer.
    #[cfg(feature = "fs")]
    key_path: Option<std::path::PathBuf>,
}

impl SoftwareSigner {
    /// Create an in-memory signer from a caller-supplied 32-byte P-256 scalar.
    ///
    /// Nothing is written anywhere; persisting the seed is the caller's job.
    ///
    /// # Errors
    ///
    /// [`KeyringError::InvalidKey`] if `seed_bytes` is not 32 bytes or is not a
    /// valid P-256 scalar (zero, or not below the group order).
    pub fn from_seed_bytes(
        seed_bytes: &[u8],
        alias: impl Into<String>,
    ) -> Result<Self, KeyringError> {
        let alias = alias.into();
        if seed_bytes.len() != 32 {
            return Err(KeyringError::InvalidKey {
                reason: format!("P-256 seed must be 32 bytes, got {}", seed_bytes.len()),
            });
        }
        let key = SigningKey::from_slice(seed_bytes).map_err(|e| KeyringError::InvalidKey {
            reason: format!("not a valid P-256 scalar: {e}"),
        })?;
        Ok(Self::in_memory(key, alias))
    }

    /// Create an in-memory signer around a freshly minted key, drawn through
    /// the RNG health latch ([`crate::mint_p256_signing_key`]).
    ///
    /// The key dies with the signer unless the caller exports it; a consumer
    /// that needs a stable identity should persist a seed and use
    /// [`Self::from_seed_bytes`].
    ///
    /// # Errors
    ///
    /// [`KeyringError::KeyGenerationFailed`] if the RNG health latch has tripped.
    pub fn generate_in_memory(alias: impl Into<String>) -> Result<Self, KeyringError> {
        Ok(Self::in_memory(
            crate::mint_p256_signing_key()?,
            alias.into(),
        ))
    }

    fn in_memory(signing_key: SigningKey, alias: String) -> Self {
        tracing::warn!(
            alias = %alias,
            "SoftwareSigner: NO HARDWARE BINDING (in-memory key) — limited to \
             UNLICENSED_COMMUNITY tier"
        );
        Self {
            signing_key: Some(signing_key),
            alias,
            #[cfg(feature = "fs")]
            key_path: None,
        }
    }

    /// Create a new software signer with persistent storage.
    ///
    /// Opens the key file of `alias` in `key_dir`, or mints a key and saves
    /// it where no file is there. A file that is present and unreadable, or
    /// that is not a P-256 key, is an error and is left as it is: only
    /// absence mints.
    ///
    /// # Arguments
    ///
    /// * `alias` - Key alias/identifier
    /// * `key_dir` - Directory to store the key file
    ///
    /// # Errors
    ///
    /// [`KeyringError::StorageFailed`] when the key file is present and is
    /// not a readable key, or when the directory or a new key file cannot be
    /// written; [`KeyringError::KeyGenerationFailed`] when minting fails.
    #[cfg(feature = "fs")]
    pub fn new(
        alias: impl Into<String>,
        key_dir: impl Into<std::path::PathBuf>,
    ) -> Result<Self, KeyringError> {
        let alias = alias.into();
        let key_dir = key_dir.into();
        let key_path = key_dir.join(format!("{}.p256.key", alias));

        tracing::info!(
            alias = %alias,
            key_path = ?key_path,
            "SoftwareSigner: initializing with persistent storage"
        );

        // Ensure directory exists
        if let Some(parent) = key_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                tracing::error!("Failed to create key directory: {}", e);
                KeyringError::StorageFailed {
                    reason: format!("Failed to create key directory: {}", e),
                }
            })?;
        }

        // Open the key that is there. A file that is present and cannot be
        // read as a key is never minted over: that would replace an identity
        // with a new one on a read fault. Only absence mints, and of several
        // callers that find none, one mints: the others open its key
        // (`durable::create_private`).
        let mut signing_key = None;
        for _ in 0..3 {
            match std::fs::read(&key_path) {
                Ok(bytes) => {
                    let key = SigningKey::from_slice(&bytes[..]).map_err(|_| {
                        tracing::error!(
                            alias = %alias,
                            len = bytes.len(),
                            "SoftwareSigner: key file is not a P-256 key"
                        );
                        KeyringError::StorageFailed {
                            reason: format!(
                                "key file for '{alias}' is present and is not a P-256 key \
                                 ({} bytes); it is not replaced",
                                bytes.len()
                            ),
                        }
                    })?;
                    tracing::info!(
                        alias = %alias,
                        key_path = ?key_path,
                        "SoftwareSigner: loaded existing key from disk"
                    );
                    signing_key = Some(key);
                    break;
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
                Err(e) => {
                    tracing::error!(alias = %alias, error = %e, "SoftwareSigner: key file unreadable");
                    return Err(KeyringError::StorageFailed {
                        reason: format!(
                            "key file for '{alias}' is present and cannot be read: {e}"
                        ),
                    });
                },
            }

            tracing::info!(
                alias = %alias,
                "SoftwareSigner: generating new ECDSA P-256 key"
            );
            let key = crate::mint_p256_signing_key()?;

            // Persist to disk, readable by its owner alone from creation, and
            // only where no key file is there.
            let key_bytes = key.to_bytes();
            let created =
                crate::storage::durable::create_private(&key_path, &key_bytes).map_err(|e| {
                    tracing::error!("Failed to write key file: {}", e);
                    KeyringError::StorageFailed {
                        reason: format!("Failed to write key file: {}", e),
                    }
                })?;
            if created == crate::storage::durable::Created::New {
                tracing::info!(
                    alias = %alias,
                    key_path = ?key_path,
                    "SoftwareSigner: new key generated and saved to disk"
                );
                signing_key = Some(key);
                break;
            }
            // Another caller's key is the file: open it.
        }
        let signing_key = signing_key.ok_or_else(|| KeyringError::StorageFailed {
            reason: format!("key file for '{alias}' appears and disappears; no key was opened"),
        })?;

        tracing::warn!(
            "SoftwareSigner: NO HARDWARE BINDING — limited to UNLICENSED_COMMUNITY tier"
        );

        Ok(Self {
            signing_key: Some(signing_key),
            alias,
            key_path: Some(key_path),
        })
    }

    /// Create a software signer with an existing key (no persistence).
    ///
    /// # Arguments
    ///
    /// * `signing_key` - Existing ECDSA P-256 signing key
    /// * `alias` - Key alias
    /// * `key_path` - Path where the key would be stored (for reference)
    #[cfg(feature = "fs")]
    #[must_use]
    pub fn with_key(signing_key: SigningKey, alias: String, key_path: std::path::PathBuf) -> Self {
        Self {
            signing_key: Some(signing_key),
            alias,
            key_path: Some(key_path),
        }
    }

    /// Generate a new random key and persist it.
    ///
    /// An in-memory signer (no key path) keeps the new key in memory only.
    #[cfg(feature = "fs")]
    pub fn generate_random_key(&mut self) -> Result<(), KeyringError> {
        let key = crate::mint_p256_signing_key()?;

        if let Some(key_path) = &self.key_path {
            // Persist to disk
            let key_bytes = key.to_bytes();
            crate::storage::durable::write_private(key_path, &key_bytes).map_err(|e| {
                tracing::error!("Failed to write key file: {}", e);
                KeyringError::StorageFailed {
                    reason: format!("Failed to write key file: {}", e),
                }
            })?;
        }

        self.signing_key = Some(key);
        tracing::info!(
            alias = %self.alias,
            key_path = ?self.key_path,
            "SoftwareSigner: new key generated"
        );
        Ok(())
    }

    /// Get the key file path; empty for an in-memory signer.
    #[cfg(feature = "fs")]
    #[must_use]
    pub fn key_path(&self) -> &std::path::Path {
        self.key_path
            .as_deref()
            .unwrap_or_else(|| std::path::Path::new(""))
    }

    /// Check if the key file exists on disk (`false` for an in-memory signer).
    #[cfg(feature = "fs")]
    #[must_use]
    pub fn key_file_exists(&self) -> bool {
        self.key_path.as_ref().is_some_and(|p| p.exists())
    }

    /// Delete the key from disk (a no-op for an in-memory signer).
    #[cfg(feature = "fs")]
    pub fn delete_key_file(&self) -> Result<(), KeyringError> {
        if let Some(key_path) = self.key_path.as_ref().filter(|p| p.exists()) {
            std::fs::remove_file(key_path).map_err(|e| {
                tracing::error!("Failed to delete key file: {}", e);
                KeyringError::StorageFailed {
                    reason: format!("Failed to delete key file: {}", e),
                }
            })?;
            tracing::info!(
                alias = %self.alias,
                key_path = ?key_path,
                "SoftwareSigner: key file deleted"
            );
        }
        Ok(())
    }

    /// Where the key lives, for the attestation's `storage` field.
    fn storage_label(&self) -> String {
        #[cfg(feature = "fs")]
        if let Some(path) = &self.key_path {
            return format!("file:{}", path.display());
        }
        "memory".to_string()
    }
}

#[async_trait]
impl HardwareSigner for SoftwareSigner {
    fn algorithm(&self) -> ClassicalAlgorithm {
        ClassicalAlgorithm::EcdsaP256
    }

    fn hardware_type(&self) -> HardwareType {
        HardwareType::SoftwareOnly
    }

    async fn public_key(&self) -> Result<Vec<u8>, KeyringError> {
        let key = self.signing_key.as_ref().ok_or(KeyringError::KeyNotFound {
            alias: self.alias.clone(),
        })?;

        let verifying_key = key.verifying_key();
        let encoded = verifying_key.to_sec1_point(false);

        Ok(encoded.as_bytes().to_vec())
    }

    async fn sign(&self, data: &[u8]) -> Result<Vec<u8>, KeyringError> {
        let key = self.signing_key.as_ref().ok_or(KeyringError::KeyNotFound {
            alias: self.alias.clone(),
        })?;

        // P-256 uses SHA-256 internally for message hashing
        let signature: Signature = key.sign(data);

        // Return fixed-size signature (R || S)
        Ok(signature.to_bytes().to_vec())
    }

    async fn attestation(&self) -> Result<PlatformAttestation, KeyringError> {
        let storage = self.storage_label();
        let held = if storage == "memory" {
            "Private key held in process memory without hardware protection."
        } else {
            "Private key stored on disk without encryption."
        };
        Ok(PlatformAttestation::Software(SoftwareAttestation {
            key_derivation: "random".to_string(),
            storage,
            security_warning: format!(
                "SOFTWARE_ONLY: No hardware binding available. {held} \
                 This deployment is LIMITED to UNLICENSED_COMMUNITY tier."
            ),
        }))
    }

    async fn generate_key(&self, config: &KeyGenConfig) -> Result<(), KeyringError> {
        if config.require_hardware {
            return Err(KeyringError::HardwareError {
                reason: "Hardware required but SoftwareSigner has no hardware support".into(),
            });
        }

        // The key is already present: generated (and, with a key path,
        // persisted) at construction.
        tracing::info!(
            alias = %config.alias,
            storage = %self.storage_label(),
            "Software key already generated"
        );

        Ok(())
    }

    async fn key_exists(&self, alias: &str) -> Result<bool, KeyringError> {
        // Check both in-memory and on-disk
        let in_memory = self.signing_key.is_some() && self.alias == alias;
        #[cfg(feature = "fs")]
        let on_disk = self.key_file_exists();
        #[cfg(not(feature = "fs"))]
        let on_disk = false;
        Ok(in_memory || on_disk)
    }

    async fn delete_key(&self, alias: &str) -> Result<(), KeyringError> {
        if self.alias != alias {
            return Err(KeyringError::KeyNotFound {
                alias: alias.to_string(),
            });
        }

        // Delete the key file from disk; an in-memory key goes with the signer.
        #[cfg(feature = "fs")]
        self.delete_key_file()?;

        Ok(())
    }

    fn current_alias(&self) -> &str {
        &self.alias
    }

    fn storage_descriptor(&self) -> StorageDescriptor {
        #[cfg(feature = "fs")]
        if let Some(path) = &self.key_path {
            return StorageDescriptor::SoftwareFile { path: path.clone() };
        }
        StorageDescriptor::InMemory
    }
}
/// Mutable software signer for testing and development.
///
/// This version allows actual key generation and deletion with persistence.
#[cfg(feature = "fs")]
pub struct MutableSoftwareSigner {
    inner: std::sync::RwLock<SoftwareSigner>,
}

#[cfg(feature = "fs")]
impl MutableSoftwareSigner {
    /// Create a new mutable software signer with persistent storage.
    ///
    /// # Arguments
    ///
    /// * `alias` - Key alias
    /// * `key_dir` - Directory to store the key file
    pub fn new(
        alias: impl Into<String>,
        key_dir: impl Into<std::path::PathBuf>,
    ) -> Result<Self, KeyringError> {
        Ok(Self {
            inner: std::sync::RwLock::new(SoftwareSigner::new(alias, key_dir)?),
        })
    }

    /// Generate a new key, replacing any existing one.
    pub fn generate_key_mut(&self, config: &KeyGenConfig) -> Result<(), KeyringError> {
        if config.require_hardware {
            return Err(KeyringError::HardwareError {
                reason: "Hardware required but SoftwareSigner has no hardware support".into(),
            });
        }

        let mut inner = self
            .inner
            .write()
            .map_err(|_| KeyringError::PlatformError {
                message: "Lock poisoned".into(),
            })?;

        if inner.signing_key.is_some() && inner.alias == config.alias {
            return Err(KeyringError::KeyAlreadyExists {
                alias: config.alias.clone(),
            });
        }

        inner.alias = config.alias.clone();
        inner.generate_random_key()?;

        tracing::info!(alias = %config.alias, "Software key generated and persisted");

        Ok(())
    }
}

/// Ed25519 software signer for Portal-issued keys.
///
/// This signer is used for keys issued by CIRISPortal, which uses Ed25519.
/// Unlike `SoftwareSigner` (ECDSA P-256), this signer is specifically for
/// importing externally-issued Ed25519 keys.
///
/// # Security Warning
///
/// Like `SoftwareSigner`, this provides NO hardware binding. The private key
/// CAN be extracted by an attacker with system access.
///
/// # Use Cases
///
/// - Importing Portal-issued device authentication keys
/// - Agent identity keys from `agent_signing.key`
/// - Software-only deployments with Ed25519
pub struct Ed25519SoftwareSigner {
    signing_key: Option<Ed25519SigningKey>,
    alias: String,
    /// When set, indicates the real key is secured by a hardware key (AES-256-GCM
    /// via Android Keystore, or SE ECIES via Secure Enclave).
    /// The software signer should NOT be used as a fallback.
    /// Format: "HARDWARE_SECURED:{fingerprint}" where fingerprint is first 8 chars of pubkey hex.
    hardware_key_marker: Option<String>,
}

impl Ed25519SoftwareSigner {
    /// Create a new Ed25519 software signer without a key.
    ///
    /// Use `import_key` to load a key.
    pub fn new(alias: impl Into<String>) -> Self {
        let alias = alias.into();
        tracing::info!(
            alias = %alias,
            "Ed25519SoftwareSigner: created (no key loaded)"
        );

        Self {
            signing_key: None,
            alias,
            hardware_key_marker: None,
        }
    }

    /// Create a signer from raw Ed25519 seed bytes (32 bytes).
    ///
    /// This is the format Portal uses for device authentication keys.
    ///
    /// # Arguments
    ///
    /// * `key_bytes` - 32-byte Ed25519 seed/private key
    /// * `alias` - Key alias
    ///
    /// # Errors
    ///
    /// Returns error if key_bytes is not exactly 32 bytes.
    pub fn from_bytes(key_bytes: &[u8], alias: impl Into<String>) -> Result<Self, KeyringError> {
        let alias = alias.into();

        if key_bytes.len() != 32 {
            tracing::error!(
                alias = %alias,
                key_len = key_bytes.len(),
                "Ed25519SoftwareSigner: invalid key length (expected 32 bytes)"
            );
            return Err(KeyringError::InvalidKey {
                reason: format!(
                    "Ed25519 key must be 32 bytes, got {} bytes",
                    key_bytes.len()
                ),
            });
        }

        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(key_bytes);

        let signing_key = Ed25519SigningKey::from_bytes(&seed);

        tracing::info!(
            alias = %alias,
            "Ed25519SoftwareSigner: key imported from bytes"
        );
        tracing::warn!(
            "Ed25519SoftwareSigner: NO HARDWARE BINDING — limited to UNLICENSED_COMMUNITY tier"
        );

        Ok(Self {
            signing_key: Some(signing_key),
            alias,
            hardware_key_marker: None,
        })
    }

    /// Import a key from bytes, replacing any existing key.
    ///
    /// # Arguments
    ///
    /// * `key_bytes` - 32-byte Ed25519 seed
    ///
    /// # Errors
    ///
    /// Returns error if key_bytes is not exactly 32 bytes.
    pub fn import_key(&mut self, key_bytes: &[u8]) -> Result<(), KeyringError> {
        if key_bytes.len() != 32 {
            tracing::error!(
                alias = %self.alias,
                key_len = key_bytes.len(),
                "import_key: invalid key length"
            );
            return Err(KeyringError::InvalidKey {
                reason: format!(
                    "Ed25519 key must be 32 bytes, got {} bytes",
                    key_bytes.len()
                ),
            });
        }

        let mut seed = [0u8; 32];
        seed.copy_from_slice(key_bytes);

        self.signing_key = Some(Ed25519SigningKey::from_bytes(&seed));
        self.hardware_key_marker = None; // Clear hardware marker when importing software key

        tracing::info!(alias = %self.alias, "Ed25519 key imported successfully");
        Ok(())
    }

    /// Check if a key is loaded (either in software or marked as hardware-stored).
    #[must_use]
    pub fn has_key(&self) -> bool {
        self.signing_key.is_some() || self.hardware_key_marker.is_some()
    }

    /// Check if this signer is marked as hardware-backed.
    /// When true, the software signer should NOT be used as a fallback.
    #[must_use]
    pub fn is_hardware_marker_set(&self) -> bool {
        self.hardware_key_marker.is_some()
    }

    /// Get the hardware key marker (fingerprint) if set.
    #[must_use]
    pub fn hardware_key_fingerprint(&self) -> Option<&str> {
        self.hardware_key_marker.as_deref()
    }

    /// Set hardware key marker to prevent software fallback.
    ///
    /// When set, this indicates the real key is secured by a hardware key
    /// (AES-256-GCM via Android Keystore, or SE ECIES via Secure Enclave) and the
    /// software signer should NOT be used as a fallback.
    ///
    /// # Arguments
    /// * `fingerprint` - The public key fingerprint (first 8 chars of hex)
    pub fn set_hardware_marker(&mut self, fingerprint: &str) {
        let marker = format!("HARDWARE_SECURED:{}", fingerprint);
        tracing::info!(
            alias = %self.alias,
            marker = %marker,
            "Setting hardware key marker - software fallback disabled"
        );
        self.hardware_key_marker = Some(marker);
        self.signing_key = None; // Clear any software key - hardware is authoritative
    }

    /// Clear hardware key marker (used when deleting the hardware key).
    pub fn clear_hardware_marker(&mut self) {
        if self.hardware_key_marker.is_some() {
            tracing::info!(
                alias = %self.alias,
                "Clearing hardware key marker"
            );
        }
        self.hardware_key_marker = None;
    }

    /// Delete the loaded key and hardware marker.
    pub fn clear_key(&mut self) {
        if self.signing_key.is_some() {
            tracing::info!(alias = %self.alias, "Ed25519 key cleared");
        }
        self.signing_key = None;
        self.hardware_key_marker = None;
    }

    /// Get the public key bytes if a SOFTWARE key is loaded.
    ///
    /// Returns None if:
    /// - No key is loaded
    /// - Hardware marker is set (real key is in hardware, use hardware path)
    pub fn get_public_key(&self) -> Option<Vec<u8>> {
        if self.hardware_key_marker.is_some() {
            tracing::warn!(
                alias = %self.alias,
                marker = ?self.hardware_key_marker,
                "get_public_key called but hardware marker is set - use hardware path instead"
            );
            return None;
        }
        self.signing_key
            .as_ref()
            .map(|k| k.verifying_key().to_bytes().to_vec())
    }
}

#[async_trait]
impl HardwareSigner for Ed25519SoftwareSigner {
    fn algorithm(&self) -> ClassicalAlgorithm {
        ClassicalAlgorithm::Ed25519
    }

    fn hardware_type(&self) -> HardwareType {
        HardwareType::SoftwareOnly
    }

    async fn public_key(&self) -> Result<Vec<u8>, KeyringError> {
        let key = self.signing_key.as_ref().ok_or(KeyringError::KeyNotFound {
            alias: self.alias.clone(),
        })?;

        Ok(key.verifying_key().to_bytes().to_vec())
    }

    async fn sign(&self, data: &[u8]) -> Result<Vec<u8>, KeyringError> {
        let key = self.signing_key.as_ref().ok_or(KeyringError::KeyNotFound {
            alias: self.alias.clone(),
        })?;

        let signature: Ed25519Signature = key.sign(data);
        Ok(signature.to_bytes().to_vec())
    }

    async fn attestation(&self) -> Result<PlatformAttestation, KeyringError> {
        Ok(PlatformAttestation::Software(SoftwareAttestation {
            key_derivation: "portal-issued".to_string(),
            storage: "memory".to_string(),
            security_warning: "SOFTWARE_ONLY: No hardware binding available. \
                               Private key can be extracted by attacker with system access. \
                               This deployment is LIMITED to UNLICENSED_COMMUNITY tier."
                .to_string(),
        }))
    }

    async fn generate_key(&self, config: &KeyGenConfig) -> Result<(), KeyringError> {
        if config.require_hardware {
            return Err(KeyringError::HardwareError {
                reason: "Hardware required but Ed25519SoftwareSigner has no hardware support"
                    .into(),
            });
        }

        tracing::warn!(
            alias = %config.alias,
            "Ed25519SoftwareSigner::generate_key called - use import_key instead for Portal keys"
        );

        Ok(())
    }

    async fn key_exists(&self, alias: &str) -> Result<bool, KeyringError> {
        Ok(self.signing_key.is_some() && self.alias == alias)
    }

    async fn delete_key(&self, alias: &str) -> Result<(), KeyringError> {
        if self.alias != alias {
            return Err(KeyringError::KeyNotFound {
                alias: alias.to_string(),
            });
        }

        tracing::info!(alias = %alias, "Ed25519 key deletion requested");
        Ok(())
    }

    fn current_alias(&self) -> &str {
        &self.alias
    }

    fn storage_descriptor(&self) -> StorageDescriptor {
        // Ed25519SoftwareSigner has no persistent storage of its own:
        // the key is held in process memory after construction (via
        // `from_bytes` from a Portal-issued seed, etc.). Persistence,
        // if any, is provided by a wrapping layer (e.g., MutableEd25519Signer
        // backed by SecureBlobStorage). The wrapper is the right place to
        // describe the actual storage location; this signer reports the
        // truth that *it* has no on-disk file.
        //
        // The hardware_key_marker, when set, signals "the real key is
        // hardware-secured by an external SecureBlobStorage." That fact
        // belongs in the wrapper's descriptor, not here, because this
        // signer doesn't know which hardware backend the wrapper used.
        StorageDescriptor::InMemory
    }
}

#[cfg(all(test, feature = "fs"))]
mod tests {
    use super::*;

    fn test_key_dir() -> std::path::PathBuf {
        std::env::temp_dir().join("ciris-verify-test")
    }

    #[tokio::test]
    async fn test_software_signer_hardware_type() {
        let signer = SoftwareSigner::new("test_hw_type", test_key_dir()).unwrap();
        assert_eq!(signer.hardware_type(), HardwareType::SoftwareOnly);
        assert!(!signer.hardware_type().supports_professional_license());
        let _ = signer.delete_key_file(); // Cleanup
    }

    #[tokio::test]
    async fn test_software_signer_algorithm() {
        let signer = SoftwareSigner::new("test_algo", test_key_dir()).unwrap();
        assert_eq!(signer.algorithm(), ClassicalAlgorithm::EcdsaP256);
        let _ = signer.delete_key_file(); // Cleanup
    }

    #[tokio::test]
    async fn test_software_signer_sign_and_verify() {
        use p256::ecdsa::signature::Verifier;

        let signing_key = crate::mint_p256_signing_key().unwrap();
        let verifying_key = *signing_key.verifying_key();

        let key_path = test_key_dir().join("test_sign.p256.key");
        let signer = SoftwareSigner::with_key(signing_key, "test_sign".into(), key_path.clone());

        let data = b"test data to sign";
        let signature_bytes = signer.sign(data).await.unwrap();

        // Verify signature
        let signature = Signature::from_slice(&signature_bytes).unwrap();
        assert!(verifying_key.verify(data, &signature).is_ok());

        let _ = std::fs::remove_file(&key_path); // Cleanup
    }

    #[tokio::test]
    async fn test_software_signer_attestation() {
        let signer = SoftwareSigner::new("test_attest", test_key_dir()).unwrap();
        let attestation = signer.attestation().await.unwrap();

        match attestation {
            PlatformAttestation::Software(sa) => {
                assert!(sa.security_warning.contains("SOFTWARE_ONLY"));
                assert!(sa.storage.starts_with("file:"));
            },
            _ => panic!("Expected SoftwareAttestation"),
        }
        let _ = signer.delete_key_file(); // Cleanup
    }

    #[tokio::test]
    async fn test_software_signer_rejects_hardware_requirement() {
        let signer = SoftwareSigner::new("test_hw_reject", test_key_dir()).unwrap();
        let config = KeyGenConfig::new("test").require_hardware(true);

        let result = signer.generate_key(&config).await;
        assert!(matches!(result, Err(KeyringError::HardwareError { .. })));
        let _ = signer.delete_key_file(); // Cleanup
    }

    /// A key file that is present and is no key is refused and left alone.
    #[test]
    fn a_key_file_that_is_no_key_is_not_minted_over() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("damaged.p256.key");
        std::fs::write(&path, b"not a key").unwrap();

        let Err(err) = SoftwareSigner::new("damaged", dir.path()) else {
            panic!("a damaged key file is refused");
        };
        assert!(matches!(err, KeyringError::StorageFailed { .. }), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), b"not a key");
    }

    /// Callers that open one alias at once in a fresh directory end with one
    /// key: one mints it and the others open it. None fails, and none holds
    /// a key the file does not.
    #[test]
    fn callers_at_once_mint_one_key() {
        const CALLERS: usize = 12;
        let dir = tempfile::tempdir().unwrap();
        let start = std::sync::Barrier::new(CALLERS);
        let keys: Vec<Vec<u8>> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..CALLERS)
                .map(|_| {
                    let (dir, start) = (dir.path(), &start);
                    s.spawn(move || {
                        start.wait();
                        let signer =
                            SoftwareSigner::new("shared", dir).expect("every caller opens");
                        signer.signing_key.as_ref().unwrap().to_bytes().to_vec()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let on_disk = std::fs::read(dir.path().join("shared.p256.key")).unwrap();
        for key in &keys {
            assert_eq!(key, &on_disk, "every caller holds the key the file holds");
        }
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    /// A new key file is readable by its owner alone, and no temporary file
    /// is left beside it.
    #[cfg(unix)]
    #[test]
    fn a_new_key_file_is_private() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let _signer = SoftwareSigner::new("fresh", dir.path()).expect("a fresh directory mints");
        let path = dir.path().join("fresh.p256.key");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn test_software_signer_persistence() {
        let key_dir = test_key_dir();
        let alias = "test_persist";

        // Create signer and get public key
        let pubkey1 = {
            let signer = SoftwareSigner::new(alias, &key_dir).unwrap();
            signer.public_key().await.unwrap()
        };

        // Create another signer with same alias - should load same key
        let pubkey2 = {
            let signer = SoftwareSigner::new(alias, &key_dir).unwrap();
            signer.public_key().await.unwrap()
        };

        assert_eq!(pubkey1, pubkey2, "Persisted key should be loaded");

        // Cleanup
        let _ = std::fs::remove_file(key_dir.join(format!("{}.p256.key", alias)));
    }

    #[tokio::test]
    async fn test_software_signer_storage_descriptor() {
        use crate::types::StorageDescriptor;

        let key_dir = test_key_dir();
        let alias = "test_descriptor";
        let signer = SoftwareSigner::new(alias, &key_dir).unwrap();

        let descriptor = signer.storage_descriptor();
        match descriptor {
            StorageDescriptor::SoftwareFile { path } => {
                assert_eq!(
                    path,
                    key_dir.join(format!("{}.p256.key", alias)),
                    "SoftwareSigner descriptor must point at the key file"
                );
            },
            other => panic!("Expected SoftwareFile descriptor, got {:?}", other),
        }
        assert!(!signer.storage_descriptor().is_hardware_backed());

        // Cleanup
        let _ = std::fs::remove_file(key_dir.join(format!("{}.p256.key", alias)));
    }

    #[tokio::test]
    async fn test_ed25519_software_signer_storage_descriptor() {
        use crate::types::StorageDescriptor;

        let signer = Ed25519SoftwareSigner::new("test_ed25519_descriptor");
        // Ed25519SoftwareSigner is RAM-only by design — the wrapper layer
        // (MutableEd25519Signer + SecureBlobStorage) is what provides
        // persistence. The bare signer reports InMemory truthfully.
        assert_eq!(signer.storage_descriptor(), StorageDescriptor::InMemory);
        assert!(!signer.storage_descriptor().is_hardware_backed());
        assert_eq!(signer.storage_descriptor().disk_path(), None);
    }

    #[tokio::test]
    async fn test_mutable_software_signer() {
        let key_dir = test_key_dir();
        let signer = MutableSoftwareSigner::new("test_mutable", &key_dir).unwrap();

        // Key is auto-generated by new(), so generating with the same alias should fail
        let config = KeyGenConfig::new("test_mutable").require_hardware(false);
        let result = signer.generate_key_mut(&config);
        assert!(matches!(result, Err(KeyringError::KeyAlreadyExists { .. })));

        // Cleanup
        let _ = std::fs::remove_file(key_dir.join("test_mutable.p256.key"));
    }

    #[tokio::test]
    async fn test_ed25519_software_signer_from_bytes() {
        // Generate a random 32-byte seed
        let seed: [u8; 32] = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
            0x1d, 0x1e, 0x1f, 0x20,
        ];

        let signer = Ed25519SoftwareSigner::from_bytes(&seed, "test_ed25519").unwrap();

        // Check algorithm
        assert_eq!(signer.algorithm(), ClassicalAlgorithm::Ed25519);
        assert_eq!(signer.hardware_type(), HardwareType::SoftwareOnly);

        // Check has_key
        assert!(signer.has_key());

        // Get public key
        let pubkey = signer.public_key().await.unwrap();
        assert_eq!(pubkey.len(), 32);

        // Sign and verify
        let data = b"test data to sign";
        let signature = signer.sign(data).await.unwrap();
        assert_eq!(signature.len(), 64);

        // Verify signature using ed25519-dalek
        use ed25519_dalek::{Signature as DalekSignature, Verifier, VerifyingKey};
        let verifying_key = VerifyingKey::from_bytes(&pubkey.try_into().unwrap()).unwrap();
        let dalek_sig = DalekSignature::from_slice(&signature).unwrap();
        assert!(verifying_key.verify(data, &dalek_sig).is_ok());
    }

    #[tokio::test]
    async fn test_ed25519_invalid_key_length() {
        // Test with wrong key length
        let short_seed = [0u8; 16];
        let result = Ed25519SoftwareSigner::from_bytes(&short_seed, "test");
        assert!(matches!(result, Err(KeyringError::InvalidKey { .. })));

        let long_seed = [0u8; 64];
        let result = Ed25519SoftwareSigner::from_bytes(&long_seed, "test");
        assert!(matches!(result, Err(KeyringError::InvalidKey { .. })));
    }
}

/// The in-memory signers, which are all the slim (no `fs`) profile has.
#[cfg(test)]
mod in_memory_tests {
    use super::*;
    use p256::ecdsa::signature::Verifier;

    #[tokio::test]
    async fn seeded_signer_signs_and_reports_in_memory_software_only() {
        let seed = [7u8; 32];
        let signer = SoftwareSigner::from_seed_bytes(&seed, "wasm-node").unwrap();
        assert_eq!(signer.hardware_type(), HardwareType::SoftwareOnly);
        assert_eq!(signer.storage_descriptor(), StorageDescriptor::InMemory);
        assert!(signer.key_exists("wasm-node").await.unwrap());

        let data = b"browser nodes are equal";
        let sig = Signature::from_slice(&signer.sign(data).await.unwrap()).unwrap();
        let expected = SigningKey::from_slice(&seed).unwrap();
        assert!(expected.verifying_key().verify(data, &sig).is_ok());

        // The same seed is the same identity.
        let again = SoftwareSigner::from_seed_bytes(&seed, "wasm-node").unwrap();
        assert_eq!(
            signer.public_key().await.unwrap(),
            again.public_key().await.unwrap()
        );

        match signer.attestation().await.unwrap() {
            PlatformAttestation::Software(sa) => {
                assert_eq!(sa.storage, "memory");
                assert!(sa.security_warning.starts_with("SOFTWARE_ONLY"));
                assert!(sa.security_warning.contains("UNLICENSED_COMMUNITY"));
            },
            other => panic!("expected a software attestation, got {other:?}"),
        }
    }

    #[test]
    fn seeded_signer_rejects_bad_seeds() {
        assert!(matches!(
            SoftwareSigner::from_seed_bytes(&[1u8; 31], "x"),
            Err(KeyringError::InvalidKey { .. })
        ));
        // Zero is not a valid P-256 scalar.
        assert!(matches!(
            SoftwareSigner::from_seed_bytes(&[0u8; 32], "x"),
            Err(KeyringError::InvalidKey { .. })
        ));
    }

    #[tokio::test]
    async fn generated_in_memory_keys_differ_and_refuse_hardware() {
        let a = SoftwareSigner::generate_in_memory("a").unwrap();
        let b = SoftwareSigner::generate_in_memory("b").unwrap();
        assert_ne!(a.public_key().await.unwrap(), b.public_key().await.unwrap());
        assert!(matches!(
            a.generate_key(&KeyGenConfig::new("a").require_hardware(true))
                .await,
            Err(KeyringError::HardwareError { .. })
        ));
        assert!(a
            .generate_key(&KeyGenConfig::new("a").require_hardware(false))
            .await
            .is_ok());
        assert!(a.delete_key("a").await.is_ok());
        assert!(matches!(
            a.delete_key("other").await,
            Err(KeyringError::KeyNotFound { .. })
        ));
    }

    #[tokio::test]
    async fn ed25519_signer_from_caller_bytes() {
        let signer = Ed25519SoftwareSigner::from_bytes(&[9u8; 32], "ed").unwrap();
        assert_eq!(signer.hardware_type(), HardwareType::SoftwareOnly);
        assert_eq!(signer.public_key().await.unwrap().len(), 32);
        assert_eq!(signer.sign(b"m").await.unwrap().len(), 64);
    }
}
