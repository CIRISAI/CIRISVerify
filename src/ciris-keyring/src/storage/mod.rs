//! Generic secure blob storage abstraction.
//!
//! Platform-specific implementations:
//! - `PluginTpmSecureBlobStorage` - TPM 2.0 via the runtime-loaded TPM plugin
//!   (`tpm-plugin` feature)
//! - `AndroidKeystoreSecureBlobStorage` - Android Keystore (requires `android` feature)
//! - `SecureEnclaveSecureBlobStorage` - iOS/macOS Secure Enclave
//! - `SoftwareSecureBlobStorage` - software fallback
//!
//! This module provides a platform-agnostic interface for storing arbitrary
//! secret material (keys, seeds, etc.) with hardware-backed protection where
//! available.
//!
//! # Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────────┐
//! │                    SecureBlobStorage Trait                       │
//! │  store(key_id, data) -> Result<()>                              │
//! │  load(key_id) -> Result<Vec<u8>>                                │
//! │  exists(key_id) -> bool                                         │
//! │  delete(key_id) -> Result<()>                                   │
//! └─────────────────────────────────────────────────────────────────┘
//!                              │
//!          ┌──────────────────┼──────────────────┐
//!          ▼                  ▼                  ▼
//!    ┌──────────┐      ┌──────────┐      ┌──────────┐
//!    │   TPM    │      │ Android  │      │   iOS    │
//!    │ Storage  │      │ Keystore │      │   SE     │
//!    └──────────┘      └──────────┘      └──────────┘
//! ```
//!
//! # Key IDs
//!
//! Key IDs are namespaced strings that identify stored secrets:
//! - `identity.ed25519` - Ed25519 signing key seed
//! - `identity.wallet_seed` - secp256k1 wallet derivation seed
//! - `identity.pqc_seed` - Post-quantum key seed (future)
//!
//! # Example
//!
//! ```rust,ignore
//! use ciris_keyring::storage::{SecureBlobStorage, create_platform_storage};
//!
//! let storage = create_platform_storage("my-agent", "/path/to/keys")?;
//!
//! // Store a secret
//! storage.store("identity.wallet_seed", &seed_bytes)?;
//!
//! // Load it back
//! let loaded = storage.load("identity.wallet_seed")?;
//!
//! // Check existence
//! if storage.exists("identity.wallet_seed") {
//!     storage.delete("identity.wallet_seed")?;
//! }
//! ```

// Platform-specific implementations.
//
// NB (v8.0.0, CIRISVerify#141): the link-time `TpmSecureBlobStorage` (tss-esapi)
// was DELETED. TPM-sealed blob storage is now provided solely by the runtime
// `dlopen` plugin (`PluginTpmSecureBlobStorage` below).

/// Runtime-`dlopen` TPM storage (CIRISVerify#130) — TPM custody on every target
/// (incl. the wheel cdylib + musl), via the plugin instead of link-bound
/// tss-esapi.
#[cfg(feature = "tpm-plugin")]
pub mod tpm_plugin_storage;

/// The durable store of FSD-009 §5.2, shared by the file-backed tiers.
#[cfg(feature = "fs")]
pub(crate) mod durable;

#[cfg(feature = "tpm-plugin")]
pub use tpm_plugin_storage::PluginTpmSecureBlobStorage;

#[cfg(all(feature = "fs", target_os = "android"))]
pub mod android;

#[cfg(all(feature = "fs", target_os = "android"))]
pub use android::AndroidKeystoreSecureBlobStorage;

#[cfg(all(feature = "fs", any(target_os = "ios", target_os = "macos")))]
pub mod ios;

#[cfg(all(feature = "fs", any(target_os = "ios", target_os = "macos")))]
pub use ios::SecureEnclaveSecureBlobStorage;

use crate::error::KeyringError;
#[cfg(feature = "fs")]
use std::path::PathBuf;
use zeroize::Zeroizing;

/// Take a turn at minting the secret `key_id` of `alias` kept under
/// `storage_dir` ([`durable::mint_turn`]): held from a second look for the
/// secret until it is stored, so that callers which found none at the same
/// moment mint one secret between them. The name of the file locked is made
/// from `alias` and `key_id`, with every character a file name may not carry
/// replaced.
///
/// # Errors
/// [`KeyringError::StorageFailed`] where the turn cannot be taken.
#[cfg(feature = "fs")]
pub(crate) fn mint_turn(
    storage_dir: &std::path::Path,
    alias: &str,
    key_id: &str,
) -> Result<durable::MintTurn, KeyringError> {
    let name: String = format!("{alias}.{key_id}")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    durable::mint_turn(storage_dir, &name).map_err(|e| KeyringError::StorageFailed {
        reason: format!(
            "cannot take the minting turn for '{alias}' in {}: {e}",
            storage_dir.display()
        ),
    })
}

/// Trait for platform-agnostic secure blob storage.
///
/// Implementations provide hardware-backed protection where available
/// (TPM, Secure Enclave, Android Keystore) with software fallback.
pub trait SecureBlobStorage: Send + Sync {
    /// Store a secret blob with the given key ID. A secret that is made once
    /// and cannot be made again goes through [`store_lasting`].
    ///
    /// Overwrites any existing data for this key ID.
    ///
    /// # Arguments
    /// * `key_id` - Unique identifier for this secret (e.g., "identity.wallet_seed")
    /// * `data` - Raw secret bytes to store
    ///
    /// # Errors
    /// Returns error if storage fails (hardware unavailable, I/O error, etc.)
    fn store(&self, key_id: &str, data: &[u8]) -> Result<(), KeyringError>;

    /// Load a secret blob by key ID.
    ///
    /// # Arguments
    /// * `key_id` - Unique identifier for the secret
    ///
    /// # Returns
    /// The raw secret bytes, or error if not found or decryption fails.
    ///
    /// # Errors
    /// An absent key MUST be [`KeyringError::KeyNotFound`] - not
    /// `StorageFailed`, whatever the underlying I/O said. The sealed signers'
    /// `open_or_create` mints only on `KeyNotFound`, so a backend that reports
    /// absence any other way can open keys but never create one: a fresh
    /// install cannot mint its first key (CIRISVerify#288). `StorageFailed` is
    /// for a key that exists and could not be read.
    fn load(&self, key_id: &str) -> Result<Vec<u8>, KeyringError>;

    /// Check if a secret exists for the given key ID.
    fn exists(&self, key_id: &str) -> bool;

    /// Delete a secret by key ID.
    ///
    /// # Errors
    /// Returns error if deletion fails. Returns Ok(()) if key doesn't exist.
    fn delete(&self, key_id: &str) -> Result<(), KeyringError>;

    /// List all stored key IDs.
    fn list_keys(&self) -> Result<Vec<String>, KeyringError>;

    /// Returns true if this storage is hardware-backed.
    fn is_hardware_backed(&self) -> bool;

    /// Get diagnostics information about this storage.
    fn diagnostics(&self) -> String;

    /// Store a secret blob **durably** (FSD-009 §5.2), sealed as [`Self::store`]
    /// seals it. Returns only when the new blob is on stable storage: a new
    /// file is written beside the old one and flushed, renamed over it, and
    /// the directory flushed. After a stop the blob is the old one whole or
    /// the new one whole.
    ///
    /// [`Self::store`] is unchanged and makes no such promise.
    ///
    /// # Errors
    /// [`KeyringError::NotSupported`] from a storage with no durable store
    /// (the default); [`KeyringError::StorageFailed`] when a step of the write
    /// failed, after which the blob is the old one, or the new one when only
    /// the directory's flush failed.
    fn store_durable(&self, key_id: &str, data: &[u8]) -> Result<(), KeyringError> {
        let _ = (key_id, data);
        Err(KeyringError::NotSupported {
            operation: "durable store (FSD-009 §5.2)".to_string(),
        })
    }

    /// Whether [`Self::store_durable`] keeps its promise where this storage
    /// writes: a probe runs the same steps on a file of its own. A storage
    /// that does not keep it must not be used where FSD-009 §5.2 is asked for.
    ///
    /// The probe finds flushes that the system refuses. It does not find a
    /// medium that accepts a flush without making the bytes stable.
    ///
    /// # Errors
    /// [`KeyringError::NotSupported`] when it does not keep the promise, and
    /// from a storage with no durable store (the default).
    fn check_durable(&self) -> Result<(), KeyringError> {
        Err(KeyringError::NotSupported {
            operation: "durable store (FSD-009 §5.2)".to_string(),
        })
    }
}

/// Store a secret that is made once and cannot be made again: durably where
/// the storage and the medium can ([`SecureBlobStorage::store_durable`]), so
/// that a power cut just after leaves it whole, and as
/// [`SecureBlobStorage::store`] does where they refuse the flush.
///
/// # Errors
/// That of `store`, where neither wrote the secret.
pub fn store_lasting(
    storage: &dyn SecureBlobStorage,
    key_id: &str,
    data: &[u8],
) -> Result<(), KeyringError> {
    storage.store_durable(key_id, data).or_else(|e| {
        tracing::debug!(key_id = %key_id, error = %e, "no durable store here; stored without one");
        storage.store(key_id, data)
    })
}

/// The secret of `N` bytes stored under `key_id`, wiped when it is dropped.
///
/// # Errors
/// That of `load`; [`KeyringError::InvalidKey`] where what is stored has
/// another length.
pub(crate) fn load_secret<const N: usize>(
    storage: &dyn SecureBlobStorage,
    key_id: &str,
) -> Result<Zeroizing<[u8; N]>, KeyringError> {
    let raw = Zeroizing::new(storage.load(key_id)?);
    <[u8; N]>::try_from(raw.as_slice())
        .map(Zeroizing::new)
        .map_err(|_| KeyringError::InvalidKey {
            reason: format!(
                "what is stored as {key_id} has {} bytes, not {N}",
                raw.len()
            ),
        })
}

/// The bytes of a nonce in a file of [`seal_blob`].
#[cfg(feature = "fs")]
const BLOB_NONCE_LEN: usize = 12;

/// The key of the blob `key_id` under a storage's master key. `salt` is the
/// storage's own.
#[cfg(feature = "fs")]
pub(crate) fn blob_key(salt: &[u8], master: &[u8; 32], key_id: &str) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf::Hkdf::<sha2::Sha256>::new(Some(salt), master)
        .expand(key_id.as_bytes(), key.as_mut())
        .expect("32 is a valid HKDF-SHA256 output length");
    key
}

/// `plaintext` under AES-256-GCM: `nonce (12) ‖ ciphertext ‖ tag`.
#[cfg(feature = "fs")]
pub(crate) fn seal_blob(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, KeyringError> {
    use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit};
    let mut nonce = [0u8; BLOB_NONCE_LEN];
    crate::mint_key_material(&mut nonce, "a nonce")?;
    let ciphertext = Aes256Gcm::new(key.into())
        .encrypt(&nonce.into(), plaintext)
        .map_err(|e| KeyringError::StorageFailed {
            reason: format!("Encryption failed: {e}"),
        })?;
    Ok([&nonce[..], &ciphertext].concat())
}

/// What [`seal_blob`] sealed.
#[cfg(feature = "fs")]
pub(crate) fn open_blob(key: &[u8; 32], sealed: &[u8]) -> Result<Vec<u8>, KeyringError> {
    use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit};
    let (nonce, ciphertext) = sealed
        .split_first_chunk::<BLOB_NONCE_LEN>()
        .ok_or_else(|| KeyringError::StorageFailed {
            reason: "Encrypted data too short".into(),
        })?;
    Aes256Gcm::new(key.into())
        .decrypt(nonce.into(), ciphertext)
        .map_err(|e| KeyringError::StorageFailed {
            reason: format!("Decryption failed (wrong key or changed data): {e}"),
        })
}

/// The error of a durable write of `key_id`.
#[cfg(feature = "fs")]
pub(crate) fn durable_write_failed(key_id: &str, e: &std::io::Error) -> KeyringError {
    KeyringError::StorageFailed {
        reason: format!("durable write of {key_id}: {e}"),
    }
}

/// The error of a durable probe that failed in `dir`.
#[cfg(feature = "fs")]
pub(crate) fn not_durable(dir: &std::path::Path, e: &std::io::Error) -> KeyringError {
    KeyringError::NotSupported {
        operation: format!("durable store (FSD-009 §5.2) in {}: {e}", dir.display()),
    }
}

/// Storage backend type, determined at runtime based on platform capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageBackend {
    /// TPM 2.0 (Linux/Windows)
    Tpm,
    /// Android Keystore / StrongBox
    AndroidKeystore,
    /// iOS/macOS Secure Enclave
    SecureEnclave,
    /// Software-only (encrypted with derived key)
    Software,
}

impl std::fmt::Display for StorageBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StorageBackend::Tpm => write!(f, "TPM 2.0"),
            StorageBackend::AndroidKeystore => write!(f, "Android Keystore"),
            StorageBackend::SecureEnclave => write!(f, "Secure Enclave"),
            StorageBackend::Software => write!(f, "Software"),
        }
    }
}

// =============================================================================
// Software Storage Implementation
// =============================================================================

/// Software-only secure storage using AES-256-GCM.
///
/// Keys are encrypted with a password-derived key (Argon2id) and stored
/// in individual files. This is the fallback when hardware is unavailable.
#[cfg(feature = "fs")]
pub struct SoftwareSecureBlobStorage {
    /// Base directory for storing encrypted blobs
    storage_dir: PathBuf,
    /// Alias prefix for file naming
    alias: String,
    /// Cached encryption key (derived from password or generated)
    encryption_key: std::sync::RwLock<Option<Zeroizing<[u8; 32]>>>,
}

#[cfg(feature = "fs")]
impl SoftwareSecureBlobStorage {
    /// Create new software storage.
    ///
    /// # Arguments
    /// * `alias` - Prefix for stored files
    /// * `storage_dir` - Directory to store encrypted blobs
    pub fn new(
        alias: impl Into<String>,
        storage_dir: impl Into<PathBuf>,
    ) -> Result<Self, KeyringError> {
        let alias = alias.into();
        let storage_dir = storage_dir.into();

        // Ensure storage directory exists
        std::fs::create_dir_all(&storage_dir).map_err(|e| KeyringError::StorageFailed {
            reason: format!("Failed to create storage directory: {}", e),
        })?;

        tracing::info!(
            alias = %alias,
            storage_dir = ?storage_dir,
            "SoftwareSecureBlobStorage initialized"
        );

        Ok(Self {
            storage_dir,
            alias,
            encryption_key: std::sync::RwLock::new(None),
        })
    }

    /// Initialize with a master key (32 bytes).
    ///
    /// All blobs will be encrypted with keys derived from this master key.
    pub fn init_with_master_key(&self, master_key: &[u8; 32]) -> Result<(), KeyringError> {
        let mut key = self
            .encryption_key
            .write()
            .map_err(|_| KeyringError::StorageFailed {
                reason: "Failed to acquire encryption key lock".into(),
            })?;
        *key = Some(Zeroizing::new(*master_key));
        Ok(())
    }

    /// Generate and store a random master key, where none is stored.
    ///
    /// The master key is stored in a special file and used to derive
    /// per-blob encryption keys. Where a master key file is already there,
    /// that key is loaded and none is stored: a stored master key is never
    /// replaced, since every blob under it would be lost, and of several
    /// callers that find none, one stores its key and the others load it.
    pub fn init_with_random_key(&self) -> Result<(), KeyringError> {
        let mut master_key = Zeroizing::new([0u8; 32]);
        crate::mint_key_material(master_key.as_mut(), "a software blob master key")?;

        // Store the master key (this is the weak point for software-only mode)
        // The file is created readable by its owner alone (Unix) and appears
        // whole: at no moment do other users read the key.
        let master_key_path = self.storage_dir.join(format!("{}.master.key", self.alias));
        let created = durable::create_private(&master_key_path, master_key.as_ref()).map_err(|e| {
            KeyringError::StorageFailed {
                reason: format!("Failed to write master key: {}", e),
            }
        });
        match created? {
            durable::Created::New => self.init_with_master_key(&master_key)?,
            // Another caller's master key is the file: load it.
            durable::Created::Existing => {
                if !self.try_load_master_key()? {
                    return Err(KeyringError::StorageFailed {
                        reason: "the master key file appeared and is gone".into(),
                    });
                }
            },
        }

        tracing::info!("Master key ready");
        Ok(())
    }

    /// Load master key from storage if it exists.
    pub fn try_load_master_key(&self) -> Result<bool, KeyringError> {
        let master_key_path = self.storage_dir.join(format!("{}.master.key", self.alias));

        if !master_key_path.exists() {
            return Ok(false);
        }

        let bytes = Zeroizing::new(std::fs::read(&master_key_path).map_err(|e| {
            KeyringError::StorageFailed {
                reason: format!("Failed to read master key: {}", e),
            }
        })?);
        let master_key =
            <&[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| KeyringError::StorageFailed {
                reason: format!("Invalid master key length: {}", bytes.len()),
            })?;
        self.init_with_master_key(master_key)?;

        tracing::debug!("Loaded existing master key");
        Ok(true)
    }

    /// The master key held in memory, if one is.
    fn held_master_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>, KeyringError> {
        self.encryption_key
            .read()
            .map(|key| key.clone())
            .map_err(|_| KeyringError::StorageFailed {
                reason: "Failed to acquire encryption key lock".into(),
            })
    }

    /// The master key: the one held, else the stored one, else a new one.
    fn ensure_master_key(&self) -> Result<Zeroizing<[u8; 32]>, KeyringError> {
        if let Some(key) = self.held_master_key()? {
            return Ok(key);
        }
        if !self.try_load_master_key()? {
            self.init_with_random_key()?;
        }
        self.held_master_key()?
            .ok_or_else(|| KeyringError::StorageFailed {
                reason: "Master key not initialized".into(),
            })
    }

    /// The key of one blob, from the master key.
    fn derive_blob_key(&self, key_id: &str) -> Result<Zeroizing<[u8; 32]>, KeyringError> {
        let master = self.ensure_master_key()?;
        Ok(blob_key(b"CIRIS-blob-storage-v1", &master, key_id))
    }

    /// Get the file path for a key ID.
    fn blob_path(&self, key_id: &str) -> PathBuf {
        // Sanitize key_id for filesystem
        let safe_id = key_id.replace(['/', '\\', ':', '*', '?', '"', '<', '>', '|'], "_");
        self.storage_dir
            .join(format!("{}.{}.blob", self.alias, safe_id))
    }
}

#[cfg(feature = "fs")]
impl SecureBlobStorage for SoftwareSecureBlobStorage {
    fn store(&self, key_id: &str, data: &[u8]) -> Result<(), KeyringError> {
        let encrypted = seal_blob(&*self.derive_blob_key(key_id)?, data)?;

        let path = self.blob_path(key_id);

        // Written to a temporary file its owner alone can read, then renamed.
        durable::write_private(&path, &encrypted).map_err(|e| KeyringError::StorageFailed {
            reason: format!("Failed to write blob: {}", e),
        })?;

        tracing::debug!(key_id = %key_id, path = ?path, "Stored encrypted blob");
        Ok(())
    }

    fn load(&self, key_id: &str) -> Result<Vec<u8>, KeyringError> {
        let path = self.blob_path(key_id);

        if !path.exists() {
            return Err(KeyringError::KeyNotFound {
                alias: key_id.to_string(),
            });
        }

        let encrypted = std::fs::read(&path).map_err(|e| KeyringError::StorageFailed {
            reason: format!("Failed to read blob: {}", e),
        })?;

        let decrypted = open_blob(&*self.derive_blob_key(key_id)?, &encrypted)?;

        tracing::debug!(key_id = %key_id, "Loaded encrypted blob");
        Ok(decrypted)
    }

    fn exists(&self, key_id: &str) -> bool {
        self.blob_path(key_id).exists()
    }

    fn delete(&self, key_id: &str) -> Result<(), KeyringError> {
        let path = self.blob_path(key_id);

        if path.exists() {
            std::fs::remove_file(&path).map_err(|e| KeyringError::StorageFailed {
                reason: format!("Failed to delete blob: {}", e),
            })?;
            tracing::info!(key_id = %key_id, "Deleted blob");
        }

        Ok(())
    }

    fn list_keys(&self) -> Result<Vec<String>, KeyringError> {
        let prefix = format!("{}.", self.alias);
        let suffix = ".blob";

        let mut keys = Vec::new();

        let entries =
            std::fs::read_dir(&self.storage_dir).map_err(|e| KeyringError::StorageFailed {
                reason: format!("Failed to read storage directory: {}", e),
            })?;

        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if name.starts_with(&prefix) && name.ends_with(suffix) {
                    // Extract key_id from filename
                    let key_id = &name[prefix.len()..name.len() - suffix.len()];
                    keys.push(key_id.to_string());
                }
            }
        }

        Ok(keys)
    }

    fn is_hardware_backed(&self) -> bool {
        false
    }

    /// The software tier's sealing, written durably. The master key file is
    /// flushed first: a durable blob is unreadable without it.
    fn store_durable(&self, key_id: &str, data: &[u8]) -> Result<(), KeyringError> {
        // First: it stores the master key where there is none yet.
        let blob_key = self.derive_blob_key(key_id)?;
        let master_key_path = self.storage_dir.join(format!("{}.master.key", self.alias));
        durable::flush_existing(&master_key_path)
            .map_err(|e| durable_write_failed("the master key", &e))?;
        let encrypted = seal_blob(&blob_key, data)?;
        durable::write(&self.blob_path(key_id), &encrypted)
            .map_err(|e| durable_write_failed(key_id, &e))?;
        tracing::debug!(key_id = %key_id, "Stored encrypted blob durably");
        Ok(())
    }

    fn check_durable(&self) -> Result<(), KeyringError> {
        durable::probe(&self.storage_dir).map_err(|e| not_durable(&self.storage_dir, &e))
    }

    fn diagnostics(&self) -> String {
        let keys = self.list_keys().unwrap_or_default();
        format!(
            "SoftwareSecureBlobStorage:\n\
             - Alias: {}\n\
             - Storage dir: {:?}\n\
             - Hardware backed: false\n\
             - Stored keys: {:?}",
            self.alias, self.storage_dir, keys
        )
    }
}

// =============================================================================
// Legacy-key supersession notice (CIRISVerify#141/#145)
// =============================================================================

/// A legacy at-rest key artifact that [`archive_superseded_legacy_keys`]
/// archived after a higher-tier backend minted a fresh master for the same
/// alias. Non-destructive: the file is renamed, never deleted. No storage
/// constructor calls that function, so the storages' lists are empty.
#[derive(Debug, Clone)]
#[cfg(feature = "fs")]
pub struct SupersededLegacyKey {
    /// Where the legacy artifact used to live.
    pub original: PathBuf,
    /// Where it was moved (`*.superseded-pre-v8`), retained for recovery.
    pub archived: PathBuf,
}

/// Suffix appended when archiving a superseded legacy key artifact.
#[cfg(feature = "fs")]
const SUPERSEDED_SUFFIX: &str = "superseded-pre-v8";

/// Proof that a higher-tier backend **actually minted into that tier**
/// (CIRISVerify#292).
///
/// Supersession means "a higher tier replaced a lower one". That is only true
/// once the higher-tier mint has *succeeded* and *landed in the claimed tier* —
/// and before 17.0.0 nothing checked either. Both call sites archived **before**
/// minting, on intent rather than outcome, so a Secure Enclave init that fell
/// back to the keychain (or a TPM seal that failed outright) still archived the
/// lower-tier material. Since the archiver's own matcher covers exactly what the
/// software tier writes (`{alias}.master.key`, `{alias}.*.blob`), a fresh home
/// where software minted first had its **own, seconds-old** key archived as a
/// "prior install" — stranding a registered federation key and breaking first-run
/// claim on macOS (CIRISServer#595) and node identity on the iOS simulator
/// (CIRISServer#608).
///
/// This is a witness type rather than a `bool` parameter so the fallback case is
/// **unrepresentable**: there is no way to reach the archiver without having
/// asked the backend, after the mint, whether the key really landed in the
/// higher tier. A call site cannot forget the check, which is the difference
/// between fixing an instance and fixing the class.
#[derive(Debug, Clone)]
pub struct HigherTierMint<'a> {
    backend: &'a str,
}

impl<'a> HigherTierMint<'a> {
    /// Witness a completed higher-tier mint.
    ///
    /// `landed_in_tier` MUST be the backend's own **post-mint** observation —
    /// e.g. Secure Enclave storage's `is_secure_enclave` after
    /// `generate_wrapper_key` returned `Ok`, or a TPM seal that was written and
    /// read back. Passing a pre-mint assumption reintroduces #292.
    ///
    /// Returns `None` when the mint did not land in the claimed tier, in which
    /// case **nothing may be archived**: a backend that fell back is not a
    /// higher tier, it *is* the lower tier.
    #[must_use]
    pub fn witness(backend: &'a str, landed_in_tier: bool) -> Option<Self> {
        landed_in_tier.then_some(Self { backend })
    }

    /// The backend name, for the supersession log line.
    #[must_use]
    pub fn backend(&self) -> &str {
        self.backend
    }
}

/// Archive any **prior-install** at-rest artifacts for `alias` that a
/// now-completed higher-tier mint supersedes — renamed to
/// `*.superseded-pre-v8`, never deleted, and announced loudly rather than
/// silently orphaned (CIRISVerify#141/#145).
///
/// This is the v8 "rotate, don't migrate" handling: hardware keys can't be
/// exported to migrate, so a fresh hardware key supersedes the old one and the
/// old material is archived for recovery.
///
/// **Call this only AFTER the mint has succeeded**, which
/// [`HigherTierMint::witness`] is what enforces — see that type for the failure
/// this ordering caused (CIRISVerify#292).
///
/// Returns what was archived (empty if nothing prior existed). Callers should
/// surface it rather than discard it: the keyring cannot know whether an
/// archived artifact is a *registered* federation key, but the host can, and
/// only the host can decide what that means.
#[cfg(feature = "fs")]
pub fn archive_superseded_legacy_keys(
    alias: &str,
    storage_dir: &std::path::Path,
    mint: &HigherTierMint<'_>,
) -> Vec<SupersededLegacyKey> {
    let new_backend = mint.backend();
    // Legacy at-rest artifacts a prior install may have written under `alias`:
    //  - software:   `{alias}.master.key`, `{alias}.*.blob`
    //  - pre-v8 TPM: `{alias}.tpm_seal`, `{alias}.*.tpm_blob`, `{alias}.tpm_softfallback`
    // (the new plugin tier writes `{alias}.tpmplugin_seal` / `{alias}.*.tpmp_blob`,
    //  which are NOT matched here.)
    let is_legacy = |name: &str| -> bool {
        name == format!("{alias}.master.key")
            || name == format!("{alias}.tpm_seal")
            || name == format!("{alias}.tpm_softfallback")
            || name.ends_with(".blob")
            || name.ends_with(".tpm_blob")
    };

    let mut archived = Vec::new();
    for name in alias_files(alias, storage_dir).unwrap_or_default() {
        if name.ends_with(SUPERSEDED_SUFFIX) || !is_legacy(&name) {
            continue;
        }
        let original = storage_dir.join(&name);
        let dest = storage_dir.join(format!("{name}.{SUPERSEDED_SUFFIX}"));
        match std::fs::rename(&original, &dest) {
            Ok(()) => {
                tracing::warn!(
                    alias = %alias,
                    backend = %new_backend,
                    legacy = %original.display(),
                    archived = %dest.display(),
                    "KEY SUPERSEDED — a higher-tier backend minted a FRESH key for this alias and \
                     the mint landed in that tier; a prior-install key was found and ARCHIVED (not \
                     deleted, not silently orphaned). The fresh key is the active one. NOTE: the \
                     archived key MAY be a registered federation key — the pre-17.0.0 text here \
                     claimed no FedIDs existed, which stopped being true once fed-IDs were minted \
                     and registered (CIRISVerify#292). The keyring cannot tell; the host must check \
                     the returned list against its registry and rotate via Persist supersede if so."
                );
                archived.push(SupersededLegacyKey {
                    original,
                    archived: dest,
                });
            },
            Err(e) => {
                tracing::warn!(
                    alias = %alias,
                    legacy = %original.display(),
                    error = %e,
                    "Found a prior-install key but could not archive it (left in place)."
                );
            },
        }
    }
    archived
}

// =============================================================================
// Factory Function
// =============================================================================

/// The tier an alias's key material already lives in, read off the files in
/// `storage_dir` (CIRISVerify#311).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(feature = "fs")]
pub enum ExistingTier {
    /// The TPM plugin tier: a `{alias}.tpmplugin_seal`, with or without blobs.
    PluginTpm,
    /// The software tier: a `{alias}.master.key`.
    Software,
    /// The platform secure element (Secure Enclave / Android Keystore):
    /// blobs (`.blob` / `.enc`) with no software master.
    PlatformSecureElement,
    /// Nothing on disk for this alias: a genuinely fresh home.
    None,
}

/// The names of `alias`'s files in `storage_dir`; none where there is no such
/// directory.
///
/// An alias may be the beginning of another: `a.b.seed.blob` is blob `b.seed`
/// of `a` or blob `seed` of `a.b`. It is taken for the other's where the
/// other's master key or seal lies beside it.
///
/// # Errors
/// [`KeyringError::StorageFailed`] where the directory cannot be listed. What
/// it holds is then not known, which is not the same as nothing.
#[cfg(feature = "fs")]
fn alias_files(alias: &str, storage_dir: &std::path::Path) -> Result<Vec<String>, KeyringError> {
    let unread = |e: std::io::Error| KeyringError::StorageFailed {
        reason: format!(
            "cannot list {}, so whether {alias} has keys there is not known: {e}",
            storage_dir.display()
        ),
    };
    let entries = match std::fs::read_dir(storage_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(unread(e)),
    };
    let mut names = Vec::new();
    for entry in entries {
        if let Some(name) = entry.map_err(unread)?.file_name().to_str() {
            if is_file_of(alias, name) {
                names.push(name.to_string());
            }
        }
    }
    let others: Vec<String> = names
        .iter()
        .filter_map(|name| {
            [".master.key", ".tpmplugin_seal", ".tpm_seal"]
                .iter()
                .find_map(|end| before_archive(name).strip_suffix(end))
        })
        .filter(|other| other.len() > alias.len())
        .map(str::to_string)
        .collect();
    names.retain(|name| !others.iter().any(|other| is_file_of(other, name)));
    Ok(names)
}

/// Whether `name` has the form of a file of `alias`: the alias, a dot and a
/// name of its own. `a.b.blob` has it for `a` (blob `b`) and not for `a.b`,
/// where the blob would have no name.
#[cfg(feature = "fs")]
fn is_file_of(alias: &str, name: &str) -> bool {
    name.strip_prefix(alias)
        .and_then(|rest| rest.strip_prefix('.'))
        .is_some_and(|rest| {
            !["blob", "enc", "tpmp_blob", "tpm_blob"].contains(&before_archive(rest))
        })
}

/// A file's name before [`archive_superseded_legacy_keys`] renamed it.
#[cfg(feature = "fs")]
fn before_archive(name: &str) -> &str {
    name.strip_suffix(SUPERSEDED_SUFFIX)
        .and_then(|name| name.strip_suffix('.'))
        .unwrap_or(name)
}

/// The file the TPM tier keeps the sealed master of `alias` in.
#[cfg(feature = "fs")]
#[cfg_attr(
    any(target_os = "android", target_os = "ios", target_os = "macos"),
    allow(dead_code)
)]
pub(crate) fn tpm_seal_file(storage_dir: &std::path::Path, alias: &str) -> PathBuf {
    storage_dir.join(format!("{alias}.tpmplugin_seal"))
}

/// The file the TPM tier keeps the blob `key_id` of `alias` in.
#[cfg(feature = "fs")]
#[cfg_attr(
    any(target_os = "android", target_os = "ios", target_os = "macos"),
    allow(dead_code)
)]
pub(crate) fn tpm_blob_file(storage_dir: &std::path::Path, alias: &str, key_id: &str) -> PathBuf {
    let safe_id: String = key_id
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    storage_dir.join(format!("{alias}.{safe_id}.tpmp_blob"))
}

/// Which tier holds this alias's keys, by the artifacts present.
///
/// - plugin blobs (`{alias}.*.tpmp_blob`) → the plugin tier;
/// - a software master (`{alias}.master.key`) → the software tier;
/// - a plugin seal with no blobs → the plugin tier (nothing else to strand);
/// - secure-element blobs (`.blob` / `.enc`) with no software master → the
///   platform secure element;
/// - otherwise nothing.
///
/// # Errors
/// [`KeyringError::StorageFailed`] where the directory is there and cannot be
/// listed. A home that cannot be read is not a fresh one.
#[cfg(feature = "fs")]
pub fn tier_in_use(
    alias: &str,
    storage_dir: &std::path::Path,
) -> Result<ExistingTier, KeyringError> {
    let files = alias_files(alias, storage_dir)?;
    let has = |pred: &dyn Fn(&str) -> bool| files.iter().any(|n| pred(n));
    Ok(if has(&|n| n.ends_with(".tpmp_blob")) {
        ExistingTier::PluginTpm
    } else if has(&|n| n == format!("{alias}.master.key")) {
        ExistingTier::Software
    } else if has(&|n| n == format!("{alias}.tpmplugin_seal")) {
        ExistingTier::PluginTpm
    } else if has(&|n| n.ends_with(".blob") || n.ends_with(".enc")) {
        ExistingTier::PlatformSecureElement
    } else {
        ExistingTier::None
    })
}

/// [`tier_in_use`], with [`ExistingTier::None`] for a directory that cannot be
/// listed.
#[must_use]
#[cfg(feature = "fs")]
#[deprecated(
    since = "27.7.0",
    note = "reads a directory that cannot be listed as an empty one; use `tier_in_use`. Goes in 28.0.0"
)]
pub fn existing_tier(alias: &str, storage_dir: &std::path::Path) -> ExistingTier {
    tier_in_use(alias, storage_dir).unwrap_or(ExistingTier::None)
}

/// Undo a pre-#311 supersession that stranded the key (CIRISVerify#311 ask 3).
///
/// Before 20.3.0 a re-open under a newly visible higher tier minted that
/// tier's master and renamed the live software key to `*.superseded-pre-v8`
/// without writing anything into the new tier, so every later load answered
/// `KeyNotFound`. A home in that state has a superseded software master and
/// **no live blob in any tier**; restoring is then lossless — the archived
/// files are the only copy of the key. Returns the restored paths. A home with
/// any live blob is left alone: something was written after the archive, and
/// choosing between them is the host's decision, not this function's.
#[cfg(feature = "fs")]
pub fn restore_stranded_software_key(alias: &str, storage_dir: &std::path::Path) -> Vec<PathBuf> {
    // A directory that cannot be listed is left as it is.
    let Ok(files) = alias_files(alias, storage_dir) else {
        return Vec::new();
    };
    let superseded_master = format!("{alias}.master.key.{SUPERSEDED_SUFFIX}");
    let live_blob = |n: &String| {
        !n.ends_with(SUPERSEDED_SUFFIX)
            && (n.ends_with(".tpmp_blob") || n.ends_with(".blob") || n.ends_with(".enc"))
    };
    if !files.contains(&superseded_master)
        || files.iter().any(|n| n == &format!("{alias}.master.key"))
        || files.iter().any(live_blob)
    {
        return Vec::new();
    }
    let mut restored = Vec::new();
    for name in files.iter().filter(|n| n.ends_with(SUPERSEDED_SUFFIX)) {
        let original = &name[..name.len() - SUPERSEDED_SUFFIX.len() - 1];
        let (from, to) = (storage_dir.join(name), storage_dir.join(original));
        if to.exists() {
            continue;
        }
        match std::fs::rename(&from, &to) {
            Ok(()) => restored.push(to),
            Err(e) => tracing::warn!(
                alias = %alias,
                archived = %from.display(),
                error = %e,
                "could not restore a superseded key file"
            ),
        }
    }
    if !restored.is_empty() {
        tracing::warn!(
            alias = %alias,
            restored = restored.len(),
            "KEY RESTORED — this home's software key had been superseded by a higher-tier \
             master that never received it (CIRISVerify#311). The archived software key was \
             the only copy and is the active key again."
        );
    }
    restored
}

/// Refuse the software tier to an alias whose keys live in the platform's
/// secure element, on a platform that has one: a software master written now
/// would be the tier every later open picks, and the keys would stay unread
/// (CIRISVerify#411).
#[cfg(feature = "fs")]
fn refuse_software_over_secure_element(
    alias: &str,
    existing: ExistingTier,
    platform_has_secure_element: bool,
) -> Result<(), KeyringError> {
    if platform_has_secure_element && existing == ExistingTier::PlatformSecureElement {
        return Err(KeyringError::StorageFailed {
            reason: format!(
                "the keys of {alias} live in the platform's secure element or keychain, which \
                 did not open; refusing to start a software store beside them"
            ),
        });
    }
    Ok(())
}

/// Open the secure storage for `alias`, **in the tier its keys already live
/// in** (CIRISVerify#311).
///
/// A home that already holds key material reopens that tier and nothing
/// else: becoming able to reach a better tier later (a TPM plugin that turns
/// visible, a signed macOS binary) never moves an existing key, mints a new
/// master, or supersedes anything. Only a fresh alias, with nothing on disk,
/// gets the best tier available now (TPM plugin, then the platform's secure
/// element, then software). A home stranded by the pre-#311 behaviour is
/// restored first ([`restore_stranded_software_key`]). If the tier the keys
/// live in is unavailable (the plugin gone, say) this fails rather than falling
/// back, because falling back is how a key ends up unreadable.
///
/// # Arguments
/// * `alias` - Prefix for stored secrets
/// * `storage_dir` - Directory for file-based storage
///
/// # Returns
/// A boxed `SecureBlobStorage` implementation.
#[cfg(feature = "fs")]
pub fn create_platform_storage(
    alias: impl Into<String>,
    storage_dir: impl Into<PathBuf>,
) -> Result<Box<dyn SecureBlobStorage>, KeyringError> {
    let alias = alias.into();
    let storage_dir = storage_dir.into();

    restore_stranded_software_key(&alias, &storage_dir);
    let existing = tier_in_use(&alias, &storage_dir)?;
    match existing {
        ExistingTier::Software => {
            tracing::debug!(alias = %alias, "reopening the software tier this alias lives in");
            return Ok(Box::new(SoftwareSecureBlobStorage::new(
                alias,
                storage_dir,
            )?));
        },
        ExistingTier::PluginTpm => {
            #[cfg(feature = "tpm-plugin")]
            {
                return PluginTpmSecureBlobStorage::new(&alias, &storage_dir)
                    .map(|s| Box::new(s) as Box<dyn SecureBlobStorage>)
                    .map_err(|e| KeyringError::HardwareError {
                        reason: format!(
                            "alias {alias} is sealed under the TPM plugin, which is unavailable \
                             ({e}); refusing to fall back to another tier (CIRISVerify#311)"
                        ),
                    });
            }
            #[cfg(not(feature = "tpm-plugin"))]
            {
                return Err(KeyringError::NotSupported {
                    operation: format!(
                        "alias {alias} is sealed under the TPM plugin, and this build has no \
                         tpm-plugin support"
                    ),
                });
            }
        },
        ExistingTier::PlatformSecureElement | ExistingTier::None => {},
    }
    #[cfg(feature = "tpm-plugin")]
    let skip_plugin = existing == ExistingTier::PlatformSecureElement;

    // Runtime-loaded TPM plugin (CIRISVerify#130/#141) — the keyring's sole TPM
    // backend as of v8.0.0. TPM custody works wherever the plugin .so + a device
    // exist, incl. the wheel cdylib, musl, and any target — with no tss-esapi
    // link. `new` returns NotSupported when no plugin/TPM is present, so this is
    // a no-op fall-through on mobile/desktop
    // without one.
    #[cfg(feature = "tpm-plugin")]
    if !skip_plugin {
        match PluginTpmSecureBlobStorage::new(&alias, &storage_dir) {
            Ok(storage) => {
                tracing::info!(
                    alias = %alias,
                    "Using ciris-tpm-plugin (dlopen) TPM-backed secure storage for wallet seeds"
                );
                return Ok(Box::new(storage));
            },
            Err(e) => {
                tracing::debug!(
                    alias = %alias,
                    error = %e,
                    "TPM plugin storage unavailable, continuing backend selection"
                );
            },
        }
    }

    // Android Keystore (hardware-backed on supported devices)
    #[cfg(target_os = "android")]
    {
        match AndroidKeystoreSecureBlobStorage::new(&alias, &storage_dir) {
            Ok(storage) => {
                tracing::info!(
                    alias = %alias,
                    hw_backed = storage.is_hardware_backed(),
                    "Using Android Keystore-backed secure storage for wallet seeds"
                );
                return Ok(Box::new(storage));
            },
            Err(e) => {
                tracing::warn!(
                    alias = %alias,
                    error = %e,
                    "Android Keystore storage initialization failed, falling back to software"
                );
            },
        }
    }

    // iOS/macOS Secure Enclave
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    {
        match SecureEnclaveSecureBlobStorage::new(&alias, &storage_dir) {
            Ok(storage) => {
                // The constructor may succeed yet still fall back to a
                // keychain/software P-256 key (e.g. an unsigned macOS CLI
                // process: SE keygen → errSecMissingEntitlement). Don't name the
                // Enclave unless the master is actually SE-held — a
                // "Secure Enclave-backed ... hw_backed=false" line reads, to an
                // operator, as "it used the Enclave" when it did NOT (#139).
                if storage.is_hardware_backed() {
                    tracing::info!(
                        alias = %alias,
                        hw_backed = true,
                        "secure storage: Secure Enclave (hardware-backed) for wallet seeds"
                    );
                } else {
                    tracing::warn!(
                        alias = %alias,
                        hw_backed = false,
                        "secure storage: KEYCHAIN FALLBACK — Secure Enclave unavailable, key is \
                         software-at-rest (custody degraded; on a macOS CLI this is an \
                         entitlement/code-signing gap, not a hardware fault)"
                    );
                }
                return Ok(Box::new(storage));
            },
            Err(e) => {
                tracing::warn!(
                    alias = %alias,
                    error = %e,
                    "Secure Enclave storage initialization failed, falling back to software"
                );
            },
        }
    }

    refuse_software_over_secure_element(
        &alias,
        existing,
        cfg!(any(
            target_os = "android",
            target_os = "ios",
            target_os = "macos"
        )),
    )?;

    // Fall back to software storage
    tracing::info!(
        alias = %alias,
        "Using software-only secure storage for wallet seeds"
    );

    Ok(Box::new(SoftwareSecureBlobStorage::new(
        alias,
        storage_dir,
    )?))
}

/// The [`SecureBlobStorage`] contract, as assertions every backend's tests run.
///
/// Backends were tested separately, each against its own idea of the trait,
/// and one of them reported an absent key as `StorageFailed` - which left the
/// sealed signers able to open keys under it but never create one
/// (CIRISVerify#288). Checking each backend against ONE definition is what
/// stops that recurring.
#[cfg(all(test, feature = "fs"))]
pub(crate) mod contract {
    use super::SecureBlobStorage;
    use crate::error::KeyringError;

    /// An absent key is `KeyNotFound` - the variant `open_or_create` mints on.
    pub(crate) fn absent_key_is_key_not_found(storage: &dyn SecureBlobStorage) {
        let key_id = "contract.never-stored";
        assert!(!storage.exists(key_id), "precondition: key must be absent");
        match storage.load(key_id) {
            Err(KeyringError::KeyNotFound { .. }) => {},
            other => panic!(
                "load() of an absent key must be KeyNotFound (open_or_create mints only on \
                 that); got {other:?}"
            ),
        }
    }

    /// What was stored is what loads, and `exists` agrees with `load`.
    pub(crate) fn store_load_round_trips(storage: &dyn SecureBlobStorage) {
        let key_id = "contract.round-trip";
        let data = b"contract secret bytes";
        storage.store(key_id, data).expect("store");
        assert!(storage.exists(key_id), "exists() after store");
        assert_eq!(storage.load(key_id).expect("load"), data);
        storage.delete(key_id).expect("delete");
        assert!(!storage.exists(key_id), "exists() after delete");
        absent_key_is_key_not_found_named(storage, key_id);
    }

    /// A durable store loads back as `store` does, overwrites, keeps its
    /// promise here, and leaves no temporary file.
    pub(crate) fn durable_store_round_trips(storage: &dyn SecureBlobStorage) {
        storage
            .check_durable()
            .expect("a temp dir keeps the promise");
        let key_id = "contract-durable";
        storage
            .store_durable(key_id, b"first")
            .expect("store_durable");
        storage
            .store_durable(key_id, b"second")
            .expect("store_durable");
        assert!(storage.exists(key_id));
        assert_eq!(storage.load(key_id).expect("load"), b"second");
        assert!(storage
            .list_keys()
            .expect("list")
            .contains(&key_id.to_string()));
        storage.delete(key_id).expect("delete");
        absent_key_is_key_not_found_named(storage, key_id);
    }

    fn absent_key_is_key_not_found_named(storage: &dyn SecureBlobStorage, key_id: &str) {
        assert!(
            matches!(storage.load(key_id), Err(KeyringError::KeyNotFound { .. })),
            "load() after delete must be KeyNotFound"
        );
    }
}

#[cfg(all(test, feature = "fs"))]
mod tests {
    use super::*;
    use tempfile::TempDir;

    // ---- CIRISVerify#311: a re-open uses the tier the key lives in ----

    fn software_home(dir: &std::path::Path, alias: &str) {
        let s = SoftwareSecureBlobStorage::new(alias, dir).unwrap();
        s.store("ed25519.seed", &[7u8; 32]).unwrap();
    }

    fn names(dir: &std::path::Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    /// Storages opened at once on a fresh directory end with one master key:
    /// one stores it and the others load it, so a blob one of them stores is
    /// read by all. A caller left with a master key the file does not hold
    /// would lose every blob it stored.
    /// A file written by an earlier release opens: the blob is made with
    /// Python's `cryptography` from the master key, and not by this code.
    #[test]
    fn a_blob_on_disk_opens_as_it_did() {
        let home = TempDir::new().unwrap();
        let blob = hex::decode(
            "242424242424242424242424c9b3e75540fd81599922234157b26c66e386\
             bf8ece8c64ae30a82a3a0d54731395302024b1a648c00e860687b16def63",
        )
        .unwrap();
        let master: Vec<u8> = (0..32).collect();
        std::fs::write(home.path().join("agent.master.key"), master).unwrap();
        std::fs::write(home.path().join("agent.ed25519.seed.blob"), &blob).unwrap();
        let storage = SoftwareSecureBlobStorage::new("agent", home.path()).unwrap();
        let seed: Zeroizing<[u8; 32]> = load_secret(&storage, "ed25519.seed").unwrap();
        assert_eq!(*seed, [7u8; 32]);

        // Another length than the one asked for is refused, and so is a file
        // cut short or changed.
        assert!(matches!(
            load_secret::<64>(&storage, "ed25519.seed"),
            Err(KeyringError::InvalidKey { .. })
        ));
        let mut changed = blob.clone();
        changed[20] ^= 1;
        for bad in [&blob[..11], &blob[..blob.len() - 1], &changed] {
            std::fs::write(home.path().join("agent.ed25519.seed.blob"), bad).unwrap();
            assert!(matches!(
                storage.load("ed25519.seed"),
                Err(KeyringError::StorageFailed { .. })
            ));
        }
    }

    #[test]
    fn storages_opened_at_once_share_one_master_key() {
        const CALLERS: usize = 10;
        let dir = TempDir::new().unwrap();
        let start = std::sync::Barrier::new(CALLERS);
        std::thread::scope(|s| {
            for i in 0..CALLERS {
                let (dir, start) = (dir.path(), &start);
                s.spawn(move || {
                    let storage = SoftwareSecureBlobStorage::new("shared", dir).unwrap();
                    start.wait();
                    storage
                        .store(&format!("blob-{i}"), &[u8::try_from(i).unwrap(); 16])
                        .expect("every caller stores");
                });
            }
        });
        // One master key, and a storage opened afterwards reads every blob.
        let masters = names(dir.path())
            .into_iter()
            .filter(|n| n.contains("master"))
            .count();
        assert_eq!(masters, 1);
        let after = SoftwareSecureBlobStorage::new("shared", dir.path()).unwrap();
        for i in 0..CALLERS {
            assert_eq!(
                after.load(&format!("blob-{i}")).unwrap(),
                vec![u8::try_from(i).unwrap(); 16],
                "blob-{i}"
            );
        }
        assert!(names(dir.path()).iter().all(|n| !n.ends_with(".tmp")));
    }

    /// The environment variables that turn
    /// [`a_child_stores_the_blob_it_is_told_to`] into a storing process: the
    /// storage directory, and the file whose appearance starts it.
    const CHILD_DIR: &str = "CIRIS_STORAGE_TEST_CHILD_DIR";
    const CHILD_GO: &str = "CIRIS_STORAGE_TEST_CHILD_GO";

    /// A process of its own for
    /// [`processes_started_at_once_share_one_master_key`]: it waits for the
    /// start file, opens the storage and stores one blob under its process
    /// id. Run on its own it does nothing.
    #[test]
    fn a_child_stores_the_blob_it_is_told_to() {
        let (Some(dir), Some(go)) = (std::env::var_os(CHILD_DIR), std::env::var_os(CHILD_GO))
        else {
            return;
        };
        let go = PathBuf::from(go);
        let waited = std::time::Instant::now();
        while !go.exists() {
            assert!(waited.elapsed().as_secs() < 30, "no start signal");
            std::thread::yield_now();
        }
        let storage = SoftwareSecureBlobStorage::new("shared", PathBuf::from(dir)).unwrap();
        let name = format!("blob-{}", std::process::id());
        storage.store(&name, &[7u8; 16]).unwrap();
        println!("CHILD stored {name}");
    }

    /// Programs that start on one fresh home in the same instant end with one
    /// master key, and a blob each of them stored is read afterwards. Before,
    /// each minted a master key of its own and one file held the last: the
    /// others' blobs were unreadable after a restart.
    #[test]
    fn processes_started_at_once_share_one_master_key() {
        const CHILDREN: usize = 6;
        let dir = TempDir::new().unwrap();
        let signal = TempDir::new().unwrap();
        let go = signal.path().join("go");
        let children: Vec<_> = (0..CHILDREN)
            .map(|_| {
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "storage::tests::a_child_stores_the_blob_it_is_told_to",
                        "--nocapture",
                        "--test-threads=1",
                    ])
                    .env(CHILD_DIR, dir.path())
                    .env(CHILD_GO, &go)
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .unwrap()
            })
            .collect();
        // Let every child reach its wait, then start them together.
        std::thread::sleep(std::time::Duration::from_millis(1500));
        std::fs::write(&go, b"").unwrap();

        let mut stored = vec![];
        for child in children {
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success(), "a child failed");
            let text = String::from_utf8_lossy(&out.stdout);
            let name = text
                .lines()
                .find_map(|l| l.split("CHILD stored ").nth(1))
                .unwrap_or_else(|| panic!("a child said nothing: {text}"))
                .trim()
                .to_owned();
            stored.push(name);
        }
        assert_eq!(stored.len(), CHILDREN);

        let masters = names(dir.path())
            .into_iter()
            .filter(|n| n.contains("master"))
            .count();
        assert_eq!(masters, 1);
        let after = SoftwareSecureBlobStorage::new("shared", dir.path()).unwrap();
        for name in &stored {
            assert_eq!(after.load(name).unwrap(), vec![7u8; 16], "{name}");
        }
        assert!(names(dir.path()).iter().all(|n| !n.ends_with(".tmp")));
    }

    #[test]
    fn a_software_home_reopens_in_software_and_nothing_is_renamed() {
        let dir = TempDir::new().unwrap();
        software_home(dir.path(), "a");
        let before = names(dir.path());
        assert_eq!(
            tier_in_use("a", dir.path()).unwrap(),
            ExistingTier::Software
        );
        let storage = create_platform_storage("a", dir.path()).unwrap();
        assert_eq!(storage.load("ed25519.seed").unwrap(), vec![7u8; 32]);
        assert_eq!(
            names(dir.path()),
            before,
            "a re-open must not touch the files"
        );
    }

    /// The exact state the pre-#311 re-open left: a minted plugin seal with no
    /// blobs beside the superseded software pair. It must come back readable.
    #[test]
    fn a_stranded_home_is_restored_and_the_key_loads_again() {
        let dir = TempDir::new().unwrap();
        software_home(dir.path(), "a");
        for n in names(dir.path()) {
            std::fs::rename(
                dir.path().join(&n),
                dir.path().join(format!("{n}.{SUPERSEDED_SUFFIX}")),
            )
            .unwrap();
        }
        std::fs::write(dir.path().join("a.tpmplugin_seal"), b"sealed-master").unwrap();
        assert_eq!(
            tier_in_use("a", dir.path()).unwrap(),
            ExistingTier::PluginTpm
        );

        let storage = create_platform_storage("a", dir.path()).unwrap();
        assert_eq!(storage.load("ed25519.seed").unwrap(), vec![7u8; 32]);
        assert_eq!(
            tier_in_use("a", dir.path()).unwrap(),
            ExistingTier::Software
        );
        assert!(names(dir.path())
            .iter()
            .all(|n| !n.ends_with(SUPERSEDED_SUFFIX)));
    }

    /// Something was written after the archive: choosing is the host's call,
    /// so nothing is restored.
    #[test]
    fn restore_leaves_a_home_with_a_live_blob_alone() {
        let dir = TempDir::new().unwrap();
        software_home(dir.path(), "a");
        for n in names(dir.path()) {
            std::fs::rename(
                dir.path().join(&n),
                dir.path().join(format!("{n}.{SUPERSEDED_SUFFIX}")),
            )
            .unwrap();
        }
        std::fs::write(dir.path().join("a.ed25519.seed.tpmp_blob"), b"x").unwrap();
        assert!(restore_stranded_software_key("a", dir.path()).is_empty());
    }

    #[test]
    fn existing_tier_reads_the_artifacts() {
        let dir = TempDir::new().unwrap();
        assert_eq!(tier_in_use("a", dir.path()).unwrap(), ExistingTier::None);
        std::fs::write(dir.path().join("a.x.enc"), b"").unwrap();
        assert_eq!(
            tier_in_use("a", dir.path()).unwrap(),
            ExistingTier::PlatformSecureElement
        );
        std::fs::write(dir.path().join("a.master.key"), b"").unwrap();
        assert_eq!(
            tier_in_use("a", dir.path()).unwrap(),
            ExistingTier::Software
        );
        std::fs::write(dir.path().join("a.x.tpmp_blob"), b"").unwrap();
        assert_eq!(
            tier_in_use("a", dir.path()).unwrap(),
            ExistingTier::PluginTpm
        );
        // Another alias's files never count.
        assert_eq!(tier_in_use("b", dir.path()).unwrap(), ExistingTier::None);
    }

    /// An alias that begins with another's name keeps its files to itself, and
    /// so does the other.
    #[test]
    fn an_alias_that_begins_another_is_told_from_it() {
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        let tier = |alias| tier_in_use(alias, p).unwrap();
        // A whole home of `a.b`, and nothing of `a`.
        software_home(p, "a.b");
        assert_eq!(tier("a"), ExistingTier::None);
        assert_eq!(tier("a.b"), ExistingTier::Software);
        let mint = HigherTierMint::witness("ciris-tpm-plugin", true).unwrap();
        assert!(archive_superseded_legacy_keys("a", p, &mint).is_empty());

        // `a`'s blobs, one of them named as the other alias ends.
        for blob in ["a.ed25519.seed.blob", "a.b.blob", "a.blob.blob"] {
            std::fs::write(p.join(blob), b"x").unwrap();
        }
        assert_eq!(tier("a"), ExistingTier::PlatformSecureElement);
        let mut own = alias_files("a", p).unwrap();
        own.sort();
        assert_eq!(own, ["a.b.blob", "a.blob.blob", "a.ed25519.seed.blob"]);
        assert!(!alias_files("a.b", p).unwrap().contains(&"a.b.blob".into()));

        // Also once the other's files are archived.
        assert_eq!(archive_superseded_legacy_keys("a.b", p, &mint).len(), 2);
        assert_eq!(alias_files("a", p).unwrap().len(), 3);
        assert_eq!(restore_stranded_software_key("a", p), Vec::<PathBuf>::new());
        assert_eq!(restore_stranded_software_key("a.b", p).len(), 2);
        let storage = create_platform_storage("a.b", p).unwrap();
        assert_eq!(storage.load("ed25519.seed").unwrap(), vec![7u8; 32]);
    }

    /// A directory that cannot be listed is not a new home: nothing is made in
    /// it, and the keys are there again once it can be read.
    #[cfg(unix)]
    #[test]
    fn a_home_that_cannot_be_listed_is_not_taken_for_a_new_one() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        software_home(dir.path(), "a");
        let before = names(dir.path());
        let set = |mode| {
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(dir.path(), mode).unwrap();
        };
        set(0o300);
        if std::fs::read_dir(dir.path()).is_ok() {
            set(0o700);
            return; // this user may read anything
        }
        let tier = tier_in_use("a", dir.path());
        let opened = create_platform_storage("a", dir.path()).map(|_| ());
        let minted = crate::SealedEd25519Signer::open_or_create("a", dir.path(), None).map(|_| ());
        set(0o700);
        for refused in [tier.map(|_| ()), opened, minted] {
            assert!(
                matches!(&refused, Err(KeyringError::StorageFailed { reason })
                    if reason.contains("cannot list")),
                "{refused:?}"
            );
        }
        let after: Vec<_> = names(dir.path())
            .into_iter()
            .filter(|name| !name.ends_with(durable::MINT_SUFFIX))
            .collect();
        assert_eq!(after, before);
        let storage = create_platform_storage("a", dir.path()).unwrap();
        assert_eq!(storage.load("ed25519.seed").unwrap(), vec![7u8; 32]);

        // A directory that is not there yet is a new home.
        let absent = dir.path().join("not/yet");
        assert_eq!(tier_in_use("a", &absent).unwrap(), ExistingTier::None);
    }

    /// A secret that is made once is written durably, and still written where
    /// the storage has no durable store.
    #[test]
    fn a_lasting_store_falls_back_to_a_plain_one() {
        use std::sync::Mutex;
        struct Recording {
            durable: bool,
            calls: Mutex<Vec<&'static str>>,
        }
        impl SecureBlobStorage for Recording {
            fn store(&self, _: &str, _: &[u8]) -> Result<(), KeyringError> {
                self.calls.lock().unwrap().push("store");
                Ok(())
            }
            fn store_durable(&self, _: &str, _: &[u8]) -> Result<(), KeyringError> {
                self.calls.lock().unwrap().push("durable");
                if self.durable {
                    return Ok(());
                }
                Err(KeyringError::StorageFailed {
                    reason: "the flush was refused".into(),
                })
            }
            fn load(&self, id: &str) -> Result<Vec<u8>, KeyringError> {
                Err(KeyringError::KeyNotFound { alias: id.into() })
            }
            fn exists(&self, _: &str) -> bool {
                false
            }
            fn delete(&self, _: &str) -> Result<(), KeyringError> {
                Ok(())
            }
            fn list_keys(&self) -> Result<Vec<String>, KeyringError> {
                Ok(Vec::new())
            }
            fn is_hardware_backed(&self) -> bool {
                false
            }
            fn diagnostics(&self) -> String {
                String::new()
            }
        }
        for (durable, expected) in [(true, vec!["durable"]), (false, vec!["durable", "store"])] {
            let storage = Recording {
                durable,
                calls: Mutex::default(),
            };
            store_lasting(&storage, "seed", b"v").unwrap();
            assert_eq!(*storage.calls.lock().unwrap(), expected);
        }
    }

    #[test]
    fn no_software_store_is_started_beside_secure_element_keys() {
        use ExistingTier::{None, PlatformSecureElement, PluginTpm, Software};
        let refused = |tier, has| refuse_software_over_secure_element("a", tier, has).is_err();
        assert!(refused(PlatformSecureElement, true));
        assert!(!refused(PlatformSecureElement, false));
        for tier in [None, PluginTpm, Software] {
            assert!(!refused(tier, true), "{tier:?}");
        }
        // The keychain id of a new home is not a key.
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("a.blob_ecies_wrapper_id"), b"x").unwrap();
        std::fs::write(dir.path().join("a.ed25519_wrapper_id"), b"x").unwrap();
        assert_eq!(tier_in_use("a", dir.path()).unwrap(), None);
    }

    #[test]
    fn software_storage_honours_the_absent_key_contract() {
        let dir = TempDir::new().unwrap();
        let storage = SoftwareSecureBlobStorage::new("contract", dir.path()).unwrap();
        contract::absent_key_is_key_not_found(&storage);
        contract::store_load_round_trips(&storage);
    }

    #[test]
    fn software_storage_stores_durably() {
        let dir = TempDir::new().unwrap();
        let storage = SoftwareSecureBlobStorage::new("contract", dir.path()).unwrap();
        contract::durable_store_round_trips(&storage);
        // Only the master key is left; no temporary or probe file.
        assert_eq!(names(dir.path()), vec!["contract.master.key".to_string()]);
    }

    /// A storage with no durable store of its own refuses it, and says so.
    #[test]
    fn a_storage_without_a_durable_store_refuses_it() {
        struct Plain;
        impl SecureBlobStorage for Plain {
            fn store(&self, _: &str, _: &[u8]) -> Result<(), KeyringError> {
                Ok(())
            }
            fn load(&self, k: &str) -> Result<Vec<u8>, KeyringError> {
                Err(KeyringError::KeyNotFound {
                    alias: k.to_string(),
                })
            }
            fn exists(&self, _: &str) -> bool {
                false
            }
            fn delete(&self, _: &str) -> Result<(), KeyringError> {
                Ok(())
            }
            fn list_keys(&self) -> Result<Vec<String>, KeyringError> {
                Ok(Vec::new())
            }
            fn is_hardware_backed(&self) -> bool {
                false
            }
            fn diagnostics(&self) -> String {
                String::new()
            }
        }
        assert!(matches!(
            Plain.store_durable("k", b"v"),
            Err(KeyringError::NotSupported { .. })
        ));
        assert!(matches!(
            Plain.check_durable(),
            Err(KeyringError::NotSupported { .. })
        ));
    }

    /// CIRISVerify#292: a backend that FELL BACK is not a higher tier, so it
    /// must not be able to supersede anything — and the type makes that
    /// unrepresentable rather than relying on a call site to check.
    ///
    /// This is the regression guard for the defect that broke first-run claim on
    /// macOS (CIRISServer#595) and node identity on the iOS simulator
    /// (CIRISServer#608): Secure Enclave init failed, storage fell back to the
    /// keychain, and the pre-17.0.0 code had already archived the software
    /// tier's own seconds-old key as a "prior install".
    #[test]
    fn a_fallback_cannot_supersede_anything() {
        assert!(
            HigherTierMint::witness("secure-enclave", false).is_none(),
            "a mint that did not land in the claimed tier must yield no witness, \
             so `archive_superseded_legacy_keys` is unreachable for it"
        );
        assert!(HigherTierMint::witness("ciris-tpm-plugin", false).is_none());
        // And the positive case still works, or the guard proves nothing.
        let mint = HigherTierMint::witness("secure-enclave", true).expect("landed");
        assert_eq!(mint.backend(), "secure-enclave");
    }

    /// The same-session case the issue reports: the software tier's own files
    /// are exactly what the matcher looks for, so if a fallback could archive,
    /// it would archive the key this process just minted. With no witness
    /// obtainable there is no call to make.
    #[test]
    fn software_tier_artifacts_survive_a_failed_higher_tier_mint() {
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        // What SoftwareSecureBlobStorage writes, moments ago, this session.
        std::fs::write(p.join("agent.master.key"), b"this-session").unwrap();
        std::fs::write(p.join("agent.ed25519.seed.blob"), b"this-session").unwrap();

        // Secure Enclave init failed → keychain fallback → no witness.
        assert!(HigherTierMint::witness("secure-enclave", false).is_none());

        // Nothing was archived, because nothing could be.
        assert!(p.join("agent.master.key").exists());
        assert!(p.join("agent.ed25519.seed.blob").exists());
        let archived: Vec<_> = std::fs::read_dir(p)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(SUPERSEDED_SUFFIX))
            .collect();
        assert!(archived.is_empty(), "a fallback archived {archived:?}");
    }

    #[test]
    fn archive_superseded_legacy_keys_is_non_destructive_and_scoped() {
        let dir = TempDir::new().unwrap();
        let p = dir.path();
        // A prior software install left a master + a blob under alias "agent".
        std::fs::write(p.join("agent.master.key"), b"old-master").unwrap();
        std::fs::write(p.join("agent.identity.blob"), b"old-blob").unwrap();
        // Unrelated alias + the NEW plugin tier's own files must be left alone.
        std::fs::write(p.join("other.master.key"), b"keep").unwrap();
        std::fs::write(p.join("agent.tpmplugin_seal"), b"new-tier").unwrap();

        let mint = HigherTierMint::witness("ciris-tpm-plugin", true).expect("mint landed");
        let archived = archive_superseded_legacy_keys("agent", p, &mint);

        // Both legacy artifacts archived (renamed), never deleted.
        assert_eq!(archived.len(), 2, "master + blob archived");
        assert!(!p.join("agent.master.key").exists());
        assert!(!p.join("agent.identity.blob").exists());
        assert!(p.join("agent.master.key.superseded-pre-v8").exists());
        assert!(p.join("agent.identity.blob.superseded-pre-v8").exists());
        // Content preserved (archived, not lost).
        assert_eq!(
            std::fs::read(p.join("agent.master.key.superseded-pre-v8")).unwrap(),
            b"old-master"
        );
        // Other alias + the new tier untouched.
        assert!(p.join("other.master.key").exists());
        assert!(p.join("agent.tpmplugin_seal").exists());

        // Idempotent: a second sweep finds nothing new (already archived).
        let mint = HigherTierMint::witness("ciris-tpm-plugin", true).expect("mint landed");
        assert!(archive_superseded_legacy_keys("agent", p, &mint).is_empty());
    }

    #[test]
    fn test_software_storage_roundtrip() {
        let temp_dir = TempDir::new().unwrap();
        let storage = SoftwareSecureBlobStorage::new("test", temp_dir.path()).unwrap();

        let secret = b"my secret data";
        storage.store("test.key", secret).unwrap();

        assert!(storage.exists("test.key"));

        let loaded = storage.load("test.key").unwrap();
        assert_eq!(loaded, secret);
    }

    #[test]
    fn test_software_storage_multiple_keys() {
        let temp_dir = TempDir::new().unwrap();
        let storage = SoftwareSecureBlobStorage::new("test", temp_dir.path()).unwrap();

        storage.store("identity.ed25519", b"ed25519 seed").unwrap();
        storage
            .store("identity.wallet_seed", b"wallet seed")
            .unwrap();

        assert!(storage.exists("identity.ed25519"));
        assert!(storage.exists("identity.wallet_seed"));

        let keys = storage.list_keys().unwrap();
        assert_eq!(keys.len(), 2);
        assert!(keys.contains(&"identity.ed25519".to_string()));
        assert!(keys.contains(&"identity.wallet_seed".to_string()));
    }

    #[test]
    fn test_software_storage_delete() {
        let temp_dir = TempDir::new().unwrap();
        let storage = SoftwareSecureBlobStorage::new("test", temp_dir.path()).unwrap();

        storage.store("test.key", b"data").unwrap();
        assert!(storage.exists("test.key"));

        storage.delete("test.key").unwrap();
        assert!(!storage.exists("test.key"));
    }

    #[test]
    fn test_software_storage_overwrite() {
        let temp_dir = TempDir::new().unwrap();
        let storage = SoftwareSecureBlobStorage::new("test", temp_dir.path()).unwrap();

        storage.store("test.key", b"original").unwrap();
        storage.store("test.key", b"updated").unwrap();

        let loaded = storage.load("test.key").unwrap();
        assert_eq!(loaded, b"updated");
    }

    #[test]
    fn test_software_storage_not_found() {
        let temp_dir = TempDir::new().unwrap();
        let storage = SoftwareSecureBlobStorage::new("test", temp_dir.path()).unwrap();

        let result = storage.load("nonexistent");
        assert!(result.is_err());
    }

    #[test]
    fn test_different_key_ids_different_ciphertexts() {
        let temp_dir = TempDir::new().unwrap();
        let storage = SoftwareSecureBlobStorage::new("test", temp_dir.path()).unwrap();

        // Same data, different key IDs should produce different ciphertexts
        let data = b"same data";
        storage.store("key1", data).unwrap();
        storage.store("key2", data).unwrap();

        // Read raw files to verify they're different (due to different derived keys + random nonces)
        let path1 = storage.blob_path("key1");
        let path2 = storage.blob_path("key2");
        let raw1 = std::fs::read(path1).unwrap();
        let raw2 = std::fs::read(path2).unwrap();

        assert_ne!(
            raw1, raw2,
            "Different key IDs should produce different ciphertexts"
        );
    }

    #[test]
    fn test_persistence_across_instances() {
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().to_path_buf();

        // First instance
        {
            let storage = SoftwareSecureBlobStorage::new("test", &path).unwrap();
            storage.store("persistent.key", b"persistent data").unwrap();
        }

        // New instance should be able to read the data
        {
            let storage = SoftwareSecureBlobStorage::new("test", &path).unwrap();
            let loaded = storage.load("persistent.key").unwrap();
            assert_eq!(loaded, b"persistent data");
        }
    }
}
