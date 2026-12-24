//! Secure Enclave-backed secure blob storage (iOS/macOS).
//!
//! Uses ECIES (Elliptic Curve Integrated Encryption Scheme) with a
//! Secure Enclave P-256 key to encrypt arbitrary blobs before storing
//! them on disk.
//!
//! # Platform Support
//!
//! - **iOS**: Uses Secure Enclave (iPhone 5s+, iPad Air+)
//! - **macOS**: Uses Secure Enclave on T2/Apple Silicon Macs
//!   - Falls back to keychain P-256 key on older Macs (still protected)
//!
//! # Architecture
//!
//! ```text
//! ┌─────────────────────────────────────┐
//! │  Secure Enclave (P-256)             │
//! │  Tag: {alias}_blob_ecies_wrapper    │
//! │  (macOS: ciris_….{id of this home}) │
//! │  ECIES encrypt (public) / decrypt   │
//! └──────────────┬──────────────────────┘
//!                │ SecKeyCreateDecryptedData
//!                ▼
//! ┌─────────────────────────────────────┐
//! │  Disk: {alias}.{key_id}.blob        │
//! │  ECIES ciphertext of secret data    │
//! └─────────────────────────────────────┘
//! ```

use crate::error::KeyringError;
use crate::keychain;
use crate::storage::SecureBlobStorage;
use std::path::PathBuf;
use tracing::{debug, info, warn};

#[cfg(any(target_os = "ios", target_os = "macos"))]
use core_foundation::base::TCFType;
#[cfg(any(target_os = "ios", target_os = "macos"))]
use core_foundation::boolean::CFBoolean;
#[cfg(any(target_os = "ios", target_os = "macos"))]
use core_foundation::data::CFData;
#[cfg(any(target_os = "ios", target_os = "macos"))]
use core_foundation::dictionary::CFMutableDictionary;
#[cfg(any(target_os = "ios", target_os = "macos"))]
use core_foundation::number::CFNumber;
#[cfg(any(target_os = "ios", target_os = "macos"))]
use core_foundation::string::CFString;
#[cfg(any(target_os = "ios", target_os = "macos"))]
use security_framework::access_control::{ProtectionMode, SecAccessControl};
#[cfg(any(target_os = "ios", target_os = "macos"))]
use security_framework::key::{Algorithm, SecKey};

// Declare Security framework symbols not exported by security-framework-sys
#[cfg(any(target_os = "ios", target_os = "macos"))]
extern "C" {
    static kSecAttrApplicationTag: core_foundation_sys::string::CFStringRef;
    static kSecMatchLimitOne: core_foundation_sys::string::CFStringRef;
}

/// Secure Enclave-backed secure blob storage for iOS/macOS.
///
/// Uses ECIES with a P-256 key stored in the Secure Enclave (or keychain
/// on older Macs) to encrypt blobs before writing them to disk.
///
/// # Security
///
/// - The P-256 private key never leaves the Secure Enclave
/// - Encrypted blobs can only be decrypted on the same device
/// - Provides hardware-level protection for wallet seeds and other secrets
pub struct SecureEnclaveSecureBlobStorage {
    /// Alias prefix for this storage instance
    alias: String,
    /// Directory where encrypted blobs are stored
    storage_dir: PathBuf,
    /// Tag for the ECIES wrapper key in keychain/SE
    wrapper_key_tag: String,
    /// Whether the wrapper key is in Secure Enclave (true) or keychain (false)
    is_secure_enclave: bool,
    /// Prior-install key material this storage superseded at genesis, if any
    /// (CIRISVerify#292 ask 4). Surfaced rather than discarded: the keyring
    /// cannot know whether an archived artifact is a registered federation key,
    /// but the host can.
    superseded: Vec<crate::storage::SupersededLegacyKey>,
}

/// Whether `storage_dir` holds blobs encrypted under `alias`'s wrapper key.
fn holds_blobs(alias: &str, storage_dir: &std::path::Path) -> bool {
    crate::storage::alias_files(alias, storage_dir)
        .iter()
        .any(|name| name.ends_with(".blob"))
}

impl SecureEnclaveSecureBlobStorage {
    /// Create a new Secure Enclave-backed storage.
    ///
    /// # Arguments
    /// * `alias` - Prefix for key naming (e.g., "agent_signing")
    /// * `storage_dir` - Directory to store encrypted blobs
    ///
    /// # Returns
    /// A new storage instance, or error if initialization fails.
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

        let wrapper_key_tag = keychain::wrapper_tag(
            &alias,
            keychain::BLOB_WRAPPER,
            &storage_dir,
            holds_blobs(&alias, &storage_dir),
            keychain::NAME_PER_HOME,
        )?;

        info!(
            alias = %alias,
            storage_dir = ?storage_dir,
            wrapper_key_tag = %wrapper_key_tag,
            "Creating SecureEnclaveSecureBlobStorage"
        );

        let mut storage = Self {
            alias,
            storage_dir,
            wrapper_key_tag,
            is_secure_enclave: false, // Will be updated after key generation
            superseded: Vec::new(),
        };

        // Ensure wrapper key exists
        #[cfg(any(target_os = "ios", target_os = "macos"))]
        {
            storage.ensure_wrapper_key()?;
        }

        Ok(storage)
    }

    /// Get the file path for a blob.
    fn blob_path(&self, key_id: &str) -> PathBuf {
        // Sanitize key_id for filesystem
        let safe_id = key_id.replace(['/', '\\', ':', '*', '?', '"', '<', '>', '|'], "_");
        self.storage_dir
            .join(format!("{}.{}.blob", self.alias, safe_id))
    }

    /// Check if Secure Enclave is available.
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    #[allow(dead_code)]
    fn is_se_available() -> bool {
        // iOS always has SE on supported devices (iPhone 5s+)
        #[cfg(target_os = "ios")]
        {
            true
        }

        // macOS: T2 chip or Apple Silicon
        #[cfg(target_os = "macos")]
        {
            // Try to detect SE availability by checking system info
            // For now, assume SE is available and let key generation fail if not
            true
        }
    }

    /// Ensure the ECIES wrapper key exists, creating it if needed.
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    fn ensure_wrapper_key(&mut self) -> Result<(), KeyringError> {
        let _creation = keychain::creation();
        match self.query_wrapper_private_key() {
            Ok(_) => {
                debug!(
                    tag = %self.wrapper_key_tag,
                    "SE ECIES wrapper key already exists"
                );
                // Where the key lives, read from the item's attributes: a key
                // minted in the keychain fallback is not hardware-backed.
                self.is_secure_enclave = self.wrapper_in_secure_enclave();
                Ok(())
            },
            Err(KeyringError::KeyNotFound { .. }) => {
                info!(
                    tag = %self.wrapper_key_tag,
                    "Generating ECIES wrapper key for blob storage"
                );
                // Genesis: mint a FRESH wrapper FIRST, then decide supersession
                // from the outcome (CIRISVerify#292). Archiving before the mint
                // would let a Secure Enclave init that fell back to the keychain
                // archive the lower-tier material — including, on a fresh home,
                // the software tier's own seconds-old key, because the
                // archiver's matcher covers exactly what software writes —
                // stranding a registered federation key.
                self.generate_wrapper_key()?;

                // `is_secure_enclave` is set by `generate_wrapper_key` from
                // which path actually succeeded — true only for a real SE mint,
                // false for the keychain fallback. A fallback is not a higher
                // tier; it IS the lower tier, so it supersedes nothing.
                // No supersession (CIRISVerify#311): this genesis runs only for
                // an alias with no software master on disk —
                // `create_platform_storage` reopens the tier an existing key lives
                // in — so there is nothing to replace.
                if !self.is_secure_enclave {
                    warn!(
                        tag = %self.wrapper_key_tag,
                        alias = %self.alias,
                        "Secure Enclave unavailable — wrapper key minted in the KEYCHAIN \
                         (software-grade)"
                    );
                }
                Ok(())
            },
            Err(e) => Err(e),
        }
    }

    /// Build a keychain query dictionary for the wrapper key.
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    fn build_wrapper_key_query(&self) -> CFMutableDictionary {
        use security_framework_sys::item::*;

        let tag = CFData::from_buffer(self.wrapper_key_tag.as_bytes());

        unsafe {
            let mut query = CFMutableDictionary::new();
            query.set(
                CFString::wrap_under_get_rule(kSecClass).as_CFTypeRef(),
                CFString::wrap_under_get_rule(kSecClassKey).as_CFTypeRef(),
            );
            query.set(
                CFString::wrap_under_get_rule(kSecAttrKeyType).as_CFTypeRef(),
                CFString::wrap_under_get_rule(kSecAttrKeyTypeECSECPrimeRandom).as_CFTypeRef(),
            );
            query.set(
                CFString::wrap_under_get_rule(kSecAttrKeyClass).as_CFTypeRef(),
                CFString::wrap_under_get_rule(kSecAttrKeyClassPrivate).as_CFTypeRef(),
            );
            query.set(
                CFString::wrap_under_get_rule(kSecAttrApplicationTag).as_CFTypeRef(),
                tag.as_CFTypeRef(),
            );
            query
        }
    }

    /// Query the keychain for the wrapper private key.
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    fn query_wrapper_private_key(&self) -> Result<SecKey, KeyringError> {
        use security_framework_sys::item::*;
        use security_framework_sys::keychain_item::SecItemCopyMatching;

        unsafe {
            let mut query = self.build_wrapper_key_query();
            query.set(
                CFString::wrap_under_get_rule(kSecReturnRef).as_CFTypeRef(),
                CFBoolean::true_value().as_CFTypeRef(),
            );
            query.set(
                CFString::wrap_under_get_rule(kSecMatchLimit).as_CFTypeRef(),
                CFString::wrap_under_get_rule(kSecMatchLimitOne).as_CFTypeRef(),
            );

            let _asking = keychain::asking(&self.wrapper_key_tag);
            let mut result: core_foundation::base::CFTypeRef = std::ptr::null();
            let status = SecItemCopyMatching(query.as_concrete_TypeRef(), &mut result);

            if status != 0 || result.is_null() {
                return Err(keychain::query_error(
                    &self.wrapper_key_tag,
                    status,
                    holds_blobs(&self.alias, &self.storage_dir),
                ));
            }

            Ok(SecKey::wrap_under_create_rule(result as _))
        }
    }

    /// Whether the wrapper key lives in the Secure Enclave, read from the
    /// attributes the keychain stores beside it.
    ///
    /// The key itself is not asked. `SecKeyCopyAttributes` exports a key that
    /// lives in the login keychain, and macOS asks the person for permission
    /// first when another program created it, so opening a storage stood still
    /// until somebody answered (CIRISVerify#411).
    ///
    /// Anything but a stored Secure Enclave token reads as "not in the
    /// enclave": the claim is made only where the keychain states it.
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    fn wrapper_in_secure_enclave(&self) -> bool {
        use core_foundation_sys::base::{CFEqual, CFGetTypeID, CFRelease, CFTypeRef};
        use core_foundation_sys::dictionary::{
            CFDictionaryGetTypeID, CFDictionaryGetValueIfPresent,
        };
        use security_framework_sys::item::*;
        use security_framework_sys::keychain_item::SecItemCopyMatching;

        // SAFETY: the query outlives the call. `result` is owned here and
        // released once, after the value read from it (not retained) is last
        // used. The constants are CFStrings the Security framework exports.
        unsafe {
            let mut query = self.build_wrapper_key_query();
            query.set(
                CFString::wrap_under_get_rule(kSecReturnAttributes).as_CFTypeRef(),
                CFBoolean::true_value().as_CFTypeRef(),
            );
            query.set(
                CFString::wrap_under_get_rule(kSecMatchLimit).as_CFTypeRef(),
                CFString::wrap_under_get_rule(kSecMatchLimitOne).as_CFTypeRef(),
            );

            let _asking = keychain::asking(&self.wrapper_key_tag);
            let mut result: CFTypeRef = std::ptr::null();
            let status = SecItemCopyMatching(query.as_concrete_TypeRef(), &mut result);
            if status != 0 || result.is_null() {
                debug!(
                    tag = %self.wrapper_key_tag,
                    status,
                    "wrapper key attributes not returned; reported as not in the Secure Enclave"
                );
                if !result.is_null() {
                    CFRelease(result);
                }
                return false;
            }

            let mut token: *const std::ffi::c_void = std::ptr::null();
            let in_enclave = CFGetTypeID(result) == CFDictionaryGetTypeID()
                && CFDictionaryGetValueIfPresent(result.cast(), kSecAttrTokenID.cast(), &mut token)
                    != 0
                && !token.is_null()
                && CFEqual(
                    token as CFTypeRef,
                    kSecAttrTokenIDSecureEnclave as CFTypeRef,
                ) != 0;
            CFRelease(result);
            in_enclave
        }
    }

    /// Generate a new P-256 key for ECIES wrapping.
    ///
    /// On iOS, always uses Secure Enclave.
    /// On macOS, tries SE first; if unavailable, falls back to keychain P-256.
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    fn generate_wrapper_key(&mut self) -> Result<(), KeyringError> {
        // Try SE first
        match self.generate_wrapper_key_inner(true) {
            Ok(()) => {
                self.is_secure_enclave = true;
                Ok(())
            },
            #[cfg(target_os = "macos")]
            Err(ref e)
                if e.to_string().contains("-34018")
                    || e.to_string().contains("MissingEntitlement") =>
            {
                warn!(
                    tag = %self.wrapper_key_tag,
                    custody = "KEYCHAIN_FALLBACK",
                    hw_backed = false,
                    "UNSIGNED/UNENTITLED BINARY — unable to use the Secure Enclave \
                     (errSecMissingEntitlement -34018). The Secure Enclave needs a code-signed, \
                     entitled process (a bare CLI subprocess cannot reach it by design). FALLING \
                     BACK to a keychain-wrapped P-256 key: software-grade custody, NOT the Secure \
                     Enclave (hw_backed=false). For real SE custody, run from a signed app bundle."
                );
                self.is_secure_enclave = false;
                self.generate_wrapper_key_inner(false)
            },
            Err(e) => Err(e),
        }
    }

    /// Inner key generation: `use_se=true` for Secure Enclave, `false` for regular keychain.
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    fn generate_wrapper_key_inner(&self, use_se: bool) -> Result<(), KeyringError> {
        use security_framework_sys::item::*;

        let tag = CFData::from_buffer(self.wrapper_key_tag.as_bytes());

        unsafe {
            let mut private_attrs = CFMutableDictionary::new();
            private_attrs.set(
                CFString::wrap_under_get_rule(kSecAttrIsPermanent).as_CFTypeRef(),
                CFBoolean::true_value().as_CFTypeRef(),
            );
            private_attrs.set(
                CFString::wrap_under_get_rule(kSecAttrApplicationTag).as_CFTypeRef(),
                tag.as_CFTypeRef(),
            );

            if use_se {
                // SE keys require access control with private key usage
                use security_framework_sys::access_control::kSecAccessControlPrivateKeyUsage;
                let access_control = SecAccessControl::create_with_protection(
                    Some(ProtectionMode::AccessibleWhenUnlockedThisDeviceOnly),
                    kSecAccessControlPrivateKeyUsage,
                )
                .map_err(|e| KeyringError::KeyGenerationFailed {
                    reason: format!("Failed to create access control: {e}"),
                })?;
                private_attrs.set(
                    CFString::wrap_under_get_rule(kSecAttrAccessControl).as_CFTypeRef(),
                    access_control.as_CFTypeRef(),
                );
            }
            // Non-SE keychain keys: no access control policy (avoids entitlement requirement)

            let mut params = CFMutableDictionary::new();
            params.set(
                CFString::wrap_under_get_rule(kSecAttrKeyType).as_CFTypeRef(),
                CFString::wrap_under_get_rule(kSecAttrKeyTypeECSECPrimeRandom).as_CFTypeRef(),
            );
            params.set(
                CFString::wrap_under_get_rule(kSecAttrKeySizeInBits).as_CFTypeRef(),
                CFNumber::from(256_i32).as_CFTypeRef(),
            );
            if use_se {
                params.set(
                    CFString::wrap_under_get_rule(kSecAttrTokenID).as_CFTypeRef(),
                    CFString::wrap_under_get_rule(kSecAttrTokenIDSecureEnclave).as_CFTypeRef(),
                );
            }
            params.set(
                CFString::wrap_under_get_rule(kSecPrivateKeyAttrs).as_CFTypeRef(),
                private_attrs.as_CFTypeRef(),
            );

            let _asking = keychain::asking(&self.wrapper_key_tag);
            let mut cf_error: core_foundation_sys::error::CFErrorRef = std::ptr::null_mut();
            let key = security_framework_sys::key::SecKeyCreateRandomKey(
                params.as_concrete_TypeRef(),
                &mut cf_error,
            );

            if key.is_null() {
                let err_msg = if !cf_error.is_null() {
                    let cf_err = core_foundation::error::CFError::wrap_under_create_rule(cf_error);
                    format!(
                        "{} wrapper key generation failed: {cf_err}",
                        if use_se { "SE" } else { "Keychain" }
                    )
                } else {
                    format!(
                        "{} wrapper key generation failed",
                        if use_se { "SE" } else { "Keychain" }
                    )
                };
                return Err(KeyringError::KeyGenerationFailed { reason: err_msg });
            }

            core_foundation::base::CFRelease(key as _);
        }

        info!(
            tag = %self.wrapper_key_tag,
            mode = if use_se { "Secure Enclave" } else { "Keychain" },
            "ECIES wrapper key generated for blob storage"
        );

        Ok(())
    }

    /// Encrypt data using ECIES with the wrapper key, and open it once before
    /// it is handed on to be written ([`keychain::opened_once`]).
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, KeyringError> {
        let sealed = self.seal(plaintext)?;
        keychain::opened_once(&self.wrapper_key_tag, plaintext, sealed, |s| {
            self.decrypt(s)
        })
    }

    /// ECIES to the public half of the wrapper key.
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, KeyringError> {
        use security_framework_sys::key::SecKeyCreateEncryptedData;

        let _asking = keychain::asking(&self.wrapper_key_tag);
        let private_key = self.query_wrapper_private_key()?;
        let public_key = private_key
            .public_key()
            .ok_or_else(|| KeyringError::HardwareError {
                reason: "Failed to get public key from wrapper key".into(),
            })?;

        // A CFData of this tier's own, overwritten with zeros when dropped.
        let plaintext_cf = WipedCfData::new(plaintext)?;
        let mut cf_error: core_foundation_sys::error::CFErrorRef = std::ptr::null_mut();

        let ciphertext = unsafe {
            SecKeyCreateEncryptedData(
                public_key.as_concrete_TypeRef(),
                Algorithm::ECIESEncryptionStandardX963SHA256AESGCM.into(),
                plaintext_cf.as_data_ref(),
                &mut cf_error,
            )
        };
        drop(plaintext_cf);

        if ciphertext.is_null() {
            let err_msg = if !cf_error.is_null() {
                let cf_err =
                    unsafe { core_foundation::error::CFError::wrap_under_create_rule(cf_error) };
                format!("ECIES encryption failed: {cf_err}")
            } else {
                "ECIES encryption failed".to_string()
            };
            return Err(KeyringError::HardwareError { reason: err_msg });
        }

        let cf_data = unsafe { CFData::wrap_under_create_rule(ciphertext) };
        Ok(cf_data.to_vec())
    }

    /// Decrypt data using ECIES with the wrapper key.
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, KeyringError> {
        use security_framework_sys::key::SecKeyCreateDecryptedData;

        let _asking = keychain::asking(&self.wrapper_key_tag);
        let private_key = self.query_wrapper_private_key()?;
        let ciphertext_cf = CFData::from_buffer(ciphertext);
        let mut cf_error: core_foundation_sys::error::CFErrorRef = std::ptr::null_mut();

        let plaintext = unsafe {
            SecKeyCreateDecryptedData(
                private_key.as_concrete_TypeRef(),
                Algorithm::ECIESEncryptionStandardX963SHA256AESGCM.into(),
                ciphertext_cf.as_concrete_TypeRef(),
                &mut cf_error,
            )
        };

        if plaintext.is_null() {
            let err_msg = if !cf_error.is_null() {
                let cf_err =
                    unsafe { core_foundation::error::CFError::wrap_under_create_rule(cf_error) };
                format!("ECIES decryption failed: {cf_err}")
            } else {
                "ECIES decryption failed".to_string()
            };
            return Err(KeyringError::HardwareError { reason: err_msg });
        }

        // The `CFData` the Security framework returns is immutable, so it is
        // released without being overwritten: a limit, named in `link_slot`.
        let cf_data = unsafe { CFData::wrap_under_create_rule(plaintext) };
        Ok(cf_data.to_vec())
    }

    /// Delete the wrapper key from keychain.
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    #[allow(dead_code)]
    fn delete_wrapper_key(&self) -> Result<(), KeyringError> {
        use security_framework_sys::keychain_item::SecItemDelete;

        unsafe {
            let query = self.build_wrapper_key_query();
            let status = SecItemDelete(query.as_concrete_TypeRef());
            if status != 0 && status != -25300
            /* errSecItemNotFound */
            {
                return Err(KeyringError::StorageFailed {
                    reason: format!("Failed to delete wrapper key: OSStatus {status}"),
                });
            }
        }

        info!(tag = %self.wrapper_key_tag, "Wrapper key deleted");
        Ok(())
    }

    /// Prior-install key material this storage superseded at genesis
    /// (CIRISVerify#292 ask 4). Empty in the normal case, and empty whenever the
    /// wrapper key fell back to the keychain — a fallback supersedes nothing.
    ///
    /// A host that maintains a key registry SHOULD check these paths against it:
    /// an archived artifact may be a **registered** federation key, and the
    /// keyring has no way to know. The pre-17.0.0 log line asserted the opposite.
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    #[must_use]
    pub fn superseded_legacy_keys(&self) -> &[crate::storage::SupersededLegacyKey] {
        &self.superseded
    }
}

/// A plaintext copied into a mutable `CFData` this tier owns, whose bytes are
/// overwritten with zeros before it is released. Its capacity is fixed at the
/// plaintext's length, so the bytes are never moved.
#[cfg(any(target_os = "ios", target_os = "macos"))]
struct WipedCfData {
    data: core_foundation_sys::data::CFMutableDataRef,
    len: usize,
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
impl WipedCfData {
    fn new(bytes: &[u8]) -> Result<Self, KeyringError> {
        use core_foundation_sys::base::{kCFAllocatorDefault, CFIndex};
        use core_foundation_sys::data::{CFDataAppendBytes, CFDataCreateMutable};

        let len = CFIndex::try_from(bytes.len()).map_err(|_| KeyringError::StorageFailed {
            reason: "plaintext too long".into(),
        })?;
        // SAFETY: a mutable CFData of fixed capacity `len`, owned here and
        // released once in `drop`; the one append fits the capacity.
        unsafe {
            let data = CFDataCreateMutable(kCFAllocatorDefault, len);
            if data.is_null() {
                return Err(KeyringError::StorageFailed {
                    reason: "CFDataCreateMutable failed".into(),
                });
            }
            CFDataAppendBytes(data, bytes.as_ptr(), len);
            Ok(Self {
                data,
                len: bytes.len(),
            })
        }
    }

    fn as_data_ref(&self) -> core_foundation_sys::data::CFDataRef {
        self.data as core_foundation_sys::data::CFDataRef
    }
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
impl Drop for WipedCfData {
    fn drop(&mut self) {
        use core_foundation_sys::base::{CFRelease, CFTypeRef};
        use core_foundation_sys::data::CFDataGetMutableBytePtr;

        // SAFETY: `data` is the live mutable CFData made in `new`, `len`
        // bytes long; it is released once, here, after the bytes are zeroed.
        unsafe {
            let bytes = CFDataGetMutableBytePtr(self.data);
            if !bytes.is_null() {
                for i in 0..self.len {
                    std::ptr::write_volatile(bytes.add(i), 0);
                }
                std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
            }
            CFRelease(self.data as CFTypeRef);
        }
    }
}

impl SecureBlobStorage for SecureEnclaveSecureBlobStorage {
    fn store(&self, key_id: &str, data: &[u8]) -> Result<(), KeyringError> {
        #[cfg(any(target_os = "ios", target_os = "macos"))]
        {
            let encrypted = self.encrypt(data)?;

            let path = self.blob_path(key_id);

            // Write atomically
            let temp_path = path.with_extension("blob.tmp");

            #[cfg(unix)]
            {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(&temp_path)
                    .map_err(|e| KeyringError::StorageFailed {
                        reason: format!("Failed to create blob file: {e}"),
                    })?;
                file.write_all(&encrypted)
                    .map_err(|e| KeyringError::StorageFailed {
                        reason: format!("Failed to write blob: {e}"),
                    })?;
            }

            #[cfg(not(unix))]
            {
                std::fs::write(&temp_path, &encrypted).map_err(|e| {
                    KeyringError::StorageFailed {
                        reason: format!("Failed to write blob: {e}"),
                    }
                })?;
            }

            std::fs::rename(&temp_path, &path).map_err(|e| KeyringError::StorageFailed {
                reason: format!("Failed to rename blob: {e}"),
            })?;

            debug!(
                key_id = %key_id,
                path = ?path,
                hw_backed = self.is_secure_enclave,
                "Stored ECIES-encrypted blob"
            );

            Ok(())
        }

        #[cfg(not(any(target_os = "ios", target_os = "macos")))]
        {
            let _ = (key_id, data);
            Err(KeyringError::NoPlatformSupport)
        }
    }

    fn load(&self, key_id: &str) -> Result<Vec<u8>, KeyringError> {
        #[cfg(any(target_os = "ios", target_os = "macos"))]
        {
            let path = self.blob_path(key_id);

            if !path.exists() {
                return Err(KeyringError::KeyNotFound {
                    alias: key_id.to_string(),
                });
            }

            let encrypted = std::fs::read(&path).map_err(|e| KeyringError::StorageFailed {
                reason: format!("Failed to read blob: {e}"),
            })?;

            let plaintext = self.decrypt(&encrypted)?;

            debug!(key_id = %key_id, "Loaded ECIES-encrypted blob");
            Ok(plaintext)
        }

        #[cfg(not(any(target_os = "ios", target_os = "macos")))]
        {
            let _ = key_id;
            Err(KeyringError::NoPlatformSupport)
        }
    }

    fn exists(&self, key_id: &str) -> bool {
        self.blob_path(key_id).exists()
    }

    fn delete(&self, key_id: &str) -> Result<(), KeyringError> {
        let path = self.blob_path(key_id);

        if path.exists() {
            std::fs::remove_file(&path).map_err(|e| KeyringError::StorageFailed {
                reason: format!("Failed to delete blob: {e}"),
            })?;
            info!(key_id = %key_id, "Deleted blob");
        }

        Ok(())
    }

    fn list_keys(&self) -> Result<Vec<String>, KeyringError> {
        let prefix = format!("{}.", self.alias);
        let suffix = ".blob";

        let mut keys = Vec::new();

        let entries =
            std::fs::read_dir(&self.storage_dir).map_err(|e| KeyringError::StorageFailed {
                reason: format!("Failed to read storage directory: {e}"),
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
        self.is_secure_enclave
    }

    /// This tier's ECIES sealing, written durably (FSD-009 §5.2): the flush
    /// is `fcntl(F_FULLFSYNC)`. The wrapper key is held by the keychain or the
    /// Secure Enclave, whose own persistence this does not change.
    fn store_durable(&self, key_id: &str, data: &[u8]) -> Result<(), KeyringError> {
        #[cfg(any(target_os = "ios", target_os = "macos"))]
        {
            let encrypted = self.encrypt(data)?;
            crate::storage::durable::write(&self.blob_path(key_id), &encrypted)
                .map_err(|e| crate::storage::durable_write_failed(key_id, &e))?;
            debug!(
                key_id = %key_id,
                hw_backed = self.is_secure_enclave,
                "Stored ECIES-encrypted blob durably"
            );
            Ok(())
        }

        #[cfg(not(any(target_os = "ios", target_os = "macos")))]
        {
            let _ = (key_id, data);
            Err(KeyringError::NoPlatformSupport)
        }
    }

    fn check_durable(&self) -> Result<(), KeyringError> {
        crate::storage::durable::probe(&self.storage_dir)
            .map_err(|e| crate::storage::not_durable(&self.storage_dir, &e))
    }

    fn diagnostics(&self) -> String {
        let keys = self.list_keys().unwrap_or_default();
        format!(
            "SecureEnclaveSecureBlobStorage:\n\
             - Alias: {}\n\
             - Storage dir: {:?}\n\
             - Wrapper key tag: {}\n\
             - Hardware backed (SE): {}\n\
             - Stored keys: {:?}",
            self.alias, self.storage_dir, self.wrapper_key_tag, self.is_secure_enclave, keys
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_blob_path_sanitization() {
        let storage = SecureEnclaveSecureBlobStorage {
            alias: "test".to_string(),
            storage_dir: PathBuf::from("/tmp/test"),
            wrapper_key_tag: "test_blob_ecies_wrapper".to_string(),
            is_secure_enclave: false,
            superseded: Vec::new(),
        };

        // Normal key
        let path = storage.blob_path("identity.wallet_seed");
        assert!(path
            .to_string_lossy()
            .ends_with("test.identity.wallet_seed.blob"));

        // Key with special characters
        let path = storage.blob_path("weird/key:name");
        assert!(path.to_string_lossy().ends_with("test.weird_key_name.blob"));
    }

    #[cfg(any(target_os = "ios", target_os = "macos"))]
    #[test]
    #[ignore = "Requires keychain entitlements (run from signed app)"]
    fn test_se_blob_storage_roundtrip() {
        let dir = std::env::temp_dir().join("ciris_test_se_blob");
        let _ = std::fs::create_dir_all(&dir);

        let storage = SecureEnclaveSecureBlobStorage::new("test_blob", dir.clone())
            .expect("Storage should initialize");

        // Store a secret
        let secret = b"my wallet seed bytes here";
        storage
            .store("identity.wallet_seed", secret)
            .expect("store should succeed");

        // Verify it exists
        assert!(storage.exists("identity.wallet_seed"));

        // Load it back
        let loaded = storage
            .load("identity.wallet_seed")
            .expect("load should succeed");
        assert_eq!(loaded, secret);

        // List keys
        let keys = storage.list_keys().expect("list_keys should succeed");
        assert!(keys.contains(&"identity.wallet_seed".to_string()));

        // Delete
        storage
            .delete("identity.wallet_seed")
            .expect("delete should succeed");
        assert!(!storage.exists("identity.wallet_seed"));

        // Cleanup
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A home made before homes had their own names opens as before, two new
    /// homes under the same alias have two keys, and a moved home keeps its
    /// own (CIRISVerify#411). Every key is made by this process under an alias
    /// of its own, so macOS has nothing to ask.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "Uses the login keychain of a real Mac"]
    fn mac_keychain_existing_homes_open_and_new_homes_have_their_own_key() {
        let alias = keychain::mac_tests::alias();
        let made = keychain::mac_tests::Made::default();
        let shared = format!("{alias}_blob_ecies_wrapper");
        let root = tempfile::tempdir().unwrap();
        let home = |name: &str| root.path().join(name);
        let open = |dir: PathBuf| {
            let storage = SecureEnclaveSecureBlobStorage::new(&alias, dir).unwrap();
            made.note(&storage.wrapper_key_tag);
            storage
        };

        // What the version before this one left: the shared name, no id file.
        std::fs::create_dir_all(home("old")).unwrap();
        let mut before = SecureEnclaveSecureBlobStorage {
            alias: alias.clone(),
            storage_dir: home("old"),
            wrapper_key_tag: shared.clone(),
            is_secure_enclave: false,
            superseded: Vec::new(),
        };
        made.note(&shared);
        {
            let _creation = keychain::creation();
            before.generate_wrapper_key().unwrap();
        }
        before.store("seed", b"from before").unwrap();

        let old = open(home("old"));
        assert_eq!(old.wrapper_key_tag, shared);
        assert_eq!(old.load("seed").unwrap(), b"from before");
        assert_eq!(old.is_secure_enclave, before.is_secure_enclave);

        let (a, b) = (open(home("a")), open(home("b")));
        assert_ne!(a.wrapper_key_tag, shared);
        assert_ne!(a.wrapper_key_tag, b.wrapper_key_tag);
        a.store("seed", b"of a").unwrap();
        b.store("seed", b"of b").unwrap();
        assert_eq!(open(home("a")).load("seed").unwrap(), b"of a");

        std::fs::rename(home("b"), home("moved")).unwrap();
        let moved = open(home("moved"));
        assert_eq!(moved.wrapper_key_tag, b.wrapper_key_tag);
        assert_eq!(moved.load("seed").unwrap(), b"of b");
        // The new homes left the old one's key alone.
        assert_eq!(open(home("old")).load("seed").unwrap(), b"from before");

        // A home whose key is gone from the keychain is not reopened in the
        // software tier, and its blob is still there.
        a.delete_wrapper_key().unwrap();
        let blob = home("a").join(format!("{alias}.seed.blob"));
        let kept = std::fs::read(&blob).unwrap();
        assert!(a.store("seed", b"not written").is_err());
        assert_eq!(std::fs::read(&blob).unwrap(), kept);
        let reopened = crate::storage::create_platform_storage(&alias, home("a")).unwrap();
        assert!(reopened.load("seed").is_err());
        assert!(!home("a").join(format!("{alias}.master.key")).exists());
        assert_eq!(std::fs::read(&blob).unwrap(), kept);
    }

    /// Storages opened at the same moment each get a working key, and one home
    /// opened from several threads gets one (CIRISVerify#411).
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "Uses the login keychain of a real Mac"]
    fn mac_keychain_storages_opened_at_once_all_work() {
        let made = keychain::mac_tests::Made::default();
        let root = tempfile::tempdir().unwrap();
        let start = std::sync::Barrier::new(16);
        let shared_home = keychain::mac_tests::alias();
        std::thread::scope(|s| {
            for n in 0..16 {
                let (made, start, root, shared_home) = (&made, &start, root.path(), &shared_home);
                s.spawn(move || {
                    // Eight homes of their own, and one home opened eight times.
                    let (alias, dir) = if n < 8 {
                        (keychain::mac_tests::alias(), root.join(format!("home{n}")))
                    } else {
                        (shared_home.clone(), root.join("one"))
                    };
                    start.wait();
                    let storage = SecureEnclaveSecureBlobStorage::new(&alias, dir).unwrap();
                    made.note(&storage.wrapper_key_tag);
                    let id = format!("seed{n}");
                    storage.store(&id, id.as_bytes()).unwrap();
                    assert_eq!(storage.load(&id).unwrap(), id.as_bytes());
                });
            }
        });
        let one =
            SecureEnclaveSecureBlobStorage::new(&shared_home, root.path().join("one")).unwrap();
        for n in 8..16 {
            let id = format!("seed{n}");
            assert_eq!(one.load(&id).unwrap(), id.as_bytes());
        }
        // One name each: eight homes and the one opened eight times. And one
        // key under each name.
        let names = made.names();
        assert_eq!(names.len(), 9);
        for name in &names {
            assert_eq!(keychain::mac_tests::keys_named(name), 1, "{name}");
        }

        // Erasing one home removes its key and no other.
        let done = keychain::erase_home_keys(&root.path().join("one")).unwrap();
        assert_eq!(
            (done.removed, done.failed.len()),
            (1, 0),
            "{:?}",
            done.failed
        );
        for name in &names {
            let left = isize::from(*name != one.wrapper_key_tag);
            assert_eq!(keychain::mac_tests::keys_named(name), left, "{name}");
        }
    }
}
