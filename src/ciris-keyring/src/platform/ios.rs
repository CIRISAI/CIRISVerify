//! Secure Enclave hardware signer implementation (iOS + macOS).
//!
//! Uses the Security framework to access the Secure Enclave.
//! Only ECDSA P-256 is supported by the Secure Enclave.
//! Requires iOS 10+ or macOS 10.13+ with T2 chip or Apple Silicon.
//!
//! Also provides App Attest support via DeviceCheck framework (iOS 14+ only).

use async_trait::async_trait;
#[cfg(target_os = "ios")]
use std::sync::Mutex;

use crate::error::KeyringError;
use crate::signer::{HardwareSigner, KeyGenConfig};
use crate::types::{
    ClassicalAlgorithm, HardwareType, IosAttestation, PlatformAttestation, StorageDescriptor,
};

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

// DCAppAttestService bindings for iOS App Attest
#[cfg(target_os = "ios")]
#[allow(deprecated)] // objc2 deprecated msg_send_id but the replacement isn't stable yet
mod app_attest {
    use block2::RcBlock;
    use objc2::rc::Retained;
    use objc2::runtime::NSObject;
    use objc2::{class, msg_send};
    use objc2_foundation::{NSData, NSError, NSString};
    use std::sync::{Arc, Mutex};

    /// Wrapper for DCAppAttestService
    pub struct AppAttestService {
        inner: Retained<NSObject>,
    }

    impl AppAttestService {
        /// Get the shared DCAppAttestService instance.
        pub fn shared() -> Result<Self, String> {
            unsafe {
                // Get DCAppAttestService class
                let class = class!(DCAppAttestService);

                // Call sharedService class method
                let service: *mut NSObject = msg_send![class, sharedService];

                if service.is_null() {
                    return Err("Failed to get DCAppAttestService".to_string());
                }

                // Retain the service object
                let retained = Retained::retain(service)
                    .ok_or_else(|| "Failed to retain DCAppAttestService".to_string())?;

                Ok(Self { inner: retained })
            }
        }

        /// Check if App Attest is supported on this device.
        pub fn is_supported(&self) -> bool {
            unsafe {
                let supported: bool = msg_send![&*self.inner, isSupported];
                supported
            }
        }

        /// Generate a new App Attest key synchronously (blocking).
        /// Returns the key ID on success.
        pub fn generate_key_sync(&self) -> Result<String, String> {
            let (tx, rx) = std::sync::mpsc::channel();
            let tx = Arc::new(Mutex::new(Some(tx)));

            unsafe {
                let tx_clone = tx.clone();

                // Create completion handler block
                let block = RcBlock::new(move |key_id: *mut NSString, error: *mut NSError| {
                    let result = if error.is_null() && !key_id.is_null() {
                        let key_str = (*key_id).to_string();
                        Ok(key_str)
                    } else if !error.is_null() {
                        let desc = (*error).localizedDescription();
                        Err(desc.to_string())
                    } else {
                        Err("Unknown error generating key".to_string())
                    };

                    if let Some(sender) = tx_clone.lock().unwrap().take() {
                        let _ = sender.send(result);
                    }
                });

                // Call generateKeyWithCompletionHandler:
                let _: () = msg_send![&*self.inner, generateKeyWithCompletionHandler: &*block];
            }

            // Wait for completion (with timeout)
            rx.recv_timeout(std::time::Duration::from_secs(30))
                .map_err(|e| format!("Key generation timeout: {}", e))?
        }

        /// Attest a key with a client data hash synchronously (blocking).
        /// Returns the attestation object on success.
        pub fn attest_key_sync(
            &self,
            key_id: &str,
            client_data_hash: &[u8],
        ) -> Result<Vec<u8>, String> {
            let (tx, rx) = std::sync::mpsc::channel();
            let tx = Arc::new(Mutex::new(Some(tx)));

            unsafe {
                let key_ns = NSString::from_str(key_id);
                let hash_data = NSData::with_bytes(client_data_hash);

                let tx_clone = tx.clone();

                // Create completion handler block
                let block = RcBlock::new(move |attestation: *mut NSData, error: *mut NSError| {
                    let result = if error.is_null() && !attestation.is_null() {
                        let bytes = (*attestation).as_bytes_unchecked();
                        Ok(bytes.to_vec())
                    } else if !error.is_null() {
                        let desc = (*error).localizedDescription();
                        Err(desc.to_string())
                    } else {
                        Err("Unknown error during attestation".to_string())
                    };

                    if let Some(sender) = tx_clone.lock().unwrap().take() {
                        let _ = sender.send(result);
                    }
                });

                // Call attestKey:clientDataHash:completionHandler:
                let _: () = msg_send![
                    &*self.inner,
                    attestKey: &*key_ns,
                    clientDataHash: &*hash_data,
                    completionHandler: &*block
                ];
            }

            // Wait for completion (with timeout)
            rx.recv_timeout(std::time::Duration::from_secs(30))
                .map_err(|e| format!("Attestation timeout: {}", e))?
        }
    }
}

/// iOS Secure Enclave signer using hardware-backed keys.
///
/// Keys are generated in and never leave the Secure Enclave.
/// Requires iOS 10+ or macOS 10.13+ with T2 chip or Apple Silicon.
pub struct SecureEnclaveSigner {
    /// Key tag for identifying the key in the keychain
    key_tag: String,
    /// Cached public key
    public_key: Option<Vec<u8>>,
    /// Cached App Attest key ID (iOS only)
    #[cfg(target_os = "ios")]
    app_attest_key_id: Mutex<Option<String>>,
}

impl SecureEnclaveSigner {
    /// Create a new Secure Enclave signer.
    ///
    /// # Arguments
    ///
    /// * `key_tag` - Unique identifier for the key in the keychain
    ///
    /// # Errors
    ///
    /// Returns error if Secure Enclave is not available.
    pub fn new(key_tag: impl Into<String>) -> Result<Self, KeyringError> {
        let key_tag = key_tag.into();

        if !Self::is_secure_enclave_available()? {
            return Err(KeyringError::HardwareNotAvailable {
                reason: "Secure Enclave not available on this device".into(),
            });
        }

        Ok(Self {
            key_tag,
            public_key: None,
            #[cfg(target_os = "ios")]
            app_attest_key_id: Mutex::new(None),
        })
    }

    /// Check if Secure Enclave is available on this device.
    fn is_secure_enclave_available() -> Result<bool, KeyringError> {
        #[cfg(target_os = "ios")]
        {
            // SE is always available on supported iOS devices (iPhone 5S+)
            Ok(true)
        }

        #[cfg(target_os = "macos")]
        {
            // On macOS, requires T2 chip or Apple Silicon
            Ok(true)
        }

        #[cfg(not(any(target_os = "ios", target_os = "macos")))]
        {
            Err(KeyringError::NoPlatformSupport)
        }
    }

    /// Get App Attest key and attestation.
    ///
    /// Uses Apple's DCAppAttestService (iOS 14+) to generate a hardware-backed
    /// attestation that proves the app is running on a genuine Apple device.
    ///
    /// # Arguments
    /// * `challenge` - A server-provided challenge/nonce (will be hashed with SHA256)
    ///
    /// # Returns
    /// The attestation object bytes (CBOR-encoded Apple attestation statement)
    pub async fn get_app_attest(&self, challenge: &[u8]) -> Result<Vec<u8>, KeyringError> {
        #[cfg(target_os = "ios")]
        {
            use sha2::{Digest, Sha256};

            tracing::info!("iOS: generating App Attest attestation");

            // Hash the challenge first (this part is Send)
            let client_data_hash: [u8; 32] = Sha256::digest(challenge).into();

            // Clone what we need for the blocking task
            let cached_key_id = {
                let guard =
                    self.app_attest_key_id
                        .lock()
                        .map_err(|_| KeyringError::HardwareError {
                            reason: "App Attest key ID lock poisoned".into(),
                        })?;
                guard.clone()
            };

            // Run ObjC calls on main thread (required for iOS)
            // Use blocking call since ObjC objects aren't Send
            let (key_id, attestation) = std::thread::spawn(move || {
                // Get DCAppAttestService
                let service = app_attest::AppAttestService::shared().map_err(|e| {
                    tracing::error!("iOS: DCAppAttestService not available: {}", e);
                    KeyringError::HardwareNotAvailable {
                        reason: format!("DCAppAttestService unavailable: {}", e),
                    }
                })?;

                // Check if supported
                if !service.is_supported() {
                    tracing::warn!("iOS: App Attest not supported on this device");
                    return Err(KeyringError::HardwareNotAvailable {
                        reason: "App Attest not supported on this device".into(),
                    });
                }

                // Get or generate key ID
                let key_id = if let Some(id) = cached_key_id {
                    tracing::debug!("iOS: using cached App Attest key ID");
                    id
                } else {
                    tracing::info!("iOS: generating new App Attest key");
                    service.generate_key_sync().map_err(|e| {
                        tracing::error!("iOS: App Attest key generation failed: {}", e);
                        KeyringError::KeyGenerationFailed {
                            reason: format!("App Attest key generation failed: {}", e),
                        }
                    })?
                };

                tracing::debug!(
                    key_id = %key_id,
                    "iOS: requesting App Attest attestation"
                );

                // Get attestation
                let attestation = service
                    .attest_key_sync(&key_id, &client_data_hash)
                    .map_err(|e| {
                        tracing::error!("iOS: App Attest attestation failed: {}", e);
                        KeyringError::HardwareError {
                            reason: format!("App Attest attestation failed: {}", e),
                        }
                    })?;

                Ok((key_id, attestation))
            })
            .join()
            .map_err(|_| KeyringError::HardwareError {
                reason: "App Attest thread panicked".into(),
            })??;

            // Update cached key ID
            {
                let mut guard =
                    self.app_attest_key_id
                        .lock()
                        .map_err(|_| KeyringError::HardwareError {
                            reason: "App Attest key ID lock poisoned".into(),
                        })?;
                *guard = Some(key_id);
            }

            tracing::info!(
                attestation_len = attestation.len(),
                "iOS: App Attest attestation generated"
            );

            Ok(attestation)
        }

        #[cfg(target_os = "macos")]
        {
            // App Attest is not available on macOS (only iOS/iPadOS)
            let _ = challenge;
            Err(KeyringError::NotSupported {
                operation: "App Attest is only available on iOS/iPadOS".into(),
            })
        }

        #[cfg(not(any(target_os = "ios", target_os = "macos")))]
        {
            let _ = challenge;
            Err(KeyringError::NoPlatformSupport)
        }
    }

    /// Build the application tag as CFData from the key_tag string.
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    fn application_tag(&self) -> CFData {
        CFData::from_buffer(self.key_tag.as_bytes())
    }

    /// Build a keychain query dictionary for finding our private key by tag.
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    fn build_key_query(&self) -> CFMutableDictionary {
        use security_framework_sys::item::*;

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
                self.application_tag().as_CFTypeRef(),
            );
            query
        }
    }

    /// Query the keychain for the private key with matching tag.
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    fn query_private_key(&self) -> Result<SecKey, KeyringError> {
        use security_framework_sys::item::*;
        use security_framework_sys::keychain_item::SecItemCopyMatching;

        unsafe {
            let mut query = self.build_key_query();
            query.set(
                CFString::wrap_under_get_rule(kSecReturnRef).as_CFTypeRef(),
                CFBoolean::true_value().as_CFTypeRef(),
            );
            query.set(
                CFString::wrap_under_get_rule(kSecMatchLimit).as_CFTypeRef(),
                CFString::wrap_under_get_rule(kSecMatchLimitOne).as_CFTypeRef(),
            );

            let mut result: core_foundation::base::CFTypeRef = std::ptr::null();
            let status = SecItemCopyMatching(query.as_concrete_TypeRef(), &mut result);

            if status != 0 || result.is_null() {
                // This signer keeps no file that would tell of an earlier key.
                return Err(crate::keychain::query_error(&self.key_tag, status, false));
            }

            Ok(SecKey::wrap_under_create_rule(result as _))
        }
    }

    /// Sign data using the Secure Enclave.
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    async fn security_framework_sign(&self, data: &[u8]) -> Result<Vec<u8>, KeyringError> {
        let private_key = self.query_private_key()?;

        // ECDSA P-256 with SHA-256 — the SE hashes internally
        private_key
            .create_signature(Algorithm::ECDSASignatureMessageX962SHA256, data)
            .map_err(|e| KeyringError::SigningFailed {
                reason: format!("Secure Enclave signing failed: {e}"),
            })
    }

    /// Get public key from the Secure Enclave.
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    async fn security_framework_get_public_key(&self) -> Result<Vec<u8>, KeyringError> {
        let private_key = self.query_private_key()?;

        let public_key = private_key
            .public_key()
            .ok_or_else(|| KeyringError::HardwareError {
                reason: "Failed to extract public key from Secure Enclave key".into(),
            })?;

        let repr =
            public_key
                .external_representation()
                .ok_or_else(|| KeyringError::HardwareError {
                    reason: "Failed to get external representation of public key".into(),
                })?;

        // Returns SEC1 uncompressed point: 0x04 || X (32) || Y (32) = 65 bytes
        Ok(repr.to_vec())
    }

    /// Generate a new key in the Secure Enclave.
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    async fn security_framework_generate_key(
        &self,
        _config: &KeyGenConfig,
    ) -> Result<(), KeyringError> {
        use security_framework_sys::access_control::kSecAccessControlPrivateKeyUsage;
        use security_framework_sys::item::*;

        let _creation = crate::keychain::creation();
        // Create access control: key usable when device unlocked, this device only,
        // with private key usage flag (required for Secure Enclave)
        let access_control = SecAccessControl::create_with_protection(
            Some(ProtectionMode::AccessibleWhenUnlockedThisDeviceOnly),
            kSecAccessControlPrivateKeyUsage,
        )
        .map_err(|e| KeyringError::KeyGenerationFailed {
            reason: format!("Failed to create access control: {e}"),
        })?;

        unsafe {
            // Build private key attributes sub-dictionary
            let mut private_attrs = CFMutableDictionary::new();
            private_attrs.set(
                CFString::wrap_under_get_rule(kSecAttrIsPermanent).as_CFTypeRef(),
                CFBoolean::true_value().as_CFTypeRef(),
            );
            private_attrs.set(
                CFString::wrap_under_get_rule(kSecAttrApplicationTag).as_CFTypeRef(),
                self.application_tag().as_CFTypeRef(),
            );
            private_attrs.set(
                CFString::wrap_under_get_rule(kSecAttrAccessControl).as_CFTypeRef(),
                access_control.as_CFTypeRef(),
            );

            // Build key generation parameters
            let mut params = CFMutableDictionary::new();
            params.set(
                CFString::wrap_under_get_rule(kSecAttrKeyType).as_CFTypeRef(),
                CFString::wrap_under_get_rule(kSecAttrKeyTypeECSECPrimeRandom).as_CFTypeRef(),
            );
            params.set(
                CFString::wrap_under_get_rule(kSecAttrKeySizeInBits).as_CFTypeRef(),
                CFNumber::from(256_i32).as_CFTypeRef(),
            );
            params.set(
                CFString::wrap_under_get_rule(kSecAttrTokenID).as_CFTypeRef(),
                CFString::wrap_under_get_rule(kSecAttrTokenIDSecureEnclave).as_CFTypeRef(),
            );
            params.set(
                CFString::wrap_under_get_rule(kSecPrivateKeyAttrs).as_CFTypeRef(),
                private_attrs.as_CFTypeRef(),
            );

            let mut error: core_foundation_sys::error::CFErrorRef = std::ptr::null_mut();
            let key = security_framework_sys::key::SecKeyCreateRandomKey(
                params.as_concrete_TypeRef(),
                &mut error,
            );

            if key.is_null() {
                let err_msg = if !error.is_null() {
                    let cf_error = core_foundation::error::CFError::wrap_under_create_rule(error);
                    format!("SecKeyCreateRandomKey failed: {cf_error}")
                } else {
                    "SecKeyCreateRandomKey failed for Secure Enclave".to_string()
                };
                return Err(KeyringError::KeyGenerationFailed { reason: err_msg });
            }

            // Key is stored persistently in the keychain via kSecAttrIsPermanent.
            // Release the returned SecKeyRef — key is retrievable by tag.
            core_foundation::base::CFRelease(key as _);
        }

        Ok(())
    }
}

#[async_trait]
impl HardwareSigner for SecureEnclaveSigner {
    fn algorithm(&self) -> ClassicalAlgorithm {
        ClassicalAlgorithm::EcdsaP256
    }

    fn hardware_type(&self) -> HardwareType {
        HardwareType::IosSecureEnclave
    }

    async fn public_key(&self) -> Result<Vec<u8>, KeyringError> {
        #[cfg(any(target_os = "ios", target_os = "macos"))]
        {
            if let Some(ref pk) = self.public_key {
                return Ok(pk.clone());
            }
            self.security_framework_get_public_key().await
        }

        #[cfg(not(any(target_os = "ios", target_os = "macos")))]
        {
            Err(KeyringError::NoPlatformSupport)
        }
    }

    async fn sign(&self, data: &[u8]) -> Result<Vec<u8>, KeyringError> {
        #[cfg(any(target_os = "ios", target_os = "macos"))]
        {
            self.security_framework_sign(data).await
        }

        #[cfg(not(any(target_os = "ios", target_os = "macos")))]
        {
            let _ = data;
            Err(KeyringError::NoPlatformSupport)
        }
    }

    async fn attestation(&self) -> Result<PlatformAttestation, KeyringError> {
        #[cfg(any(target_os = "ios", target_os = "macos"))]
        {
            use rand_core::{OsRng, RngCore};
            let mut challenge = [0u8; 32];
            OsRng.fill_bytes(&mut challenge);

            let app_attest = self.get_app_attest(&challenge).await.ok();

            Ok(PlatformAttestation::Ios(IosAttestation {
                secure_enclave: true,
                app_attest,
                device_check_token: None,
            }))
        }

        #[cfg(not(any(target_os = "ios", target_os = "macos")))]
        {
            Err(KeyringError::NoPlatformSupport)
        }
    }

    async fn generate_key(&self, config: &KeyGenConfig) -> Result<(), KeyringError> {
        #[cfg(any(target_os = "ios", target_os = "macos"))]
        {
            self.security_framework_generate_key(config).await
        }

        #[cfg(not(any(target_os = "ios", target_os = "macos")))]
        {
            let _ = config;
            Err(KeyringError::NoPlatformSupport)
        }
    }

    async fn key_exists(&self, _alias: &str) -> Result<bool, KeyringError> {
        #[cfg(any(target_os = "ios", target_os = "macos"))]
        {
            match self.query_private_key() {
                Ok(_) => Ok(true),
                Err(KeyringError::KeyNotFound { .. }) => Ok(false),
                Err(e) => Err(e),
            }
        }

        #[cfg(not(any(target_os = "ios", target_os = "macos")))]
        {
            Err(KeyringError::NoPlatformSupport)
        }
    }

    async fn delete_key(&self, _alias: &str) -> Result<(), KeyringError> {
        #[cfg(any(target_os = "ios", target_os = "macos"))]
        {
            use security_framework_sys::keychain_item::SecItemDelete;

            unsafe {
                let query = self.build_key_query();
                let status = SecItemDelete(query.as_concrete_TypeRef());
                if status != 0 {
                    // A locked keychain is no absent key.
                    return Err(crate::keychain::query_error(&self.key_tag, status, false));
                }
            }

            Ok(())
        }

        #[cfg(not(any(target_os = "ios", target_os = "macos")))]
        {
            Err(KeyringError::NoPlatformSupport)
        }
    }

    fn current_alias(&self) -> &str {
        &self.key_tag
    }

    fn storage_descriptor(&self) -> StorageDescriptor {
        // The Secure Enclave keeps the private key entirely on-chip
        // (T2 / Apple Silicon SE on macOS, dedicated SE on iOS). The
        // key is referenced by tag in the Keychain but is never
        // exposed as a file or extractable blob.
        //
        // Note: this is the bare SecureEnclaveSigner (P-256 in SE
        // directly). The hybrid SE-ECIES wrapped Ed25519 stack
        // (SecureEnclaveEd25519Signer below) is a different story —
        // it persists an ECIES-encrypted blob that's useless without
        // the SE-resident P-256 key. If that signer ever implements
        // HardwareSigner, its descriptor must report the wrapped-blob
        // path as `blob_path`.
        let hardware_type = if cfg!(target_os = "macos") {
            HardwareType::MacOsSecureEnclave
        } else {
            HardwareType::IosSecureEnclave
        };
        StorageDescriptor::Hardware {
            hardware_type,
            blob_path: None,
        }
    }
}

/// Secure Enclave-wrapped Ed25519 signer for iOS/macOS.
///
/// Uses ECIES (Elliptic Curve Integrated Encryption Scheme) with a
/// Secure Enclave P-256 key to encrypt/decrypt Ed25519 private keys.
/// This provides hardware-level protection for Ed25519 keys even though
/// the Secure Enclave doesn't support Ed25519 directly.
///
/// Architecture (mirrors Android's `HardwareWrappedEd25519Signer`):
/// ```text
/// ┌─────────────────────────────────────┐
/// │  Secure Enclave (P-256)             │
/// │  Tag: {alias}_ed25519_wrapper       │
/// │  (macOS: ciris_….{id of this home}) │
/// │  ECIES encrypt (public) / decrypt   │
/// └──────────────┬──────────────────────┘
///                │ SecKeyCreateDecryptedData
///                ▼
/// ┌─────────────────────────────────────┐
/// │  Disk: {alias}.ed25519.enc          │
/// │  ECIES ciphertext of Ed25519 seed   │
/// └─────────────────────────────────────┘
/// ```
#[cfg(any(target_os = "ios", target_os = "macos"))]
pub struct SecureEnclaveWrappedEd25519Signer {
    /// SE key tag for the ECIES wrapper key
    wrapper_key_tag: String,
    /// Directory for encrypted key storage
    storage_dir: std::path::PathBuf,
    /// Logical alias for this key
    alias: String,
    /// Cached decrypted Ed25519 signing key (avoids repeated SE decryption)
    cached_key: std::sync::RwLock<Option<ed25519_dalek::SigningKey>>,
    /// Why the wrapper key's name is not known, where it is not. The key then
    /// cannot be asked for, and none is created.
    name_unknown: Option<String>,
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
impl SecureEnclaveWrappedEd25519Signer {
    /// Create a new SE-wrapped Ed25519 signer.
    ///
    /// Generates the SE wrapper key if it doesn't exist.
    ///
    /// A home that already holds an encrypted key gets its signer even where
    /// the keychain does not give out the wrapper key now (it is locked, or
    /// the person refused). The signer then reports that key as present, each
    /// use asks again, and no other key is made in its place (CIRISVerify#411).
    ///
    /// # Arguments
    /// * `alias` - Key alias (used for file name and SE key tag)
    /// * `storage_dir` - Directory for the encrypted key file
    pub fn new(
        alias: impl Into<String>,
        storage_dir: std::path::PathBuf,
    ) -> Result<Self, KeyringError> {
        let alias = alias.into();
        const SUFFIX: &str = crate::keychain::SIGNING_WRAPPER;
        let holds_key = storage_dir.join(format!("{alias}.ed25519.enc")).exists();
        let (wrapper_key_tag, name_unknown) = match crate::keychain::wrapper_tag(
            &alias,
            SUFFIX,
            &storage_dir,
            holds_key,
            crate::keychain::NAME_PER_HOME,
        ) {
            Ok(tag) => (tag, None),
            Err(e) if holds_key => (format!("{alias}{SUFFIX}"), Some(e.to_string())),
            Err(e) => return Err(e),
        };

        let signer = Self {
            wrapper_key_tag,
            storage_dir,
            alias,
            cached_key: std::sync::RwLock::new(None),
            name_unknown,
        };

        // Ensure the SE wrapper key exists
        if let Err(e) = signer.ensure_wrapper_key() {
            if !holds_key {
                return Err(e);
            }
            tracing::warn!(
                alias = %signer.alias,
                error = %e,
                "this home holds an encrypted signing key and its wrapper key is not available                  now; the key is kept and no other is created"
            );
        }

        Ok(signer)
    }

    /// Path to the encrypted Ed25519 key file.
    fn encrypted_key_path(&self) -> std::path::PathBuf {
        self.storage_dir.join(format!("{}.ed25519.enc", self.alias))
    }

    /// Ensure the SE ECIES wrapper key exists, creating it if needed.
    fn ensure_wrapper_key(&self) -> Result<(), KeyringError> {
        let _creation = crate::keychain::creation();
        match self.query_wrapper_private_key() {
            Ok(_) => {
                tracing::debug!(
                    tag = %self.wrapper_key_tag,
                    "SE ECIES wrapper key already exists"
                );
                Ok(())
            },
            Err(KeyringError::KeyNotFound { .. }) => {
                tracing::info!(
                    tag = %self.wrapper_key_tag,
                    "Generating SE ECIES wrapper key"
                );
                self.generate_wrapper_key()
            },
            Err(e) => Err(e),
        }
    }

    /// Build a keychain query dictionary for the wrapper key.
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
    fn query_wrapper_private_key(&self) -> Result<SecKey, KeyringError> {
        use security_framework_sys::item::*;
        use security_framework_sys::keychain_item::SecItemCopyMatching;

        if let Some(reason) = &self.name_unknown {
            return Err(KeyringError::StorageFailed {
                reason: reason.clone(),
            });
        }
        let _asking = crate::keychain::asking(&self.wrapper_key_tag);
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

            let mut result: core_foundation::base::CFTypeRef = std::ptr::null();
            let status = SecItemCopyMatching(query.as_concrete_TypeRef(), &mut result);

            if status != 0 || result.is_null() {
                return Err(crate::keychain::query_error(
                    &self.wrapper_key_tag,
                    status,
                    self.key_exists(),
                ));
            }

            Ok(SecKey::wrap_under_create_rule(result as _))
        }
    }

    /// Generate a new P-256 key for ECIES wrapping.
    ///
    /// On iOS, always uses Secure Enclave (entitled apps).
    /// On macOS, tries SE first; if -34018 (errSecMissingEntitlement), falls back
    /// to a regular keychain P-256 key (no SE, but still keychain-protected).
    fn generate_wrapper_key(&self) -> Result<(), KeyringError> {
        // Try SE first
        match self.generate_wrapper_key_inner(true) {
            Ok(()) => Ok(()),
            #[cfg(target_os = "macos")]
            Err(ref e)
                if e.to_string().contains("-34018")
                    || e.to_string().contains("MissingEntitlement") =>
            {
                tracing::warn!(
                    tag = %self.wrapper_key_tag,
                    custody = "KEYCHAIN_FALLBACK",
                    hw_backed = false,
                    "UNSIGNED/UNENTITLED BINARY — unable to use the Secure Enclave \
                     (errSecMissingEntitlement -34018). The Secure Enclave needs the process to be \
                     code-signed and carry the SE/keychain-access entitlement (a bare CLI \
                     subprocess cannot reach it by design). FALLING BACK to a keychain-wrapped \
                     P-256 key: software-grade custody, NOT the Secure Enclave (hw_backed=false). \
                     To get real SE custody, run from a signed, entitled app bundle."
                );
                self.generate_wrapper_key_inner(false)
            },
            Err(e) => Err(e),
        }
    }

    /// Inner key generation: `use_se=true` for Secure Enclave, `false` for regular keychain.
    fn generate_wrapper_key_inner(&self, use_se: bool) -> Result<(), KeyringError> {
        use security_framework_sys::item::*;

        let _asking = crate::keychain::asking(&self.wrapper_key_tag);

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

            let mut error: core_foundation_sys::error::CFErrorRef = std::ptr::null_mut();
            let key = security_framework_sys::key::SecKeyCreateRandomKey(
                params.as_concrete_TypeRef(),
                &mut error,
            );

            if key.is_null() {
                let err_msg = if !error.is_null() {
                    let cf_error = core_foundation::error::CFError::wrap_under_create_rule(error);
                    format!(
                        "{} wrapper key generation failed: {cf_error}",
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

        tracing::info!(
            tag = %self.wrapper_key_tag,
            mode = if use_se { "Secure Enclave" } else { "Keychain" },
            "ECIES wrapper key generated"
        );

        Ok(())
    }

    /// Encrypt data using the SE public key via ECIES, and open it once before
    /// it is handed on to be written ([`crate::keychain::opened_once`]).
    fn encrypt_with_se(&self, plaintext: &[u8]) -> Result<Vec<u8>, KeyringError> {
        let sealed = self.seal_with_se(plaintext)?;
        crate::keychain::opened_once(&self.wrapper_key_tag, plaintext, sealed, |s| {
            self.decrypt_with_se(s)
        })
    }

    /// ECIES to the public half of the wrapper key.
    fn seal_with_se(&self, plaintext: &[u8]) -> Result<Vec<u8>, KeyringError> {
        use security_framework_sys::key::SecKeyCreateEncryptedData;

        let _asking = crate::keychain::asking(&self.wrapper_key_tag);
        let private_key = self.query_wrapper_private_key()?;
        let public_key = private_key
            .public_key()
            .ok_or_else(|| KeyringError::HardwareError {
                reason: "Failed to get public key from SE wrapper key".into(),
            })?;

        let plaintext_cf = CFData::from_buffer(plaintext);
        let mut error: core_foundation_sys::error::CFErrorRef = std::ptr::null_mut();

        let ciphertext = unsafe {
            SecKeyCreateEncryptedData(
                public_key.as_concrete_TypeRef(),
                Algorithm::ECIESEncryptionStandardX963SHA256AESGCM.into(),
                plaintext_cf.as_concrete_TypeRef(),
                &mut error,
            )
        };

        if ciphertext.is_null() {
            let err_msg = if !error.is_null() {
                let cf_error =
                    unsafe { core_foundation::error::CFError::wrap_under_create_rule(error) };
                format!("ECIES encryption failed: {cf_error}")
            } else {
                "ECIES encryption failed".to_string()
            };
            return Err(KeyringError::HardwareError { reason: err_msg });
        }

        let cf_data = unsafe { CFData::wrap_under_create_rule(ciphertext) };
        Ok(cf_data.to_vec())
    }

    /// Decrypt data using the SE private key via ECIES.
    fn decrypt_with_se(&self, ciphertext: &[u8]) -> Result<Vec<u8>, KeyringError> {
        use security_framework_sys::key::SecKeyCreateDecryptedData;

        let _asking = crate::keychain::asking(&self.wrapper_key_tag);
        let private_key = self.query_wrapper_private_key()?;
        let ciphertext_cf = CFData::from_buffer(ciphertext);
        let mut error: core_foundation_sys::error::CFErrorRef = std::ptr::null_mut();

        let plaintext = unsafe {
            SecKeyCreateDecryptedData(
                private_key.as_concrete_TypeRef(),
                Algorithm::ECIESEncryptionStandardX963SHA256AESGCM.into(),
                ciphertext_cf.as_concrete_TypeRef(),
                &mut error,
            )
        };

        if plaintext.is_null() {
            let err_msg = if !error.is_null() {
                let cf_error =
                    unsafe { core_foundation::error::CFError::wrap_under_create_rule(error) };
                format!("ECIES decryption failed: {cf_error}")
            } else {
                "ECIES decryption failed".to_string()
            };
            return Err(KeyringError::HardwareError { reason: err_msg });
        }

        let cf_data = unsafe { CFData::wrap_under_create_rule(plaintext) };
        Ok(cf_data.to_vec())
    }

    /// Decrypt the stored key and return an Ed25519 signing key.
    ///
    /// Uses a cache to avoid repeated SE decryption operations.
    fn get_signing_key(&self) -> Result<ed25519_dalek::SigningKey, KeyringError> {
        // Check cache first
        if let Ok(guard) = self.cached_key.read() {
            if let Some(ref key) = *guard {
                return Ok(key.clone());
            }
        }

        let seed = self.open_key_file()?;
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);

        // Update cache
        if let Ok(mut guard) = self.cached_key.write() {
            *guard = Some(signing_key.clone());
        }

        Ok(signing_key)
    }

    /// Decrypt the key file as it is now. An error changes nothing.
    fn open_key_file(&self) -> Result<crate::agent_key::Seed, KeyringError> {
        let encrypted =
            std::fs::read(self.encrypted_key_path()).map_err(|e| KeyringError::StorageFailed {
                reason: format!("Failed to read encrypted key file: {e}"),
            })?;
        let plaintext = zeroize::Zeroizing::new(self.decrypt_with_se(&encrypted)?);
        <[u8; 32]>::try_from(plaintext.as_slice())
            .map(crate::agent_key::Seed::new)
            .map_err(|_| KeyringError::InvalidKey {
                reason: format!(
                    "Decrypted key has invalid length: {} (expected 32)",
                    plaintext.len()
                ),
            })
    }

    /// Import an Ed25519 key, encrypting it with the SE wrapper key.
    pub fn import_key(&self, key_bytes: &[u8]) -> Result<(), KeyringError> {
        if key_bytes.len() != 32 {
            return Err(KeyringError::InvalidKey {
                reason: format!("Ed25519 key must be 32 bytes, got {}", key_bytes.len()),
            });
        }

        // Encrypt with SE
        let encrypted = self.encrypt_with_se(key_bytes)?;

        // Write to disk
        std::fs::create_dir_all(&self.storage_dir).map_err(|e| KeyringError::StorageFailed {
            reason: format!("Failed to create storage directory: {e}"),
        })?;

        // Written beside the earlier key and renamed over it: a failure leaves
        // the earlier one whole.
        crate::storage::durable::write(&self.encrypted_key_path(), &encrypted).map_err(|e| {
            KeyringError::StorageFailed {
                reason: format!("Failed to write encrypted key: {e}"),
            }
        })?;

        // Cache the key
        let mut seed = [0u8; 32];
        seed.copy_from_slice(key_bytes);
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
        if let Ok(mut guard) = self.cached_key.write() {
            *guard = Some(signing_key);
        }

        tracing::info!(
            alias = %self.alias,
            "Ed25519 key imported with SE ECIES encryption"
        );

        Ok(())
    }

    /// Check if an encrypted key file exists.
    pub fn key_exists(&self) -> bool {
        self.encrypted_key_path().exists()
    }

    /// Verify that the key is actually accessible (file exists AND SE can decrypt).
    ///
    /// This is a stronger check than `key_exists()` which only verifies file presence.
    /// Use this to validate stale hardware markers before refusing software fallback.
    pub fn key_accessible(&self) -> bool {
        if !self.key_exists() {
            return false;
        }

        match self.public_key() {
            Ok(_) => true,
            Err(e) => {
                tracing::warn!(
                    alias = %self.alias,
                    error = %e,
                    "SE key accessibility check: FAILED (file exists but cannot decrypt)"
                );
                false
            },
        }
    }

    /// Get the Ed25519 public key.
    pub fn public_key(&self) -> Result<Vec<u8>, KeyringError> {
        let signing_key = self.get_signing_key()?;
        Ok(signing_key.verifying_key().to_bytes().to_vec())
    }

    /// Sign data with the Ed25519 key.
    pub fn sign(&self, data: &[u8]) -> Result<Vec<u8>, KeyringError> {
        use ed25519_dalek::Signer;
        let signing_key = self.get_signing_key()?;
        let signature = signing_key.sign(data);
        Ok(signature.to_bytes().to_vec())
    }

    /// Delete the encrypted key and clear cache.
    pub fn delete_key(&self) -> Result<(), KeyringError> {
        // Clear cache
        if let Ok(mut guard) = self.cached_key.write() {
            *guard = None;
        }

        // Delete encrypted file
        let path = self.encrypted_key_path();
        if path.exists() {
            std::fs::remove_file(&path).map_err(|e| KeyringError::StorageFailed {
                reason: format!("Failed to delete encrypted key file: {e}"),
            })?;
        }

        tracing::info!(alias = %self.alias, "SE-wrapped Ed25519 key deleted");
        Ok(())
    }
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
impl crate::agent_key::SealedKeyHome for SecureEnclaveWrappedEd25519Signer {
    /// On iOS the wrapper key is made in the enclave or not at all. On macOS
    /// it may be a key of the keychain, and the keychain says which.
    fn custody(&self) -> crate::KeyCustody {
        if cfg!(target_os = "ios")
            || crate::storage::ios::in_secure_enclave(
                self.build_wrapper_key_query(),
                &self.wrapper_key_tag,
            )
        {
            crate::KeyCustody::SecureEnclave
        } else {
            crate::KeyCustody::Keychain
        }
    }

    fn holds_key(&self) -> bool {
        self.key_exists()
    }

    fn files(&self) -> Vec<std::path::PathBuf> {
        vec![self.encrypted_key_path()]
    }

    fn open(&self) -> Result<crate::agent_key::Seed, KeyringError> {
        self.open_key_file()
    }

    fn seal(&self, seed: &crate::agent_key::Seed) -> Result<(), KeyringError> {
        self.import_key(&seed[..])
    }

    fn remove(&self) -> Result<(), KeyringError> {
        self.delete_key()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ios_signer_algorithm() {
        #[cfg(any(target_os = "ios", target_os = "macos"))]
        {
            let signer = SecureEnclaveSigner::new("test_key").expect("SE should be available");
            assert_eq!(signer.algorithm(), ClassicalAlgorithm::EcdsaP256);
            assert_eq!(signer.hardware_type(), HardwareType::IosSecureEnclave);
            assert_eq!(signer.current_alias(), "test_key");
        }
    }

    #[cfg(any(target_os = "ios", target_os = "macos"))]
    #[test]
    #[ignore = "Requires keychain entitlements (run from signed app or with codesign)"]
    fn test_se_wrapped_ed25519_roundtrip() {
        let dir = std::env::temp_dir().join("ciris_test_se_wrapped");
        let _ = std::fs::create_dir_all(&dir);

        let signer = SecureEnclaveWrappedEd25519Signer::new("test_se_ed25519", dir.clone())
            .expect("SE wrapper should initialize");

        // Import a test key
        let seed: [u8; 32] = [0x42; 32];
        signer.import_key(&seed).expect("import should succeed");

        // Verify key exists
        assert!(signer.key_exists());

        // Get public key
        let pubkey = signer.public_key().expect("public_key should succeed");
        assert_eq!(pubkey.len(), 32);

        // Sign and verify
        let data = b"test data for SE-wrapped Ed25519";
        let sig = signer.sign(data).expect("sign should succeed");
        assert_eq!(sig.len(), 64);

        // Verify signature
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        let vk = VerifyingKey::from_bytes(&pubkey.try_into().unwrap()).unwrap();
        let dalek_sig = Signature::from_slice(&sig).unwrap();
        assert!(vk.verify(data, &dalek_sig).is_ok());

        // Clear cache and sign again (forces SE decryption)
        if let Ok(mut guard) = signer.cached_key.write() {
            *guard = None;
        }
        let sig2 = signer
            .sign(data)
            .expect("sign after cache clear should succeed");
        assert_eq!(sig, sig2);

        // Cleanup
        signer.delete_key().expect("delete should succeed");
        assert!(!signer.key_exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The signing key of a home made before homes had their own names is
    /// still that home's key, and a new home gets its own (CIRISVerify#411).
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "Uses the login keychain of a real Mac"]
    fn mac_keychain_an_existing_signing_key_is_kept() {
        let alias = crate::keychain::mac_tests::alias();
        let made = crate::keychain::mac_tests::Made::default();
        let shared = format!("{alias}_ed25519_wrapper");
        let root = tempfile::tempdir().unwrap();
        let home = |name: &str| root.path().join(name);
        let open = |dir| {
            let signer = SecureEnclaveWrappedEd25519Signer::new(alias.clone(), dir).unwrap();
            made.note(&signer.wrapper_key_tag);
            signer
        };

        // What the version before this one left: the shared name, no id file.
        let before = SecureEnclaveWrappedEd25519Signer {
            wrapper_key_tag: shared.clone(),
            storage_dir: home("old"),
            alias: alias.clone(),
            cached_key: std::sync::RwLock::new(None),
            name_unknown: None,
        };
        made.note(&shared);
        {
            let _creation = crate::keychain::creation();
            before.generate_wrapper_key().unwrap();
        }
        before.import_key(&[0x42; 32]).unwrap();

        let old = open(home("old"));
        assert_eq!(old.wrapper_key_tag, shared);
        assert_eq!(old.public_key().unwrap(), before.public_key().unwrap());

        let new = open(home("new"));
        assert_ne!(new.wrapper_key_tag, shared);
        assert!(!new.key_exists());
        new.import_key(&[0x43; 32]).unwrap();
        assert_eq!(
            open(home("new")).public_key().unwrap(),
            new.public_key().unwrap()
        );
        assert_eq!(
            open(home("old")).public_key().unwrap(),
            before.public_key().unwrap()
        );
    }
}
