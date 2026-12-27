//! A signer over an entry of the `keyring` crate.
//!
//! The `keyring` crate reaches an operating system's key store (the macOS
//! Keychain, the Windows Credential Manager, the Linux Secret Service) only
//! where one of its platform features is enabled. This crate enables none of
//! them, so on every target the entry is `keyring`'s in-memory store: the
//! key is held by the one [`KeyringStorageSigner`] that stored it, another
//! signer of the same service and alias does not find it, and it is gone
//! when that signer is dropped. No operating-system key store is reached and
//! no D-Bus connection is opened.
//!
//! The platform factory returns no signer of this kind. A key that outlasts
//! its process is held by the file-backed and hardware-backed signers and by
//! the `SecureBlobStorage` tiers.

#[cfg(feature = "keyring-storage")]
use keyring::Entry;

use async_trait::async_trait;

use crate::error::KeyringError;
use crate::signer::{HardwareSigner, KeyGenConfig};
use crate::types::{ClassicalAlgorithm, HardwareType, PlatformAttestation, StorageDescriptor};

/// A P-256 signer whose key is held in an entry of the `keyring` crate and
/// signed with in software.
///
/// # Where the key is
///
/// In memory. This crate enables none of the `keyring` crate's platform
/// stores, so the entry is that crate's in-memory store on every target:
/// the key is held by this signer alone, another signer of the same service
/// and alias does not find it, and it does not outlast this signer.
/// [`HardwareSigner::storage_descriptor`] reports
/// [`StorageDescriptor::InMemory`], and the signer is `SoftwareOnly`.
#[cfg(feature = "keyring-storage")]
pub struct KeyringStorageSigner {
    /// The `keyring` entry that holds the key (in memory)
    entry: Entry,
    /// Key identifier/alias
    alias: String,
    /// Cached signing key (loaded from the entry)
    signing_key: Option<p256::ecdsa::SigningKey>,
}

#[cfg(feature = "keyring-storage")]
impl KeyringStorageSigner {
    /// Create a signer over the `keyring` entry of `service` and `alias`
    /// (an in-memory entry of its own: see the type).
    ///
    /// # Arguments
    ///
    /// * `service` - Service name for the keyring entry (e.g., "ciris-verify")
    /// * `alias` - Key alias/username for the keyring entry
    ///
    /// # Errors
    ///
    /// Returns error if keyring initialization fails.
    pub fn new(service: &str, alias: impl Into<String>) -> Result<Self, KeyringError> {
        let alias = alias.into();

        let entry =
            Entry::new(service, &alias).map_err(|e| KeyringError::InitializationFailed {
                reason: format!("Keyring init failed: {e}"),
            })?;

        Ok(Self {
            entry,
            alias,
            signing_key: None,
        })
    }

    /// Load the key this signer's entry holds.
    pub fn load_key(&mut self) -> Result<(), KeyringError> {
        let key_bytes = self.entry.get_secret().map_err(|e| match e {
            keyring::Error::NoEntry => KeyringError::KeyNotFound {
                alias: self.alias.clone(),
            },
            _ => KeyringError::OperationFailed {
                reason: format!("Failed to get key: {e}"),
            },
        })?;

        let signing_key = p256::ecdsa::SigningKey::from_slice(&key_bytes[..]).map_err(|e| {
            KeyringError::InvalidKey {
                reason: format!("Failed to parse key: {e}"),
            }
        })?;

        self.signing_key = Some(signing_key);
        Ok(())
    }

    /// Store a key in this signer's entry.
    pub fn store_key(&self, key_bytes: &[u8]) -> Result<(), KeyringError> {
        self.entry
            .set_secret(key_bytes)
            .map_err(|e| KeyringError::StorageFailed {
                reason: format!("Failed to store key: {e}"),
            })?;
        Ok(())
    }

    /// Generate a new key and store it in this signer's entry.
    pub fn generate_and_store(&mut self) -> Result<(), KeyringError> {
        let signing_key = crate::mint_p256_signing_key()?;
        let key_bytes = signing_key.to_bytes();

        self.store_key(&key_bytes)?;
        self.signing_key = Some(signing_key);

        Ok(())
    }

    /// Delete the key from this signer's entry.
    pub fn delete_stored_key(&self) -> Result<(), KeyringError> {
        self.entry
            .delete_credential()
            .map_err(|e| KeyringError::OperationFailed {
                reason: format!("Failed to delete key: {e}"),
            })?;
        Ok(())
    }
}

#[cfg(feature = "keyring-storage")]
#[async_trait]
impl HardwareSigner for KeyringStorageSigner {
    fn algorithm(&self) -> ClassicalAlgorithm {
        ClassicalAlgorithm::EcdsaP256
    }

    fn hardware_type(&self) -> HardwareType {
        // The key is held in memory and signing is in software.
        HardwareType::SoftwareOnly
    }

    async fn public_key(&self) -> Result<Vec<u8>, KeyringError> {
        let signing_key = self
            .signing_key
            .as_ref()
            .ok_or_else(|| KeyringError::KeyNotFound {
                alias: self.alias.clone(),
            })?;

        let verifying_key = signing_key.verifying_key();
        let encoded = verifying_key.to_sec1_point(false);
        Ok(encoded.as_bytes().to_vec())
    }

    async fn sign(&self, data: &[u8]) -> Result<Vec<u8>, KeyringError> {
        use p256::ecdsa::{signature::Signer, Signature};

        let signing_key = self
            .signing_key
            .as_ref()
            .ok_or_else(|| KeyringError::KeyNotFound {
                alias: self.alias.clone(),
            })?;

        let signature: Signature = signing_key.sign(data);
        Ok(signature.to_bytes().to_vec())
    }

    async fn attestation(&self) -> Result<PlatformAttestation, KeyringError> {
        // Software-only: the key is in memory (the `keyring` crate's
        // in-memory entry), so the attestation says so.
        Ok(PlatformAttestation::Software(
            crate::types::SoftwareAttestation {
                key_derivation: "random".into(),
                storage: "memory".into(),
                security_warning: "SOFTWARE_ONLY: the key is held in memory and signing is \
                                   software-based. Limited to UNLICENSED_COMMUNITY tier."
                    .into(),
            },
        ))
    }

    async fn generate_key(&self, _config: &KeyGenConfig) -> Result<(), KeyringError> {
        // Use generate_and_store instead (needs &mut self)
        Err(KeyringError::OperationFailed {
            reason: "Use generate_and_store() for KeyringStorageSigner".into(),
        })
    }

    async fn key_exists(&self, _alias: &str) -> Result<bool, KeyringError> {
        match self.entry.get_secret() {
            Ok(_) => Ok(true),
            Err(keyring::Error::NoEntry) => Ok(false),
            Err(e) => Err(KeyringError::OperationFailed {
                reason: format!("Failed to check key: {e}"),
            }),
        }
    }

    async fn delete_key(&self, _alias: &str) -> Result<(), KeyringError> {
        self.delete_stored_key()
    }

    fn current_alias(&self) -> &str {
        &self.alias
    }

    fn storage_descriptor(&self) -> StorageDescriptor {
        // The entry is the `keyring` crate's in-memory store on every target
        // (this crate enables none of its platform stores), so the key is
        // held by this signer alone and reaches no operating-system key
        // store.
        StorageDescriptor::InMemory
    }
}

/// Create a [`KeyringStorageSigner`] over the `keyring` entry of `service`
/// and `alias`. Its key is held in memory by that signer alone and signing is
/// in software: no operating-system key store is reached (see the type).
#[cfg(feature = "keyring-storage")]
pub fn create_keyring_signer(
    service: &str,
    alias: &str,
) -> Result<KeyringStorageSigner, KeyringError> {
    KeyringStorageSigner::new(service, alias)
}

#[cfg(not(feature = "keyring-storage"))]
pub fn create_keyring_signer(_service: &str, _alias: &str) -> Result<(), KeyringError> {
    Err(KeyringError::NoPlatformSupport)
}

#[cfg(all(test, feature = "keyring-storage"))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_keyring_signer_creation() {
        let signer = KeyringStorageSigner::new("ciris-test", "test-key").unwrap();
        assert_eq!(signer.algorithm(), ClassicalAlgorithm::EcdsaP256);
        assert_eq!(signer.hardware_type(), HardwareType::SoftwareOnly);
    }

    /// The key is held by the signer that stored it and by nothing else: a
    /// second signer of the same service and alias finds none, and the
    /// descriptor and the attestation say the key is in memory.
    #[tokio::test]
    async fn the_key_is_held_in_memory_by_the_one_signer() {
        let mut first = KeyringStorageSigner::new("ciris-test", "held-in-memory").unwrap();
        first.generate_and_store().unwrap();
        assert!(first.key_exists("held-in-memory").await.unwrap());
        assert_eq!(first.storage_descriptor(), StorageDescriptor::InMemory);
        match first.attestation().await.unwrap() {
            PlatformAttestation::Software(a) => assert_eq!(a.storage, "memory"),
            other => panic!("expected a software attestation, got {other:?}"),
        }

        let mut second = KeyringStorageSigner::new("ciris-test", "held-in-memory").unwrap();
        assert!(!second.key_exists("held-in-memory").await.unwrap());
        assert!(matches!(
            second.load_key(),
            Err(KeyringError::KeyNotFound { .. })
        ));
    }
}
