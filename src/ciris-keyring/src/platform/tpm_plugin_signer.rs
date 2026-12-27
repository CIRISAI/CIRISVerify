//! `HardwareSigner` over the runtime-loaded TPM plugin.
//!
//! The keyring's TPM signer: an ECDSA
//! P-256 signing key held inside the TPM, driven through the `ciris-tpm-plugin`
//! C ABI ([`crate::tpm_plugin`]) instead of link-bound `tss-esapi`. So the
//! native TPM *signing* path works on every target that can load the plugin
//! (incl. the wheel + musl), carrying no `tss-esapi` in the keyring link graph.
//!
//! ## Persistence
//!
//! The plugin's `signer_create` returns an opaque, **TPM-wrapped** key blob
//! (`TPM2B_PRIVATE`/`PUBLIC`): the private half is wrapped by this TPM and no
//! other TPM can load it. The key carries no authorization value, so a process
//! on this machine that can use the TPM and read the file can load it too. We
//! persist it at `{alias}.tpmplugin_signer`, created readable by its owner
//! alone.
//!
//! ## Re-open discipline (CIRISVerify#134)
//!
//! If the blob file exists but the plugin can't load it (no TPM, or a *different*
//! TPM), [`PluginTpmSigner::open`] returns an error — it never silently mints a
//! fresh key, which would orphan the identity it was supposed to re-open.
//!
//! ## Attestation
//!
//! `attestation_with_nonce` produces a real PCR 0-7 quote bound to the caller's
//! nonce plus the EK certificate, via the plugin's ABI-v3 quote path (#141 stage
//! C) under a lazily-provisioned restricted attestation key. If the plugin/TPM
//! can't quote it degrades to a no-quote [`HardwareType::TpmFirmware`]
//! attestation — honest, never an over-claimed quote and never a *software*
//! attestation.

#![cfg(feature = "tpm-plugin")]

use std::path::PathBuf;
use std::sync::Mutex;

use async_trait::async_trait;

use crate::error::KeyringError;
use crate::signer::{HardwareSigner, KeyGenConfig};
use crate::tpm_plugin::TpmPlugin;
use crate::types::{
    ClassicalAlgorithm, HardwareType, PlatformAttestation, StorageDescriptor, TpmAttestation,
};

/// An ECDSA P-256 signer whose key lives in the TPM, reached via the plugin.
pub struct PluginTpmSigner {
    alias: String,
    blob_path: PathBuf,
    /// Where the restricted attestation-key blob lives (provisioned lazily on the
    /// first attestation-with-quote).
    ak_blob_path: PathBuf,
    plugin: TpmPlugin,
    /// The TPM-wrapped key blob (private half sealed to this TPM).
    key_blob: Vec<u8>,
    /// SEC1-uncompressed public key (`0x04 ‖ X ‖ Y`), cached at open.
    public_key: Vec<u8>,
    /// Serializes TPM access (the device is single-threaded; the plugin ops are
    /// blocking). Held only across a single op.
    lock: Mutex<()>,
}

impl PluginTpmSigner {
    /// Whether a TPM signing key was minted for `alias` under `storage_dir`.
    /// Reads the directory only: no plugin and no TPM is asked.
    #[must_use]
    pub fn key_exists(alias: &str, storage_dir: &std::path::Path) -> bool {
        storage_dir
            .join(format!("{alias}.tpmplugin_signer"))
            .exists()
    }

    /// Open (or, on first use, create) the plugin-backed TPM signing key for
    /// `alias` under `storage_dir`.
    ///
    /// # Errors
    /// [`KeyringError::NotSupported`] if no plugin / TPM / signer ABI is present
    /// (the factory falls back); [`KeyringError::HardwareError`] if a present
    /// blob cannot be loaded (wrong TPM — **never** re-minted) or a TPM op fails;
    /// [`KeyringError::StorageFailed`] on I/O.
    pub fn open(
        alias: impl Into<String>,
        storage_dir: impl Into<PathBuf>,
    ) -> Result<Self, KeyringError> {
        let alias = alias.into();
        let storage_dir = storage_dir.into();

        let plugin = TpmPlugin::load()?;
        if !plugin.available() {
            return Err(KeyringError::NotSupported {
                operation: "ciris-tpm-plugin reports no usable TPM device".to_string(),
            });
        }
        if !plugin.signer_supported() {
            return Err(KeyringError::NotSupported {
                operation: "ciris-tpm-plugin has no signer path (ABI v1)".to_string(),
            });
        }

        std::fs::create_dir_all(&storage_dir).map_err(|e| KeyringError::StorageFailed {
            reason: format!("create storage dir: {e}"),
        })?;
        let blob_path = storage_dir.join(format!("{alias}.tpmplugin_signer"));
        let ak_blob_path = storage_dir.join(format!("{alias}.tpmplugin_ak"));

        let key_blob = if blob_path.exists() {
            std::fs::read(&blob_path).map_err(|e| KeyringError::StorageFailed {
                reason: format!("read signer blob: {e}"),
            })?
        } else {
            // Of several callers that find no blob, one stores its key and the
            // others open that one: a signing key is minted once.
            let blob = plugin.signer_create()?;
            match crate::storage::durable::create_private(&blob_path, &blob) {
                Ok(crate::storage::durable::Created::New) => blob,
                Ok(crate::storage::durable::Created::Existing) => std::fs::read(&blob_path)
                    .map_err(|e| KeyringError::StorageFailed {
                        reason: format!("read signer blob: {e}"),
                    })?,
                Err(e) => {
                    return Err(KeyringError::StorageFailed {
                        reason: format!("write {}: {e}", blob_path.display()),
                    })
                },
            }
        };

        // Resolve the public key now — this also proves the blob loads on THIS
        // TPM. A present-but-unloadable blob errors here (wrong TPM), never a
        // silent re-mint (#134).
        let public_key = plugin.signer_public(&key_blob)?;

        Ok(Self {
            alias,
            blob_path,
            ak_blob_path,
            plugin,
            key_blob,
            public_key,
            lock: Mutex::new(()),
        })
    }

    /// Load-or-create the restricted attestation key blob (re-open discipline:
    /// a present-but-unloadable AK is re-minted — unlike the signing key, the AK
    /// carries no identity, only attests current PCRs, so a fresh one is safe).
    fn ensure_ak_blob(&self) -> Result<Vec<u8>, KeyringError> {
        if self.ak_blob_path.exists() {
            if let Ok(blob) = std::fs::read(&self.ak_blob_path) {
                // Validate it loads on this TPM; if not, fall through to re-create.
                if self.plugin.quote(&blob, &[0u8; 16]).is_ok() {
                    return Ok(blob);
                }
            }
        }
        let blob = self.plugin.ak_create()?;
        write_atomic(&self.ak_blob_path, &blob)?;
        Ok(blob)
    }

    /// Build a full TPM attestation with a PCR quote bound to `nonce`, falling
    /// back to a no-quote TPM attestation if the quote path is unavailable.
    fn attest(&self, nonce: Option<&[u8]>) -> PlatformAttestation {
        use rand_core::{OsRng, RngCore};

        if self.plugin.quote_supported() {
            let mut random = [0u8; 32];
            let nonce: &[u8] = match nonce {
                Some(n) => n,
                None => {
                    OsRng.fill_bytes(&mut random);
                    &random
                },
            };
            // Serialize TPM access across AK provisioning + quote + EK read.
            let _guard = self.lock.lock();
            if let Ok(ak_blob) = self.ensure_ak_blob() {
                if let Ok(q) = self.plugin.quote(&ak_blob, nonce) {
                    let ek_cert = self.plugin.ek_certificate().ok();
                    return PlatformAttestation::Tpm(TpmAttestation {
                        tpm_version: "2.0".to_string(),
                        manufacturer: "unknown".to_string(),
                        discrete: false,
                        quote: Some(crate::types::TpmQuoteData {
                            quoted: q.quoted,
                            signature: q.signature,
                            pcr_selection: q.pcr_selection,
                            qualifying_data: nonce.to_vec(),
                            pcr_values: None,
                            timestamp: std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_secs())
                                .unwrap_or(0),
                        }),
                        ek_cert,
                        ak_public_key: Some(q.ak_public_key),
                    });
                }
            }
        }
        // No quote path / quote failed → honest no-quote TPM attestation.
        PlatformAttestation::Tpm(TpmAttestation {
            tpm_version: "2.0".to_string(),
            manufacturer: "unknown".to_string(),
            discrete: false,
            quote: None,
            ek_cert: None,
            ak_public_key: None,
        })
    }
}

/// Write `data` to `path` through a temporary file named after it, readable
/// by its owner alone on Unix from the first byte.
fn write_atomic(path: &std::path::Path, data: &[u8]) -> Result<(), KeyringError> {
    crate::storage::durable::write_private(path, data).map_err(|e| KeyringError::StorageFailed {
        reason: format!("write {}: {e}", path.display()),
    })
}

#[async_trait]
impl HardwareSigner for PluginTpmSigner {
    fn algorithm(&self) -> ClassicalAlgorithm {
        ClassicalAlgorithm::EcdsaP256
    }

    fn hardware_type(&self) -> HardwareType {
        // Conservative: the plugin doesn't probe discrete-vs-firmware (that needs
        // TPM properties, a stage-C concern), so report the lower-claim fTPM.
        HardwareType::TpmFirmware
    }

    async fn public_key(&self) -> Result<Vec<u8>, KeyringError> {
        Ok(self.public_key.clone())
    }

    async fn sign(&self, data: &[u8]) -> Result<Vec<u8>, KeyringError> {
        let _guard = self.lock.lock().map_err(|_| KeyringError::HardwareError {
            reason: "TPM plugin lock poisoned".into(),
        })?;
        self.plugin.signer_sign(&self.key_blob, data)
    }

    async fn attestation(&self) -> Result<PlatformAttestation, KeyringError> {
        Ok(self.attest(None))
    }

    async fn attestation_with_nonce(
        &self,
        nonce: Option<&[u8]>,
    ) -> Result<PlatformAttestation, KeyringError> {
        // Stage C: a real PCR 0-7 quote bound to `nonce` + the EK cert, via the
        // plugin's ABI-v3 quote path. Degrades to a no-quote TPM attestation if
        // the plugin/TPM can't quote (honest, never a software attestation).
        Ok(self.attest(nonce))
    }

    async fn generate_key(&self, _config: &KeyGenConfig) -> Result<(), KeyringError> {
        // The signing key is provisioned at `open`; this is idempotent (mirrors
        // the link-time TpmSigner's lenient ensure-key behavior).
        Ok(())
    }

    async fn key_exists(&self, _alias: &str) -> Result<bool, KeyringError> {
        Ok(self.blob_path.exists())
    }

    async fn delete_key(&self, _alias: &str) -> Result<(), KeyringError> {
        if self.blob_path.exists() {
            std::fs::remove_file(&self.blob_path).map_err(|e| KeyringError::StorageFailed {
                reason: format!("delete signer blob: {e}"),
            })?;
        }
        Ok(())
    }

    fn current_alias(&self) -> &str {
        &self.alias
    }

    fn storage_descriptor(&self) -> StorageDescriptor {
        // The private half is TPM-wrapped, but unlike the link-time TpmSigner
        // (in-TPM handle, no file) we DO persist a wrapped envelope on disk —
        // point the descriptor at it.
        StorageDescriptor::Hardware {
            hardware_type: self.hardware_type(),
            blob_path: Some(self.blob_path.clone()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_degrades_to_not_supported_without_plugin() {
        // No loadable plugin → open() returns NotSupported so the factory falls
        // back (never panics, never mints an unsealed key). Deterministic: the
        // bare plugin name won't resolve a usable TPM signer in the test env.
        let dir = std::env::temp_dir().join(format!("ciris-plugsigner-{}", std::process::id()));
        // load_from a path that can't exist proves the contract without mutating
        // the process-global env.
        let err = TpmPlugin::load_from("/nonexistent/libciris_tpm_plugin.so").err();
        assert!(
            matches!(err, Some(KeyringError::NotSupported { .. })),
            "missing plugin must be NotSupported, got {err:?}"
        );
        let _ = dir;
    }

    // The create/sign round-trip needs a real TPM + the `real` plugin, validated
    // on hardware via the `signer_roundtrip_verifies_on_real_tpm` integration
    // test (#141 stage A). CI loads the stub + has no TPM.
}
