//! Plugin-backed TPM secure blob storage — the keyring's TPM storage tier.
//!
//! At-rest design: a random 32-byte **master** sealed *once*, then per-blob
//! AES-256-GCM under `HKDF("CIRIS-TPM-blob-v2", master)` keyed by `key_id`. The
//! master is sealed/unsealed through the runtime-`dlopen`ed `ciris-tpm-plugin`
//! dylib ([`crate::tpm_plugin`]), so the keyring links no `tss-esapi` and this
//! TPM-backed custody path works **on the wheel cdylib and musl targets**.
//!
//! The master's seal file is `{alias}.tpmplugin_seal`, sealed in the plugin's
//! own format under its SRK.
//!
//! ## Re-open discipline (CIRISVerify#134)
//!
//! If the seal file exists but the plugin can't unseal it (no TPM, or a
//! *different* TPM), [`PluginTpmSecureBlobStorage::new`] returns an error — it
//! never silently mints a fresh master, which would orphan every sealed seed.
//! The factory then degrades to software storage, where a subsequent `load`
//! fails loudly rather than returning attacker-or-empty data.
//!
//! `is_hardware_backed()` is `true` only because this type is *only ever
//! constructed* when the plugin reported a usable TPM and the master is held by
//! a real sealing object — the honest-reporting contract the sealed federation
//! signers (`SealedEd25519Signer` / `SealedMlDsa65Signer`) rely on for their
//! `boundary_degraded` tier.

#![cfg(feature = "tpm-plugin")]

use std::path::PathBuf;

use crate::error::KeyringError;
use crate::storage::SecureBlobStorage;
use crate::tpm_plugin::TpmPlugin;
use zeroize::Zeroizing;

const MASTER_SECRET_SIZE: usize = 32;
/// The HKDF salt of a blob's key. Every blob on disk was sealed under this one.
const BLOB_KEY_SALT: &[u8] = b"CIRIS-TPM-blob-v2";

/// TPM-sealed blob storage backed by the runtime-loaded `ciris-tpm-plugin`.
pub struct PluginTpmSecureBlobStorage {
    alias: String,
    storage_dir: PathBuf,
    master: Zeroizing<[u8; MASTER_SECRET_SIZE]>,
    /// Prior-install key material superseded at genesis (CIRISVerify#292
    /// ask 4). Always empty: this storage archives nothing.
    superseded: Vec<super::SupersededLegacyKey>,
}

impl PluginTpmSecureBlobStorage {
    /// Open (or genesis) plugin-backed TPM storage for `alias` under
    /// `storage_dir`.
    ///
    /// Loads the plugin, requires a usable TPM, then either unseals the existing
    /// master (`{alias}.tpmplugin_seal`) or — on first use — draws a fresh master
    /// and seals it. Holds the master in memory for the storage lifetime, exactly
    /// as the link-time backend holds `MasterState::TpmSealed`.
    ///
    /// # Errors
    /// [`KeyringError::NotSupported`] if the plugin is absent / reports no TPM
    /// (the factory falls back to software); [`KeyringError::HardwareError`] if a
    /// present seal file cannot be unsealed (wrong TPM — **never** re-minted);
    /// [`KeyringError::StorageFailed`] on I/O.
    pub fn new(
        alias: impl Into<String>,
        storage_dir: impl Into<PathBuf>,
    ) -> Result<Self, KeyringError> {
        Self::new_with_plugin(alias, storage_dir, TpmPlugin::load()?)
    }

    /// [`Self::new`] over an already-loaded plugin (the testable core; lets a
    /// test inject a plugin loaded from a known path without touching the env).
    ///
    /// # Errors
    /// As [`Self::new`].
    pub fn new_with_plugin(
        alias: impl Into<String>,
        storage_dir: impl Into<PathBuf>,
        plugin: TpmPlugin,
    ) -> Result<Self, KeyringError> {
        let alias = alias.into();
        let storage_dir = storage_dir.into();

        if !plugin.available() {
            return Err(KeyringError::NotSupported {
                operation: "ciris-tpm-plugin reports no usable TPM device".to_string(),
            });
        }

        std::fs::create_dir_all(&storage_dir).map_err(|e| KeyringError::StorageFailed {
            reason: format!("create storage dir: {e}"),
        })?;

        let seal_path = super::tpm_seal_file(&storage_dir, &alias);
        let superseded: Vec<super::SupersededLegacyKey> = Vec::new();
        // The master the seal file holds.
        let open_sealed = || -> Result<Zeroizing<[u8; MASTER_SECRET_SIZE]>, KeyringError> {
            let sealed = std::fs::read(&seal_path).map_err(|e| KeyringError::StorageFailed {
                reason: format!("read seal file: {e}"),
            })?;
            // Wrong-TPM / tamper → unseal Errs; we propagate, never re-mint (#134).
            let unsealed = Zeroizing::new(plugin.unseal(&sealed)?);
            <[u8; MASTER_SECRET_SIZE]>::try_from(unsealed.as_slice())
                .map(Zeroizing::new)
                .map_err(|_| KeyringError::HardwareError {
                    reason: format!(
                        "unsealed master has {} bytes, expected {MASTER_SECRET_SIZE}",
                        unsealed.len()
                    ),
                })
        };
        let master = if seal_path.exists() {
            open_sealed()?
        } else {
            // Genesis: mint a FRESH TPM master. Of several callers that find
            // no seal file, one stores its master and the others unseal that
            // one: a blob sealed under a master no file holds would be lost.
            let mut m = Zeroizing::new([0u8; MASTER_SECRET_SIZE]);
            crate::mint_key_material(m.as_mut(), "a TPM blob master secret")?;
            let sealed = plugin.seal(m.as_ref())?;
            let created = super::durable::create_private(&seal_path, &sealed).map_err(|e| {
                KeyringError::StorageFailed {
                    reason: format!("write {}: {e}", seal_path.display()),
                }
            })?;
            if created == super::durable::Created::Existing {
                m = open_sealed()?;
            }

            // No supersession here (CIRISVerify#311). This path runs only for
            // an alias with nothing on disk — `create_platform_storage` reopens
            // the tier an existing key lives in — so there is no prior key to
            // replace, and minting a master is not storing a key: archiving
            // lower-tier material at this point is exactly what stranded keys.
            m
        };

        Ok(Self {
            alias,
            storage_dir,
            master,
            superseded,
        })
    }

    /// Prior-install key material this storage superseded at genesis
    /// (CIRISVerify#292 ask 4). Always empty: this storage archives nothing.
    ///
    /// A host that maintains a key registry SHOULD check any paths listed here
    /// against it: an archived artifact may be a **registered** federation key,
    /// and the keyring has no way to know.
    #[must_use]
    pub fn superseded_legacy_keys(&self) -> &[super::SupersededLegacyKey] {
        &self.superseded
    }

    fn blob_path(&self, key_id: &str) -> PathBuf {
        super::tpm_blob_file(&self.storage_dir, &self.alias, key_id)
    }

    fn derive_aes_key(&self, key_id: &str) -> Zeroizing<[u8; 32]> {
        super::blob_key(BLOB_KEY_SALT, &self.master, key_id)
    }
}

/// Write `data` to `path` through a temporary file named after it, readable
/// by its owner alone on Unix from the first byte.
fn write_atomic(path: &std::path::Path, data: &[u8]) -> Result<(), KeyringError> {
    super::durable::write_private(path, data).map_err(|e| KeyringError::StorageFailed {
        reason: format!("write {}: {e}", path.display()),
    })
}

impl SecureBlobStorage for PluginTpmSecureBlobStorage {
    fn store(&self, key_id: &str, data: &[u8]) -> Result<(), KeyringError> {
        let encrypted = super::seal_blob(&self.derive_aes_key(key_id), data)?;
        write_atomic(&self.blob_path(key_id), &encrypted)
    }

    fn load(&self, key_id: &str) -> Result<Vec<u8>, KeyringError> {
        let path = self.blob_path(key_id);
        // Absence is KeyNotFound, per the trait contract. Reporting it as
        // StorageFailed meant open_or_create could never mint under this
        // backend, so a fresh home could not boot (CIRISVerify#288).
        let encrypted = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(KeyringError::KeyNotFound {
                    alias: key_id.to_string(),
                })
            },
            Err(e) => {
                return Err(KeyringError::StorageFailed {
                    reason: format!("read blob {key_id}: {e}"),
                })
            },
        };
        super::open_blob(&self.derive_aes_key(key_id), &encrypted)
    }

    fn exists(&self, key_id: &str) -> bool {
        self.blob_path(key_id).exists()
    }

    fn delete(&self, key_id: &str) -> Result<(), KeyringError> {
        let path = self.blob_path(key_id);
        if path.exists() {
            std::fs::remove_file(&path).map_err(|e| KeyringError::StorageFailed {
                reason: format!("delete blob {key_id}: {e}"),
            })?;
        }
        Ok(())
    }

    fn list_keys(&self) -> Result<Vec<String>, KeyringError> {
        let mut keys = Vec::new();
        let prefix = format!("{}.", self.alias);
        let suffix = ".tpmp_blob";
        let entries =
            std::fs::read_dir(&self.storage_dir).map_err(|e| KeyringError::StorageFailed {
                reason: format!("read storage dir: {e}"),
            })?;
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if let Some(stripped) = name.strip_prefix(&prefix) {
                    if let Some(id) = stripped.strip_suffix(suffix) {
                        keys.push(id.to_string());
                    }
                }
            }
        }
        Ok(keys)
    }

    fn is_hardware_backed(&self) -> bool {
        // Only ever constructed when the plugin reported a usable TPM and the
        // master is held by a real sealing object — honest by construction.
        true
    }

    /// This tier's sealing, written durably (FSD-009 §5.2). The seal file is
    /// flushed first: a durable blob is unreadable without it.
    fn store_durable(&self, key_id: &str, data: &[u8]) -> Result<(), KeyringError> {
        use crate::storage::{durable, durable_write_failed};
        let seal_path = super::tpm_seal_file(&self.storage_dir, &self.alias);
        durable::flush_existing(&seal_path)
            .map_err(|e| durable_write_failed("the seal file", &e))?;
        let encrypted = super::seal_blob(&self.derive_aes_key(key_id), data)?;
        durable::write(&self.blob_path(key_id), &encrypted)
            .map_err(|e| durable_write_failed(key_id, &e))
    }

    fn check_durable(&self) -> Result<(), KeyringError> {
        crate::storage::durable::probe(&self.storage_dir)
            .map_err(|e| crate::storage::not_durable(&self.storage_dir, &e))
    }

    fn diagnostics(&self) -> String {
        format!(
            "PluginTpmSecureBlobStorage:\n\
             - Alias: {}\n\
             - Storage dir: {:?}\n\
             - Backend: ciris-tpm-plugin (dlopen)\n\
             - Hardware backed: true",
            self.alias, self.storage_dir
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A blob of an earlier release opens under the master its seal file holds:
    /// made with Python's `cryptography`, and not by this code.
    #[test]
    fn a_blob_on_disk_opens_as_it_did() {
        let blob = hex::decode(
            "2424242424242424242424247e1d84a043d9e260976d8ae9aca70db4434f\
             3cc0b63620e5777b964ca71484bf1777860e15c08b85827e43d7f4fb3e2c",
        )
        .unwrap();
        let master: [u8; 32] = std::array::from_fn(|i| i as u8);
        let key = super::super::blob_key(BLOB_KEY_SALT, &master, "ed25519.seed");
        assert_eq!(super::super::open_blob(&key, &blob).unwrap(), [7u8; 32]);
    }

    #[test]
    fn new_degrades_to_not_supported_without_plugin() {
        // No loadable plugin → new() must return NotSupported so the factory
        // falls back to software (never panics, never mints an unsealed master).
        // Uses load_from (no global env mutation) → can't race parallel tests.
        let dir = std::env::temp_dir().join(format!("ciris-plugstore-{}", std::process::id()));
        let plugin_err = TpmPlugin::load_from("/nonexistent/libciris_tpm_plugin.so").err();
        // The plugin itself is NotSupported when the dylib is absent — and so the
        // storage factory would fall back. Assert that contract directly.
        assert!(
            matches!(plugin_err, Some(KeyringError::NotSupported { .. })),
            "missing plugin must be NotSupported, got {plugin_err:?}"
        );
        let _ = dir;
    }

    /// The seal, blob and signer files are created readable by their owner
    /// alone, and a write leaves no temporary file behind.
    #[cfg(unix)]
    #[test]
    fn a_written_file_is_private() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.tpmplugin_seal");
        write_atomic(&path, b"sealed").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        write_atomic(&path, b"sealed again").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"sealed again");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    /// The storage over a fixed master, bypassing the plugin. Genesis (sealing
    /// the master) needs a live TPM; everything AFTER genesis - blob layout,
    /// AEAD, and the error contract - does not, and was untested in CI until
    /// CIRISVerify#288 showed the error contract was wrong.
    fn storage_with_fixed_master(dir: &std::path::Path) -> PluginTpmSecureBlobStorage {
        PluginTpmSecureBlobStorage {
            alias: "contract".to_string(),
            storage_dir: dir.to_path_buf(),
            master: [7u8; MASTER_SECRET_SIZE].into(),
            superseded: Vec::new(),
        }
    }

    #[test]
    fn absent_blob_is_key_not_found_so_open_or_create_can_mint() {
        let dir = tempfile::TempDir::new().unwrap();
        let storage = storage_with_fixed_master(dir.path());
        crate::storage::contract::absent_key_is_key_not_found(&storage);
    }

    #[test]
    fn store_load_round_trips_after_genesis() {
        let dir = tempfile::TempDir::new().unwrap();
        let storage = storage_with_fixed_master(dir.path());
        crate::storage::contract::store_load_round_trips(&storage);
    }

    #[test]
    fn a_durable_store_loads_and_keeps_its_promise_here() {
        let dir = tempfile::TempDir::new().unwrap();
        let storage = storage_with_fixed_master(dir.path());
        crate::storage::contract::durable_store_round_trips(&storage);
    }

    #[test]
    fn a_present_but_unreadable_blob_is_still_storage_failed() {
        // KeyNotFound is for absence ONLY. A blob that exists and cannot be read
        // must not be mistaken for "absent" - that would let open_or_create
        // mint a fresh key over a real one it simply failed to read (#134).
        let dir = tempfile::TempDir::new().unwrap();
        let storage = storage_with_fixed_master(dir.path());
        std::fs::create_dir_all(storage.blob_path("unreadable")).unwrap();
        match storage.load("unreadable") {
            Err(KeyringError::StorageFailed { .. }) => {},
            other => panic!("unreadable blob must be StorageFailed, got {other:?}"),
        }
    }
}
