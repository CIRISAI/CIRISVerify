//! The agent's key sealed by this machine's TPM (Linux and Windows).
//!
//! The seed is a blob of its own in the TPM storage tier
//! (`PluginTpmSecureBlobStorage`): AES-256-GCM under a random master that the
//! TPM seals. It is stored under an alias of its own, `{alias}-sealed`, so that
//! the store the wallet seed is in (`{alias}`) keeps the tier it has.
//!
//! A build without the `tpm-plugin` feature sees that a key is sealed here and
//! cannot open it.

use std::path::{Path, PathBuf};

use super::{KeyCustody, SealedKeyHome, Seed};
#[cfg(feature = "tpm-plugin")]
use crate::storage::{PluginTpmSecureBlobStorage, SecureBlobStorage};
use crate::{error::KeyringError, storage::durable};

/// The blob the seed is.
const SEED_BLOB: &str = "ed25519_seed";

pub(super) struct TpmKeyHome {
    alias: String,
    dir: PathBuf,
}

impl TpmKeyHome {
    pub(super) fn new(alias: &str, dir: &Path) -> Self {
        Self {
            alias: format!("{alias}-sealed"),
            dir: dir.to_path_buf(),
        }
    }

    fn blob_file(&self) -> PathBuf {
        crate::storage::tpm_blob_file(&self.dir, &self.alias, SEED_BLOB)
    }

    fn seal_file(&self) -> PathBuf {
        crate::storage::tpm_seal_file(&self.dir, &self.alias)
    }
}

/// The bytes of a file. `None`: there is no such file.
fn bytes_of(path: &Path) -> Result<Option<Vec<u8>>, KeyringError> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(KeyringError::StorageFailed {
            reason: format!("cannot read {}: {e}", path.display()),
        }),
    }
}

/// Put a file back as [`bytes_of`] found it.
fn put_back(path: &Path, before: Option<&[u8]>) {
    let done = match before {
        Some(bytes) => durable::write_private(path, bytes),
        None => match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        },
    };
    if let Err(e) = done {
        tracing::error!(
            error = %e,
            path = %path.display(),
            "a file of the sealed key could not be put back as it was"
        );
    }
}

#[cfg(feature = "tpm-plugin")]
impl TpmKeyHome {
    fn store(&self) -> Result<PluginTpmSecureBlobStorage, KeyringError> {
        PluginTpmSecureBlobStorage::new(&self.alias, &self.dir)
    }

    fn unseal(&self) -> Result<Seed, KeyringError> {
        let raw = zeroize::Zeroizing::new(self.store()?.load(SEED_BLOB)?);
        <[u8; super::SEED_LEN]>::try_from(raw.as_slice())
            .map(Seed::new)
            .map_err(|_| KeyringError::InvalidKey {
                reason: format!("the sealed key has {} bytes", raw.len()),
            })
    }

    /// Seal `seed`, and open it again as the next start will.
    ///
    /// The blob of an earlier key stays until the new one takes its name, so a
    /// break at any point leaves a home that holds a key: the new one, or an
    /// earlier one that does not open.
    fn put(&self, seed: &Seed) -> Result<(), KeyringError> {
        match self.store() {
            Ok(_) => {},
            // No plugin or no TPM.
            Err(e @ KeyringError::NotSupported { .. }) => return Err(e),
            // The TPM answers and the seal file is not its own: the TPM was
            // cleared, or the home comes from another machine.
            Err(_) if self.seal_file().exists() => {
                std::fs::remove_file(self.seal_file()).map_err(|e| {
                    KeyringError::StorageFailed {
                        reason: format!("cannot replace an unreadable seal file: {e}"),
                    }
                })?;
                drop(self.store()?);
            },
            Err(e) => return Err(e),
        }
        // This opening unseals the master from its file, so what is sealed
        // under it opens at the next start too.
        let store = self.store()?;
        store
            .store_durable(SEED_BLOB, &seed[..])
            .or_else(|_| store.store(SEED_BLOB, &seed[..]))?;
        if self.unseal()?[..] != seed[..] {
            return Err(KeyringError::HardwareError {
                reason: "the sealed key reads back as another key".into(),
            });
        }
        Ok(())
    }
}

#[cfg(not(feature = "tpm-plugin"))]
impl TpmKeyHome {
    fn unseal(&self) -> Result<Seed, KeyringError> {
        Err(KeyringError::NotSupported {
            operation: "opening a key sealed by the TPM in a build without tpm-plugin".into(),
        })
    }

    fn put(&self, _seed: &Seed) -> Result<(), KeyringError> {
        Err(KeyringError::NotSupported {
            operation: "sealing a key with the TPM in a build without tpm-plugin".into(),
        })
    }
}

impl SealedKeyHome for TpmKeyHome {
    fn custody(&self) -> KeyCustody {
        KeyCustody::Tpm
    }

    fn holds_key(&self) -> bool {
        self.blob_file().exists()
    }

    fn files(&self) -> Vec<PathBuf> {
        vec![self.seal_file(), self.blob_file()]
    }

    fn open(&self) -> Result<Seed, KeyringError> {
        // Opening a store with no seal file would make a new master.
        if !self.seal_file().exists() {
            return Err(KeyringError::StorageFailed {
                reason: format!("the seal file {} is missing", self.seal_file().display()),
            });
        }
        self.unseal()
    }

    fn seal(&self, seed: &Seed) -> Result<(), KeyringError> {
        let (seal, blob) = (self.seal_file(), self.blob_file());
        let (seal_before, blob_before) = (bytes_of(&seal)?, bytes_of(&blob)?);
        self.put(seed).inspect_err(|_| {
            // The seal first: an earlier blob opens only with its own.
            if bytes_of(&seal).ok() != Some(seal_before.clone()) {
                put_back(&seal, seal_before.as_deref());
            }
            if bytes_of(&blob).ok() != Some(blob_before.clone()) {
                put_back(&blob, blob_before.as_deref());
            }
        })
    }

    fn remove(&self) -> Result<(), KeyringError> {
        for path in [self.blob_file(), self.seal_file()] {
            match std::fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(KeyringError::StorageFailed {
                        reason: format!("cannot delete {}: {e}", path.display()),
                    })
                },
                _ => {},
            }
        }
        Ok(())
    }
}
