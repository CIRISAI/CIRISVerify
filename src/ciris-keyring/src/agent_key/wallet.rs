//! The wallet seed that goes with the agent's key.

use std::path::{Path, PathBuf};

use super::MutableEd25519Signer;
use crate::error::KeyringError;

/// Whether a wallet seed of `alias` is in `dir`, by the name of its file.
fn holds_wallet_seed(dir: &Path, alias: &str) -> bool {
    std::fs::read_dir(dir).is_ok_and(|files| {
        files.flatten().any(|file| {
            file.file_name().to_str().is_some_and(|name| {
                name.starts_with(&format!("{alias}.")) && name.contains("wallet_seed")
            })
        })
    })
}

impl MutableEd25519Signer {
    /// The directory the wallet seed is kept in: the one of the plain key file
    /// where [`Self::current_storage_path`] names it, else this home. A wallet
    /// that an earlier release keeps elsewhere stays where it is.
    fn wallet_dir(&self) -> PathBuf {
        if let Some(dir) = self
            .current_storage_path()
            .and_then(|p| Some(p.parent()?.into()))
        {
            return dir;
        }
        self.earlier_wallet_dir
            .clone()
            .filter(|dir| holds_wallet_seed(dir, &self.alias()))
            .unwrap_or_else(|| self.dir.clone())
    }

    /// Get the wallet seed for secp256k1 key derivation.
    ///
    /// Unlike `get_seed()`, this method works with hardware-backed keys because
    /// the wallet seed is stored separately in platform-specific secure storage
    /// (TPM-encrypted on Linux/Windows, Keystore-encrypted on Android, etc.).
    ///
    /// If no wallet seed exists, a new one is generated and stored. Callers
    /// that find none at the same moment take turns: one stores a seed and
    /// the others load that one.
    ///
    /// # Returns
    ///
    /// `Some([u8; 32])` containing the wallet seed, or `None` if:
    /// - Storage initialization fails
    /// - No identity key exists (wallet requires identity first)
    #[must_use]
    pub fn get_wallet_seed(&self) -> Option<[u8; 32]> {
        use crate::storage::create_platform_storage;

        // Must have an identity key first
        if !self.has_key() {
            tracing::warn!("get_wallet_seed: no identity key loaded");
            return None;
        }

        let storage_dir = self.wallet_dir();
        let alias = self.alias();

        // Create storage
        let storage = match create_platform_storage(&alias, &storage_dir) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(error = %e, "get_wallet_seed: failed to create storage");
                return None;
            },
        };

        const WALLET_SEED_KEY: &str = "identity.wallet_seed";

        // Look for the stored wallet seed. `Err`: one is there and cannot be
        // read. A seed of the wrong length is removed only by a caller that
        // holds the minting turn (`repair`), which then mints in its place.
        let stored = |repair: bool| -> Result<Option<[u8; 32]>, ()> {
            if !storage.exists(WALLET_SEED_KEY) {
                return Ok(None);
            }
            match storage.load(WALLET_SEED_KEY) {
                Ok(data) if data.len() == 32 => {
                    let mut seed = [0u8; 32];
                    seed.copy_from_slice(&data);
                    tracing::debug!(
                        hardware_backed = storage.is_hardware_backed(),
                        "get_wallet_seed: loaded existing wallet seed"
                    );
                    Ok(Some(seed))
                },
                Ok(data) => {
                    tracing::error!(
                        len = data.len(),
                        "get_wallet_seed: invalid wallet seed length"
                    );
                    if repair {
                        // Delete corrupted seed and regenerate
                        let _ = storage.delete(WALLET_SEED_KEY);
                    }
                    Ok(None)
                },
                Err(e) => {
                    tracing::error!(error = %e, "get_wallet_seed: failed to load wallet seed");
                    Err(())
                },
            }
        };
        match stored(false) {
            Ok(Some(seed)) => return Some(seed),
            Ok(None) => {},
            Err(()) => return None,
        }

        // One caller mints. The turn is held from a second look for the seed
        // until it is stored, so of several callers that found none, in one
        // process or in several, one stores a seed and the others load it:
        // none is left with a wallet address whose seed the store does not
        // hold.
        let _turn = match crate::storage::mint_turn(&storage_dir, &alias, WALLET_SEED_KEY) {
            Ok(turn) => turn,
            Err(e) => {
                tracing::error!(error = %e, "get_wallet_seed: cannot take the minting turn");
                return None;
            },
        };
        match stored(true) {
            Ok(Some(seed)) => return Some(seed),
            Ok(None) => {},
            Err(()) => return None,
        }

        // A key that is here and does not open may be the one the wallet's seed
        // is derived from. A random one would be another wallet.
        if !self.status().usable {
            tracing::error!("get_wallet_seed: the agent's key does not open; no seed is made");
            return None;
        }

        // Check if we can migrate from Ed25519 seed (software-only agents pre-1.3.2)
        // This preserves wallet address continuity for existing software-only deployments
        let seed = if let Some(ed25519_seed) = self.seed_for_wallet() {
            // Migration path: derive wallet seed from Ed25519 seed using same HKDF as ciris-crypto
            // This ensures the wallet address matches what the old code would have produced
            use hkdf::Hkdf;
            use sha2::Sha256;

            let hkdf = Hkdf::<Sha256>::new(Some(b"CIRIS-wallet-v1"), &ed25519_seed[..]);
            let mut derived_seed = [0u8; 32];
            hkdf.expand(b"secp256k1-evm-signing-key", &mut derived_seed)
                .expect("HKDF expansion should not fail for 32 bytes");

            tracing::info!(
                "get_wallet_seed: MIGRATION - derived wallet seed from Ed25519 seed (preserving wallet address)"
            );
            derived_seed
        } else {
            // Hardware-backed key: generate new random wallet seed
            // (Pre-1.3.2 hardware agents couldn't use wallet features anyway)
            let mut new_seed = [0u8; 32];
            if let Err(e) = crate::mint_key_material(&mut new_seed, "a wallet seed") {
                tracing::error!(error = %e, "get_wallet_seed: refusing to mint a wallet seed");
                return None;
            }
            tracing::info!(
                "get_wallet_seed: generated new random wallet seed (hardware-backed key)"
            );
            new_seed
        };

        // Store it
        if let Err(e) = crate::storage::store_lasting(storage.as_ref(), WALLET_SEED_KEY, &seed) {
            tracing::error!(error = %e, "get_wallet_seed: failed to store wallet seed");
            // Zero the seed before returning
            let mut seed_copy = seed;
            seed_copy.iter_mut().for_each(|b| *b = 0);
            return None;
        }

        tracing::info!(
            hardware_backed = storage.is_hardware_backed(),
            "get_wallet_seed: generated and stored new wallet seed"
        );

        Some(seed)
    }

    /// Delete the wallet seed.
    ///
    /// This is useful for key rotation or cleanup.
    pub fn delete_wallet_seed(&self) -> Result<(), KeyringError> {
        use crate::storage::create_platform_storage;

        let storage_dir = self.wallet_dir();
        let storage = create_platform_storage(self.alias(), &storage_dir)?;
        storage.delete("identity.wallet_seed")
    }

    /// Check if a wallet seed exists.
    #[must_use]
    pub fn has_wallet_seed(&self) -> bool {
        use crate::storage::create_platform_storage;

        let storage_dir = self.wallet_dir();
        match create_platform_storage(self.alias(), &storage_dir) {
            Ok(storage) => storage.exists("identity.wallet_seed"),
            Err(_) => false,
        }
    }
}
