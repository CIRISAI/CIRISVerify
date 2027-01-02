//! The 32-byte seed of a sealed signer: opening it, and making it once.

use std::path::Path;

use zeroize::Zeroizing;

use crate::error::KeyringError;
use crate::storage::{create_platform_storage, load_secret, SecureBlobStorage};

/// The length of both signers' seeds.
pub(crate) const SEED_LEN: usize = 32;

/// A seed and the storage it is sealed in. The seed is wiped when dropped: the
/// live key is the signer's, and the lasting copy is the storage's.
pub(crate) type Opened = (Box<dyn SecureBlobStorage>, Zeroizing<[u8; SEED_LEN]>);

/// The seed sealed as `key_id` of `alias` under `dir`. Makes none (#134).
///
/// # Errors
/// [`KeyringError::KeyNotFound`] where there is none; else why it does not open.
pub(crate) fn open(alias: &str, dir: &Path, key_id: &str) -> Result<Opened, KeyringError> {
    let storage = create_platform_storage(alias, dir)?;
    let seed = load_secret(storage.as_ref(), key_id)?;
    Ok((storage, seed))
}

/// As [`open`]; where there is none, `adopt` is sealed, or a new seed.
///
/// One caller makes it. The turn is held from a second look for the seed until
/// it is stored, so of several callers that found none, in one process or in
/// several, one seals a seed and the others open that one: none is left signing
/// with a seed the store does not hold.
///
/// # Errors
/// That of `open` for a seed that is here and does not open: none is made in
/// its place. Else why none could be made or stored.
pub(crate) fn open_or_make(
    alias: &str,
    dir: &Path,
    key_id: &str,
    adopt: Option<&[u8; SEED_LEN]>,
) -> Result<Opened, KeyringError> {
    match open(alias, dir, key_id) {
        Err(KeyringError::KeyNotFound { .. }) => {},
        opened => return opened,
    }
    let _turn = crate::storage::mint_turn(dir, alias, key_id)?;
    match open(alias, dir, key_id) {
        Err(KeyringError::KeyNotFound { .. }) => {},
        opened => return opened,
    }
    let storage = create_platform_storage(alias, dir)?;
    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
    match adopt {
        Some(existing) => seed.copy_from_slice(existing),
        None => crate::mint_key_material(seed.as_mut(), "a seed")?,
    }
    crate::storage::store_lasting(storage.as_ref(), key_id, seed.as_ref())?;
    Ok((storage, seed))
}
