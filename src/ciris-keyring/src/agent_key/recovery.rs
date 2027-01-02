//! The agent's recovery copy, made and taken back.

use super::{MutableEd25519Signer, Seed, State, Why};
use crate::recovery_copy::{self, RecoveryCopyError};

impl MutableEd25519Signer {
    /// A copy of the agent's key under `password`: the text of a file for the
    /// person to keep off this machine ([`recovery_copy`]).
    ///
    /// # Errors
    /// The password is too short, there is no key, or the key does not open.
    pub fn export_recovery_copy(&self, password: &str) -> Result<String, RecoveryCopyError> {
        let seed = self.with_key(|key| Seed::new(key.to_bytes()))?;
        let copy = recovery_copy::write(&seed, password)?;
        tracing::info!("a recovery copy of the agent's key was made");
        Ok(copy)
    }

    /// Take the agent's key back from a recovery copy, and return the public
    /// key.
    ///
    /// A home that holds another key keeps it unless `replace` is set; so does
    /// one whose key does not open and is not noted as the copy's. What does not
    /// open is kept in a file beside the new one. Nothing but the key is
    /// touched.
    ///
    /// # Errors
    /// The copy or the password is refused, this home holds another key, or the
    /// key store did not take the copy's.
    pub fn import_recovery_copy(
        &self,
        copy: &str,
        password: &str,
        replace: bool,
    ) -> Result<[u8; 32], RecoveryCopyError> {
        let seed = recovery_copy::read(copy, password)?;
        let public_key = recovery_copy::public_key(&seed);
        // Load what is here before the turn: `has_key` may take one itself.
        let holds_key = self.has_key();

        let _turn = self.turn();
        let (here, opens) = match &self.held().state {
            State::Ready { key, .. } => (Some(key.verifying_key().to_bytes()), true),
            State::Closed { .. } => (self.noted_public_key(), false),
            State::Absent => (None, false),
        };
        let is_the_copys = here == Some(public_key);
        if !replace && holds_key && !is_the_copys {
            return Err(match here {
                Some(_) => RecoveryCopyError::HoldsAnotherKey,
                None => RecoveryCopyError::HoldsUnreadKey,
            });
        }
        if !(opens && is_the_copys) {
            self.keep(&seed, Why::Import)?;
        }
        tracing::info!(
            custody = self.custody().label(),
            fingerprint = %super::fingerprint(&public_key),
            "the agent's key is taken from a recovery copy"
        );
        Ok(public_key)
    }
}
