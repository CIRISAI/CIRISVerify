//! Composite ML-DSA-65 with Ed25519 (CC 2.6.1.7, CIRISVerify#326).
//!
//! The construction of RFC 10073 §3 (draft-ietf-lamps-pq-composite-sigs-19,
//! byte for byte), as draft-ietf-jose-pq-composite-sigs-06 profiles it for
//! COSE. The message representative is
//!
//! ```text
//! M' = "CompositeAlgorithmSignatures2025" || "COMPSIG-MLDSA65-Ed25519-SHA512"
//!      || len(ctx) || ctx || SHA-512(M)
//! ```
//!
//! A statement's signature (COSE) has the empty application context, so its
//! `M'` carries `0x00` and no context bytes: [`CompositeSigningKey::sign`],
//! [`CompositePublicKey::verify`] and [`message_representative`]. The
//! `*_with_context` forms take a context of at most 255 bytes; the MLS leaf
//! signature (scheme 0xFE4D) signs under [`MLS_SIGN_CONTEXT`] (CC ruling
//! M8′, 2026-12-04). A signature under one context never verifies under
//! another, the empty one included.
//!
//! ML-DSA-65 signs `M'` with the label bytes as its FIPS 204 context string
//! (never the empty one) and Ed25519 signs `M'` as it is. The signature is
//! `mldsaSig || ed25519Sig` (3309 + 64 = 3373 bytes) and the public key
//! `mldsaPK || ed25519PK` (1952 + 32 = 1984 bytes). Both halves must verify;
//! neither verifies alone, because each signs a representative bound to the
//! composite label.
//!
//! Ed25519 is verified strictly (small-order and non-canonical points
//! refused), as everywhere else in verify.
//!
//! Signing is deterministic (FIPS 204 §3.4 permits it) so the pure tier
//! draws no randomness; the private key is the two 32-byte seeds,
//! `mldsaSeed || ed25519Seed`, as LAMPS -19 serializes it.
//!
//! The COSE algorithm identifier is `-70100` (private use) until IANA
//! assigns one; JOSE -06 lists the value as TBD.

use alloc::vec::Vec;

use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey};
use ml_dsa::signature::Keypair as _;
use ml_dsa::{
    EncodedVerifyingKey, MlDsa65, Seed, Signature as MlSignature, SigningKey, VerifyingKey,
};
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use crate::CryptoError;

/// The LAMPS -19 domain prefix, the ASCII bytes of `CompositeAlgorithmSignatures2025`.
pub const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
/// The signature label of ML-DSA-65 with Ed25519 (LAMPS -19 §6).
pub const LABEL: &[u8; 30] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
/// The private-use COSE algorithm identifier carried until IANA assigns one.
pub const COSE_ALG: i64 = -70100;
/// ML-DSA-65 public key length.
pub const MLDSA65_PK_LEN: usize = 1952;
/// ML-DSA-65 signature length.
pub const MLDSA65_SIG_LEN: usize = 3309;
/// Composite public key length.
pub const PUBLIC_KEY_LEN: usize = MLDSA65_PK_LEN + 32;
/// Composite signature length.
pub const SIGNATURE_LEN: usize = MLDSA65_SIG_LEN + 64;
/// Composite private key length (the two seeds).
pub const SECRET_KEY_LEN: usize = 64;
/// Message representative length: prefix, label, the context length byte, SHA-512.
pub const REPRESENTATIVE_LEN: usize = 32 + 30 + 1 + 64;

/// The application context of the composite leaf signature inside MLS
/// (signature scheme 0xFE4D; CC ruling M8′): 14 ASCII bytes.
pub const MLS_SIGN_CONTEXT: &[u8; 14] = b"CEG-mls-sign/1";
/// The longest application context (its length is one byte).
pub const MAX_CONTEXT_LEN: usize = 255;

/// `M'` for `msg` under the application context `ctx` (RFC 10073 §3):
/// `PREFIX || LABEL || len(ctx) || ctx || SHA-512(msg)`. With the empty
/// context this is [`message_representative`].
///
/// # Errors
/// [`CryptoError::InvalidSignature`] if `ctx` is longer than
/// [`MAX_CONTEXT_LEN`] bytes.
pub fn message_representative_with_context(ctx: &[u8], msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let len = u8::try_from(ctx.len()).map_err(|_| CryptoError::InvalidSignature {
        reason: alloc::format!(
            "composite context is at most {MAX_CONTEXT_LEN} bytes, got {}",
            ctx.len()
        ),
    })?;
    let mut out = Vec::with_capacity(REPRESENTATIVE_LEN + ctx.len());
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(LABEL);
    out.push(len);
    out.extend_from_slice(ctx);
    out.extend_from_slice(&Sha512::digest(msg));
    Ok(out)
}

/// `M'` for `msg` under the empty application context.
#[must_use]
pub fn message_representative(msg: &[u8]) -> [u8; REPRESENTATIVE_LEN] {
    let mut out = [0u8; REPRESENTATIVE_LEN];
    out[..32].copy_from_slice(PREFIX);
    out[32..62].copy_from_slice(LABEL);
    out[62] = 0x00;
    out[63..].copy_from_slice(&Sha512::digest(msg));
    out
}

/// A composite signing key held as its two seeds.
pub struct CompositeSigningKey {
    mldsa: SigningKey<MlDsa65>,
    ed25519: EdSigningKey,
    public: CompositePublicKey,
}

impl CompositeSigningKey {
    /// Build from the ML-DSA-65 seed (FIPS 204 `ξ`) and the Ed25519 seed.
    #[must_use]
    pub fn from_seeds(mldsa_seed: &[u8; 32], ed25519_seed: &[u8; 32]) -> Self {
        let seed = Zeroizing::new(Seed::from(*mldsa_seed));
        let mldsa = SigningKey::<MlDsa65>::from_seed(&seed);
        let ed25519 = EdSigningKey::from_bytes(ed25519_seed);
        let mut pk = [0u8; PUBLIC_KEY_LEN];
        pk[..MLDSA65_PK_LEN].copy_from_slice(&mldsa.verifying_key().encode());
        pk[MLDSA65_PK_LEN..].copy_from_slice(ed25519.verifying_key().as_bytes());
        let public = CompositePublicKey::from_bytes(&pk)
            .expect("a freshly derived composite public key decodes");
        Self {
            mldsa,
            ed25519,
            public,
        }
    }

    /// Build from the LAMPS -19 private key serialization, `mldsaSeed || ed25519Seed`.
    ///
    /// # Errors
    /// [`CryptoError::InvalidPrivateKey`] unless `sk` is 64 bytes.
    pub fn from_bytes(sk: &[u8]) -> Result<Self, CryptoError> {
        if sk.len() != SECRET_KEY_LEN {
            return Err(CryptoError::InvalidPrivateKey {
                reason: alloc::format!(
                    "composite private key is {SECRET_KEY_LEN} bytes, got {}",
                    sk.len()
                ),
            });
        }
        let mut a = Zeroizing::new([0u8; 32]);
        let mut b = Zeroizing::new([0u8; 32]);
        a.copy_from_slice(&sk[..32]);
        b.copy_from_slice(&sk[32..]);
        Ok(Self::from_seeds(&a, &b))
    }

    /// The composite public key.
    #[must_use]
    pub fn public_key(&self) -> &CompositePublicKey {
        &self.public
    }

    /// Sign `msg`: both halves over `M'`, deterministically.
    ///
    /// # Errors
    /// [`CryptoError::SigningFailed`] if ML-DSA signing fails.
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.sign_representative(&message_representative(msg))
    }

    /// Sign `msg` under the application context `ctx`: both halves over
    /// [`message_representative_with_context`]`(ctx, msg)`. With the empty
    /// context this is [`Self::sign`].
    ///
    /// # Errors
    /// [`CryptoError::InvalidSignature`] if `ctx` is over 255 bytes;
    /// [`CryptoError::SigningFailed`] if ML-DSA signing fails.
    pub fn sign_with_context(&self, ctx: &[u8], msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.sign_representative(&message_representative_with_context(ctx, msg)?)
    }

    fn sign_representative(&self, mp: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let ml = self
            .mldsa
            .expanded_key()
            .sign_deterministic(mp, LABEL)
            .map_err(|_| CryptoError::SigningFailed {
                reason: "ML-DSA-65 composite half".into(),
            })?;
        let ed = self.ed25519.sign(mp);
        let mut out = Vec::with_capacity(SIGNATURE_LEN);
        out.extend_from_slice(&ml.encode());
        out.extend_from_slice(&ed.to_bytes());
        debug_assert_eq!(out.len(), SIGNATURE_LEN);
        Ok(out)
    }
}

/// The ML-DSA-65 half of a composite key, held here, with the Ed25519 half
/// held elsewhere: a PIV token (YubiKey 9c), a platform keystore, or any
/// external Ed25519 signer. CC 4.2.2 lets a composite key's halves be held
/// apart; an accord holder keeps Ed25519 on a YubiKey and ML-DSA-65 on a
/// separate offline USB key (`pq_custody: removable_offline`).
///
/// [`SplitCompositeSigner::sign`] computes `M'`, signs it with ML-DSA-65
/// locally (the label as FIPS 204 context), hands the same 127-byte `M'` to
/// the external Ed25519 signer, and assembles `mldsaSig || ed25519Sig`: the
/// same bytes [`CompositeSigningKey`] produces for the same keys. The
/// external signature is verified against the stated Ed25519 public key
/// before it is returned, so a token that signs with the wrong key is caught
/// at mint, not by a verifier later.
pub struct SplitCompositeSigner {
    mldsa: SigningKey<MlDsa65>,
    public: CompositePublicKey,
}

impl SplitCompositeSigner {
    /// From the ML-DSA-65 seed and the external half's Ed25519 public key.
    ///
    /// # Errors
    /// [`CryptoError::InvalidPublicKey`] if `ed25519_public` is not a valid point.
    pub fn new(mldsa_seed: &[u8; 32], ed25519_public: &[u8; 32]) -> Result<Self, CryptoError> {
        let seed = Zeroizing::new(Seed::from(*mldsa_seed));
        let mldsa = SigningKey::<MlDsa65>::from_seed(&seed);
        let mut pk = [0u8; PUBLIC_KEY_LEN];
        pk[..MLDSA65_PK_LEN].copy_from_slice(&mldsa.verifying_key().encode());
        pk[MLDSA65_PK_LEN..].copy_from_slice(ed25519_public);
        let public = CompositePublicKey::from_bytes(&pk)?;
        Ok(Self { mldsa, public })
    }

    /// The composite public key.
    #[must_use]
    pub fn public_key(&self) -> &CompositePublicKey {
        &self.public
    }

    /// The message representative the external Ed25519 signer must sign
    /// for `msg` (exposed for asynchronous signers, which compute it first).
    #[must_use]
    pub fn representative(msg: &[u8]) -> [u8; REPRESENTATIVE_LEN] {
        message_representative(msg)
    }

    /// [`Self::representative`] under the application context `ctx`.
    ///
    /// # Errors
    /// [`CryptoError::InvalidSignature`] if `ctx` is over 255 bytes.
    pub fn representative_with_context(ctx: &[u8], msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
        message_representative_with_context(ctx, msg)
    }

    /// Sign `msg`, calling `ed25519_sign` with `M'` for the classical half.
    ///
    /// # Errors
    /// The external signer's error, [`CryptoError::SigningFailed`] if ML-DSA
    /// signing fails, or [`CryptoError::VerificationFailed`] if the external
    /// signature does not verify under the stated Ed25519 public key.
    pub fn sign(
        &self,
        msg: &[u8],
        ed25519_sign: impl FnOnce(&[u8]) -> Result<[u8; 64], CryptoError>,
    ) -> Result<Vec<u8>, CryptoError> {
        let mp = message_representative(msg);
        let ed = ed25519_sign(&mp)?;
        self.assemble(msg, &ed)
    }

    /// [`Self::sign`] under the application context `ctx`: `ed25519_sign`
    /// is called with [`Self::representative_with_context`]`(ctx, msg)`.
    ///
    /// # Errors
    /// As [`Self::sign`], and [`CryptoError::InvalidSignature`] if `ctx` is
    /// over 255 bytes.
    pub fn sign_with_context(
        &self,
        ctx: &[u8],
        msg: &[u8],
        ed25519_sign: impl FnOnce(&[u8]) -> Result<[u8; 64], CryptoError>,
    ) -> Result<Vec<u8>, CryptoError> {
        let mp = message_representative_with_context(ctx, msg)?;
        let ed = ed25519_sign(&mp)?;
        self.assemble_representative(&mp, &ed)
    }

    /// [`Self::assemble`] under the application context `ctx`.
    ///
    /// # Errors
    /// As [`Self::sign_with_context`].
    pub fn assemble_with_context(
        &self,
        ctx: &[u8],
        msg: &[u8],
        ed25519_sig: &[u8; 64],
    ) -> Result<Vec<u8>, CryptoError> {
        self.assemble_representative(&message_representative_with_context(ctx, msg)?, ed25519_sig)
    }

    /// Assemble the composite from an Ed25519 signature over
    /// [`Self::representative`]`(msg)` obtained by the caller (for example
    /// asynchronously from a token), signing the ML-DSA-65 half here.
    ///
    /// # Errors
    /// As [`Self::sign`].
    pub fn assemble(&self, msg: &[u8], ed25519_sig: &[u8; 64]) -> Result<Vec<u8>, CryptoError> {
        self.assemble_representative(&message_representative(msg), ed25519_sig)
    }

    fn assemble_representative(
        &self,
        mp: &[u8],
        ed25519_sig: &[u8; 64],
    ) -> Result<Vec<u8>, CryptoError> {
        let ed_sig = ed25519_dalek::Signature::from_bytes(ed25519_sig);
        if self.public.ed25519.verify_strict(mp, &ed_sig).is_err() {
            return Err(CryptoError::VerificationFailed);
        }
        let ml = self
            .mldsa
            .expanded_key()
            .sign_deterministic(mp, LABEL)
            .map_err(|_| CryptoError::SigningFailed {
                reason: "ML-DSA-65 composite half".into(),
            })?;
        let mut out = Vec::with_capacity(SIGNATURE_LEN);
        out.extend_from_slice(&ml.encode());
        out.extend_from_slice(ed25519_sig);
        Ok(out)
    }
}

/// Assemble a composite signature from halves produced elsewhere (v23.1.2).
///
/// For a caller whose two halves live behind opaque signers (a sealed or
/// USB-wrapped ML-DSA-65 seed, an Ed25519 token): each signs
/// [`message_representative`]`(msg)`, ML-DSA-65 with [`LABEL`] as its FIPS 204
/// context string, and this checks both halves under `public` (ML-DSA-65 with
/// ctx = [`LABEL`], Ed25519 strictly) before returning
/// `mldsa_sig || ed25519_sig`. A half signed by another key, over another
/// representative, or under another context is refused here, at mint.
///
/// # Errors
/// [`CryptoError::InvalidSignature`] if `mldsa_sig` is not
/// [`MLDSA65_SIG_LEN`] bytes; [`CryptoError::VerificationFailed`] if either
/// half does not verify (the error does not say which).
pub fn assemble_composite(
    public: &CompositePublicKey,
    msg: &[u8],
    mldsa_sig: &[u8],
    ed25519_sig: &[u8; 64],
) -> Result<Vec<u8>, CryptoError> {
    assemble_composite_with_context(public, &[], msg, mldsa_sig, ed25519_sig)
}

/// [`assemble_composite`] under the application context `ctx`: each half
/// signs [`message_representative_with_context`]`(ctx, msg)`, and both are
/// checked with [`CompositePublicKey::verify_with_context`].
///
/// # Errors
/// As [`assemble_composite`], and [`CryptoError::InvalidSignature`] if `ctx`
/// is over 255 bytes.
pub fn assemble_composite_with_context(
    public: &CompositePublicKey,
    ctx: &[u8],
    msg: &[u8],
    mldsa_sig: &[u8],
    ed25519_sig: &[u8; 64],
) -> Result<Vec<u8>, CryptoError> {
    if mldsa_sig.len() != MLDSA65_SIG_LEN {
        return Err(CryptoError::InvalidSignature {
            reason: alloc::format!(
                "ML-DSA-65 half is {MLDSA65_SIG_LEN} bytes, got {}",
                mldsa_sig.len()
            ),
        });
    }
    let mut out = Vec::with_capacity(SIGNATURE_LEN);
    out.extend_from_slice(mldsa_sig);
    out.extend_from_slice(ed25519_sig);
    public.verify_with_context(ctx, msg, &out)?;
    Ok(out)
}

/// A composite public key, `mldsaPK || ed25519PK`.
#[derive(Clone)]
pub struct CompositePublicKey {
    bytes: [u8; PUBLIC_KEY_LEN],
    mldsa: VerifyingKey<MlDsa65>,
    ed25519: EdVerifyingKey,
}

impl core::fmt::Debug for CompositePublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CompositePublicKey").finish_non_exhaustive()
    }
}

impl CompositePublicKey {
    /// Decode the 1984-byte composite public key.
    ///
    /// # Errors
    /// [`CryptoError::InvalidPublicKey`] on a wrong length or an Ed25519 half
    /// that is not a valid point.
    pub fn from_bytes(pk: &[u8]) -> Result<Self, CryptoError> {
        let bytes: [u8; PUBLIC_KEY_LEN] =
            pk.try_into().map_err(|_| CryptoError::InvalidPublicKey {
                reason: alloc::format!(
                    "composite public key is {PUBLIC_KEY_LEN} bytes, got {}",
                    pk.len()
                ),
            })?;
        let enc =
            EncodedVerifyingKey::<MlDsa65>::try_from(&bytes[..MLDSA65_PK_LEN]).map_err(|_| {
                CryptoError::InvalidPublicKey {
                    reason: "ML-DSA-65 half".into(),
                }
            })?;
        let mldsa = VerifyingKey::<MlDsa65>::decode(&enc);
        let ed: [u8; 32] = bytes[MLDSA65_PK_LEN..].try_into().expect("32 bytes");
        let ed25519 =
            EdVerifyingKey::from_bytes(&ed).map_err(|_| CryptoError::InvalidPublicKey {
                reason: "Ed25519 half".into(),
            })?;
        Ok(Self {
            bytes,
            mldsa,
            ed25519,
        })
    }

    /// Build from the two halves' public keys: the 1952-byte ML-DSA-65 key
    /// and the 32-byte Ed25519 key (v23.1.2).
    ///
    /// # Errors
    /// As [`Self::from_bytes`].
    pub fn from_halves(mldsa_public: &[u8], ed25519_public: &[u8]) -> Result<Self, CryptoError> {
        if mldsa_public.len() != MLDSA65_PK_LEN || ed25519_public.len() != 32 {
            return Err(CryptoError::InvalidPublicKey {
                reason: alloc::format!(
                    "composite halves are {MLDSA65_PK_LEN} + 32 bytes, got {} + {}",
                    mldsa_public.len(),
                    ed25519_public.len()
                ),
            });
        }
        let mut pk = [0u8; PUBLIC_KEY_LEN];
        pk[..MLDSA65_PK_LEN].copy_from_slice(mldsa_public);
        pk[MLDSA65_PK_LEN..].copy_from_slice(ed25519_public);
        Self::from_bytes(&pk)
    }

    /// The 1984-byte encoding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.bytes
    }

    /// The 1952-byte ML-DSA-65 half, the first part of the encoding (v23.3.2).
    #[must_use]
    pub fn mldsa65_half(&self) -> &[u8; MLDSA65_PK_LEN] {
        self.bytes
            .first_chunk::<MLDSA65_PK_LEN>()
            .expect("the encoding starts with the ML-DSA-65 key")
    }

    /// The 32-byte Ed25519 half, the last part of the encoding (v23.3.2).
    #[must_use]
    pub fn ed25519_half(&self) -> &[u8; 32] {
        self.bytes
            .last_chunk::<32>()
            .expect("the encoding ends with the Ed25519 key")
    }

    /// Verify a composite signature over `msg`. Both halves must verify; the
    /// result does not say which one failed.
    ///
    /// # Errors
    /// [`CryptoError::InvalidSignature`] on a wrong length,
    /// [`CryptoError::VerificationFailed`] otherwise.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
        self.verify_representative(&message_representative(msg), sig)
    }

    /// Verify a composite signature over `msg` under the application context
    /// `ctx`. With the empty context this is [`Self::verify`]; a signature
    /// made under another context is refused.
    ///
    /// # Errors
    /// [`CryptoError::InvalidSignature`] on a wrong length or a context over
    /// 255 bytes, [`CryptoError::VerificationFailed`] otherwise.
    pub fn verify_with_context(
        &self,
        ctx: &[u8],
        msg: &[u8],
        sig: &[u8],
    ) -> Result<(), CryptoError> {
        self.verify_representative(&message_representative_with_context(ctx, msg)?, sig)
    }

    fn verify_representative(&self, mp: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
        if sig.len() != SIGNATURE_LEN {
            return Err(CryptoError::InvalidSignature {
                reason: alloc::format!(
                    "composite signature is {SIGNATURE_LEN} bytes, got {}",
                    sig.len()
                ),
            });
        }
        let ml_ok = MlSignature::<MlDsa65>::try_from(&sig[..MLDSA65_SIG_LEN])
            .map(|s| self.mldsa.verify_with_context(mp, LABEL, &s))
            .unwrap_or(false);
        let ed_sig = ed25519_dalek::Signature::from_bytes(
            sig[MLDSA65_SIG_LEN..].try_into().expect("64 bytes"),
        );
        let ed_ok = self.ed25519.verify_strict(mp, &ed_sig).is_ok();
        // Evaluate both before deciding, so the failure is one outcome.
        if ml_ok & ed_ok {
            Ok(())
        } else {
            Err(CryptoError::VerificationFailed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn representative_layout() {
        let mp = message_representative(b"");
        assert_eq!(&mp[..32], PREFIX);
        assert_eq!(&mp[32..62], LABEL);
        assert_eq!(mp[62], 0);
        assert_eq!(&mp[63..], Sha512::digest(b"").as_slice());
    }

    #[test]
    fn round_trip_and_tamper() {
        let k = CompositeSigningKey::from_seeds(&[7; 32], &[9; 32]);
        let sig = k.sign(b"row").unwrap();
        assert_eq!(sig.len(), SIGNATURE_LEN);
        let pk = CompositePublicKey::from_bytes(k.public_key().as_bytes()).unwrap();
        pk.verify(b"row", &sig).unwrap();
        assert!(pk.verify(b"rov", &sig).is_err());
        for i in [0, MLDSA65_SIG_LEN - 1, MLDSA65_SIG_LEN, SIGNATURE_LEN - 1] {
            let mut bad = sig.clone();
            bad[i] ^= 1;
            assert!(pk.verify(b"row", &bad).is_err(), "byte {i}");
        }
        assert!(pk.verify(b"row", &sig[..SIGNATURE_LEN - 1]).is_err());
    }

    #[test]
    fn halves_by_name() {
        let k = CompositeSigningKey::from_seeds(&[7; 32], &[9; 32]);
        let pk = k.public_key();
        assert_eq!(
            pk.ed25519_half(),
            EdSigningKey::from_bytes(&[9; 32])
                .verifying_key()
                .as_bytes()
        );
        let again = CompositePublicKey::from_halves(pk.mldsa65_half(), pk.ed25519_half()).unwrap();
        assert_eq!(again.as_bytes(), pk.as_bytes());
    }

    #[test]
    fn split_signer_matches_the_whole_key() {
        let whole = CompositeSigningKey::from_seeds(&[3; 32], &[4; 32]);
        let token = EdSigningKey::from_bytes(&[4; 32]);
        let split = SplitCompositeSigner::new(&[3; 32], token.verifying_key().as_bytes()).unwrap();
        assert_eq!(split.public_key().as_bytes(), whole.public_key().as_bytes());
        let sig = split
            .sign(b"row", |mp| {
                assert_eq!(mp.len(), REPRESENTATIVE_LEN);
                Ok(token.sign(mp).to_bytes())
            })
            .unwrap();
        assert_eq!(sig, whole.sign(b"row").unwrap());
        whole.public_key().verify(b"row", &sig).unwrap();
        // A token signing with another key is caught at mint.
        let wrong = EdSigningKey::from_bytes(&[5; 32]);
        assert!(matches!(
            split.sign(b"row", |mp| Ok(wrong.sign(mp).to_bytes())),
            Err(CryptoError::VerificationFailed)
        ));
        // The asynchronous path: representative first, assemble later.
        let mp = SplitCompositeSigner::representative(b"row");
        let ed = token.sign(&mp).to_bytes();
        assert_eq!(split.assemble(b"row", &ed).unwrap(), sig);
    }

    #[test]
    fn assemble_from_external_halves() {
        let whole = CompositeSigningKey::from_seeds(&[3; 32], &[4; 32]);
        let ml = SigningKey::<MlDsa65>::from_seed(&Seed::from([3; 32]));
        let ed = EdSigningKey::from_bytes(&[4; 32]);
        let public = CompositePublicKey::from_halves(
            &ml.verifying_key().encode(),
            ed.verifying_key().as_bytes(),
        )
        .unwrap();
        assert_eq!(public.as_bytes(), whole.public_key().as_bytes());
        let mp = message_representative(b"row");
        let ml_sig = ml
            .expanded_key()
            .sign_deterministic(&mp, LABEL)
            .unwrap()
            .encode();
        let ed_sig = ed.sign(&mp).to_bytes();
        let sig = assemble_composite(&public, b"row", &ml_sig, &ed_sig).unwrap();
        assert_eq!(sig, whole.sign(b"row").unwrap());
        // Ed25519 half from another key.
        let other = EdSigningKey::from_bytes(&[5; 32]).sign(&mp).to_bytes();
        assert!(matches!(
            assemble_composite(&public, b"row", &ml_sig, &other),
            Err(CryptoError::VerificationFailed)
        ));
        // ML-DSA half under the empty context.
        let bare = ml
            .expanded_key()
            .sign_deterministic(&mp, b"")
            .unwrap()
            .encode();
        assert!(matches!(
            assemble_composite(&public, b"row", &bare, &ed_sig),
            Err(CryptoError::VerificationFailed)
        ));
        // Halves over the raw message rather than M'.
        let raw = ed.sign(b"row").to_bytes();
        assert!(assemble_composite(&public, b"row", &ml_sig, &raw).is_err());
        assert!(matches!(
            assemble_composite(&public, b"row", &ml_sig[1..], &ed_sig),
            Err(CryptoError::InvalidSignature { .. })
        ));
        assert!(CompositePublicKey::from_halves(&[0; 10], &[0; 32]).is_err());
    }

    #[test]
    fn deterministic() {
        let k = CompositeSigningKey::from_seeds(&[1; 32], &[2; 32]);
        assert_eq!(k.sign(b"m").unwrap(), k.sign(b"m").unwrap());
    }
}
