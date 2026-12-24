//! # ciris-crypto
//!
//! Hybrid cryptography (classical + post-quantum) for CIRISVerify.
//!
//! Every forward signature is the ML-DSA-65-Ed25519 composite
//! (the `composite` module, CC 2.6.1.7, COSE alg -70100): one signature over both
//! halves, never checked on one half alone.
//!
//! The crate also provides the parts:
//! - **Classical**: ECDSA P-256 (hardware-compatible) or Ed25519
//! - **Post-Quantum**: ML-DSA-65 (FIPS 204)
//!
//! ## Bound hybrid
//!
//! [`HybridSigner`] / [`HybridVerifier`] produce and check the bound pair,
//! where the PQC signature covers the classical signature:
//!
//! ```text
//! signed_payload = data || classical_signature
//! pqc_signature = Sign_ML-DSA(key, signed_payload)
//! ```
//!
//! Both signatures must verify. A [`HybridSignature`] is tagged with its
//! algorithm ([`CRYPTO_KIND_CIRIS_V1`], `b"CIR1"`), following Veilid's
//! `CryptoKind` pattern.

#![cfg_attr(not(feature = "std"), no_std)]
#![warn(missing_docs)]
#![warn(clippy::all)]

#[macro_use]
extern crate alloc;

/// The `alloc` names every module uses, so the crate reads the same with and
/// without `std` (CIRISVerify#325).
#[allow(unused_imports)]
mod prelude {
    pub(crate) use alloc::borrow::ToOwned;
    pub(crate) use alloc::boxed::Box;
    pub(crate) use alloc::string::{String, ToString};
    pub(crate) use alloc::vec::Vec;
}

mod error;
mod hybrid;
mod types;

#[cfg(feature = "ecdsa-p256")]
mod ecdsa;

#[cfg(feature = "ed25519")]
mod ed25519;

// secp256k1 for EVM wallet signing
#[cfg(feature = "secp256k1")]
pub mod secp256k1;

// PQC implementations behind feature flags
#[cfg(feature = "pqc-ml-dsa")]
mod ml_dsa;

// v2.0+ federation symmetric / KDF / MAC / RNG primitives. Each is
// gated by its own feature so consumers pull in only what they need.
// See CIRISVerify#7.
#[cfg(feature = "aes-gcm")]
pub mod aes_gcm;

/// CC 5.1 `CLM-epoch-keying` (CIRISVerify#193) — per-(stream_id, epoch) DEK +
/// stream-nonce HKDF derivation. Unconditional: `hkdf` + `sha2` are non-optional.
pub mod epoch_key;

/// CC 5.3.3.1 STREAM chunk nonce — the one per-chunk seal nonce for live and
/// stored streams (CIRISVerify#303). Unconditional: `hkdf` + `sha2` are
/// non-optional.
pub mod stream_seal;

// CC 5.1 per-stream call DEK under the MLS group exporter (CIRISVerify#308).
#[cfg(feature = "stream-dek")]
pub mod stream_dek;

#[cfg(feature = "kdf")]
pub mod kdf;

#[cfg(feature = "hmac")]
pub mod hmac;

#[cfg(feature = "random")]
pub mod random;

// v4.9.0+ (CIRISVerify#55 Gap H): SP 800-90B startup RNG health-check +
// fail-secure gate read by `random::fill`. Gated alongside `random`
// since it shares the `rand_core::OsRng` entropy path and exists to
// guard it.
#[cfg(feature = "random")]
pub mod rng_health;

// v4.4.0+ — X25519 ECDH primitive + HPKE-shape key-grant wrap
// (CIRISVerify#44 / CIRISNodeCore MEDIA_SHARING.md §6.3).
#[cfg(feature = "x25519")]
pub mod x25519;

#[cfg(feature = "key-grant")]
pub mod key_grant;

// v4.6.0+ — ML-KEM-768 (FIPS 203) PQ-KEM primitive + hybrid KEX
// (X25519 + ML-KEM-768 with HKDF-SHA256 binding). Closes Fed TM
// §3.3 Gap C / CIRISVerify#47.
#[cfg(feature = "ml-kem")]
pub mod ml_kem;

#[cfg(feature = "hybrid-kex")]
pub mod hybrid_kex;

// v23.1.0+ — CC 5.3.3.10 mutual X-Wing link handshake, CTKX v2
// (CIRISEdge#1007), replacing `transit_kex` (CTKX v1) as a hard cut.
#[cfg(feature = "transit")]
pub mod transit;

// FSD-009 §3 — the session part of the hardened link: a secret two devices
// trade in one room, an attempt under it in each session, and the step.
#[cfg(feature = "link")]
pub mod link;

// v8.x+ — deterministic self content-encryption keypair derivation
// (X25519 + ML-KEM-768) from the Ed25519 base seed (CIRISVerify#151).
#[cfg(feature = "self-enc")]
pub mod self_enc;

// Scope-native privacy surface (CEWP SCOPE_PRIVACY.md):
// XChaCha20-Poly1305 AEAD, HPKE mode_base over the X-Wing hybrid KEM,
// and the §2.2/§2.4 record_id/symbol-key derivation helpers. HKDF-SHA3-256
// and HMAC-SHA3-256 are added in-module to `kdf` / `hmac`.
#[cfg(feature = "xchacha")]
pub mod xchacha;
#[cfg(feature = "xwing")]
pub mod xwing;

#[cfg(feature = "hpke")]
pub mod hpke;

// Composite ML-DSA-65 with Ed25519, the edition-2 signature (CC 2.6.1.7, #326).
#[cfg(feature = "composite")]
pub mod composite;
// The StreamKeyBinding reader (CC 5.3.3.5): layout, stream id and the
// publisher's composite signature.
#[cfg(feature = "composite")]
pub mod stream_binding;

#[cfg(feature = "scope-privacy")]
pub mod scope_privacy;

pub use error::CryptoError;
pub use hybrid::{
    ClassicalSigner, ClassicalVerifier, HybridSigner, HybridVerifier, PqcSigner, PqcVerifier,
};
pub use types::{
    ClassicalAlgorithm, CryptoKind, HybridSignature, PqcAlgorithm, SignatureMode,
    TaggedClassicalSignature, TaggedPqcSignature, CRYPTO_KIND_CIRIS_V1,
};

#[cfg(feature = "ecdsa-p256")]
pub use ecdsa::{P256Signer, P256Verifier};

#[cfg(feature = "ed25519")]
pub use ed25519::{Ed25519Signer, Ed25519Verifier};

#[cfg(feature = "pqc-ml-dsa")]
pub use ml_dsa::{MlDsa65Signer, MlDsa65Verifier};

// v4.9.0+ (CIRISVerify#55 Gap H): surface the startup health-check
// entry points at the crate root so consumers can run the gate at
// process init without spelling out the module path. Mirrors how the
// signer types are hoisted above; the `random` module itself stays
// module-pathed (`crate::random::{fill,bytes}`) per its existing style.
#[cfg(feature = "random")]
pub use rng_health::{is_rng_failed, run_startup_health_check, RngHealth};

/// Constant-time byte comparison.
///
/// Compares two byte slices in constant time to prevent timing attacks.
/// Returns `true` if the slices are equal, `false` otherwise.
///
/// # Security
///
/// This function MUST be used for all cryptographic comparisons
/// (signatures, MACs, hashes) to prevent timing side-channels.
///
/// Uses the `subtle` crate's `ConstantTimeEq` trait for the comparison.
/// The length check still returns early, but length is typically not secret.
/// For cases where length is secret, callers should pad to equal length.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;

    if a.len() != b.len() {
        // Still early-return on length, but length is typically not secret.
        // For cases where length is secret, callers should pad to equal length.
        return false;
    }
    a.ct_eq(b).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_constant_time_eq_equal() {
        let a = [1u8, 2, 3, 4, 5];
        let b = [1u8, 2, 3, 4, 5];
        assert!(constant_time_eq(&a, &b));
    }

    #[test]
    fn test_constant_time_eq_different() {
        let a = [1u8, 2, 3, 4, 5];
        let b = [1u8, 2, 3, 4, 6];
        assert!(!constant_time_eq(&a, &b));
    }

    #[test]
    fn test_constant_time_eq_different_length() {
        let a = [1u8, 2, 3, 4];
        let b = [1u8, 2, 3, 4, 5];
        assert!(!constant_time_eq(&a, &b));
    }
}
