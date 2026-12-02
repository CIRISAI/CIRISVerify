//! The surfaces Persist, Server and the Agent call, named with their
//! signatures where they are plain functions, so a change to one fails to
//! compile here (CIRISVerify#376 item 3: kept as at 23.10). The FFI symbol
//! inventory is checked by `scripts/check-ffi-link-anchor.sh`.
#![cfg(feature = "host")]

use ciris_crypto::composite::CompositePublicKey;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::disclosure::Disclosed;
use ciris_verify_core::edition2::room::{RoomError, SEAT_NONCE_LEN};
use ciris_verify_core::edition2::{Digest32, Invalid, KeyDirectory, Verdict};

#[test]
fn edition2_and_namespace_surfaces() {
    // Persist's door: a disclosure set against `redacted_claim_keys`.
    let _: fn(&Value, &[Value]) -> Result<Vec<Disclosed>, Invalid> =
        ciris_verify_core::edition2::disclosure::open;
    let _: fn(&[u8], &dyn KeyDirectory) -> Verdict =
        ciris_verify_core::edition2::verify_row_statement;
    let _: fn(&CompositePublicKey) -> Digest32 = ciris_verify_core::edition2::thumbprint;
    let _: fn(&Digest32) -> String = ciris_verify_core::edition2::identity_ref;
    let _: fn(&str) -> Option<Digest32> = ciris_verify_core::edition2::identity_ref_thumbprint;
    let _: fn(&str, &Digest32, &str, &[u8; SEAT_NONCE_LEN]) -> Result<Digest32, RoomError> =
        ciris_verify_core::edition2::room::seat_commitment;
    let _: u64 = ciris_verify_core::edition2::EDITION;
    let _ = ciris_verify_core::edition2::keys::KeyRecordDirectory::new;
    let _ = ciris_verify_core::edition2::fedcode::FEDCODE_E2_PREFIX;
    let _ = ciris_verify_core::cde::encode;
    let _ = ciris_verify_core::cde::decode;
    let _: fn(&str) -> String = ciris_verify_core::namespace_match::family_id;
    let _: fn(
        &str,
    ) -> Result<
        ciris_verify_core::namespace_match::Resolved,
        ciris_verify_core::namespace_match::Refusal,
    > = ciris_verify_core::namespace_match::resolve;
}

#[test]
// The signatures are spelled out in full: that is what this test pins.
#[allow(clippy::type_complexity)]
fn server_surfaces() {
    use ciris_verify_core::fedcode::{FedCode, FedCodeError, FedKind};
    let _: fn(&str, &[u8]) -> String = ciris_verify_core::fedcode::derive_key_id;
    let _: fn(&str) -> Result<FedCode, FedCodeError> = ciris_verify_core::fedcode::decode;
    let _ = FedKind::User;
    let _: fn(&str, &[String], &[u8], &[u8]) -> Option<[u8; 16]> =
        ciris_verify_core::transport_binding::compute_destination_hash;
    let _ = ciris_verify_core::threshold::verify_founder_quorum;
    let _ = ciris_verify_core::substrate::preimage::Preimage::new;
    let _ = std::any::type_name::<dyn ciris_verify_core::self_at_login::SelfSigner>();
    let _ = std::any::type_name::<ciris_verify_core::self_at_login::HardwareRootedIdentity>();
    let _ = ciris_verify_core::federation_self_record::produce_self_key_record;
    let _ = ciris_verify_core::federation_identity::create_federation_identity;
    let _: fn(
        &[u8],
        &[&[u8]],
        &[u8],
        &[u8],
        &[u8],
    ) -> Result<
        ciris_verify_core::device_attestation::AndroidAttestationVerdict,
        ciris_verify_core::device_attestation::AndroidAttestationError,
    > = ciris_verify_core::device_attestation::verify_android_key_attestation;
    let _: fn() -> std::path::PathBuf = ciris_verify_core::ceg_outbox::keys_dir;
    let _ = std::any::type_name::<ciris_verify_core::accord_custody_attestation::CustodyError>();
    let _ = ciris_verify_core::accord_custody_attestation::verify_yubikey_piv_attestation;
}
