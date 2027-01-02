//! Hybrid X25519 + ML-KEM-768 KEX — Python wheel surface
//! (CIRISVerify#50).
//!
//! Exposes the responder's half of [`ciris_crypto::hybrid_kex`] to
//! cross-wheel callers. The initiator's half and the classical exchange
//! are Rust only.
//!
//! See [`ciris_crypto::hybrid_kex`] for protocol/algorithm details —
//! this module is a stateless JSON-in/JSON-out marshalling seam over
//! that surface.
//!
//! ## Wire shapes
//!
//! Output:
//! ```json
//! {"session_key": [..32 bytes..]}
//! ```
//!
//! Error output:
//! ```json
//! {"error": {"code": "ALGORITHM_MISMATCH", "message": "..."}}
//! ```
//!
//! ## Opaque-failure discipline
//!
//! Per [`ciris_crypto::hybrid_kex`] §"Opaque-failure discipline":
//! tampered ciphertexts / swapped pubkeys / wrong keys do NOT surface
//! as `KexError` — they produce a different `session_key` and the AEAD
//! layer above this KEX detects the mismatch as a tag failure. This
//! module preserves that discipline: only `AlgorithmMismatch` and
//! `MlKemOnlyRejected` ever return an error envelope; everything else
//! returns a (possibly diverged) session key.

use ciris_crypto::hybrid_kex::{respond_hybrid_with_public, HybridHandshakeMsg, KexError};

use crate::{abi, CirisVerifyError};

/// Map a `KexError` to a typed `{"error": {"code", "message"}}` envelope.
fn kex_error_envelope(e: &KexError) -> serde_json::Value {
    let code = match e {
        KexError::AlgorithmMismatch { .. } => "ALGORITHM_MISMATCH",
        KexError::MlKemOnlyRejected => "MLKEM_ONLY_REJECTED",
        KexError::Crypto(_) => "CRYPTO_ERROR",
        // KexError is #[non_exhaustive] (CIRISVerify#257) so a new upstream
        // variant cannot break this build. It surfaces as a generic code with
        // the real message preserved below, rather than a compile failure in
        // every consumer.
        _ => "KEX_ERROR",
    };
    serde_json::json!({
        "error": {
            "code": code,
            "message": e.to_string(),
        }
    })
}

// =============================================================================
// Hybrid mode
// =============================================================================

/// Respond side: hybrid X25519 + ML-KEM-768 KEX.
///
/// `msg_json` is a serialized [`HybridHandshakeMsg`] (the initiator's
/// `x25519_ephemeral_pub` / `mlkem768_ciphertext` / `algorithm` fields
/// combined into a single JSON object).
///
/// Returns `{"session_key": [..32 bytes..]}` on success, or
/// `{"error": {"code", "message"}}` on a typed `KexError`. Wrong-key
/// / tampered-ciphertext cases produce a (diverged) session key — see
/// the opaque-failure discipline note at the top of this module.
///
/// # Safety
///
/// All `*const u8` pointers MUST point to at least their declared
/// lengths (X25519 priv is implicitly 32 bytes). Out-pointers MUST be
/// valid.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn ciris_verify_kex_respond_hybrid_with_public(
    recipient_x25519_priv: *const u8,
    recipient_mlkem768_priv: *const u8,
    recipient_mlkem768_priv_len: usize,
    recipient_mlkem768_pub: *const u8,
    recipient_mlkem768_pub_len: usize,
    msg_json: *const u8,
    msg_json_len: usize,
    result_out: *mut *mut u8,
    result_len_out: *mut usize,
) -> i32 {
    ffi_guard!("ciris_verify_kex_respond_hybrid_with_public", {
        kex_respond_hybrid_with_public_inner(
            recipient_x25519_priv,
            recipient_mlkem768_priv,
            recipient_mlkem768_priv_len,
            recipient_mlkem768_pub,
            recipient_mlkem768_pub_len,
            msg_json,
            msg_json_len,
            result_out,
            result_len_out,
        )
    })
}

#[allow(clippy::too_many_arguments)]
unsafe fn kex_respond_hybrid_with_public_inner(
    recipient_x25519_priv: *const u8,
    recipient_mlkem768_priv: *const u8,
    recipient_mlkem768_priv_len: usize,
    recipient_mlkem768_pub: *const u8,
    recipient_mlkem768_pub_len: usize,
    msg_json: *const u8,
    msg_json_len: usize,
    result_out: *mut *mut u8,
    result_len_out: *mut usize,
) -> i32 {
    if recipient_x25519_priv.is_null()
        || recipient_mlkem768_priv.is_null()
        || recipient_mlkem768_pub.is_null()
        || msg_json.is_null()
        || result_out.is_null()
        || result_len_out.is_null()
    {
        return CirisVerifyError::InvalidArgument as i32;
    }

    let mut x_priv = zeroize::Zeroizing::new([0u8; 32]);
    x_priv.copy_from_slice(std::slice::from_raw_parts(recipient_x25519_priv, 32));
    let mlkem_priv =
        std::slice::from_raw_parts(recipient_mlkem768_priv, recipient_mlkem768_priv_len);
    let mlkem_pub = std::slice::from_raw_parts(recipient_mlkem768_pub, recipient_mlkem768_pub_len);
    let msg_bytes = std::slice::from_raw_parts(msg_json, msg_json_len);

    let msg: HybridHandshakeMsg = match serde_json::from_slice(msg_bytes) {
        Ok(m) => m,
        Err(_) => return CirisVerifyError::SerializationError as i32,
    };

    match respond_hybrid_with_public(&x_priv, mlkem_priv, mlkem_pub, &msg) {
        Ok(session_key) => {
            let session_key = zeroize::Zeroizing::new(session_key);
            let json = abi::secret_array_json("session_key", session_key.as_ref());
            abi::give_bytes(json.as_bytes(), result_out, result_len_out)
        },
        Err(e) => abi::give_bytes(
            kex_error_envelope(&e).to_string(),
            result_out,
            result_len_out,
        ),
    }
}

// =============================================================================
// Tests
// =============================================================================
//
// Each test drives the FFI exactly as a wheel caller would: marshal
// JSON-in / JSON-out across pointer + length, free with libc::free,
// and decode back to compare. This catches any drift in the
// marshalling layer separate from the Rust-native round-trips already
// covered by `ciris_crypto::hybrid_kex::tests`.

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    /// Helper: read out the malloc'd JSON buffer the FFI returned and
    /// free it via `libc::free` (matching the wheel caller's
    /// `ciris_verify_free` shape — which is also `libc::free`).
    unsafe fn take_json(ptr: *mut u8, len: usize) -> Value {
        let slice = std::slice::from_raw_parts(ptr, len);
        let v: Value = serde_json::from_slice(slice).expect("FFI output is valid JSON");
        libc::free(ptr as *mut libc::c_void);
        v
    }

    /// Helper: extract a `Vec<u8>` from a JSON array of u8.
    fn json_bytes(v: &Value) -> Vec<u8> {
        v.as_array()
            .expect("expected JSON array")
            .iter()
            .map(|n| u8::try_from(n.as_u64().expect("expected u64")).expect("u8 in range"))
            .collect()
    }

    /// Headline: drive an end-to-end hybrid handshake through the FFI.
    /// Initiator and responder MUST land on the same `session_key`.
    #[test]
    fn ffi_hybrid_round_trip_through_byte_path() {
        // Recipient long-term keys (generated via the Rust crate to
        // avoid duplicating its keygen surface here).
        let (rx_x_sk, rx_x_pk) =
            ciris_crypto::x25519::generate_ephemeral_keypair().expect("x25519 keygen");
        let (rx_mlkem_sk, rx_mlkem_pk) =
            ciris_crypto::ml_kem::generate_keypair().expect("ml-kem keygen");

        // --- The initiator, in Rust: the C surface has the responder only.
        let (msg, init_session_key) =
            ciris_crypto::hybrid_kex::initiate_hybrid(&rx_x_pk, &rx_mlkem_pk).unwrap();

        let init_session_key = init_session_key.to_vec();
        // The message as it goes over the wire.
        let msg_bytes = serde_json::to_vec(&msg).unwrap();

        // --- Respond side via FFI.
        let mut resp_out: *mut u8 = std::ptr::null_mut();
        let mut resp_len: usize = 0;
        let rc = unsafe {
            ciris_verify_kex_respond_hybrid_with_public(
                rx_x_sk.as_ptr(),
                rx_mlkem_sk.as_ptr(),
                rx_mlkem_sk.len(),
                rx_mlkem_pk.as_ptr(),
                rx_mlkem_pk.len(),
                msg_bytes.as_ptr(),
                msg_bytes.len(),
                &mut resp_out,
                &mut resp_len,
            )
        };
        assert_eq!(rc, CirisVerifyError::Success as i32);
        let resp_json = unsafe { take_json(resp_out, resp_len) };
        assert!(
            resp_json.get("error").is_none(),
            "unexpected error: {resp_json}"
        );
        let resp_session_key = json_bytes(&resp_json["session_key"]);

        assert_eq!(
            init_session_key, resp_session_key,
            "initiator + responder MUST derive identical session keys"
        );
    }

    /// Algorithm-identifier mismatch on the respond path surfaces as a
    /// typed error envelope, NOT a successful (diverged) session key —
    /// that's the one case `KexError` is allowed to be observable
    /// across the FFI.
    #[test]
    fn ffi_hybrid_algorithm_mismatch_yields_error_envelope() {
        let (rx_x_sk, rx_x_pk) = ciris_crypto::x25519::generate_ephemeral_keypair().unwrap();
        let (rx_mlkem_sk, rx_mlkem_pk) = ciris_crypto::ml_kem::generate_keypair().unwrap();

        let (msg, _init_session_key) =
            ciris_crypto::hybrid_kex::initiate_hybrid(&rx_x_pk, &rx_mlkem_pk).unwrap();

        // Tamper algorithm field to the classical identifier.
        let msg_for_responder = serde_json::json!({
            "algorithm": "classical-x25519-hkdf-sha256-v1",
            "x25519_ephemeral_pub": msg.x25519_ephemeral_pub,
            "mlkem768_ciphertext": msg.mlkem768_ciphertext,
        });
        let msg_bytes = serde_json::to_vec(&msg_for_responder).unwrap();

        let mut resp_out: *mut u8 = std::ptr::null_mut();
        let mut resp_len: usize = 0;
        let rc = unsafe {
            ciris_verify_kex_respond_hybrid_with_public(
                rx_x_sk.as_ptr(),
                rx_mlkem_sk.as_ptr(),
                rx_mlkem_sk.len(),
                rx_mlkem_pk.as_ptr(),
                rx_mlkem_pk.len(),
                msg_bytes.as_ptr(),
                msg_bytes.len(),
                &mut resp_out,
                &mut resp_len,
            )
        };
        assert_eq!(rc, CirisVerifyError::Success as i32);
        let resp_json = unsafe { take_json(resp_out, resp_len) };
        let err = resp_json
            .get("error")
            .expect("algorithm mismatch MUST surface as error envelope");
        assert_eq!(err["code"].as_str().unwrap(), "ALGORITHM_MISMATCH");
    }

    /// Null-pointer inputs are rejected with `InvalidArgument`, NOT a
    /// crash. (FFI safety invariant.)
    #[test]
    fn ffi_rejects_null_inputs() {
        let mut out: *mut u8 = std::ptr::null_mut();
        let mut len: usize = 0;
        let rc = unsafe {
            ciris_verify_kex_respond_hybrid_with_public(
                std::ptr::null(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                &mut out,
                &mut len,
            )
        };
        assert_eq!(rc, CirisVerifyError::InvalidArgument as i32);
    }
}
