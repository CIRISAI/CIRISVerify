//! The agent's recovery copy through the C surface
//! (`ciris_keyring::recovery_copy`).
//!
//! A host shows the person a place to keep a file and asks for a password. Both
//! calls answer with JSON and return 0 where the answer says what happened,
//! refusals included: `{"error": <one word>, "detail": <a sentence>}`, where the
//! word is one of `password_too_short`, `not_a_copy`, `unknown_form`, `damaged`,
//! `wrong_password`, `holds_another_key`, `holds_unread_key` and `keyring`. Below
//! 0 the call was not made.

use super::*;
use ciris_keyring::recovery_copy::RecoveryCopyError;

/// The answer to a call: `member` with its value, or why not.
fn answer(call: &str, member: &str, result: Result<String, RecoveryCopyError>) -> String {
    match result {
        Ok(value) => serde_json::json!({ member: value }),
        Err(e) => {
            tracing::warn!(call, reason = e.token(), "{e}");
            serde_json::json!({ "error": e.token(), "detail": e.to_string() })
        },
    }
    .to_string()
}

unsafe fn text<'a>(data: *const u8, len: usize) -> Option<&'a str> {
    if data.is_null() {
        return None;
    }
    std::str::from_utf8(std::slice::from_raw_parts(data, len)).ok()
}

/// Make a recovery copy: the agent's Ed25519 key under a password of at least 12
/// characters.
///
/// Answers `{"copy": <text>}`. The text is a file for the person to keep off
/// this machine; whoever has it can try passwords for as long as they like.
/// Neither a key stored under a name nor a wallet seed is in it. Takes a second
/// or so, longer on a slow phone.
///
/// # Arguments
///
/// * `handle` - Handle from `ciris_verify_init`
/// * `password`, `password_len` - The password, UTF-8
/// * `result_out`, `result_len_out` - The JSON; free it with `ciris_verify_free`
///
/// # Returns
///
/// 0 with an answer, negative where the call was not made.
///
/// # Safety
///
/// - `handle` must be a valid handle from `ciris_verify_init`
/// - `password` must point to `password_len` readable bytes
/// - `result_out` and `result_len_out` must be valid pointers
#[no_mangle]
pub unsafe extern "C" fn ciris_verify_recovery_copy_export(
    handle: *mut CirisVerifyHandle,
    password: *const u8,
    password_len: usize,
    result_out: *mut *mut u8,
    result_len_out: *mut usize,
) -> i32 {
    ffi_guard!("ciris_verify_recovery_copy_export", {
        if ATTESTATION_RUNNING.load(Ordering::SeqCst) {
            return CirisVerifyError::AttestationInProgress as i32;
        }
        if handle.is_null() || result_out.is_null() || result_len_out.is_null() {
            return CirisVerifyError::InvalidArgument as i32;
        }
        let Some(password) = text(password, password_len) else {
            return CirisVerifyError::InvalidArgument as i32;
        };
        let made = (*handle).ed25519_signer.export_recovery_copy(password);
        write_json_out(
            &answer("recovery_copy_export", "copy", made),
            result_out,
            result_len_out,
        )
    })
}

/// Take the agent's key back from a recovery copy.
///
/// Answers `{"public_key": <hex>}`, the key now in use. A home that holds
/// another key keeps it and answers `holds_another_key`, unless `replace` is 1:
/// ask the person first, because what is replaced is gone unless they have a copy
/// of it.
///
/// # Arguments
///
/// * `handle` - Handle from `ciris_verify_init`
/// * `copy`, `copy_len` - The file's text, UTF-8
/// * `password`, `password_len` - The password, UTF-8
/// * `replace` - 1 to replace another key on the person's word; anything else
///   replaces none
/// * `result_out`, `result_len_out` - The JSON; free it with `ciris_verify_free`
///
/// # Returns
///
/// 0 with an answer, negative where the call was not made.
///
/// # Safety
///
/// - `handle` must be a valid handle from `ciris_verify_init`
/// - `copy` and `password` must point to as many readable bytes as stated
/// - `result_out` and `result_len_out` must be valid pointers
#[no_mangle]
pub unsafe extern "C" fn ciris_verify_recovery_copy_import(
    handle: *mut CirisVerifyHandle,
    copy: *const u8,
    copy_len: usize,
    password: *const u8,
    password_len: usize,
    replace: i32,
    result_out: *mut *mut u8,
    result_len_out: *mut usize,
) -> i32 {
    ffi_guard!("ciris_verify_recovery_copy_import", {
        if ATTESTATION_RUNNING.load(Ordering::SeqCst) {
            return CirisVerifyError::AttestationInProgress as i32;
        }
        if handle.is_null() || result_out.is_null() || result_len_out.is_null() {
            return CirisVerifyError::InvalidArgument as i32;
        }
        let (Some(copy), Some(password)) = (text(copy, copy_len), text(password, password_len))
        else {
            return CirisVerifyError::InvalidArgument as i32;
        };
        let taken = (*handle)
            .ed25519_signer
            .import_recovery_copy(copy, password, replace == 1)
            .map(hex::encode);
        write_json_out(
            &answer("recovery_copy_import", "public_key", taken),
            result_out,
            result_len_out,
        )
    })
}
