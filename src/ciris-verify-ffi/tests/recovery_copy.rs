//! A recovery copy through the C surface: one home makes it and another takes
//! it.
//!
//! One test, because the home is named by an environment variable of the
//! process.

use ciris_verify_ffi::*;
use std::path::Path;

const WORD: &[u8] = b"correct horse battery";

/// The JSON of a call, or its code where it was not made.
unsafe fn answer(
    call: impl FnOnce(*mut *mut u8, *mut usize) -> i32,
) -> Result<serde_json::Value, i32> {
    let (mut data, mut len) = (std::ptr::null_mut(), 0);
    let code = call(&mut data, &mut len);
    if code != 0 {
        assert!(data.is_null());
        return Err(code);
    }
    let json = serde_json::from_slice(std::slice::from_raw_parts(data, len)).unwrap();
    ciris_verify_free(data.cast());
    Ok(json)
}

unsafe fn export(handle: *mut CirisVerifyHandle, word: &[u8]) -> Result<serde_json::Value, i32> {
    answer(|data, len| {
        ciris_verify_recovery_copy_export(handle, word.as_ptr(), word.len(), data, len)
    })
}

unsafe fn import(
    handle: *mut CirisVerifyHandle,
    copy: &str,
    word: &[u8],
    replace: i32,
) -> Result<serde_json::Value, i32> {
    answer(|data, len| {
        ciris_verify_recovery_copy_import(
            handle,
            copy.as_ptr(),
            copy.len(),
            word.as_ptr(),
            word.len(),
            replace,
            data,
            len,
        )
    })
}

unsafe fn public_key(handle: *mut CirisVerifyHandle) -> String {
    let (mut data, mut len) = (std::ptr::null_mut(), 0);
    assert_eq!(
        ciris_verify_get_ed25519_public_key(handle, &mut data, &mut len),
        0
    );
    let key = hex::encode(std::slice::from_raw_parts(data, len));
    ciris_verify_free(data.cast());
    key
}

unsafe fn start(home: &Path) -> *mut CirisVerifyHandle {
    for name in ["CIRIS_DATA_DIR", "HOME", "XDG_DATA_HOME"] {
        std::env::set_var(name, home);
    }
    // No TPM, whatever this machine has.
    std::env::set_var("CIRIS_TPM_PLUGIN", "/nonexistent/plugin.so");
    std::env::remove_var("CIRIS_KEY_PATH");
    let handle = ciris_verify_init();
    assert!(!handle.is_null());
    handle
}

#[test]
fn a_copy_made_in_one_home_is_taken_in_another() {
    let (old, new) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    unsafe {
        let handle = start(old.path());
        // No key, and asking for a copy makes none.
        assert_eq!(export(handle, WORD).unwrap()["error"], "keyring");
        assert_eq!(ciris_verify_has_key(handle), 0);

        assert_eq!(ciris_verify_generate_key(handle), 0);
        let key = public_key(handle);
        assert_eq!(
            export(handle, b"short").unwrap()["error"],
            "password_too_short"
        );
        assert_eq!(export(handle, &[0xff; 20]), Err(-1));
        assert_eq!(export(std::ptr::null_mut(), WORD), Err(-1));
        let made = export(handle, WORD).unwrap();
        let copy = made["copy"].as_str().unwrap();
        let file: serde_json::Value = serde_json::from_str(copy).unwrap();
        assert_eq!(file["public_key"], key.as_str());
        ciris_verify_destroy(handle);

        // Another home, which already has a key of its own.
        let handle = start(new.path());
        assert_eq!(ciris_verify_generate_key(handle), 0);
        let own = public_key(handle);
        assert_ne!(own, key);
        for (text, word, replace, error) in [
            (copy, &b"another password"[..], 1, "wrong_password"),
            (&copy[..300], WORD, 1, "damaged"),
            ("{}", WORD, 1, "not_a_copy"),
            (copy, WORD, 0, "holds_another_key"),
            // Only 1 is the person's word.
            (copy, WORD, 2, "holds_another_key"),
        ] {
            let refused = import(handle, text, word, replace).unwrap();
            assert_eq!(refused["error"], error);
            assert!(refused["detail"].as_str().is_some_and(|d| !d.is_empty()));
            assert_eq!(public_key(handle), own);
        }
        assert_eq!(
            import(handle, copy, WORD, 1).unwrap()["public_key"],
            key.as_str()
        );
        assert_eq!(public_key(handle), key);
        ciris_verify_destroy(handle);

        // The same key at the next start.
        let handle = start(new.path());
        assert_eq!(public_key(handle), key);
        ciris_verify_destroy(handle);
    }
}
