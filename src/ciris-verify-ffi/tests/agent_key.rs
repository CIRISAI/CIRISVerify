//! The agent's key through the C surface: no call makes another key where one
//! is here and does not open.
//!
//! One test, because the home is named by an environment variable of the
//! process.

use ciris_verify_ffi::*;
use std::path::Path;

unsafe fn status(handle: *mut CirisVerifyHandle) -> serde_json::Value {
    let mut out = std::ptr::null_mut();
    assert_eq!(ciris_verify_agent_key_status(handle, &mut out), 0);
    let json = serde_json::from_slice(std::ffi::CStr::from_ptr(out).to_bytes()).unwrap();
    ciris_verify_free_string(out);
    json
}

unsafe fn public_key(handle: *mut CirisVerifyHandle) -> Option<Vec<u8>> {
    let (mut data, mut len) = (std::ptr::null_mut(), 0);
    if ciris_verify_get_ed25519_public_key(handle, &mut data, &mut len) != 0 {
        return None;
    }
    let key = std::slice::from_raw_parts(data, len).to_vec();
    ciris_verify_free(data.cast());
    Some(key)
}

/// The full attestation, with no wait on the network.
unsafe fn attest(handle: *mut CirisVerifyHandle) -> serde_json::Value {
    let request = serde_json::json!({
        "challenge": vec![7u8; 32],
        "skip_file_integrity": true,
        "skip_audit": true,
        "network_timeout_ms": 0,
    })
    .to_string();
    let (mut data, mut len) = (std::ptr::null_mut(), 0);
    let ret =
        ciris_verify_run_attestation(handle, request.as_ptr(), request.len(), &mut data, &mut len);
    assert_eq!(ret, 0);
    let json = serde_json::from_slice(std::slice::from_raw_parts(data, len)).unwrap();
    ciris_verify_free(data.cast());
    json
}

/// Every file of the agent's key in `home`, with its bytes.
fn key_files(home: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<_> = std::fs::read_dir(home)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter_map(|path| {
            let name = path.file_name()?.to_str()?.to_string();
            (name.starts_with("agent_signing") && !name.contains("wallet"))
                .then(|| (name, std::fs::read(&path).unwrap()))
        })
        .collect();
    files.sort();
    files
}

#[test]
fn no_call_makes_a_key_beside_one_that_does_not_open() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    for (name, value) in [
        ("CIRIS_DATA_DIR", home),
        ("HOME", home),
        ("XDG_DATA_HOME", home),
        // No TPM, whatever this machine has.
        ("CIRIS_TPM_PLUGIN", Path::new("/nonexistent/plugin.so")),
    ] {
        std::env::set_var(name, value);
    }
    std::env::remove_var("CIRIS_KEY_PATH");

    unsafe {
        // A home with no key: the first attestation makes one, in a file.
        let handle = ciris_verify_init();
        assert!(!handle.is_null());
        assert_eq!(ciris_verify_has_key(handle), 0);
        assert_eq!(status(handle)["custody"], "none");
        let attestation = attest(handle);
        let key = &attestation["key_attestation"];
        assert_eq!(key["key_type"], "ephemeral");
        assert_eq!(key["storage_mode"], "Software");
        assert_eq!(key["hardware_backed"], false);
        assert_eq!(
            attestation["self_verification"]["registry_manifests"],
            "no_answer"
        );
        let first = public_key(handle).unwrap();
        let now = status(handle);
        assert_eq!(now["custody"], "plain_file");
        assert_eq!(now["plain_key_file_matches"], true);
        // The file is the only copy, so it is not removed.
        assert_eq!(ciris_verify_remove_plain_key_file(handle, 0), -1);
        assert!(ciris_verify_remove_plain_key_file(handle, 1) < 0);
        ciris_verify_destroy(handle);

        // The same key at the next start.
        let handle = ciris_verify_init();
        assert_eq!(ciris_verify_generate_key(handle), 0);
        assert_eq!(public_key(handle).unwrap(), first);
        ciris_verify_destroy(handle);

        // A home whose key a TPM sealed, on a start that does not reach it.
        std::fs::remove_file(home.join("agent_signing.key")).unwrap();
        for name in ["tpmplugin_seal", "ed25519_seed.tpmp_blob"] {
            std::fs::write(home.join(format!("agent_signing-sealed.{name}")), b"sealed").unwrap();
        }
        // A key file of an earlier place is no reason to take another key.
        std::fs::create_dir(home.join(".ciris")).unwrap();
        std::fs::write(home.join(".ciris/agent_signing.key"), [9u8; 32]).unwrap();
        let before = key_files(home);

        for _ in 0..2 {
            let handle = ciris_verify_init();
            assert!(!handle.is_null());
            assert_eq!(ciris_verify_has_key(handle), 1);
            assert!(ciris_verify_generate_key(handle) < 0);
            assert!(public_key(handle).is_none());
            assert!(ciris_verify_import_key(handle, [3u8; 32].as_ptr(), 32) < 0);
            let (mut data, mut len) = (std::ptr::null_mut(), 0);
            assert!(ciris_verify_sign_ed25519(handle, b"m".as_ptr(), 1, &mut data, &mut len) < 0);
            assert!(
                ciris_verify_export_attestation(
                    handle,
                    [7u8; 32].as_ptr(),
                    32,
                    &mut data,
                    &mut len
                ) < 0
            );
            let attestation = attest(handle);
            let key = &attestation["key_attestation"];
            assert_eq!(key["key_type"], "none");
            assert_eq!(key["storage_mode"], "TPM, does not open");
            assert_eq!(key["has_valid_signature"], false);
            assert_eq!(key["hardware_backed"], false);
            assert_eq!(key["ed25519_fingerprint"], "");
            assert_eq!(attestation["valid"], false);
            assert!(attestation["errors"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e.as_str().unwrap().contains("does not open")));
            let now = status(handle);
            assert_eq!(
                (&now["present"], &now["usable"], &now["custody"]),
                (&true.into(), &false.into(), &"tpm".into())
            );
            assert!(now["reason"].is_string());
            ciris_verify_destroy(handle);
            assert_eq!(key_files(home), before, "nothing on disk changed");
        }
    }
}
