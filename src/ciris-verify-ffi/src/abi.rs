//! What every exported function shares: the guard against a panic, the rule
//! that key calls wait for an attestation, how bytes go back to the caller, and
//! how a secret is held while it is here.

use std::any::Any;
use std::sync::atomic::{AtomicUsize, Ordering};

use zeroize::{Zeroize, Zeroizing};

use crate::CirisVerifyError;

/// What a caught panic said.
pub(crate) fn panic_text(panic: &(dyn Any + Send)) -> &str {
    panic
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("unknown panic")
}

/// Runs the body of an exported function that answers a code. A panic must not
/// unwind into foreign code, so it is logged and answered `InternalError`.
macro_rules! ffi_guard {
    ($fn_name:expr, $body:expr) => {{
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| $body)) {
            Ok(code) => code,
            Err(panic) => {
                tracing::error!("PANIC in {}: {}", $fn_name, crate::abi::panic_text(&*panic));
                crate::CirisVerifyError::InternalError as i32
            },
        }
    }};
}

/// [`ffi_guard!`] for a function that answers a pointer: null after a panic.
macro_rules! ffi_guard_ptr {
    ($fn_name:expr, $body:expr) => {{
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| $body)) {
            Ok(ptr) => ptr,
            Err(panic) => {
                tracing::error!("PANIC in {}: {}", $fn_name, crate::abi::panic_text(&*panic));
                std::ptr::null_mut()
            },
        }
    }};
}

/// How many attestations run now. Key calls answer `AttestationInProgress`
/// while one does: an attestation holds the runtime for seconds.
static ATTESTATIONS: AtomicUsize = AtomicUsize::new(0);

/// One running attestation. Key calls wait until the last one is dropped.
pub(crate) struct Attesting(&'static AtomicUsize);

impl Attesting {
    pub(crate) fn begin() -> Self {
        Self::counted_in(&ATTESTATIONS)
    }

    fn counted_in(count: &'static AtomicUsize) -> Self {
        count.fetch_add(1, Ordering::SeqCst);
        Self(count)
    }
}

impl Drop for Attesting {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The code a key call answers while an attestation runs, else `None`.
pub(crate) fn busy(call: &str) -> Option<i32> {
    if ATTESTATIONS.load(Ordering::SeqCst) == 0 {
        return None;
    }
    tracing::warn!("{call}: an attestation is running, answering AttestationInProgress (-100)");
    Some(CirisVerifyError::AttestationInProgress as i32)
}

/// Hands `bytes` to the caller in a buffer of its own, freed with
/// `ciris_verify_free`. The out-pointers are written only on success.
///
/// # Safety
/// `out` and `out_len` are valid for writing.
pub(crate) unsafe fn give_bytes(
    bytes: impl AsRef<[u8]>,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    let bytes = bytes.as_ref();
    // At least one byte: `malloc(0)` may answer null, which reads as a failure.
    let ptr = libc::malloc(bytes.len().max(1)).cast::<u8>();
    if ptr.is_null() {
        tracing::error!("no memory for an answer of {} bytes", bytes.len());
        return CirisVerifyError::InternalError as i32;
    }
    std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
    *out = ptr;
    *out_len = bytes.len();
    CirisVerifyError::Success as i32
}

/// A stored key as 32 bytes, or `None` where it has another length. Both copies
/// are wiped when they go.
pub(crate) fn key32(mut stored: Vec<u8>) -> Option<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0u8; 32]);
    let fits = stored.len() == key.len();
    if fits {
        key.copy_from_slice(&stored);
    }
    stored.zeroize();
    fits.then_some(key)
}

/// `{"<name>":[1,2,…]}` for a secret: written into one buffer that is wiped, as
/// a `serde_json::Value` keeps copies that are not.
pub(crate) fn secret_array_json(name: &str, secret: &[u8]) -> Zeroizing<String> {
    use std::fmt::Write;
    // Room for the whole text, so that it is never moved and left behind.
    let mut json = Zeroizing::new(String::with_capacity(name.len() + 8 + 4 * secret.len()));
    let _ = write!(json, "{{\"{name}\":[");
    for (i, byte) in secret.iter().enumerate() {
        let _ = write!(json, "{}{byte}", if i == 0 { "" } else { "," });
    }
    json.push_str("]}");
    json
}

/// `{"<name>":"<base64>",…}` for secrets, held as [`secret_array_json`] holds
/// one.
pub(crate) fn base64_json(fields: &[(&str, &[u8])]) -> Zeroizing<String> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let room: usize = fields
        .iter()
        .map(|(name, bytes)| name.len() + 6 + bytes.len().div_ceil(3) * 4)
        .sum();
    let mut json = Zeroizing::new(String::with_capacity(room + 2));
    json.push('{');
    for (i, (name, bytes)) in fields.iter().enumerate() {
        if i > 0 {
            json.push(',');
        }
        json.push('"');
        json.push_str(name);
        json.push_str("\":\"");
        STANDARD.encode_string(bytes, &mut json);
        json.push('"');
    }
    json.push('}');
    json
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Of two attestations at once the first to end leaves the key calls
    /// waiting for the other.
    #[test]
    fn key_calls_wait_for_the_last_attestation() {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let first = Attesting::counted_in(&COUNT);
        let second = Attesting::counted_in(&COUNT);
        drop(first);
        assert_eq!(COUNT.load(Ordering::SeqCst), 1);
        drop(second);
        assert_eq!(COUNT.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_panic_in_a_call_is_a_code() {
        let code = ffi_guard!("test", {
            if true {
                panic!("said {}", 7);
            }
            0
        });
        assert_eq!(code, CirisVerifyError::InternalError as i32);
        let ptr: *mut u8 = ffi_guard_ptr!("test", {
            if true {
                panic!("said");
            }
            std::ptr::null_mut()
        });
        assert!(ptr.is_null());
    }

    #[test]
    fn bytes_reach_the_caller_an_empty_answer_included() {
        for bytes in [&b"abc"[..], &b""[..]] {
            let (mut out, mut len) = (std::ptr::null_mut(), usize::MAX);
            assert_eq!(unsafe { give_bytes(bytes, &mut out, &mut len) }, 0);
            assert!(!out.is_null());
            assert_eq!(unsafe { std::slice::from_raw_parts(out, len) }, bytes);
            unsafe { libc::free(out.cast()) };
        }
    }

    #[test]
    fn a_stored_key_is_thirty_two_bytes() {
        assert_eq!(*key32(vec![7; 32]).unwrap(), [7; 32]);
        assert!(key32(vec![7; 31]).is_none());
        assert!(key32(vec![7; 33]).is_none());
    }

    /// The two secret writers give the JSON the library gave before, and never
    /// outgrow the buffer they began with.
    #[test]
    fn a_secret_is_written_as_the_same_json_in_one_buffer() {
        for secret in [vec![0u8; 32], vec![255; 32], (0..32).collect(), vec![]] {
            let json = secret_array_json("dek", &secret);
            let value: serde_json::Value = serde_json::from_str(&json).unwrap();
            assert_eq!(value, serde_json::json!({ "dek": secret }));
            assert_eq!(json.capacity(), 3 + 8 + 4 * secret.len());
        }
        let (a, b) = ([1u8; 32], [2u8; 1184]);
        let json = base64_json(&[("a", &a), ("bb", &b)]);
        let (room, value): (_, serde_json::Value) =
            (json.capacity(), serde_json::from_str(&json).unwrap());
        assert!(json.len() <= room && room <= 2 + 7 + 44 + 8 + 1580);
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        assert_eq!(
            value,
            serde_json::json!({ "a": STANDARD.encode(a), "bb": STANDARD.encode(b) })
        );
    }
}
