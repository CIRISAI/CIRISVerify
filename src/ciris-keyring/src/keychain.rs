//! What the two Apple keychain backends share (CIRISVerify#411): the name a
//! wrapper key is stored under, what a keychain status means for the caller,
//! and whether a call is waiting for the keychain to answer.
//!
//! Nothing here calls the Security framework, so all of it is compiled and
//! tested on every platform.

// Only the Apple backends call most of this; the tests cover it everywhere.
#![cfg_attr(not(any(target_os = "ios", target_os = "macos")), allow(dead_code))]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::error::KeyringError;

/// `errSecItemNotFound`: the keychain was read and holds no such item.
pub(crate) const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

/// `errSecMissingEntitlement`: this process may not use the data-protection
/// keychain, where Secure Enclave keys live.
pub(crate) const ERR_SEC_MISSING_ENTITLEMENT: i32 = -34018;

/// Whether each home has its own name in the keychain. On macOS every program
/// of a user shares one login keychain. An iOS app has its own.
pub(crate) const NAME_PER_HOME: bool = cfg!(target_os = "macos");

/// The name (application tag) of the wrapper key that protects `alias`'s files
/// in `storage_dir`.
///
/// - A home with an id file: `{alias}{suffix}.{id}`.
/// - A home without one that already holds encrypted files (`holds_files`):
///   `{alias}{suffix}`, the shared name those files were encrypted under.
/// - A new home: an id is drawn, stored, and used from then on.
///
/// The id is random and stored beside the files, not derived from the path, so
/// a home that is moved or renamed keeps its key.
///
/// # Errors
/// [`KeyringError::StorageFailed`] if the id cannot be read, is not an id, or
/// cannot be stored: a guessed name would lead to a second key.
pub(crate) fn wrapper_tag(
    alias: &str,
    suffix: &str,
    storage_dir: &Path,
    holds_files: bool,
    name_per_home: bool,
) -> Result<String, KeyringError> {
    let shared = format!("{alias}{suffix}");
    if !name_per_home {
        return Ok(shared);
    }
    let path = id_path(alias, suffix, storage_dir);
    if let Some(id) = read_id(&path)? {
        return Ok(format!("{shared}.{id}"));
    }
    if holds_files {
        return Ok(shared);
    }
    let id = store_new_id(&path)?;
    Ok(format!("{shared}.{id}"))
}

fn id_path(alias: &str, suffix: &str, storage_dir: &Path) -> PathBuf {
    storage_dir.join(format!("{alias}.{}_id", suffix.trim_start_matches('_')))
}

fn read_id(path: &Path) -> Result<Option<String>, KeyringError> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(KeyringError::StorageFailed {
                reason: format!("cannot read the keychain id {}: {e}", path.display()),
            })
        },
    };
    let is_id = text.len() == 32
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !is_id {
        return Err(KeyringError::StorageFailed {
            reason: format!("{} does not hold a keychain id", path.display()),
        });
    }
    Ok(Some(text))
}

/// Draw an id and store it, unless another process stored one first: then that
/// one is the home's. The file appears under its name complete or not at all.
fn store_new_id(path: &Path) -> Result<String, KeyringError> {
    let failed = |what: &str, e: std::io::Error| KeyringError::StorageFailed {
        reason: format!("cannot {what} the keychain id {}: {e}", path.display()),
    };
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| failed("make the directory of", e))?;
    }

    let mut raw = [0u8; 16];
    crate::mint_key_material(&mut raw, "a keychain id")?;
    let id = hex::encode(raw);

    let mut temporary = path.as_os_str().to_owned();
    temporary.push(format!(".{id}.tmp"));
    let temporary = PathBuf::from(temporary);
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .and_then(|mut file| {
            file.write_all(id.as_bytes())?;
            file.sync_all()
        });
    // A hard link never replaces a file that is already there.
    let linked = written.and_then(|()| std::fs::hard_link(&temporary, path));
    let _ = std::fs::remove_file(&temporary);
    match linked {
        Ok(()) => Ok(id),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            read_id(path)?.ok_or_else(|| failed("read back", e))
        },
        Err(e) => Err(failed("store", e)),
    }
}

static CREATION: Mutex<()> = Mutex::new(());

/// The one right in this process to create a key. Hold it from the question
/// whether the key exists to the end of its creation.
///
/// Two keys created at the same moment in one process make one of the calls
/// fail on macOS (`errSecItemNotFound`, "failed to generate CDSA key"), and
/// the key it made stays behind unused. A new home creates several keys at its
/// first start, from more than one thread. Held from the question on, it also
/// keeps two storages of one home from each creating a key under one name.
pub(crate) fn creation() -> MutexGuard<'static, ()> {
    CREATION.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a keychain query's nonzero `status` means for the key `tag`.
///
/// [`KeyringError::KeyNotFound`] is the one answer a caller may create a key
/// on. It is given where the keychain says there is no such item. It is also
/// given to a process without the entitlement when the home holds no encrypted
/// files: there is then no key to lose. Every other status (a locked keychain,
/// a refused permission) says nothing about whether the key exists, so it is
/// [`KeyringError::StorageFailed`].
pub(crate) fn query_error(tag: &str, status: i32, holds_files: bool) -> KeyringError {
    let absent =
        status == ERR_SEC_ITEM_NOT_FOUND || (status == ERR_SEC_MISSING_ENTITLEMENT && !holds_files);
    if absent {
        KeyringError::KeyNotFound {
            alias: tag.to_string(),
        }
    } else {
        KeyringError::StorageFailed {
            reason: format!(
                "the keychain did not give out the key {tag} (OSStatus {status}); the key may \
                 exist, so none is created in its place"
            ),
        }
    }
}

/// `sealed`, once `open` has given `plaintext` back from it.
///
/// Sealing uses the public half of the wrapper key and needs nobody's
/// permission. Opening uses the private half, and for a key another program
/// made, macOS asks the person first. A secret sealed under such a key looked
/// stored, and the question came at the next start, when a refusal lost it
/// (CIRISVerify#411). So the backends open what they sealed before they write
/// it: the question comes while the person is there and the caller still has
/// the secret, and a refusal is an error that leaves the earlier file as it is.
///
/// # Errors
/// [`KeyringError::StorageFailed`] if the sealed bytes do not open to
/// `plaintext`.
pub(crate) fn opened_once(
    tag: &str,
    plaintext: &[u8],
    sealed: Vec<u8>,
    open: impl FnOnce(&[u8]) -> Result<Vec<u8>, KeyringError>,
) -> Result<Vec<u8>, KeyringError> {
    let failed = |why: String| KeyringError::StorageFailed {
        reason: format!(
            "a secret sealed under {tag} did not open again, so it was not written: {why}"
        ),
    };
    let mut opened = open(&sealed).map_err(|e| failed(e.to_string()))?;
    let same = opened == plaintext;
    opened.fill(0);
    if same {
        Ok(sealed)
    } else {
        Err(failed("it opened to other bytes".into()))
    }
}

/// A call that is waiting for the keychain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeychainWait {
    /// The name of the key asked for.
    pub key: String,
    /// How long the call has been waiting.
    pub waiting: Duration,
}

struct Asked {
    ticket: u64,
    key: String,
    since: Instant,
}

struct Asks {
    next_ticket: u64,
    open: Vec<Asked>,
    /// The keys whose first question has been logged.
    announced: Vec<String>,
}

static ASKS: Mutex<Asks> = Mutex::new(Asks {
    next_ticket: 0,
    open: Vec::new(),
    announced: Vec::new(),
});

/// The keychain call of this process that has waited longest, if one is
/// waiting now.
///
/// macOS may put a permission question to the person at the computer, and the
/// call that caused it returns only after the answer. An application asks this
/// from another thread and, after a second or two, says that macOS is waiting
/// for them. An ordinary call is over in milliseconds. `None` on platforms
/// without a keychain.
#[must_use]
pub fn keychain_wait() -> Option<KeychainWait> {
    let asks = ASKS.lock().unwrap_or_else(PoisonError::into_inner);
    asks.open
        .iter()
        .min_by_key(|asked| asked.since)
        .map(|asked| KeychainWait {
            key: asked.key.clone(),
            waiting: asked.since.elapsed(),
        })
}

/// An open question to the keychain; dropping it closes the question.
#[must_use]
pub(crate) struct Asking {
    ticket: u64,
}

/// Say, before the call, that the keychain is about to be asked for `key`.
pub(crate) fn asking(key: &str) -> Asking {
    let (ticket, first) = {
        let mut asks = ASKS.lock().unwrap_or_else(PoisonError::into_inner);
        let ticket = asks.next_ticket;
        asks.next_ticket += 1;
        asks.open.push(Asked {
            ticket,
            key: key.to_string(),
            since: Instant::now(),
        });
        let first = !asks.announced.iter().any(|k| k == key);
        if first {
            asks.announced.push(key.to_string());
        }
        (ticket, first)
    };
    if first {
        tracing::info!(
            key,
            "asking the keychain for a key; macOS may ask the person at this computer for \
             permission, and nothing continues here until they answer"
        );
    }
    Asking { ticket }
}

impl Drop for Asking {
    fn drop(&mut self) {
        let closed = {
            let mut asks = ASKS.lock().unwrap_or_else(PoisonError::into_inner);
            asks.open
                .iter()
                .position(|asked| asked.ticket == self.ticket)
                .map(|at| asks.open.swap_remove(at))
        };
        if let Some(asked) = closed {
            let waited = asked.since.elapsed();
            if waited >= Duration::from_secs(2) {
                tracing::info!(
                    key = %asked.key,
                    waited_ms = u64::try_from(waited.as_millis()).unwrap_or(u64::MAX),
                    "the keychain answered"
                );
            }
        }
    }
}

/// What the tests that run on a real Mac share.
#[cfg(all(test, target_os = "macos"))]
pub(crate) mod mac_tests {
    use std::collections::BTreeSet;
    use std::sync::Mutex;

    use core_foundation::base::TCFType;
    use core_foundation::boolean::CFBoolean;
    use core_foundation::data::CFData;
    use core_foundation::dictionary::CFMutableDictionary;
    use core_foundation::string::CFString;
    use core_foundation_sys::string::CFStringRef;

    /// An alias no home and no other run uses.
    pub(crate) fn alias() -> String {
        let mut draw = [0u8; 8];
        crate::mint_key_material(&mut draw, "a test alias").unwrap();
        format!("ciris-verify-test-{}", hex::encode(draw))
    }

    /// The keys a test made. They are removed when it ends, passed or failed.
    #[derive(Default)]
    pub(crate) struct Made(Mutex<BTreeSet<String>>);

    impl Made {
        pub(crate) fn note(&self, tag: &str) {
            assert!(tag.starts_with("ciris-verify-test-"), "{tag}");
            self.0.lock().unwrap().insert(tag.to_string());
        }

        pub(crate) fn names(&self) -> BTreeSet<String> {
            self.0.lock().unwrap().clone()
        }
    }

    impl Drop for Made {
        fn drop(&mut self) {
            use security_framework_sys::keychain_item::SecItemDelete;

            for name in self
                .0
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
            {
                let query = named(name);
                // Until none is left: a name can hold more than one key.
                // SAFETY: the query outlives the call.
                while unsafe { SecItemDelete(query.as_concrete_TypeRef()) } == 0 {}
            }
        }
    }

    /// How many keys the keychain holds under `name`.
    pub(crate) fn keys_named(name: &str) -> isize {
        use core_foundation_sys::array::{CFArrayGetCount, CFArrayGetTypeID};
        use core_foundation_sys::base::{CFGetTypeID, CFRelease, CFTypeRef};
        use security_framework_sys::item::{kSecMatchLimit, kSecReturnAttributes};
        use security_framework_sys::keychain_item::SecItemCopyMatching;

        extern "C" {
            static kSecMatchLimitAll: CFStringRef;
        }

        let mut query = named(name);
        // SAFETY: the query outlives the call; `result` is owned here and
        // released once, after it is last read; the constants are CFStrings
        // the Security framework exports.
        unsafe {
            query.set(
                CFString::wrap_under_get_rule(kSecReturnAttributes).as_CFTypeRef(),
                CFBoolean::true_value().as_CFTypeRef(),
            );
            query.set(
                CFString::wrap_under_get_rule(kSecMatchLimit).as_CFTypeRef(),
                CFString::wrap_under_get_rule(kSecMatchLimitAll).as_CFTypeRef(),
            );
            let mut result: CFTypeRef = std::ptr::null();
            let status = SecItemCopyMatching(query.as_concrete_TypeRef(), &mut result);
            if status == super::ERR_SEC_ITEM_NOT_FOUND {
                return 0;
            }
            assert_eq!(status, 0);
            assert_eq!(CFGetTypeID(result), CFArrayGetTypeID());
            let count = CFArrayGetCount(result.cast());
            CFRelease(result);
            count
        }
    }

    /// A query for the keys under `name`.
    fn named(name: &str) -> CFMutableDictionary {
        use security_framework_sys::item::{kSecClass, kSecClassKey};

        extern "C" {
            static kSecAttrApplicationTag: CFStringRef;
        }

        let tag = CFData::from_buffer(name.as_bytes());
        let mut query = CFMutableDictionary::new();
        // SAFETY: the constants are CFStrings the Security framework exports.
        unsafe {
            query.set(
                CFString::wrap_under_get_rule(kSecClass).as_CFTypeRef(),
                CFString::wrap_under_get_rule(kSecClassKey).as_CFTypeRef(),
            );
            query.set(
                CFString::wrap_under_get_rule(kSecAttrApplicationTag).as_CFTypeRef(),
                tag.as_CFTypeRef(),
            );
        }
        query
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SUFFIX: &str = "_blob_ecies_wrapper";

    fn tag(dir: &Path, holds_files: bool) -> Result<String, KeyringError> {
        wrapper_tag("named_keys", SUFFIX, dir, holds_files, true)
    }

    #[test]
    fn two_new_homes_get_two_names_and_each_keeps_its_own() {
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (first, second) = (tag(a.path(), false).unwrap(), tag(b.path(), false).unwrap());
        assert_ne!(first, second);
        assert!(first.starts_with("named_keys_blob_ecies_wrapper."));
        // Reopened, before and after it holds files.
        assert_eq!(tag(a.path(), false).unwrap(), first);
        assert_eq!(tag(a.path(), true).unwrap(), first);
        let left: Vec<_> = std::fs::read_dir(a.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(left, ["named_keys.blob_ecies_wrapper_id"]);
    }

    #[test]
    fn a_home_that_already_holds_files_keeps_the_shared_name() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            tag(dir.path(), true).unwrap(),
            "named_keys_blob_ecies_wrapper"
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn a_moved_home_keeps_its_name() {
        let root = tempfile::tempdir().unwrap();
        let (before, after) = (root.path().join("before"), root.path().join("after"));
        let name = tag(&before, false).unwrap();
        std::fs::rename(&before, &after).unwrap();
        assert_eq!(tag(&after, true).unwrap(), name);
    }

    #[test]
    fn where_the_keychain_is_the_apps_own_the_name_is_the_shared_one() {
        let dir = tempfile::tempdir().unwrap();
        let name = wrapper_tag("named_keys", SUFFIX, dir.path(), false, false).unwrap();
        assert_eq!(name, "named_keys_blob_ecies_wrapper");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn the_two_keys_of_one_alias_have_their_own_ids() {
        let dir = tempfile::tempdir().unwrap();
        let of = |suffix| wrapper_tag("agent_signing", suffix, dir.path(), false, true).unwrap();
        let id = |name: &str| name.rsplit('.').next().unwrap().to_string();
        assert_ne!(id(&of(SUFFIX)), id(&of("_ed25519_wrapper")));
    }

    #[test]
    fn a_file_that_holds_no_id_is_an_error_and_is_left_alone() {
        for bad in ["", "abc", &"A".repeat(32), &format!("{}\n", "a".repeat(32))] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("named_keys.blob_ecies_wrapper_id");
            std::fs::write(&path, bad).unwrap();
            for holds_files in [false, true] {
                let answer = tag(dir.path(), holds_files);
                assert!(
                    matches!(answer, Err(KeyringError::StorageFailed { .. })),
                    "{bad:?}: {answer:?}"
                );
            }
            assert_eq!(std::fs::read_to_string(&path).unwrap(), bad);
        }
    }

    #[test]
    fn homes_opened_at_once_agree_on_one_name() {
        let dir = tempfile::tempdir().unwrap();
        let names: Vec<String> = std::thread::scope(|s| {
            let threads: Vec<_> = (0..16)
                .map(|_| s.spawn(|| tag(dir.path(), false).unwrap()))
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });
        assert!(names.iter().all(|n| *n == names[0]), "{names:?}");
    }

    #[test]
    fn only_an_absent_item_may_be_created() {
        let absent = |status, holds_files| {
            matches!(
                query_error("k", status, holds_files),
                KeyringError::KeyNotFound { .. }
            )
        };
        assert!(absent(ERR_SEC_ITEM_NOT_FOUND, false));
        assert!(absent(ERR_SEC_ITEM_NOT_FOUND, true));
        assert!(absent(ERR_SEC_MISSING_ENTITLEMENT, false));
        assert!(!absent(ERR_SEC_MISSING_ENTITLEMENT, true));
        // Interaction not allowed, authorization failed, cancelled by the
        // person, no keychain available, and success without a key.
        for status in [-25308, -25293, -128, -25291, 0] {
            assert!(!absent(status, false), "{status}");
            assert!(!absent(status, true), "{status}");
        }
    }

    #[test]
    fn one_key_is_created_at_a_time_even_after_a_panic() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let _ = std::thread::spawn(|| {
            let _creation = creation();
            panic!("a creation that fails must not stop the next");
        })
        .join();
        let creating = AtomicU32::new(0);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    let _creation = creation();
                    assert_eq!(creating.fetch_add(1, Ordering::SeqCst), 0);
                    std::thread::sleep(Duration::from_millis(2));
                    creating.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
    }

    #[test]
    fn only_what_opened_again_is_handed_on_to_be_written() {
        let ok = opened_once("k", b"secret", b"sealed".to_vec(), |sealed| {
            assert_eq!(sealed, b"sealed");
            Ok(b"secret".to_vec())
        });
        assert_eq!(ok.unwrap(), b"sealed");
        let refused = opened_once("k", b"secret", b"sealed".to_vec(), |_| {
            Err(KeyringError::HardwareError {
                reason: "the person refused".into(),
            })
        });
        let other = opened_once("k", b"secret", b"sealed".to_vec(), |_| Ok(b"else".to_vec()));
        for answer in [refused, other] {
            assert!(
                matches!(answer, Err(KeyringError::StorageFailed { .. })),
                "{answer:?}"
            );
        }
    }

    #[test]
    fn a_wait_is_seen_from_another_thread_and_ends() {
        let mine = |key: &str| keychain_wait().filter(|w| w.key == key);
        let outer = asking("wait-test");
        std::thread::sleep(Duration::from_millis(5));
        let seen = std::thread::spawn(keychain_wait).join().unwrap().unwrap();
        assert_eq!(seen.key, "wait-test");
        assert!(seen.waiting >= Duration::from_millis(5));
        // A question inside a question: the outer one, the longest, is reported.
        let inner = asking("wait-test-inner");
        assert!(mine("wait-test").is_some());
        drop(outer);
        assert!(mine("wait-test-inner").is_some());
        drop(inner);
        assert!(keychain_wait().is_none());
    }
}
