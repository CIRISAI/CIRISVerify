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

/// The name of a blob storage's wrapper key ends in this.
pub(crate) const BLOB_WRAPPER: &str = "_blob_ecies_wrapper";

/// The name of the signing key's wrapper key ends in this.
pub(crate) const SIGNING_WRAPPER: &str = "_ed25519_wrapper";

const SUFFIXES: [&str; 2] = [BLOB_WRAPPER, SIGNING_WRAPPER];

/// Whether each home has its own name in the keychain. On macOS every program
/// of a user shares one login keychain. An iOS app has its own.
pub(crate) const NAME_PER_HOME: bool = cfg!(target_os = "macos");

/// The name (application tag) of the wrapper key that protects `alias`'s files
/// in `storage_dir`.
///
/// - A home with an id file: `ciris{suffix}.{id}`. The alias is left out: a
///   node's alias carries its person's name, and the keychain lists the names of
///   its items to every program of the user.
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
        return Ok(home_tag(suffix, &id));
    }
    if holds_files {
        return Ok(shared);
    }
    Ok(home_tag(suffix, &store_new_id(&path)?))
}

fn home_tag(suffix: &str, id: &str) -> String {
    format!("ciris{suffix}.{id}")
}

fn id_path(alias: &str, suffix: &str, storage_dir: &Path) -> PathBuf {
    storage_dir.join(format!("{alias}{}", id_file_ending(suffix)))
}

fn id_file_ending(suffix: &str) -> String {
    format!(".{}_id", suffix.trim_start_matches('_'))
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

/// What [`erase_home_keys`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ErasedKeys {
    /// How many keys were removed from the keychain.
    pub removed: usize,
    /// One line for each key that may still be there, and why.
    pub failed: Vec<String>,
}

/// Remove from the keychain the wrapper keys that belong to `storage_dir`.
///
/// **What those keys protect cannot be opened afterwards.** Call it when the
/// secrets in that directory are being erased, before its files are deleted:
/// the id files in it say which keys are its own. It reads that one directory
/// and none below it, and it deletes no file.
///
/// A home from before homes had names of their own holds no id file, and its key
/// stays: other homes on the same Mac may still need the shared one. On
/// platforms without a keychain there is nothing to remove.
///
/// # Errors
/// [`KeyringError::StorageFailed`] if the directory cannot be read. A directory
/// that is not there holds no keys.
pub fn erase_home_keys(storage_dir: &Path) -> Result<ErasedKeys, KeyringError> {
    let _creation = creation();
    erase_with(storage_dir, delete_item)
}

fn erase_with(
    storage_dir: &Path,
    mut delete: impl FnMut(&str) -> i32,
) -> Result<ErasedKeys, KeyringError> {
    let failed = |e: std::io::Error| KeyringError::StorageFailed {
        reason: format!("cannot list {}: {e}", storage_dir.display()),
    };
    let mut done = ErasedKeys::default();
    let entries = match std::fs::read_dir(storage_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(done),
        Err(e) => return Err(failed(e)),
    };
    for entry in entries {
        let entry = entry.map_err(failed)?;
        let name = entry.file_name();
        let Some(suffix) = name.to_str().and_then(|name| {
            SUFFIXES
                .into_iter()
                .find(|suffix| name.ends_with(&id_file_ending(suffix)))
        }) else {
            continue;
        };
        let tag = match read_id(&entry.path()) {
            Ok(Some(id)) => home_tag(suffix, &id),
            Ok(None) => continue,
            Err(e) => {
                done.failed.push(e.to_string());
                continue;
            },
        };
        // One name can hold more than one key; the keychain says when none is
        // left.
        loop {
            match delete(&tag) {
                0 => done.removed += 1,
                ERR_SEC_ITEM_NOT_FOUND => break,
                status => {
                    done.failed.push(format!("{tag}: OSStatus {status}"));
                    break;
                },
            }
        }
    }
    Ok(done)
}

#[cfg(not(any(target_os = "ios", target_os = "macos")))]
fn delete_item(_tag: &str) -> i32 {
    ERR_SEC_ITEM_NOT_FOUND
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
fn delete_item(tag: &str) -> i32 {
    let _asking = asking(tag);
    let query = item::named(tag);
    // SAFETY: the query outlives the call.
    unsafe {
        security_framework_sys::keychain_item::SecItemDelete(
            core_foundation::base::TCFType::as_concrete_TypeRef(&query),
        )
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
    /// Whether the log says that this one is waiting.
    reported: bool,
}

struct Asks {
    next_ticket: u64,
    open: Vec<Asked>,
    /// The keys whose first question has been logged.
    announced: Vec<String>,
    /// Whether a thread is watching the open questions.
    watched: bool,
}

static ASKS: Mutex<Asks> = Mutex::new(Asks {
    next_ticket: 0,
    open: Vec::new(),
    announced: Vec::new(),
    watched: false,
});

/// A keychain call that takes this long is waiting for a person.
const WAITS_FOR_A_PERSON: Duration = Duration::from_secs(2);

/// Report each open question once it has waited `after`, until none is open.
/// The thread that asked cannot say it: it is inside the call.
fn watch(after: Duration, look_every: Duration, report: impl Fn(&str, Duration)) {
    loop {
        std::thread::sleep(look_every);
        let mut due: Vec<(String, Duration)> = Vec::new();
        {
            let mut asks = ASKS.lock().unwrap_or_else(PoisonError::into_inner);
            if asks.open.is_empty() {
                asks.watched = false;
                return;
            }
            // One call can ask more than once for its key; one report is enough.
            let mut said: Vec<String> = asks
                .open
                .iter()
                .filter(|asked| asked.reported)
                .map(|asked| asked.key.clone())
                .collect();
            for asked in &mut asks.open {
                let waited = asked.since.elapsed();
                if waited >= after && !said.contains(&asked.key) {
                    asked.reported = true;
                    said.push(asked.key.clone());
                    due.push((asked.key.clone(), waited));
                }
            }
        }
        for (key, waited) in due {
            report(&key, waited);
        }
    }
}

fn warn_of_wait(key: &str, waited: Duration) {
    tracing::warn!(
        key,
        waited_ms = u64::try_from(waited.as_millis()).unwrap_or(u64::MAX),
        "MACOS IS WAITING FOR AN ANSWER: it asks the person at this computer whether this program \
         may use a key in the login keychain. The question can be behind other windows or the lock \
         screen. Nothing continues here until it is answered"
    );
}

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
            reported: false,
        });
        if cfg!(target_os = "macos") && !asks.watched {
            asks.watched = std::thread::Builder::new()
                .name("ciris-keychain-wait".into())
                .spawn(|| watch(WAITS_FOR_A_PERSON, Duration::from_millis(500), warn_of_wait))
                .is_ok();
        }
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
            if waited >= WAITS_FOR_A_PERSON {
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
            // A test's own alias, or a home's own id: never a name homes share.
            let own = tag.starts_with("ciris-verify-test-") || tag.starts_with("ciris_");
            assert!(own, "{tag}");
            self.0.lock().unwrap().insert(tag.to_string());
        }

        pub(crate) fn names(&self) -> BTreeSet<String> {
            self.0.lock().unwrap().clone()
        }
    }

    impl Drop for Made {
        fn drop(&mut self) {
            for name in self
                .0
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
            {
                // Until none is left: a name can hold more than one key.
                while super::delete_item(name) == 0 {}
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

        let mut query = super::item::named(name);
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
}

/// Keychain queries.
#[cfg(any(target_os = "ios", target_os = "macos"))]
mod item {
    use core_foundation::base::TCFType;
    use core_foundation::data::CFData;
    use core_foundation::dictionary::CFMutableDictionary;
    use core_foundation::string::CFString;
    use core_foundation_sys::string::CFStringRef;

    /// A query for the keys under `name`.
    pub(super) fn named(name: &str) -> CFMutableDictionary {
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

    const SUFFIX: &str = BLOB_WRAPPER;

    fn tag(dir: &Path, holds_files: bool) -> Result<String, KeyringError> {
        wrapper_tag("named_keys", SUFFIX, dir, holds_files, true)
    }

    #[test]
    fn two_new_homes_get_two_names_and_each_keeps_its_own() {
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (first, second) = (tag(a.path(), false).unwrap(), tag(b.path(), false).unwrap());
        assert_ne!(first, second);
        // The name carries nothing of the alias, which can hold a person's name.
        assert!(first.starts_with("ciris_blob_ecies_wrapper."), "{first}");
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
        assert_ne!(id(&of(SUFFIX)), id(&of(SIGNING_WRAPPER)));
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
    fn erasing_a_home_removes_its_own_keys_and_no_shared_one() {
        let dir = tempfile::tempdir().unwrap();
        let own = |alias, suffix| wrapper_tag(alias, suffix, dir.path(), false, true).unwrap();
        let mut expected = vec![own("anna-node", SUFFIX), own("agent", SIGNING_WRAPPER)];
        expected.sort();
        // A home that still uses the shared name, a file that holds no id, and
        // a directory below that is not this home's.
        std::fs::write(dir.path().join("old.seed.blob"), b"sealed").unwrap();
        std::fs::write(dir.path().join("bad.blob_ecies_wrapper_id"), b"?").unwrap();
        let below = dir.path().join("below");
        wrapper_tag("other", SUFFIX, &below, false, true).unwrap();
        let files = std::fs::read_dir(dir.path()).unwrap().count();

        // Every name holds two keys here.
        let mut asked: Vec<String> = Vec::new();
        let done = erase_with(dir.path(), |tag| {
            asked.push(tag.to_string());
            if asked.iter().filter(|t| *t == tag).count() <= 2 {
                0
            } else {
                ERR_SEC_ITEM_NOT_FOUND
            }
        })
        .unwrap();
        assert_eq!(done.removed, 4);
        assert_eq!(done.failed.len(), 1, "{:?}", done.failed);
        asked.sort();
        asked.dedup();
        assert_eq!(asked, expected);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), files);

        // A refusal is reported and ends the attempt on that key.
        let refused = erase_with(dir.path(), |_| -128).unwrap();
        assert_eq!((refused.removed, refused.failed.len()), (0, 3));
        // No directory, no keys.
        let none = erase_home_keys(&dir.path().join("absent")).unwrap();
        assert_eq!(none, ErasedKeys::default());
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

        // A question that stays open is reported once, though the call asks for
        // the same key twice; a short one is not.
        let reports = Mutex::new(Vec::new());
        let long = asking("wait-test-long");
        let again = asking("wait-test-long");
        std::thread::scope(|s| {
            s.spawn(|| {
                watch(
                    Duration::from_millis(60),
                    Duration::from_millis(5),
                    |key, waited| {
                        assert!(waited >= Duration::from_millis(60));
                        reports.lock().unwrap().push(key.to_string());
                    },
                );
            });
            drop(asking("wait-test-short"));
            std::thread::sleep(Duration::from_millis(150));
            drop(again);
            std::thread::sleep(Duration::from_millis(30));
            drop(long);
        });
        assert_eq!(*reports.lock().unwrap(), ["wait-test-long"]);
    }
}
