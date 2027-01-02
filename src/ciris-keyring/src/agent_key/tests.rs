//! The rules of the agent's key over a key store that a test can break.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

use super::*;

const ALIAS: &str = "agent";

/// How the key store behaves.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Store {
    /// It seals and opens.
    Works,
    /// There is none (no TPM plugin, no device).
    Missing,
    /// It is there and cannot be asked now (no JavaVM, a locked keychain).
    CannotBeAsked,
    /// It answers, and its key is gone: nothing sealed earlier opens.
    KeyGone,
    /// Its own code panics.
    Panics,
}

/// Stops the next opening once it has read the sealed key.
struct Pause {
    armed: std::sync::atomic::AtomicBool,
    /// Passed when the opening has read the key, and again to go on.
    gate: std::sync::Barrier,
}

/// A store that "seals" by flipping bits, in a file of its home.
struct FakeHome {
    file: PathBuf,
    store: Arc<AtomicU8>,
    custody: KeyCustody,
    pause: Arc<Pause>,
}

impl FakeHome {
    fn answer(&self) -> Result<(), KeyringError> {
        match self.store.load(Ordering::SeqCst) {
            x if x == Store::Works as u8 => Ok(()),
            x if x == Store::Missing as u8 => Err(KeyringError::NotSupported {
                operation: "no store".into(),
            }),
            x if x == Store::KeyGone as u8 => Err(KeyringError::HardwareError {
                reason: "the store's key is gone".into(),
            }),
            x if x == Store::Panics as u8 => panic!("the store's own fault"),
            _ => Err(KeyringError::HardwareNotAvailable {
                reason: "the store cannot be asked".into(),
            }),
        }
    }
}

impl SealedKeyHome for FakeHome {
    fn custody(&self) -> KeyCustody {
        self.custody
    }
    fn holds_key(&self) -> bool {
        self.file.exists()
    }
    fn files(&self) -> Vec<PathBuf> {
        vec![self.file.clone()]
    }
    fn open(&self) -> Result<Seed, KeyringError> {
        self.answer()?;
        let raw = std::fs::read(&self.file).unwrap();
        let mut seed = Seed::new(raw.try_into().unwrap());
        seed.iter_mut().for_each(|b| *b ^= 0x5a);
        if self.pause.armed.swap(false, Ordering::SeqCst) {
            self.pause.gate.wait();
            self.pause.gate.wait();
        }
        Ok(seed)
    }
    fn seal(&self, seed: &Seed) -> Result<(), KeyringError> {
        self.answer()?;
        let sealed: Vec<u8> = seed.iter().map(|b| b ^ 0x5a).collect();
        std::fs::write(&self.file, sealed).unwrap();
        Ok(())
    }
    fn remove(&self) -> Result<(), KeyringError> {
        std::fs::remove_file(&self.file).unwrap();
        Ok(())
    }
}

/// A home on disk that outlives the signers opened in it.
struct Home {
    dir: tempfile::TempDir,
    store: Arc<AtomicU8>,
    custody: KeyCustody,
    pause: Arc<Pause>,
}

impl Home {
    fn new(store: Store) -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            store: Arc::new(AtomicU8::new(store as u8)),
            custody: KeyCustody::Tpm,
            pause: Arc::new(Pause {
                armed: false.into(),
                gate: std::sync::Barrier::new(2),
            }),
        }
    }
    fn path(&self) -> &Path {
        self.dir.path()
    }
    fn plain(&self) -> PathBuf {
        self.path().join("agent.key")
    }
    fn note(&self) -> PathBuf {
        self.path().join("agent.ed25519.pub")
    }
    fn sealed(&self) -> PathBuf {
        self.path().join("agent.sealed")
    }
    fn store_is(&self, store: Store) {
        self.store.store(store as u8, Ordering::SeqCst);
    }
    /// A start of the program.
    fn start(&self) -> MutableEd25519Signer {
        MutableEd25519Signer::in_home(
            ALIAS.into(),
            self.path(),
            self.plain(),
            Some(Box::new(FakeHome {
                file: self.sealed(),
                store: Arc::clone(&self.store),
                custody: self.custody,
                pause: Arc::clone(&self.pause),
            })),
        )
    }
    /// A start of a program that has no key store at all.
    fn start_without_store(&self) -> MutableEd25519Signer {
        MutableEd25519Signer::in_home(ALIAS.into(), self.path(), self.plain(), None)
    }
    /// The key files as they are, to see that nothing touched them.
    fn files(&self) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
        (
            std::fs::read(self.plain()).ok(),
            std::fs::read(self.sealed()).ok(),
        )
    }
}

fn public(seed: [u8; 32]) -> Vec<u8> {
    public_of(&Seed::new(seed)).to_vec()
}

#[test]
fn a_new_key_is_sealed_and_is_the_same_at_the_next_start() {
    let home = Home::new(Store::Works);
    let signer = home.start();
    assert!(!signer.has_key());
    assert_eq!(signer.custody(), KeyCustody::None);
    signer.generate_key().unwrap();
    let key = signer.get_public_key().unwrap();
    assert!(signer.is_hardware_backed());
    assert!(!home.plain().exists(), "a sealed key is not also in a file");

    let again = home.start();
    assert_eq!(again.get_public_key().unwrap(), key);
    assert_eq!(again.custody(), KeyCustody::Tpm);
    assert_eq!(again.sign(b"m").unwrap(), signer.sign(b"m").unwrap());
}

#[test]
fn a_key_in_a_file_is_sealed_as_the_same_key_and_the_file_stays() {
    let home = Home::new(Store::Works);
    std::fs::write(home.plain(), [7; 32]).unwrap();
    let signer = home.start();
    assert_eq!(signer.get_public_key().unwrap(), public([7; 32]));
    assert_eq!(signer.custody(), KeyCustody::Tpm);
    let status = signer.status();
    assert_eq!(status.plain_key_file, Some(home.plain()));
    assert_eq!(status.plain_key_file_matches, Some(true));
    assert_eq!(std::fs::read(home.plain()).unwrap(), [7; 32]);
}

/// The case that lost agents their identity: each of these calls used to make
/// another key where the store could not be asked or did not open the key.
#[test]
fn a_sealed_key_that_does_not_open_is_kept_and_no_other_is_made() {
    for fault in [
        Store::CannotBeAsked,
        Store::KeyGone,
        Store::Missing,
        Store::Panics,
    ] {
        let home = Home::new(Store::Works);
        home.start().generate_key().unwrap();
        let key = home.start().get_public_key().unwrap();
        let before = home.files();

        home.store_is(fault);
        for _ in 0..2 {
            let signer = home.start();
            assert!(signer.has_key(), "a key that is here is never 'no key'");
            assert!(!signer.is_hardware_backed());
            assert!(signer.get_public_key().is_none());
            assert!(signer.sign(b"m").is_err());
            assert!(signer.generate_key().is_err());
            assert!(signer.try_load_persisted_key().is_err());
            assert!(signer.import_key(&[9; 32]).is_err());
            let status = signer.status();
            assert!(status.present && !status.usable && !status.hardware_backed);
            assert!(status.reason.is_some());
            assert_eq!(home.files(), before, "nothing on disk changed");
        }

        // The store answers again: the running signer and the next start both
        // have the key.
        let signer = home.start();
        home.store_is(Store::Works);
        assert!(signer.sign(b"m").is_ok());
        assert_eq!(signer.get_public_key().unwrap(), key);
        assert_eq!(home.start().get_public_key().unwrap(), key);
    }
}

#[test]
fn with_no_store_the_key_in_the_file_is_read_at_every_start() {
    for store in [Store::CannotBeAsked, Store::Missing] {
        let home = Home::new(store);
        let signer = home.start();
        signer.generate_key().unwrap();
        let key = signer.get_public_key().unwrap();
        for _ in 0..3 {
            let signer = home.start();
            assert!(signer.has_key());
            signer.generate_key().unwrap();
            assert_eq!(signer.get_public_key().unwrap(), key);
            assert_eq!(signer.custody(), KeyCustody::PlainFile);
            assert!(
                !signer.is_hardware_backed(),
                "a file is not reported as sealed"
            );
        }
        // Once the store answers, the same key moves in.
        home.store_is(Store::Works);
        let signer = home.start();
        assert_eq!(signer.get_public_key().unwrap(), key);
        assert!(signer.is_hardware_backed());
    }
}

#[test]
fn the_file_stands_in_only_for_the_same_key() {
    let home = Home::new(Store::Works);
    std::fs::write(home.plain(), [7; 32]).unwrap();
    home.start();
    home.store_is(Store::KeyGone);
    let signer = home.start();
    assert_eq!(signer.get_public_key().unwrap(), public([7; 32]));
    assert_eq!(signer.custody(), KeyCustody::PlainFile);

    // Another key in the file is never used in place of the sealed one.
    std::fs::write(home.plain(), [8; 32]).unwrap();
    let signer = home.start();
    assert!(signer.has_key());
    assert!(signer.get_public_key().is_none());

    // Nor is one where it is not known which key is sealed.
    std::fs::write(home.plain(), [7; 32]).unwrap();
    std::fs::remove_file(home.note()).unwrap();
    assert!(home.start().get_public_key().is_none());

    // While the sealed key opens, it is the one that counts.
    std::fs::write(home.plain(), [8; 32]).unwrap();
    home.store_is(Store::Works);
    let signer = home.start();
    assert_eq!(signer.get_public_key().unwrap(), public([7; 32]));
    assert_eq!(signer.status().plain_key_file_matches, Some(false));
}

#[test]
fn an_import_replaces_the_key_only_once_it_is_sealed() {
    let home = Home::new(Store::Works);
    let signer = home.start();
    signer.import_key(&[1; 32]).unwrap();
    signer.import_key(&[2; 32]).unwrap();
    assert_eq!(home.start().get_public_key().unwrap(), public([2; 32]));

    home.store_is(Store::CannotBeAsked);
    let note = std::fs::read(home.note()).unwrap();
    assert!(signer.import_key(&[3; 32]).is_err());
    assert_eq!(std::fs::read(home.note()).unwrap(), note);
    assert_eq!(signer.get_public_key().unwrap(), public([2; 32]));
    assert!(!home.plain().exists());
    home.store_is(Store::Works);
    assert_eq!(home.start().get_public_key().unwrap(), public([2; 32]));

    assert!(matches!(
        signer.import_key(&[0; 31]),
        Err(KeyringError::InvalidKey { .. })
    ));
}

/// A machine that died, or a TPM that was cleared: the recovery copy is the
/// same key, and the home takes it back though the sealed one is unreadable.
#[test]
fn a_recovery_copy_of_the_sealed_key_is_taken_back() {
    let home = Home::new(Store::Works);
    home.start().import_key(&[5; 32]).unwrap();
    for fault in [Store::KeyGone, Store::Missing] {
        let _ = std::fs::remove_file(home.plain());
        home.store_is(fault);
        let signer = home.start();
        assert!(signer.get_public_key().is_none());
        assert!(signer.import_key(&[6; 32]).is_err(), "another key is not");
        signer.import_key(&[5; 32]).unwrap();
        let again = home.start();
        assert_eq!(again.get_public_key().unwrap(), public([5; 32]));
        assert_eq!(again.custody(), KeyCustody::PlainFile);
    }
}

#[test]
fn the_plain_file_goes_only_when_the_sealed_key_is_the_same_and_opens() {
    let home = Home::new(Store::Missing);
    std::fs::write(home.plain(), [7; 32]).unwrap();
    // Not sealed: the file is the only copy.
    assert!(home.start().remove_plain_key_file(true).is_err());

    home.store_is(Store::Works);
    let signer = home.start();
    assert!(signer.is_hardware_backed());
    // Without the person's word.
    assert!(signer.remove_plain_key_file(false).is_err());
    // The loaded key says nothing of whether the sealed one opens.
    home.store_is(Store::KeyGone);
    assert!(signer.remove_plain_key_file(true).is_err());
    home.store_is(Store::Works);
    // Another key.
    std::fs::write(home.plain(), [8; 32]).unwrap();
    assert!(signer.remove_plain_key_file(true).is_err());
    std::fs::write(home.plain(), b"no key").unwrap();
    assert!(signer.remove_plain_key_file(true).is_err());
    assert!(home.plain().exists());

    std::fs::write(home.plain(), [7; 32]).unwrap();
    assert!(signer.remove_plain_key_file(true).unwrap());
    assert!(!home.plain().exists());
    assert!(!signer.remove_plain_key_file(true).unwrap());
    assert_eq!(home.start().get_public_key().unwrap(), public([7; 32]));
}

#[test]
fn a_file_that_is_no_key_is_kept() {
    for store in [Store::Works, Store::Missing] {
        let home = Home::new(store);
        std::fs::write(home.plain(), b"half a key").unwrap();
        let signer = home.start();
        assert!(signer.has_key());
        assert!(signer.generate_key().is_err());
        assert_eq!(std::fs::read(home.plain()).unwrap(), b"half a key");
    }
}

#[test]
fn a_key_file_may_be_base64_or_hex() {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode([7; 32]);
    for text in [
        b64.clone(),
        format!("{b64}\n"),
        b64.trim_end_matches('=').to_string(),
        hex::encode([7; 32]),
        format!("{}\n", hex::encode([7; 32]).to_uppercase()),
    ] {
        let home = Home::new(Store::Missing);
        std::fs::write(home.plain(), &text).unwrap();
        let signer = home.start_without_store();
        assert_eq!(signer.get_public_key().unwrap(), public([7; 32]), "{text}");
    }
}

#[test]
fn starters_at_once_end_with_one_key() {
    for store in [Store::Works, Store::Missing] {
        let home = Home::new(store);
        let keys: std::collections::BTreeSet<Vec<u8>> = std::thread::scope(|scope| {
            let starts: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        let signer = home.start();
                        signer.generate_key().unwrap();
                        signer.get_public_key().unwrap()
                    })
                })
                .collect();
            starts.into_iter().map(|s| s.join().unwrap()).collect()
        });
        assert_eq!(keys.len(), 1);
        assert_eq!(
            keys.first().unwrap(),
            &home.start().get_public_key().unwrap()
        );
    }
}

#[test]
fn a_deleted_key_is_gone_everywhere() {
    let home = Home::new(Store::Works);
    std::fs::write(home.plain(), [7; 32]).unwrap();
    let signer = home.start();
    signer.clear_key().unwrap();
    assert!(!signer.has_key());
    assert!(matches!(
        signer.sign(b"m"),
        Err(KeyringError::KeyNotFound { .. })
    ));
    assert_eq!(home.files(), (None, None));
    assert!(!home.start().has_key());
}

#[cfg(unix)]
#[test]
fn key_files_are_private_and_a_linked_file_stays_a_link() {
    use std::os::unix::fs::PermissionsExt;
    let home = Home::new(Store::Missing);
    let signer = home.start();
    signer.generate_key().unwrap();
    let mode = |path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(home.plain()), 0o600);
    signer.note_public_key(&[1; 32]);
    assert_eq!(
        mode(home.note()),
        0o644,
        "the public key is for all to read"
    );

    let target = home.path().join("elsewhere");
    std::fs::rename(home.plain(), &target).unwrap();
    std::os::unix::fs::symlink(&target, home.plain()).unwrap();
    signer.import_key(&[4; 32]).unwrap();
    assert!(home.plain().symlink_metadata().unwrap().is_symlink());
    assert_eq!(std::fs::read(&target).unwrap(), [4; 32]);

    // Removing the file removes what the link names, not the link alone.
    home.store_is(Store::Works);
    assert!(home.start().remove_plain_key_file(true).unwrap());
    assert!(!target.exists());
    assert!(home.plain().symlink_metadata().is_err());
}

#[cfg(unix)]
#[test]
fn a_key_that_cannot_be_written_says_so() {
    use std::os::unix::fs::PermissionsExt;
    let home = Home::new(Store::Missing);
    let set = |mode| {
        std::fs::set_permissions(home.path(), std::fs::Permissions::from_mode(mode)).unwrap();
    };
    set(0o500);
    if std::fs::write(home.path().join("probe"), b"").is_ok() {
        set(0o700);
        return; // this user may write anywhere
    }
    let signer = home.start();
    signer.generate_key().unwrap();
    let key = signer.get_public_key().unwrap();
    assert_eq!(signer.custody(), KeyCustody::Memory);
    assert!(signer.persist_key().is_err());
    assert!(!signer.try_load_persisted_key().is_ok_and(|found| !found));
    assert_eq!(signer.get_public_key().unwrap(), key, "it stays in use");
    set(0o700);
    std::fs::write(home.plain(), [7; 32]).unwrap();
    assert!(signer.persist_key().is_err(), "another key is there by now");
    std::fs::remove_file(home.plain()).unwrap();
    assert!(signer.persist_key().unwrap());
    assert_eq!(home.start().get_public_key().unwrap(), key);
}

/// An import that leaves nothing on disk is an error, and the key in use stays.
#[cfg(unix)]
#[test]
fn an_import_that_cannot_be_written_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let home = Home::new(Store::Missing);
    let set = |path: &Path, mode| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    std::fs::write(home.plain(), [7; 32]).unwrap();
    let signer = home.start();
    set(&home.plain(), 0o400);
    set(home.path(), 0o500);
    if std::fs::write(home.path().join("probe"), b"").is_ok() {
        set(home.path(), 0o700);
        return; // this user may write anywhere
    }
    assert!(matches!(
        signer.import_key(&[5; 32]),
        Err(KeyringError::StorageFailed { .. })
    ));
    assert_eq!(signer.get_public_key().unwrap(), public([7; 32]));
    assert_eq!(signer.custody(), KeyCustody::PlainFile);

    // The directory takes no new file, and the key file itself is writable.
    set(&home.plain(), 0o600);
    signer.import_key(&[5; 32]).unwrap();
    assert_eq!(std::fs::read(home.plain()).unwrap(), [5; 32]);
    set(home.path(), 0o700);
    assert_eq!(home.start().get_public_key().unwrap(), public([5; 32]));
}

/// A key file mounted into a container on its own: nothing can be renamed over
/// it, and it can be written. Run with `CIRIS_TEST_MOUNTED_KEY` naming such a
/// file:
///
/// ```text
/// docker run --rm -v "$KEY:/home/agent.key" -v "$BIN:/t:ro" \
///   -e CIRIS_TEST_MOUNTED_KEY=/home/agent.key IMAGE \
///   /t --ignored --exact agent_key::tests::a_key_file_mounted_on_its_own_is_replaced
/// ```
#[test]
#[ignore = "needs a file mounted on its own, named by CIRIS_TEST_MOUNTED_KEY"]
fn a_key_file_mounted_on_its_own_is_replaced() {
    let plain = PathBuf::from(std::env::var_os("CIRIS_TEST_MOUNTED_KEY").unwrap());
    let beside = plain.with_file_name("other");
    std::fs::write(&beside, b"").unwrap();
    assert!(std::fs::rename(&beside, &plain).is_err(), "it is mounted");
    std::fs::remove_file(&beside).unwrap();

    let dir = plain.parent().unwrap();
    let start = || MutableEd25519Signer::in_home(ALIAS.into(), dir, plain.clone(), None);
    // A longer file first: the key in hex, as an earlier place may hold it.
    std::fs::write(&plain, hex::encode([7; 32])).unwrap();
    assert_eq!(start().get_public_key().unwrap(), public([7; 32]));
    start().import_key(&[5; 32]).unwrap();
    assert_eq!(std::fs::read(&plain).unwrap(), [5; 32]);
    assert_eq!(start().get_public_key().unwrap(), public([5; 32]));
    let left: Vec<_> = std::fs::read_dir(dir).unwrap().flatten().collect();
    assert!(!left
        .iter()
        .any(|e| e.file_name().to_string_lossy().ends_with(".tmp")));
}

/// A key file that is a link to a volume not mounted yet is a key that cannot
/// be read, and no reason to make one.
#[cfg(unix)]
#[test]
fn a_link_that_leads_nowhere_is_no_empty_home() {
    for store in [Store::Works, Store::Missing] {
        let home = Home::new(store);
        let target = home.path().join("volume/agent.key");
        std::os::unix::fs::symlink(&target, home.plain()).unwrap();
        let signer = home.start();
        assert!(signer.has_key());
        assert!(signer.generate_key().is_err());
        assert!(signer.get_public_key().is_none());
        assert!(home.plain().symlink_metadata().unwrap().is_symlink());
        assert!(!home.sealed().exists());

        std::fs::create_dir(home.path().join("volume")).unwrap();
        std::fs::write(&target, [7; 32]).unwrap();
        assert_eq!(signer.get_public_key().unwrap(), public([7; 32]));
    }
}

/// An import replaces a sealed key that does not open, and keeps its bytes.
#[test]
fn a_copy_of_an_unreadable_sealed_key_is_kept() {
    let home = Home::new(Store::Works);
    for (n, name) in ["agent.sealed.unreadable", "agent.sealed.unreadable-2"]
        .into_iter()
        .enumerate()
    {
        let unreadable = format!("another machine's {n}");
        std::fs::write(home.sealed(), &unreadable).unwrap();
        // The plain file and the note say nothing here.
        let _ = std::fs::remove_file(home.note());
        let signer = home.start();
        assert!(signer.has_key() && signer.get_public_key().is_none());
        signer.import_key(&[5; 32]).unwrap();
        assert_eq!(
            std::fs::read(home.path().join(name)).unwrap(),
            unreadable.as_bytes()
        );
        assert_eq!(home.start().get_public_key().unwrap(), public([5; 32]));
    }
    // A key that opens is replaced without a copy.
    home.start().import_key(&[6; 32]).unwrap();
    assert!(!home.path().join("agent.sealed.unreadable-3").exists());
}

/// What makes or adopts a key replaces none, also where the look before it
/// missed one that another process just wrote.
#[test]
fn a_key_that_appeared_is_the_one_used() {
    let home = Home::new(Store::Missing);
    let signer = home.start();
    std::fs::write(home.plain(), [7; 32]).unwrap();
    signer.keep(&Seed::new([8; 32]), Why::New).unwrap();
    assert_eq!(signer.get_public_key().unwrap(), public([7; 32]));
    assert_eq!(std::fs::read(home.plain()).unwrap(), [7; 32]);

    let earlier = home.path().join("earlier.key");
    std::fs::write(&earlier, [9; 32]).unwrap();
    assert!(!home.start().adopt_key_file(&earlier).unwrap());
    assert_eq!(std::fs::read(home.plain()).unwrap(), [7; 32]);
    let fresh = Home::new(Store::Works);
    assert!(fresh.start().adopt_key_file(&earlier).unwrap());
    assert_eq!(fresh.start().get_public_key().unwrap(), public([9; 32]));
}

/// A look at the disk that began before an import does not bring the earlier
/// key back, nor one before a deletion.
#[test]
fn a_slow_look_does_not_undo_an_import() {
    for delete in [false, true] {
        let home = Home::new(Store::Works);
        home.start().import_key(&[1; 32]).unwrap();
        let signer = home.start();
        std::thread::scope(|scope| {
            home.pause.armed.store(true, Ordering::SeqCst);
            let look = scope.spawn(|| signer.try_load_persisted_key());
            home.pause.gate.wait(); // it has read the first key
            if delete {
                signer.clear_key().unwrap();
            } else {
                signer.import_key(&[2; 32]).unwrap();
            }
            home.pause.gate.wait();
            let _ = look.join().unwrap();
        });
        if delete {
            assert!(!signer.has_key());
        } else {
            assert_eq!(signer.get_public_key().unwrap(), public([2; 32]));
        }
    }
}

#[test]
fn a_path_is_the_homes_own_however_it_is_written() {
    let dir = tempfile::tempdir().unwrap();
    let own = dir.path().join("agent.key");
    assert!(same_place(&own, &own));
    assert!(same_place(&dir.path().join("./agent.key"), &own));
    assert!(!same_place(&dir.path().join("other.key"), &own));
    assert!(!same_place(Path::new("/nonexistent/agent.key"), &own));
}

#[cfg(target_os = "linux")]
#[test]
fn another_users_file_is_told_from_ones_own() {
    let dir = tempfile::tempdir().unwrap();
    let own = dir.path().join("own");
    std::fs::write(&own, b"").unwrap();
    assert!(!of_another_user(&own));
    assert!(!of_another_user(&dir.path().join("absent")));
    // SAFETY: as in `of_another_user`.
    if unsafe { libc::geteuid() } != 0 {
        assert!(of_another_user(Path::new("/etc/passwd")));
    }
}

/// The wallet's seed is derived from the agent's, so sealing the key must not
/// lead to another wallet, and a key that does not open must make none.
#[test]
fn sealing_the_key_keeps_the_wallet() {
    let plain = Home::new(Store::Missing);
    std::fs::write(plain.plain(), [7; 32]).unwrap();
    let wallet = plain.start_without_store().get_wallet_seed().unwrap();

    let sealed = Home::new(Store::Works);
    std::fs::write(sealed.plain(), [7; 32]).unwrap();
    let signer = sealed.start();
    assert!(signer.is_hardware_backed());
    assert_eq!(signer.get_wallet_seed().unwrap(), wallet);

    let closed = Home::new(Store::Works);
    closed.start().import_key(&[7; 32]).unwrap();
    closed.store_is(Store::KeyGone);
    let signer = closed.start();
    assert!(signer.get_wallet_seed().is_none());
    assert!(!signer.has_wallet_seed());
    closed.store_is(Store::Works);
    assert_eq!(closed.start().get_wallet_seed().unwrap(), wallet);

    // A phone: a key that was in a file before keeps its wallet too, and one
    // that only the Keystore held has a wallet of its own, the same each time.
    let mut phone = Home::new(Store::Works);
    phone.custody = KeyCustody::AndroidKeystore;
    std::fs::write(phone.plain(), [7; 32]).unwrap();
    phone.start();
    assert_eq!(phone.start().get_wallet_seed().unwrap(), wallet);
    let mut phone = Home::new(Store::Works);
    phone.custody = KeyCustody::AndroidKeystore;
    phone.start().import_key(&[7; 32]).unwrap();
    let own = phone.start().get_wallet_seed().unwrap();
    assert_ne!(own, wallet);
    assert_eq!(phone.start().get_wallet_seed().unwrap(), own);

    // A wallet an earlier release put outside the home stays the wallet.
    let mut elsewhere = Home::new(Store::Works);
    elsewhere.custody = KeyCustody::SecureEnclave;
    elsewhere.start().generate_key().unwrap();
    let mut signer = elsewhere.start();
    signer.earlier_wallet_dir = Some(phone.path().to_path_buf());
    assert_eq!(signer.get_wallet_seed().unwrap(), own);
    signer.earlier_wallet_dir = Some(elsewhere.path().join("none"));
    assert_ne!(signer.get_wallet_seed().unwrap(), own);
}

/// The wallet made at the first start is the one of every later start.
#[test]
fn the_wallet_of_the_first_start_stays() {
    for custody in [KeyCustody::SecureEnclave, KeyCustody::Tpm] {
        let mut home = Home::new(Store::Works);
        home.custody = custody;
        let first = home.start();
        first.generate_key().unwrap();
        let wallet = first.get_wallet_seed().unwrap();
        assert!(home.start().has_wallet_seed());
        assert_eq!(home.start().get_wallet_seed().unwrap(), wallet);
    }
}

const WORD: &str = "correct horse battery";

/// What a refusal is called, and that the key files are as they were.
fn refused(home: &Home, copy: &str, replace: bool) -> &'static str {
    let before = home.files();
    let why = home
        .start()
        .import_recovery_copy(copy, WORD, replace)
        .unwrap_err()
        .token();
    assert_eq!(home.files(), before, "{why}");
    why
}

/// The one way a sealed key gets to another machine.
#[test]
fn a_recovery_copy_brings_the_key_to_another_home() {
    for custody in [KeyCustody::Tpm, KeyCustody::AndroidKeystore] {
        let mut old = Home::new(Store::Works);
        old.custody = custody;
        let signer = old.start();
        signer.generate_key().unwrap();
        let (key, files) = (signer.get_public_key().unwrap(), old.files());
        let copy = signer.export_recovery_copy(WORD).unwrap();
        // The home is as it was; no wallet seed is made for the copy.
        assert_eq!(old.files(), files);
        assert!(!signer.has_wallet_seed());

        let new = Home::new(Store::Works);
        let taken = new.start().import_recovery_copy(&copy, WORD, false);
        assert_eq!(taken.unwrap().to_vec(), key);
        let next = new.start();
        assert_eq!(next.get_public_key().unwrap(), key);
        assert_eq!(next.custody(), KeyCustody::Tpm);
        assert!(!next.has_wallet_seed());
        // Once more changes nothing, and a home with no key store takes it too.
        let files = new.files();
        next.import_recovery_copy(&copy, WORD, false).unwrap();
        assert_eq!(new.files(), files);
        let plain = Home::new(Store::Missing);
        plain
            .start()
            .import_recovery_copy(&copy, WORD, false)
            .unwrap();
        assert_eq!(plain.start().get_public_key().unwrap(), key);
        assert_eq!(plain.start().custody(), KeyCustody::PlainFile);
    }
}

#[test]
fn a_recovery_copy_replaces_no_other_key_unasked() {
    let old = Home::new(Store::Works);
    old.start().import_key(&[7; 32]).unwrap();
    let copy = old.start().export_recovery_copy(WORD).unwrap();

    let other = Home::new(Store::Works);
    other.start().import_key(&[8; 32]).unwrap();
    assert_eq!(refused(&other, &copy, false), "holds_another_key");

    let signer = other.start();
    signer.import_recovery_copy(&copy, WORD, true).unwrap();
    assert_eq!(signer.get_public_key().unwrap(), public([7; 32]));
    assert_eq!(other.start().get_public_key().unwrap(), public([7; 32]));
}

/// A wallet seed that an earlier release left in a home is neither read into a
/// copy nor changed by one, whichever key the copy brings.
#[test]
fn a_recovery_copy_leaves_an_old_wallet_seed_as_it_is() {
    let home = Home::new(Store::Works);
    home.start().import_key(&[7; 32]).unwrap();
    let wallet = home.start().get_wallet_seed().unwrap();
    let copy = home.start().export_recovery_copy(WORD).unwrap();
    home.start()
        .import_recovery_copy(&copy, WORD, false)
        .unwrap();
    assert_eq!(home.start().get_wallet_seed().unwrap(), wallet);

    let other = Home::new(Store::Works);
    other.start().import_key(&[8; 32]).unwrap();
    let own = other.start().get_wallet_seed().unwrap();
    assert_ne!(own, wallet);
    other
        .start()
        .import_recovery_copy(&copy, WORD, true)
        .unwrap();
    assert_eq!(other.start().get_wallet_seed().unwrap(), own);
}

/// A TPM that was cleared, or a board that was replaced: the key does not open,
/// and the copy brings it back with no further question.
#[test]
fn a_recovery_copy_restores_a_home_that_no_longer_opens() {
    let home = Home::new(Store::Works);
    home.start().generate_key().unwrap();
    let (key, copy) = (
        home.start().get_public_key().unwrap(),
        home.start().export_recovery_copy(WORD).unwrap(),
    );
    home.store_is(Store::KeyGone);
    let signer = home.start();
    assert!(signer.get_public_key().is_none());
    signer.import_recovery_copy(&copy, WORD, false).unwrap();
    assert_eq!(home.start().get_public_key().unwrap(), key);

    // Another machine's sealed key, with nothing that says whose it is.
    let home = Home::new(Store::Works);
    std::fs::write(home.sealed(), "another machine's").unwrap();
    assert_eq!(refused(&home, &copy, false), "holds_unread_key");
    home.start()
        .import_recovery_copy(&copy, WORD, true)
        .unwrap();
    assert_eq!(home.start().get_public_key().unwrap(), key);
    assert_eq!(
        std::fs::read(home.path().join("agent.sealed.unreadable")).unwrap(),
        b"another machine's"
    );
}

#[test]
fn no_recovery_copy_is_made_without_the_key() {
    let why = |home: &Home| home.start().export_recovery_copy(WORD).unwrap_err().token();
    let home = Home::new(Store::Works);
    assert_eq!(why(&home), "keyring");
    assert!(!home.start().has_key(), "asking makes no key");

    home.start().generate_key().unwrap();
    home.store_is(Store::KeyGone);
    assert_eq!(why(&home), "keyring");
}

/// Needs a TPM and `CIRIS_TPM_PLUGIN`:
/// `cargo test -p ciris-keyring --lib agent_key -- --ignored`
#[cfg(all(
    feature = "tpm-plugin",
    any(target_os = "linux", target_os = "windows")
))]
#[test]
#[ignore = "needs a TPM and the plugin"]
fn on_a_real_tpm() {
    let home = Home::new(Store::Missing);
    let start = || {
        MutableEd25519Signer::in_home(
            ALIAS.into(),
            home.path(),
            home.plain(),
            platform_sealed_home(ALIAS, home.path(), false),
        )
    };
    let seal_file = home.path().join("agent-sealed.tpmplugin_seal");
    let blob_file = home.path().join("agent-sealed.ed25519_seed.tpmp_blob");

    std::fs::write(home.plain(), [7; 32]).unwrap();
    let signer = start();
    assert_eq!(
        signer.custody(),
        KeyCustody::Tpm,
        "{}",
        signer.diagnostics()
    );
    assert!(signer.remove_plain_key_file(true).unwrap());
    assert_eq!(start().get_public_key().unwrap(), public([7; 32]));

    // The seal file of another TPM: the key does not open and is kept, and
    // the recovery copy is sealed anew beside it.
    let mut foreign = std::fs::read(&seal_file).unwrap();
    let last = foreign.len() - 1;
    foreign[last] ^= 1;
    std::fs::write(&seal_file, &foreign).unwrap();
    let signer = start();
    assert!(signer.has_key() && signer.get_public_key().is_none());
    assert!(signer.generate_key().is_err());
    assert!(blob_file.exists());
    signer.import_key(&[7; 32]).unwrap();
    assert_eq!(signer.custody(), KeyCustody::Tpm);
    assert_eq!(
        std::fs::read(home.path().join("agent-sealed.tpmplugin_seal.unreadable")).unwrap(),
        foreign
    );
    assert_eq!(start().get_public_key().unwrap(), public([7; 32]));

    // No seal file at all: an error, and none is made.
    std::fs::remove_file(&seal_file).unwrap();
    assert!(start().get_public_key().is_none());
    assert!(!seal_file.exists());
}
