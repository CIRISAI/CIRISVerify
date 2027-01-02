//! The agent's own Ed25519 key, and where it is kept.
//!
//! [`MutableEd25519Signer`] holds the key in memory while the process runs.
//! On disk the key is in one of two places:
//!
//! - **Sealed** by the platform's key store ([`SealedKeyHome`]): a TPM through
//!   the plugin on Linux and Windows, the Android Keystore, or the Secure
//!   Enclave (the keychain on a Mac that gives a program no enclave).
//! - **A plain file** of 32 bytes, `{alias}.key`, readable by its owner alone.
//!   This is where the key goes when nothing can seal it, and the place the
//!   operator names with `CIRIS_KEY_PATH`.
//!
//! Sealing is the default: a new key is sealed where that is possible, and a
//! key found in a plain file is sealed as the same key. The plain file stays
//! until [`MutableEd25519Signer::remove_plain_key_file`] is called, which the
//! host does once the person has saved a recovery copy
//! ([`MutableEd25519Signer::export_recovery_copy`]).
//!
//! # Rules
//!
//! 1. A key that is here is never deleted or replaced on a guess. Only
//!    [`MutableEd25519Signer::import_key`] and, where it is asked to,
//!    [`MutableEd25519Signer::import_recovery_copy`] replace one, and only
//!    [`MutableEd25519Signer::clear_key`] deletes one. A sealed file gives way
//!    only to one that was sealed, opened again and written, and where it did
//!    not open a copy of it is kept (`{name}.unreadable`).
//! 2. "The key store cannot be asked" is an error and never "there is no
//!    key". With a sealed key here that does not open, no key is made.
//! 3. A sealed key that does not open is left as it is. Later calls ask again.
//! 4. Where a sealed key does not open and the plain file holds the same key
//!    (by the public key noted in `{alias}.ed25519.pub`), that one is used and
//!    reported as what it is. A plain file with another key is never used in
//!    its place.
//! 5. What is reported is where the key in use is, not what the platform
//!    could do ([`KeyCustody`]).

#[cfg(not(any(target_os = "android", target_os = "ios", target_os = "macos")))]
mod tpm;

mod recovery;
#[cfg(test)]
mod tests;
mod wallet;

use std::path::{Path, PathBuf};
use std::sync::RwLock;

use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;

use crate::error::KeyringError;

/// Length of an Ed25519 seed.
const SEED_LEN: usize = 32;

/// A seed that is wiped when dropped.
pub(crate) type Seed = Zeroizing<[u8; SEED_LEN]>;

/// Where a key is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum KeyCustody {
    /// Sealed on disk by this machine's TPM.
    Tpm,
    /// Sealed on disk by a key in the Android Keystore.
    AndroidKeystore,
    /// Sealed on disk by a key in Apple's Secure Enclave.
    SecureEnclave,
    /// Sealed on disk by a key in the macOS keychain, outside the enclave.
    Keychain,
    /// In a file, unencrypted.
    PlainFile,
    /// In this process only: it could not be written and is gone at the end.
    Memory,
    /// There is no key.
    None,
}

impl KeyCustody {
    /// Whether hardware seals the key at rest.
    #[must_use]
    pub fn is_hardware_backed(self) -> bool {
        matches!(
            self,
            Self::Tpm | Self::AndroidKeystore | Self::SecureEnclave
        )
    }

    /// A short name for people.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Tpm => "TPM",
            Self::AndroidKeystore => "HW-AES-256-GCM (Android Keystore)",
            Self::SecureEnclave => "Secure Enclave",
            Self::Keychain => "Keychain",
            Self::PlainFile => "Software",
            Self::Memory => "Software (memory only)",
            Self::None => "None",
        }
    }
}

/// What is known of the agent's key, for a host to show.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[non_exhaustive]
pub struct AgentKeyStatus {
    /// Whether this home holds a key, usable now or not.
    pub present: bool,
    /// Whether the key signs now.
    pub usable: bool,
    /// Where the key in use is kept. For a key that does not open, where it
    /// is sealed.
    pub custody: KeyCustody,
    /// Whether hardware seals the key in use at rest.
    pub hardware_backed: bool,
    /// The plain key file of this home, where there is one.
    pub plain_key_file: Option<PathBuf>,
    /// Whether that file holds the key in use. `None` where there is no file,
    /// no key in use, or the file cannot be read.
    pub plain_key_file_matches: Option<bool>,
    /// Why the key does not open, where it does not.
    pub reason: Option<String>,
}

/// A place that keeps one Ed25519 seed sealed by the platform's key store.
pub(crate) trait SealedKeyHome: Send + Sync {
    /// Who seals the key.
    fn custody(&self) -> KeyCustody;

    /// Whether a sealed key is here. This looks at the files and asks no key
    /// store, so it answers also where the key store cannot be asked.
    fn holds_key(&self) -> bool;

    /// Open the sealed key as it is on disk now, not from a cache. An error
    /// changes nothing on disk.
    fn open(&self) -> Result<Seed, KeyringError>;

    /// The files a sealed key is kept in.
    fn files(&self) -> Vec<PathBuf>;

    /// Seal `seed` in place of any key that is here. The earlier key gives way
    /// only once the new one was sealed and opened again; after an error it is
    /// here as before.
    fn seal(&self, seed: &Seed) -> Result<(), KeyringError>;

    /// Delete the sealed key.
    fn remove(&self) -> Result<(), KeyringError>;
}

/// Why a key is written.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Why {
    /// It was just made, or comes from an earlier place, for a home that holds
    /// none. It replaces nothing.
    New,
    /// The caller gives it, in place of any other.
    Import,
}

fn remove_all(files: &[PathBuf]) {
    for file in files {
        let _ = std::fs::remove_file(file);
    }
}

/// The key as this process has it.
enum State {
    /// This home holds no key.
    Absent,
    /// The key is loaded.
    Ready {
        key: SigningKey,
        custody: KeyCustody,
    },
    /// A key is here and did not open.
    Closed { custody: KeyCustody, reason: String },
}

/// [`State`], and how often it was set. A look at the disk that began before
/// another thread imported or deleted the key does not undo that.
struct Held {
    changes: u64,
    state: State,
}

/// The agent's Ed25519 signer: one key, loaded from and kept in this home.
///
/// # Where the home is
///
/// `$CIRIS_DATA_DIR`, else `~/Documents/ciris-verify` on iOS, the current
/// directory on Android, and `{local data dir}/ciris-verify` on the other
/// systems. `$CIRIS_KEY_PATH` names a key file outright. On Linux and Windows
/// such a file is used as it is and its key is not sealed.
///
/// The module describes where in the home the key is and the rules for it.
pub struct MutableEd25519Signer {
    alias: String,
    /// This home.
    dir: PathBuf,
    /// Where releases before 27.5.0 kept the wallet seed of a home whose key
    /// was loaded from a phone's or a Mac's key store, if not in the home.
    earlier_wallet_dir: Option<PathBuf>,
    /// The plain key file, whether or not there is one.
    plain: PathBuf,
    /// The sealed key, where this platform has a store that can seal one.
    sealed: Option<Box<dyn SealedKeyHome>>,
    /// The public key of the sealed key, in hex.
    noted_public_key: PathBuf,
    /// The path [`Self::current_storage_path`] reports.
    storage_path: RwLock<Option<PathBuf>>,
    held: RwLock<Held>,
}

/// See [`MutableEd25519Signer::turn`].
struct Turn {
    _file: Option<crate::storage::durable::MintTurn>,
    _process: std::sync::MutexGuard<'static, ()>,
}

/// Whether two paths name one file, also one that is not there yet.
fn same_place(a: &Path, b: &Path) -> bool {
    let place = |path: &Path| {
        let dir = match path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };
        std::fs::canonicalize(dir)
            .ok()
            .zip(path.file_name().map(std::ffi::OsStr::to_os_string))
    };
    a == b || place(a).is_some_and(|a| Some(a) == place(b))
}

/// Whether the file is another user's. What this process writes beside it
/// could then be unreadable to the program the home belongs to.
#[allow(unused_variables)]
fn of_another_user(path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid takes nothing, cannot fail and touches no memory.
        let me = unsafe { libc::geteuid() };
        std::fs::metadata(path).is_ok_and(|file| file.uid() != me)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// `path` with `.unreadable` after its name, or `.unreadable-2` and so on: a
/// name that no file has.
fn aside(path: &Path) -> PathBuf {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let mut n = 1_u32;
    loop {
        let suffix = if n == 1 {
            String::new()
        } else {
            format!("-{n}")
        };
        let to = path.with_file_name(format!("{name}.unreadable{suffix}"));
        if to.symlink_metadata().is_err() {
            return to;
        }
        n += 1;
    }
}

/// The directory that holds the agent's key where `CIRIS_KEY_PATH` is not set.
fn home_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("CIRIS_DATA_DIR") {
        return PathBuf::from(dir);
    }
    #[cfg(target_os = "android")]
    let dir: Option<PathBuf> = {
        tracing::warn!(
            "CIRIS_DATA_DIR not set on Android - key persistence may not work. \
             Set CIRIS_DATA_DIR to Context.getFilesDir().getAbsolutePath()"
        );
        None
    };
    // `dirs::data_local_dir()` is the wrong place in an iOS sandbox, where
    // `dirs::home_dir()` is the container's root.
    #[cfg(target_os = "ios")]
    let dir = dirs::home_dir().map(|d| d.join("Documents").join("ciris-verify"));
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let dir = dirs::data_local_dir().map(|d| d.join("ciris-verify"));

    match dir {
        Some(dir) => {
            if let Err(e) = std::fs::create_dir_all(&dir) {
                tracing::warn!(
                    error = %e,
                    path = %dir.display(),
                    "Failed to create ciris-verify data directory"
                );
            }
            dir
        },
        None => PathBuf::from("."),
    }
}

/// The store that seals the agent's key on this platform.
#[allow(unused_variables)]
fn platform_sealed_home(
    alias: &str,
    dir: &Path,
    key_file_named: bool,
) -> Option<Box<dyn SealedKeyHome>> {
    #[cfg(target_os = "android")]
    let home: Option<Box<dyn SealedKeyHome>> = {
        // The TEE is sufficient; StrongBox is not asked for.
        match crate::platform::android::HardwareWrappedEd25519Signer::new(alias, dir, false) {
            Ok(home) => Some(Box::new(home)),
            Err(e) => {
                tracing::warn!(alias = %alias, error = %e, "no Keystore home for the agent's key");
                None
            },
        }
    };
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    let home: Option<Box<dyn SealedKeyHome>> = {
        match crate::platform::ios::SecureEnclaveWrappedEd25519Signer::new(alias, dir.to_path_buf())
        {
            Ok(home) => Some(Box::new(home)),
            Err(e) => {
                tracing::warn!(alias = %alias, error = %e, "no enclave home for the agent's key");
                None
            },
        }
    };
    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "macos")))]
    let home: Option<Box<dyn SealedKeyHome>> = if key_file_named {
        // The operator named the file the key is in, so it stays there.
        None
    } else {
        Some(Box::new(tpm::TpmKeyHome::new(alias, dir)))
    };
    home
}

/// What a key file holds: 32 raw bytes, or the same in base64 or hex.
fn parse_key_file(content: &[u8]) -> Option<Seed> {
    use base64::Engine as _;

    if let Ok(raw) = <[u8; SEED_LEN]>::try_from(content) {
        return Some(Seed::new(raw));
    }
    let text = Zeroizing::new(
        std::str::from_utf8(content)
            .ok()?
            .split_whitespace()
            .collect::<String>(),
    );
    let decoded = Zeroizing::new(
        hex::decode(text.as_str())
            .or_else(|_| base64::engine::general_purpose::STANDARD.decode(text.as_str()))
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(text.as_str()))
            .ok()?,
    );
    <[u8; SEED_LEN]>::try_from(decoded.as_slice())
        .ok()
        .map(Seed::new)
}

/// The seed in the key file `path`. `None`: there is no such file. An error:
/// it cannot be read or holds no key, or it is a link to a file that is not
/// there (a volume not mounted yet, say).
fn read_key_file(path: &Path) -> Result<Option<Seed>, KeyringError> {
    let content = match std::fs::read(path) {
        Ok(content) => Zeroizing::new(content),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && path.symlink_metadata().is_err() => {
            return Ok(None)
        },
        Err(e) => {
            return Err(KeyringError::StorageFailed {
                reason: format!("cannot read key file {}: {e}", path.display()),
            })
        },
    };
    parse_key_file(&content)
        .map(Some)
        .ok_or_else(|| KeyringError::InvalidKey {
            reason: format!(
                "{} is no Ed25519 key ({} bytes)",
                path.display(),
                content.len()
            ),
        })
}

fn public_of(seed: &Seed) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// The start of the fingerprint other parts of Verify name the key by: the
/// SHA-256 of the public key, in hex.
fn fingerprint(public_key: &[u8; 32]) -> String {
    use sha2::Digest as _;
    hex::encode(&sha2::Sha256::digest(public_key)[..8])
}

impl MutableEd25519Signer {
    /// Open the agent's key in this home, sealing one that is found in a plain
    /// file. Where there is no key the signer starts without one, and where
    /// one does not open it says so ([`Self::status`]) and makes no other.
    pub fn new(alias: impl Into<String>) -> Self {
        let alias = alias.into();
        let dir = home_dir();
        let own = dir.join(format!("{alias}.key"));
        // The home's own key file, named outright, is no other file.
        let named = std::env::var_os("CIRIS_KEY_PATH")
            .map(PathBuf::from)
            .filter(|named| !same_place(named, &own));
        let sealed = platform_sealed_home(&alias, &dir, named.is_some());
        let plain = named.unwrap_or(own);
        let mut signer = Self::in_home(alias, &dir, plain, sealed);
        if std::env::var_os("CIRIS_DATA_DIR").is_none() {
            signer.earlier_wallet_dir = dirs::data_local_dir().map(|dir| dir.join("ciris"));
        }
        signer
    }

    /// [`Self::new`] over given places.
    fn in_home(
        alias: String,
        dir: &Path,
        plain: PathBuf,
        sealed: Option<Box<dyn SealedKeyHome>>,
    ) -> Self {
        let signer = Self {
            noted_public_key: dir.join(format!("{alias}.ed25519.pub")),
            dir: dir.to_path_buf(),
            earlier_wallet_dir: None,
            alias,
            plain,
            sealed,
            storage_path: RwLock::new(None),
            held: RwLock::new(Held {
                changes: 0,
                state: State::Absent,
            }),
        };
        signer.look();
        match &signer.held().state {
            State::Ready { key, custody } => tracing::info!(
                alias = %signer.alias,
                custody = custody.label(),
                fingerprint = %fingerprint(&key.verifying_key().to_bytes()),
                "the agent's key is loaded"
            ),
            State::Absent => tracing::info!(alias = %signer.alias, "this home holds no agent key"),
            State::Closed { custody, reason } => tracing::error!(
                alias = %signer.alias,
                custody = custody.label(),
                reason = %reason,
                "the agent's key is here and does not open; it is left as it is and no other is made"
            ),
        }
        signer
    }

    fn held(&self) -> std::sync::RwLockReadGuard<'_, Held> {
        self.held
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn held_mut(&self) -> std::sync::RwLockWriteGuard<'_, Held> {
        self.held
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn set_state(&self, state: State) {
        let mut held = self.held_mut();
        held.changes += 1;
        held.state = state;
    }

    /// Look for the key on disk and load it, sealing one from a plain file.
    fn look(&self) {
        let changes = self.held().changes;
        let mut state = self.find_key();
        if self.can_move_in(&state) {
            // Another process may be at the same step: look again in turn.
            let _turn = self.turn();
            state = self.move_in(self.find_key());
        }
        let mut held = self.held_mut();
        let keeps_a_key =
            matches!(held.state, State::Ready { .. }) && !matches!(state, State::Ready { .. });
        if held.changes == changes && !keeps_a_key {
            held.state = state;
        }
    }

    /// The turn at making, moving, importing or deleting this key file's key.
    /// Threads of this process always take turns, and processes do where the
    /// directory of the key file takes a lock file and the system locks it.
    fn turn(&self) -> Turn {
        static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let process = TURN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = match self.plain.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };
        let file = crate::storage::mint_turn(dir, &self.alias, "ed25519")
            .map_err(|e| tracing::warn!(error = %e, "no turn at the agent's key file"))
            .ok();
        Turn {
            _file: file,
            _process: process,
        }
    }

    /// Find the key on disk. Writes nothing but the note of a public key.
    fn find_key(&self) -> State {
        if let Some(home) = self.sealed.as_deref().filter(|home| home.holds_key()) {
            if home.custody() == KeyCustody::Tpm {
                self.report_path();
            }
            return match open_guarded(home) {
                Ok(seed) => {
                    let public_key = public_of(&seed);
                    self.note_public_key(&public_key);
                    if let Ok(Some(plain)) = self.read_plain() {
                        if public_of(&plain) != public_key {
                            tracing::warn!(
                                path = %self.plain.display(),
                                file_key = %fingerprint(&public_of(&plain)),
                                key_in_use = %fingerprint(&public_key),
                                "the plain key file holds another key; the sealed key is used"
                            );
                        }
                    }
                    State::Ready {
                        key: SigningKey::from_bytes(&seed),
                        custody: home.custody(),
                    }
                },
                Err(e) => match self.same_key_in_plain_file() {
                    Some(seed) => {
                        self.report_path();
                        tracing::warn!(
                            error = %e,
                            sealed_by = home.custody().label(),
                            path = %self.plain.display(),
                            "the sealed agent key does not open; the plain file holds the same \
                             key and is used"
                        );
                        State::Ready {
                            key: SigningKey::from_bytes(&seed),
                            custody: KeyCustody::PlainFile,
                        }
                    },
                    None => State::Closed {
                        custody: home.custody(),
                        reason: e.to_string(),
                    },
                },
            };
        }

        self.report_path();
        match self.read_plain() {
            Ok(Some(seed)) => State::Ready {
                key: SigningKey::from_bytes(&seed),
                custody: KeyCustody::PlainFile,
            },
            Ok(None) => State::Absent,
            Err(e) => State::Closed {
                custody: KeyCustody::PlainFile,
                reason: e.to_string(),
            },
        }
    }

    /// Whether `state` is a key in a plain file that a key store could seal.
    fn can_move_in(&self, state: &State) -> bool {
        matches!(
            state,
            State::Ready {
                custody: KeyCustody::PlainFile,
                ..
            }
        ) && self.sealed.as_deref().is_some_and(|home| !home.holds_key())
    }

    /// Seal the key of a plain file. The file stays. The caller has the turn.
    fn move_in(&self, state: State) -> State {
        if !self.can_move_in(&state) {
            return state;
        }
        let (State::Ready { key, .. }, Some(home)) = (&state, self.sealed.as_deref()) else {
            return state;
        };
        if of_another_user(&self.plain) {
            tracing::info!(
                path = %self.plain.display(),
                "the key file is another user's; its key is not sealed by this one"
            );
            return state;
        }
        let seed = Seed::new(key.to_bytes());
        match self.seal_in_place(home, &seed) {
            Ok(()) => {
                let public = fingerprint(&public_of(&seed));
                tracing::info!(
                    custody = home.custody().label(),
                    fingerprint = %public,
                    path = %self.plain.display(),
                    "the agent's key is now sealed, as the same key; the plain file stays until \
                     its removal is asked for"
                );
                State::Ready {
                    key: SigningKey::from_bytes(&seed),
                    custody: home.custody(),
                }
            },
            Err(KeyringError::NotSupported { operation }) => {
                tracing::info!(
                    reason = %operation,
                    "no key store to seal the agent's key with; it stays in its file"
                );
                state
            },
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "the agent's key could not be sealed; it stays in its file"
                );
                state
            },
        }
    }

    /// The seed in this home's plain key file ([`read_key_file`]).
    fn read_plain(&self) -> Result<Option<Seed>, KeyringError> {
        read_key_file(&self.plain)
    }

    /// The plain file's seed, where it is the key that was sealed here.
    fn same_key_in_plain_file(&self) -> Option<Seed> {
        let noted = self.noted_public_key()?;
        self.read_plain()
            .ok()
            .flatten()
            .filter(|seed| public_of(seed) == noted)
    }

    fn noted_public_key(&self) -> Option<[u8; 32]> {
        let text = std::fs::read_to_string(&self.noted_public_key).ok()?;
        hex::decode(text.trim()).ok()?.try_into().ok()
    }

    /// Note which key is sealed here, for every user to read: it is public, and
    /// without it the plain file is not used in place of a sealed key that
    /// does not open.
    fn note_public_key(&self, public_key: &[u8; 32]) {
        if self.noted_public_key().as_ref() == Some(public_key) {
            return;
        }
        let text = format!("{}\n", hex::encode(public_key));
        let written =
            crate::storage::durable::write_private(&self.noted_public_key, text.as_bytes());
        #[cfg(unix)]
        let written = written.and_then(|()| {
            use std::os::unix::fs::PermissionsExt;
            let all = std::fs::Permissions::from_mode(0o644);
            std::fs::set_permissions(&self.noted_public_key, all)
        });
        if let Err(e) = written {
            tracing::warn!(error = %e, "the sealed key's public key could not be noted");
        }
    }

    /// Write the plain key file for its owner alone, whole or not at all where
    /// the system lets another file take its place (`replace_private`). A
    /// key that is made (`why`) is written only where no file is, and the
    /// answer is then whether it was.
    fn write_plain(&self, seed: &Seed, why: Why) -> Result<bool, KeyringError> {
        use crate::storage::durable::{create_private, replace_private, Created};
        // Through a link to the file it names, as an ordinary write would go.
        let path = match std::fs::canonicalize(&self.plain) {
            Ok(path) => path,
            Err(e) if self.plain.symlink_metadata().is_ok() => {
                return Err(KeyringError::StorageFailed {
                    reason: format!("{} leads nowhere: {e}", self.plain.display()),
                })
            },
            Err(_) => self.plain.clone(),
        };
        let written = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => std::fs::create_dir_all(parent),
            _ => Ok(()),
        }
        .and_then(|()| match why {
            Why::Import => replace_private(&path, &seed[..]).map(|()| true),
            Why::New => create_private(&path, &seed[..]).map(|created| created == Created::New),
        });
        written.map_err(|e| KeyringError::StorageFailed {
            reason: format!("cannot write key file {}: {e}", path.display()),
        })
    }

    /// Keep `seed` as this home's key: sealed where that is possible, else in
    /// the plain file. A key that was made or found elsewhere is held in memory
    /// where neither is possible; one that was given is then not taken, and
    /// the key in use stays. The caller has the turn.
    fn keep(&self, seed: &Seed, why: Why) -> Result<(), KeyringError> {
        let public_key = public_of(seed);
        let ready = |custody| State::Ready {
            key: SigningKey::from_bytes(seed),
            custody,
        };
        if let Some(home) = self.sealed.as_deref() {
            let earlier = self.noted_public_key();
            let sealed = match self.seal_in_place(home, seed) {
                Ok(()) => {
                    self.set_state(ready(home.custody()));
                    if let Ok(Some(plain)) = self.read_plain() {
                        if public_of(&plain) != public_key {
                            tracing::warn!(
                                path = %self.plain.display(),
                                "the plain key file still holds the earlier key"
                            );
                        }
                    }
                    return Ok(());
                },
                Err(e) => e,
            };
            // A sealed key is here, and the next start would read that one.
            // The same key brought back from a recovery copy goes to the plain
            // file, where the next start finds it by its public key.
            if home.holds_key() && earlier != Some(public_key) {
                return Err(KeyringError::HardwareError {
                    reason: format!(
                        "this home holds a sealed key that the new one would replace, and the \
                         new one could not be sealed: {sealed}"
                    ),
                });
            }
            if let KeyringError::NotSupported { operation } = &sealed {
                tracing::info!(
                    reason = %operation,
                    "no key store to seal the agent's key with; it goes to a file"
                );
            } else {
                tracing::warn!(
                    error = %sealed,
                    "the agent's key could not be sealed; it goes to a file"
                );
            }
        }
        self.report_path();
        let custody = match self.write_plain(seed, why) {
            Ok(true) => KeyCustody::PlainFile,
            // Another process made the key where the system has no locks.
            Ok(false) => {
                return match self.find_key() {
                    found @ State::Ready { .. } => {
                        self.set_state(found);
                        Ok(())
                    },
                    _ => Err(KeyringError::StorageFailed {
                        reason: format!("{} appeared and does not open", self.plain.display()),
                    }),
                }
            },
            Err(e) if why == Why::Import => return Err(e),
            Err(e) => {
                tracing::error!(
                    error = %e,
                    "the agent's key could not be written and is lost when this process ends"
                );
                KeyCustody::Memory
            },
        };
        self.set_state(ready(custody));
        Ok(())
    }

    /// Seal `seed` in place of the sealed key. Its public key is noted first,
    /// so that after a break in between another key in the plain file is not
    /// taken for it, and an earlier sealed key that does not open is copied
    /// aside. After an error all is as before.
    fn seal_in_place(&self, home: &dyn SealedKeyHome, seed: &Seed) -> Result<(), KeyringError> {
        let earlier = self.noted_public_key();
        let mut kept: Vec<PathBuf> = Vec::new();
        if home.holds_key() && open_guarded(home).is_err() {
            for file in home.files().iter().filter(|file| file.exists()) {
                let to = aside(file);
                let copied = std::fs::read(file)
                    .and_then(|bytes| crate::storage::durable::write_private(&to, &bytes));
                kept.push(to);
                if let Err(e) = copied {
                    remove_all(&kept);
                    return Err(KeyringError::StorageFailed {
                        reason: format!("cannot keep a copy of {}: {e}", file.display()),
                    });
                }
            }
        }
        self.note_public_key(&public_of(seed));
        let sealed = seal_guarded(home, seed);
        if sealed.is_err() {
            remove_all(&kept);
            match earlier {
                Some(earlier) => self.note_public_key(&earlier),
                None => remove_all(std::slice::from_ref(&self.noted_public_key)),
            }
        } else if !kept.is_empty() {
            tracing::warn!(
                kept_as = ?kept,
                "the earlier sealed key did not open; a copy of its files is kept"
            );
        }
        sealed
    }

    /// Run `f` on the key. Where none is loaded the disk is asked again: a
    /// key store that could not be asked may answer now, and another process
    /// may have made the key.
    fn with_key<T>(&self, f: impl Fn(&SigningKey) -> T) -> Result<T, KeyringError> {
        if let State::Ready { key, .. } = &self.held().state {
            return Ok(f(key));
        }
        self.look();
        match &self.held().state {
            State::Ready { key, .. } => Ok(f(key)),
            State::Absent => Err(KeyringError::KeyNotFound {
                alias: self.alias.clone(),
            }),
            State::Closed { custody, reason } => Err(KeyringError::HardwareError {
                reason: format!(
                    "the agent's key is here ({}) and does not open: {reason}. It is left as it \
                     is and no other key is made",
                    custody.label()
                ),
            }),
        }
    }

    /// Where the key in use is kept, and what else this home holds.
    #[must_use]
    pub fn status(&self) -> AgentKeyStatus {
        let (present, usable, custody, public_key, reason) = match &self.held().state {
            State::Ready { key, custody } => (
                true,
                true,
                *custody,
                Some(key.verifying_key().to_bytes()),
                None,
            ),
            State::Absent => (false, false, KeyCustody::None, None, None),
            State::Closed { custody, reason } => {
                (true, false, *custody, None, Some(reason.clone()))
            },
        };
        let plain = self.read_plain();
        AgentKeyStatus {
            present,
            usable,
            custody,
            hardware_backed: usable && custody.is_hardware_backed(),
            plain_key_file: (!matches!(plain, Ok(None))).then(|| self.plain.clone()),
            plain_key_file_matches: match (plain, public_key) {
                (Ok(Some(seed)), Some(public_key)) => Some(public_of(&seed) == public_key),
                _ => None,
            },
            reason,
        }
    }

    /// Where the key in use is kept.
    #[must_use]
    pub fn custody(&self) -> KeyCustody {
        match &self.held().state {
            State::Ready { custody, .. } | State::Closed { custody, .. } => *custody,
            State::Absent => KeyCustody::None,
        }
    }

    /// Whether hardware seals the key in use at rest. `false` without a key.
    #[must_use]
    pub fn is_hardware_backed(&self) -> bool {
        matches!(&self.held().state, State::Ready { custody, .. } if custody.is_hardware_backed())
    }

    /// Delete the plain key file of a home whose key is sealed.
    ///
    /// The file is deleted only if the sealed key opens now, from disk, and is
    /// the key in the file. Returns whether there was a file.
    ///
    /// A key sealed by hardware cannot be read on another machine, nor on this
    /// one once its TPM is cleared, and the file may be the only other copy.
    /// So the caller asks the person first and passes `recovery_copy_saved`
    /// only on their word. [`Self::import_key`] brings the key back from such
    /// a copy. An earlier version of this library finds no key in a home whose
    /// plain file is gone.
    ///
    /// The file is unlinked, not overwritten: on a journaling file system or
    /// flash storage its bytes may remain readable on the medium.
    ///
    /// # Errors
    /// [`KeyringError::NotSupported`] without `recovery_copy_saved` or where
    /// the key is not sealed; [`KeyringError::InvalidKey`] where the file
    /// holds another key; the error of opening the sealed key or of the file.
    /// The file is then still there.
    pub fn remove_plain_key_file(&self, recovery_copy_saved: bool) -> Result<bool, KeyringError> {
        if !recovery_copy_saved {
            return Err(KeyringError::NotSupported {
                operation: "removing the plain key file before a recovery copy is saved".into(),
            });
        }
        let _turn = self.turn();
        let Some(plain) = self.read_plain()? else {
            return Ok(false);
        };
        let Some(home) = self.sealed.as_deref().filter(|home| home.holds_key()) else {
            return Err(KeyringError::NotSupported {
                operation: "removing the plain key file of a key that is not sealed".into(),
            });
        };
        let sealed = open_guarded(home)?;
        if public_of(&sealed) != public_of(&plain) {
            return Err(KeyringError::InvalidKey {
                reason: format!(
                    "{} holds another key than the sealed one",
                    self.plain.display()
                ),
            });
        }
        // Where the file is a link, the file it names holds the key.
        std::fs::canonicalize(&self.plain)
            .and_then(std::fs::remove_file)
            .map_err(|e| KeyringError::StorageFailed {
                reason: format!("cannot delete key file {}: {e}", self.plain.display()),
            })?;
        let _ = std::fs::remove_file(&self.plain);
        self.set_state(State::Ready {
            key: SigningKey::from_bytes(&sealed),
            custody: home.custody(),
        });
        tracing::info!(
            path = %self.plain.display(),
            sealed_by = home.custody().label(),
            "the plain key file is deleted; the agent's key is sealed"
        );
        Ok(true)
    }

    /// Load the key from disk again. `Ok(false)`: there is none.
    ///
    /// # Errors
    /// A key is here and does not open.
    pub fn try_load_persisted_key(&self) -> Result<bool, KeyringError> {
        self.look();
        match &self.held().state {
            State::Ready { .. } => Ok(true),
            State::Absent => Ok(false),
            State::Closed { reason, .. } => Err(KeyringError::StorageFailed {
                reason: reason.clone(),
            }),
        }
    }

    /// Write the loaded key to disk where it is not there yet. `Ok(false)`:
    /// no key is loaded.
    ///
    /// # Errors
    /// The key could not be written, or another key is on disk by now.
    pub fn persist_key(&self) -> Result<bool, KeyringError> {
        let seed = match &self.held().state {
            State::Ready { key, custody } if *custody == KeyCustody::Memory => {
                Seed::new(key.to_bytes())
            },
            State::Ready { .. } => return Ok(true),
            State::Absent | State::Closed { .. } => return Ok(false),
        };
        let _turn = self.turn();
        if !matches!(self.find_key(), State::Absent) {
            return Err(KeyringError::KeyAlreadyExists {
                alias: self.alias.clone(),
            });
        }
        self.keep(&seed, Why::New)?;
        if self.custody() == KeyCustody::Memory {
            return Err(KeyringError::StorageFailed {
                reason: format!("cannot write key file {}", self.plain.display()),
            });
        }
        Ok(true)
    }

    /// Delete this home's key from disk, sealed and plain. A loaded key stays
    /// loaded. Returns whether there was one.
    ///
    /// # Errors
    /// A file could not be deleted.
    pub fn delete_persisted_key(&self) -> Result<bool, KeyringError> {
        let _turn = self.turn();
        let mut deleted = false;
        if let Some(home) = self.sealed.as_deref().filter(|home| home.holds_key()) {
            home.remove()?;
            deleted = true;
        }
        for path in [&self.plain, &self.noted_public_key] {
            match std::fs::remove_file(path) {
                Ok(()) => deleted |= path == &self.plain,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
                Err(e) => {
                    return Err(KeyringError::StorageFailed {
                        reason: format!("cannot delete {}: {e}", path.display()),
                    })
                },
            }
        }
        Ok(deleted)
    }

    fn report_path(&self) {
        *self
            .storage_path
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(self.plain.clone());
    }

    /// The seed the wallet's is derived from: that of a key that is or was kept
    /// in a file. A key that only a phone's or a Mac's key store ever held has
    /// none, and its wallet's seed is drawn.
    fn seed_for_wallet(&self) -> Option<Seed> {
        self.get_seed().map(Seed::new).or_else(|| {
            let public_key = match &self.held().state {
                State::Ready { key, .. } => key.verifying_key().to_bytes(),
                _ => return None,
            };
            let plain = self.read_plain().ok().flatten()?;
            (public_of(&plain) == public_key).then_some(plain)
        })
    }

    /// The path of this home's plain key file. `None` where the key was loaded
    /// from the Android Keystore or the Secure Enclave.
    pub fn current_storage_path(&self) -> Option<PathBuf> {
        self.storage_path
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Take `key_bytes` (a 32-byte seed) as this home's key, in place of any
    /// other: a Portal-issued key, or the key's own recovery copy. It is
    /// sealed where that is possible and written to the plain file otherwise.
    ///
    /// # Errors
    /// [`KeyringError::InvalidKey`] for another length;
    /// [`KeyringError::HardwareError`] where a sealed key is here and the new
    /// one could not be sealed in its place; [`KeyringError::StorageFailed`]
    /// where it could be neither sealed nor written. The key given is then not
    /// taken, and the earlier key is still here.
    pub fn import_key(&self, key_bytes: &[u8]) -> Result<(), KeyringError> {
        let seed = Seed::new(<[u8; SEED_LEN]>::try_from(key_bytes).map_err(|_| {
            KeyringError::InvalidKey {
                reason: format!(
                    "Ed25519 key must be {SEED_LEN} bytes, got {} bytes",
                    key_bytes.len()
                ),
            }
        })?);
        let _turn = self.turn();
        self.keep(&seed, Why::Import)?;
        let public = fingerprint(&public_of(&seed));
        tracing::info!(
            custody = self.custody().label(),
            fingerprint = %public,
            "the agent's key is imported"
        );
        Ok(())
    }

    /// Take the key in `path` (32 raw bytes, or the same in base64 or hex) for a
    /// home that holds none: a key file of an earlier place. Returns whether
    /// it was taken; a home that holds a key, also one that does not open,
    /// keeps it. The file is left as it is.
    ///
    /// # Errors
    /// The file is not there, cannot be read or is no key.
    pub fn adopt_key_file(&self, path: &Path) -> Result<bool, KeyringError> {
        let seed = read_key_file(path)?.ok_or_else(|| KeyringError::KeyNotFound {
            alias: path.display().to_string(),
        })?;
        let _turn = self.turn();
        if !matches!(self.find_key(), State::Absent) {
            return Ok(false);
        }
        self.keep(&seed, Why::New)?;
        Ok(true)
    }

    /// Make a key for a home that holds none. A home that holds one keeps it:
    /// the call then succeeds and that key is the signer's.
    ///
    /// # Errors
    /// A key is here and does not open, or the random source is not healthy.
    pub fn generate_key(&self) -> Result<(), KeyringError> {
        if matches!(&self.held().state, State::Ready { .. }) {
            return Ok(());
        }
        // One caller makes the key, in one process or in several. The others
        // find it when their turn comes.
        let _turn = self.turn();
        let found = self.move_in(self.find_key());
        let closed = match &found {
            State::Absent => None,
            State::Ready { .. } => {
                self.set_state(found);
                return Ok(());
            },
            State::Closed { custody, reason } => Some(KeyringError::HardwareError {
                reason: format!(
                    "no key is made: this home holds one ({}) that does not open: {reason}",
                    custody.label()
                ),
            }),
        };
        if let Some(e) = closed {
            self.set_state(found);
            return Err(e);
        }
        let mut seed = Seed::new([0u8; SEED_LEN]);
        crate::mint_key_material(&mut seed[..], "the agent's key")?;
        self.keep(&seed, Why::New)?;
        tracing::info!(custody = self.custody().label(), "the agent has a new key");
        Ok(())
    }

    /// Whether this home holds a key, also one that does not open now. A
    /// caller that makes a key where this is `false` never replaces one.
    pub fn has_key(&self) -> bool {
        if matches!(&self.held().state, State::Absent) {
            self.look();
        }
        !matches!(&self.held().state, State::Absent)
    }

    /// Forget the key and delete it from disk, sealed and plain.
    ///
    /// # Errors
    /// A file could not be deleted.
    pub fn clear_key(&self) -> Result<(), KeyringError> {
        self.delete_persisted_key()?;
        self.set_state(State::Absent);
        tracing::info!(alias = %self.alias, "the agent's key is deleted");
        Ok(())
    }

    /// The public key. `None` where there is no key or it does not open.
    pub fn get_public_key(&self) -> Option<Vec<u8>> {
        self.with_key(|key| key.verifying_key().to_bytes().to_vec())
            .map_err(|e| tracing::warn!(error = %e, "no public key of the agent"))
            .ok()
    }

    /// Sign `data`.
    ///
    /// # Errors
    /// [`KeyringError::KeyNotFound`] where there is no key;
    /// [`KeyringError::HardwareError`] where it does not open.
    pub fn sign(&self, data: &[u8]) -> Result<Vec<u8>, KeyringError> {
        self.with_key(|key| key.sign(data).to_bytes().to_vec())
    }

    /// The alias of the key.
    pub fn alias(&self) -> String {
        self.alias.clone()
    }

    /// What is known of the key, as text for a log.
    pub fn diagnostics(&self) -> String {
        let status = self.status();
        format!(
            "MutableEd25519Signer diagnostics:\n\
             - alias: {}\n\
             - has_key: {}\n\
             - usable: {}\n\
             - hardware_backed: {} - {}\n\
             - reason: {}\n\
             - plain_key_file: {:?} (the key in use: {:?})\n\
             - storage_path: {:?}\n\
             - CIRIS_KEY_PATH: {:?}\n\
             - CIRIS_DATA_DIR: {:?}",
            self.alias,
            status.present,
            status.usable,
            status.hardware_backed,
            status.custody.label(),
            status.reason.as_deref().unwrap_or("none"),
            status.plain_key_file,
            status.plain_key_file_matches,
            self.current_storage_path(),
            std::env::var("CIRIS_KEY_PATH").ok(),
            std::env::var("CIRIS_DATA_DIR").ok(),
        )
    }

    /// The seed, for deriving other keys from it (HKDF). Never log, show or
    /// send it, and wipe it after use.
    ///
    /// `None` where no key is loaded, and for a key kept by the Android
    /// Keystore or by Apple's key store.
    ///
    /// [`Self::get_wallet_seed`] derives from it.
    #[must_use]
    pub fn get_seed(&self) -> Option<[u8; 32]> {
        match &self.held().state {
            State::Ready {
                key,
                custody: KeyCustody::Tpm | KeyCustody::PlainFile | KeyCustody::Memory,
            } => Some(key.to_bytes()),
            _ => None,
        }
    }
}

/// Open a sealed key. A panic in a key store's own code is an error like any
/// other, and none of them says that there is no key.
fn open_guarded(home: &dyn SealedKeyHome) -> Result<Seed, KeyringError> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| home.open())).unwrap_or_else(|_| {
        Err(KeyringError::PlatformError {
            message: "the key store panicked while opening the key".into(),
        })
    })
}

/// Seal a key, with a panic as an error.
fn seal_guarded(home: &dyn SealedKeyHome, seed: &Seed) -> Result<(), KeyringError> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| home.seal(seed))).unwrap_or_else(
        |_| {
            Err(KeyringError::PlatformError {
                message: "the key store panicked while sealing the key".into(),
            })
        },
    )
}
