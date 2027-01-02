//! The password-protected recovery copy of an agent's key, a text file.
//!
//! A sealed key opens on the machine that sealed it and nowhere else, so a
//! person who loses the machine, or whose TPM is cleared, loses the key. The
//! copy is what they keep elsewhere. It holds the seed of the agent's Ed25519
//! key and nothing else: no key stored under a name (`store_named_key`), and no
//! wallet seed that an earlier release left in the home.
//!
//! # The file
//!
//! JSON with these members, byte strings in lowercase hex:
//!
//! | member | |
//! |---|---|
//! | `format` | `ciris-agent-recovery-copy/1` |
//! | `public_key` | the agent's Ed25519 public key, 32 bytes, so a person can tell two copies apart |
//! | `kdf` | `argon2id` |
//! | `memory_kib`, `passes`, `lanes` | its cost |
//! | `salt` | 16 bytes, drawn for each copy |
//! | `cipher` | `aes-256-gcm` |
//! | `nonce` | 12 bytes, drawn for each copy |
//! | `sealed` | the seed, encrypted: 32 bytes and the tag of 16 |
//! | `check` | SHA-256 of the associated data, the nonce and `sealed`, which tells damage from a wrong password |
//!
//! `key = Argon2id(NFC(password), salt, cost)`, version 0x13 (RFC 9106), 32
//! bytes. The cipher's associated data is the format's name, a zero byte, the
//! public key, the cost (three big-endian `u32`) and the salt, so none of them
//! can be changed without the password. A reader takes this format and no other.
//!
//! Whoever has the file can try passwords for as long as they like. The cost
//! makes each try slow; the password has to do the rest.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::error::KeyringError;

/// The `format` of the files this module writes and reads.
pub const FORMAT: &str = "ciris-agent-recovery-copy/1";

/// The shortest password a copy is made with, in characters.
pub const MIN_PASSWORD_CHARS: usize = 12;

const SEED_LEN: usize = 32;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const SEALED_LEN: usize = SEED_LEN + 16;

/// A longer text is no copy; one takes under 1 KiB.
const MAX_FILE: usize = 16 * 1024;

/// The public key of the agent whose seed this is.
pub(crate) fn public_key(seed: &[u8; SEED_LEN]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}

/// Why a copy was not made, not read or not taken.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RecoveryCopyError {
    /// The password has fewer than [`MIN_PASSWORD_CHARS`] characters.
    #[error("the password is too short: a copy takes at least {MIN_PASSWORD_CHARS} characters")]
    PasswordTooShort,
    /// The text is not a recovery copy.
    #[error("this is not a recovery copy of an agent's key")]
    NotACopy,
    /// It is a recovery copy of a form this version does not read.
    #[error("this recovery copy has a form that this version does not read: {0}")]
    UnknownForm(String),
    /// The file was changed or cut off after it was made.
    #[error("this recovery copy is damaged")]
    Damaged,
    /// The file is whole and this password does not open it.
    #[error("the password does not open this recovery copy")]
    WrongPassword,
    /// This home has another key than the copy. Nothing was changed.
    #[error("this home holds another key; nothing was changed")]
    HoldsAnotherKey,
    /// This home has a key that does not open, and nothing says that it is the
    /// copy's. Nothing was changed.
    #[error("this home holds a key that does not open and may be another; nothing was changed")]
    HoldsUnreadKey,
    /// The key store or the disk did not do its part.
    #[error(transparent)]
    Keyring(#[from] KeyringError),
}

impl RecoveryCopyError {
    /// The reason in one word, for a program.
    #[must_use]
    pub fn token(&self) -> &'static str {
        match self {
            Self::PasswordTooShort => "password_too_short",
            Self::NotACopy => "not_a_copy",
            Self::UnknownForm(_) => "unknown_form",
            Self::Damaged => "damaged",
            Self::WrongPassword => "wrong_password",
            Self::HoldsAnotherKey => "holds_another_key",
            Self::HoldsUnreadKey => "holds_unread_key",
            Self::Keyring(_) => "keyring",
        }
    }
}

/// What one try of a password costs (RFC 9106).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Cost {
    memory_kib: u32,
    passes: u32,
    lanes: u32,
}

impl Cost {
    /// RFC 9106's second recommended setting: 64 MiB, which a phone has.
    const WRITTEN: Self = Self {
        memory_kib: 64 * 1024,
        passes: 3,
        lanes: 4,
    };

    /// A file states its cost and cannot make a reader spend more than this.
    fn readable(self) -> bool {
        (8 * self.lanes..=256 * 1024).contains(&self.memory_kib)
            && (1..=16).contains(&self.passes)
            && (1..=16).contains(&self.lanes)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    format: String,
    #[serde(with = "hex::serde")]
    public_key: [u8; 32],
    kdf: String,
    memory_kib: u32,
    passes: u32,
    lanes: u32,
    #[serde(with = "hex::serde")]
    salt: [u8; SALT_LEN],
    cipher: String,
    #[serde(with = "hex::serde")]
    nonce: [u8; NONCE_LEN],
    #[serde(with = "hex::serde")]
    sealed: Vec<u8>,
    #[serde(with = "hex::serde")]
    check: [u8; 32],
}

impl File {
    fn cost(&self) -> Cost {
        Cost {
            memory_kib: self.memory_kib,
            passes: self.passes,
            lanes: self.lanes,
        }
    }

    /// The format's name, a zero byte, the public key, the cost as three
    /// big-endian 32-bit integers, and the salt.
    fn associated_data(&self) -> Vec<u8> {
        let mut out = FORMAT.as_bytes().to_vec();
        out.push(0);
        out.extend_from_slice(&self.public_key);
        for n in [self.memory_kib, self.passes, self.lanes] {
            out.extend_from_slice(&n.to_be_bytes());
        }
        out.extend_from_slice(&self.salt);
        out
    }

    fn computed_check(&self) -> [u8; 32] {
        Sha256::new()
            .chain_update(self.associated_data())
            .chain_update(self.nonce)
            .chain_update(&self.sealed)
            .finalize()
            .into()
    }
}

/// Make the copy of the agent's key whose seed is `seed`, under `password`.
///
/// # Errors
/// [`RecoveryCopyError::PasswordTooShort`], or the random source is not
/// healthy.
pub fn write(seed: &[u8; SEED_LEN], password: &str) -> Result<String, RecoveryCopyError> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    crate::mint_key_material(&mut salt, "the salt of a recovery copy")?;
    crate::mint_key_material(&mut nonce, "the nonce of a recovery copy")?;
    write_with(seed, password, salt, nonce)
}

fn write_with(
    seed: &[u8; SEED_LEN],
    password: &str,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
) -> Result<String, RecoveryCopyError> {
    let password = normal(password);
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(RecoveryCopyError::PasswordTooShort);
    }
    let Cost {
        memory_kib,
        passes,
        lanes,
    } = Cost::WRITTEN;
    let mut file = File {
        format: FORMAT.into(),
        public_key: public_key(seed),
        kdf: "argon2id".into(),
        memory_kib,
        passes,
        lanes,
        salt,
        cipher: "aes-256-gcm".into(),
        nonce,
        sealed: Vec::new(),
        check: [0; 32],
    };
    file.sealed = cipher(&password, &file)?
        .encrypt(
            Nonce::from_slice(&file.nonce),
            Payload {
                msg: seed,
                aad: &file.associated_data(),
            },
        )
        .map_err(|_| KeyringError::OperationFailed {
            reason: "the recovery copy could not be encrypted".into(),
        })?;
    file.check = file.computed_check();
    serde_json::to_string_pretty(&file)
        .map(|text| text + "\n")
        .map_err(|e| KeyringError::SerializationError(e.to_string()).into())
}

/// Open a copy with its password, and return the seed of the agent's key.
///
/// # Errors
/// The text is no copy, is damaged or has a form this version does not read, or
/// the password is another.
pub fn read(text: &str, password: &str) -> Result<Zeroizing<[u8; SEED_LEN]>, RecoveryCopyError> {
    let file = parse(text)?;
    let plain = cipher(&normal(password), &file)?
        .decrypt(
            Nonce::from_slice(&file.nonce),
            Payload {
                msg: &file.sealed,
                aad: &file.associated_data(),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| RecoveryCopyError::WrongPassword)?;
    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
    // `parse` has checked the length.
    seed.copy_from_slice(&plain);
    // Made by another program, with a public key that is not its key's.
    if public_key(&seed) != file.public_key {
        return Err(RecoveryCopyError::Damaged);
    }
    Ok(seed)
}

/// The file, whole and of this form.
fn parse(text: &str) -> Result<File, RecoveryCopyError> {
    /// What every form has.
    #[derive(Deserialize)]
    struct Named {
        format: String,
    }
    let family = FORMAT.trim_end_matches(|c: char| c.is_ascii_digit());
    if text.len() > MAX_FILE {
        return Err(RecoveryCopyError::NotACopy);
    }
    let named = match serde_json::from_str::<Named>(text) {
        Ok(named) => named,
        // Cut off or changed, and still to be recognised.
        Err(_) if text.contains(family) => return Err(RecoveryCopyError::Damaged),
        Err(_) => return Err(RecoveryCopyError::NotACopy),
    };
    if named.format != FORMAT {
        return Err(if named.format.starts_with(family) {
            RecoveryCopyError::UnknownForm(named.format)
        } else {
            RecoveryCopyError::NotACopy
        });
    }
    let file: File = serde_json::from_str(text).map_err(|_| RecoveryCopyError::Damaged)?;
    if file.computed_check() != file.check || file.sealed.len() != SEALED_LEN {
        return Err(RecoveryCopyError::Damaged);
    }
    if file.kdf != "argon2id" || file.cipher != "aes-256-gcm" || !file.cost().readable() {
        return Err(RecoveryCopyError::UnknownForm(format!(
            "{} {:?} {}",
            file.kdf,
            file.cost(),
            file.cipher
        )));
    }
    Ok(file)
}

/// One password typed on two keyboards can come as different code points.
fn normal(password: &str) -> Zeroizing<String> {
    Zeroizing::new(password.nfc().collect())
}

fn cipher(password: &str, file: &File) -> Result<Aes256Gcm, RecoveryCopyError> {
    let Cost {
        memory_kib,
        passes,
        lanes,
    } = file.cost();
    let failed = |e: argon2::Error| KeyringError::OperationFailed {
        reason: format!("the password could not be turned into a key: {e}"),
    };
    let params = argon2::Params::new(memory_kib, passes, lanes, Some(32)).map_err(failed)?;
    let mut key = Zeroizing::new([0u8; 32]);
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(password.as_bytes(), &file.salt, &mut key[..])
        .map_err(failed)?;
    Ok(Aes256Gcm::new(aes_gcm::Key::<Aes256Gcm>::from_slice(
        &key[..],
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Made without this code: `tests/vectors/recovery_copy/gen_recovery_copy.py`.
    const VECTORS: &str = include_str!("../tests/vectors/recovery_copy/recovery_copy_v1.json");

    fn bytes<const N: usize>(text: &serde_json::Value) -> [u8; N] {
        hex::decode(text.as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    }

    #[test]
    fn copies_made_elsewhere_open_and_the_same_ones_are_made_here() {
        let vectors: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
        let held: [u8; 32] = bytes(&vectors["seed"]);
        assert_eq!(vectors["format"], FORMAT);
        let (mut opened, mut made) = (0, 0);
        for case in vectors["opens"].as_array().unwrap() {
            let (copy, password) = (
                case["copy"].as_str().unwrap(),
                case["password"].as_str().unwrap(),
            );
            let got = read(copy, password).unwrap_or_else(|e| panic!("{}: {e}", case["name"]));
            assert_eq!(*got, held, "{}", case["name"]);
            opened += 1;
            if case["salt"].is_string() {
                let here = write_with(&held, password, bytes(&case["salt"]), bytes(&case["nonce"]));
                assert_eq!(here.unwrap(), copy, "{}", case["name"]);
                made += 1;
            }
        }
        assert_eq!((opened, made), (4, 2));
    }

    #[test]
    fn a_copy_that_does_not_open_says_why() {
        let vectors: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
        let cases = vectors["refused"].as_array().unwrap();
        assert_eq!(cases.len(), 19);
        for case in cases {
            let got = read(
                case["copy"].as_str().unwrap(),
                case["password"].as_str().unwrap(),
            );
            let why = got.err().map(|e| e.token());
            assert_eq!(why, case["reason"].as_str(), "{}", case["name"]);
        }
    }

    #[test]
    fn no_copy_is_made_under_a_short_password_and_no_two_are_alike() {
        let vectors: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
        let held: [u8; 32] = bytes(&vectors["seed"]);
        // Eleven letters, one of them typed as two code points.
        for short in ["", "elevenchars", "cafe\u{301} au lai"] {
            let refused = write(&held, short).unwrap_err();
            assert_eq!(refused.token(), "password_too_short", "{short:?}");
        }
        let (one, two) = (
            write(&held, "twelve chars").unwrap(),
            write(&held, "twelve chars").unwrap(),
        );
        let field = |copy: &str, name: &str| {
            serde_json::from_str::<serde_json::Value>(copy).unwrap()[name].clone()
        };
        for name in ["salt", "nonce", "sealed"] {
            assert_ne!(field(&one, name), field(&two, name), "{name}");
        }
        assert!(!one.contains(&hex::encode(held)));
        assert!(one.len() < 1024, "{}", one.len());
    }
}
