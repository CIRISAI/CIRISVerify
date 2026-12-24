//! FSD-009 §5 and §6: the **slot** of the hardened link.
//!
//! One stored state of [`ciris_crypto::link`] (78 bytes, FSD-009 §3.4) for
//! each pair of devices, sealed by the storage tier the keyring selects for
//! the store's directory (TPM plugin, Secure Enclave, Android Keystore or
//! software) and written by that tier's durable store call
//! ([`SecureBlobStorage::store_durable`], FSD-009 §5.2).
//! `FSD/FSD-009_HARDENED_LINK.md` is normative. **It has not survived outside
//! attack.**
//!
//! ## The calls (FSD-009 §6.1; the names are provisional)
//!
//! ```text
//! let slots = LinkSlots::open(alias, dir, local_name)?;  // exclusive; durable storage or a refusal
//!
//! let half = slots.trade_begin()?;                   // 32 bytes to show the far device
//! slots.trade_complete(peer, half, &theirs)?;        // stored before it returns; never replaces a slot
//! slots.remove(peer)?;                               // only on the person's act
//! LinkSlots::remove_store(alias, dir)?;              // only on the person's act; needs no open store
//!
//! // initiator
//! let hold = slots.hold(peer)?;                      // None: no slot.  Busy: a hold is out
//! let offer = hold.offer()?;                         // draws f_i; offer.fresh() goes into msg1
//! let (attempt, proof_i) = offer.open(&f_r, &x, &caller_part)?;
//! match attempt.settle(&proof_r)? { … }
//!
//! // responder, after transit's `Responder::open`
//! // msg1 offered: answer under the slot, or answer without the link
//! match slots.hold_to_answer(peer)? {                // applies FSD-009 §6.3
//!     Answering::Slot(mut hold) => {                 // transit: `answer_link`
//!         let f_r = hold.fresh()?;                   // drawn once
//!         let (attempt, proof_r) = hold.answer(&f_i, &x, &caller_part)?;
//!         match attempt.settle(&proof_i)? { … }
//!     }
//!     Answering::NoSlot(no_slot) => { … }            // transit: `answer(no_slot, …)`
//! }
//! // msg1 did not offer: answer only where no slot exists
//! match slots.no_slot(peer)? {
//!     Some(no_slot) => { … }                         // transit: `answer(no_slot, …)`
//!     None => { … }                                  // transit: `require_link` refuses
//! }
//! ```
//!
//! The responder's one answer without the link, transit's
//! `ResponderOpened::answer`, takes a [`NoSlot`]. This module hands one out
//! only where it holds no slot for the peer ([`LinkSlots::hold_to_answer`],
//! [`LinkSlots::no_slot`]), so an end that takes its token from here cannot
//! answer a peer it holds a slot for without the link (caller rule 7).
//! Transit's public constructor, `NoSlot::for_a_build_with_no_slot_store`,
//! is for a build with no slot store: a build that links this store MUST NOT
//! call it, nor transit's `Responder::accept` or `Initiator::start` for a
//! peer it holds a slot for. Where it does, the rule is the caller's.
//!
//! [`LinkAttempt::settle`] is `accept`, then `finish`, then the durable
//! write, as one call ([`Settled`]). The session key and a reply leave the
//! keyring only after the write has returned. If the write fails nothing is
//! released, the live secret is discarded, and the slot's state is loaded
//! again from the store (FSD-009 §6.2). Where the write failed before its
//! rename, that end did not move and did not finish. Where only the
//! directory's flush after the rename failed, the state loaded again is the
//! finished one: that end finished, as one whose last frame was lost, and the
//! next session is in step.
//!
//! ## What the slot keeps
//!
//! - **One live secret for each stored state** (§5.4): [`LinkSlots::open`]
//!   takes an exclusive, non-blocking lock on the directory and holds it, and
//!   a slot gives out one hold at a time ([`LinkSlotError::Busy`]). One
//!   directory holds one store: a directory that holds another alias's slots
//!   or name is refused ([`OpenRefused::ForeignStore`]). The directory is
//!   resolved to its canonical path at `open`, so a later change of the
//!   working directory, or of a link on the path, moves no write.
//! - **The lock and child processes.** On Unix the lock is `flock` on an
//!   open file description, and a child forked by any thread holds a copy of
//!   that description until it execs. `open` and [`LinkSlots::remove_store`]
//!   may then be refused [`OpenRefused::Locked`] for that moment after the
//!   store that held the lock was dropped, and are run again. The host must
//!   not fork without exec while a store or a hold is alive: the child would
//!   share the lock and copy every live secret. On NFS, where Linux emulates
//!   `flock` with record locks, a second `open` from the same process may not
//!   be refused (argued, not shown).
//! - **Newest only** (§5.3): one file for each slot. A state is loaded at the
//!   slot's first hold or report; from then on the live secret is the only
//!   source, except after a write or a removal that failed, when it is loaded
//!   again, and while the slot is [`SlotRefusal::Unreadable`], when it is read
//!   again at each hold and report.
//! - **Never exported** (§5.5): no call of `link_slot` returns the stored
//!   state or the value, and `Debug` prints none of it. The keyring's generic
//!   storage ([`SecureBlobStorage`], [`storage::create_platform_storage`])
//!   can read a slot's sealed state by its key id ([`slot_name`]), and its
//!   `store_durable` could put an older state back: the caller must not hand
//!   the store's directory and alias to other code. A slot that is damaged,
//!   malformed, unsupported or unreadable is reported as that
//!   ([`SlotRefusal`]), never as absent, and a store that holds slots or may
//!   is never opened as empty ([`OpenRefused`]).
//! - **Names** (§5.7): a slot is named `SHA-256("ciris-link-slot/1" ‖
//!   u16_be(len) ‖ peer name)` in lowercase hex, the length big-endian as in
//!   `ciris_crypto::transit`'s `bound`. A store records its local name at the
//!   first trade and refuses to open under another.
//! - **Caller rules** (§8): fresh bytes are drawn by the keyring from the
//!   health-latched RNG and handed out once (rule 1); fresh bytes answered are
//!   remembered for each peer, in memory, for [`DEFAULT_ANSWER_MEMORY`] unless
//!   set (rule 2), a window that must be at least as long as the caller's
//!   handshake budget, the longest an attempt may last (a caller whose budget
//!   is longer raises it with [`LinkSlots::set_answer_memory`]; with
//!   [`MAX_ANSWERS_REMEMBERED`] answers inside the window the slot refuses to
//!   answer, [`LinkSlotError::AnswerMemoryFull`], and the cost is liveness);
//!   one hold at a time and §6.3 (rule 4); the write inside
//!   `settle` (rule 5); the lock and newest-only (rule 6); a slot in any state
//!   is reported, so the handshake can refuse a session without the link
//!   (rule 7).
//!
//! ## What it cannot keep
//!
//! The directory's place is the caller's: it must be in no backup and no
//! sync. An older state put back whole is not seen. Storage that keeps what
//! was overwritten, and the copies an operating system makes, are FSD-009
//! §9.2's. The platform tiers make copies of the plaintext state of their
//! own. The Android tier overwrites its Java arrays with zeros before they are
//! released; the Keystore's cipher may keep copies the tier does not reach.
//! The Secure Enclave tier overwrites the `CFData` it hands the Security
//! framework to seal; the `CFData` the framework returns from unsealing is
//! immutable and is released without being overwritten.
//! On Windows the removal of a file and the creation of a directory are not
//! flushed, and the slot reports that ([`SlotRemoved::flushed`],
//! [`Traded::directories_flushed`]).

use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

pub use ciris_crypto::transit::NoSlot;

use ciris_crypto::link::{
    self, Accepted, LinkError, OwnedAttempt, OwnedOffer, Proof, Role, Secret, SessionKey,
    TradeHalf, FRESH_RANDOM_LEN, VALUE_LEN,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::storage::{self, durable, SecureBlobStorage};

/// The domain of a slot's name (FSD-009 §5.7).
const SLOT_NAME_DOMAIN: &[u8] = b"ciris-link-slot/1";
/// The key id under which a store records its local name.
const LOCAL_NAME_ID: &str = "local_name";
/// The file in the store's directory whose lock is the store's.
pub const LOCK_FILE: &str = "ciris-link-slots.lock";
/// The longest alias a store takes.
pub const MAX_ALIAS_LEN: usize = 64;
/// How long a slot remembers the fresh bytes it answered (caller rule 2),
/// unless [`LinkSlots::set_answer_memory`] sets another.
///
/// The window must be at least as long as the caller's handshake budget, the
/// longest an attempt may last. A caller whose budget is longer than this
/// must raise it with [`LinkSlots::set_answer_memory`]. With
/// [`MAX_ANSWERS_REMEMBERED`] answers inside the window the slot refuses to
/// answer ([`LinkSlotError::AnswerMemoryFull`]): the cost is liveness.
pub const DEFAULT_ANSWER_MEMORY: Duration = Duration::from_secs(600);
/// The most answered fresh strings a slot remembers. An entry is never
/// dropped inside its window: with this many answers inside the window, the
/// slot refuses to answer until the oldest leaves it
/// ([`LinkSlotError::AnswerMemoryFull`]). The cost is liveness.
pub const MAX_ANSWERS_REMEMBERED: usize = 1024;

// ------------------------------------------------------------------- refusals

/// Why [`LinkSlots::open`] refused. Apart from [`Self::InvalidName`], every
/// refusal is a store that holds slots, or that may (FSD-009 §5.5). While
/// `open` refuses, the caller runs no session with any peer;
/// [`LinkSlots::remove_store`] is the person's way out (§5.8).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum OpenRefused {
    /// Another process (or another open store) holds the directory's lock,
    /// and may complete a trade at any moment. While the process spawns a
    /// child, this can also be a child between fork and exec, which holds a
    /// copy of the lock's file description for that moment: open again.
    #[error("link slots: another holder has the store")]
    Locked,
    /// The directory holds the slots or the recorded name of another alias,
    /// a name that differs from this alias, in case alone included. One
    /// directory holds one store; open it under its own alias.
    #[error("link slots: the directory holds another alias's store")]
    ForeignStore,
    /// The store was opened under another local name.
    #[error("link slots: the store was opened under another local name")]
    LocalNameChanged,
    /// The store holds a slot or a recorded name, and its storage does not
    /// keep the promise of FSD-009 §5.2.
    #[error("link slots: the store holds slots and its storage is not durable")]
    NotDurable,
    /// The directory cannot be listed.
    #[error("link slots: the directory cannot be listed: {reason}")]
    Unlistable {
        /// What the system said.
        reason: String,
    },
    /// The directory cannot be locked.
    #[error("link slots: the directory cannot be locked: {reason}")]
    Unlockable {
        /// What the system said.
        reason: String,
    },
    /// The storage tier the directory's keys live in cannot be opened.
    #[error("link slots: the storage tier cannot be opened: {reason}")]
    StorageUnavailable {
        /// What the tier said.
        reason: String,
    },
    /// The recorded local name is there and cannot be read.
    #[error("link slots: the recorded local name cannot be read: {reason}")]
    NameUnreadable {
        /// What the tier said.
        reason: String,
    },
    /// The store holds slots and no recorded local name.
    #[error("link slots: the store holds slots and no recorded local name")]
    NameMissing,
    /// The alias or the local name is out of bounds: an alias of 1 to
    /// [`MAX_ALIAS_LEN`] ASCII letters, digits, `_` or `-`; a name of 1 to
    /// 65,535 bytes. Not a state of the store.
    #[error("link slots: alias or name out of bounds")]
    InvalidName,
}

impl OpenRefused {
    /// The stable name of the refusal.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Locked => "locked",
            Self::ForeignStore => "foreign_store",
            Self::LocalNameChanged => "local_name_changed",
            Self::NotDurable => "not_durable",
            Self::Unlistable { .. } => "unlistable",
            Self::Unlockable { .. } => "unlockable",
            Self::StorageUnavailable { .. } => "storage_unavailable",
            Self::NameUnreadable { .. } => "name_unreadable",
            Self::NameMissing => "name_missing",
            Self::InvalidName => "invalid_name",
        }
    }
}

/// How a slot's stored state was refused when it was loaded. A slot refused
/// is never absent: sessions with that peer are refused until the two people
/// remove it and trade again (FSD-009 §5.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SlotRefusal {
    /// [`LinkError::Damaged`]: storage damaged the state or wrote it in part.
    Damaged,
    /// [`LinkError::Malformed`]: a shape no `save` gives.
    Malformed,
    /// [`LinkError::Unsupported`]: a well-formed state this cut does not run.
    Unsupported,
    /// The slot's file is there and cannot be read or unsealed. Unlike the
    /// three refusals above, which are sticky, it is read again at the
    /// slot's next hold or report: a read can fail for a while (a busy tier,
    /// no file descriptors, a permission).
    Unreadable,
}

impl SlotRefusal {
    /// The stable name of the refusal.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Damaged => "damaged",
            Self::Malformed => "malformed",
            Self::Unsupported => "unsupported",
            Self::Unreadable => "unreadable",
        }
    }

    fn of(e: LinkError) -> Self {
        match e {
            LinkError::Malformed => Self::Malformed,
            LinkError::Unsupported => Self::Unsupported,
            _ => Self::Damaged,
        }
    }
}

/// Every refusal of an open store and its holds.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LinkSlotError {
    /// The slot's hold is out, or (FSD-009 §6.3) this end keeps its own offer
    /// and refuses to answer. A removal is refused while any hold of the slot
    /// is out, and a trade while a session with the peer is being answered
    /// without the link ([`NoSlotAnswer`]); the caller retries it.
    #[error("link slot: busy")]
    Busy,
    /// The slot's stored state was refused when loaded.
    #[error("link slot: refused ({})", .0.code())]
    Refused(SlotRefusal),
    /// The store's path no longer leads to the directory it was opened in: a
    /// level of the path was renamed or replaced. Nothing is written; the
    /// caller drops the store and opens it again.
    #[error("link slot: the store's directory has moved")]
    StoreMoved,
    /// `trade_complete` never replaces a slot.
    #[error("link slot: a slot exists for this peer")]
    SlotExists,
    /// The store's storage does not keep the promise of FSD-009 §5.2, so the
    /// store does not trade.
    #[error("link slot: the storage is not durable")]
    NotDurable,
    /// A peer name out of bounds (1 to 65,535 bytes), or the local name
    /// itself; or an alias out of bounds.
    #[error("link slot: name out of bounds")]
    InvalidName,
    /// The hold is no longer this handle's: its offer gave way to the peer's
    /// (FSD-009 §6.3), so a reply for it finds nothing to open.
    #[error("link slot: the hold was given up")]
    GaveWay,
    /// The responder's fresh bytes were already handed out.
    #[error("link slot: fresh bytes already handed out")]
    FreshTaken,
    /// `answer` before `fresh`: the responder's fresh bytes come first.
    #[error("link slot: fresh bytes not yet drawn")]
    FreshNotDrawn,
    /// These fresh bytes were already answered (caller rule 2).
    #[error("link slot: offer already answered")]
    AlreadyAnswered,
    /// The slot remembers [`MAX_ANSWERS_REMEMBERED`] answers inside its
    /// window (caller rule 2) and drops none of them early, so it answers no
    /// more until the oldest leaves the window. The cost is liveness.
    #[error("link slot: the answered-offer memory is full")]
    AnswerMemoryFull,
    /// A refusal of the session part.
    #[error("link slot: {}", .0.code())]
    Link(LinkError),
    /// A durable write failed. Nothing was released; the slot's state was
    /// loaded again from the store. Where only the directory's flush after
    /// the rename failed, the state loaded again is the finished one: that end
    /// finished, and the next session is in step.
    #[error("link slot: durable write failed: {reason}")]
    WriteFailed {
        /// What the tier said.
        reason: String,
    },
    /// Another storage error (listing, removal).
    #[error("link slot: storage: {reason}")]
    Storage {
        /// What the system said.
        reason: String,
    },
    /// `remove_store` found the store held: by another process, by this
    /// process's own open store or a hold of it, or for a moment by a child
    /// between fork and exec ([`OpenRefused::Locked`]).
    #[error("link slot: another holder has the store")]
    Locked,
    /// `remove_store` found another alias's slots or recorded name in the
    /// directory ([`OpenRefused::ForeignStore`]). Nothing was removed.
    #[error("link slot: the directory holds another alias's store")]
    ForeignStore,
    /// A lock was poisoned by a panic.
    #[error("link slot: poisoned")]
    Poisoned,
}

impl LinkSlotError {
    /// The stable name of the refusal.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Busy => "busy",
            Self::StoreMoved => "store_moved",
            Self::Refused(_) => "refused",
            Self::SlotExists => "slot_exists",
            Self::NotDurable => "not_durable",
            Self::InvalidName => "invalid_name",
            Self::GaveWay => "gave_way",
            Self::FreshTaken => "fresh_taken",
            Self::FreshNotDrawn => "fresh_not_drawn",
            Self::AlreadyAnswered => "already_answered",
            Self::AnswerMemoryFull => "answer_memory_full",
            Self::Link(_) => "link",
            Self::WriteFailed { .. } => "write_failed",
            Self::Storage { .. } => "storage",
            Self::Locked => "locked",
            Self::ForeignStore => "foreign_store",
            Self::Poisoned => "poisoned",
        }
    }
}

fn storage_error(e: &impl core::fmt::Display) -> LinkSlotError {
    LinkSlotError::Storage {
        reason: e.to_string(),
    }
}

// ----------------------------------------------------------------- measurements

/// What a store reports (FSD-009 §5.6): flat measurements, no tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct StoreReport {
    /// The storage tier is hardware-backed. The software tier is not: it
    /// keeps its master key in a file beside the slots, so a copy of the
    /// directory is a copy of every secret in it.
    pub hardware_backed: bool,
    /// The storage keeps the promise of FSD-009 §5.2. A store whose storage
    /// does not opens only empty, and does not trade.
    pub durable: bool,
    /// Slots the store holds, in any state.
    pub slots: usize,
    /// The local name is recorded.
    pub local_name_recorded: bool,
}

/// What a slot reports (FSD-009 §5.6): flat measurements, no tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SlotReport {
    /// A slot exists for the peer, in any state.
    pub exists: bool,
    /// An attempt has confirmed and finished under the slot's secret. `None`
    /// when there is no slot or its state was refused.
    pub proven: Option<bool>,
    /// The secret was traded at contact. `None` as for `proven`.
    pub strong: Option<bool>,
    /// A hold is out.
    pub held: bool,
    /// The last load of the slot was refused, and how.
    pub load_refused: Option<SlotRefusal>,
}

/// What [`LinkSlots::trade_complete`] did (FSD-009 §6.4): a flat measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Traded {
    /// The directories the slot's file depends on were flushed: the store's
    /// directory after each rename and, at the store's first trade, the
    /// parent of the store's directory and of each level `open` created,
    /// deepest first. A flush refused is [`LinkSlotError::WriteFailed`], so
    /// `false` is only where no directory is flushed: on Windows, where the
    /// rename is written through and a new directory's entry is not flushed.
    /// A stop may then lose a directory `open` created, and the store in it
    /// with every slot.
    pub directories_flushed: bool,
}

/// What [`LinkSlots::remove_store`] did (FSD-009 §5.8): a flat measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct StoreRemoved {
    /// The directory was flushed after the slots were removed, and again
    /// after the name was. `false`: every file is gone, but a stop may bring
    /// one back. The store then holds a slot or a name again and refuses to
    /// open as before, and the person removes it again. Always `false` on
    /// Windows, where a removal is not flushed.
    pub flushed: bool,
}

/// What [`LinkSlots::remove`] did (FSD-009 §5.8): flat measurements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SlotRemoved {
    /// A slot existed for the peer, in any state.
    pub existed: bool,
    /// The directory was flushed after the removal. `false`: the slot is
    /// gone from the store, but a stop may bring its file back. The store
    /// then holds the slot again when it is next opened, and the person
    /// removes it again. Always `false` on Windows, where a removal is not
    /// flushed.
    pub flushed: bool,
}

// ---------------------------------------------------------------------- names

fn name_len(name: &str) -> Option<u16> {
    if name.is_empty() {
        return None;
    }
    u16::try_from(name.len()).ok()
}

fn valid_alias(alias: &str) -> bool {
    !alias.is_empty()
        && alias.len() <= MAX_ALIAS_LEN
        && alias
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// A slot's name: `SHA-256("ciris-link-slot/1" ‖ u16_be(len) ‖ peer name)` in
/// lowercase hex (FSD-009 §5.7). `None` for a name out of bounds.
#[must_use]
pub fn slot_name(peer: &str) -> Option<String> {
    let len = name_len(peer)?;
    let mut h = Sha256::new();
    h.update(SLOT_NAME_DOMAIN);
    h.update(len.to_be_bytes());
    h.update(peer.as_bytes());
    Some(hex::encode(h.finalize()))
}

fn is_slot_name(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// FSD-009 §6.3: names compare by their bytes from the first, and a name that
/// is the start of a longer one sorts first. The end whose name sorts second
/// gives its own offer up.
fn gives_way(local: &str, peer: &str) -> bool {
    local.as_bytes() > peer.as_bytes()
}

// -------------------------------------------------------------- the directory

/// What a file in the store's directory is to the store.
#[derive(Debug, Clone, PartialEq, Eq)]
enum StoreFile {
    /// A slot's file (the tier's, under any suffix but the temporary one).
    Slot(String),
    /// A temporary file a stopped write of a slot left.
    SlotTemp(String),
    /// The recorded local name.
    Name,
    /// A temporary file a stopped write of the name left.
    NameTemp,
    /// A file a stopped durability probe left.
    Probe,
    /// A slot or a recorded name of another store: another alias, or this
    /// alias in another case.
    Foreign,
}

/// Whether a segment of a file name has the shape of a slot's name or of the
/// recorded name, in any case.
fn store_shaped(segment: &str) -> bool {
    (segment.len() == 64 && segment.bytes().all(|b| b.is_ascii_hexdigit()))
        || segment.eq_ignore_ascii_case(LOCAL_NAME_ID)
}

fn classify(alias: &str, file_name: &str) -> Option<StoreFile> {
    if file_name.starts_with(durable::PROBE_PREFIX) {
        return Some(StoreFile::Probe);
    }
    let mut segments = file_name.split('.');
    let prefix = segments.next().unwrap_or_default();
    let id = segments.next()?;
    let temp = file_name.ends_with(durable::TEMP_SUFFIX);
    if prefix == alias {
        if is_slot_name(id) {
            return Some(if temp {
                StoreFile::SlotTemp(id.to_string())
            } else {
                StoreFile::Slot(id.to_string())
            });
        }
        if id == LOCAL_NAME_ID {
            return Some(if temp {
                StoreFile::NameTemp
            } else {
                StoreFile::Name
            });
        }
    }
    // Another alias's slot or name, or this alias's in another case: on a
    // filesystem that ignores case, the same file.
    std::iter::once(id)
        .chain(segments)
        .any(store_shaped)
        .then_some(StoreFile::Foreign)
}

/// The store's files in its directory. Listing fails on any entry the system
/// cannot read, so nothing that could be a slot is passed over.
#[derive(Default)]
struct Listing {
    files: Vec<(StoreFile, PathBuf)>,
}

impl Listing {
    fn read(alias: &str, dir: &Path) -> io::Result<Self> {
        let mut files = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                // No tier writes a name that is not UTF-8.
                continue;
            };
            if let Some(kind) = classify(alias, name) {
                files.push((kind, entry.path()));
            }
        }
        Ok(Self { files })
    }

    fn slot_names(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .files
            .iter()
            .filter_map(|(k, _)| match k {
                StoreFile::Slot(id) => Some(id.clone()),
                _ => None,
            })
            .collect();
        ids.sort();
        ids.dedup();
        ids
    }

    fn has_name(&self) -> bool {
        self.files.iter().any(|(k, _)| *k == StoreFile::Name)
    }

    /// Whether the directory holds another store's slots or name.
    fn foreign(&self) -> bool {
        self.files.iter().any(|(k, _)| *k == StoreFile::Foreign)
    }

    /// The paths of the files `which` picks.
    fn paths(&self, which: impl Fn(&StoreFile) -> bool) -> Vec<PathBuf> {
        self.files
            .iter()
            .filter(|(k, _)| which(k))
            .map(|(_, p)| p.clone())
            .collect()
    }

    /// The files a write or a probe that was cut short left: never a state.
    fn leftovers(&self) -> Vec<PathBuf> {
        self.paths(|k| {
            matches!(
                k,
                StoreFile::SlotTemp(_) | StoreFile::NameTemp | StoreFile::Probe
            )
        })
    }

    /// Every file of the slot `id`, its temporary files included.
    fn files_of(&self, id: &str) -> Vec<PathBuf> {
        self.paths(|k| matches!(k, StoreFile::Slot(i) | StoreFile::SlotTemp(i) if i == id))
    }

    /// Whether the slot `id` has a file that is not a temporary one.
    fn holds(&self, id: &str) -> bool {
        self.files
            .iter()
            .any(|(k, _)| matches!(k, StoreFile::Slot(i) if i == id))
    }

    fn every_slot_file(&self) -> Vec<PathBuf> {
        self.paths(|k| matches!(k, StoreFile::Slot(_) | StoreFile::SlotTemp(_)))
    }

    fn every_name_file(&self) -> Vec<PathBuf> {
        self.paths(|k| matches!(k, StoreFile::Name | StoreFile::NameTemp | StoreFile::Probe))
    }
}

/// Delete `files`. A file already gone is not an error.
fn delete_files(files: &[PathBuf]) -> io::Result<()> {
    for f in files {
        match std::fs::remove_file(f) {
            Ok(()) => {},
            Err(e) if e.kind() == io::ErrorKind::NotFound => {},
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Flush `dir` after a removal; whether it was flushed (never on Windows).
fn flushed_after_removal(dir: &Path) -> bool {
    match durable::flush_removal(dir) {
        Ok(()) => durable::FLUSHES_DIRECTORIES,
        Err(e) => {
            tracing::warn!(
                error = %e,
                "link slots: the directory's flush after a removal was refused"
            );
            false
        },
    }
}

enum LockRefused {
    Locked,
    Other(io::Error),
}

/// Take the directory's exclusive lock without waiting.
fn lock_dir(dir: &Path) -> Result<File, LockRefused> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(LOCK_FILE))
        .map_err(LockRefused::Other)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(LockRefused::Locked),
        Err(std::fs::TryLockError::Error(e)) => Err(LockRefused::Other(e)),
    }
}

/// The store's directory as `open` found or made it.
struct PreparedDir {
    /// Its canonical path, which every later path of the store is under.
    dir: PathBuf,
    /// The directories the first trade flushes, deepest first: the parent of
    /// the store's directory, and of each level `open` created.
    first_trade_flush: Vec<PathBuf>,
}

/// The levels of `dir` that are absent, deepest first: `dir`, then each
/// parent up to the first that is there.
fn absent_levels(dir: &Path) -> Vec<PathBuf> {
    let mut absent = Vec::new();
    let mut level = Some(dir);
    while let Some(l) = level.filter(|l| !l.as_os_str().is_empty()) {
        match std::fs::symlink_metadata(l) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => absent.push(l.to_path_buf()),
            _ => break,
        }
        level = l.parent();
    }
    absent
}

/// The directory, created when it is absent, at its canonical path, so that
/// a later change of the working directory or of a link on the path moves no
/// write away from the lock. Absent is the one case where `open` may answer
/// an empty store without listing.
fn prepare_dir(dir: &Path) -> Result<PreparedDir, OpenRefused> {
    let unlistable = |e: io::Error| OpenRefused::Unlistable {
        reason: e.to_string(),
    };
    let created = match std::fs::metadata(dir) {
        Ok(m) if m.is_dir() => Vec::new(),
        Ok(_) => {
            return Err(OpenRefused::Unlistable {
                reason: "not a directory".to_string(),
            })
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let absent = absent_levels(dir);
            std::fs::create_dir_all(dir).map_err(unlistable)?;
            absent
        },
        Err(e) => return Err(unlistable(e)),
    };
    let canonical = std::fs::canonicalize(dir).map_err(unlistable)?;
    let mut first_trade_flush = Vec::new();
    for level in created.iter().map(std::fs::canonicalize) {
        if let Some(parent) = level.map_err(unlistable)?.parent() {
            first_trade_flush.push(parent.to_path_buf());
        }
    }
    if let Some(parent) = canonical.parent() {
        first_trade_flush.push(parent.to_path_buf());
    }
    first_trade_flush.sort_by_key(|p| core::cmp::Reverse(p.components().count()));
    first_trade_flush.dedup();
    Ok(PreparedDir {
        dir: canonical,
        first_trade_flush,
    })
}

// ------------------------------------------------------------------ the state

/// Where a slot's live secret is.
enum Live {
    /// Listed, not yet loaded.
    Unloaded,
    /// Loaded and refused.
    Refused(SlotRefusal),
    /// Loaded, and no hold is out.
    Idle(Box<Secret>),
    /// A hold is out: its number, its end, and its half.
    Held { hold: u64, role: Role, half: Half },
    /// Removed.
    Gone,
    /// Taken for the length of one call, under the slot's lock.
    Vacant,
}

/// What a hold has made of the secret so far.
enum Half {
    Secret(Box<Secret>),
    Offer(OwnedOffer),
    /// Boxed: an attempt is far larger than the other halves.
    Attempt(Box<OwnedAttempt>),
}

impl Half {
    fn give_up(self) -> Box<Secret> {
        match self {
            Self::Secret(s) => s,
            Self::Offer(o) => o.give_up(),
            Self::Attempt(a) => a.give_up(),
        }
    }
}

struct Entry {
    name: String,
    live: Live,
    proven: Option<bool>,
    strong: Option<bool>,
    load_refused: Option<SlotRefusal>,
    /// Fresh bytes answered, oldest first (caller rule 2). Not secret, never
    /// stored.
    answered: VecDeque<(Instant, Vec<u8>)>,
}

impl Entry {
    fn new(name: String, live: Live) -> Self {
        Self {
            name,
            live,
            proven: None,
            strong: None,
            load_refused: None,
            answered: VecDeque::new(),
        }
    }

    fn held_by(&self, hold: u64) -> bool {
        matches!(self.live, Live::Held { hold: h, .. } if h == hold)
    }

    /// Take the half out if `hold` is still this slot's hold. The caller puts
    /// a state back on every path.
    fn take_half(&mut self, hold: u64) -> Result<(Role, Half), LinkSlotError> {
        match std::mem::replace(&mut self.live, Live::Vacant) {
            Live::Held {
                hold: h,
                role,
                half,
            } if h == hold => Ok((role, half)),
            other => {
                self.live = other;
                Err(LinkSlotError::GaveWay)
            },
        }
    }

    fn forget_answers(&mut self, now: Instant, memory: Duration) {
        while let Some((at, _)) = self.answered.front() {
            if now.saturating_duration_since(*at) >= memory {
                self.answered.pop_front();
            } else {
                break;
            }
        }
    }

    /// Remember fresh bytes answered. The caller has made room: no entry is
    /// dropped inside its window.
    fn remember_answer(&mut self, now: Instant, fresh: &[u8]) {
        self.answered.push_back((now, fresh.to_vec()));
    }
}

struct Index {
    name_recorded: bool,
    slots: HashMap<String, Arc<Mutex<Entry>>>,
    /// The peers being answered without the link now, by slot name, and how
    /// many answers are out for each ([`NoSlotAnswer`]). No trade with such a
    /// peer completes meanwhile.
    unlinked: HashMap<String, usize>,
}

struct Inner {
    alias: String,
    /// The store's directory, canonical.
    dir: PathBuf,
    /// The directories the first trade flushes, deepest first.
    first_trade_flush: Vec<PathBuf>,
    local_name: String,
    storage: Box<dyn SecureBlobStorage>,
    durable: bool,
    hardware_backed: bool,
    index: Mutex<Index>,
    next_hold: AtomicU64,
    answer_memory_ms: AtomicU64,
    /// The directory's lock, held while the store is open.
    lock: File,
}

fn lock<T>(m: &Mutex<T>) -> Result<MutexGuard<'_, T>, LinkSlotError> {
    m.lock().map_err(|_| LinkSlotError::Poisoned)
}

impl Inner {
    /// Load the slot's stored state into its entry: idle, or refused.
    fn load_into(&self, e: &mut Entry) {
        let loaded = match self.storage.load(&e.name) {
            Ok(bytes) => {
                let bytes = Zeroizing::new(bytes);
                Secret::load(&bytes).map_err(SlotRefusal::of)
            },
            Err(err) => {
                tracing::warn!(error = %err, "link slot: stored state cannot be read");
                Err(SlotRefusal::Unreadable)
            },
        };
        match loaded {
            Ok(s) => {
                e.proven = Some(s.proven());
                e.strong = Some(s.strong());
                e.load_refused = None;
                e.live = Live::Idle(Box::new(s));
            },
            Err(r) => {
                tracing::warn!(refusal = r.code(), "link slot: stored state refused");
                e.proven = None;
                e.strong = None;
                e.load_refused = Some(r);
                e.live = Live::Refused(r);
            },
        }
    }

    /// Load the slot's state if it is not loaded, or if its last read
    /// failed ([`SlotRefusal::Unreadable`]): a read can fail for a while. A
    /// state that was read and refused stays refused.
    fn ensure_loaded(&self, e: &mut Entry) {
        if matches!(
            e.live,
            Live::Unloaded | Live::Refused(SlotRefusal::Unreadable)
        ) {
            self.load_into(e);
        }
    }

    /// Put a secret back as the slot's idle secret. One that is not as stored
    /// is discarded, and the stored state loaded again.
    fn put_back(&self, e: &mut Entry, s: Box<Secret>) {
        if s.saved() {
            e.live = Live::Idle(s);
        } else {
            drop(s);
            self.load_into(e);
        }
    }

    /// FSD-009 §6.2: finish, then the one durable write, then release. If the
    /// write fails nothing is released, and the stored state is loaded again:
    /// the state before, or the finished one where only the directory's flush
    /// after the rename failed.
    fn finish_and_store(
        &self,
        e: &mut Entry,
        a: OwnedAttempt,
    ) -> Result<SessionKey, LinkSlotError> {
        let (s, key) = match a.finish() {
            Ok(done) => done,
            Err(refusal) => {
                let error = refusal.error();
                drop(refusal);
                self.load_into(e);
                return Err(LinkSlotError::Link(error));
            },
        };
        if let Err(moved) = self.in_place() {
            drop(key);
            drop(s);
            // Read again at the next hold, not from what stands there now.
            e.live = Live::Unloaded;
            return Err(moved);
        }
        let state = s.save();
        match self.storage.store_durable(&e.name, state.as_bytes()) {
            Ok(()) => {
                drop(state);
                e.proven = Some(s.proven());
                e.strong = Some(s.strong());
                e.live = Live::Idle(s);
                Ok(key)
            },
            Err(err) => {
                drop(state);
                drop(key);
                drop(s);
                tracing::warn!(
                    error = %err,
                    "link slot: durable write failed; nothing released, the stored state is loaded again"
                );
                self.load_into(e);
                Err(LinkSlotError::WriteFailed {
                    reason: err.to_string(),
                })
            },
        }
    }

    /// Whether the store's path still leads to the directory locked at
    /// `open`: the lock file there is the one held (device and inode). A
    /// rename or a replacement of a level of the path leaves the lock behind,
    /// and a write would land where another store can open. Asked before
    /// every write; a change between the answer and the write is not seen.
    /// Unix only: elsewhere it always holds.
    fn in_place(&self) -> Result<(), LinkSlotError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let held = self.lock.metadata().map_err(|e| storage_error(&e))?;
            let there = std::fs::symlink_metadata(self.dir.join(LOCK_FILE));
            if !there.is_ok_and(|t| (t.dev(), t.ino()) == (held.dev(), held.ino())) {
                return Err(LinkSlotError::StoreMoved);
            }
        }
        Ok(())
    }

    fn new_hold(&self) -> u64 {
        self.next_hold.fetch_add(1, Ordering::Relaxed)
    }

    fn answer_memory(&self) -> Duration {
        Duration::from_millis(self.answer_memory_ms.load(Ordering::Relaxed))
    }
}

// --------------------------------------------------------------------- slots

/// The slots of one store: one directory, one alias, one local name, held
/// exclusively while this value lives. Cheap to share across threads behind a
/// reference; holds are `Send`.
pub struct LinkSlots {
    inner: Arc<Inner>,
}

impl core::fmt::Debug for LinkSlots {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LinkSlots")
            .field("durable", &self.inner.durable)
            .field("hardware_backed", &self.inner.hardware_backed)
            .finish_non_exhaustive()
    }
}

impl LinkSlots {
    /// Open the store in `dir` under `alias`, as the device named
    /// `local_name` (FSD-009 §5.5, §5.7).
    ///
    /// Takes an exclusive, non-blocking lock on the directory and holds it
    /// while the store is open, or any hold of it is; the storage tier is the
    /// one the alias's keys already live in, else the best available now
    /// ([`storage::create_platform_storage`]). An absent directory is created
    /// (every absent level of its path) and opens empty. A directory that is
    /// listed and holds no slot and no recorded name, of this alias or any
    /// other, opens empty. Every other case either opens the slots it holds
    /// or refuses.
    ///
    /// `dir` is resolved to its canonical path here, and the store uses that
    /// path from then on: a relative `dir` and a link on its path are read
    /// once. The directory is the store's alone: the caller hands it, and the
    /// alias, to no other code (the module's documentation says why).
    ///
    /// An empty store whose storage does not keep the promise of FSD-009 §5.2
    /// opens, reports it, and refuses to trade.
    ///
    /// # Errors
    ///
    /// [`OpenRefused`].
    pub fn open(alias: &str, dir: impl AsRef<Path>, local_name: &str) -> Result<Self, OpenRefused> {
        if !valid_alias(alias) || name_len(local_name).is_none() {
            return Err(OpenRefused::InvalidName);
        }
        let prepared = prepare_dir(dir.as_ref())?;
        let lock = lock_for_open(&prepared.dir)?;
        Self::open_locked(alias, prepared, local_name, lock, |dir| {
            storage::create_platform_storage(alias, dir).map_err(|e| {
                OpenRefused::StorageUnavailable {
                    reason: e.to_string(),
                }
            })
        })
    }

    /// [`Self::open`] over a storage the test supplies.
    #[cfg(test)]
    pub(crate) fn open_with_storage(
        alias: &str,
        dir: impl AsRef<Path>,
        local_name: &str,
        storage: Box<dyn SecureBlobStorage>,
    ) -> Result<Self, OpenRefused> {
        if !valid_alias(alias) || name_len(local_name).is_none() {
            return Err(OpenRefused::InvalidName);
        }
        let prepared = prepare_dir(dir.as_ref())?;
        let lock = lock_for_open(&prepared.dir)?;
        Self::open_locked(alias, prepared, local_name, lock, |_| Ok(storage))
    }

    /// A directory that holds another store is refused before any storage
    /// tier is opened in it; the directory is listed again once the tier is
    /// open, since opening it can restore a file
    /// ([`storage::restore_stranded_software_key`]).
    fn open_locked(
        alias: &str,
        prepared: PreparedDir,
        local_name: &str,
        lock: File,
        storage: impl FnOnce(&Path) -> Result<Box<dyn SecureBlobStorage>, OpenRefused>,
    ) -> Result<Self, OpenRefused> {
        let PreparedDir {
            dir,
            first_trade_flush,
        } = prepared;
        let list = || {
            let listing = Listing::read(alias, &dir).map_err(|e| OpenRefused::Unlistable {
                reason: e.to_string(),
            })?;
            // One directory holds one store: the alias is not a second key.
            if listing.foreign() {
                return Err(OpenRefused::ForeignStore);
            }
            Ok(listing)
        };
        list()?;
        let storage = storage(&dir)?;
        let listing = list()?;
        // A temporary file is a write a stop cut short: never a state.
        for leftover in listing.leftovers() {
            let _ = std::fs::remove_file(&leftover);
        }
        let names = listing.slot_names();
        let name_recorded = listing.has_name();
        if name_recorded {
            match storage.load(LOCAL_NAME_ID) {
                Ok(recorded) if recorded == local_name.as_bytes() => {},
                Ok(_) => return Err(OpenRefused::LocalNameChanged),
                Err(e) => {
                    return Err(OpenRefused::NameUnreadable {
                        reason: e.to_string(),
                    })
                },
            }
        } else if !names.is_empty() {
            return Err(OpenRefused::NameMissing);
        }
        let durable = storage.check_durable().is_ok();
        if (name_recorded || !names.is_empty()) && !durable {
            return Err(OpenRefused::NotDurable);
        }
        let slots = names
            .into_iter()
            .map(|n| {
                let entry = Entry::new(n.clone(), Live::Unloaded);
                (n, Arc::new(Mutex::new(entry)))
            })
            .collect();
        let hardware_backed = storage.is_hardware_backed();
        Ok(Self {
            inner: Arc::new(Inner {
                alias: alias.to_string(),
                dir,
                first_trade_flush,
                local_name: local_name.to_string(),
                storage,
                durable,
                hardware_backed,
                index: Mutex::new(Index {
                    name_recorded,
                    slots,
                    unlinked: HashMap::new(),
                }),
                next_hold: AtomicU64::new(1),
                answer_memory_ms: AtomicU64::new(
                    u64::try_from(DEFAULT_ANSWER_MEMORY.as_millis()).unwrap_or(u64::MAX),
                ),
                lock,
            }),
        })
    }

    /// Remove a whole store (FSD-009 §5.8): every slot, a flush of the
    /// directory, then the recorded local name and a second flush. Made only
    /// on the person's act.
    ///
    /// It needs no open store, and it is the person's way out of a store that
    /// refuses to open: it acts where [`Self::open`] refuses, but in the two
    /// states below. A flush the directory refuses does not stop it: the name
    /// is removed after the slots all the same, and
    /// [`StoreRemoved::flushed`] is `false`. Every file is then gone, but a
    /// stop may bring one back; the store then holds a slot or a name again,
    /// refuses to open as before, and is removed again. A removal a stop cut
    /// short likewise leaves a store that still holds a slot or a name, never
    /// an empty one, and is run again.
    ///
    /// It takes the store's lock first. While the store is held it is
    /// refused ([`LinkSlotError::Locked`]): that is the rule of one holder at
    /// a time (§5.4), not a limit. The store is held by another process, by
    /// this process's own open store, and by every hold of that store, since a
    /// hold keeps the store's lock: the caller drops the store and every hold
    /// before it calls this. A child between fork and exec may hold it for
    /// that moment ([`OpenRefused::Locked`]). The states it cannot act on, a
    /// limit of this cut, where it refuses as `open` does:
    ///
    /// - a lock that cannot be taken for a reason other than another holder
    ///   ([`OpenRefused::Unlockable`]);
    /// - a directory that cannot be listed ([`OpenRefused::Unlistable`]): a
    ///   slot is named by its peer, so a slot it cannot list it cannot find.
    ///
    /// A directory that holds another alias's slots or name is refused and
    /// nothing is removed ([`LinkSlotError::ForeignStore`]): one directory
    /// holds one store, and that store is removed under its own alias first.
    /// `dir` is resolved to its canonical path before the lock is taken.
    ///
    /// An absent directory holds nothing: `Ok`, flushed. The tier's own files
    /// (its master key or seal file) and the lock file are left. Removal
    /// deletes files; what the medium keeps of them is FSD-009 §9.2's.
    ///
    /// # Errors
    ///
    /// [`LinkSlotError::Locked`] while the store is held;
    /// [`LinkSlotError::ForeignStore`]; [`LinkSlotError::InvalidName`] for an
    /// alias out of bounds; [`LinkSlotError::Storage`] when the directory
    /// cannot be resolved, the lock cannot be taken for another reason, the
    /// directory cannot be listed, or a file cannot be deleted. A slot file
    /// that cannot be deleted leaves the name in place, so the store still
    /// holds slots and refuses to open as before.
    pub fn remove_store(alias: &str, dir: impl AsRef<Path>) -> Result<StoreRemoved, LinkSlotError> {
        if !valid_alias(alias) {
            return Err(LinkSlotError::InvalidName);
        }
        let dir = dir.as_ref();
        match std::fs::metadata(dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(StoreRemoved { flushed: true })
            },
            Err(e) => return Err(storage_error(&e)),
            Ok(m) if !m.is_dir() => {
                return Err(LinkSlotError::Storage {
                    reason: "not a directory".to_string(),
                })
            },
            Ok(_) => {},
        }
        let dir = std::fs::canonicalize(dir).map_err(|e| storage_error(&e))?;
        let _lock = lock_dir(&dir).map_err(|e| match e {
            LockRefused::Locked => LinkSlotError::Locked,
            LockRefused::Other(e) => storage_error(&e),
        })?;
        let listing = Listing::read(alias, &dir).map_err(|e| storage_error(&e))?;
        if listing.foreign() {
            return Err(LinkSlotError::ForeignStore);
        }
        delete_files(&listing.every_slot_file()).map_err(|e| storage_error(&e))?;
        let slots_flushed = flushed_after_removal(&dir);
        delete_files(&listing.every_name_file()).map_err(|e| storage_error(&e))?;
        let name_flushed = flushed_after_removal(&dir);
        Ok(StoreRemoved {
            flushed: slots_flushed && name_flushed,
        })
    }

    /// Set how long each slot remembers the fresh bytes it answered (caller
    /// rule 2). The window must be at least as long as the caller's handshake
    /// budget, the longest an attempt may last; a caller whose budget is
    /// longer than [`DEFAULT_ANSWER_MEMORY`] must raise it here. With
    /// [`MAX_ANSWERS_REMEMBERED`] answers inside the window a slot refuses to
    /// answer ([`LinkSlotError::AnswerMemoryFull`]): the cost is liveness.
    pub fn set_answer_memory(&self, memory: Duration) {
        let ms = u64::try_from(memory.as_millis()).unwrap_or(u64::MAX);
        self.inner.answer_memory_ms.store(ms, Ordering::Relaxed);
    }

    /// What the store reports (FSD-009 §5.6).
    ///
    /// # Errors
    ///
    /// [`LinkSlotError::Poisoned`].
    pub fn report(&self) -> Result<StoreReport, LinkSlotError> {
        let index = lock(&self.inner.index)?;
        Ok(StoreReport {
            hardware_backed: self.inner.hardware_backed,
            durable: self.inner.durable,
            slots: index.slots.len(),
            local_name_recorded: index.name_recorded,
        })
    }

    /// Whether a slot exists for `peer`, in any state: readable, refused or
    /// held. An end that holds a slot for a peer refuses every session with
    /// that peer that did not confirm under it (caller rule 7).
    ///
    /// # Errors
    ///
    /// [`LinkSlotError::InvalidName`], [`LinkSlotError::Poisoned`].
    pub fn has_slot(&self, peer: &str) -> Result<bool, LinkSlotError> {
        let name = self.peer_slot(peer)?;
        Ok(lock(&self.inner.index)?.slots.contains_key(&name))
    }

    /// What the slot for `peer` reports (FSD-009 §5.6). Loads its stored
    /// state if no hold has yet, so `proven` can be shown, and reads again a
    /// state whose last read failed ([`SlotRefusal::Unreadable`]).
    ///
    /// # Errors
    ///
    /// [`LinkSlotError::InvalidName`], [`LinkSlotError::Poisoned`].
    pub fn slot_report(&self, peer: &str) -> Result<SlotReport, LinkSlotError> {
        let Some(entry) = self.entry(peer)? else {
            return Ok(SlotReport {
                exists: false,
                proven: None,
                strong: None,
                held: false,
                load_refused: None,
            });
        };
        let mut e = lock(&entry)?;
        self.inner.ensure_loaded(&mut e);
        Ok(SlotReport {
            exists: !matches!(e.live, Live::Gone),
            proven: e.proven,
            strong: e.strong,
            held: matches!(e.live, Live::Held { .. }),
            load_refused: e.load_refused,
        })
    }

    /// The first half of a trade (FSD-009 §6.4): 32 bytes from the
    /// health-latched RNG, to show the far device and to give back to
    /// [`Self::trade_complete`].
    ///
    /// # Errors
    ///
    /// [`LinkSlotError::NotDurable`] on storage that does not keep the
    /// promise of FSD-009 §5.2; `Link(RngUnavailable)` when the RNG refuses.
    pub fn trade_begin(&self) -> Result<TradeHalf, LinkSlotError> {
        if !self.inner.durable {
            return Err(LinkSlotError::NotDurable);
        }
        crate::ensure_rng_health_checked()
            .map_err(|_| LinkSlotError::Link(LinkError::RngUnavailable))?;
        link::trade_half_random().map_err(LinkSlotError::Link)
    }

    /// Complete a trade with `peer` (FSD-009 §6.4): the secret is the XOR of
    /// this device's half and the far device's, stored durably before this
    /// returns. Records the local name at the store's first trade, after
    /// flushing the parent of the store's directory and of each level `open`
    /// created, deepest first. Never replaces a slot that exists.
    ///
    /// # Errors
    ///
    /// [`LinkSlotError::SlotExists`]; [`LinkSlotError::Busy`] while a session
    /// with `peer` is being answered without the link ([`NoSlotAnswer`]);
    /// [`LinkSlotError::StoreMoved`]; [`LinkSlotError::NotDurable`];
    /// [`LinkSlotError::InvalidName`] (also for the local name itself);
    /// `Link(Malformed)` for two equal strings; [`LinkSlotError::WriteFailed`],
    /// after which [`Self::has_slot`] says whether the slot's file was left.
    pub fn trade_complete(
        &self,
        peer: &str,
        half: TradeHalf,
        theirs: &[u8; VALUE_LEN],
    ) -> Result<Traded, LinkSlotError> {
        let name = self.peer_slot(peer)?;
        if !self.inner.durable {
            return Err(LinkSlotError::NotDurable);
        }
        let mut index = lock(&self.inner.index)?;
        // Before the directory is listed: a listing that fails, or one of
        // another directory, says nothing of this store's slots.
        self.inner.in_place()?;
        if index.slots.contains_key(&name) {
            return Err(LinkSlotError::SlotExists);
        }
        if self.slot_on_disk(&name) {
            index.slots.insert(
                name.clone(),
                Arc::new(Mutex::new(Entry::new(name, Live::Unloaded))),
            );
            return Err(LinkSlotError::SlotExists);
        }
        if index.unlinked.contains_key(&name) {
            return Err(LinkSlotError::Busy);
        }
        let secret = Secret::trade(half.as_bytes(), theirs).map_err(LinkSlotError::Link)?;
        drop(half);
        if !index.name_recorded {
            // The directory's own entry and those of the levels `open`
            // created, deepest first; then the name.
            for dir in &self.inner.first_trade_flush {
                durable::flush_dir(dir).map_err(|e| LinkSlotError::WriteFailed {
                    reason: e.to_string(),
                })?;
            }
            self.inner
                .storage
                .store_durable(LOCAL_NAME_ID, self.inner.local_name.as_bytes())
                .map_err(|e| LinkSlotError::WriteFailed {
                    reason: e.to_string(),
                })?;
            index.name_recorded = true;
        }
        let state = secret.save();
        let stored = self.inner.storage.store_durable(&name, state.as_bytes());
        drop(state);
        match stored {
            Ok(()) => {
                let mut entry = Entry::new(name.clone(), Live::Unloaded);
                entry.proven = Some(secret.proven());
                entry.strong = Some(secret.strong());
                entry.live = Live::Idle(Box::new(secret));
                index.slots.insert(name, Arc::new(Mutex::new(entry)));
                Ok(Traded {
                    directories_flushed: durable::FLUSHES_DIRECTORIES,
                })
            },
            Err(err) => {
                drop(secret);
                if self.slot_on_disk(&name) {
                    index.slots.insert(
                        name.clone(),
                        Arc::new(Mutex::new(Entry::new(name, Live::Unloaded))),
                    );
                }
                Err(LinkSlotError::WriteFailed {
                    reason: err.to_string(),
                })
            },
        }
    }

    /// Remove the slot for `peer` (FSD-009 §5.8), only on the person's act.
    /// Every file of the slot is deleted, then the directory flushed. A slot
    /// refused when loaded is removed like any other: removal is the way out
    /// of it.
    ///
    /// Once its files are deleted (or were already gone) the slot is gone
    /// from the store, whether or not the flush went through. A flush the
    /// directory refuses is [`SlotRemoved::flushed`] `false`, not an error:
    /// a stop may then bring the file back, the store holds the slot again
    /// when it is next opened, and the person removes it again. A second call
    /// is `Ok`, with `existed` `false`, and flushes again.
    ///
    /// While any hold of the slot is out it is refused
    /// ([`LinkSlotError::Busy`]), since an attempt that settles would write
    /// the slot back; the caller retries. The caller drops a hold by the end
    /// of its handshake budget at the latest, but an offer forged in the
    /// peer's name can keep one out that long, again and again.
    ///
    /// # Errors
    ///
    /// [`LinkSlotError::Busy`] while a hold is out; [`LinkSlotError::Storage`]
    /// when the directory cannot be listed or a file cannot be deleted. The
    /// slot then stays in the store and its state is read again from the
    /// disk at its next hold. [`LinkSlotError::StoreMoved`],
    /// [`LinkSlotError::InvalidName`].
    pub fn remove(&self, peer: &str) -> Result<SlotRemoved, LinkSlotError> {
        let name = self.peer_slot(peer)?;
        let mut index = lock(&self.inner.index)?;
        self.inner.in_place()?;
        let listing =
            Listing::read(&self.inner.alias, &self.inner.dir).map_err(|e| storage_error(&e))?;
        let files = listing.files_of(&name);
        let Some(entry) = index.slots.get(&name).cloned() else {
            // Not listed at open: a temporary file at most, unless a file
            // came since.
            delete_files(&files).map_err(|e| storage_error(&e))?;
            return Ok(SlotRemoved {
                existed: listing.holds(&name),
                flushed: flushed_after_removal(&self.inner.dir),
            });
        };
        let mut e = lock(&entry)?;
        if matches!(e.live, Live::Held { .. }) {
            return Err(LinkSlotError::Busy);
        }
        if let Err(err) = delete_files(&files) {
            e.live = Live::Unloaded;
            return Err(storage_error(&err));
        }
        e.live = Live::Gone;
        e.proven = None;
        e.strong = None;
        e.load_refused = None;
        e.answered.clear();
        drop(e);
        index.slots.remove(&name);
        Ok(SlotRemoved {
            existed: true,
            flushed: flushed_after_removal(&self.inner.dir),
        })
    }

    /// The initiator's hold on the slot for `peer` (FSD-009 §4.4 step 1).
    ///
    /// `None`: no slot; dial without an offer. A slot whose state was refused
    /// is not dialled ([`LinkSlotError::Refused`]); a slot whose last read
    /// failed is read again first ([`SlotRefusal::Unreadable`]); a slot whose
    /// hold is out is not dialled now ([`LinkSlotError::Busy`]).
    ///
    /// # Errors
    ///
    /// As listed, and [`LinkSlotError::InvalidName`].
    pub fn hold(&self, peer: &str) -> Result<Option<Hold>, LinkSlotError> {
        let Some(entry) = self.entry(peer)? else {
            return Ok(None);
        };
        let mut e = lock(&entry)?;
        self.inner.ensure_loaded(&mut e);
        match std::mem::replace(&mut e.live, Live::Vacant) {
            Live::Idle(s) => {
                let hold = self.inner.new_hold();
                e.live = Live::Held {
                    hold,
                    role: Role::Initiator,
                    half: Half::Secret(s),
                };
                drop(e);
                Ok(Some(Hold {
                    h: self.handle(entry, hold),
                }))
            },
            Live::Refused(r) => {
                e.live = Live::Refused(r);
                Err(LinkSlotError::Refused(r))
            },
            Live::Gone => {
                e.live = Live::Gone;
                Ok(None)
            },
            other => {
                e.live = other;
                Err(LinkSlotError::Busy)
            },
        }
    }

    /// The responder's hold on the slot for `peer`, made after `id_ct` opened
    /// and showed an offer (FSD-009 §4.4 step 2).
    ///
    /// [`Answering::NoSlot`]: no slot; answer without the link flag, through
    /// the hold this gives ([`NoSlotAnswer::answer`]). When this end's own
    /// offer to `peer` is out (an initiator's hold not yet opened), FSD-009
    /// §6.3 applies: if this end's name sorts second it gives its offer up
    /// (that offer then finds nothing to open, [`LinkSlotError::GaveWay`]) and
    /// answers; if it sorts first it keeps its offer and refuses
    /// ([`LinkSlotError::Busy`]). Any other hold out is
    /// [`LinkSlotError::Busy`].
    ///
    /// # Errors
    ///
    /// As listed, [`LinkSlotError::Refused`] and [`LinkSlotError::InvalidName`].
    pub fn hold_to_answer(&self, peer: &str) -> Result<Answering, LinkSlotError> {
        // A slot that came between two looks: the caller asks again.
        let without = |slots: &Self| match slots.no_slot(peer)? {
            Some(answer) => Ok(Answering::NoSlot(answer)),
            None => Err(LinkSlotError::Busy),
        };
        let Some(entry) = self.entry(peer)? else {
            return without(self);
        };
        let mut e = lock(&entry)?;
        self.inner.ensure_loaded(&mut e);
        let secret = match std::mem::replace(&mut e.live, Live::Vacant) {
            Live::Idle(s) => s,
            Live::Held {
                hold,
                role: Role::Initiator,
                half: half @ (Half::Secret(_) | Half::Offer(_)),
            } => {
                if gives_way(&self.inner.local_name, peer) {
                    half.give_up()
                } else {
                    e.live = Live::Held {
                        hold,
                        role: Role::Initiator,
                        half,
                    };
                    return Err(LinkSlotError::Busy);
                }
            },
            Live::Refused(r) => {
                e.live = Live::Refused(r);
                return Err(LinkSlotError::Refused(r));
            },
            Live::Gone => {
                e.live = Live::Gone;
                // The index is locked before an entry, never after.
                drop(e);
                return without(self);
            },
            other => {
                e.live = other;
                return Err(LinkSlotError::Busy);
            },
        };
        if !secret.saved() {
            // Not reachable: a hold that has not settled leaves the secret as
            // stored. Kept so that no unsaved state is ever answered from.
            drop(secret);
            self.inner.load_into(&mut e);
            return Err(LinkSlotError::Busy);
        }
        let hold = self.inner.new_hold();
        e.live = Live::Held {
            hold,
            role: Role::Responder,
            half: Half::Secret(secret),
        };
        drop(e);
        Ok(Answering::Slot(AnswerHold {
            h: self.handle(entry, hold),
            fresh: None,
        }))
    }

    /// The responder's answer to a `msg1` that did not offer (FSD-009 §4.4
    /// step 2): `Some` where this end holds no slot for `peer`, to answer
    /// without the link; `None` where a slot exists in any state, readable,
    /// refused or held, and the session is refused (transit's
    /// `require_link`, caller rule 7).
    ///
    /// While the answer is out no trade with `peer` completes
    /// ([`LinkSlotError::Busy`]), so no session is answered without the link
    /// once a slot exists. Several may be out for one peer.
    ///
    /// # Errors
    ///
    /// [`LinkSlotError::InvalidName`], [`LinkSlotError::Poisoned`].
    pub fn no_slot(&self, peer: &str) -> Result<Option<NoSlotAnswer>, LinkSlotError> {
        let name = self.peer_slot(peer)?;
        let mut index = lock(&self.inner.index)?;
        if index.slots.contains_key(&name) {
            return Ok(None);
        }
        *index.unlinked.entry(name.clone()).or_default() += 1;
        Ok(Some(NoSlotAnswer {
            inner: Arc::clone(&self.inner),
            name,
        }))
    }

    fn peer_slot(&self, peer: &str) -> Result<String, LinkSlotError> {
        if peer == self.inner.local_name {
            return Err(LinkSlotError::InvalidName);
        }
        slot_name(peer).ok_or(LinkSlotError::InvalidName)
    }

    fn entry(&self, peer: &str) -> Result<Option<Arc<Mutex<Entry>>>, LinkSlotError> {
        let name = self.peer_slot(peer)?;
        Ok(lock(&self.inner.index)?.slots.get(&name).cloned())
    }

    /// Whether a file of the slot, other than a temporary one, is in the
    /// directory. A listing that fails counts as one that found it.
    fn slot_on_disk(&self, name: &str) -> bool {
        Listing::read(&self.inner.alias, &self.inner.dir).map_or(true, |l| l.holds(name))
    }

    fn handle(&self, entry: Arc<Mutex<Entry>>, hold: u64) -> Handle {
        Handle {
            inner: Arc::clone(&self.inner),
            entry,
            hold,
        }
    }
}

fn lock_for_open(dir: &Path) -> Result<File, OpenRefused> {
    lock_dir(dir).map_err(|e| match e {
        LockRefused::Locked => OpenRefused::Locked,
        LockRefused::Other(e) => OpenRefused::Unlockable {
            reason: e.to_string(),
        },
    })
}

fn draw_fresh() -> Result<[u8; FRESH_RANDOM_LEN], LinkSlotError> {
    crate::ensure_rng_health_checked()
        .map_err(|_| LinkSlotError::Link(LinkError::RngUnavailable))?;
    link::fresh_random().map_err(LinkSlotError::Link)
}

// ---------------------------------------------------------------------- holds

/// A slot's hold, behind every public hold type. Dropping it gives the half
/// up: the secret returns to the slot unchanged, and fresh bytes drawn for it
/// are never used again.
struct Handle {
    inner: Arc<Inner>,
    entry: Arc<Mutex<Entry>>,
    hold: u64,
}

impl Handle {
    fn lock(&self) -> Result<MutexGuard<'_, Entry>, LinkSlotError> {
        lock(&self.entry)
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        let Ok(mut e) = self.entry.lock() else {
            return;
        };
        if !e.held_by(self.hold) {
            return;
        }
        match std::mem::replace(&mut e.live, Live::Vacant) {
            Live::Held { half, .. } => {
                let s = half.give_up();
                self.inner.put_back(&mut e, s);
            },
            other => e.live = other,
        }
    }
}

/// The initiator's hold on a slot ([`LinkSlots::hold`]).
pub struct Hold {
    h: Handle,
}

impl core::fmt::Debug for Hold {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Hold { .. }")
    }
}

impl Hold {
    /// Make the offer: draws this end's fresh bytes ([`LinkOffer::fresh`],
    /// for `msg1`) from the health-latched RNG.
    ///
    /// # Errors
    ///
    /// [`LinkSlotError::GaveWay`] if the hold was given up (§6.3);
    /// `Link(RngUnavailable)`. A refusal gives the hold up.
    pub fn offer(self) -> Result<LinkOffer, LinkSlotError> {
        let fresh = draw_fresh()?;
        {
            let mut e = self.h.lock()?;
            let (role, half) = e.take_half(self.h.hold)?;
            match half {
                Half::Secret(s) => match s.into_offer(&fresh) {
                    Ok(o) => {
                        e.live = Live::Held {
                            hold: self.h.hold,
                            role,
                            half: Half::Offer(o),
                        };
                    },
                    Err(r) => {
                        let error = r.error();
                        self.h.inner.put_back(&mut e, r.into_secret());
                        return Err(LinkSlotError::Link(error));
                    },
                },
                other => {
                    e.live = Live::Held {
                        hold: self.h.hold,
                        role,
                        half: other,
                    };
                    return Err(LinkSlotError::GaveWay);
                },
            }
        }
        Ok(LinkOffer { h: self.h, fresh })
    }
}

/// The initiator's offer: its fresh bytes are drawn and the far end has not
/// answered. Dropping it gives the offer up.
pub struct LinkOffer {
    h: Handle,
    fresh: [u8; FRESH_RANDOM_LEN],
}

impl core::fmt::Debug for LinkOffer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("LinkOffer { .. }")
    }
}

impl LinkOffer {
    /// This end's fresh bytes, for `msg1`. Not secret.
    #[must_use]
    pub fn fresh(&self) -> &[u8; FRESH_RANDOM_LEN] {
        &self.fresh
    }

    /// The far end answered with `theirs` (its fresh bytes); `x` and
    /// `caller_part` are the handshake's (FSD-009 §4.1). Opens the attempt
    /// and returns it with this end's proof under its current value. Opened
    /// once; a refusal ends the offer.
    ///
    /// # Errors
    ///
    /// [`LinkSlotError::GaveWay`] when the offer gave way to the peer's
    /// (§6.3): the reply finds nothing to open. `Link(Malformed)` for fresh
    /// bytes or `x` too short.
    pub fn open(
        self,
        theirs: &[u8],
        x: &[u8],
        caller_part: &[u8],
    ) -> Result<(LinkAttempt, Proof), LinkSlotError> {
        let proof = {
            let mut e = self.h.lock()?;
            let (role, half) = e.take_half(self.h.hold)?;
            match half {
                Half::Offer(o) => match o.open(theirs, x, caller_part) {
                    Ok((a, proof)) => {
                        e.live = Live::Held {
                            hold: self.h.hold,
                            role,
                            half: Half::Attempt(Box::new(a)),
                        };
                        proof
                    },
                    Err(r) => {
                        let error = r.error();
                        self.h.inner.put_back(&mut e, r.into_secret());
                        return Err(LinkSlotError::Link(error));
                    },
                },
                other => {
                    e.live = Live::Held {
                        hold: self.h.hold,
                        role,
                        half: other,
                    };
                    return Err(LinkSlotError::GaveWay);
                },
            }
        };
        Ok((
            LinkAttempt {
                h: self.h,
                role: Role::Initiator,
            },
            proof,
        ))
    }
}

/// The responder's answer without the link: this end holds no slot for the
/// peer, and gets none while this value lives ([`LinkSlots::no_slot`],
/// [`LinkSlots::hold_to_answer`]).
#[must_use = "dropped, it answers nothing and lets a trade with the peer complete"]
pub struct NoSlotAnswer {
    inner: Arc<Inner>,
    name: String,
}

impl core::fmt::Debug for NoSlotAnswer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("NoSlotAnswer { .. }")
    }
}

impl NoSlotAnswer {
    /// Answer the session: `answer` is given the token transit's
    /// `ResponderOpened::answer` takes, and calls it. A trade with the peer
    /// completes only after `answer` has returned.
    ///
    /// A build that links this store takes its `NoSlot` from here only:
    /// transit's public constructor is for a build with no slot store.
    pub fn answer<T>(self, answer: impl FnOnce(NoSlot) -> T) -> T {
        answer(NoSlot::for_a_build_with_no_slot_store())
    }
}

impl Drop for NoSlotAnswer {
    fn drop(&mut self) {
        let mut index = self
            .inner
            .index
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(n) = index.unlinked.get_mut(&self.name) {
            *n -= 1;
            if *n == 0 {
                index.unlinked.remove(&self.name);
            }
        }
    }
}

/// What the responder answers under, after a `msg1` that offered
/// ([`LinkSlots::hold_to_answer`]).
#[derive(Debug)]
pub enum Answering {
    /// This end holds a slot for the peer: answer under it (transit's
    /// `answer_link`).
    Slot(AnswerHold),
    /// This end holds no slot for the peer: answer without the link
    /// ([`NoSlotAnswer::answer`]).
    NoSlot(NoSlotAnswer),
}

impl Answering {
    /// The hold, where this end holds a slot for the peer.
    #[must_use]
    pub fn into_slot(self) -> Option<AnswerHold> {
        match self {
            Self::Slot(h) => Some(h),
            Self::NoSlot(_) => None,
        }
    }
}

/// The responder's hold on a slot ([`LinkSlots::hold_to_answer`]).
pub struct AnswerHold {
    h: Handle,
    fresh: Option<[u8; FRESH_RANDOM_LEN]>,
}

impl core::fmt::Debug for AnswerHold {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AnswerHold { .. }")
    }
}

impl AnswerHold {
    /// Draw this end's fresh bytes, once: `h3` covers them, so they come
    /// before the answer (FSD-009 §6.1).
    ///
    /// # Errors
    ///
    /// [`LinkSlotError::FreshTaken`] on a second call; `Link(RngUnavailable)`.
    pub fn fresh(&mut self) -> Result<[u8; FRESH_RANDOM_LEN], LinkSlotError> {
        if self.fresh.is_some() {
            return Err(LinkSlotError::FreshTaken);
        }
        if !self.h.lock()?.held_by(self.h.hold) {
            return Err(LinkSlotError::GaveWay);
        }
        let fresh = draw_fresh()?;
        self.fresh = Some(fresh);
        Ok(fresh)
    }

    /// Answer the offer whose fresh bytes are `theirs`, with the fresh bytes
    /// [`Self::fresh`] drew; `x` and `caller_part` are the handshake's.
    /// Returns the attempt and this end's proof under its current value, for
    /// `msg2`. Nothing in the stored state changes.
    ///
    /// # Errors
    ///
    /// [`LinkSlotError::FreshNotDrawn`]; [`LinkSlotError::AlreadyAnswered`]
    /// for fresh bytes this slot answered within its memory (caller rule 2);
    /// [`LinkSlotError::AnswerMemoryFull`] when the slot remembers
    /// [`MAX_ANSWERS_REMEMBERED`] answers inside the window, none of which it
    /// drops early; `Link(Malformed)` for fresh bytes or `x` too short. A
    /// refusal gives the hold up.
    pub fn answer(
        self,
        theirs: &[u8],
        x: &[u8],
        caller_part: &[u8],
    ) -> Result<(LinkAttempt, Proof), LinkSlotError> {
        let Some(mine) = self.fresh else {
            return Err(LinkSlotError::FreshNotDrawn);
        };
        let proof = {
            let mut e = self.h.lock()?;
            let now = Instant::now();
            e.forget_answers(now, self.h.inner.answer_memory());
            if e.answered.iter().any(|(_, f)| f.as_slice() == theirs) {
                return Err(LinkSlotError::AlreadyAnswered);
            }
            if e.answered.len() >= MAX_ANSWERS_REMEMBERED {
                return Err(LinkSlotError::AnswerMemoryFull);
            }
            let (role, half) = e.take_half(self.h.hold)?;
            match half {
                Half::Secret(s) => match s.into_answer(theirs, &mine, x, caller_part) {
                    Ok((a, proof)) => {
                        e.remember_answer(now, theirs);
                        e.live = Live::Held {
                            hold: self.h.hold,
                            role,
                            half: Half::Attempt(Box::new(a)),
                        };
                        proof
                    },
                    Err(r) => {
                        let error = r.error();
                        self.h.inner.put_back(&mut e, r.into_secret());
                        return Err(LinkSlotError::Link(error));
                    },
                },
                other => {
                    e.live = Live::Held {
                        hold: self.h.hold,
                        role,
                        half: other,
                    };
                    return Err(LinkSlotError::GaveWay);
                },
            }
        };
        Ok((
            LinkAttempt {
                h: self.h,
                role: Role::Responder,
            },
            proof,
        ))
    }
}

/// One try at a session, holding the slot's live secret until it settles or
/// is dropped.
pub struct LinkAttempt {
    h: Handle,
    role: Role,
}

impl core::fmt::Debug for LinkAttempt {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LinkAttempt")
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

/// What [`LinkAttempt::settle`] did (FSD-009 §6.1).
#[derive(Debug)]
#[non_exhaustive]
pub enum Settled {
    /// The proof matched this end's value. Finished and stored. Take `K_L`.
    Done {
        /// `K_L`, released after the write.
        key: SessionKey,
    },
    /// The far end was ahead. Moved, finished and stored. Send `reply` as
    /// this end's proof, and take `K_L`.
    Moved {
        /// `K_L`, released after the write.
        key: SessionKey,
        /// This end's proof under the value it moved to.
        reply: Proof,
    },
    /// No match. Nothing changed, and the attempt is handed back. An
    /// initiator sends its own proof and waits for one more; a responder
    /// closes the link.
    Wait(LinkAttempt),
    /// The fourth different proof was refused. Close the link. The hold is
    /// given up.
    Closed,
}

impl LinkAttempt {
    /// This end's role.
    #[must_use]
    pub const fn role(&self) -> Role {
        self.role
    }

    /// `accept`, then `finish`, then the durable write, as one call (FSD-009
    /// §6.1, §6.2). The session key and a reply leave only after the write
    /// has returned.
    ///
    /// # Errors
    ///
    /// [`LinkSlotError::WriteFailed`]: the write failed; nothing is released,
    /// the live secret was discarded and the stored state loaded again, and
    /// the handshake fails. Where the write failed before its rename, this
    /// end did not move and did not finish. Where only the directory's flush
    /// after the rename failed, the state loaded again is the finished one:
    /// this end finished, as one whose last frame was lost, and the next
    /// session is in step. [`LinkSlotError::GaveWay`] if the hold is no
    /// longer this attempt's.
    pub fn settle(self, theirs: &Proof) -> Result<Settled, LinkSlotError> {
        enum Step {
            Done(SessionKey, Option<Proof>),
            Wait,
            Closed,
        }
        let step = {
            let mut e = self.h.lock()?;
            let (role, half) = e.take_half(self.h.hold)?;
            let mut a = match half {
                Half::Attempt(a) => a,
                other => {
                    e.live = Live::Held {
                        hold: self.h.hold,
                        role,
                        half: other,
                    };
                    return Err(LinkSlotError::GaveWay);
                },
            };
            match a.accept(theirs) {
                Ok(accepted) => {
                    let reply = match accepted {
                        Accepted::Moved(p) => Some(p),
                        _ => None,
                    };
                    let key = self.h.inner.finish_and_store(&mut e, *a)?;
                    Step::Done(key, reply)
                },
                Err(LinkError::Unconfirmed) if !a.closed() => {
                    e.live = Live::Held {
                        hold: self.h.hold,
                        role,
                        half: Half::Attempt(a),
                    };
                    Step::Wait
                },
                Err(LinkError::Unconfirmed | LinkError::Closed) => {
                    self.h.inner.put_back(&mut e, a.give_up());
                    Step::Closed
                },
                Err(other) => {
                    self.h.inner.put_back(&mut e, a.give_up());
                    return Err(LinkSlotError::Link(other));
                },
            }
        };
        Ok(match step {
            Step::Done(key, None) => Settled::Done { key },
            Step::Done(key, Some(reply)) => Settled::Moved { key, reply },
            Step::Wait => Settled::Wait(self),
            Step::Closed => Settled::Closed,
        })
    }
}

#[cfg(test)]
mod tests;
