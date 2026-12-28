//! CC 5.3.3.10 E1, the link-stream seal: the hybrid transit seal of a byte
//! stream on a link.
//!
//! A link's frames are sealed one at a time ([`seal_frame`](super::seal_frame))
//! and opened through a replay window of [`REPLAY_WINDOW`](super::REPLAY_WINDOW)
//! frames on each lane. A stream is a reliable, ordered run of bytes that
//! travels beside the lanes. Many run at once on one link and they overtake
//! one another, so one counter and one window for all of them do not fit: a
//! stream that waits behind 128 others would be refused. Each stream
//! therefore has a key of its own and counts its own records.
//!
//! ```text
//! k_s    = HKDF-SHA256(ikm = k_dir(phase), salt = link_id,
//!                      info = "CIRIS-E1-LINK-STREAM-V1" ‖ number u64_be)
//! meta   = 0x01 ‖ phase u8 ‖ number u64_be ‖ AES-256-GCM(k_s, nonce(0, 0), aad, m) ‖ tag[16]
//! record = head u32_be ‖ AES-256-GCM(k_s, nonce(last, n), aad, unit) ‖ tag[16]      n = 1, 2, …
//! head   = last << 31 | len                 len = the unit's length + 16
//! nonce  = 0x06 ‖ 0x0000 ‖ last u8 ‖ n u64_be                                (12 bytes)
//! aad    = 0x01 ‖ 0x06 ‖ phase u8 ‖ link_id ‖ number u64_be                   (27 bytes)
//! ```
//!
//! - **`k_dir(phase)`** is the frame seal's: `k_i2r` or `k_r2i` for the
//!   stream's direction, of the key phase the stream is opened in. A stream
//!   keeps that key to its end, whatever the link's phase becomes.
//! - **`number`** names the stream. A sender counts the streams it opens on a
//!   link from 0 and never uses a number twice on that link; the count goes on
//!   across the phase change.
//! - **`meta`** is what the stream carries ahead of its bytes (the carrier's
//!   own opening message). `m`, the stream's own meta, is record 0 and may be
//!   empty. The sealed meta is `m` plus [`LINK_STREAM_META_OVERHEAD`] bytes.
//! - **The bytes** are one or more records. A unit is at most
//!   [`LINK_STREAM_UNIT_MAX`] bytes and may be empty. The last record, and
//!   only it, has `last` set, in `head` and in the nonce, so a stream that was
//!   cut short does not read as a whole one. Records are opened in the order
//!   they arrive: `n` is not on the wire.
//! - **`0x06`** is the stream lane. It is in the nonce and the AAD as a
//!   frame's lane is, and is no lane of [`Lane`](super::Lane): a stream has no
//!   frame counter and no frame window.
//!
//! A (key, nonce) pair never repeats: `number` changes the key, and within a
//! stream `n` makes each nonce unique.
//!
//! # The sender
//!
//! [`LinkStreamSender`] holds one end's sending key of the newest phase and
//! the count of the streams it has opened, so a node cannot use a number
//! twice or seal in the far end's direction. A stream opened again, for
//! whatever reason, is a new stream with a new number.
//!
//! # The receiver
//!
//! [`LinkStreamAcceptor::accept`] reads a stream's sealed meta:
//!
//! - a version other than 0x01, a sealed meta shorter than its overhead or
//!   over [`LINK_STREAM_SEALED_META_MAX`], a phase of 2 or more, a phase-1
//!   stream on a link not promoted, or a meta that does not open: a
//!   [`LinkStreamError`] that closes the link;
//! - a phase-0 stream after phase 0 is retired:
//!   [`LinkStreamAccept::DroppedStale`], the link stays open. Phase 0 is
//!   retired by [`LinkStreamAcceptor::retire_phase0`] alone (the handshake
//!   budget after a promotion). A phase-1 stream retires nothing, unlike a
//!   phase-1 frame on a lane: streams overtake one another;
//! - a meta that opens under a number this receiver has had, or one
//!   [`LINK_STREAM_WINDOW`] or more behind the highest it has had:
//!   [`LinkStreamAccept::DroppedReplay`], the link stays open. The window
//!   moves only for a meta that opened, so a forged number cannot push real
//!   streams out of it.
//!
//! A window exists at all because streams do not arrive in the order they
//! were opened: a stream of low priority waits while later ones pass, and a
//! stream the sender gave up before any of it left never arrives.
//!
//! [`LinkStreamOpener::open`] reads the records. One that does not open, a
//! length outside the bounds, or a record after the last closes the link. A
//! stream that ends before its last record opened
//! ([`LinkStreamOpener::end`]) is cut short, wherever it ends: it never
//! counts as whole, and the link stays open. A part of a record is never
//! opened. The units that opened before are authentic and in order; whether
//! they may be used without the end is for what the stream carries to say.
//!
//! Neither receiving half remembers a refusal. The caller closes the link
//! where [`LinkStreamError::closes_link`] says so and uses them no more.
//!
//! # What the seal does not cover
//!
//! The ten clear bytes of the header, each record's `head`, and whatever the
//! carrier says about a stream outside its bytes: its own id for it,
//! offsets, acknowledgements, flow control, and its word that a stream was
//! refused, given up or late. Those are under the carrier's own encryption
//! only. So a receiver reads what a stream is from its own meta alone, and
//! what a stream carries is safe to receive twice or says in its own meta
//! which it is: a sender that believes the carrier's word and opens a stream
//! again may have delivered it already.
//!
//! This module does not know whether a link is attributed. A caller accepts
//! no stream on a link it does not hold attributed, and opens none there.

use super::{
    aead, Role, SessionKeys, AEAD_TAG_LEN, LINK_ID_LEN, PHASE_HANDSHAKE, PHASE_PROMOTED,
    SESSION_KEY_LEN,
};
use crate::prelude::*;

use aes_gcm_soft::aead::{Aead, Payload};
use aes_gcm_soft::Nonce;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

/// Version of the link-stream seal. The leading byte of every sealed meta.
pub const LINK_STREAM_VERSION: u8 = 0x01;
/// The stream lane byte, in the nonce and the AAD.
pub const LINK_STREAM_LANE: u8 = 0x06;
/// HKDF info prefix of a stream's key; the stream's number follows it.
pub const LABEL_LINK_STREAM: &[u8] = b"CIRIS-E1-LINK-STREAM-V1";
/// The clear header of a sealed meta: version, phase, `u64_be` number.
pub const LINK_STREAM_HEADER_LEN: usize = 1 + 1 + 8;
/// What sealing adds to a stream's own meta: the header and a tag.
pub const LINK_STREAM_META_OVERHEAD: usize = LINK_STREAM_HEADER_LEN + AEAD_TAG_LEN;
/// The longest sealed meta: it fits a 16-bit length.
pub const LINK_STREAM_SEALED_META_MAX: usize = 65_535;
/// The longest own meta.
pub const LINK_STREAM_META_MAX: usize = LINK_STREAM_SEALED_META_MAX - LINK_STREAM_META_OVERHEAD;
/// A record's `head`: `u32_be`, the last mark and the sealed length.
pub const LINK_STREAM_HEAD_LEN: usize = 4;
/// What sealing adds to a unit: the head and a tag.
pub const LINK_STREAM_RECORD_OVERHEAD: usize = LINK_STREAM_HEAD_LEN + AEAD_TAG_LEN;
/// The longest unit, in bytes.
pub const LINK_STREAM_UNIT_MAX: usize = 16_384;
/// The last-record mark in `head`.
pub const LINK_STREAM_LAST: u32 = 1 << 31;
/// The most records one stream carries.
pub const LINK_STREAM_RECORDS_MAX: u64 = 1 << 32;
/// How far behind the highest number a new stream's number may be.
pub const LINK_STREAM_WINDOW: u64 = 16_384;

const AAD_LEN: usize = 3 + LINK_ID_LEN + 8;
const INFO_LEN: usize = LABEL_LINK_STREAM.len() + 8;
const WINDOW_WORDS: usize = (LINK_STREAM_WINDOW / 64) as usize;

/// A refusal of the link-stream seal. [`closes_link`](Self::closes_link) says
/// whether the caller closes the link or only drops the stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LinkStreamError {
    /// A sealed meta shorter than [`LINK_STREAM_META_OVERHEAD`].
    #[error("link stream: sealed meta truncated")]
    MetaTruncated,
    /// A version byte other than [`LINK_STREAM_VERSION`].
    #[error("link stream: version unsupported")]
    VersionUnsupported,
    /// A phase byte of 2 or more.
    #[error("link stream: unknown key phase")]
    UnknownPhase,
    /// A phase-1 stream on a link this receiver has not promoted.
    #[error("link stream: phase 1 before promotion")]
    PhaseBeforePromotion,
    /// The meta or a record fails AEAD.
    #[error("link stream: does not open")]
    OpenFailed,
    /// A record's `head` names a sealed length under a tag or over a full
    /// unit and a tag, or the bytes given are not that long.
    #[error("link stream: record length out of bounds")]
    RecordLength,
    /// A record after the last one.
    #[error("link stream: record after the last")]
    AfterLast,
    /// More than [`LINK_STREAM_RECORDS_MAX`] records.
    #[error("link stream: too many records")]
    RecordsExhausted,
    /// The stream ended with no last record.
    #[error("link stream: cut short")]
    CutShort,
    /// A sealed meta over [`LINK_STREAM_SEALED_META_MAX`]; at a sender, an
    /// own meta over [`LINK_STREAM_META_MAX`].
    #[error("link stream: meta too long")]
    MetaTooLong,
    /// The sender's unit is over [`LINK_STREAM_UNIT_MAX`].
    #[error("link stream: unit too long")]
    UnitTooLong,
    /// [`LinkStreamAcceptor::promote`] or [`LinkStreamSender::promote`] on
    /// a link already promoted.
    #[error("link stream: link already promoted")]
    AlreadyPromoted,
    /// A sender has opened 2^64 streams on one link.
    #[error("link stream: numbers exhausted")]
    NumbersExhausted,
}

impl LinkStreamError {
    /// The stable refusal name, as the known answers record it.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::MetaTruncated => "link_stream_meta_truncated",
            Self::VersionUnsupported => "link_stream_version_unsupported",
            Self::UnknownPhase => "link_stream_unknown_phase",
            Self::PhaseBeforePromotion => "link_stream_phase_before_promotion",
            Self::OpenFailed => "link_stream_open_failed",
            Self::RecordLength => "link_stream_record_length",
            Self::AfterLast => "link_stream_after_last",
            Self::RecordsExhausted => "link_stream_records_exhausted",
            Self::CutShort => "link_stream_cut_short",
            Self::MetaTooLong => "link_stream_meta_too_long",
            Self::UnitTooLong => "link_stream_unit_too_long",
            Self::AlreadyPromoted => "link_stream_already_promoted",
            Self::NumbersExhausted => "link_stream_numbers_exhausted",
        }
    }

    /// Whether a receiver that got this closes the link. `false` for a stream
    /// that was cut short (drop the stream) and for what only a sender gets.
    ///
    /// Neither [`LinkStreamAcceptor`] nor [`LinkStreamOpener`] remembers a
    /// refusal: the caller closes the link and uses neither again.
    #[must_use]
    pub const fn closes_link(self) -> bool {
        matches!(
            self,
            Self::MetaTruncated
                | Self::MetaTooLong
                | Self::VersionUnsupported
                | Self::UnknownPhase
                | Self::PhaseBeforePromotion
                | Self::OpenFailed
                | Self::RecordLength
                | Self::AfterLast
                | Self::RecordsExhausted
        )
    }
}

/// `k_s = HKDF-SHA256(ikm = k_dir, salt = link_id, info =
/// "CIRIS-E1-LINK-STREAM-V1" ‖ number u64_be)`: the AES-256-GCM key of stream
/// `number` in one direction and one key phase.
#[must_use]
pub fn link_stream_key(
    k_dir: &[u8; SESSION_KEY_LEN],
    link_id: &[u8; LINK_ID_LEN],
    number: u64,
) -> Zeroizing<[u8; 32]> {
    let mut info = [0u8; INFO_LEN];
    info[..LABEL_LINK_STREAM.len()].copy_from_slice(LABEL_LINK_STREAM);
    info[LABEL_LINK_STREAM.len()..].copy_from_slice(&number.to_be_bytes());
    let hk = Hkdf::<Sha256>::new(Some(&link_id[..]), &k_dir[..]);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(&info, out.as_mut())
        .expect("32 bytes is within HKDF-SHA256's output bound");
    out
}

/// `nonce = 0x06 ‖ 0x0000 ‖ last ‖ n u64_be`.
fn stream_nonce(last: bool, n: u64) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0] = LINK_STREAM_LANE;
    out[3] = u8::from(last);
    out[4..].copy_from_slice(&n.to_be_bytes());
    out
}

/// `aad = 0x01 ‖ 0x06 ‖ phase ‖ link_id ‖ number u64_be`.
fn stream_aad(phase: u8, link_id: &[u8; LINK_ID_LEN], number: u64) -> [u8; AAD_LEN] {
    let mut a = [0u8; AAD_LEN];
    a[0] = LINK_STREAM_VERSION;
    a[1] = LINK_STREAM_LANE;
    a[2] = phase;
    a[3..3 + LINK_ID_LEN].copy_from_slice(link_id);
    a[3 + LINK_ID_LEN..].copy_from_slice(&number.to_be_bytes());
    a
}

/// The clear header of a sealed meta.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkStreamHeader {
    /// The key phase the stream was opened in.
    pub phase: u8,
    /// The stream's number.
    pub number: u64,
}

/// Read the clear header of a sealed meta. Nothing it says is believed until
/// the meta opens.
///
/// # Errors
/// [`LinkStreamError::VersionUnsupported`], [`LinkStreamError::MetaTruncated`],
/// [`LinkStreamError::MetaTooLong`], in that order. Nothing is allocated or
/// opened for a sealed meta over [`LINK_STREAM_SEALED_META_MAX`].
pub fn link_stream_header(sealed_meta: &[u8]) -> Result<LinkStreamHeader, LinkStreamError> {
    match sealed_meta.first() {
        Some(&LINK_STREAM_VERSION) => {},
        Some(_) => return Err(LinkStreamError::VersionUnsupported),
        None => return Err(LinkStreamError::MetaTruncated),
    }
    if sealed_meta.len() < LINK_STREAM_META_OVERHEAD {
        return Err(LinkStreamError::MetaTruncated);
    }
    if sealed_meta.len() > LINK_STREAM_SEALED_META_MAX {
        return Err(LinkStreamError::MetaTooLong);
    }
    let mut be = [0u8; 8];
    be.copy_from_slice(&sealed_meta[2..LINK_STREAM_HEADER_LEN]);
    Ok(LinkStreamHeader {
        phase: sealed_meta[1],
        number: u64::from_be_bytes(be),
    })
}

/// The sending half of one stream.
pub struct LinkStreamSealer {
    key: Zeroizing<[u8; 32]>,
    aad: [u8; AAD_LEN],
    number: u64,
    next: u64,
    finished: bool,
}

impl core::fmt::Debug for LinkStreamSealer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LinkStreamSealer")
            .field("next", &self.next)
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl LinkStreamSealer {
    /// Open stream `number` under `k_dir`, this end's sending key of `phase`,
    /// and seal its own meta. Returns the sealer and the sealed meta.
    ///
    /// A node calls [`LinkStreamSender::open`] instead, which owns the count.
    /// Here the caller owns the number: one count per link and direction,
    /// from 0, never repeated on the link, going on across the phase change.
    /// A number used twice under one key repeats every nonce of the stream.
    /// `phase` is written as given and not checked, so the known answers can
    /// build what a receiver refuses.
    ///
    /// # Errors
    /// [`LinkStreamError::MetaTooLong`].
    pub fn open(
        k_dir: &[u8; SESSION_KEY_LEN],
        link_id: &[u8; LINK_ID_LEN],
        phase: u8,
        number: u64,
        meta: &[u8],
    ) -> Result<(Self, Vec<u8>), LinkStreamError> {
        if meta.len() > LINK_STREAM_META_MAX {
            return Err(LinkStreamError::MetaTooLong);
        }
        let key = link_stream_key(k_dir, link_id, number);
        let aad = stream_aad(phase, link_id, number);
        let ct = aead(&key)
            .encrypt(
                Nonce::from_slice(&stream_nonce(false, 0)),
                Payload {
                    msg: meta,
                    aad: &aad,
                },
            )
            .expect("AES-256-GCM seals any input under a 32-byte key");
        let mut out = Vec::with_capacity(LINK_STREAM_HEADER_LEN + ct.len());
        out.push(LINK_STREAM_VERSION);
        out.push(phase);
        out.extend_from_slice(&number.to_be_bytes());
        out.extend_from_slice(&ct);
        Ok((
            Self {
                key,
                aad,
                number,
                next: 1,
                finished: false,
            },
            out,
        ))
    }

    /// Seal the next unit as one record, `head ‖ ciphertext ‖ tag`. `last`
    /// marks the stream's last record; a stream has exactly one, and it may
    /// be empty.
    ///
    /// # Errors
    /// [`LinkStreamError::AfterLast`] once the last record is sealed,
    /// [`LinkStreamError::UnitTooLong`], [`LinkStreamError::RecordsExhausted`].
    pub fn seal(&mut self, unit: &[u8], last: bool) -> Result<Vec<u8>, LinkStreamError> {
        if self.finished {
            return Err(LinkStreamError::AfterLast);
        }
        if unit.len() > LINK_STREAM_UNIT_MAX {
            return Err(LinkStreamError::UnitTooLong);
        }
        if self.next > LINK_STREAM_RECORDS_MAX {
            return Err(LinkStreamError::RecordsExhausted);
        }
        let ct = aead(&self.key)
            .encrypt(
                Nonce::from_slice(&stream_nonce(last, self.next)),
                Payload {
                    msg: unit,
                    aad: &self.aad,
                },
            )
            .expect("AES-256-GCM seals any input under a 32-byte key");
        let len = u32::try_from(ct.len()).expect("a unit and a tag fit 32 bits");
        let head = if last { len | LINK_STREAM_LAST } else { len };
        let mut out = Vec::with_capacity(LINK_STREAM_HEAD_LEN + ct.len());
        out.extend_from_slice(&head.to_be_bytes());
        out.extend_from_slice(&ct);
        self.next += 1;
        self.finished = last;
        Ok(out)
    }

    /// Whether the last record is sealed.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.finished
    }

    /// The stream's number.
    #[must_use]
    pub fn number(&self) -> u64 {
        self.number
    }
}

/// The receiving half of one stream, from [`LinkStreamAcceptor::accept`].
pub struct LinkStreamOpener {
    key: Zeroizing<[u8; 32]>,
    aad: [u8; AAD_LEN],
    next: u64,
    finished: bool,
}

impl core::fmt::Debug for LinkStreamOpener {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LinkStreamOpener")
            .field("next", &self.next)
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl LinkStreamOpener {
    /// Read a record's `head`: the length of the sealed bytes that follow it,
    /// and whether the record is marked last. The mark is believed only once
    /// the record opens.
    ///
    /// # Errors
    /// [`LinkStreamError::RecordLength`] for a length under a tag or over a
    /// full unit and a tag.
    pub fn record_len(head: [u8; LINK_STREAM_HEAD_LEN]) -> Result<(usize, bool), LinkStreamError> {
        let head = u32::from_be_bytes(head);
        let last = head & LINK_STREAM_LAST != 0;
        let len = (head & !LINK_STREAM_LAST) as usize;
        if !(AEAD_TAG_LEN..=LINK_STREAM_UNIT_MAX + AEAD_TAG_LEN).contains(&len) {
            return Err(LinkStreamError::RecordLength);
        }
        Ok((len, last))
    }

    /// Open the next record: its `head` and the sealed bytes after it.
    /// Returns the unit and whether it was the stream's last.
    ///
    /// `sealed` is exactly the bytes `head` names. A caller that has fewer
    /// when the stream ends gives them to [`end`](Self::end) as trailing.
    ///
    /// # Errors
    /// Each closes the link: [`LinkStreamError::AfterLast`],
    /// [`LinkStreamError::RecordLength`] (also when `sealed` is not as long as
    /// `head` says), [`LinkStreamError::RecordsExhausted`],
    /// [`LinkStreamError::OpenFailed`].
    pub fn open(
        &mut self,
        head: [u8; LINK_STREAM_HEAD_LEN],
        sealed: &[u8],
    ) -> Result<(Vec<u8>, bool), LinkStreamError> {
        if self.finished {
            return Err(LinkStreamError::AfterLast);
        }
        let (len, last) = Self::record_len(head)?;
        if sealed.len() != len {
            return Err(LinkStreamError::RecordLength);
        }
        if self.next > LINK_STREAM_RECORDS_MAX {
            return Err(LinkStreamError::RecordsExhausted);
        }
        let unit = aead(&self.key)
            .decrypt(
                Nonce::from_slice(&stream_nonce(last, self.next)),
                Payload {
                    msg: sealed,
                    aad: &self.aad,
                },
            )
            .map_err(|_| LinkStreamError::OpenFailed)?;
        self.next += 1;
        self.finished = last;
        Ok((unit, last))
    }

    /// The carrier says the stream ended, with `trailing` bytes that came
    /// after the last whole record this opener was given: a part of a `head`,
    /// or of the sealed bytes a `head` named. A part of a record is never
    /// passed to [`open`](Self::open).
    ///
    /// A stream is whole only if its last record opened and nothing follows.
    ///
    /// # Errors
    /// [`LinkStreamError::CutShort`] before the last record: drop the stream,
    /// the link stays open. [`LinkStreamError::AfterLast`] for bytes after
    /// it: close the link.
    pub fn end(&self, trailing: usize) -> Result<(), LinkStreamError> {
        match (self.finished, trailing) {
            (true, 0) => Ok(()),
            (true, _) => Err(LinkStreamError::AfterLast),
            (false, _) => Err(LinkStreamError::CutShort),
        }
    }

    /// Whether the last record opened.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.finished
    }
}

/// The numbers of the streams a receiver has had on one link in one
/// direction: the highest, and which of the [`LINK_STREAM_WINDOW`] numbers up
/// to it. It holds 2 KiB, allocated when the first stream is accepted.
#[derive(Debug, Default, Clone)]
pub struct LinkStreamWindow {
    highest: Option<u64>,
    /// Bit `n % LINK_STREAM_WINDOW` set iff `n` was accepted, for each `n`
    /// in `(highest - LINK_STREAM_WINDOW, highest]`.
    seen: Option<Box<[u64; WINDOW_WORDS]>>,
}

impl LinkStreamWindow {
    /// A window that has had no stream.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            highest: None,
            seen: None,
        }
    }

    const fn slot(n: u64) -> (usize, u64) {
        let i = n % LINK_STREAM_WINDOW;
        ((i / 64) as usize, 1u64 << (i % 64))
    }

    /// Whether `n` would be accepted: it is above the highest number had, or
    /// less than [`LINK_STREAM_WINDOW`] behind it and not had.
    #[must_use]
    pub fn is_new(&self, n: u64) -> bool {
        let (Some(h), Some(seen)) = (self.highest, self.seen.as_ref()) else {
            return true;
        };
        if n > h {
            return true;
        }
        if h - n >= LINK_STREAM_WINDOW {
            return false;
        }
        let (w, bit) = Self::slot(n);
        seen[w] & bit == 0
    }

    /// Accept `n` once, or refuse it.
    pub fn accept(&mut self, n: u64) -> bool {
        if !self.is_new(n) {
            return false;
        }
        let seen = self
            .seen
            .get_or_insert_with(|| Box::new([0u64; WINDOW_WORDS]));
        match self.highest {
            Some(h) if n > h => {
                if n - h >= LINK_STREAM_WINDOW {
                    seen.fill(0);
                } else {
                    // The slots of h+1 ..= n held numbers now out of the window.
                    for k in h + 1..=n {
                        let (w, bit) = Self::slot(k);
                        seen[w] &= !bit;
                    }
                }
                self.highest = Some(n);
            },
            Some(_) => {},
            None => self.highest = Some(n),
        }
        let (w, bit) = Self::slot(n);
        seen[w] |= bit;
        true
    }
}

/// What [`LinkStreamAcceptor::accept`] did with a sealed meta the link
/// survives.
pub enum LinkStreamAccept {
    /// The meta opened and the number is new: read the stream.
    Stream {
        /// The stream's number.
        number: u64,
        /// The key phase it was opened in.
        phase: u8,
        /// The stream's own meta.
        meta: Vec<u8>,
        /// Opens the stream's records.
        opener: LinkStreamOpener,
    },
    /// A phase-0 stream after phase 0 is retired: late, not forged. Dropped
    /// unopened and counted ([`LinkStreamAcceptor::stream_stale_phase`]).
    DroppedStale,
    /// The meta opened, but this receiver has had the number, or it is too
    /// far behind. Dropped and counted
    /// ([`LinkStreamAcceptor::stream_dropped_replay`]).
    DroppedReplay,
}

impl core::fmt::Debug for LinkStreamAccept {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Stream {
                number,
                phase,
                meta,
                ..
            } => f
                .debug_struct("Stream")
                .field("number", number)
                .field("phase", phase)
                .field("meta_len", &meta.len())
                .finish_non_exhaustive(),
            Self::DroppedStale => f.write_str("DroppedStale"),
            Self::DroppedReplay => f.write_str("DroppedReplay"),
        }
    }
}

/// The sending half of one link's stream seal: this end's direction key of
/// the newest phase, and the count of the streams it has opened.
///
/// A node opens every stream through this, so that no number is used twice
/// on a link and every stream is sealed in this end's own direction.
/// [`LinkStreamSealer::open`] takes any key, phase and number, for the known
/// answers.
pub struct LinkStreamSender {
    role: Role,
    link_id: [u8; LINK_ID_LEN],
    k_dir: Zeroizing<[u8; SESSION_KEY_LEN]>,
    phase: u8,
    next: Option<u64>,
}

impl core::fmt::Debug for LinkStreamSender {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LinkStreamSender")
            .field("role", &self.role)
            .field("phase", &self.phase)
            .field("next", &self.next)
            .finish_non_exhaustive()
    }
}

impl LinkStreamSender {
    /// The sender of `role` on `link_id`, in phase 0 with the `msg2` keys. It
    /// seals in its own direction: `k_i2r` at the initiator, `k_r2i` at the
    /// responder.
    #[must_use]
    pub fn new(
        role: Role,
        k_i2r: &[u8; SESSION_KEY_LEN],
        k_r2i: &[u8; SESSION_KEY_LEN],
        link_id: &[u8; LINK_ID_LEN],
    ) -> Self {
        Self {
            role,
            link_id: *link_id,
            k_dir: Zeroizing::new(*Self::pick(role, k_i2r, k_r2i)),
            phase: PHASE_HANDSHAKE,
            next: Some(0),
        }
    }

    /// [`new`](Self::new) from the handshake's [`SessionKeys`].
    #[must_use]
    pub fn from_session_keys(role: Role, keys: &SessionKeys, link_id: &[u8; LINK_ID_LEN]) -> Self {
        Self::new(role, keys.k_i2r(), keys.k_r2i(), link_id)
    }

    fn pick<'k>(
        role: Role,
        k_i2r: &'k [u8; SESSION_KEY_LEN],
        k_r2i: &'k [u8; SESSION_KEY_LEN],
    ) -> &'k [u8; SESSION_KEY_LEN] {
        match role {
            Role::Initiator => k_i2r,
            Role::Responder => k_r2i,
        }
    }

    /// Open every later stream in phase 1, under the promotion keys
    /// `k_i2r'` / `k_r2i'`. The count goes on. Phase 0's key is dropped: a
    /// stream already open keeps its own.
    ///
    /// # Errors
    /// [`LinkStreamError::AlreadyPromoted`]: a link is promoted at most once.
    pub fn promote(
        &mut self,
        k_i2r_prime: &[u8; SESSION_KEY_LEN],
        k_r2i_prime: &[u8; SESSION_KEY_LEN],
    ) -> Result<(), LinkStreamError> {
        if self.phase != PHASE_HANDSHAKE {
            return Err(LinkStreamError::AlreadyPromoted);
        }
        self.k_dir = Zeroizing::new(*Self::pick(self.role, k_i2r_prime, k_r2i_prime));
        self.phase = PHASE_PROMOTED;
        Ok(())
    }

    /// [`promote`](Self::promote) from the promotion's [`SessionKeys`].
    ///
    /// # Errors
    /// As [`promote`](Self::promote).
    pub fn promote_session_keys(&mut self, keys: &SessionKeys) -> Result<(), LinkStreamError> {
        self.promote(keys.k_i2r(), keys.k_r2i())
    }

    /// The phase the next stream is opened in.
    #[must_use]
    pub fn phase(&self) -> u8 {
        self.phase
    }

    /// The number the next stream gets, `None` once every number is spent.
    #[must_use]
    pub fn next_number(&self) -> Option<u64> {
        self.next
    }

    /// Open the next stream and seal its own meta. Returns the stream's
    /// sealer and the sealed meta. A stream opened again, for whatever
    /// reason, is a new stream with a new number.
    ///
    /// # Errors
    /// [`LinkStreamError::MetaTooLong`], which spends no number, and
    /// [`LinkStreamError::NumbersExhausted`].
    pub fn open(&mut self, meta: &[u8]) -> Result<(LinkStreamSealer, Vec<u8>), LinkStreamError> {
        let number = self.next.ok_or(LinkStreamError::NumbersExhausted)?;
        let opened = LinkStreamSealer::open(&self.k_dir, &self.link_id, self.phase, number, meta)?;
        self.next = number.checked_add(1);
        Ok(opened)
    }
}

/// The receiving half of one link's stream seal: the peer's direction key of
/// each phase held, and the numbers had.
///
/// It holds the direction keys themselves, since each stream's key is
/// derived from one. They are zeroized when retired and on drop.
pub struct LinkStreamAcceptor {
    role: Role,
    link_id: [u8; LINK_ID_LEN],
    phase0: Option<Zeroizing<[u8; SESSION_KEY_LEN]>>,
    phase1: Option<Zeroizing<[u8; SESSION_KEY_LEN]>>,
    window: LinkStreamWindow,
    stale: u64,
    replays: u64,
}

impl core::fmt::Debug for LinkStreamAcceptor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LinkStreamAcceptor")
            .field("role", &self.role)
            .field("promoted", &self.is_promoted())
            .field("holds_phase0", &self.holds_phase0())
            .field("stream_stale_phase", &self.stale)
            .field("stream_dropped_replay", &self.replays)
            .finish_non_exhaustive()
    }
}

impl LinkStreamAcceptor {
    /// The receiver of `role` on `link_id`, holding phase 0 from the `msg2`
    /// keys. It reads the peer's direction: `k_i2r` at the responder, `k_r2i`
    /// at the initiator.
    #[must_use]
    pub fn new(
        role: Role,
        k_i2r: &[u8; SESSION_KEY_LEN],
        k_r2i: &[u8; SESSION_KEY_LEN],
        link_id: &[u8; LINK_ID_LEN],
    ) -> Self {
        Self {
            role,
            link_id: *link_id,
            phase0: Some(Zeroizing::new(*Self::pick(role, k_i2r, k_r2i))),
            phase1: None,
            window: LinkStreamWindow::new(),
            stale: 0,
            replays: 0,
        }
    }

    /// [`new`](Self::new) from the handshake's [`SessionKeys`].
    #[must_use]
    pub fn from_session_keys(role: Role, keys: &SessionKeys, link_id: &[u8; LINK_ID_LEN]) -> Self {
        Self::new(role, keys.k_i2r(), keys.k_r2i(), link_id)
    }

    fn pick<'k>(
        role: Role,
        k_i2r: &'k [u8; SESSION_KEY_LEN],
        k_r2i: &'k [u8; SESSION_KEY_LEN],
    ) -> &'k [u8; SESSION_KEY_LEN] {
        match role {
            Role::Initiator => k_r2i,
            Role::Responder => k_i2r,
        }
    }

    /// Install phase 1 from the promotion keys `k_i2r'` / `k_r2i'`. Phase 0
    /// stays held until [`retire_phase0`](Self::retire_phase0): streams
    /// overtake one another, so a phase-1 stream says nothing about the
    /// phase-0 streams still on their way.
    ///
    /// # Errors
    /// [`LinkStreamError::AlreadyPromoted`]: a link is promoted at most once.
    pub fn promote(
        &mut self,
        k_i2r_prime: &[u8; SESSION_KEY_LEN],
        k_r2i_prime: &[u8; SESSION_KEY_LEN],
    ) -> Result<(), LinkStreamError> {
        if self.phase1.is_some() {
            return Err(LinkStreamError::AlreadyPromoted);
        }
        self.phase1 = Some(Zeroizing::new(*Self::pick(
            self.role,
            k_i2r_prime,
            k_r2i_prime,
        )));
        Ok(())
    }

    /// [`promote`](Self::promote) from the promotion's [`SessionKeys`].
    ///
    /// # Errors
    /// As [`promote`](Self::promote).
    pub fn promote_session_keys(&mut self, keys: &SessionKeys) -> Result<(), LinkStreamError> {
        self.promote(keys.k_i2r(), keys.k_r2i())
    }

    /// Retire phase 0 and zeroize its key. Before a promotion it does
    /// nothing, because phase 0 is then the link's only phase. A stream
    /// already accepted keeps its own key.
    pub fn retire_phase0(&mut self) {
        if self.is_promoted() {
            self.phase0 = None;
        }
    }

    /// Whether phase 1 is installed.
    #[must_use]
    pub fn is_promoted(&self) -> bool {
        self.phase1.is_some()
    }

    /// Whether a phase-0 stream is still accepted.
    #[must_use]
    pub fn holds_phase0(&self) -> bool {
        self.phase0.is_some()
    }

    /// Streams dropped as a stale phase.
    #[must_use]
    pub fn stream_stale_phase(&self) -> u64 {
        self.stale
    }

    /// Streams whose meta opened but whose number was had or too far behind.
    #[must_use]
    pub fn stream_dropped_replay(&self) -> u64 {
        self.replays
    }

    /// Read the sealed meta of an arriving stream.
    ///
    /// # Errors
    /// Each closes the link: [`LinkStreamError::MetaTruncated`],
    /// [`LinkStreamError::VersionUnsupported`],
    /// [`LinkStreamError::UnknownPhase`],
    /// [`LinkStreamError::PhaseBeforePromotion`],
    /// [`LinkStreamError::OpenFailed`].
    pub fn accept(&mut self, sealed_meta: &[u8]) -> Result<LinkStreamAccept, LinkStreamError> {
        let LinkStreamHeader { phase, number } = link_stream_header(sealed_meta)?;
        let k_dir = match phase {
            PHASE_HANDSHAKE => {
                let Some(k) = &self.phase0 else {
                    self.stale += 1;
                    return Ok(LinkStreamAccept::DroppedStale);
                };
                k
            },
            PHASE_PROMOTED => self
                .phase1
                .as_ref()
                .ok_or(LinkStreamError::PhaseBeforePromotion)?,
            _ => return Err(LinkStreamError::UnknownPhase),
        };
        let key = link_stream_key(k_dir, &self.link_id, number);
        let aad = stream_aad(phase, &self.link_id, number);
        let meta = aead(&key)
            .decrypt(
                Nonce::from_slice(&stream_nonce(false, 0)),
                Payload {
                    msg: &sealed_meta[LINK_STREAM_HEADER_LEN..],
                    aad: &aad,
                },
            )
            .map_err(|_| LinkStreamError::OpenFailed)?;
        if !self.window.accept(number) {
            self.replays += 1;
            return Ok(LinkStreamAccept::DroppedReplay);
        }
        Ok(LinkStreamAccept::Stream {
            number,
            phase,
            meta,
            opener: LinkStreamOpener {
                key,
                aad,
                next: 1,
                finished: false,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINK: [u8; LINK_ID_LEN] = [7; LINK_ID_LEN];
    const K_I2R: [u8; 32] = [1; 32];
    const K_R2I: [u8; 32] = [2; 32];
    const K_I2R_1: [u8; 32] = [3; 32];
    const K_R2I_1: [u8; 32] = [4; 32];

    fn responder() -> LinkStreamAcceptor {
        LinkStreamAcceptor::new(Role::Responder, &K_I2R, &K_R2I, &LINK)
    }

    fn stream(acc: &mut LinkStreamAcceptor, sealed_meta: &[u8]) -> (Vec<u8>, LinkStreamOpener) {
        match acc.accept(sealed_meta).expect("accepts") {
            LinkStreamAccept::Stream { meta, opener, .. } => (meta, opener),
            other => panic!("not a stream: {other:?}"),
        }
    }

    fn split(record: &[u8]) -> ([u8; 4], &[u8]) {
        (record[..4].try_into().unwrap(), &record[4..])
    }

    #[test]
    fn a_stream_crosses_whole_and_in_order() {
        let (mut tx, sealed_meta) =
            LinkStreamSealer::open(&K_I2R, &LINK, PHASE_HANDSHAKE, 0, b"meta").unwrap();
        assert_eq!(sealed_meta.len(), b"meta".len() + LINK_STREAM_META_OVERHEAD);
        let mut acc = responder();
        let (meta, mut rx) = stream(&mut acc, &sealed_meta);
        assert_eq!(meta, b"meta");

        let full = vec![0xabu8; LINK_STREAM_UNIT_MAX];
        let units: [&[u8]; 4] = [b"one", &full, b"", b"end"];
        for (i, unit) in units.iter().enumerate() {
            let last = i == units.len() - 1;
            let record = tx.seal(unit, last).unwrap();
            assert_eq!(record.len(), unit.len() + LINK_STREAM_RECORD_OVERHEAD);
            let (head, sealed) = split(&record);
            assert_eq!(
                LinkStreamOpener::record_len(head).unwrap(),
                (sealed.len(), last)
            );
            let (got, was_last) = rx.open(head, sealed).unwrap();
            assert_eq!(&got, unit);
            assert_eq!(was_last, last);
        }
        assert!(tx.is_finished() && rx.is_finished());
        assert_eq!(rx.end(0), Ok(()));
        assert_eq!(rx.end(1), Err(LinkStreamError::AfterLast));
        assert_eq!(tx.seal(b"more", false), Err(LinkStreamError::AfterLast));
    }

    #[test]
    fn the_other_direction_and_a_wrong_link_do_not_open() {
        let (_, sealed_meta) =
            LinkStreamSealer::open(&K_I2R, &LINK, PHASE_HANDSHAKE, 5, b"m").unwrap();
        // The initiator reads k_r2i: a stream sealed under k_i2r is not for it.
        let mut wrong_end = LinkStreamAcceptor::new(Role::Initiator, &K_I2R, &K_R2I, &LINK);
        assert_eq!(
            wrong_end.accept(&sealed_meta).unwrap_err(),
            LinkStreamError::OpenFailed
        );
        let mut wrong_link = LinkStreamAcceptor::new(Role::Responder, &K_I2R, &K_R2I, &[8; 16]);
        assert_eq!(
            wrong_link.accept(&sealed_meta).unwrap_err(),
            LinkStreamError::OpenFailed
        );
    }

    #[test]
    fn every_bit_of_a_sealed_meta_is_covered() {
        let (_, sealed_meta) =
            LinkStreamSealer::open(&K_I2R, &LINK, PHASE_HANDSHAKE, 9, b"own meta").unwrap();
        for i in 0..sealed_meta.len() {
            for bit in 0..8 {
                let mut bad = sealed_meta.clone();
                bad[i] ^= 1 << bit;
                let mut acc = responder();
                let got = acc.accept(&bad);
                assert!(
                    matches!(&got, Err(e) if e.closes_link()),
                    "byte {i} bit {bit}: {got:?}"
                );
            }
        }
    }

    #[test]
    fn a_record_moved_marked_or_changed_does_not_open() {
        let (mut tx, sealed_meta) =
            LinkStreamSealer::open(&K_I2R, &LINK, PHASE_HANDSHAKE, 1, b"").unwrap();
        let first = tx.seal(b"first", false).unwrap();
        let second = tx.seal(b"second", false).unwrap();

        // Out of order.
        let mut acc = responder();
        let (_, mut rx) = stream(&mut acc, &sealed_meta);
        let (head, sealed) = split(&second);
        assert_eq!(rx.open(head, sealed), Err(LinkStreamError::OpenFailed));

        // The last mark set by someone else.
        let mut acc = responder();
        let (_, mut rx) = stream(&mut acc, &sealed_meta);
        let (head, sealed) = split(&first);
        let marked = (u32::from_be_bytes(head) | LINK_STREAM_LAST).to_be_bytes();
        assert_eq!(rx.open(marked, sealed), Err(LinkStreamError::OpenFailed));

        // Any bit of the sealed bytes.
        for i in 0..sealed.len() {
            let mut acc = responder();
            let (_, mut rx) = stream(&mut acc, &sealed_meta);
            let mut bad = sealed.to_vec();
            bad[i] ^= 0x80;
            assert_eq!(rx.open(head, &bad), Err(LinkStreamError::OpenFailed));
        }

        // A record of another stream of the same link.
        let (mut other, _) =
            LinkStreamSealer::open(&K_I2R, &LINK, PHASE_HANDSHAKE, 2, b"").unwrap();
        let foreign = other.seal(b"first", false).unwrap();
        let mut acc = responder();
        let (_, mut rx) = stream(&mut acc, &sealed_meta);
        let (head, sealed) = split(&foreign);
        assert_eq!(rx.open(head, sealed), Err(LinkStreamError::OpenFailed));
    }

    #[test]
    fn a_stream_with_no_last_record_is_cut_short_and_nothing_follows_the_last() {
        let (mut tx, sealed_meta) =
            LinkStreamSealer::open(&K_I2R, &LINK, PHASE_HANDSHAKE, 3, b"").unwrap();
        let body = tx.seal(b"body", false).unwrap();
        let end = tx.seal(b"", true).unwrap();
        let mut acc = responder();
        let (_, mut rx) = stream(&mut acc, &sealed_meta);
        let (head, sealed) = split(&body);
        rx.open(head, sealed).unwrap();
        assert_eq!(rx.end(0), Err(LinkStreamError::CutShort));
        // A part of the next record at the end is cut short too.
        assert_eq!(rx.end(3), Err(LinkStreamError::CutShort));
        assert!(!LinkStreamError::CutShort.closes_link());
        let (head, sealed) = split(&end);
        assert_eq!(rx.open(head, sealed).unwrap(), (Vec::new(), true));
        assert_eq!(rx.end(0), Ok(()));
        assert_eq!(rx.open(head, sealed), Err(LinkStreamError::AfterLast));
    }

    #[test]
    fn lengths_out_of_bounds_are_refused_before_any_key_is_used() {
        let len = |n: u32| LinkStreamOpener::record_len(n.to_be_bytes());
        assert_eq!(len(15), Err(LinkStreamError::RecordLength));
        assert_eq!(len(16), Ok((16, false)));
        assert_eq!(len(16 | LINK_STREAM_LAST), Ok((16, true)));
        let most = u32::try_from(LINK_STREAM_UNIT_MAX + 16).unwrap();
        assert_eq!(len(most), Ok((LINK_STREAM_UNIT_MAX + 16, false)));
        assert_eq!(len(most + 1), Err(LinkStreamError::RecordLength));
        assert_eq!(len(u32::MAX), Err(LinkStreamError::RecordLength));

        let (mut tx, sealed_meta) =
            LinkStreamSealer::open(&K_I2R, &LINK, PHASE_HANDSHAKE, 4, b"").unwrap();
        let record = tx.seal(b"unit", false).unwrap();
        let mut acc = responder();
        let (_, mut rx) = stream(&mut acc, &sealed_meta);
        let (head, sealed) = split(&record);
        assert_eq!(
            rx.open(head, &sealed[..sealed.len() - 1]),
            Err(LinkStreamError::RecordLength)
        );
        // A refusal that names no key leaves the stream readable.
        assert_eq!(rx.open(head, sealed).unwrap().0, b"unit");

        assert_eq!(
            tx.seal(&vec![0; LINK_STREAM_UNIT_MAX + 1], false),
            Err(LinkStreamError::UnitTooLong)
        );
        assert_eq!(
            LinkStreamSealer::open(
                &K_I2R,
                &LINK,
                PHASE_HANDSHAKE,
                0,
                &vec![0; LINK_STREAM_META_MAX + 1]
            )
            .unwrap_err(),
            LinkStreamError::MetaTooLong
        );
        let (_, longest) = LinkStreamSealer::open(
            &K_I2R,
            &LINK,
            PHASE_HANDSHAKE,
            0,
            &vec![0; LINK_STREAM_META_MAX],
        )
        .unwrap();
        assert_eq!(longest.len(), 65_535);
    }

    #[test]
    fn a_number_is_accepted_once_and_not_far_behind() {
        let mut acc = responder();
        let meta = |n: u64| {
            LinkStreamSealer::open(&K_I2R, &LINK, PHASE_HANDSHAKE, n, b"")
                .unwrap()
                .1
        };
        let is_stream = |r: LinkStreamAccept| matches!(r, LinkStreamAccept::Stream { .. });
        let is_replay = |r: LinkStreamAccept| matches!(r, LinkStreamAccept::DroppedReplay);

        assert!(is_stream(acc.accept(&meta(10)).unwrap()));
        assert!(is_replay(acc.accept(&meta(10)).unwrap()));
        // Later streams pass an earlier one, which still arrives.
        assert!(is_stream(acc.accept(&meta(12)).unwrap()));
        assert!(is_stream(acc.accept(&meta(11)).unwrap()));
        assert!(is_replay(acc.accept(&meta(11)).unwrap()));
        assert!(is_stream(acc.accept(&meta(0)).unwrap()));

        let top = 12 + LINK_STREAM_WINDOW;
        assert!(is_stream(acc.accept(&meta(top)).unwrap()));
        // Exactly the window behind: refused. One less: accepted, once.
        assert!(is_replay(acc.accept(&meta(12)).unwrap()));
        assert!(is_replay(acc.accept(&meta(1)).unwrap()));
        assert!(is_stream(acc.accept(&meta(13)).unwrap()));
        assert!(is_replay(acc.accept(&meta(13)).unwrap()));
        assert_eq!(acc.stream_dropped_replay(), 5);

        // A forged number moves nothing.
        let mut forged = meta(top + 5_000_000);
        forged[20] ^= 1;
        assert_eq!(
            acc.accept(&forged).unwrap_err(),
            LinkStreamError::OpenFailed
        );
        assert!(is_stream(acc.accept(&meta(14)).unwrap()));
    }

    /// The plain rule the ring of bits must equal.
    struct PlainSet {
        had: alloc::collections::BTreeSet<u64>,
        highest: Option<u64>,
    }

    impl PlainSet {
        fn new() -> Self {
            Self {
                had: alloc::collections::BTreeSet::new(),
                highest: None,
            }
        }

        fn accept(&mut self, n: u64) -> bool {
            let fresh = match self.highest {
                None => true,
                Some(h) if n > h => true,
                Some(h) => h - n < LINK_STREAM_WINDOW && !self.had.contains(&n),
            };
            if fresh {
                self.had.insert(n);
                if self.highest.is_none_or(|h| n > h) {
                    self.highest = Some(n);
                }
            }
            fresh
        }
    }

    /// Walks of small steps forward and back with a rare jump, from several
    /// bases, against a model that keeps every number. A ring that clears
    /// too little or too much on a small advance disagrees within a few
    /// thousand steps: slots are reused long before a jump wipes them.
    #[test]
    fn the_window_agrees_with_a_plain_set() {
        const W: u64 = LINK_STREAM_WINDOW;
        for (seed, base) in [
            (0x9e37_79b9_7f4a_7c15_u64, 0u64),
            (0x2545_f491_4f6c_dd1d, 1 << 33),
            (0xd6e8_feb8_6659_fd93, u64::MAX - 3 * W),
        ] {
            let mut w = LinkStreamWindow::new();
            let mut model = PlainSet::new();
            let mut x = seed;
            let mut at = base;
            let mut accepted = 0u32;
            for _ in 0..120_000 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let n = match x % 4096 {
                    0 => at.saturating_add(W + x % 5),
                    1..=1500 => at.saturating_add(1 + x % 300),
                    1501..=1700 => at.saturating_sub(W - 2 + x % 5),
                    _ => at.saturating_sub((x >> 12) % W),
                };
                let expect = model.accept(n);
                assert_eq!(w.is_new(n), expect, "is_new {n} at {at}");
                assert_eq!(w.accept(n), expect, "accept {n} at {at}");
                assert!(!w.is_new(n), "{n} is had now, or too far behind");
                accepted += u32::from(expect);
                at = model.highest.unwrap_or(at);
            }
            assert!(accepted > 10_000, "{accepted}");
        }
    }

    /// The four ways to clear the ring wrongly, each caught by a number that
    /// must still be accepted.
    #[test]
    fn an_advance_clears_exactly_the_numbers_that_left_the_window() {
        const W: u64 = LINK_STREAM_WINDOW;
        // 10 leaves the window; 10 + W lands in 10's slot and was never had.
        let mut w = LinkStreamWindow::new();
        for n in [10, 10 + W + 5] {
            assert!(w.accept(n));
        }
        assert!(w.accept(10 + W), "a slot not cleared on a small advance");
        // The same slot, reached by an advance of one: h + 1 must be cleared.
        let mut w = LinkStreamWindow::new();
        for n in [10, 10 + W - 1, 10 + W + 1] {
            assert!(w.accept(n));
        }
        assert!(w.accept(10 + W), "the first slot past the old highest");
        // An advance of exactly the window wipes everything but the new top.
        let mut w = LinkStreamWindow::new();
        for n in [10, 11, 11 + W] {
            assert!(w.accept(n));
        }
        assert!(w.accept(12), "one less than the window behind");
        assert!(!w.accept(12) && !w.accept(11 + W) && !w.accept(11) && !w.accept(10));
        // What stays in the window is not forgotten by an advance.
        let mut w = LinkStreamWindow::new();
        for n in [W, W + 7, 2 * W - 1] {
            assert!(w.accept(n));
        }
        assert!(!w.accept(W) && !w.accept(W + 7) && w.accept(W + 6));
    }

    /// The top of the numbers: an advance to 2^64 − 1 from just below ends.
    #[test]
    fn the_window_reaches_the_last_number() {
        let mut w = LinkStreamWindow::new();
        assert!(w.accept(u64::MAX - 2));
        assert!(w.accept(u64::MAX));
        assert!(w.accept(u64::MAX - 1));
        assert!(!w.accept(u64::MAX) && !w.accept(u64::MAX - 1) && !w.accept(u64::MAX - 2));
        assert!(w.accept(u64::MAX - LINK_STREAM_WINDOW + 1));
        assert!(!w.accept(u64::MAX - LINK_STREAM_WINDOW));

        let mut acc = responder();
        for n in [u64::MAX - 1, u64::MAX] {
            let (_, m) = LinkStreamSealer::open(&K_I2R, &LINK, PHASE_HANDSHAKE, n, b"").unwrap();
            assert!(matches!(
                acc.accept(&m).unwrap(),
                LinkStreamAccept::Stream { .. }
            ));
        }
    }

    #[test]
    fn phases_at_the_receiver() {
        let p0 = |n: u64| {
            LinkStreamSealer::open(&K_I2R, &LINK, PHASE_HANDSHAKE, n, b"")
                .unwrap()
                .1
        };
        let p1 = |n: u64| {
            LinkStreamSealer::open(&K_I2R_1, &LINK, PHASE_PROMOTED, n, b"")
                .unwrap()
                .1
        };
        let mut acc = responder();
        assert_eq!(
            acc.accept(&p1(0)).unwrap_err(),
            LinkStreamError::PhaseBeforePromotion
        );
        let (mut tx0, m0) = LinkStreamSealer::open(&K_I2R, &LINK, PHASE_HANDSHAKE, 0, b"").unwrap();
        let (_, mut early) = stream(&mut acc, &m0);

        acc.retire_phase0();
        assert!(acc.holds_phase0(), "nothing to retire before a promotion");
        acc.promote(&K_I2R_1, &K_R2I_1).unwrap();
        assert_eq!(
            acc.promote(&K_I2R_1, &K_R2I_1),
            Err(LinkStreamError::AlreadyPromoted)
        );
        assert!(matches!(
            acc.accept(&p1(2)).unwrap(),
            LinkStreamAccept::Stream { phase: 1, .. }
        ));
        // Streams overtake one another: a phase-1 stream retires nothing.
        assert!(acc.holds_phase0());
        assert!(matches!(
            acc.accept(&p0(1)).unwrap(),
            LinkStreamAccept::Stream { phase: 0, .. }
        ));
        acc.retire_phase0();
        assert!(!acc.holds_phase0());
        assert!(matches!(
            acc.accept(&p0(3)).unwrap(),
            LinkStreamAccept::DroppedStale
        ));
        // Stale is read from the clear header alone: any bytes after it.
        let mut junk = p0(9);
        junk[20] ^= 0xff;
        assert!(matches!(
            acc.accept(&junk).unwrap(),
            LinkStreamAccept::DroppedStale
        ));
        assert_eq!(acc.stream_stale_phase(), 2);
        // The number is not spent by a stream that was dropped unopened.
        assert!(matches!(
            acc.accept(&p1(3)).unwrap(),
            LinkStreamAccept::Stream { .. }
        ));
        // A phase-1 stream may not reuse a number had in phase 0.
        assert!(matches!(
            acc.accept(&p1(1)).unwrap(),
            LinkStreamAccept::DroppedReplay
        ));
        // A stream accepted in phase 0 reads on under its own key.
        let record = tx0.seal(b"late", true).unwrap();
        let (head, sealed) = split(&record);
        assert_eq!(early.open(head, sealed).unwrap(), (b"late".to_vec(), true));

        let mut bad = p1(4);
        bad[1] = 2;
        assert_eq!(acc.accept(&bad).unwrap_err(), LinkStreamError::UnknownPhase);
        let mut bad = p1(4);
        bad[0] = 2;
        assert_eq!(
            acc.accept(&bad).unwrap_err(),
            LinkStreamError::VersionUnsupported
        );
        // The version is read first, so another version is named whatever
        // its length.
        assert_eq!(
            acc.accept(&[2]).unwrap_err(),
            LinkStreamError::VersionUnsupported
        );
        assert_eq!(acc.accept(&[]).unwrap_err(), LinkStreamError::MetaTruncated);
        assert_eq!(
            acc.accept(&p1(4)[..25]).unwrap_err(),
            LinkStreamError::MetaTruncated
        );
        // Over the bound nothing is opened: these bytes are no sealed meta.
        let mut long = vec![0u8; LINK_STREAM_SEALED_META_MAX + 1];
        long[0] = LINK_STREAM_VERSION;
        assert_eq!(acc.accept(&long).unwrap_err(), LinkStreamError::MetaTooLong);
        assert!(LinkStreamError::MetaTooLong.closes_link());
    }

    #[test]
    fn a_sender_counts_its_streams_and_seals_in_its_own_direction() {
        let mut tx = LinkStreamSender::new(Role::Initiator, &K_I2R, &K_R2I, &LINK);
        let mut acc = responder();
        for expect in 0..3u64 {
            assert_eq!(tx.next_number(), Some(expect));
            let (sealer, m) = tx.open(b"m").unwrap();
            assert_eq!(sealer.number(), expect);
            assert!(matches!(
                acc.accept(&m).unwrap(),
                LinkStreamAccept::Stream { number, phase: 0, .. } if number == expect
            ));
        }
        // A meta too long spends no number.
        assert_eq!(
            tx.open(&vec![0; LINK_STREAM_META_MAX + 1]).unwrap_err(),
            LinkStreamError::MetaTooLong
        );
        assert_eq!(tx.next_number(), Some(3));

        tx.promote(&K_I2R_1, &K_R2I_1).unwrap();
        assert_eq!(
            tx.promote(&K_I2R_1, &K_R2I_1),
            Err(LinkStreamError::AlreadyPromoted)
        );
        acc.promote(&K_I2R_1, &K_R2I_1).unwrap();
        let (sealer, m) = tx.open(b"").unwrap();
        assert_eq!((tx.phase(), sealer.number()), (1, 3), "the count goes on");
        assert!(matches!(
            acc.accept(&m).unwrap(),
            LinkStreamAccept::Stream {
                number: 3,
                phase: 1,
                ..
            }
        ));

        // The responder seals in the other direction: the initiator reads
        // it, the responder's own receiver does not.
        let mut back = LinkStreamSender::new(Role::Responder, &K_I2R, &K_R2I, &LINK);
        let (_, m) = back.open(b"").unwrap();
        let mut at_initiator = LinkStreamAcceptor::new(Role::Initiator, &K_I2R, &K_R2I, &LINK);
        assert!(matches!(
            at_initiator.accept(&m).unwrap(),
            LinkStreamAccept::Stream { number: 0, .. }
        ));
        assert_eq!(
            responder().accept(&m).unwrap_err(),
            LinkStreamError::OpenFailed
        );

        // The last number is used once, and none after it.
        tx.next = Some(u64::MAX);
        assert_eq!(tx.open(b"").unwrap().0.number(), u64::MAX);
        assert_eq!(tx.open(b"").unwrap_err(), LinkStreamError::NumbersExhausted);
    }

    #[test]
    fn a_stream_carries_two_to_the_thirty_two_records_and_no_more() {
        let (mut tx, m) = LinkStreamSealer::open(&K_I2R, &LINK, PHASE_HANDSHAKE, 0, b"").unwrap();
        let mut acc = responder();
        let (_, mut rx) = stream(&mut acc, &m);
        tx.next = LINK_STREAM_RECORDS_MAX;
        rx.next = LINK_STREAM_RECORDS_MAX;
        let record = tx.seal(b"the last a stream may carry", false).unwrap();
        let (head, sealed) = split(&record);
        rx.open(head, sealed).unwrap();
        assert_eq!(tx.seal(b"", true), Err(LinkStreamError::RecordsExhausted));
        assert_eq!(
            rx.open(head, sealed),
            Err(LinkStreamError::RecordsExhausted)
        );
        assert!(LinkStreamError::RecordsExhausted.closes_link());
    }

    #[test]
    fn debug_shows_no_key_and_no_opened_byte() {
        let (tx, m) = LinkStreamSealer::open(&K_I2R, &LINK, PHASE_HANDSHAKE, 0, b"zzzz").unwrap();
        let mut acc = responder();
        let got = acc.accept(&m).unwrap();
        let sender = LinkStreamSender::new(Role::Initiator, &K_I2R, &K_R2I, &LINK);
        let text = alloc::format!("{got:?} {tx:?} {acc:?} {sender:?}");
        assert!(text.contains("meta_len: 4"), "{text}");
        for secret in ["zzzz", "122, 122", "[1, 1", "[2, 2", "7a7a"] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
    }

    #[test]
    fn the_stream_key_is_no_other_key_of_the_link() {
        let k = link_stream_key(&K_I2R, &LINK, 0);
        assert_ne!(&k[..], &super::super::link_seal_key(&K_I2R, &LINK)[..]);
        assert_ne!(&k[..], &link_stream_key(&K_I2R, &LINK, 1)[..]);
        assert_ne!(&k[..], &link_stream_key(&K_R2I, &LINK, 0)[..]);
        assert_ne!(&k[..], &link_stream_key(&K_I2R, &[8; 16], 0)[..]);
        assert_eq!(LABEL_LINK_STREAM.len(), 23);
    }
}
