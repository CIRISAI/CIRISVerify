//! The door of an MLS leaf (CC 5.1; CIRISConstitution v1.0-rc22 f467193).
//!
//! A member vouches for the MLS leaf key of one of its devices by an
//! `mls:leaf_vouch` row ([`super::family_shapes::check_leaf_vouch`] holds its
//! shape). The row's `leaves` are blinded elements, one for each room vouched
//! for; a LeafNode's credential carries the row and that room's disclosure,
//! which opens to `[leaf_key, room, suite]`. Every Add, Update and Commit
//! path checks the vouch, and refuses a leaf whose vouch is absent, ended,
//! for another room, for another leaf key, or under a key that is not the
//! member's, in that order.
//!
//! [`check_leaf_at_door`] is that check over a row the statement reader
//! verified (the signature under the member's device key, the row's shape,
//! and that each disclosure opens a blinded element of the row are the
//! reader's). It reads no clock: `now_ms` is the caller's. A vouch the signer
//! withdrew has ended; the withdrawal is a row the caller holds, so the
//! caller says so.
//!
//! A vouch names one of two suites (CIRISConstitution's rulings M4 and M6,
//! 2026-12-04): 0x004D, whose leaf signature is classical (Ed25519, a
//! 32-byte leaf key), and 0xF04D, whose leaf signature is the CC 2.6.1.7
//! composite (a 1984-byte leaf key). An entry whose key is not its suite's
//! width, or whose suite is not its row's, is no presentation of an entry. A
//! leaf is admitted only under the suite its group's roster head states,
//! and only where its vouch is under that suite.
//!
//! The classical suite is retired by the release that moves rooms to the
//! composite: from that release a 0x004D vouch whose term runs past the stop
//! is refused, `leaf_vouch_suite_retired`. The stop is the release's, not a
//! clock's: the caller passes it ([`LeafDoor::classical_stop_ms`]), as
//! [`classical_leaf_stop_ms`] of the roll's instant; `None` is no stop. A
//! vouch ending exactly at the stop stands until it ends (its term is
//! half-open).
//!
//! Pure: no clock, no randomness, no I/O.

use super::family_shapes::{leaf_key_len, LEAF_SUITE_CLASSICAL, LEAF_VOUCH_FAMILY};
use super::group::is_group_ref;
use super::{Invalid, Value, VerifiedRow};
use crate::prelude::*;
use ciris_crypto::composite::CompositePublicKey;
use subtle::ConstantTimeEq;

/// Why a leaf is refused at a room's door, with CC's tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LeafVouchRefusal {
    /// No vouching row is presented, the row presented is not an
    /// `mls:leaf_vouch` row, or its term has not begun (`now` is before
    /// `valid_from`: no vouch is in force for the leaf at that instant, and
    /// "ended" would be false of it): `leaf_vouch_absent`.
    Absent,
    /// The presentation discloses no entry, more than one, or one that is
    /// not `[leaf_key, room, suite]`: `leaf_vouch_presentation_invalid`.
    PresentationInvalid,
    /// `now` is at or after `valid_until`, or the signer withdrew the vouch:
    /// `leaf_vouch_ended`.
    Ended,
    /// The entry names another room: `leaf_vouch_other_room`.
    OtherRoom,
    /// The vouch is under the classical suite and its term runs past the
    /// stop the caller passed: `leaf_vouch_suite_retired`.
    SuiteRetired,
    /// The entry names another leaf key, or the vouch is under another suite
    /// than the one the leaf's group's head states: `leaf_vouch_other_leaf`.
    OtherLeaf,
    /// The row's signer is not the member whose leaf it is:
    /// `leaf_vouch_not_by_member`.
    NotByMember,
}

impl LeafVouchRefusal {
    /// CC's refusal token.
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::Absent => "leaf_vouch_absent",
            Self::PresentationInvalid => "leaf_vouch_presentation_invalid",
            Self::Ended => "leaf_vouch_ended",
            Self::OtherRoom => "leaf_vouch_other_room",
            Self::SuiteRetired => "leaf_vouch_suite_retired",
            Self::OtherLeaf => "leaf_vouch_other_leaf",
            Self::NotByMember => "leaf_vouch_not_by_member",
        }
    }
}

impl From<LeafVouchRefusal> for Invalid {
    fn from(r: LeafVouchRefusal) -> Self {
        match r {
            LeafVouchRefusal::PresentationInvalid => Self::LeafVouchPresentationInvalid,
            _ => Self::Malformed { member: "leaves" },
        }
    }
}

/// What one blinded element of a leaf vouch discloses (`leaf-vouch-entry`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafVouchEntry {
    /// The leaf's public key: 32 bytes (Ed25519) under 0x004D, 1984 (the
    /// composite) under 0xF04D.
    pub leaf_key: Vec<u8>,
    /// The room the leaf is vouched for, by its derived id.
    pub room: String,
    /// The suite the entry names.
    pub suite: u64,
}

/// Read a disclosed element's value as `[leaf_key, room, suite]`: a suite of
/// the two, a key of that suite's width, and a group reference.
#[must_use]
pub fn read_leaf_vouch_entry(value: &Value) -> Option<LeafVouchEntry> {
    match value.as_array()? {
        [k, r, s] => {
            let suite = s.as_u64()?;
            let key = k
                .as_bytes()
                .filter(|k| Some(k.len()) == leaf_key_len(suite))?;
            Some(LeafVouchEntry {
                leaf_key: key.to_vec(),
                room: r.as_text().filter(|r| is_group_ref(r))?.to_owned(),
                suite,
            })
        },
        _ => None,
    }
}

/// The value a blinded element of a leaf vouch discloses, for a producer:
/// `[leaf_key, room, suite]`. The caller gives a key of the suite's width
/// ([`super::family_shapes::leaf_key_len`]); the reader refuses any other.
#[must_use]
pub fn leaf_vouch_entry_value(leaf_key: &[u8], room: &str, suite: u64) -> Value {
    Value::Array(vec![
        Value::Bytes(leaf_key.to_vec()),
        Value::Text(room.into()),
        Value::Uint(suite),
    ])
}

/// How long the classical suite stays after the roll that moves rooms to
/// the composite: 30 days (the target is 15; the margin is for slips).
pub const CLASSICAL_LEAF_GRACE_MS: u64 = 30 * 86_400_000;

/// The classical suite's stop for a roll at `roll_ms` (POSIX milliseconds):
/// `roll_ms` + [`CLASSICAL_LEAF_GRACE_MS`], saturating.
#[must_use]
pub const fn classical_leaf_stop_ms(roll_ms: u64) -> u64 {
    roll_ms.saturating_add(CLASSICAL_LEAF_GRACE_MS)
}

/// What the door is checking a leaf against.
#[derive(Debug, Clone, Copy)]
pub struct LeafDoor<'a> {
    /// The room whose MLS group the leaf is in, by its derived id (the door
    /// recomputes it from the group's id, [`super::room::mls_group_id`]).
    pub room: &'a str,
    /// The LeafNode's signature key.
    pub leaf_key: &'a [u8],
    /// The suite of the group the leaf is in, as the group's roster head
    /// states it (`mls.suite`); a leaf of the group signs under it.
    pub suite: u64,
    /// The vouch signer's composite key, the key the statement reader
    /// verified the row under (its thumbprint is the row's `kid`). A leaf
    /// key is never a key that signs a statement: under 0xF04D it may not be
    /// this key, under 0x004D not its Ed25519 half (CC ruling M9).
    pub signer: &'a CompositePublicKey,
    /// The signer's key record carries `room`: the signer is a room key,
    /// and in a private room a room key signs a row of one entry (CC 5.1).
    /// The caller reads it from the record; `voice` on the row does not say.
    pub signer_is_room_key: bool,
    /// The member whose leaf it is: a person, an agent, or in a private room
    /// a voice, as an identity reference.
    pub member: &'a str,
    /// The instant the term is read at, POSIX milliseconds: in force where
    /// `valid_from <= now_ms < valid_until`. Where the door applies a
    /// Commit, this is the Commit's instant, its `asserted_at`, never the
    /// wall clock (CC 5.1: a vouch has ended for a Commit where its term is
    /// over at the Commit's instant), so every node reads it alike. The
    /// classical stop does not read it.
    pub now_ms: u64,
    /// The signer's withdrawal of this vouch (a `withdraws` row at the
    /// room's scope) is anywhere in the causal past of the Commit being
    /// applied; it reads `leaf_vouch_ended` (CC 5.1; CC ruling M11″). A
    /// withdrawal outside that causal past ends nothing. A later vouch never
    /// sets it: no row names an `mls:leaf_vouch` row in its `refs` except a
    /// withdrawal of it, so a renewal ends no earlier vouch, which runs to
    /// the end of its term. Its lapse is not this input; it is `now_ms`
    /// against `valid_until`.
    pub withdrawn: bool,
    /// The classical suite's stop, POSIX milliseconds: a 0x004D vouch whose
    /// `valid_until` is later is refused (`leaf_vouch_suite_retired`), at any
    /// `now_ms`. `None`: no stop.
    pub classical_stop_ms: Option<u64>,
}

/// Check a presented vouch at a room's door (CC 5.1). `row` is the vouching
/// row as the statement reader verified it with the presentation's
/// disclosures, or `None` where the credential carries none.
///
/// # Errors
///
/// The first of the refusals, in CC's order: `leaf_vouch_absent` (no row),
/// `leaf_vouch_presentation_invalid` (the presentation does not disclose
/// exactly one entry of the row's suite, `signer` is not the row's key, or
/// the leaf key is the signer's key or, under 0x004D, its Ed25519 half, or
/// a room key signs a row of more than one entry), `leaf_vouch_absent` (the term has not begun),
/// `leaf_vouch_ended`, `leaf_vouch_suite_retired`, `leaf_vouch_other_room`,
/// `leaf_vouch_other_leaf` (another key, or a vouch under another suite than
/// the group's), `leaf_vouch_not_by_member`.
pub fn check_leaf_at_door(
    row: Option<&VerifiedRow>,
    door: &LeafDoor<'_>,
) -> Result<LeafVouchEntry, LeafVouchRefusal> {
    let row = row
        .filter(|r| r.family == LEAF_VOUCH_FAMILY && r.row_type == "scores")
        .ok_or(LeafVouchRefusal::Absent)?;
    // A presentation discloses exactly one entry. Every disclosure of this
    // row opens an element of `leaves` or a member; only elements are
    // entries, and a row presented with any other disclosure is not a
    // presentation of one entry.
    // The entry is of the row's own suite.
    let row_suite = row.payload.get_text("suite").and_then(Value::as_u64);
    let entry = match row.disclosures.as_slice() {
        [d] if d.key.is_none() => read_leaf_vouch_entry(&d.value)
            .filter(|e| Some(e.suite) == row_suite)
            .ok_or(LeafVouchRefusal::PresentationInvalid)?,
        _ => return Err(LeafVouchRefusal::PresentationInvalid),
    };
    // The signer named is the row's, and the leaf is not its key.
    if super::thumbprint(door.signer) != row.kid {
        return Err(LeafVouchRefusal::PresentationInvalid);
    }
    let signer_key: &[u8] = if entry.suite == LEAF_SUITE_CLASSICAL {
        door.signer.ed25519_half()
    } else {
        door.signer.as_bytes()
    };
    if bool::from(entry.leaf_key.as_slice().ct_eq(signer_key)) {
        return Err(LeafVouchRefusal::PresentationInvalid);
    }
    // A room key vouches for its one room (CC 5.1; CC's ruling of
    // 2026-12-04 places this here, where the signer's record is read).
    let entries = row
        .payload
        .get_text("leaves")
        .and_then(Value::as_array)
        .map_or(0, <[Value]>::len);
    if door.signer_is_room_key && entries != 1 {
        return Err(LeafVouchRefusal::PresentationInvalid);
    }
    let time = |m: &str| row.payload.get_text(m).and_then(Value::as_u64);
    // The term is [valid_from, valid_until). Before it, no vouch is in
    // force (absent); at or after its end, or withdrawn, it has ended.
    let (Some(from), Some(until)) = (time("valid_from"), time("valid_until")) else {
        return Err(LeafVouchRefusal::Absent);
    };
    if door.now_ms < from {
        return Err(LeafVouchRefusal::Absent);
    }
    if door.now_ms >= until || door.withdrawn {
        return Err(LeafVouchRefusal::Ended);
    }
    if entry.suite == LEAF_SUITE_CLASSICAL && door.classical_stop_ms.is_some_and(|s| until > s) {
        return Err(LeafVouchRefusal::SuiteRetired);
    }
    if entry.room != door.room {
        return Err(LeafVouchRefusal::OtherRoom);
    }
    if entry.suite != door.suite || !bool::from(entry.leaf_key.as_slice().ct_eq(door.leaf_key)) {
        return Err(LeafVouchRefusal::OtherLeaf);
    }
    if row.iss != door.member || row.author.as_deref() != Some(door.member) {
        return Err(LeafVouchRefusal::NotByMember);
    }
    Ok(entry)
}
