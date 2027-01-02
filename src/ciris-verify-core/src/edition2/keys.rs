//! Edition-2 key records (CC 2.4.1.1, 2.6.1.7) and a key directory built on them.
//!
//! A key record is a row on family `key:record` whose payload carries
//! `key` (one AKP COSE_Key of the composite), `identity_type` (a set of
//! roles), `asserted_at` and, by the end rule, `valid_until`:
//!
//! - a set mixing `user` or `accord_holder` with `node` or `agent` is refused;
//! - a set containing `user` or `accord_holder` carries no `valid_until`;
//! - a set containing `node` or `agent` carries one, unless the record is a
//!   room key's (it carries `room`; CC 3.1.3.2): a room key states no
//!   required end;
//! - `room`, `kem_xwing_pubkey` and `seat_commitment` stand together or not
//!   at all (CC 2.6.1.11; `edition2_payload_invalid`);
//! - a role outside both groups (steward, witness, pipeline, pseudonym) takes
//!   no end rule of its own;
//! - where `valid_until` is present,
//!   `asserted_at < valid_until <= asserted_at + KEY_RECORD_MAX_SECS * 1000`
//!   (a record covers `[asserted_at, valid_until)`, so an end at its own
//!   instant would cover nothing).
//!
//! [`KeyRecordDirectory`] answers [`KeyLookup`]s from held key-record
//! statements: a record whose own signer is not held makes the key Waiting on
//! that deeper key, an Invalid record makes it Invalid, and a held record that
//! ends before the statement's instant makes it Waiting on a record of that
//! key covering the instant ([`MissingKey::CoveringRecord`]; CC 2.4.1.1: such
//! a row is retryable).

use super::family_shapes::{OWNERSHIP_FAMILY, WINDOW_FAMILY};
use super::{
    cde, identity_ref_thumbprint, is_composer, row_id, sig_structure, thumbprint,
    verify_row_statement, Digest32, Invalid, KeyDirectory, KeyLookup, KeyOf, MissingKey, Value,
    Verdict, VerifiedRow,
};
use crate::prelude::*;
use ciris_crypto::composite::{CompositePublicKey, COSE_ALG};
use subtle::ConstantTimeEq;

/// The key-record window of this edition, seconds (CC constants
/// `key_record_max_secs`). Conformance fixes it; no caller widens it.
pub const KEY_RECORD_MAX_SECS: u64 = 31_536_000;
/// The family of a key record.
pub const KEY_RECORD_FAMILY: &str = "key:record";
/// The family of a key-plane revocation (CC 2.4.1.1, CC 3.1.3; wire
/// `key:revocation:v1`).
pub const KEY_REVOCATION_FAMILY: &str = "key:revocation";
/// How deep a chain of key records is followed before the key is refused.
pub const MAX_RECORD_DEPTH: usize = 8;

/// The family of an identity occurrence (CC 3.3.6).
pub const OCCURRENCE_FAMILY: &str = "identity:occurrence";
/// The `device_class` of a key added to an agent (CC 3.3.6).
const AGENT_CLASS: &str = "agent";

const NO_END: [&str; 2] = ["user", "accord_holder"];
const MUST_END: [&str; 2] = ["node", "agent"];

/// Whether a record's roles hold a machine's (`node` or `agent`).
fn machine_typed(r: &KeyRecord) -> bool {
    r.identity_type
        .iter()
        .any(|t| MUST_END.contains(&t.as_str()))
}

/// Whether a record's roles hold a person's (`user` or `accord_holder`).
fn person_typed(r: &KeyRecord) -> bool {
    r.identity_type.iter().any(|t| NO_END.contains(&t.as_str()))
}

/// Why a key record's payload is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyRecordError {
    /// `key` is not `{1: 7, 3: -70100, -1: bstr .size 1984}` or does not decode.
    BadKey,
    /// `identity_type` is not a non-empty sorted set of text.
    BadIdentityType,
    /// The set mixes `user` / `accord_holder` with `node` / `agent`.
    MixedRoles,
    /// `key_record_out_of_window`: `valid_until` where none may stand, absent
    /// where one must, or more than `key_record_max_secs` after `asserted_at`.
    OutOfWindow,
    /// `valid_until_not_after_asserted_at`: the record's `valid_until` is not
    /// later than its `asserted_at` (step 4 of CC 2.6.1.8; a record covers
    /// `[asserted_at, valid_until)`, so it would cover no instant).
    ValidUntilNotAfterAssertedAt,
    /// `asserted_at` is missing or not an ms-time.
    BadTime,
    /// `edition2_payload_invalid`: the room-key members are off their rule
    /// (CC 2.6.1.11): `room` is not a group reference, `kem_xwing_pubkey` is
    /// not 1216 bytes, `seat_commitment` is not a SHA-256 `hash-digest`, or
    /// the record carries either of the last two without `room`, or `room`
    /// without both.
    RoomKeyMembers,
    /// `attestation_evidence` is not a map, or its `pq_custody` is not one
    /// of the three values (CC 4.2.2).
    BadPqCustody,
    /// `attestation_evidence.hardware_class` is not text, or its `chain` is
    /// not a non-empty sequence of byte strings (CC 4.2.2.1).
    BadAttestationEvidence,
}

/// Where a composite key's ML-DSA-65 half is held, when the record's
/// `hardware_class` describes only the Ed25519 half (CC 4.2.2, rc20). The
/// weighting (`software_wrapped` caps the class multiplier at 0.8; missing
/// reads at 0.0) is the consumer's; the reader only carries the value and
/// refuses one outside the three.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqCustody {
    /// In the same secure element as the Ed25519 half.
    SameElement,
    /// On a separate removable, offline element (an accord holder's USB key).
    RemovableOffline,
    /// Wrapped under a software-held key.
    SoftwareWrapped,
}

impl PqCustody {
    /// The wire value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SameElement => "same_element",
            Self::RemovableOffline => "removable_offline",
            Self::SoftwareWrapped => "software_wrapped",
        }
    }
}

impl KeyRecordError {
    /// The refusal token, where CC names one.
    #[must_use]
    pub fn token(&self) -> &'static str {
        match self {
            Self::OutOfWindow => "key_record_out_of_window",
            Self::ValidUntilNotAfterAssertedAt => "valid_until_not_after_asserted_at",
            Self::MixedRoles => "key_record_mixed_roles",
            Self::BadKey => "key_record_bad_key",
            Self::BadIdentityType => "key_record_bad_identity_type",
            Self::BadTime => "key_record_bad_time",
            Self::RoomKeyMembers => "edition2_payload_invalid",
            Self::BadPqCustody => "key_record_bad_pq_custody",
            Self::BadAttestationEvidence => "key_record_bad_attestation_evidence",
        }
    }
}

/// A key record's payload, checked.
#[derive(Debug, Clone)]
pub struct KeyRecord {
    /// The key.
    pub key: CompositePublicKey,
    /// Its thumbprint, the kid statements name it by.
    pub kid: Digest32,
    /// The roles.
    pub identity_type: Vec<String>,
    /// When the record was asserted, ms.
    pub asserted_at: u64,
    /// When the key stops, ms.
    pub valid_until: Option<u64>,
    /// `attestation_evidence.pq_custody`, where the record carries one.
    pub pq_custody: Option<PqCustody>,
    /// `attestation_evidence.hardware_class`, where the record carries one:
    /// the holder's claim, admitted only through the gate at seating.
    pub hardware_class: Option<String>,
    /// `attestation_evidence.chain`: X.509 DER, leaf first (CC 4.2.2.1);
    /// empty where the record carries none.
    pub chain: Vec<Vec<u8>>,
    /// The room-key members, where the record is a room key's (it carries
    /// `room`; CC 2.6.1.11, CC 3.1.3.2). The record is then the key's seat
    /// row.
    pub room_key: Option<RoomKeyMembers>,
}

/// What makes a key record a room key's (CC 2.6.1.11): the one room the key
/// is made for, the X-Wing key every wrap to it is made to, and the seat
/// commitment a binding opens ([`super::room::seat_commitment`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomKeyMembers {
    /// `room`: the room's derived id, a group reference.
    pub room: String,
    /// `kem_xwing_pubkey`: 1216 bytes, the ML-KEM-768 key then the X25519
    /// key.
    pub kem_xwing_pubkey: Vec<u8>,
    /// `seat_commitment`: the digest of `[-16, digest]`.
    pub seat_commitment: Digest32,
}

fn room_key_members(payload: &Value) -> Result<Option<RoomKeyMembers>, KeyRecordError> {
    let (room, kem, seat) = (
        payload.get_text("room"),
        payload.get_text("kem_xwing_pubkey"),
        payload.get_text("seat_commitment"),
    );
    let (Some(room), Some(kem), Some(seat)) = (room, kem, seat) else {
        return if room.is_none() && kem.is_none() && seat.is_none() {
            Ok(None)
        } else {
            Err(KeyRecordError::RoomKeyMembers)
        };
    };
    let room = room
        .as_text()
        .filter(|r| super::group::is_group_ref(r))
        .ok_or(KeyRecordError::RoomKeyMembers)?;
    let kem = kem
        .as_bytes()
        .filter(|k| k.len() == super::XWING_PUBLIC_KEY_LEN)
        .ok_or(KeyRecordError::RoomKeyMembers)?;
    let seat = match seat.as_array() {
        Some([alg, d]) if alg.as_i64() == Some(super::HASH_ALG_SHA256) => d
            .as_bytes()
            .and_then(|b| Digest32::try_from(b).ok())
            .ok_or(KeyRecordError::RoomKeyMembers)?,
        _ => return Err(KeyRecordError::RoomKeyMembers),
    };
    Ok(Some(RoomKeyMembers {
        room: room.to_owned(),
        kem_xwing_pubkey: kem.to_vec(),
        seat_commitment: seat,
    }))
}

/// Check a key record's payload against the end rule.
///
/// # Errors
/// The first [`KeyRecordError`].
pub fn check_key_record(payload: &Value) -> Result<KeyRecord, KeyRecordError> {
    let k = payload.get_text("key").ok_or(KeyRecordError::BadKey)?;
    let km = k.as_map().ok_or(KeyRecordError::BadKey)?;
    if km.len() != 3
        || k.get_int(1).and_then(Value::as_u64) != Some(7)
        || k.get_int(3).and_then(Value::as_i64) != Some(COSE_ALG)
    {
        return Err(KeyRecordError::BadKey);
    }
    let pub_bytes = k
        .get_int(-1)
        .and_then(Value::as_bytes)
        .ok_or(KeyRecordError::BadKey)?;
    let key = CompositePublicKey::from_bytes(pub_bytes).map_err(|_| KeyRecordError::BadKey)?;

    let roles = payload
        .get_text("identity_type")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .ok_or(KeyRecordError::BadIdentityType)?;
    let enc: Vec<Vec<u8>> = roles.iter().map(cde::encode).collect();
    if !enc.windows(2).all(|w| w[0] < w[1]) {
        return Err(KeyRecordError::BadIdentityType);
    }
    let identity_type = roles
        .iter()
        .map(|r| {
            r.as_text()
                .map(str::to_owned)
                .ok_or(KeyRecordError::BadIdentityType)
        })
        .collect::<Result<Vec<_>, _>>()?;

    let asserted_at = payload
        .get_text("asserted_at")
        .and_then(Value::as_u64)
        .ok_or(KeyRecordError::BadTime)?;
    let valid_until = match payload.get_text("valid_until") {
        None => None,
        Some(v) => Some(v.as_u64().ok_or(KeyRecordError::BadTime)?),
    };

    let has = |g: &[&str]| identity_type.iter().any(|r| g.contains(&r.as_str()));
    let (no_end, must_end) = (has(&NO_END), has(&MUST_END));
    if no_end && must_end {
        return Err(KeyRecordError::MixedRoles);
    }
    // A room key states no required end (CC 2.4.1.1, CC 3.1.3.2): a node's
    // or an agent's room key may omit `valid_until`. A person's still carries
    // none.
    let room_key = room_key_members(payload)?;
    match (no_end, must_end, valid_until) {
        (true, _, Some(_)) => return Err(KeyRecordError::OutOfWindow),
        (_, true, None) if room_key.is_none() => return Err(KeyRecordError::OutOfWindow),
        _ => {},
    }
    if let Some(u) = valid_until {
        let max = asserted_at.saturating_add(KEY_RECORD_MAX_SECS * 1000);
        // An end not later than the start is step 4's fault (CC 2.6.1.7,
        // CC 2.6.1.8), the one the statement reader names first;
        // `key_record_out_of_window` is for the rest of the rule.
        if u <= asserted_at {
            return Err(KeyRecordError::ValidUntilNotAfterAssertedAt);
        }
        if u > max {
            return Err(KeyRecordError::OutOfWindow);
        }
    }
    let mut hardware_class = None;
    let mut chain = Vec::new();
    let pq_custody = match payload.get_text("attestation_evidence") {
        None => None,
        Some(ev) => {
            ev.as_map().ok_or(KeyRecordError::BadPqCustody)?;
            if let Some(c) = ev.get_text("hardware_class") {
                let c = c.as_text().ok_or(KeyRecordError::BadAttestationEvidence)?;
                hardware_class = Some(c.to_owned());
            }
            if let Some(c) = ev.get_text("chain") {
                chain = c
                    .as_array()
                    .filter(|a| !a.is_empty())
                    .ok_or(KeyRecordError::BadAttestationEvidence)?
                    .iter()
                    .map(|d| {
                        d.as_bytes()
                            .map(<[u8]>::to_vec)
                            .ok_or(KeyRecordError::BadAttestationEvidence)
                    })
                    .collect::<Result<_, _>>()?;
            }
            match ev.get_text("pq_custody") {
                None => None,
                Some(v) => Some(match v.as_text() {
                    Some("same_element") => PqCustody::SameElement,
                    Some("removable_offline") => PqCustody::RemovableOffline,
                    Some("software_wrapped") => PqCustody::SoftwareWrapped,
                    _ => return Err(KeyRecordError::BadPqCustody),
                }),
            }
        },
    };
    Ok(KeyRecord {
        pq_custody,
        hardware_class,
        chain,
        kid: thumbprint(&key),
        key,
        identity_type,
        asserted_at,
        valid_until,
        room_key,
    })
}

/// A directory of key-record statements, answering by verifying them.
///
/// Every statement inserted is filed under the kid of the key its payload
/// records. Several statements over one record payload (a rotation record's
/// own statement by the new key and its predecessor's statement) are filed
/// together and all kept. [`KeyDirectory::lookup`] reads the key's own
/// statements, whichever arrived first, and the key is live where one of its
/// records covers the instant: each key's own holder signs its record (CC
/// 2.4.1.1), so
/// a record only other keys signed makes the key live nowhere, and the
/// lookup waits on the key's own voice ([`MissingKey::Voice`]).
/// [`KeyDirectory::key_of`] reads them all.
///
/// **Whose key it is** ([`KeyDirectory::key_of`]; CC 2.6.1.7, CC 2.4.1.1,
/// CC 3.1.3): `iss` names the signer's genesis key and stays when the key
/// rotates, so a key `K` other than the one `iss` names is the issuer's only
/// through a rotation chain held here:
///
/// 1. a statement by `K` itself (proof of possession) over a valid
///    `key:record` of `K`, whose `iss` is the issuer;
/// 2. whose payload names the predecessor's record by row-ref in
///    `refs.target`;
/// 3. a statement by the predecessor key `P` over the same row, of the same
///    `iss`, valid here (so `P` is in turn the issuer's: its genesis key, or
///    the next link down);
/// 4. the named record held, `P`'s own valid record, covering the rotation
///    record's `asserted_at` (the old key's signature "made at an instant
///    inside that record"; a record covers `[asserted_at, valid_until)`);
/// 5. no other held rotation of `P` to another key (two rotations of one
///    key, neither naming the other, hand on nothing).
///
/// A record of `K` signed only by another key never makes `K` that key's
/// issuer's. What is not held waits (CC 2.7, CC 2.6.1.9): the named record
/// ([`MissingKey::Record`]), or a voice of a held row
/// ([`MissingKey::Voice`]: the new key's own statement, the predecessor's
/// statement over the rotation, or the predecessor's own statement over the
/// named record), since a row gains voices without changing its row id. No
/// is fixed by bytes held: a record naming no predecessor, a named record of
/// another issuer or not covering the rotation's instant, a voice that fails,
/// or a rival.
#[derive(Debug, Default, Clone)]
pub struct KeyRecordDirectory {
    /// Every statement filed under the key it is about, as given.
    statements: BTreeMap<Digest32, Vec<Vec<u8>>>,
    /// Admitted `identity:occurrence` statements, by the occurrence key.
    occurrences: BTreeMap<Digest32, Vec<Vec<u8>>>,
    /// Owner-binding statements (`ownership:{relation}:{target_kind}:{version}`),
    /// by row id.
    owner_bindings: BTreeMap<Digest32, Vec<Vec<u8>>>,
    /// The row ids of the owner-bindings held, by the key their `sub` names.
    bindings_of: BTreeMap<Digest32, BTreeSet<Digest32>>,
    /// The row id of every row held that is no owner-binding: a key record,
    /// an occurrence, a revocation, and each row the caller holds elsewhere
    /// ([`Self::hold_row`]).
    held_rows: BTreeSet<Digest32>,
    /// The rows each held row has in its past by naming them
    /// ([`rows_in_past`]), by row id. A row's id covers its family and its
    /// payload, so what a row names is fixed by its id, whoever signed the
    /// statement that carried it.
    names: BTreeMap<Digest32, Vec<Digest32>>,
    /// The bundle in force's seats: issuer thumbprint to the seated key.
    seats: BTreeMap<Digest32, CompositePublicKey>,
    /// A bundle in force the caller knows of and does not hold.
    pending_bundle: Option<Digest32>,
    /// `key:revocation` statements, by the key their `sub` names.
    revocations: BTreeMap<Digest32, Vec<Vec<u8>>>,
    /// The rows a genesis bundle Valid under the reader's anchor names, which
    /// it places at `federation` though they state no `cohort_scope` (CC
    /// 2.6.1.11).
    genesis_placed: BTreeSet<Digest32>,
    /// The recovery commitments of bundles on the reader's anchored line
    /// whose count is met, by the committing holder's genesis thumbprint.
    /// Only ever added to: a reading that later drops a bundle from force
    /// does not lift the refusal (CC 2.6.1.7).
    recovery_commitments: BTreeMap<Digest32, BTreeSet<Digest32>>,
}

impl KeyRecordDirectory {
    /// An empty directory.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Hold a key-record statement under the kid of the key it records. The
    /// statement is judged when a lookup reaches it, not here.
    ///
    /// **What nobody signed refuses nothing.** A statement given to any
    /// `insert` of this directory may be a stranger's bytes, so no lookup
    /// draws a refusal from one the key it names did not sign: it reads as
    /// though that statement were not held, and waits where it would without
    /// it. Of a statement only the signed part is kept, its protected header,
    /// payload and signature: the unprotected header is never signed and no
    /// rule reads it (CC 2.6.1.1), so whoever relays a statement cannot spoil
    /// it there.
    ///
    /// Returns the kid it is filed under, or `None` if the bytes carry no
    /// payload `key` to file it under.
    pub fn insert(&mut self, statement: Vec<u8>) -> Option<Digest32> {
        let kid = record_kid(&statement)?;
        let statement = signed_part(&statement)?;
        self.note_held(&statement);
        let all = self.statements.entry(kid).or_default();
        if !all.contains(&statement) {
            all.push(statement);
        }
        Some(kid)
    }

    /// Hold an admitted `identity:occurrence` statement (CC 3.3.6), filed
    /// under the key its `occurrence_key_id` names: way (d) of the key check.
    /// Both voices of the row are inserted this way, the author's (a live
    /// roster key's, or on an agent's occurrence its owner's) and the bound
    /// key's own (proof of possession).
    ///
    /// Admission is the caller's: an occurrence lands under the two paths of
    /// CC 3.3.6.4, and the lone path turns on when this node first held the
    /// proposal, which no row carries. The directory checks the row itself
    /// when a lookup reaches it: its payload, both voices, the guard that a
    /// machine's key is never a person's, and its span over the statement's
    /// instant. An eviction is no input here: it ends authority, not
    /// authorship, and authority is the caller's to read (CC 2.6.1.8 step 8,
    /// rc24 f4b36c48).
    ///
    /// Which way a row is read turns on the row itself (CC 3.3.6, CC 2.6.1.7,
    /// rc25 5d946ed1):
    ///
    /// - `device_class` `agent`, `author` the `identity_key_id`: a key of the
    ///   agent authors it, and it adds no key. It is kept, links nothing and
    ///   refutes nothing, so a statement of the key it names waits.
    /// - `device_class` `agent`, `author` another identity: the agent's
    ///   owner adds the key. It binds where the identity is an agent's by its
    ///   own word (a record of its own that states `agent`, or its cosign of
    ///   a binding of the `agent` leaf), and the reader holds the
    ///   owner-binding the row cites under `refs.also.cites`
    ///   ([`Self::insert_owner_binding`]): that binding's `sub` the
    ///   occurrence's `identity_key_id`, its `author` the occurrence's
    ///   `author`, its dimension either leaf of a machine's binding
    ///   (`ownership:responsible_party:node:v1` or `…:agent:v1`), held with
    ///   the owner's voice and the cosign of the agent's own key; and the
    ///   occurrence carries its author's voice and the added key's own. The
    ///   row may cite other rows beside the binding. What is not held is
    ///   waited on by name ([`MissingKey::Row`] for a cited row,
    ///   [`MissingKey::Voice`], [`MissingKey::Kid`]). Whether the binding is
    ///   in force in a statement's past is the caller's to read.
    /// - any other class, or none: a row of the identity's own roster, its
    ///   `author` the `identity_key_id`, with the identity's voice.
    ///
    /// Returns the kid it is filed under, or `None` if `occurrence_key_id`
    /// names no key.
    pub fn insert_occurrence(&mut self, statement: Vec<u8>) -> Option<Digest32> {
        let p = payload_of(&statement)?;
        let kid = identity_ref_thumbprint(p.get_text("occurrence_key_id")?.as_text()?)?;
        let statement = signed_part(&statement)?;
        self.note_held(&statement);
        let all = self.occurrences.entry(kid).or_default();
        if !all.contains(&statement) {
            all.push(statement);
        }
        Some(kid)
    }

    /// Hold an owner-binding statement (CC 3.2; family
    /// `ownership:{relation}:{target_kind}:{version}`), filed under the key
    /// its CWT `sub` names. Both voices of a binding are inserted this way:
    /// the owner's, and the cosign of the key owned (the role `bound_node`,
    /// that key signing as itself).
    ///
    /// The directory reads a binding for two things, each when a lookup
    /// reaches it and never here:
    ///
    /// - the owner-binding an agent's occurrence cites
    ///   ([`Self::insert_occurrence`]);
    /// - a key's kind: a binding of either machine leaf
    ///   (`ownership:responsible_party:node:v1` or `…:agent:v1`), cosigned by
    ///   the key it owns, types that key a machine's, live or ended (CC
    ///   2.4.1.1, CC 3.2). Only the key's own cosign does: a binding another
    ///   party signed over a key types nobody.
    ///
    /// Which binding of a key is live, and whether one stands against an end,
    /// are the caller's.
    ///
    /// Returns the kid it is filed under, or `None` if the bytes are not a
    /// statement of the ownership family whose `sub` names a key.
    pub fn insert_owner_binding(&mut self, statement: Vec<u8>) -> Option<Digest32> {
        let (family, sub) = family_and_sub(&statement)?;
        if family != OWNERSHIP_FAMILY {
            return None;
        }
        let kid = identity_ref_thumbprint(&sub)?;
        let row = peek(&statement)?.row_id;
        let statement = signed_part(&statement)?;
        self.note_names(row, &statement);
        self.bindings_of.entry(kid).or_default().insert(row);
        let all = self.owner_bindings.entry(row).or_default();
        if !all.contains(&statement) {
            all.push(statement);
        }
        Some(kid)
    }

    /// Note a row the caller holds that is no other input of this directory:
    /// an eviction, a build manifest's provenance row, any row another row
    /// may cite. Its row id is kept, and the ids of the rows it names (a
    /// key's kind is read in the past of the row that gives the key its
    /// place). An owner's add of a key to an agent
    /// cites the agent's owner-binding among other rows
    /// ([`Self::insert_occurrence`]), and a cited row the directory does not
    /// know is waited on, since it may be the binding; one noted here is
    /// held and is no binding. A statement of the ownership family is filed
    /// as [`Self::insert_owner_binding`] files it. Key records, occurrences
    /// and revocations given to this directory are known already.
    ///
    /// Returns the row id, or `None` if the bytes are no row statement.
    pub fn hold_row(&mut self, statement: &[u8]) -> Option<Digest32> {
        let row = peek(statement)?.row_id;
        if family_and_sub(statement).is_some_and(|(f, _)| f == OWNERSHIP_FAMILY) {
            self.insert_owner_binding(statement.to_vec());
        } else {
            self.held_rows.insert(row);
            self.note_names(row, statement);
        }
        Some(row)
    }

    fn note_held(&mut self, statement: &[u8]) {
        if let Some(pk) = peek(statement) {
            self.held_rows.insert(pk.row_id);
            self.note_names(pk.row_id, statement);
        }
    }

    /// Keep the ids of the rows the row `row` has in its past by naming them.
    fn note_names(&mut self, row: Digest32, statement: &[u8]) {
        if self.names.contains_key(&row) {
            return;
        }
        let named = family_and_sub(statement)
            .zip(payload_of(statement))
            .map(|((family, _), p)| rows_in_past(&family, &p))
            .unwrap_or_default();
        self.names.insert(row, named);
    }

    /// The row `row` and its past as far as it is held: the rows it names,
    /// and those they name (CC 2.7.3). The second set is the rows named there
    /// that are not held, where the walk ends. So less of the past may be
    /// read than there is, which errs to a person's place, and never more.
    fn past(&self, row: &Digest32) -> (BTreeSet<Digest32>, BTreeSet<Digest32>) {
        let (mut reached, mut unheld) = (BTreeSet::new(), BTreeSet::new());
        let mut next = vec![*row];
        while let Some(r) = next.pop() {
            match self.names.get(&r) {
                Some(named) => {
                    if reached.insert(r) {
                        next.extend(named.iter().filter(|n| !reached.contains(*n)));
                    }
                },
                None => {
                    unheld.insert(r);
                },
            }
        }
        (reached, unheld)
    }

    /// Hold a `key:revocation:v1` statement (CC 2.4.1.1), filed under the key
    /// its `sub` names. Only the key's own revocation ends its liveness: one
    /// signed by the key it names. An owner's or a roster's revocation is
    /// held and ends nothing here (its standing is the reader's to judge).
    /// A revocation may arrive before the record of its key; it takes effect
    /// once that key is held. It is judged when a lookup reaches it.
    ///
    /// This is a read-time reading (CC 2.4.1.1: "a pure read-time function"),
    /// not an admission rule: a statement at or after the bound reads
    /// `kid_not_of_iss` / `statement_after_revocation` only under a directory
    /// that holds the revocation. A store that admits rows by arrival and
    /// leaves the revocation's effect to a later reading (CIRISKernel's key
    /// view) holds revocations elsewhere and does not call this; the shape of
    /// a `key:revocation` statement is checked by `verify_row_statement` on
    /// the revocation itself either way.
    ///
    /// Returns the kid it is filed under, or `None` if the bytes are not a
    /// `key:revocation` statement whose `sub` names a key.
    pub fn insert_revocation(&mut self, statement: Vec<u8>) -> Option<Digest32> {
        let (family, sub) = family_and_sub(&statement)?;
        if family != KEY_REVOCATION_FAMILY {
            return None;
        }
        let kid = identity_ref_thumbprint(&sub)?;
        let statement = signed_part(&statement)?;
        self.note_held(&statement);
        let all = self.revocations.entry(kid).or_default();
        if !all.contains(&statement) {
            all.push(statement);
        }
        Some(kid)
    }

    /// The effective `revoked_after` of `kid` under its key `key`: the least
    /// over its own revocations that verify (an absent member is revoke-all,
    /// read as 0, before every instant). `None`: it has not revoked itself.
    fn revocation_bound(&self, kid: &Digest32, key: &CompositePublicKey) -> Option<u64> {
        let own = Possession(*kid, key);
        self.revocations
            .get(kid)?
            .iter()
            .filter_map(|st| match verify_row_statement(st, &own) {
                Verdict::Valid(r)
                    if r.family == KEY_REVOCATION_FAMILY
                        && ct_eq(&r.kid, kid)
                        && identity_ref_thumbprint(&r.sub).is_some_and(|s| ct_eq(&s, kid)) =>
                {
                    Some(
                        r.payload
                            .get_text("revoked_after")
                            .and_then(Value::as_u64)
                            .unwrap_or(0),
                    )
                },
                _ => None,
            })
            .min()
    }

    /// Hold a recovery commitment a bundle on the reader's anchored line,
    /// its count met, carries for `holder` (an identity reference): an entry
    /// of a Valid placement's `charter.recovery_commitments`. A key whose
    /// held record is filed under that holder's identity (its statement's
    /// `iss`) and whose commitment (`recovery::recovery_commitment` over the
    /// one key) is held here is a recovery key, and a row statement it signs
    /// is refused, `recovery_key_is_not_a_signer`, whatever `iss` it states
    /// (CC 2.6.1.7, rc24 4d8e7e11). Commitments are only added, never
    /// dropped. Returns `false` where `holder` is no identity reference.
    pub fn hold_recovery_commitment(&mut self, holder: &str, commitment: Digest32) -> bool {
        let Some(h) = identity_ref_thumbprint(holder) else {
            return false;
        };
        self.recovery_commitments
            .entry(h)
            .or_default()
            .insert(commitment);
        true
    }

    /// The committing holders that make `kid` a recovery key
    /// ([`Self::hold_recovery_commitment`]); empty where it is none.
    fn recovery_holders(&self, kid: &Digest32) -> Vec<Digest32> {
        if self.recovery_commitments.is_empty() {
            return Vec::new();
        }
        let mut out: Vec<Digest32> = self
            .statements
            .get(kid)
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .filter_map(|s| {
                let h = peek(s)?.iss?;
                let key = record_key(s)?;
                let c = super::recovery::recovery_commitment(core::slice::from_ref(&key));
                (ct_eq(&thumbprint(&key), kid)
                    && self
                        .recovery_commitments
                        .get(&h)
                        .is_some_and(|cs| cs.iter().any(|x| ct_eq(x, &c))))
                .then_some(h)
            })
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Hold the seats of the bundle in force of an accord lineage, as
    /// `(issuer's genesis thumbprint, seated key)`: way (c) of the key check
    /// (CC 2.6.1.7, CC 2.6.1.11). A recovery or a rotation by bundle seats a
    /// key with no rotation record. Replaces any earlier bundle's seats, so a
    /// seat ends at the first later bundle in force that does not seat it,
    /// and clears a pending bundle.
    pub fn hold_bundle_in_force(
        &mut self,
        seats: impl IntoIterator<Item = (Digest32, CompositePublicKey)>,
    ) {
        self.seats = seats.into_iter().collect();
        self.pending_bundle = None;
    }

    /// The rows that genesis bundles Valid under the reader's anchor name
    /// (CC 2.6.1.11): each is read at `federation` though it states no
    /// `cohort_scope`. A key record or seat binding that states none and is
    /// not among them waits ([`MissingKey::Placement`]). Only a lineage's
    /// first bundle may name an unplaced row, so the caller passes the rows
    /// of each Valid first bundle (`genesis::GenesisPlacement::placing_rows`).
    /// A bundle merely held places nothing: pass only Valid placements.
    pub fn hold_genesis_placed_rows(&mut self, rows: impl IntoIterator<Item = Digest32>) {
        self.genesis_placed.extend(rows);
    }

    /// The caller knows the bundle in force `bundle` and does not hold it:
    /// a key no other way proves waits on it ([`MissingKey::Bundle`]).
    pub fn await_bundle_in_force(&mut self, bundle: Digest32) {
        self.pending_bundle = Some(bundle);
    }

    /// Ways (b), (c) and (d) for a statement asserted at `at`.
    fn key_of_full(&self, kid: &Digest32, iss: &Digest32, at: u64, depth: usize) -> KeyOf {
        if depth > MAX_RECORD_DEPTH {
            return KeyOf::No;
        }
        match best([
            self.chain(kid, iss, depth),
            self.seat(kid, iss),
            self.occurrence(kid, iss, at, depth),
        ]) {
            KeyOf::No => match self.disproved(kid, iss, at, depth) {
                Disproof::None => KeyOf::Waiting(vec![MissingKey::Proof {
                    kid: *kid,
                    iss: *iss,
                }]),
                Disproof::MachineKeyOfPerson => KeyOf::MachineKeyOfPerson,
                Disproof::FailedLink => KeyOf::No,
            },
            other => other,
        }
    }

    /// Whether what is held disproves that `kid` is a key of `iss`, where no
    /// way proves it (CC 2.6.1.7, rc24 e47784eb; CC 2.6.1.8 step 8). It does
    /// where
    ///
    /// - a held occurrence of `iss`, a person, binds `kid` in a machine's
    ///   place ([`Disproof::MachineKeyOfPerson`]): a `node` or `agent` key is
    ///   never bound under one. The row is `kid`'s own word that it is a
    ///   machine's, or has that word in its past ([`Self::machine_at`]);
    /// - a held row that would link the two fails on what is held
    ///   ([`Disproof::FailedLink`]): a record of `kid` under `iss` that names
    ///   another key's record and is no valid rotation, or an occurrence of
    ///   `iss` that names `kid` and breaks its own rule.
    ///
    /// **A row refutes only what `kid` itself signed.** A row that names a
    /// key costs its author nothing, so one that `kid` did not sign refutes
    /// nothing about `kid`, whoever authored it and whatever it says: else
    /// any party could turn the waiting statements of another's key into
    /// refused ones by handing a reader a row that names it. The signature
    /// is checked under the key's own bytes ([`Self::own_word`]).
    ///
    /// An occurrence `kid` signed breaks its own rule where its payload is
    /// off the family's rule; where it is a row of the identity's own roster
    /// and another identity authors it; where `kid`'s own voice over it is
    /// refused; or, on an owner's add of a key to an agent, where the row
    /// cites no row, where every row it cites is held and none is that
    /// owner's binding of that agent, or where all the row names is held and
    /// the identity's own word says `node` and not `agent`.
    ///
    /// Nothing else does, and the statement waits on the occurrence or
    /// rotation that links them ("while neither is held the statement
    /// waits"). A record of `kid` under its own or another identity is no
    /// evidence: every device's key has one, and it may arrive before the
    /// occurrence. Nor is a record under `iss` that names no predecessor, an
    /// occurrence of another identity, one of `iss` whose span does not cover
    /// the instant, an eviction (it ends authority, not authorship), or an
    /// occurrence of class `agent` that a key of the agent authors (it adds
    /// no key and refutes nothing, CC 3.3.6).
    ///
    /// Neither is final: a row that links the key, held later, proves it and
    /// the statement reads Valid. A machine's word of `kid` that no held row
    /// of `iss` has in its past disproves nothing, whenever it was signed:
    /// the row that binds `kid` under `iss` may still arrive, and it is that
    /// row that gives the key its place.
    ///
    /// Known difference: a seat ends at the first later bundle in force that
    /// does not seat its key, and CC answers Invalid where the reader holds
    /// the earlier bundle that seated it. This directory is given only the
    /// seats in force, so it waits there. Neither answer gives authority.
    fn disproved(&self, kid: &Digest32, iss: &Digest32, at: u64, depth: usize) -> Disproof {
        let Some(key) = self.key_bytes(kid) else {
            return Disproof::None;
        };
        let records = self.statements.get(kid).map_or(&[][..], Vec::as_slice);
        let failed_rotation = records.iter().any(|s| {
            peek(s).is_some_and(|pk| pk.iss.is_some_and(|i| ct_eq(&i, iss)))
                && payload_of(s).is_some_and(|p| target_in(&p).is_some())
                && signed_by(s, kid, &key)
        });
        let occurrences = self.occurrences.get(kid).map_or(&[][..], Vec::as_slice);
        let mut failed_occurrence = false;
        for s in occurrences {
            let names_iss = payload_of(s).is_some_and(|p| {
                p.get_text("identity_key_id")
                    .and_then(Value::as_text)
                    .and_then(identity_ref_thumbprint)
                    .is_some_and(|i| ct_eq(&i, iss))
            });
            let Some(pk) = peek(s).filter(|_| names_iss) else {
                continue;
            };
            match self.occurrence_row(kid, iss, &pk.row_id, occurrences, at, depth) {
                Link::Mixed => return Disproof::MachineKeyOfPerson,
                Link::Fails => failed_occurrence = true,
                _ => {},
            }
        }
        if failed_rotation || failed_occurrence {
            Disproof::FailedLink
        } else {
            Disproof::None
        }
    }

    /// Whether `kid` itself signed one of these voices: a statement whose
    /// `kid` it is, its signature verifying under the key's own bytes. It
    /// says only that the key put its name to the row, whatever else the
    /// statement is.
    fn own_word(&self, kid: &Digest32, voices: &[&Vec<u8>]) -> bool {
        self.key_bytes(kid)
            .is_some_and(|key| voices.iter().any(|s| signed_by(s, kid, &key)))
    }

    /// Way (c): the bundle in force seats `kid` for `iss`.
    fn seat(&self, kid: &Digest32, iss: &Digest32) -> KeyOf {
        if self
            .seats
            .get(iss)
            .is_some_and(|k| ct_eq(&thumbprint(k), kid))
        {
            return KeyOf::Yes;
        }
        self.pending_bundle
            .map_or(KeyOf::No, |b| KeyOf::Waiting(vec![MissingKey::Bundle(b)]))
    }

    /// The records of `kid` that `kid` itself signed and that verify: the
    /// only records the guard reads. A statement filed under `kid` and signed
    /// by another key never speaks for `kid`'s roles (insertion defers
    /// checking).
    fn own_records(&self, kid: &Digest32, depth: usize) -> Vec<KeyRecord> {
        self.own_record_rows(kid, depth)
            .into_iter()
            .map(|(_, r)| r)
            .collect()
    }

    /// [`Self::own_records`] with each record's verified row.
    fn own_record_rows(&self, kid: &Digest32, depth: usize) -> Vec<(VerifiedRow, KeyRecord)> {
        self.statements
            .get(kid)
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .filter(|s| peek(s).is_some_and(|pk| ct_eq(&pk.kid, kid)))
            .filter_map(|s| valid_record(s, &self.scoped(kid, s, depth), kid))
            .collect()
    }

    /// The key whose thumbprint is `kid`, where a seat or a held record of it
    /// carries its bytes. The bytes hash to `kid`, so they are that key's
    /// whoever signed the record.
    fn key_bytes(&self, kid: &Digest32) -> Option<CompositePublicKey> {
        if let Some(k) = self.seats.values().find(|k| ct_eq(&thumbprint(k), kid)) {
            return Some(k.clone());
        }
        self.statements.get(kid)?.iter().find_map(|s| record_key(s))
    }

    /// The machine kinds `kid`'s own word gives it beside its records (CC
    /// 2.4.1.1, CC 3.2, CC 3.3.6 at rc25 5d946ed1), each with the row that
    /// states it and from a statement `kid` signed as itself that verifies:
    ///
    /// - its cosign of an owner-binding whose `sub` it is, of either machine
    ///   leaf ([`MACHINE_BINDING_LEAVES`]): the kind that leaf names, the
    ///   binding live or ended (a guardian's binding of a ward is neither
    ///   leaf and types nobody);
    /// - its statement over an `identity:occurrence` of class `agent` that
    ///   names it as `occurrence_key_id`: `agent`, whoever authored the row
    ///   and whether or not the row binds it. A row that states no class, or
    ///   another, types nobody, and no row types its author or its identity.
    ///
    /// That is the key's kind and not its membership: whose key it is stays
    /// with step 8. As a record does, such a statement types its key in the
    /// places whose row has it in its past ([`Self::machine_at`]), whatever
    /// became of the key since. Empty where no such statement is held, or no
    /// held record or seat carries the key to check it under.
    fn stated_words(&self, kid: &Digest32, depth: usize) -> Vec<(Digest32, &'static str)> {
        let as_itself = |s: &&Vec<u8>| {
            peek(s).is_some_and(|pk| ct_eq(&pk.kid, kid) && pk.iss.is_some_and(|i| ct_eq(&i, kid)))
        };
        // Read from the bytes first, so only a statement that could type the
        // key is verified.
        let bindings: Vec<(&Vec<u8>, &'static str)> = self
            .bindings_of
            .get(kid)
            .into_iter()
            .flatten()
            .filter_map(|row| self.owner_bindings.get(row))
            .flatten()
            .filter(as_itself)
            .filter_map(|s| Some((s, binding_kind(&payload_of(s)?)?)))
            .collect();
        let occurrences: Vec<&Vec<u8>> = self
            .occurrences
            .get(kid)
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .filter(as_itself)
            .filter(|s| payload_of(s).is_some_and(|p| adds_agent_key(&p, kid)))
            .collect();
        if bindings.is_empty() && occurrences.is_empty() {
            return Vec::new();
        }
        let Some(key) = self.key_bytes(kid) else {
            return Vec::new();
        };
        let own = Scoped {
            dir: self,
            depth: depth + 1,
            own: *kid,
            own_key: Some(key),
        };
        let mut words: Vec<(Digest32, &'static str)> = Vec::new();
        for (s, kind) in bindings {
            if let Verdict::Valid(r) = verify_row_statement(s, &own) {
                if r.family == OWNERSHIP_FAMILY && r.row_type == BINDING_ROW_TYPE {
                    words.push((r.row_id, kind));
                }
            }
        }
        for s in occurrences {
            if let Verdict::Valid(r) = verify_row_statement(s, &own) {
                if r.family == OCCURRENCE_FAMILY && !is_composer(&r.row_type) {
                    words.push((r.row_id, AGENT_CLASS));
                }
            }
        }
        words.sort_unstable();
        words.dedup();
        words
    }

    /// Every held row that is `kid`'s own word that it is a machine's: its
    /// verified records that state `node` or `agent`, and
    /// [`Self::stated_words`].
    fn machine_words(&self, kid: &Digest32, depth: usize) -> BTreeSet<Digest32> {
        let rows = self.own_record_rows(kid, depth);
        let records = rows.iter().map(|(row, r)| (row.row_id, r));
        words_of(records, &self.stated_words(kid, depth))
    }

    /// Whether the row `row` stands on one of `words`: it is one, or has one
    /// in its past as far as that is held.
    fn stands_on(&self, row: &Digest32, words: &BTreeSet<Digest32>) -> bool {
        !words.is_empty() && !self.past(row).0.is_disjoint(words)
    }

    /// The roles of `kid` at `at`: the union of its own verified records
    /// covering the instant (`[asserted_at, valid_until)`) and the kinds its
    /// own word gives it ([`Self::stated_words`]); `None` when it has none.
    /// A record that states `user` or `accord_holder` gives no role where the
    /// key's own word that it is a machine's is in that record's past.
    fn types_at(&self, kid: &Digest32, at: u64, depth: usize) -> Option<Vec<String>> {
        let rows = self.own_record_rows(kid, depth);
        let stated = self.stated_words(kid, depth);
        let words = words_of(rows.iter().map(|(row, r)| (row.row_id, r)), &stated);
        let mut types: Vec<String> = rows
            .into_iter()
            .filter(|(_, r)| r.asserted_at <= at && r.valid_until.is_none_or(|v| at < v))
            .filter(|(row, r)| !(person_typed(r) && self.stands_on(&row.row_id, &words)))
            .flat_map(|(_, r)| r.identity_type)
            .chain(stated.into_iter().map(|(_, k)| String::from(k)))
            .collect();
        types.sort();
        types.dedup();
        (!types.is_empty()).then_some(types)
    }

    /// The records of `iss` that begin a self, whatever their past holds (CC
    /// 2.4.1.1): typed `user` (or `accord_holder`), carrying no `room`, its
    /// `author` its `sub`. `key-record-members` names no `author`, and only
    /// the key's own statements are read here, so a record with no `author`
    /// is read as the key's own; one whose `author` names another identity
    /// is not.
    fn founding(rows: &[(VerifiedRow, KeyRecord)]) -> impl Iterator<Item = &Digest32> {
        rows.iter()
            .filter(|(row, r)| {
                r.room_key.is_none()
                    && row.author.as_deref().is_none_or(|a| a == row.sub)
                    && person_typed(r)
            })
            .map(|(row, _)| &row.row_id)
    }

    /// Whether the identity whose genesis key is `iss` is a person's for a
    /// row that gives a key a place under it. It is where one of the key's
    /// own verified records begins a self ([`Self::founding`]) with no word of
    /// the key that it is a machine's in that record's own past. A word the
    /// key signs beside or after its founding record never types what the key
    /// founded.
    ///
    /// One name may carry a person's list and an agent's keys at once, and
    /// the row itself says which it adds to (CC 2.6.1.7). `agents_add` is an
    /// owner's add to an agent: it stands on the identity's word that it is a
    /// machine's, by the binding it cites, so the identity is no person's
    /// there. Any other row is the list's own (`None`), and a word of the
    /// identity in its past changes nothing.
    ///
    /// It waits where no record of the key is held, and where a row it turns
    /// on may still prove to stand on such a word ([`Self::open_words`]): an
    /// add is never refused for what is not held.
    fn person_at(&self, iss: &Digest32, agents_add: Option<&Digest32>, depth: usize) -> Person {
        let rows = self.own_record_rows(iss, depth);
        if rows.is_empty() {
            return Person::Waiting(vec![MissingKey::Kid(*iss)]);
        }
        let words = words_of(
            rows.iter().map(|(row, r)| (row.row_id, r)),
            &self.stated_words(iss, depth),
        );
        let begins: Vec<&Digest32> = Self::founding(&rows)
            .filter(|row| !self.stands_on(row, &words))
            .collect();
        if begins.is_empty() || agents_add.is_some_and(|add| self.stands_on(add, &words)) {
            return Person::No;
        }
        let mut open = agents_add.map_or_else(Vec::new, |add| self.open_words(iss, add, &words));
        let of_records: Vec<Vec<MissingKey>> = begins
            .iter()
            .map(|row| self.open_words(iss, row, &words))
            .collect();
        if of_records.iter().all(|o| !o.is_empty()) {
            open.extend(of_records.into_iter().flatten());
        }
        if open.is_empty() {
            Person::Yes
        } else {
            Person::Waiting(open)
        }
    }

    /// What could still show that `row` stands on `kid`'s own word that it is
    /// a machine's, of which `words` are held: a row in its past that is not
    /// held, or a held row there that would be such a word with `kid`'s own
    /// voice over it.
    fn open_words(
        &self,
        kid: &Digest32,
        row: &Digest32,
        words: &BTreeSet<Digest32>,
    ) -> Vec<MissingKey> {
        let (reached, unheld) = self.past(row);
        let rows_of = |all: Option<&Vec<Vec<u8>>>, is_word: &dyn Fn(&Value) -> bool| {
            all.into_iter()
                .flatten()
                .filter(|s| payload_of(s).is_some_and(|p| is_word(&p)))
                .filter_map(|s| peek(s))
                .map(|pk| pk.row_id)
                .collect::<Vec<_>>()
        };
        let mut would_be: BTreeSet<Digest32> = BTreeSet::new();
        would_be.extend(rows_of(self.statements.get(kid), &|p| {
            check_key_record(p).is_ok_and(|r| machine_typed(&r))
        }));
        would_be.extend(rows_of(self.occurrences.get(kid), &|p| {
            adds_agent_key(p, kid)
        }));
        for b in self.bindings_of.get(kid).into_iter().flatten() {
            would_be.extend(rows_of(self.owner_bindings.get(b), &|p| {
                binding_kind(p).is_some()
            }));
        }
        let unvoiced = would_be
            .into_iter()
            .filter(|r| reached.contains(r) && !words.contains(r))
            .map(|row| MissingKey::Voice { kid: *kid, row });
        unheld
            .into_iter()
            .map(MissingKey::Row)
            .chain(unvoiced)
            .collect()
    }

    /// Whether the row `place` gives `kid` a machine's place: it is the key's
    /// own word that it is a `node`'s or an `agent`'s ([`Self::machine_words`])
    /// or has that word in its past. A word held that the row does not stand
    /// on changes nothing there, whenever it was signed and whatever instant
    /// it states.
    fn machine_at(&self, kid: &Digest32, place: &Digest32, depth: usize) -> bool {
        self.stands_on(place, &self.machine_words(kid, depth))
    }

    /// Which machine kinds `kid`'s own word states, as `(node, agent)`: from
    /// its own verified records, whatever instant they cover, and from
    /// [`Self::stated_words`]. A record that states both (one key for a node
    /// and its agent) gives both.
    fn machine_word(&self, kid: &Digest32, depth: usize) -> (bool, bool) {
        let records = self.own_records(kid, depth);
        let stated = self.stated_words(kid, depth);
        let says = |kind: &str| {
            stated.iter().any(|(_, k)| *k == kind)
                || records
                    .iter()
                    .any(|r| r.identity_type.iter().any(|t| t == kind))
        };
        (says("node"), says(AGENT_CLASS))
    }

    /// Way (d): an admitted `identity:occurrence` of `iss` binds `kid` at `at`.
    fn occurrence(&self, kid: &Digest32, iss: &Digest32, at: u64, depth: usize) -> KeyOf {
        let Some(all) = self.occurrences.get(kid) else {
            return KeyOf::No;
        };
        let rows: BTreeSet<Digest32> = all
            .iter()
            .filter_map(|s| peek(s))
            .map(|pk| pk.row_id)
            .collect();
        let mut waiting = None;
        for row_id in &rows {
            match self.occurrence_row(kid, iss, row_id, all, at, depth) {
                Link::Yes => return KeyOf::Yes,
                Link::Waiting(m) => {
                    waiting.get_or_insert(m);
                },
                Link::Fails | Link::Mixed | Link::Nothing => {},
            }
        }
        waiting.map_or(KeyOf::No, KeyOf::Waiting)
    }

    /// One held occurrence row, read for `kid` under `iss` at `at` (CC 3.3.6,
    /// CC 2.6.1.7). Which arm reads it turns on the row itself. A row that
    /// fails on what is held refutes ([`Link::Fails`], [`Link::Mixed`]) only
    /// where `kid` itself signed it ([`Self::own_word`]); else it is [`Link::Nothing`].
    fn occurrence_row(
        &self,
        kid: &Digest32,
        iss: &Digest32,
        row_id: &Digest32,
        all: &[Vec<u8>],
        at: u64,
        depth: usize,
    ) -> Link {
        let voices: Vec<&Vec<u8>> = all
            .iter()
            .filter(|s| peek(s).is_some_and(|pk| ct_eq(&pk.row_id, row_id)))
            .collect();
        match self.read_occurrence(kid, iss, row_id, &voices, at, depth) {
            Link::Fails | Link::Mixed if !self.own_word(kid, &voices) => Link::Nothing,
            link => link,
        }
    }

    /// [`Self::occurrence_row`] before the test of who signed the row.
    fn read_occurrence(
        &self,
        kid: &Digest32,
        iss: &Digest32,
        row_id: &Digest32,
        voices: &[&Vec<u8>],
        at: u64,
        depth: usize,
    ) -> Link {
        let Some(p) = voices.first().and_then(|s| payload_of(s)) else {
            return Link::Nothing;
        };
        let text = |m: &str| p.get_text(m).and_then(Value::as_text);
        let thumb = |m: &str| text(m).and_then(identity_ref_thumbprint);
        // Of this identity, binding this key (CC 3.3.6). An occurrence of
        // another identity refutes nothing.
        if !thumb("identity_key_id").is_some_and(|i| ct_eq(&i, iss))
            || !thumb("occurrence_key_id").is_some_and(|k| ct_eq(&k, kid))
        {
            return Link::Nothing;
        }
        let adds_to_agent = text("device_class") == Some(AGENT_CLASS);
        let by_identity = text("author") == text("identity_key_id");
        // The family's payload rule, the one the genesis reader applies.
        let off_its_rule = super::check_identity_occurrence(&p).is_err();
        // A key of the agent authors an add of class `agent`: it adds no
        // key, since a stolen key would then add a second (CC 3.3.6, rc25
        // 5d946ed1). The row is kept, links nothing and refutes nothing. One
        // a person authors binds a machine's key under a person.
        if adds_to_agent && by_identity {
            let mixed = !off_its_rule
                && self.machine_at(kid, row_id, depth)
                && matches!(self.person_at(iss, None, depth), Person::Yes);
            return if mixed { Link::Mixed } else { Link::Nothing };
        }
        if off_its_rule {
            return Link::Fails;
        }
        // An add of class `agent` is its owner's row, under neither path of
        // CC 3.3.6.4. Every other row, one that states no class among them,
        // is a row of the identity's own roster and the identity authors it.
        let owner = if adds_to_agent {
            let Some(owner) = thumb("author") else {
                return Link::Fails;
            };
            Some(owner)
        } else if by_identity {
            None
        } else {
            return Link::Fails;
        };
        // A machine's key is never bound under a person (CC 2.6.1.7). This
        // row gives the key its place, so the key's kind is read here and in
        // this row's own past: a word the key signed that the row does not
        // stand on changes nothing.
        if owner.is_some() || self.machine_at(kid, row_id, depth) {
            let agents_add = owner.is_some().then_some(row_id);
            match self.person_at(iss, agents_add, depth) {
                Person::Yes => return Link::Mixed,
                Person::No => {},
                Person::Waiting(missing) => return Link::Waiting(missing),
            }
        }
        // It covers the statement's instant, [asserted_at, valid_until).
        let Some(from) = p.get_text("asserted_at").and_then(Value::as_u64) else {
            return Link::Fails;
        };
        // A span that begins after the instant is no disproof (CC 2.6.1.7
        // step 8, CIRISConstitution 2026-12-01): it says the key is this
        // identity's from `from` and nothing about `at`, so the statement
        // waits on an occurrence covering it.
        if at < from {
            return Link::Waiting(vec![MissingKey::Proof {
                kid: *kid,
                iss: *iss,
            }]);
        }
        if p.get_text("valid_until")
            .and_then(Value::as_u64)
            .is_some_and(|u| at >= u)
        {
            return Link::Waiting(vec![MissingKey::CoveringRecord {
                kid: *kid,
                at_ms: at,
            }]);
        }
        let Some(owner) = owner else {
            // The identity's own roster: the bound key's voice, then the
            // identity's.
            if let Err(l) = self.possession(kid, row_id, voices, at, depth) {
                return l;
            }
            return match self.voice_as(iss, kid, row_id, voices, depth) {
                Ok(()) => Link::Yes,
                Err(missing) => Link::Waiting(missing),
            };
        };
        // The owner's add: the added key's voice, the owner's voice, and the
        // owner-binding the row cites, held with both of its voices (CC
        // 2.6.1.7, CC 3.2). Everything not held is named together.
        let mut missing: Vec<MissingKey> = Vec::new();
        match self.possession(kid, row_id, voices, at, depth) {
            Ok(()) => {},
            Err(Link::Waiting(m)) => missing.extend(m),
            Err(l) => return l,
        }
        if let Err(m) = self.voice_as(&owner, kid, row_id, voices, depth) {
            missing.extend(m);
        }
        match self.cited_binding(&p, iss, &owner, depth) {
            Ok(()) => {},
            Err(Link::Waiting(m)) => missing.extend(m),
            Err(l) => return l,
        }
        // `agent` stands only under an agent's own identity (CC 2.6.1.4, CC
        // 3.3.6): the identity is an agent's by its own word, a record of
        // its own that states `agent` or its cosign of a binding of the
        // `agent` leaf. While something the row names is not held, that word
        // may still come with it (the cosign of the binding it cites), so
        // the add waits. With all of it held, a word that says `node` and not
        // `agent` fails the add, which lifts if the identity later states
        // `agent`; a word that says neither waits on one that does.
        let (node, agent) = self.machine_word(iss, depth);
        if !agent && missing.is_empty() {
            return if node {
                Link::Fails
            } else {
                Link::Waiting(vec![MissingKey::Proof {
                    kid: *kid,
                    iss: *iss,
                }])
            };
        }
        if missing.is_empty() {
            Link::Yes
        } else {
            let mut named = Vec::new();
            for m in missing {
                if !named.contains(&m) {
                    named.push(m);
                }
            }
            Link::Waiting(named)
        }
    }

    /// The bound key's own voice over an occurrence (possession), signed as
    /// itself: its `iss` is the occurrence key, way (a) of step 8, since it
    /// is not yet an occurrence (CC 3.3.6, CC 3.3.6.4). A statement by the
    /// key under the identity's `iss` is no proof of possession. Where the
    /// key signed the row and every voice of it is refused, the row fails.
    fn possession(
        &self,
        kid: &Digest32,
        row_id: &Digest32,
        voices: &[&Vec<u8>],
        at: u64,
        depth: usize,
    ) -> Result<(), Link> {
        let own: Vec<&&Vec<u8>> = voices
            .iter()
            .filter(|s| {
                peek(s)
                    .is_some_and(|pk| ct_eq(&pk.kid, kid) && pk.iss.is_some_and(|i| ct_eq(&i, kid)))
            })
            .collect();
        if own.is_empty() {
            return Err(Link::Waiting(vec![MissingKey::Voice {
                kid: *kid,
                row: *row_id,
            }]));
        }
        let own_key = match self.resolve(kid, at, depth + 1) {
            KeyLookup::Held(k) => *k,
            KeyLookup::Waiting(m) | KeyLookup::Uncovered { missing: m, .. } => {
                return Err(Link::Waiting(m))
            },
            KeyLookup::NotHeld => return Err(Link::Waiting(vec![MissingKey::Kid(*kid)])),
            _ => return Err(Link::Fails),
        };
        let signed = own.iter().any(|o| signed_by(o, kid, &own_key));
        let inner = Scoped {
            dir: self,
            depth: depth + 1,
            own: *kid,
            own_key: Some(own_key),
        };
        let mut waiting = None;
        for o in own {
            match verify_row_statement(o, &inner) {
                Verdict::Valid(_) => return Ok(()),
                Verdict::Waiting { missing } => {
                    waiting.get_or_insert(missing);
                },
                Verdict::Invalid(_) => {},
            }
        }
        Err(match waiting {
            Some(missing) => Link::Waiting(missing),
            None if signed => Link::Fails,
            // The key signed none of them: its voice is not held.
            None => Link::Waiting(vec![MissingKey::Voice {
                kid: *kid,
                row: *row_id,
            }]),
        })
    }

    /// A voice over the row `row_id` whose `iss` is `who`, by a key other
    /// than `not`, its key proved `who`'s by step 8 one level deeper. `Err`:
    /// what the voice waits on, or the voice itself where none is held.
    fn voice_as(
        &self,
        who: &Digest32,
        not: &Digest32,
        row_id: &Digest32,
        voices: &[&Vec<u8>],
        depth: usize,
    ) -> Result<(), Vec<MissingKey>> {
        let deeper = Deeper {
            dir: self,
            depth: depth + 1,
        };
        let mut waiting = None;
        for v in voices.iter().filter(|s| {
            peek(s).is_some_and(|pk| !ct_eq(&pk.kid, not) && pk.iss.is_some_and(|i| ct_eq(&i, who)))
        }) {
            match verify_row_statement(v, &deeper) {
                Verdict::Valid(_) => return Ok(()),
                Verdict::Waiting { missing } => {
                    waiting.get_or_insert(missing);
                },
                // A voice that fails is refused alone.
                Verdict::Invalid(_) => {},
            }
        }
        Err(waiting.unwrap_or_else(|| {
            vec![MissingKey::Voice {
                kid: *who,
                row: *row_id,
            }]
        }))
    }

    /// The owner-binding an owner's add of a key to an agent cites under
    /// `refs.also.cites` (CC 2.6.1.7, CC 3.2, rc25 5d946ed1): held, its `sub`
    /// the agent `agent`, its `author` the occurrence's (`owner`), its
    /// dimension either leaf of a machine's binding
    /// ([`MACHINE_BINDING_LEAVES`]: the canonical `node` leaf binds an agent's
    /// key too), with the owner's voice and the cosign of the agent's own key
    /// (the role `bound_node`: the binding's `sub`, signing as itself). An owner's signature alone proves no authority over the
    /// agent, so a binding held with that voice only waits on the cosign.
    ///
    /// The set may cite other rows too (the added key's own record, the rows
    /// that seat the owner's device, the owner's earlier evictions of the
    /// key). A cited row that is not held may be the binding, and is waited
    /// on by name; the caller says which rows it holds
    /// ([`Self::hold_row`]). One that is held and is not that owner's
    /// binding of that agent is passed over: a row's id covers its row type,
    /// family, `sub`, `author` and payload, so what a held row says is fixed
    /// by the id that names it. Where the row cites nothing, or every row it
    /// cites is held and none is the binding, it fails.
    fn cited_binding(
        &self,
        occurrence: &Value,
        agent: &Digest32,
        owner: &Digest32,
        depth: usize,
    ) -> Result<(), Link> {
        let cites = cites_in(occurrence);
        if cites.is_empty() {
            return Err(Link::Fails);
        }
        let author = occurrence.get_text("author").and_then(Value::as_text);
        let mut not_held = Vec::new();
        let mut waiting: Option<Vec<MissingKey>> = None;
        for cited in &cites {
            let voices: Vec<&Vec<u8>> = self
                .owner_bindings
                .get(cited)
                .map_or(&[][..], Vec::as_slice)
                .iter()
                .collect();
            let Some(first) = voices.first() else {
                // Held and no binding (the added key's record, a seat row of
                // the owner's device, an eviction), or not held at all.
                if !self.held_rows.contains(cited) {
                    not_held.push(MissingKey::Row(*cited));
                }
                continue;
            };
            let is_the_binding = binding_facts(first).is_some_and(|(sub, payload)| {
                ct_eq(&sub, agent)
                    && payload.get_text("author").and_then(Value::as_text) == author
                    && binding_kind(&payload).is_some()
            });
            if !is_the_binding {
                continue;
            }
            let mut missing = Vec::new();
            if let Err(m) = self.voice_as(owner, agent, cited, &voices, depth) {
                missing.extend(m);
            }
            if let Err(m) = self.cosign(agent, cited, &voices, depth) {
                missing.extend(m);
            }
            if missing.is_empty() {
                return Ok(());
            }
            waiting.get_or_insert(missing);
        }
        match waiting {
            Some(m) => Err(Link::Waiting(m)),
            None if !not_held.is_empty() => Err(Link::Waiting(not_held)),
            None => Err(Link::Fails),
        }
    }

    /// The cosign of an owner-binding by the key it owns (CC 3.2, "The first
    /// binding"): a statement over the row by `key`, signing as itself,
    /// valid one level deeper.
    fn cosign(
        &self,
        key: &Digest32,
        row_id: &Digest32,
        voices: &[&Vec<u8>],
        depth: usize,
    ) -> Result<(), Vec<MissingKey>> {
        let deeper = Deeper {
            dir: self,
            depth: depth + 1,
        };
        let mut waiting = None;
        for v in voices.iter().filter(|s| {
            peek(s).is_some_and(|pk| ct_eq(&pk.kid, key) && pk.iss.is_some_and(|i| ct_eq(&i, key)))
        }) {
            match verify_row_statement(v, &deeper) {
                Verdict::Valid(_) => return Ok(()),
                Verdict::Waiting { missing } => {
                    waiting.get_or_insert(missing);
                },
                Verdict::Invalid(_) => {},
            }
        }
        Err(waiting.unwrap_or_else(|| {
            vec![MissingKey::Voice {
                kid: *key,
                row: *row_id,
            }]
        }))
    }

    fn scoped<'a>(&'a self, kid: &Digest32, st: &[u8], depth: usize) -> Scoped<'a> {
        Scoped {
            dir: self,
            depth: depth + 1,
            own: *kid,
            own_key: record_key(st),
        }
    }

    fn resolve(&self, kid: &Digest32, at: u64, depth: usize) -> KeyLookup {
        if depth > MAX_RECORD_DEPTH {
            return KeyLookup::Invalid;
        }
        // A key the bundle in force seats is held by its seat, ahead of any
        // record filed under it: that standing rides no key record (CC
        // 2.6.1.11), so a bad record never shadows the seat.
        if let Some(k) = self.seats.values().find(|k| ct_eq(&thumbprint(k), kid)) {
            return KeyLookup::Held(Box::new(k.clone()));
        }
        let Some(all) = self.statements.get(kid) else {
            return KeyLookup::NotHeld;
        };
        // The key's own statements over its records. Each key's own holder
        // signs its record, and no third party revives a key (CC 2.4.1.1), so
        // a record only other keys signed makes it live nowhere: held so, it
        // waits on the key's own voice.
        let of_own_kid = |s: &&Vec<u8>| peek(s).is_some_and(|pk| ct_eq(&pk.kid, kid));
        // The key is live where one of its records covers the instant (CC
        // 2.4.1.1), whichever arrived first: every one is read, and one that
        // waits or is refused hides no other. A record covers `[asserted_at,
        // valid_until)`: the end instant itself is not covered (CC 2.6.2; CWT
        // `exp`).
        let mut records: Vec<(Digest32, KeyRecord)> = Vec::new();
        let mut waits: BTreeMap<Digest32, Vec<MissingKey>> = BTreeMap::new();
        for st in all.iter().filter(of_own_kid) {
            match verify_row_statement(st, &self.scoped(kid, st, depth)) {
                Verdict::Valid(row) if row.family == KEY_RECORD_FAMILY => {
                    match check_key_record(&row.payload) {
                        Ok(rec) if ct_eq(&rec.kid, kid) => records.push((row.row_id, rec)),
                        _ => continue,
                    }
                },
                Verdict::Waiting { missing } => {
                    if let Some(pk) = peek(st) {
                        waits.entry(pk.row_id).or_insert(missing);
                    }
                },
                _ => {},
            }
        }
        // The key's own revocation took effect by the instant: final, ahead
        // of any wait on a record (CC 2.4.1.1).
        if let Some((_, rec)) = records.first() {
            if self
                .revocation_bound(kid, &rec.key)
                .is_some_and(|b| at >= b)
            {
                return KeyLookup::Revoked(Box::new(rec.key.clone()));
            }
        }
        // A record that states `user` or `accord_holder` gives no term where
        // the key's own word that it is a machine's is in that record's past
        // (CC 2.4.1.1): a person's record has no end, and would keep a
        // machine's key live past the end its own record states. A word the
        // record does not stand on takes nothing from it, so no later word of
        // a key unsettles what was signed under it.
        let covers =
            |rec: &KeyRecord| rec.asserted_at <= at && rec.valid_until.is_none_or(|u| at < u);
        let covering = records
            .iter()
            .find(|(_, rec)| covers(rec) && !person_typed(rec))
            .or_else(|| {
                let words = words_of(
                    records.iter().map(|(row, r)| (*row, r)),
                    &self.stated_words(kid, depth),
                );
                records
                    .iter()
                    .find(|(row, rec)| covers(rec) && !self.stands_on(row, &words))
            });
        if let Some((_, rec)) = covering {
            return KeyLookup::Held(Box::new(rec.key.clone()));
        }
        match (records.pop(), waits.into_values().next()) {
            // A record not yet held may cover the instant.
            (Some((_, rec)), _) => KeyLookup::Uncovered {
                key: Box::new(rec.key),
                missing: vec![MissingKey::CoveringRecord {
                    kid: *kid,
                    at_ms: at,
                }],
            },
            (None, Some(missing)) => KeyLookup::Waiting(missing),
            (None, None) => {
                // Nothing of the key's own reads. That refuses the key only
                // where it signed one of them; a statement it did not sign is
                // no voice of it, and what is left is what others signed.
                let signed = |s: &&Vec<u8>| record_key(s).is_some_and(|k| signed_by(s, kid, &k));
                if all.iter().filter(of_own_kid).any(|s| signed(&s)) {
                    return KeyLookup::Invalid;
                }
                all.iter()
                    .filter_map(|s| peek(s))
                    .filter(|pk| !ct_eq(&pk.kid, kid))
                    .map(|pk| pk.row_id)
                    .min()
                    .map_or(KeyLookup::NotHeld, |row| {
                        KeyLookup::Waiting(vec![MissingKey::Voice { kid: *kid, row }])
                    })
            },
        }
    }

    /// Is `kid` a key of the issuer whose genesis key is `iss`, by a
    /// rotation chain held here? Asked with `kid != iss`.
    fn chain(&self, kid: &Digest32, iss: &Digest32, depth: usize) -> KeyOf {
        if depth > MAX_RECORD_DEPTH {
            return KeyOf::No;
        }
        let Some(all) = self.statements.get(kid) else {
            return KeyOf::No;
        };
        // Each record of `kid` some voice of which names this issuer, read
        // once over all of its voices held.
        let rows: BTreeSet<Digest32> = all
            .iter()
            .filter_map(|s| peek(s))
            .filter(|pk| pk.iss.is_some_and(|i| ct_eq(&i, iss)))
            .map(|pk| pk.row_id)
            .collect();
        best(
            rows.iter()
                .map(|row_id| self.rotation(kid, iss, row_id, all, depth)),
        )
    }

    /// One record of `kid` (row `row_id`) as a rotation from its
    /// predecessor. What is not held waits (a named row, or a voice of a
    /// held row: CC 2.7, CC 2.6.1.9); No is fixed by bytes held.
    fn rotation(
        &self,
        kid: &Digest32,
        iss: &Digest32,
        row_id: &Digest32,
        all: &[Vec<u8>],
        depth: usize,
    ) -> KeyOf {
        let voices: Vec<&Vec<u8>> = all
            .iter()
            .filter(|s| peek(s).is_some_and(|pk| ct_eq(&pk.row_id, row_id)))
            .collect();
        // The row's own bytes: what it names and its instant. Every voice
        // signs the same payload (the row id covers it).
        let Some(payload) = voices.first().and_then(|s| payload_of(s)) else {
            return KeyOf::No;
        };
        // A record naming no predecessor is a first record of another key.
        let Some(target) = target_in(&payload) else {
            return KeyOf::No;
        };
        let Some(at) = payload.get_text("asserted_at").and_then(Value::as_u64) else {
            return KeyOf::No;
        };
        // The named record, not held: the link the statement waits on.
        let Some(prev) = self.record_key_of_row(&target) else {
            return KeyOf::Waiting(vec![MissingKey::Record(target)]);
        };
        // The named record is the predecessor's own, by its own voice.
        let prev_own: Vec<&Vec<u8>> = self
            .statements
            .get(&prev)
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .filter(|s| {
                peek(s).is_some_and(|pk| ct_eq(&pk.kid, &prev) && ct_eq(&pk.row_id, &target))
            })
            .collect();
        // Where a voice the row needs is held and does not do, the row fails
        // only if the key it names signed it; else that voice is not held.
        let fails = |voices: &[&Vec<u8>], by: &Digest32, row: &Digest32| {
            if self.own_word(by, voices) {
                KeyOf::No
            } else {
                KeyOf::Waiting(vec![MissingKey::Voice {
                    kid: *by,
                    row: *row,
                }])
            }
        };
        // Of this issuer, and covering the rotation's instant: fixed by the
        // named record's own bytes (a later record of the predecessor never
        // puts the instant inside this one).
        match self.prev_record_covers(&prev, &target, Some(iss), at, depth) {
            Ok(true) => {},
            Ok(false) => return fails(&prev_own, &prev, &target),
            Err(missing) => return KeyOf::Waiting(missing),
        }
        // The predecessor revoked itself at or before the rotation: the link
        // fails by that alone if every other rule holds (CC 2.6.1.7).
        let prev_revoked = prev_own
            .iter()
            .find_map(|s| record_key(s))
            .and_then(|k| self.revocation_bound(&prev, &k))
            .is_some_and(|b| at >= b);
        // The new key's own voice (possession), of this issuer.
        let own: Vec<&Vec<u8>> = voices
            .iter()
            .copied()
            .filter(|s| peek(s).is_some_and(|pk| ct_eq(&pk.kid, kid)))
            .collect();
        let Some((row, _rec, inner)) = own.iter().find_map(|o| {
            let inner = self.scoped(kid, o, depth);
            valid_record(o, &inner, kid)
                .filter(|(r, _)| identity_ref_thumbprint(&r.iss).is_some_and(|i| ct_eq(&i, iss)))
                .map(|(r, rec)| (r, rec, inner))
        }) else {
            return fails(&own, kid, row_id);
        };
        // The predecessor's voice over the same row, of the same iss.
        let co: Vec<&Vec<u8>> = voices
            .iter()
            .copied()
            .filter(|s| peek(s).is_some_and(|pk| ct_eq(&pk.kid, &prev)))
            .collect();
        let mut waiting = None;
        for c in &co {
            match verify_row_statement(c, &inner) {
                Verdict::Valid(v) if ct_eq(&v.row_id, &row.row_id) && v.iss == row.iss => {
                    // Two rotations of one key, neither naming the other,
                    // hand on nothing (CC 2.4.1.1).
                    return if self.rival_rotation(&prev, kid, depth) {
                        KeyOf::No
                    } else {
                        KeyOf::Yes
                    };
                },
                // The predecessor's voice verified and is refused only for
                // its own revocation.
                Verdict::Invalid(Invalid::StatementAfterRevocation) if prev_revoked => {
                    return if self.rival_rotation(&prev, kid, depth) {
                        KeyOf::No
                    } else {
                        KeyOf::RotationAfterRevocation
                    };
                },
                Verdict::Waiting { missing } => {
                    waiting.get_or_insert(missing);
                },
                // A voice that fails is refused alone.
                _ => {},
            }
        }
        waiting.map_or_else(|| fails(&co, &prev, row_id), KeyOf::Waiting)
    }

    /// The key the record `row` records, if any statement over it is held.
    fn record_key_of_row(&self, row: &Digest32) -> Option<Digest32> {
        self.statements
            .values()
            .flatten()
            .find(|s| peek(s).is_some_and(|pk| ct_eq(&pk.row_id, row)))
            .and_then(|s| record_kid(s))
    }

    /// Is `target` a valid record of `prev`, by `prev`'s own statement (under
    /// `iss`, where one is asked for), covering the instant `at` (CC 2.4.1.1:
    /// the old key's signature is made at an instant inside that record)? The
    /// one test of a predecessor's record, for a rotation and for a rival
    /// alike. `Err` names what that statement itself waits on (a first
    /// bundle's record that states no placement, whose bundle is not held):
    /// it says neither yes nor no.
    fn prev_record_covers(
        &self,
        prev: &Digest32,
        target: &Digest32,
        iss: Option<&Digest32>,
        at: u64,
        depth: usize,
    ) -> Result<bool, Vec<MissingKey>> {
        let own = self
            .statements
            .get(prev)
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .filter(|p| {
                peek(p).is_some_and(|pk| {
                    ct_eq(&pk.kid, prev)
                        && ct_eq(&pk.row_id, target)
                        && iss.is_none_or(|i| pk.iss.is_some_and(|x| ct_eq(&x, i)))
                })
            });
        let mut waiting = None;
        for p in own {
            match verify_row_statement(p, &self.scoped(prev, p, depth)) {
                Verdict::Valid(row) => {
                    if record_in(&row, prev).is_some_and(|prec| {
                        prec.asserted_at <= at && prec.valid_until.is_none_or(|u| at < u)
                    }) {
                        return Ok(true);
                    }
                },
                Verdict::Waiting { missing } => {
                    waiting.get_or_insert(missing);
                },
                Verdict::Invalid(_) => {},
            }
        }
        waiting.map_or(Ok(false), Err)
    }

    /// Does `prev` have a held, valid rotation to a key other than `next`:
    /// that key's own statement over a record naming a record of `prev` in
    /// `refs.target`, with `prev`'s statement over the same row?
    fn rival_rotation(&self, prev: &Digest32, next: &Digest32, depth: usize) -> bool {
        self.statements.iter().any(|(k2, sts)| {
            if ct_eq(k2, prev) || ct_eq(k2, next) {
                return false;
            }
            sts.iter().any(|own| {
                if !peek(own).is_some_and(|pk| ct_eq(&pk.kid, k2)) {
                    return false;
                }
                let inner = self.scoped(k2, own, depth);
                let Some((row, rec)) = valid_record(own, &inner, k2) else {
                    return false;
                };
                // The rival must name a record of `prev` the chain itself
                // would accept: valid, and covering the rival's instant.
                if !target_of(&row).is_some_and(|t| {
                    self.prev_record_covers(prev, &t, None, rec.asserted_at, depth) == Ok(true)
                }) {
                    return false;
                }
                sts.iter().any(|co| {
                    peek(co)
                        .is_some_and(|pk| ct_eq(&pk.kid, prev) && ct_eq(&pk.row_id, &row.row_id))
                        && matches!(
                            verify_row_statement(co, &inner),
                            Verdict::Valid(c) if c.iss == row.iss
                        )
                })
            })
        })
    }
}

impl KeyDirectory for KeyRecordDirectory {
    fn lookup(&self, kid: &Digest32, asserted_at: u64) -> KeyLookup {
        self.resolve(kid, asserted_at, 0)
    }

    fn placed_by_genesis(&self, row_id: &Digest32) -> bool {
        self.genesis_placed.contains(row_id)
    }

    fn key_of(&self, kid: &Digest32, iss: &Digest32) -> KeyOf {
        self.key_of_full(kid, iss, u64::MAX, 0)
    }

    fn key_of_at(&self, kid: &Digest32, iss: &Digest32, at: u64) -> KeyOf {
        self.key_of_full(kid, iss, at, 0)
    }

    fn identity_types_at(&self, kid: &Digest32, at: u64) -> Option<Vec<String>> {
        self.types_at(kid, at, 0)
    }

    fn recovery_key_holders(&self, kid: &Digest32) -> Vec<Digest32> {
        self.recovery_holders(kid)
    }
}

/// The directory one level deeper, for a voice of a row a lookup is reading.
struct Deeper<'a> {
    dir: &'a KeyRecordDirectory,
    depth: usize,
}

impl KeyDirectory for Deeper<'_> {
    fn lookup(&self, kid: &Digest32, asserted_at: u64) -> KeyLookup {
        self.dir.resolve(kid, asserted_at, self.depth)
    }

    fn placed_by_genesis(&self, row_id: &Digest32) -> bool {
        self.dir.placed_by_genesis(row_id)
    }

    fn key_of(&self, kid: &Digest32, iss: &Digest32) -> KeyOf {
        self.dir.key_of_full(kid, iss, u64::MAX, self.depth)
    }

    fn key_of_at(&self, kid: &Digest32, iss: &Digest32, at: u64) -> KeyOf {
        self.dir.key_of_full(kid, iss, at, self.depth)
    }

    fn identity_types_at(&self, kid: &Digest32, at: u64) -> Option<Vec<String>> {
        self.dir.types_at(kid, at, self.depth)
    }
}

/// The view a key record's own statements are verified through: its own key
/// (a self-signed record) is taken from its payload, every other key from
/// the directory one level deeper.
struct Scoped<'a> {
    dir: &'a KeyRecordDirectory,
    depth: usize,
    own: Digest32,
    own_key: Option<CompositePublicKey>,
}

impl KeyDirectory for Scoped<'_> {
    fn lookup(&self, kid: &Digest32, asserted_at: u64) -> KeyLookup {
        if *kid == self.own {
            return self
                .own_key
                .clone()
                .map_or(KeyLookup::Invalid, |k| KeyLookup::Held(Box::new(k)));
        }
        self.dir.resolve(kid, asserted_at, self.depth)
    }

    fn placed_by_genesis(&self, row_id: &Digest32) -> bool {
        self.dir.placed_by_genesis(row_id)
    }

    /// A record's own statement names the issuer it claims. Here that claim
    /// only lets the record read as a record of its key (proof of
    /// possession); whether the key is the issuer's is the directory's chain
    /// to prove ([`KeyRecordDirectory`]), never the record's own word. Every
    /// other key is proved through the directory, one level deeper.
    fn key_of(&self, kid: &Digest32, iss: &Digest32) -> KeyOf {
        self.key_of_at(kid, iss, u64::MAX)
    }

    fn key_of_at(&self, kid: &Digest32, iss: &Digest32, at: u64) -> KeyOf {
        if *kid == self.own {
            return KeyOf::Yes;
        }
        self.dir.key_of_full(kid, iss, at, self.depth)
    }
}

fn ct_eq(a: &Digest32, b: &Digest32) -> bool {
    bool::from(a.ct_eq(b))
}

/// A statement verified as a valid key record of `kid`.
fn valid_record(
    st: &[u8],
    dir: &dyn KeyDirectory,
    kid: &Digest32,
) -> Option<(VerifiedRow, KeyRecord)> {
    let Verdict::Valid(row) = verify_row_statement(st, dir) else {
        return None;
    };
    let rec = record_in(&row, kid)?;
    Some((*row, rec))
}

/// The key record of `kid` a verified row carries, if it is one.
fn record_in(row: &VerifiedRow, kid: &Digest32) -> Option<KeyRecord> {
    if row.family != KEY_RECORD_FAMILY {
        return None;
    }
    let rec = check_key_record(&row.payload).ok()?;
    ct_eq(&rec.kid, kid).then_some(rec)
}

/// The row id a record's `refs.target` names (`[2, [-16, digest]]`).
fn target_of(row: &VerifiedRow) -> Option<Digest32> {
    target_in(&row.payload)
}

/// [`target_of`] over a payload.
pub(crate) fn target_in(payload: &Value) -> Option<Digest32> {
    row_ref_digest(payload.get_text("refs")?.get_text("target")?)
}

/// The row id an edition-2 `row-ref` names (`[2, [-16, digest]]`).
fn row_ref_digest(v: &Value) -> Option<Digest32> {
    match v.as_array()? {
        [ed, id] if ed.as_u64() == Some(super::EDITION) => match id.as_array()? {
            [alg, d] if alg.as_i64() == Some(-16) => d.as_bytes()?.try_into().ok(),
            _ => None,
        },
        _ => None,
    }
}

/// The rows that are a key's own word that it is a machine's: those of its
/// verified `records` that state `node` or `agent`, and the rows `stated`
/// beside them.
fn words_of<'a>(
    records: impl Iterator<Item = (Digest32, &'a KeyRecord)>,
    stated: &[(Digest32, &'static str)],
) -> BTreeSet<Digest32> {
    records
        .filter(|(_, r)| machine_typed(r))
        .map(|(row, _)| row)
        .chain(stated.iter().map(|(row, _)| *row))
        .collect()
}

/// The placements whose reader is owed the roster an `identity:occurrence`
/// names in `refs.head`: no wider than a family or a room (CC 2.7.3).
const ROSTER_SCOPES: [&str; 3] = ["self", "family", "community"];

/// The rows a row of `family` with the payload `p` names so that they are in
/// its past (CC 2.7.3). A row named only in one of these ways is not:
///
/// - `prev`, `further_prev` and `answers` on a content row, and
///   `trusted_through`. The first two are left out on every row, so the past
///   of a row that is no content row may be read short, and never long;
/// - `also.cites` on a `window:held` row;
/// - `head` on an `identity:occurrence` placed wider than a family or a room.
fn rows_in_past(family: &str, p: &Value) -> Vec<Digest32> {
    let text = |m: &str| p.get_text(m).and_then(Value::as_text);
    let held_row = family == WINDOW_FAMILY
        && text("dimension").is_none_or(|d| d.split(':').nth(1) == Some("held"));
    let far_roster = family == OCCURRENCE_FAMILY
        && !text("cohort_scope").is_some_and(|c| ROSTER_SCOPES.contains(&c));
    let mut out = Vec::new();
    let Some(refs) = p.get_text("refs").and_then(Value::as_map) else {
        return out;
    };
    let set = |v: &Value, out: &mut Vec<Digest32>| {
        out.extend(
            v.as_array()
                .unwrap_or_default()
                .iter()
                .filter_map(row_ref_digest),
        );
    };
    for (member, v) in refs {
        match member.as_text() {
            Some("head") if !far_roster => out.extend(row_ref_digest(v)),
            Some("target") => out.extend(row_ref_digest(v)),
            Some("further_heads") => set(v, &mut out),
            Some("also") => {
                for (role, rows) in v.as_map().unwrap_or_default() {
                    if !(held_row && role.as_text() == Some("cites")) {
                        set(rows, &mut out);
                    }
                }
            },
            _ => {},
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// The row ids a payload names under `refs.also.cites`.
fn cites_in(payload: &Value) -> Vec<Digest32> {
    payload
        .get_text("refs")
        .and_then(|r| r.get_text("also"))
        .and_then(|a| a.get_text("cites"))
        .and_then(Value::as_array)
        .map(|c| c.iter().filter_map(row_ref_digest).collect())
        .unwrap_or_default()
}

/// The row type of an owner-binding (CC 3.2).
const BINDING_ROW_TYPE: &str = "delegates_to";

/// The two leaves of an owner-binding of a machine's key (CC 2.6.1.4, CC
/// 3.1), each with the kind it names. `ownership:responsible_party:node:v1`
/// is the canonical leaf and binds a `node` or an `agent` key alike.
const MACHINE_BINDING_LEAVES: [(&str, &str); 2] = [
    ("ownership:responsible_party:node:v1", "node"),
    ("ownership:responsible_party:agent:v1", AGENT_CLASS),
];

/// The machine kind an owner-binding's dimension names: `node` or `agent`,
/// where the dimension is one of [`MACHINE_BINDING_LEAVES`]. `None` for any
/// other dimension of the family (a guardian's binding of a ward, say), and
/// where the payload carries none.
fn binding_kind(payload: &Value) -> Option<&'static str> {
    let dimension = payload.get_text("dimension")?.as_text()?;
    MACHINE_BINDING_LEAVES
        .iter()
        .find(|(leaf, _)| *leaf == dimension)
        .map(|(_, kind)| *kind)
}

/// Whether an occurrence payload states the class `agent` and names `kid`
/// as its `occurrence_key_id` (CC 3.3.6).
fn adds_agent_key(payload: &Value, kid: &Digest32) -> bool {
    let text = |m: &str| payload.get_text(m).and_then(Value::as_text);
    text("device_class") == Some(AGENT_CLASS)
        && text("occurrence_key_id")
            .and_then(identity_ref_thumbprint)
            .is_some_and(|k| ct_eq(&k, kid))
}

/// What an owner-binding statement's own bytes say, read without verifying
/// it: the key its CWT `sub` names and its payload, where it is a
/// `delegates_to` row of the ownership family.
fn binding_facts(statement: &[u8]) -> Option<(Digest32, Value)> {
    let Value::Tag(18, inner) = cde::decode(statement).ok()? else {
        return None;
    };
    let a = inner.as_array()?;
    let prot = cde::decode(a.first()?.as_bytes()?).ok()?;
    if prot.get_int(-70001)?.as_text()? != BINDING_ROW_TYPE
        || prot.get_int(-70002)?.as_text()? != OWNERSHIP_FAMILY
    {
        return None;
    }
    let sub = identity_ref_thumbprint(prot.get_int(15)?.get_int(2)?.as_text()?)?;
    let payload = cde::decode(a.get(2)?.as_bytes()?).ok()?;
    Some((sub, payload))
}

/// What is held against a key being an issuer's, where no way proves it.
enum Disproof {
    /// Nothing: the statement waits on a row that links them.
    None,
    /// A row the key signed binds it in a machine's place, and the issuer is
    /// a person.
    MachineKeyOfPerson,
    /// A row the key signed, which would link them, fails on what is held.
    FailedLink,
}

/// Whether a statement's signature verifies under `key`, and nothing more:
/// no rule of the row is read.
fn signature_verifies(statement: &[u8], key: &CompositePublicKey) -> bool {
    let Ok(Value::Tag(18, inner)) = cde::decode(statement) else {
        return false;
    };
    let Some([prot, _, payload, sig]) = inner.as_array() else {
        return false;
    };
    match (prot.as_bytes(), payload.as_bytes(), sig.as_bytes()) {
        (Some(prot), Some(payload), Some(sig)) => {
            key.verify(&sig_structure(prot, payload), sig).is_ok()
        },
        _ => false,
    }
}

/// Whether the statement names `kid` as its signer and `key`, the key of that
/// thumbprint, signed it. Anyone can write a statement that names a key, so
/// one that fails here says nothing of `kid`.
fn signed_by(statement: &[u8], kid: &Digest32, key: &CompositePublicKey) -> bool {
    peek(statement).is_some_and(|pk| ct_eq(&pk.kid, kid)) && signature_verifies(statement, key)
}

/// A statement with an empty unprotected header: what its signature covers,
/// and the signature. The unprotected header is never signed and no rule
/// reads it (CC 2.6.1.1), so a directory keeps none.
fn signed_part(statement: &[u8]) -> Option<Vec<u8>> {
    let Value::Tag(18, inner) = cde::decode(statement).ok()? else {
        return None;
    };
    let Value::Array(mut parts) = *inner else {
        return None;
    };
    if parts.len() != 4 {
        return None;
    }
    parts[1] = Value::Map(Vec::new());
    Some(cde::encode(&Value::Tag(18, Box::new(Value::Array(parts)))))
}

/// How one held occurrence row reads for a key and an issuer.
enum Link {
    /// It binds the key at the instant.
    Yes,
    /// It would bind it, and something it needs is not held.
    Waiting(Vec<MissingKey>),
    /// It would link the key to the issuer and fails on what is held.
    Fails,
    /// It binds the key in a machine's place under a person.
    Mixed,
    /// It links nothing and refutes nothing.
    Nothing,
}

/// Whether an identity is a person's in a place.
enum Person {
    Yes,
    No,
    /// It reads as a person's, or nothing says, and something not held may
    /// still show it a machine's.
    Waiting(Vec<MissingKey>),
}

/// What the chain needs of a statement, read without verifying it: its
/// signer, the thumbprint inside its `iss`, and its row id.
struct Peek {
    kid: Digest32,
    iss: Option<Digest32>,
    row_id: Digest32,
}

fn peek(statement: &[u8]) -> Option<Peek> {
    let Value::Tag(18, inner) = cde::decode(statement).ok()? else {
        return None;
    };
    let a = inner.as_array()?;
    let prot = cde::decode(a.first()?.as_bytes()?).ok()?;
    let payload_bytes = a.get(2)?.as_bytes()?;
    let payload = cde::decode(payload_bytes).ok()?;
    // Protected labels: 4 kid, 15 CWT claims (1 iss, 2 sub), -70001 row
    // type, -70002 family (CC 2.6.1.3).
    let kid: Digest32 = prot.get_int(4)?.as_bytes()?.try_into().ok()?;
    let cwt = prot.get_int(15)?;
    let iss = cwt
        .get_int(1)
        .and_then(Value::as_text)
        .and_then(identity_ref_thumbprint);
    let sub = cwt.get_int(2)?.as_text()?;
    let row_type = prot.get_int(-70001)?.as_text()?;
    let family = prot.get_int(-70002)?.as_text()?;
    let author = payload.get_text("author").and_then(Value::as_text);
    Some(Peek {
        kid,
        iss,
        row_id: row_id(row_type, family, sub, author, payload_bytes),
    })
}

fn payload_of(statement: &[u8]) -> Option<Value> {
    let Value::Tag(18, inner) = cde::decode(statement).ok()? else {
        return None;
    };
    cde::decode(inner.as_array()?.get(2)?.as_bytes()?).ok()
}

fn record_key(statement: &[u8]) -> Option<CompositePublicKey> {
    let p = payload_of(statement)?;
    let pk = p.get_text("key")?.get_int(-1)?.as_bytes()?;
    CompositePublicKey::from_bytes(pk).ok()
}

fn record_kid(statement: &[u8]) -> Option<Digest32> {
    record_key(statement).as_ref().map(thumbprint)
}

/// The strongest answer of several ways: Yes, else the first wait, else a
/// link failed only by its predecessor's revocation, else No. No way answers
/// that the key is a machine's under a person: that is read after them all.
fn best(ways: impl IntoIterator<Item = KeyOf>) -> KeyOf {
    let mut waiting = None;
    let mut revoked = false;
    for way in ways {
        match way {
            KeyOf::Yes => return KeyOf::Yes,
            KeyOf::Waiting(m) => {
                waiting.get_or_insert(m);
            },
            KeyOf::RotationAfterRevocation => revoked = true,
            _ => {},
        }
    }
    match (waiting, revoked) {
        (Some(m), _) => KeyOf::Waiting(m),
        (None, true) => KeyOf::RotationAfterRevocation,
        (None, false) => KeyOf::No,
    }
}

/// One key, by possession: its statement proves only that the key signed.
struct Possession<'a>(Digest32, &'a CompositePublicKey);

impl KeyDirectory for Possession<'_> {
    fn lookup(&self, kid: &Digest32, _: u64) -> KeyLookup {
        if ct_eq(kid, &self.0) {
            KeyLookup::Held(Box::new(self.1.clone()))
        } else {
            KeyLookup::NotHeld
        }
    }

    fn key_of(&self, kid: &Digest32, _: &Digest32) -> KeyOf {
        if ct_eq(kid, &self.0) {
            KeyOf::Yes
        } else {
            KeyOf::No
        }
    }
}

/// The family (protected -70002) and CWT `sub` of a statement.
fn family_and_sub(statement: &[u8]) -> Option<(String, String)> {
    let Value::Tag(18, inner) = cde::decode(statement).ok()? else {
        return None;
    };
    let prot = cde::decode(inner.as_array()?.first()?.as_bytes()?).ok()?;
    let family = prot.get_int(-70002)?.as_text()?.to_owned();
    let sub = prot.get_int(15)?.get_int(2)?.as_text()?.to_owned();
    Some((family, sub))
}

#[cfg(test)]
mod tests {

    /// Signs as `sign_row_statement`, placing the row at `self` where the
    /// test states no `cohort_scope` (CC 2.1: every row states one).
    fn sign_placed(
        key: &ciris_crypto::composite::CompositeSigningKey,
        iss: &str,
        sub: &str,
        row_type: &str,
        family: &str,
        payload: &Value,
        unprotected: Vec<(Value, Value)>,
    ) -> Result<Vec<u8>, ciris_crypto::CryptoError> {
        let mut p = payload.clone();
        if let Value::Map(m) = &mut p {
            if !m.iter().any(|(k, _)| k.as_text() == Some("cohort_scope")) {
                m.push((
                    Value::Text("cohort_scope".into()),
                    Value::Text("self".into()),
                ));
            }
        }
        crate::edition2::sign_row_statement(key, iss, sub, row_type, family, &p, unprotected)
    }
    use super::super::{cose_key, identity_ref};
    use super::*;
    use ciris_crypto::composite::CompositeSigningKey;

    const T0: u64 = 1_763_200_000_000;
    const MAX_MS: u64 = KEY_RECORD_MAX_SECS * 1000;

    fn key(n: u8) -> CompositeSigningKey {
        CompositeSigningKey::from_seeds(&[n; 32], &[n.wrapping_add(100); 32])
    }
    fn t(s: &str) -> Value {
        Value::Text(s.into())
    }
    fn rec(k: &CompositeSigningKey, roles: &[&str], until: Option<u64>) -> Value {
        let mut m = vec![
            (t("key"), cose_key(k.public_key())),
            (
                t("identity_type"),
                Value::Array(roles.iter().map(|r| t(r)).collect()),
            ),
            (t("asserted_at"), Value::Uint(T0)),
        ];
        if let Some(u) = until {
            m.push((t("valid_until"), Value::Uint(u)));
        }
        Value::Map(m)
    }
    fn signed_record(
        signer: &CompositeSigningKey,
        subject: &CompositeSigningKey,
        p: &Value,
    ) -> Vec<u8> {
        let iss = identity_ref(&thumbprint(signer.public_key()));
        let sub = identity_ref(&thumbprint(subject.public_key()));
        sign_placed(signer, &iss, &sub, "scores", KEY_RECORD_FAMILY, p, vec![]).unwrap()
    }

    #[test]
    fn end_rule() {
        let k = key(1);
        let ok = |r: &[&str], u| check_key_record(&rec(&k, r, u)).map(|_| ());
        assert_eq!(ok(&["node"], Some(T0 + MAX_MS)), Ok(()));
        assert_eq!(
            ok(&["node"], Some(T0 + MAX_MS + 1)),
            Err(KeyRecordError::OutOfWindow)
        );
        // An end not later than the start is step 4's fault, not the window's
        // (CC 2.6.1.7): it covers nothing.
        assert_eq!(
            ok(&["node"], Some(T0 - 1)),
            Err(KeyRecordError::ValidUntilNotAfterAssertedAt)
        );
        assert_eq!(
            ok(&["node"], Some(T0)),
            Err(KeyRecordError::ValidUntilNotAfterAssertedAt)
        );
        assert_eq!(ok(&["node"], Some(T0 + 1)), Ok(()));
        assert_eq!(ok(&["agent"], None), Err(KeyRecordError::OutOfWindow));
        assert_eq!(ok(&["user"], None), Ok(()));
        assert_eq!(
            ok(&["user"], Some(T0 + 1)),
            Err(KeyRecordError::OutOfWindow)
        );
        assert_eq!(
            ok(&["accord_holder"], Some(T0 + 1)),
            Err(KeyRecordError::OutOfWindow)
        );
        assert_eq!(
            ok(&["node", "user"], Some(T0 + 1)),
            Err(KeyRecordError::MixedRoles)
        );
        assert_eq!(ok(&["pseudonym"], Some(T0 + 1)), Ok(()));
        assert_eq!(ok(&["steward"], None), Ok(()));
        assert_eq!(
            ok(&["user", "node"], None),
            Err(KeyRecordError::BadIdentityType)
        );
        assert_eq!(ok(&[], None), Err(KeyRecordError::BadIdentityType));
        assert_eq!(
            ok(&["node", "node"], Some(T0)),
            Err(KeyRecordError::BadIdentityType)
        );
    }

    #[test]
    fn pq_custody_is_carried_and_closed() {
        let k = key(1);
        let with = |ev: Value| {
            let Value::Map(mut m) = rec(&k, &["accord_holder"], None) else {
                panic!()
            };
            m.push((t("attestation_evidence"), ev));
            check_key_record(&Value::Map(m))
        };
        let ev = |pq: Option<&str>| {
            let mut m = vec![(t("hardware_class"), t("YubiKey_5_FIPS"))];
            if let Some(v) = pq {
                m.push((t("pq_custody"), t(v)));
            }
            Value::Map(m)
        };
        assert_eq!(
            with(ev(Some("removable_offline"))).unwrap().pq_custody,
            Some(PqCustody::RemovableOffline)
        );
        assert_eq!(
            with(ev(Some("same_element"))).unwrap().pq_custody,
            Some(PqCustody::SameElement)
        );
        assert_eq!(
            with(ev(Some("software_wrapped"))).unwrap().pq_custody,
            Some(PqCustody::SoftwareWrapped)
        );
        // Missing is carried as None (the consumer weighs it at 0.0), not refused.
        assert_eq!(with(ev(None)).unwrap().pq_custody, None);
        assert_eq!(
            with(ev(Some("tpm"))).unwrap_err(),
            KeyRecordError::BadPqCustody
        );
        assert_eq!(
            with(t("not-a-map")).unwrap_err(),
            KeyRecordError::BadPqCustody
        );
        assert_eq!(
            check_key_record(&rec(&k, &["user"], None))
                .unwrap()
                .pq_custody,
            None
        );
    }

    /// A self begins at a `user` record with no `room` whose `author`, where
    /// carried, is its `sub`, and with no word of the key that it is a
    /// machine's in the record's own past (CC 2.4.1.1). A word held beside
    /// the record takes no self away.
    #[test]
    fn a_self_begins_at_a_user_record_that_names_no_machine_word() {
        let k = key(1);
        let kid = thumbprint(k.public_key());
        let is_person = |d: &KeyRecordDirectory| match d.person_at(&kid, None, 0) {
            Person::Yes => Some(true),
            Person::No => Some(false),
            Person::Waiting(m) => {
                assert_eq!(m, vec![MissingKey::Kid(kid)]);
                None
            },
        };
        let mut d = KeyRecordDirectory::new();
        assert_eq!(is_person(&d), None);
        d.insert(signed_record(&k, &k, &rec(&k, &["user"], None)))
            .unwrap();
        assert_eq!(is_person(&d), Some(true));
        let node = signed_record(&k, &k, &rec(&k, &["node"], Some(T0 + 1000)));
        d.insert(node.clone()).unwrap();
        assert_eq!(is_person(&d), Some(true));

        // A user record that names the key's node record founds nothing.
        let mut named = rec(&k, &["user"], None);
        if let Value::Map(m) = &mut named {
            let row = peek(&node).unwrap().row_id;
            let target = Value::Array(vec![
                Value::Uint(2),
                Value::Array(vec![Value::Nint(15), Value::Bytes(row.to_vec())]),
            ]);
            m.push((t("refs"), Value::Map(vec![(t("target"), target)])));
        }
        let mut d = KeyRecordDirectory::new();
        d.insert(node).unwrap();
        d.insert(signed_record(&k, &k, &named)).unwrap();
        assert_eq!(is_person(&d), Some(false));

        // A user record whose author names another identity begins no self.
        let other = identity_ref(&thumbprint(key(2).public_key()));
        let mut authored = rec(&k, &["user"], None);
        if let Value::Map(m) = &mut authored {
            m.push((t("author"), t(&other)));
        }
        let mut d = KeyRecordDirectory::new();
        d.insert(signed_record(&k, &k, &authored)).unwrap();
        assert_eq!(is_person(&d), Some(false));
        // Its own author is its sub: it does.
        let mut own = rec(&k, &["user"], None);
        if let Value::Map(m) = &mut own {
            m.push((t("author"), t(&identity_ref(&kid))));
        }
        d.insert(signed_record(&k, &k, &own)).unwrap();
        assert_eq!(is_person(&d), Some(true));
    }

    /// A key a held commitment names, with a held record filed under the
    /// committing holder, signs no row, whatever `iss` it states (CC
    /// 2.6.1.7, rc24 4d8e7e11); the commitment of another key, or one held
    /// for another holder, refuses nothing.
    #[test]
    fn a_recovery_key_signs_no_row() {
        let holder = key(1);
        let rk = key(5);
        let h_ref = identity_ref(&thumbprint(holder.public_key()));
        let rk_ref = identity_ref(&thumbprint(rk.public_key()));
        let rk_rec = rec(&rk, &["user"], None);
        let filed = sign_placed(
            &rk,
            &h_ref,
            &rk_ref,
            "scores",
            KEY_RECORD_FAMILY,
            &rk_rec,
            vec![],
        )
        .unwrap();
        let own = signed_record(&rk, &rk, &rk_rec);
        let mut d = KeyRecordDirectory::new();
        d.insert(filed.clone()).unwrap();
        d.insert(own.clone()).unwrap();
        assert!(matches!(verify_row_statement(&own, &d), Verdict::Valid(_)));

        let other = key(6);
        let wrong =
            super::super::recovery::recovery_commitment(core::slice::from_ref(other.public_key()));
        assert!(d.hold_recovery_commitment(&h_ref, wrong));
        assert!(matches!(verify_row_statement(&own, &d), Verdict::Valid(_)));

        let c = super::super::recovery::recovery_commitment(core::slice::from_ref(rk.public_key()));
        let mut stranger = d.clone();
        assert!(
            stranger.hold_recovery_commitment(&identity_ref(&thumbprint(other.public_key())), c)
        );
        assert!(matches!(
            verify_row_statement(&own, &stranger),
            Verdict::Valid(_)
        ));

        assert!(!d.hold_recovery_commitment("not-an-identity", c));
        assert!(d.hold_recovery_commitment(&h_ref, c));
        // Its own record filed under the committing holder is its proof of
        // possession, which a recovery cites: admitted.
        let v = verify_row_statement(&filed, &d);
        assert!(matches!(v, Verdict::Valid(_)), "{v:?}");
        match verify_row_statement(&own, &d) {
            Verdict::Invalid(i) => {
                assert_eq!(i, Invalid::RecoveryKeyIsNotASigner);
                assert_eq!(i.token(), Some("recovery_key_is_not_a_signer"));
            },
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn directory_self_signed_chain_and_waiting() {
        let root = key(1);
        let node = key(2);
        let mut d = KeyRecordDirectory::new();
        // Root: self-signed user record.
        d.insert(signed_record(&root, &root, &rec(&root, &["user"], None)))
            .unwrap();
        // Node: recorded by root alone. No third party makes a key live (CC
        // 2.4.1.1): the lookup waits on the node's own voice over that row.
        let node_rec = rec(&node, &["node"], Some(T0 + 1000));
        let node_kid = d.insert(signed_record(&root, &node, &node_rec)).unwrap();
        match d.lookup(&node_kid, T0) {
            KeyLookup::Waiting(m) => assert!(
                matches!(m.as_slice(), [MissingKey::Voice { kid, .. }] if *kid == node_kid),
                "{m:?}"
            ),
            other => panic!("{other:?}"),
        }
        // The node's own statement over its record makes it live.
        d.insert(signed_record(&node, &node, &node_rec)).unwrap();
        assert!(matches!(d.lookup(&node_kid, T0), KeyLookup::Held(_)));
        assert!(matches!(d.lookup(&node_kid, T0 + 999), KeyLookup::Held(_)));
        // The end instant is not covered: [asserted_at, valid_until).
        assert!(matches!(
            d.lookup(&node_kid, T0 + 1000),
            KeyLookup::Uncovered { .. }
        ));
        // Past valid_until: no held record covers the instant, so the key
        // waits on one that does (CC 2.4.1.1: retryable), never Invalid. The
        // key is known, so the reader checks the signature under it first.
        match d.lookup(&node_kid, T0 + 1001) {
            KeyLookup::Uncovered { missing: m, .. } => assert_eq!(
                m,
                vec![MissingKey::CoveringRecord {
                    kid: node_kid,
                    at_ms: T0 + 1001
                }]
            ),
            other => panic!("{other:?}"),
        }
        // A newer record of the same key, covering the instant, answers it.
        d.insert(signed_record(
            &node,
            &node,
            &Value::Map(vec![
                (t("key"), cose_key(node.public_key())),
                (t("identity_type"), Value::Array(vec![t("node")])),
                (t("asserted_at"), Value::Uint(T0 + 1000)),
                (t("valid_until"), Value::Uint(T0 + 5000)),
            ]),
        ))
        .unwrap();
        assert!(matches!(d.lookup(&node_kid, T0 + 1001), KeyLookup::Held(_)));

        // A record signed only by a key nobody holds: Waiting on the recorded
        // key's own voice, never on the stranger.
        let ghost = key(9);
        let orphan = key(3);
        let mut d2 = KeyRecordDirectory::new();
        let o = d2
            .insert(signed_record(
                &ghost,
                &orphan,
                &rec(&orphan, &["node"], Some(T0 + 10)),
            ))
            .unwrap();
        let waits_on_orphan =
            |m: &[MissingKey]| matches!(m, [MissingKey::Voice { kid, .. }] if *kid == o);
        match d2.lookup(&o, T0) {
            KeyLookup::Waiting(m) => assert!(waits_on_orphan(&m), "{m:?}"),
            other => panic!("{other:?}"),
        }
        // A statement under the orphan waits on the orphan's own voice.
        let p = Value::Map(vec![(t("asserted_at"), Value::Uint(T0))]);
        let iss = identity_ref(&thumbprint(orphan.public_key()));
        let st = sign_placed(
            &orphan,
            &iss,
            "s",
            "scores",
            "evidence:.suite:.kind:.cell:.prefix",
            &p,
            vec![],
        )
        .unwrap();
        match verify_row_statement(&st, &d2) {
            Verdict::Waiting { missing } => assert!(waits_on_orphan(&missing), "{missing:?}"),
            other => panic!("{other:?}"),
        }

        // A record breaking the end rule makes its key, and statements under it, Invalid.
        let bad = key(4);
        let b = d
            .insert(signed_record(&bad, &bad, &rec(&bad, &["node"], None)))
            .unwrap();
        assert!(matches!(d.lookup(&b, T0), KeyLookup::Invalid));
        let iss = identity_ref(&b);
        let st = sign_placed(
            &bad,
            &iss,
            "s",
            "scores",
            "evidence:.suite:.kind:.cell:.prefix",
            &p,
            vec![],
        )
        .unwrap();
        assert_eq!(
            verify_row_statement(&st, &d),
            Verdict::Invalid(Invalid::KeyNotValid)
        );
    }

    /// Eric's ruling (CIRISConstitution rc20 e08bf05): a key is live in the
    /// forward model only by an edition-2 `key:record` row. An earlier-form
    /// (JSON) key record is not filed and never makes an edition-2 statement
    /// Valid; the statement waits on the edition-2 record.
    #[test]
    fn an_earlier_form_record_never_answers_for_an_edition_2_statement() {
        let k = key(5);
        let earlier = serde_json::to_vec(&serde_json::json!({
            "key_id": "node-1",
            "identity_type": "node",
            "pubkey_ed25519_base64": "AAAA",
            "registration_envelope": {"key_id": "node-1"},
            "scrub_signature_classical": "AAAA",
        }))
        .unwrap();
        let mut d = KeyRecordDirectory::new();
        assert_eq!(
            d.insert(earlier),
            None,
            "an earlier-form record is not filed"
        );
        let p = Value::Map(vec![(t("asserted_at"), Value::Uint(T0))]);
        let iss = identity_ref(&thumbprint(k.public_key()));
        let st = sign_placed(
            &k,
            &iss,
            "s",
            "scores",
            "evidence:.suite:.kind:.cell:.prefix",
            &p,
            vec![],
        )
        .unwrap();
        assert_eq!(
            verify_row_statement(&st, &d),
            Verdict::Waiting {
                missing: vec![MissingKey::Kid(thumbprint(k.public_key()))]
            }
        );
    }

    /// #360 (CC 2.4.1.1, CIRISConstitution's reading for #239, provisional):
    /// a key's own `key:revocation:v1` ends it from its `revoked_after` (the
    /// least over its own revocations; absent: revoke-all), finally, ahead of
    /// any wait; a revocation by another key ends nothing here; a statement
    /// before its record's `asserted_at` waits on a covering record; a
    /// rotation made at or after its predecessor's own bound is
    /// `rotation_after_revocation`.
    #[test]
    fn own_revocation_ends_a_key() {
        let fam = "evidence:.suite:.kind:.cell:.prefix";
        let iref = |k: &CompositeSigningKey| identity_ref(&thumbprint(k.public_key()));
        let stmt = |k: &CompositeSigningKey, iss: &str, at: u64| {
            let p = Value::Map(vec![(t("asserted_at"), Value::Uint(at))]);
            sign_placed(k, iss, "s", "scores", fam, &p, vec![]).unwrap()
        };
        let revocation =
            |signer: &CompositeSigningKey, of: &CompositeSigningKey, after: Option<u64>| {
                let mut m = vec![
                    (t("author"), t(&iref(signer))),
                    (t("dimension"), t("key:revocation:v1")),
                    (t("asserted_at"), Value::Uint(T0 + 500)),
                ];
                if let Some(a) = after {
                    m.push((t("revoked_after"), Value::Uint(a)));
                }
                sign_placed(
                    signer,
                    &iref(signer),
                    &iref(of),
                    "scores",
                    KEY_REVOCATION_FAMILY,
                    &Value::Map(m),
                    vec![],
                )
                .unwrap()
            };
        let a = key(1);
        let other = key(2);
        let mut d = KeyRecordDirectory::new();
        d.insert(signed_record(&a, &a, &rec(&a, &["user"], None)));
        d.insert(signed_record(&other, &other, &rec(&other, &["user"], None)));
        let ia = iref(&a);
        let valid = |d: &KeyRecordDirectory, at| {
            matches!(
                verify_row_statement(&stmt(&a, &ia, at), d),
                Verdict::Valid(_)
            )
        };
        assert!(valid(&d, T0 + 300));
        // Before the record's own start: waits on a covering record.
        assert!(matches!(
            verify_row_statement(&stmt(&a, &ia, T0 - 1), &d),
            Verdict::Waiting { missing } if matches!(missing[..], [MissingKey::CoveringRecord { .. }])
        ));
        // Another key's revocation of `a` ends nothing.
        d.insert_revocation(revocation(&other, &a, Some(T0 + 100)));
        assert!(valid(&d, T0 + 300));
        // Its own, with a bound: before it stands, at and after it is final.
        d.insert_revocation(revocation(&a, &a, Some(T0 + 200)));
        assert!(valid(&d, T0 + 199));
        let after = verify_row_statement(&stmt(&a, &ia, T0 + 200), &d);
        assert_eq!(after, Verdict::Invalid(Invalid::StatementAfterRevocation));
        let Verdict::Invalid(i) = after else { panic!() };
        assert_eq!(
            (i.token(), i.detail()),
            (Some("kid_not_of_iss"), Some("statement_after_revocation"))
        );
        // A later revocation only lowers the bound; one with no bound voids all.
        d.insert_revocation(revocation(&a, &a, Some(T0 + 900)));
        assert!(!valid(&d, T0 + 250));
        d.insert_revocation(revocation(&a, &a, None));
        assert!(!valid(&d, T0 + 1));
        // Its own revocation outranks the wait before its record's start.
        assert_eq!(
            verify_row_statement(&stmt(&a, &ia, T0 - 1), &d),
            Verdict::Invalid(Invalid::StatementAfterRevocation)
        );
    }

    /// A rotation whose predecessor's record is one a first bundle places, and
    /// that bundle is not held: the new key waits on the placement, and is not
    /// refused for it.
    #[test]
    fn a_rotation_waits_on_its_predecessors_placement() {
        let (a, b) = (key(1), key(2));
        let ia = identity_ref(&thumbprint(a.public_key()));
        let ib = identity_ref(&thumbprint(b.public_key()));
        let a_rec = crate::edition2::sign_row_statement(
            &a,
            &ia,
            &ia,
            "scores",
            KEY_RECORD_FAMILY,
            &rec(&a, &["user"], None),
            vec![],
        )
        .unwrap();
        let a_row = peek(&a_rec).unwrap().row_id;
        let Value::Map(mut m) = rec(&b, &["user"], None) else {
            panic!()
        };
        let target = Value::Array(vec![
            Value::Uint(2),
            Value::Array(vec![Value::int(-16), Value::Bytes(a_row.to_vec())]),
        ]);
        m.push((t("refs"), Value::Map(vec![(t("target"), target)])));
        let p = Value::Map(m);
        let mut d = KeyRecordDirectory::new();
        d.insert(a_rec);
        for k in [&a, &b] {
            d.insert(sign_placed(k, &ia, &ib, "scores", KEY_RECORD_FAMILY, &p, vec![]).unwrap());
        }
        let q = Value::Map(vec![(t("asserted_at"), Value::Uint(T0 + 400))]);
        let fam = "evidence:.suite:.kind:.cell:.prefix";
        let st = sign_placed(&b, &ia, "s", "scores", fam, &q, vec![]).unwrap();
        assert_eq!(
            verify_row_statement(&st, &d),
            Verdict::Waiting {
                missing: vec![MissingKey::Placement(a_row)]
            }
        );
        d.hold_genesis_placed_rows([a_row]);
        assert!(matches!(verify_row_statement(&st, &d), Verdict::Valid(_)));
    }

    #[test]
    fn rotation_after_its_predecessors_revocation() {
        let fam = "evidence:.suite:.kind:.cell:.prefix";
        let a = key(1);
        let b = key(2);
        let ia = identity_ref(&thumbprint(a.public_key()));
        let ib = identity_ref(&thumbprint(b.public_key()));
        let a_rec = signed_record(&a, &a, &rec(&a, &["user"], None));
        let a_row = peek(&a_rec).unwrap().row_id;
        let rotate_at = T0 + 50;
        let Value::Map(mut m) = rec(&b, &["user"], None) else {
            panic!()
        };
        m.retain(|(k, _)| k.as_text() != Some("asserted_at"));
        m.push((t("asserted_at"), Value::Uint(rotate_at)));
        m.push((
            t("refs"),
            Value::Map(vec![(
                t("target"),
                Value::Array(vec![
                    Value::Uint(2),
                    Value::Array(vec![Value::int(-16), Value::Bytes(a_row.to_vec())]),
                ]),
            )]),
        ));
        let p = Value::Map(m);
        let by_b = sign_placed(&b, &ia, &ib, "scores", KEY_RECORD_FAMILY, &p, vec![]).unwrap();
        let by_a = sign_placed(&a, &ia, &ib, "scores", KEY_RECORD_FAMILY, &p, vec![]).unwrap();
        let st = {
            let q = Value::Map(vec![(t("asserted_at"), Value::Uint(T0 + 400))]);
            sign_placed(&b, &ia, "s", "scores", fam, &q, vec![]).unwrap()
        };
        let revoke = |after: u64| {
            let m = Value::Map(vec![
                (t("author"), t(&ia)),
                (t("dimension"), t("key:revocation:v1")),
                (t("asserted_at"), Value::Uint(T0 + 500)),
                (t("revoked_after"), Value::Uint(after)),
            ]);
            sign_placed(&a, &ia, &ia, "scores", KEY_REVOCATION_FAMILY, &m, vec![]).unwrap()
        };
        let dir = |after: u64| {
            let mut d = KeyRecordDirectory::new();
            d.insert(a_rec.clone());
            d.insert(by_b.clone());
            d.insert(by_a.clone());
            d.insert_revocation(revoke(after));
            d
        };
        // A link made while its predecessor was live stands after the key ended.
        assert!(matches!(
            verify_row_statement(&st, &dir(T0 + 100)),
            Verdict::Valid(_)
        ));
        // Made at or after the predecessor's own bound: rotation_after_revocation.
        let v = verify_row_statement(&st, &dir(rotate_at));
        assert_eq!(v, Verdict::Invalid(Invalid::RotationAfterRevocation));
        let Verdict::Invalid(i) = v else { panic!() };
        assert_eq!(
            (i.token(), i.detail()),
            (Some("kid_not_of_iss"), Some("rotation_after_revocation"))
        );
    }

    /// A record of the key is held and none covers the statement's instant:
    /// the signature is checked under the known key first (CIRISPersist's
    /// review), so a bad one is refused, and only a good one waits.
    #[test]
    fn a_bad_signature_under_a_known_key_is_refused_not_held() {
        let node = key(7);
        let mut d = KeyRecordDirectory::new();
        d.insert(signed_record(
            &node,
            &node,
            &rec(&node, &["node"], Some(T0 + 1000)),
        ));
        let iss = identity_ref(&thumbprint(node.public_key()));
        let p = Value::Map(vec![(t("asserted_at"), Value::Uint(T0 + 5000))]);
        let good = sign_placed(
            &node,
            &iss,
            "s",
            "scores",
            "evidence:.suite:.kind:.cell:.prefix",
            &p,
            vec![],
        )
        .unwrap();
        assert!(matches!(
            verify_row_statement(&good, &d),
            Verdict::Waiting { missing } if matches!(missing[..], [MissingKey::CoveringRecord { .. }])
        ));
        let mut bad = good.clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert_eq!(
            verify_row_statement(&bad, &d),
            Verdict::Invalid(super::super::Invalid::BadSignature)
        );
    }

    /// A trace is the agent's own (CC 3.1.5): signed under a key whose own
    /// record covering the instant names `agent` it reads; under a node's
    /// key it is `trace_signer_not_agent`; under raw keys no role is known
    /// and nothing is refused on it.
    #[test]
    fn trace_signer_must_be_agent() {
        use std::collections::BTreeMap;
        let agent = key(11);
        let node = key(12);
        let mut d = KeyRecordDirectory::new();
        for (k, role) in [(&agent, "agent"), (&node, "node")] {
            d.insert(signed_record(k, k, &rec(k, &[role], Some(T0 + 10_000))))
                .unwrap();
        }
        let trace = |k: &CompositeSigningKey| {
            let iss = identity_ref(&thumbprint(k.public_key()));
            let p = Value::Map(vec![
                (t("dimension"), t("trace:complete:v1")),
                (
                    t("trace"),
                    Value::Map(vec![(t("trace_level"), t("generic"))]),
                ),
                (t("run_kind"), t("production")),
                (t("asserted_at"), Value::Uint(T0 + 10)),
            ]);
            sign_placed(k, &iss, &iss, "scores", "trace:.form:.version", &p, vec![]).unwrap()
        };
        assert!(matches!(
            verify_row_statement(&trace(&agent), &d),
            Verdict::Valid(_)
        ));
        let by_node = trace(&node);
        let refused = verify_row_statement(&by_node, &d);
        assert_eq!(
            refused,
            Verdict::Invalid(super::super::Invalid::TraceSignerNotAgent)
        );
        if let Verdict::Invalid(i) = refused {
            assert_eq!(i.token(), Some("trace_signer_not_agent"));
        }
        let raw: BTreeMap<Digest32, CompositePublicKey> =
            [(thumbprint(node.public_key()), node.public_key().clone())].into();
        assert!(matches!(
            verify_row_statement(&by_node, &raw),
            Verdict::Valid(_)
        ));
    }
}
