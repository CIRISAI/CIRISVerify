//! The edition-2 signed row (CC 2.6.1, rc20; CIRISVerify#326 / #338).
//!
//! A row statement is one COSE_Sign1 (RFC 9052 §4.2, tag 18) over a
//! deterministically encoded payload ([`crate::cde`]), signed with the
//! composite ML-DSA-65-Ed25519 ([`ciris_crypto::composite`]). This module
//! reads one statement: it checks every structural rule of
//! `manifests/signed_object_v2.cddl` that needs no family model, finds the
//! signer's key by `kid`, verifies the signature over the Sig_structure, and
//! computes the row id and the statement id.
//!
//! The answer has three forms, as CC 2.6.1 states: [`Verdict::Valid`](crate::edition2::Verdict::Valid),
//! [`Verdict::Invalid`](crate::edition2::Verdict::Invalid) (final under a held key; a structural fault is
//! Invalid whatever keys are held) and [`Verdict::Waiting`](crate::edition2::Verdict::Waiting) on a key the
//! reader does not hold. Waiting is never counted.
//!
//! Not checked here, because each needs the family model or another row:
//! `dimension` resolving to the family, the second-consent role of an `iss`
//! that is not the payload's `author`, the `author` column (authored vs
//! counted), the disclosure digests against `redacted_claim_keys`, and the
//! key record's own validity. The verified statement carries what a caller
//! needs to apply them.
//!
//! Pure: no clock, no randomness, no I/O.

// The accord halt rows of edition 2 (CC 4.2.1.1, 4.2.1.3).
pub mod accord_halt;
pub mod blind;
// The `ciris-binary-manifest/1` blob a build row cites (FSD-008 §6); not a
// signed object.
pub mod build_manifest;
// Whether a build pipeline's manifest row stands (FSD-008 Phase 1b).
pub mod build_standing;
// The chunk manifest of a public file, version 1 (CC 3.1.3.4); not a signed
// object.
pub mod chunk_manifest;
// The one strict-majority count and the one in-force decision of a counted
// conferral, over plain ids.
pub mod count;
pub mod disclosure;
pub mod family;
pub mod family_shapes;
// The `ciris-file-manifest/1` blob a file-tree manifest row cites (CC 3.1.2.1);
// not a signed object.
pub mod fedcode;
pub mod file_manifest;
// Whether the files under a directory are the files a `ciris-file-manifest/1`
// blob lists. `std` tier: it reads the file system.
#[cfg(feature = "std")]
pub mod file_tree;
// The `ceg-genesis-bundle/2` reader (CC 2.6.1.11). `std` tier: its custody
// gate parses X.509 attestation chains.
#[cfg(feature = "std")]
pub mod genesis;
pub mod group;
// A pipeline's installer row and the bytes it names (CC 3.1.2.1).
pub mod installer;
pub mod keys;
pub mod leaf_vouch;
pub mod receipt;
pub mod recovery;
pub mod room;
pub mod root_fold;
pub mod stream_head;

use crate::cde::{self, Value};
use crate::prelude::*;
use ciris_crypto::composite::{CompositePublicKey, COSE_ALG, SIGNATURE_LEN};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// The refusal token of a payload that breaks its family's rule (CC 2.6.1.4).
pub const EDITION2_PAYLOAD_INVALID: &str = "edition2_payload_invalid";
/// The constant `cty` of a row (CC 2.6.1.3).
pub const ROW_CTY: &str = "application/vnd.ciris.row+cbor";
/// The `typ` of a row.
pub const ROW_TYP: &str = "ceg-row/2";
/// The edition carried in the CWT claims.
pub const EDITION: u64 = 2;
/// The prefix of every identity reference (RFC 9679 §5.7, sha-256).
pub const IDENTITY_REF_PREFIX: &str = "urn:ietf:params:oauth:ckt:sha-256:";
/// The most row-refs `refs.trusted_through` holds, on any row (CC rc22).
pub const TRUSTED_THROUGH_MAX: usize = 64;
/// The most row-refs `refs.also.ack` holds, on any row (CC rc22).
pub const ACK_MAX: usize = 256;
/// The row types.
pub const ROW_TYPES: [&str; 5] = [
    "scores",
    "delegates_to",
    "supersedes",
    "withdraws",
    "recants",
];
/// The composer row types (CC 2.4.1): a row that acts on the row it names in
/// `refs.target` and carries no content of its own. A composer scores nothing
/// and carries no `dimension`; its leaf, and so its authorship, are its
/// target's. `supersedes` is not one: it replaces its target with a full
/// statement of its own, `dimension` included, and is read by its own leaf.
pub const COMPOSER_ROW_TYPES: [&str; 2] = ["withdraws", "recants"];

/// The verb of a row of this type, as the family model names it (CC 2.4: a
/// row's verb is read from its type and from nothing else). `None` for a type
/// that is none of the five.
#[must_use]
pub fn row_verb(row_type: &str) -> Option<&'static str> {
    Some(match row_type {
        "scores" => "attest",
        "delegates_to" => "authorize",
        "supersedes" => "replace",
        "withdraws" => "withdraw",
        "recants" => "recant",
        _ => return None,
    })
}

/// Whether `row_type` is a composer ([`COMPOSER_ROW_TYPES`]).
#[must_use]
pub fn is_composer(row_type: &str) -> bool {
    COMPOSER_ROW_TYPES.contains(&row_type)
}

const H_ALG: i64 = 1;
const H_CTY: i64 = 3;
const H_KID: i64 = 4;
const H_CWT: i64 = 15;
const H_TYP: i64 = 16;
const H_SD_CLAIMS: i64 = 17;
const H_ROW_TYPE: i64 = -70001;
const H_FAMILY: i64 = -70002;
const C_ISS: i64 = 1;
const C_SUB: i64 = 2;
const C_EXP: i64 = 4;
const C_NBF: i64 = 5;
const C_IAT: i64 = 6;
const C_EDITION: i64 = -70003;
const HASH_ALG_SHA256: i64 = -16;
const TAG_COSE_SIGN1: u64 = 18;
const TAG_REDACTED_ELEMENT: u64 = 60;
const SIMPLE_REDACTED_KEYS: u8 = 59;

/// A 32-byte digest named in the `[-16, digest]` form.
pub type Digest32 = [u8; 32];

/// The strict majority of a standing roster of `n` (CC 4.2.6): the least
/// count `m` with `2·m > n`, that is `floor(n / 2) + 1`. There is no minimum
/// roster.
#[must_use]
pub const fn strict_majority(n: usize) -> usize {
    n / 2 + 1
}

/// Whether `yes` distinct voices are a strict majority of a standing roster
/// of `n` (CC 4.2.6): `2·yes > n`.
#[must_use]
pub const fn is_strict_majority(yes: usize, n: usize) -> bool {
    yes > n / 2
}

/// The floor beside a trust root's strict majority: `min(2, seats)` distinct
/// voices, `seats` the distinct holders the counted bundle (or fold) lists,
/// live or not. One voice never decides who is in a room, whatever the size
/// (the Constitution's ruling of 2026-12-02); a roster listing one holder
/// passes on that one voice.
#[must_use]
pub const fn root_floor(seats: usize) -> usize {
    if seats < 2 {
        seats
    } else {
        2
    }
}

/// Whether `yes` distinct voices meet a trust root's count over a live base
/// of `n` holders out of `seats` listed: a strict majority of the base and at
/// least [`root_floor`]`(seats)` voices. The count of a later genesis bundle
/// (each named predecessor), of a grant, and of the fold's reads; not of a
/// halt, nor of a holder's own recovery.
#[must_use]
pub const fn meets_root_count(yes: usize, n: usize, seats: usize) -> bool {
    is_strict_majority(yes, n) && yes >= root_floor(seats)
}

/// Why a statement is Invalid. Structural reasons are named so a producer can
/// find its fault; a failed signature is one reason and does not say which
/// half failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Invalid {
    /// The bytes, the protected header or the payload are not the
    /// deterministic encoding of their value.
    NotDeterministic {
        /// Which part.
        part: &'static str,
        /// The codec's reason.
        error: cde::CdeError,
    },
    /// Not a tag-18 COSE_Sign1 of four members.
    NotCoseSign1,
    /// A member is missing, of the wrong type, or out of its range.
    Malformed {
        /// The member, as the CDDL names it.
        member: &'static str,
    },
    /// A member the protected header, the CWT claims or `refs` does not admit.
    UnexpectedMember {
        /// Where.
        within: &'static str,
    },
    /// The payload states a `valid_until` that is not later than its
    /// `asserted_at` (CC 2.6.1.8 step 4; a span covers
    /// `[asserted_at, valid_until)`, so it would cover no instant).
    ValidUntilNotAfterAssertedAt,
    /// `iat` is not `floor(asserted_at / 1000)`, or `nbf` / `exp` disagree
    /// with `valid_from` / `valid_until`.
    TimeDisagreement {
        /// The claim.
        claim: &'static str,
    },
    /// A set in `refs` is unsorted or repeats an element.
    SetOrder {
        /// The member.
        member: &'static str,
    },
    /// The held key under `kid` does not have that thumbprint.
    KidMismatch,
    /// The composite signature does not verify.
    BadSignature,
    /// The signer's key record is Invalid.
    KeyNotValid,
    /// A disclosure opens no digest the payload carries, opens one already
    /// opened, or repeats a member its map already holds.
    DisclosureUnmatched,
    /// A redaction digest appears twice.
    DuplicateDigest,
    /// Header -70002 names no family the CC namespace registry registers.
    UnregisteredFamily,
    /// `dimension` resolves to a family other than header -70002.
    DimensionFamily,
    /// The CC matcher refuses `dimension`; the manifest's token.
    DimensionRefused {
        /// `_meta.case_rule.refusal_tokens` value.
        token: &'static str,
    },
    /// `dimension` is open vocabulary: no registered family claims it.
    DimensionUnregistered,
    /// `kid_not_of_iss`: the signing key is not a key of the CWT `iss`. It is
    /// neither the key `iss` names (the issuer's genesis key) nor one the key
    /// directory proves the issuer's by a rotation chain from that genesis
    /// key ([`KeyDirectory::key_of`]; CC 2.6.1.7, CC 2.4.1.1, CC 3.1.3).
    KidNotOfIss,
    /// `recovery_key_is_not_a_signer`: the signing key is a recovery key, one
    /// a bundle on the reader's anchored line commits to, whose held record
    /// is filed under the committing holder
    /// ([`KeyDirectory::recovery_key_holders`]; CC 2.6.1.7, CC 4.2.6).
    /// Refused whatever `iss` the statement states; the key's own
    /// `key:record` filed under a committing holder is admitted.
    RecoveryKeyIsNotASigner,
    /// `kid_not_of_iss`, detail `statement_after_revocation`: the signing key
    /// revoked itself (`key:revocation:v1` signed by the key, CC 2.4.1.1), and
    /// the statement's `asserted_at` is not before the key's effective
    /// `revoked_after` (the least over its own revocations, an absent member
    /// revoking all). Final: nothing revives a key. A read-time reading, only
    /// under a directory holding the revocation
    /// ([`keys::KeyRecordDirectory::insert_revocation`]), never a refusal of
    /// admission (CC 2.4.1.1, CC 2.7): a store's door holds no revocations
    /// and takes whether the row counts from the kernel's key view. The
    /// detail is provisional until CIRISConstitution names it at the rc23 cut.
    StatementAfterRevocation,
    /// `kid_not_of_iss`, detail `rotation_after_revocation`: the signing key
    /// is reached only through a rotation whose predecessor key revoked itself
    /// at or before the rotation's `asserted_at` (CC 2.6.1.7, CC 2.4.1.1).
    RotationAfterRevocation,
    /// `kid_not_of_iss`, detail `machine_key_under_person`: a held row binds
    /// the signing key under `iss`, a person's, in a machine's place (CC
    /// 2.6.1.7, CC 2.4.1.1): that row is the key's own word that it is a
    /// `node`'s or an `agent`'s, or has that word in its past. A word held
    /// beside the row refuses nothing.
    ///
    /// Not final, as [`Invalid::KidNotOfIss`] is not: a row held later that
    /// binds the key with no such word in its past lifts it, so a store keeps
    /// the statement. Through 27.4.0 this was documented as final. The detail
    /// is this reader's name for it.
    MachineKeyUnderPerson,
    /// `body_number_unrepresentable`: a number in the payload outside
    /// `body-decimal` and CBOR's integer range, such as a bignum (CC 2.6.1.4).
    BodyNumberUnrepresentable,
    /// `dial_hint_malformed`: a `dial_hints` entry of a known type whose body
    /// breaks that type's rule (CC 3.3.6.1, the CC 2.6.8 hint bodies).
    DialHintMalformed,
    /// `group_id_not_of_founding`: a first `group:roster` version whose
    /// `group` is not the id derived from its own founding (its kind, its
    /// members' keys, its `founded_at` and its nonce; [`group`]).
    GroupIdNotOfFounding,
    /// `trusted_through_too_many`: `refs.trusted_through` holds more than 64
    /// row-refs ([`TRUSTED_THROUGH_MAX`]; on any row that carries it).
    TrustedThroughTooMany,
    /// `keeps_cites_no_end`: the fold's reason for a `membership:keeps` row
    /// that cites no removal or resignation row of that member, or more than
    /// one (CC 3.1.3.2). It concludes nothing and is no refusal, so no reader
    /// here returns this variant: a keeps row that cites no row at all reads
    /// [`Invalid::PayloadInvalid`] ([`family_shapes`]).
    KeepsCitesNoEnd,
    /// `ack_names_too_many`: `refs.also.ack` holds more than 256 row-refs
    /// ([`ACK_MAX`]; on any row that carries it).
    AckNamesTooMany,
    /// `trust_accepts_classes_malformed`: a `trust:accepts` edge whose
    /// `trust_classes` is not a non-empty sorted set of text with no repeat
    /// ([`family_shapes`]; CC 4.4.3.34).
    TrustAcceptsClassesMalformed,
    /// `trust_accepts_depth_out_of_range`: a `trust:accepts` edge whose
    /// `trust_depth` is not an integer in `0..=5` ([`family_shapes`];
    /// CC 4.4.3.34).
    TrustAcceptsDepthOutOfRange,
    /// `leaf_vouch_presentation_invalid`: an `mls:leaf_vouch` row whose
    /// `leaves` array is not of length exactly 1, 8 or 32, or one presented
    /// at a room's door with no entry or more than one disclosed
    /// ([`family_shapes`], [`leaf_vouch`]; CC 5.1).
    LeafVouchPresentationInvalid,
    /// `trace_field_shape_violation`: a `trace:complete` row off the shape
    /// of CC 3.1.5 (exactly one of a `trace` map and a `trace_manifest:v1`
    /// `manifest`, `run_kind` one of the six, `refs` naming `head`), naming
    /// the member ([`family_shapes::check_trace_complete`]). Refused, never
    /// truncated.
    TraceFieldShape {
        /// The member, as the CDDL names it.
        member: &'static str,
    },
    /// `trace_signer_not_agent`: a `trace:complete` row whose signing key's
    /// own key record covering the row's instant does not name `agent`
    /// (CC 3.1.5: a trace is the agent's own). Read only where the directory
    /// knows the key's roles ([`KeyDirectory::identity_types_at`]).
    TraceSignerNotAgent,
    /// `room_binding_ml_kem_768_reuse`: the ML-KEM-768 half of an
    /// occurrence's `room_binding_xwing_pubkey` equals that half of another
    /// KEM key on the row (CC 3.3.6.1).
    RoomBindingMlKem768Reuse,
    /// `room_binding_x25519_reuse`: the X25519 half of an occurrence's
    /// `room_binding_xwing_pubkey` equals that half of another KEM key on
    /// the row, or the transport X25519 key (CC 3.3.6.1).
    RoomBindingX25519Reuse,
    /// `blind_member_sealed`: the row carries clear a member its family
    /// blinds, by the family model's blind column ([`blind`]; CC 2.6.1.10).
    BlindMemberSealed {
        /// The member, as the model names it (`body.note`).
        member: &'static str,
    },
    /// `edition2_payload_invalid`: the payload breaks its family's rule of
    /// CC 2.6.1.4 (the payload tables and CC 3.1.3.4's small file in its
    /// row), at step 3 of CC 2.6.1.8.
    PayloadInvalid {
        /// The member off its rule.
        member: &'static str,
    },
}

impl Invalid {
    /// The stable refusal token, where this reader names one.
    #[must_use]
    pub fn token(&self) -> Option<&'static str> {
        match self {
            Self::KidNotOfIss
            | Self::StatementAfterRevocation
            | Self::RotationAfterRevocation
            | Self::MachineKeyUnderPerson => Some("kid_not_of_iss"),
            Self::RecoveryKeyIsNotASigner => Some("recovery_key_is_not_a_signer"),
            Self::ValidUntilNotAfterAssertedAt => Some("valid_until_not_after_asserted_at"),
            Self::BodyNumberUnrepresentable => Some("body_number_unrepresentable"),
            Self::DialHintMalformed => Some("dial_hint_malformed"),
            Self::GroupIdNotOfFounding => Some("group_id_not_of_founding"),
            Self::TrustedThroughTooMany => Some("trusted_through_too_many"),
            Self::KeepsCitesNoEnd => Some(family_shapes::KEEPS_CITES_NO_END),
            Self::AckNamesTooMany => Some("ack_names_too_many"),
            Self::TrustAcceptsClassesMalformed => Some("trust_accepts_classes_malformed"),
            Self::TrustAcceptsDepthOutOfRange => Some("trust_accepts_depth_out_of_range"),
            Self::LeafVouchPresentationInvalid => Some("leaf_vouch_presentation_invalid"),
            Self::TraceFieldShape { .. } => Some("trace_field_shape_violation"),
            Self::TraceSignerNotAgent => Some("trace_signer_not_agent"),
            Self::RoomBindingMlKem768Reuse => Some("room_binding_ml_kem_768_reuse"),
            Self::RoomBindingX25519Reuse => Some("room_binding_x25519_reuse"),
            Self::BlindMemberSealed { .. } => Some(blind::BLIND_MEMBER_SEALED),
            Self::PayloadInvalid { .. } => Some(EDITION2_PAYLOAD_INVALID),
            _ => None,
        }
    }

    /// The detail beside the token, where this reader names one.
    #[must_use]
    pub fn detail(&self) -> Option<&'static str> {
        match self {
            Self::StatementAfterRevocation => Some("statement_after_revocation"),
            Self::RotationAfterRevocation => Some("rotation_after_revocation"),
            Self::MachineKeyUnderPerson => Some("machine_key_under_person"),
            _ => None,
        }
    }
}

/// The answer for one statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Every rule here holds and the signature verifies.
    Valid(Box<VerifiedRow>),
    /// A rule fails.
    Invalid(Invalid),
    /// The structure holds but the signer's key is not held.
    Waiting {
        /// The keys the reader would need, deepest first.
        missing: Vec<MissingKey>,
    },
}

/// A key a Waiting statement needs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum MissingKey {
    /// A composite key, by its thumbprint: no record of it is held.
    Kid(Digest32),
    /// The proof that the key `kid` is a key of the issuer whose genesis key
    /// is `iss`, where no row held names it: the key is unproven with what is
    /// held, and nothing held disproves it (CIRISConstitution's ruling for
    /// CC 2.6.1.7 step 8, 2026-11-29). Ask again when a key record, an
    /// occurrence or a rotation of `iss` is held. A door holds the statement
    /// and presents it to nobody meanwhile; only a disproof is Invalid
    /// `kid_not_of_iss`.
    Proof {
        /// The signing key's thumbprint.
        kid: Digest32,
        /// The thumbprint inside the statement's `iss`.
        iss: Digest32,
    },
    /// A record of the key `kid` that covers the instant `at_ms`. A record of
    /// the key is held, but it ends (`valid_until`) before `at_ms`; a row whose
    /// signed instant no held record of its key covers is retryable (CC
    /// 2.4.1.1), so what is missing is a newer record of that key.
    CoveringRecord {
        /// The thumbprint of the key.
        kid: Digest32,
        /// The instant to cover, POSIX ms.
        at_ms: u64,
    },
    /// A key record, by its row id, that a held rotation record names in
    /// `refs.target` as its predecessor's record: the link of the issuer's
    /// rotation chain that is not held (CC 2.4.1.1).
    Record(Digest32),
    /// The bundle in force of an accord lineage the reader holds, by its
    /// object id, when it is not held: a key it may seat for an issuer waits
    /// on it (CC 2.6.1.7 way (c)).
    Bundle(Digest32),
    /// A key record or seat binding, by its row id, that states no
    /// `cohort_scope`: it waits on a genesis bundle Valid under the reader's
    /// anchor that names it, which places it at `federation` (CC 2.6.1.11).
    /// Only the rows a lineage's first bundle names may be unplaced; nothing
    /// ends the wait, and a waiting row is discarded as any other is.
    Placement(Digest32),
    /// A row, by its row id, that another row names and the reader does not
    /// hold: the row a composer names in `refs.target`, whose leaf decides
    /// the composer's authorship, when the caller supplies no
    /// [`family::TargetRow`] for it; or a row that an owner's add of a key to
    /// an agent cites under `refs.also.cites`, which may be the owner-binding
    /// the add stands on (CC 2.6.1.7).
    Row(Digest32),
    /// A voice of a held row that is not held: the statement by `kid` over
    /// the row `row`. A counted row gains voices without changing its row
    /// id (CC 2.6.1.9), so a voice not held is waited on, never refused:
    /// a rotation record's new key (possession) or predecessor key, the
    /// predecessor's own statement over the record a rotation names, a voice
    /// of an occurrence (the bound key's own, the identity's, or on an
    /// agent's occurrence its owner's), or a voice of the owner-binding such
    /// an occurrence cites (the owner's, or the cosign of the agent's own
    /// key). Where the voice is an identity's, `kid` is the thumbprint
    /// inside that identity's reference: any key of it may sign.
    Voice {
        /// The thumbprint of the key whose statement is missing.
        kid: Digest32,
        /// The row id it would be over.
        row: Digest32,
    },
}

/// What a reader knows of the key under a `kid`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum KeyLookup {
    /// The key is held and in force.
    Held(Box<CompositePublicKey>),
    /// Nothing is known of it.
    NotHeld,
    /// Its key record waits on other keys, or no held record of it covers
    /// the statement's instant.
    Waiting(Vec<MissingKey>),
    /// Its key record is Invalid.
    Invalid,
    /// The key is held, and it revoked itself at or before the statement's
    /// instant (CC 2.4.1.1): the signature is checked under it, and the
    /// statement is then `kid_not_of_iss` ([`Invalid::StatementAfterRevocation`]).
    Revoked(Box<CompositePublicKey>),
    /// A record of the key is held and none covers the statement's instant:
    /// the key is known, so the reader checks the signature under it first,
    /// and a statement that verifies then waits on `missing` (a covering
    /// record, retryable, CC 2.4.1.1). A bad signature under a known key is
    /// refused, never held.
    Uncovered {
        /// The key a held record of it records.
        key: Box<CompositePublicKey>,
        /// What the statement waits on.
        missing: Vec<MissingKey>,
    },
}

/// What a valid row statement says, for the family-level rules a caller applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRow {
    /// The row id (CC 2.6.1.5), the same for every voice of the row.
    pub row_id: Digest32,
    /// The statement id, naming this one voice.
    pub statement_id: Digest32,
    /// The signer's key thumbprint.
    pub kid: Digest32,
    /// The CWT `iss`.
    pub iss: String,
    /// The CWT `sub`.
    pub sub: String,
    /// The header's row type (-70001).
    pub row_type: String,
    /// The header's family id (-70002).
    pub family: String,
    /// The payload's `author`, if present.
    pub author: Option<String>,
    /// The payload's `asserted_at`, POSIX milliseconds.
    pub asserted_at: u64,
    /// The decoded payload.
    pub payload: Value,
    /// The disclosures presented beside the statement, each opened against
    /// a digest the payload (or an earlier disclosure) carries.
    pub disclosures: Vec<disclosure::Disclosed>,
}

/// Whether a held key is a key of an issuer, as a [`KeyDirectory`] knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyOf {
    /// The directory proves the key is the issuer's: a rotation chain from
    /// the issuer's genesis key reaches it, or a roster seats it for that
    /// issuer.
    Yes,
    /// It does not: a row the key itself signed, which would link it to the
    /// issuer, fails or is contested on what is held, or the directory is one
    /// of bare keys and has nothing to prove it by. Not final: a row that
    /// links the key, held later, proves it.
    No,
    /// A link of the chain is not held; the statement waits on it.
    Waiting(Vec<MissingKey>),
    /// The one way that reaches the issuer passes through a rotation made at
    /// or after its predecessor key's own `revoked_after`
    /// ([`Invalid::RotationAfterRevocation`]).
    RotationAfterRevocation,
    /// A held row binds the key under the issuer, a person, in a machine's
    /// place: the row is the key's own word that it is a `node`'s or an
    /// `agent`'s, or has that word in its past, and such a key is never bound
    /// under a person (CC 2.4.1.1, CC 2.6.1.7;
    /// [`Invalid::MachineKeyUnderPerson`]). As for [`KeyOf::No`], a row that
    /// links the key, held later, proves it: one with no such word in its
    /// past.
    MachineKeyOfPerson,
}

/// The keys a reader holds, by thumbprint.
///
/// A row statement reads Valid only if its signing key is a key of its
/// `iss` (`kid_not_of_iss`). The reader checks the self case itself: `kid`
/// equals the thumbprint inside `iss` (a genesis key, a room key, any key
/// signing as itself). Every other case is [`KeyDirectory::key_of`]'s.
pub trait KeyDirectory {
    /// What is known of the key whose RFC 9679 thumbprint is `kid`, for a
    /// statement asserted at `asserted_at` (POSIX ms).
    fn lookup(&self, kid: &Digest32, asserted_at: u64) -> KeyLookup;

    /// Is the key `kid` a key of the issuer whose genesis key's thumbprint is
    /// `iss` (the thumbprint inside the CWT `iss`, CC 2.6.1.7)? Asked only
    /// after the signature under `kid` verified, and only when `kid != iss`.
    ///
    /// The default answers [`KeyOf::No`]: a directory of raw keys proves no
    /// key another identity's, so under it a key signs only as itself.
    fn key_of(&self, kid: &Digest32, iss: &Digest32) -> KeyOf {
        let _ = (kid, iss);
        KeyOf::No
    }

    /// [`KeyDirectory::key_of`] for a statement asserted at `at` (POSIX
    /// ms), the question step 8 asks. A way that turns on the instant, an
    /// occurrence covering it (CC 2.6.1.7 way (d)), answers here; the
    /// default ignores the instant and answers [`KeyDirectory::key_of`].
    fn key_of_at(&self, kid: &Digest32, iss: &Digest32, at: u64) -> KeyOf {
        let _ = at;
        self.key_of(kid, iss)
    }

    /// Does a genesis bundle Valid under the reader's anchor name the row
    /// `row_id`, placing it at `federation` though it states no
    /// `cohort_scope` (CC 2.6.1.11)? Asked only of an unplaced key record or
    /// seat binding. The default answers no: such a row waits
    /// ([`MissingKey::Placement`]).
    fn placed_by_genesis(&self, row_id: &Digest32) -> bool {
        let _ = row_id;
        false
    }

    /// The roles (`identity_type`) of the key `kid` at `at` (POSIX ms), from
    /// its own key records covering that instant (`[asserted_at,
    /// valid_until)`), or `None` where the directory knows none. Asked of a
    /// `trace:complete` row's signer (`trace_signer_not_agent`, CC 3.1.5).
    /// The default knows none: a directory of raw keys refuses no trace on
    /// its signer's roles.
    fn identity_types_at(&self, kid: &Digest32, at: u64) -> Option<Vec<String>> {
        let _ = (kid, at);
        None
    }

    /// The holders (genesis thumbprints) that make `kid` a recovery key:
    /// each committing holder whose commitment, in a bundle on the reader's
    /// anchored line with its count met, is over `kid`, where a held record
    /// of `kid` is filed under that holder's identity (CC 2.6.1.7, CC
    /// 4.2.6). Empty: not a recovery key. Asked after the signature under
    /// `kid` verified. A row statement such a key signs is refused,
    /// [`Invalid::RecoveryKeyIsNotASigner`], whatever `iss` it states, but
    /// its own `key:record` filed under a committing holder, read as its
    /// proof of possession and cited by a recovery. The default knows none.
    fn recovery_key_holders(&self, kid: &Digest32) -> Vec<Digest32> {
        let _ = kid;
        Vec::new()
    }
}

impl KeyDirectory for BTreeMap<Digest32, CompositePublicKey> {
    fn lookup(&self, kid: &Digest32, _asserted_at: u64) -> KeyLookup {
        self.get(kid)
            .cloned()
            .map_or(KeyLookup::NotHeld, |k| KeyLookup::Held(Box::new(k)))
    }
    // `key_of`: the default. Raw keys carry no owner, so only the self case holds.
}

/// The family prefixes of an accord invocation (`accord:invoke:{kind}:...`,
/// all three kinds) and an accord lifecycle row (`accord:lifecycle:...`):
/// closed payloads that state no `cohort_scope` and are read at `federation`
/// (CC 2.6.1.11 at pre12).
pub const ACCORD_PREFIXES: [&str; 2] = ["accord:invoke:", "accord:lifecycle:"];

/// The families whose rows may state no `cohort_scope` and wait on a genesis
/// bundle that names them (CC 2.6.1.11): a key record and a seat binding.
pub const UNPLACED_MAY_WAIT: [&str; 2] = [keys::KEY_RECORD_FAMILY, "identity:occurrence"];

/// The AKP COSE_Key of a composite public key, `{1: 7, 3: -70100, -1: pub}`.
#[must_use]
pub fn cose_key(pk: &CompositePublicKey) -> Value {
    Value::Map(vec![
        (Value::int(1), Value::Uint(7)),
        (Value::int(3), Value::int(COSE_ALG)),
        (Value::int(-1), Value::Bytes(pk.as_bytes().to_vec())),
    ])
}

/// The RFC 9679 thumbprint of a composite key: SHA-256 over the deterministic
/// encoding of its required members (kty, alg, pub), the key's `kid`.
#[must_use]
pub fn thumbprint(pk: &CompositePublicKey) -> Digest32 {
    Sha256::digest(cde::encode(&cose_key(pk))).into()
}

/// The identity reference of a thumbprint (RFC 9679 §5.7).
#[must_use]
pub fn identity_ref(thumbprint: &Digest32) -> String {
    use base64::Engine as _;
    let mut s = String::from(IDENTITY_REF_PREFIX);
    s.push_str(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(thumbprint));
    s
}

/// The thumbprint inside an identity reference: the inverse of
/// [`identity_ref`], `None` for anything [`identity_ref`] would not produce.
#[must_use]
pub fn identity_ref_thumbprint(s: &str) -> Option<Digest32> {
    use base64::Engine as _;
    let t = s.strip_prefix(IDENTITY_REF_PREFIX)?;
    let b = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(t)
        .ok()?;
    let d: Digest32 = b.try_into().ok()?;
    (identity_ref(&d) == s).then_some(d)
}

/// Does `s` match the CDDL `identity-ref`?
#[must_use]
pub fn is_identity_ref(s: &str) -> bool {
    let Some(t) = s.strip_prefix(IDENTITY_REF_PREFIX) else {
        return false;
    };
    let b = t.as_bytes();
    b.len() == 43
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_')
        && b"AEIMQUYcgkosw048".contains(&b[42])
}

/// Does `s` match the CDDL `family-id`?
#[must_use]
pub fn is_family_id(s: &str) -> bool {
    !s.is_empty()
        && s.split(':').all(|seg| {
            let b = seg.as_bytes();
            let head =
                |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'.';
            !b.is_empty() && head(b[0]) && b[1..].iter().all(|&c| head(c) || c == b'-')
        })
}

fn hash_digest(d: &Digest32) -> Value {
    Value::Array(vec![Value::int(HASH_ALG_SHA256), Value::Bytes(d.to_vec())])
}

fn sha256_cde(v: &Value) -> Digest32 {
    Sha256::digest(cde::encode(v)).into()
}

/// The row id: SHA-256 over `["CEG-row/2", type, family, sub, author / null, payload]`.
#[must_use]
pub fn row_id(
    row_type: &str,
    family: &str,
    sub: &str,
    author: Option<&str>,
    payload: &[u8],
) -> Digest32 {
    sha256_cde(&Value::Array(vec![
        Value::Text("CEG-row/2".into()),
        Value::Text(row_type.into()),
        Value::Text(family.into()),
        Value::Text(sub.into()),
        author.map_or(Value::Null, |a| Value::Text(a.into())),
        Value::Bytes(payload.to_vec()),
    ]))
}

/// The statement id: SHA-256 over `["CEG-statement-id/2", protected, payload]`.
#[must_use]
pub fn statement_id(protected: &[u8], payload: &[u8]) -> Digest32 {
    sha256_cde(&Value::Array(vec![
        Value::Text("CEG-statement-id/2".into()),
        Value::Bytes(protected.to_vec()),
        Value::Bytes(payload.to_vec()),
    ]))
}

/// The COSE Sig_structure for a Sign1 with empty external_aad.
#[must_use]
pub fn sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    cde::encode(&Value::Array(vec![
        Value::Text("Signature1".into()),
        Value::Bytes(protected.to_vec()),
        Value::Bytes(Vec::new()),
        Value::Bytes(payload.to_vec()),
    ]))
}

fn malformed(member: &'static str) -> Invalid {
    Invalid::Malformed { member }
}

fn digest32(v: &Value, member: &'static str) -> Result<Digest32, Invalid> {
    v.as_bytes()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or(malformed(member))
}

/// Admit exactly the integer labels `allowed`, each at most once (the codec
/// already refuses duplicates), with `required` all present.
fn check_labels(
    m: &[(Value, Value)],
    required: &[i64],
    optional: &[i64],
    within: &'static str,
) -> Result<(), Invalid> {
    for (k, _) in m {
        match k.as_i64() {
            Some(l) if required.contains(&l) || optional.contains(&l) => {},
            _ => return Err(Invalid::UnexpectedMember { within }),
        }
    }
    for r in required {
        if !m.iter().any(|(k, _)| k.as_i64() == Some(*r)) {
            return Err(Invalid::UnexpectedMember { within });
        }
    }
    Ok(())
}

/// The refusal of a `ceg-value` that did not decode. A bignum CBOR has an
/// integer for reads as the tag it is, one no `ceg-value` carries
/// (`malformed:ceg-value`, CC 2.6.1.4); every other fault is the encoding's.
fn ceg_value_fault(part: &'static str, error: cde::CdeError) -> Invalid {
    match error {
        cde::CdeError::BignumNotShortest => malformed("ceg-value"),
        error => Invalid::NotDeterministic { part, error },
    }
}

/// `ceg-value`: no null; no tag except 60 over a 32-byte digest as an array
/// element and 4, a `body-decimal` `[exponent: nint, mantissa: int]` with a
/// mantissa not divisible by 10 (CC 2.6.1.4); simple(59) only as a map key
/// over a non-empty array of digests. A bignum (tag 2 or 3) beyond eight
/// bytes, alone or as a decimal's mantissa, is a number outside CBOR's
/// integer range: `body_number_unrepresentable`; a smaller one is refused as
/// any other tag ([`ceg_value_fault`]). A tag 4 that is not normalised never
/// reaches here: it is a second encoding, refused at decode (step 3).
fn check_ceg_value(v: &Value, in_array: bool) -> Result<(), Invalid> {
    match v {
        Value::Uint(_) | Value::Nint(_) | Value::Bytes(_) | Value::Text(_) | Value::Bool(_) => {
            Ok(())
        },
        Value::Array(a) => a.iter().try_for_each(|x| check_ceg_value(x, true)),
        Value::Map(m) => check_ceg_map(m),
        Value::Tag(TAG_REDACTED_ELEMENT, x) if in_array => {
            digest32(x, "redacted-element").map(|_| ())
        },
        Value::Tag(cde::TAG_DECIMAL, x) if cde::decimal_is_normal(x) => Ok(()),
        Value::Tag(cde::TAG_DECIMAL, x) if cde::decimal_is_bignum(x) => {
            Err(Invalid::BodyNumberUnrepresentable)
        },
        Value::Tag(cde::TAG_DECIMAL, _) => Err(malformed("body-decimal")),
        x if cde::is_big_bignum(x) => Err(Invalid::BodyNumberUnrepresentable),
        Value::Tag(..) | Value::Null | Value::Simple(_) => Err(malformed("ceg-value")),
    }
}

fn check_ceg_map(m: &[(Value, Value)]) -> Result<(), Invalid> {
    for (k, v) in m {
        match k {
            Value::Simple(SIMPLE_REDACTED_KEYS) => check_redacted_keys(v)?,
            Value::Text(_) | Value::Uint(_) | Value::Nint(_) => check_ceg_value(v, false)?,
            _ => return Err(malformed("ceg-value key")),
        }
    }
    Ok(())
}

fn check_redacted_keys(v: &Value) -> Result<(), Invalid> {
    let a = v
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or(malformed("redacted_claim_keys"))?;
    a.iter()
        .try_for_each(|d| digest32(d, "redacted_claim_keys").map(|_| ()))
}

fn check_hash_digest(v: &Value, member: &'static str) -> Result<(), Invalid> {
    match v.as_array() {
        Some([alg, d]) if alg.as_i64() == Some(HASH_ALG_SHA256) => digest32(d, member).map(|_| ()),
        _ => Err(malformed(member)),
    }
}

/// `row-ref = [edition: 2, id: hash-digest]`. The edition is the constant 2:
/// no row of this form names an object of the earlier form (CC 2.6.1.3,
/// 2.6.1.12), so `[1, …]` does not match the CDDL and is refused as a
/// malformed member like any other mismatch.
fn check_row_ref(v: &Value, member: &'static str) -> Result<(), Invalid> {
    match v.as_array() {
        Some([ed, id]) if ed.as_u64() == Some(EDITION) => check_hash_digest(id, member),
        _ => Err(malformed(member)),
    }
}

/// A non-empty set of row-refs: sorted by encoding, no duplicate.
fn check_row_ref_set(v: &Value, member: &'static str) -> Result<(), Invalid> {
    let a = v
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or(malformed(member))?;
    a.iter().try_for_each(|r| check_row_ref(r, member))?;
    check_set(a, member)
}

fn check_set(a: &[Value], member: &'static str) -> Result<(), Invalid> {
    let enc: Vec<Vec<u8>> = a.iter().map(cde::encode).collect();
    if enc.windows(2).all(|w| w[0] < w[1]) {
        Ok(())
    } else {
        Err(Invalid::SetOrder { member })
    }
}

/// The shape check of a payload's `refs` member (CC 2.6.1.3), the one the
/// statement reader applies: a non-empty map whose members are `head`, `prev`,
/// `answers` and `target` (each one row-ref, `[2, [-16, digest]]`),
/// `further_heads`, `further_prev` and `trusted_through` (each a non-empty
/// sorted set of row-refs; `further_prev` only beside `prev`), and `also` (a non-empty map of the roles `ack` and `cites`,
/// each a non-empty sorted set of row-refs, and `under`, `stands_on` and
/// `voice`, each a set of exactly one). `trusted_through` holds at most [`TRUSTED_THROUGH_MAX`] row-refs
/// and `also.ack` at most [`ACK_MAX`].
/// Any other member or role is refused. It ties no member to a family,
/// a row type or an act: which rows must carry which, and what a named row
/// must be, are the family's reader's and the door's.
///
/// A producer calls this on the `refs` it is about to sign, so the producer
/// and the reader cannot drift (CIRISPersist's request, 23.5.1).
///
/// # Errors
///
/// [`Invalid::Malformed`] naming the member off its shape,
/// [`Invalid::SetOrder`] for an unsorted or repeated set,
/// [`Invalid::TrustedThroughTooMany`], [`Invalid::AckNamesTooMany`], or
/// [`Invalid::UnexpectedMember`] within
/// `refs` or `also`.
pub fn check_refs(v: &Value) -> Result<(), Invalid> {
    let m = v
        .as_map()
        .filter(|m| !m.is_empty())
        .ok_or(malformed("refs"))?;
    for (k, x) in m {
        match k.as_text() {
            Some(n @ ("head" | "prev" | "answers" | "target")) => check_row_ref(x, static_name(n))?,
            Some(n @ ("further_heads" | "further_prev" | "trusted_through")) => {
                check_row_ref_set(x, static_name(n))?
            },
            Some("also") => {
                let roles = x
                    .as_map()
                    .filter(|r| !r.is_empty())
                    .ok_or(malformed("also"))?;
                for (role, set) in roles {
                    match role.as_text() {
                        Some("cites") => check_row_ref_set(set, "also")?,
                        Some("ack") => {
                            check_row_ref_set(set, "also")?;
                            if set.as_array().is_some_and(|a| a.len() > ACK_MAX) {
                                return Err(Invalid::AckNamesTooMany);
                            }
                        },
                        // A deputization names the edge it hangs from (CC rc22):
                        // a set of exactly one row-ref. Which families may carry
                        // it, and what the named row must be, are the door's.
                        Some("under") => {
                            check_row_ref_set(set, "also")?;
                            if set.as_array().map(<[Value]>::len) != Some(1) {
                                return Err(malformed("under"));
                            }
                        },
                        // A row signed under a root grant names the owner's
                        // acceptance of that grant it stands on (CC 4.5.5): a
                        // set of exactly one row-ref. What the named row must
                        // be is the family's reader's.
                        Some("stands_on") => {
                            check_row_ref_set(set, "also")?;
                            if set.as_array().map(<[Value]>::len) != Some(1) {
                                return Err(malformed("stands_on"));
                            }
                        },
                        // A row a room key signs names the head of the key
                        // roster of the voice it signs for (CC 2.6.1.11): a
                        // set of exactly one row-ref. Whether the signing key
                        // is a live key of the voice at that head is the
                        // room's reader's.
                        Some("voice") => {
                            check_row_ref_set(set, "also")?;
                            if set.as_array().map(<[Value]>::len) != Some(1) {
                                return Err(malformed("voice"));
                            }
                        },
                        _ => return Err(Invalid::UnexpectedMember { within: "also" }),
                    }
                }
            },
            _ => return Err(Invalid::UnexpectedMember { within: "refs" }),
        }
    }
    if v.get_text("trusted_through")
        .and_then(Value::as_array)
        .is_some_and(|a| a.len() > TRUSTED_THROUGH_MAX)
    {
        return Err(Invalid::TrustedThroughTooMany);
    }
    // `further_prev` names a row's further predecessors, so it stands only
    // beside `prev` (CC rc22: an author's branches rejoin).
    if v.get_text("further_prev").is_some() && v.get_text("prev").is_none() {
        return Err(malformed("further_prev"));
    }
    Ok(())
}

fn static_name(n: &str) -> &'static str {
    match n {
        "head" => "head",
        "prev" => "prev",
        "answers" => "answers",
        "target" => "target",
        "further_heads" => "further_heads",
        "further_prev" => "further_prev",
        _ => "trusted_through",
    }
}

fn opt_u64(m: &Value, key: &str) -> Result<Option<u64>, Invalid> {
    match m.get_text(key) {
        None => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or(Invalid::Malformed { member: "ms-time" }),
    }
}

fn int_in(v: Option<&Value>, lo: i64, hi: i64, member: &'static str) -> Result<(), Invalid> {
    match v {
        None => Ok(()),
        Some(x) => match x.as_i64() {
            Some(n) if (lo..=hi).contains(&n) => Ok(()),
            _ => Err(malformed(member)),
        },
    }
}

/// Check the envelope rules that need no family model; return `(author, asserted_at)`.
fn check_envelope(p: &Value) -> Result<(Option<String>, u64), Invalid> {
    let m = p.as_map().ok_or(malformed("attestation-envelope"))?;
    check_ceg_map(m)?;
    let author = match p.get_text("author") {
        None => None,
        Some(a) => Some(
            a.as_text()
                .filter(|s| is_identity_ref(s))
                .ok_or(malformed("author"))?
                .to_owned(),
        ),
    };
    if let Some(r) = p.get_text("refs") {
        check_refs(r)?;
    }
    if let Some(e) = p.get_text("evidence_refs") {
        let a = e
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or(malformed("evidence_refs"))?;
        a.iter()
            .try_for_each(|d| check_hash_digest(d, "evidence_refs"))?;
    }
    for k in ["carried", "seat_commitment"] {
        if let Some(d) = p.get_text(k) {
            check_hash_digest(d, "hash-digest")?;
        }
    }
    // `lifts` is present only as `true` (CC 2.4.1.1, CC 2.6.1): never false,
    // never null. Which rows may carry it is the family's rule.
    if let Some(l) = p.get_text("lifts") {
        if *l != Value::Bool(true) {
            return Err(malformed("lifts"));
        }
    }
    // `receipter` names a person's or an agent's key record by identity
    // reference; whether the record is one, and that the row is an offer,
    // are the door's.
    if let Some(r) = p.get_text("receipter") {
        if !r.as_text().is_some_and(is_identity_ref) {
            return Err(malformed("receipter"));
        }
    }
    int_in(p.get_text("score"), -1_000_000, 1_000_000, "score")?;
    int_in(p.get_text("confidence"), 0, 1_000_000, "confidence")?;
    if let Some(w) = p.get_text("weight") {
        w.as_i64().ok_or(malformed("weight"))?;
    }
    match (p.get_text("passed"), p.get_text("total")) {
        (None, None) => {},
        (Some(pa), Some(to)) => {
            let pa = pa
                .as_u64()
                .filter(|n| *n <= u64::from(u32::MAX))
                .ok_or(malformed("passed"))?;
            let to = to
                .as_u64()
                .filter(|n| (1..=u64::from(u32::MAX)).contains(n))
                .ok_or(malformed("total"))?;
            if pa > to {
                return Err(malformed("passed"));
            }
        },
        _ => return Err(malformed("passed")),
    }
    let asserted_at = opt_u64(p, "asserted_at")?.ok_or(malformed("asserted_at"))?;
    for k in ["valid_from", "valid_until", "expires_at", "reason"] {
        opt_u64(p, k)?;
    }
    if opt_u64(p, "valid_until")?.is_some_and(|u| u <= asserted_at) {
        return Err(Invalid::ValidUntilNotAfterAssertedAt);
    }
    if let Some(s) = p.get_text("salt") {
        if s.as_bytes().map(<[u8]>::len) != Some(16) {
            return Err(malformed("salt"));
        }
    }
    if let Some(b) = p.get_text("body") {
        b.as_map().ok_or(malformed("body"))?;
        if let Some(n) = b.get_text("note") {
            if !n.as_text().is_some_and(|t| t.len() <= 2048) {
                return Err(malformed("body.note"));
            }
        }
    }
    Ok((author, asserted_at))
}

/// Read and verify one edition-2 row statement.
#[must_use]
pub fn verify_row_statement(bytes: &[u8], keys: &dyn KeyDirectory) -> Verdict {
    match read_row_statement(bytes, keys) {
        Ok(v) => v,
        Err(i) => Verdict::Invalid(i),
    }
}

fn read_row_statement(bytes: &[u8], keys: &dyn KeyDirectory) -> Result<Verdict, Invalid> {
    let nd = |part| move |error| Invalid::NotDeterministic { part, error };
    let top = cde::decode(bytes).map_err(nd("statement"))?;
    let Value::Tag(TAG_COSE_SIGN1, inner) = top else {
        return Err(Invalid::NotCoseSign1);
    };
    let [prot_b, unprot, payload_b, sig] = inner.as_array().ok_or(Invalid::NotCoseSign1)? else {
        return Err(Invalid::NotCoseSign1);
    };
    let prot_bytes = prot_b.as_bytes().ok_or(malformed("protected"))?;
    let payload_bytes = payload_b.as_bytes().ok_or(malformed("payload"))?;
    let sig = sig
        .as_bytes()
        .filter(|s| s.len() == SIGNATURE_LEN)
        .ok_or(malformed("signature"))?;

    // Protected header: exactly these members.
    let prot = cde::decode(prot_bytes).map_err(nd("protected"))?;
    let pm = prot.as_map().ok_or(malformed("protected"))?;
    check_labels(
        pm,
        &[H_ALG, H_CTY, H_KID, H_CWT, H_TYP, H_ROW_TYPE, H_FAMILY],
        &[],
        "protected",
    )?;
    if prot.get_int(H_ALG).and_then(Value::as_i64) != Some(COSE_ALG) {
        return Err(malformed("alg"));
    }
    if prot.get_int(H_CTY).and_then(Value::as_text) != Some(ROW_CTY) {
        return Err(malformed("cty"));
    }
    if prot.get_int(H_TYP).and_then(Value::as_text) != Some(ROW_TYP) {
        return Err(malformed("typ"));
    }
    let kid = digest32(prot.get_int(H_KID).expect("checked"), "kid")?;
    let row_type = prot
        .get_int(H_ROW_TYPE)
        .and_then(Value::as_text)
        .filter(|t| ROW_TYPES.contains(t))
        .ok_or(malformed("row-type"))?
        .to_owned();
    let family = prot
        .get_int(H_FAMILY)
        .and_then(Value::as_text)
        .filter(|f| is_family_id(f))
        .ok_or(malformed("family-id"))?
        .to_owned();

    let cwt = prot.get_int(H_CWT).expect("checked");
    let cm = cwt.as_map().ok_or(malformed("cwt-claims"))?;
    check_labels(
        cm,
        &[C_ISS, C_SUB, C_IAT, C_EDITION],
        &[C_NBF, C_EXP],
        "cwt-claims",
    )?;
    let iss = cwt
        .get_int(C_ISS)
        .and_then(Value::as_text)
        .filter(|s| is_identity_ref(s))
        .ok_or(malformed("iss"))?
        .to_owned();
    let iss_kid = identity_ref_thumbprint(&iss).ok_or(malformed("iss"))?;
    let sub = cwt
        .get_int(C_SUB)
        .and_then(Value::as_text)
        .ok_or(malformed("sub"))?
        .to_owned();
    let iat = cwt
        .get_int(C_IAT)
        .and_then(Value::as_u64)
        .ok_or(malformed("iat"))?;
    if cwt.get_int(C_EDITION).and_then(Value::as_u64) != Some(EDITION) {
        return Err(malformed("edition"));
    }

    // Unprotected: integer labels only; sd_claims is a non-empty array of disclosures.
    let um = unprot.as_map().ok_or(malformed("unprotected"))?;
    for (k, v) in um {
        match k.as_i64() {
            Some(H_SD_CLAIMS) => {
                let _ = v
                    .as_array()
                    .filter(|a| !a.is_empty())
                    .ok_or(malformed("sd_claims"))?;
                // Shapes and digests are checked by `disclosure::open` below.
            },
            Some(_) => {},
            None => {
                return Err(Invalid::UnexpectedMember {
                    within: "unprotected",
                })
            },
        }
    }

    // Payload.
    let payload = cde::decode(payload_bytes).map_err(|e| ceg_value_fault("payload", e))?;
    let (author, asserted_at) = check_envelope(&payload)?;
    if iat != asserted_at / 1000 {
        return Err(Invalid::TimeDisagreement { claim: "iat" });
    }
    for (claim, label, member) in [("nbf", C_NBF, "valid_from"), ("exp", C_EXP, "valid_until")] {
        let want = opt_u64(&payload, member)?.map(|ms| ms / 1000);
        let got = match cwt.get_int(label) {
            None => None,
            Some(v) => Some(v.as_u64().ok_or(malformed("cwt-claims"))?),
        };
        if want != got {
            return Err(Invalid::TimeDisagreement { claim });
        }
    }

    // The family is registered, and a `dimension` resolves to it (CC 3.1.7,
    // the one matcher; compared byte for byte with -70002).
    if !crate::namespace_match::is_registered_family_id(&family) {
        return Err(Invalid::UnregisteredFamily);
    }
    if let Some(d) = payload.get_text("dimension") {
        // A composer scores nothing: its leaf is its target's.
        if is_composer(&row_type) {
            return Err(malformed("dimension"));
        }
        let d = d.as_text().ok_or(malformed("dimension"))?;
        match crate::namespace_match::resolve(d) {
            Ok(crate::namespace_match::Resolved::Family { family_id, .. })
                if family_id == family => {},
            Ok(crate::namespace_match::Resolved::Family { .. }) => {
                return Err(Invalid::DimensionFamily)
            },
            Ok(_) => return Err(Invalid::DimensionUnregistered),
            Err(r) => return Err(Invalid::DimensionRefused { token: r.token }),
        }
    }

    // The shape rules of the reply, objection and keeps families
    // (`family_shapes`): one function each, called here so no adopter skips
    // one, and public for producers. They are the rules of a row OF the
    // family. A `withdraws` or `recants` carries its target's family id and
    // no `dimension` (CC 2.4.1): it is a composer over that row, never a row
    // of the family's own shape, so the family's shape rule does not read it
    // (CIRISPersist: an owner's withdrawal of an owner-binding read as a
    // binding with no `delegation_purpose`).
    if !matches!(row_type.as_str(), "withdraws" | "recants") {
        family_shapes::check_family_shape(&family, &sub, &payload)?;
    }

    // A delegation's term is ms-time on every `delegates_to` row, whatever
    // its family (CC 2.6.2).
    if row_type == "delegates_to" {
        family_shapes::check_delegation_term(&payload)?;
    }

    // A roster version's founding rule (the group's id is derived from its
    // first version; `group`). A composer of the family is not a version.
    if family == group::GROUP_ROSTER_FAMILY && !is_composer(&row_type) {
        group::check_group_roster_founding(&payload)?;
        group::check_group_roster_members(&payload)?;
        // A roster is placed in the group it names (CC 2.1).
        family_shapes::check_group_row_placement(&payload)?;
    }

    // A member its family blinds is never carried clear (CC 2.6.1.10): the
    // family model's blind column, on every row of the family.
    blind::check_blind(&family, &payload)?;

    // Every row and every composer states its placement (CC 2.1: no wire
    // default): `cohort_scope` one of the seven, with the group id it asks.
    // An accord row states none (read at `federation`). A key record or seat binding a lineage's first bundle names may state
    // none: a genesis bundle Valid under the reader's anchor that names it
    // places it at `federation`, and until one is held it waits (CC
    // 2.6.1.11). The wait is decided last, below, so every refusal outranks it.
    let unplaced = if payload.get_text("cohort_scope").is_some() {
        family_shapes::check_cohort_placement(&payload)?;
        None
    } else if ACCORD_PREFIXES.iter().any(|a| family.starts_with(a)) {
        // An accord invocation and an accord lifecycle row state no
        // `cohort_scope`, since their payloads are closed, and are read at
        // `federation` (CC 2.6.1.11 at pre12). The halts the root carries
        // pre-signed are of this form; their own reader (`accord_halt`) keeps
        // the closed map.
        None
    } else if !is_composer(&row_type) && UNPLACED_MAY_WAIT.contains(&family.as_str()) {
        Some(row_id(
            &row_type,
            &family,
            &sub,
            author.as_deref(),
            payload_bytes,
        ))
    } else {
        return Err(Invalid::PayloadInvalid {
            member: "cohort_scope",
        });
    };

    // Every disclosure presented must open a digest the payload carries.
    // Checked on every statement, so a repeated digest is refused even when
    // nothing is disclosed.
    let sd_claims: &[Value] = um
        .iter()
        .find(|(k, _)| k.as_i64() == Some(H_SD_CLAIMS))
        .and_then(|(_, v)| v.as_array())
        .unwrap_or(&[]);
    let disclosures = disclosure::open(&payload, sd_claims)?;

    // Key, then signature.
    let mut revoked = false;
    let mut uncovered = None;
    let pk = match keys.lookup(&kid, asserted_at) {
        KeyLookup::Held(pk) => pk,
        KeyLookup::Uncovered { key, missing } => {
            uncovered = Some(missing);
            key
        },
        KeyLookup::Revoked(pk) => {
            revoked = true;
            pk
        },
        KeyLookup::NotHeld => {
            return Ok(Verdict::Waiting {
                missing: vec![MissingKey::Kid(kid)],
            })
        },
        KeyLookup::Waiting(missing) => return Ok(Verdict::Waiting { missing }),
        KeyLookup::Invalid => return Err(Invalid::KeyNotValid),
    };
    if !bool::from(thumbprint(&pk).ct_eq(&kid)) {
        return Err(Invalid::KidMismatch);
    }
    pk.verify(&sig_structure(prot_bytes, payload_bytes), sig)
        .map_err(|_| Invalid::BadSignature)?;
    // A recovery key signs no row, whatever `iss` it states (CC 2.6.1.7):
    // its one statement is a recovery's, judged inside the bundle. Its own
    // key record filed under a committing holder is not such a statement: it
    // is the key's proof of possession, and a recovery cites it.
    // The committing holder's commitment over `kid` is also what makes the
    // key that holder's, so step 8 asks nothing more of that record.
    let holders = keys.recovery_key_holders(&kid);
    let recovery_record = !holders.is_empty()
        && family == keys::KEY_RECORD_FAMILY
        && identity_ref_thumbprint(&sub).is_some_and(|s| bool::from(s.ct_eq(&kid)))
        && holders.iter().any(|h| bool::from(h.ct_eq(&iss_kid)));
    if !holders.is_empty() && !recovery_record {
        return Err(Invalid::RecoveryKeyIsNotASigner);
    }
    // Its own revocation outranks any wait: no later row revives the key.
    if revoked {
        return Err(Invalid::StatementAfterRevocation);
    }
    // Signed under a known key whose held records do not cover the instant:
    // it waits on a covering record.
    if let Some(missing) = uncovered {
        return Ok(Verdict::Waiting { missing });
    }

    // The signing key is a key of `iss` (CC 2.6.1.7: `iss` names the
    // signer's genesis key, so it stays when the key rotates): the key `iss`
    // names, or one the directory proves the issuer's. Fail closed.
    if !recovery_record && !bool::from(kid.ct_eq(&iss_kid)) {
        match keys.key_of_at(&kid, &iss_kid, asserted_at) {
            KeyOf::Yes => {},
            KeyOf::No => return Err(Invalid::KidNotOfIss),
            KeyOf::MachineKeyOfPerson => return Err(Invalid::MachineKeyUnderPerson),
            KeyOf::RotationAfterRevocation => return Err(Invalid::RotationAfterRevocation),
            KeyOf::Waiting(missing) => return Ok(Verdict::Waiting { missing }),
        }
    }

    // A trace is the agent's own (CC 3.1.5): its signer's own record
    // covering the instant names `agent`, where the directory knows it.
    if family == family_shapes::TRACE_FAMILY
        && family::dimension_leaf(&family, &payload).as_deref() == Some("complete")
        && keys
            .identity_types_at(&kid, asserted_at)
            .is_some_and(|types| !types.iter().any(|t| t == "agent"))
    {
        return Err(Invalid::TraceSignerNotAgent);
    }

    if let Some(id) = unplaced {
        if !keys.placed_by_genesis(&id) {
            return Ok(Verdict::Waiting {
                missing: vec![MissingKey::Placement(id)],
            });
        }
    }

    Ok(Verdict::Valid(Box::new(VerifiedRow {
        row_id: row_id(&row_type, &family, &sub, author.as_deref(), payload_bytes),
        statement_id: statement_id(prot_bytes, payload_bytes),
        kid,
        iss,
        sub,
        row_type,
        family,
        author,
        asserted_at,
        payload,
        disclosures,
    })))
}

/// What a reference names, by its form (the kernel's `Obj::from_reference`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReferenceForm {
    /// `[-16, digest]`: a row (or object) id.
    Row(Digest32),
    /// An identity reference: a key.
    Key(String),
}

/// Type a reference by its form: a `hash-digest` is a row, an `identity-ref`
/// a key, anything else neither.
#[must_use]
pub fn classify_reference(v: &Value) -> Option<ReferenceForm> {
    match v {
        Value::Text(t) if is_identity_ref(t) => Some(ReferenceForm::Key(t.clone())),
        Value::Array(a) => match a.as_slice() {
            [alg, d] if alg.as_i64() == Some(HASH_ALG_SHA256) => d
                .as_bytes()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .map(ReferenceForm::Row),
            _ => None,
        },
        _ => None,
    }
}

/// The `typ`s of the signed objects that are not rows (CC 2.6.1, closed).
/// `ceg-boot-manifest/2`'s payload rule waits on its owner.
pub const OBJECT_TYPS: [&str; 3] = [
    "ceg-genesis-bundle/2",
    "ceg-revocation-snapshot/2",
    "ceg-boot-manifest/2",
];

/// A valid non-row object statement: header, key and signature checked;
/// the payload rule of its `typ` is the caller's (genesis bundle and
/// revocation snapshot readers build on this).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedObject {
    /// The object id: SHA-256 over `["CEG-object/2", typ, author / null, payload]`.
    pub object_id: Digest32,
    /// The statement id.
    pub statement_id: Digest32,
    /// The `typ`.
    pub typ: String,
    /// The signer's kid.
    pub kid: Digest32,
    /// The CWT `iss`.
    pub iss: String,
    /// The CWT `iat`, where the object states an instant.
    pub iat: Option<u64>,
    /// The payload's `author`, where it has one.
    pub author: Option<String>,
    /// The decoded payload.
    pub payload: Value,
}

/// The object id of a non-row signed object.
#[must_use]
pub fn object_id(typ: &str, author: Option<&str>, payload: &[u8]) -> Digest32 {
    sha256_cde(&Value::Array(vec![
        Value::Text("CEG-object/2".into()),
        Value::Text(typ.into()),
        author.map_or(Value::Null, |a| Value::Text(a.into())),
        Value::Bytes(payload.to_vec()),
    ]))
}

/// The answer for one non-row object statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectVerdict {
    /// Header, key and signature hold.
    Valid(Box<VerifiedObject>),
    /// A rule fails.
    Invalid(Invalid),
    /// The signer's key is not held.
    Waiting {
        /// The keys the reader would need.
        missing: Vec<MissingKey>,
    },
}

/// Read and verify one non-row object statement (`ceg-object-statement`):
/// protected exactly `{1: alg, 4: kid, 15: {1: iss, ?6: iat, -70003: 2}, 16: typ}`,
/// no `cty` and never -70001/-70002, a closed `typ`, a deterministic payload.
#[must_use]
pub fn verify_object_statement(bytes: &[u8], keys: &dyn KeyDirectory) -> ObjectVerdict {
    match read_object_statement(bytes, keys) {
        Ok(v) => v,
        Err(i) => ObjectVerdict::Invalid(i),
    }
}

fn read_object_statement(bytes: &[u8], keys: &dyn KeyDirectory) -> Result<ObjectVerdict, Invalid> {
    let nd = |part| move |error| Invalid::NotDeterministic { part, error };
    let top = cde::decode(bytes).map_err(nd("statement"))?;
    let Value::Tag(TAG_COSE_SIGN1, inner) = top else {
        return Err(Invalid::NotCoseSign1);
    };
    let [prot_b, unprot, payload_b, sig] = inner.as_array().ok_or(Invalid::NotCoseSign1)? else {
        return Err(Invalid::NotCoseSign1);
    };
    let prot_bytes = prot_b.as_bytes().ok_or(malformed("protected"))?;
    let payload_bytes = payload_b.as_bytes().ok_or(malformed("payload"))?;
    let sig = sig
        .as_bytes()
        .filter(|s| s.len() == SIGNATURE_LEN)
        .ok_or(malformed("signature"))?;
    let prot = cde::decode(prot_bytes).map_err(nd("protected"))?;
    let pm = prot.as_map().ok_or(malformed("protected"))?;
    // -70001 / -70002 (and cty) are refused here by the closed label set.
    check_labels(pm, &[H_ALG, H_KID, H_CWT, H_TYP], &[], "protected")?;
    if prot.get_int(H_ALG).and_then(Value::as_i64) != Some(COSE_ALG) {
        return Err(malformed("alg"));
    }
    let typ = prot
        .get_int(H_TYP)
        .and_then(Value::as_text)
        .filter(|t| OBJECT_TYPS.contains(t))
        .ok_or(malformed("typ"))?
        .to_owned();
    let kid = digest32(prot.get_int(H_KID).expect("checked"), "kid")?;
    let cwt = prot.get_int(H_CWT).expect("checked");
    let cm = cwt.as_map().ok_or(malformed("object-claims"))?;
    // `sub` (CC rc22): the subject a Transparency Service groups the
    // object's statements by (a genesis bundle's `family_key_id`, a
    // snapshot's signer, a boot manifest's `build:<target>`); RFC 9943
    // requires it of a Signed Statement. Text when present; its value is the
    // typ's rule.
    check_labels(cm, &[C_ISS, C_EDITION], &[C_IAT, C_SUB], "object-claims")?;
    if let Some(s) = cwt.get_int(C_SUB) {
        if s.as_text().is_none() {
            return Err(malformed("sub"));
        }
    }
    let iss = cwt
        .get_int(C_ISS)
        .and_then(Value::as_text)
        .filter(|s| is_identity_ref(s))
        .ok_or(malformed("iss"))?
        .to_owned();
    if cwt.get_int(C_EDITION).and_then(Value::as_u64) != Some(EDITION) {
        return Err(malformed("edition"));
    }
    let iat = match cwt.get_int(C_IAT) {
        None => None,
        Some(v) => Some(v.as_u64().ok_or(malformed("iat"))?),
    };
    let um = unprot.as_map().ok_or(malformed("unprotected"))?;
    if um.iter().any(|(k, _)| k.as_i64().is_none()) {
        return Err(Invalid::UnexpectedMember {
            within: "unprotected",
        });
    }
    let payload = cde::decode(payload_bytes).map_err(nd("payload"))?;
    let author = match payload.get_text("author") {
        None => None,
        Some(a) => Some(
            a.as_text()
                .filter(|s| is_identity_ref(s))
                .ok_or(malformed("author"))?
                .to_owned(),
        ),
    };
    // The payload's members, `refs` included, are the typ's payload rule and
    // the caller's (a genesis bundle's are its schema, CC 2.6.1.11): a payload
    // fault is the object's own, shared by every statement over it, never a
    // reason to refuse one statement apart from the others.
    let mut revoked = false;
    let mut uncovered = None;
    let pk = match keys.lookup(&kid, iat.map_or(0, |s| s.saturating_mul(1000))) {
        KeyLookup::Held(pk) => pk,
        KeyLookup::Uncovered { key, missing } => {
            uncovered = Some(missing);
            key
        },
        KeyLookup::Revoked(pk) => {
            revoked = true;
            pk
        },
        KeyLookup::NotHeld => {
            return Ok(ObjectVerdict::Waiting {
                missing: vec![MissingKey::Kid(kid)],
            })
        },
        KeyLookup::Waiting(missing) => return Ok(ObjectVerdict::Waiting { missing }),
        KeyLookup::Invalid => return Err(Invalid::KeyNotValid),
    };
    if !bool::from(thumbprint(&pk).ct_eq(&kid)) {
        return Err(Invalid::KidMismatch);
    }
    pk.verify(&sig_structure(prot_bytes, payload_bytes), sig)
        .map_err(|_| Invalid::BadSignature)?;
    if revoked {
        return Err(Invalid::StatementAfterRevocation);
    }
    if let Some(missing) = uncovered {
        return Ok(ObjectVerdict::Waiting { missing });
    }
    Ok(ObjectVerdict::Valid(Box::new(VerifiedObject {
        object_id: object_id(&typ, author.as_deref(), payload_bytes),
        statement_id: statement_id(prot_bytes, payload_bytes),
        typ,
        kid,
        iss,
        iat,
        author,
        payload,
    })))
}

/// Mint a row statement. For producers and tests; the reader is
/// [`verify_row_statement`].
///
/// `payload` must be a map; it is written in the deterministic encoding.
/// `iat`, `nbf` and `exp` are derived from the payload's times.
///
/// # Errors
/// [`ciris_crypto::CryptoError`] from signing, or `InvalidSignature` if the
/// payload lacks `asserted_at`.
pub fn sign_row_statement(
    key: &ciris_crypto::composite::CompositeSigningKey,
    iss: &str,
    sub: &str,
    row_type: &str,
    family: &str,
    payload: &Value,
    unprotected: Vec<(Value, Value)>,
) -> Result<Vec<u8>, ciris_crypto::CryptoError> {
    let ms = |k: &str| payload.get_text(k).and_then(Value::as_u64);
    let asserted_at = ms("asserted_at").ok_or(ciris_crypto::CryptoError::InvalidSignature {
        reason: "payload has no asserted_at".into(),
    })?;
    let mut claims = vec![
        (Value::int(C_ISS), Value::Text(iss.into())),
        (Value::int(C_SUB), Value::Text(sub.into())),
        (Value::int(C_IAT), Value::Uint(asserted_at / 1000)),
        (Value::int(C_EDITION), Value::Uint(EDITION)),
    ];
    if let Some(v) = ms("valid_from") {
        claims.push((Value::int(C_NBF), Value::Uint(v / 1000)));
    }
    if let Some(v) = ms("valid_until") {
        claims.push((Value::int(C_EXP), Value::Uint(v / 1000)));
    }
    let protected = cde::encode(&Value::Map(vec![
        (Value::int(H_ALG), Value::int(COSE_ALG)),
        (Value::int(H_CTY), Value::Text(ROW_CTY.into())),
        (
            Value::int(H_KID),
            Value::Bytes(thumbprint(key.public_key()).to_vec()),
        ),
        (Value::int(H_CWT), Value::Map(claims)),
        (Value::int(H_TYP), Value::Text(ROW_TYP.into())),
        (Value::int(H_ROW_TYPE), Value::Text(row_type.into())),
        (Value::int(H_FAMILY), Value::Text(family.into())),
    ]));
    let payload_bytes = cde::encode(payload);
    let sig = key.sign(&sig_structure(&protected, &payload_bytes))?;
    Ok(cde::encode(&Value::Tag(
        TAG_COSE_SIGN1,
        Box::new(Value::Array(vec![
            Value::Bytes(protected),
            Value::Map(unprotected),
            Value::Bytes(payload_bytes),
            Value::Bytes(sig),
        ])),
    )))
}

/// The `[-16, digest]` value of a digest, for building `refs`.
#[must_use]
pub fn hash_digest_value(d: &Digest32) -> Value {
    hash_digest(d)
}

/// An edition-2 `row-ref` to a row id.
#[must_use]
pub fn row_ref(d: &Digest32) -> Value {
    Value::Array(vec![Value::Uint(EDITION), hash_digest(d)])
}

/// The closed set of an `identity:occurrence`'s `device_class` (CC 3.3.6.1,
/// `identity-occurrence` in CC's `family_payloads_v2.cddl`).
pub const DEVICE_CLASSES: [&str; 6] = ["phone", "laptop", "server", "embedded", "agent", "service"];

/// The members of `transport_destination` (CC 3.3.6.2, CC 3.3.6.3), each
/// with the byte length it must carry (`None`: its own type).
const TRANSPORT_DESTINATION: [&str; 5] = [
    "reticulum_x25519_pubkey",
    "reticulum_ed25519_pubkey",
    "app_name",
    "aspects",
    "destination_hash",
];

/// `transport_destination` against its CDDL: a closed map of the five RNS
/// members, each of its type.
pub(crate) fn transport_destination_shape(td: &Value) -> Result<(), Invalid> {
    let bad = || Invalid::Malformed {
        member: "transport_destination",
    };
    let m = td.as_map().ok_or_else(bad)?;
    if m.len() != TRANSPORT_DESTINATION.len()
        || m.iter().any(|(k, _)| {
            !k.as_text()
                .is_some_and(|t| TRANSPORT_DESTINATION.contains(&t))
        })
    {
        return Err(bad());
    }
    let len = |k: &str| td.get_text(k).and_then(Value::as_bytes).map(<[u8]>::len);
    if len("reticulum_x25519_pubkey") != Some(32)
        || len("reticulum_ed25519_pubkey") != Some(32)
        || len("destination_hash") != Some(16)
        || td.get_text("app_name").and_then(Value::as_text).is_none()
        || !td
            .get_text("aspects")
            .and_then(Value::as_array)
            .is_some_and(|a| a.iter().all(|x| x.as_text().is_some()))
    {
        return Err(bad());
    }
    Ok(())
}

/// The most entries `dial_hints` carries.
pub const DIAL_HINTS_MAX: usize = fedcode::FEDCODE_E2_MAX_HINTS;

/// Read an occurrence's `dial_hints` (CC 3.3.6.1):
/// `[ 1*8 [ type: uint .le 255, body: bstr .size (0..255) ] ]`, ordered, most
/// preferred first, each body the CC 2.6.8 CIRIS-V4 hint body. An unknown type
/// is carried as [`fedcode::Hint::Unknown`] (a dialler skips it).
///
/// # Errors
///
/// [`Invalid::Malformed`] (`dial_hints`) for the shape: not an array, empty,
/// over [`DIAL_HINTS_MAX`], or an entry that is not `[uint ≤ 255, bstr ≤ 255]`;
/// [`Invalid::DialHintMalformed`] for a known type with a bad body.
pub fn read_dial_hints(v: &Value) -> Result<Vec<fedcode::Hint>, Invalid> {
    let bad = Invalid::Malformed {
        member: "dial_hints",
    };
    let a = v
        .as_array()
        .filter(|a| (1..=DIAL_HINTS_MAX).contains(&a.len()))
        .ok_or(bad.clone())?;
    a.iter()
        .map(|e| {
            let (t, b) = match e.as_array() {
                Some([t, b]) => (t, b),
                _ => return Err(bad.clone()),
            };
            let t = t
                .as_u64()
                .and_then(|t| u8::try_from(t).ok())
                .ok_or(bad.clone())?;
            let b = b.as_bytes().filter(|b| b.len() <= 255).ok_or(bad.clone())?;
            fedcode::parse_hint(t, b).map_err(|_| Invalid::DialHintMalformed)
        })
        .collect()
}

/// The `dial_hints` value for a list of hints, built through the same rules
/// [`read_dial_hints`] applies (a producer cannot mint what a reader refuses;
/// an [`fedcode::Hint::Unknown`] is not minted).
///
/// # Errors
///
/// As [`read_dial_hints`].
pub fn dial_hints_value(hints: &[fedcode::Hint]) -> Result<Value, Invalid> {
    if !(1..=DIAL_HINTS_MAX).contains(&hints.len()) {
        return Err(Invalid::Malformed {
            member: "dial_hints",
        });
    }
    let entries = hints
        .iter()
        .map(|h| {
            let (t, b) = fedcode::hint_parts(h).map_err(|_| Invalid::DialHintMalformed)?;
            Ok(Value::Array(vec![
                Value::Uint(u64::from(t)),
                Value::Bytes(b),
            ]))
        })
        .collect::<Result<Vec<_>, Invalid>>()?;
    Ok(Value::Array(entries))
}

/// Whether a list carries a tcp hint a fresh node can cold-dial (CC 3.3.6.1:
/// a genesis serve seat's binding must).
#[must_use]
pub fn has_tcp_hint(hints: &[fedcode::Hint]) -> bool {
    hints.iter().any(|h| matches!(h, fedcode::Hint::Tcp { .. }))
}

/// The `identity:occurrence` payload rule (CC 3.3.6.1; `identity-occurrence`
/// in CC's `family_payloads_v2.cddl`, rc25 5d946ed1), as the row is alone:
/// `author`, `identity_key_id` and `occurrence_key_id` are identity
/// references; `device_class` is one of [`DEVICE_CLASSES`] where carried, and
/// is carried where the row states `cohort_scope` `self` and no `for_key_id`
/// (CC 3.3.7, CC 2.6.1.4: a device's class is read at `self` alone, so a row
/// placed wider, addressed to a contact or not yet placed need not state
/// one); `asserted_at` is a `ms-time`; each optional member stands at its
/// type
/// (`hardware_attestation` bytes, `transport_destination` the closed RNS map,
/// `encryption_pubkeys` the closed map of a 32-byte `x25519` and a
/// 1184-byte `ml_kem_768`, `build_manifest_hash` a SHA-256 `hash-digest`,
/// `refs` the self-roster's refs (required, with `head`; only `head`,
/// `further_heads`, `target` and `also`), `valid_until` a `ms-time` later than
/// `asserted_at`). The open tail (`* tstr => ceg-value`) is admitted as it
/// stands. A seat's binding also passes the genesis reader's seat rules,
/// which require the class `server` whatever the row's placement (CC
/// 2.6.1.11).
///
/// # Errors
///
/// [`Invalid::Malformed`] naming the first member off its rule.
pub fn check_identity_occurrence(p: &Value) -> Result<(), Invalid> {
    let bad = |member: &'static str| Invalid::Malformed { member };
    // Every member is named by text: the open tail is `* tstr => ceg-value`.
    let m = p.as_map().ok_or(bad("identity-occurrence"))?;
    if m.iter().any(|(k, _)| k.as_text().is_none()) {
        return Err(bad("identity-occurrence"));
    }
    for m in ["author", "identity_key_id", "occurrence_key_id"] {
        let ok = p
            .get_text(m)
            .and_then(Value::as_text)
            .is_some_and(is_identity_ref);
        if !ok {
            return Err(bad(match m {
                "author" => "author",
                "identity_key_id" => "identity_key_id",
                _ => "occurrence_key_id",
            }));
        }
    }
    // A device's class is read at `self` alone (CC 3.3.7), so only the row
    // placed there and addressed to no contact must state one.
    let at_self = p.get_text("cohort_scope").and_then(Value::as_text) == Some("self")
        && p.get_text("for_key_id").is_none();
    match p.get_text("device_class") {
        Some(c) if c.as_text().is_some_and(|c| DEVICE_CLASSES.contains(&c)) => {},
        None if !at_self => {},
        _ => return Err(bad("device_class")),
    }
    let asserted_at = p
        .get_text("asserted_at")
        .and_then(Value::as_u64)
        .ok_or(bad("asserted_at"))?;
    if let Some(v) = p.get_text("valid_until") {
        if !v.as_u64().is_some_and(|u| u > asserted_at) {
            return Err(bad("valid_until"));
        }
    }
    if let Some(v) = p.get_text("hardware_attestation") {
        v.as_bytes().ok_or(bad("hardware_attestation"))?;
    }
    if let Some(td) = p.get_text("transport_destination") {
        transport_destination_shape(td)?;
    }
    if let Some(h) = p.get_text("dial_hints") {
        read_dial_hints(h)?;
    }
    if let Some(e) = p.get_text("encryption_pubkeys") {
        let len = |k: &str| e.get_text(k).and_then(Value::as_bytes).map(<[u8]>::len);
        let closed = e.as_map().is_some_and(|m| {
            m.len() == 2
                && m.iter()
                    .all(|(k, _)| matches!(k.as_text(), Some("x25519" | "ml_kem_768")))
        });
        if !closed || len("x25519") != Some(32) || len("ml_kem_768") != Some(1184) {
            return Err(bad("encryption_pubkeys"));
        }
    }
    if let Some(d) = p.get_text("build_manifest_hash") {
        check_hash_digest(d, "build_manifest_hash")?;
    }
    check_room_binding_key(p)?;
    // `refs` is the self-roster's (CC 3.3.6.4): required, a closed map, the
    // head the signer stood on required.
    let r = p.get_text("refs").ok_or(bad("refs"))?;
    check_refs(r)?;
    let closed = r.as_map().is_some_and(|m| {
        m.iter().all(|(k, _)| {
            matches!(
                k.as_text(),
                Some("head" | "further_heads" | "target" | "also")
            )
        })
    });
    if !closed || r.get_text("head").is_none() {
        return Err(bad("refs"));
    }
    Ok(())
}

/// The length of an X-Wing public key: the ML-KEM-768 key (1184 bytes) then
/// the X25519 key (32 bytes).
pub const XWING_PUBLIC_KEY_LEN: usize = 1216;
/// The length of the ML-KEM-768 half of an X-Wing public key.
pub const XWING_ML_KEM_768_LEN: usize = 1184;

/// An occurrence's `room_binding_xwing_pubkey` (CC 3.3.6.1): where carried,
/// an X-Wing public key of exactly 1216 bytes whose halves repeat no half of
/// another KEM key on the row. The ML-KEM-768 half (bytes 0..1184) is
/// compared with `encryption_pubkeys.ml_kem_768` and that half of
/// `transit_xwing_pubkey` and `onion_hop_xwing_pubkey`; the X25519 half
/// (bytes 1184..1216) with `encryption_pubkeys.x25519`, that half of the two
/// X-Wing keys, and `transport_destination.reticulum_x25519_pubkey`. A member
/// compared that is not of its own length is skipped here: its own rule
/// refuses it.
///
/// # Errors
///
/// [`Invalid::Malformed`] (`room_binding_xwing_pubkey`) off its type;
/// [`Invalid::RoomBindingMlKem768Reuse`] or
/// [`Invalid::RoomBindingX25519Reuse`] for a repeated half, the first half
/// read first.
pub fn check_room_binding_key(p: &Value) -> Result<(), Invalid> {
    let Some(v) = p.get_text("room_binding_xwing_pubkey") else {
        return Ok(());
    };
    let key = v
        .as_bytes()
        .filter(|b| b.len() == XWING_PUBLIC_KEY_LEN)
        .ok_or(malformed("room_binding_xwing_pubkey"))?;
    let (mlkem, x) = key.split_at(XWING_ML_KEM_768_LEN);
    fn bytes(v: Option<&Value>, len: usize) -> Option<&[u8]> {
        v.and_then(Value::as_bytes).filter(|b| b.len() == len)
    }
    let mut mlkems: Vec<&[u8]> = Vec::new();
    let mut xs: Vec<&[u8]> = Vec::new();
    let enc = p.get_text("encryption_pubkeys");
    mlkems.extend(bytes(
        enc.and_then(|e| e.get_text("ml_kem_768")),
        XWING_ML_KEM_768_LEN,
    ));
    xs.extend(bytes(enc.and_then(|e| e.get_text("x25519")), 32));
    for m in ["transit_xwing_pubkey", "onion_hop_xwing_pubkey"] {
        if let Some(k) = bytes(p.get_text(m), XWING_PUBLIC_KEY_LEN) {
            let (a, b) = k.split_at(XWING_ML_KEM_768_LEN);
            mlkems.push(a);
            xs.push(b);
        }
    }
    xs.extend(bytes(
        p.get_text("transport_destination")
            .and_then(|t| t.get_text("reticulum_x25519_pubkey")),
        32,
    ));
    if mlkems.contains(&mlkem) {
        return Err(Invalid::RoomBindingMlKem768Reuse);
    }
    if xs.contains(&x) {
        return Err(Invalid::RoomBindingX25519Reuse);
    }
    Ok(())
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
    use super::*;
    use ciris_crypto::composite::CompositeSigningKey;

    fn key(n: u8) -> CompositeSigningKey {
        CompositeSigningKey::from_seeds(&[n; 32], &[n.wrapping_add(100); 32])
    }

    fn dir(ks: &[&CompositeSigningKey]) -> BTreeMap<Digest32, CompositePublicKey> {
        ks.iter()
            .map(|k| (thumbprint(k.public_key()), k.public_key().clone()))
            .collect()
    }

    fn t(s: &str) -> Value {
        Value::Text(s.into())
    }

    fn payload(author: &str) -> Value {
        Value::Map(vec![
            (t("author"), t(author)),
            (t("cohort_scope"), t("self")),
            (t("asserted_at"), Value::Uint(1_763_200_000_123)),
            (t("score"), Value::int(750_000)),
            (t("dimension"), t("evidence:safety_battery:capture:a:b:v1")),
        ])
    }

    fn signed(k: &CompositeSigningKey, p: &Value) -> (Vec<u8>, String) {
        let iss = identity_ref(&thumbprint(k.public_key()));
        let b = sign_placed(
            k,
            &iss,
            "subject",
            "scores",
            "evidence:.suite:.kind:.cell:.prefix",
            p,
            vec![],
        )
        .unwrap();
        (b, iss)
    }

    #[test]
    fn identity_ref_shape() {
        let k = key(1);
        let r = identity_ref(&thumbprint(k.public_key()));
        assert!(is_identity_ref(&r), "{r}");
        assert_eq!(r.len(), IDENTITY_REF_PREFIX.len() + 43);
        // A 43rd character carrying non-zero trailing bits is refused.
        let mut bad = r.clone();
        bad.pop();
        bad.push('B');
        assert!(!is_identity_ref(&bad));
    }

    #[test]
    fn family_id_shape() {
        for ok in [
            "accord:.",
            "evidence:.suite:.kind:.cell:.prefix",
            "key:record",
            "a-b",
        ] {
            assert!(is_family_id(ok), "{ok}");
        }
        for bad in ["", ":", "Accord", "a::b", "-a", "a:", "a b"] {
            assert!(!is_family_id(bad), "{bad}");
        }
    }

    #[test]
    fn valid_row_and_ids() {
        let k = key(1);
        let author = identity_ref(&thumbprint(k.public_key()));
        let p = payload(&author);
        let (b, iss) = signed(&k, &p);
        let Verdict::Valid(v) = verify_row_statement(&b, &dir(&[&k])) else {
            panic!("{:?}", verify_row_statement(&b, &dir(&[&k])));
        };
        assert_eq!(v.iss, iss);
        assert_eq!(v.author.as_deref(), Some(author.as_str()));
        assert_eq!(v.asserted_at, 1_763_200_000_123);
        assert_eq!(
            v.row_id,
            row_id(
                "scores",
                "evidence:.suite:.kind:.cell:.prefix",
                "subject",
                Some(&author),
                &cde::encode(&p)
            )
        );
        // A second voice over the same payload: same row id, different statement id.
        let k2 = key(2);
        let (b2, _) = signed(&k2, &p);
        let Verdict::Valid(v2) = verify_row_statement(&b2, &dir(&[&k2])) else {
            panic!()
        };
        assert_eq!(v.row_id, v2.row_id);
        assert_ne!(v.statement_id, v2.statement_id);
    }

    #[test]
    fn waiting_without_the_key_but_structure_first() {
        let k = key(1);
        let (b, _) = signed(&k, &payload(&identity_ref(&[0; 32])));
        assert_eq!(
            verify_row_statement(&b, &dir(&[])),
            Verdict::Waiting {
                missing: vec![MissingKey::Kid(thumbprint(k.public_key()))]
            }
        );
        // A structural fault is Invalid whatever keys are held, never Waiting.
        let iss = identity_ref(&thumbprint(k.public_key()));
        let p = Value::Map(vec![(t("asserted_at"), Value::Uint(5))]);
        let odd = sign_placed(
            &k,
            &iss,
            "s",
            "endorses",
            "evidence:.suite:.kind:.cell:.prefix",
            &p,
            vec![],
        )
        .unwrap();
        assert_eq!(
            verify_row_statement(&odd, &dir(&[])),
            Verdict::Invalid(Invalid::Malformed { member: "row-type" })
        );
        let no_time = sign_placed(
            &k,
            &iss,
            "s",
            "scores",
            "evidence:.suite:.kind:.cell:.prefix",
            &p,
            vec![],
        )
        .unwrap();
        assert!(matches!(
            verify_row_statement(&no_time, &dir(&[])),
            Verdict::Waiting { .. }
        ));
    }

    #[test]
    fn wrong_key_and_tamper() {
        let k = key(1);
        let other = key(3);
        let (b, _) = signed(&k, &payload(&identity_ref(&[0; 32])));
        // The directory holds another key under k's kid.
        let mut d = BTreeMap::new();
        d.insert(thumbprint(k.public_key()), other.public_key().clone());
        assert_eq!(
            verify_row_statement(&b, &d),
            Verdict::Invalid(Invalid::KidMismatch)
        );
        // Flip a signature byte.
        let mut bad = b.clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert_eq!(
            verify_row_statement(&bad, &dir(&[&k])),
            Verdict::Invalid(Invalid::BadSignature)
        );
    }

    #[test]
    fn time_claims_must_agree() {
        let k = key(1);
        let iss = identity_ref(&thumbprint(k.public_key()));
        let p = Value::Map(vec![
            (t("asserted_at"), Value::Uint(10_999)),
            (t("valid_until"), Value::Uint(20_500)),
        ]);
        let b = sign_placed(
            &k,
            &iss,
            "s",
            "scores",
            "evidence:.suite:.kind:.cell:.prefix",
            &p,
            vec![],
        )
        .unwrap();
        assert!(matches!(
            verify_row_statement(&b, &dir(&[&k])),
            Verdict::Valid(_)
        ));
        // Re-sign a protected header whose iat disagrees.
        let bad = forge_protected(&k, &p, |claims| {
            for (kk, v) in claims.iter_mut() {
                if kk.as_i64() == Some(C_IAT) {
                    *v = Value::Uint(11);
                }
            }
        });
        assert_eq!(
            verify_row_statement(&bad, &dir(&[&k])),
            Verdict::Invalid(Invalid::TimeDisagreement { claim: "iat" })
        );
        let no_exp = forge_protected(&k, &p, |claims| {
            claims.retain(|(kk, _)| kk.as_i64() != Some(C_EXP))
        });
        assert_eq!(
            verify_row_statement(&no_exp, &dir(&[&k])),
            Verdict::Invalid(Invalid::TimeDisagreement { claim: "exp" })
        );
    }

    /// Sign a statement whose CWT claims `edit` changes after derivation.
    fn forge_protected(
        k: &CompositeSigningKey,
        p: &Value,
        mut edit: impl FnMut(&mut Vec<(Value, Value)>),
    ) -> Vec<u8> {
        let iss = identity_ref(&thumbprint(k.public_key()));
        let good = sign_placed(
            k,
            &iss,
            "s",
            "scores",
            "evidence:.suite:.kind:.cell:.prefix",
            p,
            vec![],
        )
        .unwrap();
        let Value::Tag(_, inner) = cde::decode(&good).unwrap() else {
            panic!()
        };
        let a = inner.as_array().unwrap();
        let Value::Map(mut pm) = cde::decode(a[0].as_bytes().unwrap()).unwrap() else {
            panic!()
        };
        for (kk, v) in pm.iter_mut() {
            if kk.as_i64() == Some(H_CWT) {
                let Value::Map(c) = v else { panic!() };
                edit(c);
            }
        }
        let prot = cde::encode(&Value::Map(pm));
        let pl = a[2].as_bytes().unwrap();
        let sig = k.sign(&sig_structure(&prot, pl)).unwrap();
        cde::encode(&Value::Tag(
            18,
            Box::new(Value::Array(vec![
                Value::Bytes(prot),
                Value::Map(vec![]),
                Value::Bytes(pl.to_vec()),
                Value::Bytes(sig),
            ])),
        ))
    }

    #[test]
    fn refs_sets_and_roles() {
        let k = key(1);
        let iss = identity_ref(&thumbprint(k.public_key()));
        let a = row_ref(&[1; 32]);
        let b = row_ref(&[2; 32]);
        let mk = |refs: Value| {
            let p = Value::Map(vec![(t("asserted_at"), Value::Uint(1)), (t("refs"), refs)]);
            let s = sign_placed(
                &k,
                &iss,
                "s",
                "supersedes",
                "evidence:.suite:.kind:.cell:.prefix",
                &p,
                vec![],
            )
            .unwrap();
            verify_row_statement(&s, &dir(&[&k]))
        };
        assert!(matches!(
            mk(Value::Map(vec![(
                t("further_heads"),
                Value::Array(vec![a.clone(), b.clone()])
            )])),
            Verdict::Valid(_)
        ));
        assert_eq!(
            mk(Value::Map(vec![(
                t("further_heads"),
                Value::Array(vec![b.clone(), a.clone()])
            )])),
            Verdict::Invalid(Invalid::SetOrder {
                member: "further_heads"
            })
        );
        assert_eq!(
            mk(Value::Map(vec![(
                t("further_heads"),
                Value::Array(vec![a.clone(), a.clone()])
            )])),
            Verdict::Invalid(Invalid::SetOrder {
                member: "further_heads"
            })
        );
        assert_eq!(
            mk(Value::Map(vec![])),
            Verdict::Invalid(Invalid::Malformed { member: "refs" })
        );
        assert_eq!(
            mk(Value::Map(vec![(
                t("also"),
                Value::Map(vec![(t("quotes"), Value::Array(vec![a.clone()]))])
            )])),
            Verdict::Invalid(Invalid::UnexpectedMember { within: "also" })
        );
        assert!(matches!(
            mk(Value::Map(vec![(
                t("also"),
                Value::Map(vec![(t("ack"), Value::Array(vec![a.clone()]))])
            )])),
            Verdict::Valid(_)
        ));
        // `under` (CC rc22): exactly one row-ref.
        assert!(matches!(
            mk(Value::Map(vec![(
                t("also"),
                Value::Map(vec![(t("under"), Value::Array(vec![a.clone()]))])
            )])),
            Verdict::Valid(_)
        ));
        assert_eq!(
            mk(Value::Map(vec![(
                t("also"),
                Value::Map(vec![(t("under"), Value::Array(vec![a.clone(), b.clone()]))])
            )])),
            Verdict::Invalid(Invalid::Malformed { member: "under" })
        );
        // `stands_on` (CC 4.5.5): exactly one row-ref.
        assert!(matches!(
            mk(Value::Map(vec![(
                t("also"),
                Value::Map(vec![(t("stands_on"), Value::Array(vec![a.clone()]))])
            )])),
            Verdict::Valid(_)
        ));
        assert_eq!(
            mk(Value::Map(vec![(
                t("also"),
                Value::Map(vec![(
                    t("stands_on"),
                    Value::Array(vec![a.clone(), b.clone()])
                )])
            )])),
            Verdict::Invalid(Invalid::Malformed {
                member: "stands_on"
            })
        );
        // No row of this form names an object of the earlier form (CC 2.6.1.3,
        // 2.6.1.12): an edition-1 row-ref is refused wherever it stands.
        let earlier = Value::Array(vec![Value::Uint(1), hash_digest(&[1; 32])]);
        assert_eq!(
            mk(Value::Map(vec![(t("target"), earlier.clone())])),
            Verdict::Invalid(Invalid::Malformed { member: "target" })
        );
        assert_eq!(
            mk(Value::Map(vec![(
                t("also"),
                Value::Map(vec![(t("cites"), Value::Array(vec![earlier, b.clone()]))])
            )])),
            Verdict::Invalid(Invalid::Malformed { member: "also" })
        );
        assert_eq!(
            mk(Value::Map(vec![(t("pointer"), a)])),
            Verdict::Invalid(Invalid::UnexpectedMember { within: "refs" })
        );
    }

    #[test]
    fn values_refused() {
        let k = key(1);
        let iss = identity_ref(&thumbprint(k.public_key()));
        let mk = |extra: (Value, Value)| {
            let p = Value::Map(vec![(t("asserted_at"), Value::Uint(1)), extra]);
            let s = sign_placed(
                &k,
                &iss,
                "s",
                "scores",
                "evidence:.suite:.kind:.cell:.prefix",
                &p,
                vec![],
            )
            .unwrap();
            verify_row_statement(&s, &dir(&[&k]))
        };
        for (name, v) in [
            ("null", Value::Null),
            ("tag", Value::Tag(1, Box::new(Value::Uint(0)))),
            ("simple", Value::Simple(99)),
        ] {
            assert!(
                matches!(mk((t("x"), v)), Verdict::Invalid(Invalid::Malformed { .. })),
                "{name}"
            );
        }
        assert!(matches!(
            mk((t("score"), Value::int(1_000_001))),
            Verdict::Invalid(_)
        ));
        assert!(matches!(
            mk((t("salt"), Value::Bytes(vec![0; 15]))),
            Verdict::Invalid(_)
        ));
        // Redaction forms are admitted.
        assert!(matches!(
            mk((
                Value::Simple(59),
                Value::Array(vec![Value::Bytes(vec![7; 32])])
            )),
            Verdict::Valid(_)
        ));
        assert!(matches!(
            mk((
                t("list"),
                Value::Array(vec![
                    Value::Uint(1),
                    Value::Tag(60, Box::new(Value::Bytes(vec![7; 32])))
                ])
            )),
            Verdict::Valid(_)
        ));
    }

    #[test]
    fn non_deterministic_bytes_refused() {
        let k = key(1);
        let (b, _) = signed(&k, &payload(&identity_ref(&[0; 32])));
        // Re-encode the outer tag's array head in a long form.
        let mut long = vec![0xd2, 0x98, 0x04];
        long.extend_from_slice(&b[2..]);
        assert!(matches!(
            verify_row_statement(&long, &dir(&[&k])),
            Verdict::Invalid(Invalid::NotDeterministic {
                part: "statement",
                ..
            })
        ));
        // A COSE_Sign1 without the tag.
        assert_eq!(
            verify_row_statement(&b[1..], &dir(&[&k])),
            Verdict::Invalid(Invalid::NotCoseSign1)
        );
    }

    #[test]
    fn a_withdrawal_is_not_read_by_its_targets_shape_rule() {
        let k = key(1);
        let iss = identity_ref(&thumbprint(k.public_key()));
        let node = identity_ref(&[9; 32]);
        let target = Value::Array(vec![
            Value::Uint(2),
            Value::Array(vec![Value::int(-16), Value::Bytes([7; 32].to_vec())]),
        ]);
        let p = Value::Map(vec![
            (t("author"), t(&iss)),
            (t("asserted_at"), Value::Uint(1_763_200_000_123)),
            (t("refs"), Value::Map(vec![(t("target"), target)])),
        ]);
        let fam = "ownership:.relation:.target_kind:.version";
        for rt in ["withdraws", "recants"] {
            let b = sign_placed(&k, &iss, &node, rt, fam, &p, vec![]).unwrap();
            assert!(
                matches!(verify_row_statement(&b, &dir(&[&k])), Verdict::Valid(_)),
                "{rt}"
            );
        }
        // The binding itself still reads its rule.
        let b = sign_placed(&k, &iss, &node, "delegates_to", fam, &p, vec![]).unwrap();
        assert!(matches!(
            verify_row_statement(&b, &dir(&[&k])),
            Verdict::Invalid(_)
        ));
    }

    #[test]
    fn a_key_revocations_shape() {
        let k = key(1);
        let iss = identity_ref(&thumbprint(k.public_key()));
        let rev = |sub: &str, after: Option<Value>, dim: Option<&str>| {
            let mut m = vec![
                (t("author"), t(&iss)),
                (t("asserted_at"), Value::Uint(1_763_200_000_123)),
            ];
            if let Some(d) = dim {
                m.push((t("dimension"), t(d)));
            }
            if let Some(a) = after {
                m.push((t("revoked_after"), a));
            }
            let b = sign_placed(
                &k,
                &iss,
                sub,
                "scores",
                "key:revocation",
                &Value::Map(m),
                vec![],
            )
            .unwrap();
            verify_row_statement(&b, &dir(&[&k]))
        };
        // The CDDL's shape: no `dimension` (23.8.1 refused it as
        // malformed:dimension). One carried that names this family is not
        // read by the shape rule.
        let v = None;
        assert!(matches!(
            rev(&iss, Some(Value::Uint(1_763_200_000_000)), v),
            Verdict::Valid(_)
        ));
        assert!(matches!(
            rev(&iss, None, Some("key:revocation:v1")),
            Verdict::Valid(_)
        ));
        assert!(matches!(rev(&iss, None, v), Verdict::Valid(_)));
        assert_eq!(
            rev(&iss, Some(t("yesterday")), v),
            Verdict::Invalid(Invalid::Malformed {
                member: "revoked_after"
            })
        );
        assert_eq!(
            rev("frank-laptop", None, v),
            Verdict::Invalid(Invalid::Malformed { member: "sub" })
        );
    }
}
