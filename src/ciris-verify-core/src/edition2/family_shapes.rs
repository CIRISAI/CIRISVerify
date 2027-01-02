//! Shape rules of three families, each one checked function that the
//! statement reader calls for its family and a producer may call on the
//! payload it is about to sign, so a rule has one implementation (CC rc22,
//! ruled 2026-11-22):
//!
//! - **replies** ([`check_reply`]): a `membership:acceptance` or
//!   `membership:decline` names the row it answers in `refs.answers`, and
//!   that is its whole binding to it (CC 3.1.3.2). `refs.target` keeps its
//!   composer meaning and `refs.head` belongs to a counted row, so a reply
//!   carries neither; `proposal_hash` is a member of the earlier form.
//! - **objections** ([`check_objection`]): `objection:{state}` has exactly two
//!   states in this form, `assent` and `raised` (CC 3.1.9.2), and each names
//!   what it answers in `refs.answers`: the proposal it answers or the act it
//!   objects to. `objects_to_attestation_id` and `dismisses_objection_id` are
//!   the earlier form's, a row named outside `refs`. The proposal is the
//!   proposer's own row in its own family; the earlier form's `dismissed`,
//!   `upheld` and `overruled` are not states of this form, so a row under one
//!   is an unknown leaf of a closed family and is refused by the matcher.
//! - **keeps** ([`check_membership_keeps`]): a `membership:keeps` row holds
//!   further of a leaver's rows good for one end it cites. It is counted, it
//!   names the roster head it is counted over, it cites at least one row, and
//!   it carries `refs.trusted_through`. Besides that one end it MAY cite
//!   other rows, those its count reads: the ends of the other members who
//!   have left, since it is counted over the members at its head less each
//!   whose end is in its past, and in a private room the places of its
//!   voices' room keys (CC 3.1.3.2, rc24 c5bf97f0). That exactly one of the
//!   rows cited is a removal or resignation row of that member needs the
//!   cited rows held, so that half is the fold's: none, or more than one,
//!   concludes nothing there, `keeps_cites_no_end`, which no door answers.
//!
//! - **receipts** ([`check_act_ack`]): an `act:ack` row names each act it
//!   acknowledges in `refs.also.ack` (1 to 256; nothing is covered by
//!   ancestry) and names no head: a receipt that carries `refs.head` is
//!   malformed, since two readers would otherwise differ on whether it is
//!   read. Who may sign one is by role and is the fold's.
//!
//! - **the acceptance edge** ([`check_trust_accepts`]): a `trust:accepts`
//!   row is one of three kinds, said by its payload: with
//!   `attached_head_digest` it attaches a root (CC 3.2 T4a); with
//!   `service_key` it is an edge to a Transparency Service, whose `sub` is
//!   that key's name; with neither it is an admission-walk or licensor edge.
//!   None carries `refs.head` or `scope`. Whether a root edge lacks a digest
//!   it owes, the head it names, and who signed it need held bundles,
//!   Receipts and owner-bindings, and are the fold's.
//!
//! - **the owner-binding** ([`check_owner_binding`]): an
//!   `ownership:{relation}:{target_kind}:{version}` row, the owner's
//!   `delegates_to` to a key it answers for (CC 3.2). Its one purpose is
//!   `owner_binding`; `scope` is a set; its end is later than its start; it
//!   carries the group member its `cohort_scope` asks and no other; and a key
//!   held for an organisation names that affiliation in `on_behalf_of` and
//!   the affiliation's roster version in `refs.head`, the only `refs` role.
//!   Whether `on_behalf_of` names an affiliation, and which binding of a key
//!   is the live one, need rows held and are the fold's.
//!
//! - **the leaf vouch** ([`check_leaf_vouch`]): an `mls:leaf_vouch` row is a
//!   member's vouch for the MLS leaf key of one of its devices (CC 5.1). Its
//!   author is its subject, `suite` is 0x004D or 0xF04D, `leaves` is 1, 8 or 32 blinded
//!   elements, and its term is at most 30 days. It names no row, but under a
//!   room key the head of its voice roster. What an entry discloses is the
//!   door's ([`super::leaf_vouch`]).
//!
//! - **the window rows** ([`check_window_step`]): a `window:held` row names
//!   the opener it holds in `refs.target` and no head, and may name rows
//!   under `prev` (and `further_prev` beside it); a landing
//!   (`window:landed`, `window:refused`) names its signer's held row in
//!   `refs.prev` and what it counted under `also.cites`, in a private room
//!   its voice's head under `also.voice` (CC 3.1.3.2), and nothing else
//!   (CC 3.3.6.4; a held row's `prev`: rc24 f4b36c48). A window of an
//!   election has no opener: its held row states `election_id`, and for a
//!   candidate's grace `candidate`, and names the rows that id is the digest
//!   of under `also.cites`; neither it nor its landing names a target
//!   (CC 3.1.3, CC 4.5.13). No window row carries a score. Which rows a held row may name under `prev`, whether the row
//!   under a landing's `prev` is that signer's held row of the same opener,
//!   and whether the window has elapsed, need rows held and are the fold's.
//!
//! - **the end of a duty seat** ([`check_duty_seat_end`]): a `duty_seat:end`
//!   row ends one holder's seat for one duty in one room (CC 4.5.13). It is
//!   counted and carries no `author` and no score; it is placed at
//!   `community` and names the room in `community_id`, the holder (its CWT
//!   `sub`), the duty, and the roster heads its voices stand on under
//!   `refs.head`. It names no target. Whether the duty is in force in the
//!   room and whether its voices meet a count are the fold's.
//!
//! Each needs nothing beyond the row.

#[allow(unused_imports)]
use crate::prelude::*;

use super::group::is_group_ref;
use super::{family, is_identity_ref, Invalid, Value};

/// The family id of `membership:{stage}`.
pub const MEMBERSHIP_FAMILY: &str = "membership:.stage";
/// The family id of `objection:{state}`.
pub const OBJECTION_FAMILY: &str = "objection:.state";
/// The family id of `key_grant:{axis}`.
pub const KEY_GRANT_FAMILY: &str = "key_grant:.axis";
/// The family id of `trust:{job}:{version}`.
pub const TRUST_FAMILY: &str = "trust:.job:.version";
/// The token of a new root edge that names no head (CC 3.2 T4a). The fold's:
/// it needs a held lineage of the name in `sub`, so no check here gives it.
pub const TRUST_ROOT_HEAD_UNNAMED: &str = "trust_root_head_unnamed";
/// The largest `trust_depth` of an acceptance edge (CC 4.4.3.34).
pub const TRUST_DEPTH_MAX: u64 = 5;
/// The family id of `act:ack` (registered by CC's next pre tag).
pub const ACT_ACK_FAMILY: &str = "act:ack";
/// The family id of `ownership:{relation}:{target_kind}:{version}`.
pub const OWNERSHIP_FAMILY: &str = "ownership:.relation:.target_kind:.version";
/// The one `delegation_purpose` of an owner-binding.
pub const OWNER_BINDING_PURPOSE: &str = "owner_binding";
/// The seven values of `cohort_scope` (CC 2.1).
pub const COHORT_SCOPES: [&str; 7] = [
    "self",
    "family",
    "community",
    "affiliations",
    "species",
    "biosphere",
    "federation",
];
/// The fold's reason for a `membership:keeps` row that cites no removal or
/// resignation row of that member, or more than one (CC 3.1.3.2): the row
/// concludes nothing. It is never a refusal, and no reader of this crate
/// answers it: a keeps row that cites no row at all breaks its payload table
/// and reads [`Invalid::PayloadInvalid`].
pub const KEEPS_CITES_NO_END: &str = "keeps_cites_no_end";
/// The leaf vouch's family id (registry prefix `mls:leaf_vouch`).
pub const LEAF_VOUCH_FAMILY: &str = "mls:leaf_vouch";
/// The classical MLS ciphersuite a vouched leaf may sign under: 0x004D (77),
/// an Ed25519 leaf signature and a 32-byte leaf key (CC 5.1).
pub const LEAF_SUITE_CLASSICAL: u64 = 0x004D;
/// The composite MLS ciphersuite: 0xF04D (61517), 0x004D with the leaf
/// signature the CC 2.6.1.7 composite (signature scheme 0xFE4D), a 1984-byte
/// leaf key (CIRISConstitution's ruling M6, 2026-12-04).
pub const LEAF_SUITE_COMPOSITE: u64 = 0xF04D;
/// The two suites a leaf vouch's and a room roster's `suite` may name.
pub const LEAF_SUITES: [u64; 2] = [LEAF_SUITE_CLASSICAL, LEAF_SUITE_COMPOSITE];

/// The length of a leaf key under `suite`: 32 under 0x004D, 1984 under
/// 0xF04D, `None` for any other suite.
#[must_use]
pub const fn leaf_key_len(suite: u64) -> Option<usize> {
    match suite {
        LEAF_SUITE_CLASSICAL => Some(32),
        LEAF_SUITE_COMPOSITE => Some(ciris_crypto::composite::PUBLIC_KEY_LEN),
        _ => None,
    }
}
/// `leaf_vouch_max_secs`: the longest term of a leaf vouch, 30 days (CC 5.1).
pub const LEAF_VOUCH_MAX_SECS: u64 = 30 * 86_400;
/// The lengths a leaf vouch's `leaves` array may have (CC 5.1).
pub const LEAF_VOUCH_LENGTHS: [usize; 3] = [1, 8, 32];
/// The window rows' family id (registry prefix `window:{state}`).
pub const WINDOW_FAMILY: &str = "window:.state";
/// `mls:key_package` (CC 5.1, CC 3.1.4).
pub const MLS_KEY_PACKAGE_FAMILY: &str = "mls:key_package";
/// `mls:commit` (CC 5.1, CC 3.1.4).
pub const MLS_COMMIT_FAMILY: &str = "mls:commit";
/// `mls:welcome` (CC 5.1, CC 5.4.4).
pub const MLS_WELCOME_FAMILY: &str = "mls:welcome";
/// `view_consent:{class}` (CC 4.5.13, CC 3.1.9.2).
pub const VIEW_CONSENT_FAMILY: &str = "view_consent:.class";
/// `trace:{form}:{version}` (CC 3.1.5); its `complete` leaf is the agent's
/// own trace.
pub const TRACE_FAMILY: &str = "trace:.form:.version";
/// The run kinds a trace may state (CC 3.1.5, closed). A `mock` trace reads
/// here; it is refused at federation-tier admission (`trace_run_kind_mock`),
/// which is the store's.
pub const TRACE_RUN_KINDS: [&str; 6] = [
    "production",
    "prod-personal",
    "prod-managed",
    "qa",
    "battery",
    "mock",
];
/// `duty_seat:end` (CC 4.5.13, CC 3.1.3): the end of one duty seat by a
/// count.
pub const DUTY_SEAT_END_FAMILY: &str = "duty_seat:end";
/// The key-plane revocation family (CC 2.4.1.1, CC 3.1.3).
pub const KEY_REVOCATION_FAMILY: &str = super::keys::KEY_REVOCATION_FAMILY;

fn bad(member: &'static str) -> Invalid {
    Invalid::Malformed { member }
}

fn refs_member<'a>(payload: &'a Value, name: &str) -> Option<&'a Value> {
    payload.get_text("refs").and_then(|r| r.get_text(name))
}

/// A reply: a `membership:acceptance` or `membership:decline` payload.
///
/// # Errors
///
/// [`Invalid::Malformed`] naming `proposal_hash` where it is carried, or
/// `refs` where `refs.answers` is absent or `refs.target` or `refs.head` is
/// present.
pub fn check_reply(payload: &Value) -> Result<(), Invalid> {
    if payload.get_text("proposal_hash").is_some() {
        return Err(bad("proposal_hash"));
    }
    if refs_member(payload, "answers").is_none()
        || refs_member(payload, "target").is_some()
        || refs_member(payload, "head").is_some()
    {
        return Err(bad("refs"));
    }
    Ok(())
}

/// An `objection:{state}` payload, by its leaf: an `assent` or a `raised`
/// row, the family's two states, names what it answers in `refs.answers`
/// (one row-ref). A leaf outside the two is refused by the namespace matcher
/// before this is reached.
///
/// # Errors
///
/// [`Invalid::Malformed`] naming `objects_to_attestation_id` or
/// `dismisses_objection_id` where one is carried, or `refs` where an assent
/// or a raised row carries no `refs.answers`.
pub fn check_objection(leaf: Option<&str>, payload: &Value) -> Result<(), Invalid> {
    if payload.get_text("objects_to_attestation_id").is_some() {
        return Err(bad("objects_to_attestation_id"));
    }
    if payload.get_text("dismisses_objection_id").is_some() {
        return Err(bad("dismisses_objection_id"));
    }
    match leaf {
        Some("assent" | "raised") if refs_member(payload, "answers").is_none() => Err(bad("refs")),
        _ => Ok(()),
    }
}

/// An `act:ack` payload: a receipt of one or more acts.
///
/// # Errors
///
/// [`Invalid::Malformed`] naming `refs` where `refs.also.ack` is absent or
/// `refs.head` is present. (More than 256 acts is
/// [`Invalid::AckNamesTooMany`], from the refs check.)
pub fn check_act_ack(payload: &Value) -> Result<(), Invalid> {
    let acks = payload
        .get_text("refs")
        .and_then(|r| r.get_text("also"))
        .and_then(|a| a.get_text("ack"))
        .and_then(Value::as_array)
        .map_or(0, <[Value]>::len);
    if acks == 0 || refs_member(payload, "head").is_some() {
        return Err(bad("refs"));
    }
    Ok(())
}

/// A `trust:accepts` edge, with the statement's CWT `sub`. Its payload says
/// which of three kinds it is (CC 3.2 T3/T4a, CC 2.7.11, CC 4.4.3.34):
///
/// - it carries `attached_head_digest`: it attaches a root, and `sub` is read
///   as that lineage's name (free text, so nothing of `sub` is checked);
/// - it carries `service_key`: it is an edge to a Transparency Service, and
///   `sub` is that key's RFC 9679 thumbprint in the key-segment form (the 43
///   characters after the identity-reference prefix) where `service_key` is a
///   COSE key, or the identity where it is an identity reference;
/// - it carries neither: an admission-walk or licensor edge.
///
/// No edge carries `refs.head` or `scope`; `service_key` is present exactly
/// where `trust_classes` contains `transparency`; and no edge carries both
/// `service_key` and `attached_head_digest`. That a new root edge without
/// the digest is admitted and attaches no root ([`TRUST_ROOT_HEAD_UNNAMED`])
/// needs a held lineage of the name in `sub`, so it is the fold's and not
/// checked here.
///
/// `trust_classes`, where present, is a non-empty sorted set of class ids
/// with no repeat, and `trust_depth`, where present, is `0..=5`
/// ([`TRUST_DEPTH_MAX`]; CC 4.4.3.34).
///
/// # Errors
///
/// [`Invalid::TrustAcceptsClassesMalformed`] (token
/// `trust_accepts_classes_malformed`) and
/// [`Invalid::TrustAcceptsDepthOutOfRange`] (token
/// `trust_accepts_depth_out_of_range`); otherwise
/// [`Invalid::Malformed`] naming `refs` (`refs.head` present), `scope`
/// (present), `attached_head_digest` (not a hash-digest, or beside a
/// `service_key`), `service_key` (present or absent against `trust_classes`,
/// not a COSE key of a known key type nor an identity reference), or `sub`
/// (a service edge whose `sub` is not its key's name).
pub fn check_trust_accepts(sub: &str, payload: &Value) -> Result<(), Invalid> {
    if refs_member(payload, "head").is_some() {
        return Err(bad("refs"));
    }
    if payload.get_text("scope").is_some() {
        return Err(bad("scope"));
    }
    let digest = payload.get_text("attached_head_digest");
    if let Some(d) = digest {
        let is_digest = matches!(
            d.as_array(),
            Some([alg, bytes]) if alg.as_i64() == Some(-16)
                && bytes.as_bytes().is_some_and(|b| b.len() == 32)
        );
        if !is_digest {
            return Err(bad("attached_head_digest"));
        }
    }
    let classes = match payload.get_text("trust_classes") {
        None => &[][..],
        Some(v) => v
            .as_array()
            .filter(|a| {
                !a.is_empty()
                    && a.iter().all(|c| c.as_text().is_some())
                    && super::check_set(a, "trust_classes").is_ok()
            })
            .ok_or(Invalid::TrustAcceptsClassesMalformed)?,
    };
    if payload
        .get_text("trust_depth")
        .is_some_and(|d| !d.as_u64().is_some_and(|n| n <= TRUST_DEPTH_MAX))
    {
        return Err(Invalid::TrustAcceptsDepthOutOfRange);
    }
    let transparency = classes.iter().any(|c| c.as_text() == Some("transparency"));
    let service_key = payload.get_text("service_key");
    if service_key.is_some() != transparency {
        return Err(bad("service_key"));
    }
    let Some(key) = service_key else {
        return Ok(());
    };
    if digest.is_some() {
        return Err(bad("attached_head_digest"));
    }
    let name = match key.as_text() {
        Some(id) if is_identity_ref(id) => id.to_owned(),
        Some(_) => return Err(bad("service_key")),
        None => service_key_segment(key).ok_or(bad("service_key"))?,
    };
    if sub != name {
        return Err(bad("sub"));
    }
    Ok(())
}

/// The key-segment form of a COSE key's RFC 9679 thumbprint: unpadded
/// base64url of SHA-256 over the deterministic encoding of the key type's
/// required members (OKP: kty, crv, x; EC2: kty, crv, x, y; the composite
/// key type 7 of CC 2.6.1.7: kty, alg, pub). `None` for another key type or
/// a key missing one of them.
fn service_key_segment(key: &Value) -> Option<String> {
    use base64::Engine as _;
    use sha2::{Digest as _, Sha256};
    key.as_map()?;
    let labels: &[i64] = match key.get_int(1)?.as_u64()? {
        1 => &[1, -1, -2],
        2 => &[1, -1, -2, -3],
        7 => &[1, 3, -1],
        _ => return None,
    };
    let members = labels
        .iter()
        .map(|l| Some((Value::int(*l), key.get_int(*l)?.clone())))
        .collect::<Option<Vec<_>>>()?;
    let digest = Sha256::digest(super::cde::encode(&Value::Map(members)));
    Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest))
}

/// A `membership:keeps` payload.
///
/// # Errors
///
/// [`Invalid::PayloadInvalid`] naming `refs` (token
/// `edition2_payload_invalid`) where `refs.also.cites` is absent or holds no
/// row-ref: the row breaks its payload table, which the row alone shows. One
/// row or more passes; that exactly one of them is a removal or resignation
/// row of that member is the fold's (CC 3.1.3.2, [`KEEPS_CITES_NO_END`]);
/// [`Invalid::Malformed`] naming `author` (the row is counted), `refs` (no
/// `refs.head`, or no `refs.trusted_through`), or a member that is absent or
/// off its type (`group_kind`, `group`, `member`).
pub fn check_membership_keeps(payload: &Value) -> Result<(), Invalid> {
    if payload.get_text("author").is_some() {
        return Err(bad("author"));
    }
    if refs_member(payload, "head").is_none() || refs_member(payload, "trusted_through").is_none() {
        return Err(bad("refs"));
    }
    let cites = payload
        .get_text("refs")
        .and_then(|r| r.get_text("also"))
        .and_then(|a| a.get_text("cites"))
        .and_then(Value::as_array)
        .map_or(0, <[Value]>::len);
    if cites == 0 {
        return Err(Invalid::PayloadInvalid { member: "refs" });
    }
    if !matches!(
        payload.get_text("group_kind").and_then(Value::as_text),
        Some("family" | "community")
    ) {
        return Err(bad("group_kind"));
    }
    if !payload
        .get_text("group")
        .and_then(Value::as_text)
        .is_some_and(is_group_ref)
    {
        return Err(bad("group"));
    }
    if !payload
        .get_text("member")
        .and_then(Value::as_text)
        .is_some_and(is_identity_ref)
    {
        return Err(bad("member"));
    }
    Ok(())
}

/// A delegation's term, on any `delegates_to` row (CC 2.6.2): where present,
/// `delegation_valid_from` and `delegation_valid_until` are unsigned integers
/// of POSIX milliseconds, and the end is later than the start, the start
/// being `asserted_at` where `delegation_valid_from` is absent. The statement
/// reader applies it to every `delegates_to` row, whatever its family.
///
/// # Errors
///
/// [`Invalid::Malformed`] naming `asserted_at` or `delegation_valid_from`
/// (not an integer), or `delegation_valid_until` (not an integer, or not
/// later than the start).
pub fn check_delegation_term(payload: &Value) -> Result<(), Invalid> {
    let asserted_at = payload
        .get_text("asserted_at")
        .and_then(Value::as_u64)
        .ok_or(bad("asserted_at"))?;
    let start = match payload.get_text("delegation_valid_from") {
        None => asserted_at,
        Some(v) => v.as_u64().ok_or(bad("delegation_valid_from"))?,
    };
    if let Some(v) = payload.get_text("delegation_valid_until") {
        if !v.as_u64().is_some_and(|end| end > start) {
            return Err(bad("delegation_valid_until"));
        }
    }
    Ok(())
}

/// An owner-binding: the payload of an
/// `ownership:{relation}:{target_kind}:{version}` row.
///
/// # Errors
///
/// [`Invalid::SetOrder`] naming `scope` where it is unsorted or repeats a
/// token; otherwise [`Invalid::Malformed`] naming the member off its rule:
/// `author` (absent or not an identity-ref), `delegation_purpose` (not
/// `owner_binding`), `scope` (not a non-empty array of text),
/// `delegation_valid_from` / `asserted_at` (not an integer),
/// `delegation_valid_until` (not an integer, or not later than the start),
/// `on_behalf_of` (not a group-ref, or carried without `refs`), or `refs`
/// (carried without `on_behalf_of`, without `head`, or with any other role).
///
/// Its placement is read as every row's is ([`check_cohort_placement`]):
/// [`Invalid::PayloadInvalid`] (token `edition2_payload_invalid`) naming
/// `cohort_scope` (absent, or outside the seven), or `community_id` /
/// `family_id` (present or absent against `cohort_scope`, or not a
/// group-ref). A row that states no scope is refused under that token on
/// every table (CC 2.1, rc24 e7fd4ec6).
pub fn check_owner_binding(payload: &Value) -> Result<(), Invalid> {
    let text = |name: &str| payload.get_text(name).and_then(Value::as_text);
    if !text("author").is_some_and(is_identity_ref) {
        return Err(bad("author"));
    }
    if text("delegation_purpose") != Some(OWNER_BINDING_PURPOSE) {
        return Err(bad("delegation_purpose"));
    }
    if let Some(scope) = payload.get_text("scope") {
        let a = scope
            .as_array()
            .filter(|a| !a.is_empty() && a.iter().all(|t| t.as_text().is_some()))
            .ok_or(bad("scope"))?;
        super::check_set(a, "scope")?;
    }
    check_delegation_term(payload)?;
    check_cohort_placement(payload)?;
    let refs = payload.get_text("refs");
    match payload.get_text("on_behalf_of") {
        None if refs.is_some() => return Err(bad("refs")),
        None => {},
        Some(v) => {
            if !v.as_text().is_some_and(is_group_ref) || refs.is_none() {
                return Err(bad("on_behalf_of"));
            }
            let only_head = refs
                .and_then(Value::as_map)
                .is_some_and(|m| matches!(m, [(k, _)] if k.as_text() == Some("head")));
            if !only_head {
                return Err(bad("refs"));
            }
        },
    }
    Ok(())
}

/// An `mls:leaf_vouch` payload (CC 5.1; `leaf-vouch` in CC's
/// `family_payloads_v2.cddl`), with the row's CWT `sub`.
///
/// # Errors
///
/// [`Invalid::LeafVouchPresentationInvalid`] where `leaves` is not an array
/// of length exactly 1, 8 or 32; [`Invalid::Malformed`] naming `author` (not
/// an identity reference, or not the `sub`), `suite` (neither 77 nor
/// 61517), `leaves` (an
/// element that is not a blinded element, or more than one under a room
/// element that is not a blinded element), `valid_from`, `valid_until` (absent, not later than `valid_from`,
/// or more than [`LEAF_VOUCH_MAX_SECS`] after it) or `refs` (anything but
/// the one role `also.voice`).
pub fn check_leaf_vouch(sub: &str, payload: &Value) -> Result<(), Invalid> {
    let author = payload.get_text("author").and_then(Value::as_text);
    if !author.is_some_and(|a| is_identity_ref(a) && a == sub) {
        return Err(bad("author"));
    }
    if !payload
        .get_text("suite")
        .and_then(Value::as_u64)
        .is_some_and(|s| LEAF_SUITES.contains(&s))
    {
        return Err(bad("suite"));
    }
    let leaves = payload
        .get_text("leaves")
        .and_then(Value::as_array)
        .filter(|l| LEAF_VOUCH_LENGTHS.contains(&l.len()))
        .ok_or(Invalid::LeafVouchPresentationInvalid)?;
    let blinded = |e: &Value| {
        matches!(e, Value::Tag(super::TAG_REDACTED_ELEMENT, d)
            if d.as_bytes().is_some_and(|b| b.len() == 32))
    };
    if !leaves.iter().all(blinded) {
        return Err(bad("leaves"));
    }
    let from = payload
        .get_text("valid_from")
        .and_then(Value::as_u64)
        .ok_or(bad("valid_from"))?;
    let until = payload
        .get_text("valid_until")
        .and_then(Value::as_u64)
        .ok_or(bad("valid_until"))?;
    if until <= from || until > from.saturating_add(LEAF_VOUCH_MAX_SECS * 1000) {
        return Err(bad("valid_until"));
    }
    // It names no row, but the head of the signer's voice roster: a room
    // key's, or a self's key roster in which the signing key is seated (CC
    // ruling M10). Which of the two signs is not a shape fact, so a room
    // key's one entry is not read here.
    if let Some(refs) = payload.get_text("refs") {
        let only_voice = refs.as_map().is_some_and(|m| {
            matches!(m, [(k, also)] if k.as_text() == Some("also")
                && also.as_map().is_some_and(
                    |r| matches!(r, [(role, _)] if role.as_text() == Some("voice"))))
        });
        if !only_voice {
            return Err(bad("refs"));
        }
    }
    Ok(())
}

/// A `window:{state}` payload, by its leaf (CC 3.3.6.4; `window-step` in
/// CC's `family_payloads_v2.cddl`): `held`, `landed` or `refused`.
///
/// # Errors
///
/// [`Invalid::Malformed`] naming `dimension` (a leaf outside the three),
/// `author`, `score` (carried), `election_id` or `candidate` (not a digest,
/// not an identity reference), or `refs`: a `refs.head`, a held row that names
/// neither an opener nor an election or that names both, an election's held
/// row without `also.cites`, a landing without `refs.prev`, or a landing with
/// any role beside `target`, `prev`, `also.cites` and `also.voice`. A held row
/// may carry `refs.prev`; `further_prev` only beside it is
/// [`super::check_refs`]'s rule.
///
/// Every row of a private room names its signer's voice head under
/// `also.voice` or is refused at the room's door (CC 3.1.3.2), so a landing
/// names it there, a set of exactly one: the payload's "no other role" is read
/// with that head set aside (the Constitution's ruling in
/// CIRISAI/CIRISConstitution#344, derived; v1.0-rc26 states it nowhere yet).
/// Whether the row is a private room's is that door's to read.
///
/// A landing without `refs.target` closes a window of an election. Whether
/// the held row it names is one of an election, and with a target whether it
/// holds the same opener, needs that row and is the fold's, as is whether the
/// rows under `also.cites` give the election's id.
///
/// Which rows a held row may name under `prev` and `further_prev` hangs on
/// its proposal (CC 3.3.6.4, rc24): rows of the key roster a proposal that
/// changes one names, and none on any other. That reads the opener, so it is
/// no door rule here: a held row that breaks it is no held row, read once
/// the proposal it names is held, and a landing that names it concludes
/// nothing. Both readings are the fold's.
pub fn check_window_step(leaf: Option<&str>, payload: &Value) -> Result<(), Invalid> {
    let landing = match leaf {
        Some("held") => false,
        Some("landed" | "refused") => true,
        _ => return Err(bad("dimension")),
    };
    if !payload
        .get_text("author")
        .and_then(Value::as_text)
        .is_some_and(is_identity_ref)
    {
        return Err(bad("author"));
    }
    if payload.get_text("score").is_some() {
        return Err(bad("score"));
    }
    let refs = payload.get_text("refs").ok_or(bad("refs"))?;
    if refs.get_text("head").is_some() {
        return Err(bad("refs"));
    }
    if !landing {
        let opener = refs.get_text("target").is_some();
        let Some(election) = payload.get_text("election_id") else {
            return if opener { Ok(()) } else { Err(bad("refs")) };
        };
        super::check_hash_digest(election, "election_id")?;
        if let Some(candidate) = payload.get_text("candidate") {
            if !candidate.as_text().is_some_and(is_identity_ref) {
                return Err(bad("candidate"));
            }
        }
        let names_its_rows = refs
            .get_text("also")
            .is_some_and(|also| also.get_text("cites").is_some());
        if opener || !names_its_rows {
            return Err(bad("refs"));
        }
    } else {
        if refs.get_text("prev").is_none() {
            return Err(bad("refs"));
        }
        let closed = refs.as_map().is_some_and(|m| {
            m.iter().all(|(k, v)| match k.as_text() {
                Some("target" | "prev") => true,
                Some("also") => v.as_map().is_some_and(|roles| {
                    roles
                        .iter()
                        .all(|(role, _)| matches!(role.as_text(), Some("cites" | "voice")))
                }),
                _ => false,
            })
        });
        if !closed {
            return Err(bad("refs"));
        }
    }
    Ok(())
}

/// `key:revocation:v1` (CC 2.4.1.1): authored by the revoker; `sub` the
/// revoked key's identity reference (its thumbprint, never a label);
/// `revoked_after`, where present, an ms-time (absent: revoke-all). The
/// family is unparameterized, so the payload carries no `dimension` (CC 3.1.3;
/// one carried is not read). Who may revoke and what it ends are read
/// after the door: only a revocation the key signs itself ends its liveness
/// ([`super::keys::KeyRecordDirectory::insert_revocation`]).
pub fn check_key_revocation(sub: &str, payload: &Value) -> Result<(), Invalid> {
    if !is_identity_ref(sub) {
        return Err(bad("sub"));
    }
    if !payload
        .get_text("author")
        .and_then(Value::as_text)
        .is_some_and(is_identity_ref)
    {
        return Err(bad("author"));
    }
    if payload
        .get_text("revoked_after")
        .is_some_and(|v| v.as_u64().is_none())
    {
        return Err(bad("revoked_after"));
    }
    Ok(())
}

/// The family id of `consent:replication:{version}`.
pub const CONSENT_REPLICATION_FAMILY: &str = "consent:replication:.version";
/// The family id of `consent:state:{stance}`.
pub const CONSENT_STATE_FAMILY: &str = "consent:state:.stance";
/// The family id of `config:{scope}`.
pub const CONFIG_FAMILY: &str = "config:.scope";
/// The family id of `file:{version}`.
pub const FILE_FAMILY: &str = "file:.version";
/// The largest file carried in its row: 16,384 bytes by the file's whole
/// size (CC 3.1.3.4, `shaped_file_max_bytes`).
pub const FILE_IN_ROW_MAX_BYTES: u64 = 16_384;
/// The scopes of a replication grant's cohort entry (CC 3.3.7).
pub const REPLICATION_COHORT_SCOPES: [&str; 4] = ["self", "family", "community", "affiliations"];

fn invalid(member: &'static str) -> Invalid {
    Invalid::PayloadInvalid { member }
}

fn text_of<'a>(payload: &'a Value, name: &str) -> Option<&'a str> {
    payload.get_text(name).and_then(Value::as_text)
}

fn identity_member<'a>(payload: &'a Value, name: &'static str) -> Result<&'a str, Invalid> {
    text_of(payload, name)
        .filter(|s| is_identity_ref(s))
        .ok_or(invalid(name))
}

/// Where a row of a CC 2.6.1.4 payload table is placed: `cohort_scope` is
/// one of the seven of CC 2.1, `community_id` is present iff it is
/// `community` or `affiliations`, `family_id` iff it is `family`, each a
/// group-ref. Returns the scope.
///
/// # Errors
///
/// [`Invalid::PayloadInvalid`] naming `cohort_scope`, `community_id` or
/// `family_id`.
pub fn check_cohort_placement(payload: &Value) -> Result<&str, Invalid> {
    let cohort = text_of(payload, "cohort_scope")
        .filter(|c| COHORT_SCOPES.contains(c))
        .ok_or(invalid("cohort_scope"))?;
    for (name, wanted) in [
        (
            "community_id",
            matches!(cohort, "community" | "affiliations"),
        ),
        ("family_id", cohort == "family"),
    ] {
        match payload.get_text(name) {
            None if !wanted => {},
            Some(v) if wanted && v.as_text().is_some_and(is_group_ref) => {},
            _ => return Err(invalid(name)),
        }
    }
    Ok(cohort)
}

/// A roster, a membership change, a `keeps` row and a resignation are
/// placed in the group they name (CC 2.1, rc24 e7fd4ec6): the group a
/// `group:roster` row, a `membership:widening` or `membership:removal` row,
/// a `membership:keeps` row or a `membership:resignation` carries in `group`
/// is the group it is placed in, so no two readers see two groups in one
/// row. Other rows that carry a group take no such rule: an owner-binding
/// made for an organisation and a replication consent are placed elsewhere.
///
/// - Placed at `family`: `group_kind` is `family` and `family_id` equals
///   `group`.
/// - Placed at `community` or `affiliations`: `group_kind` is `community`
///   and `community_id` equals `group` (an affiliation is a community, and
///   its rows are placed in it).
/// - Such a row is placed at no other scope.
///
/// The reader applies it after the family's own shape rule. That
/// `cohort_scope` is one of the seven and the id a group-ref is
/// [`check_cohort_placement`]'s.
///
/// # Errors
///
/// [`Invalid::PayloadInvalid`] naming `cohort_scope` (absent, or a scope
/// other than the three), `group_kind` (not the kind the scope asks),
/// `group` (absent or not text), or `family_id` / `community_id` (not equal
/// to `group`).
pub fn check_group_row_placement(payload: &Value) -> Result<(), Invalid> {
    let (kind, id) = match text_of(payload, "cohort_scope") {
        Some("family") => ("family", "family_id"),
        Some("community" | "affiliations") => ("community", "community_id"),
        _ => return Err(invalid("cohort_scope")),
    };
    if text_of(payload, "group_kind") != Some(kind) {
        return Err(invalid("group_kind"));
    }
    let group = text_of(payload, "group").ok_or(invalid("group"))?;
    if text_of(payload, id) != Some(group) {
        return Err(invalid(id));
    }
    Ok(())
}

/// An epoch key grant placed in a community names that community (CC 2.1,
/// rc24 e7fd4ec6): a `key_grant:epoch` row placed at `community` or
/// `affiliations` carries a
/// `community_id` equal to its `community`, the community whose epoch key it
/// wraps. Placed at any other scope there is no id to compare and no rule.
///
/// # Errors
///
/// [`Invalid::PayloadInvalid`] naming `community_id`.
pub fn check_epoch_grant_placement(payload: &Value) -> Result<(), Invalid> {
    let in_a_community = matches!(
        text_of(payload, "cohort_scope"),
        Some("community" | "affiliations")
    );
    if in_a_community && text_of(payload, "community_id") != text_of(payload, "community") {
        return Err(invalid("community_id"));
    }
    Ok(())
}

/// A reply's placement (`membership-reply`, CC 2.6.1.4, CC 2.1): it states
/// `cohort_scope` and the group id pair it asks. Nothing here depends on the
/// row the reply answers: a reply is placed as that row is (a proposal's
/// group, a duty conferral's placement, a root grant's `federation`), and its
/// `sub` against its author is likewise the walk's, with the answered row held
/// (`build_standing`), so the door reads the same on every node whatever it
/// holds.
///
/// # Errors
///
/// [`Invalid::PayloadInvalid`] naming `cohort_scope`, `community_id` or
/// `family_id`.
pub fn check_reply_placement(payload: &Value) -> Result<(), Invalid> {
    check_cohort_placement(payload).map(|_| ())
}

/// `membership:resignation:v1` (`membership-resignation`, CC 2.6.1.4,
/// CC 3.1.3.2, CC 3.3.4): authored by the leaving member alone, `author`
/// equal to `member` and to the CWT `sub`; `group_kind` and `group`; a
/// `reason` code where carried; `cohort_scope` and its group id pair; the
/// roster head it acts from in `refs.head`. It names no target and answers
/// nothing.
///
/// # Errors
///
/// [`Invalid::PayloadInvalid`] naming the member off its rule.
pub fn check_membership_resignation(sub: &str, payload: &Value) -> Result<(), Invalid> {
    let author = identity_member(payload, "author")?;
    if identity_member(payload, "member")? != author {
        return Err(invalid("member"));
    }
    if sub != author {
        return Err(invalid("sub"));
    }
    if !matches!(text_of(payload, "group_kind"), Some("family" | "community")) {
        return Err(invalid("group_kind"));
    }
    if !text_of(payload, "group").is_some_and(is_group_ref) {
        return Err(invalid("group"));
    }
    if payload
        .get_text("reason")
        .is_some_and(|r| r.as_u64().is_none())
    {
        return Err(invalid("reason"));
    }
    check_cohort_placement(payload)?;
    if refs_member(payload, "head").is_none()
        || refs_member(payload, "target").is_some()
        || refs_member(payload, "answers").is_some()
    {
        return Err(invalid("refs"));
    }
    Ok(())
}

/// `duty_seat:end:v1` (`duty-seat-end`, CC 2.6.1.4, CC 4.5.13, CC 3.1.3),
/// with the statement's CWT `sub`: the end of one duty seat by a count. The
/// row is counted and carries no `author`; its type is `scores` and it
/// carries no score; it states its `dimension`; it is placed at `community`
/// and names the room in `community_id`; `holder` is the one key the seat
/// names, equal to `sub` (as a membership change's `member` is), so every
/// voice of one recall signs one row and the recalls of two holders are two
/// rows; `duty` is the one duty; and `refs.head` names the newest counted
/// roster head its voices stand on (further heads under `further_heads`,
/// which [`super::check_refs`] holds to a set). It names no target: it ends
/// that holder's seat for that duty however the holder was seated.
///
/// Whether `duty` is in force in the room, whether `holder` holds that seat,
/// and whether the row's voices meet the members' recall or the duty
/// holders' own count need rows held and are the fold's.
///
/// # Errors
///
/// [`Invalid::PayloadInvalid`] naming `author` or `score` (present),
/// `dimension` (absent), `cohort_scope` (absent or not `community`),
/// `community_id`, `holder`, `sub` (not the holder), `duty` or `refs`
/// (`refs.head` absent or `refs.target` present).
pub fn check_duty_seat_end(sub: &str, payload: &Value) -> Result<(), Invalid> {
    if payload.get_text("author").is_some() {
        return Err(invalid("author"));
    }
    if payload.get_text("score").is_some() {
        return Err(invalid("score"));
    }
    if text_of(payload, "dimension").is_none() {
        return Err(invalid("dimension"));
    }
    if check_cohort_placement(payload)? != "community" {
        return Err(invalid("cohort_scope"));
    }
    if identity_member(payload, "holder")? != sub {
        return Err(invalid("sub"));
    }
    if text_of(payload, "duty").is_none() {
        return Err(invalid("duty"));
    }
    if refs_member(payload, "head").is_none() || refs_member(payload, "target").is_some() {
        return Err(invalid("refs"));
    }
    Ok(())
}

/// `trust:confers:v1` (`trust-confers`, CC 2.6.1.4, CC 3.1.2.1): a root's
/// grant is placed at `federation`.
///
/// # Errors
///
/// [`Invalid::PayloadInvalid`] naming `cohort_scope` (absent or not
/// `federation`), or a group id the placement does not ask.
pub fn check_trust_confers(payload: &Value) -> Result<(), Invalid> {
    if check_cohort_placement(payload)? != "federation" {
        return Err(invalid("cohort_scope"));
    }
    Ok(())
}

/// Whether `v` is a set of text: an array of text, sorted by encoding with
/// no repeat (CC 2.6.1.2); `non_empty` asks at least one.
fn text_set(v: &Value, member: &'static str, non_empty: bool) -> Result<(), Invalid> {
    let a = v
        .as_array()
        .filter(|a| (!non_empty || !a.is_empty()) && a.iter().all(|t| t.as_text().is_some()))
        .ok_or(invalid(member))?;
    super::check_set(a, member)
}

/// `consent:replication:{version}` (`consent-replication`, CC 2.6.1.4,
/// CC 3.3.7), with the row's CWT `sub` (the recipient peer).
///
/// Authored (the granting node, or the owner on an owner's grant);
/// `subject_kind` the constant `consent_replication` and `grants` the
/// constant `replication`; `attestation_prefixes` a set of at least one
/// prefix; `subject_key_ids` exactly the recipient peer, equal to `sub`;
/// `for_key_id` an identity reference where carried, and `cohorts` only
/// beside it, a set of closed entries (`scope` one of `self`, `family`,
/// `community`, `affiliations`; `target` a group-ref, absent iff the scope is
/// `self`). The grant is placed at `federation`, or at `self` (an owner's
/// cohorts grant, or an unannounced node's); at `federation` it cites the
/// federation owner-bindings of its two nodes under `refs.also.cites`.
/// Which rows those are, and whether they are held and live, are the fold's.
///
/// # Errors
///
/// [`Invalid::PayloadInvalid`] naming the member off its rule;
/// [`Invalid::SetOrder`] for a set out of order or holding a repeat.
pub fn check_consent_replication(sub: &str, payload: &Value) -> Result<(), Invalid> {
    identity_member(payload, "author")?;
    if text_of(payload, "subject_kind") != Some("consent_replication") {
        return Err(invalid("subject_kind"));
    }
    if text_of(payload, "grants") != Some("replication") {
        return Err(invalid("grants"));
    }
    text_set(
        payload
            .get_text("attestation_prefixes")
            .ok_or(invalid("attestation_prefixes"))?,
        "attestation_prefixes",
        true,
    )?;
    let one = payload
        .get_text("subject_key_ids")
        .and_then(Value::as_array)
        .is_some_and(|a| matches!(a, [p] if p.as_text() == Some(sub) && is_identity_ref(sub)));
    if !one {
        return Err(invalid("subject_key_ids"));
    }
    let for_key = match payload.get_text("for_key_id") {
        None => false,
        Some(v) if v.as_text().is_some_and(is_identity_ref) => true,
        Some(_) => return Err(invalid("for_key_id")),
    };
    if let Some(c) = payload.get_text("cohorts") {
        if !for_key {
            return Err(invalid("cohorts"));
        }
        let entries = c.as_array().ok_or(invalid("cohorts"))?;
        for e in entries {
            let m = e.as_map().ok_or(invalid("cohorts"))?;
            let scope = e
                .get_text("scope")
                .and_then(Value::as_text)
                .filter(|s| REPLICATION_COHORT_SCOPES.contains(s))
                .ok_or(invalid("cohorts"))?;
            let target = e.get_text("target");
            let closed = m
                .iter()
                .all(|(k, _)| matches!(k.as_text(), Some("scope" | "target")));
            let target_ok = match target {
                None => scope == "self",
                Some(t) => scope != "self" && t.as_text().is_some_and(is_group_ref),
            };
            if !closed || !target_ok {
                return Err(invalid("cohorts"));
            }
        }
        super::check_set(entries, "cohorts")?;
    }
    match check_cohort_placement(payload)? {
        "federation" => {
            let cites = payload
                .get_text("refs")
                .and_then(|r| r.get_text("also"))
                .and_then(|a| a.get_text("cites"))
                .is_some();
            if !cites {
                return Err(invalid("refs"));
            }
        },
        "self" => {},
        _ => return Err(invalid("cohort_scope")),
    }
    Ok(())
}

/// A consent row of any leaf other than replication (`consent-leaf`,
/// CC 2.6.1.4, CC 3.3.1), by its leaf: authored by the emitter its class
/// names; `scope` (a bare token or a set of tokens) on `consent:state:granted`
/// and on no other leaf, a granted row without it malformed; `for_key_id` an
/// identity reference where carried; `cohort_scope` and its group id pair.
///
/// # Errors
///
/// [`Invalid::PayloadInvalid`] naming the member off its rule;
/// [`Invalid::SetOrder`] for a `scope` set out of order or holding a repeat.
pub fn check_consent_leaf(granted: bool, payload: &Value) -> Result<(), Invalid> {
    identity_member(payload, "author")?;
    match (payload.get_text("scope"), granted) {
        (None, false) => {},
        (Some(Value::Text(_)), true) => {},
        (Some(v @ Value::Array(_)), true) => text_set(v, "scope", false)?,
        _ => return Err(invalid("scope")),
    }
    if payload
        .get_text("for_key_id")
        .is_some_and(|v| !v.as_text().is_some_and(is_identity_ref))
    {
        return Err(invalid("for_key_id"));
    }
    check_cohort_placement(payload)?;
    Ok(())
}

/// A node's configuration, `config:{scope}` (`config-row`, CC 2.6.1.4,
/// CC 3.1.9, CC 3.4.5), with the row's CWT `sub` (the node): authored by the
/// node or its live owner; the configuration value in `body`; `cohort_scope`
/// and its group id pair. A node's own row (its `author` is `sub`) names no
/// head; an owner's row about its node names the owner-binding in
/// `refs.head` (CC 3.4.5). Whether that binding is the live owner's is the
/// fold's. For the scope `refused_peer` the body carries exactly one member,
/// `refused_peer`, the identity reference of the one peer the node refuses
/// rows from (CC 3.4, `config-row`, rc24 c31dc103).
///
/// # Errors
///
/// [`Invalid::PayloadInvalid`] naming `author`, `body`, `cohort_scope`,
/// `community_id`, `family_id` or `refs`.
pub fn check_config_row(sub: &str, payload: &Value) -> Result<(), Invalid> {
    let author = identity_member(payload, "author")?;
    let Some(body) = payload.get_text("body").and_then(Value::as_map) else {
        return Err(invalid("body"));
    };
    if family::dimension_leaf(CONFIG_FAMILY, payload).as_deref() == Some("refused_peer") {
        match body {
            [(Value::Text(k), Value::Text(peer))]
                if k == "refused_peer" && is_identity_ref(peer) => {},
            _ => return Err(invalid("body")),
        }
    }
    check_cohort_placement(payload)?;
    let head = refs_member(payload, "head").is_some();
    if head == (author == sub) {
        return Err(invalid("refs"));
    }
    Ok(())
}

fn digest_of(v: &Value) -> Option<[u8; 32]> {
    match v {
        Value::Array(a) => match a.as_slice() {
            [alg, d] if alg.as_i64() == Some(-16) => d.as_bytes()?.try_into().ok(),
            _ => None,
        },
        Value::Text(t) => {
            let h = t.strip_prefix("sha256:")?;
            if h.len() != 64 || h.bytes().any(|b| b.is_ascii_uppercase()) {
                return None;
            }
            hex::decode(h).ok()?.try_into().ok()
        },
        _ => None,
    }
}

/// A small file in its row (CC 3.1.3.4): the body of a `file:{version}` row
/// carries `bytes` iff its `size` is at most [`FILE_IN_ROW_MAX_BYTES`], and
/// the row of a chunked file, which names its stream (`stream_id`), never
/// does. Where carried, the length of `bytes` is `size` and its SHA-256 is
/// `digest` (a hash-digest `[-16, digest]`, or `sha256:` and 64 lowercase hex
/// digits). Checked with no key. A row with no `body` is not read here.
///
/// # Errors
///
/// [`Invalid::PayloadInvalid`] (token `edition2_payload_invalid`) naming
/// `bytes`, `size` or `digest`.
pub fn check_file_bytes(payload: &Value) -> Result<(), Invalid> {
    use sha2::{Digest as _, Sha256};
    let Some(body) = payload.get_text("body") else {
        return Ok(());
    };
    let bytes = body.get_text("bytes");
    let chunked = body.get_text("stream_id").is_some() || payload.get_text("stream_id").is_some();
    if chunked {
        return match bytes {
            Some(_) => Err(invalid("bytes")),
            None => Ok(()),
        };
    }
    let size = match body.get_text("size") {
        None if bytes.is_none() => return Ok(()),
        None => return Err(invalid("size")),
        Some(s) => s.as_u64().ok_or(invalid("size"))?,
    };
    let Some(bytes) = bytes else {
        return if size <= FILE_IN_ROW_MAX_BYTES {
            Err(invalid("bytes"))
        } else {
            Ok(())
        };
    };
    let b = bytes.as_bytes().ok_or(invalid("bytes"))?;
    if size > FILE_IN_ROW_MAX_BYTES || u64::try_from(b.len()).ok() != Some(size) {
        return Err(invalid("bytes"));
    }
    let digest = body
        .get_text("digest")
        .and_then(digest_of)
        .ok_or(invalid("digest"))?;
    let got: [u8; 32] = Sha256::digest(b).into();
    if !bool::from(subtle::ConstantTimeEq::ct_eq(&got[..], &digest[..])) {
        return Err(invalid("digest"));
    }
    Ok(())
}

/// The `also` roles a row's `refs` carries, each with its entry count, and
/// whether `refs` carries any member but `also`. `None` where `refs` is
/// absent.
fn also_roles(payload: &Value) -> Option<(Vec<(&str, usize)>, bool)> {
    let refs = payload.get_text("refs")?;
    let mut other = false;
    let mut roles = Vec::new();
    for (k, v) in refs.as_map().unwrap_or(&[]) {
        match k.as_text() {
            Some("also") => {
                for (r, e) in v.as_map().unwrap_or(&[]) {
                    let n = e.as_array().map_or(1, <[Value]>::len);
                    roles.push((r.as_text().unwrap_or(""), n));
                }
            },
            _ => other = true,
        }
    }
    Some((roles, other))
}

fn message_bytes(payload: &Value) -> Result<&[u8], Invalid> {
    payload
        .get_text("message")
        .and_then(Value::as_bytes)
        .ok_or(invalid("message"))
}

/// The `suite` of an MLS row: 0x004D or 0xF04D (CC ruling M9, 2026-12-04).
fn mls_suite(payload: &Value) -> Result<u64, Invalid> {
    payload
        .get_text("suite")
        .and_then(Value::as_u64)
        .filter(|s| LEAF_SUITES.contains(s))
        .ok_or(invalid("suite"))
}

/// An `mls:key_package:v1` row (CC 5.1, CC 3.1.4): `message` a byte string
/// (the serialized KeyPackage), `suite` 0x004D or 0xF04D and always carried
/// (CC ruling M9), `last_resort` the literal `true` where carried (M12), and
/// `refs`, where present, only `also` roles: the head of the signer's voice
/// roster under `voice`, and the one `mls:commit` row its signer joined at
/// under `cites` (exactly one; CC v1.0-rc23-pre15). No reader checks the
/// cited row's family: a cite of another row is admitted and closes nothing
/// in Kernel's reading.
///
/// # Errors
/// [`Invalid::PayloadInvalid`] naming `message`, `suite`, `last_resort` or
/// `refs`.
pub fn check_mls_key_package(payload: &Value) -> Result<(), Invalid> {
    message_bytes(payload)?;
    mls_suite(payload)?;
    // `last_resort` is the literal `true` where present (CC ruling M12); that
    // it agrees with the KeyPackage inside `message` is the door's.
    if payload
        .get_text("last_resort")
        .is_some_and(|v| !matches!(v, Value::Bool(true)))
    {
        return Err(invalid("last_resort"));
    }
    match also_roles(payload) {
        None => Ok(()),
        Some((roles, false))
            if !roles.is_empty()
                && roles
                    .iter()
                    .all(|(r, n)| *r == "voice" || (*r == "cites" && *n == 1)) =>
        {
            Ok(())
        },
        Some(_) => Err(invalid("refs")),
    }
}

/// An `mls:commit:v1` row (CC 5.1, CC 3.1.4): `message` a byte string (the
/// serialized Commit); `mls = { gen, suite }` always carried (CC ruling M9;
/// [`super::group::check_roster_mls`]'s shape); `call` a 32-byte string,
/// only on a call group's Commit; `evidence_refs` (the tree blob) only under
/// 0xF04D and then exactly one digest (that a Commit adding a member names
/// one is the door's: the shape reader cannot see adds); no `group`; and `refs` naming the roster head it realises under
/// `head`, the KeyPackages it spends under the `also` role `cites`, and
/// where its signer is a roster key the head of that voice roster under
/// `voice` (CC ruling M10; [`super::check_refs`] holds it to one). Whether
/// `mls` is the roster's is the door's.
///
/// # Errors
/// [`Invalid::PayloadInvalid`] naming `message`, `mls`, `call`,
/// `evidence_refs`, `group` or `refs`.
pub fn check_mls_commit(payload: &Value) -> Result<(), Invalid> {
    message_bytes(payload)?;
    let mls = payload.get_text("mls").ok_or(invalid("mls"))?;
    super::group::check_roster_mls(mls)?;
    if payload
        .get_text("call")
        .is_some_and(|c| c.as_bytes().is_none_or(|b| b.len() != 32))
    {
        return Err(invalid("call"));
    }
    if let Some(e) = payload.get_text("evidence_refs") {
        let composite = mls.get_text("suite").and_then(Value::as_u64) == Some(LEAF_SUITE_COMPOSITE);
        if !composite || e.as_array().is_none_or(|a| a.len() != 1) {
            return Err(invalid("evidence_refs"));
        }
    }
    if payload.get_text("group").is_some() {
        return Err(invalid("group"));
    }
    if refs_member(payload, "head").is_none() {
        return Err(invalid("refs"));
    }
    match also_roles(payload) {
        Some((roles, _)) if roles.iter().all(|(r, _)| matches!(*r, "cites" | "voice")) => Ok(()),
        _ => Err(invalid("refs")),
    }
}

/// An `mls:welcome:v1` row (CC 5.1, CC 5.4.4): placed at `self`; `message`
/// the deterministic encoding of `[enc, ct]` with `enc` exactly 1120 bytes;
/// `refs` naming exactly one Commit under the `also` role `cites`, the
/// signer's voice roster head under `voice` where it names one (CC ruling
/// M10), and no head. Whether it opens is the joiner's alone (`mls_welcome_unopened`,
/// [`super::room::open_mls_welcome`]), never the door's.
///
/// # Errors
/// [`Invalid::PayloadInvalid`] naming `cohort_scope`, `message` or `refs`.
pub fn check_mls_welcome(payload: &Value) -> Result<(), Invalid> {
    if text_of(payload, "cohort_scope") != Some("self") {
        return Err(invalid("cohort_scope"));
    }
    if super::room::mls_welcome_parts(message_bytes(payload)?).is_none() {
        return Err(invalid("message"));
    }
    match also_roles(payload) {
        Some((roles, false))
            if roles.iter().filter(|(r, _)| *r == "cites").count() == 1
                && roles
                    .iter()
                    .all(|r| matches!(r, ("cites", 1) | ("voice", _))) =>
        {
            Ok(())
        },
        _ => Err(invalid("refs")),
    }
}

/// A `view_consent:{class}` row (CC 4.5.13, CC 3.1.9.2): `refs` names the
/// one item it answers under the `also` role `cites`, and no other row.
/// That its author is its `sub` is the family model's (`subject`).
///
/// # Errors
/// [`Invalid::PayloadInvalid`] naming `refs`.
pub fn check_view_consent(payload: &Value) -> Result<(), Invalid> {
    match also_roles(payload) {
        Some((roles, false)) if roles.as_slice() == [("cites", 1)] => Ok(()),
        _ => Err(invalid("refs")),
    }
}

/// A `trace:complete` row (CC 3.1.5, CDDL `trace-complete`): exactly one of
/// `trace` (the post-scrub trace inline, a map keyed by text) and `manifest`
/// (the oversize form, `trace-manifest`: `schema` `"trace_manifest:v1"`,
/// `content_hash` `"sha256:"` and 64 lowercase hex, `byte_len` an integer of
/// at least 1, `component_count` an integer of at least 0); `run_kind` one
/// of [`TRACE_RUN_KINDS`]; and `refs`, where carried (the agent has an
/// owner or an occurrence row), naming the owner-binding under `head`, the
/// signer's occurrence row under the `also` role `cites` (CC 3.1.8.1), or
/// both; a trace naming neither carries no `refs`. A row off the shape is
/// refused, never truncated.
///
/// # Errors
/// [`Invalid::TraceFieldShape`] naming `trace`, `manifest`, `run_kind` or
/// `refs`.
pub fn check_trace_complete(payload: &Value) -> Result<(), Invalid> {
    let shape = |member| Invalid::TraceFieldShape { member };
    match (payload.get_text("trace"), payload.get_text("manifest")) {
        (Some(trace), None) => {
            let fields = trace.as_map().ok_or(shape("trace"))?;
            if fields.iter().any(|(k, _)| k.as_text().is_none()) {
                return Err(shape("trace"));
            }
        },
        (None, Some(manifest)) => check_trace_manifest(manifest).ok_or(shape("manifest"))?,
        (Some(_), Some(_)) => return Err(shape("manifest")),
        (None, None) => return Err(shape("trace")),
    }
    if !payload
        .get_text("run_kind")
        .and_then(Value::as_text)
        .is_some_and(|k| TRACE_RUN_KINDS.contains(&k))
    {
        return Err(shape("run_kind"));
    }
    // `? "refs": refs` (v1.0-rc24-pre1 `trace-complete`): "The agent's
    // owner-binding it signs under, under head; the signer's occurrence row,
    // under the also role cites; a trace of an agent with neither names
    // none." Carried, it names one of the two; either may stand alone.
    if let Some(refs) = payload.get_text("refs") {
        let cites = refs
            .get_text("also")
            .and_then(|a| a.get_text("cites"))
            .and_then(Value::as_array)
            .is_some_and(|c| !c.is_empty());
        if refs.get_text("head").is_none() && !cites {
            return Err(shape("refs"));
        }
    }
    Ok(())
}

/// `trace-manifest`'s four members (CC 3.1.5); others are open.
fn check_trace_manifest(m: &Value) -> Option<()> {
    m.as_map()?;
    (m.get_text("schema")?.as_text()? == "trace_manifest:v1").then_some(())?;
    let hash = m
        .get_text("content_hash")?
        .as_text()?
        .strip_prefix("sha256:")?;
    (hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .then_some(())?;
    matches!(m.get_text("byte_len")?, Value::Uint(n) if *n >= 1).then_some(())?;
    matches!(m.get_text("component_count")?, Value::Uint(_)).then_some(())
}

/// The reader's call: apply the rule of `family` to `payload`, by the leaf
/// its `dimension` binds. Other families have no rule here.
pub(super) fn check_family_shape(
    family_id: &str,
    sub: &str,
    payload: &Value,
) -> Result<(), Invalid> {
    match family_id {
        MEMBERSHIP_FAMILY => match family::dimension_leaf(family_id, payload).as_deref() {
            Some("acceptance" | "decline") => {
                check_reply(payload)?;
                check_reply_placement(payload)
            },
            Some("keeps") => {
                check_membership_keeps(payload)?;
                check_group_row_placement(payload)
            },
            Some("resignation") => {
                check_membership_resignation(sub, payload)?;
                check_group_row_placement(payload)
            },
            Some("widening" | "removal") => check_group_row_placement(payload),
            _ => Ok(()),
        },
        KEY_GRANT_FAMILY => match family::dimension_leaf(family_id, payload).as_deref() {
            Some("epoch") => check_epoch_grant_placement(payload),
            _ => Ok(()),
        },
        ACT_ACK_FAMILY => check_act_ack(payload),
        TRUST_FAMILY => match family::dimension_leaf(family_id, payload).as_deref() {
            Some("accepts") => check_trust_accepts(sub, payload),
            Some("confers") => check_trust_confers(payload),
            _ => Ok(()),
        },
        CONSENT_REPLICATION_FAMILY => check_consent_replication(sub, payload),
        CONFIG_FAMILY => check_config_row(sub, payload),
        FILE_FAMILY => check_file_bytes(payload),
        f if f.starts_with("consent:") => check_consent_leaf(
            f == CONSENT_STATE_FAMILY
                && family::dimension_leaf(family_id, payload).as_deref() == Some("granted"),
            payload,
        ),
        OWNERSHIP_FAMILY => check_owner_binding(payload),
        KEY_REVOCATION_FAMILY => check_key_revocation(sub, payload),
        DUTY_SEAT_END_FAMILY => check_duty_seat_end(sub, payload),
        LEAF_VOUCH_FAMILY => check_leaf_vouch(sub, payload),
        MLS_KEY_PACKAGE_FAMILY => check_mls_key_package(payload),
        MLS_COMMIT_FAMILY => check_mls_commit(payload),
        MLS_WELCOME_FAMILY => check_mls_welcome(payload),
        VIEW_CONSENT_FAMILY => check_view_consent(payload),
        TRACE_FAMILY => match family::dimension_leaf(family_id, payload).as_deref() {
            Some("complete") => check_trace_complete(payload),
            _ => Ok(()),
        },
        WINDOW_FAMILY => check_window_step(
            family::dimension_leaf(family_id, payload).as_deref(),
            payload,
        ),
        OBJECTION_FAMILY => check_objection(
            family::dimension_leaf(family_id, payload).as_deref(),
            payload,
        ),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(s: &str) -> Value {
        Value::Text(s.into())
    }

    fn iref() -> Value {
        t(&super::super::identity_ref(&[7; 32]))
    }

    fn gref(n: u8) -> Value {
        use base64::Engine as _;
        t(&format!(
            "group-{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([n; 32])
        ))
    }

    fn row_ref() -> Value {
        Value::Array(vec![
            Value::Uint(2),
            Value::Array(vec![Value::Nint(15), Value::Bytes(vec![9; 32])]),
        ])
    }

    /// CC's node sample (rc22 462260c `owner-binding`).
    fn node() -> Vec<(&'static str, Value)> {
        vec![
            ("author", iref()),
            ("dimension", t("ownership:responsible_party:node:v1")),
            ("delegation_purpose", t("owner_binding")),
            (
                "scope",
                Value::Array(vec![t("infra:serve"), t("infra:attest")]),
            ),
            ("delegation_valid_until", Value::Uint(1_000 + 86_400_000)),
            ("cohort_scope", t("self")),
            ("asserted_at", Value::Uint(1_000)),
        ]
    }

    /// CC's organisation sample: an agent's binding, placed in a community.
    fn org() -> Vec<(&'static str, Value)> {
        let mut p = without(node(), "scope");
        p = with(p, "dimension", t("ownership:responsible_party:agent:v1"));
        p = with(p, "cohort_scope", t("community"));
        p = with(p, "community_id", gref(5));
        p = with(p, "on_behalf_of", gref(6));
        with(p, "refs", Value::Map(vec![(t("head"), row_ref())]))
    }

    fn with(
        mut p: Vec<(&'static str, Value)>,
        k: &'static str,
        v: Value,
    ) -> Vec<(&'static str, Value)> {
        p.retain(|(n, _)| *n != k);
        p.push((k, v));
        p
    }

    fn without(mut p: Vec<(&'static str, Value)>, k: &str) -> Vec<(&'static str, Value)> {
        p.retain(|(n, _)| *n != k);
        p
    }

    fn map(p: Vec<(&'static str, Value)>) -> Value {
        Value::Map(p.into_iter().map(|(k, v)| (t(k), v)).collect())
    }

    fn check(p: Vec<(&'static str, Value)>) -> Result<(), Invalid> {
        check_owner_binding(&Value::Map(p.into_iter().map(|(k, v)| (t(k), v)).collect()))
    }

    #[test]
    fn owner_binding_samples_pass() {
        // "infra:attest" sorts after "infra:serve" by encoding (longer text).
        assert_eq!(check(node()), Ok(()));
        assert_eq!(check(org()), Ok(()));
        // A member the form does not name is admitted (open payload).
        assert_eq!(check(with(node(), "kind", t("node"))), Ok(()));
        assert_eq!(
            check(with(node(), "delegation_valid_from", Value::Uint(2_000))),
            Ok(())
        );
    }

    #[test]
    fn delegation_term_is_ms_time_on_any_delegation() {
        let p = |m: Vec<(&str, Value)>| Value::Map(m.into_iter().map(|(k, v)| (t(k), v)).collect());
        let at = ("asserted_at", Value::Uint(1_000));
        assert_eq!(check_delegation_term(&p(vec![at.clone()])), Ok(()));
        assert_eq!(
            check_delegation_term(&p(vec![
                at.clone(),
                ("delegation_valid_from", Value::Uint(500)),
                ("delegation_valid_until", Value::Uint(501)),
            ])),
            Ok(())
        );
        assert_eq!(
            check_delegation_term(&p(vec![
                at.clone(),
                ("delegation_valid_from", t("2026-11-23T00:00:00.000Z")),
            ])),
            Err(Invalid::Malformed {
                member: "delegation_valid_from"
            })
        );
        for end in [t("2027-01-01T00:00:00.000Z"), Value::Uint(1_000)] {
            assert_eq!(
                check_delegation_term(&p(vec![at.clone(), ("delegation_valid_until", end)])),
                Err(Invalid::Malformed {
                    member: "delegation_valid_until"
                })
            );
        }
    }

    #[test]
    fn owner_binding_breaks_are_refused() {
        let bad = |m: &'static str| Err(Invalid::Malformed { member: m });
        assert_eq!(check(without(node(), "author")), bad("author"));
        assert_eq!(
            check(without(node(), "delegation_purpose")),
            bad("delegation_purpose")
        );
        assert_eq!(
            check(with(node(), "delegation_purpose", t("act_on_behalf"))),
            bad("delegation_purpose")
        );
        assert_eq!(
            check(with(node(), "scope", t("infra:attest"))),
            bad("scope")
        );
        assert_eq!(
            check(with(node(), "scope", Value::Array(vec![]))),
            bad("scope")
        );
        for unsorted in [
            vec![t("infra:attest"), t("infra:serve")],
            vec![t("infra:serve"), t("infra:serve")],
        ] {
            assert_eq!(
                check(with(node(), "scope", Value::Array(unsorted))),
                Err(Invalid::SetOrder { member: "scope" })
            );
        }
        // Its placement is read as every row's is: `edition2_payload_invalid`.
        let placed = |member| Err(Invalid::PayloadInvalid { member });
        assert_eq!(
            check(without(node(), "cohort_scope")),
            placed("cohort_scope")
        );
        assert_eq!(
            check(with(node(), "cohort_scope", t("room"))),
            placed("cohort_scope")
        );
        assert_eq!(
            Invalid::PayloadInvalid {
                member: "cohort_scope"
            }
            .token(),
            Some("edition2_payload_invalid")
        );
        assert_eq!(
            check(with(node(), "delegation_valid_until", t("2027-01-01"))),
            bad("delegation_valid_until")
        );
        // The end is later than the start: asserted_at, or the stated start.
        assert_eq!(
            check(with(node(), "delegation_valid_until", Value::Uint(1_000))),
            bad("delegation_valid_until")
        );
        assert_eq!(
            check(with(
                node(),
                "delegation_valid_from",
                Value::Uint(1_000 + 2 * 86_400_000)
            )),
            bad("delegation_valid_until")
        );
        // The group member the placement asks, and no other.
        assert_eq!(
            check(with(node(), "community_id", gref(5))),
            placed("community_id")
        );
        assert_eq!(
            check(with(node(), "cohort_scope", t("family"))),
            placed("family_id")
        );
        assert_eq!(
            check(without(org(), "community_id")),
            placed("community_id")
        );
        // on_behalf_of iff refs, and refs only head.
        assert_eq!(
            check(with(
                node(),
                "refs",
                Value::Map(vec![(t("head"), row_ref())])
            )),
            bad("refs")
        );
        assert_eq!(check(without(org(), "refs")), bad("on_behalf_of"));
        assert_eq!(
            check(with(
                org(),
                "refs",
                Value::Map(vec![
                    (t("head"), row_ref()),
                    (
                        t("also"),
                        Value::Map(vec![(t("cites"), Value::Array(vec![row_ref()]))])
                    ),
                ])
            )),
            bad("refs")
        );
    }

    /// `trace-complete` (CC 3.1.5), CC's refusal cases at pre14 among them.
    #[test]
    fn trace_complete_shape() {
        let manifest = |hash: &str, len: Value, count: Value| {
            Value::Map(vec![
                (t("schema"), t("trace_manifest:v1")),
                (t("content_hash"), t(hash)),
                (t("byte_len"), len),
                (t("component_count"), count),
            ])
        };
        let good_hash = format!("sha256:{}", "ab".repeat(32));
        let inline = || {
            vec![
                ("dimension", t("trace:complete:v1")),
                (
                    "trace",
                    Value::Map(vec![
                        (t("trace_level"), t("generic")),
                        (t("components"), Value::Array(vec![])),
                    ]),
                ),
                ("run_kind", t("production")),
                ("refs", Value::Map(vec![(t("head"), row_ref())])),
            ]
        };
        let oversize = |m: Value| with(without(without(inline(), "trace"), "refs"), "manifest", m);
        let shape = |p: Vec<(&'static str, Value)>| {
            check_trace_complete(&map(p)).map_err(|e| match e {
                Invalid::TraceFieldShape { member } => member,
                e => panic!("{e:?}"),
            })
        };
        let m_ok = manifest(&good_hash, Value::Uint(70_000), Value::Uint(12));
        assert_eq!(shape(inline()), Ok(()));
        assert_eq!(shape(oversize(m_ok.clone())), Ok(()));
        assert_eq!(
            shape(with(oversize(m_ok.clone()), "run_kind", t("mock"))),
            Ok(())
        );
        // `refs`: head and cites, cites only, neither (rc24 `trace-complete`).
        let cites = || {
            (
                t("also"),
                Value::Map(vec![(t("cites"), Value::Array(vec![row_ref()]))]),
            )
        };
        assert_eq!(
            shape(with(
                inline(),
                "refs",
                Value::Map(vec![(t("head"), row_ref()), cites()])
            )),
            Ok(())
        );
        assert_eq!(
            shape(with(inline(), "refs", Value::Map(vec![cites()]))),
            Ok(())
        );
        // A fork of the occurrence: each tip named, more than one cite.
        let two = Value::Array(vec![
            row_ref(),
            Value::Array(vec![
                Value::Uint(2),
                Value::Array(vec![Value::Nint(15), Value::Bytes(vec![8; 32])]),
            ]),
        ]);
        assert_eq!(
            shape(with(
                inline(),
                "refs",
                Value::Map(vec![(t("also"), Value::Map(vec![(t("cites"), two)]))])
            )),
            Ok(())
        );
        assert_eq!(shape(without(inline(), "refs")), Ok(()));
        // An `also` naming another role and no head names neither.
        assert_eq!(
            shape(with(
                inline(),
                "refs",
                Value::Map(vec![(
                    t("also"),
                    Value::Map(vec![(t("ack"), Value::Array(vec![row_ref()]))])
                )])
            )),
            Err("refs")
        );
        assert_eq!(
            shape(with(
                inline(),
                "refs",
                Value::Map(vec![(
                    t("also"),
                    Value::Map(vec![(t("cites"), Value::Array(vec![]))])
                )])
            )),
            Err("refs")
        );
        // Refused, by member.
        assert_eq!(shape(without(inline(), "run_kind")), Err("run_kind"));
        assert_eq!(
            shape(with(inline(), "run_kind", t("test"))),
            Err("run_kind")
        );
        assert_eq!(
            shape(with(inline(), "trace", t("a trace as text"))),
            Err("trace")
        );
        assert_eq!(
            shape(with(
                inline(),
                "refs",
                Value::Map(vec![(t("also"), Value::Map(vec![]))])
            )),
            Err("refs")
        );
        assert_eq!(shape(without(inline(), "trace")), Err("trace"));
        assert_eq!(shape(with(inline(), "manifest", m_ok)), Err("manifest"));
        let bad = |m| assert_eq!(shape(oversize(m)), Err("manifest"));
        bad(Value::Map(vec![
            (t("schema"), t("trace_manifest:v2")),
            (t("content_hash"), t(&good_hash)),
            (t("byte_len"), Value::Uint(1)),
            (t("component_count"), Value::Uint(0)),
        ]));
        bad(manifest(&"ab".repeat(32), Value::Uint(1), Value::Uint(0)));
        bad(manifest(
            &format!("sha256:{}", "AB".repeat(32)),
            Value::Uint(1),
            Value::Uint(0),
        ));
        bad(manifest(&good_hash, Value::Uint(0), Value::Uint(0)));
        bad(manifest(&good_hash, Value::Uint(1), Value::int(-1)));
        bad(Value::Map(vec![
            (t("schema"), t("trace_manifest:v1")),
            (t("content_hash"), t(&good_hash)),
            (t("component_count"), Value::Uint(0)),
        ]));
        // The family's call reads the leaf: `trace:complete` only.
        assert!(
            check_family_shape(TRACE_FAMILY, "s", &map(without(inline(), "run_kind"))).is_err()
        );
        let other = with(
            without(inline(), "run_kind"),
            "dimension",
            t("trace:summary:v1"),
        );
        assert_eq!(check_family_shape(TRACE_FAMILY, "s", &map(other)), Ok(()));
        assert_eq!(
            Invalid::TraceFieldShape { member: "trace" }.token(),
            Some("trace_field_shape_violation")
        );
    }

    /// A roster or a membership row, as far as its placement goes: its own
    /// group members and where it is placed.
    fn group_row(kind: &str, scope: &str, id: &'static str) -> Vec<(&'static str, Value)> {
        vec![
            ("group_kind", t(kind)),
            ("group", gref(5)),
            ("cohort_scope", t(scope)),
            (id, gref(5)),
        ]
    }

    #[test]
    fn a_row_of_its_group_is_placed_in_that_group() {
        let ok = |p| check_group_row_placement(&map(p));
        let refused = |p, member: &'static str| {
            assert_eq!(ok(p), Err(Invalid::PayloadInvalid { member }), "{member}");
        };
        assert_eq!(ok(group_row("family", "family", "family_id")), Ok(()));
        assert_eq!(
            ok(group_row("community", "community", "community_id")),
            Ok(())
        );
        // An affiliation is a community, and its rows are placed in it.
        assert_eq!(
            ok(group_row("community", "affiliations", "community_id")),
            Ok(())
        );

        // The id of the placement is the row's own group.
        refused(
            with(
                group_row("community", "community", "community_id"),
                "community_id",
                gref(6),
            ),
            "community_id",
        );
        refused(
            with(
                group_row("family", "family", "family_id"),
                "family_id",
                gref(6),
            ),
            "family_id",
        );
        refused(
            without(
                group_row("community", "community", "community_id"),
                "community_id",
            ),
            "community_id",
        );
        // The kind is the one the scope asks.
        refused(
            group_row("family", "community", "community_id"),
            "group_kind",
        );
        refused(group_row("community", "family", "family_id"), "group_kind");
        refused(
            without(
                group_row("community", "community", "community_id"),
                "group_kind",
            ),
            "group_kind",
        );
        refused(
            without(group_row("community", "community", "community_id"), "group"),
            "group",
        );
        // Such a row is placed at no other scope, and states one.
        for scope in ["self", "species", "biosphere", "federation", "room"] {
            refused(
                with(
                    without(
                        group_row("community", "community", "community_id"),
                        "community_id",
                    ),
                    "cohort_scope",
                    t(scope),
                ),
                "cohort_scope",
            );
        }
        refused(
            without(
                group_row("community", "community", "community_id"),
                "cohort_scope",
            ),
            "cohort_scope",
        );
    }

    #[test]
    fn an_epoch_grant_in_a_community_names_that_community() {
        let ok = |p| check_epoch_grant_placement(&map(p));
        let grant = |scope: &str| {
            vec![
                ("axis", t("epoch")),
                ("community", gref(5)),
                ("cohort_scope", t(scope)),
            ]
        };
        for scope in ["community", "affiliations"] {
            assert_eq!(ok(with(grant(scope), "community_id", gref(5))), Ok(()));
            assert_eq!(
                ok(with(grant(scope), "community_id", gref(6))),
                Err(Invalid::PayloadInvalid {
                    member: "community_id"
                })
            );
            // It carries its community.
            assert_eq!(
                ok(without(
                    with(grant(scope), "community_id", gref(5)),
                    "community"
                )),
                Err(Invalid::PayloadInvalid {
                    member: "community_id"
                })
            );
        }
        // Placed anywhere else there is no id to compare.
        assert_eq!(ok(grant("self")), Ok(()));
        assert_eq!(ok(with(grant("family"), "family_id", gref(6))), Ok(()));
        assert_eq!(ok(grant("federation")), Ok(()));
        // The family id the reader dispatches on is registered.
        assert!(crate::namespace_match::is_registered_family_id(
            KEY_GRANT_FAMILY
        ));
    }

    /// CC's sample of a `duty_seat:end` row (CC 2.6.1.4, `duty-seat-end`).
    fn duty_seat_end() -> Vec<(&'static str, Value)> {
        vec![
            ("dimension", t("duty_seat:end:v1")),
            ("cohort_scope", t("community")),
            ("community_id", gref(5)),
            ("holder", iref()),
            ("duty", t("moderate")),
            ("refs", Value::Map(vec![(t("head"), row_ref())])),
            ("asserted_at", Value::Uint(1_763_200_000_123)),
        ]
    }

    #[test]
    fn a_duty_seats_end_names_the_room_the_holder_and_the_duty() {
        // The row's `sub` is its holder.
        let holder = super::super::identity_ref(&[7; 32]);
        let ok = |p| check_duty_seat_end(&holder, &map(p));
        let refused = |p, member: &'static str| {
            assert_eq!(ok(p), Err(Invalid::PayloadInvalid { member }), "{member}");
        };
        assert_eq!(ok(duty_seat_end()), Ok(()));
        // Further heads beside the head (their set shape is `check_refs`'s).
        let heads = Value::Map(vec![
            (t("head"), row_ref()),
            (t("further_heads"), Value::Array(vec![row_ref()])),
        ]);
        assert_eq!(ok(with(duty_seat_end(), "refs", heads)), Ok(()));
        // A duty the room's policy declares is any text; the fold reads
        // whether it is in force.
        assert_eq!(ok(with(duty_seat_end(), "duty", t("greet"))), Ok(()));

        // Counted: it carries no author. Its type is `scores`, with no score.
        refused(with(duty_seat_end(), "author", iref()), "author");
        refused(
            with(duty_seat_end(), "score", Value::int(1_000_000)),
            "score",
        );
        refused(without(duty_seat_end(), "dimension"), "dimension");
        // Placed at `community`, with the room in `community_id`.
        refused(without(duty_seat_end(), "cohort_scope"), "cohort_scope");
        refused(
            with(
                without(duty_seat_end(), "community_id"),
                "cohort_scope",
                t("federation"),
            ),
            "cohort_scope",
        );
        refused(
            with(duty_seat_end(), "cohort_scope", t("affiliations")),
            "cohort_scope",
        );
        refused(without(duty_seat_end(), "community_id"), "community_id");
        refused(
            with(duty_seat_end(), "community_id", t("room-5")),
            "community_id",
        );
        // CC's four refused payloads, and their like.
        refused(without(duty_seat_end(), "holder"), "holder");
        refused(
            with(duty_seat_end(), "holder", Value::Bytes(vec![7; 32])),
            "holder",
        );
        refused(without(duty_seat_end(), "duty"), "duty");
        refused(with(duty_seat_end(), "duty", Value::Uint(1)), "duty");
        // It names the roster head its voices stand on, and no target.
        refused(without(duty_seat_end(), "refs"), "refs");
        let target = Value::Map(vec![(t("head"), row_ref()), (t("target"), row_ref())]);
        refused(with(duty_seat_end(), "refs", target), "refs");
        let no_head = Value::Map(vec![(t("further_heads"), Value::Array(vec![row_ref()]))]);
        refused(with(duty_seat_end(), "refs", no_head), "refs");

        // The holder is the row's `sub`: the room, or another identity, is not.
        let room = gref(5);
        for other in [
            room.as_text().unwrap(),
            &super::super::identity_ref(&[8; 32]),
        ] {
            assert_eq!(
                check_duty_seat_end(other, &map(duty_seat_end())),
                Err(Invalid::PayloadInvalid { member: "sub" })
            );
        }

        // The reader's call reaches the rule by the family id.
        assert_eq!(
            check_family_shape(DUTY_SEAT_END_FAMILY, &holder, &map(duty_seat_end())),
            Ok(())
        );
        assert_eq!(
            check_family_shape(
                DUTY_SEAT_END_FAMILY,
                &holder,
                &map(without(duty_seat_end(), "duty"))
            ),
            Err(Invalid::PayloadInvalid { member: "duty" })
        );
        assert_eq!(
            Invalid::PayloadInvalid { member: "duty" }.token(),
            Some("edition2_payload_invalid")
        );
    }
}
