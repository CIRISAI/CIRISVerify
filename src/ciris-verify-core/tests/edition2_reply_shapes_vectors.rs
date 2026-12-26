//! Replays `tests/vectors/edition2/reply_shapes_v2.json`
//! (`gen_reply_shapes_v2.py`, independent of verify): `refs.further_prev`
//! (a set, only beside `prev`), and the earlier form's `proposal_hash` /
//! `objects_to_attestation_id` refused on the rows that may not carry them,
//! the reply and objection `refs` rules, the 64 cap on `trusted_through`, and
//! the `membership:keeps` payload rule (CC 3.1.3.2, CC rc22). v2 places
//! every row (CC 2.1, CIRISConstitution v1.0-rc23-pre12: `cohort_scope` with
//! its group id; a reply and an objection in the room's community, a trust
//! edge and a root's grant at `federation`) and adds the placement refusals.
//! `reply_shapes_v1.json` stays byte-identical and is no longer replayed: its
//! rows state no placement (its replay before this recorded the pre11 moves
//! of `acceptance_answers`, `decline_answers` and `confers_is_not_an_edge`,
//! each valid again in v2, placed).
//!
//! What a `membership:keeps` row cites (CC 3.1.3.2, CIRISConstitution rc24
//! c5bf97f0):
//! at least one row, and a row that cites none is `edition2_payload_invalid`.
//! `reply_shapes_v2.json` states the earlier rule, exactly one row cited,
//! with `keeps_cites_no_end` as the refusal; that token is the fold's reason
//! and no door's. The file stays byte-identical and its four answers that
//! moved are recorded in [`KEEPS_MOVED`]: `st_keeps_cites_two` and
//! `keeps_cites_two` read `valid`, `st_keeps_cites_none` and
//! `keeps_cites_none` read `invalid:edition2_payload_invalid:refs`.
//! `tests/vectors/edition2/membership_keeps_cites_v1.json`
//! (`gen_membership_keeps_cites_v1.py`, independent of verify) states the
//! rule: one, two and five rows cited, none, and many rows still a set.
//!
//! A roster, a membership change, a keeps row and a resignation are placed in
//! the group they name, and an epoch key grant placed in a community names
//! that community (CC 2.1, CIRISConstitution rc24 e7fd4ec6):
//! `tests/vectors/edition2/group_placement_v1.json`
//! (`gen_group_placement_v1.py`, independent of verify), a roster, a
//! membership change, a keeps row, a resignation and an epoch key grant in and
//! out of their group, each statement read alone at the door.
//!
//! Also replays `tests/vectors/edition2/duty_seat_end_v1.json`
//! (`gen_duty_seat_end_v1.py`, independent of verify): the shape of a
//! `duty_seat:end` row, the end of one duty seat by a count (CC 4.5.13,
//! CC 3.1.3, CC 2.6.1.4 `duty-seat-end`; CIRISConstitution rc24), each
//! statement read alone at the door, and two voices read as one counted row
//! under the family model CC ships.
#![cfg(feature = "pqc")]

use std::collections::BTreeMap;

use ciris_crypto::composite::{CompositePublicKey, CompositeSigningKey};
use ciris_verify_core::cde;
use ciris_verify_core::edition2::family::{
    verify_group_row_in_family, FamilyVerdict, SelectContext, VendoredFamilyModel,
};
use ciris_verify_core::edition2::family_shapes::{check_act_ack, check_membership_keeps};
use ciris_verify_core::edition2::{thumbprint, verify_row_statement, Digest32, Invalid, Verdict};
use serde_json::Value as J;

const FILE: &str = include_str!("vectors/edition2/reply_shapes_v2.json");
/// SHA-256 of the file, pinned so a regeneration is a visible change.
const FILE_SHA256: &str = "84eb106172105f788a53460810998e19493f2b84d6789c25a7c1e221d1b297a0";
/// The answers of `reply_shapes_v2.json` that moved when a keeps row came to
/// cite at least one row, a row citing none reading `edition2_payload_invalid`
/// (CC 3.1.3.2): the case, and what it reads now. The file states
/// `invalid:keeps_cites_no_end` for all four.
const KEEPS_MOVED: [(&str, &str); 4] = [
    ("st_keeps_cites_two", "valid"),
    ("keeps_cites_two", "valid"),
    (
        "st_keeps_cites_none",
        "invalid:edition2_payload_invalid:refs",
    ),
    ("keeps_cites_none", "invalid:edition2_payload_invalid:refs"),
];
const KEEPS_CITES: &str = include_str!("vectors/edition2/membership_keeps_cites_v1.json");
const KEEPS_CITES_SHA256: &str = "3bf2835720cc1ae3388fce0cfe57a51d967da85d3b51a19d3513785e4254c6dc";
const GROUP_PLACEMENT: &str = include_str!("vectors/edition2/group_placement_v1.json");
const GROUP_PLACEMENT_SHA256: &str =
    "42ef6b40ea76d31491fd1dc772dcd52aa25d1ff48f8c17d9ea15565cda700649";
const DUTY_SEAT_END: &str = include_str!("vectors/edition2/duty_seat_end_v1.json");
const DUTY_SEAT_END_SHA256: &str =
    "0dbade02cde64f8860c2b019729c80726cb339e028993b13773f8421f5636a95";

fn held(c: &J) -> BTreeMap<Digest32, CompositePublicKey> {
    c["held_key_seeds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| {
            let n = u8::try_from(n.as_u64().unwrap()).unwrap();
            let k = CompositeSigningKey::from_seeds(&[n; 32], &[n.wrapping_add(100); 32]);
            (thumbprint(k.public_key()), k.public_key().clone())
        })
        .collect()
}

#[test]
fn file_is_pinned() {
    use sha2::Digest as _;
    assert_eq!(
        hex::encode(sha2::Sha256::digest(FILE.as_bytes())),
        FILE_SHA256
    );
    assert_eq!(
        hex::encode(sha2::Sha256::digest(DUTY_SEAT_END.as_bytes())),
        DUTY_SEAT_END_SHA256
    );
    assert_eq!(
        hex::encode(sha2::Sha256::digest(KEEPS_CITES.as_bytes())),
        KEEPS_CITES_SHA256
    );
    assert_eq!(
        hex::encode(sha2::Sha256::digest(GROUP_PLACEMENT.as_bytes())),
        GROUP_PLACEMENT_SHA256
    );
}

/// What a case of `reply_shapes_v2.json` reads now: the file's answer, or
/// the one [`KEEPS_MOVED`] records for it.
fn want_now(c: &J) -> &str {
    let id = c["id"].as_str().unwrap();
    let stated = c["expect"].as_str().unwrap();
    match KEEPS_MOVED.iter().find(|(moved, _)| *moved == id) {
        Some((_, now)) => {
            assert_eq!(stated, "invalid:keeps_cites_no_end", "{id}");
            now
        },
        None => stated,
    }
}

/// One statement read alone at the door, as the files state a verdict.
fn read(c: &J) -> String {
    let bytes = hex::decode(c["statement_hex"].as_str().unwrap()).unwrap();
    match verify_row_statement(&bytes, &held(c)) {
        Verdict::Valid(_) => "valid".to_owned(),
        Verdict::Invalid(Invalid::Malformed { member }) => {
            format!("invalid:malformed:{member}")
        },
        Verdict::Invalid(Invalid::SetOrder { member }) => format!("invalid:set_order:{member}"),
        Verdict::Invalid(Invalid::UnexpectedMember { within }) => {
            format!("invalid:unexpected_member:{within}")
        },
        Verdict::Invalid(Invalid::DimensionRefused { token }) => {
            format!("invalid:dimension_refused:{token}")
        },
        Verdict::Invalid(Invalid::PayloadInvalid { member }) => {
            format!("invalid:edition2_payload_invalid:{member}")
        },
        Verdict::Invalid(i) => match i.token() {
            Some(t) => format!("invalid:{t}"),
            None => format!("invalid:{i:?}"),
        },
        // None of prev / further_prev / trusted_through makes a statement wait.
        Verdict::Waiting { .. } => "waiting".to_owned(),
    }
}

/// `duty_seat:end` (CC 4.5.13): every statement of the file read alone, then
/// the voices of one row read together.
#[test]
fn duty_seat_end_rows() {
    let f: J = serde_json::from_str(DUTY_SEAT_END).unwrap();
    let cases = f["row_statements"].as_array().unwrap();
    assert_eq!(cases.len(), 32);
    let mut off = vec![];
    for c in cases {
        let (got, want) = (read(c), c["expect"].as_str().unwrap());
        if got != want {
            off.push(format!("{}: {want} -> {got}", c["id"]));
        }
    }
    assert!(off.is_empty(), "answers off the file: {off:#?}");
    assert_eq!(
        cases
            .iter()
            .filter(|c| c["expect"].as_str() == Some("valid"))
            .count(),
        5
    );

    let groups = f["group"].as_array().unwrap();
    assert_eq!(groups.len(), 1);
    for c in groups {
        let id = &c["id"];
        let sts: Vec<Vec<u8>> = c["statements_hex"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| hex::decode(h.as_str().unwrap()).unwrap())
            .collect();
        let refs: Vec<&[u8]> = sts.iter().map(Vec::as_slice).collect();
        let g = verify_group_row_in_family(
            &refs,
            &held(c),
            &VendoredFamilyModel,
            &SelectContext::default(),
        )
        .unwrap_or_else(|e| panic!("{id}: {e:?}"));
        assert_eq!(g.voices.len(), 2, "{id}");
        assert!(
            g.voices
                .iter()
                .all(|v| matches!(v, FamilyVerdict::Valid { role: None, .. })),
            "{id}: {:?}",
            g.voices
        );
        assert_eq!(
            g.row_id.map(hex::encode).as_deref(),
            c["row_id_hex"].as_str(),
            "{id}"
        );
    }
}

#[test]
fn reply_and_refs_shapes() {
    let f: J = serde_json::from_str(FILE).unwrap();
    let cases = f["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 88);
    let mut off = vec![];
    for c in cases {
        let id = c["id"].as_str().unwrap();
        let got = read(c);
        let want = want_now(c);
        if got != want {
            off.push(format!("{id}: {want} -> {got}"));
        }
    }
    assert!(off.is_empty(), "answers off the file: {off:#?}");
}

/// A roster and a membership row are placed in the group they name, and an
/// epoch key grant in a community names it (CC 2.1): every statement of
/// `group_placement_v1.json` read alone at the door.
#[test]
fn group_placement_rows() {
    let f: J = serde_json::from_str(GROUP_PLACEMENT).unwrap();
    let cases = f["row_statements"].as_array().unwrap();
    assert_eq!(cases.len(), 39);
    let mut off = vec![];
    for c in cases {
        let (got, want) = (read(c), c["expect"].as_str().unwrap());
        if got != want {
            off.push(format!("{}: {want} -> {got}", c["id"]));
        }
    }
    assert!(off.is_empty(), "answers off the file: {off:#?}");
    assert_eq!(
        cases
            .iter()
            .filter(|c| c["expect"].as_str() == Some("valid"))
            .count(),
        17
    );
}

/// What a `membership:keeps` row cites (CC 3.1.3.2): every statement of
/// `membership_keeps_cites_v1.json` read alone at the door, and every
/// payload read by the keeps rule alone.
#[test]
fn keeps_cites_rows() {
    let f: J = serde_json::from_str(KEEPS_CITES).unwrap();
    let statements = f["row_statements"].as_array().unwrap();
    assert_eq!(statements.len(), 5);
    let payloads = f["payloads"].as_array().unwrap();
    assert_eq!(payloads.len(), 6);
    let mut off = vec![];
    for c in statements {
        let (got, want) = (read(c), c["expect"].as_str().unwrap());
        if got != want {
            off.push(format!("{}: {want} -> {got}", c["id"]));
        }
    }
    for c in payloads {
        let payload =
            cde::decode(&hex::decode(c["payload_hex"].as_str().unwrap()).unwrap()).unwrap();
        let (got, want) = (
            payload_verdict(check_membership_keeps(&payload)),
            c["expect"].as_str().unwrap(),
        );
        if got != want {
            off.push(format!("{}: {want} -> {got}", c["id"]));
        }
    }
    assert!(off.is_empty(), "answers off the file: {off:#?}");
    let valid = |cs: &[J]| {
        cs.iter()
            .filter(|c| c["expect"].as_str() == Some("valid"))
            .count()
    };
    assert_eq!((valid(statements), valid(payloads)), (3, 3));
}

fn payload_verdict(r: Result<(), Invalid>) -> String {
    match r {
        Ok(()) => "valid".to_owned(),
        Err(Invalid::Malformed { member }) => format!("invalid:malformed:{member}"),
        Err(Invalid::PayloadInvalid { member }) => {
            format!("invalid:edition2_payload_invalid:{member}")
        },
        Err(i) => match i.token() {
            Some(t) => format!("invalid:{t}"),
            None => format!("invalid:{i:?}"),
        },
    }
}

/// `membership:keeps` and `act:ack` at payload level: the stage and the
/// family are registered by CC's next pre tag, so until the re-vendor each
/// rule is replayed on the payload alone.
#[test]
fn keeps_and_act_ack_payloads() {
    let f: J = serde_json::from_str(FILE).unwrap();
    let decode =
        |c: &J| cde::decode(&hex::decode(c["payload_hex"].as_str().unwrap()).unwrap()).unwrap();
    let keeps = f["keeps_payloads"].as_array().unwrap();
    assert_eq!(keeps.len(), 9);
    for c in keeps {
        assert_eq!(
            payload_verdict(check_membership_keeps(&decode(c))),
            want_now(c),
            "{}",
            c["id"]
        );
    }
    let acks = f["act_ack_payloads"].as_array().unwrap();
    assert_eq!(acks.len(), 5);
    for c in acks {
        assert_eq!(
            payload_verdict(check_act_ack(&decode(c))),
            c["expect"].as_str().unwrap(),
            "{}",
            c["id"]
        );
    }
}
