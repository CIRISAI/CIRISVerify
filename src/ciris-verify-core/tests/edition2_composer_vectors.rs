//! Replays `tests/vectors/edition2/composer_v2.json` (`gen_composer_v2.py`,
//! independent of verify): a composer carries no `dimension`, and its leaf,
//! so its authorship, is the target's the caller supplies (CC 2.4.1); a
//! supersedes reads its own. v2 places every row and composer (CC 2.1,
//! CIRISConstitution v1.0-rc23-pre12: `cohort_scope` with its group id) and
//! adds three refusals at the door for a composer off that rule.
//! `composer_v1.json` stays byte-identical and is no longer replayed: its
//! rows state no placement.
#![cfg(feature = "pqc")]

use std::collections::BTreeMap;

use ciris_crypto::composite::{CompositePublicKey, CompositeSigningKey};
use ciris_verify_core::cde;
use ciris_verify_core::edition2::family::{
    select::Act, verify_row_in_family_with, FamilyVerdict, SelectContext, TargetRow,
    VendoredFamilyModel,
};
use ciris_verify_core::edition2::{thumbprint, Digest32, Invalid, MissingKey};
use serde_json::Value as J;

const FILE: &str = include_str!("vectors/edition2/composer_v2.json");
/// SHA-256 of the file, pinned so a regeneration is a visible change.
const FILE_SHA256: &str = "19c1d4b3f1de21ad114f55675d7116d55a1f160d6b58b19f1984f8a89677e799";

fn hx(v: &J) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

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

fn label(v: FamilyVerdict) -> String {
    match v {
        FamilyVerdict::Valid { role: None, .. } => "valid".into(),
        FamilyVerdict::Valid { role: Some(r), .. } => format!("valid:role:{r}"),
        FamilyVerdict::FamilyInvalid(f) => format!("family_invalid:{}", f.token()),
        FamilyVerdict::Invalid(Invalid::Malformed { member }) => {
            format!("invalid:malformed:{member}")
        },
        FamilyVerdict::Invalid(Invalid::PayloadInvalid { member }) => {
            format!("invalid:edition2_payload_invalid:{member}")
        },
        FamilyVerdict::Waiting(m) if m.len() == 1 => match &m[0] {
            MissingKey::Row(id) => format!("waiting:row:{}", hex::encode(id)),
            other => format!("waiting:{other:?}"),
        },
        other => format!("{other:?}"),
    }
}

#[test]
fn file_is_pinned() {
    use sha2::Digest as _;
    assert_eq!(
        hex::encode(sha2::Sha256::digest(FILE.as_bytes())),
        FILE_SHA256
    );
}

/// The answers of `composer_v2.json` that moved when a membership change came
/// to be placed in the group it names (CC 2.1): the case, and what it reads
/// now. Each is a membership change that carries no `group_kind`,
/// which the door refuses; the file states `valid` for both.
/// `group_placement_v1.json` restates the two readings on rows placed in
/// their group ([`rows_placed_in_their_group_read_their_own_leaf`]).
const GROUP_PLACEMENT_MOVED: [(&str, &str); 2] = [
    (
        "supersedes_states_own_dimension",
        "invalid:edition2_payload_invalid:group_kind",
    ),
    (
        "scores_ignores_target",
        "invalid:edition2_payload_invalid:group_kind",
    ),
];

/// The answer of `composer_v2.json` that moved with v1.0-rc26: a withdrawal of
/// a `group:roster` row is its signer's own act or the group's (CC 2.4.1.1), so
/// one voice without an `author`, read with no act supplied, no longer
/// concludes. The file states `valid`, which it reads as the group's act.
const ROSTER_WITHDRAWAL_MOVED: &str = "withdraws_leaf_free_family";

/// The cases whose reading is off what they state, moved answers apart.
fn off_the_file(cases: &[J], act: Option<Act>) -> Vec<String> {
    let mut off = vec![];
    for c in cases {
        let id = c["id"].as_str().unwrap();
        let target = c.get("target").map(|t| TargetRow {
            row_id: hx(&t["row_id_hex"]).try_into().unwrap(),
            family_id: t["family_id"].as_str().unwrap().to_owned(),
            payload: cde::decode(&hx(&t["payload_hex"])).unwrap(),
        });
        let ctx = SelectContext {
            target,
            act,
            ..SelectContext::default()
        };
        let got = verify_row_in_family_with(
            &hx(&c["statement_hex"]),
            &held(c),
            &VendoredFamilyModel,
            &ctx,
        );
        let got = label(got);
        let stated = c["expect"].as_str().unwrap();
        let want = GROUP_PLACEMENT_MOVED
            .iter()
            .find(|(moved, _)| *moved == id)
            .map_or(stated, |(_, now)| *now);
        if got != want {
            off.push(format!("{id}: {want} -> {got}"));
        }
    }
    off
}

#[test]
fn composers_read_their_targets_leaf() {
    let f: J = serde_json::from_str(FILE).unwrap();
    let cases = f["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 19);
    let named = hex::encode([0x7a; 32]);
    assert_eq!(
        off_the_file(cases, None),
        [format!(
            "{ROSTER_WITHDRAWAL_MOVED}: valid -> waiting:row:{named}"
        )]
    );
    let moved: Vec<J> = cases
        .iter()
        .filter(|c| c["id"] == ROSTER_WITHDRAWAL_MOVED)
        .cloned()
        .collect();
    assert_eq!(moved.len(), 1);
    let off = off_the_file(&moved, Some(Act::Group));
    assert!(off.is_empty(), "answers off the file: {off:#?}");
}

/// The readings [`GROUP_PLACEMENT_MOVED`] names, on rows placed in their
/// group (`group_placement_v1.json`, `gen_group_placement_v1.py`).
#[test]
fn rows_placed_in_their_group_read_their_own_leaf() {
    let f: J =
        serde_json::from_str(include_str!("vectors/edition2/group_placement_v1.json")).unwrap();
    let cases = f["composers"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    let off = off_the_file(cases, None);
    assert!(off.is_empty(), "answers off the file: {off:#?}");
}
