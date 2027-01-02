//! Replays `tests/vectors/edition2/conferral_end_v2.json`
//! (`gen_conferral_end_v2.py`, independent of verify): `lifts` is present only
//! as `true`, `receipter` is an identity reference, and `lifts` on one
//! signer's own act is refused (CC 2.4.1.1, CC 2.6.1). v2 places every row
//! (CC 2.1, CIRISConstitution v1.0-rc23-pre12: `cohort_scope` with its group
//! id) and adds two rows stating none, refused at the door.
//! `conferral_end_v1.json` stays byte-identical and is no longer replayed:
//! its rows state no placement.
#![cfg(feature = "pqc")]

use std::collections::BTreeMap;

use ciris_crypto::composite::{CompositePublicKey, CompositeSigningKey};
use ciris_verify_core::edition2::family::{
    select::Act, verify_row_in_family_with, FamilyVerdict, SelectContext, VendoredFamilyModel,
};
use ciris_verify_core::edition2::{thumbprint, verify_row_statement, Digest32, Invalid, Verdict};
use serde_json::Value as J;

const FILE: &str = include_str!("vectors/edition2/conferral_end_v2.json");
/// SHA-256 of the file, pinned so a regeneration is a visible change.
const FILE_SHA256: &str = "d906e9b3aeb46c251444d4e062d46d2ef15902f36c1079d43a6f475528ef5b4c";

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

fn read(statement: &[u8], c: &J, act: Option<Act>) -> FamilyVerdict {
    let ctx = SelectContext {
        act,
        ..SelectContext::default()
    };
    verify_row_in_family_with(statement, &held(c), &VendoredFamilyModel, &ctx)
}

fn invalid(i: &Invalid) -> String {
    match i {
        Invalid::Malformed { member } => format!("invalid:malformed:{member}"),
        Invalid::PayloadInvalid { member } => format!("invalid:edition2_payload_invalid:{member}"),
        other => format!("invalid:{other:?}"),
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

/// The answer that moved with v1.0-rc26: a withdrawal of a `group:roster` row
/// is its signer's own act or the group's (CC 2.4.1.1), so one voice without
/// an `author`, read with no act supplied, waits. The file states `valid`,
/// which is how it reads as the group's act.
const ROSTER_WITHDRAWAL_MOVED: &str = "lifts_true_on_counted_end";

#[test]
fn lifts_and_receipter() {
    let f: J = serde_json::from_str(FILE).unwrap();
    let cases = f["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 13);
    for c in cases {
        let id = c["id"].as_str().unwrap();
        let bytes = hex::decode(c["statement_hex"].as_str().unwrap()).unwrap();
        let act = (id == ROSTER_WITHDRAWAL_MOVED).then_some(Act::Group);
        if act.is_some() {
            let alone = read(&bytes, c, None);
            assert!(
                matches!(alone, FamilyVerdict::Waiting(_)),
                "{id}: {alone:?}"
            );
        }
        let got = match c["level"].as_str().unwrap() {
            "statement" => match verify_row_statement(&bytes, &held(c)) {
                Verdict::Valid(_) => "valid".to_owned(),
                Verdict::Invalid(i) => invalid(&i),
                Verdict::Waiting { .. } => "waiting".to_owned(),
            },
            "family" => match read(&bytes, c, act) {
                FamilyVerdict::Valid { role: None, .. } => "valid".to_owned(),
                FamilyVerdict::Valid { role: Some(r), .. } => format!("valid:role:{r}"),
                FamilyVerdict::FamilyInvalid(fault) => format!("family_invalid:{}", fault.token()),
                FamilyVerdict::Invalid(i) => invalid(&i),
                other => format!("{other:?}"),
            },
            other => panic!("{id}: level {other}"),
        };
        assert_eq!(got, c["expect"].as_str().unwrap(), "{id}");
    }
}
