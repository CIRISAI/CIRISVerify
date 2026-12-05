//! Replays `tests/vectors/edition2/room/leaf_vouch_suites_v1.json`
//! (`gen_leaf_vouch_suites_v1.py`, independent of verify): the leaf vouch
//! under 0x004D and 0xF04D, the door's suite and the classical suite's stop,
//! a room roster's `mls` member, and the `/3` MLS group ids with their
//! generation (CC 5.1; CIRISConstitution's rulings M4 and M6, 2026-12-04).
#![cfg(all(feature = "pqc", feature = "std"))]

use std::collections::BTreeMap;

use ciris_crypto::composite::{CompositePublicKey, CompositeSigningKey};
use ciris_verify_core::cde;
use ciris_verify_core::edition2::group::check_roster_mls;
use ciris_verify_core::edition2::leaf_vouch::{
    check_leaf_at_door, classical_leaf_stop_ms, LeafDoor, CLASSICAL_LEAF_GRACE_MS,
};
use ciris_verify_core::edition2::room::{mls_call_group_id, mls_group_id};
use ciris_verify_core::edition2::{thumbprint, verify_row_statement, Digest32, Invalid, Verdict};
use serde_json::Value as J;

const FILE: &str = include_str!("vectors/edition2/room/leaf_vouch_suites_v1.json");
/// SHA-256 of the file, pinned so a regeneration is a visible change.
const PIN: &str = "5496b0a36637a26c517d65df1f0abec17454e4f7b7e691269c84642076abaa90";

fn file() -> J {
    serde_json::from_str(FILE).unwrap()
}

fn h(v: &J) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn s(v: &J) -> &str {
    v.as_str().unwrap()
}

fn list<'a>(f: &'a J, k: &str, n: usize) -> &'a Vec<J> {
    let a = f[k].as_array().unwrap();
    assert_eq!(a.len(), n, "{k}");
    a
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

fn invalid(i: &Invalid) -> String {
    match i {
        Invalid::Malformed { member } => format!("invalid:malformed:{member}"),
        Invalid::PayloadInvalid { member } => format!("invalid:edition2_payload_invalid:{member}"),
        i => match i.token() {
            Some(t) => format!("invalid:{t}"),
            None => format!("invalid:{i:?}"),
        },
    }
}

#[test]
fn file_is_pinned() {
    use sha2::Digest as _;
    assert_eq!(hex::encode(sha2::Sha256::digest(FILE.as_bytes())), PIN);
}

#[test]
fn stop_is_thirty_days_after_the_roll() {
    assert_eq!(CLASSICAL_LEAF_GRACE_MS, 30 * 86_400_000);
    assert_eq!(classical_leaf_stop_ms(1_000), 1_000 + 30 * 86_400_000);
    assert_eq!(classical_leaf_stop_ms(u64::MAX), u64::MAX);
}

#[test]
fn group_ids() {
    let f = file();
    for c in list(&f, "mls_group_id", 4) {
        let gen = c["gen"].as_u64().unwrap();
        assert_eq!(
            mls_group_id(s(&c["room"]), gen).unwrap().to_vec(),
            h(&c["id_hex"]),
            "{c}"
        );
    }
    for c in list(&f, "mls_call_group_id", 4) {
        let gen = c["gen"].as_u64().unwrap();
        assert_eq!(
            mls_call_group_id(s(&c["room"]), &h(&c["call_hex"]), gen)
                .unwrap()
                .to_vec(),
            h(&c["id_hex"]),
            "{c}"
        );
    }
}

#[test]
fn roster_mls() {
    let f = file();
    for c in list(&f, "roster_mls", 10) {
        let v = cde::decode(&h(&c["value_hex"])).unwrap();
        let got = match check_roster_mls(&v) {
            Ok(()) => "valid".to_owned(),
            Err(i) => invalid(&i),
        };
        assert_eq!(got, s(&c["expect"]), "{}", c["id"]);
    }
}

#[test]
fn row_statements() {
    let f = file();
    for c in list(&f, "row_statements", 6) {
        let got = match verify_row_statement(&h(&c["statement_hex"]), &held(c)) {
            Verdict::Valid(_) => "valid".to_owned(),
            Verdict::Invalid(i) => invalid(&i),
            Verdict::Waiting { .. } => "waiting".to_owned(),
        };
        assert_eq!(got, s(&c["expect"]), "{}", c["id"]);
    }
}

#[test]
fn leaf_door() {
    let f = file();
    for c in list(&f, "leaf_door", 30) {
        let id = &c["id"];
        let row = c["statement_hex"].as_str().map(|st| {
            match verify_row_statement(&hex::decode(st).unwrap(), &held(c)) {
                Verdict::Valid(r) => *r,
                other => panic!("{id}: the presented row reads {other:?}"),
            }
        });
        let leaf_key = h(&c["leaf_key_hex"]);
        // The key the row verified under; with no row, any held key (the
        // door refuses before it reads the signer).
        let keys = held(c);
        let signer = row
            .as_ref()
            .and_then(|r| keys.get(&r.kid))
            .or_else(|| keys.values().next())
            .cloned()
            .unwrap_or_else(|| {
                CompositeSigningKey::from_seeds(&[0; 32], &[0; 32])
                    .public_key()
                    .clone()
            });
        let door = LeafDoor {
            signer: &signer,
            signer_is_room_key: c["signer_is_room_key"].as_bool().unwrap(),
            room: s(&c["room"]),
            leaf_key: &leaf_key,
            suite: c["suite"].as_u64().unwrap(),
            member: s(&c["member"]),
            now_ms: c["now_ms"].as_u64().unwrap(),
            withdrawn: c["withdrawn"].as_bool().unwrap(),
            classical_stop_ms: c["classical_stop_ms"].as_u64(),
        };
        let got = match check_leaf_at_door(row.as_ref(), &door) {
            Ok(entry) => {
                assert_eq!(
                    (entry.room.as_str(), entry.leaf_key.as_slice(), entry.suite),
                    (door.room, leaf_key.as_slice(), door.suite),
                    "{id}"
                );
                "ok"
            },
            Err(r) => r.token(),
        };
        assert_eq!(got, s(&c["expect"]), "{id}");
    }
}
