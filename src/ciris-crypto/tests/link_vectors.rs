//! Replays `tests/vectors/link/link_session_v1.json` against
//! `ciris_crypto::link` (FSD-009 §3).
//!
//! The file is written by `tests/vectors/link/gen.py` from the FSD with
//! Python's `hashlib` and `hmac` alone, and reproduced by the reference
//! through `check_reference.py`. The derivations themselves are private and
//! are replayed by the module's own unit tests; this file replays what a
//! caller can reach: the trade, the stored state, every load refusal, and the
//! sequences.

#![cfg(feature = "link")]
#![allow(clippy::too_many_lines)]

use std::collections::BTreeMap;

use ciris_crypto::link::{
    Accepted, Attempt, LinkError, Proof, Secret, LAYOUT, MAX_TRIES, MIN_FRESH, MIN_X, SEARCH, STATE,
};
use serde_json::Value;

const VECTORS: &str = include_str!("vectors/link/link_session_v1.json");

/// FSD-009 §10.1, copied from the document: the five values a first answer
/// gives. The vector file must hold them unchanged.
const FIRST_STATE_AFTER_TRADE: &str = "060000010100a5a4a7a6a1a0a3a2adacafaea9a8abaab5b4b7b6b1b0b3b2bdbcbfbeb9b8bbba0000000000000000000000000000000000000000000000000000000000000000b79354bd45d73954";
const FIRST_PROOF_RESPONDER: &str =
    "62ef136955ad56aa794159330d2f394b02787d1e1b7b8eba9609fe7b98e84d5b";
const FIRST_PROOF_INITIATOR: &str =
    "86d7b25c48cd33b774c54dbf1d79e24d702f59ad8190e0ff4624edc01970486c";
const FIRST_SESSION_KEY: &str = "cef656ca028f70ab196d0e70551c7e49b26d773aa6cccb47e5db0067799f6956";
const FIRST_STATE_AFTER_SESSION: &str = "060100010100aba1a31dbb33673a46f8a7b5026bb688474b16167d2cfb7a111156b6ddb26c000000000000000000000000000000000000000000000000000000000000000000236c96bed0fa26e0";

fn doc() -> Value {
    serde_json::from_str(VECTORS).expect("vector file is JSON")
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key]
        .as_str()
        .unwrap_or_else(|| panic!("`{key}` is not a string in {v}"))
}

fn hx(v: &Value, key: &str) -> Vec<u8> {
    hex::decode(s(v, key)).unwrap_or_else(|e| panic!("`{key}`: {e}"))
}

fn arr32(v: &Value, key: &str) -> [u8; 32] {
    hx(v, key)
        .try_into()
        .unwrap_or_else(|_| panic!("`{key}` is not 32 bytes"))
}

fn code<T>(r: &Result<T, LinkError>) -> &'static str {
    match r {
        Ok(_) => "ok",
        Err(e) => e.code(),
    }
}

#[test]
fn the_constants_are_the_files() {
    let doc = doc();
    let c = &doc["constants"];
    assert_eq!(c["SEARCH"], SEARCH);
    assert_eq!(c["MAX_TRIES"], MAX_TRIES);
    assert_eq!(c["MIN_X"], MIN_X);
    assert_eq!(c["MIN_FRESH"], MIN_FRESH);
    assert_eq!(c["STATE"], STATE);
    assert_eq!(c["LAYOUT"], LAYOUT);
    assert_eq!(s(&doc["reference"], "commit"), "f3b78bf");
    assert_eq!(
        s(&doc["reference"], "sha256"),
        "88ef530eee83d589b4afb9d939de55a76a6d38655c3685d7ace5d2284b7a2b75"
    );
}

#[test]
fn the_trade() {
    let doc = doc();
    let cases = doc["trade"].as_array().expect("trade");
    let mut refused = 0;
    for c in cases {
        let name = s(c, "name");
        let got = Secret::trade(&arr32(c, "mine"), &arr32(c, "theirs"));
        assert_eq!(code(&got), s(c, "expect"), "{name}");
        match got {
            Ok(secret) => {
                assert!(!secret.proven(), "{name}: a traded secret is not proven");
                assert!(secret.strong(), "{name}");
                assert!(!secret.saved(), "{name}: not saved until save");
                assert_eq!(
                    hex::encode(secret.save().as_bytes()),
                    s(c, "state"),
                    "{name}"
                );
                assert!(secret.saved(), "{name}");
            },
            Err(e) => {
                assert_eq!(e, LinkError::Malformed, "{name}");
                refused += 1;
            },
        }
    }
    assert!(
        refused >= 3,
        "equal strings are in the file, and are refused"
    );
}

#[test]
fn every_stored_state_of_this_cut_loads_and_saves_to_itself() {
    let doc = doc();
    let cases = doc["stored_states"].as_array().expect("stored_states");
    assert!(cases.iter().any(|c| c["proven"] == true));
    assert!(cases.iter().any(|c| c["proven"] == false));
    for c in cases {
        let name = s(c, "name");
        let state = hx(c, "state");
        assert_eq!(state.len(), STATE, "{name}");
        let secret = Secret::load(&state).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(secret.proven(), c["proven"].as_bool().expect("proven"));
        assert!(secret.saved(), "{name}: a loaded state is the stored state");
        assert_eq!(
            secret.save().as_bytes().as_slice(),
            state.as_slice(),
            "{name}"
        );
        assert_eq!(&state[6..38], hx(c, "value").as_slice(), "{name}");
    }
}

#[test]
fn every_load_refusal_in_its_order() {
    let doc = doc();
    let cases = doc["load_refusals"].as_array().expect("load_refusals");
    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    for c in cases {
        let name = s(c, "name");
        let got = Secret::load(&hx(c, "state"));
        let want = s(c, "expect");
        assert_eq!(code(&got), want, "{name}");
        *seen.entry(want).or_default() += 1;
        // The reference has no `unsupported`: it runs those states.
        let reference = s(c, "reference");
        if want == "unsupported" {
            assert_eq!(reference, "ok", "{name}");
        } else {
            assert_eq!(reference, want, "{name}");
        }
    }
    for want in ["damaged", "malformed", "unsupported"] {
        assert!(
            seen.get(want).copied().unwrap_or(0) >= 5,
            "{want}: {seen:?}"
        );
    }
    assert_eq!(seen.len(), 3, "{seen:?}");
}

/// Take both ends of a session out of the map at once.
fn two<'a>(
    ends: &'a mut BTreeMap<String, Secret>,
    initiator: &str,
    responder: &str,
) -> (&'a mut Secret, &'a mut Secret) {
    assert_ne!(initiator, responder);
    let mut i = None;
    let mut r = None;
    for (name, secret) in ends.iter_mut() {
        if name == initiator {
            i = Some(secret);
        } else if name == responder {
            r = Some(secret);
        }
    }
    (
        i.unwrap_or_else(|| panic!("no end `{initiator}`")),
        r.unwrap_or_else(|| panic!("no end `{responder}`")),
    )
}

/// One `session` block: at most one offer, one answer and one open, then the
/// steps. Every half is dropped when the block ends.
fn replay_session(at: &str, op: &Value, sec_i: &mut Secret, sec_r: &mut Secret) {
    let mut offer = None;
    if let Some(o) = op.get("offer") {
        let got = sec_i.offer(&hx(o, "fresh"));
        assert_eq!(code(&got), s(o, "expect"), "{at}: offer");
        if let Ok(of) = got {
            assert_eq!(of.fresh(), hx(o, "fresh").as_slice(), "{at}");
            offer = Some(of);
        }
    }
    let mut att_r: Option<Attempt<'_>> = None;
    if let Some(a) = op.get("answer") {
        let got = sec_r.answer(
            &hx(a, "theirs"),
            &hx(a, "mine"),
            &hx(a, "x"),
            &hx(a, "rest"),
        );
        assert_eq!(code(&got), s(a, "expect"), "{at}: answer");
        if let Ok((att, proof)) = got {
            assert_eq!(hex::encode(proof), s(a, "proof"), "{at}: answer's proof");
            att_r = Some(att);
        }
    }
    let mut att_i: Option<Attempt<'_>> = None;
    if let Some(a) = op.get("open") {
        let of = offer
            .take()
            .unwrap_or_else(|| panic!("{at}: open with no offer"));
        let got = of.open(&hx(a, "theirs"), &hx(a, "x"), &hx(a, "rest"));
        assert_eq!(code(&got), s(a, "expect"), "{at}: open");
        if let Ok((att, proof)) = got {
            assert_eq!(hex::encode(proof), s(a, "proof"), "{at}: open's proof");
            att_i = Some(att);
        }
    }
    for (m, st) in op["steps"].as_array().expect("steps").iter().enumerate() {
        let at = format!("{at}/steps/{m}");
        let slot = match s(st, "end") {
            "initiator" => &mut att_i,
            "responder" => &mut att_r,
            other => panic!("{at}: end `{other}`"),
        };
        match s(st, "op") {
            "accept" => {
                let att = slot.as_mut().unwrap_or_else(|| panic!("{at}: no attempt"));
                let proof: Proof = arr32(st, "proof");
                let was_closed = att.closed();
                let got = att.accept(&proof);
                let want = s(st, "expect");
                match got {
                    Ok(Accepted::Confirmed) => {
                        assert_eq!(want, "confirmed", "{at}");
                        assert!(st.get("reply").is_none(), "{at}");
                        assert!(att.confirmed(), "{at}");
                    },
                    Ok(Accepted::Moved(reply)) => {
                        assert_eq!(want, "moved", "{at}");
                        assert_eq!(hex::encode(reply), s(st, "reply"), "{at}: reply");
                        assert!(att.confirmed(), "{at}");
                    },
                    Err(e) => {
                        assert_eq!(e.code(), want, "{at}");
                        assert!(!att.confirmed(), "{at}");
                        assert_eq!(e == LinkError::Closed, was_closed, "{at}: closed()");
                    },
                }
            },
            "finish" => {
                let att = slot.take().unwrap_or_else(|| panic!("{at}: no attempt"));
                let got = att.finish();
                assert_eq!(code(&got), s(st, "expect"), "{at}: finish");
                if let Ok(key) = got {
                    assert_eq!(hex::encode(key.as_bytes()), s(st, "key"), "{at}: key");
                }
            },
            "save" => {
                let att = slot.as_ref().unwrap_or_else(|| panic!("{at}: no attempt"));
                assert_eq!(
                    hex::encode(att.save().as_bytes()),
                    s(st, "state"),
                    "{at}: attempt save"
                );
            },
            "drop" => {
                *slot = None;
            },
            other => panic!("{at}: step `{other}`"),
        }
    }
}

#[test]
fn every_sequence() {
    let doc = doc();
    let sequences = doc["sequences"].as_array().expect("sequences");
    let mut names = Vec::new();
    let mut outcomes: BTreeMap<String, usize> = BTreeMap::new();
    for q in sequences {
        let name = s(q, "name");
        names.push(name);
        let mut ends: BTreeMap<String, Secret> = BTreeMap::new();
        for (n, op) in q["ops"].as_array().expect("ops").iter().enumerate() {
            let at = format!("{name}/{n}");
            match s(op, "op") {
                "trade" => {
                    let got = Secret::trade(&arr32(op, "mine"), &arr32(op, "theirs"));
                    assert_eq!(code(&got), s(op, "expect"), "{at}");
                    if let Ok(secret) = got {
                        ends.insert(s(op, "end").to_owned(), secret);
                    }
                },
                "save" => {
                    let secret = &ends[s(op, "end")];
                    assert_eq!(
                        hex::encode(secret.save().as_bytes()),
                        s(op, "state"),
                        "{at}"
                    );
                },
                "load" => {
                    let got = Secret::load(&hx(op, "state"));
                    assert_eq!(code(&got), s(op, "expect"), "{at}");
                    if let Ok(secret) = got {
                        assert_eq!(secret.proven(), op["proven"].as_bool().expect("proven"));
                        ends.insert(s(op, "end").to_owned(), secret);
                    }
                },
                "session" => {
                    let (sec_i, sec_r) = two(&mut ends, s(op, "initiator"), s(op, "responder"));
                    replay_session(&at, op, sec_i, sec_r);
                    for st in op["steps"].as_array().expect("steps") {
                        if s(st, "op") == "accept" {
                            *outcomes.entry(s(st, "expect").to_owned()).or_default() += 1;
                        }
                    }
                    for part in ["offer", "answer", "open"] {
                        if let Some(p) = op.get(part) {
                            let key = format!("{part}:{}", s(p, "expect"));
                            *outcomes.entry(key).or_default() += 1;
                        }
                    }
                },
                other => panic!("{at}: op `{other}`"),
            }
        }
    }

    // What FSD-009 §10 asks the file to hold.
    for want in [
        "first_answer",
        "responder_1_behind",
        "responder_2_behind",
        "responder_3_behind",
        "responder_4_behind",
        "initiator_1_behind",
        "initiator_2_behind",
        "initiator_3_behind",
        "initiator_4_behind",
        "initiator_5_behind_never_confirms",
        "responder_5_behind_never_confirms",
        "own_proof_sent_back",
        "a_refused_proof_repeated_is_counted_once",
        "four_different_bad_proofs_close_the_attempt",
        "an_unsaved_state_is_refused",
    ] {
        assert!(names.contains(&want), "the file has no sequence `{want}`");
    }
    for want in [
        "confirmed",
        "moved",
        "unconfirmed",
        "closed",
        "offer:ok",
        "offer:unsaved",
        "offer:malformed",
        "answer:ok",
        "answer:unsaved",
        "answer:malformed",
        "open:ok",
        "open:malformed",
    ] {
        assert!(outcomes.contains_key(want), "no `{want}` in {outcomes:?}");
    }
}

/// FSD-009 §10.1 by hand, with the values copied from the document, so a
/// vector file that drifted from it cannot pass by agreeing with itself.
#[test]
fn a_first_answer() {
    let mine: [u8; 32] = core::array::from_fn(|i| u8::try_from(i).expect("under 32"));
    let theirs = [0xa5u8; 32];
    let f_i: Vec<u8> = (0x40u8..=0x5f).collect();
    let f_r: Vec<u8> = (0x80u8..=0x9f).collect();
    let x: Vec<u8> = (0xc0u8..=0xdf).collect();
    let part = b"caller part";

    let mut a = Secret::trade(&mine, &theirs).expect("trade");
    let mut b = Secret::trade(&theirs, &mine).expect("trade");
    assert_eq!(hex::encode(a.save().as_bytes()), FIRST_STATE_AFTER_TRADE);
    assert_eq!(hex::encode(b.save().as_bytes()), FIRST_STATE_AFTER_TRADE);

    let offer = a.offer(&f_i).expect("offer");
    let (mut att_b, proof_r) = b.answer(&f_i, &f_r, &x, part).expect("answer");
    assert_eq!(hex::encode(proof_r), FIRST_PROOF_RESPONDER);
    let (mut att_a, proof_i) = offer.open(&f_r, &x, part).expect("open");
    assert_eq!(hex::encode(proof_i), FIRST_PROOF_INITIATOR);
    assert_eq!(att_a.accept(&proof_r), Ok(Accepted::Confirmed));
    assert_eq!(att_b.accept(&proof_i), Ok(Accepted::Confirmed));
    let key_a = att_a.finish().expect("finish");
    let key_b = att_b.finish().expect("finish");
    assert_eq!(hex::encode(key_a.as_bytes()), FIRST_SESSION_KEY);
    assert_eq!(key_a.as_bytes(), key_b.as_bytes());
    assert!(a.proven() && b.proven());
    assert!(!a.saved() && !b.saved());
    assert_eq!(hex::encode(a.save().as_bytes()), FIRST_STATE_AFTER_SESSION);
    assert_eq!(hex::encode(b.save().as_bytes()), FIRST_STATE_AFTER_SESSION);

    for value in [
        FIRST_STATE_AFTER_TRADE,
        FIRST_PROOF_RESPONDER,
        FIRST_PROOF_INITIATOR,
        FIRST_SESSION_KEY,
        FIRST_STATE_AFTER_SESSION,
    ] {
        assert!(VECTORS.contains(value), "the vector file lost {value}");
    }
}
