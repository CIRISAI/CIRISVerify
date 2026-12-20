//! Reads the statements `mint_cases.py` mints (tests/vectors/edition2/kernel_cases/) back through verify's door:
//! every statement's row or object id and statement id as verify computes them, and verify's verdict on each.
//! An unfaulted statement is Valid under the key records and occurrences the case holds; a statement the case
//! faults (a bad half, a wrong signer, a second encoding, an unsorted set, an iat off its instant) is refused.
//! The kernel's questions are not asked here: their answers are the kernel's.
#![cfg(feature = "pqc")]

use ciris_crypto::composite::CompositePublicKey;
use ciris_verify_core::edition2::family::select::Act;
use ciris_verify_core::edition2::family::{
    verify_row_in_family_with, FamilyVerdict, SelectContext, TargetRow, VendoredFamilyModel,
};
use ciris_verify_core::edition2::keys::KeyRecordDirectory;
use ciris_verify_core::edition2::{
    verify_object_statement, verify_row_statement, ObjectVerdict, Verdict,
};
use serde_json::Value as J;
use std::collections::BTreeMap;

struct Minted {
    doc: J,
    pool: BTreeMap<String, Vec<u8>>,
}

fn load(main: &str, pools: &[&str]) -> Minted {
    let doc: J = serde_json::from_str(main).unwrap();
    let mut pool = BTreeMap::new();
    for p in pools {
        let m: BTreeMap<String, String> = serde_json::from_str(p).unwrap();
        for (k, v) in m {
            pool.insert(k, hex::decode(v).unwrap());
        }
    }
    Minted { doc, pool }
}

/// The refusal token, else the variant, as this reader names it.
fn tok(i: &ciris_verify_core::edition2::Invalid) -> String {
    use ciris_verify_core::edition2::Invalid;
    match i {
        // The member a pre11 payload rule names (CC 2.6.1.4, CC 2.6.1.10).
        Invalid::PayloadInvalid { member } | Invalid::BlindMemberSealed { member } => {
            format!("{}:{member}", i.token().unwrap_or_default())
        },
        _ => i.token().map_or_else(|| format!("{i:?}"), str::to_owned),
    }
}

fn h32(v: &J) -> [u8; 32] {
    hex::decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

/// The row a composer names in `refs.target`, read from the case's statements.
fn target_of(
    payload: &ciris_verify_core::cde::Value,
    stmts: &[J],
    bytes: &dyn Fn(&J) -> Vec<u8>,
    dir: &KeyRecordDirectory,
) -> Option<TargetRow> {
    let t = payload
        .get_text("refs")?
        .get_text("target")?
        .as_array()?
        .get(1)?
        .as_array()?
        .get(1)?
        .as_bytes()?;
    let want = hex::encode(t);
    stmts
        .iter()
        .filter(|e| e.get("fault").is_none() && e["row_id_hex"].as_str() == Some(want.as_str()))
        .find_map(|e| match verify_row_statement(&bytes(e), dir) {
            Verdict::Valid(r) => Some(TargetRow {
                row_id: r.row_id,
                family_id: r.family.clone(),
                payload: r.payload.clone(),
            }),
            _ => None,
        })
}

/// Each case: (label, verdict token) for every statement, after checking ids.
fn read_case(m: &Minted, case: &J) -> Vec<(String, String)> {
    let stmts = case["statements"].as_array().unwrap();
    let bytes = |e: &J| m.pool[e["statement"].as_str().unwrap()].clone();
    let mut dir = KeyRecordDirectory::new();
    let mut raw: BTreeMap<[u8; 32], CompositePublicKey> = BTreeMap::new();
    for k in case["keys"].as_object().unwrap().values() {
        let pk = CompositePublicKey::from_bytes(
            &hex::decode(k["composite_hex"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
        raw.insert(h32(&k["kid_hex"]), pk);
    }
    // The rows a lineage's first genesis bundle names are placed by it (CC
    // 2.6.1.11, pre12): a reader holding that bundle reads them at
    // `federation`. Every unfaulted first bundle of the case is taken as Valid
    // under the reader's anchor here (the door replay; the genesis reader's own
    // vectors test the anchor), and a first bundle is one naming no `prev`.
    let mut placed = vec![];
    for e in stmts.iter().filter(|e| e.get("fault").is_none()) {
        if e.get("object_id_hex").is_none() {
            continue;
        }
        if let ObjectVerdict::Valid(v) = verify_object_statement(&bytes(e), &raw) {
            let refs = v.payload.get_text("refs");
            if v.typ != "ceg-genesis-bundle/2" || refs.and_then(|r| r.get_text("prev")).is_some() {
                continue;
            }
            let cites = refs
                .and_then(|r| r.get_text("also"))
                .and_then(|a| a.get_text("cites"))
                .and_then(|c| c.as_array())
                .unwrap_or(&[]);
            for c in cites {
                // A row-ref is [2, [-16, digest]].
                if let Some([_, inner]) = c.as_array() {
                    if let Some([_, d]) = inner.as_array() {
                        if let Some(d) = d.as_bytes().and_then(|b| <[u8; 32]>::try_from(b).ok()) {
                            placed.push(d);
                        }
                    }
                }
            }
        }
    }
    dir.hold_genesis_placed_rows(placed);
    // Hold every unfaulted statement: the directory files the key records and
    // admits the occurrences among them, and ignores the rest.
    for e in stmts.iter().filter(|e| e.get("fault").is_none()) {
        dir.insert(bytes(e));
        dir.insert_occurrence(bytes(e));
    }
    // The identity_type of each key the case holds a Valid record of, by key
    // reference: what a store's door reads to answer a family's `identity=`
    // test (CC 3.1.3).
    let mut types: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for e in stmts.iter().filter(|e| e.get("fault").is_none()) {
        if let Verdict::Valid(r) = verify_row_statement(&bytes(e), &dir) {
            if r.family == "key:record" {
                if let Some(t) = r
                    .payload
                    .get_text("identity_type")
                    .and_then(|t| t.as_array())
                {
                    types.insert(
                        r.sub.clone(),
                        t.iter()
                            .filter_map(|x| x.as_text().map(str::to_owned))
                            .collect(),
                    );
                }
            }
        }
    }
    let mut out = vec![];
    for e in stmts {
        let label = e["label"].as_str().unwrap().to_owned();
        let b = bytes(e);
        let tok = if let Some(oid) = e.get("object_id_hex") {
            match verify_object_statement(&b, &raw) {
                ObjectVerdict::Valid(v) => {
                    if e.get("fault").is_none() {
                        assert_eq!(v.object_id, h32(oid), "{label}: object id");
                        assert_eq!(
                            v.statement_id,
                            h32(&e["statement_id_hex"]),
                            "{label}: statement id"
                        );
                    }
                    "valid".to_owned()
                },
                ObjectVerdict::Invalid(i) => format!("invalid:{}", tok(&i)),
                ObjectVerdict::Waiting { .. } => "waiting".to_owned(),
            }
        } else {
            match verify_row_statement(&b, &dir) {
                Verdict::Valid(v) => {
                    assert_eq!(v.row_id, h32(&e["row_id_hex"]), "{label}: row id");
                    assert_eq!(
                        v.statement_id,
                        h32(&e["statement_id_hex"]),
                        "{label}: statement id"
                    );
                    // Then the family check a store's door runs (CC 2.6.1.9),
                    // under CC's vendored model, a composer given the row it
                    // names in refs.target where the case holds it.
                    let ctx = SelectContext {
                        target: target_of(&v.payload, stmts, &bytes, &dir),
                        // The identity an occurrence row concerns (its
                        // person first, else the key it names), by its record.
                        identity: ["identity_key_id", "occurrence_key_id"]
                            .iter()
                            .filter_map(|m| v.payload.get_text(m)?.as_text())
                            .find_map(|k| types.get(k).cloned()),
                        // A row with no author is counted: each statement is
                        // a voice of the group act (verify_group_row_in_family).
                        act: v.author.is_none().then_some(Act::Group),
                        ..SelectContext::default()
                    };
                    match verify_row_in_family_with(&b, &dir, &VendoredFamilyModel, &ctx) {
                        FamilyVerdict::Valid { .. } => "valid".to_owned(),
                        FamilyVerdict::FamilyInvalid(f) => format!("family:{}", f.token()),
                        other => format!("family:{other:?}"),
                    }
                },
                Verdict::Invalid(i) => format!("invalid:{}", tok(&i)),
                Verdict::Waiting { .. } => "waiting".to_owned(),
            }
        };
        out.push((label, tok));
    }
    out
}

#[test]
fn selftest_minted_reads_back() {
    let m = load(
        include_str!("vectors/edition2/kernel_cases/minter_selftest_cases_minted.json"),
        &[include_str!(
            "vectors/edition2/kernel_cases/minter_selftest_cases_minted_pool_0.json"
        )],
    );
    let mut got = vec![];
    for case in m.doc["cases"].as_array().unwrap() {
        for (l, t) in read_case(&m, case) {
            got.push(format!("{l} {t}"));
        }
    }
    let got = got.join("\n");
    println!("{got}");
    let want = include_str!("vectors/edition2/kernel_cases/minter_selftest_expected.txt");
    assert_eq!(got.trim(), want.trim());
}

/// Kernel's seat cases (CIRISKernel kernel-v0.6.22 69bcd6a (CC v1.0-rc23-pre15), `crates/ciris-kernel/tests/vectors/seats.json`,
/// eighteen cases: r8 to r10 re-cut, the grant naming a node whose owner accepts it, and the two negatives
/// `r8_acceptance_by_grantee_not_seated` and `r8_person_grantee_not_seated`, whose answers are the kernel's), minted
/// here. None carries a fault, so every statement is Valid at the door, the private room's and
/// the genesis bundle's included. Every row states its placement (CC 2.1, pre12) but the twelve key records a case's
/// first genesis bundle names, which that bundle places (CC 2.6.1.11); `read_case` holds them as placed.
#[test]
fn kernel_seats_read_back_valid() {
    let m = load(
        include_str!("vectors/edition2/kernel_cases/seats_minted.json"),
        &[
            include_str!("vectors/edition2/kernel_cases/seats_minted_pool_0.json"),
            include_str!("vectors/edition2/kernel_cases/seats_minted_pool_1.json"),
            include_str!("vectors/edition2/kernel_cases/seats_minted_pool_2.json"),
        ],
    );
    let mut n = 0;
    for case in m.doc["cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        for (l, t) in read_case(&m, case) {
            assert_eq!(t, "valid", "{id} {l}");
            n += 1;
        }
    }
    assert_eq!(n, 329);
}

/// Kernel's key-view cases (CIRISKernel kernel-v0.6.22 69bcd6a (CC v1.0-rc23-pre15), `tests/vectors/keyview.json`, twelve cases;
/// case 31's old-key statement marked `outside_record`), minted here. Every statement's
/// verdict at verify's door, the case's own records, occurrences and nothing else held: no revocation is put in
/// the directory (CC 2.4.1.1: the after-revocation reading is read-time only, never a door refusal).
#[test]
fn kernel_keyview_door_verdicts() {
    let m = load(
        include_str!("vectors/edition2/kernel_cases/keyview_minted.json"),
        &[
            include_str!("vectors/edition2/kernel_cases/keyview_minted_pool_0.json"),
            include_str!("vectors/edition2/kernel_cases/keyview_minted_pool_1.json"),
        ],
    );
    let mut got = vec![];
    for case in m.doc["cases"].as_array().unwrap() {
        for (l, t) in read_case(&m, case) {
            got.push(format!("{} {l} {t}", case["id"].as_str().unwrap()));
        }
    }
    let got = got.join("\n");
    println!("{got}");
    let want = include_str!("vectors/edition2/kernel_cases/keyview_expected.txt");
    assert_eq!(got.trim(), want.trim());
}

/// Kernel's persons cases (CIRISKernel kernel-v0.8.1 df9998e, `crates/ciris-kernel/tests/vectors/persons.json`,
/// twenty-eight cases; the kernel-v0.6.22 and kernel-v0.7.4 mints stay byte-identical and are no longer replayed),
/// minted here: every statement's verdict at the door, row level then family check. An occurrence carries its
/// author's and the new key's statements; another roster key approves by an `objection:assent:v1` row (`cohort`
/// self, `cohort_key_id` the identity, `cohort_scope` self, `refs.answers` the occurrence), labelled `as.*`.
#[test]
fn kernel_persons_door_verdicts() {
    let m = load(
        include_str!("vectors/edition2/kernel_cases/persons_081_minted.json"),
        &[
            include_str!("vectors/edition2/kernel_cases/persons_081_minted_pool_0.json"),
            include_str!("vectors/edition2/kernel_cases/persons_081_minted_pool_1.json"),
        ],
    );
    let mut got = vec![];
    for case in m.doc["cases"].as_array().unwrap() {
        for (l, t) in read_case(&m, case) {
            got.push(format!("{} {l} {t}", case["id"].as_str().unwrap()));
        }
    }
    let got = got.join("\n");
    println!("{got}");
    let want = include_str!("vectors/edition2/kernel_cases/persons_081_expected.txt");
    assert_eq!(got.trim(), want.trim());
}

/// Kernel's voices cases, room keys at scope `key` (CIRISKernel kernel-v0.6.22 69bcd6a (CC v1.0-rc23-pre15),
/// `tests/vectors/voices.json`), minted here: every statement's verdict at the door, row level then family check.
#[test]
fn kernel_voices_door_verdicts() {
    let m = load(
        include_str!("vectors/edition2/kernel_cases/voices_minted.json"),
        &[include_str!(
            "vectors/edition2/kernel_cases/voices_minted_pool_0.json"
        )],
    );
    let mut got = vec![];
    for case in m.doc["cases"].as_array().unwrap() {
        for (l, t) in read_case(&m, case) {
            got.push(format!("{} {l} {t}", case["id"].as_str().unwrap()));
        }
    }
    let got = got.join("\n");
    println!("{got}");
    let want = include_str!("vectors/edition2/kernel_cases/voices_expected.txt");
    assert_eq!(got.trim(), want.trim());
}
