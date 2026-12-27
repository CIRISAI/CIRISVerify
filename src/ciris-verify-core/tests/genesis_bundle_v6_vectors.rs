//! `ceg-genesis-bundle/2` known answers (CC 2.6.1.11, CC 4.2.6,
//! CIRISConstitution v1.0-rc21 b016df4, also for the cross-check; seat
//! `dial_hints` as proposed for rc22; every row's placement, CC 2.1,
//! v1.0-rc23-pre12 8bf8e0d).
//!
//! `tests/vectors/edition2/genesis/genesis_bundles_v7.json` was written by
//! `gen_genesis_bundles_v7.py` beside it: its own CBOR encoder, dilithium-py,
//! pyca/cryptography and kyber-py, sharing no code with verify. Every case is
//! replayed through [`read_genesis_bundles`]; the custody gate trusts the
//! file's mock attestation root, supplied as the reader's trust store. The
//! file also carries CC's own samples (`tools/build_cc_signed_object_v2.py`
//! at v1.0-rc23-pre12) and the reference reader's answer beside ours for each
//! case it models.
//! v7 is v6 with every row only a later bundle names (an added holder's
//! record, a recovery's two records) stating `cohort_scope` `federation`
//! (CC 2.1; CC 3.1 places a key record at federation; one case states
//! `self`, which the door reads the same): the rows a lineage's first bundle
//! names may state none (CC 2.6.1.11), and a
//! later bundle naming a new row that states none concludes nothing
//! (`genesis_bundle_row_invalid`, `row_invalid`). `genesis_bundles_v6.json`
//! and its pools stay byte-identical and are no longer replayed: every later
//! bundle of v6 naming D's record, a recovery's records or a rotated key's
//! record (`later_valid`, `recovery_valid`, `roster_bundle_rotates_holder_key`,
//! the forks and the cases over them) reads `row_invalid` there, or waits on
//! a predecessor that no longer reads Valid. v7 keeps each of v6's case ids
//! and answers; it also records the refusal 23.9 reports for
//! `recovery_key_record_not_named` (`statement_kid_not_iss`, #371 item 3) in
//! the file. The earlier files `genesis_bundles_v1.json` (rc20 ae09856,
//! cited by CC) through v5 stay byte-identical and are no longer replayed
//! either.
#![cfg(all(feature = "std", feature = "pqc"))]

use std::collections::{BTreeMap, BTreeSet};

use ciris_crypto::composite::{CompositePublicKey, CompositeSigningKey, COSE_ALG};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::genesis::{
    check_identity_occurrence, check_seat_binding, find_forks, follow_to_head, in_force,
    read_genesis_bundles, Anchor, CustodyFault, Fork, GenesisInput, GenesisPlacement,
    GenesisVerdict, Head, Inconclusive, Predecessor, GENESIS_BUNDLE_MALFORMED, GENESIS_BUNDLE_TYP,
};
use ciris_verify_core::edition2::keys::check_key_record;
use ciris_verify_core::edition2::recovery::{
    checked_recovery_commitment, recovery_commitment, recovery_commitment_input,
};
use ciris_verify_core::edition2::{
    sig_structure, thumbprint, verify_row_statement, Digest32, Invalid, Verdict,
};
use ciris_verify_core::trust_anchor_store::{
    baked, environments, single, Purpose, TrustAnchorStore,
};
use serde_json::Value as J;

const FILE: &str = include_str!("vectors/edition2/genesis/genesis_bundles_v7.json");
/// The statements, split so each file stays under the repository's size limit.
const POOL: [&str; 8] = [
    include_str!("vectors/edition2/genesis/pool_v7_0.json"),
    include_str!("vectors/edition2/genesis/pool_v7_1.json"),
    include_str!("vectors/edition2/genesis/pool_v7_2.json"),
    include_str!("vectors/edition2/genesis/pool_v7_3.json"),
    include_str!("vectors/edition2/genesis/pool_v7_4.json"),
    include_str!("vectors/edition2/genesis/pool_v7_5.json"),
    include_str!("vectors/edition2/genesis/pool_v7_6.json"),
    include_str!("vectors/edition2/genesis/pool_v7_7.json"),
];

/// The case file, with the pool merged in under `pool`.
fn file() -> J {
    let mut f: J = serde_json::from_str(FILE).unwrap();
    let mut pool = serde_json::Map::new();
    for part in POOL {
        let J::Object(m) = serde_json::from_str::<J>(part).unwrap() else {
            panic!("a pool file is a map")
        };
        pool.extend(m);
    }
    f["pool"] = J::Object(pool);
    f
}

fn sha_hex(b: &[u8]) -> String {
    use sha2::Digest as _;
    hex::encode(sha2::Sha256::digest(b))
}

thread_local! {
    /// The seats' X-Wing keys as the file states them in full.
    static SEAT_XWING: std::cell::RefCell<BTreeSet<(String, String)>> =
        const { std::cell::RefCell::new(BTreeSet::new()) };
}

fn hex32(s: &str) -> Digest32 {
    hex::decode(s).unwrap().try_into().unwrap()
}

fn h(d: &Digest32) -> String {
    hex::encode(d)
}

fn store(root_hex: &str) -> TrustAnchorStore {
    TrustAnchorStore::new().with_store(single(
        environments::YUBIKEY_PIV,
        Purpose::KeyAttestation,
        vec![hex::decode(root_hex).unwrap()],
    ))
}

fn pool(f: &J, k: &J) -> Vec<u8> {
    hex::decode(f["pool"][k.as_str().unwrap()].as_str().unwrap()).unwrap()
}

fn anchor(a: &J) -> Option<Anchor> {
    if a.is_null() {
        return None;
    }
    if let Some(t) = a.get("thumbprints") {
        return Some(Anchor::Thumbprints(
            t.as_array()
                .unwrap()
                .iter()
                .map(|x| hex32(x.as_str().unwrap()))
                .collect(),
        ));
    }
    Some(Anchor::ObjectId(hex32(a["object_id"].as_str().unwrap())))
}

fn verdict_name(v: &GenesisVerdict) -> String {
    match v {
        GenesisVerdict::Valid(_) => "valid".into(),
        GenesisVerdict::Invalid(m) => format!("invalid:{}", m.reason()),
        GenesisVerdict::Waiting(w) => format!("waiting:{w:?}"),
        GenesisVerdict::Nothing(i) => format!("nothing:{i:?}"),
    }
}

fn check_placement(id: &str, p: &GenesisPlacement, e: &J) {
    assert_eq!(u64::from(p.version), e["version"].as_u64().unwrap(), "{id}");
    assert_eq!(p.asserted_at, e["asserted_at"].as_u64().unwrap(), "{id}");
    assert_eq!(
        p.family_key_id,
        e["family_key_id"].as_str().unwrap(),
        "{id}"
    );
    assert_eq!(
        p.prev.map(|d| h(&d)),
        e["prev"].as_str().map(str::to_owned),
        "{id}"
    );
    assert_eq!(
        u64::from(p.charter.halt_fuse()),
        e["halt_fuse"].as_u64().unwrap()
    );
    let scope: Vec<&str> = e["scope"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap())
        .collect();
    assert_eq!(p.charter.scope, scope, "{id}");
    let counted: Vec<&str> = e["counted"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap())
        .collect();
    assert_eq!(p.counted, counted, "{id}: counted");
    assert_eq!(h(&p.object_id), e["object_id"].as_str().unwrap(), "{id}");
    assert_eq!(
        p.recovered.as_deref(),
        e["recovered"].as_str(),
        "{id}: recovered"
    );
    // The charter's `suites`, as carried (files before the suites file carry
    // none and read null).
    assert_eq!(
        p.charter
            .suites
            .as_ref()
            .map(|v| hex::encode(cde::encode(&v.to_value()))),
        e["suites"].as_str().map(str::to_owned),
        "{id}: suites"
    );
    let set = |k: &str| -> Vec<String> {
        e[k].as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(
        p.spent_commitments.iter().map(h).collect::<Vec<_>>(),
        set("spent_commitments"),
        "{id}: spent"
    );
    assert_eq!(
        p.lineage_commitments.iter().map(h).collect::<Vec<_>>(),
        set("lineage_commitments"),
        "{id}: lineage"
    );
    let retired: BTreeMap<String, Vec<String>> = p
        .retired_holder_keys
        .iter()
        .map(|(k, v)| (k.clone(), v.iter().map(h).collect()))
        .collect();
    let want_retired: BTreeMap<String, Vec<String>> = e["retired_holder_keys"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| {
            (
                k.clone(),
                v.as_array()
                    .unwrap()
                    .iter()
                    .map(|x| x.as_str().unwrap().to_owned())
                    .collect(),
            )
        })
        .collect();
    assert_eq!(retired, want_retired, "{id}: retired holder keys");
    // The join file states three more members of the placement.
    let list = |k: &str| -> Option<Vec<String>> {
        e.get(k).map(|v| {
            v.as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap().to_owned())
                .collect()
        })
    };
    if let Some(want) = list("further_prev") {
        assert_eq!(
            p.further_prev.iter().map(h).collect::<Vec<_>>(),
            want,
            "{id}: further_prev"
        );
        let mut named: Vec<String> = p.prev.iter().map(h).collect();
        named.extend(want);
        assert_eq!(
            p.predecessors().map(|d| h(&d)).collect::<Vec<_>>(),
            named,
            "{id}"
        );
    }
    if let Some(want) = list("past") {
        assert_eq!(p.past.iter().map(h).collect::<Vec<_>>(), want, "{id}: past");
    }
    if let Some(want) = e.get("recovery_retired_keys") {
        let got: BTreeMap<String, Vec<String>> = p
            .recovery_retired_keys
            .iter()
            .map(|(k, v)| (k.clone(), v.iter().map(h).collect()))
            .collect();
        assert_eq!(
            serde_json::to_value(got).unwrap(),
            *want,
            "{id}: recovery-retired keys"
        );
    }
    let eh = e["holders"].as_array().unwrap();
    assert_eq!(p.holders.len(), eh.len(), "{id}");
    for (x, y) in p.holders.iter().zip(eh) {
        assert_eq!(x.identity_ref, y["identity_ref"].as_str().unwrap(), "{id}");
        assert_eq!(h(&x.kid), y["kid"].as_str().unwrap(), "{id}");
        assert_eq!(h(&thumbprint(&x.key)), y["kid"].as_str().unwrap(), "{id}");
        assert_eq!(h(&x.record), y["record"].as_str().unwrap(), "{id}");
        assert_eq!(
            h(&x.recovery_commitment),
            y["recovery_commitment"].as_str().unwrap(),
            "{id}"
        );
        assert_eq!(
            x.hardware_class,
            y["hardware_class"].as_str().unwrap(),
            "{id}"
        );
        assert_eq!(
            x.pq_custody.as_str(),
            y["pq_custody"].as_str().unwrap(),
            "{id}"
        );
    }
    let es = e["seats"].as_array().unwrap();
    assert_eq!(p.seats.len(), es.len(), "{id}");
    for (x, y) in p.seats.iter().zip(es) {
        assert_eq!(x.identity_ref, y["identity_ref"].as_str().unwrap(), "{id}");
        assert!(p.is_canonical(&x.identity_ref));
        assert_eq!(h(&x.kid), y["kid"].as_str().unwrap(), "{id}");
        assert_eq!(h(&x.record), y["record"].as_str().unwrap(), "{id}");
        assert_eq!(h(&x.binding), y["binding"].as_str().unwrap(), "{id}");
        assert_eq!(x.valid_until, y["valid_until"].as_u64().unwrap(), "{id}");
        assert_eq!(
            sha_hex(&x.transit_xwing_pubkey),
            y["transit_xwing_pubkey_sha256"].as_str().unwrap()
        );
        assert_eq!(
            sha_hex(&x.onion_hop_xwing_pubkey),
            y["onion_hop_xwing_pubkey_sha256"].as_str().unwrap()
        );
        // The seat's dial hints, ordered as signed (CC 3.3.6.1).
        let got: Vec<J> = x
            .dial_hints
            .iter()
            .map(|h| {
                let (t, b) = match h {
                    ciris_verify_core::edition2::fedcode::Hint::Unknown { tag, body } => {
                        (*tag, body.clone())
                    },
                    h => ciris_verify_core::edition2::fedcode::hint_parts(h).unwrap(),
                };
                serde_json::json!({"type": t, "body_hex": hex::encode(b)})
            })
            .collect();
        assert_eq!(J::Array(got), y["dial_hints"], "{id}: dial_hints");
        assert!(SEAT_XWING.with(|m| m.borrow().contains(&(
            hex::encode(x.transit_xwing_pubkey),
            hex::encode(x.onion_hop_xwing_pubkey)
        ))));
    }
    // The expected directory: `transparency_services` in v6; the
    // holder-device and commitments files (written over v5's machinery, which
    // they still pin) name it `witnesses`. An expectation key, not a wire name.
    let ew = e
        .get("transparency_services")
        .or_else(|| e.get("witnesses"))
        .and_then(J::as_array)
        .unwrap();
    assert_eq!(p.transparency_services.len(), ew.len(), "{id}");
    for (x, y) in p.transparency_services.iter().zip(ew) {
        assert_eq!(x.identity_ref, y["identity_ref"].as_str().unwrap(), "{id}");
        assert_eq!(h(&x.kid), y["kid"].as_str().unwrap(), "{id}");
        assert_eq!(h(&x.record), y["record"].as_str().unwrap(), "{id}");
    }
}

#[test]
fn every_case_gives_its_verdict() {
    replay(&file(), 142);
}

/// One device per holder (CC 4.2.3, `holder_device_shared`):
/// `genesis_holder_device_v2.json`, written by `gen_genesis_holder_device_v2.py`
/// over v3's generator, with its statements inline.
#[test]
fn holder_device_cases() {
    let f: J = serde_json::from_str(include_str!(
        "vectors/edition2/genesis/genesis_holder_device_v2.json"
    ))
    .unwrap();
    replay(&f, 8);
}

/// Recovery commitments (CC 4.2.6), first and later bundles:
/// `genesis_commitments_v2.json`, written by `gen_genesis_commitments_v2.py`
/// over v3's generator, with its statements inline.
#[test]
fn recovery_commitment_cases() {
    let f: J = serde_json::from_str(include_str!(
        "vectors/edition2/genesis/genesis_commitments_v2.json"
    ))
    .unwrap();
    replay(&f, 7);
}

/// A later bundle that joins tips (CC 2.6.1.11, rc23 lane d103e60):
/// `genesis_join_v2.json` and its four pool files, written by
/// `gen_genesis_join_v2.py` over v7's generator. The count for each
/// predecessor, the union a join inherits, what it waits on, a recovery
/// behind its holder's head, and a join naming a new row that states no
/// placement (CC 2.1). `genesis_join_v1.json` and its pools stay
/// byte-identical and are no longer replayed: their new rows (D's record, A's
/// new and recovery-key records) state no placement.
#[test]
fn join_cases() {
    const FILES: [(&str, &str); 5] = [
        (
            include_str!("vectors/edition2/genesis/genesis_join_v2.json"),
            "677bf0a50256332654f21a2d12f322224212bc33f58ce36499bb426207d55d49",
        ),
        (
            include_str!("vectors/edition2/genesis/pool_join_v2_0.json"),
            "90a644a65f31c218c3bbb217efc775fc5cf966959f334b485c9ab254fb0d6665",
        ),
        (
            include_str!("vectors/edition2/genesis/pool_join_v2_1.json"),
            "b221483352a1c8182bf624ce8b631ebd0245110b14017f0c18d52857eb02719d",
        ),
        (
            include_str!("vectors/edition2/genesis/pool_join_v2_2.json"),
            "a890c6e6b257c267056df6fb9985a3afe9e88244e8d739bc1aad7be6d195a721",
        ),
        (
            include_str!("vectors/edition2/genesis/pool_join_v2_3.json"),
            "b1f67c5c25c4132e93bfd87b07dfe7f17baa6ad0992d0893fdf956ce7585b629",
        ),
    ];
    for (text, sha) in FILES {
        assert_eq!(sha_hex(text.as_bytes()), sha);
    }
    let mut f: J = serde_json::from_str(FILES[0].0).unwrap();
    let mut pool = serde_json::Map::new();
    for (part, _) in &FILES[1..] {
        let J::Object(m) = serde_json::from_str::<J>(part).unwrap() else {
            panic!("a pool file is a map")
        };
        pool.extend(m);
    }
    f["pool"] = J::Object(pool);
    replay(&f, 47);
}

/// A charter naming the suites in force (CC 2.6.1.13, CIRISConstitution
/// v1.0-rc23-pre9 45434457): `genesis_suites_v3.json` and its two pools,
/// written by `gen_genesis_suites_v3.py` over the join generator. `suites` is
/// a map of exactly `signature`, `key_exchange` and `digest`, each a non-empty
/// set; anything else is `genesis_bundle_schema`, a set out of order or
/// repeating `federation_set_semantics_unsorted`; a suite this reader lacks
/// refuses no bundle. v3 is v2 with the recovery's new records stating
/// `federation` (CC 2.1, CC 3.1) and one case with A's new record stating
/// none. v2 and
/// v1 (any non-empty map, contents unread) stay byte-identical; v2 is no
/// longer replayed (its `recovery_adds_suites` names new rows that state no
/// placement).
#[test]
fn suites_cases() {
    const FILES: [(&str, &str); 3] = [
        (
            include_str!("vectors/edition2/genesis/genesis_suites_v3.json"),
            "d2405a868acb0c25b84d98dacf018e470c8a0bd958895e0811d4c4e7850d9dd9",
        ),
        (
            include_str!("vectors/edition2/genesis/pool_suites_v3_0.json"),
            "e57ebcdfe5aa7936a697263ad6e82a48302f88414b84bc74cc884ea24b283899",
        ),
        (
            include_str!("vectors/edition2/genesis/pool_suites_v3_1.json"),
            "a572938af5381ecb6d38777c43d6bc91c6e5bd9915dea1966ebc2caa024b8198",
        ),
    ];
    for (text, sha) in FILES {
        assert_eq!(sha_hex(text.as_bytes()), sha);
    }
    let mut f: J = serde_json::from_str(FILES[0].0).unwrap();
    let mut pool = serde_json::Map::new();
    for (part, _) in &FILES[1..] {
        let J::Object(m) = serde_json::from_str::<J>(part).unwrap() else {
            panic!("a pool file is a map")
        };
        pool.extend(m);
    }
    f["pool"] = J::Object(pool);
    replay(&f, 31);
}

/// v1 of the suites file (published under the day-one reader, any non-empty
/// map) read under rc23-pre9's three-member rule: what moves. v1's map
/// `{sign, kex, digest, since}` is no longer a `genesis-suites`, so every
/// bundle carrying it is `genesis_bundle_schema` (charter shape is read before
/// the count and before the recovery rule), and a bundle on one of them
/// concludes nothing (`prev_not_valid`). The other cases keep their answers.
#[test]
fn suites_v1_under_three_member_rule() {
    let text = include_str!("vectors/edition2/genesis/genesis_suites_v1.json");
    assert_eq!(
        sha_hex(text.as_bytes()),
        "508e62b6458de1a025aeadd4b6371f5a3d4747804f31b0432c6111b8178d62a4"
    );
    let mut f: J = serde_json::from_str(text).unwrap();
    f["pool"] =
        serde_json::from_str(include_str!("vectors/edition2/genesis/pool_suites_v1.json")).unwrap();
    let roots = store(f["attestation_root_der"].as_str().unwrap());
    SEAT_XWING.with(|m| {
        for v in f["seat_xwing"].as_object().unwrap().values() {
            m.borrow_mut().insert((
                v["transit_xwing_pubkey"].as_str().unwrap().to_owned(),
                v["onion_hop_xwing_pubkey"].as_str().unwrap().to_owned(),
            ));
        }
    });
    let short = |v: &GenesisVerdict| match v {
        GenesisVerdict::Valid(_) => "valid".to_owned(),
        GenesisVerdict::Invalid(m) => format!("invalid:{}", m.reason()),
        GenesisVerdict::Waiting(_) => "waiting".to_owned(),
        GenesisVerdict::Nothing(i) => format!("nothing:{}", i.token()),
    };
    let was = |e: &J| match e["verdict"].as_str().unwrap() {
        "valid" => "valid".to_owned(),
        "invalid" => format!("invalid:{}", e["detail"].as_str().unwrap()),
        "waiting" => "waiting".to_owned(),
        _ => format!("nothing:{}", e["token"].as_str().unwrap()),
    };
    // Each case's bundle, by case id: its placement where Valid, else its id.
    let mut valid: BTreeMap<String, GenesisPlacement> = BTreeMap::new();
    let mut not_valid: BTreeMap<String, Digest32> = BTreeMap::new();
    let mut moved = vec![];
    for c in f["cases"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let statements: Vec<Vec<u8>> = c["statements"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| pool(&f, k))
            .collect();
        let rows: BTreeMap<Digest32, Vec<u8>> = c["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (hex32(r["id"].as_str().unwrap()), pool(&f, &r["statement"])))
            .collect();
        let anchor = anchor(&c["anchor"]);
        let named: Vec<&str> = c["predecessors"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|p| p.get("case")?.as_str())
            .collect();
        let mut preds: Vec<Predecessor<'_>> = vec![];
        for k in &named {
            match (valid.get(*k), not_valid.get(*k)) {
                (Some(p), _) => preds.push(Predecessor::Valid(p)),
                (None, Some(o)) => preds.push(Predecessor::NotValid(*o)),
                _ => {},
            }
        }
        let reading = read_genesis_bundles(&GenesisInput {
            statements: &statements,
            rows: &rows,
            anchor: anchor.as_ref(),
            predecessors: &preds,
            attestation_roots: &roots,
        });
        let expect = c["expect"].as_array().unwrap();
        assert_eq!(reading.bundles.len(), expect.len(), "{id}");
        for (b, e) in reading.bundles.iter().zip(expect) {
            let (now, then) = (short(&b.verdict), was(e));
            if now != then {
                moved.push(format!("{id}: {then} -> {now}"));
            }
            match &b.verdict {
                GenesisVerdict::Valid(p) => {
                    valid.insert(id.to_owned(), (**p).clone());
                },
                _ => {
                    not_valid.insert(id.to_owned(), b.object_id);
                },
            }
        }
    }
    let schema = "invalid:genesis_bundle_schema";
    assert_eq!(
        moved,
        [
            format!("suites_named: valid -> {schema}"),
            format!("suites_named_majority: valid -> {schema}"),
            format!("suites_named_count_unmet: nothing:genesis_bundle_count_unmet -> {schema}"),
            format!("recovery_adds_suites: invalid:recovery_changes_other_seat -> {schema}"),
            format!("suites_kept: valid -> {schema}"),
            "suites_dropped: valid -> nothing:genesis_bundle_prev_not_valid".to_owned(),
        ]
    );
}

/// Replays every case of a case file of v3's shape (`pool` merged in).
fn replay(f: &J, min_cases: usize) {
    let f = f.clone();
    let roots = store(f["attestation_root_der"].as_str().unwrap());
    SEAT_XWING.with(|m| {
        for v in f["seat_xwing"].as_object().unwrap().values() {
            m.borrow_mut().insert((
                v["transit_xwing_pubkey"].as_str().unwrap().to_owned(),
                v["onion_hop_xwing_pubkey"].as_str().unwrap().to_owned(),
            ));
        }
    });
    let mut valid: BTreeMap<String, Vec<GenesisPlacement>> = BTreeMap::new();
    let cases = f["cases"].as_array().unwrap();
    assert!(cases.len() >= min_cases, "the case list");
    for c in cases {
        let id = c["id"].as_str().unwrap();
        let statements: Vec<Vec<u8>> = c["statements"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| pool(&f, k))
            .collect();
        let rows: BTreeMap<Digest32, Vec<u8>> = c["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (hex32(r["id"].as_str().unwrap()), pool(&f, &r["statement"])))
            .collect();
        let anchor = anchor(&c["anchor"]);
        let prev_placements: Vec<GenesisPlacement> = c["predecessors"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|p| p.get("case"))
            .flat_map(|k| valid[k.as_str().unwrap()].clone())
            .collect();
        let mut preds: Vec<Predecessor<'_>> =
            prev_placements.iter().map(Predecessor::Valid).collect();
        for p in c["predecessors"].as_array().unwrap() {
            if let Some(n) = p.get("not_valid") {
                preds.push(Predecessor::NotValid(hex32(n.as_str().unwrap())));
            }
        }
        let input = GenesisInput {
            statements: &statements,
            rows: &rows,
            anchor: anchor.as_ref(),
            predecessors: &preds,
            attestation_roots: &roots,
        };
        let reading = read_genesis_bundles(&input);

        let top: Vec<(usize, &str)> = reading
            .refused
            .iter()
            .map(|r| (r.index, r.fault.token()))
            .collect();
        let want_top: Vec<(usize, &str)> = c["top_refused"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["index"].as_u64().unwrap() as usize,
                    r["fault"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(top, want_top, "{id}: statements refused before grouping");

        let expect = c["expect"].as_array().unwrap();
        assert_eq!(reading.bundles.len(), expect.len(), "{id}: objects");
        let mut here = Vec::new();
        for (b, e) in reading.bundles.iter().zip(expect) {
            assert_eq!(
                h(&b.object_id),
                e["object_id"].as_str().unwrap(),
                "{id}: object id"
            );
            let refused: Vec<(usize, &str)> = b
                .refused
                .iter()
                .map(|r| (r.index, r.fault.token()))
                .collect();
            let want: Vec<(usize, &str)> = e["refused"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| {
                    (
                        r["index"].as_u64().unwrap() as usize,
                        r["fault"].as_str().unwrap(),
                    )
                })
                .collect();
            assert_eq!(refused, want, "{id}: refused statements");
            let got = verdict_name(&b.verdict);
            match (e["verdict"].as_str().unwrap(), &b.verdict) {
                ("valid", GenesisVerdict::Valid(p)) => {
                    check_placement(id, p, &e["placement"]);
                    here.push((**p).clone());
                },
                ("invalid", GenesisVerdict::Invalid(m)) => {
                    assert_eq!(e["token"], GENESIS_BUNDLE_MALFORMED, "{id}");
                    assert_eq!(m.reason(), e["detail"].as_str().unwrap(), "{id}: {m:?}");
                },
                ("waiting", GenesisVerdict::Waiting(w)) => {
                    let ew = &e["waiting"];
                    let rows: Vec<String> = w.rows.iter().map(h).collect();
                    let kids: Vec<String> = w.kids.iter().map(h).collect();
                    let er: Vec<&str> = ew["rows"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|x| x.as_str().unwrap())
                        .collect();
                    let ek: Vec<&str> = ew["kids"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|x| x.as_str().unwrap())
                        .collect();
                    assert_eq!(rows, er, "{id}: rows");
                    assert_eq!(kids, ek, "{id}: kids");
                    assert_eq!(
                        w.prev.map(|d| h(&d)),
                        ew["prev"].as_str().map(str::to_owned),
                        "{id}: prev"
                    );
                    let further: Vec<String> = w.further_prev.iter().map(h).collect();
                    let ef: Vec<String> = ew
                        .get("further_prev")
                        .and_then(J::as_array)
                        .map(|a| a.iter().map(|x| x.as_str().unwrap().to_owned()).collect())
                        .unwrap_or_default();
                    assert_eq!(further, ef, "{id}: further_prev");
                },
                ("nothing", GenesisVerdict::Nothing(i)) => {
                    assert_eq!(i.token(), e["token"].as_str().unwrap(), "{id}: {i:?}");
                    assert_eq!(i.detail(), e["detail"].as_str(), "{id}: {i:?}");
                },
                (want, _) => panic!("{id}: want {want}, got {got}"),
            }
        }

        if let Some(fx) = c.get("forks") {
            let all: Vec<&GenesisPlacement> = prev_placements.iter().chain(here.iter()).collect();
            let forks: Vec<(String, Option<String>, Vec<String>)> = find_forks(&all)
                .into_iter()
                .map(|fk| match fk {
                    Fork::Genesis { bundles } => {
                        ("genesis".into(), None, bundles.iter().map(h).collect())
                    },
                    Fork::Successors { prev, bundles } => (
                        "successors".into(),
                        Some(h(&prev)),
                        bundles.iter().map(h).collect(),
                    ),
                })
                .collect();
            let want: Vec<(String, Option<String>, Vec<String>)> = fx["forks"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| {
                    (
                        x["kind"].as_str().unwrap().into(),
                        x["prev"].as_str().map(str::to_owned),
                        x["bundles"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|b| b.as_str().unwrap().into())
                            .collect(),
                    )
                })
                .collect();
            assert_eq!(forks, want, "{id}: forks");
            match (follow_to_head(&all), fx["head"].as_str()) {
                (Head::Head(p), Some(want)) => assert_eq!(h(&p.object_id), want, "{id}: head"),
                (Head::Fork(_), None) => {},
                (other, want) => panic!("{id}: head {other:?}, want {want:?}"),
            }
            // What a reader that acknowledged every bundle acts on. The file
            // states what every tip NAMES (`common`, the rule before CC rc23);
            // rc23 folds tips of one regime, so the fold holds at least that,
            // and where the regimes differ it is exactly that.
            let roots: Vec<&&GenesisPlacement> = all.iter().filter(|p| p.prev.is_none()).collect();
            let rooted = match (&anchor, roots.as_slice()) {
                (Some(a), _) => Some(a.clone()),
                (None, [r]) => Some(Anchor::ObjectId(r.object_id)),
                _ => None,
            };
            let mut acks: Vec<&GenesisPlacement> = all.clone();
            acks.sort_by_key(|p| (p.version, p.object_id));
            let acks: Vec<Digest32> = acks.iter().map(|p| p.object_id).collect();
            let acted = rooted.and_then(|a| in_force(&all, &a, &acks));
            match (&acted, fx["common"].as_object()) {
                (None, None) => {},
                (Some(t), Some(w)) => {
                    let list = |k: &str| -> Vec<String> {
                        w[k].as_array()
                            .unwrap()
                            .iter()
                            .map(|x| x.as_str().unwrap().to_owned())
                            .collect()
                    };
                    let holders: BTreeSet<String> =
                        t.holders.iter().map(|x| x.identity_ref.clone()).collect();
                    let seats: BTreeSet<String> =
                        t.seats.iter().map(|x| x.identity_ref.clone()).collect();
                    let (ch, cs): (BTreeSet<String>, BTreeSet<String>) = (
                        list("holders").into_iter().collect(),
                        list("seats").into_iter().collect(),
                    );
                    assert_eq!(seats, cs, "{id}: seats");
                    if id == "fork_roster_and_recovery" {
                        // Moves under CIRISKernel 0.5.0's rule 6 (checked
                        // against its root.py at kernel-v0.5.0): the roster
                        // bundle cuts C, which the recovery keeps, and A
                        // signed both (its own key on one, its recovery key on
                        // the other), so A has no say on either. The recovery
                        // with a no-say voice does not count, nor does the
                        // roster bundle (B and D are one of A, B and C): the
                        // reader that acknowledged both is back at their
                        // predecessor, with A, B and C.
                        let party = |n: &str| f["parties"][n]["iss"].as_str().unwrap().to_owned();
                        assert_eq!(t.heads.len(), 1, "{id}");
                        assert!(!list("tips").contains(&h(&t.heads[0])), "{id}");
                        let want: BTreeSet<String> =
                            ["A", "B", "C"].iter().map(|n| party(n)).collect();
                        assert_eq!(holders, want, "{id}");
                    } else {
                        assert_eq!(
                            t.heads.iter().map(h).collect::<Vec<_>>(),
                            list("tips"),
                            "{id}"
                        );
                        assert!(ch.is_subset(&holders), "{id}: holders {holders:?}");
                        assert_eq!(holders, ch, "{id}: holders");
                    }
                },
                (got, want) => panic!("{id}: acted on {got:?}, want {want:?}"),
            }
        }
        valid.insert(id.to_owned(), here);
    }
}

/// The production store (the baked Yubico roots) does not trust the mock
/// root: the valid bundle's holders are unattested there.
#[test]
fn the_baked_roots_refuse_the_mock_chain() {
    let f = file();
    let c = f["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "first_valid")
        .unwrap();
    let statements: Vec<Vec<u8>> = c["statements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| pool(&f, k))
        .collect();
    let rows: BTreeMap<Digest32, Vec<u8>> = c["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (hex32(r["id"].as_str().unwrap()), pool(&f, &r["statement"])))
        .collect();
    let a = anchor(&c["anchor"]).unwrap();
    for roots in [
        baked::default_store(),
        store(f["untrusted_root_der"].as_str().unwrap()),
    ] {
        let input = GenesisInput {
            statements: &statements,
            rows: &rows,
            anchor: Some(&a),
            predecessors: &[],
            attestation_roots: &roots,
        };
        let r = read_genesis_bundles(&input);
        assert!(matches!(
            &r.bundles[0].verdict,
            GenesisVerdict::Nothing(Inconclusive::HolderCustody {
                fault: CustodyFault::ChainInvalid,
                ..
            })
        ));
    }
}

fn key(n: u8) -> CompositeSigningKey {
    CompositeSigningKey::from_seeds(&[n; 32], &[n.wrapping_add(100); 32])
}

#[test]
fn recovery_commitment_known_answers() {
    let f = file();
    for c in f["recovery_commitments"].as_array().unwrap() {
        let keys: Vec<CompositePublicKey> = c["key_seeds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| key(n.as_u64().unwrap() as u8).public_key().clone())
            .collect();
        assert_eq!(
            hex::encode(recovery_commitment_input(&keys)),
            c["input_hex"].as_str().unwrap()
        );
        assert_eq!(
            h(&recovery_commitment(&keys)),
            c["commitment"].as_str().unwrap()
        );
    }
    // CC's sample: a commitment over no key is refused.
    assert_eq!(checked_recovery_commitment(&[]), None);
}

/// One statement over raw payload bytes (CC's samples are payloads only).
fn voice_over(k: &CompositeSigningKey, payload: &[u8], iat: u64) -> Vec<u8> {
    let iss = ciris_verify_core::edition2::identity_ref(&thumbprint(k.public_key()));
    // The statement's subject is its lineage (CC rc22): the payload's family_key_id.
    let sub = cde::decode(payload).ok().and_then(|p| {
        p.get_text("family_key_id")
            .and_then(Value::as_text)
            .map(str::to_owned)
    });
    let mut claims = vec![
        (Value::int(1), Value::Text(iss)),
        (Value::int(6), Value::Uint(iat)),
        (Value::int(-70003), Value::Uint(2)),
    ];
    if let Some(s) = sub {
        claims.insert(1, (Value::int(2), Value::Text(s)));
    }
    let protected = cde::encode(&Value::Map(vec![
        (Value::int(1), Value::int(COSE_ALG)),
        (
            Value::int(4),
            Value::Bytes(thumbprint(k.public_key()).to_vec()),
        ),
        (Value::int(15), Value::Map(claims)),
        (Value::int(16), Value::Text(GENESIS_BUNDLE_TYP.into())),
    ]));
    let sig = k.sign(&sig_structure(&protected, payload)).unwrap();
    cde::encode(&Value::Tag(
        18,
        Box::new(Value::Array(vec![
            Value::Bytes(protected),
            Value::Map(vec![]),
            Value::Bytes(payload.to_vec()),
            Value::Bytes(sig),
        ])),
    ))
}

#[test]
fn cc_samples() {
    let f = file();
    let cc = &f["cc"];
    let roots = baked::default_store();
    let rows = BTreeMap::new();
    let k = key(1);
    // The genesis bundle payload samples. Each broken one is Invalid for its own fault; the valid one
    // (whose `scope` is in CDE set order at 64c5918) is not Invalid: with no anchor it concludes
    // nothing, not anchored.
    for s in cc["payload_samples"].as_array().unwrap() {
        let p = hex::decode(s["payload_hex"].as_str().unwrap()).unwrap();
        let at = cde::decode(&p)
            .unwrap()
            .get_text("asserted_at")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let st = vec![voice_over(&k, &p, at / 1000)];
        let r = read_genesis_bundles(&GenesisInput {
            statements: &st,
            rows: &rows,
            anchor: None,
            predecessors: &[],
            attestation_roots: &roots,
        });
        assert!(r.refused.is_empty(), "{}", s["name"]);
        let v = &r.bundles[0].verdict;
        if s["expect"] == "invalid" {
            assert!(
                matches!(v, GenesisVerdict::Invalid(_)),
                "{}: {v:?}",
                s["name"]
            );
            continue;
        }
        assert!(
            matches!(v, GenesisVerdict::Nothing(Inconclusive::NotAnchored)),
            "{}: {v:?}",
            s["name"]
        );
    }
    // The binding samples (CC 3.3.6.2): the valid one passes the seat-binding rule (naming the record
    // its refs cite), each broken one is refused. CC's samples carry the CC 3.3.6.2 members alone; a
    // seat's binding is also its own `identity:occurrence` (rc21), so each is read with the seat's
    // occurrence members added (author = identity_key_id = occurrence_key_id = the seat, `server`).
    let named: Digest32 = [4; 32];
    let seat = ciris_verify_core::edition2::identity_ref(&thumbprint(k.public_key()));
    for s in cc["binding_samples"].as_array().unwrap() {
        let p = cde::decode(&hex::decode(s["payload_hex"].as_str().unwrap()).unwrap()).unwrap();
        let Value::Map(mut m) = p else { panic!() };
        for (kk, v) in [
            ("author", Value::Text(seat.clone())),
            ("identity_key_id", Value::Text(seat.clone())),
            ("occurrence_key_id", Value::Text(seat.clone())),
            ("device_class", Value::Text("server".into())),
            ("asserted_at", Value::Uint(1_763_078_400_000)),
            // CC's samples predate `dial_hints` (CC 3.3.6.1, rc22): a seat's binding carries one.
            (
                "dial_hints",
                Value::Array(vec![Value::Array(vec![
                    Value::Uint(1),
                    Value::Bytes(b"\x10\x92seat.example.net".to_vec()),
                ])]),
            ),
        ] {
            m.push((Value::Text(kk.into()), v));
        }
        let p = Value::Map(m);
        let got = check_seat_binding(&p, k.public_key(), &named);
        match s["expect"].as_str().unwrap() {
            "ok" => assert!(got.is_ok(), "{}: {got:?}", s["name"]),
            _ => assert!(got.is_err(), "{}", s["name"]),
        }
    }
    // CC's identity:occurrence payload samples (`family_payload_samples`, rc21): the valid one passes
    // the family's payload rule, each broken one is refused as malformed. A binding off this rule is
    // `row_invalid` alone (`check_seat_binding`) and inside a bundle.
    //
    // One answer moves under rc25 (59a7f514; CC 3.3.7, CC 2.6.1.4): a device's class is read at
    // `self` alone, so `device_class` is required only on a row that states `cohort_scope` `self`
    // and carries no `for_key_id`. The rc21 sample states no `cohort_scope`, so the payload rule now
    // admits it; the same payload placed at `self` is refused as before. The file stays as vendored.
    const NO_CLASS: &str = "an occurrence with no device_class";
    let occ = cc["occurrence_samples"].as_array().unwrap();
    assert_eq!(occ.len(), 9, "CC's identity:occurrence samples");
    let mut moved = 0;
    for s in occ {
        let p = cde::decode(&hex::decode(s["payload_hex"].as_str().unwrap()).unwrap()).unwrap();
        let got = check_identity_occurrence(&p);
        if s["name"] == NO_CLASS {
            assert_eq!(s["expect"], "refused");
            assert!(p.get_text("cohort_scope").is_none() && p.get_text("device_class").is_none());
            assert!(got.is_ok(), "{NO_CLASS}: {got:?}");
            let Value::Map(mut at_self) = p else { panic!() };
            at_self.push((
                Value::Text("cohort_scope".into()),
                Value::Text("self".into()),
            ));
            assert_eq!(
                check_identity_occurrence(&Value::Map(at_self)),
                Err(Invalid::Malformed {
                    member: "device_class"
                })
            );
            moved += 1;
            continue;
        }
        match s["expect"].as_str().unwrap() {
            "ok" => assert!(got.is_ok(), "{}: {got:?}", s["name"]),
            _ => assert!(
                matches!(got, Err(Invalid::Malformed { .. })),
                "{}: {got:?}",
                s["name"]
            ),
        }
    }
    assert_eq!(moved, 1);
    // The key-record samples (CC 4.2.2.1). CC's key is 1984 zero bytes; where verify cannot decode it,
    // a real key stands in so the evidence member is what is judged.
    for s in cc["key_record_samples"].as_array().unwrap() {
        let p = cde::decode(&hex::decode(s["payload_hex"].as_str().unwrap()).unwrap()).unwrap();
        let Value::Map(mut m) = p else { panic!() };
        for (kk, v) in &mut m {
            if kk.as_text() == Some("key") {
                *v = ciris_verify_core::edition2::cose_key(k.public_key());
            }
        }
        let got = check_key_record(&Value::Map(m));
        match s["expect"].as_str().unwrap() {
            "ok" => assert!(got.is_ok(), "{}: {got:?}", s["name"]),
            _ => {
                let e = got.expect_err(s["name"].as_str().unwrap());
                assert!(
                    [
                        "key_record_bad_pq_custody",
                        "key_record_bad_attestation_evidence"
                    ]
                    .contains(&e.token()),
                    "{}: {e:?}",
                    s["name"]
                );
            },
        }
    }
    // The recovery input samples: the valid one is our input over its key; the broken one has no key.
    for s in cc["recovery_samples"].as_array().unwrap() {
        let b = hex::decode(s["input_hex"].as_str().unwrap()).unwrap();
        let v = cde::decode(&b).unwrap();
        let keys = v.as_array().unwrap()[1].as_array().unwrap();
        match s["expect"].as_str().unwrap() {
            "ok" => {
                let pk = keys[0].get_int(-1).and_then(Value::as_bytes).unwrap();
                match CompositePublicKey::from_bytes(pk) {
                    Ok(pk) => assert_eq!(recovery_commitment_input(&[pk]), b),
                    // A zero placeholder key: the layout alone is compared.
                    Err(_) => {
                        assert_eq!(v.as_array().unwrap()[0].as_text(), Some("CEG-recovery/2"))
                    },
                }
            },
            _ => assert!(keys.is_empty() && checked_recovery_commitment(&[]).is_none()),
        }
    }
    // CC's broken row statements: each Invalid for its own fault, never Waiting (their family,
    // custody:ack, is not registered, which is checked after every structural rule).
    for s in cc["statement_samples"].as_array().unwrap() {
        let b = hex::decode(s["statement_hex"].as_str().unwrap()).unwrap();
        let none: BTreeMap<Digest32, CompositePublicKey> = BTreeMap::new();
        let v = verify_row_statement(&b, &none);
        assert!(
            matches!(&v, Verdict::Invalid(i) if *i != Invalid::UnregisteredFamily),
            "{}: {v:?}",
            s["name"]
        );
    }
    // The reference reader over every case it models (first bundles, and later ones over its own
    // placement of the predecessor). At v1.0-rc21-wire e6fd7c6 it models the seated key, the retired keys and
    // the Invalid-first order, so every case agrees.
    let reader = cc["reader"].as_array().unwrap();
    assert!(reader.len() >= 70, "the cases CC's reader models");
    let disagree: BTreeSet<&str> = reader
        .iter()
        .filter(|r| r["agree"] == false)
        .map(|r| r["case"].as_str().unwrap())
        .collect();
    assert!(
        disagree.is_empty(),
        "CC's reference reader disagrees on {disagree:?}"
    );
    // Each of the reference reader's breaks, valid samples and chain checks has its case here, and each
    // break's answer is that case's.
    let by_id: BTreeMap<&str, &J> = f["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (c["id"].as_str().unwrap(), c))
        .collect();
    let answer = |c: &J| -> (String, Option<String>) {
        let e = &c["expect"][0];
        match e["verdict"].as_str().unwrap() {
            "valid" => ("Valid".into(), None),
            "waiting" => ("Waiting".into(), None),
            "invalid" => ("Invalid".into(), e["detail"].as_str().map(str::to_owned)),
            _ => {
                let t = e["token"].as_str().unwrap();
                let d = e["detail"]
                    .as_str()
                    .filter(|d| d.starts_with("recovery_commitment_"));
                (
                    "nothing".into(),
                    Some(d.map_or_else(|| t.to_owned(), |d| format!("{t}:{d}"))),
                )
            },
        }
    };
    for b in cc["reader_breaks"].as_array().unwrap() {
        let c = by_id[b["case"].as_str().unwrap()];
        let (v, d) = answer(c);
        let want = b["expect"].as_array().unwrap();
        assert_eq!(v, want[0].as_str().unwrap(), "{}", b["name"]);
        if v != "Waiting" {
            assert_eq!(d.as_deref(), want[1].as_str(), "{}", b["name"]);
        }
    }
    for b in cc["reader_valid"].as_array().unwrap() {
        assert_eq!(
            answer(by_id[b["case"].as_str().unwrap()]).0,
            "Valid",
            "{}",
            b["name"]
        );
    }
    for b in cc["reader_chain_checks"].as_array().unwrap() {
        assert!(
            by_id.contains_key(b["case"].as_str().unwrap()),
            "{}",
            b["name"]
        );
    }
}
