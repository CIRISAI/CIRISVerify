//! Replays `tests/vectors/edition2/build_standing/build_standing_v4.json` and
//! its pool files (`gen_build_standing_v4.py`, independent of verify): whether
//! a build pipeline's manifest row stands (FSD-008 Phase 1b). v4 carries every
//! v3 case with every row stating its placement (CC 2.1, CC 2.6.1.11,
//! CIRISConstitution v1.0-rc23-pre12): key records (CC 3.1), the build row,
//! its composers, the grant, its withdrawals and the answers at `federation`;
//! and adds the `placement_*` cases (no `cohort_scope`, a community placement
//! with no `community_id`, an acceptance at `self`: `acceptance_other_scope`).
//! The case files of v1, v2 and v3 stay byte-identical and are no longer
//! replayed (under pre12 their unplaced key records, build rows and
//! withdrawals no longer read); their pool files are read here beside v4's.
//!
//! It also replays `file_manifest_standing_v1.json`
//! (`gen_file_manifest_standing_v1.py`, CC 3.1.2.1 "The file-tree manifest"
//! at CIRISConstitution rc24): the file-tree manifest row's standing through
//! `evaluate_file_manifest_standing`, the rc24 pipeline scopes through
//! both walks, the pipeline's approval (`agent_files:build:{target}`)
//! through `evaluate_approval_standing` (each case names its `evaluator`),
//! and cited rows folded by `fold_cited` (a case's `fold`).
//!
//! And `grant_withdrawal_head_v1.json` (`gen_grant_withdrawal_head_v1.py`):
//! which bundle a grant's withdrawal may act from.
#![cfg(feature = "pqc")]

use std::collections::BTreeMap;

use ciris_crypto::composite::CompositeSigningKey;
use ciris_verify_core::edition2::accord_halt::RosterHolder;
use ciris_verify_core::edition2::build_standing::{
    evaluate_approval_standing, evaluate_build_standing, evaluate_file_manifest_standing,
    evaluate_standing, fold_cited, read_owner_binding, scope_satisfies, BuildStanding,
    BundleLookup, BundleRoster, BundleView, Descent, GranteeOwner, ManifestKind, Reading,
    StandingInput, StandingRefusal, StandingWait,
};
use ciris_verify_core::edition2::keys::KeyRecordDirectory;
use ciris_verify_core::edition2::{identity_ref, thumbprint, Digest32};
use serde_json::Value as J;

/// v4 (`gen_build_standing_v4.py`).
const CASES: &str = include_str!("vectors/edition2/build_standing/build_standing_v4.json");
const POOL_0: &str = include_str!("vectors/edition2/build_standing/build_standing_pool_v1_0.json");
const POOL_1: &str = include_str!("vectors/edition2/build_standing/build_standing_pool_v1_1.json");
const POOL_2: &str = include_str!("vectors/edition2/build_standing/build_standing_pool_v2_0.json");
const POOL_3: &str = include_str!("vectors/edition2/build_standing/build_standing_pool_v3_0.json");
const POOL_4: &str = include_str!("vectors/edition2/build_standing/build_standing_pool_v3_1.json");
const POOL_5: &str = include_str!("vectors/edition2/build_standing/build_standing_pool_v4_0.json");
/// The file-tree manifest's cases (`gen_file_manifest_standing_v1.py`).
const FM_CASES: &str =
    include_str!("vectors/edition2/build_standing/file_manifest_standing_v1.json");
const POOL_FM: &str =
    include_str!("vectors/edition2/build_standing/build_standing_pool_fm1_0.json");
/// The bundle a grant's withdrawal acts from (`gen_grant_withdrawal_head_v1.py`).
const GW_CASES: &str =
    include_str!("vectors/edition2/build_standing/grant_withdrawal_head_v1.json");
const POOL_GW: &str =
    include_str!("vectors/edition2/build_standing/build_standing_pool_gw1_0.json");
/// The installer's scope token beside the others (`gen_installer_v1.py`).
const SCOPE_CASES: &str = include_str!("vectors/edition2/installer/pipeline_scopes_v1.json");
const POOL_INSTALLER: &str = include_str!("vectors/edition2/installer/installer_pool_v1.json");
/// SHA-256 of each file, pinned so a regeneration is a visible change.
/// `installer_pool_v1.json` is pinned in `edition2_installer_vectors.rs`.
const PINS: [(&str, &str); 12] = [
    (
        GW_CASES,
        "af00010c7355a85780de1e91f77a334245659f60203e2d967aaf7fda47e5656e",
    ),
    (
        POOL_GW,
        "b2b1411697fe081e11169a5ce6db55b296ecd892ae725c0c3af5aad028134081",
    ),
    (
        SCOPE_CASES,
        "7f437f477fbf52ab360b70a0b17c3278254eb01c490157b0c4b3a21715264209",
    ),
    (
        CASES,
        "a7a91b58e0fbb3ec04d1f0e0df8c36f1254177fd2c42179354191dd76bd2603a",
    ),
    (
        POOL_0,
        "adff6c1cce2eb479b83f212bc3e9bf9593e1763c9d3ee664c77efe05d2430f37",
    ),
    (
        POOL_1,
        "c5abfc8ca9376cd8ceabccdd5aa3ec22defa0a702d2f65695611343c1c01f42c",
    ),
    (
        POOL_2,
        "3c20d98433361ba6063cd1ea887db53b06e079e5b52afd974693a0e0db402ff5",
    ),
    (
        POOL_3,
        "f92f4a65a37c6a499902b1da2815e0cc06e9e6683035538ceff850a4d54033ab",
    ),
    (
        POOL_4,
        "5eeec9a50ccadc7bad53dd1c9b5287a54946c2f4ef7816f84839760e4ab3f68d",
    ),
    (
        POOL_5,
        "de809d271d3c60b86c14819effb67e88a5cc357b7283a2702f987cb20f687991",
    ),
    (
        FM_CASES,
        "69b24569ac3005ca7d7fcfa2d9123fa136b9611c9d2c31263dde6097ae2e25b1",
    ),
    (
        POOL_FM,
        "0921631d2a5eba7c77d4a5f378ea516151bdf7f74f75c653224d2b59ccdcce0e",
    ),
];

fn key(n: u8) -> CompositeSigningKey {
    CompositeSigningKey::from_seeds(&[n; 32], &[n.wrapping_add(100); 32])
}

fn pool() -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for p in [
        POOL_0,
        POOL_1,
        POOL_2,
        POOL_3,
        POOL_4,
        POOL_5,
        POOL_FM,
        POOL_GW,
        POOL_INSTALLER,
    ] {
        let j: J = serde_json::from_str(p).unwrap();
        for (k, v) in j["statements"].as_object().unwrap() {
            out.insert(k.clone(), hex::decode(v.as_str().unwrap()).unwrap());
        }
    }
    out
}

fn digest(s: &str) -> Digest32 {
    hex::decode(s).unwrap().try_into().unwrap()
}

/// The vectors' bundles: view, holder seeds and `prev`, by id.
#[derive(Default)]
struct Lineage(BTreeMap<Digest32, (String, Vec<u8>, Option<Digest32>)>);

impl Lineage {
    fn held(&self, id: &Digest32) -> Option<&(String, Vec<u8>, Option<Digest32>)> {
        self.0.get(id).filter(|(v, ..)| v != "not_held")
    }
}

impl BundleLookup for Lineage {
    fn view(&self, head: &Digest32) -> BundleView {
        match self.held(head) {
            Some((v, seeds, _)) if v == "holders" => BundleView::Holders(BundleRoster::new(
                *head,
                seeds
                    .iter()
                    .map(|n| {
                        let k = key(*n);
                        RosterHolder {
                            identity_ref: identity_ref(&thumbprint(k.public_key())),
                            key: k.public_key().clone(),
                        }
                    })
                    .collect(),
            )),
            Some((v, ..)) if v == "void_fork" => BundleView::VoidFork,
            _ => BundleView::NotHeld,
        }
    }

    fn descends(&self, head: &Digest32, from: &Digest32) -> Descent {
        let mut cur = *head;
        loop {
            if cur == *from {
                return Descent::SameOrLater;
            }
            match self.held(&cur) {
                None => return Descent::NotHeld,
                Some((.., None)) => return Descent::Not,
                Some((.., Some(prev))) => cur = *prev,
            }
        }
    }
}

#[test]
fn files_are_pinned() {
    use sha2::Digest as _;
    for (i, (file, pin)) in PINS.iter().enumerate() {
        assert_eq!(
            hex::encode(sha2::Sha256::digest(file.as_bytes())),
            *pin,
            "file {i}"
        );
    }
}

#[test]
fn scope_match() {
    let f: J = serde_json::from_str(CASES).unwrap();
    let rows = f["scope_match"].as_array().unwrap();
    assert_eq!(rows.len(), 11);
    for r in rows {
        let held = r["held"].as_str().unwrap();
        assert_eq!(
            scope_satisfies(held, r["family"].as_str().unwrap()),
            r["satisfies"].as_bool().unwrap(),
            "{held}"
        );
    }
}

#[test]
fn build_standing_cases() {
    let off = replay(CASES, 130);
    assert!(off.is_empty(), "v4 answers off the file: {off:#?}");
}

#[test]
fn file_manifest_standing_cases() {
    // One answer moved since the file was written (27.2.0): an approval that
    // cites no row is `edition2_payload_invalid` (CC 3.1.2.1, rc24), where it
    // read as a malformed member.
    assert_eq!(
        replay(FM_CASES, 72),
        [
            "approval_no_cites: refused:build_row_malformed:refs.also.cites -> \
          refused:build_row_statement_invalid:edition2_payload_invalid:refs.also.cites"
        ]
    );
}

/// A grant's withdrawal counts at a bundle the grant names or a later one of
/// its lineage, and at no other (CC 4.2.1 (3)).
#[test]
fn a_withdrawal_acts_from_the_grants_bundle_or_a_later_one() {
    let off = replay(GW_CASES, 13);
    assert!(off.is_empty(), "answers off the file: {off:#?}");
}

/// A pipeline's grant may carry the installer's scope: the rows it signs under
/// the others are judged as before.
#[test]
fn the_installer_scope_beside_the_others() {
    let off = replay(SCOPE_CASES, 4);
    assert!(off.is_empty(), "answers off the file: {off:#?}");
}

/// Replays one case file of `count` cases; returns each case whose verdict
/// differs from the file's, as `id: then -> now` (every other expectation is
/// asserted). A case's `evaluator` (`build` when absent, or `file_manifest`)
/// names the walk.
fn replay(cases_json: &str, count: usize) -> Vec<String> {
    let f: J = serde_json::from_str(cases_json).unwrap();
    let pool = pool();
    let mut moved: Vec<String> = vec![];
    let st = |id: &J| -> &[u8] { pool[id.as_str().unwrap()].as_slice() };

    let mut keys = KeyRecordDirectory::new();
    for r in f["key_records"].as_array().unwrap() {
        keys.insert(st(r).to_vec()).unwrap();
    }
    let mut views = Lineage::default();
    for b in f["bundles"].as_array().unwrap() {
        let seeds = b["holder_seeds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| u8::try_from(n.as_u64().unwrap()).unwrap())
            .collect();
        views.0.insert(
            digest(b["id"].as_str().unwrap()),
            (
                b["view"].as_str().unwrap().to_owned(),
                seeds,
                b["prev"].as_str().map(digest),
            ),
        );
    }
    let bundles = views;

    let signers: BTreeMap<Digest32, ciris_crypto::composite::CompositePublicKey> = f
        ["binding_signer_seeds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| {
            let k = key(u8::try_from(n.as_u64().unwrap()).unwrap());
            (thumbprint(k.public_key()), k.public_key().clone())
        })
        .collect();
    let cases = f["cases"].as_array().unwrap();
    assert_eq!(cases.len(), count);
    let mut standings: BTreeMap<&str, BuildStanding> = BTreeMap::new();
    for c in cases {
        let id = c["id"].as_str().unwrap();
        let list = |k: &str| -> Vec<&[u8]> { c[k].as_array().unwrap().iter().map(st).collect() };
        let grant = list("grant");
        let gw = list("grant_withdrawals");
        let answers = list("answers");
        let aw = list("answer_withdrawals");
        let composers: Option<Vec<&[u8]>> = c["composers"]
            .as_array()
            .map(|a| a.iter().map(st).collect());
        // Each binding is a real owner-binding row, read through the
        // statement reader; the walk takes what it reads.
        let read = |id: &J| match read_owner_binding(st(id), &signers) {
            Reading::Valid(b) => b,
            other => panic!("{id}: binding {}", other.token()),
        };
        // The caller's fold: the live rows name one owner, or the key has
        // none.
        let b = &c["owner_binding"];
        let live: Vec<_> = b["live"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| {
                let ob = read(&l["statement"]);
                assert_eq!(read(&l["cosign"]), ob, "{id}: the cosign is the same row");
                ob
            })
            .collect();
        let others: Vec<Digest32> = b["other_bindings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| read(x).row_ids[0])
            .collect();
        let owner = GranteeOwner::of_live(&live, &others);
        // `null`: the blob is not held (an approval's walk only).
        let held_blob: Option<Vec<u8>> = c["blob_hex"].as_str().map(|h| hex::decode(h).unwrap());
        let blob = held_blob.clone().unwrap_or_default();
        let input = StandingInput {
            build_row: st(&c["build_row"]),
            blob: &blob,
            keys: &keys,
            grant: &grant,
            grant_withdrawals: &gw,
            answers: &answers,
            answer_withdrawals: &aw,
            owner: &owner,
            composers: composers.as_deref(),
            bundles: &bundles,
        };
        let evaluator = c["evaluator"].as_str().unwrap_or("build");
        // Both the tree row and the approval decode a tree blob.
        let file_tree = evaluator != "build";
        let got = match (evaluator, held_blob.is_some()) {
            // No blob: a build or tree row judged on the row alone.
            ("build", false) => evaluate_standing(ManifestKind::Build, &input, None),
            ("file_manifest", false) => evaluate_standing(ManifestKind::FileTree, &input, None),
            ("build", true) => evaluate_build_standing(&input),
            ("file_manifest", true) => evaluate_file_manifest_standing(&input),
            ("approval", _) => evaluate_approval_standing(&input, held_blob.as_deref()),
            (other, _) => panic!("{id}: evaluator {other}"),
        };
        standings.insert(id, got.clone());
        let e = &c["expect"];
        if got.token() != e["verdict"].as_str().unwrap() {
            moved.push(format!(
                "{id}: {} -> {}",
                e["verdict"].as_str().unwrap(),
                got.token()
            ));
            continue;
        }
        assert_eq!(got.stands, e["verdict"] == "stands", "{id}");
        if let Some(w) = e["withdrawal_state"].as_str() {
            assert_eq!(got.withdrawal_state.as_str(), w, "{id}");
        }
        if let Some(n) = e["grant_voices"].as_u64() {
            assert_eq!(got.grant_voices, Some(usize::try_from(n).unwrap()), "{id}");
        }
        if let Some(s) = e["grant_scope"].as_str() {
            assert_eq!(got.grant_scope.as_deref(), Some(s), "{id}");
        }
        if let Some(r) = e["grant_root"].as_str() {
            assert_eq!(got.grant_root, Some(digest(r)), "{id}");
        }
        if let Some(q) = e["blob_checked"].as_bool() {
            assert_eq!(got.blob_checked, q, "{id}: blob_checked");
        }
        if let Some(q) = e["equivocation"].as_bool() {
            assert_eq!(got.equivocation, Some(q), "{id}");
        }
        if let Some(d) = e["detail"].as_str() {
            assert_eq!(
                got.refusal.as_ref().and_then(|r| r.detail()),
                Some(d),
                "{id}"
            );
        }
        if got.stands {
            assert_eq!(
                got.manifest_pipeline.as_deref(),
                f["pipeline"].as_str(),
                "{id}"
            );
            if !got.blob_checked {
                assert!(
                    got.manifest.is_none() && got.file_manifest.is_none(),
                    "{id}"
                );
            } else if file_tree {
                assert!(got.manifest.is_none(), "{id}");
                let fm = got.file_manifest.as_ref().expect(id);
                assert_eq!(
                    fm.files.len() as u64,
                    f["tree_blob_files"].as_u64().unwrap(),
                    "{id}"
                );
            } else {
                assert!(got.manifest.is_some(), "{id}");
                assert!(got.file_manifest.is_none(), "{id}");
            }
            assert_eq!(got.owner, owner.binding().map(|b| b.owner.clone()), "{id}");
        }
    }
    // Builds that compose (CC 3.1.2.1): a case with `fold` cites the rows of
    // the cases it names, and rows no case holds. The caller's gathering: a
    // cited row id is held where one of the named cases read that row.
    for c in cases.iter().filter(|c| !c["fold"].is_null()) {
        let id = c["id"].as_str().unwrap();
        let fold = &c["fold"];
        let named: Vec<&BuildStanding> = fold["cites_cases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| &standings[n.as_str().unwrap()])
            .collect();
        let own = standings[id].clone();
        assert_eq!(
            own.cites.len() as u64,
            fold["cites"].as_u64().unwrap(),
            "{id}: the row's cites"
        );
        let got = fold_cited(own, |row| {
            named
                .iter()
                .copied()
                .find(|s| s.manifest_row_id.as_ref() == Some(row))
        });
        let want = fold["verdict"].as_str().unwrap();
        if got.token() != want {
            moved.push(format!("{id} (fold): {want} -> {}", got.token()));
            continue;
        }
        if let Some(r) = fold["cited_row"].as_str() {
            let named_row = match &got.refusal {
                Some(StandingRefusal::CitedRow { row, .. }) => Some(*row),
                _ => got.waiting.iter().find_map(|w| match w {
                    StandingWait::Cited(row) => Some(*row),
                    _ => None,
                }),
            };
            assert_eq!(named_row, Some(digest(r)), "{id}: the cited row named");
        }
        assert_eq!(got.cited_verdicts.len(), got.cites.len(), "{id}");
    }
    moved
}
