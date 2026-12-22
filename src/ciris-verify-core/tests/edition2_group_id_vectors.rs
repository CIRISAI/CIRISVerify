//! Replays `tests/vectors/edition2/group_id_v3.json` (`gen_group_id_v3.py`: v2,
//! byte-identical and no longer replayed, with `mls` on every roster version
//! per CIRISConstitution rc23 977c8c46, and four `mls` refusals;
//! independent of verify): the derived group id and the founding rule of a
//! `group:roster` version (CC rc22, ruled 2026-11-22). The file carries
//! CIRISConstitution's own known answer. v2 places every roster row in its
//! community (CC 2.1, CIRISConstitution v1.0-rc23-pre12: `cohort_scope` with
//! its group id) and adds two placement refusals; its derivations are v1's.
//! `group_id_v1.json` stays byte-identical and is no longer replayed: its
//! rows state no placement.
#![cfg(feature = "pqc")]

use std::collections::BTreeMap;

use ciris_crypto::composite::{CompositePublicKey, CompositeSigningKey};
use ciris_verify_core::edition2::group::{
    derive_group_id, group_ref, group_ref_digest, is_group_ref,
};
use ciris_verify_core::edition2::{thumbprint, verify_row_statement, Digest32, Invalid, Verdict};
use serde_json::Value as J;

const FILE: &str = include_str!("vectors/edition2/group_id_v3.json");
/// SHA-256 of the file, pinned so a regeneration is a visible change.
const FILE_SHA256: &str = "b5bd413735ef34993dee5369df208806f6bd7bc4c3fae59e5361309bc95ef5cb";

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
}

#[test]
fn derivations() {
    let f: J = serde_json::from_str(FILE).unwrap();
    let ds = f["derivations"].as_array().unwrap();
    assert_eq!(ds.len(), 11);
    for d in ds {
        let id = d["id"].as_str().unwrap();
        let founders: Vec<&str> = d["founders"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        let nonce: [u8; 32] = hex::decode(d["nonce_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let got = derive_group_id(
            d["group_kind"].as_str().unwrap(),
            &founders,
            d["founded_at"].as_u64().unwrap(),
            &nonce,
        );
        assert_eq!(got, d["group"].as_str().unwrap(), "{id}");
        assert!(is_group_ref(&got), "{id}");
        // The id is the group-ref of SHA-256 over the stated preimage.
        use sha2::Digest as _;
        let digest: [u8; 32] =
            sha2::Sha256::digest(hex::decode(d["input_hex"].as_str().unwrap()).unwrap()).into();
        assert_eq!(group_ref(&digest), got, "{id}");
        // A family or community code's kid is that digest, not SHA-256 over
        // the id's text (CC 2.6.8, rc24 c31dc103).
        assert_eq!(group_ref_digest(&got), Some(digest), "{id}");
        assert_eq!(group_ref_digest(&got[1..]), None, "{id}");
    }
    // CIRISConstitution's known answer, by value.
    let cc = ds.iter().find(|d| d["id"] == "cc_known_answer").unwrap();
    assert_eq!(
        cc["group"],
        "group-8ezU3QIqqrhTRYMAeKoBxdDL3mmvmAnKC1_wsrnJ3hI"
    );
}

#[test]
fn group_ref_form() {
    assert!(is_group_ref(
        "group-8ezU3QIqqrhTRYMAeKoBxdDL3mmvmAnKC1_wsrnJ3hI"
    ));
    for bad in [
        "group-8ezU3QIqqrhTRYMAeKoBxdDL3mmvmAnKC1_wsrnJ3hJ", // stray bits in the last character
        "group-8ezU3QIqqrhTRYMAeKoBxdDL3mmvmAnKC1_wsrnJ3h",  // 42 characters
        "group-8ezU3QIqqrhTRYMAeKoBxdDL3mmvmAnKC1_wsrnJ3hI=", // padded
        "Group-8ezU3QIqqrhTRYMAeKoBxdDL3mmvmAnKC1_wsrnJ3hI",
        "urn:ietf:params:oauth:ckt:sha-256:8ezU3QIqqrhTRYMAeKoBxdDL3mmvmAnKC1_wsrnJ3hI",
        "humanity-accord",
        "group-8ezU3QIqqrhTRYMAeKoBxdDL3mmvmAnKC1+wsrnJ3hI", // not the URL alphabet
    ] {
        assert!(!is_group_ref(bad), "{bad}");
    }
}

#[test]
fn founding_cases() {
    let f: J = serde_json::from_str(FILE).unwrap();
    let cases = f["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 28);
    for c in cases {
        let id = c["id"].as_str().unwrap();
        let bytes = hex::decode(c["statement_hex"].as_str().unwrap()).unwrap();
        let got = match verify_row_statement(&bytes, &held(c)) {
            Verdict::Valid(_) => "valid".to_owned(),
            Verdict::Invalid(Invalid::Malformed { member }) => {
                format!("invalid:malformed:{member}")
            },
            Verdict::Invalid(Invalid::PayloadInvalid { member }) => {
                format!("invalid:edition2_payload_invalid:{member}")
            },
            Verdict::Invalid(i) => match i.token() {
                Some(t) => format!("invalid:{t}"),
                None => format!("invalid:{i:?}"),
            },
            Verdict::Waiting { .. } => "waiting".to_owned(),
        };
        assert_eq!(got, c["expect"].as_str().unwrap(), "{id}");
    }
}
