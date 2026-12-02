//! Replays `tests/vectors/edition2/room/mls_xwing_derive_keypair_v1.json`
//! (`gen_mls_xwing_derive_keypair_v1.py`, independent: ML-KEM from kyber_py,
//! checked against draft-connolly-cfrg-xwing-kem revision 11's appendix C and
//! RFC 9420's crypto-basics): X-Wing's HPKE `DeriveKeyPair` inside MLS
//! ciphersuite 0x004D (CC 5.1, CC 5.4.4). Here verify's X-Wing key generation
//! answers each seed's public key, and RFC 9420's `DeriveSecret` the node and
//! path secrets; the `SHAKE256(ikm, 32)` step is the generator's alone.
#![cfg(feature = "std")]

use ciris_crypto::xwing::XWingSecretKey;
use hkdf::Hkdf;
use serde_json::Value as J;
use sha2::Sha256;

const FILE: &str = include_str!("vectors/edition2/room/mls_xwing_derive_keypair_v1.json");

fn h(j: &J) -> Vec<u8> {
    hex::decode(j.as_str().unwrap()).unwrap()
}
fn pk_of(seed: &J) -> Vec<u8> {
    let s: [u8; 32] = h(seed).try_into().unwrap();
    XWingSecretKey::from_seed(s)
        .public_key()
        .as_bytes()
        .to_vec()
}
/// RFC 9420 `DeriveSecret(secret, label)` = `ExpandWithLabel(secret, label, "", 32)`.
fn derive_secret(secret: &[u8], label: &str) -> Vec<u8> {
    let full = [b"MLS 1.0 ".as_slice(), label.as_bytes()].concat();
    let mut info = 32u16.to_be_bytes().to_vec();
    info.push(u8::try_from(full.len()).unwrap()); // one-byte varint: under 64
    info.extend_from_slice(&full);
    info.push(0); // empty context
    let mut out = vec![0u8; 32];
    Hkdf::<Sha256>::from_prk(secret)
        .unwrap()
        .expand(&info, &mut out)
        .unwrap();
    out
}

#[test]
fn derive_key_pair_public_keys() {
    let v: J = serde_json::from_str(FILE).unwrap();
    let cases = v["derive_key_pair"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    for c in cases {
        assert_eq!(pk_of(&c["seed_hex"]), h(&c["pk_hex"]), "{}", c["id"]);
    }
    let s = &v["seed_is_not_ikm"];
    assert_eq!(pk_of(&s["seed_hex"]), h(&s["pk_of_seed_hex"]));
    assert_ne!(h(&s["pk_of_seed_hex"]), h(&s["pk_of_derive_hex"]));
}

#[test]
fn mls_node_keys() {
    let v: J = serde_json::from_str(FILE).unwrap();
    let mut n = 0;
    for c in v["mls_node_keys"].as_array().unwrap() {
        let path = c["path"].as_array().unwrap();
        for (i, l) in path.iter().enumerate() {
            let ps = h(&l["path_secret_hex"]);
            assert_eq!(
                derive_secret(&ps, "node"),
                h(&l["node_secret_hex"]),
                "{} {i}",
                c["id"]
            );
            assert_eq!(pk_of(&l["seed_hex"]), h(&l["pk_hex"]), "{} {i}", c["id"]);
            if let Some(next) = path.get(i + 1) {
                assert_eq!(derive_secret(&ps, "path"), h(&next["path_secret_hex"]));
            }
            n += 1;
        }
    }
    assert_eq!(n, 7);
}
