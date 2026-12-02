//! Replays `tests/vectors/edition2/room/mls_welcome_v1.json`
//! (`gen_mls_welcome_v1.py`, independent: X-Wing and RFC 9180 written out in
//! Python): the MLS Welcome seal of CIRISConstitution v1.0-rc23-pre12, CC
//! 5.4.4 (`info` `["CEG-mls-welcome/2", group_id, joiner]`, `aad` the cited
//! Commit's 32 row-id bytes, `message` `[enc, ct]`).
#![cfg(feature = "std")]

use ciris_crypto::xwing::XWingSecretKey;
use ciris_verify_core::edition2::room::{
    mls_welcome_info, open_mls_welcome, seal_mls_welcome_with_rng, MLS_WELCOME_UNOPENED,
};
use serde_json::Value as J;

const FILE: &str = include_str!("vectors/edition2/room/mls_welcome_v1.json");

/// An RNG that returns the bytes it was given, for known answers only.
struct Fixed(Vec<u8>);
impl rand_core::RngCore for Fixed {
    fn next_u32(&mut self) -> u32 {
        unimplemented!()
    }
    fn next_u64(&mut self) -> u64 {
        unimplemented!()
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let rest = self.0.split_off(dest.len());
        dest.copy_from_slice(&self.0);
        self.0 = rest;
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl rand_core::CryptoRng for Fixed {}

fn h(j: &J) -> Vec<u8> {
    hex::decode(j.as_str().unwrap()).unwrap()
}
fn a32(j: &J) -> [u8; 32] {
    h(j).try_into().unwrap()
}

#[test]
fn every_case_seals_byte_for_byte_and_opens() {
    let doc: J = serde_json::from_str(FILE).unwrap();
    let cases = doc["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for c in cases {
        let id = c["id"].as_str().unwrap();
        let sk = XWingSecretKey::from_seed(a32(&c["joiner_seed_hex"]));
        assert_eq!(
            sk.public_key().as_bytes().to_vec(),
            h(&c["joiner_pk_hex"]),
            "{id}"
        );
        let (group, joiner, commit) = (
            a32(&c["group_id_hex"]),
            c["joiner"].as_str().unwrap(),
            a32(&c["commit_row_id_hex"]),
        );
        assert_eq!(mls_welcome_info(&group, joiner), h(&c["info_hex"]), "{id}");
        let msg = seal_mls_welcome_with_rng(
            &h(&c["joiner_pk_hex"]),
            &group,
            joiner,
            &commit,
            &h(&c["welcome_hex"]),
            &mut Fixed(h(&c["eseed_hex"])),
        )
        .unwrap();
        assert_eq!(msg, h(&c["message_hex"]), "{id}");
        assert_eq!(
            open_mls_welcome(&sk, &group, joiner, &commit, &msg)
                .unwrap()
                .to_vec(),
            h(&c["welcome_hex"]),
            "{id}"
        );
    }
}

#[test]
fn every_refusal_is_unopened() {
    let doc: J = serde_json::from_str(FILE).unwrap();
    let cases = doc["cases"].as_array().unwrap();
    let refusals = doc["refusals"].as_array().unwrap();
    assert_eq!(refusals.len(), 7);
    for r in refusals {
        let id = r["id"].as_str().unwrap();
        let mut c = cases
            .iter()
            .find(|c| c["id"] == r["base"])
            .unwrap()
            .as_object()
            .unwrap()
            .clone();
        for (k, v) in r.as_object().unwrap() {
            if k != "id" && k != "base" {
                c.insert(k.clone(), v.clone());
            }
        }
        let c = J::Object(c);
        let sk = XWingSecretKey::from_seed(a32(&c["joiner_seed_hex"]));
        let e = open_mls_welcome(
            &sk,
            &a32(&c["group_id_hex"]),
            c["joiner"].as_str().unwrap(),
            &a32(&c["commit_row_id_hex"]),
            &h(&c["message_hex"]),
        )
        .unwrap_err();
        assert_eq!(e.token(), MLS_WELCOME_UNOPENED, "{id}");
    }
}
