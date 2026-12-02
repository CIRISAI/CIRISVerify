//! Replays `tests/vectors/edition2/room/chat_body_v1.json`
//! (`gen_chat_body_v1.py`, independent; its first case is CIRISEdge
//! v47.0.0's known answer): the chat body seal of a private room
//! (CIRISConstitution v1.0-rc23-pre12, CC 3.1.3.2).
#![cfg(feature = "std")]

use ciris_verify_core::edition2::room::{
    chat_body_aad, chat_content_key, chat_key_info, open_chat_body, seal_chat_body,
    seal_chat_body_with_nonce, RoomError,
};
use serde_json::Value as J;

const FILE: &str = include_str!("vectors/edition2/room/chat_body_v1.json");

fn hx(j: &J) -> Vec<u8> {
    hex::decode(j.as_str().unwrap()).unwrap()
}
fn arr<const N: usize>(j: &J) -> [u8; N] {
    hx(j).try_into().unwrap()
}

#[test]
fn every_case_seals_and_opens_byte_for_byte() {
    let doc: J = serde_json::from_str(FILE).unwrap();
    let cases = doc["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    for c in cases {
        let id = c["id"].as_str().unwrap();
        let (room, author, minter, family) = (
            c["room"].as_str().unwrap(),
            c["author"].as_str().unwrap(),
            c["minter"].as_str().unwrap(),
            c["family"].as_str().unwrap(),
        );
        let epoch = c["epoch"].as_u64().unwrap();
        let rk: [u8; 32] = arr(&c["room_key_hex"]);
        let kid: [u8; 32] = arr(&c["kid_hex"]);
        let nonce: [u8; 12] = arr(&c["nonce_hex"]);
        let pt = hx(&c["plaintext_hex"]);
        assert_eq!(
            chat_key_info(room, author, &kid),
            hx(&c["key_info_hex"]),
            "{id}"
        );
        assert_eq!(
            chat_content_key(&rk, room, author, &kid).unwrap().to_vec(),
            hx(&c["content_key_hex"]),
            "{id}"
        );
        let aad = chat_body_aad(room, author, minter, epoch, family);
        assert_eq!(aad, hx(&c["aad_hex"]), "{id}");
        let sealed = seal_chat_body_with_nonce(&rk, room, author, &kid, &aad, &nonce, &pt).unwrap();
        assert_eq!(sealed, hx(&c["sealed_hex"]), "{id}");
        assert_eq!(
            open_chat_body(&rk, room, author, &kid, &aad, &sealed)
                .unwrap()
                .to_vec(),
            pt,
            "{id}"
        );
        // A drawn nonce opens the same way and differs between seals.
        let a = seal_chat_body(&rk, room, author, &kid, &aad, &pt).unwrap();
        let b = seal_chat_body(&rk, room, author, &kid, &aad, &pt).unwrap();
        assert_ne!(a[..12], b[..12], "{id}");
        assert_eq!(
            open_chat_body(&rk, room, author, &kid, &aad, &a)
                .unwrap()
                .to_vec(),
            pt
        );
    }
}

#[test]
fn every_refusal_does_not_open() {
    let doc: J = serde_json::from_str(FILE).unwrap();
    let cases = doc["cases"].as_array().unwrap();
    let refusals = doc["refusals"].as_array().unwrap();
    assert_eq!(refusals.len(), 8);
    for r in refusals {
        let id = r["id"].as_str().unwrap();
        let base = cases
            .iter()
            .find(|c| c["id"] == r["base"])
            .unwrap()
            .as_object()
            .unwrap();
        let mut c = base.clone();
        for (k, v) in r.as_object().unwrap() {
            if k != "id" && k != "base" {
                c.insert(k.clone(), v.clone());
            }
        }
        let c = J::Object(c);
        let (room, author, minter, family) = (
            c["room"].as_str().unwrap(),
            c["author"].as_str().unwrap(),
            c["minter"].as_str().unwrap(),
            c["family"].as_str().unwrap(),
        );
        let aad = chat_body_aad(room, author, minter, c["epoch"].as_u64().unwrap(), family);
        let rk: [u8; 32] = arr(&c["room_key_hex"]);
        let kid: [u8; 32] = arr(&c["kid_hex"]);
        assert_eq!(
            open_chat_body(&rk, room, author, &kid, &aad, &hx(&c["sealed_hex"])).unwrap_err(),
            RoomError::BodyOpen,
            "{id}"
        );
    }
    assert_eq!(RoomError::BodyOpen.token(), "chat_body_open_failed");
}
