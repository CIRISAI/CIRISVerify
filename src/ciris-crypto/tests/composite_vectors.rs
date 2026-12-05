//! Composite ML-DSA-65 with Ed25519 known answers (CC 2.6.1.7, CIRISVerify#326).
//!
//! `vectors/composite/mldsa65_ed25519_draft_kats.json` is extracted from the
//! drafts' own text: draft-ietf-lamps-pq-composite-sigs-19 Appendix E (tcId
//! id-MLDSA65-Ed25519-SHA512) and draft-ietf-jose-pq-composite-sigs-06 Figure 12
//! (a COSE_Sign1 over the composite). Both were checked independently with
//! dilithium-py and pyca/cryptography before this code was written; see the
//! README beside the file.
#![cfg(feature = "composite")]

use ciris_crypto::composite::{
    message_representative, message_representative_with_context, CompositePublicKey,
    CompositeSigningKey, SplitCompositeSigner, MLDSA65_SIG_LEN, MLS_SIGN_CONTEXT,
};
use serde_json::Value;

const VECTORS: &str = include_str!("vectors/composite/mldsa65_ed25519_draft_kats.json");

fn v() -> Value {
    serde_json::from_str(VECTORS).unwrap()
}
fn h(v: &Value, k: &str) -> Vec<u8> {
    hex::decode(v[k].as_str().unwrap()).unwrap()
}

#[test]
fn lamps_19_keygen_and_signature() {
    let l = &v()["lamps_19"];
    let sk = CompositeSigningKey::from_bytes(&h(l, "sk_hex")).unwrap();
    assert_eq!(sk.public_key().as_bytes().as_slice(), h(l, "pk_hex"));
    let pk = CompositePublicKey::from_bytes(&h(l, "pk_hex")).unwrap();
    pk.verify(&h(l, "m_hex"), &h(l, "s_hex")).unwrap();
    // The application context is always empty in COSE: a signature made over
    // a non-empty one never verifies on the statement path.
    assert!(pk
        .verify(&h(l, "m_hex"), &h(l, "s_with_context_hex"))
        .is_err());
    // RFC 10073 Appendix E's sWithContext verifies under the vector's own
    // context, and under no other (the empty one included).
    let ctx = h(l, "ctx_hex");
    pk.verify_with_context(&ctx, &h(l, "m_hex"), &h(l, "s_with_context_hex"))
        .unwrap();
    pk.verify_with_context(&[], &h(l, "m_hex"), &h(l, "s_hex"))
        .unwrap();
    assert!(pk
        .verify_with_context(&ctx, &h(l, "m_hex"), &h(l, "s_hex"))
        .is_err());
    assert!(pk
        .verify_with_context(
            MLS_SIGN_CONTEXT,
            &h(l, "m_hex"),
            &h(l, "s_with_context_hex")
        )
        .is_err());
}

const CONTEXT_VECTORS: &str = include_str!("vectors/composite/composite_context_v1.json");

#[test]
fn context_known_answers() {
    let f: Value = serde_json::from_str(CONTEXT_VECTORS).unwrap();
    assert_eq!(f["_meta"]["mls_sign_context"], "CEG-mls-sign/1");
    assert_eq!(MLS_SIGN_CONTEXT, b"CEG-mls-sign/1");
    let cases = f["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    for c in cases {
        let id = &c["id"];
        let ml: [u8; 32] = h(c, "mldsa_seed_hex").try_into().unwrap();
        let ed: [u8; 32] = h(c, "ed25519_seed_hex").try_into().unwrap();
        let (ctx, m, s) = (h(c, "ctx_hex"), h(c, "m_hex"), h(c, "s_hex"));
        let sk = CompositeSigningKey::from_seeds(&ml, &ed);
        let pk = sk.public_key();
        assert_eq!(pk.as_bytes().as_slice(), h(c, "pk_hex"), "{id}");
        assert_eq!(
            message_representative_with_context(&ctx, &m).unwrap(),
            h(c, "m_prime_hex"),
            "{id}"
        );
        // Deterministic: the bytes, from the whole key and from the split signer.
        assert_eq!(sk.sign_with_context(&ctx, &m).unwrap(), s, "{id}");
        let edk = ed25519_dalek::SigningKey::from_bytes(&ed);
        let split = SplitCompositeSigner::new(&ml, &edk.verifying_key().to_bytes()).unwrap();
        let got = split
            .sign_with_context(&ctx, &m, |mp| {
                use ed25519_dalek::Signer as _;
                Ok(edk.sign(mp).to_bytes())
            })
            .unwrap();
        assert_eq!(got, s, "{id}");
        pk.verify_with_context(&ctx, &m, &s).unwrap();
        let other: &[u8] = if ctx.is_empty() {
            MLS_SIGN_CONTEXT
        } else {
            &[]
        };
        assert!(pk.verify_with_context(other, &m, &s).is_err(), "{id}");
        // The statement path: only the empty context verifies.
        assert_eq!(pk.verify(&m, &s).is_ok(), ctx.is_empty(), "{id}");
        if ctx.is_empty() {
            assert_eq!(sk.sign(&m).unwrap(), s, "{id}");
        }
    }
    // A context over 255 bytes is refused, signing and verifying.
    let sk = CompositeSigningKey::from_seeds(&[1; 32], &[2; 32]);
    assert!(sk.sign_with_context(&[0; 256], b"m").is_err());
    let s = sk.sign_with_context(&[0; 255], b"m").unwrap();
    sk.public_key()
        .verify_with_context(&[0; 255], b"m", &s)
        .unwrap();
    assert!(sk
        .public_key()
        .verify_with_context(&[0; 256], b"m", &s)
        .is_err());
}

#[test]
fn jose_06_cose_example() {
    let j = &v()["jose_06"];
    let ml: [u8; 32] = h(j, "mldsa_seed_hex").try_into().unwrap();
    let ed: [u8; 32] = h(j, "ed25519_seed_hex").try_into().unwrap();
    let sk = CompositeSigningKey::from_seeds(&ml, &ed);
    assert_eq!(sk.public_key().as_bytes().as_slice(), h(j, "pub_hex"));

    // Sig_structure = ["Signature1", << {1: -59, 4: kid} >>, h'', payload],
    // encoded by hand so this test does not lean on verify's own CBOR.
    let kid = h(j, "kid_hex");
    let payload = h(j, "payload_hex");
    let mut prot = vec![0xa2, 0x01, 0x38, 0x3a, 0x04, 0x40 | kid.len() as u8];
    prot.extend_from_slice(&kid);
    let mut m = vec![0x84, 0x6a];
    m.extend_from_slice(b"Signature1");
    m.push(0x40 | prot.len() as u8);
    m.extend_from_slice(&prot);
    m.push(0x40);
    m.extend_from_slice(&[0x58, payload.len() as u8]);
    m.extend_from_slice(&payload);
    assert_eq!(message_representative(&m).as_slice(), h(j, "m_prime_hex"));

    let sig = h(j, "signature_hex");
    sk.public_key().verify(&m, &sig).unwrap();
    // Our deterministic signature verifies too (ML-DSA signing is hedged in
    // the draft, so the bytes differ; both are valid).
    let ours = sk.sign(&m).unwrap();
    sk.public_key().verify(&m, &ours).unwrap();

    // An ML-DSA half made over M' under the EMPTY FIPS 204 context, beside the
    // draft's valid Ed25519 half, is refused: the label is the context.
    let plain = ciris_crypto::MlDsa65Signer::from_seed(&ml).unwrap();
    let mut wrong_ctx = ciris_crypto::PqcSigner::sign(&plain, &message_representative(&m)).unwrap();
    assert_eq!(wrong_ctx.len(), MLDSA65_SIG_LEN);
    wrong_ctx.extend_from_slice(&sig[MLDSA65_SIG_LEN..]);
    assert!(sk.public_key().verify(&m, &wrong_ctx).is_err());
}

/// StreamKeyBinding v2, THE binding of the cut (Eric's ruling on
/// CIRISEdge#1007), third set: CC rc21's v3 stream id, a member publisher
/// (CC 5.3.3.5, 815050d / 544755a), and for profile 1 the `head_interval_s`
/// after the profile byte (CC rc22 5.3.3.5 / 5.3.3.8).
/// `gen_stream_key_binding_v2_composite_v3.py`, independent of verify. The
/// first and second sets stay byte-identical and are no longer replayed.
#[test]
fn stream_key_binding_v2_composite() {
    use ciris_crypto::stream_seal::{call_stream_id, StreamIdError};
    let v: Value = serde_json::from_str(include_str!(
        "vectors/composite/stream_key_binding_v2_composite_v3.json"
    ))
    .unwrap();
    let text = |c: &Value, k: &str| String::from_utf8(h(c, k)).unwrap();
    for c in v["stream_ids"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let nonce: [u8; 32] = h(c, "join_nonce_hex").try_into().unwrap();
        let sid = call_stream_id(&text(c, "room_hex"), &text(c, "publisher_hex"), &nonce).unwrap();
        assert_eq!(sid.as_slice(), h(c, "stream_id_hex"), "{id}");
    }
    let ab_c = call_stream_id("ab", "c", &[0; 32]).unwrap();
    assert_ne!(ab_c, call_stream_id("a", "bc", &[0; 32]).unwrap());
    let big = "r".repeat(1025);
    assert_eq!(
        call_stream_id("", "p", &[0; 32]),
        Err(StreamIdError::FieldLength("room"))
    );
    assert_eq!(
        call_stream_id("r", &big, &[0; 32]),
        Err(StreamIdError::FieldLength("publisher"))
    );
    // The binding's own stream id, and the one its full case replaces, are v3.
    let room = "room-kat";
    let publisher = "member-kat-a";
    assert_eq!(
        call_stream_id(room, publisher, &[7; 32])
            .unwrap()
            .as_slice(),
        h(&v, "stream_id_hex")
    );
    let sk = CompositeSigningKey::from_seeds(&[0x54; 32], &[0x01; 32]);
    assert_eq!(
        sk.public_key().as_bytes().as_slice(),
        h(&v, "publisher_composite_public_key_hex")
    );
    for c in v["cases"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let body = h(c, "body_hex");
        assert_eq!(body[0], 0x02, "{id}");
        let mut msg = b"ciris-edge:av-stream-key:v2".to_vec();
        msg.extend_from_slice(&body);
        assert_eq!(msg, h(c, "signing_bytes_hex"), "{id}");
        let sig = h(c, "signature_hex");
        sk.public_key().verify(&msg, &sig).unwrap();
        assert_eq!(sk.sign(&msg).unwrap(), sig, "{id}");
        // body: 0x02, u16 len room, room, u16 len publisher, publisher, nonce, stream_id
        let off = 1 + 2 + room.len() + 2 + publisher.len() + 32;
        assert_eq!(&body[3..3 + room.len()], room.as_bytes(), "{id}");
        assert_eq!(
            &body[off..off + 32],
            call_stream_id(room, publisher, &[7; 32])
                .unwrap()
                .as_slice(),
            "{id}"
        );
        if id == "v2_full" {
            let replaced = call_stream_id(room, publisher, &[8; 32]).unwrap();
            assert!(
                body.windows(33).any(|w| w[0] == 1 && w[1..] == replaced),
                "{id}"
            );
        }
        let enc = h(c, "encoding_hex");
        assert_eq!(&enc[..body.len()], body.as_slice(), "{id}");
        assert_eq!(
            &enc[body.len()..body.len() + 2],
            &3373u16.to_be_bytes(),
            "{id}"
        );
        assert_eq!(&enc[body.len() + 2..], sig.as_slice(), "{id}");
    }
}
