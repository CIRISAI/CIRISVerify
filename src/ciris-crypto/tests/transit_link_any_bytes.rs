//! Any-bytes property tests for the parsers of `CTKX` v2 with the hardened
//! link (FSD-009 §4), and two scenarios at the edges of the link's binding.
//!
//! These are property tests over generated inputs, run by the test suite;
//! there is no fuzzing harness. They hold:
//!
//! - **`id_block`, sealed under the true `k_id`.** `Responder::open` accepts
//!   exactly `u16 len ‖ id ‖ caps ‖ [32 if bit 0] ‖ [32 if bit 1]` with a
//!   non-empty UTF-8 id and no other `caps` bit, reports the commitment and
//!   the offer from `caps` (the offer is the last 32 bytes), and refuses
//!   everything else with `identity_block_malformed` or `key_id_invalid`. The
//!   `msg1` around it is built here from the wire in
//!   `docs/TRANSIT_HANDSHAKE_V2.md`, not by the crate.
//! - **Any `msg1`** (any bytes, or the right shape with any contents) is
//!   refused by `Responder::open`.
//! - **Any `msg2`** (any bytes, or the right shape for any `flags` with any
//!   contents) is refused by `InitiatorState::finish` and by
//!   `InitiatorOffer::finish`: no initiator gets keys from it.
//! - **`parse_msg4`, `parse_msg5` and `Reassembler::push`** take any bytes.
//!
//! None of them panics. Adapted from a blind reader's adversarial checks of
//! the binding.

#![cfg(all(feature = "transit", feature = "link"))]

use aes_gcm_soft::aead::{Aead, KeyInit, Payload};
use aes_gcm_soft::{Aes256Gcm, Nonce};
use ciris_crypto::link::{Accepted, Secret};
use ciris_crypto::transit::{
    parse_msg4, parse_msg5, Initiator, LinkReport, NoDecap, NoSlot, Reassembler, Responder,
    SharedSecret, TransitError, FLAG_LINK,
};
use ciris_crypto::xwing::{XWingPublicKey, XWingSecretKey, XWING_CIPHERTEXT_LEN};
use ciris_crypto::CryptoError;
use hkdf::Hkdf;
use proptest::prelude::*;
use rand_chacha::rand_core::SeedableRng;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

fn decap(
    sk: &XWingSecretKey,
) -> impl FnOnce(&[u8; XWING_CIPHERTEXT_LEN]) -> Result<SharedSecret, CryptoError> + '_ {
    move |ct| sk.decapsulate(ct)
}

const LINK: [u8; 16] = [0x5a; 16];
const RID: &str = "responder";
const SUITE: &[u8] = b"transit_xwing_hkdf_sha256";

/// The responder's static and its public key, made once: `public_key` runs
/// ML-KEM key generation each call.
fn responder() -> (XWingSecretKey, &'static XWingPublicKey) {
    static PK: OnceLock<XWingPublicKey> = OnceLock::new();
    let sr = XWingSecretKey::from_seed([1; 32]);
    let pk = PK.get_or_init(|| sr.public_key());
    (sr, pk)
}

/// An ephemeral public key, made once.
fn ephemeral() -> &'static XWingPublicKey {
    static PK_E: OnceLock<XWingPublicKey> = OnceLock::new();
    PK_E.get_or_init(|| XWingSecretKey::from_seed([7; 32]).public_key())
}

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn u16_be(n: usize) -> [u8; 2] {
    u16::try_from(n).unwrap().to_be_bytes()
}

/// `msg1` sealing any `id_block` under the true `k_id`.
fn msg1_with_block(sr_pk: &XWingPublicKey, id_block: &[u8], seed: u64) -> Vec<u8> {
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(seed);
    let pk_e = ephemeral();
    let (ct1, ss1) = sr_pk.encapsulate_with_rng(&mut rng);
    let h0 = sha(&[b"ciris-transit/v2", &LINK, sr_pk.as_bytes()]);
    let h1 = sha(&[&h0, pk_e.as_bytes(), &ct1]);
    let mut k_id = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&h1), ss1.as_ref())
        .expand(b"ciris-transit/v2/identity", &mut k_id)
        .unwrap();
    let id_ct = Aes256Gcm::new_from_slice(&k_id)
        .unwrap()
        .encrypt(
            Nonce::from_slice(&[0u8; 12]),
            Payload {
                msg: id_block,
                aad: &h1,
            },
        )
        .unwrap();
    let mut m = vec![0x01, u8::try_from(SUITE.len()).unwrap()];
    m.extend_from_slice(SUITE);
    m.extend_from_slice(&u16_be(RID.len()));
    m.extend_from_slice(RID.as_bytes());
    m.extend_from_slice(pk_e.as_bytes());
    m.extend_from_slice(&ct1);
    m.extend_from_slice(&u16_be(id_ct.len()));
    m.extend_from_slice(&id_ct);
    m
}

/// Mostly well-shaped id blocks: a short id under a true or a wrong length, a
/// `caps` byte (often 0..8, sometimes any), then 0..80 bytes.
fn block() -> impl Strategy<Value = Vec<u8>> {
    (
        prop::collection::vec(any::<u8>(), 0..6),
        prop_oneof![3 => 0u8..8, 1 => any::<u8>()],
        prop::collection::vec(any::<u8>(), 0..80),
        any::<bool>(),
    )
        .prop_map(|(id, caps, tail, honest_len)| {
            let mut b = Vec::new();
            let len = if honest_len { id.len() } else { 3 };
            b.extend_from_slice(&u16_be(len));
            b.extend_from_slice(&id);
            b.push(caps);
            b.extend_from_slice(&tail);
            b
        })
}

/// What `open` must make of `b`: `Some(caps)` for the one accepted layout.
fn shape(b: &[u8]) -> Option<u8> {
    let len = usize::from(u16::from_be_bytes([b[0], b[1]]));
    let id = b.get(2..2 + len)?;
    if id.is_empty() || core::str::from_utf8(id).is_err() {
        return None;
    }
    let caps = *b.get(2 + len)?;
    if caps & !3 != 0 {
        return None;
    }
    let want = 3 + len + if caps & 1 != 0 { 32 } else { 0 } + if caps & 2 != 0 { 32 } else { 0 };
    (b.len() == want).then_some(caps)
}

/// Any bytes, or a `msg1` of the right shape with any contents: any
/// ephemeral key (almost never a valid one), or a valid one with any `ct1`
/// and `id_ct`, which reaches the decapsulation and the AEAD.
fn any_msg1() -> impl Strategy<Value = Vec<u8>> {
    let shaped = |pk_e: Vec<u8>, ct1: Vec<u8>, id_ct: Vec<u8>| {
        let mut m = vec![0x01, u8::try_from(SUITE.len()).unwrap()];
        m.extend_from_slice(SUITE);
        m.extend_from_slice(&u16_be(RID.len()));
        m.extend_from_slice(RID.as_bytes());
        m.extend_from_slice(&pk_e);
        m.extend_from_slice(&ct1);
        m.extend_from_slice(&u16_be(id_ct.len()));
        m.extend_from_slice(&id_ct);
        m
    };
    prop_oneof![
        prop::collection::vec(any::<u8>(), 0..200),
        (
            prop::collection::vec(any::<u8>(), 1216),
            prop::collection::vec(any::<u8>(), 1120),
            prop::collection::vec(any::<u8>(), 0..120),
        )
            .prop_map(move |(pk_e, ct1, id_ct)| shaped(pk_e, ct1, id_ct)),
        (
            prop::collection::vec(any::<u8>(), 1120),
            prop::collection::vec(any::<u8>(), 0..120),
        )
            .prop_map(move |(ct1, id_ct)| shaped(
                ephemeral().as_bytes().to_vec(),
                ct1,
                id_ct
            )),
    ]
}

/// Any bytes, or a `msg2` of the right length for its `flags` with any
/// contents.
fn any_msg2() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        prop::collection::vec(any::<u8>(), 0..200),
        (0u8..8, any::<u64>()).prop_map(|(flags, seed)| {
            let len = 2
                + 1120
                + if flags & 1 != 0 { 1120 } else { 0 }
                + if flags & 2 != 0 { 64 } else { 0 }
                + 32;
            let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(seed);
            let mut m = vec![0u8; len];
            rand_chacha::rand_core::RngCore::fill_bytes(&mut rng, &mut m);
            m[0] = 0x02;
            m[1] = flags;
            m
        }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 400, ..ProptestConfig::default() })]

    #[test]
    fn any_id_block_is_refused_or_read_exactly(b in block(), seed in any::<u64>()) {
        let (sr, pk) = responder();
        let m1 = msg1_with_block(pk, &b, seed);
        let r = Responder::open(&LINK, pk, RID, &m1, decap(&sr));
        match (r, shape(&b)) {
            (Ok(o), Some(caps)) => {
                prop_assert_eq!(o.commitment().is_some(), caps & 1 != 0);
                prop_assert_eq!(o.link_offer().is_some(), caps & 2 != 0);
                if let Some(f) = o.link_offer() {
                    prop_assert_eq!(&f[..], &b[b.len() - 32..]);
                }
                prop_assert_eq!(o.require_link().is_ok(), caps & 2 != 0);
            },
            (Err(e), None) => prop_assert!(
                matches!(e, TransitError::IdentityBlockMalformed | TransitError::KeyIdInvalid),
                "{:?}",
                e
            ),
            (r, s) => prop_assert!(false, "open gave {:?} for shape {:?}", r.map(|_| ()), s),
        }
    }

    #[test]
    fn parsers_take_any_bytes(m in prop::collection::vec(any::<u8>(), 0..80)) {
        let _ = parse_msg4(&m);
        let _ = parse_msg5(&m);
        let mut r = Reassembler::new();
        let _ = r.push(&m);
        let _ = r.push(&m);
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, ..ProptestConfig::default() })]

    #[test]
    fn any_msg1_is_refused(m in any_msg1()) {
        let (sr, pk) = responder();
        prop_assert!(Responder::open(&LINK, pk, RID, &m, decap(&sr)).is_err());
    }

    #[test]
    fn any_msg2_is_refused(m in any_msg2(), with_static in any::<bool>()) {
        static PK_SI: OnceLock<XWingPublicKey> = OnceLock::new();
        let (_, pk_sr) = responder();
        let si = XWingSecretKey::from_seed([2; 32]);
        let pk_si = with_static.then(|| PK_SI.get_or_init(|| si.public_key()));
        let (st, _) = Initiator::start(
            &LINK, pk_sr, RID, "initiator", pk_si, &[3; 32], &[4; 64],
        )
        .unwrap();
        let plain = if with_static {
            st.finish(&m, Some(decap(&si))).map(|_| ())
        } else {
            st.finish(&m, None::<NoDecap>).map(|_| ())
        };
        prop_assert!(plain.is_err());
        let (io, _) = Initiator::start_link(
            &LINK, pk_sr, RID, "initiator", pk_si, &[9; 32], &[3; 32],
            &[4; 64],
        )
        .unwrap();
        let offered = if with_static {
            io.finish(&m, Some(decap(&si))).map(|_| ())
        } else {
            io.finish(&m, None::<NoDecap>).map(|_| ())
        };
        prop_assert!(offered.is_err());
    }
}

/// `proof_r` is in neither `h3` nor `confirm_r` (FSD-009 §4.3): changing it in
/// transit goes undetected by the exchange, and the outcome is that of a lost
/// `msg4` (FSD-009 §4.4): the responder finishes, the initiator waits for a
/// `msg5` that does not come, and the two are left one step apart.
#[test]
fn a_changed_proof_r_ends_as_a_lost_msg4() {
    let mine = [0x11u8; 32];
    let theirs = [0x22u8; 32];
    let mut si = Secret::trade(&mine, &theirs).unwrap();
    let mut sr_ = Secret::trade(&theirs, &mine).unwrap();
    let _ = si.save();
    let _ = sr_.save();
    let sr = XWingSecretKey::from_seed([1; 32]);
    let (f_i, f_r) = ([0x33u8; 32], [0x44u8; 32]);
    let offer = si.offer(&f_i).unwrap();
    let (io, msg1) = Initiator::start_link(
        &LINK,
        &sr.public_key(),
        RID,
        "initiator",
        None,
        &f_i,
        &[3; 32],
        &[4; 64],
    )
    .unwrap();
    let opened = Responder::open(&LINK, &sr.public_key(), RID, &msg1, decap(&sr)).unwrap();
    let mut rp = opened.answer_link(None, &f_r, &[5; 64], &[6; 64]).unwrap();
    let (mut at_r, proof_r) = sr_
        .answer(
            rp.initiator_fresh(),
            rp.responder_fresh(),
            rp.x(),
            rp.caller_part(),
        )
        .unwrap();
    let mut msg2 = rp.msg2(&proof_r).unwrap();
    assert_eq!(msg2[1] & FLAG_LINK, FLAG_LINK);
    let at = msg2.len() - 64;
    msg2[at] ^= 1;
    // confirm_r still verifies.
    let mut ip = io.finish(&msg2, None::<NoDecap>).unwrap();
    let (mut at_i, proof_i) = offer
        .open(ip.responder_fresh(), ip.x(), ip.caller_part())
        .unwrap();
    assert!(at_i.accept(ip.responder_proof()).is_err());
    let msg4 = ip.msg4(&proof_i).unwrap();
    let p4 = rp.read_msg4(&msg4).unwrap();
    assert_eq!(at_r.accept(&p4), Ok(Accepted::Confirmed));
    let k = at_r.finish().unwrap();
    let (rs, msg5) = rp.complete(k.as_bytes(), None).unwrap();
    assert!(msg5.is_none(), "the waiting initiator gets no msg5");
    assert_eq!(rs.link_report(), LinkReport::Mixed);
    drop(at_i);
    assert_ne!(si.save().as_bytes(), sr_.save().as_bytes());
}

/// An initiator that offered gets no keys without the link: a plain `msg2`
/// is refused `link_required` once `confirm_r` verifies, and a plain `msg2`
/// given the link flag and fields fails `confirm_r` (`h3` covers the flag and
/// `f_r`).
#[test]
fn an_offering_initiator_refuses_a_plain_msg2() {
    let sr = XWingSecretKey::from_seed([1; 32]);
    let start = || {
        Initiator::start_link(
            &LINK,
            &sr.public_key(),
            RID,
            "initiator",
            None,
            &[9; 32],
            &[3; 32],
            &[4; 64],
        )
        .unwrap()
    };
    let (io, msg1) = start();
    let opened = Responder::open(&LINK, &sr.public_key(), RID, &msg1, decap(&sr)).unwrap();
    let (rs, msg2, _) = opened
        .answer(
            NoSlot::for_a_build_with_no_slot_store(),
            None,
            &[5; 64],
            &[6; 64],
        )
        .unwrap();
    assert_eq!(rs.link_report(), LinkReport::OfferedNotAnswered);
    assert_eq!(
        io.finish(&msg2, None::<NoDecap>).unwrap_err(),
        TransitError::LinkRequired
    );
    let mut forged = msg2[..2].to_vec();
    forged[1] |= FLAG_LINK;
    forged.extend_from_slice(&msg2[2..msg2.len() - 32]);
    forged.extend_from_slice(&[0u8; 64]);
    forged.extend_from_slice(&msg2[msg2.len() - 32..]);
    let (io, _) = start();
    assert_eq!(
        io.finish(&forged, None::<NoDecap>).unwrap_err(),
        TransitError::ConfirmMismatch
    );
}
