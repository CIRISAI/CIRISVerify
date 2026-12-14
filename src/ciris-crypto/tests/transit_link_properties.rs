//! Property tests for `CTKX` v2 bound to the hardened link (FSD-009 §4).
//!
//! Two things are held here, over random keys, modes and stored states:
//!
//! - **Reach.** Two ends whose values are `d` steps apart finish one session
//!   with one key when `|d| <= SEARCH` (by `msg4` when the initiator is behind
//!   or in step, by `msg5` when the responder is behind) and leave at the same
//!   stored state; for `|d| > SEARCH` the responder closes and neither stored
//!   state changes.
//! - **No flipped bit gives a link.** One bit flipped in `msg1`, `msg2`,
//!   `msg4` or `msg5`, or in one end's `K_L`, never leaves two ends with
//!   matching keys and a `CTKC` that verifies.
//!
//! The stored states are walked forward with `ciris_crypto::link` itself
//! (sessions with no transport between two copies of one state).

#![cfg(all(feature = "transit", feature = "link"))]

use ciris_crypto::link::{Accepted, Secret, SEARCH};
use ciris_crypto::transit::{
    Initiator, InitiatorLink, LinkReport, Mode, NoDecap, Responder, ResponderState, SharedSecret,
};
use ciris_crypto::xwing::{XWingSecretKey, XWING_CIPHERTEXT_LEN};
use ciris_crypto::CryptoError;
use proptest::prelude::*;

fn decap(
    sk: &XWingSecretKey,
) -> impl FnOnce(&[u8; XWING_CIPHERTEXT_LEN]) -> Result<SharedSecret, CryptoError> + '_ {
    move |ct| sk.decapsulate(ct)
}

/// `state` walked `n` steps on: `n` sessions between two copies of it.
fn advanced(state: &[u8], n: usize) -> Vec<u8> {
    let mut a = Secret::load(state).unwrap();
    let mut b = Secret::load(state).unwrap();
    for i in 0..n {
        let x = [u8::try_from(i).unwrap() + 1; 32];
        let offer = a.offer(&[0x11; 32]).unwrap();
        let (mut at_b, proof_b) = b.answer(&[0x11; 32], &[0x22; 32], &x, b"walk").unwrap();
        let (mut at_a, proof_a) = offer.open(&[0x22; 32], &x, b"walk").unwrap();
        assert_eq!(at_a.accept(&proof_b).unwrap(), Accepted::Confirmed);
        assert_eq!(at_b.accept(&proof_a).unwrap(), Accepted::Confirmed);
        at_a.finish().unwrap();
        at_b.finish().unwrap();
        assert_eq!(a.save().as_bytes(), b.save().as_bytes());
    }
    a.save().as_bytes().to_vec()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flip {
    None,
    Msg1(usize),
    Msg2(usize),
    Msg4(usize),
    Msg5(usize),
    InitiatorKl(usize),
}

fn flip(msg: &mut [u8], bit: usize) {
    let i = bit / 8 % msg.len();
    msg[i] ^= 1 << (bit % 8);
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// One end refused a message (transit or link).
    Refused,
    /// The responder found no match and closed; nothing changed.
    Closed,
    /// Both ends derived keys. `matched`: equal keys and `CTKC` verified.
    Linked { matched: bool, by_msg5: bool },
}

struct Setup {
    seeds: [[u8; 32]; 3],
    static_i: bool,
    bound_held: bool,
    state_i: Vec<u8>,
    state_r: Vec<u8>,
}

#[allow(clippy::too_many_lines)]
fn run(s: &Setup, how: Flip) -> Outcome {
    let link_id = [0x5a; 16];
    let sr = XWingSecretKey::from_seed(s.seeds[0]);
    let si = s.static_i.then(|| XWingSecretKey::from_seed(s.seeds[1]));
    let pk_si = si.as_ref().map(XWingSecretKey::public_key);
    let mut sec_i = Secret::load(&s.state_i).unwrap();
    let mut sec_r = Secret::load(&s.state_r).unwrap();
    let (f_i, f_r) = ([0x33; 32], [0x44; 32]);

    let offer = sec_i.offer(&f_i).unwrap();
    let (io, mut msg1) = Initiator::start_link(
        &link_id,
        &sr.public_key(),
        "responder",
        "initiator",
        pk_si.as_ref(),
        &f_i,
        &s.seeds[2],
        &[1; 64],
    )
    .unwrap();
    if let Flip::Msg1(b) = how {
        flip(&mut msg1, b);
    }
    let Ok(opened) = Responder::open(&link_id, &sr.public_key(), "responder", &msg1, decap(&sr))
    else {
        return Outcome::Refused;
    };
    let Ok(&seen) = opened.require_link() else {
        return Outcome::Refused;
    };
    let held = if s.bound_held { pk_si.clone() } else { None };
    let mut rp = opened
        .answer_link(held.as_ref(), &f_r, &[2; 64], &[3; 64])
        .unwrap();
    let Ok((mut at_r, proof_r)) =
        sec_r.answer(&seen, rp.responder_fresh(), rp.x(), rp.caller_part())
    else {
        return Outcome::Refused;
    };
    let mut msg2 = rp.msg2(&proof_r).unwrap();
    if let Flip::Msg2(b) = how {
        flip(&mut msg2, b);
    }
    let finished = match &si {
        Some(si) => io.finish(&msg2, Some(decap(si))),
        None => io.finish(&msg2, None::<NoDecap>),
    };
    let Ok(mut ip) = finished else {
        return Outcome::Refused;
    };
    let (at_i, proof_i) = offer
        .open(ip.responder_fresh(), ip.x(), ip.caller_part())
        .unwrap();
    let mut at_i = Some(at_i);
    let (mut msg4, mut k_l_i) = match at_i.as_mut().unwrap().accept(ip.responder_proof()) {
        Ok(Accepted::Confirmed) => (
            ip.msg4(&proof_i).unwrap(),
            Some(at_i.take().unwrap().finish().unwrap()),
        ),
        Ok(Accepted::Moved(p)) => (
            ip.msg4(&p).unwrap(),
            Some(at_i.take().unwrap().finish().unwrap()),
        ),
        Err(_) => (ip.msg4(&proof_i).unwrap(), None),
    };
    if let Flip::Msg4(b) = how {
        flip(&mut msg4, b);
    }
    let Ok(p4) = rp.read_msg4(&msg4) else {
        return Outcome::Refused;
    };
    let (rs, mut msg5): (ResponderState, Option<Vec<u8>>) = match at_r.accept(&p4) {
        Err(_) => {
            drop(at_r);
            drop(at_i);
            assert_eq!(
                sec_r.save().as_bytes().to_vec(),
                s.state_r,
                "closed: unchanged"
            );
            return Outcome::Closed;
        },
        Ok(Accepted::Confirmed) => {
            let k = at_r.finish().unwrap();
            rp.complete(k.as_bytes(), None).unwrap()
        },
        Ok(Accepted::Moved(p)) => {
            let k = at_r.finish().unwrap();
            rp.complete(k.as_bytes(), Some(&p)).unwrap()
        },
    };
    let by_msg5 = k_l_i.is_none();
    if let (Flip::Msg5(b), Some(m)) = (how, msg5.as_mut()) {
        flip(m, b);
    }
    if k_l_i.is_none() {
        let Some(m) = msg5 else {
            return Outcome::Refused;
        };
        let Ok(p5) = ip.read_msg5(&m) else {
            return Outcome::Refused;
        };
        let mut at = at_i.take().unwrap();
        if at.accept(&p5).is_err() {
            return Outcome::Refused;
        }
        k_l_i = Some(at.finish().unwrap());
    }
    let mut k_l = *k_l_i.unwrap().as_bytes();
    if let Flip::InitiatorKl(b) = how {
        flip(&mut k_l, b);
    }
    let il: InitiatorLink = ip.complete(&k_l).unwrap();
    assert_eq!(il.link_report(), LinkReport::Mixed);
    let mut rs = rs;
    let same_keys =
        il.keys().k_i2r() == rs.keys().k_i2r() && il.keys().k_r2i() == rs.keys().k_r2i();
    let ctkc_ok = rs.confirm(il.ctkc()).is_ok();
    if same_keys && ctkc_ok {
        let want = if s.static_i && s.bound_held {
            Mode::Mutual
        } else {
            Mode::FirstContact
        };
        assert_eq!(rs.mode(), want);
        assert_eq!(sec_i.save().as_bytes(), sec_r.save().as_bytes());
    }
    Outcome::Linked {
        matched: same_keys && ctkc_ok,
        by_msg5,
    }
}

fn setup(
    mine: [u8; 32],
    theirs: [u8; 32],
    seeds: [[u8; 32]; 3],
    mode: u8,
    steps_i: usize,
    steps_r: usize,
) -> Option<Setup> {
    let s0 = Secret::trade(&mine, &theirs)
        .ok()?
        .save()
        .as_bytes()
        .to_vec();
    Some(Setup {
        seeds,
        static_i: mode != 0,
        bound_held: mode == 2,
        state_i: advanced(&s0, steps_i),
        state_r: advanced(&s0, steps_r),
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 16, ..ProptestConfig::default() })]

    #[test]
    fn ends_within_reach_finish_and_others_close(
        mine in any::<[u8; 32]>(),
        theirs in any::<[u8; 32]>(),
        seeds in any::<[[u8; 32]; 3]>(),
        mode in 0u8..3,
        steps_i in 0usize..10,
        steps_r in 0usize..10,
    ) {
        let s = setup(mine, theirs, seeds, mode, steps_i, steps_r);
        prop_assume!(s.is_some());
        let got = run(&s.unwrap(), Flip::None);
        let apart = steps_i.abs_diff(steps_r);
        if apart <= SEARCH {
            prop_assert_eq!(got, Outcome::Linked { matched: true, by_msg5: steps_r < steps_i });
        } else {
            prop_assert_eq!(got, Outcome::Closed);
        }
    }

    #[test]
    fn no_flipped_bit_gives_a_link(
        mine in any::<[u8; 32]>(),
        theirs in any::<[u8; 32]>(),
        seeds in any::<[[u8; 32]; 3]>(),
        mode in 0u8..3,
        behind in 1usize..=SEARCH,
        target in 0u8..5,
        bit in any::<usize>(),
    ) {
        // msg5 exists only when the responder is behind; the others run with
        // the initiator behind, so msg4 carries a moved proof.
        let (steps_i, steps_r) = if target == 3 { (behind, 0) } else { (0, behind) };
        let s = setup(mine, theirs, seeds, mode, steps_i, steps_r);
        prop_assume!(s.is_some());
        let how = match target {
            0 => Flip::Msg1(bit),
            1 => Flip::Msg2(bit),
            2 => Flip::Msg4(bit),
            3 => Flip::Msg5(bit),
            _ => Flip::InitiatorKl(bit),
        };
        let got = run(&s.unwrap(), how);
        prop_assert!(
            !matches!(got, Outcome::Linked { matched: true, .. }),
            "{how:?} gave {got:?}"
        );
    }
}
