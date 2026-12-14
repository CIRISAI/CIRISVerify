//! Property tests for the session part of the hardened link,
//! `ciris_crypto::link` (FSD-009 §3, §10).
//!
//! Two things are held here:
//!
//! - **The two ends are never more than one step apart at a quiet point**: a
//!   point where no attempt is open and each end has stored its state.
//! - **Nothing moves a secret but a matching proof.** Every `accept` that
//!   answers `Ok` is checked against the proof this file derives for itself
//!   (HMAC-SHA256 through the `hmac` crate, from FSD-009 §3.1), and every
//!   `accept` that refuses leaves the state byte for byte as it was.
//!
//! The first test runs every pattern of lost messages over four handshakes in
//! the order of FSD-009 §4.4, with the roles fixed and with every way of
//! swapping them, and compares each end with a model that counts steps. The
//! second is a random network: it loses, delays, reorders, repeats and reflects
//! proofs, opens an offer on another attempt's fresh bytes, and stops an end
//! before or between its writes, after which the end reloads what it stored.

#![cfg(feature = "link")]
#![allow(
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::struct_excessive_bools
)]

use ciris_crypto::link::{Accepted, Attempt, LinkError, Proof, Role, Secret, MAX_TRIES, SEARCH};
use hmac::{Hmac, Mac};
use proptest::prelude::*;
use sha2::Sha256;

// ------------------------------------------------- FSD-009 §3.1, written again

fn h(key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes a key of any length");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

fn step(v: &[u8; 32]) -> [u8; 32] {
    h(v, &[0x01])
}

fn transcript(f_i: &[u8], f_r: &[u8], rest: &[u8]) -> Vec<u8> {
    let mut t = Vec::new();
    for part in [f_i, f_r] {
        t.extend_from_slice(&(part.len() as u64).to_be_bytes());
        t.extend_from_slice(part);
    }
    t.extend_from_slice(rest);
    t
}

fn prk(v: &[u8; 32], x: &[u8], transcript: &[u8]) -> [u8; 32] {
    let kx = h(v, &[0x03, 0x00]);
    let mid = h(&kx, x);
    let mut m = vec![0x04];
    m.extend_from_slice(transcript);
    h(&mid, &m)
}

fn proof(prk: &[u8; 32], role: Role) -> Proof {
    h(prk, &[0x11, role.byte()])
}

fn session_key(prk: &[u8; 32]) -> [u8; 32] {
    h(prk, &[0x10])
}

// ------------------------------------------------------------------ the world

/// What is outside the two ends: the chain their value walks, every proof and
/// every responder's fresh bytes the network has seen.
struct World {
    /// `chain[n]` is the traded value stepped `n` times.
    chain: Vec<[u8; 32]>,
    counter: u64,
    pool: Vec<Proof>,
    old_f_r: Vec<Vec<u8>>,
}

/// More steps than any test here takes.
const CHAIN: usize = 128;

impl World {
    fn new(base: [u8; 32]) -> Self {
        let mut chain = vec![base];
        for n in 0..CHAIN {
            chain.push(step(&chain[n]));
        }
        Self {
            chain,
            counter: 0,
            pool: Vec::new(),
            old_f_r: Vec::new(),
        }
    }

    fn value(&self, n: usize) -> [u8; 32] {
        self.chain[n]
    }

    /// How many steps from the trade a state's value is. A value that is not
    /// on the chain was moved by something other than a step.
    fn pos(&self, state: &[u8]) -> usize {
        let value = &state[6..38];
        self.chain
            .iter()
            .position(|c| c.as_slice() == value)
            .expect("the value left the chain")
    }

    /// Bytes nobody has seen before.
    fn fresh(&mut self, what: &str) -> Vec<u8> {
        self.counter += 1;
        h(&[0x77; 32], format!("{what}/{}", self.counter).as_bytes()).to_vec()
    }
}

/// One end: its secret in memory, and what it last stored.
struct End {
    secret: Secret,
    stored: Vec<u8>,
}

fn two_ends(mine: &[u8; 32], theirs: &[u8; 32]) -> (World, End, End) {
    let a = Secret::trade(mine, theirs).expect("two different strings");
    let b = Secret::trade(theirs, mine).expect("two different strings");
    let stored_a = a.save().as_bytes().to_vec();
    let stored_b = b.save().as_bytes().to_vec();
    assert_eq!(stored_a, stored_b, "a trade gives both ends one state");
    let mut base = [0u8; 32];
    base.copy_from_slice(&stored_a[6..38]);
    (
        World::new(base),
        End {
            secret: a,
            stored: stored_a,
        },
        End {
            secret: b,
            stored: stored_b,
        },
    )
}

// --------------------------------------------------------------- one handshake

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Msg2 {
    Delivered,
    Lost,
    /// The initiator opens its offer on the fresh bytes of an earlier answer.
    Stale(usize),
}

#[derive(Debug, Clone, Copy)]
enum Pick {
    /// The proof the far end last released in this handshake.
    Honest,
    /// The end's own proof, sent back to it.
    Reflect,
    /// Any proof the network has ever seen.
    Stale(usize),
    /// A proof nobody made.
    Garbage(u16),
}

/// What an end does when a proof matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Settle {
    /// Finish, then one write (FSD-009 §4.4).
    OneWrite,
    /// It stops before the write: nothing made under the new state is sent or
    /// used, and it reloads what it had stored.
    StopBeforeWrite,
    /// After a move: store, send the new proof, finish, store.
    TwoWrites,
    /// After a move: store, send the new proof, and stop before finishing.
    StopBetweenWrites,
}

#[derive(Debug, Clone, Copy)]
struct Delivery {
    to_initiator: bool,
    pick: Pick,
    settle: Settle,
}

#[derive(Debug, Clone)]
struct Plan {
    a_initiates: bool,
    lose_msg1: bool,
    msg2: Msg2,
    deliveries: Vec<Delivery>,
    reload_a: bool,
    reload_b: bool,
}

/// One end's half of one handshake, with what this file knows about it.
struct Half<'s> {
    att: Option<Attempt<'s>>,
    role: Role,
    x: Vec<u8>,
    transcript: Vec<u8>,
    /// Its proof as first made.
    own: Proof,
    /// The proof it last released.
    outbox: Option<Proof>,
    /// How many steps from the trade its value is now.
    pos: usize,
    /// Its state now.
    state: Vec<u8>,
    /// The different proofs it has refused and counted.
    refused: Vec<Proof>,
    key: Option<[u8; 32]>,
    finished: bool,
    stopped: bool,
}

impl Half<'_> {
    fn none(role: Role, pos: usize, state: &[u8]) -> Self {
        Half {
            att: None,
            role,
            x: Vec::new(),
            transcript: Vec::new(),
            own: [0; 32],
            outbox: None,
            pos,
            state: state.to_vec(),
            refused: Vec::new(),
            key: None,
            finished: false,
            stopped: false,
        }
    }

    /// The far end's proof under the value `n` steps from the trade.
    fn far_proof_at(&self, world: &World, n: usize) -> Proof {
        proof(
            &prk(&world.value(n), &self.x, &self.transcript),
            self.role.other(),
        )
    }
}

fn finish(world: &World, half: &mut Half<'_>) {
    let att = half.att.take().expect("an attempt to finish");
    let key = att.finish().expect("a confirmed attempt finishes");
    let want = session_key(&prk(&world.value(half.pos), &half.x, &half.transcript));
    assert_eq!(*key.as_bytes(), want, "the key is not this attempt's");
    half.pos += 1;
    half.finished = true;
    half.key = Some(want);
}

/// One proof reaches one end.
fn deliver(
    world: &mut World,
    half: &mut Half<'_>,
    stored: &mut Vec<u8>,
    p: &Proof,
    settle: Settle,
) {
    let Some(att) = half.att.as_mut() else {
        return; // it finished, stopped, or never opened
    };
    let counted = half.refused.len();
    let got = att.accept(p);
    // The state as it stands after the call, and whether the attempt closed.
    let now = att.save().as_bytes().to_vec();
    let closed = att.closed();
    match got {
        Ok(Accepted::Confirmed) => {
            assert!(
                counted < usize::from(MAX_TRIES),
                "a closed attempt confirmed"
            );
            assert_eq!(
                *p,
                half.far_proof_at(world, half.pos),
                "confirmed on a proof that is not the far end's under this end's value"
            );
            assert_eq!(now, half.state, "a confirm changed the state");
            match settle {
                Settle::StopBeforeWrite | Settle::StopBetweenWrites => {
                    half.att = None;
                    half.stopped = true;
                },
                Settle::OneWrite | Settle::TwoWrites => finish(world, half),
            }
        },
        Ok(Accepted::Moved(reply)) => {
            assert!(counted < usize::from(MAX_TRIES), "a closed attempt moved");
            let k = (1..=SEARCH)
                .find(|k| *p == half.far_proof_at(world, half.pos + k))
                .expect("moved on a proof that matches none of the values that follow");
            let value = world.value(half.pos + k);
            assert_eq!(&now[6..38], value.as_slice(), "moved to another value");
            assert_eq!(now[..6], half.state[..6], "a move changed a flag");
            assert_eq!(
                reply,
                proof(&prk(&value, &half.x, &half.transcript), half.role),
                "the new proof is not under the value moved to"
            );
            half.pos += k;
            half.state = now;
            match settle {
                Settle::StopBeforeWrite => {
                    // The new proof is never sent.
                    half.att = None;
                    half.stopped = true;
                },
                Settle::OneWrite => {
                    finish(world, half);
                    half.outbox = Some(reply);
                    world.pool.push(reply);
                },
                Settle::TwoWrites | Settle::StopBetweenWrites => {
                    stored.clone_from(&half.state);
                    half.outbox = Some(reply);
                    world.pool.push(reply);
                    if settle == Settle::TwoWrites {
                        finish(world, half);
                    } else {
                        half.att = None;
                        half.stopped = true;
                    }
                },
            }
        },
        Err(LinkError::Unconfirmed) => {
            assert!(
                counted < usize::from(MAX_TRIES),
                "an attempt that had closed looked at a proof"
            );
            assert_eq!(now, half.state, "a refused proof changed the state");
            for k in 0..=SEARCH {
                assert_ne!(
                    *p,
                    half.far_proof_at(world, half.pos + k),
                    "a proof that matches was refused"
                );
            }
            if *p != half.own && !half.refused.contains(p) {
                half.refused.push(*p);
            }
            assert_eq!(closed, half.refused.len() >= usize::from(MAX_TRIES));
        },
        Err(LinkError::Closed) => {
            assert!(
                counted >= usize::from(MAX_TRIES),
                "closed before four different proofs were refused"
            );
            assert!(closed);
            assert_eq!(now, half.state, "a closed attempt changed the state");
        },
        Err(e) => panic!("accept answered {e}"),
    }
}

/// What an end's half came to, once the half is given up.
struct Done {
    pos: usize,
    finished: bool,
    stopped: bool,
}

impl Half<'_> {
    fn done(self) -> Done {
        Done {
            pos: self.pos,
            finished: self.finished,
            stopped: self.stopped,
        }
    }
}

/// The handshake is over for this end: it stores, or reloads what it stored.
fn settle_end(world: &World, secret: &mut Secret, stored: &mut Vec<u8>, done: &Done) {
    if done.stopped {
        *secret = Secret::load(stored).expect("a stored state loads");
    } else if done.finished {
        assert!(!secret.saved(), "a finished state is a new state");
        let state = secret.save().as_bytes().to_vec();
        assert_eq!(&state[6..38], world.value(done.pos).as_slice());
        assert_eq!(state[1], 1, "a finished secret is proven");
        *stored = state;
    } else {
        assert_eq!(
            secret.save().as_bytes().as_slice(),
            stored.as_slice(),
            "an attempt that did not settle changed the state"
        );
    }
}

/// One handshake. Returns the key each end finished with, the initiator's
/// first.
fn episode(
    world: &mut World,
    init: &mut End,
    resp: &mut End,
    plan: &Plan,
) -> (Option<[u8; 32]>, Option<[u8; 32]>) {
    let End {
        secret: sec_i,
        stored: stored_i,
    } = init;
    let End {
        secret: sec_r,
        stored: stored_r,
    } = resp;
    let (pos_i, pos_r) = (world.pos(stored_i), world.pos(stored_r));

    let f_i = world.fresh("f_i");
    let offer = sec_i.offer(&f_i).expect("a stored state offers");
    if plan.lose_msg1 {
        return (None, None);
    }
    let (f_r, x, rest) = (world.fresh("f_r"), world.fresh("x"), world.fresh("rest"));

    let (att_r, proof_r) = sec_r
        .answer(&f_i, &f_r, &x, &rest)
        .expect("a stored state answers");
    let mut half_r = Half::none(Role::Responder, pos_r, stored_r);
    half_r.x.clone_from(&x);
    half_r.transcript = transcript(&f_i, &f_r, &rest);
    assert_eq!(
        proof_r,
        proof(
            &prk(&world.value(pos_r), &x, &half_r.transcript),
            Role::Responder
        )
    );
    half_r.att = Some(att_r);
    half_r.own = proof_r;
    half_r.outbox = Some(proof_r);
    world.pool.push(proof_r);

    let opened_on = match plan.msg2 {
        Msg2::Delivered => Some(f_r.clone()),
        Msg2::Lost => None,
        Msg2::Stale(_) if world.old_f_r.is_empty() => Some(f_r.clone()),
        Msg2::Stale(n) => Some(world.old_f_r[n % world.old_f_r.len()].clone()),
    };
    world.old_f_r.push(f_r);

    let mut half_i = Half::none(Role::Initiator, pos_i, stored_i);
    if let Some(f) = opened_on {
        let (att_i, proof_i) = offer.open(&f, &x, &rest).expect("an offer opens");
        half_i.x.clone_from(&x);
        half_i.transcript = transcript(&f_i, &f, &rest);
        assert_eq!(
            proof_i,
            proof(
                &prk(&world.value(pos_i), &x, &half_i.transcript),
                Role::Initiator
            )
        );
        half_i.att = Some(att_i);
        half_i.own = proof_i;
        // Released at once: a proof is public, and the network is given more
        // than an honest initiator sends.
        half_i.outbox = Some(proof_i);
        world.pool.push(proof_i);
    } else {
        drop(offer);
    }

    for d in &plan.deliveries {
        let (to, from, stored) = if d.to_initiator {
            (&mut half_i, &half_r, &mut *stored_i)
        } else {
            (&mut half_r, &half_i, &mut *stored_r)
        };
        let p = match d.pick {
            Pick::Honest => match from.outbox {
                Some(p) => p,
                None => continue,
            },
            Pick::Reflect => to.own,
            Pick::Stale(n) => world.pool[n % world.pool.len()],
            Pick::Garbage(n) => h(&[0x66; 32], &n.to_be_bytes()),
        };
        deliver(world, to, stored, &p, d.settle);
    }

    let keys = (half_i.key, half_r.key);
    let (done_i, done_r) = (half_i.done(), half_r.done());
    settle_end(world, sec_i, stored_i, &done_i);
    settle_end(world, sec_r, stored_r, &done_r);
    if let (Some(k_i), Some(k_r)) = keys {
        assert_eq!(k_i, k_r, "two ends finished one session with two keys");
    }
    keys
}

/// A handshake with nothing lost, in the order of FSD-009 §4.4.
fn clean(a_initiates: bool) -> Plan {
    let honest = |to_initiator| Delivery {
        to_initiator,
        pick: Pick::Honest,
        settle: Settle::OneWrite,
    };
    Plan {
        a_initiates,
        lose_msg1: false,
        msg2: Msg2::Delivered,
        // msg2's proof to the initiator, msg4's to the responder, msg5's to
        // an initiator that was waiting.
        deliveries: vec![honest(true), honest(false), honest(true)],
        reload_a: false,
        reload_b: false,
    }
}

/// Run one handshake of `plan` between `a` and `b`, then check the quiet
/// point. Returns the keys (a's first) and the two positions.
fn run(
    world: &mut World,
    a: &mut End,
    b: &mut End,
    plan: &Plan,
) -> (Option<[u8; 32]>, Option<[u8; 32]>, usize, usize) {
    let before = (world.pos(&a.stored), world.pos(&b.stored));
    let (key_a, key_b) = if plan.a_initiates {
        episode(world, a, b, plan)
    } else {
        let (k_b, k_a) = episode(world, b, a, plan);
        (k_a, k_b)
    };
    if plan.reload_a {
        a.secret = Secret::load(&a.stored).expect("a stored state loads");
    }
    if plan.reload_b {
        b.secret = Secret::load(&b.stored).expect("a stored state loads");
    }
    let (pos_a, pos_b) = (world.pos(&a.stored), world.pos(&b.stored));
    assert!(
        pos_a.abs_diff(pos_b) <= 1,
        "at a quiet point the ends are {pos_a} and {pos_b} steps from the trade"
    );
    assert!(
        pos_a >= before.0 && pos_b >= before.1,
        "a stored state went back"
    );
    (key_a, key_b, pos_a, pos_b)
}

// ----------------------------------------- every pattern of losses, 4 handshakes

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Loss {
    Msg1,
    Msg2,
    Msg4,
    Msg5,
    Nothing,
}

const LOSSES: [Loss; 5] = [
    Loss::Msg1,
    Loss::Msg2,
    Loss::Msg4,
    Loss::Msg5,
    Loss::Nothing,
];

fn lossy(a_initiates: bool, loss: Loss) -> Plan {
    let mut plan = clean(a_initiates);
    match loss {
        Loss::Msg1 => plan.lose_msg1 = true,
        Loss::Msg2 => plan.msg2 = Msg2::Lost,
        Loss::Msg4 => plan.deliveries.truncate(1),
        Loss::Msg5 => plan.deliveries.truncate(2),
        Loss::Nothing => {},
    }
    plan
}

/// FSD-009 §4.4 counted in steps: where each end is after a handshake, and
/// whether it finished. `pi` and `pr` are the initiator's and the responder's
/// steps from the trade.
fn model(mut pi: usize, mut pr: usize, loss: Loss) -> (usize, usize, bool, bool) {
    if matches!(loss, Loss::Msg1 | Loss::Msg2) {
        return (pi, pr, false, false);
    }
    // 3. The initiator looks at proof_r.
    let mut i_done = false;
    if pi == pr {
        pi += 1;
        i_done = true;
    } else if pr > pi && pr - pi <= SEARCH {
        pi = pr + 1;
        i_done = true;
    }
    if loss == Loss::Msg4 {
        return (pi, pr, i_done, false);
    }
    // 4. The responder looks at the proof in msg4.
    let mut r_done = false;
    let mut r_moved = false;
    if i_done {
        pr += 1;
        r_done = true;
    } else if pi > pr && pi - pr <= SEARCH {
        pr = pi + 1;
        r_done = true;
        r_moved = true;
    }
    if loss == Loss::Msg5 || !r_moved {
        return (pi, pr, i_done, r_done);
    }
    // 5. The initiator, which was waiting, looks at the proof in msg5.
    (pi + 1, pr, true, true)
}

/// One end as it comes back from its store.
fn reloaded(stored: &[u8]) -> End {
    End {
        secret: Secret::load(stored).expect("a stored state loads"),
        stored: stored.to_vec(),
    }
}

struct Walk {
    world: World,
    leaves: u32,
    furthest_apart: usize,
}

/// From the stored states `a` and `b`: every way the next handshake can go,
/// and from each of those every way the one after can, to four handshakes.
/// `path` is who initiated each handshake so far (`true`: `a`) and what it
/// lost. Each handshake starts from ends that reload what they stored.
fn walk(w: &mut Walk, a: &[u8], b: &[u8], path: &mut Vec<(bool, Loss)>) {
    let (pa, pb) = (w.world.pos(a), w.world.pos(b));
    if let [.., (last_from_a, _)] = path.as_slice() {
        if path.len() == 4 {
            // Whatever was lost, the next handshake repairs it.
            let (mut end_a, mut end_b) = (reloaded(a), reloaded(b));
            let (key_a, key_b, got_a, got_b) =
                run(&mut w.world, &mut end_a, &mut end_b, &clean(!last_from_a));
            assert!(key_a.is_some(), "{path:?}: no key");
            assert_eq!(key_a, key_b, "{path:?}");
            assert_eq!((got_a, got_b), (pa.max(pb) + 1, pa.max(pb) + 1), "{path:?}");
            assert_eq!(
                end_a.stored, end_b.stored,
                "{path:?}: in step, the two ends store one state"
            );
            w.leaves += 1;
            return;
        }
    }
    // After the trade the two ends hold one state, so a first handshake that
    // `b` initiates is the mirror image of one that `a` does.
    let initiators: &[bool] = if path.is_empty() {
        &[true]
    } else {
        &[true, false]
    };
    for &a_initiates in initiators {
        for loss in LOSSES {
            let (want_a, want_b, a_done, b_done) = if a_initiates {
                model(pa, pb, loss)
            } else {
                let (i, r, i_done, r_done) = model(pb, pa, loss);
                (r, i, r_done, i_done)
            };
            path.push((a_initiates, loss));
            let (mut end_a, mut end_b) = (reloaded(a), reloaded(b));
            let (key_a, key_b, got_a, got_b) = run(
                &mut w.world,
                &mut end_a,
                &mut end_b,
                &lossy(a_initiates, loss),
            );
            assert_eq!((got_a, got_b), (want_a, want_b), "{path:?}");
            assert_eq!(key_a.is_some(), a_done, "{path:?}: a finished");
            assert_eq!(key_b.is_some(), b_done, "{path:?}: b finished");
            w.furthest_apart = w.furthest_apart.max(got_a.abs_diff(got_b));
            walk(w, &end_a.stored, &end_b.stored, path);
            path.pop();
        }
    }
}

/// Every pattern of losses (5 points in each of 4 handshakes: 625), under
/// each way of taking the roles (`a` initiates the first handshake, and either
/// end each of the other three: 8, the roles fixed and every way of swapping
/// them). Patterns that begin alike share their first handshakes.
#[test]
fn every_pattern_of_losses_over_four_handshakes() {
    let (world, a, b) = two_ends(&[0x31; 32], &[0xc4; 32]);
    let mut w = Walk {
        world,
        leaves: 0,
        furthest_apart: 0,
    };
    walk(&mut w, &a.stored, &b.stored, &mut Vec::new());
    assert_eq!(w.leaves, 8 * 625);
    assert_eq!(
        w.furthest_apart, 1,
        "a lost msg4 or msg5 leaves the ends one apart"
    );
}

// ------------------------------------------------------------ a random network

fn pick() -> impl Strategy<Value = Pick> {
    prop_oneof![
        6 => Just(Pick::Honest),
        1 => Just(Pick::Reflect),
        2 => any::<usize>().prop_map(Pick::Stale),
        1 => any::<u16>().prop_map(Pick::Garbage),
    ]
}

fn settle() -> impl Strategy<Value = Settle> {
    prop_oneof![
        5 => Just(Settle::OneWrite),
        1 => Just(Settle::StopBeforeWrite),
        2 => Just(Settle::TwoWrites),
        1 => Just(Settle::StopBetweenWrites),
    ]
}

fn delivery() -> impl Strategy<Value = Delivery> {
    (any::<bool>(), pick(), settle()).prop_map(|(to_initiator, pick, settle)| Delivery {
        to_initiator,
        pick,
        settle,
    })
}

fn msg2() -> impl Strategy<Value = Msg2> {
    prop_oneof![
        6 => Just(Msg2::Delivered),
        1 => Just(Msg2::Lost),
        1 => any::<usize>().prop_map(Msg2::Stale),
    ]
}

fn plan() -> impl Strategy<Value = Plan> {
    (
        any::<bool>(),
        prop::bool::weighted(0.1),
        msg2(),
        prop::collection::vec(delivery(), 0..12),
        prop::bool::weighted(0.3),
        prop::bool::weighted(0.3),
    )
        .prop_map(
            |(a_initiates, lose_msg1, msg2, deliveries, reload_a, reload_b)| Plan {
                a_initiates,
                lose_msg1,
                msg2,
                deliveries,
                reload_a,
                reload_b,
            },
        )
}

proptest! {
    /// A network that loses, delays, reorders, repeats and reflects, between
    /// ends that stop and reload. `run` and `deliver` hold the two properties
    /// at every step; here, a handshake with nothing lost must then give both
    /// ends one key and one state.
    #[test]
    fn a_random_network_never_parts_the_ends(
        mine in any::<[u8; 32]>(),
        theirs in any::<[u8; 32]>(),
        plans in prop::collection::vec(plan(), 1..14),
        last_from_a in any::<bool>(),
    ) {
        prop_assume!(mine != theirs);
        let (mut world, mut a, mut b) = two_ends(&mine, &theirs);
        for plan in &plans {
            run(&mut world, &mut a, &mut b, plan);
        }
        let before = (world.pos(&a.stored), world.pos(&b.stored));
        let (key_a, key_b, pos_a, pos_b) = run(&mut world, &mut a, &mut b, &clean(last_from_a));
        prop_assert!(key_a.is_some(), "a clean handshake gave no key");
        prop_assert_eq!(key_a, key_b);
        prop_assert_eq!(pos_a, pos_b);
        prop_assert_eq!(pos_a, before.0.max(before.1) + 1);
        prop_assert_eq!(&a.stored, &b.stored);
    }

    /// Proofs nobody made, in any number, move nothing and confirm nothing,
    /// and the fourth different one closes the attempt.
    #[test]
    fn proofs_nobody_made_move_nothing(
        mine in any::<[u8; 32]>(),
        theirs in any::<[u8; 32]>(),
        bad in prop::collection::vec(any::<[u8; 32]>(), 1..12),
    ) {
        prop_assume!(mine != theirs);
        let (world, mut a, _b) = two_ends(&mine, &theirs);
        let (f_i, f_r, x) = ([1u8; 16], [2u8; 16], [3u8; 32]);
        let (mut att, own) = a.secret.answer(&f_i, &f_r, &x, b"").expect("answer");
        let t = transcript(&f_i, &f_r, b"");
        let good: Vec<Proof> = (0..=SEARCH)
            .map(|k| proof(&prk(&world.value(k), &x, &t), Role::Initiator))
            .collect();
        let mut different: Vec<Proof> = Vec::new();
        for p in &bad {
            prop_assume!(!good.contains(p) && *p != own);
            let want = if different.len() >= usize::from(MAX_TRIES) {
                LinkError::Closed
            } else {
                LinkError::Unconfirmed
            };
            prop_assert_eq!(att.accept(p), Err(want));
            if !different.contains(p) && different.len() < usize::from(MAX_TRIES) {
                different.push(*p);
            }
            prop_assert_eq!(att.save().as_bytes().to_vec(), a.stored.clone());
            prop_assert!(!att.confirmed());
        }
        prop_assert_eq!(att.finish().err(), Some(LinkError::Unconfirmed));
        prop_assert_eq!(a.secret.save().as_bytes().to_vec(), a.stored.clone());
    }

    /// A stored state with any one bit changed does not load, and neither does
    /// one cut short or made longer.
    #[test]
    fn a_changed_stored_state_does_not_load(
        mine in any::<[u8; 32]>(),
        theirs in any::<[u8; 32]>(),
        bit in 0usize..(78 * 8),
        cut in 0usize..78,
        more in prop::collection::vec(any::<u8>(), 1..8),
    ) {
        prop_assume!(mine != theirs);
        let (_, a, _) = two_ends(&mine, &theirs);
        prop_assert!(Secret::load(&a.stored).is_ok());
        let mut flipped = a.stored.clone();
        flipped[bit / 8] ^= 1 << (bit % 8);
        prop_assert_eq!(Secret::load(&flipped).err(), Some(LinkError::Damaged));
        prop_assert_eq!(Secret::load(&a.stored[..cut]).err(), Some(LinkError::Damaged));
        let mut longer = a.stored.clone();
        longer.extend_from_slice(&more);
        prop_assert_eq!(Secret::load(&longer).err(), Some(LinkError::Damaged));
    }

    /// `load` answers every input with a secret or a refusal: it does not
    /// panic, and what it accepts it saves back byte for byte.
    #[test]
    fn load_answers_any_bytes(bytes in prop::collection::vec(any::<u8>(), 0..160)) {
        if let Ok(secret) = Secret::load(&bytes) {
            prop_assert_eq!(secret.save().as_bytes().to_vec(), bytes.clone());
        }
    }

    /// Any 78 bytes under a good check: `load` gives the three refusals of
    /// FSD-009 §3.4 in their order, and loads the rest.
    #[test]
    fn load_refuses_in_the_order_of_the_fsd(
        flags in prop::array::uniform6(prop::sample::select(vec![0u8, 1, 1, 1, 2, 6, 6, 6, 7, 255])),
        layout_good in prop::bool::weighted(0.8),
        value in prop_oneof![1 => Just([0u8; 32]), 5 => any::<[u8; 32]>()],
        round in prop_oneof![3 => Just([0u8; 32]), 2 => any::<[u8; 32]>()],
    ) {
        let mut flags = flags;
        if layout_good {
            flags[0] = 0x06;
        }
        let mut state = flags.to_vec();
        state.extend_from_slice(&value);
        state.extend_from_slice(&round);
        let check = h(&[0x08; 32], &state);
        state.extend_from_slice(&check[..8]);

        let [layout, proven, round_held, settled, strong, frozen] = flags;
        let malformed = layout != 0x06
            || flags[1..].iter().any(|f| *f > 1)
            || (round_held == 1 && settled == 0)
            || (frozen == 1 && (proven == 1 || strong == 1))
            || value == [0u8; 32]
            || (round_held == 1) == (round == [0u8; 32]);
        let unsupported = round_held == 1 || frozen == 1 || strong == 0 || settled == 0;
        let got = Secret::load(&state);
        if malformed {
            prop_assert_eq!(got.err(), Some(LinkError::Malformed));
        } else if unsupported {
            prop_assert_eq!(got.err(), Some(LinkError::Unsupported));
        } else {
            let secret = got.expect("a state of this cut loads");
            prop_assert_eq!(secret.proven(), proven == 1);
            prop_assert!(secret.saved());
            prop_assert_eq!(secret.save().as_bytes().to_vec(), state.clone());
        }
    }
}
