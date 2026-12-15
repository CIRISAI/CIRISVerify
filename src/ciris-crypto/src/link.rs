//! FSD-009 §3: the session part of the **hardened link**.
//!
//! Two devices in one room trade 32 bytes ([`Secret::trade`]). After that,
//! every session between them runs one attempt under the secret, and the
//! secret steps forward when the attempt is finished. This module is that
//! session part and nothing else: no rounds, no clear, no wire, no storage.
//! `FSD/FSD-009_HARDENED_LINK.md` is normative for it.
//!
//! It is a port of the session part of the reference, `cirislink.rs` in
//! `CIRISAI/CIRISLock` at commit `f3b78bf` (link version 10). **It has not
//! survived outside attack.**
//!
//! ```text
//! H(k, m) is HMAC-SHA256 under a 32-byte key k.  v is the secret's value.
//!
//! step          v'    = H(v, 01)
//! kx                  = H(v, 03 ‖ 00)              00: a session
//! mid                 = H(kx, x)                   x is the whole message
//! prk                 = H(mid, 04 ‖ transcript)
//! proof               = H(prk, 11 ‖ role)          role: 01 the initiator, 02 the responder
//! session key   K_L   = H(prk, 10)
//!
//! transcript          = u64_be(len f_i) ‖ f_i ‖ u64_be(len f_r) ‖ f_r ‖ the caller's part
//! a state's check     = the first 8 bytes of H(32 bytes of 08, the 70 bytes before it)
//! ```
//!
//! ## The calls
//!
//! The end that offers is the initiator; no caller chooses a role.
//!
//! ```text
//! initiator                                   responder
//! offer  = secret.offer(f_i)        f_i  →
//!                                             (attempt, proof_r) = secret.answer(f_i, f_r, x, part)
//!                                   ←  f_r, proof_r
//! (attempt, proof_i) = offer.open(f_r, x, part)
//! attempt.accept(proof_r)           proof_i  →
//!                                             attempt.accept(proof_i)
//! attempt.finish()                            attempt.finish()
//! ```
//!
//! An [`Offer`] and an [`Attempt`] each hold `&mut` to their [`Secret`], so one
//! secret in memory has one half at a time and an attempt finishes on no other
//! secret. Dropping either gives the half up.
//!
//! ## The owning form
//!
//! A half that must outlive one call (a handshake holds it across messages)
//! takes the owning form: [`Secret::into_offer`] and [`Secret::into_answer`]
//! take a boxed secret, and [`OwnedOffer`] and [`OwnedAttempt`] own it. Each
//! step is the borrowing form's step on the same state, so the two give the
//! same proofs, keys and states. The rule is the same: the half owns its one
//! secret, so a secret has one half at a time and an attempt finishes on no
//! other secret. Where the borrowing form would drop the half, the owning form
//! hands the secret back ([`OwnedOffer::give_up`], [`OwnedAttempt::give_up`],
//! [`Refusal::into_secret`]), still in the one allocation it was boxed in.
//!
//! ## What the caller must do, and this module cannot check
//!
//! - `x` is an output the exchange derives for this use alone, at least
//!   [`MIN_X`] bytes, uniform to whoever did not run the exchange.
//! - Each end gives every attempt fresh bytes of its own: at least
//!   [`MIN_FRESH`], drawn at random when the offer or the answer is made, and
//!   known to nobody before they are sent. Fresh bytes are never used twice.
//! - An end answers a given offer's fresh bytes once, and an initiator looks
//!   only at proofs made for the attempt its half was opened on.
//! - Whenever a secret's state changes, what [`Secret::save`] returns is stored
//!   durably before anything made under the new state is sent or used: after
//!   [`Secret::trade`]; when [`Attempt::accept`] has moved the secret, before
//!   the new proof is sent; and when [`Attempt::finish`] returns, before the
//!   key is used. [`Secret::offer`] and [`Secret::answer`] refuse a state that
//!   [`Secret::save`] has not handed out since it changed
//!   ([`LinkError::Unsaved`]). Whether it was stored, this module cannot see.
//! - A saved state is the secret. It is never copied to a backup, is loaded
//!   into one live [`Secret`] at a time, and one older than the newest stored
//!   is never loaded.
//!
//! ## Hardening (FSD-009 §3.5)
//!
//! - **Comparisons.** A proof is compared with each of the five candidates in
//!   constant time (`subtle`). Every candidate is computed and compared whether
//!   or not an earlier one matched, and the one that matched is chosen with no
//!   branch on a secret.
//! - **Wiping.** The value, `kx`, `mid`, `prk`, the session key, `x` and every
//!   saved state are zeroized when replaced or dropped. A saved state is a
//!   fixed array ([`SavedState`]), never a growable buffer. The transcript,
//!   fresh bytes and proofs are not secret and are not wiped.
//! - **No panics.** The module denies `unwrap`, `expect`, `panic!` and indexing
//!   that can fail, by lint.
//! - **No randomness, clock or I/O in the core.** Fresh bytes and trade halves
//!   are inputs. With the `random` feature, `fresh_random`,
//!   `trade_half_random` and `Secret::offer_random` draw from the
//!   health-latched RNG facade.
//! - **No copies.** A [`Secret`], an [`Offer`] and an [`Attempt`] are not
//!   `Clone`, print nothing secret in `Debug`, and have no encoding but
//!   [`Secret::save`] and [`Secret::load`].
//!
//! Not given: the copies a compiler leaves in registers and on the stack, the
//! state the hash functions keep while they run, and the copies an operating
//! system makes (swap, a hibernation image, a crash dump).
//!
//! ## Where the port differs from the reference (FSD-009 §3.6)
//!
//! - **Only sessions.** Kind `0x00` only. No round, no clear.
//! - **Five trial values, not twenty.** The other fifteen are for a held round,
//!   and no state of this cut holds one.
//! - **[`LinkError::Unsupported`]** on load: a well-formed state this cut does
//!   not run (a round held, frozen, not strong, or not settled).
//! - **Its own SHA-256 is not ported.** This module uses the `sha2` and `hmac`
//!   crates.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing
)]

#[allow(unused_imports)]
use crate::prelude::*;

use core::cell::Cell;

use hmac::digest::Key;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

/// How many values after its own an end tries. Lost messages put two ends at
/// most one apart; the rest is margin.
pub const SEARCH: usize = 4;
/// Different proofs an attempt refuses before it closes. A proof it has
/// already refused, and its own proof sent back to it, are refused again and
/// are not counted.
pub const MAX_TRIES: u8 = 4;
/// Fewest bytes an exchange may give as `x`.
pub const MIN_X: usize = 32;
/// Fewest fresh bytes an end gives an attempt.
pub const MIN_FRESH: usize = 16;
/// Bytes of a saved state.
pub const STATE: usize = 78;
/// The number of the stored layout, a saved state's first byte.
pub const LAYOUT: u8 = 0x06;
/// Bytes of a secret's value, of a proof and of a session key.
pub const VALUE_LEN: usize = 32;
/// Bytes the `*_random` wrappers draw as one end's fresh bytes.
pub const FRESH_RANDOM_LEN: usize = 32;

/// Bytes of a saved state before its check.
const STATE_BODY: usize = 70;
/// Bytes of a saved state's check.
const CHECK_LEN: usize = STATE - STATE_BODY;
/// Bytes of a saved state's flags, layout byte included.
const FLAGS_LEN: usize = 6;

const T_STEP: u8 = 0x01;
const T_KX: u8 = 0x03;
const T_PRK: u8 = 0x04;
const T_KEY: u8 = 0x10;
const T_PROOF: u8 = 0x11;
/// The kind of an ordinary session, the only kind of this cut.
const KIND_SESSION: u8 = 0x00;
/// The key of a stored state's check: public, and used for nothing else.
const K_STATE: [u8; VALUE_LEN] = [0x08; VALUE_LEN];

type HmacSha256 = Hmac<Sha256>;

/// A proof: `H(prk, 11 ‖ role)`. Not secret; it is sent in the clear.
pub type Proof = [u8; VALUE_LEN];

/// Every refusal of the session part. Each has a stable
/// [`code`](Self::code), the name the known-answer file uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LinkError {
    /// The proof matches no value this end can reach, or the attempt is not
    /// confirmed. Nothing in the secret has changed.
    #[error("link: unconfirmed")]
    Unconfirmed,
    /// This attempt has refused [`MAX_TRIES`] different proofs.
    #[error("link: attempt closed")]
    Closed,
    /// The bytes do not have the shape asked for: two equal trade strings,
    /// fresh bytes under [`MIN_FRESH`], an `x` under [`MIN_X`], or a stored
    /// state of a shape no `save` gives.
    #[error("link: malformed")]
    Malformed,
    /// A stored state whose check fails, or of another length: storage
    /// damaged it or wrote it in part.
    #[error("link: stored state damaged")]
    Damaged,
    /// A well-formed stored state this cut does not run: a round held,
    /// frozen, not strong, or not settled.
    #[error("link: stored state unsupported")]
    Unsupported,
    /// The state has changed since `save` last handed it out: save it, store
    /// it, then open.
    #[error("link: state not saved")]
    Unsaved,
    /// The health-latched RNG refused to draw (`*_random` wrappers only).
    #[error("link: RNG unavailable")]
    RngUnavailable,
}

impl LinkError {
    /// The stable refusal name.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Unconfirmed => "unconfirmed",
            Self::Closed => "closed",
            Self::Malformed => "malformed",
            Self::Damaged => "damaged",
            Self::Unsupported => "unsupported",
            Self::Unsaved => "unsaved",
            Self::RngUnavailable => "rng_unavailable",
        }
    }
}

/// Which end of an attempt this is. The calls fix it: the end that offered is
/// the initiator, the end that answered is the responder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The end that offered.
    Initiator,
    /// The end that answered.
    Responder,
}

impl Role {
    /// The role's byte in a proof: `01` the initiator, `02` the responder.
    #[must_use]
    pub const fn byte(self) -> u8 {
        match self {
            Self::Initiator => 0x01,
            Self::Responder => 0x02,
        }
    }

    /// The far end's role.
    #[must_use]
    pub const fn other(self) -> Self {
        match self {
            Self::Initiator => Self::Responder,
            Self::Responder => Self::Initiator,
        }
    }
}

// ----------------------------------------------------------------- derivations

/// `H(k, m)`: HMAC-SHA256 under a 32-byte key, over `parts` joined end to end.
///
/// A 32-byte key is shorter than SHA-256's 64-byte block, and HMAC pads such a
/// key with zeros. The padded block is built here, so the constructor that
/// takes a whole block is used and nothing in this function can fail.
fn h(key: &[u8; VALUE_LEN], parts: &[&[u8]]) -> Zeroizing<[u8; VALUE_LEN]> {
    let mut block = Key::<HmacSha256>::default();
    for (b, k) in block.iter_mut().zip(key.iter()) {
        *b = *k;
    }
    let mut mac = <HmacSha256 as Mac>::new(&block);
    block.as_mut_slice().zeroize();
    for part in parts {
        mac.update(part);
    }
    let mut tag = mac.finalize().into_bytes();
    let mut out = Zeroizing::new([0u8; VALUE_LEN]);
    for (o, t) in out.iter_mut().zip(tag.iter()) {
        *o = *t;
    }
    tag.as_mut_slice().zeroize();
    out
}

/// `v' = H(v, 01)`.
fn step(v: &[u8; VALUE_LEN]) -> Zeroizing<[u8; VALUE_LEN]> {
    h(v, &[&[T_STEP]])
}

/// `kx = H(v, 03 ‖ 00)`: the key under which `x` is taken in. `x` is not in it.
fn kx(v: &[u8; VALUE_LEN]) -> Zeroizing<[u8; VALUE_LEN]> {
    h(v, &[&[T_KX, KIND_SESSION]])
}

/// `mid = H(kx, x)`: the one call where the secret meets `x`. Its message is
/// `x` and nothing else.
fn mid(v: &[u8; VALUE_LEN], x: &[u8]) -> Zeroizing<[u8; VALUE_LEN]> {
    let k = kx(v);
    h(&k, &[x])
}

/// `prk = H(mid, 04 ‖ transcript)`.
fn prk(mid: &[u8; VALUE_LEN], transcript: &[u8]) -> Zeroizing<[u8; VALUE_LEN]> {
    h(mid, &[&[T_PRK], transcript])
}

/// `prk` under the value `v`.
fn prk_under(v: &[u8; VALUE_LEN], x: &[u8], transcript: &[u8]) -> Zeroizing<[u8; VALUE_LEN]> {
    let m = mid(v, x);
    prk(&m, transcript)
}

/// `proof = H(prk, 11 ‖ role)`.
fn proof_of(prk: &[u8; VALUE_LEN], role: Role) -> Proof {
    *h(prk, &[&[T_PROOF, role.byte()]])
}

/// `K_L = H(prk, 10)`.
fn session_key(prk: &[u8; VALUE_LEN]) -> Zeroizing<[u8; VALUE_LEN]> {
    h(prk, &[&[T_KEY]])
}

/// The transcript an attempt's proofs are over: the initiator's fresh bytes,
/// the responder's, each after its length in 8 bytes, then the caller's part,
/// which has no length before it.
fn whole_transcript(initiator: &[u8], responder: &[u8], rest: &[u8]) -> Vec<u8> {
    let mut t = Vec::with_capacity(
        16usize
            .saturating_add(initiator.len())
            .saturating_add(responder.len())
            .saturating_add(rest.len()),
    );
    for part in [initiator, responder] {
        // `usize` is at most 64 bits on every target this crate builds for.
        let len = u64::try_from(part.len()).unwrap_or(u64::MAX);
        t.extend_from_slice(&len.to_be_bytes());
        t.extend_from_slice(part);
    }
    t.extend_from_slice(rest);
    t
}

/// The check of a stored state: the first 8 bytes of `H(K_STATE, body)`.
fn state_check(body: &[u8; STATE_BODY]) -> [u8; CHECK_LEN] {
    let mac = h(&K_STATE, &[body]);
    let mut check = [0u8; CHECK_LEN];
    for (c, m) in check.iter_mut().zip(mac.iter()) {
        *c = *m;
    }
    check
}

/// Whether 32 bytes are all zero, in constant time.
fn all_zero(b: &[u8; VALUE_LEN]) -> bool {
    bool::from(b.ct_eq(&[0u8; VALUE_LEN]))
}

// ------------------------------------------------------------------ the secret

/// The 78 bytes [`Secret::save`] hands out. **It is the secret**: keep it as
/// the secret is kept, never in a backup. Zeroized on drop, not `Clone`, and
/// `Debug` prints none of it.
pub struct SavedState(Zeroizing<[u8; STATE]>);

impl SavedState {
    /// The 78 bytes to store.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; STATE] {
        &self.0
    }
}

impl core::fmt::Debug for SavedState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SavedState(..)")
    }
}

/// A session key, `K_L = H(prk, 10)`. Zeroized on drop, not `Clone`, and
/// `Debug` prints none of it. **Store the secret before using it.**
pub struct SessionKey(Zeroizing<[u8; VALUE_LEN]>);

impl SessionKey {
    /// The 32 key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; VALUE_LEN] {
        &self.0
    }
}

impl core::fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SessionKey(..)")
    }
}

/// What two devices hold for each other: one value, never a table. Nothing a
/// message carries picks key material from it.
///
/// Not `Clone`. `Debug` prints the flags and never the value. The value is
/// zeroized on drop.
pub struct Secret {
    value: Zeroizing<[u8; VALUE_LEN]>,
    /// An attempt has confirmed and finished under this secret: some device
    /// holds the same value.
    proven: bool,
    /// The state as it stands was handed out by `save`, or came from `load`.
    saved: Cell<bool>,
}

impl core::fmt::Debug for Secret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Secret")
            .field("proven", &self.proven)
            .field("saved", &self.saved.get())
            .finish_non_exhaustive()
    }
}

impl Secret {
    /// Two devices in one room. Each gives 32 bytes; the secret is their XOR.
    /// The bytes must be random and must reach nobody else. The state is not
    /// proven, settled and strong, and is not yet saved.
    ///
    /// # Errors
    ///
    /// [`LinkError::Malformed`] when the two strings are equal: they give no
    /// secret.
    pub fn trade(mine: &[u8; VALUE_LEN], theirs: &[u8; VALUE_LEN]) -> Result<Self, LinkError> {
        let mut value = Zeroizing::new([0u8; VALUE_LEN]);
        for ((v, m), t) in value.iter_mut().zip(mine.iter()).zip(theirs.iter()) {
            *v = m ^ t;
        }
        if all_zero(&value) {
            return Err(LinkError::Malformed);
        }
        Ok(Self {
            value,
            proven: false,
            saved: Cell::new(false),
        })
    }

    /// One attempt has confirmed under this secret and been finished. That
    /// says some device holds the same value.
    #[must_use]
    pub const fn proven(&self) -> bool {
        self.proven
    }

    /// The secret was traded at contact. Every secret of this cut is.
    #[must_use]
    #[allow(clippy::unused_self)]
    pub const fn strong(&self) -> bool {
        true
    }

    /// The state as it stands was handed out by [`Self::save`], or came from
    /// [`Self::load`].
    #[must_use]
    pub fn saved(&self) -> bool {
        self.saved.get()
    }

    /// The initiator's half of a session, from the moment its fresh bytes
    /// exist. `fresh` must be drawn at random now and known to nobody before
    /// it is sent; it is what this end sends to ask for the session. No proof
    /// is made yet. The offer borrows the secret until it is opened or
    /// dropped.
    ///
    /// # Errors
    ///
    /// [`LinkError::Malformed`] when `fresh` is under [`MIN_FRESH`] bytes, then
    /// [`LinkError::Unsaved`] when the state has changed since `save` last
    /// handed it out.
    pub fn offer(&mut self, fresh: &[u8]) -> Result<Offer<'_>, LinkError> {
        self.may_offer(fresh)?;
        Ok(Offer {
            s: self,
            fresh: fresh.to_vec(),
        })
    }

    /// The refusals of [`Self::offer`], in its order.
    fn may_offer(&self, fresh: &[u8]) -> Result<(), LinkError> {
        if fresh.len() < MIN_FRESH {
            return Err(LinkError::Malformed);
        }
        if !self.saved.get() {
            return Err(LinkError::Unsaved);
        }
        Ok(())
    }

    /// The refusals of [`Self::answer`], in its order.
    fn may_answer(&self, theirs: &[u8], mine: &[u8], x: &[u8]) -> Result<(), LinkError> {
        if theirs.len() < MIN_FRESH || mine.len() < MIN_FRESH || x.len() < MIN_X {
            return Err(LinkError::Malformed);
        }
        if !self.saved.get() {
            return Err(LinkError::Unsaved);
        }
        Ok(())
    }

    /// The responder's half of a session: answer an offer. `theirs` is the
    /// offer's fresh bytes; `mine` must be drawn at random now and known to
    /// nobody before it is sent; `x` is what the exchange gave both ends;
    /// `rest` is the caller's part of the transcript. Returns the attempt and
    /// this end's proof under its current value, to send with `mine`.
    ///
    /// # Errors
    ///
    /// [`LinkError::Malformed`] when `theirs` or `mine` is under
    /// [`MIN_FRESH`] bytes or `x` is under [`MIN_X`], then
    /// [`LinkError::Unsaved`] when the state has changed since `save` last
    /// handed it out.
    pub fn answer(
        &mut self,
        theirs: &[u8],
        mine: &[u8],
        x: &[u8],
        rest: &[u8],
    ) -> Result<(Attempt<'_>, Proof), LinkError> {
        self.may_answer(theirs, mine, x)?;
        let transcript = whole_transcript(theirs, mine, rest);
        Ok(self.start(Role::Responder, x, transcript))
    }

    /// Open an attempt under the current value and make this end's proof.
    fn start(&mut self, role: Role, x: &[u8], transcript: Vec<u8>) -> (Attempt<'_>, Proof) {
        let (core, proof) = Core::start(self, role, x, transcript);
        (Attempt { s: self, core }, proof)
    }

    /// The whole durable state, [`STATE`] bytes, and marks the state as
    /// handed out. Storing it durably before anything made under the new
    /// state is sent or used is the caller's. Its last 8 bytes are a check
    /// against accidents; the check's key is public, so it is no defence
    /// against anyone who can write the store.
    #[must_use]
    pub fn save(&self) -> SavedState {
        let mut out = Zeroizing::new([0u8; STATE]);
        // proven, a round is held (0), settled (1), strong (1), frozen (0)
        let flags: [u8; FLAGS_LEN] = [LAYOUT, u8::from(self.proven), 0, 1, 1, 0];
        // The held round's value stays all zero in this cut.
        for (o, b) in out.iter_mut().zip(flags.iter().chain(self.value.iter())) {
            *o = *b;
        }
        if let Some((body, _)) = out.split_first_chunk::<STATE_BODY>() {
            let check = state_check(body);
            for (o, c) in out.iter_mut().skip(STATE_BODY).zip(check.iter()) {
                *o = *c;
            }
        }
        self.saved.set(true);
        SavedState(out)
    }

    /// Load a stored state. It refuses, in this order:
    ///
    /// 1. [`LinkError::Damaged`]: a length other than [`STATE`], or a check
    ///    that fails.
    /// 2. [`LinkError::Malformed`]: a shape no `save` gives: a layout byte
    ///    other than [`LAYOUT`], a flag above 1, a round held by a state that
    ///    is not settled, frozen together with proven or strong, a value of
    ///    all zeros, or a round flag that disagrees with whether the round's
    ///    bytes are all zeros.
    /// 3. [`LinkError::Unsupported`]: a well-formed state this cut does not
    ///    run: a round held, frozen, not strong, or not settled.
    ///
    /// A state that is refused is never to be read as no secret.
    ///
    /// # Errors
    ///
    /// As listed.
    pub fn load(state: &[u8]) -> Result<Self, LinkError> {
        let Ok(state) = <&[u8; STATE]>::try_from(state) else {
            return Err(LinkError::Damaged);
        };
        let Some((body, check)) = state.split_first_chunk::<STATE_BODY>() else {
            return Err(LinkError::Damaged);
        };
        // The check guards against accidents only; its key is public.
        if !bool::from(state_check(body).ct_eq(check)) {
            return Err(LinkError::Damaged);
        }
        let Some((flags, rest)) = body.split_first_chunk::<FLAGS_LEN>() else {
            return Err(LinkError::Damaged);
        };
        let Some((value, rest)) = rest.split_first_chunk::<VALUE_LEN>() else {
            return Err(LinkError::Damaged);
        };
        let Some((round, _)) = rest.split_first_chunk::<VALUE_LEN>() else {
            return Err(LinkError::Damaged);
        };
        let [layout, proven, round_held, settled, strong, frozen] = *flags;
        // A round is held only by an end that is settled.
        if layout != LAYOUT
            || [proven, round_held, settled, strong, frozen]
                .iter()
                .any(|f| *f > 1)
            || (round_held == 1 && settled == 0)
        {
            return Err(LinkError::Malformed);
        }
        // Only a first round's value that is not proven is frozen.
        if frozen == 1 && (proven == 1 || strong == 1) {
            return Err(LinkError::Malformed);
        }
        // An all-zero value is a wiped one; a round is held exactly when flagged.
        if all_zero(value) || (round_held == 1) == all_zero(round) {
            return Err(LinkError::Malformed);
        }
        if round_held == 1 || frozen == 1 || strong == 0 || settled == 0 {
            return Err(LinkError::Unsupported);
        }
        Ok(Self {
            value: Zeroizing::new(*value),
            proven: proven == 1,
            saved: Cell::new(true),
        })
    }
}

// ------------------------------------------------------------------- the halves

/// The initiator's half of an attempt before the far end has answered: its
/// fresh bytes, and the secret it borrows. Dropping an offer gives the attempt
/// up for good: its fresh bytes are never used again.
///
/// Not `Clone`; `Debug` prints nothing of the secret.
pub struct Offer<'a> {
    s: &'a mut Secret,
    fresh: Vec<u8>,
}

impl core::fmt::Debug for Offer<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Offer { .. }")
    }
}

impl<'a> Offer<'a> {
    /// The fresh bytes this offer was made with, to send to the far end.
    #[must_use]
    pub fn fresh(&self) -> &[u8] {
        &self.fresh
    }

    /// The far end answered this offer with `theirs`, its fresh bytes. Opens
    /// the session and returns the attempt and this end's proof under its
    /// current value. `x` and `rest` are as for [`Secret::answer`]. An offer
    /// is opened once; a refusal here ends the offer.
    ///
    /// # Errors
    ///
    /// [`LinkError::Malformed`] when `theirs` is under [`MIN_FRESH`] bytes or
    /// `x` is under [`MIN_X`].
    pub fn open(
        self,
        theirs: &[u8],
        x: &[u8],
        rest: &[u8],
    ) -> Result<(Attempt<'a>, Proof), LinkError> {
        if theirs.len() < MIN_FRESH || x.len() < MIN_X {
            return Err(LinkError::Malformed);
        }
        let Self { s, fresh } = self;
        let transcript = whole_transcript(&fresh, theirs, rest);
        Ok(s.start(Role::Initiator, x, transcript))
    }
}

/// One try at a session, with both ends' fresh bytes in it. It borrows its
/// secret, so one secret has one attempt at a time and an attempt can be
/// finished on no other secret. Dropping it gives the attempt up.
///
/// Not `Clone`; `Debug` prints nothing secret. `prk` and `x` are zeroized on
/// drop.
pub struct Attempt<'a> {
    s: &'a mut Secret,
    core: Core,
}

impl core::fmt::Debug for Attempt<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.core.debug("Attempt", f)
    }
}

/// What an attempt holds beside its secret. The borrowing [`Attempt`] and the
/// owning [`OwnedAttempt`] are each one of these with their secret, and every
/// step of either is a step of this, so the two give the same proofs, keys
/// and states.
struct Core {
    role: Role,
    transcript: Vec<u8>,
    x: Zeroizing<Vec<u8>>,
    prk: Zeroizing<[u8; VALUE_LEN]>,
    confirmed: bool,
    tries: u8,
    /// The proofs this attempt has refused: the first `tries` are set.
    refused: [Proof; MAX_TRIES as usize],
}

impl Core {
    /// Open an attempt under `s`'s current value and make this end's proof.
    fn start(s: &Secret, role: Role, x: &[u8], transcript: Vec<u8>) -> (Self, Proof) {
        let prk = prk_under(&s.value, x, &transcript);
        let proof = proof_of(&prk, role);
        (
            Self {
                role,
                transcript,
                x: Zeroizing::new(x.to_vec()),
                prk,
                confirmed: false,
                tries: 0,
                refused: [[0u8; VALUE_LEN]; MAX_TRIES as usize],
            },
            proof,
        )
    }

    const fn closed(&self) -> bool {
        !self.confirmed && self.tries >= MAX_TRIES
    }

    fn debug(&self, name: &str, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct(name)
            .field("role", &self.role)
            .field("confirmed", &self.confirmed)
            .field("tries", &self.tries)
            .finish_non_exhaustive()
    }

    /// [`Attempt::accept`], on the secret `s` this attempt was opened on.
    fn accept(&mut self, s: &mut Secret, theirs: &Proof) -> Result<Accepted, LinkError> {
        if self.confirmed {
            return Ok(Accepted::Confirmed);
        }
        if self.tries >= MAX_TRIES {
            return Err(LinkError::Closed);
        }
        // Nothing this attempt holds changes until a proof matches, so a proof
        // it refused once it refuses again, and its own proof sent back to it
        // matches nothing. Proofs are public; these comparisons hide nothing.
        let mut seen = Choice::from(0u8);
        for refused in self.refused.iter().take(usize::from(self.tries)) {
            seen |= refused.ct_eq(theirs);
        }
        seen |= proof_of(&self.prk, self.role).ct_eq(theirs);
        if bool::from(seen) {
            return Err(LinkError::Unconfirmed);
        }

        let want = self.role.other();
        let own = proof_of(&self.prk, want).ct_eq(theirs);

        // The SEARCH values that follow this end's own. All are computed and
        // compared; the first that matched is kept by a constant-time select.
        let mut found = Choice::from(0u8);
        let mut hit_value = Zeroizing::new([0u8; VALUE_LEN]);
        let mut hit_prk = Zeroizing::new([0u8; VALUE_LEN]);
        let mut v = Zeroizing::new(*s.value);
        for _ in 0..SEARCH {
            let next = step(&v);
            *v = *next;
            let p = prk_under(&v, &self.x, &self.transcript);
            let take = proof_of(&p, want).ct_eq(theirs) & !found;
            select_into(&mut hit_value, &v, take);
            select_into(&mut hit_prk, &p, take);
            found |= take;
        }

        // Whether a proof matched, and whether this end moved, is shown by
        // what this end sends next; which later value matched is not.
        if bool::from(own) {
            self.confirmed = true;
            return Ok(Accepted::Confirmed);
        }
        if bool::from(found) {
            *s.value = *hit_value;
            *self.prk = *hit_prk;
            self.confirmed = true;
            s.saved.set(false);
            return Ok(Accepted::Moved(proof_of(&self.prk, self.role)));
        }
        if let Some(slot) = self.refused.get_mut(usize::from(self.tries)) {
            *slot = *theirs;
        }
        self.tries = self.tries.saturating_add(1);
        Err(LinkError::Unconfirmed)
    }

    /// [`Attempt::finish`], on the secret `s` this attempt was opened on.
    fn finish(&self, s: &mut Secret) -> Result<SessionKey, LinkError> {
        if !self.confirmed {
            return Err(LinkError::Unconfirmed);
        }
        let key = session_key(&self.prk);
        let next = step(&s.value);
        *s.value = *next;
        s.proven = true;
        s.saved.set(false);
        Ok(SessionKey(key))
    }
}

/// What [`Attempt::accept`] found in a proof that matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Accepted {
    /// The far end holds this end's value. The attempt is confirmed and
    /// nothing has changed in the secret.
    Confirmed,
    /// The far end was ahead. This end **has moved** to its value, the attempt
    /// is confirmed, and this is this end's proof under the new value. Save,
    /// store, then send it.
    Moved(Proof),
}

impl Attempt<'_> {
    /// This end's role in the attempt.
    #[must_use]
    pub const fn role(&self) -> Role {
        self.core.role
    }

    /// A proof has matched.
    #[must_use]
    pub const fn confirmed(&self) -> bool {
        self.core.confirmed
    }

    /// The attempt has refused [`MAX_TRIES`] different proofs and is not
    /// confirmed: every later [`Self::accept`] is [`LinkError::Closed`].
    #[must_use]
    pub const fn closed(&self) -> bool {
        self.core.closed()
    }

    /// The secret's state as it stands now, for storing after
    /// [`Self::accept`] has moved it.
    #[must_use]
    pub fn save(&self) -> SavedState {
        self.s.save()
    }

    /// Look at the far end's proof. It is tried under this end's own value
    /// and under the [`SEARCH`] values that follow it. Every candidate is
    /// computed and compared whether or not an earlier one matched.
    ///
    /// - [`Accepted::Confirmed`]: the far end holds this end's value.
    /// - [`Accepted::Moved`]: the far end was ahead, and this end has moved to
    ///   its value. From then on the attempt's proof and its session key are
    ///   made under the value it moved to.
    ///
    /// On a confirmed attempt every later call is [`Accepted::Confirmed`] and
    /// looks at nothing.
    ///
    /// # Errors
    ///
    /// - [`LinkError::Unconfirmed`]: no match. Nothing in the secret has
    ///   changed. The attempt has counted the proof, unless it had refused the
    ///   same one before or the proof is this end's own sent back.
    /// - [`LinkError::Closed`]: the attempt had already refused [`MAX_TRIES`]
    ///   different proofs. It looks at nothing.
    pub fn accept(&mut self, theirs: &Proof) -> Result<Accepted, LinkError> {
        self.core.accept(self.s, theirs)
    }

    /// End a confirmed attempt and move the secret on by one step. Returns the
    /// session key, replaces the value by its step, overwrites the old value
    /// and marks the state proven. **Store the secret before using the key.**
    ///
    /// # Errors
    ///
    /// [`LinkError::Unconfirmed`] when the attempt is not confirmed. It moves
    /// nothing further than [`Self::accept`] already has, and the attempt is
    /// given up.
    pub fn finish(self) -> Result<SessionKey, LinkError> {
        self.core.finish(self.s)
    }
}

/// `dst = src` where `take` is set, with no branch on `take`.
fn select_into(dst: &mut [u8; VALUE_LEN], src: &[u8; VALUE_LEN], take: Choice) {
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        d.conditional_assign(s, take);
    }
}

// ------------------------------------------------------------- the owning form

/// A refusal of the owning form: what was refused, and the secret, handed
/// back as it was before the call. `Debug` prints the refusal and nothing of
/// the secret.
pub struct Refusal {
    error: LinkError,
    secret: Box<Secret>,
}

impl Refusal {
    /// What was refused.
    #[must_use]
    pub const fn error(&self) -> LinkError {
        self.error
    }

    /// The secret, handed back.
    #[must_use]
    pub fn into_secret(self) -> Box<Secret> {
        self.secret
    }
}

impl core::fmt::Debug for Refusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Refusal")
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

impl Secret {
    /// [`Self::offer`] in the owning form: the offer owns the secret, so it can
    /// be kept across messages. The secret stays in one allocation while it is
    /// held; [`OwnedOffer::give_up`] hands it back.
    ///
    /// # Errors
    ///
    /// As [`Self::offer`], with the secret handed back unchanged.
    pub fn into_offer(self: Box<Self>, fresh: &[u8]) -> Result<OwnedOffer, Refusal> {
        if let Err(error) = self.may_offer(fresh) {
            return Err(Refusal {
                error,
                secret: self,
            });
        }
        Ok(OwnedOffer {
            s: self,
            fresh: fresh.to_vec(),
        })
    }

    /// [`Self::answer`] in the owning form: the attempt owns the secret.
    ///
    /// # Errors
    ///
    /// As [`Self::answer`], with the secret handed back unchanged.
    pub fn into_answer(
        self: Box<Self>,
        theirs: &[u8],
        mine: &[u8],
        x: &[u8],
        rest: &[u8],
    ) -> Result<(OwnedAttempt, Proof), Refusal> {
        if let Err(error) = self.may_answer(theirs, mine, x) {
            return Err(Refusal {
                error,
                secret: self,
            });
        }
        let transcript = whole_transcript(theirs, mine, rest);
        let (core, proof) = Core::start(&self, Role::Responder, x, transcript);
        Ok((OwnedAttempt { s: self, core }, proof))
    }
}

/// [`Offer`] in the owning form: the initiator's half before the far end has
/// answered, owning its secret. Opened once; [`Self::give_up`] ends it and
/// hands the secret back, and its fresh bytes are never used again.
///
/// Not `Clone`; `Debug` prints nothing of the secret.
pub struct OwnedOffer {
    s: Box<Secret>,
    fresh: Vec<u8>,
}

impl core::fmt::Debug for OwnedOffer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("OwnedOffer { .. }")
    }
}

impl OwnedOffer {
    /// The fresh bytes this offer was made with, to send to the far end.
    #[must_use]
    pub fn fresh(&self) -> &[u8] {
        &self.fresh
    }

    /// [`Offer::open`] in the owning form.
    ///
    /// # Errors
    ///
    /// As [`Offer::open`]. A refusal ends the offer and hands the secret back
    /// unchanged.
    pub fn open(
        self,
        theirs: &[u8],
        x: &[u8],
        rest: &[u8],
    ) -> Result<(OwnedAttempt, Proof), Refusal> {
        let Self { s, fresh } = self;
        if theirs.len() < MIN_FRESH || x.len() < MIN_X {
            return Err(Refusal {
                error: LinkError::Malformed,
                secret: s,
            });
        }
        let transcript = whole_transcript(&fresh, theirs, rest);
        let (core, proof) = Core::start(&s, Role::Initiator, x, transcript);
        Ok((OwnedAttempt { s, core }, proof))
    }

    /// End the offer unopened and hand the secret back. Nothing in it has
    /// changed.
    #[must_use]
    pub fn give_up(self) -> Box<Secret> {
        self.s
    }
}

/// [`Attempt`] in the owning form: one try at a session that owns its secret,
/// so it can be kept across messages and finishes on no other secret. Each
/// step is the step of [`Attempt`] of the same name.
///
/// Not `Clone`; `Debug` prints nothing secret. `prk` and `x` are zeroized on
/// drop.
pub struct OwnedAttempt {
    s: Box<Secret>,
    core: Core,
}

impl core::fmt::Debug for OwnedAttempt {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.core.debug("OwnedAttempt", f)
    }
}

impl OwnedAttempt {
    /// This end's role in the attempt.
    #[must_use]
    pub const fn role(&self) -> Role {
        self.core.role
    }

    /// A proof has matched.
    #[must_use]
    pub const fn confirmed(&self) -> bool {
        self.core.confirmed
    }

    /// As [`Attempt::closed`].
    #[must_use]
    pub const fn closed(&self) -> bool {
        self.core.closed()
    }

    /// As [`Attempt::save`].
    #[must_use]
    pub fn save(&self) -> SavedState {
        self.s.save()
    }

    /// As [`Attempt::accept`].
    ///
    /// # Errors
    ///
    /// As [`Attempt::accept`].
    pub fn accept(&mut self, theirs: &Proof) -> Result<Accepted, LinkError> {
        self.core.accept(&mut self.s, theirs)
    }

    /// As [`Attempt::finish`], handing the stepped secret back with the
    /// session key. **Store the secret before using the key.**
    ///
    /// # Errors
    ///
    /// [`LinkError::Unconfirmed`] when the attempt is not confirmed, with the
    /// secret handed back as [`Self::accept`] left it.
    pub fn finish(self) -> Result<(Box<Secret>, SessionKey), Refusal> {
        let Self { mut s, core } = self;
        match core.finish(&mut s) {
            Ok(key) => Ok((s, key)),
            Err(error) => Err(Refusal { error, secret: s }),
        }
    }

    /// End the attempt and hand the secret back as [`Self::accept`] left it:
    /// unchanged unless a proof moved it, and then not yet saved.
    #[must_use]
    pub fn give_up(self) -> Box<Secret> {
        self.s
    }
}

// --------------------------------------------------------------------- random

/// One device's 32 bytes of a trade, drawn by [`trade_half_random`]. Zeroized
/// on drop, not `Clone`, and `Debug` prints none of it.
#[cfg(feature = "random")]
pub struct TradeHalf(Zeroizing<[u8; VALUE_LEN]>);

#[cfg(feature = "random")]
impl TradeHalf {
    /// The 32 bytes to show the far device, and to give [`Secret::trade`].
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; VALUE_LEN] {
        &self.0
    }
}

#[cfg(feature = "random")]
impl core::fmt::Debug for TradeHalf {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TradeHalf(..)")
    }
}

/// Draw one device's 32 bytes of a trade from the health-latched RNG facade.
///
/// # Errors
///
/// [`LinkError::RngUnavailable`] when the RNG refuses to draw.
#[cfg(feature = "random")]
pub fn trade_half_random() -> Result<TradeHalf, LinkError> {
    let mut half = Zeroizing::new([0u8; VALUE_LEN]);
    crate::random::fill(half.as_mut_slice()).map_err(|_| LinkError::RngUnavailable)?;
    Ok(TradeHalf(half))
}

/// Draw one end's fresh bytes for one attempt from the health-latched RNG
/// facade: [`FRESH_RANDOM_LEN`] bytes, to be used once.
///
/// # Errors
///
/// [`LinkError::RngUnavailable`] when the RNG refuses to draw.
#[cfg(feature = "random")]
pub fn fresh_random() -> Result<[u8; FRESH_RANDOM_LEN], LinkError> {
    let mut fresh = [0u8; FRESH_RANDOM_LEN];
    crate::random::fill(&mut fresh).map_err(|_| LinkError::RngUnavailable)?;
    Ok(fresh)
}

#[cfg(feature = "random")]
impl Secret {
    /// [`Self::offer`] with fresh bytes from the health-latched RNG facade.
    /// [`Offer::fresh`] gives them, to send.
    ///
    /// # Errors
    ///
    /// [`LinkError::RngUnavailable`] when the RNG refuses to draw, and as
    /// [`Self::offer`].
    pub fn offer_random(&mut self) -> Result<Offer<'_>, LinkError> {
        let fresh = fresh_random()?;
        self.offer(&fresh)
    }
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::many_single_char_names
)]
mod tests {
    use super::*;
    use serde_json::Value;

    const VECTORS: &str = include_str!("../tests/vectors/link/link_session_v1.json");

    fn doc() -> Value {
        serde_json::from_str(VECTORS).expect("vector file is JSON")
    }

    fn hx(v: &Value) -> Vec<u8> {
        hex::decode(v.as_str().expect("hex string")).expect("hex")
    }

    fn arr<const N: usize>(v: &Value) -> [u8; N] {
        hx(v).try_into().expect("length")
    }

    /// Each derivation of FSD-009 §3.1, against the independent known answers.
    #[test]
    fn derivations_match_the_known_answers() {
        let doc = doc();
        let cases = doc["derivations"].as_array().expect("derivations");
        assert!(!cases.is_empty());
        for c in cases {
            let name = c["name"].as_str().expect("name");
            let v: [u8; 32] = arr(&c["v"]);
            let x = hx(&c["x"]);
            let f_i = hx(&c["f_i"]);
            let f_r = hx(&c["f_r"]);
            let rest = hx(&c["rest"]);
            assert_eq!(step(&v).as_slice(), hx(&c["step"]), "{name}: step");
            assert_eq!(kx(&v).as_slice(), hx(&c["kx"]), "{name}: kx");
            let m = mid(&v, &x);
            assert_eq!(m.as_slice(), hx(&c["mid"]), "{name}: mid");
            let t = whole_transcript(&f_i, &f_r, &rest);
            assert_eq!(t, hx(&c["transcript"]), "{name}: transcript");
            let p = prk(&m, &t);
            assert_eq!(p.as_slice(), hx(&c["prk"]), "{name}: prk");
            assert_eq!(prk_under(&v, &x, &t).as_slice(), hx(&c["prk"]), "{name}");
            assert_eq!(
                proof_of(&p, Role::Initiator).as_slice(),
                hx(&c["proof_initiator"]),
                "{name}: proof_i"
            );
            assert_eq!(
                proof_of(&p, Role::Responder).as_slice(),
                hx(&c["proof_responder"]),
                "{name}: proof_r"
            );
            assert_eq!(
                session_key(&p).as_slice(),
                hx(&c["session_key"]),
                "{name}: key"
            );
            let body: [u8; STATE_BODY] = arr(&c["state_body"]);
            assert_eq!(
                state_check(&body).as_slice(),
                hx(&c["state_check"]),
                "{name}: check"
            );
        }
    }

    /// `h` builds the padded key block itself; it must equal HMAC-SHA256 made
    /// the usual way.
    #[test]
    fn h_is_hmac_sha256() {
        let key = [0x0bu8; 32];
        let mut mac = HmacSha256::new_from_slice(&key).expect("any key length");
        mac.update(b"Hi ");
        mac.update(b"There");
        let want = mac.finalize().into_bytes();
        assert_eq!(h(&key, &[b"Hi ", b"There"]).as_slice(), want.as_slice());
    }

    #[test]
    fn debug_prints_nothing_secret() {
        let mine = [0x11u8; 32];
        let theirs = [0x22u8; 32];
        let mut s = Secret::trade(&mine, &theirs).expect("trade");
        let state = s.save();
        let value_hex = hex::encode(&state.as_bytes()[6..38]);
        assert!(!format!("{s:?}").contains(&value_hex));
        assert_eq!(format!("{state:?}"), "SavedState(..)");
        let offer = s.offer(&[7u8; 16]).expect("offer");
        assert_eq!(format!("{offer:?}"), "Offer { .. }");
        drop(offer);
        let (mut a, _) = s
            .answer(&[7u8; 16], &[8u8; 16], &[9u8; 32], b"")
            .expect("answer");
        let shown = format!("{a:?}");
        assert!(shown.starts_with("Attempt {"), "{shown}");
        assert!(!shown.contains("prk"), "{shown}");
        let far = proof_of(&a.core.prk, Role::Initiator);
        assert_eq!(a.accept(&far), Ok(Accepted::Confirmed));
        let key = a.finish().expect("finish");
        assert_eq!(format!("{key:?}"), "SessionKey(..)");
    }

    #[test]
    fn codes_are_stable() {
        for (e, code) in [
            (LinkError::Unconfirmed, "unconfirmed"),
            (LinkError::Closed, "closed"),
            (LinkError::Malformed, "malformed"),
            (LinkError::Damaged, "damaged"),
            (LinkError::Unsupported, "unsupported"),
            (LinkError::Unsaved, "unsaved"),
            (LinkError::RngUnavailable, "rng_unavailable"),
        ] {
            assert_eq!(e.code(), code);
        }
        assert_eq!(Role::Initiator.byte(), 0x01);
        assert_eq!(Role::Responder.byte(), 0x02);
    }

    #[cfg(feature = "random")]
    #[test]
    fn random_wrappers_draw_distinct_bytes() {
        let a = fresh_random().expect("rng");
        let b = fresh_random().expect("rng");
        assert_ne!(a, b);
        let h1 = trade_half_random().expect("rng");
        let h2 = trade_half_random().expect("rng");
        assert_ne!(h1.as_bytes(), h2.as_bytes());
        assert_eq!(format!("{h1:?}"), "TradeHalf(..)");
        let mut s = Secret::trade(h1.as_bytes(), h2.as_bytes()).expect("trade");
        assert_eq!(s.offer_random().err(), Some(LinkError::Unsaved));
        let _ = s.save();
        let offer = s.offer_random().expect("offer");
        assert_eq!(offer.fresh().len(), FRESH_RANDOM_LEN);
    }

    // ---------------------------------------------------------- the owning form

    /// A saved secret `k` steps past the value `v0`.
    fn at(v0: &[u8; 32], k: usize, proven: bool) -> Secret {
        let mut v = Zeroizing::new(*v0);
        for _ in 0..k {
            let n = step(&v);
            *v = *n;
        }
        Secret {
            value: v,
            proven,
            saved: Cell::new(true),
        }
    }

    fn enc(r: &Result<Accepted, LinkError>) -> Vec<u8> {
        match r {
            Ok(Accepted::Confirmed) => b"confirmed".to_vec(),
            Ok(Accepted::Moved(p)) => [b"moved:".as_slice(), p.as_slice()].concat(),
            Err(e) => e.code().as_bytes().to_vec(),
        }
    }

    /// What one session in the order of FSD-009 §4.4 shows: every proof sent,
    /// every answer of `accept`, both keys, and both stored states after.
    type Trace = Vec<(&'static str, Vec<u8>)>;

    const F_I: [u8; 32] = [0x40; 32];
    const F_R: [u8; 32] = [0x80; 32];
    const X: [u8; 32] = [0xc0; 32];
    const REST: &[u8] = b"caller part";

    fn run_borrowing(si: &mut Secret, sr: &mut Secret) -> Trace {
        let mut t: Trace = Vec::new();
        let mut init_key = None;
        let mut resp_key = None;
        {
            let offer = si.offer(&F_I).expect("offer");
            let (mut ar, proof_r) = sr.answer(&F_I, &F_R, &X, REST).expect("answer");
            t.push(("msg2.proof_r", proof_r.to_vec()));
            let (mut ai, proof_i) = offer.open(&F_R, &X, REST).expect("open");
            t.push(("own proof_i", proof_i.to_vec()));
            let ri = ai.accept(&proof_r);
            t.push(("initiator looks at proof_r", enc(&ri)));
            let msg4 = match ri {
                Ok(Accepted::Moved(p)) => p,
                _ => proof_i,
            };
            t.push(("msg4", msg4.to_vec()));
            let rr = ar.accept(&msg4);
            t.push(("responder looks at msg4", enc(&rr)));
            let msg5 = match rr {
                Ok(Accepted::Moved(p)) => Some(p),
                _ => None,
            };
            if ar.confirmed() {
                resp_key = Some(ar.finish().expect("finish").as_bytes().to_vec());
            }
            if !ai.confirmed() {
                if let Some(p) = msg5 {
                    let r5 = ai.accept(&p);
                    t.push(("initiator looks at msg5", enc(&r5)));
                }
            }
            if ai.confirmed() {
                init_key = Some(ai.finish().expect("finish").as_bytes().to_vec());
            }
        }
        t.push(("initiator key", init_key.unwrap_or_default()));
        t.push(("responder key", resp_key.unwrap_or_default()));
        t.push(("initiator state", si.save().as_bytes().to_vec()));
        t.push(("responder state", sr.save().as_bytes().to_vec()));
        t
    }

    fn run_owning(si: Box<Secret>, sr: Box<Secret>) -> Trace {
        let mut t: Trace = Vec::new();
        let offer = si.into_offer(&F_I).expect("offer");
        let (mut ar, proof_r) = sr.into_answer(&F_I, &F_R, &X, REST).expect("answer");
        t.push(("msg2.proof_r", proof_r.to_vec()));
        let (mut ai, proof_i) = offer.open(&F_R, &X, REST).expect("open");
        t.push(("own proof_i", proof_i.to_vec()));
        let ri = ai.accept(&proof_r);
        t.push(("initiator looks at proof_r", enc(&ri)));
        let msg4 = match ri {
            Ok(Accepted::Moved(p)) => p,
            _ => proof_i,
        };
        t.push(("msg4", msg4.to_vec()));
        let rr = ar.accept(&msg4);
        t.push(("responder looks at msg4", enc(&rr)));
        let msg5 = match rr {
            Ok(Accepted::Moved(p)) => Some(p),
            _ => None,
        };
        let (sr, resp_key) = if ar.confirmed() {
            let (s, k) = ar.finish().expect("finish");
            (s, k.as_bytes().to_vec())
        } else {
            (ar.give_up(), Vec::new())
        };
        if !ai.confirmed() {
            if let Some(p) = msg5 {
                let r5 = ai.accept(&p);
                t.push(("initiator looks at msg5", enc(&r5)));
            }
        }
        let (si, init_key) = if ai.confirmed() {
            let (s, k) = ai.finish().expect("finish");
            (s, k.as_bytes().to_vec())
        } else {
            (ai.give_up(), Vec::new())
        };
        t.push(("initiator key", init_key));
        t.push(("responder key", resp_key));
        t.push(("initiator state", si.save().as_bytes().to_vec()));
        t.push(("responder state", sr.save().as_bytes().to_vec()));
        t
    }

    /// The owning form gives the borrowing form's proofs, answers, keys and
    /// states: in step, each end 1 to 4 behind, and 5 apart either way.
    #[test]
    fn the_owning_form_gives_the_same_proofs_and_keys() {
        let v0 = [0x5au8; 32];
        let mut cases = vec![(0usize, 0usize), (0, 5), (5, 0), (3, 3)];
        for k in 1..=SEARCH {
            cases.push((0, k)); // the initiator is k behind
            cases.push((k, 0)); // the responder is k behind
        }
        for (ki, kr) in cases {
            for proven in [false, true] {
                let mut bi = at(&v0, ki, proven);
                let mut br = at(&v0, kr, proven);
                let borrowed = run_borrowing(&mut bi, &mut br);
                let owned =
                    run_owning(Box::new(at(&v0, ki, proven)), Box::new(at(&v0, kr, proven)));
                assert_eq!(owned, borrowed, "initiator at {ki}, responder at {kr}");
                let keys: Vec<_> = borrowed
                    .iter()
                    .filter(|(n, _)| n.ends_with("key"))
                    .map(|(_, k)| k.clone())
                    .collect();
                if ki.abs_diff(kr) <= SEARCH {
                    assert_eq!(keys[0], keys[1], "{ki}/{kr}: both ends hold one key");
                    assert_eq!(keys[0].len(), VALUE_LEN);
                } else {
                    assert!(keys.iter().all(Vec::is_empty), "{ki}/{kr}: no key");
                }
            }
        }
    }

    /// FSD-009 §10.1, run through the owning form.
    #[test]
    fn the_first_answer_through_the_owning_form() {
        let run = |start: u8| -> [u8; 32] {
            core::array::from_fn(|i| start + u8::try_from(i).expect("under 32"))
        };
        let mine = run(0x00);
        let theirs = [0xa5u8; 32];
        let (f_i, f_r, x) = (run(0x40), run(0x80), run(0xc0));
        let rest = b"caller part";
        let traded = "060000010100a5a4a7a6a1a0a3a2adacafaea9a8abaab5b4b7b6b1b0b3b2bdbcbfbeb9b8bbba\
                      0000000000000000000000000000000000000000000000000000000000000000b79354bd45d73954";
        let after = "060100010100aba1a31dbb33673a46f8a7b5026bb688474b16167d2cfb7a111156b6ddb26c00\
                     0000000000000000000000000000000000000000000000000000000000000000236c96bed0fa26e0";

        let si = Box::new(Secret::trade(&mine, &theirs).expect("trade"));
        let sr = Box::new(Secret::trade(&theirs, &mine).expect("trade"));
        assert_eq!(hex::encode(si.save().as_bytes()), traded);
        assert_eq!(hex::encode(sr.save().as_bytes()), traded);

        let offer = si.into_offer(&f_i).expect("offer");
        assert_eq!(offer.fresh(), f_i.as_slice());
        let (mut ar, proof_r) = sr.into_answer(&f_i, &f_r, &x, rest).expect("answer");
        assert_eq!(
            hex::encode(proof_r),
            "62ef136955ad56aa794159330d2f394b02787d1e1b7b8eba9609fe7b98e84d5b"
        );
        let (mut ai, proof_i) = offer.open(&f_r, &x, rest).expect("open");
        assert_eq!(
            hex::encode(proof_i),
            "86d7b25c48cd33b774c54dbf1d79e24d702f59ad8190e0ff4624edc01970486c"
        );
        assert_eq!(ai.accept(&proof_r), Ok(Accepted::Confirmed));
        assert_eq!(ar.accept(&proof_i), Ok(Accepted::Confirmed));
        let k_l = "cef656ca028f70ab196d0e70551c7e49b26d773aa6cccb47e5db0067799f6956";
        for a in [ai, ar] {
            let (s, key) = a.finish().expect("finish");
            assert_eq!(hex::encode(key.as_bytes()), k_l);
            assert_eq!(hex::encode(s.save().as_bytes()), after);
        }
    }

    /// Every refusal and every give-up hands the secret back as it was.
    #[test]
    fn the_owning_form_hands_the_secret_back() {
        let v0 = [0x33u8; 32];
        let before = at(&v0, 0, false).save();
        let same = |s: &Secret| assert_eq!(s.save().as_bytes(), before.as_bytes());

        // offer: fresh too short, then a state not saved
        let r = Box::new(at(&v0, 0, false))
            .into_offer(&[1u8; 15])
            .expect_err("short");
        assert_eq!(r.error(), LinkError::Malformed);
        same(&r.into_secret());
        let unsaved = Box::new(at(&v0, 0, false));
        unsaved.saved.set(false);
        let r = unsaved.into_offer(&F_I).expect_err("unsaved");
        assert_eq!(r.error(), LinkError::Unsaved);
        assert!(format!("{r:?}").starts_with("Refusal { error: Unsaved"));

        // answer: x too short
        let r = Box::new(at(&v0, 0, false))
            .into_answer(&F_I, &F_R, &[0u8; 31], REST)
            .expect_err("short x");
        assert_eq!(r.error(), LinkError::Malformed);
        same(&r.into_secret());

        // open: their fresh bytes too short; give up an offer unopened
        let offer = Box::new(at(&v0, 0, false)).into_offer(&F_I).expect("offer");
        assert_eq!(format!("{offer:?}"), "OwnedOffer { .. }");
        let r = offer.open(&[0u8; 15], &X, REST).expect_err("short");
        same(&r.into_secret());
        same(
            &Box::new(at(&v0, 0, false))
                .into_offer(&F_I)
                .expect("offer")
                .give_up(),
        );

        // an attempt that refuses: give it up, or finish it unconfirmed
        let (mut a, own) = Box::new(at(&v0, 0, false))
            .into_answer(&F_I, &F_R, &X, REST)
            .expect("answer");
        let shown = format!("{a:?}");
        assert!(shown.starts_with("OwnedAttempt {"), "{shown}");
        assert!(!shown.contains("prk"), "{shown}");
        assert_eq!(a.accept(&own), Err(LinkError::Unconfirmed));
        assert_eq!(a.accept(&[9u8; 32]), Err(LinkError::Unconfirmed));
        same(&a.give_up());
        let (a, _) = Box::new(at(&v0, 0, false))
            .into_answer(&F_I, &F_R, &X, REST)
            .expect("answer");
        let r = a.finish().expect_err("unconfirmed");
        assert_eq!(r.error(), LinkError::Unconfirmed);
        same(&r.into_secret());

        // MAX_TRIES different bad proofs close it, as the borrowing form does
        let (mut a, _) = Box::new(at(&v0, 0, false))
            .into_answer(&F_I, &F_R, &X, REST)
            .expect("answer");
        for i in 0..MAX_TRIES {
            assert!(!a.closed());
            assert_eq!(a.accept(&[i; 32]), Err(LinkError::Unconfirmed));
        }
        assert!(a.closed());
        assert_eq!(a.accept(&[0xee; 32]), Err(LinkError::Closed));
        same(&a.give_up());
    }
}
