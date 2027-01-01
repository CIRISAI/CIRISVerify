//! CC 5.3.3.10: the mutual X-Wing **link handshake**, `CTKX` v2, suite
//! `transit_xwing_hkdf_sha256` (CIRISEdge#1007). The wire is
//! `docs/TRANSIT_HANDSHAKE_V2.md`, which is normative for this module; it
//! replaces the responder-only `transit_kex` (`CTKX` v1) as a hard cut.
//!
//! ```text
//! h0 = H("ciris-transit/v2" ‖ link_id[16] ‖ pk(S_r))
//! (ct1, ss1) = XW.Encaps(pk(S_r))
//! h1 = H(h0 ‖ pk(E_i) ‖ ct1)
//! k_id = HKDF(salt = h1, ikm = ss1, info = "ciris-transit/v2/identity", 32)
//! id_block = u16 len ‖ initiator_key_id ‖ u8 caps ‖ [H(pk(S_i))] ‖ [f_i]
//!            (caps bit 0: has_static; bit 1 and f_i: a link offer, below)
//! id_ct = AES-256-GCM(k_id, nonce = 0^12, aad = h1, id_block)
//! msg1 = 0x01 ‖ u8 len ‖ suite ‖ u16 len ‖ responder_key_id ‖ pk(E_i) ‖ ct1 ‖ u16 len ‖ id_ct
//! h2 = H(h1 ‖ id_ct)
//! (ct2, ss2) = XW.Encaps(pk(E_i));  (ct3, ss3) = XW.Encaps(pk(S_i)) iff mutual
//! h3 = H(h2 ‖ flags ‖ ct2 ‖ [ct3] ‖ [f_r])                 (f_r only with a link)
//! prk = HKDF-Extract(salt = h3, ikm = ss1 ‖ ss2 ‖ [ss3])
//! k_conf = HKDF-Expand(prk, "ciris-transit/v2/confirm" ‖ bound, 32)
//! msg2 = 0x02 ‖ flags ‖ ct2 ‖ [ct3] ‖ [f_r ‖ proof_r] ‖ HMAC(k_conf, "responder" ‖ h3)
//!
//! without a link:
//! k_i2r / k_r2i = HKDF-Expand(prk, label ‖ bound, 32)
//! CTKC = "CTKC" ‖ HMAC(k_conf, "initiator" ‖ h3)        (the initiator's first sealed frame)
//! msg3 = 0x03 ‖ ct3'                                     (promotion)
//! h3' = H(h3 ‖ "promote" ‖ ct3');  prk' = HKDF-Extract(h3', k_i2r ‖ k_r2i ‖ ss3')
//! CTKC' = "CTKC" ‖ HMAC(k_conf', "initiator" ‖ h3')
//! ```
//!
//! With a link, the keys and `CTKC` come from `K_L` and promotion is keyed by
//! `k_next` ([The hardened link](#the-hardened-link-fsd-009-4) below).
//!
//! `bound = u8 len ‖ suite ‖ u16 len ‖ initiator_key_id ‖ u16 len ‖
//! responder_key_id`, as in v1. Every length and integer is big-endian.
//!
//! ## What this module does and does not hold
//!
//! - **Static secrets never enter it.** The decapsulations to the two statics
//!   (the responder's of `ct1`, the initiator's of `ct3` and `ct3'`) are
//!   closures, because in the WASM node the vault performs them
//!   (`seal.xwing-decap`).
//! - **The ephemeral `E_i` lives in [`InitiatorState`]** and is zeroized when
//!   the state is consumed by [`InitiatorState::finish`] or dropped.
//! - **No OS randomness in the core.** Every function takes the ephemeral seed
//!   and the 64-byte X-Wing encapsulation randomness (`EncapsulateDerand`'s
//!   `eseed`) from the caller, so the WASM node can feed `random.fill` and the
//!   known answers are deterministic. `*_with_rng` wrappers draw from an
//!   injected RNG; with the `random` feature `*_random` wrappers draw from the
//!   health-latched facade. A caller MUST NOT reuse encapsulation randomness.
//! - **The per-frame link seal** is edge's (`link_seal.rs`); this module gives
//!   the direction keys ([`SessionKeys`]), the `CTKC` payload to seal as the
//!   first frame, the promotion rekey ([`promotion_rekey`]) with a key phase
//!   counter, and a reference implementation of the seal frame v0x02 with key
//!   phases ([`seal_frame`], [`FrameOpener`]):
//!
//!   ```text
//!   frame = 0x02 ‖ phase u8 ‖ counter u64_be ‖ AES-256-GCM(k, nonce, aad, pt) ‖ tag[16]
//!   k     = HKDF-SHA256(ikm = k_dir(phase), salt = link_id, info = "CIRIS-E1-LINK-SEAL-V2")
//!   nonce = lane u8 ‖ 0x000000 ‖ counter u64_be
//!   aad   = 0x02 ‖ lane u8 ‖ phase u8 ‖ link_id
//!   ```
//! - **The link-stream seal** ([`link_stream`]) seals a byte stream that
//!   travels on a link beside the lanes: a key for each stream, derived from
//!   the same direction keys and the carrier's number for the stream, and a
//!   count of its records. A stream goes through no lane's counter or replay
//!   window. [`link_stream::link_carrier_key`] is the key a host gives the
//!   carrier to put under every packet the carrier sends on the link.
//! - **The part framing** (`"CTKX" ‖ 0x02 ‖ kind ‖ …`) is here:
//!   [`encode_parts`] and [`Reassembler`]. `CTKX` 0x01 is refused by name.
//!
//! ## Responder lifecycle
//!
//! [`Responder::open`] reads `msg1` and opens `id_ct`; the caller then answers
//! with [`ResponderOpened::answer`] (stating it holds no link slot for the
//! peer, [`NoSlot`]) or, for a link, [`ResponderOpened::answer_link`].
//! [`Responder::accept`] is `open` then `answer` with a binding lookup, for a
//! build with no slot store or a peer this end holds no slot for. Sending `msg2`
//! attributes nothing: until [`ResponderState::confirm`] verifies `CTKC` the
//! link serves only the first-contact plane (this is what defeats a replayed
//! `msg1`). In mutual mode a verified `CTKC` attributes the initiator. In
//! first-contact mode it confirms only possession of `E_i`; once the
//! initiator's binding is held and hashes to the `msg1` commitment,
//! [`ResponderState::promote`] sends `msg3`, and
//! [`ResponderState::confirm_promotion`] attributes the initiator on `CTKC'`.
//! Any refusal from `confirm` or `confirm_promotion` means the caller closes
//! the link.
//!
//! ## Primitives
//!
//! X-Wing draft-11 ([`crate::xwing`]), SHA-256, HKDF-SHA256 (`hkdf`),
//! HMAC-SHA256 (`hmac`), AES-256-GCM. The AEAD here is **RustCrypto
//! `aes-gcm` 0.10**, not the `ring`-backed `ciris_crypto::aes_gcm` module: `ring`
//! needs `std`, and this module must build `no_std` for the WASM node. So the
//! crate carries two AES-GCM implementations; this one seals the identity
//! block and the reference seal frames. RustCrypto's `aes` 0.8 uses AES-NI (detected at run time
//! via `cpufeatures`) on x86/x86_64 and otherwise the constant-time fixsliced
//! software AES; on aarch64 the ARMv8 instructions need `--cfg aes_armv8`,
//! without which it is the fixsliced software path. GHASH (`polyval`) likewise
//! uses CLMUL when detected and a constant-time software multiply otherwise.
//! MAC and commitment comparisons are constant-time (`subtle`).
//!
//! ## The hardened link (FSD-009 §4)
//!
//! Two devices that traded a secret (`ciris_crypto::link`) also run the
//! link's attempt inside the handshake, and the link's session key `K_L` is
//! mixed into the transit keys. A session whose initiator does not offer is
//! `CTKX` v2 above, byte for byte. **It has not survived outside attack.**
//!
//! ```text
//! id_block = u16 len ‖ initiator_key_id ‖ u8 caps ‖ [H(pk(S_i))] ‖ [f_i[32]]
//!            caps bit 0: has_static     bit 1: offers a link     other bits refused
//! msg2     = 0x02 ‖ flags ‖ ct2 ‖ [ct3] ‖ [f_r[32] ‖ proof_r[32]] ‖ confirm_r
//!            flags bit 0: mutual        bit 1: link              other bits refused
//! msg4     = 0x04 ‖ proof_i[32]          initiator to responder, only with a link
//! msg5     = 0x05 ‖ proof_r'[32]         responder to initiator, only when it moved
//!
//! h3        = H(h2 ‖ flags ‖ ct2 ‖ [ct3] ‖ [f_r])
//! prk       = HKDF-Extract(salt = h3, ikm = ss1 ‖ ss2 ‖ [ss3])
//! k_conf    = HKDF-Expand(prk, "ciris-transit/v2/confirm" ‖ bound, 32)      (confirm_r)
//! x         = HKDF-Expand(prk, "ciris-transit/v2/link/x"    ‖ bound, 32)
//! k_base    = HKDF-Expand(prk, "ciris-transit/v2/link/base" ‖ bound, 32)
//! the link's attempt:  x, caller's part = h3 ‖ bound   →   proof_i, proof_r, K_L
//! prk_l     = HKDF-Extract(salt = K_L, ikm = k_base)
//! k_i2r / k_r2i / k_conf_l / k_next = HKDF-Expand(prk_l, "ciris-transit/v2/link/…" ‖ bound, 32)
//! CTKC      = "CTKC" ‖ HMAC(k_conf_l, "initiator" ‖ h3)
//! ```
//!
//! With a link, `k_i2r` and `k_r2i` are never derived from `prk`, and no key
//! that seals a frame exists before [`InitiatorLinkPending::complete`] /
//! [`ResponderLinkPending::complete`] is given `K_L`. Promotion of a link is
//! keyed by `k_next` ([`link_promotion_rekey`]).
//!
//! This module holds no secret of the link and no storage: it gives `x` and
//! the caller's part, takes the fresh bytes and the proofs as plain bytes,
//! and takes `K_L`. The caller runs the attempt (`ciris_crypto::link`, through
//! the keyring's slot) between these calls:
//!
//! ```text
//! initiator                                     responder
//! Initiator::start_link(.., f_i, ..)  msg1 →
//!                                               Responder::open(msg1)
//!                                               (only now: look for the slot)
//!                                               require_link() → f_i
//!                                               answer_link(.., f_r, ..) → x, part
//!                                               attempt: answer(f_i, f_r, x, part) → proof_r
//!                                    ← msg2     msg2(proof_r)
//! InitiatorOffer::finish(msg2)  (confirm_r, then LinkRequired)
//! attempt: open(f_r, x, part) → proof_i; accept(proof_r)
//! msg4(proof)                        msg4 →     read_msg4 → accept(proof_i)
//!                                    ← msg5     complete(K_L, moved proof) → state, [msg5]
//! [read_msg5 → accept]
//! complete(K_L) → CTKC               CTKC →     confirm(CTKC)
//! ```
//!
//! **What this module enforces, and what the caller's choice of call
//! carries.** FSD-009 §4.7 has an end that holds a slot for its peer require
//! the link. This module cannot see a slot, so the rule is carried in part by
//! the code and in part by which call the caller makes:
//!
//! - **Enforced here, initiator.** An initiator that offered
//!   ([`Initiator::start_link`]) has no path to keys without the link:
//!   [`InitiatorOffer::finish`] refuses a `msg2` with no link flag
//!   ([`TransitError::LinkRequired`], after `confirm_r` verifies), and a
//!   `msg2` given the flag by anyone but the responder fails `confirm_r`,
//!   because `h3` covers the flag and `f_r`.
//! - **Enforced here, responder.** [`ResponderOpened::require_link`] and
//!   [`ResponderOpened::answer_link`] refuse a `msg1` with no offer
//!   ([`TransitError::LinkRequired`]). The only way to answer without the link
//!   is [`ResponderOpened::answer`], which takes a [`NoSlot`]: the caller's
//!   statement, at the call, that it holds no slot for the peer.
//! - **Carried by the caller.** An end that holds a slot and calls
//!   [`Initiator::start`], [`Responder::accept`], or `answer` with a `NoSlot`
//!   it should not have made completes a session without the link, and this
//!   module raises no refusal. An end with a slot calls
//!   [`Initiator::start_link`], or [`Responder::open`] then `require_link` /
//!   `answer_link`; the choice is made from the keyring's slot lookup.
//!
//! Each end reports [`LinkReport`].
//!
//! **Sealed frames before `msg4`.** With a link the responder has no key until
//! [`ResponderLinkPending::complete`], and on the in-step and moved paths the
//! initiator sends `CTKC` right after `msg4`. Lanes are not ordered against
//! one another, so a sealed frame (`CTKC` among them) can reach the responder
//! before `msg4`. The responder holds sealed frames that arrive before `msg4`,
//! within the handshake budget, and opens them after `complete`; the first it
//! opens must be `CTKC`. This module keeps no frame buffer: holding them is the
//! caller's. A responder that instead refuses such a frame and closes has not
//! finished the attempt while the initiator has, so they are one step apart,
//! which the next handshake repairs (FSD-009 §4.4); one that drops it and reads
//! `msg4` finishes and then waits for a `CTKC` that does not come. Either way
//! the effect is on liveness only.
//!
//! **Not given here.** The copies a compiler leaves in registers and on the
//! stack. The state the hash functions keep, during and after a call:
//! `hmac` 0.12 keys a MAC by XORing the key into a block buffer, with ipad and
//! then with opad, and does not wipe it (it ends holding `key ⊕ opad`), and
//! its ipad and opad midstates (also those inside `Hkdf`) are dropped without
//! being zeroized. So this module keeps no copy of `K_L`, `prk`, `prk_l`,
//! `k_conf` or `k_next` beyond what the HMAC implementation leaves, and each
//! of them follows from those residues.

#[allow(unused_imports)]
use crate::prelude::*;

use aes_gcm_soft::aead::{Aead, KeyInit, Payload};
use aes_gcm_soft::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use hmac::digest::Key;
use hmac::{Hmac, Mac};
use rand_core::CryptoRngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::error::CryptoError;
use crate::xwing::{
    XWingPublicKey, XWingSecretKey, XWING_CIPHERTEXT_LEN, XWING_ENCAPSULATION_RANDOMNESS_LEN,
    XWING_PUBLIC_KEY_LEN, XWING_SEED_LEN, XWING_SHARED_SECRET_LEN,
};

/// The v2 suite identifier (CC 3.3.2 snake_case), matched by exact bytes.
pub const TRANSIT_SUITE: &str = "transit_xwing_hkdf_sha256";
/// The v1 suite identifier, refused by name ([`TransitError::SuiteV1Refused`]).
pub const TRANSIT_SUITE_V1: &str = "transit_x25519_mlkem768_hkdf_sha256";

/// Transcript prefix of `h0`.
pub const LABEL_TRANSCRIPT: &[u8] = b"ciris-transit/v2";
/// HKDF info of the identity key `k_id`.
pub const LABEL_IDENTITY: &[u8] = b"ciris-transit/v2/identity";
/// HKDF info label (followed by `bound`) of `k_i2r`.
pub const LABEL_INITIATOR_TO_RESPONDER: &[u8] = b"ciris-transit/v2/initiator-to-responder";
/// HKDF info label (followed by `bound`) of `k_r2i`.
pub const LABEL_RESPONDER_TO_INITIATOR: &[u8] = b"ciris-transit/v2/responder-to-initiator";
/// HKDF info label (followed by `bound`) of `k_conf`.
pub const LABEL_CONFIRM: &[u8] = b"ciris-transit/v2/confirm";
/// The promotion transcript label in `h3' = H(h3 ‖ "promote" ‖ ct3')`.
pub const LABEL_PROMOTE: &[u8] = b"promote";
/// MAC prefix of `confirm_r`.
pub const MAC_RESPONDER: &[u8] = b"responder";
/// MAC prefix of `CTKC` and `CTKC'`.
pub const MAC_INITIATOR: &[u8] = b"initiator";
/// The tag that opens the initiator's key-confirmation frame.
pub const CTKC_TAG: &[u8; 4] = b"CTKC";
/// Length of a `CTKC` payload: tag plus HMAC-SHA256.
pub const CTKC_LEN: usize = 4 + 32;

/// Message type of `msg1`.
pub const MSG1_TYPE: u8 = 0x01;
/// Message type of `msg2`.
pub const MSG2_TYPE: u8 = 0x02;
/// Message type of `msg3` (promotion).
pub const MSG3_TYPE: u8 = 0x03;
/// `flags` bit 0: mutual, `ct3` present. Bit 1 is [`FLAG_LINK`], known only
/// to an initiator that offered a link; every other bit is refused.
pub const FLAG_MUTUAL: u8 = 0x01;
/// `flags` bit 1: the responder answered the link, `f_r ‖ proof_r` present
/// (FSD-009 §4.2). An initiator that did not offer refuses it as an unknown
/// bit ([`TransitError::FlagsUnknown`]), as `CTKX` v2 always has.
pub const FLAG_LINK: u8 = 0x02;
/// `caps` bit 0 in `id_block`: the initiator commits to a static (`has_static`).
pub const CAP_STATIC: u8 = 0x01;
/// `caps` bit 1 in `id_block`: the initiator offers a link, `f_i` present
/// (FSD-009 §4.2). Every other bit is refused.
pub const CAP_LINK: u8 = 0x02;
/// Message type of `msg4` (the initiator's link proof).
pub const MSG4_TYPE: u8 = 0x04;
/// Message type of `msg5` (the responder's link proof after it moved).
pub const MSG5_TYPE: u8 = 0x05;

/// `msg2` length in first-contact mode: `1 + 1 + 1120 + 32`.
pub const MSG2_FIRST_CONTACT_LEN: usize = 2 + XWING_CIPHERTEXT_LEN + 32;
/// `msg2` length in mutual mode: `1 + 1 + 1120 + 1120 + 32`.
pub const MSG2_MUTUAL_LEN: usize = MSG2_FIRST_CONTACT_LEN + XWING_CIPHERTEXT_LEN;
/// `msg3` length: `1 + 1120`.
pub const MSG3_LEN: usize = 1 + XWING_CIPHERTEXT_LEN;

/// Bytes of each end's fresh bytes for the link, `f_i` and `f_r`.
pub const LINK_FRESH_LEN: usize = 32;
/// Bytes of a link proof.
pub const LINK_PROOF_LEN: usize = 32;
/// Bytes of `x`, the exchange's output for the link.
pub const LINK_X_LEN: usize = 32;
/// Bytes of `K_L`, the link's session key.
pub const LINK_KEY_LEN: usize = 32;
/// `msg2` length with a link, first contact: 1,218 bytes.
pub const MSG2_LINK_FIRST_CONTACT_LEN: usize =
    MSG2_FIRST_CONTACT_LEN + LINK_FRESH_LEN + LINK_PROOF_LEN;
/// `msg2` length with a link, mutual: 2,338 bytes.
pub const MSG2_LINK_MUTUAL_LEN: usize = MSG2_MUTUAL_LEN + LINK_FRESH_LEN + LINK_PROOF_LEN;
/// `msg4` length: `1 + 32`.
pub const MSG4_LEN: usize = 1 + LINK_PROOF_LEN;
/// `msg5` length: `1 + 32`.
pub const MSG5_LEN: usize = 1 + LINK_PROOF_LEN;

/// HKDF info label (followed by `bound`) of `x`, the link's input from the exchange.
pub const LABEL_LINK_X: &[u8] = b"ciris-transit/v2/link/x";
/// HKDF info label (followed by `bound`) of `k_base`.
pub const LABEL_LINK_BASE: &[u8] = b"ciris-transit/v2/link/base";
/// HKDF info label (followed by `bound`) of `k_i2r` with a link.
pub const LABEL_LINK_INITIATOR_TO_RESPONDER: &[u8] =
    b"ciris-transit/v2/link/initiator-to-responder";
/// HKDF info label (followed by `bound`) of `k_r2i` with a link.
pub const LABEL_LINK_RESPONDER_TO_INITIATOR: &[u8] =
    b"ciris-transit/v2/link/responder-to-initiator";
/// HKDF info label (followed by `bound`) of `k_conf_l`, the `CTKC` key with a link.
pub const LABEL_LINK_CONFIRM: &[u8] = b"ciris-transit/v2/link/confirm";
/// HKDF info label (followed by `bound`) of `k_next`, the promotion key with a link.
pub const LABEL_LINK_NEXT: &[u8] = b"ciris-transit/v2/link/next";

/// RNS `LinkId` length. Callers pass the wire link id (the hash of the
/// LINKREQUEST that established the link), as in v1.
pub const LINK_ID_LEN: usize = 16;
/// Direction-key and confirmation-key length.
pub const SESSION_KEY_LEN: usize = 32;
/// Longest key id accepted (carried over from v1); ids are non-empty UTF-8.
pub const MAX_KEY_ID_LEN: usize = 1024;

/// Part framing magic.
pub const FRAMING_MAGIC: &[u8; 4] = b"CTKX";
/// Part framing version of this handshake.
pub const FRAMING_VERSION: u8 = 0x02;
/// Part kind: start (`u32 total_len` follows).
pub const PART_START: u8 = 0x00;
/// Part kind: continuation.
pub const PART_CONTINUATION: u8 = 0x01;
/// Header length of a start part: magic, version, kind, `u32 total_len`.
pub const START_HEADER_LEN: usize = 10;
/// Header length of a continuation part: magic, version, kind.
pub const CONTINUATION_HEADER_LEN: usize = 6;
/// Largest handshake message (8 KiB).
pub const MAX_MESSAGE_LEN: usize = 8192;

const AEAD_TAG_LEN: usize = 16;

type HmacSha256 = Hmac<Sha256>;

/// A 32-byte X-Wing shared secret, zeroized on drop.
pub type SharedSecret = Zeroizing<[u8; XWING_SHARED_SECRET_LEN]>;

/// The decapsulation closure's type when there is none to pass:
/// `None::<NoDecap>` for a first-contact [`InitiatorState::finish`].
pub type NoDecap = fn(&[u8; XWING_CIPHERTEXT_LEN]) -> Result<SharedSecret, CryptoError>;

/// Every refusal of the handshake. Each has a stable [`code`](Self::code), the
/// name the known-answer file uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TransitError {
    /// Input ended before a field was complete.
    #[error("transit: truncated")]
    Truncated,
    /// Bytes remain after the last field.
    #[error("transit: trailing bytes")]
    TrailingBytes,
    /// A field has an impossible length (an `id_ct` shorter than its tag, an
    /// empty message, a part size too small for its header).
    #[error("transit: bad length")]
    BadLength,
    /// A key id is empty, longer than [`MAX_KEY_ID_LEN`] or not UTF-8.
    #[error("transit: key id empty, too long or not UTF-8")]
    KeyIdInvalid,
    /// `msg1` names a responder key other than the one answering.
    #[error("transit: msg1 is addressed to another responder key")]
    ResponderKeyIdMismatch,
    /// The suite is not `transit_xwing_hkdf_sha256`.
    #[error("transit: unknown suite")]
    SuiteUnknown,
    /// The suite is v1's `transit_x25519_mlkem768_hkdf_sha256`, deleted.
    #[error("transit: the v1 suite is refused")]
    SuiteV1Refused,
    /// The message type byte is not the one expected here.
    #[error("transit: unexpected message type")]
    MessageType,
    /// `pk(E_i)` fails the X-Wing public-key check.
    #[error("transit: ephemeral public key invalid")]
    PublicKeyInvalid,
    /// `id_ct` does not open under `k_id`: the link closes.
    #[error("transit: id_ct does not open")]
    IdentityOpenFailed,
    /// `id_block` opened but does not parse.
    #[error("transit: id_block malformed")]
    IdentityBlockMalformed,
    /// A `flags` bit other than bit 0 is set, other than bit 1 at an initiator
    /// that offered a link (FSD-009 §4.2).
    #[error("transit: unknown flags")]
    FlagsUnknown,
    /// `msg2` claims mutual to an initiator with no static, or no `ct3`
    /// decapsulation was supplied.
    #[error("transit: mutual msg2 without an initiator static")]
    ModeMismatch,
    /// A decapsulation closure failed.
    #[error("transit: decapsulation failed")]
    DecapsulationFailed,
    /// `confirm_r` does not verify: the link closes.
    #[error("transit: confirm_r mismatch")]
    ConfirmMismatch,
    /// The initiator's first sealed frame is not a `CTKC`: the link closes.
    #[error("transit: first frame is not CTKC")]
    NotCtkc,
    /// The `CTKC` MAC does not verify: the link closes.
    #[error("transit: CTKC mismatch")]
    CtkcMismatch,
    /// The binding offered for promotion does not hash to msg1's commitment.
    #[error("transit: promotion static does not match the msg1 commitment")]
    PromotionCommitmentMismatch,
    /// The link cannot be promoted (mutual already, no static committed, or
    /// first `CTKC` not yet verified).
    #[error("transit: link not promotable")]
    NotPromotable,
    /// A state method was called out of order.
    #[error("transit: out of order")]
    OutOfOrder,
    /// The health-latched RNG refused to draw (`*_random` wrappers only).
    #[error("transit: RNG unavailable")]
    RngUnavailable,
    /// A part's framing version is 0x01: v1 is deleted.
    #[error("transit: CTKX v1 framing refused")]
    FramingV1Refused,
    /// A part's framing version is neither 0x01 nor 0x02.
    #[error("transit: CTKX framing version unsupported")]
    FramingVersionUnsupported,
    /// A part does not start with `CTKX` or is shorter than its header.
    #[error("transit: CTKX part malformed")]
    FramingMalformed,
    /// A part kind other than start or continuation.
    #[error("transit: CTKX part kind unknown")]
    FramingPartKind,
    /// A message is empty or larger than [`MAX_MESSAGE_LEN`].
    #[error("transit: CTKX message too large")]
    FramingTooLarge,
    /// A continuation without a start, a second start, or a part after the
    /// message completed.
    #[error("transit: CTKX part out of order")]
    FramingOutOfOrder,
    /// FSD-009 §4.4, §4.7: an end that holds a link slot for its peer refuses
    /// a session that does not run the link. At the responder: `msg1` carried
    /// no offer. At the initiator: it offered and `msg2` carried no link (the
    /// report "offered, not answered"). No keys are made; the link closes.
    #[error("transit: the link is required")]
    LinkRequired,
}

impl TransitError {
    /// The stable refusal name.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Truncated => "truncated",
            Self::TrailingBytes => "trailing_bytes",
            Self::BadLength => "bad_length",
            Self::KeyIdInvalid => "key_id_invalid",
            Self::ResponderKeyIdMismatch => "responder_key_id_mismatch",
            Self::SuiteUnknown => "suite_unknown",
            Self::SuiteV1Refused => "suite_v1_refused",
            Self::MessageType => "message_type",
            Self::PublicKeyInvalid => "public_key_invalid",
            Self::IdentityOpenFailed => "identity_open_failed",
            Self::IdentityBlockMalformed => "identity_block_malformed",
            Self::FlagsUnknown => "flags_unknown",
            Self::ModeMismatch => "mode_mismatch",
            Self::DecapsulationFailed => "decapsulation_failed",
            Self::ConfirmMismatch => "confirm_mismatch",
            Self::NotCtkc => "not_ctkc",
            Self::CtkcMismatch => "ctkc_mismatch",
            Self::PromotionCommitmentMismatch => "promotion_commitment_mismatch",
            Self::NotPromotable => "not_promotable",
            Self::OutOfOrder => "out_of_order",
            Self::RngUnavailable => "rng_unavailable",
            Self::FramingV1Refused => "framing_v1_refused",
            Self::FramingVersionUnsupported => "framing_version_unsupported",
            Self::FramingMalformed => "framing_malformed",
            Self::FramingPartKind => "framing_part_kind",
            Self::FramingTooLarge => "framing_too_large",
            Self::FramingOutOfOrder => "framing_out_of_order",
            Self::LinkRequired => "link_required",
        }
    }
}

/// Which end of the link this node is. The initiator is the dialler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The dialler.
    Initiator,
    /// The dialled node.
    Responder,
}

/// The handshake's mode, from `msg2`'s `flags`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// `ct3` present: both statics used.
    Mutual,
    /// `ct3` omitted: sealed and forward-secret, the initiator unattributed.
    FirstContact,
}

/// What a verified `CTKC` establishes at the responder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirmation {
    /// Mutual: the initiator is attributed to the key id sealed in `id_ct`.
    Attributed,
    /// First contact: the initiator holds `E_i`; it is not attributed.
    FirstContactConfirmed,
}

/// What a handshake reports of the link (FSD-009 §4.7), beside the static
/// key's [`Confirmation`] and never folded into it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkReport {
    /// No link was asked for: `msg1` carried no offer.
    NotOffered,
    /// The initiator offered and `msg2` carried no link: a responder with no
    /// slot for the initiator answered as `CTKX` v2. At the initiator, which
    /// offers only when it holds a slot, this is the refusal
    /// [`TransitError::LinkRequired`].
    OfferedNotAnswered,
    /// The attempt confirmed, and the keys are made from `K_L`. It also says
    /// one flat fact: the far end holds the secret this end traded with the
    /// device the slot names. It is not proof that the far end holds its
    /// static key, and whoever holds a copy of the secret passes it.
    Mixed,
}

/// The two direction keys. Zeroized on drop.
#[derive(Clone)]
pub struct SessionKeys {
    k_i2r: Zeroizing<[u8; SESSION_KEY_LEN]>,
    k_r2i: Zeroizing<[u8; SESSION_KEY_LEN]>,
}

impl core::fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SessionKeys { .. }")
    }
}

impl SessionKeys {
    /// The initiator-to-responder key.
    #[must_use]
    pub fn k_i2r(&self) -> &[u8; SESSION_KEY_LEN] {
        &self.k_i2r
    }

    /// The responder-to-initiator key.
    #[must_use]
    pub fn k_r2i(&self) -> &[u8; SESSION_KEY_LEN] {
        &self.k_r2i
    }

    /// The key `role` seals with.
    #[must_use]
    pub fn seal_key(&self, role: Role) -> &[u8; SESSION_KEY_LEN] {
        match role {
            Role::Initiator => self.k_i2r(),
            Role::Responder => self.k_r2i(),
        }
    }

    /// The key `role` opens with.
    #[must_use]
    pub fn open_key(&self, role: Role) -> &[u8; SESSION_KEY_LEN] {
        match role {
            Role::Initiator => self.k_r2i(),
            Role::Responder => self.k_i2r(),
        }
    }
}

/// `k_conf`, the key-confirmation MAC key. Zeroized on drop.
#[derive(Clone)]
pub struct ConfirmKey(Zeroizing<[u8; SESSION_KEY_LEN]>);

impl core::fmt::Debug for ConfirmKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ConfirmKey(..)")
    }
}

impl ConfirmKey {
    /// The key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SESSION_KEY_LEN] {
        &self.0
    }

    /// `HMAC(k_conf, prefix ‖ transcript)`.
    #[must_use]
    pub fn mac(&self, prefix: &[u8], transcript: &[u8; 32]) -> [u8; 32] {
        let mut m = <HmacSha256 as Mac>::new_from_slice(self.0.as_ref())
            .expect("HMAC takes any key length");
        m.update(prefix);
        m.update(transcript);
        m.finalize().into_bytes().into()
    }

    /// The `CTKC` payload over `transcript` (`h3`, or `h3'` after promotion).
    #[must_use]
    pub fn ctkc(&self, transcript: &[u8; 32]) -> [u8; CTKC_LEN] {
        let mut out = [0u8; CTKC_LEN];
        out[..4].copy_from_slice(CTKC_TAG);
        out[4..].copy_from_slice(&self.mac(MAC_INITIATOR, transcript));
        out
    }

    /// Check a `CTKC` payload over `transcript`: a frame not opening with
    /// `CTKC` is [`TransitError::NotCtkc`]; a bad MAC is
    /// [`TransitError::CtkcMismatch`] (constant-time).
    ///
    /// # Errors
    /// As above, plus [`TransitError::Truncated`] / [`TransitError::TrailingBytes`]
    /// for a `CTKC` of the wrong length.
    pub fn verify_ctkc(&self, payload: &[u8], transcript: &[u8; 32]) -> Result<(), TransitError> {
        if payload.len() < 4 || &payload[..4] != CTKC_TAG {
            return Err(TransitError::NotCtkc);
        }
        if payload.len() < CTKC_LEN {
            return Err(TransitError::Truncated);
        }
        if payload.len() > CTKC_LEN {
            return Err(TransitError::TrailingBytes);
        }
        let expected = self.mac(MAC_INITIATOR, transcript);
        if bool::from(expected.ct_eq(&payload[4..])) {
            Ok(())
        } else {
            Err(TransitError::CtkcMismatch)
        }
    }
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// `H(pk)`, the commitment `id_block` carries for the initiator's static.
#[must_use]
pub fn static_commitment(pk: &XWingPublicKey) -> [u8; 32] {
    sha256(&[pk.as_bytes()])
}

fn check_key_id(id: &str) -> Result<(), TransitError> {
    if id.is_empty() || id.len() > MAX_KEY_ID_LEN {
        return Err(TransitError::KeyIdInvalid);
    }
    Ok(())
}

fn push_key_id(out: &mut Vec<u8>, id: &str) {
    // `check_key_id` caps every id at MAX_KEY_ID_LEN (< u16::MAX) first.
    #[allow(clippy::cast_possible_truncation)]
    out.extend_from_slice(&(id.len() as u16).to_be_bytes());
    out.extend_from_slice(id.as_bytes());
}

fn push_suite(out: &mut Vec<u8>) {
    #[allow(clippy::cast_possible_truncation)]
    out.push(TRANSIT_SUITE.len() as u8);
    out.extend_from_slice(TRANSIT_SUITE.as_bytes());
}

/// `bound = u8 len ‖ suite ‖ u16 len ‖ initiator_key_id ‖ u16 len ‖ responder_key_id`.
///
/// # Errors
/// [`TransitError::KeyIdInvalid`] for an empty or over-long id.
pub fn bound(initiator_key_id: &str, responder_key_id: &str) -> Result<Vec<u8>, TransitError> {
    check_key_id(initiator_key_id)?;
    check_key_id(responder_key_id)?;
    let mut out = Vec::with_capacity(
        1 + TRANSIT_SUITE.len() + 4 + initiator_key_id.len() + responder_key_id.len(),
    );
    push_suite(&mut out);
    push_key_id(&mut out, initiator_key_id);
    push_key_id(&mut out, responder_key_id);
    Ok(out)
}

fn expand32(hk: &Hkdf<Sha256>, label: &[u8], bound: &[u8]) -> Zeroizing<[u8; SESSION_KEY_LEN]> {
    let mut out = Zeroizing::new([0u8; SESSION_KEY_LEN]);
    hk.expand_multi_info(&[label, bound], out.as_mut())
        .expect("32 bytes is within HKDF-SHA256's output bound");
    out
}

/// The key schedule: `prk = HKDF-Extract(salt, ikm)`, then `k_i2r`, `k_r2i`
/// and `k_conf` as `HKDF-Expand(prk, label ‖ bound, 32)`. `salt` is `h3` at
/// the handshake and `h3'` at promotion.
#[must_use]
pub fn derive_session_keys(salt: &[u8; 32], ikm: &[u8], bound: &[u8]) -> (SessionKeys, ConfirmKey) {
    let hk = Hkdf::<Sha256>::new(Some(&salt[..]), ikm);
    let keys = SessionKeys {
        k_i2r: expand32(&hk, LABEL_INITIATOR_TO_RESPONDER, bound),
        k_r2i: expand32(&hk, LABEL_RESPONDER_TO_INITIATOR, bound),
    };
    let conf = ConfirmKey(expand32(&hk, LABEL_CONFIRM, bound));
    (keys, conf)
}

/// The promotion rekey (the key-phase derivation): `h3' = H(h3 ‖ "promote" ‖
/// ct3')`, `prk' = HKDF-Extract(salt = h3', ikm = k_i2r ‖ k_r2i ‖ ss3')`, and
/// the new keys under the same labels followed by `bound`. Returns `h3'`, the
/// new keys and `k_conf'`.
#[must_use]
pub fn promotion_rekey(
    h3: &[u8; 32],
    ct3_prime: &[u8; XWING_CIPHERTEXT_LEN],
    old: &SessionKeys,
    ss3_prime: &[u8; XWING_SHARED_SECRET_LEN],
    bound: &[u8],
) -> ([u8; 32], SessionKeys, ConfirmKey) {
    let h3p = sha256(&[h3, LABEL_PROMOTE, ct3_prime]);
    let mut ikm = Zeroizing::new([0u8; 3 * 32]);
    ikm[..32].copy_from_slice(old.k_i2r());
    ikm[32..64].copy_from_slice(old.k_r2i());
    ikm[64..].copy_from_slice(ss3_prime);
    let (keys, conf) = derive_session_keys(&h3p, ikm.as_ref(), bound);
    (h3p, keys, conf)
}

/// HMAC-SHA256 under a 32-byte key, over `parts` joined end to end. This is
/// also `HKDF-Extract(salt = key, ikm = parts)`.
///
/// A 32-byte key is shorter than SHA-256's block, and HMAC pads it with
/// zeros. The padded block is built here and wiped once the MAC is keyed.
/// `hmac` 0.12 then XORs it with ipad and opad in a buffer of its own that it
/// does not wipe, and drops its ipad and opad midstates without zeroizing
/// them; those residues are not cleared here (see the module's "Not given
/// here").
fn hmac32(key: &[u8; 32], parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut block = Key::<HmacSha256>::default();
    for (b, k) in block.iter_mut().zip(key.iter()) {
        *b = *k;
    }
    let mut mac = <HmacSha256 as Mac>::new(&block);
    block.as_mut_slice().zeroize();
    for p in parts {
        mac.update(p);
    }
    let mut tag = mac.finalize().into_bytes();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&tag);
    tag.as_mut_slice().zeroize();
    out
}

/// `HKDF-Expand(prk, info parts joined, 32)`.
fn expand_prk(prk: &[u8; 32], info: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::from_prk(prk).expect("a 32-byte PRK is HKDF-SHA256's length");
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand_multi_info(info, out.as_mut())
        .expect("32 bytes is within HKDF-SHA256's output bound");
    out
}

/// `k_i2r`, `k_r2i` and `k_conf` from `prk` under the labels of `msg2`: the
/// schedule without a link.
fn keys_from_prk(prk: &[u8; 32], bound: &[u8]) -> (SessionKeys, ConfirmKey) {
    let keys = SessionKeys {
        k_i2r: expand_prk(prk, &[LABEL_INITIATOR_TO_RESPONDER, bound]),
        k_r2i: expand_prk(prk, &[LABEL_RESPONDER_TO_INITIATOR, bound]),
    };
    (keys, ConfirmKey(expand_prk(prk, &[LABEL_CONFIRM, bound])))
}

/// FSD-009 §4.3, the keys with a link: `prk_l = HKDF-Extract(salt = K_L, ikm =
/// k_base)`, then `k_i2r`, `k_r2i`, `k_conf_l` and `k_next` as
/// `HKDF-Expand(prk_l, "ciris-transit/v2/link/…" ‖ bound, 32)`. `prk_l` is
/// zeroized before this returns; this function keeps no copy of `K_L` beyond
/// what the HMAC implementation leaves (the module's "Not given here").
#[must_use]
pub fn derive_link_keys(
    k_l: &[u8; LINK_KEY_LEN],
    k_base: &[u8; 32],
    bound: &[u8],
) -> (SessionKeys, ConfirmKey, Zeroizing<[u8; SESSION_KEY_LEN]>) {
    let prk_l = hmac32(k_l, &[k_base]);
    let keys = SessionKeys {
        k_i2r: expand_prk(&prk_l, &[LABEL_LINK_INITIATOR_TO_RESPONDER, bound]),
        k_r2i: expand_prk(&prk_l, &[LABEL_LINK_RESPONDER_TO_INITIATOR, bound]),
    };
    let conf = ConfirmKey(expand_prk(&prk_l, &[LABEL_LINK_CONFIRM, bound]));
    let k_next = expand_prk(&prk_l, &[LABEL_LINK_NEXT, bound]);
    (keys, conf, k_next)
}

/// FSD-009 §4.5, the promotion of a link: `h3' = H(h3 ‖ "promote" ‖ ct3')`,
/// `prk_l' = HKDF-Extract(salt = k_next, ikm = ss3')`, and the new `k_i2r'`,
/// `k_r2i'` and `k_conf_l'` as `HKDF-Expand(prk_l', "ciris-transit/v2/link/…"
/// ‖ bound ‖ h3', 32)` under the labels of [`derive_link_keys`] (no new
/// `k_next`: a link is promoted at most once). Returns `h3'`, the new keys
/// and `k_conf_l'`.
#[must_use]
pub fn link_promotion_rekey(
    h3: &[u8; 32],
    ct3_prime: &[u8; XWING_CIPHERTEXT_LEN],
    k_next: &[u8; SESSION_KEY_LEN],
    ss3_prime: &[u8; XWING_SHARED_SECRET_LEN],
    bound: &[u8],
) -> ([u8; 32], SessionKeys, ConfirmKey) {
    let h3p = sha256(&[h3, LABEL_PROMOTE, ct3_prime]);
    let prk = hmac32(k_next, &[ss3_prime]);
    let keys = SessionKeys {
        k_i2r: expand_prk(&prk, &[LABEL_LINK_INITIATOR_TO_RESPONDER, bound, &h3p]),
        k_r2i: expand_prk(&prk, &[LABEL_LINK_RESPONDER_TO_INITIATOR, bound, &h3p]),
    };
    let conf = ConfirmKey(expand_prk(&prk, &[LABEL_LINK_CONFIRM, bound, &h3p]));
    (h3p, keys, conf)
}

fn parse_proof_message(msg: &[u8], ty: u8) -> Result<[u8; LINK_PROOF_LEN], TransitError> {
    let mut r = Reader(msg);
    if r.u8()? != ty {
        return Err(TransitError::MessageType);
    }
    let proof = r.array::<LINK_PROOF_LEN>()?;
    r.end()?;
    Ok(proof)
}

fn proof_message(ty: u8, proof: &[u8; LINK_PROOF_LEN]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + LINK_PROOF_LEN);
    out.push(ty);
    out.extend_from_slice(proof);
    out
}

/// Read `msg4 = 0x04 ‖ proof_i[32]` and return the proof.
///
/// # Errors
/// [`TransitError::Truncated`] (an empty or short message),
/// [`TransitError::MessageType`], [`TransitError::TrailingBytes`].
pub fn parse_msg4(msg4: &[u8]) -> Result<[u8; LINK_PROOF_LEN], TransitError> {
    parse_proof_message(msg4, MSG4_TYPE)
}

/// Read `msg5 = 0x05 ‖ proof_r'[32]` and return the proof.
///
/// # Errors
/// As [`parse_msg4`].
pub fn parse_msg5(msg5: &[u8]) -> Result<[u8; LINK_PROOF_LEN], TransitError> {
    parse_proof_message(msg5, MSG5_TYPE)
}

fn k_id(h1: &[u8; 32], ss1: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(&h1[..]), &ss1[..]);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(LABEL_IDENTITY, out.as_mut())
        .expect("32 bytes is within HKDF-SHA256's output bound");
    out
}

fn aead(k: &[u8; 32]) -> Aes256Gcm {
    Aes256Gcm::new_from_slice(k).expect("32-byte key")
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], TransitError> {
        if self.0.len() < n {
            return Err(TransitError::Truncated);
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], TransitError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, TransitError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<usize, TransitError> {
        let b = self.take(2)?;
        Ok(usize::from(u16::from_be_bytes([b[0], b[1]])))
    }

    fn key_id(&mut self) -> Result<String, TransitError> {
        let len = self.u16()?;
        let raw = self.take(len)?;
        let s = core::str::from_utf8(raw).map_err(|_| TransitError::KeyIdInvalid)?;
        check_key_id(s)?;
        Ok(s.to_owned())
    }

    fn end(&self) -> Result<(), TransitError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(TransitError::TrailingBytes)
        }
    }
}

fn h0(link_id: &[u8; LINK_ID_LEN], responder_static_pk: &XWingPublicKey) -> [u8; 32] {
    sha256(&[LABEL_TRANSCRIPT, link_id, responder_static_pk.as_bytes()])
}

fn draw<const N: usize>(rng: &mut impl CryptoRngCore) -> Zeroizing<[u8; N]> {
    let mut out = Zeroizing::new([0u8; N]);
    rng.fill_bytes(out.as_mut());
    out
}

#[cfg(feature = "random")]
fn draw_random<const N: usize>() -> Result<Zeroizing<[u8; N]>, TransitError> {
    let mut out = Zeroizing::new([0u8; N]);
    crate::random::fill(out.as_mut()).map_err(|_| TransitError::RngUnavailable)?;
    Ok(out)
}

/// The initiator's entry point.
pub struct Initiator;

impl Initiator {
    /// Build `msg1` with no link offer. `e_seed` is `E_i`'s 32-byte X-Wing seed
    /// and `encaps_rand` the 64 bytes for `ct1`; both must be fresh.
    /// `initiator_static_pk` is the initiator's published transit key, `None`
    /// for a node with none (`has_static = 0`).
    ///
    /// For a build with no slot store, or a responder this end holds no link
    /// slot for. An end that holds a slot for the responder calls
    /// [`Self::start_link`]: a session started here completes without the link,
    /// and nothing in this module refuses it (FSD-009 §4.4 step 1, §4.7).
    ///
    /// # Errors
    /// [`TransitError::KeyIdInvalid`] for an empty or over-long key id.
    pub fn start(
        link_id: &[u8; LINK_ID_LEN],
        responder_static_pk: &XWingPublicKey,
        responder_key_id: &str,
        initiator_key_id: &str,
        initiator_static_pk: Option<&XWingPublicKey>,
        e_seed: &[u8; XWING_SEED_LEN],
        encaps_rand: &[u8; XWING_ENCAPSULATION_RANDOMNESS_LEN],
    ) -> Result<(InitiatorState, Vec<u8>), TransitError> {
        Self::start_inner(
            link_id,
            responder_static_pk,
            responder_key_id,
            initiator_key_id,
            initiator_static_pk,
            None,
            e_seed,
            encaps_rand,
        )
    }

    /// Build `msg1` with a link offer (FSD-009 §4.4 step 1): `caps` bit 1 set
    /// and `f_i` after the commitment in `id_block`, so `id_ct` is 32 bytes
    /// longer. Call it only while holding the responder's slot; `f_i` is the
    /// offer's fresh bytes, drawn for this offer and used once. The rest is
    /// as [`Self::start`].
    ///
    /// # Errors
    /// As [`Self::start`].
    #[allow(clippy::too_many_arguments)]
    pub fn start_link(
        link_id: &[u8; LINK_ID_LEN],
        responder_static_pk: &XWingPublicKey,
        responder_key_id: &str,
        initiator_key_id: &str,
        initiator_static_pk: Option<&XWingPublicKey>,
        f_i: &[u8; LINK_FRESH_LEN],
        e_seed: &[u8; XWING_SEED_LEN],
        encaps_rand: &[u8; XWING_ENCAPSULATION_RANDOMNESS_LEN],
    ) -> Result<(InitiatorOffer, Vec<u8>), TransitError> {
        let (state, msg1) = Self::start_inner(
            link_id,
            responder_static_pk,
            responder_key_id,
            initiator_key_id,
            initiator_static_pk,
            Some(f_i),
            e_seed,
            encaps_rand,
        )?;
        Ok((InitiatorOffer { state, f_i: *f_i }, msg1))
    }

    /// [`Self::start_link`] with `E_i`'s seed then `ct1`'s randomness drawn
    /// from `rng`. `f_i` is the caller's (the slot draws it).
    ///
    /// # Errors
    /// As [`Self::start`].
    pub fn start_link_with_rng(
        link_id: &[u8; LINK_ID_LEN],
        responder_static_pk: &XWingPublicKey,
        responder_key_id: &str,
        initiator_key_id: &str,
        initiator_static_pk: Option<&XWingPublicKey>,
        f_i: &[u8; LINK_FRESH_LEN],
        rng: &mut impl CryptoRngCore,
    ) -> Result<(InitiatorOffer, Vec<u8>), TransitError> {
        let e_seed = draw::<XWING_SEED_LEN>(rng);
        let rand = draw::<XWING_ENCAPSULATION_RANDOMNESS_LEN>(rng);
        Self::start_link(
            link_id,
            responder_static_pk,
            responder_key_id,
            initiator_key_id,
            initiator_static_pk,
            f_i,
            &e_seed,
            &rand,
        )
    }

    /// [`Self::start_link`] with randomness from the health-latched RNG facade.
    ///
    /// # Errors
    /// As [`Self::start`]; [`TransitError::RngUnavailable`] if the RNG latch
    /// has failed.
    #[cfg(feature = "random")]
    pub fn start_link_random(
        link_id: &[u8; LINK_ID_LEN],
        responder_static_pk: &XWingPublicKey,
        responder_key_id: &str,
        initiator_key_id: &str,
        initiator_static_pk: Option<&XWingPublicKey>,
        f_i: &[u8; LINK_FRESH_LEN],
    ) -> Result<(InitiatorOffer, Vec<u8>), TransitError> {
        let e_seed = draw_random::<XWING_SEED_LEN>()?;
        let rand = draw_random::<XWING_ENCAPSULATION_RANDOMNESS_LEN>()?;
        Self::start_link(
            link_id,
            responder_static_pk,
            responder_key_id,
            initiator_key_id,
            initiator_static_pk,
            f_i,
            &e_seed,
            &rand,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_inner(
        link_id: &[u8; LINK_ID_LEN],
        responder_static_pk: &XWingPublicKey,
        responder_key_id: &str,
        initiator_key_id: &str,
        initiator_static_pk: Option<&XWingPublicKey>,
        f_i: Option<&[u8; LINK_FRESH_LEN]>,
        e_seed: &[u8; XWING_SEED_LEN],
        encaps_rand: &[u8; XWING_ENCAPSULATION_RANDOMNESS_LEN],
    ) -> Result<(InitiatorState, Vec<u8>), TransitError> {
        check_key_id(initiator_key_id)?;
        check_key_id(responder_key_id)?;
        let e_i = XWingSecretKey::from_seed(*e_seed);
        let pk_e = e_i.public_key();
        let h0 = h0(link_id, responder_static_pk);
        let (ct1, ss1) = responder_static_pk.encapsulate_derand(encaps_rand);
        let h1 = sha256(&[&h0, pk_e.as_bytes(), &ct1]);
        let k_id = k_id(&h1, &ss1);

        let mut id_block = Zeroizing::new(Vec::with_capacity(
            2 + initiator_key_id.len() + 1 + 32 + LINK_FRESH_LEN,
        ));
        push_key_id(&mut id_block, initiator_key_id);
        let mut caps = 0u8;
        if initiator_static_pk.is_some() {
            caps |= CAP_STATIC;
        }
        if f_i.is_some() {
            caps |= CAP_LINK;
        }
        id_block.push(caps);
        if let Some(pk) = initiator_static_pk {
            id_block.extend_from_slice(&static_commitment(pk));
        }
        if let Some(f_i) = f_i {
            id_block.extend_from_slice(f_i);
        }
        let id_ct = aead(&k_id)
            .encrypt(
                Nonce::from_slice(&[0u8; 12]),
                Payload {
                    msg: &id_block,
                    aad: &h1,
                },
            )
            .expect("AES-GCM seals any short message");
        let h2 = sha256(&[&h1, &id_ct]);

        let mut msg1 = Vec::with_capacity(
            1 + 1
                + TRANSIT_SUITE.len()
                + 2
                + responder_key_id.len()
                + XWING_PUBLIC_KEY_LEN
                + XWING_CIPHERTEXT_LEN
                + 2
                + id_ct.len(),
        );
        msg1.push(MSG1_TYPE);
        push_suite(&mut msg1);
        push_key_id(&mut msg1, responder_key_id);
        msg1.extend_from_slice(pk_e.as_bytes());
        msg1.extend_from_slice(&ct1);
        #[allow(clippy::cast_possible_truncation)]
        msg1.extend_from_slice(&(id_ct.len() as u16).to_be_bytes());
        msg1.extend_from_slice(&id_ct);

        Ok((
            InitiatorState {
                e_i,
                ss1,
                h2,
                initiator_key_id: initiator_key_id.to_owned(),
                responder_key_id: responder_key_id.to_owned(),
                has_static: initiator_static_pk.is_some(),
            },
            msg1,
        ))
    }

    /// [`Self::start`] with `E_i`'s seed then `ct1`'s randomness drawn from `rng`.
    /// For a build with no slot store, or a responder this end holds no slot
    /// for, as [`Self::start`].
    ///
    /// # Errors
    /// As [`Self::start`].
    pub fn start_with_rng(
        link_id: &[u8; LINK_ID_LEN],
        responder_static_pk: &XWingPublicKey,
        responder_key_id: &str,
        initiator_key_id: &str,
        initiator_static_pk: Option<&XWingPublicKey>,
        rng: &mut impl CryptoRngCore,
    ) -> Result<(InitiatorState, Vec<u8>), TransitError> {
        let e_seed = draw::<XWING_SEED_LEN>(rng);
        let rand = draw::<XWING_ENCAPSULATION_RANDOMNESS_LEN>(rng);
        Self::start(
            link_id,
            responder_static_pk,
            responder_key_id,
            initiator_key_id,
            initiator_static_pk,
            &e_seed,
            &rand,
        )
    }

    /// [`Self::start`] with randomness from the health-latched RNG facade. For a
    /// build with no slot store, or a responder this end holds no slot for, as
    /// [`Self::start`].
    ///
    /// # Errors
    /// As [`Self::start`]; [`TransitError::RngUnavailable`] if the RNG latch
    /// has failed.
    #[cfg(feature = "random")]
    pub fn start_random(
        link_id: &[u8; LINK_ID_LEN],
        responder_static_pk: &XWingPublicKey,
        responder_key_id: &str,
        initiator_key_id: &str,
        initiator_static_pk: Option<&XWingPublicKey>,
    ) -> Result<(InitiatorState, Vec<u8>), TransitError> {
        let e_seed = draw_random::<XWING_SEED_LEN>()?;
        let rand = draw_random::<XWING_ENCAPSULATION_RANDOMNESS_LEN>()?;
        Self::start(
            link_id,
            responder_static_pk,
            responder_key_id,
            initiator_key_id,
            initiator_static_pk,
            &e_seed,
            &rand,
        )
    }
}

/// The initiator between `msg1` and `msg2`. Holds `E_i` and `ss1`, both
/// zeroized when the state is consumed or dropped.
pub struct InitiatorState {
    e_i: XWingSecretKey,
    ss1: SharedSecret,
    h2: [u8; 32],
    initiator_key_id: String,
    responder_key_id: String,
    has_static: bool,
}

impl core::fmt::Debug for InitiatorState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InitiatorState")
            .field("initiator_key_id", &self.initiator_key_id)
            .field("responder_key_id", &self.responder_key_id)
            .field("has_static", &self.has_static)
            .finish_non_exhaustive()
    }
}

impl InitiatorState {
    /// Process `msg2`. `decap3` decapsulates `ct3` with the initiator's
    /// static (in the vault); pass `None::<NoDecap>` when the initiator has
    /// none. On success the link's keys are derived, `confirm_r` has verified
    /// (constant-time) and [`InitiatorLink::ctkc`] is the first frame to seal
    /// under `k_i2r`. `E_i` and the shared secrets are zeroized.
    ///
    /// # Errors
    /// [`TransitError::MessageType`], [`TransitError::FlagsUnknown`],
    /// [`TransitError::Truncated`], [`TransitError::TrailingBytes`],
    /// [`TransitError::ModeMismatch`], [`TransitError::DecapsulationFailed`],
    /// [`TransitError::ConfirmMismatch`]. Any refusal closes the link.
    pub fn finish<D>(self, msg2: &[u8], decap3: Option<D>) -> Result<InitiatorLink, TransitError>
    where
        D: FnOnce(&[u8; XWING_CIPHERTEXT_LEN]) -> Result<SharedSecret, CryptoError>,
    {
        let m = self.read_msg2(msg2, decap3, false)?;
        let (keys, k_conf) = keys_from_prk(&m.prk, &m.bound);
        let ctkc = k_conf.ctkc(&m.h3);
        Ok(InitiatorLink {
            keys,
            k_conf,
            h3: m.h3,
            mode: m.mode,
            has_static: self.has_static,
            bound: m.bound,
            ctkc,
            key_phase: 0,
            previous: None,
            link: LinkReport::NotOffered,
            k_next: None,
        })
        // `self` (E_i, ss1) and `prk` drop here and are zeroized.
    }

    /// Whether `msg1` committed to an initiator static.
    #[must_use]
    pub fn has_static(&self) -> bool {
        self.has_static
    }

    /// Parse `msg2`, decapsulate, derive `h3` and `prk`, and verify
    /// `confirm_r` (constant-time). `offered`: this initiator's `msg1` offered
    /// a link, so `flags` bit 1 is known. The order is parse, mode, the
    /// decapsulations, then `confirm_r`.
    fn read_msg2<D>(
        &self,
        msg2: &[u8],
        decap3: Option<D>,
        offered: bool,
    ) -> Result<Msg2Read, TransitError>
    where
        D: FnOnce(&[u8; XWING_CIPHERTEXT_LEN]) -> Result<SharedSecret, CryptoError>,
    {
        let mut r = Reader(msg2);
        if r.u8()? != MSG2_TYPE {
            return Err(TransitError::MessageType);
        }
        let flags = r.u8()?;
        let known = if offered {
            FLAG_MUTUAL | FLAG_LINK
        } else {
            FLAG_MUTUAL
        };
        if flags & !known != 0 {
            return Err(TransitError::FlagsUnknown);
        }
        let mutual = flags & FLAG_MUTUAL != 0;
        let ct2: [u8; XWING_CIPHERTEXT_LEN] = r.array()?;
        let ct3: Option<[u8; XWING_CIPHERTEXT_LEN]> = if mutual { Some(r.array()?) } else { None };
        let link = if flags & FLAG_LINK != 0 {
            let f_r = r.array::<LINK_FRESH_LEN>()?;
            let proof_r = r.array::<LINK_PROOF_LEN>()?;
            Some((f_r, proof_r))
        } else {
            None
        };
        let confirm_r: [u8; 32] = r.array()?;
        r.end()?;

        let decap3 = match (mutual, decap3) {
            (true, Some(d)) if self.has_static => Some(d),
            (true, _) => return Err(TransitError::ModeMismatch),
            (false, _) => None,
        };

        let ss2 = self
            .e_i
            .decapsulate(&ct2)
            .map_err(|_| TransitError::DecapsulationFailed)?;
        let mut ikm = Zeroizing::new(Vec::with_capacity(96));
        ikm.extend_from_slice(self.ss1.as_ref());
        ikm.extend_from_slice(ss2.as_ref());
        let mut th = Sha256::new();
        th.update(self.h2);
        th.update([flags]);
        th.update(ct2);
        if let (Some(ct3), Some(d)) = (&ct3, decap3) {
            let ss3 = d(ct3).map_err(|_| TransitError::DecapsulationFailed)?;
            ikm.extend_from_slice(ss3.as_ref());
            th.update(ct3);
        }
        if let Some((f_r, _)) = &link {
            th.update(f_r);
        }
        let h3: [u8; 32] = th.finalize().into();
        let bound = bound(&self.initiator_key_id, &self.responder_key_id)?;
        let prk = hmac32(&h3, &[&ikm]);
        let k_conf = ConfirmKey(expand_prk(&prk, &[LABEL_CONFIRM, &bound]));
        let expected = k_conf.mac(MAC_RESPONDER, &h3);
        if !bool::from(expected.ct_eq(&confirm_r)) {
            return Err(TransitError::ConfirmMismatch);
        }
        Ok(Msg2Read {
            h3,
            prk,
            bound,
            mode: if mutual {
                Mode::Mutual
            } else {
                Mode::FirstContact
            },
            link,
        })
    }
}

/// What the initiator read from a `msg2` whose `confirm_r` verified.
struct Msg2Read {
    h3: [u8; 32],
    prk: Zeroizing<[u8; 32]>,
    bound: Vec<u8>,
    mode: Mode,
    /// `f_r` and `proof_r`, when `flags` bit 1 is set.
    link: Option<([u8; LINK_FRESH_LEN], [u8; LINK_PROOF_LEN])>,
}

/// The initiator between `msg1` and `msg2`, having offered a link
/// ([`Initiator::start_link`]). Holds `E_i` and `ss1`, zeroized when the
/// state is consumed or dropped.
pub struct InitiatorOffer {
    state: InitiatorState,
    f_i: [u8; LINK_FRESH_LEN],
}

impl core::fmt::Debug for InitiatorOffer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InitiatorOffer")
            .field("initiator_key_id", &self.state.initiator_key_id)
            .field("responder_key_id", &self.state.responder_key_id)
            .field("has_static", &self.state.has_static)
            .finish_non_exhaustive()
    }
}

impl InitiatorOffer {
    /// The offer's fresh bytes `f_i`, as `id_ct` carries them.
    #[must_use]
    pub fn fresh(&self) -> &[u8; LINK_FRESH_LEN] {
        &self.f_i
    }

    /// Whether `msg1` committed to an initiator static.
    #[must_use]
    pub fn has_static(&self) -> bool {
        self.state.has_static
    }

    /// Process `msg2` (FSD-009 §4.4 step 3). `confirm_r` is verified first;
    /// then a `msg2` that carries no link is refused
    /// ([`TransitError::LinkRequired`]: this initiator offered because it
    /// holds a slot). On success no session key exists yet: the caller opens
    /// its offer on [`InitiatorLinkPending::responder_fresh`],
    /// [`InitiatorLinkPending::x`] and [`InitiatorLinkPending::caller_part`],
    /// and looks at [`InitiatorLinkPending::responder_proof`]. `prk` and
    /// `E_i` are zeroized before this returns.
    ///
    /// # Errors
    /// As [`InitiatorState::finish`], with `flags` bit 1 known, and
    /// [`TransitError::LinkRequired`]. Any refusal closes the link and gives
    /// the offer up; it changes nothing in the secret.
    pub fn finish<D>(
        self,
        msg2: &[u8],
        decap3: Option<D>,
    ) -> Result<InitiatorLinkPending, TransitError>
    where
        D: FnOnce(&[u8; XWING_CIPHERTEXT_LEN]) -> Result<SharedSecret, CryptoError>,
    {
        let m = self.state.read_msg2(msg2, decap3, true)?;
        let Some((f_r, proof_r)) = m.link else {
            return Err(TransitError::LinkRequired);
        };
        let x = expand_prk(&m.prk, &[LABEL_LINK_X, &m.bound]);
        let k_base = expand_prk(&m.prk, &[LABEL_LINK_BASE, &m.bound]);
        let mut caller_part = Vec::with_capacity(32 + m.bound.len());
        caller_part.extend_from_slice(&m.h3);
        caller_part.extend_from_slice(&m.bound);
        Ok(InitiatorLinkPending {
            x,
            k_base,
            h3: m.h3,
            bound: m.bound,
            caller_part,
            f_i: self.f_i,
            f_r,
            proof_r,
            mode: m.mode,
            has_static: self.state.has_static,
            stage: InitiatorLinkStage::Settling,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InitiatorLinkStage {
    /// `msg2` read; `msg4` not yet made.
    Settling,
    /// `msg4` made; waiting for `msg5` or for `K_L`.
    SentMsg4,
    /// `msg5` read and parsed (its proof may still be refused by the attempt).
    ReadMsg5,
    /// A `msg5` that did not parse: the link closes.
    Closed,
}

/// The initiator after a `msg2` with a link, before `K_L` (FSD-009 §4.4
/// steps 3 and 5). It holds `x` and `k_base`, zeroized when it is completed
/// or dropped, and no key that seals a frame.
///
/// The order it keeps: [`Self::msg4`] once; [`Self::read_msg5`] at most once,
/// after `msg4`; [`Self::complete`] after `msg4`. Any other order is
/// [`TransitError::OutOfOrder`]. A `msg5` that does not parse closes this
/// state. One that parses but whose proof the attempt refuses leaves the stage
/// as it is: this state does not see the attempt's verdict, and `complete`
/// needs `K_L`, which only a confirmed attempt gives; the caller closes the
/// link on the attempt's refusal.
pub struct InitiatorLinkPending {
    x: Zeroizing<[u8; LINK_X_LEN]>,
    k_base: Zeroizing<[u8; 32]>,
    h3: [u8; 32],
    bound: Vec<u8>,
    caller_part: Vec<u8>,
    f_i: [u8; LINK_FRESH_LEN],
    f_r: [u8; LINK_FRESH_LEN],
    proof_r: [u8; LINK_PROOF_LEN],
    mode: Mode,
    has_static: bool,
    stage: InitiatorLinkStage,
}

impl core::fmt::Debug for InitiatorLinkPending {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InitiatorLinkPending")
            .field("mode", &self.mode)
            .field("stage", &self.stage)
            .finish_non_exhaustive()
    }
}

impl InitiatorLinkPending {
    /// `x = HKDF-Expand(prk, "ciris-transit/v2/link/x" ‖ bound, 32)`, the
    /// whole message the link takes from the exchange.
    #[must_use]
    pub fn x(&self) -> &[u8; LINK_X_LEN] {
        &self.x
    }

    /// The caller's part of the link's transcript: `h3 ‖ bound`.
    #[must_use]
    pub fn caller_part(&self) -> &[u8] {
        &self.caller_part
    }

    /// This end's fresh bytes `f_i`.
    #[must_use]
    pub fn initiator_fresh(&self) -> &[u8; LINK_FRESH_LEN] {
        &self.f_i
    }

    /// The responder's fresh bytes `f_r`, from `msg2`.
    #[must_use]
    pub fn responder_fresh(&self) -> &[u8; LINK_FRESH_LEN] {
        &self.f_r
    }

    /// The responder's proof `proof_r`, from `msg2`.
    #[must_use]
    pub fn responder_proof(&self) -> &[u8; LINK_PROOF_LEN] {
        &self.proof_r
    }

    /// The handshake's mode, from `msg2`'s `flags` bit 0.
    #[must_use]
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// `h3`, which covers `f_r`.
    #[must_use]
    pub fn transcript_hash(&self) -> &[u8; 32] {
        &self.h3
    }

    /// `msg4 = 0x04 ‖ proof`: the proof this end's attempt gave when it was
    /// opened, or the new one when it moved. Made once. With a match the
    /// attempt has finished and its state is stored before this is sent.
    ///
    /// # Errors
    /// [`TransitError::OutOfOrder`] after the first call.
    pub fn msg4(&mut self, proof: &[u8; LINK_PROOF_LEN]) -> Result<Vec<u8>, TransitError> {
        if self.stage != InitiatorLinkStage::Settling {
            return Err(TransitError::OutOfOrder);
        }
        self.stage = InitiatorLinkStage::SentMsg4;
        Ok(proof_message(MSG4_TYPE, proof))
    }

    /// Read `msg5`, the moved responder's new proof, once, after `msg4`.
    ///
    /// # Errors
    /// [`TransitError::OutOfOrder`] before `msg4` or for a second `msg5`;
    /// otherwise as [`parse_msg5`], after which this state is closed. A proof
    /// returned here may still be refused by the attempt; that is the
    /// caller's to act on.
    pub fn read_msg5(&mut self, msg5: &[u8]) -> Result<[u8; LINK_PROOF_LEN], TransitError> {
        if self.stage != InitiatorLinkStage::SentMsg4 {
            return Err(TransitError::OutOfOrder);
        }
        match parse_msg5(msg5) {
            Ok(p) => {
                self.stage = InitiatorLinkStage::ReadMsg5;
                Ok(p)
            },
            Err(e) => {
                self.stage = InitiatorLinkStage::Closed;
                Err(e)
            },
        }
    }

    /// Derive the link's keys from `K_L` (FSD-009 §4.3) once the attempt has
    /// finished and its state is stored. Returns the keyed link, whose
    /// [`InitiatorLink::ctkc`] is the first frame to seal. `x`, `k_base` and
    /// `prk_l` are zeroized; this keeps no copy of `K_L` beyond what the HMAC
    /// implementation leaves (the module's "Not given here"). `k_next` is kept
    /// only while the link can be promoted (first contact with a static).
    ///
    /// Transit does not see the attempt's verdict: it accepts this call after
    /// `msg4` whether or not the attempt confirmed. `K_L` exists only for a
    /// confirmed attempt (`ciris_crypto::link::Attempt::finish` refuses otherwise),
    /// and on the attempt's refusal the caller closes the link instead.
    ///
    /// # Errors
    /// [`TransitError::OutOfOrder`] before `msg4`, or after a `msg5` that did
    /// not parse.
    pub fn complete(self, k_l: &[u8; LINK_KEY_LEN]) -> Result<InitiatorLink, TransitError> {
        if !matches!(
            self.stage,
            InitiatorLinkStage::SentMsg4 | InitiatorLinkStage::ReadMsg5
        ) {
            return Err(TransitError::OutOfOrder);
        }
        let (keys, k_conf, k_next) = derive_link_keys(k_l, &self.k_base, &self.bound);
        let ctkc = k_conf.ctkc(&self.h3);
        let promotable = self.mode == Mode::FirstContact && self.has_static;
        Ok(InitiatorLink {
            keys,
            k_conf,
            h3: self.h3,
            mode: self.mode,
            has_static: self.has_static,
            bound: self.bound,
            ctkc,
            key_phase: 0,
            previous: None,
            link: LinkReport::Mixed,
            k_next: promotable.then_some(k_next),
        })
    }
}

/// The initiator's side of a keyed link.
pub struct InitiatorLink {
    keys: SessionKeys,
    k_conf: ConfirmKey,
    h3: [u8; 32],
    mode: Mode,
    has_static: bool,
    bound: Vec<u8>,
    ctkc: [u8; CTKC_LEN],
    key_phase: u8,
    previous: Option<SessionKeys>,
    link: LinkReport,
    /// With a link, the promotion key, held while the link can be promoted.
    k_next: Option<Zeroizing<[u8; SESSION_KEY_LEN]>>,
}

impl core::fmt::Debug for InitiatorLink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InitiatorLink")
            .field("mode", &self.mode)
            .field("key_phase", &self.key_phase)
            .field("link", &self.link)
            .finish_non_exhaustive()
    }
}

impl InitiatorLink {
    /// The current phase's keys.
    #[must_use]
    pub fn keys(&self) -> &SessionKeys {
        &self.keys
    }

    /// The previous phase's keys, kept after promotion until
    /// [`Self::retire_previous_keys`].
    #[must_use]
    pub fn previous_keys(&self) -> Option<&SessionKeys> {
        self.previous.as_ref()
    }

    /// Zeroize the previous phase's keys.
    pub fn retire_previous_keys(&mut self) {
        self.previous = None;
    }

    /// The current phase's `k_conf`.
    #[must_use]
    pub fn confirm_key(&self) -> &ConfirmKey {
        &self.k_conf
    }

    /// The handshake's mode (mutual after promotion).
    #[must_use]
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// The key phase: 0 at the handshake, 1 after promotion.
    #[must_use]
    pub fn key_phase(&self) -> u8 {
        self.key_phase
    }

    /// The current transcript hash (`h3`, then `h3'`).
    #[must_use]
    pub fn transcript_hash(&self) -> &[u8; 32] {
        &self.h3
    }

    /// The `CTKC` payload of the current phase, to seal as the first frame of
    /// that phase under `k_i2r`.
    #[must_use]
    pub fn ctkc(&self) -> &[u8; CTKC_LEN] {
        &self.ctkc
    }

    /// What this handshake reports of the link (FSD-009 §4.7):
    /// [`LinkReport::NotOffered`] or [`LinkReport::Mixed`].
    #[must_use]
    pub fn link_report(&self) -> LinkReport {
        self.link
    }

    /// Process `msg3`: decapsulate `ct3'` with the initiator's static (`decap`,
    /// in the vault), rekey, and return `CTKC'` to seal under the new `k_i2r`.
    /// The old keys stay in [`Self::previous_keys`]. With a link the rekey is
    /// [`link_promotion_rekey`], keyed by `k_next`, which is then zeroized.
    ///
    /// # Errors
    /// [`TransitError::NotPromotable`] if the link is mutual or has no static;
    /// [`TransitError::MessageType`], [`TransitError::Truncated`],
    /// [`TransitError::TrailingBytes`], [`TransitError::DecapsulationFailed`].
    pub fn on_promote<D>(&mut self, msg3: &[u8], decap: D) -> Result<[u8; CTKC_LEN], TransitError>
    where
        D: FnOnce(&[u8; XWING_CIPHERTEXT_LEN]) -> Result<SharedSecret, CryptoError>,
    {
        if self.mode != Mode::FirstContact
            || !self.has_static
            || (self.link == LinkReport::Mixed && self.k_next.is_none())
        {
            return Err(TransitError::NotPromotable);
        }
        let mut r = Reader(msg3);
        if r.u8()? != MSG3_TYPE {
            return Err(TransitError::MessageType);
        }
        let ct3p: [u8; XWING_CIPHERTEXT_LEN] = r.array()?;
        r.end()?;
        let ss3p = decap(&ct3p).map_err(|_| TransitError::DecapsulationFailed)?;
        let (h3p, keys, conf) = match self.k_next.take() {
            Some(k_next) => link_promotion_rekey(&self.h3, &ct3p, &k_next, &ss3p, &self.bound),
            None => promotion_rekey(&self.h3, &ct3p, &self.keys, &ss3p, &self.bound),
        };
        self.previous = Some(core::mem::replace(&mut self.keys, keys));
        self.k_conf = conf;
        self.h3 = h3p;
        self.ctkc = self.k_conf.ctkc(&self.h3);
        self.mode = Mode::Mutual;
        self.key_phase = self.key_phase.wrapping_add(1);
        Ok(self.ctkc)
    }
}

/// The responder's entry point.
pub struct Responder;

impl Responder {
    /// Answer `msg1` without the link: [`Self::open`], then
    /// [`ResponderOpened::answer`] with a [`NoSlot`]. For a build with no slot
    /// store, or an initiator this end holds no link slot for. An end that holds
    /// a slot for the initiator calls [`Self::open`] and then
    /// [`ResponderOpened::require_link`] / [`ResponderOpened::answer_link`]: a
    /// `msg1` answered here completes without the link, and nothing in this
    /// module refuses it (FSD-009 §4.4 step 2, §4.7).
    ///
    /// `responder_static_pk` is this node's transit key and `responder_key_id`
    /// the id it answers as; `decap1` decapsulates `ct1` with the static (in
    /// the vault).
    /// `lookup(initiator_key_id, commitment)` returns the initiator's bound
    /// transit key if this node holds its binding; it is called only after
    /// `id_ct` opens and only when the initiator committed to a static, and
    /// the mode is mutual only when the key hashes to the commitment.
    /// `ct2_rand` and `ct3_rand` are fresh encapsulation randomness
    /// (`ct3_rand` is unused at first contact).
    ///
    /// A `msg1` that offers a link is answered without it
    /// ([`LinkReport::OfferedNotAnswered`]), and the initiator then refuses.
    ///
    /// Sending `msg2` attributes nothing: the link serves the first-contact
    /// plane until [`ResponderState::confirm`] verifies `CTKC`.
    ///
    /// # Errors
    /// [`TransitError::MessageType`], [`TransitError::SuiteV1Refused`],
    /// [`TransitError::SuiteUnknown`], [`TransitError::KeyIdInvalid`],
    /// [`TransitError::ResponderKeyIdMismatch`], [`TransitError::Truncated`],
    /// [`TransitError::TrailingBytes`], [`TransitError::BadLength`],
    /// [`TransitError::PublicKeyInvalid`], [`TransitError::DecapsulationFailed`],
    /// [`TransitError::IdentityOpenFailed`],
    /// [`TransitError::IdentityBlockMalformed`]. Any refusal closes the link.
    #[allow(clippy::too_many_arguments)]
    pub fn accept<D, L>(
        link_id: &[u8; LINK_ID_LEN],
        responder_static_pk: &XWingPublicKey,
        responder_key_id: &str,
        msg1: &[u8],
        decap1: D,
        lookup: L,
        ct2_rand: &[u8; XWING_ENCAPSULATION_RANDOMNESS_LEN],
        ct3_rand: &[u8; XWING_ENCAPSULATION_RANDOMNESS_LEN],
    ) -> Result<(ResponderState, Vec<u8>, Mode), TransitError>
    where
        D: FnOnce(&[u8; XWING_CIPHERTEXT_LEN]) -> Result<SharedSecret, CryptoError>,
        L: FnOnce(&str, &[u8; 32]) -> Option<XWingPublicKey>,
    {
        let opened = Self::open(link_id, responder_static_pk, responder_key_id, msg1, decap1)?;
        // Only now, with id_ct open, may the store be consulted.
        let pk_s = opened
            .commitment
            .and_then(|c| lookup(&opened.initiator_key_id, &c));
        opened.answer(
            NoSlot::for_a_build_with_no_slot_store(),
            pk_s.as_ref(),
            ct2_rand,
            ct3_rand,
        )
    }

    /// Read `msg1` and open `id_ct` (FSD-009 §4.4 step 2). Nothing is
    /// answered yet: with `id_ct` open, and only then, the caller looks up the
    /// initiator's binding and its link slot for
    /// [`ResponderOpened::initiator_key_id`], then answers with
    /// [`ResponderOpened::answer`] or [`ResponderOpened::answer_link`].
    ///
    /// # Errors
    /// As [`Self::accept`]. `id_block`'s `caps` with a bit other than
    /// [`CAP_STATIC`] and [`CAP_LINK`], or with a field missing or extra, is
    /// [`TransitError::IdentityBlockMalformed`].
    pub fn open<D>(
        link_id: &[u8; LINK_ID_LEN],
        responder_static_pk: &XWingPublicKey,
        responder_key_id: &str,
        msg1: &[u8],
        decap1: D,
    ) -> Result<ResponderOpened, TransitError>
    where
        D: FnOnce(&[u8; XWING_CIPHERTEXT_LEN]) -> Result<SharedSecret, CryptoError>,
    {
        let mut r = Reader(msg1);
        if r.u8()? != MSG1_TYPE {
            return Err(TransitError::MessageType);
        }
        let suite_len = usize::from(r.u8()?);
        let suite = r.take(suite_len)?;
        if suite == TRANSIT_SUITE_V1.as_bytes() {
            return Err(TransitError::SuiteV1Refused);
        }
        if suite != TRANSIT_SUITE.as_bytes() {
            return Err(TransitError::SuiteUnknown);
        }
        let rid = r.key_id()?;
        if rid != responder_key_id {
            return Err(TransitError::ResponderKeyIdMismatch);
        }
        let pk_e_raw = r.take(XWING_PUBLIC_KEY_LEN)?;
        let ct1: [u8; XWING_CIPHERTEXT_LEN] = r.array()?;
        let id_ct_len = r.u16()?;
        let id_ct = r.take(id_ct_len)?;
        r.end()?;
        if id_ct.len() < AEAD_TAG_LEN {
            return Err(TransitError::BadLength);
        }
        let pk_e =
            XWingPublicKey::from_bytes(pk_e_raw).map_err(|_| TransitError::PublicKeyInvalid)?;

        let h0 = h0(link_id, responder_static_pk);
        let ss1 = decap1(&ct1).map_err(|_| TransitError::DecapsulationFailed)?;
        let h1 = sha256(&[&h0, pk_e.as_bytes(), &ct1]);
        let k_id = k_id(&h1, &ss1);
        let id_block = Zeroizing::new(
            aead(&k_id)
                .decrypt(
                    Nonce::from_slice(&[0u8; 12]),
                    Payload {
                        msg: id_ct,
                        aad: &h1,
                    },
                )
                .map_err(|_| TransitError::IdentityOpenFailed)?,
        );
        let (iid, commitment, offer) = parse_id_block(&id_block)?;
        let h2 = sha256(&[&h1, id_ct]);
        Ok(ResponderOpened {
            ss1,
            h2,
            pk_e,
            initiator_key_id: iid,
            responder_key_id: rid,
            commitment,
            offer,
        })
    }

    /// [`Self::accept`] with `ct2`'s then `ct3`'s randomness drawn from `rng`
    /// (both are drawn whatever the mode).
    ///
    /// # Errors
    /// As [`Self::accept`].
    #[allow(clippy::too_many_arguments)]
    pub fn accept_with_rng<D, L>(
        link_id: &[u8; LINK_ID_LEN],
        responder_static_pk: &XWingPublicKey,
        responder_key_id: &str,
        msg1: &[u8],
        decap1: D,
        lookup: L,
        rng: &mut impl CryptoRngCore,
    ) -> Result<(ResponderState, Vec<u8>, Mode), TransitError>
    where
        D: FnOnce(&[u8; XWING_CIPHERTEXT_LEN]) -> Result<SharedSecret, CryptoError>,
        L: FnOnce(&str, &[u8; 32]) -> Option<XWingPublicKey>,
    {
        let r2 = draw::<XWING_ENCAPSULATION_RANDOMNESS_LEN>(rng);
        let r3 = draw::<XWING_ENCAPSULATION_RANDOMNESS_LEN>(rng);
        Self::accept(
            link_id,
            responder_static_pk,
            responder_key_id,
            msg1,
            decap1,
            lookup,
            &r2,
            &r3,
        )
    }

    /// [`Self::accept`] with randomness from the health-latched RNG facade.
    ///
    /// # Errors
    /// As [`Self::accept`]; [`TransitError::RngUnavailable`] if the RNG latch
    /// has failed.
    #[cfg(feature = "random")]
    pub fn accept_random<D, L>(
        link_id: &[u8; LINK_ID_LEN],
        responder_static_pk: &XWingPublicKey,
        responder_key_id: &str,
        msg1: &[u8],
        decap1: D,
        lookup: L,
    ) -> Result<(ResponderState, Vec<u8>, Mode), TransitError>
    where
        D: FnOnce(&[u8; XWING_CIPHERTEXT_LEN]) -> Result<SharedSecret, CryptoError>,
        L: FnOnce(&str, &[u8; 32]) -> Option<XWingPublicKey>,
    {
        let r2 = draw_random::<XWING_ENCAPSULATION_RANDOMNESS_LEN>()?;
        let r3 = draw_random::<XWING_ENCAPSULATION_RANDOMNESS_LEN>()?;
        Self::accept(
            link_id,
            responder_static_pk,
            responder_key_id,
            msg1,
            decap1,
            lookup,
            &r2,
            &r3,
        )
    }
}

/// `id_block = u16 len ‖ initiator_key_id ‖ u8 caps ‖ [H(pk(S_i))] ‖ [f_i]`.
/// A `caps` bit other than [`CAP_STATIC`] and [`CAP_LINK`] is refused, as a
/// `has_static` byte above 1 was refused before the link.
#[allow(clippy::type_complexity)]
fn parse_id_block(
    block: &[u8],
) -> Result<(String, Option<[u8; 32]>, Option<[u8; LINK_FRESH_LEN]>), TransitError> {
    let malformed = |_| TransitError::IdentityBlockMalformed;
    let mut r = Reader(block);
    let len = r.u16().map_err(malformed)?;
    let raw = r.take(len).map_err(malformed)?;
    let caps = r.u8().map_err(malformed)?;
    if caps & !(CAP_STATIC | CAP_LINK) != 0 {
        return Err(TransitError::IdentityBlockMalformed);
    }
    let commitment = if caps & CAP_STATIC != 0 {
        Some(r.array::<32>().map_err(malformed)?)
    } else {
        None
    };
    let offer = if caps & CAP_LINK != 0 {
        Some(r.array::<LINK_FRESH_LEN>().map_err(malformed)?)
    } else {
        None
    };
    r.end().map_err(malformed)?;
    let iid = core::str::from_utf8(raw).map_err(|_| TransitError::KeyIdInvalid)?;
    check_key_id(iid)?;
    Ok((iid.to_owned(), commitment, offer))
}

/// The caller's statement that this end holds no link slot for the peer
/// (FSD-009 §4.4 step 2). [`ResponderOpened::answer`], the one way to answer
/// a `msg1` without the link, takes it, so the no-slot branch is stated at
/// the call. Not `Clone` or `Copy`: one is made per answer.
///
/// Transit cannot see a slot, and making one checks nothing: an end that
/// holds a slot for the peer and makes a `NoSlot` completes a session without
/// the link. An end with a slot calls [`ResponderOpened::require_link`] and
/// [`ResponderOpened::answer_link`] instead.
#[derive(Debug)]
pub struct NoSlot(());

impl NoSlot {
    /// States "this end holds no slot for the peer", for a build that keeps no
    /// slot store.
    ///
    /// A build that links the keyring's slot store MUST NOT call this: it
    /// takes its token from the store's lookup
    /// (`ciris_keyring::link_slot::LinkSlots::hold_to_answer` and `no_slot`),
    /// which gives one only where no slot exists for the peer. Where a build
    /// with a slot store calls it anyway, the rule is the caller's, as it is
    /// for [`Responder::accept`] and [`Initiator::start`].
    #[must_use]
    pub const fn for_a_build_with_no_slot_store() -> Self {
        Self(())
    }
}

/// The responder with `msg1` read and `id_ct` open, before it answers
/// (FSD-009 §4.4 step 2). Holds `ss1`, zeroized when consumed or dropped.
///
/// The caller looks for its link slot for [`Self::initiator_key_id`] now, and
/// answers:
///
/// - **no slot:** [`Self::answer`] with a [`NoSlot`], as `CTKX` v2 (an offer
///   is answered without the link, and the initiator then refuses);
/// - **a slot, readable or not, and no offer:** refuse
///   ([`Self::require_link`] gives [`TransitError::LinkRequired`]);
/// - **a slot that load refuses, or whose hold is out, and an offer:** refuse
///   (the keyring's refusal);
/// - **a slot it can hold, and an offer:** hold it, draw `f_r`, then
///   [`Self::answer_link`].
pub struct ResponderOpened {
    ss1: SharedSecret,
    h2: [u8; 32],
    pk_e: XWingPublicKey,
    initiator_key_id: String,
    responder_key_id: String,
    commitment: Option<[u8; 32]>,
    offer: Option<[u8; LINK_FRESH_LEN]>,
}

impl core::fmt::Debug for ResponderOpened {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ResponderOpened")
            .field("initiator_key_id", &self.initiator_key_id)
            .field("has_static", &self.commitment.is_some())
            .field("offers_link", &self.offer.is_some())
            .finish_non_exhaustive()
    }
}

/// What [`ResponderOpened::respond`] made, before keys are chosen.
struct Responded {
    /// `0x02 ‖ flags ‖ ct2 ‖ [ct3] ‖ [f_r]`.
    head: Vec<u8>,
    h3: [u8; 32],
    prk: Zeroizing<[u8; 32]>,
    bound: Vec<u8>,
    mode: Mode,
    confirm_r: [u8; 32],
}

impl ResponderOpened {
    /// The initiator key id sealed in `id_ct` (claimed until attributed). The
    /// link slot is looked up under this name.
    #[must_use]
    pub fn initiator_key_id(&self) -> &str {
        &self.initiator_key_id
    }

    /// `msg1`'s commitment `H(pk(S_i))`, `None` for `has_static = 0`.
    #[must_use]
    pub fn commitment(&self) -> Option<&[u8; 32]> {
        self.commitment.as_ref()
    }

    /// The offer's fresh bytes `f_i`, when `msg1` offers a link.
    #[must_use]
    pub fn link_offer(&self) -> Option<&[u8; LINK_FRESH_LEN]> {
        self.offer.as_ref()
    }

    /// For a responder that holds a slot for this initiator, in any state:
    /// the offer's `f_i`, or [`TransitError::LinkRequired`] when `msg1`
    /// carried no offer (FSD-009 §4.4, caller rule 7). Ask before holding the
    /// slot.
    ///
    /// # Errors
    /// [`TransitError::LinkRequired`]; the link closes before `msg2`.
    pub fn require_link(&self) -> Result<&[u8; LINK_FRESH_LEN], TransitError> {
        self.offer.as_ref().ok_or(TransitError::LinkRequired)
    }

    /// Answer as `CTKX` v2, for a responder with no slot for this initiator:
    /// `no_slot` states that, at the call. `initiator_static` is the transit
    /// key of the initiator's binding if this node holds it; the mode is
    /// mutual only when it hashes to `msg1`'s commitment. A `msg1` that
    /// offered a link is answered without it, and reports
    /// [`LinkReport::OfferedNotAnswered`]; the initiator then refuses
    /// ([`TransitError::LinkRequired`]).
    ///
    /// # Errors
    /// None in practice; the `Result` keeps [`Responder::accept`]'s shape.
    pub fn answer(
        self,
        no_slot: NoSlot,
        initiator_static: Option<&XWingPublicKey>,
        ct2_rand: &[u8; XWING_ENCAPSULATION_RANDOMNESS_LEN],
        ct3_rand: &[u8; XWING_ENCAPSULATION_RANDOMNESS_LEN],
    ) -> Result<(ResponderState, Vec<u8>, Mode), TransitError> {
        let NoSlot(()) = no_slot;
        let d = self.respond(initiator_static, None, ct2_rand, ct3_rand)?;
        let (keys, k_conf) = keys_from_prk(&d.prk, &d.bound);
        let mut msg2 = d.head;
        msg2.extend_from_slice(&d.confirm_r);
        let link = if self.offer.is_some() {
            LinkReport::OfferedNotAnswered
        } else {
            LinkReport::NotOffered
        };
        Ok((
            ResponderState {
                keys,
                k_conf,
                h3: d.h3,
                mode: d.mode,
                initiator_key_id: self.initiator_key_id,
                commitment: self.commitment,
                bound: d.bound,
                phase: ResponderPhase::AwaitingCtkc,
                key_phase: 0,
                previous: None,
                link,
                k_next: None,
            },
            msg2,
            d.mode,
        ))
    }

    /// [`Self::answer`] with `ct2`'s then `ct3`'s randomness drawn from `rng`.
    ///
    /// # Errors
    /// As [`Self::answer`].
    pub fn answer_with_rng(
        self,
        no_slot: NoSlot,
        initiator_static: Option<&XWingPublicKey>,
        rng: &mut impl CryptoRngCore,
    ) -> Result<(ResponderState, Vec<u8>, Mode), TransitError> {
        let r2 = draw::<XWING_ENCAPSULATION_RANDOMNESS_LEN>(rng);
        let r3 = draw::<XWING_ENCAPSULATION_RANDOMNESS_LEN>(rng);
        self.answer(no_slot, initiator_static, &r2, &r3)
    }

    /// [`Self::answer`] with randomness from the health-latched RNG facade.
    ///
    /// # Errors
    /// [`TransitError::RngUnavailable`] if the RNG latch has failed.
    #[cfg(feature = "random")]
    pub fn answer_random(
        self,
        no_slot: NoSlot,
        initiator_static: Option<&XWingPublicKey>,
    ) -> Result<(ResponderState, Vec<u8>, Mode), TransitError> {
        let r2 = draw_random::<XWING_ENCAPSULATION_RANDOMNESS_LEN>()?;
        let r3 = draw_random::<XWING_ENCAPSULATION_RANDOMNESS_LEN>()?;
        self.answer(no_slot, initiator_static, &r2, &r3)
    }

    /// Answer an offer with the link (FSD-009 §4.4 step 2, last case): this
    /// end holds the initiator's slot and `f_r` is the fresh bytes the hold
    /// drew. Runs the exchange, sets the link flag, and derives `h3` (which
    /// covers `f_r`), `prk`, `confirm_r`, `x` and `k_base`; `prk` is zeroized
    /// before this returns. The caller answers the offer with
    /// [`ResponderLinkPending::x`] and [`ResponderLinkPending::caller_part`],
    /// and sends [`ResponderLinkPending::msg2`] with its proof. Nothing has
    /// changed in the secret.
    ///
    /// # Errors
    /// [`TransitError::LinkRequired`] when `msg1` carried no offer.
    pub fn answer_link(
        self,
        initiator_static: Option<&XWingPublicKey>,
        f_r: &[u8; LINK_FRESH_LEN],
        ct2_rand: &[u8; XWING_ENCAPSULATION_RANDOMNESS_LEN],
        ct3_rand: &[u8; XWING_ENCAPSULATION_RANDOMNESS_LEN],
    ) -> Result<ResponderLinkPending, TransitError> {
        let Some(f_i) = self.offer else {
            return Err(TransitError::LinkRequired);
        };
        let d = self.respond(initiator_static, Some(f_r), ct2_rand, ct3_rand)?;
        let x = expand_prk(&d.prk, &[LABEL_LINK_X, &d.bound]);
        let k_base = expand_prk(&d.prk, &[LABEL_LINK_BASE, &d.bound]);
        let mut caller_part = Vec::with_capacity(32 + d.bound.len());
        caller_part.extend_from_slice(&d.h3);
        caller_part.extend_from_slice(&d.bound);
        Ok(ResponderLinkPending {
            head: d.head,
            confirm_r: d.confirm_r,
            x,
            k_base,
            h3: d.h3,
            bound: d.bound,
            caller_part,
            f_i,
            f_r: *f_r,
            mode: d.mode,
            initiator_key_id: self.initiator_key_id,
            commitment: self.commitment,
            stage: ResponderLinkStage::Answering,
        })
    }

    /// [`Self::answer_link`] with `ct2`'s then `ct3`'s randomness drawn from
    /// `rng`. `f_r` is the caller's (the slot draws it).
    ///
    /// # Errors
    /// As [`Self::answer_link`].
    pub fn answer_link_with_rng(
        self,
        initiator_static: Option<&XWingPublicKey>,
        f_r: &[u8; LINK_FRESH_LEN],
        rng: &mut impl CryptoRngCore,
    ) -> Result<ResponderLinkPending, TransitError> {
        let r2 = draw::<XWING_ENCAPSULATION_RANDOMNESS_LEN>(rng);
        let r3 = draw::<XWING_ENCAPSULATION_RANDOMNESS_LEN>(rng);
        self.answer_link(initiator_static, f_r, &r2, &r3)
    }

    /// [`Self::answer_link`] with randomness from the health-latched RNG facade.
    ///
    /// # Errors
    /// As [`Self::answer_link`]; [`TransitError::RngUnavailable`] if the RNG
    /// latch has failed.
    #[cfg(feature = "random")]
    pub fn answer_link_random(
        self,
        initiator_static: Option<&XWingPublicKey>,
        f_r: &[u8; LINK_FRESH_LEN],
    ) -> Result<ResponderLinkPending, TransitError> {
        let r2 = draw_random::<XWING_ENCAPSULATION_RANDOMNESS_LEN>()?;
        let r3 = draw_random::<XWING_ENCAPSULATION_RANDOMNESS_LEN>()?;
        self.answer_link(initiator_static, f_r, &r2, &r3)
    }

    /// The exchange and the schedule up to `msg2`, with or without `f_r`.
    fn respond(
        &self,
        initiator_static: Option<&XWingPublicKey>,
        f_r: Option<&[u8; LINK_FRESH_LEN]>,
        ct2_rand: &[u8; XWING_ENCAPSULATION_RANDOMNESS_LEN],
        ct3_rand: &[u8; XWING_ENCAPSULATION_RANDOMNESS_LEN],
    ) -> Result<Responded, TransitError> {
        let pk_s = self.commitment.and_then(|c| {
            initiator_static.filter(|pk| bool::from(static_commitment(pk).ct_eq(&c)))
        });
        let (ct2, ss2) = self.pk_e.encapsulate_derand(ct2_rand);
        let mut ikm = Zeroizing::new(Vec::with_capacity(96));
        ikm.extend_from_slice(self.ss1.as_ref());
        ikm.extend_from_slice(ss2.as_ref());
        let mut flags = 0u8;
        if pk_s.is_some() {
            flags |= FLAG_MUTUAL;
        }
        if f_r.is_some() {
            flags |= FLAG_LINK;
        }
        let mut head = Vec::with_capacity(MSG2_LINK_MUTUAL_LEN);
        head.push(MSG2_TYPE);
        head.push(flags);
        head.extend_from_slice(&ct2);
        let mode = if let Some(pk_s) = pk_s {
            let (ct3, ss3) = pk_s.encapsulate_derand(ct3_rand);
            ikm.extend_from_slice(ss3.as_ref());
            head.extend_from_slice(&ct3);
            Mode::Mutual
        } else {
            Mode::FirstContact
        };
        if let Some(f_r) = f_r {
            head.extend_from_slice(f_r);
        }
        // h3 = H(h2 ‖ flags ‖ ct2 ‖ [ct3] ‖ [f_r]): the head after its type byte.
        let h3 = sha256(&[&self.h2, &head[1..]]);
        let bound = bound(&self.initiator_key_id, &self.responder_key_id)?;
        let prk = hmac32(&h3, &[&ikm]);
        let k_conf = ConfirmKey(expand_prk(&prk, &[LABEL_CONFIRM, &bound]));
        let confirm_r = k_conf.mac(MAC_RESPONDER, &h3);
        Ok(Responded {
            head,
            h3,
            prk,
            bound,
            mode,
            confirm_r,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResponderLinkStage {
    /// The proof for `msg2` not yet given.
    Answering,
    /// `msg2` made; waiting for `msg4`.
    SentMsg2,
    /// `msg4` read and parsed; waiting for `K_L` (its proof may still be
    /// refused by the attempt).
    ReadMsg4,
    /// A `msg4` that did not parse: the link closes.
    Closed,
}

/// The responder answering a link, before `K_L` (FSD-009 §4.4 steps 2 and 4).
/// It holds `x` and `k_base`, zeroized when it is completed or dropped, and
/// no key that seals a frame.
///
/// The order it keeps: [`Self::msg2`] once; [`Self::read_msg4`] once, after
/// `msg2`; [`Self::complete`] after `msg4`. Any other order is
/// [`TransitError::OutOfOrder`]. A `msg4` that does not parse closes this
/// state. One that parses but whose proof the attempt refuses leaves the stage
/// as it is: this state does not see the attempt's verdict, and `complete`
/// needs `K_L`, which only a confirmed attempt gives; the caller closes the
/// link on the attempt's refusal.
///
/// **Sealed frames before `msg4`.** No key exists here, so a sealed frame that
/// arrives before `msg4` (the initiator sends `CTKC` right after `msg4`, and
/// lanes are not ordered) cannot be opened yet. The caller holds such frames,
/// within the handshake budget, and opens them with the keys
/// [`Self::complete`] gives; the first must be `CTKC`. Transit keeps no frame
/// buffer. Dropping them costs liveness only (the module's "Sealed frames
/// before `msg4`").
pub struct ResponderLinkPending {
    head: Vec<u8>,
    confirm_r: [u8; 32],
    x: Zeroizing<[u8; LINK_X_LEN]>,
    k_base: Zeroizing<[u8; 32]>,
    h3: [u8; 32],
    bound: Vec<u8>,
    caller_part: Vec<u8>,
    f_i: [u8; LINK_FRESH_LEN],
    f_r: [u8; LINK_FRESH_LEN],
    mode: Mode,
    initiator_key_id: String,
    commitment: Option<[u8; 32]>,
    stage: ResponderLinkStage,
}

impl core::fmt::Debug for ResponderLinkPending {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ResponderLinkPending")
            .field("mode", &self.mode)
            .field("initiator_key_id", &self.initiator_key_id)
            .field("stage", &self.stage)
            .finish_non_exhaustive()
    }
}

impl ResponderLinkPending {
    /// `x = HKDF-Expand(prk, "ciris-transit/v2/link/x" ‖ bound, 32)`, the
    /// whole message the link takes from the exchange.
    #[must_use]
    pub fn x(&self) -> &[u8; LINK_X_LEN] {
        &self.x
    }

    /// The caller's part of the link's transcript: `h3 ‖ bound`.
    #[must_use]
    pub fn caller_part(&self) -> &[u8] {
        &self.caller_part
    }

    /// The offer's fresh bytes `f_i`, from `id_ct`.
    #[must_use]
    pub fn initiator_fresh(&self) -> &[u8; LINK_FRESH_LEN] {
        &self.f_i
    }

    /// This end's fresh bytes `f_r`.
    #[must_use]
    pub fn responder_fresh(&self) -> &[u8; LINK_FRESH_LEN] {
        &self.f_r
    }

    /// The handshake's mode.
    #[must_use]
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// The initiator key id sealed in `id_ct`.
    #[must_use]
    pub fn initiator_key_id(&self) -> &str {
        &self.initiator_key_id
    }

    /// `h3`, which covers `f_r`.
    #[must_use]
    pub fn transcript_hash(&self) -> &[u8; 32] {
        &self.h3
    }

    /// `msg2 = 0x02 ‖ flags ‖ ct2 ‖ [ct3] ‖ f_r ‖ proof_r ‖ confirm_r`, with
    /// `proof_r` the proof the attempt gave when it answered the offer under
    /// this end's current value. Made once.
    ///
    /// # Errors
    /// [`TransitError::OutOfOrder`] after the first call.
    pub fn msg2(&mut self, proof_r: &[u8; LINK_PROOF_LEN]) -> Result<Vec<u8>, TransitError> {
        if self.stage != ResponderLinkStage::Answering {
            return Err(TransitError::OutOfOrder);
        }
        self.stage = ResponderLinkStage::SentMsg2;
        let mut msg2 = Vec::with_capacity(self.head.len() + LINK_PROOF_LEN + 32);
        msg2.extend_from_slice(&self.head);
        msg2.extend_from_slice(proof_r);
        msg2.extend_from_slice(&self.confirm_r);
        Ok(msg2)
    }

    /// Read `msg4`, the initiator's proof, once, after `msg2`. No match for it
    /// closes the link (the caller's attempt says so); nothing has changed.
    ///
    /// # Errors
    /// [`TransitError::OutOfOrder`] before `msg2` or for a second `msg4`;
    /// otherwise as [`parse_msg4`], after which this state is closed. A proof
    /// returned here may still be refused by the attempt (no match): the
    /// caller then closes the link, and nothing has changed.
    pub fn read_msg4(&mut self, msg4: &[u8]) -> Result<[u8; LINK_PROOF_LEN], TransitError> {
        if self.stage != ResponderLinkStage::SentMsg2 {
            return Err(TransitError::OutOfOrder);
        }
        match parse_msg4(msg4) {
            Ok(p) => {
                self.stage = ResponderLinkStage::ReadMsg4;
                Ok(p)
            },
            Err(e) => {
                self.stage = ResponderLinkStage::Closed;
                Err(e)
            },
        }
    }

    /// Derive the link's keys from `K_L` (FSD-009 §4.3) once the attempt has
    /// finished and its state is stored. `moved` is the attempt's new proof
    /// when this end was behind and moved: `msg5` is then returned, to send
    /// before anything else. The responder seals nothing before
    /// [`ResponderState::confirm`] verifies `CTKC`; it then opens any sealed
    /// frames it held from before `msg4`, `CTKC` first. `x`, `k_base` and
    /// `prk_l` are zeroized; this keeps no copy of `K_L` beyond what the HMAC
    /// implementation leaves (the module's "Not given here"). `k_next` is kept
    /// only while the link can be promoted (first contact with a commitment).
    ///
    /// Transit does not see the attempt's verdict: it accepts this call after
    /// `msg4` has been read whether or not the attempt confirmed. `K_L` exists
    /// only for a confirmed attempt (`ciris_crypto::link::Attempt::finish`
    /// refuses otherwise), and on the attempt's refusal the caller closes the
    /// link instead.
    ///
    /// # Errors
    /// [`TransitError::OutOfOrder`] before `msg4` has been read, or after a
    /// `msg4` that did not parse.
    pub fn complete(
        self,
        k_l: &[u8; LINK_KEY_LEN],
        moved: Option<&[u8; LINK_PROOF_LEN]>,
    ) -> Result<(ResponderState, Option<Vec<u8>>), TransitError> {
        if self.stage != ResponderLinkStage::ReadMsg4 {
            return Err(TransitError::OutOfOrder);
        }
        let (keys, k_conf, k_next) = derive_link_keys(k_l, &self.k_base, &self.bound);
        let promotable = self.mode == Mode::FirstContact && self.commitment.is_some();
        let msg5 = moved.map(|p| proof_message(MSG5_TYPE, p));
        Ok((
            ResponderState {
                keys,
                k_conf,
                h3: self.h3,
                mode: self.mode,
                initiator_key_id: self.initiator_key_id,
                commitment: self.commitment,
                bound: self.bound,
                phase: ResponderPhase::AwaitingCtkc,
                key_phase: 0,
                previous: None,
                link: LinkReport::Mixed,
                k_next: promotable.then_some(k_next),
            },
            msg5,
        ))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResponderPhase {
    AwaitingCtkc,
    Confirmed,
    AwaitingPromotionCtkc,
}

/// The responder's side of a keyed link.
pub struct ResponderState {
    keys: SessionKeys,
    k_conf: ConfirmKey,
    h3: [u8; 32],
    mode: Mode,
    initiator_key_id: String,
    commitment: Option<[u8; 32]>,
    bound: Vec<u8>,
    phase: ResponderPhase,
    key_phase: u8,
    previous: Option<SessionKeys>,
    link: LinkReport,
    /// With a link, the promotion key, held while the link can be promoted.
    k_next: Option<Zeroizing<[u8; SESSION_KEY_LEN]>>,
}

impl core::fmt::Debug for ResponderState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ResponderState")
            .field("mode", &self.mode)
            .field("initiator_key_id", &self.initiator_key_id)
            .field("phase", &self.phase)
            .field("key_phase", &self.key_phase)
            .field("link", &self.link)
            .finish_non_exhaustive()
    }
}

impl ResponderState {
    /// Check the initiator's first sealed frame, which MUST be `CTKC`. Mutual
    /// → [`Confirmation::Attributed`]; first contact →
    /// [`Confirmation::FirstContactConfirmed`].
    ///
    /// # Errors
    /// [`TransitError::NotCtkc`], [`TransitError::CtkcMismatch`],
    /// [`TransitError::Truncated`], [`TransitError::TrailingBytes`] (the link
    /// closes); [`TransitError::OutOfOrder`] if already confirmed.
    pub fn confirm(&mut self, ctkc: &[u8]) -> Result<Confirmation, TransitError> {
        if self.phase != ResponderPhase::AwaitingCtkc {
            return Err(TransitError::OutOfOrder);
        }
        self.k_conf.verify_ctkc(ctkc, &self.h3)?;
        self.phase = ResponderPhase::Confirmed;
        Ok(match self.mode {
            Mode::Mutual => Confirmation::Attributed,
            Mode::FirstContact => Confirmation::FirstContactConfirmed,
        })
    }

    /// Promote a confirmed first-contact link: `initiator_static_pk` is the
    /// transit key of the binding now held, which MUST hash to msg1's
    /// commitment. Returns `msg3`, to send on the sealed link. The responder
    /// switches its keys to the new phase (frames it sends after `msg3` use
    /// them) and keeps the old keys in [`Self::previous_keys`]. With a link
    /// the rekey is [`link_promotion_rekey`], keyed by `k_next`, which is then
    /// zeroized.
    ///
    /// # Errors
    /// [`TransitError::NotPromotable`], [`TransitError::PromotionCommitmentMismatch`]
    /// (the link stays at first contact).
    pub fn promote(
        &mut self,
        initiator_static_pk: &XWingPublicKey,
        encaps_rand: &[u8; XWING_ENCAPSULATION_RANDOMNESS_LEN],
    ) -> Result<Vec<u8>, TransitError> {
        let commitment = match (self.mode, self.phase, self.commitment) {
            (Mode::FirstContact, ResponderPhase::Confirmed, Some(c))
                if self.link != LinkReport::Mixed || self.k_next.is_some() =>
            {
                c
            },
            _ => return Err(TransitError::NotPromotable),
        };
        if !bool::from(static_commitment(initiator_static_pk).ct_eq(&commitment)) {
            return Err(TransitError::PromotionCommitmentMismatch);
        }
        let (ct3p, ss3p) = initiator_static_pk.encapsulate_derand(encaps_rand);
        let (h3p, keys, conf) = match self.k_next.take() {
            Some(k_next) => link_promotion_rekey(&self.h3, &ct3p, &k_next, &ss3p, &self.bound),
            None => promotion_rekey(&self.h3, &ct3p, &self.keys, &ss3p, &self.bound),
        };
        self.previous = Some(core::mem::replace(&mut self.keys, keys));
        self.k_conf = conf;
        self.h3 = h3p;
        self.key_phase = self.key_phase.wrapping_add(1);
        self.phase = ResponderPhase::AwaitingPromotionCtkc;
        let mut msg3 = Vec::with_capacity(MSG3_LEN);
        msg3.push(MSG3_TYPE);
        msg3.extend_from_slice(&ct3p);
        Ok(msg3)
    }

    /// [`Self::promote`] with randomness from `rng`.
    ///
    /// # Errors
    /// As [`Self::promote`].
    pub fn promote_with_rng(
        &mut self,
        initiator_static_pk: &XWingPublicKey,
        rng: &mut impl CryptoRngCore,
    ) -> Result<Vec<u8>, TransitError> {
        let r = draw::<XWING_ENCAPSULATION_RANDOMNESS_LEN>(rng);
        self.promote(initiator_static_pk, &r)
    }

    /// Check `CTKC'`, the initiator's first frame of the new phase. On success
    /// the link is mutual and the initiator attributed.
    ///
    /// # Errors
    /// As [`Self::confirm`]; [`TransitError::OutOfOrder`] without a pending
    /// promotion.
    pub fn confirm_promotion(&mut self, ctkc: &[u8]) -> Result<Confirmation, TransitError> {
        if self.phase != ResponderPhase::AwaitingPromotionCtkc {
            return Err(TransitError::OutOfOrder);
        }
        self.k_conf.verify_ctkc(ctkc, &self.h3)?;
        self.phase = ResponderPhase::Confirmed;
        self.mode = Mode::Mutual;
        Ok(Confirmation::Attributed)
    }

    /// The handshake's mode (mutual after a confirmed promotion).
    #[must_use]
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// What this handshake reports of the link (FSD-009 §4.7):
    /// [`LinkReport::NotOffered`], [`LinkReport::OfferedNotAnswered`] (a
    /// responder with no slot answered an offer without the link) or
    /// [`LinkReport::Mixed`].
    #[must_use]
    pub fn link_report(&self) -> LinkReport {
        self.link
    }

    /// Whether the initiator is attributed: mutual and `CTKC` (or `CTKC'`)
    /// verified.
    #[must_use]
    pub fn is_attributed(&self) -> bool {
        self.mode == Mode::Mutual && self.phase == ResponderPhase::Confirmed
    }

    /// The initiator key id sealed in `id_ct` (claimed until attributed).
    #[must_use]
    pub fn initiator_key_id(&self) -> &str {
        &self.initiator_key_id
    }

    /// msg1's commitment `H(pk(S_i))`, `None` for `has_static = 0`.
    #[must_use]
    pub fn commitment(&self) -> Option<&[u8; 32]> {
        self.commitment.as_ref()
    }

    /// The current phase's keys.
    #[must_use]
    pub fn keys(&self) -> &SessionKeys {
        &self.keys
    }

    /// The previous phase's keys, kept after promotion until
    /// [`Self::retire_previous_keys`].
    #[must_use]
    pub fn previous_keys(&self) -> Option<&SessionKeys> {
        self.previous.as_ref()
    }

    /// Zeroize the previous phase's keys.
    pub fn retire_previous_keys(&mut self) {
        self.previous = None;
    }

    /// The current phase's `k_conf`.
    #[must_use]
    pub fn confirm_key(&self) -> &ConfirmKey {
        &self.k_conf
    }

    /// The key phase: 0 at the handshake, 1 after promotion.
    #[must_use]
    pub fn key_phase(&self) -> u8 {
        self.key_phase
    }

    /// The current transcript hash (`h3`, then `h3'`).
    #[must_use]
    pub fn transcript_hash(&self) -> &[u8; 32] {
        &self.h3
    }
}

/// Split a handshake message into `CTKX` v2 parts of at most `max_part_len`
/// bytes each, headers included: a start part `"CTKX" ‖ 0x02 ‖ 0x00 ‖
/// u32 total_len ‖ bytes`, then continuations `"CTKX" ‖ 0x02 ‖ 0x01 ‖ bytes`.
///
/// # Errors
/// [`TransitError::FramingTooLarge`] for an empty or over-8-KiB message;
/// [`TransitError::BadLength`] if `max_part_len` leaves no room for bytes.
pub fn encode_parts(msg: &[u8], max_part_len: usize) -> Result<Vec<Vec<u8>>, TransitError> {
    if msg.is_empty() || msg.len() > MAX_MESSAGE_LEN {
        return Err(TransitError::FramingTooLarge);
    }
    if max_part_len <= START_HEADER_LEN {
        return Err(TransitError::BadLength);
    }
    let first = (max_part_len - START_HEADER_LEN).min(msg.len());
    let mut start = Vec::with_capacity(START_HEADER_LEN + first);
    start.extend_from_slice(FRAMING_MAGIC);
    start.push(FRAMING_VERSION);
    start.push(PART_START);
    #[allow(clippy::cast_possible_truncation)]
    start.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    start.extend_from_slice(&msg[..first]);
    let mut parts = vec![start];
    for chunk in msg[first..].chunks(max_part_len - CONTINUATION_HEADER_LEN) {
        let mut p = Vec::with_capacity(CONTINUATION_HEADER_LEN + chunk.len());
        p.extend_from_slice(FRAMING_MAGIC);
        p.push(FRAMING_VERSION);
        p.push(PART_CONTINUATION);
        p.extend_from_slice(chunk);
        parts.push(p);
    }
    Ok(parts)
}

/// Reassembles one handshake message from `CTKX` v2 parts.
#[derive(Debug, Default)]
pub struct Reassembler {
    total: Option<usize>,
    buf: Vec<u8>,
    done: bool,
}

impl Reassembler {
    /// An empty reassembler.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one part. Returns the message when it completes.
    ///
    /// # Errors
    /// [`TransitError::FramingV1Refused`] for version 0x01,
    /// [`TransitError::FramingVersionUnsupported`], [`TransitError::FramingMalformed`],
    /// [`TransitError::FramingPartKind`], [`TransitError::FramingTooLarge`],
    /// [`TransitError::FramingOutOfOrder`], [`TransitError::TrailingBytes`]
    /// (a part overruns `total_len`).
    pub fn push(&mut self, part: &[u8]) -> Result<Option<Vec<u8>>, TransitError> {
        if part.len() < CONTINUATION_HEADER_LEN || &part[..4] != FRAMING_MAGIC {
            return Err(TransitError::FramingMalformed);
        }
        match part[4] {
            0x01 => return Err(TransitError::FramingV1Refused),
            FRAMING_VERSION => {},
            _ => return Err(TransitError::FramingVersionUnsupported),
        }
        if self.done {
            return Err(TransitError::FramingOutOfOrder);
        }
        let body = match part[5] {
            PART_START => {
                if self.total.is_some() {
                    return Err(TransitError::FramingOutOfOrder);
                }
                if part.len() < START_HEADER_LEN {
                    return Err(TransitError::FramingMalformed);
                }
                let total = u32::from_be_bytes([part[6], part[7], part[8], part[9]]) as usize;
                if total == 0 || total > MAX_MESSAGE_LEN {
                    return Err(TransitError::FramingTooLarge);
                }
                self.total = Some(total);
                &part[START_HEADER_LEN..]
            },
            PART_CONTINUATION => {
                if self.total.is_none() {
                    return Err(TransitError::FramingOutOfOrder);
                }
                &part[CONTINUATION_HEADER_LEN..]
            },
            _ => return Err(TransitError::FramingPartKind),
        };
        let total = self.total.unwrap_or_default();
        if self.buf.len() + body.len() > total {
            return Err(TransitError::TrailingBytes);
        }
        self.buf.extend_from_slice(body);
        if self.buf.len() == total {
            self.done = true;
            return Ok(Some(core::mem::take(&mut self.buf)));
        }
        Ok(None)
    }
}

// --------------------------------------------------------------------------
// The per-frame link seal, frame version 0x02 with key phases
// --------------------------------------------------------------------------

/// Seal frame version of this module (key phases). The leading byte of every
/// sealed frame.
pub const SEAL_FRAME_VERSION: u8 = 0x02;
/// v1's seal frame version (`0x01 ‖ counter ‖ …`), refused by name
/// ([`FrameError::V1Refused`]).
pub const SEAL_FRAME_VERSION_V1: u8 = 0x01;
/// HKDF info of the per-direction seal key `k`.
pub const LABEL_LINK_SEAL: &[u8] = b"CIRIS-E1-LINK-SEAL-V2";
/// Header length: version, phase, `u64_be` counter.
pub const SEAL_HEADER_LEN: usize = 1 + 1 + 8;
/// The AES-256-GCM tag length.
pub const SEAL_TAG_LEN: usize = AEAD_TAG_LEN;
/// The shortest frame: a header and a tag (an empty plaintext).
pub const SEAL_OVERHEAD: usize = SEAL_HEADER_LEN + SEAL_TAG_LEN;
/// Each lane's replay window, in frames.
pub const REPLAY_WINDOW: u64 = 128;
/// Key phase 0: the keys from `msg2`.
pub const PHASE_HANDSHAKE: u8 = 0;
/// Key phase 1: the keys from a promotion (`k_i2r'`, `k_r2i'`).
pub const PHASE_PROMOTED: u8 = 1;

const LANE_COUNT: usize = 5;

/// A link carrier. Each has its own counter and replay window, because lanes
/// are not ordered with one another; the lane is in the nonce and the AAD but
/// not on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Lane {
    /// A Channel message.
    Channel = 1,
    /// A Resource transfer.
    Resource = 2,
    /// A link request's data.
    Request = 3,
    /// A link response's data.
    Response = 4,
    /// A link datagram.
    Datagram = 5,
}

impl Lane {
    /// Every lane, in wire order.
    pub const ALL: [Self; LANE_COUNT] = [
        Self::Channel,
        Self::Resource,
        Self::Request,
        Self::Response,
        Self::Datagram,
    ];

    /// The lane byte in the nonce and the AAD.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// The lane with this byte, if any.
    #[must_use]
    pub const fn from_u8(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Channel),
            2 => Some(Self::Resource),
            3 => Some(Self::Request),
            4 => Some(Self::Response),
            5 => Some(Self::Datagram),
            _ => None,
        }
    }

    const fn index(self) -> usize {
        self as usize - 1
    }
}

/// `k = HKDF-SHA256(ikm = k_dir, salt = link_id, info = "CIRIS-E1-LINK-SEAL-V2")`,
/// the AES-256-GCM key of one direction in one key phase. `k_dir` is `k_i2r` or
/// `k_r2i` (phase 0) or their promoted successors (phase 1).
#[must_use]
pub fn link_seal_key(
    k_dir: &[u8; SESSION_KEY_LEN],
    link_id: &[u8; LINK_ID_LEN],
) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(&link_id[..]), &k_dir[..]);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(LABEL_LINK_SEAL, out.as_mut())
        .expect("32 bytes is within HKDF-SHA256's output bound");
    out
}

/// `nonce = lane ‖ 0x000000 ‖ counter u64_be`.
fn seal_nonce(lane: Lane, counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[0] = lane.as_u8();
    n[4..].copy_from_slice(&counter.to_be_bytes());
    n
}

/// `aad = 0x02 ‖ lane ‖ phase ‖ link_id`.
fn seal_aad(lane: Lane, phase: u8, link_id: &[u8; LINK_ID_LEN]) -> [u8; 3 + LINK_ID_LEN] {
    let mut a = [0u8; 3 + LINK_ID_LEN];
    a[0] = SEAL_FRAME_VERSION;
    a[1] = lane.as_u8();
    a[2] = phase;
    a[3..].copy_from_slice(link_id);
    a
}

/// Seal one frame: `0x02 ‖ phase ‖ counter u64_be ‖ AES-256-GCM(k, nonce, aad,
/// pt) ‖ tag[16]`, with `k` from [`link_seal_key`].
///
/// The caller owns the counter: one per lane, strictly increasing, and
/// continuing across the phase change. A counter MUST NOT repeat on a lane
/// within a phase. `phase` is written as given and not checked, so the
/// known answers can build the frames a receiver refuses; a sender uses only
/// [`PHASE_HANDSHAKE`] and [`PHASE_PROMOTED`], switching every lane to phase 1
/// once it has sent or received `CTKC'`.
#[must_use]
pub fn seal_frame(
    k_dir: &[u8; SESSION_KEY_LEN],
    link_id: &[u8; LINK_ID_LEN],
    lane: Lane,
    phase: u8,
    counter: u64,
    pt: &[u8],
) -> Vec<u8> {
    let k = link_seal_key(k_dir, link_id);
    let nonce = seal_nonce(lane, counter);
    let aad = seal_aad(lane, phase, link_id);
    let ct = aead(&k)
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: pt, aad: &aad })
        .expect("AES-256-GCM seals any input under a 32-byte key");
    let mut out = Vec::with_capacity(SEAL_HEADER_LEN + ct.len());
    out.push(SEAL_FRAME_VERSION);
    out.push(phase);
    out.extend_from_slice(&counter.to_be_bytes());
    out.extend_from_slice(&ct);
    out
}

/// A refused sealed frame. **Every variant means the caller closes the
/// link**; a frame the link survives is an [`OpenOutcome`] instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FrameError {
    /// Shorter than [`SEAL_OVERHEAD`] (or empty).
    #[error("link seal: frame truncated")]
    Truncated,
    /// Seal frame version 0x01: v1 is refused after the cut.
    #[error("link seal: v1 frame refused")]
    V1Refused,
    /// A seal frame version other than 0x01 or 0x02.
    #[error("link seal: frame version unsupported")]
    VersionUnsupported,
    /// A phase byte of 2 or more: a link is promoted at most once.
    #[error("link seal: unknown key phase")]
    UnknownPhase,
    /// A phase-1 frame on a link this receiver has not promoted.
    #[error("link seal: phase 1 before promotion")]
    PhaseBeforePromotion,
    /// A frame of a known, held phase fails AEAD.
    #[error("link seal: frame does not open")]
    OpenFailed,
    /// [`FrameOpener::promote`] called on a link already promoted.
    #[error("link seal: link already promoted")]
    AlreadyPromoted,
}

impl FrameError {
    /// The stable refusal name, as the seal-frame known answers record it.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Truncated => "seal_truncated",
            Self::V1Refused => "seal_v1_refused",
            Self::VersionUnsupported => "seal_version_unsupported",
            Self::UnknownPhase => "seal_unknown_phase",
            Self::PhaseBeforePromotion => "seal_phase_before_promotion",
            Self::OpenFailed => "seal_open_failed",
            Self::AlreadyPromoted => "seal_already_promoted",
        }
    }
}

/// What [`FrameOpener::open`] did with a frame the link survives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenOutcome {
    /// The frame opened and its counter is fresh: deliver the plaintext.
    Plaintext(Vec<u8>),
    /// A phase-0 frame on a lane whose phase-0 keys are retired: late, not
    /// forged. Dropped unopened and counted ([`FrameOpener::seal_stale_phase`]).
    DroppedStale,
    /// The frame opened, but its counter repeats inside the lane's window or
    /// is older than it. Dropped and counted
    /// ([`FrameOpener::seal_dropped_replay`]), as in v1: the tag is valid, so
    /// the peer holds the keys.
    DroppedReplay,
}

/// Highest counter accepted plus a bitmap of the [`REPLAY_WINDOW`] below it.
#[derive(Debug, Default, Clone, Copy)]
struct ReplayWindow {
    highest: Option<u64>,
    /// Bit `i` set iff `highest - i` was accepted.
    seen: u128,
}

impl ReplayWindow {
    /// Accept `c` once, or refuse it.
    fn accept(&mut self, c: u64) -> bool {
        let Some(h) = self.highest else {
            self.highest = Some(c);
            self.seen = 1;
            return true;
        };
        if c > h {
            let shift = c - h;
            self.seen = if shift >= REPLAY_WINDOW {
                0
            } else {
                self.seen << shift
            };
            self.seen |= 1;
            self.highest = Some(c);
            return true;
        }
        let back = h - c;
        if back >= REPLAY_WINDOW {
            return false;
        }
        let bit = 1u128 << back;
        if self.seen & bit != 0 {
            return false;
        }
        self.seen |= bit;
        true
    }
}

/// The receiving half of one link's seal: the open keys of each phase held,
/// and per lane whether phase 0 is retired and the replay window.
///
/// [`open`](Self::open) classifies a frame by its clear phase byte before
/// opening it:
///
/// - phase 0 on a lane whose phase-0 keys are retired (phase 1 seen on that
///   lane, or [`retire_phase0`](Self::retire_phase0) at the end of the
///   handshake budget): [`OpenOutcome::DroppedStale`], the link stays open;
/// - phase 2 or more, or phase 1 before [`promote`](Self::promote):
///   [`FrameError::UnknownPhase`] / [`FrameError::PhaseBeforePromotion`];
/// - a held phase that fails AEAD: [`FrameError::OpenFailed`];
/// - a frame that opened with a repeated or too-old counter:
///   [`OpenOutcome::DroppedReplay`]. The window moves only for a frame that
///   opened, so forged counters cannot push real frames out of it. It is
///   shared by both phases, because counters continue across the change.
///
/// Every [`FrameError`] means close the link; the opener is then not reused.
pub struct FrameOpener {
    role: Role,
    link_id: [u8; LINK_ID_LEN],
    phase0: Option<Zeroizing<[u8; 32]>>,
    phase1: Option<Zeroizing<[u8; 32]>>,
    phase0_retired: [bool; LANE_COUNT],
    windows: [ReplayWindow; LANE_COUNT],
    stale: u64,
    replays: u64,
}

impl core::fmt::Debug for FrameOpener {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FrameOpener")
            .field("role", &self.role)
            .field("promoted", &self.is_promoted())
            .field("phase0_retired", &self.phase0_retired)
            .field("seal_stale_phase", &self.stale)
            .field("seal_dropped_replay", &self.replays)
            .finish_non_exhaustive()
    }
}

impl FrameOpener {
    /// The receiver of `role` on `link_id`, holding phase 0 from the `msg2`
    /// keys. It opens the peer's direction: `k_i2r` at the responder, `k_r2i`
    /// at the initiator.
    #[must_use]
    pub fn new(
        role: Role,
        k_i2r: &[u8; SESSION_KEY_LEN],
        k_r2i: &[u8; SESSION_KEY_LEN],
        link_id: &[u8; LINK_ID_LEN],
    ) -> Self {
        Self {
            role,
            link_id: *link_id,
            phase0: Some(link_seal_key(Self::pick(role, k_i2r, k_r2i), link_id)),
            phase1: None,
            phase0_retired: [false; LANE_COUNT],
            windows: [ReplayWindow::default(); LANE_COUNT],
            stale: 0,
            replays: 0,
        }
    }

    /// [`new`](Self::new) from the handshake's [`SessionKeys`].
    #[must_use]
    pub fn from_session_keys(role: Role, keys: &SessionKeys, link_id: &[u8; LINK_ID_LEN]) -> Self {
        Self::new(role, keys.k_i2r(), keys.k_r2i(), link_id)
    }

    fn pick<'k>(
        role: Role,
        k_i2r: &'k [u8; SESSION_KEY_LEN],
        k_r2i: &'k [u8; SESSION_KEY_LEN],
    ) -> &'k [u8; SESSION_KEY_LEN] {
        match role {
            Role::Initiator => k_r2i,
            Role::Responder => k_i2r,
        }
    }

    /// Install phase 1 from the promotion keys `k_i2r'` / `k_r2i'`. Phase 0's
    /// keys stay held on each lane until phase 1 is seen there, or until
    /// [`retire_phase0`](Self::retire_phase0).
    ///
    /// # Errors
    /// [`FrameError::AlreadyPromoted`]: a link is promoted at most once.
    pub fn promote(
        &mut self,
        k_i2r_prime: &[u8; SESSION_KEY_LEN],
        k_r2i_prime: &[u8; SESSION_KEY_LEN],
    ) -> Result<(), FrameError> {
        if self.phase1.is_some() {
            return Err(FrameError::AlreadyPromoted);
        }
        self.phase1 = Some(link_seal_key(
            Self::pick(self.role, k_i2r_prime, k_r2i_prime),
            &self.link_id,
        ));
        Ok(())
    }

    /// [`promote`](Self::promote) from the promotion's [`SessionKeys`].
    ///
    /// # Errors
    /// As [`promote`](Self::promote).
    pub fn promote_session_keys(&mut self, keys: &SessionKeys) -> Result<(), FrameError> {
        self.promote(keys.k_i2r(), keys.k_r2i())
    }

    /// Retire phase 0 on every lane and zeroize its key: the handshake budget
    /// after the promotion has run out. Before a promotion it does nothing,
    /// because phase 0 is then the link's only phase.
    pub fn retire_phase0(&mut self) {
        if self.is_promoted() {
            self.phase0_retired = [true; LANE_COUNT];
            self.phase0 = None;
        }
    }

    /// Whether phase 1 is installed.
    #[must_use]
    pub fn is_promoted(&self) -> bool {
        self.phase1.is_some()
    }

    /// Whether phase-0 frames still open on `lane`.
    #[must_use]
    pub fn holds_phase0(&self, lane: Lane) -> bool {
        self.phase0.is_some() && !self.phase0_retired[lane.index()]
    }

    /// Frames dropped as a stale phase (the `seal_stale_phase` counter).
    #[must_use]
    pub fn seal_stale_phase(&self) -> u64 {
        self.stale
    }

    /// Frames that opened but were dropped by the replay window.
    #[must_use]
    pub fn seal_dropped_replay(&self) -> u64 {
        self.replays
    }

    /// Open one frame received on `lane`.
    ///
    /// # Errors
    /// Every [`FrameError`] closes the link: [`FrameError::Truncated`],
    /// [`FrameError::V1Refused`], [`FrameError::VersionUnsupported`],
    /// [`FrameError::UnknownPhase`], [`FrameError::PhaseBeforePromotion`],
    /// [`FrameError::OpenFailed`].
    pub fn open(&mut self, lane: Lane, frame: &[u8]) -> Result<OpenOutcome, FrameError> {
        match frame.first() {
            None => return Err(FrameError::Truncated),
            Some(&SEAL_FRAME_VERSION) => {},
            Some(&SEAL_FRAME_VERSION_V1) => return Err(FrameError::V1Refused),
            Some(_) => return Err(FrameError::VersionUnsupported),
        }
        if frame.len() < SEAL_OVERHEAD {
            return Err(FrameError::Truncated);
        }
        let phase = frame[1];
        let mut be = [0u8; 8];
        be.copy_from_slice(&frame[2..SEAL_HEADER_LEN]);
        let counter = u64::from_be_bytes(be);
        let i = lane.index();
        let key = match phase {
            PHASE_HANDSHAKE => match &self.phase0 {
                Some(k) if !self.phase0_retired[i] => k,
                _ => {
                    self.stale += 1;
                    return Ok(OpenOutcome::DroppedStale);
                },
            },
            PHASE_PROMOTED => match &self.phase1 {
                Some(k) => k,
                None => return Err(FrameError::PhaseBeforePromotion),
            },
            _ => return Err(FrameError::UnknownPhase),
        };
        let nonce = seal_nonce(lane, counter);
        let aad = seal_aad(lane, phase, &self.link_id);
        let pt = aead(key)
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &frame[SEAL_HEADER_LEN..],
                    aad: &aad,
                },
            )
            .map_err(|_| FrameError::OpenFailed)?;
        if phase == PHASE_PROMOTED && !self.phase0_retired[i] {
            self.phase0_retired[i] = true;
            if self.phase0_retired.iter().all(|r| *r) {
                self.phase0 = None;
            }
        }
        if self.windows[i].accept(counter) {
            Ok(OpenOutcome::Plaintext(pt))
        } else {
            self.replays += 1;
            Ok(OpenOutcome::DroppedReplay)
        }
    }
}

// --------------------------------------------------------------------------
// The link-stream seal: a byte stream on a link, a key and a count per stream
// --------------------------------------------------------------------------

pub mod link_stream;

#[cfg(test)]
mod tests {
    use super::*;

    fn decap(
        sk: &XWingSecretKey,
    ) -> impl FnOnce(&[u8; XWING_CIPHERTEXT_LEN]) -> Result<SharedSecret, CryptoError> + '_ {
        move |ct| sk.decapsulate(ct)
    }

    #[test]
    fn mutual_round_trip_and_sizes() {
        let sr = XWingSecretKey::from_seed([1; 32]);
        let si = XWingSecretKey::from_seed([2; 32]);
        let (pr, pi) = (sr.public_key(), si.public_key());
        let link = [9u8; 16];
        let (st, m1) =
            Initiator::start(&link, &pr, "r", "i", Some(&pi), &[3; 32], &[4; 64]).unwrap();
        let pi2 = pi.clone();
        let (mut rs, m2, mode) = Responder::accept(
            &link,
            &pr,
            "r",
            &m1,
            decap(&sr),
            |_, _| Some(pi2),
            &[5; 64],
            &[6; 64],
        )
        .unwrap();
        assert_eq!(mode, Mode::Mutual);
        assert_eq!(m2.len(), MSG2_MUTUAL_LEN);
        let il = st.finish(&m2, Some(decap(&si))).unwrap();
        assert_eq!(il.keys().k_i2r(), rs.keys().k_i2r());
        assert_eq!(il.keys().k_r2i(), rs.keys().k_r2i());
        assert_ne!(il.keys().k_i2r(), il.keys().k_r2i());
        assert!(!rs.is_attributed());
        assert_eq!(rs.confirm(il.ctkc()).unwrap(), Confirmation::Attributed);
        assert!(rs.is_attributed());
        assert_eq!(rs.confirm(il.ctkc()), Err(TransitError::OutOfOrder));
    }

    #[test]
    fn first_contact_then_promotion() {
        let sr = XWingSecretKey::from_seed([1; 32]);
        let si = XWingSecretKey::from_seed([2; 32]);
        let (pr, pi) = (sr.public_key(), si.public_key());
        let link = [9u8; 16];
        let (st, m1) =
            Initiator::start(&link, &pr, "r", "i", Some(&pi), &[3; 32], &[4; 64]).unwrap();
        let (mut rs, m2, mode) = Responder::accept(
            &link,
            &pr,
            "r",
            &m1,
            decap(&sr),
            |_, _| None,
            &[5; 64],
            &[6; 64],
        )
        .unwrap();
        assert_eq!(mode, Mode::FirstContact);
        assert_eq!(m2.len(), MSG2_FIRST_CONTACT_LEN);
        let mut il = st.finish(&m2, Some(decap(&si))).unwrap();
        // Promotion before CTKC is refused.
        assert_eq!(rs.promote(&pi, &[7; 64]), Err(TransitError::NotPromotable));
        assert_eq!(
            rs.confirm(il.ctkc()).unwrap(),
            Confirmation::FirstContactConfirmed
        );
        let m3 = rs.promote(&pi, &[7; 64]).unwrap();
        assert_eq!(m3.len(), MSG3_LEN);
        let ctkc2 = il.on_promote(&m3, decap(&si)).unwrap();
        assert_eq!(il.keys().k_i2r(), rs.keys().k_i2r());
        assert_eq!(il.key_phase(), 1);
        assert_eq!(
            rs.previous_keys().unwrap().k_i2r(),
            il.previous_keys().unwrap().k_i2r()
        );
        assert_eq!(
            rs.confirm_promotion(&ctkc2).unwrap(),
            Confirmation::Attributed
        );
        assert!(rs.is_attributed());
    }

    #[test]
    fn framing_round_trip() {
        let msg: Vec<u8> = (0..3000u32).map(|i| i as u8).collect();
        let parts = encode_parts(&msg, 400).unwrap();
        let mut r = Reassembler::new();
        let mut out = None;
        for p in &parts {
            assert!(p.len() <= 400);
            out = r.push(p).unwrap();
        }
        assert_eq!(out.unwrap(), msg);
    }
}
