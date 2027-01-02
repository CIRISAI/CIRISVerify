# CC 5.3.3.10 link handshake: proposed wire (`CTKX` v2)

**Status: AGREED and IMPLEMENTED** (`ciris_crypto::transit`, verify 23.1.0), revised after edge's review (`handshake_v2_review.md`). This is verify's half of the joint submission with edge (CIRISEdge#1007). Eric ruled that it lands in the refactor cut. Edge accepted it, and the constitution confirmed its reading of CC 5.3.3.10. It is implemented as `ciris_crypto::transit` (feature `transit`, `no_std`), with known answers at `src/ciris-crypto/tests/vectors/transit/transit_ctkx_v2_v1.json`. It replaces `ciris_crypto::transit_kex` (`CTKX` v1: one message, responder-only, X25519 + ML-KEM under HKDF) as a hard cut.

The hardened link (`FSD/FSD-009_HARDENED_LINK.md` §4) is bound to this handshake as an option an initiator offers; see [The hardened link](#the-hardened-link-fsd-009-4). A session whose initiator does not offer is this document's handshake byte for byte.

## What CC 5.3.3.10 requires

- **A KEM-authenticated handshake.** Nobody signs to open a link.
- **The hybrid KEM is X-Wing.** Each node's static is the transit pair its signed binding publishes, minted fresh for this edition.
- **Two messages, one flight:**
  - the initiator sends an ephemeral public key, an encapsulation to the responder's static, and its own identity sealed under the keys so derived;
  - the responder answers with an encapsulation to the initiator's ephemeral, an encapsulation to the initiator's static where it holds the initiator's binding, and a key confirmation.
- **Session keys** derive from every shared secret present.
- **Known initiator:** the handshake is mutual. **Unknown initiator, at first contact:** the encapsulation to its static is omitted. The link is still sealed and forward-secret, and a later encapsulation on the same link promotes it to mutual.
- **Thirteen frames:** it fits one flight of thirteen frames at the Reticulum base size.

## Primitives

- **`XW`:** X-Wing, draft-connolly-cfrg-xwing-kem (draft-11 is identical to draft-06 for decapsulation, checked against edge's `kat_outfox_xwing_v1`), via `ciris_crypto::xwing`. Sizes:
  - public key 1216 bytes (`pk_M ‖ pk_X`);
  - ciphertext 1120 bytes;
  - shared secret 32 bytes.
- **`H`:** SHA-256.
- **`HKDF`:** HKDF-SHA256 (RFC 5869).
- **`MAC`:** HMAC-SHA256.
- **`AEAD`:** AES-256-GCM.
- **Suite identifier:** `transit_xwing_hkdf_sha256` (snake_case under CC 3.3.2's rule).

## Keys

| Key | Holder | Where it lives (FSD/WASM_NODE §8.5, as Eric ruled) |
|---|---|---|
| `S_r`, the responder's static (X-Wing) | responder | vault: `seal.generate(id, transit)`; decapsulation with `seal.xwing-decap` |
| `S_i`, the initiator's static (X-Wing), optional | initiator | vault, likewise; a node publishing no transit pair (a client-only phone) has none |
| `E_i`, the initiator's ephemeral (X-Wing) | initiator | node memory, one per handshake, zeroized when done (the ephemeral session-key class) |

Every encapsulation uses only a public key and runs in the node, drawing its randomness from `random.fill`. The vault does two decapsulations: the responder's of `ct1`, and the initiator's of `ct3`.

## Transcript

The transcript is a running hash, Noise-style, bound to the Reticulum link:

```
h0 = H("ciris-transit/v2" ‖ link_id[16] ‖ pk(S_r))
h1 = H(h0 ‖ pk(E_i) ‖ ct1)
h2 = H(h1 ‖ id_ct)
h3 = H(h2 ‖ flags ‖ ct2 ‖ [ct3] ‖ [f_r])
```

`f_r` is present only with a link (below).

## Message 1, initiator to responder

```
(ct1, ss1) = XW.Encaps(pk(S_r))
k_id       = HKDF(salt = h1, ikm = ss1, info = "ciris-transit/v2/identity", 32)
id_block   = u16 len ‖ initiator_key_id ‖ u8 caps ‖ [H(pk(S_i))] ‖ [f_i[32]]
             caps bit 0: has_static    bit 1: offers a link    other bits refused
id_ct      = AEAD(k_id, nonce = 0^12, aad = h1, id_block)

msg1 = 0x01 ‖ u8 len ‖ "transit_xwing_hkdf_sha256" ‖ u16 len ‖ responder_key_id
            ‖ pk(E_i)[1216] ‖ ct1[1120] ‖ u16 len ‖ id_ct
```

- **`responder_key_id` is in the clear** so the responder can pick which static is meant, for example during a rotation. It names the node being dialled, which the dialler already knows.
- **The initiator's identity is hidden from a passive observer.** It is sealed under `ss1`, which only the holder of `S_r` derives. The responder learns it. Someone who later compromises `S_r` also learns it (the same property as Noise IK), and that is stated.
- **`H(pk(S_i))` commits the initiator to one static.** The responder looks up the initiator's signed binding by `initiator_key_id`, and proceeds as mutual only when the binding's transit pair hashes to this commitment. Otherwise it treats the initiator as unknown.

## Message 2, responder to initiator

```
ss1        = XW.Decaps(S_r, ct1)                      # vault: seal.xwing-decap
id_block   = AEAD-open(k_id, …)                        # refused, the link closes, if it fails
(ct2, ss2) = XW.Encaps(pk(E_i))                        # forward secrecy
(ct3, ss3) = XW.Encaps(pk(S_i))  iff the binding is held and matches  # mutual
flags      = u8, bit 0 = mutual (ct3 present), bit 1 = link (f_r ‖ proof_r present)
prk        = HKDF-Extract(salt = h3, ikm = ss1 ‖ ss2 ‖ [ss3])
k_i2r      = HKDF-Expand(prk, "ciris-transit/v2/initiator-to-responder" ‖ bound, 32)
k_r2i      = HKDF-Expand(prk, "ciris-transit/v2/responder-to-initiator" ‖ bound, 32)
k_conf     = HKDF-Expand(prk, "ciris-transit/v2/confirm" ‖ bound, 32)
confirm_r  = MAC(k_conf, "responder" ‖ h3)

msg2 = 0x02 ‖ flags ‖ ct2[1120] ‖ [ct3[1120]] ‖ [f_r[32] ‖ proof_r[32]] ‖ confirm_r[32]
```

Here `bound = u8 len ‖ suite ‖ u16 len ‖ initiator_key_id ‖ u16 len ‖ responder_key_id`, as in v1. With a link, `k_i2r` and `k_r2i` are not derived from `prk`, and `CTKC` is under another key (below); `confirm_r` is as written here.

**The initiator** decapsulates `ct2` with `E_i` in node memory, and `ct3` with `S_i` in the vault (`seal.xwing-decap`). It derives the same keys, checks `confirm_r` in constant time (closing the link on a mismatch), and then zeroizes `E_i` and the shared secrets.

## Confirmation and authentication

- **The responder is authenticated to the initiator** by `confirm_r`. Only a holder of `S_r` derives `ss1`, and therefore `k_conf`.
- **The initiator is authenticated to the responder,** when mutual, by its first sealed frame. That frame MUST be `"CTKC" ‖ MAC(k_conf, "initiator" ‖ h3)`, sent under `k_i2r`; `CTKC` is mandatory. Only a holder of `S_i` derives `ss3`, so authentication is already implicit in the keys. `CTKC` adds no flight and gives the responder one defined point at which it flips the link's plane.
- **CC's reading (constitution session; a sentence is going into CC 5.3.3.10):** "The responder holds the initiator authenticated from the first sealed frame that opens under the session keys; that frame is the initiator's key confirmation, and it adds no flight."
- **The responder closes the link if the initiator's first sealed frame is anything other than a valid `CTKC`.** That includes a frame that fails to open, a frame of another kind, and a `CTKC` whose MAC does not verify. In first-contact mode the same first frame still carries `CTKC`, computed under keys without `ss3`. It confirms only that the initiator holds `E_i`, not who it is. With a link the responder has no key until `msg4` has been read, so a sealed frame that arrives before `msg4` is held, not opened, and is opened after `complete` (see [The hardened link](#the-hardened-link-fsd-009-4)).
- **Even in mutual mode, the responder serves only the first-contact plane until `CTKC` verifies.** Sending `msg2` attributes nothing. This is what defeats a replayed `msg1`: the responder answers it with a fresh `ct2` to `pk(E_i)`, and the replayer, holding no `E_i`, derives neither `ss2` nor the keys. It can produce no frame that opens, and no `CTKC`. Binding `link_id` into `h0` makes a `msg1` from one Reticulum link worthless on any other.
- **The link is attributed when either of these holds:**
  - `CTKC` verifies (mutual), or
  - the link's signed identification verifies under the existing identify-plus-binding path.

  The second path is the only one for an initiator with `has_static = 0`, such as a client-only phone, which can never be promoted.
- **Until the link is attributed it carries the first-contact plane only** (CC 5.4.6):
  - **(a) The self-introduction is admitted.** That is the initiator's own Key, IdentityOccurrence and transport_destination rows, signed by the key `id_ct` committed to. Without this a brand-new node, whose binding no seat yet holds, could never become attributed (CIRISEdge#1004).
  - **(b) A sealed link is never closed merely for lacking attribution.** Frames of other planes are refused by name, and the link stays open, subject to the first-contact limits below.
- **Forward secrecy:** `ss2` comes from an ephemeral the initiator erases, so compromising either static after the fact does not reveal the session keys.
- **Key-compromise impersonation:** an adversary holding `S_r` cannot pose as a mutual initiator to the responder, because it lacks `ss3`. An adversary holding `S_i` cannot pose as the responder, because it lacks `ss1`.
- **Replay:** replaying `msg1` makes the responder draw a fresh `ct2` and `ct3`. The replayer holds no `E_i`, so it derives nothing. `link_id` in `h0` binds the exchange to one Reticulum link.
- **Not given:** full deniability while the link's identification frame remains a signature, as CC states.

## Promotion: an unknown initiator becomes mutual

- **The responder** sends this on the sealed link once it holds the initiator's binding:
  ```
  (ct3', ss3') = XW.Encaps(pk(S_i))
  msg3 = 0x03 ‖ ct3'[1120]
  ```
- **The binding must match msg1's commitment.** The responder promotes only when the binding it now holds has a transit pair whose hash equals msg1's `H(pk(S_i))`. A binding naming any other static is refused for promotion. The link stays at first contact.
- **The rekey:** both ends compute `h3' = H(h3 ‖ "promote" ‖ ct3')` and `prk' = HKDF-Extract(salt = h3', ikm = k_i2r ‖ k_r2i ‖ ss3')`. From `prk'` they derive new `k_i2r'`, `k_r2i'` and `k_conf'` under the same labels as `msg2`, each followed by `bound` (`label ‖ bound`).
- **The confirmation:** the initiator answers with `"CTKC" ‖ MAC(k_conf', "initiator" ‖ h3')` under the new `k_i2r'`. The responder sends no further confirmation: it is already authenticated on this sealed link, and `msg3` travels under its keys. The responder holds the initiator mutually attributed once `CTKC'` verifies. Anything else as the initiator's first frame under the new phase closes the link.
- **Key phases (edge's proposal; the exact frame is under "Framing, sizes, limits" below):** lanes are not ordered relative to one another, so a frame under the old key may arrive after the switch.
  - **Counters continue** across the rekey, so each lane's 128-frame replay window carries over. They do not restart.
  - **Seal frames gain a key-phase byte:** seal frame version 0x02, with the phase also in the AAD.
  - **The receiver keeps the previous phase's open keys** until it has seen the new phase on that lane, or for one handshake budget, whichever comes first. Then it zeroizes them.
  - A frame of an unknown phase fails to open.

## The hardened link (FSD-009 §4)

`FSD/FSD-009_HARDENED_LINK.md` §4 is normative; this section states how `ciris_crypto::transit` carries it. The session part (the traded value, proofs and `K_L`) is `ciris_crypto::link` (FSD-009 §3). Transit does not depend on it: it takes `K_L` as 32 bytes and keeps no copy of it beyond what the HMAC implementation leaves (below). It has not survived outside attack.

**Wire.** An initiator offers by setting `caps` bit 1 and appending its fresh bytes `f_i` to `id_block`, inside `id_ct`. A responder answers by setting `flags` bit 1 and carrying `f_r ‖ proof_r` before `confirm_r`. Two more handshake messages travel in the `CTKX` part framing, unsealed:

```
msg4 = 0x04 ‖ proof_i[32]      initiator to responder, only with a link
msg5 = 0x05 ‖ proof_r'[32]     responder to initiator, only when the responder moved
```

**Keys.** The schedule is unchanged up to `confirm_r`, with `f_r` in `h3`. With a link:

```
x         = HKDF-Expand(prk, "ciris-transit/v2/link/x"    ‖ bound, 32)
k_base    = HKDF-Expand(prk, "ciris-transit/v2/link/base" ‖ bound, 32)
caller's part of the link's transcript = h3 ‖ bound

prk_l     = HKDF-Extract(salt = K_L, ikm = k_base)
k_i2r     = HKDF-Expand(prk_l, "ciris-transit/v2/link/initiator-to-responder" ‖ bound, 32)
k_r2i     = HKDF-Expand(prk_l, "ciris-transit/v2/link/responder-to-initiator" ‖ bound, 32)
k_conf_l  = HKDF-Expand(prk_l, "ciris-transit/v2/link/confirm" ‖ bound, 32)
k_next    = HKDF-Expand(prk_l, "ciris-transit/v2/link/next"    ‖ bound, 32)
CTKC      = "CTKC" ‖ MAC(k_conf_l, "initiator" ‖ h3)
```

`prk` is zeroized before `msg2` is sent (responder) or before `finish` returns (initiator). `x` and `k_base` are held by the pending state and zeroized when it completes or is dropped; `prk_l` is zeroized once the keys are made. No key that seals a frame exists before the caller passes `K_L`. The per-frame seal is unchanged.

**HMAC residue.** The buffers transit owns are zeroized; the HMAC implementation's are not. `hmac` 0.12 keys a MAC by XORing the key into a block buffer, with ipad and then with opad, and does not wipe it, so the buffer ends holding `key ⊕ opad`; its ipad and opad midstates (also those inside `Hkdf`) are dropped without being zeroized. This holds for every key used as an HMAC key here (`K_L`, `prk`, `prk_l`, `k_conf`, `k_next`): after a call returns, memory no longer in use can still hold that key ⊕ opad and the midstates, from which the key follows. Removing that needs an HMAC that zeroizes; this cut does not have one.

**Promotion.** A first-contact link whose initiator has a static is promoted as above, keyed by `k_next`:

```
h3'    = H(h3 ‖ "promote" ‖ ct3')
prk_l' = HKDF-Extract(salt = k_next, ikm = ss3')
k_i2r' = HKDF-Expand(prk_l', "ciris-transit/v2/link/initiator-to-responder" ‖ bound ‖ h3', 32)
k_r2i' = HKDF-Expand(prk_l', "ciris-transit/v2/link/responder-to-initiator" ‖ bound ‖ h3', 32)
k_conf'= HKDF-Expand(prk_l', "ciris-transit/v2/link/confirm" ‖ bound ‖ h3', 32)
CTKC'  = "CTKC" ‖ MAC(k_conf', "initiator" ‖ h3')
```

`k_next` is zeroized at promotion; it is not kept by a link that cannot be promoted (mutual, or an initiator with no static). `msg3`, the key phases and the seal are as without a link.

**Order (FSD-009 §4.4) and the calls that carry it.** Each step names the call; `[stored]` is the caller's one durable write of the session part.

| Step | Initiator | Responder |
|---|---|---|
| 1 | holds its slot, draws `f_i`, `Secret::offer`; `Initiator::start_link` → `msg1` | |
| 2 | | `Responder::open` (parses `msg1`, opens `id_ct`; no store read before this); then looks for its slot for `initiator_key_id()`: no offer and no slot → `answer(NoSlot, …)` (as without a link); no offer and a slot → `require_link` refuses `link_required`; an offer and no slot → `answer(NoSlot, …)` (reports *offered, not answered*); an offer and a slot it can hold → `answer_link(f_r)`, `Secret::answer(f_i, f_r, x, caller_part)`, `msg2(proof_r)` |
| 3 | `InitiatorOffer::finish(msg2)`: `confirm_r` first, then `link_required` if `msg2` has no link; `Offer::open(f_r, x, caller_part)`, `Attempt::accept(proof_r)`; in step or moved: `finish` → `K_L`, `[stored]`, `msg4(proof)`, `complete(K_L)` → `CTKC`; no match: `msg4(proof_i)` and wait | |
| 4 | | holds any sealed frame that arrives before `msg4`; `read_msg4`, `Attempt::accept`; in step: `finish`, `[stored]`, `complete(K_L, None)`; moved: `finish`, `[stored]`, `complete(K_L, Some(proof_r'))` → keys and `msg5`; no match: close |
| 5 | if waiting: `read_msg5`, `Attempt::accept`; a match: `finish`, `[stored]`, `complete(K_L)` → `CTKC`; else close | |
| 6 | | `confirm(CTKC)`, `CTKC` being the first sealed frame, held or not |

`Responder::accept` is `open` then `answer` with a binding lookup, and `Initiator::start` builds `msg1` with no offer; both keep their signatures and bytes, and are for a build with no slot store, or a peer this end holds no slot for. Each pending state keeps its order: `msg4` once, `read_msg5` at most once and only after `msg4`, `complete` only after `msg4`; `msg2` once, `read_msg4` once and only after `msg2`, `complete` only after `msg4` has been read. Any other order is `out_of_order`. A `msg4` or `msg5` that does not parse closes the pending state. One that parses but whose proof the link's attempt refuses leaves the stage as it is: transit does not see the attempt's verdict. `complete` is then still accepted by transit, but it needs `K_L`, which `Attempt::finish` gives only to a confirmed attempt; on the attempt's refusal the caller closes the link.

**What transit enforces, and what the caller's choice of call carries.** FSD-009 §4.7 has an end that holds a slot for its peer require the link. Transit cannot see a slot, so:

- **Initiator, enforced:** an initiator that offered (`start_link`) has no path to keys without the link. `InitiatorOffer::finish` refuses a `msg2` with no link flag (`link_required`, after `confirm_r` verifies), and a `msg2` given the flag by anyone but the responder fails `confirm_r`, because `h3` covers the flag and `f_r`.
- **Responder, enforced:** `require_link` and `answer_link` refuse a `msg1` with no offer (`link_required`). The only way to answer without the link is `ResponderOpened::answer`, which takes a `NoSlot`: a token, not `Clone` or `Copy`, that states at the call that this end holds no slot for the peer. A build that links the keyring's slot store takes it from the store's lookup; its one public constructor, `NoSlot::for_a_build_with_no_slot_store()`, is for a build with no slot store, and a build that links the store MUST NOT call it.
- **Carried by the caller:** an end that holds a slot and calls `Initiator::start`, `Responder::accept`, or `answer` with a `NoSlot` it should not have made completes a session without the link, and transit raises no refusal. An end with a slot calls `start_link`, or `open` then `require_link` / `answer_link`, chosen from the keyring's slot lookup. The keyring hands out the token only where it holds no slot for the peer: `LinkSlots::hold_to_answer` gives `Answering::NoSlot` for a `msg1` that offered, and `LinkSlots::no_slot` gives `Some` for one that did not; an end that takes its token from there cannot answer a peer it holds a slot for without the link.

**Sealed frames before `msg4`.** With a link the responder has no key until `complete`, and on the in-step and moved paths the initiator sends `CTKC` right after `msg4`. Lanes are not ordered against one another, so a sealed frame, `CTKC` among them, can reach the responder before `msg4`. The responder holds sealed frames that arrive before `msg4`, within the handshake budget, and opens them after `complete`; the first it opens must be `CTKC`. Transit keeps no frame buffer: holding them is the caller's. A responder that instead refuses such a frame and closes has not finished the attempt while the initiator has, so they are one step apart, which the next handshake repairs (FSD-009 §4.4); one that drops it and reads `msg4` finishes and then waits for a `CTKC` that does not come. Either way the effect is on liveness only. Without a link this cannot happen, because the responder holds its keys from `msg2` on.

**Reports (FSD-009 §4.7).** `InitiatorLink::link_report` and `ResponderState::link_report` give `NotOffered`, `OfferedNotAnswered` (the responder only: an initiator that offered refuses such a `msg2`) or `Mixed`. `Mixed` means the attempt confirmed and the keys are made from `K_L`.

**Refusals.** One new code, `link_required`: at the responder from `require_link` or `answer_link` when `msg1` carries no offer, and at the initiator from `InitiatorOffer::finish` when `msg2` carries no link (after `confirm_r` verifies). Every other refusal is an existing code: unknown `caps` bits, a short or extra `f_i` (`identity_block_malformed`); a link flag to an initiator that did not offer, or an unknown `flags` bit (`flags_unknown`); a short `msg2` (`truncated`); `msg4` and `msg5` of another type (`message_type`), short (`truncated`) or long (`trailing_bytes`).

## Encoding details

- **Byte order:** every length (`u16 len` in `msg1` and in `id_block`; `u32 total_len` in the part framing) and every integer is big-endian, as in v1's `bound`.
- **Unknown bits refused:** `caps` bits other than bits 0 and 1 are refused (`identity_block_malformed`, as a `has_static` byte above 1 was). `flags` bits other than bit 0 are refused (`flags_unknown`), and bit 1 is known only to an initiator that offered a link: one that did not offer refuses a `msg2` carrying it as an unknown bit, so every refusal of a session without an offer is unchanged.
- **v1 refused by name:** the v1 suite string `transit_x25519_mlkem768_hkdf_sha256` is refused with its own error, separate from an unknown suite.

## Framing, sizes, limits

- **Parts:** each message travels in the v1 part framing at version 0x02.
  - start: `"CTKX" ‖ 0x02 ‖ 0x00 ‖ u32 total_len ‖ bytes`;
  - continuation: `"CTKX" ‖ 0x02 ‖ 0x01 ‖ bytes`;
  - a message is at most 8 KiB.
  - **The budget covers both messages, `msg2`'s reassembly included,** and scales with the interface bitrate. For example, about 10 s on TCP or WebSocket, and about 7 s at SF7 or 23 s at SF9 on RNode/LoRa for about 13 parts. The handshake is not charged to shaping, because it runs before shaping begins (CC 5.3.3.10).
- **Sizes:**
  - `msg1` is about 2,400 bytes (6 + suite + key id + 1216 + 1120 + about 70);
  - `msg2` is 1,154 bytes (first contact) or 2,274 bytes (mutual): 1 + 1 + 1120 [+ 1120] + 32;
  - in total about 4.7 KB, roughly thirteen frames at the base link MDU, as CC states.
  - With a link: `msg1` grows by 32 bytes (`f_i` in `id_ct`); `msg2` is 1,218 bytes (first contact) or 2,338 bytes (mutual); `msg4` and `msg5` are 33 bytes each, 43 with the part header.
- **Resource limits:** each stranger's `msg1` costs the responder one X-Wing decapsulation (in the vault) and one AEAD open, and costs the attacker almost nothing. So:
  - decapsulation runs behind the receiver rates of E1 rule 9 (per link, per sender, node-wide) and outside any node-wide lock, as CC requires;
  - a node-wide decapsulation token bucket caps vault work;
  - no store read happens until `id_ct` opens;
  - binding lookups that miss are cached briefly;
  - first-contact sealed links, which now stay open per (b), have a count cap and an idle timeout.
- **The per-frame seal is seal frame version 0x02, with key phases.** This supersedes v1's frame `0x01 ‖ counter ‖ …`, which is refused after the cut. The layout is edge's `link_seal.rs` with the phase byte added. Edge implements it and must confirm these bytes.

  ```
  frame = 0x02 ‖ phase u8 ‖ counter u64_be ‖ AES-256-GCM(k, nonce, aad, pt) ‖ tag[16]
  k     = HKDF-SHA256(ikm = k_dir(phase), salt = link_id[16], info = "CIRIS-E1-LINK-SEAL-V2")
  nonce = lane u8 ‖ 0x000000 ‖ counter u64_be          (12 bytes)
  aad   = 0x02 ‖ lane u8 ‖ phase u8 ‖ link_id[16]
  ```

  - **`k_dir(phase)`** is `k_i2r` or `k_r2i` for the frame's direction.
  - **Phases:** phase 0 holds the keys from `msg2`. Phase 1 holds `k_i2r'` / `k_r2i'` from a promotion. A link is promoted at most once, so `phase` is 0 or 1, and any other value fails to open.
  - **Lanes and counters:** lanes are Channel 1, Resource 2, Request 3, Response 4 and Datagram 5. Each lane has its own counter, and the counter **continues** across the phase change, so the 128-frame replay window carries over. A (key, nonce) pair never repeats: the phase changes the key, and within a phase the lane and counter make each nonce unique.
  - **The receiver** opens a frame with the keys of the phase it names. After a promotion it keeps phase 0's open keys until it has seen phase 1 on that lane, or for one handshake budget, whichever is first, then zeroizes them.
  - **The receiver classifies a frame by its clear phase byte before opening it** (edge's rule; confirmed against `link_seal.rs` v45.1.3):
    - **A stale phase-0 frame** that arrives after phase 0's keys on that lane are retired (past the budget, or once phase 1 has been seen on the lane) is **dropped and counted** (`seal_stale_phase`). The link stays open: such a frame is late, not forged, and closing on it would reintroduce the reordering problem the phases solve.
    - **An unknown phase** (2 or more), **or a phase-1 frame before the link is promoted**, is a protocol violation and **closes the link**.
    - **A frame of a known, held phase that fails to open** (an AEAD failure) **closes the link**, as in v1.
    - A frame whose counter falls outside the lane's replay window, or repeats inside it, is handled as in v1.
  - **A sender** switches to phase 1 for every lane once it has sent or received `CTKC'`.
  - **The label** is `CIRIS-E1-LINK-SEAL-V2`, not v1's: the frame format changed, so the derived key changes with it.
  - **Confirmed by edge** against `link_seal.rs` (v45.1.3): v1 is the same frame without the phase byte, with label `CIRIS-E1-LINK-SEAL-V1`. The `-V2` label stays.
  - **Known answers:** verify's vectors fix the handshake and the promotion rekey (`k_i2r'`, `k_r2i'`). The seal-frame vectors are in `src/ciris-crypto/tests/vectors/transit/transit_seal_frame_v2_v1.json`, keyed from that promotion, as 25 scripted receiver sequences. `tests/transit_seal_frame_vectors.rs` replays them through `ciris_crypto::transit::{seal_frame, FrameOpener}`, frame bytes and outcomes. They cover:
    - phase-0 frames in each direction on two or more lanes, and a phase-1 frame in each direction after promotion, with the counter continuing;
    - a stale phase-0 frame after phase 1 is seen on the lane, or after the budget retires phase 0: dropped and counted, the link stays open;
    - the same frame before phase 1 is seen on the lane: it opens;
    - an unknown phase (2, 255): closes;
    - phase 1 before promotion: closes;
    - a tampered ciphertext, tag or counter, a phase byte flipped either way, or a frame on the wrong lane: AEAD failure, closes;
    - a v0x01 frame (refused by name), version 0x03, a truncated and an empty frame: closes;
    - a repeated counter, a counter 128 behind, and a phase-1 frame reusing a phase-0 counter: opened, then dropped by the replay window, the link stays open (v1's rule in edge's `link_seal.rs`).

## The link-stream seal

A link's frames are sealed one at a time and opened through a window of 128 frames on each lane. A **stream** is a reliable, ordered run of bytes that travels on the link beside the lanes: a file, a long message, one picture of a call. Many run at once and they overtake one another, so one counter and one window for all of them do not fit: a stream that waited behind 128 others would be refused. Without a seal of its own a stream would have only the carrier's classical encryption, which E1 rule 3 does not accept. So each stream has a key of its own, derived from the same direction keys, and counts its own records. And every packet the carrier sends on the link goes under a second key from the same exchange, the carrier key.

```
k_s    = HKDF-SHA256(ikm = k_dir(phase), salt = link_id[16],
                     info = "CIRIS-E1-LINK-STREAM-V1" ‖ number u64_be)
meta   = 0x01 ‖ phase u8 ‖ number u64_be ‖ AES-256-GCM(k_s, nonce(0, 0), aad, m) ‖ tag[16]
record = head u32_be ‖ AES-256-GCM(k_s, nonce(last, n), aad, unit) ‖ tag[16]        n = 1, 2, …
head   = last << 31 | len              len = the unit's length + 16
nonce  = 0x06 ‖ 0x0000 ‖ last u8 ‖ n u64_be               (12 bytes)
aad    = 0x01 ‖ 0x06 ‖ phase u8 ‖ link_id[16] ‖ number u64_be

k_carrier = HKDF-SHA256(ikm = k_i2r(phase) ‖ k_r2i(phase), salt = link_id[16],
                        info = "CIRIS-E1-LINK-CARRIER-V1")            (32 bytes)
```

- **`k_dir(phase)`** is the frame seal's: `k_i2r` or `k_r2i` for the stream's direction, of the key phase the stream is opened in. A stream keeps that key to its end, whatever the link's phase becomes.
- **`number`** names the stream. It is the carrier's number for the stream: the same at both ends, and used once on a link, whichever end opens the stream and whatever the link's phase. The seal counts no streams of its own. A stream that is opened again, for whatever reason, is a new stream of the carrier's with a new number: a number sealed under twice would repeat every nonce of the stream.
- **`meta`** is what a stream carries ahead of its bytes (the carrier's opening message for it). `m` is the stream's own meta and may be empty. Sealing adds 26 bytes. A sealed meta is at most 65,535 bytes, so `m` is at most 65,509.
- **The bytes of a stream** are one or more records, one after another. A unit is at most 16,384 bytes and may be empty. The last record, and only it, has `last` set, in `head` and in the nonce, so a stream that was cut short does not read as a whole one. A stream of no bytes is one empty last record. A stream has at most 2^32 records.
- **`n` is not on the wire.** Records are opened in the order they arrive, the first as 1. The carrier delivers a stream's bytes in order or not at all.
- **`0x06`** is the stream lane. It stands in the nonce and the AAD where a frame's lane does, and is no lane of the per-frame seal: a stream has no frame counter and no frame window.
- **A (key, nonce) pair never repeats:** `number` changes the key, a sender seals under a number once (below), and within a stream `n` makes each nonce unique. The label keeps `k_s` apart from the per-frame key of the same direction key.
- **`k_carrier`** seals nothing of a stream's bytes. It is the key the carrier puts under every packet it sends on the link: see [the carrier key](#the-carrier-key) below.
- **Cost:** 26 bytes for each stream and 20 for each record.

**The carrier.** These streams run on a carrier that:

- numbers each stream of a link, the same at both ends, and uses a number once for as long as the link is there, whichever end opens the stream;
- numbers the streams one end opens in rising order, and tells the sender a stream's number before the stream's meta is sealed;
- takes a key from the host for its packets on the link. Its stream packets are under that key from the first one, and never under the carrier's own alone; its other packets go over once both ends have the key. A packet that should be under the key and does not open under it is refused.

A carrier that cannot do these does not carry these streams.

**When a stream may be opened.**

- A node says that it reads streams only on a link it holds attributed (see [Confirmation and authentication](#confirmation-and-authentication)). What it said holds for the links between the two nodes for as long as a link it was said on is open; how it is said is the protocol's above this one.
- A node opens a stream only on a link it holds attributed itself, and only to a node that has said so. A node that has said nothing accepts every stream and reads none where its carrier is older than this seal, and the carrier reports no error.
- A receiver refuses, unread, a stream on a link it does not hold attributed. The link stays open, as it does for a frame of a plane the link may not carry yet. This is what a stream meets that was opened on a second link to a node before that node held it attributed.
- No stream is opened on a link before both ends have the link's carrier key. On a link whose far end never answers the key the link stays up for frames, which have their own seal, and carries no stream.
- A sender opens no stream while a promotion is under way at it: at the responder from sending `msg3` until `CTKC'` verifies, at the initiator from reading `msg3` until it has sent `CTKC'`. After that it opens its streams in phase 1. A stream opened before stays in phase 0 to its end.

**The sender** seals a stream's meta once the carrier has opened the stream and said its number.

- It keeps the highest number it has sealed under on the link, and which of the 16,384 numbers up to it (2 KiB, held from the first stream on, for both phases together).
- **A number it has sealed under, or one 16,384 or more behind the highest,** is refused (`link_stream_number_reused`): nothing is sealed, the sender gives the carrier's stream up, and the link stays open. So a carrier that repeats a number cannot make a node repeat a nonce: the carrier is held to its word, not believed.
- The bound of 16,384 is there because two opens at one end may reach the seal in another order than the carrier numbered them. It refuses no stream of a carrier that numbers in rising order and says each number when it gives it out.
- An over-long `m` is refused before the number is looked at, and spends none.

**The receiver** is given the carrier's number of an arriving stream with the stream's sealed meta, and reads the meta first, in this order.

- A version other than 0x01, or a sealed meta shorter than 26 bytes or longer than 65,535, is a protocol violation and **closes the link**. Nothing is opened of a meta over the bound.
- **A header whose `number` is not the carrier's number for the stream** closes the link (`link_stream_number_mismatch`). It is read before the phase and before any key is used. So a sealed stream opens only as the carrier's stream it was sealed for.
- A phase of 2 or more, a phase-1 stream on a link not promoted, or a meta of a held phase that does not open **closes the link**.
- **A phase-0 stream after phase 0 is retired** is dropped unopened and counted (`stream_stale_phase`); the link stays open. Phase 0 is retired for streams one handshake budget after the promotion, and by nothing else: streams overtake one another, so a phase-1 stream says nothing about the phase-0 streams still on their way. This differs from a lane, where a phase-1 frame retires phase 0.
- **The receiver keeps no record of the numbers it has had.** That a number comes once on a link is the carrier's to keep, under its own packet seal, which the carrier key puts under the hybrid exchange. Given the same number and the same sealed meta twice, a receiver opens both.
- A window of numbers at the receiver would not do. Streams do not arrive in the order they were opened: a stream of low priority waits while later ones pass, and a window of 16,384 numbers drops a stream that as many others have passed, though nothing is wrong with it. The carrier says each number once on a link, so the receiver needs no window.
- **A record** that does not open, a `len` under 16 or over 16,400, a record after 2^32 of them, or any byte after the last record **closes the link**.
- **A stream that ends before its last record** is cut short, wherever it ends: after its meta, between two records or inside one. It never counts as whole, a part of a record is never opened, and the link stays open. The units that opened before are authentic and in the sender's order, and no more is known of them. So a reader uses none of them, unless what the stream carries is checked without its end: a part of a file under a digest of the whole, or a run of messages that each carry their own length and are each checked by themselves.
- **After the last record** a receiver reads on to the carrier's end, to see that no byte follows. It need not wait for that end longer than a bound it sets (some seconds); it then tells the carrier it reads no more, and what arrives later is not read.

### The carrier key

A carrier says things of its own on a link, outside the bytes of a frame or a stream: a stream's number, offsets and lengths, acknowledgements and flow control, how much goes at which priority, that a stream was refused or given up, with a code; the numbers and lengths of messages; the proof that a packet arrived; who identifies itself; addresses for a direct path; and the end of the link. Edge's seals cannot cover them: they are the carrier's packets. Under the carrier's own encryption alone they would rest on a classical exchange.

- **`k_carrier`** is 32 bytes from both direction keys of one key phase and the link id. It is the same at both ends and for both directions. The handshake's keys give the first; a promotion's keys give the next.
- **A node gives it to its carrier for every packet of the link,** with the key phase as its number (in leviculum, `set_host_key`): the key of phase 0 where it installs the handshake's keys, at both ends, and the key of phase 1 where it installs a promotion's.
- **The carrier seals its packets under it with its own cipher,** mixed with the carrier's own link key. That cipher is not this section's AES-256-GCM (leviculum: AES-256-CBC with HMAC-SHA256 under 64 bytes from HKDF-SHA256 over the host's key and the link's key).
- **What the carrier says under it is under the hybrid exchange too:** of a stream from its first packet, of the rest of the link from when both ends have the key. Whoever holds only the carrier's own key reads none of it and forges none of it.
- **It replaces nothing.** Every frame and every stream is still sealed as above: the carrier key is a second layer, under the carrier's packets.
- **At a promotion** the two ends install the new keys one message apart. The carrier goes over to the key of phase 1 when both ends have it, and not back. For the length of that one message the ends hold different keys, and a stream packet under the one does not open under the other. So a node runs no stream across a promotion unless its carrier keeps the earlier key to open with until the other end has gone over. When a sender opens streams around a promotion is the stream seal's own rule, above.
- **No address for a direct path goes out before the carrier key.** Such an address says where an end of the link is. A node sends none until its carrier seals what it sends there under the carrier key, and it answers a proposal that came outside that key with no address and uses none it carried. Where the far end gives no carrier key, the link has no direct path.
- **It does not cover** what goes out before there is a key, nor the header, length and time of any packet. Before the key come the link's own handshake and the node's, whose first frame shows who is calling.

**What the seal does not cover, and what follows from it.**

- **Not sealed by the stream seal:** the ten clear bytes of the header, each record's `head`, and what the carrier itself says about a stream outside its bytes: its number for it, offsets, order of sending, acknowledgements, flow control, and its word that a stream was refused, given up or late. Under the carrier key the carrier seals those, and they are the far end's word. An observer of the carrier's traffic learns sizes and times as it does for frames.
- **A node puts nothing a relay must not learn where a relay can read it.** Under the carrier key a relay reads nothing inside the carrier's packets, a stream's priority among them; it still sees each packet's header, length and time. What a stream is goes in `m`.
- **A receiver reads what a stream is from `m` alone.** The carrier's number says which stream it is, not what it carries. An answer names in its `m` what it answers.
- **What a stream carries is safe to receive twice, or says in `m` which it is.** A sender that gives a stream up as late and opens it again may have delivered it already, and the receiver then holds both: each is a stream of its own number.

**In the module** (`ciris_crypto::transit::link_stream`): `LinkStreamSender` holds one end's sending key of the newest phase and the numbers it has sealed under (`LinkStreamWindow`), so a node cannot seal two streams under one number or seal in the far end's direction; `LinkStreamSealer` seals one stream's records; `LinkStreamAcceptor` is given the carrier's number with each sealed meta and reads it, with the phases; `LinkStreamOpener` opens one stream's records and takes its end; `link_carrier_key` gives `k_carrier`. `LinkStreamError::closes_link` says which refusals close the link. Neither receiving half remembers a refusal: the caller closes the link and uses them no more.

**Known answers** are in `src/ciris-crypto/tests/vectors/transit/transit_link_stream_v2.json`, generated by `gen_link_stream.py` from this section: pyca AES-GCM, its own HKDF, and a sender that keeps every number it has sealed under in a plain set. The keys are those of the seal-frame vectors. (The file is v2: v1 was a draft's and was never released. The bytes sealed for a stream are the same in both.) `tests/transit_link_stream_vectors.rs` derives the two carrier keys, seals the file's six whole streams byte for byte, replays its 8 senders (the direction, the phase, the numbers refused) and its 55 receiver sequences: outcomes, refusal names and the counter. They cover:

- the carrier key of phase 0 and of phase 1, and that the direction keys in the other order and another link id each give another key;
- whole streams in each direction and each phase: empty, one record, a full unit, an empty last record, a meta of 4,096 bytes, the numbers 0, 2^40 and 2^64 − 1;
- each end's sender under numbers as a carrier gives them: rising and not every one, two opens that reach the seal out of order, an over-long meta that spends none, a number sealed under refused, a promotion after which a number of phase 0 stays refused, a second promotion refused;
- the sender's window: a number sealed under once; 16,383 behind sealed; 16,384 behind refused; the highest moving on by one past a full window, by a few past it, by exactly the window and by several windows, each ending in a number that must still be sealed; the last number, 2^64 − 1, reached from just below; the window kept across the promotion;
- streams that arrive out of the order they were opened, with their records interleaved;
- a receiver that keeps no numbers: streams 16,384 and several windows behind the highest read, number 0 read after 2^64 − 1, and the same number and sealed meta given twice opening twice, each from its first record;
- the header's number against the carrier's: one more, one less, 0 and the top bit set each close; the refusal changes nothing; a header rewritten to the carrier's number does not open; the number is read before the phase (an unknown phase, phase 1 before promotion, a retired phase 0) and before any key; another version, a short meta and one over the bound are named first; a bit of the number changed on the way closes;
- promotion: phase 0 read after a phase-1 stream came; retired by the budget, then dropped as stale whether or not it would open; a stream accepted in phase 0 read to its end afterwards; a second promotion;
- phase 1 before promotion, phases 2 and 255, the phase byte flipped either way, and a meta that names one phase and was sealed under the other: each closes;
- versions 0 and 2, one byte of another version, an empty meta, a header alone, a meta one byte short of its overhead, a meta of 65,536 bytes, a changed ciphertext or tag, a cut meta, a stream of the other direction and one of another link id: each closes; 65,535 bytes are read;
- a record with its ciphertext or tag changed, its last mark set or removed on the way, out of order, repeated, or of another stream; a record after the last; three bytes after the last; lengths of 0, 15, 16,401 and 2^31 − 1; sealed bytes shorter than `head` says: each closes;
- a stream cut short after two records, after its meta alone, and inside a record: dropped, the link stays open.

The bound of 2^32 records has no known answer: the module's own tests reach it by setting the count. The carrier's own cipher under the carrier key has none here either: it is the carrier's.

## Downgrade

`CTKX` 0x01 is refused by name, because v1 is deleted under the hard cut. There is no fallback to the responder-only exchange.

A session without the hardened link between ends that hold a slot for each other is refused where an offer was made or required (`link_required`); whether one is made or required is the caller's choice of call, from its slot lookup (see [What transit enforces](#the-hardened-link-fsd-009-4)).

## Seal interface (WIT `ciris:node@0.1.0`)

- `generate(id, transit)`: a fresh X-Wing static, 1216-byte public key. It replaces the old `transit-kex` kind.
- `xwing-decap(id, ct)`: the responder's decapsulation of `ct1`, and the initiator's of `ct3`.
- `kem-decap` is removed.
- Ephemeral `E_i` and all encapsulations run in the node.

## Known answers

These are in `src/ciris-crypto/tests/vectors/transit/transit_ctkx_v2_v1.json`. They were generated by `gen.py` beside the file, without verify's code: its own X-Wing draft-11 (checked against `draft-connolly-cfrg-xwing-kem-11.json` before anything is generated), kyber-py's ML-KEM-768, pyca/cryptography X25519 and AES-GCM, and hashlib SHA-2/SHA-3. The file contains:

- three handshakes: mutual; first contact with `has_static = 0`; first contact where the responder lacks the binding;
- one promotion;
- two framing cases;
- 38 refusals.

`tests/transit_vectors.rs` reproduces every message, key and refusal code byte for byte.

The link's known answers are in `src/ciris-crypto/tests/vectors/transit/transit_ctkx_v2_link_v1.json`, generated by `gen_link.py` from FSD-009 §4 over `gen.py`'s X-Wing and HKDF and `../link/gen.py`'s model of the session part. Before writing, it checks that its link-aware handshake, run with no offer, gives every message, key and `CTKC` of `transit_ctkx_v2_v1.json` and its promotion. The file contains:

- ten handshakes with a link: the first session after the trade of FSD-009 §10.1; in step (mutual, first contact, no static); the initiator 1 and 4 behind; the responder 1 and 4 behind (`msg5`); no match 5 apart either way (the responder closes and neither state changes);
- one promotion after a link;
- three reports: not offered (with no slot, and with a slot at the responder) and offered, not answered;
- four framing cases (`msg1`, `msg2`, `msg4`, `msg5`) and the sizes of FSD-009 §4.2;
- 36 refusals.

`tests/transit_link_vectors.rs` drives each handshake through `ciris_crypto::link` in the order above and reproduces every message, proof, key, stored state and refusal code byte for byte; it also replays `transit_ctkx_v2_v1.json` through `Responder::open` and `answer`.

Property tests (generated inputs, run by the test suite; there is no fuzzing harness):

- `tests/transit_link_properties.rs`: reach (ends within 4 steps finish with one key, 5 or more close with nothing changed), over random keys, modes and stored states; random single-bit flips in `msg1`, `msg2`, `msg4`, `msg5` and one end's `K_L`, end to end, never giving two ends matching keys and a `CTKC` that verifies; and every bit of `msg4` and of `msg5` (264 each, for each mode, `msg4` in step and with the initiator behind): an honest handshake gives the wire and the link's inputs, and each flipped message is read where the flip acts, by `parse_msg4` / `parse_msg5` (a type-byte flip is `message_type`) and then by a fresh attempt from the same stored state and inputs, which refuses the proof, gives no `K_L` and leaves the stored state as it was.
- `tests/transit_link_vectors.rs`: every bit of `K_L` (256), for each of the eight handshakes that link: `derive_link_keys` over the recorded `k_base` gives the keys `complete` gave both ends, and with any one bit flipped the direction keys and `k_next` all differ and `CTKC` fails in both directions.
- `tests/transit_link_any_bytes.rs`: any `id_block` sealed under the true `k_id` is read exactly (`caps`, commitment, offer) or refused (`identity_block_malformed`, `key_id_invalid`); any `msg1` is refused by `Responder::open`; any `msg2`, of any length or of the right length for any `flags`, is refused by both `finish`es; `parse_msg4`, `parse_msg5` and the part reassembler take any bytes. None panics.

**Choices the vectors fix**, beyond this document:

- key ids are non-empty UTF-8 of at most 1024 bytes;
- `has_static` is 0 or 1 (with a link: `caps` holds only bits 0 and 1);
- messages are checked in a fixed order: parse, then key ids, then decapsulation and `id_ct`;
- `max_part_len` includes the part header.

**Encapsulation randomness:** the core takes caller-supplied encapsulation randomness, so that the node can feed it from `random.fill` and the vectors can be deterministic. It MUST be fresh per encapsulation and never reused.

## Open for review

1. **Settled (CC):** a mandatory `CTKC` on the first sealed frame (no extra flight; authentication already implicit through `ss3`) satisfies "two messages, one flight… authenticated by the handshake itself". CC confirmed this reading and is adding the sentence quoted above to CC 5.3.3.10.
2. `responder_key_id` in the clear (kept, for rotation).
3. **Settled:** key phases with continuing counters (above).
4. **Settled:** no 0-RTT data under `k_id`.
5. **Decided (Eric): seat keys move by a re-bind ceremony.** The holders sign `canonical_rebind` for each seat's new X-Wing transit key before the cut, under CC 3.3.6.2's existing rule. A seat therefore holds both keys during the window:
   - it generates the new key with `seal.generate("transit:v2:<…>", transit)` under a fresh id, while the old pair stays pinned and in use;
   - it publishes the new public key for the rebind;
   - it switches to `CTKX` v2 at the cut.

   There is no dual-protocol window: v1 is refused after the cut. Only the new key exists early, unused until then. Seal ids are free strings, so holding both needs no interface change. A node MUST NOT regenerate the v2 key once it has been published for the rebind (the first-run rule of `seal.generate`).
