# FSD-009 — The hardened link: Verify's part

**Status:** Locked, 2026-12-14, on Eric's word to the constitution session. Re-cut the same day
against link version 10, with the constitution session: the naming rule (§5.7, caller rule 10),
the order of names (§6.3), caller rules 2 and 7, the source and the known answers (§10), and §12.
Re-cut again after the blind reads of the code (§12.3): the answer without the link (§6.1,
caller rule 7), the store's directory and lock (§5.4, §5.7), unreadable slots (§5.5), removal
(§5.8), frames that overtake `msg4` (§4.4, §7), and wording the reads found too wide.
Released in Verify 24.1.0 (phases 1 to 3, §11). The constitution session reviewed it against
`LINK.md` and the reference on 2026-12-13. The CC text that goes with it is not yet written
(§12.5).

**It has not survived outside attack.** The design it ports was read blind eight times, each read
made for it. The fifth to the seventh (`reports/LINK_REPORT_5.md` to `LINK_REPORT_7.md`) found one
fault and one break, both outside the session part: the fault in what a round's confirmation marks,
the break in the clear. The eighth (`reports/LINK_REPORT_8.md`) found no break and no fault, and
changed only wording in the session part. No read has come from outside. The reference is a
statement of the design that can be run. It is not hardened software. What this document adds to
the design (the binding to the transit handshake, the stored slot, the calls) has had two reads,
both by the constitution session on 2026-12-13: one of the first draft and one of its revision. The
first recomputed §10.1 with the seventh read's own implementation (`reports/link7_claims_impl.py`)
and found the same figures. The two changes the second asked for (§5.5 and §5.8) are in this text.
The code of phases 2 and 3 then had one blind read each, made for it on 2026-12-14. Neither found a
break. The read of phase 3 found five faults in the slot, and both found gaps and wording that
claimed too much; 24.1.0 carries the fixes, each with the read's test, and this text the
corrections (§12.3).

**Source:** `CIRISAI/CIRISLock` main, commit `f3b78bf`: `LINK.md` and `cirislink.rs` (SHA-256
`88ef530eee83d589b4afb9d939de55a76a6d38655c3685d7ace5d2284b7a2b75`), link version 10. The session
part's code is the same as at link version 9 (`deb8898`). This document restates the session part
of that design and no other part. Where the two differ on the session part, the reference is right
and this document is at fault.

**Builds on:** `docs/TRANSIT_HANDSHAKE_V2.md` (CC 5.3.3.10, `CTKX` v2, `ciris_crypto::transit`),
`ciris-keyring`'s `SecureBlobStorage` tiers, and the RNG health latch (`ciris_crypto::random`).

---

## 1. The claim

Two devices in one room trade 32 bytes. After that, every transit session between them also runs
the link's attempt, and the link's session key is mixed into the transit keys. The secret steps
forward after each session.

The claim, and the only one:

> Sessions between two devices that met hold if every public-key scheme falls, against anyone who
> was not in the room; and a device copied later does not open earlier sessions.

In `LINK.md`'s terms:

- **First half.** Against the recording attacker and the forging attacker, a session's keys cannot
  be told from random by whoever does not hold the secret (constraint 1). It rests on HMAC-SHA256
  as a PRF under a 32-byte key nobody else holds, and on the session's cipher (AES-256-GCM).
- **Second half.** A device taken later opens no session whose value it has stepped past
  (constraint 6). It rests on the step being one-way, which the PRF assumption gives, and on
  storage and memory having forgotten what was overwritten (§9.2 says where that fails).
- **Kept from the exchange.** A copier that only listens, and cannot break the exchange, cannot
  tell the session keys from random either (constraint 2). It rests on HMAC-SHA256 as a dual PRF
  on one uniform secret message, and on HKDF-SHA256, which derives that message (§4.3).
- **No weaker than the exchange.** With a link, the keys are also made from an output of the
  exchange alone, so a fault in the link part leaves them no weaker than the exchange gives. That
  rests on HMAC-SHA256 as a dual PRF at the second extract (§4.3): `K_L`, taken as known, is the
  32-byte key, and `k_base` is the uniform secret message. It is the assumption `LINK.md` makes
  at `mid`, used in a second place.

It hides nothing from whoever breaks HMAC-SHA256 or the session's cipher. §9 lists what else it
does not give.

## 2. Scope

**In:**

- the trade;
- offer, answer, open, accept and finish of a session;
- the step;
- save and load of the stored state;
- the transit key schedule taking the link's session key;
- a stored slot for each peer.

**Out:** rounds over roads, the clear, the lock's pads, and anything that touches rows. The stored
state keeps the full 78-byte layout, with the round and frozen flags at zero, so rounds can come
later with no change of layout.

**No rows.** This part reads no row and decides nothing from one. Every decision that is a
function of the rows a device holds is the kernel's (CIRISKernel), and a caller asks the kernel
for it: which device a name is, who owns it, which relays may carry a road, whether roads are
exclusive, and what a clear's messages conclude. What this part holds is never a row: the secret,
its stored state, fresh bytes and proofs. A conclusion from rows can make an end refuse a session.
It never removes a slot, and it never lets a session run without the link where a slot exists
(§5.7, §8.7).

## 3. The session part: `ciris_crypto::link`

A port of the reference's session part, behind a new feature `link` (`no_std` + `alloc`; `hmac`,
`sha2`, `subtle`, `zeroize`, all of which `transit` already uses).

### 3.1 Derivations

`H(k, m)` is HMAC-SHA256 with key `k`, always 32 bytes. `v` is the secret's current value.

```
step          v'    = H(v, 01)
kx                  = H(v, 03 ‖ 00)              00: a session
mid                 = H(kx, x)                   x is the whole message
prk                 = H(mid, 04 ‖ transcript)
proof               = H(prk, 11 ‖ role)          role: 01 the initiator, 02 the responder
session key   K_L   = H(prk, 10)

transcript          = u64_be(len f_i) ‖ f_i ‖ u64_be(len f_r) ‖ f_r ‖ the caller's part
a state's check     = the first 8 bytes of H(32 bytes of 08, the 70 bytes before it)
```

`f_i` and `f_r` are the initiator's and the responder's fresh bytes. The caller's part has no
length before it. The end that offers is the initiator; no caller chooses a role.

### 3.2 Constants

| | |
|---|---|
| `SEARCH` | 4: `accept` tries this end's value and the 4 that follow it |
| `MAX_TRIES` | 4: an attempt closes at the fourth different proof it refuses |
| `MIN_X` | 32 bytes |
| `MIN_FRESH` | 16 bytes |
| `STATE` | 78 bytes, layout byte `0x06` |

### 3.3 Operations

| Operation | What it does |
|---|---|
| `trade(mine, theirs)` | The secret is the XOR of the two 32-byte strings. Two equal strings are refused (`Malformed`). The state is not proven, settled and strong. |
| `offer(fresh)` | The initiator's half, from the moment its fresh bytes exist. It makes no proof. It borrows the secret until it is opened or dropped. Refused when the state has changed since `save` last handed it out (`Unsaved`), or when `fresh` is under 16 bytes. |
| `answer(theirs, mine, x, caller's part)` | The responder's half. Returns an attempt that borrows the secret, and this end's proof under its current value. Refused as `offer` is, and when `x` is under 32 bytes. |
| `offer.open(theirs, x, caller's part)` | The initiator was shown the responder's fresh bytes. Opens once, and returns the attempt and this end's proof under its current value. |
| `attempt.accept(proof)` | A match under this end's value confirms. A match under one of the 4 values that follow moves this end there at once, confirms, and returns a new proof to send; the attempt's session key is then made under the value it moved to. No match changes nothing in the secret, and is counted. A proof refused before, and this end's own proof sent back, are refused again and not counted. On a confirmed attempt it looks at nothing. |
| `attempt.finish()` | Only if confirmed. Returns `K_L`, replaces the value by its step, overwrites the old value and marks the state proven. |
| `save()`, `load(state)` | §3.4. |

Nothing moves a secret but a proof that matched.

### 3.4 The stored state

78 bytes, as the reference writes them:

| Bytes | |
|---|---|
| 0 | `0x06`, the layout |
| 1 | proven: 0 from `trade`, 1 after the first `finish`, never cleared |
| 2 | a round is held: 0 in this cut |
| 3 | settled: 1 in this cut |
| 4 | strong: 1 in this cut (every secret is traded at contact) |
| 5 | frozen: 0 in this cut |
| 6..38 | the value |
| 38..70 | the held round's value: all zero in this cut |
| 70..78 | the check |

`load` refuses, in this order:

1. **`Damaged`:** a length other than 78, or a check that fails. Storage damaged the state or wrote
   it in part.
2. **`Malformed`:** a shape no `save` gives. That is a layout byte other than `0x06`, a flag above
   1, a round held by a state that is not settled, frozen together with proven or strong, a value
   of all zeros, or a round flag that disagrees with whether the round's bytes are all zeros.
3. **`Unsupported`** (this cut's addition): a well-formed state this cut does not run. That is a
   round held, frozen, not strong, or not settled.

A state that is refused is never read as no secret (§5.5). The check's key is public: it catches
accidents, and is no defence against anyone who can write the store.

### 3.5 Hardening

1. **Comparisons.** A proof is compared with each candidate in constant time (`subtle`). Every
   candidate is computed and compared whether or not an earlier one matched, and the match is
   chosen with no branch on a secret.
2. **Wiping.** The value, `kx`, `mid`, `prk`, `K_L`, `x` and every saved state are zeroized when
   replaced or dropped. A saved state is a fixed zeroizing array, never a growable buffer. The
   transcript, fresh bytes and proofs are not secret and are not wiped.
3. **No panics.** No input makes the module panic or loop. It has no indexing that can fail and no
   `unwrap` or `expect` on anything an input decides. The module denies them by lint. `load`,
   `accept` and the message parsers are property-tested on any bytes; there is no fuzzing
   harness (§10).
4. **No randomness, clock or I/O in the core.** Fresh bytes and trade halves are inputs, so known
   answers are deterministic. `*_random` wrappers draw from the health-latched RNG.
5. **No copies.** A secret, an offer and an attempt are not `Clone`, print nothing secret in
   `Debug`, and have no encoding but `save` and `load`.
6. **The borrow.** An offer and an attempt each hold `&mut` to their secret, so one secret in
   memory has one half at a time, and an attempt finishes on no other secret.

Not given: the copies a compiler leaves in registers and on the stack; the state the hash
functions keep while they run, which `hmac` 0.12, `digest` 0.10 and `sha2` 0.10 do not wipe when it
is dropped, so a midstate keyed by `v`, or a key XORed with the HMAC pads (`K_L`, `prk_l`), can stay
on the stack after the call returns; and the copies an operating system makes (swap, a hibernation
image, a crash dump).

### 3.6 Where the port differs from the reference

- **Only sessions.** Kind `0x00` only. No round, no clear.
- **Five trial values, not twenty.** The other fifteen are for a held round, and no state of this
  cut holds one. When rounds come, all twenty are computed every time, as the reference does.
- **`Unsupported`** on load (§3.4).
- **Its own SHA-256 is not ported.** The port uses RustCrypto `sha2` and `hmac`.

## 4. The binding to transit

A session with no link is `CTKX` v2 as it stands, byte for byte. A session with a link adds two
fields to `msg1` and `msg2`, one short message from the initiator, and one more from the responder
when it had to move.

### 4.1 Decisions

| Question | Decision | What it gives |
|---|---|---|
| What `x` is | A 32-byte output the transit `prk` derives for this use alone: `HKDF-Expand(prk, "ciris-transit/v2/link/x" ‖ bound, 32)`. Not `ss1 ‖ ss2 ‖ [ss3]`, and not `prk`. | `x` is used once, as the whole message of `mid`. No secret value another derivation also takes enters the link (`LINK.md`, condition 4); `h3` and `bound`, which are not secret, enter it through the caller's part. It is uniform to whoever did not run the exchange. |
| The caller's part of the transcript | `h3 ‖ bound`, where `h3` also covers the link flag and the responder's fresh bytes. | It is taken after the offer and the exchange's reply data, and before any proof, so both ends give the same bytes. `bound` names both devices in the clear; `h3` alone names the initiator only through `id_ct`. |
| Where the mixing goes | A second extract, keyed by `K_L`, over another output the transit `prk` derives for this use alone (`k_base`). Not appended to the first extract's input. | The first half of the claim rests on HMAC as a PRF keyed by `K_L`. Each secret is the key or the whole message of its call. `confirm_r` and the schedule up to `msg2` are unchanged. A fault in the link part cannot leave the keys weaker than the exchange alone gives: that rests on HMAC as a dual PRF, with a known 32-byte `K_L` as key and `k_base` as the uniform secret message, the assumption `LINK.md` makes at `mid`. |
| The link's proofs and `CTKC` | Beside it. `CTKC` stays the initiator's first sealed frame, under keys made from `K_L`. | The proofs say which value the far end holds and move an end that is behind. `CTKC` says both ends derived the same final keys, and stays the one point where the responder flips the link's plane. One state machine serves sessions with and without a link. |
| Presence | A bit in `msg2`'s `flags`, which `h3` covers, and separate labels for every key made with a link. Not a second suite. | A session without the link is visible to both ends (§4.7), and its keys can never equal a session's with it. |
| Fresh bytes | 32 bytes each, drawn for this use, carried as their own fields. Not taken from the handshake's ephemeral key or ciphertext. | Condition 5 is kept as written: drawn at random when the offer or the answer is made, and used once. |

### 4.2 The wire

```
id_block = u16 len ‖ initiator_key_id ‖ u8 caps ‖ [H(pk(S_i))] ‖ [f_i[32]]
           caps bit 0: has_static (as today)      bit 1: offers a link      other bits refused

msg2     = 0x02 ‖ flags ‖ ct2[1120] ‖ [ct3[1120]] ‖ [f_r[32] ‖ proof_r[32]] ‖ confirm_r[32]
           flags bit 0: mutual (as today)         bit 1: link               other bits refused

msg4     = 0x04 ‖ proof_i[32]          initiator to responder, only with a link
msg5     = 0x05 ‖ proof_r'[32]         responder to initiator, only when the responder moved
```

- `msg1` is otherwise unchanged. The offer is inside `id_ct`, sealed under `k_id`.
- A responder sets `flags` bit 1 only in reply to an offer. An initiator that did not offer refuses
  a `msg2` that carries it.
- `msg4` and `msg5` are handshake messages in the `CTKX` part framing. They are not sealed: no
  session key exists yet at the end that reads them, and a proof says nothing of the secret.
- Sizes: `msg1` grows by 32 bytes. `msg2` is 1,218 bytes at first contact and 2,338 mutual.
  `msg4` and `msg5` are 33 bytes each, 43 with the part header.

### 4.3 The key schedule

Unchanged, up to `msg2`:

```
h3        = H(h2 ‖ flags ‖ ct2 ‖ [ct3] ‖ [f_r])
prk       = HKDF-Extract(salt = h3, ikm = ss1 ‖ ss2 ‖ [ss3])
k_conf    = HKDF-Expand(prk, "ciris-transit/v2/confirm" ‖ bound, 32)
confirm_r = MAC(k_conf, "responder" ‖ h3)
```

Without a link, `k_i2r` and `k_r2i` come from `prk` as today. With a link they are never derived
from `prk`:

```
x         = HKDF-Expand(prk, "ciris-transit/v2/link/x"    ‖ bound, 32)
k_base    = HKDF-Expand(prk, "ciris-transit/v2/link/base" ‖ bound, 32)

the link's attempt:  x as above, caller's part = h3 ‖ bound   →   proof_i, proof_r, K_L

prk_l     = HKDF-Extract(salt = K_L, ikm = k_base)            = HMAC-SHA256(K_L, k_base)
k_i2r     = HKDF-Expand(prk_l, "ciris-transit/v2/link/initiator-to-responder" ‖ bound, 32)
k_r2i     = HKDF-Expand(prk_l, "ciris-transit/v2/link/responder-to-initiator" ‖ bound, 32)
k_conf_l  = HKDF-Expand(prk_l, "ciris-transit/v2/link/confirm" ‖ bound, 32)
k_next    = HKDF-Expand(prk_l, "ciris-transit/v2/link/next"    ‖ bound, 32)
CTKC      = "CTKC" ‖ MAC(k_conf_l, "initiator" ‖ h3)
```

- With a link, no key that seals a frame exists before `finish` has given `K_L` and the state is
  stored.
- `prk`, `x`, `k_base` and `K_L` are zeroized once `prk_l` is made, or when the handshake ends.
  No copy of `K_L` is kept beyond what the HMAC implementation leaves (§3.5).
- The per-frame seal is unchanged: it takes `k_i2r` and `k_r2i` as it does today.

### 4.4 The order

`[stored]` marks the one durable write an end makes in a session (§6.2).

1. **Initiator.** Looks for its slot for the responder:
   - **no slot:** sends `msg1` with no offer, as today;
   - **a slot that load refuses:** does not dial (§5.5);
   - **a slot whose hold is out** (`Busy`): does not dial now;
   - **a slot it can hold:** holds it, draws `f_i`, makes its offer, sends `msg1`.
2. **Responder.** Opens `id_ct`, and only then looks for its slot for that initiator:
   - **no offer, and no slot:** answers as today, with the `NoSlot` that `no_slot` gives (§6.1);
   - **no offer, and a slot exists,** readable or not: refuses (`LinkRequired`) before `msg2`;
     `no_slot` gives no token;
   - **an offer, and a slot that load refuses:** refuses;
   - **an offer, and a hold that is out** (`Busy`): refuses this handshake, unless the hold is
     out for this end's own offer and §6.3 has this end give way;
   - **an offer, and no slot:** answers without the link flag, with the `NoSlot` that
     `hold_to_answer` gives, and the initiator then refuses (`LinkRequired`);
   - **an offer, and a slot it can hold:** holds it, draws `f_r`, runs the exchange, sets the link
     flag, derives `h3`, `prk` and `x`, and answers. It sends `msg2` with `f_r` and `proof_r`.
     Nothing has changed in its state.
3. **Initiator.** Verifies `confirm_r` first; a refusal closes the link, gives the offer up and
   changes nothing. A `msg2` with no link flag is refused (`LinkRequired`). Then it opens its
   offer and looks at `proof_r`:
   - **in step:** finishes, `[stored]`, sends `msg4` with its proof, derives the keys, sends `CTKC`;
   - **it was behind:** moves, finishes, `[stored]`, sends `msg4` with its new proof, derives the
     keys, sends `CTKC`;
   - **no match:** sends `msg4` with its proof and waits for `msg5`. Nothing has changed.
4. **Responder.** Looks at the proof in `msg4`:
   - **in step:** finishes, `[stored]`, derives the keys;
   - **it was behind:** moves, finishes, `[stored]`, sends `msg5` with its new proof, derives the
     keys;
   - **no match:** closes the link. Nothing has changed.
5. **Initiator, if it was waiting.** Looks at the proof in `msg5`. A match: finishes, `[stored]`,
   derives the keys, sends `CTKC`. No match: closes the link.
6. **Responder.** Verifies `CTKC`. The handshake is complete.

- An honest handshake has one `msg2`, one `msg4` and at most one `msg5`. An initiator looks at
  no more than two proofs and a responder at one, so `MAX_TRIES` is never reached.
- With a link, the responder seals nothing before `CTKC` verifies, and the initiator seals nothing
  before it has finished. Lanes are not ordered against one another, and an initiator that is
  waiting for `msg5` holds no key to open a frame with.
- **A sealed frame can overtake `msg4`.** The initiator sends `CTKC` right after `msg4`, and the
  responder holds no key before it has read `msg4`. The responder's caller holds sealed frames that
  arrive before `msg4`, within the handshake budget, and opens them after the responder's
  `complete`. Transit keeps no frame buffer. A responder that does not hold them fails the
  handshake when `CTKC` cannot be opened, and leaves the two ends one step apart; the next
  handshake repairs that. The cost is liveness only.
- After a lost `msg4` or `msg5` the two ends are one step apart. The next handshake repairs that:
  the end that is behind finds the other's proof among the 4 values that follow its own.

### 4.5 Promotion

A link that stays up is one session: promotion runs no new attempt and steps nothing. With a link,
the rekey is keyed by `k_next`, so the promoted keys also rest on the secret:

```
h3'       = H(h3 ‖ "promote" ‖ ct3')
prk_l'    = HKDF-Extract(salt = k_next, ikm = ss3')
keys'     = HKDF-Expand(prk_l', "ciris-transit/v2/link/…" ‖ bound ‖ h3', 32)
CTKC'     = "CTKC" ‖ MAC(k_conf_l', "initiator" ‖ h3')
```

Without a link, promotion is as today. `k_next` is zeroized at promotion, or when the link can no
longer be promoted.

### 4.6 What stays byte-identical

- A session whose initiator does not offer: every message, key and refusal of `CTKX` v2, so
  `transit_ctkx_v2_v1.json` and `transit_seal_frame_v2_v1.json` replay unchanged.
- The suite string, `bound`, the part framing and the per-frame seal.

An initiator that offers changes only `caps` and the length of `id_ct`. A responder built before
this cut refuses `caps` above 1, so an offer to it closes the link. Two devices that traded both
run this cut.

### 4.7 What a handshake reports

Each end's handshake reports one of:

- **not offered:** no link was asked for;
- **offered, not answered:** the initiator offered and `msg2` carried no link;
- **mixed:** the attempt confirmed, and the keys are made from `K_L`.

The rule is fixed in this cut (§8.7): an end that holds a slot for the peer requires the link. For
that end, "not offered" and "offered, not answered" are refusals (`LinkRequired`), and the link
closes with no keys. An end with no slot never offers; it reports "not offered" and goes on as
today.

A handshake that ends "mixed" also reports one flat fact, beside the static key's and never folded
into it: **the far end holds the secret this end traded with the device the slot names.** It is
not proof that the far end holds its static key, and whoever holds a copy of the secret passes it
(§9.1). Whether a link counts as attributed on that fact is for the CC text.

## 5. The slot: `ciris_keyring::link_slot`

One stored state for each pair of devices, held by the keyring.

### 5.1 What it stores

The 78 bytes of §3.4 and nothing else, sealed by the storage tier the keyring already selected
(TPM plugin, Secure Enclave, Android Keystore, or software). §5.7 says how a slot is named.

On Apple systems the tier's wrapping key is a keychain item, made by the first program that uses
it. On macOS its name is a random id kept in the store's directory, so two directories never share a
key and the name says nothing of the store; a store that was already in use before it had an id
keeps the name made of its alias. Opening a store reads the item's attributes and not the key. Reading or
writing a state uses the key, and there another program, or a build of the same one signed again,
can wait on a keychain prompt; on a host with no one at the screen nobody answers it, and the call
does not return. Such a host opens each store from one program. `ciris_keyring::keychain_wait`,
asked from another thread, says that a call is waiting. Where the keychain does not give out the
key, the store does not open, and no other key is made in its place. Sealing needs no permission
and opening can, so the Apple tier opens each sealed state once before it writes it: a key that may
not be used refuses the write and leaves the earlier state. The Android and Apple tiers overwrite
their plaintext copies of a state before they release them, except the copy the Security framework
returns on Apple systems, which is released as it is.

### 5.2 Written atomically and durably

A write returns only when the new state is on stable storage:

1. write a new file beside the old one and flush it to stable storage;
2. rename it over the old one;
3. flush the directory.

At the first trade the parent of each directory level that `open` created is flushed as well,
deepest first.

"Flush" is `fsync` on Linux and Android, `fcntl(F_FULLFSYNC)` on Apple systems, and
`FlushFileBuffers` with a write-through rename on Windows. After a stop, the slot holds the old
state whole or the new state whole.

Today's `SecureBlobStorage::store` implementations flush neither the file nor the directory. The
software, Secure Enclave and TPM-plugin tiers write a temporary file and rename it; the Android
tier writes in place. The slot needs a durable store call on each file-backed tier. That is new
work, and it changes no existing entry.

A store trades only on storage that keeps this promise. On any other, an empty store opens and
refuses to trade, and a store that holds slots refuses to open (§5.5).

### 5.3 Newest only

- One file for each slot. No history, no second copy, and the temporary file is gone when the
  write returns.
- A state is loaded at the slot's first hold or report, and from then on the live secret is the
  only source. The store is read again only after a write or a removal that failed, and for a
  slot whose file could not be read (§5.5).

The keyring cannot see an older state put back whole: a restored backup, a snapshot rolled back,
a cloned disk (§9.2).

### 5.4 One live secret for each stored state

- **Between processes:** opening the slots takes an exclusive lock on the directory and holds it.
  A second process is refused. It does not wait.
- **Within a process:** the slot gives out one hold at a time. A second is refused (`Busy`).
- **One path.** `open` and `remove_store` resolve the directory to its canonical path, and every
  later read and write uses it, so a change of the working directory, or of a link on the path as
  the caller gave it, moves no write away from the lock.
- **A directory that moves.** A rename or a replacement of a level of the canonical path while the
  store is open leaves the lock behind. On Unix every write first checks that the lock file at the
  path is the one held (device and inode), and is refused where it is not (`StoreMoved`): nothing
  is written, and a session that was settling is not released. A change between the check and the
  write is not seen (§9.2).
- **Child processes.** On Unix the lock is `flock` on an open file description, which a child
  forked by any thread holds until it execs. The host MUST NOT fork without exec while a store or a
  hold is alive: the child would share the lock and hold a copy of every live secret. While the
  host spawns children, `open` and `remove_store` can be refused (`Locked`) for a moment after the
  store that held the lock was dropped, and are run again. On NFS, where Linux emulates `flock`
  with record locks, a second `open` from one process may not be refused (argued, not shown).

### 5.5 Never exported

- No call of `link_slot` returns the 78 bytes or the value. There is no FFI, Python or CLI
  surface, and nothing prints them. The keyring's generic storage (`SecureBlobStorage`) can read a
  slot's sealed state by its key id, and its durable store call could put an older state back. A
  host that opens a store does not hand that storage, or the store's directory, to other code.
- The slot's directory is the caller's to place. It must be in no backup and no sync: on Android
  a no-backup directory, on Apple systems one excluded from backup, elsewhere one the operator
  keeps out of backups and synced folders.
- A slot that is `Damaged`, `Malformed` or `Unsupported` is reported as that, never as absent,
  and stays refused. Sessions with that peer are refused until the two people remove it and trade
  again (§5.8).
- A slot whose file is there and cannot be read now (`Unreadable`: a busy tier, no file
  descriptors, a permission) is reported as that, never as absent, and sessions with that peer are
  refused while it lasts. It is read again at the slot's next hold or report.
- A store that holds slots and cannot be opened is not an empty store. The keyring tells the two
  apart, and the caller does not have to. `open` returns an empty store only where the directory
  is absent, or where it listed the directory and found no slot and no recorded name. Every
  refusal from `open` is a store that holds slots, or that may:
  - another process holds it, and may complete a trade at any moment;
  - it is opened under another local name;
  - its directory holds another alias's store (`ForeignStore`, §5.7);
  - it holds a slot or a recorded name, and its storage does not keep the promise of §5.2;
  - its directory cannot be listed.
- While `open` refuses, the caller runs no session with any peer. §5.8 is the person's way out.

### 5.6 What it reports

Flat measurements, no tier: whether a slot exists for a peer, `proven`, `strong`, whether the
storage tier is hardware-backed, whether the last load was refused and how, and why `open`
refused. The software tier
keeps its master key in a file beside the slot, so a copy of the directory is a copy of the
secret; the slot reports that tier as not hardware-backed and the caller shows it.

### 5.7 Names

A slot must never become unreachable from a name the true device still uses. Absence reads as
"never traded", and admits a session without the link.

- **A name is the id the handshake carries in `bound`.** Verify does not read it. It MUST be the
  identity reference of the first key of the peer device's occurrence. Each identity reference
  names the first key of a chain, and a key that rotates keeps signing under it (CC 2.6.1.7), so a
  rotation of a device's key moves no slot.
- **A store has one local name.** It is opened under this device's name and records that name at
  the first trade. Opened under any other name it refuses (`LocalNameChanged`). It does not answer
  "no slot".
- **A directory holds one store.** A store's files are named under its alias. A directory that
  holds another alias's slots or recorded name, one that differs from this alias in case alone
  included, refuses to open (`ForeignStore`), and `remove_store` under this alias removes nothing
  and is refused. It does not answer "no slot".
- **A slot is named by the peer's name:** `SHA-256("ciris-link-slot/1" ‖ u16 len ‖ peer name)` in
  hex, so a file name is bounded and shows no id.
- **A slot's name never changes.** There is no rename, and in this cut no second name for a slot.
  The only call that makes a slot unreachable is its removal, on the person's act.

A rename that followed a forged rotation record would make a slot unreachable from the name the
true device uses. A record that only added a second way to reach a slot would cost less: nothing
confirms without the secret, and sessions under the added name refuse until it is taken away.

### 5.8 Removal

Two calls remove. Both are made only on the person's act (§8.7).

- **`remove(peer)`** removes one slot of an open store. It is refused (`Busy`) while any hold of
  the store is out, since an attempt that settles would write the slot back, and is run again.
  Whoever can send `msg1` in a device's name can keep a hold out until the handshake budget runs
  out (§9.1).
- **`remove_store`** removes a whole store: every slot, then the recorded local name. It needs no
  open store, so it is the way out of a store that refuses to open. It takes the store's lock
  first. Holds keep the lock, so the caller drops its open store and every hold before it calls
  `remove_store`; it is refused (`Locked`) while any holder has the store, this process included,
  and (`ForeignStore`) where the directory holds another alias's store.

After `remove_store` the store is empty, and this device runs sessions as one that never traded.
Each peer that still holds its slot refuses those sessions until its person removes that slot.
A removal that a stop cut short leaves a store that still holds a slot or a name, never an empty
one, and is run again. Removal deletes files and flushes the directory; on Windows a removal is
not flushed, and the report says so. What the medium keeps of them is §9.2's.

## 6. The calls Edge makes, and the save points

Names are provisional. The pure layer (`ciris_crypto::link`) keeps the reference's shape: an offer
and an attempt borrow their secret. The keyring layer gives the same rule a form a handshake can
hold across messages: a **hold** owns the slot's live secret until it is dropped, and the slot
gives out one at a time.

### 6.1 The calls

```rust
// once
let slots = LinkSlots::open(alias, dir, local_name)?;   // exclusive; durable storage or a refusal

// the trade, two devices in one room (§6.4)
let half = slots.trade_begin()?;                   // 32 bytes from the health-latched RNG, to show the far device
slots.trade_complete(peer, half, &theirs)?;        // XOR; equal strings refused; stored before it returns;
                                                   // never replaces a slot that exists
slots.remove(peer)?;                               // only on the person's act
LinkSlots::remove_store(alias, dir)?;              // only on the person's act; needs no open store

// initiator
let hold  = slots.hold(peer)?;                     // None: no slot.  Busy: a half is open
let offer = hold.offer()?;                         // draws f_i; offer.fresh() goes into msg1
let (attempt, proof_i) = offer.open(&f_r, &x, &caller_part)?;
match attempt.settle(&proof_r)? { … }

// responder, after id_ct opens: a msg1 that offered
match slots.hold_to_answer(peer)? {
    Answering::Slot(mut hold) => {
        let f_r = hold.fresh()?;                   // draws f_r once: h3 covers it, so it comes first
        let (attempt, proof_r) = hold.answer(&f_i, &x, &caller_part)?;
        match attempt.settle(&proof_i)? { … }
    }
    Answering::NoSlot(a) => a.answer(|token| opened.answer(token, …)),   // no link flag; the initiator refuses
}

// responder, after id_ct opens: a msg1 that did not offer
match slots.no_slot(peer)? {
    Some(a) => a.answer(|token| opened.answer(token, …)),   // no slot: answers as today
    None => { /* a slot exists, in any state: refuse (LinkRequired) */ }
}
```

The only answer without the link, transit's `ResponderOpened::answer`, takes a `NoSlot` token. It
is not `Clone` or `Copy`. The keyring gives it only where no slot exists for the peer, readable,
refused or held: `hold_to_answer` for a `msg1` that offered, `no_slot` for one that did not. It gives
it inside a hold on the peer (`NoSlotAnswer::answer`), and `trade_complete` with that peer is refused
(`Busy`) until every such hold has ended, so no session is answered without the link after a slot
exists. Its one
public constructor, `NoSlot::for_a_build_with_no_slot_store()`, is for a build with no slot store.
A build that links the keyring's slot store MUST NOT call it. Where it is called, caller rule 7 is
the caller's, as it is for `Responder::accept` and `Initiator::start` (§8.7).

The keyring draws every fresh string itself and hands each out once, so a caller cannot use one
twice.

`settle` is `accept`, then `finish`, then the durable write, as one call:

| `settle` returns | What happened | What the caller does |
|---|---|---|
| done, no reply | The proof matched this end's value. Finished and stored. | Takes `K_L`. |
| done, with a reply | The far end was ahead. Moved, finished and stored. | Sends the reply as its proof, takes `K_L`. |
| wait | No match. Nothing changed, and the attempt is handed back. | An initiator at step 3 (§4.4) sends its own proof and waits for `msg5`. A responder, and an initiator at step 5, close the link. |
| closed | The fourth different proof was refused. | Closes the link. |

`ciris_crypto::transit` gets `x` and the caller's part from the handshake, takes `K_L`, and derives
the keys of §4.3. Its link-aware calls take the fresh bytes and proofs as plain bytes, so the pure
crate depends on no storage.

### 6.2 The save points

- **One write for each end in each session**, inside `settle`, after `finish`. It covers both
  rules: the state is stored after a move and before the new proof leaves, and stored before the
  session key is used. `K_L` and the reply exist outside the keyring only after the write has
  returned. Nothing leaves between the move and the write, so one write of the finished state is
  inside condition 6. In the third part of `lean/Link.lean` it is a move followed at once by a
  finish. A stop before the write is an end that neither moved nor finished. A stop after it is an
  end that finished and whose last frame was lost.
- **After the trade**, before `trade_complete` returns.
- **If the write fails**, nothing is released. The live secret is discarded and loaded again from
  the store, and the handshake fails. Where the write failed before its rename, the store still
  holds the state from before the session, and that end is an end that did not move and did not
  finish. Where only the directory's flush after the rename failed, the state loaded again is the
  finished one: that end finished, and the next session is in step.
- **Dropping a hold** gives the half up. Its fresh bytes are never used again.

A proof made under the unmoved value (the responder's in `msg2`, the initiator's when it did not
move) changes nothing stored and needs no write.

### 6.3 Two ends that offer at once

Both cannot go on. One name sorts before another by its bytes, compared from the first, and a
name that is the start of a longer one sorts first. The end whose name sorts second gives its own
offer up and answers; a reply that then comes for the offer it gave up finds nothing to open. The end whose
name sorts first keeps its offer and refuses to answer (`Busy`). `hold_to_answer` applies this.

### 6.4 The trade, end to end

1. Each device calls `trade_begin` and shows its 32 bytes to the other.
2. Each device calls `trade_complete` with the other's bytes. The slot is stored, not yet proven.
3. One session is run in the room. Both ends leave proven.
4. If that session does not confirm, or the trade completed at one end only, each person removes
   the slot on their own device, and the trade is run again. `trade_complete` never replaces a
   slot.

A trade that completed at one end only refuses every session with that peer from that end, until
the slot is removed. The slot reports `proven`, so the caller can show a trade that is not yet
finished.

## 7. What Edge must carry

1. **`msg1` with a longer `id_ct`** when the initiator offers: 32 more bytes.
2. **`msg2` with 64 more bytes** when the responder answers a link.
3. **`msg4`**, from the initiator, after `msg2` and before its first sealed frame, whenever
   `msg2` carried a link. One `CTKX` start part, not sealed.
4. **`msg5`**, from the responder, after `msg4` and before anything else it sends, only when it
   had to move. One `CTKX` start part, not sealed. This is the one extra frame.
5. **`CTKC` as the first sealed frame**, as today, under the keys of §4.3.
6. **Nothing sealed** from the responder before `CTKC` verifies, and nothing sealed from the
   initiator before its attempt has settled.
7. **The handshake budget** covers `msg4` and `msg5`. When it runs out, each end drops its hold.
8. **Sealed frames that arrive before `msg4`**, at the responder: held, within the budget, and
   opened after `complete` (§4.4). Transit keeps no frame buffer.

## 8. Caller rules

Verify cannot check these. Where a call keeps one, it says so.

1. **Fresh bytes** are at least 16, drawn at random, and known to nobody before they are sent.
   The hold draws 32 for one use and hands them out once (§6.1).
2. **An end answers a given offer's fresh bytes once.** `id_ct` opens only on the Reticulum link
   it was made for. Edge answers one `msg1` on a link. An end remembers the fresh bytes it has
   answered for as long as an attempt may last, and need not store them; after that, or after a
   stop, a repeated offer is answered again. The slot keeps that memory for each peer: up to
   1,024 answers inside its window (600 seconds unless the caller sets another). It drops none of
   them early, and while it is full it answers no more (`AnswerMemoryFull`) until the oldest leaves
   the window. The cost is liveness.
3. **An initiator looks only at proofs made for the attempt its half was opened on:** the one in
   `msg2`, and a moved responder's `msg5`. Edge takes one `msg2` and at most one `msg5` in a
   handshake.
4. **One half at a time for each secret.** The slot gives out one hold. §6.3 covers two offers at
   once.
5. **Save before the session key is used, and after a move.** `settle` does both (§6.2).
6. **Never load a state older than the newest stored, and keep one live secret for each stored
   state.** §5.3 and §5.4 keep what a keyring can. The directory's place, what backs it up, and
   that the host forks no child without exec while a store or a hold is alive (§5.4), are the
   caller's.
7. **No downgrade.** An end that holds a slot for a peer, in any state, refuses every session with
   that peer that did not confirm under it. Once a link is offered or required, the handshake
   refuses a session without it: an initiator that offered refuses a `msg2` with no link
   (`InitiatorOffer::finish`), and `require_link` and `answer_link` refuse a `msg1` with no offer.
   The only answer without the link takes a `NoSlot`, which the keyring gives only where no slot
   exists, and no slot comes to exist until that answer is made (§6.1). The rest is the caller's choice of call, made from its slot lookup: an end that
   holds a slot and calls `Initiator::start` or `Responder::accept`, or answers with a token made by
   `NoSlot::for_a_build_with_no_slot_store()`, completes a session without the link, and nothing
   refuses it. A build that links the keyring's slot store MUST NOT call that constructor, and
   calls `Initiator::start_link`, or `Responder::open` then `require_link` or `answer_link`,
   wherever its lookup finds a slot (§4.4, §4.7). Otherwise
   whoever forges the exchange removes the link from every handshake of a pair that has not yet
   confirmed, and nothing shows it. This is condition 3 of `LINK.md` (link version 10): an end
   whose secret was traded at contact holds no session without it from the trade on, proven or
   not, and every secret of this cut was traded at contact, so no share of it could have been
   altered. Dropping a secret is an act of the two people, at both ends. A slot that cannot be
   read is not a slot that is absent.
8. **Attempts end.** A hold is dropped when the handshake budget runs out.
9. **The trade's bytes** reach nobody else. How the two strings and the two names cross the room
   is the caller's. The trade ends with one session run in the room (§6.4).
10. **One name, one device:** the first-key reference of one device's occurrence, carried by
    every handshake of that device. A device keeps that name for as long as it holds slots, and no
    second device answers to it (§5.7, §9.3).

## 9. What this part makes plain

### 9.1 On the wire

- **A link can be seen.** `msg2`'s flag, `msg4`, and the length of `id_ct` show that these two
  devices hold a secret.
- **The wire shows when an end fell behind:** `msg5` is sent only then.
- **Anyone who can send `msg1` in a device's name** gets the responder's proof for it, or its
  refusal, and holds that slot until the handshake budget runs out. The proof says nothing of the
  secret. That a proof or a refusal came says a slot exists.
- **Anyone who can send `msg1` in a device's name can make the end that gives way give up its own
  offers** (§6.3). An offer proves nothing before it is answered, so that end cannot tell a true
  offer from a forged one. The other end's offers still go through.
- **Anyone who can drop messages** can make a handshake fail, and can leave the two ends one step
  apart. They cannot move a secret further or part the two ends.
- **At first contact, or with an initiator that has no static key,** the exchange does not tell
  the responder which device is there. Whoever holds a copy of the secret is then that device to
  the responder.

### 9.2 In storage and memory

- **Storage that keeps what was overwritten.** A rename leaves the old file's blocks on the
  medium, and flash and journals keep more. Whoever later takes the device and can also unwrap the
  slot may recover earlier states, and with them the sessions since. The second half of the claim
  holds where the store has forgotten. The hardware tiers narrow this to the device itself. The
  software tier does not.
- **An older state put back whole** is not seen. Up to 4 steps back, the next session repairs the
  pair silently. Further back, the two never confirm again.
- **A copy is a second holder.** A copier can run sessions with one end until the other is more
  than 4 steps behind, and then the real pair never confirms again. Two devices that can no longer
  confirm should take it as the sign of a copy, unless one of them lost its state or came back
  with an older one.
- **A device that is taken opens its open sessions,** and the last one if this end had not yet
  stepped past it. A link that stays up is one session.
- **A store's directory deleted whole reads as a store that never traded.** Whoever can delete
  files on a device ends its links at that end. Each far end still holds its slot and refuses, so
  a session without the link needs the slot gone at both ends.
- **A directory renamed under an open store** is seen before a write, on Unix, and not between that
  look and the write. Whoever can rename it can also read and delete its files.
- **A lost or refused slot is not repaired from afar** in this cut. The two people meet again.

### 9.3 In names

- **A device whose name changes runs no session with any peer** until its person removes the
  store (§5.8). The store opens under one local name and refuses any other (§5.7), so the device
  does not run sessions as if it had never traded. Its peers' slots stay under the old name until
  each person removes them. Nothing in this part connects two names, and a signed record that
  claims to is as good as its signature.
- **A device that lost both its store and its name is a new device** to its peers. A session with
  it runs without the link, and the peer's slot for the old name stays until the person removes
  it.
- **A link is between two devices.** A name that more than one device answers to holds a link
  with one of them. The others hold no secret and are refused.
- **A rotation record never moves a slot.** Against the forging attacker signed rows prove
  nothing, and a slot moved on such a row would leave the true device's name with no slot.

### 9.4 Beyond the link

- **The session key covers the transit link between the two devices and nothing else.** Rows,
  rooms, streams and onion layers are sealed under other keys and are as open as those keys.
- **It hides no traffic.** Who talks to whom is the network's to hide or to show.

## 10. Known answers and tests

- **`ciris-crypto/tests/vectors/link/link_session_v1.json`**, from a generator beside it that uses
  only Python's `hashlib` and `hmac`. Every answer is also reproduced by the reference at
  `f3b78bf`, through a driver kept beside the generator that is given the path of a checkout. The
  file records that commit and the SHA-256 of `cirislink.rs`. It covers:
  - each derivation;
  - the trade, equal strings included;
  - every stored state of this cut, and every load refusal;
  - sessions in step, with the initiator 1 to 4 behind, with the responder 1 to 4 behind, and 5
    apart;
  - a proof sent back, a proof repeated, four different bad proofs, and an unsaved state.
- **`ciris-crypto/tests/vectors/transit/transit_ctkx_v2_link_v1.json`**, a new file: handshakes
  with a link (mutual, first contact, no static), each move, a promotion after a link, and the
  refusals. The two published transit files stay byte-identical.
- **Property tests:** every pattern of losses over 4 handshakes, roles fixed and swapped, and a
  random network that delays, reorders, repeats and reflects, with ends that stop and reload.
- **Slot tests:** a stop injected at each point of a write, a second process, a second hold, a
  store that fails, and storage that does not keep the promise of §5.2.
- **Any bytes:** property tests give arbitrary bytes to `load`, `accept`, and the parsers of
  `id_block`, `msg2`, `msg4`, `msg5` and the part framing. There is no fuzzing harness.
- **Flipped bits:** no single flipped bit in `msg4`, `msg5` or one end's `K_L` gives two ends
  matching keys, checked over every bit of each; `msg1` and `msg2` are checked with random
  single-bit flips.
- **The blind reads' tests** (§12.3), each kept as a regression test.

### 10.1 A first answer

Written from §3 alone in Python, and reproduced by the reference at `f3b78bf` (`cirislink.rs`,
SHA-256 `88ef530eee83d589b4afb9d939de55a76a6d38655c3685d7ace5d2284b7a2b75`). The same run also
matched a responder that moves, an initiator that moves, and the state after each.

```
mine            = 00 01 02 … 1f
theirs          = a5 × 32
f_i             = 40 41 … 5f          f_r = 80 81 … 9f          x = c0 c1 … df
caller's part   = "caller part" (11 bytes of ASCII)

state after the trade
  060000010100 a5a4a7a6a1a0a3a2adacafaea9a8abaab5b4b7b6b1b0b3b2bdbcbfbeb9b8bbba
  0000000000000000000000000000000000000000000000000000000000000000 b79354bd45d73954
proof_r         = 62ef136955ad56aa794159330d2f394b02787d1e1b7b8eba9609fe7b98e84d5b
proof_i         = 86d7b25c48cd33b774c54dbf1d79e24d702f59ad8190e0ff4624edc01970486c
K_L             = cef656ca028f70ab196d0e70551c7e49b26d773aa6cccb47e5db0067799f6956
state after the session, at both ends
  060100010100 aba1a31dbb33673a46f8a7b5026bb688474b16167d2cfb7a111156b6ddb26c00
  0000000000000000000000000000000000000000000000000000000000000000 236c96bed0fa26e0
```

## 11. Phases

1. `ciris_crypto::link` and its known answers. No wire changes.
2. The transit binding and its known answers, with `docs/TRANSIT_HANDSHAKE_V2.md` updated.
3. The keyring slot and the durable store call on each file-backed tier.

Not in this document's cut: the WASM node's slot, rounds, the clear, and a wrapping key that
hardware can erase.

## 12. Settled in review, and still open

### 12.1 Settled in review (constitution session, 2026-12-13)

- **One write for each settle** is inside condition 6 (§6.2).
- **`x` through HKDF** is condition 4 as written: constraint 2 then rests on that derivation as
  well (§4.1).
- **A slot refuses from the trade on,** not only once proven (§8.7, §6.4).
- **Five trial values** are right for this cut, and `Unsupported` stands (§3.6).
- **The change is additive** inside `CTKX` v2 (§4.6).
- **A confirmed link is reported as its own fact** (§4.7).
- **A store has one local name; a slot is named by the peer's name alone, and is never renamed**
  (§5.7).
- **A store that cannot be opened is not an empty store** (§5.5), and the person's way out is
  `remove_store` (§5.8).
- **A responder whose hold is out refuses the handshake,** unless §6.3 has it give way (§4.4).

### 12.2 Settled at the lock and the re-cut (2026-12-14)

- **The reference as a test oracle.** `cirislink.rs` is pinned by digest (§10). Its branch merged
  at `f3b78bf` (link version 10), and that is the pin. It is not vendored.
- **What names a device,** with the Kernel session: the identity reference of the first key of the
  device's occurrence (§5.7, caller rule 10). One device answers to one name.
- **Storage that does not forget.** The limit of §9.2 stands for this cut. A wrapping key that
  hardware can erase is a later phase (§11).

### 12.3 Settled after the blind reads (2026-12-14)

- **The answer without the link takes a token** (§6.1, caller rule 7): `NoSlot`, which the keyring
  gives only where no slot exists. `Responder::accept` and `Initiator::start` keep their earlier
  signatures and are for a build with no slot store, or a peer this end holds no slot for.
- **The slot's five faults,** fixed in 24.1.0: the directory resolved once (§5.4); one store for
  each directory (§5.7); the fork rule (§5.4); each created level flushed at the first trade
  (§5.2); a full answered-offer memory refuses (caller rule 2).
- **Frames that overtake `msg4`** are held by the responder's caller (§4.4, §7).
- **An unreadable slot is read again** (§5.5); a damaged, malformed or unsupported one stays
  refused.
- **Corrections of wording:** a failure only at the directory flush leaves an end that finished
  (§6.2); the hash functions' state (§3.5); "no secret value" (§4.1); the wait row (§6.1); §5.5
  narrowed to `link_slot`'s calls; any-bytes property tests, not fuzzing (§3.5, §10).

### 12.4 Settled after the automated review of the CIRISLock copy (2026-12-22)

- **The answer without the link holds the peer** (§6.1, caller rule 7): a trade that completes on
  another thread no longer falls between the lookup and the answer (CIRISVerify#396).
- **A store whose directory moves writes nothing** (§5.4, §9.2; CIRISVerify#397).

Both are in Verify 27.0.0.

### 12.5 Open

For the CC text, which waits on Eric's word:

1. **Attribution.** Whether a link counts as attributed on the fact of §4.7 when there is no
   `ss3`.
2. **CC 5.3.3.10's count.** It says two messages and one flight of thirteen frames. With a link
   there is a third handshake message, and a fourth when the responder moved.

For Edge:

3. **Which offer wins** while a responder's half is open: the first, or the latest? Safety does
   not turn on it: a half that is given up leaves the two ends at most one step apart. The
   handshake budget and Edge's rate limit decide what a held slot costs.
4. **The trade's surface.** Does the trade need an FFI or Python call, and who writes down how the
   strings cross the room and how the session in the room is run?
5. **The WASM node.** `seal.wrap` with a durable volume, or the value in the vault behind new
   seal calls?
6. **The handshake id.** Whether Edge's handshake id (`NodeIdentity.me`) is that first-key
   reference, or the current key's, is Edge's to confirm.
7. **Which field selects the responder's static during a rotation.** The static is chosen before
   `id_ct` opens, since `k_id` comes from `ss1`, so a hint inside `id_ct` cannot select it; the
   selector is `responder_key_id`, in the clear. If that id is the first-key reference, which also
   names the slot, a seat holds two statics under one id during a rotation's re-bind window
   (`docs/TRANSIT_HANDSHAKE_V2.md`, review item 5). A hint in the clear added to `msg1` would change
   the bytes of every session, those with no offer included, which §4.6 keeps byte-identical. The
   constitution session leans to trial decapsulation, only inside the re-bind window: at most one
   more decapsulation for each `msg1`, and only while a seat holds two statics. The transit
   document's one decapsulation for each stranger's `msg1` then holds outside a rotation's re-bind
   window. That cost is for Edge and the CC text to accept or refuse.
