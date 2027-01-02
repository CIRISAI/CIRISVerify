# FSD-004 — Accord Live-Quorum Operation & Recovery Under Decimation

**Status:** Normative. Tracks CIRIS Constitution **1.0-rc19, CC 4.2.6** (`live-quorum`, entrenched),
with CC 4.2.1 (invocation, halt fuse, resumption), CC 2.7.4 (a count is over the members at the head
its row names) and CC 3.2 T3 (the recovery-key commitment). Verify reads the rules on edition 2,
following CC through rc24: `ciris_verify_core::edition2::genesis` reads roster changes and holder
recovery as later genesis bundles (`edition2::recovery::recovery_commitment` for the commitment),
`edition2::root_fold` and `genesis::in_force` decide which bundles a reader acts on where a lineage
has more than one tip, `edition2::accord_halt` reads invocation and lifecycle rows, and
`accord_halt_latch` is the halt latch (`HaltLatch::apply_forward`). The earlier-form modules this
FSD first specified (`accord_live_quorum`, `humanity_accord`, the `accord_genesis` roster-change
producers) were removed in 23.3.3, and the rest of `accord_genesis` with `threshold` and `jcs` in
24.0.0. Server-side authoritative recompute is CIRISServer's.

**Builds on:** FSD-001 (protocol), FSD-005 (the accord), and the edition-2 genesis lineage
(`ciris_verify_core::edition2::genesis`; the baked genesis is `ciris_verify_core::trust_root`).

**Summary of the rules.**

| Action | Who | Mechanism |
|---|---|---|
| **Halt** (`constitutional`) | **one** holder | a self-contained, pre-signable invocation row; pauses agents on receipt. No proposal, window, vote, decision object or server-issued nonce |
| **Confirm a halt** (`lifecycle:confirmed`) | strict majority of the standing roster | names the halt's row in `refs.target`; a lone halt not confirmed lapses `halt_fuse_secs` after this node's receipt (default 86 400) |
| **Resume** (`lifecycle:active`) | strict majority of the standing roster | names the halt it ends in `refs.target`; ends any halt, confirmed or not |
| **Roster change** (add / remove / swap) | strict majority of the **standing roster** in yes-votes, `2·yes > N_standing` | a later `ceg-genesis-bundle/2` naming its predecessor in `refs.prev`; each holder's statement over it is that holder's vote, and at least two voices are needed where two or more holders are seated. Absence neither blocks nor helps |
| **Holder recovery** | the holder alone, under their pre-committed recovery key | a later genesis bundle with one statement, under the recovery key, changing only that holder's seat (its signing key and its next recovery commitment); no quorum |

The fuse counts from receipt, never from the signed `asserted_at`, so a pre-signed halt is not dead
on arrival and a future-dated one cannot pause agents indefinitely. On edition 2 an invocation is
one holder's statement and a lifecycle row is counted at a strict majority
(`edition2::accord_halt::verify_lifecycle_row`).

### What changed (rc19, verify 23.0.0)

The earlier text of this FSD (ratified against CC 0.3 §4.2.6, implemented in verify 8.2.0) took a
roster change by a strict majority of the **live set** `L`, added a 2-of-3 regional-steward co-sign
when `|L| < L_FLOOR` (3), required a removed member to be in `L` (removal continuity), and let the
steward quorum restore a logged known-good roster over a captured one (H7,
`verify_recovery_supersede`). CC 4.2.6 as of rc19 (first amended in rc7, CIRISConstitution#139;
CIRISVerify#302) replaces all of that:

- **The denominator is the standing roster.** A roster change carries iff `2·yes > N_standing`,
  where `N_standing` is every member at the roster head the change names (CC 2.7.4). "Absence
  neither blocks nor helps, it is simply not a yes." `L` survives only as the record of the votes.
- **No second roster.** There is no steward backstop and no `L_FLOOR`.
- **No removal-continuity check.** A removal needs no vote from the member removed; a holder named
  for removal keeps fire authority through the lame-duck window instead (§4.4).
- **No restore and no contest.** "A removal that passes has, by construction, a majority of the
  whole roster behind it." The domain labels `ciris.accord_contest.v1` and
  `ciris.accord_restore.v1` are retired and MUST NOT be reused. `verify_recovery_supersede` was the
  H7 steward restore and is removed.
- **Pre-committed recovery keys** (new). A holder who lost signing-key material rotates their own
  seat under a recovery key committed in the charter (§4.6).
- **No minimum roster size.** CC 4.2.6 states none: a roster change may leave one member, and a
  shrunken roster freezes but can still fire. The verify-side `N_min = 2` (H5) and
  `LiveQuorumError::RosterTooSmall` are removed.
- **A fire is never a proposal.** `AccordAction` is `roster_change` only; `fire` / `resume` no
  longer parse, and `verify_fire_by_live_quorum` / `verify_resume_by_live_quorum` are removed.

---

## 1. Purpose

The HUMANITY_ACCORD kill-switch is the last-resort human ability to constitutionally
halt a CIRIS agent. Its trust rests on **distributed human custody**. A quorum taken
over the standing roster for *firing* would **deadlock under catastrophic loss**: if
most holders are gone, the switch becomes inoperable exactly when it matters most.

This FSD specifies how the accord **operates as holders are lost and regained**,
without a separate exceptional "recovery" protocol. Firing needs no quorum at all: one
holder halts. The roster is the capture vector, so it is changed only by a strict
majority of the **standing** roster, and it *stalls rather than yields* when too many
holders are gone (CC 4.2.6: "The firing decision never deadlocks; a roster decision
may"). Lost hardware, as opposed to a lost holder, is healed by the holder's own
pre-committed recovery key.

## 2. Threat model — adversarial-AGI first strike

The design target is the worst case the accord exists for: a misaligned
superintelligence executes a **first strike against its own off-switch** — the
human holders — before or while it acts against humanity.

**Scale.** The accord is assumed to have **grown** (growable M-of-N) to be
robust — e.g. **N = 21 holders, standing quorum 11-of-21** — and the strike reduces
the **reachable, key-capable** holders to **1 or 2**.

**Adversary capabilities (assume all at once):** kill/incapacitate holders
(keys permanently or temporarily unavailable); coerce/seize keys (signatures under
duress — worse than loss); **censor communications** (suppress a holder's "I am
alive," partition survivors — *under a first strike this is the expected condition,
not an edge case*); impersonate non-cryptographic signals; and race any window the
protocol introduces.

**What must survive:** the surviving human(s), however few, can still **fire** the
kill-switch. The adversary cannot forge a hybrid signature over a pinned key — so it
cannot *manufacture* a holder; it can only *remove* (kill/censor) or *compromise*
(coerce) existing ones.

**Non-goals.** Agent-side enforcement of an admitted invocation (CIRISServer /
WiseBus); physical security of the holders; recovery of a dead holder's private
*key*.

## 3. Design principle — minimize the missed fire

The accord exists to prevent **one** terminal failure: a rogue AI survives because
the humans **could not fire**.

- A **missed fire** is **terminal** — unrecoverable.
- A **false fire** (an agent halted in error) is a **recoverable** governance
  nuisance — the agent resumes (`lifecycle:active`, or the fuse).

The bias gradient is **fire (one live survivor) ≤ roster change (a majority of the
standing roster)** (CC 4.2.6):

- **Firing leans easiest of all.** One holder's `constitutional` row halts, at any
  roster size, with no window, and no rule here gates it.
- **The roster is counted over the standing roster.** Changing the roster is how the
  halt would be captured and is not needed to fire, so it may stall.
- **Un-firing takes a majority.** Confirming or ending a halt takes a strict majority of
  the standing roster. A lone halt that no majority confirms lapses after the fuse.

## 4. The roster mechanism

There is **no separate recovery protocol.** "Decimation" is simply the case where few
holders are reachable.

### 4.1 The participation window and the count

Every roster change is a **proposal** that opens a bounded **participation window**
`W`. Within `W`, each holder may respond with a **proof-of-life + vote** (§4.2). When
`W` closes:

- the **live set** `L` = the holders who proved life within `W` (always a subset of
  the standing roster — only real, pinned members count; an incoming member has no
  vote on its own seating);
- the change **counts its yes-votes against the standing roster**: it carries iff
  `2·yes > N_standing`, `N_standing` being every member at the head the change
  supersedes.

Absence is not a veto and not a yes: a holder who does not respond casts no vote and
**stays in the denominator**. The change carries or stalls on the yes-votes alone.

**What Verify reads.** On edition 2 the change is a later genesis bundle, and the holders'
statements over it are the yes-votes. `edition2::genesis` counts them at a strict majority of the
predecessor's live holders, each under the key the predecessor seats for it, with at least two
voices where the predecessor seats two or more (`edition2::meets_root_count`), plus each holder the
bundle adds or re-commits. Verify reads no proposal, participation or decision object and applies
no window: what arrives within `W` is the collecting node's to decide.

### 4.2 Proof-of-life records a vote — it is not a veto

A holder participates by signing a fresh **proof-of-life** over the proposal's
nonce (minted by the proposer, never a server), **bundled with their vote**. A
presumed-dead holder who resurfaces does **not unilaterally defeat** a proposal: they
rejoin, their vote is counted, and the proposal still carries if a strict majority of
the standing roster voted yes. *A living, reachable holder cannot be erased from a
decision without being counted and given a vote*, yet the family is never hostage to a
single absent signature. The nonce in the signed bytes stops a replayed signature
from manufacturing a phantom participant.

### 4.3 Thresholds

| Action | Threshold | Rationale |
|---|---|---|
| **Halt** (`constitutional`) | **1** holder, no window | missed fire is terminal, false fire recoverable |
| **Confirm / resume** (`lifecycle:confirmed` / `lifecycle:active`) | strict majority of the standing roster | the quorum sits on the recoverable act |
| **Roster change** (a later bundle) | **`2·yes > N_standing`** within `W` | seizure needs ⌊N/2⌋ + 1 coerced holders; censorship buys nothing |
| **Holder recovery** | the holder's recovery key alone | a roster change by that holder about themselves (§4.6) |

Under a majority of the *live* set, one coerced holder plus censorship of every honest
holder removes honest holders and seats puppets at any roster size. Under a majority
of the *standing* roster, censorship buys nothing and seating a puppet costs the same
majority as a removal (CC 4.2.6, "No second roster").

### 4.4 Removal cannot silence a firer (lame duck)

A holder named for removal keeps full fire authority until the removal's `W` has
closed and the decision is recorded; until then a valid `accord:invoke` row from them
fires. On edition 2 an invocation is read against the roster of the bundle in force the
caller supplies (`edition2::accord_halt::HaltRoster`, from that bundle's placement), and a
statement under a key that roster does not hold waits rather than being refused. A
reader's roster moves only when it holds the later bundle and acts on it. Nothing
requires the removed member to vote or to be in `L`.

### 4.5 Return and reinstatement (Enoch Arden)

A holder who proves life **after** a decision missed that vote and is re-enrolled
going forward. Past actions validly decided by the votes cast within their window
stand; the returnee simply rejoins.

### 4.6 Pre-committed recovery keys

Every holder carries a **recovery key**, committed in the accord's charter as
`recovery_commitments` (one entry per holder, by identity reference), held offline and apart from
the signing key. The commitment is the CC 3.2 T3 form over a set of one composite key:
`[-16, SHA-256(CDE(["CEG-recovery/2", keys]))]` (`edition2::recovery::recovery_commitment`),
binding key material, never a name. It states no end.

A **recovery** is a later genesis bundle with **one statement, under the recovery key alone**,
changing **only** the rotating holder's own seat: its signing key and its next recovery commitment
(pre-rotation). Its `iss` is the holder and its `kid` the recovery key, resolved through the
recovery key's `key:record` named in `refs.also.cites` beside the holder's new record. The bundle
names its predecessor in `refs.prev`; a recovery carries no `further_prev`.

The rules `edition2::genesis` applies:

- **The commitment in force** is the predecessor's `recovery_commitments` entry for the holder,
  compared with the commitment over the recovery key in constant time. A mismatch concludes nothing
  (`recovery_commitment_mismatch`).
- **Spent commitments and retired keys never return.** The lineage accumulates every commitment a
  counted recovery used (`GenesisPlacement.spent_commitments`) and every key a holder left or a
  recovery spent (`retired_holder_keys`). A bundle naming a spent commitment concludes nothing
  (`recovery_commitment_spent`); a bundle seating a retired key for its holder is malformed
  (`holder_key_retired`).
- **A recovery changes one seat.** A recovery that changes more than its holder's key-record
  citation and recovery commitment, or carries `further_prev`, is malformed
  (`recovery_changes_other_seat`), as is one that seats a key
  any commitment of the lineage commits to (`recovery_key_is_signing_key`) or the signing key
  already seated (`recovery_reuses_signing_key`).
- **A recovery behind the head concludes nothing.** A recovery whose `prev` is behind a held valid
  bundle its holder signed is `recovery_behind_head`; two recoveries of one seat, neither in the
  other's past, are contested and the seat stays as it was (`edition2::root_fold`).
- **A recovery key signs no row.** A key a bundle on the reader's line commits to, with its record
  filed under the committing holder, is refused as a signer of any row
  (`recovery_key_is_not_a_signer`); its own `key:record` is admitted as its proof of possession.
- **Every bundle** refuses a commitment shared by two holders (`recovery_commitment_shared`) and one
  that commits to a seated signing key (`recovery_commitment_is_holder_key`).
- **No minimum roster size**, on recoveries and on ordinary roster changes (above).

When more than half the holders are lost the roster freezes: each survivor can still
fire, but no majority remains to confirm, so every halt is a lone one that lapses at its
fuse until fired afresh. Recovery keys shrink that case to deaths and incapacity rather
than lost hardware. A captured majority is answered by each node's own un-trust lever
(CC 3.2 T3) and re-rooting, not by any rule over the same holders.

### 4.7 The proof-of-life physical channel — reaching a relay without satellites

The whole mechanism rests on a holder being able to **get a signed proof-of-life
to a relaying node**. Under the §2 threat model the convenient channels are gone:
**assume satellites are down** (no Starlink/Iridium/GPS), grid power is unreliable,
and the internet is partitioned or hostile. Proof-of-life is a *tiny* payload (a
hybrid signature + vote, a few hundred bytes), so the requirement is not bandwidth
— it is **reach with no infrastructure.** That rules out the obvious mesh radio and
points squarely at **HF (shortwave) skywave**.

**Band selection (why not LoRa, why not VLF):**

- **LoRa / UHF mesh (433–915 MHz)** — Reticulum's usual `RNode` radio. Line-of-sight
  + modest NLOS, tens of km. Excellent as the **last hop** to a *local* relay, but it
  **cannot bridge continents** without standing infrastructure. Insufficient alone.
- **HF / shortwave (3–30 MHz)** — **the answer.** Ionospheric **skywave** gives
  **intercontinental** reach (thousands of km) and **NVIS** (near-vertical-incidence,
  ~2–10 MHz) fills the 0–~400 mi regional skip zone — both **requiring no satellites,
  repeaters, or internet** (the ionosphere is the "satellite"). This is the
  battle-tested grid-down / military / EmComm channel.
  ([NVIS overview](https://www.qsl.net/wb5ude/nvis/), [Skywave](https://en.wikipedia.org/wiki/Skywave))
- **VLF / ULF (< 30 kHz)** — *longer* range still and earth/water-penetrating, but
  **transmit** requires miles-long antennas and megawatt plants (national submarine-
  comms infrastructure). VLF *reception* is cheap; VLF *transmission* is **not
  buildable at any holder budget** — out of scope. (Receive-only VLF/MF as a
  one-way command backstop is a possible future note, not a proof-of-life path.)

**The mode is the relay: JS8Call over HF.** The payload rides a **weak-signal**
digital mode so it punches through globally at minimal power, and — critically —
the mode itself provides the **"node that repeats."** [JS8Call](https://js8call.com/)
(derived from FT8) decodes down to **−24 dB SNR on 5–25 W and a simple antenna**,
and its **store-and-forward** `@ALLCALL` inbox means *"any JS8Call station that hears
the message relays it… building a distributed message relay network"* until it
reaches its destination — exactly the repeat-toward-a-gateway behavior this design
needs, with no central server.
([JS8Call guide](https://www.hamradiobase.com/ham-radio-digital-js8call/))
VARA HF / Winlink is the higher-throughput alternative when conditions allow.

**The chain:** holder's HF station → JS8Call weak-signal beacon (NVIS for regional,
skywave/long-path for intercontinental) → **store-and-forward relay** across any
hearing JS8Call station → an **HF↔Reticulum gateway** (a Transport Node running a
KISS/VARA TNC bridging HF into RNS) → the mesh → CIRISServer live-quorum tally. The
signed proof-of-life is verifiable end-to-end regardless of how many untrusted RF
hops it traversed (the hybrid signature is the trust, not the path).

**A ~$50k resilient station (satellites-gone, off-grid):** an HF transceiver
(≈ $1–3k, e.g. IC-7300 / IC-7610) + a ~1 kW solid-state linear amplifier (≈ $4–6k)
+ a dual antenna system (an **NVIS** low-dipole for regional + a **directional
beam/vertical** for long-haul, with mast/tuner; ≈ $8–18k) + **fully off-grid power**
(solar + LiFePO₄ bank + generator; ≈ $8–12k) + a ruggedized controller (Raspberry
Pi running JS8Call + the Reticulum gateway; ≈ $1k) + **EMP/Carrington hardening**
(Faraday-stored spare transceiver + Pi + controller — because "satellites gone"
plausibly implies a kinetic/cyber/EMP event) + spares and a secondary site. $50k
comfortably funds a serious station *or* 2–3 redundant simpler ones for
geographic + failure diversity. **Time without GPS:** the proposal nonce is
minted by the proposer and relayed in (it does not depend on GPS); HF time standards
(WWV/WWVH/CHU) give coarse wall-clock if needed. A halt needs no round trip at all:
it is a pre-signable row carried in by the same channel.

> **Deployment note:** the **relay/gateway backbone** — the set of always-listening
> HF↔RNS Transport Nodes that carry proof-of-life into the mesh — is itself
> infrastructure an adversary will target. It must be **geographically distributed,
> off-grid, and EMP-hardened**. Under the standing-roster count, censoring it delays a
> roster change but cannot pass one.

## 5. Prior art

- **Ethereum inactivity leak (Casper FFG)** — measures the quorum against
  participants and lets the absent drop out of the denominator. This FSD's earlier
  text adopted that; rc19 deliberately does **not**: under a first strike the
  adversary chooses who is absent, so absence must not shrink the denominator of the
  capture vector. It survives only for firing, which needs one holder and no count.
  ([eth2book](https://eth2book.info/latest/part2/incentives/inactivity/),
  [Casper FFG paper](https://arxiv.org/pdf/1710.09437))
- **Social-recovery wallets (Argent / Safe / ERC-4337)** — guardian proposals + a
  **timelock window**; the window is our `W`. (Our proof-of-life is not the
  owner-veto of those systems — see §4.2; it is a counted vote, not a cancel.)
  ([overview](https://university.mitosis.org/intro-to-social-recovery-wallets-safe-argent-and-erc-4337/))
- **Pre-rotation (KERI)** — each key event commits to the next key's digest, so a
  rotation is authorised by a key that was never exposed. The recovery commitment and
  its successor (§4.6) are this, per holder.
- **Enoch Arden / rebuttable presumption of death** — the returning are reinstated
  going forward (§4.5).
  ([Cornell LII](https://www.law.cornell.edu/wex/enoch_arden_doctrine))

## 6. Protocol — CEG objects

The objects Verify reads, each a composite (ML-DSA-65-Ed25519, CC 2.6.1.7) statement:

- **Genesis bundle** — `ceg-genesis-bundle/2` (CC 2.6.1.11): the roster, the charter with each
  holder's recovery commitment, and the rows it names. A later bundle is a roster change, counted
  over its predecessor's holders, or a recovery, one statement under the recovery key (§4.6).
- **Invocation row** — `accord:invoke:{constitutional,notify,drill}:…`, one holder's statement.
  No roster rule gates it.
- **Lifecycle row** — `accord:lifecycle:{kind}` (`confirmed`, `active`), counted at a strict
  majority of the roster of the bundle its `refs.head` names, naming the halt in `refs.target`.

The rc19 design also names a proposal, a participation (proof-of-life + vote) and a decision
object around a roster change. Verify reads none of them; on edition 2 a holder's vote is its
statement over the later bundle.

## 7. Verification logic

All **fail-closed**:

1. `edition2::genesis::read_genesis_bundles` — a roster change or a holder recovery is a later
   genesis bundle: counted at a strict majority of each named predecessor's live holders (at least
   two voices where two or more are seated) plus each added or re-committed holder, or, for a
   recovery, one statement under the recovery key whose `edition2::recovery::recovery_commitment`
   equals the predecessor's commitment in force (constant time); spent commitments and retired keys
   never return. No minimum roster size. A later bundle may join tips (`refs.further_prev`), counted
   over each predecessor it names.
2. `edition2::genesis::in_force` over `edition2::root_fold` — which bundles a reader acts on: its
   anchor's first bundle, then the newest it acknowledged; tips of one regime fold, tips whose
   regimes differ give what they share, and contested joins or recoveries stand for neither side.
3. `edition2::accord_halt::verify_invocation_row` — a `constitutional` / `notify` / `drill` row is
   one holder's composite statement; `verify_lifecycle_row` counts a `confirmed` / `active` row at a
   strict majority of the roster its `refs.head` names, and `count_lifecycle_row` does so for a row
   whose halt is not held yet, so a bundle that arrives between the two changes nothing. A key or
   bundle the reader does not yet hold makes the row wait, never refused.
4. `accord_halt_latch::HaltLatch::apply_forward` — the halt state machine (each halt its own
   latch and fuse, a node paused while any stands, a row held twice changes nothing,
   confirm-before-lapse, a confirmation or a resumption held before its halt, resume-by-row-id,
   lapse), fed only rows the edition-2 readers produced. The FFI / wheel expose the act gate's read,
   `ciris_verify_accord_latch_status` / `accord_latch_status`.

The server-side recompute is CIRISServer's. Arrival within `W` is not read here (§4.1).

## 8. Security analysis

- **Fire.** A lone *false* or coerced fire is **cheap** (recoverable): it pauses
  agents and lapses after the fuse unless a majority confirms it. *Suppressing* a fire
  needs **total, sustained censorship of every honest holder on every channel**; a
  halt row is a publishable signature, not a round trip.
- **Roster change.** Removing an honest holder — the only way to strip a firer — needs
  yes-votes from a strict majority of the standing roster. An adversary that coerces
  fewer than half the holders cannot remove anyone however many honest holders it kills
  or censors, and the lame-duck window keeps a named holder's fire authority alive
  through `W`.
- **Recovery.** A recovery key confers nothing on anyone else: it can rotate only its
  holder's own seat, cannot touch the threshold or another seat, and adds no person to
  coerce.

Named residuals (CC 4.2.6): **coercion/duress** is bounded by the number of holders an
adversary must coerce, which is why the accord is meant to grow across jurisdictions;
**a coerced majority captures the roster**, answered by each node's un-trust lever;
**when more than half the holders are lost the roster freezes** — it can fire but
cannot replace anyone, and a new accord is formed by instantiation.

## 9. Parameters

| Parameter | Meaning | Setting |
|---|---|---|
| halt threshold | signatures for a `constitutional` halt | **1** |
| fire window | challenge window for a halt | **none** |
| `halt_fuse_secs` | time after receipt that an unconfirmed lone halt lapses | **86 400** (charter may override) |
| confirm / resume threshold | `lifecycle:confirmed` / `lifecycle:active` | strict majority of the standing roster |
| roster window `W` | participation window for a roster change | **72 h** (CC 2.6.7); under a declared severe-degradation state `window_until` MAY reach 7 d. Verify's reader applies no window (§4.1) |
| roster threshold | yes-votes for a roster change | `2·yes > N_standing`, and at least two voices where two or more holders are seated |
| recovery | authority for a holder's own seat rotation | the committed recovery key alone |
| `N_min` | smallest roster a change may produce | **none** (CC 4.2.6 states no minimum) |

## 10. Deployment

The always-listening, off-grid, EMP-hardened, geographically distributed HF↔RNS
Transport Nodes that bridge proof-of-life into the mesh (§4.7) belong in a deployment
spec. Each holder's recovery key is held offline and apart from the signing key.

## 11. Relationship to existing modules

- **The readers** (`ciris_verify_core`): `edition2::genesis` (bundles, roster changes,
  recoveries, joins, `in_force`), `edition2::recovery` (the commitment), `edition2::root_fold` (what
  a reader acts on across tips), `edition2::keys` (a recovery key signs no row),
  `edition2::accord_halt` (invocation and lifecycle rows, `HaltRoster`) and `accord_halt_latch` (the
  latch). The baked first bundle is `trust_root::BAKED_GENESIS`.
- **Vectors:** `tests/vectors/edition2/genesis/` (bundles, recoveries, joins, the Kernel root
  reader), `tests/vectors/recovery_commitment/`, `tests/vectors/accord_halt/accord_halt_v2.json`.
- **Records are the store's.** Persist holds the rows; Verify reads them.
- **Does not** add an invocation verb: decimation is a quorum-computation rule over
  the existing `constitutional` kind (CC 4.2.6).
- The earlier-form modules are listed in the header and in "What changed".
