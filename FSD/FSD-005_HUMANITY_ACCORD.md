# FSD-005 — The Humanity Accord: What & Why

**Status:** DESCRIPTIVE — documents shipped behaviour. This FSD specifies the *what and
why* of the HUMANITY_ACCORD: the constitutional kill-switch whose authority to halt a CIRIS
agent is rooted in hardware-attested human custody. The recognition root, custody
attestation, invocation and halt-latch mechanisms described here are implemented (see §9);
roster operation and recovery under decimation is specified in **FSD-004**.

**Builds on:** FSD-001 (protocol), FSD-003 (federation identity codes).
**Constitutional grounding:** CIRIS Constitution §9.1 (entrenched `family`),
CC 4.2.1 (invocation, halt fuse, resumption), CC 4.2.6 (live quorum), CEG §9.1/§9.2/§9.4.
**Extended by:** FSD-004 (live-quorum roster operation & recovery under decimation).

---

## 1. Purpose — what the Humanity Accord is

The **HUMANITY_ACCORD** is the last-resort, constitutionally-grounded ability of
**accountable humans** to halt a CIRIS agent — and, critically, an ability whose
**custody is cryptographically provable rather than asserted.**

Concretely, as shipped:

- A fixed set of **human holders** (genesis: three people, six FIPS hardware
  tokens — three primary keys `A1`/`B1`/`C1` + three cold spares `A2`/`B2`/`C2`).
- Each holder's signing key lives on a **genuine FIPS YubiKey**, and that fact is
  **proven by hardware attestation**, not claimed.
- The roster + the rule for exercising it (an **M-of-N quorum**, genesis `2/3`)
  are **baked into the verify binary at genesis** as a *no-trust-on-first-use*
  recognition root — every node recognizes who the holders are from cold start,
  **without asking a peer, a server, or the operator.**
- **One holder pauses every agent at once** with a constitutional invocation
  that the federation verifies against that pinned root; the pause **lapses
  after a day** unless a **strict majority** of the roster confirms it, and a
  strict majority resumes it (CC 4.2.1.1 / 4.2.1.3 — see §4.3).

The one-sentence framing, stated so every clause survives a hostile read of the
source (§7 makes each clause checkable):

> An AI agent's halt authority, carried from genesis as a hardware-attested human
> quorum — post-quantum-signed at the authority layer, verifiable by the agent
> itself with no operator and no server in the loop.

## 2. Why it exists — the threat the Accord answers

The CIRIS mission permits autonomous agents to act in the world. The bounding
safety property is that **a misaligned or compromised agent must remain haltable
by accountable humans** — and that this off-switch must not be silently
defeatable by the party most motivated to defeat it: *whoever runs the code.*

Every weaker design fails one of these:

- **Operator-controlled runtime kill (the common "AI kill switch").** Trusts the
  operator and the running binary. A compromised, coerced, or self-interested
  operator — or a patched binary — simply doesn't fire. The authority is a
  promise.
- **Server-issued revocation.** Trusts a central service that can be seized,
  censored, or coerced, and that an agent off the network can't reach.
- **A single human with a key.** A stolen, lost, or coerced single token is a
  single point of failure in both directions (can't fire / forged fire).

The Accord's answer is **distributed human custody you can verify:**

1. **Asymmetric, on purpose** — a missed halt is the one unrecoverable failure,
   so **one** holder can pause every agent instantly; but no single holder can
   keep agents paused past the fuse, confirm a halt, or resume one — those take
   a strict majority. A forged halt still needs a genuine seated holder's key.
2. **Human** — the authority is named, accountable people, not a service account.
3. **Hardware-rooted** — a holder's key is proven to live on genuine FIPS
   hardware under PIN + touch, so "a specific authorized human was physically
   present" is a checkable fact.
4. **No-TOFU** — the roster is pinned at genesis in the binary; it cannot be
   silently relocated to a different set of "holders" by swapping a peer's answer
   or an operator's config.
5. **Post-quantum at the authority layer** — the genesis cosign and invocations
   are hybrid-signed (Ed25519 + ML-DSA-65) and *both halves are verified*, so the
   authority survives a cryptographically-relevant quantum computer (CRQC).

## 3. Constitutional grounding

The Accord is **not** a service trust root. It is the canonical **entrenched
`family`** instance under CIRIS Constitution §9.1 / CEG §5.6.8.9:

- `family_key_id: "humanity-accord"`, `family_name: "HUMANITY_ACCORD"`.
- `consensus_protocol: "quorum:2/3"`, `consensus_protocol_entrenched: true` — CC's
  family terms: the entrenched flag may never be *lifted* (a roster change can
  grow/shrink/rotate members but cannot weaken the family below strict majority or
  drop entrenchment). The edition-2 genesis charter Verify reads carries no
  `consensus_protocol` member; Verify's reader fixes the count in code (a strict
  majority, and at least two voices where two or more holders are seated:
  `edition2::meets_root_count`), so no bundle can weaken it.
- **Structural invisibility:** holder key_ids are name-free (`A1`/`B1`/`C1` …),
  decoupling the cryptographic roster from the humans' identities.

This is deliberately distinct from `ciris-canonical`, which is an
`infrastructure` **community** (the service/registry trust root, founder-quorum,
federates publicly). The Accord's key material lives in CIRISPersist
`federation_keys` (`identity_type = accord_holder`); verify's job is the
hybrid-signature + custody + quorum checks, never the storage.

> **Reading discipline.** `family` (entrenched, §9.1, the Accord) vs `community`
> (`infrastructure`, the service root) are easy to conflate and are *different
> kinds of thing*. See CLAUDE.md "family vs community."

## 4. Architecture — three layers

The Accord is three cooperating mechanisms. Each is a separate signed CEG object
so the layers compose without coupling.

### 4.1 The recognition root — *who can fire* (no-TOFU)

`ciris_verify_core::trust_root`, read by `ciris_verify_core::edition2::genesis`.

The recognition root is the edition-2 genesis bundle (`ceg-genesis-bundle/2`, CC
2.6.1.11) the three holders signed at the 2026-11-21 ceremony: each holder's
`key:record` (its ML-DSA-65-Ed25519 composite key, its YubiKey PIV attestation chain
and `pq_custody`), the serve seat's key record and `identity:occurrence` binding, and
one composite statement by each holder over the bundle.

That genesis is **baked** into the verify binary (`trust_root::BAKED_GENESIS`, eight
statements, pinned by SHA-256), beside the anchor it is read under: the RFC 9679
thumbprints of the three holders' composite keys (`trust_root::BAKED_HOLDER_THUMBPRINTS`).
Each key's Ed25519 half is that holder's hardware key (A1, B1, C1), the keys every
release since 6.11.0 baked; the ML-DSA-65 halves were made at the 2026-11-21 ceremony.
The baked genesis is read on the device with no network (no-TOFU: a host can serve
the same statements, never a substitute; a second genesis by the same holders is a
fork and selects no root). A first bundle counts only where every holder it seats
signed it; a later bundle counts at a strict majority of the holders the bundle in
force seats (`edition2::strict_majority`), never a constant, and at least two voices
where two or more holders are seated (`edition2::meets_root_count`).

The 2026-06 ceremony's earlier-form genesis (a bound-pair JSON object read by
`accord_genesis`, with `threshold` and `jcs`) was removed in 24.0.0.

### 4.2 The custody attestation — *the holders hold genuine hardware*

`ciris_verify_core::accord_custody_attestation`.

A holder cannot merely *claim* its key is on a FIPS YubiKey — a patched verify
could forge that. So each holder ships a separate signed object
(`accord_holder_custody_attestation`) carrying the YubiKey **PIV slot-9c
attestation certificate**, signed inside the token by its factory slot-f9 key,
chaining `9c → f9 → …intermediates… → ` the **pinned Yubico attestation root**.

The 2026 ceremony shipped that chain inside a holder-signed bundle; the bundle's
producers and verifier (`verify_accord_custody_attestation`) were removed in 23.3.3.
The chain itself is checked by `verify_yubikey_piv_attestation`, which the edition-2
genesis reader's custody gate runs over a holder's `key:record` chain. It proves:
(1) the 9c cert chains to the pinned root (variable-length path — current Yubico
chains are 4 certificates: 9c → f9 → `Yubico PIV Attestation B 1` → `Yubico
Attestation Root 1`); (3) the **attested key equals the holder's federation Ed25519
key**; (4) the Yubico extensions show **FIPS-certified + touch=always** →
`hardware_class: YubiKey_5_FIPS`. Fail-closed. Validated end-to-end against a
physical **YubiKey 5 FIPS fw 5.7.4**.

(`custody_attestation_to_platform_attestation`, the bridge from the bundle to
`PlatformAttestation::ExternalSecureElement`, went with the bundle in 23.3.3.)

### 4.3 The invocation — *exercising the switch*

`ciris_verify_core::edition2::accord_halt` (CC 4.2.1).

One holder signs an invocation row of a **closed-vocabulary** kind and ships it
(`verify_invocation_row` reads it against the roster of the bundle in force; a
lifecycle row is counted by `verify_lifecycle_row`). The earlier text-preimage form
(`humanity_accord`, `co_sign_invocation` / `verify_invocation`,
`InvocationKind::required_signatures`) was removed in 23.3.3; the table below is
the CC 4.2.1.1 rule, which the edition-2 reader applies:

| Kind | Signatures |
|------|-----------|
| `constitutional`, `drill`, `notify` | **one** holder |
| `lifecycle:confirmed`, `lifecycle:active` | a **strict majority of the standing roster**, one statement per holder |

A one-holder halt is an **agent pause** that **lapses `halt_fuse_secs` (24 h)
after each node receives it** unless a majority `lifecycle:confirmed` names it;
a majority `lifecycle:active` ends any halt. The node-side rules are
`accord_halt_latch::HaltLatch::apply_forward` (CC's halt models are
`formal/accord_halt/AccordHaltRow.tla` and `AccordHaltReach.tla` in
CIRISConstitution). The vocabulary is deliberately closed:

| Kind | Family | Meaning |
|------------------|------|---------|
| `constitutional` | `accord:invoke:constitutional:{halt_id}` | the halt — `EmergencyShutdown CONSTITUTIONAL` |
| `notify` | `accord:invoke:notify:{notify_id}` | a non-halting holder notification |
| `drill` | `accord:invoke:drill:{drill_id}` | a rehearsal, non-binding |
| `lifecycle:confirmed` | `accord:lifecycle:{kind}`, kind `confirmed` | the majority confirmation that keeps a one-holder halt past its fuse |
| `lifecycle:active` | `accord:lifecycle:{kind}`, kind `active` | the *only* sanctioned resumption after a constitutional halt |

`accord:invoke` is normatively closed to `{constitutional, notify, drill}`
(CC §4.2.1.1); the lifecycle kinds are **wire- and scope-isolated** by family:
every statement is a composite signature over its own row, and the row's family
(`accord:invoke:…` or `accord:lifecycle:{kind}`) is part of what is signed, so no signature ever crosses the
invoke↔lifecycle boundary even with identical id/nonce/payload. A lifecycle row
names the halt's row in `refs.target`.

### 4.4 Portable high-secure custody (optional)

`ciris_keyring::usb_wrapped_mldsa65`. The ML-DSA-65 seed can be
AES-256-GCM-wrapped onto a USB key under a key derived from the YubiKey's
deterministic Ed25519 signature over a domain-separated challenge — so **both** the
USB (ciphertext) **and** the YubiKey + PIN + touch are required to unwrap. The
YubiKey stays signing-only (no decrypt/KEX added). Portable, not machine-bound.

## 5. Cryptography — stated precisely (robust against prior art)

The Accord's defensibility depends on using **exact** terms. Two layers, with
*different* post-quantum properties:

- **Authority layer (the genesis and invocations): fully post-quantum.**
  Every holder statement is an ML-DSA-65-Ed25519 composite (CC 2.6.1.7), and the
  reader checks **both halves** of each, never one alone. So *who can fire* and
  *the act of firing* survive a CRQC.
- **Custody proof (the hardware-rootedness): classical-strength.** The YubiKey 9c
  attestation chains an **Ed25519** key to genuine FIPS hardware. **No shipping
  YubiKey performs ML-DSA**, so the PQC half is software-resident (sealed at rest,
  optionally USB-wrapped per §4.4) and is bound to the holder by directory record
  + the holder's own hybrid signature — **not** by an independent hardware
  attestation.

This is the correct hybrid threat model, not a gap: PQC covers the long-lived
authority against harvest-now-decrypt-later; the live-custody proof is a
present-tense hardware fact where Ed25519 is sufficient. **Do not** describe the
PQC half as hardware-attested — it isn't on the token.

**It is M-of-N authorization, not threshold cryptography.** Three *distinct*
hardware-held keys each produce a *distinct* hybrid signature; the policy is a
quorum over distinct signatures. It is **not** a Shamir-split single key jointly
computing one ML-DSA signature. Call it **"M-of-N quorum custody,"** never
"threshold ML-DSA" (that term belongs to the threshold-PQC research line).

**The quorum rule.** One rule everywhere a quorum is declared: valid iff
`2·M > N` (strict majority), `1 ≤ M ≤ N`, **no `1/2` escape hatch** and no `M==1`
single-point-of-compromise in the family's declared quorum (invocation thresholds are
per kind, §4.3). Genesis is `2/3`; the family is growable (the threshold is
`strict_majority` of the member count) and
rosters change through a later genesis bundle that names its predecessor in
`prev`, counted at a strict majority of the live holders the **prior** bundle
seats, and at least two voices where it seats two or more
(`edition2::meets_root_count`).

## 6. Honest boundaries

Stated plainly so no consumer or reader over-claims:

1. **Custody is Ed25519-strength.** §5 — the hardware proof covers the classical
   key; the PQC half rides by directory + signature.
2. **Enforcement is downstream.** Verify ships the *authority + custody + signed-
   invocation verification* and the latch rules. The agent actually **pausing**
   on a verified one-holder `constitutional` invocation is the CIRISServer /
   agent enforcement layer (`PROHIBITED_CAPABILITIES`; open gaps tracked as
   CIRISServer#737 and CIRISAgent#1231). This FSD does not claim end-to-end actuation.
3. **Recovery under decimation.** Firing never needs a quorum (one holder
   halts). A roster change counts at a strict majority of the standing roster; a
   recovery counts under the holder's committed recovery key alone (FSD-004; on
   edition 2, later genesis bundles read by `edition2::genesis`); the authoritative server-side recompute is
   CIRISServer's.
4. **The hardware-class taxonomy and Yubico encodings are pinned to observed
   reality** (validated on fw 5.7.4) but a vendor PKI change is a deliberate
   re-pin, not an automatic follow.
5. **Legitimate-channel hardware is load-bearing.** A counterfeit token could ship
   a forgeable attestation; the custody guarantee assumes genuine-Yubico-via-
   legitimate-channels acquisition.

## 7. Verifiable claims — the receipts

Each public claim maps to a checkable artifact, so "prove it" gets specifics:

| Claim | Where it's proven |
|-------|-------------------|
| The genesis verifies under the baked anchor, every holder counted, both composite halves checked | `trust_root::tests::the_baked_genesis_reads_valid_under_the_baked_anchor` (three holders, three counted), `a_changed_statement_leaves_no_root` |
| Each holder key's Ed25519 half is the holder's hardware key | `trust_root::tests::each_holder_key_ends_in_its_hardware_key` |
| Verification is **offline / peer-free** | `trust_root::BAKED_GENESIS` is `include_bytes!`-baked and pinned by SHA-256; `validation::tests::the_baked_genesis_is_the_root_with_no_host` |
| Custody chains to genuine FIPS hardware | `verify_yubikey_piv_attestation` (9c→f9→pinned Yubico root) + the `examples/validate_yubikey_attestation` real-key run |
| The roster is **named humans on real tokens** | `accord_ceremony_artifacts/`: 6 holder records + 6 custody attestations, their YubiKey chains machine-checked by `tests/accord_ceremony_custody.rs`; the directory's `humanity_accord_genesis.json` is the 2026-06 earlier-form genesis, kept as the record of that ceremony and read by nothing (the live genesis is `trust_root::BAKED_GENESIS`, §4.1) |
| One holder can pause; no single holder can keep agents paused, confirm, or resume | `edition2::accord_halt` (one statement fires; `verify_lifecycle_row` counts `⌊n/2⌋+1`) + `accord_halt_latch::HaltLatch` (the fuse); `tests/accord_halt_vectors_v2.rs`, `accord_halt_latch::tests::*` |
| A forged halt does not fire | the halt reader takes keys only from the roster of the bundle in force, never from the statement; `tests/accord_halt_vectors_v2.rs` refusal cases |

## 8. Prior art — concede the territory, claim the delta

The **primitives are all established** and a sharp reviewer will name them:

- **M-of-N quorum over hardware tokens / witnessed key ceremonies:** the DNSSEC
  root KSK ceremony (distributed humans, physical keys, witnessed quorum, since
  2010), HSM crypto-officer quorums.
- **Hardware key attestation chaining to a pinned vendor root:** YubiKey PIV,
  Android KeyMint, Apple App Attest, FIDO2.
- **Threshold custody of a root of authority:** Shamir / CA-root ceremonies,
  crypto-asset cold storage.
- **Post-quantum threshold/multi-party signatures:** JPMorgan, PQShield, the NIST
  Multi-Party Threshold Cryptography track (this is *threshold* crypto — a
  different thing from the Accord's M-of-N multisig).

The **delta** — referent and composition, not primitive — is: every prior-art
quorum gates *a signing key or a transaction*; the Accord's quorum gates **the
cold-start recognition root that names which humans can halt an autonomous agent,
verifiable by the agent's own embedded verifier with no operator and no server.**
That application held up under adversarial search; a defensible public claim is
therefore **"the first open-source AI agent to ship"** this composition —
application-first, scoped to a verifiable public artifact — and **never** an
unscoped "first PQC/threshold/kill-switch" superlative (each of which prior art
defeats).

## 9. Status

| Capability | Module | Status |
|------------|--------|--------|
| HUMANITY_ACCORD genesis (edition 2) | ceremony tooling outside Verify | minted 2026-11-21; the earlier-form `accord_genesis` removed in 24.0.0 |
| Invocation and lifecycle rows (CC 4.2.1, closed vocab) | `edition2::accord_halt` | shipped (the earlier `humanity_accord` removed in 23.3.3) |
| Halt latch (one-holder pause, fuse, confirm, resume) | `accord_halt_latch` | shipped |
| Portable USB-wrapped ML-DSA custody | `usb_wrapped_mldsa65` | shipped |
| Custody chain (YubiKey PIV → pinned root) | `accord_custody_attestation::verify_yubikey_piv_attestation` | shipped, validated on fw 5.7.4 |
| Custody bundle + `attestation_evidence` bridge | — | removed in 23.3.3 |
| Growable M-of-N roster (strict majority) | `edition2::genesis` | shipped |
| Baked no-TOFU genesis (recognition root) | `trust_root` | shipped (24.0.0) |
| Roster changes & recovery under decimation | `edition2::genesis` (the earlier `accord_live_quorum` removed in 23.3.3) | shipped (FSD-004) |
| Agent-pauses-on-halt enforcement | CIRISServer / CIRISAgent | downstream |
| Client ceremony / invocation UI | CIRISAgent/client (KMP) | downstream |

## 10. Relationship to other documents

- **FSD-001** — the CIRISVerify protocol this rides on.
- **FSD-003** — federation identity codes.
- **FSD-004** — live-quorum roster operation & recovery under decimation; the
  extension of §6.3 here.
- **CLAUDE.md** — current implementation status, module map, family-vs-community
  reading discipline.
- **docs/ACCORD_KEY_GENESIS_RUNBOOK.md** — the operator procedure for the genesis
  ceremony and per-key provisioning.
- **MISSION.md §1.7** — the kill-switch pillar in the mission framing.
