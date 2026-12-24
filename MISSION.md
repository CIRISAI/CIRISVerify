# MISSION — CIRISVerify

> Mission Driven Development (MDD): the FSD names *what* we build; this
> document names *why*, against the CIRIS Accord's objective ethical
> framework. Every component, every test, every PR cites against this
> file. Methodology: `~/CIRISAgent/FSD/MISSION_DRIVEN_DEVELOPMENT.md`
> and the overview at [ciris.ai/mdd](https://ciris.ai/mdd).

**Version**: 1.7 (2026-12-23, the quality pass for the 27.2 line: the claims are brought in line with the code, the principles unchanged. §1.4 names the `level` field the attestation result carries; §1.5 names both sources of the self-check and that the registry's are unsigned; §1.5.1 drops two examples whose code is gone; §1.6 states what each failure returns; §1.7 and §7 state that recovery under decimation is on `main`; §3 names the composite as the signature of the forward model and the `ciris-binary-manifest/1` blob as the build wire contract; §4 names the dimension strings as the code has them, the trust root as the baked genesis with no source count, the composite-signed tree heads and the one suite in place of a removed agility gate; §7 marks the CEG 0.2 surfaces that are removed). Earlier: 1.6 (2026-12-22, the removal pass for 27.0.0: §1.4 names the readings Verify gives today in place of the removed `AttestBundle` and `AttestationEntry` shapes, its rule unchanged; §1.5 anchors self-verification to `running_build::check_running_build`, since the start-up check against a baked build key is removed with that key; the anti-rollback entry names what enforces it, the baked genesis and the revocation bound of `edition2::keys`, in place of a revision guard that had no caller since 21.0.0; `bootstrap_stewards.json` and `BuildManifest::to_attestation_entries` leave the inventory. No mission claim changes). Earlier: 1.5 (2026-12-14, the earlier-form cut for 24.0.0: `FederationEnvelope`, `TransportEpochGuard` and `EnvelopeVerifyPolicy` are removed, so the transport-identity binding is read from the signed `identity:occurrence` row and Verify keeps no transport-epoch guard or enforcement policy; the `FederationKeyset` rotation primitive, `ceg_error` and the `holds_bytes` verifier are removed; `QuorumPolicy`, `verify_quorum_policy` and `verify_founder_quorum` are removed, so the threshold verifier has one evaluator; the v4 GenesisBundle trust root is replaced by the baked edition-2 genesis (`trust_root`), and `accord_genesis`, `threshold` and `jcs` are removed). Earlier: 1.4 (2026-11-20, v23.3.3: the earlier-form accord surfaces are removed — `humanity_accord`, `accord_live_quorum`, the `accord_genesis` roster-change and co-sign producers, the pair-signed custody bundle, the fixed `quorum:2/3` constants and the WebAuthn presence verifier; the accord is read on edition 2 by `edition2::genesis`, `edition2::accord_halt` and `HaltLatch::apply_forward`, and custody by `verify_yubikey_piv_attestation`). Earlier: 1.3 (2026-11-15, v23.0.0: the accord roster change in CIRISPersist's shape, CC 3.2 T6)
**Status**: Active — tracking `main` on the 27.2 line. The HUMANITY_ACCORD
kill-switch is a first-class mission pillar (§1.7) — the most direct realization
of the Accord's halt mandate.
**Date**: 2026-12-23

This is the reverse-engineered MDD charter for CIRISVerify: it maps the
four pillars — Mission (WHY) / Protocols (WHO) / Schemas (WHAT) / Logic
(HOW) — onto the code as it stands. Every claim is anchored to a file
path or constant; a reviewer should be able to grep from any sentence to
its implementation in under a minute. When the code drifts from the
doc, **the doc is wrong** — update it.

---

## 1. MISSION (WHY)

### 1.1 The Meta-Goal

The cornerstone, verbatim from the CIRIS Accord §VII:

> **Meta-Goal M-1** — Promote sustainable adaptive coherence: the living
> conditions under which diverse sentient beings may pursue their own
> flourishing in justice and wonder.

Every architectural decision in this repo is checked against M-1. The
Accord renders M-1 into six operationally-testable principles —
Beneficence, Non-maleficence, Integrity, Fidelity & Transparency,
Respect for Autonomy, Justice. CIRISVerify most directly serves
**Integrity** ("apply a transparent, auditable reasoning process") and
**Fidelity & Transparency** ("be honest — truthful, comprehensible
information"): a transparency log and a hardware-rooted attestation
ladder are those two principles rendered as cryptography.

### 1.2 The cosmological floor — why authenticity is load-bearing

The vision beneath M-1 ([ciris.ai/vision](https://ciris.ai/vision),
formalized in `coherence-ratchet`) is **the corridor**: at every scale
where coordination matters, healthy systems sit in a band between
over-rigidity (forced uniformity) and fragmentation (no coherent
cooperation). The corridor is governed by one identity —
`k_eff(k, ρ) = k / (1 + ρ(k−1))` — effective independent dimensions
collapse as correlation `ρ` rises. At the rung where entities set their
own goals (A3+), the corridor *is* **consent**: "lasting agreement among
people who stay genuinely different."

CIRISVerify's mission falls directly out of that:

- The federation's Sybil-resistance (Proof of Benefit, `CIRISAgent/FSD/PROOF_OF_BENEFIT_FEDERATION.md`
  §2.4) is an **N_eff measurement** — effective independent dimensions
  in the signed-trace corpus. **N_eff is k_eff.** A Sybil cluster is a
  *correlation attack*: many agents that are secretly one, collapsing
  k_eff, pushing the federation out of the corridor toward rigidity.
- That measurement is only **well-defined if the things being counted
  are real, distinct entities.** If you cannot tell whether two
  `key_id`s are two genuinely-independent agents or one adversary
  wearing two masks, you cannot measure `ρ`, and you cannot know
  whether the federation is in the corridor.
- **CIRISVerify is what makes the count well-defined.** It establishes
  that a `key_id` is a real, hardware-rooted, singular identity running
  un-tampered software — that an entity is *genuinely a distinct
  entity*. That is the precondition for "people who stay genuinely
  different" to be a measurable fact rather than an assumption.

Consent is "lasting agreement among **genuinely different** people."
Authentication establishes the *genuinely-different* half — you are
real, you are you, you are not a mask. The *agreement* half stays
consensual: trust is granted, never conferred, default-deny (§1.4).
**Authentication enables consent; it never substitutes for it.** A
verifier that auto-trusted whatever it authenticated would be
manufacturing rigidity — forced uniformity of trust — which collapses
the corridor. This is the cosmological reason CIRISVerify must never
confer trust.

Identity here is not the Cartesian walled-off self the vision rejects.
A durable identity is the *relational anchor* — the handle by which the
federation holds an entity in relationship across encounters (the
longitudinal S-factor scoring in PoB §2.4). A churning, ephemeral
identity breaks relationship; that is exactly why ephemeral-identity
storage is a threat (`docs/THREAT_MODEL.md` AV-7). "A person is a
person through other persons" requires that there *be* a stable person
to be known. CIRISVerify roots that stability.

### 1.3 What CIRISVerify is

C-I-R-I-S = **C**ore Identity, **I**ntegrity, **R**esilience,
**I**ncompleteness, **S**ignalling Gratitude (PoB FSD §9). **CIRISVerify
is the first two letters** — Core Identity and Integrity. That is the
literal scope statement, not decoration.

In the federation's division of labor: the agent reasons; CIRISPersist
carries the evidence; CIRISLens scores it — **CIRISVerify is what makes
any of it *evidence* in the first place.** A trace signed by a key you
cannot tie to un-tampered software on real hardware proves nothing.
Without this repo, no claim from any other federation peer is
falsifiable. CIRISVerify is the root every federation evidence chain
reduces to **today**.

A deeper layer is planned beneath it — **CIRISOssicle**, the
hardware-root-of-trust transduction floor (an *ossicle* is the smallest
bone, the middle-ear transducer): the silicon-level primitive that
CIRISVerify currently approximates through `ciris-keyring`'s
`HardwareSigner` abstraction. It is gated on CIRISAgent 3.5/4.0 and is
not on any `main`; until it lands, CIRISVerify *is* the floor and this
charter describes it as such. When CIRISOssicle ships, CIRISVerify
becomes the root of the *federation evidence chain* sitting on
CIRISOssicle as the root of *physical trust* — and this section is
updated, not before (the doc tracks `main`, never vaporware).

### 1.4 Apophatic bound — what CIRISVerify will not be

CIRIS is partly defined by structural refusal. CIRISVerify's refusal is
singular and load-bearing: **authenticity ≠ trust ≠ ethics. Three axes,
never collapsed.**

- **Authentication** — "this entity is who it claims, on un-tampered
  software." CIRISVerify's job.
- **Trust** — "I rely on this entity, to this degree." The operator's
  job: graduated, explicit, **default-deny**. A never-before-seen
  `key_id` that authenticates perfectly lands at trust-degree =
  untrusted, zero history.
- **Ethics** — "this entity behaves well." The covenant / conscience's
  job (CIRISAgent).

CIRISVerify will **not** be a trust oracle, will **not** gate on
behavior, will **not** confer authorization. It is *necessary, not
sufficient* (`README.md`, `docs/THREAT_MODEL.md` §1). The invariant,
federation-wide:

> Every federation primitive authenticates *origin*; none confers
> *trust*. Verifying an envelope / STH / audit leaf / build manifest /
> key record / transport binding proves "this came from key K," nothing
> more. Learning a routing or identity fact never moves an entity along
> the trust axis. (See CIRISVerify#27 / #28; inherited from the
> CIRISNodeCore trust model.)

**In the response shape.** Verify's readings say what was measured and
under what name: `edition2::file_tree::FileTreeReading` and
`running_build::RunningBuildReading` carry counts and an
`equal` / `not_equal` / `not_checked` comparison, and the dimensions of the
attestation families (`attestation:self_verify`, `attestation:agent_integrity`
and the rest, `federation_provenance::dim`) carry no rung. **No L1/L2/L3/L4/L5
anything in verify's response.** Tier / level / ladder mapping is the
consumer's policy. A new response shape that emits a verdict, a tier, or a
level from verify-side state fails review on mission grounds.

One existing field does not meet this rule: the full attestation result
(`unified.rs::FullAttestationResult`, returned by `run_attestation` through
the FFI and Python) carries `level` (0 to 5) and `level_pending`, computed
from its readings as the cascade in `CLAUDE.md` §Attestation Levels. The
readings themselves are carried beside it. The field is open against this
rule.

### 1.5 Recursive golden rule — the watchman submits to its own check

The verifier must itself be verifiable. CIRISVerify's
**`attestation:self_verify` measurement** ("who watches the
watchmen", `CLAUDE.md` §Attestation Levels) is the recursive
golden rule in this domain: the running CIRISVerify binary attests
*itself* against its own build manifest before it attests anything else:
the host's `ciris-binary-manifest/1` blob where the host gives one, with
the standing of its row from the host's store
(`src/ciris-verify-core/src/running_build.rs::check_running_build`), else
the registry's binary and function manifests, which are unsigned
(`src/ciris-verify-core/src/security/function_integrity.rs::verify_functions`;
`docs/THREAT_MODEL.md` AV-5, `docs/BINARY_SELF_VERIFICATION.md`).
**If `self_verify` fails, every other measurement is UNRELIABLE** —
a compromised watchman could lie about everything else, so it is not
permitted to speak until it has proven itself by the same rule it
applies to others.

### 1.5.1 Fractal-self framing — reading discipline for verify reviewers

Inherited from CEG 0.2 README "How to read this spec without
Cartesian default" (v4.0.0+ adopted as a verify-side reading
discipline). **Self at every scale is the already-relationally-
constituted entity speaking.** A reviewer (LLM or human) trained on
PGP / X.509 / DID atomic-principal frames will see verify-side
constructs like self-signed key records, the genesis-case
`WitnessConsistencyProof` (no prior view to chain from), or a
`WitnessSignature` reporting its own prior tree size — and want to
add **cross-attestation admission gates** as a
condition for verify accepting the self-attestation. That instinct
is the misread.

The cross-attestations that constitute the entity are **upstream of
the moment it speaks**, not downstream gates on it. A
`federation_keys` row is already constituted by the cross-
attestations of stewards, prior peers, and provisioning ceremony
before verify ever sees its first signature. The first signature is
the relational composition speaking at this scale; the substrate
has nothing more atomic to admit. The Recursive Golden Rule (§1.5)
is the structural expression of this: no scale gets to exempt
itself from the relational constitution that defines it, and no
scale gets to demand pre-relational atomicity from another scale
either. Verify L1 self-verification (§1.5) is the watchman itself
submitting to its own check — the federation does not gate the
watchman's first speech on a witness's pre-relational endorsement.

**Concretely for verify-side reviews:**

- A proposal to reject the genesis-case `WitnessConsistencyProof`
  (empty path, `prior_tree_size == 0`) on grounds that "the witness
  hasn't proven anything yet" is the misread. The witness's prior
  empty view is trivially consistent with anything; the
  cross-composition that admitted the witness to the directory IS
  the cross-attestation.
- A proposal to require external attestation before verify accepts
  a `WitnessSignature`'s `consistency_proof` field self-reporting
  the witness's prior tree size is the misread. The directory
  membership IS the cross-attestation; the field is the witness
  speaking from within that already-constituted membership.

**If a reviewer's recommendation amounts to "add a cross-attestation
gate before admitting this self-attestation," pause and re-read.**
Cross-attestation already happened upstream; the self-attestation
is its downstream voice. The §1.4 invariant
(authentication ≠ trust) is what handles the residual: verify
*authenticates* origin but never *confers* trust — the consumer
applies trust policy on top of the authenticated relational locus.

### 1.6 Fail-secure is a mission stance

Under uncertainty, CIRISVerify degrades to *more* restrictive, never
less (`CLAUDE.md` §Key Design Principles):

- Integrity check failed (debugger or hooks detected) → community tier
  (`engine.rs`; the engine does not return `ErrorBinaryTampered`)
- Trust-root fork (two Valid first bundles under the anchor) →
  `ErrorSourcesDisagree`: no trust root, a critical disclosure (the
  Python client reports it as `LOCKDOWN_ATTACK_DETECTED`, 501)
- Verification failed (no trust root selected) → `ErrorVerificationFailed`,
  community mode
- Software-only attestation → capped at the `UNLICENSED_COMMUNITY` tier

Verify returns the status; what an agent stops doing is the consumer's
policy.

Denying capability when authenticity is in doubt is a mission choice:
an unprovable claim must never be allowed to act as a proven one. Note
this is fail-secure, not fail-*closed* — a community agent that cannot
prove hardware backing is tier-capped, not rejected. That is Justice
(the burden of unprovable hardware falls as a capability ceiling, not
as exclusion) and it keeps the corridor's anti-rigidity side open.

### 1.7 The accord kill-switch — the Accord's halt mandate, as cryptography

The CIRIS Accord names a cryptographically-signed halt as a **non-negotiable
safety surface**: *"a cryptographically signed remote Accord Invocation triggering
full prohibition lockdown"* (Accord Addendum 1 §1.5) and the creator duty to
*"incorporate reliable and tested kill-switch mechanisms … accessible under defined
emergency conditions"* (Book VI §4.C). CIRISVerify is where that mandate becomes
**verifiable cryptography rather than a promise.**

The authority is rooted in **accountable humans, not the substrate** — the
entrenched HUMANITY_ACCORD family (CC 4.2.1 / CEG §9.1: `quorum:2/3`, three
hardware-custodied human holders, scope-isolated to *halt authority alone* —
accord keys cannot sign grants, licenses, or amendments). Verify owns the
verification half, in three layers, each anchored:

- **Custody** — `src/ciris-verify-core/src/accord_custody_attestation.rs`
  (`verify_yubikey_piv_attestation`, run by the edition-2 genesis reader's
  custody gate):
  hardware-unforgeable proof a holder's signing key lives on a genuine FIPS
  YubiKey, the 9c→f9→pinned-Yubico-root chain (#91, **validated on real
  hardware**). Pure §1.4 discipline — it *authenticates custody*, never confers
  trust or admits a verdict.
- **Roster** — `src/ciris-verify-core/src/trust_root.rs`: the **no-TOFU
  recognition root** is the edition-2 genesis the holders signed, baked into
  the binary and read under their composite-key thumbprints (#107; the
  earlier-form `accord_genesis` reader was removed in 24.0.0). A roster
  change or a holder recovery is a later genesis bundle read by
  `src/ciris-verify-core/src/edition2/genesis.rs`, counted at a strict
  majority of the standing roster.
- **Invocation** — `src/ciris-verify-core/src/edition2/accord_halt.rs`
  (`verify_invocation_row`, `verify_lifecycle_row`): the closed
  `constitutional | notify | drill` vocabulary (CC §4.2.1.1) as each row's
  family, **plus** the counted `accord:lifecycle:{confirmed,active}` rows — the
  kind is the row's family, so no signature crosses scopes; the latch is
  `accord_halt_latch::HaltLatch::apply_forward`. (The earlier text-preimage form,
  `humanity_accord.rs`, was removed in 23.3.3.)

The kill-switch is the **sharpest expression of §1.6 fail-secure**: under
catastrophic loss the design **leans toward firing** (`FSD-004` — the only
*terminal* error is a *missed* fire; a false fire is governance-recoverable). This
is the Accord's Order-Maximisation Veto (Book II §II Step 2) applied to the
off-switch: optimization — keeping an agent running — **may never override the
human ability to halt it.**

**Apophatic note (§1.4, sharpened): a kill-switch is a coercion surface as much as
a safety one.** Verify's job is to keep it *authentic* (real, accountable humans on
real hardware) and *fail-secure* — **never** to make it wieldable as a weapon. The
seize-and-suppress residual and the coercion/duress open problem are **named, not
assumed away** (`FSD-004` §8 / Q3). Recovery under decimation is on `main` only in
the form CC 4.2.6 ratified: a holder recovers its own seat under its pre-committed
recovery key, and a roster change counts at a strict majority of the standing roster
(`edition2::genesis`, `edition2::recovery::recovery_commitment`). There is no quorum
bypass and no steward backstop — an un-grounded halt authority would itself violate
the mission. The discipline of refusing to ship power before it is constitutionally
falsifiable *is* the mission working.

---

## 2. PROTOCOLS (WHO)

The contract surface. Implementations may change; these change only
with deliberate cross-repo coordination.

- **`protocol/ciris_verify.proto`** — the public gRPC/protobuf API
  contract. Anyone can implement a client.
- **C ABI / FFI** — `src/ciris-verify-ffi/src/lib.rs` exposes the
  verification surface over a stable C ABI, with JNI (Android) and
  Swift (iOS) shells. `panic = "unwind"` (`Cargo.toml`) is mandatory so
  the `ffi_guard!` / `catch_unwind` sites turn a panic into a typed
  error for long-lived embedders instead of aborting the host process.
- **`HardwareSigner` / `PqcSigner` traits** (`src/ciris-keyring/`) — the
  hardware-key contract; one impl per platform (TPM 2.0, Android
  Keystore, iOS Secure Enclave, software fallback). `storage_descriptor()`
  has no default impl — every signer is forced to declare where its
  seed lives (AV-7 mitigation).
- **`TransparencyLeaf` / `TransparencyStore` traits**
  (`src/ciris-verify-core/src/transparency.rs`) — the leaf and storage
  abstractions that let CIRISPersist plug PG/SQLite backends under the
  same RFC 6962 algorithm CIRISVerify ships in-memory.
- **`ciris-crypto` is THE federation crypto authority.** Consumers
  never reach into RustCrypto / `ring` directly; they go through
  `ciris-crypto` (`docs/THREAT_MODEL.md` AV-40). One audit surface, one
  advisory feed, one place a primitive can be reviewed or replaced —
  e.g. the v2.8.0 AES-GCM backend swap (#26) touched exactly one module.
  - **One acknowledged boundary (#91):** the YubiKey PIV custody chain
    (`accord_custody_attestation.rs`) verifies an external **vendor PKI** —
    Yubico's X.509 attestation certs, SHA256-RSA — through `x509-parser`
    (which uses `ring`), *not* `ciris-crypto`. This is **consuming Yubico's
    attestation, not implementing a federation primitive** (ciris-crypto has
    no X.509 path-validation surface, by design), so it is out of the AV-40
    authority's scope rather than a violation of it. It is named here so the
    boundary is a conscious decision, not a silent drift; if a federation
    X.509 need ever arises, it routes through the authority.

## 3. SCHEMAS (WHAT)

**Canonical bytes are the mission-load-bearing schemas.** A signature
proves nothing if two honest implementations disagree on what bytes
were signed; ambiguity in canonicalization is how a forgery or a buggy
peer claims something an entity never said.

- **Composite signature** — `src/ciris-crypto/src/composite.rs`: every
  forward-model signature (edition-2 rows and objects, transparency tree
  heads and witness cosignatures, substrate objects) is the CC 2.6.1.7
  ML-DSA-65-Ed25519 composite, one signature over both halves, never
  checked on one half. The earlier bound pair (`HybridSigner` in
  `hybrid.rs`: the ML-DSA-65 signature covers `data || classical_sig`)
  is still read for the registry's JSON build manifest
  (`security/build_manifest.rs`).
- **`SignedTreeHead::signing_bytes`**, **`TransparencyEntry::canonical_bytes`**
  (`transparency.rs`) — RFC 6962 leaf/node domain prefixes (`0x00` /
  `0x01`); enum fields hash as explicit `u8` wire tags, never `Debug`
  strings (a variant rename must not silently rewrite a leaf hash).
- **`ciris-binary-manifest/1`** (`edition2::build_manifest`, `encode` /
  `decode`) — the per-target build wire contract.
- **Accord invocation + lifecycle rows** (`edition2/accord_halt.rs`) — on
  edition 2 the kind is the row's family (COSE header -70002) and the row id
  reads it, so a `notify`/`drill` statement can never verify as a
  `constitutional` halt or a lifecycle row. The earlier text preimages
  (`humanity_accord.rs`, `INVOCATION_DOMAIN_PREFIX` / `LIFECYCLE_DOMAIN_PREFIX`)
  were removed in 23.3.3.

**The mandate:** a canonical-bytes change is a coordinated, versioned
wire break — `schema_version` tag, flag-day, never a casual edit. The
discipline is enforced by known-answer tests (NIST GCM vectors in
`aes_gcm.rs`; the transparency KATs).

## 4. LOGIC (HOW)

- **The attestation readings** — orchestrated by
  `UnifiedAttestationEngine` (`src/ciris-verify-core/src/unified.rs`):
  `run_attestation` returns `FullAttestationResult` with the readings
  `self_verification`, `key_attestation`, `device_attestation`, `sources`,
  `module_integrity` and `audit_trail`, and the `level` / `level_pending`
  fields that §1.4 names as open. The dimension names of the five families
  are `attestation:self_verify`, `attestation:hardware_rooted`,
  `attestation:registry_consensus`, `attestation:license_validity` and
  `attestation:agent_integrity` (`federation_provenance::dim`); Verify
  emits no entries under them. `CLAUDE.md` §Attestation Levels documents
  the L1–L5 cascade the `level` field computes.
- **The dimension registry** (`federation_provenance::dim`): the
  attestation families Verify names, each with its owner, version and consent
  disposition.
- **`verify_tree`** (`src/ciris-verify-core/src/tree_verify.rs`) —
  Algorithm A: walks a source tree byte-for-byte against its registered
  manifest, the runtime integrity check downstream consumers reach
  `agent_integrity` through.
- **Trust root** (`src/ciris-verify-core/src/trust_root.rs`,
  `validation.rs::select_over`) — the root is the edition-2 genesis baked
  into the binary (`BAKED_GENESIS`), read under the holders' composite-key
  thumbprints (`BAKED_HOLDER_THUMBPRINTS`) with no host. Each trust-root
  host's answer is read on its own (`trust_root::read_source`); hosts add
  availability, not trust, and DNS is not a source. A second Valid first
  bundle under the anchor is a fork: `SourcesDisagree`, no root (§1.6).
- **M-of-N count** — the federation's *one* quorum rule is **strict
  majority** (`2M > N`, no `M==1` escape), `edition2::strict_majority`,
  counted over distinct composite statements by the genesis and halt
  readers (`edition2::count`); a first genesis bundle needs every holder.
  Mitigates single-steward compromise. The generic hybrid M-of-N verifier
  (`threshold.rs`, v3.1.0) was removed in 24.0.0 with the v4 trust root.
- **The HUMANITY_ACCORD kill-switch surface** (v6.x, §1.7) — the Accord's halt
  mandate as logic, counted by `edition2::count`:
  - `accord_custody_attestation.rs` — hardware-unforgeable holder custody
    (`verify_yubikey_piv_attestation`, #91, real-hardware-validated);
    fail-closed `CustodyError`.
  - `trust_root.rs` — the no-TOFU recognition root: the edition-2 genesis
    baked into the binary and its anchor (#107).
  - `edition2/accord_halt.rs` + `accord_halt_latch.rs` — the halt, confirm
    and resume rows and the latch; `edition2/genesis.rs` — roster changes and
    holder recovery as later bundles (FSD-004).
- **Anti-rollback** — the trust root cannot be rolled back, since the genesis
  is baked into the binary (`trust_root.rs`), and a key's own revocation bound
  is only ever lowered (`edition2::keys`, CC 2.4.1.1). The
  `rollback_detected:{revision_field}` dimension is the one negative-polarity
  entry in the namespace.
- **Transparency log** (`transparency.rs`) — append-only RFC 6962
  Merkle tree; O(1) root, O(log N) inclusion/consistency proofs;
  composite-signed tree heads. Witness cosigning receiver shipped v2.12.0
  (`SignedTreeHead::cosign`, `TrustedWitness`); registry-side emitter
  endpoint tracked at CIRISRegistry#24.
- **Hybrid Ed25519 + ML-DSA-65** — post-quantum on day one (FIPS 204).
  Both axes covered: SHA-256 Merkle (PQ-resistant) + composite signing.
  The forward model has one suite: an edition-2 `alg` other than the
  composite's `-70100` is `malformed:alg` (`edition2`); how an algorithm
  changes is in `docs/CRYPTO_AGILITY.md`.
- **Hardware-rooted signing** — TPM 2.0 / Android Keystore / iOS Secure
  Enclave via `ciris-keyring`; the seed never leaves secure hardware.
- **Transport-identity binding** (AV-42 §3.9) — the signed
  `transport_destination` of an `identity:occurrence` row, shape-checked
  by the edition-2 reader; `transport_binding::verify_destination_hash`;
  deterministic `derive_transport_identity(storage, key_id, interface)`.
  The envelope form (`FederationEnvelope`, `TransportEpochGuard`,
  `EnvelopeVerifyPolicy`) is removed: Verify keeps no transport-epoch
  guard and no enforcement policy.

## 5. Constant alignment — the review heuristic

Every change demonstrably advances, or at minimum does not regress, the
mission. When CIRISVerify code crosses a reviewer's eyes, they ask:

1. **Provability** — does this keep authenticity *provable*? A claim
   that can't be cryptographically checked is not a CIRISVerify output.
2. **Fail-secure** — under any new failure mode, does this degrade to
   *more* restrictive? (§1.6)
3. **The three axes** — does this keep authentication separate from
   trust separate from ethics? Anything that lets verification confer
   trust fails review on mission grounds (§1.4).
4. **Crypto authority** — is every primitive inside `ciris-crypto`? A
   new direct RustCrypto / `ring` dependency anywhere else is a red
   flag (AV-40).
5. **Canonical-bytes discipline** — does any signed byte layout change?
   If so, is it versioned and coordinated? (§3)
6. **The recursive rule** — does the watchman still submit to its own
   check? (§1.5)

## 6. Anti-patterns that fail MDD review

Rejected on mission grounds, not style:

1. **Crypto implemented outside `ciris-crypto`.** A direct `aes-gcm` /
   `hkdf` / `ring` dependency in any other crate. Use the authority.
2. **Exposing individual integrity-check results.** Verification
   surfaces an *opaque* pass/fail; leaking which sub-check failed hands
   an attacker a targeting oracle (`CLAUDE.md` §Security Invariants).
3. **A non-constant-time comparison of secret-derived bytes.** Use
   `ciris_crypto::constant_time_eq`.
4. **A fail-*open* path.** Any branch where an unprovable claim is
   treated as proven, or an error path that grants rather than caps
   capability.
5. **Verification conferring trust.** A code path where authenticating
   an entity moves it off trust-degree default-untrusted. The axes do
   not touch (§1.4).
6. **A canonical-bytes change without a `schema_version` bump and a
   coordination note.** Silent wire breaks strand every peer.
7. **A test that asserts only "no error returned."** Tests verify
   mission outcomes — the right signature *rejected*, the right tamper
   *detected*, the right tier *capped*. Absence-of-panic is necessary,
   never sufficient.
8. **`.unwrap()` / `.expect()` reachable from FFI or untrusted input.**
   Typed errors; `ffi_guard!` covers the surface.

## 7. Federation context

CIRISVerify does not stand alone. The authoritative federation map is
`CIRISAgent/FSD/PROOF_OF_BENEFIT_FEDERATION.md`. CIRISVerify's place:

- **CIRISAgent** reasons and emits signed traces. **CIRISPersist**
  carries them durably. **CIRISLens** scores them and runs the
  Coherence Ratchet. **CIRISRegistry** is the identity/build/license
  directory. **CIRISVerify is the root (today)** — every other peer's
  claim is verifiable only because this repo establishes the identity
  and integrity it rests on. The planned **CIRISOssicle**
  hardware-root-of-trust floor will sit beneath it (§1.3); gated on
  CIRISAgent 3.5/4.0, not yet on `main`.
- The **transparency log** (`transparency.rs`) is a federation
  substrate, not a CIRISVerify-internal log: CIRISPersist's audit
  chains and CIRISEdge's transport plug into the `TransparencyStore` /
  `TransparencyLeaf` traits.
- The transport-identity binding (AV-42) is read from the signed
  `identity:occurrence` row. The envelope substrate
  (`FederationEnvelope`, #27), the `federation_keys` provenance verifier
  and the enforcement-capable verify path (#28) are removed from Verify;
  refusing a stale occurrence and enforcing the binding on send are the
  admitting store's and the transport's.
- **CEG 0.2 conformance landed v4.0.0** (#38): §5.2 mechanism-only
  wire strings; §0.5/§0.6 canonicalization discipline on
  `SkillImportManifest` + `steward_key` (both removed: `skill_import` in
  23.4.0, the steward key in 21.0.0); §10.0.1 typed error envelope
  (`ceg_error::CegErrorCode` with 13 stable wire codes; removed in
  24.0.0); §10.1.1 full-SHA verification with §0.6 hex enforcement
  before hashing (closes the short-prefix attack on the
  `holds_bytes:sha256:{prefix}` directory dimension; the verifier was
  removed in 24.0.0); §10.2 multi-steward response verifier (removed;
  `cert_validity` remains only as a name in `federation_provenance::dim`);
  §10.3.1 STH witness consistency-proof requirement (wire-break on
  `WitnessSignature`, the major-version-justifying change —
  "quorum on log consistency, not on a string"; `WitnessSignature`
  still carries `consistency_proof`). The attestation bundle those
  surfaces fed (`AttestBundle`) was removed in 27.0.0; Verify's readings
  in its place are `running_build::RunningBuildReading` and
  `edition2::file_tree::FileTreeReading`.
- **The CEG 0.2 redesign workshop** is the forward channel for any
  canonical-bytes tightening (TupleHash128 / domain-separation
  labels per §5.2.1 scaffold note; strict JCS on §10.2 body
  canonicalization). Verify joins per the §11.2 amendment process.
- **The HUMANITY_ACCORD kill-switch is a cross-repo guarantee** (§1.7). Verify
  owns the verification half (custody, roster, invocation, the pinned genesis
  root); the rest is coordinated: CIRISServer adopts the admission gate
  (CIRISServer#64) + roster=`family.members` rule (#61, shipped server-side) +
  the genesis bake; CIRISPersist seeds `federation_keys`/`federation_families`
  from the baked genesis (#249). The rules Verify reads are ratified in the
  CIRIS Constitution (CC 4.2.1, CC 4.2.6). The **safe-mesh floor** discipline holds: no
  canonical-mesh bootstrap until the kill-switch is enforceable under genuine
  distributed-human custody.

## 8. License-locked mission preservation

CIRISVerify is **AGPL-3.0-or-later**. The binary is fully open source;
hardware key material never is (`README.md` §License). This is a
mission decision, not a licensing one: "who watches the watchmen" (§1.5)
only means something if the watchman is **auditable by anyone**. The
Accord acknowledges no detector is complete; the only counterweight is
legibility under audit. A closed-source verifier is an unfalsifiable
verifier — it would itself violate the mission. AGPL makes the audit
story *structurally enforceable*, not socially expected.

## 9. How to maintain this document

A working document, not a release artifact. Update it whenever:

- The attestation-level ladder changes (§4)
- A canonical-bytes schema in §3 changes shape
- A crate or trait in §2 is added or its contract changes
- The apophatic bound or an invariant in §1 is touched
- The Accord is amended

If a future reviewer running `git blame` would want a line to cite a
real file or constant and it doesn't, fix it. If the doc drifts from
the code, the apophatic test has failed — the doc is wrong, not the
code.

---

**Cross-references**

- [ciris.ai/vision](https://ciris.ai/vision) — the corridor / consent cosmology
- [ciris.ai/mdd](https://ciris.ai/mdd) — Mission Driven Development methodology
- `~/CIRISAgent/ACCORD.md` — Meta-Goal M-1 + the six principles (canonical)
- `~/CIRISAgent/FSD/PROOF_OF_BENEFIT_FEDERATION.md` — the federation primitive + threat model
- `FSD/FSD-001_CIRISVERIFY_PROTOCOL.md` — full protocol specification
- `FSD/FSD-004_ACCORD_DECIMATION_RECOVERY.md` — live-quorum kill-switch recovery (normative)
- `docs/ACCORD_KEY_GENESIS_RUNBOOK.md` — the HUMANITY_ACCORD provisioning ceremony (the human + hardware roots of §1.7)
- `docs/THREAT_MODEL.md`, `docs/FEDERATION_THREAT_MODEL.md` — adversary model + AVs
- `docs/HOW_IT_WORKS.md` — end-to-end verification walkthrough
- `docs/BENCHMARKS.md` — performance, the leak gate, SOTA comparison
- `CLAUDE.md` — repo conventions, attestation levels, security invariants
