# MISSION — CIRISVerify

> Mission Driven Development (MDD): the FSD names *what* we build; this
> document names *why*, against the CIRIS Accord's objective ethical
> framework. Every component, every test, every PR cites against this
> file. Methodology: `~/CIRISAgent/FSD/MISSION_DRIVEN_DEVELOPMENT.md`
> and the overview at [ciris.ai/mdd](https://ciris.ai/mdd).

**Version**: 1.5 (2026-12-14, the earlier-form cut for 24.0.0: `FederationEnvelope`, `TransportEpochGuard` and `EnvelopeVerifyPolicy` are removed, so the transport-identity binding is read from the signed `identity:occurrence` row and Verify keeps no transport-epoch guard or enforcement policy; the `FederationKeyset` rotation primitive, `ceg_error` and the `holds_bytes` verifier are removed; `QuorumPolicy`, `verify_quorum_policy` and `verify_founder_quorum` are removed, so the threshold verifier has one evaluator). Earlier: 1.4 (2026-11-20, v23.3.3: the earlier-form accord surfaces are removed — `humanity_accord`, `accord_live_quorum`, the `accord_genesis` roster-change and co-sign producers, the pair-signed custody bundle, the fixed `quorum:2/3` constants and the WebAuthn presence verifier; the accord is read on edition 2 by `edition2::genesis`, `edition2::accord_halt` and `HaltLatch::apply_forward`, and custody by `verify_yubikey_piv_attestation`). Earlier: 1.3 (2026-11-15, v23.0.0: the accord roster change in CIRISPersist's shape, CC 3.2 T6)
**Status**: Active — tracking `main` at v6.11.0. v1.2 adds the HUMANITY_ACCORD
kill-switch as a first-class mission pillar (§1.7) — the most direct realization
of the Accord's halt mandate, which had grown from a one-line M-of-N use to a
major surface since v1.1.
**Date**: 2026-06-21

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

**Made structural in v3.2.0; consumer-facing in v3.6.0; wire-string
numbering dropped in v3.7.0.** The `federation_provenance`
scalar-attestation surface (`src/ciris-verify-core/src/federation_provenance.rs`,
FSD-002 §3.2) turns the invariant from a documented bound into a wire
shape: verify emits a list of `AttestationEntry { dimension, score,
attester, source_ref }` triples and **does not compose a verdict** —
the response carries measurements only. The `AttestBundle` projection
(`src/ciris-verify-core/src/attest_bundle.rs`, v3.6.0) names each
measurement for what it is (`self_verification`,
`hardware_attestation`, `registry_consensus`, `license_validity`,
`agent_integrity`, plus `provenance` / `hardware_custody` /
`transparency_log` / `cert_validity` / `rollback_detected`). v3.7.0
also dropped the L1-L5 numbering from the dimension wire strings
themselves (`attestation:l1:self_verify` → `attestation:self_verify`,
etc.) — the ladder concept was consumer-side framing baked into
verify's wire shape, and it had to go. **No L1/L2/L3/L4/L5 anything
in verify's response.** Tier / level / ladder mapping is the
consumer's policy. A new response shape that emits a verdict, a
tier, or a level from verify-side state fails review on mission
grounds.

### 1.5 Recursive golden rule — the watchman submits to its own check

The verifier must itself be verifiable. CIRISVerify's
**`attestation:self_verify` measurement** ("who watches the
watchmen", `CLAUDE.md` §Attestation Measurements) is the recursive
golden rule in this domain: the running CIRISVerify binary attests
*itself* against its registered function manifest before it attests
anything else
(`src/ciris-verify-ffi/src/constructor.rs::run_verification`,
`src/ciris-verify-core/src/security/function_integrity.rs::verify_functions`).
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
constructs like `witness_relation: self`, attester-supplied
`confidence`, self-signed `federation_keys`, the genesis-case
`WitnessConsistencyProof` (no prior view to chain from), or a
deployed steward emitting `cert_validity:{steward_id}` over its own
chain — and want to add **cross-attestation admission gates** as a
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

- A proposal to require "cross-witness admission" before verify
  accepts a steward's `cert_validity:{steward_id}` self-attestation
  is the misread. CEG §10.2's deployed-only gate is the
  cross-attestation; once it passes, the self-attestation IS the
  cross-composition speaking.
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

- Binary tampered → LOCKDOWN
- Sources disagree → RESTRICTED
- Verification failed → COMMUNITY mode
- Software-only attestation → capped at the `UNLICENSED_COMMUNITY` tier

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
- **Roster** — `src/ciris-verify-core/src/accord_genesis.rs`: the growable
  **M-of-N** family (the threshold is always `strict_majority` of the
  standing roster), **roster = `family.members`**
  (`baked_accord_roster` — one-seat-per-human, #96), and the **no-TOFU
  pinned recognition root** `humanity_accord_genesis()` (#107). On edition 2 a
  roster change or a holder recovery is a later genesis bundle read by
  `src/ciris-verify-core/src/edition2/genesis.rs`.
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
assumed away** (`FSD-004` §8 / Q3), and the decimation-recovery quorum-bypass is
**gated on CC ratification** (CIRISRegistry#108) and is deliberately **NOT on
`main`** — an un-grounded halt authority would itself violate the mission. The
discipline of refusing to ship power before it is constitutionally falsifiable *is*
the mission working.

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

- **Hybrid signature binding** — `src/ciris-crypto/src/hybrid.rs`:
  `HybridSigner` signs `data || classical_sig` with the PQC key, so the
  ML-DSA-65 signature *covers* the Ed25519 signature. Stripping the PQC
  half is not possible without breaking the classical half. Both must
  verify.
- **`SignedTreeHead::signing_bytes`**, **`TransparencyEntry::canonical_bytes`**
  (`transparency.rs`) — RFC 6962 leaf/node domain prefixes (`0x00` /
  `0x01`); enum fields hash as explicit `u8` wire tags, never `Debug`
  strings (a variant rename must not silently rewrite a leaf hash).
- **`CanonicalBuild`** — the per-target build wire contract.
- **`bootstrap_stewards.json`** (`src/ciris-verify-ffi/data/`) — the
  packaged keyset of bootstrap-trusted steward pubkeys, schema
  `bootstrap_keyset/v1.json`, embedded via `include_bytes!`.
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

- **The five attestation measurements** (FSD-002 §3.2 canonical
  dimensions) — `self_verification`, `hardware_attestation`,
  `registry_consensus`, `license_validity`, `agent_integrity`.
  Orchestrated by `UnifiedAttestationEngine`
  (`src/ciris-verify-core/src/unified.rs`); the wire-string dimension
  identifiers (`attestation:l1:self_verify` …
  `attestation:l5:agent_integrity`) retain their v3.2.0 stable
  prefixes but the response-shape field names verify exposes are
  measurement-named (§1.4). `CLAUDE.md` §Attestation Levels still
  documents the historical L1–L5 ladder for operator reference — that
  ladder is internal mnemonic, not an output structure.
- **`AttestBundle` projection** (v3.6.0,
  `src/ciris-verify-core/src/attest_bundle.rs`) — pure regrouping of
  `FederationProvenance` into named measurement fields for downstream
  UI / scoring consumers. No new verification, no policy. Stateless
  C FFI + Python wrapper (`attest_bundle_from_attestation`).
- **`federation_provenance` scalar-attestation surface** (v3.2.0,
  `federation_provenance.rs`) — twelve owned dimensions, the wire
  carrier verify uses to state what it measured. The structural
  enforcement of §1.4.
- **`verify_tree`** (`src/ciris-verify-core/src/tree_verify.rs`) —
  Algorithm A: walks a source tree byte-for-byte against its registered
  manifest, the runtime integrity check downstream consumers reach
  `agent_integrity` through.
- **Multi-source consensus** (`src/ciris-verify-core/src/validation.rs`,
  `registry.rs`) — HTTPS-authoritative, DNS-advisory; 2-of-3
  geo-distributed sources. Disagreement degrades to RESTRICTED (§1.6).
  Third structurally-independent source post Agent 3.0 fold tracked at
  CIRISNodeCore#14.
- **M-of-N threshold-signature verifier** (v3.1.0,
  `src/ciris-verify-core/src/threshold.rs`) — generic hybrid M-of-N
  primitive, built for federation-keyset rotation (#31, since removed) and
  constitutional shutdown (#32 Ask 3). Mitigates single-steward compromise. The federation's
  *one* quorum rule is **strict majority** (`2M > N`, no `M==1` escape):
  `edition2::strict_majority` on edition 2, and `max(carried M, strict majority
  of the baked roster)` for the v4 GenesisBundle. `verify_threshold_signatures`
  (role-agnostic) is the verifier's one evaluator.
- **The HUMANITY_ACCORD kill-switch surface** (v6.x, §1.7) — the Accord's halt
  mandate as logic, on the threshold primitive:
  - `accord_custody_attestation.rs` — hardware-unforgeable holder custody
    (`verify_yubikey_piv_attestation`, #91, real-hardware-validated);
    fail-closed `CustodyError`.
  - `accord_genesis.rs` — growable M-of-N family genesis readers,
    `roster = family.members`
    one-seat-per-human (#96), and the no-TOFU pinned `humanity_accord_genesis()`
    recognition root (#107).
  - `edition2/accord_halt.rs` + `accord_halt_latch.rs` — the halt, confirm
    and resume rows and the latch; `edition2/genesis.rs` — roster changes and
    holder recovery as later bundles (FSD-004).
- **`BuildManifest::to_attestation_entries`** (v3.4.0,
  `src/ciris-verify-core/src/security/build_manifest.rs`) — emits the
  `provenance:build_manifest:{target}` PASS entry after
  `verify_build_manifest` returns `Ok`. Per-primitive build provenance
  becomes a federation-wide attestation.
- **Anti-rollback** — `engine.rs` rejects any decrease in the
  revocation revision (`VerifyError::RollbackDetected`,
  `error.rs`); a revoked license cannot be replayed as valid. The
  `rollback_detected:{revision_field}` dimension is the one
  negative-polarity entry in the namespace (FSD-002 §3.2).
- **Transparency log** (`transparency.rs`) — append-only RFC 6962
  Merkle tree; O(1) root, O(log N) inclusion/consistency proofs;
  hybrid-signed tree heads. Witness cosigning receiver shipped v2.12.0
  (`SignedTreeHead::cosign`, `TrustedWitness`); registry-side emitter
  endpoint tracked at CIRISRegistry#24.
- **Hybrid Ed25519 + ML-DSA-65** — post-quantum on day one (FIPS 204).
  Both axes covered: SHA-256 Merkle (PQ-resistant) + hybrid signing.
  Algorithm-agility gate at `HybridSignature::meets_federation_policy()`
  + A/B/C migration protocol in `docs/CRYPTO_AGILITY.md` (v2.11.0).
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
- **The v3.x scalar-attestation surface** is shipped: M-of-N threshold
  verifier (#31 Part A, v3.1.0), `federation_provenance` carrier (#33,
  v3.2.0), per-source `to_attestation_entries` emitters on Play
  Integrity / App Attest / TPM 2.0 (#34, v3.3.0) and on
  `BuildManifest` (#35, v3.4.0), measurement-shaped `AttestBundle`
  projection + FFI + Python wrapper (#36, v3.6.0). CIRISPersist#108
  (`persist_row_hash` on federation rows) closed same-day in persist
  v2.6.0; `FederationProvenance::persist_row_hash` populates from
  production reads.
- **CEG 0.2 conformance landed v4.0.0** (#38): §5.2 mechanism-only
  wire strings; §0.5/§0.6 canonicalization discipline on
  `SkillImportManifest` + `steward_key`; §10.0.1 typed error envelope
  (`ceg_error::CegErrorCode` with 13 stable wire codes; removed in
  24.0.0); §10.1.1 full-SHA verification with §0.6 hex enforcement
  before hashing (closes the short-prefix attack on the
  `holds_bytes:sha256:{prefix}` directory dimension; the verifier was
  removed in 24.0.0); §10.2
  multi-steward response verifier (deployed-only signing gate +
  `cert_validity:{steward_id}` emission per deployed steward only);
  §10.3.1 STH witness consistency-proof requirement (wire-break on
  `WitnessSignature`, the major-version-justifying change —
  "quorum on log consistency, not on a string"). The 3 remaining
  cross-repo asks needed to populate the bundle in production are
  filed: CIRISRegistry#24 (provenance / cert_validity / witness
  cosigning), CIRISAgent#801 (periodic `run_attestation` cadence +
  AV-42 cutover commitment + bundle UI surfacing), CIRISNodeCore#14
  (structurally-independent 3rd `registry_consensus` source).
- **The CEG 0.2 redesign workshop** is the forward channel for any
  canonical-bytes tightening (TupleHash128 / domain-separation
  labels per §5.2.1 scaffold note; strict JCS on §10.2 body
  canonicalization). Verify joins per the §11.2 amendment process.
- **The HUMANITY_ACCORD kill-switch is a cross-repo guarantee** (§1.7). Verify
  owns the verification half (custody, roster, invocation, the pinned genesis
  root); the rest is coordinated: CIRISServer adopts the admission gate
  (CIRISServer#64) + roster=`family.members` rule (#61, shipped server-side) +
  the genesis bake; CIRISPersist seeds `federation_keys`/`federation_families`
  from the baked genesis (#249); CIRISRegistry holds the two constitutional
  ratifications — the `accord:lifecycle` preimage (#109) and the live-quorum
  decimation recovery (#108). The **safe-mesh floor** discipline holds: no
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
- `FSD/FSD-004_ACCORD_DECIMATION_RECOVERY.md` — live-quorum kill-switch recovery (design, gated on ratification)
- `docs/ACCORD_KEY_GENESIS_RUNBOOK.md` — the HUMANITY_ACCORD provisioning ceremony (the human + hardware roots of §1.7)
- `docs/THREAT_MODEL.md`, `docs/FEDERATION_THREAT_MODEL.md` — adversary model + AVs
- `docs/HOW_IT_WORKS.md` — end-to-end verification walkthrough
- `docs/BENCHMARKS.md` — performance, the leak gate, SOTA comparison
- `CLAUDE.md` — repo conventions, attestation levels, security invariants
