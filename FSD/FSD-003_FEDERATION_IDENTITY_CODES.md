# FSD-003: Federation Identity Codes (`fedcode`) & Identity Onboarding

**Status**: Normative for the earlier-form codes `CIRIS-V1-` … `CIRIS-V3-` (reference implementation in `ciris_verify_core::fedcode`). The edition-2 code `CIRIS-V4-` over a composite key's thumbprint (CC 2.6.8) is `ciris_verify_core::edition2::fedcode` (`FedCodeE2`), specified in that module's documentation with known answers in `tests/vectors/fedcode/fedcode_e2_v1.json`; this document does not cover it.
**Author**: Eric Moore, CIRIS L3C
**Created**: 2026-06-18
**Owns**: `ciris_verify_core::fedcode` (V1 to V3); see `edition2::fedcode` for V4
**Consumed by**: CIRISServer, CIRISAgent (KMP client), CIRISRegistry, CIRISPersist
**Grounds in**: CIRIS Constitution (cited as **CC x**)

---

## 1. Purpose

A **fedcode** is the one compact, user-shareable encoding of a federation
entity's identity — a QR / text string (`CIRIS-V2-XXXX-XXXX-…`) carrying a
`key_id`, an Ed25519 public key, and small display/transport hints, **tagged
with the entity's kind** so any consumer applies the correct rules from the code
alone. It generalizes the v1 `NodeCode` from "a node's peering business card"
into the federation's universal identity/onboarding primitive.

This FSD specifies three things:

1. **The `key_id` format** — collision-free, verifiable, human-readable.
2. **The `fedcode` wire format** — kind-tagged, byte-exact, cross-impl.
3. **The usercode → owner onboarding flow** — "drop my usercode in a server's
   config and it becomes mine" without a PIN/QR handshake.

CIRISVerify owns the reference implementation (`ciris_verify_core::fedcode`).
It is reachable through the Rust crate and the `ciris-verify fedcode` CLI;
there is no FFI or wheel surface for it yet (§6). The aim is **one codec**,
never a second to keep in lockstep.

---

## 2. The entity taxonomy (from the Constitution)

Two orthogonal axes already exist in CC; fedcode names points on them.

### 2.1 `identity_type` — what a key *is* (CC §3.4.7.1)

| kind | `identity_type` | multiplicity | owner-binding |
|------|-----------------|--------------|---------------|
| **user** | `user` | **self-multiplicity** — one self across N device keys (CC §3.3.6 `identity_occurrence` + OR-of-N) | IS the accountable human; root of all binding |
| **agent** | `agent` | **occurrence-multiplicity** — one key across N runtime occurrences (`occurrence_id`/`occurrence_count`/`occurrence_role`, CC §2.1) | MUST be owner-bound to a `user` |
| **node** | `node` | one fabric node | MUST be owner-bound (except `infrastructure` trust-and-serve, CC §2.5.0.7) |

**Owner-binding (CC §1.13.2 / §2.5.0.7)** is the spine:

> `is_owner_bound(K)` ≔ a live, unrevoked path from `K` to a `federation_keys`
> identity `U` with **`user ∈ U.identity_type`**, where each step is: `K` *is*
> `U`; `K` is an admitted `identity_occurrence` of `U` (CC §3.3.6); or a live
> `delegates_to(U → K)` (CC §2.4.1).

Authority always roots in an **accountable human** (`user`-role). A bare
node/agent is *canonical-trust-and-serve only* until owned.

On edition 2 the owner-binding row Verify reads is an
`ownership:{relation}:{target_kind}:{version}` row with
`delegation_purpose: owner_binding` (CC 3.2), shape-checked by
`edition2::family_shapes::check_owner_binding`.

### 2.2 `subject_kind` — rostered groups (CC §3.2 / §3.3.4)

| kind | `subject_kind` | carries | semantics |
|------|----------------|---------|-----------|
| **family** | `family` (CC §3.3.4) | `family_key_id` | intimate roster; structural-invisibility (CC §5.2) |
| **community** | `community` (CC §3.2) | `community_key_id` | larger roster; admission-gated; provenance-visible |

One identity MAY belong to multiple families/communities (CC §4.4.3.15 Policy L);
the group code carries the group's `*_key_id` so the consumer resolves the right
roster + DEK + `consensus_protocol` admission.

### 2.3 The five kinds

```
FedKind ∈ { user, agent, node, family, community }
```

This is the complete set and it adds **no new structural primitive** — the kind
is a 1-byte payload discriminator (the same discipline as `subject_kind` riding
the single `scores` shape, CC §3.3.2). A consumer reading a code knows
immediately: *is this a self (user, self-multiplicity), an agent (occurrence
multiplicity, needs an owner), a node, or a rostered group?* — and applies the
matching rules.

---

## 3. `fedcode` wire format (v2)

A strict **superset of v1 `NodeCode`**: a `kind` byte after the version, a
trailing `group_key_id` hint, under a bumped `CIRIS-V2-` prefix. **v1 codes
still decode** (as `kind: node`) so existing node-codes keep working.

### 3.1 Binary payload

```text
version(1) = 0x02
kind(1)              # 1=user 2=agent 3=node 4=family 5=community
sha256(key_id)(32)   # integrity binding of the display key_id
ed25519_pubkey(32)   # raw
LP(key_id)           # 1-byte length prefix + UTF-8 bytes
hint(transport_hint) # 0x00 absent, else LP
hint(alias_hint)     # 0x00 absent, else LP   (display name only — NOT signed PII)
hint(group_key_id)   # 0x00 absent, else LP   (family/community only)
```

## 3A. `fedcode` wire format (v3 — embedded owned nodes)

**Status:** normative. A strict **superset of v2**: everything above, unchanged,
plus a trailing node list and PQC commitment under a bumped `CIRIS-V3-` prefix.

### 3A.1 Why it exists

CC 5.4.6 names the population v2 cannot serve: *"phone-class peers that cannot
hold the full directory."* First contact, a QR across a table, an air-gapped
hand-off, a fresh install — none can derive anything from a `key_id` alone. A
v3 code carries what the directory would have supplied.

### 3A.2 Binary payload

```text
version(1) = 0x03
... all v2 fields, byte-identical, through hint(group_key_id) ...
node_count(1)        # 1..=16
repeated node_count times:
  LP(node_key_id)    # 1-byte length prefix + UTF-8 bytes, 1..=255
  transport_ed25519(32)  # raw — the NODE's TRANSPORT key (see 3A.3)
pqc_commitment       # 0x00 absent; 0x01 followed by 32 raw bytes (see 3A.5)
```

**`node_count` MAY be 0.** A code carrying only a PQC commitment is a valid v3
code — see 3A.5 for why that shape has to exist.

### 3A.3 Constraints (all normative; a conforming impl MUST enforce each)

1. **The embedded key is the node's TRANSPORT Ed25519 — never the owner's
   federation key, never the node's federation key.** Deriving a destination
   from a federation key yields `sha256(fed)[..16]`, an explicit-hash
   destination that categorically **cannot be announced**, so no peer can
   self-learn a route to it. A node primed with such an address reports the
   peer as known while no traffic arrives, and the false rooting then prevents
   it from ever learning the real address.
   **Enforced at BOTH encoder and decoder**, because a code minted by another
   implementation is exactly the case an encoder cannot police. A code whose
   embedded transport key equals the owner's pubkey MUST be rejected.
2. **Only `kind = user` may embed nodes.** "The owner's nodes" is meaningless
   for a node, and a group's destinations are group-scoped material a code MUST
   NOT carry at all (CC 5.4.6). Enforced at
   encoder and decoder. The decoder refuses a non-user v3 code only when
   `node_count > 0`: a non-user code carrying only the PQC commitment
   (`node_count = 0`, 3A.5) is valid and MUST round-trip.
3. **`node_count` ≤ 16**, and the **total payload ≤ 1024 bytes** before base32,
   enforced at encoder AND decoder.
   The count alone does not bound the code — 16 × 255-byte ids exceeds what a
   QR can render, defeating the hand-off the format exists for.
4. **Empty is valid and is the default.** A code with no nodes MUST encode as
   **v2, byte-identically**, so nothing already issued moves. Only a non-empty
   list emits `CIRIS-V3-`.
5. **Scope (CC 2.6.8):** a code carries transport destinations and nothing of
   a group — an announced node's, or an unannounced node's handed by the
   owner's own hand, which is how an unannounced person is reached at all
   (CC 5.4.6). Either carries no anonymity claim, since the holder of the code
   learns only what the owner chose to hand and nobody else can find the node.
   What a code never carries is an anonymous-tier identity (a different thing
   from an unannounced one) or group-scoped material.

### 3A.5 PQC commitment

**Status:** normative. A code names an Ed25519 key, but CIRISPersist accepts
`federation_keys` writes only at `algorithm: "hybrid"` (Ed25519 + ML-DSA-65).
Without a commitment a code-admitted key has **no PQC half to register**, the
write cannot be conformant, and `ContactResolution::ReadyFromCode` is
unreachable.

The ML-DSA-65 public key is **1952 bytes**, which would take a code past 3 KB
and end its life as something a person can type or read aloud. So the code
carries a **32-byte commitment**:

```text
ml_dsa_65_pubkey_sha256 = sha256(raw ML-DSA-65 public key)
```

1. **The admission flow.** The host admits the classical half plus this
   commitment, fetches the ML-DSA body through the existing Key Pull, and
   verifies it against the commitment **before** writing a hybrid record.
   Nothing is registered until both halves are present and bound, so the
   hybrid-only rule stays absolute — preserved, not weakened.
2. **It applies to ANY kind of code, not only node-carrying ones.** The
   admission gap affects every code, and a plain `user` code with no nodes is
   the shape most likely to be handed over at first contact. Such a code emits
   v3 with `node_count = 0`.
3. **Presence-tagged and LAST**, so a v3 code that ends after the node list
   still decodes, with the commitment absent.
4. **Rejected, never repaired:** the API form is exactly 64 **lowercase** hex
   characters. Normalizing case would let two spellings of one identity produce
   two different codes.
5. **Trust level.** A fedcode is **unsigned**. This commitment inherits exactly
   the trust of the code carrying it and adds no authority of its own; what it
   buys is that a Key Pull cannot be substituted after the fact. A conforming
   implementation MUST NOT treat a commitment match as authentication of the
   identity.

Verify exposes two surfaces, and the second is the one a host should use:

- `fedcode::verify_pulled_ml_dsa_65_pubkey(&code, pulled)` — the check itself.
- **`fedcode::AdmittedHybridKey::admit(&code, pulled)`** — the same check in an
  enforcing shape. Its fields are private and this is its only constructor, so
  a value exists **only** if the pull matched. A host that takes an
  `AdmittedHybridKey` as its registration input cannot express the unchecked
  path; with the free function alone, nothing structurally stops a host from
  registering a pulled body it never checked, and that failure is silent.

A code with **no** commitment fails closed in both: there is nothing to bind
the pulled key to, so a v1/v2 code is not a hybrid registration path at all.

**What the commitment proves, precisely.** It proves the ML-DSA half is the one
the code's minter committed to — **not** that whoever holds the Ed25519 key
also holds this ML-DSA key. Nobody cross-signs the two halves at registration,
and they need not: persist admits `algorithm: "hybrid"` only and every row must
verify under **both** signatures, so a holder of one half can never produce an
admitting row. Joint control is proven at **first use**, not at registration.

### 3A.4 Compatibility

v1 and v2 codes decode unchanged. A v3 decoder accepts all three prefixes; a
v2-only decoder rejects `CIRIS-V3-` outright rather than mis-parsing it, since
the prefix differs before any payload byte is read.

Then **CRC-16-CCITT** (poly `0x1021`, init `0xFFFF`) over the payload, appended
as 2 bytes **big-endian**. Then **RFC-4648 base32, no padding** (alphabet
`A–Z2–7`). Display form: prefix `CIRIS-V2-` + the base32 grouped into **4-char**
dash-separated chunks. QR form: the same, ungrouped. Decoders normalize
(drop whitespace, uppercase, strip dashes) and accept the undashed prefix.

All string fields ≤ 255 bytes. The `sha256(key_id)` field binds the display
`key_id` into the CRC-protected payload. The CRC alone does not protect it (a
re-minted code with an edited `key_id` carries a fresh, valid CRC), so a
decoder MUST recompute `sha256(key_id)` and compare it, in constant time, with
the embedded hash, refusing a mismatch. `hint(group_key_id)` is part of the v2
layout: `0x00` when absent, never omitted; a v2/v3 payload that ends after
`hint(alias_hint)` is truncated and refused.

### 3.2 Reference implementation

`ciris_verify_core::fedcode`:

```rust
pub enum FedKind { User, Agent, Node, Family, Community }
#[non_exhaustive]
pub struct FedCode { kind, key_id, pubkey_ed25519_base64,
                     transport_hint, alias_hint, group_key_id,
                     owned_nodes, ml_dsa_65_pubkey_sha256 }
// built with FedCode::new + with_transport_hint / with_alias_hint /
// with_group_key_id / with_owned_nodes / with_ml_dsa_65_pubkey_sha256
pub struct OwnedNode { key_id, transport_pubkey_ed25519_base64 }  // OwnedNode::new
pub fn encode(&FedCode) -> Result<String, FedCodeError>      // CIRIS-V2-…, or CIRIS-V3-… with nodes or a commitment
pub fn encode_qr(&FedCode) -> Result<String, FedCodeError>   // ungrouped
pub fn decode(&str) -> Result<FedCode, FedCodeError>         // v3, v2 + legacy v1→node
```

CRC / base32 / hint-encoding / grouping are **byte-identical** with the v1
`node_code_codec.py` (CIRISAgent) and `nodecode.rs` (CIRISServer). The v2
superset MUST be implemented identically in both — see §7.

---

## 4. `key_id` format — `label-fingerprint`

A federation `key_id` is an entity's **federation address** (CC: the
human-readable Ed25519 `signer_key_id`, e.g. `ciris-registry-main-v1`). To make
it **conflict-free, verifiable, and friendly**:

```
key_id = "<label>-<fingerprint>"
fingerprint = first 10 base32 chars of sha256(ed25519_pubkey), lowercased
```

`ciris_verify_core::fedcode::derive_key_id(label, ed25519_pubkey)`.

- **Collision-free by construction** — the suffix is bound to the key, so two
  entities choosing the same `label` never collide. No registry round-trip is
  needed to avoid collisions.
- **Verifiable** — anyone recomputes the suffix from the pubkey and confirms the
  `key_id` belongs to that key (a random UUID cannot do this — you could claim
  someone else's UUID).
- **Friendly** — `eric-moore-k7f3qd2pza` reads as a name, not a hash.

The `label` is lowercased and reduced to `[a-z0-9-]` (cosmetic); the fingerprint
is the cryptographic anchor. Registry global-uniqueness remains a backstop, but
correctness does not depend on it. **10 base32 chars = 50 bits**; a deployment
expecting >2³² identities under one label SHOULD raise
`KEY_ID_FINGERPRINT_LEN`.

`ciris-verify fedcode new` takes `--label` and derives the `key_id`.

---

## 5. Identity onboarding — usercode → owner (the "it just shows up" flow)

Goal: *"Put my usercode in a node/server's config and it becomes one of my
devices — no PIN, no QR handshake."* The honest constraint (CC §1.13.2):
owner-binding MUST be a **user-signed** `delegates_to` — the node cannot make
itself owned merely by reading your pubkey. So:

### 5.1 Flow (constitution-clean; **the chosen model**)

1. **Config.** The node's config carries the owner's **usercode**
   (`kind: user`, the owner's `key_id` + Ed25519 pubkey).
2. **Self-register.** On boot the node decodes the usercode, learns its intended
   owner `U`, and self-registers as a **pending `identity_occurrence` of `U`** —
   emitting its own side (the occurrence key, `device_class`, transport binding)
   addressed to `U`. It is *trust-and-serve only* until owned (CC §2.5.0.7).
3. **Appears in the device list.** `U`'s client lists pending occurrences that
   name `U` as owner.
4. **One-tap owner-binding.** `U` taps approve; their YubiKey-rooted key signs
   the `delegates_to(U → node)` grant (verify's earlier `self_at_login::sign_delegation`
   producer was removed in 23.3.3; the grant is signed by the client). `is_owner_bound(node)` now holds.

No PIN, no QR exchange — the only human action is one approval tap, which is
exactly where CC wants the human signature. The pending-until-approved window is
the safety property: a stolen usercode (it is **public** — just a pubkey) lets a
node *request* ownership, never *obtain* it, because approval is a hardware
signature by `U`.

> **Rejected alternative (model 2): pre-authorized capability.** The usercode
> could embed a short-lived, scope-limited signed delegation so the node binds
> with no tap. More automatic, but it is a **bearer credential** (theft = silent
> ownership), so it is NOT the default. If ever added, it MUST be
> expiring + scope-limited + revocable, and is out of scope for this FSD.

### 5.2 What each component does

| step | component |
|------|-----------|
| derive `key_id`, produce usercode | **CIRISVerify** (`fedcode`) |
| sign the identity's key record | the host that holds the key (Verify has no key-record producer) |
| read usercode from config, self-register the pending occurrence | **CIRISServer** / the node |
| list pending occurrences, drive the one-tap approval | **CIRISAgent** (KMP client) |
| verify the `delegates_to` signature, write the binding | **CIRISServer** (verify wheel) → **CIRISPersist** |

---

## 6. The verify consume surface (easy to consume)

`ciris_verify_core::fedcode` — Rust:
`FedKind`, `FedCode`, `OwnedNode`, `encode`, `encode_qr`, `decode`,
`derive_key_id`, `KEY_ID_FINGERPRINT_LEN`, `verify_pulled_ml_dsa_65_pubkey`,
`AdmittedHybridKey`.

The Rust API above, and the CLI: `ciris-verify fedcode new --label <handle>`
derives the `key_id` for a software key and prints the **usercode** (to copy
into a node config); `ciris-verify fedcode show` decodes one. Verify has no
create flow for a hardware-rooted identity: its `identity create` command and
`ciris_verify_create_federation_identity` are removed, and the host that holds
the key signs the key record.

**Not yet exposed:** a standalone codec FFI — `ciris_verify_fedcode_encode`
/ `_decode` / `_derive_key_id` (JSON in/out) + the `ciris_verify` Python bindings —
so a consumer that only needs to *decode* a scanned code (the KMP client's device
list; a server reading a config usercode) can reach the same codec without the full
create flow.

---

## 7. Cross-impl obligations

The codec is wire-shared. To keep "one codec":

- **CIRISVerify** (this FSD): reference impl (Rust crate and CLI; no FFI yet, §6).
- **CIRISServer**: v2 in `nodecode.rs` (or verify's via FFI);
  usercode-in-config → self-register-pending-occurrence; the one-tap
  `delegates_to` verify path.
- **CIRISAgent**: v2 in `node_code_codec.py` (or verify's wheel); the
  `agentcode` / `usercode` kinds; the pending-occurrence device list +
  one-tap approval UI.
- **CIRISRegistry**: accept `label-fingerprint` `key_id`s; enforce global
  uniqueness as a backstop.

**Conformance:** the §3.1 byte layout + the §4 `key_id` derivation are the
contract; a second implementation is judged byte-for-byte against
`ciris_verify_core::fedcode`. The golden vectors every port pins are
`src/ciris-verify-core/tests/vectors/fedcode/fedcode_vectors.json` (v1, v2 for
the five kinds, v3 with nodes / commitment only / both, the bounds, the empty
tail as v2, every CC 2.6.8 refusal, display normalisation, the PQC admission
check), regenerated by `tests/fedcode_vectors.rs` so drift fails in Verify
first; its README records that the shipped codec agrees with CC 2.6.8
(`known_disagreements` is empty).

---

## 8. Security & privacy notes

- A fedcode is **public** — `key_id` + pubkey + non-authoritative hints. It is
  not a secret and confers no authority by itself (§5.1).
- `alias_hint` is a **display name only**, never signed, never PII-bearing. Real
  name / email do **not** belong in a fedcode or a `KeyRecord` (CC
  data-minimization; the federation identity is cryptographic). PII lives in the
  consent-gated app/portal layer, keyed by `key_id`.
- The `key_id` fingerprint binds the address to the key; the `sha256(key_id)`
  field + CRC bind the display form into the code. Neither replaces a signature —
  admission/owner-binding still require the hybrid signatures (FSD-001).

---

## 9. Open items

- `KEY_ID_FINGERPRINT_LEN` (50 bits) — confirm adequate for the largest expected
  single-label population; raise if needed (wire-compatible — it only changes the
  derived string, not the codec).
- Group codes (`family`/`community`): the roster-admission handshake beyond
  carrying `group_key_id` is CC §3.2/§3.3.4 + Registry admission — specified
  there, referenced here.
- Model-2 pre-authorized capability (§5.1) — deferred.
