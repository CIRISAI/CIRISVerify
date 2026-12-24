# CIRISVerify

**Decide whether evidence about a machine, a build, or a key is worth
believing — and say exactly how much.**

Rust + Python · AGPL-3.0 · Hybrid post-quantum signatures ·
[releases](https://github.com/CIRISAI/CIRISVerify/releases)

CIRISVerify is an embeddable Rust library (with C FFI and a Python wheel) for
**hardware attestation verification, trust-anchor management, and artifact
integrity**. It walks device-attestation chains to pinned vendor roots, stores
those roots in a constrained IETF-CoTS-shaped anchor store, verifies build and
binary integrity against manifests, reads and signs CBOR/COSE rows, and
signs with the composite of ML-DSA-65 and Ed25519.

It is the trust anchor of the CIRIS stack, and the first four capability areas
below are usable without the rest of it.

## What it actually does

| | Capability | Concretely |
|---|---|---|
| 1 | **Device attestation** | Android Key Attestation, Apple App Attest, TPM 2.0 EK, YubiKey PIV — each walked to a pinned vendor root, with the attested key bound to the key you hold and the challenge bound to the one you issued |
| 2 | **Constrained trust anchors** | An anchor store modelled on `draft-ietf-rats-concise-ta-stores-02` (the data model; no CBOR codec). Anchors resolve on **(purpose, environment)** together, fail-closed on omission. 44 roots baked, each tagged with how it was sourced |
| 3 | **Artifact integrity** | Installed files against a file-tree manifest (`edition2::file_tree`), the running module against its build manifest, file and code in memory (`running_build`), RFC 6962 Merkle log with composite-signed heads |
| 4 | **Hybrid PQC crypto** | The ML-DSA-65-Ed25519 composite of the IETF LAMPS draft (one 3373-byte signature, neither half verifies alone), X25519 + ML-KEM-768 KEX, HPKE over X-Wing, SP 800-90B fail-secure RNG |
| 5 | **Signed rows** | The edition 2 reader (`edition2`): `COSE_Sign1` over deterministic CBOR, with three answers (Valid, Invalid, Waiting on a named key or row), key records and rotations, genesis bundles, SD-CWT disclosures, SCITT receipts |
| 6 | **Substrate and node runtime** | Wholeness, aggregation and replication verifiers (`substrate`), and the WASM node's host interface and executor (`ciris-host-abi`, `ciris-rt`) |

**The organizing stance: verify emits measurements, never verdicts.** It
reports what a chain proved and what it did not. Turning that into an admission
decision is the consumer's job — and the type system says so: every
classification declares whether you may gate on it and on whose authority.

Three consequences worth internalizing before using it:

- **Absence of an attestation is not failure.** A device with no secure element
  simply produces no hardware evidence. Gating admission on presence makes
  hardware a *requirement* and excludes those devices.
- **A pass is weak evidence; an over-claim is decisive.** Anyone holding a
  genuine chain produces a pass. What carries information is a peer claiming
  *stronger* custody than the chain measures. Weight refutations heavily.
- **Nothing here checks revocation.** No CRL, no OCSP, no vendor revocation
  feed. A valid chain does not mean "not revoked."

## Where it stands vs. peers

| Area | Field | CIRISVerify |
|---|---|---|
| Concise trust-anchor stores | `veraison/corim` (Go) carries the format | The data model in Rust, constrained by purpose and environment; **no codec** |
| Signature crypto | Mostly classical; PQ migration underway | The ML-DSA-65-Ed25519 composite on every signed row and object; its COSE algorithm id is a **private value**. The registry's earlier JSON build manifest is still read as a bound Ed25519 + ML-DSA-65 pair |
| Device attestation | Per-platform verifiers, hardcoded roots | Four platforms, **one constrained store** |
| Transparency log | RFC 6962 — Trillian, Sigstore Rekor | RFC 6962-correct, **composite-signed heads**; not sharded |
| Selective disclosure | SD-JWT, ISO mdoc, BBS+ | SD-CWT on signed rows and a salted-digest commitment; **no unlinkability** |
| Supply-chain provenance | Sigstore, in-toto, SLSA | Build manifests whose signed rows the Kernel reads, compared with the running module; **far smaller ecosystem** |
| Boot-state attestation | Keylime, `go-attestation` (PCR quotes) | **Absent** — device identity only |
| External security audit | — | **None to date** |

Full analysis, including where verify loses and what to use instead:
[`docs/STANDARDS_COMPARISON.md`](docs/STANDARDS_COMPARISON.md).

**Honest read:** ahead on post-quantum posture, at parity on device
attestation with an unusually unified store, behind on ecosystem, scale, and
external review. Verify has had internal adversarial audits — one found 1
CRITICAL and 3 HIGH, all in *wiring* rather than primitives — but no
third-party audit.

## Quick start

```bash
pip install ciris-verify        # platform wheel bundles the Rust binary
```

```rust
// Is the program that is running the one its pipeline published?
use ciris_verify_core::edition2::build_manifest;
use ciris_verify_core::running_build::check_running_build;

let manifest = build_manifest::decode(&blob)?;       // ciris-binary-manifest/1
let reading = check_running_build(&manifest);
println!("{reading}");   // equal: file matched; code matched (96 of 96 functions match)
```

```rust
// Verify an Android attestation against the baked Google roots.
use ciris_verify_core::device_attestation::verify_android_key_attestation_with_store;
use ciris_verify_core::trust_anchor_store::baked;

let verdict = verify_android_key_attestation_with_store(
    &baked::default_store(), leaf_der, &intermediates, &expected_pubkey, challenge,
)?;
// `Ok(None)` = no anchor for that class = no hardware evidence. NOT a refusal.
```

```python
# The full attestation of this install, as an agent reads it.
from ciris_verify import CIRISVerify
import os

result = CIRISVerify().run_attestation_sync(challenge=os.urandom(32))
print(result["self_verification"], result["sources"])
```

Build from source: `cargo build --release`, then `pip install -e bindings/python/`.

## In the CIRIS ecosystem

The whole is [CEWP](https://ciris.ai/cewp). Verify sits at the bottom of it:

| Layer | Repository | What it does |
|---|---|---|
| Rules | [CIRISConstitution](https://github.com/CIRISAI/CIRISConstitution) | The text every reader implements; cited here as CC |
| Bytes and keys | **CIRISVerify** | Decodes, checks and signs; holds keys in hardware where there is any |
| Decisions | CIRISKernel, CIRISPersist | What stands, what is in force; the store and its door |
| Transport | CIRISEdge | Links, rooms, calls, replication |
| Applications | CIRISAgent, CIRISServer, CIRISClient | The agent, the node, the app |

It answers *is this what it claims to be?* for keys, rows, builds and devices,
and leaves what follows from the answer to the layers above.

Its trust root is the genesis bundle the HUMANITY_ACCORD holders signed (CC
5.3.4, CC 2.6.1.11), carried in the binary and read against the holders' key
thumbprints baked beside it; the registry hosts serve the same statements at
`/v1/trust-root/statements`, and a second genesis by the same holders is a fork.
A licence is a cosigned
`licensure:{authority}:v1` row (CC 4.4.3.34); verify does not yet evaluate those
rows, so every deployment currently reports community status.

It proves an agent is **authentic** — necessary, not sufficient. Ethical
*behavior* is the separate job of the CIRIS covenant system.

```bash
ciris-verify fedcode new --kind user --label eric-moore     # software keys, with a QR
```

## Documentation

| Doc | What |
|---|---|
| [`docs/STANDARDS_COMPARISON.md`](docs/STANDARDS_COMPARISON.md) | **Peer analysis** — Veraison, Keylime, Sigstore, in-toto/SLSA, Trillian, SD-JWT, TUF; what verify wins, ties, and loses |
| [`docs/HOW_IT_WORKS.md`](docs/HOW_IT_WORKS.md) | How verification works, end to end |
| [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) | Threat model |
| [`docs/FEDERATION_THREAT_MODEL.md`](docs/FEDERATION_THREAT_MODEL.md) | Federation-tier threat model (F-AV-*, HNDL/PQC) |
| [`docs/TPM_ANCHOR_PROVENANCE.md`](docs/TPM_ANCHOR_PROVENANCE.md) | How the 40 TPM vendor roots were sourced — four attempts, three dead ends |
| [`docs/HARDWARE_ATTESTATION.md`](docs/HARDWARE_ATTESTATION.md) | Platform attestation details |
| [`docs/BINARY_SELF_VERIFICATION.md`](docs/BINARY_SELF_VERIFICATION.md) | "Who watches the watchmen" — runtime self-verification |
| [`docs/CRYPTO_AGILITY.md`](docs/CRYPTO_AGILITY.md) | Algorithm migration posture |
| [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) | Benchmark suite, recorded numbers, leak gate |
| [`docs/SUBSTRATE.md`](docs/SUBSTRATE.md) | Substrate verifiers (CC 6.1): wholeness witness, noise floor, replication |
| [`FSD/FSD-001`](FSD/FSD-001_CIRISVERIFY_PROTOCOL.md) | Full protocol specification (authoritative) |
| [`protocol/ciris_verify.proto`](protocol/ciris_verify.proto) | Public gRPC/protobuf API contract |

## License and ethical use

CIRISVerify is licensed under the **GNU AGPL-3.0** (see `LICENSE`). This project is intended
for **ethical use cases only**, as understood by the
[CIRIS Constitution](https://github.com/CIRISAI/CIRISConstitution). We state precisely how
that intention binds, because pretending a copyright license can carry it would be false:

- **The code license is pure AGPL-3.0, with no added restrictions.** The AGPL grants its
  freedoms without discrimination by field of use, and its terms (§7, §10) do not permit
  bolting an ethics clause onto it; a license modified to do so would no longer be the AGPL
  and would be incompatible with the ecosystem this project belongs to. The AGPL's network
  copyleft is itself the structural safeguard we rely on most: anyone operating a modified
  CIRISVerify as a service must offer its source to that service's users.
- **The name is where the ethics gate is enforceable.** "CIRISVerify" and the CIRIS marks
  (CIRIS is a trademark of CIRIS L3C) may be used only by deployments consistent with the
  CIRIS Constitution. Forks are welcome under the AGPL; calling an unethical deployment by
  this project's name is not.
- **The community is governed by the Constitution.** Contribution, maintainer support,
  partnership, and any commercial licensing beyond the AGPL are extended only to
  Constitution-aligned uses, at the maintainers' discretion.

If your use case needs a grant the AGPL does not give, the ethical-use review IS the
licensing conversation: contact the maintainers.

The license identifier is `AGPL-3.0-or-later`. The binary is fully open source; hardware key
material never is.

## Contact

Engineering: `engineering@ciris.ai`.
