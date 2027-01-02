# CIRISVerify Threat Model

> **Substrate verifiers (CC 6.1).** The threat model and verifier reference for
> the `substrate` module — wholeness witness (CC 6.1.1), noise floor and the
> aggregation pyramid (CC 6.1.2), replication (CC 6.1.5), recursive bootstrap and
> ALM capacity — lives in **[`SUBSTRATE.md`](SUBSTRATE.md)**.

**Last updated:** 2027-01-02 (after 27.6.0): AV-9 says how a release's files are checked before a build is registered: each must carry the signature of the release workflow at the version's tag and commit. AV-2 and AV-5 say what the local comparisons read: this module's code and file are found once for both Level 1 paths, and the agent-file comparison looks on disk for what the manifest leaves out. AV-85 covers every key and seed this crate keeps: how one is written, what an unreadable home and a failed import answer, and where the TPM plugin is loaded from. On Android a failed Keystore call leaves no Java exception behind that could end the app, and the agent key's bytes are overwritten in Java's memory after use. AV-3, §6 and §9.2 say that staying on the baked first bundle is this reader's limit and no rule of the Constitution. AV-44 says what a TPM's seal does not protect against. The witness cosigning entry says what its signature does not cover. §5.1 says what `boundary_degraded` reads. AV-5 also says how much of a host's answer is read, and that no redirect is followed. It covers the password-protected recovery copy of the agent's key too. AV-49: the four vendor chains share one walk, which checks dates and revoked certificates where the caller gives a clock and a list. AV-39: the nonces and challenges the keyring draws honour the health check too. AV-6 says what the debugger and hook checks ask, and that a tool that hides is not found. AV-47 says that the iPhone's device check is read by Verify itself and not taken from the registry host alone.

**Before that:** 2027-01-01 (27.6.0): AV-86 is new: a byte stream on a link between two nodes, which had the carrier's classical encryption alone, and what its seal leaves to the carrier.

**Earlier:** 2027-01-01 (27.5.0): AV-85 is new: the agent's own Ed25519 key, lost or replaced on a start that cannot reach the key store, and the key at rest. Through 27.4.1 Android deleted the sealed key where the Keystore could not be asked or the key did not open, and made another; on Linux and Windows the key was an unencrypted file although a TPM was there. AV-14 drops the marker and the cache it named, which are gone.

**Earlier:** 2026-12-31 (27.4.1): AV-84 is new: a key that signs, later, its own word that it is a machine's. Through 27.4.0 such a word was read wherever it was held, so one record by a person's removed first device left unproven what the person's other devices sign. It is now read only in the row that gives the key its place and in that row's past. AV-82 and AV-83 are restated to that rule, and `machine_key_under_person` may now be lifted by a row held later.

**Earlier:** 2026-12-27 (27.4.0): AV-82 and AV-83 are new. AV-82 covers a further key added to an agent (CIRISConstitution rc25): which row adds one, what a stolen key of the agent cannot do at the door, a person's record of a machine's key, and what stays with the Kernel. AV-83 covers a row that names a key it does not belong to: such a row refutes nothing unless the key itself signed it. AV-14 says the sealed seeds and the wallet seed are now minted in turn, and what is still not.

**Earlier:** 2026-12-26 (27.3.0; the quality pass of 2026-12-23 and what followed it): statuses and text brought in line with the code. AV-46 and AV-50 have no code behind them in Verify and are marked so; AV-1, AV-2, AV-4, AV-5, AV-8 to AV-14, AV-36, AV-45, AV-49, the audit row, §1, §5, §5.1, §7, §8, §9, §10 Gap 6 (no longer marked closed: no successor algorithm is implemented) and §11 drop removed code and the retired registry and say what the code does (the response signature covers the nonce; the SoC flag is reported, not applied; a binary-integrity failure caps at COMMUNITY; the engine's log is in memory and unsigned; PBKDF2 enforces only a non-zero count); AV-78 to AV-81 cover the host-given build manifest, the hardened link's stored state, the registry rate limit and installer rows. The agent-file check is named Level 4, as the code's `level` numbers it (it was written Level 5). §7 states how a trust-root host slower than a call's network limit is read (`network_timeout_ms`). AV-80 states what the registry client keeps for the process: a host's cooldown, and a read that ended "not found". AV-14 (2026-12-27) names the stores Verify uses (no D-Bus Secret Service on Linux; the unused `secret-service` dependency is removed, RUSTSEC-2026-0724) and says which key files are created exclusively and which sealed seeds are not.

**Earlier:** 2026-12-22 (the removal pass, for 27.0.0): the check of Verify's own functions against a build key baked into the binary, made at every start over the network, is removed with that key (`bootstrap_stewards.json`). Level 1 never read its result. Level 1 reads the host's own build manifest where the host gives one (26.3.0): the running module's file and its code in memory against the manifest, with the row's standing from the host's store. AV-4 no longer names a monotonic revision guard: the function had no caller since 21.0.0 dropped the revocation list it guarded, and is removed; AV-4's primary mitigations never rested on it. No vector changes status. Earlier (2026-12-14, the earlier-form cut, for 24.0.0): `FederationEnvelope`, `TransportEpochGuard` and `EnvelopeVerifyPolicy` are removed, and AV-42 is restated to what Verify still checks (the signed `transport_destination` of an `identity:occurrence` row and the RNS destination-hash recompute; no transport-epoch guard and no enforcement policy remain here, so its status moves from Mitigated to Partial in Verify); `ceg_error`, `holds_bytes` and the `FederationKeyset` rotation primitive are removed and §11.1 no longer lists them; the key-record producers (`federation_self_record`, `self_at_login`, `federation_identity`, the `identity create` command and its C export) and the file outbox (`ceg_outbox`) are removed, so §3.10 names no Verify producer, AV-43 is restated as the rule for a host that drains a file outbox (Verify writes none, and its status moves from Mitigated to Not in Verify), and AV-44 no longer cites `identity create`; `verify_founder_quorum` is removed; the v4 JSON GenesisBundle trust root and what it was read with (`genesis_bundle`, `accord_genesis`, `threshold`, `jcs`) are removed, and the trust root is the edition-2 genesis bundle baked into the binary and read under the holders' composite-key thumbprints (AV-3, §6, §9, §11.1 restated: a host can no longer deny the root, a fork selects none, and a later bundle is not acted on, so moving the root needs a release until owner acknowledgement is read). Earlier (2026-11-20, v23.3.3): the earlier-form pair-signed verifiers and producers are removed — `provenance::verify_provenance_chain` (key-directory provenance is the admitting substrate's walk), `sign_occurrence_revocation` (AV-45 now names no verify producer) and the other self-at-login producers; the pair-signed `doc_integrity` primitive is removed (no caller; governance-doc integrity is the CODEOWNERS two-person rule plus the changelog gate, and doc signing is not implemented). Earlier (v23.1.0): the CC 5.3.3.10 link handshake is CTKX v2 (`ciris_crypto::transit`, mutual X-Wing, `docs/TRANSIT_HANDSHAKE_V2.md`); `transit_kex` (CTKX v1) is deleted, and the Signal row of the peer comparison now names `transit`. Earlier (v23.0.0): certificate pinning removed (#321); AV-5 states that Level 1 / Level 5 read an unsigned, unpinned registry manifest until the edition-2 signed build record; roster changes are a strict majority of the standing roster with holder recovery replacing the steward backstop (#302); transparency-log STHs, witness cosignatures and the CC Part 6 substrate objects are signed with the CC 2.6.1.7 composite ML-DSA-65-Ed25519, with no bound-hybrid form (#326). Earlier revisions are in git history.

## 1. Scope

### What CIRISVerify Protects

CIRISVerify is the hardware-rooted license verification module for the CIRIS ecosystem. It also serves as the **build-attestation substrate primitive** for the PoB federation. On the mesh a build is its pipeline's own signed edition-2 row (`provenance:build_manifest:{target}`, CC 3.1.2.1) over a `ciris-binary-manifest/1` blob, read through one shared code path (`edition2::build_manifest`, `edition2::build_standing`, `running_build`). The signed JSON `BuildManifest` and its check (`verify_build_manifest`) remain for the release artifact.

It protects against:

- **Identity fraud**: Unlicensed agents (CIRISCare) masquerading as licensed professional agents (CIRISMedical, CIRISLegal, CIRISFinancial)
- **License forgery**: Fabrication of valid-looking license status without licensing authority
- **Trust-root substitution**: Serving a forged, rolled-back or forked trust root (genesis bundle) to a node
- **Capability escalation**: Agents claiming capabilities beyond their license tier
- **Silent degradation**: Agents suppressing or modifying mandatory disclosure about their license status
- **Verification tampering**: Modification of the verification binary to return false results
- **Cross-primitive identity confusion**: A compromised primitive's build-signing key being used to forge other primitives' manifests
- **Ephemeral identity churn**: Silent ephemeral storage causing federation peers to lose continuity across restarts

### What CIRISVerify Does NOT Protect

- **Malicious behavior with valid license**: A properly licensed agent can still act maliciously within its authorized capabilities
- **Compromised licensing authority**: If a licensing authority in a reader's trust set is compromised, it can cosign valid-looking licensure rows for malicious agents
- **Network availability**: CIRISVerify degrades gracefully to community mode when offline but cannot guarantee connectivity
- **User device security**: If the user's device is fully compromised (root/admin access), hardware protections may be bypassed
- **Supply chain compromise of hardware**: If the HSM/TEE manufacturer is compromised, hardware attestation is unreliable

---

## 2. Adversary Model

### Adversary Capabilities

The adversary is assumed to have:

- **Full source code access** (AGPL-3.0 licensed, publicly available)
- **Ability to modify and rebuild** the verification binary
- **Network interception** capability (passive and active MITM)
- **Control of any trust-root host** (registry endpoint), including serving arbitrary bytes at `/v1/trust-root/statements`
- **Ability to replay** previously captured valid responses
- **Access to emulators and debuggers** for runtime analysis
- **Unlimited computational resources** for classical cryptography attacks

### Adversary Limitations

The adversary is assumed to NOT have:

- **Keys of a strict majority of the baked accord holders** (the count a later genesis bundle needs, CC 2.6.1.11; a first bundle needs every holder)
- **Compromise of the hardware security module** (TPM 2.0, Secure Enclave, StrongBox)
- **Ability to break both Ed25519 AND ML-DSA-65** simultaneously (hybrid crypto defense)
- **Physical access** to the deployment hardware
- **Ability to manipulate system clocks** by more than 5 minutes on the target device

---

## 3. Attack Vectors

Attack vectors organized by adversary goal. Each lists the attack, primary mitigation, secondary mitigation, and residual risk in-place. Goal-based grouping (mirrors CIRISPersist's structural pattern) makes the surface boundaries explicit:

- **§3.1 License Fraud** — adversary wants to claim a license tier they don't have (AV-1..AV-6)
- **§3.2 Federation Identity** — adversary wants stable misidentification or evasion of longitudinal scoring (AV-7, AV-8)
- **§3.3 Build Provenance** — adversary wants to strip or forge "this primitive's CI signed this binary" attestation, or run or serve a build other than the one named (AV-9, AV-78, AV-81)
- **§3.4 Supply Chain** — adversary wants to ship malicious code through legitimate signing channels (AV-11, AV-12)
- **§3.5 Hardware Trust Anchor** — adversary wants to extract or counterfeit hardware-bound signing keys (AV-13)
- **§3.6 Operational / Reliability** — non-adversarial failure modes that still cost availability (AV-10, AV-80)
- **§3.7 Multi-Instance Cohabitation** — multiple CIRISVerify instances on one host racing on shared keyring state (AV-14)
- **§3.8 Federation Crypto Authority** — symmetric / KDF / MAC / RNG surface (AV-35..AV-41)
- **§3.9 Transport-Identity Binding** (AV-42)
- **§3.10 Self-at-Login Device Identity** (AV-43..AV-45)
- **§3.11 Hardened Link** — adversary wants a session with a linked peer to run without the link, or the link's stored state lost, copied or rolled back (AV-79)

AV-46..AV-51 (presenter binding, device attestation, trust anchors, canonical bytes) are catalogued in the §4 matrix. AV-52 to AV-77 are held for entries proposed elsewhere (#349; FSD-007 §11; FSD-008 §11) and are not used here.

---

### 3.1 License Fraud — adversary wants to claim a license tier they don't have

#### AV-1: Code Forking / License Check Removal

**Attack**: Fork the open-source code, remove license checks, deploy as "licensed" agent.

**Primary mitigation**: Hardware-bound signing key. The verification response carries a signature over the caller's challenge nonce by a key stored in the device's HSM (AV-5 states what it covers). A forked binary on another device cannot produce that signature because it lacks the hardware key. The key IS the identity — it cannot be copied from the source code. No licence is honoured until the licensure-row gate exists (CC 4.4.3.34), so every deployment is community.

**Secondary**: Debugger and hook detection at start, and the Level 1 comparison of the running module at attestation (AV-2, AV-78). The engine appends each verification to an in-memory Merkle log for the life of the process; it is not persisted and its heads are not signed (see the Audit row in §4).

**Residual**: A forked binary running on a SOFTWARE_ONLY device can produce locally-valid-looking output, but it's permanently capped at COMMUNITY tier (§5 invariant). Federation peers won't accept its output as professionally-licensed regardless of internal claims.

#### AV-2: Runtime Modification to Fake Licensed Status

**Attack**: Modify the running binary in memory to return fake "licensed" status.

**Primary mitigation**: At start, debugger and hook detection (ptrace, Frida, Xposed); a failure caps the tier at COMMUNITY. Platform integrity checks (root/jailbreak, emulator) cap the tier likewise. At attestation, Level 1 compares the running module with a build manifest: the host's (`HostBuild`, AV-78) where the host gives one, else the registry's unsigned binary manifest (AV-5, known limitation). Both paths find this module's file and its code in memory by the same lookup (`running_build`, `security::own_code`) and read code only inside the bounds the loader gives; a manifest that lists no function is no match, and a file replaced since it was loaded is not hashed in the running one's place. All checks return opaque pass/fail to prevent targeted bypasses (FSD-001 §"Integrity Check Opacity").

**Secondary**: A licence is honoured only from a licensing authority's cosigned row in the reader's own trust set (CC 4.4.3.34), never from a peer's claim; until that gate exists no deployment is licensed.

**Residual**: A rooted device with a memory-patched binary can produce locally-correct UX (mandatory disclosure suppressed). It cannot produce a cosigned licensure row, so a downstream reader that reads the licence from its own trust set is not misled. A module that has been altered can also alter its own Level 1 reading: the reading is evidence for the party that holds the module, not proof to another.

#### AV-3: Verification Endpoint Spoofing

**Attack**: Intercept or replace responses from trust-root hosts, or operate a malicious host, to install a forged, rolled-back or split trust root.

**Primary mitigation**: The trust root is the edition-2 genesis bundle (CC 2.6.1.11) the three HUMANITY_ACCORD holders signed. The binary carries it (`trust_root::BAKED_GENESIS`, pinned by SHA-256) and reads it under the holders' composite-key thumbprints baked beside it (`Anchor::Thumbprints`): each holder's ML-DSA-65-Ed25519 statement over the bundle, the count over every holder it seats, each named row by its family's rule, and each holder's custody chain to the baked Yubico root. So the root is read with no host, and no host can substitute, roll back or withhold it. Each host's answer (`GET /v1/trust-root/statements`) is read on its own under the same anchor; statements that do not verify take nothing away. A second Valid first bundle under the anchor is a fork: nothing is selected and the status is `ERROR_SOURCES_DISAGREE`. A later bundle of the lineage is reported and not acted on. That is this reader's limit: under CC 3.2 a counted later bundle needs no acknowledgement of its own. DNS is not a source, and the unsigned response body carries no authority.

**Secondary**: TLS to each host. TLS is not the trust boundary — it protects availability and confidentiality of the fetch, not the authority of its content.

**Residual**: Hosts cannot deny the root, since it is baked. An adversary holding every holder's keys (both halves of each composite) can sign a second first bundle and serve it: every node that reads it selects no root (a denial, not a substitution). Fewer keys cannot make a first bundle read Valid; a holder majority can sign a later bundle, which is reported and not acted on. The cost of that last property: a legitimate later bundle (a holder recovery or roster change) does not move Level 3 until a release bakes it or the reader follows the lineage. A host's own trust root follows it without Verify.

#### AV-4: Replay After Revocation

**Attack**: Capture a valid response or object before it is revoked, replay it afterward.

**Primary mitigation**: Challenge nonce (32+ bytes) binds each attestation response to the request, preventing simple response replay. Revocation is a quorum-signed `federation_revocations` row; there is no separate signed revocation list to roll back. The trust root cannot be rolled back: it is the genesis baked into the binary, and a host cannot replace it (AV-3). No licence is honoured until the licensure-row gate exists (CC 4.4.3.34), so there is no licence to replay; the local cache is never an authority for a licence.

**Secondary**: The engine's in-memory transparency log records verification events for the life of the process (not persisted, heads not signed).

**Residual**: A revocation row a node has not yet received cannot take effect at that node; propagation timeliness is FEDERATION_THREAT_MODEL §3.3 Gap A (R1).

#### AV-5: Man-in-the-Middle Attestation Responses

**Attack**: Intercept attestation responses and modify them to claim higher trust level.

**Primary mitigation**: The response carries two signatures over the caller's challenge nonce: a classical signature by the device key (ECDSA P-256 on TPM, Keystore and Secure Enclave), and an ML-DSA-65 signature over `challenge_nonce || classical_sig` by a key the engine generates at start, so the PQC half cannot be stripped and reattached. They prove possession of the device key for this request. Remote attestation proof export (`export_attestation_proof`) lets a third party check the hardware binding.

**Secondary**: TLS with web-PKI roots protects the transport's privacy and availability. No certificate is pinned: the trust root rides on content signatures (the holders' composite statements over the baked genesis, CC 5.3.4), so a host presenting another certificate can neither forge nor withhold it. Levels 1 and 5 do not yet have that property (below).

**Known limitation — Level 1 and Level 4 inputs are unsigned**: Level 1 compares the running binary's hash (constant time) with the registry's binary manifest (`GET /v1/verify/binary-manifest/{version}`), and Level 4 compares agent files with the registry's build record. Both are plain JSON over web-PKI TLS: not signed and not pinned. An attacker who controls a registry host, or can present a web-PKI certificate for one, can serve a manifest naming a replaced binary or file set, and Level 1 / Level 4 would pass. Trusted-channel provisioning (app stores, PyPI) is the mitigation today. Where the host gives its own build manifest (`HostBuild`, AV-78), Level 1 is decided from it and not from the registry; its standing is the host's report. Level 4 still reads the registry's build record: the installed-file check against a file-tree manifest (`edition2::file_tree::check_file_tree`) exists but Level 4 does not call it.

The agent-file comparison (Level 4, and `verify_tree`) takes the record's word for which files belong to the agent. Under the directories it names, a Python file it does not list, a link in the place of a file or directory (`verify_tree`), or a listed path that holds no readable file fails the check. A listed path that leads out of the root fails too. Files that are missing are reported and do not fail it. A record a host no longer publishes, or marks revoked, is nothing to compare with, and an earlier copy of it is not used in its place.

A host is not trusted with this process's memory either: an answer is read up to a bound (16 MiB for a registry, `https::MAX_TRUST_ROOT_BODY` for the trust root), within one time limit for the whole request, and a redirect is refused and not followed, on desktops and phones alike (`answer`, `http_client`, `mobile_http`).

**Residual**: A complete crypto break of both Ed25519 AND ML-DSA-65 simultaneously. ML-DSA-65 is NIST-standardized post-quantum; Ed25519 is classical. For edition-2 rows, transparency STHs and witness cosignatures, and the substrate objects, every signature is the CC 2.6.1.7 composite ML-DSA-65-Ed25519 (`ciris_crypto::composite`, COSE alg -70100), which verifies only when both halves do; no classical-only path reads them — see §3.2 AV-8 and `FEDERATION_THREAT_MODEL.md` F-AV-14. Ed25519 verification is strict (small-order `A`/`R` rejected).

#### AV-6: Emulator/Debugger Interception

**Attack**: Run the agent in an emulator or attach a debugger to intercept and modify verification responses at runtime.

**Primary mitigation**: Platform-specific integrity checks detect emulators (Android: goldfish, qemu; iOS: simulator; Desktop: hypervisor/DMI checks). Debugger detection asks the system: the tracer the kernel names (Linux, Android), the traced mark of the process (macOS, iOS), `IsDebuggerPresent` and `CheckRemoteDebuggerPresent` (Windows). Hook detection looks for Frida, Xposed, Substrate and Substitute by the names of the files loaded into the process (not on Windows), and for a Frida server. Both are read once, when the engine is made. They find common tools used as they come; whoever controls the machine can hide from a check that runs in the process.

**Secondary**: Emulator/rooted devices are degraded to COMMUNITY tier rather than blocked outright (open-source principle: never fully stop execution; restrict capability instead).

**Residual**: Sophisticated emulator setups that defeat detection (e.g., hypervisor-level intercepts that hide from in-VM checks). Defense-in-depth via downstream signature verification — even if local checks pass, federation peers verifying the agent's signed output catch fakes.

---

### 3.2 Federation Identity — adversary wants stable misidentification or evasion of longitudinal scoring

#### AV-7: Ephemeral Identity Storage (lens-scrub-key class)

**Attack**: A federation peer's signer silently lands its identity seed in ephemeral storage (container writable layer, `/tmp`, `/var/cache`, user-session keyring). Identity churns every restart. The score function's longitudinal window (PoB §2.4 S-factor 30-day decay) cannot accumulate behind an unstable identity, so anti-Sybil weight stays at zero by construction.

**Primary mitigation**: `HardwareSigner::storage_descriptor()` declares where the seed lives at runtime. Boot-time logging in `factory.rs::create_hardware_signer` surfaces the descriptor at INFO level for every signer construction. The trait method has no default impl — every signer variant is forced to declare its location.

**Secondary**: Consumers (CIRISAgent, CIRISPersist) gate `--strict-storage` mode that refuses to start if the descriptor matches an ephemeral path heuristic. `disk_path()` and `is_hardware_backed()` helpers let consumers ship their own typed checks.

**Residual**: An operator can override with `CIRIS_PERSIST_KEYRING_PATH_OK=1` (or equivalent) after manual audit. A consumer that ignores the descriptor entirely (doesn't gate boot on it) loses the protection — a consumer-side bug, not a verify-side gap.

#### AV-8: Cross-Primitive Identity Confusion

**Attack**: A compromised primitive's build-signing key (e.g., lens's) is used to sign a manifest claiming `primitive: agent`, hoping a verifier accepts it as if signed by agent's key. "Confused deputy" pattern.

**Primary mitigation**: `verify_build_manifest(bytes, expected_primitive, &trusted_pubkey)` validates `manifest.primitive == expected_primitive` BEFORE checking the signature. The primitive discriminant is part of the canonical bytes the hybrid signature covers, so a cross-primitive replay would have to forge a signature valid under a *different* primitive's key — equivalent to the original key-compromise problem, not a new attack surface.

**Secondary**: Per-primitive trusted-pubkey lookup means the wrong primitive's signature does not match the expected primitive's pinned key. On the edition-2 path (`provenance:build_manifest:{target}` rows) a pipeline's grant is a counted `trust:confers` row that names the projects it may attest (`projects`), and `edition2::build_standing` refuses a build row whose project is not among them or a grant that carries a scope outside `PIPELINE_SCOPES` (FSD-008). In a running node, whether a row stands is the Kernel's verdict.

**Key-directory provenance**: on edition 2 a key's record and rotation chain are read by `edition2::KeyRecordDirectory`. A key is live only by its own statement over its own record (CC 2.4.1.1), and every statement is checked as a CC 2.6.1.7 composite; there is no classical-only path. What is not held waits (`MissingKey`, including `MissingKey::Proof` where no held row links a key to the statement's `iss`) and is never refused for being absent. Property tests over the published cases check that no answer depends on the order of arrival and that holding less never refuses what holding all admits. Walking a directory's provenance is the admitting substrate's (CIRISPersist / CIRISRegistry).

**Residual**: A primitive whose pipeline key has no standing in the substrate cannot have its manifests rooted; the consumer sees no standing, never a false pass.

A build's provenance on the mesh is its pipeline's own signed row (`provenance:build_manifest:{target}`, CC 3.1.2.1), whose standing any node reads for itself.

---

### 3.3 Build Provenance — adversary wants to strip or forge "this primitive's CI signed this binary" attestation

#### AV-9: Build Manifest Write-Without-Read

**Attack**: A registered build manifest's original CI signature is lost on registry round-trip, so per-primitive attribution ("CIRISVerify's pipeline signed this") collapses into "registry vouches for this", and an auditor asking which primitive's CI signed a binary gets the wrong answer.

**Primary mitigation**: A build is registered as its pipeline's own signed edition-2 row, `provenance:build_manifest:{target}` (CC 3.1.2.1), over a `ciris-binary-manifest/1` blob, sent to the registry nodes by `ciris-build-sign register-edition2` (for this repository, from the `register-builds.yml` workflow and `tools/release/register_builds.py`, which takes a file of the release only with the Sigstore signature the release workflow gave it at the version's tag and commit, since a release's files can be replaced by whoever may write to the repository). The row carries the pipeline's composite signature wherever it is stored or served, so attribution does not depend on the store. Its standing is read from a counted `trust:confers` grant (`edition2::build_standing`; in a running node, the Kernel's verdict).

**Secondary**: the GitHub release artifact `ciris-verify-{tag}-signed-build-manifests.tar.gz` carries a pipeline-signed JSON `BuildManifest` for each target (checked by `verify_build_manifest` / `ciris-build-verify`).

**Residual**: Level 1 reads the registry's unsigned binary manifest where the host gives no build manifest of its own (AV-5, known limitation), so on that path attribution rests on the registry host and TLS.

#### AV-78: Host-given build manifest decides Level 1

**Attack**: A host that embeds Verify runs a build other than the one its pipeline signed, and Level 1 still reports the build as valid.

**Primary mitigation**: Where the host gives a `HostBuild` (`running_build::set_host_build`, or `host_build` in an attestation request), Level 1 is decided from it and not from the registry. `binary_valid` holds only where the manifest's row stands and the running module's file is the manifest's (`canonical_binary_hash` against `binary_hash`); `functions_valid` only where the row stands and every function in memory matches the manifest's table (`running_build::check_running_build`). The module measured is the one that holds Verify's code, found by address, so a host that folds Verify in is the module measured. No other file is hashed in place of one not found, and code is read only inside the module's own mapped image.

**Secondary**: The comparison answers `equal`, `not_equal` or `not_checked:{reason}`, and `not_checked` is never a pass. On iOS neither half can refute (the store signs, moves and encrypts what it installs), so the reading there is `not_checked`.

**Residual**: Verify reads no row on this path: `stands` is the host's report of the Kernel's verdict from its own store, so the standing half of Level 1 rests on the host. A module that has been altered can alter its own reading; it is evidence for the party that holds the module, not proof to another. FSD-008 §11 lists the host-build threats in detail.

#### AV-81: Substituted installer bytes

**Attack**: The installer a node serves or runs is not the file the pipeline's installer row names: altered in storage, joined from the wrong chunks, or cut short.

**Primary mitigation**: An installer is named by a pipeline's `agent_files:installer:{platform}` row (CC 3.1.2.1) over a `ciris-file-manifest/1` blob that lists exactly one file. `edition2::installer` reads the row (`read_installer_row`), holds the blob against it (`check_installer_blob`: one file, the blob's `target` the platform), holds a chunk manifest against both (`check_chunk_manifest`: 512 KiB chunks, total size the file's), and checks the joined bytes piece by piece against the listed size and SHA-256 (`FileCheck`, constant-time digest comparison). A node that joins chunks MUST ask `FileCheck` before it serves or runs the file. `ciris-build-sign register-installer` refuses to sign unless told the earlier installer (`--supersedes`) or that there is none (`--no-earlier`).

**Residual**: Whether an installer row stands is the Kernel's answer (CIRISKernel#158), not Verify's. Asking `FileCheck` before serving or running is the node's; bytes that fail it are no installer, and the row still stands.

---

### 3.4 Supply Chain — adversary wants to ship malicious code through legitimate signing channels

#### AV-11: Sigstore OIDC Token Theft (federation-poisoning)

**Attack**: An attacker obtains a valid OIDC token for the CIRIS release identity (e.g., compromised GitHub Actions OIDC issuer config, stolen short-lived token from a misconfigured workflow) and signs a malicious binary that is correctly Rekor-logged. Downstream consumers' Sigstore-verify checks pass; the binary is accepted as authentic. Canonical post-XZ Sigstore-era attack pattern.

**Primary mitigation**: Sigstore identity binding via GitHub Actions OIDC (release artifacts are signed under `https://github.com/CIRISAI/CIRISVerify/.github/workflows/release.yml@refs/tags/vX.Y.Z`). Release notes include the expected signer identity for human review.

**Secondary**: The pipeline's signed build row (`provenance:build_manifest:{target}`, AV-9) is a second trust path independent of Sigstore. Its key is held in the GitHub environment `build-registry`, which admits the main branch only and holds each run until the owner approves it, so a tag cannot reach it. A token-thief who does not also hold the pipeline key can produce a Sigstore-valid binary but not a signed build row.

**Residual**: No continuous Rekor-monitor running against the CIRIS signing identity. A rogue signing event under our OIDC identity would not be detected automatically — only by humans noticing an unexpected release. **Action**: integrate `rekor-monitor` against `https://github.com/CIRISAI/CIRISVerify/...` identity, alarm to maintainers on unexpected entries. See §10 SOTA gap #2.

#### AV-12: Maintainer Compromise / XZ-Style Supply Chain

**Attack**: A maintainer with commit access to CIRISVerify (or any of its transitive Rust dependencies) introduces a backdoor that is legitimately signed and released through normal CI. Source review may not catch it (XZ-3094 hid payload in test fixtures and m4 macros, not git source). Downstream Sigstore + hybrid-sig checks pass.

**Primary mitigation**: Open-source under AGPL-3.0 means independent review is possible. `cargo-audit` and `cargo-deny` (`deny.toml`) enforce advisory and license policy in CI.

**Secondary**: None against this attack — a compromised maintainer signs both classical + PQC, so hybrid-sig is no defense; they have legitimate access to the pipeline signing key, so a signed BuildManifest is no defense.

**Residual (open)**: No two-person-rule on **releases** (single-maintainer signoff is the current path). No multi-maintainer signing key. No SBOM published with releases (CISA / EU CRA gap). No reproducible builds means source-vs-binary divergence cannot be independently verified. **Action items**: §10 SOTA gaps #3 (SBOM), #4 (reproducible builds), #5 (two-person-rule on releases).

**Governance documents**: distinct from release signing — the **authoritative threat-model + governance documents** (`FEDERATION_THREAT_MODEL.md`, this file, `MISSION.md`) have (a) a code-owner review via `.github/CODEOWNERS` on every edit (the file names a single owner; whether a second person must approve is set by branch protection, which the repository tree does not show), (b) a CI `threat-model-changelog` gate rejecting an authoritative-doc edit with no changelog delta (a silent F-AV-status downgrade is diffable by construction). Post-publication tamper detection by a signature is **not** implemented: the pair-signed `doc_integrity` primitive never had a caller and was removed in 23.3.3, and a signed doc would be an edition-2 composite row. This closes Phase 1 of the meta-class (FEDERATION_THREAT_MODEL.md §6.7 F-AV-MAINT); the *release-signing* two-person-rule above is a separate open item.

**Related (registry-side, finer-grained)**: [`CIRISRegistry/docs/THREAT_MODEL.md`](https://github.com/CIRISAI/CIRISRegistry/blob/main/docs/THREAT_MODEL.md) AV-34 ("Build-signing key compromise (CI-side)") catalogues the surface where per-primitive build-signing keys held in GHA secrets are load-bearing trust anchors for the federation. For CIRISVerify, publishing a build is a row signed by the pipeline key, whose secrets sit in the `build-registry` environment (main branch only, each run held for the owner's approval; `register-builds.yml`). Per-repo isolation (compromise of one repo's pipeline key gives standing only to rows for the projects its grant names, AV-8) extends AV-12's mitigation surface across the federation. Their hardening proposals (cosign verification on uploaded manifests, M-of-N signing for high-stakes primitives, SLSA attestation in extras) target the same supply-chain class as our SOTA gaps #3-#5.

---

### 3.5 Hardware Trust Anchor — adversary wants to extract or counterfeit hardware-bound signing keys

#### AV-13: TEE.fail / Bus-Interposition Attacks on Server-Class TEEs

**Attack**: Physical access to server hardware running a federation validator (e.g., a CIRISRegistry node, a federation peer running CIRISVerify in a confidential VM). DDR5 memory bus interposition (TEE.fail, Oct 2025, Georgia Tech/Purdue, sub-$1k attack) extracts attestation signing keys from fully-updated Intel SGX/TDX or AMD SEV-SNP machines because memory encryption is deterministic. EMFI on ARM TrustZone skips secure-boot checks reliably.

**Primary mitigation**: Threat model assumption §6.4 says adversary doesn't have physical access. Hardware-vulnerability detection covers SoC-level CVEs (MediaTek CVE-2026-20435 boot ROM EMFI, Qualcomm CVE-2026-21385) and reports affected devices as `hardware_trust_degraded`; applying a cap is the consumer's. See §5.1 for the catalogue of detected hardware vulnerabilities.

**Secondary**: HSM-anchored signing keys (FIPS 140-3 Level 3+) for production registry and pipeline signing roles; the accord holders' keys are on YubiKey 5 FIPS tokens. TEE-anchored keys (SGX/TDX/SEV-SNP/CCA) should NOT be used for signing roles in confidential-VM deployments.

**Residual (open)**: Server-class TEE attacks are not modeled in our adversary capability list — physical access is excluded by assumption §6.4. Datacenter deployments of CIRISVerify or CIRISRegistry SHOULD assume hostile co-tenants and deploy signing keys in HSMs, not TEEs. See §10 SOTA gap #7.

---

### 3.6 Operational / Reliability — non-adversarial failure modes that still cost availability

#### AV-10: Stale Hardware-Marker Lockup

**Attack surface (operational, not adversarial)**: A `HARDWARE_SECURED:fingerprint` marker file points at a TPM key that has been deleted (`tpm2_evictcontrol` on the wrong handle, OS reinstall, hardware swap). The agent process indefinitely fails its sign() calls because it believes hardware-bound signing is required, but the hardware key is gone. Recovery requires manual marker deletion.

**Primary mitigation**: The keyring detects the case, clears the stale marker, and surfaces `KeyringError::HardwareNotAvailable` instead of a silent stuck state. A re-open opens the tier the key actually lives in and never mints a master or supersedes a live key. On Apple and Android, `create_platform_storage` never starts a software store beside keys that live in the platform's secure element: where those keys do not open, it refuses.

**Secondary**: Operator-runbook for marker file deletion documented in deployment guidance. On next boot, the agent generates a fresh hardware key and a fresh signed manifest.

**Residual**: Identity continuity lost — the agent that comes back after marker recovery has a different signing key than before, so federation longitudinal scoring (PoB §2.4 S-factor) starts over. This is the correct security tradeoff (cannot recover the "real" identity if hardware key is genuinely gone) but operators should be aware. No silent recovery path; identity loss is loud and visible.

#### AV-80: Registry Rate Limit Stalls Attestation

**Attack surface (availability)**: A registry host answers 429 (rate limited), by load or by choice, and an attestation waits on it past its budget, so a node starts with lower levels than it would otherwise meet. A caller that attests often also spends its own allowance at a host by asking again what the host has just answered.

**Primary mitigation**: `ResilientRegistryClient` keeps a cooldown per host, raised by that host's 429 (to its `Retry-After`, else one second, one hour at most). A race leaves out a host still cooling and never sleeps on one, so one host's 429 does not hold back a host that answers. When every host is cooling, the call returns `VerifyError::RateLimited` at once with the shortest remaining cooldown. The cooldowns are kept for the process, not for one client, so they hold from one attestation to the next (each attestation builds its own client). A read that ended "not found" is kept the same way for five minutes and answered with no host asked. The primary host is asked alone for half a second before the fallbacks, so a read it answers costs one request.

**Residual**: When every host is cooling, the registry-backed checks (Level 1 without a `HostBuild`, Level 4) get no registry answer for that attestation. A manifest registered in the last five minutes can read as not found to a process that asked before it landed, which leaves a level unmet and grants nothing. An OK answer is not remembered, so each attestation asks each read once more. The trust root depends on no host (AV-3).

---

### 3.7 Multi-Instance Cohabitation — multiple CIRISVerify instances on one host

#### AV-14: Cross-Instance Keyring Contention

**Attack surface (mostly operational, adversarial in worst case)**: Multiple CIRISVerify instances coexist on one host, racing on shared keyring/HSM state. Three deployment shapes produce this:

1. **In-process cohabitation** — two `.so` files loaded into one Python process (e.g., `CIRISPersist` bundles `ciris-verify-core` at compile time; the same process also imports the `ciris-verify` PyPI wheel which carries another copy of the FFI). Each `.so` has its own `static OnceLock<...>` globals — Rust-level state is NOT shared.
2. **Same-host different-process** — agent and persist running as separate daemons on one box, both using the same keyring alias.
3. **Misconfigured deployment** — multiple agent worker pods scaled out against shared persistent storage without an orchestrator.

In all three, the **store behind the signer is the actual serialization point**: TPM via `/dev/tpm0` (single-tab, multiplexed in-kernel or via `tpm2-abrmd`), Apple Keychain via `securityd` daemon, Android Keystore via Binder IPC, and on a host with none of them the key files of the software tier. Verify uses no D-Bus Secret Service on Linux and opens no D-Bus connection. Multiple Rust signer instances are clients of those daemons or readers of those files; concurrent reads serialize cleanly. One race window remains in our caller code:

- **Key-creation TOCTOU**: process A reads "no key for alias", calls `generate_key()`. Concurrently B does the same. Backend rejects the second create on Android Keystore (`KeyStoreException`) and races on TPM persistent-handle allocation. On Apple platforms a key is created only where the keychain answers `errSecItemNotFound` (or, without the entitlement, in a home that holds no encrypted files; any other status is `StorageFailed`), creation is serialized within one process (`keychain::creation`), and on macOS a new home has its own wrapper keys; two processes creating in one home at once are not serialized against each other. A key file of the file-backed tiers (the software signer's key, the software blob store's master key, the TPM plugin signer's blob and the TPM plugin store's seal file) is created exclusively (`storage::durable::create_private`): of several creators, in one process or in several, one creates the file and the others read it. A blob written through `SecureBlobStorage::store` replaces what is there, so a secret minted into a blob is minted in turn (`storage::durable::mint_turn`, since 27.4.0): the sealed Ed25519 seed and the sealed ML-DSA-65 seed (`open_or_create`, `adopt`) and the wallet seed (`get_wallet_seed`). A caller that finds none takes an exclusive lock on a file beside the secret, looks again, and only then mints and stores; of several callers, in one process or in several, one mints and the others open what it stored. Before 27.4.0 each caller kept the seed it minted and the later write was the one stored, so a caller could sign under a key no restart would open. The lock orders this crate's own minters and stops no other program; on a system without file locks only minters in one process are ordered. The transport identity (`TransportIdentityKeystore::generate_and_store`) writes what it generates over what is there: whether to generate is its caller's decision, and two callers that both decide to are not ordered.

The agent's own key (`MutableEd25519Signer`) is made, sealed, imported and deleted in turn since 27.5.0. Where the system has no file locks only threads of one process take turns; a key file is then still created only once, and two processes that seal a new key at the same moment are not ordered. A signer that holds no key looks at the disk again on each use, so it finds one that another process made. A signer that holds a key keeps it until it is opened again, also where another process replaced or deleted that key.

The adversarial worst case: an attacker who controls one of the cohabiting processes calls `delete_key()`. The other process signs on with the key it has in memory, and the next start finds none and makes another. The operator may not realize that the deletion was hostile.

**Primary mitigation**: When CIRISPersist is in the stack, persist's `Engine` holds the verify Engine — there's structurally one verify instance per process and the contention surface vanishes by construction. The dominant production pattern is "persist is the interface to verify" (see `docs/HOW_IT_WORKS.md` "Cohabitation — When Persist Is the Interface"); higher layers go through persist's API rather than instantiating their own verify Engine. AV-14's race windows describe a multi-instance pattern that doesn't occur in a persist-bearing stack.

In verify-only stacks (registry, sovereign-mode dev, simple CLI tooling), there's structurally one consumer — single process, single instance, no race possible.

**Secondary**: serialization in the store behind the signer (TPM via `/dev/tpm0`, Apple `securityd`, Android Binder, the software tier's key files) closes the **read** path universally — even in the unusual multi-consumer-without-persist case, concurrent reads serialize cleanly. PoB §3.2 single-key-three-roles enforces same-alias semantics: two instances with the same alias are the *same identity*, not competing identities.

**Residual (open, only in verify-only multi-process stacks without an external bootstrap step)**:
- Cold-start key-creation race window in the uncommon multi-consumer-without-persist pattern (e.g., HA replica set running multiple verify-only processes against shared persistent storage), for what is not created once above: a key a hardware backend creates itself (a TPM persistent handle, an Android Keystore key, an Apple keychain key across two processes) and the transport identity. The file-backed key files, the sealed seeds and the wallet seed are created once (the key-creation paragraph above). Fix paths: (a) add persist to the stack — surface vanishes; (b) operator-managed pre-bootstrap (`ExecStartPre=flock`); (c) a verify-side turn around the remaining mutating operations (not implemented; low priority since the pattern is uncommon and avoidable).
- An out-of-process verify daemon is unnecessary: persist's process is the singleton when persist is in the stack, and a verify-only stack has one process.

#### Cohabitation contract (operator-facing)

Authoritative semantics for "is multiple-CIRISVerify-on-one-host OK":

| Pattern | Same alias | Different alias |
|---|---|---|
| Multiple read-only instances | ✅ Safe — OS serializes; same identity by PoB §3.2 | ⚠️ Conceptually wrong — two identities claiming one role |
| Multiple instances racing on key creation (cold-start) | ⚠️ Race window across processes — backend may reject, may corrupt marker | ✅ No contention but breaks single-key-three-roles |
| Mid-runtime mutation (delete, rotate, recover stale marker) | ❌ Unsafe — caches diverge; surface `HardwareNotAvailable` storms | ⚠️ Same as above; affects only the mutating instance |

**Recommended deployment posture:**
- Cold-start serialization: don't race two processes through a fresh-deployment key-creation phase. Use a deploy-time advisory lock (e.g., systemd `ExecStartPre` with a `flock` against a known path) to ensure the first process completes the create-or-load phase before the second starts.
- Same-alias for same identity: if your host runs both an agent AND a persist daemon, both should use the same alias to consume the same identity (PoB §3.2). Different aliases = different identities = federation confusion.
- Mutation operations only from one process: pick an "owner" process for `generate_key`, `delete_key`, marker recovery. Other instances are read-only consumers.

---

### 3.8 Federation Crypto Authority — adversary wants to bypass or subvert the symmetric / KDF / MAC / RNG surface

Threats on `ciris-crypto` as the federation-wide crypto authority: the AES-256-GCM AEAD, KDF (PBKDF2-HMAC-SHA256 + HKDF-SHA256), HMAC-SHA256, and `OsRng`-facade modules.

Federation policy: every CIRIS primitive that needs symmetric crypto, KDF, MAC, or random bytes routes through `ciris-crypto`. Direct dependencies on RustCrypto crates (`aes-gcm`, `hkdf`, `pbkdf2`, `hmac`, `getrandom`) from downstream consumers are policy violations — the audit point exists so violations are tractable.

#### AV-35: AES-GCM nonce reuse with same key

**Attack surface (catastrophic class)**: GCM is a counter-mode AEAD. Nonce reuse with the same key allows an adversary observing two ciphertexts under the same `(key, nonce)` to: recover the XOR of the two plaintexts (immediate confidentiality break), recover the GCM polynomial-MAC authentication key `H` (full forgery capability for that key going forward).

The library does NOT detect or prevent reuse. The federation's threat model assumes well-behaved callers (the audit point centralizes nonce-management code review at the consumer side, not at the library boundary).

**Primary mitigation**: spec'd policy in `aes_gcm.rs` module docs — caller MUST use random nonces (12 bytes from `ciris_crypto::random::fill`) or strict per-key counter. Random nonces give a ~2³² messages-per-key birthday bound (NIST SP 800-38D §8.3); counter nonces require strict per-key persistent state.

**Secondary**: federation incident channel — observed nonce reuse is reported as a key-compromise event, triggering rotation. Same-host process boundaries should not share AES keys (per AV-14 cohabitation contract: same alias = same identity, so same key — but symmetric keys derived from per-secret salts are different per row, so reuse only matters within a single secret's lifetime).

**Status**: ⚠ Open at the library layer (caller-managed); ✓ Policy documented.

#### AV-36: PBKDF2 iteration count too low

**Attack surface**: A captured PBKDF2 ciphertext + salt allows offline brute-force of the master password. The cost is `iters × hash_ops` per guess; too-low `iters` shifts the cost into adversary-feasible range. OWASP 2026 recommends 600,000 PBKDF2-HMAC-SHA256 rounds.

**Primary mitigation**: the library rejects only `iters = 0` (`CryptoError::KdfParameter`); any count of 1 or more is accepted. The count is the caller's: CIRISPersist's software-master mode uses `iters = 100,000`, matching CIRISAgent's `ciris_engine/logic/secrets/encryption.py`.

**Secondary**: a master derived with `derive_symmetric_key` (HKDF from a sealed seed, AV-41) has no password to brute-force; only password-derived software masters are exposed to this AV.

**Status**: 🟡 Open at the library layer (caller-managed): no floor is enforced; the 100k convention callers use is below OWASP's 600k recommendation.

#### AV-37: HKDF context confusion (cross-domain key reuse)

**Attack surface**: Same `(IKM, salt)` used to derive keys for different purposes via colliding `info` strings → key reuse across protocol domains. An adversary who compromises one domain's encryption key can decrypt the other domain's ciphertexts if the keys are identical.

Concrete instance: if persist derives an AES-GCM key with `info = b"ciris-secret"` and an HMAC key with `info = b"ciris-secret"` from the same master, both keys are identical bytes. AES key compromise via cryptanalysis (theoretical) → MAC forgery (immediate).

**Primary mitigation**: federation namespacing convention — `info = b"ciris-<purpose>-v<n>"` where `<purpose>` is unique per cryptographic role and `<n>` is the format version. CIRISPersist documents its info strings in `secrets/encryption.py`. The convention is also the migration knob — bumping `<n>` rotates the derived key family without rotating IKM.

**Secondary**: code review at PR time + cargo-deny lints in downstream consumers banning direct HKDF deps (forces routing through `ciris_crypto::kdf::hkdf_sha256` where the convention is documented).

**Status**: 🟡 Open at the library layer (caller-managed); ✓ Policy documented; ⏳ runtime enforcement (info-string registry validator) tracked as future work.

#### AV-38: HMAC key reused as KDF master (cross-protocol attack)

**Attack surface**: A federation primitive uses one root secret as both an HMAC key (for `EncryptedSecretRecord.edge_hmac`) AND as a PBKDF2 master (for software-master per-secret derivation). The two algorithms make different assumptions about key entropy distribution; combining them creates cross-protocol attacks where partial information from one operation leaks into the security of the other.

**Primary mitigation**: federation policy — derived keys per purpose, never reuse roots across MAC + AEAD + KDF. Two-step derivation: root → HKDF-SHA256(root, salt, b"ciris-mac-v1") → MAC key; root → HKDF-SHA256(root, salt, b"ciris-aead-v1") → AEAD key. Downstream cargo-deny configs flag direct RustCrypto MAC/KDF deps that would bypass policy.

**Status**: ⚠ Open at the library layer (caller-managed); ✓ Policy documented + structurally supported via the existing HKDF surface.

#### AV-39: OsRng entropy degradation

**Attack surface**: `getrandom(2)` on Linux blocks until the kernel CSPRNG is seeded; on first-boot containers and embedded devices the seed pool can be shallow for the first few seconds. Pre-seeded `/dev/urandom` is theoretically nondeterministic but in practice replays predictable patterns until kernel collection catches up.

**Primary mitigation**: `ciris_crypto::random` wraps `OsRng`, which on Linux/Android delegates to `getrandom(2)` (blocking until seeded), on macOS/iOS to `SecRandomCopyBytes`, on Windows to `BCryptGenRandom`. The blocking semantics on Linux are the kernel's mitigation — `getrandom(2)` waits for `random.fasync_init` rather than returning entropy-weak bytes.

**Startup health-check + fail-secure**: `ciris_crypto::rng_health` runs NIST SP 800-90B startup tests over a fresh 4096-byte `OsRng` draw at process init — a repetition-count test (§4.4.1; catches a stuck source emitting the same value) and an adaptive-proportion test (§4.4.2; catches a source biased toward one value) — and latches a process-global verdict. On failure, every subsequent `random::fill` returns `CryptoError::RngHealthCheckFailed` **without drawing**, so a degraded source (vTPM PRNG seeding bug at boot, embedded low-entropy boot, Dual_EC-class compromise) fails closed: nonce / key / KEX generation errors and the attestation degrades through existing crypto error paths instead of silently emitting weak material. The FFI runs the check at `ciris_verify_init` (after logging is wired, so the verdict reaches logcat / Console). This addresses FEDERATION_THREAT_MODEL §3.3 Gap H. Key generation in `ciris-crypto` and everything the keyring draws (keys, seeds, salts, nonces, challenges) honour the latch. It is detection + fail-secure, not prevention — it catches the degradation classes an SP 800-90B startup test can catch, not a subtle in-range bias.

**Secondary**: deployment guidance — containers should include an `ExecStartPre` that reads from `/dev/random` (the blocking variant) or uses `--random-source` mounts to inherit host entropy. Embedded targets get hardware-RNG mixing once we have a concrete embedded consumer (none today; CIRIS deployment targets are server / mobile / desktop).

**Status**: ✓ Mitigated for primary deployment targets (server / mobile / desktop on platforms with a maintained kernel CSPRNG), with the SP 800-90B startup health-check and fail-secure latch; 🟡 further hardening (independent hardware-entropy mixing, FIPS-mode draw path for FedRAMP/CMMC, per-platform CSPRNG-identity attestation) tracked if/when embedded or compliance targets surface.

#### AV-40: Federation-policy violation (bypassing ciris-crypto)

**Attack surface (process-level)**: A consumer reaches into RustCrypto crates directly (`aes-gcm`, `hkdf`, `pbkdf2`, `hmac`, `getrandom`) for primitives that ciris-crypto already provides. This bypasses the federation's audit point — vuln assessment, KAT vector locking, error-variant standardization, and policy convention all happen at the ciris-crypto boundary; direct deps escape.

**Primary mitigation**: CIRISVerify is the federation crypto authority; consumers MUST go through it. `cargo-deny` config in downstream `Cargo.toml` bans the direct deps:

```toml
[bans]
deny = [
    { name = "aes-gcm", wrappers = ["ciris-crypto"] },
    { name = "hkdf",    wrappers = ["ciris-crypto"] },
    { name = "pbkdf2",  wrappers = ["ciris-crypto"] },
    { name = "hmac",    wrappers = ["ciris-crypto"] },
]
```

**Secondary**: PR-time review — federation primitives' Cargo.toml is reviewed for "does this dep belong here." A new direct RustCrypto dep is a red flag.

**Status**: 🟡 Convention; ⏳ CI-side enforcement tracked as future work once we have a federation-wide cargo-deny baseline (today each repo has its own).

#### AV-41: Hardware-bound master derivation gap

**Attack surface**: Mobile keystores (Android, iOS Secure Enclave) do not expose HKDF as a keystore primitive, so a symmetric master cannot be derived inside the hardware. The seed sits in process memory long enough to feed HKDF, then is zeroed. The window between "seed in memory" and "zero" is a residual surface (heap dump, debugger, OOM core dump).

**Primary mitigation**: `ciris_verify_core::keys::derive_symmetric_key(storage, key_id, context)` derives a 32-byte key by HKDF-SHA256 from a seed held in `SecureBlobStorage` (TPM-sealed, Secure Enclave, Android Keystore, or the software-sealed fallback). The seed is sealed at rest; the loaded seed and the derived key are `Zeroizing` on every exit path. `context` domain-separates derived keys (AV-37).

**Secondary**: persist's password-derived software-master mode uses `kdf::pbkdf2_hmac_sha256` + `kdf::hkdf_sha256` with caller-managed master lifecycle; the derived per-secret key never goes back to disk in cleartext.

**Status**: 🟡 Seed sealed at rest; derivation is in software (seed transiently in memory) on every platform.

---

### 3.9 Federation Transport-Identity Binding — adversary wants to intercept mesh traffic addressed to another federation key

#### AV-42: Spoofed transport-identity ↔ federation-key binding

**Attack**: Mesh transports (Reticulum) address peers by a *transport identity* — `hash(x25519‖ed25519)` — distinct from the federation Ed25519 `key_id` (AV-17 keeps the federation seed out of the transport process). A sender calling `send(key_id=K, …)` must resolve `K` to a transport identity. An unauthenticated mesh *announce* (`key_id → destination`) is trust-on-first-use: any peer can announce `key_id=K` paired with its own destination, and a sender routes K's envelope to the adversary — interception (the envelope is still sender-signed, so the adversary cannot forge a reply K would accept, but it *receives and decrypts* the bytes, and legitimate delivery is denied).

**Primary mitigation**: the binding is a signed member of the key's `identity:occurrence` row (CC 3.3.6.2). `transport_destination` (the two Reticulum public keys, `app_name`, `aspects` and `destination_hash`) is inside the payload the composite signature covers, so a reader that verifies the row holds an authenticated "K is reachable at T", with no separate attestation artifact. Verify's part is two checks. The edition-2 reader refuses a `transport_destination` that is off its closed shape (`edition2::check_identity_occurrence`). `transport_binding::verify_destination_hash`, which the consumer calls, recomputes the RNS `destination_hash` from the keys, `app_name` and `aspects` and byte-compares it; a mismatch is an unauthenticated announce.

**Removed in 24.0.0**: the envelope form of this binding, `FederationEnvelope` with its `transport_epoch` counter, `TransportEpochGuard` and `EnvelopeVerifyPolicy`. Verify now holds no per-key transport epoch. Refusing a replayed older occurrence is a reading of the rows the admitting store holds (the occurrence's span and its evictions); Verify runs no such check on a destination.

**Secondary**: cold first-contact — before any envelope has been received from K — is rooted against the registry/`federation_keys` directory row for `K`, not trust-on-first-use. One-way broadcast classes (STH gossip, audit broadcasts) route only to already-confirmed transport identities.

**Routing-only bound (finding G)**: the transport binding is **routing information, not provenance**. It confers nothing (see the invariant below): a transport identity addresses a peer and gates no security decision.

**Anti-Sybil bound (finding J)**: longitudinal / S-factor anti-Sybil weight keys **only** off `key_id`. A federation key may present, rotate, or multi-home across many transport identities over time; that churn is invisible to scoring. Counting transport identities as identities would let an attacker inflate apparent peer count — `key_id` is the identity, the transport identity is plumbing.

**Authentication ≠ trust invariant** (federation-wide, `MISSION.md` §1.4): *every federation primitive authenticates origin; none confers trust.* Verifying a signed row proves "this came from key K" and nothing more. A never-before-seen key delivering a validly signed row lands at trust-degree = default-untrusted, zero history. Confirming a transport binding updates the routing table only — it never moves an entity along the trust axis. Trust is a separate, explicit, operator/policy-controlled, default-deny axis (inherited from the CIRISNodeCore trust model).

**Status**: 🟡 Partial in Verify. Verify checks the shape of the signed `transport_destination`, offers the RNS `destination_hash` recompute, and derives the transport identity deterministically (`derive_transport_identity`). The envelope verifier, the transport-epoch anti-rollback guard and the enforcement policy were removed in 24.0.0 and Verify has no replacement for them. Resolving `K` to a destination from admitted occurrence rows, refusing a stale occurrence and enforcing the binding on send belong to the admitting store and the transport (CIRISPersist, CIRISEdge); this document does not assess them.

---

### 3.10 Self-at-Login Device Identity — adversary wants to forge, intercept, or refuse-to-revoke a hardware-rooted login identity

A hardware-rooted login identity is a YubiKey-PIV (Ed25519) + software ML-DSA-65 key pair whose holder signs its own key record. Verify no longer produces any part of it: the signing seam (`self_at_login`), the self-signed key-record producer (`federation_self_record`), the `identity create` flow (`federation_identity`) and the filesystem CEG-object outbox (`ceg_outbox`) were removed in 24.0.0, after `sign_occurrence_revocation` and the other self-at-login ceremony producers in 23.3.3. What remains in Verify is the keyring's token signer and sealed ML-DSA-65 seed storage. The three entries below are kept as the rules a producing or relaying host must follow; this document does not assess a host's implementation of them. A self-signed key record is covered by the existing self-attestation framing (§3.2 AV-8 + the CLAUDE.md fractal-self reading discipline), not a new AV.

#### AV-43: CEG-outbox tampering / spoofed relay

**Status**: Not in Verify. Verify writes no outbox (`ceg_outbox` was removed in 24.0.0); the mitigations below are the draining host's, and Verify provides none of them.

**Attack surface (local file boundary, mostly adversarial)**: a producer drops signed CEG objects as files under `~/ciris/ceg/outbox/<kind>/<id>.json`; CIRISServer drains, verifies, and relays them. An attacker with write access to the outbox directory could (a) inject a forged object, (b) overwrite a pending object, or (c) attempt a path-traversal `kind`/`id` to escape the outbox.

**Primary mitigation**: the outbox is a **transport, not a trust root** — by design CIRISServer re-verifies the bound hybrid signature on every drained object before it calls the substrate, and CIRISPersist is signature-blind (the substrate's merge logic never counts signatures). An injected or overwritten object without a valid bound hybrid signature (Ed25519 + ML-DSA-65) under a directory-pinned `key_id` is rejected at relay — the file drop confers no authority. A self-signed object (a key record) carries its signature inside `body`; a signed-request object carries it in `signatures` (the `x-ciris-*` header mapping).

**Secondary**: whoever writes the outbox must reduce every `kind`/`id` to a single path segment, so that no `..` or separator survives and a traversal `kind`/`id` cannot escape it. Verify's sanitizer (`ceg_outbox::sanitize`) went with the outbox; no code here does this.

**Residual**: filesystem ACLs on the `ciris/` root are the local boundary — an attacker with the user's own write permission can still *delete* a pending object (a local availability denial, not a forgery). The outbox is explicitly not a confidentiality or integrity trust anchor; CIRISServer's signature re-check is.

#### AV-44: Software PQC-half seed extraction (honest hardware-boundary disclosure)

**Attack surface (at-rest key material)**: the "hardware-rooted" federation identity is **hybrid** — the Ed25519 (classical) half is sealed in the YubiKey / Secure Enclave / StrongBox / TPM, and the ML-DSA-65 (PQC) half is a 32-byte seed whose *signing* is software (no token/TPM/SE can perform ML-DSA-65 signing — no PQC HSM exists as of 2026). The threat is extraction of that PQC seed at rest.

Stated honestly rather than overclaimed: "hardware-rooted" means the *classical* owner-binding half cannot be extracted (AV-1 / AV-13 hold for that half). The PQC half's seed is **sealed at rest** when the host takes the ML-DSA-65 half through the keyring's `get_platform_sealed_mldsa65_signer` (`SealedMlDsa65Signer`; Verify itself no longer calls it, since `identity create` is removed): the seed is sealed by the platform secure storage — **TPM-sealed through the runtime-loaded TPM plugin on a TPM host, Secure Enclave / StrongBox on mobile, or a software AES-GCM-sealed blob (derived key) as the fallback — never a plaintext file**. It is fail-secure-CSPRNG-generated (AV-39 latch honored) and unsealed only transiently in memory to sign.

**Primary mitigation**: the hybrid bound-signature property means recovering the PQC seed **alone** does not forge an accepted signature — a forger also needs the hardware Ed25519 half, which is non-extractable. So AV-44 in isolation is a *PQC-downgrade* threat (it removes the post-quantum leg for this identity), not an immediate forgery: it reduces this identity's signatures to classical-only strength until the seed is rotated.

**Secondary**: TPM/SE sealing binds the seed blob to the hardware tier (it cannot be unsealed off-box). On a TPM the seal carries no password and no boot-state policy: it protects a stolen disk and a copied home, and not against another program of the same user, which may have the TPM unseal the seed as this one does (as AV-85 says of the agent's key). Without a TPM (or without the TPM plugin) the seal is a software AES-GCM blob under a derived master key — weaker than hardware, but still not a plaintext seed.

**Residual (open)**: *signing is software* — the seed is unsealed into process memory to produce each ML-DSA-65 signature, so a privileged attacker who can read the live process memory **at signing time** could capture the seed (a much higher bar than reading a file at rest). This is the irreducible boundary until a PQC-capable HSM/token ships; the seed is otherwise hardware-sealed at rest.

#### AV-45: Lost/stolen-device revocation with the compromised key (surviving-key requirement)

**Attack surface (revocation authorization, not propagation)**: when a device (occurrence) is lost or stolen, the owner revokes it (CEG §11.7.1 Option-A forward-secrecy removal; verify's earlier producer `sign_occurrence_revocation` was removed in 23.3.3, so the producer is the client's). The §11.7.4 vouch is single — "the revoking occurrence OR the `identity_key_id`". If the owner's identity has **only one** enrolled key, that key is the stolen one, and there is no *surviving* key to authorize the revocation.

**Primary mitigation**: revocation must be signed by a **surviving** key — a *different* enrolled occurrence or the identity root, never the compromised key. This is the concrete reason the OR-of-N multi-hardware-key redundancy (`UserIdentityKeyset`) is a **prerequisite**, not a nicety. The revocation's composite signature verifies against the *revoker's* key (the edition-2 row reader), so Registry/Server authenticate that the revocation came from a surviving key before writing the row through to Persist (whose merge logic never counts signatures, §5.6.8.13). A producer may permit `revoker == revoked` for a *voluntary* leave, but the stolen-device flow MUST use a different key.

**Secondary**: once authorized, the revocation propagates under the R1 timeliness contract and "most recent observed revocation wins" merge (the AV-4 anti-rollback discipline). AV-45 is the *authorization* half; R1 (FEDERATION_THREAT_MODEL §3.3 Gap A) is the *propagation* half.

**What Verify's key check does with an eviction**: nothing. An `identity:occurrence_revocation` is no input to it (CC 2.6.1.8 step 8): a statement by an evicted occurrence's key still reads as authored by that key. An eviction ends authority, not authorship, and whether such a row has authority is the Kernel's answer, which the caller asks.

**Residual**: an owner who enrolled exactly one key and lost it has no surviving key to revoke with and must fall back to out-of-band recovery — the correct security tradeoff (a single-key identity cannot self-heal), and the standing argument for enrolling ≥2 hardware keys at onboarding.

---

### 3.11 Hardened Link — adversary wants a linked session to run without the link, or the link's state lost, copied or rolled back

The hardened link (FSD-009, feature `link`, no FFI, Python or CLI surface) is a 32-byte secret two devices traded, stepped once per confirmed session (`ciris_crypto::link`), stored as one 78-byte sealed state per peer (`ciris_keyring::link_slot`) and bound into the CC 5.3.3.10 handshake (`ciris_crypto::transit`). FSD-009 is normative. It has not survived outside attack.

#### AV-82: A further key added to an agent

**Attack surface**: an agent may run in several places, each with its own key, and its owner adds the key of each further place by an `identity:occurrence` row (CC 3.3.6, CIRISConstitution rc25). A key so added signs as the agent. Three ways to gain such a key without the owner:

1. **A stolen key of the agent adds a second.** Whoever holds one key of the agent authors an occurrence that names a key of their own, so that revoking the stolen key leaves them a working one.
2. **A stranger claims to be the owner.** Any identity authors an occurrence of class `agent` over the agent's identity and cites a binding of its own making.
3. **A person's record keeps a machine's key alive.** A `user` record states no end. A key whose `agent` record has ended, or is short, also carries a `user` record, and signs on under it.

**What Verify's key check does** (`edition2::keys::KeyRecordDirectory`, step 8 of CC 2.6.1.8; CC 2.6.1.7):

- An occurrence of class `agent` whose author is the agent's own identity adds no key. It is kept, links nothing and refutes nothing, and a statement of the key it names waits.
- An occurrence of class `agent` whose author is another identity binds the key only where the identity is an agent's by its own word, and the reader holds the owner-binding the row cites: its `sub` the agent, its author the occurrence's author, of either machine leaf, with the owner's voice and the cosign of the agent's own key (CC 3.2: an owner's signature alone proves no authority over the agent). The occurrence carries its author's voice and the added key's own. What is not held is waited on by name.
- A `user` or `accord_holder` record gives no term, no role and no self where the key's own word that it is a machine's is in that record's past (AV-84). A key is a machine's by its own word alone: its own record, its own cosign of an owner-binding of either machine leaf, or its own statement over an occurrence of class `agent` that names it. A binding or a row that another party signed over a key types nobody.
- A machine's key is never bound under a person's identity: where the row that binds it is the key's own word, or has it in its past, the answer is `kid_not_of_iss` with the detail `machine_key_under_person`. It lifts only where another row binds the key with no such word in its past. An add of class `agent` that the added key signed is always such a word.

**Residual (open)**:

- **Other classes are the fold's.** The door decides from the row itself. An occurrence that a key of the agent authors with a class other than `agent`, or with none where the row is placed wider than `self`, is a row of an identity's own roster to the door, and it links. That it adds no key under an agent's identity is the Kernel's reading (CC 3.3.6: "whatever class it states or leaves out"). The Kernel through 0.15.0 seats a key from such a row; it reads the author and the class with its added-keys work. Until then way 1 is closed at Verify's door only for a row that states `agent`.
- **Force is the caller's.** The door reads who authored what on the rows held. Whether the cited binding is in force in a statement's past, and whether a statement stands against the binding's end or against an eviction of the key, is the Kernel's answer, which the caller asks. A statement of an added key under a binding that has since ended reads Valid here and has no authority.
- **The cosign rests on the agent's first key.** A holder of that key can cosign a binding by an owner of their own choosing. Two live owners read as no owner in the Kernel; the door does not count owners.
- **A record of a machine's key that states a person's role still verifies as a row.** Where it names the key's machine record, as a renewal does, it gives the key no term and no role. Where it names no such row it covers its instants, so the holder of a machine's key can keep it live that way. That adds no power: whoever holds a key can sign it a further record (CC 2.4.1.1), and only the key's own revocation makes its end final.

#### AV-83: A row that names a key it does not belong to

**Attack surface**: the key check answers Invalid, `kid_not_of_iss`, where a held row that would link a key to an identity fails on what is held, and Waiting where nothing held links them. A row that names a key costs its author nothing. Whoever can hand a reader a row (an occurrence that names an agent and a key, with another class or with nothing cited; a key record that names a predecessor of another identity) could turn the waiting statements of another party's key into refused ones, until the row that links the key arrives. A store that drops refused rows would then lose rows that count the next day.

**Primary mitigation**: a row refutes only what the key itself signed (CC 2.6.1.7: "A row refutes nothing about a key that did not sign it, whoever authored it"). A failed occurrence or a failed rotation record counts against a key only where that key's own signature over the row verifies, checked under the key's own bytes (`KeyRecordDirectory::own_word`). The row's author is asked nothing. Through 27.3.0 a row the key had not signed could refute it.

The same holds of a statement that names a key as its signer and was signed by somebody else. It is no voice of that key. Where it is all the reader holds of a voice (a key's own record, either voice of a rotation, an added key's possession), the statement that needs that voice waits on it, as it would without the forgery. Through 27.6.0 a forged record alone made a key read as not valid, and a forged voice in a rotation made the link fail. That could reach a host that files statements before it verifies them, which the directory's `insert` allows; Persist verifies at its door.

The directory keeps only the signed part of a statement. The unprotected header is covered by no signature and no rule reads it (CC 2.6.1.1), so whoever passes a statement on can write there. Through 27.6.0 something malformed in it made a good statement unreadable. So a relay could hide a key's own revocation from a reader that took the row from it alone, and what the key signs after its end read as valid.

**Secondary**: the answer says which refusal it is. `Invalid::KidNotOfIss` is a failed link, lifted by a row held later that links the key, so a store holds such a statement and does not drop it. `Invalid::MachineKeyUnderPerson` (the same token, detail `machine_key_under_person`) says that the row that binds the key binds it in a machine's place under a person (AV-84). It too is lifted by a row held later that gives the key a person's place, so a store holds the statement on either answer.

**Residual**: a key that signs a row which cannot bind it refutes its own statements under that identity until a row that links it is held; that is the key's own doing. A reader that holds no record of a key cannot check its signature, and such a row then refutes nothing.

**Evidence**: `tests/vectors/edition2/key_of_iss_v8.json` (32 cases from an independent generator). Over every published case, a forged copy beside the true statement changes no answer and one in its place refuses nothing (`what_nobody_signed_refuses_nothing`).

#### AV-84: A key that says, later, that it is a machine's

**Attack surface**: a key is a person's or a machine's (`node`, `agent`), never both, and a key's own word types it: a record of itself, its cosign of an owner-binding of a machine leaf, or its statement over an occurrence of class `agent` that names it (CC 2.4.1.1, CC 3.3.6). Any holder of a key can sign such a word at any time and give it any instant. Three uses of it against others:

1. **A person's removed first device.** Every other device speaks as the person through the first device's `user` record and its voice over the row that adds them. If a later word voids that record, one row leaves everything the person's other devices sign unproven.
2. **A person's removed second device.** If a later word makes the device a machine's at every instant, what it signed as the person before its removal stops being the person's.
3. **An agent's first key.** The mirror: a `user` record it signs later makes the agent read as a person, and an agent's added keys are never bound under one.

**Primary mitigation**: a key's kind is read at the row that gives the key its place (the occurrence that binds it, or its founding record) and in that row's past, and nowhere else (`KeyRecordDirectory::machine_at`, `rows_in_past`). A word that row neither is nor has in its past changes nothing there, whenever it is held and whatever instant it states. A row's id covers what the row names, so no later row can enter its past. A `user` record is read the same way: it gives a self, a term and a role unless the key's word is in that record's own past. A row of a person's own list is read by the added key's word alone: a word of the person's first device in that row's past changes nothing there.

**The rule and the tagged text**: the kind of a key is read at the row that places it: the key is a machine's there only where that row is the key's own word, or has it in its past. That is a ruling of the Constitution's session of 2026-12-31 (UTC), derived from the text and ahead of its next edition; the steward may still overturn it. The tag `v1.0-rc25` states the earlier rule, "A key's type is what any record of it that the reader holds states" (CC 2.4.1.1; the ledger row "A key's kind across its records", CC 8.3.4). Verify departs from the tagged text here on purpose.

**Secondary**: where no held row binds the key under the identity, a word disproves nothing and the statement waits. Every answer is the same in any order of arrival (`tests/vectors/edition2/key_of_iss_v7.json`, 45 cases from an independent generator).

**Residual**:

- **The past is read as far as it is held, never further.** A row the caller gave the directory by no input ends the walk, and `prev`, `further_prev`, `answers` and `trusted_through` are not walked. What is missed errs to a person's place, so a machine's key bound under a person may link at Verify's door. What a row counts for is the Kernel's reading.
- **A roster row need not name the key's machine record.** One that binds a node's key under a person and names no word of it links at the door. The producer's refusal to write such a row is what keeps it off.
- **A word signed first still counts.** A key placed by a row that names its word is a machine's there; that is the rule and not a fault.
- **Releases 27.0.0 to 27.4.0 are affected** in use 2, and 27.4.0 in use 1. A store that dropped statements on `machine_key_under_person` reads them again only where it still holds them or fetches them.

#### AV-85: The agent's own key lost, replaced or readable at rest

**Attack surface**: the agent's Ed25519 key is its identity. It can be lost with no attacker at all: a start on which the key store cannot be asked (a copy of Verify that has no JavaVM, a locked keychain, a TPM plugin that does not load), or a key store that answers and does not open the key. Code that reads either as "there is no key" makes another one and the identity is gone. And a key that lies in a file can be copied by whoever reads the file.

**Primary mitigation** (`ciris_keyring`'s `agent_key` module, one set of rules on every platform):

1. Whether a key is here is read from the files and asks no key store. Where one is here and does not open, no call makes another: `has_key` answers yes, `generate_key`, signing and the attestation export fail, and the full attestation reports `key_type: none` with an error. A key file that is no key, cannot be read, or is a link to a file that is not there counts as a key that does not open.
2. A sealed key that does not open is left as it is, and each later use asks again.
3. Only an import, which a caller asks for with the key in hand, replaces a key. A sealed one gives way only to one that was sealed, opened again and written; an import that cannot be sealed in its place is refused, and so is one that can be neither sealed nor written. If the earlier one did not open, a copy of its files is kept (`.unreadable`). A break at any point leaves a home that holds a key. A key that is made or taken from an earlier place replaces none.
4. The key is sealed by default: by the TPM on Linux and Windows where the plugin reaches one, by the Android Keystore, by the Secure Enclave or the macOS keychain. A key found in a plain file is sealed as the same key.
5. A seed that is made once (the agent's key, the sealed Ed25519 and ML-DSA-65 seeds, the wallet's, the transport identity, a named key) is written durably where the medium can: flushed, renamed into place, and the directory flushed (`storage::store_lasting`). A power cut leaves the old file or the new one. A plain key file that nothing can be renamed over, such as one mounted into a container on its own, is written in place.
6. A directory that is there and cannot be listed is an error and not a new home (`storage::tier_in_use`), so no second identity is made beside keys that were not seen.
7. The TPM plugin runs in this process and is handed the key to seal, so it is loaded from one place: the absolute path in `CIRIS_TPM_PLUGIN`, else beside the executable on Windows, else by its name through the loader's configured directories on Linux. The working directory is never searched, nor is `PATH` on Windows for the plugin's own libraries.
8. The plain file goes only on request, with the caller's word that the person has saved a recovery copy, and only where the sealed key opens from disk and is the key in the file (`remove_plain_key_file`).
9. A recovery copy (`ciris_keyring::recovery_copy`) holds the agent's key and nothing else. It is AES-256-GCM under Argon2id (RFC 9106: 64 MiB, 3 passes, 4 lanes, a fresh salt) of a password of at least 12 characters; the cost, the salt and the public key are authenticated with the key. A reader takes one format, refuses a cost that would exhaust it, and tells a damaged file from a wrong password.
10. An import from a copy replaces another key only when told to, and touches nothing but the key. Where the home's key is the copy's and does not open, it is taken back without a question, and what did not open is kept beside it.

**Secondary**: where a sealed key does not open and the plain file holds the same key, that one is used and reported as software; which key is sealed is known from its public key, noted beside it. A plain file with another key is never used in its place. A recovery copy of the sealed key is taken back also on a machine that cannot open the sealed one. `storage_mode`, `hardware_backed` and `ciris_verify_agent_key_status` state where the key in use is and not what the platform could do.

**Residual**:

- **The key is in memory while the process runs.** Sealing protects the key at rest. On Android the Java array a key passes through on its way into or out of the Keystore's cipher is overwritten after use; the cipher's own buffers are not reached. Whoever reads the process's memory has it, and whoever may use the TPM as this user can have it unseal the key: the seal carries no password and no boot-state policy.
- **A sealed key is bound to its machine.** It is lost when the TPM is cleared, the machine dies or the home moves, unless the person made a recovery copy. Verify does not make one on its own; the host has to ask.
- **A recovery copy is as strong as its password.** Whoever has the file can try passwords for as long as they like; Argon2id makes each try cost 64 MiB and a fraction of a second. Verify checks the length and nothing else of a password. A lost password is not recoverable.
- **A copy is the identity.** Two machines that took the same copy are one agent to everybody else, and nothing in Verify notices.
- **Keys stored under a name** (`store_named_key`), the platform key and a wallet seed that an earlier release left in the home are not in the copy.
- **The plain file stays until it is removed on request**, and removing it does not overwrite its bytes on the medium.
- **The two files can hold different keys**: after an import, or where an earlier release imported or deleted a key in the plain file alone. The sealed one counts, the log says so, and `plain_key_file_matches` is false.
- **A home an earlier release sealed has no note of its public key** until the sealed key opens once under 27.5.0. Until then the plain file does not stand in for it, and the agent signs again when the key store answers.
- **`CIRIS_KEY_PATH` names a file outright** on Linux and Windows. A sealed key in the home is then not looked at, and a named file that is not there is a home with no key.
- **Another user's key file is not sealed** (Linux), so a start as root does not lock the agent out of its own home. Its key stays in the file.
- **An earlier release finds no key** in a home whose key is sealed by the TPM and whose plain file is gone, and makes another.
- **Whoever sets this process's environment or may write beside its executable chooses the TPM plugin**, and the plugin sees the keys. Its ABI version is checked and its origin is not.
- **A process that knows no home keeps its keys in the working directory** (no `CIRIS_DATA_DIR`, and none of the system's). There, and for a home without a key, an `agent_signing.key` in the working directory is taken as the agent's (#434).
- **Whoever can write to the home can delete the sealed key.** The next start then makes another; a deletion is not told from a first start.
- **Releases through 27.4.1 are affected on Android.** Where the copy of Verify in use has no JavaVM, the first call that needs a key (an attestation) deletes the sealed one and makes another, and so does every later start.

#### AV-86: A byte stream on a link read, altered, cut short or replayed

**Attack surface**: two nodes send byte streams (files, long messages, pictures of a call) beside the sealed frames of a link. Under the carrier's encryption alone they rest on a classical exchange, so whoever records them can read them once that exchange is broken, and a relay that holds the carrier's key can change them.

**Primary mitigation** (`ciris_crypto::transit::link_stream`, CC 5.3.3.10 E1): each stream is sealed under a key of its own, from the hybrid handshake's direction key, the link id and the carrier's number for the stream. Phase, link and number are in the associated data. The last record is marked in its nonce, so a stream that was cut short never counts as whole. A record that is altered, out of order or of another stream closes the link. A sender seals under a number once, whatever number the carrier gives it, so a carrier cannot make it repeat a nonce.

**Secondary**: the carrier key (`link_carrier_key`), from the same handshake, is for the carrier's own packets. Where the host gives it and the carrier puts every packet of the link under it, stream numbers, offsets, acknowledgements and a stream's end are under the hybrid exchange too. Verify derives the key and cannot see what the carrier puts under it.

**Residual**:

- **The receiver keeps no stream numbers.** A stream given to it twice opens twice. That a number comes once on a link is the carrier's to keep, under the carrier key. A host opens no stream before both ends have that key, and uses no carrier that would run one without it. What a stream carries is safe to receive twice, or says which it is.
- **One sender for each link.** A second `LinkStreamSender` made from the same keys knows nothing of the first one's numbers and could repeat a nonce. The host makes one, for the life of the link.
- **Not hidden:** the time, length and header of each packet, and what goes out before there is a key.
- The construction has been read by its authors and by Verify. It has not survived outside attack.

#### AV-79: Link downgrade, or loss, copy or rollback of the stored link state

**Attack surface**: a session with a peer this end holds a slot for completes without the link; or the stored state is lost, copied to a second live secret, or replaced by an older one.

**Primary mitigation**: An initiator that offered the link has no path to keys without it (`InitiatorOffer::finish` refuses a `msg2` with no link flag, `TransitError::LinkRequired`, and `h3` covers the flag and `f_r`); `ResponderOpened::require_link` and `answer_link` refuse a `msg1` with no offer. The one answer without the link takes a `NoSlot` token, which `link_slot` hands out only where it holds no slot for the peer. `LinkSlots::open` takes an exclusive, non-blocking lock on the store's directory and a slot gives out one hold at a time (`Busy`); a store whose directory was renamed or replaced refuses every write on Unix (`StoreMoved`). `LinkAttempt::settle` writes the new state durably (`SecureBlobStorage::store_durable`) before the session key or a reply leaves the keyring; if the write fails nothing is released and the state is loaded again from the store. A damaged or unreadable slot is reported as that, never as absent. No call returns the stored state or the value. An end one to four steps behind catches up.

**Secondary**: Proofs are compared in constant time; the value, intermediate keys, the session key and every saved state are zeroized; the session part denies panics by lint and draws fresh bytes from the health-latched RNG.

**Residual (caller rules, FSD-009 §8)**: a build that links the slot store MUST NOT call `NoSlot::for_a_build_with_no_slot_store()`, nor `Responder::accept` or `Initiator::start`, for a peer it holds a slot for; the transit module cannot see a slot and raises no refusal there. The store's directory must be in no backup and no sync, and must not be handed to other code: an older state put back whole is not seen. The host must not fork without exec while a store or a hold is alive. Only a refused flush is detected by the durable write; copies an operating system or storage makes are outside the module (FSD-009 §9.2).

---

## 4. Mitigation Matrix

| AV | Attack | Primary Mitigation | Secondary | Status |
|---|---|---|---|---|
| AV-1 | Code fork / license-check removal | Hardware-bound key signs the caller's nonce; no licence honoured until CC 4.4.3.34 | Debugger/hook detection at start; Level 1 at attestation | ✓ Mitigated |
| AV-2 | Runtime modification | Debugger/hook detection at start (caps at COMMUNITY); Level 1 compares the running module at attestation | Platform integrity checks | 🟡 Partial — Level 1 rests on the registry's unsigned manifest or the host's report (AV-5, AV-78) |
| AV-3 | Endpoint spoofing / trust-root substitution | Edition-2 genesis baked in the binary, read under the baked holder thumbprints; each host read on its own; a second Valid first bundle = fork, no root; later bundles reported, not acted on (CC 5.3.4, 2.6.1.11) | TLS (availability/confidentiality only) | ✓ Mitigated; residual: every holder key can force a fork (denial); a later bundle needs a release |
| AV-4 | Replay after revocation | Challenge nonce; quorum-signed `federation_revocations` rows; trust root not rollbackable; no licence honoured until CC 4.4.3.34 gate | Transparency log | ✓ Mitigated; residual: revocation propagation (R1) |
| AV-5 | MITM attestation | Device-key signature over the caller's nonce, ML-DSA-65 (per-process key) bound over it; edition-2 data composite-only | Remote attestation proof export | 🟡 Partial — the signatures prove possession of the device key for the request; Level 1 / Level 4 inputs from the registry are unsigned |
| AV-6 | Emulator/debugger interception | Platform integrity checks (cap at COMMUNITY) | Debugger and hook detection at start | 🟡 Partial: finds common tools, not one that hides |
| AV-7 | Ephemeral identity storage | `HardwareSigner::storage_descriptor()` + boot-time logging | `--strict-storage` consumer flag, ephemeral-path heuristics | ✓ Mitigated |
| AV-8 | Cross-primitive identity confusion | Primitive discriminant inside hybrid-sig canonical bytes; per-primitive trusted-pubkey lookup; edition-2 grant names its `projects` | Key records read by `KeyRecordDirectory`, composite-only; what is not held waits | ✓ Mitigated |
| AV-9 | BuildManifest write-without-read | The build is the pipeline's own signed edition-2 row (`register-edition2`, `register-builds.yml`) | Release artifact `signed-build-manifests.tar.gz` | 🟡 Partial — Level 1 without a `HostBuild` still reads the registry's unsigned manifest |
| AV-10 | Stale hardware-marker lockup | Stale markers detected and cleared; `HardwareNotAvailable` surfaces the recovery path | Operator runbook for marker deletion | ✓ Mitigated |
| AV-11 | Sigstore OIDC token theft | OIDC identity binding via `${workflow}@${ref}`; release notes include expected signer | Pipeline-signed build row (key in a main-only environment) is a second trust path | 🟡 Partial — no continuous Rekor-monitor (§10 gap #2) |
| AV-12 | Maintainer compromise / XZ-style | AGPL-3.0 source review; `cargo-audit` + `cargo-deny`; hybrid sig | None — a compromised maintainer signs both halves | ⚠ **Open** — no release two-person-rule, no SBOM, no reproducible builds (§10 gaps #3-#5) |
| AV-13 | TEE.fail / DDR5 bus interposition | Assumption §6.4 (no physical access); SoC vuln detection reported (`hardware_trust_degraded`), cap is the consumer's | HSM-anchored signing keys (FIPS 140-3 L3+) for production roles | 🟡 Mobile/SoC covered; server-class TEE attacks not modeled (§10 gap #7) |
| AV-14 | Cross-instance keyring contention | Persist-as-interface: one verify instance per process in persist-bearing stacks; OS-daemon serialization on reads | Cohabitation contract; same alias = same identity (PoB §3.2) | ✓ Surface absent in persist-bearing stacks; 🟡 multi-process verify-only stacks need operator pre-bootstrap |
| AV-35 | AES-GCM nonce reuse with same key | Caller-managed nonce policy (random 96-bit via `random::fill` or strict per-key counter), documented in `aes_gcm.rs` | Observed reuse triggers key rotation | ⚠ Open at library layer (caller-managed); ✓ policy documented |
| AV-36 | PBKDF2 iteration count too low | `iters=0` rejected as `KdfParameter`; the count is the caller's (100k by convention) | Seed-derived masters (`derive_symmetric_key`) skip PBKDF2 | 🟡 Open at library layer (caller-managed); no floor enforced; 100k convention below OWASP 600k |
| AV-37 | HKDF context confusion | Namespacing convention `info = b"ciris-<purpose>-v<n>"` | cargo-deny bans on direct hkdf deps downstream | 🟡 Open at library layer (caller-managed); no runtime info-string registry |
| AV-38 | HMAC key reused as KDF master | Derived keys per purpose via HKDF | cargo-deny bans on direct hmac/kdf deps | ⚠ Open at library layer (caller-managed); ✓ policy documented |
| AV-39 | OsRng entropy degradation | `ciris_crypto::random` over `OsRng`; SP 800-90B startup health-check + fail-secure latch honoured by all key generation | Container/embedded entropy guidance | ✓ Server/mobile/desktop covered; 🟡 FIPS-mode + embedded hardening not done |
| AV-40 | Bypassing ciris-crypto with direct RustCrypto deps | ciris-crypto is the crypto authority; cargo-deny `[bans]` downstream | PR-time review | 🟡 Convention; no federation-wide cargo-deny baseline |
| AV-41 | Hardware-bound master derivation gap | `derive_symmetric_key` HKDF from a sealed seed, `Zeroizing` on every path | Password-derived software-master mode | 🟡 Seed sealed at rest; derivation in software |
| AV-42 | Spoofed transport-identity ↔ federation-key binding | `transport_destination` signed inside the `identity:occurrence` row; shape check; RNS dest-hash recompute | Stale-occurrence refusal and enforcement are the admitting store's and the transport's | 🟡 Partial in Verify: no transport-epoch guard, no enforcement policy |
| AV-43 | CEG-outbox tampering / spoofed relay | Outbox is transport, not trust root — the draining host re-verifies every drained object; Persist signature-blind | The writer reduces `kind`/`id` to a single path segment | Not in Verify: Verify writes no outbox; the rule is the draining host's |
| AV-44 | PQC-half seed extraction | Hybrid bound signature: the ML-DSA-65 seed alone cannot forge; seed sealed at rest (TPM plugin / SE / StrongBox; software AES-GCM fallback — never plaintext); CSPRNG latch | TPM/SE seal binds the seed to the hardware tier | ✓ Sealed at rest; residual: signing is software — no PQC HSM exists |
| AV-45 | Lost/stolen-device revocation with the compromised key | Revocation MUST be signed by a surviving key; OR-of-N keyset; composite signature verified against the revoker's key by the edition-2 reader | R1 propagation + "most recent revocation wins"; authority of an evicted key's rows is the Kernel's | ✓ Mitigated (authorization); residual: single-key identities have no surviving revoker; Verify's key check reads an evicted key's statements as authored |
| AV-46 | Relayed build-attestation bundle | None in Verify: Verify has no presenter-binding verifier | Local only: `running_build` compares this process's own module (AV-78) | Not in Verify. Nothing here binds a presenter's key to a build it runs |
| AV-47 | **Lifted device attestation** | The attested key MUST equal the caller-pinned key (`AttestedKeyMismatch` / `KeyIdMismatch`) | Challenge binding — Android `attestationChallenge` (or explicit `GenerationOnly` policy, reported as `challenge_checked`), Apple `nonce = sha256(authData ‖ sha256(challenge))` | ✓ Mitigated (Android, Apple, TPM EK, YubiKey PIV); exercised end to end against mock vendor roots. The iPhone's device check reads the App Attest object in Verify before the registry host is asked, and both must pass; the Play Integrity verdict stays the registry host's unsigned word (`checked_here` false) |
| AV-48 | Over-claimed hardware class | `refutes(claimed_class)` fires iff the peer claimed *stronger* custody than the chain measured | Verify emits measurements, consumers gate; absence is never a failure | ✓ Mitigated. Weight refutations heavily, passes lightly, absence not at all |
| AV-49 | Unconstrained trust anchor | **CoTS-shaped store** (`trust_anchor_store`, `draft-ietf-rats-concise-ta-stores`): `resolve(purpose, environment)` requires **both** to match | Fail-closed on omission; baked anchors digest-pinned and checked on load; every certificate above the leaf must be allowed to issue (`trust_anchor_store::check_issuers`: cA=TRUE for Android, App Attest and TPM EK, and on the YubiKey chain where a certificate states its constraints; pathLenConstraint enforced; keyCertSign where keyUsage is present). One walk serves all four (`attestation_chain`). It reads no clock and no network: dates and a list of revoked certificates are checked where the caller gives them (`verify_*_anchored`), and the result says which were, and how the root was come by. An App Attest environment Apple does not document is refused | ✓ Mitigated; a caller that gives neither accepts an expired or a revoked chain |
| AV-50 | **Delimiter injection in provenance canonical bytes** | None needed in Verify: it produces and checks no JCS or line-oriented provenance bytes, and no accord-invocation preimage; signed data is CBOR deterministic encoding (`cde`, CC 2.6.1), where structure lives in the encoding | — | Not in Verify. Verify produces and checks no delimited provenance bytes |
| AV-51 | **Over-trusted anchor provenance** | `AnchorProvenance` records how each anchor was sourced (`CallerSupplied` < `CommunityAggregated` < `VendorOfficial` < `HardwareValidated`); `resolve_x509_min_provenance(purpose, environment, min)` refuses anything below a caller's bar. The 40 TPM EK roots are `CommunityAggregated` (sourced from Microsoft's `TrustedTPM.cab`, a third party to the TPM vendors) | Sourcing recorded in `docs/TPM_ANCHOR_PROVENANCE.md`; only self-signed roots baked, self-signatures cryptographically verified, expired roots excluded | ✓ Mitigated. A `VendorOfficial` demand yields nothing from the TPM set (asserted by test) |
| AV-82 | A further key added to an agent | An add of class `agent` binds only as its owner's row, under the cited owner-binding with the agent's own cosign; one a key of the agent authors adds none | A person's record that names the key's machine record gives no term | 🟡 Partial — rows of another class a key of the agent authors, and whether the binding is in force, are the Kernel's |
| AV-83 | A row that names a key it does not belong to | A row refutes only what the key itself signed (`KeyRecordDirectory::own_word`) | A failed link and a machine's key under a person are told apart | ✓ Mitigated; residual: a key that signs a row which cannot bind it |
| AV-84 | A key that says, later, that it is a machine's | A key's kind is read at the row that gives it its place and in that row's past (`KeyRecordDirectory::machine_at`) | A word with no placing row held is waited on, never refused | ✓ Mitigated from 27.4.1; residual: the past is read as far as it is held |
| AV-85 | The agent's own key lost, replaced or readable at rest | A key that is here and does not open is kept, and no other is made beside it; sealed by default (TPM, Keystore, Secure Enclave, keychain) | The plain file stands in only for the same key and is reported as software | 🟡 Partial: the key is in memory while the process runs; a TPM-sealed key has no export |
| AV-86 | A byte stream on a link read, altered, cut short or replayed | A key for each stream from the hybrid handshake; phase, link and number in the associated data; the last record marked; a sender seals under a number once (`transit::link_stream`) | A carrier key from the same handshake, for a carrier that puts its packets under it | 🟡 Partial: that a number comes once rests on the carrier, and one sender for each link on the host; has not survived outside attack |
| AV-78 | Host-given build manifest decides Level 1 | Level 1 passes only where the row stands and the running module's file and code match the manifest (`running_build`) | `not_checked` never a pass (iOS reads `not_checked`) | 🟡 Partial — the comparison is Verify's; `stands` is the host's report |
| AV-79 | Link downgrade, or loss / copy / rollback of link state | No path to keys without the link once offered; `NoSlot` only where no slot exists; directory lock, one hold, durable write before release | Constant-time proofs; zeroized state | 🟡 Partial — caller rules (FSD-009 §8): no `for_a_build_with_no_slot_store()` in a slot build, no backup, no fork without exec; not yet reviewed by outside attack |
| AV-80 | Registry rate limit stalls attestation | Per-host cooldown kept for the process; a race skips a cooling host and never sleeps; a "not found" is remembered five minutes | `RateLimited` returned at once when every host cools | ✓ Mitigated (availability); trust root needs no host |
| AV-81 | Substituted installer bytes | Row, blob, chunk manifest and joined bytes checked (`edition2::installer`, `FileCheck`) | `register-installer` requires `--supersedes` or `--no-earlier` | 🟡 Partial — standing is the Kernel's; asking `FileCheck` before serving is the node's |
| Audit | Audit trail tampering | The engine appends verification events to an in-memory Merkle log | Signed heads (`SignedTreeHead`, composite) and witness cosigning exist as library API with no production caller | ⚠ Open in the engine — the log is not persisted and its heads are not signed |

**Status legend:** ✓ Mitigated • 🟡 Partial mitigation, residual tracked • ⚠ Open / planned

---

## 5. Security Levels by Hardware Type

| Hardware Type | Security Level | Max License Tier | Attestation Quality | Key Protection |
|---------------|---------------|------------------|--------------------| --------------|
| Android StrongBox | 5 (Dedicated SE) | Professional | Strong (Google hardware attestation) | Hardware-isolated |
| iOS Secure Enclave | 5 (Dedicated SE) | Professional | Strong (Apple App Attest) | Hardware-isolated |
| TPM 2.0 (Discrete) | 5 (Dedicated chip) | Professional | Strong (EK certificate) | Hardware-isolated |
| TPM 2.0 (Firmware) | 4 (fTPM) | Professional | Moderate (no discrete hardware) | Firmware-isolated |
| Intel SGX | 4 (Enclave) | Professional | Moderate (remote attestation) | Enclave-isolated |
| Android Keystore (TEE) | 3 (TEE-backed) | Professional | Moderate (key attestation chain) | TEE-isolated |
| YubiKey PIV / PKCS#11 (external token) | 5 (Dedicated SE) | Professional | Strong when a custody attestation is presented (slot-9c attestation cert → f9 → pinned Yubico root, FIPS + touch=always → `YubiKey_5_FIPS`) | Hardware-isolated (private key never leaves the token; touch-required presence) |
| Software-Only | 1 (No hardware) | Community ONLY | None (key extractable) | None |

**Critical invariant**: `SOFTWARE_ONLY` devices are permanently capped at `UNLICENSED_COMMUNITY` tier. No license upgrade path exists without hardware security.

**YubiKey PIV note**: the canonical hardware backend for the hardware-rooted federation identity is a YubiKey in PIV mode signing **Ed25519** via `CKM_EDDSA` (`ciris_keyring::pkcs11`) — byte-identical to the software Ed25519 signer, so the token's signature is the Ed25519 half of a CC 2.6.1.7 composite (`ciris_keyring::composite`) like any other. **Firmware ≥ 5.7 is required for PIV Ed25519**; older firmware offers only P-256 PIV (also supported, but Ed25519 is the federation default). The PIV signing slot SHOULD be **touch-required** so each federation signature is a physical-presence ceremony. Custody is proven to a remote verifier by `accord_custody_attestation`: `verify_yubikey_piv_attestation` walks the slot-9c attestation certificate through f9 and any intermediates to the pinned **Yubico Attestation Root 1**, requires the attested key to equal the holder's federation Ed25519 key, and requires the FIPS and touch=always extensions; it returns a `CustodyVerdict`. The PKCS#11 signer reports its own hardware type as `ExternalSecureElement`, independent of any custody attestation. This is orthogonal to AV-44: the token holds the Ed25519 half; the ML-DSA-65 PQC half is a sealed-at-rest seed (TPM/SE/StrongBox, software-sealed fallback).

---

## 5.1 Known Hardware Vulnerabilities

CIRISVerify detects known hardware vulnerabilities that compromise TEE security and reports them through `ciris_verify_get_hardware_info` (`HardwareInfo`: `hardware_trust_degraded`, `limitations`, `should_cap_attestation()`). Neither the licence tier nor the attestation level reads this report: applying a cap is the consumer's. (Every deployment is community today in any case, until the licensure-row gate, CC 4.4.3.34.)

### CVE-2026-20435: MediaTek Boot ROM EMFI Vulnerability

| Property | Value |
|----------|-------|
| Severity | CRITICAL |
| Affected | MediaTek Dimensity 7300, 7200, 1200, 8100, 9000, 9200 (mt6878, mt6886, mt6893, mt6895, mt6983, mt6985) |
| TEE | Trustonic |
| Impact | Physical access can extract Android Keystore keys in <45 seconds |
| Patchable | NO (Boot ROM is burned into silicon) |
| Disclosed | March 12, 2026 by Ledger Donjon |

**Technical Details**: The MediaTek boot ROM contains a flaw in how it handles electromagnetic fault injection (EMFI) during the secure boot process. An attacker with physical access can glitch the chip during TEE initialization to dump the Trustonic TEE's secure world memory, including Android Keystore keys.

**Detection**: CIRISVerify identifies vulnerable chipsets via `Build.HARDWARE` and `Build.BOARD` system properties on Android.

**Mitigation**: Devices with affected chipsets are reported with `hardware_trust_degraded = true` and `HardwareLimitation::VulnerableSoC` in their limitations. Withholding professional tiers on these devices is the consumer's decision from that report.

**`boundary_degraded` vs `hardware_trust_degraded` — two orthogonal signals**: a CVE-degraded device like the above is the **forced/involuntary** case — hardware was expected and is compromised → `hardware_trust_degraded = true`. This is distinct from the **software-baseline** case — the keyring has no secure element it can use (community / pure-software mode) → `boundary_degraded = true`. The two never both apply to one condition:

| Condition | `boundary_degraded` | `hardware_trust_degraded` |
|---|---|---|
| Hardware present + trusted | false | false |
| Hardware present, CVE/rooted/emulator forced down | **false** | **true** |
| No secure element the keyring can use (software-only) | **true** | false |

`hardware_trust_degraded` is carried by the hardware report (`ciris_verify_get_hardware_info`), not by the attestation result. `boundary_degraded = (detected hardware_type == SoftwareOnly)` is **authored by Verify** on the attestation result. On Linux and Windows the type is a TPM only where the plugin reaches one (a device file is none); on a Mac it is always the Secure Enclave, which is not asked for (#445). The field is not derived by the consumer from `!hardware_backed` (a lossy proxy that conflates the two cases). Only Verify knows hardware-absent vs hardware-present-but-failed. Consumers surface both fields; they do not compute them. Informational severity (the forced case carries the warning/critical weight via `hardware_trust_degraded`).

### CVE-2026-21385: Qualcomm Security Component Vulnerability

| Property | Value |
|----------|-------|
| Severity | HIGH |
| Status | Under limited, targeted exploitation (CISA KEV catalog) |
| Patchable | YES (March 2026 Android Security Patch) |

**Mitigation**: Devices running Qualcomm chipsets should apply the March 2026 security patch. CIRISVerify reads `Build.VERSION.SECURITY_PATCH`: a Qualcomm device whose patch level is before 2026-03-01 is reported as `HardwareLimitation::VulnerableSoC` with `hardware_trust_degraded = true`, as the MediaTek case is. A patch level before 2025-09-01 on any device adds the warning-only `OutdatedPatchLevel`.

### Other Hardware Limitations

The last column is `HardwareLimitation::caps_attestation()`, a recommendation in the report. The engine applies its own caps for an emulator and a rooted or jailbroken device (`is_emulator`, `is_device_compromised`: tier capped at COMMUNITY); the other rows are reported only.

| Limitation | Impact | Caps Attestation? |
|------------|--------|-------------------|
| Emulator detected | No real hardware security | YES |
| Rooted/jailbroken device | HSM protections bypassed | YES |
| Unlocked bootloader | Secure boot chain compromised | YES |
| Outdated security patch | Known vulnerabilities unpatched | NO (warning only) |
| Weak TEE implementation | TEE-specific issues | YES |

---

## 6. Security Assumptions

From FSD-001, the system depends on these assumptions:

1. **HSM integrity**: Hardware security modules (TPM 2.0, Secure Enclave, Android Keystore/StrongBox, YubiKey) are not compromised at the hardware level
2. **Accord-holder keys**: Not every baked HUMANITY_ACCORD holder's key is compromised (all of them can sign a second first bundle and force a fork); fewer than a strict majority, for the later bundles a host acts on
3. **Trust-root reachability**: None: the root is baked. Hosts are reported beside it
4. **Physical security**: Adversary does not have physical access to the deployment hardware (physical access can bypass most HSM protections)
5. **Clock accuracy**: System clocks are reasonably synchronized (within 5 minutes of actual UTC time)

---

## 7. Fail-Secure Degradation

All failures degrade to MORE restrictive modes, never less:

| Failure Condition | Resulting Mode | Rationale |
|-------------------|---------------|-----------|
| Binary integrity check failed (debugger or hooks detected) | COMMUNITY | Possible active tampering; nothing is blocked, the tier is capped |
| Trust-root fork (a second Valid first bundle under the baked anchor, from any source) | RESTRICTED | Possible attack on the trust root; no root is selected |
| No trust root selected (the baked genesis does not read Valid, and no host serves one that does) | COMMUNITY | No trust root |
| No honoured licensure row (CC 4.4.3.34; the gate is not implemented) | COMMUNITY | No licence |
| Signature verification failed | COMMUNITY | Cannot verify authenticity |
| Hardware attestation failed | COMMUNITY | Cannot verify hardware binding |

A trust-root host that is unreachable, rate limited, slower than the call's network limit (`network_timeout_ms`, 8 seconds at most through the C entry point) or serves nothing that verifies changes nothing about the root: the baked genesis is selected without any host, and the status is `PartialAgreement`. A second bundle that only such a host would have served is not seen in that call, so whoever can delay a host's answer can keep a fork from being read there for as long as the delay lasts.

---

## 8. Cross-Cutting Residual Risks

Per-AV residuals are documented in-place under each attack vector in §3. This section catalogues residuals that aren't tied to a single AV but cross multiple surfaces, plus the index of where in-place residuals live.

### 8.1 In-place residual index

| AV | Surface | Residual summary |
|---|---|---|
| AV-1 | License Fraud | SOFTWARE_ONLY tier cap is the floor — local fakes can't claim Professional through downstream verifiers |
| AV-2 | License Fraud | Memory-patched binary on rooted device fakes UX locally but cannot produce a cosigned licensure row; an altered module can alter its own Level 1 reading |
| AV-3 | License Fraud | No host can deny or substitute the root (it is baked); every holder's keys together can force a fork (no root, a denial); a later bundle needs a release |
| AV-4 | License Fraud | A revocation not yet received at a node cannot take effect there (R1 propagation) |
| AV-5 | License Fraud | The response signatures cover the caller's nonce; Level 1 / Level 4 registry inputs are unsigned; composite forgery requires breaking Ed25519 AND ML-DSA-65 |
| AV-6 | License Fraud | Hypervisor-level intercepts that hide from in-VM checks; defense-in-depth via downstream sig verify |
| AV-7 | Federation Identity | Operator override (`CIRIS_PERSIST_KEYRING_PATH_OK=1`); consumer ignoring the descriptor |
| AV-8 | Federation Identity | A pipeline key without substrate standing cannot root its manifests (fails closed) |
| AV-9 | Build Provenance | Level 1 without a `HostBuild` reads the registry's unsigned binary manifest |
| AV-10 | Operational | Identity continuity loss after hardware-key recovery; correct security tradeoff |
| AV-11 | Supply Chain | No continuous Rekor-monitor on CIRIS identity (action: §10 gap #2) |
| AV-12 | Supply Chain | No two-person-rule, SBOM, reproducible builds (actions: §10 gaps #3, #4, #5) |
| AV-13 | Hardware | Server-class TEE attacks (TEE.fail) not modeled; HSM-anchored signing keys for prod |
| AV-14 | Operational | Surface absent in persist-bearing stacks (persist holds the one verify Engine); uncommon multi-process verify-only pattern needs operator pre-bootstrap |
| AV-51 | Trust Anchors | TPM vendor roots are third-party-aggregated (`CommunityAggregated`), not vendor-official; no TPM vendor publishes a machine-fetchable root endpoint |
| AV-78 | Build Provenance | The standing half of Level 1 is the host's report; an altered module can alter its own reading |
| AV-79 | Hardened Link | Caller rules (FSD-009 §8) are not checked by Verify; an older state put back whole is not seen; not yet reviewed by outside attack |
| AV-80 | Operational | When every registry host is cooling, registry-backed checks get no answer for that attestation |
| AV-81 | Build Provenance | Installer standing is the Kernel's; asking `FileCheck` before serving or running is the node's |

### 8.2 Cross-cutting residuals

These don't belong to a single AV because the failure mode crosses surfaces:

1. **Hardware supply chain compromise**: If HSM manufacturers are compromised, attestation data can be forged across all hardware-anchored AVs (1, 5, 13). Mitigation: use hardware from multiple manufacturers; monitor for HSM vulnerability disclosures; defense-in-depth via per-primitive signing-key separation.

2. **Zero-day in HSM firmware**: Undisclosed vulnerabilities in TPM/SE firmware could allow key extraction. Cross-cuts AV-1, AV-2, AV-13. Mitigation: hybrid crypto means both classical AND PQC must be broken; firmware update monitoring. CIRISVerify detects known vulnerabilities (e.g., CVE-2026-20435 on MediaTek) and reports affected devices as `hardware_trust_degraded`; the consumer applies the cap (§5.1).

3. **Clock manipulation**: If system clock is skewed by more than 5 minutes, expiry-based protections (AV-4) and timestamp-based replay defenses weaken. Mitigation: multi-source timestamp cross-checking; NTP hardening guidance for deployments.

4. **Accord-holder key compromise** (AV-3 worst case): an adversary holding every holder's keys can sign a second genesis and so make every node that reads it select no root; one holding a strict majority can sign later bundles, which this reader does not act on. Mitigation: the holders' Ed25519 keys are on touch-required YubiKey 5 FIPS tokens with custody attestations; the ML-DSA-65 halves are sealed at rest (portable USB-wrapped mode requires the token, its PIN and touch to unwrap); the roster changes only by a later genesis bundle counted at a strict majority of the holders the bundle in force seats (CC 2.6.1.11; FSD-004, FSD-005), which this reader does not act on until a release bakes it; a committed recovery key signs no row before its recovery (`recovery_key_is_not_a_signer`).

5. **Quantum computer capable of breaking both Ed25519 and ML-DSA-65** (AV-5 + AV-9 + AV-12 worst case): current quantum computers cannot break either. Hybrid approach means BOTH must fall. ML-DSA-65 provides NIST-standardized post-quantum resistance. Mitigation: algorithm agility allows future upgrades — see §10 gap #6 for the formal migration plan.

6. **Insider threat at a licensing authority**: a compromised authority in a reader's trust set could cosign licensure rows for malicious agents (once the licensure gate exists, CC 4.4.3.34). Cross-cuts AV-1, AV-12. Mitigation: a licence is honoured only through the reader's trust set, so a reader controls which authorities count; licensure rows are cosigned and audit-visible. Per-primitive signing-key separation means a compromised licensing authority cannot forge BuildManifest signatures.

---

## 9. Federation-Level Security

The build-manifest substrate (the edition-2 build and installer rows with `edition2::build_manifest`, `edition2::build_standing`, `edition2::installer` and `running_build`; the release artifact's JSON `BuildManifest` with `BuildPrimitive` and `verify_build_manifest`; the `ciris-build-sign` / `ciris-build-verify` CLIs) introduces federation-scale threat surfaces that single-primitive thinking doesn't cover.

### 9.1 Trust topology

| Trust anchor | Held by | Used for |
|---|---|---|
| Baked HUMANITY_ACCORD holders (A1/B1/C1) | Every CIRISVerify binary (their composite-key thumbprints, the anchor) | Signing the genesis bundle trust root (CC 5.3.4, 2.6.1.11); counting the grants a pipeline's standing rests on |
| Genesis bundle (the trust root) | Every CIRISVerify binary (`trust_root::BAKED_GENESIS`); hosts serve the same statements | The node's trust root: genesis charter, serve seat, and the roster the substrate roots to |
| Per-primitive pipeline build-signing key | Each primitive's publishing CI (for CIRISVerify, the `build-registry` environment, main branch only); standing by a counted `trust:confers` grant naming its projects | Signing the primitive's own build and installer rows, and the release artifact's `BuildManifest` |
| Host's build manifest and row standing (`HostBuild`) | The host that embeds CIRISVerify, from its own store; the standing is the Kernel's verdict | Level 1: the running module against the manifest (AV-78). The binary carries no build key |

### 9.2 Trust rotation requirements

- **Trust-root rotation:** a later genesis bundle of the lineage, counted at a strict majority of the holders the bundle in force seats (CC 2.6.1.11). This reader reports it and does not act on it: moving Verify's own root needs a release that bakes the later bundle.
- **Accord roster change and holder recovery:** a later genesis bundle (CC 2.6.1.11), counted at a strict majority of the roster in force; a recovery is signed under the holder's pre-committed recovery key, which signs no other row (`recovery_key_is_not_a_signer`) (FSD-004, FSD-005). This reader does not act on a later bundle: changing the baked roster requires a binary release.
- **Pipeline key rotation:** a new grant to the new key; compromise ends the grant by the holders' counted `withdraws` or the owner's withdrawal of its acceptance, and the key's own `key:revocation:v1` (FSD-006, FSD-008).
- **Algorithm rotation (PQC migration):** for edition-2 data the algorithm is the COSE `alg` of each signature (the composite, -70100, is the only one read; another `alg` is refused), and the genesis charter may carry a `suites` map (CC 2.6.1.13) naming signature, key-exchange and digest suites, whose shape this reader checks; the migration protocol is `docs/CRYPTO_AGILITY.md`.

### 9.3 Open federation issues

- **AV-9 registry read path** — Level 1 without a host's build manifest still reads the registry's unsigned binary manifest (AV-5, known limitation).
- **Confused deputy across primitives** — verify-side defenses are the primitive in canonical bytes plus a separate trusted pubkey per primitive for the release artifact, and the grant's `projects` for edition-2 rows (AV-8).

---

## 10. SOTA Gaps and Roadmap

Gaps against current best practice in software-supply-chain attestation. None are exploitable today against CIRISVerify's documented adversary model, but each closes residual risk that the wider industry is moving on.

### Gap 1: SLSA level not declared

**SOTA**: SLSA v1.2 with L3 (hardened build platform, unforgeable provenance signed by the platform) as the credible bar for federation peers; L4 (reproducible builds) increasingly the gating definition.

**CIRISVerify position**: Effective ~SLSA L2 today (signed provenance via Sigstore + GitHub Actions OIDC, build platform is GitHub-hosted runner). L3 requires us to claim the build platform's hardening explicitly and publish provenance attestations (in-toto). L4 requires reproducible builds, which Cargo's release profile (`lto=true`, `codegen-units=1`, `panic="abort"`, `strip=true`) approximates but doesn't guarantee bit-for-bit.

**Action**: declare an SLSA L3 target; publish in-toto attestations alongside release artifacts; reproducible builds as separate work (Gap 4).

### Gap 2: No continuous Rekor identity monitoring

**SOTA**: `rekor-monitor` watches for unexpected signing events under a configured OIDC identity. Canonical post-XZ defense for Sigstore-era supply chain.

**CIRISVerify position**: We sign with Sigstore, log to Rekor, but don't monitor the log for rogue entries under our identity. A stolen OIDC token would produce a correctly-Rekor-logged malicious binary that consumers' verify checks pass.

**Action**: integrate `rekor-monitor` against `https://github.com/CIRISAI/CIRISVerify/...` identity, alarm to maintainers on unexpected entries.

### Gap 3: No SBOM in releases

**SOTA**: SPDX 3.0 + CycloneDX 1.6 dual format; CISA minimum elements (component hash, license fields); EU CRA mandate by Dec 2027.

**CIRISVerify position**: No SBOM published. Downstream operators have no machine-readable enumeration of our transitive Rust dependencies — exactly the attack surface a `cargo`-based XZ-equivalent would exploit.

**Action**: `cargo-cyclonedx` integration in release workflow; publish both SPDX + CycloneDX as attached attestations; document how to verify the SBOM signature against the pipeline build-signing key.

### Gap 4: No reproducible builds

**SOTA**: Reproducible-builds.org standards; bit-for-bit reproducibility as the only systemic defense against source-vs-binary divergence (XZ-class attacks).

**CIRISVerify position**: Release builds from GitHub-hosted runners with deterministic-ish flags but not verified bit-for-bit. A maintainer with CI access could release a binary that doesn't match the source.

**Action**: Cargo build-info determinism work + cross-rebuilder verification (e.g., a separate trusted rebuilder on independent infrastructure).

### Gap 5: No two-person-rule on releases

**SOTA**: Multi-maintainer signoff for critical projects (OpenSSF Critical Project framework). XZ-3094 demonstrated single-maintainer trust is insufficient.

**CIRISVerify position**: Single-maintainer release path. A compromised maintainer or stolen GitHub token can publish a release that passes all automated checks.

**Action**: GitHub branch protection requiring 2+ approvers on release-tag-creating PRs; a two-operator key-ceremony procedure for pipeline build-signing key rotation.

### Gap 6: PQC algorithm-agility plan — 🟡 plan written, successors not implemented

**SOTA**: NIST IR 8547 deprecation timeline (quantum-vulnerable algos by 2035); algorithm-agility patterns mandate config-not-code rotation.

**Resolution**: edition-2 data names its algorithm in each COSE signature's `alg` (today only the CC 2.6.1.7 composite, -70100, is read), and the genesis charter may carry a `suites` map (CC 2.6.1.13). A successor algorithm is a new `alg` and suite, not a wire-format break. The older self-describing `ciris_crypto::HybridSignature` (`crypto_kind`, a tag for each half and a mode) is used by no crate outside `ciris-crypto`; its `PqcAlgorithm` names ML-DSA-44/87 and SLH-DSA-128s/256s beside ML-DSA-65, and only ML-DSA-65 has an implementation. There is no single agility gate function; `docs/CRYPTO_AGILITY.md` specifies the migration protocol (additive accept → emit → retire, with transparency-log history staying verifiable under retired algorithms).

### Gap 7: Server-class TEE attacks not modeled

**SOTA**: TEE.fail (Oct 2025, Georgia Tech / Purdue, sub-$1k) breaks Intel SGX/TDX and AMD SEV-SNP via DDR5 bus interposition. PSA Level-3 RoT IP with SCA + fault-injection resistance is the new bar.

**CIRISVerify position**: Mobile/SoC vulnerability detection reports known-bad chips (`hardware_trust_degraded`); the consumer applies the cap. Server-class TEEs (used by registry-side, by federation peers running confidential VMs) are NOT modeled. A TEE.fail-equivalent against a registry validator could extract its signing keys.

**Action**: registry-side item (CIRISRegistry threat model); CIRISVerify's recommendation is HSM-anchored signing keys for production registry and pipeline roles, not TEE-anchored.

---

### Peer comparison

With ciris-crypto as the federation crypto authority, the question "where do we sit relative to peers in the same shape?" is load-bearing. Peers are not direct competitors — most occupy adjacent niches — but each illustrates an axis of the design space we should know our position on.

| Peer | Niche | What we cover that they don't | What they cover that we don't | Our position |
|------|-------|-------------------------------|-------------------------------|--------------|
| **Sigstore + Cosign + Rekor** | Software-supply-chain signed-build attestation via OIDC + transparency log | Hybrid PQC signing, hardware-bound runtime identity, runtime tree-walk verification, license tier enforcement, hardware vuln detection | Continuous Rekor monitoring (Gap 2), keyless OIDC ephemeral signing, federated transparency log peers | Adjacent — we already use Sigstore for the build attestation layer; Rekor monitoring is the residual we know we need to close. |
| **TUF (The Update Framework)** | Hierarchical metadata signing for software updates with role separation (root/targets/snapshot/timestamp) | Hardware-rooted device identity, runtime integrity verification, federation policy enforcement, hybrid-PQC signing | Multi-role signing with key-rotation safety, threshold signatures within roles, freeze-before-publish ordering | Adjacent — the accord's M-of-N GenesisBundle authorization is a root role in TUF's sense; release signing is still a single-role signer. |
| **in-toto + SLSA** | Supply-chain provenance attestation framework | Hybrid-PQC signed provenance, runtime integrity, hardware-rooted identity, license tier integration | Reproducible builds (Gap 4), formal SLSA L3+ attestation (Gap 1), step-by-step build-graph attestation | Adjacent — we partially implement (SLSA L2 effective); SLSA L3 + reproducibility are open (Gaps 1, 4). |
| **Keylime** | Linux/TPM remote attestation runtime with continuous-attestation policy engine | Mobile attestation (Android Keystore, iOS Secure Enclave), hybrid-PQC signing, license tier integration, runtime tree verifier | IMA boot-time integrity policy, continuous-attestation event stream, OpenStack/Kubernetes integration | Cousin — Keylime is the closest analog for runtime integrity on Linux/TPM. We're broader (mobile) but they're deeper on Linux server-class. |
| **Veilid** | Mesh-network identity + crypto authority + DHT addressing | License tier enforcement, build-manifest provenance, runtime tree-walk verification, hybrid-PQC | DHT-based naming, Veilid-protocol-specific transports, BLAKE3-based identity | Upstream — `keyring-manager` pattern explicitly extends Veilid (see CLAUDE.md). Not competitors; we adopt their patterns where they fit. |
| **Reticulum** | Mesh-transport with native link encryption + identity (X25519 + Ed25519 + AES-256-CBC) | Application-substrate primitives, build attestation, federation policy | Link-layer encryption, mesh routing, addressing-IS-identity at the transport layer | Substrate / transport split — CIRISEdge integrates Reticulum-rs for transport (per `CIRISEdge/FSD/CIRIS_EDGE.md` §AV-15: "edge does not add a third encryption layer"); we're substrate, they're transport. No overlap. |
| **Signal Protocol / libsignal** | E2E messaging with forward secrecy + post-compromise security via Double Ratchet | Federation substrate primitives, hardware identity, build attestation, license tier enforcement | Forward-secret session establishment, Double Ratchet for post-compromise security, X3DH key agreement | Different threat model — Signal is 1:1 + groups with PFS/PCS as the headline; we're substrate-attestation with hybrid signing as the headline. We ship hybrid X25519 + ML-KEM-768 KEX primitives (`hybrid_kex`, `key_grant`) and the CC 5.3.3.10 X-Wing link handshake (`transit`, CTKX v2: forward-secret, mutual when the initiator's binding is held), not a ratchet. |
| **Matrix Olm/Megolm** | Federation E2E messaging + key transparency | Federation substrate, hardware-bound identity, build attestation | Key-transparency log (different model than build-manifest log), cross-signing for device ownership | Different model — Matrix's KT proves "this device belongs to this user"; ours proves "this binary was signed by this build authority." |
| **FIDO2 / WebAuthn** | Hardware-bound user authentication with attestation | Federation substrate, hybrid-PQC, build attestation, runtime integrity | Browser/WebAuthn integration, Resident Keys, Discoverable Credentials, attestation chain to known root CAs | Adjacent — same hardware identity primitive at a different layer. WebAuthn is user → service; we're agent → federation. Same TPM/SE/StrongBox underneath. |

### What this comparison says about our position

- **Build attestation tier**: we're broadly comparable to Sigstore/in-toto/SLSA but lag on continuous monitoring (Gap 2) and reproducibility (Gap 4).
- **Runtime integrity tier**: comparable to Keylime on Linux + broader by covering mobile. No peer covers desktop/server/mobile in one substrate the way verify_tree does.
- **Federation crypto authority tier**: no direct peer with the same "single audit point for federation primitives" framing. Closest analog is Veilid's `keyring-manager` (which we extend) — but Veilid is a mesh substrate, not a federation crypto authority.
- **Identity tier**: TPM/SE/StrongBox bindings are commodity (FIDO2/Veilid/Keylime/etc all use the same hardware roots); our differentiator is the hybrid-PQC binding on top.
- **Transport tier**: explicitly out of scope — delegated to CIRISEdge + Reticulum-rs. We don't compete with Signal/Matrix/Reticulum on the wire.

The federation crypto authority framing is the differentiator. No peer is doing exactly this combination — most do one or two of the tiers; none do all five (build + runtime + identity + symmetric authority + license enforcement) in one substrate.

---

## 11. Federation Role Coverage

The federation expects CIRISVerify to be the **substrate-level crypto authority** — every primitive that needs cryptographic operations routes through this crate.

### 11.1 Covered

- ✅ **Hybrid signing** — the CC 2.6.1.7 composite ML-DSA-65-Ed25519 (`ciris_crypto::composite`) for every edition-2 signature; the bound classical-inside-PQC pair (`HybridSigner`/`HybridVerifier`), PQC binding tested against signature-stripping attacks; Ed25519 verification strict by default.
- ✅ **Accord-authorized trust root** (CC 5.3.4) — the baked edition-2 genesis read by `edition2::genesis` under the baked holder thumbprints (`trust_root`), hosts read on their own, `validation::select_over` (fork detection).
- ✅ **Hardware-bound identity** (TPM 2.0 via the runtime-loaded plugin, Android Keystore / StrongBox, iOS Secure Enclave, YubiKey PIV over PKCS#11, software fallback) — `HardwareSigner` trait, `StorageDescriptor` for transparency about identity material location.
- ✅ **Build attestation** (edition-2 build and installer rows: `edition2::build_manifest`, `edition2::build_standing`, `edition2::installer`, `edition2::file_tree::check_file_tree`; the running module against a manifest, `running_build`; the release artifact's `BuildManifest` validator; wheel identity check; `ciris-build-sign` `register-edition2` / `register-installer`) — Sigstore + GitHub Actions OIDC for CI signing. Level 4 does not yet call the file-tree check (AV-5).
- ✅ **Runtime integrity** (`verify_tree`, Algorithm A shared with `ciris-build-sign sign --tree`, missing/extra/mismatch verdicts) — Python FFI exposed; `post-release-verify.yml` installs each released wheel and runs an attestation against the registry hosts.
- ✅ **License tier enforcement + mandatory disclosure** — `LicenseEngine`, fail-secure degradation (RESTRICTED on a trust-root fork, COMMUNITY otherwise; §7). Capability gating against the tier is the consumer's (the agent's `PROHIBITED_CAPABILITIES`). Every deployment is community until the licensure-row gate (CC 4.4.3.34).
- ✅ **Federation symmetric authority** — AES-256-GCM (with and without AAD), XChaCha20-Poly1305, PBKDF2, HKDF, HMAC, OsRng — single audit point. NIST GCM + RFC 5869 + RFC 4231 vectors locked.
- ✅ **Key exchange** — X25519 + ML-KEM-768 hybrid KEX, `key_grant` DEK wrap, HPKE over X-Wing, the CC 5.3.3.10 X-Wing link handshake (`transit`, CTKX v2) and, behind feature `link`, the hardened link's session part (`link`, AV-79).
- ✅ **Wallet signing** (secp256k1 EVM, EIP-155 field-level transaction construction, EIP-712, address recovery).
- 🟡 **Hardware vulnerability detection** (CVE-2026-20435 MediaTek, CVE-2026-21385 Qualcomm) — reported through `ciris_verify_get_hardware_info` (`hardware_trust_degraded`); the cap is the consumer's (§5.1).
- ✅ **Device attestation** — Android Key Attestation, Apple App Attest, TPM 2.0 EK, YubiKey PIV, each to a pinned vendor root in a CoTS-shaped constrained store (AV-47..AV-49, AV-51).
- 🟡 **Transport-identity binding (AV-42)** — shape check of the signed `transport_destination` (`edition2::check_identity_occurrence`), `transport_binding::verify_destination_hash`, deterministic `derive_transport_identity`. No envelope verifier, transport-epoch guard or enforcement policy.
- ✅ **M-of-N count over composite statements** — the genesis reader counts holder statements (every holder for a first bundle, `edition2::strict_majority` after); the halt reader likewise (`edition2::count`).
- 🟡 **Scalar-attestation surface** — only the dimension-name registry remains (`federation_provenance::dim`); Verify emits no attestation entries. Tier mapping is consumer policy (the §1.4 authentication ≠ trust invariant).
- ✅ **Transparency-log witness cosigning receiver** — `SignedTreeHead::cosign`, `TrustedWitness`, `witness_quorum_met`; the STH and every cosignature are the CC 2.6.1.7 composite ML-DSA-65-Ed25519 signature, verified under the witness's pinned composite key; cosignatures count only with a verifying `WitnessConsistencyProof`. Library API: the engine's own log is in memory and signs no head (§4, Audit). The consistency proof beside a cosignature is not under its signature: it can be replaced by whoever passes the cosignature on, and says nothing of what the witness held before.
- ✅ **Canonicalization discipline** — CBOR deterministic encoding (`cde`, CC 2.6.1), `canonical_subject` (CC 2.3.2.1). Verify has no RFC 8785 JSON canonicalizer.

### 11.2 Deferred / Roadmap (scheduled work, not blind spots)

- ⏳ **Reproducible builds** (Gap 4) — targets dropping the "trust the GitHub Actions runner" residual to "trust two independent rebuilders agreeing." Cargo determinism work + cross-rebuilder verification.
- ⏳ **SBOM publishing** (Gap 3) — `cargo-cyclonedx` integration. SPDX 3.0 + CycloneDX 1.6 dual format per CISA minimum elements + EU CRA Dec 2027 mandate.
- ⏳ **Continuous Rekor monitoring** (Gap 2) — `rekor-monitor` against CIRISVerify's identity, alarm on rogue entries.
- ⏳ **Two-person release rule** (Gap 5) — branch protection requiring 2+ approvers on release-tag-creating PRs; two-operator key ceremony for pipeline key rotation.
- 🟡 **PQC algorithm-agility** (Gap 6) — COSE `alg` per signature and the charter's `suites`; `docs/CRYPTO_AGILITY.md`; no successor algorithm is implemented.
- ⏳ **In-hardware symmetric derivation** (AV-41) — derivation is HKDF in software from a sealed seed.
- ⏳ **PBKDF2 iteration floor** (AV-36) — the library enforces only a non-zero count; callers use 100k, below 600k+.
- ⏳ **Licensure-row gate** (CC 4.4.3.34) — until it exists, no deployment is licensed.

### 11.3 Out of scope by design (boundary defense, not omission)

These are NOT gaps. They are deliberate boundary choices respecting adjacent primitives' domains:

- ❌ **Ratcheted session protocols** (Double Ratchet, MLS) — verify supplies KEX and AEAD primitives and the STREAM chunk nonce (`stream_seal`); session and group protocols belong to CIRISEdge and the transport (CIRISEdge `FSD/CIRIS_EDGE.md` §AV-15). The hardened link's secret, stepped once per confirmed session (`link`, `link_slot`; AV-79), is Verify's.
- ❌ **Aggregate signature schemes** (FROST, BLS aggregation) — not in scope. A **count of distinct composite statements** (the genesis and halt readers, §11.1) meets the accord demand. True signature aggregation (one short signature standing in for N) requires either pairing-based BLS or schnorr-only FROST; neither maps cleanly onto the hybrid Ed25519 + ML-DSA-65 contract. Deferring matches the demand-driven principle — no consumer needs sub-linear signature size today.
- ❌ **Zero-knowledge proofs / homomorphic encryption** — speculative; no concrete privacy-preserving attestation use case in the federation today. HE is 100-1000× overhead at the state of the art; not federation-ready.
- ❌ **Application-layer transport** — that's CIRISEdge's role over Reticulum (leviculum) and its other transports. We're substrate; they're transport. Different layer, different ownership.
- ❌ **Operator UX for manual verification** — the client (KMP, `CIRISAgent/client`) and CIRISServer's routes. We expose machine-readable attestation.

### 11.4 Net assessment

**Federation crypto-authority role is covered.**

The deferred items (§11.2) are scheduled work or dependency-blocked, not blind spots — each carries an action item here. The out-of-scope items (§11.3) are intentionally bounded to respect adjacent primitives' domains; reaching into them would over-step into CIRISEdge / CIRISServer / CIRISRegistry territory.

The **largest residual** is reproducible builds (Gap 4). Until two independent rebuilders agree, "the binary matches what GitHub Actions built" is an undeclared trust assumption inherited from CI. This is the single remaining axis where the SOTA peer comparison (§10) shows us trailing — Sigstore's Rekor + reproducibility patterns are mature; we're committed to the target but haven't shipped.

The **second residual** is multi-operator release controls (Gap 5). XZ-3094 demonstrated single-maintainer trust is insufficient for substrate-level dependencies. Branch protection + key ceremony are tractable; just need the operator coordination.

Where the federation could push us further (if the substrate threat model evolves):

- **Aggregate-signature primitive** (BLS / FROST) if some federation operation needs sub-linear signature size at scale — generic M-of-N hybrid singletons cover today's demand (§11.3 #3).
- **In-hardware symmetric derivation** where a platform offers it (§11.2).
- **FIPS-mode RNG draws** if FedRAMP / CMMC compliance becomes a federation requirement (AV-39 secondary).
- **A scalar-attestation surface** would depend on downstream emitters: CIRISRegistry (`provenance:slsa:{level}` / `cert_validity:{authority}` emission + STH witness cosigning endpoint) and CIRISAgent (periodic `run_attestation`). Verify keeps only the dimension-name registry and the STH witness receiver.

---

## 12. Update Cadence

This threat model is updated whenever:

- A new feature exposes a new surface.
- A SOTA review identifies an industry-recognized gap.
- A real-world incident in a CIRIS deployment surfaces a class not yet catalogued.
- A new producer or transport surface is added.

Every edit records a changelog line (the `Last updated` stamp, checked by the CI `threat-model-changelog` gate) and needs the code owner's review under `.github/CODEOWNERS`.

**Companion documents:**
- [`FSD/FSD-001_CIRISVERIFY_PROTOCOL.md`](../FSD/FSD-001_CIRISVERIFY_PROTOCOL.md) — protocol spec
- [`docs/BUILD_MANIFEST.md`](BUILD_MANIFEST.md) — build-manifest schema and CLI usage
- [`docs/BENCHMARKS.md`](BENCHMARKS.md) — performance baselines feeding the regression-gate threat assumption
