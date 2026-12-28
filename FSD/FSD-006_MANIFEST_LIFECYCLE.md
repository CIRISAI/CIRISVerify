# FSD-006 — The build-manifest lifecycle, end to end

**Status:** Accepted by CIRISConstitution, CIRISPersist, CIRISServer/CIRISRegistry and CIRISEdge · **Author:** CIRISVerify · **CC:** 1.0

| Owner | Owns |
|---|---|
| CIRISConstitution | the wire grammar: families, payload members, blob rules, the standing rule |
| CIRISKernel | whether a manifest, approval or installer row stands |
| CIRISPersist | admission, gathering the rows, the blob store and holder directory, serving the bytes |
| CIRISServer / hosts | the `/v1/builds` submit and read doors, taking uploads |
| CIRISEdge | blob fetch between nodes |
| CIRISVerify | the blob codecs; reading a row and checking a blob against it; comparing installed or running bytes with a blob; signing and sending a pipeline's rows (`ciris-build-sign`); an independent standing walk replayed against the vectors (§9) |

> **The form in force is edition 2** (CBOR / COSE, CC 2.6.1): a blob is a deterministic CBOR
> object, a row is a `COSE_Sign1` statement under the pipeline's ML-DSA-65-Ed25519 composite key
> (CC 2.6.1.7), and standing is a grant counted by the accord holders (§5). The stages below are
> the lifecycle's specification; the State column says what reads or writes each stage today.

---

## 1. Why the manifest is the microcosm

A build manifest is the smallest object that goes through **every** stage a public blob does in the
federation. An `encyclopedia_article` (CC 3.3.11, worked through in CC 8.1.5) and a NodeCore
`external_content` row follow the same steps:

> bytes exist → they get a content address → **a claim references them** → the claim is signed
> → a node admits the claim → the bytes are stored and a holder is announced → claim and holder
> replicate → **someone decides whether the claimant had standing to say it** → a reader finds a
> holder, fetches, checks size and full SHA, and only then consumes → the claim is presented
> onward → it is superseded, withdrawn, or its standing is revoked.

The manifest has every one of those steps and real stakes in each: an agent loads code on the
strength of it. That makes it the right place to pin the lifecycle once, as the template the
encyclopedia / NodeCore blob path inherits rather than re-derives.

The rule this document enforces everywhere: **meaning comes from a signed claim that references the
bytes; possession of bytes means nothing; authority comes from the reader's own walk, never from
the serving node.**

## 2. The lifecycle, stage by stage

| # | Stage | Manifest instance | General public-blob form | Owner | CC | State |
|---|---|---|---|---|---|---|
| 1 | Bytes | a `ciris-binary-manifest/1` blob (a binary's hash and function table) or a `ciris-file-manifest/1` blob (each file of a tree by path, size and SHA-256) | article body, media, package | producer: `ciris-manifest-tool generate-blob`, `ciris-build-sign file-manifest` | 3.1.2.1 | ✅ codecs `edition2::build_manifest`, `edition2::file_manifest` |
| 2 | Address | `manifest_hash` = SHA-256 of the blob | `content_sha256` | producer | 5.3.2.11 | ✅ |
| 3 | Claim | a `scores` row of `provenance:build_manifest:{target}` (or `provenance:file_manifest:{target}`) carrying the descriptor and `evidence_refs` naming the blob | `scores` on `encyclopedia:article:{…}:v1`, `evidence_refs: [sha]` | producer | 2.1, 3.1.7 R3 | ✅ §3 |
| 4 | Sign | composite `COSE_Sign1` over the deterministic CBOR payload | same | Verify: `ciris-build-sign register-edition2`, `register-installer` (`ciris_build_tool::edition2`) | 2.6.1, 2.6.1.7, 5.3.2.6 | ✅ |
| 5 | Admit | the row passes the door's statement reader | same door | Persist, the server's door | 5.3.2.8 | ✅ (outside this repository) |
| 6 | Store bytes | the blob held against the row that names it | same | Persist (via the submit door) | 3.1.9.1 | ✅ (outside this repository) |
| 7 | Announce holder | a holder claim for the blob (`custody:ack:v1`, CC 3.1.3.3) | same | Persist | 3.1.3.3, 5.3.2.1 | outside this repository |
| 8 | Replicate | claim + holder rows | same | Persist / Edge | 5.3.2.3 | outside this repository |
| 9 | **Standing** | a `trust:confers` grant counted at a strict majority of the accord holders, accepted by the pipeline's owner (§5) | the author's standing for the family (editor-consensus for `encyclopedia:*`) | the reader: the Kernel's verdict; Verify's `edition2::build_standing` reads the same rule | 3.2 T2, 4.2.1 | ✅ §5 |
| 9a | Grant producer | the holders' counted `trust:confers` row | the root's conferral for any content family | outside Verify (§8) | 3.2 T2 | outside this repository |
| 10 | Discover | the holder directory | same | Persist / Edge | 5.3.2 | outside this repository |
| 11 | Fetch | the blob from a holder | same | Edge, the server's read door | 5.3.2.1 | outside this repository |
| 12 | Check | **size first**, then full SHA, before any consumer sees a byte | same | consumer | 5.3.2.11 | ✅ `build_standing::check_blob` / `check_file_blob` (length is `manifest_size`, checked before hashing) |
| 13 | Consume | Level 1 on the running module; the installed tree | renderer, render tier | consumer | 3.1.2.1, 5.3.2.12 | ✅ Verify measures: `running_build::check_running_build` (read by Level 1 from a host's blob, FSD-008 §4.5) and `edition2::file_tree::check_file_tree` (a library call; Level 4 does not call it) |
| 14 | Present | the node's own trust-ladder row citing the manifest row (§7) | citing an article in a downstream claim | the running node | 3.1.2.1 | outside this repository |
| 15 | Retire | `supersedes` (rebuild, rotation) · `withdraws` (bad build, compromise) · counted withdrawal of the grant | `supersedes` revision chain, takedown | producer / holders / owner | 2.3, 2.4.1.1, 3.2 T2, 4.5.3 | ✅ §5 |

## 3. The wire object (normative)

The row `ciris-build-sign register-edition2` writes (`ciris_build_tool::edition2::row_payload`), as
Verify's reader reads it (`edition2::build_standing::read_build_row`, `read_file_manifest_row`,
`read_approval_row`):

- `author`: the pipeline's identity reference, also the CWT `iss` and `sub`.
- `dimension`: `{family}:{target}:v1`, the family `provenance:build_manifest:{target}`,
  `provenance:file_manifest:{target}`, or the pipeline's approval `agent_files:build:{target}`.
- The descriptor: `build` (build manifest) or `tree` (file tree), each a closed map of exactly
  `project`, `version`, `manifest_hash` and `manifest_size` (at least 1); an approval carries none.
- `evidence_refs`: the blob's digest.
- `cohort_scope`: `federation`.
- `refs`: `head` (the bundle in force when it was signed), `also.stands_on` (the owner's acceptance
  of the pipeline's grant), and on an approval `also.cites` (the manifest rows it composes).
- `asserted_at`: milliseconds.

The statement is one `COSE_Sign1` under the pipeline's composite key. Rules that are design, not
encoding:

- **The build is named by the descriptor and the blob by `evidence_refs`.**
- **`asserted_at` is the one signed instant** (CC 2.6.2).
- **No `on_behalf_of`.** Standing is not a claim the producer makes about itself (§5).
- **Family:** `provenance:build_manifest:{target}` for a binary, `provenance:file_manifest:{target}`
  for a tree (CC 3.1.2.1). `agent_files:build:{target}` is the separate "an agent may load this"
  claim (CC 4.4.3.33) over the same bytes. A pipeline whose grant reaches it may sign it beside the
  manifest row (CC 3.1.2.1, "The pipeline's approval").
- **Size:** `manifest_size` is required (CC 5.3.2.11).
- **Cohort:** `federation`; `global` is not in the closed cohort set.

The encyclopedia form differs only in `dimension`, the descriptor member (`build` ↔ the article /
media Source struct, CC 3.3.13), and `cohort_scope`.

## 4. Version tails: R3 is global

CC 3.1.7 R3's version grammar is **global**: every non-exempt family ends in exactly one `:vN`,
whatever that family's own `segments` array says; only the four bare `attestation:*` constants are
exempt. Every parameterized family Verify names in its registry (`federation_provenance::dim`)
carries `dim::DIMENSION_VERSION`: `provenance:build_manifest` (+ `:locale:`), `provenance:slsa`,
`provenance:skill_import`, `rollback_detected`, `cert_validity`, `hardware_custody`. Verify emits no
attestation row itself; a node or a pipeline takes the family's string from the registry. The three
transparency-log families are retired (CC 3.4.10: a Transparency Service's own signed act is its
Receipt, which carries no dimension); Verify does not name them. CI checks out CIRISConstitution at a pinned commit, replays every emitted
family through CC's matcher (`tools/cc_namespace_match.py`) with negative controls, fails if the
matcher is absent (`CIRIS_CC_REQUIRED`), and runs CC's `tools/audit_emitted_dimensions.py` over
`src/` and `bindings/`. Any repo that emits dimensions should run the same replay rather than
reading the registry JSON family by family.

## 5. Standing: a grant counted by the holders, accepted by the owner

Whether a pipeline may attest builds is the reader's to decide, never a member the producer writes
about itself (CC 3.1.2.1). There is one root, the genesis bundle's lineage, and one authority over a
pipeline: a grant. The rule (CC 3.2, CC 3.1.2.1, as `edition2::build_standing` states it; FSD-008 §4
gives the full chain):

1. The build row: its shape (§3), and `refs.head` the bundle the grant names or a later bundle of
   that bundle's lineage.
2. Row against blob: the blob's length is `manifest_size` (checked first), its SHA-256 is
   `manifest_hash`, it decodes, and its project, version and target are the row's.
3. The grant: a `delegates_to` row of dimension `trust:confers:v1`, counted at a strict majority of
   the holders of the bundle it names and at least two voices where two or more are seated
   (`edition2::count`), each voice under the key that bundle seats.
4. Scope and projects: the grant reaches the family (CC 4.5.5); a pipeline's grant carries only the
   pipeline scopes (`build_standing::PIPELINE_SCOPES`) and names the build's project.
5. The owner's answer: the pipeline's owner accepts the grant with a `membership:acceptance` row,
   which the build row names in `refs.also.stands_on`, citing the owner-binding it is made under. A
   decline alone ends that grant; an acceptance and a decline both standing are contested.
6. How a grant ends: a counted `withdraws` of the grant, or the owner's `withdraws` of the
   acceptance.
7. Row state: the pipeline's `withdraws` of the build row, a `supersedes` of it, or an
   equivocating row at the same (project, version, target).

**Who evaluates it.** Whether a manifest, approval or installer row stands is the Kernel's answer;
a host that runs the Kernel hands that verdict to Verify for Level 1 (FSD-008 §4.5). Verify also
implements the rule as a pure walk (`evaluate_build_standing`, `evaluate_file_manifest_standing`,
`evaluate_approval_standing`, with `fold_cited` for builds that compose), replayed against
independent vectors; it has no walk for an installer row (§11).

**Retirement (CC 2.4.1.1, 3.2 T2).** A rebuild at the same (project, version, target) is a
`supersedes` naming the earlier row. A bad build is withdrawn by the **pipeline**. The holders'
lever is the grant: a counted `withdraws` of it ends standing for everything under it; the owner's
lever is withdrawing its acceptance. Key-plane revocation composes with both.

**Generalisation for public blobs:** each content family names its standing authority once (builds
→ an `infra:attest` conferral counted by the holders; encyclopedia → editor-consensus per CC
3.3.11). The reader evaluates it, never a field the producer wrote about itself.

## 6. The read door returns the claim, not a summary of it

The server's door takes a pipeline's statement (`POST /v1/builds`) and its blob
(`PUT /v1/builds/{row}/manifest`) and serves them back (`GET /v1/builds/{project}/{version}?target=`,
as `ciris-build-sign register-edition2` reads them; the paths are the server's). A reader re-verifies
the statement and checks size + full SHA of the blob (CC 5.3.2.11) before anything consumes it, and
takes standing from its own evaluation, never from the serving node. CC 5.3.4: nothing a serving
install signs on its own account is a root. The same rule applies to every public blob read:
**return the claim with the bytes.**

## 7. Presenting a build

A node's "I run build M" is the trust-ladder attestation it already carries (CC 3.1.2.1):
`attestation:self_verify` for the verifier's own binary, `attestation:agent_integrity` for an
agent's tree, signed by the running node about itself and citing the manifest row. It does not
reuse `provenance:build_manifest:{target}`, which is the pipeline's claim. The citation names the
manifest row and carries the blob's digest in `evidence_refs`. Verify signs no such row; it
supplies the measurements (§2 stage 13). A target no ladder row fits is a ladder gap for CC, not a
presenter's choice.

The walk roots in the trust root (FSD-001 §5): the edition-2 genesis bundle read under the accord
holders' key thumbprints baked into the binary.

## 8. The grant producer

Verify has no grant producer. A grant is a counted `trust:confers` row signed by the accord holders
at their ceremony, outside this repository; Verify reads it (§5 step 3).

## 9. Verify's surface

- Blob codecs: `edition2::build_manifest` (`ciris-binary-manifest/1`), `edition2::file_manifest`
  (`ciris-file-manifest/1`), `edition2::chunk_manifest`; producers `ciris-manifest-tool
  generate-blob` and `ciris-build-sign file-manifest`.
- Row readers and blob checks: `edition2::build_standing::{read_build_row, read_file_manifest_row,
  read_approval_row, check_blob, check_file_blob}`; `edition2::installer` (§11).
- Standing walk: `edition2::build_standing::{evaluate_build_standing,
  evaluate_file_manifest_standing, evaluate_approval_standing, fold_cited}`, replayed by
  `tests/edition2_build_standing_vectors.rs` (`build_standing_v4.json`,
  `file_manifest_standing_v1.json`).
- Measurement against a blob: `running_build::check_running_build` (the running module, read by
  Level 1 from a host's `HostBuild`, FSD-008 §4.5) and `edition2::file_tree::check_file_tree` (an
  installed tree).
- Producer: `ciris-build-sign register-edition2` and `register-installer` sign a pipeline's rows
  with its composite key, read each back through Verify's own reader before sending, and send it.
  `.github/workflows/register-builds.yml` runs it for Verify's own releases.
- `dim::DIMENSION_VERSION` on every family Verify names.

## 10. Reproducing the path

Verify's part is reproduced offline by the vectors above and by `ciris-build-sign register-edition2
--dry-run`, which signs and checks a row and sends nothing. The end-to-end mesh scenario (submit,
replicate, read back from a second node) is CIRISServer's.

## 11. An installer

`agent_files:installer:{platform}` (CC 3.1.2.1, "An installer") is a pipeline's statement that one
file installs the builds it names. It has a build approval's payload and standing, under the scope
`infra:attest:agent_files:installer`, and differs in what it names:

| Member | On an installer row |
|---|---|
| the tree blob | `ciris-file-manifest/1` listing exactly one file; its `target` is the platform |
| `evidence_refs` | two digests in this order: the blob's, then the installer's own |
| the installer's own digest | the file's SHA-256 or, for a chunked file, its version 1 chunk manifest's (CC 3.1.3.4) |
| `refs.also.cites` | the manifest row of each build inside, at least one |
| `refs.target` | on a `supersedes`: the earlier installer of the project and platform, which the signer MUST name |

Who does what:

| Stage | Owner |
|---|---|
| cut, sign, send, continue | Verify: `ciris-build-sign register-installer` (`ciris_build_tool::edition2::installer`) |
| read the row; hold the blob, the chunk manifest and the joined bytes against it | Verify: `edition2::installer`, `edition2::chunk_manifest` |
| whether the row stands | the Kernel (CIRISKernel#158) |
| gather the rows, serve the bytes, resolve the alias | Persist (CIRISPersist#1361) |
| the build door | the server (CIRISServer#1102) |

Bytes that are not the file the blob lists are no installer (`build_manifest_descriptor_mismatch`);
the row still stands. A signer cuts at 512 KiB. A reader takes the cut the chunk manifest states.
