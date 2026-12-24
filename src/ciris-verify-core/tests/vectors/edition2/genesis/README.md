# `ceg-genesis-bundle/2` known answers

## Files and their replay

Tests are under `src/ciris-verify-core/tests/`. A file marked "not replayed" is
kept byte for byte for the readers that pinned it; its successor is the
replayed one, and the test's module docs say which answers moved.

| File | Generator | Replayed by |
|---|---|---|
| `genesis_bundles_v7.json`, `pool_v7_0.json` … `pool_v7_7.json` (142 cases) | `gen_genesis_bundles_v7.py` | `genesis_bundle_v6_vectors.rs` (`every_case_gives_its_verdict`, `cc_samples`) |
| `genesis_join_v2.json`, `pool_join_v2_0.json` … `_3.json` | `gen_genesis_join_v2.py` | `genesis_bundle_v6_vectors.rs` (`join_cases`) |
| `genesis_suites_v3.json`, `pool_suites_v3_0.json`, `_1.json` | `gen_genesis_suites_v3.py` | `genesis_bundle_v6_vectors.rs` (`suites_cases`) |
| `genesis_suites_v1.json`, `pool_suites_v1.json` | `gen_genesis_suites_v1.py` | `genesis_bundle_v6_vectors.rs` (`suites_v1_under_three_member_rule`, which records the answers the three-member rule moves) |
| `genesis_suites_v2.json`, `pool_suites_v2.json` | `gen_genesis_suites_v2.py` | digest pinned by `cc_pre11_rules.rs`; not replayed |
| `genesis_holder_device_v2.json` | `gen_genesis_holder_device_v2.py` | `genesis_bundle_v6_vectors.rs` (`holder_device_cases`) |
| `genesis_commitments_v2.json` | `gen_genesis_commitments_v2.py` | `genesis_bundle_v6_vectors.rs` (`recovery_commitment_cases`) |
| `genesis_reseat_v5.json` | `gen_genesis_reseat_v5.py` | `genesis_reseat_v4_vectors.rs` |
| `kernel_root_reader.json`, `kernel_root.json` | vendored from CIRISKernel | `edition2_root_fold_kernel.rs` |
| `genesis_bundles_v1.json` … `_v6.json` with `pool_0.json` … `pool_3.json` and `pool_v2_*` … `pool_v6_*` | `gen_genesis_bundles.py`, `_v2.py` … `_v6.py` | not replayed |
| `genesis_join_v1.json`, `pool_join_v1_*` | `gen_genesis_join_v1.py` | not replayed |
| `genesis_holder_device_v1.json`, `genesis_commitments_v1.json` | `gen_genesis_holder_device_v1.py`, `gen_genesis_commitments_v1.py` | not replayed |
| `genesis_reseat_v1.json` … `_v4.json` | `gen_genesis_reseat_v1.py` … `_v4.py` | not replayed |

Some pool files of earlier versions are also read by other tests as a source
of statements: `pool_0.json` … `pool_2.json` by `edition2_kernel_cases_minted.rs`,
and `pool_v2_0.json`, `pool_v3_0.json`, `pool_v3_1.json` and `pool_v4_0.json`
by `edition2_build_standing_vectors.rs` and `edition2_installer_vectors.rs`.

`genesis_bundles_v7.json` is v6 with every row that only a later bundle names
(an added holder's record, a recovery's two records, a rotated key's record)
stating `cohort_scope` `federation` (CIRISConstitution v1.0-rc23-pre12 8bf8e0d;
CC 2.1, CC 3.1); the rows a lineage's first bundle names may state none (CC
2.6.1.11). v6 is v5 with the charter names of CIRISConstitution
v1.0-rc22-pre2 (`transparency_services`, `receipt_quorum`,
`receipt_cadence_secs`), and v5 is v4 with every bundle statement carrying a CWT
`sub` equal to the payload's `family_key_id` (`statement_sub_not_family`).
Versions 1 to 4 are described below. The holder-device, commitments, join,
suites and reseat files are built over the bundle generator of their version.

Each pool is split by the first hex digit of its keys so every file stays under the repository's 1000 KB
limit.

The generators share no code with verify: their own CBOR deterministic encoder and composite signer
(copied from `../gen_row_statements.py`), dilithium-py (FIPS 204, deterministic), pyca/cryptography (Ed25519,
X25519, X.509) and kyber-py (ML-KEM-768, so the seats' X-Wing keys are real keys, derived by the draft-11 §5.2
expansion from the seeds the file states):

    pip install dilithium-py kyber-py cryptography
    git -C /path/to/CIRISConstitution show 8bf8e0d:tools/build_cc_signed_object_v2.py > /tmp/cc_tool.py
    python3 -I gen_genesis_bundles_v7.py --cc /tmp/cc_tool.py --out .
    python3 -I gen_genesis_join_v2.py --out .
    python3 -I gen_genesis_suites_v3.py --out .
    python3 -I gen_genesis_reseat_v5.py --out .
    python3 -I gen_genesis_holder_device_v2.py > genesis_holder_device_v2.json
    python3 -I gen_genesis_commitments_v2.py > genesis_commitments_v2.json

With `--cc` the bundle generator also loads CC's tool (v7: at v1.0-rc23-pre12 8bf8e0d), embeds its broken samples, and runs CC's
reference bundle reader over every case it can model, writing its answer beside ours (`cc.reader`). Later
bundles are read over the reference reader's own placement of their predecessor. Without `--cc` the `cc`
section is absent and the Rust test's `cc_samples` fails, so regenerate with it.

## A re-seated serve node (`genesis_reseat_v5.json`)

A later bundle over `first_valid` (repeated as its first case) re-seats S1 at a
new key S1N (Key 13): S1's new key record and its binding carry `iss` =
`author` = S1's identity reference and are signed by S1N; the binding's
`identity_key_id` and `occurrence_key_id` are S1's identity reference too,
never S1N's. Both rows, named first by the later bundle, state `cohort_scope`
`federation`. `reseat_seat_new_key` is Valid, S1 placed at S1N's key, record,
binding and X-Wing keys. The same bundle with the binding signed by S1's
previous key (`reseat_binding_signed_by_old_key`) or by an unrelated key U, Key
14 (`reseat_binding_signed_by_unrelated_key`) concludes nothing,
`genesis_bundle_row_invalid` / `row_signer`; with a binding whose
`identity_key_id` and `occurrence_key_id` name S1N
(`reseat_binding_names_new_key`), or with the new record or binding stating no
placement (`reseat_seat_new_key_record_unplaced`,
`reseat_seat_new_key_binding_unplaced`), `genesis_bundle_row_invalid` /
`row_invalid`.

## Parties

Key `n` is ML-DSA-65 seed `[n]*32` and Ed25519 seed `[n+100]*32`. Holders A, B, C, D are 1, 2, 3, 4 (D joins
in a later bundle); seats S1, S2 are 11, 12; witnesses 21, 22, 23; a stranger X is 9; 31 is another key
under A's name; 33 is a key C rotated to that no one holds. Holder `n`'s recovery key is key `n + 50`. A's
signing key after its first recovery is 41 and after its second 42; A's next recovery keys are 61 and 62; 71
is a key no commitment names.

Each holder's `key:record` carries `attestation_evidence` = {`hardware_class` `YubiKey_5_FIPS`, `pq_custody`
`removable_offline`, `chain` [9c leaf, f9]}. The chain is minted under a **test-only mock attestation root**
(`attestation_root_der`, Ed25519): the f9 certificate carries the FIPS extension (`1.3.6.1.4.1.41482.3.10`),
the leaf firmware 5.7.4 (`.3`) and touch-always (`.8`), and the leaf attests the holder's Ed25519 half. The
reader takes its roots from a `TrustAnchorStore`: the test supplies the mock root; production passes
`trust_anchor_store::baked::default_store()`, under which these chains do not verify
(`the_baked_roots_refuse_the_mock_chain`). No test root is baked.

A seat's binding is an `identity:occurrence` row authored and signed by the seat, carrying
`transport_destination` (the RNS members, `destination_hash` computed by CC 3.3.6.3), beside it in the
signed payload `transit_xwing_pubkey` and `onion_hop_xwing_pubkey` (1216 bytes each), (v2) `refs`
naming the seat's own key record under `also` / `cites`, and (v3) `identity_key_id` and `occurrence_key_id`,
both the seat's identity reference (its `author`, `iss` and CWT `sub`), and `device_class` `server`.

A recovery key's record is a `key:record` authored under the holder's identity reference and signed by the
recovery key; a recovery bundle names it in `cites` beside the holder's new signing-key record.

## Layout

- `pool_v7_*.json` (and each earlier version's pools): every statement, by a 16-hex-digit prefix of its SHA-256;
  cases name statements from it.
- `seat_xwing`: each seat's two X-Wing public keys in full (placements carry their SHA-256).
- `cases`: in order. Each has `statements`, `rows` (`{id, statement}`: the rows held, by row id), `anchor`
  (`{thumbprints}`, `{object_id}` or null), `predecessors` (`{case}`: the Valid placement of an earlier case,
  or `{not_valid}`: an object id held and not Valid), `top_refused` (statements refused before their object
  is read) and `expect`, one entry per object id, sorted:
  - `verdict` `valid`, with `placement` (holders with kid, record, recovery commitment, class and custody;
    seats with kid, record, binding, `valid_until` and the SHA-256 of both X-Wing keys with their seeds;
    witnesses; `counted`; the charter's fuse and scope; `recovered`; `spent_commitments` and
    `lineage_commitments`, accumulated along the chain);
  - `invalid`, token `genesis_bundle_malformed`, `detail` the reason;
  - `waiting`, with `rows`, `prev` and `kids`;
  - `nothing`, with the token and, for a row, custody or commitment fault, `detail`;
  - `refused`: the statements of that object refused on their own (`index`, `fault`).
  Fork cases add `forks` (over the case's and its predecessors' Valid placements), `head`, and `common`:
  the lineage's tips and the holders (same key) and seats (same key and X-Wing keys) every tip names, or
  null for a fork of the genesis.
- `recovery_commitments`: `[-16, SHA-256(CDE(["CEG-recovery/2", keys]))]` (CC 3.2 T3) over one key and over
  a set of two, with the input bytes.
- `cc`: CC's samples (genesis payloads, key-record payloads, recovery inputs, bindings, `identity:occurrence`
  payloads (v3), broken row statements), the reference reader's answer per case it models, and its breaks, valid samples and
  cross-bundle checks mapped to our cases.

## Cases (v3)

Every v2 case is kept, each binding carrying the three occurrence members; no verdict changed (only the row
ids, object ids and placement digests that follow from the new binding bytes). The new check runs in
`check_seat_binding` after the transport and X-Wing checks and before `binding_names_no_record`; every v3
case breaks one rule, so the order moves no verdict.

New, each `genesis_bundle_row_invalid` / `row_invalid` inside a bundle (and `row_invalid` from
`check_seat_binding` alone): `binding_no_identity_key_id`, `binding_no_occurrence_key_id`,
`binding_no_device_class`, `binding_device_class_laptop`, `binding_device_class_phone` (CC's reader sample),
`binding_device_class_unlisted` (`tablet`, outside the closed set), `binding_identity_key_id_other` and
`binding_occurrence_key_id_other` (seat 2's identity reference), `binding_identity_key_id_not_iref` (a bare
label), and `binding_sub_not_seat` (the members are the seat, the CWT `sub` is seat 2; CC's reader
projection carries no `sub`, so it does not model this case). CC's five `identity:occurrence` payload
samples (`family_payload_samples`, one valid, four broken) are replayed through
`edition2::genesis::check_identity_occurrence`. CC's binding samples carry the CC 3.3.6.2 members alone, so
the test reads each with the seat's occurrence members added.

## Cases (v2)

Every v1 case is kept. One verdict changed: `later_voice_key_not_held` (C signs a later bundle under a key C
rotated to) is no longer Waiting on that key. At 64c5918 a later bundle counts statements "each under the key
the predecessor names", so that statement is refused (`statement_kid_not_iss`) and the count is unmet.

New:

- Recovery: `recovery_valid` (one statement by A's recovery key; A's new record; the next commitment; A's first
  commitment spent); `second_recovery_valid` (A again, under the key its first recovery committed).
- Its count (`genesis_bundle_count_unmet`): `recovery_commitment_mismatch` (a named key A's commitment does not
  commit to; A's current signing key; the recovery key's record not named); `recovery_commitment_spent` (the
  next commitment equal to the one spent; a second recovery under the spent key; a second recovery re-listing
  the spent commitment; a roster bundle re-listing it, `relisted_spent_commitment`); a bad signature (refused,
  count unmet).
- Its Invalid rules (`genesis_bundle_malformed`): `recovery_key_is_signing_key` (the recovery key itself; B's
  recovery key, which a commitment of the lineage names), `recovery_reuses_signing_key`,
  `recovery_changes_other_seat` (another holder re-committed; the charter's fuse; a seat dropped).
- `holder_not_genesis_key` read against the bundle in force: a recovered holder's new record passes in the
  next roster bundle (`recovered_holder_seated_key`). A roster bundle re-seats a holder under a new key only where
  that holder's statement under its current key counts: `roster_bundle_rotates_holder_key` (A signs under
  its genesis key: Valid, A seated at the new key), `roster_bundle_rotates_without_holder_voice` (B and C
  only: `holder_not_genesis_key`), `roster_bundle_rotates_holder_voice_under_new_key` (A's statement under
  the new key refused `statement_kid_not_iss`; B and C meet the count; `holder_not_genesis_key`), and
  `roster_after_rotation_counts_new_key` (the next bundle counts A under the new key: Valid).
- `holder_key_retired` (`genesis_bundle_malformed`): no later bundle seats a holder at a key its lineage
  retired (one the holder was seated at and left, or a recovery key a recovery spent) or at the key its
  in-force recovery commitment commits to. `roster_reseats_retired_key_after_rotation` and
  `roster_reseats_retired_key_after_recovery` (A's genesis key back, with A's own statement),
  `recovered_holder_genesis_record` (the same without A's statement: the check reads the payload and the
  predecessor only, so it answers before `holder_not_genesis_key`), `roster_seats_in_force_recovery_key`,
  `roster_seats_spent_recovery_key`. Placements carry `retired_holder_keys`.
- Seats and bindings (`genesis_bundle_row_invalid`): `seat_record_ended` (at and before the bundle's instant),
  `binding_names_no_record` (no `refs`; another seat's record), and CC's binding samples (an X-Wing key inside
  `transport_destination`, a text `destination_hash`, `opt_out: false`: `row_invalid`).
- `scope_unsorted`; `fork_roster_and_recovery` (a roster change and a recovery on one predecessor: a fork whose
  tips share B and both seats).

## Agreement with CC's reference reader (v1.0-rc21-wire e6fd7c6)

v3: CC's `read_bundle` (at rc21 893534b, the first change after v1.0-rc21-wire; text and schemas unchanged
since the tag), which checks a seat binding's `identity_key_id`, `occurrence_key_id`, `device_class` and
`refs.head`, runs over the 70 cases it can model (v2's 60 and ten new binding cases): all 70 agree. Every
binding names its self-roster head in `refs.head`, the seat's own key record (a seat binding is the seat's
first bind, CC 3.3.6.4). CC's three new reader breaks (`a seat binding with no identity_key_id`, `a seat
binding of device_class phone`, `a seat binding without refs.head`) map to `binding_no_identity_key_id`,
`binding_device_class_phone` and `binding_no_head`.

v2: CC's `read_bundle` (structure only, voices taken as verified) runs over the 60 cases it can model, first
bundles and later ones: all 60 agree at rc20 436b5bc, which adds the seated-key check (holder rotation
by the holder's own counted voice), `holder_key_retired`, and the Invalid-first order. A refused statement
is no voice, so the projection carries counted voices only. (At 64c5918, 53 of 60 agreed.) Each of CC's 24 reader breaks maps to a case here with the same answer, its two valid later
samples to Valid cases, and its three cross-bundle checks to cases. CC's genesis payload samples (the valid
one now in set order), key-record samples, recovery inputs and broken row statements are replayed as in v1;
its five broken binding samples are each refused by `check_seat_binding`, and its valid one passes (v3: with
the seat's occurrence members added).

## One device per holder (`genesis_holder_device_v1.json`)

`gen_genesis_holder_device_v1.py` writes `genesis_holder_device_v1.json` (SHA-256
`e7800ed3aef61586152e830fdf573e649ce4342e3477f511a71929c80ba9fd5b`). The rule is CC 4.2.3 "One device per holder", with
refusal `holder_device_shared`, from CIRISConstitution v1.0-rc21 b016df4. The generator loads
`gen_genesis_bundles_v4.py` beside it, runs it into a scratch directory and discards that output, then
reuses its encoder, signer, mock PKI and case machinery. To that it adds only the 9c leaf's serial
extension (`1.3.6.1.4.1.41482.3.7`, a DER INTEGER) and eight first-bundle cases:

| Case | Leaves | Verdict |
|------|--------|---------|
| `distinct_serials` | Each holder names its own serial (the July serials) under its own f9 | Valid |
| `shared_serial` | A and B name one serial | `holder_device_shared` |
| `shared_serial_all` | All three name one serial | `holder_device_shared` |
| `shared_f9_distinct_serials` | One f9 signs all three leaves; distinct serials | Valid |
| `shared_f9_shared_serial` | One f9; A and C share a serial | `holder_device_shared` |
| `one_leaf_names_no_device` | A's leaf has no serial | Valid |
| `two_leaves_name_no_device` | A's and B's leaves have no serial | Valid |
| `serial_not_integer` | A's serial extension is an OCTET STRING | nothing: `genesis_holder_custody` / `custody_serial_malformed` |

The device is read only from a leaf that passed the custody gate. A leaf that names no device is not
compared, because CC 4.2.3 binds only where a leaf names one. A serial extension that is present but is not one DER INTEGER fitting u32 is not read as naming no device: it fails the custody gate. The file has the v4 case file's shape,
with its statements inline under `pool`. `genesis_holder_device_v2.json` carries the same cases over a
later generator, and `holder_device_cases` in `tests/genesis_bundle_v6_vectors.rs` replays that file.

    python3 -I gen_genesis_holder_device_v1.py > genesis_holder_device_v1.json

## Recovery commitments (`genesis_commitments_v1.json`)

`gen_genesis_commitments_v1.py` writes `genesis_commitments_v1.json`, SHA-256
`f461ec24079d9e449787e3fd7b5e9f9a93e02e4a2d155ca2d3de5946d432fd11`. It is built over the v4
generator in the same way as the holder-device file. It covers two CC 4.2.6 rules that apply to
every bundle, the first one included:
- `recovery_commitment_shared`: two seated holders carry one commitment.
- `recovery_commitment_is_holder_key`: a commitment is over a signing key the bundle seats, the
  holder's own or another holder's.

CIRISServer's trust-root audit found the gap. It has 7 cases: a valid first bundle, three
first-bundle refusals, a valid later bundle that moves a commitment to a fresh key, and two
later-bundle refusals. A commitment hashes a key set, so a reader sees only an equal set;
overlapping sets are for the ceremony to refuse when the bundle is minted. `genesis_commitments_v2.json`
carries the same cases over a later generator, and `recovery_commitment_cases` in
`tests/genesis_bundle_v6_vectors.rs` replays that file.

## Version 4 (`genesis_bundles_v4.json`, `pool_v4_*.json`)

`gen_genesis_bundles_v4.py` writes `genesis_bundles_v4.json` (SHA-256
`567899d79c3e4ceb6bda3bd3f617ed845eb29a48cf9ba3edfe8e3dd1372151c6`) and `pool_v4_0.json` … `pool_v4_7.json`.
It is version 3 with every seat binding carrying `dial_hints`, the CC 3.3.6.1 member that verify proposes for
rc22: `[ 1*4 [type, body] ]`, ordered, each body the CC 2.6.8 CIRIS-V4 hint body. The baseline seats carry
the hints a cold dial needs:
- seat 1: a DNS-name tcp hint, then a udp hint;
- seat 2: an IP-literal tcp hint, an unknown type 6 (carried and skipped), then an auto hint.

Each placement pins the seat's hints in the order signed. Twelve new cases break each rule:
- `seat_dial_hints_missing`: no hints, no tcp hint, or only an unknown type;
- `dial_hint_malformed`: port 0, a host with a space, http that is not https, a short rnode hint;
- `row_invalid`: an empty list, five entries, an entry that is not a pair, a text body, type 256.

That makes 128 cases. CC's reference reader (`tools/build_cc_signed_object_v2.py` at v1.0-rc21 b016df4, run
with `--cc`) agrees on all 70 cases it models.

`gen_genesis_reseat_v3.py` writes `genesis_reseat_v3.json` (SHA-256
`b68583252a60ee91b1394adef5b9b4b06c763c2a0330ef52bb1cd8757841c710`): version 2's cases, over v4. The
holder-device and commitment files are now built over v4. v3 and reseat v2 stay byte-identical and are no
longer replayed.

    python3 -I gen_genesis_bundles_v4.py --cc /path/to/build_cc_signed_object_v2.py --out .
    python3 -I gen_genesis_reseat_v3.py --out .

## Suites in force (`genesis_suites_v2.json`, `pool_suites_v2.json`)

`gen_genesis_suites_v2.py` (over `gen_genesis_join_v1.py`) writes 30 cases for the charter's `suites` member
as CC 2.6.1.13 and CDDL `genesis-suites` state it (CIRISConstitution v1.0-rc23-pre9, 45434457): a map of exactly
`signature` (COSE algorithm identifiers), `key_exchange` (`wrap_algorithm` wire strings) and `digest` (COSE hash
algorithm identifiers), each a non-empty set. The empty map, a missing, empty or non-array member, a fourth
member, an element of the wrong type and v1's free-form map are `genesis_bundle_schema`; a set out of order or
holding a repeat is `federation_set_semantics_unsorted`; a signature suite this reader does not implement refuses
no bundle (its caller reports the node behind); a recovery that names suites is `recovery_changes_other_seat`.

`genesis_suites_v1.json` (any non-empty map, contents unread) stays byte-identical and is no longer replayed;
`tests/genesis_bundle_v6_vectors.rs` records the six of its twelve answers the three-member rule moves.

`genesis_suites_v3.json` (`gen_genesis_suites_v3.py`, over `gen_genesis_join_v2.py` and
`gen_genesis_bundles_v7.py`) is v2 with every row only a later bundle names stating `cohort_scope`
`federation`, and one new case (`recovery_adds_suites` with A's new record stating no placement concludes
nothing, `row_invalid`): 31 cases, replayed by `suites_cases` in `tests/genesis_bundle_v6_vectors.rs`.
`genesis_suites_v2.json` is not replayed; `tests/cc_pre11_rules.rs` pins its digest, which CC cites.
