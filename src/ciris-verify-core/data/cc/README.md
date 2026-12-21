# Vendored CIRISConstitution data

| File | CC source | CC commit | SHA-256 (LF) |
|------|-----------|-----------|--------------|
| `family_authorship.json` | `manifests/family_authorship.json`, CC's canonical extract of the `authorship` and `second_signers` cells of `manifests/family_model.json` | `5134916` (rc24) | `f5423e428790cfae64dd6009f6cd2874fe5e1c22154eec24b727bf41647a551b`; source model `345a96f99a3e710c9412224f826d0850aa8db09c17faaaa27ccdad76c2e2447c` |
| `namespace_registry.json` | `manifests/namespace_registry.json` | `5134916` (rc24) | `e3d7db2ccf7a3100807689b6a13726aff33981517cc3966f3dda23b9c4aef5a0` |
| `family_blind.json` | the `blind` cell of every family of `manifests/family_model.json` (CC 2.6.1.10), cut by `scripts/revendor_cc.py` | `5134916` (rc24) | `422b5e23d05629e9021db2a96eef4cdfe057bad2a9ea6ab721ea875147c4455a`; source model `345a96f99a3e710c9412224f826d0850aa8db09c17faaaa27ccdad76c2e2447c` |

25.2.0 is vendored at the rc24 branch commit `5134916dc45f3a67ef26729ee7b65e3e6061a5a2` (not a tag), which adds CC
3.1.12, the four `study` families (`study:statement`, `study:comparison`, `study:link`, `study:use`). 23.16.0 was
vendored at `v1.0-rc24-pre1` (ac10449b): tag object `0a65550004c9170161083367c75718aa10af1837` over
commit `ac10449b12a71c9614a77efb0e6a625106156c71`. The work was written against the rc24 branch commit `5ca89be` (CC
had not yet tagged rc24); from 5ca89be to the tag only source digests and the refusal table's `p2:` line references
moved. 23.15.0 vendored the tag `v1.0-rc23-pre15` (tag object `f54902798337826559bc1a4737edf36bbfb20410`
over commit `ee06cae20819c987c6572300b9513c62e1f0941c`). The manifests this crate reads or pins, by SHA-256 at
5134916 (`tests/cc_pre11_rules.rs` pins the vendored ones):

| CC file | SHA-256 |
|---|---|
| `manifests/family_model.json` | `345a96f99a3e710c9412224f826d0850aa8db09c17faaaa27ccdad76c2e2447c` |
| `manifests/namespace_registry.json` | `e3d7db2ccf7a3100807689b6a13726aff33981517cc3966f3dda23b9c4aef5a0` |
| `manifests/family_authorship.json` | `f5423e428790cfae64dd6009f6cd2874fe5e1c22154eec24b727bf41647a551b` |
| `manifests/family_payloads_v2.cddl` | `e6c3c10069504345ccfbea8b223fe08e80afb4ebd91487453c762197a3d0e27e` |
| `manifests/refusal_tokens.tsv` (408 rows) | `e014aca2250aa826db71cb970b0e2b97674149cb437ec529b423f2ce81f5c1a5` |
| `manifests/namespace_match_vectors.json` | `3a3683e2c05179b794545a6ba8d52f9c461a51219e9cab75e0ff50b96db09362` |
| `manifests/family_select_vectors.json` | `f492de9f8fd8f53686313f0de42b02d5c6de578649e4083f9a50e7335aa9027b` |
| `constitution/constants.tsv` | `4335a82f9ae8b67d35d32fc921c501079ec0a1d5cb76b86b3a7d594bb49211bc` |
| `manifests/signed_object_v2.cddl` | `34cb0f59e8f4a611ad95f918402b8fdb60c55f9fedb2bf3cc5cff8dcf333ee68` |
| `manifests/family_placement.tsv` | `810ca2fef3151f6e6032ec0e3d40111430803d14abb1e3752338531cab1ae04a` |
| `manifests/governance_policy.json` | `fed765e0669f5182c805f796714de89f3fed4a2605de2fe96c0bda01a9d70365` |

`refusal_tokens.tsv` is vendored as a test vector (`tests/vectors/cc/refusal_tokens.tsv`): the tests
check each token this reader names against its kind there. `further_prev_not_newest` is a `detail`
(CC 2.6.1.11), as `edition2::genesis::Malformed::FurtherPrevNotNewest` returns it under
`genesis_bundle_malformed`; no top-level token and no re-cut of the join vectors (CIRISVerify#363).

`namespace_registry.json` is embedded by `src/namespace_match.rs` (`include_str!`), the
port of CC's reference matcher `tools/cc_namespace_match.py`. Its replay vectors are
vendored from the same commit at `tests/vectors/cc/namespace_match_vectors.json`
(SHA-256 `3a3683e2c05179b794545a6ba8d52f9c461a51219e9cab75e0ff50b96db09362`, 1,415
vectors) and run by `tests/namespace_match_vectors.rs`, which also checks the registry
digest above. The registry at rc24 5134916 holds 199 families (CC 3.1.12 adds the four `study` families);
at v1.0-rc24-pre1 (ac10449) it held 195 (rc24 adds
`provenance:file_manifest:{target}`); at v1.0-rc23-pre15 (ee06cae) it held 194 (pre14 added
`holon:stake`); rc23 (0e80f21) held 189, and over v1.0-rc22 (187) rc23 adds
`regard:{subject_kind}` and `ballot:moderation_action` (CC's `manifests/shape_delta_rc22.tsv` lists every change). v1.0-rc22 added
`mls:leaf_vouch` and `window:{state}` over v1.0-rc22-pre4 (185). (pre4 added `act:ack`, `delivery_ack:{stream_id}` and
`holon:claim`, and retired `delivery_receipt`, the three `transparency_log` families,
`lineage_witness`, `trust:blessing` and `cosign`; `trust:blessing:v1` binds under
`trust:{job}:{version}` like any other job.)

To refresh every vendored file at once: `python3 -I scripts/revendor_cc.py <commit-or-tag>`
(it rewrites the pinned digests and commit constants; vector counts asserted by the tests and
this README are updated by hand). By hand: `git -C ../CIRISConstitution show <commit>:manifests/namespace_registry.json`
(and the vectors), then update the commit and digests here and the constants in
`src/namespace_match.rs`.

`family_authorship.json` is embedded by `src/edition2/family.rs` (`include_str!`,
`FAMILY_AUTHORSHIP_JSON`) and read by `VendoredFamilyModel`. Its selector arms are
evaluated by `edition2::family::select`, the port of CC's reference evaluator
`tools/cc_family_select.py`, against the row's leaf (its `dimension` bound under the
family by `namespace_match::bind_leaf`) and the caller's `SelectContext`. CC's replay
vectors `manifests/family_select_vectors.json` (279 vectors) are vendored at
`tests/vectors/cc/family_select_vectors.json` (SHA-256
`831934a3cae6919e64cd30a2b9c6fcaa7865948522c22513b04ef2570228a5fd`) and run by
`tests/family_select_vectors.rs`, which pins both digests, the commit and the source
model digest. The `count` cells those vectors also exercise are not in CC's extract:
`tests/vectors/cc/family_count_cells.json` carries the count cells written as arms, cut
from the same model (test-only; not embedded):

    git -C ../CIRISConstitution show ee06cae:manifests/family_model.json > /tmp/fm.json
    python3 -I -c 'import hashlib,json,sys; raw=open(sys.argv[1],"rb").read(); m=json.loads(raw); print(json.dumps({"_meta":{"source":"manifests/family_model.json","source_sha256":hashlib.sha256(raw).hexdigest(),"cells":"count"},"families":{r["family"]:{"value":r["count"].get("value"),"source":r["count"].get("source"),"arms":[{"when":a["when"],"doors":a["doors"]} for a in r["count"]["arms"]]} for r in m["rows"] if r["count"].get("arms")}},indent=1,sort_keys=True))' /tmp/fm.json > family_count_cells.json

To refresh the family files: `git -C ../CIRISConstitution show <commit>:manifests/family_authorship.json`
and `:manifests/family_select_vectors.json`, regenerate the count cells as above, then
update the commit and digests here, the constants in `src/edition2/family.rs` and in
`tests/family_select_vectors.rs`.

What the vendored model admits: an `authored` / `counted` answer sets the author column;
`unknown` and `gap` are `FamilyFault::AuthorshipUndetermined`, a null answer (every arm
false) `FamilyFault::NoArmHolds`. A second-signer role is admitted when its `when` holds;
when any entry's `when` is unknown the cell is unknown and no second signer is admitted.
A `gap` member, `owner_of_sub` (the owner the owner-binding of `sub` names, which the
row does not carry) and `target` (`key:record`'s `predecessor_key`: the issuer of the row
`refs.target` names, CC 3.1.3) are never admitted from the vendored model.

`act` is never a payload member (CC 2.6.1.9): the family check derives it when the
caller's `SelectContext` leaves it out. One statement of a row that carries an `author`
is `own` (`statement_act`), and the statements of one counted row read together
(`verify_group_row_in_family`) are `group`; `verify_row_in_family_as_given` derives
nothing (a harness withholding `act`).

`location_proof:{version}` reads authorship `subject` (CC 2.6.1.3): the row is authored by the
attested key, so `author` MUST be the CWT `sub` and `iss` the author, with no second signer. The
vendored model carries it as the role `edition2::family::AUTHOR_IS_SUBJECT` on an authored rule.

`family_blind.json` is embedded by `src/edition2/blind.rs` (`include_str!`, `FAMILY_BLIND_JSON`):
the members of each family's rows that are minted blind (CC 2.6.1.10; at rc24, blind members
for 181 of the 195 families). The row reader refuses a row that carries one of them clear,
`blind_member_sealed`. `scripts/revendor_cc.py` cuts it from the model with the other files.
