# Vendored CIRISConstitution data

| File | CC source | CC commit | SHA-256 (LF) |
|------|-----------|-----------|--------------|
| `family_authorship.json` | `manifests/family_authorship.json`, CC's canonical extract of the `authorship` and `second_signers` cells of `manifests/family_model.json` | `ac10449` (`v1.0-rc24-pre1`) | `89e7df273512e0e4931b5059ed22adc07932453b9fd1d5f63d2f9b556525d742`; source model `2490da3e7333a9f99ebdfa948cf44dcf03ace2c597e3f820ada8057070187f23` |
| `namespace_registry.json` | `manifests/namespace_registry.json` | `ac10449` (`v1.0-rc24-pre1`) | `3ebcb435ea52634225240aafdb7e8040e4b820cc0cd10ee23ccda6b503718685` |
| `family_blind.json` | the `blind` cell of every family of `manifests/family_model.json` (CC 2.6.1.10), cut by `scripts/revendor_cc.py` | `ac10449` (`v1.0-rc24-pre1`) | `a900efe64218a1240b7fbd3b19aeffc9bd56efd1c353ed5ee3e70b3c42b90fdb`; source model `2490da3e7333a9f99ebdfa948cf44dcf03ace2c597e3f820ada8057070187f23` |

23.16.0 is vendored at `v1.0-rc24-pre1` (ac10449b): tag object `0a65550004c9170161083367c75718aa10af1837` over
commit `ac10449b12a71c9614a77efb0e6a625106156c71`. The work was written against the rc24 branch commit `5ca89be` (CC
had not yet tagged rc24); from 5ca89be to the tag only source digests and the refusal table's `p2:` line references
moved. 23.15.0 vendored the tag `v1.0-rc23-pre15` (tag object `f54902798337826559bc1a4737edf36bbfb20410`
over commit `ee06cae20819c987c6572300b9513c62e1f0941c`). The manifests this crate reads or pins, by SHA-256 at
ac10449 (`tests/cc_pre11_rules.rs` pins the vendored ones):

| CC file | SHA-256 |
|---|---|
| `manifests/family_model.json` | `2490da3e7333a9f99ebdfa948cf44dcf03ace2c597e3f820ada8057070187f23` |
| `manifests/namespace_registry.json` | `3ebcb435ea52634225240aafdb7e8040e4b820cc0cd10ee23ccda6b503718685` |
| `manifests/family_authorship.json` | `89e7df273512e0e4931b5059ed22adc07932453b9fd1d5f63d2f9b556525d742` |
| `manifests/family_payloads_v2.cddl` | `fffca8debfd73a49689b10d90329a9d9e2ec2400c7bf5d7b015f44db0ce7b4ed` |
| `manifests/refusal_tokens.tsv` (393 rows) | `197fb3c9dac33a82af3b8a5725c36d223c641768d1c3a6643eab698c4884da29` |
| `manifests/namespace_match_vectors.json` | `a93904e1ab3006e5c95a9176e38bdf3415e5e7a5cac3ffc90024bc69dfe7c111` |
| `manifests/family_select_vectors.json` | `831934a3cae6919e64cd30a2b9c6fcaa7865948522c22513b04ef2570228a5fd` |
| `constitution/constants.tsv` | `4335a82f9ae8b67d35d32fc921c501079ec0a1d5cb76b86b3a7d594bb49211bc` |
| `manifests/signed_object_v2.cddl` | `3295198dd6731afa1d4da6a47867d127e51b32a0b27e426c467e1b11763ead2b` |
| `manifests/family_placement.tsv` | `043ca4bd271bac582e15f89d575fdd37650e90bd9f3f6e4b0cf2e415b0bcf9bf` |
| `manifests/governance_policy.json` | `0f3e48e41e1e77ffb3c930214dca8ee03097288daa1798c855f0f3828a6356f0` |

`refusal_tokens.tsv` is vendored as a test vector (`tests/vectors/cc/refusal_tokens.tsv`): the tests
check each token this reader names against its kind there. `further_prev_not_newest` is a `detail`
(CC 2.6.1.11), as `edition2::genesis::Malformed::FurtherPrevNotNewest` returns it under
`genesis_bundle_malformed`; no top-level token and no re-cut of the join vectors (CIRISVerify#363).

`namespace_registry.json` is embedded by `src/namespace_match.rs` (`include_str!`), the
port of CC's reference matcher `tools/cc_namespace_match.py`. Its replay vectors are
vendored from the same commit at `tests/vectors/cc/namespace_match_vectors.json`
(SHA-256 `a93904e1ab3006e5c95a9176e38bdf3415e5e7a5cac3ffc90024bc69dfe7c111`, 1,391
vectors) and run by `tests/namespace_match_vectors.rs`, which also checks the registry
digest above. The registry at v1.0-rc24-pre1 (ac10449) holds 195 families (rc24 adds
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
