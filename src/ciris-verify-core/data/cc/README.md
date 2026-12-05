# Vendored CIRISConstitution data

| File | CC source | CC commit | SHA-256 (LF) |
|------|-----------|-----------|--------------|
| `family_authorship.json` | `manifests/family_authorship.json`, CC's canonical extract of the `authorship` and `second_signers` cells of `manifests/family_model.json` | `ee06cae` (v1.0-rc23-pre15) | `7ac6469d136e340be83fbcc8ebd0643858f844f1941ebb17ce7850bc4d75167c`; source model `69f1dbf0191c76aa8e2ab60388643c32132316446b72f19379826dcc1b6d4289` |
| `namespace_registry.json` | `manifests/namespace_registry.json` | `ee06cae` (v1.0-rc23-pre15) | `0a17f6fa9d890d61c176fb22942c0aa84bf9622ef6776208c9bb66bd3d77acdc` |
| `family_blind.json` | the `blind` cell of every family of `manifests/family_model.json` (CC 2.6.1.10), cut by `scripts/revendor_cc.py` | `ee06cae` (v1.0-rc23-pre15) | `8212b065efbe5fed62fa3e474ac3ef1120e81e652e10fba7de4f6066581714fc`; source model `69f1dbf0191c76aa8e2ab60388643c32132316446b72f19379826dcc1b6d4289` |

The tag `v1.0-rc23-pre15` is the tag object `f54902798337826559bc1a4737edf36bbfb20410` over commit
`ee06cae20819c987c6572300b9513c62e1f0941c`; its RFC 3161 tokens are CC's
`formal/vendor/holon/timestamps/pre15/` (committed after the tag, on rc23 4309588f). The manifests this crate reads or
pins, by SHA-256 at that commit (`tests/cc_pre11_rules.rs` pins the vendored ones):

| CC file | SHA-256 |
|---|---|
| `manifests/family_model.json` | `69f1dbf0191c76aa8e2ab60388643c32132316446b72f19379826dcc1b6d4289` |
| `manifests/namespace_registry.json` | `0a17f6fa9d890d61c176fb22942c0aa84bf9622ef6776208c9bb66bd3d77acdc` |
| `manifests/family_authorship.json` | `7ac6469d136e340be83fbcc8ebd0643858f844f1941ebb17ce7850bc4d75167c` |
| `manifests/family_payloads_v2.cddl` | `1442641d0697afd72c9fea63bed34c2efaafb031ebf8bb595649f39c4ee39823` |
| `manifests/refusal_tokens.tsv` (378 rows) | `ca2cfa50648cc946c56eb90ddb833e1c98900a8b3e95e6488f044c753e23beaa` |
| `manifests/namespace_match_vectors.json` | `dc4fb414be5383cf7aaaeafc3da0ec31e4fc83aa30aad07b0fd6c278085e572f` |
| `manifests/family_select_vectors.json` | `cf043525f48445e82d5dff0c922d6db04ad1bfa0b77025ef3a2548ad124bfbdd` |
| `constitution/constants.tsv` | `809b1983c93faf09acde40b59e4becbf81e520b28830386fa478f3e4e6325de9` |
| `manifests/signed_object_v2.cddl` | `3295198dd6731afa1d4da6a47867d127e51b32a0b27e426c467e1b11763ead2b` |
| `manifests/family_placement.tsv` | `8ee2d24151753f5f0b37d1fef83105e23a81539b26fe6179760f882d952097fa` |
| `manifests/governance_policy.json` | `0f3e48e41e1e77ffb3c930214dca8ee03097288daa1798c855f0f3828a6356f0` |

`refusal_tokens.tsv` is vendored as a test vector (`tests/vectors/cc/refusal_tokens.tsv`): the tests
check each token this reader names against its kind there. `further_prev_not_newest` is a `detail`
(CC 2.6.1.11), as `edition2::genesis::Malformed::FurtherPrevNotNewest` returns it under
`genesis_bundle_malformed`; no top-level token and no re-cut of the join vectors (CIRISVerify#363).

`namespace_registry.json` is embedded by `src/namespace_match.rs` (`include_str!`), the
port of CC's reference matcher `tools/cc_namespace_match.py`. Its replay vectors are
vendored from the same commit at `tests/vectors/cc/namespace_match_vectors.json`
(SHA-256 `dc4fb414be5383cf7aaaeafc3da0ec31e4fc83aa30aad07b0fd6c278085e572f`, 1,385
vectors) and run by `tests/namespace_match_vectors.rs`, which also checks the registry
digest above. The registry at v1.0-rc23-pre15 (ee06cae) holds 194 families (pre14 added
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
`cf043525f48445e82d5dff0c922d6db04ad1bfa0b77025ef3a2548ad124bfbdd`) and run by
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
the members of each family's rows that are minted blind (CC 2.6.1.10; at v1.0-rc23-pre15, blind members
for 180 of the 194 families). The row reader refuses a row that carries one of them clear,
`blind_member_sealed`. `scripts/revendor_cc.py` cuts it from the model with the other files.
