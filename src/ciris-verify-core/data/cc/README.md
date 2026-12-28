# Vendored CIRISConstitution data

| File | CC source | CC commit | SHA-256 (LF) |
|------|-----------|-----------|--------------|
| `family_authorship.json` | `manifests/family_authorship.json`, CC's canonical extract of the `authorship` and `second_signers` cells of `manifests/family_model.json` | `5d946ed` (rc25, a branch commit) | `ef5a7f7ea9c153b542bee14521b0b5784c9dced540dd1a497c653222bc196fc6`; source model `2d029ce07809a1e0d26b2aa4b73a20f3559156b16deb2a0d41dd5bb89b94a65e` |
| `namespace_registry.json` | `manifests/namespace_registry.json` | `5d946ed` (rc25, a branch commit) | `ef242d022f7b84a0bc9302752d102a5e7afc73f96145256fee4c3e5efe92a03d` |
| `family_blind.json` | the `blind` cell of every family of `manifests/family_model.json` (CC 2.6.1.10), cut by `scripts/revendor_cc.py` | `5d946ed` (rc25, a branch commit) | `eaefc1bf9fc338b521c6099b758d0b8f2926d4306cd6fad7afc1816bb250d063`; source model `2d029ce07809a1e0d26b2aa4b73a20f3559156b16deb2a0d41dd5bb89b94a65e` |

27.4.0 is vendored at the rc25 branch commit `5d946ed1bb0d6eb784c1f349c2893e1dcf1d432e` (not a tag; CIRISConstitution
had not tagged rc25). Over the rc24 tag no cell of the family model or the registry changes: the family model's
`device_class` member of `identity:occurrence` becomes optional (required where the row states `cohort_scope` `self`
and carries no `for_key_id`, and on a seat's binding a genesis bundle names; CC 3.3.7, CC 2.6.1.4), the payload CDDL
follows it, the refusal table gains one row (`machine_key_under_person`, a detail of `kid_not_of_iss`), its
line references move, and the sentence of `accord_invocation_replayed` names a `notify` and a `drill` only. The same
commit carries the halt text the latch follows (CC 4.2.1.1, CC 4.2.1.3: each halt latches by itself with its own
fuse, and a halt is known by its row id, whatever `invocation_id` or `nonce` it shares with another row). The rules
for an agent in several places (CC
3.3.6, CC 2.6.1.7) are text, read by `edition2::keys`.
27.3.0 was vendored at the tag `v1.0-rc24`: tag object `5ef9b7a0fdbe316cefd51bfe010e381e6de2e08b` over commit
`c44b7c16fb0153c7462585fc3b3ae73b111bbe5a`. Over 5134916 it adds three families, `observation:result:{kind}`
(CC 3.1.9.4), `duty_seat:end` and `ballot:moderator_decline` (CC 4.5.13); no cell of an earlier family changes.
25.2.0 was vendored at the rc24 branch commit `5134916dc45f3a67ef26729ee7b65e3e6061a5a2` (not a tag), which adds CC
3.1.12, the four `study` families (`study:statement`, `study:comparison`, `study:link`, `study:use`). 23.16.0 was
vendored at `v1.0-rc24-pre1` (ac10449b): tag object `0a65550004c9170161083367c75718aa10af1837` over
commit `ac10449b12a71c9614a77efb0e6a625106156c71`. The work was written against the rc24 branch commit `5ca89be` (CC
had not yet tagged rc24); from 5ca89be to the tag only source digests and the refusal table's `p2:` line references
moved. 23.15.0 vendored the tag `v1.0-rc23-pre15` (tag object `f54902798337826559bc1a4737edf36bbfb20410`
over commit `ee06cae20819c987c6572300b9513c62e1f0941c`). The manifests this crate reads or pins, by SHA-256 at
rc25 `5d946ed` (`tests/cc_pre11_rules.rs` pins the vendored ones):

| CC file | SHA-256 |
|---|---|
| `manifests/family_model.json` | `2d029ce07809a1e0d26b2aa4b73a20f3559156b16deb2a0d41dd5bb89b94a65e` |
| `manifests/namespace_registry.json` | `ef242d022f7b84a0bc9302752d102a5e7afc73f96145256fee4c3e5efe92a03d` |
| `manifests/family_authorship.json` | `ef5a7f7ea9c153b542bee14521b0b5784c9dced540dd1a497c653222bc196fc6` |
| `manifests/family_payloads_v2.cddl` | `dac81c59635a8c9baab8271f2163807c60dc8f4d1bd18502c6a3aa7e17b3deb2` |
| `manifests/refusal_tokens.tsv` (410 rows) | `90b0d5bed2b9bc3f77e90ab76a7c3f32f7c6e7b49793cf9552c283da73971044` |
| `manifests/namespace_match_vectors.json` | `8f68da6bde71b99c3d630aa0f206e866396a7e1b94b55df1cf4972e125e12041` |
| `manifests/family_select_vectors.json` | `6db13a522c6d867509e0345be2a43b0389bd264d12a556eae0f5949c7207dda1` |
| `constitution/constants.tsv` | `742bd39c6c5baeff768dfee1904c5b95f382f621b1eee683a7a5ce384b2218e7` |
| `manifests/signed_object_v2.cddl` | `1cd1c2c66db80032553a570bf429149cadd6bc4a378e033e7450858ba2ae1b8e` |
| `manifests/family_placement.tsv` | `4570d228a89db66bb980207f185a5c80a75b8a2101a688451d64af940ba7b336` |
| `manifests/governance_policy.json` | `cc93d14b21f8139890f8b7f4479e446f72811bdb0023eb97bd32be53f73fc35c` |

`refusal_tokens.tsv` is vendored as a test vector (`tests/vectors/cc/refusal_tokens.tsv`): the tests
check each token this reader names against its kind there. `further_prev_not_newest` is a `detail`
(CC 2.6.1.11), as `edition2::genesis::Malformed::FurtherPrevNotNewest` returns it under
`genesis_bundle_malformed`; no top-level token and no re-cut of the join vectors (CIRISVerify#363).

`namespace_registry.json` is embedded by `src/namespace_match.rs` (`include_str!`), the
port of CC's reference matcher `tools/cc_namespace_match.py`. Its replay vectors are
vendored from the same commit at `tests/vectors/cc/namespace_match_vectors.json`
(SHA-256 `8f68da6bde71b99c3d630aa0f206e866396a7e1b94b55df1cf4972e125e12041`, 1,437
vectors) and run by `tests/namespace_match_vectors.rs`, which also checks the registry
digest above. The registry at rc25 5d946ed holds 202 families, as at v1.0-rc24 (which adds `observation:result:{kind}`, `duty_seat:end`
and `ballot:moderator_decline`); at rc24 5134916 it held 199 (CC 3.1.12 adds the four `study` families);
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
vectors `manifests/family_select_vectors.json` (288 vectors) are vendored at
`tests/vectors/cc/family_select_vectors.json` (SHA-256
`6db13a522c6d867509e0345be2a43b0389bd264d12a556eae0f5949c7207dda1`) and run by
`tests/family_select_vectors.rs`, which pins both digests, the commit and the source
model digest. The `count` cells those vectors also exercise are not in CC's extract:
`tests/vectors/cc/family_count_cells.json` carries the count cells written as arms, cut
from the same model (test-only; not embedded):

    git -C ../CIRISConstitution show 5d946ed1:manifests/family_model.json > /tmp/fm.json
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
the members of each family's rows that are minted blind (CC 2.6.1.10; at v1.0-rc24, blind members
for 188 of the 202 families). The row reader refuses a row that carries one of them clear,
`blind_member_sealed`. `scripts/revendor_cc.py` cuts it from the model with the other files.
