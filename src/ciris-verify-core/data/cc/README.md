# Vendored CIRISConstitution data

| File | CC source | CC commit | SHA-256 (LF) |
|------|-----------|-----------|--------------|
| `family_authorship.json` | `manifests/family_authorship.json`, CC's canonical extract of the `authorship` and `second_signers` cells of `manifests/family_model.json` | `61b5854` (`v1.0-rc26`) | `f73e1f212fec964666426d430d927568ce715b66a2fd3dac67d3167eded5e77b`; source model `5a52fabcec26c58d06bf0294e7f3c2cf28201c1aa5f277226bb59e54840a5148` |
| `namespace_registry.json` | `manifests/namespace_registry.json` | `61b5854` (`v1.0-rc26`) | `90aab0f4c905a8e4399d7e00675ef82b44c571c657d586b977492b76d4bbd8e5` |
| `family_blind.json` | the `blind` cell of every family of `manifests/family_model.json` (CC 2.6.1.10), cut by `scripts/revendor_cc.py` | `61b5854` (`v1.0-rc26`) | `740058eca53fc10e163e30ab7e096cb451fc1a860fbcf4146fe76e3935369117`; source model `5a52fabcec26c58d06bf0294e7f3c2cf28201c1aa5f277226bb59e54840a5148` |

27.7.0 is vendored at the tag `v1.0-rc26`: tag object `281d0fc6e5aed6cad95943bda852a21a52111ab5` over commit
`61b58543ea72425bdaa81317f9f9b4e2e597e08d`. Over the rc25 commit 27.4.0 vendored, four authorship cells change and no
family is added or retired. The three `observation` families (`observation:access_assumption`,
`observation:reachability`, `observation:result:{kind}`) are signed by the key they are about (`subject`), and a
withdrawal of one by its author (CC 3.1.9.4). A `withdraws` by one signer of a `group:roster` row is `authored`, any
other act of that family `counted` (CC 2.4.1.1). The refusal table gains five rows (`duty_acceptance_adult_unstated`,
`membership_acceptance_unannounced`, `public_room_not_a_member_node`, `public_room_row_not_placed` and
`public_seat_band_not_adult`); this reader returns none of them. Not read at this door: the payload rule of
`observation:result:{kind}` and the member `adult` of an acceptance (CC 2.6.1.4).
27.4.0 was vendored at the rc25 branch commit `5d946ed1bb0d6eb784c1f349c2893e1dcf1d432e` (not a tag; CIRISConstitution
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
`v1.0-rc26` (`tests/cc_pre11_rules.rs` pins the vendored ones):

| CC file | SHA-256 |
|---|---|
| `manifests/family_model.json` | `5a52fabcec26c58d06bf0294e7f3c2cf28201c1aa5f277226bb59e54840a5148` |
| `manifests/namespace_registry.json` | `90aab0f4c905a8e4399d7e00675ef82b44c571c657d586b977492b76d4bbd8e5` |
| `manifests/family_authorship.json` | `f73e1f212fec964666426d430d927568ce715b66a2fd3dac67d3167eded5e77b` |
| `manifests/family_payloads_v2.cddl` | `18e68912f55b2203c320acc856f4dffb1354cbe36ddd24167581913e9c79c34f` |
| `manifests/refusal_tokens.tsv` (415 rows) | `67ab49285f401f0b0150ce9e34c04537eea866d0e279b2a481bf2b7801ae7598` |
| `manifests/namespace_match_vectors.json` | `cbfe1a226f3dad1340f15fa487bf5a6d142318a025bd982a9f5982b858ac72d3` |
| `manifests/family_select_vectors.json` | `46f5ce07e3364c468c256ed0114724b75d591e84c1b6d1ad043d69f3d58a2556` |
| `constitution/constants.tsv` | `742bd39c6c5baeff768dfee1904c5b95f382f621b1eee683a7a5ce384b2218e7` |
| `manifests/signed_object_v2.cddl` | `1cd1c2c66db80032553a570bf429149cadd6bc4a378e033e7450858ba2ae1b8e` |
| `manifests/family_placement.tsv` | `4570d228a89db66bb980207f185a5c80a75b8a2101a688451d64af940ba7b336` |
| `manifests/governance_policy.json` | `bbb919812f8ff194dfceed598f52eedfc897e0ce13015aef99a78804c9a5fec5` |

`refusal_tokens.tsv` is vendored as a test vector (`tests/vectors/cc/refusal_tokens.tsv`): the tests
check each token this reader names against its kind there. `further_prev_not_newest` is a `detail`
(CC 2.6.1.11), as `edition2::genesis::Malformed::FurtherPrevNotNewest` returns it under
`genesis_bundle_malformed`; no top-level token and no re-cut of the join vectors (CIRISVerify#363).

`namespace_registry.json` is embedded by `src/namespace_match.rs` (`include_str!`), the
port of CC's reference matcher `tools/cc_namespace_match.py`. Its replay vectors are
vendored from the same commit at `tests/vectors/cc/namespace_match_vectors.json`
(SHA-256 `cbfe1a226f3dad1340f15fa487bf5a6d142318a025bd982a9f5982b858ac72d3`, 1,437
vectors) and run by `tests/namespace_match_vectors.rs`, which also checks the registry
digest above. The registry at v1.0-rc26 holds 202 families, as at v1.0-rc24 (which adds `observation:result:{kind}`, `duty_seat:end`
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
vectors `manifests/family_select_vectors.json` (318 vectors) are vendored at
`tests/vectors/cc/family_select_vectors.json` (SHA-256
`46f5ce07e3364c468c256ed0114724b75d591e84c1b6d1ad043d69f3d58a2556`) and run by
`tests/family_select_vectors.rs`, which pins both digests, the commit and the source
model digest. The `count` cells those vectors also exercise are not in CC's extract:
`tests/vectors/cc/family_count_cells.json` carries the count cells written as arms, cut
from the same model (test-only; not embedded):

    git -C ../CIRISConstitution show v1.0-rc26:manifests/family_model.json > /tmp/fm.json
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
