# Vendored CIRISConstitution data

| File | CC source | CC commit | SHA-256 (LF) |
|------|-----------|-----------|--------------|
| `family_authorship.json` | `manifests/family_authorship.json`, CC's canonical extract of the `authorship` and `second_signers` cells of `manifests/family_model.json` | `c43bf0a` (v1.0-rc23-pre11) | `ffae492d2de8d2c577ee73a959a5a4feb8a68cf734891200749c6917ca9c5e1a`; source model `73ee34a1b73fdd85e9ee00ace930d1fb355b00c8bc80c1710204c0db3edb01f6` |
| `namespace_registry.json` | `manifests/namespace_registry.json` | `c43bf0a` (v1.0-rc23-pre11) | `b778b7e1afab10ccaab567efeef83860762c5aead72da1b4310c70cacc607ce5` |
| `family_blind.json` | the `blind` cell of every family of `manifests/family_model.json` (CC 2.6.1.10), cut by `scripts/revendor_cc.py` | `c43bf0a` (v1.0-rc23-pre11) | `e496713b9540778bec31f1b6632f5b016e66f586e4d4caa1f989eaa91b21128d`; source model `73ee34a1b73fdd85e9ee00ace930d1fb355b00c8bc80c1710204c0db3edb01f6` |

The tag `v1.0-rc23-pre11` is the tag object `3058e735f82cee133f626986285762a6e7a77757` over commit
`c43bf0a203cc75d3e4fa558cabe4ef574180b153`; its RFC 3161 tokens are CC's
`formal/vendor/holon/timestamps/pre11/` (committed after the tag). The manifests this crate reads or
pins, by SHA-256 at that commit (`tests/cc_pre11_rules.rs` pins the vendored ones):

| CC file | SHA-256 |
|---|---|
| `manifests/family_model.json` | `73ee34a1b73fdd85e9ee00ace930d1fb355b00c8bc80c1710204c0db3edb01f6` |
| `manifests/namespace_registry.json` | `b778b7e1afab10ccaab567efeef83860762c5aead72da1b4310c70cacc607ce5` |
| `manifests/family_authorship.json` | `ffae492d2de8d2c577ee73a959a5a4feb8a68cf734891200749c6917ca9c5e1a` |
| `manifests/family_payloads_v2.cddl` | `e52be62d049ac372be22a183d633158214bf2e36ebafe42ebad01f953c069c97` |
| `manifests/refusal_tokens.tsv` (368 rows) | `4b03579092b72928549f5f9efd91be57c650d324d896807bba6e63708e1f2f57` |
| `manifests/namespace_match_vectors.json` | `7273c0d426550a38c25c4426b6fba0cc7dfc632fe25edf893485459d4061e270` |
| `manifests/family_select_vectors.json` | `6e35b0b63a0a63875cf87e5d7c067bc7ff9043732c759f342017621830b46bc4` |
| `constitution/constants.tsv` | `809b1983c93faf09acde40b59e4becbf81e520b28830386fa478f3e4e6325de9` |
| `manifests/signed_object_v2.cddl` | `15107557321d57806bc44db1b5ae88378abd85348f27cc7cd802e92bb3991cb9` |
| `manifests/family_placement.tsv` | `debc885617c9479880dfca86c3f750020f40201de7960900a575540ccd4b1fd8` |
| `manifests/governance_policy.json` | `8014d6cb55e025911e72f9586eb67615e7efcd4216fc138f3e770514812ac29b` |

`refusal_tokens.tsv` is vendored as a test vector (`tests/vectors/cc/refusal_tokens.tsv`): the tests
check each token this reader names against its kind there. `further_prev_not_newest` is a `detail`
(CC 2.6.1.11), as `edition2::genesis::Malformed::FurtherPrevNotNewest` returns it under
`genesis_bundle_malformed`; no top-level token and no re-cut of the join vectors (CIRISVerify#363).

`namespace_registry.json` is embedded by `src/namespace_match.rs` (`include_str!`), the
port of CC's reference matcher `tools/cc_namespace_match.py`. Its replay vectors are
vendored from the same commit at `tests/vectors/cc/namespace_match_vectors.json`
(SHA-256 `7273c0d426550a38c25c4426b6fba0cc7dfc632fe25edf893485459d4061e270`, 1,354
vectors) and run by `tests/namespace_match_vectors.rs`, which also checks the registry
digest above. The registry at v1.0-rc23-pre11 (c43bf0a) holds 189 families, as at rc23
(0e80f21); over v1.0-rc22 (187) rc23 adds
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
vectors `manifests/family_select_vectors.json` (270 vectors) are vendored at
`tests/vectors/cc/family_select_vectors.json` (SHA-256
`6e35b0b63a0a63875cf87e5d7c067bc7ff9043732c759f342017621830b46bc4`) and run by
`tests/family_select_vectors.rs`, which pins both digests, the commit and the source
model digest. The `count` cells those vectors also exercise are not in CC's extract:
`tests/vectors/cc/family_count_cells.json` carries the count cells written as arms, cut
from the same model (test-only; not embedded):

    git -C ../CIRISConstitution show c43bf0a:manifests/family_model.json > /tmp/fm.json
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
the members of each family's rows that are minted blind (CC 2.6.1.10; at v1.0-rc23-pre11, `body.note`
for 178 families and none for 11). The row reader refuses a row that carries one of them clear,
`blind_member_sealed`. `scripts/revendor_cc.py` cuts it from the model with the other files.
