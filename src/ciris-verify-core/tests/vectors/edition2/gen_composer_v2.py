# Independent known answers for composers (withdraws / recants; CC 2.4.1, CC's ruling of 2026-11-21): a composer
# carries no `dimension` (it scores nothing); its leaf, and so its authorship, are those of the row it names in
# refs.target, which the caller holds and supplies (target: row id, family id, payload); where the caller
# supplies none and the composer's rule reads the leaf, it waits on that row. The header's family stays the
# family of the act. A supersedes is not a composer: it replaces its target with a full statement of its own,
# states its own dimension and is judged by its own leaf. Read under CC's vendored family model (rc22, membership:{stage}: leaf widening|removal =>
# counted ; authored).
#
# v2 (CIRISConstitution v1.0-rc23-pre12, CC 2.1): every row and composer states its placement, `cohort_scope` with
# the group id it asks. v1's cases are kept, each placed in the membership's community (community_id the group's
# derived id; a group:roster composer likewise), with three added: a composer stating no placement, one placed in
# a community without its id, and one placed in a community with a family_id too, each refused at the door
# (edition2_payload_invalid:<member>) before any family reading. composer_v1.json is unchanged beside it.
#
# Reuses gen_row_statements_v4.py's own CBOR encoder and composite signer (loaded with its output discarded);
# shares no code with verify.
#   python3 -I gen_composer_v2.py > composer_v2.json
import base64, contextlib, hashlib, io, json, os, runpy, sys

here = os.path.dirname(os.path.abspath(__file__))
with contextlib.redirect_stdout(io.StringIO()):
    g = runpy.run_path(os.path.join(here, "gen_row_statements_v4.py"))
A, B, statement, enc, T0 = g["A"], g["B"], g["statement"], g["enc"], g["T0"]

FAM = "membership:.stage"
TARGET_ID = bytes([0x7a]) * 32
OTHER_ID = bytes([0x7b]) * 32
tref = lambda d: [2, [-16, d]]
target = lambda dim: {"row_id_hex": TARGET_ID.hex(), "family_id": FAM,
                      "payload_hex": enc({"asserted_at": T0 - 1000, "dimension": dim}).hex()}
# The membership's community: its id derived from a founding (CEG-group/2, CC 3.1.3).
_gd = hashlib.sha256(enc(["CEG-group/2", "community", sorted([A.iss, B.iss], key=enc), T0 - 10000,
                          bytes(range(32))])).digest()
GID = "group-" + base64.urlsafe_b64encode(_gd).rstrip(b"=").decode()
PLACED = {"cohort_scope": "community", "community_id": GID}
counted = dict(PLACED, asserted_at=T0, refs={"target": tref(TARGET_ID)})
authored = dict(counted, author=A.iss)

cases = []


def case(cid, desc, rtype, payload, expect, tgt=None, family=FAM, signer=A):
    c = {"id": cid, "description": desc, "row_type": rtype, "family": family,
         "statement_hex": statement(signer, "s", rtype, family, payload)[0].hex(),
         "held_key_seeds": [signer.ml_seed[0]], "expect": expect}
    if tgt is not None:
        c["target"] = tgt
    cases.append(c)


for rt in ("withdraws", "recants"):
    case(f"{rt}_states_dimension", f"A {rt} carrying its target's dimension: a composer scores nothing.", rt,
         dict(counted, dimension="membership:widening:v1"), "invalid:malformed:dimension",
         target("membership:widening:v1"))
case("supersedes_states_own_dimension", "A supersedes is a replacement, not a composer: it states its own dimension "
     "(widening: counted) and reads its own leaf.", "supersedes",
     dict(counted, dimension="membership:widening:v1"), "valid", target("membership:widening:v1"))
case("supersedes_own_leaf_not_targets", "A supersedes whose own leaf (proposal: authored) differs from its target's "
     "(widening: counted) is judged by its own: authored, its author signs.", "supersedes",
     dict(authored, dimension="membership:proposal:v1"), "valid", target("membership:widening:v1"))
case("supersedes_without_dimension", "A supersedes of membership:{stage} with no dimension of its own: its leaf is "
     "unknown and the target's is not taken.", "supersedes", counted, "family_invalid:authorship_undetermined",
     target("membership:widening:v1"))
case("withdraws_target_counted", "A withdraws whose target is membership:widening: counted (no author).", "withdraws",
     counted, "valid", target("membership:widening:v1"))
case("withdraws_target_counted_with_author", "The target's leaf makes it counted: an author is refused.", "withdraws",
     authored, "family_invalid:author_column", target("membership:widening:v1"))
case("withdraws_target_authored", "A withdraws whose target is membership:proposal: authored, its author signs.",
     "withdraws", authored, "valid", target("membership:proposal:v1"))
case("recants_target_authored_without_author", "Target membership:proposal is authored: no author is refused.",
     "recants", counted, "family_invalid:author_column", target("membership:proposal:v1"))
case("withdraws_target_not_supplied", "No target supplied and the rule reads the leaf: waits on refs.target.",
     "withdraws", counted, "waiting:row:" + TARGET_ID.hex())
case("withdraws_target_other_row", "The supplied target is not the row refs.target names.", "withdraws", counted,
     "family_invalid:target_mismatch", dict(target("membership:widening:v1"), row_id_hex=OTHER_ID.hex()))
case("withdraws_names_no_target_supplied", "A composer naming no target, with a target supplied.", "withdraws",
     dict(PLACED, asserted_at=T0), "family_invalid:target_mismatch", target("membership:widening:v1"))
case("withdraws_names_no_target", "A composer naming no target, none supplied: the leaf is unknown.", "withdraws",
     dict(PLACED, asserted_at=T0), "family_invalid:authorship_undetermined")
case("withdraws_leaf_free_family", "group:roster's rule reads no leaf: no target needed, counted.", "withdraws",
     counted, "valid", family="group:roster")
case("scores_ignores_target", "A scores row (not a composer) reads its own dimension; a supplied target is ignored.",
     "scores", dict(PLACED, asserted_at=T0, dimension="membership:widening:v1"), "valid",
     target("membership:proposal:v1"))
# ---- Placement (CC 2.1): a composer states its own ----
_unplaced = {k: v for k, v in counted.items() if k not in PLACED}
case("withdraws_unplaced", "withdraws_target_counted stating no cohort_scope: refused at the door, whatever its "
     "target.", "withdraws", _unplaced, "invalid:edition2_payload_invalid:cohort_scope",
     target("membership:widening:v1"))
case("recants_unplaced", "A recants stating no cohort_scope, no target supplied: the door refuses before the "
     "family reading would wait.", "recants", _unplaced, "invalid:edition2_payload_invalid:cohort_scope")
case("withdraws_community_without_id", "A withdraws placed in a community with no community_id.", "withdraws",
     dict(_unplaced, cohort_scope="community"), "invalid:edition2_payload_invalid:community_id",
     target("membership:widening:v1"))
case("withdraws_community_with_family_id", "A withdraws placed in its community that names a family_id too.",
     "withdraws", dict(counted, family_id=GID), "invalid:edition2_payload_invalid:family_id",
     target("membership:widening:v1"))

json.dump({"_meta": {"spec": "CC 2.4.1 (ruling of 2026-11-21): withdraws and recants carry no dimension and take the target's leaf; supersedes reads its own. CC 2.1 (v1.0-rc23-pre12): every row and composer states its placement",
                     "generator": "gen_composer_v2.py (encoder and signer of gen_row_statements_v4.py; independent of verify)",
                     "model": "vendored"},
           "cases": cases}, sys.stdout, indent=1, sort_keys=True)
sys.stdout.write("\n")
