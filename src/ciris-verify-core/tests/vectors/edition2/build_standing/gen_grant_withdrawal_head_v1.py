# Independent known answers for the bundle a grant's withdrawal acts from (CC 4.2.1 (3): "The holders end it by a
# withdraws of the grant row, counted by a strict majority of the holders of the bundle in force. That row names in
# refs.head the head it acts from"): one the grant names, or a later one of its lineage. Under any other the row ends
# nothing; under a bundle the reader does not hold, the verdict waits.
#
# Reuses the definitions of gen_build_standing_v4.py (its text before the cases; that file is not run as a whole and
# none of its files is written), so the keys, bundles, build row, grants and answers are v4's. Shares no code with
# verify. Run from this directory:
#
#   python3 -I gen_grant_withdrawal_head_v1.py
#
# It writes grant_withdrawal_head_v1.json (the cases) and build_standing_pool_gw1_0.json (the statements the published
# pools do not hold). It writes no other file.
import json, os, sys

here = os.path.dirname(os.path.abspath(__file__))
V4 = os.path.join(here, "gen_build_standing_v4.py")
src = open(V4).read()
cut = src.index("# ======================================================================== valid")
G = {"__file__": V4, "__name__": "gen_build_standing_v4_prefix"}
exec(compile(src[:cut], V4, "exec"), G)
(A, B, C, D, P, O, POOL, KEY_RECORDS, BUNDLES, G1, G2, G3, G4, FORK, OTHER, rref, grant, answer, build_row, case,
 cases, grant_withdrawal) = (G[k] for k in (
    "A", "B", "C", "D", "P", "O", "POOL", "KEY_RECORDS", "BUNDLES", "G1", "G2", "G3", "G4", "FORK", "OTHER", "rref",
    "grant", "answer", "build_row", "case", "cases", "grant_withdrawal"))

# The base grant of v4 names G2 (A, B, D); G1 (A, B, C) is the bundle before it and G4 (A, B, D) the one after it.
case("withdrawal_same_bundle", "A and B withdraw the grant from G2, the bundle it names: the grant ends.",
     "refused:grant_withdrawn", gw=grant_withdrawal())
case("withdrawal_later_bundle", "A and D withdraw it from G4, a later bundle of the lineage: the grant ends.",
     "refused:grant_withdrawn", gw=grant_withdrawal((A, D), head=G4))
case("withdrawal_older_bundle", "A and C withdraw it from G1, which G2 replaced (C is seated no more): 2 of G1's 3, "
     "and no end.", "stands", gw=grant_withdrawal((A, C), head=G1), wstate="none_held")
case("withdrawal_older_bundle_all", "Every holder of G1 withdraws it from there: no end either.", "stands",
     gw=grant_withdrawal((A, B, C), head=G1), wstate="none_held")
case("withdrawal_older_does_not_hide_later", "Three voices under G1 beside two under G4: the row under G4 is "
     "counted, though the other has more voices.", "refused:grant_withdrawn",
     gw=grant_withdrawal((A, B, C), head=G1) + grant_withdrawal((A, B), head=G4))
case("withdrawal_older_lends_no_voice", "Three voices under G1 beside one under G4: voices of two rows are not "
     "added, and the one under G4 is short.", "stands",
     gw=grant_withdrawal((A, B, C), head=G1) + grant_withdrawal((D,), head=G4), wstate="none_held")
case("withdrawal_other_lineage", "A and B withdraw it from the genesis of another lineage.", "stands",
     gw=grant_withdrawal((A, B), head=OTHER), wstate="none_held")
case("withdrawal_void_fork", "A and B withdraw it from a rival of G2 that the reader holds void.", "stands",
     gw=grant_withdrawal((A, B), head=FORK), wstate="none_held")
case("withdrawal_bundle_not_held", "A and B withdraw it from G3, which the reader does not hold: it waits on that "
     "bundle.", "waiting:bundle", gw=grant_withdrawal((A, B), head=G3))

# A grant that names G1, counted there by A and C.
_g, _gid = grant(voices=(A, C), head=G1)
_acc, _acc_id = answer(grant_id=_gid)
_old = dict(row=build_row(head=G1, stands_on=_acc_id)[0], grant_sts=_g, answers=[_acc])
case("withdrawal_from_the_grants_own_older_bundle", "The grant names G1, and A and C withdraw it from G1: the grant "
     "ends, though G1 is not in force.", "refused:grant_withdrawn",
     gw=grant_withdrawal((A, C), head=G1, target=_gid), **_old)
case("withdrawal_two_bundles_later", "The same grant, withdrawn by B and D from G4.", "refused:grant_withdrawn",
     gw=grant_withdrawal((B, D), head=G4, target=_gid), **_old)

# A grant that names two bundles: one it is counted over, and a further head.
_f, _fid = grant(edit=lambda p: p["refs"].__setitem__("further_heads", [rref(OTHER)]))
_facc, _facc_id = answer(grant_id=_fid)
_two = dict(row=build_row(stands_on=_facc_id)[0], grant_sts=_f, answers=[_facc])
case("withdrawal_from_a_further_head", "The grant names G2 and, as a further head, OTHER; A and B withdraw it from "
     "OTHER: descent from any bundle the grant names is enough.", "refused:grant_withdrawn",
     gw=grant_withdrawal((A, B), head=OTHER, target=_fid), **_two)
case("withdrawal_from_neither_head", "The same grant, withdrawn from G1: older than G2 and not of OTHER's lineage.",
     "stands", gw=grant_withdrawal((A, B), head=G1, target=_fid), wstate="none_held", **_two)

ids = [c["id"] for c in cases]
assert len(ids) == len(set(ids)), "duplicate case id"

# ---- write ----
PUBLISHED = ["build_standing_pool_v1_0.json", "build_standing_pool_v1_1.json", "build_standing_pool_v2_0.json",
             "build_standing_pool_v3_0.json", "build_standing_pool_v3_1.json", "build_standing_pool_v4_0.json",
             "build_standing_pool_fm1_0.json"]
HELD = {}
for n in PUBLISHED:
    with open(os.path.join(here, n)) as f:
        HELD.update(json.load(f)["statements"])
used = set(KEY_RECORDS)
for c in cases:
    used.add(c["build_row"])
    for k in ("grant", "grant_withdrawals", "answers", "answer_withdrawals", "composers"):
        used.update(c[k] or [])
    for l in c["owner_binding"]["live"]:
        used.update([l["statement"], l["cosign"]])
    used.update(c["owner_binding"]["other_bindings"])
assert all(HELD.get(k, POOL[k]) == POOL[k] for k in used)
new = {k: POOL[k] for k in used if k not in HELD}
with open(os.path.join(here, "build_standing_pool_gw1_0.json"), "w") as f:
    json.dump({"statements": new}, f, indent=0, sort_keys=True); f.write("\n")
out = {
    "_meta": {
        "spec": "CC 4.2.1 (3) and CC 3.1.2.1 (descent from any bundle a grant names) at CIRISConstitution v1.0-rc25",
        "generator": "gen_grant_withdrawal_head_v1.py over gen_build_standing_v4.py's definitions (independent of "
                     "verify)",
        "keys": "as build_standing_v4.json",
        "verdicts": "as build_standing_v4.json",
        "kernel": "withdrawal_not_from_grant_bundle is the Kernel's name for a withdrawal under a bundle that is none "
                  "of the grant's and descends from none (root.rs, withdrawal_counts)",
        "pool_files": PUBLISHED + ["build_standing_pool_gw1_0.json"],
    },
    "key_records": KEY_RECORDS,
    "binding_signer_seeds": [5, 6, 7, 8, 10],
    "bundles": BUNDLES,
    "pipeline": P.iss, "owner": O.iss,
    "cases": cases,
}
with open(os.path.join(here, "grant_withdrawal_head_v1.json"), "w") as f:
    json.dump(out, f, indent=1, sort_keys=True); f.write("\n")
print("%d cases, %d new statements" % (len(cases), len(new)), file=sys.stderr)
