# gen_genesis_suites_v1.py: a genesis charter that names the suites in force (CIRISConstitution, the suite rotation,
# 2026-11-30, the day-one reader). Earlier files and their pools are unchanged and still replayed.
#
# The rules these cases fix:
#   - the charter admits ONE more optional member, `suites`, and it must be a non-empty map (else
#     genesis_bundle_schema: the empty map would either name no suite in force or say "absent" a second way);
#     the day-one reader checks nothing inside a non-empty map and refuses nothing for its contents;
#   - absent, the charter reads as today (the minted genesis is unchanged);
#   - a bundle naming suites stands or falls by everything else, counted exactly as today (a strict majority of
#     the predecessor's holders); the placement carries the map as signed (`suites`: its CBOR, hex);
#   - every other member the charter does not name stays genesis_bundle_schema;
#   - a recovery changes only its own seat, so one that adds `suites` is recovery_changes_other_seat.
#
# Reuses gen_genesis_join_v1.py (and through it gen_genesis_bundles_v6.py): its CBOR encoder, composite signer,
# mock attestation PKI and parties, loaded with its output written to a scratch directory; shares no code with
# verify.
#   python3 -I gen_genesis_suites_v1.py --out .
# It writes genesis_suites_v1.json and pool_suites_v1.json.
import json, os, runpy, sys, tempfile

here = os.path.dirname(os.path.abspath(__file__))
OUT = sys.argv[sys.argv.index("--out") + 1] if "--out" in sys.argv else "."
argv = sys.argv
with tempfile.TemporaryDirectory() as scratch:
    sys.argv = ["gen_genesis_join_v1.py", "--out", scratch]
    g = runpy.run_path(os.path.join(here, "gen_genesis_join_v1.py"))
sys.argv = argv
globals().update({k: v for k, v in g.items() if not k.startswith("__") and k not in ("OUT", "write", "out")})
cases.clear(); POOL.clear(); cc_projections.clear()


def with_suites(value):
    return lambda c: c.__setitem__("suites", value)


def placed(p, holders, counted, preds, **kw):
    out = place(p, holders, counted, preds, **kw)
    s = p["charter"].get("suites")
    out["suites"] = enc(s).hex() if s is not None else None
    return out


G = dict(GOOD_PLACEMENT, past=[], further_prev=[], recovery_retired_keys={}, suites=None)
case("first", "The first bundle, no suites: A, B and C sign.", V3, held(*ALL), an,
     [bundle(OID, "valid", placement=G)])

GN = ["rec_1", "rec_2", "rec_3"] + SEAT_ROWS
# Contents this reader does not know: names, a nested map, a number. Unchecked.
SUITES = {"sign": ["ml-dsa-65-ed25519", "suite-not-yet-known"], "kex": ["x-wing"], "digest": {"form": -16},
          "since": 2}

PS = later((A, B, C), GN, 2, OID, charter_edit=with_suites(SUITES))
case("suites_named", "A later bundle whose charter names suites this reader does not know; A, B and C sign: "
     "Valid, the map carried as signed.", [voice(k, PS) for k in (A, B, C)], held(*GN), None,
     valid(PS, placed(PS, (A, B, C), (A, B, C), [G])), predecessors=pre("first"))
PS2 = later((A, B, C), GN, 2, OID, at=T2 + 1000, charter_edit=with_suites(SUITES))
case("suites_named_majority", "The same change signed by A and B only: a strict majority, Valid.",
     [voice(k, PS2) for k in (A, B)], held(*GN), None, valid(PS2, placed(PS2, (A, B, C), (A, B), [G])),
     predecessors=pre("first"))
PS3 = later((A, B, C), GN, 2, OID, at=T2 + 2000, charter_edit=with_suites(SUITES))
case("suites_named_count_unmet", "The same change signed by A alone: counted as today, it concludes nothing.",
     [voice(A, PS3)], held(*GN), None, none(PS3, "genesis_bundle_count_unmet"), predecessors=pre("first"))
PE = later((A, B, C), GN, 2, OID, at=T2 + 3000, charter_edit=with_suites({}))
case("suites_empty_map", "suites as the empty map: genesis_bundle_schema (absent is today's suites; present names "
     "at least one).", [voice(k, PE) for k in (A, B, C)], held(*GN), None, inv(PE, "genesis_bundle_schema"),
     predecessors=pre("first"))
PA = later((A, B, C), GN, 2, OID, at=T2 + 4000, charter_edit=with_suites(["ml-dsa-65-ed25519"]))
case("suites_not_a_map", "suites as an array: genesis_bundle_schema.", [voice(k, PA) for k in (A, B, C)],
     held(*GN), None, inv(PA, "genesis_bundle_schema"), predecessors=pre("first"))
PT = later((A, B, C), GN, 2, OID, at=T2 + 5000, charter_edit=with_suites("ml-dsa-65-ed25519"))
case("suites_text", "suites as text: genesis_bundle_schema.", [voice(k, PT) for k in (A, B, C)],
     held(*GN), None, inv(PT, "genesis_bundle_schema"), predecessors=pre("first"))
PO = later((A, B, C), GN, 2, OID, at=T2 + 6000, charter_edit=lambda c: c.__setitem__("algorithms", SUITES))
case("other_unknown_member", "A charter member no reader names (`algorithms`): still genesis_bundle_schema.",
     [voice(k, PO) for k in (A, B, C)], held(*GN), None, inv(PO, "genesis_bundle_schema"), predecessors=pre("first"))
PB = later((A, B, C), GN, 2, OID, at=T2 + 7000,
           charter_edit=lambda c: (c.__setitem__("suites", SUITES), c.__setitem__("algorithms", {})))
case("suites_and_other_unknown_member", "suites beside an unknown member: the unknown member refuses it.",
     [voice(k, PB) for k in (A, B, C)], held(*GN), None, inv(PB, "genesis_bundle_schema"), predecessors=pre("first"))

# a recovery changes only its own seat
CN = ["recA", "rk_1", "rec_2", "rec_3"] + SEAT_ROWS
NEXT_A = {A.iss: hd(commitment([A_REC2])), B.iss: hd(commitment([REC[2]])), C.iss: hd(commitment([REC[3]]))}
PR = later((A, B, C), CN, 2, OID, commits=NEXT_A, charter_edit=with_suites(SUITES))
case("recovery_adds_suites", "A recovers under its recovery key and the bundle also names suites: a recovery "
     "changes only its own seat.", [va(REC[1], PR)], held(*CN), None, inv(PR, "recovery_changes_other_seat"),
     predecessors=pre("first"))

# a bundle on one that named suites, keeping them or dropping them: counted as today
PK = later((A, B, C), GN, 3, oid_of(PS), at=T2 + 9000, charter_edit=with_suites(SUITES))
L_S = placed(PS, (A, B, C), (A, B, C), [G])
case("suites_kept", "A third bundle keeping the suites; A and B sign.", [voice(k, PK) for k in (A, B)], held(*GN),
     None, valid(PK, placed(PK, (A, B, C), (A, B), [L_S])), predecessors=pre("suites_named"))
PD = later((A, B, C), GN, 3, oid_of(PS), at=T2 + 10000)
case("suites_dropped", "A third bundle that names no suites again; A and B sign.", [voice(k, PD) for k in (A, B)],
     held(*GN), None, valid(PD, placed(PD, (A, B, C), (A, B), [L_S])), predecessors=pre("suites_named"))

out = {
    "_meta": {
        "spec": "CC 2.6.1.11 genesis charter, `suites` (CIRISConstitution, the suite rotation, 2026-11-30: the "
                "day-one reader tolerates the member, a map, contents unchecked)",
        "generator": "gen_genesis_suites_v1.py over gen_genesis_join_v1.py (independent of verify)",
        "keys": "As genesis_join_v1.json.",
        "verdicts": "as genesis_join_v1.json",
        "predecessors": "as genesis_join_v1.json",
        "placement": "as genesis_join_v1.json, with suites: the charter's suites map in CBOR (hex), or null",
    },
    "attestation_root_der": ROOT.der.hex(),
    "parties": {n: {"n": k.n, "kid": k.kid.hex(), "iss": k.iss} for n, k in
                (("A", A), ("B", B), ("C", C), ("S1", S1), ("S2", S2), ("A_NEW", A_NEW), ("A_REC1", REC[1]),
                 ("A_REC2", A_REC2))},
    "seat_xwing": {n: {"transit_xwing_pubkey": seat_keys(k)[0].hex(), "onion_hop_xwing_pubkey": seat_keys(k)[1].hex()}
                   for n, k in (("S1", S1), ("S2", S2))},
    "cases": cases,
}


def write(name_, obj):
    with open(os.path.join(OUT, name_), "w") as fh:
        json.dump(obj, fh, indent=1, sort_keys=True)
        fh.write("\n")


write("genesis_suites_v1.json", out)
write("pool_suites_v1.json", dict(POOL))
print(len(cases), "cases;", len(POOL), "pool entries")
