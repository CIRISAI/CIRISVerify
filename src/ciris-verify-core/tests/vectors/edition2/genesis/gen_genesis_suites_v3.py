# v3: v2 over gen_genesis_join_v2.py and gen_genesis_bundles_v7.py (CIRISConstitution v1.0-rc23-pre12 8bf8e0d, CC 2.1):
# every row only a later bundle names (A's new and recovery-key records) states cohort_scope `federation` (CC 3.1); the rows the
# first bundle names state none. One new case: recovery_adds_suites with A's new record stating no placement concludes
# nothing (row_invalid; the rows are read before the recovery's rule). The pool is split in two to stay under the
# size limit. gen_genesis_suites_v2.py and its outputs stay as they were. v2's header follows.
#
# gen_genesis_suites_v2.py: the genesis charter's `suites` as CIRISConstitution v1.0-rc23-pre9 (45434457) states it,
# CC 2.6.1.13 and CDDL rule `genesis-suites`. Replaces v1's replay; v1 and its pool stay byte-identical.
#
# The rules these cases fix:
#   - `suites` is optional; present, it is a map of exactly three members, each a non-empty set:
#     `signature` (COSE algorithm identifiers, int), `key_exchange` (wrap_algorithm wire strings, text) and
#     `digest` (COSE hash algorithm identifiers, int). An empty map, a missing or empty member, any other member,
#     or an element of the wrong type is genesis_bundle_schema;
#   - a set out of order or holding a repeat is federation_set_semantics_unsorted, as every set of the charter;
#   - a suite this reader does not implement is no refusal of the bundle: the bundle reads Valid and its caller
#     reports the node behind (CC 2.6.1.13);
#   - absent, the charter reads as today (the minted genesis is unchanged);
#   - the placement carries the map as signed (`suites`: its CBOR, hex);
#   - a recovery that changes `suites` is recovery_changes_other_seat.
#
# Reuses gen_genesis_join_v1.py (and through it gen_genesis_bundles_v6.py): its CBOR encoder, composite signer,
# mock attestation PKI and parties, loaded with its output written to a scratch directory; shares no code with
# verify.
#   python3 -I gen_genesis_suites_v3.py --out .
# It writes genesis_suites_v3.json and pool_suites_v3_0.json, pool_suites_v3_1.json.
import json, os, runpy, sys, tempfile

here = os.path.dirname(os.path.abspath(__file__))
OUT = sys.argv[sys.argv.index("--out") + 1] if "--out" in sys.argv else "."
argv = sys.argv
with tempfile.TemporaryDirectory() as scratch:
    sys.argv = ["gen_genesis_join_v2.py", "--out", scratch]
    g = runpy.run_path(os.path.join(here, "gen_genesis_join_v2.py"))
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


def s(xs):
    """A set: sorted by the bytewise order of each element's encoding."""
    return sorted(xs, key=enc)


COMPOSITE, SHA256 = -70100, -16
KG2, ROOM = "x25519_mlkem768_aes256_gcm_hkdf_sha256", "xwing_hpke_aes256_gcm_hkdf_sha256"
SUITES = {"signature": [COMPOSITE], "key_exchange": s([KG2, ROOM]), "digest": [SHA256]}
# A signature suite this reader does not implement, beside the composite (-70199: an identifier no reader names).
AHEAD = {"signature": s([COMPOSITE, -70199]), "key_exchange": [KG2], "digest": [SHA256]}

at = [T2]


def nxt():
    at[0] += 1000
    return at[0]


def good(cid, desc, value, signers=(A, B, C), counted=None):
    p = later((A, B, C), GN, 2, OID, at=nxt(), charter_edit=with_suites(value))
    case(cid, desc, [voice(k, p) for k in signers], held(*GN), None,
         valid(p, placed(p, (A, B, C), counted or signers, [G])), predecessors=pre("first"))
    return p


def bad(cid, desc, value, token="genesis_bundle_schema", edit=None):
    p = later((A, B, C), GN, 2, OID, at=nxt(), charter_edit=edit or with_suites(value))
    case(cid, desc, [voice(k, p) for k in (A, B, C)], held(*GN), None, inv(p, token), predecessors=pre("first"))


PS = good("suites_named", "A later bundle naming the three kinds; A, B and C sign: Valid, the map carried as signed.",
          SUITES)
good("suites_named_majority", "The same change signed by A and B only: a strict majority, Valid.", SUITES, (A, B))
PU = later((A, B, C), GN, 2, OID, at=nxt(), charter_edit=with_suites(SUITES))
case("suites_named_count_unmet", "The same change signed by A alone: counted as today, it concludes nothing.",
     [voice(A, PU)], held(*GN), None, none(PU, "genesis_bundle_count_unmet"), predecessors=pre("first"))
good("suites_ahead_of_reader", "A signature suite this reader does not implement beside the composite: the bundle "
     "is Valid (its caller reports the node behind, CC 2.6.1.13).", AHEAD)
good("suites_one_each", "One suite of each kind: Valid.",
     {"signature": [COMPOSITE], "key_exchange": [KG2], "digest": [SHA256]})

bad("suites_empty_map", "suites as the empty map.", {})
bad("suites_not_a_map", "suites as an array.", [COMPOSITE])
bad("suites_text", "suites as text.", "ml-dsa-65-ed25519")
bad("suites_v1_shape", "v1's free-form map (sign, kex, digest as a map, since): no longer read.",
    {"sign": ["ml-dsa-65-ed25519"], "kex": ["x-wing"], "digest": {"form": -16}, "since": 2})
for k in ("signature", "key_exchange", "digest"):
    bad(f"suites_missing_{k}", f"suites without `{k}`.", {m: v for m, v in SUITES.items() if m != k})
    bad(f"suites_empty_{k}", f"`{k}` the empty set.", dict(SUITES, **{k: []}))
    bad(f"suites_{k}_not_array", f"`{k}` a lone element, not a set.", dict(SUITES, **{k: SUITES[k][0]}))
bad("suites_extra_member", "A fourth member beside the three.", dict(SUITES, since=2))
bad("suites_signature_text", "`signature` holding a name, not a COSE identifier.",
    dict(SUITES, signature=["ml-dsa-65-ed25519"]))
bad("suites_digest_text", "`digest` holding a name, not a COSE identifier.", dict(SUITES, digest=["sha-256"]))
bad("suites_key_exchange_int", "`key_exchange` holding an integer, not a wire string.",
    dict(SUITES, key_exchange=[-70100]))
bad("suites_signature_unsorted", "`signature` out of order.", dict(SUITES, signature=s([COMPOSITE, -70199])[::-1]),
    "federation_set_semantics_unsorted")
bad("suites_key_exchange_repeat", "`key_exchange` holding a repeat.", dict(SUITES, key_exchange=[KG2, KG2]),
    "federation_set_semantics_unsorted")
bad("other_unknown_member", "A charter member no reader names (`algorithms`).", None,
    edit=lambda c: c.__setitem__("algorithms", SUITES))
bad("suites_and_other_unknown_member", "Good suites beside an unknown member: the unknown member refuses it.", None,
    edit=lambda c: (c.__setitem__("suites", SUITES), c.__setitem__("algorithms", {})))

# a recovery changes only its own seat
CN = ["recA", "rk_1", "rec_2", "rec_3"] + SEAT_ROWS
NEXT_A = {A.iss: hd(commitment([A_REC2])), B.iss: hd(commitment([REC[2]])), C.iss: hd(commitment([REC[3]]))}
PR = later((A, B, C), CN, 2, OID, commits=NEXT_A, charter_edit=with_suites(SUITES))
case("recovery_adds_suites", "A recovers under its recovery key and the bundle also names suites: a recovery "
     "changes only its own seat.", [va(REC[1], PR)], held(*CN), None, inv(PR, "recovery_changes_other_seat"),
     predecessors=pre("first"))
CN_U = ["recA_unplaced", "rk_1", "rec_2", "rec_3"] + SEAT_ROWS
PR_U = later((A, B, C), CN_U, 2, OID, commits=NEXT_A, charter_edit=with_suites(SUITES))
case("recovery_adds_suites_record_unplaced", "recovery_adds_suites with A's new record stating no cohort_scope: only "
     "the rows the lineage's first bundle named are placed by a bundle, so the record is no row of it and the "
     "recovery concludes nothing (its rows are read before the recovery's own rule).", [va(REC[1], PR_U)],
     held(*CN_U), None, none(PR_U, "genesis_bundle_row_invalid", "row_invalid"), predecessors=pre("first"))

# a bundle on one that named suites, keeping them or dropping them: counted as today
L_S = placed(PS, (A, B, C), (A, B, C), [G])
PK = later((A, B, C), GN, 3, oid_of(PS), at=nxt(), charter_edit=with_suites(SUITES))
case("suites_kept", "A third bundle keeping the suites; A and B sign.", [voice(k, PK) for k in (A, B)], held(*GN),
     None, valid(PK, placed(PK, (A, B, C), (A, B), [L_S])), predecessors=pre("suites_named"))
PD = later((A, B, C), GN, 3, oid_of(PS), at=nxt())
case("suites_dropped", "A third bundle that names no suites again; A and B sign.", [voice(k, PD) for k in (A, B)],
     held(*GN), None, valid(PD, placed(PD, (A, B, C), (A, B), [L_S])), predecessors=pre("suites_named"))

out = {
    "_meta": {
        "spec": "CC 2.6.1.13 `suites` and CDDL genesis-suites (CIRISConstitution v1.0-rc23-pre9, 45434457; "
                "signed_object_v2.cddl 15107557): a map of exactly signature, key_exchange and digest, each a "
                "non-empty set; every row's placement (CC 2.1, v1.0-rc23-pre12 8bf8e0d)",
        "generator": "gen_genesis_suites_v3.py over gen_genesis_join_v2.py (independent of verify)",
        "keys": "As genesis_join_v2.json.",
        "verdicts": "as genesis_join_v2.json",
        "predecessors": "as genesis_join_v2.json",
        "placement": "as genesis_join_v2.json, with suites: the charter's suites map in CBOR (hex), or null",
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


write("genesis_suites_v3.json", out)
for i, chars in enumerate(("01234567", "89abcdef")):
    write("pool_suites_v3_%d.json" % i, {k: v for k, v in POOL.items() if k[0] in chars})
print(len(cases), "cases;", len(POOL), "pool entries")
