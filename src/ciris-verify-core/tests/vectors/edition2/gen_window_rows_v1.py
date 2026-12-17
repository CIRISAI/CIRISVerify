# Independent known answers for the shape of the window rows, `window:{state}` (CC 3.3.6.4, rc24, text to follow):
#
#   window:held      names the opener under refs.target and no head. refs.prev is optional, refs.further_prev stands
#                    only beside refs.prev, and any other role is as check_refs reads it. Which rows it may name under
#                    prev is the fold's.
#   window:landed,   name the opener under refs.target and one held row under refs.prev, may name what they counted
#   window:refused   under refs.also.cites, and name nothing else.
#
# It replaces one answer of room/private_room_rows_v3.json (`held_with_prev`: refused there, valid here); that file
# stays byte-identical. Reuses gen_row_statements_v5.py's CBOR encoder and composite signer (loaded with its output
# discarded). Shares no code with verify.
#   python3 -I gen_window_rows_v1.py
import base64, contextlib, hashlib, io, json, os, runpy, tempfile

here = os.path.dirname(os.path.abspath(__file__))
cwd = os.getcwd()
with tempfile.TemporaryDirectory() as scratch, contextlib.redirect_stdout(io.StringIO()):
    os.chdir(scratch)
    g = runpy.run_path(os.path.join(here, "gen_row_statements_v5.py"))
    os.chdir(cwd)
Key, statement, T0 = g["Key"], g["statement"], g["T0"]

ROOM = "group-" + base64.urlsafe_b64encode(hashlib.sha256(b"room one").digest()).rstrip(b"=").decode()
PERSON = Key(24)
def rref(n): return [2, [-16, bytes([n]) * 32]]

cases = []
def case(cid, desc, state, refs, expect, **edit):
    p = {"author": PERSON.iss, "dimension": "window:%s:v1" % state, "refs": refs, "asserted_at": T0,
         "cohort_scope": "community", "community_id": ROOM}
    p.update(edit)
    p = {k: v for k, v in p.items() if v is not None}
    cases.append({"id": cid, "description": desc, "row_type": "scores", "family": "window:.state",
                  "statement_hex": statement(PERSON, "s", "scores", "window:.state", p)[0].hex(),
                  "held_key_seeds": [PERSON.ml_seed[0]], "expect": expect})

T, P, REFS = rref(1), rref(2), "invalid:malformed:refs"
case("held", "A held row: the opener under target.", "held", {"target": T}, "valid")
case("held_with_prev", "A held row naming a row under prev.", "held", {"target": T, "prev": P}, "valid")
case("held_with_prev_and_further_prev", "further_prev beside prev.", "held",
     {"target": T, "prev": P, "further_prev": [rref(3), rref(4)]}, "valid")
case("held_with_prev_and_cites", "prev beside also.cites.", "held",
     {"target": T, "prev": P, "also": {"cites": [rref(3)]}}, "valid")
case("held_with_cites", "A held row with also.cites and no prev.", "held",
     {"target": T, "also": {"cites": [rref(3)]}}, "valid")
case("held_further_prev_alone", "further_prev stands only beside prev.", "held",
     {"target": T, "further_prev": [rref(3)]}, "invalid:malformed:further_prev")
case("held_further_prev_unsorted", "further_prev is a sorted set.", "held",
     {"target": T, "prev": P, "further_prev": [rref(4), rref(3)]}, "invalid:set_order:further_prev")
case("held_with_head", "A held row names no head.", "held", {"target": T, "head": P}, REFS)
case("held_with_prev_and_head", "A head beside prev.", "held", {"target": T, "prev": P, "head": rref(3)}, REFS)
case("held_prev_no_target", "A held row with prev that names no opener.", "held", {"prev": P}, REFS)
case("held_no_refs", "A held row with no refs.", "held", None, REFS)
case("held_with_prev_and_score", "A window row carries no score.", "held", {"target": T, "prev": P},
     "invalid:malformed:score", score=1000000)
for state in ("landed", "refused"):
    case(state, "A landing: the opener, the held row under prev, what it counted under cites.", state,
         {"target": T, "prev": P, "also": {"cites": [rref(3), rref(4)]}}, "valid")
    case(state + "_no_prev", "A landing that names no held row.", state, {"target": T}, REFS)
    case(state + "_with_further_prev", "A landing names exactly one row under prev.", state,
         {"target": T, "prev": P, "further_prev": [rref(3)]}, REFS)
    case(state + "_with_head", "A landing names no head.", state, {"target": T, "prev": P, "head": rref(3)}, REFS)

out = {"_meta": {
    "spec": "CC 3.3.6.4, rc24 (text to follow): the shape of the window rows.",
    "generator": "gen_window_rows_v1.py (independent of verify), with gen_row_statements_v5.py's CBOR encoder and "
                 "composite signer.",
    "keys": "composite Key(n): ML-DSA-65 seed [n]*32, Ed25519 seed [(n+100)%256]*32; the author is Key(24).",
    "row_statements": "expect is valid, invalid:malformed:{member} or invalid:set_order:{member} (a set unsorted or "
                      "repeating an element), read with the held keys.",
    "replaces": "room/private_room_rows_v3.json held_with_prev (refused there)."},
    "row_statements": cases}
name = os.path.join(here, "window_rows_v1.json")
with open(name, "w") as f:
    json.dump(out, f, indent=1, sort_keys=True)
    f.write("\n")
assert os.path.getsize(name) < 1_000_000
