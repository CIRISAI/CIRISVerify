# Independent known answers for the shape of an election's window rows, `window:{state}` (CC 3.1.3, CC 4.5.13; the rule
# `window-step` of manifests/family_payloads_v2.cddl at v1.0-rc25). A window of an election has no opener:
#
#   window:held      states election_id where an opener would stand, and for a candidate's grace candidate. It names
#                    under refs.also.cites the rows that id is the digest of, and no target and no head.
#   window:landed,   name the signer's held row under refs.prev and what they counted under refs.also.cites, and no
#   window:refused   target. What the held row is one of is the fold's, so a landing of its own shows no more.
#
# A row of a private room names its signer's voice head under refs.also.voice, a landing too (CC 3.1.3.2), whether its
# window has an opener or not.
#
# window_rows_v1.json states the rows of a window that has an opener, and every answer of it stands. Reuses
# gen_row_statements_v5.py's CBOR encoder and composite signer (loaded with its output discarded). Shares no code with
# verify.
#   python3 -I gen_window_rows_v2.py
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
SEATINGS = [rref(5), rref(6)]
ELECTION = [-16, hashlib.sha256(b"an election id").digest()]
CANDIDATE = Key(25).iss
CITES = {"also": {"cites": SEATINGS}}
case("election_ballot_window_held", "The ballot window's held row: the election's id and the rows it is the digest of.",
     "held", CITES, "valid", election_id=ELECTION)
case("election_grace_held", "A candidate's grace: the candidate beside the election's id.", "held", CITES, "valid",
     election_id=ELECTION, candidate=CANDIDATE)
case("election_held_private_room", "In a private room the row names its voice's head too.", "held",
     {"also": {"cites": SEATINGS, "voice": [rref(7)]}}, "valid", election_id=ELECTION)
case("election_held_with_target", "An election's held row names no opener.", "held", {"target": T, **CITES}, REFS,
     election_id=ELECTION)
case("election_held_with_head", "An election's held row names no head.", "held", {"head": P, **CITES}, REFS,
     election_id=ELECTION)
case("election_held_no_cites", "An election's held row names the rows its id is the digest of.", "held", {"prev": P},
     REFS, election_id=ELECTION)
case("election_held_voice_only", "Naming a voice's head is naming none of them.", "held",
     {"also": {"voice": [rref(7)]}}, REFS, election_id=ELECTION)
case("election_held_no_refs", "An election's held row with no refs.", "held", None, REFS, election_id=ELECTION)
case("held_names_neither", "A held row that names neither an opener nor an election.", "held", CITES, REFS)
case("election_id_text", "The id is a digest.", "held", CITES, "invalid:malformed:election_id",
     election_id=ELECTION[1].hex())
case("election_id_short", "The id is a digest of 32 bytes.", "held", CITES, "invalid:malformed:election_id",
     election_id=[-16, ELECTION[1][:31]])
case("candidate_label", "A candidate is an identity reference.", "held", CITES, "invalid:malformed:candidate",
     election_id=ELECTION, candidate="ann")
case("election_held_with_score", "A window row carries no score.", "held", CITES, "invalid:malformed:score",
     election_id=ELECTION, score=1000000)
for state in ("landed", "refused"):
    case("election_" + state, "A landing of an election's window names the held row and no opener.", state,
         {"prev": P, "also": {"cites": [rref(3), rref(4)]}}, "valid")
    case("election_" + state + "_counted_none", "A landing that counted nothing names no cites.", state, {"prev": P},
         "valid")
    case("election_" + state + "_no_prev", "A landing names its held row.", state, {"also": {"cites": [rref(3)]}}, REFS)
    case("election_" + state + "_with_head", "A landing names no head.", state, {"prev": P, "head": rref(3)}, REFS)
    case("election_" + state + "_private_room", "In a private room a landing names its voice's head too.", state,
         {"prev": P, "also": {"cites": [rref(3)], "voice": [rref(7)]}}, "valid")
    case("election_" + state + "_private_room_counted_none", "The same where it counted nothing.", state,
         {"prev": P, "also": {"voice": [rref(7)]}}, "valid")
    case("election_" + state + "_two_voices", "A row names one voice's head.", state,
         {"prev": P, "also": {"voice": [rref(7), rref(8)]}}, "invalid:malformed:voice")
    case("election_" + state + "_voice_and_ack", "A role beside cites and voice.", state,
         {"prev": P, "also": {"ack": [rref(3)], "voice": [rref(7)]}}, REFS)
    case(state + "_private_room", "The landing of a window that has an opener, in a private room.", state,
         {"target": T, "prev": P, "also": {"cites": [rref(3)], "voice": [rref(7)]}}, "valid")
    case("election_" + state + "_other_role", "A landing names nothing beside prev and cites.", state,
         {"prev": P, "answers": rref(3)}, REFS)

out = {"_meta": {
    "spec": "CC 3.1.3, CC 4.5.13, v1.0-rc25: the shape of an election's window rows.",
    "generator": "gen_window_rows_v2.py (independent of verify), with gen_row_statements_v5.py's CBOR encoder and "
                 "composite signer.",
    "keys": "composite Key(n): ML-DSA-65 seed [n]*32, Ed25519 seed [(n+100)%256]*32; the author is Key(24), the "
            "candidate Key(25).",
    "row_statements": "expect is valid or invalid:malformed:{member}, read with the held keys.",
    "beside": "window_rows_v1.json: the rows of a window that has an opener. No answer of it moves."},
    "row_statements": cases}
name = os.path.join(here, "window_rows_v2.json")
with open(name, "w") as f:
    json.dump(out, f, indent=1, sort_keys=True)
    f.write("\n")
assert os.path.getsize(name) < 1_000_000
