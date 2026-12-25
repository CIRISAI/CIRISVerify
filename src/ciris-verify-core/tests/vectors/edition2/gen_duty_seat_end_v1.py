# Independent known answers for the shape of a `duty_seat:end` row (CC 4.5.13, CC 3.1.3, CC 2.6.1.4 `duty-seat-end`;
# CIRISConstitution rc24): the end of one duty seat by a count.
#
#   The row is counted and carries no author, and its type is `scores` with no score. It states its dimension, is
#   placed at `community` and names the room in community_id, names the one holder (an identity reference, equal to
#   the statement's CWT sub) and the one duty (text), and names the newest counted roster head its voices stand on
#   under refs.head, with further heads under refs.further_heads. It names no target.
#   Whether the duty is in force in the room, whether the holder holds that seat, and whether the voices meet a count
#   are the fold's, and no case here reads them.
#
# Reuses gen_row_statements_v5.py's CBOR encoder and composite signer (loaded with its output discarded). Shares no
# code with verify.
#   python3 -I gen_duty_seat_end_v1.py
import base64, contextlib, hashlib, io, json, os, runpy, tempfile

here = os.path.dirname(os.path.abspath(__file__))
cwd = os.getcwd()
with tempfile.TemporaryDirectory() as scratch, contextlib.redirect_stdout(io.StringIO()):
    os.chdir(scratch)
    g = runpy.run_path(os.path.join(here, "gen_row_statements_v5.py"))
    os.chdir(cwd)
Key, statement, enc, T0 = g["Key"], g["statement"], g["enc"], g["T0"]

FAMILY = "duty_seat:end"
def gref(label): return "group-" + base64.urlsafe_b64encode(hashlib.sha256(label).digest()).rstrip(b"=").decode()
ROOM, OTHER = gref(b"room one"), gref(b"household one")
CAROL, DAVE, FRANK = Key(31), Key(32), Key(33)      # two voices of the room, and the holder whose seat ends
def rref(n): return [2, [-16, bytes([n]) * 32]]
HEAD = rref(1)


def payload(**edit):
    p = {"dimension": "duty_seat:end:v1", "cohort_scope": "community", "community_id": ROOM, "holder": FRANK.iss,
         "duty": "moderate", "refs": {"head": HEAD}, "asserted_at": T0}
    p.update(edit)
    return {k: v for k, v in p.items() if v is not None}


cases = []
def case(cid, desc, expect, voice=CAROL, sub=FRANK.iss, **edit):
    cases.append({"id": cid, "description": desc, "row_type": "scores", "family": FAMILY,
                  "statement_hex": statement(voice, sub, "scores", FAMILY, payload(**edit))[0].hex(),
                  "held_key_seeds": [voice.ml_seed[0]], "expect": expect})


def bad(member): return "invalid:edition2_payload_invalid:" + member

case("end", "One voice of the row that ends Frank's moderate seat in the room.", "valid")
case("end_other_voice", "A second voice over the same payload.", "valid", voice=DAVE)
case("end_further_heads", "Further roster heads beside the head.", "valid",
     refs={"head": HEAD, "further_heads": [rref(2), rref(3)]})
case("end_declared_duty", "A duty the room's policy declares: any text; whether it is in force is the fold's.", "valid",
     duty="greet")
case("end_signed_by_the_holder", "The holder's own statement reads at the door; that it is no voice of the recall is "
     "the fold's.", "valid", voice=FRANK)

case("with_author", "The row is counted: it carries no author.", bad("author"), author=CAROL.iss)
case("with_score", "Its type is scores, and it carries no score.", bad("score"), score=1000000)
case("sub_the_room", "The statement's sub is the holder, not the room.", bad("sub"), sub=ROOM)
case("sub_a_voice", "The statement's sub is the holder, not the voice that signs.", bad("sub"), sub=CAROL.iss)
case("sub_another_holder", "A holder other than the sub: the recalls of two holders are two rows.", bad("sub"),
     holder=DAVE.iss)
case("no_dimension", "It scores its dimension.", bad("dimension"), dimension=None)
case("no_cohort_scope", "It states its placement.", bad("cohort_scope"), cohort_scope=None)
case("placed_at_federation", "It is placed at community, not at federation.", bad("cohort_scope"),
     cohort_scope="federation", community_id=None)
case("placed_at_affiliations", "It is placed at community, not at affiliations.", bad("cohort_scope"),
     cohort_scope="affiliations")
case("placed_at_family", "It is placed at community, not at family.", bad("cohort_scope"),
     cohort_scope="family", community_id=None, family_id=OTHER)
case("placed_at_self", "It is placed at community, not at self.", bad("cohort_scope"),
     cohort_scope="self", community_id=None)
case("no_community_id", "It names the room.", bad("community_id"), community_id=None)
case("community_id_not_a_group", "The room is a group reference.", bad("community_id"), community_id="room-one")
case("community_with_family_id", "A row at community carries no family_id.", bad("family_id"), family_id=OTHER)
case("no_holder", "It names the one holder.", bad("holder"), holder=None)
case("holder_bare_key", "The holder is an identity reference, not a bare key.", bad("holder"), holder=bytes([7]) * 32)
case("holder_a_group", "The holder is an identity reference, not a group.", bad("holder"), holder=ROOM)
case("no_duty", "It names the one duty.", bad("duty"), duty=None)
case("duty_a_number", "A duty is text.", bad("duty"), duty=1)
case("duty_a_set", "It names one duty, not a set of them.", bad("duty"), duty=["moderate", "review"])
case("no_refs", "It names the roster head its voices stand on.", bad("refs"), refs=None)
case("no_head", "Further heads stand beside a head.", bad("refs"), refs={"further_heads": [rref(2)]})
case("with_target", "It names no target.", bad("refs"), refs={"head": HEAD, "target": rref(4)})
case("further_heads_unsorted", "further_heads is a sorted set.", "invalid:set_order:further_heads",
     refs={"head": HEAD, "further_heads": [rref(3), rref(2)]})
case("further_heads_empty", "further_heads is never empty.", "invalid:malformed:further_heads",
     refs={"head": HEAD, "further_heads": []})
case("dimension_uppercase_version", "An uppercase version tail.",
     "invalid:dimension_refused:namespace_dimension_case_malformed", dimension="duty_seat:end:V1")
case("dimension_no_version", "A dimension with no version.", "invalid:dimension_refused:missing_version_segment",
     dimension="duty_seat:end")

# The voices of one counted row: one payload, one row id.
voices = [CAROL, DAVE]
p = payload()
sts = [statement(k, FRANK.iss, "scores", FAMILY, p) for k in voices]
group = {"id": "two_voices_one_row", "description": "Two voices over one payload are one counted row: each is valid "
         "under the family model CC ships, and both name one row id.", "family": FAMILY, "act": "group",
         "statements_hex": [st.hex() for st, _, _ in sts],
         "held_key_seeds": sorted(k.ml_seed[0] for k in voices), "expect": ["valid", "valid"],
         "row_id_hex": hashlib.sha256(enc(["CEG-row/2", "scores", FAMILY, FRANK.iss, None, sts[0][2]])).digest().hex()}

assert len({c["id"] for c in cases}) == len(cases)
out = {"_meta": {
    "spec": "CC 4.5.13, CC 3.1.3, CC 2.6.1.4 (duty-seat-end), CIRISConstitution rc24: the shape of a duty_seat:end "
            "row.",
    "generator": "gen_duty_seat_end_v1.py (independent of verify), with gen_row_statements_v5.py's CBOR encoder and "
                 "composite signer.",
    "keys": "composite Key(n): ML-DSA-65 seed [n]*32, Ed25519 seed [(n+100)%256]*32; the voices are Key(31) and "
            "Key(32), the holder is Key(33). Every statement's CWT sub is the holder unless the case says otherwise.",
    "row_statements": "expect is valid, invalid:edition2_payload_invalid:{member}, invalid:malformed:{member}, "
                      "invalid:set_order:{member} or invalid:dimension_refused:{token}, each statement read alone "
                      "with the held keys.",
    "group": "the statements read together as the voices of one counted row, under the family model CC ships.",
    "not_read": "whether the duty is in force in the room, whether the holder holds that seat, who may be a voice, "
                "and the count: the fold's."},
    "row_statements": cases, "group": [group]}
name = os.path.join(here, "duty_seat_end_v1.json")
with open(name, "w") as f:
    json.dump(out, f, indent=1, sort_keys=True)
    f.write("\n")
assert os.path.getsize(name) < 1_000_000
print(len(cases), "row statements;", os.path.getsize(name), "bytes")
