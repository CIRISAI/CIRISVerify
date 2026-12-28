# Independent known answers for what a `membership:keeps` row cites (CC 3.1.3.2, CIRISConstitution rc24
# c5bf97f0).
#
#   A counted keeps row names further tips for one end of that member's seat, which it cites in refs.also.cites,
#   and it is counted over the members at the head it names less each whose end is in the row's past. So besides
#   that one end it MAY cite other rows, those its count reads: the ends of the other members who have left, and
#   in a private room the places of its voices' room keys.
#
#   At the door the row is read alone: it cites at least one row. A row that cites none breaks its payload table
#   and is refused, edition2_payload_invalid.
#
#   That exactly one of the rows cited is a removal or resignation row of that member needs those rows held, so it
#   is the fold's: none, or more than one, concludes nothing there, keeps_cites_no_end. No door answers that
#   token, and no case here reads it.
#
#   reply_shapes_v1.json and reply_shapes_v2.json state the earlier rule, exactly one row cited, and the earlier
#   token: their cases keeps_cites_two and st_keeps_cites_two answer invalid:keeps_cites_no_end there and valid
#   under this rule, and keeps_cites_none and st_keeps_cites_none answer invalid:keeps_cites_no_end there and
#   invalid:edition2_payload_invalid:refs under this rule.
#
# Reuses gen_row_statements_v5.py's CBOR encoder and composite signer (loaded with its output discarded). Shares no
# code with verify.
#   python3 -I gen_membership_keeps_cites_v1.py
import base64, contextlib, hashlib, io, json, os, runpy, tempfile

here = os.path.dirname(os.path.abspath(__file__))
cwd = os.getcwd()
with tempfile.TemporaryDirectory() as scratch, contextlib.redirect_stdout(io.StringIO()):
    os.chdir(scratch)
    g = runpy.run_path(os.path.join(here, "gen_row_statements_v5.py"))
    os.chdir(cwd)
Key, statement, enc, T0 = g["Key"], g["statement"], g["enc"], g["T0"]

FAMILY = "membership:.stage"
ROOM = "group-" + base64.urlsafe_b64encode(hashlib.sha256(b"room one").digest()).rstrip(b"=").decode()
CAROL, BOB = Key(31), Key(34)      # the voice that remains, and the member whose content is kept
def rref(n): return [2, [-16, bytes([n]) * 32]]
def rset(ns): return [r for _, r in sorted((enc(rref(n)), rref(n)) for n in ns)]   # row-refs in set order
HEAD, TIPS = rref(1), rset([2, 3])
END = 5                 # the end of Bob's seat
OTHER_ENDS = [6, 7]     # the resignations of two other members
KEY_PLACES = [8, 9]     # the places of two voices' room keys


def payload(also):
    refs = {"head": HEAD, "trusted_through": TIPS}
    if also is not None:
        refs["also"] = also
    return {"dimension": "membership:keeps:v1", "cohort_scope": "community", "community_id": ROOM,
            "group_kind": "community", "group": ROOM, "member": BOB.iss, "refs": refs, "asserted_at": T0}


NO_ROW = "invalid:edition2_payload_invalid:refs"
statements, payloads = [], []
def case(cid, desc, also, expect, at_statement=True):
    p = payload(also)
    payloads.append({"id": cid, "description": desc, "payload_hex": enc(p).hex(), "expect": expect})
    if at_statement:
        statements.append({"id": "st_" + cid, "description": desc, "row_type": "scores", "family": FAMILY,
                           "statement_hex": statement(CAROL, BOB.iss, "scores", FAMILY, p)[0].hex(),
                           "held_key_seeds": [CAROL.ml_seed[0]], "expect": expect})


case("cites_one", "The end of that member's seat and nothing else: a room where no one else has left.",
     {"cites": rset([END])}, "valid")
case("cites_two", "The end of that member's seat and another member's resignation.",
     {"cites": rset([END, OTHER_ENDS[0]])}, "valid")
case("cites_five", "The end, two other members' resignations and the places of two voices' room keys.",
     {"cites": rset([END] + OTHER_ENDS + KEY_PLACES)}, "valid")
case("cites_none", "No refs.also: the row cites nothing.", None, NO_ROW)
# Read as a payload only: an empty set and a role of another row's are faults of refs as well, and which fault a
# statement reports first is not this rule's.
case("cites_empty", "refs.also.cites is empty.", {"cites": []}, NO_ROW, at_statement=False)
case("cites_absent_beside_another_role", "refs.also names rows under another role and none under cites.",
     {"ack": rset([END])}, NO_ROW, at_statement=False)

# Many rows cited are still a set (CC 2.6.1.2).
unsorted = payload({"cites": list(reversed(rset([END, OTHER_ENDS[0]])))})
statements.append({"id": "st_cites_two_unsorted", "description": "Two rows cited, out of set order.",
                   "row_type": "scores", "family": FAMILY,
                   "statement_hex": statement(CAROL, BOB.iss, "scores", FAMILY, unsorted)[0].hex(),
                   "held_key_seeds": [CAROL.ml_seed[0]], "expect": "invalid:set_order:also"})

assert len({c["id"] for c in statements + payloads}) == len(statements) + len(payloads)
out = {"_meta": {
    "spec": "CC 3.1.3.2, CIRISConstitution rc24 c5bf97f0: what a membership:keeps row cites.",
    "generator": "gen_membership_keeps_cites_v1.py (independent of verify), with gen_row_statements_v5.py's CBOR "
                 "encoder and composite signer.",
    "keys": "composite Key(n): ML-DSA-65 seed [n]*32, Ed25519 seed [(n+100)%256]*32; the voice is Key(31) and the "
            "member whose content is kept is Key(34). Every statement's CWT sub is the member.",
    "row_statements": "expect is valid, invalid:edition2_payload_invalid:{member} or invalid:set_order:{member}, "
                      "each statement read alone with the held keys.",
    "payloads": "the payload's bytes read by the keeps rule alone: valid or "
                "invalid:edition2_payload_invalid:{member}.",
    "not_read": "which row cited is a removal or resignation row of that member, that exactly one is "
                "(keeps_cites_no_end, which concludes nothing), whose ends the others are, and the count: the "
                "fold's."},
    "row_statements": statements, "payloads": payloads}
name = os.path.join(here, "membership_keeps_cites_v1.json")
with open(name, "w") as f:
    json.dump(out, f, indent=1, sort_keys=True)
    f.write("\n")
assert os.path.getsize(name) < 1_000_000
print(len(statements), "row statements;", len(payloads), "payloads;", os.path.getsize(name), "bytes")
