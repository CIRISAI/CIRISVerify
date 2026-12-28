# Independent known answers for the placement of a roster, a membership row and an epoch key grant (CC 2.1,
# CIRISConstitution rc24 e7fd4ec6).
#
#   A roster, a membership change, a keeps row and a resignation are placed in the group they name, and an epoch
#   key grant placed in a community names that community, so no two readers see two groups in one row. Other rows
#   that carry a group take no such rule.
#
#   - A group:roster row, a membership change (the stages widening and removal), a membership:keeps row and a
#     membership:resignation each carry group_kind and group. Placed at family, group_kind is family and family_id
#     equals group. Placed at community or affiliations, group_kind is community and community_id equals group (an
#     affiliation is a community, and its rows are placed in it). Such a row is placed at no other scope.
#   - An epoch key grant (key_grant:epoch) placed at community or affiliations carries community_id equal to its
#     community. Placed at another scope there is no id to compare and no rule; nor is there one on another axis.
#   - A supersedes of one of these rows is a row of its family and takes the rule. A withdraws or a recants
#     carries no group and states its placement only. The proposal stage and a reply take no rule.
#
#   A row off the rule is refused, edition2_payload_invalid; the member the detail names is the reader's own
#   (cohort_scope, group_kind, group, family_id or community_id). The rule is read after the family's own shape
#   rule, so a roster whose group is not of its founding still answers group_id_not_of_founding.
#
#   row_statements_v8.json and composer_v2.json state four rows of the earlier form, a membership change that
#   carries no group_kind: v_leaf_counted, v_leaf_counted_with_author, supersedes_states_own_dimension and
#   scores_ignores_target answer invalid:edition2_payload_invalid:group_kind under this rule. Their readings are
#   restated here on rows placed in their group (family_vendored, composers).
#
# Reuses gen_row_statements_v5.py's CBOR encoder and composite signer (loaded with its output discarded). Shares no
# code with verify.
#   python3 -I gen_group_placement_v1.py
import base64, contextlib, hashlib, io, json, os, runpy, tempfile

here = os.path.dirname(os.path.abspath(__file__))
cwd = os.getcwd()
with tempfile.TemporaryDirectory() as scratch, contextlib.redirect_stdout(io.StringIO()):
    os.chdir(scratch)
    g = runpy.run_path(os.path.join(here, "gen_row_statements_v5.py"))
    os.chdir(cwd)
Key, statement, enc, T0 = g["Key"], g["statement"], g["enc"], g["T0"]

ALICE, BOB = Key(41), Key(42)      # the founder and voice, and the member the membership rows are about
NONCE = bytes([5]) * 32
ROSTER, MEMBERSHIP, KEY_GRANT = "group:roster", "membership:.stage", "key_grant:.axis"


def group_id(kind):   # CEG-group/2 over the founding: kind, the founders' keys as a set, founded_at, nonce
    d = hashlib.sha256(enc(["CEG-group/2", kind, [ALICE.iss], T0, NONCE])).digest()
    return "group-" + base64.urlsafe_b64encode(d).rstrip(b"=").decode()


ROOM, HOME = group_id("community"), group_id("family")
OTHER = "group-" + base64.urlsafe_b64encode(hashlib.sha256(b"another room").digest()).rstrip(b"=").decode()
def rref(n): return [2, [-16, bytes([n]) * 32]]
def rset(ns): return [r for _, r in sorted((enc(rref(n)), rref(n)) for n in ns)]


def at(scope, gid=None):
    p = {"cohort_scope": scope}
    if scope in ("community", "affiliations"): p["community_id"] = gid
    if scope == "family": p["family_id"] = gid
    return p


def roster(kind, place):
    return {"group_kind": kind, "group": group_id(kind), "name": "a room", "version": 1,
            "members": [{"key": ALICE.iss, "joined_at": T0, "role": "founder"}], "founded_at": T0, "nonce": NONCE,
            "consensus_protocol": "founder_only", "mls": {"gen": 0, "suite": 77}, "asserted_at": T0, **place}


def change(stage, kind, group, place, **edit):
    p = {"dimension": "membership:%s:v1" % stage, "group_kind": kind, "group": group, "member": BOB.iss,
         "refs": {"head": rref(1)}, "asserted_at": T0, **place}
    p.update(edit)
    return {k: v for k, v in p.items() if v is not None}


def keeps(place):
    return {"dimension": "membership:keeps:v1", "group_kind": "community", "group": ROOM, "member": BOB.iss,
            "refs": {"head": rref(1), "trusted_through": rset([2, 3]), "also": {"cites": rset([5])}},
            "asserted_at": T0, **place}


def resignation(place):
    return {"author": BOB.iss, "dimension": "membership:resignation:v1", "group_kind": "community", "group": ROOM,
            "member": BOB.iss, "refs": {"head": rref(1)}, "asserted_at": T0, **place}


def grant(axis, place, **edit):
    p = {"author": ALICE.iss, "dimension": "key_grant:%s:v1" % axis, "axis": axis, "recipient_key": BOB.iss,
         "wrap_algorithm": "x25519_mlkem768_aes256_gcm_hkdf_sha256", "wrapped_dek": bytes([9]) * 48,
         "asserted_at": T0, **place}
    if axis == "epoch":
        p.update({"community": ROOM, "minter": ALICE.iss, "epoch": 1})
    if axis == "content":
        p.update({"at_rest_sha256": [-16, bytes([4]) * 32], "owner": ALICE.iss})
    p.update(edit)
    return {k: v for k, v in p.items() if v is not None}


def bad(member): return "invalid:edition2_payload_invalid:" + member
rows = []
def case(cid, desc, family, sub, payload, expect, signer=ALICE, rtype="scores"):
    rows.append({"id": cid, "description": desc, "row_type": rtype, "family": family,
                 "statement_hex": statement(signer, sub, rtype, family, payload)[0].hex(),
                 "held_key_seeds": [signer.ml_seed[0]], "expect": expect})


# ---- group:roster ----
case("roster_in_its_community", "A community's roster, placed in that community.", ROSTER, ROOM,
     roster("community", at("community", ROOM)), "valid")
case("roster_in_its_family", "A family's roster, placed in that family.", ROSTER, HOME,
     roster("family", at("family", HOME)), "valid")
case("roster_in_its_affiliation", "A community's roster placed at affiliations: an affiliation is a community, "
     "and its rows are placed in it.", ROSTER, ROOM, roster("community", at("affiliations", ROOM)), "valid")
case("roster_community_id_differs", "A roster whose community_id is another group than its group.", ROSTER, ROOM,
     roster("community", at("community", OTHER)), bad("community_id"))
case("roster_family_id_differs", "A family's roster whose family_id is another group than its group.", ROSTER, HOME,
     roster("family", at("family", OTHER)), bad("family_id"))
case("roster_family_kind_at_community", "A roster of group_kind family placed at community.", ROSTER, HOME,
     roster("family", at("community", HOME)), bad("group_kind"))
case("roster_community_kind_at_family", "A roster of group_kind community placed at family.", ROSTER, ROOM,
     roster("community", at("family", ROOM)), bad("group_kind"))
for scope in ("self", "federation", "species", "biosphere"):
    case("roster_at_" + scope, "A roster placed at %s, outside the group it names." % scope, ROSTER, ROOM,
         roster("community", at(scope)), bad("cohort_scope"))

# ---- membership:{stage}, the stages widening and removal ----
case("widening_in_its_community", "A widening of a community, placed in it.", MEMBERSHIP, BOB.iss,
     change("widening", "community", ROOM, at("community", ROOM)), "valid")
case("removal_in_its_family", "A removal from a family, placed in it.", MEMBERSHIP, BOB.iss,
     change("removal", "family", HOME, at("family", HOME)), "valid")
case("widening_in_its_affiliation", "A widening placed at affiliations in its own group.", MEMBERSHIP, BOB.iss,
     change("widening", "community", ROOM, at("affiliations", ROOM)), "valid")
case("widening_at_self", "A membership change placed at self.", MEMBERSHIP, BOB.iss,
     change("widening", "community", ROOM, at("self")), bad("cohort_scope"))
case("removal_at_federation", "A membership change placed at federation.", MEMBERSHIP, BOB.iss,
     change("removal", "community", ROOM, at("federation")), bad("cohort_scope"))
case("widening_family_id_differs", "A membership change whose family_id is another group than its group.",
     MEMBERSHIP, BOB.iss, change("widening", "family", HOME, at("family", OTHER)), bad("family_id"))
case("removal_community_id_differs", "A removal whose community_id is another group than its group.", MEMBERSHIP,
     BOB.iss, change("removal", "community", ROOM, at("community", OTHER)), bad("community_id"))
case("removal_community_kind_at_family", "A removal of group_kind community placed at family.", MEMBERSHIP,
     BOB.iss, change("removal", "community", ROOM, at("family", ROOM)), bad("group_kind"))
case("widening_no_group_kind", "A membership change that carries no group_kind.", MEMBERSHIP, BOB.iss,
     change("widening", None, ROOM, at("community", ROOM)), bad("group_kind"))
case("widening_no_group", "A membership change that carries no group.", MEMBERSHIP, BOB.iss,
     change("widening", "community", None, at("community", ROOM)), bad("group"))

# ---- membership:keeps and membership:resignation ----
case("keeps_in_its_community", "A keeps row placed in its group.", MEMBERSHIP, BOB.iss,
     keeps(at("community", ROOM)), "valid")
case("keeps_community_id_differs", "A keeps row whose community_id is another group than its group.", MEMBERSHIP,
     BOB.iss, keeps(at("community", OTHER)), bad("community_id"))
case("keeps_at_self", "A keeps row placed at self.", MEMBERSHIP, BOB.iss, keeps(at("self")), bad("cohort_scope"))
case("resignation_in_its_community", "A resignation placed in its group.", MEMBERSHIP, BOB.iss,
     resignation(at("community", ROOM)), "valid", signer=BOB)
case("resignation_community_id_differs", "A resignation whose community_id is another group than its group.",
     MEMBERSHIP, BOB.iss, resignation(at("community", OTHER)), bad("community_id"), signer=BOB)
case("resignation_at_federation", "A resignation placed outside its group.", MEMBERSHIP, BOB.iss,
     resignation(at("federation")), bad("cohort_scope"), signer=BOB)

# ---- key_grant:{axis} ----
case("epoch_grant_in_its_community", "An epoch key grant placed in the community whose epoch key it wraps.",
     KEY_GRANT, BOB.iss, grant("epoch", at("community", ROOM)), "valid")
case("epoch_grant_in_its_affiliation", "An epoch key grant placed at affiliations in that community.", KEY_GRANT,
     BOB.iss, grant("epoch", at("affiliations", ROOM)), "valid")
case("epoch_grant_community_id_differs", "An epoch key grant whose community_id is another group than its "
     "community.", KEY_GRANT, BOB.iss, grant("epoch", at("community", OTHER)), bad("community_id"))
case("epoch_grant_in_a_community_names_none", "An epoch key grant placed in a community that carries no community.",
     KEY_GRANT, BOB.iss, grant("epoch", at("community", ROOM), community=None), bad("community_id"))
case("epoch_grant_at_self", "An epoch key grant placed at self: no id to compare.", KEY_GRANT, BOB.iss,
     grant("epoch", at("self")), "valid")
case("epoch_grant_at_family", "An epoch key grant placed at family: no rule.", KEY_GRANT, BOB.iss,
     grant("epoch", at("family", HOME)), "valid")
case("content_grant_in_a_community", "A content key grant placed in a community: the rule is the epoch axis's.",
     KEY_GRANT, BOB.iss, grant("content", at("community", OTHER)), "valid")

# ---- a supersedes takes the rule; a composer, the proposal stage and a reply take none ----
TARGET = {"target": rref(0x7a)}
case("supersedes_widening_in_its_group", "A supersedes of a widening is a row of the family: placed in its group.",
     MEMBERSHIP, BOB.iss, change("widening", "community", ROOM, at("community", ROOM), refs=TARGET), "valid",
     rtype="supersedes")
case("supersedes_widening_community_id_differs", "A supersedes of a widening whose community_id is another group.",
     MEMBERSHIP, BOB.iss, change("widening", "community", ROOM, at("community", OTHER), refs=TARGET),
     bad("community_id"), rtype="supersedes")
for rt in ("withdraws", "recants"):
    case(rt + "_states_its_placement_only", "A %s of a membership row carries no group and states its placement."
         % rt, MEMBERSHIP, BOB.iss, {"refs": TARGET, "asserted_at": T0, **at("self")}, "valid", rtype=rt)
case("proposal_at_self", "The proposal stage takes no rule: a proposal placed at self that names no group.",
     MEMBERSHIP, BOB.iss, {"author": ALICE.iss, "dimension": "membership:proposal:v1", "asserted_at": T0,
                           **at("self")}, "valid")

# ---- under the family model CC ships: the readings of v_leaf_counted and v_leaf_counted_with_author ----
def fam(cid, desc, payload, expect):
    return {"id": cid, "description": desc, "level": "family", "model": "vendored",
            "statement_hex": statement(ALICE, BOB.iss, "scores", MEMBERSHIP, payload)[0].hex(),
            "held_key_seeds": [ALICE.ml_seed[0]], "expect": expect}


counted = change("widening", "community", ROOM, at("community", ROOM))
family_vendored = [
    fam("leaf_counted_in_its_group", "membership:{stage}: leaf widening holds arm 0 (leaf=widening|removal): "
        "counted, no author.", counted, "valid"),
    fam("leaf_counted_with_author_in_its_group", "membership:widening is counted: an author is refused.",
        dict(counted, author=ALICE.iss), "family_invalid:author_column"),
]

# ---- rows read with a target supplied: the readings of supersedes_states_own_dimension and
# ---- scores_ignores_target ----
TARGET_ID = bytes([0x7a]) * 32
def supplied(dim):
    return {"row_id_hex": TARGET_ID.hex(), "family_id": MEMBERSHIP,
            "payload_hex": enc({"asserted_at": T0 - 1000, "dimension": dim}).hex()}


composers = [{
    "id": "supersedes_states_own_dimension_in_its_group",
    "description": "A supersedes is a replacement, not a composer: it states its own dimension (widening: "
                   "counted) and reads its own leaf.",
    "row_type": "supersedes", "family": MEMBERSHIP,
    "statement_hex": statement(ALICE, BOB.iss, "supersedes", MEMBERSHIP,
                               change("widening", "community", ROOM, at("community", ROOM), refs=TARGET))[0].hex(),
    "held_key_seeds": [ALICE.ml_seed[0]], "expect": "valid", "target": supplied("membership:widening:v1")}, {
    "id": "scores_ignores_target_in_its_group",
    "description": "A scores row (not a composer) reads its own dimension; a supplied target is ignored.",
    "row_type": "scores", "family": MEMBERSHIP,
    "statement_hex": statement(ALICE, BOB.iss, "scores", MEMBERSHIP,
                               change("widening", "community", ROOM, at("community", ROOM)))[0].hex(),
    "held_key_seeds": [ALICE.ml_seed[0]], "expect": "valid", "target": supplied("membership:proposal:v1")}]

assert len({c["id"] for c in rows}) == len(rows)
out = {"_meta": {
    "spec": "CC 2.1, CIRISConstitution rc24 e7fd4ec6: a roster, a membership change, a keeps row and a "
            "resignation are placed in the group they name; an epoch key grant placed in a community names it.",
    "generator": "gen_group_placement_v1.py (independent of verify), with gen_row_statements_v5.py's CBOR encoder "
                 "and composite signer.",
    "keys": "composite Key(n): ML-DSA-65 seed [n]*32, Ed25519 seed [(n+100)%256]*32; the founder and voice is "
            "Key(41), the member the membership rows are about is Key(42).",
    "groups": "a community and a family, each founded by Key(41) alone at T0 with the nonce [5]*32 "
              "(CEG-group/2); the other group is no founding's.",
    "row_statements": "expect is valid or invalid:edition2_payload_invalid:{member}, each statement read alone "
                      "with the held keys.",
    "family_vendored": "the statement read under the family model CC ships: valid or family_invalid:{fault}.",
    "composers": "the statement read under the family model CC ships with the row it names in refs.target "
                 "supplied (target)."},
    "row_statements": rows, "family_vendored": family_vendored, "composers": composers}
name = os.path.join(here, "group_placement_v1.json")
with open(name, "w") as f:
    json.dump(out, f, indent=1, sort_keys=True)
    f.write("\n")
assert os.path.getsize(name) < 1_000_000
print(len(rows), "row statements;", len(family_vendored), "family cases;", len(composers), "composer cases;",
      os.path.getsize(name), "bytes")
