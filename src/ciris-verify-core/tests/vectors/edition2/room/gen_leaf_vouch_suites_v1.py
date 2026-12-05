# Independent known answers for the leaf vouch under two suites and the successor MLS group (CC 5.1;
# CIRISConstitution's rulings M4 and M6, 2026-12-04):
#
#   suites            a vouch's and a room roster's `suite` is 77 (0x004D, Ed25519 leaf, 32-byte key) or 61517 (0xF04D,
#                     the CC 2.6.1.7 composite leaf, 1984-byte key), and no other value.
#   entry             a disclosed element opens to [leaf_key, room, suite]: the suite one of the two, the key that suite's
#                     width, and the row's own suite; else leaf_vouch_presentation_invalid.
#   door              a leaf is admitted only under the suite its group's roster head states; a vouch under another suite
#                     than the head's is leaf_vouch_other_leaf.
#   stop              from the roll's release, a 77 vouch whose valid_until is later than the stop (a constant of the
#                     release, given to the door; null: no stop) is leaf_vouch_suite_retired. One ending exactly at the
#                     stop stands until it ends (the term is half-open). Order: absent, presentation, absent (before the
#                     term), ended, suite_retired, other_room, other_leaf, not_by_member.
#   roster mls        a room roster version's `mls` is the closed map {gen: uint, suite: 77 / 61517}.
#   MLS group ids     SHA-256(CDE(["CEG-mls-group/3", room, gen])), SHA-256(CDE(["CEG-mls-call-group/3", room, call,
#                     gen])); every generation is a fresh group and the roll's groups are generation 0.
#
# Reuses gen_row_statements_v5.py's CBOR encoder and composite signer (loaded with its output discarded). Shares no
# code with verify. Writes leaf_vouch_suites_v1.json under the repository's 1000 KB limit.
#   python3 -I gen_leaf_vouch_suites_v1.py
import base64, contextlib, hashlib, io, json, os, runpy, tempfile

here = os.path.dirname(os.path.abspath(__file__))
e2 = os.path.dirname(here)
cwd = os.getcwd()
with tempfile.TemporaryDirectory() as scratch, contextlib.redirect_stdout(io.StringIO()):
    os.chdir(scratch)
    g = runpy.run_path(os.path.join(e2, "gen_row_statements_v5.py"))
    os.chdir(cwd)
Key, statement, enc, Tag, T0 = g["Key"], g["statement"], g["enc"], g["Tag"], g["T0"]
sha = lambda b: hashlib.sha256(b).digest()

CLASSICAL, COMPOSITE = 77, 61517
assert (CLASSICAL, COMPOSITE) == (0x004D, 0xF04D)
DAY = 86_400_000


def gref(tag): return "group-" + base64.urlsafe_b64encode(sha(b"room " + tag)).rstrip(b"=").decode()


ROOM, ROOM2 = gref(b"one"), gref(b"two")
PERSON, PERSON2 = Key(24), Key(25)
LEAF_ED, LEAF_ED2 = bytes([71]) * 32, bytes([72]) * 32       # classical leaf keys
LEAF_C, LEAF_C2 = Key(41).pub, Key(42).pub                  # composite leaf keys: ML-DSA-65 pk then Ed25519 pk
assert len(LEAF_C) == 1984
out = {}

# ---------------------------------------------------------------- MLS group ids
CALL = bytes(range(16))
out["mls_group_id"] = [{"room": r, "gen": n, "id_hex": sha(enc(["CEG-mls-group/3", r, n])).hex()}
                       for r, n in ((ROOM, 0), (ROOM, 1), (ROOM2, 0), (ROOM, 2**32))]
out["mls_call_group_id"] = [{"room": r, "call_hex": c.hex(), "gen": n,
                             "id_hex": sha(enc(["CEG-mls-call-group/3", r, c, n])).hex()}
                            for r, c, n in ((ROOM, CALL, 0), (ROOM, CALL, 1), (ROOM, b"", 0), (ROOM2, CALL, 0))]
# Each generation is a fresh group: the ids differ.
assert len({c["id_hex"] for c in out["mls_group_id"]}) == len(out["mls_group_id"])

# ---------------------------------------------------------------- roster mls
out["roster_mls"] = [{"id": i, "description": d, "value_hex": enc(v).hex(), "expect": e} for i, d, v, e in (
    ("classical", "gen 0 under 77.", {"gen": 0, "suite": CLASSICAL}, "valid"),
    ("composite", "gen 1 under 61517.", {"gen": 1, "suite": COMPOSITE}, "valid"),
    ("suite_76", "A suite of neither.", {"gen": 0, "suite": 76}, "invalid:edition2_payload_invalid:mls"),
    ("suite_signature_scheme", "0xFE4D, the signature scheme's number, not a suite.", {"gen": 0, "suite": 0xFE4D},
     "invalid:edition2_payload_invalid:mls"),
    ("no_suite", "No suite.", {"gen": 0}, "invalid:edition2_payload_invalid:mls"),
    ("no_gen", "No gen.", {"suite": COMPOSITE}, "invalid:edition2_payload_invalid:mls"),
    ("gen_negative", "gen -1.", {"gen": -1, "suite": COMPOSITE}, "invalid:edition2_payload_invalid:mls"),
    ("gen_text", "gen as text.", {"gen": "0", "suite": COMPOSITE}, "invalid:edition2_payload_invalid:mls"),
    ("extra_member", "A third member: the map is closed.", {"gen": 0, "suite": COMPOSITE, "epoch": 0},
     "invalid:edition2_payload_invalid:mls"),
    ("not_a_map", "An array.", [0, COMPOSITE], "invalid:edition2_payload_invalid:mls"))]

# ---------------------------------------------------------------- vouch rows
LV = "mls:leaf_vouch"
IN_ROOM = {"cohort_scope": "community", "community_id": ROOM}


def disc(salt, value):
    b = enc([bytes([salt]) * 16, value])
    return b, sha(b)


def vouch(suite, h, member=PERSON, **edit):
    p = dict({"author": member.iss, "dimension": "mls:leaf_vouch:v1", "suite": suite, "leaves": [Tag(60, h)],
              "valid_from": T0, "valid_until": T0 + 30 * DAY, "asserted_at": T0}, **IN_ROOM)
    if suite is None: p.pop("suite")
    for k, v in edit.items():
        if v is None: p.pop(k, None)
        else: p[k] = v
    return p


D_ED, H_ED = disc(1, [LEAF_ED, ROOM, CLASSICAL])
D_C, H_C = disc(2, [LEAF_C, ROOM, COMPOSITE])
D_C_ROOM2, H_C_ROOM2 = disc(3, [LEAF_C, ROOM2, COMPOSITE])
D_C_NARROW, H_C_NARROW = disc(4, [LEAF_ED, ROOM, COMPOSITE])     # a 32-byte key under the composite suite
D_ED_WIDE, H_ED_WIDE = disc(5, [LEAF_C, ROOM, CLASSICAL])        # a 1984-byte key under the classical suite
D_ED_IN_C, H_ED_IN_C = disc(6, [LEAF_ED, ROOM, CLASSICAL])       # a classical entry in a composite row
D_SCHEME, H_SCHEME = disc(7, [LEAF_C, ROOM, 0xFE4D])             # the signature scheme's number as the suite

rows = []
for i, d, suite, e in (
        ("vouch_classical", "A vouch under 77.", CLASSICAL, "valid"),
        ("vouch_composite", "A vouch under 61517.", COMPOSITE, "valid"),
        ("vouch_suite_76", "Neither suite.", 76, "invalid:malformed:suite"),
        ("vouch_suite_f04c", "0xF04C: neither suite.", 0xF04C, "invalid:malformed:suite"),
        ("vouch_suite_fe4d", "0xFE4D, the signature scheme, is not a suite.", 0xFE4D, "invalid:malformed:suite"),
        ("vouch_suite_absent", "No suite.", None, "invalid:malformed:suite")):
    rows.append({"id": i, "description": d,
                 "statement_hex": statement(PERSON, PERSON.iss, "scores", LV, vouch(suite, H_C))[0].hex(),
                 "held_key_seeds": [24], "expect": e})
out["row_statements"] = rows

# ---------------------------------------------------------------- the door
STOP = T0 + 20 * DAY       # a stop inside a 30-day term
door = []


def vst(suite, d, h, **kw):
    return statement(PERSON, PERSON.iss, "scores", LV, vouch(suite, h, **kw), unprot={17: [d]})[0]


def dcase(cid, desc, expect, st=None, absent=False, **kw):
    c = {"room": ROOM, "leaf_key_hex": LEAF_C.hex(), "suite": COMPOSITE, "member": PERSON.iss,
         "now_ms": T0 + DAY, "withdrawn": False, "classical_stop_ms": None,
         "signer_is_room_key": False}
    c.update(kw)
    door.append(dict({"id": cid, "description": desc, "statement_hex": None if absent else st.hex(),
                      "held_key_seeds": [24], "expect": expect}, **c))


C_ONE = vst(COMPOSITE, D_C, H_C)
ED_ONE = vst(CLASSICAL, D_ED, H_ED)
ED = {"leaf_key_hex": LEAF_ED.hex(), "suite": CLASSICAL}
dcase("composite_ok", "A composite leaf under a composite vouch, in a composite group.", "ok", C_ONE)
dcase("classical_ok", "A classical leaf under a classical vouch, in a classical group, no stop.", "ok", ED_ONE, **ED)
dcase("composite_narrow_key", "The entry names 61517 with a 32-byte key.", "leaf_vouch_presentation_invalid",
      vst(COMPOSITE, D_C_NARROW, H_C_NARROW), leaf_key_hex=LEAF_ED.hex())
dcase("classical_wide_key", "The entry names 77 with a 1984-byte key.", "leaf_vouch_presentation_invalid",
      vst(CLASSICAL, D_ED_WIDE, H_ED_WIDE), suite=CLASSICAL)
dcase("entry_suite_not_rows", "A composite row whose entry names 77: the entry is of its row's suite.",
      "leaf_vouch_presentation_invalid", vst(COMPOSITE, D_ED_IN_C, H_ED_IN_C), **ED)
dcase("entry_suite_scheme", "The entry names 0xFE4D.", "leaf_vouch_presentation_invalid",
      vst(COMPOSITE, D_SCHEME, H_SCHEME))
dcase("classical_vouch_composite_group", "A classical vouch at a group whose head states 61517.",
      "leaf_vouch_other_leaf", ED_ONE, leaf_key_hex=LEAF_ED.hex())
dcase("composite_vouch_classical_group", "A composite vouch at a group whose head states 77.",
      "leaf_vouch_other_leaf", C_ONE, suite=CLASSICAL)
dcase("composite_other_key", "Another composite leaf key than the entry's.", "leaf_vouch_other_leaf", C_ONE,
      leaf_key_hex=LEAF_C2.hex())
dcase("composite_key_truncated", "The leaf key presented is the entry's first 32 bytes.", "leaf_vouch_other_leaf",
      C_ONE, leaf_key_hex=LEAF_C[:32].hex())
dcase("classical_past_stop", "A 77 vouch ending 10 days after the stop.", "leaf_vouch_suite_retired", ED_ONE,
      classical_stop_ms=STOP, **ED)
dcase("classical_ends_at_stop", "A 77 vouch ending exactly at the stop: it stands until it ends.", "ok",
      vst(CLASSICAL, D_ED, H_ED, valid_until=STOP), classical_stop_ms=STOP, **ED)
dcase("classical_ends_at_stop_last_instant", "The same, one millisecond before it ends.", "ok",
      vst(CLASSICAL, D_ED, H_ED, valid_until=STOP), classical_stop_ms=STOP, now_ms=STOP - 1, **ED)
dcase("classical_ends_at_stop_ended", "The same, at its end.", "leaf_vouch_ended",
      vst(CLASSICAL, D_ED, H_ED, valid_until=STOP), classical_stop_ms=STOP, now_ms=STOP, **ED)
dcase("classical_one_past_stop", "A 77 vouch ending one millisecond after the stop.", "leaf_vouch_suite_retired",
      vst(CLASSICAL, D_ED, H_ED, valid_until=STOP + 1), classical_stop_ms=STOP, **ED)
dcase("classical_past_stop_before_it", "Refused before the stop is reached: the term runs past it.",
      "leaf_vouch_suite_retired", ED_ONE, classical_stop_ms=STOP, now_ms=T0, **ED)
dcase("classical_no_stop", "classical_past_stop with no stop given.", "ok", ED_ONE, **ED)
dcase("composite_past_stop", "A 61517 vouch ending past the stop: the stop is the classical suite's.", "ok",
      C_ONE, classical_stop_ms=STOP)
dcase("ended_before_retired", "Ended and past the stop: ended is named first.", "leaf_vouch_ended", ED_ONE,
      classical_stop_ms=STOP, now_ms=T0 + 30 * DAY, **ED)
dcase("retired_before_other_room", "Past the stop and for another room: retired is named first.",
      "leaf_vouch_suite_retired", ED_ONE, classical_stop_ms=STOP, room=ROOM2, **ED)
dcase("other_room_before_other_leaf", "A composite vouch for another room at a classical group.",
      "leaf_vouch_other_room", vst(COMPOSITE, D_C_ROOM2, H_C_ROOM2), suite=CLASSICAL)
dcase("other_leaf_before_member", "Another suite and another member: the leaf is named first.",
      "leaf_vouch_other_leaf", C_ONE, suite=CLASSICAL, member=PERSON2.iss)
dcase("composite_not_by_member", "A composite vouch by another member than the leaf's.", "leaf_vouch_not_by_member",
      C_ONE, member=PERSON2.iss)
# CC ruling M9: a leaf key is never a key that signs a statement. Under 61517 the leaf may not be the vouch signer's
# composite key; under 77 not its Ed25519 half (the last 32 bytes of the composite key).
SIGNER_ED = PERSON.pub[-32:]
D_SELF_C, H_SELF_C = disc(8, [PERSON.pub, ROOM, COMPOSITE])
D_SELF_ED, H_SELF_ED = disc(9, [SIGNER_ED, ROOM, CLASSICAL])
dcase("leaf_is_signer_composite", "Under 61517 the leaf key is the vouch signer's composite key.",
      "leaf_vouch_presentation_invalid", vst(COMPOSITE, D_SELF_C, H_SELF_C), leaf_key_hex=PERSON.pub.hex())
dcase("leaf_is_signer_ed25519_half", "Under 77 the leaf key is the Ed25519 half of the signer's composite key.",
      "leaf_vouch_presentation_invalid", vst(CLASSICAL, D_SELF_ED, H_SELF_ED), leaf_key_hex=SIGNER_ED.hex(),
      suite=CLASSICAL)
dcase("leaf_is_signer_before_term", "The same under 61517, before the term begins: the presentation is named first.",
      "leaf_vouch_presentation_invalid", vst(COMPOSITE, D_SELF_C, H_SELF_C), leaf_key_hex=PERSON.pub.hex(),
      now_ms=T0 - 1)
# CC 5.1 and CC's ruling of 2026-12-04: a room key signs a row of one entry, checked at the door from the signer's
# record (the caller's signer_is_room_key); voice on the row no longer says a room key signs.
VOICE = {"also": {"voice": [[2, [-16, bytes([0x5e]) * 32]]]}}
D_8 = [disc(0x40 + i, [LEAF_C, ROOM, COMPOSITE] if i == 0 else [LEAF_C2, ROOM2, COMPOSITE])[0] for i in range(8)]
H_8 = [sha(d) for d in D_8]
EIGHT = statement(PERSON, PERSON.iss, "scores", LV, vouch(COMPOSITE, H_8[0], leaves=[Tag(60, h) for h in H_8], refs=VOICE),
                  unprot={17: [D_8[0]]})[0]
ONE_VOICED = statement(PERSON, PERSON.iss, "scores", LV, vouch(COMPOSITE, H_C, refs=VOICE), unprot={17: [D_C]})[0]
dcase("room_key_eight_entries", "A room key's vouch of 8 entries naming its voice head.",
      "leaf_vouch_presentation_invalid", EIGHT, signer_is_room_key=True)
dcase("self_key_eight_entries", "The same row from a self's roster key: 8 entries stand.", "ok", EIGHT)
dcase("room_key_one_entry", "A room key's vouch of one entry.", "ok", ONE_VOICED, signer_is_room_key=True)
dcase("absent", "No vouching row.", "leaf_vouch_absent", absent=True)
out["leaf_door"] = door

out["_meta"] = {
    "generator": "gen_leaf_vouch_suites_v1.py",
    "rulings": "CC 5.1; CIRISConstitution M4 (successor group, the head's mls), M6 (0xF04D = 61517, 0xFE4D the "
               "signature scheme), M9 (a leaf key is not the vouch signer's key, nor under 77 its Ed25519 half), "
               "the stop a constant of the release (2026-12-04)",
    "keys": "composite Key(n): ML-DSA-65 seed [n]*32, Ed25519 seed [(n+100)%256]*32. Person 24 signs every row, "
            "25 is another member; composite leaf keys are Key(41) and Key(42)'s public keys.",
    "mls_group_id": "id_hex = SHA-256(CDE([label, room, gen])) (and room, call, gen for a call group).",
    "roster_mls": "the CDE of a roster version's mls value: valid, or the refusal.",
    "row_statements": "expect valid or invalid:malformed:{member}, read with the held keys.",
    "leaf_door": "the vouching row as presented (one disclosure) and the door's inputs: suite is the group's head's, "
                 "the signer is the held key the row verifies under, signer_is_room_key whether its record carries room, "
                 "classical_stop_ms null is no stop. expect ok or CC's refusal token."}
name = "leaf_vouch_suites_v1.json"
with open(os.path.join(here, name), "w") as f:
    json.dump(out, f, indent=1, sort_keys=True)
    f.write("\n")
assert os.path.getsize(os.path.join(here, name)) < 1_000_000, name
