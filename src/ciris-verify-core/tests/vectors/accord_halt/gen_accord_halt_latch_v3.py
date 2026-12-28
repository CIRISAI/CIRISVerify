# gen_accord_halt_latch_v3.py: latch sequences for the accord halt as CIRISConstitution rc25 states it (CC 4.2.1.1,
# CC 4.2.1.3): each halt latches by itself at its own receipt and runs its own fuse; a node is paused while any halt
# stands; a row held twice changes nothing, after a lapse and after a resumption too; a resumption held before the
# halt it names keeps that halt from latching, whatever its valid_until; a confirmation held before the halt it
# names confirms that halt when it latches; a latch stored by a release that kept one halt reads as that halt.
#
# The rows are those of accord_halt_v2.json, named by their case ids: this file signs nothing and holds no row
# bytes. It reads accord_halt_v2.json beside it for the two halts' row ids, which a stored latch names. It shares
# no code with verify.
# Run: python3 -I gen_accord_halt_latch_v3.py > accord_halt_latch_v3.json
import json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
V2 = json.load(open(os.path.join(HERE, "accord_halt_v2.json")))
ROW = {c["id"]: c["row_id_hex"] for c in V2["invocations"] if "row_id_hex" in c}
FUSE_SECS = V2["rosters"]["genesis"]["halt_fuse_secs"]
F = FUSE_SECS * 1000
R0 = 1800000000000          # a node's receipt clock, unrelated to any signed instant
T0 = 1763300000000          # halt_constitutional_a1's asserted_at; its valid_until is T0 + DAY
DAY = 86400000
A1, B1, ROT = "halt_constitutional_a1", "halt_constitutional_b1", "halt_rotated_a1_seated"
CONFIRM_A1, RESUME_A1 = "confirmed_a1_b1", "active_b1_c1"   # both name A1's halt
BOOT = "07" * 16            # the boot the replay's readings carry


def apply(case, at, outcome):
    return {"apply": case, "at_ms": at, "outcome": outcome}


def check(at, standing):
    """`standing`: the halts that stand, by case id, in the order the latch was handed them."""
    return {"check": at, "paused": bool(standing), "standing": list(standing)}


def row_bytes(case):
    return list(bytes.fromhex(ROW[case]))


def stored_one(case, elapsed_ms, at):
    """A latch as a release that kept one halt stored it."""
    return {"halt": {"halt_id": "stored", "halt_row": row_bytes(case), "elapsed_ms": elapsed_ms, "confirmed": False},
            "checkpoint": {"monotonic_ms": at, "boot": BOOT}}


latch = [
    {"id": "second_halt_stands_when_the_first_is_resumed",
     "description": "A second halt is never lost. A1's halt is latched, B1's arrives while it stands, and a "
     "majority resumes A1's. The node stays paused by B1's, which lapses one fuse after its own receipt.",
     "steps": [apply(A1, R0, "paused"), apply(B1, R0 + F // 4, "paused"),
               apply(RESUME_A1, R0 + F // 2, "resumed"), check(R0 + F // 2, [B1]),
               check(R0 + F // 4 + F - 1, [B1]), check(R0 + F // 4 + F, [])]},
    {"id": "second_halt_stands_when_the_first_lapses",
     "description": "Two halts admitted while both stand: the pause ends one fuse after the second.",
     "steps": [apply(A1, R0, "paused"), apply(B1, R0 + F // 2, "paused"), check(R0 + F - 1, [A1, B1]),
               check(R0 + F, [B1]), check(R0 + F // 2 + F - 1, [B1]), check(R0 + F // 2 + F, [])]},
    {"id": "halts_admitted_together_lapse_after_one_fuse",
     "description": "Three halts admitted at one instant run their fuses together: one fuse, never their sum.",
     "steps": [apply(A1, R0, "paused"), apply(B1, R0, "paused"), apply(ROT, R0, "paused"),
               check(R0 + F - 1, [A1, B1, ROT]), check(R0 + F, [])]},
    {"id": "confirmation_held_before_its_halt",
     "description": "A confirmation held before the halt it names confirms that halt when it latches: it does "
     "not lapse.",
     "steps": [apply(CONFIRM_A1, R0, "unchanged"), check(R0, []), apply(A1, R0 + 60000, "paused"),
               check(R0 + 60000 + F, [A1]), check(R0 + 60000 + 1000 * F, [A1])]},
    {"id": "confirmation_held_confirms_only_the_halt_it_names",
     "description": "The held confirmation names A1's halt. B1's halt latches lone and lapses at its fuse.",
     "steps": [apply(CONFIRM_A1, R0, "unchanged"), apply(B1, R0 + 1, "paused"), check(R0 + F, [B1]),
               check(R0 + 1 + F, [])]},
    {"id": "resumption_held_before_its_halt",
     "description": "A resumption held before the halt it names keeps that halt from latching. The halt arrives "
     "inside its valid_until, which is not read.",
     "steps": [apply(RESUME_A1, T0 + 500, "unchanged"), apply(A1, T0 + 1000, "unchanged"), check(T0 + 1000, []),
               apply(A1, T0 + 2000, "unchanged"), check(T0 + 2000, [])]},
    {"id": "resumption_held_before_its_late_halt",
     "description": "The same with the halt arriving after its valid_until.",
     "steps": [apply(RESUME_A1, T0 + 500, "unchanged"), apply(A1, T0 + DAY + 1, "unchanged"),
               check(T0 + DAY + 1, [])]},
    {"id": "resumption_held_stops_only_the_halt_it_names",
     "description": "The held resumption names A1's halt. B1's halt latches.",
     "steps": [apply(RESUME_A1, R0, "unchanged"), apply(B1, R0 + 1, "paused"), check(R0 + 1, [B1])]},
    {"id": "lapsed_halt_applied_again_stays_lapsed",
     "description": "A halt never latches twice: its row applied again after it lapsed changes nothing.",
     "steps": [apply(A1, R0, "paused"), check(R0 + F, []), apply(A1, R0 + 2 * F, "unchanged"),
               check(R0 + 2 * F, [])]},
    {"id": "resumed_halt_applied_again_stays_resumed",
     "description": "Its row applied again after it was resumed changes nothing.",
     "steps": [apply(A1, R0, "paused"), apply(RESUME_A1, R0 + 1000, "resumed"), apply(A1, R0 + 2000, "unchanged"),
               check(R0 + 2000, [])]},
    {"id": "standing_halt_applied_again_resets_no_fuse",
     "description": "A row held twice changes nothing: the halt lapses one fuse after its first receipt.",
     "steps": [apply(A1, R0, "paused"), apply(A1, R0 + F // 2, "unchanged"), check(R0 + F - 1, [A1]),
               check(R0 + F, [])]},
    {"id": "late_confirmation_is_not_kept",
     "description": "A confirmation counted after the fuse confirms nothing and is not kept: the halt's row "
     "applied again does not latch.",
     "steps": [apply(A1, R0, "paused"), apply(CONFIRM_A1, R0 + F, "unchanged"),
               apply(A1, R0 + F + 1, "unchanged"), check(R0 + F + 1, [])]},
    {"id": "confirmation_and_resumption_held_before_their_halt",
     "description": "Both a confirmation and a resumption of A1's halt are held before it: it does not latch.",
     "steps": [apply(CONFIRM_A1, R0, "unchanged"), apply(RESUME_A1, R0, "unchanged"),
               apply(A1, R0 + 1, "unchanged"), check(R0 + 1, [])]},
    {"id": "one_halt_confirmed_while_another_lapses",
     "description": "Two halts stand; a majority confirms A1's. B1's lapses at its fuse and A1's stands until "
     "its resumption.",
     "steps": [apply(A1, R0, "paused"), apply(B1, R0, "paused"), apply(CONFIRM_A1, R0 + 1000, "confirmed"),
               check(R0 + F, [A1]), apply(RESUME_A1, R0 + 2 * F, "resumed"), check(R0 + 2 * F, [])]},
    {"id": "stored_latch_of_one_halt",
     "description": "A latch stored by a release that kept one halt (A1's, half its fuse counted) reads as that "
     "halt with its counted time. Its row applied again changes nothing, and a second halt is its own.",
     "start_latch": stored_one(A1, F // 2, R0),
     "steps": [check(R0, [A1]), apply(A1, R0 + 500, "unchanged"), apply(B1, R0 + 1000, "paused"),
               check(R0 + F // 2 - 1, [A1, B1]), check(R0 + F // 2, [B1]), check(R0 + 1000 + F, [])]},
    {"id": "stored_clear_latch_latches_a_held_halt_once",
     "description": "A clear latch stored by an earlier release keeps no record of a halt that lapsed. A held "
     "halt row applied to it latches, once, from zero.",
     "start_latch": {"halt": None},
     "steps": [apply(A1, R0, "paused"), check(R0 + F - 1, [A1]), check(R0 + F, []),
               apply(A1, R0 + F + 1, "unchanged"), check(R0 + F + 1, [])]},
    {"id": "stored_clear_latch_with_a_held_resumption",
     "description": "The same latch holds a resumption that names A1's halt: that halt does not latch. B1's does.",
     "start_latch": {"halt": None, "held_resumptions": [row_bytes(A1)]},
     "steps": [apply(A1, R0, "unchanged"), check(R0, []), apply(B1, R0 + 1, "paused"), check(R0 + 1, [B1])]},
]
assert len({s["id"] for s in latch}) == len(latch)
out = {
    "$schema_note": (
        "Accord halt latch sequences, v3 (CC 4.2.1.1, CC 4.2.1.3; CIRISConstitution rc25): each halt latches by "
        "itself with its own fuse, and a node is paused while any stands. rows: the file whose invocation and "
        "lifecycle cases the steps name by id. A step is {apply, at_ms, outcome}, the row applied at that reading "
        "of the node's monotonic clock (outcome: paused, confirmed, resumed, unchanged), or {check, paused, "
        "standing}, the latch advanced to that reading: whether agents are paused, and the halts that stand, by "
        "case id, in the order the latch was handed them. start_latch: the stored latch a sequence starts from "
        "(absent: clear). Every reading is of boot " + BOOT + ". The fuse is the genesis roster's halt_fuse_secs. "
        "Generated by gen_accord_halt_latch_v3.py, which signs nothing and shares no code with verify."),
    "rows": "accord_halt_v2.json",
    "boot": BOOT,
    "halt_fuse_secs": FUSE_SECS,
    "latch": latch,
}
json.dump(out, sys.stdout, indent=2, sort_keys=True)
print()
