#!/usr/bin/env python3
"""Independent known-answer generator for the session part of the hardened link.

Written from FSD/FSD-009_HARDENED_LINK.md §3, not from the Rust in
src/ciris-crypto/src/link.rs. It uses only the standard library's `hashlib`
and `hmac`. The model below is the whole of §3: the derivations (§3.1), the
constants (§3.2), the operations (§3.3) and the stored state (§3.4).

Where §3 does not fix an order, the model takes the order of the reference
(`cirislink.rs` in CIRISAI/CIRISLock at f3b78bf), and README.md lists each such
place. `check_reference.py`, beside this file, replays every answer against
that reference.

Run it from the repository root:

    python3 -I src/ciris-crypto/tests/vectors/link/gen.py

It writes link_session_v1.json beside itself.
"""

import hashlib
import hmac as std_hmac
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "link_session_v1.json")

REFERENCE = {
    "repository": "CIRISAI/CIRISLock",
    "commit": "f3b78bf",
    "file": "cirislink.rs",
    "link_version": 10,
    "sha256": "88ef530eee83d589b4afb9d939de55a76a6d38655c3685d7ace5d2284b7a2b75",
}

# --------------------------------------------------------------------------
# §3.2 constants
# --------------------------------------------------------------------------

SEARCH = 4
MAX_TRIES = 4
MIN_X = 32
MIN_FRESH = 16
STATE = 78
LAYOUT = 0x06

INITIATOR = 0x01
RESPONDER = 0x02

# --------------------------------------------------------------------------
# §3.1 derivations
# --------------------------------------------------------------------------


def H(k: bytes, m: bytes) -> bytes:
    """HMAC-SHA256. Every key is 32 bytes."""
    assert len(k) == 32
    return std_hmac.new(k, m, hashlib.sha256).digest()


def step(v: bytes) -> bytes:
    return H(v, b"\x01")


def kx(v: bytes) -> bytes:
    return H(v, b"\x03\x00")


def mid(v: bytes, x: bytes) -> bytes:
    return H(kx(v), x)


def transcript(f_i: bytes, f_r: bytes, rest: bytes) -> bytes:
    return len(f_i).to_bytes(8, "big") + f_i + len(f_r).to_bytes(8, "big") + f_r + rest


def prk(m: bytes, t: bytes) -> bytes:
    return H(m, b"\x04" + t)


def proof(p: bytes, role: int) -> bytes:
    return H(p, b"\x11" + bytes([role]))


def session_key(p: bytes) -> bytes:
    return H(p, b"\x10")


def check(body: bytes) -> bytes:
    assert len(body) == 70
    return H(b"\x08" * 32, body)[:8]


def steps(v: bytes, n: int) -> bytes:
    for _ in range(n):
        v = step(v)
    return v


# --------------------------------------------------------------------------
# §3.3 operations and §3.4 the stored state
# --------------------------------------------------------------------------


class Refused(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def raw_state(layout, proven, round_held, settled, strong, frozen, value, rnd) -> bytes:
    """78 bytes with a good check, whatever the fields say."""
    body = bytes([layout, proven, round_held, settled, strong, frozen]) + value + rnd
    return body + check(body)


def state_of(value: bytes, proven: bool) -> bytes:
    """A stored state of this cut: no round, settled, strong, not frozen."""
    return raw_state(LAYOUT, int(proven), 0, 1, 1, 0, value, bytes(32))


class Secret:
    def __init__(self, value: bytes, proven: bool, saved: bool):
        self.value = value
        self.proven = proven
        self.saved = saved

    @staticmethod
    def trade(mine: bytes, theirs: bytes) -> "Secret":
        assert len(mine) == 32 and len(theirs) == 32
        v = bytes(a ^ b for a, b in zip(mine, theirs))
        if v == bytes(32):
            raise Refused("malformed")
        return Secret(v, False, False)

    def save(self) -> bytes:
        self.saved = True
        return state_of(self.value, self.proven)

    @staticmethod
    def load(state: bytes) -> "Secret":
        # 1. Damaged
        if len(state) != STATE or check(state[:70]) != state[70:]:
            raise Refused("damaged")
        layout, proven, round_held, settled, strong, frozen = state[:6]
        value, rnd = state[6:38], state[38:70]
        # 2. Malformed
        if layout != LAYOUT or any(f > 1 for f in state[1:6]):
            raise Refused("malformed")
        if round_held == 1 and settled == 0:
            raise Refused("malformed")
        if frozen == 1 and (proven == 1 or strong == 1):
            raise Refused("malformed")
        if value == bytes(32):
            raise Refused("malformed")
        if (round_held == 1) == (rnd == bytes(32)):
            raise Refused("malformed")
        # 3. Unsupported
        if round_held == 1 or frozen == 1 or strong == 0 or settled == 0:
            raise Refused("unsupported")
        return Secret(value, proven == 1, True)

    def offer(self, fresh: bytes) -> "Offer":
        if len(fresh) < MIN_FRESH:
            raise Refused("malformed")
        if not self.saved:
            raise Refused("unsaved")
        return Offer(self, fresh)

    def answer(self, theirs: bytes, mine: bytes, x: bytes, rest: bytes):
        if len(theirs) < MIN_FRESH or len(mine) < MIN_FRESH or len(x) < MIN_X:
            raise Refused("malformed")
        if not self.saved:
            raise Refused("unsaved")
        return Attempt.start(self, RESPONDER, x, transcript(theirs, mine, rest))


class Offer:
    def __init__(self, s: Secret, fresh: bytes):
        self.s = s
        self.fresh = fresh

    def open(self, theirs: bytes, x: bytes, rest: bytes):
        if len(theirs) < MIN_FRESH or len(x) < MIN_X:
            raise Refused("malformed")
        return Attempt.start(self.s, INITIATOR, x, transcript(self.fresh, theirs, rest))


class Attempt:
    def __init__(self, s: Secret, role: int, x: bytes, t: bytes, p: bytes):
        self.s = s
        self.role = role
        self.x = x
        self.t = t
        self.prk = p
        self.confirmed = False
        self.refused = []

    @staticmethod
    def start(s: Secret, role: int, x: bytes, t: bytes):
        p = prk(mid(s.value, x), t)
        return Attempt(s, role, x, t, p), proof(p, role)

    def accept(self, theirs: bytes):
        """('confirmed', None) or ('moved', new proof); Refused otherwise."""
        assert len(theirs) == 32
        if self.confirmed:
            return ("confirmed", None)
        if len(self.refused) >= MAX_TRIES:
            raise Refused("closed")
        if theirs in self.refused or theirs == proof(self.prk, self.role):
            raise Refused("unconfirmed")
        want = INITIATOR if self.role == RESPONDER else RESPONDER
        if proof(self.prk, want) == theirs:
            self.confirmed = True
            return ("confirmed", None)
        v = self.s.value
        for _ in range(SEARCH):
            v = step(v)
            p = prk(mid(v, self.x), self.t)
            if proof(p, want) == theirs:
                self.s.value = v
                self.prk = p
                self.confirmed = True
                self.s.saved = False
                return ("moved", proof(self.prk, self.role))
        self.refused.append(theirs)
        raise Refused("unconfirmed")

    def finish(self) -> bytes:
        if not self.confirmed:
            raise Refused("unconfirmed")
        key = session_key(self.prk)
        self.s.value = step(self.s.value)
        self.s.proven = True
        self.s.saved = False
        return key

    def save(self) -> bytes:
        return self.s.save()


# --------------------------------------------------------------------------
# Recording: every call is made on the model and written down with its answer
# --------------------------------------------------------------------------


def lab(label: str, n: int = 32) -> bytes:
    """`n` fixed bytes named by `label`."""
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(f"link-kat/{label}/{i}".encode()).digest()
        i += 1
    return out[:n]


class Seq:
    def __init__(self, name: str, about: str):
        self.name = name
        self.about = about
        self.ops = []
        self.ends = {}

    def trade(self, end: str, mine: bytes, theirs: bytes) -> str:
        op = {"op": "trade", "end": end, "mine": mine.hex(), "theirs": theirs.hex()}
        try:
            self.ends[end] = Secret.trade(mine, theirs)
            op["expect"] = "ok"
        except Refused as r:
            op["expect"] = r.code
        self.ops.append(op)
        return op["expect"]

    def save(self, end: str) -> bytes:
        st = self.ends[end].save()
        self.ops.append({"op": "save", "end": end, "state": st.hex()})
        return st

    def load(self, end: str, state: bytes) -> str:
        op = {"op": "load", "end": end, "state": state.hex()}
        try:
            s = Secret.load(state)
            self.ends[end] = s
            op["expect"] = "ok"
            op["proven"] = s.proven
        except Refused as r:
            op["expect"] = r.code
        self.ops.append(op)
        return op["expect"]

    def session(self, initiator: str, responder: str) -> "Sess":
        return Sess(self, initiator, responder)

    def json(self):
        return {"name": self.name, "about": self.about, "ops": self.ops}


class Sess:
    """One session block: at most one offer, one answer and one open, in that
    order, then steps. When the block ends, every half is dropped."""

    def __init__(self, seq: Seq, initiator: str, responder: str):
        self.seq = seq
        self.i = seq.ends[initiator]
        self.r = seq.ends[responder]
        self.block = {"op": "session", "initiator": initiator, "responder": responder, "steps": []}
        seq.ops.append(self.block)
        self.off = None
        self.att = {"initiator": None, "responder": None}

    def offer(self, fresh: bytes) -> str:
        assert "offer" not in self.block and "answer" not in self.block
        rec = {"fresh": fresh.hex()}
        try:
            self.off = self.i.offer(fresh)
            rec["expect"] = "ok"
        except Refused as r:
            rec["expect"] = r.code
        self.block["offer"] = rec
        return rec["expect"]

    def answer(self, theirs: bytes, mine: bytes, x: bytes, rest: bytes):
        assert "answer" not in self.block and "open" not in self.block
        rec = {"theirs": theirs.hex(), "mine": mine.hex(), "x": x.hex(), "rest": rest.hex()}
        pr = None
        try:
            self.att["responder"], pr = self.r.answer(theirs, mine, x, rest)
            rec["expect"] = "ok"
            rec["proof"] = pr.hex()
        except Refused as r:
            rec["expect"] = r.code
        self.block["answer"] = rec
        return pr if pr is not None else rec["expect"]

    def open(self, theirs: bytes, x: bytes, rest: bytes):
        assert "open" not in self.block and self.off is not None
        assert not self.block["steps"]
        rec = {"theirs": theirs.hex(), "x": x.hex(), "rest": rest.hex()}
        pr = None
        off, self.off = self.off, None
        try:
            self.att["initiator"], pr = off.open(theirs, x, rest)
            rec["expect"] = "ok"
            rec["proof"] = pr.hex()
        except Refused as r:
            rec["expect"] = r.code
        self.block["open"] = rec
        return pr if pr is not None else rec["expect"]

    def accept(self, who: str, pr: bytes):
        rec = {"end": who, "op": "accept", "proof": pr.hex()}
        reply = None
        try:
            outcome, reply = self.att[who].accept(pr)
            rec["expect"] = outcome
            if reply is not None:
                rec["reply"] = reply.hex()
        except Refused as r:
            rec["expect"] = r.code
        self.block["steps"].append(rec)
        return rec["expect"], reply

    def finish(self, who: str):
        rec = {"end": who, "op": "finish"}
        att, self.att[who] = self.att[who], None
        key = None
        try:
            key = att.finish()
            rec["expect"] = "ok"
            rec["key"] = key.hex()
        except Refused as r:
            rec["expect"] = r.code
        self.block["steps"].append(rec)
        return key if key is not None else rec["expect"]

    def save(self, who: str) -> bytes:
        st = self.att[who].save()
        self.block["steps"].append({"end": who, "op": "save", "state": st.hex()})
        return st

    def drop(self, who: str):
        self.att[who] = None
        self.block["steps"].append({"end": who, "op": "drop"})


def expect(got, want):
    assert got == want, (got, want)


def whole_session(seq: Seq, initiator: str, responder: str, tag: str, stale_first: bool = False):
    """One session in the order of FSD-009 §4.4, with nothing lost. Each end
    settles (accept, then finish) on the first proof that confirms it. Returns
    the two keys."""
    f_i, f_r, x, rest = lab(tag + "/f_i"), lab(tag + "/f_r"), lab(tag + "/x"), lab(tag + "/rest", 24)
    s = seq.session(initiator, responder)
    expect(s.offer(f_i), "ok")
    pr = s.answer(f_i, f_r, x, rest)
    pi = s.open(f_r, x, rest)
    outcome, reply_i = s.accept("initiator", pr)
    waiting = outcome == "unconfirmed"
    k_i = None
    if not waiting:
        if outcome == "moved":
            s.save("initiator")
        k_i = s.finish("initiator")
    if stale_first and reply_i is not None:
        # The responder is shown the initiator's proof under its old value first.
        expect(s.accept("responder", pi), ("unconfirmed", None))
    outcome, reply_r = s.accept("responder", reply_i if reply_i is not None else pi)
    assert outcome in ("confirmed", "moved"), outcome
    if outcome == "moved":
        s.save("responder")
    k_r = s.finish("responder")
    if waiting:
        assert reply_r is not None
        expect(s.accept("initiator", reply_r), ("confirmed", None))
        k_i = s.finish("initiator")
    assert k_i == k_r, "the two ends finished one session with two keys"
    return k_i, k_r


# --------------------------------------------------------------------------
# The file
# --------------------------------------------------------------------------

# FSD-009 §10.1, "A first answer". These five values are in the locked
# document; the generator refuses to write a file that disagrees with them.
FIRST_MINE = bytes(range(32))
FIRST_THEIRS = b"\xa5" * 32
FIRST_F_I = bytes(range(0x40, 0x60))
FIRST_F_R = bytes(range(0x80, 0xA0))
FIRST_X = bytes(range(0xC0, 0xE0))
FIRST_REST = b"caller part"
FIRST_STATE0 = (
    "060000010100"
    "a5a4a7a6a1a0a3a2adacafaea9a8abaab5b4b7b6b1b0b3b2bdbcbfbeb9b8bbba"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "b79354bd45d73954"
)
FIRST_PROOF_R = "62ef136955ad56aa794159330d2f394b02787d1e1b7b8eba9609fe7b98e84d5b"
FIRST_PROOF_I = "86d7b25c48cd33b774c54dbf1d79e24d702f59ad8190e0ff4624edc01970486c"
FIRST_K_L = "cef656ca028f70ab196d0e70551c7e49b26d773aa6cccb47e5db0067799f6956"
FIRST_STATE1 = (
    "060100010100"
    "aba1a31dbb33673a46f8a7b5026bb688474b16167d2cfb7a111156b6ddb26c00"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "236c96bed0fa26e0"
)


def derivation_case(name, v, x, f_i, f_r, rest, proven):
    t = transcript(f_i, f_r, rest)
    m = mid(v, x)
    p = prk(m, t)
    body = state_of(v, proven)[:70]
    return {
        "name": name,
        "v": v.hex(),
        "x": x.hex(),
        "f_i": f_i.hex(),
        "f_r": f_r.hex(),
        "rest": rest.hex(),
        "step": step(v).hex(),
        "kx": kx(v).hex(),
        "mid": m.hex(),
        "transcript": t.hex(),
        "prk": p.hex(),
        "proof_initiator": proof(p, INITIATOR).hex(),
        "proof_responder": proof(p, RESPONDER).hex(),
        "session_key": session_key(p).hex(),
        "state_body": body.hex(),
        "state_check": check(body).hex(),
    }


def build_derivations():
    v0 = bytes(a ^ b for a, b in zip(FIRST_MINE, FIRST_THEIRS))
    cases = [
        derivation_case("first_answer", v0, FIRST_X, FIRST_F_I, FIRST_F_R, FIRST_REST, False),
        derivation_case(
            "shortest_inputs", lab("d/v1"), lab("d/x1", 32), lab("d/fi1", 16), lab("d/fr1", 16), b"", True
        ),
        derivation_case(
            "uneven_lengths", lab("d/v2"), lab("d/x2", 64), lab("d/fi2", 17), lab("d/fr2", 40), lab("d/rest2", 97), False
        ),
        derivation_case(
            "long_caller_part", lab("d/v3"), lab("d/x3", 48), lab("d/fi3", 32), lab("d/fr3", 32), lab("d/rest3", 300), True
        ),
    ]
    assert cases[0]["proof_responder"] == FIRST_PROOF_R
    assert cases[0]["proof_initiator"] == FIRST_PROOF_I
    assert cases[0]["session_key"] == FIRST_K_L
    assert (cases[0]["state_body"] + cases[0]["state_check"]) == FIRST_STATE0
    return cases


def build_trade():
    cases = []

    def add(name, mine, theirs):
        rec = {"name": name, "mine": mine.hex(), "theirs": theirs.hex()}
        try:
            s = Secret.trade(mine, theirs)
            rec["expect"] = "ok"
            rec["state"] = s.save().hex()
        except Refused as r:
            rec["expect"] = r.code
        cases.append(rec)
        return rec

    first = add("first_answer", FIRST_MINE, FIRST_THEIRS)
    assert first["state"] == FIRST_STATE0
    swapped = add("first_answer_far_end", FIRST_THEIRS, FIRST_MINE)
    assert swapped["state"] == first["state"]
    add("two_labelled_strings", lab("t/a"), lab("t/b"))
    add("one_string_all_zero", bytes(32), lab("t/c"))
    add("strings_differ_in_one_bit", lab("t/d"), bytes([lab("t/d")[0] ^ 0x01]) + lab("t/d")[1:])
    for name, s in (("equal_strings", lab("t/e")), ("equal_strings_all_zero", bytes(32)), ("equal_strings_all_ff", b"\xff" * 32)):
        rec = add(name, s, s)
        assert rec["expect"] == "malformed"
    return cases


def build_stored_states():
    out = []
    for name, value, proven in (
        ("first_answer_after_the_trade", bytes(a ^ b for a, b in zip(FIRST_MINE, FIRST_THEIRS)), False),
        ("first_answer_after_the_session", bytes.fromhex(FIRST_STATE1[12:76]), True),
        ("labelled_not_proven", lab("s/v1"), False),
        ("labelled_proven", lab("s/v2"), True),
        ("value_with_a_zero_half", bytes(16) + lab("s/v3", 16), True),
        ("value_of_one_set_bit", bytes(31) + b"\x01", False),
    ):
        st = state_of(value, proven)
        s = Secret.load(st)
        assert s.proven == proven and s.save() == st
        out.append({"name": name, "state": st.hex(), "proven": proven, "value": value.hex()})
    assert out[0]["state"] == FIRST_STATE0 and out[1]["state"] == FIRST_STATE1
    return out


def build_load_refusals():
    """Every refusal of §3.4, in its order. `reference` is what the reference
    answers: it does not have `Unsupported`, so it loads those states."""
    v = lab("r/value")
    rnd = lab("r/round")
    zero = bytes(32)
    good = state_of(v, True)
    out = []

    def add(name, state, want):
        try:
            Secret.load(state)
            got = "ok"
        except Refused as r:
            got = r.code
        assert got == want, (name, got, want)
        out.append({
            "name": name,
            "state": state.hex(),
            "expect": want,
            "reference": "ok" if want == "unsupported" else want,
        })

    def flip(state, at, bit=0x01):
        return state[:at] + bytes([state[at] ^ bit]) + state[at + 1:]

    # 1. Damaged: a length other than 78, or a check that fails.
    add("empty", b"", "damaged")
    add("one_byte_short", good[:77], "damaged")
    add("one_byte_long", good + b"\x00", "damaged")
    add("only_the_body", good[:70], "damaged")
    add("two_states_end_to_end", good + good, "damaged")
    add("all_zero", bytes(78), "damaged")
    add("value_bit_flipped", flip(good, 10), "damaged")
    add("check_bit_flipped", flip(good, 77, 0x80), "damaged")
    add("round_byte_set_check_stale", flip(good, 50), "damaged")
    # Damaged comes first: these would be malformed or unsupported with a good check.
    add("layout_changed_check_stale", bytes([0x05]) + good[1:], "damaged")
    add("flag_above_one_check_stale", good[:1] + b"\x02" + good[2:], "damaged")
    add("frozen_set_check_stale", good[:5] + b"\x01" + good[6:], "damaged")
    add("value_wiped_check_stale", good[:6] + zero + good[38:], "damaged")

    # 2. Malformed: a shape no save gives, under a good check.
    add("layout_five", raw_state(0x05, 1, 0, 1, 1, 0, v, zero), "malformed")
    add("layout_seven", raw_state(0x07, 1, 0, 1, 1, 0, v, zero), "malformed")
    add("layout_zero", raw_state(0x00, 1, 0, 1, 1, 0, v, zero), "malformed")
    add("proven_flag_two", raw_state(LAYOUT, 2, 0, 1, 1, 0, v, zero), "malformed")
    add("round_flag_two", raw_state(LAYOUT, 1, 2, 1, 1, 0, v, rnd), "malformed")
    add("settled_flag_two", raw_state(LAYOUT, 1, 0, 2, 1, 0, v, zero), "malformed")
    add("strong_flag_two", raw_state(LAYOUT, 1, 0, 1, 2, 0, v, zero), "malformed")
    add("frozen_flag_two", raw_state(LAYOUT, 0, 0, 1, 0, 2, v, zero), "malformed")
    add("flag_ff", raw_state(LAYOUT, 0xFF, 0, 1, 1, 0, v, zero), "malformed")
    add("round_held_not_settled", raw_state(LAYOUT, 1, 1, 0, 1, 0, v, rnd), "malformed")
    add("frozen_and_proven", raw_state(LAYOUT, 1, 0, 1, 0, 1, v, zero), "malformed")
    add("frozen_and_strong", raw_state(LAYOUT, 0, 0, 1, 1, 1, v, zero), "malformed")
    add("frozen_proven_and_strong", raw_state(LAYOUT, 1, 0, 1, 1, 1, v, zero), "malformed")
    add("value_all_zero", raw_state(LAYOUT, 1, 0, 1, 1, 0, zero, zero), "malformed")
    add("value_all_zero_not_proven", raw_state(LAYOUT, 0, 0, 1, 1, 0, zero, zero), "malformed")
    add("round_flag_without_round_bytes", raw_state(LAYOUT, 1, 1, 1, 1, 0, v, zero), "malformed")
    add("round_bytes_without_round_flag", raw_state(LAYOUT, 1, 0, 1, 1, 0, v, rnd), "malformed")
    add("round_bytes_one_bit_without_flag", raw_state(LAYOUT, 0, 0, 1, 1, 0, v, bytes(31) + b"\x01"), "malformed")
    # Malformed comes before unsupported.
    add("not_strong_and_value_all_zero", raw_state(LAYOUT, 0, 0, 1, 0, 0, zero, zero), "malformed")
    add("not_settled_and_round_bytes_without_flag", raw_state(LAYOUT, 1, 0, 0, 1, 0, v, rnd), "malformed")

    # 3. Unsupported: well-formed, and not run by this cut.
    add("round_held", raw_state(LAYOUT, 1, 1, 1, 1, 0, v, rnd), "unsupported")
    add("round_held_not_proven", raw_state(LAYOUT, 0, 1, 1, 1, 0, v, rnd), "unsupported")
    add("round_held_not_strong", raw_state(LAYOUT, 1, 1, 1, 0, 0, v, rnd), "unsupported")
    add("frozen", raw_state(LAYOUT, 0, 0, 1, 0, 1, v, zero), "unsupported")
    add("frozen_not_settled", raw_state(LAYOUT, 0, 0, 0, 0, 1, v, zero), "unsupported")
    add("frozen_with_a_round", raw_state(LAYOUT, 0, 1, 1, 0, 1, v, rnd), "unsupported")
    add("not_strong", raw_state(LAYOUT, 0, 0, 1, 0, 0, v, zero), "unsupported")
    add("not_strong_proven", raw_state(LAYOUT, 1, 0, 1, 0, 0, v, zero), "unsupported")
    add("not_settled", raw_state(LAYOUT, 1, 0, 0, 1, 0, v, zero), "unsupported")
    add("not_settled_not_strong", raw_state(LAYOUT, 1, 0, 0, 0, 0, v, zero), "unsupported")
    return out


def build_sequences():
    seqs = []

    def new(name, about):
        s = Seq(name, about)
        seqs.append(s)
        return s

    def loaded(seq, a_steps, b_steps, tag, a_proven=True, b_proven=True):
        """Both ends loaded from stored states `a_steps` and `b_steps` along
        one chain."""
        base = lab(tag + "/base")
        expect(seq.load("a", state_of(steps(base, a_steps), a_proven)), "ok")
        expect(seq.load("b", state_of(steps(base, b_steps), b_proven)), "ok")
        return base

    def bad(n):
        return lab(f"bad-proof/{n}")

    # ---- FSD-009 §10.1 -----------------------------------------------------
    q = new("first_answer", "FSD-009 §10.1: the trade, one session in step, and the state after it.")
    expect(q.trade("a", FIRST_MINE, FIRST_THEIRS), "ok")
    expect(q.trade("b", FIRST_THEIRS, FIRST_MINE), "ok")
    assert q.save("a").hex() == FIRST_STATE0
    assert q.save("b").hex() == FIRST_STATE0
    s = q.session("a", "b")
    expect(s.offer(FIRST_F_I), "ok")
    pr = s.answer(FIRST_F_I, FIRST_F_R, FIRST_X, FIRST_REST)
    pi = s.open(FIRST_F_R, FIRST_X, FIRST_REST)
    assert pr.hex() == FIRST_PROOF_R and pi.hex() == FIRST_PROOF_I
    expect(s.accept("initiator", pr), ("confirmed", None))
    expect(s.accept("responder", pi), ("confirmed", None))
    ka = s.finish("initiator")
    kb = s.finish("responder")
    assert ka == kb and ka.hex() == FIRST_K_L
    assert q.save("a").hex() == FIRST_STATE1
    assert q.save("b").hex() == FIRST_STATE1

    # ---- in step -----------------------------------------------------------
    q = new("in_step_three_sessions_roles_swapped", "Three sessions in step. The second is offered by the other end.")
    expect(q.trade("a", lab("q2/mine"), lab("q2/theirs")), "ok")
    expect(q.trade("b", lab("q2/theirs"), lab("q2/mine")), "ok")
    q.save("a"), q.save("b")
    for n, (i, r) in enumerate((("a", "b"), ("b", "a"), ("a", "b"))):
        whole_session(q, i, r, f"q2/{n}")
        assert q.save("a") == q.save("b")

    q = new("in_step_shortest_and_longer_inputs", "Fresh bytes of 16 and of 40 and 48, an x of 32 and of 64, an empty caller's part.")
    loaded(q, 0, 0, "q3", a_proven=False, b_proven=False)
    for n, (fl_i, fl_r, xl, rl) in enumerate(((16, 16, 32, 0), (40, 48, 64, 0), (16, 33, 33, 5))):
        f_i, f_r, x, rest = lab(f"q3/{n}/fi", fl_i), lab(f"q3/{n}/fr", fl_r), lab(f"q3/{n}/x", xl), lab(f"q3/{n}/rest", rl)
        s = q.session("a", "b")
        expect(s.offer(f_i), "ok")
        pr = s.answer(f_i, f_r, x, rest)
        pi = s.open(f_r, x, rest)
        expect(s.accept("responder", pi), ("confirmed", None))
        expect(s.accept("initiator", pr), ("confirmed", None))
        assert s.finish("responder") == s.finish("initiator")
        assert q.save("a") == q.save("b")

    # ---- a lost last frame, repaired by the next session ---------------------
    q = new("last_frame_lost_then_repaired", "The initiator finishes and the responder never sees its proof. In the next session the responder is one behind and moves.")
    expect(q.trade("a", lab("q4/mine"), lab("q4/theirs")), "ok")
    expect(q.trade("b", lab("q4/theirs"), lab("q4/mine")), "ok")
    st_a0, st_b0 = q.save("a"), q.save("b")
    s = q.session("a", "b")
    expect(s.offer(lab("q4/0/fi")), "ok")
    pr = s.answer(lab("q4/0/fi"), lab("q4/0/fr"), lab("q4/0/x"), b"one")
    s.open(lab("q4/0/fr"), lab("q4/0/x"), b"one")
    expect(s.accept("initiator", pr), ("confirmed", None))
    assert isinstance(s.finish("initiator"), bytes)
    s.drop("responder")
    assert q.save("a") != st_a0
    assert q.save("b") == st_b0
    s = q.session("a", "b")
    expect(s.offer(lab("q4/1/fi")), "ok")
    pr = s.answer(lab("q4/1/fi"), lab("q4/1/fr"), lab("q4/1/x"), b"two")
    pi = s.open(lab("q4/1/fr"), lab("q4/1/x"), b"two")
    expect(s.accept("initiator", pr), ("unconfirmed", None))
    outcome, reply = s.accept("responder", pi)
    assert outcome == "moved"
    s.save("responder")
    expect(s.accept("initiator", reply), ("confirmed", None))
    assert s.finish("initiator") == s.finish("responder")
    assert q.save("a") == q.save("b")

    # ---- the responder 1 to 4 behind ----------------------------------------
    for k in range(1, SEARCH + 1):
        q = new(f"responder_{k}_behind", f"The responder is {k} behind. It moves on the initiator's proof and replies; the initiator waited.")
        loaded(q, k, 0, f"rb{k}", b_proven=(k % 2 == 1))
        whole_session(q, "a", "b", f"rb{k}/s")
        assert q.save("a") == q.save("b")
        whole_session(q, "b", "a", f"rb{k}/after")
        assert q.save("a") == q.save("b")

    # ---- the initiator 1 to 4 behind ----------------------------------------
    for k in range(1, SEARCH + 1):
        q = new(f"initiator_{k}_behind", f"The initiator is {k} behind. It moves on the reply." + (" The responder is shown its proof under the old value first." if k % 2 else ""))
        loaded(q, 0, k, f"ib{k}", a_proven=(k % 2 == 0))
        whole_session(q, "a", "b", f"ib{k}/s", stale_first=(k % 2 == 1))
        assert q.save("a") == q.save("b")
        whole_session(q, "a", "b", f"ib{k}/after")
        assert q.save("a") == q.save("b")

    # ---- 5 apart -------------------------------------------------------------
    for name, a_steps, b_steps in (("initiator_5_behind", 0, SEARCH + 1), ("responder_5_behind", SEARCH + 1, 0), ("responder_9_behind", 9, 0)):
        q = new(f"{name}_never_confirms", "Out of reach: neither end confirms, nothing changes, and no attempt finishes.")
        loaded(q, a_steps, b_steps, name)
        st_a, st_b = q.save("a"), q.save("b")
        s = q.session("a", "b")
        expect(s.offer(lab(name + "/fi")), "ok")
        pr = s.answer(lab(name + "/fi"), lab(name + "/fr"), lab(name + "/x"), b"apart")
        pi = s.open(lab(name + "/fr"), lab(name + "/x"), b"apart")
        expect(s.accept("initiator", pr), ("unconfirmed", None))
        expect(s.accept("responder", pi), ("unconfirmed", None))
        assert s.save("initiator") == st_a and s.save("responder") == st_b
        expect(s.finish("initiator"), "unconfirmed")
        expect(s.finish("responder"), "unconfirmed")
        assert q.save("a") == st_a and q.save("b") == st_b

    # ---- a proof sent back -----------------------------------------------------
    q = new("own_proof_sent_back", "An end's own proof sent back to it is refused and not counted: after five, the far end's proof still confirms.")
    loaded(q, 0, 0, "q7")
    s = q.session("a", "b")
    expect(s.offer(lab("q7/fi")), "ok")
    pr = s.answer(lab("q7/fi"), lab("q7/fr"), lab("q7/x"), b"reflect")
    pi = s.open(lab("q7/fr"), lab("q7/x"), b"reflect")
    for _ in range(5):
        expect(s.accept("initiator", pi), ("unconfirmed", None))
        expect(s.accept("responder", pr), ("unconfirmed", None))
    expect(s.accept("initiator", pr), ("confirmed", None))
    expect(s.accept("responder", pi), ("confirmed", None))
    assert s.finish("initiator") == s.finish("responder")
    assert q.save("a") == q.save("b")

    # ---- a proof repeated --------------------------------------------------------
    q = new("a_refused_proof_repeated_is_counted_once", "One bad proof given six times, then two more bad proofs: three are counted, and the far end's proof still confirms.")
    loaded(q, 0, 0, "q8")
    s = q.session("a", "b")
    expect(s.offer(lab("q8/fi")), "ok")
    pr = s.answer(lab("q8/fi"), lab("q8/fr"), lab("q8/x"), b"repeat")
    pi = s.open(lab("q8/fr"), lab("q8/x"), b"repeat")
    for who in ("initiator", "responder"):
        for _ in range(6):
            expect(s.accept(who, bad(1)), ("unconfirmed", None))
        expect(s.accept(who, bad(2)), ("unconfirmed", None))
        expect(s.accept(who, bad(1)), ("unconfirmed", None))
        expect(s.accept(who, bad(3)), ("unconfirmed", None))
        expect(s.accept(who, bad(2)), ("unconfirmed", None))
    expect(s.accept("initiator", pr), ("confirmed", None))
    expect(s.accept("responder", pi), ("confirmed", None))
    assert s.finish("initiator") == s.finish("responder")
    assert q.save("a") == q.save("b")

    # ---- four different bad proofs -------------------------------------------------
    q = new("four_different_bad_proofs_close_the_attempt", "The fourth different proof an attempt refuses closes it. After that it looks at nothing, the far end's proof included. Nothing in the secret has changed, and the next session repairs the pair.")
    loaded(q, 0, 0, "q9")
    st_a = q.save("a")
    s = q.session("a", "b")
    expect(s.offer(lab("q9/fi")), "ok")
    pr = s.answer(lab("q9/fi"), lab("q9/fr"), lab("q9/x"), b"close")
    pi = s.open(lab("q9/fr"), lab("q9/x"), b"close")
    for n in range(1, MAX_TRIES + 1):
        expect(s.accept("initiator", bad(n)), ("unconfirmed", None))
    expect(s.accept("initiator", pr), ("closed", None))
    expect(s.accept("initiator", bad(1)), ("closed", None))
    expect(s.accept("initiator", pi), ("closed", None))
    expect(s.accept("initiator", bad(5)), ("closed", None))
    assert s.save("initiator") == st_a
    expect(s.finish("initiator"), "unconfirmed")
    expect(s.accept("responder", pi), ("confirmed", None))
    assert isinstance(s.finish("responder"), bytes)
    assert q.save("a") == st_a
    q.save("b")
    whole_session(q, "a", "b", "q9/after")
    assert q.save("a") == q.save("b")

    q = new("four_bad_proofs_at_the_responder", "The same at the responder, with a proof from the pair's own chain among the bad ones.")
    base = loaded(q, 0, 0, "q10")
    st_b = q.save("b")
    s = q.session("a", "b")
    expect(s.offer(lab("q10/fi")), "ok")
    s.answer(lab("q10/fi"), lab("q10/fr"), lab("q10/x"), b"close")
    pi = s.open(lab("q10/fr"), lab("q10/x"), b"close")
    # A proof under a value five steps on is out of reach, and is a bad proof.
    far = proof(prk(mid(steps(base, SEARCH + 1), lab("q10/x")), transcript(lab("q10/fi"), lab("q10/fr"), b"close")), INITIATOR)
    for p in (far, bad(1), bad(2), bad(3)):
        expect(s.accept("responder", p), ("unconfirmed", None))
    expect(s.accept("responder", pi), ("closed", None))
    assert s.save("responder") == st_b

    # ---- an unsaved state ----------------------------------------------------------
    q = new("an_unsaved_state_is_refused", "offer and answer refuse a state that save has not handed out since it changed: after the trade, after finish, and after a move.")
    expect(q.trade("a", lab("q11/mine"), lab("q11/theirs")), "ok")
    expect(q.trade("b", lab("q11/theirs"), lab("q11/mine")), "ok")
    s = q.session("a", "b")
    expect(s.offer(lab("q11/0/fi")), "unsaved")
    s = q.session("a", "b")
    expect(s.answer(lab("q11/0/fi"), lab("q11/0/fr"), lab("q11/0/x"), b""), "unsaved")
    q.save("a")
    s = q.session("a", "b")
    expect(s.offer(lab("q11/1/fi")), "ok")
    expect(s.answer(lab("q11/1/fi"), lab("q11/1/fr"), lab("q11/1/x"), b""), "unsaved")
    q.save("b")
    whole_session(q, "a", "b", "q11/2")
    # after finish, not yet saved
    s = q.session("a", "b")
    expect(s.offer(lab("q11/3/fi")), "unsaved")
    s = q.session("b", "a")
    expect(s.offer(lab("q11/3/fi")), "unsaved")
    s = q.session("b", "a")
    expect(s.answer(lab("q11/3/fi"), lab("q11/3/fr"), lab("q11/3/x"), b""), "unsaved")
    q.save("a"), q.save("b")
    # a finishes alone; b then moves and gives the attempt up without saving
    s = q.session("a", "b")
    expect(s.offer(lab("q11/4/fi")), "ok")
    pr = s.answer(lab("q11/4/fi"), lab("q11/4/fr"), lab("q11/4/x"), b"")
    s.open(lab("q11/4/fr"), lab("q11/4/x"), b"")
    expect(s.accept("initiator", pr), ("confirmed", None))
    s.finish("initiator")
    s.drop("responder")
    q.save("a")
    s = q.session("a", "b")
    expect(s.offer(lab("q11/5/fi")), "ok")
    s.answer(lab("q11/5/fi"), lab("q11/5/fr"), lab("q11/5/x"), b"")
    pi = s.open(lab("q11/5/fr"), lab("q11/5/x"), b"")
    outcome, _ = s.accept("responder", pi)
    assert outcome == "moved"
    s.drop("responder")
    s.drop("initiator")
    s = q.session("b", "a")
    expect(s.offer(lab("q11/6/fi")), "unsaved")
    s = q.session("a", "b")
    expect(s.offer(lab("q11/6/fi")), "ok")
    expect(s.answer(lab("q11/6/fi"), lab("q11/6/fr"), lab("q11/6/x"), b""), "unsaved")
    assert q.save("b") == q.save("a")  # b moved to the value a had stepped to, and did not finish
    whole_session(q, "b", "a", "q11/7")
    assert q.save("a") == q.save("b")

    # ---- short inputs --------------------------------------------------------------
    q = new("short_inputs_are_malformed", "Fresh bytes under 16 and an x under 32 are refused, and that refusal comes before unsaved.")
    expect(q.trade("a", lab("q12/mine"), lab("q12/theirs")), "ok")
    expect(q.trade("b", lab("q12/theirs"), lab("q12/mine")), "ok")
    ok_f, ok_x = lab("q12/f", 16), lab("q12/x", 32)
    short_f, short_x = lab("q12/f", 15), lab("q12/x", 31)
    # before any save: malformed comes first
    s = q.session("a", "b")
    expect(s.offer(short_f), "malformed")
    s = q.session("a", "b")
    expect(s.answer(ok_f, ok_f, short_x, b""), "malformed")
    s = q.session("a", "b")
    expect(s.offer(b""), "malformed")
    q.save("a"), q.save("b")
    s = q.session("a", "b")
    expect(s.offer(short_f), "malformed")
    s = q.session("a", "b")
    expect(s.answer(short_f, ok_f, ok_x, b""), "malformed")
    s = q.session("a", "b")
    expect(s.answer(ok_f, short_f, ok_x, b""), "malformed")
    s = q.session("a", "b")
    expect(s.answer(ok_f, ok_f, short_x, b""), "malformed")
    s = q.session("a", "b")
    expect(s.answer(b"", ok_f, ok_x, b""), "malformed")
    s = q.session("a", "b")
    expect(s.offer(ok_f), "ok")
    expect(s.open(short_f, ok_x, b""), "malformed")
    s = q.session("a", "b")
    expect(s.offer(ok_f), "ok")
    expect(s.open(ok_f, short_x, b""), "malformed")
    s = q.session("a", "b")
    expect(s.offer(ok_f), "ok")
    expect(s.open(ok_f, b"", b""), "malformed")
    # nothing changed: the two are still in step and still saved
    whole_session(q, "a", "b", "q12/after")
    assert q.save("a") == q.save("b")

    # ---- a confirmed attempt looks at nothing ----------------------------------------
    q = new("a_confirmed_attempt_looks_at_nothing", "Once a proof has matched, every later accept is confirmed, whatever it is given.")
    loaded(q, 1, 0, "q13")
    s = q.session("a", "b")
    expect(s.offer(lab("q13/fi")), "ok")
    pr = s.answer(lab("q13/fi"), lab("q13/fr"), lab("q13/x"), b"")
    pi = s.open(lab("q13/fr"), lab("q13/x"), b"")
    outcome, reply = s.accept("responder", pi)
    assert outcome == "moved"
    moved = s.save("responder")
    for p in (bad(1), pr, pi, reply, bytes(32)):
        expect(s.accept("responder", p), ("confirmed", None))
    assert s.save("responder") == moved
    expect(s.accept("initiator", reply), ("confirmed", None))
    for p in (bad(1), bad(2), bad(3), bad(4), bad(5), pr, pi):
        expect(s.accept("initiator", p), ("confirmed", None))
    assert s.finish("initiator") == s.finish("responder")
    assert q.save("a") == q.save("b")

    # ---- finish before a proof ---------------------------------------------------------
    q = new("finish_before_a_proof_is_unconfirmed", "An attempt that is not confirmed does not finish. Nothing changes, and the state is still the saved one.")
    loaded(q, 0, 0, "q14", a_proven=False, b_proven=False)
    st_a, st_b = q.save("a"), q.save("b")
    s = q.session("a", "b")
    expect(s.offer(lab("q14/fi")), "ok")
    s.answer(lab("q14/fi"), lab("q14/fr"), lab("q14/x"), b"")
    s.open(lab("q14/fr"), lab("q14/x"), b"")
    expect(s.finish("initiator"), "unconfirmed")
    expect(s.finish("responder"), "unconfirmed")
    # no save between: the state has not changed, so the next offer and answer stand
    whole_session(q, "b", "a", "q14/after")
    assert q.save("a") == q.save("b") and q.save("a") != st_a and st_a == st_b

    # ---- proofs of another attempt ---------------------------------------------------------
    q = new("proofs_of_another_attempt_do_not_confirm", "Proofs made for an attempt that was given up are refused in the next one, and counted.")
    loaded(q, 0, 0, "q15")
    s = q.session("a", "b")
    expect(s.offer(lab("q15/0/fi")), "ok")
    old_pr = s.answer(lab("q15/0/fi"), lab("q15/0/fr"), lab("q15/0/x"), b"")
    old_pi = s.open(lab("q15/0/fr"), lab("q15/0/x"), b"")
    s = q.session("a", "b")
    expect(s.offer(lab("q15/1/fi")), "ok")
    pr = s.answer(lab("q15/1/fi"), lab("q15/1/fr"), lab("q15/1/x"), b"")
    pi = s.open(lab("q15/1/fr"), lab("q15/1/x"), b"")
    for p in (old_pr, old_pi):
        expect(s.accept("initiator", p), ("unconfirmed", None))
        expect(s.accept("responder", p), ("unconfirmed", None))
    expect(s.accept("initiator", pr), ("confirmed", None))
    expect(s.accept("responder", pi), ("confirmed", None))
    assert s.finish("initiator") == s.finish("responder")
    assert q.save("a") == q.save("b")

    # ---- the two ends are given different inputs ------------------------------------------------
    q = new("different_inputs_do_not_confirm", "Two ends that were given a different x, a different caller's part, or different fresh bytes do not confirm.")
    loaded(q, 0, 0, "q16")
    st = q.save("a")
    f_i, f_r, x = lab("q16/fi"), lab("q16/fr"), lab("q16/x")
    for n, (ans, opn) in enumerate((
        ((f_i, f_r, x, b"part"), (f_r, lab("q16/x-other"), b"part")),
        ((f_i, f_r, x, b"part"), (f_r, x, b"part ")),
        ((f_i, f_r, x, b"part"), (lab("q16/fr-other"), x, b"part")),
        ((lab("q16/fi-other"), f_r, x, b"part"), (f_r, x, b"part")),
    )):
        s = q.session("a", "b")
        expect(s.offer(f_i), "ok")
        pr = s.answer(*ans)
        pi = s.open(*opn)
        expect(s.accept("initiator", pr), ("unconfirmed", None))
        expect(s.accept("responder", pi), ("unconfirmed", None))
    assert q.save("a") == st and q.save("b") == st

    # ---- moved and never finished ---------------------------------------------------------------
    q = new("moved_and_never_finished", "An end that moved and gave the attempt up holds the far end's value and is not marked proven by it. The next session is in step.")
    base = loaded(q, 2, 0, "q17", b_proven=False)
    s = q.session("a", "b")
    expect(s.offer(lab("q17/fi")), "ok")
    s.answer(lab("q17/fi"), lab("q17/fr"), lab("q17/x"), b"")
    pi = s.open(lab("q17/fr"), lab("q17/x"), b"")
    outcome, _ = s.accept("responder", pi)
    assert outcome == "moved"
    assert s.save("responder") == state_of(steps(base, 2), False)
    s.drop("responder")
    s.drop("initiator")
    assert q.save("b") == state_of(steps(base, 2), False)
    whole_session(q, "a", "b", "q17/after")
    assert q.save("a") == q.save("b") == state_of(steps(base, 3), True)

    # ---- a load between sessions ----------------------------------------------------------------
    q = new("in_step_each_end_first", "In step, with the responder looking first, then with a load between sessions.")
    loaded(q, 3, 3, "q18", a_proven=False)
    whole_session(q, "b", "a", "q18/0")
    st = q.save("a")
    assert st == q.save("b")
    expect(q.load("a", st), "ok")
    expect(q.load("b", st), "ok")
    whole_session(q, "a", "b", "q18/1")
    assert q.save("a") == q.save("b")

    return [s.json() for s in seqs]


def main():
    doc = {
        "description": (
            "Known answers for the session part of the hardened link, "
            "ciris_crypto::link (FSD-009 §3). Written by gen.py from the FSD "
            "with Python's hashlib and hmac alone, and reproduced by the "
            "reference through check_reference.py."
        ),
        "spec": "FSD/FSD-009_HARDENED_LINK.md §3",
        "reference": REFERENCE,
        "constants": {
            "SEARCH": SEARCH,
            "MAX_TRIES": MAX_TRIES,
            "MIN_X": MIN_X,
            "MIN_FRESH": MIN_FRESH,
            "STATE": STATE,
            "LAYOUT": LAYOUT,
        },
        "derivations": build_derivations(),
        "trade": build_trade(),
        "stored_states": build_stored_states(),
        "load_refusals": build_load_refusals(),
        "sequences": build_sequences(),
    }
    text = json.dumps(doc, indent=1, ensure_ascii=False) + "\n"
    # FSD-009 §10.1: the five values, unchanged.
    for value in (FIRST_STATE0, FIRST_PROOF_R, FIRST_PROOF_I, FIRST_K_L, FIRST_STATE1):
        assert value in text, value
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(text)
    print(
        f"wrote {OUT}: {len(text)} bytes, "
        f"{len(doc['derivations'])} derivations, {len(doc['trade'])} trades, "
        f"{len(doc['stored_states'])} stored states, {len(doc['load_refusals'])} load refusals, "
        f"{len(doc['sequences'])} sequences"
    )


if __name__ == "__main__":
    main()
