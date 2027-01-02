#!/usr/bin/env python3
"""Independent known-answer generator for the CC 5.3.3.10 E1 link-stream seal.

Written from the layout in docs/TRANSIT_HANDSHAKE_V2.md ("The link-stream
seal"), not from the Rust in src/ciris-crypto/src/transit/link_stream.rs:

    k_s    = HKDF-SHA256(ikm = k_dir(phase), salt = link_id,
                         info = "CIRIS-E1-LINK-STREAM-V1" || number u64_be)
    meta   = 0x01 || phase u8 || number u64_be || AES-256-GCM(k_s, nonce(0, 0), aad, m) || tag[16]
    record = head u32_be || AES-256-GCM(k_s, nonce(last, n), aad, unit) || tag[16]     n = 1, 2, ...
    head   = last << 31 | len              len = the unit's length + 16
    nonce  = 0x06 || 0x0000 || last u8 || n u64_be
    aad    = 0x01 || 0x06 || phase u8 || link_id || number u64_be

    k_carrier = HKDF-SHA256(ikm = k_i2r(phase) || k_r2i(phase), salt = link_id,
                            info = "CIRIS-E1-LINK-CARRIER-V1")

`number` is the carrier's number for the stream. HKDF-SHA256 (RFC 5869) is
written out over the standard library's `hmac` and checked against RFC 5869
A.1 before anything is generated. AES-256-GCM is pyca/cryptography. The
sender here is this script's own model: it keeps every number it has sealed
under in a plain set, where the Rust keeps a ring of bits. The receiver keeps
no numbers: it is given the carrier's number with each sealed meta.

The keys are those of transit_seal_frame_v2_v1.json (the first-contact
handshake's k_i2r / k_r2i at phase 0 and the promotion's at phase 1), so the
three transit files chain.

Run (from the repository root, with `cryptography` installed):

    python3 -I src/ciris-crypto/tests/vectors/transit/gen_link_stream.py

It writes transit_link_stream_v2.json beside itself. (v1 was a draft's, in
which the seal counted streams itself and the receiver kept a window of
numbers. It was never released.)
"""

import hashlib
import hmac as std_hmac
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HERE = os.path.dirname(os.path.abspath(__file__))
SEAL_FRAME = os.path.join(HERE, "transit_seal_frame_v2_v1.json")
OUT = os.path.join(HERE, "transit_link_stream_v2.json")

LABEL = b"CIRIS-E1-LINK-STREAM-V1"
LABEL_CARRIER = b"CIRIS-E1-LINK-CARRIER-V1"
VERSION = 0x01
LANE = 0x06
TAG = 16
HEADER = 10
UNIT_MAX = 16384
SEALED_META_MAX = 65535
META_MAX = SEALED_META_MAX - HEADER - TAG
WINDOW = 16384
LAST = 1 << 31
RECORDS_MAX = 1 << 32

# --------------------------------------------------------------------------
# HKDF-SHA256, RFC 5869
# --------------------------------------------------------------------------


def hmac256(k: bytes, m: bytes) -> bytes:
    return std_hmac.new(k, m, hashlib.sha256).digest()


def hkdf(salt: bytes, ikm: bytes, info: bytes, n: int) -> bytes:
    prk = hmac256(salt, ikm)
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac256(prk, t + info + bytes([i]))
        out += t
        i += 1
    return out[:n]


def self_check_hkdf():
    ikm = bytes.fromhex("0b" * 22)
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    okm = hkdf(salt, ikm, info, 42)
    assert okm.hex() == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865"
    ), "RFC 5869 A.1"


# --------------------------------------------------------------------------
# The seal
# --------------------------------------------------------------------------


def stream_key(k_dir: bytes, link_id: bytes, number: int) -> bytes:
    return hkdf(link_id, k_dir, LABEL + number.to_bytes(8, "big"), 32)


def carrier_key(k_i2r: bytes, k_r2i: bytes, link_id: bytes) -> bytes:
    """The key a host gives the carrier for its stream packets, for one key
    phase: one for both directions."""
    assert len(k_i2r) == 32 and len(k_r2i) == 32
    return hkdf(link_id, k_i2r + k_r2i, LABEL_CARRIER, 32)


def nonce(last: bool, n: int) -> bytes:
    return bytes([LANE, 0, 0, 1 if last else 0]) + n.to_bytes(8, "big")


def aad(phase: int, link_id: bytes, number: int) -> bytes:
    return bytes([VERSION, LANE, phase]) + link_id + number.to_bytes(8, "big")


class Sealer:
    """The sending half of one stream."""

    def __init__(self, k_dir, link_id, phase, number, meta):
        assert len(meta) <= META_MAX
        self.key = stream_key(k_dir, link_id, number)
        self.aad = aad(phase, link_id, number)
        self.next = 1
        self.finished = False
        ct = AESGCM(self.key).encrypt(nonce(False, 0), meta, self.aad)
        self.sealed_meta = bytes([VERSION, phase]) + number.to_bytes(8, "big") + ct

    def seal(self, unit: bytes, last: bool) -> bytes:
        assert not self.finished and len(unit) <= UNIT_MAX
        ct = AESGCM(self.key).encrypt(nonce(last, self.next), unit, self.aad)
        head = len(ct) | (LAST if last else 0)
        self.next += 1
        self.finished = last
        return head.to_bytes(4, "big") + ct


class Sender:
    """One link's sending half: this end's direction key of the newest phase,
    and every number it has sealed under."""

    def __init__(self, link_id, k_dir0):
        self.link_id = link_id
        self.k_dir = k_dir0
        self.phase = 0
        self.sealed = set()
        self.highest = None

    def promote(self, k_dir1):
        if self.phase != 0:
            raise Refusal("link_stream_already_promoted")
        self.k_dir = k_dir1
        self.phase = 1

    def open(self, number, meta):
        """Seal the meta of the stream the carrier numbered `number`."""
        if len(meta) > META_MAX:
            raise Refusal("link_stream_meta_too_long")
        fresh = (
            self.highest is None
            or number > self.highest
            or (self.highest - number < WINDOW and number not in self.sealed)
        )
        if not fresh:
            raise Refusal("link_stream_number_reused")
        self.sealed.add(number)
        if self.highest is None or number > self.highest:
            self.highest = number
        return Sealer(self.k_dir, self.link_id, self.phase, number, meta)


class Refusal(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class Opener:
    """The receiving half of one stream."""

    def __init__(self, key, aad_bytes):
        self.key = key
        self.aad = aad_bytes
        self.next = 1
        self.finished = False

    def open(self, head: bytes, sealed: bytes):
        if self.finished:
            raise Refusal("link_stream_after_last")
        h = int.from_bytes(head, "big")
        last = bool(h & LAST)
        length = h & ~LAST
        if length < TAG or length > UNIT_MAX + TAG:
            raise Refusal("link_stream_record_length")
        if len(sealed) != length:
            raise Refusal("link_stream_record_length")
        if self.next > RECORDS_MAX:
            raise Refusal("link_stream_records_exhausted")
        try:
            unit = AESGCM(self.key).decrypt(nonce(last, self.next), sealed, self.aad)
        except InvalidTag:
            raise Refusal("link_stream_open_failed")
        self.next += 1
        self.finished = last
        return unit, last

    def end(self, trailing=0):
        """The carrier says the stream ended, `trailing` bytes after the last
        whole record."""
        if not self.finished:
            raise Refusal("link_stream_cut_short")
        if trailing:
            raise Refusal("link_stream_after_last")


class Receiver:
    """One link's receiving half: the peer's direction key of each phase held.
    It keeps no numbers: that each comes once is the carrier's to keep."""

    def __init__(self, link_id, k_dir0):
        self.link_id = link_id
        self.k = {0: k_dir0, 1: None}
        self.stale = 0

    def promote(self, k_dir1):
        if self.k[1] is not None:
            raise Refusal("link_stream_already_promoted")
        self.k[1] = k_dir1

    def retire_phase0(self):
        if self.k[1] is not None:
            self.k[0] = None

    def accept(self, carrier_number: int, sealed_meta: bytes):
        """`carrier_number` is the carrier's number of the stream the sealed
        meta came as."""
        if len(sealed_meta) == 0:
            raise Refusal("link_stream_meta_truncated")
        if sealed_meta[0] != VERSION:
            raise Refusal("link_stream_version_unsupported")
        if len(sealed_meta) < HEADER + TAG:
            raise Refusal("link_stream_meta_truncated")
        if len(sealed_meta) > SEALED_META_MAX:
            raise Refusal("link_stream_meta_too_long")
        phase = sealed_meta[1]
        number = int.from_bytes(sealed_meta[2:HEADER], "big")
        if number != carrier_number:
            raise Refusal("link_stream_number_mismatch")
        if phase == 0:
            if self.k[0] is None:
                self.stale += 1
                return ("dropped_stale",)
        elif phase == 1:
            if self.k[1] is None:
                raise Refusal("link_stream_phase_before_promotion")
        else:
            raise Refusal("link_stream_unknown_phase")
        key = stream_key(self.k[phase], self.link_id, number)
        a = aad(phase, self.link_id, number)
        try:
            meta = AESGCM(key).decrypt(nonce(False, 0), sealed_meta[HEADER:], a)
        except InvalidTag:
            raise Refusal("link_stream_open_failed")
        return ("stream", number, phase, meta, Opener(key, a))


# --------------------------------------------------------------------------
# Building the file
# --------------------------------------------------------------------------


def hx(b: bytes) -> str:
    return b.hex()


def fill(label: str, n: int) -> bytes:
    return hashlib.shake_256(b"link-stream-kat/" + label.encode()).digest(n)


def flip(b: bytes, i: int, mask: int = 0x01) -> bytes:
    out = bytearray(b)
    out[i] ^= mask
    return bytes(out)


class Keys:
    def __init__(self, d):
        i = d["inputs"]
        self.link_id = bytes.fromhex(i["link_id"])
        self.k = {
            (0, "i2r"): bytes.fromhex(i["phase0"]["k_i2r"]),
            (0, "r2i"): bytes.fromhex(i["phase0"]["k_r2i"]),
            (1, "i2r"): bytes.fromhex(i["phase1"]["k_i2r"]),
            (1, "r2i"): bytes.fromhex(i["phase1"]["k_r2i"]),
        }


def reads(receiver: str) -> str:
    """The direction a receiver reads: the peer's."""
    return {"responder": "i2r", "initiator": "r2i"}[receiver]


class Seq:
    """One scripted receiver sequence, run through the model as it is built."""

    def __init__(self, keys, name, receiver, description):
        self.keys = keys
        self.name = name
        self.receiver = receiver
        self.direction = reads(receiver)
        self.description = description
        self.rx = Receiver(keys.link_id, keys.k[(0, self.direction)])
        self.steps = []
        self.openers = {}

    def sealer(self, phase, number, meta=b"", direction=None, key_phase=None):
        """A stream as the peer would seal it. `key_phase` and `direction`
        build what a receiver refuses."""
        d = self.direction if direction is None else direction
        kp = phase if key_phase is None else key_phase
        return Sealer(self.keys.k[(kp, d)], self.keys.link_id, phase, number, meta)

    def promote(self):
        step = {"op": "promote"}
        try:
            self.rx.promote(self.keys.k[(1, self.direction)])
        except Refusal as r:
            step["expect"] = "error"
            step["code"] = r.code
        self.steps.append(step)

    def retire(self):
        self.rx.retire_phase0()
        self.steps.append({"op": "retire_phase0"})

    def accept(self, sealed_meta, sid=None, note=None, then_zeros=0, carrier=None):
        """`carrier` is the carrier's number of the stream; left out, it is
        the number the header names (0 where there is no whole header).
        `then_zeros` zero bytes follow `sealed_meta`: written as a count, to
        keep a long run of them out of the file."""
        if carrier is None:
            carrier = int.from_bytes(sealed_meta[2:HEADER], "big") if len(sealed_meta) >= HEADER else 0
        step = {"op": "accept", "carrier_number": carrier, "sealed_meta": hx(sealed_meta)}
        if then_zeros:
            step["then_zeros"] = then_zeros
            sealed_meta = sealed_meta + bytes(then_zeros)
        if note:
            step["note"] = note
        try:
            got = self.rx.accept(carrier, sealed_meta)
        except Refusal as r:
            step["expect"] = "error"
            step["code"] = r.code
            self.steps.append(step)
            return None
        step["expect"] = got[0]
        if got[0] == "stream":
            assert sid is not None, "an accepted stream needs an id"
            _, number, phase, meta, opener = got
            step.update({"id": sid, "number": number, "phase": phase, "meta": hx(meta)})
            self.openers[sid] = opener
        self.steps.append(step)
        return got[0]

    def record(self, sid, record=None, head=None, sealed=None, note=None):
        if record is not None:
            head, sealed = record[:4], record[4:]
        step = {"op": "record", "id": sid, "head": hx(head), "sealed": hx(sealed)}
        if note:
            step["note"] = note
        try:
            unit, last = self.openers[sid].open(head, sealed)
        except Refusal as r:
            step["expect"] = "error"
            step["code"] = r.code
            self.steps.append(step)
            return None
        step.update({"expect": "unit", "unit": hx(unit), "last": last})
        self.steps.append(step)
        return unit

    def end(self, sid, trailing=0):
        step = {"op": "end", "id": sid, "trailing": trailing}
        try:
            self.openers[sid].end(trailing)
            step["expect"] = "whole"
        except Refusal as r:
            step["expect"] = "error"
            step["code"] = r.code
        self.steps.append(step)

    def out(self):
        return {
            "name": self.name,
            "description": self.description,
            "receiver": self.receiver,
            "steps": self.steps,
            "stream_stale_phase": self.rx.stale,
        }


def whole_streams(keys):
    """Streams sealed end to end, for a byte-for-byte check of the sender."""
    out = []
    shapes = [
        ("i2r", 0, 0, b"", [(b"", True)]),
        ("i2r", 0, 1, fill("meta/1", 40), [(fill("u/1/1", 1), False), (fill("u/1/2", 1200), True)]),
        (
            "r2i",
            0,
            0,
            fill("meta/2", 5),
            [(fill("u/2/1", UNIT_MAX), False), (b"", False), (fill("u/2/3", 77), False), (b"", True)],
        ),
        ("i2r", 1, 2, fill("meta/3", 300), [(fill("u/3/%d" % i, 500), i == 4) for i in range(5)]),
        ("r2i", 1, 0xFFFFFFFFFFFFFFFF, fill("meta/4", 1), [(fill("u/4/1", 100), True)]),
        ("i2r", 1, 1 << 40, fill("meta/5", 4096), [(b"\x00", True)]),
    ]
    for direction, phase, number, meta, units in shapes:
        s = Sealer(keys.k[(phase, direction)], keys.link_id, phase, number, meta)
        records = []
        for unit, last in units:
            records.append({"unit": hx(unit), "last": last, "record": hx(s.seal(unit, last))})
        out.append(
            {
                "direction": direction,
                "phase": phase,
                "number": number,
                "meta": hx(meta),
                "sealed_meta": hx(s.sealed_meta),
                "records": records,
            }
        )
    return out


class SenderSeq:
    """One scripted sender sequence, run through the model as it is built."""

    def __init__(self, keys, name, role, description):
        self.keys = keys
        self.name = name
        self.role = role
        self.direction = {"initiator": "i2r", "responder": "r2i"}[role]
        self.description = description
        self.tx = Sender(keys.link_id, keys.k[(0, self.direction)])
        self.steps = []

    def open(self, number, meta=b"", note=None, meta_len=None):
        """`meta_len` zero bytes as the meta, written as a count."""
        step = {"op": "open", "number": number}
        if meta_len is not None:
            meta = bytes(meta_len)
            step["meta_len"] = meta_len
        else:
            step["meta"] = hx(meta)
        if note:
            step["note"] = note
        try:
            st = self.tx.open(number, meta)
        except Refusal as r:
            step["expect"] = "error"
            step["code"] = r.code
            self.steps.append(step)
            return None
        unit = fill("%s/unit/%d/%d" % (self.name, self.tx.phase, number), 12)
        step.update(
            {
                "expect": "sealed",
                "phase": self.tx.phase,
                "sealed_meta": hx(st.sealed_meta),
                "unit": hx(unit),
                "record": hx(st.seal(unit, True)),
            }
        )
        self.steps.append(step)
        return st

    def promote(self):
        step = {"op": "promote"}
        try:
            self.tx.promote(self.keys.k[(1, self.direction)])
        except Refusal as r:
            step["expect"] = "error"
            step["code"] = r.code
        self.steps.append(step)

    def out(self):
        return {
            "name": self.name,
            "description": self.description,
            "role": self.role,
            "steps": self.steps,
        }


def senders(keys):
    """Each end's sending half: the direction and phase it seals in, and the
    numbers it refuses."""
    out = []

    def seq(name, role, description):
        s = SenderSeq(keys, name, role, description)
        out.append(s)
        return s

    # Numbers as a carrier gives them to one end: rising, and not every one.
    for role, base in (("initiator", 0), ("responder", 1)):
        s = seq(
            "sender_" + role,
            role,
            "The %s seals in its own direction and newest phase, under the "
            "numbers the carrier gives it. Two opens reach the seal out of "
            "order. An over-long meta spends no number. After the promotion "
            "the numbers go on, a number sealed under in phase 0 stays "
            "refused, and a second promotion is refused." % role,
        )
        s.open(base)
        s.open(base + 2, fill(role + "/m1", 20))
        s.open(base + 4, meta_len=META_MAX + 1)
        s.open(base + 4, fill(role + "/m2", 3), note="the refused open spent no number")
        s.open(base + 8, fill(role + "/m3", 5))
        s.open(base + 6, note="opened before 8, sealed after it")
        s.open(base + 2, note="sealed under before")
        s.promote()
        s.promote()
        s.open(base + 10, fill(role + "/m4", 7))
        s.open(base + 12)
        s.open(base + 6, note="sealed under in phase 0")
        s.open(base + 10, fill(role + "/m5", 7), note="sealed under in phase 1, another meta")

    s = seq(
        "sender_window_edge",
        "initiator",
        "A number is sealed under once, and while it is less than 16,384 "
        "behind the highest sealed under. Exactly 16,384 behind is refused, "
        "sealed under before or not.",
    )
    top = 5 + WINDOW - 1
    s.open(5)
    s.open(top)
    s.open(6, note="16,382 behind: sealed")
    s.open(5, note="16,383 behind, but sealed under before")
    s.open(4, note="16,384 behind")
    s.open(top + 1)
    s.open(7, note="16,383 behind: sealed")
    s.open(6, note="16,384 behind now, and sealed under before")
    s.open(top, note="sealed under before")
    far = top + 3 * WINDOW + 11
    s.open(far)
    s.open(top + 1, note="far behind")
    s.open(far - WINDOW + 1, note="16,383 behind: sealed")
    s.open(far - WINDOW, note="16,384 behind")
    s.open(0xFFFFFFFFFFFFFFFF)
    s.open(0xFFFFFFFFFFFFFFFF, note="sealed under before")
    s.open(far, note="far behind")

    s = seq(
        "sender_window_small_advance",
        "initiator",
        "The highest moves on by less than the window: the numbers that left "
        "it are refused from then on, and the numbers that took their place "
        "were never sealed under. 10 + 16,384 is sealed after 10 left the window.",
    )
    for n in (10, 10 + WINDOW + 5):
        s.open(n)
    s.open(10 + WINDOW, note="never sealed under")
    s.open(10 + WINDOW, note="sealed under now")
    s.open(10, note="left the window")

    s = seq(
        "sender_window_advance_by_one_past_the_edge",
        "responder",
        "The first number past the old highest was never sealed under either.",
    )
    for n in (10, 10 + WINDOW - 1, 10 + WINDOW + 1):
        s.open(n)
    s.open(10 + WINDOW, note="never sealed under")
    s.open(10 + WINDOW - 1, note="sealed under before, still in the window")

    s = seq(
        "sender_window_advance_by_the_whole_window",
        "initiator",
        "The highest moves on by exactly 16,384: of the numbers still in the "
        "window only the new highest was sealed under.",
    )
    for n in (10, 11, 11 + WINDOW):
        s.open(n)
    s.open(12, note="16,383 behind, never sealed under")
    s.open(11, note="16,384 behind")

    s = seq(
        "sender_window_at_the_last_number",
        "responder",
        "The numbers end at 2^64 - 1. It is reached from just below.",
    )
    top = 0xFFFFFFFFFFFFFFFF
    for n in (top - 2, top, top - 1):
        s.open(n)
    s.open(top, note="sealed under before")
    s.open(top - WINDOW + 1, note="16,383 behind")
    s.open(top - WINDOW, note="16,384 behind")

    s = seq(
        "sender_window_across_the_promotion",
        "initiator",
        "The numbers sealed under are kept across the promotion, where the "
        "key is another: the carrier's numbers go on, and one of phase 0 is "
        "refused in phase 1, as is one the window left behind.",
    )
    s.open(3)
    s.open(4)
    s.promote()
    s.open(3, note="sealed under in phase 0")
    s.open(5)
    s.open(5 + WINDOW)
    s.open(4, note="left the window in phase 1")
    s.open(6, note="16,383 behind, never sealed under")

    return [s.out() for s in out]


def sequences(keys):
    out = []

    def seq(name, receiver, description):
        s = Seq(keys, name, receiver, description)
        out.append(s)
        return s

    # --- whole streams, each direction -------------------------------------
    for receiver in ("responder", "initiator"):
        s = seq(
            "phase0_to_" + receiver,
            receiver,
            "Three phase-0 streams read whole: an empty one, one of two records, "
            "and one with a long unit (a full one to the responder) and an empty last record.",
        )
        a = s.sealer(0, 0)
        s.accept(a.sealed_meta, "a")
        s.record("a", a.seal(b"", True))
        s.end("a")
        b = s.sealer(0, 1, fill(receiver + "/b/meta", 33))
        s.accept(b.sealed_meta, "b")
        s.record("b", b.seal(fill(receiver + "/b/1", 9), False))
        s.record("b", b.seal(fill(receiver + "/b/2", 700), True))
        s.end("b")
        c = s.sealer(0, 2, fill(receiver + "/c/meta", 2))
        s.accept(c.sealed_meta, "c")
        s.record("c", c.seal(fill(receiver + "/c/1", UNIT_MAX if receiver == "responder" else 4000), False))
        s.record("c", c.seal(fill(receiver + "/c/2", 1), False))
        s.record("c", c.seal(b"", True))
        s.end("c")

    # --- streams overtake one another ---------------------------------------
    s = seq(
        "streams_overtake",
        "responder",
        "Streams arrive out of the order they were opened and their records are "
        "interleaved; each reads under its own key.",
    )
    st = {n: s.sealer(0, n, fill("ot/meta/%d" % n, 4)) for n in (0, 3, 4, 5)}
    for n in (5, 3):
        s.accept(st[n].sealed_meta, "s%d" % n)
    s.record("s5", st[5].seal(fill("ot/5/1", 20), False))
    s.accept(st[4].sealed_meta, "s4")
    s.record("s3", st[3].seal(fill("ot/3/1", 20), False))
    s.record("s4", st[4].seal(fill("ot/4/1", 20), True))
    s.accept(st[0].sealed_meta, "s0")
    s.record("s5", st[5].seal(fill("ot/5/2", 20), True))
    s.record("s0", st[0].seal(b"", True))
    s.record("s3", st[3].seal(fill("ot/3/2", 20), True))
    for n in (0, 3, 4, 5):
        s.end("s%d" % n)

    # --- the receiver keeps no numbers ----------------------------------------
    s = seq(
        "no_window_at_the_receiver",
        "responder",
        "The receiver keeps no numbers. A stream that any count of others has "
        "passed is read: 16,384 behind the highest, several windows behind, "
        "and number 0 after 2^64 - 1.",
    )
    top = 5 + WINDOW - 1
    s.accept(s.sealer(0, 5).sealed_meta, "n5")
    s.accept(s.sealer(0, top).sealed_meta, "top")
    s.accept(s.sealer(0, 4).sealed_meta, "n4", note="16,384 behind the highest")
    far = top + 3 * WINDOW + 11
    s.accept(s.sealer(0, far).sealed_meta, "far")
    s.accept(s.sealer(0, top + 1).sealed_meta, "top1", note="three windows behind")
    s.accept(s.sealer(0, 0xFFFFFFFFFFFFFFFF).sealed_meta, "max")
    late = s.sealer(0, 0, fill("nw/late", 8))
    s.accept(late.sealed_meta, "late", note="number 0, after every other")
    s.record("late", late.seal(fill("nw/late/1", 40), True))
    s.end("late")

    s = seq(
        "the_same_number_twice",
        "responder",
        "Given the same number and the same sealed meta twice, the receiver "
        "opens both, each from its first record. That a number comes once on "
        "a link is the carrier's to keep, under its own packet seal.",
    )
    tw = s.sealer(0, 3, fill("tw/meta", 12))
    r1 = tw.seal(fill("tw/1", 30), False)
    r2 = tw.seal(fill("tw/2", 30), True)
    s.accept(tw.sealed_meta, "first")
    s.record("first", r1)
    s.accept(tw.sealed_meta, "second", note="number 3 again")
    s.record("second", r1)
    s.record("first", r2)
    s.record("second", r2)
    s.end("first")
    s.end("second")

    # --- the header's number and the carrier's ----------------------------------
    for name, carrier, what in (
        ("number_mismatch_one_more", 8, "one more"),
        ("number_mismatch_one_less", 6, "one less"),
        ("number_mismatch_zero", 0, "0"),
        ("number_mismatch_top_bit", 7 | 1 << 63, "the same with the top bit set"),
    ):
        s = seq(
            name,
            "responder",
            "A sealed meta whose header names 7, come as the carrier's stream "
            "%s, closes the link: a sealed stream opens only as the carrier's "
            "stream it was sealed for." % what,
        )
        s.accept(s.sealer(0, 7, fill("mm/meta", 9)).sealed_meta, carrier=carrier)

    s = seq(
        "number_mismatch_then_the_right_number",
        "responder",
        "The refusal changed nothing: the same sealed meta as the carrier's "
        "stream 7 is read.",
    )
    mm = s.sealer(0, 7, fill("mm/meta", 9))
    s.accept(mm.sealed_meta, carrier=8)
    s.accept(mm.sealed_meta, "n7")

    s = seq(
        "number_rewritten_to_the_carriers",
        "responder",
        "A header rewritten to name the carrier's number is the right number "
        "under the wrong key: the meta does not open.",
    )
    m = bytearray(s.sealer(0, 7, fill("mm/meta", 9)).sealed_meta)
    m[2:HEADER] = (8).to_bytes(8, "big")
    s.accept(bytes(m), carrier=8)

    s = seq(
        "number_mismatch_is_read_before_any_key",
        "responder",
        "The number is read from the clear header before the meta is opened: "
        "bytes that would not open are refused by their number.",
    )
    s.accept(flip(s.sealer(0, 7, fill("mm/junk", 9)).sealed_meta, HEADER + 4), carrier=6)

    s = seq(
        "number_mismatch_is_read_before_the_phase",
        "responder",
        "The number is read before the phase: an unknown phase, and a phase-1 "
        "stream on a link not promoted, are refused by their number where it "
        "is not the carrier's.",
    )
    m = bytearray(s.sealer(0, 7).sealed_meta)
    m[1] = 2
    s.accept(bytes(m), carrier=6)
    s.accept(bytes(m), note="the carrier's number: refused by its phase")
    s.accept(s.sealer(1, 7).sealed_meta, carrier=6)
    s.accept(s.sealer(1, 7).sealed_meta, note="the carrier's number: refused by its phase")

    s = seq(
        "number_mismatch_on_a_retired_phase",
        "responder",
        "After phase 0 is retired, a phase-0 stream whose header names "
        "another number than the carrier's still closes the link. Under the "
        "carrier's number it is dropped as stale.",
    )
    s.promote()
    s.retire()
    old = s.sealer(0, 7).sealed_meta
    s.accept(old, carrier=6)
    s.accept(old, note="stale")

    s = seq(
        "header_refusals_come_before_the_number",
        "responder",
        "Another version, a meta shorter than its overhead and one over the "
        "bound are named as such, whatever number the carrier gives.",
    )
    whole7 = s.sealer(0, 7).sealed_meta
    s.accept(bytes([2]) + whole7[1:], carrier=6)
    s.accept(whole7[: HEADER + TAG - 1], carrier=6)
    s.accept(bytes([VERSION, 0]) + (7).to_bytes(8, "big"), then_zeros=SEALED_META_MAX + 1 - HEADER, carrier=6)

    # --- phases ----------------------------------------------------------------
    s = seq(
        "promotion",
        "responder",
        "Phase 0 is read until the budget retires it, whatever phase-1 streams "
        "came first: link streams overtake one another. After that a phase-0 "
        "stream is dropped as stale, read or not, and the link stays open. A "
        "stream accepted in phase 0 reads on under its own key. The carrier's "
        "numbers go on across the change.",
    )
    early = s.sealer(0, 0, fill("pr/early", 10))
    s.accept(early.sealed_meta, "early")
    s.record("early", early.seal(fill("pr/early/1", 50), False))
    s.retire()
    s.accept(s.sealer(0, 1).sealed_meta, "p0_1", note="retiring before a promotion does nothing")
    s.promote()
    one = s.sealer(1, 3, fill("pr/one", 10))
    s.accept(one.sealed_meta, "one")
    s.accept(s.sealer(0, 2).sealed_meta, "p0_2", note="a phase-0 stream that a phase-1 stream passed")
    s.retire()
    s.accept(s.sealer(0, 4).sealed_meta, note="phase 0 is retired")
    s.accept(flip(s.sealer(0, 5, fill("pr/junk", 9)).sealed_meta, HEADER + 4), note="stale by its clear header; it is not opened")
    s.accept(s.sealer(1, 6).sealed_meta, "p1_6")
    s.record("early", early.seal(fill("pr/early/2", 50), True))
    s.end("early")
    s.record("one", one.seal(fill("pr/one/1", 50), True))
    s.end("one")

    s = seq(
        "promotion_initiator_retired_by_budget",
        "initiator",
        "The handshake budget retires phase 0 before any phase-1 stream came.",
    )
    s.accept(s.sealer(0, 0).sealed_meta, "p0")
    s.promote()
    s.retire()
    s.accept(s.sealer(0, 1).sealed_meta)
    s.accept(s.sealer(1, 1).sealed_meta, "p1")

    s = seq(
        "promoted_twice",
        "responder",
        "A link is promoted at most once. The second try changes nothing.",
    )
    s.promote()
    s.promote()
    s.accept(s.sealer(1, 0).sealed_meta, "p1")

    s = seq(
        "phase_one_before_promotion",
        "responder",
        "A phase-1 stream on a link not promoted closes the link.",
    )
    s.accept(s.sealer(1, 0).sealed_meta)

    for value in (2, 255):
        s = seq(
            "unknown_phase_%d" % value,
            "responder",
            "A phase byte of 2 or more closes the link.",
        )
        m = bytearray(s.sealer(0, 0).sealed_meta)
        m[1] = value
        s.accept(bytes(m))

    s = seq(
        "phase_byte_flipped_up",
        "responder",
        "After a promotion, a phase-0 meta with its phase byte set to 1 does not open.",
    )
    s.promote()
    s.accept(flip(s.sealer(0, 0).sealed_meta, 1))

    s = seq(
        "phase_byte_flipped_down",
        "responder",
        "After a promotion, a phase-1 meta with its phase byte set to 0 does not open.",
    )
    s.promote()
    s.accept(flip(s.sealer(1, 0).sealed_meta, 1))

    s = seq(
        "phase_named_is_not_the_key_used",
        "responder",
        "A meta that names phase 1 and was sealed under the phase-0 key does not open.",
    )
    s.promote()
    s.accept(s.sealer(1, 0, key_phase=0).sealed_meta)

    # --- a meta that is not one ------------------------------------------------
    for value in (0, 2):
        s = seq(
            "version_%d" % value,
            "responder",
            "A version byte other than 0x01 closes the link.",
        )
        m = bytearray(s.sealer(0, 0).sealed_meta)
        m[0] = value
        s.accept(bytes(m))

    for name, cut in (("meta_empty", 0), ("meta_header_only", HEADER), ("meta_one_short", HEADER + TAG - 1)):
        s = seq(name, "responder", "A sealed meta shorter than a header and a tag closes the link.")
        s.accept(s.sealer(0, 0).sealed_meta[:cut])

    s = seq(
        "version_read_before_length",
        "responder",
        "The version byte is read first: one byte of another version is refused by its version.",
    )
    s.accept(bytes([2]))

    s = seq(
        "meta_over_the_bound",
        "responder",
        "A sealed meta of 65,536 bytes closes the link, and nothing of it is opened: "
        "these bytes are zeros after the header.",
    )
    s.accept(bytes([VERSION, 0]) + (0).to_bytes(8, "big"), then_zeros=SEALED_META_MAX + 1 - HEADER)

    s = seq(
        "meta_at_the_bound_is_read",
        "responder",
        "At exactly 65,535 bytes the meta is read: these zeros do not open.",
    )
    s.accept(bytes([VERSION, 0]) + (0).to_bytes(8, "big"), then_zeros=SEALED_META_MAX - HEADER)

    s = seq(
        "meta_of_another_link",
        "responder",
        "A stream sealed under the same keys for another link id does not open.",
    )
    other_link = bytes(b ^ 0x01 for b in keys.link_id)
    s.accept(Sealer(keys.k[(0, "i2r")], other_link, 0, 0, b"").sealed_meta)

    whole = Seq(keys, "", "responder", "").sealer(0, 9, fill("tamper/meta", 24)).sealed_meta
    s = seq(
        "meta_number_changed",
        "responder",
        "A meta with a bit of its number changed on the way no longer names "
        "the carrier's number: the link is closed.",
    )
    s.accept(flip(whole, HEADER - 1), carrier=9)
    for name, i, what in (
        ("meta_ciphertext_changed", HEADER, "its ciphertext"),
        ("meta_tag_changed", len(whole) - 1, "its tag"),
    ):
        s = seq(name, "responder", "A meta with a bit of %s changed does not open." % what)
        s.accept(flip(whole, i))

    s = seq("meta_cut", "responder", "A meta with its last byte cut off does not open.")
    s.accept(whole[:-1])

    s = seq(
        "meta_of_the_other_direction",
        "responder",
        "A stream this end sealed, sent back to it, does not open: the responder reads k_i2r.",
    )
    s.accept(s.sealer(0, 0, direction="r2i").sealed_meta)

    # --- records -----------------------------------------------------------------
    def with_stream(name, description, number=0):
        s = seq(name, "responder", description)
        tx = s.sealer(0, number, fill(name + "/meta", 6))
        s.accept(tx.sealed_meta, "s")
        return s, tx

    s, tx = with_stream("record_ciphertext_changed", "A record with a bit of its ciphertext changed does not open.")
    s.record("s", tx.seal(fill("r/ok", 30), False))
    r = tx.seal(fill("r/bad", 30), False)
    s.record("s", head=r[:4], sealed=flip(r[4:], 0))

    s, tx = with_stream("record_tag_changed", "A record with a bit of its tag changed does not open.")
    r = tx.seal(fill("r/tag", 30), True)
    s.record("s", head=r[:4], sealed=flip(r[4:], len(r) - 5))

    s, tx = with_stream("record_marked_last_by_another", "A record whose last mark was set on the way does not open.")
    r = tx.seal(fill("r/mark", 30), False)
    s.record("s", head=flip(r[:4], 0, 0x80), sealed=r[4:])

    s, tx = with_stream("record_last_mark_removed", "A last record whose mark was removed on the way does not open.")
    r = tx.seal(fill("r/unmark", 30), True)
    s.record("s", head=flip(r[:4], 0, 0x80), sealed=r[4:])

    s, tx = with_stream("record_out_of_order", "The second record before the first does not open.")
    tx.seal(fill("r/first", 30), False)
    s.record("s", tx.seal(fill("r/second", 30), False))

    s, tx = with_stream("record_repeated", "A record given twice does not open the second time.")
    r = tx.seal(fill("r/twice", 30), False)
    s.record("s", r)
    s.record("s", r)

    s, tx = with_stream("record_of_another_stream", "A record of another stream of the same link does not open.", 1)
    other = s.sealer(0, 2, fill("r/other/meta", 6))
    s.accept(other.sealed_meta, "o")
    s.record("s", other.seal(fill("r/other", 30), False))

    s, tx = with_stream("record_after_the_last", "A record after the last one closes the link.")
    s.record("s", tx.seal(fill("r/last", 30), True))
    s.end("s")
    again = Sealer(keys.k[(0, "i2r")], keys.link_id, 0, 0, b"")
    again.next = 2
    s.record("s", again.seal(fill("r/more", 30), False))

    for name, length, what in (
        ("record_length_under_a_tag", TAG - 1, "under a tag"),
        ("record_length_zero", 0, "of zero"),
        ("record_length_over_a_unit", UNIT_MAX + TAG + 1, "over a full unit and a tag"),
        ("record_length_all_ones", LAST - 1, "of 2^31 - 1"),
    ):
        s, tx = with_stream(name, "A head that names a sealed length %s closes the link." % what)
        s.record("s", head=length.to_bytes(4, "big"), sealed=b"")

    s, tx = with_stream(
        "record_shorter_than_its_head",
        "Sealed bytes one short of what the head names are refused; the head is not rewritten to fit.",
    )
    r = tx.seal(fill("r/short", 30), False)
    s.record("s", head=r[:4], sealed=r[4:-1])

    # --- cut short -----------------------------------------------------------------
    s, tx = with_stream(
        "cut_short",
        "A stream that ends with no last record is cut short: drop it, the link stays open.",
    )
    s.record("s", tx.seal(fill("cs/1", 30), False))
    s.record("s", tx.seal(fill("cs/2", 30), False))
    s.end("s")

    s, tx = with_stream("cut_short_before_any_record", "A stream that ends after its meta is cut short.")
    s.end("s")

    s, tx = with_stream(
        "cut_short_inside_a_record",
        "A stream that ends inside a record is cut short: the part of the record is "
        "counted as trailing bytes and is never opened. The link stays open.",
    )
    s.record("s", tx.seal(fill("ci/1", 30), False))
    s.end("s", trailing=17)

    s, tx = with_stream(
        "bytes_after_the_last_record",
        "Bytes after the last record, too few to be a record's head, close the link.",
    )
    s.record("s", tx.seal(fill("al/1", 30), True))
    s.end("s", trailing=3)

    return [s.out() for s in out]


def main():
    self_check_hkdf()
    with open(SEAL_FRAME) as f:
        seal_frame = json.load(f)
    keys = Keys(seal_frame)
    carrier_keys = []
    for phase in (0, 1):
        k_i2r, k_r2i = keys.k[(phase, "i2r")], keys.k[(phase, "r2i")]
        carrier_keys.append(
            {
                "phase": phase,
                "k_i2r": hx(k_i2r),
                "k_r2i": hx(k_r2i),
                "link_id": hx(keys.link_id),
                "key": hx(carrier_key(k_i2r, k_r2i, keys.link_id)),
            }
        )
    # What the carrier key must not be: the same keys in the other order, and
    # the same keys on another link.
    k_i2r, k_r2i = keys.k[(0, "i2r")], keys.k[(0, "r2i")]
    other_link = bytes(b ^ 0x01 for b in keys.link_id)
    carrier_keys_other = [
        {
            "what": "phase 0 with the direction keys in the other order",
            "k_i2r": hx(k_r2i),
            "k_r2i": hx(k_i2r),
            "link_id": hx(keys.link_id),
            "key": hx(carrier_key(k_r2i, k_i2r, keys.link_id)),
        },
        {
            "what": "phase 0 on another link id",
            "k_i2r": hx(k_i2r),
            "k_r2i": hx(k_r2i),
            "link_id": hx(other_link),
            "key": hx(carrier_key(k_i2r, k_r2i, other_link)),
        },
    ]
    assert len({b["key"] for b in carrier_keys + carrier_keys_other}) == 4
    stream_keys = []
    for phase in (0, 1):
        for direction in ("i2r", "r2i"):
            for number in (0, 1, 1 << 32, 0xFFFFFFFFFFFFFFFF):
                stream_keys.append(
                    {
                        "phase": phase,
                        "direction": direction,
                        "number": number,
                        "key": hx(stream_key(keys.k[(phase, direction)], keys.link_id, number)),
                    }
                )
    doc = {
        "description": (
            "CC 5.3.3.10 E1 link-stream seal, version 0x01, with the carrier's "
            "stream number and the carrier key: known answers from "
            "gen_link_stream.py, written from docs/TRANSIT_HANDSHAKE_V2.md."
        ),
        "layout": {
            "k_s": 'HKDF-SHA256(ikm = k_dir(phase), salt = link_id, info = "CIRIS-E1-LINK-STREAM-V1" || number u64_be)',
            "meta": "0x01 || phase u8 || number u64_be || AES-256-GCM(k_s, nonce(0, 0), aad, m) || tag[16]",
            "record": "head u32_be || AES-256-GCM(k_s, nonce(last, n), aad, unit) || tag[16], n = 1, 2, ...",
            "head": "last << 31 | len, len = the unit's length + 16",
            "nonce": "0x06 || 0x0000 || last u8 || n u64_be",
            "aad": "0x01 || 0x06 || phase u8 || link_id || number u64_be",
            "k_carrier": 'HKDF-SHA256(ikm = k_i2r(phase) || k_r2i(phase), salt = link_id, info = "CIRIS-E1-LINK-CARRIER-V1")',
        },
        "limits": {
            "unit_max": UNIT_MAX,
            "meta_max": META_MAX,
            "sealed_meta_max": SEALED_META_MAX,
            "window": WINDOW,
            "records_max": RECORDS_MAX,
        },
        "inputs": dict(seal_frame["inputs"], source="transit_seal_frame_v2_v1.json"),
        "replay_rule": (
            "Each sequence is one receiver, starting with the phase-0 key of the "
            "direction it reads. Run the steps in order. An accept gives the "
            "receiver carrier_number, the carrier's number of the stream, and "
            "the sealed meta. One that expects 'stream' gives the stream its "
            "id; record and end steps name it. An end step gives the bytes "
            "that came after the last whole record. A node closes the link at "
            "a refusal that closes it; where a sequence goes on after one, it "
            "shows that the refusal changed nothing. The counter is the "
            "receiver's at the end."
        ),
        "sender_rule": (
            "Each entry of senders is one sender, starting in phase 0 with the "
            "key of its own direction. An open gives it the carrier's number "
            "and the stream's meta (meta_len zero bytes where the meta is "
            "written as a count). One that expects 'sealed' gives the sealed "
            "meta, and the record of the unit sealed as the stream's one and "
            "last. A refused open seals nothing and spends no number."
        ),
        "carrier_keys": carrier_keys,
        "carrier_keys_other": carrier_keys_other,
        "stream_keys": stream_keys,
        "streams": whole_streams(keys),
        "senders": senders(keys),
        "sequences": sequences(keys),
    }
    with open(OUT, "w") as f:
        json.dump(doc, f, indent=1, sort_keys=True)
        f.write("\n")
    steps = sum(len(s["steps"]) for s in doc["sequences"])
    sender_steps = sum(len(s["steps"]) for s in doc["senders"])
    print(
        "wrote %s: %d streams, %d senders (%d steps), %d sequences (%d steps), %d carrier keys"
        % (
            os.path.basename(OUT),
            len(doc["streams"]),
            len(doc["senders"]),
            sender_steps,
            len(doc["sequences"]),
            steps,
            len(doc["carrier_keys"]),
        )
    )


if __name__ == "__main__":
    main()
