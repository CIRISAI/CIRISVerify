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

HKDF-SHA256 (RFC 5869) is written out over the standard library's `hmac` and
checked against RFC 5869 A.1 before anything is generated. AES-256-GCM is
pyca/cryptography. The receiver here is this script's own model: it keeps
every number it has had in a plain set, where the Rust keeps a ring of bits.

The keys are those of transit_seal_frame_v2_v1.json (the first-contact
handshake's k_i2r / k_r2i at phase 0 and the promotion's at phase 1), so the
three transit files chain.

Run (from the repository root, with `cryptography` installed):

    python3 -I src/ciris-crypto/tests/vectors/transit/gen_link_stream.py

It writes transit_link_stream_v1.json beside itself.
"""

import hashlib
import hmac as std_hmac
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HERE = os.path.dirname(os.path.abspath(__file__))
SEAL_FRAME = os.path.join(HERE, "transit_seal_frame_v2_v1.json")
OUT = os.path.join(HERE, "transit_link_stream_v1.json")

LABEL = b"CIRIS-E1-LINK-STREAM-V1"
VERSION = 0x01
LANE = 0x06
TAG = 16
HEADER = 10
UNIT_MAX = 16384
META_MAX = 65535 - HEADER - TAG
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

    def end(self):
        if not self.finished:
            raise Refusal("link_stream_cut_short")


class Receiver:
    """One link's receiving half: the peer's direction key of each phase held,
    and every number had."""

    def __init__(self, link_id, k_dir0):
        self.link_id = link_id
        self.k = {0: k_dir0, 1: None}
        self.had = set()
        self.highest = None
        self.stale = 0
        self.replays = 0

    def promote(self, k_dir1):
        if self.k[1] is not None:
            raise Refusal("link_stream_already_promoted")
        self.k[1] = k_dir1

    def retire_phase0(self):
        if self.k[1] is not None:
            self.k[0] = None

    def accept(self, sealed_meta: bytes):
        if len(sealed_meta) < HEADER + TAG:
            raise Refusal("link_stream_meta_truncated")
        if sealed_meta[0] != VERSION:
            raise Refusal("link_stream_version_unsupported")
        phase = sealed_meta[1]
        number = int.from_bytes(sealed_meta[2:HEADER], "big")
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
        if phase == 1:
            self.k[0] = None
        fresh = (
            self.highest is None
            or number > self.highest
            or (self.highest - number < WINDOW and number not in self.had)
        )
        if not fresh:
            self.replays += 1
            return ("dropped_replay",)
        self.had.add(number)
        if self.highest is None or number > self.highest:
            self.highest = number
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
        self.rx.promote(self.keys.k[(1, self.direction)])
        self.steps.append({"op": "promote"})

    def retire(self):
        self.rx.retire_phase0()
        self.steps.append({"op": "retire_phase0"})

    def accept(self, sealed_meta, sid=None, note=None):
        step = {"op": "accept", "sealed_meta": hx(sealed_meta)}
        if note:
            step["note"] = note
        try:
            got = self.rx.accept(sealed_meta)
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

    def end(self, sid):
        step = {"op": "end", "id": sid}
        try:
            self.openers[sid].end()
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
            "stream_dropped_replay": self.rx.replays,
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
        "interleaved; each reads under its own key. A number had is dropped.",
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
    s.accept(st[3].sealed_meta, note="number 3 was had")
    s.record("s0", st[0].seal(b"", True))
    s.record("s3", st[3].seal(fill("ot/3/2", 20), True))
    for n in (0, 3, 4, 5):
        s.end("s%d" % n)

    # --- the window ----------------------------------------------------------
    s = seq(
        "window_edge",
        "responder",
        "A number is accepted once, and while it is less than 16,384 behind the "
        "highest had. Exactly 16,384 behind is dropped.",
    )
    top = 5 + WINDOW - 1
    s.accept(s.sealer(0, 5).sealed_meta, "n5")
    s.accept(s.sealer(0, top).sealed_meta, "top")
    s.accept(s.sealer(0, 6).sealed_meta, "n6", note="16,382 behind: accepted")
    s.accept(s.sealer(0, 5).sealed_meta, note="16,383 behind, but had")
    s.accept(s.sealer(0, 4).sealed_meta, note="16,384 behind")
    s.accept(s.sealer(0, top + 1).sealed_meta, "top1")
    s.accept(s.sealer(0, 7).sealed_meta, "n7", note="16,383 behind: accepted")
    s.accept(s.sealer(0, 6).sealed_meta, note="16,384 behind now, and had")
    s.accept(s.sealer(0, top).sealed_meta, note="had")
    far = top + 3 * WINDOW + 11
    s.accept(s.sealer(0, far).sealed_meta, "far")
    s.accept(s.sealer(0, top + 1).sealed_meta, note="far behind")
    s.accept(s.sealer(0, far - WINDOW + 1).sealed_meta, "edge", note="16,383 behind: accepted")
    s.accept(s.sealer(0, far - WINDOW).sealed_meta, note="16,384 behind")
    s.accept(s.sealer(0, 0xFFFFFFFFFFFFFFFF).sealed_meta, "max")
    s.accept(s.sealer(0, 0xFFFFFFFFFFFFFFFF).sealed_meta, note="had")
    s.accept(s.sealer(0, far).sealed_meta, note="far behind")

    s = seq(
        "a_forged_number_moves_nothing",
        "responder",
        "A meta under a far higher number that does not open closes the link and "
        "has not moved the window. (The receiver is not used after it; the file "
        "ends the sequence there.)",
    )
    s.accept(s.sealer(0, 100).sealed_meta, "n100")
    s.accept(flip(s.sealer(0, 100 + 10 * WINDOW).sealed_meta, HEADER + 3))

    # --- phases ----------------------------------------------------------------
    s = seq(
        "promotion",
        "responder",
        "Phase 0 is read until a phase-1 stream is accepted; after that a phase-0 "
        "stream is dropped as stale and the link stays open. A stream accepted in "
        "phase 0 reads on under its own key. Numbers go on across the change.",
    )
    early = s.sealer(0, 0, fill("pr/early", 10))
    s.accept(early.sealed_meta, "early")
    s.record("early", early.seal(fill("pr/early/1", 50), False))
    s.retire()
    s.accept(s.sealer(0, 1).sealed_meta, "p0_1", note="retiring before a promotion does nothing")
    s.promote()
    s.accept(s.sealer(0, 2).sealed_meta, "p0_2", note="phase 1 not seen yet")
    one = s.sealer(1, 3, fill("pr/one", 10))
    s.accept(one.sealed_meta, "one")
    s.accept(s.sealer(0, 4).sealed_meta, note="phase 0 is retired")
    s.accept(s.sealer(1, 4).sealed_meta, "p1_4", note="a dropped stream spent no number")
    s.accept(s.sealer(1, 2).sealed_meta, note="number 2 was had in phase 0")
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

    whole = Seq(keys, "", "responder", "").sealer(0, 9, fill("tamper/meta", 24)).sealed_meta
    for name, i, what in (
        ("meta_number_changed", HEADER - 1, "its number"),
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

    return [s.out() for s in out]


def main():
    self_check_hkdf()
    with open(SEAL_FRAME) as f:
        seal_frame = json.load(f)
    keys = Keys(seal_frame)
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
            "CC 5.3.3.10 E1 link-stream seal, version 0x01: known answers from "
            "gen_link_stream.py, written from docs/TRANSIT_HANDSHAKE_V2.md."
        ),
        "layout": {
            "k_s": 'HKDF-SHA256(ikm = k_dir(phase), salt = link_id, info = "CIRIS-E1-LINK-STREAM-V1" || number u64_be)',
            "meta": "0x01 || phase u8 || number u64_be || AES-256-GCM(k_s, nonce(0, 0), aad, m) || tag[16]",
            "record": "head u32_be || AES-256-GCM(k_s, nonce(last, n), aad, unit) || tag[16], n = 1, 2, ...",
            "head": "last << 31 | len, len = the unit's length + 16",
            "nonce": "0x06 || 0x0000 || last u8 || n u64_be",
            "aad": "0x01 || 0x06 || phase u8 || link_id || number u64_be",
        },
        "limits": {
            "unit_max": UNIT_MAX,
            "meta_max": META_MAX,
            "window": WINDOW,
            "records_max": RECORDS_MAX,
        },
        "inputs": dict(seal_frame["inputs"], source="transit_seal_frame_v2_v1.json"),
        "replay_rule": (
            "Each sequence is one receiver, starting with the phase-0 key of the "
            "direction it reads. Run the steps in order. An accept that expects "
            "'stream' gives the stream its id; record and end steps name it. "
            "After a step that expects an error whose refusal closes the link, "
            "the sequence ends. The two counters are the receiver's at the end."
        ),
        "stream_keys": stream_keys,
        "streams": whole_streams(keys),
        "sequences": sequences(keys),
    }
    with open(OUT, "w") as f:
        json.dump(doc, f, indent=1, sort_keys=True)
        f.write("\n")
    steps = sum(len(s["steps"]) for s in doc["sequences"])
    print("wrote %s: %d streams, %d sequences, %d steps" % (os.path.basename(OUT), len(doc["streams"]), len(doc["sequences"]), steps))


if __name__ == "__main__":
    main()
