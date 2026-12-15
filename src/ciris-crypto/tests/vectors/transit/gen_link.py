#!/usr/bin/env python3
"""Independent known-answer generator for CTKX v2 with the hardened link.

Written from FSD/FSD-009_HARDENED_LINK.md §4 (the binding of the link to the
transit handshake), not from the Rust in src/ciris-crypto/src/transit.rs. It
loads two scripts as modules and changes nothing in either:

- gen.py, beside this file: X-Wing draft-11 (kyber-py's FIPS 203 internals,
  pyca/cryptography X25519, hashlib SHA3), HKDF-SHA256 written out over the
  standard library's hmac, AES-256-GCM (pyca/cryptography), the CTKX v2
  handshake without the link, `bound`, and the part framing;
- ../link/gen.py: the model of the session part (FSD-009 §3: trade, offer,
  answer, open, accept, finish, save, load), written with hashlib and hmac.

The link-aware handshake below (the wire of §4.2, the key schedule of §4.3,
the order of §4.4, promotion of §4.5 and the reports of §4.7) is new and is
written from §4 alone.

Before anything is written it checks, and stops on any failure:

- its X-Wing against draft-connolly-cfrg-xwing-kem-11.json, its HKDF against
  RFC 5869 A.1 and A.3 (gen.py's checks);
- the session part against the five values of FSD-009 §10.1 (../link/gen.py);
- §4.6: with no offer, its own link-aware handshake gives every message, key
  and CTKC of transit_ctkx_v2_v1.json byte for byte, and the promotion too.

Run it from the repository root, in a venv with kyber-py (1.2.0) and
cryptography:

    python3 -I src/ciris-crypto/tests/vectors/transit/gen_link.py

It writes transit_ctkx_v2_link_v1.json beside itself and reads nothing else it
does not check.
"""

import hashlib
import hmac as std_hmac
import importlib.util
import json
import os
import sys

sys.dont_write_bytecode = True  # the two scripts are loaded as modules; leave no cache beside them

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "transit_ctkx_v2_link_v1.json")
V1 = os.path.join(HERE, "transit_ctkx_v2_v1.json")


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


T = _load("ctkx_v2_gen", os.path.join(HERE, "gen.py"))
L = _load("link_session_gen", os.path.join(HERE, "..", "link", "gen.py"))

H = T.H
u16 = T.u16
Reader = T.Reader
Refusal = T.Refusal
hkdf_extract = T.hkdf_extract
hkdf_expand = T.hkdf_expand
hmac256 = T.hmac256
xwing_pk = T.xwing_pk
encaps = T.xwing_encaps_derand
decaps = T.xwing_decaps
bound = T.bound
check_key_id = T.check_key_id
hx = T.hx
flip = T.flip
expect_refusal = T.expect_refusal

# --------------------------------------------------------------------------
# FSD-009 §4.2 and §4.3
# --------------------------------------------------------------------------

CAP_STATIC = 0x01  # caps bit 0: has_static
CAP_LINK = 0x02  # caps bit 1: offers a link
FLAG_MUTUAL = 0x01  # flags bit 0: mutual
FLAG_LINK = 0x02  # flags bit 1: link
MSG4 = 0x04
MSG5 = 0x05

L_LINK_X = b"ciris-transit/v2/link/x"
L_LINK_BASE = b"ciris-transit/v2/link/base"
L_LINK_I2R = b"ciris-transit/v2/link/initiator-to-responder"
L_LINK_R2I = b"ciris-transit/v2/link/responder-to-initiator"
L_LINK_CONF = b"ciris-transit/v2/link/confirm"
L_LINK_NEXT = b"ciris-transit/v2/link/next"


def make_id_block(iid, pk_si, f_i, caps=None, tail=b""):
    """id_block = u16 len || initiator_key_id || u8 caps || [H(pk(S_i))] || [f_i[32]].
    `caps` and `tail` exist only to forge the refusals."""
    if caps is None:
        caps = (CAP_STATIC if pk_si is not None else 0) | (CAP_LINK if f_i is not None else 0)
    return (
        u16(len(iid)) + iid + bytes([caps])
        + (H(pk_si) if pk_si is not None else b"")
        + (f_i if f_i is not None else b"")
        + tail
    )


def initiator_start(link_id, pk_sr, rid, iid, pk_si, f_i, e_seed, ct1_rand, id_block=None):
    """msg1. With `f_i`, caps bit 1 is set and f_i follows the commitment."""
    check_key_id(iid)
    check_key_id(rid)
    pk_ei = xwing_pk(e_seed)
    h0 = H(T.PROTO, link_id, pk_sr)
    ct1, ss1 = encaps(pk_sr, ct1_rand)
    h1 = H(h0, pk_ei, ct1)
    k_id = T.hkdf(h1, ss1, T.L_IDENTITY, 32)
    blk = make_id_block(iid, pk_si, f_i) if id_block is None else id_block
    id_ct = T.AESGCM(k_id).encrypt(b"\x00" * 12, blk, h1)
    h2 = H(h1, id_ct)
    msg1 = (
        b"\x01" + bytes([len(T.SUITE)]) + T.SUITE + u16(len(rid)) + rid
        + pk_ei + ct1 + u16(len(id_ct)) + id_ct
    )
    st = dict(
        iid=iid, rid=rid, e_seed=e_seed, has_static=pk_si is not None, offer=f_i,
        ss1=ss1, h0=h0, h1=h1, h2=h2, k_id=k_id, id_block=blk,
    )
    return st, msg1


def responder_open(link_id, sk_sr, rid_expected, msg1):
    """§4.4 step 2: read msg1 and open id_ct. Nothing is answered yet."""
    pk_sr = xwing_pk(sk_sr)
    r = Reader(msg1)
    if r.u8() != 0x01:
        raise Refusal("message_type")
    suite = r.take(r.u8())
    if suite == T.SUITE_V1:
        raise Refusal("suite_v1_refused")
    if suite != T.SUITE:
        raise Refusal("suite_unknown")
    rid = r.take(r.u16())
    check_key_id(rid)
    if rid != rid_expected:
        raise Refusal("responder_key_id_mismatch")
    pk_ei = r.take(1216)
    ct1 = r.take(1120)
    id_ct = r.take(r.u16())
    r.end()
    if len(id_ct) < 16:
        raise Refusal("bad_length")
    h0 = H(T.PROTO, link_id, pk_sr)
    ss1 = decaps(sk_sr, ct1)
    h1 = H(h0, pk_ei, ct1)
    k_id = T.hkdf(h1, ss1, T.L_IDENTITY, 32)
    try:
        id_block = T.AESGCM(k_id).decrypt(b"\x00" * 12, id_ct, h1)
    except Exception:
        raise Refusal("identity_open_failed")
    ib = Reader(id_block)
    try:
        iid = ib.take(ib.u16())
        caps = ib.u8()
        if caps & ~(CAP_STATIC | CAP_LINK):
            raise Refusal("identity_block_malformed")
        commitment = ib.take(32) if caps & CAP_STATIC else None
        offer = ib.take(32) if caps & CAP_LINK else None
        ib.end()
    except Refusal:
        raise Refusal("identity_block_malformed")
    check_key_id(iid)
    return dict(
        ss1=ss1, h2=H(h1, id_ct), pk_ei=pk_ei, iid=iid, rid=rid,
        commitment=commitment, offer=offer,
    )


def require_link(opened):
    """An end that holds a slot for this initiator, in any state (§4.4, §8.7)."""
    if opened["offer"] is None:
        raise Refusal("link_required")
    return opened["offer"]


def _respond(opened, held_pk, ct2_rand, ct3_rand, f_r):
    c = opened["commitment"]
    pk_si = held_pk if (c is not None and held_pk is not None and H(held_pk) == c) else None
    ct2, ss2 = encaps(opened["pk_ei"], ct2_rand)
    ikm = opened["ss1"] + ss2
    flags = (FLAG_MUTUAL if pk_si is not None else 0) | (FLAG_LINK if f_r is not None else 0)
    ct3 = b""
    if pk_si is not None:
        ct3, ss3 = encaps(pk_si, ct3_rand)
        ikm += ss3
    fr = f_r if f_r is not None else b""
    h3 = H(opened["h2"], bytes([flags]), ct2, ct3, fr)  # §4.3: h3 also covers f_r
    bnd = bound(opened["iid"], opened["rid"])
    prk = hkdf_extract(h3, ikm)
    k_conf = hkdf_expand(prk, T.L_CONF + bnd, 32)
    confirm_r = hmac256(k_conf, b"responder" + h3)
    return dict(
        flags=flags, h3=h3, bnd=bnd, prk=prk, k_conf=k_conf, confirm_r=confirm_r,
        head=b"\x02" + bytes([flags]) + ct2 + ct3 + fr,
        mode="mutual" if pk_si is not None else "first_contact",
    )


def responder_answer(opened, held_pk, ct2_rand, ct3_rand):
    """No slot: CTKX v2 as it stands. An offer is answered without the link."""
    d = _respond(opened, held_pk, ct2_rand, ct3_rand, None)
    st = dict(
        iid=opened["iid"], rid=opened["rid"], bnd=d["bnd"], h3=d["h3"],
        k_i2r=hkdf_expand(d["prk"], T.L_I2R + d["bnd"], 32),
        k_r2i=hkdf_expand(d["prk"], T.L_R2I + d["bnd"], 32),
        k_conf=d["k_conf"], mode=d["mode"], commitment=opened["commitment"],
        confirmed=False, k_next=None,
        report="offered_not_answered" if opened["offer"] is not None else "not_offered",
    )
    return st, d["head"] + d["confirm_r"]


def responder_answer_link(opened, held_pk, f_r, ct2_rand, ct3_rand):
    """An offer and a slot it can hold: link flag, f_r in h3, x and k_base."""
    f_i = require_link(opened)
    d = _respond(opened, held_pk, ct2_rand, ct3_rand, f_r)
    bnd = d["bnd"]
    return dict(
        d, iid=opened["iid"], rid=opened["rid"], commitment=opened["commitment"],
        f_i=f_i, f_r=f_r,
        x=hkdf_expand(d["prk"], L_LINK_X + bnd, 32),
        k_base=hkdf_expand(d["prk"], L_LINK_BASE + bnd, 32),
        part=d["h3"] + bnd,  # §4.1: the caller's part is h3 || bound
    )


def responder_msg2(pend, proof_r):
    return pend["head"] + proof_r + pend["confirm_r"]


def initiator_finish(st, msg2, sk_si):
    """§4.4 step 3: confirm_r first, then a msg2 with no link is refused."""
    offered = st["offer"] is not None
    r = Reader(msg2)
    if r.u8() != 0x02:
        raise Refusal("message_type")
    flags = r.u8()
    known = FLAG_MUTUAL | (FLAG_LINK if offered else 0)
    if flags & ~known:
        raise Refusal("flags_unknown")
    mutual = bool(flags & FLAG_MUTUAL)
    link = bool(flags & FLAG_LINK)
    ct2 = r.take(1120)
    ct3 = r.take(1120) if mutual else b""
    f_r, proof_r = (r.take(32), r.take(32)) if link else (b"", None)
    confirm_r = r.take(32)
    r.end()
    if mutual and (not st["has_static"] or sk_si is None):
        raise Refusal("mode_mismatch")
    ss2 = decaps(st["e_seed"], ct2)
    ikm = st["ss1"] + ss2
    if mutual:
        ikm += decaps(sk_si, ct3)
    h3 = H(st["h2"], bytes([flags]), ct2, ct3, f_r)
    bnd = bound(st["iid"], st["rid"])
    prk = hkdf_extract(h3, ikm)
    k_conf = hkdf_expand(prk, T.L_CONF + bnd, 32)
    if not std_hmac.compare_digest(hmac256(k_conf, b"responder" + h3), confirm_r):
        raise Refusal("confirm_mismatch")
    if offered and not link:
        raise Refusal("link_required")
    base = dict(
        iid=st["iid"], rid=st["rid"], bnd=bnd, h3=h3, has_static=st["has_static"],
        mode="mutual" if mutual else "first_contact",
    )
    if not offered:
        k_i2r = hkdf_expand(prk, T.L_I2R + bnd, 32)
        k_r2i = hkdf_expand(prk, T.L_R2I + bnd, 32)
        ctkc = b"CTKC" + hmac256(k_conf, b"initiator" + h3)
        return dict(base, k_i2r=k_i2r, k_r2i=k_r2i, k_conf=k_conf, ctkc=ctkc,
                    report="not_offered", k_next=None)
    return dict(
        base, f_i=st["offer"], f_r=f_r, proof_r=proof_r,
        x=hkdf_expand(prk, L_LINK_X + bnd, 32),
        k_base=hkdf_expand(prk, L_LINK_BASE + bnd, 32),
        part=h3 + bnd,
    )


def proof_msg(ty, proof):
    assert len(proof) == 32
    return bytes([ty]) + proof


def parse_proof_msg(msg, ty):
    r = Reader(msg)
    if r.u8() != ty:
        raise Refusal("message_type")
    p = r.take(32)
    r.end()
    return p


def link_keys(k_l, k_base, bnd):
    """§4.3: prk_l = HKDF-Extract(salt = K_L, ikm = k_base) = HMAC-SHA256(K_L, k_base)."""
    prk_l = hkdf_extract(k_l, k_base)
    assert prk_l == hmac256(k_l, k_base)
    return dict(
        prk_l=prk_l,
        k_i2r=hkdf_expand(prk_l, L_LINK_I2R + bnd, 32),
        k_r2i=hkdf_expand(prk_l, L_LINK_R2I + bnd, 32),
        k_conf=hkdf_expand(prk_l, L_LINK_CONF + bnd, 32),
        k_next=hkdf_expand(prk_l, L_LINK_NEXT + bnd, 32),
    )


def ctkc_of(k_conf, transcript):
    return b"CTKC" + hmac256(k_conf, b"initiator" + transcript)


def link_promotion(h3, ct3p, k_next, ss3p, bnd):
    """§4.5: keyed by k_next; h3' enters the info after bound. No new k_next."""
    h3p = H(h3, b"promote", ct3p)
    prk = hkdf_extract(k_next, ss3p)
    return (
        h3p,
        hkdf_expand(prk, L_LINK_I2R + bnd + h3p, 32),
        hkdf_expand(prk, L_LINK_R2I + bnd + h3p, 32),
        hkdf_expand(prk, L_LINK_CONF + bnd + h3p, 32),
    )


def promotable(mode, has_static):
    return mode == "first_contact" and has_static


# --------------------------------------------------------------------------
# Fixed inputs
# --------------------------------------------------------------------------


def seed32(label):
    return hashlib.sha256(b"ctkx-v2-link-kat/" + label.encode()).digest()


def rand64(label):
    return hashlib.shake_256(b"ctkx-v2-link-kat/" + label.encode()).digest(64)


LINK_ID = H(b"ctkx-v2-link-kat/link")[:16]
IID = b"node-initiator-" + H(b"ctkx-v2-link-kat/iid").hex()[:32].encode()
RID = b"node-responder-" + H(b"ctkx-v2-link-kat/rid").hex()[:32].encode()
PHONE = b"phone-" + H(b"ctkx-v2-link-kat/phone").hex()[:32].encode()
SK_SR = seed32("responder-static")
PK_SR = xwing_pk(SK_SR)
SK_SI = seed32("initiator-static")
PK_SI = xwing_pk(SK_SI)
# The traded value every case walks from: the trade of FSD-009 §10.1.
V0 = bytes(a ^ b for a, b in zip(L.FIRST_MINE, L.FIRST_THEIRS))


def accept(att, proof):
    try:
        return att.accept(proof)
    except L.Refused as r:
        return (r.code, None)


# --------------------------------------------------------------------------
# One handshake with the link, in the order of §4.4
# --------------------------------------------------------------------------


def link_handshake(name, about, *, steps_i, steps_r, proven_i, proven_r, static, bound_held,
                   iid=IID, f_i=None, f_r=None):
    sk_si = SK_SI if static else None
    pk_si = PK_SI if static else None
    e_seed = seed32(name + "/ephemeral")
    r1, r2, r3 = rand64(name + "/ct1"), rand64(name + "/ct2"), rand64(name + "/ct3")
    f_i = seed32(name + "/f_i") if f_i is None else f_i
    f_r = seed32(name + "/f_r") if f_r is None else f_r
    st_i0 = L.state_of(L.steps(V0, steps_i), proven_i)
    st_r0 = L.state_of(L.steps(V0, steps_r), proven_r)
    sec_i, sec_r = L.Secret.load(st_i0), L.Secret.load(st_r0)

    # 1. Initiator: holds its slot, makes its offer, sends msg1.
    off = sec_i.offer(f_i)
    ist, msg1 = initiator_start(LINK_ID, PK_SR, RID, iid, pk_si, f_i, e_seed, r1)
    # 2. Responder: opens id_ct, only then looks for its slot; holds it, answers.
    opened = responder_open(LINK_ID, SK_SR, RID, msg1)
    assert require_link(opened) == f_i
    pend_r = responder_answer_link(opened, PK_SI if bound_held else None, f_r, r2, r3)
    att_r, proof_r = sec_r.answer(f_i, f_r, pend_r["x"], pend_r["part"])
    msg2 = responder_msg2(pend_r, proof_r)
    assert sec_r.save() == st_r0, "answering changes nothing in the state"
    # 3. Initiator: confirm_r, the link flag, then its offer and proof_r.
    pend_i = initiator_finish(ist, msg2, sk_si)
    assert (pend_i["x"], pend_i["part"], pend_i["k_base"]) == (pend_r["x"], pend_r["part"], pend_r["k_base"])
    att_i, proof_i = off.open(pend_i["f_r"], pend_i["x"], pend_i["part"])
    look_i, reply_i = accept(att_i, pend_i["proof_r"])
    k_l_i = None
    if look_i in ("confirmed", "moved"):
        k_l_i = att_i.finish()
        msg4 = proof_msg(MSG4, reply_i if reply_i is not None else proof_i)
    else:
        assert look_i == "unconfirmed", look_i
        msg4 = proof_msg(MSG4, proof_i)
    # 4. Responder: the proof in msg4.
    look_r, reply_r = accept(att_r, parse_proof_msg(msg4, MSG4))

    case = {
        "name": name,
        "about": about,
        "inputs": {
            "link_id": hx(LINK_ID),
            "initiator_key_id": iid.decode(),
            "responder_key_id": RID.decode(),
            "responder_static_seed": hx(SK_SR),
            "initiator_static_seed": hx(sk_si) if sk_si else None,
            "responder_holds_initiator_binding": bound_held,
            "initiator_ephemeral_seed": hx(e_seed),
            "ct1_encaps_rand": hx(r1),
            "ct2_encaps_rand": hx(r2),
            "ct3_encaps_rand": hx(r3),
            "f_i": hx(f_i),
            "f_r": hx(f_r),
            "initiator_link_state": hx(st_i0),
            "responder_link_state": hx(st_r0),
            "initiator_steps": steps_i,
            "responder_steps": steps_r,
        },
        "responder_static_pk": hx(PK_SR),
        "initiator_static_pk": hx(pk_si) if pk_si else None,
        "initiator_ephemeral_pk": hx(xwing_pk(e_seed)),
        "intermediate": {
            "h0": hx(ist["h0"]),
            "h1": hx(ist["h1"]),
            "k_id": hx(ist["k_id"]),
            "id_block": hx(ist["id_block"]),
            "h2": hx(ist["h2"]),
            "h3": hx(pend_r["h3"]),
            "bound": hx(pend_r["bnd"]),
            "prk": hx(pend_r["prk"]),
            "k_conf": hx(pend_r["k_conf"]),
            "x": hx(pend_r["x"]),
            "k_base": hx(pend_r["k_base"]),
            "caller_part": hx(pend_r["part"]),
        },
        "msg1": hx(msg1),
        "msg2": hx(msg2),
        "mode": pend_r["mode"],
        "proof_r": hx(proof_r),
        "proof_i": hx(proof_i),
        "initiator_look": {"expect": look_i, **({"reply": hx(reply_i)} if reply_i else {})},
        "msg4": hx(msg4),
        "responder_look": {"expect": look_r, **({"reply": hx(reply_r)} if reply_r else {})},
    }

    if look_r == "unconfirmed":
        # No match: the responder closes the link. Nothing has changed at
        # either end; the initiator, waiting for msg5, gets none.
        assert k_l_i is None
        assert sec_r.save() == st_r0 and sec_i.save() == st_i0
        case.update(msg5=None, outcome="responder_closes")
        return case, None

    assert look_r in ("confirmed", "moved"), look_r
    k_l_r = att_r.finish()
    msg5 = proof_msg(MSG5, reply_r) if look_r == "moved" else None
    # 5. Initiator, if it was waiting: the proof in msg5.
    if k_l_i is None:
        assert msg5 is not None, "an initiator waits only for a responder that moves"
        look_i2, _ = accept(att_i, parse_proof_msg(msg5, MSG5))
        assert look_i2 == "confirmed", look_i2
        case["initiator_second_look"] = {"expect": look_i2}
        k_l_i = att_i.finish()
    else:
        assert msg5 is None
    assert k_l_i == k_l_r, "the two ends finished one session with two keys"
    st_i1, st_r1 = sec_i.save(), sec_r.save()
    assert st_i1 == st_r1, "both ends leave at the same value"

    keys = link_keys(k_l_r, pend_r["k_base"], pend_r["bnd"])
    assert keys == link_keys(k_l_i, pend_i["k_base"], pend_i["bnd"])
    ctkc = ctkc_of(keys["k_conf"], pend_i["h3"])
    T.check_ctkc(ctkc, keys["k_conf"], pend_r["h3"])
    # §4.1: no key made with a link equals one made without it.
    plain = {
        "k_i2r": hkdf_expand(pend_r["prk"], T.L_I2R + pend_r["bnd"], 32),
        "k_r2i": hkdf_expand(pend_r["prk"], T.L_R2I + pend_r["bnd"], 32),
    }
    assert keys["k_i2r"] != plain["k_i2r"] and keys["k_r2i"] != plain["k_r2i"]
    can_promote = promotable(pend_r["mode"], static)
    case.update(
        msg5=hx(msg5) if msg5 else None,
        outcome="mixed",
        k_l=hx(k_l_r),
        prk_l=hx(keys["prk_l"]),
        k_i2r=hx(keys["k_i2r"]),
        k_r2i=hx(keys["k_r2i"]),
        k_conf=hx(keys["k_conf"]),
        k_next=hx(keys["k_next"]),
        ctkc=hx(ctkc),
        confirm_outcome="attributed" if pend_r["mode"] == "mutual" else "first_contact_confirmed",
        report="mixed",
        promotable=can_promote,
        initiator_link_state_after=hx(st_i1),
        responder_link_state_after=hx(st_r1),
    )
    ctx = dict(
        msg1=msg1, msg2=msg2, msg4=msg4, msg5=msg5, ctkc=ctkc, keys=keys, h3=pend_r["h3"],
        bnd=pend_r["bnd"], mode=pend_r["mode"], static=static, sk_si=sk_si, pk_si=pk_si,
        e_seed=e_seed, r1=r1, r2=r2, r3=r3, f_i=f_i, f_r=f_r, iid=iid, prk=pend_r["prk"],
    )
    return case, ctx


# --------------------------------------------------------------------------
# Self-checks
# --------------------------------------------------------------------------


def self_check_byte_identical():
    """§4.6: a session whose initiator does not offer is CTKX v2 unchanged.
    This script's link-aware handshake, run without an offer on each published
    handshake's inputs, must give its messages, keys and CTKC byte for byte;
    the promotion likewise."""
    with open(V1) as f:
        v1 = json.load(f)
    n = 0
    for c in v1["handshakes"]:
        i = c["inputs"]
        link_id = bytes.fromhex(i["link_id"])
        iid, rid = i["initiator_key_id"].encode(), i["responder_key_id"].encode()
        sk_sr = bytes.fromhex(i["responder_static_seed"])
        sk_si = bytes.fromhex(i["initiator_static_seed"]) if i["initiator_static_seed"] else None
        pk_si = xwing_pk(sk_si) if sk_si else None
        rs = [bytes.fromhex(i[k]) for k in ("ct1_encaps_rand", "ct2_encaps_rand", "ct3_encaps_rand")]
        ist, msg1 = initiator_start(link_id, xwing_pk(sk_sr), rid, iid, pk_si, None,
                                    bytes.fromhex(i["initiator_ephemeral_seed"]), rs[0])
        assert hx(msg1) == c["msg1"], c["name"]
        opened = responder_open(link_id, sk_sr, rid, msg1)
        held = pk_si if i["responder_holds_initiator_binding"] else None
        rst, msg2 = responder_answer(opened, held, rs[1], rs[2])
        assert hx(msg2) == c["msg2"], c["name"]
        assert rst["report"] == "not_offered"
        il = initiator_finish(ist, msg2, sk_si)
        assert hx(il["ctkc"]) == c["ctkc"], c["name"]
        for k in ("k_i2r", "k_r2i", "k_conf"):
            assert hx(il[k]) == c[k] == hx(rst[k]), (c["name"], k)
        n += 1
        if c["name"] == v1["promotions"][0]["base"]:
            p = v1["promotions"][0]
            ct3p, ss3p = encaps(pk_si, bytes.fromhex(p["inputs"]["ct3_prime_encaps_rand"]))
            assert hx(b"\x03" + ct3p) == p["msg3"]
            h3p, a, b, cf = T.promotion_rekey(rst["h3"], ct3p, rst["k_i2r"], rst["k_r2i"], ss3p, rst["bnd"])
            assert (hx(h3p), hx(a), hx(b), hx(cf)) == (p["h3_prime"], p["k_i2r"], p["k_r2i"], p["k_conf"])
            assert hx(ctkc_of(cf, h3p)) == p["ctkc_prime"]
    return n


# --------------------------------------------------------------------------
# The file
# --------------------------------------------------------------------------


def main():
    n_xwing = T.self_check_xwing()
    T.self_check_hkdf()
    L.build_derivations()  # asserts FSD-009 §10.1
    n_v1 = self_check_byte_identical()
    print(f"self-check: X-Wing draft-11 {n_xwing}/{n_xwing}; HKDF RFC 5869 A.1, A.3; "
          f"FSD-009 §10.1; no offer = transit_ctkx_v2_v1.json ({n_v1} handshakes, 1 promotion)",
          file=sys.stderr)

    handshakes, ctxs = [], {}

    def hs(name, about, **kw):
        case, ctx = link_handshake(name, about, **kw)
        handshakes.append(case)
        ctxs[name] = ctx
        return case, ctx

    hs("link_first_session_after_trade",
       "The session in the room (FSD-009 §6.4): both ends hold the traded value of §10.1, not "
       "yet proven, with §10.1's fresh bytes; mutual. Both leave proven, one step on.",
       steps_i=0, steps_r=0, proven_i=False, proven_r=False, static=True, bound_held=True,
       f_i=L.FIRST_F_I, f_r=L.FIRST_F_R)
    first = handshakes[0]
    assert first["inputs"]["initiator_link_state"] == L.FIRST_STATE0
    assert first["initiator_link_state_after"] == L.FIRST_STATE1 == first["responder_link_state_after"]
    hs("link_mutual_in_step", "In step, mutual: no move, no msg5.",
       steps_i=3, steps_r=3, proven_i=True, proven_r=True, static=True, bound_held=True)
    hs("link_first_contact_in_step",
       "In step, first contact: has_static = 1 and the responder lacks the binding. The link "
       "can be promoted; the promotion below is of this handshake.",
       steps_i=2, steps_r=2, proven_i=True, proven_r=True, static=True, bound_held=False)
    hs("link_no_static_in_step",
       "In step, an initiator with no static (has_static = 0): first contact, never promotable.",
       steps_i=1, steps_r=1, proven_i=True, proven_r=True, static=False, bound_held=False,
       iid=PHONE)
    hs("link_initiator_behind_1",
       "The initiator 1 behind, mutual: it moves on proof_r and sends its new proof in msg4.",
       steps_i=4, steps_r=5, proven_i=True, proven_r=True, static=True, bound_held=True)
    hs("link_initiator_behind_4",
       "The initiator 4 behind, first contact: the furthest it can move.",
       steps_i=1, steps_r=5, proven_i=True, proven_r=True, static=True, bound_held=False)
    hs("link_responder_behind_1",
       "The responder 1 behind, mutual: the initiator finds no match and waits; the responder "
       "moves on msg4 and sends msg5; the initiator confirms on it.",
       steps_i=6, steps_r=5, proven_i=True, proven_r=True, static=True, bound_held=True)
    hs("link_responder_behind_4",
       "The responder 4 behind, no static: the msg5 path at the furthest move.",
       steps_i=7, steps_r=3, proven_i=True, proven_r=True, static=False, bound_held=False,
       iid=PHONE)
    hs("link_no_match_initiator_behind_5",
       "Five apart, the initiator behind: no match at either end. The responder closes; "
       "nothing has changed at either end.",
       steps_i=1, steps_r=6, proven_i=True, proven_r=True, static=True, bound_held=True)
    hs("link_no_match_responder_behind_5",
       "Five apart, the responder behind: no match at either end. The responder closes; "
       "nothing has changed at either end.",
       steps_i=8, steps_r=3, proven_i=True, proven_r=True, static=True, bound_held=False)

    outcomes = {c["name"]: (c["initiator_look"]["expect"], c["responder_look"]["expect"], c["msg5"] is not None)
                for c in handshakes}
    assert outcomes["link_mutual_in_step"] == ("confirmed", "confirmed", False)
    assert outcomes["link_initiator_behind_1"] == ("moved", "confirmed", False)
    assert outcomes["link_initiator_behind_4"] == ("moved", "confirmed", False)
    assert outcomes["link_responder_behind_1"] == ("unconfirmed", "moved", True)
    assert outcomes["link_responder_behind_4"] == ("unconfirmed", "moved", True)
    assert outcomes["link_no_match_initiator_behind_5"] == ("unconfirmed", "unconfirmed", False)
    assert outcomes["link_no_match_responder_behind_5"] == ("unconfirmed", "unconfirmed", False)

    # ---------------- §4.2 sizes ----------------
    fc = ctxs["link_first_contact_in_step"]
    mu = ctxs["link_mutual_in_step"]
    rb = ctxs["link_responder_behind_1"]
    plain_st, plain_msg1 = initiator_start(LINK_ID, PK_SR, RID, IID, PK_SI, None, mu["e_seed"], mu["r1"])
    sizes = {
        "msg1_growth": len(mu["msg1"]) - len(plain_msg1),
        "msg2_link_first_contact": len(fc["msg2"]),
        "msg2_link_mutual": len(mu["msg2"]),
        "msg4": len(rb["msg4"]),
        "msg5": len(rb["msg5"]),
        "msg4_part": len(T.encode_parts(rb["msg4"], 400)[0]),
        "msg5_part": len(T.encode_parts(rb["msg5"], 400)[0]),
    }
    assert sizes == {
        "msg1_growth": 32, "msg2_link_first_contact": 1218, "msg2_link_mutual": 2338,
        "msg4": 33, "msg5": 33, "msg4_part": 43, "msg5_part": 43,
    }, sizes
    for c in handshakes:
        assert len(bytes.fromhex(c["msg2"])) == (2338 if c["mode"] == "mutual" else 1218)
        assert len(bytes.fromhex(c["msg4"])) == 33

    # ---------------- §4.5 a promotion after a link ----------------
    ct3p_rand = rand64("promote/ct3")
    ct3p, ss3p = encaps(PK_SI, ct3p_rand)
    assert decaps(SK_SI, ct3p) == ss3p
    msg3 = b"\x03" + ct3p
    h3p, a, b, cf = link_promotion(fc["h3"], ct3p, fc["keys"]["k_next"], ss3p, fc["bnd"])
    ctkc_p = ctkc_of(cf, h3p)
    T.check_ctkc(ctkc_p, cf, h3p)
    # Promotion by the rule without a link, over the link's keys, gives other keys.
    h3p_plain, pa, pb, pcf = T.promotion_rekey(fc["h3"], ct3p, fc["keys"]["k_i2r"], fc["keys"]["k_r2i"], ss3p, fc["bnd"])
    assert h3p_plain == h3p and pa != a and pb != b
    ctkc_p_plain = ctkc_of(pcf, h3p)
    expect_refusal("ctkc_mismatch", lambda: T.check_ctkc(ctkc_p_plain, cf, h3p))
    promotions = [{
        "name": "link_promotion",
        "base": "link_first_contact_in_step",
        "inputs": {"ct3_prime_encaps_rand": hx(ct3p_rand)},
        "msg3": hx(msg3),
        "h3_prime": hx(h3p),
        "ctkc_prime": hx(ctkc_p),
        "k_i2r": hx(a),
        "k_r2i": hx(b),
        "k_conf": hx(cf),
    }]

    # ---------------- §4.7 reports ----------------
    reports = []
    # Not offered: no slot at either end. CTKX v2 through open, then answer.
    e = seed32("not_offered/ephemeral")
    nr1, nr2, nr3 = rand64("not_offered/ct1"), rand64("not_offered/ct2"), rand64("not_offered/ct3")
    ist, msg1 = initiator_start(LINK_ID, PK_SR, RID, IID, PK_SI, None, e, nr1)
    opened = responder_open(LINK_ID, SK_SR, RID, msg1)
    assert opened["offer"] is None
    rst, msg2 = responder_answer(opened, PK_SI, nr2, nr3)
    il = initiator_finish(ist, msg2, SK_SI)
    assert (il["k_i2r"], il["k_r2i"], il["k_conf"]) == (rst["k_i2r"], rst["k_r2i"], rst["k_conf"])
    T.check_ctkc(il["ctkc"], rst["k_conf"], rst["h3"])
    not_offered_inputs = {
        "link_id": hx(LINK_ID), "initiator_key_id": IID.decode(), "responder_key_id": RID.decode(),
        "responder_static_seed": hx(SK_SR), "initiator_static_seed": hx(SK_SI),
        "responder_holds_initiator_binding": True, "initiator_ephemeral_seed": hx(e),
        "ct1_encaps_rand": hx(nr1), "ct2_encaps_rand": hx(nr2), "ct3_encaps_rand": hx(nr3),
    }
    reports.append({
        "name": "not_offered",
        "about": "No slot at either end: msg1 carries no offer, and the handshake is CTKX v2 as "
                 "it stands. Both ends report not_offered.",
        "inputs": not_offered_inputs,
        "msg1": hx(msg1), "msg2": hx(msg2), "ctkc": hx(il["ctkc"]),
        "k_i2r": hx(il["k_i2r"]), "k_r2i": hx(il["k_r2i"]), "k_conf": hx(il["k_conf"]),
        "mode": "mutual",
        "initiator_report": "not_offered", "responder_report": "not_offered",
    })
    no_offer = dict(msg1=msg1, msg2=msg2, ist_inputs=(e, nr1))
    # Not offered, and the responder holds a slot for the initiator: refused before msg2.
    expect_refusal("link_required", lambda: require_link(responder_open(LINK_ID, SK_SR, RID, msg1)))
    expect_refusal("link_required", lambda: responder_answer_link(
        responder_open(LINK_ID, SK_SR, RID, msg1), PK_SI, seed32("x/f_r"), nr2, nr3))
    reports.append({
        "name": "not_offered_responder_holds_slot",
        "about": "msg1 carries no offer, and the responder holds a slot for the initiator, in any "
                 "state: it refuses before msg2 (caller rule 7). answer_link refuses alike.",
        "inputs": dict(not_offered_inputs, f_r=hx(seed32("x/f_r"))),
        "msg1": hx(msg1),
        "responder_error": "link_required",
    })
    # Offered, not answered: the responder has no slot and answers without the link.
    oe = seed32("offered_not_answered/ephemeral")
    o1, o2, o3 = rand64("offered_not_answered/ct1"), rand64("offered_not_answered/ct2"), rand64("offered_not_answered/ct3")
    of_i = seed32("offered_not_answered/f_i")
    ost, omsg1 = initiator_start(LINK_ID, PK_SR, RID, IID, PK_SI, of_i, oe, o1)
    oopened = responder_open(LINK_ID, SK_SR, RID, omsg1)
    assert oopened["offer"] == of_i
    orst, omsg2 = responder_answer(oopened, PK_SI, o2, o3)
    assert orst["report"] == "offered_not_answered" and omsg2[1] == FLAG_MUTUAL
    assert len(omsg2) == 2274
    expect_refusal("link_required", lambda: initiator_finish(ost, omsg2, SK_SI))
    # confirm_r is verified first: the same msg2 with confirm_r changed is confirm_mismatch.
    expect_refusal("confirm_mismatch", lambda: initiator_finish(ost, flip(omsg2, len(omsg2) - 1), SK_SI))
    reports.append({
        "name": "offered_not_answered",
        "about": "The initiator offers; the responder has no slot and answers as CTKX v2, "
                 "reporting offered_not_answered. The initiator, which offers only when it holds a "
                 "slot, verifies confirm_r and then refuses: link_required.",
        "inputs": {
            "link_id": hx(LINK_ID), "initiator_key_id": IID.decode(), "responder_key_id": RID.decode(),
            "responder_static_seed": hx(SK_SR), "initiator_static_seed": hx(SK_SI),
            "responder_holds_initiator_binding": True, "initiator_ephemeral_seed": hx(oe),
            "ct1_encaps_rand": hx(o1), "ct2_encaps_rand": hx(o2), "ct3_encaps_rand": hx(o3),
            "f_i": hx(of_i),
        },
        "msg1": hx(omsg1), "msg2": hx(omsg2),
        "responder_report": "offered_not_answered",
        "initiator_error": "link_required",
    })

    # ---------------- framing ----------------
    framing = []
    for which in ("msg1", "msg2", "msg4", "msg5"):
        msg = rb[which]
        parts = T.encode_parts(msg, 400)
        assert T.reassemble(parts) == msg
        framing.append({
            "name": f"link_responder_behind_1_{which}_400",
            "message": which,
            "base": "link_responder_behind_1",
            "max_part_len": 400,
            "parts": [hx(p) for p in parts],
        })

    # ---------------- refusals ----------------
    refusals = []
    mctx = ctxs["link_mutual_in_step"]
    mcase = next(c for c in handshakes if c["name"] == "link_mutual_in_step")

    def init_state(ctx, offered):
        st, _ = initiator_start(LINK_ID, PK_SR, RID, ctx["iid"], ctx["pk_si"],
                                ctx["f_i"] if offered else None, ctx["e_seed"], ctx["r1"])
        return st

    def add_msg2(name, base, ctx, msg2, code, offered=True, about=None):
        expect_refusal(code, lambda: initiator_finish(init_state(ctx, offered), msg2, ctx["sk_si"]))
        e_ = {"name": name, "base": base, "side": "initiator_finish", "offered": offered,
              "msg2": hx(msg2), "error": code}
        if about:
            e_["about"] = about
        refusals.append(e_)

    m2 = mctx["msg2"]
    plain_len = 2 + 1120 + 1120
    # A link flag without an offer: an unknown bit to an initiator that did not offer (§4.6).
    add_msg2("link_flag_without_offer", "link_mutual_in_step", mctx, m2, "flags_unknown", offered=False,
             about="A msg2 with the link flag, to an initiator that did not offer: refused as an "
                   "unknown flag, as CTKX v2 refuses it (§4.2, §4.6).")
    add_msg2("link_flag_without_offer_no_link_fields", "link_mutual_in_step", mctx,
             m2[:1] + b"\x03" + m2[2:plain_len] + m2[-32:], "flags_unknown", offered=False,
             about="The link flag set on an otherwise plain mutual msg2, to an initiator that did not offer.")
    add_msg2("flags_unknown_bit_2_with_offer", "link_mutual_in_step", mctx,
             m2[:1] + bytes([m2[1] | 0x04]) + m2[2:], "flags_unknown")
    add_msg2("flags_unknown_bit_7_with_offer", "link_mutual_in_step", mctx,
             m2[:1] + bytes([m2[1] | 0x80]) + m2[2:], "flags_unknown")
    add_msg2("link_msg2_truncated", "link_mutual_in_step", mctx, m2[:-1], "truncated")
    add_msg2("link_msg2_without_proof_r", "link_mutual_in_step", mctx,
             m2[:plain_len + 32] + m2[-32:], "truncated")
    add_msg2("link_msg2_trailing", "link_mutual_in_step", mctx, m2 + b"\x00", "trailing_bytes")
    add_msg2("link_msg2_tampered_f_r", "link_mutual_in_step", mctx, flip(m2, plain_len + 5), "confirm_mismatch",
             about="h3 covers f_r, so confirm_r fails.")
    add_msg2("link_msg2_tampered_confirm_r", "link_mutual_in_step", mctx, flip(m2, len(m2) - 1), "confirm_mismatch")
    nctx = ctxs["link_no_static_in_step"]
    n2 = nctx["msg2"]
    forged = n2[:1] + bytes([n2[1] | FLAG_MUTUAL]) + n2[2:2 + 1120] + b"\x00" * 1120 + n2[2 + 1120:]
    add_msg2("link_msg2_mutual_to_no_static", "link_no_static_in_step", nctx, forged, "mode_mismatch")
    # The link required at the initiator: an offer answered without the link.
    add_msg2("link_required_at_initiator", "link_mutual_in_step", mctx,
             _plain_answer(mctx), "link_required",
             about="The responder answered this offer without the link (no slot): confirm_r "
                   "verifies, then link_required.")
    add_msg2("link_required_confirm_r_first", "link_mutual_in_step", mctx,
             flip(_plain_answer(mctx), plain_len + 31), "confirm_mismatch",
             about="The same msg2 with confirm_r changed: confirm_r is verified first.")

    # msg1 refusals at the responder: caps bits and the fields they announce.
    def forged_msg1(block):
        _, m = initiator_start(LINK_ID, PK_SR, RID, IID, PK_SI, mctx["f_i"], mctx["e_seed"], mctx["r1"],
                               id_block=block)
        return m

    def add_msg1(name, block, code, about=None):
        m = forged_msg1(block)
        expect_refusal(code, lambda: responder_open(LINK_ID, SK_SR, RID, m))
        e_ = {"name": name, "base": "link_mutual_in_step", "side": "responder_open",
              "id_block": hx(block), "msg1": hx(m), "error": code}
        if about:
            e_["about"] = about
        refusals.append(e_)

    f_i = mctx["f_i"]
    add_msg1("caps_unknown_bit_2", make_id_block(IID, PK_SI, f_i, caps=0x07), "identity_block_malformed",
             about="caps 0x07: bit 2 is not defined.")
    add_msg1("caps_unknown_bit_7", make_id_block(IID, None, None, caps=0x80), "identity_block_malformed")
    add_msg1("caps_link_f_i_short", make_id_block(IID, PK_SI, f_i[:31]), "identity_block_malformed")
    add_msg1("caps_link_trailing", make_id_block(IID, PK_SI, f_i, tail=b"\x00"), "identity_block_malformed")
    add_msg1("caps_no_link_with_f_i", make_id_block(IID, PK_SI, None, tail=f_i), "identity_block_malformed",
             about="caps 0x01 followed by 32 more bytes: f_i without the bit.")
    add_msg1("caps_link_without_static_commitment_present",
             make_id_block(IID, None, H(PK_SI) + f_i, caps=CAP_LINK), "identity_block_malformed",
             about="caps 0x02 (no static) with a commitment and f_i both present.")

    # The link required at the responder: no offer, and a slot.
    def add_require(name, side, msg1, code):
        if side == "responder_require_link":
            expect_refusal(code, lambda: require_link(responder_open(LINK_ID, SK_SR, RID, msg1)))
        else:
            expect_refusal(code, lambda: responder_answer_link(
                responder_open(LINK_ID, SK_SR, RID, msg1), PK_SI, mctx["f_r"], mctx["r2"], mctx["r3"]))
        refusals.append({"name": name, "base": "link_mutual_in_step", "side": side,
                         "msg1": hx(msg1), "error": code})

    _, plain_m1 = initiator_start(LINK_ID, PK_SR, RID, IID, PK_SI, None, mctx["e_seed"], mctx["r1"])
    add_require("link_required_at_responder", "responder_require_link", plain_m1, "link_required")
    add_require("link_required_at_responder_answer_link", "responder_answer_link", plain_m1, "link_required")

    # msg4 and msg5.
    p = bytes.fromhex(mcase["proof_i"])

    def add_proof(name, side, msg, code):
        ty = MSG4 if side == "parse_msg4" else MSG5
        expect_refusal(code, lambda: parse_proof_msg(msg, ty))
        refusals.append({"name": name, "side": side, "msg": hx(msg), "error": code})

    for side, ty, other in (("parse_msg4", MSG4, MSG5), ("parse_msg5", MSG5, MSG4)):
        tag = "msg4" if ty == MSG4 else "msg5"
        add_proof(f"{tag}_wrong_type", side, bytes([other]) + p, "message_type")
        add_proof(f"{tag}_type_msg2", side, b"\x02" + p, "message_type")
        add_proof(f"{tag}_truncated", side, bytes([ty]) + p[:31], "truncated")
        add_proof(f"{tag}_type_only", side, bytes([ty]), "truncated")
        add_proof(f"{tag}_empty", side, b"", "truncated")
        add_proof(f"{tag}_trailing", side, bytes([ty]) + p + b"\x00", "trailing_bytes")

    # CTKC with a link is under k_conf_l, not the k_conf of the schedule without it.
    plain_conf = hkdf_expand(mctx["prk"], T.L_CONF + mctx["bnd"], 32)
    wrong_ctkc = ctkc_of(plain_conf, mctx["h3"])
    expect_refusal("ctkc_mismatch", lambda: T.check_ctkc(wrong_ctkc, mctx["keys"]["k_conf"], mctx["h3"]))
    refusals.append({
        "name": "link_ctkc_under_plain_k_conf", "base": "link_mutual_in_step",
        "side": "responder_confirm", "ctkc": hx(wrong_ctkc), "error": "ctkc_mismatch",
        "about": "CTKC made with the k_conf of the schedule without a link.",
    })
    refusals.append({
        "name": "link_promotion_plain_rule_ctkc", "base": "link_first_contact_in_step",
        "side": "responder_confirm_promotion", "ctkc": hx(ctkc_p_plain), "error": "ctkc_mismatch",
        "about": "CTKC' made by the promotion rule without a link, over the link's keys.",
    })
    refusals.append({
        "name": "link_promotion_no_static", "base": "link_no_static_in_step",
        "side": "initiator_on_promote", "msg3": hx(msg3), "error": "not_promotable",
        "about": "A link whose initiator has no static is never promoted.",
    })
    refusals.append({
        "name": "link_promotion_of_mutual", "base": "link_mutual_in_step",
        "side": "responder_promote", "promote_static_seed": hx(SK_SI),
        "promote_encaps_rand": hx(ct3p_rand), "error": "not_promotable",
    })

    doc = {
        "description": (
            "CTKX v2 with the hardened link (FSD/FSD-009_HARDENED_LINK.md §4; "
            "docs/TRANSIT_HANDSHAKE_V2.md). Generated by gen_link.py from the FSD, independently "
            "of the Rust, over gen.py's X-Wing and HKDF and ../link/gen.py's model of the session "
            "part. All lengths big-endian; key ids are UTF-8 bytes; link states are the 78 bytes "
            "of FSD-009 §3.4."
        ),
        "spec": "FSD/FSD-009_HARDENED_LINK.md §4",
        "suite": T.SUITE.decode(),
        "self_check": {
            "xwing_draft_11_cases": n_xwing,
            "hkdf_rfc5869": ["A.1", "A.3"],
            "fsd_009_10_1": True,
            "no_offer_matches_transit_ctkx_v2_v1": n_v1,
        },
        "traded_value": hx(V0),
        "sizes": sizes,
        "handshakes": handshakes,
        "promotions": promotions,
        "reports": reports,
        "framing": framing,
        "refusals": refusals,
    }
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    assert len(text) < 1_000_000, len(text)
    with open(OUT, "w") as f:
        f.write(text)
    print(
        f"wrote {OUT}: {len(text)} bytes, {len(handshakes)} handshakes, {len(promotions)} promotion, "
        f"{len(reports)} reports, {len(framing)} framing, {len(refusals)} refusals",
        file=sys.stderr,
    )


def _plain_answer(ctx):
    """The responder of `ctx` with no slot: it answers the offer as CTKX v2."""
    _, m1 = initiator_start(LINK_ID, PK_SR, RID, ctx["iid"], ctx["pk_si"], ctx["f_i"], ctx["e_seed"], ctx["r1"])
    opened = responder_open(LINK_ID, SK_SR, RID, m1)
    st, m2 = responder_answer(opened, ctx["pk_si"], ctx["r2"], ctx["r3"])
    assert st["report"] == "offered_not_answered"
    return m2


if __name__ == "__main__":
    main()
