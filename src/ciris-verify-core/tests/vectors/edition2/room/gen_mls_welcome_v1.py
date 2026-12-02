"""Independent known answers for the MLS Welcome seal (CIRISConstitution
v1.0-rc23-pre12 8bf8e0d, CC 5.4.4; CC's rulings of 2026-12-02).

HPKE mode_base, X-Wing (draft-11, kem 0x647a) / HKDF-SHA256 / AES-256-GCM.
info    = CDE([ "CEG-mls-welcome/2", group_id (bstr, 32), joiner (text) ])
aad     = the cited Commit's row id: its 32 digest bytes alone
message = CDE([ enc (bstr, 1120), ct (bstr) ])
The joiner's static key is X-Wing keygen from its 32-byte seed.

X-Wing and RFC 9180 are written out here (as in gen_private_room_v1.py) and
self-checked against the vendored mode_base vector; CBOR is written out.
Refusals each change one input of a case; the Welcome must not open
(`mls_welcome_unopened`, concludes nothing at the joiner).
"""
import hashlib, hmac, json, os
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization
from kyber_py.ml_kem import ML_KEM_768

here = os.path.dirname(os.path.abspath(__file__))
XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")
def x25519(k, u): return X25519PrivateKey.from_private_bytes(k).exchange(X25519PublicKey.from_public_bytes(u))
def x25519_base(k):
    return X25519PrivateKey.from_private_bytes(k).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
def xw_expand(sk):
    e = hashlib.shake_256(sk).digest(96)
    pk_m, sk_m = ML_KEM_768._keygen_internal(e[0:32], e[32:64])
    return sk_m, e[64:96], pk_m, x25519_base(e[64:96])
def xw_comb(ss_m, ss_x, ct_x, pk_x): return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest()
def xw_pk(sk):
    _, _, pk_m, pk_x = xw_expand(sk)
    return pk_m + pk_x
def xw_encaps(pk, eseed):
    assert len(pk) == 1216 and len(eseed) == 64
    pk_m, pk_x = pk[:1184], pk[1184:]
    ct_x = x25519_base(eseed[32:])
    ss_m, ct_m = ML_KEM_768._encaps_internal(pk_m, eseed[:32])
    return ct_m + ct_x, xw_comb(ss_m, x25519(eseed[32:], pk_x), ct_x, pk_x)
def xw_decaps(sk, ct):
    sk_m, sk_x, _, pk_x = xw_expand(sk)
    return xw_comb(ML_KEM_768._decaps_internal(sk_m, ct[:1088]), x25519(sk_x, ct[1088:]), ct[1088:], pk_x)

# ---------------------------------------------------------------- HPKE (RFC 9180), suite 0x647a / 0x0001 / 0x0002
SUITE = b"HPKE" + bytes.fromhex("647a00010002")
def hk_extract(salt, ikm): return hmac.new(salt or bytes(32), ikm, hashlib.sha256).digest()
def hk_expand(prk, info, n):
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest(); out += t; i += 1
    return out[:n]
def lextract(salt, label, ikm): return hk_extract(salt, b"HPKE-v1" + SUITE + label + ikm)
def lexpand(prk, label, info, n): return hk_expand(prk, n.to_bytes(2, "big") + b"HPKE-v1" + SUITE + label + info, n)
def key_schedule(mode, ss, info, psk=b"", psk_id=b""):
    ctx = bytes([mode]) + lextract(b"", b"psk_id_hash", psk_id) + lextract(b"", b"info_hash", info)
    secret = lextract(ss, b"secret", psk)
    return lexpand(secret, b"key", ctx, 32), lexpand(secret, b"base_nonce", ctx, 12)
def hpke_seal(mode, pk, eseed, info, aad, pt, psk=b"", psk_id=b""):
    enc_, ss = xw_encaps(pk, eseed)
    key, nonce = key_schedule(mode, ss, info, psk, psk_id)
    return enc_, AESGCM(key).encrypt(nonce, pt, aad)
BASE, PSK = 0, 1

with open(os.path.join(here, "..", "..", "..", "..", "..", "ciris-crypto", "tests", "vectors", "xwing",
                       "hpke_xwing_aes256gcm.json")) as f:
    for v in json.load(f):
        h = lambda k: bytes.fromhex(v[k])
        assert xw_pk(h("skRm")) == h("pkRm")
        e_, c_ = hpke_seal(BASE, h("pkRm"), h("ikmE"), h("info"), h("aad"), h("pt"))
        assert e_ == h("enc") and c_ == h("ct"), "HPKE self-check against the vendored mode_base vector"

def head(major, n):
    if n < 24: return bytes([major << 5 | n])
    if n < 256: return bytes([major << 5 | 24, n])
    if n < 65536: return bytes([major << 5 | 25]) + n.to_bytes(2, "big")
    return bytes([major << 5 | 26]) + n.to_bytes(4, "big")
def enc(v):
    if isinstance(v, bytes): return head(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode(); return head(3, len(b)) + b
    if isinstance(v, list): return head(4, len(v)) + b"".join(enc(x) for x in v)
    raise TypeError(type(v))

def case(cid, desc, seed, group, joiner, commit, eseed, welcome):
    pk = xw_pk(seed)
    info = enc(["CEG-mls-welcome/2", group, joiner])
    e, c = hpke_seal(BASE, pk, eseed, info, commit, welcome)
    msg = enc([e, c])
    assert xw_decaps(seed, e) == xw_encaps(pk, eseed)[1]
    return {"id": cid, "description": desc, "joiner_seed_hex": seed.hex(), "joiner_pk_hex": pk.hex(),
            "group_id_hex": group.hex(), "joiner": joiner, "commit_row_id_hex": commit.hex(),
            "eseed_hex": eseed.hex(), "welcome_hex": welcome.hex(), "info_hex": info.hex(),
            "message_hex": msg.hex()}

J1 = "urn:ietf:params:oauth:ckt:sha-256:" + "J" * 43
cases = [
    case("chat_group", "A chat group's Welcome.", bytes([3]) * 32, bytes([8]) * 32, J1,
         bytes([9]) * 32, bytes(range(64)), b"an MLS Welcome"),
    case("call_group_long", "A call group's Welcome, a longer body.", bytes([4]) * 32, bytes(range(32)),
         "urn:ietf:params:oauth:ckt:sha-256:" + "K" * 43, bytes(range(32, 64)), bytes(range(100, 164)),
         bytes(range(256)) * 3),
]
refusals = [
    {"id": "other_group", "base": "chat_group", "group_id_hex": (bytes([7]) * 32).hex()},
    {"id": "other_joiner", "base": "chat_group", "joiner": "urn:ietf:params:oauth:ckt:sha-256:" + "L" * 43},
    {"id": "other_commit", "base": "chat_group", "commit_row_id_hex": (bytes([1]) * 32).hex()},
    {"id": "other_key", "base": "chat_group", "joiner_seed_hex": (bytes([5]) * 32).hex()},
    {"id": "ct_flipped", "base": "chat_group",
     "message_hex": cases[0]["message_hex"][:-2] + format(int(cases[0]["message_hex"][-2:], 16) ^ 1, "02x")},
    {"id": "enc_short", "base": "chat_group",
     "message_hex": enc([bytes(1119), bytes.fromhex(cases[0]["message_hex"])[-30:]]).hex()},
    {"id": "not_an_array", "base": "chat_group", "message_hex": "80"},
]
doc = {"description": "MLS Welcome seal known answers (CC 5.4.4)", "cc": "v1.0-rc23-pre12 8bf8e0d, CC 5.4.4",
       "generator": "gen_mls_welcome_v1.py", "cases": cases, "refusals": refusals}
out = os.path.join(here, "mls_welcome_v1.json")
with open(out, "w") as f:
    json.dump(doc, f, indent=2, sort_keys=True); f.write("\n")
print(out, len(cases), len(refusals))
