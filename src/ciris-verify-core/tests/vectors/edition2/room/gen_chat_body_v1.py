"""Independent known answers for the chat body seal of a private room
(CIRISConstitution v1.0-rc23-pre12 8bf8e0d, CC 3.1.3.2).

key  = HKDF-SHA256(ikm = room key (32), salt = empty,
                   info = CDE(["CEG-chat-key/1", room, author, kid]), L = 32)
aad  = CDE(["CEG-chat-body/1", room, author, minter, epoch, family])
seal = AES-256-GCM, 12-byte nonce; sealed = nonce || ct || tag(16)

CBOR written out here (no CBOR library); HKDF and AES-GCM from `cryptography`.
Case `edge_v47` is CIRISEdge v47.0.0's `the_chat_body_suite_has_this_known_answer`
(src/rooms/keys.rs), whose four values this script checks it reproduces.
"""
import json, os, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

def head(major, n):
    if n < 24: return bytes([major << 5 | n])
    if n < 256: return bytes([major << 5 | 24, n])
    if n < 65536: return bytes([major << 5 | 25]) + n.to_bytes(2, "big")
    if n < 2**32: return bytes([major << 5 | 26]) + n.to_bytes(4, "big")
    return bytes([major << 5 | 27]) + n.to_bytes(8, "big")

def enc(v):
    if isinstance(v, bool): raise TypeError
    if isinstance(v, int): return head(0, v)
    if isinstance(v, bytes): return head(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode(); return head(3, len(b)) + b
    if isinstance(v, list): return head(4, len(v)) + b"".join(enc(x) for x in v)
    raise TypeError(type(v))

def case(cid, desc, ikm, room, author, kid, minter, epoch, family, nonce, pt):
    info = enc(["CEG-chat-key/1", room, author, kid])
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(ikm)
    aad = enc(["CEG-chat-body/1", room, author, minter, epoch, family])
    sealed = nonce + AESGCM(key).encrypt(nonce, pt, aad)
    return {"id": cid, "description": desc, "room_key_hex": ikm.hex(), "room": room,
            "author": author, "kid_hex": kid.hex(), "minter": minter, "epoch": epoch,
            "family": family, "nonce_hex": nonce.hex(), "plaintext_hex": pt.hex(),
            "key_info_hex": info.hex(), "content_key_hex": key.hex(), "aad_hex": aad.hex(),
            "sealed_hex": sealed.hex()}

seq = lambda a, n: bytes(range(a, a + n))
cases = [
    case("edge_v47", "CIRISEdge v47.0.0's known answer, byte for byte.",
         seq(0, 32), "room-group-id-1", "alice@example", seq(0x40, 32), "bob@example", 7,
         "chat-message", seq(0xA0, 12), b"hello"),
    case("group_and_identity_refs", "A room group id and identity references as they appear on a row; an empty body.",
         seq(0x10, 32), "group-" + "A" * 43, "urn:ietf:params:oauth:ckt:sha-256:" + "B" * 43,
         seq(0x60, 32), "urn:ietf:params:oauth:ckt:sha-256:" + "C" * 43, 0, "chat:.",
         seq(0x01, 12), b""),
    case("large_epoch", "An epoch past 2^32 (CBOR 8-byte head) and a longer body.",
         seq(0x20, 32), "group-room", "author", seq(0x00, 32), "minter", 2**40 + 5,
         "chat:.", seq(0xF0, 12), bytes(range(256)) * 2),
]
want = {
    "key_info_hex": "846e4345472d636861742d6b65792f316f726f6f6d2d67726f75702d69642d316d616c696365406578616d706c655820404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
    "content_key_hex": "dd36cded45e4b374048de7157321cf8a844e0e9fb697e4225dd6c735ee76173a",
    "aad_hex": "866f4345472d636861742d626f64792f316f726f6f6d2d67726f75702d69642d316d616c696365406578616d706c656b626f62406578616d706c65076c636861742d6d657373616765",
    "sealed_hex": "a0a1a2a3a4a5a6a7a8a9aaabfc7c7304890c799dc7add76196d467bdcedf10c8f2",
}
for k, v in want.items():
    assert cases[0][k] == v, (k, cases[0][k])
# Refusals: each mutates one input of the first case; the body must not open.
refusals = [
    {"id": "other_family", "base": "edge_v47", "family": "chat:."},
    {"id": "other_epoch", "base": "edge_v47", "epoch": 8},
    {"id": "other_minter", "base": "edge_v47", "minter": "carol@example"},
    {"id": "other_author", "base": "edge_v47", "author": "carol@example"},
    {"id": "other_kid", "base": "edge_v47", "kid_hex": seq(0x41, 32).hex()},
    {"id": "other_room_key", "base": "edge_v47", "room_key_hex": seq(1, 32).hex()},
    {"id": "tag_flipped", "base": "edge_v47", "sealed_hex": want["sealed_hex"][:-2] + "f3"},
    {"id": "truncated", "base": "edge_v47", "sealed_hex": want["sealed_hex"][:2 * 27]},
]
doc = {"description": __doc__.strip().splitlines()[0], "cc": "v1.0-rc23-pre12 8bf8e0d, CC 3.1.3.2",
       "generator": "gen_chat_body_v1.py", "cases": cases, "refusals": refusals}
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "chat_body_v1.json")
with open(out, "w") as f:
    json.dump(doc, f, indent=2, sort_keys=True); f.write("\n")
print(out, len(cases), len(refusals))
