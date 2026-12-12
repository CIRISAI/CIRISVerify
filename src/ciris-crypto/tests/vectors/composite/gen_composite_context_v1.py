# Independent known answers for the composite ML-DSA-65-Ed25519 under an application context (RFC 10073 §3), for the
# CEG MLS leaf signature (signature scheme 0xFE4D, context "CEG-mls-sign/1"; CIRISConstitution ruling M8', 2026-12-04).
# Written from RFC 10073's text with dilithium-py (FIPS 204, deterministic signing) and pyca/cryptography (Ed25519);
# shares no code with verify. Run with dilithium-py and cryptography installed:
#   python3 -I gen_composite_context_v1.py
import hashlib, json, os
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as ser
from dilithium_py.ml_dsa import ML_DSA_65

PREFIX, LABEL = b"CompositeAlgorithmSignatures2025", b"COMPSIG-MLDSA65-Ed25519-SHA512"
MLS = b"CEG-mls-sign/1"
assert len(MLS) == 14


def rep(ctx, m):
    assert len(ctx) <= 255
    return PREFIX + LABEL + bytes([len(ctx)]) + ctx + hashlib.sha512(m).digest()


cases = []
for cid, ml_seed, ed_seed, ctx, m in (
        ("mls_leaf", bytes([0x31]) * 32, bytes([0x32]) * 32, MLS, b"CEG MLS LeafNodeTBS known answer"),
        ("mls_leaf_empty_message", bytes([0x31]) * 32, bytes([0x32]) * 32, MLS, b""),
        ("empty_context_same_key", bytes([0x31]) * 32, bytes([0x32]) * 32, b"", b"CEG MLS LeafNodeTBS known answer")):
    ml_pk, ml_sk = ML_DSA_65.key_derive(ml_seed)
    ed = Ed25519PrivateKey.from_private_bytes(ed_seed)
    pk = ml_pk + ed.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    mp = rep(ctx, m)
    s = ML_DSA_65.sign(ml_sk, mp, ctx=LABEL, deterministic=True) + ed.sign(mp)
    assert len(pk) == 1984 and len(s) == 3373
    assert ML_DSA_65.verify(ml_pk, mp, s[:3309], ctx=LABEL)
    # A signature under one context is not one under another (the empty context included).
    other = rep(b"" if ctx else MLS, m)
    assert not ML_DSA_65.verify(ml_pk, other, s[:3309], ctx=LABEL)
    cases.append({"id": cid, "mldsa_seed_hex": ml_seed.hex(), "ed25519_seed_hex": ed_seed.hex(), "pk_hex": pk.hex(),
                  "ctx_hex": ctx.hex(), "m_hex": m.hex(), "m_prime_hex": mp.hex(), "s_hex": s.hex()})

out = {"_meta": {"generator": "gen_composite_context_v1.py",
                 "construction": "RFC 10073 §3: M' = Prefix || Label || len(ctx) || ctx || SHA-512(M); ML-DSA-65 signs "
                                 "M' with ctx = Label (deterministic), Ed25519 signs M'; s = mldsaSig || ed25519Sig.",
                 "mls_sign_context": MLS.decode(),
                 "expect": "each s verifies under its own ctx and under no other"},
       "cases": cases}
here = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(here, "composite_context_v1.json"), "w") as f:
    json.dump(out, f, indent=1, sort_keys=True)
    f.write("\n")
