# Independent known answers for the HPKE DeriveKeyPair of X-Wing inside MLS ciphersuite 0x004D (CC 5.1, CC 5.4.4:
# X-Wing is the construction of draft-connolly-cfrg-xwing-kem revision 11).
#
#   X-Wing DeriveKeyPair (rev 11, section 5.6):  sk = SHAKE256(ikm, 32 bytes); pk = GenerateKeyPairDerand(sk)
#   expandDecapsulationKey (rev 11, 5.2):        e = SHAKE256(sk, 96 bytes); (pk_M, sk_M) = ML-KEM-768.KeyGen_internal(
#                                                 e[0:32], e[32:64]); sk_X = e[64:96]; pk = pk_M || X25519(sk_X, base)
#   MLS (RFC 9420 4, 7.4, 8):                    node_secret[n] = DeriveSecret(path_secret[n], "node")
#                                                 path_secret[n+1] = DeriveSecret(path_secret[n], "path")
#                                                 node key pair = KEM.DeriveKeyPair(node_secret[n])
#   DeriveSecret(s, L) = ExpandWithLabel(s, L, "", Nh); ExpandWithLabel(s, L, c, n) = HKDF-Expand-SHA256(s,
#   uint16(n) || opaque<V>("MLS 1.0 " || L) || opaque<V>(c), n); Nh = 32 (0x004D's hash is SHA-256, CC 5.4.3).
#
# Checked before anything is written: the three keygen vectors of draft revision 11's appendix C (seed -> pk), and
# RFC 9420's crypto-basics vectors for cipher suite 1 (SHA-256) for ExpandWithLabel and DeriveSecret. ML-KEM is
# kyber_py's, X25519 is pyca's. Shares no code with verify.
#   python3 -I gen_mls_xwing_derive_keypair_v1.py <draft-connolly-cfrg-xwing-kem-11.txt> <crypto-basics.json>
import hashlib, hmac, json, os, re, sys

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives import serialization
from kyber_py.ml_kem import ML_KEM_768

def x25519_base(k):
    return X25519PrivateKey.from_private_bytes(k).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
def expand_dk(sk):
    assert len(sk) == 32
    e = hashlib.shake_256(sk).digest(96)
    pk_m, _ = ML_KEM_768._keygen_internal(e[0:32], e[32:64])
    return pk_m + x25519_base(e[64:96])
def derive_key_pair(ikm):
    sk = hashlib.shake_256(ikm).digest(32)
    return sk, expand_dk(sk)

def varint(n):
    assert n < 1 << 30
    if n < 1 << 6: return bytes([n])
    if n < 1 << 14: return (n | 0x4000).to_bytes(2, "big")
    return (n | 0x80000000).to_bytes(4, "big")
def opaque(b): return varint(len(b)) + b
def hkdf_expand(prk, info, n):
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest(); out += t; i += 1
    return out[:n]
def kdf_label(label, context, n): return n.to_bytes(2, "big") + opaque(b"MLS 1.0 " + label) + opaque(context)
def expand_with_label(s, label, context, n): return hkdf_expand(s, kdf_label(label, context, n), n)
def derive_secret(s, label): return expand_with_label(s, label, b"", 32)

# ---------------------------------------------------------------- self-checks
draft, basics = sys.argv[1], sys.argv[2]
text = open(draft).read()
# Drop the page furniture (footer, form feed, running header, blank lines) that splits a hex block across pages.
text = "\n".join(l for l in text.splitlines()
                 if l.strip() and not re.match(r"(Connolly, et al\.|Internet-Draft)\s", l) and l.strip() != "\f") + "\n"
kats = re.findall(r"^seed\s+([0-9a-f]{64})\s*\nsk\s+[0-9a-f]+\s*\npk\s*\n((?:\s+[0-9a-f]+\n)+)", text, re.M)
assert len(kats) == 3, len(kats)
for seed, pk in kats:
    assert expand_dk(bytes.fromhex(seed)).hex() == re.sub(r"\s", "", pk), "draft rev 11 appendix C keygen"
cb = [c for c in json.load(open(basics)) if c["cipher_suite"] == 1][0]
ewl, ds = cb["expand_with_label"], cb["derive_secret"]
assert expand_with_label(bytes.fromhex(ewl["secret"]), ewl["label"].encode(), bytes.fromhex(ewl["context"]),
                         ewl["length"]).hex() == ewl["out"], "RFC 9420 crypto-basics ExpandWithLabel"
assert derive_secret(bytes.fromhex(ds["secret"]), ds["label"].encode()).hex() == ds["out"], \
    "RFC 9420 crypto-basics DeriveSecret"

# ---------------------------------------------------------------- cases
def kp(ikm):
    sk, pk = derive_key_pair(ikm)
    return {"ikm_hex": ikm.hex(), "seed_hex": sk.hex(), "pk_hex": pk.hex(),
            "pk_sha256_hex": hashlib.sha256(pk).hexdigest()}

derive = [dict(id=i, description=d, **kp(ikm)) for i, d, ikm in (
    ("ikm_32_zero", "32 zero bytes.", bytes(32)),
    ("ikm_32_count", "Bytes 0x00..0x1f, the length of an MLS node secret.", bytes(range(32))),
    ("ikm_empty", "Empty ikm: SHAKE256 of nothing.", b""),
    ("ikm_1", "One byte.", b"\x01"),
    ("ikm_64", "64 bytes 0x40..0x7f: an ikm longer than the seed.", bytes(range(64, 128))),
    ("ikm_136", "136 bytes, one SHAKE256 rate block.", bytes([0xa5]) * 136),
    ("ikm_137", "137 bytes, one past the rate block.", bytes([0xa5]) * 137),
)]
# A seed given straight to GenerateKeyPairDerand is not DeriveKeyPair: the pair below has ikm = seed, and the keys
# differ, so a stack that skips the SHAKE256(ikm, 32) step fails here.
s = bytes(range(32))
skip = {"seed_hex": s.hex(), "pk_of_seed_hex": expand_dk(s).hex(), "pk_of_derive_hex": derive_key_pair(s)[1].hex()}
assert skip["pk_of_seed_hex"] != skip["pk_of_derive_hex"]

def path(ps0, levels):
    out, ps = [], ps0
    for n in range(levels):
        ns = derive_secret(ps, b"node")
        sk, pk = derive_key_pair(ns)
        out.append({"level": n, "path_secret_hex": ps.hex(), "node_secret_hex": ns.hex(), "seed_hex": sk.hex(),
                    "pk_hex": pk.hex(), "pk_sha256_hex": hashlib.sha256(pk).hexdigest()})
        ps = derive_secret(ps, b"path")
    return out
mls = [{"id": i, "description": d, "path": path(ps0, n)} for i, d, ps0, n in (
    ("path_zero", "path_secret[0] 32 zero bytes, three levels.", bytes(32), 3),
    ("path_count", "path_secret[0] 0x00..0x1f, three levels.", bytes(range(32)), 3),
    ("path_ff", "path_secret[0] 32 bytes 0xff, one level.", bytes([0xff]) * 32, 1),
)]

out = {
    "description": "X-Wing DeriveKeyPair (draft-connolly-cfrg-xwing-kem revision 11, section 5.6) and the MLS "
                   "node key derivation under ciphersuite 0x004D (RFC 9420 sections 4, 7.4, 8; CC 5.1, CC 5.4.4). "
                   "Minted by gen_mls_xwing_derive_keypair_v1.py, independent of verify's code; checked against "
                   "the draft's appendix C keygen vectors and RFC 9420 crypto-basics (cipher suite 1).",
    "xwing_revision": 11,
    "kem_id": "0x647a",
    "mls_ciphersuite": "0x004D",
    "kdf": "HKDF-SHA256, Nh 32",
    "derive_key_pair": derive,
    "seed_is_not_ikm": skip,
    "mls_node_keys": mls,
}
dst = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mls_xwing_derive_keypair_v1.json")
with open(dst, "w") as f:
    json.dump(out, f, indent=1); f.write("\n")
print(dst, os.path.getsize(dst))
