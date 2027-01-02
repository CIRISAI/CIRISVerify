# gen_disclosures_v1.py: known answers for the disclosures presented beside a row statement (CC 2.6.1.10, SD-CWT): a
# disclosed member is not one its map already holds, and two disclosures never put one member into one map. Two
# digests of one member in one signed map are two readings of one row; a reader that is shown both refuses them.
# Shown one, it cannot tell. Helpers are gen_key_of_iss_v8.py's, copied: its own CBOR deterministic encoder,
# dilithium-py (FIPS 204, deterministic) and pyca/cryptography (Ed25519). Shares no code with verify.
# Run: python3 -I gen_disclosures_v1.py OUTDIR  (writes disclosures_v1.json).
import base64, hashlib, json, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as ser
from dilithium_py.ml_dsa import ML_DSA_65

PREFIX = b"CompositeAlgorithmSignatures2025"
LABEL = b"COMPSIG-MLDSA65-Ed25519-SHA512"


class Tag:
    def __init__(self, n, v): self.n, self.v = n, v


class Simple:
    def __init__(self, n): self.n = n


def head(major, n):
    m = major << 5
    if n < 24: return bytes([m | n])
    for ai, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size): return bytes([m | ai]) + n.to_bytes(size, "big")
    raise ValueError(n)


def enc(v):
    if v is None: return b"\xf6"
    if v is True: return b"\xf5"
    if v is False: return b"\xf4"
    if isinstance(v, int): return head(0, v) if v >= 0 else head(1, -1 - v)
    if isinstance(v, bytes): return head(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode(); return head(3, len(b)) + b
    if isinstance(v, list): return head(4, len(v)) + b"".join(enc(x) for x in v)
    if isinstance(v, dict):
        items = sorted((enc(k), enc(x)) for k, x in v.items())
        assert len({k for k, _ in items}) == len(items)
        return head(5, len(items)) + b"".join(k + x for k, x in items)
    if isinstance(v, Tag): return head(6, v.n) + enc(v.v)
    if isinstance(v, Simple): return bytes([0xf8, v.n]) if v.n >= 32 else bytes([0xe0 | v.n])
    raise TypeError(v)


class Key:
    def __init__(self, n):
        self.seed = n
        self.ml_seed, self.ed_seed = bytes([n]) * 32, bytes([(n + 100) % 256]) * 32
        self.ml_pk, self.ml_sk = ML_DSA_65.key_derive(self.ml_seed)
        ed = Ed25519PrivateKey.from_private_bytes(self.ed_seed)
        self.ed = ed
        self.pub = self.ml_pk + ed.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
        assert len(self.pub) == 1984
        self.kid = hashlib.sha256(enc({1: 7, 3: -70100, -1: self.pub})).digest()
        self.iss = "urn:ietf:params:oauth:ckt:sha-256:" + base64.urlsafe_b64encode(self.kid).rstrip(b"=").decode()

    def sign(self, m):
        mp = PREFIX + LABEL + b"\x00" + hashlib.sha512(m).digest()
        s = ML_DSA_65.sign(self.ml_sk, mp, ctx=LABEL, deterministic=True) + self.ed.sign(mp)
        assert len(s) == 3373
        return s


def statement(k, iss, sub, family, payload, rtype="scores", by=None, unprotected=None):
    """A row statement naming k as its signer with the CWT iss `iss` (an identity reference). It is signed by k, or
    by the key `by` where one is given: then k did not sign it. `unprotected` is what a relay put in the header no
    signature covers."""
    claims = {1: iss, 2: sub, 6: payload["asserted_at"] // 1000, -70003: 2}
    if "valid_until" in payload: claims[4] = payload["valid_until"] // 1000
    prot = {1: -70100, 3: "application/vnd.ciris.row+cbor", 4: k.kid, 15: claims, 16: "ceg-row/2",
            -70001: rtype, -70002: family}
    pb, plb = enc(prot), enc(payload)
    sig = (by or k).sign(enc(["Signature1", pb, b"", plb]))
    return enc(Tag(18, [pb, unprotected or {}, plb, sig]))


T0 = 1763200000000
FAM = "evidence:.suite:.kind:.cell:.prefix"
A = Key(90)
cases = []


def disclosure(salt, value, key=None):
    """A disclosure's bytes and the digest that stands for it: [salt, value, key], or [salt, value] of an element."""
    b = enc([bytes([salt]) * 16, value] + ([key] if key is not None else []))
    return b, hashlib.sha256(b).digest()


def blind(*digests): return {Simple(59): list(digests)}


def case(cid, desc, members, shown, expect):
    p = dict(author=A.iss, asserted_at=T0, cohort_scope="self", **members)
    st = statement(A, A.iss, "subject-1", FAM, p, unprotected={17: list(shown)} if shown else None)
    cases.append({"id": cid, "description": desc, "statement_hex": st.hex(), "disclosures": len(shown),
                  "expect": expect})


NO = "invalid:disclosure_unmatched"
one_b, one_d = disclosure(1, "first reading", "note")
two_b, two_d = disclosure(2, "second reading", "note")
oth_b, oth_d = disclosure(3, 7, "other")
twice = {"body": blind(one_d, two_d)}
case("two_members", "Two members of one map, both shown.", {"body": blind(one_d, oth_d)}, [one_b, oth_b], "valid")
case("one_member_twice", "Two digests of the member `note` in one map, both shown.", twice, [one_b, two_b], NO)
case("one_member_twice_other_order", "The same, shown in the other order.", twice, [two_b, one_b], NO)
case("one_member_twice_first_shown", "The same row with one of them shown: the other may be any member, as far as "
     "a reader can tell.", twice, [one_b], "valid")
case("one_member_twice_second_shown", "The same with the other shown.", twice, [two_b], "valid")
case("one_member_twice_none_shown", "The same with none shown.", twice, [], "valid")
case("member_already_in_the_clear", "The map carries `note` in the clear and a disclosure of `note`.",
     {"more": dict(blind(one_d), note="in the clear")}, [one_b], NO)
case("one_name_in_two_maps", "`note` of two maps is two members.", {"body": blind(one_d), "more": blind(two_d)},
     [one_b, two_b], "valid")
map_b, map_d = disclosure(4, blind(one_d, two_d), "inner")
case("one_member_twice_in_a_disclosed_map", "The map that carries the two digests is itself disclosed, and shown "
     "last.", {"body": blind(map_d)}, [one_b, two_b, map_b], NO)
case("disclosed_map_one_shown", "The same with one of the two shown.", {"body": blind(map_d)}, [two_b, map_b],
     "valid")

assert len({c["id"] for c in cases}) == len(cases)
DESC = ("Known answers for the disclosures presented beside a row statement (CC 2.6.1.10). statement_hex: the whole "
        "COSE_Sign1, its disclosures in the unprotected header (label 17). expect: valid, or invalid:<fault>. Every "
        "statement is signed by key_hex, which the reader holds. Key from seeds: ML-DSA-65 seed [90]*32, Ed25519 "
        "seed [190]*32.")
text = json.dumps({"description": DESC, "generator": "gen_disclosures_v1.py", "key_hex": A.pub.hex(),
                   "cases": cases}, indent=1) + "\n"
assert len(text) < 1_000_000
with open(f"{sys.argv[1]}/disclosures_v1.json", "w") as f:
    f.write(text)
print(len(cases), "cases,", len(text), "bytes", file=sys.stderr)
