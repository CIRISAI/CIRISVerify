# gen_key_of_iss_v8.py: known answers for what a reader concludes from a held statement that the key it names did not
# sign, and from one whose unprotected header was spoiled (CC 2.6.1.8 steps 6 to 8, CC 2.6.1.7, CC 2.4.1.1, CC
# 2.6.1.1).
#   - Anyone can write a statement that names another's key as its signer. Where its signature fails, it is not that
#     key's voice: nothing is refused by it, and the reader waits where it would if the statement were not held.
#   - What the key did sign and is at fault refuses, as before.
#   - The unprotected header is never signed and no rule reads it. So what stands there neither spoils a record, a
#     voice or a key's revocation, nor takes its effect away.
# Every case is new; key_of_iss_v7.json and its pool files stay byte-identical and are still replayed. Helpers are
# gen_key_of_iss_v7.py's, copied: its own CBOR deterministic encoder, dilithium-py (FIPS 204, deterministic) and
# pyca/cryptography (Ed25519). Shares no code with verify.
# Run: python3 -I gen_key_of_iss_v8.py OUTDIR  (writes key_of_iss_v8.json and its pool files, under 1000 KB each).
import base64, hashlib, json, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as ser
from dilithium_py.ml_dsa import ML_DSA_65

PREFIX = b"CompositeAlgorithmSignatures2025"
LABEL = b"COMPSIG-MLDSA65-Ed25519-SHA512"


class Tag:
    def __init__(self, n, v): self.n, self.v = n, v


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


def row_id(rtype, family, sub, author, payload):
    return hashlib.sha256(enc(["CEG-row/2", rtype, family, sub, author, enc(payload)])).digest()


def rref(d): return [2, [-16, d]]


FAM = "evidence:.suite:.kind:.cell:.prefix"
KR = "key:record"
OCC = "identity:occurrence"
OREV = "identity:occurrence_revocation"
LP = "location_proof:.version"
T0 = 1763200000000
SELF = {"cohort_scope": "self"}
FED = {"cohort_scope": "federation"}   # CC 3.1 table (pre12 8bf8e0d): a key record is placed at federation


def group_ref(tag):
    return "group-" + base64.urlsafe_b64encode(hashlib.sha256(tag).digest()).rstrip(b"=").decode()


def krec(k, roles, t0=T0, target=None, until=None, placed=True):
    p = {"key": {1: 7, 3: -70100, -1: k.pub}, "identity_type": sorted(roles, key=enc), "asserted_at": t0}
    if placed: p.update(FED)
    if until is not None: p["valid_until"] = until
    if target is not None: p["refs"] = {"target": rref(target)}
    return p


class Row:
    """A row of `family` about `sub`: payload, row id, statements over it."""
    def __init__(self, family, sub, payload, author=None):
        self.family, self.sub, self.payload = family, sub, payload
        self.id = row_id("scores", family, sub, author, payload)

    def by(self, signer, iss, **how):
        return statement(signer, iss.iss, self.sub, self.family, self.payload, **how).hex()


def rec_row(k, roles=("user",), t0=T0, target=None, until=None, placed=True):
    return Row(KR, k.iss, krec(k, list(roles), t0, target, until, placed))


OWN = "ownership:.relation:.target_kind:.version"
TRACE = "trace:.form:.version"
END = T0 + 10_000_000


class Row6:
    """A row of `family` about `sub`, of row type `rtype`: payload, row id, statements over it."""
    def __init__(self, family, sub, payload, author=None, rtype="scores"):
        self.family, self.sub, self.payload, self.rtype = family, sub, payload, rtype
        self.id = row_id(rtype, family, sub, author, payload)

    def by(self, signer, iss, **how):
        return statement(signer, iss.iss, self.sub, self.family, self.payload, rtype=self.rtype, **how).hex()


def binding(owner, key, kind="agent", relation="responsible_party", t0=T0):
    """An owner-binding (CC 3.2): the owner's delegates_to row about the key it owns."""
    p = {"author": owner.iss, "dimension": f"ownership:{relation}:{kind}:v1", "delegation_purpose": "owner_binding",
         "asserted_at": t0, "cohort_scope": "federation"}
    return Row6(OWN, key.iss, p, author=owner.iss, rtype="delegates_to")


def occ(author, identity, key, device_class="agent", head=None, cites=None, t0=T0, until=None, scope=FED,
        extra=None):
    """An identity:occurrence of `identity` naming `key`, authored by `author` (CC 3.3.6)."""
    p = {"author": author.iss, "identity_key_id": identity.iss, "occurrence_key_id": key.iss, "asserted_at": t0}
    if device_class is not None: p["device_class"] = device_class
    if scope is not None: p.update(scope)
    refs = {}
    if head is not None: refs["head"] = rref(head)
    if cites is not None: refs["also"] = {"cites": sorted((rref(c) for c in cites), key=enc)}
    if refs: p["refs"] = refs
    if until is not None: p["valid_until"] = until
    if extra: p.update(extra)
    return Row6(OCC, key.iss, p, author=author.iss)


cases = []
POOL = {}   # every statement once, by the first 16 hex digits of its SHA-256; a case names its statements by these


def ref(st_hex):
    k = hashlib.sha256(bytes.fromhex(st_hex)).hexdigest()[:16]
    assert POOL.setdefault(k, st_hex) == st_hex
    return k


def case(cid, desc, signer, iss, expect, at=T0 + 100, records=(), occurrences=(), bindings=(), held_rows=(),
         revocations=(),
         payload=None, family=FAM, sub="subject-1", waiting_on=None, waiting_kid=None, waiting_all=None):
    p = payload if payload is not None else dict(SELF, asserted_at=at, author=iss.iss)
    c = {"id": cid, "section": "signed", "description": desc, "level": "statement", "directory": "records",
         "statement": ref(statement(signer, iss.iss, sub, family, p).hex()), "expect": expect,
         "records": [ref(x) for x in records], "occurrences": [ref(x) for x in occurrences],
         "bindings": [ref(x) for x in bindings], "held_rows": [ref(x) for x in held_rows],
         "revocations": [ref(x) for x in revocations]}
    if waiting_on is not None: c["waiting_on_hex"] = waiting_on.hex()
    if waiting_kid is not None: c["waiting_kid_hex"] = waiting_kid.hex()
    if waiting_all is not None: c["waiting_all"] = waiting_all
    cases.append(c)


# Keys. A: a person's first key (its identity). B: the key A rotated to. C: another person. D: A's second device.
# O: an owner. G: an agent's first key. K: a key O adds to G. X: a stranger, who signs what names others.
A, B, C, D, O, G, K, X = (Key(n) for n in range(80, 88))
SPOILED = {"a_text_label": {"x": 1}, "an_empty_disclosure_set": {17: []}, "a_disclosure_of_nothing":
           {17: [enc([b"\x00" * 16, 1, "note"])]}, "an_unknown_label": {99: b"junk"}}

rA, rB0, rC, rD, rO = (rec_row(k) for k in (A, B, C, D, O))
recA, recC, recD, recO = rA.by(A, A), rC.by(C, C), rD.by(D, D), rO.by(O, O)

# ---- a key's own record ----------------------------------------------------------------------------------------
case("own_record", "A's record, signed by A: A's statement reads Valid.", A, A, "valid", records=[recA])
case("own_record_a_stranger_signed", "The only record held of A names A as its signer, and X signed it. A has no "
     "voice here: its statement waits on the key, as with no record held.", A, A, "waiting:kid",
     records=[rA.by(A, A, by=X)], waiting_on=A.kid, waiting_all=["kid"])
case("own_record_a_stranger_signed_beside_another_keys_voice", "The same, with C's own signature over the same row "
     "held too. A record only another key signed makes A live nowhere: waits on A's voice over it.", A, A,
     "waiting:voice", records=[rA.by(A, A, by=X), rA.by(C, A)], waiting_on=rA.id, waiting_kid=A.kid,
     waiting_all=["voice"])
case("forged_record_beside_the_true_one", "A's record as A signed it and a copy X signed: the copy changes nothing.",
     A, A, "valid", records=[rA.by(A, A, by=X), recA])
rA_bad = Row(KR, A.iss, krec(A, ["user"], until=T0 - 1))
case("own_record_at_fault", "A signed a record whose valid_until is not after its asserted_at. What A signed and is "
     "at fault refuses.", A, A, "invalid:key_not_valid", records=[rA_bad.by(A, A)])
case("record_at_fault_a_stranger_signed", "The same record, signed by X in A's name: no word of A's. Waits on the "
     "key.", A, A, "waiting:kid", records=[rA_bad.by(A, A, by=X)], waiting_on=A.kid, waiting_all=["kid"])
for name, um in SPOILED.items():
    case(f"own_record_relayed_with_{name}", "A's record as A signed it, held with something else in its "
         "unprotected header. No rule reads that header: A's statement reads Valid.", A, A, "valid",
         records=[rA.by(A, A, unprotected=um)])

# ---- a key's revocation of itself --------------------------------------------------------------------------------
REV = "key:revocation"
vA = Row6(REV, A.iss, dict(FED, author=A.iss, asserted_at=T0 + 50, revoked_after=T0 + 60), author=A.iss)
case("own_revocation", "A revoked itself from T0+60, and its statement is of T0+100.", A, A,
     "invalid:kid_not_of_iss:statement_after_revocation", records=[recA], revocations=[vA.by(A, A)])
case("revocation_a_stranger_signed", "A revocation that names A as its signer, and X signed it: no word of A's.",
     A, A, "valid", records=[recA], revocations=[vA.by(A, A, by=X)])
for name, um in SPOILED.items():
    case(f"own_revocation_relayed_with_{name}", "A's revocation as A signed it, held with something else in its "
         "unprotected header. It stands: whoever passes it on cannot take it back.", A, A,
         "invalid:kid_not_of_iss:statement_after_revocation", records=[recA],
         revocations=[vA.by(A, A, unprotected=um)])

# ---- a rotation: B's record names A's, by both keys --------------------------------------------------------------
rB = rec_row(B, t0=T0 + 10, target=rA.id)
b_own, b_prev = rB.by(B, A), rB.by(A, A)
case("rotation", "A rotated to B: B's record names A's, and both keys signed it. B signs as A.", B, A, "valid",
     records=[recA, b_own, b_prev])
case("rotation_predecessors_record_a_stranger_signed", "The record of A that B's names is held with X's signature "
     "only: waits on A's voice over it, as where it is not held.", B, A, "waiting:voice",
     records=[rA.by(A, A, by=X), b_own, b_prev], waiting_on=rA.id, waiting_kid=A.kid, waiting_all=["voice"])
case("rotation_predecessors_voice_a_stranger_signed", "A's voice over B's record is held with X's signature only: "
     "waits on A's voice.", B, A, "waiting:voice", records=[recA, b_own, rB.by(A, A, by=X)], waiting_on=rB.id,
     waiting_kid=A.kid, waiting_all=["voice"])
b_first = rB0.by(B, B)
case("rotation_new_keys_voice_a_stranger_signed", "B has a first record of its own. Its voice over the rotation is "
     "held with X's signature only: waits on B's voice.", B, A, "waiting:voice",
     records=[recA, b_first, rB.by(B, A, by=X), b_prev], waiting_on=rB.id, waiting_kid=B.kid, waiting_all=["voice"])
case("rotation_relayed_with_an_empty_disclosure_set", "Every statement of the rotation as it was signed, each with "
     "something else in its unprotected header: valid.", B, A, "valid",
     records=[rA.by(A, A, unprotected={17: []}), rB.by(B, A, unprotected={17: []}),
              rB.by(A, A, unprotected={17: []})])
rA_short = rec_row(A, until=T0 + 5)
rB_late = rec_row(B, t0=T0 + 10, target=rA_short.id)
late = [rB_late.by(B, A), rB_late.by(A, A)]
case("rotation_after_the_named_record_ended", "The record of A that B's names ended before the rotation. A signed "
     "it, so the rotation fails on what is held.", B, A, "invalid:kid_not_of_iss",
     records=[rA_short.by(A, A), recA] + late)
case("rotation_after_the_named_record_ended_a_stranger_signed", "The same with the ended record signed by X: waits "
     "on A's voice over it.", B, A, "waiting:voice", records=[rA_short.by(A, A, by=X), recA] + late,
     waiting_on=rA_short.id, waiting_kid=A.kid, waiting_all=["voice"])
case("rotation_from_a_record_under_another_identity", "A signed the named record under C's identity, so the record "
     "is not one of A's identity, and the rotation fails.", B, A, "invalid:kid_not_of_iss",
     records=[rA.by(A, C), b_own, b_prev])
case("rotation_from_a_record_under_another_identity_and_a_forged_one", "The same, and a copy under A's identity that "
     "X signed: no word of A's, so it does not mend the rotation.", B, A, "invalid:kid_not_of_iss",
     records=[rA.by(A, C), rA.by(A, A, by=X), b_own, b_prev])

# ---- an occurrence: A's roster binds D ---------------------------------------------------------------------------
oD = occ(A, A, D, device_class="phone", head=rA.id)
case("device", "A's roster binds D, by both voices. D signs as A.", D, A, "valid", records=[recA, recD],
     occurrences=[oD.by(A, A), oD.by(D, D)])
case("device_own_voice_a_stranger_signed", "D's voice over the row that binds it is held with X's signature only: "
     "waits on D's voice.", D, A, "waiting:voice", records=[recA, recD],
     occurrences=[oD.by(A, A), oD.by(D, D, by=X)], waiting_on=oD.id, waiting_kid=D.kid, waiting_all=["voice"])
case("device_identitys_voice_a_stranger_signed", "A's voice over the row is held with X's signature only: waits on "
     "A's voice.", D, A, "waiting:voice", records=[recA, recD],
     occurrences=[oD.by(A, A, by=X), oD.by(D, D)], waiting_on=oD.id, waiting_kid=A.kid, waiting_all=["voice"])
case("device_row_relayed_with_an_empty_disclosure_set", "Both voices as they were signed, with something else in "
     "the unprotected header: valid.", D, A, "valid", records=[recA, recD],
     occurrences=[oD.by(A, A, unprotected={17: []}), oD.by(D, D, unprotected={17: []})])

# ---- an owner's add to an agent ----------------------------------------------------------------------------------
rG, rK = rec_row(G, ["agent"], until=END), rec_row(K, ["agent"], until=END)
own = binding(O, G)
addK = occ(O, G, K, head=rG.id, cites=[own.id])
AGENT = dict(records=[recO, rG.by(G, G), rK.by(K, K)], occurrences=[addK.by(O, O), addK.by(K, K)])
case("agents_second_key", "O, G's owner, adds K to G. K signs as G.", K, G, "valid",
     bindings=[own.by(O, O), own.by(G, G)], **AGENT)
case("agents_binding_cosign_a_stranger_signed", "G's cosign of the binding the add cites is held with X's signature "
     "only: waits on G's voice.", K, G, "waiting:voice", bindings=[own.by(O, O), own.by(G, G, by=X)],
     waiting_on=own.id, waiting_kid=G.kid, waiting_all=["voice"], **AGENT)
case("agents_binding_relayed_with_an_empty_disclosure_set", "Both voices of the binding as they were signed, with "
     "something else in the unprotected header: valid.", K, G, "valid",
     bindings=[own.by(O, O, unprotected={17: []}), own.by(G, G, unprotected={17: []})], **AGENT)

assert len({c["id"] for c in cases}) == len(cases)
DESC = ("Known answers for what a reader concludes from a held statement the key it names did not sign, and from one "
        "whose unprotected header was spoiled (CC 2.6.1.8, CC 2.6.1.7, CC 2.4.1.1, CC 2.6.1.1): the first is no voice "
        "of that key and refuses nothing, and no rule reads the second's unprotected header. directory: records (key "
        "records, occurrences, owner-bindings, revocations, and held_rows, the rows the caller holds elsewhere). A "
        "case names its statements by reference; the pool files give each statement's bytes once (`statements`: "
        "reference to hex, the reference being the first 16 hex digits of the statement's SHA-256). expect: valid, "
        "waiting:{kid,voice}, or invalid:<token>[:<detail>]. waiting_all: every thing waited on, in order. Keys are "
        "from seeds: ML-DSA-65 seed [n]*32, Ed25519 seed [n+100]*32.")
outdir = sys.argv[1]
LIMIT = 600_000
chunks, cur, size = [], {}, 0
for k in sorted(POOL):
    n = len(POOL[k]) + 32
    if cur and size + n > LIMIT:
        chunks.append(cur); cur, size = {}, 0
    cur[k] = POOL[k]; size += n
chunks.append(cur)
pools = [f"key_of_iss_v8_pool_{i}.json" for i in range(len(chunks))]
doc = {"description": DESC, "generator": "gen_key_of_iss_v8.py", "pools": pools, "cases": cases}
files = [("key_of_iss_v8.json", doc)] + [
    (name, {"generator": "gen_key_of_iss_v8.py", "part": i, "statements": chunk})
    for i, (name, chunk) in enumerate(zip(pools, chunks))]
for name, d in files:
    text = json.dumps(d, indent=1) + "\n"
    assert len(text) < 1_000_000, (name, len(text))
    with open(f"{outdir}/{name}", "w") as f:
        f.write(text)
    print(name, len(text), file=sys.stderr)
print(len(cases), "cases,", len(POOL), "statements", file=sys.stderr)
