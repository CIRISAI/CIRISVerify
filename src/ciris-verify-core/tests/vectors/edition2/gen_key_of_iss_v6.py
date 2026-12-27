# gen_key_of_iss_v6.py: known answers for the key check of CC 2.6.1.8 step 8 as CIRISConstitution rc25 (59a7f514)
# states it for an agent in several places (CC 3.3.6, CC 2.6.1.7, CC 3.2, CC 3.3.7, CC 2.6.1.4):
#   - an owner's add of a key to an agent: an identity:occurrence of class `agent` whose author is the agent's
#     owner; it binds where the reader holds the owner-binding it cites under refs.also.cites, that binding carrying
#     the owner's voice and the cosign of the agent's own key, and the occurrence its author's voice and the added
#     key's own; what is not held is waited on by name;
#   - an occurrence of class `agent` that a key of the agent authors adds no key, links nothing and refutes nothing;
#   - device_class is required only on a row that states cohort_scope `self` and carries no for_key_id;
#   - a key's kind: its own record, its own cosign of an owner-binding of kind node or agent, or its own statement
#     over an occurrence of class `agent` that names it, types it a machine's; a `user` or `accord_holder` record of
#     a machine's key gives no term and no role;
#   - a row refutes only what the key itself signed: a row that names a key and that the key did not sign refutes
#     nothing about it.
# Every case is new; key_of_iss_v5.json and its parts stay byte-identical and are still replayed.
# Helpers are gen_key_of_iss_v5.py's, copied: its own CBOR deterministic encoder (RFC 8949 4.2.1 bytewise key
# order), dilithium-py (FIPS 204, deterministic) and pyca/cryptography (Ed25519). Shares no code with verify.
# Run: python3 -I gen_key_of_iss_v6.py OUTDIR  (writes key_of_iss_v6.json, under 1000 KB a file).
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


def statement(k, iss, sub, family, payload, rtype="scores"):
    """A row statement signed by k with the CWT iss `iss` (an identity reference)."""
    claims = {1: iss, 2: sub, 6: payload["asserted_at"] // 1000, -70003: 2}
    if "valid_until" in payload: claims[4] = payload["valid_until"] // 1000
    prot = {1: -70100, 3: "application/vnd.ciris.row+cbor", 4: k.kid, 15: claims, 16: "ceg-row/2",
            -70001: rtype, -70002: family}
    pb, plb = enc(prot), enc(payload)
    sig = k.sign(enc(["Signature1", pb, b"", plb]))
    return enc(Tag(18, [pb, {}, plb, sig]))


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

    def by(self, signer, iss):
        return statement(signer, iss.iss, self.sub, self.family, self.payload).hex()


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

    def by(self, signer, iss):
        return statement(signer, iss.iss, self.sub, self.family, self.payload, rtype=self.rtype).hex()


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
         payload=None, family=FAM, sub="subject-1", waiting_on=None, waiting_kid=None, waiting_all=None):
    p = payload if payload is not None else dict(SELF, asserted_at=at, author=iss.iss)
    c = {"id": cid, "section": "rc25", "description": desc, "level": "statement", "directory": "records",
         "statement": ref(statement(signer, iss.iss, sub, family, p).hex()), "expect": expect,
         "records": [ref(x) for x in records], "occurrences": [ref(x) for x in occurrences],
         "bindings": [ref(x) for x in bindings], "held_rows": [ref(x) for x in held_rows]}
    if waiting_on is not None: c["waiting_on_hex"] = waiting_on.hex()
    if waiting_kid is not None: c["waiting_kid_hex"] = waiting_kid.hex()
    if waiting_all is not None: c["waiting_all"] = waiting_all
    cases.append(c)


# Keys. O: the agent's owner, a person. G: the agent's first key (its identity). K: a key the owner adds.
# P: another person. G2: another agent. S: a stranger. DO: a device of O. A: a person, D: a device of A.
O, G, K, P, G2, S, DO = Key(50), Key(51), Key(52), Key(53), Key(54), Key(55), Key(56)
KU, KN, KP, M, M2, K3 = Key(57), Key(58), Key(59), Key(60), Key(61), Key(62)
A, D = Key(1), Key(20)

rO, rP, rS, rA = (rec_row(k, ["user"]) for k in (O, P, S, A))
recO, recP, recS, recA = rO.by(O, O), rP.by(P, P), rS.by(S, S), rA.by(A, A)
rG = rec_row(G, ["agent"], until=END)
recG = rG.by(G, G)
rG2 = rec_row(G2, ["agent"], until=END)
recG2 = rG2.by(G2, G2)
rK = rec_row(K, ["agent"], until=END)
recK = rK.by(K, K)
rD = rec_row(D, ["user"])
recD = rD.by(D, D)
rDO = rec_row(DO, ["user"])
recDO = rDO.by(DO, DO)

B = binding(O, G)                       # O's binding of the agent G
B_owner, B_cosign = B.by(O, O), B.by(G, G)
add = occ(O, G, K, head=rG.id, cites=[B.id])      # O adds K to the agent
add_owner, add_own = add.by(O, O), add.by(K, K)
BASE = dict(records=[recO, recG, recK], bindings=[B_owner, B_cosign], occurrences=[add_owner, add_own])


def owner_add(cid, desc, expect, **over):
    kw = dict(BASE); kw.update(over)
    case(cid, desc, K, G, expect, **kw)


# ---- an owner's add of a key to an agent (CC 3.3.6, CC 2.6.1.7, CC 3.2) ---------------------------------------
owner_add("owner_add_binds", "O owns the agent G by a binding G cosigned. O's occurrence of class agent names G as "
          "identity and K as the key, G's first record under refs.head and the binding under refs.also.cites, and "
          "carries O's voice and K's own. K signs as G.", "valid")
owner_add("owner_add_binding_not_held", "The cited binding is not held: the statement waits on that row.",
          "waiting:row", bindings=[], waiting_on=B.id, waiting_all=["row"])
owner_add("owner_add_binding_lacks_cosign", "The binding is held with O's voice only. An owner's signature alone "
          "proves no authority over the agent (CC 3.2): the statement waits on the cosign of the agent's own key.",
          "waiting:voice", bindings=[B_owner], waiting_on=B.id, waiting_kid=G.kid, waiting_all=["voice"])
owner_add("owner_add_binding_lacks_owner_voice", "The binding is held with the agent's cosign only: waits on O's "
          "voice over it.", "waiting:voice", bindings=[B_cosign], waiting_on=B.id, waiting_kid=O.kid,
          waiting_all=["voice"])
owner_add("owner_add_lacks_owner_voice", "The occurrence is held with K's voice only: waits on O's voice over it.",
          "waiting:voice", occurrences=[add_own], waiting_on=add.id, waiting_kid=O.kid, waiting_all=["voice"])
owner_add("owner_add_lacks_possession", "The occurrence is held with O's voice only: waits on K's own voice.",
          "waiting:voice", occurrences=[add_owner], waiting_on=add.id, waiting_kid=K.kid, waiting_all=["voice"])
owner_add("owner_add_everything_missing_is_named", "The occurrence is held with K's voice only and the binding is "
          "not held: O's voice over the occurrence and the cited row are named together.", "waiting:voice",
          occurrences=[add_own], bindings=[], waiting_on=add.id, waiting_kid=O.kid, waiting_all=["voice", "row"])
owner_add("owner_add_owner_record_not_held", "O's key record is not held, so neither of O's voices can be read: "
          "waits on O's key, named once.", "waiting:kid", records=[recG, recK], waiting_on=O.kid,
          waiting_all=["kid"])
owner_add("owner_add_agent_record_not_held", "The agent's first key record is not held, so the reader cannot tell "
          "whether the identity is a machine's: waits on that key.", "waiting:kid", records=[recO, recK],
          waiting_on=G.kid, waiting_all=["kid"])
owner_add("owner_add_before_its_span", "A statement asserted before the occurrence's own instant: the row says "
          "nothing of it, and the statement waits on an occurrence that covers it.", "waiting:proof",
          at=T0 - 1, records=[recO, rec_row(G, ["agent"], t0=T0 - 10, until=END).by(G, G),
                              rec_row(K, ["agent"], t0=T0 - 10, until=END).by(K, K)])
add_end = occ(O, G, K, head=rG.id, cites=[B.id], until=T0 + 50)
owner_add("owner_add_ended", "The occurrence ends at T0+50; a statement at T0+100 waits on a covering one.",
          "waiting:covering", occurrences=[add_end.by(O, O), add_end.by(K, K)])
owner_add("owner_add_possession_under_agent_iss", "K's voice over the occurrence is signed under the agent's iss: "
          "no proof of possession, which is K's statement as itself. Waits on K's own voice.", "waiting:voice",
          occurrences=[add_owner, add.by(K, G)], waiting_on=add.id, waiting_kid=K.kid)
owner_add("owner_add_cosign_under_owner_iss", "The agent's key signed the binding under O's iss: no cosign, which "
          "is the agent's key signing as itself. Waits on the cosign.", "waiting:voice",
          bindings=[B_owner, B.by(G, O)], waiting_on=B.id, waiting_kid=G.kid)

# the owner's voice by a device of the owner
oDO = occ(O, O, DO, device_class="phone", head=rO.id)
owner_add("owner_add_signed_by_owners_device", "O's voice over the occurrence and over the binding is signed by "
          "DO, a device O's own roster binds (phone): DO signs as O, so both voices are O's.", "valid",
          records=[recO, recG, recK, recDO], bindings=[B.by(DO, O), B_cosign],
          occurrences=[add.by(DO, O), add_own, oDO.by(O, O), oDO.by(DO, DO)])
owner_add("owner_add_device_not_bound", "As above without the occurrence that binds DO to O: O's voices wait on "
          "the proof that DO is O's key.", "waiting:proof", records=[recO, recG, recK, recDO],
          bindings=[B.by(DO, O), B_cosign], occurrences=[add.by(DO, O), add_own], waiting_all=["proof"])

# what the row cites
X = hashlib.sha256(b"a row that is not held").digest()
EV = Row6(OREV, K.iss, dict(FED, author=O.iss, identity_key_id=G.iss, occurrence_key_id=K.iss, revoked_at=T0 - 5,
                             effective_at=T0 - 5, asserted_at=T0 - 5, refs={"head": rref(rG.id)}), author=O.iss)
add_many = occ(O, G, K, head=rG.id, cites=[B.id, rK.id, EV.id])
owner_add("owner_add_cites_other_rows_too", "The occurrence cites the binding, the added key's own record and an "
          "earlier eviction of the key. The binding is among them and is held with both voices: K signs as G. "
          "The eviction is not held and is not waited on.", "valid",
          occurrences=[add_many.by(O, O), add_many.by(K, K)])
owner_add("owner_add_binding_missing_among_held_rows", "As above with the binding not held. The added key's "
          "record is known to the directory and the caller says it holds the eviction: the statement waits on "
          "the binding alone.", "waiting:row", bindings=[], occurrences=[add_many.by(O, O), add_many.by(K, K)],
          held_rows=[EV.by(O, O)], waiting_on=B.id, waiting_all=["row"])
owner_add("owner_add_binding_missing_eviction_unknown", "As above, and the caller does not say it holds the "
          "eviction: the statement waits on both rows, since either may be the binding.", "waiting:row",
          bindings=[], occurrences=[add_many.by(O, O), add_many.by(K, K)],
          waiting_all=["row", "row"])
add_none = occ(O, G, K, head=rG.id)
owner_add("owner_add_cites_nothing", "The occurrence cites no row, so no binding stands under it. K signed it: a "
          "held row that would link the key fails on what is held.", "invalid:kid_not_of_iss",
          occurrences=[add_none.by(O, O), add_none.by(K, K)])
add_rec_only = occ(O, G, K, head=rG.id, cites=[rK.id])
owner_add("owner_add_cites_no_binding", "The occurrence cites the added key's own record alone. Every row it "
          "cites is held and none is a binding, though the binding itself is held and not cited.",
          "invalid:kid_not_of_iss", occurrences=[add_rec_only.by(O, O), add_rec_only.by(K, K)])
B_g2 = binding(O, G2)
add_g2 = occ(O, G, K, head=rG.id, cites=[B_g2.id])
owner_add("owner_add_cites_another_agents_binding", "The occurrence cites O's binding of another agent, G2, held "
          "with both voices: it is no binding of this agent.", "invalid:kid_not_of_iss",
          records=[recO, recG, recG2, recK], bindings=[B_g2.by(O, O), B_g2.by(G2, G2)],
          occurrences=[add_g2.by(O, O), add_g2.by(K, K)])
B_p = binding(P, G)
add_p = occ(O, G, K, head=rG.id, cites=[B_p.id])
owner_add("owner_add_cites_another_owners_binding", "The agent is P's: P's binding of G is held, cosigned by G. "
          "O authors the add and cites P's binding: its author is not the occurrence's.", "invalid:kid_not_of_iss",
          records=[recO, recP, recG, recK], bindings=[B_p.by(P, P), B_p.by(G, G)],
          occurrences=[add_p.by(O, O), add_p.by(K, K)])
B_other = binding(O, G, relation="steward")
add_other = occ(O, G, K, head=rG.id, cites=[B_other.id])
owner_add("owner_add_cites_a_row_of_another_leaf", "The cited row is of the ownership family under a dimension "
          "that is neither leaf of a machine's binding (ownership:steward:agent:v1): it is no such binding.",
          "invalid:kid_not_of_iss", bindings=[B_other.by(O, O), B_other.by(G, G)],
          occurrences=[add_other.by(O, O), add_other.by(K, K)])

# the binding's leaf, and whether the identity is an agent's by its own word (CC 2.6.1.4, CC 3.1, CC 3.3.6)
B_node = binding(O, G, kind="node")
add_node = occ(O, G, K, head=rG.id, cites=[B_node.id])
owner_add("owner_add_binding_under_the_node_leaf", "The agent's own record says agent, and its owner bound it "
          "under the canonical leaf, ownership:responsible_party:node:v1, which binds a node's or an agent's key "
          "alike. K signs as G.", "valid", bindings=[B_node.by(O, O), B_node.by(G, G)],
          occurrences=[add_node.by(O, O), add_node.by(K, K)])
N1, F1 = Key(63), Key(64)
rN1 = rec_row(N1, ["node"], until=END)
recN1 = rN1.by(N1, N1)
B_n1 = binding(O, N1, kind="node")
add_n1 = occ(O, N1, K, head=rN1.id, cites=[B_n1.id])
case("owner_add_under_a_node_identity", "N1's own record says node and its binding is of the node leaf: by its "
     "own word N1 is a node, and `agent` stands only under an agent's own identity. The add of class agent "
     "fails on what is held.", K, N1, "invalid:kid_not_of_iss", records=[recO, recN1, recK],
     bindings=[B_n1.by(O, O), B_n1.by(N1, N1)], occurrences=[add_n1.by(O, O), add_n1.by(K, K)])
B_n1a = binding(O, N1)
add_n1a = occ(O, N1, K, head=rN1.id, cites=[B_n1a.id])
case("owner_add_node_record_agent_leaf", "N1's own record says node, and N1 cosigned a binding of the agent "
     "leaf: by that cosign it is an agent's key too, and the add binds K.", K, N1, "valid",
     records=[recO, recN1, recK], bindings=[B_n1a.by(O, O), B_n1a.by(N1, N1)],
     occurrences=[add_n1a.by(O, O), add_n1a.by(K, K)])
case("owner_add_node_record_agent_leaf_not_cosigned", "The same with the binding held by O's voice only. N1's "
     "only word so far says node, and the cosign the add waits on would say agent: what is not held is waited "
     "on, never refused.", K, N1, "waiting:voice", records=[recO, recN1, recK], bindings=[B_n1a.by(O, O)],
     occurrences=[add_n1a.by(O, O), add_n1a.by(K, K)], waiting_on=B_n1a.id, waiting_kid=N1.kid,
     waiting_all=["voice"])
case("owner_add_under_a_node_identity_binding_not_held", "N1's own record says node and the cited binding is "
     "not held: it may be of the agent leaf with N1's cosign, so the add waits on that row.", K, N1,
     "waiting:row", records=[recO, recN1, recK], occurrences=[add_n1.by(O, O), add_n1.by(K, K)],
     waiting_on=B_n1.id, waiting_all=["row"])
rF1 = rec_row(F1, ["agent", "node"], until=END)
recF1 = rF1.by(F1, F1)
B_f1 = binding(O, F1, kind="node")
add_f1 = occ(O, F1, K, head=rF1.id, cites=[B_f1.id])
case("owner_add_under_one_key_for_node_and_agent", "F1's own record states both node and agent (one key for a "
     "node and its agent), bound under the node leaf: it is an agent's by its own word, and the add binds K.",
     K, F1, "valid", records=[recO, recF1, recK], bindings=[B_f1.by(O, O), B_f1.by(F1, F1)],
     occurrences=[add_f1.by(O, O), add_f1.by(K, K)])
add_two = occ(O, G, K, head=rG.id, cites=[B_g2.id, X])
owner_add("owner_add_wrong_binding_and_a_row_not_held", "The occurrence cites another agent's binding, held, and "
          "a row that is not held: that row may be the binding, so the statement waits on it.", "waiting:row",
          records=[recO, recG, recG2, recK], bindings=[B_g2.by(O, O), B_g2.by(G2, G2)],
          occurrences=[add_two.by(O, O), add_two.by(K, K)], waiting_on=X, waiting_all=["row"])

# ---- a row refutes only what the key itself signed ------------------------------------------------------------
owner_add("failed_add_without_the_keys_signature_refutes_nothing", "The occurrence that cites nothing is held with "
          "O's voice only. K did not sign it, so it refutes nothing about K: the statement waits on a row that "
          "links the key.", "waiting:proof", occurrences=[add_none.by(O, O)], waiting_all=["proof"])
bad_s = occ(S, G, K, device_class="phone", head=rG.id)
owner_add("strangers_row_refutes_nothing", "A stranger S authors and signs an occurrence that names the agent and "
          "K, of class phone. Nothing links K to the agent yet. K did not sign S's row: the statement waits.",
          "waiting:proof", records=[recO, recG, recK, recS], bindings=[], occurrences=[bad_s.by(S, S)],
          waiting_all=["proof"])
owner_add("strangers_row_beside_the_owners_add", "S's row is held beside the owner's add: the add binds K.",
          "valid", records=[recO, recG, recK, recS], occurrences=[bad_s.by(S, S), add_owner, add_own])
owner_add("row_of_another_author_signed_by_the_key", "K itself signed S's row, a row of the identity's own roster "
          "(class phone) that another identity authors: K's own word over a row that cannot bind it.",
          "invalid:kid_not_of_iss", records=[recO, recG, recK, recS], bindings=[],
          occurrences=[bad_s.by(S, S), bad_s.by(K, K)])
rot_fake = rec_row(D, ["user"], t0=T0 + 10, target=rS.id)   # a record of D naming S's record, signed by S as A
case("strangers_rotation_record_refutes_nothing", "S files a record of D's key that names S's own record as its "
     "predecessor and signs it under A's iss. D did not sign it: it refutes nothing, and D's statement as A waits "
     "on a row that links them.", D, A, "waiting:proof", records=[recA, recD, recS, rot_fake.by(S, A)],
     waiting_all=["proof"])
case("failed_rotation_signed_by_the_key", "D itself signed that record under A's iss: its own claim of a rotation "
     "from a record that is not A's.", D, A, "invalid:kid_not_of_iss",
     records=[recA, recD, recS, rot_fake.by(D, A)])

# ---- an occurrence of class agent that a key of the agent authors (CC 3.3.6) ----------------------------------
self_add = occ(G, G, K, head=rG.id)
case("agent_authored_add_links_nothing", "The agent's own key authors an occurrence of class agent for K, with "
     "G's voice and K's own. It adds no key, since a stolen key would then add a second: it links nothing and "
     "refutes nothing, and K's statement as G waits. (Through 27.3.0 this row bound K.)", K, G, "waiting:proof",
     records=[recG, recK], occurrences=[self_add.by(G, G), self_add.by(K, K)], waiting_all=["proof"])
self_add_bad = occ(G, G, K)   # no refs.head: off the family's payload rule
case("agent_authored_add_off_its_rule_refutes_nothing", "The same row with no refs.head, off the family's payload "
     "rule. It could link nothing as written, so it refutes nothing.", K, G, "waiting:proof",
     records=[recG, recK], occurrences=[self_add_bad.by(G, G), self_add_bad.by(K, K)])
owner_add("agent_authored_add_beside_the_owners", "Both rows are held: the owner's add binds K.", "valid",
          occurrences=[self_add.by(G, G), self_add.by(K, K), add_owner, add_own])
self_server = occ(G, G, K, device_class="server", head=rG.id)
case("agent_authored_server_class_links_at_the_door", "The agent's own key authors an occurrence of class server "
     "for K. The door reads the row itself and links it, as it links any row of an identity's own roster; that "
     "it adds no key to an agent is the fold's (CC 3.3.6: whatever class it states or leaves out).", K, G,
     "valid", records=[recG, recK], occurrences=[self_server.by(G, G), self_server.by(K, K)])
self_classless = occ(G, G, K, device_class=None, head=rG.id)
case("agent_authored_no_class_links_at_the_door", "The same with no device_class, placed at federation: the door "
     "links it and the fold denies it.", K, G, "valid", records=[recG, recK],
     occurrences=[self_classless.by(G, G), self_classless.by(K, K)])
add_person = occ(O, A, K, head=rA.id, cites=[B.id])
case("owner_add_under_a_person", "An occurrence of class agent names a person, A, as its identity. An agent's key "
     "is never bound under a person; K's own voice over the row types K a machine's.", K, A,
     "invalid:kid_not_of_iss:machine_key_under_person", records=[recO, recA, recK, recG],
     bindings=[B_owner, B_cosign], occurrences=[add_person.by(O, O), add_person.by(K, K)])

# ---- where an occurrence states its class (CC 3.3.7, CC 2.6.1.4) ----------------------------------------------
o_fed = occ(A, A, D, device_class=None, head=rA.id)
case("no_class_at_federation_binds", "A's occurrence of D states no device_class and is placed at federation: a "
     "class is read at self alone, so the row need not state one. D signs as A. (Through 27.3.0 this row "
     "linked nothing.)", D, A, "valid", records=[recA, recD], occurrences=[o_fed.by(A, A), o_fed.by(D, D)])
o_self = occ(A, A, D, device_class=None, head=rA.id, scope=SELF)
case("no_class_at_self_fails", "The same row placed at self and addressed to no contact: there the class is "
     "required, and the row is off its family's rule.", D, A, "invalid:kid_not_of_iss", records=[recA, recD],
     occurrences=[o_self.by(A, A), o_self.by(D, D)])
o_contact = occ(A, A, D, device_class=None, head=rA.id, scope=SELF, extra={"for_key_id": P.iss})
case("no_class_at_self_for_a_contact_binds", "Placed at self and addressed to one contact (for_key_id): the "
     "class is optional there.", D, A, "valid", records=[recA, recD],
     occurrences=[o_contact.by(A, A), o_contact.by(D, D)])
o_self_phone = occ(A, A, D, device_class="phone", head=rA.id, scope=SELF)
case("class_at_self_binds", "Placed at self with the class phone.", D, A, "valid", records=[recA, recD],
     occurrences=[o_self_phone.by(A, A), o_self_phone.by(D, D)])
o_bad_class = occ(A, A, D, device_class="toaster", head=rA.id)
case("unknown_class_fails", "A class outside the closed set, at federation: where the member is present it is "
     "one of the six.", D, A, "invalid:kid_not_of_iss", records=[recA, recD],
     occurrences=[o_bad_class.by(A, A), o_bad_class.by(D, D)])

# ---- a key's kind, and a person's record of a machine's key (CC 2.4.1.1, CC 3.3.6) ----------------------------
rM_agent = rec_row(M, ["agent"], until=T0 + 5000)
rM_user = rec_row(M, ["user"], t0=T0 + 1)
recsM = [rM_agent.by(M, M), rM_user.by(M, M)]
case("user_record_inside_the_agent_term", "M's own records: agent over [T0, T0+5000) and user from T0+1, with "
     "no end. A statement at T0+100 is inside the agent record.", M, M, "valid", at=T0 + 100, records=recsM)
case("user_record_of_a_machine_key_gives_no_term", "The same key at T0+6000, after its agent record's end. Its "
     "user record concludes nothing for its term, so no record covers the instant. (Through 27.3.0 the user "
     "record kept the key live.)", M, M, "waiting:covering", at=T0 + 6000, records=recsM,
     waiting_all=["covering"])
rM2 = rec_row(M2, ["user"])
recM2 = rM2.by(M2, M2)
B_m2 = binding(O, M2)
case("cosigned_agent_binding_types_the_key", "M2's only record says user. O's binding of M2, of kind agent, is "
     "held with M2's own cosign: by its own word M2 is a machine's key, and its user record gives no term.",
     M2, M2, "waiting:covering", records=[recO, recM2], bindings=[B_m2.by(O, O), B_m2.by(M2, M2)])
case("binding_without_cosign_types_nobody", "The same binding held with O's voice only: a binding another party "
     "signed over a key types nobody, and M2's user record stands.", M2, M2, "valid",
     records=[recO, recM2], bindings=[B_m2.by(O, O)])
B_m2n = binding(O, M2, kind="node")
case("cosigned_node_leaf_types_the_key", "The same with the canonical node leaf: either leaf types the key a "
     "machine's.", M2, M2, "waiting:covering", records=[recO, recM2],
     bindings=[B_m2n.by(O, O), B_m2n.by(M2, M2)])
B_m2o = binding(O, M2, relation="steward")
case("row_of_another_leaf_types_nobody", "A cosigned row of the ownership family under another dimension "
     "(ownership:steward:agent:v1) is neither leaf and types nobody.", M2, M2, "valid",
     records=[recO, recM2], bindings=[B_m2o.by(O, O), B_m2o.by(M2, M2)])
B_ward = binding(O, M2, kind="user", relation="guardian")
case("wards_binding_types_nobody", "A guardian's binding of a ward (kind user), cosigned by the ward's key, "
     "names no machine kind: M2 stays a person's key.", M2, M2, "valid",
     records=[recO, recM2], bindings=[B_ward.by(O, O), B_ward.by(M2, M2)])
rK3 = rec_row(K3, ["user"])
recK3 = rK3.by(K3, K3)
self_add3 = occ(G, G, K3, head=rG.id)
case("own_statement_over_agent_occurrence_types_the_key", "K3's only record says user. An occurrence of class "
     "agent names K3, authored by the agent's own key (so it adds no key), with K3's own voice. That voice types "
     "K3 a machine's, whoever authored the row: its user record gives no term.", K3, K3, "waiting:covering",
     records=[recG, recK3], occurrences=[self_add3.by(G, G), self_add3.by(K3, K3)])
case("agent_occurrence_without_own_voice_types_nobody", "The same row with its author's voice only: a row types "
     "a key only by that key's own signature.", K3, K3, "valid", records=[recG, recK3],
     occurrences=[self_add3.by(G, G)])
rKP = rec_row(KP, ["pipeline"])
recKP = rKP.by(KP, KP)
oKP = occ(A, A, KP, device_class="phone", head=rA.id)
self_addKP = occ(G, G, KP, head=rG.id)
case("key_typed_by_occurrence_is_never_a_persons", "KP's record says pipeline. A's roster binds KP as a phone, "
     "with both voices. KP also signed an occurrence of class agent that names it, which types it a machine's: "
     "a machine's key is never bound under a person.", KP, A,
     "invalid:kid_not_of_iss:machine_key_under_person", records=[recA, recG, recKP],
     occurrences=[oKP.by(A, A), oKP.by(KP, KP), self_addKP.by(G, G), self_addKP.by(KP, KP)])
case("same_key_without_the_agent_occurrence", "Without the occurrence of class agent, A's roster binds KP.",
     KP, A, "valid", records=[recA, recG, recKP], occurrences=[oKP.by(A, A), oKP.by(KP, KP)])

# ---- a trace is the agent's own (CC 3.1.5), and an added key is an agent's key (CC 3.3.6) ---------------------
rKN = rec_row(KN, ["node"], until=END)
recKN = rKN.by(KN, KN)
addN = occ(O, G, KN, head=rG.id, cites=[B.id])
TR = {"dimension": "trace:complete:v1", "trace": {"trace_level": "generic"}, "run_kind": "production",
      "cohort_scope": "self", "asserted_at": T0 + 100}
case("trace_by_an_added_key_with_a_node_record", "KN's own record says node. The owner's add binds it to the "
     "agent, and its own voice over that row types it an agent's key wherever a rule asks its kind: its trace "
     "signed as the agent reads. (Through 27.3.0: trace_signer_not_agent.)", KN, G, "valid",
     records=[recO, recG, recKN], bindings=[B_owner, B_cosign], occurrences=[addN.by(O, O), addN.by(KN, KN)],
     payload=TR, family=TRACE, sub=G.iss)
case("trace_by_a_node_key", "A node key with no such occurrence signs a trace as itself: refused.", KN, KN,
     "invalid:trace_signer_not_agent", records=[recKN], payload=TR, family=TRACE, sub=KN.iss)

# ---- the identity:occurrence payload rule, read alone (check_identity_occurrence) -----------------------------
payloads = []


def payload_case(cid, desc, row, expect):
    payloads.append({"id": cid, "description": desc, "payload_hex": enc(row.payload).hex(), "expect": expect})


payload_case("class_absent_at_self", "No device_class, cohort_scope self, no for_key_id.", o_self,
             "malformed:device_class")
payload_case("class_absent_at_self_for_a_contact", "No device_class, cohort_scope self with for_key_id.", o_contact,
             "valid")
payload_case("class_absent_at_federation", "No device_class, cohort_scope federation.", o_fed, "valid")
payload_case("class_absent_unplaced", "No device_class and no cohort_scope: the payload rule admits it; a seat's "
             "binding is held to `server` by the genesis reader's own rule.",
             occ(A, A, D, device_class=None, head=rA.id, scope=None), "valid")
payload_case("class_absent_in_a_community", "No device_class, cohort_scope community.",
             occ(A, A, D, device_class=None, head=rA.id,
                 scope={"cohort_scope": "community", "community_id": group_ref(b"community-1")}), "valid")
payload_case("class_unknown_at_federation", "A class outside the closed set.", o_bad_class,
             "malformed:device_class")
payload_case("class_not_text", "device_class an integer.", occ(A, A, D, device_class=7, head=rA.id),
             "malformed:device_class")
payload_case("class_agent_owner_authored", "An owner's add of a key to an agent.", add, "valid")
payload_case("class_phone_at_self", "The class stated at self.", o_self_phone, "valid")

assert len({c["id"] for c in cases}) == len(cases)
assert len({c["id"] for c in payloads}) == len(payloads)
DESC = ("Known answers for the key check of CC 2.6.1.8 step 8 as CIRISConstitution rc25 (59a7f514) states it for an "
        "agent in several places: an owner's add of a key to an agent and the owner-binding it cites, an occurrence "
        "of class agent that a key of the agent authors, where an occurrence states its class, a key's kind and a "
        "person's record of a machine's key, and the rule that a row refutes only what the key itself signed. "
        "directory: records (key records, occurrences, owner-bindings, and held_rows, the rows the caller holds "
        "elsewhere). A case names its statements by reference; the pool files give each statement's bytes once "
        "(`statements`: reference to hex, the reference being the first 16 hex digits of the statement's SHA-256). "
        "expect: valid, waiting:{kid,record,voice,bundle,covering,proof,placement,row}, "
        "or invalid:<token>[:<detail>]. waiting_on_hex: the kid or row id the first thing waited on names; "
        "waiting_kid_hex: the key whose voice it is; waiting_all: every thing waited on, in order. "
        "occurrence_payloads: identity:occurrence payloads read alone by the family's payload rule, expect valid or "
        "malformed:<member>. Keys are from seeds: ML-DSA-65 seed [n]*32, Ed25519 seed [n+100]*32.")
outdir = sys.argv[1]
LIMIT = 600_000
chunks, cur, size = [], {}, 0
for k in sorted(POOL):
    n = len(POOL[k]) + 32
    if cur and size + n > LIMIT:
        chunks.append(cur); cur, size = {}, 0
    cur[k] = POOL[k]; size += n
chunks.append(cur)
pools = [f"key_of_iss_v6_pool_{i}.json" for i in range(len(chunks))]
doc = {"description": DESC, "generator": "gen_key_of_iss_v6.py", "pools": pools, "cases": cases,
       "occurrence_payloads": payloads}
files = [("key_of_iss_v6.json", doc)] + [
    (name, {"generator": "gen_key_of_iss_v6.py", "part": i, "statements": chunk})
    for i, (name, chunk) in enumerate(zip(pools, chunks))]
for name, d in files:
    text = json.dumps(d, indent=1) + "\n"
    assert len(text) < 1_000_000, (name, len(text))
    with open(f"{outdir}/{name}", "w") as f:
        f.write(text)
    print(name, len(text), file=sys.stderr)
print(len(cases), "cases,", len(payloads), "payloads,", len(POOL), "statements", file=sys.stderr)
