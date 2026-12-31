# gen_key_of_iss_v7.py: known answers for where a key's own word that it is a machine's is read (CC 2.6.1.8 step 8,
# CC 2.6.1.7, CC 2.4.1.1). The word is one of three rows: a record of the key that states `node` or `agent`, an
# owner-binding of a machine leaf the key cosigned, or its own statement over an occurrence of class `agent` that
# names it.
#   - A key is a machine's in a place where the row that gives it that place is its word or has it in its past. The
#     row that places a device under a person is the occurrence that binds it; a row's past is the rows it names in
#     `refs` and those they name, as far as they are held. A row named only in a way of CC 2.7.3 that makes no row
#     wait (`trusted_through`, `also.cites` on a held window row, `head` on an occurrence placed wider than a family
#     or a room) is not in it.
#   - A word the placing row neither is nor has in its past changes nothing there, whenever it is held and whatever
#     instant it states.
#   - An owner's add to an agent (class `agent`, authored by another identity) stands on the agent's word by the
#     binding it cites. Any other row is of the identity's own list, and a word of the identity in its past changes
#     nothing.
#   - A `user` or `accord_holder` record gives a self, a term and a role unless the key's word is in that record's
#     own past.
# Every case is new; key_of_iss_v6.json and its pool files stay byte-identical and are still replayed, the answers
# that move recorded in the test. Helpers are gen_key_of_iss_v6.py's, copied: its own CBOR deterministic encoder,
# dilithium-py (FIPS 204, deterministic) and pyca/cryptography (Ed25519). Shares no code with verify.
# Run: python3 -I gen_key_of_iss_v7.py OUTDIR  (writes key_of_iss_v7.json and its pool files, under 1000 KB each).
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
    c = {"id": cid, "section": "place", "description": desc, "level": "statement", "directory": "records",
         "statement": ref(statement(signer, iss.iss, sub, family, p).hex()), "expect": expect,
         "records": [ref(x) for x in records], "occurrences": [ref(x) for x in occurrences],
         "bindings": [ref(x) for x in bindings], "held_rows": [ref(x) for x in held_rows]}
    if waiting_on is not None: c["waiting_on_hex"] = waiting_on.hex()
    if waiting_kid is not None: c["waiting_kid_hex"] = waiting_kid.hex()
    if waiting_all is not None: c["waiting_all"] = waiting_all
    cases.append(c)


# Keys. P: a person's first device (its identity). D: the person's second device. O: an owner, a person. G: an
# agent's first key (its identity). K: a key O adds to G. N: a node's key. M: a key with both faces.
P, D, O, G, K, N, M = Key(70), Key(71), Key(72), Key(73), Key(74), Key(75), Key(76)

rP, rD, rO = (rec_row(k, ["user"]) for k in (P, D, O))
recP, recD, recO = rP.by(P, P), rD.by(D, D), rO.by(O, O)
rG = rec_row(G, ["agent"], until=END)
recG = rG.by(G, G)
rK = rec_row(K, ["agent"], until=END)
recK = rK.by(K, K)
add = occ(P, P, D, device_class="phone", head=rP.id)       # the person's roster binds D
add_both = [add.by(P, P), add.by(D, D)]


def words(k):
    """Every way `k` says it is a machine's: (name, what it is, the row, inputs)."""
    a = rec_row(k, ["agent"], t0=T0 + 50, until=END)
    n = rec_row(k, ["node"], t0=T0 + 50, until=END)
    early = rec_row(k, ["agent"], t0=T0 - 1000, until=END)
    bn, ba = binding(O, k, kind="node", t0=T0 + 50), binding(O, k, t0=T0 + 50)
    oc = occ(G, G, k, head=rG.id, t0=T0 + 50)
    return [
        ("agent_record", "a record of itself that states agent", a, dict(records=[a.by(k, k)])),
        ("node_record", "a record of itself that states node", n, dict(records=[n.by(k, k)])),
        ("backdated_record", "a record that states agent and an instant before every other row", early,
         dict(records=[early.by(k, k)])),
        ("node_binding", "its cosign of an owner-binding of the node leaf", bn,
         dict(bindings=[bn.by(O, O), bn.by(k, k)])),
        ("agent_binding", "its cosign of an owner-binding of the agent leaf", ba,
         dict(bindings=[ba.by(O, O), ba.by(k, k)])),
        ("agent_occurrence", "its own statement over an occurrence of class agent that names it", oc,
         dict(occurrences=[oc.by(G, G), oc.by(k, k)])),
    ]


def held(*parts, records=(), occurrences=(), bindings=()):
    out = dict(records=list(records), occurrences=list(occurrences), bindings=list(bindings))
    for p in parts:
        for m, v in p.items(): out[m] = out[m] + [x for x in v if x not in out[m]]
    return out


PEOPLE = dict(records=[recP, recD, recO, recG], occurrences=add_both)

case("second_device_speaks_as_the_person", "P's roster binds D, and D signs as P.", D, P, "valid", **held(PEOPLE))

# ---- the first device's later word (CC 2.4.1.1: the word types the key, never what the key founded) -----------
for name, what, row, given in words(P):
    case(f"first_device_word_{name}", f"P's first device also signed {what}. P's user record and the row that "
         "binds D have no such row in their past, so D still speaks as P.", D, P, "valid", **held(PEOPLE, given))
    case(f"first_device_word_{name}_as_itself", "The same rows; the first device signs as itself, under its user "
         "record.", P, P, "valid", **held(PEOPLE, given))

# ---- the second device's later word ----------------------------------------------------------------------------
for name, what, row, given in words(D):
    case(f"second_device_word_{name}", f"D also signed {what}. The row that binds D has it nowhere in its past, "
         "so what D signs as P is read as before.", D, P, "valid", **held(PEOPLE, given))
    # The binding row names the word itself: D's place is a machine's there.
    x = occ(P, P, D, device_class="phone", head=rP.id, cites=[row.id])
    case(f"placed_on_its_word_{name}", f"The row that binds D under P names in refs.also.cites {what}: a "
         "machine's key is never bound under a person.", D, P, "invalid:kid_not_of_iss:machine_key_under_person",
         **held(dict(records=PEOPLE["records"], occurrences=[x.by(P, P), x.by(D, D)]), given))

# ---- one name, two lists: a row of the person's own list is read by the bound key's word alone ------------------
wP, givenP = words(P)[0][2:]
x_wp = occ(P, P, D, device_class="phone", head=rP.id, cites=[wP.id])
case("persons_add_with_the_first_devices_word_in_its_past", "The row that binds D names a word of P's first device "
     "that it is a machine's. The row is of the person's own list, P's user record has no such word in its past, "
     "and D signed no word: D speaks as P.", D, P, "valid",
     **held(dict(records=PEOPLE["records"], occurrences=[x_wp.by(P, P), x_wp.by(D, D)]), givenP))
wDn, givenDn = words(D)[0][2:]
x_wpd = occ(P, P, D, device_class="phone", head=rP.id, cites=[wP.id, wDn.id])
case("the_first_devices_word_makes_no_machines_list", "The same row names D's word too. P's word in the row's past "
     "does not make the list an agent's: a machine's key is never bound under a person.", D, P,
     "invalid:kid_not_of_iss:machine_key_under_person",
     **held(dict(records=PEOPLE["records"], occurrences=[x_wpd.by(P, P), x_wpd.by(D, D)]), givenP, givenDn))

# ---- the past is read through the rows held --------------------------------------------------------------------
wD, givenD = words(D)[0][2:]
EV = Row6(OREV, D.iss, dict(FED, author=P.iss, identity_key_id=P.iss, occurrence_key_id=D.iss, revoked_at=T0 - 5,
                            effective_at=T0 - 5, asserted_at=T0 - 5,
                            refs={"head": rref(rP.id), "also": {"cites": [rref(wD.id)]}}), author=P.iss)
x_ev = occ(P, P, D, device_class="phone", head=EV.id, scope=SELF)
through = held(dict(records=PEOPLE["records"], occurrences=[x_ev.by(P, P), x_ev.by(D, D)]), givenD)
case("word_named_through_a_held_row", "The row that binds D names an eviction, and the eviction names D's word: "
     "the word is in the binding row's past.", D, P, "invalid:kid_not_of_iss:machine_key_under_person",
     held_rows=[EV.by(P, P)], **through)
case("word_behind_a_row_not_held", "The same without the eviction: the past is read as far as it is held, and "
     "the word is not found in it.", D, P, "valid", **through)
x_far = occ(P, P, D, device_class="phone", head=EV.id)
case("word_behind_the_head_of_a_row_placed_wide", "The row that binds D is placed at federation, where its head is "
     "named for the fold and is not in its past (CC 2.7.3): the eviction and the word behind it are not read.",
     D, P, "valid", held_rows=[EV.by(P, P)],
     **held(dict(records=PEOPLE["records"], occurrences=[x_far.by(P, P), x_far.by(D, D)]), givenD))
WIN = "window:.state"


def window(state, refs):
    return Row6(WIN, P.iss, dict(SELF, author=P.iss, dimension=f"window:{state}:v1", asserted_at=T0 - 5, refs=refs),
                author=P.iss)


wh = window("held", {"target": rref(rP.id), "also": {"cites": [rref(wD.id)]}})
wl = window("landed", {"target": rref(rP.id), "also": {"cites": [rref(wD.id)]}})
for name, w, expect, why in (
        ("held", wh, "valid", "what a held window row cites is named for the fold and is not in its past"),
        ("landed", wl, "invalid:kid_not_of_iss:machine_key_under_person", "what a landing cites is in its past")):
    x_w1 = occ(P, P, D, device_class="phone", head=rP.id, cites=[w.id])
    case(f"word_cited_by_a_{name}_window_row", f"The row that binds D cites a window:{name} row, which cites D's "
         f"word: {why} (CC 2.7.3).", D, P, expect, held_rows=[w.by(P, P)],
         **held(dict(records=PEOPLE["records"], occurrences=[x_w1.by(P, P), x_w1.by(D, D)]), givenD))
x2 = occ(P, P, D, device_class="phone", head=rP.id, t0=T0 + 1)
x_w = occ(P, P, D, device_class="phone", head=rP.id, cites=[wD.id])
case("another_row_places_it_as_a_device", "Two rows bind D under P: one names D's word and one does not. The "
     "second gives D a person's place.", D, P, "valid",
     **held(dict(records=PEOPLE["records"], occurrences=[x_w.by(P, P), x_w.by(D, D), x2.by(P, P), x2.by(D, D)]),
            givenD))
case("placing_row_the_key_did_not_sign", "The row that names D's word is held with P's voice only. D did not "
     "sign it, so it refutes nothing.", D, P, "waiting:proof",
     **held(dict(records=PEOPLE["records"], occurrences=[x_w.by(P, P)]), givenD))

# ---- no row places the key -------------------------------------------------------------------------------------
case("word_and_no_placing_row", "D's word is held and no row binds D under P: that row may still arrive and "
     "give D a person's place, so the statement waits.", D, P, "waiting:proof",
     **held(dict(records=PEOPLE["records"]), givenD))
rN = rec_row(N, ["node"], until=END)
case("node_key_as_a_person_unplaced", "A node's key signs as P and no row binds it there: waits.", N, P,
     "waiting:proof", records=[recP, rN.by(N, N)])

# ---- the agent's side: a person's record beside its word --------------------------------------------------------
B = binding(O, G)
addK = occ(O, G, K, head=rG.id, cites=[B.id])
rG_user = rec_row(G, ["user"], t0=T0 + 50)
AGENT = dict(records=[recO, recG, recK], bindings=[B.by(O, O), B.by(G, G)], occurrences=[addK.by(O, O), addK.by(K, K)])
case("agents_first_key_signs_a_user_record", "G is an agent and O added K to it. G's first key later signs a user "
     "record. The add cites the binding G cosigned: G is a machine's there, and K still "
     "speaks as G.", K, G, "valid", **held(AGENT, dict(records=[rG_user.by(G, G)])))
case("agents_first_key_user_record_alone", "The same with the binding not held and only G's user record. The row "
     "the add cites may be G's word: the statement waits on it, never refused.", K, G, "waiting:row",
     records=[recO, recK, rG_user.by(G, G)], occurrences=AGENT["occurrences"], waiting_on=B.id,
     waiting_all=["row"])
case("agents_first_key_user_record_and_no_cosign", "The same with the binding held by O's voice only. With G's own "
     "voice it would be G's word: the statement waits on that voice, never refused.", K, G, "waiting:voice",
     records=[recO, recK, rG_user.by(G, G)], bindings=[B.by(O, O)], occurrences=AGENT["occurrences"],
     waiting_on=B.id, waiting_kid=G.kid, waiting_all=["voice"])
addK_p = occ(O, P, K, head=rP.id, cites=[rK.id])
case("agent_key_added_under_a_person", "O adds K, class agent, under P, a person, and cites no binding of P. The "
     "row is K's own word, and P is a person's there.", K, P, "invalid:kid_not_of_iss:machine_key_under_person",
     records=[recP, recO, recK], occurrences=[addK_p.by(O, O), addK_p.by(K, K)])
B_p = binding(O, P)
addK_pb = occ(O, P, K, head=rP.id, cites=[B_p.id])
case("agent_key_added_under_a_person_who_may_cosign", "The same citing O's binding of P, held with O's voice only. "
     "With P's own voice it would be P's word that it is a machine's: the statement waits on that voice.", K, P,
     "waiting:voice", records=[recP, recO, recK], bindings=[B_p.by(O, O)],
     occurrences=[addK_pb.by(O, O), addK_pb.by(K, K)], waiting_on=B_p.id, waiting_kid=P.kid, waiting_all=["voice"])
addK_own = occ(P, P, K, head=rP.id)
case("person_adds_an_agent_key", "P itself authors a row of class agent that names K, and K signed it: K's own "
     "word, under a person.", K, P, "invalid:kid_not_of_iss:machine_key_under_person", records=[recP, recK],
     occurrences=[addK_own.by(P, P), addK_own.by(K, K)])
addK_self = occ(G, G, K, head=rG.id)
case("agents_own_row_links_nothing", "G authors a row of class agent that names K: it adds no key and "
     "refutes nothing under an agent. G's agent record is held and G signed no user record.", K, G,
     "waiting:proof", records=[recG, recK], occurrences=[addK_self.by(G, G), addK_self.by(K, K)])

# ---- the term of a person's record beside the key's word -------------------------------------------------------
rM = rec_row(M, ["agent"], until=T0 + 5000)
rM_user = rec_row(M, ["user"], t0=T0 + 1)
rM_named = rec_row(M, ["user"], t0=T0 + 1, target=rM.id)
case("user_record_on_the_agent_record_gives_no_term", "M's agent record ended at T0+5000. Its user record names "
     "that record, so it has M's word in its past and gives no term: no record covers T0+6000.", M, M,
     "waiting:covering", at=T0 + 6000, records=[rM.by(M, M), rM_named.by(M, M)], waiting_all=["covering"])
case("user_record_beside_the_agent_record_gives_its_term", "M's user record names no other record: the word is "
     "not in its past, and it covers T0+6000.", M, M, "valid", at=T0 + 6000,
     records=[rM.by(M, M), rM_user.by(M, M)])

assert len({c["id"] for c in cases}) == len(cases)
DESC = ("Known answers for where a key's own word that it is a machine's is read (CC 2.6.1.8 step 8, CC 2.6.1.7, CC "
        "2.4.1.1): in the row that gives the key its place and in that row's past, and nowhere else. directory: records "
        "(key records, occurrences, owner-bindings, and held_rows, the rows the caller holds elsewhere). A case names "
        "its statements by reference; the pool files give each statement's bytes once (`statements`: reference to hex, "
        "the reference being the first 16 hex digits of the statement's SHA-256). expect: valid, waiting:{covering,"
        "proof,row}, or invalid:<token>[:<detail>]. waiting_all: every thing waited on, in order. Keys are from seeds: "
        "ML-DSA-65 seed [n]*32, Ed25519 seed [n+100]*32.")
outdir = sys.argv[1]
LIMIT = 600_000
chunks, cur, size = [], {}, 0
for k in sorted(POOL):
    n = len(POOL[k]) + 32
    if cur and size + n > LIMIT:
        chunks.append(cur); cur, size = {}, 0
    cur[k] = POOL[k]; size += n
chunks.append(cur)
pools = [f"key_of_iss_v7_pool_{i}.json" for i in range(len(chunks))]
doc = {"description": DESC, "generator": "gen_key_of_iss_v7.py", "pools": pools, "cases": cases}
files = [("key_of_iss_v7.json", doc)] + [
    (name, {"generator": "gen_key_of_iss_v7.py", "part": i, "statements": chunk})
    for i, (name, chunk) in enumerate(zip(pools, chunks))]
for name, d in files:
    text = json.dumps(d, indent=1) + "\n"
    assert len(text) < 1_000_000, (name, len(text))
    with open(f"{outdir}/{name}", "w") as f:
        f.write(text)
    print(name, len(text), file=sys.stderr)
print(len(cases), "cases,", len(POOL), "statements", file=sys.stderr)
