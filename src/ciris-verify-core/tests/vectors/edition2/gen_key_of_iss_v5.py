# gen_key_of_iss_v5.py: the known answers of key_of_iss_v1.json, key_of_iss_v3.json and key_of_iss_v4.json in one
# set, re-minted under CIRISConstitution v1.0-rc23-pre12's placement rule (CC 2.1, CC 2.6.1.11): every row
# statement's payload states `cohort_scope`, one of the seven (self, family, community, affiliations, federation,
# everyone and the rest of CC 2.1's list), with `community_id` iff community or affiliations and `family_id` iff
# family, else the row is Invalid (`edition2_payload_invalid`, member `cohort_scope` / `community_id` /
# `family_id`). A `key:record` or `identity:occurrence` that states none waits on a genesis bundle Valid under the
# reader's anchor that names it (MissingKey::Placement); none of the rows here is genesis-named, so each states a
# placement: `federation` for key records (CC 3.1's table, pre12 8bf8e0d: "A key record is placed at federation
# scope"), occurrences and occurrence revocations, `self` for the rows signed under test. New cases add the
# placement rule itself (section "placement").
# Answers move from v1 where rc21 and CC's step-8 ruling (23.9) moved them (the v1 replay's six moves): a rotation
# whose named record is not held waits on that record, a record or rotation lacking a voice waits on it, and a key
# unproven of its iss that nothing held disproves waits on the proof. v1, v3 and v4 stay byte-identical.
# Helpers are gen_key_of_iss.py's (v1), copied: its own CBOR deterministic encoder (RFC 8949 4.2.1 bytewise key
# order), dilithium-py (FIPS 204, deterministic) and pyca/cryptography (Ed25519). Shares no code with verify.
# Run: python3 -I gen_key_of_iss_v5.py OUTDIR  (writes key_of_iss_v5.json, key_of_iss_v5_1.json, ...; each file
# under 1000 KB).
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


HEADS = {}   # identity seed -> the row id of its genesis key's own record: a first bind's refs.head (CC 3.3.6.4)


def occ_row(identity, key, device_class="phone", t0=T0, until=None, head=True, placed=True):
    p = {"author": identity.iss, "identity_key_id": identity.iss, "occurrence_key_id": key.iss,
         "device_class": device_class, "asserted_at": t0}
    if placed: p.update(FED)
    if head: p["refs"] = {"head": rref(HEADS[identity.seed])}
    if until is not None: p["valid_until"] = until
    return Row(OCC, key.iss, p, author=identity.iss)


def evict_row(identity, key, effective_at, placed=True):
    p = {"author": identity.iss, "identity_key_id": identity.iss, "occurrence_key_id": key.iss,
         "revoked_at": effective_at, "effective_at": effective_at, "asserted_at": effective_at,
         "refs": {"head": rref(HEADS[identity.seed])}}
    if placed: p.update(FED)
    return Row(OREV, key.iss, p, author=identity.iss)


cases = []


def case(cid, desc, signer, iss, expect, at=T0 + 100, raw=None, records=(), occurrences=(), evictions=(), seats=(),
         pending=None, genesis_placed=(), payload=None, family=FAM, sub="subject-1", level="statement",
         waiting_on=None, section="rc21"):
    """`raw`: a raw-key directory holding these keys (by thumbprint); else a key-record directory."""
    p = payload if payload is not None else dict(SELF, asserted_at=at, author=iss.iss)
    c = {"id": cid, "section": section, "description": desc, "level": level,
         "statement_hex": statement(signer, iss.iss, sub, family, p).hex(), "expect": expect}
    if raw is not None:
        c["directory"] = "raw"
        c["held_key_seeds"] = [k.seed for k in raw]
    else:
        c["directory"] = "records"
        c.update({"records_hex": list(records), "occurrences_hex": list(occurrences),
                  "evictions_hex": list(evictions), "seats": [[i.seed, k.seed] for i, k in seats],
                  "genesis_placed_hex": [r.hex() for r in genesis_placed]})
        if pending is not None: c["pending_bundle_hex"] = pending.hex()
    if waiting_on is not None: c["waiting_on_hex"] = waiting_on.hex()
    if level == "family": c["model"] = "vendored"
    cases.append(c)


# ================================================================================================================
# Section "rc20": v1's cases (gen_key_of_iss.py), the key iss names or a rotation chain from it. Keys A=1, B=2,
# C=3, R=7, B2=12, B3=13.
# ================================================================================================================
A, B, C, R, B2, B3 = Key(1), Key(2), Key(3), Key(7), Key(12), Key(13)


def v1(cid, desc, signer, iss, author, expect, raw=None, records=(), level="statement", waiting_on=None):
    case(cid, desc, signer, iss, expect, raw=raw, records=records, level=level, waiting_on=waiting_on,
         payload=dict(SELF, asserted_at=T0 + 100, author=author.iss), section="rc20")


def self_record(k, roles=("user",), t0=T0, iss=None):
    r = rec_row(k, roles, t0)
    return r, r.by(k, iss or k)


def rotation(new, prev_record, t0=T0 + 10, roles=("user",)):
    """The next key's record naming its predecessor's record in refs.target."""
    return rec_row(new, roles, t0, target=prev_record.id)


rec_A, st_A = self_record(A)
rec_B, st_B = self_record(B)
rot_B2 = rotation(B2, rec_B)
st_B2_own, st_B2_by_B = rot_B2.by(B2, B), rot_B2.by(B, B)

v1("a_as_a_raw", "Signed by A with iss A and author A; raw directory holding A.", A, A, A, "valid", raw=[A])
v1("b_as_b_raw", "Signed by B with iss B and author B; raw directory holding B.", B, B, B, "valid", raw=[B])
v1("a_as_a_records", "Signed by A with iss A and author A; records: A's and B's self-signed records.",
   A, A, A, "valid", records=[st_A, st_B])
v1("b_as_b_records", "Signed by B with iss B and author B; records: A's and B's self-signed records.",
   B, B, B, "valid", records=[st_A, st_B])
v1("a_iss_b_raw", "Signed by A with iss B and author B; raw directory holding A and B.",
   A, B, B, "invalid:kid_not_of_iss", raw=[A, B])
v1("a_iss_b_records", "Signed by A with iss B and author B; records: A's and B's self-signed records. A's own "
   "record is held and names A's own identity: held bytes disprove A as B's key.",
   A, B, B, "invalid:kid_not_of_iss", records=[st_A, st_B])
v1("a_iss_a_author_b_family", "Signed by A with iss A and author B, read with the vendored family model; "
   "raw directory holding A.", A, A, B, "family:iss_not_in_role", raw=[A], level="family")
v1("a_not_held_raw", "Signed by A with iss A; raw directory holding nothing.", A, A, A, "waiting:kid", raw=[],
   waiting_on=A.kid)
v1("a_not_held_records", "Signed by A with iss A; records: B's self-signed record only.", A, A, A, "waiting:kid",
   records=[st_B], waiting_on=A.kid)
v1("rotation_b2_as_b", "Signed by B2 with iss B and author B; records: B's self-signed record and B2's record "
   "naming it in refs.target, with B2's statement and B's statement (iss B) over it.",
   B2, B, B, "valid", records=[st_B, st_B2_own, st_B2_by_B])
v1("rotation_b2_as_b_reverse_order", "As rotation_b2_as_b, records inserted in the reverse order.",
   B2, B, B, "valid", records=[st_B2_by_B, st_B2_own, st_B])
v1("rotation_genesis_not_held", "Signed by B2 with iss B; records: B2's rotation record with B2's and B's "
   "statements; B's own record, the one named, not held: waits on that record (v1: on B's key).", B2, B, B,
   "waiting:record", records=[st_B2_own, st_B2_by_B], waiting_on=rec_B.id)
v1("rotation_without_predecessor_statement", "Signed by B2 with iss B; records: B's self-signed record and "
   "B2's record naming it, with B2's statement only: waits on B's voice (v1: kid_not_of_iss).", B2, B, B,
   "waiting:voice", records=[st_B, st_B2_own])
v1("rotation_without_own_statement", "Signed by B2 with iss B; records: B's self-signed record and B2's record "
   "naming it, with B's statement only: waits on B2's own voice (v1: kid_not_of_iss).", B2, B, B,
   "waiting:voice", records=[st_B, st_B2_by_B])
rot_to_A_rec = rotation(B2, rec_A)
v1("rotation_names_another_record", "Signed by B2 with iss B; records: A's and B's self-signed records and "
   "B2's record naming A's record in refs.target, with B2's and B's statements (iss B).",
   B2, B, B, "invalid:kid_not_of_iss",
   records=[st_A, st_B, rot_to_A_rec.by(B2, B), rot_to_A_rec.by(B, B)])
v1("rotation_cosigned_by_another_key", "Signed by B2 with iss B; records: A's and B's self-signed records and "
   "B2's record naming A's record, with B2's statement (iss B) and A's statement (iss B).",
   B2, B, B, "invalid:kid_not_of_iss",
   records=[st_A, st_B, rot_to_A_rec.by(B2, B), rot_to_A_rec.by(A, B)])
rec_C_claims_B, st_C_claims_B = self_record(C, iss=B)
v1("unrelated_key_claims_iss", "Signed by C with iss B and author B; records: B's self-signed record and C's "
   "record signed by C with iss B, naming no predecessor. Nothing held disproves C as B's key: it waits on the "
   "proof (CC's step-8 ruling; v1: kid_not_of_iss).", C, B, B, "waiting:proof",
   records=[st_B, st_C_claims_B])
rec_C_by_A = rec_row(C, ["user"])
v1("record_by_other_key_only", "Signed by C with iss A and author A; records: A's self-signed record and a "
   "record of C signed by A with iss A, without C's statement: waits on C's own voice (v1: kid_not_of_iss).",
   C, A, A, "waiting:voice", records=[st_A, rec_C_by_A.by(A, A)])
rec_B_later, st_B_later = self_record(B, t0=T0 + 1)
rot_waits = rotation(B2, rec_B)
v1("rotation_target_not_held_other_record_held", "(v1's rotation_target_not_held, renamed beside v3's.) Signed "
   "by B2 with iss B; records: a later self-signed record of B (not the one named), and B2's record naming B's "
   "first record, with B2's and B's statements.", B2, B, B, "waiting:record",
   records=[st_B_later, rot_waits.by(B2, B), rot_waits.by(B, B)], waiting_on=rec_B.id)
rot_B3 = rotation(B3, rot_B2, t0=T0 + 20)
v1("rotation_two_hops", "Signed by B3 with iss B; records: B's self-signed record, B2's record naming it "
   "(B2's and B's statements), B3's record naming B2's (B3's and B2's statements, iss B).",
   B3, B, B, "valid", records=[st_B, st_B2_own, st_B2_by_B, rot_B3.by(B3, B), rot_B3.by(B2, B)])
v1("rotation_two_hops_middle_missing", "As rotation_two_hops without B2's rotation record: waits on that record "
   "(v1: on B2's key).", B3, B, B, "waiting:record",
   records=[st_B, rot_B3.by(B3, B), rot_B3.by(B2, B)], waiting_on=rot_B2.id)
rot_B3_rival = rotation(B3, rec_B, t0=T0 + 11)
v1("rotation_contested", "Signed by B2 with iss B; records: B's self-signed record, B2's record naming it and "
   "B3's record naming it, each with its own and B's statements.", B2, B, B, "invalid:kid_not_of_iss",
   records=[st_B, st_B2_own, st_B2_by_B, rot_B3_rival.by(B3, B), rot_B3_rival.by(B, B)])
rec_B_late, st_B_late = self_record(B, t0=T0 + 50)
rot_B3_uncovered = rotation(B3, rec_B_late, t0=T0 + 11)
v1("rotation_rival_names_uncovered_record", "Signed by B2 with iss B; records: B's self-signed record, B2's "
   "record naming it (B2's and B's statements), a later self-signed record of B (asserted at T0+50), and B3's "
   "record (asserted at T0+11) naming that later record, with B3's and B's statements.", B2, B, B, "valid",
   records=[st_B, st_B2_own, st_B2_by_B, st_B_late, rot_B3_uncovered.by(B3, B), rot_B3_uncovered.by(B, B)])
rec_R, st_R = self_record(R, roles=("room",))
v1("room_key_self", "Signed by room key R with iss R and author R; records: R's self-signed record "
   "(identity_type room).", R, R, R, "valid", records=[st_R])

# ================================================================================================================
# Section "rc21": v3's and v4's cases (gen_key_of_iss_v3.py, gen_key_of_iss_v4.py): ways (a)-(d), Waiting on what
# is not held, half-open coverage, the end rule of step 4. Keys A=1, B=2, C=3, D=20, E=21, R=7.
# ================================================================================================================
D, E = Key(20), Key(21)

# Held records: A a person (user), its genesis record self-signed; B another person; D a device key of A's
# person (user); E an agent key (agent, with an end); R a key with only its own record (iss R).
rA, rB = rec_row(A, ["user"]), rec_row(B, ["user"])
HEADS[A.seed], HEADS[B.seed] = rA.id, rB.id
recA, recB = rA.by(A, A), rB.by(B, B)
rD = rec_row(D, ["user"])
recD = rD.by(D, D)
recE = rec_row(E, ["agent"], until=T0 + 10_000_000).by(E, E)
recR = rec_row(R, ["user"]).by(R, R)

# ---- step 4: the end rule, and half-open coverage --------------------------------------------------------------
case("end_rule_equal", "A payload whose valid_until equals its asserted_at: step 4 refuses it.", A, A,
     "invalid:valid_until_not_after_asserted_at",
     payload=dict(SELF, asserted_at=T0 + 100, valid_until=T0 + 100, author=A.iss), records=[recA])
case("end_rule_before", "valid_until before asserted_at.", A, A, "invalid:valid_until_not_after_asserted_at",
     payload=dict(SELF, asserted_at=T0 + 100, valid_until=T0 + 99, author=A.iss), records=[recA])
N = Key(30)
rN = rec_row(N, ["node"], until=T0 + 5000)
recN = rN.by(N, N)
case("covered_last_ms", "A node key's record covers [T0, T0+5000): a statement at T0+4999 reads.", N, N, "valid",
     at=T0 + 4999, records=[recN])
case("not_covered_at_end", "At exactly valid_until (T0+5000) the record does not cover: Waiting on a covering record.",
     N, N, "waiting:covering", at=T0 + 5000, records=[recN])

# ---- way (b): a rotation waits on a voice it lacks -------------------------------------------------------------
rot = rec_row(B, ["user"], t0=T0 + 10, target=rA.id)   # A rotates to B
case("rotation_complete", "B's record names A's, voiced by B (possession) and by A: B is A's key.", B, A, "valid",
     records=[recA, rot.by(B, A), rot.by(A, A)])
case("rotation_lacks_predecessor_voice", "B's own statement over the rotation, A's not held: Waiting on A's voice.",
     B, A, "waiting:voice", records=[recA, rot.by(B, A)])
case("rotation_lacks_possession", "A's statement over the rotation, B's own not held: Waiting on B's voice.",
     B, A, "waiting:voice", records=[recA, rot.by(A, A)])
case("rotation_target_not_held", "The named record (A's) is not held: Waiting on it.", B, A, "waiting:record",
     records=[rot.by(B, A), rot.by(A, A)], waiting_on=rA.id)

# ---- the half-open end at a rotation (CC 2.6.2: a record covers asserted_at <= t < valid_until; v4) ------------
M1, M2 = Key(31), Key(32)
rot_last = rec_row(M1, ["node"], t0=T0 + 4999, target=rN.id, until=T0 + 10_000_000)
rot_end = rec_row(M2, ["node"], t0=T0 + 5000, target=rN.id, until=T0 + 10_000_000)
case("rotation_last_ms_of_predecessor", "N rotates to M1 at T0+4999, the last instant N's record covers: M1 is N's "
     "key.", M1, N, "valid", at=T0 + 6000, records=[recN, rot_last.by(M1, N), rot_last.by(N, N)])
case("rotation_at_predecessor_end", "N rotates to M2 at exactly T0+5000, N's valid_until: the end is not covered, "
     "the rotation does not stand and N has no successor.", M2, N, "invalid:kid_not_of_iss", at=T0 + 6000,
     records=[recN, rot_end.by(M2, N), rot_end.by(N, N)])
Z = Key(33)
recZ = rec_row(Z, ["node"], t0=T0 + 12, until=T0 + 12).by(Z, Z)
case("record_end_equals_start", "Z's only record states valid_until = asserted_at: the record is Invalid at step 4 "
     "(valid_until_not_after_asserted_at), so a row Z signs is under no valid key.", Z, Z, "invalid:key_not_valid",
     at=T0 + 12, records=[recZ])

# ---- way (c): the bundle in force seats the key ----------------------------------------------------------------
case("seated_by_bundle", "The bundle in force seats R for A (a recovery): R signs as A.", R, A, "valid",
     records=[recA, recR], seats=[(A, R)])
case("seat_ended", "The bundle in force seats C for A, not R (a later bundle): kid_not_of_iss.", R, A,
     "invalid:kid_not_of_iss", records=[recA, recR], seats=[(A, C)])
case("bundle_pending", "The bundle in force is known and not held: Waiting on it.", R, A, "waiting:bundle",
     records=[recA, recR], pending=hashlib.sha256(b"bundle-in-force").digest())
case("seated_key_no_record", "The seated key needs no record of its own: the seat holds it.", R, A, "valid",
     records=[recA], seats=[(A, R)])

# ---- way (d): an occurrence of iss binds the key ----------------------------------------------------------------
oD = occ_row(A, D)
case("occurrence_binds", "A's occurrence binds D (phone), voiced by A and by D: D signs as A.", D, A, "valid",
     records=[recA, recD], occurrences=[oD.by(A, A), oD.by(D, D)])
case("possession_signed_as_identity", "D's voice over the occurrence is signed under A's iss (v2's form): no proof "
     "of possession, which is D's statement as itself (rc21 90d537b). Waiting on D's own voice.", D, A,
     "waiting:voice", records=[recA, recD], occurrences=[oD.by(A, A), oD.by(D, A)])
case("occurrence_lacks_possession", "Only A's voice is held: Waiting on D's.", D, A, "waiting:voice",
     records=[recA, recD], occurrences=[oD.by(A, A)])
case("occurrence_lacks_identity_voice", "Only D's voice is held: Waiting on a voice of A.", D, A, "waiting:voice",
     records=[recA, recD], occurrences=[oD.by(D, D)])
oE = occ_row(A, E, device_class="agent")
case("agent_under_person", "An agent key bound under a person's identity: never (CC 2.4.1.1).", E, A,
     "invalid:kid_not_of_iss", records=[recA, recE], occurrences=[oE.by(A, A), oE.by(E, E)])
oE2 = occ_row(A, E, device_class="server")
case("agent_record_under_person", "An agent-record key as a server occurrence of a person: never.", E, A,
     "invalid:kid_not_of_iss", records=[recA, recE], occurrences=[oE2.by(A, A), oE2.by(E, E)])
ev = evict_row(A, D, T0 + 50)
case("occurrence_evicted", "A evicts D effective T0+50; D's statement at T0+100: kid_not_of_iss.", D, A,
     "invalid:kid_not_of_iss", records=[recA, recD], occurrences=[oD.by(A, A), oD.by(D, D)], evictions=[ev.by(A, A)])
case("evicted_later", "The eviction is effective at T0+200; a statement at T0+100 still reads.", D, A, "valid",
     records=[recA, recD], occurrences=[oD.by(A, A), oD.by(D, D)], evictions=[evict_row(A, D, T0 + 200).by(A, A)])
case("eviction_by_stranger", "An eviction signed by B (not A's key) evicts nothing.", D, A, "valid",
     records=[recA, recB, recD], occurrences=[oD.by(A, A), oD.by(D, D)], evictions=[ev.by(B, B)])
oDnh = occ_row(A, D, head=False)
case("occurrence_names_no_head", "An occurrence whose refs name no self-roster head breaks its family's payload rule.",
     D, A, "invalid:kid_not_of_iss", records=[recA, recD], occurrences=[oDnh.by(A, A), oDnh.by(D, D)])
Z = Key(40)
case("eviction_signer_not_held", "An eviction of D signed by a key whose record is not held has not concluded; a "
     "Waiting row counts for nothing (CC 2.7), so D still signs as A. The caller sees it as a pending eviction.",
     D, A, "valid",
     records=[recA, recD], occurrences=[oD.by(A, A), oD.by(D, D)], evictions=[evict_row(A, D, T0 + 50).by(Z, A)])
S = Key(5)
forged = Row(KR, A.iss, krec(A, ["agent"], until=T0 + 10_000_000)).by(S, S)
case("forged_record_does_not_unperson", "S files a record of A's key saying agent; the guard reads only A's own "
     "verified record, so an agent occurrence under A stays refused.", E, A, "invalid:kid_not_of_iss",
     records=[recA, forged, recE], occurrences=[oE.by(A, A), oE.by(E, E)])
badR = rec_row(R, ["user"], until=T0 + 10_000_000).by(R, R)   # a user record may not state an end: refused
case("seat_shadows_bad_record", "R is seated for A, and R's own record breaks the end rule: the seat holds R.", R, A,
     "valid", records=[recA, badR], seats=[(A, R)])
oDint = occ_row(A, D)
oDint.payload[7] = 1
oDint.id = row_id("scores", OCC, oDint.sub, A.iss, oDint.payload)
case("occurrence_integer_key", "An occurrence payload with an integer-keyed member: its open tail admits text keys "
     "only.", D, A, "invalid:kid_not_of_iss", records=[recA, recD], occurrences=[oDint.by(A, A), oDint.by(D, D)])
oDB = occ_row(B, D)
case("occurrence_of_other_identity", "B's occurrence binds D; D signs as A: kid_not_of_iss. The occurrence of "
     "another identity alone would wait on the proof (CC's step-8 ruling, 2026-12-01); D's own record, held, is a "
     "key record of another identity and disproves it.", D, A,
     "invalid:kid_not_of_iss", records=[recA, recB, recD], occurrences=[oDB.by(B, B), oDB.by(D, D)])
oDend = occ_row(A, D, until=T0 + 50)
case("occurrence_ended", "A's occurrence of D ends at T0+50; a statement at T0+100 waits on a covering one.", D, A,
     "waiting:covering", records=[recA, recD], occurrences=[oDend.by(A, A), oDend.by(D, D)])
case("occurrence_voiced_by_stranger", "The identity voice is B's (iss B), not A's: Waiting on a voice of A.", D, A,
     "waiting:voice", records=[recA, recB, recD], occurrences=[oD.by(B, B), oD.by(D, D)])

# ---- location_proof: authored by its subject alone (CC 2.6.1.3, rc21 family model) ----------------------------
lp = dict(SELF, asserted_at=T0 + 100, author=A.iss, dimension="location_proof:v1")
case("location_proof_by_subject", "location_proof with iss = sub = author: Valid under the vendored model.", A, A,
     "valid", payload=lp, family=LP, sub=A.iss, records=[recA], level="family")
case("location_proof_other_sub", "location_proof whose sub is B, author and iss A: the author is not the subject.",
     A, A, "family:iss_not_in_role", payload=lp, family=LP, sub=B.iss, records=[recA], level="family")
case("location_proof_by_other", "location_proof about A (author A) signed by B as itself: refused.", B, B,
     "family:iss_not_in_role", payload=lp, family=LP, sub=A.iss, records=[recB], level="family")

# ================================================================================================================
# Section "placement" (new in v5): CC 2.1 and CC 2.6.1.11 at rc23-pre12.
# ================================================================================================================
P = "placement"
rA_un = rec_row(A, ["user"], placed=False)
recA_un = rA_un.by(A, A)
case("record_unplaced_waits", "A's only record states no cohort_scope and no genesis bundle Valid under the "
     "reader's anchor names it: the record waits on its placement, and so does A's statement.", A, A,
     "waiting:placement", records=[recA_un], waiting_on=rA_un.id, section=P)
case("record_unplaced_placed_by_genesis", "As record_unplaced_waits, with a genesis bundle Valid under the anchor "
     "naming the record's row: it is read at federation and A's statement reads.", A, A, "valid",
     records=[recA_un], genesis_placed=[rA_un.id], section=P)
case("record_unplaced_genesis_names_other", "A genesis bundle names another row (A's placed record), not the "
     "unplaced one held: it still waits.", A, A, "waiting:placement", records=[recA_un], genesis_placed=[rA.id],
     waiting_on=rA_un.id, section=P)
case("record_placed_beside_unplaced", "A's placed record is held after the unplaced one: the key's own latest "
     "statement is read, and it is placed.", A, A, "valid", records=[recA_un, recA], section=P)
oD_un = occ_row(A, D, placed=False)
case("occurrence_unplaced_waits", "A's occurrence of D states no cohort_scope: D's own voice over it waits on its "
     "placement, so D's statement as A waits.", D, A, "waiting:placement",
     records=[recA, recD], occurrences=[oD_un.by(A, A), oD_un.by(D, D)], waiting_on=oD_un.id, section=P)
case("occurrence_unplaced_placed_by_genesis", "As occurrence_unplaced_waits, the occurrence's row named by a "
     "genesis bundle Valid under the anchor: D signs as A.", D, A, "valid",
     records=[recA, recD], occurrences=[oD_un.by(A, A), oD_un.by(D, D)], genesis_placed=[oD_un.id], section=P)
ev_un = evict_row(A, D, T0 + 50, placed=False)
case("eviction_unplaced_evicts_nothing", "An eviction states no cohort_scope: only a key record or an occurrence "
     "may wait on a genesis placement, so the eviction is Invalid and evicts nothing; D still signs as A.", D, A,
     "valid", records=[recA, recD], occurrences=[oD.by(A, A), oD.by(D, D)], evictions=[ev_un.by(A, A)], section=P)
case("statement_unplaced", "The row signed states no cohort_scope (CC 2.1: no wire default).", A, A,
     "invalid:edition2_payload_invalid:cohort_scope", payload={"asserted_at": T0 + 100, "author": A.iss},
     records=[recA], section=P)
case("statement_unplaced_genesis_named", "The row signed (an evidence row) states no cohort_scope and a genesis "
     "bundle names it: only a key record or an occurrence is placed so.", A, A,
     "invalid:edition2_payload_invalid:cohort_scope", payload={"asserted_at": T0 + 100, "author": A.iss},
     records=[recA], genesis_placed=[row_id("scores", FAM, "subject-1", A.iss,
                                            {"asserted_at": T0 + 100, "author": A.iss})], section=P)
case("statement_scope_unknown", "cohort_scope not one of the seven.", A, A,
     "invalid:edition2_payload_invalid:cohort_scope",
     payload={"cohort_scope": "galaxy", "asserted_at": T0 + 100, "author": A.iss}, records=[recA], section=P)
case("statement_community_without_id", "cohort_scope community with no community_id.", A, A,
     "invalid:edition2_payload_invalid:community_id",
     payload={"cohort_scope": "community", "asserted_at": T0 + 100, "author": A.iss}, records=[recA], section=P)
case("statement_community_with_id", "cohort_scope community with its community_id, a group reference.", A, A,
     "valid", payload={"cohort_scope": "community", "community_id": group_ref(b"community-1"),
                       "asserted_at": T0 + 100, "author": A.iss}, records=[recA], section=P)
case("statement_self_with_community_id", "cohort_scope self carrying a community_id it does not ask.", A, A,
     "invalid:edition2_payload_invalid:community_id",
     payload={"cohort_scope": "self", "community_id": group_ref(b"community-1"), "asserted_at": T0 + 100,
              "author": A.iss}, records=[recA], section=P)
case("statement_family_without_id", "cohort_scope family with no family_id.", A, A,
     "invalid:edition2_payload_invalid:family_id",
     payload={"cohort_scope": "family", "asserted_at": T0 + 100, "author": A.iss}, records=[recA], section=P)
case("statement_family_with_id", "cohort_scope family with its family_id.", A, A, "valid",
     payload={"cohort_scope": "family", "family_id": group_ref(b"family-1"), "asserted_at": T0 + 100,
              "author": A.iss}, records=[recA], section=P)
case("statement_affiliations_id_not_group", "cohort_scope affiliations whose community_id is no group reference.",
     A, A, "invalid:edition2_payload_invalid:community_id",
     payload={"cohort_scope": "affiliations", "community_id": "community-1", "asserted_at": T0 + 100,
              "author": A.iss}, records=[recA], section=P)
case("statement_federation", "cohort_scope federation.", A, A, "valid",
     payload={"cohort_scope": "federation", "asserted_at": T0 + 100, "author": A.iss}, records=[recA], section=P)

# ---- output: one id space, files under 1000 KB ----------------------------------------------------------------
assert len({c["id"] for c in cases}) == len(cases)
DESC = ("Known answers for the key check of CC 2.6.1.8 step 8 (the key iss names, a rotation chain, a seat of the "
        "bundle in force, an admitted occurrence; Waiting on what is not held; half-open coverage), the end rule of "
        "step 4, and the placement rule of CC 2.1 / CC 2.6.1.11 (CIRISConstitution v1.0-rc23-pre12): v1's, v3's and "
        "v4's cases re-minted with every row placed, and new placement cases. directory: raw (held_key_seeds, keys "
        "by thumbprint) or records (key records, admitted occurrences, evictions, the bundle in force's seats as "
        "[issuer seed, seated key seed], a pending bundle, and the rows a genesis bundle Valid under the anchor "
        "names, genesis_placed_hex). level: statement or family (vendored model). expect: valid, "
        "waiting:{kid,record,voice,bundle,covering,proof,placement} (waiting_on_hex where named: the kid or row id "
        "waited on), invalid:<token>[:<member>] or family:<fault>. Keys are from seeds: ML-DSA-65 seed [n]*32, "
        "Ed25519 seed [n+100]*32.")
outdir = sys.argv[1]
LIMIT = 950_000
chunks, cur, size = [], [], 0
for c in cases:
    n = len(json.dumps(c, indent=1)) + 4
    if cur and size + n > LIMIT:
        chunks.append(cur); cur, size = [], 0
    cur.append(c); size += n
chunks.append(cur)
names = ["key_of_iss_v5.json"] + [f"key_of_iss_v5_{i}.json" for i in range(1, len(chunks))]
for i, (name, chunk) in enumerate(zip(names, chunks)):
    doc = {"description": DESC, "generator": "gen_key_of_iss_v5.py", "part": i, "parts": names, "cases": chunk}
    with open(f"{outdir}/{name}", "w") as f:
        f.write(json.dumps(doc, indent=1) + "\n")
    print(name, len(chunk), file=sys.stderr)
