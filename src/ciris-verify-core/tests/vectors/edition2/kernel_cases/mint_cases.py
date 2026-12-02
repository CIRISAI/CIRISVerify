# mint_cases.py: mint CIRISKernel's neutral conformance cases (VECTORS.md, form "ciris-kernel-cases/1") into signed
# `ceg-row/2` statements and `ceg-genesis-bundle/2` / `ceg-revocation-snapshot/2` objects, under Kernel's
# WIRE_MAP.md (CIRISKernel release-0.5.0, 8e99657). The question and the expected answer of each case are Kernel's
# and are carried through untouched: this tool computes bytes and ids, never an answer.
#
#   python3 -I mint_cases.py --cases <kernel cases file> --out <dir> [--name <stem>] [--check]
#
# It writes <stem>.json (the minted cases: every statement's id, every label's row or object id, every key's
# thumbprint and identity reference, the groups' ids, the reader and the questions) and <stem>_pool_N.json (the
# statement bytes, keyed by the first 16 hex of their SHA-256, split so each file stays under 1000 KB). With
# --check it mints again and fails if the files on disk differ.
#
# Conventions (VECTORS.md, WIRE_MAP.md; where neither states one, verify's, marked VERIFY):
#   - key n: ML-DSA-65 seed [n; 32], Ed25519 seed [n + 100; 32]; composite public key ML-DSA-65 then Ed25519
#     (1984 bytes); its COSE key {1: 7, 3: -70100, -1: pub}; kid = SHA-256(CDE(cose key)) (RFC 9679).
#   - a row statement's protected header {1: -70100, 3: cty, 4: kid, 15: claims, 16: "ceg-row/2", -70001: row
#     type, -70002: family}; claims {1: iss, 2: sub, 6: floor(asserted_at / 1000), -70003: 2}, with 5 (nbf) from
#     valid_from and 4 (exp) from valid_until where the payload carries them.
#   - an object statement's protected header {1: -70100, 4: kid, 15: claims, 16: typ}; claims the closed set iss,
#     -70003 = 2, iat, and sub (a bundle: its family_key_id; a snapshot: the stated sub, else its author's
#     identity reference).
#   - row id SHA-256(CDE(["CEG-row/2", type, family, sub, author or null, payload bytes])); statement id
#     SHA-256(CDE(["CEG-statement-id/2", protected bytes, payload bytes])); object id SHA-256(CDE(["CEG-object/2",
#     typ, author or null, payload bytes])). A refs entry is [2, [-16, id]].
#   - a minter-supplied key:record: payload {key, author (the key's identity), asserted_at 0, identity_type},
#     valid_until 7776000000 ms (90 days, a TEST CONSTANT) or supplied_until where the end rule requires one
#     (node or agent, not a room key); sub the key's own identity reference; one statement, by the key itself.
#     An accord_holder's record carries MOCK custody (attestation_evidence: YubiKey_5_FIPS, removable_offline, a
#     PIV 9c leaf and f9 under the mock attestation root of gen_genesis_bundles_v6.py, the root verify's tests
#     supply; its DER is written to the output as `mock_attestation_root_der_hex`).
#   - placement (CC 2.1, CC 3.1, kernel-v0.6.11): a minter-supplied record states the key entry's `scope` and its
#     group id, exactly; with no `scope` (a record the case's first genesis bundle names) it states none. A
#     serve-node binding states `federation` where its node's entry has a `scope`, else none.
#   - a minter-supplied serve-node binding: the node's identity:occurrence (identity_key_id = occurrence_key_id =
#     author = sub the node, device_class "server", refs.head its own record, refs.also.cites its record), with
#     the transport members gen_genesis_bundles_v6.py gives a seat (VERIFY). A bundle's refs.also.cites gains
#     every supplied record of its holders and serve nodes and every supplied binding.
#   - $xwing_pubkey {seed: n}: the X-Wing public key of the 32-byte secret key [n; 32]
#     (draft-connolly-cfrg-xwing-kem: SHAKE-256 expansion to ML-KEM-768 and X25519) (VERIFY).
#   - $commitment [names]: [-16, SHA-256(CDE(["CEG-recovery/2", the set of the keys' COSE keys]))].
#   - $seat_commitment: [-16, SHA-256(CDE(["CEG-seat/2", group id, room key thumbprint, person's identity
#     reference, nonce]))].
#   - $room_wrap {seed, dek, eseed}: a key_grant's wrapped_dek to a room key (CC 2.6.1.11): HPKE base mode over
#     X-Wing to the room key whose X-Wing secret is the seed byte x 32 ($xwing_pubkey's), info CEG-room-wrap/2, empty
#     aad, plaintext CDE({"dek": dek}), X-Wing's randomness the 64-byte eseed; enc (1120 bytes) then ciphertext.
#   - $group: "group-" + base64url-nopad(SHA-256(CDE(["CEG-group/2", group_kind, the set of the first members'
#     identity references, founded_at, nonce]))), or the stated id.
#
# Its own CBOR deterministic encoder (RFC 8949 4.2.1), dilithium-py (FIPS 204, deterministic), pyca/cryptography
# (Ed25519, X25519, X.509) and kyber-py (ML-KEM-768). It shares no code with verify.
import base64, datetime, hashlib, json, os, sys
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import hmac
from dilithium_py.ml_dsa import ML_DSA_65
from kyber_py.ml_kem import ML_KEM_768

FORM = "ciris-kernel-cases/1"
MINTED_FORM = "ciris-verify-minted-cases/1"
PREFIX = b"CompositeAlgorithmSignatures2025"
LABEL = b"COMPSIG-MLDSA65-Ed25519-SHA512"
IREF = "urn:ietf:params:oauth:ckt:sha-256:"
CTY = "application/vnd.ciris.row+cbor"
ROW_TYPES = ("scores", "delegates_to", "supersedes", "withdraws", "recants")
OBJ_TYPES = ("ceg-genesis-bundle/2", "ceg-revocation-snapshot/2")
SUPPLIED_UNTIL = 7_776_000_000          # 90 days: a test constant of the vectors, not a rule
POOL_LIMIT = 900_000                    # bytes of JSON per pool file


class CaseError(Exception):
    pass


def refuse(case, msg):
    raise CaseError("%s: %s" % (case, msg))


# ---------------------------------------------------------------- CBOR, deterministic, with faults at a path
class Tag:
    def __init__(self, n, v): self.n, self.v = n, v


def head(major, n, longer=False):
    m = major << 5
    sizes = ((24, 1), (25, 2), (26, 4), (27, 8))
    if n < 24 and not longer: return bytes([m | n])
    for ai, size in sizes:
        if n < 1 << (8 * size):
            if longer:                       # the next size up: a non-shortest head
                longer = False
                continue
            return bytes([m | ai]) + n.to_bytes(size, "big")
    raise ValueError(n)


def enc(v, path="", fault=None):
    """CDE; `fault` = (path, how) encodes the member at that path a second way."""
    how = fault[1] if fault and fault[0] == path else None
    if v is None: return b"\xf6"
    if v is True: return b"\xf5"
    if v is False: return b"\xf4"
    if isinstance(v, int):
        if how == "non_shortest_int":
            return head(0, v, True) if v >= 0 else head(1, -1 - v, True)
        return head(0, v) if v >= 0 else head(1, -1 - v)
    if isinstance(v, bytes): return head(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode(); return head(3, len(b)) + b
    if isinstance(v, list):
        body = b"".join(enc(x, "%s.%d" % (path, i), fault) for i, x in enumerate(v))
        if how == "indefinite_length": return b"\x9f" + body + b"\xff"
        return head(4, len(v)) + body
    if isinstance(v, dict):
        items = sorted((enc(k), enc(x, "%s.%s" % (path, k), fault)) for k, x in v.items())
        assert len({k for k, _ in items}) == len(items)
        if how == "unsorted_map_keys":
            if len(items) < 2: raise CaseError("unsorted_map_keys at %s: a map of fewer than two members" % path)
            items = items[::-1]
        body = b"".join(k + x for k, x in items)
        if how == "indefinite_length": return b"\xbf" + body + b"\xff"
        return head(5, len(items)) + body
    if isinstance(v, Tag): return head(6, v.n) + enc(v.v, path, fault)
    raise TypeError(v)


def sha(b): return hashlib.sha256(b).digest()
def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def iref_of(d): return IREF + b64u(d)
def cset(xs): return sorted(xs, key=enc)
def hd(d): return [-16, d]
def rref(d): return [2, hd(d)]


# ---------------------------------------------------------------- keys
_KEYS = {}


class Key:
    def __init__(self, n):
        self.n = n
        self.ml_pk, self.ml_sk = ML_DSA_65.key_derive(bytes([n]) * 32)
        self.ed = Ed25519PrivateKey.from_private_bytes(bytes([n + 100]) * 32)
        self.ed_pk = self.ed.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
        self.pub = self.ml_pk + self.ed_pk
        assert len(self.pub) == 1984
        self.cose = {1: 7, 3: -70100, -1: self.pub}
        self.kid = sha(enc(self.cose))
        self.iref = iref_of(self.kid)

    def sign(self, m):
        mp = PREFIX + LABEL + b"\x00" + hashlib.sha512(m).digest()
        s = ML_DSA_65.sign(self.ml_sk, mp, ctx=LABEL, deterministic=True) + self.ed.sign(mp)
        assert len(s) == 3373
        return s


def key_of_seed(n):
    if n not in _KEYS: _KEYS[n] = Key(n)
    return _KEYS[n]


# ---------------------------------------------------------------- X-Wing, the mock PIV PKI, a seat's binding
def x25519_pub(sk):
    return X25519PrivateKey.from_private_bytes(sk).public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)


def xwing_pk(sk):
    x = hashlib.shake_256(sk).digest(96)
    ek, _ = ML_KEM_768._keygen_internal(x[:32], x[32:64])
    pk = ek + x25519_pub(x[64:])
    assert len(pk) == 1216
    return pk


def x25519_dh(k, u):
    return X25519PrivateKey.from_private_bytes(k).exchange(X25519PublicKey.from_public_bytes(u))


def xwing_encaps(pk, eseed):                         # X-Wing Encaps with the 64-byte seed as its randomness
    assert len(pk) == 1216 and len(eseed) == 64
    pk_m, pk_x = pk[:1184], pk[1184:]
    ct_x = x25519_pub(eseed[32:])
    ss_m, ct_m = ML_KEM_768._encaps_internal(pk_m, eseed[:32])
    ss = hashlib.sha3_256(ss_m + x25519_dh(eseed[32:], pk_x) + ct_x + pk_x + bytes.fromhex("5c2e2f2f5e5c")).digest()
    return ct_m + ct_x, ss


HPKE_SUITE = b"HPKE" + bytes.fromhex("647a00010002")     # X-Wing, HKDF-SHA256, AES-256-GCM (RFC 9180)


def hpke_base_seal(pk, eseed, info, aad, pt):
    def ext(salt, label, ikm):
        return hmac.new(salt or bytes(32), b"HPKE-v1" + HPKE_SUITE + label + ikm, hashlib.sha256).digest()

    def exp(prk, label, ctx, n):
        info_, out, t, i = n.to_bytes(2, "big") + b"HPKE-v1" + HPKE_SUITE + label + ctx, b"", b"", 1
        while len(out) < n:
            t = hmac.new(prk, t + info_ + bytes([i]), hashlib.sha256).digest(); out += t; i += 1
        return out[:n]
    enc_, ss = xwing_encaps(pk, eseed)
    ctx = b"\x00" + ext(b"", b"psk_id_hash", b"") + ext(b"", b"info_hash", info)
    secret = ext(ss, b"secret", b"")
    return enc_ + AESGCM(exp(secret, b"key", ctx, 32)).encrypt(exp(secret, b"base_nonce", ctx, 12), pt, aad)


NB = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
NA = datetime.datetime(2099, 12, 31, tzinfo=datetime.timezone.utc)
OID_FW, OID_TOUCH, OID_FIPS = "1.3.6.1.4.1.41482.3.3", "1.3.6.1.4.1.41482.3.8", "1.3.6.1.4.1.41482.3.10"


def _name(cn): return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(subject, issuer, pub, signer, serial, exts=()):
    b = (x509.CertificateBuilder().subject_name(_name(subject)).issuer_name(_name(issuer)).public_key(pub)
         .serial_number(serial).not_valid_before(NB).not_valid_after(NA))
    for oid, val in exts:
        b = b.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier(oid), val), critical=False)
    return b.sign(signer, None).public_bytes(ser.Encoding.DER)


ROOT_CN = "Yubico PIV Attestation (MOCK root, test only)"       # gen_genesis_bundles_v6.py's ROOT
ROOT_KEY = Ed25519PrivateKey.from_private_bytes(sha(ROOT_CN.encode()))
ROOT_DER = _cert(ROOT_CN, ROOT_CN, ROOT_KEY.public_key(), ROOT_KEY, 1)


def yubikey_chain(ed_pub, n):
    f9k = Ed25519PrivateKey.from_private_bytes(sha(b"f9" + bytes([n]) + ROOT_CN.encode()))
    f9cn = "YubiKey PIV Attestation f9 (MOCK %d)" % n
    f9 = _cert(f9cn, ROOT_CN, f9k.public_key(), ROOT_KEY, 100 + n, [(OID_FIPS, b"")])
    leaf = _cert("YubiKey PIV Attestation 9c (MOCK %d)" % n, f9cn, Ed25519PublicKey.from_public_bytes(ed_pub), f9k,
                 200 + n, [(OID_FW, b"\x04\x03\x05\x07\x04"), (OID_TOUCH, b"\x04\x02\x01\x02")])
    return [leaf, f9]


def rns_destination_hash(x, e, app, aspects):          # CC 3.3.6.3
    name = app + "".join("." + a for a in aspects)
    return sha(sha(name.encode())[:10] + sha(x + e)[:16])[:16]


def seat_members(k):
    n = bytes([k.n])
    rx, re_ = x25519_pub(sha(b"rns-x" + n)), \
        Ed25519PrivateKey.from_private_bytes(sha(b"rns-ed" + n)).public_key().public_bytes(ser.Encoding.Raw,
                                                                                          ser.PublicFormat.Raw)
    td = {"reticulum_x25519_pubkey": rx, "reticulum_ed25519_pubkey": re_, "app_name": "ciris.federation",
          "aspects": ["serve"], "destination_hash": rns_destination_hash(rx, re_, "ciris.federation", ["serve"])}
    hint = [1, (4242).to_bytes(2, "big") + ("seat%d.genesis.example.net" % k.n).encode()]
    return {"transport_destination": td, "transit_xwing_pubkey": xwing_pk(sha(b"transit" + n)),
            "onion_hop_xwing_pubkey": xwing_pk(sha(b"onion" + n)), "device_class": "server", "dial_hints": [hint]}


# ---------------------------------------------------------------- one case
class Minter:
    def __init__(self, case):
        self.c = case
        self.cid = case.get("id", "?")
        self.keys = {}          # name -> Key
        self.kspec = {}         # name -> key entry
        self.groups = {}        # name -> group id
        self.rows = dict(case.get("rows") or {})
        self.objects = dict(case.get("objects") or {})
        self.ids = {}           # label -> (kind, id bytes)
        self.built = {}         # label -> (payload value, payload bytes)
        self.building = set()
        self.supplied = []      # (label, of-label, key name)
        self.check_case()
        self.read_keys()
        self.read_groups()
        self.supply()

    # ---- the prose rules VECTORS.md marks
    def check_case(self):
        c = self.c
        for m in ("id", "source", "keys", "statements", "reader", "questions"):
            if m not in c: refuse(self.cid, "no %s" % m)
        clash = set(self.rows) & set(self.objects)
        if clash: refuse(self.cid, "labels both a row and an object: %s" % sorted(clash))

    def read_keys(self):
        seeds = set()
        for k in self.c["keys"]:
            n = k["seed"]
            if not 1 <= n <= 155: refuse(self.cid, "seed %d out of 1..155" % n)
            if n in seeds: refuse(self.cid, "two keys share seed %d" % n)
            seeds.add(n)
            if k["name"] in self.keys: refuse(self.cid, "key %s named twice" % k["name"])
            t = set(k["identity_type"])
            if t & {"user", "accord_holder"} and t & {"node", "agent"}:
                refuse(self.cid, "key %s mixes a person type with node or agent" % k["name"])
            if (k["kind"] == "room") != ("room" in k): refuse(self.cid, "key %s: room iff kind room" % k["name"])
            self.keys[k["name"]] = key_of_seed(n)
            self.kspec[k["name"]] = k
        for name, k in self.kspec.items():
            if k["identity"] not in self.keys: refuse(self.cid, "key %s: identity %s unknown" % (name, k["identity"]))
            if k["kind"] == "genesis" and k["identity"] != name:
                refuse(self.cid, "genesis key %s names another identity" % name)

    def key(self, name):
        if name not in self.keys: refuse(self.cid, "unknown key %s" % name)
        return self.keys[name]

    def identity(self, name):
        self.key(name)
        return self.keys[self.kspec[name]["identity"]].iref

    def read_groups(self):
        for g, spec in ((self.c.get("placement") or {}).get("groups") or {}).items():
            if "id" in spec:
                self.groups[g] = spec["id"]
                continue
            f = spec["founding"]
            members = cset([self.identity(m) for m in f["first_members"]])
            nonce = self.value(f["nonce"], "placement")
            if not isinstance(nonce, bytes): refuse(self.cid, "group %s: nonce not bytes" % g)
            self.groups[g] = "group-" + b64u(sha(enc(["CEG-group/2", f["group_kind"], members,
                                                      self.ms(f["founded_at"]), nonce])))

    # ---- what the minter supplies
    def supply(self):
        for name, k in self.kspec.items():
            if k["records"] != "minter_supplies":
                for r in k["records"]:
                    if r not in self.rows: refuse(self.cid, "key %s: record %s not a row" % (name, r))
                continue
            label = "rec:" + name
            if label in self.rows or label in self.objects: refuse(self.cid, "label %s is the minter's" % label)
            t = k["identity_type"]
            p = {"key": {"$cose_key": name}, "asserted_at": {"$ms": 0}, "identity_type": {"$set": list(t)}}
            if ("node" in t or "agent" in t) and k["kind"] != "room":
                p["valid_until"] = k.get("supplied_until", {"$ms": SUPPLIED_UNTIL})
            elif "supplied_until" in k:
                p["valid_until"] = k["supplied_until"]
            if "accord_holder" in t:
                p["attestation_evidence"] = {"$custody": name}
            # Placement (CC 2.1, CC 3.1; kernel-v0.6.11): exactly what the key entry states, `scope` with its
            # group id where it has one. Absent only where the case's first genesis bundle names the record,
            # which that bundle places (CC 2.6.1.11).
            if "scope" in k:
                p["cohort_scope"] = k["scope"]
                for g in ("community_id", "family_id"):
                    if g in k: p[g] = k[g]
            self.rows[label] = {"row_type": "scores", "family": "key:record", "sub": {"$key_ref": name},
                                "authorship": "authored", "author": k["identity"], "payload": p, "_supplied": True}
            self.supplied.append((label, label, name))
        # a serve node's binding, for each node a bundle seats with a supplied record
        for olabel, o in self.objects.items():
            if o["typ"] != "ceg-genesis-bundle/2": continue
            cites = list(((o.get("refs") or {}).get("also") or {}).get("cites") or [])
            names = []
            for m in ("holders", "serve_nodes"):
                v = o["payload"].get(m)
                for x in (v or {}).get("$set", []):
                    if isinstance(x, dict) and "$identity" in x: names.append((m, x["$identity"]))
            for m, n in names:
                if n not in self.kspec or self.kspec[n]["records"] != "minter_supplies": continue
                cites.append({"label": "rec:" + n, "id": "row"})
                if m == "serve_nodes":
                    bl = "bind:" + n
                    if bl not in self.rows:
                        p = {"asserted_at": {"$ms": 0}, "identity_key_id": {"$identity": n},
                             "occurrence_key_id": {"$identity": n}, "$seat": n}
                        # A serve node's binding is used at the commons: `federation` where its record states a
                        # placement; unplaced beside a record the first bundle places (kernel-v0.6.11).
                        if "scope" in self.kspec[n]: p["cohort_scope"] = "federation"
                        self.rows[bl] = {"row_type": "scores", "family": "identity:occurrence",
                                         "sub": {"$identity": n}, "authorship": "authored", "author": n,
                                         "payload": p, "_supplied": True,
                                         "refs": {"head": {"label": "rec:" + n, "id": "row"},
                                                  "also": {"cites": [{"label": "rec:" + n, "id": "row"}]}}}
                        self.supplied.append((bl, bl, n))
                    cites.append({"label": bl, "id": "row"})
            if cites:
                seen, uniq = set(), []
                for r in cites:
                    if (r["label"], r["id"]) not in seen: seen.add((r["label"], r["id"])); uniq.append(r)
                refs = dict(o.get("refs") or {})
                refs["also"] = dict(refs.get("also") or {}, cites=uniq)
                self.objects[olabel] = dict(o, refs=refs)

    # ---- typed values
    def ms(self, v):
        if not (isinstance(v, dict) and set(v) == {"$ms"} and isinstance(v["$ms"], int) and v["$ms"] >= 0):
            refuse(self.cid, "not an ms-time: %r" % (v,))
        return v["$ms"]

    def value(self, v, where):
        if isinstance(v, bool) or v is None: return v
        if isinstance(v, int): return v
        if isinstance(v, float): refuse(self.cid, "%s: a JSON number with a fraction" % where)
        if isinstance(v, str): return self.fill_text(v, where)
        if isinstance(v, list): refuse(self.cid, "%s: a bare array (write $set, $seq or $tuple)" % where)
        if not isinstance(v, dict): refuse(self.cid, "%s: %r" % (where, v))
        tags = [k for k in v if k.startswith("$")]
        if not tags:
            out = {}
            for k, x in v.items():
                fk = self.fill_text(k, where)
                if fk in out: refuse(self.cid, "%s: two keys fill to %s" % (where, fk))
                out[fk] = self.value(x, where + "." + k)
            return out
        if len(v) != 1: refuse(self.cid, "%s: a typed value with other members" % where)
        t, a = tags[0], v[tags[0]]
        if t == "$ms": return self.ms(v)
        if t == "$bytes": return bytes.fromhex(a)
        if t == "$fill": return bytes([a["byte"]]) * a["len"]
        if t == "$decimal":
            e, m = a["exponent"], a["mantissa"]
            if e >= 0 or m % 10 == 0: refuse(self.cid, "%s: a decimal not normalised" % where)
            return Tag(4, [e, m])
        if t == "$set":
            xs = [self.value(x, where) for x in a]
            out = cset(xs)
            if len({enc(x) for x in out}) != len(out): refuse(self.cid, "%s: a set with a duplicate" % where)
            return out
        if t in ("$seq", "$tuple"): return [self.value(x, where) for x in a]
        if t == "$identity": return self.identity(a)
        if t == "$key_ref": return self.key(a).iref
        if t == "$kid": return self.key(a).kid
        if t == "$cose_key": return self.key(a).cose
        if t == "$group":
            if a not in self.groups: refuse(self.cid, "unknown group %s" % a)
            return self.groups[a]
        if t == "$digest": return hd(self.id_of(a, where))
        if t == "$commitment": return hd(sha(enc(["CEG-recovery/2", cset([self.key(n).cose for n in a])])))
        if t == "$xwing_pubkey": return xwing_pk(bytes([a["seed"]]) * 32)
        if t == "$room_wrap":                        # CC 2.6.1.11: HPKE base to a room key, enc (1120) then ct
            if set(a) != {"seed", "dek", "eseed"}: refuse(self.cid, "%s: $room_wrap takes seed, dek, eseed" % where)
            dek, es = self.value(a["dek"], where), self.value(a["eseed"], where)
            if not (isinstance(dek, bytes) and len(dek) == 32 and isinstance(es, bytes) and len(es) == 64):
                refuse(self.cid, "%s: $room_wrap dek 32 bytes, eseed 64 bytes" % where)
            return hpke_base_seal(xwing_pk(bytes([a["seed"]]) * 32), es, b"CEG-room-wrap/2", b"", enc({"dek": dek}))
        if t == "$seat_commitment":
            nonce = self.value(a["nonce"], where)
            room = self.value({"$group": a["room"]}, where)
            return hd(sha(enc(["CEG-seat/2", room, self.key(a["room_key"]).kid, self.identity(a["person"]), nonce])))
        if t == "$custody":                          # the minter's own: a supplied holder record's evidence
            k = self.key(a)
            return {"hardware_class": "YubiKey_5_FIPS", "pq_custody": "removable_offline",
                    "chain": yubikey_chain(k.ed_pk, k.n)}
        refuse(self.cid, "%s: unknown typed value %s" % (where, t))

    PLACEHOLDER = __import__("re").compile(r"\{(identity|group|thumb):([^{}]+)\}")

    def fill_text(self, d, where):
        """{identity:NAME} (the identity reference of NAME's identity), {group:NAME} (the group id) and
        {thumb:NAME} (the bare base64url thumbprint of key NAME), in a dimension, a text value or a map key."""
        def one(m):
            kind, nm = m.group(1), m.group(2)
            if kind == "thumb": return b64u(self.key(nm).kid)
            if kind == "identity": return self.identity(nm)
            if nm not in self.groups: refuse(self.cid, "%s: unknown group %s" % (where, nm))
            return self.groups[nm]
        return self.PLACEHOLDER.sub(one, d)

    def fill_dimension(self, d):
        out = self.fill_text(d, "dimension")
        if "{" in out: refuse(self.cid, "dimension placeholder left in %s" % d)
        return out

    def family_matches(self, family, dim):
        """The dimension resolves to the family: `.name` takes one segment, `.` any, the rest literal;
        the dimension's last segment is its version."""
        fs, ds = family.split(":"), dim.split(":")
        if len(ds) < 2 or not ds[-1].startswith("v"): return False
        ds = ds[:-1]
        if fs and fs[-1] == ".version": fs, ds = fs[:-1], ds          # trust:.job:.version: the version is the dim's
        if any(f == "." for f in fs): return len(ds) >= len(fs) - 1
        return len(fs) == len(ds) and all(f.startswith(".") or f == d for f, d in zip(fs, ds))

    def refs_value(self, refs, where):
        if not refs: return None
        def one(r): return rref(self.id_of(r, where))
        def many(rs):
            out = cset([one(r) for r in rs])
            if len({enc(x) for x in out}) != len(out): refuse(self.cid, "%s: refs set with a duplicate" % where)
            return out
        out = {}
        for m in ("head", "prev", "answers", "target"):
            if m in refs: out[m] = one(refs[m])
        for m in ("further_heads", "further_prev", "trusted_through"):
            if refs.get(m): out[m] = many(refs[m])
        if refs.get("trusted_through") and len(refs["trusted_through"]) > 64:
            refuse(self.cid, "%s: trusted_through over 64" % where)
        also = {}
        for m, x in (refs.get("also") or {}).items():
            if not x: continue
            if m in ("under", "stands_on", "voice") and len(x) != 1:
                refuse(self.cid, "%s: also.%s holds exactly one" % (where, m))
            if m == "ack" and not 1 <= len(x) <= 256: refuse(self.cid, "%s: also.ack 1..256" % where)
            also[m] = many(x)
        if also: out["also"] = also
        return out or None

    # ---- rows and objects: payload and id
    def payload_of(self, label):
        if label in self.built: return self.built[label][0]
        if label in self.building: refuse(self.cid, "a cycle through %s" % label)
        self.building.add(label)
        where = label
        if label in self.rows:
            r = self.rows[label]
            if r["row_type"] not in ROW_TYPES: refuse(self.cid, "%s: row type %s" % (label, r["row_type"]))
            if (r["authorship"] == "authored") != ("author" in r):
                refuse(self.cid, "%s: author iff authored" % label)
            if r["row_type"] in ("withdraws", "recants") and "dimension" in r:
                refuse(self.cid, "%s: a %s carries no dimension" % (label, r["row_type"]))
            raw = dict(r["payload"])
            seat = raw.pop("$seat", None)
            p = {k: self.value(v, where + "." + k) for k, v in raw.items()}
            if seat is not None: p.update(seat_members(self.key(seat)))
            if "asserted_at" not in p: refuse(self.cid, "%s: no asserted_at" % label)
            for m in ("author", "dimension", "refs"):
                if m in r["payload"]: refuse(self.cid, "%s: payload carries %s" % (label, m))
            if "author" in r: p["author"] = self.identity(r["author"])
            if "dimension" in r:
                d = self.fill_dimension(r["dimension"])
                if not self.family_matches(r["family"], d):
                    refuse(self.cid, "%s: dimension %s does not resolve to %s" % (label, d, r["family"]))
                p["dimension"] = d
            rv = self.refs_value(r.get("refs"), where)
            if rv: p["refs"] = rv
        elif label in self.objects:
            o = self.objects[label]
            if o["typ"] not in OBJ_TYPES: refuse(self.cid, "%s: typ %s" % (label, o["typ"]))
            for m in ("author", "refs"):
                if m in o["payload"]: refuse(self.cid, "%s: payload carries %s" % (label, m))
            p = {k: self.value(v, where + "." + k) for k, v in o["payload"].items()}
            if "asserted_at" not in p: refuse(self.cid, "%s: no asserted_at" % label)
            if o["author"] is not None: p["author"] = self.identity(o["author"])
            rv = self.refs_value(o.get("refs"), where)
            if rv: p["refs"] = rv
            if o["typ"] == "ceg-genesis-bundle/2" and "sub" in o:
                refuse(self.cid, "%s: a genesis bundle states no sub" % label)
        else:
            refuse(self.cid, "unknown label %s" % label)
        self.building.discard(label)
        self.built[label] = (p, enc(p))
        return p

    def row_sub(self, label):
        r = self.rows[label]
        s = r["sub"]
        return s if isinstance(s, str) else self.value(s, label + ".sub")

    def id_of(self, ref, where):
        label, which = ref["label"], ref["id"]
        if which == "row" and label not in self.rows: refuse(self.cid, "%s: %s is not a row" % (where, label))
        if which == "object" and label not in self.objects:
            refuse(self.cid, "%s: %s is not an object" % (where, label))
        return self.object_id(label) if which == "object" else self.row_id(label)

    def row_id(self, label, p=None, plb=None):
        r = self.rows[label]
        if p is None:
            p = self.payload_of(label); plb = self.built[label][1]
        return sha(enc(["CEG-row/2", r["row_type"], r["family"], self.row_sub(label), p.get("author"), plb]))

    def object_id(self, label, p=None, plb=None):
        o = self.objects[label]
        if p is None:
            p = self.payload_of(label); plb = self.built[label][1]
        return sha(enc(["CEG-object/2", o["typ"], p.get("author"), plb]))

    # ---- statements
    def statement(self, st):
        label = st["of"]
        name = st["key"]
        k = self.key(name)
        spec = self.kspec[name]
        want = "self" if spec["kind"] == "genesis" else spec["kind"]
        if st["as"] != want: refuse(self.cid, "statement %s/%s: as %s, the key is %s" % (label, name, st["as"], want))
        p = self.payload_of(label)
        inside = self.covered(name, p["asserted_at"], label, st.get("outside_record", False))
        if st.get("outside_record") and inside:
            refuse(self.cid, "%s/%s is marked outside_record and lies inside a record of %s" % (label, name, name))
        fault = st.get("fault")
        efault = None
        if fault:
            kind = fault["kind"]
            if kind == "missing_member":
                p = drop_at(p, fault["path"], self.cid)
            elif kind == "unsorted_set":
                p = unsort_at(p, fault["path"], self.cid)
            elif kind == "second_encoding":
                efault = (fault["path"][len("payload"):], fault["how"])
                if not fault["path"].startswith("payload"): refuse(self.cid, "fault path %s" % fault["path"])
                get_at(p, fault["path"], self.cid)
        plb = enc(p, "", efault)
        if efault and plb == enc(p): refuse(self.cid, "second_encoding at %s changed nothing" % fault["path"])
        iss = self.identity(name)
        # An identity:occurrence binds a key by its own reference: occurrence_key_id written
        # {"$identity": NAME} for a key of kind occurrence names the person, binding the person's key to
        # itself and leaving NAME unbound. Write {"$key_ref": NAME}.
        if label in self.rows and self.rows[label]["family"] == "identity:occurrence":
            raw = self.rows[label]["payload"].get("occurrence_key_id")
            if isinstance(raw, dict) and set(raw) == {"$identity"} \
                    and self.kspec.get(raw["$identity"], {}).get("kind") == "occurrence":
                refuse(self.cid, "%s: occurrence_key_id is {\"$identity\": \"%s\"}, the person; a key of kind "
                       "occurrence is bound by {\"$key_ref\": \"%s\"}" % (label, raw["$identity"], raw["$identity"]))
        # A key revocation's sub is the revoked key's own reference (CC 2.4.1.1): sub written
        # {"$identity": NAME} for a key whose identity is another's (an occurrence or rotated key) names
        # that person's genesis key, revoking it in NAME's place. Write {"$key_ref": NAME}.
        if label in self.rows and self.rows[label]["family"] == "key:revocation":
            raw = self.rows[label].get("sub")
            if isinstance(raw, dict) and set(raw) == {"$identity"} \
                    and self.kspec.get(raw["$identity"], {}).get("identity", raw["$identity"]) != raw["$identity"]:
                refuse(self.cid, "%s: key:revocation sub is {\"$identity\": \"%s\"}, the person; the revoked "
                       "key is named by {\"$key_ref\": \"%s\"}" % (label, raw["$identity"], raw["$identity"]))
        # The bound key's own statement over its identity:occurrence is its proof of possession, signed as
        # itself (CC 2.6.1.7 way (a), CC 3.3.6.4; the family model's second-signer role `occurrence` names
        # occurrence_key_id, and a role's iss is the party it names): iss = the occurrence key, not the person.
        if label in self.rows and self.rows[label]["family"] == "identity:occurrence" \
                and p.get("occurrence_key_id") == k.iref and k.iref != iss:
            iss = k.iref
        if label in self.rows:
            r = self.rows[label]
            sub = self.row_sub(label)
            claims = {1: iss, 2: sub, 6: p["asserted_at"] // 1000, -70003: 2}
            if "valid_from" in p: claims[5] = p["valid_from"] // 1000
            if "valid_until" in p: claims[4] = p["valid_until"] // 1000
            if fault and fault["kind"] == "iat_mismatch": claims[6] = fault["iat"]
            prot = {1: -70100, 3: CTY, 4: k.kid, 15: claims, 16: "ceg-row/2", -70001: r["row_type"],
                    -70002: r["family"]}
            oid = ("row", sha(enc(["CEG-row/2", r["row_type"], r["family"], sub, p.get("author"), plb])))
        else:
            o = self.objects[label]
            claims = {1: iss, -70003: 2, 6: o["iat"]}
            if fault and fault["kind"] == "iat_mismatch": claims[6] = fault["iat"]
            if o["typ"] == "ceg-genesis-bundle/2":
                if "family_key_id" in p: claims[2] = p["family_key_id"]
                if not (fault and fault["kind"] == "iat_mismatch") and o["iat"] != p["asserted_at"] // 1000:
                    refuse(self.cid, "%s: iat is not floor(asserted_at / 1000)" % label)
            elif "sub" in o:
                claims[2] = o["sub"] if isinstance(o["sub"], str) else self.value(o["sub"], label + ".sub")
            elif o["author"] is not None:
                claims[2] = self.identity(o["author"])
            prot = {1: -70100, 4: k.kid, 15: claims, 16: o["typ"]}
            oid = ("object", sha(enc(["CEG-object/2", o["typ"], p.get("author"), plb])))
        pb = enc(prot)
        signer = k
        if fault and fault["kind"] == "wrong_signer": signer = self.key(fault["key"])
        sig = signer.sign(enc(["Signature1", pb, b"", plb]))
        if fault and fault["kind"] == "bad_signature_half":
            i = 0 if fault["half"] == "ml_dsa_65" else len(sig) - 1     # c-tilde's first byte; S's last
            sig = sig[:i] + bytes([sig[i] ^ 1]) + sig[i + 1:]
        bytes_ = enc(Tag(18, [pb, {}, plb, sig]))
        sid = sha(enc(["CEG-statement-id/2", pb, plb]))
        return bytes_, sid, oid

    def covered(self, name, at, label, excepted=False):
        """Every row instant of a case falls inside the record of the key that signs it (VECTORS.md, prose):
        a record covers [asserted_at, valid_until). A statement the case marks `outside_record` is the named
        exception: it must lie outside every record, and the door answers it Waiting (no record covers it)."""
        spec = self.kspec[name]
        if spec["records"] == "minter_supplies":
            spans = [(0, self.ms(spec["supplied_until"]) if "supplied_until" in spec else
                      (SUPPLIED_UNTIL if ("node" in spec["identity_type"] or "agent" in spec["identity_type"])
                       and spec["kind"] != "room" else None))]
        else:
            spans = []
            for r in spec["records"]:
                rp = self.payload_of(r)
                spans.append((rp["asserted_at"], rp.get("valid_until")))
        inside = any(a <= at and (u is None or at < u) for a, u in spans)
        if not inside and not excepted:
            refuse(self.cid, "%s's statement over %s at %d ms lies outside every record of %s %s"
                   % (name, label, at, name, spans))
        return inside

    def check_foundings(self):
        """The founding inputs MUST equal the first group:roster version's members of the same names
        (VECTORS.md, prose): a first version (no refs.head) placed in group g carries g's group_kind,
        founded_at and nonce, and its members are g's first members."""
        for g, spec in ((self.c.get("placement") or {}).get("groups") or {}).items():
            if "founding" not in spec: continue
            f = spec["founding"]
            for label, r in self.rows.items():
                if r["family"] != "group:roster" or (r.get("refs") or {}).get("head"): continue
                pl = r["payload"]
                if pl.get("group") != {"$group": g}: continue
                p = self.payload_of(label)
                want = {"group_kind": f["group_kind"], "founded_at": self.ms(f["founded_at"]),
                        "nonce": self.value(f["nonce"], "placement")}
                for m, v in want.items():
                    if p.get(m) != v:
                        refuse(self.cid, "%s: %s is %r, the founding of %s says %r" % (label, m, p.get(m), g, v))
                keys = sorted(x["key"] for x in p.get("members", []) if isinstance(x, dict))
                if keys != sorted(self.identity(n) for n in f["first_members"]):
                    refuse(self.cid, "%s: members are not the first members of %s" % (label, g))

    def mint(self):
        self.check_foundings()
        c = self.c
        out_st, labels = [], set()
        listed = [(None, {"of": l, "key": n, "as": "self" if self.kspec[n]["kind"] == "genesis"
                          else self.kspec[n]["kind"], "label": l}) for l, _, n in self.supplied]
        listed += [(i, st) for i, st in enumerate(c["statements"])]
        first_seen = {}
        for i, st in listed:
            label = st.get("label") or "%s/%s" % (st["of"], st["key"])
            if label in labels: refuse(self.cid, "statement label %s twice" % label)
            labels.add(label)
            self.order_check(st["of"], first_seen)
            first_seen.setdefault(st["of"], len(out_st))
            b, sid, (which, oid) = self.statement(st)
            e = {"label": label, "of": st["of"], "key": st["key"], "statement": put(b),
                 "statement_id_hex": sid.hex(), which + "_id_hex": oid.hex()}
            if i is None: e["supplied"] = True
            if "first_held_at" in st: e["first_held_at"] = st["first_held_at"]
            if "fault" in st: e["fault"] = st["fault"]
            if st.get("outside_record"): e["outside_record"] = True
            out_st.append(e)
        if "delivery_order" in c:
            d = c["delivery_order"]
            case_labels = [e["label"] for e in out_st if not e.get("supplied")]
            if sorted(d) != sorted(case_labels): refuse(self.cid, "delivery_order is not every statement once")
        names = {}
        for l in sorted(self.rows): names[l] = {"row_id_hex": self.row_id(l).hex()}
        for l in sorted(self.objects): names[l] = {"object_id_hex": self.object_id(l).hex()}
        keys = {n: {"seed": self.kspec[n]["seed"], "kid_hex": self.keys[n].kid.hex(), "key_ref": self.keys[n].iref,
                    "composite_hex": self.keys[n].pub.hex(),
                    "identity": self.identity(n)} for n in sorted(self.keys)}
        out = {"id": c["id"], "source": c["source"], "keys": keys, "groups": dict(sorted(self.groups.items())),
               "names": names, "statements": out_st, "reader": c["reader"], "questions": c["questions"]}
        if "delivery_order" in c: out["delivery_order"] = c["delivery_order"]
        return out

    def order_check(self, label, first_seen):
        """A row's or object's first statement comes after the first statement of every label it names."""
        if label in first_seen: return
        src = self.rows.get(label) or self.objects.get(label)
        for r in walk_refs(src.get("refs") or {}) + walk_digests(src.get("payload") or {}):
            if r not in first_seen and r != label:
                refuse(self.cid, "%s's first statement comes before any statement of %s, which it names" % (label, r))


def walk_refs(refs):
    out = []
    for m, v in refs.items():
        if m == "also":
            for x in v.values(): out += [r["label"] for r in x]
        elif isinstance(v, list): out += [r["label"] for r in v]
        else: out.append(v["label"])
    return out


def walk_digests(v):
    if isinstance(v, dict):
        if set(v) == {"$digest"}: return [v["$digest"]["label"]]
        return [x for w in v.values() for x in walk_digests(w)]
    if isinstance(v, list): return [x for w in v for x in walk_digests(w)]
    return []


def _steps(path, cid):
    if path == "payload": return []
    if not path.startswith("payload."): refuse(cid, "fault path %s does not start at payload" % path)
    return path.split(".")[1:]


def get_at(p, path, cid):
    cur = p
    for s in _steps(path, cid):
        if isinstance(cur, dict) and s in cur: cur = cur[s]
        else: refuse(cid, "fault path %s: no member %s" % (path, s))
    return cur


def drop_at(p, path, cid):
    st = _steps(path, cid)
    def rec(cur, i):
        if not isinstance(cur, dict) or st[i] not in cur: refuse(cid, "fault path %s: no member %s" % (path, st[i]))
        cur = dict(cur)
        if i == len(st) - 1: del cur[st[i]]
        else: cur[st[i]] = rec(cur[st[i]], i + 1)
        return cur
    return rec(p, 0)


def unsort_at(p, path, cid):
    st = _steps(path, cid)
    def rec(cur, i):
        if not isinstance(cur, dict) or st[i] not in cur: refuse(cid, "fault path %s: no member %s" % (path, st[i]))
        cur = dict(cur)
        if i == len(st) - 1:
            xs = cur[st[i]]
            if not isinstance(xs, list) or len(xs) < 2: refuse(cid, "unsorted_set at %s: not a set of two" % path)
            cur[st[i]] = sorted(xs, key=enc, reverse=True)
        else: cur[st[i]] = rec(cur[st[i]], i + 1)
        return cur
    return rec(p, 0)


POOL = {}


def put(b):
    k = sha(b).hex()[:16]
    assert POOL.get(k, b.hex()) == b.hex()
    POOL[k] = b.hex()
    return k


def mint_file(doc):
    if doc.get("form") != FORM: raise CaseError("form is %r, not %s" % (doc.get("form"), FORM))
    ids = [c.get("id") for c in doc["cases"]]
    if len(set(ids)) != len(ids): raise CaseError("case ids repeat")
    return [Minter(c).mint() for c in doc["cases"]]


def pools(pool):
    out, cur, size = [], {}, 0
    for k in sorted(pool):
        n = len(k) + len(pool[k]) + 8
        if cur and size + n > POOL_LIMIT:
            out.append(cur); cur, size = {}, 0
        cur[k] = pool[k]; size += n
    if cur: out.append(cur)
    return out


def main(argv):
    def arg(n, d=None): return argv[argv.index(n) + 1] if n in argv else d
    src, out_dir = arg("--cases"), arg("--out", ".")
    if not src: raise SystemExit("--cases <file> required")
    with open(src, "rb") as f: raw = f.read()
    doc = json.loads(raw)
    stem = arg("--name", os.path.splitext(os.path.basename(src))[0] + "_minted")
    cases = mint_file(doc)
    ps = pools(POOL)
    files = {}
    for i, p in enumerate(ps):
        files["%s_pool_%d.json" % (stem, i)] = json.dumps(p, indent=0, sort_keys=True) + "\n"
    main_doc = {"form": MINTED_FORM, "minted_from": {"form": doc["form"], "constitution": doc.get("constitution"),
                                                    "file_sha256": hashlib.sha256(raw).hexdigest()},
                "minter": "CIRISVerify tests/vectors/edition2/kernel_cases/mint_cases.py",
                "mock_attestation_root_der_hex": ROOT_DER.hex(),
                "pools": sorted(files), "cases": cases}
    files[stem + ".json"] = json.dumps(main_doc, indent=1, sort_keys=True) + "\n"
    bad = []
    for n, body in sorted(files.items()):
        path = os.path.join(out_dir, n)
        if len(body.encode()) >= 1_000_000: raise SystemExit("%s is over 1000 KB" % n)
        if "--check" in argv:
            if not os.path.exists(path) or open(path).read() != body: bad.append(n)
        else:
            with open(path, "w") as f: f.write(body)
    if bad: raise SystemExit("differs from a fresh mint: %s" % ", ".join(bad))
    for n in sorted(files): print(hashlib.sha256(files[n].encode()).hexdigest(), n)


if __name__ == "__main__":
    try:
        main(sys.argv)
    except CaseError as e:
        raise SystemExit("refused: %s" % e)
