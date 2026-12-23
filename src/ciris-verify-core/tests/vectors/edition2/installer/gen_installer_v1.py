# Independent known answers for a pipeline's INSTALLER row, agent_files:installer:{platform}, and the bytes it names
# (CC 3.1.2.1 "An installer", CC 3.1.3.4 "A chunked file", CC 2.6.1.4; CIRISConstitution rc24 38b1742d with the
# Constitution session's rulings of 2026-12-23; CIRISVerify#412, CIRISKernel#158, CIRISPersist#1361):
#
#   row         scores, or the supersedes of a later installer; family agent_files:{kind}:{platform_or_target}; dimension
#               agent_files:installer:{platform}:v1; author = iss = CWT sub; cohort_scope federation; no descriptor, no
#               score, no subject_key_ids. evidence_refs: exactly two different digests, the tree blob's FIRST and the
#               installer's own second (a sequence). refs: head, also.stands_on, also.cites (at least one manifest row).
#               One digest, three, the same twice, or no cites: edition2_payload_invalid.
#   blob        ciris-file-manifest/1. The first digest is the blob's, it lists exactly one file, its target is the row's
#               platform; else build_manifest_descriptor_mismatch. The blob's own faults keep the codec's names, an empty
#               list among them (file_manifest_empty_files).
#   bytes       the second digest is the SHA-256 the blob lists (the installer is one blob) or a version 1 chunk
#               manifest's. The manifest's total_size and the joined bytes must be the entry's; if they are not, the bytes
#               are refused (build_manifest_descriptor_mismatch) and the row still stands.
#   standing    the approval's, with the scope token infra:attest:agent_files:installer. Equivocation is per project,
#               version and platform. Two versions where neither supersedes the other both stand; the alias is the
#               reader's to refuse (uri_alias_conflict), which is no standing verdict.
#
# Loads gen_file_manifest_standing_v1.py's definitions (its text up to its first case, which loads
# gen_build_standing_v4.py's). Shares no code with verify. Run from this directory:
#
#   python3 -I gen_installer_v1.py
#
# It writes installer_rows_v1.json (rows, blobs and chunk manifests, each with its answer), chunk_manifest_v1.json
# (manifests alone: exact bytes and digests), installer_standing_v1.json (whether a row stands, as signed statements and
# as facts), pipeline_scopes_v1.json (the installer's scope beside the others, in the format of
# file_manifest_standing_v1.json) and installer_pool_v1.json (the statements the build-standing pools do not hold).
import hashlib, json, os, sys

here = os.path.dirname(os.path.abspath(__file__))
STANDING = os.path.join(os.path.dirname(here), "build_standing")
FM = os.path.join(STANDING, "gen_file_manifest_standing_v1.py")
src = open(FM).read()
cut = src.index("# ======================================================================== stands")
F = {"__file__": FM, "__name__": "gen_file_manifest_standing_v1_prefix"}
exec(compile(src[:cut], FM, "exec"), F)
G = F["G"]
(P, O, A, B, enc, sha, hd, rref, cset, sign, put, ROWID, POOL, BINDING, KEY_RECORDS, BUNDLES, G2, TB, DAY, build_row,
 granted, tree_blob, fentry, SCOPE_BUILD, SCOPE_FILE, SCOPE_AF) = (F[k] for k in (
    "P", "O", "A", "B", "enc", "sha", "hd", "rref", "cset", "sign", "put", "ROWID", "POOL", "BINDING", "KEY_RECORDS",
    "BUNDLES", "G2", "TB", "DAY", "build_row", "granted", "tree_blob", "fentry", "SCOPE_BUILD", "SCOPE_FILE",
    "SCOPE_AF"))

AFAM = "agent_files:.kind:.platform_or_target"
SCOPE_INSTALLER = "infra:attest:agent_files:installer"
PROJECT, VERSION, PLATFORM = "ciris-agent", "3.1.1", "linux-x86_64"
CHUNK = 512 * 1024

# ======================================================================== the installer and its chunks
# The installer's bytes: byte i is (i * 7 + i // 251) % 256. A replay makes them itself.
SIZE = 2 * CHUNK + 1234


def content(size=SIZE):
    return bytes((i * 7 + i // 251) % 256 for i in range(size))


INSTALLER = content()


def manifest(data=INSTALLER, cut_at=CHUNK, **edit):
    m = {"chunks": [{"sha": hashlib.sha256(data[i:i + cut_at]).hexdigest(), "size": len(data[i:i + cut_at])}
                    for i in range(0, len(data), cut_at)], "total_size": len(data), "v": 1}
    m.update(edit)
    return m


def jcs(m):
    # ASCII names and integers only: RFC 8785 is sorted names and no space.
    return json.dumps(m, sort_keys=True, separators=(",", ":")).encode()


CHUNKS = jcs(manifest())


def listed(data=INSTALLER, name="ciris-agent-3.1.1-linux-x86_64.bin", **edit):
    return dict({"path": name, "size": len(data), "sha256": sha(data)}, **edit)


def blob(files=None, version=VERSION, target=PLATFORM, project=PROJECT, **edit):
    return tree_blob(files=[listed()] if files is None else files, project=project, version=version, target=target,
                     **edit)


BLOB = blob()

# ======================================================================== the rows
GRANT = granted((SCOPE_INSTALLER,), (PROJECT,))
_bs, _bid, _bacc, _bacc_id = granted((SCOPE_BUILD,), ("ciris-server",))
CITED_OK = build_row(stands_on=_bacc_id)[0]
_fs, _fid, _facc, _facc_id = granted((SCOPE_FILE,), ("ciris-server",))
CITED_REFUSED = build_row(stands_on=_facc_id)[0]        # its grant reaches the file trees only


def payload(evidence=None, platform=PLATFORM, stands_on=None, cites=None, supersedes=None, at=TB, edit=None):
    also = {"stands_on": [rref(GRANT[3] if stands_on is None else stands_on)]}
    cites = [ROWID[CITED_OK]] if cites is None else cites
    if cites:
        also["cites"] = cset([rref(i) for i in cites])
    refs = {"head": rref(G2), "also": also}
    if supersedes is not None:
        refs["target"] = rref(supersedes)
    ev = [sha(BLOB), sha(CHUNKS)] if evidence is None else evidence
    p = {"author": P.iss, "dimension": "agent_files:installer:%s:v1" % platform, "evidence_refs": [hd(d) for d in ev],
         "cohort_scope": "federation", "refs": refs, "asserted_at": at}
    if edit:
        edit(p)
    return p


def row(**kw):
    return sign(P, P.iss, "scores" if kw.get("supersedes") is None else "supersedes", AFAM, payload(**kw))[0]


ROW = row()

# ======================================================================== rows, blobs, chunk manifests
cases = []
MISMATCH = "build_manifest_descriptor_mismatch"
INVALID = "refused:build_row_statement_invalid:edition2_payload_invalid"


def case(cid, desc, r=ROW, reads="valid", b=None, blob_says=None, detail=None, file=None, m=None, chunks=None):
    """reads: the row alone. b: a blob held against it, blob_says `ok` or its token. m: a chunk manifest, chunks `ok` or
    why not."""
    c = {"id": cid, "description": desc, "statement": put(r), "reads": reads}
    if b is not None:
        c["blob_hex"], c["blob"] = b.hex(), blob_says
        if detail:
            c["detail"] = detail
        if file:
            c["file"] = file
    if m is not None:
        c["chunk_manifest"], c["chunks"] = m.decode(), chunks
    cases.append(c)


def f(named, digest=None, data=INSTALLER):
    return {"project": PROJECT, "version": VERSION, "platform": PLATFORM, "path": listed()["path"], "size": len(data),
            "sha256": sha(data).hex(), "bytes": named, "digest": digest}


case("chunked", "A chunked installer: the second digest is its chunk manifest's, whose sizes add up to the entry's.",
     b=BLOB, blob_says="ok", file=f("chunked", sha(CHUNKS).hex()), m=CHUNKS, chunks="ok")
case("whole", "The second digest is the SHA-256 the blob lists: one blob, no chunk manifest.",
     r=row(evidence=[sha(BLOB), sha(INSTALLER)]), b=BLOB, blob_says="ok", file=f("whole"), m=CHUNKS,
     chunks="not_chunked")
case("supersedes", "A later installer: a supersedes that names the earlier row.",
     r=row(supersedes=ROWID[ROW], at=TB + DAY), b=BLOB, blob_says="ok", file=f("chunked", sha(CHUNKS).hex()))

# ---- the row's own faults
case("one_digest", "evidence_refs holds the blob's digest alone.", r=row(evidence=[sha(BLOB)]),
     reads=INVALID + ":evidence_refs")
case("three_digests", "evidence_refs holds a third digest.", r=row(evidence=[sha(BLOB), sha(CHUNKS), sha(INSTALLER)]),
     reads=INVALID + ":evidence_refs")
case("same_digest_twice", "evidence_refs holds the blob's digest twice.", r=row(evidence=[sha(BLOB), sha(BLOB)]),
     reads=INVALID + ":evidence_refs")
case("no_cites", "The row names no manifest row under refs.also.cites.", r=row(cites=[]),
     reads=INVALID + ":refs.also.cites")
case("dimension_build", "An approval's dimension, agent_files:build:{target}.",
     r=row(edit=lambda p: p.__setitem__("dimension", "agent_files:build:%s:v1" % PLATFORM)),
     reads="refused:build_row_malformed:dimension")
case("dimension_v2", "The dimension is version 2.",
     r=row(edit=lambda p: p.__setitem__("dimension", "agent_files:installer:%s:v2" % PLATFORM)),
     reads="refused:build_row_malformed:dimension")
case("tree_member", "The row carries a `tree` descriptor.",
     r=row(edit=lambda p: p.__setitem__("tree", {"project": PROJECT})), reads="refused:build_row_malformed:tree")
case("score", "The row carries a `score`.", r=row(edit=lambda p: p.__setitem__("score", 1)),
     reads="refused:build_row_malformed:score")
case("not_federation", "The row is placed at self.", r=row(edit=lambda p: p.__setitem__("cohort_scope", "self")),
     reads=INVALID + ":cohort_scope")
case("build_row", "A build manifest row: another family.", r=CITED_OK, reads="refused:build_row_wrong_row")

# ---- the blob against the row
_two = blob(files=[listed(name="a.bin"), listed(name="b.bin")])
case("two_files", "The blob lists two files.", r=row(evidence=[sha(_two), sha(CHUNKS)]), b=_two, blob_says=MISMATCH,
     detail="files")
_none = blob(files=[])
case("no_file", "The blob lists no file: its own fault, under its own name.", r=row(evidence=[sha(_none), sha(CHUNKS)]),
     b=_none, blob_says="file_manifest_empty_files")
_mac = blob(target="macos-arm64")
case("other_platform", "The blob's target is another platform.", r=row(evidence=[sha(_mac), sha(CHUNKS)]), b=_mac,
     blob_says=MISMATCH, detail="target")
case("digests_swapped", "The installer's digest stands first: the first digest is not the blob's.",
     r=row(evidence=[sha(CHUNKS), sha(BLOB)]), b=BLOB, blob_says=MISMATCH, detail="evidence_refs")
case("digests_swapped_first_fetched", "The same row, held against the bytes its first digest names: no tree blob.",
     r=row(evidence=[sha(CHUNKS), sha(BLOB)]), b=CHUNKS, blob_says="file_manifest_not_deterministic")
case("blob_not_cited", "A blob the row does not cite.", b=blob(version="3.1.2"), blob_says=MISMATCH,
     detail="evidence_refs")

# ---- the chunk manifest against the row and the blob
_five = jcs(manifest(cut_at=300_000))
case("chunks_other_cut", "The same file cut otherwise: a manifest the row does not cite.", b=BLOB, blob_says="ok",
     m=_five, chunks="digest")
case("chunks_other_cut_cited", "The same file cut at 300,000 bytes, cited: the cut is the signer's.",
     r=row(evidence=[sha(BLOB), sha(_five)]), b=BLOB, blob_says="ok", file=f("chunked", sha(_five).hex()), m=_five,
     chunks="ok")
_short = jcs(manifest(INSTALLER[:-1]))
case("chunks_size", "The cited manifest is a byte short of the entry's size. The row still reads; the bytes are no "
     "installer.", r=row(evidence=[sha(BLOB), sha(_short)]), b=BLOB, blob_says="ok",
     file=f("chunked", sha(_short).hex()), m=_short, chunks="size")
_loose = json.dumps(manifest(), sort_keys=True).encode()
case("chunks_not_canonical", "The cited manifest is spelled with spaces.", r=row(evidence=[sha(BLOB), sha(_loose)]),
     b=BLOB, blob_says="ok", file=f("chunked", sha(_loose).hex()), m=_loose, chunks="manifest:not_canonical")
_not = b"another file"
case("second_digest_no_manifest", "The second digest names bytes that are no chunk manifest: it shows once they are "
     "held.", r=row(evidence=[sha(BLOB), sha(_not)]), b=BLOB, blob_says="ok", file=f("chunked", sha(_not).hex()),
     m=_not, chunks="manifest:malformed")

# ======================================================================== chunk manifests alone
SHA = hashlib.sha256(b"x").hexdigest()
ms = []


def mcase(cid, desc, text, reads):
    raw = text if isinstance(text, bytes) else text.encode()
    c = {"id": cid, "description": desc, "bytes": raw.decode(), "reads": reads, "sha256": sha(raw).hex()}
    if reads == "valid":
        v = json.loads(raw)
        c["total_size"], c["chunks"] = v["total_size"], len(v["chunks"])
    ms.append(c)


mcase("three_chunks", "The installer above, cut at 512 KiB.", CHUNKS, "valid")
mcase("one_chunk", "One chunk.", '{"chunks":[{"sha":"%s","size":1}],"total_size":1,"v":1}' % SHA, "valid")
mcase("same_chunk_twice", "One chunk twice: an order, not a set.",
      '{"chunks":[{"sha":"%s","size":1},{"sha":"%s","size":1}],"total_size":2,"v":1}' % (SHA, SHA), "valid")
mcase("version_4", "The version a private file's store writes.",
      '{"chunk_keys":"stream_epoch","chunk_tier":"community_dek","chunks":[{"epoch":0,"seq":0,"sha":"%s","size":1}],'
      '"stream_id":"file-x","total_size":1,"v":4}' % SHA, "version")
mcase("stream_id", "A version 1 manifest with a stream_id.",
      '{"chunks":[{"sha":"%s","size":1}],"stream_id":"file-x","total_size":1,"v":1}' % SHA, "malformed")
mcase("seq", "A version 1 chunk with a seq.", '{"chunks":[{"seq":0,"sha":"%s","size":1}],"total_size":1,"v":1}' % SHA,
      "malformed")
mcase("sha_short", "A chunk's digest of 62 digits.",
      '{"chunks":[{"sha":"%s","size":1}],"total_size":1,"v":1}' % SHA[2:], "malformed")
mcase("size_float", "A chunk's size as 1.0.", '{"chunks":[{"sha":"%s","size":1.0}],"total_size":1,"v":1}' % SHA,
      "malformed")
mcase("no_chunks", "No chunk.", '{"chunks":[],"total_size":0,"v":1}', "no_chunks")
mcase("empty_chunk", "A chunk of length 0.", '{"chunks":[{"sha":"%s","size":0}],"total_size":0,"v":1}' % SHA,
      "empty_chunk")
mcase("total_size", "total_size is not the sum.", '{"chunks":[{"sha":"%s","size":1}],"total_size":2,"v":1}' % SHA,
      "total_size")
for cid, text in (("order_of_members", '{"v":1,"chunks":[{"sha":"%s","size":1}],"total_size":1}'),
                  ("order_in_chunk", '{"chunks":[{"size":1,"sha":"%s"}],"total_size":1,"v":1}'),
                  ("space", '{"chunks":[{"sha":"%s","size":1}],"total_size":1, "v":1}'),
                  ("newline_at_end", '{"chunks":[{"sha":"%s","size":1}],"total_size":1,"v":1}\n')):
    mcase(cid, "The one_chunk manifest in another spelling (%s): another address for the same chunk." % cid,
          text % SHA, "not_canonical")
mcase("upper_case", "The one_chunk manifest with its digest in upper case.",
      '{"chunks":[{"sha":"%s","size":1}],"total_size":1,"v":1}' % SHA.upper(), "not_canonical")

# ======================================================================== standing: signed rows, and the same as facts
FACT = {}


def fact(r, kind, blob_=None, held=True, codec=None, files=None, project=None, version=None, blob_target=None,
         file_digest=None, **kw):
    """The facts of one manifest row: what its statement says, and its blob's."""
    FACT[ROWID[r]] = {"row": ROWID[r].hex(), "statement": put(r), "kind": kind, **kw,
                      "blob": {"held": held, "digest": sha(blob_).hex(), "files": files, "codec": codec,
                               "project": project, "version": version, "target": blob_target,
                               "file_digest": file_digest.hex() if file_digest else None}
                      if held else {"held": False}}
    return FACT[ROWID[r]]


def installer_fact(r, b=BLOB, held=True, codec=None, files=1, version=VERSION, target=PLATFORM, evidence=None,
                   cites=None, supersedes=None, grant=GRANT, data=INSTALLER):
    ev = [sha(BLOB), sha(CHUNKS)] if evidence is None else evidence
    # file_digest: the SHA-256 of the one file the blob lists. It differs from the second of evidence_refs wherever that
    # is a chunk manifest's, which is every case but stands_whole.
    return fact(r, "installer", b, held, codec, files, PROJECT, version, target, sha(data) if files == 1 else None,
                signer=P.iss, target=PLATFORM,
                head=G2.hex(), stands_on=grant[3].hex(),
                cites=[ROWID[CITED_OK].hex()] if cites is None else [c.hex() for c in cites],
                evidence_refs=[d.hex() for d in ev], supersedes=supersedes.hex() if supersedes else None)


def grant_fact(scope, projects):
    sts, gid, acc, acc_id = granted(scope, projects)
    return {"grant": gid.hex(), "grant_statements": [put(s) for s in sts], "grantee": P.iss, "scope": list(scope),
            "projects": list(projects), "counted": True, "acceptance": acc_id.hex(),
            "acceptance_statement": put(acc), "owner": O.iss}


standing = []


def stand(cid, desc, r, verdict, on=None, slot=(), scope=(SCOPE_INSTALLER,), projects=(PROJECT,), cited=None):
    cited = [(CITED_OK, (SCOPE_BUILD,), "stands")] if cited is None else cited
    standing.append({
        "id": cid, "description": desc, "row": FACT[ROWID[r]], "slot": [FACT[ROWID[s]] for s in slot],
        "authority": grant_fact(scope, projects),
        "cited": [{"row": ROWID[c].hex(), "statement": put(c), "kind": "build", "signer": P.iss,
                   "blob_hex": G["BLOB"].hex(), "authority": grant_fact(s, ("ciris-server",)), "own_verdict": v}
                  for c, s, v in cited],
        "expect": {"verdict": verdict, "row": on.hex() if on else None}})


installer_fact(ROW)
stand("stands", "One file, its platform the row's, the grant at the installer's scope, the cited build standing.", ROW,
      "stands")
_r = row(evidence=[sha(BLOB), sha(INSTALLER)]); installer_fact(_r, evidence=[sha(BLOB), sha(INSTALLER)])
stand("stands_whole", "The second digest is the listed file's own SHA-256: one blob, no chunk manifest.", _r, "stands")
_g = granted(("infra:attest",), (PROJECT,))
_r = row(stands_on=_g[3]); installer_fact(_r, grant=_g)
stand("stands_bare_attest", "The grant holds infra:attest, bare.", _r, "stands", scope=("infra:attest",))
_r = row(at=TB + 1); installer_fact(_r, held=False)
stand("blob_not_held", "The tree blob is not held: the row waits on it.", _r, "waits:blob", on=ROWID[_r])
_r = row(evidence=[sha(_two), sha(CHUNKS)]); installer_fact(_r, _two, files=2, evidence=[sha(_two), sha(CHUNKS)])
stand("two_files", "The blob lists two files.", _r, "refused:" + MISMATCH, on=ROWID[_r])
_r = row(evidence=[sha(_none), sha(CHUNKS)])
installer_fact(_r, _none, files=0, codec="file_manifest_empty_files", evidence=[sha(_none), sha(CHUNKS)])
stand("no_file", "The blob lists no file: the codec's name.", _r, "refused:file_manifest_empty_files", on=ROWID[_r])
_r = row(evidence=[sha(_mac), sha(CHUNKS)])
installer_fact(_r, _mac, target="macos-arm64", evidence=[sha(_mac), sha(CHUNKS)])
stand("other_platform", "The blob's target is another platform.", _r, "refused:" + MISMATCH, on=ROWID[_r])
_r = row(evidence=[sha(CHUNKS), sha(BLOB)]); installer_fact(_r, evidence=[sha(CHUNKS), sha(BLOB)])
stand("digests_swapped", "The blob held is the second digest's: the first is not the blob's.", _r,
      "refused:" + MISMATCH, on=ROWID[_r])
_r = row(evidence=[sha(BLOB)]); installer_fact(_r, evidence=[sha(BLOB)])
stand("one_digest", "One digest only. A reader refuses the row before it is judged.", _r,
      "refused:edition2_payload_invalid", on=ROWID[_r])
_r = row(cites=[]); installer_fact(_r, cites=[])
stand("no_cites", "No manifest row cited. A reader refuses the row before it is judged.", _r,
      "refused:edition2_payload_invalid", on=ROWID[_r], cited=[])
_g = granted((SCOPE_AF,), (PROJECT,))
_r = row(stands_on=_g[3]); installer_fact(_r, grant=_g)
stand("scope_build_approval_only", "The grant reaches agent_files:build, another kind of the same stem.", _r,
      "refused:build_manifest_scope_not_granted", on=ROWID[_r], scope=(SCOPE_AF,))
_g = granted((SCOPE_INSTALLER,), ("ciris-server",))
_r = row(stands_on=_g[3]); installer_fact(_r, grant=_g)
stand("project_not_granted", "The grant lists ciris-server; the blob's project is ciris-agent.", _r,
      "refused:build_manifest_project_not_granted", on=ROWID[_r], projects=("ciris-server",))
_r = row(cites=[ROWID[CITED_REFUSED]]); installer_fact(_r, cites=[ROWID[CITED_REFUSED]])
stand("cited_build_refused", "The cited build row's own grant does not reach build manifests: the installer is refused, "
      "naming that row and that line.", _r, "refused:build_manifest_scope_not_granted", on=ROWID[CITED_REFUSED],
      cited=[(CITED_REFUSED, (SCOPE_FILE,), "refused:build_manifest_scope_not_granted")])

# 3.1.2 after 3.1.1
_b2 = blob(version="3.1.2", files=[listed(name="ciris-agent-3.1.2-linux-x86_64.bin")])
_ev2 = [sha(_b2), sha(CHUNKS)]
_later = row(evidence=_ev2, supersedes=ROWID[ROW], at=TB + DAY)
installer_fact(_later, _b2, version="3.1.2", evidence=_ev2, supersedes=ROWID[ROW])
stand("later_version_supersedes", "3.1.2 supersedes 3.1.1: the later row stands.", _later, "stands", slot=[ROW])
stand("superseded_by_later_version", "3.1.1, superseded by 3.1.2 across versions.", ROW,
      "refused:build_manifest_superseded", on=ROWID[ROW], slot=[_later])
_beside = row(evidence=_ev2, at=TB + DAY)
installer_fact(_beside, _b2, version="3.1.2", evidence=_ev2)
stand("two_versions_first", "3.1.1 and 3.1.2, neither superseding: both stand (the alias is uri_alias_conflict).", ROW,
      "stands", slot=[_beside])
stand("two_versions_second", "The same two, the other row asked.", _beside, "stands", slot=[ROW])
_other = content(SIZE + 1)
_bo = blob(files=[listed(_other)])
_evo = [sha(_bo), sha(jcs(manifest(_other)))]
_equiv = row(evidence=_evo, at=TB + DAY)
installer_fact(_equiv, _bo, evidence=_evo, data=_other)
stand("equivocation", "Another file at the same project, version and platform, neither superseding.", ROW,
      "refused:build_manifest_equivocation", on=ROWID[ROW], slot=[_equiv])

# ======================================================================== the scope beside the others, through the walks
walks = []


def walk(cid, desc, expect, scope, evaluator="build", **measure):
    project = "ciris-server" if evaluator == "build" else PROJECT
    sts, gid, acc, acc_id = granted(scope, (project,))
    r = build_row(stands_on=acc_id)[0]
    walks.append({"id": cid, "description": desc, "evaluator": evaluator, "build_row": put(r),
                  "blob_hex": G["BLOB"].hex(), "grant": [put(s) for s in sts], "grant_withdrawals": [],
                  "answers": [put(acc)], "answer_withdrawals": [], "owner_binding": BINDING, "composers": [],
                  "expect": dict({"verdict": expect}, **measure)})


walk("build_with_installer_scope", "A grant for builds and installers: the build row stands.", "stands",
     cset([SCOPE_BUILD, SCOPE_INSTALLER]), grant_scope=SCOPE_BUILD)
walk("build_with_every_sub_scope", "The four sub-scopes of a pipeline.", "stands",
     cset([SCOPE_BUILD, SCOPE_FILE, SCOPE_AF, SCOPE_INSTALLER]), grant_scope=SCOPE_BUILD)
walk("build_installer_scope_only", "The installer's scope does not reach build manifests.",
     "refused:build_manifest_scope_not_granted", (SCOPE_INSTALLER,))
walk("build_installer_scope_child", "infra:attest:agent_files:installer:{platform}: a child, no pipeline scope.",
     "refused:pipeline_grant_out_of_role", cset([SCOPE_BUILD, SCOPE_INSTALLER + ":" + PLATFORM]))

# ======================================================================== write
for l in (cases, ms, standing, walks):
    ids = [c["id"] for c in l]
    assert len(ids) == len(set(ids)), "duplicate case id"
HELD = {}
POOLS = [n for n in sorted(os.listdir(STANDING)) if n.startswith("build_standing_pool_") and n.endswith(".json")]
for n in POOLS:
    HELD.update(json.load(open(os.path.join(STANDING, n)))["statements"])


def statements(x):
    """Every pool key used in x."""
    if isinstance(x, dict):
        for v in x.values():
            yield from statements(v)
    elif isinstance(x, list):
        for v in x:
            yield from statements(v)
    elif isinstance(x, str) and x in POOL:
        yield x


used = set(statements([cases, standing, walks, KEY_RECORDS, BINDING]))
pool = {k: POOL[k] for k in sorted(used) if k not in HELD}
SPEC = ("CC 3.1.2.1 'An installer' at CIRISConstitution rc24 38b1742d with the Constitution session's rulings of "
        "2026-12-23; CC 3.1.3.4; CC 2.6.1.4")
META = {"spec": SPEC, "generator": "gen_installer_v1.py over gen_file_manifest_standing_v1.py's and "
        "gen_build_standing_v4.py's definitions (independent of verify)",
        "statements": "a statement is named by its key in ../build_standing/build_standing_pool_*.json or "
                      "installer_pool_v1.json"}


def write(name, obj):
    raw = json.dumps(obj, indent=1, sort_keys=True) + "\n"
    assert len(raw) < 1_000_000, name
    with open(os.path.join(here, name), "w") as fh:
        fh.write(raw)
    print("%s: %d bytes" % (name, len(raw)), file=sys.stderr)


write("installer_pool_v1.json", {"statements": pool})
write("installer_rows_v1.json", {
    "_meta": dict(META, installer="%d bytes; byte i is (i * 7 + i // 251) %% 256" % SIZE,
                  reads="the row alone: read_installer_row's token", blob="ok, or the refusal of the blob against the row",
                  chunks="ok, or why the chunk manifest is not this installer's; every such refusal of the bytes is "
                         + MISMATCH + " and the row still stands"),
    "installer_size": SIZE, "installer_sha256": sha(INSTALLER).hex(), "key_records": KEY_RECORDS, "pipeline": P.iss,
    "cases": cases})
write("chunk_manifest_v1.json", {"_meta": dict(META, reads="valid, or why the bytes are no version 1 chunk manifest"),
                                 "cases": ms})
write("installer_standing_v1.json", {
    "_meta": dict(META, facts="each manifest row as facts beside its signed statement: kind, signer, target, head, "
                  "stands_on, cites, evidence_refs, supersedes, and its blob's (held, digest, files, codec, project, "
                  "version, target, and file_digest: the SHA-256 of the one file it lists)",
                  cited="a cited row with its own verdict; its blob is given and need not be held, since a build row stands "
                  "without it", expect="stands; refused:{token} with the row the line fails on; waits:{part} with "
                  "the row", slot="the other rows of the signer held at the platform; no withdrawal is held; every grant "
                  "is counted, accepted by the owner, and not withdrawn; every head is the bundle in force"),
    "key_records": KEY_RECORDS, "bundles": BUNDLES, "owner_binding": BINDING, "cases": standing})
write("pipeline_scopes_v1.json", {
    "_meta": dict(META, format="as ../build_standing/file_manifest_standing_v1.json"), "key_records": KEY_RECORDS,
    "binding_signer_seeds": [5, 6, 7, 8, 10], "bundles": BUNDLES, "pipeline": P.iss, "owner": O.iss, "cases": walks})
print("%d rows, %d manifests, %d standing, %d walks, %d new statements" % (
    len(cases), len(ms), len(standing), len(walks), len(pool)), file=sys.stderr)
