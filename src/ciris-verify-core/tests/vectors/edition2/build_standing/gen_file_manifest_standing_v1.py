# Independent known answers for whether a pipeline's FILE-TREE manifest row stands (CC 3.1.2.1, "The file-tree
# manifest", CIRISConstitution rc24 5ca89be, a branch commit; CIRISVerify#384):
#
#   tree row    scores, family provenance:file_manifest:{target}, authored by the pipeline (author = iss = CWT sub),
#               dimension provenance:file_manifest:{target}:v1, a closed `tree` (in place of `build`) of exactly
#               project, version, manifest_hash, manifest_size; evidence_refs holding manifest_hash; refs as the build
#               manifest's (head, also.stands_on); cohort_scope federation.
#   tree blob   ciris-file-manifest/1 (gen_file_manifest_v1.py's rules); checked against the row as the build blob is:
#               length, digest, then the codec (its file_manifest_* refusals), then project / version / target, every
#               mismatch build_manifest_descriptor_mismatch.
#   standing    the build manifest's, under the same names (grant, count, acceptance, ends, row state), with the scope
#               family provenance:file_manifest: infra:attest or infra:attest:provenance:file_manifest satisfies it;
#               infra:attest:provenance:build_manifest and infra:attest:agent_files:build do not (each row is checked
#               against the grant's scope on its own). A pipeline's grant may carry infra:attest and the three
#               sub-scopes (CC 2.6.1.4 at rc24) and no other: pipeline_grant_out_of_role.
#   equivocation reads two rows of one family: a build row at the same (project, version, target) is not a peer.
#
# A case's `evaluator` names the walk: file_manifest (evaluate_file_manifest_standing), build
# (evaluate_build_standing) or approval (evaluate_approval_standing, the pipeline's agent_files:build:{target} row);
# a case's `fold` folds the rows it cites (fold_cited). The build cases witness the rc24 widening of the pipeline scopes and that each walk
# refuses the other family's row (build_row_wrong_row).
#
# Loads gen_build_standing_v4.py's definitions (its text up to its first case, executed here; its keys, lineage,
# grant, answer and binding helpers) and gen_file_manifest_v1.py's rules are restated here. Shares no code with
# verify. Run from this directory:
#
#   python3 -I gen_file_manifest_standing_v1.py
#
# It writes file_manifest_standing_v1.json (the cases) and build_standing_pool_fm1_N.json (the statements the v1..v4
# pools do not hold). It writes no other file.
import hashlib, json, os, sys

here = os.path.dirname(os.path.abspath(__file__))
V4 = os.path.join(here, "gen_build_standing_v4.py")
src = open(V4).read()
cut = src.index("# ======================================================================== valid")
G = {"__file__": V4, "__name__": "gen_build_standing_v4_prefix"}
exec(compile(src[:cut], V4, "exec"), G)

(A, B, D, P, O, X, enc, sha, hd, rref, cset, sign, put, ROWID, POOL, grant, answer, binding, BINDING, KEY_RECORDS,
 BUNDLES, G2, TB, TW, DAY, build_row, NO_STAND) = (G[k] for k in (
    "A", "B", "D", "P", "O", "X", "enc", "sha", "hd", "rref", "cset", "sign", "put", "ROWID", "POOL", "grant",
    "answer", "binding", "BINDING", "KEY_RECORDS", "BUNDLES", "G2", "TB", "TW", "DAY", "build_row", "NO_STAND"))

TFAM = "provenance:file_manifest:.target"
SCOPE_BUILD = "infra:attest:provenance:build_manifest"
SCOPE_FILE = "infra:attest:provenance:file_manifest"
SCOPE_AF = "infra:attest:agent_files:build"
TARGET = "py3-none-any"
PROJECT, VERSION = "ciris-agent", "2.9.0"


def fentry(path):
    body = ("contents of " + path).encode()
    return {"path": path, "size": len(body), "sha256": sha(body)}


FILES = [fentry(p) for p in ("ciris_engine/__init__.py", "ciris_engine/logic/core.py", "main.py")]


def tree_blob(files=FILES, **edit):
    b = {"format": "ciris-file-manifest/1", "project": PROJECT, "version": VERSION, "target": TARGET,
         "tool": "ciris-build-sign/23.16.0", "files": files}
    b.update(edit)
    return enc(b)


BLOB = tree_blob()


def tree_payload(b=BLOB, head=G2, at=TB, project=PROJECT, version=VERSION, target=TARGET, member="tree",
                 stands_on=None, edit=None, size=None):
    refs = {"head": rref(head)}
    if stands_on is not NO_STAND:
        refs["also"] = {"stands_on": [rref(stands_on)]}
    p = {"author": P.iss, "dimension": "provenance:file_manifest:%s:v1" % target,
         member: {"project": project, "version": version, "manifest_hash": hd(sha(b)),
                  "manifest_size": len(b) if size is None else size},
         "evidence_refs": [hd(sha(b))], "cohort_scope": "federation", "refs": refs, "asserted_at": at}
    if edit:
        edit(p)
    return p


def tree_row(rtype="scores", **kw):
    return sign(P, P.iss, rtype, TFAM, tree_payload(**kw))


def tree_withdrawal(target):
    p = {"author": P.iss, "cohort_scope": "federation", "refs": {"target": rref(target)}, "asserted_at": TW}
    return sign(P, P.iss, "withdraws", TFAM, p)[0]


# The grants: each its own acceptance by O.
GRANTS = {}


def granted(scope, projects=(PROJECT,), voices=(A, B)):
    key = (tuple(scope), tuple(projects) if projects is not None else None, tuple(k.iss for k in voices))
    if key not in GRANTS:
        sts, gid = grant(voices=voices, scope=scope,
                         projects=cset(list(projects)) if projects is not None else None)
        acc, acc_id = answer(grant_id=gid)
        GRANTS[key] = (sts, gid, acc, acc_id)
    return GRANTS[key]


cases = []
CASE_ROW = {}       # case id -> the row id of its build_row


def case(cid, desc, expect, scope=(SCOPE_FILE,), projects=(PROJECT,), row=None, b=None, gw=(), composers=(),
         evaluator="file_manifest", stands_on=None, voices=(A, B), fold=None, blob_held=True, **measure):
    sts, gid, acc, acc_id = granted(scope, projects, voices)
    if callable(row):
        row = row(acc_id)
    elif row is None:
        row = tree_row(stands_on=acc_id if stands_on is None else stands_on)[0]
    e = {"verdict": expect}
    e.update(measure)
    CASE_ROW[cid] = ROWID[row]
    extra = {} if fold is None else {"fold": fold}
    cases.append({**extra,
        "id": cid, "description": desc, "evaluator": evaluator,
        "build_row": put(row), "blob_hex": (b if b is not None else BLOB).hex() if blob_held else None,
        "grant": [put(s) for s in sts], "grant_withdrawals": [put(s) for s in gw],
        "answers": [put(acc)], "answer_withdrawals": [], "owner_binding": BINDING,
        "composers": None if composers is None else [put(s) for s in composers], "expect": e,
    })


# ======================================================================== stands
case("tree_stands_sub_scope", "The tree row, its blob, a grant counted by A and B at infra:attest:provenance:"
     "file_manifest with projects [ciris-agent], the owner's acceptance, an empty composers view: stands.", "stands",
     withdrawal_state="none_held", grant_scope=SCOPE_FILE, grant_voices=2)
case("tree_stands_unknown", "As tree_stands_sub_scope with no composers view: stands, withdrawal_state unknown.",
     "stands", composers=None, withdrawal_state="unknown")
case("tree_stands_bare_attest", "Scope infra:attest, bare: satisfies every attest family.", "stands",
     scope=("infra:attest",), grant_scope="infra:attest")
case("tree_stands_every_pipeline_scope", "The four pipeline scopes: within the grant's set order, infra:attest is the "
     "first that satisfies.", "stands", scope=cset(["infra:attest", SCOPE_BUILD, SCOPE_FILE, SCOPE_AF]),
     grant_scope="infra:attest")
case("tree_stands_with_build_and_file", "The build and the file-tree sub-scopes: the file-tree one satisfies.",
     "stands", scope=cset([SCOPE_BUILD, SCOPE_FILE]), grant_scope=SCOPE_FILE)
case("tree_stands_build_row_same_slot", "The composers view holds a BUILD row of the signer at the same project, "
     "version and target: another family, so not an equivocation.", "stands",
     composers=[build_row(b=G["blob"](project=PROJECT, version=VERSION, target=TARGET), project=PROJECT,
                          version=VERSION, target=TARGET, stands_on=NO_STAND)[0]],
     withdrawal_state="none_held", equivocation=False)

# ======================================================================== scope and projects
case("tree_scope_build_only", "Scope infra:attest:provenance:build_manifest only: it does not reach the file-tree "
     "family.", "refused:build_manifest_scope_not_granted", scope=(SCOPE_BUILD,))
case("tree_scope_agent_files_only", "Scope infra:attest:agent_files:build only: a pipeline scope (no "
     "pipeline_grant_out_of_role), but it does not reach the file-tree family.",
     "refused:build_manifest_scope_not_granted", scope=(SCOPE_AF,))
case("tree_scope_child", "Scope infra:attest:provenance:file_manifest:" + TARGET + ": a child, not a pipeline scope.",
     "refused:pipeline_grant_out_of_role", scope=(SCOPE_FILE + ":" + TARGET,))
case("tree_scope_beside_serve", "The file-tree sub-scope beside infra:serve.", "refused:pipeline_grant_out_of_role",
     scope=cset([SCOPE_FILE, "infra:serve"]))
case("tree_scope_no_projects_child", "No projects (not a pipeline's grant) and a child scope: the CC 4.5.5 check "
     "refuses it.", "refused:build_manifest_scope_not_granted", scope=(SCOPE_FILE + ":" + TARGET,), projects=None)
case("tree_project_not_granted", "projects [ciris-server]; the tree's project is ciris-agent.",
     "refused:build_manifest_project_not_granted", projects=("ciris-server",))
case("tree_no_projects", "No projects: the grant confers a manifest for no project.",
     "refused:build_manifest_project_not_granted", projects=None)

# ======================================================================== the row
case("tree_row_build_member", "The tree row carries `build` in place of `tree`.", "refused:build_row_malformed:tree",
     row=lambda acc: tree_row(stands_on=acc, member="build")[0])
case("tree_row_tree_open", "`tree` carries a fifth member.", "refused:build_row_malformed:tree",
     row=lambda acc: tree_row(stands_on=acc, edit=lambda p: p["tree"].__setitem__("target", TARGET))[0])
case("tree_row_dimension_build", "The tree row's dimension names the build-manifest family: the statement reader "
     "refuses a dimension outside the row's family.", "refused:build_row_statement_invalid:dimension_family",
     row=lambda acc: tree_row(stands_on=acc, edit=lambda p: p.__setitem__(
         "dimension", "provenance:build_manifest:%s:v1" % TARGET))[0])
case("tree_row_dimension_v2", "The tree row's dimension is version 2, not the family's v1.",
     "refused:build_row_malformed:dimension",
     row=lambda acc: tree_row(stands_on=acc, edit=lambda p: p.__setitem__(
         "dimension", "provenance:file_manifest:%s:v2" % TARGET))[0])
case("tree_row_no_evidence", "evidence_refs does not hold the tree blob's digest.",
     "refused:build_row_malformed:evidence_refs",
     row=lambda acc: tree_row(stands_on=acc, edit=lambda p: p.__setitem__("evidence_refs", [hd(sha(b"other"))]))[0])
case("tree_row_stands_on_nothing", "The tree row names no acceptance in refs.also.stands_on.",
     "refused:build_row_stands_on_nothing", row=lambda acc: tree_row(stands_on=NO_STAND)[0])
case("tree_row_to_build_walk", "The build walk reads a tree row: another family.", "refused:build_row_wrong_row",
     evaluator="build")
case("build_row_to_tree_walk", "The file-tree walk reads a build row: another family.",
     "refused:build_row_wrong_row", row=lambda acc: build_row(stands_on=acc)[0])

# ======================================================================== row against blob
case("tree_blob_size", "The blob is one byte longer than manifest_size.", "refused:build_manifest_descriptor_mismatch",
     b=BLOB + b"\x00", detail="manifest_size")
_other = tree_blob(files=[dict(FILES[0], sha256=sha(b"tampered"))] + FILES[1:])
assert len(_other) == len(BLOB)
case("tree_blob_digest", "Another tree of the same length (one file's digest changed).",
     "refused:build_manifest_descriptor_mismatch", b=_other, detail="manifest_hash")
for cid, b, d in (("project", tree_blob(project="ciris-lens"), "project"),
                  ("version", tree_blob(version="2.9.1"), "version"),
                  ("target", tree_blob(target="py3-none-other"), "target")):
    case("tree_blob_" + cid, "The blob's %s is not the row's." % cid, "refused:build_manifest_descriptor_mismatch",
         b=b, detail=d, row=(lambda b_: lambda acc: tree_row(b=b_, stands_on=acc)[0])(b))
for cid, b, token in (
        ("unsorted", tree_blob(files=[FILES[2], FILES[0], FILES[1]]), "file_manifest_unsorted"),
        ("path_not_relative", tree_blob(files=[fentry("/etc/passwd")]), "file_manifest_path_not_relative"),
        ("duplicate_path", tree_blob(files=[FILES[0], FILES[0]]), "file_manifest_duplicate_path"),
        ("empty_files", tree_blob(files=[]), "file_manifest_empty_files"),
        ("binary_format", tree_blob(format="ciris-binary-manifest/1"), "file_manifest_wrong_format")):
    case("tree_blob_refused_" + cid, "The row describes a tree blob its codec refuses (%s): the codec's token." % token,
         "refused:" + token, b=b, row=(lambda b_: lambda acc: tree_row(b=b_, stands_on=acc)[0])(b))
case("tree_blob_is_a_binary_manifest", "The row describes a ciris-binary-manifest/1 blob.",
     "refused:file_manifest_wrong_format", b=G["BLOB"], row=lambda acc: tree_row(b=G["BLOB"], stands_on=acc)[0])

# ======================================================================== row state and ends
_acc = granted((SCOPE_FILE,))[3]
_rid = tree_row(stands_on=_acc)[1]       # the row case() signs by default: signing is deterministic
case("tree_withdrawn", "The pipeline withdraws the tree row.", "refused:build_manifest_withdrawn",
     composers=[tree_withdrawal(_rid)], withdrawal_state="withdrawn")
_succ = tree_row(rtype="supersedes", b=_other, at=TB + DAY, stands_on=_acc,
                 edit=lambda p: p["refs"].__setitem__("target", rref(_rid)))[0]
case("tree_superseded", "A supersedes of the tree row at the same project, version and target.",
     "refused:build_manifest_superseded", composers=[_succ], withdrawal_state="superseded")
_peer = tree_row(b=_other, at=TB + 1000, stands_on=_acc)[0]
case("tree_equivocation", "Another tree row of the signer at the same three with another tree, outside one "
     "supersedes chain.", "refused:build_manifest_equivocation", composers=[_peer], equivocation=True)
case("tree_grant_withdrawn", "A and B withdraw the grant.", "refused:grant_withdrawn",
     gw=G["grant_withdrawal"](target=granted((SCOPE_FILE,))[1]))
case("tree_count_one_of_three", "Only A signs the grant: 1 of G2's 3, the row waits on the voices.",
     "waiting:voice", voices=(A,))

# ======================================================================== the build walk under the rc24 scopes
case("build_stands_build_and_file_scopes", "A BUILD row under a grant carrying the build and the file-tree "
     "sub-scopes: a pipeline's grant at rc24, so it stands (before rc24 pipeline_grant_out_of_role).", "stands",
     evaluator="build", scope=cset([SCOPE_BUILD, SCOPE_FILE]), projects=("ciris-server",),
     row=lambda acc: build_row(stands_on=acc)[0], b=G["BLOB"], grant_scope=SCOPE_BUILD)
case("build_scope_file_only", "A BUILD row under a grant carrying only the file-tree sub-scope.",
     "refused:build_manifest_scope_not_granted", evaluator="build", scope=(SCOPE_FILE,), projects=("ciris-server",),
     row=lambda acc: build_row(stands_on=acc)[0], b=G["BLOB"])
case("build_scope_agent_files_only", "A BUILD row under a grant carrying only infra:attest:agent_files:build.",
     "refused:build_manifest_scope_not_granted", evaluator="build", scope=(SCOPE_AF,), projects=("ciris-server",),
     row=lambda acc: build_row(stands_on=acc)[0], b=G["BLOB"])

# ======================================================================== builds that compose
# CC 3.1.2.1, "Builds that compose": a row names the manifest rows it bundles under refs.also.cites. A reader checks
# each cited row under the standing of the pipeline that signed it; a cited row not held makes the citing row wait
# ("a wait is never a pass"); a cited row failing on a line of the verdict table fails the citing row, naming that
# row and that line. A cited row held whose own verdict waits: the text names no rule; it waits (a wait is never a
# pass). Each case's own walk stands (the cites change nothing in it); its `fold` names the cases whose rows it
# cites (the caller holds a cited row where one of them read it) and the folded verdict.
NOT_HELD = sha(b"a manifest row no reader holds")


def citing(names, extra=()):
    ids = [CASE_ROW[n] for n in names] + list(extra)
    return lambda acc: tree_row(stands_on=acc, edit=lambda p: p["refs"].setdefault("also", {}).__setitem__(
        "cites", cset([rref(i) for i in ids])))[0]


BUILD_OK, TREE_OK = "build_stands_build_and_file_scopes", "tree_stands_sub_scope"
case("cites_pass_two", "The tree row cites two rows that stand (a build row and a tree row): its own verdict.",
     "stands", row=citing([BUILD_OK, TREE_OK]),
     fold={"cites_cases": [BUILD_OK, TREE_OK], "cites": 2, "verdict": "stands"})
case("cites_wait_not_held", "The tree row cites a build row that stands and a row the reader does not hold: it waits, "
     "naming that row.", "stands", row=citing([BUILD_OK], [NOT_HELD]),
     fold={"cites_cases": [BUILD_OK], "cites": 2, "verdict": "waiting:cited", "cited_row": NOT_HELD.hex()})
case("cites_fail_through", "The tree row cites a build row that stands and one refused on its grant's scope: the "
     "citing row fails, naming that row and that line.", "stands",
     row=citing([BUILD_OK, "build_scope_file_only"]),
     fold={"cites_cases": [BUILD_OK, "build_scope_file_only"], "cites": 2,
           "verdict": "refused:cited_row_refused:build_manifest_scope_not_granted",
           "cited_row": CASE_ROW["build_scope_file_only"].hex()})
case("cites_cited_waits", "The tree row cites a row held whose own verdict waits on voices: it waits, naming that row.",
     "stands", row=citing(["tree_count_one_of_three"]),
     fold={"cites_cases": ["tree_count_one_of_three"], "cites": 1, "verdict": "waiting:cited",
           "cited_row": CASE_ROW["tree_count_one_of_three"].hex()})

# ======================================================================== the pipeline's approval
# CC 3.1.2.1, "The pipeline's approval" (and "One file list for three claims", "Builds that compose"): a scores row of
# family agent_files:{kind}:{platform_or_target}, dimension agent_files:build:{target}:v1, signed by the pipeline
# (author = iss = sub); evidence_refs cites the tree blob by digest; refs: head, also.stands_on the acceptance, also.cites
# the manifest row of the build the agent runs on; cohort_scope federation; no descriptor, no score, no
# subject_key_ids. It stands as its manifest row stands, scope family agent_files:build (infra:attest:agent_files:build
# or infra:attest); its project is the blob's, and the grant must list it. A reader compares: the blob's digest is in
# evidence_refs, the blob's target is the dimension's. A blob not held: the verdict waits (blob_hex null).
# evaluator approval: evaluate_approval_standing.
AFAM = "agent_files:.kind:.platform_or_target"


def approval_payload(evidence=None, target=TARGET, stands_on=None, cites=None, edit=None):
    refs = {"head": rref(G2)}
    also = {}
    if stands_on is not NO_STAND:
        also["stands_on"] = [rref(stands_on)]
    cites = [CASE_ROW[BUILD_OK]] if cites is None else cites
    if cites:
        also["cites"] = cset([rref(i) for i in cites])
    if also:
        refs["also"] = also
    p = {"author": P.iss, "dimension": "agent_files:build:%s:v1" % target,
         "evidence_refs": [hd(sha(BLOB))] if evidence is None else evidence, "cohort_scope": "federation",
         "refs": refs, "asserted_at": TB}
    if edit:
        edit(p)
    return p


def approval_row(**kw):
    return lambda acc: sign(P, P.iss, "scores", AFAM, approval_payload(stands_on=acc, **kw))[0]


AF = dict(scope=(SCOPE_AF,), evaluator="approval")
case("approval_stands", "The approval: scope infra:attest:agent_files:build, projects [ciris-agent] (the blob's "
     "project), the tree blob held and cited in evidence_refs, the cited build row standing: stands.", "stands",
     row=approval_row(), withdrawal_state="none_held", grant_scope=SCOPE_AF,
     fold={"cites_cases": [BUILD_OK], "cites": 1, "verdict": "stands"}, **AF)
case("approval_blob_not_held", "As approval_stands with the blob not held: the verdict waits.", "waiting:blob",
     row=approval_row(), blob_held=False, **AF)
_bt = tree_blob(target="py3-none-other")
case("approval_target_mismatch", "The blob's target is not the dimension's (the blob is cited in evidence_refs).",
     "refused:build_manifest_descriptor_mismatch", row=approval_row(evidence=[hd(sha(_bt))]), b=_bt, detail="target",
     **AF)
case("approval_project_not_granted", "The grant lists ciris-server; the blob's project is ciris-agent.",
     "refused:build_manifest_project_not_granted", row=approval_row(), projects=("ciris-server",), **AF)
case("approval_scope_not_granted", "The grant carries the file-tree sub-scope only: it does not reach "
     "agent_files:build.", "refused:build_manifest_scope_not_granted", row=approval_row(), scope=(SCOPE_FILE,),
     evaluator="approval")
case("approval_blob_not_cited", "The held blob's digest is not among evidence_refs.",
     "refused:build_manifest_descriptor_mismatch", row=approval_row(evidence=[hd(sha(b"another list"))]),
     detail="evidence_refs", **AF)
case("approval_not_federation", "The approval is placed at self, well formed: an approval is placed at federation.",
     "refused:build_row_statement_invalid:edition2_payload_invalid:cohort_scope",
     row=approval_row(edit=lambda p: p.__setitem__("cohort_scope", "self")), **AF)
case("approval_no_cites", "The approval names no manifest row under refs.also.cites.",
     "refused:build_row_malformed:refs.also.cites", row=approval_row(cites=[]), **AF)
case("approval_tree_member", "The approval carries a `tree` descriptor.", "refused:build_row_malformed:tree",
     row=approval_row(edit=lambda p: p.__setitem__("tree", {"project": PROJECT})), **AF)
case("approval_score", "The approval carries a `score`.", "refused:build_row_malformed:score",
     row=approval_row(edit=lambda p: p.__setitem__("score", 1)), **AF)
case("approval_dimension_kind", "The dimension names another kind (agent_files:bundle:{target}:v1).",
     "refused:build_row_malformed:dimension",
     row=approval_row(edit=lambda p: p.__setitem__("dimension", "agent_files:bundle:%s:v1" % TARGET)), **AF)
case("approval_to_tree_walk", "The file-tree walk reads an approval: another family.", "refused:build_row_wrong_row",
     row=approval_row(), scope=(SCOPE_AF,))

# ======================================================================== placed at federation
# CC 3.1.2.1 (rc24-pre1 lists it as always required on all three rows), CC 2.1: a build row, a tree row and an approval
# are placed at federation. Absent, or another well-formed placement, is edition2_payload_invalid naming cohort_scope.
# 23.15 read a build row at another placement Valid.
import base64
GROUP = "group-" + base64.urlsafe_b64encode(bytes([42] * 32)).rstrip(b"=").decode()
PLACED_INVALID = "refused:build_row_statement_invalid:edition2_payload_invalid:cohort_scope"


def at_community(p):
    p["cohort_scope"] = "community"
    p["community_id"] = GROUP


def unplaced(p):
    p.pop("cohort_scope")


BUILD_FED = dict(evaluator="build", scope=(SCOPE_BUILD,), projects=("ciris-server",), b=G["BLOB"])
case("build_row_at_community", "A BUILD row placed at community with a well-formed community_id (23.15: Valid).",
     PLACED_INVALID, row=lambda acc: build_row(stands_on=acc, edit=at_community)[0], **BUILD_FED)
case("build_row_unplaced", "A BUILD row with no cohort_scope.", PLACED_INVALID,
     row=lambda acc: build_row(stands_on=acc, edit=unplaced)[0], **BUILD_FED)
case("tree_row_at_community", "The tree row placed at community with a well-formed community_id.", PLACED_INVALID,
     row=lambda acc: tree_row(stands_on=acc, edit=at_community)[0])
case("tree_row_unplaced", "The tree row with no cohort_scope.", PLACED_INVALID,
     row=lambda acc: tree_row(stands_on=acc, edit=unplaced)[0])
case("approval_at_community", "The approval placed at community with a well-formed community_id.", PLACED_INVALID,
     row=approval_row(edit=at_community), **AF)
case("approval_unplaced", "The approval with no cohort_scope.", PLACED_INVALID, row=approval_row(edit=unplaced), **AF)

# ======================================================================== the row alone
# For a build or file-tree row the blob is optional ("the row is enough. The descriptor is in the row ... A reader
# refuses only where a row it holds is the wrong one", the Constitution session's ruling for CC 3.3.6 after rc24-pre1):
# blob_hex null with evaluator build or file_manifest runs evaluate_standing(kind, input, None), every other link
# judged as with a blob, blob_checked false. A blob that disagrees refuses the row (tree_blob_* above).
case("tree_stands_no_blob", "The tree row with no blob: it stands on the row alone, blob not checked.", "stands",
     blob_held=False, blob_checked=False, withdrawal_state="none_held")
case("tree_stands_blob_checked", "As tree_stands_no_blob with the agreeing blob: stands, blob checked.", "stands",
     blob_checked=True)
case("tree_no_blob_scope_refused", "With no blob the grant is still read: scope build-manifest only.",
     "refused:build_manifest_scope_not_granted", scope=(SCOPE_BUILD,), blob_held=False)
case("build_stands_no_blob", "A BUILD row with no blob: it stands on the row alone, blob not checked.", "stands",
     evaluator="build", scope=(SCOPE_BUILD,), projects=("ciris-server",),
     row=lambda acc: build_row(stands_on=acc)[0], blob_held=False, blob_checked=False)

# ======================================================================== approvals do not equivocate (23.16.0)
# Approval equivocation is not modelled in 23.16.0: the slot is one project, version and target, and an approval's
# project and version are in its blob, which the reader does not hold for its peers. Two approvals by one pipeline at
# one target over different blobs (2.9.0 and 2.9.1), each held as the other's peer, no supersedes: both stand.
_acc_af = granted((SCOPE_AF,))[3]
_b291 = tree_blob(version="2.9.1")
_ap290 = approval_row()(_acc_af)
_ap291 = approval_row(evidence=[hd(sha(_b291))])(_acc_af)
case("approvals_two_versions_2_9_0", "The 2.9.0 approval with the 2.9.1 approval of the same pipeline and target held "
     "as a peer: both stand (approval equivocation is not modelled).", "stands", row=lambda acc: _ap290,
     composers=[_ap291], withdrawal_state="none_held", **AF)
case("approvals_two_versions_2_9_1", "The 2.9.1 approval (its own blob) with the 2.9.0 approval held as a peer: "
     "stands.", "stands", row=lambda acc: _ap291, b=_b291, composers=[_ap290], withdrawal_state="none_held", **AF)

# ======================================================================== stands_on names exactly one acceptance (v1.0-rc24-pre1)
# The reference rule refuses zero and refuses two refs.also.stands_on entries, for the approval as for the build and
# tree rows. Two entries: the statement reader refuses the set (CC 4.5.5, exactly one row-ref). Zero: stands on nothing.
_two = lambda acc: (lambda p: p["refs"]["also"].__setitem__("stands_on", cset([rref(acc), rref(bytes([0x5a]) * 32)])))
TWO_STANDS = "refused:build_row_statement_invalid:malformed:stands_on"
case("build_row_stands_on_two", "A build row naming two acceptances in refs.also.stands_on.", TWO_STANDS,
     evaluator="build", scope=(SCOPE_BUILD,), projects=("ciris-server",), b=G["BLOB"],
     row=lambda acc: build_row(stands_on=acc, edit=_two(acc))[0])
case("tree_row_stands_on_two", "A tree row naming two acceptances in refs.also.stands_on.", TWO_STANDS,
     row=lambda acc: tree_row(stands_on=acc, edit=_two(acc))[0])
case("approval_stands_on_two", "An approval naming two acceptances in refs.also.stands_on.", TWO_STANDS,
     row=lambda acc: sign(P, P.iss, "scores", AFAM, approval_payload(stands_on=acc, edit=_two(acc)))[0], **AF)
case("approval_stands_on_nothing", "An approval naming no acceptance in refs.also.stands_on.",
     "refused:build_row_stands_on_nothing",
     row=lambda acc: sign(P, P.iss, "scores", AFAM, approval_payload(stands_on=NO_STAND))[0], **AF)

ids = [c["id"] for c in cases]
assert len(ids) == len(set(ids)), "duplicate case id"

# ---- write ----
LIMIT = 900_000
HELD = set()
for n in sorted(os.listdir(here)):
    if n.startswith("build_standing_pool_v") and n.endswith(".json"):
        with open(os.path.join(here, n)) as f:
            for k, v in json.load(f)["statements"].items():
                assert POOL.get(k, v) == v
                HELD.add(k)
used = set()
for c in cases:
    for k in ("grant", "grant_withdrawals", "answers", "answer_withdrawals"):
        used.update(c[k])
    used.add(c["build_row"])
    used.update(c["composers"] or [])
    for l in c["owner_binding"]["live"]:
        used.update([l["statement"], l["cosign"]])
    used.update(c["owner_binding"]["other_bindings"])
used.update(KEY_RECORDS)
pool_items = sorted((k, POOL[k]) for k in used if k not in HELD)
pools, cur, size = [], {}, 0
for k, v in pool_items:
    if cur and size + len(v) + 80 > LIMIT:
        pools.append(cur); cur, size = {}, 0
    cur[k] = v; size += len(v) + 80
pools.append(cur)
for i, p in enumerate(pools):
    with open(os.path.join(here, "build_standing_pool_fm1_%d.json" % i), "w") as f:
        json.dump({"statements": p}, f, indent=0, sort_keys=True); f.write("\n")
out = {
    "_meta": {
        "spec": "CC 3.1.2.1 'The file-tree manifest' at CIRISConstitution rc24 5ca89be (a branch commit, not a tag): "
                "the tree row, its blob, its standing as the build manifest's under the same names; 'Builds that "
                "compose' (refs.also.cites, folded); 'The pipeline's approval' (agent_files:build:{target}, the "
                "pipeline's arm); CC 2.6.1.4 at rc24, the pipeline grant's scopes.",
        "generator": "gen_file_manifest_standing_v1.py over gen_build_standing_v4.py's definitions (independent of "
                     "verify)",
        "evaluator": "file_manifest: evaluate_file_manifest_standing; build: evaluate_build_standing; approval: "
                     "evaluate_approval_standing (blob_hex null: the blob is not held)",
        "keys": "as build_standing_v4.json",
        "pool_files": ["build_standing_pool_v1_0.json", "build_standing_pool_v1_1.json",
                       "build_standing_pool_v2_0.json", "build_standing_pool_v3_0.json",
                       "build_standing_pool_v3_1.json", "build_standing_pool_v4_0.json"] +
                      ["build_standing_pool_fm1_%d.json" % i for i in range(len(pools))],
        "verdicts": "as build_standing_v4.json",
    },
    "key_records": KEY_RECORDS,
    "binding_signer_seeds": [5, 6, 7, 8, 10],
    "bundles": BUNDLES,
    "pipeline": P.iss, "owner": O.iss,
    "tree_blob_files": len(FILES),
    "cases": cases,
}
with open(os.path.join(here, "file_manifest_standing_v1.json"), "w") as f:
    json.dump(out, f, indent=1, sort_keys=True); f.write("\n")
print("%d cases, %d new statements, %d pool file(s)" % (len(cases), len(pool_items), len(pools)), file=sys.stderr)
