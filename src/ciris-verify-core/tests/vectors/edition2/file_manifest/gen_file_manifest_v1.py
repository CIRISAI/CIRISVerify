# Independent known answers for the file-tree manifest blob, ciris-file-manifest/1 (CC 3.1.2.1, "The file-tree
# manifest", CIRISConstitution rc24 5ca89be, a branch commit; schema file_manifest_v1.cddl beside this file).
#
# The blob is CC 2.6.1.2's deterministic encoding, no floats, no typ (not a signed object), no instant. Members exactly
# format, project, version, target, tool, files; files an array of at least one entry, each exactly path, size, sha256;
# a path relative POSIX (no leading "/", no empty, "." or ".." segment); entries in ascending byte order of path, no
# path twice; at most file_manifest_max_bytes (8 MiB), checked before decoding. project / version / target / tool are
# read as the build manifest's are (gen_binary_manifest_v1.py: [a-z0-9-]{1,64}, 1..64, printable ASCII 1..64, 1..128).
# The refusals are CC's twelve file_manifest_* tokens; each appears at least once.
#
# CC does not order the refusals. Where a case could meet two, verify answers the first in this order, and the case is
# built to carry one fault unless its description says otherwise: length; encoding and floats; map; format (absent or
# another value); a member outside the list; a member absent; a top-level member's type or bound; files empty; each
# entry in turn (outside the list, absent, type, path not relative); a path twice anywhere; the order.
#
# Reuses gen_row_statements_v4.py's own CBOR deterministic encoder (loaded with its output discarded); every
# expectation is computed here with hashlib. Shares no code with verify.
#   python3 -I gen_file_manifest_v1.py > file_manifest_v1_vectors.json
import contextlib, hashlib, io, json, os, runpy, struct

here = os.path.dirname(os.path.abspath(__file__))
with contextlib.redirect_stdout(io.StringIO()):
    g = runpy.run_path(os.path.join(os.path.dirname(here), "gen_row_statements_v4.py"))
enc, Tag = g["enc"], g["Tag"]

FORMAT = "ciris-file-manifest/1"
MAX_BLOB_LEN = 8 << 20
sha = lambda b: hashlib.sha256(b).digest()
DROP = object()


def f(path, size=None):
    body = ("contents of " + path).encode()
    return {"path": path, "size": len(body) if size is None else size, "sha256": sha(body)}


def bpath(e):
    return e["path"].encode()


FILES = [f(p) for p in ("ciris_engine/__init__.py", "ciris_engine/logic/core.py", "main.py")]


def blob(files=None, **edit):
    b = {"format": FORMAT, "project": "ciris-agent", "version": "2.9.0", "target": "py3-none-any",
         "tool": "ciris-build-sign/23.16.0", "files": FILES if files is None else files}
    if b["files"] is DROP:
        b.pop("files")
    for k, v in edit.items():
        if v is DROP:
            b.pop(k)
        else:
            b[k] = v
    return b


def jfile(e):
    return {"path": e["path"], "size": e["size"], "sha256_hex": e["sha256"].hex()}


valid = []


def accept(cid, desc, files, **edit):
    assert [bpath(e) for e in files] == sorted(bpath(e) for e in files)
    b = blob(files, **edit)
    bytes_ = enc(b)
    valid.append({"id": cid, "description": desc, "blob_hex": bytes_.hex(), "blob_len": len(bytes_),
                  "blob_sha256_hex": sha(bytes_).hex(),
                  "expect": {"project": b["project"], "version": b["version"], "target": b["target"],
                             "tool": b["tool"], "files": [jfile(e) for e in files]}})


accept("one_file", "A tree of one file.", [f("main.py")])
accept("three_files", "Three files, nested paths, in byte order of path.", FILES)
accept("byte_order_not_cde_order", "\"aa\" before \"b\": byte order, not CDE's length-first key order, and \"B\" "
       "(0x42) before \"a\".", [f("B.txt"), f("aa"), f("b")])
accept("prefix_order", "A path before its own extension: \"a\" < \"a.py\" < \"a/b\" (0x2e < 0x2f).",
       [f("a"), f("a.py"), f("a/b")])
accept("dot_names", "Segments that start with or contain dots but are not \".\" or \"..\": ..., ..a, .hidden, a..b",
       [f("..."), f("..a"), f(".hidden/x"), f("a..b")])
accept("non_ascii_path", "A UTF-8 path, compared by its bytes.", [f("café.txt"), f("z.txt"), f("ü.txt")])
accept("uint_widths", "Every uint head width in size, and an empty file.",
       [f("s0", 0), f("s1", 23), f("s2", 24), f("s3", 65536), f("s4", (1 << 32) + 7)])
accept("bare_target", "A target that is a plain word.", [f("main.py")], target="any")

refusals = []


def refuse(cid, desc, b, token, detail=None):
    r = {"id": cid, "description": desc, "blob_hex": b.hex(), "expect": token}
    if detail is not None:
        r["detail"] = detail
    refusals.append(r)


ok = lambda files=None, **e: enc(blob(files, **e))

# Not a map.
refuse("top_level_array", "The top level is an array.", enc([FORMAT]), "file_manifest_not_a_map")
refuse("top_level_text", "The top level is the format string.", enc(FORMAT), "file_manifest_not_a_map")

# Format, read first.
refuse("wrong_format", "Another format string.", ok(format="ciris-file-manifest/2"), "file_manifest_wrong_format")
refuse("binary_format", "The build manifest's format string.", ok(format="ciris-binary-manifest/1"),
       "file_manifest_wrong_format")
refuse("format_not_text", "format as an integer.", ok(format=1), "file_manifest_wrong_format")
refuse("missing_format", "No format: absent is the wrong format.", ok(format=DROP), "file_manifest_wrong_format")
refuse("missing_format_before_unknown", "No format and an unknown member: format is read first.",
       ok(format=DROP, extra=1), "file_manifest_wrong_format")
refuse("wrong_format_before_empty", "Another format and no files: format is read first.",
       ok([], format="x"), "file_manifest_wrong_format")

# Members.
refuse("unknown_member", "A member the blob does not admit.", ok(extra="x"), "file_manifest_unknown_member", "blob")
refuse("unknown_int_key", "An integer key.", enc({**blob(), 1: 2}), "file_manifest_unknown_member", "blob")
refuse("typ_member", "A typ: the blob is not a signed object.", ok(typ=FORMAT), "file_manifest_unknown_member", "blob")
refuse("generated_at_member", "A generated_at: the blob states no instant.", ok(generated_at=1765400000000),
       "file_manifest_unknown_member", "blob")
refuse("unknown_before_missing", "An unknown member and no tool: the list is checked before presence.",
       ok(tool=DROP, extra=1), "file_manifest_unknown_member", "blob")
refuse("entry_unknown_member", "An entry with a member it does not admit (mode).",
       ok([FILES[0], {**FILES[1], "mode": 0o644}, FILES[2]]), "file_manifest_unknown_member", "entry")
for m in ("project", "version", "target", "tool", "files"):
    refuse(f"missing_{m}", f"No {m}.", ok(**{m: DROP}), "file_manifest_missing_member", m)
for m in ("path", "size", "sha256"):
    e = dict(FILES[1])
    del e[m]
    refuse(f"missing_entry_{m}", f"An entry with no {m}.", ok([FILES[0], e, FILES[2]]),
           "file_manifest_missing_member", m)

# Not the deterministic encoding.
good = ok()
assert good[0] == 0xa6   # six members
refuse("non_deterministic_keys_out_of_order", "Map keys in insertion order (format first), not the bytewise order of "
       "their encodings.", b"\xa6" + b"".join(enc(k) + enc(v) for k, v in blob().items()),
       "file_manifest_not_deterministic")
refuse("non_deterministic_long_head", "The top-level map head in a non-shortest form (0xb8 0x06).",
       b"\xb8\x06" + good[1:], "file_manifest_not_deterministic")
refuse("non_deterministic_indefinite", "An indefinite-length map.", b"\xbf" + good[1:] + b"\xff",
       "file_manifest_not_deterministic")
refuse("trailing_bytes", "A byte after the blob.", good + b"\x00", "file_manifest_not_deterministic")
big = (1 << 32) + 0x1234
w = ok([f("a", big)])
eight = b"\x1b" + big.to_bytes(8, "big")
assert w.count(eight) == 1
refuse("non_deterministic_uint_head", "A size of 0x1234 written with an eight-byte head.",
       w.replace(eight, b"\x1b" + (0x1234).to_bytes(8, "big")), "file_manifest_not_deterministic")
ea = enc([f("a")])
assert ea[0] == 0x81
refuse("non_deterministic_array_head", "files with a one-entry array head in a non-shortest form (0x98 0x01).",
       w.replace(enc([f("a", big)]), b"\x98\x01" + enc([f("a", big)])[1:]), "file_manifest_not_deterministic")

# Floats.
refuse("float_size", "A size written as a double (1.5).", w.replace(eight, b"\xfb" + struct.pack(">d", 1.5)),
       "file_manifest_float")
refuse("float_size_integral", "A size written as a double (2.0): an integral float is still a float.",
       w.replace(eight, b"\xfb" + struct.pack(">d", 2.0)), "file_manifest_float")
tl = enc("ciris-build-sign/23.16.0")
assert good.count(tl) == 1
refuse("float_tool", "tool as a half float.", good.replace(tl, b"\xf9\x3c\x00"), "file_manifest_float")
um = ok(extra="unknown-member-value")
assert um.count(enc("unknown-member-value")) == 1
refuse("float_in_unknown_member", "An unknown member whose value is a half float: the float is refused before the "
       "member list is read.", um.replace(enc("unknown-member-value"), b"\xf9\x3c\x00"), "file_manifest_float")
e0 = enc(FILES[0])
assert e0[0] == 0xa3 and good.count(e0) == 1
refuse("entry_duplicate_key", "An entry carrying sha256 twice (the second after the first, equal keys): not the "
       "deterministic encoding.", good.replace(e0, b"\xa4" + e0[1:] + enc("sha256") + enc(FILES[0]["sha256"])),
       "file_manifest_not_deterministic")

# Member types and bounds.
refuse("project_upper", "project outside [a-z0-9-].", ok(project="CIRIS-agent"), "file_manifest_malformed", "project")
refuse("project_long", "project of 65 bytes.", ok(project="a" * 65), "file_manifest_malformed", "project")
refuse("project_bytes", "project as a byte string.", ok(project=b"ciris-agent"), "file_manifest_malformed", "project")
refuse("version_empty", "An empty version.", ok(version=""), "file_manifest_malformed", "version")
refuse("version_long", "version of 65 bytes.", ok(version="1" * 65), "file_manifest_malformed", "version")
refuse("target_space", "A target with a space.", ok(target="py3 none"), "file_manifest_malformed", "target")
refuse("tool_empty", "An empty tool.", ok(tool=""), "file_manifest_malformed", "tool")
refuse("tool_long", "tool of 129 bytes.", ok(tool="t" * 129), "file_manifest_malformed", "tool")
refuse("tool_tagged", "tool as text under tag 32 (a URI tag): not a text string.",
       ok(tool=Tag(32, "ciris-build-sign/23.16.0")), "file_manifest_malformed", "tool")
refuse("files_map", "files as a map keyed by path.", ok(files={e["path"]: {"size": e["size"], "sha256": e["sha256"]}
                                                                for e in FILES}), "file_manifest_malformed", "files")
refuse("entry_array", "An entry as an array.", ok([FILES[0], [FILES[1]["path"], 1, FILES[1]["sha256"]], FILES[2]]),
       "file_manifest_malformed", "files")
refuse("path_int", "A path as an integer.", ok([{**FILES[0], "path": 7}]), "file_manifest_malformed", "path")
refuse("path_bytes", "A path as a byte string.", ok([{**FILES[0], "path": b"main.py"}]), "file_manifest_malformed",
       "path")
refuse("size_negative", "A negative size.", ok([{**FILES[0], "size": -1}]), "file_manifest_malformed", "size")
refuse("size_text", "A size as text.", ok([{**FILES[0], "size": "12"}]), "file_manifest_malformed", "size")
refuse("size_decimal", "A size as a tag-4 decimal (1.5): normalised, so deterministic, but not a uint.",
       ok([{**FILES[0], "size": Tag(4, [-1, 15])}]), "file_manifest_malformed", "size")
d = FILES[0]["sha256"]
refuse("sha256_hex", "sha256 as hex text: a byte string of 32 bytes.", ok([{**FILES[0], "sha256": d.hex()}]),
       "file_manifest_malformed", "sha256")
refuse("sha256_31", "sha256 of 31 bytes.", ok([{**FILES[0], "sha256": d[:31]}]), "file_manifest_malformed", "sha256")
refuse("sha256_33", "sha256 of 33 bytes.", ok([{**FILES[0], "sha256": d + b"\x00"}]), "file_manifest_malformed",
       "sha256")
refuse("sha256_digest_wrapper", "sha256 as a [-16, digest] hash-digest: no wrapper, the member name pins SHA-256.",
       ok([{**FILES[0], "sha256": [-16, d]}]), "file_manifest_malformed", "sha256")

# files.
refuse("files_empty", "files with no entry.", ok([]), "file_manifest_empty_files")
refuse("duplicate_adjacent", "One path in two adjacent entries (same contents).", ok([FILES[0], FILES[0], FILES[2]]),
       "file_manifest_duplicate_path")
refuse("duplicate_other_contents", "One path in two adjacent entries with other sizes and digests.",
       ok([f("a"), f("a", 3) | {"sha256": sha(b"other")}]), "file_manifest_duplicate_path")
refuse("duplicate_apart", "One path in two entries apart ([a, b, a]): also out of order; the path twice is answered "
       "first.", ok([f("a"), f("b"), f("a")]), "file_manifest_duplicate_path")
for cid, p in (("absolute", "/etc/passwd"), ("empty_path", ""), ("empty_segment", "a//b"),
               ("trailing_slash", "a/"), ("dot_segment", "./a"), ("dot_segment_inner", "a/./b"),
               ("dot_segment_last", "a/."), ("dotdot", ".."), ("dotdot_inner", "a/../b"), ("dotdot_lead", "../a"),
               ("root_only", "/")):
    refuse("path_" + cid, f"The path {p!r}.", ok([f(p)]), "file_manifest_path_not_relative")
refuse("path_not_relative_later_entry", "The third entry's path starts with /; the first two are well formed.",
       ok([f("a"), f("b"), f("/c")]), "file_manifest_path_not_relative")
refuse("unsorted_pair", "[b, a].", ok([f("b"), f("a")]), "file_manifest_unsorted")
refuse("unsorted_cde_order", "[b, aa]: CDE's length-first order, not byte order.", ok([f("b"), f("aa")]),
       "file_manifest_unsorted")
refuse("unsorted_case", "[a, B]: \"B\" (0x42) sorts before \"a\" (0x61).", ok([f("a"), f("B")]),
       "file_manifest_unsorted")
refuse("unsorted_separator", "[a/b, a.py]: \"/\" (0x2f) sorts after \".\" (0x2e).", ok([f("a/b"), f("a.py")]),
       "file_manifest_unsorted")


# Size. Given as head + a run of one byte + tail, so the file stays small.
def run_case(cid, desc, total, token, detail=None):
    pre = enc(blob(tool=""))   # tool is the first key: its text head and bytes come first
    k = total - len(pre) - 4   # text of k bytes: head 0x7a + 4-byte length
    b = enc(blob(tool="a" * k))
    assert len(b) == total and b[1:6] == enc("tool") and b[6] == 0x7a
    head, tail = b[:11], b[11 + k:]
    assert b[11:11 + k] == b"a" * k
    r = {"id": cid, "description": desc, "blob": {"head_hex": head.hex(), "run_byte_hex": "61", "run_len": k,
                                                    "tail_hex": tail.hex()}, "blob_len": total, "expect": token}
    if detail is not None:
        r["detail"] = detail
    refusals.append(r)


run_case("oversize", f"A blob of {MAX_BLOB_LEN + 1} bytes: refused before decoding.", MAX_BLOB_LEN + 1,
         "file_manifest_oversize")
run_case("at_cap_not_oversize", f"A blob of exactly {MAX_BLOB_LEN} bytes is decoded (and refused for its long tool).",
         MAX_BLOB_LEN, "file_manifest_malformed", "tool")

TOKENS = ["file_manifest_oversize", "file_manifest_not_deterministic", "file_manifest_float", "file_manifest_not_a_map",
          "file_manifest_wrong_format", "file_manifest_unknown_member", "file_manifest_missing_member",
          "file_manifest_malformed", "file_manifest_empty_files", "file_manifest_duplicate_path",
          "file_manifest_path_not_relative", "file_manifest_unsorted"]
assert sorted({r["expect"] for r in refusals}) == sorted(TOKENS)
ids = [c["id"] for c in valid + refusals]
assert len(ids) == len(set(ids))
print(json.dumps({
    "description": "ciris-file-manifest/1 known answers (CC 3.1.2.1, \"The file-tree manifest\", CIRISConstitution "
                   "rc24 5ca89be, a branch commit): valid trees and refusals by CC's twelve tokens.",
    "format": FORMAT,
    "max_blob_len": MAX_BLOB_LEN,
    "generator": "gen_file_manifest_v1.py",
    "refusal_tokens": TOKENS,
    "check_order": "CC does not order the refusals; verify answers the first in this order: length; encoding and "
                   "floats; map; format (absent or another value); a member outside the list; a member absent; a "
                   "top-level member's type or bound; files empty; each entry in turn (outside the list, absent, "
                   "type, path not relative); a path twice anywhere; the order.",
    "valid": valid,
    "refusals": refusals,
}, indent=1))
