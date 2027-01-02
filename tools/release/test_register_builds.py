"""Tests of register_builds.py against nodes that exist only in memory. Nothing here signs or sends.

    python3 -m unittest discover -s tools/release -p 'test_*.py'
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import register_builds as rb  # noqa: E402

VERSION = "99.0.0"


def enc(value: object) -> bytes:
    """A deterministic CBOR encoder for the tests' own values (the script only reads)."""

    def head(major: int, n: int) -> bytes:
        if n < 24:
            return bytes([major << 5 | n])
        for low, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
            if n < 1 << (8 * size):
                return bytes([major << 5 | low]) + n.to_bytes(size, "big")
        raise ValueError(n)

    if isinstance(value, bool):
        raise ValueError(value)
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        return head(3, len(value.encode())) + value.encode()
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(enc(v) for v in value)
    if isinstance(value, dict):
        pairs = sorted((enc(k), enc(v)) for k, v in value.items())
        return head(5, len(pairs)) + b"".join(k + v for k, v in pairs)
    raise ValueError(value)


def blob_bytes(target: str, version: str = VERSION, seed: int = 1, table: Optional[bool] = None, **change: object) -> bytes:
    members: Dict[str, object] = {
        "format": rb.BLOB_FORMAT, "project": rb.PROJECT, "version": version, "target": target, "tool": rb.BLOB_TOOL,
        "binary_hash": hashlib.sha256(f"{target}{seed}".encode()).digest(), "functions_root": bytes(32),
    }  # fmt: skip
    if (not rb.root_only(target)) if table is None else table:
        members["functions"] = {"ciris_verify_init": {"offset": 4096 + seed, "size": 300, "hash": bytes([seed]) * 32}}
    members.update(change)
    return enc({k: v for k, v in members.items() if v is not None})


def whole_set(version: str = VERSION, seed: int = 1) -> Dict[str, rb.Blob]:
    return {t: rb.read_blob(blob_bytes(t, version, seed), version, t) for t in sorted(rb.ALWAYS_BUILT)}


def rows_of(blobs: Dict[str, rb.Blob], made: str = "a") -> Dict[str, rb.Row]:
    return {t: rb.Row(hashlib.sha256(f"{made}{t}".encode()).hexdigest(), f"STATEMENT-{made}-{t}".encode() * 9, b) for t, b in blobs.items()}


class Clock:
    def __init__(self) -> None:
        self.now, self.slept = 1000.0, 0.0

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds
        self.slept += seconds


class FakeNode:
    """What a 0.7.6 node answers on the routes the script uses."""

    def __init__(self, name: str, known: Dict[str, rb.Row], version: str = "0.7.6", head: str = rb.HEAD, stands_on: str = rb.STANDS_ON) -> None:
        self.base, self.version, self.head, self.stands_on = f"https://{name}.example", version, head, stands_on
        self.known = {r.statement.hex(): (t, r) for t, r in known.items()}
        self.rows: Dict[str, Dict[str, object]] = {}
        self.log: List[Tuple[str, str]] = []
        self.refuse_after_post: Optional[str] = None
        self.refuse_with_blob: Optional[str] = None
        self.clock = Clock()

    def node(self) -> rb.Node:
        return rb.Node(self.base, http=self.http, clock=self.clock, sleep=self.clock.sleep)

    def hold(self, target: str, row: rb.Row, blob_held: bool = False, **change: object) -> None:
        self.rows[row.row_id] = {"row_id": row.row_id, "kind": "build_manifest", "target": target, "blob_held": blob_held,
                                 "stands": blob_held, "pipeline": rb.KEY_PREFIX + rb.PIPELINE_KEY, "manifest_hash": row.blob.digest,
                                 **change}  # fmt: skip
        if not blob_held and "refusal" not in change:
            self.rows[row.row_id]["refusal"] = rb.NO_BLOB_YET  # how a 0.7.6 node lists a build row before its blob

    def http(self, method: str, url: str, body: Optional[bytes], content_type: str) -> Tuple[int, bytes, Optional[str]]:
        path = url[len(self.base) :]
        self.log.append((method, path))
        answer = self.answer(method, path, body)
        return answer[0], json.dumps(answer[1]).encode(), None

    def answer(self, method: str, path: str, body: Optional[bytes]) -> Tuple[int, object]:
        if path == "/health":
            return 200, {"status": "ok", "version": self.version}
        if path == "/v1/builds/draft":
            ref = lambda row: [2, [-16, bytes.fromhex(row)]]  # noqa: E731
            payload = {"refs": {"head": ref(self.head), "also": {"stands_on": [ref(self.stands_on)]}}, "author": "x"}
            return 200, {"payload": enc(payload).hex(), "protected": "", "sig_structure": ""}
        if method == "GET" and path == f"/v1/builds/{rb.PROJECT}/{VERSION}":
            return 200, {"rows": list(self.rows.values())}
        if method == "POST" and path == "/v1/builds":
            target, row = self.known[json.loads(body or b"{}")["statement"]]
            self.hold(target, row)
            if self.refuse_after_post == target:
                self.rows[row.row_id]["refusal"] = "build_manifest_equivocation"
            return 201, {"row_id": row.row_id, "kind": "build_manifest"}
        if method == "PUT" and path.endswith("/manifest"):
            row = self.rows.get(path.split("/")[3])
            if row is None:
                return 404, {"refusal": "no_row"}
            if hashlib.sha256(body or b"").hexdigest() != row["manifest_hash"]:
                return 403, {"refusal": "manifest_hash_mismatch"}
            row.update(blob_held=True, stands=self.refuse_with_blob is None)
            row.pop("refusal", None)
            if self.refuse_with_blob is not None:
                row["refusal"] = self.refuse_with_blob
            return 200, {"row_id": row["row_id"], "manifest_hash": row["manifest_hash"], "held": True}
        return 404, {"error": "not found"}

    def sent(self, method: str) -> List[str]:
        return [p for m, p in self.log if m == method and p != "/v1/builds/draft"]


class Reading(unittest.TestCase):
    def test_cde_reads_what_the_encoder_wrote(self) -> None:
        value = {"a": [1, 23, 24, 255, 256, 70000, -16], "bb": b"\x00\x01", "c": {"d": "é"}}
        self.assertEqual(rb.cde(enc(value)), value)

    def test_cde_refuses_what_it_does_not_read(self) -> None:
        for bad in (enc(1) + b"\x00", b"\x5f\xff", b"\xa2\x61a\x01\x61a\x02", b"\xf5", b"\x62\xff\xff", b"\x82\x01"):
            with self.assertRaises(rb.RegisterError):
                rb.cde(bad)

    def test_a_blob_is_read_back(self) -> None:
        blob = rb.read_blob(blob_bytes("x86_64-unknown-linux-gnu"), VERSION, "x86_64-unknown-linux-gnu")
        self.assertEqual(blob.functions, {"ciris_verify_init": (4097, 300, "01" * 32)})
        self.assertEqual(blob.binary_hash, hashlib.sha256(b"x86_64-unknown-linux-gnu1").hexdigest())
        self.assertIsNone(rb.read_blob(blob_bytes("android-x86_64"), VERSION, "android-x86_64").functions)

    def test_a_blob_of_another_build_or_tool_is_refused(self) -> None:
        target = "x86_64-unknown-linux-gnu"
        for change in ({"tool": "ciris-manifest-tool/25.3.0"}, {"version": "98.0.0"}, {"project": "ciris-agent"}, {"format": "x"},
                       {"binary_hash": bytes(31)}, {"functions_root": None}, {"extra": 1}):  # fmt: skip
            with self.assertRaises(rb.RegisterError, msg=str(change)):
                rb.read_blob(blob_bytes(target, **change), VERSION, target)
        with self.assertRaises(rb.RegisterError):
            rb.read_blob(blob_bytes(target), VERSION, "aarch64-unknown-linux-gnu")

    def test_android_carries_no_table_and_the_rest_do(self) -> None:
        with self.assertRaisesRegex(rb.RegisterError, "Android"):
            rb.read_blob(blob_bytes("android-x86_64", table=True), VERSION, "android-x86_64")
        with self.assertRaisesRegex(rb.RegisterError, "no function table"):
            rb.read_blob(blob_bytes("x86_64-pc-windows-msvc", table=False), VERSION, "x86_64-pc-windows-msvc")

    def test_a_long_value_is_never_shown(self) -> None:
        said = rb.shown({"error": "the statement does not decode", "echo": "ab" * 200})
        self.assertNotIn("abab", said)
        self.assertIn("does not decode", said)
        self.assertIn(rb.HEAD, rb.shown(rb.HEAD))  # a row id is public and stays readable

    def test_node_text_cannot_start_a_line_of_the_log(self) -> None:
        # A runner reads `::name::` at the start of a line as a command to itself.
        said = rb.shown("27.0.0\n::stop-commands::x\r::add-mask::y\u2028::error::z\x1b[2K")
        self.assertNotRegex(said, r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
        self.assertEqual(len(said.splitlines()), 1)
        self.assertEqual(rb.one_line("a\nb"), "a b")
        nested = rb.shown({"version": "1\n::add-mask::q"})
        self.assertEqual(len(nested.splitlines()), 1)


class TheSet(unittest.TestCase):
    def setUp(self) -> None:
        self.blobs = whole_set()
        known = {t: {"binary_hash": b.binary_hash, "functions": b.table_digest or "unused", "count": 1} for t, b in self.blobs.items()}
        self.was = dict(rb.KNOWN_BUILDS)
        rb.KNOWN_BUILDS[VERSION] = known
        self.addCleanup(lambda: (rb.KNOWN_BUILDS.clear(), rb.KNOWN_BUILDS.update(self.was)))

    def test_what_the_old_registry_served_passes(self) -> None:
        rb.check_set(VERSION, self.blobs)

    def test_a_version_is_whole_or_refused(self) -> None:
        for gone in self.blobs:
            with self.assertRaisesRegex(rb.RegisterError, "not whole"):
                rb.check_set(VERSION, {t: b for t, b in self.blobs.items() if t != gone})
        more = dict(self.blobs, **{"aarch64-apple-darwin": rb.read_blob(blob_bytes("aarch64-apple-darwin"), VERSION, "aarch64-apple-darwin")})
        with self.assertRaisesRegex(rb.RegisterError, "not whole"):
            rb.check_set(VERSION, more)

    def test_another_binary_or_table_is_refused(self) -> None:
        other = whole_set(seed=2)
        for target in self.blobs:
            with self.assertRaisesRegex(rb.RegisterError, "binary"):
                rb.check_set(VERSION, dict(self.blobs, **{target: other[target]}))
        target = "x86_64-unknown-linux-gnu"
        same_binary = rb.read_blob(blob_bytes(target, seed=2, binary_hash=bytes.fromhex(self.blobs[target].binary_hash)), VERSION, target)
        with self.assertRaisesRegex(rb.RegisterError, "function table"):
            rb.check_set(VERSION, dict(self.blobs, **{target: same_binary}))

    def test_a_version_with_no_earlier_manifest_needs_what_every_release_builds(self) -> None:
        del rb.KNOWN_BUILDS[VERSION]
        rb.check_set(VERSION, self.blobs)
        with self.assertRaisesRegex(rb.RegisterError, "not whole"):
            rb.check_set(VERSION, {t: b for t, b in self.blobs.items() if t != "android-x86_64"})

    def test_only_a_new_release_cut_from_main_has_no_earlier_manifest(self) -> None:
        del rb.KNOWN_BUILDS[VERSION]
        rb.check_new("25.2.0", on_main=lambda v: False)  # held by the old registry: compared, not asked
        with self.assertRaisesRegex(rb.RegisterError, "not later"):
            rb.check_new("23.16.0", on_main=lambda v: True)
        with self.assertRaisesRegex(rb.RegisterError, "origin/main"):
            rb.check_new(VERSION, on_main=lambda v: False)
        rb.check_new(VERSION, on_main=lambda v: True)

    def test_the_staged_folder_is_read_again(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / VERSION
            folder.mkdir()
            for target, blob in self.blobs.items():
                (folder / f"{target}.blob").write_bytes(blob.data)
            self.assertEqual(set(rb.load_set(VERSION, Path(tmp))), set(self.blobs))
            (folder / "android-x86_64.blob").write_bytes(blob_bytes("android-x86_64", seed=3))
            with self.assertRaisesRegex(rb.RegisterError, "binary"):
                rb.load_set(VERSION, Path(tmp))
            (folder / "notes.txt").write_text("x")
            with self.assertRaisesRegex(rb.RegisterError, "no platform"):
                rb.load_set(VERSION, Path(tmp))

    def test_the_table_of_known_builds_is_whole(self) -> None:
        for version, targets in self.was.items():
            self.assertTrue(rb.ALWAYS_BUILT <= set(targets) <= set(rb.LIBS), version)
            for target, was in targets.items():
                self.assertRegex(str(was["binary_hash"]), r"^[0-9a-f]{64}$", f"{version} {target}")
                self.assertRegex(str(was["functions"]), r"^[0-9a-f]{64}$", f"{version} {target}")


class Assets(unittest.TestCase):
    """A file of the release counts only with release.yml's signature over it, at the version's tag and commit."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.seen: List[Tuple[object, ...]] = []

    def put(self, *ends: str) -> None:
        for end in ends:
            (self.dir / f"ciris-verify-v{VERSION}-ios.tar.gz{end}").write_bytes(b"held" + end.encode())

    def read(self) -> Optional[bytes]:
        return rb.signed_asset(VERSION, "ios.tar.gz", self.dir, "c0", check=lambda *a: self.seen.append(a))

    def test_the_signature_is_asked_before_the_file_is_used(self) -> None:
        self.put("", ".sig", ".pem")
        self.assertEqual(self.read(), b"held")
        self.assertEqual(self.seen, [(VERSION, "ios.tar.gz", b"held", b"held.sig", b"held.pem", "c0")])

    def test_a_platform_the_release_has_not_is_no_error(self) -> None:
        self.assertIsNone(self.read())

    def test_a_file_without_its_signature_is_refused(self) -> None:
        for ends in (("",), ("", ".sig"), ("", ".pem")):
            with tempfile.TemporaryDirectory() as tmp:
                self.dir = Path(tmp)
                self.put(*ends)
                with self.assertRaisesRegex(rb.RegisterError, "no signature"):
                    self.read()
        self.assertEqual(self.seen, [])

    def tool(self, text: str) -> str:
        path = self.dir / "cosign"
        path.write_text("#!/bin/sh\n" + text)
        path.chmod(0o755)
        return str(path)

    def test_who_signed_and_at_what_commit_is_part_of_the_question(self) -> None:
        said = self.dir / "said"
        rb.check_signature(VERSION, "ios.tar.gz", b"d", b"s", b"p", "c0ffee", cosign=self.tool(f'echo "$@" > {said}\n'))
        asked = said.read_text()
        for part in (f"release.yml@refs/tags/v{VERSION} ", f"--certificate-oidc-issuer {rb.SIGNED_BY_ISSUER} ", "--certificate-github-workflow-sha c0ffee "):
            self.assertIn(part, asked)

    def test_a_refusal_or_no_tool_at_all_stops_the_run(self) -> None:
        with self.assertRaisesRegex(rb.RegisterError, "not signed by release.yml"):
            rb.check_signature(VERSION, "ios.tar.gz", b"d", b"s", b"p", "c0", cosign=self.tool("echo no >&2; exit 1\n"))
        with self.assertRaisesRegex(rb.RegisterError, "could not be checked"):
            rb.check_signature(VERSION, "ios.tar.gz", b"d", b"s", b"p", "c0", cosign=str(self.dir / "none"))

    def test_the_summary_names_the_platforms_left_out(self) -> None:
        self.assertIn("aarch64-apple-ios,", rb.table(VERSION, whole_set()))


class Sending(unittest.TestCase):
    def setUp(self) -> None:
        self.rows = rows_of(whole_set())
        self.fakes = [FakeNode(n, self.rows) for n in ("us", "eu", "c1")]

    def send(self) -> str:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rb.send(VERSION, self.rows, [f.node() for f in self.fakes])
        return out.getvalue()

    def test_every_row_goes_before_any_blob_and_everything_stands(self) -> None:
        order: List[Tuple[str, str]] = []
        for fake in self.fakes:
            real = fake.http

            def http(method: str, url: str, body: Optional[bytes], kind: str, real=real) -> Tuple[int, bytes, Optional[str]]:
                order.append((method, url))
                return real(method, url, body, kind)

            fake.http = http  # type: ignore[method-assign]
        said = self.send()
        writes = [m for m, _ in order if m in ("POST", "PUT") and not _.endswith("/draft")]
        self.assertEqual(writes, ["POST"] * 18 + ["PUT"] * 18)
        for fake in self.fakes:
            self.assertTrue(all(r["stands"] and r["blob_held"] for r in fake.rows.values()))
            self.assertEqual(len(fake.rows), 6)
        for row in self.rows.values():
            self.assertNotIn(row.statement.hex(), said)
            self.assertNotIn(row.statement.decode(), said)

    def test_another_blob_on_one_node_stops_all_of_them(self) -> None:
        other = rows_of(whole_set(seed=2), made="b")
        self.fakes[2].hold("android-x86_64", other["android-x86_64"], blob_held=True)
        with self.assertRaisesRegex(rb.RegisterError, "another blob"):
            self.send()
        for fake in self.fakes:
            self.assertEqual(fake.sent("POST") + fake.sent("PUT"), [])

    def test_the_same_build_under_another_time_stops_and_asks_for_that_time(self) -> None:
        earlier = rows_of(whole_set(), made="b")
        self.fakes[1].hold("android-x86_64", earlier["android-x86_64"])
        with self.assertRaisesRegex(rb.RegisterError, "--asserted-at"):
            self.send()
        self.assertEqual(sum(len(f.sent("POST")) for f in self.fakes), 0)

    def test_a_row_of_this_pipeline_outside_the_set_stops(self) -> None:
        mac = rb.read_blob(blob_bytes("aarch64-apple-darwin"), VERSION, "aarch64-apple-darwin")
        self.fakes[0].hold("aarch64-apple-darwin", rows_of({"aarch64-apple-darwin": mac})["aarch64-apple-darwin"])
        with self.assertRaisesRegex(rb.RegisterError, "does not have"):
            self.send()

    def test_a_strangers_row_is_not_ours(self) -> None:
        other = rows_of(whole_set(seed=2), made="b")
        self.fakes[0].hold("android-x86_64", other["android-x86_64"], pipeline=rb.KEY_PREFIX + "A" * 43)
        self.send()
        self.assertEqual(len(self.fakes[0].sent("PUT")), 6)

    def test_a_row_whose_signer_cannot_be_read_counts_as_ours(self) -> None:
        other = rows_of(whole_set(seed=2), made="b")
        self.fakes[0].hold("android-x86_64", other["android-x86_64"], pipeline=None)
        with self.assertRaisesRegex(rb.RegisterError, "another blob"):
            self.send()

    def test_a_node_before_0_7_6_or_on_another_trust_root_stops(self) -> None:
        self.fakes[1].version = "0.7.5"
        with self.assertRaisesRegex(rb.RegisterError, "0.7.6"):
            self.send()
        self.fakes[1].version, self.fakes[2].head = "0.7.6", "11" * 32
        with self.assertRaisesRegex(rb.RegisterError, "out of date"):
            self.send()
        self.fakes[2].head, self.fakes[0].stands_on = rb.HEAD, "22" * 32
        with self.assertRaisesRegex(rb.RegisterError, "out of date"):
            self.send()
        self.assertEqual(sum(len(f.sent("POST")) for f in self.fakes), 0)

    def test_a_dry_run_asks_every_node_and_fails_where_a_send_would_stop(self) -> None:
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            rb.rehearse(VERSION, self.rows, [f.node() for f in self.fakes])
        self.assertEqual(said.getvalue().count("a send would add 6 rows and 6 blobs"), 3)
        self.fakes[0].head = self.fakes[2].head = "11" * 32
        with contextlib.redirect_stdout(said), self.assertRaises(rb.RegisterError) as stopped:
            rb.rehearse(VERSION, self.rows, [f.node() for f in self.fakes])
        self.assertEqual(str(stopped.exception).count("out of date"), 2)  # both are named, and the one between was asked
        self.assertEqual(said.getvalue().count("a send would add"), 4)
        self.assertEqual(sum(len(f.sent("POST")) + len(f.sent("PUT")) for f in self.fakes), 0)

    def test_a_row_refused_after_it_was_sent_means_no_blob_goes_anywhere(self) -> None:
        self.fakes[2].refuse_after_post = "x86_64-pc-windows-msvc"
        with self.assertRaisesRegex(rb.RegisterError, "is refused"):
            self.send()
        self.assertEqual(sum(len(f.sent("PUT")) for f in self.fakes), 0)

    def test_a_row_waiting_for_its_blob_is_not_refused(self) -> None:
        row = next(iter(self.rows.values()))
        fake = self.fakes[0]
        fake.hold(row.blob.target, row)
        self.assertEqual(fake.rows[row.row_id]["refusal"], rb.NO_BLOB_YET)
        self.assertIsNone(rb.refusal(fake.rows[row.row_id]))
        self.assertEqual(rb.refusal(dict(fake.rows[row.row_id], blob_held=True)), rb.NO_BLOB_YET)
        self.assertEqual(rb.refusal({"refusal": "build_manifest_equivocation", "blob_held": False}), "build_manifest_equivocation")

    def test_a_descriptor_mismatch_with_the_blob_held_stops(self) -> None:
        self.fakes[1].refuse_with_blob = rb.NO_BLOB_YET
        with self.assertRaisesRegex(rb.RegisterError, "is refused"):
            self.send()
        for target, row in self.rows.items():
            self.fakes[0].hold(target, row, blob_held=True, stands=False, refusal=rb.NO_BLOB_YET)
        with self.assertRaisesRegex(rb.RegisterError, "is refused there"):
            self.send()

    def test_a_second_run_sends_only_what_is_missing(self) -> None:
        for target, row in self.rows.items():
            self.fakes[0].hold(target, row, blob_held=True)  # finished
            self.fakes[1].hold(target, row)  # rows, no blobs
        self.send()
        self.assertEqual([len(f.sent("POST")) for f in self.fakes], [0, 0, 6])
        self.assertEqual([len(f.sent("PUT")) for f in self.fakes], [0, 6, 6])

    def test_a_row_that_never_appears_stops_before_the_blobs(self) -> None:
        fake = self.fakes[0]
        real = fake.answer

        def answer(method: str, path: str, body: Optional[bytes]) -> Tuple[int, object]:
            if method == "POST" and path == "/v1/builds":
                target, row = fake.known[json.loads(body or b"{}")["statement"]]
                return 201, {"row_id": row.row_id}  # taken, and never listed: a row dated before its grant
            return real(method, path, body)

        fake.answer = answer  # type: ignore[method-assign]
        with self.assertRaisesRegex(rb.RegisterError, "not listed"):
            self.send()
        self.assertEqual(sum(len(f.sent("PUT")) for f in self.fakes), 0)

    def test_the_node_is_asked_no_faster_than_it_allows(self) -> None:
        fake = self.fakes[0]
        node = fake.node()
        for _ in range(100):
            node.call("GET", "/health")
        self.assertGreaterEqual(fake.clock.slept, 60)
        times: List[float] = []
        fake.http = lambda *a: (times.append(fake.clock()), (200, b"{}", None))[1]  # type: ignore[method-assign]
        node = fake.node()
        for _ in range(40):
            node.call("GET", "/health")
        node.room(10)
        for _ in range(10):
            node.call("PUT", "/x", b"blob")
        self.assertEqual(len(set(times[-10:])), 1)  # the burst went without a pause

    def test_429_is_waited_out(self) -> None:
        fake = self.fakes[0]
        answers = [(429, b"", "7"), (200, b'{"version":"0.7.6"}', None)]
        fake.http = lambda *a: answers.pop(0)  # type: ignore[method-assign]
        self.assertEqual(fake.node().call("GET", "/health"), (200, {"version": "0.7.6"}))
        self.assertEqual(fake.clock.slept, 8)


class Signing(unittest.TestCase):
    def test_only_the_pipeline_key_is_a_signer(self) -> None:
        ours = (rb.KEY_PREFIX + rb.PIPELINE_KEY).encode()
        rb.check_signer(b"\x00" + ours + b"\x01" + ours)
        for statement in (b"no key", (rb.KEY_PREFIX + "B" * 43).encode(), ours + (rb.KEY_PREFIX + "B" * 43).encode()):
            with self.assertRaisesRegex(rb.RegisterError, "rule 5"):
                rb.check_signer(statement)

    def test_the_time_is_this_runs_or_an_earlier_runs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / VERSION
            folder.mkdir()
            for target, blob in whole_set().items():
                (folder / f"{target}.blob").write_bytes(blob.data)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                for made in (rb.EARLIEST_MS - 1000, rb.EARLIEST_MS + 1, 10**15):
                    with self.assertRaisesRegex(rb.RegisterError, "rule 6"):
                        rb.register(VERSION, Path(tmp), [], False, made)
                # A time that passes gets as far as the key, which this test does not have.
                with mock.patch.dict("os.environ", {}, clear=True), self.assertRaisesRegex(rb.RegisterError, "names no file"):
                    rb.register(VERSION, Path(tmp), [], False, rb.EARLIEST_MS)
            self.assertIn(f"asserted_at {rb.EARLIEST_MS}", out.getvalue())  # printed before anything is signed or sent


class Checking(unittest.TestCase):
    def setUp(self) -> None:
        self.blobs = whole_set()
        self.rows = rows_of(self.blobs)
        self.fakes = [FakeNode(n, self.rows) for n in ("us", "eu")]
        for fake in self.fakes:
            for target, row in self.rows.items():
                fake.hold(target, row, blob_held=True)
            self.serve(fake)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        (Path(self.tmp.name) / VERSION).mkdir()
        for target, blob in self.blobs.items():
            (Path(self.tmp.name) / VERSION / f"{target}.blob").write_bytes(blob.data)

    def serve(self, fake: FakeNode, drop: Optional[str] = None, shown_at_all: bool = True) -> None:
        real = FakeNode.answer.__get__(fake)

        def answer(method: str, path: str, body: Optional[bytes]) -> Tuple[int, object]:
            if path == f"/v1/verify/binary-manifest/{VERSION}?project={rb.PROJECT}":
                if not shown_at_all:
                    return 404, {}
                return 200, {"binaries": {t: "sha256:" + b.binary_hash for t, b in self.blobs.items() if t != drop}}
            if path.startswith(f"/v1/verify/function-manifest/{VERSION}/"):
                blob = self.blobs[path.split("/")[5].split("?")[0]]
                if blob.functions is None:
                    return 404, {}
                return 200, {"functions": {k: {"offset": o, "size": s, "hash": "sha256:" + h, "first_bytes": "00"} for k, (o, s, h) in blob.functions.items()}}
            return real(method, path, body)

        fake.answer = answer  # type: ignore[method-assign]

    def check(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            rb.check(VERSION, Path(self.tmp.name), [f.node() for f in self.fakes])

    def test_what_old_clients_are_served_is_what_the_blobs_say(self) -> None:
        self.check()

    def test_a_missing_platform_or_a_hidden_version_fails(self) -> None:
        self.serve(self.fakes[1], drop="android-x86_64")
        with self.assertRaisesRegex(rb.RegisterError, "not this set"):
            self.check()
        self.serve(self.fakes[1], shown_at_all=False)
        with self.assertRaisesRegex(rb.RegisterError, "404"):
            self.check()

    def test_a_platform_that_does_not_stand_fails(self) -> None:
        self.fakes[0].rows[self.rows["android-x86_64"].row_id].update(stands=False, blob_held=False)
        with self.assertRaisesRegex(rb.RegisterError, "1 of 6 platforms: android-x86_64"):
            self.check()

    def test_nodes_holding_different_rows_fail(self) -> None:
        other = rows_of(self.blobs, made="b")["android-x86_64"]
        del self.fakes[1].rows[self.rows["android-x86_64"].row_id]
        self.fakes[1].hold("android-x86_64", other, blob_held=True)
        with self.assertRaisesRegex(rb.RegisterError, "different rows"):
            self.check()


if __name__ == "__main__":
    unittest.main()
