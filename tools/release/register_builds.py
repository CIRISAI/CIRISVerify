#!/usr/bin/env python3
"""Register the builds of released ciris-verify versions on the registry nodes.

The old registry was retired on 2026-12-22 and none of its rows moved. Its names now reach ciris-server nodes, where
a build stands as a row signed by this repository's PIPELINE key and citing a `ciris-binary-manifest/1` blob. Every
installed ciris-verify asks for its own version; until that version is registered here the answer is 404.

    register_builds.py stage    --version V --out DIR --manifest-tool PATH    no key: blobs from the released binaries
    register_builds.py register --version V --blobs DIR [--send]              the key: sign, and with --send register
    register_builds.py check    --version V --blobs DIR                       no key: what the nodes answer now

The rules, and why each is here:

1. EVERY PLATFORM OR NONE. `GET /v1/verify/binary-manifest/{version}` answers one map of all platforms. A released
   client that gets 200 without its own platform reports its binary as not matching and replaces the good copy it
   holds; the agent reads that as tampering and shuts down. A 404 is harmless. So a version is registered with every
   platform its release has (`known_builds.json` for the versions the old registry held), all of them are built,
   signed and checked before the first is sent, and on every node all the rows go first and the blobs last: a node
   shows a version only when every row has its blob, so a run that stops early shows nothing.

2. ONE BLOB PER PLATFORM, FOR GOOD. Two rows by this key for one project, version and target that cite different
   blobs are both refused from then on (`build_manifest_equivocation`), and nothing here can repair that. A blob names
   the tool that made it, so it is always made by the one pinned `BLOB_TOOL`; every node is asked what it holds
   before anything is sent, and one row of this pipeline that cites another blob stops the run for all nodes.

3. WHAT THE OLD REGISTRY SERVED. For a version in `known_builds.json` each blob must carry the binary hash, and
   outside Android the function table, of that release's own signed manifest (the same values the old registry
   held). Android rows carry no function table: the old Android clients need a section offset the blob does not
   hold, and without a table they get "no manifest", as they did before.

4. A SIGNED ROW IS A BEARER OBJECT. Anyone holding one can register it. Statements are written to a private
   temporary folder, sent to the nodes and deleted; they are never printed and never an artifact. Signing is
   deterministic, so a later run with the same `--asserted-at` makes the same rows again.

5. THE KEY. The rows are signed with the pipeline key the trust root's grant names (`PIPELINE_KEY`), read from the
   files named by CIRIS_PIPELINE_ED25519_SEED_FILE and CIRIS_PIPELINE_MLDSA_SEED_FILE. The signer is read out of
   every statement and another is refused; every node's own draft must name the trust root and the acceptance this
   script signs over (`HEAD`, `STANDS_ON`).

6. THE TIME. `--asserted-at` is this run's own time in whole seconds (a row dated before the pipeline's grant is
   taken and never appears). A run that finishes an earlier one is given that run's value, which it printed.

Without --send, `register` signs and checks, asks every node what a send would meet, and sends nothing. It fails where
a send would stop.
"""

from __future__ import annotations

import argparse
import base64
import collections
import datetime
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Callable, Deque, Dict, List, NamedTuple, Optional, Tuple

PROJECT = "ciris-verify"
RELEASES = "https://github.com/CIRISAI/CIRISVerify/releases/download"

#: Who signs a release's files: release.yml of this repository, run at the version's tag (Sigstore keyless signing).
SIGNED_BY = "https://github.com/CIRISAI/CIRISVerify/.github/workflows/release.yml@refs/tags/v{version}"
SIGNED_BY_ISSUER = "https://token.actions.githubusercontent.com"

#: One address per node. `registry.` and `api.registry.` spread over several and are never written to. The node
#: reached over plain HTTP is last: by then the other two hold every row it is sent.
NODES = (
    "https://us.registry.ciris-services-1.ai",
    "https://eu.registry.ciris-services-1.ai",
    "http://108.61.242.236:4243",
)

#: What a row stands on: the trust-root bundle in force, and the owner's acceptance of this pipeline's grant. Public
#: row ids. HEAD changes when a successor bundle comes into force; every node's draft is compared with both.
#:
#: HEAD is the trust root's version 2. Its id was computed on 2027-01-01 from the statements the US and EU nodes serve
#: at `/v1/trust-root/statements` (`["CEG-object/2", "ceg-genesis-bundle/2", null, payload]`, CC 2.6.1.11); its `prev`
#: is version 1, cb9ada31fbce34103a8b01acecc67bbb8cb0e96c1210bb83e40c5f34d8e6deb5.
HEAD = "90da03f1032cec66636a55488ddd578258901444a808bd3d6493f5185641042b"
STANDS_ON = "81ab924814a16611cd08eba51ccb837d0d07f9f252d94e50eb2223dceaa9c853"

#: The pipeline key the grant names (the ceremony of 2026-12-14). A node's draft answers 200 for it.
PIPELINE_KEY = "e0SojI28kEdPwLeBRT1H_iTgY4qnOUC_xlge5Bbk_Lw"
KEY_PREFIX = "urn:ietf:params:oauth:ckt:sha-256:"

#: Nodes before this serve hashes without `sha256:` (every released client would read a correct build as changed) and
#: do not hide a version until it is complete.
MIN_SERVER = (0, 7, 6)

#: The one tool every blob is made by. Its name is a member of the blob, so another version of the tool makes another
#: blob for the same binary (rule 2). Changing this is safe only for versions no node holds yet.
BLOB_TOOL = "ciris-manifest-tool/25.2.0"
BLOB_FORMAT = "ciris-binary-manifest/1"
BLOB_MEMBERS = {"format", "project", "version", "target", "binary_hash", "functions_root", "functions", "tool"}

#: No run of this script is older than this, and the pipeline's grant is older still (rule 6).
EARLIEST_MS = int(datetime.datetime(2026, 12, 22, tzinfo=datetime.timezone.utc).timestamp() * 1000)

#: target -> (the release asset that holds its library, the library's path inside it), as release.yml packs them.
LIBS: Dict[str, Tuple[str, str]] = {
    "x86_64-unknown-linux-gnu": ("linux-x86_64.tar.gz", "x86_64-unknown-linux-gnu/libciris_verify_ffi.so"),
    "aarch64-unknown-linux-gnu": ("linux-arm64.tar.gz", "aarch64-unknown-linux-gnu/libciris_verify_ffi.so"),
    "x86_64-pc-windows-msvc": ("windows-x86_64.zip", "release/x86_64-pc-windows-msvc/ciris_verify_ffi.dll"),
    "android-arm64-v8a": ("android.tar.gz", "android/arm64-v8a/libciris_verify_ffi.so"),
    "android-armeabi-v7a": ("android.tar.gz", "android/armeabi-v7a/libciris_verify_ffi.so"),
    "android-x86_64": ("android.tar.gz", "android/x86_64/libciris_verify_ffi.so"),
    "x86_64-apple-darwin": ("macos-x86_64.tar.gz", "x86_64-apple-darwin/libciris_verify_ffi.dylib"),
    "aarch64-apple-darwin": ("macos-arm64.tar.gz", "aarch64-apple-darwin/libciris_verify_ffi.dylib"),
    "aarch64-apple-ios": ("ios.tar.gz", "ios/aarch64-apple-ios/libciris_verify_ffi.dylib"),
    "aarch64-apple-ios-sim": ("ios.tar.gz", "ios/aarch64-apple-ios-sim/libciris_verify_ffi.dylib"),
}

#: What every release builds. A version with no entry in known_builds.json must have at least these; the Apple
#: targets are registered when its release has them.
ALWAYS_BUILT = frozenset(t for t in LIBS if "apple" not in t)

KNOWN_BUILDS: Dict[str, Dict[str, Dict[str, object]]] = json.loads(
    (Path(__file__).resolve().parent / "known_builds.json").read_text(encoding="utf-8")
)


class RegisterError(RuntimeError):
    """Nothing more is sent; the message says where and why."""


def root_only(target: str) -> bool:
    """Whether `target`'s blob carries the function table's root and no table (rule 3)."""
    return target.startswith("android-")


def one_line(text: str) -> str:
    """`text` on one line: every control character and line separator becomes a space.

    The runner reads a line that starts with `::name::` as a command to itself
    (mask a value, stop reading commands), so text a node sent must not be able
    to start a line of this job's log.
    """
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]", " ", text)


def shown(body: object) -> str:
    """A node's answer for a log: one line, short, and with no long run of hex or base64 in it (rule 4)."""
    text = body if isinstance(body, str) else json.dumps(body, sort_keys=True)
    return re.sub(r"[A-Za-z0-9+/_=-]{129,}", "<long value>", one_line(text))[:400]


# ─── the blob ───────────────────────────────────────────────────────────────


def cde(data: bytes) -> object:
    """Read the part of CC 2.6.1.2's deterministic CBOR these blobs and rows use.

    Integers, byte strings, text strings, arrays and maps, all of definite length. It does not check that the
    encoding is the shortest one or that map keys are in order: the tools that make and sign a blob do.
    """

    def item(at: int) -> Tuple[object, int]:
        if at >= len(data):
            raise RegisterError("the encoding ends early")
        major, low = data[at] >> 5, data[at] & 31
        at += 1
        if low < 24:
            n = low
        elif low < 28:
            size = 1 << (low - 24)
            if at + size > len(data):
                raise RegisterError("the encoding ends early")
            n, at = int.from_bytes(data[at : at + size], "big"), at + size
        else:
            raise RegisterError("an indefinite length or a reserved head")
        if major == 0:
            return n, at
        if major == 1:
            return -1 - n, at
        if major in (2, 3):
            if at + n > len(data):
                raise RegisterError("the encoding ends early")
            raw = data[at : at + n]
            return (raw if major == 2 else raw.decode("utf-8")), at + n
        if major == 4:
            items = []
            for _ in range(n):
                value, at = item(at)
                items.append(value)
            return items, at
        if major == 5:
            pairs: Dict[object, object] = {}
            for _ in range(n):
                key, at = item(at)
                value, at = item(at)
                if not isinstance(key, (str, int)) or key in pairs:
                    raise RegisterError("a map key that is repeated, or is no text or integer")
                pairs[key] = value
            return pairs, at
        raise RegisterError(f"major type {major}, which nothing here uses")

    try:
        value, end = item(0)
    except UnicodeDecodeError:
        raise RegisterError("a text string that is not UTF-8") from None
    if end != len(data):
        raise RegisterError("bytes after the encoding")
    return value


class Blob(NamedTuple):
    """One platform's build manifest, read back from its bytes."""

    target: str
    data: bytes
    binary_hash: str
    functions: Optional[Dict[str, Tuple[int, int, str]]]  # name -> (offset, size, hash); None: the root only

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    @property
    def table_digest(self) -> Optional[str]:
        """SHA-256 of the function table as compact JSON `{name: [offset, size, hash]}`, names sorted."""
        if self.functions is None:
            return None
        said = json.dumps({k: list(v) for k, v in self.functions.items()}, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(said.encode()).hexdigest()


def read_blob(data: bytes, version: str, target: str) -> Blob:
    """`data` as the blob of `version` on `target`, or the reason it is not."""
    try:
        m = cde(data)
        if not isinstance(m, dict) or not set(m) <= BLOB_MEMBERS:
            raise RegisterError("not a map of a build manifest's members")
        for member, want in (("format", BLOB_FORMAT), ("project", PROJECT), ("version", version), ("target", target), ("tool", BLOB_TOOL)):  # fmt: skip
            if m.get(member) != want:
                raise RegisterError(f"its {member} is {shown(str(m.get(member)))}, not {want}")
        for member in ("binary_hash", "functions_root"):
            if not isinstance(m.get(member), bytes) or len(m[member]) != 32:
                raise RegisterError(f"its {member} is not 32 bytes")
        table = m.get("functions")
        functions: Optional[Dict[str, Tuple[int, int, str]]] = None
        if table is not None:
            if not isinstance(table, dict) or not table:
                raise RegisterError("its function table is empty or no map")
            functions = {}
            for name, f in table.items():
                ok = isinstance(name, str) and isinstance(f, dict) and set(f) == {"offset", "size", "hash"}
                if not ok or not isinstance(f["offset"], int) or not isinstance(f["size"], int):
                    raise RegisterError("a function that is not {offset, size, hash}")
                if not isinstance(f["hash"], bytes) or len(f["hash"]) != 32:
                    raise RegisterError("a function whose hash is not 32 bytes")
                functions[name] = (f["offset"], f["size"], f["hash"].hex())
        if root_only(target) and functions is not None:
            raise RegisterError("an Android blob carries no function table (rule 3)")
        if not root_only(target) and functions is None:
            raise RegisterError("it carries no function table")
        return Blob(target, data, m["binary_hash"].hex(), functions)
    except RegisterError as e:
        raise RegisterError(f"the blob of {version} {target}: {e}") from None


def numbers(version: str) -> Tuple[int, ...]:
    return tuple(int(n) for n in version.split("."))


REPO = str(Path(__file__).resolve().parents[2])


def tag_commit(version: str) -> Optional[str]:
    """The commit tagged v`version` in this checkout, or None when it has no such tag."""
    tag = subprocess.run(["git", "-C", REPO, "rev-parse", "--verify", "--quiet", f"refs/tags/v{version}^{{commit}}"], capture_output=True, text=True)  # fmt: skip
    return tag.stdout.strip() if tag.returncode == 0 else None


def tag_is_on_main(version: str) -> bool:
    """Whether the commit tagged v`version` is part of `origin/main`'s history."""
    commit = tag_commit(version)
    return commit is not None and subprocess.run(["git", "-C", REPO, "merge-base", "--is-ancestor", commit, "origin/main"]).returncode == 0


def check_new(version: str, on_main: Callable[[str], bool] = tag_is_on_main) -> None:
    """A version the old registry never held has nothing to be compared with, so only a new release is taken.

    It must be later than every version in known_builds.json, and its tag must be a commit of main: then its binaries
    are what the release job built from reviewed source. An older version with no entry (23.16.0, whose release job
    failed before it registered anything) is added to known_builds.json in a reviewed change, or left out.
    """
    if version in KNOWN_BUILDS:
        return
    newest = max(KNOWN_BUILDS, key=numbers)
    if numbers(version) <= numbers(newest):
        raise RegisterError(f"{version} is not later than {newest} and the old registry held no manifest of it: "
                            "nothing here could tell a wrong blob from a right one (rule 3)")  # fmt: skip
    if not on_main(version):
        raise RegisterError(f"the tag v{version} is not a commit of origin/main")


def check_set(version: str, blobs: Dict[str, Blob]) -> None:
    """Rules 1 and 3: the whole set of the version, and for a version the old registry held, what it served."""
    known = KNOWN_BUILDS.get(version)
    want = set(known) if known is not None else set(ALWAYS_BUILT)
    missing = sorted(want - set(blobs))
    extra = sorted(set(blobs) - set(known)) if known is not None else sorted(set(blobs) - set(LIBS))
    if missing or extra:
        raise RegisterError(
            f"{version} is not whole: missing {missing or 'none'}, not of this version {extra or 'none'}. "
            "A version is registered with every platform or not at all (rule 1)"
        )
    for target, blob in sorted(blobs.items()):
        was = (known or {}).get(target)
        if was is None:
            continue
        if blob.binary_hash != was["binary_hash"]:
            raise RegisterError(f"{version} {target}: binary {blob.binary_hash[:16]}… is not the released {str(was['binary_hash'])[:16]}…")  # fmt: skip
        if blob.functions is not None and blob.table_digest != was["functions"]:
            raise RegisterError(f"{version} {target}: the function table ({len(blob.functions)} functions) is not the one "
                                f"the old registry served ({was['count']} functions)")  # fmt: skip


def load_set(version: str, blobs_dir: Path) -> Dict[str, Blob]:
    """The staged blobs of `version`, each read again and the set checked again: the folder is data, not trusted."""
    folder = blobs_dir / version
    if not folder.is_dir():
        raise RegisterError(f"no blobs were staged for {version}")
    blobs = {}
    for path in sorted(folder.iterdir()):
        if path.suffix != ".blob" or path.stem not in LIBS:
            raise RegisterError(f"{path.name} in the staged blobs of {version} is no platform's blob")
        blobs[path.stem] = read_blob(path.read_bytes(), version, path.stem)
    check_set(version, blobs)
    return blobs


# ─── stage: the released binaries ───────────────────────────────────────────


def fetch_asset(version: str, asset: str, assets: Optional[Path]) -> Optional[bytes]:
    """The bytes of one asset of the release of `version`, or None when the release has none by that name."""
    name = f"ciris-verify-v{version}-{asset}"
    if assets is not None:
        path = assets / name
        return path.read_bytes() if path.is_file() else None
    url = f"{RELEASES}/v{version}/{name}"
    for attempt in range(4):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "ciris-release"}), timeout=120) as r:  # noqa: S310
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            failure: Exception = e
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            failure = e
        time.sleep(5 * (attempt + 1))
    raise RegisterError(f"{url}: {failure}")


def check_signature(version: str, asset: str, data: bytes, signature: bytes, certificate: bytes, commit: str, cosign: str = "cosign") -> None:
    """Refuse `data` unless release.yml signed it at the tag of `version`, in a run on `commit`.

    A release's files can be replaced by whoever may write to the repository, and a platform is registered once for
    good, so the file's own signature is asked and not the page it lies on.
    """
    with tempfile.TemporaryDirectory() as tmp:
        paths = {"data": data, "sig": signature, "pem": certificate}
        for name, held in paths.items():
            (Path(tmp) / name).write_bytes(held)
        argv = [cosign, "verify-blob", "--certificate", f"{tmp}/pem", "--signature", f"{tmp}/sig",
                "--certificate-identity", SIGNED_BY.format(version=version), "--certificate-oidc-issuer", SIGNED_BY_ISSUER,
                "--certificate-github-workflow-sha", commit, f"{tmp}/data"]  # fmt: skip
        try:
            done = subprocess.run(argv, capture_output=True, text=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise RegisterError(f"{version} {asset}: its signature could not be checked: {e}") from None
    if done.returncode != 0:
        raise RegisterError(f"{version} {asset}: not signed by release.yml at v{version} on {commit[:12]}: {shown((done.stderr or done.stdout).strip())}")


def signed_asset(version: str, asset: str, assets: Optional[Path], commit: str, check: Callable[..., None] = check_signature) -> Optional[bytes]:
    """One asset of the release with its signature checked, or None when the release has none by that name."""
    data = fetch_asset(version, asset, assets)
    if data is None:
        return None
    signature, certificate = (fetch_asset(version, f"{asset}.{end}", assets) for end in ("sig", "pem"))
    if signature is None or certificate is None:
        raise RegisterError(f"{version} {asset}: the release holds no signature of it")
    check(version, asset, data, signature, certificate, commit)
    return data


def library(archive: bytes, asset: str, member: str) -> Optional[bytes]:
    """One file out of a release archive, read in memory: nothing of the archive is unpacked to disk."""
    try:
        if asset.endswith(".zip"):
            with zipfile.ZipFile(io.BytesIO(archive)) as z:
                return z.read(member) if member in z.namelist() else None
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as t:
            try:
                found = t.extractfile(t.getmember(member))
            except KeyError:
                return None
            return found.read() if found is not None else None
    except (tarfile.TarError, zipfile.BadZipFile, EOFError, OSError) as e:
        raise RegisterError(f"{asset} is not an archive this can read: {e}") from None


def stage(version: str, out: Path, manifest_tool: str, assets: Optional[Path] = None) -> Dict[str, Blob]:
    """Make the blob of every platform the release of `version` has, from its released binaries, and check the set."""
    check_new(version)
    commit = tag_commit(version)
    if commit is None:
        raise RegisterError(f"this checkout has no tag v{version}")
    archives: Dict[str, Optional[bytes]] = {}
    blobs: Dict[str, Blob] = {}
    with tempfile.TemporaryDirectory() as tmp:
        for target, (asset, member) in LIBS.items():
            if asset not in archives:
                archives[asset] = signed_asset(version, asset, assets, commit)
            binary = library(archives[asset], asset, member) if archives[asset] else None
            if binary is None:
                continue  # check_set says whether the version may be without it
            lib, made = Path(tmp) / f"{target}.bin", Path(tmp) / f"{target}.blob"
            lib.write_bytes(binary)
            argv = [manifest_tool, "generate-blob", "--binary", str(lib), "--project", PROJECT, "--version", version,
                    "--target", target, "--output", str(made)]  # fmt: skip
            done = subprocess.run(argv if root_only(target) else [*argv, "--inline-functions"], capture_output=True, text=True)
            if done.returncode != 0:
                raise RegisterError(f"generate-blob {version} {target}: {(done.stderr or done.stdout).strip()[-400:]}")
            blobs[target] = read_blob(made.read_bytes(), version, target)
    if not blobs:
        raise RegisterError(f"the release of {version} has no binaries (is v{version} a release with assets?)")
    check_set(version, blobs)
    folder = out / version
    folder.mkdir(parents=True, exist_ok=True)
    for target, blob in blobs.items():
        (folder / f"{target}.blob").write_bytes(blob.data)
    return blobs


def table(version: str, blobs: Dict[str, Blob]) -> str:
    """What was staged, for the run's summary. All of it is public."""
    checked = "what the old registry served" if version in KNOWN_BUILDS else "nothing: no earlier manifest exists"
    lines = [f"### ciris-verify {version}: {len(blobs)} platforms, compared with {checked}", "",
             "| target | binary | functions | blob |", "|---|---|---|---|"]  # fmt: skip
    for target, blob in sorted(blobs.items()):
        functions = "root only" if blob.functions is None else str(len(blob.functions))
        lines.append(f"| {target} | `{blob.binary_hash}` | {functions} | `{blob.digest}` |")
    absent = sorted(set(LIBS) - set(blobs))
    if absent:
        lines += ["", f"**Not in this release, so not registered: {', '.join(absent)}.** One built later needs a run of its own."]
    return "\n".join(lines) + "\n"


# ─── the nodes ──────────────────────────────────────────────────────────────


def _http(method: str, url: str, body: Optional[bytes], content_type: str) -> Tuple[int, bytes, Optional[str]]:
    headers = {"Accept": "application/json", "Content-Type": content_type, "User-Agent": "ciris-release"}
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=60) as r:  # noqa: S310 - the fixed nodes above
            return r.status, r.read(), None
    except urllib.error.HTTPError as e:
        return e.code, e.read(), e.headers.get("Retry-After")
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise RegisterError(f"{method} {url}: {e}") from None


class Node:
    """One registry node, asked no faster than it allows (60 requests a minute an address; this keeps to 45)."""

    PER_MINUTE = 45

    def __init__(self, base: str, http: Callable[..., Tuple[int, bytes, Optional[str]]] = _http,
                 clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep) -> None:  # fmt: skip
        self.base, self._http, self.clock, self.sleep = base.rstrip("/"), http, clock, sleep
        self._sent: Deque[float] = collections.deque()

    def room(self, requests: int) -> None:
        """Wait until `requests` more can go without a pause between them (a version's blobs go in one burst)."""
        while True:
            now = self.clock()
            while self._sent and now - self._sent[0] >= 60:
                self._sent.popleft()
            if len(self._sent) + min(requests, self.PER_MINUTE) <= self.PER_MINUTE:
                return
            self.sleep(60 - (now - self._sent[0]) + 0.5)

    def call(self, method: str, path: str, body: object = None) -> Tuple[int, object]:
        """One request. `body`: bytes go as they are, anything else as JSON. Returns the status and the JSON answer."""
        if isinstance(body, bytes):
            data, kind = body, "application/octet-stream"
        else:
            data, kind = (json.dumps(body).encode() if body is not None else None), "application/json"
        for _ in range(4):
            self.room(1)
            self._sent.append(self.clock())
            status, raw, retry_after = self._http(method, self.base + path, data, kind)
            if status != 429:
                try:
                    return status, json.loads(raw) if raw else None
                except ValueError:
                    return status, None
            wait = int(retry_after) if retry_after and retry_after.isdigit() else 60
            self.sleep(min(wait, 120) + 1)
        raise RegisterError(f"{self.base}: still answering 429 (its limit is 2,000 requests a day an address)")


class Row(NamedTuple):
    """One platform's signed row. `statement` is a bearer object (rule 4)."""

    row_id: str
    statement: bytes
    blob: Blob


def keys() -> List[str]:
    out = []
    for flag, name in (("--ed25519-seed", "CIRIS_PIPELINE_ED25519_SEED_FILE"), ("--mldsa-secret", "CIRIS_PIPELINE_MLDSA_SEED_FILE")):  # fmt: skip
        path = os.environ.get(name, "")
        if not path or not Path(path).is_file() or Path(path).stat().st_size != 32:
            raise RegisterError(f"{name} names no file of 32 bytes")
        out += [flag, path]
    return out


def check_signer(statement: bytes) -> None:
    found = {m.decode() for m in re.findall(re.escape(KEY_PREFIX.encode()) + rb"([\w-]{43})", statement)}
    if found != {PIPELINE_KEY}:
        raise RegisterError(f"signed by {sorted(found) or 'no key this can read'}, not by the pipeline key {PIPELINE_KEY} (rule 5)")  # fmt: skip


def sign(version: str, blobs: Dict[str, Blob], made_ms: int, private: Path, sign_tool: str = "ciris-build-sign") -> Dict[str, Row]:
    """Sign one row for each platform, into `private`, and check each. Sends nothing."""
    rows = {}
    for target, blob in sorted(blobs.items()):
        cited, statement = private / f"{target}.blob", private / f"{target}.cose"
        cited.write_bytes(blob.data)
        done = subprocess.run([sign_tool, "register-edition2", "--dry-run", "--project", PROJECT, "--version", version,
                               "--target", target, "--manifest", str(cited), *keys(), "--head", HEAD, "--stands-on", STANDS_ON,
                               "--asserted-at", str(made_ms), "--statement-output", str(statement)],
                              capture_output=True, text=True)  # fmt: skip
        said = done.stderr + done.stdout
        if done.returncode != 0:
            raise RegisterError(f"signing {version} {target}: {shown(said.strip()[-600:])}")
        row = re.search(r"\brow ([0-9a-f]{64})\b", said)
        if row is None:
            raise RegisterError(f"signing {version} {target}: the tool named no row")
        check_signer(statement.read_bytes())
        rows[target] = Row(row.group(1), statement.read_bytes(), blob)
    if len({r.row_id for r in rows.values()}) != len(rows):
        raise RegisterError(f"{version}: two platforms were signed as one row")
    return rows


def check_node(node: Node) -> None:
    status, body = node.call("GET", "/health")
    version = str(body.get("version", "")) if isinstance(body, dict) else ""
    found = re.match(r"(\d+)\.(\d+)\.(\d+)", version)
    if status != 200 or not found:
        raise RegisterError(f"{node.base}: /health answered {status} with version {shown(version)}")
    if tuple(int(n) for n in found.groups()) < MIN_SERVER:
        raise RegisterError(f"{node.base} runs {version}; builds are registered on {'.'.join(map(str, MIN_SERVER))} and later")


def _row_ref(value: object) -> str:
    """The row id of a row reference `[2, [-16, id]]`, in hex, or ''."""
    if isinstance(value, list) and len(value) == 2 and value[0] == 2:
        inner = value[1]
        if isinstance(inner, list) and len(inner) == 2 and inner[0] == -16 and isinstance(inner[1], bytes):
            return inner[1].hex()
    return ""


def check_draft(node: Node, version: str, blob: Blob) -> None:
    """Rule 5: the node's own draft of a row of this pipeline names the trust root and the acceptance signed over."""
    ask = {"kind": "build_manifest", "project": PROJECT, "version": version, "target": blob.target,
           "manifest_hash": blob.digest, "manifest_size": len(blob.data), "pipeline_key_id": KEY_PREFIX + PIPELINE_KEY,
           "cites": []}  # fmt: skip
    for _ in range(12):
        status, body = node.call("POST", "/v1/builds/draft", ask)
        if status != 202:  # 202: the node is fetching the rows about this pipeline
            break
        node.sleep(5)
    if status != 200 or not isinstance(body, dict):
        raise RegisterError(f"{node.base}: its draft answered {status}: {shown(body)}")
    try:
        payload = cde(bytes.fromhex(str(body.get("payload", ""))))
        refs = payload["refs"]  # type: ignore[index]
        head, stands_on = _row_ref(refs["head"]), [_row_ref(r) for r in refs["also"]["stands_on"]]
    except (RegisterError, ValueError, KeyError, TypeError):
        raise RegisterError(f"{node.base}: its draft is no row this can read") from None
    if head != HEAD or stands_on != [STANDS_ON]:
        raise RegisterError(f"{node.base}: its draft stands on trust root {head[:16]}… and acceptance {stands_on}; "
                            "HEAD or STANDS_ON in this script is out of date")  # fmt: skip


def _ours(row: Dict[str, object]) -> bool:
    """Whether a held row is this pipeline's. A row whose signer cannot be read counts as ours: stopping is safe."""
    said = str(row.get("pipeline") or "")
    other = re.fullmatch(r"(?:" + re.escape(KEY_PREFIX) + r")?([\w-]{43})|([0-9a-f]{64})", said)
    if other is None:
        return True
    return other.group(1) == PIPELINE_KEY or other.group(2) == base64.urlsafe_b64decode(PIPELINE_KEY + "=").hex()


def held_rows(node: Node, version: str) -> List[Dict[str, object]]:
    """Every build row `node` holds about this version."""
    status, body = node.call("GET", f"/v1/builds/{PROJECT}/{version}")
    rows = body.get("rows") if isinstance(body, dict) else None
    if status != 200 or not isinstance(rows, list):
        raise RegisterError(f"{node.base}: reading the rows of {version} answered {status}: {shown(body)}")
    return [r for r in rows if isinstance(r, dict) and r.get("kind") == "build_manifest"]


#: What a node says of a build row whose blob it does not hold yet: it judges the row's descriptor against bytes
#: that have not arrived. With the blob held it is a real refusal.
NO_BLOB_YET = "build_manifest_descriptor_mismatch"


def refusal(was: Dict[str, object]) -> Optional[str]:
    """Why a held row is refused, or None when it is not (a row only waiting for its blob is not)."""
    token = was.get("refusal")
    if not token or (token == NO_BLOB_YET and was.get("blob_held") is not True):
        return None
    return str(token)


class Plan(NamedTuple):
    """What one node still lacks: the platforms whose row, and whose blob, it does not hold."""

    rows: List[str]
    blobs: List[str]


def judge(node: Node, version: str, rows: Dict[str, Row]) -> Plan:
    """Rules 2 and 6 on one node, before anything is sent to any: what it holds, and what it would be sent."""
    check_node(node)
    check_draft(node, version, next(iter(rows.values())).blob)
    held: Dict[str, Dict[str, object]] = {}
    for was in held_rows(node, version):
        if not _ours(was):
            continue
        target, row_id = str(was.get("target")), str(was.get("row_id"))
        if target not in rows:
            raise RegisterError(f"{node.base} holds a row of this pipeline for {version} {target}, which this set does not have")
        if was.get("manifest_hash") != rows[target].blob.digest:
            raise RegisterError(f"{node.base} holds {version} {target} with another blob ({shown(str(was.get('manifest_hash')))}). "
                                "A second row would have both refused for good (rule 2); nothing was sent to any node")  # fmt: skip
        if refusal(was):
            raise RegisterError(f"{node.base}: row {row_id} of {version} {target} is refused there: {shown(refusal(was))}")
        if row_id != rows[target].row_id:
            raise RegisterError(f"{node.base} holds {version} {target} as row {row_id}, which this run's time does not make. "
                                "Give --asserted-at the value the run that made it printed (rule 6)")  # fmt: skip
        held[target] = was
    return Plan([t for t in rows if t not in held], [t for t in rows if not held.get(t, {}).get("blob_held")])


def _wait(node: Node, version: str, rows: Dict[str, Row], done: Callable[[Dict[str, object]], bool], what: str, seconds: int) -> None:
    """Ask `node` until every row of ours is listed and `done`; a refused row stops at once."""
    deadline = node.clock() + seconds
    while True:
        listed = {str(r.get("row_id")): r for r in held_rows(node, version)}
        pending = []
        for target, row in rows.items():
            was = listed.get(row.row_id)
            if was is not None and refusal(was):
                raise RegisterError(f"{node.base}: row {row.row_id} of {version} {target} is refused: {shown(refusal(was))}")
            if was is None or not done(was):
                pending.append(f"{target} ({'not listed' if was is None else shown(was.get('lacks') or 'not yet')})")
        if not pending:
            return
        if node.clock() >= deadline:
            raise RegisterError(f"{node.base}: after {seconds} s these rows of {version} are not {what}: {', '.join(pending)}")
        node.sleep(10)


def send(version: str, rows: Dict[str, Row], nodes: List[Node]) -> None:
    """Rule 1: every node judged, then every row on every node, then every blob."""
    plans = [judge(node, version, rows) for node in nodes]
    for node, plan in zip(nodes, plans, strict=True):
        for target in plan.rows:
            row = rows[target]
            status, body = node.call("POST", "/v1/builds", {"statement": row.statement.hex()})
            named = body.get("row_id") if isinstance(body, dict) else None
            if status not in (200, 201, 202) or (named is not None and named != row.row_id):
                raise RegisterError(f"{node.base}: the row of {version} {target} answered {status}: {shown(body)}")
        print(f"  {node.base}: {len(plan.rows)} rows sent, {len(rows) - len(plan.rows)} already held", flush=True)
    for node in nodes:
        _wait(node, version, rows, lambda was: True, "held", 180)
    for node, plan in zip(nodes, plans, strict=True):
        node.room(len(plan.blobs))
        for target in plan.blobs:
            row = rows[target]
            status, body = node.call("PUT", f"/v1/builds/{row.row_id}/manifest", row.blob.data)
            kept = body.get("manifest_hash") if isinstance(body, dict) else None
            if status != 200 or kept != row.blob.digest:
                raise RegisterError(f"{node.base}: the blob of {version} {target} answered {status}: {shown(body)}")
        print(f"  {node.base}: {len(plan.blobs)} blobs sent", flush=True)
    for node in nodes:
        _wait(node, version, rows, lambda was: was.get("stands") is True and was.get("blob_held") is True, "standing with their blobs", 300)
        print(f"  {node.base}: every row stands with its blob", flush=True)


def rehearse(version: str, rows: Dict[str, Row], nodes: List[Node]) -> None:
    """What a send would meet on every node, sending nothing. All of them are asked, and a dry run that a send could
    not follow fails: the owner approves the send on the word of the dry run before it."""
    stops: List[str] = []
    for node in nodes:
        try:
            plan = judge(node, version, rows)
            print(f"  {node.base}: a send would add {len(plan.rows)} rows and {len(plan.blobs)} blobs")
        except RegisterError as e:
            stops.append(one_line(str(e)))
    print("  dry run: nothing sent")
    if stops:
        raise RegisterError(f"{version}: a send would stop:\n  " + "\n  ".join(stops))


def register(version: str, blobs_dir: Path, nodes: List[Node], do_send: bool, made_ms: Optional[int], sign_tool: str = "ciris-build-sign") -> None:
    blobs = load_set(version, blobs_dir)
    now_ms = int(time.time()) * 1000
    made = now_ms if made_ms is None else made_ms
    if made % 1000 or not EARLIEST_MS <= made <= now_ms:
        raise RegisterError(f"--asserted-at {made} is not a time in whole seconds between this script's first day and now (rule 6)")
    print(f"{version}: {len(blobs)} platforms; asserted_at {made}, head {HEAD}, stands_on {STANDS_ON}", flush=True)
    with tempfile.TemporaryDirectory() as private:  # mode 0700, and gone when this returns (rule 4)
        rows = sign(version, blobs, made, Path(private), sign_tool)
        print(f"  {len(rows)} rows signed by the pipeline key, and checked", flush=True)
        if do_send:
            send(version, rows, nodes)
            print(f"  {version} is registered. The old read routes show it an hour after its last blob arrived")
            return
        rehearse(version, rows, nodes)


# ─── check: what the nodes answer now ───────────────────────────────────────


def check(version: str, blobs_dir: Path, nodes: List[Node]) -> None:
    """Every node holds the same standing row for every platform, and serves old clients what the blobs say."""
    blobs = load_set(version, blobs_dir)
    wrong: List[str] = []
    standing: Dict[str, set] = {t: set() for t in blobs}
    for node in nodes:
        held = [r for r in held_rows(node, version) if _ours(r)]
        without = []
        for target, blob in sorted(blobs.items()):
            good = [r for r in held if r.get("target") == target and r.get("manifest_hash") == blob.digest
                    and r.get("stands") is True and r.get("blob_held") is True]  # fmt: skip
            if not good:
                without.append(target)
            standing[target].update(str(r.get("row_id")) for r in good)
        if without:
            wrong.append(f"{node.base}: no standing row with its blob for {len(without)} of {len(blobs)} platforms: {', '.join(without)}")
        status, body = node.call("GET", f"/v1/verify/binary-manifest/{version}?project={PROJECT}")
        if status == 404:
            wrong.append(f"{node.base}: old clients get 404 for {version} (not complete there, or inside the hour after its last arrival)")
            continue
        served = body.get("binaries") if isinstance(body, dict) else None
        if status != 200 or served != {t: "sha256:" + b.binary_hash for t, b in blobs.items()}:
            wrong.append(f"{node.base}: the binary manifest answered {status} and is not this set: {shown(body)}")
        for target, blob in sorted(blobs.items()):
            status, body = node.call("GET", f"/v1/verify/function-manifest/{version}/{target}?project={PROJECT}")
            if blob.functions is None:
                if status != 404:
                    wrong.append(f"{node.base}: {target} has a function manifest ({status}); Android has none (rule 3)")
                continue
            functions = body.get("functions") if isinstance(body, dict) else None
            got = {k: (f.get("offset"), f.get("size"), f.get("hash")) for k, f in functions.items() if isinstance(f, dict)} if isinstance(functions, dict) else {}  # fmt: skip
            if status != 200 or got != {k: (o, s, "sha256:" + h) for k, (o, s, h) in blob.functions.items()}:
                wrong.append(f"{node.base}: the function manifest of {target} answered {status} and is not the blob's table")
    wrong += [f"{target}: the nodes hold different rows {sorted(ids)}" for target, ids in sorted(standing.items()) if len(ids) > 1]
    if wrong:
        raise RegisterError(f"{version}:\n  " + "\n  ".join(wrong))
    print(f"{version}: all {len(nodes)} nodes hold the same {len(blobs)} standing rows and serve them to old clients")


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)
    for name in ("stage", "register", "check"):
        p = sub.add_parser(name)
        p.add_argument("--version", required=True, action="append", help="a released X.Y.Z; may be given more than once")
        if name == "stage":
            p.add_argument("--out", required=True, type=Path)
            p.add_argument("--manifest-tool", required=True, help=f"the pinned {BLOB_TOOL}")
            p.add_argument("--assets", type=Path, help="read the release assets from this folder and not from GitHub")
        else:
            p.add_argument("--blobs", required=True, type=Path, help="what `stage` wrote")
            p.add_argument("--node", action="append", help="default: every registry node")
        if name == "register":
            p.add_argument("--send", action="store_true", help="register; without it, sign and check only")
            p.add_argument("--asserted-at", type=int, help="ms; only to finish an earlier run, which printed it")
    args = ap.parse_args(argv)
    for version in args.version:
        if not re.fullmatch(r"\d+\.\d+\.\d+", version):
            ap.error(f"'{version}' is not X.Y.Z")
    try:
        for version in args.version:
            if args.command == "stage":
                said = table(version, stage(version, args.out, args.manifest_tool, args.assets))
                print(said, flush=True)
                if os.environ.get("GITHUB_STEP_SUMMARY"):
                    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
                        f.write(said + "\n")
                continue
            nodes = [Node(n) for n in (args.node or NODES)]
            if args.command == "register":
                register(version, args.blobs, nodes, args.send, args.asserted_at)
            else:
                check(version, args.blobs, nodes)
    except RegisterError as e:
        print(f"::error::{one_line(str(e))}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
