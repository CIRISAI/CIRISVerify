"""Pack a release's files and list them, for release.yml's `create-release` job.

    pack_release.py --version 1.2.3 --built-at 2027-01-01T00:00:00Z --release release --out .

Reads `release/` as that job lays it out (one folder per target) and writes, into `--out`, the archives and
`release/manifest.json`.

- What every release builds must be there, and an archive that cannot be made stops the release. The Apple targets are
  built only when asked for: without their folder there is no archive, rather than a signed empty one.
- `manifest.json` names Verify's own library under its kind (`shared`, `dll`, `dylib`, `static`), and every file of the
  platform, the TPM plugin and its libraries among them, under `files`.
"""

import argparse
import hashlib
import json
import struct
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import Dict, List, NamedTuple, Optional, Tuple

RELEASES = "https://github.com/CIRISAI/CIRISVerify/releases/tag"


class PackError(RuntimeError):
    """The release is not whole; the message says what is missing."""


class Archive(NamedTuple):
    suffix: str
    members: Tuple[str, ...]  # folders of `release/`
    always: bool  # every release builds it


ARCHIVES = (
    Archive("linux-x86_64.tar.gz", ("x86_64-unknown-linux-gnu",), True),
    Archive("linux-arm64.tar.gz", ("aarch64-unknown-linux-gnu",), True),
    Archive("linux-arm64-musl.tar.gz", ("aarch64-unknown-linux-musl",), True),
    Archive("windows-x86_64.zip", ("x86_64-pc-windows-msvc",), True),
    Archive("android.tar.gz", ("android",), True),
    Archive("build-tool-linux-x86_64.tar.gz", ("build-tool",), True),
    Archive("macos-x86_64.tar.gz", ("x86_64-apple-darwin",), False),
    Archive("macos-arm64.tar.gz", ("aarch64-apple-darwin",), False),
    Archive("ios.tar.gz", ("ios", "CirisVerify.xcframework"), False),
)

#: platform name in manifest.json -> its folder of `release/`
PLATFORMS = {
    "linux-x86_64": "x86_64-unknown-linux-gnu",
    "linux-arm64": "aarch64-unknown-linux-gnu",
    "darwin-x86_64": "x86_64-apple-darwin",
    "darwin-arm64": "aarch64-apple-darwin",
    "windows-x86_64": "x86_64-pc-windows-msvc",
    "android-arm64-v8a": "android/arm64-v8a",
    "android-armeabi-v7a": "android/armeabi-v7a",
    "android-x86_64": "android/x86_64",
    "ios-arm64": "ios/aarch64-apple-ios",
    "ios-sim-arm64": "ios/aarch64-apple-ios-sim",
}

#: Verify's own library, by file name -> its kind in manifest.json
OWN = {
    "libciris_verify_ffi.so": "shared",
    "ciris_verify_ffi.dll": "dll",
    "libciris_verify_ffi.dylib": "dylib",
    "libciris_verify_ffi.a": "static",
    "ciris_verify_ffi.lib": "static",
}


def files_of(folder: Path) -> List[Path]:
    return sorted(p for p in folder.rglob("*") if p.is_file())


def pack(release: Path, out: Path, version: str) -> List[Path]:
    """Every archive of the release. One whose folders hold no file is left out, or refused if each release has it."""
    made = []
    for archive in ARCHIVES:
        held = [m for m in archive.members if files_of(release / m)]
        if not held:
            if archive.always:
                raise PackError(f"release/{archive.members[0]} holds no file: {archive.suffix} would be empty")
            print(f"not built, so not packed: {archive.suffix}")
            continue
        path = out / f"ciris-verify-v{version}-{archive.suffix}"
        if archive.suffix.endswith(".zip"):
            with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
                for member in held:
                    for f in files_of(release / member):
                        z.write(f, f"release/{f.relative_to(release).as_posix()}")
        else:
            with tarfile.open(path, "w:gz") as t:
                for member in held:
                    t.add(release / member, arcname=member)
        made.append(path)
        print(f"{path.name}: {path.stat().st_size} bytes")
    return made


def macho_text(data: bytes) -> Optional[Tuple[str, int, int]]:
    """SHA-256, offset and size of a 64-bit Mach-O's `__TEXT` from the first page after its load commands.

    Signing the file adds a load command, so the start is rounded up to a page: the hash is the same before and after.
    """
    if len(data) < 32 or struct.unpack_from("<I", data, 0)[0] != 0xFEEDFACF:
        return None
    count, size = struct.unpack_from("<II", data, 16)
    at = 32
    for _ in range(count):
        command, length = struct.unpack_from("<II", data, at)
        if command == 0x19 and data[at + 8 : at + 24].rstrip(b"\0") == b"__TEXT":  # LC_SEGMENT_64
            offset, held = struct.unpack_from("<QQ", data, at + 40)
            start, end = max((32 + size + 0xFFF) & ~0xFFF, offset), offset + held
            return hashlib.sha256(data[start:end]).hexdigest(), start, end - start
        at += length
    return None


def listed(path: Path) -> Dict[str, object]:
    data = path.read_bytes()
    whole = hashlib.sha256(data).hexdigest()
    text = macho_text(data) if path.suffix == ".dylib" else None
    if text is None:
        return {"file": path.name, "sha256": whole, "size": len(data)}
    return {"file": path.name, "sha256": text[0], "sha256_full": whole, "size": len(data), "text_offset": text[1], "text_size": text[2]}


def manifest(release: Path, version: str, built_at: str) -> Dict[str, object]:
    platforms: Dict[str, Dict[str, object]] = {}
    for name, folder in PLATFORMS.items():
        files = files_of(release / folder)
        if not files:
            continue
        entry: Dict[str, object] = {OWN[f.name]: listed(f) for f in files if f.name in OWN}
        if not entry:
            raise PackError(f"release/{folder} does not hold Verify's own library")
        entry["files"] = {f.relative_to(release / folder).as_posix(): hashlib.sha256(f.read_bytes()).hexdigest() for f in files}
        platforms[name] = entry
    return {"name": "ciris-verify", "version": version, "built_at": built_at, "release_url": f"{RELEASES}/v{version}", "platforms": platforms}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", required=True)
    ap.add_argument("--built-at", required=True)
    ap.add_argument("--release", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args(argv)
    try:
        pack(args.release, args.out, args.version)
        said = json.dumps(manifest(args.release, args.version, args.built_at), indent=2)
    except (PackError, OSError) as e:
        print(f"::error::{e}")
        return 1
    print(said)
    (args.release / "manifest.json").write_text(said, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
