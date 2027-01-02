"""python3 -m unittest discover -s tools/release -p 'test_*.py'"""

import hashlib
import json
import struct
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pack_release as pr  # noqa: E402
import register_builds as rb  # noqa: E402

V = "99.0.0"
BUILT = {
    "x86_64-unknown-linux-gnu": ("libciris_verify_ffi.so", "libciris_tpm_plugin.so"),
    "aarch64-unknown-linux-gnu": ("libciris_verify_ffi.so",),
    "aarch64-unknown-linux-musl": ("libciris_verify_ffi.a",),
    "x86_64-pc-windows-msvc": ("ciris_verify_ffi.dll", "ciris_tpm_plugin.dll", "tss2-sys.dll", "dependents.txt"),
    "android/arm64-v8a": ("libciris_verify_ffi.so",),
    "android/armeabi-v7a": ("libciris_verify_ffi.so",),
    "android/x86_64": ("libciris_verify_ffi.so",),
    "build-tool": ("ciris-build-sign", "ciris-build-verify"),
}


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


class Packing(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name)
        self.release = self.out / "release"
        for folder, names in BUILT.items():
            (self.release / folder).mkdir(parents=True)
            for name in names:
                (self.release / folder / name).write_text(f"{folder}/{name}")

    def run_it(self) -> int:
        return pr.main(["--version", V, "--built-at", "now", "--release", str(self.release), "--out", str(self.out)])

    def test_a_release_without_apple_has_no_apple_archive(self) -> None:
        self.assertEqual(self.run_it(), 0)
        names = {p.name for p in self.out.iterdir() if p.is_file()}
        self.assertEqual(names, {f"ciris-verify-v{V}-{a.suffix}" for a in pr.ARCHIVES if a.always})

    def test_an_empty_apple_folder_is_no_archive_either(self) -> None:
        (self.release / "ios").mkdir()
        self.assertEqual(self.run_it(), 0)
        self.assertFalse((self.out / f"ciris-verify-v{V}-ios.tar.gz").exists())

    def test_ios_is_packed_when_built(self) -> None:
        folder = self.release / "ios/aarch64-apple-ios"
        folder.mkdir(parents=True)
        (folder / "libciris_verify_ffi.dylib").write_text("x")
        self.assertEqual(self.run_it(), 0)
        with tarfile.open(self.out / f"ciris-verify-v{V}-ios.tar.gz") as t:
            self.assertIn("ios/aarch64-apple-ios/libciris_verify_ffi.dylib", t.getnames())

    def test_a_missing_or_empty_platform_stops_the_release(self) -> None:
        for name in BUILT["aarch64-unknown-linux-gnu"]:
            (self.release / "aarch64-unknown-linux-gnu" / name).unlink()
        self.assertEqual(self.run_it(), 1)
        self.assertFalse((self.release / "manifest.json").exists())

    def test_what_is_packed_is_where_registration_looks(self) -> None:
        self.assertEqual(self.run_it(), 0)
        for target in rb.ALWAYS_BUILT:
            asset, member = rb.LIBS[target]
            data = (self.out / f"ciris-verify-v{V}-{asset}").read_bytes()
            self.assertIsNotNone(rb.library(data, asset, member), target)
        self.assertEqual({a for a, _ in rb.LIBS.values()} - {a.suffix for a in pr.ARCHIVES}, set())

    def test_the_manifest_names_verifys_own_library(self) -> None:
        self.assertEqual(self.run_it(), 0)
        said = json.loads((self.release / "manifest.json").read_text())
        self.assertEqual((said["version"], said["release_url"]), (V, f"{pr.RELEASES}/v{V}"))
        p = said["platforms"]
        self.assertEqual(set(p), {"linux-x86_64", "linux-arm64", "windows-x86_64", "android-arm64-v8a", "android-armeabi-v7a", "android-x86_64"})
        linux, windows = p["linux-x86_64"], p["windows-x86_64"]
        self.assertEqual(linux["shared"]["file"], "libciris_verify_ffi.so")
        self.assertEqual(linux["shared"]["sha256"], sha("x86_64-unknown-linux-gnu/libciris_verify_ffi.so"))
        self.assertEqual(windows["dll"]["file"], "ciris_verify_ffi.dll")
        self.assertNotIn("static", windows)
        self.assertEqual(set(windows["files"]), set(BUILT["x86_64-pc-windows-msvc"]))
        self.assertEqual(linux["files"]["libciris_tpm_plugin.so"], sha("x86_64-unknown-linux-gnu/libciris_tpm_plugin.so"))

    def test_a_folder_without_the_library_is_refused(self) -> None:
        (self.release / "x86_64-unknown-linux-gnu/libciris_verify_ffi.so").unlink()
        self.assertEqual(self.run_it(), 1)

    def test_a_dylib_hashes_the_same_before_and_after_signing(self) -> None:
        def dylib(commands: int, tail: bytes) -> bytes:
            body = b"\x07" * 0x3000
            segment = struct.pack("<II16sQQQQIIII", 0x19, 72, b"__TEXT", 0, 0x4000, 0, 0x4000, 5, 5, 0, 0)
            extra = struct.pack("<IIII", 0x1D, 16, 0x4000, 16) * (commands - 1)
            head = struct.pack("<IIIIIIII", 0xFEEDFACF, 0, 0, 6, commands, len(segment + extra), 0, 0) + segment + extra
            return head.ljust(0x1000, b"\0") + body + tail

        plain, signed = pr.macho_text(dylib(1, b"")), pr.macho_text(dylib(2, b"signature"))
        self.assertIsNotNone(plain)
        self.assertEqual(plain, signed)
        self.assertEqual(plain, (hashlib.sha256(b"\x07" * 0x3000).hexdigest(), 0x1000, 0x3000))
        self.assertIsNone(pr.macho_text(b"not a Mach-O file, and longer than its head"))


if __name__ == "__main__":
    unittest.main()
