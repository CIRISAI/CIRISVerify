#!/usr/bin/env bash
# Every C function the Python package calls has its argument types declared.
#
# ctypes passes a Python int as a C `int` unless `argtypes` says otherwise, so a
# call that hands the library its handle (a pointer, held as a Python int)
# without a declaration drops the upper half of the address, and the library
# then reads memory that is not the handle. `await_key_registration` did that.
#
# Source-level, so it runs in every configuration and needs no built library:
# for each `<lib>.ciris_verify_NAME(` call in a file of the package, the same
# file must assign `ciris_verify_NAME.argtypes` (the client class and its mixins
# share one library object, so for `self._lib` any file of the package counts).
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

python3 - <<'PY'
import pathlib
import re
import sys

package = pathlib.Path("bindings/python/ciris_verify")
call = re.compile(r"(self\._lib|\b\w+)\s*\.\s*(ciris_verify_[a-z0-9_]+)\s*\(")
texts = {p: p.read_text(encoding="utf-8") for p in sorted(package.glob("*.py"))}


def declared(name, text):
    """`NAME.argtypes = ...`, or `fn = lib.NAME` followed by `fn.argtypes = ...`."""
    if re.search(re.escape(name) + r"\.argtypes\s*=", text):
        return True
    for alias in re.findall(r"(\w+)\s*=\s*[\w.]+\." + re.escape(name) + r"\b(?!\s*\()", text):
        if re.search(r"\b" + re.escape(alias) + r"\.argtypes\s*=", text):
            return True
    return False


missing = []
checked = 0
for path, text in texts.items():
    for number, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        for holder, name in call.findall(line):
            checked += 1
            # `self._lib` is the one library object of the client class, which
            # its mixins share; any other holder is that module's own object.
            scope = texts.values() if holder == "self._lib" else [text]
            if not any(declared(name, t) for t in scope):
                missing.append(f"{path}:{number}: {name} is called with no argtypes")
if missing:
    print("\n".join(missing), file=sys.stderr)
    print(
        "Declare argtypes and restype beside the other declarations of the file.",
        file=sys.stderr,
    )
    sys.exit(1)
print(f"python binding declares argtypes for all {checked} library calls ✓")
PY
