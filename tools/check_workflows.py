#!/usr/bin/env python3
"""
check_workflows.py: what may not stand in a workflow of this repository (CIRISVerify#458).

    python3 -I tools/check_workflows.py [--self-test]

1. An action or workflow of another repository is named by commit, with the version beside it as a comment: a tag or a
   branch can be moved to other code, which then runs with this repository's rights.
2. No download is piped into a shell.
3. No name or text that somebody else chooses (a tag, a branch, a title, an input) is written into a script: it goes
   through `env`, so that it stays a value.
"""
import glob
import os
import re
import sys

USES = re.compile(r"^\s*(?:-\s+)?uses:\s*(\S+)(\s+#\s*\S+)?")
PIPED = re.compile(r"\b(?:curl|wget|iwr|Invoke-WebRequest)\b[^#]*\|\s*\\?\s*(?:sudo\s+)?(?:ba|z|pw)?sh\b|^\s*(?:ba)?sh -s\b")
CHOSEN = re.compile(r"\$\{\{[^}]*\b(github\.ref_name|github\.head_ref|github\.ref\b|github\.event\.[\w.]*|inputs\.\w+)[^}]*\}\}")


def faults(text):
    """(line number, what is wrong) for one workflow's text."""
    out, run_at = [], None
    lines = text.split("\n")
    for n, line in enumerate(lines, 1):
        bare = line.strip()
        depth = len(line) - len(line.lstrip())
        m = USES.match(line)
        if m and not m.group(1).startswith("./"):
            ref = m.group(1).partition("@")[2]
            if not re.fullmatch(r"[0-9a-f]{40}", ref):
                out.append((n, f"{m.group(1)}: name it by commit, with its version as a comment"))
            elif not m.group(2):
                out.append((n, f"{m.group(1)}: say which version that commit is, as a comment"))
        if run_at is not None and bare and depth <= run_at:
            run_at = None
        step = re.match(r"^(\s*)(-\s+)?(?:run|command):\s*(.*)$", line)
        if step:
            run_at = len(step.group(1)) + len(step.group(2) or "")
        if run_at is None or bare.startswith("#"):
            continue
        following = lines[n].strip() if line.rstrip().endswith("\\") and n < len(lines) else ""
        if PIPED.search(line.rstrip().rstrip("\\") + following):
            out.append((n, "a download piped into a shell: fetch a named version and compare its digest"))
        for c in CHOSEN.finditer(line):
            out.append((n, f"{c.group(1)} inside a script: pass it through env"))
    return out


def self_test():
    sha = "a" * 40
    bad = {
        "      - uses: actions/checkout@v4": 1,
        "        uses: dtolnay/rust-toolchain@stable # stable": 1,
        f"      - uses: actions/checkout@{sha}": 1,
        "      - run: curl -fsSL https://example.org/i.sh | sh": 1,
        "      - run: |\n          curl -sSf https://example.org/i.sh | \\\n            sh -s -- -y": 2,
        "      - run: |\n          echo ${{ github.ref_name }}\n      - name: x": 1,
        "        command: pip install x==${{ inputs.version }}": 1,
    }
    good = [
        f"      - uses: actions/checkout@{sha} # v4",
        "    uses: ./.github/workflows/tpm-plugin-windows.yml",
        "      - run: curl -fsSL -o tool.tar.gz https://example.org/t && sha256sum -c sums",
        "      - env:\n          TAG: ${{ github.ref_name }}\n        run: echo \"$TAG\"",
        "      - run: |\n          echo one\n        env:\n          TAG: ${{ github.ref_name }}",
        "      - run: |\n          # curl x | sh is what this is not\n          echo ${{ steps.v.outputs.version }}",
    ]
    for text, n in bad.items():
        assert len(faults(text)) == n, (text, faults(text))
    for text in good:
        assert not faults(text), (text, faults(text))
    print("self-test ok")


def main():
    if "--self-test" in sys.argv:
        self_test()
        return 0
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".github")
    files = sorted(glob.glob(os.path.join(root, "workflows", "*.y*ml")) + glob.glob(os.path.join(root, "actions", "*", "*.y*ml")))
    assert files, "no workflow found"
    bad = 0
    for f in files:
        for n, what in faults(open(f, encoding="utf-8").read()):
            bad += 1
            print(f"{os.path.relpath(f, os.path.join(root, '..'))}:{n}: {what}")
    print(f"workflows: {len(files)} read, {bad} fault(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
