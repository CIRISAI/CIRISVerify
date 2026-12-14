#!/usr/bin/env python3
"""Replay link_session_v1.json against the reference, cirislink.rs.

    python3 -I src/ciris-crypto/tests/vectors/link/check_reference.py /path/to/CIRISLock

The argument is a directory that holds `cirislink.rs` and `cirislock.rs` (a
checkout of CIRISAI/CIRISLock, or the two files taken from one with
`git show <commit>:<file>`). The script:

1. refuses a `cirislink.rs` whose SHA-256 is not the one the vector file
   records (pass --any-digest to replay against another version, and read the
   result as a comparison, not as a check);
2. copies the two files and reference_driver.rs into a temporary directory
   and compiles the driver with `rustc` (set LINK_RUSTC to run it through a
   wrapper, for example a build scheduler);
3. turns every case of the vector file into the driver's line script, runs it,
   and compares each answer.

The reference has no `Unsupported`: it loads those states. For them the vector
file records the reference's answer beside the port's, and that is what is
compared here.

Standard library only. Exit status 0 when every answer agrees.
"""

import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, "link_session_v1.json")
DRIVER = os.path.join(HERE, "reference_driver.rs")

# The port's refusal codes, as the reference's `Refusal` prints them.
REFUSAL = {
    "unconfirmed": "Unconfirmed",
    "closed": "Closed",
    "malformed": "Malformed",
    "damaged": "Damaged",
    "unsaved": "Unsaved",
}


def hx(s: str) -> str:
    return s if s else "-"


def err(code: str) -> str:
    return "err " + REFUSAL[code]


class Script:
    def __init__(self):
        self.lines = []
        self.want = []
        self.where = []

    def add(self, where: str, line: str, want: str):
        self.lines.append(line)
        self.want.append(want)
        self.where.append(where)


def build(doc) -> Script:
    s = Script()

    for c in doc["derivations"]:
        w = "derivations/" + c["name"]
        v, t = c["v"], c["transcript"]
        s.add(w + "/step", f"hmac {v} 01", "out " + c["step"])
        s.add(w + "/kx", f"hmac {v} 0300", "out " + c["kx"])
        s.add(w + "/mid", f"hmac {c['kx']} {c['x']}", "out " + c["mid"])
        s.add(w + "/prk", f"hmac {c['mid']} 04{t}", "out " + c["prk"])
        s.add(w + "/proof_i", f"hmac {c['prk']} 1101", "out " + c["proof_initiator"])
        s.add(w + "/proof_r", f"hmac {c['prk']} 1102", "out " + c["proof_responder"])
        s.add(w + "/key", f"hmac {c['prk']} 10", "out " + c["session_key"])
        # The check is the first 8 bytes; the driver prints all 32, so the
        # stored state is loaded instead, which verifies the check.
        proven = int(c["state_body"][2:4], 16)
        s.add(w + "/check", f"load k {c['state_body']}{c['state_check']}", f"ok {proven}")
        # The transcript's layout, through a session: the proofs above are over it.
        s.add(w + "/state", "save k", "state " + c["state_body"] + c["state_check"])
        s.add(w + "/load2", f"load m {c['state_body']}{c['state_check']}", f"ok {proven}")
        s.add(w + "/offer", f"offer k {c['f_i']}", "ok")
        s.add(w + "/answer", f"answer m {c['f_i']} {c['f_r']} {c['x']} {hx(c['rest'])}", "ok " + c["proof_responder"])
        s.add(w + "/open", f"open k {c['f_r']} {c['x']} {hx(c['rest'])}", "ok " + c["proof_initiator"])
        s.add(w + "/accept", f"accept k {c['proof_responder']}", "confirmed")
        s.add(w + "/finish", "finish k", "ok " + c["session_key"])
        s.add(w + "/end", "end", "ok")

    for c in doc["trade"]:
        w = "trade/" + c["name"]
        if c["expect"] == "ok":
            s.add(w, f"trade t {c['mine']} {c['theirs']}", "ok")
            s.add(w + "/state", "save t", "state " + c["state"])
        else:
            s.add(w, f"trade t {c['mine']} {c['theirs']}", err(c["expect"]))

    for c in doc["stored_states"]:
        w = "stored_states/" + c["name"]
        s.add(w, f"load s {c['state']}", f"ok {int(c['proven'])}")
        s.add(w + "/save", "save s", "state " + c["state"])

    for c in doc["load_refusals"]:
        w = "load_refusals/" + c["name"]
        if c["reference"] == "ok":
            # The reference runs these; this cut refuses them `unsupported`.
            s.add(w, f"load u {hx(c['state'])}", f"ok {int(c['state'][2:4], 16)}")
        else:
            s.add(w, f"load u {hx(c['state'])}", err(c["reference"]))

    for q in doc["sequences"]:
        base = "sequences/" + q["name"]
        for n, op in enumerate(q["ops"]):
            w = f"{base}/{n}"
            kind = op["op"]
            if kind == "trade":
                s.add(w, f"trade {op['end']} {op['mine']} {op['theirs']}", "ok" if op["expect"] == "ok" else err(op["expect"]))
            elif kind == "save":
                s.add(w, f"save {op['end']}", "state " + op["state"])
            elif kind == "load":
                s.add(w, f"load {op['end']} {op['state']}", f"ok {int(op['proven'])}" if op["expect"] == "ok" else err(op["expect"]))
            elif kind == "session":
                i, r = op["initiator"], op["responder"]
                who = {"initiator": i, "responder": r}
                if "offer" in op:
                    o = op["offer"]
                    s.add(w + "/offer", f"offer {i} {hx(o['fresh'])}", "ok" if o["expect"] == "ok" else err(o["expect"]))
                if "answer" in op:
                    a = op["answer"]
                    s.add(
                        w + "/answer",
                        f"answer {r} {hx(a['theirs'])} {hx(a['mine'])} {hx(a['x'])} {hx(a['rest'])}",
                        "ok " + a["proof"] if a["expect"] == "ok" else err(a["expect"]),
                    )
                if "open" in op:
                    a = op["open"]
                    s.add(
                        w + "/open",
                        f"open {i} {hx(a['theirs'])} {hx(a['x'])} {hx(a['rest'])}",
                        "ok " + a["proof"] if a["expect"] == "ok" else err(a["expect"]),
                    )
                for m, st in enumerate(op["steps"]):
                    ws = f"{w}/steps/{m}"
                    e = who[st["end"]]
                    if st["op"] == "accept":
                        if st["expect"] == "confirmed":
                            want = "confirmed"
                        elif st["expect"] == "moved":
                            want = "moved " + st["reply"]
                        else:
                            want = err(st["expect"])
                        s.add(ws, f"accept {e} {st['proof']}", want)
                    elif st["op"] == "finish":
                        s.add(ws, f"finish {e}", "ok " + st["key"] if st["expect"] == "ok" else err(st["expect"]))
                    elif st["op"] == "save":
                        s.add(ws, f"asave {e}", "state " + st["state"])
                    elif st["op"] == "drop":
                        s.add(ws, f"drop {e}", "ok")
                    else:
                        raise SystemExit(f"unknown step {st['op']}")
                s.add(w + "/end", "end", "ok")
            else:
                raise SystemExit(f"unknown op {kind}")
    return s


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    any_digest = "--any-digest" in sys.argv[1:]
    if len(args) != 1:
        raise SystemExit(__doc__)
    checkout = args[0]
    with open(VECTORS, encoding="utf-8") as f:
        doc = json.load(f)

    ref = os.path.join(checkout, "cirislink.rs")
    lock = os.path.join(checkout, "cirislock.rs")
    with open(ref, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    want = doc["reference"]["sha256"]
    if digest != want:
        msg = f"cirislink.rs is {digest}; the vector file records {want}"
        if not any_digest:
            raise SystemExit(msg)
        print("NOTE: " + msg)

    script = build(doc)
    with tempfile.TemporaryDirectory(prefix="link-reference-") as tmp:
        for src in (ref, lock, DRIVER):
            shutil.copy(src, tmp)
        rustc = shlex.split(os.environ.get("LINK_RUSTC", "rustc"))
        exe = os.path.join(tmp, "reference_driver")
        subprocess.run(
            rustc + ["--edition", "2021", "-O", "-A", "warnings", os.path.join(tmp, "reference_driver.rs"), "-o", exe],
            check=True,
            cwd=tmp,
        )
        run = subprocess.run([exe], input="\n".join(script.lines) + "\n", capture_output=True, text=True, check=True)
    got = run.stdout.splitlines()
    if len(got) != len(script.want):
        raise SystemExit(f"the driver answered {len(got)} lines for {len(script.want)}")
    bad = 0
    for where, line, want_line, got_line in zip(script.where, script.lines, script.want, got):
        if want_line != got_line:
            bad += 1
            print(f"DIFFERS {where}\n  line {line[:120]}\n  file {want_line}\n  ref  {got_line}")
    print(f"reference {doc['reference']['commit']} ({digest[:16]}…): {len(got) - bad} of {len(got)} answers agree")
    if bad:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
