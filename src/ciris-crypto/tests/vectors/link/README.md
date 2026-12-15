# Hardened link, session part: known answers

`link_session_v1.json` is the known-answer set for `ciris_crypto::link`, the
session part of the hardened link (`FSD/FSD-009_HARDENED_LINK.md` §3):
the trade, an attempt under the secret, the step, and the stored state.
`tests/link_vectors.rs` replays every case through the module, and the module's
own unit tests replay the derivations, which are private.

The construction is a port of the session part of `cirislink.rs` in
`CIRISAI/CIRISLock` at commit `f3b78bf` (link version 10). It has not survived outside attack.

## How the file was made

`gen.py` writes it. The script was written from §3 of the FSD, not from the
Rust, and uses only Python's `hashlib` and `hmac`:

- **§3.1, the derivations.** `H(k, m)` is `hmac.new(k, m, sha256)`. The step,
  `kx`, `mid`, `prk`, the proof, the session key, the transcript and the
  check of a stored state are each one line over it.
- **§3.3 and §3.4, the operations.** A small model of a secret, an offer and
  an attempt: `trade`, `offer`, `answer`, `open`, `accept`, `finish`, `save`
  and `load`. Every call in the file was made on this model and written down
  with its answer.

**Self-check.** The five values of FSD-009 §10.1 are constants in the script.
It asserts that its own answers equal them and that each appears in the file,
and stops otherwise. Every case's expected answer is also asserted by the
script as it is recorded.

Run it from the repository root:

```
python3 -I src/ciris-crypto/tests/vectors/link/gen.py
```

## The reference check

Every answer in the file is also reproduced by the reference itself.
`check_reference.py` takes a directory that holds `cirislink.rs` and
`cirislock.rs` from a checkout of `CIRISAI/CIRISLock`:

```
python3 -I src/ciris-crypto/tests/vectors/link/check_reference.py /path/to/CIRISLock
```

It refuses a `cirislink.rs` whose SHA-256 is not the one the file records
(`reference.sha256`, for commit `f3b78bf`), compiles `reference_driver.rs`
against it with `rustc` (`LINK_RUSTC` names a wrapper, if one is wanted), turns
every case into the driver's line script, and compares each answer. The driver
is a tool: it is part of no crate and no test run, and nothing of the reference
is vendored here.

The reference runs rounds, which this cut does not. It has no `unsupported`
refusal: it loads those states. For each such case the file records the
reference's answer (`reference: "ok"`) beside the port's (`expect:
"unsupported"`), and the check compares the reference with the former.

## Inputs

Every input is fixed and recorded. The first answer uses the inputs of FSD-009
§10.1. Every other value is `SHA-256("link-kat/" ‖ label ‖ "/" ‖ i)` for
`i = 0, 1, …`, joined and cut to the length wanted. Two ends that start some
steps apart are loaded from stored states the script computes along one chain
of steps.

## Cases

- **`derivations`** (4): for a value, an `x`, both ends' fresh bytes and a
  caller's part, the step, `kx`, `mid`, the transcript, `prk`, both proofs, the
  session key, and a stored state's first 70 bytes with their check. The
  inputs of §10.1; the shortest inputs (16 fresh bytes, an `x` of 32, an empty
  caller's part); uneven lengths (17 and 40 fresh bytes, an `x` of 64, a
  caller's part of 97); a caller's part of 300.
- **`trade`** (8): five trades with the state each gives, among them the
  far end's view of §10.1 and two strings that differ in one bit; three pairs
  of equal strings, refused `malformed`.
- **`stored_states`** (6): every stored state of this cut has one shape (no
  round, settled, strong, not frozen), proven or not. Each loads and saves
  back to itself.
- **`load_refusals`** (43), in the order §3.4 gives:
  `damaged` (13): other lengths, a changed bit in the value, the round and the
  check, and states that would be malformed or unsupported had their check
  held. `malformed` (20), under a good check: another layout byte, each flag
  above 1, a round held by a state that is not settled, frozen with proven or
  strong, a value of all zeros, a round flag that disagrees with the round's
  bytes, and two states that are also of an unsupported kind. `unsupported`
  (10): a round held, frozen, not strong, not settled.
- **`sequences`** (27), each a list of `trade`, `save`, `load` and `session`
  operations between two ends. A `session` has at most one `offer`, one
  `answer` and one `open`, then `steps` (`accept`, `finish`, a `save` through
  the attempt, `drop`); every half is given up when the session ends. 70
  sessions in all:
  - the first answer of §10.1;
  - in step: three sessions with the roles swapped; the shortest and longer
    inputs; a load between sessions;
  - a last frame lost, repaired by the next session;
  - the responder 1, 2, 3 and 4 behind; the initiator 1, 2, 3 and 4 behind;
  - 5 apart in each direction, and 9 apart: neither end confirms, nothing
    changes, no attempt finishes;
  - an end's own proof sent back to it; a refused proof repeated; four
    different bad proofs, at each end, after which the attempt is `closed`
    for every proof, the far end's included;
  - an unsaved state: after the trade, after `finish`, and after a move;
  - fresh bytes under 16 and an `x` under 32, which are refused before
    `unsaved` is;
  - a confirmed attempt, which looks at nothing more; `finish` before a
    proof; proofs of another attempt; two ends given a different `x`, caller's
    part or fresh bytes; an end that moved and never finished.

## Where §3 does not fix an order

The model takes the reference's order in these places, and the reference check
holds it there:

- `offer` and `answer` refuse short inputs (`malformed`) before an unsaved
  state (`unsaved`).
- `accept` on a confirmed attempt answers `confirmed` and looks at nothing.
  Otherwise it answers `closed` if four different proofs were refused, before
  it looks at the proof at all.
- The fourth different proof an attempt refuses is answered `unconfirmed`,
  like the three before it. Every call after it is answered `closed`.
- A refused `open` ends the offer, and `finish` on an attempt that is not
  confirmed ends the attempt. Neither changes the state, so the state is still
  the saved one.

## Changing the file

A published vector file is not edited. A change to the cases is a new file,
`link_session_v2.json`, from a changed generator.
