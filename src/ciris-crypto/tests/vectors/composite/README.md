# Composite ML-DSA-65 with Ed25519 known answers

`mldsa65_ed25519_draft_kats.json` holds the drafts' own vectors for the
CC 2.6.1.7 composite (CIRISVerify#326). Nothing in it was produced by verify.

- `lamps_19`: draft-ietf-lamps-pq-composite-sigs-19 Appendix E, tcId
  `id-MLDSA65-Ed25519-SHA512`: `pk`, `sk` (`mldsaSeed || ed25519Seed`), `s` over
  `m` with an empty context, `sWithContext` over `m` with the draft's context.
- `jose_06`: draft-ietf-jose-pq-composite-sigs-06 Figure 12: the two zero seeds,
  the AKP public key, the COSE_Sign1 payload, the message representative `M'`
  and the signature. The figure's `alg` is `-59`, a requested value (the draft's
  IANA table says TBD); CIRIS carries `-70100` until a value is assigned.

`extract.py` reads the two draft texts (from ietf.org/archive/id) and writes the
file:

    python3 -I extract.py draft-ietf-lamps-pq-composite-sigs-19.txt \
        draft-ietf-jose-pq-composite-sigs-06.txt > mldsa65_ed25519_draft_kats.json

`check.py` verifies every vector without verify's code, using dilithium-py
(FIPS 204) and pyca/cryptography (Ed25519). It rebuilds both public keys from
the seeds, rebuilds JOSE's `M'` from a hand-encoded Sig_structure, and confirms
that the ML-DSA half verifies only under the label as its FIPS 204 context,
never under the empty one:

    pip install dilithium-py cryptography
    python3 check.py mldsa65_ed25519_draft_kats.json

`tests/composite_vectors.rs` runs the same checks against `ciris_crypto::composite`.
`lamps_19` is byte-identical to RFC 10073 Appendix E (same tcId); its ML-DSA half
is hedged, so it is verified, never re-signed. In COSE the application context is
always empty (JOSE -06 §2), so `sWithContext` is refused by `verify` and verifies
by `verify_with_context` under the vector's own `ctx`.

## Application context (MLS leaf signature)

`composite_context_v1.json` comes from `gen_composite_context_v1.py` (dilithium-py
deterministic, pyca/cryptography; written from RFC 10073 §3, no verify code): two
signatures under `CEG-mls-sign/1`, the context of the composite leaf signature
inside MLS (scheme 0xFE4D, CIRISConstitution ruling M8′), and one under the empty
context with the same key. Each carries `M'`; the test re-signs each with
`CompositeSigningKey::sign_with_context` and `SplitCompositeSigner::sign_with_context`
and checks it verifies under its own context only.

## StreamKeyBinding v2

`stream_key_binding_v2_composite_v3.json` (SHA-256
`4f2c4dd780fc19b428a693ed01022893cc721bc1f5f82bc17878ad0c4984740f`) comes from
`gen_stream_key_binding_v2_composite_v3.py` and follows CC rc22 5.3.3.5 and 5.3.3.8.
The binding layout is version 0x02 with the signing label `av-stream-key:v2`:

- `stream_id` is `SHA-256("ciris-edge:call-stream:v3" ‖ u16be len ‖ room ‖ u16be len ‖ publisher ‖ join_nonce[32])`.
- The publisher is a member key (`member-kat-a`), never a node key.
- A profile-1 (accountable) binding carries `head_interval_s`, a u32 big-endian of at
  least 30, right after the profile byte. A profile-0 binding carries none.

`stream_ids` holds known answers for the derivation alone. Among them, `split_ab_c`
and `split_a_bc` give different ids for inputs a bare concatenation would merge.
`refusals` holds an interval under 30 and a profile-1 binding with no interval. The
file is replayed by `stream_key_binding_v2_composite` (`tests/composite_vectors.rs`)
against `stream_seal::call_stream_id`, and by
`ciris-verify-core/tests/stream_head_binding.rs` against
`edition2::stream_head::check_against_stream_binding`.

The earlier sets are kept byte-identical and are not replayed:
`stream_key_binding_v2_composite_v1.json` (`gen_stream_key_binding_v2.py`) and
`stream_key_binding_v2_composite_v2.json` (`gen_stream_key_binding_v2_composite_v2.py`).
Regenerate with dilithium-py and pyca/cryptography:

    python3 -I gen_stream_key_binding_v2_composite_v3.py > stream_key_binding_v2_composite_v3.json

## StreamKeyBinding reader and file stream id

`stream_binding_reader_v1.json` comes from `gen_stream_binding_reader_v1.py` (CC
5.3.3.5, and CC 5.3.3.8 for the file stream id). It reads the valid encodings and the
publisher key from `stream_key_binding_v2_composite_v3.json` and derives each refusal
by one change to a valid encoding; it shares no code with verify. It holds valid
bindings, 13 refusals with their error tokens, signature cases, and file stream ids
with their refusals. `tests/stream_binding_reader_vectors.rs` replays it against
`stream_binding::parse_stream_key_binding`, `verify_stream_key_binding` and
`stream_seal::file_stream_id`, and pins the file's SHA-256.

    python3 -I gen_stream_binding_reader_v1.py > stream_binding_reader_v1.json
