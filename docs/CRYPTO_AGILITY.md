# Cryptographic Agility & Algorithm Migration

How a signature algorithm is named, and what changing one takes
(`THREAT_MODEL.md` §10, PQC algorithm agility).

## What is wired today

- **One algorithm for every signed object.** A row, an object, a tree head, a
  cosignature and a receipt carry one ML-DSA-65-Ed25519 composite
  (`ciris_crypto::composite`, CC 2.6.1.7), under COSE algorithm id `-70100` in
  the protected header. The reader accepts that id and no other: any other
  `alg` is `malformed:alg`, before a key is looked up.
- **The id is a private value.** It is not an IANA registration. The composite
  follows the IETF LAMPS draft; the JOSE and COSE composite draft may give the
  pairing another id, and adopting it is a change of algorithm id like any
  other.
- **The genesis charter names the suites in force.** `suites` (CC 2.6.1.13)
  carries the signature, key exchange and digest identifiers. A suite the
  reader lacks refuses no bundle, so a node that is behind still reads the
  trust root and its caller can say so. It verifies nothing under a suite it
  lacks.

## Changing the signature algorithm

1. **Readers first.** A release adds the new algorithm id to the reader beside
   `-70100`. Signers do not change.
2. **The charter.** A later genesis bundle, counted at a strict majority of the
   holders, names the new suite.
3. **Signers.** Once readers have rolled, signers use the new id. Rows signed
   before stay as they are: a row's id covers its payload, and its signature
   verifies under the id in its own header.
4. **Retiring the old id** for new statements is a rule about a statement's
   instant and the bundle in force, so it is the Constitution's to state. It is
   not written yet.

A change of the canonical encoding or of the row format is not a change of
algorithm. That is a new edition, and a hard cut.

## The tagged signature type

`ciris_crypto::HybridSignature` is an older, self-describing pair with a
`crypto_kind`, a tag for each half and a mode. The remote attestation proof
still uses it. `PqcAlgorithm` names ML-DSA-44, ML-DSA-87 and two SLH-DSA
parameter sets beside ML-DSA-65; **only ML-DSA-65 has an implementation**. The
other names are declared and nothing here signs or verifies with them.

## Invariants

- A signature is verified under the algorithm its own header names, never under
  one the reader assumes.
- Neither half of a composite verifies alone.
