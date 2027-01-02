# HUMANITY_ACCORD Key Genesis Provisioning Runbook

**Status:** Operational runbook. Genesis ceremony for the HUMANITY_ACCORD holders. Scoped for the nascent-project genesis
— proportionate security, not a full production HSM ceremony. Production-hardening
notes are marked **[harden]**.

**Authoritative spec:** the CIRIS Constitution (CC 4.2, the HUMANITY_ACCORD) and CEG §9.
This runbook is the operational counterpart; where it and the spec disagree,
the spec wins.

> **What this runbook covers.** The hardware and air-gap steps of an accord
> holder's keys: §3 and §4 (FIPS approved mode, the Ed25519 half on a YubiKey,
> its attestation check, the ML-DSA-65 half), §6 (vaulting the spares) and §8.
> They run with `ykman`; this repository supplies the checks
> (`ciris-verify token probe` / `token sign-test`, built with `--features pkcs11`,
> and the `validate_yubikey_attestation` example). §5 says what Verify reads of the result.
> Building and signing the holders' `key:record` rows and the
> `ceg-genesis-bundle/2`, publishing them, and any later roster change or
> recovery run outside this repository: Verify has no command for them. The
> genesis the three holders signed on 2026-11-21 is baked into Verify as
> `trust_root::BAKED_GENESIS` and read by `edition2::genesis` under the
> holders' composite-key thumbprints (`trust_root::BAKED_HOLDER_THUMBPRINTS`).

---

## 0. What you're provisioning, in one paragraph

Each accord holder (a human — referred to here **only** by key label, never by
name, for the family's structural-invisibility; CEG §9.1) gets a **primary** key
(goes in the live `humanity-accord` roster) plus **one or more cold-spares**
(vaulted, swapped in only via the replacement ceremony, §5.1). Key labels are
**`A1`/`B1`/`C1`** for the primaries and **`A2`/`B2`/`C2`** (and `A3`… for
additional spares) for the cold-spares — no human names anywhere in the key_ids.
The genesis instance is **3 holders** → `A1`/`B1`/`C1` live + their spares. Each
identity is one **composite key**, ML-DSA-65-Ed25519 (CC 2.6.1.7): an Ed25519
half on the YubiKey and an ML-DSA-65 half in software.

The `humanity-accord` structure is an entrenched **`family`**
(`consensus_protocol_entrenched: true`) — *not* a community (that's
`ciris-canonical`; don't conflate them). The family is **growable**.
On edition 2 the roster is the `holders` of the genesis bundle in force. The
first bundle counts only when every holder it seats signs it. A later bundle (a
holder added, or a primary swapped for a spare) counts on a strict majority of
the predecessor's holders (`2·yes > N`, CC 4.2.6), plus each holder it adds; a
holder's recovery counts on one statement under the recovery key that holder
committed to beforehand (`edition2::recovery::recovery_commitment`). Verify
reads these bundles (`edition2::genesis`); producing them runs outside this
repository.

## 1. The load-bearing hardware reality (read this first)

The accord signature is the **composite** ML-DSA-65-Ed25519 signature (CC 2.6.1.7,
COSE alg -70100): one signature with an Ed25519 half and an ML-DSA-65 half,
**both required** to produce a valid `accord:invoke:*` row, and never checked on
one half. But:

| Half | Where it lives | Extractable? | Touch-gated? |
|---|---|---|---|
| **Ed25519** | YubiKey 5 FIPS (**PIV applet, slot 9c**) | **No** (hardware-bound) | Yes (`touch-policy ALWAYS`) |
| **ML-DSA-65** | **Software** (no YubiKey has a PQC applet, 2026) | Yes — so it MUST be protected at rest | No |

Consequence: "hardware-backed accord key" = **classical half in hardware,
PQC half in software.** The ML-DSA-65 private key is the soft underbelly — it
is a file. Its protection (air-gapped generation, encryption at rest, vaulting)
is the security-critical part of this ceremony. Don't let the YubiKey's nice
properties lull you into treating the whole key as hardware-protected.

Because the YubiKey Ed25519 key is non-extractable, **primary and spare are
different identities** (different Ed25519 pubkey → different composite key and
`key:record`). They are not copies of one key.

## 2. Hardware + materials

- **6 × YubiKey 5 FIPS, FIPS 140-3 (firmware 5.7.4+).** The §9.4 `hardware_class`
  is `YubiKey_5_FIPS` (trust-multiplier 0.95). 140-3 is required so Ed25519 runs
  in FIPS Approved Mode (140-2 cannot — EdDSA wasn't approved pre-FIPS-186-5).
  USB-C (5C NFC) recommended. *(Sold out widely as of June 2026; expect end-of-June.)*
- **1 air-gapped machine** for ML-DSA-65 key generation (never network-connected
  during keygen; `[harden]` a dedicated live-USB on hardware that never touches
  the internet again).
- The three humans physically present (or in a synchronous secure session) — each
  must touch their own YubiKey and enter their own PINs. **No human provisions
  another's key.**
- **`ykman` ≥ 5.5** (YubiKey Manager CLI — needed for PIV Ed25519; the OS-packaged
  `ykman` is usually too old: `python3 -m pip install --user -U yubikey-manager`).
  The tooling that builds and signs the rows and the bundle is outside this
  repository. *(The accord Ed25519 key lives in the **PIV** applet, slot 9c — not
  OpenPGP — because the §91 hardware-unforgeable custody attestation chain
  `9c → f9 → Yubico root` is a PIV-applet feature.)*
- A secure vault for the 3 spares (sealed envelopes / safe / split-custody per
  your operational preference).

## 3. Pre-flight — enter FIPS Approved Mode (per YubiKey, before any keygen)

A YubiKey 5 FIPS **refuses PIV key generation until it is in FIPS Approved Mode**
(`ERROR: YubiKey FIPS must be in FIPS approved mode prior to key generation` —
confirmed on a real key). Approved mode is entered by moving **all three**
PIV credentials off their factory defaults. Each holder does this on **their own**
key (the PIN is the holder's secret; no one provisions another's key):

```sh
ykman piv info     # confirm "PIV version: 5.7.x" and the key is detected

# Move all 3 creds off defaults → FIPS Approved Mode.
ykman piv access change-pin    # current 123456    → your PIN  (6–8 chars, non-trivial)
ykman piv access change-puk    # current 12345678  → your PUK  (8 chars, non-trivial)
ykman piv access change-management-key --generate --protect      # (enter your PIN)
```

Gotchas (all observed on real keys):

- **Order matters.** `change-management-key --protect` itself requires approved
  mode, so change **PIN + PUK first**. If `--protect` still errors, run it once as
  plain `--generate` (save the printed key), which flips approved mode, then re-run
  with `--protect` to store the mgmt key under the PIN.
- **FIPS PIN complexity.** A weak new PIN is rejected with `SW=0x6985` — no
  `123456`, sequential, or repeated values. Mixed alphanumeric is safest.
- **X25519 is blocked** in approved mode — expected and fine; accord keys sign
  only, they never do key exchange (CC §9.2).
- **Record the PIN + PUK** for each key somewhere durable and secret. They are
  **not recoverable**: 3 wrong PINs → blocked → PUK; 3 wrong PUKs → **PIV bricked
  → the accord key is permanently lost.** (The spare YubiKey + 2/3 quorum is the
  recovery story for a lost device; a lost PIN/PUK on a sole key is not.)

## 4. Per-identity key generation (×6: 3 humans × {primary, spare})

Do this **once per YubiKey**, owned by that human, air-gapped for step 4.2.

### 4.1 Ed25519 on the YubiKey — PIV slot 9c (classical half)

Generate the Ed25519 signing key **on the device, in PIV slot 9c** — it never
leaves the key. Slot 9c + the device's f9 attestation cert are what make the §91
custody attestation possible, so this MUST be PIV (not OpenPGP). The key is
generated with **`pin-policy ONCE`** (PIN once per session) and **`touch-policy
ALWAYS`** — a physical touch is required for *every* signature, and the policy is
fixed at generation (it can't be downgraded without regenerating, which would
change the key). This is the "a specific human was physically present" property.

```sh
# (already in FIPS Approved Mode from §3.) Enter PIN, then TOUCH the key when it blinks.
ykman piv keys generate --algorithm ED25519 --pin-policy ONCE --touch-policy ALWAYS 9c pub_9c.pem

# REQUIRED: populate slot 9c's CERTIFICATE object with a self-signed cert. The
# raw keygen above leaves the slot with a key but NO cert, and the PKCS#11 layer
# (cryptoki / `ciris-verify token probe`) enumerates keys *via their certificate*
# — so without this the key is invisible to PKCS#11, and the CN is the label
# `token probe --key-label` matches. CN = the per-key label (A1/B1/C1…). PIN + TOUCH.
ykman piv keys export 9c pub_9c.pem                                  # (re-export if not kept from keygen)
ykman piv certificates generate --subject "CN=ciris-accord-A1" 9c pub_9c.pem
```

- **Do not** allow off-device generation + import — `attest` only works on
  on-device-generated keys (an imported key has no valid attestation, by design).
- `--algorithm ED25519` needs **ykman ≥ 5.5** and **firmware ≥ 5.7** (§2/§3).
- The **self-signed slot cert is a separate object from the f9 *attestation* cert**
  — it does NOT interfere with attestation (`attest 9c` attests the bare key); it
  exists only so PKCS#11 can discover + label the key. Set `CN` to this key's
  federation label (`A1` / `B1` / `C1`, or your `ciris-accord-<label>` convention).
- `pub_9c.pem` is the public key (the raw 32-byte Ed25519 pubkey is its SPKI tail).
  It is **regenerable from the key anytime** (`ykman piv keys attest 9c` embeds it),
  so it is a convenience record, not a must-save artifact.
- **Once 9c is generated on a key you're keeping, do NOT regenerate it** — that key
  *is* the accord identity; regenerating rotates it. (Re-issuing the slot *cert*
  with a new CN is fine — it doesn't touch the key.)

**Capture the attestation chain + validate (read-only).** This proves the key is a
genuine FIPS YubiKey to the custody gate (CC 4.2.2.1), which Verify runs on each
holder seat when it reads a genesis bundle (§5):

```sh
ykman piv keys attest 9c 9c.pem            # the slot-9c attestation (signed inside the key)
ykman piv certificates export f9 f9.pem    # the device f9 attestation cert

# One-time: the Yubico trust bundle (2024-12 PKI — pin the durable ROOT, not the
# rotating "B 1" intermediate). The real chain is 5 levels:
#   9c → Yubico PIV Attestation → PIV Attestation B 1 → Attestation Intermediate B 1 → Attestation Root 1
curl -fL -o yubico-intermediate.pem https://developers.yubico.com/PKI/yubico-intermediate.pem
curl -fL -o yubico-ca-1.pem         https://developers.yubico.com/PKI/yubico-ca-1.pem
cat yubico-intermediate.pem yubico-ca-1.pem > yubico-trust.pem

# Run the real key through the production verifier — expect ✅ ADMITTED.
cargo run -p ciris-verify-core --example validate_yubikey_attestation -- 9c.pem f9.pem yubico-trust.pem
```

Expected (cross-check firmware/serial against the physical key via `ykman piv info`):

```
✅ ADMITTED — chain, attested-key, and FIPS+touch floor all hold.
   pinned root    : CN=Yubico Attestation Root 1
   hardware_class : YubiKey_5_FIPS
   firmware       : 5.7.4      fips_certified: true      touch_always: true
```

The example is built with the default `host` feature. `9c.pem` / `f9.pem` are also
regenerable from the key, so they need not be archived long-term, but the chain
goes into the holder's `key:record`. Verify's baked anchor store
(`trust_anchor_store::baked::default_store`) pins **`Yubico Attestation Root 1`**
(`yubico-ca-1.pem`); the record carries the intermediates.

### 4.2 ML-DSA-65 in software (PQC half) — air-gapped

- On the **air-gapped** machine, generate an ML-DSA-65 keypair. In this
  repository that is a library call, not a command: `ciris_crypto`'s
  `MlDsa65Signer::new()` → `public_key()` (feature `pqc-ml-dsa`); FIPS 204
  final, byte-compatible with the verifiers.
- **Encrypt the private key at rest immediately.** Minimum: AES-256-GCM under a
  passphrase the holder controls. The accord PIV key is **signing-only** (no
  decryption capability — CC §9.2 scope isolation), so we do **not** add an
  OpenPGP/PIV decryption subkey to re-couple it; instead the seed is re-coupled to
  hardware presence via the holder's Ed25519 *signature*.
  **The portable mode** (`ciris_keyring::usb_wrapped_mldsa65::UsbWrappedMlDsa65Signer`,
  a library type with no command in this repository): the ML-DSA-65 seed is AES-256-GCM-wrapped
  on a USB key under a key derived from the YubiKey's deterministic Ed25519
  *signature* (so the YubiKey stays signing-only — no decrypt capability added),
  requiring **both** the USB and the YubiKey + PIN + touch to unwrap, and making
  the identity **portable** rather than machine-TPM-bound. A holder's
  `key:record` must state `pq_custody` `removable_offline` for the ML-DSA-65
  half, or the custody gate refuses the seat (CC 4.2.3).
- Export the **public** key → `mldsa65_pub` (1952 bytes).
- The encrypted ML-DSA-65 private key is this identity's most sensitive artifact.
  For a **primary**, it lives on the holder's signing machine (encrypted). For a
  **spare**, it goes into the vault *with* the spare YubiKey.

### 4.3 The identity = the pubkey pair

This identity is the composite public key over `(mldsa65_pub, ed25519_pub)`
(`ciris_crypto::composite::CompositePublicKey::from_halves`). Record both pubkeys,
the `hardware_class: "YubiKey_5_FIPS"` and a stable label (e.g. `A1`, `A2`, …).

## 5. What Verify reads of the result

The holders' `key:record` rows and the `ceg-genesis-bundle/2` are built, signed
and published outside this repository. Verify reads them:

- `edition2::genesis::read_genesis_bundles` reads a bundle and its named rows:
  each holder's record holds the key the bundle seats; the custody gate at each
  holder seat (CC 4.2.2.1) checks the YubiKey PIV chain with
  `accord_custody_attestation::verify_yubikey_piv_attestation` against the
  baked anchor store, binds the attested key to the record's Ed25519 half, and
  requires `pq_custody` `removable_offline`; two holders whose attested keys
  name one token serial make the bundle invalid (CC 4.2.3); then the count
  (§0).
- `trust_root::BAKED_GENESIS` is the first bundle this binary acts on, under
  `trust_root::BAKED_HOLDER_THUMBPRINTS`. A later bundle is read and reported,
  not acted on.
- `edition2::accord_halt::verify_invocation_row` reads a holder's
  `accord:invoke:{kind}` row; `verify_lifecycle_row` counts a
  `lifecycle:confirmed` or `lifecycle:active` row at a strict majority
  (`edition2::count::strict_majority`), and `count_lifecycle_row` counts one
  whose halt is not held yet, when it arrives (CC 4.2.1.3).

### 5.1 Spares are pre-attested + vaulted — **never live roster seats**

A spare has its own `key:record`, so a swap is fast, but **the roster is the
genesis bundle's `holders`, never "every accord-holder key record."** This is
load-bearing:

- **Why:** a distinct-key rule stops one key filling two seats. It does **not**
  stop one *human* holding two distinct keys: a primary `A1` and a spare `A2` are
  distinct keys, so if both were seats that human could count twice. One seat per
  human comes from seating only one of each human's keys.
- A spare becomes a seat **only** through a later bundle that seats it in place of
  the primary it replaces, keeping the roster at exactly N human seats. A person
  may hold several spares; only one of their keys is ever a live seat at a time.

## 6. Vault the 3 spares

For each human's spare identity: seal **{spare YubiKey + the encrypted ML-DSA-65
private key + its key_id and pubkeys}** into the vault. The spare is already
provisioned (§4) but **not** in the live roster, so it can be swapped in fast
without re-running attestation. `[harden]` split the
ML-DSA-65 decryption secret across two custodians.

## 7. Acceptance, roster changes and recovery

These run outside this repository: the acceptance drill (`accord:invoke:drill`,
never `constitutional`, for testing), a roster change (a later genesis bundle,
counted on a strict majority of the predecessor's holders, CC 4.2.6), and a
holder's recovery under its committed recovery key. Verify has no command for
them. It reads what they produce with the functions in §5.

## 8. Security non-negotiables (the short list)

1. **Touch policy `fixed`** on every Ed25519 signing key — non-downgradeable.
2. **ML-DSA-65 private keys generated air-gapped, encrypted at rest, never
   plaintext on a networked machine.** `[harden]` YubiKey-wrap them.
3. **No human provisions another's key**; each touches their own + sets their own PIN.
4. **Signed bytes come from the deterministic CBOR encoder** (CC 2.6.1.2) of the
   ceremony tool, never hand-built.
5. **Test with `drill` only**; `constitutional` is real kill-switch authority.
6. Spares stay **out of the live roster** until a later bundle seats them in place
   of a primary (§5.1).
