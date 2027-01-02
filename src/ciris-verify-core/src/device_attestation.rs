//! Device-attestation chain validation — the **hardware half** of "never trust
//! a self-report" (CC 4.2.2.1).
//!
//! ## The rule, and the half this closes
//!
//! A peer's *build* string is not believed; a reader walks a chain to a pinned
//! trust root instead. CC 4.2.2.1 applies the same rule to the other claim a
//! peer makes about itself — its **hardware class**. A peer asserting `StrongBox` is asserting a string
//! until someone walks its attestation chain to a **pinned vendor root**.
//!
//! The Yubico Attestation Root is consumed by
//! [`crate::accord_custody_attestation::verify_yubikey_piv_attestation`]. This
//! module is the sibling for platform devices: **Android Key Attestation**
//! (X.509 + the `KeyDescription` extension) and **Apple App Attest** (a CBOR
//! attestation object, WebAuthn-shaped) and **TPM 2.0 EK** (X.509 to a vendor
//! *set*, resolved through the trust-anchor store rather than a pinned root).
//!
//! A chain whose vendor has no anchor in the store resolves to `Ok(None)`:
//! *no hardware evidence*, never a refusal.
//!
//! Neither validator is platform-gated, and that is deliberate: verifying a
//! device attestation is a **relying-party** operation. The phone produces the
//! attestation; whoever receives it verifies — usually a Linux server. Gating
//! these to android/apple targets would ship the verifier where it is not
//! needed and omit it where it is.
//!
//! ## Hardware is a trust SIGNAL, not a requirement
//!
//! This is the load-bearing framing and it shapes the whole API:
//!
//! - **Absence of an attestation is not a failure.** A node with no secure
//!   element, an AOSP build, or a desktop simply does not exercise this path.
//!   It is not refused; it just contributes no hardware evidence. Callers MUST
//!   NOT gate admission on the presence of a device attestation.
//! - **A `Software` security level is a valid measurement**, not an error. It
//!   says "this key is not hardware-held" — useful information, honestly
//!   reported.
//! - **What IS decisive is an over-claim.** A peer claiming `StrongBox` whose
//!   attestation measures `Software` has been **refuted** — see
//!   [`crate::device_attestation::AndroidAttestationVerdict::refutes`]. That
//!   direction carries hard
//!   information; a *pass* only shows the peer holds a genuine chain, which an
//!   honest peer and a well-resourced impostor can both do.
//!
//! So: weight refutations heavily, weight passes lightly, and never treat
//! absence as either.
//!
//! ## What a passing chain proves
//!
//! That the vendor's root attests a key with the measured security level, and
//! that **the attested key is the one the caller pinned** — the binding check
//! is what stops a *lifted* attestation (replaying a real device's real
//! attestation under someone else's key). Without it the walk is theatre. The
//! `attestationChallenge` binding is the anti-replay half: a stale attestation
//! for a different challenge is refused.
//!
//! It does **not** prove what code is running, and it does not prove the key is
//! being used honestly — only that it lives where the vendor says it lives.
//!
//! ## What the caller adds
//!
//! **The time, and who is revoked.** Nothing here reads a clock or the network,
//! so neither is checked unless the caller gives it: the `_anchored` functions
//! take both ([`ChainInputs`]), and their result says which were checked and
//! which root the chain ends at ([`Anchored`]). From the others, nothing should
//! be read as "this key is not revoked".

use crate::attestation_chain::{from_chain_fault, walk, Anchored, ChainInputs, Names};
use crate::trust_anchor_store::{environments, IssuerRule, Purpose, TaFormat, TrustAnchorStore};
use x509_parser::der_parser::asn1_rs::{Enumerated, FromDer, Integer, OctetString, Sequence};
use x509_parser::prelude::*;

use ciris_keyring::HardwareType;

from_chain_fault!(AndroidAttestationError, AppAttestError, TpmEkError);

/// The first root of `store` for `environment` under which `verify` accepts.
///
/// `Ok(None)` where the store holds no root for it: no hardware evidence, and
/// no failure.
///
/// # Errors
/// Roots were there and `verify` accepted under none: what it said of the last.
fn first_anchor<V, E>(
    store: &TrustAnchorStore,
    environment: &str,
    inputs: &ChainInputs<'_>,
    mut verify: impl FnMut(&[u8]) -> Result<V, E>,
) -> Result<Option<Anchored<V>>, E> {
    use sha2::Digest;
    let mut refused = None;
    let roots = store.resolve(Purpose::KeyAttestation, environment);
    for root in roots.iter().filter(|ta| ta.format == TaFormat::X509Cert) {
        match verify(&root.data) {
            Ok(verdict) => {
                return Ok(Some(Anchored {
                    verdict,
                    root_sha256: sha2::Sha256::digest(&root.data).into(),
                    root_provenance: root.provenance,
                    dates_checked: inputs.now_unix_secs.is_some(),
                    revocation_checked: inputs.revoked.is_some(),
                }))
            },
            Err(e) => refused = Some(e),
        }
    }
    refused.map_or(Ok(None), Err)
}

/// Android Key Attestation extension OID (the `KeyDescription`).
pub const OID_ANDROID_KEY_ATTESTATION: &str = "1.3.6.1.4.1.11129.2.1.17";

/// Where the attested key actually lives, as measured from the chain — the
/// `SecurityLevel` of Android's `KeyDescription`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AndroidSecurityLevel {
    /// Key is held in software. A valid measurement, not a failure.
    Software,
    /// Key is held in the TEE (Trusted Execution Environment).
    TrustedEnvironment,
    /// Key is held in a discrete StrongBox secure element — the strongest
    /// Android claim.
    StrongBox,
}

impl crate::classification::Classification for AndroidSecurityLevel {
    /// **MEASUREMENT.** Where the chain says the key lives — an input to
    /// policy, not policy. Absence of an attestation is not a failure, and a
    /// `Software` level is a valid measurement; a consumer composes its own
    /// admission rule over this (and see `refutes` for the direction that
    /// actually carries hard information).
    fn gating() -> crate::classification::Gating {
        crate::classification::Gating::Measurement
    }
}

impl crate::classification::Classification for AppAttestEnvironment {
    /// **MEASUREMENT.** Production vs development, as measured from the
    /// `aaguid` — reported, never enforced.
    fn gating() -> crate::classification::Gating {
        crate::classification::Gating::Measurement
    }
}

impl AndroidSecurityLevel {
    fn from_der_value(v: u32) -> Option<Self> {
        match v {
            0 => Some(Self::Software),
            1 => Some(Self::TrustedEnvironment),
            2 => Some(Self::StrongBox),
            _ => None,
        }
    }

    /// The `hardware_class` string this level corresponds to (CEG §9.4 shape,
    /// matching the existing `YubiKey_5_FIPS` convention).
    #[must_use]
    pub const fn hardware_class(self) -> &'static str {
        match self {
            Self::Software => "Android_Software",
            Self::TrustedEnvironment => "Android_TEE",
            Self::StrongBox => "Android_StrongBox",
        }
    }
}

/// What the chain measured. **Measurements, not levels** (`MISSION.md` §1.4):
/// each field states what was observed; no tier is composed here.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AndroidAttestationVerdict {
    /// The attestation's own security level — where the *attestation* was
    /// produced.
    pub attestation_security_level: AndroidSecurityLevel,
    /// The KeyMint/Keymaster security level — where the *key* lives. This is
    /// the one that answers "is this key in StrongBox".
    pub keymint_security_level: AndroidSecurityLevel,
    /// `attestationVersion` from the `KeyDescription`.
    pub attestation_version: u32,
    /// Whether the `attestationChallenge` was actually compared against a
    /// caller-supplied value (CIRISVerify#293).
    ///
    /// `false` under [`AndroidChallengePolicy::GenerationOnly`]: the chain and
    /// the anti-lift binding were enforced, but **this verdict makes no
    /// per-enrollment or freshness claim**. A consumer that reports freshness
    /// must read this field rather than assume it.
    pub challenge_checked: bool,
}

/// How to treat the `attestationChallenge` in an Android Key Attestation
/// (CIRISVerify#293).
///
/// # Why this is a choice and not a constant
///
/// Android's challenge is supplied at **key generation** via
/// `setAttestationChallenge`, then frozen into the certificate. It is therefore
/// a *generation-time* value, not a per-request nonce — the same timing as a
/// YubiKey PIV slot-9c attestation, which is why persist files both under
/// `AttestationEvidence::GenerationCustody`.
///
/// But unlike PIV, Android *has* a challenge slot, so two honest hosts differ:
/// one that recorded what it passed at generation can still check it, and one
/// reading a wire format that carries no challenge value cannot. Forcing a
/// `&[u8]` on the second invites it to **fabricate** a challenge to satisfy the
/// comparison, which is strictly worse than declining to check — it converts an
/// absent control into a passing one.
#[derive(Debug, Clone, Copy)]
pub enum AndroidChallengePolicy<'a> {
    /// The caller holds the challenge it passed at key generation. Compared
    /// byte-for-byte; a mismatch is `ChallengeMismatch`.
    ///
    /// This binds the attestation to **this enrollment** — the stronger check,
    /// and the one to use whenever the value is available.
    Bound(&'a [u8]),
    /// The caller does not hold the generation challenge.
    ///
    /// The chain walk and — decisively — the **anti-lift** binding
    /// (`expected_pubkey` IS the attested key) are still enforced. What is given
    /// up is per-enrollment binding: a genuine attestation for key `K` is
    /// replayable as evidence for `K` by anyone holding a copy.
    ///
    /// That is admissible **only** where the surrounding flow independently
    /// proves control of `K` — as an admission path does, because the record is
    /// signed by `K`. A replayer who does not hold `K`'s private key gains
    /// nothing. Do not use this arm where the attestation is the *only*
    /// evidence tying the presenter to the key.
    GenerationOnly,
}

impl AndroidAttestationVerdict {
    /// The measured hardware class, from the **key's** security level.
    #[must_use]
    pub const fn hardware_class(&self) -> &'static str {
        self.keymint_security_level.hardware_class()
    }

    /// Does this measurement **refute** a claimed hardware class?
    ///
    /// `true` iff the peer claimed a *stronger* custody than the chain
    /// measured — e.g. it claimed `Android_StrongBox` and the attestation says
    /// `TrustedEnvironment` or `Software`. An unrecognized claim string is not
    /// refuted here (this function only speaks to Android classes); a claim
    /// *weaker* than measured is not a refutation either — under-claiming is
    /// not a lie.
    ///
    /// This is the direction that carries hard information; see the module
    /// docs.
    #[must_use]
    pub fn refutes(&self, claimed_class: &str) -> bool {
        let claimed = match claimed_class {
            "Android_Software" => AndroidSecurityLevel::Software,
            "Android_TEE" => AndroidSecurityLevel::TrustedEnvironment,
            "Android_StrongBox" => AndroidSecurityLevel::StrongBox,
            _ => return false,
        };
        claimed > self.keymint_security_level
    }

    /// The registry custody token for the level the chain **measured**
    /// (CIRISVerify#296).
    ///
    /// Before 18.0.0 this emitted a hardcoded `android`, which is not a registry
    /// token — and, worse, threw away a distinction the verdict already holds:
    /// `keymint_security_level` says whether the key lives in StrongBox or the
    /// TEE, and that *is* the custody fact the dimension asks for. Emitting
    /// `android` reported a coarser answer than the evidence supported, which is
    /// the inverse of this crate's rule about not manufacturing measurements.
    ///
    /// A `Software` measurement maps to `software_only` — a true, registered
    /// fact, and still a `pass` of the dimension, because the dimension records
    /// *what was measured* and whether that is good enough is consumer policy.
    #[must_use]
    pub const fn custody_platform(&self) -> &'static str {
        match self.keymint_security_level {
            AndroidSecurityLevel::StrongBox => HardwareType::AndroidStrongbox.as_platform(),
            AndroidSecurityLevel::TrustedEnvironment => HardwareType::AndroidKeystore.as_platform(),
            AndroidSecurityLevel::Software => HardwareType::SoftwareOnly.as_platform(),
        }
    }
}

/// Why an Android attestation chain was **not** accepted. Every variant means
/// the evidence is unusable — distinct from "no evidence was offered", which is
/// not an error at all (see the module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AndroidAttestationError {
    /// A certificate did not parse.
    CertParse {
        /// Which certificate.
        which: &'static str,
    },
    /// The chain does not link leaf → intermediates → pinned root.
    ChainInvalid {
        /// Which link, and why.
        detail: String,
    },
    /// The leaf carries no Android Key Attestation extension.
    NoKeyDescription,
    /// The `KeyDescription` extension did not parse as the pinned ASN.1 shape.
    MalformedKeyDescription {
        /// What failed.
        detail: String,
    },
    /// The attested key is not the key the caller pinned — a **lifted**
    /// attestation (a genuine chain replayed under someone else's key).
    AttestedKeyMismatch,
    /// The `attestationChallenge` is not the challenge the caller issued — a
    /// stale or replayed attestation.
    ChallengeMismatch,
}

impl std::fmt::Display for AndroidAttestationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CertParse { which } => write!(f, "certificate did not parse: {which}"),
            Self::ChainInvalid { detail } => write!(f, "attestation chain invalid: {detail}"),
            Self::NoKeyDescription => {
                write!(f, "leaf carries no Android Key Attestation extension")
            },
            Self::MalformedKeyDescription { detail } => {
                write!(f, "malformed KeyDescription: {detail}")
            },
            Self::AttestedKeyMismatch => {
                write!(f, "attested key is not the pinned key (lifted attestation)")
            },
            Self::ChallengeMismatch => write!(f, "attestation challenge mismatch (replay)"),
        }
    }
}

impl std::error::Error for AndroidAttestationError {}

/// Parse the `KeyDescription` SEQUENCE, returning
/// `(attestation_version, attestation_level, keymint_level, challenge)`.
///
/// Pinned ASN.1 (Android Keystore `KeyDescription`); only the prefix this
/// module reads is parsed, the trailing `AuthorizationList`s are left alone:
///
/// ```text
/// KeyDescription ::= SEQUENCE {
///     attestationVersion       INTEGER,
///     attestationSecurityLevel ENUMERATED,
///     keyMintVersion           INTEGER,
///     keyMintSecurityLevel     ENUMERATED,
///     attestationChallenge     OCTET STRING,
///     ...
/// }
/// ```
fn parse_key_description(
    raw: &[u8],
) -> Result<(u32, AndroidSecurityLevel, AndroidSecurityLevel, Vec<u8>), AndroidAttestationError> {
    let malformed = |detail: &str| AndroidAttestationError::MalformedKeyDescription {
        detail: detail.to_string(),
    };

    let (_, seq) = Sequence::from_der(raw).map_err(|_| malformed("outer SEQUENCE"))?;
    let body = seq.content.as_ref();

    let (body, version) = Integer::from_der(body).map_err(|_| malformed("attestationVersion"))?;
    let (body, att_level) =
        Enumerated::from_der(body).map_err(|_| malformed("attestationSecurityLevel"))?;
    let (body, _keymint_version) =
        Integer::from_der(body).map_err(|_| malformed("keyMintVersion"))?;
    let (body, km_level) =
        Enumerated::from_der(body).map_err(|_| malformed("keyMintSecurityLevel"))?;
    let (_, challenge) =
        OctetString::from_der(body).map_err(|_| malformed("attestationChallenge"))?;

    let att = AndroidSecurityLevel::from_der_value(att_level.0)
        .ok_or_else(|| malformed("unknown attestationSecurityLevel"))?;
    let km = AndroidSecurityLevel::from_der_value(km_level.0)
        .ok_or_else(|| malformed("unknown keyMintSecurityLevel"))?;

    Ok((
        version.as_u32().unwrap_or(0),
        att,
        km,
        challenge.as_ref().to_vec(),
    ))
}

/// Verify an Android Key Attestation chain and measure where the key lives.
///
/// Mirrors [`crate::accord_custody_attestation::verify_yubikey_piv_attestation`]
/// so a consumer can drive every hardware class from one chokepoint.
///
/// The chain (all fail-closed):
///
/// 1. `leaf_der` is signed by `intermediate_ders[0]`, each intermediate by the
///    next, and the last by `pinned_root_der` (the Google Hardware Attestation
///    Root, supplied by the caller — the same caller-pins-the-root discipline
///    the Yubico path uses).
/// 2. The leaf carries a `KeyDescription` extension that parses.
/// 3. **The attested key is `expected_pubkey`** — without this a genuine
///    attestation can be lifted and replayed under an attacker's key.
/// 4. The `attestationChallenge` is `expected_challenge` — anti-replay.
///
/// The measured security level is **returned, never enforced**: a `Software`
/// result is a successful measurement. Use
/// [`AndroidAttestationVerdict::refutes`] to test a peer's *claim* against it.
///
/// # Errors
///
/// An [`AndroidAttestationError`] naming the first failing step.
pub fn verify_android_key_attestation(
    leaf_der: &[u8],
    intermediate_ders: &[&[u8]],
    pinned_root_der: &[u8],
    expected_pubkey: &[u8],
    expected_challenge: &[u8],
) -> Result<AndroidAttestationVerdict, AndroidAttestationError> {
    verify_android_key_attestation_with_challenge_policy(
        leaf_der,
        intermediate_ders,
        pinned_root_der,
        expected_pubkey,
        AndroidChallengePolicy::Bound(expected_challenge),
    )
}

/// Verify an Android Key Attestation chain under an explicit
/// [`AndroidChallengePolicy`] (CIRISVerify#293).
///
/// Use this when the wire format you are admitting from carries no challenge
/// *value* — persist's `HardwareCustodyEvidence` carries only
/// `nonce_captured_at`, and the keyring `AndroidAttestation` type has no field
/// for it — so that the alternative to declining the check is fabricating one.
///
/// Everything else is [`verify_android_key_attestation`]'s chain, unchanged.
/// The verdict reports `challenge_checked` so a consumer can tell which
/// happened instead of assuming.
///
/// # Errors
///
/// An [`AndroidAttestationError`] naming the first failing step.
pub fn verify_android_key_attestation_with_challenge_policy(
    leaf_der: &[u8],
    intermediate_ders: &[&[u8]],
    pinned_root_der: &[u8],
    expected_pubkey: &[u8],
    challenge_policy: AndroidChallengePolicy<'_>,
) -> Result<AndroidAttestationVerdict, AndroidAttestationError> {
    android(
        leaf_der,
        intermediate_ders,
        pinned_root_der,
        expected_pubkey,
        challenge_policy,
        &ChainInputs::default(),
    )
}

/// Every check of an Android Key Attestation under one root.
fn android(
    leaf_der: &[u8],
    intermediate_ders: &[&[u8]],
    pinned_root_der: &[u8],
    expected_pubkey: &[u8],
    challenge_policy: AndroidChallengePolicy<'_>,
    inputs: &ChainInputs<'_>,
) -> Result<AndroidAttestationVerdict, AndroidAttestationError> {
    // --- 1. leaf → intermediates → pinned root. ---
    // Every certificate above the leaf is a CA: a key the TEE attested is not
    // one, so its holder cannot sign a KeyDescription of its own choosing and
    // present the genuine chain above it.
    const NAMES: Names = ["leaf", "intermediate", "root"];
    let leaf = walk(
        leaf_der,
        intermediate_ders,
        pinned_root_der,
        NAMES,
        IssuerRule::RequireCa,
        inputs,
    )?
    .leaf;

    // --- 2. The KeyDescription. ---
    let ext = leaf
        .extensions()
        .iter()
        .find(|e| e.oid.to_id_string() == OID_ANDROID_KEY_ATTESTATION)
        .ok_or(AndroidAttestationError::NoKeyDescription)?;
    let (attestation_version, attestation_security_level, keymint_security_level, challenge) =
        parse_key_description(ext.value)?;

    // --- 3. The attested key IS the pinned key (anti-lift). ---
    if leaf.public_key().subject_public_key.data.as_ref() != expected_pubkey {
        return Err(AndroidAttestationError::AttestedKeyMismatch);
    }

    // --- 4. Per-enrollment binding, when the caller holds the value. ---
    // Android's challenge is a GENERATION-time value, so this is not liveness
    // either way; `GenerationOnly` declines the comparison rather than letting a
    // caller fabricate a value to satisfy it (CIRISVerify#293).
    let challenge_checked = match challenge_policy {
        AndroidChallengePolicy::Bound(expected) => {
            if challenge != expected {
                return Err(AndroidAttestationError::ChallengeMismatch);
            }
            true
        },
        AndroidChallengePolicy::GenerationOnly => false,
    };

    Ok(AndroidAttestationVerdict {
        attestation_security_level,
        keymint_security_level,
        attestation_version,
        challenge_checked,
    })
}

/// Verify an Android Key Attestation chain, resolving the root from a
/// **constrained** [`TrustAnchorStore`]
/// instead of taking a hand-pinned root (CIRISVerify#227).
///
/// Anchors are drawn from `(Purpose::KeyAttestation, environments::ANDROID_KEYSTORE)`
/// only, so a root admitted for TLS or for a different device class can never
/// satisfy this check — the containment a flat root list cannot express.
///
/// Succeeds if the chain roots at **any** admissible anchor (a vendor may
/// operate several, and roots rotate). Returns `Ok(None)` when the store holds
/// no anchor for this environment: that is **no hardware evidence**, not a
/// failure — callers must not turn it into a refusal (see the module docs).
///
/// # Errors
///
/// An [`AndroidAttestationError`] when anchors *were* available but none
/// validated the chain — the last failure is reported.
pub fn verify_android_key_attestation_with_store(
    store: &TrustAnchorStore,
    leaf_der: &[u8],
    intermediate_ders: &[&[u8]],
    expected_pubkey: &[u8],
    expected_challenge: &[u8],
) -> Result<Option<AndroidAttestationVerdict>, AndroidAttestationError> {
    verify_android_key_attestation_with_store_and_policy(
        store,
        leaf_der,
        intermediate_ders,
        expected_pubkey,
        AndroidChallengePolicy::Bound(expected_challenge),
    )
}

/// [`verify_android_key_attestation_with_store`] under an explicit
/// [`AndroidChallengePolicy`] (CIRISVerify#293) — the store-resolving twin of
/// [`verify_android_key_attestation_with_challenge_policy`].
///
/// # Errors
///
/// An [`AndroidAttestationError`] when anchors *were* available but none
/// validated the chain.
pub fn verify_android_key_attestation_with_store_and_policy(
    store: &TrustAnchorStore,
    leaf_der: &[u8],
    intermediate_ders: &[&[u8]],
    expected_pubkey: &[u8],
    challenge_policy: AndroidChallengePolicy<'_>,
) -> Result<Option<AndroidAttestationVerdict>, AndroidAttestationError> {
    verify_android_key_attestation_anchored(
        store,
        leaf_der,
        intermediate_ders,
        expected_pubkey,
        challenge_policy,
        &ChainInputs::default(),
    )
    .map(|found| found.map(|found| found.verdict))
}

/// [`verify_android_key_attestation_with_store_and_policy`] with what the
/// caller knows beyond the certificates: its clock and Google's list of revoked
/// ones. The result names the root the chain ends at.
///
/// # Errors
///
/// As there; an expired or a revoked certificate is
/// [`AndroidAttestationError::ChainInvalid`].
pub fn verify_android_key_attestation_anchored(
    store: &TrustAnchorStore,
    leaf_der: &[u8],
    intermediate_ders: &[&[u8]],
    expected_pubkey: &[u8],
    challenge_policy: AndroidChallengePolicy<'_>,
    inputs: &ChainInputs<'_>,
) -> Result<Option<Anchored<AndroidAttestationVerdict>>, AndroidAttestationError> {
    first_anchor(store, environments::ANDROID_KEYSTORE, inputs, |root| {
        android(
            leaf_der,
            intermediate_ders,
            root,
            expected_pubkey,
            challenge_policy,
            inputs,
        )
    })
}

// ===========================================================================
// Apple App Attest (CIRISVerify#199, the second device-attestation leg).
//
// Unlike Android/TPM this is a CBOR attestation object, not a bare X.509
// chain — it is WebAuthn-shaped with an Apple-specific `authData`.
//
// NOTE this validator is deliberately NOT platform-gated. App Attest
// verification is a RELYING-PARTY operation: the iOS device *produces* the
// attestation and whoever *receives* it verifies, typically a Linux server.
// Gating it to apple targets would ship the verifier where it is not needed
// and omit it where it is.
// ===========================================================================

/// Apple's `credCert` nonce extension OID — a DER SEQUENCE wrapping one OCTET
/// STRING that must equal the computed nonce.
pub const OID_APPLE_APP_ATTEST_NONCE: &str = "1.2.840.113635.100.8.2";

/// Which App Attest environment produced the attestation, read from the
/// `aaguid` in `authData`.
///
/// A **measurement**, not a pass/fail: a development attestation is honestly
/// reported rather than refused, and the caller decides whether it is
/// acceptable for its environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppAttestEnvironment {
    /// `appattest\0…` — a production attestation.
    Production,
    /// `appattestdevelop` — a development attestation.
    Development,
}

impl AppAttestEnvironment {
    /// The environment an `aaguid` names, if it names one.
    fn of_aaguid(aaguid: &[u8]) -> Option<Self> {
        match aaguid {
            b"appattest\0\0\0\0\0\0\0" => Some(Self::Production),
            b"appattestdevelop" => Some(Self::Development),
            _ => None,
        }
    }

    /// The `hardware_class` this environment corresponds to.
    #[must_use]
    pub const fn hardware_class(self) -> &'static str {
        match self {
            Self::Production => "Apple_AppAttest",
            Self::Development => "Apple_AppAttest_Development",
        }
    }
}

/// What an App Attest chain measured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppAttestVerdict {
    /// The attested key identifier — `sha256(credCert public key)`.
    pub key_id: Vec<u8>,
    /// Production vs development, from the `aaguid`.
    pub environment: AppAttestEnvironment,
    /// `signCount` from `authData`. MUST be 0 for an attestation (assertions
    /// increment it); surfaced so a caller can record the starting point.
    pub sign_count: u32,
    /// The attested public key (DER `SubjectPublicKeyInfo`) — the value a
    /// relying party stores to verify this device's later assertions.
    pub public_key_der: Vec<u8>,
}

impl AppAttestVerdict {
    /// The measured hardware class.
    #[must_use]
    pub const fn hardware_class(&self) -> &'static str {
        self.environment.hardware_class()
    }

    /// Does this measurement **refute** a claimed hardware class?
    ///
    /// Fires only on the over-claim: claiming a production Secure Enclave
    /// attestation when the chain measured a *development* one. Same asymmetry
    /// as [`AndroidAttestationVerdict::refutes`] — under-claims and non-Apple
    /// classes are never refuted.
    #[must_use]
    pub fn refutes(&self, claimed_class: &str) -> bool {
        claimed_class == AppAttestEnvironment::Production.hardware_class()
            && self.environment == AppAttestEnvironment::Development
    }
}

/// Why an App Attest object was **not** accepted. As with Android, this is
/// distinct from "no attestation was offered", which is not an error.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AppAttestError {
    /// The attestation object is not valid CBOR, or not the expected shape.
    MalformedObject {
        /// What failed.
        detail: String,
    },
    /// `fmt` is not `apple-appattest`.
    WrongFormat {
        /// The format found.
        fmt: String,
    },
    /// A certificate in `x5c` did not parse.
    CertParse {
        /// Which certificate.
        which: &'static str,
    },
    /// The chain does not link credCert -> intermediate -> pinned Apple root.
    ChainInvalid {
        /// Which link, and why.
        detail: String,
    },
    /// `authData` is shorter than the fields it must carry.
    AuthDataTruncated,
    /// `rpIdHash` != `sha256(app_id)` — the attestation is for a different app.
    AppIdMismatch,
    /// The credCert nonce extension is absent or malformed.
    NonceExtensionMissing,
    /// The nonce extension does not equal `sha256(authData || sha256(challenge))`
    /// — a stale or replayed attestation.
    NonceMismatch,
    /// `sha256(credCert pubkey)` != the key identifier the caller pinned — the
    /// anti-lift check.
    KeyIdMismatch,
    /// The `aaguid` names neither of Apple's two environments. Apple documents
    /// both values; what another one means is not known, so it is not read as
    /// production.
    UnknownEnvironment {
        /// The `aaguid` found, in hexadecimal.
        aaguid: String,
    },
    /// `signCount` was non-zero; a fresh attestation must start at 0.
    NonZeroSignCount {
        /// The count found.
        found: u32,
    },
}

impl std::fmt::Display for AppAttestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MalformedObject { detail } => write!(f, "malformed attestation object: {detail}"),
            Self::WrongFormat { fmt } => write!(f, "not apple-appattest (got {fmt})"),
            Self::CertParse { which } => write!(f, "certificate did not parse: {which}"),
            Self::ChainInvalid { detail } => write!(f, "attestation chain invalid: {detail}"),
            Self::AuthDataTruncated => write!(f, "authData truncated"),
            Self::AppIdMismatch => write!(f, "rpIdHash does not match the expected app id"),
            Self::NonceExtensionMissing => write!(f, "credCert nonce extension absent/malformed"),
            Self::NonceMismatch => write!(f, "attestation nonce mismatch (replay)"),
            Self::KeyIdMismatch => write!(f, "attested key is not the pinned key identifier"),
            Self::UnknownEnvironment { aaguid } => {
                write!(f, "no App Attest environment has the aaguid {aaguid}")
            },
            Self::NonZeroSignCount { found } => {
                write!(f, "attestation signCount must be 0, got {found}")
            },
        }
    }
}

impl std::error::Error for AppAttestError {}

/// Pull a named entry out of a CBOR map.
fn cbor_get<'a>(
    map: &'a [(ciborium::value::Value, ciborium::value::Value)],
    key: &str,
) -> Option<&'a ciborium::value::Value> {
    map.iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .map(|(_, v)| v)
}

/// Verify an Apple App Attest attestation object.
///
/// Implements Apple's published relying-party procedure:
///
/// 1. CBOR-decode; `fmt` MUST be `apple-appattest`.
/// 2. Walk `x5c` — credCert -> intermediate -> the caller-pinned **Apple App
///    Attest Root CA** (same caller-pins-the-root discipline as every other
///    validator here).
/// 3. `nonce = sha256(authData || sha256(challenge))`; the credCert extension
///    `1.2.840.113635.100.8.2` (a DER SEQUENCE wrapping one OCTET STRING) MUST
///    equal it — **anti-replay**.
/// 4. `sha256(credCert public key)` MUST equal `expected_key_id` — **anti-lift**,
///    the check without which a genuine attestation can be replayed under
///    someone else's key (#199 ask 3).
/// 5. `rpIdHash` MUST equal `sha256(app_id)` — the attestation is for *this*
///    app.
/// 6. `signCount` MUST be 0 for a fresh attestation.
///
/// The environment (production vs development) is **measured and returned**,
/// never enforced — use [`AppAttestVerdict::refutes`] to test a peer's claim
/// against it.
///
/// # Errors
///
/// An [`AppAttestError`] naming the first failing step.
pub fn verify_apple_app_attest(
    attestation_object_cbor: &[u8],
    challenge: &[u8],
    app_id: &str,
    expected_key_id: &[u8],
    pinned_root_der: &[u8],
) -> Result<AppAttestVerdict, AppAttestError> {
    apple(
        attestation_object_cbor,
        challenge,
        app_id,
        expected_key_id,
        pinned_root_der,
        &ChainInputs::default(),
    )
}

/// Every check of an App Attest object under one root.
fn apple(
    attestation_object_cbor: &[u8],
    challenge: &[u8],
    app_id: &str,
    expected_key_id: &[u8],
    pinned_root_der: &[u8],
    inputs: &ChainInputs<'_>,
) -> Result<AppAttestVerdict, AppAttestError> {
    use ciborium::value::Value as Cbor;
    use sha2::{Digest, Sha256};

    let malformed = |d: &str| AppAttestError::MalformedObject {
        detail: d.to_string(),
    };

    // --- 1. CBOR shape. ---
    let root: Cbor = ciborium::from_reader(attestation_object_cbor)
        .map_err(|e| malformed(&format!("cbor decode: {e}")))?;
    let top = root
        .as_map()
        .ok_or_else(|| malformed("top level not a map"))?;

    let fmt = cbor_get(top, "fmt")
        .and_then(Cbor::as_text)
        .ok_or_else(|| malformed("fmt missing"))?;
    if fmt != "apple-appattest" {
        return Err(AppAttestError::WrongFormat {
            fmt: fmt.to_string(),
        });
    }

    let auth_data = cbor_get(top, "authData")
        .and_then(Cbor::as_bytes)
        .ok_or_else(|| malformed("authData missing"))?;
    let att_stmt = cbor_get(top, "attStmt")
        .and_then(Cbor::as_map)
        .ok_or_else(|| malformed("attStmt missing"))?;
    let x5c = cbor_get(att_stmt, "x5c")
        .and_then(Cbor::as_array)
        .ok_or_else(|| malformed("x5c missing"))?;
    if x5c.is_empty() {
        return Err(malformed("x5c empty"));
    }

    // --- 2. Chain: credCert -> intermediates -> pinned Apple root. ---
    let ders: Vec<&[u8]> = x5c
        .iter()
        .map(|c| c.as_bytes().map(Vec::as_slice))
        .collect::<Option<_>>()
        .ok_or_else(|| malformed("x5c entry not a byte string"))?;

    const NAMES: Names = ["credCert", "intermediate", "root"];
    let cred_cert = walk(
        ders[0],
        &ders[1..],
        pinned_root_der,
        NAMES,
        IssuerRule::RequireCa,
        inputs,
    )?
    .leaf;

    // --- 3. Nonce (anti-replay). ---
    let client_data_hash = Sha256::digest(challenge);
    let mut n = Sha256::new();
    n.update(auth_data);
    n.update(client_data_hash);
    let nonce = n.finalize();

    let ext = cred_cert
        .extensions()
        .iter()
        .find(|e| e.oid.to_id_string() == OID_APPLE_APP_ATTEST_NONCE)
        .ok_or(AppAttestError::NonceExtensionMissing)?;
    // SEQUENCE { [1] { OCTET STRING } } — locate the 32-byte octet string.
    let embedded = ext
        .value
        .windows(nonce.len())
        .any(|w| w == nonce.as_slice());
    if !embedded {
        return Err(AppAttestError::NonceMismatch);
    }

    // --- 4. Attested key IS the pinned key identifier (anti-lift). ---
    let spki = cred_cert.public_key();
    let key_id = Sha256::digest(spki.subject_public_key.data.as_ref()).to_vec();
    if key_id != expected_key_id {
        return Err(AppAttestError::KeyIdMismatch);
    }

    // --- 5/6. authData: rpIdHash, flags, signCount, aaguid. ---
    // Layout: rpIdHash[32] | flags[1] | signCount[4] | aaguid[16] | …
    if auth_data.len() < 53 {
        return Err(AppAttestError::AuthDataTruncated);
    }
    if auth_data[..32] != Sha256::digest(app_id.as_bytes())[..] {
        return Err(AppAttestError::AppIdMismatch);
    }
    let sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    if sign_count != 0 {
        return Err(AppAttestError::NonZeroSignCount { found: sign_count });
    }
    let aaguid = &auth_data[37..53];
    let environment = AppAttestEnvironment::of_aaguid(aaguid).ok_or_else(|| {
        AppAttestError::UnknownEnvironment {
            aaguid: hex::encode(aaguid),
        }
    })?;

    Ok(AppAttestVerdict {
        key_id,
        environment,
        sign_count,
        public_key_der: spki.raw.to_vec(),
    })
}

/// Verify an App Attest object, resolving the Apple root from a **constrained**
/// [`TrustAnchorStore`].
///
/// Anchors come from `(Purpose::KeyAttestation, environments::APPLE_APP_ATTEST)`
/// only. Returns `Ok(None)` on a store miss — **no hardware evidence, not a
/// failure**.
///
/// # Errors
/// An [`AppAttestError`] when anchors were available but none validated.
pub fn verify_apple_app_attest_with_store(
    store: &TrustAnchorStore,
    attestation_object_cbor: &[u8],
    challenge: &[u8],
    app_id: &str,
    expected_key_id: &[u8],
) -> Result<Option<AppAttestVerdict>, AppAttestError> {
    verify_apple_app_attest_anchored(
        store,
        attestation_object_cbor,
        challenge,
        app_id,
        expected_key_id,
        &ChainInputs::default(),
    )
    .map(|found| found.map(|found| found.verdict))
}

/// [`verify_apple_app_attest_with_store`] with the caller's clock and a list of
/// revoked certificates. The result names the root the chain ends at.
///
/// Apple's certificate for a device's key may be short-lived: the time to give
/// is when the attestation was received.
///
/// # Errors
/// As there; an expired or a revoked certificate is
/// [`AppAttestError::ChainInvalid`].
pub fn verify_apple_app_attest_anchored(
    store: &TrustAnchorStore,
    attestation_object_cbor: &[u8],
    challenge: &[u8],
    app_id: &str,
    expected_key_id: &[u8],
    inputs: &ChainInputs<'_>,
) -> Result<Option<Anchored<AppAttestVerdict>>, AppAttestError> {
    first_anchor(store, environments::APPLE_APP_ATTEST, inputs, |root| {
        apple(
            attestation_object_cbor,
            challenge,
            app_id,
            expected_key_id,
            root,
            inputs,
        )
    })
}

// ===========================================================================
// TPM 2.0 Endorsement Key (CIRISVerify#199, the third and last device leg).
//
// The case the trust-anchor store was built for: the anchor is a vendor SET
// (Infineon / STMicroelectronics / Nuvoton / AMD / Intel / Qualcomm), not a
// single root, so `_with_store` tries every admissible anchor rather than
// threading six pinned-root parameters through a call site.
//
// An EK certificate is unlike the other two legs in one way worth stating: the
// EK is a *storage* key, not a signing key, and TPM identity lives in the
// SubjectAltName rather than the Subject (an EK cert commonly has an EMPTY
// subject). So the manufacturer/model/version are read from the TCG OIDs, and
// an implementation that keys off the CN finds nothing.
// ===========================================================================

/// TCG `tpmManufacturer` attribute OID, carried in the EK cert's SAN.
pub const OID_TCG_TPM_MANUFACTURER: &str = "2.23.133.2.1";
/// TCG `tpmModel` attribute OID.
pub const OID_TCG_TPM_MODEL: &str = "2.23.133.2.2";
/// TCG `tpmVersion` attribute OID.
pub const OID_TCG_TPM_VERSION: &str = "2.23.133.2.3";

/// What a TPM EK certificate measured.
///
/// **Measurements, not levels.** The fields say what the vendor asserts about
/// the part; whether that part is acceptable is consumer policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmEkVerdict {
    /// TCG `tpmManufacturer` (e.g. `id:49465800` = Infineon), when present.
    pub manufacturer: Option<String>,
    /// TCG `tpmModel`, when present.
    pub model: Option<String>,
    /// TCG `tpmVersion`, when present.
    pub firmware_version: Option<String>,
}

impl TpmEkVerdict {
    /// The measured hardware class.
    ///
    /// Deliberately **not** split into discrete-vs-firmware TPM: an EK
    /// certificate does not reliably carry that distinction, and inferring it
    /// from the manufacturer string would be a guess presented as a
    /// measurement. A consumer that needs `TpmDiscrete` vs `TpmFirmware` must
    /// get it from a source that actually states it.
    #[must_use]
    pub const fn hardware_class(&self) -> &'static str {
        "TPM_2_0"
    }
}

/// Why a TPM EK certificate was **not** accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TpmEkError {
    /// A certificate did not parse.
    CertParse {
        /// Which certificate.
        which: &'static str,
    },
    /// The chain does not link EK → intermediates → a pinned vendor root.
    ChainInvalid {
        /// Which link, and why.
        detail: String,
    },
    /// The certified public key is not the EK the caller pinned — the
    /// anti-lift check.
    EkKeyMismatch,
}

impl std::fmt::Display for TpmEkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CertParse { which } => write!(f, "certificate did not parse: {which}"),
            Self::ChainInvalid { detail } => write!(f, "EK chain invalid: {detail}"),
            Self::EkKeyMismatch => write!(f, "certified key is not the pinned endorsement key"),
        }
    }
}

impl std::error::Error for TpmEkError {}

/// Read the TCG manufacturer/model/version attributes out of an EK cert.
///
/// Byte-scan over the extension payloads rather than a full SAN
/// `directoryName` parse: the values are printable strings adjacent to their
/// OIDs, and this stays honest about being a best-effort *extraction*. These
/// fields are **descriptive only** — no admission decision keys off them, so a
/// miss degrades to `None` rather than to a wrong verdict.
fn tpm_identity_fields(cert: &X509Certificate) -> (Option<String>, Option<String>, Option<String>) {
    let mut out = (None, None, None);
    for ext in cert.extensions() {
        let raw = ext.value;
        for (oid, slot) in [
            (OID_TCG_TPM_MANUFACTURER, 0usize),
            (OID_TCG_TPM_MODEL, 1),
            (OID_TCG_TPM_VERSION, 2),
        ] {
            // The OID's DER encoding appears immediately before its value.
            let needle: Vec<u8> = oid
                .split('.')
                .map(|s| s.parse::<u8>().unwrap_or(0))
                .collect();
            if needle.len() < 3 {
                continue;
            }
            if let Some(pos) = raw.windows(3).position(|w| {
                w == [
                    needle[needle.len() - 3],
                    needle[needle.len() - 2],
                    needle[needle.len() - 1],
                ]
            }) {
                let tail = &raw[pos + 3..];
                if let Some(v) = printable_after(tail) {
                    match slot {
                        0 => out.0 = out.0.take().or(Some(v)),
                        1 => out.1 = out.1.take().or(Some(v)),
                        _ => out.2 = out.2.take().or(Some(v)),
                    }
                }
            }
        }
    }
    out
}

/// First printable-ASCII run of length ≥ 2 in `b`, as a `String`.
fn printable_after(b: &[u8]) -> Option<String> {
    let start = b.iter().position(|c| c.is_ascii_graphic())?;
    let end = b[start..]
        .iter()
        .position(|c| !c.is_ascii_graphic())
        .map_or(b.len(), |e| start + e);
    let s: String = String::from_utf8_lossy(&b[start..end]).into_owned();
    (s.len() >= 2).then_some(s)
}

/// Verify a TPM 2.0 EK certificate against a pinned vendor root.
///
/// 1. `ek_cert_der` is signed by `intermediate_ders[0]`, each intermediate by
///    the next, and the last by `pinned_vendor_root_der`.
/// 2. **The certified key IS `expected_ek_pubkey`** — anti-lift. Without it a
///    genuine vendor-issued EK certificate can be presented by a party that
///    does not hold that TPM (#199 ask 3).
///
/// There is no challenge/nonce here, and that is not an omission: an EK
/// certificate is a **long-lived vendor credential**, not a fresh attestation.
/// Freshness comes from a *quote* signed by an AK that the caller has bound to
/// this EK — a separate step, deliberately not conflated with certificate
/// validation.
///
/// # Errors
///
/// A [`TpmEkError`] naming the first failing step.
pub fn verify_tpm_ek_certificate(
    ek_cert_der: &[u8],
    intermediate_ders: &[&[u8]],
    pinned_vendor_root_der: &[u8],
    expected_ek_pubkey: &[u8],
) -> Result<TpmEkVerdict, TpmEkError> {
    tpm_ek(
        ek_cert_der,
        intermediate_ders,
        pinned_vendor_root_der,
        expected_ek_pubkey,
        &ChainInputs::default(),
    )
}

/// Every check of an EK certificate under one root.
fn tpm_ek(
    ek_cert_der: &[u8],
    intermediate_ders: &[&[u8]],
    pinned_vendor_root_der: &[u8],
    expected_ek_pubkey: &[u8],
    inputs: &ChainInputs<'_>,
) -> Result<TpmEkVerdict, TpmEkError> {
    const NAMES: Names = ["ek", "intermediate", "root"];
    let ek = walk(
        ek_cert_der,
        intermediate_ders,
        pinned_vendor_root_der,
        NAMES,
        IssuerRule::RequireCa,
        inputs,
    )?
    .leaf;

    if ek.public_key().subject_public_key.data.as_ref() != expected_ek_pubkey {
        return Err(TpmEkError::EkKeyMismatch);
    }

    let (manufacturer, model, firmware_version) = tpm_identity_fields(&ek);
    Ok(TpmEkVerdict {
        manufacturer,
        model,
        firmware_version,
    })
}

/// Verify a TPM EK certificate against the **vendor set** held in a
/// [`TrustAnchorStore`].
///
/// This is the case the store exists for: anchors resolve from
/// `(Purpose::KeyAttestation, environments::TPM_EK)` and **every** admissible
/// vendor anchor is tried, so adding a vendor is a store entry rather than a
/// code change.
///
/// Returns `Ok(None)` on a store miss — **no hardware evidence, not a
/// failure**.
///
/// # Errors
/// A [`TpmEkError`] when anchors were available but none validated the chain.
pub fn verify_tpm_ek_certificate_with_store(
    store: &TrustAnchorStore,
    ek_cert_der: &[u8],
    intermediate_ders: &[&[u8]],
    expected_ek_pubkey: &[u8],
) -> Result<Option<TpmEkVerdict>, TpmEkError> {
    verify_tpm_ek_certificate_anchored(
        store,
        ek_cert_der,
        intermediate_ders,
        expected_ek_pubkey,
        &ChainInputs::default(),
    )
    .map(|found| found.map(|found| found.verdict))
}

/// [`verify_tpm_ek_certificate_with_store`] with the caller's clock and a list
/// of revoked certificates. The result names the root the chain ends at, and so
/// how that root was come by: the vendor set is
/// [`CommunityAggregated`](crate::trust_anchor_store::AnchorProvenance::CommunityAggregated).
///
/// # Errors
/// As there; an expired or a revoked certificate is
/// [`TpmEkError::ChainInvalid`].
pub fn verify_tpm_ek_certificate_anchored(
    store: &TrustAnchorStore,
    ek_cert_der: &[u8],
    intermediate_ders: &[&[u8]],
    expected_ek_pubkey: &[u8],
    inputs: &ChainInputs<'_>,
) -> Result<Option<Anchored<TpmEkVerdict>>, TpmEkError> {
    first_anchor(store, environments::TPM_EK, inputs, |root| {
        tpm_ek(
            ek_cert_der,
            intermediate_ders,
            root,
            expected_ek_pubkey,
            inputs,
        )
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn security_levels_map_to_hardware_classes() {
        assert_eq!(
            AndroidSecurityLevel::StrongBox.hardware_class(),
            "Android_StrongBox"
        );
        assert_eq!(
            AndroidSecurityLevel::TrustedEnvironment.hardware_class(),
            "Android_TEE"
        );
        assert_eq!(
            AndroidSecurityLevel::Software.hardware_class(),
            "Android_Software"
        );
    }

    fn verdict(km: AndroidSecurityLevel) -> AndroidAttestationVerdict {
        AndroidAttestationVerdict {
            attestation_security_level: km,
            keymint_security_level: km,
            attestation_version: 4,
            challenge_checked: true,
        }
    }

    /// The refuter fires only on an OVER-claim. This is the whole asymmetry:
    /// hardware is a signal, so under-claiming and unknown classes are fine —
    /// claiming more custody than the chain measured is the lie.
    #[test]
    fn refutes_only_on_over_claim() {
        let tee = verdict(AndroidSecurityLevel::TrustedEnvironment);
        assert!(
            tee.refutes("Android_StrongBox"),
            "claiming StrongBox on a TEE key must be refuted"
        );
        assert!(!tee.refutes("Android_TEE"), "an exact claim is not refuted");
        assert!(
            !tee.refutes("Android_Software"),
            "under-claiming is not a lie"
        );
        assert!(
            !tee.refutes("YubiKey_5_FIPS"),
            "a non-Android class is out of this validator's scope"
        );
    }

    /// A software-held key is a valid measurement, not a failure: "hardware
    /// is a signal, not a requirement" in test form.
    #[test]
    fn software_level_is_a_measurement_not_a_failure() {
        let sw = verdict(AndroidSecurityLevel::Software);
        assert_eq!(sw.hardware_class(), "Android_Software");
        assert!(
            !sw.refutes("Android_Software"),
            "an honest software claim is never refuted"
        );
    }

    /// The custody token follows the level the chain measured, and StrongBox
    /// and TEE do not collapse to one token (CIRISVerify#296).
    #[test]
    fn custody_token_follows_the_measured_keymint_level() {
        for (level, class, token) in [
            (
                AndroidSecurityLevel::StrongBox,
                "Android_StrongBox",
                "android_strongbox",
            ),
            (
                AndroidSecurityLevel::TrustedEnvironment,
                "Android_TEE",
                "android_keystore",
            ),
            (
                AndroidSecurityLevel::Software,
                "Android_Software",
                "software_only",
            ),
        ] {
            let v = verdict(level);
            assert_eq!(v.custody_platform(), token, "{level:?}");
            assert_eq!(v.hardware_class(), class, "{level:?}");
        }
    }

    /// The KeyDescription parser against a hand-built DER matching the pinned
    /// ASN.1 prefix.
    #[test]
    fn parses_a_well_formed_key_description() {
        // SEQUENCE { INTEGER 4, ENUMERATED 2, INTEGER 300, ENUMERATED 2,
        //            OCTET STRING "nonce", OCTET STRING "" }
        let der: Vec<u8> = vec![
            0x30, 0x14, // SEQUENCE, len 20
            0x02, 0x01, 0x04, // INTEGER 4 (attestationVersion)
            0x0a, 0x01, 0x02, // ENUMERATED 2 (StrongBox)
            0x02, 0x02, 0x01, 0x2c, // INTEGER 300 (keyMintVersion)
            0x0a, 0x01, 0x02, // ENUMERATED 2 (StrongBox)
            0x04, 0x05, b'n', b'o', b'n', b'c', b'e', // OCTET STRING "nonce"
        ];
        let (version, att, km, challenge) = parse_key_description(&der).unwrap();
        assert_eq!(version, 4);
        assert_eq!(att, AndroidSecurityLevel::StrongBox);
        assert_eq!(km, AndroidSecurityLevel::StrongBox);
        assert_eq!(challenge, b"nonce");
    }

    #[test]
    fn malformed_key_description_fails_closed() {
        assert!(matches!(
            parse_key_description(&[0x30, 0x00]),
            Err(AndroidAttestationError::MalformedKeyDescription { .. })
        ));
        assert!(matches!(
            parse_key_description(b"not der at all"),
            Err(AndroidAttestationError::MalformedKeyDescription { .. })
        ));
    }

    /// An unknown SecurityLevel enum value must fail closed rather than being
    /// silently coerced to a level we recognize.
    #[test]
    fn unknown_security_level_fails_closed() {
        let der: Vec<u8> = vec![
            0x30, 0x10, 0x02, 0x01, 0x04, //
            0x0a, 0x01, 0x09, // ENUMERATED 9 — not a defined SecurityLevel
            0x02, 0x01, 0x01, //
            0x0a, 0x01, 0x02, //
            0x04, 0x03, b'a', b'b', b'c',
        ];
        assert!(matches!(
            parse_key_description(&der),
            Err(AndroidAttestationError::MalformedKeyDescription { .. })
        ));
    }

    #[test]
    fn garbage_certificates_fail_closed() {
        let err =
            verify_android_key_attestation(b"garbage", &[], b"garbage", &[], &[]).unwrap_err();
        assert_eq!(err, AndroidAttestationError::CertParse { which: "leaf" });
    }

    // =======================================================================
    // End-to-end chain tests over a MOCK Google root.
    //
    // The parser + refuter tests above exercise no certificate at all, so
    // without these the security-critical paths — the chain walk, the
    // anti-lift key binding, and the anti-replay challenge check — would ship
    // green and unproven. (#199 ask 3 is explicit: without the binding check
    // the walk "is theatre".) Artifacts here chain to a MOCK root and are
    // therefore inert against the real Google Hardware Attestation Root — they
    // cannot forge a real-gate pass, the same posture as the #219 mock Yubico
    // CA.
    // =======================================================================

    use rcgen::{
        CertificateParams, CustomExtension, DistinguishedName, DnType, KeyPair, PKCS_ED25519,
    };

    /// Raw 32-byte Ed25519 pubkey from an rcgen keypair's SPKI (trailing 32 B).
    fn raw_ed(kp: &KeyPair) -> Vec<u8> {
        let spki = kp.public_key_der();
        spki[spki.len() - 32..].to_vec()
    }

    fn params(cn: &str) -> CertificateParams {
        let mut p = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        p.distinguished_name = dn;
        p
    }

    /// DER for a `KeyDescription` carrying `km_level` + `challenge`.
    fn key_description(km_level: u8, challenge: &[u8]) -> Vec<u8> {
        let mut inner = vec![
            0x02, 0x01, 0x04, // attestationVersion 4
            0x0a, 0x01, km_level, // attestationSecurityLevel
            0x02, 0x01, 0x01, // keyMintVersion 1
            0x0a, 0x01, km_level, // keyMintSecurityLevel
        ];
        inner.push(0x04);
        inner.push(u8::try_from(challenge.len()).unwrap());
        inner.extend_from_slice(challenge);

        let mut der = vec![0x30, u8::try_from(inner.len()).unwrap()];
        der.extend_from_slice(&inner);
        der
    }

    /// `(leaf_der, root_der)` for a leaf attesting `leaf_kp` at `km_level`
    /// with `challenge`, signed directly by a mock root.
    fn mock_chain(leaf_kp: &KeyPair, km_level: u8, challenge: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let root_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let root = params("mock Google Hardware Attestation Root")
            .self_signed(&root_kp)
            .unwrap();

        let mut leaf_params = params("mock android key");
        leaf_params.custom_extensions = vec![CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 11129, 2, 1, 17],
            key_description(km_level, challenge),
        )];
        let leaf = leaf_params.signed_by(leaf_kp, &root, &root_kp).unwrap();

        (leaf.der().to_vec(), root.der().to_vec())
    }

    #[test]
    fn strongbox_chain_verifies_end_to_end() {
        let leaf_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let (leaf, root) = mock_chain(&leaf_kp, 2, b"challenge-1");

        let verdict =
            verify_android_key_attestation(&leaf, &[], &root, &raw_ed(&leaf_kp), b"challenge-1")
                .unwrap();

        assert_eq!(
            verdict.keymint_security_level,
            AndroidSecurityLevel::StrongBox
        );
        assert_eq!(verdict.hardware_class(), "Android_StrongBox");
        assert!(!verdict.refutes("Android_StrongBox"));
    }

    /// A key the TEE attested signs a leaf of its own, claiming StrongBox for a
    /// key that is in no hardware, and presents its genuine attestation as the
    /// issuer. An attested key's certificate is no CA, so it issues nothing.
    #[test]
    fn an_attested_key_cannot_issue_a_leaf() {
        let root_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let root = params("mock root").self_signed(&root_kp).unwrap();

        // The genuine attestation of the attacker's TEE key.
        let tee_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let mut tee = params("mock android key");
        tee.custom_extensions = vec![CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 11129, 2, 1, 17],
            key_description(1, b"challenge-1"),
        )];
        let tee = tee.signed_by(&tee_kp, &root, &root_kp).unwrap();
        verify_android_key_attestation(
            tee.der(),
            &[],
            root.der(),
            &raw_ed(&tee_kp),
            b"challenge-1",
        )
        .expect("the genuine chain verifies");

        // The forged leaf: StrongBox, for a software key.
        let software_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let mut forged = params("forged android key");
        forged.custom_extensions = vec![CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 11129, 2, 1, 17],
            key_description(2, b"challenge-1"),
        )];
        let forged = forged.signed_by(&software_kp, &tee, &tee_kp).unwrap();

        let err = verify_android_key_attestation(
            forged.der(),
            &[tee.der()],
            root.der(),
            &raw_ed(&software_kp),
            b"challenge-1",
        )
        .unwrap_err();
        assert!(
            matches!(&err, AndroidAttestationError::ChainInvalid { detail } if detail.contains("not a CA")),
            "{err:?}"
        );
    }

    /// A chain through a CA intermediate verifies, and the same chain is
    /// refused when the intermediate's path length does not admit it.
    #[test]
    fn a_ca_intermediate_issues_within_its_path_length() {
        use rcgen::{BasicConstraints, IsCa};

        let root_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let root = params("mock root").self_signed(&root_kp).unwrap();
        let upper_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let mut upper = params("mock upper CA");
        upper.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        let upper = upper.signed_by(&upper_kp, &root, &root_kp).unwrap();
        let batch_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let mut batch = params("mock batch CA");
        batch.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        let batch_under_root = batch.clone().signed_by(&batch_kp, &root, &root_kp).unwrap();
        let batch_under_upper = batch.signed_by(&batch_kp, &upper, &upper_kp).unwrap();

        let leaf_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let mut leaf = params("mock android key");
        leaf.custom_extensions = vec![CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 11129, 2, 1, 17],
            key_description(2, b"challenge-1"),
        )];
        let leaf = leaf
            .signed_by(&leaf_kp, &batch_under_root, &batch_kp)
            .unwrap();

        let verdict = verify_android_key_attestation(
            leaf.der(),
            &[batch_under_root.der()],
            root.der(),
            &raw_ed(&leaf_kp),
            b"challenge-1",
        )
        .expect("leaf, CA intermediate, root");
        assert_eq!(
            verdict.keymint_security_level,
            AndroidSecurityLevel::StrongBox
        );

        // `upper` admits no CA below it, and `batch` is one.
        let err = verify_android_key_attestation(
            leaf.der(),
            &[batch_under_upper.der(), upper.der()],
            root.der(),
            &raw_ed(&leaf_kp),
            b"challenge-1",
        )
        .unwrap_err();
        assert!(
            matches!(&err, AndroidAttestationError::ChainInvalid { detail } if detail.contains("admits 0")),
            "{err:?}"
        );
    }

    /// The anti-LIFT check: a genuine chain replayed under a different key must
    /// be refused. Without this the whole walk proves nothing about *who* is
    /// presenting.
    #[test]
    fn lifted_attestation_under_another_key_is_refused() {
        let leaf_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let (leaf, root) = mock_chain(&leaf_kp, 2, b"challenge-1");
        let attacker = raw_ed(&KeyPair::generate_for(&PKCS_ED25519).unwrap());

        let err = verify_android_key_attestation(&leaf, &[], &root, &attacker, b"challenge-1")
            .unwrap_err();
        assert_eq!(err, AndroidAttestationError::AttestedKeyMismatch);
    }

    /// The anti-REPLAY check: a genuine attestation for a stale challenge must
    /// be refused.
    #[test]
    fn stale_challenge_is_refused() {
        let leaf_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let (leaf, root) = mock_chain(&leaf_kp, 2, b"challenge-1");

        let err = verify_android_key_attestation(
            &leaf,
            &[],
            &root,
            &raw_ed(&leaf_kp),
            b"a-different-challenge",
        )
        .unwrap_err();
        assert_eq!(err, AndroidAttestationError::ChallengeMismatch);
    }

    /// CIRISVerify#293: `GenerationOnly` admits a chain whose challenge the
    /// caller cannot supply, and says so in the verdict.
    #[test]
    fn generation_only_admits_without_a_challenge_and_reports_it() {
        let leaf_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let (leaf, root) = mock_chain(&leaf_kp, 2, b"a-challenge-the-host-never-recorded");

        let verdict = verify_android_key_attestation_with_challenge_policy(
            &leaf,
            &[],
            &root,
            &raw_ed(&leaf_kp),
            AndroidChallengePolicy::GenerationOnly,
        )
        .unwrap();

        assert_eq!(
            verdict.keymint_security_level,
            AndroidSecurityLevel::StrongBox,
            "the measurement is unaffected by the challenge policy"
        );
        assert!(
            !verdict.challenge_checked,
            "the verdict MUST NOT claim a check it did not perform"
        );

        // And the bound path still reports the stronger fact.
        let bound = verify_android_key_attestation_with_challenge_policy(
            &leaf,
            &[],
            &root,
            &raw_ed(&leaf_kp),
            AndroidChallengePolicy::Bound(b"a-challenge-the-host-never-recorded"),
        )
        .unwrap();
        assert!(bound.challenge_checked);
    }

    /// The property that makes `GenerationOnly` admissible at all: dropping the
    /// challenge does **not** drop anti-lift. A genuine attestation presented
    /// under someone else's key is still refused, so the arm cannot be used to
    /// launder another device's evidence onto an attacker's key.
    ///
    /// If this ever passes, `GenerationOnly` is unsafe and must be withdrawn.
    #[test]
    fn generation_only_still_refuses_a_lifted_key() {
        let leaf_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let (leaf, root) = mock_chain(&leaf_kp, 2, b"challenge-1");
        let attacker = raw_ed(&KeyPair::generate_for(&PKCS_ED25519).unwrap());

        let err = verify_android_key_attestation_with_challenge_policy(
            &leaf,
            &[],
            &root,
            &attacker,
            AndroidChallengePolicy::GenerationOnly,
        )
        .unwrap_err();
        assert_eq!(err, AndroidAttestationError::AttestedKeyMismatch);
    }

    /// `GenerationOnly` is a challenge decision, not a chain decision: a foreign
    /// root is still refused.
    #[test]
    fn generation_only_still_requires_the_pinned_root() {
        let leaf_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let (leaf, _root) = mock_chain(&leaf_kp, 2, b"challenge-1");
        let other_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let (_other_leaf, foreign_root) = mock_chain(&other_kp, 2, b"challenge-1");

        assert!(verify_android_key_attestation_with_challenge_policy(
            &leaf,
            &[],
            &foreign_root,
            &raw_ed(&leaf_kp),
            AndroidChallengePolicy::GenerationOnly,
        )
        .is_err());
    }

    /// A chain that does not root at the caller's pinned root is refused — the
    /// attacker-mints-their-own-CA case.
    #[test]
    fn chain_under_a_foreign_root_is_refused() {
        let leaf_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let (leaf, _real_root) = mock_chain(&leaf_kp, 2, b"challenge-1");

        let other_root_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let other_root = params("attacker root").self_signed(&other_root_kp).unwrap();

        let err = verify_android_key_attestation(
            &leaf,
            &[],
            other_root.der(),
            &raw_ed(&leaf_kp),
            b"challenge-1",
        )
        .unwrap_err();
        assert!(matches!(err, AndroidAttestationError::ChainInvalid { .. }));
    }

    /// A genuine TEE key claiming StrongBox is REFUTED — the over-claim
    /// falsifier, driven end-to-end off a real parsed chain rather than a
    /// hand-built verdict.
    #[test]
    fn tee_chain_refutes_a_strongbox_claim() {
        let leaf_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let (leaf, root) = mock_chain(&leaf_kp, 1, b"challenge-1");

        let verdict =
            verify_android_key_attestation(&leaf, &[], &root, &raw_ed(&leaf_kp), b"challenge-1")
                .unwrap();

        assert_eq!(verdict.hardware_class(), "Android_TEE");
        assert!(verdict.refutes("Android_StrongBox"));
        assert!(!verdict.refutes("Android_TEE"));
    }

    // --- store-resolved path (#227) ---

    /// The store-resolved entry point verifies against an anchor drawn from
    /// the correct (purpose, environment) slot.
    #[test]
    fn store_resolved_verification_succeeds() {
        use crate::trust_anchor_store::{environments, single, Purpose, TrustAnchorStore};

        let leaf_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let (leaf, root) = mock_chain(&leaf_kp, 2, b"challenge-1");
        let store = TrustAnchorStore::new().with_store(single(
            environments::ANDROID_KEYSTORE,
            Purpose::KeyAttestation,
            vec![root],
        ));

        let verdict = verify_android_key_attestation_with_store(
            &store,
            &leaf,
            &[],
            &raw_ed(&leaf_kp),
            b"challenge-1",
        )
        .unwrap()
        .expect("anchor present");
        assert_eq!(verdict.hardware_class(), "Android_StrongBox");
    }

    /// An empty store is "no hardware evidence" — `Ok(None)`, NOT an error.
    /// Hardware is a signal, not a requirement.
    #[test]
    fn empty_store_is_no_evidence_not_a_failure() {
        use crate::trust_anchor_store::TrustAnchorStore;

        let leaf_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let (leaf, _root) = mock_chain(&leaf_kp, 2, b"challenge-1");

        let out = verify_android_key_attestation_with_store(
            &TrustAnchorStore::new(),
            &leaf,
            &[],
            &raw_ed(&leaf_kp),
            b"challenge-1",
        )
        .unwrap();
        assert!(out.is_none(), "a store miss must not be an error");
    }

    /// The containment property, end-to-end: the SAME root filed under a
    /// different environment does not satisfy an Android lookup.
    #[test]
    fn anchor_filed_under_another_environment_does_not_apply() {
        use crate::trust_anchor_store::{environments, single, Purpose, TrustAnchorStore};

        let leaf_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let (leaf, root) = mock_chain(&leaf_kp, 2, b"challenge-1");
        let store = TrustAnchorStore::new().with_store(single(
            environments::YUBIKEY_PIV, // right root, WRONG environment
            Purpose::KeyAttestation,
            vec![root],
        ));

        let out = verify_android_key_attestation_with_store(
            &store,
            &leaf,
            &[],
            &raw_ed(&leaf_kp),
            b"challenge-1",
        )
        .unwrap();
        assert!(
            out.is_none(),
            "an anchor scoped to another environment must not be reachable here"
        );
    }

    // =======================================================================
    // Apple App Attest — mock-Apple-root end-to-end.
    //
    // Same posture as the Android mock: artifacts chain to a MOCK root, so they
    // are inert against the real Apple App Attestation Root CA.
    // =======================================================================

    /// `rpIdHash | flags | signCount | aaguid | credIdLen | credId`
    fn app_attest_auth_data(app_id: &str, sign_count: u32, aaguid: &[u8; 16]) -> Vec<u8> {
        use sha2::{Digest, Sha256};
        let mut d = Vec::new();
        d.extend_from_slice(&Sha256::digest(app_id.as_bytes()));
        d.push(0x40); // flags: attested-credential-data present
        d.extend_from_slice(&sign_count.to_be_bytes());
        d.extend_from_slice(aaguid);
        d.extend_from_slice(&0u16.to_be_bytes());
        d
    }

    /// Build a mock App Attest object. Returns `(cbor, root_der, key_id)`.
    pub(crate) fn mock_app_attest(
        app_id: &str,
        challenge: &[u8],
        aaguid: &[u8; 16],
        sign_count: u32,
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        use sha2::{Digest, Sha256};

        let auth_data = app_attest_auth_data(app_id, sign_count, aaguid);

        // nonce = sha256(authData || sha256(challenge))
        let mut n = Sha256::new();
        n.update(&auth_data);
        n.update(Sha256::digest(challenge));
        let nonce = n.finalize().to_vec();

        let root_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let root = params("mock Apple App Attestation Root CA")
            .self_signed(&root_kp)
            .unwrap();

        let cred_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let mut cred_params = params("mock credCert");
        // Apple wraps the nonce in a DER SEQUENCE; the verifier locates the
        // 32-byte octet string within the extension value.
        let mut ext = vec![0x30, u8::try_from(nonce.len() + 2).unwrap(), 0x04];
        ext.push(u8::try_from(nonce.len()).unwrap());
        ext.extend_from_slice(&nonce);
        cred_params.custom_extensions = vec![CustomExtension::from_oid_content(
            &[1, 2, 840, 113635, 100, 8, 2],
            ext,
        )];
        let cred = cred_params.signed_by(&cred_kp, &root, &root_kp).unwrap();

        let key_id = Sha256::digest(raw_ed(&cred_kp)).to_vec();

        use ciborium::value::Value as Cbor;
        let obj = Cbor::Map(vec![
            (
                Cbor::Text("fmt".into()),
                Cbor::Text("apple-appattest".into()),
            ),
            (
                Cbor::Text("attStmt".into()),
                Cbor::Map(vec![(
                    Cbor::Text("x5c".into()),
                    Cbor::Array(vec![Cbor::Bytes(cred.der().to_vec())]),
                )]),
            ),
            (Cbor::Text("authData".into()), Cbor::Bytes(auth_data)),
        ]);
        let mut cbor = Vec::new();
        ciborium::into_writer(&obj, &mut cbor).unwrap();

        (cbor, root.der().to_vec(), key_id)
    }

    pub(crate) const PROD_AAGUID: &[u8; 16] = b"appattest\0\0\0\0\0\0\0";
    pub(crate) const DEV_AAGUID: &[u8; 16] = b"appattestdevelop";

    #[test]
    fn app_attest_production_object_verifies() {
        let app = "TEAMID1234.ai.ciris.agent";
        let (cbor, root, key_id) = mock_app_attest(app, b"chal-1", PROD_AAGUID, 0);

        let v = verify_apple_app_attest(&cbor, b"chal-1", app, &key_id, &root).unwrap();
        assert_eq!(v.environment, AppAttestEnvironment::Production);
        assert_eq!(v.hardware_class(), "Apple_AppAttest");
        assert_eq!(v.sign_count, 0);
        assert!(!v.public_key_der.is_empty());
    }

    /// Anti-LIFT: a genuine object replayed under another key identifier.
    #[test]
    fn app_attest_lifted_key_identifier_is_refused() {
        let app = "TEAMID1234.ai.ciris.agent";
        let (cbor, root, _) = mock_app_attest(app, b"chal-1", PROD_AAGUID, 0);
        let err = verify_apple_app_attest(&cbor, b"chal-1", app, &[9u8; 32], &root).unwrap_err();
        assert_eq!(err, AppAttestError::KeyIdMismatch);
    }

    /// Anti-REPLAY: the nonce binds authData to the issued challenge.
    #[test]
    fn app_attest_stale_challenge_is_refused() {
        let app = "TEAMID1234.ai.ciris.agent";
        let (cbor, root, key_id) = mock_app_attest(app, b"chal-1", PROD_AAGUID, 0);
        let err = verify_apple_app_attest(&cbor, b"other-chal", app, &key_id, &root).unwrap_err();
        assert_eq!(err, AppAttestError::NonceMismatch);
    }

    /// The attestation must be for THIS app.
    #[test]
    fn app_attest_wrong_app_id_is_refused() {
        let app = "TEAMID1234.ai.ciris.agent";
        let (cbor, root, key_id) = mock_app_attest(app, b"chal-1", PROD_AAGUID, 0);
        let err =
            verify_apple_app_attest(&cbor, b"chal-1", "OTHER.app.id", &key_id, &root).unwrap_err();
        assert_eq!(err, AppAttestError::AppIdMismatch);
    }

    #[test]
    fn app_attest_foreign_root_is_refused() {
        let app = "TEAMID1234.ai.ciris.agent";
        let (cbor, _root, key_id) = mock_app_attest(app, b"chal-1", PROD_AAGUID, 0);
        let other_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let other = params("attacker root").self_signed(&other_kp).unwrap();
        let err = verify_apple_app_attest(&cbor, b"chal-1", app, &key_id, other.der()).unwrap_err();
        assert!(matches!(err, AppAttestError::ChainInvalid { .. }));
    }

    /// A development attestation is a valid MEASUREMENT — reported, not refused
    /// — but it REFUTES a production claim.
    #[test]
    fn app_attest_development_measures_and_refutes_a_production_claim() {
        let app = "TEAMID1234.ai.ciris.agent";
        let (cbor, root, key_id) = mock_app_attest(app, b"chal-1", DEV_AAGUID, 0);

        let v = verify_apple_app_attest(&cbor, b"chal-1", app, &key_id, &root)
            .expect("a development attestation is not an error");
        assert_eq!(v.environment, AppAttestEnvironment::Development);
        assert!(v.refutes("Apple_AppAttest"), "over-claim must be refuted");
        assert!(!v.refutes("Apple_AppAttest_Development"));
    }

    /// Only Apple's two values name an environment.
    #[test]
    fn app_attest_unknown_environment_is_refused() {
        let app = "TEAMID1234.ai.ciris.agent";
        for aaguid in [b"appattest\0\0\0\0\0\0\x01", b"appattestsandbox", &[0; 16]] {
            let (cbor, root, key_id) = mock_app_attest(app, b"chal-1", aaguid, 0);
            assert_eq!(
                verify_apple_app_attest(&cbor, b"chal-1", app, &key_id, &root),
                Err(AppAttestError::UnknownEnvironment {
                    aaguid: hex::encode(aaguid)
                })
            );
        }
    }

    #[test]
    fn app_attest_nonzero_sign_count_is_refused() {
        let app = "TEAMID1234.ai.ciris.agent";
        let (cbor, root, key_id) = mock_app_attest(app, b"chal-1", PROD_AAGUID, 7);
        let err = verify_apple_app_attest(&cbor, b"chal-1", app, &key_id, &root).unwrap_err();
        assert_eq!(err, AppAttestError::NonZeroSignCount { found: 7 });
    }

    #[test]
    fn app_attest_wrong_format_is_refused() {
        use ciborium::value::Value as Cbor;
        let obj = Cbor::Map(vec![(
            Cbor::Text("fmt".into()),
            Cbor::Text("packed".into()),
        )]);
        let mut cbor = Vec::new();
        ciborium::into_writer(&obj, &mut cbor).unwrap();
        let err = verify_apple_app_attest(&cbor, b"c", "a", &[], b"r").unwrap_err();
        assert!(matches!(err, AppAttestError::WrongFormat { .. }));
    }

    /// Store-resolved: an empty store is "no hardware evidence", not an error.
    #[test]
    fn app_attest_empty_store_is_no_evidence() {
        use crate::trust_anchor_store::TrustAnchorStore;
        let app = "TEAMID1234.ai.ciris.agent";
        let (cbor, _root, key_id) = mock_app_attest(app, b"chal-1", PROD_AAGUID, 0);
        let out = verify_apple_app_attest_with_store(
            &TrustAnchorStore::new(),
            &cbor,
            b"chal-1",
            app,
            &key_id,
        )
        .unwrap();
        assert!(out.is_none());
    }

    // =======================================================================
    // TPM 2.0 EK — the vendor-SET case.
    // =======================================================================

    /// `(ek_der, root_der)` for an EK cert issued under a mock vendor root.
    fn mock_ek(vendor: &str, ek_kp: &KeyPair) -> (Vec<u8>, Vec<u8>) {
        let root_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let root = params(&format!("mock {vendor} TPM Root CA"))
            .self_signed(&root_kp)
            .unwrap();
        // EK certs commonly carry an EMPTY subject; identity lives in the SAN.
        let ek = params("").signed_by(ek_kp, &root, &root_kp).unwrap();
        (ek.der().to_vec(), root.der().to_vec())
    }

    #[test]
    fn tpm_ek_chain_verifies_against_its_vendor_root() {
        let ek_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let (ek, root) = mock_ek("Infineon", &ek_kp);
        let v = verify_tpm_ek_certificate(&ek, &[], &root, &raw_ed(&ek_kp)).unwrap();
        assert_eq!(v.hardware_class(), "TPM_2_0");
    }

    /// An EK certificate under an intermediate that is no CA is refused, and
    /// under one that is a CA it verifies.
    #[test]
    fn tpm_ek_intermediate_must_be_a_ca() {
        use rcgen::{BasicConstraints, IsCa};

        let root_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let root = params("mock TPM Root CA").self_signed(&root_kp).unwrap();
        let mid_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let ek_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();

        let plain = params("mock TPM intermediate")
            .signed_by(&mid_kp, &root, &root_kp)
            .unwrap();
        let ek = params("").signed_by(&ek_kp, &plain, &mid_kp).unwrap();
        let err = verify_tpm_ek_certificate(ek.der(), &[plain.der()], root.der(), &raw_ed(&ek_kp))
            .unwrap_err();
        assert!(
            matches!(&err, TpmEkError::ChainInvalid { detail } if detail.contains("not a CA")),
            "{err:?}"
        );

        let mut ca = params("mock TPM intermediate");
        ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        let ca = ca.signed_by(&mid_kp, &root, &root_kp).unwrap();
        let ek = params("").signed_by(&ek_kp, &ca, &mid_kp).unwrap();
        verify_tpm_ek_certificate(ek.der(), &[ca.der()], root.der(), &raw_ed(&ek_kp))
            .expect("an EK under a CA intermediate verifies");
    }

    /// Anti-LIFT: a genuine vendor-issued EK cert presented by a party that
    /// does not hold that TPM.
    #[test]
    fn tpm_ek_lifted_certificate_is_refused() {
        let ek_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let (ek, root) = mock_ek("STMicro", &ek_kp);
        let other = raw_ed(&KeyPair::generate_for(&PKCS_ED25519).unwrap());
        assert_eq!(
            verify_tpm_ek_certificate(&ek, &[], &root, &other).unwrap_err(),
            TpmEkError::EkKeyMismatch
        );
    }

    #[test]
    fn tpm_ek_foreign_root_is_refused() {
        let ek_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let (ek, _root) = mock_ek("Nuvoton", &ek_kp);
        let (_other_ek, other_root) =
            mock_ek("Attacker", &KeyPair::generate_for(&PKCS_ED25519).unwrap());
        assert!(matches!(
            verify_tpm_ek_certificate(&ek, &[], &other_root, &raw_ed(&ek_kp)).unwrap_err(),
            TpmEkError::ChainInvalid { .. }
        ));
    }

    /// **The reason the store exists.** Six vendor roots ride one environment,
    /// and an EK from any of them validates without the caller knowing which
    /// vendor made the part — a single pinned-root parameter cannot express
    /// this.
    #[test]
    fn tpm_ek_resolves_against_a_six_vendor_set() {
        use crate::trust_anchor_store::{environments, single, Purpose, TrustAnchorStore};

        let vendors = ["Infineon", "STMicro", "Nuvoton", "AMD", "Intel", "Qualcomm"];
        let mut roots = Vec::new();
        let mut eks = Vec::new();
        for v in vendors {
            let kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
            let (ek, root) = mock_ek(v, &kp);
            roots.push(root);
            eks.push((ek, kp));
        }
        let store = TrustAnchorStore::new().with_store(single(
            environments::TPM_EK,
            Purpose::KeyAttestation,
            roots,
        ));

        // Every vendor's EK validates against the same store.
        for (ek, kp) in &eks {
            let v = verify_tpm_ek_certificate_with_store(&store, ek, &[], &raw_ed(kp))
                .unwrap()
                .expect("a vendor anchor must be admissible");
            assert_eq!(v.hardware_class(), "TPM_2_0");
        }

        // An EK from a vendor NOT in the set is refused.
        let stranger_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let (stranger_ek, _) = mock_ek("Unlisted", &stranger_kp);
        assert!(verify_tpm_ek_certificate_with_store(
            &store,
            &stranger_ek,
            &[],
            &raw_ed(&stranger_kp)
        )
        .is_err());
    }

    /// An empty TPM slot is "no hardware evidence", not a failure.
    #[test]
    fn the_result_names_the_root_and_what_was_asked() {
        use crate::trust_anchor_store::{
            AnchorProvenance, CasAndTas, ConciseTaStore, EnvironmentGroup, TrustAnchor,
        };
        use sha2::{Digest, Sha256};
        let root = |byte: u8, provenance| TrustAnchor::x509_with_provenance(vec![byte], provenance);
        let store = TrustAnchorStore::new().with_store(ConciseTaStore {
            store_identity: None,
            environments: vec![EnvironmentGroup::named("env")],
            purposes: vec![Purpose::KeyAttestation],
            keys: CasAndTas {
                tas: vec![
                    root(1, AnchorProvenance::VendorOfficial),
                    root(2, AnchorProvenance::CommunityAggregated),
                ],
                cas: Vec::new(),
            },
        });
        let second = |der: &[u8]| if der == [2] { Ok("seen") } else { Err(der[0]) };
        let inputs = ChainInputs {
            now_unix_secs: Some(1),
            revoked: None,
        };
        let found = first_anchor(&store, "env", &inputs, second)
            .unwrap()
            .unwrap();
        assert_eq!(found.verdict, "seen");
        assert_eq!(found.root_provenance, AnchorProvenance::CommunityAggregated);
        assert_eq!(found.root_sha256, <[u8; 32]>::from(Sha256::digest([2])));
        assert!(found.dates_checked && !found.revocation_checked);

        let none = |der: &[u8]| Err::<(), _>(der[0]);
        assert_eq!(first_anchor(&store, "env", &inputs, none), Err(2));
        assert_eq!(first_anchor(&store, "other", &inputs, none), Ok(None));
    }

    /// Each of the three names the root its chain ends at, and refuses by the
    /// caller's clock and by its list.
    #[test]
    fn the_anchored_checks_read_the_clock_and_the_list() {
        use crate::attestation_chain::RevokedSerials;
        use crate::trust_anchor_store::{single, AnchorProvenance};

        let app = "TEAMID1234.ai.ciris.agent";
        let (android_kp, ek_kp) = (
            KeyPair::generate_for(&PKCS_ED25519).unwrap(),
            KeyPair::generate_for(&PKCS_ED25519).unwrap(),
        );
        let (android_leaf, android_root) = mock_chain(&android_kp, 2, b"c");
        let (object, apple_root, key_id) = mock_app_attest(app, b"c", PROD_AAGUID, 0);
        let (ek, tpm_root) = mock_ek("Infineon", &ek_kp);
        let store = [
            (environments::ANDROID_KEYSTORE, &android_root),
            (environments::APPLE_APP_ATTEST, &apple_root),
            (environments::TPM_EK, &tpm_root),
        ]
        .into_iter()
        .fold(TrustAnchorStore::new(), |store, (env, root)| {
            store.with_store(single(env, Purpose::KeyAttestation, vec![root.clone()]))
        });
        // The root and the two facts of each that passed; the text of each that did not.
        type Seen = Result<([u8; 32], AnchorProvenance, bool, bool), String>;
        fn seen<V, E: std::fmt::Display>(found: Result<Option<Anchored<V>>, E>) -> Seen {
            found.map_err(|e| e.to_string()).map(|found| {
                let f = found.expect("the store holds a root");
                (
                    f.root_sha256,
                    f.root_provenance,
                    f.dates_checked,
                    f.revocation_checked,
                )
            })
        }
        let all = |inputs: &ChainInputs<'_>| {
            [
                seen(verify_android_key_attestation_anchored(
                    &store,
                    &android_leaf,
                    &[],
                    &raw_ed(&android_kp),
                    AndroidChallengePolicy::Bound(b"c"),
                    inputs,
                )),
                seen(verify_apple_app_attest_anchored(
                    &store, &object, b"c", app, &key_id, inputs,
                )),
                seen(verify_tpm_ek_certificate_anchored(
                    &store,
                    &ek,
                    &[],
                    &raw_ed(&ek_kp),
                    inputs,
                )),
            ]
        };
        let root_ids = [&android_root, &apple_root, &tpm_root].map(|root| {
            use sha2::{Digest, Sha256};
            <[u8; 32]>::from(Sha256::digest(root))
        });
        let passed = |dates, revocation| {
            root_ids.map(|id| Ok((id, AnchorProvenance::CallerSupplied, dates, revocation)))
        };
        let none = RevokedSerials::default();
        let at = |now, revoked| ChainInputs {
            now_unix_secs: Some(now),
            revoked,
        };
        assert_eq!(all(&ChainInputs::default()), passed(false, false));
        // rcgen's certificates run from 1975 to 4096.
        assert_eq!(all(&at(1_800_000_000, Some(&none))), passed(true, true));
        for refused in all(&at(0, None)) {
            assert!(refused
                .unwrap_err()
                .ends_with("certificate 0 is not valid yet"));
        }
        // rcgen draws a serial of its own for each certificate.
        let serial = |der: &[u8]| {
            let (_, cert) = X509Certificate::from_der(der).unwrap();
            cert.serial.to_string()
        };
        let list = RevokedSerials::new([serial(&android_leaf), serial(&ek)]).unwrap();
        let [android, apple, tpm] = all(&at(1_800_000_000, Some(&list)));
        assert!(android.unwrap_err().ends_with("certificate 0 is revoked"));
        assert!(apple.is_ok());
        assert!(tpm.unwrap_err().ends_with("certificate 0 is revoked"));
    }

    #[test]
    fn tpm_ek_empty_store_is_no_evidence() {
        use crate::trust_anchor_store::TrustAnchorStore;
        let kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let (ek, _root) = mock_ek("Infineon", &kp);
        assert!(verify_tpm_ek_certificate_with_store(
            &TrustAnchorStore::new(),
            &ek,
            &[],
            &raw_ed(&kp)
        )
        .unwrap()
        .is_none());
    }

    /// Containment across the populated store: the Yubico anchor must not be
    /// reachable as a TPM vendor root.
    ///
    /// Asserted by **fingerprint identity, not emptiness**. The earlier form
    /// checked that the TPM slot was empty, which was only true while TPM was
    /// unpopulated — the exact shape of a test that silently stops testing
    /// anything. Now that 40 vendor roots are baked there, the question is
    /// whether *this specific anchor* leaked into that set.
    #[test]
    fn baked_store_does_not_expose_yubico_as_a_tpm_anchor() {
        use crate::trust_anchor_store::{baked, environments, Purpose};
        use sha2::{Digest, Sha256};

        let s = baked::default_store();
        let tpm = s.resolve_x509(Purpose::KeyAttestation, environments::TPM_EK);
        assert!(
            !tpm.is_empty(),
            "TPM anchors are baked; this test needs them"
        );

        let yubico = hex::encode(Sha256::digest(
            baked::yubico_attestation_root().expect("baked root must load"),
        ));
        for der in tpm {
            assert_ne!(
                hex::encode(Sha256::digest(der)),
                yubico,
                "the Yubico PIV root is reachable as a TPM vendor anchor"
            );
        }
    }

    /// A leaf with no KeyDescription is refused rather than silently treated as
    /// software-held.
    #[test]
    fn leaf_without_key_description_is_refused() {
        let leaf_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let root_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let root = params("mock root").self_signed(&root_kp).unwrap();
        let leaf = params("no ext")
            .signed_by(&leaf_kp, &root, &root_kp)
            .unwrap();

        let err = verify_android_key_attestation(
            leaf.der(),
            &[],
            root.der(),
            &raw_ed(&leaf_kp),
            b"challenge-1",
        )
        .unwrap_err();
        assert_eq!(err, AndroidAttestationError::NoKeyDescription);
    }
}
