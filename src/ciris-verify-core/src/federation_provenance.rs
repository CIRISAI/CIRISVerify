//! The registry of the attestation dimensions Verify names ([`dim`]): each
//! family's string, its version tail, who may gate on it and its consent
//! disposition (CC 3.1.2, CC 3.4.5).
//!
//! **CC part 3 is authoritative.** Dimensions are named for what is measured.
//! No rung of the L1 to L5 ladder is in a name: the ladder is a consumer's
//! composition (CC 4.4.3.32).
//!
//! Verify emits no attestation row itself. A node signs its own statements,
//! and a pipeline its builds' rows; both take the family's string from here.
//!
//! [`dim::ALL`] holds 11 families. The table lists 12 rows, since the build
//! manifest's `:locale:` form is one of its family. Every parameterized family
//! ends in the CC 3.1.7 version tail, [`dim::DIMENSION_VERSION`]; the bare
//! `attestation:*` constants carry none.
//!
//! | Dimension                                  | Polarity         |
//! |--------------------------------------------|------------------|
//! | `attestation:self_verify`                  | boolean-via-score |
//! | `attestation:hardware_rooted`              | boolean-via-score |
//! | `attestation:registry_consensus`           | boolean-via-score |
//! | `attestation:license_validity`             | boolean-via-score |
//! | `attestation:agent_integrity`              | boolean-via-score |
//! | `provenance:slsa:{level}:{version}`        | boolean-via-score |
//! | `provenance:build_manifest:{target}:{version}` | boolean-via-score |
//! | `provenance:build_manifest:{target}:locale:{lang_code}:{version}` | boolean-via-score |
//! | `provenance:skill_import:{source}:{version}` | signed |
//! | `rollback_detected:{revision_field}:{version}` | -1 only |
//! | `cert_validity:{authority}:{version}`      | boolean-via-score |
//! | `hardware_custody:{platform}:{version}`    | boolean-via-score |
//!
//! CC 3.4.10 retired the transparency-log families; [`dim::lookup`] answers
//! `None` for them.

#[allow(unused_imports)]
use crate::prelude::*;

/// Verify-owned canonical dimension strings (FSD-002 §3.2). Stable
/// wire constants — a change is a cross-repo coordination event.
///
/// Parameterized dimensions use the helper functions; unparameterized
/// ones are `&'static str` constants.
pub mod dim {
    use crate::classification::{Arity, Frame, UndeclaredFrame};
    #[allow(unused_imports)]
    use crate::prelude::*;

    /// Self-verification — the running CIRISVerify binary attests
    /// itself against its function manifest ("who watches the
    /// watchmen"). The recursive golden rule.
    pub const SELF_VERIFY: &str = "attestation:self_verify";

    /// Hardware-rooted attestation (TPM 2.0 / Android Keystore /
    /// iOS Secure Enclave). v4.0.0 wire-string realigned to CEG 0.2
    /// §5.2 mechanism-only naming (`hardware_rooted`, not the
    /// CEG-0.1 `attestation:hardware`).
    pub const HARDWARE: &str = "attestation:hardware_rooted";

    /// Registry consensus: what the trust-root sources serve, read against
    /// the baked genesis (CC 5.3.4). May legitimately be Indeterminate where
    /// a source shows a fork.
    pub const REGISTRY_CONSENSUS: &str = "attestation:registry_consensus";

    /// License validity — registry-signed, verify-verified license.
    pub const LICENSE_VALIDITY: &str = "attestation:license_validity";

    /// Agent integrity — agent source-tree byte-equal against
    /// registered manifest (`verify_tree` Algorithm A).
    pub const AGENT_INTEGRITY: &str = "attestation:agent_integrity";

    /// SLSA build provenance at `level` (1-3). FSD-002 §3.2.
    #[must_use]
    pub fn provenance_slsa(level: u8) -> String {
        format!("provenance:slsa:{level}:{DIMENSION_VERSION}")
    }

    /// Per-target canonical-staged-runtime manifest hash equality.
    #[must_use]
    pub fn provenance_build_manifest(target: &str) -> String {
        format!("provenance:build_manifest:{target}:{DIMENSION_VERSION}")
    }

    /// Per-locale leaf under a `provenance:build_manifest:{target}`
    /// root — for the 29-locale localized-artifact tree
    /// (CIRISRegistry#29 / CIRISVerify#37). `lang_code` is an ISO
    /// language code (e.g. `en`, `my`, `id`). The parent
    /// [`provenance_build_manifest`] entry stays the Merkle root over
    /// all per-locale leaves; this dimension carries the per-leaf
    /// verdict.
    #[must_use]
    pub fn provenance_build_manifest_locale(target: &str, lang_code: &str) -> String {
        format!("provenance:build_manifest:{target}:locale:{lang_code}:{DIMENSION_VERSION}")
    }

    /// Community-skill import provenance (CIRISRegistry#28 /
    /// CIRISVerify#37). `source` is one of
    /// `registry:{registry_id}` / `direct:{url}` / `local:{path}` —
    /// the source-type prefix determines which trusted-emitter set
    /// the signer identity is checked against.
    #[must_use]
    pub fn provenance_skill_import(source: &str) -> String {
        format!("provenance:skill_import:{source}:{DIMENSION_VERSION}")
    }

    /// Anti-rollback signal — a decrease in a revocation revision.
    /// **Polarity: -1 only.** Emit with `score = -1.0`.
    #[must_use]
    pub fn rollback_detected(revision_field: &str) -> String {
        format!("rollback_detected:{revision_field}:{DIMENSION_VERSION}")
    }

    /// Validity of a certification authority's signature over the key.
    #[must_use]
    pub fn cert_validity(authority: &str) -> String {
        format!("cert_validity:{authority}:{DIMENSION_VERSION}")
    }

    /// Hardware-custody statement — where the seed lives. `platform`
    /// `platform` MUST be a [`ciris_keyring::HardwareType::as_platform`] token —
    /// the CC registry's **closed** 13-value vocabulary — and the dimension
    /// carries the mandatory trailing version segment (CIRISVerify#296).
    ///
    /// # Both halves are load-bearing, and both were wrong before 18.0.0
    ///
    /// CC's registry grammar (R3) requires **exactly one trailing version
    /// segment on every family**, whether or not `{version}` appears in that
    /// family's own `segments` array — reading the JSON alone suggests
    /// `hardware_custody:{platform}` takes no tail, and that reading is wrong.
    /// Replayed through CC's own matcher:
    ///
    /// ```text
    /// hardware_custody:android                  -> namespace_vocab_value_unregistered
    /// hardware_custody:tpm                      -> namespace_vocab_value_unregistered
    /// hardware_custody:tpmfirmware              -> namespace_vocab_value_unregistered
    /// hardware_custody:android_strongbox        -> missing_version_segment
    /// hardware_custody:android_strongbox:v1     -> OK
    /// ```
    ///
    /// So every value this crate emitted before 18.0.0 was refused by
    /// CIRISPersist ≥ 50, on one count or both.
    #[must_use]
    pub fn hardware_custody(platform: &str) -> String {
        format!("hardware_custody:{platform}:{DIMENSION_VERSION}")
    }

    /// The trailing version segment CC 3.1.7 R3 requires on every
    /// parameterized family this crate emits (CIRISVerify#296, #299).
    ///
    /// R3's grammar is **global**: exactly one trailing `:vN`, whether or not
    /// `{version}` appears in a family's own `segments` array — so reading the
    /// registry JSON family-by-family suggests most families take no tail, and
    /// that reading is wrong. 18.0.0 fixed `hardware_custody` alone and left
    /// its eight siblings refused as `missing_version_segment`; 19.0.0 puts
    /// every family on this one constant so they cannot diverge again. The
    /// four bare `attestation:*` constants are R3-exempt and carry none.
    ///
    /// Pinned rather than computed: the tail is a **wire fact**, and a consumer
    /// matching `:v1` must break loudly if this crate ever emits `:v2` rather
    /// than silently storing a dimension nobody queries.
    pub const DIMENSION_VERSION: &str = "v1";

    /// CC 3.4.5's per-family consent disposition.
    ///
    /// # This tracks CC; it is not verify's opinion
    ///
    /// **CC 3.4.5 disposes of every verify-owned family individually and places
    /// every one OUTSIDE the consent gate.** This enum records CC's
    /// disposition and nothing else. Consumers (CIRISPersist's admission gate)
    /// derive from this registry rather than transcribing a list, so the
    /// classification is load-bearing in other repos.
    ///
    /// # Why consent-gating these families would fail in a security-relevant direction
    ///
    /// - **`rollback_detected:*` is −1-only.** Gating it on subject consent
    ///   would let an **adversary opt out of rollback detection** by declining
    ///   `analyze`.
    /// - **Artifact-integrity families verify a subject's artifacts.** Gating
    ///   them would let a subject block verification of their own build,
    ///   license or certificate — CC's stated reason for the carve-out is
    ///   exactly that *"a forger never consents to verification."*
    ///
    /// Consent-before-scoring binds the family that judges **agents**
    /// (`capacity:*`, which verify does not own) — never the families that
    /// verify **artifacts**.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ConsentDisposition {
        /// CC 3.4.5 **self-reports** — a pro-self statement about the emitter
        /// itself, so there is no third-party data subject to consent.
        SelfReport,
        /// CC 3.4.5 **artifact-integrity verification** — scores builds,
        /// manifests, licenses and certificates, not a subject's conduct or
        /// capacity. *"A forger never consents to verification."*
        ArtifactVerification,
        /// CC 3.4.5 **abuse response** — an adversarial detector, on the
        /// abuse-response side of the line by construction.
        AbuseResponse,
    }

    impl crate::classification::Classification for ConsentDisposition {
        /// **NORMATIVE.** Tracks CC 3.4.5's ratified per-family disposition, so
        /// a consumer may gate on it.
        fn gating() -> crate::classification::Gating {
            crate::classification::Gating::Normative {
                authority: "CC 3.4.5",
            }
        }
    }

    impl ConsentDisposition {
        /// **The arity of this disposition's discriminator** (CIRISOntology#3
        /// ask 3 — the testimonial re-audit).
        ///
        /// A `testimonial` wrong corrupts the only record; an `epistemic` one
        /// misreports a world still available to re-read. The discriminator is
        /// therefore *re-derivability*, which `repairability_not_intrinsic`
        /// proves is **not a property of the artifact** — it turns on what else
        /// survives. So two of these three categories cannot be assigned
        /// without a declared frame:
        ///
        /// - [`ArtifactVerification`](Self::ArtifactVerification) is
        ///   **frame-invariant**: the artifact *is* the evidence and is
        ///   re-readable by construction. Re-run the verification and you have
        ///   your answer, whatever else was retained. This is the same property
        ///   that grounds CC's carve-out — *"a forger never consents to
        ///   verification"* works precisely because the artifact does not need
        ///   the forger's cooperation to be re-read.
        /// - [`SelfReport`](Self::SelfReport) is **frame-relative**: whether a
        ///   false self-report is repairable depends entirely on whether an
        ///   independent record (a hardware chain, a peer attestation) was
        ///   retained. With one, epistemic; without, testimonial.
        /// - [`AbuseResponse`](Self::AbuseResponse) is **frame-relative**: a
        ///   rollback is provable only where prior revisions survive.
        ///
        /// **Verify does not supply a default frame, and must not.** Verify is
        /// a library; what is retained is a property of the deployment, so the
        /// frame belongs to the *harness* and is the caller's to declare. A
        /// baked-in default here would be exactly the unstated assumption the
        /// arity analysis (CIRISOntology#3) forbids.
        ///
        /// # Errors
        /// [`UndeclaredFrame`] when this disposition is frame-relative and no
        /// frame was declared — **refused, never defaulted**.
        pub const fn arity(self, frame: Option<Frame>) -> Result<Arity, UndeclaredFrame> {
            match self {
                Self::ArtifactVerification => Ok(Arity::ArtifactOnly),
                Self::SelfReport => Arity::testimonial("attestation:self_report", frame),
                Self::AbuseResponse => Arity::testimonial("rollback_detected:*", frame),
            }
        }

        /// Does assigning this disposition require a declared frame?
        #[must_use]
        pub const fn is_frame_relative(self) -> bool {
            !matches!(self, Self::ArtifactVerification)
        }

        /// Is a family with this disposition gated on the subject's `analyze`
        /// consent? **Always `false`** — CC 3.4.5 places every verify-owned
        /// family outside the consent gate.
        ///
        /// Returned as a method rather than left implicit so a consumer cannot
        /// re-derive a gate from the variant names and reach a different answer
        /// than the Constitution.
        #[must_use]
        pub const fn is_consent_gated(self) -> bool {
            false
        }
    }

    /// One entry in the authoritative registry of verify-namespace dimensions.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DimensionSpec {
        /// The exact dimension string, or its `{param}`-terminated prefix.
        pub prefix: &'static str,
        /// `true` when `prefix` is a prefix requiring a parameter suffix.
        pub parameterized: bool,
        /// Does verify itself emit this dimension?
        pub verify_emits: bool,
        /// CC 3.4.5 ratified consent disposition.
        pub consent_disposition: ConsentDisposition,
    }

    /// **The authoritative, exhaustive registry** of the verify-owned dimension
    /// namespace — 11 families, every one verify-emitted.
    ///
    /// CIRISPersist#569 ask 3 asked for the set to be *"exhaustive-match or
    /// manifest-pinned, so a 15th dimension added upstream is a compile failure
    /// or a gate failure rather than a silent ungated family."* This is that
    /// pin: a consumer iterates `ALL` instead of hand-listing strings, so a
    /// family added here shows up downstream rather than slipping past a gate.
    ///
    /// The transparency-log families are retired (CC 3.4.10) and absent: an
    /// entry under one of them resolves to `None` like any other foreign name.
    pub const ALL: &[DimensionSpec] = &[
        DimensionSpec {
            prefix: SELF_VERIFY,
            parameterized: false,
            verify_emits: true,
            consent_disposition: ConsentDisposition::SelfReport,
        },
        DimensionSpec {
            prefix: HARDWARE,
            parameterized: false,
            verify_emits: true,
            consent_disposition: ConsentDisposition::ArtifactVerification,
        },
        DimensionSpec {
            prefix: REGISTRY_CONSENSUS,
            parameterized: false,
            verify_emits: true,
            consent_disposition: ConsentDisposition::ArtifactVerification,
        },
        DimensionSpec {
            prefix: LICENSE_VALIDITY,
            parameterized: false,
            verify_emits: true,
            consent_disposition: ConsentDisposition::ArtifactVerification,
        },
        DimensionSpec {
            prefix: AGENT_INTEGRITY,
            parameterized: false,
            verify_emits: true,
            consent_disposition: ConsentDisposition::ArtifactVerification,
        },
        DimensionSpec {
            prefix: "provenance:slsa:",
            parameterized: true,
            verify_emits: true,
            consent_disposition: ConsentDisposition::ArtifactVerification,
        },
        DimensionSpec {
            prefix: "provenance:build_manifest:",
            parameterized: true,
            verify_emits: true,
            consent_disposition: ConsentDisposition::ArtifactVerification,
        },
        DimensionSpec {
            prefix: "provenance:skill_import:",
            parameterized: true,
            verify_emits: true,
            consent_disposition: ConsentDisposition::ArtifactVerification,
        },
        DimensionSpec {
            prefix: "rollback_detected:",
            parameterized: true,
            verify_emits: true,
            consent_disposition: ConsentDisposition::AbuseResponse,
        },
        DimensionSpec {
            prefix: "cert_validity:",
            parameterized: true,
            verify_emits: true,
            consent_disposition: ConsentDisposition::ArtifactVerification,
        },
        DimensionSpec {
            prefix: "hardware_custody:",
            parameterized: true,
            verify_emits: true,
            consent_disposition: ConsentDisposition::SelfReport,
        },
    ];

    /// Resolve a dimension string to its registry entry, or `None` if it is not
    /// in the verify namespace.
    ///
    /// Longest-prefix match, so `provenance:build_manifest:{t}:locale:{l}`
    /// resolves to the `provenance:build_manifest:` family (its locale variant
    /// is a sub-form, not a separate family).
    #[must_use]
    pub fn lookup(dimension: &str) -> Option<&'static DimensionSpec> {
        ALL.iter()
            .filter(|d| {
                if d.parameterized {
                    dimension.starts_with(d.prefix) && dimension.len() > d.prefix.len()
                } else {
                    dimension == d.prefix
                }
            })
            .max_by_key(|d| d.prefix.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CIRISVerify#299, always on (the matcher replay in
    /// `scripts/check-cc-registry-tokens.sh` skips when CIRISConstitution is not
    /// beside the repo). Every family this crate emits ends in exactly one
    /// `:v1`; only the four bare `attestation:*` constants are R3-exempt.
    #[test]
    fn every_emitted_family_carries_exactly_one_version_tail() {
        let tail = format!(":{}", dim::DIMENSION_VERSION);
        let emitted = [
            dim::provenance_slsa(2),
            dim::provenance_build_manifest("python-source-tree"),
            dim::provenance_build_manifest_locale("ios-mobile-bundle", "my"),
            dim::provenance_skill_import("direct:https://example.org/s.tar.gz"),
            dim::rollback_detected("license_revocation_revision"),
            dim::cert_validity("steward"),
            dim::hardware_custody("software_only"),
        ];
        for d in &emitted {
            assert!(d.ends_with(&tail), "{d} lacks the R3 version tail");
            assert!(!d[..d.len() - tail.len()].ends_with(&tail), "{d} has two");
        }
        for exempt in [
            dim::SELF_VERIFY,
            dim::HARDWARE,
            dim::REGISTRY_CONSENSUS,
            dim::LICENSE_VALIDITY,
            dim::AGENT_INTEGRITY,
        ] {
            assert!(exempt.starts_with("attestation:") && !exempt.ends_with(&tail));
        }
    }

    #[cfg(feature = "host")]
    #[test]
    fn parameterized_dimensions_format_correctly() {
        assert_eq!(dim::provenance_slsa(3), "provenance:slsa:3:v1");
        assert_eq!(
            dim::provenance_build_manifest("aarch64-apple-ios"),
            "provenance:build_manifest:aarch64-apple-ios:v1"
        );
        assert_eq!(
            dim::rollback_detected("license_revocation_revision"),
            "rollback_detected:license_revocation_revision:v1"
        );
        assert_eq!(
            dim::cert_validity("registry-steward-us"),
            "cert_validity:registry-steward-us:v1"
        );
        // CIRISVerify#296: a registry token AND the mandatory version tail.
        assert_eq!(
            dim::hardware_custody(ciris_keyring::HardwareType::TpmFirmware.as_platform()),
            "hardware_custody:tpm_firmware:v1"
        );
    }

    /// CIRISVerify#37 (v3.8.0): per-locale build_manifest leaf +
    /// skill_import helpers. Wire-string format must match the
    /// Registry#28 / #29 specs.
    #[test]
    fn skill_import_and_per_locale_dimensions_format_correctly() {
        assert_eq!(
            dim::provenance_skill_import("registry:ciris-registry-us"),
            "provenance:skill_import:registry:ciris-registry-us:v1"
        );
        assert_eq!(
            dim::provenance_skill_import("direct:https://example.org/skill.tar.gz"),
            "provenance:skill_import:direct:https://example.org/skill.tar.gz:v1"
        );
        assert_eq!(
            dim::provenance_skill_import("local:/opt/ciris/skills/triage.tar.gz"),
            "provenance:skill_import:local:/opt/ciris/skills/triage.tar.gz:v1"
        );
        assert_eq!(
            dim::provenance_build_manifest_locale("ios-mobile-bundle", "my"),
            "provenance:build_manifest:ios-mobile-bundle:locale:my:v1"
        );
        assert_eq!(
            dim::provenance_build_manifest_locale("python-source-tree", "en"),
            "provenance:build_manifest:python-source-tree:locale:en:v1"
        );
    }

    /// FSD-002 §3.2 contract: dimension strings are stable wire
    /// constants. If a value here changes, every downstream consumer
    /// that string-matched on it breaks. Lock them.
    #[test]
    fn dimension_constants_are_stable_wire_strings() {
        assert_eq!(dim::SELF_VERIFY, "attestation:self_verify");
        assert_eq!(dim::HARDWARE, "attestation:hardware_rooted");
        assert_eq!(dim::REGISTRY_CONSENSUS, "attestation:registry_consensus");
        assert_eq!(dim::LICENSE_VALIDITY, "attestation:license_validity");
        assert_eq!(dim::AGENT_INTEGRITY, "attestation:agent_integrity");
    }
}

#[cfg(test)]
mod registry_tests {
    use super::dim::{self, ConsentDisposition};

    /// **The count, stated precisely.** CC 3.4.10 retired the three
    /// transparency-log families, leaving 11 distinct prefix families (the
    /// `:locale:` build-manifest sub-form resolves into
    /// `provenance:build_manifest:` by longest-prefix match), every one of them
    /// verify-emitted — there is no recognition-only family any more.
    #[test]
    fn registry_cardinality_is_stated_precisely() {
        assert_eq!(dim::ALL.len(), 11, "distinct prefix families");
        assert!(
            dim::ALL.iter().all(|d| d.verify_emits),
            "every remaining family is verify-emitted"
        );
    }

    /// CC 3.4.10: the retired transparency-log names are unregistered here,
    /// handled as any other foreign dimension (`lookup` answers `None`). Built at
    /// run time so no literal of a retired name is left in the source.
    #[test]
    fn retired_transparency_log_dimensions_do_not_resolve() {
        let stem = "transparency_log";
        for d in [
            format!("{stem}:inclusion:v1"),
            format!("{stem}:consistency:v1"),
            format!("{stem}:cosigned:42:v1"),
        ] {
            assert!(dim::lookup(&d).is_none(), "retired, must not resolve: {d}");
        }
        assert!(dim::ALL.iter().all(|s| !s.prefix.starts_with(stem)));
    }

    /// Every emitted dimension the code can actually produce must resolve.
    #[test]
    fn every_emitted_dimension_resolves() {
        for d in [
            dim::SELF_VERIFY.to_string(),
            dim::HARDWARE.to_string(),
            dim::REGISTRY_CONSENSUS.to_string(),
            dim::LICENSE_VALIDITY.to_string(),
            dim::AGENT_INTEGRITY.to_string(),
            dim::provenance_slsa(3),
            dim::provenance_build_manifest("x86_64-unknown-linux-gnu"),
            dim::provenance_build_manifest_locale("ios-mobile-bundle", "my"),
            dim::provenance_skill_import("registry:reg1"),
            dim::rollback_detected("revocation_revision"),
            dim::cert_validity("registry-us"),
            dim::hardware_custody("android"),
        ] {
            assert!(dim::lookup(&d).is_some(), "unregistered dimension: {d}");
        }
    }

    /// The locale sub-form belongs to the build_manifest family (longest-prefix
    /// match), not to a family of its own.
    #[test]
    fn locale_subform_resolves_to_the_build_manifest_family() {
        let d = dim::provenance_build_manifest_locale("ios-mobile-bundle", "my");
        assert_eq!(
            dim::lookup(&d).unwrap().prefix,
            "provenance:build_manifest:"
        );
    }

    /// A dimension outside the verify namespace must NOT resolve — the gate a
    /// consumer builds on this must not silently claim foreign families.
    #[test]
    fn foreign_dimensions_do_not_resolve() {
        for d in [
            "capacity:relay",
            "detection:cross_agent_divergence",
            "system:disk_pressure",
            "provenance:slsa:", // bare prefix, no parameter
        ] {
            assert!(dim::lookup(d).is_none(), "should not resolve: {d}");
        }
    }

    /// **CC 3.4.5 — no verify-owned family is consent-gated.**
    ///
    /// The Constitution disposes of every verify-owned family individually and puts
    /// every one outside the gate. This asserts the rule directly, so a future
    /// edit that reintroduces a consent-gated family fails here rather than in a
    /// downstream admission path (CIRISVerify#238 / CIRISPersist#569).
    #[test]
    fn cc_3_4_5_no_verify_family_is_consent_gated() {
        assert_eq!(dim::ALL.len(), 11, "every verify-owned family");
        for d in dim::ALL {
            assert!(
                !d.consent_disposition.is_consent_gated(),
                "{} must not be consent-gated (CC 3.4.5)",
                d.prefix
            );
        }
    }

    /// The security case CIRISVerify#238 named: `rollback_detected` is a −1-only
    /// adversarial detector. Gating it on subject consent would let an
    /// **adversary opt out of rollback detection** by declining `analyze`.
    #[test]
    fn rollback_detection_can_never_be_opted_out_of() {
        let d = dim::lookup(&dim::rollback_detected("revocation_revision")).unwrap();
        assert_eq!(d.consent_disposition, ConsentDisposition::AbuseResponse);
        assert!(!d.consent_disposition.is_consent_gated());
    }

    /// Artifact-integrity families verify a subject's *artifacts*, so gating
    /// them would let a subject block verification of their own build, license
    /// or certificate — CC: *"a forger never consents to verification."*
    #[test]
    fn artifact_verification_families_track_cc_3_4_5() {
        for d in [
            dim::HARDWARE,
            dim::REGISTRY_CONSENSUS,
            dim::LICENSE_VALIDITY,
            dim::AGENT_INTEGRITY,
        ] {
            assert_eq!(
                dim::lookup(d).unwrap().consent_disposition,
                ConsentDisposition::ArtifactVerification,
                "{d} is artifact-integrity verification per CC 3.4.5"
            );
        }
        for d in [
            dim::provenance_slsa(3),
            dim::provenance_build_manifest("x86_64-unknown-linux-gnu"),
            dim::provenance_skill_import("registry:r"),
            dim::cert_validity("registry-us"),
        ] {
            assert_eq!(
                dim::lookup(&d).unwrap().consent_disposition,
                ConsentDisposition::ArtifactVerification
            );
        }
    }

    /// CC 3.4.5 separates *self-reports* from artifact verification: a pro-self
    /// statement has no third-party subject. Note `hardware_custody:*` is a
    /// self-report while `attestation:hardware_rooted` is artifact-integrity —
    /// an easy pair to conflate, so it is pinned.
    #[test]
    fn self_reports_track_cc_3_4_5() {
        assert_eq!(
            dim::lookup(dim::SELF_VERIFY).unwrap().consent_disposition,
            ConsentDisposition::SelfReport
        );
        assert_eq!(
            dim::lookup(&dim::hardware_custody("android"))
                .unwrap()
                .consent_disposition,
            ConsentDisposition::SelfReport
        );
        assert_ne!(
            dim::lookup(dim::HARDWARE).unwrap().consent_disposition,
            ConsentDisposition::SelfReport,
            "attestation:hardware_rooted is artifact-integrity, NOT a self-report"
        );
    }
}
