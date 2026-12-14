//! M-of-N hybrid threshold-signature verification.
//!
//! Generic primitive: given canonical bytes, a set of trusted members
//! (each with their hybrid public keys), and a set of submitted
//! signatures, verify that ≥ `threshold` *distinct* trusted members
//! each produced a valid hybrid signature over the bytes. One library
//! primitive; its one caller in this crate is the v4 GenesisBundle reader
//! ([`crate::genesis_bundle`]).
//!
//! The federation's "every signature is hybrid + the PQC binds the
//! classical" discipline applies: each submitted signature carries an
//! Ed25519 half and an ML-DSA-65 half. The PQC half covers
//! `bytes ‖ classical_sig`, the bound-signature rule. (Transparency-log STHs and
//! witness cosignatures are the CC 2.6.1.7 composite instead; see
//! [`crate::transparency`].)
//!
//! **Both halves are MANDATORY at federation-tier (the default,
//! [`HybridPolicy::RequireHybrid`], CEG 1.0-RC7 §10.1.5.1.1).** A
//! classical-only ("hybrid-pending") submission does NOT count toward a
//! federation-tier threshold — accepting the classical half alone would
//! make the hybrid scheme poppable by a single future Ed25519 break, the
//! exact threat hybrid exists to defend (`FEDERATION_THREAT_MODEL.md`
//! F-AV-14: *old-classical-only — FORBIDDEN, verifier must reject*). The
//! permissive classical-only behavior survives ONLY under the explicit
//! local-tier [`HybridPolicy::AllowClassicalPending`] (§10.1.5.2
//! self-read), never at any federation authority gate.
//!
//! ## What is verified
//!
//! 1. `threshold >= 1` and `threshold <= members.len()` (parameter
//!    sanity — a 0-of-N "threshold" or a threshold larger than the
//!    member set is rejected).
//! 2. Each submitted signature's `member_id` is in `members`.
//!    Submissions from unknown members are silently skipped — they
//!    don't fail verification, they just don't count (same discipline
//!    as `SignedTreeHead::count_valid_witnesses`).
//! 3. The Ed25519 half verifies against the member's pinned Ed25519
//!    public key over `bytes`.
//! 4. The PQC half verifies against the member's pinned ML-DSA-65
//!    public key over `bytes ‖ classical_sig`. Under `RequireHybrid`
//!    (federation-tier) BOTH the member pubkey and the submitted PQC
//!    signature MUST be present and verify — a member with no PQC
//!    pubkey, or a submission with no PQC half, does not count. Under
//!    the local-tier `AllowClassicalPending` policy a hybrid-pending
//!    member/submission counts on the classical half alone, but any PQC
//!    half that *is* present must still verify.
//! 5. Duplicate `member_id` submissions count once.
//! 6. The final distinct-valid count is `≥ threshold`.
//!
//! Any failure of (3) for a given signature simply means that
//! signature doesn't count — the same fail-secure-and-skip rule used
//! everywhere else in CIRISVerify. The verdict is a single
//! `Result<usize, ThresholdError>`: `Ok(count)` on success
//! (`count >= threshold`); `Err` on a parameter error or insufficient
//! count.

#[allow(unused_imports)]
use crate::prelude::*;

use base64::Engine;
use ciris_crypto::{ClassicalVerifier, Ed25519Verifier, MlDsa65Verifier, PqcVerifier};
use serde::{Deserialize, Serialize};

/// Role a member's directory entry may carry (`founder` / `member`).
///
/// It is the wire shape of the pinned founder directory
/// (`genesis/founder_pubkeys.json`). [`verify_threshold_signatures`] is
/// role-blind, and nothing in this crate reads the role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Founding member.
    Founder,
    /// Non-founding member.
    Member,
}

/// A trusted threshold-signing member — the pinned identity of a key
/// that may contribute toward a threshold.
///
/// Wire-shape mirrors CIRISPersist's `KeyRecord` (base64 strings) so a
/// federation announcement carrying these can be serialized directly
/// between persist, the agent, and verify.
///
/// JSON without `role` deserializes with `role: None`;
/// [`verify_threshold_signatures`] ignores the field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThresholdMember {
    /// Stable identifier for the member.
    pub member_id: String,
    /// Pinned Ed25519 public key (32 bytes), base64 standard.
    pub ed25519_public_key_base64: String,
    /// Pinned ML-DSA-65 public key (1952 bytes), base64 standard.
    /// `None` while the member is hybrid-pending — classical-only
    /// signatures from this member still count toward the threshold.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa65_public_key_base64: Option<String>,
    /// Role (`founder` / `member`), when the directory entry carries one.
    /// Not read by the verifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<Role>,
}

/// A submitted signature toward a threshold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThresholdSignature {
    /// `member_id` of the member that produced this signature.
    pub member_id: String,
    /// Ed25519 signature over `bytes`, base64 standard.
    pub ed25519_signature_base64: String,
    /// ML-DSA-65 signature over `bytes ‖ ed25519_signature` (bound),
    /// base64 standard. `None` for a hybrid-pending submission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa65_signature_base64: Option<String>,
}

/// Why a threshold-signature verification was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ThresholdError {
    /// A `threshold` of 0 is rejected — it would be trivially satisfied
    /// by any submission (or none), which is never the intended policy.
    ZeroThreshold,
    /// `threshold` exceeds the trusted-member-set size — the policy
    /// can never be satisfied. Reported as a parameter error rather
    /// than masked as `Insufficient`, so a misconfigured caller fails
    /// loudly.
    ThresholdExceedsMembers {
        /// The threshold requested.
        threshold: usize,
        /// The number of trusted members supplied.
        members: usize,
    },
    /// Fewer distinct valid signatures than the threshold required.
    Insufficient {
        /// Count of distinct trusted members with a valid hybrid
        /// signature.
        valid: usize,
        /// The threshold the caller required.
        threshold: usize,
    },
}

impl core::fmt::Display for ThresholdError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ZeroThreshold => write!(f, "threshold of 0 is never accepted"),
            Self::ThresholdExceedsMembers { threshold, members } => write!(
                f,
                "threshold {threshold} exceeds the trusted-member-set size {members}"
            ),
            Self::Insufficient { valid, threshold } => write!(
                f,
                "insufficient distinct valid signatures: {valid} < threshold {threshold}"
            ),
        }
    }
}

impl core::error::Error for ThresholdError {}

/// Whether the PQC (ML-DSA-65) half is REQUIRED for a signature to count.
///
/// CEG 1.0-RC7 §10.1.5.1.1 (CIRISRegistry#82): at the **federation admission
/// boundary** the PQC half is MANDATORY — there is no `require_hybrid: false`
/// posture at 1.0; the hybrid-required check is always-on, never an operator
/// toggle. Classical-only ("hybrid-pending") is non-conformant for
/// federation-tier and is confined to local-tier (§10.1.5.2 self-read). This
/// is exactly `FEDERATION_THREAT_MODEL.md` F-AV-14: *old-classical-only —
/// FORBIDDEN, the verifier must reject*. Accepting the classical half alone
/// would make the whole hybrid scheme poppable by a single (future) Ed25519
/// break — the precise threat hybrid exists to defend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HybridPolicy {
    /// **Federation-tier admission (the default).** A member with no PQC
    /// pubkey, or a submission with no PQC signature, is NOT counted; both
    /// halves must verify (the PQC half bound over `bytes ‖ classical_sig`).
    RequireHybrid,
    /// **Local-tier (§10.1.5.2 self-read) ONLY.** A hybrid-pending member /
    /// submission counts on the classical half alone. MUST NOT be used at any
    /// federation authority gate — admission, quorum, provenance, binding.
    /// Exists solely so a genuinely local self-read can tolerate a row whose
    /// cold-path PQC signature is not yet present.
    AllowClassicalPending,
}

/// Verify an M-of-N hybrid threshold-signature set over `bytes` at the
/// **federation-tier** policy ([`HybridPolicy::RequireHybrid`]) — the default
/// every federation authority gate uses. Classical-only signatures do NOT
/// count (RC7 §10.1.5.1.1). For the rare local-tier self-read that may tolerate
/// a hybrid-pending row, call [`verify_threshold_signatures_with_policy`] with
/// [`HybridPolicy::AllowClassicalPending`] explicitly.
///
/// Returns `Ok(count)` where `count` is the number of *distinct* trusted
/// members whose **hybrid** signature verified, when `count >= threshold`.
/// Otherwise returns [`ThresholdError`].
pub fn verify_threshold_signatures(
    bytes: &[u8],
    members: &[ThresholdMember],
    signatures: &[ThresholdSignature],
    threshold: usize,
) -> Result<usize, ThresholdError> {
    verify_threshold_signatures_with_policy(
        bytes,
        members,
        signatures,
        threshold,
        HybridPolicy::RequireHybrid,
    )
}

/// Verify an M-of-N hybrid threshold-signature set over `bytes` under an
/// explicit [`HybridPolicy`]. See [`verify_threshold_signatures`] (the
/// federation-tier default) and [`HybridPolicy`] for when local-tier is
/// permissible. The primitive never panics; any signature that fails for any
/// reason — unknown `member_id`, base64 malformation, classical-half mismatch,
/// missing/invalid PQC half under `RequireHybrid` — is silently skipped and
/// does not count toward the threshold.
pub fn verify_threshold_signatures_with_policy(
    bytes: &[u8],
    members: &[ThresholdMember],
    signatures: &[ThresholdSignature],
    threshold: usize,
    policy: HybridPolicy,
) -> Result<usize, ThresholdError> {
    if threshold == 0 {
        return Err(ThresholdError::ZeroThreshold);
    }
    if threshold > members.len() {
        return Err(ThresholdError::ThresholdExceedsMembers {
            threshold,
            members: members.len(),
        });
    }

    let b64 = base64::engine::general_purpose::STANDARD;
    let ed = Ed25519Verifier::new();
    let mldsa = MlDsa65Verifier::new();
    let mut counted: Vec<&str> = Vec::new();

    for sig in signatures {
        // Already counted this member — duplicate submissions don't
        // contribute twice (M signatures from one member are not M
        // members).
        if counted.contains(&sig.member_id.as_str()) {
            continue;
        }
        // Unknown member — silently skip (the discipline shared with
        // witness verification).
        let Some(member) = members.iter().find(|m| m.member_id == sig.member_id) else {
            continue;
        };

        // Decode the member's Ed25519 pubkey + the submitted classical
        // signature. Any malformation → skip; don't count.
        let Ok(ed_pubkey) = b64.decode(&member.ed25519_public_key_base64) else {
            continue;
        };
        let Ok(classical_sig) = b64.decode(&sig.ed25519_signature_base64) else {
            continue;
        };
        // Classical half must verify for this submission to count.
        if !matches!(ed.verify(&ed_pubkey, bytes, &classical_sig), Ok(true)) {
            continue;
        }

        // The PQC (ML-DSA-65) half. Under RequireHybrid (federation-tier,
        // RC7 §10.1.5.1.1) BOTH the member pubkey and the submission signature
        // MUST be present and the bound PQC half MUST verify — a classical-only
        // submission is non-conformant and does not count. Under
        // AllowClassicalPending (local-tier only) a hybrid-pending
        // member/submission counts on the classical half alone, but any PQC
        // half that *is* present must still verify.
        match policy {
            HybridPolicy::RequireHybrid => {
                // Both halves mandatory. Missing either → not counted.
                let (Some(pqc_sig_b64), Some(pqc_pubkey_b64)) = (
                    &sig.mldsa65_signature_base64,
                    &member.mldsa65_public_key_base64,
                ) else {
                    continue;
                };
                let (Ok(pqc_sig), Ok(pqc_pubkey)) =
                    (b64.decode(pqc_sig_b64), b64.decode(pqc_pubkey_b64))
                else {
                    continue;
                };
                // Bound signature: PQC covers bytes ‖ classical_sig.
                let mut bound = bytes.to_vec();
                bound.extend_from_slice(&classical_sig);
                if !matches!(mldsa.verify(&pqc_pubkey, &bound, &pqc_sig), Ok(true)) {
                    continue;
                }
            },
            HybridPolicy::AllowClassicalPending => {
                // Local-tier: verify the PQC half only when both sides carry
                // one; a hybrid-pending member/submission counts on classical.
                if let Some(pqc_sig_b64) = &sig.mldsa65_signature_base64 {
                    let Some(pqc_pubkey_b64) = &member.mldsa65_public_key_base64 else {
                        continue;
                    };
                    let Ok(pqc_sig) = b64.decode(pqc_sig_b64) else {
                        continue;
                    };
                    let Ok(pqc_pubkey) = b64.decode(pqc_pubkey_b64) else {
                        continue;
                    };
                    let mut bound = bytes.to_vec();
                    bound.extend_from_slice(&classical_sig);
                    if !matches!(mldsa.verify(&pqc_pubkey, &bound, &pqc_sig), Ok(true)) {
                        continue;
                    }
                }
            },
        }

        counted.push(&sig.member_id);
    }

    let valid = counted.len();
    if valid >= threshold {
        Ok(valid)
    } else {
        Err(ThresholdError::Insufficient { valid, threshold })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciris_crypto::{ClassicalSigner, Ed25519Signer, MlDsa65Signer, PqcSigner};

    /// A signing party — keys plus the helpers to build a
    /// `ThresholdMember` / `ThresholdSignature` for it.
    struct Party {
        member_id: String,
        ed: Ed25519Signer,
        mldsa: MlDsa65Signer,
    }

    impl Party {
        fn new(id: &str) -> Self {
            Self {
                member_id: id.to_string(),
                ed: Ed25519Signer::random().unwrap(),
                mldsa: MlDsa65Signer::new().unwrap(),
            }
        }

        fn member(&self, include_pqc: bool) -> ThresholdMember {
            let b64 = base64::engine::general_purpose::STANDARD;
            ThresholdMember {
                member_id: self.member_id.clone(),
                ed25519_public_key_base64: b64.encode(self.ed.public_key().unwrap()),
                mldsa65_public_key_base64: include_pqc
                    .then(|| b64.encode(self.mldsa.public_key().unwrap())),
                role: None,
            }
        }

        fn sign(&self, bytes: &[u8], include_pqc: bool) -> ThresholdSignature {
            let b64 = base64::engine::general_purpose::STANDARD;
            let ed_sig = self.ed.sign(bytes).unwrap();
            let pqc_sig = if include_pqc {
                let mut bound = bytes.to_vec();
                bound.extend_from_slice(&ed_sig);
                Some(b64.encode(self.mldsa.sign(&bound).unwrap()))
            } else {
                None
            };
            ThresholdSignature {
                member_id: self.member_id.clone(),
                ed25519_signature_base64: b64.encode(&ed_sig),
                mldsa65_signature_base64: pqc_sig,
            }
        }
    }

    fn three_parties() -> [Party; 3] {
        [Party::new("a"), Party::new("b"), Party::new("c")]
    }

    // ---------------------------------------------------------------------

    #[test]
    fn two_of_three_with_two_valid_signatures_passes() {
        let parties = three_parties();
        let bytes = b"shutdown intent v1";
        let members: Vec<_> = parties.iter().map(|p| p.member(true)).collect();
        let sigs = vec![parties[0].sign(bytes, true), parties[1].sign(bytes, true)];
        assert_eq!(
            verify_threshold_signatures(bytes, &members, &sigs, 2),
            Ok(2)
        );
    }

    #[test]
    fn two_of_three_with_three_valid_signatures_passes() {
        let parties = three_parties();
        let bytes = b"shutdown intent v1";
        let members: Vec<_> = parties.iter().map(|p| p.member(true)).collect();
        let sigs: Vec<_> = parties.iter().map(|p| p.sign(bytes, true)).collect();
        // Threshold met with all three present.
        assert_eq!(
            verify_threshold_signatures(bytes, &members, &sigs, 2),
            Ok(3)
        );
    }

    #[test]
    fn two_of_three_with_one_valid_signature_is_insufficient() {
        let parties = three_parties();
        let bytes = b"shutdown intent v1";
        let members: Vec<_> = parties.iter().map(|p| p.member(true)).collect();
        let sigs = vec![parties[0].sign(bytes, true)];
        assert_eq!(
            verify_threshold_signatures(bytes, &members, &sigs, 2),
            Err(ThresholdError::Insufficient {
                valid: 1,
                threshold: 2
            })
        );
    }

    #[test]
    fn unknown_member_is_silently_skipped() {
        let parties = three_parties();
        let outsider = Party::new("outsider");
        let bytes = b"x";
        let members: Vec<_> = parties.iter().map(|p| p.member(true)).collect();
        // Two valid signatures + one signature from a non-member —
        // the outsider's signature doesn't fail the verdict, it just
        // doesn't count.
        let sigs = vec![
            parties[0].sign(bytes, true),
            outsider.sign(bytes, true),
            parties[1].sign(bytes, true),
        ];
        assert_eq!(
            verify_threshold_signatures(bytes, &members, &sigs, 2),
            Ok(2)
        );
    }

    #[test]
    fn duplicate_member_signatures_count_once() {
        let parties = three_parties();
        let bytes = b"x";
        let members: Vec<_> = parties.iter().map(|p| p.member(true)).collect();
        // Same party submitted twice — counts once. Not enough for 2.
        let sigs = vec![parties[0].sign(bytes, true), parties[0].sign(bytes, true)];
        assert_eq!(
            verify_threshold_signatures(bytes, &members, &sigs, 2),
            Err(ThresholdError::Insufficient {
                valid: 1,
                threshold: 2
            })
        );
    }

    #[test]
    fn tampered_classical_signature_does_not_count() {
        let parties = three_parties();
        let bytes = b"x";
        let members: Vec<_> = parties.iter().map(|p| p.member(true)).collect();
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut bad = parties[0].sign(bytes, true);
        let mut sig = b64.decode(&bad.ed25519_signature_base64).unwrap();
        sig[0] ^= 1;
        bad.ed25519_signature_base64 = b64.encode(&sig);
        let sigs = vec![bad, parties[1].sign(bytes, true)];
        // One valid, one corrupted — insufficient for 2.
        assert_eq!(
            verify_threshold_signatures(bytes, &members, &sigs, 2),
            Err(ThresholdError::Insufficient {
                valid: 1,
                threshold: 2
            })
        );
    }

    #[test]
    fn tampered_pqc_signature_does_not_count() {
        let parties = three_parties();
        let bytes = b"x";
        let members: Vec<_> = parties.iter().map(|p| p.member(true)).collect();
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut bad = parties[0].sign(bytes, true);
        let mut sig = b64
            .decode(bad.mldsa65_signature_base64.as_ref().unwrap())
            .unwrap();
        sig[0] ^= 1;
        bad.mldsa65_signature_base64 = Some(b64.encode(&sig));
        let sigs = vec![bad, parties[1].sign(bytes, true)];
        // Classical of party-0 verifies but PQC fails → party-0's
        // submission doesn't count.
        assert_eq!(
            verify_threshold_signatures(bytes, &members, &sigs, 2),
            Err(ThresholdError::Insufficient {
                valid: 1,
                threshold: 2
            })
        );
    }

    #[test]
    fn wrong_bytes_means_no_signatures_count() {
        let parties = three_parties();
        let signed_bytes = b"original";
        let verified_bytes = b"different";
        let members: Vec<_> = parties.iter().map(|p| p.member(true)).collect();
        let sigs: Vec<_> = parties.iter().map(|p| p.sign(signed_bytes, true)).collect();
        assert_eq!(
            verify_threshold_signatures(verified_bytes, &members, &sigs, 2),
            Err(ThresholdError::Insufficient {
                valid: 0,
                threshold: 2
            })
        );
    }

    #[test]
    fn hybrid_pending_member_rejected_at_federation_tier() {
        // RC7 §10.1.5.1.1 / F-AV-14: a classical-only ("hybrid-pending")
        // submission MUST NOT count at the federation-tier default. If it did,
        // a future Ed25519 break alone would forge admission.
        let parties = three_parties();
        let bytes = b"x";
        let members = vec![
            parties[0].member(false), // no PQC pubkey (hybrid-pending)
            parties[1].member(true),
            parties[2].member(true),
        ];
        // Party-0 classical-only does NOT count; only party-1's hybrid does →
        // 1 valid against threshold 2 → Insufficient.
        let sigs = vec![parties[0].sign(bytes, false), parties[1].sign(bytes, true)];
        assert_eq!(
            verify_threshold_signatures(bytes, &members, &sigs, 2),
            Err(ThresholdError::Insufficient {
                valid: 1,
                threshold: 2
            })
        );
    }

    #[test]
    fn submission_stripping_pqc_half_does_not_count_at_federation_tier() {
        // Downgrade attack: a member HAS a PQC pubkey, but the attacker strips
        // the PQC half from the submission to force a classical-only check.
        // RequireHybrid rejects it (missing submission PQC half → not counted).
        let parties = three_parties();
        let bytes = b"x";
        let members: Vec<_> = parties.iter().map(|p| p.member(true)).collect();
        // Party-0 submits classical-only despite having a PQC pubkey.
        let sigs = vec![parties[0].sign(bytes, false), parties[1].sign(bytes, true)];
        assert_eq!(
            verify_threshold_signatures(bytes, &members, &sigs, 2),
            Err(ThresholdError::Insufficient {
                valid: 1,
                threshold: 2
            })
        );
    }

    #[test]
    fn hybrid_pending_member_counts_only_at_local_tier() {
        // The permissive classical-only path survives ONLY behind the explicit
        // local-tier policy (§10.1.5.2 self-read) — never the default.
        let parties = three_parties();
        let bytes = b"x";
        let members = vec![
            parties[0].member(false),
            parties[1].member(true),
            parties[2].member(true),
        ];
        let sigs = vec![parties[0].sign(bytes, false), parties[1].sign(bytes, true)];
        assert_eq!(
            verify_threshold_signatures_with_policy(
                bytes,
                &members,
                &sigs,
                2,
                HybridPolicy::AllowClassicalPending,
            ),
            Ok(2)
        );
    }

    #[test]
    fn pqc_submission_against_classical_only_member_does_not_count() {
        // Member is hybrid-pending (no pubkey_pqc) but the submission
        // carries a PQC half — there's nothing to verify it against,
        // so it can't be allowed to count fail-secure.
        let parties = three_parties();
        let bytes = b"x";
        let members = vec![
            parties[0].member(false), // no PQC
            parties[1].member(true),
        ];
        // Party-0 submits a (bogus) hybrid signature including PQC, but
        // member-0 has no PQC pubkey → can't verify → doesn't count.
        // Pair with party-1's valid hybrid signature.
        let bad = parties[0].sign(bytes, true);
        let sigs = vec![bad, parties[1].sign(bytes, true)];
        assert_eq!(
            verify_threshold_signatures(bytes, &members, &sigs, 2),
            Err(ThresholdError::Insufficient {
                valid: 1,
                threshold: 2
            })
        );
    }

    #[test]
    fn zero_threshold_is_rejected() {
        let parties = three_parties();
        let members: Vec<_> = parties.iter().map(|p| p.member(true)).collect();
        assert_eq!(
            verify_threshold_signatures(b"x", &members, &[], 0),
            Err(ThresholdError::ZeroThreshold)
        );
    }

    #[test]
    fn threshold_exceeding_member_set_is_rejected() {
        let parties = three_parties();
        let members: Vec<_> = parties.iter().map(|p| p.member(true)).collect();
        assert_eq!(
            verify_threshold_signatures(b"x", &members, &[], 4),
            Err(ThresholdError::ThresholdExceedsMembers {
                threshold: 4,
                members: 3,
            })
        );
    }

    #[test]
    fn empty_signatures_returns_insufficient_not_zero_ok() {
        let parties = three_parties();
        let members: Vec<_> = parties.iter().map(|p| p.member(true)).collect();
        assert_eq!(
            verify_threshold_signatures(b"x", &members, &[], 1),
            Err(ThresholdError::Insufficient {
                valid: 0,
                threshold: 1
            })
        );
    }

    /// The HUMANITY_ACCORD 2-of-3 emergency-shutdown shape
    /// (CIRISVerify#32 Ask 3). Verbatim use case — three accord
    /// holders, threshold 2, an emergency-shutdown intent's canonical
    /// bytes.
    #[test]
    fn constitutional_emergency_shutdown_2_of_3_use_case() {
        let holders = three_parties();
        let intent_bytes = b"CIRIS-EMERGENCY-SHUTDOWN-V1\x00<intent payload>";
        let accord_holders: Vec<_> = holders.iter().map(|h| h.member(true)).collect();
        // Two of three holders sign the intent.
        let signatures = vec![
            holders[0].sign(intent_bytes, true),
            holders[2].sign(intent_bytes, true),
        ];
        assert!(verify_threshold_signatures(intent_bytes, &accord_holders, &signatures, 2).is_ok());
        // Only one signature → constitutional shutdown is rejected.
        let one_sig = vec![holders[0].sign(intent_bytes, true)];
        assert!(matches!(
            verify_threshold_signatures(intent_bytes, &accord_holders, &one_sig, 2),
            Err(ThresholdError::Insufficient { .. })
        ));
    }

    /// A gate-level demonstration of why `ciris-crypto`'s default Ed25519
    /// acceptance rule became strict in 17.0.0 (CIRISVerify#207 item 1).
    ///
    /// `(R = identity, s = 0)` under the identity public key verifies against
    /// **any** message under permissive/cofactorless verification — one
    /// 64-byte string, no private key in existence. Before the cutover this
    /// gate returned `Ok(1)` for it at local tier, over any payload.
    ///
    /// Federation tier was never exposed: `RequireHybrid` (v5.7.0 / #75)
    /// demands an ML-DSA-65 signature over `bytes ‖ ed_sig`, which no amount
    /// of classical malleability produces. A PQC control added for HNDL
    /// reasons is what contained a classical hole nobody was looking at —
    /// worth stating, because the containment was luck in the useful
    /// direction, not design. Both tiers now refuse.
    #[test]
    fn small_order_key_cannot_count_at_either_tier() {
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let mut forgery = [0u8; 64];
        forgery[..32].copy_from_slice(&identity);

        let members = vec![ThresholdMember {
            member_id: "attacker".into(),
            ed25519_public_key_base64: b64.encode(identity),
            mldsa65_public_key_base64: None,
            role: None,
        }];
        let sigs = vec![ThresholdSignature {
            member_id: "attacker".into(),
            ed25519_signature_base64: b64.encode(forgery),
            mldsa65_signature_base64: None,
        }];

        // One signature, two unrelated payloads: if either counts, the gate
        // has been fooled without a key.
        for payload in [
            b"transfer 1 token".as_slice(),
            b"HALT THE ACCORD".as_slice(),
        ] {
            assert!(
                verify_threshold_signatures_with_policy(
                    payload,
                    &members,
                    &sigs,
                    1,
                    HybridPolicy::AllowClassicalPending,
                )
                .is_err(),
                "local tier must refuse a small-order-key forgery over {:?}",
                core::str::from_utf8(payload).unwrap()
            );
            assert!(
                verify_threshold_signatures(payload, &members, &sigs, 1).is_err(),
                "federation tier must refuse it too"
            );
        }
    }
}
