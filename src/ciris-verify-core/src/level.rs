//! The attestation level: which of a result's checks passed, read in one place.
//!
//! The levels are a ladder. Each counts only on top of the one before it:
//!
//! | Level | What passed |
//! |---|---|
//! | 1 | This module's file and its code in memory are a reference build's |
//! | 2 | The agent's key is kept by this machine's hardware; on a phone Google's or Apple's device check says so too |
//! | 3 | A trust root was selected |
//! | 4 | The agent's files are the registered build's |
//! | 5 | The audit trail verifies, and the registry knows the agent's key as active |
//!
//! The engine holds no agent key, so it reads the ladder with no evidence of
//! the hardware and gets level 1 at most. Whoever holds the key (the C library)
//! measures the hardware and reads it again
//! ([`FullAttestationResult::settle_level`]).

use ciris_keyring::HardwareType;

use crate::unified::{FullAttestationResult, SelfVerificationResult};

/// What the holder of the agent's key measured of the hardware (Level 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardwareEvidence {
    /// The agent's key is kept by hardware that counts here, and this process
    /// runs on no virtual machine.
    pub key_in_hardware: bool,
    /// A phone: Level 2 also takes the device check of its maker.
    pub needs_device_check: bool,
    /// iOS moves a module's code when it signs and installs an app, so its
    /// functions are not found where the build's table has them. A device
    /// check that passed stands in for that comparison.
    pub code_moved_by_platform: bool,
}

impl HardwareEvidence {
    /// The evidence on this platform: whether the agent's key is kept by
    /// hardware (`key_hardware_backed`, where the key is and not what the
    /// platform could do), the hardware the platform has, and whether this is
    /// a virtual machine.
    #[must_use]
    pub fn measured(
        key_hardware_backed: bool,
        hardware: HardwareType,
        virtual_machine: bool,
    ) -> Self {
        let phone = cfg!(any(target_os = "android", target_os = "ios"));
        Self {
            key_in_hardware: key_hardware_backed
                && !virtual_machine
                && (phone || counts_on_a_desktop(hardware)),
            needs_device_check: phone,
            code_moved_by_platform: cfg!(target_os = "ios"),
        }
    }
}

/// Whether a key in this hardware counts for Level 2 where no device check is
/// made.
const fn counts_on_a_desktop(hardware: HardwareType) -> bool {
    matches!(
        hardware,
        HardwareType::TpmDiscrete | HardwareType::TpmFirmware
    )
}

impl FullAttestationResult {
    /// Read the level, whether it may still rise, and whether the result is
    /// valid, from the checks the result holds and what was measured of the
    /// hardware. `None`: it was not measured.
    ///
    /// `level_pending` is true where Level 2 was not decided: the hardware was
    /// not measured, or a phone's device check has not been reported.
    pub fn settle_level(&mut self, hardware: Option<HardwareEvidence>) {
        let passed = self.checks_by_level(hardware);
        // The ladder ends at the first check that did not pass.
        self.level = passed.iter().take_while(|p| **p).map(|_| 1).sum();
        self.level_pending =
            hardware.is_none_or(|h| h.needs_device_check && self.device_attestation.is_none());
        self.valid = self.checks_total > 0
            && self.checks_passed == self.checks_total
            && self.errors.is_empty();
        tracing::debug!(
            level = self.level,
            level_pending = self.level_pending,
            valid = self.valid,
            checks_by_level = ?passed,
            "attestation level"
        );
    }

    /// The check of each level on its own, Level 1 first.
    fn checks_by_level(&self, hardware: Option<HardwareEvidence>) -> [bool; 5] {
        let device_check = self.device_attestation.as_ref().map(|d| d.verified);
        let own_code = |sv: &SelfVerificationResult| {
            sv.functions_valid
                || (hardware.is_some_and(|h| h.code_moved_by_platform)
                    && device_check == Some(true))
        };
        [
            self.self_verification
                .as_ref()
                .is_some_and(|sv| sv.binary_valid && own_code(sv)),
            hardware.is_some_and(|h| {
                h.key_in_hardware && device_check.unwrap_or(!h.needs_device_check)
            }),
            self.sources.trust_root_verified(),
            self.agent_files_pass(),
            self.audit_trail.as_ref().is_some_and(|a| a.valid)
                && self.registry_key_status == "active",
        ]
    }

    /// Level 4. The module comparison reads the disk and the agent's own
    /// hashes together and decides alone where it was made. Without it, the
    /// file check decides; a file it did not find on disk (a phone holds its
    /// Python inside the app package) is covered by the agent's hashes only.
    fn agent_files_pass(&self) -> bool {
        if let Some(modules) = &self.module_integrity {
            return modules.valid;
        }
        let Some(files) = self.file_integrity.as_ref().and_then(|f| f.full.as_ref()) else {
            return false;
        };
        let python = self
            .python_integrity
            .as_ref()
            .filter(|p| p.was_compared())
            .map(|p| p.valid);
        files.valid && python.unwrap_or(files.files_missing == 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditVerificationResult;
    use crate::unified::{DeviceAttestationCheckResult, SourceCheckResult};
    use serde_json::json;

    /// The agent's key in a TPM, no phone.
    const TPM: HardwareEvidence = HardwareEvidence {
        key_in_hardware: true,
        needs_device_check: false,
        code_moved_by_platform: false,
    };
    const ANDROID: HardwareEvidence = HardwareEvidence {
        needs_device_check: true,
        ..TPM
    };
    const IPHONE: HardwareEvidence = HardwareEvidence {
        code_moved_by_platform: true,
        ..ANDROID
    };

    /// A result in which every check but the hardware's passed.
    fn all_passed() -> FullAttestationResult {
        FullAttestationResult {
            self_verification: Some(SelfVerificationResult {
                binary_valid: true,
                functions_valid: true,
                valid: true,
                ..SelfVerificationResult::default()
            }),
            sources: SourceCheckResult::no_host_asked("test"),
            file_integrity: Some(files(true, 0)),
            audit_trail: Some(audit(true)),
            checks_passed: 6,
            checks_total: 6,
            errors: Vec::new(),
            ..FullAttestationResult::without_checks(
                "active",
                SourceCheckResult::not_run("test"),
                String::new(),
                String::new(),
            )
        }
    }

    fn files(valid: bool, missing: usize) -> crate::unified::IntegrityCheckResult {
        serde_json::from_value(json!({
            "full": {
                "valid": valid, "total_files": 9, "files_checked": 9, "files_passed": 9,
                "files_failed": 0, "files_missing": missing, "files_unexpected": 0,
                "failure_reason": "", "files_found": 9, "partial_check": missing > 0,
            },
            "spot": null, "registry_reachable": true, "manifest_version": null,
        }))
        .unwrap()
    }

    fn python(valid: bool, mode: &str) -> crate::unified::PythonIntegrityResult {
        serde_json::from_value(json!({
            "valid": valid, "modules_checked": 3, "modules_passed": 3, "modules_failed": 0,
            "total_hash_valid": valid, "expected_total_hash": null, "actual_total_hash": "",
            "verification_mode": mode, "failed_modules": {}, "unexpected_modules": [],
            "missing_modules": [], "error": null,
        }))
        .unwrap()
    }

    fn modules(valid: bool) -> crate::unified::ModuleIntegrityResult {
        serde_json::from_value(json!({
            "valid": valid, "manifest_file_count": 9, "filesystem_verified": [],
            "agent_verified": [], "cross_validated": [], "disk_agent_mismatch": {},
            "registry_mismatch": {}, "missing": [], "unexpected": [], "excluded": [],
            "summary": {
                "total_manifest": 9, "verified": 9, "failed": 0, "missing": 0,
                "excluded": 0, "cross_validated": 0,
            },
            "manifest_version": null, "error": null,
        }))
        .unwrap()
    }

    fn audit(valid: bool) -> AuditVerificationResult {
        serde_json::from_value(json!({
            "valid": valid, "total_entries": 1, "entries_verified": 1, "hash_chain_valid": valid,
            "signatures_valid": valid, "genesis_valid": valid, "portal_key_used": true,
            "first_tampered_sequence": null, "errors": [], "verification_time_ms": 1,
            "chain_summary": null,
        }))
        .unwrap()
    }

    fn device(verified: bool) -> Option<DeviceAttestationCheckResult> {
        Some(DeviceAttestationCheckResult {
            platform: "android".into(),
            verified,
            checked_here: false,
            summary: String::new(),
            error: None,
        })
    }

    /// `(level, level_pending)` of a result in which everything passed but what
    /// `change` changes.
    fn level(
        hardware: Option<HardwareEvidence>,
        change: impl FnOnce(&mut FullAttestationResult),
    ) -> (u8, bool) {
        let mut result = all_passed();
        change(&mut result);
        result.settle_level(hardware);
        (result.level, result.level_pending)
    }

    #[test]
    fn a_level_counts_only_on_top_of_the_one_before_it() {
        assert_eq!(level(Some(TPM), |_| {}), (5, false));
        assert_eq!(level(Some(TPM), |r| r.self_verification = None), (0, false));
        for (file, code) in [(false, true), (true, false), (false, false)] {
            let got = level(Some(TPM), |r| {
                let sv = r.self_verification.as_mut().unwrap();
                (sv.binary_valid, sv.functions_valid) = (file, code);
            });
            assert_eq!(got, (0, false), "file {file}, code {code}");
        }
        let no_root = |r: &mut FullAttestationResult| r.sources = SourceCheckResult::not_run("x");
        assert_eq!(level(Some(TPM), no_root), (2, false));
        assert_eq!(level(Some(TPM), |r| r.file_integrity = None), (3, false));
        assert_eq!(level(Some(TPM), |r| r.audit_trail = None), (4, false));
        assert_eq!(
            level(Some(TPM), |r| r.audit_trail = Some(audit(false))),
            (4, false)
        );
        for status in ["not_found", "revoked", "", "ACTIVE"] {
            assert_eq!(
                level(Some(TPM), |r| r.registry_key_status = status.into()),
                (4, false),
                "{status}"
            );
        }
    }

    /// The command line and a Rust caller hold no agent key: Level 1, and the
    /// rest may still come.
    #[test]
    fn with_no_evidence_of_the_hardware_level_1_is_reached_and_the_rest_is_open() {
        assert_eq!(level(None, |_| {}), (1, true));
        assert_eq!(
            level(None, |r| r.device_attestation = device(true)),
            (1, true)
        );
        assert_eq!(level(None, |r| r.self_verification = None), (0, true));
    }

    #[test]
    fn a_key_outside_the_hardware_is_level_1() {
        let file = HardwareEvidence {
            key_in_hardware: false,
            ..TPM
        };
        assert_eq!(level(Some(file), |_| {}), (1, false));
        let on_a_phone = HardwareEvidence {
            key_in_hardware: false,
            ..ANDROID
        };
        assert_eq!(
            level(Some(on_a_phone), |r| r.device_attestation = device(true)),
            (1, false)
        );
    }

    /// The rows a phone is in over its life: no check reported yet, a check
    /// that failed, one that passed.
    #[test]
    fn a_phone_waits_for_its_device_check_and_keeps_level_1_meanwhile() {
        for phone in [ANDROID, IPHONE] {
            let pending = level(Some(phone), |_| {});
            assert_eq!(
                pending,
                (1, true),
                "both halves of Level 1 passed: {phone:?}"
            );
            assert_eq!(
                level(Some(phone), |r| r.device_attestation = device(false)),
                (1, false)
            );
            assert_eq!(
                level(Some(phone), |r| r.device_attestation = device(true)),
                (5, false)
            );
        }
    }

    /// iOS moves the code when it signs the app. Only there, and only with a
    /// device check that passed, the file alone is Level 1.
    #[test]
    fn a_moved_module_is_level_1_only_with_a_device_check() {
        let code_not_found = |checked: Option<bool>| {
            move |r: &mut FullAttestationResult| {
                r.self_verification.as_mut().unwrap().functions_valid = false;
                r.device_attestation = checked.and_then(device);
            }
        };
        assert_eq!(level(Some(IPHONE), code_not_found(Some(true))), (5, false));
        assert_eq!(level(Some(IPHONE), code_not_found(Some(false))), (0, false));
        assert_eq!(level(Some(IPHONE), code_not_found(None)), (0, true));
        assert_eq!(level(Some(ANDROID), code_not_found(Some(true))), (0, false));
        assert_eq!(level(None, code_not_found(Some(true))), (0, true));
        // The file is never taken on trust.
        let file_differs = |r: &mut FullAttestationResult| {
            r.self_verification.as_mut().unwrap().binary_valid = false;
            r.device_attestation = device(true);
        };
        assert_eq!(level(Some(IPHONE), file_differs), (0, false));
    }

    #[test]
    fn level_4_takes_every_listed_file_from_the_disk_or_the_agents_hashes() {
        type Python = Option<(bool, &'static str)>;
        // files valid, missing on disk, Python result, module result: passes?
        let rows: &[(bool, usize, Python, Option<bool>, bool)] = &[
            (true, 0, None, None, true),
            (false, 0, None, None, false),
            // Files that are not on the disk, and nobody hashed them.
            (true, 4, None, None, false),
            (true, 4, Some((true, "record_only")), None, false),
            (true, 0, Some((true, "record_only")), None, true),
            // The agent hashed them.
            (true, 4, Some((true, "full_match")), None, true),
            (true, 4, Some((false, "full_match")), None, false),
            (true, 0, Some((false, "full_match")), None, false),
            // The module comparison decides alone where it was made.
            (false, 4, Some((false, "full_match")), Some(true), true),
            (true, 0, Some((true, "full_match")), Some(false), false),
        ];
        for &(valid, missing, py, module, passes) in rows {
            let got = level(Some(TPM), |r| {
                r.file_integrity = Some(files(valid, missing));
                r.python_integrity = py.map(|(valid, mode)| python(valid, mode));
                r.module_integrity = module.map(modules);
            });
            assert_eq!(
                got.0,
                if passes { 5 } else { 3 },
                "{valid} {missing} {py:?} {module:?}"
            );
        }
    }

    #[test]
    fn a_result_is_valid_when_every_check_passed_and_there_was_one() {
        let valid = |change: fn(&mut FullAttestationResult)| {
            let mut result = all_passed();
            change(&mut result);
            result.settle_level(Some(TPM));
            result.valid
        };
        assert!(valid(|_| {}));
        assert!(!valid(|r| r.checks_passed -= 1));
        assert!(!valid(|r| r.errors.push("no answer".into())));
        assert!(!valid(|r| (r.checks_passed, r.checks_total) = (0, 0)));
    }

    /// What this platform's measurement makes of a key, on a desktop.
    #[test]
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn on_a_desktop_a_tpm_counts_and_a_virtual_machine_does_not() {
        use HardwareType::{SoftwareOnly, TpmDiscrete, TpmFirmware};
        for (backed, hardware, vm, counts) in [
            (true, TpmDiscrete, false, true),
            (true, TpmFirmware, false, true),
            (true, TpmDiscrete, true, false),
            (false, TpmDiscrete, false, false),
            (true, SoftwareOnly, false, false),
        ] {
            let evidence = HardwareEvidence::measured(backed, hardware, vm);
            assert_eq!(
                evidence.key_in_hardware, counts,
                "{backed} {hardware:?} {vm}"
            );
            assert!(!evidence.needs_device_check && !evidence.code_moved_by_platform);
        }
    }
}
