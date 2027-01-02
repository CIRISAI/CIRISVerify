//! The status answer of a phone (`ciris_verify_get_status`).
//!
//! It states what the handle's engine and key found, and no more. The trust
//! root comes over the blocking client ([`crate::mobile_trust_root`]), and the
//! answer carries no signature.

use std::time::Duration;

use ciris_keyring::{
    AndroidAttestation, HardwareType, IosAttestation, PlatformAttestation, SoftwareAttestation,
};
use ciris_verify_core::license::LicenseStatus;
use ciris_verify_core::types::{
    DisclosureSeverity, LicenseStatusResponse, MandatoryDisclosure, ResponseAttestation,
    ResponseMetadata, ResponseSignature,
};

use crate::CirisVerifyHandle;

/// The hardware that holds the engine's key, with no proof of it: a proof asks
/// Google or Apple, which a status call does not.
fn where_the_key_is(hardware: HardwareType) -> PlatformAttestation {
    match hardware {
        HardwareType::AndroidKeystore | HardwareType::AndroidStrongbox => {
            PlatformAttestation::Android(AndroidAttestation {
                key_attestation_chain: Vec::new(),
                play_integrity_token: None,
                strongbox_backed: hardware == HardwareType::AndroidStrongbox,
            })
        },
        HardwareType::IosSecureEnclave => PlatformAttestation::Ios(IosAttestation {
            secure_enclave: true,
            app_attest: None,
            device_check_token: None,
        }),
        _ => PlatformAttestation::Software(SoftwareAttestation::default()),
    }
}

/// Ask the trust-root hosts, `timeout` at most, and state the status.
pub(crate) fn license_status(
    handle: &CirisVerifyHandle,
    timeout: Duration,
) -> LicenseStatusResponse {
    let now = ciris_verify_core::utc::UtcDateTime::now().timestamp();
    let validation = crate::mobile_trust_root::validate_trust_root_blocking(timeout, "phone");
    LicenseStatusResponse {
        // Community until the licensure-row gate exists (same as desktop).
        status: LicenseStatus::UnlicensedCommunity,
        license: None,
        mandatory_disclosure: MandatoryDisclosure {
            text: "COMMUNITY MODE: This is an unlicensed community agent.".to_string(),
            severity: DisclosureSeverity::Warning,
            locale: "en".to_string(),
        },
        attestation: ResponseAttestation {
            platform: where_the_key_is(handle.engine.hardware_type()),
            signature: ResponseSignature {
                classical: Vec::new(),
                classical_algorithm: "none".to_string(),
                pqc: Vec::new(),
                pqc_algorithm: "none".to_string(),
                pqc_public_key: Vec::new(),
                signature_mode: "Unavailable".to_string(),
            },
            integrity_valid: handle.engine.integrity_valid(),
            timestamp: now,
        },
        validation: validation.to_validation_results(now),
        metadata: ResponseMetadata {
            protocol_version: "2.0.0".to_string(),
            binary_version: env!("CARGO_PKG_VERSION").to_string(),
            timestamp: now,
            cache_ttl: 300,
            request_id: format!("{}-{now}", std::env::consts::OS),
        },
        runtime_validation: None,
        shutdown_directive: None,
        // `ciris_verify_run_attestation` compares this module.
        binary_integrity: None,
    }
}
