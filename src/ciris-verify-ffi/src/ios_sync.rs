//! iOS-specific synchronous validation using blocking I/O.
//!
//! iOS has the same fundamental networking constraints as Android:
//! 1. `getaddrinfo()` can hang for 30s on iOS (IPv6 AAAA query timeout)
//! 2. tokio async I/O from FFI threads is unreliable
//!
//! This module mirrors `android_sync.rs`: the core's blocking client
//! (`ciris_verify_core::mobile_http`). The trust-root check itself is shared
//! (`mobile_trust_root`, CC 5.3.4).

#![cfg(target_os = "ios")]

use std::time::Duration;

use ciris_keyring::PlatformAttestation;
use ciris_verify_core::license::LicenseStatus;
use ciris_verify_core::types::{
    DisclosureSeverity, LicenseStatusRequest, LicenseStatusResponse, MandatoryDisclosure,
    ResponseAttestation, ResponseMetadata, ResponseSignature,
};
use tracing::info;

/// Perform license verification using blocking I/O (no tokio).
///
/// This is the iOS-specific code path that bypasses tokio entirely.
/// Each trust-root host is queried on its own thread.
pub fn get_license_status_blocking(
    _request: &LicenseStatusRequest,
    timeout: Duration,
) -> LicenseStatusResponse {
    info!("iOS sync: Starting blocking license verification (parallel)");
    let start = std::time::Instant::now();

    let now = ciris_verify_core::utc::UtcDateTime::now().timestamp();

    // Trust root (CC 5.3.4): every configured host's GenesisBundle, verified
    // against the baked accord holders, selected by the core's rule.
    let validation = crate::mobile_trust_root::validate_trust_root_blocking(timeout, "iOS sync");
    info!(
        "iOS sync: Validation complete in {:?} - status: {:?}",
        start.elapsed(),
        validation.status
    );

    // Build response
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
            platform: PlatformAttestation::Ios(ciris_keyring::IosAttestation {
                secure_enclave: true,
                app_attest: None,
                device_check_token: None,
            }),
            signature: ResponseSignature {
                classical: Vec::new(),
                classical_algorithm: "Ed25519".to_string(),
                pqc: Vec::new(),
                pqc_algorithm: "ML-DSA-65".to_string(),
                pqc_public_key: Vec::new(),
                signature_mode: "Available".to_string(),
            },
            integrity_valid: true,
            timestamp: now,
        },
        validation: validation.to_validation_results(now),
        metadata: ResponseMetadata {
            protocol_version: "2.0.0".to_string(),
            binary_version: env!("CARGO_PKG_VERSION").to_string(),
            timestamp: now,
            cache_ttl: 300,
            request_id: format!("ios-sync-{}", now),
        },
        runtime_validation: None,
        shutdown_directive: None,
        binary_integrity: None,
    }
}
