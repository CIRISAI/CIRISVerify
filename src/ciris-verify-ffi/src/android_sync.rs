//! Android-specific synchronous validation using blocking I/O.
//!
//! Tokio's async I/O doesn't work on Android JNI threads because:
//! 1. The event loop/epoll doesn't poll correctly
//! 2. Worker threads aren't JNI-attached
//!
//! This module provides a completely synchronous code path over the core's
//! blocking client (`ciris_verify_core::mobile_http`), bypassing tokio
//! entirely. The trust-root check is shared with iOS (`mobile_trust_root`,
//! CC 5.3.4).

#![cfg(target_os = "android")]

use std::time::Duration;

use ciris_keyring::{PlatformAttestation, SoftwareAttestation};
use ciris_verify_core::license::LicenseStatus;
use ciris_verify_core::types::{
    DisclosureSeverity, LicenseStatusRequest, LicenseStatusResponse, MandatoryDisclosure,
    ResponseAttestation, ResponseMetadata, ResponseSignature,
};
use tracing::info;

/// Perform license verification using blocking I/O (no tokio).
///
/// This is the Android-specific code path that bypasses tokio entirely.
/// Each trust-root host is queried on its own thread.
pub fn get_license_status_blocking(
    _request: &LicenseStatusRequest,
    timeout: Duration,
) -> LicenseStatusResponse {
    info!("Android sync: Starting blocking license verification (parallel)");
    let start = std::time::Instant::now();

    let now = ciris_verify_core::utc::UtcDateTime::now().timestamp();

    // Trust root (CC 5.3.4): every configured host's GenesisBundle, verified
    // against the baked accord holders, selected by the core's rule.
    let validation =
        crate::mobile_trust_root::validate_trust_root_blocking(timeout, "Android sync");
    info!(
        "Android sync: Validation complete in {:?} - status: {:?}",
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
            platform: PlatformAttestation::Software(SoftwareAttestation {
                key_derivation: "none".to_string(),
                storage: "android-sync".to_string(),
                security_warning: "Android sync path".to_string(),
            }),
            signature: ResponseSignature {
                classical: Vec::new(),
                classical_algorithm: "none".to_string(),
                pqc: Vec::new(),
                pqc_algorithm: "none".to_string(),
                pqc_public_key: Vec::new(),
                signature_mode: "Unavailable".to_string(),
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
            request_id: format!("android-sync-{}", now),
        },
        runtime_validation: None,
        shutdown_directive: None,
        binary_integrity: None, // Android sync path - no self-verification
    }
}
