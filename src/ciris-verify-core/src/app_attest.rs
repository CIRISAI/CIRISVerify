//! Apple App Attest client for iOS hardware attestation.
//!
//! This is a third-party attestation that adds trust but is NOT required.
//! When available, it provides Apple's hardware-backed device integrity
//! verification for iOS devices via DCAppAttestService.
//!
//! ## Flow
//!
//! 1. CIRISVerify calls `RegistryClient::get_app_attest_nonce()` to get a
//!    challenge from the registry
//! 2. iOS app passes nonce to DCAppAttestService (attest_key_sync)
//! 3. App Attest returns CBOR attestation object
//! 4. CIRISVerify calls `RegistryClient::verify_app_attest()` with
//!    attestation + key_id + nonce
//! 5. Verify reads the attestation itself ([`check_here`]): Apple's chain to the
//!    root it carries, the nonce, the key and the app. One that fails goes no
//!    further.
//! 6. The registry answers for what only it knows: that the nonce was its own
//!    and is used once. Both must pass ([`judge`]).
//!
//! ## Trust Model
//!
//! This attestation is ADVISORY - it upgrades trust level when available
//! but CIRISVerify still functions without it. Apple's attestation proves
//! the app runs on genuine Apple hardware with an unmodified app binary.

#[allow(unused_imports)]
use crate::prelude::*;

use serde::{Deserialize, Serialize};

/// Nonce response from registry for App Attest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppAttestNonce {
    /// Base64 URL-safe encoded nonce.
    pub nonce: String,
    /// ISO 8601 expiration timestamp.
    pub expires_at: String,
}

/// Request to verify an App Attest attestation object.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppAttestVerifyRequest {
    /// CBOR-encoded attestation object from DCAppAttestService (base64).
    pub attestation: String,
    /// Key ID from DCAppAttestService.generateKey().
    pub key_id: String,
    /// Nonce used when requesting the attestation.
    pub nonce: String,
}

/// Device environment from Apple attestation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeviceEnvironment {
    /// Environment: "production" or "development".
    #[serde(default)]
    pub environment: String,
    /// Whether the device is genuine Apple hardware.
    #[serde(default)]
    pub is_genuine_device: bool,
    /// Whether the app binary is unmodified.
    #[serde(default)]
    pub is_unmodified_app: bool,
}

/// App identity from Apple attestation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppIdentity {
    /// App ID (team_id.bundle_id).
    #[serde(default)]
    pub app_id: Option<String>,
    /// Team ID from certificate.
    #[serde(default)]
    pub team_id: Option<String>,
    /// Bundle ID.
    #[serde(default)]
    pub bundle_id: Option<String>,
}

/// Receipt from Apple attestation (for fraud risk assessment).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AttestationReceipt {
    /// Receipt type.
    #[serde(default)]
    pub receipt_type: String,
    /// Risk metric (0-100, lower is better).
    #[serde(default)]
    pub risk_metric: Option<u32>,
    /// ISO 8601 creation date.
    #[serde(default)]
    pub creation_date: Option<String>,
}

/// Response from App Attest attestation verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppAttestVerifyResponse {
    /// Overall verification passed.
    pub verified: bool,
    /// Device environment details.
    #[serde(default)]
    pub device_environment: Option<DeviceEnvironment>,
    /// App identity details.
    #[serde(default)]
    pub app_identity: Option<AppIdentity>,
    /// Attestation receipt.
    #[serde(default)]
    pub receipt: Option<AttestationReceipt>,
    /// Error message if verification failed.
    #[serde(default)]
    pub error: Option<String>,
}

impl AppAttestVerifyResponse {
    /// Check if device has genuine Apple hardware attestation.
    pub fn has_genuine_device(&self) -> bool {
        self.device_environment
            .as_ref()
            .map(|d| d.is_genuine_device)
            .unwrap_or(false)
    }

    /// Check if app binary is verified unmodified.
    pub fn is_unmodified_app(&self) -> bool {
        self.device_environment
            .as_ref()
            .map(|d| d.is_unmodified_app)
            .unwrap_or(false)
    }

    /// Check if running in production environment.
    pub fn is_production(&self) -> bool {
        self.device_environment
            .as_ref()
            .map(|d| d.environment == "production")
            .unwrap_or(false)
    }

    /// Get a summary string for logging.
    pub fn summary(&self) -> String {
        if !self.verified {
            return format!(
                "FAILED: {}",
                self.error.as_deref().unwrap_or("unknown error")
            );
        }

        let device = self
            .device_environment
            .as_ref()
            .map(|d| {
                if d.is_genuine_device && d.is_unmodified_app {
                    "GENUINE+UNMODIFIED"
                } else if d.is_genuine_device {
                    "GENUINE"
                } else {
                    "UNVERIFIED"
                }
            })
            .unwrap_or("N/A");

        let env = self
            .device_environment
            .as_ref()
            .map(|d| d.environment.as_str())
            .unwrap_or("N/A");

        format!("OK device={} env={}", device, env)
    }
}

/// The App IDs (team, bundle) of the CIRIS apps.
pub const CIRIS_APP_IDS: &[&str] = &["MHX9MGJ62V.ai.ciris.mobile"];

/// What Verify reads in an attestation itself, with Apple's root from `store`:
/// the chain, that it was made for this nonce and this key, and that the app is
/// one of `app_ids`. The environment is reported and not judged.
///
/// The app hands `attestKey` the SHA-256 of the nonce's text, so that text is
/// the challenge.
///
/// # Errors
/// Why the attestation does not pass, in words.
#[cfg(feature = "host")]
pub fn check_here(
    request: &AppAttestVerifyRequest,
    store: &crate::trust_anchor_store::TrustAnchorStore,
    app_ids: &[&str],
) -> core::result::Result<AppAttestVerifyResponse, String> {
    use crate::device_attestation::{
        verify_apple_app_attest_with_store, AppAttestEnvironment, AppAttestError as Fault,
    };
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    let bytes = |what: &str, text: &str| {
        STANDARD
            .decode(text)
            .map_err(|e| format!("the {what} is not base64: {e}"))
    };
    let object = bytes("attestation", &request.attestation)?;
    let key_id = bytes("key id", &request.key_id)?;
    for app_id in app_ids {
        let verdict = match verify_apple_app_attest_with_store(
            store,
            &object,
            request.nonce.as_bytes(),
            app_id,
            &key_id,
        ) {
            Ok(Some(verdict)) => verdict,
            Ok(None) => return Err("no Apple root to check against".to_string()),
            Err(Fault::AppIdMismatch) => continue,
            Err(e) => return Err(e.to_string()),
        };
        let environment = match verdict.environment {
            AppAttestEnvironment::Production => "production",
            AppAttestEnvironment::Development => "development",
        };
        let (team, bundle) = app_id.split_once('.').unwrap_or(("", app_id));
        return Ok(AppAttestVerifyResponse {
            verified: true,
            device_environment: Some(DeviceEnvironment {
                environment: environment.to_string(),
                is_genuine_device: true,
                is_unmodified_app: true,
            }),
            app_identity: Some(AppIdentity {
                app_id: Some((*app_id).to_string()),
                team_id: Some(team.to_string()),
                bundle_id: Some(bundle.to_string()),
            }),
            receipt: None,
            error: None,
        });
    }
    Err(Fault::AppIdMismatch.to_string())
}

/// The answer on an attestation: it passes only where Verify's own reading and
/// the registry both pass it. The registry is asked only after Verify's own
/// reading passed, and what the answer says of the device and the app is
/// Verify's reading.
pub fn judge<E: core::fmt::Display>(
    here: core::result::Result<AppAttestVerifyResponse, String>,
    ask_registry: impl FnOnce() -> core::result::Result<AppAttestVerifyResponse, E>,
) -> AppAttestVerifyResponse {
    let refused = |error: String| AppAttestVerifyResponse {
        verified: false,
        device_environment: None,
        app_identity: None,
        receipt: None,
        error: Some(error),
    };
    let here = match here {
        Ok(here) => here,
        Err(why) => return refused(format!("attestation_refused: {why}")),
    };
    match ask_registry() {
        Ok(registry) if registry.verified => AppAttestVerifyResponse {
            receipt: registry.receipt,
            ..here
        },
        Ok(registry) => AppAttestVerifyResponse {
            verified: false,
            ..registry
        },
        Err(e) => {
            let said = e.to_string();
            if ["409", "consumed", "expired"]
                .iter()
                .any(|w| said.contains(w))
            {
                refused(
                    "nonce_expired: Nonce already consumed or expired. Get a fresh nonce and re-attest."
                        .to_string(),
                )
            } else {
                refused(format!("Verification failed: {said}"))
            }
        },
    }
}

/// Result type for App Attest operations.
pub type Result<T> = core::result::Result<T, AppAttestError>;

/// App Attest errors.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum AppAttestError {
    /// Registry not reachable.
    NetworkError(String),
    /// Registry returned error.
    RegistryError(String),
    /// App Attest not configured on registry.
    NotConfigured,
    /// Nonce expired or invalid.
    NonceInvalid(String),
    /// Attestation verification failed.
    AttestationFailed(String),
    /// Assertion verification failed.
    AssertionFailed(String),
    /// App Attest not supported on this device.
    NotSupported,
}

impl core::fmt::Display for AppAttestError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NetworkError(msg) => write!(f, "network error: {}", msg),
            Self::RegistryError(msg) => write!(f, "registry error: {}", msg),
            Self::NotConfigured => write!(f, "App Attest not configured on registry"),
            Self::NonceInvalid(msg) => write!(f, "nonce invalid: {}", msg),
            Self::AttestationFailed(msg) => write!(f, "attestation failed: {}", msg),
            Self::AssertionFailed(msg) => write!(f, "assertion failed: {}", msg),
            Self::NotSupported => write!(f, "App Attest not supported on this device"),
        }
    }
}

impl core::error::Error for AppAttestError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verify_response_summary() {
        let response = AppAttestVerifyResponse {
            verified: true,
            device_environment: Some(DeviceEnvironment {
                environment: "production".into(),
                is_genuine_device: true,
                is_unmodified_app: true,
            }),
            app_identity: Some(AppIdentity {
                app_id: Some("TEAMID.ai.ciris.mobile".into()),
                team_id: Some("TEAMID".into()),
                bundle_id: Some("ai.ciris.mobile".into()),
            }),
            receipt: None,
            error: None,
        };

        assert!(response.has_genuine_device());
        assert!(response.is_unmodified_app());
        assert!(response.is_production());
        assert_eq!(
            response.summary(),
            "OK device=GENUINE+UNMODIFIED env=production"
        );
    }

    #[test]
    fn test_failed_response() {
        let response = AppAttestVerifyResponse {
            verified: false,
            device_environment: None,
            app_identity: None,
            receipt: None,
            error: Some("Invalid attestation object".into()),
        };

        assert!(!response.has_genuine_device());
        assert!(!response.is_unmodified_app());
        assert!(!response.is_production());
        assert_eq!(response.summary(), "FAILED: Invalid attestation object");
    }

    #[test]
    fn test_development_environment() {
        let response = AppAttestVerifyResponse {
            verified: true,
            device_environment: Some(DeviceEnvironment {
                environment: "development".into(),
                is_genuine_device: true,
                is_unmodified_app: false,
            }),
            app_identity: None,
            receipt: None,
            error: None,
        };

        assert!(response.has_genuine_device());
        assert!(!response.is_unmodified_app());
        assert!(!response.is_production());
        assert_eq!(response.summary(), "OK device=GENUINE env=development");
    }

    #[test]
    fn test_nonce_serialization() {
        let nonce = AppAttestNonce {
            nonce: "dGVzdF9ub25jZQ".to_string(),
            expires_at: "2026-01-01T00:00:00Z".to_string(),
        };

        let json = serde_json::to_string(&nonce).unwrap();
        let parsed: AppAttestNonce = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.nonce, "dGVzdF9ub25jZQ");
    }

    #[test]
    fn test_verify_request_serialization() {
        let request = AppAttestVerifyRequest {
            attestation: "base64_attestation".to_string(),
            key_id: "test_key_id".to_string(),
            nonce: "test_nonce".to_string(),
        };

        let json = serde_json::to_string(&request).unwrap();
        assert!(json.contains("\"attestation\""));
        assert!(json.contains("key_id"));
    }

    #[test]
    fn test_error_display() {
        assert_eq!(
            AppAttestError::NotSupported.to_string(),
            "App Attest not supported on this device"
        );
        assert_eq!(
            AppAttestError::NotConfigured.to_string(),
            "App Attest not configured on registry"
        );
        assert_eq!(
            AppAttestError::AttestationFailed("bad cert".into()).to_string(),
            "attestation failed: bad cert"
        );
    }
}

#[cfg(all(test, feature = "host"))]
mod own_reading {
    use super::*;
    use crate::device_attestation::tests::{mock_app_attest, DEV_AAGUID, PROD_AAGUID};
    use crate::trust_anchor_store::{
        environments, CasAndTas, ConciseTaStore, EnvironmentGroup, Purpose, TrustAnchor,
        TrustAnchorStore,
    };
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    const APP: &str = CIRIS_APP_IDS[0];
    const NONCE: &str = "the-hosts-nonce_7";

    /// An attestation of `app` for `NONCE`, and a store holding its mock root.
    fn attested(app: &str, aaguid: &[u8; 16]) -> (AppAttestVerifyRequest, TrustAnchorStore) {
        let (object, root, key_id) = mock_app_attest(app, NONCE.as_bytes(), aaguid, 0);
        let store = TrustAnchorStore::new().with_store(ConciseTaStore {
            store_identity: None,
            environments: vec![EnvironmentGroup::named(environments::APPLE_APP_ATTEST)],
            purposes: vec![Purpose::KeyAttestation],
            keys: CasAndTas {
                tas: vec![TrustAnchor::x509(root)],
                cas: vec![],
            },
        });
        let request = AppAttestVerifyRequest {
            attestation: STANDARD.encode(object),
            key_id: STANDARD.encode(key_id),
            nonce: NONCE.to_string(),
        };
        (request, store)
    }

    fn registry(verified: bool) -> AppAttestVerifyResponse {
        AppAttestVerifyResponse {
            verified,
            device_environment: Some(DeviceEnvironment {
                environment: "production".to_string(),
                is_genuine_device: true,
                is_unmodified_app: true,
            }),
            app_identity: None,
            receipt: None,
            error: (!verified).then(|| "no".to_string()),
        }
    }

    #[test]
    fn verify_reads_the_attestation_itself() {
        for (aaguid, environment) in [(PROD_AAGUID, "production"), (DEV_AAGUID, "development")] {
            let (request, store) = attested(APP, aaguid);
            let here = check_here(&request, &store, CIRIS_APP_IDS).unwrap();
            assert_eq!(here.device_environment.unwrap().environment, environment);
            assert_eq!(here.app_identity.unwrap().app_id.as_deref(), Some(APP));
        }
    }

    /// The registry's word alone passes nothing: it is not even asked about an
    /// attestation that Verify refuses.
    #[test]
    fn an_attestation_verify_refuses_goes_no_further() {
        let (good, store) = attested(APP, PROD_AAGUID);
        let (other_app, other_store) = attested("TEAMID1234.another.app", PROD_AAGUID);
        let changed = |change: fn(&mut AppAttestVerifyRequest)| {
            let mut request = good.clone();
            change(&mut request);
            request
        };
        for (what, request, store) in [
            ("another nonce", changed(|r| r.nonce.push('x')), &store),
            (
                "another key",
                changed(|r| r.key_id = STANDARD.encode([0; 32])),
                &store,
            ),
            ("no base64", changed(|r| r.attestation = "%".into()), &store),
            ("another app", other_app, &other_store),
            ("another root", good.clone(), &other_store),
            (
                "Apple's own root",
                good.clone(),
                crate::trust_root::custody_roots(),
            ),
        ] {
            let here = check_here(&request, store, CIRIS_APP_IDS);
            assert!(here.is_err(), "{what}");
            let answer = judge(here, || -> Result<AppAttestVerifyResponse> {
                panic!("{what}: the registry was asked")
            });
            assert!(!answer.verified, "{what}");
            assert!(answer.error.unwrap().starts_with("attestation_refused: "));
        }
    }

    #[test]
    fn both_must_pass() {
        let here = || {
            let (request, store) = attested(APP, DEV_AAGUID);
            check_here(&request, &store, CIRIS_APP_IDS)
        };
        let answer = judge(here(), || Ok::<_, String>(registry(true)));
        assert!(answer.verified);
        // What is said of the device is what Verify read, not what it was told.
        assert!(!answer.is_production());

        assert!(!judge(here(), || Ok::<_, String>(registry(false))).verified);
        let used = judge(here(), || Err("HTTP error: 409 (nonce)"));
        assert!(!used.verified && used.error.unwrap().starts_with("nonce_expired"));
        let down = judge(here(), || Err("connection refused"));
        assert!(!down.verified && down.error.unwrap().contains("connection refused"));
    }
}
