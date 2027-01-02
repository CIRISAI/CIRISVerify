//! Main license verification engine.
//!
//! This module implements the complete verification flow:
//! 1. Binary integrity check
//! 2. Trust-root validation (CC 5.3.4)
//! 3. Licence gate (community until licensure rows are evaluated)
//! 4. Hardware tier restriction
//! 5. Response attestation
//!
//! ## Security Properties
//!
//! - Fail-secure: All errors degrade to MORE restrictive modes
//! - Trust root: a verified GenesisBundle must be selected; equivocating hosts select none
//! - Hardware-bound: Responses signed by hardware-protected keys
//! - Mandatory disclosure: Cannot be suppressed or modified

use std::sync::Arc;

#[cfg(feature = "pqc")]
use ciris_crypto::{MlDsa65Signer, PqcSigner};
use ciris_keyring::{
    HardwareSigner, HardwareType, PlatformAttestation, SoftwareAttestation, StorageDescriptor,
};
use tracing::{debug, error, info, instrument, warn};

use crate::cache::LicenseCache;
use crate::config::VerifyConfig;
use crate::error::VerifyError;
use crate::license::{LicenseDetails, LicenseStatus, LicenseType};
use crate::registry::{self, RegistryClient};
use crate::transparency::{TransparencyEntry, TransparencyLog};
use crate::types::{
    AttestationProof, BinaryIntegrityStatus, CapabilityCheckResponse, DisclosureSeverity,
    EnforcementAction, LicenseStatusRequest, LicenseStatusResponse, MandatoryDisclosure,
    ResponseAttestation, ResponseMetadata, ResponseSignature, RuntimeValidation, RuntimeViolation,
    ShutdownDirective, ShutdownType, ValidationResults, ValidationStatus, ViolationSeverity,
};
use crate::validation::{TrustRootValidator, ValidationResult};
use crate::watchdog::ShutdownWatchdog;

/// The main license verification engine.
///
/// This is the primary entry point for all verification operations.
pub struct LicenseEngine {
    /// Configuration.
    config: VerifyConfig,
    /// Trust-root validator (CC 5.3.4).
    trust_root_validator: TrustRootValidator,
    /// License cache for offline operation.
    cache: LicenseCache,
    /// Hardware signer for attestation.
    hw_signer: Arc<dyn HardwareSigner>,
    /// ML-DSA-65 PQC signer for hybrid attestation (software-based).
    #[cfg(feature = "pqc")]
    pqc_signer: Option<MlDsa65Signer>,
    /// Binary integrity flag (set at startup).
    integrity_valid: bool,
    /// Transparency log for tamper-evident audit trail (license domain).
    transparency_log: TransparencyLog<TransparencyEntry>,
    /// Shutdown watchdog for enforcing covenant invocations.
    watchdog: ShutdownWatchdog,
    /// Registry client for fetching manifests.
    registry_client: Option<RegistryClient>,
    /// Cached binary integrity verification result.
    binary_integrity_cache: std::sync::RwLock<Option<BinaryIntegrityStatus>>,
}

impl LicenseEngine {
    /// Create a new license engine with default configuration.
    ///
    /// # Errors
    ///
    /// Returns error if initialization fails.
    pub fn new() -> Result<Self, VerifyError> {
        Self::with_config(VerifyConfig::default())
    }

    /// Create a new license engine with custom configuration.
    ///
    /// # Errors
    ///
    /// Returns error if initialization fails.
    pub fn with_config(config: VerifyConfig) -> Result<Self, VerifyError> {
        info!(
            https = %config.https_endpoint,
            trust_root_hosts = config.trust_root_endpoints().len(),
            key_alias = %config.key_alias,
            "LicenseEngine: starting initialization"
        );
        let trust_root_validator =
            TrustRootValidator::new(config.trust_root_endpoints(), config.timeout);

        // Initialize license cache with persistent storage
        info!(
            cache_ttl = config.cache_ttl.as_secs(),
            cache_dir = ?config.cache_dir,
            "LicenseEngine: creating license cache"
        );
        let cache = LicenseCache::new(
            &config.key_alias,
            config.cache_dir.clone(),
            config.cache_ttl,
        );

        // Initialize hardware signer (synchronous)
        info!(
            "LicenseEngine: initializing platform signer (key_alias={})",
            config.key_alias
        );
        let hw_signer = ciris_keyring::get_platform_signer(&config.key_alias)?;
        info!(
            hardware_type = ?hw_signer.hardware_type(),
            algorithm = ?hw_signer.algorithm(),
            "LicenseEngine: platform signer ready"
        );

        // Initialize ML-DSA-65 PQC signer (software-based, always available)
        #[cfg(feature = "pqc")]
        let pqc_signer = match MlDsa65Signer::new() {
            Ok(signer) => {
                info!(
                    pqc_public_key_size = signer.public_key().map(|k| k.len()).unwrap_or(0),
                    "LicenseEngine: ML-DSA-65 PQC signer initialized (software)"
                );
                Some(signer)
            },
            Err(e) => {
                warn!("LicenseEngine: ML-DSA-65 PQC signer unavailable: {}", e);
                None
            },
        };

        // Check binary integrity at startup
        info!("LicenseEngine: checking binary integrity");
        let integrity_valid = verify_binary_integrity();

        // Initialize registry client for manifest fetching
        info!(
            "LicenseEngine: creating registry client → {}",
            config.https_endpoint
        );
        let registry_client = RegistryClient::new(&config.https_endpoint, config.timeout).ok();

        info!(
            hardware_type = ?hw_signer.hardware_type(),
            integrity_valid = integrity_valid,
            pqc_available = cfg!(feature = "pqc"),
            registry_available = registry_client.is_some(),
            "LicenseEngine: initialization complete"
        );

        Ok(Self {
            config,
            trust_root_validator,
            cache,
            hw_signer: Arc::from(hw_signer),
            #[cfg(feature = "pqc")]
            pqc_signer,
            integrity_valid,
            transparency_log: TransparencyLog::<TransparencyEntry>::new_license_log(
                "ciris-license-log",
                None,
            ),
            watchdog: ShutdownWatchdog::new(),
            registry_client,
            binary_integrity_cache: std::sync::RwLock::new(None),
        })
    }

    /// Create a license engine with a custom hardware signer.
    ///
    /// Useful for testing with mock signers.
    pub fn with_signer(
        config: VerifyConfig,
        hw_signer: Arc<dyn HardwareSigner>,
    ) -> Result<Self, VerifyError> {
        let trust_root_validator =
            TrustRootValidator::new(config.trust_root_endpoints(), config.timeout);

        let cache = LicenseCache::new(
            &config.key_alias,
            config.cache_dir.clone(),
            config.cache_ttl,
        );

        #[cfg(feature = "pqc")]
        let pqc_signer = MlDsa65Signer::new().ok();

        let registry_client = RegistryClient::new(&config.https_endpoint, config.timeout).ok();

        Ok(Self {
            config,
            trust_root_validator,
            cache,
            hw_signer,
            #[cfg(feature = "pqc")]
            pqc_signer,
            integrity_valid: true, // Assume valid for testing
            transparency_log: TransparencyLog::<TransparencyEntry>::new_license_log(
                "ciris-license-log",
                None,
            ),
            watchdog: ShutdownWatchdog::new(),
            registry_client,
            binary_integrity_cache: std::sync::RwLock::new(None),
        })
    }

    /// Get a reference to the hardware signer.
    ///
    /// This provides access to the platform-specific hardware security module
    /// (TPM, Android Keystore, iOS Secure Enclave) for attestation operations.
    pub fn hw_signer(&self) -> &Arc<dyn HardwareSigner> {
        &self.hw_signer
    }

    /// Whether no debugger and no hooking tool was found when the engine was
    /// made ([`crate::security::is_debugger_attached`],
    /// [`crate::security::detect_hooks`]). A debug build does not look and says
    /// `true`.
    #[must_use]
    pub fn integrity_valid(&self) -> bool {
        self.integrity_valid
    }

    /// Get the current license status.
    ///
    /// This is the main verification entry point.
    ///
    /// # Security
    ///
    /// This method implements fail-secure behavior - always degrade, never block:
    /// - Binary integrity failed → COMMUNITY MODE
    /// - VM/emulator detected → COMMUNITY MODE
    /// - Rooted/jailbroken → COMMUNITY MODE
    /// - Sources disagree → COMMUNITY MODE (with alert)
    /// - Verification failed → COMMUNITY MODE
    /// - License expired/revoked → COMMUNITY MODE
    ///
    /// We are 100% open source - nothing should be fully stopped.
    #[instrument(skip(self, request), fields(deployment_id = %request.deployment_id))]
    pub async fn get_license_status(
        &self,
        request: LicenseStatusRequest,
    ) -> Result<LicenseStatusResponse, VerifyError> {
        // Validate request
        request.validate().map_err(|e| VerifyError::ConfigError {
            message: e.to_string(),
        })?;

        // 1. Binary integrity check - degrade to COMMUNITY, never LOCKDOWN
        // We are 100% open source - nothing should be fully stopped
        if !self.integrity_valid {
            warn!("Binary integrity check failed - degrading to COMMUNITY tier");
            // Continue with verification but will be capped at COMMUNITY
        }

        // 2. Trust-root validation
        info!("Starting trust-root validation (CC 5.3.4)...");
        let validation = self.trust_root_validator.validate_trust_root().await;

        info!(
            validation_status = ?validation.status,
            reachable = validation.reachable_count(),
            agreeing = validation.agreeing_count(),
            configured = validation.sources.len(),
            "Trust-root validation complete"
        );

        // Handle validation status
        match validation.status {
            ValidationStatus::SourcesDisagree => {
                error!("SECURITY ALERT: a fork of the genesis was found");
                return Ok(self
                    .build_error_response(
                        LicenseStatus::ErrorSourcesDisagree,
                        "SECURITY ALERT: A second genesis signed by the same accord \
                     holders was found (a fork). No trust root is selected.",
                        &request,
                    )
                    .await);
            },
            ValidationStatus::NoSourcesReachable => {
                warn!("No trust-root host reachable; operating in community mode");
                return Ok(self
                    .build_error_response(
                        LicenseStatus::ErrorVerificationFailed,
                        "Cannot reach any trust-root host. Operating in community mode.",
                        &request,
                    )
                    .await);
            },
            ValidationStatus::ValidationError => {
                warn!("No trust-root host served a bundle that verifies; community mode");
                return Ok(self
                    .build_error_response(
                        LicenseStatus::ErrorVerificationFailed,
                        "No trust-root host served a GenesisBundle that verifies against \
                         the baked accord holders. Operating in community mode.",
                        &request,
                    )
                    .await);
            },
            ValidationStatus::AllSourcesAgree | ValidationStatus::PartialAgreement => {
                debug!("Source validation passed");
            },
        }

        // 4. Get or verify license details
        let license_details = self
            .get_license_details(&request.deployment_id, &validation)
            .await;

        // 5. Apply hardware tier restriction
        let (final_status, final_license) = self.apply_hardware_restriction(license_details);

        // 5a. Verify agent integrity against registry (v1.2.0)
        let (final_status, final_license) = if request.agent_hash.is_some() {
            match self
                .verify_agent_integrity(&request, final_license.as_ref())
                .await
            {
                Ok(()) => (final_status, final_license),
                Err(msg) => {
                    warn!("Agent integrity check failed: {}", msg);
                    // Fail-secure: degrade to community
                    (LicenseStatus::UnlicensedCommunity, None)
                },
            }
        } else {
            (final_status, final_license)
        };

        // 5b. Validate runtime template/actions (v1.2.0)
        let runtime_validation =
            if request.running_template.is_some() || request.active_actions.is_some() {
                Some(self.validate_runtime(&request, final_license.as_ref()))
            } else {
                None
            };

        // 5c. Check for pending shutdown directives
        let shutdown_directive = self.watchdog.get_pending_directive(&request.deployment_id);

        // 5d. If runtime validation has critical violation, issue shutdown
        if let Some(ref rv) = runtime_validation {
            if rv.enforcement_action == EnforcementAction::Shutdown {
                let directive = ShutdownDirective {
                    shutdown_type: ShutdownType::Immediate,
                    reason: "Critical runtime violation detected".to_string(),
                    deadline_seconds: 30,
                    incident_id: generate_request_id(),
                    issued_by: "CIRISVerify".to_string(),
                };
                self.watchdog
                    .issue_shutdown(&request.deployment_id, directive);
            }
        }

        // 6. Cache the result
        if let Some(ref license) = final_license {
            self.cache.put(license);
        }

        // 7. Binary self-verification against registry
        let binary_integrity = self.verify_binary_integrity_from_registry().await;
        info!(
            binary_status = %binary_integrity.status,
            binary_matches = binary_integrity.matches,
            "Binary self-verification complete"
        );

        // 8. Build response with attestation
        let mut response = self
            .build_success_response(final_status, final_license, &request, &validation)
            .await;

        // Attach runtime validation, shutdown directive, and binary integrity
        response.runtime_validation = runtime_validation;
        response.shutdown_directive = shutdown_directive
            .or_else(|| self.watchdog.get_pending_directive(&request.deployment_id));
        response.binary_integrity = Some(binary_integrity);

        // 9. Append to transparency log (non-fatal on failure)
        // There is no signed revocation-list revision under the CC: revocation
        // is the `federation_revocations` quorum rows (persist V058), which the
        // licensure path will read. The log records 0.
        let rev = 0;
        if let Err(e) = self.transparency_log.append_license(
            &request.deployment_id,
            response.status,
            validation.status,
            rev,
        ) {
            warn!("Transparency log append failed: {}", e);
        }

        Ok(response)
    }

    /// Check if a specific capability is allowed.
    #[instrument(skip(self))]
    pub async fn check_capability(
        &self,
        capability: &str,
        _action: &str,
        required_tier: u8,
    ) -> Result<CapabilityCheckResponse, VerifyError> {
        // Check capability against cached license with full validation
        let request = LicenseStatusRequest {
            deployment_id: self.config.key_alias.clone(),
            challenge_nonce: vec![0u8; 32],
            force_refresh: false,
            agent_hash: None,
            template_hash: None,
            running_template: None,
            active_actions: None,
            current_stewardship_tier: None,
        };

        let status = self.get_license_status(request).await?;

        let allowed = match status.license {
            Some(ref license) => {
                // Check if capability is granted
                let has_capability = license
                    .capabilities
                    .iter()
                    .any(|c| c == capability || capability.starts_with(c));

                // Check if denied
                let is_denied = license
                    .capabilities_denied
                    .iter()
                    .any(|c| c == capability || capability.starts_with(c));

                // Check tier
                let tier_ok = (license.max_autonomy_tier as u8) >= required_tier;

                has_capability && !is_denied && tier_ok
            },
            None => false,
        };

        Ok(CapabilityCheckResponse {
            allowed,
            denial_reason: if !allowed {
                Some("Capability not granted or tier insufficient".to_string())
            } else {
                None
            },
            required_conditions: vec![],
            suggested_alternative: None,
        })
    }

    /// Get the current configuration.
    #[must_use]
    pub fn config(&self) -> &VerifyConfig {
        &self.config
    }

    /// Get the hardware type of the signer.
    #[must_use]
    pub fn hardware_type(&self) -> HardwareType {
        self.hw_signer.hardware_type()
    }

    /// Get the storage descriptor of the underlying signer.
    ///
    /// Surfaces where the identity material lives (hardware HSM,
    /// software seed file, OS keyring, in-memory) so callers can detect
    /// ephemeral storage at boot and surface it on `/health`. See the
    /// `HardwareSigner::storage_descriptor` docstring for the full
    /// stability contract.
    #[must_use]
    pub fn storage_descriptor(&self) -> StorageDescriptor {
        self.hw_signer.storage_descriptor()
    }

    /// Sign data using the hardware-bound private key.
    ///
    /// This is the vault-style interface: the agent delegates signing to
    /// CIRISVerify, which uses the hardware security module. The private
    /// key never leaves the secure hardware.
    pub async fn sign(&self, data: &[u8]) -> Result<Vec<u8>, VerifyError> {
        Ok(self.hw_signer.sign(data).await?)
    }

    /// Get the public key from the hardware-bound keypair.
    pub async fn public_key(&self) -> Result<Vec<u8>, VerifyError> {
        Ok(self.hw_signer.public_key().await?)
    }

    /// Get the algorithm name as a string.
    #[must_use]
    pub fn algorithm_name(&self) -> String {
        format!("{:?}", self.hw_signer.algorithm())
    }

    /// Export a remote attestation proof for third-party verification.
    ///
    /// The proof contains:
    /// 1. Platform attestation from HSM
    /// 2. Classical + PQC public keys
    /// 3. Bound dual signatures over the challenge
    /// 4. Merkle root from transparency log
    ///
    /// # Arguments
    ///
    /// * `challenge` - Verifier-provided challenge nonce (must be >= 32 bytes)
    ///
    /// # Errors
    ///
    /// Returns error if challenge is too short or signing fails.
    pub async fn export_attestation_proof(
        &self,
        challenge: &[u8],
    ) -> Result<AttestationProof, VerifyError> {
        // Validate challenge length
        if challenge.len() < 32 {
            return Err(VerifyError::ConfigError {
                message: format!(
                    "Challenge must be at least 32 bytes, got {}",
                    challenge.len()
                ),
            });
        }

        // Get platform attestation
        let platform_attestation = self.hw_signer.attestation().await.unwrap_or_else(|_| {
            ciris_keyring::PlatformAttestation::Software(
                ciris_keyring::SoftwareAttestation::default(),
            )
        });

        // Get public keys
        let hardware_public_key = self.hw_signer.public_key().await?;
        let hardware_algorithm = format!("{:?}", self.hw_signer.algorithm());

        // Step 1: Classical signature over challenge (hardware-bound)
        let classical_signature = self.hw_signer.sign(challenge).await?;

        // Step 2: PQC signature over (challenge || classical_sig) — bound
        #[cfg(feature = "pqc")]
        let (pqc_signature, pqc_public_key, pqc_algorithm) = if let Some(ref pqc) = self.pqc_signer
        {
            let mut bound_payload = Vec::with_capacity(challenge.len() + classical_signature.len());
            bound_payload.extend_from_slice(challenge);
            bound_payload.extend_from_slice(&classical_signature);

            let sig =
                pqc.sign(&bound_payload)
                    .map_err(|e| VerifyError::SignatureVerificationFailed {
                        reason: format!("PQC signing failed: {}", e),
                    })?;
            let pk = pqc
                .public_key()
                .map_err(|e| VerifyError::SignatureVerificationFailed {
                    reason: format!("PQC public key failed: {}", e),
                })?;

            (sig, pk, "ML-DSA-65".to_string())
        } else {
            (vec![], vec![], "NONE".to_string())
        };

        #[cfg(not(feature = "pqc"))]
        let (pqc_signature, pqc_public_key, pqc_algorithm) = (vec![], vec![], "NONE".to_string());

        // Report VM status for transparency (does NOT block on desktop)
        let running_in_vm = crate::security::is_emulator();

        Ok(AttestationProof {
            platform_attestation,
            hardware_public_key,
            hardware_algorithm,
            pqc_public_key,
            pqc_algorithm,
            challenge: challenge.to_vec(),
            classical_signature,
            pqc_signature,
            merkle_root: self.transparency_log.merkle_root().unwrap_or([0u8; 32]),
            log_entry_count: self.transparency_log.entry_count().unwrap_or(0),
            generated_at: crate::utc::UtcDateTime::now().timestamp(),
            binary_version: env!("CARGO_PKG_VERSION").to_string(),
            hardware_type: format!("{:?}", self.hw_signer.hardware_type()),
            running_in_vm,
        })
    }

    // ========================================================================
    // Private helpers
    // ========================================================================

    /// Verify binary integrity against registry manifest.
    ///
    /// Fetches the binary manifest from the registry and verifies that the
    /// running CIRISVerify binary matches the expected hash for this target.
    /// Results are cached to avoid repeated network calls.
    ///
    /// This is the "who watches the watchmen" check - self-verification.
    async fn verify_binary_integrity_from_registry(&self) -> BinaryIntegrityStatus {
        let version = env!("CARGO_PKG_VERSION");
        let target = registry::current_target();
        let now = crate::utc::UtcDateTime::now().timestamp();

        // Check cache first
        if let Ok(cache) = self.binary_integrity_cache.read() {
            if let Some(ref cached) = *cache {
                // Use cached result if less than 5 minutes old
                if now - cached.verified_at < 300 {
                    return cached.clone();
                }
            }
        }

        // Compute self hash
        let actual_hash = match registry::compute_self_hash() {
            Ok(h) => h,
            Err(e) => {
                let status = BinaryIntegrityStatus {
                    status: "unavailable".to_string(),
                    version: version.to_string(),
                    target: target.to_string(),
                    actual_hash: None,
                    expected_hash: None,
                    matches: false,
                    error: Some(format!("Failed to compute self hash: {}", e)),
                    verified_at: now,
                };
                self.cache_binary_integrity(&status);
                return status;
            },
        };

        // Fetch manifest from registry
        let Some(ref client) = self.registry_client else {
            let status = BinaryIntegrityStatus {
                status: "unavailable".to_string(),
                version: version.to_string(),
                target: target.to_string(),
                actual_hash: Some(actual_hash),
                expected_hash: None,
                matches: false,
                error: Some("Registry client not available".to_string()),
                verified_at: now,
            };
            self.cache_binary_integrity(&status);
            return status;
        };

        // Engine self-verify reads its OWN binary manifest, so project is
        // the engine's own configured identity (typically "ciris-verify").
        let manifest = match client
            .get_binary_manifest(&self.config.project, version)
            .await
        {
            Ok(m) => m,
            Err(e) => {
                let status = BinaryIntegrityStatus {
                    status: "unavailable".to_string(),
                    version: version.to_string(),
                    target: target.to_string(),
                    actual_hash: Some(actual_hash),
                    expected_hash: None,
                    matches: false,
                    error: Some(format!("Failed to fetch manifest: {}", e)),
                    verified_at: now,
                };
                self.cache_binary_integrity(&status);
                return status;
            },
        };

        // Get expected hash for our target
        let expected_hash = match manifest.binaries.get(target) {
            Some(h) => h.strip_prefix("sha256:").unwrap_or(h).to_string(),
            None => {
                let status = BinaryIntegrityStatus {
                    status: "not_found".to_string(),
                    version: version.to_string(),
                    target: target.to_string(),
                    actual_hash: Some(actual_hash),
                    expected_hash: None,
                    matches: false,
                    error: Some(format!("No manifest entry for target '{}'", target)),
                    verified_at: now,
                };
                self.cache_binary_integrity(&status);
                return status;
            },
        };

        // Constant-time comparison
        use subtle::ConstantTimeEq;
        let actual_bytes = hex::decode(&actual_hash).unwrap_or_default();
        let expected_bytes = hex::decode(&expected_hash).unwrap_or_default();
        let matches: bool = actual_bytes.ct_eq(&expected_bytes).into();

        let status = BinaryIntegrityStatus {
            status: if matches { "verified" } else { "tampered" }.to_string(),
            version: version.to_string(),
            target: target.to_string(),
            actual_hash: Some(actual_hash),
            expected_hash: Some(expected_hash),
            matches,
            error: if matches {
                None
            } else {
                Some("Binary hash does not match registry manifest".to_string())
            },
            verified_at: now,
        };

        self.cache_binary_integrity(&status);
        status
    }

    /// Cache binary integrity status.
    fn cache_binary_integrity(&self, status: &BinaryIntegrityStatus) {
        if let Ok(mut cache) = self.binary_integrity_cache.write() {
            *cache = Some(status.clone());
        }
    }

    /// Verify agent integrity against the registry.
    ///
    /// Checks the request's template_hash against the licence's, and looks
    /// the agent_hash up in the registry.
    ///
    /// The registry lookup is advisory: a hash the registry does not hold,
    /// or an unreachable registry, still returns `Ok(())`.
    async fn verify_agent_integrity(
        &self,
        request: &LicenseStatusRequest,
        license: Option<&LicenseDetails>,
    ) -> Result<(), String> {
        let agent_hash = match &request.agent_hash {
            Some(h) if !h.is_empty() => h,
            _ => return Ok(()), // No hash provided, skip check
        };

        // If we have a license with a template_hash, verify it matches the request
        if let (Some(req_template_hash), Some(lic)) = (&request.template_hash, license) {
            if !lic.template_hash.is_empty() && !req_template_hash.is_empty() {
                if lic.template_hash != *req_template_hash {
                    return Err(format!(
                        "Template hash mismatch: license has {}, agent reports {}",
                        hex::encode(&lic.template_hash),
                        hex::encode(req_template_hash)
                    ));
                }
                debug!("Template hash verified against license");
            }
        }

        // Query registry to verify agent_hash is registered (if client available)
        // This is advisory - we proceed even if registry is unreachable
        if let Some(ref client) = self.registry_client {
            let hash_hex = hex::encode(agent_hash);
            match client.get_build_by_hash(&hash_hex).await {
                Ok(build) => {
                    info!(
                        agent_hash = %hash_hex,
                        version = %build.version,
                        "Agent hash verified against registry"
                    );
                },
                Err(e) => {
                    // Non-fatal: registry may not have this hash yet
                    debug!(
                        agent_hash = %hash_hex,
                        error = %e,
                        "Agent hash not found in registry (non-fatal, may be new deployment)"
                    );
                },
            }
        } else {
            debug!(
                agent_hash = hex::encode(agent_hash),
                "Agent integrity check passed (registry client not available)"
            );
        }

        Ok(())
    }

    /// Validate runtime state against licensed template constraints.
    ///
    /// Checks:
    /// 1. running_template matches licensed identity_template
    /// 2. active_actions are subset of permitted_actions
    /// 3. current_stewardship_tier <= licensed stewardship_tier
    fn validate_runtime(
        &self,
        request: &LicenseStatusRequest,
        license: Option<&LicenseDetails>,
    ) -> RuntimeValidation {
        let mut violations = Vec::new();

        let license = match license {
            Some(l) if !l.identity_template.is_empty() => l,
            _ => {
                // No license or no template enforcement — pass
                return RuntimeValidation {
                    valid: true,
                    violations: vec![],
                    enforcement_action: EnforcementAction::None,
                };
            },
        };

        // Check running template matches
        if let Some(ref running) = request.running_template {
            if !running.is_empty() && *running != license.identity_template {
                violations.push(RuntimeViolation {
                    description: format!(
                        "Running template '{}' does not match licensed template '{}'",
                        running, license.identity_template
                    ),
                    severity: ViolationSeverity::Critical,
                    field: "running_template".to_string(),
                    expected: license.identity_template.clone(),
                    actual: running.clone(),
                });
            }
        }

        // Check active actions are subset of permitted
        if let Some(ref active) = request.active_actions {
            if !license.permitted_actions.is_empty() {
                for action in active {
                    if !license.permitted_actions.contains(action) {
                        violations.push(RuntimeViolation {
                            description: format!(
                                "Action '{}' is not in permitted actions list",
                                action
                            ),
                            severity: ViolationSeverity::Error,
                            field: "active_actions".to_string(),
                            expected: format!("one of {:?}", license.permitted_actions),
                            actual: action.clone(),
                        });
                    }
                }
            }
        }

        // Check stewardship tier
        if let Some(current_tier) = request.current_stewardship_tier {
            if current_tier > license.stewardship_tier {
                violations.push(RuntimeViolation {
                    description: format!(
                        "Current stewardship tier {} exceeds licensed tier {}",
                        current_tier, license.stewardship_tier
                    ),
                    severity: ViolationSeverity::Error,
                    field: "stewardship_tier".to_string(),
                    expected: license.stewardship_tier.to_string(),
                    actual: current_tier.to_string(),
                });
            }
        }

        // Determine enforcement action based on worst violation severity
        let enforcement_action = if violations.is_empty() {
            EnforcementAction::None
        } else {
            let worst = violations
                .iter()
                .map(|v| &v.severity)
                .max_by_key(|s| match s {
                    ViolationSeverity::Warning => 0,
                    ViolationSeverity::Error => 1,
                    ViolationSeverity::Critical => 2,
                })
                .unwrap_or(&ViolationSeverity::Warning);

            match worst {
                ViolationSeverity::Warning => EnforcementAction::Warn,
                ViolationSeverity::Error => EnforcementAction::Degrade,
                ViolationSeverity::Critical => EnforcementAction::Shutdown,
            }
        };

        let valid = violations.is_empty();

        if !valid {
            warn!(
                violation_count = violations.len(),
                enforcement = ?enforcement_action,
                "Runtime validation found violations"
            );
        }

        RuntimeValidation {
            valid,
            violations,
            enforcement_action,
        }
    }

    /// Get the transparency log.
    pub fn transparency_log(&self) -> &TransparencyLog<TransparencyEntry> {
        &self.transparency_log
    }

    /// Get the shutdown watchdog.
    pub fn watchdog(&self) -> &ShutdownWatchdog {
        &self.watchdog
    }

    /// The licence gate.
    ///
    /// **Community until the licensure path lands.** A licence is not a JWT
    /// checked against a steward key: there is no steward key and nothing
    /// issues those JWTs. Under the CC ruling of
    /// 2026-10-28 a licence is a cosigned `licensure:{authority}:v1` row about
    /// the deployment's key, honoured when its authority is in the reader's
    /// trust set. Until verify evaluates those rows, no deployment is licensed,
    /// which is the fail-secure direction. The cache is never an authority.
    async fn get_license_details(
        &self,
        deployment_id: &str,
        _validation: &ValidationResult,
    ) -> Option<LicenseDetails> {
        debug!(
            deployment_id = %deployment_id,
            "licence gate: licensure rows not yet evaluated; community"
        );
        None
    }

    /// Apply hardware and environment tier restrictions.
    ///
    /// Fail-secure: degrade to COMMUNITY tier (never block) when:
    /// - SOFTWARE_ONLY deployment (no hardware security module)
    /// - Running in VM/emulator
    /// - Running on rooted/jailbroken device
    ///
    /// We are 100% open source - nothing is blocked, just degraded.
    fn apply_hardware_restriction(
        &self,
        license: Option<LicenseDetails>,
    ) -> (LicenseStatus, Option<LicenseDetails>) {
        use crate::security::{is_device_compromised, is_emulator};

        // Binary integrity failed caps at UNLICENSED_COMMUNITY (never LOCKDOWN)
        if !self.integrity_valid {
            warn!(
                "Binary integrity check failed — \
                 capping at UNLICENSED_COMMUNITY tier (debugger or hooks detected)"
            );
            return (LicenseStatus::UnlicensedCommunity, None);
        }

        // SOFTWARE_ONLY caps at UNLICENSED_COMMUNITY
        if self.hw_signer.hardware_type() == HardwareType::SoftwareOnly {
            warn!(
                "Software-only deployment (no hardware security module) — \
                 capping at UNLICENSED_COMMUNITY tier"
            );
            return (LicenseStatus::UnlicensedCommunity, None);
        }

        // VM/emulator caps at UNLICENSED_COMMUNITY (reported in attestation)
        if is_emulator() {
            warn!("Running in VM/emulator — capping at UNLICENSED_COMMUNITY tier");
            return (LicenseStatus::UnlicensedCommunity, None);
        }

        // Rooted/jailbroken device caps at UNLICENSED_COMMUNITY
        if is_device_compromised() {
            warn!(
                "Running on compromised device (rooted/jailbroken) — \
                 capping at UNLICENSED_COMMUNITY tier"
            );
            return (LicenseStatus::UnlicensedCommunity, None);
        }

        match license {
            Some(lic) => {
                // Check expiration
                let now = crate::utc::UtcDateTime::now().timestamp();
                if now > lic.expires_at {
                    warn!("License expired");
                    return (LicenseStatus::ErrorLicenseExpired, Some(lic));
                }
                if now < lic.not_before {
                    warn!("License not yet valid");
                    return (LicenseStatus::UnlicensedUnverified, Some(lic));
                }

                // Determine status based on license type
                let status = match lic.license_type {
                    LicenseType::ProfessionalMedical
                    | LicenseType::ProfessionalLegal
                    | LicenseType::ProfessionalFinancial
                    | LicenseType::ProfessionalFull => LicenseStatus::LicensedProfessional,
                    LicenseType::Community => LicenseStatus::UnlicensedCommunity,
                };

                (status, Some(lic))
            },
            None => (LicenseStatus::UnlicensedCommunity, None),
        }
    }

    /// Build an error response.
    async fn build_error_response(
        &self,
        status: LicenseStatus,
        message: &str,
        request: &LicenseStatusRequest,
    ) -> LicenseStatusResponse {
        let severity = if status.requires_lockdown() || status.requires_restricted() {
            DisclosureSeverity::Critical
        } else {
            DisclosureSeverity::Warning
        };

        LicenseStatusResponse {
            status,
            license: None,
            mandatory_disclosure: MandatoryDisclosure {
                text: message.to_string(),
                severity,
                locale: "en-US".to_string(),
            },
            attestation: self.build_attestation(request).await,
            validation: self.build_validation_results_empty(),
            metadata: self.build_metadata(),
            runtime_validation: None,
            shutdown_directive: None,
            binary_integrity: None, // Set by caller for error responses
        }
    }

    /// Build a success response.
    async fn build_success_response(
        &self,
        status: LicenseStatus,
        license: Option<LicenseDetails>,
        request: &LicenseStatusRequest,
        validation: &ValidationResult,
    ) -> LicenseStatusResponse {
        LicenseStatusResponse {
            status,
            license: license.clone(),
            mandatory_disclosure: MandatoryDisclosure {
                text: self.get_disclosure_text(&status, license.as_ref()),
                severity: self.get_disclosure_severity(&status),
                locale: "en-US".to_string(),
            },
            attestation: self.build_attestation(request).await,
            validation: self.build_validation_results(validation),
            metadata: self.build_metadata(),
            runtime_validation: None,
            shutdown_directive: None,
            binary_integrity: None, // Set by caller
        }
    }

    /// Build attestation data with hybrid (classical + PQC) signatures.
    ///
    /// Signature binding (anti-stripping):
    /// 1. classical_sig = Sign_ECDSA(challenge_nonce)
    /// 2. bound_payload = challenge_nonce || classical_sig
    /// 3. pqc_sig = Sign_ML-DSA-65(bound_payload)
    async fn build_attestation(&self, request: &LicenseStatusRequest) -> ResponseAttestation {
        let platform = self
            .hw_signer
            .attestation()
            .await
            .unwrap_or_else(|_| PlatformAttestation::Software(SoftwareAttestation::default()));

        // Step 1: Classical signature over challenge nonce (hardware-bound)
        let classical_sig = self
            .hw_signer
            .sign(&request.challenge_nonce)
            .await
            .unwrap_or_default();

        // Step 2: PQC signature over bound payload (software, ML-DSA-65)
        // The PQC signature covers the classical signature to prevent stripping
        #[cfg(feature = "pqc")]
        let (pqc_sig, pqc_pubkey, pqc_algorithm, sig_mode) = if let Some(ref pqc) = self.pqc_signer
        {
            // Build bound payload: challenge_nonce || classical_sig
            let mut bound_payload =
                Vec::with_capacity(request.challenge_nonce.len() + classical_sig.len());
            bound_payload.extend_from_slice(&request.challenge_nonce);
            bound_payload.extend_from_slice(&classical_sig);

            match (pqc.sign(&bound_payload), pqc.public_key()) {
                (Ok(sig), Ok(pk)) => {
                    debug!(
                        pqc_sig_size = sig.len(),
                        pqc_pk_size = pk.len(),
                        "PQC signature generated (ML-DSA-65, bound over classical)"
                    );
                    (
                        sig,
                        pk,
                        "ML-DSA-65".to_string(),
                        "HybridRequired".to_string(),
                    )
                },
                (Err(e), _) | (_, Err(e)) => {
                    warn!(
                        "PQC signature failed: {} — falling back to classical-only",
                        e
                    );
                    (
                        vec![],
                        vec![],
                        "ML-DSA-65".to_string(),
                        "ClassicalOnly".to_string(),
                    )
                },
            }
        } else {
            (
                vec![],
                vec![],
                "ML-DSA-65".to_string(),
                "ClassicalOnly".to_string(),
            )
        };

        #[cfg(not(feature = "pqc"))]
        let (pqc_sig, pqc_pubkey, pqc_algorithm, sig_mode) = (
            vec![],
            vec![],
            "NONE".to_string(),
            "ClassicalOnly".to_string(),
        );

        ResponseAttestation {
            platform,
            signature: ResponseSignature {
                classical: classical_sig,
                classical_algorithm: format!("{:?}", self.hw_signer.algorithm()),
                pqc: pqc_sig,
                pqc_algorithm,
                pqc_public_key: pqc_pubkey,
                signature_mode: sig_mode,
            },
            integrity_valid: self.integrity_valid,
            timestamp: crate::utc::UtcDateTime::now().timestamp(),
        }
    }

    /// Build validation results: one entry per trust-root host, plus the
    /// selected root.
    fn build_validation_results(&self, validation: &ValidationResult) -> ValidationResults {
        validation.to_validation_results(crate::utc::UtcDateTime::now().timestamp())
    }

    /// Build empty validation results (validation not performed).
    fn build_validation_results_empty(&self) -> ValidationResults {
        ValidationResults {
            sources: Vec::new(),
            overall: ValidationStatus::ValidationError,
            trust_root: None,
            trust_root_verified: false,
            forked_bundle_fingerprints: Vec::new(),
        }
    }

    /// Build response metadata.
    fn build_metadata(&self) -> ResponseMetadata {
        ResponseMetadata {
            protocol_version: "2.0.0".to_string(),
            binary_version: env!("CARGO_PKG_VERSION").to_string(),
            timestamp: crate::utc::UtcDateTime::now().timestamp(),
            cache_ttl: self.config.cache_ttl.as_secs() as u32,
            request_id: generate_request_id(),
        }
    }

    /// Get disclosure text for status.
    ///
    /// Every disclosure tells the FULL story:
    /// - License state (valid, expired, revoked, missing)
    /// - Hardware state (HSM, software-only)
    /// - Who issued it (org, responsible party, contact)
    /// - When it expires
    /// - What it allows
    fn get_disclosure_text(
        &self,
        status: &LicenseStatus,
        license: Option<&LicenseDetails>,
    ) -> String {
        use crate::security::{is_device_compromised, is_emulator};

        let hw_type = self.hw_signer.hardware_type();
        let is_sw_only = hw_type == HardwareType::SoftwareOnly;
        let in_vm = is_emulator();
        let is_compromised = is_device_compromised();

        // Hardware summary line
        let hw_line = if is_sw_only {
            "Hardware: SOFTWARE-ONLY (no HSM/TPM/Secure Enclave). ".to_string()
        } else {
            format!("Hardware: {:?}. ", hw_type)
        };

        // Environment info (VM/emulator/rooted) - explain WHY we detected this
        let env_line = if in_vm && is_compromised {
            "Environment: VIRTUAL MACHINE + COMPROMISED DEVICE. \
             Detected VM indicators (hypervisor CPU flag or virtualization signatures) \
             and device compromise (root/jailbreak artifacts). "
                .to_string()
        } else if in_vm {
            "Environment: VIRTUAL MACHINE. \
             Detected VM indicators (hypervisor CPU flag, VMware/KVM/QEMU signatures, \
             or cloud instance metadata). This is normal for cloud deployments. "
                .to_string()
        } else if is_compromised {
            "Environment: COMPROMISED DEVICE. \
             Detected root/jailbreak indicators (su binary, Magisk, Cydia, or \
             other privilege escalation tools). "
                .to_string()
        } else {
            String::new()
        };

        // License details block (if we have a license object)
        let lic_block = if let Some(lic) = license {
            let org = if lic.organization_name.is_empty() {
                "Unknown".to_string()
            } else {
                lic.organization_name.clone()
            };
            let party = if lic.responsible_party.is_empty() {
                String::new()
            } else {
                format!("Responsible party: {}. ", lic.responsible_party)
            };
            let contact = if lic.responsible_party_contact.is_empty() {
                String::new()
            } else {
                format!("Contact: {}. ", lic.responsible_party_contact)
            };
            let expires = format_timestamp(lic.expires_at);
            format!(
                "License: {} (ID: {}). Organization: {}. {party}{contact}\
                 Type: {:?}. Autonomy tier: {:?}. Expires: {expires}. ",
                match lic.license_type {
                    LicenseType::ProfessionalMedical => "Professional Medical",
                    LicenseType::ProfessionalLegal => "Professional Legal",
                    LicenseType::ProfessionalFinancial => "Professional Financial",
                    LicenseType::ProfessionalFull => "Professional Full",
                    LicenseType::Community => "Community",
                },
                lic.license_id,
                org,
                lic.license_type,
                lic.max_autonomy_tier,
            )
        } else {
            "License: NONE. ".to_string()
        };

        match status {
            LicenseStatus::LicensedProfessional => {
                format!(
                    "LICENSED PROFESSIONAL. {lic_block}{hw_line}\
                     Capabilities verified and active."
                )
            },
            LicenseStatus::LicensedCommunityPlus => {
                format!(
                    "COMMUNITY PLUS. {lic_block}{hw_line}\
                     Some professional features available."
                )
            },
            LicenseStatus::UnlicensedCommunity => {
                // Determine the reason for community mode (check most restrictive first)
                let reason = if !self.integrity_valid {
                    "Binary integrity check detected debugger or hooks — \
                     limiting to community tier for security."
                } else if is_sw_only {
                    "Software-only signer (no hardware security module) limits deployment to community tier."
                } else if in_vm {
                    "Running in VM/emulator limits deployment to community tier for security."
                } else if is_compromised {
                    "Running on compromised device (rooted/jailbroken) limits deployment to community tier."
                } else {
                    "No valid professional license found."
                };

                format!(
                    "COMMUNITY MODE. {lic_block}{hw_line}{env_line}\
                     {reason} \
                     Not a licensed professional service. \
                     Consult qualified professionals for medical, legal, or financial advice."
                )
            },
            LicenseStatus::UnlicensedUnverified => {
                format!(
                    "UNVERIFIED. {lic_block}{hw_line}\
                     License status could not be confirmed. Operating in restricted mode."
                )
            },
            LicenseStatus::ErrorBinaryTampered => {
                // Note: This status should no longer be returned - we degrade to COMMUNITY instead
                // Kept for backwards compatibility with older clients
                format!(
                    "COMMUNITY MODE — INTEGRITY CHECK FAILED. {lic_block}{hw_line}{env_line}\
                     Binary integrity check detected issues (debugger or hooks). \
                     Operating in community tier. \
                     Not a licensed professional service."
                )
            },
            LicenseStatus::ErrorSourcesDisagree => {
                format!(
                    "SECURITY ALERT — SOURCES DISAGREE. {lic_block}{hw_line}\
                     Verification sources report conflicting data. \
                     Possible attack detected. System in restricted mode."
                )
            },
            LicenseStatus::ErrorVerificationFailed => {
                format!(
                    "COMMUNITY MODE — VERIFICATION FAILED. {lic_block}{hw_line}\
                     Cannot reach verification servers and no valid cached license."
                )
            },
            LicenseStatus::ErrorLicenseRevoked => {
                format!(
                    "COMMUNITY MODE — LICENSE REVOKED. {lic_block}{hw_line}\
                     License has been revoked. Operating in community mode \
                     until a valid license is restored."
                )
            },
            LicenseStatus::ErrorLicenseExpired => {
                format!(
                    "COMMUNITY MODE — LICENSE EXPIRED. {lic_block}{hw_line}\
                     License has expired. Contact your organization to renew."
                )
            },
        }
    }

    /// Get disclosure severity for status.
    fn get_disclosure_severity(&self, status: &LicenseStatus) -> DisclosureSeverity {
        match status {
            LicenseStatus::LicensedProfessional | LicenseStatus::LicensedCommunityPlus => {
                DisclosureSeverity::Info
            },
            LicenseStatus::ErrorBinaryTampered | LicenseStatus::ErrorSourcesDisagree => {
                DisclosureSeverity::Critical
            },
            _ => DisclosureSeverity::Warning,
        }
    }
}

/// Verify binary integrity.
///
/// Performs runtime security checks:
/// - Debugger detection (ptrace/sysctl/Win32 API)
/// - Hook detection (Frida, Xposed)
///
/// Note: Environment checks (emulators, VMs, rooted devices) do NOT trigger
/// LOCKDOWN. They are reported in attestation and affect the license tier
/// (degrade to COMMUNITY), but execution is never blocked.
///
/// We are 100% open source - nothing should be fully stopped, just degraded
/// to the lowest tier (COMMUNITY).
///
/// This check hashes nothing; the binary's hash is compared with the
/// registry's manifest in `verify_binary_integrity_from_registry`. A debug
/// build returns `true` without running either check.
fn verify_binary_integrity() -> bool {
    // In debug builds, skip all checks to allow development
    #[cfg(debug_assertions)]
    {
        true
    }

    // Check runtime tampering only - NOT environment
    // Environment checks (VM, emulator, rooted) affect tier, not integrity
    #[cfg(not(debug_assertions))]
    {
        use crate::security::{detect_hooks, is_debugger_attached};

        let debugger_ok = !is_debugger_attached();
        let hooks_ok = !detect_hooks();

        debugger_ok && hooks_ok
    }
}

/// Generate a unique request ID.
fn generate_request_id() -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let id: u64 = rng.gen();
    format!("req-{:016x}", id)
}

/// Format a Unix timestamp.
fn format_timestamp(ts: i64) -> String {
    // `Display` is chrono's `%Y-%m-%d %H:%M:%S UTC` at a whole second.
    crate::utc::UtcDateTime::from_timestamp(ts, 0)
        .map(|dt| dt.to_string())
        .unwrap_or_else(|| "Unknown".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_engine_with_software_signer() {
        // Create with software signer for testing
        let config = VerifyConfig::default();

        let signer = ciris_keyring::create_software_signer("test").unwrap();
        let engine = LicenseEngine::with_signer(config, Arc::from(signer)).unwrap();

        assert!(engine.integrity_valid);
        assert_eq!(engine.hardware_type(), HardwareType::SoftwareOnly);
    }

    #[tokio::test]
    async fn test_software_only_restriction() {
        let config = VerifyConfig::default();

        let signer = ciris_keyring::create_software_signer("test").unwrap();
        let engine = LicenseEngine::with_signer(config, Arc::from(signer)).unwrap();

        // Software-only should be capped at community
        let (status, _) = engine.apply_hardware_restriction(None);
        assert_eq!(status, LicenseStatus::UnlicensedCommunity);
    }

    // ========================================================================
    // The cache is never an authority, and there is no licence issuer yet
    // ========================================================================

    use crate::license::{AutonomyTier, DeploymentConstraints};

    fn cached_professional_licence(deployment_id: &str) -> LicenseDetails {
        LicenseDetails {
            license_id: deployment_id.to_string(),
            license_type: LicenseType::ProfessionalMedical,
            organization_name: "Eng Org".to_string(),
            organization_id: "org-eng".to_string(),
            responsible_party: "Dr. Eng".to_string(),
            responsible_party_contact: "e@o.org".to_string(),
            issued_at: 1_737_936_000,
            expires_at: i64::MAX,
            not_before: 1_737_936_000,
            capabilities: vec!["domain:medical:triage".to_string()],
            capabilities_denied: vec![],
            max_autonomy_tier: AutonomyTier::A3High,
            constraints: DeploymentConstraints::default(),
            license_jwt: "a.b.c.d".to_string(),
            identity_template: String::new(),
            stewardship_tier: 0,
            permitted_actions: vec![],
            template_hash: vec![],
        }
    }

    fn make_engine() -> LicenseEngine {
        // Memory-only cache so tests are hermetic (no cross-test persistence).
        let config = VerifyConfig {
            cache_dir: None,
            ..VerifyConfig::default()
        };
        let signer = ciris_keyring::create_software_signer("test").unwrap();
        LicenseEngine::with_signer(config, Arc::from(signer)).unwrap()
    }

    /// A fresh, professional, never-expiring licence sitting in the cache,
    /// under a verified trust root, still yields no licence: there is no
    /// steward key to check it against, and the licensure-row gate is not
    /// implemented yet. Fail-secure: community.
    #[tokio::test]
    async fn a_cached_licence_is_never_honoured_until_the_licensure_gate_exists() {
        use crate::https::TrustRootAnswer;
        use crate::validation::{select_trust_root, source_report_from_answer};
        let engine = make_engine();
        engine.cache.put(&cached_professional_licence("dep-1"));
        let validation = select_trust_root(vec![source_report_from_answer(
            "https://a".into(),
            Ok(TrustRootAnswer::Statements(
                crate::trust_root::baked_statements(),
            )),
        )]);
        assert!(validation.has_trust_root());
        assert!(engine
            .get_license_details("dep-1", &validation)
            .await
            .is_none());
    }
}
