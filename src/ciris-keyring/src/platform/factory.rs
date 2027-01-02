//! Platform detection and signer factory.
//!
//! Automatically detects the best available hardware security module
//! and creates an appropriate signer. Selects a software signer when no
//! hardware signer is available; a key that exists in hardware and does
//! not open is returned as an error.

#[cfg(feature = "fs")]
use crate::error::KeyringError;
#[cfg(feature = "fs")]
use crate::signer::HardwareSigner;
#[cfg(feature = "fs")]
use crate::software::SoftwareSigner;
use crate::types::HardwareType;

/// Platform capabilities detected at runtime.
#[derive(Debug, Clone)]
pub struct PlatformCapabilities {
    /// Best available hardware type
    pub hardware_type: HardwareType,
    /// Whether hardware-backed keys are available
    pub has_hardware: bool,
    /// Whether user authentication is supported
    pub supports_user_auth: bool,
    /// Whether attestation is available
    pub supports_attestation: bool,
    /// Maximum supported tier based on hardware
    pub max_tier: MaxTier,
}

/// Maximum license tier supported by this platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaxTier {
    /// Full professional tier (discrete TPM, StrongBox)
    Professional,
    /// Standard tier (fTPM, Keystore, Secure Enclave)
    Standard,
    /// Community tier only (software)
    CommunityOnly,
}

impl PlatformCapabilities {
    /// No hardware that keys can be kept in.
    #[allow(dead_code)] // not every platform can be without
    fn software() -> Self {
        Self {
            hardware_type: HardwareType::SoftwareOnly,
            has_hardware: false,
            supports_user_auth: false,
            supports_attestation: false,
            max_tier: MaxTier::CommunityOnly,
        }
    }

    /// Check if this platform can support professional tier.
    #[must_use]
    pub fn supports_professional(&self) -> bool {
        self.max_tier == MaxTier::Professional
    }

    /// Check if this platform can support licensed operations.
    #[must_use]
    pub fn supports_licensed(&self) -> bool {
        matches!(self.max_tier, MaxTier::Professional | MaxTier::Standard)
    }
}

/// Detect hardware capabilities of the current platform.
pub fn detect_hardware_type() -> PlatformCapabilities {
    #[cfg(target_os = "android")]
    {
        detect_android_capabilities()
    }

    #[cfg(target_os = "ios")]
    {
        detect_ios_capabilities()
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    {
        detect_tpm_capabilities()
    }

    #[cfg(target_os = "macos")]
    {
        detect_macos_capabilities()
    }

    #[cfg(not(any(
        target_os = "android",
        target_os = "ios",
        target_os = "linux",
        target_os = "windows",
        target_os = "macos"
    )))]
    {
        PlatformCapabilities::software()
    }
}

#[cfg(target_os = "android")]
fn detect_android_capabilities() -> PlatformCapabilities {
    // Would use JNI to check PackageManager.hasSystemFeature
    // For now, conservative defaults
    PlatformCapabilities {
        hardware_type: HardwareType::AndroidKeystore,
        has_hardware: true,
        supports_user_auth: true,
        supports_attestation: true,
        max_tier: MaxTier::Standard, // StrongBox would be Professional
    }
}

#[cfg(target_os = "ios")]
fn detect_ios_capabilities() -> PlatformCapabilities {
    // Simulator builds have target_abi = "sim" (Rust 1.78+)
    #[cfg(target_abi = "sim")]
    {
        return PlatformCapabilities::software();
    }

    #[cfg(not(target_abi = "sim"))]
    {
        PlatformCapabilities {
            hardware_type: HardwareType::IosSecureEnclave,
            has_hardware: true,
            supports_user_auth: true,
            supports_attestation: true,
            max_tier: MaxTier::Standard,
        }
    }
}

/// Whether the TPM plugin reaches a TPM. The plugin is the keyring's only way
/// to one, so a device file, or a TPM this process may not open, is none.
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn plugin_reports_tpm() -> bool {
    #[cfg(feature = "tpm-plugin")]
    {
        crate::tpm_plugin::reached()
    }
    #[cfg(not(feature = "tpm-plugin"))]
    {
        false
    }
}

/// Linux and Windows: a TPM where the plugin reaches one, else software.
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn detect_tpm_capabilities() -> PlatformCapabilities {
    if !plugin_reports_tpm() {
        return PlatformCapabilities::software();
    }
    PlatformCapabilities {
        hardware_type: HardwareType::TpmFirmware,
        has_hardware: true,
        // Windows Hello; a TPM on Linux has no biometrics.
        supports_user_auth: cfg!(target_os = "windows"),
        supports_attestation: true,
        max_tier: MaxTier::Standard,
    }
}

#[cfg(target_os = "macos")]
fn detect_macos_capabilities() -> PlatformCapabilities {
    // macOS with Apple Silicon has Secure Enclave
    // T2 Macs also have it
    PlatformCapabilities {
        hardware_type: HardwareType::MacOsSecureEnclave,
        has_hardware: true,
        supports_user_auth: true, // Touch ID / Face ID
        supports_attestation: true,
        max_tier: MaxTier::Standard,
    }
}

/// Create the best available hardware signer for this platform.
///
/// # Arguments
///
/// * `alias` - Key alias/tag to use
/// * `require_hardware` - If true, fails if no hardware is available
///
/// # Errors
///
/// Returns error if hardware is required but unavailable.
#[cfg(feature = "fs")]
pub fn create_hardware_signer(
    alias: &str,
    require_hardware: bool,
) -> Result<Box<dyn HardwareSigner>, KeyringError> {
    let capabilities = detect_hardware_type();

    tracing::info!(
        hardware_type = ?capabilities.hardware_type,
        has_hardware = capabilities.has_hardware,
        require_hardware = require_hardware,
        "create_hardware_signer: starting"
    );

    if require_hardware && !capabilities.has_hardware {
        return Err(KeyringError::HardwareNotAvailable {
            reason: "Hardware security module required but not available".into(),
        });
    }

    // Runtime-loaded TPM signer (CIRISVerify#141) — the keyring's sole TPM signer
    // as of v8.0.0. Reaches TPM via the `dlopen` plugin with no tss-esapi link, so
    // it covers every target (incl. the wheel + musl) where the plugin .so + a
    // device are present. Gated by the plugin's own `available()` — a no-op
    // fall-through to the platform/software arms below where no plugin/TPM exists.
    #[cfg(feature = "tpm-plugin")]
    {
        match super::tpm_plugin_signer::PluginTpmSigner::open(alias, default_key_dir()) {
            Ok(signer) => {
                tracing::info!("Using ciris-tpm-plugin (dlopen) TPM signer for hardware security");
                let boxed: Box<dyn HardwareSigner> = Box::new(signer);
                log_storage_descriptor(boxed.as_ref());
                return Ok(boxed);
            },
            // No plugin, no TPM or no signer path: select another signer.
            Err(e @ KeyringError::NotSupported { .. }) => {
                if super::tpm_plugin_signer::PluginTpmSigner::key_exists(alias, &default_key_dir())
                {
                    tracing::warn!(
                        error = %e,
                        "this alias has a signing key in the TPM, which cannot be reached now; \
                         another signer is used for this start"
                    );
                } else {
                    tracing::debug!(
                        error = %e,
                        "TPM plugin signer unavailable, continuing signer selection"
                    );
                }
            },
            // The TPM is there and the key for this alias lives in it, and it
            // did not open. Selecting another signer would mint a second
            // identity over a fault that may pass, so the fault is returned.
            Err(e)
                if super::tpm_plugin_signer::PluginTpmSigner::key_exists(
                    alias,
                    &default_key_dir(),
                ) =>
            {
                tracing::error!(
                    error = %e,
                    "the TPM signing key for this alias did not open; no other signer is selected"
                );
                return Err(e);
            },
            Err(e) => {
                tracing::debug!(
                    error = %e,
                    "TPM plugin signer could not mint, continuing signer selection"
                );
            },
        }
    }

    let signer: Box<dyn HardwareSigner> = {
        #[cfg(target_os = "android")]
        {
            use super::AndroidKeystoreSigner;
            let prefer_strongbox = true; // Always prefer if available
            Box::new(AndroidKeystoreSigner::new(alias, prefer_strongbox)?)
        }

        #[cfg(target_os = "ios")]
        {
            #[cfg(not(target_abi = "sim"))]
            {
                use super::SecureEnclaveSigner;
                Box::new(SecureEnclaveSigner::new(alias)?)
            }
            #[cfg(target_abi = "sim")]
            {
                // Simulator: no Secure Enclave, fall through to software
                fallback_software_signer(alias, require_hardware)?
            }
        }

        #[cfg(target_os = "macos")]
        {
            if capabilities.has_hardware {
                use super::SecureEnclaveSigner;
                match SecureEnclaveSigner::new(alias) {
                    Ok(signer) => {
                        tracing::info!("Using Secure Enclave signer on macOS");
                        Box::new(signer) as Box<dyn HardwareSigner>
                    },
                    Err(e) => {
                        tracing::warn!(
                            "macOS: Secure Enclave not available ({}), falling back to software signer",
                            e
                        );
                        fallback_software_signer(alias, require_hardware)?
                    },
                }
            } else {
                fallback_software_signer(alias, require_hardware)?
            }
        }

        // Linux (gnu + musl), Windows, and any other target: TPM, if present, was
        // already taken by the `tpm-plugin` arm above; reaching here means no
        // plugin/TPM, so use the software signer (v8.0.0 — no link-time TPM).
        #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "macos")))]
        {
            fallback_software_signer(alias, require_hardware)?
        }
    };

    log_storage_descriptor(signer.as_ref());

    Ok(signer)
}

/// Construct a software signer fallback or fail if hardware was required.
///
/// Some target/feature combinations (Android non-sim, iOS non-sim) never
/// reach this path — `dead_code` is permitted so the function is
/// available on the platforms that DO need it without per-target gating.
#[cfg(feature = "fs")]
#[allow(dead_code)]
fn fallback_software_signer(
    alias: &str,
    require_hardware: bool,
) -> Result<Box<dyn HardwareSigner>, KeyringError> {
    if require_hardware {
        return Err(KeyringError::HardwareNotAvailable {
            reason: "No hardware security module available on this platform".into(),
        });
    }

    let key_dir = default_key_dir();
    tracing::info!(
        key_dir = ?key_dir,
        "Using software signer (no hardware security module)"
    );
    Ok(Box::new(SoftwareSigner::new(alias, key_dir)?))
}

/// Log the storage descriptor of a freshly-constructed signer.
///
/// This makes the failure mode that motivated `StorageDescriptor`
/// (silent ephemeral storage → identity churn → PoB §2.4 S-factor decay
/// window perpetually resets → anti-Sybil weight zero) visible at boot
/// in any deployment running v1.7+, even before consumers wire the
/// descriptor into their own diagnostics.
#[cfg(feature = "fs")]
fn log_storage_descriptor(signer: &dyn HardwareSigner) {
    let descriptor = signer.storage_descriptor();
    tracing::info!(
        alias = %signer.current_alias(),
        hardware_type = ?signer.hardware_type(),
        descriptor = ?descriptor,
        is_hardware_backed = descriptor.is_hardware_backed(),
        disk_path = ?descriptor.disk_path(),
        "create_hardware_signer: storage descriptor declared"
    );
}

/// Create a software-only signer (for testing or community tier).
///
/// # Arguments
///
/// * `alias` - Key alias to use
///
/// # Errors
///
/// Returns error if key generation fails.
#[cfg(feature = "fs")]
pub fn create_software_signer(alias: &str) -> Result<Box<dyn HardwareSigner>, KeyringError> {
    let key_dir = default_key_dir();
    Ok(Box::new(SoftwareSigner::new(alias, key_dir)?))
}

/// Get the default key storage directory.
///
/// Tries in order:
/// 1. `$CIRIS_DATA_DIR` environment variable
/// 2. Platform-specific data directory (XDG, AppSupport, LocalAppData)
/// 3. Current directory as fallback
#[cfg(feature = "fs")]
fn default_key_dir() -> std::path::PathBuf {
    // Check environment variable first
    if let Ok(dir) = std::env::var("CIRIS_DATA_DIR") {
        return std::path::PathBuf::from(dir);
    }

    // Platform-specific defaults
    #[cfg(target_os = "linux")]
    {
        if let Some(dir) = dirs::data_local_dir() {
            return dir.join("ciris-verify");
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(dir) = dirs::data_local_dir() {
            return dir.join("ai.ciris.verify");
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(dir) = dirs::data_local_dir() {
            return dir.join("ciris-verify");
        }
    }

    // Fallback to current directory
    std::path::PathBuf::from(".")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_capabilities() {
        let caps = detect_hardware_type();
        // Just verify it doesn't panic
        assert!(matches!(
            caps.hardware_type,
            HardwareType::SoftwareOnly
                | HardwareType::AndroidKeystore
                | HardwareType::AndroidStrongbox
                | HardwareType::IosSecureEnclave
                | HardwareType::MacOsSecureEnclave
                | HardwareType::TpmFirmware
                | HardwareType::TpmDiscrete
        ));
    }

    #[cfg(feature = "fs")]
    #[test]
    fn test_software_signer_creation() {
        // A process-unique alias: the default key dir is shared with every other
        // test run on the machine, and a fixed alias collided with them.
        let alias = format!("test_factory_key_{}", std::process::id());
        let signer = create_software_signer(&alias);
        assert!(signer.is_ok(), "{:?}", signer.err());
        // Cleanup: delete persisted key file
        let key_path = default_key_dir().join(format!("{alias}.p256.key"));
        let _ = std::fs::remove_file(&key_path);
    }

    #[test]
    fn test_max_tier_checks() {
        let caps = PlatformCapabilities {
            hardware_type: HardwareType::TpmDiscrete,
            has_hardware: true,
            supports_user_auth: false,
            supports_attestation: true,
            max_tier: MaxTier::Professional,
        };

        assert!(caps.supports_professional());
        assert!(caps.supports_licensed());

        let community_caps = PlatformCapabilities {
            hardware_type: HardwareType::SoftwareOnly,
            has_hardware: false,
            supports_user_auth: false,
            supports_attestation: false,
            max_tier: MaxTier::CommunityOnly,
        };

        assert!(!community_caps.supports_professional());
        assert!(!community_caps.supports_licensed());
    }
}
