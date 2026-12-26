//! CIRISRegistry client for manifest and build verification.
//!
//! Fetches file integrity manifests from the registry to enable
//! Tripwire-style verification of agent binaries.
//!
//! ## Platform-Aware HTTP
//!
//! On Android/iOS, tokio's async I/O is broken (JNI threads, iOS getaddrinfo hangs).
//! This module uses blocking `ureq` on mobile platforms and async `reqwest` on desktop.
//! The async function signatures are preserved for API compatibility.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(not(any(target_os = "android", target_os = "ios")))]
use reqwest::Client;

use serde::{Deserialize, Serialize};
use tracing::{debug, info, instrument, warn};

use crate::error::VerifyError;
use crate::security::function_integrity::self_code_address;

// Use shared mobile_http module for Android/iOS
#[cfg(any(target_os = "android", target_os = "ios"))]
use crate::mobile_http;

/// Build record from CIRISRegistry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildRecord {
    /// Build UUID.
    pub build_id: String,
    /// Semantic version (e.g., "2.0.0").
    pub version: String,
    /// SHA-256 of all source files concatenated.
    pub build_hash: String,
    /// SHA-256 of the manifest JSON itself.
    pub file_manifest_hash: String,
    /// Number of files in manifest.
    pub file_manifest_count: i32,
    /// Full manifest: {"version":"...","files":{"path":"sha256",...}}.
    pub file_manifest_json: FileManifest,
    /// Modules included (e.g., ["core"], ["core","medical"]).
    #[serde(default)]
    pub includes_modules: Vec<String>,
    /// Git repository URL.
    #[serde(default)]
    pub source_repo: Option<String>,
    /// Git commit hash.
    #[serde(default)]
    pub source_commit: Option<String>,
    /// Registration timestamp (Unix).
    #[serde(default)]
    pub registered_at: i64,
    /// Status: active, deprecated, revoked.
    #[serde(default)]
    pub status: String,
}

/// File integrity manifest.
///
/// Supports two formats:
/// 1. Structured: `{"version": "...", "files": {"path": "hash", ...}}`
/// 2. Flat (from registry): `{"path": "hash", ...}`
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum FileManifest {
    /// Structured format with version and files fields.
    ///
    /// `files` is required: an untagged enum takes the first variant that
    /// reads, and a variant whose members all default reads any object, the
    /// flat form included, as a manifest of no files.
    Structured {
        /// Manifest version.
        #[serde(default)]
        version: String,
        /// Map of file path to SHA-256 hash.
        files: HashMap<String, String>,
    },
    /// Flat format - just the file map directly.
    Flat(HashMap<String, String>),
}

impl FileManifest {
    /// Get the version string (empty if flat format).
    pub fn version(&self) -> &str {
        match self {
            FileManifest::Structured { version, .. } => version,
            FileManifest::Flat(_) => "",
        }
    }

    /// Get the files map.
    pub fn files(&self) -> &HashMap<String, String> {
        match self {
            FileManifest::Structured { files, .. } => files,
            FileManifest::Flat(files) => files,
        }
    }

    /// Get the number of files.
    pub fn len(&self) -> usize {
        self.files().len()
    }

    /// Check if empty.
    pub fn is_empty(&self) -> bool {
        self.files().is_empty()
    }
}

/// Registry client for fetching manifests.
///
/// Uses platform-appropriate HTTP:
/// - Android/iOS: Blocking `ureq` (tokio async I/O is broken on mobile)
/// - Desktop: Async `reqwest`
///
/// ## Project handling (v1.12.0+)
///
/// **Project is per-call, not bound at construction.** Each project-scoped
/// read method (`get_build_by_version`, `get_binary_manifest`,
/// `get_function_manifest`, `list_function_manifest_targets`) takes
/// `project: &str` as its first argument and validates it via
/// `validate_project`. This lets a single client instance serve multiple
/// projects in one verify cycle (e.g., L1/L2 self-attestation under
/// `ciris-verify` + L4 agent build fetch under `ciris-agent`), which was
/// the design flaw closed by [#10][issue-10].
///
/// v1.11.0 introduced `project` as a constructor argument to close the
/// silent server-side default-to-`ciris-agent` footgun. v1.12.0 keeps the
/// validation but lifts it to per-call so multi-project verifiers don't
/// have to instantiate one client per project.
///
/// [issue-10]: https://github.com/CIRISAI/CIRISVerify/issues/10
///
/// `Clone` is cheap on both platforms: desktop's `reqwest::Client` is
/// internally `Arc`-shared and ureq's `Agent` is `Arc`-shared by design.
/// v4.8.0 added the derive so `ResilientRegistryClient` can hand owned
/// clones into parallel race futures without lifetime contortions.
#[derive(Clone)]
pub struct RegistryClient {
    /// HTTP client (reqwest on desktop, ureq on mobile).
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    client: Client,
    #[cfg(any(target_os = "android", target_os = "ios"))]
    agent: ureq::Agent,
    /// Base URL for the registry API.
    base_url: String,
}

/// Validate a CIRIS primitive project name.
///
/// Must be non-empty kebab-case ASCII (`[a-z0-9-]+`) with no leading/trailing
/// dash, so it slots into URLs without percent-encoding.
///
/// Called by every project-scoped read method on [`RegistryClient`] /
/// [`ResilientRegistryClient`]. v1.11.0 introduced this validation at
/// construction time; v1.12.0 lifted it to per-call so a single client
/// instance can serve multiple projects in one verify cycle (closes #10).
pub(crate) fn validate_project(project: &str) -> Result<(), VerifyError> {
    if project.is_empty() {
        return Err(VerifyError::HttpsError {
            message: "RegistryClient: project must be non-empty (e.g., \"ciris-verify\", \
                      \"ciris-agent\"); v1.11.0 made project mandatory to prevent the \
                      server-side default-to-ciris-agent behavior that caused cross-project \
                      pollution"
                .to_string(),
        });
    }
    let ok = project
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !ok || project.starts_with('-') || project.ends_with('-') {
        return Err(VerifyError::HttpsError {
            message: format!(
                "RegistryClient: project {project:?} is not kebab-case ASCII \
                 (`[a-z0-9-]+`, no leading/trailing dash)"
            ),
        });
    }
    Ok(())
}

/// Map an HTTP status code (and optional `Retry-After` value) to a
/// structured [`VerifyError`]. Returns `Ok(())` for 2xx responses.
///
/// v2.2.0+ for issue #21: distinguish 404 (resource genuinely absent —
/// fallback won't help) and 429 (rate-limited — fallback should wait
/// the indicated interval) from generic [`VerifyError::HttpsError`].
fn status_to_error(
    status_code: u16,
    url: &str,
    retry_after_secs: Option<u64>,
) -> Result<(), VerifyError> {
    match status_code {
        200..=299 => Ok(()),
        404 => Err(VerifyError::NotFound {
            url: url.to_string(),
        }),
        429 => Err(VerifyError::RateLimited {
            url: url.to_string(),
            retry_after_secs,
        }),
        _ => Err(VerifyError::HttpsError {
            message: format!("Registry HTTP error: {} ({})", status_code, url),
        }),
    }
}

/// Parse a `Retry-After` header value into seconds, per RFC 7231 §7.1.3.
///
/// Supports the integer-seconds form (`"30"`). The HTTP-date form
/// (`"Wed, 21 Oct 2015 07:28:00 GMT"`) returns `None` — too rare in
/// practice to be worth the parse-and-clock-skew complexity.
pub(crate) fn parse_retry_after(value: &str) -> Option<u64> {
    value.trim().parse::<u64>().ok()
}

impl RegistryClient {
    /// Create a new registry client.
    ///
    /// # Arguments
    ///
    /// * `base_url` - Base URL for the registry API (e.g., `https://api.registry.ciris-services-1.ai`)
    /// * `timeout` - Request timeout
    ///
    /// # Project
    ///
    /// Project is **not** bound at construction time. Each project-scoped
    /// read method takes `project: &str` as its first argument. See the
    /// type-level docs for rationale (closes #10).
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn new(base_url: &str, timeout: Duration) -> Result<Self, VerifyError> {
        // Use aggressive timeouts to fail fast on unreachable hosts
        // This is critical for emulators where TCP connections can hang indefinitely
        let connect_timeout = Duration::from_secs(3);
        let read_timeout = timeout.min(Duration::from_secs(8));

        let client = Client::builder()
            .timeout(read_timeout)                    // Total request timeout
            .connect_timeout(connect_timeout)         // TCP connect timeout
            .read_timeout(read_timeout)               // Read timeout
            .pool_idle_timeout(Duration::from_secs(5)) // Don't keep idle connections
            .pool_max_idle_per_host(1)                // Minimal connection pooling
            .tcp_nodelay(true)                        // Disable Nagle for faster failure detection
            .user_agent(format!("CIRISVerify/{}", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| VerifyError::HttpsError {
                message: format!("Failed to create registry client: {}", e),
            })?;

        Ok(Self {
            client,
            base_url: base_url.trim_end_matches('/').to_string(),
        })
    }

    /// Create a new registry client (mobile - blocking ureq).
    #[cfg(any(target_os = "android", target_os = "ios"))]
    pub fn new(base_url: &str, timeout: Duration) -> Result<Self, VerifyError> {
        info!("RegistryClient: using mobile blocking HTTP (ureq)");
        let agent = mobile_http::create_tls_agent(timeout)?;
        Ok(Self {
            agent,
            base_url: base_url.trim_end_matches('/').to_string(),
        })
    }

    // =========================================================================
    // Desktop implementations (async reqwest)
    // =========================================================================

    /// Fetch a build record by version.
    ///
    /// `project` selects the registry namespace (e.g., `"ciris-verify"`,
    /// `"ciris-agent"`). Validated per-call via `validate_project`.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[instrument(skip(self), fields(project = %project, version = %version))]
    pub async fn get_build_by_version(
        &self,
        project: &str,
        version: &str,
    ) -> Result<BuildRecord, VerifyError> {
        validate_project(project)?;
        let url = format!(
            "{}/v1/builds/{}?project={}",
            self.base_url, version, project
        );
        debug!("Fetching build from {}", url);

        let response = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|e| VerifyError::HttpsError {
                message: format!("Registry request failed: {}", e),
            })?;

        let retry_after = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_retry_after);
        status_to_error(response.status().as_u16(), &url, retry_after)?;

        let build = response
            .json::<BuildRecord>()
            .await
            .map_err(|e| VerifyError::HttpsError {
                message: format!("Failed to parse build record: {}", e),
            })?;

        info!(
            build_id = %build.build_id,
            file_count = build.file_manifest_count,
            "Fetched build manifest from registry"
        );

        Ok(build)
    }

    /// Fetch a build record by build hash.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[instrument(skip(self), fields(build_hash = %build_hash))]
    pub async fn get_build_by_hash(&self, build_hash: &str) -> Result<BuildRecord, VerifyError> {
        let url = format!("{}/v1/builds/hash/{}", self.base_url, build_hash);
        debug!("Fetching build by hash from {}", url);

        let response = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|e| VerifyError::HttpsError {
                message: format!("Registry request failed: {}", e),
            })?;

        let retry_after = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_retry_after);
        status_to_error(response.status().as_u16(), &url, retry_after)?;

        response
            .json::<BuildRecord>()
            .await
            .map_err(|e| VerifyError::HttpsError {
                message: format!("Failed to parse build record: {}", e),
            })
    }

    /// Check if the registry is reachable.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub async fn health_check(&self) -> Result<bool, VerifyError> {
        let url = format!("{}/health", self.base_url);

        match self.client.get(&url).send().await {
            Ok(response) => Ok(response.status().is_success()),
            Err(e) => {
                warn!("Registry health check failed: {}", e);
                Ok(false)
            },
        }
    }

    // =========================================================================
    // Mobile implementations (blocking ureq)
    // =========================================================================

    /// Fetch a build record by version (mobile - blocking).
    #[cfg(any(target_os = "android", target_os = "ios"))]
    #[instrument(skip(self), fields(project = %project, version = %version))]
    pub async fn get_build_by_version(
        &self,
        project: &str,
        version: &str,
    ) -> Result<BuildRecord, VerifyError> {
        validate_project(project)?;
        let url = format!(
            "{}/v1/builds/{}?project={}",
            self.base_url, version, project
        );
        debug!("Fetching build from {} (mobile blocking)", url);

        let build: BuildRecord = mobile_http::get_json_async(&self.agent, &url).await?;

        info!(
            build_id = %build.build_id,
            file_count = build.file_manifest_count,
            "Fetched build manifest from registry (mobile)"
        );

        Ok(build)
    }

    /// Fetch a build record by build hash (mobile - blocking).
    #[cfg(any(target_os = "android", target_os = "ios"))]
    #[instrument(skip(self), fields(build_hash = %build_hash))]
    pub async fn get_build_by_hash(&self, build_hash: &str) -> Result<BuildRecord, VerifyError> {
        let url = format!("{}/v1/builds/hash/{}", self.base_url, build_hash);
        debug!("Fetching build by hash from {} (mobile blocking)", url);
        mobile_http::get_json_async(&self.agent, &url).await
    }

    /// Check if the registry is reachable (mobile - blocking).
    #[cfg(any(target_os = "android", target_os = "ios"))]
    pub async fn health_check(&self) -> Result<bool, VerifyError> {
        let url = format!("{}/health", self.base_url);
        mobile_http::check_status_async(&self.agent, &url).await
    }
}

/// Binary manifest from CIRISRegistry.
///
/// Contains SHA-256 hashes of CIRISVerify binaries for each platform.
/// Used for Level 1 binary self-verification ("who watches the watchmen").
///
/// ## Recursive Trust Dependency
///
/// Binary self-verification is inherently recursive:
/// - To verify the binary, we fetch the manifest from the registry
/// - The manifest is read over TLS and carries no signature this binary checks
/// - Level 3 (the trust root) does not cover registry manifests
///
/// The first installation therefore rests on the channel it came from
/// (app stores, PyPI); later checks compare the running binary with the
/// registry's manifest.
///
/// ## Trust Boundaries
///
/// Self-verification does NOT protect against:
/// - A fully compromised registry (attacker updates both binary and manifest)
/// - Compromised initial provisioning (malicious app store listing)
///
/// Mitigations:
/// - Initial install via trusted channels (Google Play, App Store, PyPI)
///
/// ## Registry Route Required
///
/// The registry needs to implement:
/// ```text
/// GET /v1/verify/binary-manifest/{version}
/// ```
///
/// Response:
/// ```json
/// {
///   "version": "0.5.2",
///   "binaries": {
///     "x86_64-unknown-linux-gnu": "sha256:abc123...",
///     "aarch64-apple-darwin": "sha256:def456...",
///     "x86_64-pc-windows-msvc": "sha256:ghi789..."
///   },
///   "generated_at": "2026-02-20T00:00:00Z"
/// }
/// ```
///
/// ## GitHub Release Integration
///
/// The release workflow computes hashes for each binary:
/// 1. Build binaries for all targets
/// 2. Compute SHA-256 for each binary
/// 3. Upload CHECKSUMS.txt as release asset
/// 4. POST hashes to registry API (or registry fetches from GitHub)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryManifest {
    /// CIRISVerify version.
    pub version: String,
    /// Map of target triple → SHA-256 hash.
    /// Keys: x86_64-unknown-linux-gnu, aarch64-apple-darwin, etc.
    pub binaries: HashMap<String, String>,
    /// ISO 8601 timestamp when manifest was generated.
    #[serde(default)]
    pub generated_at: String,
}

impl RegistryClient {
    // =========================================================================
    // Binary & Function Manifests - Desktop (async reqwest)
    // =========================================================================

    /// Fetch the binary manifest for self-verification.
    ///
    /// `project` selects the registry namespace (typically `"ciris-verify"`
    /// for an L1 self-attestation read).
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[instrument(skip(self), fields(project = %project, version = %version))]
    pub async fn get_binary_manifest(
        &self,
        project: &str,
        version: &str,
    ) -> Result<BinaryManifest, VerifyError> {
        validate_project(project)?;
        let url = format!(
            "{}/v1/verify/binary-manifest/{}?project={}",
            self.base_url, version, project
        );
        info!("Fetching binary manifest from URL: {}", url);

        let response = self.client.get(&url).send().await.map_err(|e| {
            warn!("Binary manifest request FAILED: url={}, error={}", url, e);
            VerifyError::HttpsError {
                message: format!("Binary manifest request failed (url={}): {}", url, e),
            }
        })?;

        let retry_after = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_retry_after);
        status_to_error(response.status().as_u16(), &url, retry_after)?;

        let manifest =
            response
                .json::<BinaryManifest>()
                .await
                .map_err(|e| VerifyError::HttpsError {
                    message: format!("Failed to parse binary manifest: {}", e),
                })?;

        info!(
            version = %manifest.version,
            binary_count = manifest.binaries.len(),
            "Fetched binary manifest from registry"
        );

        Ok(manifest)
    }

    /// Fetch the function-level integrity manifest for a specific target.
    ///
    /// `project` selects the registry namespace.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[instrument(skip(self), fields(project = %project, version = %version, target = %target))]
    pub async fn get_function_manifest(
        &self,
        project: &str,
        version: &str,
        target: &str,
    ) -> Result<crate::security::function_integrity::FunctionManifest, VerifyError> {
        validate_project(project)?;
        let url = format!(
            "{}/v1/verify/function-manifest/{}/{}?project={}",
            self.base_url, version, target, project
        );
        debug!("Fetching function manifest from {}", url);

        let response = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|e| VerifyError::HttpsError {
                message: format!("Function manifest request failed: {}", e),
            })?;

        let retry_after = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_retry_after);
        status_to_error(response.status().as_u16(), &url, retry_after)?;

        let manifest = response
            .json::<crate::security::function_integrity::FunctionManifest>()
            .await
            .map_err(|e| VerifyError::HttpsError {
                message: format!("Failed to parse function manifest: {}", e),
            })?;

        info!(
            version = %manifest.binary_version,
            target = %manifest.target,
            function_count = manifest.functions.len(),
            "Fetched function manifest from registry"
        );

        Ok(manifest)
    }

    /// List available target triples for function manifests.
    ///
    /// `project` selects the registry namespace.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[instrument(skip(self), fields(project = %project, version = %version))]
    pub async fn list_function_manifest_targets(
        &self,
        project: &str,
        version: &str,
    ) -> Result<FunctionManifestTargets, VerifyError> {
        validate_project(project)?;
        let url = format!(
            "{}/v1/verify/function-manifests/{}?project={}",
            self.base_url, version, project
        );
        debug!("Listing function manifest targets from {}", url);

        let response = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|e| VerifyError::HttpsError {
                message: format!("Function manifest targets request failed: {}", e),
            })?;

        if !response.status().is_success() {
            return Err(VerifyError::HttpsError {
                message: format!(
                    "Function manifest targets HTTP error: {} (version={})",
                    response.status(),
                    version
                ),
            });
        }

        let targets = response
            .json::<FunctionManifestTargets>()
            .await
            .map_err(|e| VerifyError::HttpsError {
                message: format!("Failed to parse function manifest targets: {}", e),
            })?;

        info!(
            version = %targets.version,
            target_count = targets.targets.len(),
            "Listed function manifest targets from registry"
        );

        Ok(targets)
    }

    // =========================================================================
    // Binary & Function Manifests - Mobile (blocking ureq)
    // =========================================================================

    /// Fetch the binary manifest for self-verification (mobile - blocking).
    #[cfg(any(target_os = "android", target_os = "ios"))]
    #[instrument(skip(self), fields(project = %project, version = %version))]
    pub async fn get_binary_manifest(
        &self,
        project: &str,
        version: &str,
    ) -> Result<BinaryManifest, VerifyError> {
        validate_project(project)?;
        let url = format!(
            "{}/v1/verify/binary-manifest/{}?project={}",
            self.base_url, version, project
        );
        info!("Fetching binary manifest from URL: {} (mobile)", url);
        mobile_http::get_json_async(&self.agent, &url).await
    }

    /// Fetch the function-level integrity manifest (mobile - blocking).
    #[cfg(any(target_os = "android", target_os = "ios"))]
    #[instrument(skip(self), fields(project = %project, version = %version, target = %target))]
    pub async fn get_function_manifest(
        &self,
        project: &str,
        version: &str,
        target: &str,
    ) -> Result<crate::security::function_integrity::FunctionManifest, VerifyError> {
        validate_project(project)?;
        let url = format!(
            "{}/v1/verify/function-manifest/{}/{}?project={}",
            self.base_url, version, target, project
        );
        debug!("Fetching function manifest from {} (mobile)", url);
        mobile_http::get_json_async(&self.agent, &url).await
    }

    /// List available target triples for function manifests (mobile - blocking).
    #[cfg(any(target_os = "android", target_os = "ios"))]
    #[instrument(skip(self), fields(project = %project, version = %version))]
    pub async fn list_function_manifest_targets(
        &self,
        project: &str,
        version: &str,
    ) -> Result<FunctionManifestTargets, VerifyError> {
        validate_project(project)?;
        let url = format!(
            "{}/v1/verify/function-manifests/{}?project={}",
            self.base_url, version, project
        );
        debug!("Listing function manifest targets from {} (mobile)", url);
        mobile_http::get_json_async(&self.agent, &url).await
    }

    // =========================================================================
    // Play Integrity (Google Android HW Attestation) - Desktop
    // =========================================================================

    /// Get a nonce for Play Integrity verification.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[instrument(skip(self))]
    pub async fn get_integrity_nonce(
        &self,
    ) -> Result<crate::play_integrity::IntegrityNonce, VerifyError> {
        let url = format!("{}/v1/integrity/nonce", self.base_url);
        debug!("Fetching Play Integrity nonce from {}", url);

        let response = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|e| VerifyError::HttpsError {
                message: format!("Play Integrity nonce request failed: {}", e),
            })?;

        if response.status().as_u16() == 409 {
            return Err(VerifyError::HttpsError {
                message: "Play Integrity nonce conflict: a nonce was already issued for this session. Wait for it to expire or use the existing one.".to_string(),
            });
        }

        if !response.status().is_success() {
            return Err(VerifyError::HttpsError {
                message: format!("Play Integrity nonce HTTP error: {}", response.status()),
            });
        }

        response
            .json::<crate::play_integrity::IntegrityNonce>()
            .await
            .map_err(|e| VerifyError::HttpsError {
                message: format!("Failed to parse integrity nonce: {}", e),
            })
    }

    /// Verify a Play Integrity token from Android.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[instrument(skip(self, integrity_token))]
    pub async fn verify_integrity_token(
        &self,
        integrity_token: &str,
        nonce: &str,
    ) -> Result<crate::play_integrity::IntegrityVerifyResponse, VerifyError> {
        let url = format!("{}/v1/integrity/verify", self.base_url);
        debug!("Verifying Play Integrity token at {}", url);

        let request = crate::play_integrity::IntegrityVerifyRequest {
            integrity_token: integrity_token.to_string(),
            nonce: nonce.to_string(),
        };

        let response = self
            .client
            .post(&url)
            .json(&request)
            .send()
            .await
            .map_err(|e| VerifyError::HttpsError {
                message: format!("Play Integrity verify request failed: {}", e),
            })?;

        if response.status().as_u16() == 503 {
            return Err(VerifyError::HttpsError {
                message: "Play Integrity not configured on registry".to_string(),
            });
        }

        if response.status().as_u16() == 409 {
            return Err(VerifyError::HttpsError {
                message: "Play Integrity nonce already consumed or expired. Request a new nonce."
                    .to_string(),
            });
        }

        if !response.status().is_success() {
            return Err(VerifyError::HttpsError {
                message: format!("Play Integrity verify HTTP error: {}", response.status()),
            });
        }

        let result = response
            .json::<crate::play_integrity::IntegrityVerifyResponse>()
            .await
            .map_err(|e| VerifyError::HttpsError {
                message: format!("Failed to parse integrity response: {}", e),
            })?;

        info!(
            verified = result.verified,
            summary = %result.summary(),
            "Play Integrity verification complete"
        );

        Ok(result)
    }

    // =========================================================================
    // Play Integrity - Mobile (blocking ureq)
    // =========================================================================

    /// Get a nonce for Play Integrity verification (mobile - blocking).
    #[cfg(any(target_os = "android", target_os = "ios"))]
    #[instrument(skip(self))]
    pub async fn get_integrity_nonce(
        &self,
    ) -> Result<crate::play_integrity::IntegrityNonce, VerifyError> {
        let url = format!("{}/v1/integrity/nonce", self.base_url);
        debug!("Fetching Play Integrity nonce from {} (mobile)", url);
        mobile_http::get_json_async(&self.agent, &url).await
    }

    /// Verify a Play Integrity token (mobile - blocking).
    #[cfg(any(target_os = "android", target_os = "ios"))]
    #[instrument(skip(self, integrity_token))]
    pub async fn verify_integrity_token(
        &self,
        integrity_token: &str,
        nonce: &str,
    ) -> Result<crate::play_integrity::IntegrityVerifyResponse, VerifyError> {
        let url = format!("{}/v1/integrity/verify", self.base_url);
        debug!("Verifying Play Integrity token at {} (mobile)", url);

        let request = crate::play_integrity::IntegrityVerifyRequest {
            integrity_token: integrity_token.to_string(),
            nonce: nonce.to_string(),
        };

        let (_, result): (u16, crate::play_integrity::IntegrityVerifyResponse) =
            mobile_http::post_json_async(&self.agent, &url, &request).await?;

        info!(
            verified = result.verified,
            summary = %result.summary(),
            "Play Integrity verification complete (mobile)"
        );

        Ok(result)
    }

    // =========================================================================
    // App Attest (Apple iOS HW Attestation) - Desktop
    // =========================================================================

    /// Get a nonce for App Attest verification.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[instrument(skip(self))]
    pub async fn get_app_attest_nonce(
        &self,
    ) -> Result<crate::app_attest::AppAttestNonce, VerifyError> {
        let url = format!("{}/v1/integrity/ios/nonce", self.base_url);
        debug!("Fetching App Attest nonce from {}", url);

        let response = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|e| VerifyError::HttpsError {
                message: format!("App Attest nonce request failed: {}", e),
            })?;

        if response.status().as_u16() == 409 {
            return Err(VerifyError::HttpsError {
                message: "App Attest nonce conflict: a nonce was already issued for this session. Wait for it to expire or use the existing one.".to_string(),
            });
        }

        if !response.status().is_success() {
            return Err(VerifyError::HttpsError {
                message: format!("App Attest nonce HTTP error: {}", response.status()),
            });
        }

        response
            .json::<crate::app_attest::AppAttestNonce>()
            .await
            .map_err(|e| VerifyError::HttpsError {
                message: format!("Failed to parse App Attest nonce: {}", e),
            })
    }

    /// Verify an App Attest attestation object from iOS.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[instrument(skip(self, attestation))]
    pub async fn verify_app_attest(
        &self,
        attestation: &str,
        key_id: &str,
        nonce: &str,
    ) -> Result<crate::app_attest::AppAttestVerifyResponse, VerifyError> {
        let url = format!("{}/v1/integrity/ios/verify", self.base_url);
        debug!("Verifying App Attest attestation at {}", url);

        let request = crate::app_attest::AppAttestVerifyRequest {
            attestation: attestation.to_string(),
            key_id: key_id.to_string(),
            nonce: nonce.to_string(),
        };

        let response = self
            .client
            .post(&url)
            .json(&request)
            .send()
            .await
            .map_err(|e| VerifyError::HttpsError {
                message: format!("App Attest verify request failed: {}", e),
            })?;

        if response.status().as_u16() == 503 {
            return Err(VerifyError::HttpsError {
                message: "App Attest not configured on registry".to_string(),
            });
        }

        if response.status().as_u16() == 409 {
            return Err(VerifyError::HttpsError {
                message: "App Attest nonce already consumed or expired. Request a new nonce."
                    .to_string(),
            });
        }

        if !response.status().is_success() {
            return Err(VerifyError::HttpsError {
                message: format!("App Attest verify HTTP error: {}", response.status()),
            });
        }

        let result = response
            .json::<crate::app_attest::AppAttestVerifyResponse>()
            .await
            .map_err(|e| VerifyError::HttpsError {
                message: format!("Failed to parse App Attest response: {}", e),
            })?;

        info!(
            verified = result.verified,
            summary = %result.summary(),
            "App Attest verification complete"
        );

        Ok(result)
    }

    // =========================================================================
    // App Attest - Mobile (blocking ureq)
    // =========================================================================

    /// Get a nonce for App Attest verification (mobile - blocking).
    #[cfg(any(target_os = "android", target_os = "ios"))]
    #[instrument(skip(self))]
    pub async fn get_app_attest_nonce(
        &self,
    ) -> Result<crate::app_attest::AppAttestNonce, VerifyError> {
        let url = format!("{}/v1/integrity/ios/nonce", self.base_url);
        debug!("Fetching App Attest nonce from {} (mobile)", url);
        mobile_http::get_json_async(&self.agent, &url).await
    }

    /// Verify an App Attest attestation object (mobile - blocking).
    #[cfg(any(target_os = "android", target_os = "ios"))]
    #[instrument(skip(self, attestation))]
    pub async fn verify_app_attest(
        &self,
        attestation: &str,
        key_id: &str,
        nonce: &str,
    ) -> Result<crate::app_attest::AppAttestVerifyResponse, VerifyError> {
        let url = format!("{}/v1/integrity/ios/verify", self.base_url);
        debug!("Verifying App Attest attestation at {} (mobile)", url);

        let request = crate::app_attest::AppAttestVerifyRequest {
            attestation: attestation.to_string(),
            key_id: key_id.to_string(),
            nonce: nonce.to_string(),
        };

        let (_, result): (u16, crate::app_attest::AppAttestVerifyResponse) =
            mobile_http::post_json_async(&self.agent, &url, &request).await?;

        info!(
            verified = result.verified,
            summary = %result.summary(),
            "App Attest verification complete (mobile)"
        );

        Ok(result)
    }

    // =========================================================================
    // TPM Attestation - Desktop (Linux/Windows)
    // =========================================================================

    // =========================================================================
    // Key Verification - Desktop
    // =========================================================================

    /// Verify an agent signing key by its Ed25519 fingerprint.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[instrument(skip(self), fields(fingerprint = %fingerprint))]
    pub async fn verify_key_by_fingerprint(
        &self,
        fingerprint: &str,
    ) -> Result<KeyVerificationResponse, VerifyError> {
        let url = format!("{}/v1/verify/key/{}", self.base_url, fingerprint);
        debug!("Verifying key by fingerprint at {}", url);

        let response = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|e| VerifyError::HttpsError {
                message: format!("Key verification request failed: {}", e),
            })?;

        let retry_after = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_retry_after);
        status_to_error(response.status().as_u16(), &url, retry_after)?;

        let result = response
            .json::<KeyVerificationResponse>()
            .await
            .map_err(|e| VerifyError::HttpsError {
                message: format!("Failed to parse key verification response: {}", e),
            })?;

        info!(
            found = result.found,
            status = ?result.status,
            key_id = ?result.key_id,
            "Key verification complete"
        );

        Ok(result)
    }

    // =========================================================================
    // Key Verification - Mobile (blocking ureq)
    // =========================================================================

    /// Verify an agent signing key by its Ed25519 fingerprint (mobile - blocking).
    #[cfg(any(target_os = "android", target_os = "ios"))]
    #[instrument(skip(self), fields(fingerprint = %fingerprint))]
    pub async fn verify_key_by_fingerprint(
        &self,
        fingerprint: &str,
    ) -> Result<KeyVerificationResponse, VerifyError> {
        let url = format!("{}/v1/verify/key/{}", self.base_url, fingerprint);
        debug!("Verifying key by fingerprint at {} (mobile)", url);

        let result: KeyVerificationResponse =
            mobile_http::get_json_async(&self.agent, &url).await?;

        info!(
            found = result.found,
            status = ?result.status,
            key_id = ?result.key_id,
            "Key verification complete (mobile)"
        );

        Ok(result)
    }
}

/// Response from key verification endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyVerificationResponse {
    /// Whether the key was found in the registry.
    pub found: bool,
    /// Key ID (UUID) if found.
    pub key_id: Option<String>,
    /// Organization ID that owns this key.
    pub org_id: Option<String>,
    /// Key status as string (KEY_ACTIVE, KEY_ROTATED, KEY_REVOKED, KEY_PENDING, NOT_FOUND).
    pub status: String,
    /// Key status as numeric code.
    pub status_code: i32,
    /// Ed25519 fingerprint.
    #[serde(default)]
    pub ed25519_fingerprint: Option<String>,
    /// ML-DSA-65 fingerprint.
    #[serde(default)]
    pub ml_dsa_65_fingerprint: Option<String>,
    /// Ed25519 public key (base64).
    #[serde(default)]
    pub ed25519_public_key: Option<String>,
    /// ML-DSA-65 public key (base64).
    #[serde(default)]
    pub ml_dsa_65_public_key: Option<String>,
    /// Activation timestamp (Unix).
    #[serde(default)]
    pub activated_at: Option<i64>,
    /// Revocation timestamp (Unix).
    #[serde(default)]
    pub revoked_at: Option<i64>,
    /// Revocation reason.
    #[serde(default)]
    pub revocation_reason: Option<String>,
}

impl KeyVerificationResponse {
    /// Check if the key is valid for signing (found and active).
    pub fn is_valid_for_signing(&self) -> bool {
        self.found && (self.status == "KEY_ACTIVE" || self.status_code == 1)
    }

    /// Check if the key is still valid during grace period (rotated).
    pub fn is_valid_rotated(&self) -> bool {
        self.found && (self.status == "KEY_ROTATED" || self.status_code == 2)
    }

    /// Check if the key has been revoked.
    pub fn is_revoked(&self) -> bool {
        self.found && (self.status == "KEY_REVOKED" || self.status_code == 3)
    }
}

/// Compute Ed25519 fingerprint (SHA-256 hex) from a public key.
pub fn compute_ed25519_fingerprint(public_key: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(public_key);
    hex::encode(hash)
}

/// Response from listing function manifest targets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionManifestTargets {
    /// Version queried.
    pub version: String,
    /// Available target triples.
    pub targets: Vec<String>,
}

/// Compute SHA-256 hash of the file that holds CIRISVerify's own code.
///
/// Used for Level 4 self-verification: proves CIRISVerify hasn't been tampered with.
///
/// # Returns
///
/// Lowercase hex-encoded SHA-256 hash, or error if binary cannot be read.
///
/// # Which file
///
/// The file is found by address, not by name ([`self_module_path`]): the mapped
/// file whose code contains a function of this crate. So the standalone
/// `libciris_verify_ffi.so`, a cdylib that statically folds verify in (e.g.
/// `ciris_server/_native.abi3.so`, CIRISVerify#210), an Apple framework and the
/// `ciris-verify` executable all hash the file verify actually runs from.
/// `current_exe()` is used only when that lookup fails, and is logged at warn:
/// when verify is a library it names the host process.
///
/// The hash is `binary_format::canonical_binary_hash` over the whole file
/// (the Mach-O `__TEXT` region on Apple, the whole file elsewhere).
pub fn compute_self_hash() -> Result<String, VerifyError> {
    let exe_path = match self_module_path() {
        Some(path) => {
            tracing::debug!(path = %path.display(), "compute_self_hash: located own module");
            path
        },
        None => {
            let exe = std::env::current_exe().map_err(|e| VerifyError::IntegrityError {
                message: format!("Cannot determine executable path: {}", e),
            })?;
            tracing::warn!(
                fallback = %exe.display(),
                "compute_self_hash: module holding CIRISVerify code not found; hashing current_exe(), which is the host process when CIRISVerify is a library"
            );
            exe
        },
    };

    let file_bytes = std::fs::read(&exe_path).map_err(|e| VerifyError::IntegrityError {
        message: format!("Cannot read executable for hashing: {}", e),
    })?;

    // v2.0.5+: federation-wide canonical binary hash via
    // `binary_format::canonical_binary_hash` (CIRISVerify#19). On Mach-O
    // (iOS/macOS) this is the __TEXT page-aligned region, code-sign-stable.
    // On ELF/PE/everything else it's the whole-file hash. Single source of
    // truth shared with sign-time (ciris-manifest-tool).
    let hash = crate::binary_format::canonical_binary_hash(&file_bytes);
    Ok(hex::encode(hash))
}

/// Whether the module at `path` (from [`self_module_path`]) is a host binary
/// that folds verify in, rather than one of verify's own artifacts
/// (CIRISVerify#210, CIRISServer#232).
///
/// Verify's own artifacts are named by the file name alone, compared without
/// case: the standalone library `libciris_verify_ffi.so` /
/// `libciris_verify_ffi.dylib` / `ciris_verify_ffi.dll` (also
/// `libciris_verify_ffi.dll`), the `ciris-verify` / `ciris-verify.exe`
/// executable, and the binary `CIRISVerify` directly inside a
/// `CIRISVerify.framework` (or its `Versions/*`). Any other file is a host.
/// No host is named, so this does not key on one host's name.
#[must_use]
pub fn is_embedded_in_host(path: &std::path::Path) -> bool {
    !is_verify_artifact(path)
}

fn is_verify_artifact(path: &std::path::Path) -> bool {
    const OWN_FILES: &[&str] = &[
        "libciris_verify_ffi.so",
        "libciris_verify_ffi.dylib",
        "ciris_verify_ffi.dll",
        "libciris_verify_ffi.dll",
        "ciris-verify",
        "ciris-verify.exe",
    ];
    let Some(name) = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
    else {
        return false;
    };
    if OWN_FILES.contains(&name.as_str()) {
        return true;
    }
    // Apple framework: `CIRISVerify.framework/CIRISVerify` or
    // `CIRISVerify.framework/Versions/A/CIRISVerify`.
    if name == "cirisverify" {
        let framework = |p: Option<&std::path::Path>| {
            p.and_then(std::path::Path::file_name).is_some_and(|n| {
                n.to_string_lossy()
                    .eq_ignore_ascii_case("CIRISVerify.framework")
            })
        };
        let parent = path.parent();
        if framework(parent) {
            return true;
        }
        let versions = parent.and_then(std::path::Path::parent);
        let is_versions = versions
            .and_then(std::path::Path::file_name)
            .is_some_and(|n| n.eq_ignore_ascii_case("Versions"));
        if is_versions && framework(versions.and_then(std::path::Path::parent)) {
            return true;
        }
    }
    false
}

/// Path of the loaded file (executable or shared library) that contains
/// CIRISVerify's code, found from the address of a function in this crate
/// (CIRISVerify#210).
///
/// - Linux / Android: the `/proc/self/maps` entry whose address range contains
///   that address, then `dladdr` if `/proc` is unavailable.
/// - macOS / iOS: `dladdr`.
/// - Windows: `GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS)` +
///   `GetModuleFileNameW`.
///
/// `None` when no lookup names an absolute path to a regular file. On Android
/// a library mapped straight out of the APK (`base.apk`, or a `dladdr` name
/// with `!/`) is `None`: the APK is not the library's file.
#[must_use]
pub fn self_module_path() -> Option<std::path::PathBuf> {
    let addr = self_code_address();

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        match std::fs::read_to_string("/proc/self/maps") {
            Ok(maps) => {
                if let Some(p) = mapped_file_containing(&maps, addr).filter(|p| usable_path(p)) {
                    return Some(p);
                }
            },
            Err(e) => tracing::debug!(error = %e, "self_module_path: /proc/self/maps unreadable"),
        }
    }

    #[cfg(unix)]
    {
        if let Some(p) = dladdr_path(addr).filter(|p| usable_path(p)) {
            return Some(p);
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(p) = windows_module_path(addr).filter(|p| usable_path(p)) {
            return Some(p);
        }
    }

    #[cfg(not(any(unix, target_os = "windows")))]
    let _ = addr;

    None
}

/// An absolute path to an existing regular file, and not an APK container.
fn usable_path(p: &std::path::Path) -> bool {
    let s = p.to_string_lossy();
    if s.contains("!/") || s.ends_with(".apk") {
        return false;
    }
    p.is_absolute() && p.is_file()
}

/// The pathname of the `/proc/self/maps` entry whose `[start, end)` range
/// contains `addr`, if that entry names a file (pathname starting with `/`).
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn mapped_file_containing(maps: &str, addr: usize) -> Option<std::path::PathBuf> {
    // Format: `start-end perms offset dev inode<spaces>pathname`; the pathname
    // may contain spaces, so it is the remainder after the fifth field.
    for line in maps.lines() {
        let mut rest = line;
        let mut fields = [""; 5];
        for f in &mut fields {
            rest = rest.trim_start();
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            *f = &rest[..end];
            rest = &rest[end..];
        }
        let Some((start, end)) = fields[0].split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (
            usize::from_str_radix(start, 16),
            usize::from_str_radix(end, 16),
        ) else {
            continue;
        };
        if (start..end).contains(&addr) {
            let path = rest.trim();
            return path
                .starts_with('/')
                .then(|| std::path::PathBuf::from(path));
        }
    }
    None
}

/// `dladdr`'s `dli_fname` for `addr`: the file of the loaded object that
/// contains it.
#[cfg(unix)]
fn dladdr_path(addr: usize) -> Option<std::path::PathBuf> {
    use std::os::unix::ffi::OsStrExt;

    let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is a valid out-pointer; `addr` is only compared, never
    // dereferenced, by the loader.
    let rc = unsafe { libc::dladdr(addr as *const libc::c_void, &mut info) };
    if rc == 0 || info.dli_fname.is_null() {
        return None;
    }
    // SAFETY: non-null `dli_fname` is a NUL-terminated string owned by the
    // loader for the life of the object.
    let name = unsafe { std::ffi::CStr::from_ptr(info.dli_fname) };
    Some(std::path::PathBuf::from(std::ffi::OsStr::from_bytes(
        name.to_bytes(),
    )))
}

/// The file of the module (DLL or EXE) containing `addr`.
#[cfg(target_os = "windows")]
fn windows_module_path(addr: usize) -> Option<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;

    const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: u32 = 0x0000_0004;
    const GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT: u32 = 0x0000_0002;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleExW(
            dw_flags: u32,
            lp_module_name: *const u16,
            ph_module: *mut *mut std::ffi::c_void,
        ) -> i32;
        fn GetModuleFileNameW(
            h_module: *mut std::ffi::c_void,
            lp_filename: *mut u16,
            n_size: u32,
        ) -> u32;
    }

    let mut handle: *mut std::ffi::c_void = std::ptr::null_mut();
    // SAFETY: with FROM_ADDRESS the name argument is an address inside a
    // module, never read as a string; `handle` is a valid out-pointer.
    let ok = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            addr as *const u16,
            &mut handle,
        )
    };
    if ok == 0 || handle.is_null() {
        return None;
    }
    let mut buf = vec![0u16; 32_768];
    // SAFETY: `buf` holds `buf.len()` u16s.
    let n = unsafe { GetModuleFileNameW(handle, buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n >= buf.len() {
        return None;
    }
    Some(std::path::PathBuf::from(std::ffi::OsString::from_wide(
        &buf[..n],
    )))
}

/// Get the current target platform name at compile time.
///
/// Returns platform-appropriate target names:
/// - Desktop/iOS: Rust target triples (e.g., `x86_64-unknown-linux-gnu`)
/// - Android: ABI names (e.g., `android-arm64-v8a`) to match registry manifest
pub fn current_target() -> &'static str {
    // Android: use ABI names to match registry manifest conventions
    #[cfg(all(target_arch = "aarch64", target_os = "android"))]
    return "android-arm64-v8a";

    #[cfg(all(target_arch = "arm", target_os = "android"))]
    return "android-armeabi-v7a";

    #[cfg(all(target_arch = "x86_64", target_os = "android"))]
    return "android-x86_64";

    // All other platforms: use Rust target triple
    #[cfg(not(target_os = "android"))]
    env!("TARGET")
}

/// Verify the running binary against a registry manifest.
///
/// # Arguments
///
/// * `manifest` - Binary manifest from registry
///
/// # Returns
///
/// `true` if the running binary's hash matches the manifest entry
/// for the current target triple.
pub fn verify_self_against_manifest(manifest: &BinaryManifest) -> Result<bool, VerifyError> {
    let target = current_target();
    let actual_hash = compute_self_hash()?;

    match manifest.binaries.get(target) {
        Some(expected_hash) => {
            // Strip "sha256:" prefix if present
            let expected = expected_hash
                .strip_prefix("sha256:")
                .unwrap_or(expected_hash);

            // Constant-time comparison
            use subtle::ConstantTimeEq;
            let actual_bytes = hex::decode(&actual_hash).unwrap_or_default();
            let expected_bytes = hex::decode(expected).unwrap_or_default();

            Ok(actual_bytes.ct_eq(&expected_bytes).into())
        },
        None => Err(VerifyError::IntegrityError {
            message: format!("No binary hash for target '{}' in manifest", target),
        }),
    }
}

/// Default registry URL.
pub const DEFAULT_REGISTRY_URL: &str = "https://api.registry.ciris-services-1.ai";

/// Fallback registry URLs for resilience.
///
/// Independent regional hosts to survive single-host outages. v1.12.0 fixed
/// the typoed names (`registry-us` / `registry-eu`, both NXDOMAIN) to the
/// actually-deployed `us.registry` / `eu.registry` sub-zones — see
/// [#11][issue-11]. CIRISBridge#1 (closed 2026-05-06) opened anonymous
/// reads on these regional hosts so failover actually works at runtime.
///
/// [issue-11]: https://github.com/CIRISAI/CIRISVerify/issues/11
pub const FALLBACK_REGISTRY_URLS: &[&str] = &[
    "https://us.registry.ciris-services-1.ai",
    "https://eu.registry.ciris-services-1.ai",
];

/// Per-phase budget for [`ResilientRegistryClient`] parallel endpoint
/// race (v4.8.0+, CIRISVerify#52). Composes with the outer 15s
/// `ATTESTATION_TIMEOUT` and the 2s `NETWORK_PROBE_TIMEOUT` in
/// [`crate::unified`] — see the budget hierarchy doc there.
pub const RACE_BUDGET: Duration = Duration::from_secs(10);

/// How long a read that ended "not found" is answered from memory, with
/// no host asked. A manifest can be published at any time, so the memory
/// is short: a newly published one is seen at most this long after.
pub const NOT_FOUND_MEMORY: Duration = Duration::from_secs(300);

/// The head start the primary host has over the fallbacks in a race.
pub const PRIMARY_HEAD_START: Duration = Duration::from_millis(500);

/// The longest a host's 429 keeps it out of races, whatever its
/// `Retry-After` says.
pub const MAX_HOST_COOLDOWN: Duration = Duration::from_secs(3600);

/// The most entries each part of a [`RegistryMemory`] holds.
const REGISTRY_MEMORY_CAP: usize = 256;

/// What a process remembers of the registry hosts between calls.
///
/// A caller builds a new [`ResilientRegistryClient`] for each attestation,
/// so what a client learns is kept here and not in the client:
///
/// - **A host's rate-limit cooldown.** A host that answered 429 is left
///   out of every race of the process until its `Retry-After` has passed
///   (one second where the header is absent, [`MAX_HOST_COOLDOWN`] at
///   most).
/// - **A read that ended "not found".** The same read is answered
///   `NotFound` for [`NOT_FOUND_MEMORY`] with no host asked.
///
/// An OK answer is never remembered. Both parts lean to the stricter
/// reading: a host left out is not trusted less, and a remembered "not
/// found" reads as no manifest, which grants nothing.
#[derive(Debug, Default)]
struct RegistryMemory {
    inner: std::sync::Mutex<MemoryInner>,
}

#[derive(Debug, Default)]
struct MemoryInner {
    /// Host base URL → the instant its cooldown ends.
    cooling: HashMap<String, Instant>,
    /// Question → (the instant the memory ends, the URL that answered 404).
    not_found: HashMap<String, (Instant, String)>,
}

impl RegistryMemory {
    /// The memory every client built by [`ResilientRegistryClient::new`]
    /// shares.
    fn of_process() -> Arc<Self> {
        static MEMORY: std::sync::LazyLock<Arc<RegistryMemory>> =
            std::sync::LazyLock::new(|| Arc::new(RegistryMemory::default()));
        Arc::clone(&MEMORY)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MemoryInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Leave `host` out of races for `secs` from `now`: at most
    /// [`MAX_HOST_COOLDOWN`], and never shortening a cooldown it has.
    fn cool(&self, host: &str, secs: u64, now: Instant) {
        let wait = Duration::from_secs(secs).min(MAX_HOST_COOLDOWN);
        let Some(until) = now.checked_add(wait) else {
            return;
        };
        let mut inner = self.lock();
        inner.cooling.retain(|_, ends| *ends > now);
        if let Some(ends) = inner.cooling.get_mut(host) {
            *ends = (*ends).max(until);
        } else if until > now && inner.cooling.len() < REGISTRY_MEMORY_CAP {
            inner.cooling.insert(host.to_string(), until);
        }
    }

    /// How much longer `host` is left out of races, if it is.
    fn cooling_left(&self, host: &str, now: Instant) -> Option<Duration> {
        let ends = *self.lock().cooling.get(host)?;
        ends.checked_duration_since(now).filter(|d| !d.is_zero())
    }

    /// The URL that answered 404 to `question`, and how much longer that
    /// is remembered, if it is.
    fn not_found(&self, question: &str, now: Instant) -> Option<(String, Duration)> {
        let inner = self.lock();
        let (ends, url) = inner.not_found.get(question)?;
        let left = ends.checked_duration_since(now).filter(|d| !d.is_zero())?;
        Some((url.clone(), left))
    }

    /// Remember that `question` ended "not found" at `url`, for
    /// [`NOT_FOUND_MEMORY`] from `now`.
    fn remember_not_found(&self, question: &str, url: &str, now: Instant) {
        let Some(until) = now.checked_add(NOT_FOUND_MEMORY) else {
            return;
        };
        let mut inner = self.lock();
        inner.not_found.retain(|_, (ends, _)| *ends > now);
        if inner.not_found.len() < REGISTRY_MEMORY_CAP {
            inner
                .not_found
                .insert(question.to_string(), (until, url.to_string()));
        }
    }

    /// Drop what is remembered of `question`.
    fn forget(&self, question: &str) {
        self.lock().not_found.remove(question);
    }
}

/// Whether a read may be answered from the "not found" memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ask {
    /// Answer from the memory where it holds, and remember a "not found".
    Remembering,
    /// Ask the hosts whatever is remembered, and remember no "not found".
    Fresh,
}

/// Multi-endpoint registry client: one read, asked of the primary host
/// first and of the fallbacks where the primary does not answer OK.
///
/// ## The race
///
/// The primary is asked alone for [`PRIMARY_HEAD_START`]. Its OK answer
/// ends the read with one request. The fallbacks are asked, all at once,
/// as soon as the primary answers anything else or its head start ends
/// with no answer; from there the first OK wins and the rest are dropped,
/// under the [`RACE_BUDGET`] wall-clock cap (10s). A primary that never
/// answers therefore costs the head start and no more (the Galaxy S21U /
/// Verizon LTE hang of CIRISVerify#50 / #52 was a sequential failover
/// that waited out the primary's whole timeout). A primary left out for
/// its cooldown has no head start: the fallbacks are asked at once.
///
/// ## Rate-limit cooldown (per host, CIRISVerify#399)
///
/// When a host answers HTTP 429, its parsed `Retry-After` (1s when the
/// header is absent, [`MAX_HOST_COOLDOWN`] at most) becomes that host's
/// cooldown. A race leaves out every host still in cooldown and never
/// sleeps on one: a host that is answering is not held back by another
/// host's limit, and an attestation is not parked past its budget. When
/// every host is in cooldown the call returns
/// [`VerifyError::RateLimited`] at once, with the shortest remaining
/// cooldown as `retry_after_secs`. The cooldown is the process's, not
/// the client's: it holds for every client [`Self::new`] builds, so a
/// caller that builds one client per attestation keeps it between
/// attestations.
///
/// ## NotFound semantics
///
/// NotFound from one endpoint does not end the race: the other endpoints
/// are asked in case a regional mirror has the resource, and an OK that
/// arrives within one second of the first NotFound still wins. If no OK
/// arrives, the read ends NotFound.
///
/// A read that ended NotFound is remembered for [`NOT_FOUND_MEMORY`]:
/// the same read, from any client of the process built over the same
/// hosts, is answered NotFound with no host asked. The memory is checked
/// ahead of the cooldowns. An OK answer is never remembered, and one
/// clears what was remembered of its read.
/// [`Self::verify_key_by_fingerprint_fresh`] reads past the memory.
pub struct ResilientRegistryClient {
    /// Primary registry client.
    primary: RegistryClient,
    /// Fallback registry clients.
    fallbacks: Vec<RegistryClient>,
    /// What is remembered between calls: the process's for a client from
    /// [`Self::new`].
    memory: Arc<RegistryMemory>,
    /// The hosts of this client, in order: the part of a remembered
    /// question that keeps clients over other hosts apart.
    hosts: String,
}

/// Wrap one endpoint's call future with per-endpoint outcome logging
/// and the 429 cooldown (v4.8.0+). The returned pinned future is what
/// the race polls.
fn wrap_endpoint_call<T>(
    endpoint_label: String,
    op_name: String,
    memory: Arc<RegistryMemory>,
    host: String,
    fut: impl Future<Output = Result<T, VerifyError>> + Send + 'static,
) -> std::pin::Pin<Box<dyn Future<Output = Result<T, VerifyError>> + Send>>
where
    T: Send + 'static,
{
    Box::pin(async move {
        let result = fut.await;
        match &result {
            Ok(_) => info!("{endpoint_label}: {op_name} OK"),
            Err(VerifyError::NotFound { url }) => {
                info!("{endpoint_label}: {op_name} not found ({url})");
            },
            Err(VerifyError::RateLimited {
                url,
                retry_after_secs,
            }) => {
                warn!(
                    "{endpoint_label}: {op_name} rate-limited ({url}): retry-after={retry_after_secs:?}s"
                );
                memory.cool(&host, retry_after_secs.unwrap_or(1), Instant::now());
            },
            Err(e) => warn!("{endpoint_label}: {op_name} failed: {e}"),
        }
        result
    })
}

impl ResilientRegistryClient {
    /// Create a new resilient client with primary and fallback endpoints.
    ///
    /// Project is supplied per-call to each project-scoped read method
    /// (v1.12.0+) — see [`RegistryClient`] type docs.
    ///
    /// Every client this builds shares one memory of host cooldowns and
    /// of reads that ended "not found" (see the type docs), so a new
    /// client per attestation does not ask again what the last one
    /// learned.
    pub fn new(
        primary_url: &str,
        fallback_urls: &[&str],
        timeout: Duration,
    ) -> Result<Self, VerifyError> {
        Self::with_memory(
            primary_url,
            fallback_urls,
            timeout,
            RegistryMemory::of_process(),
        )
    }

    /// [`Self::new`] over a given memory.
    fn with_memory(
        primary_url: &str,
        fallback_urls: &[&str],
        timeout: Duration,
        memory: Arc<RegistryMemory>,
    ) -> Result<Self, VerifyError> {
        let primary = RegistryClient::new(primary_url, timeout)?;
        let fallbacks: Vec<RegistryClient> = fallback_urls
            .iter()
            .filter_map(|url| RegistryClient::new(url, timeout).ok())
            .collect();
        let hosts = std::iter::once(&primary)
            .chain(fallbacks.iter())
            .map(|c| c.base_url.as_str())
            .collect::<Vec<_>>()
            .join(" ");

        Ok(Self {
            primary,
            fallbacks,
            memory,
            hosts,
        })
    }

    /// Create with default endpoints.
    pub fn with_defaults(timeout: Duration) -> Result<Self, VerifyError> {
        Self::new(DEFAULT_REGISTRY_URL, FALLBACK_REGISTRY_URLS, timeout)
    }

    /// Get the underlying primary client (for compatibility).
    pub fn primary(&self) -> &RegistryClient {
        &self.primary
    }

    /// Ask the primary, then the fallbacks, for one read (see the type
    /// docs for the race, the cooldowns and the "not found" memory).
    ///
    /// `op_name` names the read in full (route, version, target and
    /// project): it is the log label and, with the client's hosts, the
    /// question the "not found" memory is kept under.
    ///
    /// `make_call` is invoked once per endpoint asked with an owned
    /// [`RegistryClient`] clone (cheap — internally `Arc`-shared on both
    /// reqwest and ureq backends). It MUST consume the clone into a
    /// `'static`-bounded future (typically via `async move`) so the race
    /// future can outlive the caller's stack frame, and that future must
    /// send nothing until it is polled: a fallback's is built before the
    /// primary has answered and dropped unpolled where the primary
    /// answers OK.
    async fn race_endpoints<T, F, Fut>(
        &self,
        op_name: String,
        ask: Ask,
        make_call: F,
    ) -> Result<T, VerifyError>
    where
        T: Send + 'static,
        F: Fn(RegistryClient) -> Fut,
        Fut: Future<Output = Result<T, VerifyError>> + Send + 'static,
    {
        use futures::stream::{FuturesUnordered, StreamExt};

        type RaceFut<T> = std::pin::Pin<Box<dyn Future<Output = Result<T, VerifyError>> + Send>>;

        let now = Instant::now();
        let question = format!("{}\n{op_name}", self.hosts);
        if ask == Ask::Remembering {
            if let Some((url, left)) = self.memory.not_found(&question, now) {
                debug!(
                    "{op_name}: not asked, remembered as not found for {}s more",
                    left.as_secs()
                );
                return Err(VerifyError::NotFound { url });
            }
        }

        // A host still in its own cooldown is left out of the race, never
        // slept on (CIRISVerify#399).
        let mut cooling: Option<(String, Duration)> = None; // (url, least remaining)
        let mut primary_asked = false;
        let mut calls: Vec<RaceFut<T>> = Vec::new();
        let endpoints = std::iter::once(("primary".to_string(), &self.primary)).chain(
            self.fallbacks
                .iter()
                .enumerate()
                .map(|(i, fb)| (format!("fallback[{i}]"), fb)),
        );
        for (i, (label, client)) in endpoints.enumerate() {
            if let Some(left) = self.memory.cooling_left(&client.base_url, now) {
                debug!(
                    "{label}: {op_name} skipped, rate-limit cooldown {}ms",
                    left.as_millis()
                );
                if cooling.as_ref().is_none_or(|(_, l)| left < *l) {
                    cooling = Some((client.base_url.clone(), left));
                }
                continue;
            }
            primary_asked |= i == 0;
            calls.push(wrap_endpoint_call(
                label,
                op_name.clone(),
                Arc::clone(&self.memory),
                client.base_url.clone(),
                make_call(client.clone()),
            ));
        }

        if calls.is_empty() {
            return Err(match cooling {
                Some((url, left)) => VerifyError::RateLimited {
                    url,
                    retry_after_secs: Some(
                        left.as_millis()
                            .div_ceil(1000)
                            .try_into()
                            .unwrap_or(u64::MAX),
                    ),
                },
                None => VerifyError::HttpsError {
                    message: format!("No endpoints configured for {op_name}"),
                },
            });
        }

        // The primary is asked alone first; `held` are the fallbacks not
        // yet asked. A primary left out for its cooldown has no head
        // start.
        let mut unordered: FuturesUnordered<RaceFut<T>> = FuturesUnordered::new();
        let mut held: Vec<RaceFut<T>> = Vec::new();
        let mut calls = calls.into_iter();
        if primary_asked {
            unordered.extend(calls.next());
            held.extend(calls);
        } else {
            unordered.extend(calls);
        }
        let head_start_ends = tokio::time::Instant::now() + PRIMARY_HEAD_START;

        // Race semantics:
        // - First `Ok` wins (other futures cancelled by drop).
        // - Anything but `Ok` from the primary, or the end of its head
        //   start, sends the read to the fallbacks.
        // - First NotFound starts a 1s grace window — any endpoint
        //   that arrives Ok inside that window still wins. After the
        //   grace expires, NotFound is returned even if other
        //   endpoints are still hanging (e.g. blackholed primary).
        //   This caps the S21U-scenario wall-clock at head start +
        //   fallback-time + 1s grace, not primary's full
        //   connect_timeout.
        // - Errors by precedence: NotFound (registry's definitive
        //   answer) > generic HttpsError (no opinion). Last
        //   HttpsError is the tie-breaker when no NotFound is seen.
        const NOT_FOUND_GRACE: Duration = Duration::from_secs(1);
        let mut sticky_not_found: Option<VerifyError> = None;
        let mut not_found_at: Option<Instant> = None;
        let mut last_other_err: Option<VerifyError> = None;

        /// One step of the race.
        enum Step<T> {
            /// An endpoint answered, or none is left (`None`).
            Answer(Option<Result<T, VerifyError>>),
            /// The primary's head start ended with no answer.
            HeadStartOver,
            /// The grace after the first NotFound ended.
            GraceOver,
        }

        let race = async {
            loop {
                let step = if !held.is_empty() {
                    tokio::select! {
                        biased;
                        r = unordered.next() => Step::Answer(r),
                        () = tokio::time::sleep_until(head_start_ends) => Step::HeadStartOver,
                    }
                } else if let Some(t) = not_found_at {
                    let remaining = NOT_FOUND_GRACE.saturating_sub(t.elapsed());
                    if remaining.is_zero() {
                        Step::GraceOver
                    } else {
                        tokio::select! {
                            biased;
                            r = unordered.next() => Step::Answer(r),
                            () = tokio::time::sleep(remaining) => Step::GraceOver,
                        }
                    }
                } else {
                    Step::Answer(unordered.next().await)
                };

                match step {
                    Step::Answer(Some(Ok(value))) => return Ok(value),
                    Step::Answer(Some(Err(e @ VerifyError::NotFound { .. }))) => {
                        if sticky_not_found.is_none() {
                            sticky_not_found = Some(e);
                            not_found_at = Some(Instant::now());
                        }
                    },
                    Step::Answer(Some(Err(e))) => {
                        last_other_err = Some(e);
                    },
                    Step::HeadStartOver => {
                        debug!("{op_name}: no answer from the primary in its head start");
                    },
                    // All futures resolved, with no fallback held back.
                    Step::Answer(None) if held.is_empty() => break,
                    Step::Answer(None) => {},
                    Step::GraceOver => break,
                }
                // The primary did not answer OK: the fallbacks are asked.
                unordered.extend(held.drain(..));
            }
            Err(sticky_not_found
                .take()
                .or_else(|| last_other_err.take())
                .unwrap_or_else(|| VerifyError::HttpsError {
                    message: format!("All endpoints failed silently for {op_name}"),
                }))
        };

        let raced = tokio::time::timeout(RACE_BUDGET, race).await;
        let outcome = match raced {
            Ok(inner) => inner,
            Err(_elapsed) => Err(sticky_not_found
                .or(last_other_err)
                .unwrap_or_else(|| VerifyError::HttpsError {
                    message: format!(
                        "Race budget exceeded ({RACE_BUDGET:?}) for {op_name} — all endpoints stalled"
                    ),
                })),
        };

        match &outcome {
            Ok(_) => self.memory.forget(&question),
            Err(VerifyError::NotFound { url }) if ask == Ask::Remembering => {
                self.memory
                    .remember_not_found(&question, url, Instant::now());
            },
            Err(_) => {},
        }
        outcome
    }

    /// Fetch a build record by version.
    ///
    /// The primary is asked first and the fallbacks where it does not
    /// answer OK, under [`RACE_BUDGET`]; first `Ok` wins. The read ends
    /// NotFound where an endpoint answers 404 and none answers OK, and
    /// that is remembered for [`NOT_FOUND_MEMORY`]. A host's 429 raises
    /// its cooldown. See the type docs.
    pub async fn get_build_by_version(
        &self,
        project: &str,
        version: &str,
    ) -> Result<BuildRecord, VerifyError> {
        let op = format!("builds/{version}?project={project}");
        let project = project.to_string();
        let version = version.to_string();
        self.race_endpoints(op, Ask::Remembering, move |client| {
            let project = project.clone();
            let version = version.clone();
            async move { client.get_build_by_version(&project, &version).await }
        })
        .await
    }

    /// Fetch the binary manifest.
    /// See [`Self::get_build_by_version`] for the race and the memory.
    pub async fn get_binary_manifest(
        &self,
        project: &str,
        version: &str,
    ) -> Result<BinaryManifest, VerifyError> {
        let op = format!("binary-manifest/{version}?project={project}");
        let project = project.to_string();
        let version = version.to_string();
        self.race_endpoints(op, Ask::Remembering, move |client| {
            let project = project.clone();
            let version = version.clone();
            async move { client.get_binary_manifest(&project, &version).await }
        })
        .await
    }

    /// Fetch the function manifest.
    /// See [`Self::get_build_by_version`] for the race and the memory.
    pub async fn get_function_manifest(
        &self,
        project: &str,
        version: &str,
        target: &str,
    ) -> Result<crate::security::function_integrity::FunctionManifest, VerifyError> {
        let op = format!("function-manifest/{version}/{target}?project={project}");
        let project = project.to_string();
        let version = version.to_string();
        let target = target.to_string();
        self.race_endpoints(op, Ask::Remembering, move |client| {
            let project = project.clone();
            let version = version.clone();
            let target = target.clone();
            async move {
                client
                    .get_function_manifest(&project, &version, &target)
                    .await
            }
        })
        .await
    }

    /// Verify key by fingerprint.
    /// See [`Self::get_build_by_version`] for the race and the memory: a
    /// key the registry does not hold reads NotFound for
    /// [`NOT_FOUND_MEMORY`]. A caller waiting for a key to be registered
    /// uses [`Self::verify_key_by_fingerprint_fresh`].
    pub async fn verify_key_by_fingerprint(
        &self,
        fingerprint: &str,
    ) -> Result<KeyVerificationResponse, VerifyError> {
        self.key_by_fingerprint(fingerprint, Ask::Remembering).await
    }

    /// [`Self::verify_key_by_fingerprint`], asking the hosts whatever is
    /// remembered: for a caller waiting for a key to be registered. It
    /// remembers no "not found", and an OK answer clears the one
    /// [`Self::verify_key_by_fingerprint`] remembered, so the next
    /// attestation asks again. Host cooldowns hold as for every read.
    pub async fn verify_key_by_fingerprint_fresh(
        &self,
        fingerprint: &str,
    ) -> Result<KeyVerificationResponse, VerifyError> {
        self.key_by_fingerprint(fingerprint, Ask::Fresh).await
    }

    async fn key_by_fingerprint(
        &self,
        fingerprint: &str,
        ask: Ask,
    ) -> Result<KeyVerificationResponse, VerifyError> {
        let op = format!("verify/key/{fingerprint}");
        let fingerprint = fingerprint.to_string();
        self.race_endpoints(op, ask, move |client| {
            let fingerprint = fingerprint.clone();
            async move { client.verify_key_by_fingerprint(&fingerprint).await }
        })
        .await
    }

    /// Health check on primary endpoint.
    pub async fn health_check(&self) -> Result<bool, VerifyError> {
        self.primary.health_check().await
    }
}

// Tests only run on desktop (need reqwest)
#[cfg(test)]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    /// Both manifest forms keep their files. The flat form is an object of
    /// paths, and must not read as a structured manifest of no files.
    #[test]
    fn file_manifest_reads_both_forms() {
        let flat: FileManifest =
            serde_json::from_str(r#"{"ciris_engine/a.py": "aa", "ciris_engine/b.py": "bb"}"#)
                .unwrap();
        assert!(matches!(flat, FileManifest::Flat(_)));
        assert_eq!(flat.len(), 2);
        assert_eq!(flat.version(), "");

        let structured: FileManifest =
            serde_json::from_str(r#"{"version": "1.2.3", "files": {"ciris_engine/a.py": "aa"}}"#)
                .unwrap();
        assert!(matches!(structured, FileManifest::Structured { .. }));
        assert_eq!(structured.len(), 1);
        assert_eq!(structured.version(), "1.2.3");

        // A flat manifest that lists a file named `files` or `version`.
        let named: FileManifest =
            serde_json::from_str(r#"{"files": "aa", "version": "bb", "c.py": "cc"}"#).unwrap();
        assert_eq!(named.len(), 3);
    }

    /// Spin up a one-shot HTTP server that records the first request line
    /// and replies 404, so we can inspect URL shape without depending on the
    /// live registry. Multiple connections are accepted in a loop until the
    /// caller drops the JoinHandle.
    async fn one_shot_url_capture() -> (
        std::net::SocketAddr,
        Arc<Mutex<Vec<String>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = captured.clone();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let captured = captured_clone.clone();
                tokio::spawn(async move {
                    let (read_half, mut write_half) = sock.split();
                    let mut reader = BufReader::new(read_half);
                    let mut request_line = String::new();
                    if reader.read_line(&mut request_line).await.is_err() {
                        return;
                    }
                    loop {
                        let mut header = String::new();
                        if reader.read_line(&mut header).await.is_err() {
                            return;
                        }
                        if header == "\r\n" || header.is_empty() {
                            break;
                        }
                    }
                    captured
                        .lock()
                        .unwrap()
                        .push(request_line.trim().to_string());
                    let _ = write_half
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                        .await;
                });
            }
        });
        (addr, captured, handle)
    }

    #[test]
    fn client_construction_succeeds_without_project() {
        // v1.12.0+: project is per-call, not bound at construction. Constructor
        // takes only (base_url, timeout). Validating an arbitrary URL is fine.
        let client = RegistryClient::new(DEFAULT_REGISTRY_URL, Duration::from_secs(30));
        assert!(client.is_ok());
    }

    #[test]
    fn url_normalization_strips_trailing_slash() {
        let client = RegistryClient::new(
            "https://api.registry.ciris-services-1.ai/",
            Duration::from_secs(30),
        )
        .unwrap();
        assert_eq!(client.base_url, "https://api.registry.ciris-services-1.ai");
    }

    /// v1.12.0 lifted project validation from constructor to per-call. This
    /// test locks the per-call validation behavior so we never accidentally
    /// silence the "default-to-ciris-agent server-side" footgun again.
    #[tokio::test]
    async fn invalid_project_rejected_at_read_time() {
        let client = RegistryClient::new(DEFAULT_REGISTRY_URL, Duration::from_secs(5)).unwrap();

        // Empty rejected.
        let err = client.get_build_by_version("", "1.0.0").await.unwrap_err();
        assert!(format!("{err}").contains("must be non-empty"), "got: {err}");

        // Uppercase rejected.
        let err = client
            .get_build_by_version("CIRIS-Verify", "1.0.0")
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("kebab-case"), "got: {err}");

        // Trailing dash rejected.
        let err = client
            .get_build_by_version("ciris-", "1.0.0")
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("kebab-case"), "got: {err}");

        // Leading dash rejected.
        let err = client
            .get_build_by_version("-ciris", "1.0.0")
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("kebab-case"), "got: {err}");

        // Underscores rejected (kebab-case only).
        let err = client
            .get_binary_manifest("ciris_verify", "1.0.0")
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("kebab-case"), "got: {err}");
    }

    /// #10 regression lock. A SINGLE client instance must be able to serve
    /// reads against TWO different projects in the same verify cycle. This
    /// is the design flaw v1.11.0's bound-at-construction model couldn't
    /// support, and is the central reason for the v1.12.0 refactor.
    #[tokio::test]
    async fn one_client_serves_multiple_projects_correctly() {
        let (addr, captured, _server) = one_shot_url_capture().await;
        let client =
            RegistryClient::new(&format!("http://{}", addr), Duration::from_secs(5)).unwrap();

        // Engine reads its own L1/L2 manifest under ciris-verify ...
        let _ = client.get_binary_manifest("ciris-verify", "1.12.0").await;
        // ... and in the same verify cycle, the agent's L4 build under ciris-agent.
        let _ = client.get_build_by_version("ciris-agent", "2.8.3").await;

        // Brief yield so the spawned server tasks finish writing captured URLs.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let urls = captured.lock().unwrap().clone();
        assert!(urls.len() >= 2, "expected ≥2 captured URLs, got {urls:?}");
        assert!(
            urls.iter()
                .any(|u| u.contains("GET /v1/verify/binary-manifest/1.12.0?project=ciris-verify")),
            "missing ciris-verify binary-manifest read; got {urls:?}"
        );
        assert!(
            urls.iter()
                .any(|u| u.contains("GET /v1/builds/2.8.3?project=ciris-agent")),
            "missing ciris-agent build read; got {urls:?}"
        );
    }

    /// `get_build_by_hash` is content-keyed (build_hash uniquely identifies
    /// the row) and is registered as project-agnostic on the server. Locking
    /// in that the URL we construct does NOT carry a project param — adding
    /// one would shift the endpoint's semantics.
    #[tokio::test]
    async fn get_build_by_hash_url_has_no_project_param() {
        let (addr, captured, _server) = one_shot_url_capture().await;
        let client =
            RegistryClient::new(&format!("http://{}", addr), Duration::from_secs(5)).unwrap();

        let _ = client.get_build_by_hash("sha256:abcdef0123").await;

        tokio::time::sleep(Duration::from_millis(50)).await;
        let urls = captured.lock().unwrap().clone();
        assert!(!urls.is_empty(), "expected ≥1 URL, got {urls:?}");
        let url = &urls[0];
        assert!(
            url.contains("/v1/builds/hash/sha256:abcdef0123"),
            "URL did not contain build-by-hash path: {url}"
        );
        assert!(
            !url.contains("project="),
            "build-by-hash MUST NOT include ?project= (it's content-keyed): {url}"
        );
    }

    /// #11 hostname lock. The fallback URLs must point at the actually-
    /// deployed regional sub-zones. Pre-v1.12.0 this list was
    /// `registry-us` / `registry-eu` (NXDOMAIN) — failover never worked.
    #[test]
    fn fallback_urls_match_deployed_topology() {
        assert!(FALLBACK_REGISTRY_URLS.contains(&"https://us.registry.ciris-services-1.ai"));
        assert!(FALLBACK_REGISTRY_URLS.contains(&"https://eu.registry.ciris-services-1.ai"));
        // The pre-v1.12.0 typoed names must NOT appear.
        for u in FALLBACK_REGISTRY_URLS {
            assert!(
                !u.contains("registry-us") && !u.contains("registry-eu"),
                "stale typoed hostname {u} is still in FALLBACK_REGISTRY_URLS"
            );
        }
    }

    #[tokio::test]
    async fn get_function_manifest_url_includes_project() {
        let (addr, captured, _server) = one_shot_url_capture().await;
        let client =
            RegistryClient::new(&format!("http://{}", addr), Duration::from_secs(5)).unwrap();

        let _ = client
            .get_function_manifest("ciris-edge", "0.5.0", "aarch64-apple-darwin")
            .await;

        tokio::time::sleep(Duration::from_millis(50)).await;
        let urls = captured.lock().unwrap().clone();
        let url = urls.first().expect("URL captured");
        assert!(
            url.contains(
                "GET /v1/verify/function-manifest/0.5.0/aarch64-apple-darwin?project=ciris-edge"
            ),
            "got {url}"
        );
    }

    #[tokio::test]
    async fn list_function_manifest_targets_url_includes_project() {
        let (addr, captured, _server) = one_shot_url_capture().await;
        let client =
            RegistryClient::new(&format!("http://{}", addr), Duration::from_secs(5)).unwrap();

        let _ = client
            .list_function_manifest_targets("ciris-persist", "0.1.0")
            .await;

        tokio::time::sleep(Duration::from_millis(50)).await;
        let urls = captured.lock().unwrap().clone();
        let url = urls.first().expect("URL captured");
        assert!(
            url.contains("GET /v1/verify/function-manifests/0.1.0?project=ciris-persist"),
            "got {url}"
        );
    }

    // =========================================================================
    // v2.2.0 #21 fix: 404 → NotFound, 429 → RateLimited, per-host cooldown (#399)
    // =========================================================================

    #[test]
    fn parse_retry_after_seconds_form() {
        assert_eq!(parse_retry_after("30"), Some(30));
        assert_eq!(parse_retry_after("  10  "), Some(10));
        assert_eq!(parse_retry_after("0"), Some(0));
    }

    #[test]
    fn parse_retry_after_rejects_http_date_and_garbage() {
        // HTTP-date form (RFC 7231 §7.1.3) intentionally unsupported.
        assert_eq!(parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT"), None);
        assert_eq!(parse_retry_after(""), None);
        assert_eq!(parse_retry_after("foo"), None);
        // Negative not valid for u64.
        assert_eq!(parse_retry_after("-1"), None);
    }

    #[test]
    fn status_to_error_maps_404_and_429_distinctly() {
        let r = status_to_error(404, "https://api/v1/builds/2.0", None).unwrap_err();
        assert!(matches!(r, VerifyError::NotFound { ref url } if url.contains("builds/2.0")));

        let r = status_to_error(429, "https://api/x", Some(7)).unwrap_err();
        assert!(matches!(
            r,
            VerifyError::RateLimited {
                retry_after_secs: Some(7),
                ..
            }
        ));

        let r = status_to_error(429, "https://api/x", None).unwrap_err();
        assert!(matches!(
            r,
            VerifyError::RateLimited {
                retry_after_secs: None,
                ..
            }
        ));

        // 500 → generic HttpsError preserved.
        let r = status_to_error(500, "https://api/x", None).unwrap_err();
        assert!(matches!(r, VerifyError::HttpsError { .. }));

        // 2xx → Ok.
        assert!(status_to_error(200, "https://api/x", None).is_ok());
        assert!(status_to_error(204, "https://api/x", None).is_ok());
    }

    /// Spin up a mock server that always returns the given status + headers.
    /// `extra_header` is appended verbatim after the status line.
    async fn one_shot_status_server(
        status_line: &'static str,
        extra_header: &'static str,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let (read_half, mut write_half) = sock.split();
                    let mut reader = BufReader::new(read_half);
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.is_err() {
                        return;
                    }
                    loop {
                        let mut h = String::new();
                        if reader.read_line(&mut h).await.is_err() {
                            return;
                        }
                        if h == "\r\n" || h.is_empty() {
                            break;
                        }
                    }
                    let response = format!(
                        "{}\r\n{}Content-Length: 0\r\n\r\n",
                        status_line, extra_header
                    );
                    let _ = write_half.write_all(response.as_bytes()).await;
                });
            }
        });
        (addr, handle)
    }

    /// Lock: 404 on `get_build_by_version` is a structured `NotFound`, not
    /// the legacy `HttpsError`. Callers (tree_verify, agent flows) gate
    /// "not yet registered" UX on this.
    #[tokio::test]
    async fn get_build_by_version_returns_structured_not_found_on_404() {
        let (addr, _h) = one_shot_status_server("HTTP/1.1 404 Not Found", "").await;
        let client =
            RegistryClient::new(&format!("http://{}", addr), Duration::from_secs(5)).unwrap();
        let err = client
            .get_build_by_version("ciris-agent", "9.9.9")
            .await
            .unwrap_err();
        assert!(
            matches!(err, VerifyError::NotFound { ref url } if url.contains("/v1/builds/9.9.9")),
            "got: {err:?}"
        );
    }

    /// Lock: 429 with `Retry-After: 5` parses to `RateLimited{retry_after_secs: Some(5)}`.
    #[tokio::test]
    async fn get_binary_manifest_returns_structured_rate_limited_with_retry_after() {
        let (addr, _h) =
            one_shot_status_server("HTTP/1.1 429 Too Many Requests", "Retry-After: 5\r\n").await;
        let client =
            RegistryClient::new(&format!("http://{}", addr), Duration::from_secs(5)).unwrap();
        let err = client
            .get_binary_manifest("ciris-verify", "2.2.0")
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                VerifyError::RateLimited {
                    retry_after_secs: Some(5),
                    ..
                }
            ),
            "got: {err:?}"
        );
    }

    /// A mock host that answers request `i` with entry `i` of `script`
    /// (status line, extra header, body), its last entry from there on,
    /// and counts the requests it has read.
    async fn scripted_server(
        script: Vec<(&'static str, &'static str, &'static str)>,
    ) -> (
        std::net::SocketAddr,
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use std::sync::atomic::Ordering;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = Arc::clone(&count);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let seen = Arc::clone(&seen);
                let script = script.clone();
                tokio::spawn(async move {
                    let (read_half, mut write_half) = sock.split();
                    let mut reader = BufReader::new(read_half);
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.is_err() || line.is_empty() {
                        return;
                    }
                    loop {
                        let mut h = String::new();
                        if reader.read_line(&mut h).await.is_err() {
                            return;
                        }
                        if h == "\r\n" || h.is_empty() {
                            break;
                        }
                    }
                    let i = seen.fetch_add(1, Ordering::SeqCst);
                    let (status_line, extra_header, body) = script[i.min(script.len() - 1)];
                    let response = format!(
                        "{status_line}\r\n{extra_header}Content-Type: application/json\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = write_half.write_all(response.as_bytes()).await;
                });
            }
        });
        (addr, count, handle)
    }

    /// A mock host that takes connections and never answers.
    async fn silent_server() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut open = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                open.push(sock);
            }
        });
        (addr, handle)
    }

    const NOT_FOUND: (&str, &str, &str) = ("HTTP/1.1 404 Not Found", "", "");
    const LIMITED: (&str, &str, &str) =
        ("HTTP/1.1 429 Too Many Requests", "Retry-After: 2\r\n", "");
    const KEY_ACTIVE: (&str, &str, &str) = (
        "HTTP/1.1 200 OK",
        "",
        r#"{"found":true,"status":"KEY_ACTIVE","status_code":1}"#,
    );

    /// A resilient client over mock hosts with a memory the test owns: the
    /// process's memory would carry one test's hosts into another.
    fn resilient_over(
        primary: &str,
        fallbacks: &[&str],
        memory: &Arc<RegistryMemory>,
    ) -> ResilientRegistryClient {
        ResilientRegistryClient::with_memory(
            primary,
            fallbacks,
            Duration::from_secs(5),
            Arc::clone(memory),
        )
        .unwrap()
    }

    fn fresh_memory() -> Arc<RegistryMemory> {
        Arc::new(RegistryMemory::default())
    }

    fn requests(count: &Arc<std::sync::atomic::AtomicUsize>) -> usize {
        count.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Lock (v4.8.0+, CIRISVerify#52): when the primary endpoint
    /// silently blackholes (TEST-NET-1, never routes) and a fallback
    /// is reachable, the race must complete via the fallback well
    /// inside the [`RACE_BUDGET`] — the structural fix for the
    /// S21U/Verizon LTE 90-second hang documented in #50/#52.
    ///
    /// Pre-v4.8.0 sequential failover would block on the primary's
    /// full connect_timeout before trying the fallback. The race asks
    /// the fallback once the primary's head start ends, however badly
    /// the primary is stuck.
    #[tokio::test]
    async fn resilient_blackhole_primary_completes_via_fallback_under_budget() {
        // Primary: TEST-NET-1 (RFC 5737) — silent blackhole, would
        // consume the full connect_timeout under sequential failover.
        // Fallback: loopback 404 responder — answers in milliseconds.
        let (fallback_addr, _h) = one_shot_status_server("HTTP/1.1 404 Not Found", "").await;
        let fallback_url = format!("http://{}", fallback_addr);

        let resilient = resilient_over(
            "http://192.0.2.1/",
            &[fallback_url.as_str()],
            &fresh_memory(),
        );

        let start = std::time::Instant::now();
        let result = resilient.get_build_by_version("ciris-agent", "9.9.9").await;
        let elapsed = start.elapsed();

        assert!(
            matches!(result, Err(VerifyError::NotFound { .. })),
            "fallback's 404 must surface; got: {result:?}"
        );
        // The race must NOT wait for the blackholed primary's full
        // connect_timeout (3s): the head start (0.5s), the fallback's
        // answer in milliseconds, then the 1s grace. Slack for CI
        // scheduler jitter.
        assert!(
            elapsed < Duration::from_millis(2500),
            "the race must end at head start + fallback + grace, not primary timeout; \
             got elapsed = {elapsed:?}"
        );
    }

    /// Lock (v4.8.0+): a primary's NotFound does not end the read: the
    /// fallbacks are asked, so a primary's NotFound never silently masks
    /// a regional mirror that has the resource. With every endpoint at
    /// 404 the read ends NotFound.
    #[tokio::test]
    async fn resilient_returns_notfound_when_all_endpoints_404() {
        let (primary_addr, primary_seen, _h1) = scripted_server(vec![NOT_FOUND]).await;
        let (fallback_addr, fallback_seen, _h2) = scripted_server(vec![NOT_FOUND]).await;

        let fallback_url = format!("http://{}", fallback_addr);
        let resilient = resilient_over(
            &format!("http://{}", primary_addr),
            &[fallback_url.as_str()],
            &fresh_memory(),
        );

        let err = resilient
            .get_build_by_version("ciris-agent", "9.9.9")
            .await
            .unwrap_err();
        assert!(
            matches!(err, VerifyError::NotFound { .. }),
            "all-endpoints-404 must resolve to NotFound; got: {err:?}"
        );
        assert_eq!(
            (requests(&primary_seen), requests(&fallback_seen)),
            (1, 1),
            "the primary's 404 sends the read to the fallback"
        );
    }

    /// A fallback that holds what the primary answered 404 to wins.
    #[tokio::test]
    async fn resilient_fallback_ok_wins_over_primary_not_found() {
        let (primary_addr, _primary_seen, _h1) = scripted_server(vec![NOT_FOUND]).await;
        let (fallback_addr, _fallback_seen, _h2) = scripted_server(vec![KEY_ACTIVE]).await;
        let fallback_url = format!("http://{fallback_addr}");
        let memory = fresh_memory();
        let resilient = resilient_over(
            &format!("http://{primary_addr}"),
            &[fallback_url.as_str()],
            &memory,
        );

        let key = resilient.verify_key_by_fingerprint("abc").await.unwrap();
        assert!(key.found);
        // An OK answer leaves nothing remembered.
        assert!(memory.lock().not_found.is_empty());
    }

    /// The primary's OK answer ends the read with one request: no
    /// fallback is asked.
    #[tokio::test]
    async fn resilient_primary_ok_asks_no_fallback() {
        let (primary_addr, primary_seen, _h1) = scripted_server(vec![KEY_ACTIVE]).await;
        let (fallback_addr, fallback_seen, _h2) = scripted_server(vec![KEY_ACTIVE]).await;
        let fallback_url = format!("http://{fallback_addr}");
        let resilient = resilient_over(
            &format!("http://{primary_addr}"),
            &[fallback_url.as_str(), fallback_url.as_str()],
            &fresh_memory(),
        );

        for _ in 0..3 {
            let key = resilient.verify_key_by_fingerprint("abc").await.unwrap();
            assert!(key.found);
        }
        assert_eq!(requests(&primary_seen), 3, "an OK is never remembered");
        assert_eq!(requests(&fallback_seen), 0);
    }

    /// A primary that gives no answer in its head start does not hold the
    /// read: the fallbacks are asked when the head start ends.
    #[tokio::test]
    async fn resilient_silent_primary_sends_the_read_to_the_fallbacks() {
        let (primary_addr, _h1) = silent_server().await;
        let (fallback_addr, fallback_seen, _h2) = scripted_server(vec![KEY_ACTIVE]).await;
        let fallback_url = format!("http://{fallback_addr}");
        let resilient = resilient_over(
            &format!("http://{primary_addr}"),
            &[fallback_url.as_str()],
            &fresh_memory(),
        );

        let t = std::time::Instant::now();
        let key = resilient.verify_key_by_fingerprint("abc").await.unwrap();
        let elapsed = t.elapsed();
        assert!(key.found);
        assert_eq!(requests(&fallback_seen), 1);
        assert!(
            elapsed >= PRIMARY_HEAD_START - Duration::from_millis(50),
            "the fallback is not asked inside the head start; got {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(2500),
            "a silent primary costs its head start, not its timeout; got {elapsed:?}"
        );
    }

    /// A read that ended "not found" is not asked again while it is
    /// remembered: not by the same client, and not by a new client of the
    /// same memory, which is what an attestation builds on every call.
    #[tokio::test]
    async fn resilient_not_found_is_remembered_across_clients() {
        let (primary_addr, primary_seen, _h1) = scripted_server(vec![NOT_FOUND]).await;
        let (fallback_addr, fallback_seen, _h2) = scripted_server(vec![NOT_FOUND]).await;
        let primary_url = format!("http://{primary_addr}");
        let fallback_url = format!("http://{fallback_addr}");
        let memory = fresh_memory();

        let first = resilient_over(&primary_url, &[fallback_url.as_str()], &memory);
        let err = first
            .get_binary_manifest("ciris-verify", "9.9.9")
            .await
            .unwrap_err();
        assert!(matches!(err, VerifyError::NotFound { .. }), "got {err:?}");
        assert_eq!((requests(&primary_seen), requests(&fallback_seen)), (1, 1));

        // The same client, then a new one over the same memory.
        let second = resilient_over(&primary_url, &[fallback_url.as_str()], &memory);
        for client in [&first, &second] {
            let t = std::time::Instant::now();
            let err = client
                .get_binary_manifest("ciris-verify", "9.9.9")
                .await
                .unwrap_err();
            assert!(
                matches!(err, VerifyError::NotFound { ref url } if url.contains("/v1/verify/binary-manifest/9.9.9")),
                "got {err:?}"
            );
            assert!(t.elapsed() < Duration::from_millis(200));
        }
        assert_eq!(
            (requests(&primary_seen), requests(&fallback_seen)),
            (1, 1),
            "a remembered read asks no host"
        );

        // Another version, another project and another read are other
        // questions.
        let _ = second.get_binary_manifest("ciris-verify", "9.9.8").await;
        assert_eq!((requests(&primary_seen), requests(&fallback_seen)), (2, 2));
        let _ = second.get_binary_manifest("ciris-agent", "9.9.9").await;
        assert_eq!((requests(&primary_seen), requests(&fallback_seen)), (3, 3));
        let _ = second.get_build_by_version("ciris-verify", "9.9.9").await;
        assert_eq!((requests(&primary_seen), requests(&fallback_seen)), (4, 4));

        // A client with a memory of its own asks.
        let apart = resilient_over(&primary_url, &[fallback_url.as_str()], &fresh_memory());
        let _ = apart.get_binary_manifest("ciris-verify", "9.9.9").await;
        assert_eq!((requests(&primary_seen), requests(&fallback_seen)), (5, 5));

        // A client over other hosts does not read this one's memory.
        let other_hosts = resilient_over(&primary_url, &[], &memory);
        let _ = other_hosts
            .get_binary_manifest("ciris-verify", "9.9.9")
            .await;
        assert_eq!((requests(&primary_seen), requests(&fallback_seen)), (6, 5));
    }

    /// The "not found" memory ends after [`NOT_FOUND_MEMORY`], is bounded,
    /// and an OK answer's `forget` clears it.
    #[test]
    fn registry_memory_not_found_ends_and_is_bounded() {
        let memory = RegistryMemory::default();
        let t0 = Instant::now();
        memory.remember_not_found("q", "http://h/x", t0);

        let (url, left) = memory.not_found("q", t0).unwrap();
        assert_eq!(url, "http://h/x");
        assert_eq!(left, NOT_FOUND_MEMORY);
        assert!(memory
            .not_found("q", t0 + NOT_FOUND_MEMORY - Duration::from_secs(1))
            .is_some());
        assert!(memory.not_found("q", t0 + NOT_FOUND_MEMORY).is_none());
        assert!(memory.not_found("other", t0).is_none());

        memory.forget("q");
        assert!(memory.not_found("q", t0).is_none());

        // Bounded: past the cap nothing more is kept, and what has ended
        // makes room.
        for i in 0..REGISTRY_MEMORY_CAP + 10 {
            memory.remember_not_found(&format!("q{i}"), "http://h/x", t0);
        }
        assert_eq!(memory.lock().not_found.len(), REGISTRY_MEMORY_CAP);
        assert!(memory.not_found("q0", t0).is_some());
        assert!(memory
            .not_found(&format!("q{}", REGISTRY_MEMORY_CAP + 5), t0)
            .is_none());
        let later = t0 + NOT_FOUND_MEMORY;
        memory.remember_not_found("late", "http://h/x", later);
        assert_eq!(memory.lock().not_found.len(), 1);
        assert!(memory.not_found("late", later).is_some());
    }

    /// A host's cooldown never shortens, ends on time, and is capped at
    /// [`MAX_HOST_COOLDOWN`] whatever `Retry-After` says.
    #[test]
    fn registry_memory_cooldown_is_capped_and_never_shortens() {
        let memory = RegistryMemory::default();
        let t0 = Instant::now();
        assert!(memory.cooling_left("http://h", t0).is_none());

        memory.cool("http://h", 60, t0);
        assert_eq!(
            memory.cooling_left("http://h", t0),
            Some(Duration::from_secs(60))
        );
        memory.cool("http://h", 1, t0);
        assert_eq!(
            memory.cooling_left("http://h", t0),
            Some(Duration::from_secs(60)),
            "a shorter Retry-After does not shorten the cooldown"
        );
        assert!(memory
            .cooling_left("http://h", t0 + Duration::from_secs(60))
            .is_none());
        assert!(memory.cooling_left("http://other", t0).is_none());

        memory.cool("http://h", u64::MAX, t0);
        assert_eq!(memory.cooling_left("http://h", t0), Some(MAX_HOST_COOLDOWN));

        // `Retry-After: 0` cools nothing.
        memory.cool("http://zero", 0, t0);
        assert!(memory.cooling_left("http://zero", t0).is_none());
    }

    /// [`ResilientRegistryClient::new`] gives every client the process's
    /// one memory.
    #[test]
    fn resilient_new_shares_the_process_memory() {
        let a = ResilientRegistryClient::new(
            "http://127.0.0.1:9",
            &["http://127.0.0.1:9"],
            Duration::from_secs(5),
        )
        .unwrap();
        let b = ResilientRegistryClient::with_defaults(Duration::from_secs(5)).unwrap();
        assert!(Arc::ptr_eq(&a.memory, &b.memory));
        assert!(Arc::ptr_eq(&a.memory, &RegistryMemory::of_process()));
        assert_eq!(a.hosts, "http://127.0.0.1:9 http://127.0.0.1:9");
    }

    /// Lock: on 429, `ResilientRegistryClient` honors each host's `Retry-After`
    /// hint by raising that host's cooldown, and a call while every host
    /// cools answers `RateLimited` at once (CIRISVerify#399), from a new
    /// client of the same memory as much as from the one that got the 429.
    #[tokio::test]
    async fn resilient_bumps_cooldown_on_429() {
        // Primary and fallback both 429 with Retry-After: 2, so the call
        // ends via the all-endpoints-failed path with both hosts cooling.
        let (primary_addr, primary_seen, _h1) = scripted_server(vec![LIMITED]).await;
        let (fallback_addr, fallback_seen, _h2) = scripted_server(vec![LIMITED]).await;
        let primary_url = format!("http://{primary_addr}");
        let fallback_url = format!("http://{fallback_addr}");
        let memory = fresh_memory();
        let resilient = resilient_over(&primary_url, &[fallback_url.as_str()], &memory);

        let err = resilient
            .get_binary_manifest("ciris-verify", "2.2.0")
            .await
            .unwrap_err();
        assert!(
            matches!(err, VerifyError::RateLimited { .. }),
            "got {err:?}"
        );
        assert_eq!((requests(&primary_seen), requests(&fallback_seen)), (1, 1));

        let now = Instant::now();
        for host in [&primary_url, &fallback_url] {
            let left = memory.cooling_left(host, now);
            assert!(
                left.is_some_and(
                    |l| l >= Duration::from_millis(1500) && l <= Duration::from_secs(2)
                ),
                "{host}: cooldown should run about 2s; got {left:?}"
            );
        }

        // Every host cooling: the next call answers RateLimited at once,
        // without sleeping and without asking either host (CIRISVerify#399).
        // A new client of the same memory reads the same cooldowns, and so
        // does a read of another question.
        let next = resilient_over(&primary_url, &[fallback_url.as_str()], &memory);
        for client in [&resilient, &next] {
            let t = std::time::Instant::now();
            let err = client
                .get_function_manifest("ciris-verify", "2.2.0", "x86_64-unknown-linux-gnu")
                .await
                .unwrap_err();
            assert!(
                t.elapsed() < Duration::from_millis(500),
                "must not sleep on a cooldown"
            );
            assert!(
                matches!(
                    err,
                    VerifyError::RateLimited {
                        retry_after_secs: Some(1..=2),
                        ..
                    }
                ),
                "all hosts cooling must answer RateLimited; got {err:?}"
            );
        }
        assert_eq!(
            (requests(&primary_seen), requests(&fallback_seen)),
            (1, 1),
            "a cooling host is not asked"
        );
    }

    /// A host's 429 cools that host only: the next race leaves it out and
    /// asks the host that answers (CIRISVerify#399), with no head start
    /// for a primary that is not asked.
    #[tokio::test]
    async fn resilient_cooldown_is_per_host() {
        let (primary_addr, primary_seen, _h1) = scripted_server(vec![NOT_FOUND]).await;
        let (fallback_addr, fallback_seen, _h2) = scripted_server(vec![NOT_FOUND]).await;
        let primary_url = format!("http://{primary_addr}");
        let fallback_url = format!("http://{fallback_addr}");
        let memory = fresh_memory();
        memory.cool(&primary_url, 3600, Instant::now());
        let resilient = resilient_over(&primary_url, &[fallback_url.as_str()], &memory);

        let t = std::time::Instant::now();
        let err = resilient
            .get_binary_manifest("ciris-verify", "2.2.0")
            .await
            .unwrap_err();
        assert!(
            t.elapsed() < PRIMARY_HEAD_START,
            "a cooling primary must not hold back the fallback"
        );
        assert!(
            matches!(err, VerifyError::NotFound { .. }),
            "the fallback answered 404, so the race reads NotFound; got {err:?}"
        );
        assert_eq!((requests(&primary_seen), requests(&fallback_seen)), (0, 1));
        assert!(memory.cooling_left(&fallback_url, Instant::now()).is_none());
    }

    /// The fresh key read asks the hosts past a remembered "not found",
    /// remembers none itself, and its OK clears what was remembered, so the
    /// next attestation's read asks again.
    #[tokio::test]
    async fn resilient_fresh_key_read_asks_past_the_memory() {
        // 404 twice, then the key is registered.
        let (addr, seen, _h) = scripted_server(vec![NOT_FOUND, NOT_FOUND, KEY_ACTIVE]).await;
        let url = format!("http://{addr}");
        let memory = fresh_memory();
        let resilient = resilient_over(&url, &[], &memory);

        // An attestation's read: asked once, then remembered.
        for _ in 0..2 {
            let err = resilient
                .verify_key_by_fingerprint("abc")
                .await
                .unwrap_err();
            assert!(matches!(err, VerifyError::NotFound { .. }), "got {err:?}");
        }
        assert_eq!(requests(&seen), 1);

        // The wait asks all the same, and leaves the memory as it was.
        let err = resilient
            .verify_key_by_fingerprint_fresh("abc")
            .await
            .unwrap_err();
        assert!(matches!(err, VerifyError::NotFound { .. }), "got {err:?}");
        assert_eq!(requests(&seen), 2);
        assert_eq!(memory.lock().not_found.len(), 1);

        // The key appears: the wait sees it and clears the memory.
        let key = resilient
            .verify_key_by_fingerprint_fresh("abc")
            .await
            .unwrap();
        assert!(key.is_valid_for_signing());
        assert_eq!(requests(&seen), 3);
        assert!(memory.lock().not_found.is_empty());

        // The next attestation's read asks again and finds the key.
        let key = resilient.verify_key_by_fingerprint("abc").await.unwrap();
        assert!(key.is_valid_for_signing());
        assert_eq!(requests(&seen), 4);
    }

    /// A fresh read that ends "not found" with nothing remembered leaves
    /// nothing remembered.
    #[tokio::test]
    async fn resilient_fresh_key_read_remembers_no_not_found() {
        let (addr, seen, _h) = scripted_server(vec![NOT_FOUND]).await;
        let memory = fresh_memory();
        let resilient = resilient_over(&format!("http://{addr}"), &[], &memory);
        for _ in 0..2 {
            let err = resilient
                .verify_key_by_fingerprint_fresh("abc")
                .await
                .unwrap_err();
            assert!(matches!(err, VerifyError::NotFound { .. }), "got {err:?}");
        }
        assert_eq!(requests(&seen), 2);
        assert!(memory.lock().not_found.is_empty());
    }

    // ---- CIRISVerify#210: the self-hash locates its module by address ----

    #[test]
    fn maps_parser_finds_the_range_holding_the_address() {
        let maps = "\
55d0a0000000-55d0a0001000 r--p 00000000 fd:01 100 /usr/bin/python3.12
7f0000000000-7f0000100000 r-xp 00001000 fd:01 200                        /srv/site packages/ciris_server/_native.abi3.so
7f0000100000-7f0000200000 r-xp 00000000 fd:01 300 /usr/lib/libciris_verify_ffi.so
7f0000200000-7f0000201000 rw-p 00000000 00:00 0
7ffd00000000-7ffd00021000 rw-p 00000000 00:00 0                          [stack]
";
        assert_eq!(
            mapped_file_containing(maps, 0x7f00_0000_1234),
            Some(std::path::PathBuf::from(
                "/srv/site packages/ciris_server/_native.abi3.so"
            )),
            "the folding cdylib, not the name-matching library"
        );
        assert_eq!(
            mapped_file_containing(maps, 0x7f00_0010_0000),
            Some(std::path::PathBuf::from("/usr/lib/libciris_verify_ffi.so"))
        );
        // End is exclusive; anonymous and pseudo mappings name no file.
        assert_eq!(mapped_file_containing(maps, 0x7f00_0020_0000), None);
        assert_eq!(mapped_file_containing(maps, 0x7ffd_0000_0010), None);
        assert_eq!(mapped_file_containing(maps, 0x1000), None);
    }

    #[test]
    fn usable_path_refuses_apk_containers_and_relative_paths() {
        assert!(!usable_path(std::path::Path::new(
            "/data/app/x/base.apk!/lib/arm64-v8a/libciris_verify_ffi.so"
        )));
        assert!(!usable_path(std::path::Path::new("/data/app/x/base.apk")));
        assert!(!usable_path(std::path::Path::new("python3")));
    }

    /// The located file is the one whose mapped code contains a known function
    /// of this crate (`compute_self_hash`), and `dladdr` agrees.
    #[cfg(target_os = "linux")]
    #[test]
    fn self_module_path_contains_a_known_function() {
        let path = self_module_path().expect("own module located");
        assert!(path.is_absolute() && path.is_file(), "{}", path.display());

        let known = compute_self_hash as *const () as usize;
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        let holds_known = maps.lines().any(|line| {
            let Some((range, _)) = line.split_once(' ') else {
                return false;
            };
            let Some((s, e)) = range.split_once('-') else {
                return false;
            };
            let (s, e) = (
                usize::from_str_radix(s, 16).unwrap(),
                usize::from_str_radix(e, 16).unwrap(),
            );
            (s..e).contains(&known) && line.trim_end().ends_with(path.to_str().unwrap())
        });
        assert!(
            holds_known,
            "{} has no mapping containing compute_self_hash",
            path.display()
        );

        let via_dladdr = dladdr_path(known).expect("dladdr resolves");
        assert_eq!(
            std::fs::canonicalize(&via_dladdr).unwrap(),
            std::fs::canonicalize(&path).unwrap()
        );
    }

    #[test]
    fn embedded_classifier_names_only_verify_artifacts_as_own() {
        use std::path::Path;
        let own = [
            "/usr/lib/libciris_verify_ffi.so",
            "/site-packages/ciris_verify/libciris_verify_ffi.so",
            "/data/app/x/lib/arm64/libciris_verify_ffi.so",
            "/usr/local/lib/libciris_verify_ffi.dylib",
            "/c/Program Files/CIRIS/ciris_verify_ffi.dll",
            "/opt/ciris/CIRIS_VERIFY_FFI.DLL",
            "/usr/local/bin/ciris-verify",
            "/opt/ciris/ciris-verify.exe",
            "/App.app/Frameworks/CIRISVerify.framework/CIRISVerify",
            "/Library/Frameworks/CIRISVerify.framework/Versions/A/CIRISVerify",
        ];
        for p in own {
            assert!(!is_embedded_in_host(Path::new(p)), "{p} is verify's own");
        }
        let hosts = [
            "/srv/site-packages/ciris_server/_native.abi3.so",
            "/srv/site-packages/ciris_server/_native.cpython-312-x86_64-linux-gnu.so",
            "/usr/bin/python3.12",
            "/opt/other/libciris_verify_ffi.so.bak",
            "/opt/other/libciris_verify_ffi_shim.so",
            "/App.app/CIRISVerify",
            "/App.app/Frameworks/Host.framework/CIRISVerify",
            "/target/debug/deps/ciris_verify_core-0123abcd",
        ];
        for p in hosts {
            assert!(is_embedded_in_host(Path::new(p)), "{p} is a host");
        }
    }

    /// The test binary is not one of verify's artifacts, so it reads as a host:
    /// exactly the embedded case.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_binary_reads_as_embedded_in_host() {
        let path = self_module_path().expect("own module located");
        assert!(is_embedded_in_host(&path), "{}", path.display());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn compute_self_hash_hashes_the_located_file() {
        let path = self_module_path().unwrap();
        let want = hex::encode(crate::binary_format::canonical_binary_hash(
            &std::fs::read(path).unwrap(),
        ));
        assert_eq!(compute_self_hash().unwrap(), want);
    }
}
