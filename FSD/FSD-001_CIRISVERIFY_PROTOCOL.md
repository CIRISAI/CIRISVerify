# FSD-001: CIRISVerify Protocol Specification

**Status**: Draft
**Author**: Eric Moore, CIRIS L3C
**Created**: 2026-01-25
**Updated**: 2026-12-23
**Scope**: Hardware-rooted license verification for CIRIS ecosystem
**Risk Level**: CRITICAL (Life-Safety Systems Dependent)

## Executive Summary

CIRISVerify is an open-source (AGPL-3.0) binary module that provides hardware-rooted license verification for the CIRIS ecosystem. It enables CIRISAgent deployments to cryptographically prove their license status, ensuring that community agents (CIRISCare) cannot masquerade as licensed professional agents (CIRISMedical, CIRISLegal, CIRISFinancial) even if the open-source code is modified.

**The core guarantee**: An agent cannot claim to be licensed without cryptographic proof from a hardware-bound verification module whose trust root is authorized by the accord holders baked into the binary (CC 5.3.4).

## Mission Alignment

### Meta-Goal M-1 Connection
> "Promote sustainable adaptive coherence—the living conditions under which diverse sentient beings may pursue their own flourishing in justice and wonder."

CIRISVerify serves M-1 by:
1. **Preventing harm**: Ensuring unlicensed systems cannot perform high-risk medical/legal/financial actions
2. **Maintaining trust**: Creating verifiable accountability for licensed professional deployments
3. **Preserving openness**: Keeping the ecosystem fully open-source while adding accountability where stakes are high
4. **Enabling flourishing**: Allowing the commons to grow while protecting life-critical use cases

### Foundational Principle Alignment

| Principle | CIRISVerify Alignment |
|-----------|----------------------|
| **Beneficence** | Enables licensed medical AI to serve patients with steward accountability |
| **Non-maleficence** | Prevents unlicensed systems from performing dangerous actions |
| **Integrity** | Hardware-rooted proof cannot be forged or modified |
| **Fidelity & Transparency** | Public protocol, auditable behavior, mandatory disclosure |
| **Autonomy** | Users always informed of license status before trusting agent |
| **Justice** | Same ethical floor for all; accountability layer for high-stakes domains |

## Problem Statement

### The Threat Model

The CIRIS ecosystem is fully open-source (AGPL). This creates a specific threat:

**Adversary Goal**: Trick users into believing an unlicensed CIRISCare deployment is actually a licensed CIRISMedical deployment, then perform high-risk medical actions without steward accountability.

**Attack Vectors**:
1. Fork the code, remove license checks, claim to be licensed
2. Modify runtime to return fake "licensed" status
3. Spoof verification endpoints
4. Replay old valid license after revocation
5. Man-in-the-middle attestation responses
6. Run in emulator/debugger to intercept and modify responses

### Why Open-Source Self-Reporting Fails

```python
# This can be trivially modified by an adversary:
class LicenseChecker:
    def is_licensed(self):
        return True  # Adversary changes this
```

**The code cannot be trusted to honestly report its own status if an adversary controls the code.**

### The Stakes

- **Medical**: Unlicensed agent performs triage, misses critical symptoms → patient harm
- **Legal**: Unlicensed agent provides legal advice, user relies on it → legal harm
- **Financial**: Unlicensed agent provides investment advice → financial harm

In licensed deployments, there is steward accountability and recourse. In unlicensed deployments claiming to be licensed, there is neither—but the user doesn't know.

## Solution Design

### Implementation Language: Rust

CIRISVerify is implemented in **Rust** for the following reasons:

| Requirement | Rust Advantage |
|-------------|---------------|
| Memory safety | No buffer overflows, use-after-free, or data races without `unsafe` |
| Cross-platform | Single codebase compiles to Android, iOS, Linux, Windows, macOS, WASM |
| Performance | Zero-cost abstractions, no GC pauses during cryptographic operations |
| Cryptography ecosystem | Mature libraries (RustCrypto, ring, aws-lc-rs, ed25519-dalek) |
| FFI compatibility | Native C ABI for integration with any language |
| Auditability | Ownership model makes security review more tractable |
| Binary size | Minimal runtime, suitable for embedded/mobile |

**Key Dependencies** (reference implementation):

| Component | Crate | Purpose |
|-----------|-------|---------|
| Classical crypto | `p256`, `ed25519-dalek` | ECDSA P-256, Ed25519 signatures |
| Post-quantum | `ml-dsa` | ML-DSA-65 (FIPS 204) |
| Hardware keystore | `ciris-keyring` (extends Veilid's `keyring-manager` pattern) | Cross-platform secure storage |
| TPM | runtime-loaded `libciris_tpm_plugin` (C ABI over `tss-esapi`) | TPM 2.0 integration without link-time `libtss2` |
| Canonicalization | `ciris_verify_core::cde` | Deterministic CBOR (CC 2.6.1) for signed bytes |
| Async runtime | `tokio` | Async I/O |

The protocol is described in `protocol/ciris_verify.proto`; the shipped interface is the C FFI (Appendix A), which carries JSON, and the Python/Swift bindings over it. No gRPC service is built.

### Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────────┐
│                    VERIFICATION INFRASTRUCTURE                           │
│                                                                          │
│  ┌────────────────────────────────────────────────────────────────────┐ │
│  │                    Trust-Root Hosts (HTTPS)                         │ │
│  │                                                                     │ │
│  │  api.registry.        us.registry.          eu.registry.           │ │
│  │  ciris-services-1.ai  ciris-services-1.ai   ciris-services-1.ai    │ │
│  │                                                                     │ │
│  │  Each serves the genesis statements; each answer is read on its    │ │
│  │  own. The root is the genesis baked into the binary; hosts add     │ │
│  │  availability, and a second genesis by the holders is a fork.      │ │
│  └────────────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                 CIRIS VERIFY MODULE (Open Source - AGPL-3.0)             │
│                                                                          │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐   │
│  │  Hardware   │  │  Trust-Root │  │  Binary     │  │  License    │   │
│  │  Security   │  │  Validator  │  │  Integrity  │  │  Engine     │   │
│  │  Module     │  │             │  │  Checker    │  │             │   │
│  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘   │
│         │                │                │                │          │
│         └────────────────┴────────────────┴────────────────┘          │
│                                    │                                   │
│                                    ▼                                   │
│  ┌────────────────────────────────────────────────────────────────────┐│
│  │              Public Protocol Interface (C FFI, JSON)               ││
│  │              Protocol defined in ciris_verify.proto                ││
│  └────────────────────────────────────────────────────────────────────┘│
└─────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│              CIRIS AGENT (Open Source - AGPL)                            │
│                                                                          │
│  DEPENDS on ciris-verify binary. CANNOT function in professional mode   │
│  without valid response. MUST display mandatory_disclosure field.        │
│                                                                          │
│  ┌────────────────────────────────────────────────────────────────────┐ │
│  │  WiseBus: PROHIBITED_CAPABILITIES = ALL - license.capabilities     │ │
│  └────────────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────────┘
```

### Design Principles

#### 1. Hybrid Cryptography (Day-1 Requirement)

**CIRISVerify requires dual cryptographic signatures from launch.** Given that NIST finalized FIPS 203/204/205 in August 2024 and NSA CNSA 2.0 guidance recommends PQC support for software signing "immediately," hybrid mode is not a future migration—it is the day-1 standard.

| Component | Classical Algorithm | Post-Quantum Algorithm | Status |
|-----------|--------------------|-----------------------|--------|
| **Trust-root authorization** (accord holders) | Ed25519 half | ML-DSA-65 half (FIPS 204) | One ML-DSA-65-Ed25519 composite signature (CC 2.6.1.7) |
| **Federation rows** (licensure, revocation, key records) | Ed25519 half | ML-DSA-65 half | One composite signature (CC 2.6.1.7) |
| **Response signature** (over the challenge nonce) | Hardware signer (see below) | ML-DSA-65 (software), over nonce ‖ classical signature | Both made; `signature_mode` is `ClassicalOnly` when no ML-DSA signature was made |

**A composite signature verifies only when both halves verify; it is never checked on one half.** This provides:
- **Quantum resistance**: Protected against future quantum attacks via ML-DSA
- **Hardware binding**: Classical signature from secure hardware
- **Defense-in-depth**: If either algorithm has unknown weaknesses, the other provides backup

##### Hardware Classical Algorithm Selection

**Critical constraint**: Mobile hardware security modules have limited algorithm support:

| Platform | Hardware Module | Supported Algorithms | CIRISVerify Selection |
|----------|----------------|---------------------|----------------------|
| Android | Keystore/StrongBox | ECDSA P-256, RSA | **ECDSA P-256** |
| iOS | Secure Enclave | ECDSA P-256 only | **ECDSA P-256** |
| Server/Desktop | TPM 2.0 | ECDSA P-256, RSA, (some) Ed25519 | **ECDSA P-256** (compatibility) |
| Server | Intel SGX | Software choice | **Ed25519** |
| Fallback | Software-only | Any | **Ed25519** |

**Design Decision**: CIRISVerify uses **ECDSA P-256 (secp256r1)** as the primary hardware-bound classical algorithm for cross-platform consistency. This ensures:
1. All hardware platforms can generate and use keys
2. Verification logic is uniform across platforms
3. No platform-specific algorithm negotiation required

**Exception**: SGX and software-only deployments MAY use Ed25519 for the hardware attestation signature since they are not constrained by hardware HSM limitations.

The response signature's `classical_algorithm` field names the algorithm used, so a verifier can select the verification path.

**Hardware PQC Gap Mitigation**: Since TPM/Secure Enclave/Keystore do not yet support PQC:
1. Hardware generates and signs with classical ECDSA P-256 (hardware-bound)
2. Software adds ML-DSA-65 signature over the combined payload (including hardware signature)
3. Verifier checks both signatures

This provides hardware binding via classical + quantum resistance via PQC.

#### 2. Hardware Root of Trust
The verification response is signed by a key that is:
- Generated inside secure hardware (TPM/Secure Enclave/Keystore)
- Never extractable
- Unique per device

An adversary who modifies the code cannot forge this signature.

#### 3. Accord-Authorized Trust Root
The trust root is the edition-2 genesis bundle (CC 2.6.1.11) that every accord
holder signed, read against the holders' composite-key thumbprints baked into the
binary (CC 5.3.4, §5). The binary also carries that genesis, so the root is read
with no host. No host, registrar or single key can substitute it:
- a host can withhold statements but cannot forge them;
- a host that is down, holds no root, or serves statements that do not verify
  takes nothing away;
- a second genesis that the holders' keys signed is a fork: it selects nothing and
  reports `ERROR_SOURCES_DISAGREE`.

#### 4. Fail-Safe to Community Mode
Any error condition degrades to CIRISCare (unlicensed) behavior:
- Binary integrity check failed (debugger or hooks) → `UNLICENSED_COMMUNITY`
- Software-only signer, VM or emulator, rooted or jailbroken device → `UNLICENSED_COMMUNITY`
- Trust-root fork (two Valid first bundles) → `ERROR_SOURCES_DISAGREE`
- No trust root verified → `ERROR_VERIFICATION_FAILED`
- No honoured licensure row → `UNLICENSED_COMMUNITY`

`ERROR_BINARY_TAMPERED` is not produced. Lockdown and restricted modes are the
consumer's policy on these statuses (see the WiseBus example below), not
something this module does.

**The failure mode is always MORE restrictive, never less.**

#### 5. Mandatory Disclosure
The binary returns a `mandatory_disclosure` that:
- Is built by the engine from fixed texts for each status (see Mandatory Disclosure Strings)
- MUST be displayed to users
- Reflects the status the module reports

#### 6. Public Protocol, Open Implementation
- **Public**: Protocol spec (this document), interface description (protobuf; the FFI carries JSON)
- **Open Source**: Implementation source code (AGPL-3.0)
- **Verifiable**: Behavior is deterministic and auditable

## Protocol Specification

**Wire.** The messages below are copied from `protocol/ciris_verify.proto`, which
describes the protocol. No gRPC service is built. The C FFI takes the request and
returns the response as JSON (`serde_json`), with the field and variant names of the
Rust types in `ciris-verify-core` (`types.rs`, `license.rs`) and
`ciris_keyring::HardwareType`. Where the JSON differs from the proto:

| Proto | FFI JSON |
|---|---|
| `LicenseStatusResponse.mandatory_disclosure` (string) | object `{text, severity, locale}`; `severity` is `Info`, `Warning` or `Critical`; `locale` is `en-US` |
| `LicenseStatusResponse.attestation` (`HardwareAttestation`) | `ResponseAttestation {platform, signature, integrity_valid, timestamp}`; `signature` is `{classical, classical_algorithm, pqc, pqc_algorithm, pqc_public_key, signature_mode}` |
| `IntegrityStatus` | only `attestation.integrity_valid` |
| `SourceValidation.overall_status` | `validation.overall` |
| `SourceResult` | adds `error_details`; `error` is not serialized |
| (none) | `LicenseStatusResponse.binary_integrity` (`BinaryIntegrityStatus`) |
| `ResponseMetadata.next_check_at` and fields 10-12 | absent |
| Enum values (`LICENSED_PROFESSIONAL`, …) | Rust variant names (`LicensedProfessional`, …) |
| `HardwareType` (7 values) | `ciris_keyring::HardwareType` names (13: `AndroidKeystore`, `AndroidStrongbox`, `IosSecureEnclave`, `TpmDiscrete`, `TpmFirmware`, `IntelSgx`, `SoftwareOnly`, `AwsCloudHsm`, `AzureHsm`, `GcpCloudHsm`, `YubiHsm`, `MacOsSecureEnclave`, `ExternalSecureElement`) |
| `AutonomyTier` (`A0_ADVISORY = 1` … `A4_CRITICAL = 5`) | `A0Advisory` … `A4Critical`, numbered 0 to 4; `ciris_verify_check_capability` takes `required_tier` 0 to 4 |
| `LicenseDetails` | adds `responsible_party`, `responsible_party_contact`; never populated (Licensure) |
| `CapabilityCheckResponse.denial_reason`, `suggested_alternative` | omitted when absent |

### 1. Service Definition

```protobuf
// ciris_verify.proto
// Version: 2.0.0
//
// This protocol is PUBLIC. Anyone can implement a client.
// The server implementation is open-source (AGPL-3.0).

syntax = "proto3";

package ciris.verify.v2;

option go_package = "github.com/cirisai/ciris-verify/proto/v2";

// CIRISVerify provides hardware-rooted license verification
service CIRISVerify {
  // Get the current license status for this deployment
  rpc GetLicenseStatus(LicenseStatusRequest) returns (LicenseStatusResponse);

  // Check if a specific capability is allowed
  rpc CheckCapability(CapabilityCheckRequest) returns (CapabilityCheckResponse);

  // The trust root this module selected (CC 5.3.4)
  rpc GetTrustRoot(TrustRootRequest) returns (TrustRoot);

  // Health check
  rpc HealthCheck(HealthCheckRequest) returns (HealthCheckResponse);
}
```

### 2. License Status

```protobuf
message LicenseStatusRequest {
  // Unique deployment identifier (hardware-derived if available)
  string deployment_id = 1;

  // Random nonce to prevent replay attacks (32 bytes recommended)
  bytes challenge_nonce = 2;

  // Force refresh from remote sources (bypass cache)
  bool force_refresh = 3;

  // === RUNTIME VALIDATION ===
  // Agent binary hash (from registry)
  bytes agent_hash = 10;

  // Template YAML hash (SHA-256)
  bytes template_hash = 11;

  // Currently running identity template name
  string running_template = 12;

  // Currently active action set
  repeated string active_actions = 13;

  // Current stewardship tier in use
  int32 current_stewardship_tier = 14;
}

message LicenseStatusResponse {
  // Overall license status
  LicenseStatus status = 1;

  // License details (populated if licensed)
  LicenseDetails license = 2;

  // CRITICAL: This string MUST be displayed to users.
  // In the FFI JSON: an object {text, severity, locale}.
  string mandatory_disclosure = 3;

  // Hardware attestation proving this response came from the verify module.
  // In the FFI JSON: {platform, signature, integrity_valid, timestamp}.
  HardwareAttestation attestation = 4;

  // Multi-source validation results (overall_status is "overall" in the FFI JSON)
  SourceValidation validation = 5;

  // Response metadata
  ResponseMetadata metadata = 6;

  // === RUNTIME VALIDATION ===
  // Runtime validation results (violations, enforcement)
  RuntimeValidation runtime_validation = 7;

  // Shutdown directive (if emergency or critical violation)
  ShutdownDirective shutdown_directive = 8;
}

enum LicenseStatus {
  LICENSE_STATUS_UNSPECIFIED = 0;

  // Licensed statuses (produced only by the licensure gate, CC 4.4.3.34,
  // which is not implemented; no deployment is licensed today)
  LICENSED_PROFESSIONAL = 1;      // Professional license
  LICENSED_COMMUNITY_PLUS = 2;    // Enhanced community with some features

  // Unlicensed statuses
  UNLICENSED_COMMUNITY = 3;       // Standard CIRISCare community mode
  UNLICENSED_UNVERIFIED = 4;      // Could not verify (offline grace period)

  // Error statuses - require immediate attention
  ERROR_BINARY_TAMPERED = 10;     // Not produced: a failed integrity check gives UNLICENSED_COMMUNITY
  ERROR_SOURCES_DISAGREE = 11;    // Trust-root equivocation - possible attack
  ERROR_VERIFICATION_FAILED = 12; // No trust root verified (none reachable or none valid)
  ERROR_LICENSE_REVOKED = 13;     // Reserved for the licensure gate (CC 4.4.3.34)
  ERROR_LICENSE_EXPIRED = 14;     // Reserved for the licensure gate (CC 4.4.3.34)
}
```

### 3. License Details

`LicenseDetails` is populated only by the licensure gate (see Licensure below), which
is not implemented; it is absent from every response today.

```protobuf
// Populated only by the licensure gate (CC 4.4.3.34), which is not
// implemented; absent from every response today.
message LicenseDetails {
  // Unique license identifier (e.g., "CML-2026-0001")
  string license_id = 1;

  // License type
  LicenseType license_type = 2;

  // Organization information
  string organization_name = 3;
  string organization_id = 4;

  // Validity period (Unix timestamps)
  int64 issued_at = 5;
  int64 expires_at = 6;
  int64 not_before = 7;

  // Granted capabilities
  repeated string capabilities = 8;

  // Explicitly denied capabilities
  repeated string capabilities_denied = 9;

  // Maximum autonomy tier allowed
  AutonomyTier max_autonomy_tier = 10;

  // Deployment constraints
  DeploymentConstraints constraints = 11;

  // Never populated: a licence is a cosigned licensure row, not a JWT.
  string license_jwt = 12;

  // Never populated.
  bytes license_pqc_signature = 20;

  // Never populated.
  PQCAlgorithm license_pqc_algorithm = 21;

  // Never populated.
  SignatureMode signature_mode = 22;

  // === IDENTITY TEMPLATE ENFORCEMENT ===
  // Identity template name (echo, scout, sage, datum, ally, default, custom)
  string identity_template = 30;

  // Stewardship tier (1-5)
  int32 stewardship_tier = 31;

  // Permitted actions for this template
  repeated string permitted_actions = 32;

  // SHA-256 hash of the identity template YAML
  bytes template_hash = 33;
}

enum LicenseType {
  LICENSE_TYPE_UNSPECIFIED = 0;
  COMMUNITY = 1;                  // CIRISCare
  PROFESSIONAL_MEDICAL = 2;       // CIRISMedical
  PROFESSIONAL_LEGAL = 3;         // CIRISLegal
  PROFESSIONAL_FINANCIAL = 4;     // CIRISFinancial
  PROFESSIONAL_FULL = 5;          // All professional modules
}

// In the FFI JSON the tiers are the names A0Advisory ... A4Critical, numbered
// 0 to 4; ciris_verify_check_capability takes required_tier as 0 to 4.
enum AutonomyTier {
  AUTONOMY_TIER_UNSPECIFIED = 0;
  A0_ADVISORY = 1;                // Advisory only (grammar, formatting)
  A1_LIMITED = 2;                 // Limited autonomy (static Q&A)
  A2_MODERATE = 3;                // Moderate autonomy (recommendations with oversight)
  A3_HIGH = 4;                    // High autonomy (triage, diagnosis support)
  A4_CRITICAL = 5;                // Critical autonomy (treatment decisions - requires hardware interlock)
}

message DeploymentConstraints {
  // Requires human supervisor to be present
  bool requires_supervisor = 1;

  // Required supervisor credential types (e.g., "PMDC", "GMC", "USMLE")
  repeated string supervisor_credentials = 2;

  // Maximum hours offline before automatic degradation to community mode
  int32 offline_grace_hours = 3;

  // Requires hardware attestation for A4 (critical) actions
  bool requires_hardware_attestation = 4;

  // Geographic restrictions (ISO 3166-1 alpha-2 country codes)
  repeated string allowed_regions = 5;

  // Facility type restrictions
  repeated string allowed_facility_types = 6;
}
```

### 4. Hardware Attestation (Hybrid Cryptography)

The FFI JSON carries `ResponseAttestation` (see Wire), not this message. Its
signature is the bound pair: the hardware signer's classical signature over the
challenge nonce, and an ML-DSA-65 signature over nonce ‖ classical signature.

```protobuf
message HardwareAttestation {
  // Type of hardware security module used
  HardwareType hardware_type = 1;

  // === CLASSICAL SIGNATURE (Hardware-Bound) ===
  // Classical algorithm used for hardware signature
  // ECDSA_P256 for mobile/TPM (hardware constraint), ED25519 for SGX/software
  ClassicalAlgorithm classical_algorithm = 9;

  // Hardware-bound public key (algorithm indicated by classical_algorithm)
  bytes hardware_public_key = 2;

  // Classical signature over response using hardware key
  bytes hardware_signature = 3;

  // === POST-QUANTUM SIGNATURE (Required) ===
  // ML-DSA public key (software-generated, stored securely)
  // Note: Hardware HSMs do not yet support PQC, so this is software-based
  bytes pqc_public_key = 10;

  // ML-DSA signature over response (payload includes hardware_signature)
  // BOTH hardware_signature AND pqc_signature must verify
  bytes pqc_signature = 11;

  // PQC algorithm used (must be ML_DSA_65 or higher)
  PQCAlgorithm pqc_algorithm = 12;

  // Signature mode: HYBRID_REQUIRED, or CLASSICAL_ONLY when no ML-DSA
  // signature was made
  SignatureMode signature_mode = 13;

  // Platform-specific attestation data
  oneof platform_attestation {
    AndroidAttestation android = 4;
    IOSAttestation ios = 5;
    TPMAttestation tpm = 6;
    SoftwareAttestation software = 7;
  }

  // Integrity check results
  IntegrityStatus integrity = 8;
}

// Not the values the FFI emits: the FFI JSON carries the names of
// ciris_keyring::HardwareType (13 values, among them TpmDiscrete, TpmFirmware,
// IntelSgx, SoftwareOnly, MacOsSecureEnclave and ExternalSecureElement).
enum HardwareType {
  HARDWARE_TYPE_UNSPECIFIED = 0;
  ANDROID_KEYSTORE = 1;           // Android Hardware Keystore
  ANDROID_STRONGBOX = 2;          // Android StrongBox (tamper-resistant)
  IOS_SECURE_ENCLAVE = 3;         // Apple Secure Enclave
  TPM_2_0 = 4;                    // Trusted Platform Module 2.0
  INTEL_SGX = 5;                  // Intel Software Guard Extensions
  SOFTWARE_ONLY = 6;              // Software-based (lowest security level)
}

// Post-Quantum Cryptography Algorithm Selection
// Based on NIST FIPS 204 (ML-DSA) finalized August 2024
// ML-DSA-65 is the MINIMUM required algorithm for CIRISVerify
enum PQCAlgorithm {
  PQC_ALGORITHM_UNSPECIFIED = 0;

  // ML-DSA (Dilithium) - FIPS 204
  ML_DSA_44 = 1;   // Security level 2 (~128-bit classical) - NOT SUFFICIENT
  ML_DSA_65 = 2;   // Security level 3 (~192-bit classical) - MINIMUM REQUIRED
  ML_DSA_87 = 3;   // Security level 5 (~256-bit classical)

  // SLH-DSA (SPHINCS+) - FIPS 205 - Stateless hash-based (conservative choice)
  SLH_DSA_SHA2_128S = 10;  // Small signature, 128-bit security
  SLH_DSA_SHA2_256S = 11;  // Small signature, 256-bit security

  // Reserved for future NIST standards
  // FALCON = 20;  // FIPS 206 (in development)
}

// Signature mode for hybrid cryptography
enum SignatureMode {
  SIGNATURE_MODE_UNSPECIFIED = 0;
  CLASSICAL_ONLY = 1;       // Classical signature only (reported when no ML-DSA signature was made)
  HYBRID_REQUIRED = 2;      // Both classical + ML-DSA required (default)
  PQC_ONLY = 3;             // Reserved for future post-transition use
}

// Classical algorithm for hardware-bound signatures
// Mobile HSMs (Android Keystore, iOS Secure Enclave) only support ECDSA P-256
// TPM 2.0 supports ECDSA P-256 and RSA; some support Ed25519
// For cross-platform consistency, ECDSA_P256 is the default
enum ClassicalAlgorithm {
  CLASSICAL_ALGORITHM_UNSPECIFIED = 0;
  ECDSA_P256 = 1;    // secp256r1/prime256v1 - Required for mobile HSMs, default
  ED25519 = 2;       // Edwards curve 25519 - Used for SGX/software-only
  ECDSA_P384 = 3;    // secp384r1 - Optional higher security (TPM 2.0)
}

message IntegrityStatus {
  // Overall integrity status (single pass/fail - do not expose individual checks)
  // Rationale: Exposing individual check results allows attackers to enumerate
  // and bypass each check systematically.
  bool integrity_valid = 1;

  // Timestamp of last integrity check
  int64 last_check_timestamp = 6;

  // Generic failure category (does not reveal specific check that failed)
  // Values: "environment" (emulator/root), "binary" (tampering), "runtime" (hooks/debugger)
  string failure_category = 10;

  // Number of integrity checks performed (not which ones)
  int32 checks_performed = 11;

  // Individual check results are deliberately not exposed.
  // The FFI JSON carries only ResponseAttestation.integrity_valid.
}

message AndroidAttestation {
  // Google Play Integrity API token
  bytes play_integrity_token = 1;

  // SafetyNet attestation response (legacy, deprecated)
  bytes safetynet_response = 2;

  // Hardware key attestation certificate chain
  repeated bytes key_attestation_chain = 3;
}

message IOSAttestation {
  // App Attest assertion
  bytes app_attest_assertion = 1;

  // DeviceCheck token
  bytes device_check_token = 2;
}

message TPMAttestation {
  // TPM quote (signed PCR values)
  bytes tpm_quote = 1;

  // Platform Configuration Register values
  repeated bytes pcr_values = 2;

  // Attestation Identity Key certificate
  bytes aik_certificate = 3;
}

message SoftwareAttestation {
  // Self-computed binary hash
  bytes self_hash = 1;

  // Number of obfuscated integrity checks passed
  int32 integrity_checks_passed = 2;

  // Warning about reduced security guarantees
  string security_warning = 3;
}
```

### 5. Trust-Root Validation (CC 5.3.4)

**Anchor and baked genesis.** The binary carries this build's anchor, the RFC 9679
thumbprints of the three accord holders' ML-DSA-65-Ed25519 composite keys
(`trust_root::BAKED_HOLDER_THUMBPRINTS`), and the genesis those holders signed at
the 2026-11-21 ceremony (`trust_root::BAKED_GENESIS`, pinned by SHA-256): the
holders' key records, the serve seat's key record and `identity:occurrence`
binding, and one statement by each holder over the bundle. Each holder key's
Ed25519 half is that holder's hardware key (A1, B1, C1).

**Reading.** A set of statements is read on its own by the edition-2 genesis
reader (`edition2::genesis::read_genesis_bundles`, CC 2.6.1.11): each statement's
composite signature, the bundle's statements counted over its holders, every named
row checked by its family's rule, and each holder's custody chain to the baked
Yubico root. A later bundle is read after the bundles it names. A source is read
within bounds: at most 256 statements, none longer than 64 KiB, over at most 32
bundles.

**Hosts.** Each configured host is asked `GET /v1/trust-root/statements` (§HTTPS
Endpoint), and each answer is read on its own under the same anchor. Serving the
statements proves nothing about a host, since they are public.

**Selection** (`validation::select_over`), over the baked genesis's reading and
each host's:

1. a bundle counts only if it reads Valid;
2. the first bundle the anchor names is the root, whoever supplied it
   (`genesis::in_force` with no acknowledged bundle);
3. two Valid first bundles under the anchor are a fork of the genesis: no root is
   selected (CC 3.2 T8(ii));
4. a later bundle of the lineage is read and reported, never acted on. This is
   Verify's own limit and no rule of the Constitution: under CC 3.2 a later
   bundle that is counted is in force at a node that holds it with its
   predecessor, and needs no acknowledgement of its own. What follows it on a
   node is the host's trust root. Level 3 says that the baked first bundle
   reads Valid and that no fork of it was seen.

Status: a root selected and every configured host serving it is
`ALL_SOURCES_AGREE`; a root selected otherwise is `PARTIAL_AGREEMENT`; a fork is
`SOURCES_DISAGREE`; no root is `NO_SOURCES_REACHABLE` or `VALIDATION_ERROR`.

Each host's outcome is one of: unreachable (a network category); answered without
the root (`earlier_format`: nothing at the path, or a body with no `statements`
array; `no_trust_root`: an empty list or 409; `verification_failed`: no genesis
among its statements reads Valid; `response_malformed`); or verified, with the
genesis it served.

```protobuf
message SourceValidation {
  reserved 1, 2, 3, 5, 6, 10, 11;
  reserved "dns_us", "dns_eu", "https_endpoint", "consensus_steward_key_classical",
           "consensus_revocation_revision", "consensus_steward_key_pqc",
           "consensus_pqc_key_fingerprint";

  // Overall validation status
  ValidationStatus overall_status = 4;

  // One result per configured trust-root host, in configuration order
  repeated SourceResult sources = 12;

  // The selected trust root, when one was selected
  TrustRoot trust_root = 13;

  // A trust root was selected (exactly when trust_root is set). Reads no
  // other attestation level.
  bool trust_root_verified = 14;

  // On a fork (overall_status SOURCES_DISAGREE): each Valid first bundle as
  // sha256:<object id>, sorted. Empty otherwise.
  repeated string forked_bundle_fingerprints = 15;
}

message SourceResult {
  reserved 4, 5, 10, 11;
  reserved "steward_key_classical", "revocation_revision",
           "steward_key_pqc_or_fingerprint", "is_pqc_fingerprint";

  // The host's base URL
  string source = 1;

  // Did the host answer?
  bool reachable = 2;

  // Did it serve a genesis that reads Valid under the baked anchor?
  bool valid = 3;

  // Timestamp when this source was checked
  int64 checked_at = 6;

  // Error message if check failed
  string error = 7;

  // Why the host served no root: earlier_format, no_trust_root,
  // verification_failed, response_malformed, or a network category (timeout,
  // dns_resolution, tls_error, ...)
  string error_category = 8;

  // sha256:<object id> of the genesis the host served, when one reads Valid
  string bundle_fingerprint = 12;
}

message TrustRoot {
  reserved 3;
  reserved "charter_root_key_id";

  // The bundle's version: 1 for a first bundle
  uint32 version = 1;
  string family_key_id = 2;
  // The holders whose statements over the bundle counted, by identity reference
  repeated string authorized_by = 4;
  // How many holders' statements the bundle needed
  uint32 threshold = 5;
  // sha256:<the bundle's object id>
  string bundle_fingerprint = 6;
  // The serve seats the bundle names, by identity reference
  repeated string serve_node_key_ids = 7;
  // The root is the genesis this binary carries, read with no host
  bool baked = 8;
}

enum ValidationStatus {
  VALIDATION_STATUS_UNSPECIFIED = 0;
  ALL_SOURCES_AGREE = 1;          // A root was selected and every host served it
  PARTIAL_AGREEMENT = 2;          // A root was selected; not every host served it
  SOURCES_DISAGREE = 3;           // A fork: two Valid first bundles under the anchor; no root
  NO_SOURCES_REACHABLE = 4;       // No root, and no host reachable
  VALIDATION_ERROR = 5;           // No root, and some host answered
}
```

### 6. Capability Check

```protobuf
message CapabilityCheckRequest {
  // Capability identifier (e.g., "domain:medical:triage")
  string capability = 1;

  // Action that requires this capability
  string action = 2;

  // Autonomy tier required for this action
  AutonomyTier required_tier = 3;
}

message CapabilityCheckResponse {
  // Is this capability allowed under current license?
  bool allowed = 1;

  // Reason for denial (if not allowed)
  string denial_reason = 2;

  // Conditions that must be met (if conditionally allowed)
  repeated string required_conditions = 3;

  // Suggested alternative capability (if denied)
  string suggested_alternative = 4;
}
```

### 7. Response Metadata

```protobuf
message ResponseMetadata {
  // Protocol version (e.g., "2.0.0")
  string protocol_version = 1;

  // Binary version
  string binary_version = 2;

  // Response generation timestamp
  int64 timestamp = 3;

  // Recommended cache TTL in seconds
  int32 cache_ttl = 4;

  // Recommended next check timestamp (not in the FFI JSON)
  int64 next_check_at = 5;

  // Request tracking ID
  string request_id = 6;

  // === CRYPTOGRAPHIC METADATA ===
  // Fields 10-12 are not in the FFI JSON; the response signature carries them.
  // Signature mode used for this response
  SignatureMode signature_mode = 10;

  // Classical algorithm used
  string classical_algorithm = 11;  // e.g., "Ed25519"

  // PQC algorithm used
  PQCAlgorithm pqc_algorithm = 12;
}
```

The proto also carries `RuntimeValidation`, `RuntimeViolation`, `ShutdownDirective` and their enums (response fields 7 and 8), and `TrustRootRequest`, `HealthCheckRequest` and `HealthCheckResponse`.

## Mandatory Disclosure Strings

`mandatory_disclosure` is `{text, severity, locale}`. `locale` is `en-US`.
`severity` is `Info` for the licensed statuses, `Critical` for
`ERROR_BINARY_TAMPERED` and `ERROR_SOURCES_DISAGREE`, and `Warning` otherwise.

For a status the engine reaches by its normal path, `text` is built from a fixed
text per status (`get_disclosure_text`), with a licence block (`License: NONE.`
while no licence exists), a hardware line and, where it applies, an environment
line (VM, emulator or compromised device):

| Status | Text begins | Then |
|---|---|---|
| `LICENSED_PROFESSIONAL` | `LICENSED PROFESSIONAL.` | `Capabilities verified and active.` |
| `LICENSED_COMMUNITY_PLUS` | `COMMUNITY PLUS.` | `Some professional features available.` |
| `UNLICENSED_COMMUNITY` | `COMMUNITY MODE.` | the reason (integrity check, software-only signer, VM or emulator, compromised device, or `No valid professional license found.`), then `Not a licensed professional service. Consult qualified professionals for medical, legal, or financial advice.` |
| `UNLICENSED_UNVERIFIED` | `UNVERIFIED.` | `License status could not be confirmed. Operating in restricted mode.` |
| `ERROR_SOURCES_DISAGREE` | `SECURITY ALERT — SOURCES DISAGREE.` | `Verification sources report conflicting data. Possible attack detected. System in restricted mode.` |
| `ERROR_VERIFICATION_FAILED` | `COMMUNITY MODE — VERIFICATION FAILED.` | `Cannot reach verification servers and no valid cached license.` |
| `ERROR_LICENSE_REVOKED` | `COMMUNITY MODE — LICENSE REVOKED.` | `License has been revoked. …` |
| `ERROR_LICENSE_EXPIRED` | `COMMUNITY MODE — LICENSE EXPIRED.` | `License has expired. Contact your organization to renew.` |

When trust-root validation ends with a fork or with no root, the engine returns an
error response whose `text` is a fixed message of its own (`build_error_response`)
in place of the table's: for a fork, a security alert that the hosts serve two
verified bundles and that neither is trusted; for no root, that no trust-root host
was reachable, or that none served a genesis that verifies, and that the module
runs in community mode.

The licensed, revoked and expired texts apply only once the licensure gate
(CC 4.4.3.34) exists. `ERROR_BINARY_TAMPERED` has a text but is not produced.

## HTTPS Endpoint

### GET /v1/trust-root/statements

Each trust-root host answers `{"statements": ["<hex>", …]}`: every row a held
genesis bundle names and every statement over the bundle, each a `COSE_Sign1` in
lowercase hex. Other members of the body are unsigned and are not read. 200 with an
empty list, or 409, means the host holds no root; 404, or a body with no
`statements` array, means it does not serve this format. Bodies over 4 MiB are not
read. Reading and selection are specified in §5. Defaults:
`https://api.registry.ciris-services-1.ai`, `https://us.registry.ciris-services-1.ai`,
`https://eu.registry.ciris-services-1.ai`. Hosts add availability, not trust: a
host can withhold statements but cannot forge them. DNS is not a source.

`/v1/trust-root/bundle` and `/v1/steward-key` carry the earlier JSON bundle for
releases before 24.0.0; this release never asks them.

## Licensure (CC 4.4.3.34)

A licence is a cosigned `licensure:{authority}:v1` row about the deployment's key,
honoured when its authority is in the reader's trust set. This module does not yet
evaluate licensure rows, so the licence gate returns no licence and every deployment
reports `UNLICENSED_COMMUNITY` or a more restrictive status. The local cache is never
an authority for a licence. `LICENSED_PROFESSIONAL`, `LICENSED_COMMUNITY_PLUS`,
`ERROR_LICENSE_EXPIRED`, `ERROR_LICENSE_REVOKED` and the `LicenseDetails` message are
reserved for the licensure gate and are not produced today; `LicenseDetails.license_jwt`
and the `license_pqc_*` / `signature_mode` fields are never populated.

## Revocation

This module evaluates no revocation of licences (no licence is evaluated). The one
revocation it reads is a key's own `key:revocation` row on edition 2
(`edition2::KeyRecordDirectory::insert_revocation`, CC 2.4.1.1): a statement by that
key at or after its `revoked_after` is refused. There is no separate signed
revocation list and no revocation endpoint.

## Integration Requirements

### CIRISAgent Integration

```python
# Required integration in ciris_engine/core/runtime.py

class CIRISRuntime:
    async def initialize(self):
        # MUST verify license before enabling capabilities
        self.verify_client = CIRISVerifyClient()
        license_status = await self.verify_client.get_license_status()

        # Configure WiseBus based on license
        self.wise_bus.configure_from_license(license_status)

        # Store mandatory disclosure for all responses
        self.mandatory_disclosure = license_status.mandatory_disclosure

    async def handle_action(self, action):
        # MUST include disclosure in every response
        action.metadata["license_disclosure"] = self.mandatory_disclosure
        action.metadata["license_status"] = self.license_status.status.name

        # Capability check
        if not await self.verify_client.check_capability(action.capability):
            raise CapabilityDeniedError(...)
```

### WiseBus Integration

```python
# Required integration in ciris_engine/logic/buses/wise_bus.py

class WiseBus:
    def configure_from_license(self, license_status):
        if license_status.status in [ERROR_BINARY_TAMPERED, ERROR_SOURCES_DISAGREE]:
            # COMPLETE LOCKDOWN
            self.PROHIBITED_CAPABILITIES = ALL_CAPABILITIES

        elif license_status.status in [ERROR_VERIFICATION_FAILED, UNLICENSED_UNVERIFIED]:
            # RESTRICTED MODE
            self.PROHIBITED_CAPABILITIES = ALL_PROFESSIONAL_CAPABILITIES

        elif license_status.status == UNLICENSED_COMMUNITY:
            # COMMUNITY MODE
            self.PROHIBITED_CAPABILITIES = LICENSED_ONLY_CAPABILITIES

        else:
            # LICENSED - enable based on specific grants
            self.PROHIBITED_CAPABILITIES = (
                ALL_PROFESSIONAL_CAPABILITIES -
                set(license_status.license.capabilities)
            )
```

## Security Considerations

### Threat Mitigations

| Threat | Mitigation |
|--------|------------|
| Code modification to skip verification | Hardware signature cannot be forged without hardware key |
| Fake license file | A licence is a cosigned licensure row honoured only through the reader's trust set; no file or cache is an authority |
| Substituted or MITM trust-root host | Bundle must verify against the baked accord holders; a host can withhold, not forge |
| A second genesis by the holders' keys | Two Valid first bundles under the baked anchor are a fork and select nothing (`ERROR_SOURCES_DISAGREE`) |
| Rollback to an older trust root | The root is the genesis baked into the binary; no later bundle is acted on |
| Use of a revoked key | A key's own `key:revocation` row: a statement at or after its `revoked_after` is refused |
| Emulator/debugger interception | Platform integrity checks; a failure caps the status at `UNLICENSED_COMMUNITY` |
| Binary modification | Level 1: the running module compared with the host's own build manifest (`HostBuild`, whose row's standing the host reports); without one, the unsigned registry binary manifest (see Transport Security) |
| Key extraction from binary | Keys stored in hardware, never in binary |

### Security Assumptions

1. Hardware security modules (TPM/Secure Enclave/Keystore) are not compromised
2. Fewer than a strict majority of the baked accord holders' keys are compromised
3. The baked genesis reads Valid (it is read with no host); a reachable trust-root host adds the means to see a fork
4. Adversary does not have physical access to hardware
5. System clocks are reasonably synchronized (within 5 minutes of actual time)
6. Network path to at least one verification source is not fully compromised

### Mandatory Security Requirements

The following requirements MUST be implemented in the CIRISVerify binary:

#### 1. SOFTWARE_ONLY Tier Restriction (CRITICAL)

**SOFTWARE_ONLY attestation (`HardwareType::SoftwareOnly`) is limited to UNLICENSED_COMMUNITY tier maximum.**

Rationale: Software-only attestation can be bypassed through reverse engineering. An adversary who modifies the binary can forge software attestation. Therefore, software-only deployments MUST NOT receive professional capabilities.

```
IF hardware_type == SOFTWARE_ONLY:
    max_license_status = UNLICENSED_COMMUNITY
    PROHIBITED: LICENSED_PROFESSIONAL, LICENSED_COMMUNITY_PLUS
```

| Hardware Type | Maximum License Status | Professional Capabilities |
|---------------|----------------------|---------------------------|
| Any hardware-backed `HardwareType` (not `SoftwareOnly`) | LICENSED_PROFESSIONAL, once the licensure gate exists | Yes |
| **`SoftwareOnly`** | **UNLICENSED_COMMUNITY** | **NO** |

A VM or emulator, a rooted or jailbroken device, and a failed integrity check cap
the status at UNLICENSED_COMMUNITY in the same way.

#### 2. PQC Signature Binding (CRITICAL)

Edition-2 rows and objects (the trust root, key records, the accord halt) carry the
ML-DSA-65-Ed25519 composite (CC 2.6.1.7): one signature, verified only when both
halves verify. The bound pair below applies where a separate classical and PQC
signature remain: the response signature and the JSON build and function manifests
(`ManifestSignature`). There the PQC signature MUST cover the classical signature to
prevent signature stripping attacks:

```
ed25519_sig = Sign_Ed25519(key, message)
mldsa_sig   = Sign_ML-DSA-65(pqc_key, message || ed25519_sig)
```

Verification order:
1. Verify the Ed25519 signature over `message`
2. Verify the ML-DSA-65 signature over `message || ed25519_sig`
3. **Both MUST pass** - failure of either rejects the object

This binding ensures an attacker cannot strip one signature while preserving the other.

#### 3. Transport Security

TLS protects availability and privacy of a fetch, not its authority. No
certificate is pinned; TLS verifies against the bundled web-PKI roots. The trust
root's authority rides on content signatures: a genesis is accepted only if it
reads Valid under the baked holders' thumbprints (§5). So a host presenting a
different certificate can withhold a trust root but not forge one.

**Known limitation.** Level 1 reads the host's own build manifest where the host
gives one (`HostBuild`: a `ciris-binary-manifest/1` blob, with its row's standing
as the host's store reports it; Verify does not read the row itself). Without one,
Level 1 falls back to the registry binary manifest
(`GET /v1/verify/binary-manifest/{version}?project=`), and Level 4 reads the
registry build record (`GET /v1/builds/{version}?project=`). Both are plain JSON:
not signed, not pinned. A host that can present a web-PKI certificate for the
registry host can serve a manifest naming a replaced binary. The registry service
that first served these routes was retired on 2026-12-22; the same host names reach
registry nodes, which answer the manifest routes from registered edition-2 build
rows.

#### 4. Constant-Time Cryptographic Operations

All signature verification MUST use constant-time comparison to prevent timing attacks:

- Ed25519 signature comparison: constant-time
- ML-DSA signature comparison: constant-time
- Nonce comparison: constant-time
- Key comparison: constant-time

Implementation MUST use platform-provided constant-time primitives or verified implementations.

#### 5. Nonce Requirements

Challenge nonces MUST meet the following requirements:

| Requirement | Value |
|-------------|-------|
| Minimum length | 32 bytes |
| Source | Cryptographically secure RNG |
| Uniqueness window | 24 hours |
| Binding | Nonce bound to deployment_id in signature |

Nonce handling:
- Server MUST reject nonces shorter than 32 bytes
- Server MUST track used nonces for 24 hours minimum
- Response signature MUST include nonce in signed payload
- Client MUST verify returned nonce matches submitted nonce

#### 6. Integrity Check Opacity

The binary MUST NOT expose which specific integrity checks failed:

```protobuf
// WRONG - Exposes attack surface
message IntegrityStatus {
  bool debugger_detected = 2;    // Don't expose individually
  bool hooks_detected = 3;       // Don't expose individually
  bool device_compromised = 4;   // Don't expose individually
}

// CORRECT - Single opaque failure
message IntegrityStatus {
  bool integrity_valid = 1;                    // Single pass/fail
  int64 last_check_timestamp = 6;              // When checked
  string failure_category = 10;                // Generic: "environment", "binary", "runtime"
}
```

Rationale: Exposing individual check results allows attackers to enumerate and bypass each check systematically.

#### 7. PARTIAL_AGREEMENT Capability Restrictions

When validation status is `PARTIAL_AGREEMENT` (a root was selected, but some hosts failed or served a lower version):

| Capability | Allowed |
|------------|---------|
| A0_ADVISORY | Yes |
| A1_LIMITED | Yes |
| A2_MODERATE | Yes |
| A3_HIGH | **Reduced** - requires supervisor confirmation |
| A4_CRITICAL | **NO** |

Rationale: Partial agreement may indicate a host under attack. High-autonomy actions should require additional confirmation.

### Known Limitations

1. **Software-only mode**: Limited to community tier only (see requirement above)
2. **Offline operation**: The trust root is read from the baked genesis with no host; every deployment is community until licensure rows are evaluated
3. **Novel attacks**: New hardware vulnerabilities may emerge; binary updates required
4. **Social engineering**: Cannot prevent users from ignoring warnings
5. **Hardware PQC gap**: PQC signatures are software-based until HSMs support ML-DSA
6. **Clock dependency**: Significant clock skew can cause false positives/negatives

## Testing Requirements

### Unit Tests
- The baked genesis reads Valid under the baked anchor; each holder key's Ed25519
  half is the holder's hardware key
- Trust-root selection (the baked root stands; a fork selects nothing; a failing
  host never moves the root)
- Capability grant/deny logic
- Mandatory disclosure selection

### Integration Tests
- End-to-end trust-root fetch and verification
- Offline degradation behavior
- Equivocation handling
- Cache TTL and refresh

### Security Tests
- Binary integrity verification
- Debugger detection
- Hook detection
- Replay attack prevention
- Invalid signature rejection

### Compliance Tests
- Mandatory disclosure always present
- Correct status for each license type
- Proper degradation on errors

## Deployment

### Binary Distribution

Each GitHub release (`.github/workflows/release.yml`) carries:

- the native libraries, by target: `libciris_verify_ffi.so` (Linux x86_64 and
  ARM64, musl), `libciris_verify_ffi.dylib` (macOS), `ciris_verify_ffi.dll`
  (Windows), with the TPM plugin `libciris_tpm_plugin.so` beside the Linux x86_64
  library;
- `libciris_verify_ffi.so` for each Android ABI, `ciris-verify.aar`, the iOS
  libraries and `CirisVerify.xcframework` (the Apple targets when they are
  asked for);
- the C header `ciris_verify.h` (cbindgen) and the `ciris-build-sign` /
  `ciris-build-verify` tools;
- `SHA256SUMS`, with Sigstore (cosign keyless) signatures;
- per-platform archives.

The Python wheels go to PyPI. `protocol/ciris_verify.proto` is in this repository.

### Release Verification

`SHA256SUMS` and the files are signed with Sigstore keyless signing in the release
workflow. The release workflow also signs a JSON `BuildManifest` per target with
the build key in its secrets (`CIRIS_BUILD_*`, the bound Ed25519 + ML-DSA-65 pair)
and attaches it to the release; its shape is `docs/BUILD_MANIFEST.md`.

On edition 2 a build is recorded as a `provenance:build_manifest:{target}` row,
signed with the composite by the pipeline key, citing the `ciris-binary-manifest/1`
blob of the released binary. The "Register builds" workflow
(`.github/workflows/register-builds.yml`, `ciris-build-sign register-edition2`)
registers these rows with the registry nodes. Such a row stands when a
`trust:confers` grant counted at a strict majority of the genesis holders reaches
it (`edition2::build_standing`); the full lifecycle is FSD-006.

This module checks no release before a binary is loaded. A host that gives Verify
its own build manifest (`HostBuild`) gets Level 1 measured against it.

## Versioning

### Protocol Versioning
- Major: Breaking changes to protocol
- Minor: Backward-compatible additions
- Patch: Bug fixes

Current version: **2.0.0** (Hybrid Cryptography, package `ciris.verify.v2`).

### Binary Versioning
Binaries are versioned independently but must support current protocol version.

### Cryptographic Agility
The protocol supports algorithm agility via the `PQCAlgorithm` enum. Future NIST standards (FIPS 206/FALCON, HQC) can be added without breaking changes.

## Governance

### Trust-Root Rotation
- The trust root moves by a later genesis bundle of the lineage (CC 2.6.1.11), counted at a strict majority of the holders the bundle in force seats. This reader acts on the first bundle its anchor names and reports later bundles (§5, Selection): a later bundle moves Verify's own root only with a release that bakes it.
- The accord roster itself changes by such a later bundle, authorized by a strict majority of the prior roster (FSD-004, FSD-005).

### Revocation
- A key's own revocation is its `key:revocation` row (CC 2.4.1.1), which this module reads.
- Revocation policy for licences is the licensing authority's, expressed through its licensure rows (CC 4.4.3.34); this module does not evaluate them yet.

### Disputes
- Arbitration process defined in license agreement
- Steward accountable under L3C structure

### Humanitarian and Extended Deployment Options

The following licence options MAY be configured by the licensing authority for specific deployment contexts:

#### Extended Offline Grace Period

Standard licenses include 72-hour offline grace. For humanitarian deployments (remote clinics, disaster response, conflict zones), extended grace periods are available:

| Deployment Type | Recommended Grace Period |
|-----------------|-------------------------|
| Urban healthcare | 72 hours (standard) |
| Rural/remote clinic | 168 hours (7 days) |
| Humanitarian field mission | 336 hours (14 days) |
| Disaster response | 504 hours (21 days) |

The grace period is `DeploymentConstraints.offline_grace_hours`.

#### Low-Bandwidth Mode

For deployments with limited connectivity (satellite, 2G), a licence MAY extend the
cache TTL to reduce verification frequency. One verified trust-root host is already
sufficient to select a root.

#### Multi-Language Disclosure

The binary carries the disclosure texts in English only (`locale` `en-US`).
Localized texts and runtime locale selection are not specified.

#### Emergency Override (Not Specified)

For mass casualty events and declared emergencies, an emergency mode MAY:
- Extend all active licenses by 72 hours
- Issue temporary emergency tokens to registered humanitarian organizations
- Enable geographic emergency zones with relaxed verification

This feature requires careful design to prevent abuse while enabling disaster response.

## Appendix A: FFI Interface

The binary exposes a C FFI. The full list of exports is the header `ciris_verify.h`,
generated with cbindgen by the release workflow (`generate-header`) and attached to
each release. The core calls:

```c
// ciris_verify.h (excerpt)

typedef void *CirisVerifyHandle;

// Initialize the verification module (runs the RNG health check and startup work)
CirisVerifyHandle ciris_verify_init(void);

// Get license status. request_data is a JSON LicenseStatusRequest; on success
// *response_data is a JSON LicenseStatusResponse, freed with ciris_verify_free.
// Returns 0 on success, a negative error code on failure.
int32_t ciris_verify_get_status(
    CirisVerifyHandle handle,
    const uint8_t *request_data,
    size_t request_len,
    uint8_t **response_data,
    size_t *response_len
);

// Check a capability; required_tier is 0 (A0Advisory) to 4 (A4Critical).
// *allowed is 1 if allowed, 0 if denied.
int32_t ciris_verify_check_capability(
    CirisVerifyHandle handle,
    const char *capability,
    const char *action,
    int32_t required_tier,
    int32_t *allowed
);

// Free memory returned by a CIRISVerify function
void ciris_verify_free(void *data);

// Cleanup
void ciris_verify_destroy(CirisVerifyHandle handle);
```

## Appendix B: Example Integration

The `ciris-verify` Python package (`bindings/python`) wraps the FFI. A direct
`ctypes` call looks like this:

```python
# Python integration example (ctypes, JSON over the C FFI)
import ctypes
import json
import os

class CIRISVerifyClient:
    def __init__(self, path="libciris_verify_ffi.so"):
        self._lib = ctypes.CDLL(path)
        lib = self._lib
        lib.ciris_verify_init.restype = ctypes.c_void_p
        lib.ciris_verify_get_status.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t,
            ctypes.POINTER(ctypes.POINTER(ctypes.c_uint8)),
            ctypes.POINTER(ctypes.c_size_t),
        ]
        lib.ciris_verify_get_status.restype = ctypes.c_int32
        lib.ciris_verify_free.argtypes = [ctypes.c_void_p]
        lib.ciris_verify_destroy.argtypes = [ctypes.c_void_p]
        self._handle = lib.ciris_verify_init()

    def get_license_status(self, deployment_id: str) -> dict:
        request = json.dumps({
            "deployment_id": deployment_id,
            "challenge_nonce": list(os.urandom(32)),
        }).encode()
        response_data = ctypes.POINTER(ctypes.c_uint8)()
        response_len = ctypes.c_size_t()

        result = self._lib.ciris_verify_get_status(
            self._handle,
            request,
            len(request),
            ctypes.byref(response_data),
            ctypes.byref(response_len),
        )
        if result != 0:
            raise RuntimeError(f"Verification failed: {result}")

        response = json.loads(ctypes.string_at(response_data, response_len.value))
        self._lib.ciris_verify_free(response_data)
        return response

    def __del__(self):
        if getattr(self, "_handle", None):
            self._lib.ciris_verify_destroy(self._handle)
```

---

**Document Status**: Draft - Pending Review
**Protocol Version**: 2.0.0 (Hybrid Cryptography)
**Cryptographic Baseline**: ML-DSA-65-Ed25519 composite (CC 2.6.1.7) for rows and objects; Ed25519 or ECDSA P-256 + ML-DSA-65 (FIPS 204) bound pair for the response signature

**Compliance Notes**:
- Meets NSA CNSA 2.0 "Support By Immediately" requirement for software signing
- Implements NIST FIPS 204 (ML-DSA) finalized August 2024
- Hybrid mode provides defense-in-depth against quantum and classical attacks

**Next Steps**:
1. Security review of protocol (including PQC implementation)
2. The licensure gate (CC 4.4.3.34)
3. Legal review of mandatory disclosures
4. Performance benchmarking of ML-DSA on mobile platforms
