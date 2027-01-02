//
//  CIRISVerify.swift
//
//  Swift wrapper for CIRISVerify hardware-rooted license verification.
//  Mirrors the 13 Android JNI methods for cross-platform consistency,
//  plus extended methods for capability checks, file integrity, and audit trail.
//
//  Usage:
//    let verify = try CIRISVerify()
//    let status = try verify.getStatus(deploymentId: "my-app", challengeNonce: nonce)
//    print(CIRISVerify.version())
//
//  Requirements:
//    - CIRISVerify.xcframework linked in Xcode project
//    - Security.framework (for Secure Enclave)
//    - Keychain access entitlement
//
//  License: AGPL-3.0-or-later
//

import Foundation

// MARK: - Error Types

/// Error codes from CIRISVerify FFI (matches CirisVerifyError in lib.rs).
public enum CIRISVerifyError: Error, CustomStringConvertible {
    case initializationFailed
    case invalidArgument
    case requestFailed
    case serializationError
    case internalError(code: Int32)
    case noKeyLoaded

    public var description: String {
        switch self {
        case .initializationFailed:
            return "CIRISVerify initialization failed"
        case .invalidArgument:
            return "Invalid argument"
        case .requestFailed:
            return "Request failed"
        case .serializationError:
            return "Serialization error"
        case .internalError(let code):
            return "Internal error (code: \(code))"
        case .noKeyLoaded:
            return "No Ed25519 key loaded"
        }
    }

    /// Map FFI error code to Swift error.
    static func from(code: Int32) -> CIRISVerifyError {
        switch code {
        case -1: return .invalidArgument
        case -2: return .initializationFailed
        case -3: return .requestFailed
        case -4: return .serializationError
        default: return .internalError(code: code)
        }
    }
}

/// A recovery copy was not made, not read or not taken. `reason` is one of the
/// words listed at `ciris_verify_recovery_copy_export` (`wrong_password`, say).
public struct CIRISRecoveryCopyError: Error, CustomStringConvertible {
    public let reason: String
    public let detail: String
    public var description: String { detail }
}

// MARK: - CIRISVerify

/// Hardware-rooted license verification for the CIRIS ecosystem.
///
/// Provides cryptographic proof of license status to prevent capability spoofing.
/// Uses the Secure Enclave for hardware-bound ECDSA P-256 signing and supports
/// Ed25519 Portal-issued keys for attestation.
///
/// Thread Safety: This class is NOT thread-safe. If you need concurrent access,
/// serialize calls through a `DispatchQueue`.
public final class CIRISVerify {

    /// Opaque handle to the native CIRISVerify instance.
    private var handle: OpaquePointer?

    // MARK: - Lifecycle (mirrors nativeInit / nativeDestroy)

    /// Initialize CIRISVerify.
    ///
    /// Creates the license engine, initializes hardware signing (Secure Enclave),
    /// sets up logging via Apple Unified Logging (oslog), and attempts to load
    /// any persisted Ed25519 Portal key.
    ///
    /// - Throws: `CIRISVerifyError.initializationFailed` if native initialization fails.
    public init() throws {
        let rawHandle = ciris_verify_init()
        guard let h = rawHandle else {
            throw CIRISVerifyError.initializationFailed
        }
        self.handle = OpaquePointer(h)
    }

    deinit {
        if let handle = handle {
            ciris_verify_destroy(UnsafeMutableRawPointer(handle))
        }
        handle = nil
    }

    // MARK: - 1. getStatus (mirrors nativeGetStatus)

    /// Get license verification status.
    ///
    /// Performs trust-root validation against the trust-root hosts, applies the
    /// licence gate, and returns a comprehensive status response including
    /// mandatory disclosure text.
    ///
    /// - Parameters:
    ///   - deploymentId: Unique deployment identifier for this agent instance.
    ///   - challengeNonce: Random nonce (>= 32 bytes) for replay protection.
    /// - Returns: JSON-encoded `LicenseStatusResponse`.
    /// - Throws: `CIRISVerifyError` on failure.
    public func getStatus(deploymentId: String, challengeNonce: Data) throws -> Data {
        let request: [String: Any] = [
            "deployment_id": deploymentId,
            "challenge_nonce": Array(challengeNonce),
        ]
        let requestData = try JSONSerialization.data(withJSONObject: request)
        return try callFFIWithDataResult(requestData) { handle, inPtr, inLen, outPtr, outLen in
            ciris_verify_get_status(handle, inPtr, inLen, outPtr, outLen)
        }
    }

    // MARK: - 2. sign (mirrors nativeSign)

    /// Sign data with the hardware-bound key (Secure Enclave ECDSA P-256).
    ///
    /// - Parameter data: Data to sign.
    /// - Returns: DER-encoded ECDSA signature.
    /// - Throws: `CIRISVerifyError` on failure.
    public func sign(data: Data) throws -> Data {
        return try callFFIWithDataResult(data) { handle, inPtr, inLen, outPtr, outLen in
            ciris_verify_sign(handle, inPtr, inLen, outPtr, outLen)
        }
    }

    // MARK: - 3. getPublicKey (mirrors nativeGetPublicKey)

    /// Get the hardware-bound public key.
    ///
    /// - Returns: SEC1 uncompressed point (65 bytes: 0x04 || X || Y).
    /// - Throws: `CIRISVerifyError` on failure.
    public func getPublicKey() throws -> Data {
        guard let handle = handle else { throw CIRISVerifyError.initializationFailed }
        let rawHandle = UnsafeMutableRawPointer(handle)

        var keyPtr: UnsafeMutablePointer<UInt8>?
        var keyLen: Int = 0
        var algoPtr: UnsafeMutablePointer<UInt8>?
        var algoLen: Int = 0

        let result = ciris_verify_get_public_key(
            rawHandle, &keyPtr, &keyLen, &algoPtr, &algoLen)

        // Free algorithm string regardless of outcome
        defer {
            if let p = algoPtr { ciris_verify_free(p) }
        }

        guard result == 0 else { throw CIRISVerifyError.from(code: result) }
        guard let ptr = keyPtr else { throw CIRISVerifyError.internalError(code: -99) }
        defer { ciris_verify_free(ptr) }

        return Data(bytes: ptr, count: keyLen)
    }

    // MARK: - 4. exportAttestation (mirrors nativeExportAttestation)

    /// Export attestation proof.
    ///
    /// Signs the challenge with the Ed25519 key (Portal-issued or ephemeral)
    /// and includes platform attestation metadata.
    ///
    /// - Parameter challenge: Server-provided challenge (>= 32 bytes).
    /// - Returns: JSON-encoded attestation proof.
    /// - Throws: `CIRISVerifyError` on failure.
    public func exportAttestation(challenge: Data) throws -> Data {
        return try callFFIWithDataResult(challenge) { handle, inPtr, inLen, outPtr, outLen in
            ciris_verify_export_attestation(handle, inPtr, inLen, outPtr, outLen)
        }
    }

    // MARK: - 4b. signerStorageDescriptor (v1.7)

    /// Get the storage descriptor of the signer's identity material as JSON.
    ///
    /// Use this at boot to detect ephemeral storage before identity churn
    /// silently breaks longitudinal scoring (PoB §2.4 S-factor decay window
    /// cannot accumulate behind an unstable identity).
    ///
    /// Output JSON has a `kind` discriminator and variant-specific fields:
    ///   `{"kind":"hardware","hardware_type":"IosSecureEnclave","blob_path":null}`
    ///   `{"kind":"software_file","path":"/var/.../key.bin"}`
    ///   `{"kind":"software_os_keyring","backend":"keychain","scope":"unknown"}`
    ///   `{"kind":"in_memory"}`
    ///
    /// `blob_path` on `hardware` is informational. `software_file.path` is
    /// the path callers should apply ephemeral-storage heuristics to.
    ///
    /// - Returns: UTF-8 encoded JSON.
    /// - Throws: `CIRISVerifyError` on failure.
    public func signerStorageDescriptor() throws -> Data {
        guard let handle = handle else { throw CIRISVerifyError.initializationFailed }
        let rawHandle = UnsafeMutableRawPointer(handle)

        var dataPtr: UnsafeMutablePointer<UInt8>?
        var dataLen: Int = 0

        let result = ciris_verify_signer_storage_descriptor(
            rawHandle, &dataPtr, &dataLen)

        guard result == 0 else { throw CIRISVerifyError.from(code: result) }
        guard let ptr = dataPtr else { throw CIRISVerifyError.internalError(code: -99) }
        defer { ciris_verify_free(ptr) }

        return Data(bytes: ptr, count: dataLen)
    }

    // MARK: - 5. runAttestation (mirrors nativeRunAttestation)

    /// Run unified attestation (Levels 1-5).
    ///
    /// Performs comprehensive verification: trust-root validation,
    /// file integrity (manifest + spot check), and audit trail verification.
    ///
    /// - Parameter requestJSON: JSON-encoded `FullAttestationRequest`.
    /// - Returns: JSON-encoded `FullAttestationResult` with level (0-5).
    /// - Throws: `CIRISVerifyError` on failure.
    public func runAttestation(requestJSON: Data) throws -> Data {
        return try callFFIWithDataResult(requestJSON) { handle, inPtr, inLen, outPtr, outLen in
            ciris_verify_run_attestation(handle, inPtr, inLen, outPtr, outLen)
        }
    }

    // MARK: - 5b. deviceAttestationFailed (v1.5.3)

    /// Report device attestation failure (App Attest token acquisition failed).
    ///
    /// Call this when DCAppAttestService fails before reaching the verify endpoint.
    /// This caches the failure so `runAttestation` returns `level_pending=false`.
    ///
    /// - Parameters:
    ///   - errorCode: Platform-specific error code (e.g., DCError code).
    ///   - errorMessage: Optional human-readable error description.
    /// - Throws: `CIRISVerifyError` on failure.
    public func deviceAttestationFailed(errorCode: Int32, errorMessage: String? = nil) throws {
        guard let handle = handle else { throw CIRISVerifyError.initializationFailed }
        let rawHandle = UnsafeMutableRawPointer(handle)

        let result: Int32 = "ios".withCString { platformPtr in
            if let message = errorMessage {
                return message.withCString { msgPtr in
                    ciris_verify_device_attestation_failed(rawHandle, platformPtr, errorCode, msgPtr)
                }
            } else {
                return ciris_verify_device_attestation_failed(rawHandle, platformPtr, errorCode, nil)
            }
        }

        if result != 0 {
            throw CIRISVerifyError.from(code: result)
        }
    }

    // MARK: - 6. importKey (mirrors nativeImportKey)

    /// Import a 32-byte Ed25519 private key from Portal.
    ///
    /// The key is persisted to disk for future sessions.
    ///
    /// - Parameter keyBytes: 32-byte Ed25519 seed.
    /// - Throws: `CIRISVerifyError` on failure.
    public func importKey(keyBytes: Data) throws {
        guard let handle = handle else { throw CIRISVerifyError.initializationFailed }
        let rawHandle = UnsafeMutableRawPointer(handle)

        let result = keyBytes.withUnsafeBytes { buffer -> Int32 in
            guard let baseAddr = buffer.baseAddress else { return -1 }
            return ciris_verify_import_key(
                rawHandle,
                baseAddr.assumingMemoryBound(to: UInt8.self),
                buffer.count)
        }

        guard result == 0 else { throw CIRISVerifyError.from(code: result) }
    }

    // MARK: - 6b. Recovery copy (mirrors nativeExportRecoveryCopy / nativeImportRecoveryCopy)

    /// Make a password-protected copy of the agent's key, for the person to
    /// keep off this device.
    ///
    /// - Parameter password: At least 12 characters.
    /// - Returns: The text of a file.
    /// - Throws: `CIRISRecoveryCopyError` with the reason, or `CIRISVerifyError`.
    public func exportRecoveryCopy(password: String) throws -> String {
        let password = Data(password.utf8)
        return try Self.recoveryAnswer("copy", callFFIWithDataResult(password) {
            ciris_verify_recovery_copy_export($0, $1, $2, $3, $4)
        })
    }

    /// Take the agent's key back from a recovery copy.
    ///
    /// - Parameters:
    ///   - replace: `true` only on the person's word: another key on this
    ///     device is then gone unless they have a copy of it.
    /// - Returns: The public key now in use, in hex.
    /// - Throws: `CIRISRecoveryCopyError` with the reason, or `CIRISVerifyError`.
    public func importRecoveryCopy(
        _ copy: String, password: String, replace: Bool = false
    ) throws -> String {
        let password = Data(password.utf8)
        return try password.withUnsafeBytes { word in
            let word = word.bindMemory(to: UInt8.self)
            return try Self.recoveryAnswer("public_key", callFFIWithDataResult(Data(copy.utf8)) {
                ciris_verify_recovery_copy_import(
                    $0, $1, $2, word.baseAddress, word.count, replace ? 1 : 0, $3, $4)
            })
        }
    }

    private static func recoveryAnswer(_ member: String, _ json: Data) throws -> String {
        let answer = try JSONSerialization.jsonObject(with: json) as? [String: String] ?? [:]
        if let reason = answer["error"] {
            throw CIRISRecoveryCopyError(reason: reason, detail: answer["detail"] ?? "")
        }
        guard let value = answer[member] else { throw CIRISVerifyError.serializationError }
        return value
    }

    // MARK: - 7. hasKey (mirrors nativeHasKey)

    /// Check if an Ed25519 key is loaded.
    ///
    /// - Returns: `true` if a Portal key is loaded, `false` otherwise.
    public func hasKey() -> Bool {
        guard let handle = handle else { return false }
        return ciris_verify_has_key(UnsafeMutableRawPointer(handle)) == 1
    }

    // MARK: - 8. deleteKey (mirrors nativeDeleteKey)

    /// Delete the loaded Ed25519 key from memory and persistent storage.
    ///
    /// - Throws: `CIRISVerifyError` on failure.
    public func deleteKey() throws {
        guard let handle = handle else { throw CIRISVerifyError.initializationFailed }
        let result = ciris_verify_delete_key(UnsafeMutableRawPointer(handle))
        guard result == 0 else { throw CIRISVerifyError.from(code: result) }
    }

    // MARK: - 9. signEd25519 (mirrors nativeSignEd25519)

    /// Sign data with the loaded Ed25519 key.
    ///
    /// - Parameter data: Data to sign.
    /// - Returns: 64-byte Ed25519 signature.
    /// - Throws: `CIRISVerifyError` on failure.
    public func signEd25519(data: Data) throws -> Data {
        return try callFFIWithDataResult(data) { handle, inPtr, inLen, outPtr, outLen in
            ciris_verify_sign_ed25519(handle, inPtr, inLen, outPtr, outLen)
        }
    }

    // MARK: - 10. getEd25519PublicKey (mirrors nativeGetEd25519PublicKey)

    /// Get the Ed25519 public key (32 bytes).
    ///
    /// - Returns: 32-byte Ed25519 public key.
    /// - Throws: `CIRISVerifyError` on failure.
    public func getEd25519PublicKey() throws -> Data {
        guard let handle = handle else { throw CIRISVerifyError.initializationFailed }
        let rawHandle = UnsafeMutableRawPointer(handle)

        var keyPtr: UnsafeMutablePointer<UInt8>?
        var keyLen: Int = 0

        let result = ciris_verify_get_ed25519_public_key(rawHandle, &keyPtr, &keyLen)
        guard result == 0 else { throw CIRISVerifyError.from(code: result) }
        guard let ptr = keyPtr else { throw CIRISVerifyError.internalError(code: -99) }
        defer { ciris_verify_free(ptr) }

        return Data(bytes: ptr, count: keyLen)
    }

    // MARK: - Named Key Storage (v1.5.0)

    /// Store a named Ed25519 key.
    ///
    /// Keys are stored with hardware protection (Secure Enclave) when available.
    ///
    /// - Parameters:
    ///   - keyId: Key identifier (e.g. "wa:0x1234...", "session:abc123").
    ///   - seed: 32-byte Ed25519 seed.
    /// - Throws: `CIRISVerifyError` on failure.
    public func storeNamedKey(_ keyId: String, seed: Data) throws {
        guard let handle = handle else { throw CIRISVerifyError.initializationFailed }
        guard seed.count == 32 else { throw CIRISVerifyError.invalidArgument }

        let rawHandle = UnsafeMutableRawPointer(handle)
        let result = keyId.withCString { keyIdPtr in
            seed.withUnsafeBytes { seedBuffer -> Int32 in
                guard let seedBase = seedBuffer.baseAddress else { return -1 }
                return ciris_verify_store_named_key(
                    rawHandle,
                    keyIdPtr,
                    seedBase.assumingMemoryBound(to: UInt8.self),
                    seedBuffer.count
                )
            }
        }

        guard result == 0 else { throw CIRISVerifyError.from(code: result) }
    }

    /// Sign data with a named key.
    ///
    /// - Parameters:
    ///   - keyId: Key identifier.
    ///   - data: Data to sign.
    /// - Returns: 64-byte Ed25519 signature.
    /// - Throws: `CIRISVerifyError` on failure.
    public func signWithNamedKey(_ keyId: String, data: Data) throws -> Data {
        guard let handle = handle else { throw CIRISVerifyError.initializationFailed }
        let rawHandle = UnsafeMutableRawPointer(handle)

        var sigPtr: UnsafeMutablePointer<UInt8>?
        var sigLen: Int = 0

        let result = keyId.withCString { keyIdPtr in
            data.withUnsafeBytes { dataBuffer -> Int32 in
                guard let dataBase = dataBuffer.baseAddress else { return -1 }
                return ciris_verify_sign_with_named_key(
                    rawHandle,
                    keyIdPtr,
                    dataBase.assumingMemoryBound(to: UInt8.self),
                    dataBuffer.count,
                    &sigPtr,
                    &sigLen
                )
            }
        }

        guard result == 0 else { throw CIRISVerifyError.from(code: result) }
        guard let ptr = sigPtr else { throw CIRISVerifyError.internalError(code: -99) }
        defer { ciris_verify_free(ptr) }

        return Data(bytes: ptr, count: sigLen)
    }

    /// Check if a named key exists.
    ///
    /// - Parameter keyId: Key identifier.
    /// - Returns: `true` if the key exists.
    public func hasNamedKey(_ keyId: String) -> Bool {
        guard let handle = handle else { return false }
        let rawHandle = UnsafeMutableRawPointer(handle)

        let result = keyId.withCString { keyIdPtr in
            ciris_verify_has_named_key(rawHandle, keyIdPtr)
        }

        return result == 1
    }

    /// Delete a named key.
    ///
    /// - Parameter keyId: Key identifier.
    /// - Throws: `CIRISVerifyError` on failure.
    public func deleteNamedKey(_ keyId: String) throws {
        guard let handle = handle else { throw CIRISVerifyError.initializationFailed }
        let rawHandle = UnsafeMutableRawPointer(handle)

        let result = keyId.withCString { keyIdPtr in
            ciris_verify_delete_named_key(rawHandle, keyIdPtr)
        }

        guard result == 0 else { throw CIRISVerifyError.from(code: result) }
    }

    /// Get the public key for a named key.
    ///
    /// - Parameter keyId: Key identifier.
    /// - Returns: 32-byte Ed25519 public key.
    /// - Throws: `CIRISVerifyError` on failure.
    public func getNamedKeyPublic(_ keyId: String) throws -> Data {
        guard let handle = handle else { throw CIRISVerifyError.initializationFailed }
        let rawHandle = UnsafeMutableRawPointer(handle)

        var pkPtr: UnsafeMutablePointer<UInt8>?
        var pkLen: Int = 0

        let result = keyId.withCString { keyIdPtr in
            ciris_verify_get_named_key_public(rawHandle, keyIdPtr, &pkPtr, &pkLen)
        }

        guard result == 0 else { throw CIRISVerifyError.from(code: result) }
        guard let ptr = pkPtr else { throw CIRISVerifyError.internalError(code: -99) }
        defer { ciris_verify_free(ptr) }

        return Data(bytes: ptr, count: pkLen)
    }

    /// List all named keys.
    ///
    /// - Returns: Array of key identifiers.
    /// - Throws: `CIRISVerifyError` on failure.
    public func listNamedKeys() throws -> [String] {
        guard let handle = handle else { throw CIRISVerifyError.initializationFailed }
        let rawHandle = UnsafeMutableRawPointer(handle)

        var jsonPtr: UnsafeMutablePointer<CChar>?
        let result = ciris_verify_list_named_keys(rawHandle, &jsonPtr)

        guard result == 0 else { throw CIRISVerifyError.from(code: result) }
        guard let ptr = jsonPtr else { throw CIRISVerifyError.internalError(code: -99) }
        defer { ciris_verify_free_string(ptr) }

        let jsonString = String(cString: ptr)
        guard let jsonData = jsonString.data(using: .utf8),
              let keys = try? JSONDecoder().decode([String].self, from: jsonData) else {
            throw CIRISVerifyError.serializationError
        }

        return keys
    }

    // MARK: - 11. version (mirrors nativeVersion, static)

    /// Get the library version string.
    ///
    /// - Returns: Version string (e.g. "0.6.16").
    public static func version() -> String {
        guard let cStr = ciris_verify_version() else { return "unknown" }
        return String(cString: cStr)
    }

    // MARK: - Extended Methods (not in Android JNI)

    /// Check if a capability is allowed at the given tier.
    ///
    /// - Parameters:
    ///   - capability: Capability name (e.g. "medical_advice").
    ///   - action: Action name (e.g. "provide").
    ///   - requiredTier: Minimum tier required (0=community, 1=standard, 2=professional).
    /// - Returns: `true` if the capability is allowed.
    /// - Throws: `CIRISVerifyError` on failure.
    public func checkCapability(_ capability: String, action: String, requiredTier: Int32) throws -> Bool {
        guard let handle = handle else { throw CIRISVerifyError.initializationFailed }
        let rawHandle = UnsafeMutableRawPointer(handle)

        var allowed: Int32 = 0
        let result = capability.withCString { capPtr in
            action.withCString { actPtr in
                ciris_verify_check_capability(rawHandle, capPtr, actPtr, requiredTier, &allowed)
            }
        }

        guard result == 0 else { throw CIRISVerifyError.from(code: result) }
        return allowed == 1
    }

    /// Check agent file integrity against a JSON manifest.
    ///
    /// - Parameters:
    ///   - manifest: JSON-encoded file manifest.
    ///   - agentRoot: Path to the agent's root directory.
    ///   - spotCheckCount: Number of files to spot-check (0 for full check).
    /// - Returns: JSON-encoded integrity check result.
    /// - Throws: `CIRISVerifyError` on failure.
    public func checkAgentIntegrity(manifest: Data, agentRoot: String, spotCheckCount: UInt32) throws -> Data {
        guard let handle = handle else { throw CIRISVerifyError.initializationFailed }
        let rawHandle = UnsafeMutableRawPointer(handle)

        var responsePtr: UnsafeMutablePointer<UInt8>?
        var responseLen: Int = 0

        let result = manifest.withUnsafeBytes { manifestBuffer -> Int32 in
            guard let manifestBase = manifestBuffer.baseAddress else { return -1 }
            return agentRoot.withCString { rootPtr in
                ciris_verify_check_agent_integrity(
                    rawHandle,
                    manifestBase.assumingMemoryBound(to: UInt8.self),
                    manifestBuffer.count,
                    rootPtr,
                    spotCheckCount,
                    &responsePtr,
                    &responseLen)
            }
        }

        guard result == 0 else { throw CIRISVerifyError.from(code: result) }
        guard let ptr = responsePtr else { throw CIRISVerifyError.internalError(code: -99) }
        defer { ciris_verify_free(ptr) }

        return Data(bytes: ptr, count: responseLen)
    }

    /// Verify audit trail from SQLite database and/or JSONL file.
    ///
    /// - Parameters:
    ///   - dbPath: Path to ciris_audit.db SQLite database.
    ///   - jsonlPath: Path to audit_logs.jsonl (optional).
    ///   - portalKeyId: Expected Portal key ID for signature verification (optional).
    /// - Returns: JSON-encoded `AuditVerificationResult`.
    /// - Throws: `CIRISVerifyError` on failure.
    public func verifyAuditTrail(dbPath: String, jsonlPath: String? = nil, portalKeyId: String? = nil) throws -> Data {
        guard let handle = handle else { throw CIRISVerifyError.initializationFailed }
        let rawHandle = UnsafeMutableRawPointer(handle)

        var resultPtr: UnsafeMutablePointer<UInt8>?
        var resultLen: Int = 0

        let result = dbPath.withCString { dbPtr -> Int32 in
            let jsonlPtr = jsonlPath.flatMap { $0.withCString { UnsafePointer($0) } }
            let portalPtr = portalKeyId.flatMap { $0.withCString { UnsafePointer($0) } }
            return ciris_verify_audit_trail(
                rawHandle, dbPtr, jsonlPtr, portalPtr,
                &resultPtr, &resultLen)
        }

        guard result == 0 else { throw CIRISVerifyError.from(code: result) }
        guard let ptr = resultPtr else { throw CIRISVerifyError.internalError(code: -99) }
        defer { ciris_verify_free(ptr) }

        return Data(bytes: ptr, count: resultLen)
    }

    /// Get Ed25519 signer diagnostics.
    ///
    /// - Returns: Diagnostics string with key persistence status and storage paths.
    /// - Throws: `CIRISVerifyError` on failure.
    public func getDiagnostics() throws -> String {
        guard let handle = handle else { throw CIRISVerifyError.initializationFailed }
        let rawHandle = UnsafeMutableRawPointer(handle)

        var diagPtr: UnsafeMutablePointer<UInt8>?
        var diagLen: Int = 0

        let result = ciris_verify_get_diagnostics(rawHandle, &diagPtr, &diagLen)
        guard result == 0 else { throw CIRISVerifyError.from(code: result) }
        guard let ptr = diagPtr else { throw CIRISVerifyError.internalError(code: -99) }
        defer { ciris_verify_free(ptr) }

        return String(bytes: Data(bytes: ptr, count: diagLen), encoding: .utf8) ?? ""
    }

    // MARK: - Private Helpers

    /// Common pattern for FFI calls that take input data and return output data.
    ///
    /// Handles:
    /// - Null handle check
    /// - Input data pointer extraction via `withUnsafeBytes`
    /// - Output pointer management with `defer { ciris_verify_free() }`
    /// - Error code mapping
    private func callFFIWithDataResult(
        _ input: Data,
        _ ffiCall: (
            UnsafeMutableRawPointer,
            UnsafePointer<UInt8>?, Int,
            UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>?,
            UnsafeMutablePointer<Int>?
        ) -> Int32
    ) throws -> Data {
        guard let handle = handle else { throw CIRISVerifyError.initializationFailed }
        let rawHandle = UnsafeMutableRawPointer(handle)

        var outPtr: UnsafeMutablePointer<UInt8>?
        var outLen: Int = 0

        let result = input.withUnsafeBytes { buffer -> Int32 in
            guard let baseAddr = buffer.baseAddress else { return -1 }
            return ffiCall(
                rawHandle,
                baseAddr.assumingMemoryBound(to: UInt8.self),
                buffer.count,
                &outPtr,
                &outLen)
        }

        guard result == 0 else { throw CIRISVerifyError.from(code: result) }
        guard let ptr = outPtr else { throw CIRISVerifyError.internalError(code: -99) }
        defer { ciris_verify_free(ptr) }

        return Data(bytes: ptr, count: outLen)
    }
}
