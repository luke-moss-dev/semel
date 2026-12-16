import CryptoKit
import Foundation

// MARK: - Protocol Constants

public enum NotaryConstants {
    public static let protocolVersion = 1
    public static let maxMessageBytes = 65536
    public static let maxProofBundleBytes = 51200

    public static let minSessionTTLSeconds = 3600
    public static let maxSessionTTLSeconds = 28800
    public static let defaultSessionTTLSeconds = 14400
    public static let maxUnlockReasonLength = 160
    public static let defaultUnlockReason = "Unlock Semel Hardware Notary session for local attested test runs"

    public static let machServiceName = "dev.semel.notary.xpc"
    public static let notaryBundleID = "dev.semel.notary"
    public static let cliBundleID = "dev.semel.cli"
    public static let proxyBundleID = "dev.semel.proxy"
    public static let rootKeyLabel = "dev.semel.notary.root.v1"

    public static let keyAlgorithmES256 = "ES256"
    public static let quoteVersion1 = "1"
    public static let dssePayloadTypeInToto = "application/vnd.in-toto+json"
    public static let inTotoStatementTypeV1 = "https://in-toto.io/Statement/v1"
    public static let predicateTypeHardwareExecutionV1 = "https://semel.dev/attestation/hardware-execution/v1"
    public static let predicateSchemaVersion1 = "1.0"
    public static let subjectNameWorkspaceSnapshot = "workspace-snapshot"
    public static let attestationFormatAppleSE = "apple_se_delegation_v1"
    public static let delegationDomainV1 = "semel.se.delegation.v1"
    public static let macOSQuoteDomainV1 = "semel.se.quote.v1"
}

public enum NotaryMethod: String, Codable, Sendable, CaseIterable {
    case getStatus = "GetStatus"
    case exportIdentity = "ExportIdentity"
    case unlockSession = "UnlockSession"
    case lockSession = "LockSession"
    case signProofBundle = "SignProofBundle"
    case signHardwareQuote = "SignHardwareQuote"
}

public enum NotaryErrorCode: String, Codable, Sendable {
    case unauthorizedCaller = "SEMEL_NOTARY_UNAUTHORIZED_CALLER"
    case unreachable = "SEMEL_NOTARY_UNREACHABLE"
    case sessionLocked = "SEMEL_NOTARY_SESSION_LOCKED"
    case authUnavailable = "SEMEL_NOTARY_AUTH_UNAVAILABLE"
    case authLockout = "SEMEL_NOTARY_AUTH_LOCKOUT"
    case authCancelled = "SEMEL_NOTARY_AUTH_CANCELLED"
    case invalidTTL = "SEMEL_NOTARY_INVALID_TTL"
    case tpmMissing = "SEMEL_NOTARY_TPM_MISSING"
    case tpmCleared = "SEMEL_NOTARY_TPM_CLEARED"
    case simulatedKeyRejected = "SEMEL_NOTARY_SIMULATED_KEY_REJECTED"
    case invalidRequest = "SEMEL_NOTARY_INVALID_REQUEST"
}

public enum HardwareBackend: String, Codable, Sendable {
    case appleSecureEnclave = "apple_secure_enclave"
    case linuxTPM2 = "linux_tpm2"
}

public enum SessionState: String, Codable, Sendable {
    case unprovisioned
    case active
    case locked
    case expired
    case hardwareReady = "hardware_ready"
    case tpmCleared = "tpm_cleared"
    case tpmLockout = "tpm_lockout"
    case error
}

public enum AuthMethod: String, Codable, Sendable {
    case touchID = "touch_id"
    case loginPassword = "login_password"
    case tpmHardware = "tpm_hardware"
    case none
}

public enum QuotePurpose: String, Codable, Sendable {
    case deviceEnrollment = "device_enrollment"
    case tier1bLease = "tier1b_lease"
}

// MARK: - Error Envelope

public struct RPCErrorEnvelope: Codable, Sendable, Equatable {
    public let code: String
    public let message: String
    public let remediation: String?
    public let fallbackAllowed: Bool
    public let requestID: String
    public let retryable: Bool?

    enum CodingKeys: String, CodingKey {
        case code
        case message
        case remediation
        case fallbackAllowed = "fallback_allowed"
        case requestID = "request_id"
        case retryable
    }

    public init(
        code: NotaryErrorCode,
        message: String,
        remediation: String? = nil,
        fallbackAllowed: Bool = true,
        requestID: String,
        retryable: Bool? = nil
    ) {
        self.code = code.rawValue
        self.message = message
        self.remediation = remediation
        self.fallbackAllowed = fallbackAllowed
        self.requestID = requestID
        self.retryable = retryable
    }
}

public struct NotaryError: Error, Sendable, Equatable {
    public let code: NotaryErrorCode
    public let message: String
    public let remediation: String?
    public let fallbackAllowed: Bool
    public let retryable: Bool?

    public init(
        code: NotaryErrorCode,
        message: String,
        remediation: String? = nil,
        fallbackAllowed: Bool = true,
        retryable: Bool? = nil
    ) {
        self.code = code
        self.message = message
        self.remediation = remediation
        self.fallbackAllowed = fallbackAllowed
        self.retryable = retryable
    }

    public func toEnvelope(requestID: String) -> RPCErrorEnvelope {
        RPCErrorEnvelope(
            code: code,
            message: message,
            remediation: remediation,
            fallbackAllowed: fallbackAllowed,
            requestID: requestID,
            retryable: retryable
        )
    }
}

// MARK: - RPC Method Params & Results

public struct GetStatusResult: Codable, Sendable, Equatable {
    public let platform: String
    public let hardwareBackend: HardwareBackend
    public let deviceID: String
    public let keyProvisioned: Bool
    public let sessionState: SessionState
    public let sessionID: String?
    public let sessionExpiresAt: String?
    public let authMethod: AuthMethod?
    public let simulated: Bool

    enum CodingKeys: String, CodingKey {
        case platform
        case hardwareBackend = "hardware_backend"
        case deviceID = "device_id"
        case keyProvisioned = "key_provisioned"
        case sessionState = "session_state"
        case sessionID = "session_id"
        case sessionExpiresAt = "session_expires_at"
        case authMethod = "auth_method"
        case simulated
    }

    public init(
        platform: String = "darwin",
        hardwareBackend: HardwareBackend = .appleSecureEnclave,
        deviceID: String,
        keyProvisioned: Bool,
        sessionState: SessionState,
        sessionID: String? = nil,
        sessionExpiresAt: String? = nil,
        authMethod: AuthMethod? = nil,
        simulated: Bool = false
    ) {
        self.platform = platform
        self.hardwareBackend = hardwareBackend
        self.deviceID = deviceID
        self.keyProvisioned = keyProvisioned
        self.sessionState = sessionState
        self.sessionID = sessionID
        self.sessionExpiresAt = sessionExpiresAt
        self.authMethod = authMethod
        self.simulated = simulated
    }
}

public struct ExportIdentityParams: Codable, Sendable, Equatable {
    public let autoProvision: Bool?
    public let forceReprovision: Bool?

    enum CodingKeys: String, CodingKey {
        case autoProvision = "auto_provision"
        case forceReprovision = "force_reprovision"
    }

    public init(autoProvision: Bool? = nil, forceReprovision: Bool? = nil) {
        self.autoProvision = autoProvision
        self.forceReprovision = forceReprovision
    }

    public var autoProvisionEnabled: Bool { autoProvision ?? true }
    public var forceReprovisionEnabled: Bool { forceReprovision ?? false }
}

public struct ExportIdentityResult: Codable, Sendable, Equatable {
    public let deviceID: String
    public let hardwareBackend: HardwareBackend
    public let keyAlgorithm: String
    public let rootPublicKeyPEM: String
    public let keyFingerprintSHA256: String
    public let provisionedAt: String
    public let provisionDurationMs: Int64

    enum CodingKeys: String, CodingKey {
        case deviceID = "device_id"
        case hardwareBackend = "hardware_backend"
        case keyAlgorithm = "key_algorithm"
        case rootPublicKeyPEM = "root_public_key_pem"
        case keyFingerprintSHA256 = "key_fingerprint_sha256"
        case provisionedAt = "provisioned_at"
        case provisionDurationMs = "provision_duration_ms"
    }

    public init(
        deviceID: String,
        hardwareBackend: HardwareBackend = .appleSecureEnclave,
        keyAlgorithm: String = NotaryConstants.keyAlgorithmES256,
        rootPublicKeyPEM: String,
        keyFingerprintSHA256: String,
        provisionedAt: String,
        provisionDurationMs: Int64
    ) {
        self.deviceID = deviceID
        self.hardwareBackend = hardwareBackend
        self.keyAlgorithm = keyAlgorithm
        self.rootPublicKeyPEM = rootPublicKeyPEM
        self.keyFingerprintSHA256 = keyFingerprintSHA256
        self.provisionedAt = provisionedAt
        self.provisionDurationMs = provisionDurationMs
    }
}

public struct UnlockSessionParams: Codable, Sendable, Equatable {
    public let ttlSeconds: Int?
    public let reason: String?

    enum CodingKeys: String, CodingKey {
        case ttlSeconds = "ttl_seconds"
        case reason
    }

    public init(ttlSeconds: Int? = nil, reason: String? = nil) {
        self.ttlSeconds = ttlSeconds
        self.reason = reason
    }
}

public struct UnlockSessionResult: Codable, Sendable, Equatable {
    public let sessionState: SessionState
    public let sessionID: String?
    public let deviceID: String
    public let issuedAt: String?
    public let expiresAt: String?
    public let authMethod: AuthMethod
    public let unlockDurationMs: Int64

    enum CodingKeys: String, CodingKey {
        case sessionState = "session_state"
        case sessionID = "session_id"
        case deviceID = "device_id"
        case issuedAt = "issued_at"
        case expiresAt = "expires_at"
        case authMethod = "auth_method"
        case unlockDurationMs = "unlock_duration_ms"
    }

    public init(
        sessionState: SessionState = .active,
        sessionID: String?,
        deviceID: String,
        issuedAt: String?,
        expiresAt: String?,
        authMethod: AuthMethod,
        unlockDurationMs: Int64
    ) {
        self.sessionState = sessionState
        self.sessionID = sessionID
        self.deviceID = deviceID
        self.issuedAt = issuedAt
        self.expiresAt = expiresAt
        self.authMethod = authMethod
        self.unlockDurationMs = unlockDurationMs
    }
}

public struct LockSessionResult: Codable, Sendable, Equatable {
    public let locked: Bool
    public let revokedSessionID: String

    enum CodingKeys: String, CodingKey {
        case locked
        case revokedSessionID = "revoked_session_id"
    }

    public init(locked: Bool, revokedSessionID: String) {
        self.locked = locked
        self.revokedSessionID = revokedSessionID
    }
}

public struct StatementInput: Codable, Sendable, Equatable {
    public let treeSHA: String
    public let treeHashAlgorithm: String
    public let ciSpecHash: String
    public let containerDigest: String
    public let containerPlatform: String
    public let secretTier: String
    public let agentHarnessID: String
    public let runtimeDriver: String
    public let executionStartedAt: String
    public let executionFinishedAt: String
    public let exitCode: Int

    enum CodingKeys: String, CodingKey {
        case treeSHA = "tree_sha"
        case treeHashAlgorithm = "tree_hash_algorithm"
        case ciSpecHash = "ci_spec_hash"
        case containerDigest = "container_digest"
        case containerPlatform = "container_platform"
        case secretTier = "secret_tier"
        case agentHarnessID = "agent_harness_id"
        case runtimeDriver = "runtime_driver"
        case executionStartedAt = "execution_started_at"
        case executionFinishedAt = "execution_finished_at"
        case exitCode = "exit_code"
    }

    public init(
        treeSHA: String,
        treeHashAlgorithm: String,
        ciSpecHash: String,
        containerDigest: String,
        containerPlatform: String,
        secretTier: String,
        agentHarnessID: String,
        runtimeDriver: String,
        executionStartedAt: String,
        executionFinishedAt: String,
        exitCode: Int
    ) {
        self.treeSHA = treeSHA
        self.treeHashAlgorithm = treeHashAlgorithm
        self.ciSpecHash = ciSpecHash
        self.containerDigest = containerDigest
        self.containerPlatform = containerPlatform
        self.secretTier = secretTier
        self.agentHarnessID = agentHarnessID
        self.runtimeDriver = runtimeDriver
        self.executionStartedAt = executionStartedAt
        self.executionFinishedAt = executionFinishedAt
        self.exitCode = exitCode
    }
}

public struct SignProofBundleParams: Codable, Sendable, Equatable {
    public let statementInput: StatementInput

    enum CodingKeys: String, CodingKey {
        case statementInput = "statement_input"
    }

    public init(statementInput: StatementInput) {
        self.statementInput = statementInput
    }
}

public struct SignProofBundleResult: Codable, Sendable, Equatable {
    public let dsseEnvelope: DSSEEnvelope
    public let signingDurationMs: Int64
    public let sessionReused: Bool

    enum CodingKeys: String, CodingKey {
        case dsseEnvelope = "dsse_envelope"
        case signingDurationMs = "signing_duration_ms"
        case sessionReused = "session_reused"
    }

    public init(dsseEnvelope: DSSEEnvelope, signingDurationMs: Int64, sessionReused: Bool) {
        self.dsseEnvelope = dsseEnvelope
        self.signingDurationMs = signingDurationMs
        self.sessionReused = sessionReused
    }
}

public struct SignHardwareQuoteParams: Codable, Sendable, Equatable {
    public let nonceB64: String
    public let purpose: String
    public let ciSpecHash: String?
    public let pcrSelection: [Int]?

    enum CodingKeys: String, CodingKey {
        case nonceB64 = "nonce_b64"
        case purpose
        case ciSpecHash = "ci_spec_hash"
        case pcrSelection = "pcr_selection"
    }

    public init(nonceB64: String, purpose: String, ciSpecHash: String? = nil, pcrSelection: [Int]? = nil) {
        self.nonceB64 = nonceB64
        self.purpose = purpose
        self.ciSpecHash = ciSpecHash
        self.pcrSelection = pcrSelection
    }
}

public struct SignHardwareQuoteResult: Codable, Sendable, Equatable {
    public let quoteVersion: String
    public let hardwareBackend: HardwareBackend
    public let deviceID: String
    public let nonceB64: String
    public let purpose: String
    public let ciSpecHash: String?
    public let issuedAt: String
    public let quotePayloadB64: String
    public let signatureB64: String
    public let keyAlgorithm: String
    public let signerPublicKeyPEM: String
    public let sessionDelegation: AppleSEDelegation?

    enum CodingKeys: String, CodingKey {
        case quoteVersion = "quote_version"
        case hardwareBackend = "hardware_backend"
        case deviceID = "device_id"
        case nonceB64 = "nonce_b64"
        case purpose
        case ciSpecHash = "ci_spec_hash"
        case issuedAt = "issued_at"
        case quotePayloadB64 = "quote_payload_b64"
        case signatureB64 = "signature_b64"
        case keyAlgorithm = "key_algorithm"
        case signerPublicKeyPEM = "signer_public_key_pem"
        case sessionDelegation = "session_delegation"
    }

    public init(
        quoteVersion: String = NotaryConstants.quoteVersion1,
        hardwareBackend: HardwareBackend = .appleSecureEnclave,
        deviceID: String,
        nonceB64: String,
        purpose: String,
        ciSpecHash: String? = nil,
        issuedAt: String,
        quotePayloadB64: String,
        signatureB64: String,
        keyAlgorithm: String = NotaryConstants.keyAlgorithmES256,
        signerPublicKeyPEM: String,
        sessionDelegation: AppleSEDelegation?
    ) {
        self.quoteVersion = quoteVersion
        self.hardwareBackend = hardwareBackend
        self.deviceID = deviceID
        self.nonceB64 = nonceB64
        self.purpose = purpose
        self.ciSpecHash = ciSpecHash
        self.issuedAt = issuedAt
        self.quotePayloadB64 = quotePayloadB64
        self.signatureB64 = signatureB64
        self.keyAlgorithm = keyAlgorithm
        self.signerPublicKeyPEM = signerPublicKeyPEM
        self.sessionDelegation = sessionDelegation
    }
}

public struct MacOSSEQuotePayload: Codable, Sendable, Equatable {
    public let domain: String
    public let deviceID: String
    public let nonceB64: String
    public let purpose: String
    public let ciSpecHash: String?
    public let issuedAt: String

    enum CodingKeys: String, CodingKey {
        case domain
        case deviceID = "device_id"
        case nonceB64 = "nonce_b64"
        case purpose
        case ciSpecHash = "ci_spec_hash"
        case issuedAt = "issued_at"
    }

    public init(
        domain: String = NotaryConstants.macOSQuoteDomainV1,
        deviceID: String,
        nonceB64: String,
        purpose: String,
        ciSpecHash: String? = nil,
        issuedAt: String
    ) {
        self.domain = domain
        self.deviceID = deviceID
        self.nonceB64 = nonceB64
        self.purpose = purpose
        self.ciSpecHash = ciSpecHash
        self.issuedAt = issuedAt
    }
}

// MARK: - DSSE, in-toto, and Delegation Types

public struct DSSEEnvelope: Codable, Sendable, Equatable {
    public let payloadType: String
    public let payload: String
    public let signatures: [DSSESignature]

    public init(payloadType: String, payload: String, signatures: [DSSESignature]) {
        self.payloadType = payloadType
        self.payload = payload
        self.signatures = signatures
    }
}

public struct DSSESignature: Codable, Sendable, Equatable {
    public let keyid: String
    public let sig: String

    public init(keyid: String, sig: String) {
        self.keyid = keyid
        self.sig = sig
    }
}

public struct InTotoStatement: Codable, Sendable, Equatable {
    public let type: String
    public let subject: [InTotoSubject]
    public let predicateType: String
    public let predicate: HardwareExecutionPredicate

    enum CodingKeys: String, CodingKey {
        case type = "_type"
        case subject
        case predicateType
        case predicate
    }

    public init(
        type: String = NotaryConstants.inTotoStatementTypeV1,
        subject: [InTotoSubject],
        predicateType: String = NotaryConstants.predicateTypeHardwareExecutionV1,
        predicate: HardwareExecutionPredicate
    ) {
        self.type = type
        self.subject = subject
        self.predicateType = predicateType
        self.predicate = predicate
    }
}

public struct InTotoSubject: Codable, Sendable, Equatable {
    public let name: String
    public let digest: [String: String]

    public init(name: String = NotaryConstants.subjectNameWorkspaceSnapshot, digest: [String: String]) {
        self.name = name
        self.digest = digest
    }
}

public struct HardwareExecutionPredicate: Codable, Sendable, Equatable {
    public let schemaVersion: String
    public let ciSpecHash: String
    public let container: ContainerMetadata
    public let execution: ExecutionMetadata
    public let identity: IdentityMetadata
    public let hardware: HardwareEvidence

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case ciSpecHash = "ci_spec_hash"
        case container
        case execution
        case identity
        case hardware
    }
}

public struct ContainerMetadata: Codable, Sendable, Equatable {
    public let imageDigest: String
    public let platform: String
    public let runtimeDriver: String
    public let snapshotIsolated: Bool

    enum CodingKeys: String, CodingKey {
        case imageDigest = "image_digest"
        case platform
        case runtimeDriver = "runtime_driver"
        case snapshotIsolated = "snapshot_isolated"
    }
}

public struct ExecutionMetadata: Codable, Sendable, Equatable {
    public let secretTier: String
    public let exitCode: Int
    public let startedAt: String
    public let finishedAt: String
    public let sealedAt: String

    enum CodingKeys: String, CodingKey {
        case secretTier = "secret_tier"
        case exitCode = "exit_code"
        case startedAt = "started_at"
        case finishedAt = "finished_at"
        case sealedAt = "sealed_at"
    }
}

public struct IdentityMetadata: Codable, Sendable, Equatable {
    public let deviceID: String
    public let humanIdentity: String
    public let agentHarnessID: String

    enum CodingKeys: String, CodingKey {
        case deviceID = "device_id"
        case humanIdentity = "human_identity"
        case agentHarnessID = "agent_harness_id"
    }
}

public struct HardwareEvidence: Codable, Sendable, Equatable {
    public let attestationFormat: String
    public let rootKeyFingerprint: String
    public let keyAlgorithm: String
    public let sessionDelegation: AppleSEDelegation?

    enum CodingKeys: String, CodingKey {
        case attestationFormat = "attestation_format"
        case rootKeyFingerprint = "root_key_fingerprint"
        case keyAlgorithm = "key_algorithm"
        case sessionDelegation = "session_delegation"
    }
}

public struct AppleSEDelegation: Codable, Sendable, Equatable {
    public let sessionID: String
    public let sessionPublicKeyPEM: String
    public let issuedAt: String
    public let expiresAt: String
    public let authMethod: AuthMethod
    public let delegationPayloadB64: String
    public let rootSignatureB64: String

    enum CodingKeys: String, CodingKey {
        case sessionID = "session_id"
        case sessionPublicKeyPEM = "session_public_key_pem"
        case issuedAt = "issued_at"
        case expiresAt = "expires_at"
        case authMethod = "auth_method"
        case delegationPayloadB64 = "delegation_payload_b64"
        case rootSignatureB64 = "root_signature_b64"
    }

    public init(
        sessionID: String,
        sessionPublicKeyPEM: String,
        issuedAt: String,
        expiresAt: String,
        authMethod: AuthMethod,
        delegationPayloadB64: String,
        rootSignatureB64: String
    ) {
        self.sessionID = sessionID
        self.sessionPublicKeyPEM = sessionPublicKeyPEM
        self.issuedAt = issuedAt
        self.expiresAt = expiresAt
        self.authMethod = authMethod
        self.delegationPayloadB64 = delegationPayloadB64
        self.rootSignatureB64 = rootSignatureB64
    }
}

public struct AppleSEDelegationPayload: Codable, Sendable, Equatable {
    public let domain: String
    public let deviceID: String
    public let sessionID: String
    public let sessionPublicKeySHA256: String
    public let issuedAt: String
    public let expiresAt: String
    public let authMethod: AuthMethod

    enum CodingKeys: String, CodingKey {
        case domain
        case deviceID = "device_id"
        case sessionID = "session_id"
        case sessionPublicKeySHA256 = "session_public_key_sha256"
        case issuedAt = "issued_at"
        case expiresAt = "expires_at"
        case authMethod = "auth_method"
    }

    public init(
        domain: String = NotaryConstants.delegationDomainV1,
        deviceID: String,
        sessionID: String,
        sessionPublicKeySHA256: String,
        issuedAt: String,
        expiresAt: String,
        authMethod: AuthMethod
    ) {
        self.domain = domain
        self.deviceID = deviceID
        self.sessionID = sessionID
        self.sessionPublicKeySHA256 = sessionPublicKeySHA256
        self.issuedAt = issuedAt
        self.expiresAt = expiresAt
        self.authMethod = authMethod
    }
}

// MARK: - Wire Helpers (UUIDv7, Base64, RFC 3339, SPKI PEM, DSSE PAE)

public enum WireEncoding {
    private static let p256SPKIPrefix = Data([
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
        0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
        0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
        0x42, 0x00
    ])

    public static func makeJSONEncoder(sortedKeys: Bool = true) -> JSONEncoder {
        let enc = JSONEncoder()
        var fmt: JSONEncoder.OutputFormatting = [.withoutEscapingSlashes]
        if sortedKeys {
            fmt.insert(.sortedKeys)
        }
        enc.outputFormatting = fmt
        return enc
    }

    public static func formatRFC3339UTC(_ date: Date) -> String {
        date.formatted(
            Date.ISO8601FormatStyle(timeZone: TimeZone(secondsFromGMT: 0)!)
                .year().month().day().time(includingFractionalSeconds: false).timeZone(separator: .omitted)
        )
    }

    public static func parseRFC3339(_ raw: String) -> Date? {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = formatter.date(from: raw) {
            return d
        }
        let plain = ISO8601DateFormatter()
        plain.formatOptions = [.withInternetDateTime]
        return plain.date(from: raw)
    }

    public static func newPrefixedUUIDv7(prefix: String, now: Date = Date()) -> String {
        var bytes = [UInt8](repeating: 0, count: 16)
        let ms = UInt64(max(0, Int64(now.timeIntervalSince1970 * 1000.0)))
        bytes[0] = UInt8((ms >> 40) & 0xff)
        bytes[1] = UInt8((ms >> 32) & 0xff)
        bytes[2] = UInt8((ms >> 24) & 0xff)
        bytes[3] = UInt8((ms >> 16) & 0xff)
        bytes[4] = UInt8((ms >> 8) & 0xff)
        bytes[5] = UInt8(ms & 0xff)

        var rng = SystemRandomNumberGenerator()
        for i in 6..<16 {
            bytes[i] = UInt8.random(in: 0...255, using: &rng)
        }
        bytes[6] = (bytes[6] & 0x0f) | 0x70
        bytes[8] = (bytes[8] & 0x3f) | 0x80

        let hex = bytes.map { String(format: "%02x", $0) }.joined()
        let p1 = hex.prefix(8)
        let p2 = hex.dropFirst(8).prefix(4)
        let p3 = hex.dropFirst(12).prefix(4)
        let p4 = hex.dropFirst(16).prefix(4)
        let p5 = hex.dropFirst(20).prefix(12)
        return "\(prefix)\(p1)-\(p2)-\(p3)-\(p4)-\(p5)"
    }

    public static func isValidPrefixedUUIDv7(_ value: String, prefix: String) -> Bool {
        let pattern = "^\(NSRegularExpression.escapedPattern(for: prefix))[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
        return value.range(of: pattern, options: .regularExpression) != nil
    }

    public static func isValidSHA256Prefixed(_ value: String) -> Bool {
        value.range(of: "^sha256:[0-9a-f]{64}$", options: .regularExpression) != nil
    }

    public static func isValidTeamID(_ value: String) -> Bool {
        value.range(of: "^[A-Z0-9]{10}$", options: .regularExpression) != nil
    }

    public static func encodeBase64(_ data: Data) -> String {
        data.base64EncodedString()
    }

    public static func decodeBase64Strict(_ encoded: String) throws -> Data {
        guard !encoded.isEmpty else {
            throw NotaryError(code: .invalidRequest, message: "base64 field is empty", fallbackAllowed: false)
        }
        guard encoded.count % 4 == 0 else {
            throw NotaryError(code: .invalidRequest, message: "base64 field is missing required RFC 4648 padding", fallbackAllowed: false)
        }
        if encoded.rangeOfCharacter(from: CharacterSet(charactersIn: "\r\n \t-_")) != nil {
            throw NotaryError(code: .invalidRequest, message: "base64 field contains non-standard characters or whitespace", fallbackAllowed: false)
        }
        guard let decoded = Data(base64Encoded: encoded), decoded.base64EncodedString() == encoded else {
            throw NotaryError(code: .invalidRequest, message: "base64 field is not canonical RFC 4648 standard base64", fallbackAllowed: false)
        }
        return decoded
    }

    /// Wraps a 65-byte uncompressed X9.63 P-256 public key in ASN.1 SubjectPublicKeyInfo DER.
    public static func spkiDERFromP256X963(_ x963: Data) throws -> Data {
        guard x963.count == 65, x963.first == 0x04 else {
            throw NotaryError(
                code: .invalidRequest,
                message: "invalid P-256 uncompressed public key representation (expected 65 bytes starting with 0x04)",
                fallbackAllowed: false
            )
        }
        var der = Data(capacity: p256SPKIPrefix.count + x963.count)
        der.append(p256SPKIPrefix)
        der.append(x963)
        return der
    }

    public static func spkiPEM(fromSPKIDER der: Data) -> String {
        let b64 = der.base64EncodedString()
        var lines: [String] = ["-----BEGIN PUBLIC KEY-----"]
        var idx = b64.startIndex
        while idx < b64.endIndex {
            let end = b64.index(idx, offsetBy: 64, limitedBy: b64.endIndex) ?? b64.endIndex
            lines.append(String(b64[idx..<end]))
            idx = end
        }
        lines.append("-----END PUBLIC KEY-----")
        return lines.joined(separator: "\n") + "\n"
    }

    public static func spkiFingerprintSHA256(_ spkiDER: Data) -> String {
        let digest = SHA256.hash(data: spkiDER)
        return "sha256:" + digest.map { String(format: "%02x", $0) }.joined()
    }

    /// Computes DSSE v1.0 Pre-Authentication Encoding:
    /// "DSSEv1 " + len(payloadType) + " " + payloadType + " " + len(payload) + " " + payload.
    public static func dssePAE(payloadType: String, payload: Data) -> Data {
        let typeBytes = Data(payloadType.utf8)
        let prefix = "DSSEv1 \(typeBytes.count) \(payloadType) \(payload.count) "
        var out = Data(capacity: prefix.utf8.count + payload.count)
        out.append(contentsOf: prefix.utf8)
        out.append(payload)
        return out
    }
}
