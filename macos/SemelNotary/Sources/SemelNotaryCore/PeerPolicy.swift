import Foundation

/// Verified caller identity extracted from a hardened XPC peer check.
public struct VerifiedCaller: Sendable, Equatable {
    public let bundleIdentifier: String
    public let teamIdentifier: String
    public let euid: UInt32

    public init(bundleIdentifier: String, teamIdentifier: String, euid: UInt32) {
        self.bundleIdentifier = bundleIdentifier
        self.teamIdentifier = teamIdentifier
        self.euid = euid
    }
}

/// Snapshot of code-signing properties extracted from `SecCodeCreateWithXPCMessage`,
/// `SecCodeCheckValidity`, `SecCodeCopySigningInformation`, and `xpc_connection_get_euid`.
public struct PeerCodeSigningInfo: Sendable, Equatable {
    public let bundleIdentifier: String?
    public let teamIdentifier: String?
    public let euid: UInt32
    public let expectedEuid: UInt32
    public let staticValidityPassed: Bool
    public let dynamicStatusFlags: UInt32
    public let signatureFlags: UInt32
    public let entitlements: [String: Bool]

    public init(
        bundleIdentifier: String?,
        teamIdentifier: String?,
        euid: UInt32,
        expectedEuid: UInt32,
        staticValidityPassed: Bool,
        dynamicStatusFlags: UInt32,
        signatureFlags: UInt32,
        entitlements: [String: Bool]
    ) {
        self.bundleIdentifier = bundleIdentifier
        self.teamIdentifier = teamIdentifier
        self.euid = euid
        self.expectedEuid = expectedEuid
        self.staticValidityPassed = staticValidityPassed
        self.dynamicStatusFlags = dynamicStatusFlags
        self.signatureFlags = signatureFlags
        self.entitlements = entitlements
    }
}

/// Enforces macOS XPC designated code-signing requirements, per-message dynamic status and
/// entitlement invariants, same-UID confinement, and method-level caller ACLs.
public enum PeerPolicy {
    // Stable Security.framework bitmask constants (CSCommon.h) kept explicit for pure-core testing.
    public static let statusValidFlag: UInt32 = 0x0000_0001
    public static let statusDebuggedFlag: UInt32 = 0x1000_0000
    public static let signatureRuntimeFlag: UInt32 = 0x0001_0000
    public static let signatureLibraryValidationFlag: UInt32 = 0x0000_2000

    public static let allowedCallers: Set<String> = [
        NotaryConstants.cliBundleID,
        NotaryConstants.proxyBundleID
    ]

    public static let forbiddenEntitlements: [String] = [
        "com.apple.security.get-task-allow",
        "com.apple.security.cs.disable-library-validation",
        "com.apple.security.cs.allow-dyld-environment-variables"
    ]

    #if SEMEL_DEV_APPLE_CERT
    // Local workstation development certificate chain OIDs (Apple WWDR CA + Apple Development).
    // Excluded from default production builds; Team ID, Hardened Runtime, Library Validation,
    // and Secure Enclave hardware checks remain strictly enforced.
    private static let peerCertOIDClause = "certificate 1[field.1.2.840.113635.100.6.2.1] and certificate leaf[field.1.2.840.113635.100.6.1.12]"
    #else
    private static let peerCertOIDClause = "certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.13]"
    #endif

    /// Builds the kernel XPC listener peer code-signing requirement for allowed callers
    /// (`dev.semel.cli` or `dev.semel.proxy`) signed by `teamID`. Fails closed if invalid.
    public static func allowedCallerRequirement(teamID: String) throws -> String {
        guard WireEncoding.isValidTeamID(teamID) else {
            throw NotaryError(
                code: .unauthorizedCaller,
                message: "notary listener refused to start without a valid 10-character Apple Developer Team ID",
                remediation: "Rebuild SemelNotary.app with SEMEL_TEAM_ID configured.",
                fallbackAllowed: true
            )
        }
        return #"anchor apple generic and (identifier "\#(NotaryConstants.cliBundleID)" or identifier "\#(NotaryConstants.proxyBundleID)") and \#(peerCertOIDClause) and certificate leaf[subject.OU] = "\#(teamID)""#
    }

    /// Evaluates per-message peer code-signing attributes and returns a `VerifiedCaller` or throws `SEMEL_NOTARY_UNAUTHORIZED_CALLER`.
    public static func verifyPeer(_ info: PeerCodeSigningInfo, expectedTeamID: String) throws -> VerifiedCaller {
        guard WireEncoding.isValidTeamID(expectedTeamID) else {
            throw unauthorized("notary expected Team ID is unset or malformed")
        }
        guard info.euid == info.expectedEuid else {
            throw unauthorized("XPC peer effective UID \(info.euid) does not match notary UID \(info.expectedEuid)")
        }
        guard info.staticValidityPassed else {
            throw unauthorized("XPC peer failed SecCodeCheckValidity verification")
        }
        guard let bundleID = info.bundleIdentifier, allowedCallers.contains(bundleID) else {
            throw unauthorized("XPC peer bundle identifier \(info.bundleIdentifier ?? "<missing>") is not authorized")
        }
        guard let teamID = info.teamIdentifier, teamID == expectedTeamID else {
            throw unauthorized("XPC peer Team ID \(info.teamIdentifier ?? "<missing>") does not match expected signing identity")
        }
        guard (info.dynamicStatusFlags & statusValidFlag) != 0 else {
            throw unauthorized("XPC peer dynamic code status is missing kSecCodeStatusValid")
        }
        guard (info.dynamicStatusFlags & statusDebuggedFlag) == 0 else {
            throw unauthorized("XPC peer has kSecCodeStatusDebugged set; debugged callers are forbidden")
        }
        guard (info.signatureFlags & signatureRuntimeFlag) != 0 else {
            throw unauthorized("XPC peer is missing Hardened Runtime (kSecCodeSignatureRuntime)")
        }
        guard (info.signatureFlags & signatureLibraryValidationFlag) != 0 else {
            throw unauthorized("XPC peer is missing Library Validation (kSecCodeSignatureLibraryValidation)")
        }
        for forbidden in forbiddenEntitlements {
            if info.entitlements[forbidden] == true {
                throw unauthorized("XPC peer holds forbidden entitlement \(forbidden)")
            }
        }
        return VerifiedCaller(bundleIdentifier: bundleID, teamIdentifier: teamID, euid: info.euid)
    }

    /// Enforces method-level and quote-purpose caller ACLs.
    public static func authorize(caller: VerifiedCaller, method: NotaryMethod, quotePurpose: QuotePurpose? = nil) throws {
        let allowed: Set<String>
        switch method {
        case .getStatus:
            allowed = [NotaryConstants.cliBundleID, NotaryConstants.proxyBundleID]
        case .exportIdentity, .unlockSession, .lockSession, .signProofBundle:
            allowed = [NotaryConstants.cliBundleID]
        case .signHardwareQuote:
            if quotePurpose == .tier1bLease {
                allowed = [NotaryConstants.proxyBundleID]
            } else {
                allowed = [NotaryConstants.cliBundleID, NotaryConstants.proxyBundleID]
            }
        }

        guard allowed.contains(caller.bundleIdentifier) else {
            if method == .signHardwareQuote && quotePurpose == .tier1bLease {
                throw unauthorized("caller \(caller.bundleIdentifier) is not authorized to request tier1b_lease hardware quotes (restricted to \(NotaryConstants.proxyBundleID))")
            }
            throw unauthorized("caller \(caller.bundleIdentifier) is not authorized to invoke \(method.rawValue)")
        }
    }

    private static func unauthorized(_ message: String) -> NotaryError {
        NotaryError(
            code: .unauthorizedCaller,
            message: message,
            remediation: "Use an officially signed Semel CLI or Semel Proxy binary matching the SemelNotary Team ID.",
            fallbackAllowed: true
        )
    }
}
