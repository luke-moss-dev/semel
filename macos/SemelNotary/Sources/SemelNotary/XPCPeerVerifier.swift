import Darwin
import Foundation
import Security
import SemelNotaryCore
import XPC

/// Extracts per-message kernel-bound code-signing attributes using `SecCodeCreateWithXPCMessage`,
/// `SecCodeCheckValidity`, `SecCodeCopySigningInformation`, and `xpc_connection_get_euid`,
/// then evaluates them through `PeerPolicy.verifyPeer`.
final class XPCPeerVerifier: Sendable {
    private let expectedTeamID: String

    init(expectedTeamID: String) {
        self.expectedTeamID = expectedTeamID
    }

    func verify(message: xpc_object_t, connection: xpc_connection_t) throws -> VerifiedCaller {
        let peerEuid = xpc_connection_get_euid(connection)
        let myEuid = geteuid()

        var secCode: SecCode?
        let createStatus = SecCodeCreateWithXPCMessage(message, SecCSFlags(), &secCode)
        guard createStatus == errSecSuccess, let code = secCode else {
            throw NotaryError(
                code: .unauthorizedCaller,
                message: "SecCodeCreateWithXPCMessage failed for incoming XPC peer (OSStatus \(createStatus))",
                remediation: "Invoke SemelNotary only from an officially signed Semel CLI or Semel Proxy binary.",
                fallbackAllowed: true
            )
        }

        let requirementStr = try PeerPolicy.allowedCallerRequirement(teamID: expectedTeamID)
        var requirement: SecRequirement?
        let reqStatus = SecRequirementCreateWithString(requirementStr as CFString, SecCSFlags(), &requirement)
        guard reqStatus == errSecSuccess, let compiledRequirement = requirement else {
            throw NotaryError(
                code: .unauthorizedCaller,
                message: "SecRequirementCreateWithString failed (OSStatus \(reqStatus))",
                remediation: "Rebuild SemelNotary.app with a valid Apple Developer Team ID.",
                fallbackAllowed: true
            )
        }

        let validityStatus = SecCodeCheckValidity(code, SecCSFlags(), compiledRequirement)
        let staticValid = (validityStatus == errSecSuccess)

        var infoDictRef: CFDictionary?
        let infoFlags = SecCSFlags(rawValue: kSecCSSigningInformation | kSecCSDynamicInformation)
        // SecCodeCopySigningInformation is declared taking SecStaticCode in Swift, but Apple's
        // Security.framework requires passing the dynamic SecCode object (not SecCodeCopyStaticCode)
        // in order to populate kSecCSDynamicInformation (kSecCodeInfoStatus).
        let dynamicCodeAsStatic = unsafeBitCast(code, to: SecStaticCode.self)
        let infoStatus = SecCodeCopySigningInformation(dynamicCodeAsStatic, infoFlags, &infoDictRef)
        guard infoStatus == errSecSuccess, let infoDict = infoDictRef as? [String: Any] else {
            throw NotaryError(
                code: .unauthorizedCaller,
                message: "SecCodeCopySigningInformation failed for incoming XPC peer (OSStatus \(infoStatus))",
                remediation: "Invoke SemelNotary only from an officially signed Semel CLI or Semel Proxy binary.",
                fallbackAllowed: true
            )
        }

        let bundleID = infoDict[kSecCodeInfoIdentifier as String] as? String
        let teamID = infoDict[kSecCodeInfoTeamIdentifier as String] as? String
        let statusFlags = (infoDict[kSecCodeInfoStatus as String] as? NSNumber)?.uint32Value ?? 0
        let sigFlags = (infoDict[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0

        var boolEntitlements: [String: Bool] = [:]
        if let rawEnts = infoDict[kSecCodeInfoEntitlementsDict as String] as? [String: Any] {
            for (k, v) in rawEnts {
                if let b = v as? Bool {
                    boolEntitlements[k] = b
                } else if let n = v as? NSNumber {
                    boolEntitlements[k] = n.boolValue
                }
            }
        }

        let signingInfo = PeerCodeSigningInfo(
            bundleIdentifier: bundleID,
            teamIdentifier: teamID,
            euid: peerEuid,
            expectedEuid: myEuid,
            staticValidityPassed: staticValid,
            dynamicStatusFlags: statusFlags,
            signatureFlags: sigFlags,
            entitlements: boolEntitlements
        )
        return try PeerPolicy.verifyPeer(signingInfo, expectedTeamID: expectedTeamID)
    }
}
