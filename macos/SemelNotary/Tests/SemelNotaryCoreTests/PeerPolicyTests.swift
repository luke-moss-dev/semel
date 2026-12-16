import Foundation
import XCTest
@testable import SemelNotaryCore

final class PeerPolicyTests: XCTestCase {
    private let validTeamID = "A1B2C3D4E5"

    private func validPeerInfo(
        bundleID: String? = NotaryConstants.cliBundleID,
        teamID: String? = "A1B2C3D4E5",
        euid: UInt32 = 501,
        expectedEuid: UInt32 = 501,
        staticValid: Bool = true,
        statusFlags: UInt32 = PeerPolicy.statusValidFlag,
        sigFlags: UInt32 = PeerPolicy.signatureRuntimeFlag | PeerPolicy.signatureLibraryValidationFlag,
        entitlements: [String: Bool] = [:]
    ) -> PeerCodeSigningInfo {
        PeerCodeSigningInfo(
            bundleIdentifier: bundleID,
            teamIdentifier: teamID,
            euid: euid,
            expectedEuid: expectedEuid,
            staticValidityPassed: staticValid,
            dynamicStatusFlags: statusFlags,
            signatureFlags: sigFlags,
            entitlements: entitlements
        )
    }

    func testAllowedCallerRequirementFormatAndFailClosed() throws {
        for bad in ["", "short", "lowercase1", #"A1B2C3D4E5" or true"#] {
            XCTAssertThrowsError(try PeerPolicy.allowedCallerRequirement(teamID: bad))
        }

        let req = try PeerPolicy.allowedCallerRequirement(teamID: validTeamID)
        let expected = #"anchor apple generic and (identifier "dev.semel.cli" or identifier "dev.semel.proxy") and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.13] and certificate leaf[subject.OU] = "A1B2C3D4E5""#
        XCTAssertEqual(req, expected)
    }

    func testPeerVerificationAcceptsHardenedCLIAndProxy() throws {
        let cli = try PeerPolicy.verifyPeer(validPeerInfo(bundleID: NotaryConstants.cliBundleID), expectedTeamID: validTeamID)
        XCTAssertEqual(cli.bundleIdentifier, NotaryConstants.cliBundleID)

        let proxy = try PeerPolicy.verifyPeer(validPeerInfo(bundleID: NotaryConstants.proxyBundleID), expectedTeamID: validTeamID)
        XCTAssertEqual(proxy.bundleIdentifier, NotaryConstants.proxyBundleID)
    }

    func testPeerVerificationRejectionMatrix() {
        let cases: [(String, PeerCodeSigningInfo)] = [
            ("unsigned_missing_bundle", validPeerInfo(bundleID: nil)),
            ("third_party_bundle", validPeerInfo(bundleID: "com.evil.spoof")),
            ("wrong_team_id", validPeerInfo(teamID: "ZZZZZZZZZZ")),
            ("mismatched_euid", validPeerInfo(euid: 502, expectedEuid: 501)),
            ("static_validity_failed", validPeerInfo(staticValid: false)),
            ("missing_status_valid", validPeerInfo(statusFlags: 0)),
            ("debugged_process", validPeerInfo(statusFlags: PeerPolicy.statusValidFlag | PeerPolicy.statusDebuggedFlag)),
            ("missing_hardened_runtime", validPeerInfo(sigFlags: PeerPolicy.signatureLibraryValidationFlag)),
            ("missing_library_validation", validPeerInfo(sigFlags: PeerPolicy.signatureRuntimeFlag)),
            ("forbidden_get_task_allow", validPeerInfo(entitlements: ["com.apple.security.get-task-allow": true])),
            ("forbidden_disable_lib_validation", validPeerInfo(entitlements: ["com.apple.security.cs.disable-library-validation": true])),
            ("forbidden_dyld_env_vars", validPeerInfo(entitlements: ["com.apple.security.cs.allow-dyld-environment-variables": true]))
        ]

        for (name, info) in cases {
            XCTAssertThrowsError(try PeerPolicy.verifyPeer(info, expectedTeamID: validTeamID), "case \(name) must fail") { err in
                let notaryErr = err as? NotaryError
                XCTAssertEqual(notaryErr?.code, .unauthorizedCaller, "case \(name) wrong error code")
            }
        }
    }

    func testMethodAndQuotePurposeCallerACLs() throws {
        let cli = TestFixtures.cliCaller
        let proxy = TestFixtures.proxyCaller

        // dev.semel.cli allowed methods.
        try PeerPolicy.authorize(caller: cli, method: .getStatus)
        try PeerPolicy.authorize(caller: cli, method: .exportIdentity)
        try PeerPolicy.authorize(caller: cli, method: .unlockSession)
        try PeerPolicy.authorize(caller: cli, method: .lockSession)
        try PeerPolicy.authorize(caller: cli, method: .signProofBundle)
        try PeerPolicy.authorize(caller: cli, method: .signHardwareQuote, quotePurpose: .deviceEnrollment)

        // dev.semel.cli strictly forbidden from tier1b_lease quotes.
        XCTAssertThrowsError(try PeerPolicy.authorize(caller: cli, method: .signHardwareQuote, quotePurpose: .tier1bLease)) { err in
            XCTAssertEqual((err as? NotaryError)?.code, .unauthorizedCaller)
        }

        // dev.semel.proxy allowed only on GetStatus and SignHardwareQuote (including tier1b_lease).
        try PeerPolicy.authorize(caller: proxy, method: .getStatus)
        try PeerPolicy.authorize(caller: proxy, method: .signHardwareQuote, quotePurpose: .deviceEnrollment)
        try PeerPolicy.authorize(caller: proxy, method: .signHardwareQuote, quotePurpose: .tier1bLease)

        for forbidden in [NotaryMethod.exportIdentity, .unlockSession, .lockSession, .signProofBundle] {
            XCTAssertThrowsError(try PeerPolicy.authorize(caller: proxy, method: forbidden)) { err in
                XCTAssertEqual((err as? NotaryError)?.code, .unauthorizedCaller)
            }
        }
    }
}
