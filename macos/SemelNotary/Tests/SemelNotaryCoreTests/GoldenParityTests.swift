import CryptoKit
import Foundation
import XCTest
@testable import SemelNotaryCore

final class GoldenParityTests: XCTestCase {
    private func repoRootURL() -> URL {
        // Tests/SemelNotaryCoreTests/GoldenParityTests.swift -> repo root (4 levels up)
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // SemelNotaryCoreTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // SemelNotary
            .deletingLastPathComponent() // macos
            .deletingLastPathComponent() // repo root
    }

    func testCrossLanguageGoldenFixturesParity() throws {
        let fixtureURL = repoRootURL()
            .appendingPathComponent("pkg/notaryipc/testdata/contract_golden.json")
        let raw = try Data(contentsOf: fixtureURL)
        let root = try XCTUnwrap(try JSONSerialization.jsonObject(with: raw) as? [String: Any])

        // 1. DSSE PAE exact byte parity with Go.
        let paeVec = try XCTUnwrap(root["dsse_pae_vector"] as? [String: String])
        let pae = WireEncoding.dssePAE(
            payloadType: try XCTUnwrap(paeVec["payload_type"]),
            payload: Data(try XCTUnwrap(paeVec["payload_utf8"]).utf8)
        )
        XCTAssertEqual(String(data: pae, encoding: .utf8), paeVec["expected_pae_utf8"])

        // 2. SPKI DER wrapper from uncompressed X9.63 matches CryptoKit standard SPKI DER byte-for-byte.
        let key = P256.Signing.PrivateKey()
        let wrappedSPKI = try WireEncoding.spkiDERFromP256X963(key.publicKey.x963Representation)
        XCTAssertEqual(wrappedSPKI, key.publicKey.derRepresentation)

        // 3. Golden responses and payloads decode identically into Swift models.
        let responses = try XCTUnwrap(root["responses"] as? [String: Any])
        let statusResp = try XCTUnwrap(responses["get_status_active"] as? [String: Any])
        let statusResultData = try JSONSerialization.data(withJSONObject: try XCTUnwrap(statusResp["result"]))
        let decodedStatus = try JSONDecoder().decode(GetStatusResult.self, from: statusResultData)
        XCTAssertEqual(decodedStatus.hardwareBackend, .appleSecureEnclave)
        XCTAssertEqual(decodedStatus.sessionState, .active)
        XCTAssertEqual(decodedStatus.authMethod, .touchID)

        let delData = try JSONSerialization.data(withJSONObject: try XCTUnwrap(root["delegation_payload"]))
        let decodedDel = try JSONDecoder().decode(AppleSEDelegationPayload.self, from: delData)
        XCTAssertEqual(decodedDel.domain, NotaryConstants.delegationDomainV1)

        let quoteData = try JSONSerialization.data(withJSONObject: try XCTUnwrap(root["macos_se_quote_payload"]))
        let decodedQuote = try JSONDecoder().decode(MacOSSEQuotePayload.self, from: quoteData)
        XCTAssertEqual(decodedQuote.domain, NotaryConstants.macOSQuoteDomainV1)
        XCTAssertEqual(decodedQuote.purpose, QuotePurpose.tier1bLease.rawValue)

        // 4. Every golden request dispatches cleanly through NotaryService.
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("semel-golden-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let service = NotaryService(
            sessionManager: SessionManager(
                keyProvider: TestHardwareKeyProvider(),
                authProvider: MockUserAuthProvider(),
                stateStore: NotaryStateStore(fileURL: tempDir.appendingPathComponent("notary-state.json")),
                clock: MockClock()
            ),
            clock: MockClock()
        )

        let requests = try XCTUnwrap(root["requests"] as? [String: Any])
        let order: [(String, VerifiedCaller)] = [
            ("get_status", TestFixtures.cliCaller),
            ("export_identity", TestFixtures.cliCaller),
            ("unlock_session", TestFixtures.cliCaller),
            ("sign_proof_bundle", TestFixtures.cliCaller),
            ("sign_hardware_quote", TestFixtures.proxyCaller),
            ("lock_session", TestFixtures.cliCaller)
        ]

        for (keyName, caller) in order {
            let reqObj = try XCTUnwrap(requests[keyName])
            let reqBytes = try JSONSerialization.data(withJSONObject: reqObj, options: [])
            let respBytes = service.handleRequest(frameData: reqBytes, caller: caller)
            let resp = try XCTUnwrap(try JSONSerialization.jsonObject(with: respBytes) as? [String: Any])
            XCTAssertEqual(resp["ok"] as? Bool, true, "golden request \(keyName) failed: \(String(data: respBytes, encoding: .utf8) ?? "")")
        }
    }
}
