import CryptoKit
import Foundation
import XCTest
@testable import SemelNotaryCore

final class NotaryServiceTests: XCTestCase {
    private var tempDir: URL!
    private var clock: MockClock!
    private var keyProvider: TestHardwareKeyProvider!
    private var authProvider: MockUserAuthProvider!
    private var stateStore: NotaryStateStore!
    private var service: NotaryService!

    override func setUpWithError() throws {
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("semel-notary-tests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        clock = MockClock()
        keyProvider = TestHardwareKeyProvider()
        authProvider = MockUserAuthProvider()
        stateStore = NotaryStateStore(fileURL: tempDir.appendingPathComponent("notary-state.json"))
        let manager = SessionManager(
            keyProvider: keyProvider,
            authProvider: authProvider,
            stateStore: stateStore,
            clock: clock
        )
        service = NotaryService(sessionManager: manager, clock: clock)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tempDir)
    }

    private func decodeResponse(_ data: Data) throws -> [String: Any] {
        guard let dict = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            XCTFail("response is not a JSON object")
            return [:]
        }
        return dict
    }

    func testFullLifecycleExportUnlockSignProofQuoteAndLock() throws {
        // 1. Fresh workstation reports unprovisioned.
        let status1 = try decodeResponse(
            service.handleRequest(frameData: try TestFixtures.makeRequestFrame(method: "GetStatus"), caller: TestFixtures.cliCaller)
        )
        XCTAssertEqual(status1["ok"] as? Bool, true)
        let st1Result = try XCTUnwrap(status1["result"] as? [String: Any])
        XCTAssertEqual(st1Result["session_state"] as? String, "unprovisioned")
        XCTAssertEqual(st1Result["key_provisioned"] as? Bool, false)
        XCTAssertEqual(st1Result["simulated"] as? Bool, false)

        // 2. First ExportIdentity provisions root key and writes state.
        let exportResp = try decodeResponse(
            service.handleRequest(frameData: try TestFixtures.makeRequestFrame(method: "ExportIdentity"), caller: TestFixtures.cliCaller)
        )
        XCTAssertEqual(exportResp["ok"] as? Bool, true)
        let exportResult = try XCTUnwrap(exportResp["result"] as? [String: Any])
        let deviceID = try XCTUnwrap(exportResult["device_id"] as? String)
        let rootPEM = try XCTUnwrap(exportResult["root_public_key_pem"] as? String)
        let rootFP = try XCTUnwrap(exportResult["key_fingerprint_sha256"] as? String)
        XCTAssertTrue(WireEncoding.isValidPrefixedUUIDv7(deviceID, prefix: "dev_"))
        XCTAssertTrue(WireEncoding.isValidSHA256Prefixed(rootFP))
        XCTAssertTrue(rootPEM.contains("BEGIN PUBLIC KEY"))

        // 3. Signing before unlock returns SEMEL_NOTARY_SESSION_LOCKED.
        let lockedSignResp = try decodeResponse(
            service.handleRequest(
                frameData: try TestFixtures.makeRequestFrame(
                    method: "SignProofBundle",
                    params: ["statement_input": TestFixtures.sampleStatementInput()]
                ),
                caller: TestFixtures.cliCaller
            )
        )
        XCTAssertEqual(lockedSignResp["ok"] as? Bool, false)
        let lockedErr = try XCTUnwrap(lockedSignResp["error"] as? [String: Any])
        XCTAssertEqual(lockedErr["code"] as? String, "SEMEL_NOTARY_SESSION_LOCKED")

        // 4. Unlock with omitted TTL defaults to 4 hours (14400s).
        authProvider.nextMethod = .touchID
        let unlockResp = try decodeResponse(
            service.handleRequest(frameData: try TestFixtures.makeRequestFrame(method: "UnlockSession"), caller: TestFixtures.cliCaller)
        )
        XCTAssertEqual(unlockResp["ok"] as? Bool, true)
        let unlockResult = try XCTUnwrap(unlockResp["result"] as? [String: Any])
        XCTAssertEqual(unlockResult["session_state"] as? String, "active")
        XCTAssertEqual(unlockResult["auth_method"] as? String, "touch_id")
        XCTAssertEqual(unlockResult["issued_at"] as? String, "2026-12-16T12:00:00Z")
        XCTAssertEqual(unlockResult["expires_at"] as? String, "2026-12-16T16:00:00Z")
        let sessionID = try XCTUnwrap(unlockResult["session_id"] as? String)
        XCTAssertTrue(WireEncoding.isValidPrefixedUUIDv7(sessionID, prefix: "ses_"))

        // 5. SignProofBundle produces a cryptographically verifiable DSSE v1.0 envelope with AppleSEDelegationV1.
        let signRespData = service.handleRequest(
            frameData: try TestFixtures.makeRequestFrame(
                method: "SignProofBundle",
                params: ["statement_input": TestFixtures.sampleStatementInput()]
            ),
            caller: TestFixtures.cliCaller
        )
        let signResp = try decodeResponse(signRespData)
        XCTAssertEqual(signResp["ok"] as? Bool, true)
        let signResultData = try JSONSerialization.data(withJSONObject: try XCTUnwrap(signResp["result"]))
        let signResult = try JSONDecoder().decode(SignProofBundleResult.self, from: signResultData)
        XCTAssertFalse(signResult.sessionReused)

        let envelope = signResult.dsseEnvelope
        XCTAssertEqual(envelope.payloadType, NotaryConstants.dssePayloadTypeInToto)
        XCTAssertEqual(envelope.signatures.count, 1)
        XCTAssertEqual(envelope.signatures[0].keyid, rootFP)

        // Verify DSSE payload decodes cleanly to in-toto Statement v1.
        let stmtBytes = try WireEncoding.decodeBase64Strict(envelope.payload)
        let stmt = try JSONDecoder().decode(InTotoStatement.self, from: stmtBytes)
        XCTAssertEqual(stmt.type, NotaryConstants.inTotoStatementTypeV1)
        XCTAssertEqual(stmt.predicateType, NotaryConstants.predicateTypeHardwareExecutionV1)
        XCTAssertEqual(stmt.subject.first?.digest["gitTree"], "4b825dc642cb6eb9a060e54bf8d69288fbee4904")
        XCTAssertEqual(stmt.predicate.identity.deviceID, deviceID)
        XCTAssertEqual(stmt.predicate.identity.humanIdentity, "unenrolled:\(deviceID)")
        XCTAssertTrue(stmt.predicate.container.snapshotIsolated)

        // Two-step cryptographic verification: root key -> delegation payload -> ephemeral session key -> DSSE PAE.
        let delegation = try XCTUnwrap(stmt.predicate.hardware.sessionDelegation)
        let rootPub = try P256.Signing.PublicKey(pemRepresentation: rootPEM)
        let delPayloadBytes = try WireEncoding.decodeBase64Strict(delegation.delegationPayloadB64)
        let delRootSig = try P256.Signing.ECDSASignature(derRepresentation: try WireEncoding.decodeBase64Strict(delegation.rootSignatureB64))
        XCTAssertTrue(rootPub.isValidSignature(delRootSig, for: delPayloadBytes))

        let decodedDelPayload = try JSONDecoder().decode(AppleSEDelegationPayload.self, from: delPayloadBytes)
        let sessionPub = try P256.Signing.PublicKey(pemRepresentation: delegation.sessionPublicKeyPEM)
        XCTAssertEqual(decodedDelPayload.domain, NotaryConstants.delegationDomainV1)
        XCTAssertEqual(decodedDelPayload.deviceID, deviceID)
        XCTAssertEqual(decodedDelPayload.sessionID, sessionID)
        XCTAssertEqual(decodedDelPayload.sessionPublicKeySHA256, WireEncoding.spkiFingerprintSHA256(sessionPub.derRepresentation))

        let pae = WireEncoding.dssePAE(payloadType: envelope.payloadType, payload: stmtBytes)
        let dsseSig = try P256.Signing.ECDSASignature(derRepresentation: try WireEncoding.decodeBase64Strict(envelope.signatures[0].sig))
        XCTAssertTrue(sessionPub.isValidSignature(dsseSig, for: pae))

        // Second SignProofBundle reports session_reused == true with zero additional auth prompts.
        let signResp2 = try decodeResponse(
            service.handleRequest(
                frameData: try TestFixtures.makeRequestFrame(
                    method: "SignProofBundle",
                    params: ["statement_input": TestFixtures.sampleStatementInput()]
                ),
                caller: TestFixtures.cliCaller
            )
        )
        let sign2Res = try XCTUnwrap(signResp2["result"] as? [String: Any])
        XCTAssertEqual(sign2Res["session_reused"] as? Bool, true)
        XCTAssertEqual(authProvider.callCount, 1)

        // 6. SignHardwareQuote for device_enrollment (cli) and tier1b_lease (proxy) verify cryptographically.
        let nonceB64 = WireEncoding.encodeBase64(Data(repeating: 0x5a, count: 32))
        let enrollQuoteResp = try decodeResponse(
            service.handleRequest(
                frameData: try TestFixtures.makeRequestFrame(
                    method: "SignHardwareQuote",
                    params: ["nonce_b64": nonceB64, "purpose": "device_enrollment"]
                ),
                caller: TestFixtures.cliCaller
            )
        )
        XCTAssertEqual(enrollQuoteResp["ok"] as? Bool, true)

        let specHash = "sha256:" + String(repeating: "e", count: 64)
        let leaseQuoteResp = try decodeResponse(
            service.handleRequest(
                frameData: try TestFixtures.makeRequestFrame(
                    method: "SignHardwareQuote",
                    params: ["nonce_b64": nonceB64, "purpose": "tier1b_lease", "ci_spec_hash": specHash]
                ),
                caller: TestFixtures.proxyCaller
            )
        )
        XCTAssertEqual(leaseQuoteResp["ok"] as? Bool, true)
        let leaseQuoteData = try JSONSerialization.data(withJSONObject: try XCTUnwrap(leaseQuoteResp["result"]))
        let leaseQuote = try JSONDecoder().decode(SignHardwareQuoteResult.self, from: leaseQuoteData)
        XCTAssertEqual(leaseQuote.signerPublicKeyPEM, leaseQuote.sessionDelegation?.sessionPublicKeyPEM)
        let quotePayloadBytes = try WireEncoding.decodeBase64Strict(leaseQuote.quotePayloadB64)
        let quoteSig = try P256.Signing.ECDSASignature(derRepresentation: try WireEncoding.decodeBase64Strict(leaseQuote.signatureB64))
        XCTAssertTrue(sessionPub.isValidSignature(quoteSig, for: quotePayloadBytes))

        // 7. LockSession immediately revokes the session; GetStatus -> locked and SignProofBundle/SignHardwareQuote fail.
        let lockResp = try decodeResponse(
            service.handleRequest(frameData: try TestFixtures.makeRequestFrame(method: "LockSession"), caller: TestFixtures.cliCaller)
        )
        XCTAssertEqual(lockResp["ok"] as? Bool, true)
        let lockRes = try XCTUnwrap(lockResp["result"] as? [String: Any])
        XCTAssertEqual(lockRes["locked"] as? Bool, true)
        XCTAssertEqual(lockRes["revoked_session_id"] as? String, sessionID)

        let postLockStatus = try decodeResponse(
            service.handleRequest(frameData: try TestFixtures.makeRequestFrame(method: "GetStatus"), caller: TestFixtures.cliCaller)
        )
        XCTAssertEqual((postLockStatus["result"] as? [String: Any])?["session_state"] as? String, "locked")
        XCTAssertEqual((postLockStatus["result"] as? [String: Any])?["auth_method"] as? String, "none")

        let postLockSign = try decodeResponse(
            service.handleRequest(
                frameData: try TestFixtures.makeRequestFrame(
                    method: "SignProofBundle",
                    params: ["statement_input": TestFixtures.sampleStatementInput()]
                ),
                caller: TestFixtures.cliCaller
            )
        )
        XCTAssertEqual(postLockSign["ok"] as? Bool, false)
        XCTAssertEqual((postLockSign["error"] as? [String: Any])?["code"] as? String, "SEMEL_NOTARY_SESSION_LOCKED")

        let postLockQuote = try decodeResponse(
            service.handleRequest(
                frameData: try TestFixtures.makeRequestFrame(
                    method: "SignHardwareQuote",
                    params: ["nonce_b64": nonceB64, "purpose": "device_enrollment"]
                ),
                caller: TestFixtures.cliCaller
            )
        )
        XCTAssertEqual(postLockQuote["ok"] as? Bool, false)
        XCTAssertEqual((postLockQuote["error"] as? [String: Any])?["code"] as? String, "SEMEL_NOTARY_SESSION_LOCKED")

        // Verify LAContext token was invalidated after UnlockSession completed.
        XCTAssertEqual(authProvider.lastToken?.invalidatedCount, 1)
    }

    func testTTLBoundsAndClamshellLoginPasswordFallback() throws {
        // Out-of-range TTLs rejected before authentication prompt is invoked.
        for badTTL in [-1, 0, 3599, 28801] {
            let resp = try decodeResponse(
                service.handleRequest(
                    frameData: try TestFixtures.makeRequestFrame(method: "UnlockSession", params: ["ttl_seconds": badTTL]),
                    caller: TestFixtures.cliCaller
                )
            )
            XCTAssertEqual(resp["ok"] as? Bool, false)
            let err = try XCTUnwrap(resp["error"] as? [String: Any])
            XCTAssertEqual(err["code"] as? String, "SEMEL_NOTARY_INVALID_TTL")
            XCTAssertEqual(err["fallback_allowed"] as? Bool, false)
        }
        XCTAssertEqual(authProvider.callCount, 0)

        // Clamshell login_password with boundary 1h and 8h TTLs succeeds.
        authProvider.nextMethod = .loginPassword
        for validTTL in [3600, 28800] {
            let resp = try decodeResponse(
                service.handleRequest(
                    frameData: try TestFixtures.makeRequestFrame(method: "UnlockSession", params: ["ttl_seconds": validTTL]),
                    caller: TestFixtures.cliCaller
                )
            )
            XCTAssertEqual(resp["ok"] as? Bool, true)
            let res = try XCTUnwrap(resp["result"] as? [String: Any])
            XCTAssertEqual(res["auth_method"] as? String, "login_password")
        }
    }

    func testClockExpiryAndMonotonicWallClockRollbackProtection() throws {
        _ = service.handleRequest(
            frameData: try TestFixtures.makeRequestFrame(method: "UnlockSession", params: ["ttl_seconds": 3600]),
            caller: TestFixtures.cliCaller
        )

        // Advance 3599s: still active.
        clock.advance(seconds: 3599)
        let activeResp = try decodeResponse(
            service.handleRequest(frameData: try TestFixtures.makeRequestFrame(method: "GetStatus"), caller: TestFixtures.cliCaller)
        )
        XCTAssertEqual((activeResp["result"] as? [String: Any])?["session_state"] as? String, "active")

        // Roll wall clock backwards by 10 hours while advancing monotonic clock past 3600s: must still expire.
        clock.rollbackWallClockOnly(seconds: 36000)
        clock.advance(seconds: 2)

        let expiredResp = try decodeResponse(
            service.handleRequest(frameData: try TestFixtures.makeRequestFrame(method: "GetStatus"), caller: TestFixtures.cliCaller)
        )
        XCTAssertEqual((expiredResp["result"] as? [String: Any])?["session_state"] as? String, "expired")

        let signAfterExpiry = try decodeResponse(
            service.handleRequest(
                frameData: try TestFixtures.makeRequestFrame(
                    method: "SignProofBundle",
                    params: ["statement_input": TestFixtures.sampleStatementInput()]
                ),
                caller: TestFixtures.cliCaller
            )
        )
        XCTAssertEqual(signAfterExpiry["ok"] as? Bool, false)
        XCTAssertEqual((signAfterExpiry["error"] as? [String: Any])?["code"] as? String, "SEMEL_NOTARY_SESSION_LOCKED")
    }

    func testAuthErrorsHeadlessLockoutCancelAndNoSoftwareFallback() throws {
        let errorCases: [(NotaryError, String, Bool)] = [
            (NotaryError(code: .authUnavailable, message: "headless SSH", fallbackAllowed: true), "SEMEL_NOTARY_AUTH_UNAVAILABLE", true),
            (NotaryError(code: .authLockout, message: "biometry locked out", fallbackAllowed: true), "SEMEL_NOTARY_AUTH_LOCKOUT", true),
            (NotaryError(code: .authCancelled, message: "user cancelled", fallbackAllowed: true), "SEMEL_NOTARY_AUTH_CANCELLED", true)
        ]

        for (injected, wantCode, wantFallback) in errorCases {
            authProvider.nextError = injected
            let resp = try decodeResponse(
                service.handleRequest(frameData: try TestFixtures.makeRequestFrame(method: "UnlockSession"), caller: TestFixtures.cliCaller)
            )
            XCTAssertEqual(resp["ok"] as? Bool, false)
            let err = try XCTUnwrap(resp["error"] as? [String: Any])
            XCTAssertEqual(err["code"] as? String, wantCode)
            XCTAssertEqual(err["fallback_allowed"] as? Bool, wantFallback)
        }

        // Secure Enclave provisioning failure fails closed with fallback_allowed == false.
        authProvider.nextError = nil
        keyProvider.rootKey = nil
        try? FileManager.default.removeItem(at: tempDir.appendingPathComponent("notary-state.json"))
        keyProvider.failCreateRootWith = NotaryError(
            code: .simulatedKeyRejected,
            message: "Secure Enclave hardware unavailable",
            fallbackAllowed: false
        )
        let simResp = try decodeResponse(
            service.handleRequest(frameData: try TestFixtures.makeRequestFrame(method: "ExportIdentity"), caller: TestFixtures.cliCaller)
        )
        XCTAssertEqual(simResp["ok"] as? Bool, false)
        let simErr = try XCTUnwrap(simResp["error"] as? [String: Any])
        XCTAssertEqual(simErr["code"] as? String, "SEMEL_NOTARY_SIMULATED_KEY_REJECTED")
        XCTAssertEqual(simErr["fallback_allowed"] as? Bool, false)
    }

    func testRejectsNonZeroExitCodeExtraFieldsAndInvalidQuotes() throws {
        _ = service.handleRequest(frameData: try TestFixtures.makeRequestFrame(method: "UnlockSession"), caller: TestFixtures.cliCaller)

        // Non-zero exit code refused.
        let nonZeroResp = try decodeResponse(
            service.handleRequest(
                frameData: try TestFixtures.makeRequestFrame(
                    method: "SignProofBundle",
                    params: ["statement_input": TestFixtures.sampleStatementInput(exitCode: 1)]
                ),
                caller: TestFixtures.cliCaller
            )
        )
        XCTAssertEqual(nonZeroResp["ok"] as? Bool, false)
        XCTAssertEqual((nonZeroResp["error"] as? [String: Any])?["code"] as? String, "SEMEL_NOTARY_INVALID_REQUEST")

        // Extra unknown property in statement_input refused.
        var badStmt = TestFixtures.sampleStatementInput()
        badStmt["raw_bytes_to_sign"] = "deadbeef"
        let extraFieldResp = try decodeResponse(
            service.handleRequest(
                frameData: try TestFixtures.makeRequestFrame(method: "SignProofBundle", params: ["statement_input": badStmt]),
                caller: TestFixtures.cliCaller
            )
        )
        XCTAssertEqual(extraFieldResp["ok"] as? Bool, false)
        XCTAssertEqual((extraFieldResp["error"] as? [String: Any])?["code"] as? String, "SEMEL_NOTARY_INVALID_REQUEST")

        // Quote with device_enrollment + ci_spec_hash refused; tier1b_lease without ci_spec_hash refused.
        let nonceB64 = WireEncoding.encodeBase64(Data(repeating: 0x01, count: 16))
        let specHash = "sha256:" + String(repeating: "f", count: 64)

        let badEnroll = try decodeResponse(
            service.handleRequest(
                frameData: try TestFixtures.makeRequestFrame(
                    method: "SignHardwareQuote",
                    params: ["nonce_b64": nonceB64, "purpose": "device_enrollment", "ci_spec_hash": specHash]
                ),
                caller: TestFixtures.cliCaller
            )
        )
        XCTAssertEqual(badEnroll["ok"] as? Bool, false)
        XCTAssertEqual((badEnroll["error"] as? [String: Any])?["code"] as? String, "SEMEL_NOTARY_INVALID_REQUEST")

        let badLease = try decodeResponse(
            service.handleRequest(
                frameData: try TestFixtures.makeRequestFrame(
                    method: "SignHardwareQuote",
                    params: ["nonce_b64": nonceB64, "purpose": "tier1b_lease"]
                ),
                caller: TestFixtures.proxyCaller
            )
        )
        XCTAssertEqual(badLease["ok"] as? Bool, false)
        XCTAssertEqual((badLease["error"] as? [String: Any])?["code"] as? String, "SEMEL_NOTARY_INVALID_REQUEST")

        // Oversized frame > 65536 bytes refused.
        let oversized = Data(repeating: 0x20, count: NotaryConstants.maxMessageBytes + 1)
        let overResp = try decodeResponse(service.handleRequest(frameData: oversized, caller: TestFixtures.cliCaller))
        XCTAssertEqual(overResp["ok"] as? Bool, false)
        XCTAssertEqual((overResp["error"] as? [String: Any])?["code"] as? String, "SEMEL_NOTARY_INVALID_REQUEST")
    }

    func testDispatchLevelACLsEnvelopeStrictnessAndExportEdgeCases() throws {
        // 1. auto_provision: false when unprovisioned fails cleanly.
        let noAuto = try decodeResponse(
            service.handleRequest(
                frameData: try TestFixtures.makeRequestFrame(method: "ExportIdentity", params: ["auto_provision": false]),
                caller: TestFixtures.cliCaller
            )
        )
        XCTAssertEqual(noAuto["ok"] as? Bool, false)

        // 2. ExportIdentity idempotency and force_reprovision rotation.
        let exp1 = try decodeResponse(
            service.handleRequest(frameData: try TestFixtures.makeRequestFrame(method: "ExportIdentity"), caller: TestFixtures.cliCaller)
        )
        let exp2 = try decodeResponse(
            service.handleRequest(frameData: try TestFixtures.makeRequestFrame(method: "ExportIdentity"), caller: TestFixtures.cliCaller)
        )
        let dev1 = try XCTUnwrap((exp1["result"] as? [String: Any])?["device_id"] as? String)
        let dev2 = try XCTUnwrap((exp2["result"] as? [String: Any])?["device_id"] as? String)
        XCTAssertEqual(dev1, dev2)

        // Missing Keychain key with existing state file fails closed unless force_reprovision == true.
        keyProvider.rootKey = nil
        let missingKey = try decodeResponse(
            service.handleRequest(frameData: try TestFixtures.makeRequestFrame(method: "ExportIdentity"), caller: TestFixtures.cliCaller)
        )
        XCTAssertEqual(missingKey["ok"] as? Bool, false)

        let reprov = try decodeResponse(
            service.handleRequest(
                frameData: try TestFixtures.makeRequestFrame(method: "ExportIdentity", params: ["force_reprovision": true]),
                caller: TestFixtures.cliCaller
            )
        )
        XCTAssertEqual(reprov["ok"] as? Bool, true)
        let dev3 = try XCTUnwrap((reprov["result"] as? [String: Any])?["device_id"] as? String)
        XCTAssertNotEqual(dev1, dev3)

        // 3. Ephemeral session key failure fails closed with SEMEL_NOTARY_SIMULATED_KEY_REJECTED (fallback_allowed: false).
        keyProvider.failCreateSessionWith = NotaryError(code: .simulatedKeyRejected, message: "SE unavailable", fallbackAllowed: false)
        let failSession = try decodeResponse(
            service.handleRequest(frameData: try TestFixtures.makeRequestFrame(method: "UnlockSession"), caller: TestFixtures.cliCaller)
        )
        XCTAssertEqual(failSession["ok"] as? Bool, false)
        XCTAssertEqual((failSession["error"] as? [String: Any])?["code"] as? String, "SEMEL_NOTARY_SIMULATED_KEY_REJECTED")
        XCTAssertEqual((failSession["error"] as? [String: Any])?["fallback_allowed"] as? Bool, false)
        keyProvider.failCreateSessionWith = nil

        _ = service.handleRequest(frameData: try TestFixtures.makeRequestFrame(method: "UnlockSession"), caller: TestFixtures.cliCaller)

        // 4. Dispatch-level ACLs: cliCaller rejected on tier1b_lease (even before ci_spec_hash check), proxyCaller rejected on CLI-only RPCs.
        let nonceB64 = WireEncoding.encodeBase64(Data(repeating: 0x07, count: 16))
        let cliTier1B = try decodeResponse(
            service.handleRequest(
                frameData: try TestFixtures.makeRequestFrame(
                    method: "SignHardwareQuote",
                    params: ["nonce_b64": nonceB64, "purpose": "tier1b_lease"]
                ),
                caller: TestFixtures.cliCaller
            )
        )
        XCTAssertEqual(cliTier1B["ok"] as? Bool, false)
        XCTAssertEqual((cliTier1B["error"] as? [String: Any])?["code"] as? String, "SEMEL_NOTARY_UNAUTHORIZED_CALLER")

        for method in ["ExportIdentity", "UnlockSession", "LockSession", "SignProofBundle"] {
            let proxyDenied = try decodeResponse(
                service.handleRequest(frameData: try TestFixtures.makeRequestFrame(method: method), caller: TestFixtures.proxyCaller)
            )
            XCTAssertEqual(proxyDenied["ok"] as? Bool, false)
            XCTAssertEqual((proxyDenied["error"] as? [String: Any])?["code"] as? String, "SEMEL_NOTARY_UNAUTHORIZED_CALLER")
        }

        // 5. Explicit empty ci_spec_hash rejected on device_enrollment; finished < started rejected on SignProofBundle.
        let emptySpecHash = try decodeResponse(
            service.handleRequest(
                frameData: try TestFixtures.makeRequestFrame(
                    method: "SignHardwareQuote",
                    params: ["nonce_b64": nonceB64, "purpose": "device_enrollment", "ci_spec_hash": ""]
                ),
                caller: TestFixtures.cliCaller
            )
        )
        XCTAssertEqual(emptySpecHash["ok"] as? Bool, false)
        XCTAssertEqual((emptySpecHash["error"] as? [String: Any])?["code"] as? String, "SEMEL_NOTARY_INVALID_REQUEST")

        var badTimeStmt = TestFixtures.sampleStatementInput()
        badTimeStmt["execution_started_at"] = "2026-12-16T12:00:20Z"
        badTimeStmt["execution_finished_at"] = "2026-12-16T12:00:10Z"
        let reversedTimeResp = try decodeResponse(
            service.handleRequest(
                frameData: try TestFixtures.makeRequestFrame(method: "SignProofBundle", params: ["statement_input": badTimeStmt]),
                caller: TestFixtures.cliCaller
            )
        )
        XCTAssertEqual(reversedTimeResp["ok"] as? Bool, false)
        XCTAssertEqual((reversedTimeResp["error"] as? [String: Any])?["code"] as? String, "SEMEL_NOTARY_INVALID_REQUEST")

        // 6. Strict envelope checks: boolean/float protocol_version, missing/oversized request_id (not echoed), unknown params keys.
        let boolProto = Data(#"{"protocol_version":true,"request_id":"req_019b1234-5678-7000-8000-000000000001","method":"GetStatus","params":{}}"#.utf8)
        let boolResp = try decodeResponse(service.handleRequest(frameData: boolProto, caller: TestFixtures.cliCaller))
        XCTAssertEqual(boolResp["ok"] as? Bool, false)
        XCTAssertEqual((boolResp["error"] as? [String: Any])?["code"] as? String, "SEMEL_NOTARY_INVALID_REQUEST")

        let hugeReqID = String(repeating: "a", count: 5000)
        let badReqIDFrame = try JSONSerialization.data(withJSONObject: [
            "protocol_version": 1,
            "request_id": hugeReqID,
            "method": "GetStatus",
            "params": [:]
        ])
        let badReqIDRespData = service.handleRequest(frameData: badReqIDFrame, caller: TestFixtures.cliCaller)
        XCTAssertLessThan(badReqIDRespData.count, 1024)
        let badReqIDResp = try decodeResponse(badReqIDRespData)
        XCTAssertEqual(badReqIDResp["ok"] as? Bool, false)
        XCTAssertNotEqual(badReqIDResp["request_id"] as? String, hugeReqID)

        let unknownGetStatusParam = try decodeResponse(
            service.handleRequest(
                frameData: try TestFixtures.makeRequestFrame(method: "GetStatus", params: ["extra": 1]),
                caller: TestFixtures.cliCaller
            )
        )
        XCTAssertEqual(unknownGetStatusParam["ok"] as? Bool, false)
        XCTAssertEqual((unknownGetStatusParam["error"] as? [String: Any])?["code"] as? String, "SEMEL_NOTARY_INVALID_REQUEST")

        // 7. Wall clock stepping backwards before issuedAt expires active session immediately.
        clock.rollbackWallClockOnly(seconds: 60)
        let rolledBackStatus = try decodeResponse(
            service.handleRequest(frameData: try TestFixtures.makeRequestFrame(method: "GetStatus"), caller: TestFixtures.cliCaller)
        )
        XCTAssertEqual((rolledBackStatus["result"] as? [String: Any])?["session_state"] as? String, "expired")
    }

    func testExportVectorsForCrossLanguageVerification() throws {
        // Export identity, unlock delegated session, seal Proof Bundle, and sign both quote purposes.
        let exportResp = try decodeResponse(
            service.handleRequest(frameData: try TestFixtures.makeRequestFrame(method: "ExportIdentity"), caller: TestFixtures.cliCaller)
        )
        XCTAssertEqual(exportResp["ok"] as? Bool, true)
        let exportRes = try XCTUnwrap(exportResp["result"] as? [String: Any])
        let rootPEM = try XCTUnwrap(exportRes["root_public_key_pem"] as? String)
        let deviceID = try XCTUnwrap(exportRes["device_id"] as? String)

        authProvider.nextMethod = .touchID
        let unlockResp = try decodeResponse(
            service.handleRequest(frameData: try TestFixtures.makeRequestFrame(method: "UnlockSession"), caller: TestFixtures.cliCaller)
        )
        XCTAssertEqual(unlockResp["ok"] as? Bool, true)

        let signResp = try decodeResponse(
            service.handleRequest(
                frameData: try TestFixtures.makeRequestFrame(
                    method: "SignProofBundle",
                    params: ["statement_input": TestFixtures.sampleStatementInput()]
                ),
                caller: TestFixtures.cliCaller
            )
        )
        XCTAssertEqual(signResp["ok"] as? Bool, true)
        let signRes = try XCTUnwrap(signResp["result"] as? [String: Any])
        let proofBundle = try XCTUnwrap(signRes["dsse_envelope"] as? [String: Any])

        let nonceB64 = WireEncoding.encodeBase64(Data(repeating: 0x5a, count: 32))
        let enrollResp = try decodeResponse(
            service.handleRequest(
                frameData: try TestFixtures.makeRequestFrame(
                    method: "SignHardwareQuote",
                    params: ["nonce_b64": nonceB64, "purpose": "device_enrollment"]
                ),
                caller: TestFixtures.cliCaller
            )
        )
        XCTAssertEqual(enrollResp["ok"] as? Bool, true)
        let enrollQuote = try XCTUnwrap(enrollResp["result"] as? [String: Any])

        let specHash = "sha256:" + String(repeating: "e", count: 64)
        let leaseResp = try decodeResponse(
            service.handleRequest(
                frameData: try TestFixtures.makeRequestFrame(
                    method: "SignHardwareQuote",
                    params: ["nonce_b64": nonceB64, "purpose": "tier1b_lease", "ci_spec_hash": specHash]
                ),
                caller: TestFixtures.proxyCaller
            )
        )
        XCTAssertEqual(leaseResp["ok"] as? Bool, true)
        let leaseQuote = try XCTUnwrap(leaseResp["result"] as? [String: Any])

        let vectorObj: [String: Any] = [
            "device_id": deviceID,
            "root_public_key_pem": rootPEM,
            "now": WireEncoding.formatRFC3339UTC(clock.now()),
            "nonce_b64": nonceB64,
            "ci_spec_hash": specHash,
            "proof_bundle": proofBundle,
            "enrollment_quote": enrollQuote,
            "lease_quote": leaseQuote
        ]
        let vectorData = try JSONSerialization.data(withJSONObject: vectorObj, options: [.sortedKeys])
        XCTAssertGreaterThan(vectorData.count, 100)

        if let outPath = ProcessInfo.processInfo.environment["SEMEL_SWIFT_VECTOR_OUT"], !outPath.isEmpty {
            let outURL = URL(fileURLWithPath: outPath)
            try vectorData.write(to: outURL, options: .atomic)
        }
    }

    func testNullSpecHashBrokenKeyStatusAndCorruptStateReprovision() throws {
        // Provision and unlock first.
        _ = service.handleRequest(frameData: try TestFixtures.makeRequestFrame(method: "ExportIdentity"), caller: TestFixtures.cliCaller)
        _ = service.handleRequest(frameData: try TestFixtures.makeRequestFrame(method: "UnlockSession"), caller: TestFixtures.cliCaller)

        // Explicit null ci_spec_hash on device_enrollment must be rejected with non-fallback INVALID_REQUEST.
        let nonceB64 = WireEncoding.encodeBase64(Data(repeating: 0x22, count: 32))
        let nullQuoteFrame = Data(#"{"protocol_version":1,"request_id":"\#(WireEncoding.newPrefixedUUIDv7(prefix: "req_"))","method":"SignHardwareQuote","params":{"nonce_b64":"\#(nonceB64)","purpose":"device_enrollment","ci_spec_hash":null}}"#.utf8)
        let nullResp = try decodeResponse(service.handleRequest(frameData: nullQuoteFrame, caller: TestFixtures.cliCaller))
        XCTAssertEqual(nullResp["ok"] as? Bool, false)
        let nullErr = try XCTUnwrap(nullResp["error"] as? [String: Any])
        XCTAssertEqual(nullErr["code"] as? String, NotaryErrorCode.invalidRequest.rawValue)
        XCTAssertEqual(nullErr["fallback_allowed"] as? Bool, false)

        // Missing Keychain root key with existing state file reports session_state == "error".
        let freshKeyProvider = TestHardwareKeyProvider()
        let brokenManager = SessionManager(
            keyProvider: freshKeyProvider,
            authProvider: authProvider,
            stateStore: stateStore,
            clock: clock
        )
        let brokenService = NotaryService(sessionManager: brokenManager, clock: clock)
        let statusResp = try decodeResponse(
            brokenService.handleRequest(frameData: try TestFixtures.makeRequestFrame(method: "GetStatus"), caller: TestFixtures.cliCaller)
        )
        XCTAssertEqual(statusResp["ok"] as? Bool, true)
        let statusRes = try XCTUnwrap(statusResp["result"] as? [String: Any])
        XCTAssertEqual(statusRes["session_state"] as? String, "error")
        XCTAssertEqual(statusRes["key_provisioned"] as? Bool, false)

        // Corrupt notary-state.json recovers cleanly via force_reprovision: true.
        let stateURL = tempDir.appendingPathComponent("notary-state.json")
        try Data(#"{"schema_version":1,"device_id":"corrupt"}"#.utf8).write(to: stateURL, options: .atomic)
        let reprovResp = try decodeResponse(
            brokenService.handleRequest(
                frameData: try TestFixtures.makeRequestFrame(method: "ExportIdentity", params: ["force_reprovision": true]),
                caller: TestFixtures.cliCaller
            )
        )
        XCTAssertEqual(reprovResp["ok"] as? Bool, true)
        let reprovRes = try XCTUnwrap(reprovResp["result"] as? [String: Any])
        XCTAssertTrue(WireEncoding.isValidPrefixedUUIDv7(try XCTUnwrap(reprovRes["device_id"] as? String), prefix: "dev_"))
    }
}
