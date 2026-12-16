import Foundation

/// Dispatches framed NotaryRPC v1 JSON requests after peer authentication and ACL enforcement.
public final class NotaryService: Sendable {
    private let sessionManager: SessionManager
    private let clock: any NotaryClock

    private static let allowedRequestKeys: Set<String> = [
        "protocol_version",
        "request_id",
        "method",
        "params"
    ]

    private static let allowedParamsKeys: [NotaryMethod: Set<String>] = [
        .getStatus: [],
        .exportIdentity: ["auto_provision", "force_reprovision"],
        .unlockSession: ["ttl_seconds", "reason"],
        .lockSession: [],
        .signProofBundle: ["statement_input"],
        .signHardwareQuote: ["nonce_b64", "purpose", "ci_spec_hash", "pcr_selection"]
    ]

    public init(sessionManager: SessionManager, clock: any NotaryClock = SystemClock()) {
        self.sessionManager = sessionManager
        self.clock = clock
    }

    /// Processes a single UTF-8 JSON NotaryRPC v1 request frame from an already code-signature-verified caller
    /// and returns a UTF-8 JSON response frame guaranteed to fit within 65536 bytes.
    public func handleRequest(frameData: Data, caller: VerifiedCaller) -> Data {
        var requestID = WireEncoding.newPrefixedUUIDv7(prefix: "req_", now: clock.now())

        do {
            guard !frameData.isEmpty && frameData.count <= NotaryConstants.maxMessageBytes else {
                throw NotaryError(
                    code: .invalidRequest,
                    message: "request frame size \(frameData.count) is outside allowed range [1, \(NotaryConstants.maxMessageBytes)]",
                    fallbackAllowed: false
                )
            }

            guard let rawObj = try JSONSerialization.jsonObject(with: frameData) as? [String: Any] else {
                throw NotaryError(code: .invalidRequest, message: "request payload must be a JSON object", fallbackAllowed: false)
            }

            // Reflect incoming request_id only if it is a valid bounded req_<uuidv7> string.
            if let incomingReqID = rawObj["request_id"] as? String,
               WireEncoding.isValidPrefixedUUIDv7(incomingReqID, prefix: "req_") {
                requestID = incomingReqID
            }

            // Enforce additionalProperties: false on the outer request envelope.
            let unknownTopKeys = Set(rawObj.keys).subtracting(Self.allowedRequestKeys)
            guard unknownTopKeys.isEmpty else {
                throw NotaryError(
                    code: .invalidRequest,
                    message: "unexpected fields in request envelope: \(unknownTopKeys.sorted().joined(separator: ", "))",
                    fallbackAllowed: false
                )
            }

            guard let incomingReqID = rawObj["request_id"] as? String,
                  WireEncoding.isValidPrefixedUUIDv7(incomingReqID, prefix: "req_") else {
                throw NotaryError(
                    code: .invalidRequest,
                    message: "missing or invalid request_id (expected hyphenated req_<uuidv7>)",
                    fallbackAllowed: false
                )
            }

            guard Self.isExactProtocolVersionOne(rawObj["protocol_version"]) else {
                throw NotaryError(
                    code: .invalidRequest,
                    message: "unsupported or missing protocol_version (expected integer \(NotaryConstants.protocolVersion))",
                    fallbackAllowed: false
                )
            }

            guard let methodRaw = rawObj["method"] as? String, let method = NotaryMethod(rawValue: methodRaw) else {
                throw NotaryError(
                    code: .invalidRequest,
                    message: "unknown or missing NotaryRPC method",
                    fallbackAllowed: false
                )
            }

            guard let paramsObj = rawObj["params"] as? [String: Any] else {
                throw NotaryError(
                    code: .invalidRequest,
                    message: "missing or non-object params in request envelope",
                    fallbackAllowed: false
                )
            }

            // Enforce method-level caller ACL before inspecting parameters.
            try PeerPolicy.authorize(caller: caller, method: method, quotePurpose: nil)

            // Enforce additionalProperties: false on method params across all 6 RPCs.
            let allowedKeys = Self.allowedParamsKeys[method] ?? []
            let unknownParamKeys = Set(paramsObj.keys).subtracting(allowedKeys)
            guard unknownParamKeys.isEmpty else {
                throw NotaryError(
                    code: .invalidRequest,
                    message: "unexpected fields in \(method.rawValue) params: \(unknownParamKeys.sorted().joined(separator: ", "))",
                    fallbackAllowed: false
                )
            }

            let paramsData = try JSONSerialization.data(withJSONObject: paramsObj, options: [])

            let resultData = try dispatch(
                method: method,
                paramsObj: paramsObj,
                paramsData: paramsData,
                caller: caller
            )
            return encodeSuccessResponse(requestID: requestID, resultData: resultData)
        } catch let err as NotaryError {
            return encodeErrorResponse(requestID: requestID, error: err)
        } catch {
            let wrapped = NotaryError(
                code: .invalidRequest,
                message: "notary request failed: \(error.localizedDescription)",
                fallbackAllowed: false
            )
            return encodeErrorResponse(requestID: requestID, error: wrapped)
        }
    }

    private static func isExactProtocolVersionOne(_ value: Any?) -> Bool {
        guard let num = value as? NSNumber else {
            return false
        }
        // Reject JSON booleans (`true` bridges to NSNumber 1 in Foundation).
        if CFGetTypeID(num) == CFBooleanGetTypeID() {
            return false
        }
        let d = num.doubleValue
        guard d.isFinite && d.rounded(.towardZero) == d else {
            return false
        }
        return num.intValue == NotaryConstants.protocolVersion
    }

    /// Convenience helper encoding an unauthorized-caller error response when per-message peer verification fails.
    public func unauthorizedResponse(error: NotaryError, requestID: String? = nil) -> Data {
        let reqID = requestID ?? WireEncoding.newPrefixedUUIDv7(prefix: "req_", now: clock.now())
        return encodeErrorResponse(requestID: reqID, error: error)
    }

    // MARK: - Method Dispatch

    private func dispatch(
        method: NotaryMethod,
        paramsObj: [String: Any],
        paramsData: Data,
        caller: VerifiedCaller
    ) throws -> Data {
        let encoder = WireEncoding.makeJSONEncoder(sortedKeys: true)
        let decoder = JSONDecoder()

        switch method {
        case .getStatus:
            let res = try sessionManager.status()
            return try encoder.encode(res)

        case .exportIdentity:
            let params = try decodeStrict(ExportIdentityParams.self, from: paramsData, decoder: decoder)
            let res = try sessionManager.exportIdentity(params: params)
            return try encoder.encode(res)

        case .unlockSession:
            let params = try decodeStrict(UnlockSessionParams.self, from: paramsData, decoder: decoder)
            let res = try sessionManager.unlock(params: params)
            return try encoder.encode(res)

        case .lockSession:
            let res = sessionManager.lockSession()
            return try encoder.encode(res)

        case .signProofBundle:
            guard let stmtDict = paramsObj["statement_input"] as? [String: Any] else {
                throw NotaryError(code: .invalidRequest, message: "SignProofBundle requires exact statement_input object", fallbackAllowed: false)
            }
            let unknownStmtKeys = Set(stmtDict.keys).subtracting(DSSEBuilder.allowedStatementInputKeys)
            guard unknownStmtKeys.isEmpty else {
                throw NotaryError(
                    code: .invalidRequest,
                    message: "unexpected fields in statement_input: \(unknownStmtKeys.sorted().joined(separator: ", "))",
                    fallbackAllowed: false
                )
            }

            let params = try decodeStrict(SignProofBundleParams.self, from: paramsData, decoder: decoder)
            try DSSEBuilder.validate(params.statementInput)

            let startNs = clock.monotonicUptimeNanoseconds()
            let session = try sessionManager.acquireActiveSession()
            let envelope = try DSSEBuilder.seal(input: params.statementInput, session: session, now: clock.now())
            let nowNs = clock.monotonicUptimeNanoseconds()
            let signingMs = nowNs >= startNs ? Int64((nowNs - startNs) / 1_000_000) : 0

            let res = SignProofBundleResult(
                dsseEnvelope: envelope,
                signingDurationMs: signingMs,
                sessionReused: session.reused
            )
            return try encoder.encode(res)

        case .signHardwareQuote:
            // Enforce purpose-specific caller ACL before validating params when purpose is recognized.
            if let purposeStr = paramsObj["purpose"] as? String,
               let recognizedPurpose = QuotePurpose(rawValue: purposeStr) {
                try PeerPolicy.authorize(caller: caller, method: .signHardwareQuote, quotePurpose: recognizedPurpose)
                if recognizedPurpose == .deviceEnrollment && paramsObj["ci_spec_hash"] != nil {
                    throw NotaryError(
                        code: .invalidRequest,
                        message: "ci_spec_hash must be omitted when purpose is device_enrollment",
                        fallbackAllowed: false
                    )
                }
            }

            let params = try decodeStrict(SignHardwareQuoteParams.self, from: paramsData, decoder: decoder)
            let purpose = try QuoteBuilder.validate(params)
            try PeerPolicy.authorize(caller: caller, method: .signHardwareQuote, quotePurpose: purpose)

            let session = try sessionManager.acquireActiveSession()
            let res = try QuoteBuilder.sign(params: params, purpose: purpose, session: session, now: clock.now())
            return try encoder.encode(res)
        }
    }

    private func decodeStrict<T: Decodable>(_ type: T.Type, from data: Data, decoder: JSONDecoder) throws -> T {
        do {
            return try decoder.decode(type, from: data)
        } catch {
            throw NotaryError(
                code: .invalidRequest,
                message: "invalid method parameters: \(error.localizedDescription)",
                fallbackAllowed: false
            )
        }
    }

    private func encodeSuccessResponse(requestID: String, resultData: Data) -> Data {
        guard let resultStr = String(data: resultData, encoding: .utf8) else {
            return encodeErrorResponse(
                requestID: requestID,
                error: NotaryError(code: .invalidRequest, message: "failed to encode UTF-8 result", fallbackAllowed: false)
            )
        }
        let escapedReqID = jsonStringLiteral(requestID)
        let json = #"{"protocol_version":\#(NotaryConstants.protocolVersion),"request_id":\#(escapedReqID),"ok":true,"result":\#(resultStr)}"#
        let data = Data(json.utf8)
        if data.count > NotaryConstants.maxMessageBytes {
            return encodeErrorResponse(
                requestID: requestID,
                error: NotaryError(
                    code: .invalidRequest,
                    message: "response size \(data.count) exceeds \(NotaryConstants.maxMessageBytes)-byte IPC limit",
                    fallbackAllowed: false
                )
            )
        }
        return data
    }

    private func encodeErrorResponse(requestID: String, error: NotaryError) -> Data {
        struct ErrorResponseEnvelope: Encodable {
            let protocolVersion: Int
            let requestID: String
            let ok: Bool
            let error: RPCErrorEnvelope
            enum CodingKeys: String, CodingKey {
                case protocolVersion = "protocol_version"
                case requestID = "request_id"
                case ok
                case error
            }
        }
        let env = ErrorResponseEnvelope(
            protocolVersion: NotaryConstants.protocolVersion,
            requestID: requestID,
            ok: false,
            error: error.toEnvelope(requestID: requestID)
        )
        let encoder = WireEncoding.makeJSONEncoder(sortedKeys: true)
        if let data = try? encoder.encode(env) {
            return data
        }
        let fallback = #"{"protocol_version":1,"request_id":\#(jsonStringLiteral(requestID)),"ok":false,"error":{"code":"SEMEL_NOTARY_INVALID_REQUEST","message":"internal error encoding response","fallback_allowed":false,"request_id":\#(jsonStringLiteral(requestID))}}"#
        return Data(fallback.utf8)
    }

    private func jsonStringLiteral(_ value: String) -> String {
        if let encoded = try? JSONEncoder().encode(value), let str = String(data: encoded, encoding: .utf8) {
            return str
        }
        return "\"\""
    }
}
