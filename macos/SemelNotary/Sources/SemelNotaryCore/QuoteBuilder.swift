import Foundation

/// Builds and signs `semel.se.quote.v1` freshness-nonce hardware quotes using the active
/// delegated Secure Enclave session key without triggering interactive re-authentication.
public enum QuoteBuilder {
    public static func validate(_ params: SignHardwareQuoteParams) throws -> QuotePurpose {
        let nonceBytes = try WireEncoding.decodeBase64Strict(params.nonceB64)
        guard nonceBytes.count >= 16 && nonceBytes.count <= 64 else {
            throw invalid("decoded nonce length \(nonceBytes.count) must be between 16 and 64 bytes")
        }

        guard let purpose = QuotePurpose(rawValue: params.purpose) else {
            throw invalid("unsupported quote purpose \(params.purpose)")
        }

        switch purpose {
        case .deviceEnrollment:
            if params.ciSpecHash != nil {
                throw invalid("ci_spec_hash must be omitted when purpose is device_enrollment")
            }
        case .tier1bLease:
            guard let hash = params.ciSpecHash, WireEncoding.isValidSHA256Prefixed(hash) else {
                throw invalid("ci_spec_hash matching sha256:<64-lowercase-hex> is required when purpose is tier1b_lease")
            }
        }

        if let pcrs = params.pcrSelection {
            for idx in pcrs {
                guard idx >= 0 && idx <= 23 else {
                    throw invalid("PCR index \(idx) is outside allowed range [0, 23]")
                }
            }
        }
        return purpose
    }

    public static func sign(
        params: SignHardwareQuoteParams,
        purpose: QuotePurpose,
        session: ActiveDelegatedSession,
        now: Date
    ) throws -> SignHardwareQuoteResult {
        guard session.issuedAt <= now && now <= session.expiresAt else {
            throw NotaryError(
                code: .sessionLocked,
                message: "delegated hardware session is outside its valid signing window",
                remediation: "Run `semel unlock` to mint a fresh delegated hardware session.",
                fallbackAllowed: true,
                retryable: true
            )
        }
        let issuedAtStr = WireEncoding.formatRFC3339UTC(now)
        let ciHash = (purpose == .tier1bLease) ? params.ciSpecHash : nil

        let payload = MacOSSEQuotePayload(
            domain: NotaryConstants.macOSQuoteDomainV1,
            deviceID: session.state.deviceID,
            nonceB64: params.nonceB64,
            purpose: purpose.rawValue,
            ciSpecHash: ciHash,
            issuedAt: issuedAtStr
        )

        let payloadBytes = try WireEncoding.makeJSONEncoder(sortedKeys: true).encode(payload)
        let sigDER = try session.sessionKey.sign(message: payloadBytes, authToken: nil)

        return SignHardwareQuoteResult(
            quoteVersion: NotaryConstants.quoteVersion1,
            hardwareBackend: .appleSecureEnclave,
            deviceID: session.state.deviceID,
            nonceB64: params.nonceB64,
            purpose: purpose.rawValue,
            ciSpecHash: ciHash,
            issuedAt: issuedAtStr,
            quotePayloadB64: WireEncoding.encodeBase64(payloadBytes),
            signatureB64: WireEncoding.encodeBase64(sigDER),
            keyAlgorithm: NotaryConstants.keyAlgorithmES256,
            signerPublicKeyPEM: session.delegation.sessionPublicKeyPEM,
            sessionDelegation: session.delegation
        )
    }

    private static func invalid(_ message: String) -> NotaryError {
        NotaryError(code: .invalidRequest, message: message, fallbackAllowed: false)
    }
}
