import Foundation
import LocalAuthentication
import Security
import SemelNotaryCore

/// Wraps an already-evaluated `LAContext` so the Secure Enclave root key can sign
/// the delegation payload using the single interactive authentication session.
final class LAContextToken: AuthSessionToken, @unchecked Sendable {
    let context: LAContext

    init(context: LAContext) {
        self.context = context
    }

    func invalidate() {
        context.invalidate()
    }
}

/// Hardware-resident Secure Enclave ECDSA P-256 signing key (permanent root or ephemeral session).
final class SecureEnclaveKey: HardwareSigningKey, @unchecked Sendable {
    let publicKeySPKIDER: Data
    let publicKeyPEM: String
    let fingerprintSHA256: String

    private let secKey: SecKey
    private let isPermanentRoot: Bool
    private let keyLabel: String

    init(secKey: SecKey, isPermanentRoot: Bool, keyLabel: String) throws {
        // Verify the key is genuinely backed by the Secure Enclave token (never a software key).
        guard let attrs = SecKeyCopyAttributes(secKey) as? [CFString: Any],
              let tokenID = attrs[kSecAttrTokenID] as? String,
              tokenID == (kSecAttrTokenIDSecureEnclave as String) else {
            throw NotaryError(
                code: .simulatedKeyRejected,
                message: "refusing to use a signing key that is not backed by the macOS Secure Enclave",
                remediation: "Ensure SemelNotary.app is running on Apple Silicon / T2 hardware with Secure Enclave enabled.",
                fallbackAllowed: false
            )
        }

        guard let pubKey = SecKeyCopyPublicKey(secKey) else {
            throw NotaryError(
                code: .simulatedKeyRejected,
                message: "failed to derive public key from Secure Enclave private key",
                fallbackAllowed: false
            )
        }

        var cfErr: Unmanaged<CFError>?
        guard let rawPub = SecKeyCopyExternalRepresentation(pubKey, &cfErr) as Data? else {
            let reason = cfErr?.takeRetainedValue().localizedDescription ?? "unknown error"
            throw NotaryError(
                code: .simulatedKeyRejected,
                message: "failed to export Secure Enclave public key representation: \(reason)",
                fallbackAllowed: false
            )
        }

        let spkiDER = try WireEncoding.spkiDERFromP256X963(rawPub)
        self.secKey = secKey
        self.isPermanentRoot = isPermanentRoot
        self.keyLabel = keyLabel
        self.publicKeySPKIDER = spkiDER
        self.publicKeyPEM = WireEncoding.spkiPEM(fromSPKIDER: spkiDER)
        self.fingerprintSHA256 = WireEncoding.spkiFingerprintSHA256(spkiDER)
    }

    func sign(message: Data, authToken: (any AuthSessionToken)?) throws -> Data {
        let signingKey: SecKey
        if isPermanentRoot {
            guard let laToken = authToken as? LAContextToken else {
                throw NotaryError(
                    code: .authUnavailable,
                    message: "permanent Secure Enclave root signing requires an authenticated LAContext",
                    remediation: "Run `semel unlock` from an interactive macOS desktop session and retry.",
                    fallbackAllowed: true
                )
            }
            // Bind the authenticated LAContext to the permanent root key lookup so signing
            // reuses the completed Touch ID / login-password prompt without prompting twice.
            guard let boundKey = try Self.loadRootSecKey(label: keyLabel, authContext: laToken.context) else {
                throw NotaryError(
                    code: .simulatedKeyRejected,
                    message: "Secure Enclave root key could not be loaded from Data Protection Keychain",
                    remediation: "Re-provision the hardware identity with `semel identity export --force-reprovision`.",
                    fallbackAllowed: false
                )
            }
            let boundWrapper = try SecureEnclaveKey(secKey: boundKey, isPermanentRoot: true, keyLabel: keyLabel)
            guard boundWrapper.fingerprintSHA256 == self.fingerprintSHA256 else {
                throw NotaryError(
                    code: .sessionLocked,
                    message: "Secure Enclave root key changed concurrently before signing",
                    remediation: "Retry `semel unlock` to mint a fresh delegated session under the active root key.",
                    fallbackAllowed: true,
                    retryable: true
                )
            }
            signingKey = boundKey
        } else {
            signingKey = secKey
        }

        var cfErr: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(
            signingKey,
            .ecdsaSignatureMessageX962SHA256,
            message as CFData,
            &cfErr
        ) as Data? else {
            let err = cfErr?.takeRetainedValue()
            let nsErr = err as Error? as NSError?
            if let nsErr, nsErr.domain == LAErrorDomain {
                throw LocalAuthProvider.mapLAError(nsErr)
            }
            let code = nsErr?.code ?? 0
            if code == Int(errSecUserCanceled) {
                throw NotaryError(
                    code: .authCancelled,
                    message: "user cancelled Secure Enclave root signing authorization",
                    remediation: "Retry `semel unlock` and approve the macOS authentication prompt.",
                    fallbackAllowed: true,
                    retryable: true
                )
            }
            if code == Int(errSecAuthFailed) || code == Int(errSecInteractionNotAllowed) {
                throw NotaryError(
                    code: .authUnavailable,
                    message: "Secure Enclave signing requires an interactive desktop session: \(err?.localizedDescription ?? "interaction not allowed")",
                    remediation: "Run `semel unlock` from an interactive macOS desktop session (not headless SSH).",
                    fallbackAllowed: true
                )
            }
            throw NotaryError(
                code: .simulatedKeyRejected,
                message: "Secure Enclave ECDSA signing failed: \(err?.localizedDescription ?? "unknown Security error")",
                fallbackAllowed: false
            )
        }
        return signature
    }

    static func loadRootSecKey(label: String, authContext: LAContext?) throws -> SecKey? {
        var query: [CFString: Any] = [
            kSecClass: kSecClassKey,
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass: kSecAttrKeyClassPrivate,
            kSecAttrLabel: label,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
            kSecUseDataProtectionKeychain: true,
            kSecMatchLimit: kSecMatchLimitOne,
            kSecReturnRef: true
        ]
        if let authContext {
            query[kSecUseAuthenticationContext] = authContext
        }

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess, let keyRef = item else {
            throw NotaryError(
                code: .simulatedKeyRejected,
                message: "failed to query Secure Enclave root key from Data Protection Keychain (OSStatus \(status))",
                remediation: "Ensure SemelNotary.app is signed with a valid Developer ID provisioning profile and keychain-access-groups entitlement.",
                fallbackAllowed: false
            )
        }
        // CoreFoundationSecKey bridge: SecItemCopyMatching with kSecClassKey + kSecReturnRef yields SecKey.
        return (keyRef as! SecKey)
    }
}

/// Production macOS Secure Enclave key provider.
/// Never falls back to software keys and never writes private key material to disk.
final class SecureEnclaveProvider: HardwareKeyProvider, Sendable {
    private let rootKeyLabel: String

    init(rootKeyLabel: String = NotaryConstants.rootKeyLabel) {
        self.rootKeyLabel = rootKeyLabel
    }

    func loadRootKey() throws -> (any HardwareSigningKey)? {
        guard let secKey = try SecureEnclaveKey.loadRootSecKey(label: rootKeyLabel, authContext: nil) else {
            return nil
        }
        return try SecureEnclaveKey(secKey: secKey, isPermanentRoot: true, keyLabel: rootKeyLabel)
    }

    func createRootKey(replaceExisting: Bool) throws -> any HardwareSigningKey {
        if replaceExisting {
            let deleteQuery: [CFString: Any] = [
                kSecClass: kSecClassKey,
                kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
                kSecAttrKeyClass: kSecAttrKeyClassPrivate,
                kSecAttrLabel: rootKeyLabel,
                kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
                kSecUseDataProtectionKeychain: true
            ]
            let delStatus = SecItemDelete(deleteQuery as CFDictionary)
            if delStatus != errSecSuccess && delStatus != errSecItemNotFound {
                throw NotaryError(
                    code: .simulatedKeyRejected,
                    message: "failed to remove previous Secure Enclave root key (OSStatus \(delStatus))",
                    fallbackAllowed: false
                )
            }
        }

        var accessErr: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            [.privateKeyUsage, .userPresence],
            &accessErr
        ) else {
            let reason = accessErr?.takeRetainedValue().localizedDescription ?? "unknown error"
            throw NotaryError(
                code: .simulatedKeyRejected,
                message: "failed to create Secure Enclave root key access control: \(reason)",
                fallbackAllowed: false
            )
        }

        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits: 256,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
            kSecUseDataProtectionKeychain: true,
            kSecPrivateKeyAttrs: [
                kSecAttrIsPermanent: true,
                kSecAttrLabel: rootKeyLabel,
                kSecAttrAccessControl: accessControl
            ] as [CFString: Any]
        ]

        var cfErr: Unmanaged<CFError>?
        guard let secKey = SecKeyCreateRandomKey(attributes as CFDictionary, &cfErr) else {
            let reason = cfErr?.takeRetainedValue().localizedDescription ?? "Secure Enclave unavailable"
            throw NotaryError(
                code: .simulatedKeyRejected,
                message: "failed to provision permanent Secure Enclave root P-256 key (software fallback is prohibited): \(reason)",
                remediation: "Confirm SemelNotary.app is signed with Contents/embedded.provisionprofile and keychain-access-groups on a Secure Enclave Mac.",
                fallbackAllowed: false
            )
        }

        return try SecureEnclaveKey(secKey: secKey, isPermanentRoot: true, keyLabel: rootKeyLabel)
    }

    func createEphemeralSessionKey() throws -> any HardwareSigningKey {
        var accessErr: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage],
            &accessErr
        ) else {
            let reason = accessErr?.takeRetainedValue().localizedDescription ?? "unknown error"
            throw NotaryError(
                code: .simulatedKeyRejected,
                message: "failed to create Secure Enclave ephemeral session key access control: \(reason)",
                fallbackAllowed: false
            )
        }

        // Ephemeral Secure Enclave key: kSecAttrIsPermanent = false keeps the key strictly in RAM/SE hardware.
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits: 256,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs: [
                kSecAttrIsPermanent: false,
                kSecAttrAccessControl: accessControl
            ] as [CFString: Any]
        ]

        var cfErr: Unmanaged<CFError>?
        guard let secKey = SecKeyCreateRandomKey(attributes as CFDictionary, &cfErr) else {
            let reason = cfErr?.takeRetainedValue().localizedDescription ?? "Secure Enclave unavailable"
            throw NotaryError(
                code: .simulatedKeyRejected,
                message: "failed to mint ephemeral Secure Enclave session P-256 key (software fallback is prohibited): \(reason)",
                remediation: "Verify Secure Enclave hardware availability; Semel never falls back to software signing keys.",
                fallbackAllowed: false
            )
        }

        return try SecureEnclaveKey(secKey: secKey, isPermanentRoot: false, keyLabel: "")
    }
}
