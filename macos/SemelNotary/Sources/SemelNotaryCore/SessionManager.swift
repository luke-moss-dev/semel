import Foundation

/// Active in-memory delegated macOS Secure Enclave session. Never persisted to disk.
public struct ActiveDelegatedSession: Sendable {
    public let state: NotaryState
    public let sessionID: String
    public let sessionKey: any HardwareSigningKey
    public let delegation: AppleSEDelegation
    public let issuedAt: Date
    public let expiresAt: Date
    public let monotonicExpiryUptimeNs: UInt64
    public let authMethod: AuthMethod
    public let reused: Bool
}

/// Manages the macOS Secure Enclave root identity lifecycle and ephemeral 1–8h delegated sessions.
public final class SessionManager: @unchecked Sendable {
    private struct StoredSession {
        let state: NotaryState
        let sessionID: String
        let sessionKey: any HardwareSigningKey
        let delegation: AppleSEDelegation
        let issuedAt: Date
        let expiresAt: Date
        let monotonicExpiryUptimeNs: UInt64
        let authMethod: AuthMethod
        var signCount: Int
    }

    private let keyProvider: any HardwareKeyProvider
    private let authProvider: any UserAuthProvider
    private let stateStore: NotaryStateStore
    private let clock: any NotaryClock
    private let lock = NSLock()
    private let unlockLock = NSLock()

    private var activeSession: StoredSession?
    private var lastSessionExpired: Bool = false

    public init(
        keyProvider: any HardwareKeyProvider,
        authProvider: any UserAuthProvider,
        stateStore: NotaryStateStore,
        clock: any NotaryClock = SystemClock()
    ) {
        self.keyProvider = keyProvider
        self.authProvider = authProvider
        self.stateStore = stateStore
        self.clock = clock
    }

    public func status() throws -> GetStatusResult {
        lock.lock()
        defer { lock.unlock() }

        pruneIfExpiredLocked()

        guard let state = try stateStore.load() else {
            return GetStatusResult(
                platform: "darwin",
                hardwareBackend: .appleSecureEnclave,
                deviceID: "",
                keyProvisioned: false,
                sessionState: .unprovisioned,
                sessionID: nil,
                sessionExpiresAt: nil,
                authMethod: AuthMethod.none,
                simulated: false
            )
        }

        guard let rootKey = try keyProvider.loadRootKey(),
              rootKey.fingerprintSHA256 == state.rootKeyFingerprint else {
            return GetStatusResult(
                platform: "darwin",
                hardwareBackend: .appleSecureEnclave,
                deviceID: state.deviceID,
                keyProvisioned: false,
                sessionState: .error,
                sessionID: nil,
                sessionExpiresAt: nil,
                authMethod: AuthMethod.none,
                simulated: false
            )
        }

        if let session = activeSession {
            return GetStatusResult(
                platform: "darwin",
                hardwareBackend: .appleSecureEnclave,
                deviceID: state.deviceID,
                keyProvisioned: true,
                sessionState: .active,
                sessionID: session.sessionID,
                sessionExpiresAt: session.delegation.expiresAt,
                authMethod: session.authMethod,
                simulated: false
            )
        }

        return GetStatusResult(
            platform: "darwin",
            hardwareBackend: .appleSecureEnclave,
            deviceID: state.deviceID,
            keyProvisioned: true,
            sessionState: lastSessionExpired ? .expired : .locked,
            sessionID: nil,
            sessionExpiresAt: nil,
            authMethod: AuthMethod.none,
            simulated: false
        )
    }

    public func exportIdentity(params: ExportIdentityParams) throws -> ExportIdentityResult {
        lock.lock()
        defer { lock.unlock() }

        let startNs = clock.monotonicUptimeNanoseconds()
        let (state, rootKey) = try ensureProvisionedLocked(
            autoProvision: params.autoProvisionEnabled,
            forceReprovision: params.forceReprovisionEnabled
        )
        let elapsedMs = elapsedMilliseconds(since: startNs)

        return ExportIdentityResult(
            deviceID: state.deviceID,
            hardwareBackend: .appleSecureEnclave,
            keyAlgorithm: NotaryConstants.keyAlgorithmES256,
            rootPublicKeyPEM: rootKey.publicKeyPEM,
            keyFingerprintSHA256: rootKey.fingerprintSHA256,
            provisionedAt: state.provisionedAt,
            provisionDurationMs: elapsedMs
        )
    }

    public func unlock(params: UnlockSessionParams) throws -> UnlockSessionResult {
        // Validate TTL and reason strictly before triggering any authentication prompt.
        let ttlSeconds: Int
        if let requested = params.ttlSeconds {
            guard requested >= NotaryConstants.minSessionTTLSeconds && requested <= NotaryConstants.maxSessionTTLSeconds else {
                throw NotaryError(
                    code: .invalidTTL,
                    message: "requested ttl_seconds \(requested) is outside allowed range [\(NotaryConstants.minSessionTTLSeconds), \(NotaryConstants.maxSessionTTLSeconds)]",
                    remediation: "Pass a session duration between 1h (3600s) and 8h (28800s), or omit --ttl to use the 4h default.",
                    fallbackAllowed: false
                )
            }
            ttlSeconds = requested
        } else {
            ttlSeconds = NotaryConstants.defaultSessionTTLSeconds
        }

        let reason: String
        if let customReason = params.reason, !customReason.isEmpty {
            guard customReason.count <= NotaryConstants.maxUnlockReasonLength else {
                throw NotaryError(
                    code: .invalidRequest,
                    message: "unlock reason length \(customReason.count) exceeds \(NotaryConstants.maxUnlockReasonLength) characters",
                    fallbackAllowed: false
                )
            }
            reason = customReason
        } else {
            reason = NotaryConstants.defaultUnlockReason
        }

        let startNs = clock.monotonicUptimeNanoseconds()

        // Serialize interactive unlock prompts so concurrent CLI invocations do not collide on LAContext.
        unlockLock.lock()
        defer { unlockLock.unlock() }

        // Ensure permanent Secure Enclave root key is provisioned before prompting.
        let (state, rootKey): (NotaryState, any HardwareSigningKey) = try {
            lock.lock()
            defer { lock.unlock() }
            return try ensureProvisionedLocked(autoProvision: true, forceReprovision: false)
        }()

        // Authenticate user interactively (Touch ID or clamshell login password) outside lock.
        let authResult = try authProvider.authenticate(reason: reason)
        defer { authResult.token.invalidate() }
        guard authResult.authMethod == .touchID || authResult.authMethod == .loginPassword else {
            throw NotaryError(
                code: .authUnavailable,
                message: "unexpected macOS authentication method \(authResult.authMethod.rawValue)",
                fallbackAllowed: true
            )
        }

        // Mint ephemeral non-exportable Secure Enclave P-256 session key in memory only.
        let ephemeralKey = try keyProvider.createEphemeralSessionKey()

        let now = clock.now()
        let nowUptime = clock.monotonicUptimeNanoseconds()
        let issuedAt = now
        let expiresAt = now.addingTimeInterval(TimeInterval(ttlSeconds))
        let issuedAtStr = WireEncoding.formatRFC3339UTC(issuedAt)
        let expiresAtStr = WireEncoding.formatRFC3339UTC(expiresAt)
        let sessionID = WireEncoding.newPrefixedUUIDv7(prefix: "ses_", now: now)

        let payloadObj = AppleSEDelegationPayload(
            domain: NotaryConstants.delegationDomainV1,
            deviceID: state.deviceID,
            sessionID: sessionID,
            sessionPublicKeySHA256: ephemeralKey.fingerprintSHA256,
            issuedAt: issuedAtStr,
            expiresAt: expiresAtStr,
            authMethod: authResult.authMethod
        )
        let payloadData = try WireEncoding.makeJSONEncoder(sortedKeys: true).encode(payloadObj)
        let rootSignature = try rootKey.sign(message: payloadData, authToken: authResult.token)

        let delegation = AppleSEDelegation(
            sessionID: sessionID,
            sessionPublicKeyPEM: ephemeralKey.publicKeyPEM,
            issuedAt: issuedAtStr,
            expiresAt: expiresAtStr,
            authMethod: authResult.authMethod,
            delegationPayloadB64: WireEncoding.encodeBase64(payloadData),
            rootSignatureB64: WireEncoding.encodeBase64(rootSignature)
        )

        let ttlNs = UInt64(ttlSeconds) * 1_000_000_000
        let monotonicExpiry = nowUptime.addingReportingOverflow(ttlNs).overflow ? UInt64.max : (nowUptime + ttlNs)

        lock.lock()
        defer { lock.unlock() }

        guard let currentState = try stateStore.load(),
              currentState.rootKeyFingerprint == state.rootKeyFingerprint else {
            throw sessionLockedError("hardware root identity changed concurrently during unlock")
        }

        activeSession = StoredSession(
            state: currentState,
            sessionID: sessionID,
            sessionKey: ephemeralKey,
            delegation: delegation,
            issuedAt: issuedAt,
            expiresAt: expiresAt,
            monotonicExpiryUptimeNs: monotonicExpiry,
            authMethod: authResult.authMethod,
            signCount: 0
        )
        lastSessionExpired = false

        let elapsedMs = elapsedMilliseconds(since: startNs)
        return UnlockSessionResult(
            sessionState: .active,
            sessionID: sessionID,
            deviceID: state.deviceID,
            issuedAt: issuedAtStr,
            expiresAt: expiresAtStr,
            authMethod: authResult.authMethod,
            unlockDurationMs: elapsedMs
        )
    }

    public func lockSession() -> LockSessionResult {
        lock.lock()
        defer { lock.unlock() }

        let revoked = activeSession?.sessionID ?? ""
        activeSession = nil
        lastSessionExpired = false
        return LockSessionResult(locked: true, revokedSessionID: revoked)
    }

    /// Returns the active delegated session (incrementing its reuse counter) or throws `SEMEL_NOTARY_SESSION_LOCKED`.
    public func acquireActiveSession() throws -> ActiveDelegatedSession {
        lock.lock()
        defer { lock.unlock() }

        pruneIfExpiredLocked()

        guard let state = try stateStore.load(),
              var session = activeSession,
              state.rootKeyFingerprint == session.state.rootKeyFingerprint else {
            let reason = lastSessionExpired
                ? "macOS delegated hardware session has expired"
                : "macOS delegated hardware session is locked"
            throw sessionLockedError(reason)
        }

        let reused = session.signCount > 0
        session.signCount += 1
        activeSession = session

        return ActiveDelegatedSession(
            state: state,
            sessionID: session.sessionID,
            sessionKey: session.sessionKey,
            delegation: session.delegation,
            issuedAt: session.issuedAt,
            expiresAt: session.expiresAt,
            monotonicExpiryUptimeNs: session.monotonicExpiryUptimeNs,
            authMethod: session.authMethod,
            reused: reused
        )
    }

    // MARK: - Private Helpers

    private func pruneIfExpiredLocked() {
        guard let session = activeSession else { return }
        let now = clock.now()
        let nowUptime = clock.monotonicUptimeNanoseconds()
        if now >= session.expiresAt || now < session.issuedAt || nowUptime >= session.monotonicExpiryUptimeNs {
            activeSession = nil
            lastSessionExpired = true
        }
    }

    private func ensureProvisionedLocked(
        autoProvision: Bool,
        forceReprovision: Bool
    ) throws -> (NotaryState, any HardwareSigningKey) {
        var existingState: NotaryState?
        if !forceReprovision {
            existingState = try stateStore.load()
            if let existingState {
                guard let existingKey = try keyProvider.loadRootKey() else {
                    throw NotaryError(
                        code: .invalidRequest,
                        message: "notary-state.json exists but the Secure Enclave root key is missing from Keychain",
                        remediation: "Re-export with `--force-reprovision` to provision a replacement hardware identity and re-enroll it.",
                        fallbackAllowed: false
                    )
                }
                guard existingKey.fingerprintSHA256 == existingState.rootKeyFingerprint else {
                    throw NotaryError(
                        code: .invalidRequest,
                        message: "stored notary-state.json root_key_fingerprint does not match Secure Enclave root key",
                        remediation: "Re-export with `--force-reprovision` to create a fresh hardware identity and re-enroll it.",
                        fallbackAllowed: false
                    )
                }
                return (existingState, existingKey)
            }
        }

        guard autoProvision || forceReprovision else {
            throw NotaryError(
                code: .invalidRequest,
                message: "hardware device identity is not provisioned and auto_provision is false",
                remediation: "Run `semel identity export` to provision a Secure Enclave root key.",
                fallbackAllowed: false
            )
        }

        if forceReprovision {
            activeSession = nil
            lastSessionExpired = false
        }

        // Replace any orphaned Keychain key when state metadata is absent or forceReprovision is requested.
        let rootKey = try keyProvider.createRootKey(replaceExisting: forceReprovision || existingState == nil)
        let now = clock.now()
        let newState = NotaryState(
            schemaVersion: NotaryState.currentSchemaVersion,
            deviceID: WireEncoding.newPrefixedUUIDv7(prefix: "dev_", now: now),
            rootKeyFingerprint: rootKey.fingerprintSHA256,
            provisionedAt: WireEncoding.formatRFC3339UTC(now),
            enrolledHumanIdentity: ""
        )
        try stateStore.save(newState)
        return (newState, rootKey)
    }

    private func elapsedMilliseconds(since startNs: UInt64) -> Int64 {
        let nowNs = clock.monotonicUptimeNanoseconds()
        guard nowNs >= startNs else { return 0 }
        return Int64((nowNs - startNs) / 1_000_000)
    }

    private func sessionLockedError(_ message: String) -> NotaryError {
        NotaryError(
            code: .sessionLocked,
            message: message,
            remediation: "Run `semel unlock` to authenticate with Touch ID or macOS login password.",
            fallbackAllowed: true,
            retryable: true
        )
    }
}
