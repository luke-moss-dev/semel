import CryptoKit
import Foundation
import SemelNotaryCore

final class MockClock: NotaryClock, @unchecked Sendable {
    private let lock = NSLock()
    private var currentDate: Date
    private var currentUptimeNs: UInt64

    init(
        date: Date = Date(timeIntervalSince1970: 1_797_422_400), // 2026-12-16T12:00:00Z
        uptimeNs: UInt64 = 10_000_000_000
    ) {
        self.currentDate = date
        self.currentUptimeNs = uptimeNs
    }

    func now() -> Date {
        lock.lock()
        defer { lock.unlock() }
        return currentDate
    }

    func monotonicUptimeNanoseconds() -> UInt64 {
        lock.lock()
        defer { lock.unlock() }
        return currentUptimeNs
    }

    func advance(seconds: TimeInterval) {
        lock.lock()
        defer { lock.unlock() }
        currentDate = currentDate.addingTimeInterval(seconds)
        if seconds > 0 {
            currentUptimeNs += UInt64(seconds * 1_000_000_000)
        }
    }

    func rollbackWallClockOnly(seconds: TimeInterval) {
        lock.lock()
        defer { lock.unlock() }
        currentDate = currentDate.addingTimeInterval(-seconds)
    }
}

final class TestAuthToken: AuthSessionToken, @unchecked Sendable {
    private let lock = NSLock()
    private(set) var invalidatedCount = 0

    func invalidate() {
        lock.lock()
        invalidatedCount += 1
        lock.unlock()
    }
}

final class MockUserAuthProvider: UserAuthProvider, @unchecked Sendable {
    private let lock = NSLock()
    var nextMethod: AuthMethod = .touchID
    var nextError: NotaryError?
    private(set) var callCount = 0
    private(set) var lastReason: String?
    private(set) var lastToken: TestAuthToken?

    func authenticate(reason: String) throws -> UserAuthResult {
        lock.lock()
        callCount += 1
        lastReason = reason
        let err = nextError
        let method = nextMethod
        let token = TestAuthToken()
        lastToken = token
        lock.unlock()

        if let err {
            throw err
        }
        return UserAuthResult(authMethod: method, token: token)
    }
}

final class TestP256SigningKey: HardwareSigningKey, @unchecked Sendable {
    let privateKey: P256.Signing.PrivateKey
    let publicKeySPKIDER: Data
    let publicKeyPEM: String
    let fingerprintSHA256: String

    init(privateKey: P256.Signing.PrivateKey = P256.Signing.PrivateKey()) {
        self.privateKey = privateKey
        let der = privateKey.publicKey.derRepresentation
        self.publicKeySPKIDER = der
        self.publicKeyPEM = WireEncoding.spkiPEM(fromSPKIDER: der)
        self.fingerprintSHA256 = WireEncoding.spkiFingerprintSHA256(der)
    }

    func sign(message: Data, authToken: (any AuthSessionToken)?) throws -> Data {
        let sig = try privateKey.signature(for: message)
        return sig.derRepresentation
    }
}

final class TestHardwareKeyProvider: HardwareKeyProvider, @unchecked Sendable {
    private let lock = NSLock()
    var rootKey: TestP256SigningKey?
    var failCreateRootWith: NotaryError?
    var failCreateSessionWith: NotaryError?
    private(set) var ephemeralCreatedCount = 0

    func loadRootKey() throws -> (any HardwareSigningKey)? {
        lock.lock()
        defer { lock.unlock() }
        return rootKey
    }

    func createRootKey(replaceExisting: Bool) throws -> any HardwareSigningKey {
        lock.lock()
        defer { lock.unlock() }
        if let err = failCreateRootWith {
            throw err
        }
        let key = TestP256SigningKey()
        rootKey = key
        return key
    }

    func createEphemeralSessionKey() throws -> any HardwareSigningKey {
        lock.lock()
        defer { lock.unlock() }
        if let err = failCreateSessionWith {
            throw err
        }
        ephemeralCreatedCount += 1
        return TestP256SigningKey()
    }
}

enum TestFixtures {
    static let cliCaller = VerifiedCaller(
        bundleIdentifier: NotaryConstants.cliBundleID,
        teamIdentifier: "A1B2C3D4E5",
        euid: 501
    )

    static let proxyCaller = VerifiedCaller(
        bundleIdentifier: NotaryConstants.proxyBundleID,
        teamIdentifier: "A1B2C3D4E5",
        euid: 501
    )

    static func makeRequestFrame(
        method: String,
        params: [String: Any] = [:],
        requestID: String = WireEncoding.newPrefixedUUIDv7(prefix: "req_")
    ) throws -> Data {
        let obj: [String: Any] = [
            "protocol_version": 1,
            "request_id": requestID,
            "method": method,
            "params": params
        ]
        return try JSONSerialization.data(withJSONObject: obj, options: [])
    }

    static func sampleStatementInput(exitCode: Int = 0) -> [String: Any] {
        [
            "tree_sha": "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
            "tree_hash_algorithm": "git-sha1",
            "ci_spec_hash": "sha256:" + String(repeating: "a", count: 64),
            "container_digest": "ghcr.io/acme/ci@sha256:" + String(repeating: "b", count: 64),
            "container_platform": "linux/arm64",
            "secret_tier": "Tier-1A",
            "agent_harness_id": "cli",
            "runtime_driver": "apple-container",
            "execution_started_at": "2026-12-16T12:00:00Z",
            "execution_finished_at": "2026-12-16T12:00:14Z",
            "exit_code": exitCode
        ]
    }
}
