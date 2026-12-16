import Foundation

/// Abstract clock supplying both wall-clock UTC time and monotonic uptime nanoseconds
/// so session expiration cannot be bypassed by wall-clock adjustments and stays deterministically testable.
public protocol NotaryClock: Sendable {
    func now() -> Date
    func monotonicUptimeNanoseconds() -> UInt64
}

public struct SystemClock: NotaryClock, Sendable {
    public init() {}

    public func now() -> Date { Date() }

    public func monotonicUptimeNanoseconds() -> UInt64 {
        DispatchTime.now().uptimeNanoseconds
    }
}

/// Opaque reference to an authenticated user presence context (e.g. LAContext on macOS).
public protocol AuthSessionToken: Sendable {
    func invalidate()
}

/// Outcome of interactive user authentication (Touch ID or clamshell login password).
public struct UserAuthResult: Sendable {
    public let authMethod: AuthMethod
    public let token: any AuthSessionToken

    public init(authMethod: AuthMethod, token: any AuthSessionToken) {
        self.authMethod = authMethod
        self.token = token
    }
}

/// Evaluates interactive macOS owner authentication (Touch ID primary, login password fallback).
public protocol UserAuthProvider: Sendable {
    func authenticate(reason: String) throws -> UserAuthResult
}

/// Hardware-backed ECDSA P-256 signing key handle (permanent root or ephemeral delegated session key).
public protocol HardwareSigningKey: Sendable {
    var publicKeySPKIDER: Data { get }
    var publicKeyPEM: String { get }
    var fingerprintSHA256: String { get }

    /// Signs raw message bytes using ECDSA-SHA256 over P-256, returning ASN.1 DER signature bytes.
    func sign(message: Data, authToken: (any AuthSessionToken)?) throws -> Data
}

/// Provisions and retrieves non-exportable hardware signing keys.
public protocol HardwareKeyProvider: Sendable {
    /// Loads the existing permanent root key if provisioned, or returns nil when unprovisioned.
    func loadRootKey() throws -> (any HardwareSigningKey)?

    /// Creates a new permanent non-exportable hardware root P-256 key.
    func createRootKey(replaceExisting: Bool) throws -> any HardwareSigningKey

    /// Creates an ephemeral in-memory non-exportable hardware P-256 session key (never persisted on disk).
    func createEphemeralSessionKey() throws -> any HardwareSigningKey
}
