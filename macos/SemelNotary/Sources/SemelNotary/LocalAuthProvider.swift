import CoreGraphics
import Foundation
import LocalAuthentication
import SemelNotaryCore

/// Production macOS interactive owner authentication provider using `LAContext`
/// (Touch ID primary via `.deviceOwnerAuthenticationWithBiometrics`, falling back
/// to `.deviceOwnerAuthentication` login password on clamshell/docked Macs or user fallback).
final class LocalAuthProvider: UserAuthProvider, Sendable {
    init() {}

    func authenticate(reason: String) throws -> UserAuthResult {
        // Detect headless SSH, non-GUI console sessions, or locked screens immediately so we never hang.
        guard Self.hasInteractiveGUISession() else {
            throw NotaryError(
                code: .authUnavailable,
                message: "interactive unlocked macOS desktop session is unavailable (headless SSH, logged-out console, or locked screen)",
                remediation: "Unlock your macOS desktop session and run `semel unlock` interactively, or let CI run in hosted fallback mode.",
                fallbackAllowed: true
            )
        }

        let deadline = DispatchTime.now() + .seconds(60)
        let probeCtx = LAContext()
        var bioError: NSError?
        let biometryAvailable = probeCtx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &bioError)
        let biometryType = probeCtx.biometryType
        probeCtx.invalidate()

        if !biometryAvailable, let nsErr = bioError, nsErr.domain == LAErrorDomain,
           nsErr.code == LAError.biometryLockout.rawValue {
            throw NotaryError(
                code: .authLockout,
                message: "macOS Touch ID is locked out after too many failed attempts",
                remediation: "Unlock macOS with your login password in the desktop session, then retry `semel unlock`.",
                fallbackAllowed: true
            )
        }

        if biometryAvailable && biometryType == .touchID {
            let bioCtx = LAContext()
            bioCtx.interactionNotAllowed = false
            bioCtx.localizedCancelTitle = "Cancel"
            bioCtx.localizedFallbackTitle = "Use Login Password"

            let (ok, err) = Self.evaluate(context: bioCtx, policy: .deviceOwnerAuthenticationWithBiometrics, reason: reason, deadline: deadline)
            if ok {
                return UserAuthResult(authMethod: .touchID, token: LAContextToken(context: bioCtx))
            }
            bioCtx.invalidate()

            if let err, err.domain == LAErrorDomain {
                switch LAError.Code(rawValue: err.code) {
                case .biometryLockout:
                    throw Self.mapLAError(err)
                case .userCancel, .systemCancel, .appCancel:
                    throw Self.mapLAError(err)
                case .userFallback, .authenticationFailed, .biometryNotAvailable, .biometryNotEnrolled:
                    // Fall through to fresh login-password prompt below.
                    break
                default:
                    throw Self.mapLAError(err)
                }
            } else if err == nil {
                // Timed out waiting on Touch ID prompt.
                throw NotaryError(
                    code: .authCancelled,
                    message: "macOS authentication prompt timed out after 60 seconds",
                    remediation: "Retry `semel unlock` and complete the Touch ID or login-password prompt within 60 seconds.",
                    fallbackAllowed: true,
                    retryable: true
                )
            }
        }

        let pwCtx = LAContext()
        pwCtx.interactionNotAllowed = false
        pwCtx.localizedCancelTitle = "Cancel"

        var policyError: NSError?
        guard pwCtx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &policyError) else {
            pwCtx.invalidate()
            throw Self.mapLAError(policyError)
        }

        let (ok, err) = Self.evaluate(context: pwCtx, policy: .deviceOwnerAuthentication, reason: reason, deadline: deadline)
        guard ok else {
            pwCtx.invalidate()
            if let err {
                throw Self.mapLAError(err)
            }
            throw NotaryError(
                code: .authCancelled,
                message: "macOS authentication prompt timed out after 60 seconds",
                remediation: "Retry `semel unlock` and complete the Touch ID or login-password prompt within 60 seconds.",
                fallbackAllowed: true,
                retryable: true
            )
        }

        return UserAuthResult(authMethod: .loginPassword, token: LAContextToken(context: pwCtx))
    }

    private static func evaluate(
        context: LAContext,
        policy: LAPolicy,
        reason: String,
        deadline: DispatchTime
    ) -> (Bool, NSError?) {
        final class EvalBox: @unchecked Sendable {
            var success: Bool = false
            var error: NSError?
        }
        let box = EvalBox()
        let sem = DispatchSemaphore(value: 0)
        context.evaluatePolicy(policy, localizedReason: reason) { ok, err in
            box.success = ok
            box.error = err as NSError?
            sem.signal()
        }
        if sem.wait(timeout: deadline) == .timedOut {
            context.invalidate()
            return (false, nil)
        }
        return (box.success, box.error)
    }

    private static func hasInteractiveGUISession() -> Bool {
        guard let sessionDict = CGSessionCopyCurrentDictionary() as? [String: Any] else {
            return false
        }
        let onConsole: Bool
        if let flag = sessionDict["kCGSSessionOnConsoleKey"] as? Bool {
            onConsole = flag
        } else if let num = sessionDict["kCGSSessionOnConsoleKey"] as? NSNumber {
            onConsole = num.boolValue
        } else {
            onConsole = false
        }
        guard onConsole else {
            return false
        }

        let screenLocked: Bool
        if let flag = sessionDict["CGSSessionScreenIsLocked"] as? Bool {
            screenLocked = flag
        } else if let num = sessionDict["CGSSessionScreenIsLocked"] as? NSNumber {
            screenLocked = num.boolValue
        } else {
            screenLocked = false
        }
        return !screenLocked
    }

    static func mapLAError(_ error: NSError?) -> NotaryError {
        guard let error, error.domain == LAErrorDomain else {
            return NotaryError(
                code: .authUnavailable,
                message: "macOS device owner authentication failed: \(error?.localizedDescription ?? "unknown error")",
                remediation: "Unlock macOS interactively and retry `semel unlock`.",
                fallbackAllowed: true
            )
        }

        switch LAError.Code(rawValue: error.code) {
        case .biometryLockout:
            return NotaryError(
                code: .authLockout,
                message: "macOS Touch ID / device authentication is locked out",
                remediation: "Unlock macOS with your login password in System Settings or at the lock screen, then retry `semel unlock`.",
                fallbackAllowed: true
            )
        case .userCancel, .systemCancel, .appCancel:
            return NotaryError(
                code: .authCancelled,
                message: "macOS authentication prompt was cancelled",
                remediation: "Retry `semel unlock` and approve the Touch ID or login-password prompt.",
                fallbackAllowed: true,
                retryable: true
            )
        case .notInteractive, .passcodeNotSet, .biometryNotAvailable, .biometryNotEnrolled, .authenticationFailed:
            return NotaryError(
                code: .authUnavailable,
                message: "macOS interactive authentication is unavailable: \(error.localizedDescription)",
                remediation: "Ensure a login password or Touch ID is configured and run `semel unlock` in an interactive macOS desktop session.",
                fallbackAllowed: true
            )
        default:
            return NotaryError(
                code: .authUnavailable,
                message: "macOS authentication unavailable (LAError \(error.code)): \(error.localizedDescription)",
                remediation: "Run `semel unlock` from an interactive macOS desktop session and retry.",
                fallbackAllowed: true
            )
        }
    }
}
