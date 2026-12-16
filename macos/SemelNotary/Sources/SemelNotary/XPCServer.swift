import Darwin
import Foundation
import SemelNotaryCore
@preconcurrency import XPC

/// Hardened macOS XPC Mach service listener (`dev.semel.notary.xpc`) enforcing both
/// kernel peer code-signing requirements and per-message `SecCodeCreateWithXPCMessage` verification.
final class XPCServer: @unchecked Sendable {
    private let serviceName: String
    private let teamID: String
    private let notaryService: NotaryService
    private let peerVerifier: XPCPeerVerifier
    private let queue: DispatchQueue
    private let peerQueue: DispatchQueue
    private let concurrencyLimit = DispatchSemaphore(value: 32)
    private var listener: xpc_connection_t?

    init(
        serviceName: String = NotaryConstants.machServiceName,
        teamID: String,
        notaryService: NotaryService
    ) {
        self.serviceName = serviceName
        self.teamID = teamID
        self.notaryService = notaryService
        self.peerVerifier = XPCPeerVerifier(expectedTeamID: teamID)
        self.queue = DispatchQueue(label: "dev.semel.notary.xpc.listener", qos: .userInitiated)
        self.peerQueue = DispatchQueue(label: "dev.semel.notary.xpc.peers", qos: .userInitiated, attributes: .concurrent)
    }

    func start() throws {
        let requirement = try PeerPolicy.allowedCallerRequirement(teamID: teamID)

        let conn = serviceName.withCString { cName in
            xpc_connection_create_mach_service(cName, queue, UInt64(XPC_CONNECTION_MACH_SERVICE_LISTENER))
        }

        let reqStatus = requirement.withCString { cReq in
            xpc_connection_set_peer_code_signing_requirement(conn, cReq)
        }
        guard reqStatus == 0 else {
            xpc_connection_cancel(conn)
            throw NotaryError(
                code: .unauthorizedCaller,
                message: "failed to apply XPC listener peer code-signing requirement (errno \(reqStatus))",
                fallbackAllowed: true
            )
        }

        xpc_connection_set_event_handler(conn) { [weak self] event in
            guard let self else { return }
            let type = xpc_get_type(event)
            if type == XPC_TYPE_ERROR {
                let desc = xpc_dictionary_get_string(event, XPC_ERROR_KEY_DESCRIPTION)
                    .map { String(cString: $0) } ?? "unknown XPC listener error"
                fputs("SemelNotary: fatal XPC listener error: \(desc)\n", stderr)
                exit(2)
            }
            if type == XPC_TYPE_CONNECTION {
                self.acceptPeer(event, requirement: requirement)
            }
        }

        self.listener = conn
        xpc_connection_activate(conn)
    }

    private func acceptPeer(_ peer: xpc_connection_t, requirement: String) {
        xpc_connection_set_target_queue(peer, peerQueue)

        let reqStatus = requirement.withCString { cReq in
            xpc_connection_set_peer_code_signing_requirement(peer, cReq)
        }
        guard reqStatus == 0 else {
            xpc_connection_cancel(peer)
            return
        }

        xpc_connection_set_event_handler(peer) { [weak self] message in
            guard let self else { return }
            let type = xpc_get_type(message)
            if type == XPC_TYPE_ERROR {
                xpc_connection_cancel(peer)
                return
            }
            guard type == XPC_TYPE_DICTIONARY else {
                xpc_connection_cancel(peer)
                return
            }
            self.handleMessage(message, on: peer)
        }

        xpc_connection_activate(peer)
    }

    private func handleMessage(_ message: xpc_object_t, on peer: xpc_connection_t) {
        concurrencyLimit.wait()
        defer { concurrencyLimit.signal() }

        guard let reply = xpc_dictionary_create_reply(message) else {
            return
        }

        var extractedReqID: String?
        let responseBytes: Data
        var cancelPeerAfterReply = false
        do {
            // 1. Per-message kernel-bound SecCode + dynamic status + entitlement + euid verification
            // must complete before parsing any payload bytes from the peer.
            let caller = try peerVerifier.verify(message: message, connection: peer)
            extractedReqID = Self.extractValidRequestID(from: message)

            // 2. Verify XPC dictionary framing: protocol_version == 1 and payload <= 65536 bytes.
            let version = xpc_dictionary_get_uint64(message, "protocol_version")
            guard version == UInt64(NotaryConstants.protocolVersion) else {
                throw NotaryError(
                    code: .invalidRequest,
                    message: "unsupported XPC protocol_version \(version)",
                    fallbackAllowed: false
                )
            }

            var length: Int = 0
            guard let rawPtr = xpc_dictionary_get_data(message, "payload", &length),
                  length > 0,
                  length <= NotaryConstants.maxMessageBytes else {
                throw NotaryError(
                    code: .invalidRequest,
                    message: "missing or oversized XPC payload frame",
                    fallbackAllowed: false
                )
            }

            let frameData = Data(bytes: rawPtr, count: length)
            responseBytes = notaryService.handleRequest(frameData: frameData, caller: caller)
        } catch let err as NotaryError {
            if err.code == .unauthorizedCaller {
                cancelPeerAfterReply = true
            }
            responseBytes = notaryService.unauthorizedResponse(error: err, requestID: extractedReqID)
        } catch {
            cancelPeerAfterReply = true
            let wrapped = NotaryError(
                code: .unauthorizedCaller,
                message: "XPC peer validation failed: \(error.localizedDescription)",
                fallbackAllowed: true
            )
            responseBytes = notaryService.unauthorizedResponse(error: wrapped, requestID: extractedReqID)
        }

        xpc_dictionary_set_uint64(reply, "protocol_version", UInt64(NotaryConstants.protocolVersion))
        responseBytes.withUnsafeBytes { buf in
            if let base = buf.baseAddress {
                xpc_dictionary_set_data(reply, "payload", base, buf.count)
            }
        }
        xpc_connection_send_message(peer, reply)
        if cancelPeerAfterReply {
            xpc_connection_cancel(peer)
        }
    }

    /// Best-effort extracts a valid `req_<uuidv7>` from the incoming XPC payload so pre-dispatch
    /// error replies preserve request_id correlation without reflecting untrusted/oversized strings.
    private static func extractValidRequestID(from message: xpc_object_t) -> String? {
        var length: Int = 0
        guard let rawPtr = xpc_dictionary_get_data(message, "payload", &length),
              length > 0,
              length <= NotaryConstants.maxMessageBytes else {
            return nil
        }
        let data = Data(bytes: rawPtr, count: length)
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let reqID = obj["request_id"] as? String,
              WireEncoding.isValidPrefixedUUIDv7(reqID, prefix: "req_") else {
            return nil
        }
        return reqID
    }
}
