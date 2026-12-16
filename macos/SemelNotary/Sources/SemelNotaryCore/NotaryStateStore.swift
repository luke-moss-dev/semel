import Darwin
import Foundation

public struct NotaryState: Codable, Sendable, Equatable {
    public static let currentSchemaVersion = 1

    public let schemaVersion: Int
    public let deviceID: String
    public let rootKeyFingerprint: String
    public let provisionedAt: String
    public let enrolledHumanIdentity: String

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case deviceID = "device_id"
        case rootKeyFingerprint = "root_key_fingerprint"
        case provisionedAt = "provisioned_at"
        case enrolledHumanIdentity = "enrolled_human_identity"
    }

    public init(
        schemaVersion: Int = NotaryState.currentSchemaVersion,
        deviceID: String,
        rootKeyFingerprint: String,
        provisionedAt: String,
        enrolledHumanIdentity: String = ""
    ) {
        self.schemaVersion = schemaVersion
        self.deviceID = deviceID
        self.rootKeyFingerprint = rootKeyFingerprint
        self.provisionedAt = provisionedAt
        self.enrolledHumanIdentity = enrolledHumanIdentity
    }

    public var effectiveHumanIdentity: String {
        enrolledHumanIdentity.isEmpty ? "unenrolled:\(deviceID)" : enrolledHumanIdentity
    }
}

/// Persists non-secret macOS notary metadata (`notary-state.json`) atomically with 0600 permissions
/// inside a 0700 parent directory. Zero private key material is ever written to disk.
public final class NotaryStateStore: @unchecked Sendable {
    public let fileURL: URL
    private let lock = NSLock()

    public init(fileURL: URL) {
        self.fileURL = fileURL
    }

    public static func defaultStateFileURL() -> URL {
        let base = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library", isDirectory: true)
            .appendingPathComponent("Application Support", isDirectory: true)
            .appendingPathComponent("dev.semel", isDirectory: true)
        return base.appendingPathComponent("notary-state.json", isDirectory: false)
    }

    private struct SchemaVersionHeader: Decodable {
        let schemaVersion: Int
        enum CodingKeys: String, CodingKey {
            case schemaVersion = "schema_version"
        }
    }

    public func load() throws -> NotaryState? {
        lock.lock()
        defer { lock.unlock() }

        guard let data = try readFileNoFollow(at: fileURL) else {
            return nil
        }

        let state: NotaryState
        do {
            state = try JSONDecoder().decode(NotaryState.self, from: data)
        } catch {
            throw NotaryError(
                code: .invalidRequest,
                message: "corrupted notary state metadata file: \(error.localizedDescription)",
                fallbackAllowed: false
            )
        }

        guard state.schemaVersion == NotaryState.currentSchemaVersion else {
            throw NotaryError(
                code: .invalidRequest,
                message: "unsupported notary state schema_version \(state.schemaVersion) (expected \(NotaryState.currentSchemaVersion))",
                fallbackAllowed: false
            )
        }
        guard WireEncoding.isValidPrefixedUUIDv7(state.deviceID, prefix: "dev_") else {
            throw NotaryError(
                code: .invalidRequest,
                message: "invalid device_id in notary state metadata file",
                fallbackAllowed: false
            )
        }
        guard WireEncoding.isValidSHA256Prefixed(state.rootKeyFingerprint) else {
            throw NotaryError(
                code: .invalidRequest,
                message: "invalid root_key_fingerprint in notary state metadata file",
                fallbackAllowed: false
            )
        }
        guard WireEncoding.parseRFC3339(state.provisionedAt) != nil else {
            throw NotaryError(
                code: .invalidRequest,
                message: "invalid provisioned_at timestamp in notary state metadata file",
                fallbackAllowed: false
            )
        }
        return state
    }

    public func save(_ state: NotaryState) throws {
        lock.lock()
        defer { lock.unlock() }

        let dirURL = fileURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(
            at: dirURL,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        _ = chmod(dirURL.path, 0o700)

        // Preserve a versioned backup before writing if an existing file has a different schema_version.
        if let existingData = try? readFileNoFollow(at: fileURL),
           let header = try? JSONDecoder().decode(SchemaVersionHeader.self, from: existingData),
           header.schemaVersion != state.schemaVersion {
            let backupURL = dirURL.appendingPathComponent("\(fileURL.lastPathComponent).v\(header.schemaVersion).bak")
            try writeFileAtomic0600(data: existingData, to: backupURL)
        }

        let encoder = WireEncoding.makeJSONEncoder(sortedKeys: true)
        var encoded = try encoder.encode(state)
        encoded.append(0x0a)
        try writeFileAtomic0600(data: encoded, to: fileURL)
    }

    private func readFileNoFollow(at url: URL) throws -> Data? {
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW)
        if fd < 0 {
            if errno == ENOENT {
                return nil
            }
            let errNo = errno
            throw NotaryError(
                code: .invalidRequest,
                message: "failed to open notary state metadata file (errno \(errNo))",
                fallbackAllowed: false
            )
        }
        defer { close(fd) }

        var data = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = Darwin.read(fd, &buf, buf.count)
            if n < 0 {
                if errno == EINTR { continue }
                throw NotaryError(
                    code: .invalidRequest,
                    message: "failed to read notary state metadata file (errno \(errno))",
                    fallbackAllowed: false
                )
            }
            if n == 0 {
                break
            }
            data.append(buf, count: n)
            if data.count > NotaryConstants.maxMessageBytes {
                throw NotaryError(
                    code: .invalidRequest,
                    message: "notary state metadata file exceeds maximum allowed size",
                    fallbackAllowed: false
                )
            }
        }
        return data
    }

    private func writeFileAtomic0600(data: Data, to destination: URL) throws {
        let dirURL = destination.deletingLastPathComponent()
        let tmpName = ".\(destination.lastPathComponent).tmp.\(UUID().uuidString)"
        let tmpURL = dirURL.appendingPathComponent(tmpName)

        let fd = open(tmpURL.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else {
            let errNo = errno
            throw NotaryError(
                code: .invalidRequest,
                message: "failed to create temporary state file (errno \(errNo))",
                fallbackAllowed: false
            )
        }

        var wroteOK = false
        defer {
            close(fd)
            if !wroteOK {
                unlink(tmpURL.path)
            }
        }

        guard fchmod(fd, 0o600) == 0 else {
            throw NotaryError(code: .invalidRequest, message: "failed to enforce 0600 permissions on notary state file", fallbackAllowed: false)
        }

        try data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var offset = 0
            while offset < rawBuf.count {
                let n = Darwin.write(fd, base.advanced(by: offset), rawBuf.count - offset)
                if n < 0 {
                    if errno == EINTR { continue }
                    throw NotaryError(code: .invalidRequest, message: "failed to write notary state file (errno \(errno))", fallbackAllowed: false)
                }
                offset += n
            }
        }

        guard fsync(fd) == 0 else {
            throw NotaryError(code: .invalidRequest, message: "failed to fsync notary state file (errno \(errno))", fallbackAllowed: false)
        }

        guard rename(tmpURL.path, destination.path) == 0 else {
            throw NotaryError(code: .invalidRequest, message: "failed to atomically replace notary state file (errno \(errno))", fallbackAllowed: false)
        }
        wroteOK = true

        let dirFD = open(dirURL.path, O_RDONLY)
        if dirFD >= 0 {
            _ = fsync(dirFD)
            close(dirFD)
        }
    }
}
