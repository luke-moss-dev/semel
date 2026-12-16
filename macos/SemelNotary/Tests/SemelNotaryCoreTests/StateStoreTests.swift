import Foundation
import XCTest
@testable import SemelNotaryCore

final class StateStoreTests: XCTestCase {
    func testAtomicSaveEnforcesPermissionsAndZeroPrivateMaterial() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("semel-state-store-\(UUID().uuidString)", isDirectory: true)
            .appendingPathComponent("nested", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir.deletingLastPathComponent()) }

        let fileURL = dir.appendingPathComponent("notary-state.json")
        let store = NotaryStateStore(fileURL: fileURL)
        XCTAssertNil(try store.load())

        let state = NotaryState(
            schemaVersion: 1,
            deviceID: "dev_019b1234-5678-7000-8000-000000000010",
            rootKeyFingerprint: "sha256:" + String(repeating: "a", count: 64),
            provisionedAt: "2026-12-16T12:00:00Z",
            enrolledHumanIdentity: ""
        )
        try store.save(state)

        let dirAttrs = try FileManager.default.attributesOfItem(atPath: dir.path)
        let dirMode = (dirAttrs[.posixPermissions] as? NSNumber)?.intValue ?? 0
        XCTAssertEqual(dirMode & 0o777, 0o700)

        let fileAttrs = try FileManager.default.attributesOfItem(atPath: fileURL.path)
        let fileMode = (fileAttrs[.posixPermissions] as? NSNumber)?.intValue ?? 0
        XCTAssertEqual(fileMode & 0o777, 0o600)

        let rawText = try String(contentsOf: fileURL, encoding: .utf8)
        XCTAssertFalse(rawText.contains("PRIVATE KEY"))
        XCTAssertEqual(try store.load(), state)
        XCTAssertEqual(state.effectiveHumanIdentity, "unenrolled:dev_019b1234-5678-7000-8000-000000000010")
    }

    func testRejectsUnsupportedSchemaVersion() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("semel-state-schema-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let fileURL = dir.appendingPathComponent("notary-state.json")
        let futureJSON = """
        {"schema_version":99,"device_id":"dev_019b1234-5678-7000-8000-000000000010","root_key_fingerprint":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","provisioned_at":"2026-12-16T12:00:00Z","enrolled_human_identity":""}
        """
        try Data(futureJSON.utf8).write(to: fileURL)

        let store = NotaryStateStore(fileURL: fileURL)
        XCTAssertThrowsError(try store.load())
    }

    func testRejectsSymlinkAndInvalidFieldsAndBacksUpSchemaMismatch() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("semel-state-edge-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        // 1. Symlink at state path is rejected (O_NOFOLLOW).
        let target = dir.appendingPathComponent("real.json")
        let link = dir.appendingPathComponent("link.json")
        try Data("{}".utf8).write(to: target)
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: target)
        XCTAssertThrowsError(try NotaryStateStore(fileURL: link).load())

        // 2. Invalid device_id, root_key_fingerprint, or provisioned_at are rejected.
        let badFieldsURL = dir.appendingPathComponent("bad-fields.json")
        let invalidJSONs = [
            #"{"schema_version":1,"device_id":"bad","root_key_fingerprint":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","provisioned_at":"2026-12-16T12:00:00Z","enrolled_human_identity":""}"#,
            #"{"schema_version":1,"device_id":"dev_019b1234-5678-7000-8000-000000000010","root_key_fingerprint":"md5:123","provisioned_at":"2026-12-16T12:00:00Z","enrolled_human_identity":""}"#,
            #"{"schema_version":1,"device_id":"dev_019b1234-5678-7000-8000-000000000010","root_key_fingerprint":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","provisioned_at":"not-a-date","enrolled_human_identity":""}"#
        ]
        for json in invalidJSONs {
            try Data(json.utf8).write(to: badFieldsURL)
            XCTAssertThrowsError(try NotaryStateStore(fileURL: badFieldsURL).load())
        }

        // 3. Incompatible future schema shape still creates .v2.bak before overwriting with schema v1.
        let migURL = dir.appendingPathComponent("notary-state.json")
        try Data(#"{"schema_version":2,"future_only_field":true}"#.utf8).write(to: migURL)
        let store = NotaryStateStore(fileURL: migURL)
        let validState = NotaryState(
            schemaVersion: 1,
            deviceID: "dev_019b1234-5678-7000-8000-000000000010",
            rootKeyFingerprint: "sha256:" + String(repeating: "b", count: 64),
            provisionedAt: "2026-12-16T12:00:00Z",
            enrolledHumanIdentity: ""
        )
        try store.save(validState)
        let backupURL = dir.appendingPathComponent("notary-state.json.v2.bak")
        XCTAssertTrue(FileManager.default.fileExists(atPath: backupURL.path))
    }
}
