import Foundation
import CryptoKit
import XCTest
@testable import Verqod

final class PersistentCheckpointTests: XCTestCase {
    private let now: Int64 = 1_800_000_000
    private let key = Curve25519.Signing.PrivateKey()
    private func withStore(_ body: (URL, PersistentReleaseVerifier) throws -> Void) throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("checkpoint-fixture-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: root) }
        try body(root, verifier(root))
    }
    private func verifier(_ root: URL) -> PersistentReleaseVerifier {
        PersistentReleaseVerifier(directory: root) { state in
            try UpdatePolicy(product: "test.example.app", channel: "stable", officialBuild: true,
                publicKey: self.key.publicKey.rawRepresentation, installedVersion: "0.5.0", installedBuild: 5,
                runningOS: "14.4.0", releaseBase: "https://github.com/example/product/releases/download/",
                assetPrefix: "Example-", minimumSequence: 1, checkpoint: state)
        }
    }
    private func envelope(_ seq: UInt64, version: String = "0.6.0", build: UInt64 = 6) throws -> Data {
        let m = ReleaseManifest(product: "test.example.app", channel: "stable", version: version, build: build,
            sequence: seq, issuedAt: now-60, expiresAt: now+3600, minimumOS: "14.0.0",
            assetURL: "https://github.com/example/product/releases/download/v\(version)/Example-\(version).aar",
            assetSize: 10, sha256: String(repeating: "a", count: 64))
        let payload = try m.canonicalBytes()
        return try SignedEnvelope(keyID: sha256Hex(key.publicKey.rawRepresentation), payload: payload,
            signature: key.signature(for: ReleaseManifest.signingBytes(payload))).canonicalBytes()
    }
    func testNormalCheckCannotCreateMissingState() throws {
        try withStore { _, verifier in
            XCTAssertThrowsError(try verifier.check(envelope: envelope(10), now: now))
        }
    }
    func testProvisionThenRestartRejectsOlderManifest() throws {
        try withStore { root, v in
            try v.provision(envelope: envelope(10), now: now)
            let restarted = verifier(root)
            guard case .available(let r) = try restarted.check(envelope: envelope(11), now: now) else { return XCTFail("expected new release") }
            XCTAssertEqual(r.checkpoint.sequence, 11)
            XCTAssertThrowsError(try verifier(root).check(envelope: envelope(10), now: now)) {
                XCTAssertEqual($0 as? UpdateError, .replayedManifest)
            }
        }
    }
    func testStaleCandidateAndAuthenticatedWithdrawal() throws {
        try withStore { _, v in
            try v.provision(envelope: envelope(10), now: now)
            guard case .available(let candidate) = try v.check(envelope: envelope(11), now: now) else { return XCTFail("expected release") }
            try v.withCurrent(candidate, now: now) {}
            guard case .noInstallableUpdate = try v.check(envelope: envelope(12, version: "0.4.0", build: 4), now: now) else { return XCTFail("expected withdrawal") }
            XCTAssertThrowsError(try v.withCurrent(candidate, now: now) { XCTFail("stale candidate entered install gate") })
        }
    }
    func testClockRollbackFailsClosed() throws {
        try withStore { _, v in
            try v.provision(envelope: envelope(10), now: now)
            _ = try v.check(envelope: envelope(11), now: now+600)
            XCTAssertThrowsError(try v.check(envelope: envelope(12), now: now)) {
                XCTAssertEqual($0 as? UpdateError, .invalidValidity)
            }
        }
    }
    func testMissingStateDoesNotReprovision() throws {
        try withStore { root, v in
            try v.provision(envelope: envelope(10), now: now)
            try FileManager.default.removeItem(at: root.appendingPathComponent("checkpoint.json"))
            XCTAssertThrowsError(try v.check(envelope: envelope(11), now: now))
            XCTAssertThrowsError(try v.provision(envelope: envelope(11), now: now))
        }
    }
    func testCorruptStateFailsWithoutReplacing() throws {
        try withStore { root, v in
            try v.provision(envelope: envelope(10), now: now)
            let file = root.appendingPathComponent("checkpoint.json")
            let corrupt = Data("not json".utf8)
            try corrupt.write(to: file)
            XCTAssertThrowsError(try v.check(envelope: envelope(11), now: now))
            XCTAssertEqual(try Data(contentsOf: file), corrupt)
        }
    }
    func testSymlinkStateFailsWithoutWritingTarget() throws {
        try withStore { root, v in
            try v.provision(envelope: envelope(10), now: now)
            let file = root.appendingPathComponent("checkpoint.json")
            let target = root.appendingPathComponent("other")
            try FileManager.default.moveItem(at: file, to: target)
            let before = try Data(contentsOf: target)
            try FileManager.default.createSymbolicLink(at: file, withDestinationURL: target)
            XCTAssertThrowsError(try v.check(envelope: envelope(11), now: now))
            XCTAssertEqual(try Data(contentsOf: target), before)
        }
    }
    func testConcurrentGateCannotBeReentered() throws {
        try withStore { root, v in
            try v.provision(envelope: envelope(10), now: now)
            guard case .available(let release) = try v.check(envelope: envelope(11), now: now) else { return XCTFail("expected release") }
            try v.withCurrent(release, now: now) {
                XCTAssertThrowsError(try verifier(root).check(envelope: envelope(12), now: now))
            }
            _ = try verifier(root).check(envelope: envelope(12), now: now)
            XCTAssertThrowsError(try v.check(envelope: envelope(11), now: now))
        }
    }
    func testReplacedLockCannotReturnTrustedBodyResult() throws {
        try withStore { root, v in
            try v.provision(envelope: envelope(10), now: now)
            let store = PersistentCheckpointStore(directory: root)
            let lock = root.appendingPathComponent("checkpoint.lock")
            let old = root.appendingPathComponent("old-lock")
            XCTAssertThrowsError(try store.withLock { _ in
                try FileManager.default.moveItem(at: lock, to: old)
                XCTAssertTrue(FileManager.default.createFile(atPath: lock.path, contents: Data(), attributes: [.posixPermissions: 0o600]))
            })
        }
    }
    func testReplacedDirectoryCannotReturnTrustedBodyResult() throws {
        try withStore { root, v in
            try v.provision(envelope: envelope(10), now: now)
            let store = PersistentCheckpointStore(directory: root)
            let renamed = root.deletingLastPathComponent().appendingPathComponent("moved-" + UUID().uuidString)
            defer { try? FileManager.default.removeItem(at: renamed) }
            XCTAssertThrowsError(try store.withLock { _ in
                try FileManager.default.moveItem(at: root, to: renamed)
                try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
            })
        }
    }
    func testDisabledHostCannotUsePreviouslyVerifiedCandidate() throws {
        try withStore { root, v in
            try v.provision(envelope: envelope(10), now: now)
            guard case .available(let candidate) = try v.check(envelope: envelope(11), now: now) else { return XCTFail("expected release") }
            let disabled = PersistentReleaseVerifier(directory: root) { _ in UpdatePolicy.disabled }
            XCTAssertThrowsError(try disabled.withCurrent(candidate, now: now) { XCTFail("disabled host entered install gate") })
        }
    }
    func testSameSequenceConflictAndExpiredCandidateRejected() throws {
        try withStore { _, v in
            try v.provision(envelope: envelope(10), now: now)
            guard case .available(let candidate) = try v.check(envelope: envelope(11), now: now) else { return XCTFail("expected release") }
            XCTAssertThrowsError(try v.check(envelope: envelope(11, version: "0.7.0", build: 7), now: now))
            XCTAssertThrowsError(try v.withCurrent(candidate, now: now+3600) { XCTFail("expired candidate entered install gate") })
        }
    }
    func testHardlinkedStateFailsClosed() throws {
        try withStore { root, v in
            try v.provision(envelope: envelope(10), now: now)
            let file = root.appendingPathComponent("checkpoint.json")
            try FileManager.default.linkItem(at: file, to: root.appendingPathComponent("other"))
            XCTAssertThrowsError(try v.check(envelope: envelope(11), now: now))
        }
    }
    func testMissingLockDoesNotImplicitlyRecreateIt() throws {
        try withStore { root, v in
            try v.provision(envelope: envelope(10), now: now)
            let lock = root.appendingPathComponent("checkpoint.lock")
            try FileManager.default.removeItem(at: lock)
            XCTAssertThrowsError(try v.check(envelope: envelope(11), now: now))
            XCTAssertFalse(FileManager.default.fileExists(atPath: lock.path))
        }
    }
    func testManualUpgradeInvalidatesPreviouslyVerifiedCandidate() throws {
        try withStore { root, v in
            try v.provision(envelope: envelope(10), now: now)
            guard case .available(let candidate) = try v.check(envelope: envelope(11), now: now) else { return XCTFail("expected release") }
            let newer = PersistentReleaseVerifier(directory: root) { state in
                try UpdatePolicy(product: "test.example.app", channel: "stable", officialBuild: true,
                    publicKey: self.key.publicKey.rawRepresentation, installedVersion: "0.7.0", installedBuild: 7,
                    runningOS: "14.4.0", releaseBase: "https://github.com/example/product/releases/download/",
                    assetPrefix: "Example-", minimumSequence: 1, checkpoint: state)
            }
            XCTAssertThrowsError(try newer.withCurrent(candidate, now: now) { XCTFail("downgrade allowed") })
        }
    }
}
