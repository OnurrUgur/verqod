import XCTest
import Foundation
import CryptoKit
import Darwin
@testable import Verqod

final class LifecycleTests: XCTestCase {
    private let bytes = Data("synthetic archive bytes".utf8)
    private func release(archive: Data? = nil) throws -> VerifiedRelease {
        let archive = archive ?? bytes
        let key = Curve25519.Signing.PrivateKey()
        let policy = try UpdatePolicy(product: "test.example.app", channel: "stable", officialBuild: true,
                                      publicKey: key.publicKey.rawRepresentation, installedVersion: "0.5.0", installedBuild: 5,
                                      runningOS: "14.0.0", releaseBase: "https://github.com/example/product/releases/download/", assetPrefix: "Example-", minimumSequence: 1, checkpoint: .firstUse)
        let m = ReleaseManifest(product: "test.example.app", channel: "stable", version: "0.6.0", build: 6, sequence: 10,
                                issuedAt: 1_799_999_900, expiresAt: 1_800_000_900, minimumOS: "14.0.0",
                                assetURL: "https://github.com/example/product/releases/download/v0.6.0/Example-0.6.0.aar",
                                assetSize: UInt64(archive.count), sha256: SHA256.hash(data: archive).map { String(format: "%02x", $0) }.joined())
        let payload = try m.canonicalBytes()
        let e = SignedEnvelope(keyID: policy.keyID, payload: payload, signature: try key.signature(for: ReleaseManifest.signingBytes(payload)))
        guard case .available(let release) = try policy.verify(envelope: e.canonicalBytes(), now: 1_800_000_000) else { throw UpdateError.invalidManifest }
        return release
    }
    private func simulation() throws -> UpdateSimulation {
        let verified = try ArchiveIntegrity.verify(bytes, for: release(), now: 1_800_000_000)
        return UpdateSimulation(archive: verified)
    }
    func testExactArchiveMatchesSignedDigestAndLength() throws {
        let verified = try ArchiveIntegrity.verify(bytes, for: release(), now: 1_800_000_000)
        XCTAssertEqual(verified.release.manifest.assetSize, UInt64(bytes.count))
        XCTAssertEqual(verified.payload, bytes)
    }
    func testTruncationAndOversizeFailBeforeExtraction() throws {
        let r = try release()
        XCTAssertThrowsError(try ArchiveIntegrity.verify(Data(bytes.dropLast()), for: r, now: 1_800_000_000)) { XCTAssertEqual($0 as? UpdateError, .archiveMismatch) }
        XCTAssertThrowsError(try ArchiveIntegrity.verify(bytes + Data([0]), for: r, now: 1_800_000_000)) { XCTAssertEqual($0 as? UpdateError, .archiveMismatch) }
    }
    func testSameSizeTamperingFailsDigest() throws {
        var altered = bytes; altered[altered.startIndex] ^= 1
        XCTAssertThrowsError(try ArchiveIntegrity.verify(altered, for: release(), now: 1_800_000_000)) { XCTAssertEqual($0 as? UpdateError, .archiveMismatch) }
    }
    func testSourceDataMutationDoesNotChangeVerifiedPayload() throws {
        var original = bytes
        let verified = try ArchiveIntegrity.verify(original, for: release(), now: 1_800_000_000)
        original[original.startIndex] ^= 1
        XCTAssertEqual(verified.payload, bytes)
    }
    func testNoConsentMeansNoDrainOrReplacement() throws {
        var state = try simulation()
        XCTAssertEqual(state.phase, .awaitingConsent)
        XCTAssertThrowsError(try state.hostDrainObservation(acceptingRequests: false, activeRequests: 0))
        XCTAssertThrowsError(try state.hostExitObservation(verifiedStopped: true, stagedIdentityMatches: true))
        XCTAssertThrowsError(try state.swapObservation(.swapped))
        XCTAssertEqual(state.phase, .awaitingConsent)
    }
    func testActiveRequestsOrOpenGateBlockHostStop() throws {
        var state = try simulation(); try state.confirm()
        try state.hostDrainObservation(acceptingRequests: false, activeRequests: 1)
        XCTAssertEqual(state.phase, .draining)
        try state.hostDrainObservation(acceptingRequests: true, activeRequests: 0)
        XCTAssertEqual(state.phase, .draining)
        XCTAssertThrowsError(try state.hostDrainObservation(acceptingRequests: false, activeRequests: -1))
        try state.hostDrainObservation(acceptingRequests: false, activeRequests: 0)
        XCTAssertEqual(state.phase, .awaitingVerifiedExit)
    }
    func testFailedStagedIdentityOrHostExitCannotSwap() throws {
        var state = try simulation(); try state.confirm()
        try state.hostDrainObservation(acceptingRequests: false, activeRequests: 0)
        try state.hostExitObservation(verifiedStopped: false, stagedIdentityMatches: true)
        XCTAssertEqual(state.phase, .awaitingVerifiedExit)
        try state.hostExitObservation(verifiedStopped: true, stagedIdentityMatches: false)
        XCTAssertEqual(state.phase, .priorHostRecoveryRequired)
        XCTAssertThrowsError(try state.swapObservation(.swapped))
    }
    func testConsentAndVerifiedExitThenSuccessfulHealth() throws {
        var state = try simulation(); try state.confirm()
        try state.hostDrainObservation(acceptingRequests: false, activeRequests: 0)
        try state.hostExitObservation(verifiedStopped: true, stagedIdentityMatches: true)
        XCTAssertEqual(state.phase, .readyToSwap)
        try state.beginSwap(now: 1_800_000_000); try state.swapObservation(.swapped)
        XCTAssertEqual(state.phase, .swappedPendingHealth)
        try state.healthObservation(healthy: true)
        XCTAssertEqual(state.phase, .complete)
        XCTAssertThrowsError(try state.rollbackObservation(restoredVerifiedPrior: true))
    }
    func testLaterCancelsBeforeSwapOnly() throws {
        var state = try simulation(); try state.cancel()
        XCTAssertEqual(state.phase, .cancelled)
        XCTAssertThrowsError(try state.confirm())
        var after = try ready(); try after.beginSwap(now: 1_800_000_000); try after.swapObservation(.swapped)
        XCTAssertThrowsError(try after.cancel())
        XCTAssertEqual(after.phase, .swappedPendingHealth)
    }
    func testSwapFailureDoesNotReportSuccess() throws {
        var state = try ready(); try state.beginSwap(now: 1_800_000_000); try state.swapObservation(.unchangedVerifiedPrior)
        XCTAssertEqual(state.phase, .priorHostRecoveryRequired)
        var unknown = try ready(); try unknown.beginSwap(now: 1_800_000_000); try unknown.swapObservation(.indeterminate)
        XCTAssertEqual(unknown.phase, .recoveryRequired)
        XCTAssertThrowsError(try unknown.healthObservation(healthy: true))
    }
    func testFailedHealthRequiresRollbackAndVerifiesRecovery() throws {
        var state = try ready(); try state.beginSwap(now: 1_800_000_000); try state.swapObservation(.swapped); try state.healthObservation(healthy: false)
        XCTAssertEqual(state.phase, .rollbackRequired)
        try state.rollbackObservation(restoredVerifiedPrior: true)
        XCTAssertEqual(state.phase, .rolledBack)
        var failed = try ready(); try failed.beginSwap(now: 1_800_000_000); try failed.swapObservation(.swapped); try failed.healthObservation(healthy: false)
        try failed.rollbackObservation(restoredVerifiedPrior: false)
        XCTAssertEqual(failed.phase, .recoveryRequired)
    }
    private func ready() throws -> UpdateSimulation {
        var state = try simulation(); try state.confirm()
        try state.hostDrainObservation(acceptingRequests: false, activeRequests: 0)
        try state.hostExitObservation(verifiedStopped: true, stagedIdentityMatches: true)
        return state
    }
    /// Real OS primitive proof, only in a freshly created private fixture directory, never an installed app.
    func testSameVolumeAtomicExchangeAndRestoreOfFixtureDirectories() throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent("updater-synthetic-" + UUID().uuidString, isDirectory: true)
        try fm.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: root) }
        let old = root.appendingPathComponent("Old.fixture"), staged = root.appendingPathComponent("Staged.fixture")
        try fm.createDirectory(at: old, withIntermediateDirectories: false)
        try fm.createDirectory(at: staged, withIntermediateDirectories: false)
        try Data("v1".utf8).write(to: old.appendingPathComponent("version"))
        try Data("v2".utf8).write(to: staged.appendingPathComponent("version"))
        func swap() throws {
            let rc = old.path.withCString { a in staged.path.withCString { b in renamex_np(a, b, UInt32(RENAME_SWAP)) } }
            guard rc == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        }
        try swap()
        XCTAssertEqual(try String(contentsOf: old.appendingPathComponent("version"), encoding: .utf8), "v2")
        XCTAssertEqual(try String(contentsOf: staged.appendingPathComponent("version"), encoding: .utf8), "v1")
        try swap()
        XCTAssertEqual(try String(contentsOf: old.appendingPathComponent("version"), encoding: .utf8), "v1")
        XCTAssertEqual(try String(contentsOf: staged.appendingPathComponent("version"), encoding: .utf8), "v2")
    }

    func testExternallyBackedDataMutationCannotChangeCheckedSnapshot() throws {
        let ptr = UnsafeMutableRawPointer.allocate(byteCount: 4096, alignment: 16)
        defer { ptr.deallocate() }
        ptr.initializeMemory(as: UInt8.self, repeating: 0x41, count: 4096)
        let external = Data(bytesNoCopy: ptr, count: 4096, deallocator: .none)
        let checked = try ArchiveIntegrity.verify(external, for: release(archive: external), now: 1_800_000_000)
        ptr.storeBytes(of: UInt8(0x42), as: UInt8.self)
        XCTAssertEqual(external.first, 0x42, "Fixture must really be externally mutable")
        XCTAssertEqual(checked.payload.first, 0x41)
    }
    func testCancelInAllPreSwapPhases() throws {
        var draining = try simulation(); try draining.confirm(); try draining.cancel()
        XCTAssertEqual(draining.phase, .priorHostRecoveryRequired)
        var waiting = try simulation(); try waiting.confirm(); try waiting.hostDrainObservation(acceptingRequests: false, activeRequests: 0); try waiting.cancel()
        XCTAssertEqual(waiting.phase, .priorHostRecoveryRequired)
        var ready = try ready(); try ready.cancel(); XCTAssertEqual(ready.phase, .priorHostRecoveryRequired)
        try ready.priorHostRecoveryObservation(verifiedRunning: true)
        XCTAssertEqual(ready.phase, .abortedRecovered)
    }

    func testTimeoutRequiresPriorHostRecoveryNotSilentFailure() throws {
        var state = try simulation(); try state.confirm(); try state.timeoutBeforeSwap()
        XCTAssertEqual(state.phase, .priorHostRecoveryRequired)
        try state.priorHostRecoveryObservation(verifiedRunning: false)
        XCTAssertEqual(state.phase, .recoveryRequired)
    }
    func testInFlightSwapCannotBeCancelledOrTimedOutAsPreSwap() throws {
        var state = try ready(); try state.beginSwap(now: 1_800_000_000)
        XCTAssertEqual(state.phase, .swapping)
        XCTAssertThrowsError(try state.cancel())
        XCTAssertThrowsError(try state.timeoutBeforeSwap())
        try state.swapObservation(.indeterminate)
        XCTAssertEqual(state.phase, .recoveryRequired)
    }
    func testExpiredManifestCannotVerifyArchiveOrBeginSwap() throws {
        let r = try release()
        XCTAssertThrowsError(try ArchiveIntegrity.verify(bytes, for: r, now: 1_800_000_900)) { XCTAssertEqual($0 as? UpdateError, .invalidValidity) }
        var state = try ready()
        XCTAssertThrowsError(try state.beginSwap(now: 1_800_000_900)) { XCTAssertEqual($0 as? UpdateError, .invalidValidity) }
        XCTAssertEqual(state.phase, .priorHostRecoveryRequired)
    }
}
