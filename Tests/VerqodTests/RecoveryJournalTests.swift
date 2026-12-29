import Foundation
import XCTest
@testable import Verqod

final class RecoveryJournalTests: XCTestCase {
    private let prior = RecoveryBundleIdentity(device: 4, inode: 100, codeDigest: String(repeating: "a", count: 64))
    private let candidate = RecoveryBundleIdentity(device: 4, inode: 200, codeDigest: String(repeating: "b", count: 64))
    private func withJournal(_ body: (URL, DurableRecoveryJournal) throws -> Void) throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("journal-fixture-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: root) }
        let j = DurableRecoveryJournal(directory: root)
        try j.prepare(transaction: UUID(), prior: prior, candidate: candidate)
        try body(root, j)
    }
    func testStartupStatusIsBoundToExactTransactionAndNeverCreatesEvidence() throws {
        let root=FileManager.default.temporaryDirectory.appendingPathComponent("status-fixture-"+UUID().uuidString).resolvingSymlinksInPath()
        try FileManager.default.createDirectory(at:root,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
        defer{try? FileManager.default.removeItem(at:root)}
        let app=root.appendingPathComponent("Test.app"),tx=UUID()
        try FileManager.default.createDirectory(at:app,withIntermediateDirectories:false)
        let directory=root.appendingPathComponent(".native-updater-journal-"+tx.uuidString)
        XCTAssertEqual(VerqodRecoveryStatus.inspect(installedApplication:app,transaction:tx),.absent)
        XCTAssertFalse(FileManager.default.fileExists(atPath:directory.path))
        try FileManager.default.createDirectory(at:directory,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
        XCTAssertEqual(VerqodRecoveryStatus.inspect(installedApplication:app,transaction:tx),.unavailable)
        let journal=DurableRecoveryJournal(directory:directory)
        try journal.prepare(transaction:tx,prior:prior,candidate:candidate)
        XCTAssertEqual(VerqodRecoveryStatus.inspect(installedApplication:app,transaction:tx),.unfinished)
        try journal.withOperation(expectedTransaction:tx){try $0.beginSwap(installed:prior,retained:candidate)}
        XCTAssertEqual(VerqodRecoveryStatus.inspect(installedApplication:app,transaction:tx),.unfinished)
        try journal.withOperation(expectedTransaction:tx){try $0.recordSwap(installed:candidate,retained:prior)}
        try journal.withOperation(expectedTransaction:tx){try $0.commit(installed:candidate,retained:prior,candidateProcess:.authenticatedReady)}
        XCTAssertEqual(VerqodRecoveryStatus.inspect(installedApplication:app,transaction:tx),.committed)
        let wrong=UUID()
        try FileManager.default.createSymbolicLink(at:root.appendingPathComponent(".native-updater-journal-"+wrong.uuidString),withDestinationURL:directory)
        XCTAssertEqual(VerqodRecoveryStatus.inspect(installedApplication:app,transaction:wrong),.unavailable)
    }

    func testCrashBeforeSwapKeepsOriginal() throws {
        try withJournal { root, j in
            try j.withOperation { try $0.beginSwap(installed: prior, retained: candidate) }
            let reopened = DurableRecoveryJournal(directory: root)
            XCTAssertEqual(try reopened.recover(installed: prior, retained: candidate, candidateProcess: .knownStopped), .restorePriorReadiness)
        }
    }
    func testCrashAfterSwapUncertainProcessNeverTriggersRollback() throws {
        try withJournal { root, j in
            try j.withOperation { try $0.beginSwap(installed: prior, retained: candidate) }
            let reopened = DurableRecoveryJournal(directory: root)
            XCTAssertEqual(try reopened.recover(installed: candidate, retained: prior, candidateProcess: .unknown), .manualRecovery)
            XCTAssertEqual(try reopened.recover(installed: candidate, retained: prior, candidateProcess: .knownStopped), .rollbackRequired)
        }
    }
    func testAuthenticatedReadyRequiredForCommit() throws {
        try withJournal { root, j in
            try j.withOperation { try $0.beginSwap(installed: prior, retained: candidate) }
            try j.withOperation { try $0.recordSwap(installed: candidate, retained: prior) }
            XCTAssertThrowsError(try j.withOperation { try $0.commit(installed: candidate, retained: prior, candidateProcess: .unknown) })
            try j.withOperation { try $0.commit(installed: candidate, retained: prior, candidateProcess: .authenticatedReady) }
            XCTAssertEqual(try DurableRecoveryJournal(directory: root).recover(installed: candidate, retained: prior, candidateProcess: .unknown), .committed)
        }
    }
    func testRollbackIntentRecoveryAfterActualSwapBack() throws {
        try withJournal { root, j in
            try j.withOperation { try $0.beginSwap(installed: prior, retained: candidate) }
            try j.withOperation { try $0.recordSwap(installed: candidate, retained: prior) }
            XCTAssertThrowsError(try j.withOperation { try $0.beginRollback(installed: candidate, retained: prior, candidateProcess: .unknown) })
            try j.withOperation { try $0.beginRollback(installed: candidate, retained: prior, candidateProcess: .knownStopped) }
            let reopened = DurableRecoveryJournal(directory: root)
            XCTAssertEqual(try reopened.recover(installed: candidate, retained: prior, candidateProcess: .knownStopped), .rollbackRequired)
            XCTAssertEqual(try reopened.recover(installed: prior, retained: candidate, candidateProcess: .knownStopped), .restorePriorReadiness)
            XCTAssertThrowsError(try reopened.withOperation { try $0.recordRollback(installed: prior, retained: candidate, candidateProcess: .unknown, priorAuthenticatedReady: true) })
            try reopened.withOperation { try $0.recordRollback(installed: prior, retained: candidate, candidateProcess: .knownStopped, priorAuthenticatedReady: true) }
            XCTAssertEqual(try reopened.recover(installed: prior, retained: candidate, candidateProcess: .knownStopped), .rolledBack)
        }
    }
    func testDifferentBundleOrMissingRecordFailsClosed() throws {
        try withJournal { root, j in
            try j.withOperation { try $0.beginSwap(installed: prior, retained: candidate) }
            let wrong = RecoveryBundleIdentity(device: 4, inode: 200, codeDigest: String(repeating: "c", count: 64))
            XCTAssertEqual(try j.recover(installed: wrong, retained: prior, candidateProcess: .authenticatedReady), .manualRecovery)
            try FileManager.default.removeItem(at: root.appendingPathComponent("checkpoint.json"))
            XCTAssertThrowsError(try j.recover(installed: prior, retained: candidate, candidateProcess: .unknown))
            XCTAssertThrowsError(try j.prepare(transaction: UUID(), prior: prior, candidate: candidate))
        }
    }
    func testOperationLockSpansIntentAndSwapObservation() throws {
        try withJournal { root, j in
            let reopened = DurableRecoveryJournal(directory: root)
            try j.withOperation { op in
                try op.beginSwap(installed: prior, retained: candidate)
                XCTAssertThrowsError(try reopened.recover(installed: prior, retained: candidate, candidateProcess: .knownStopped))
                XCTAssertThrowsError(try reopened.withOperation { try $0.recordRollback(installed: prior, retained: candidate, candidateProcess: .knownStopped, priorAuthenticatedReady: true) })
                try op.recordSwap(installed: candidate, retained: prior)
            }
            XCTAssertEqual(try reopened.recover(installed: candidate, retained: prior, candidateProcess: .unknown), .manualRecovery)
        }
    }

    func testBoundTransactionRejectsDifferentJournalEvenWithIdenticalBundles() throws {
        let root=FileManager.default.temporaryDirectory.appendingPathComponent("journal-transaction-"+UUID().uuidString)
        try FileManager.default.createDirectory(at:root,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
        defer{try? FileManager.default.removeItem(at:root)}
        let journal=DurableRecoveryJournal(directory:root)
        let tx=UUID()
        try journal.prepare(transaction:tx,prior:prior,candidate:candidate)
        XCTAssertThrowsError(try journal.withOperation(expectedTransaction:UUID()){try $0.beginSwap(installed:prior,retained:candidate)})
        try journal.withOperation(expectedTransaction:tx){try $0.beginSwap(installed:prior,retained:candidate)}
        XCTAssertThrowsError(try journal.recover(expectedTransaction:UUID(),installed:prior,retained:candidate,candidateProcess:.knownStopped))
        XCTAssertEqual(try journal.recover(expectedTransaction:tx,installed:prior,retained:candidate,candidateProcess:.knownStopped),.restorePriorReadiness)
    }
}
