import XCTest
import Darwin
@testable import Verqod

final class UpdateMarkerTests: XCTestCase {
    private var directory: URL!
    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory.resolvingSymlinksInPath().appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    }
    override func tearDownWithError() throws { try FileManager.default.removeItem(at: directory) }

    func testStandardFolderIsPrivateAndOnlyTheExpectedPathIsCreated() throws {
        let expected = directory.appendingPathComponent("Verqod/test.example.app/Host")
        let marker = VerqodUpdateMarker(directory: expected)
        XCTAssertEqual(marker.status(), .clear)
        try marker.createDirectory(supportRoot: directory, product: "test.example.app")
        try marker.createDirectory(supportRoot: directory, product: "test.example.app")
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: expected.path)[.posixPermissions] as? Int, 0o700)
        XCTAssertTrue(try marker.begin(transaction: UUID()))
        XCTAssertThrowsError(try marker.createDirectory(supportRoot: directory, product: "test.example.other"))
        XCTAssertThrowsError(try VerqodUpdateMarker(directory: directory).createDirectory(supportRoot: directory, product: "test.example.app"))
        XCTAssertTrue(try VerqodUpdateMarker.standard(product: "test.example.app").directory.path.hasSuffix("/Library/Application Support/Verqod/test.example.app/Host"))
    }

    func testUpdateMarkerBlocksLaunchAndOnlyExactTransactionMayClearIt() throws {
        let marker = VerqodUpdateMarker(directory: directory)
        let tx = UUID()
        XCTAssertEqual(marker.status(), .clear)
        XCTAssertTrue(try marker.begin(transaction: tx))
        XCTAssertEqual(marker.status(), .pending(tx))
        var launched = false
        XCTAssertThrowsError(try marker.withLaunchPermit { launched = true })
        XCTAssertFalse(launched)
        XCTAssertFalse(try marker.finish(transaction: UUID()))
        XCTAssertEqual(marker.status(), .pending(tx))
        XCTAssertTrue(try marker.finish(transaction: tx))
        try marker.withLaunchPermit { launched = true }
        XCTAssertTrue(launched)
    }

    func testSecondHandoffCannotOverwriteAnExistingTransaction() throws {
        let marker = VerqodUpdateMarker(directory: directory)
        let first = UUID()
        XCTAssertTrue(try marker.begin(transaction: first))
        XCTAssertFalse(try marker.begin(transaction: UUID()))
        XCTAssertEqual(marker.status(), .pending(first))
    }

    func testDamagedMarkerFailsClosed() throws {
        let marker = VerqodUpdateMarker(directory: directory)
        try Data("broken".utf8).write(to: directory.appendingPathComponent("verqod-update.pending"))
        XCTAssertEqual(marker.status(), .unavailable)
        XCTAssertThrowsError(try marker.withLaunchPermit {})
        XCTAssertFalse(try marker.begin(transaction: UUID()))
        XCTAssertFalse(try marker.finish(transaction: UUID()))
    }

    func testMarkerSymlinkFailsClosedAndDoesNotAlterTarget() throws {
        let marker = VerqodUpdateMarker(directory: directory)
        let target = directory.appendingPathComponent("elsewhere")
        let data = Data(UUID().uuidString.utf8)
        try data.write(to: target)
        try FileManager.default.createSymbolicLink(at: directory.appendingPathComponent("verqod-update.pending"),
                                                   withDestinationURL: target)
        XCTAssertEqual(marker.status(), .unavailable)
        XCTAssertThrowsError(try marker.withLaunchPermit {})
        XCTAssertEqual(try Data(contentsOf: target), data)
    }

    func testFirstStartCreatesPrivateLaunchCoordinationDirectory() throws {
        let missing=directory.appendingPathComponent("new-data")
        let marker=VerqodUpdateMarker(directory:missing)
        try marker.withLaunchPermit {
            var info=stat()
            XCTAssertEqual(lstat(missing.path,&info),0)
            XCTAssertEqual(info.st_mode & 0o777,0o700)
            XCTAssertThrowsError(try marker.begin(transaction:UUID()),"the shared permit must exclude a handoff")
        }
        XCTAssertTrue(try marker.begin(transaction:UUID()))
    }

    func testSharedLaunchPermitExcludesHandoffInAnotherInstance() throws {
        let marker=VerqodUpdateMarker(directory:directory)
        let competing=VerqodUpdateMarker(directory:directory)
        try marker.withLaunchPermit {
            XCTAssertThrowsError(try competing.begin(transaction:UUID()))
            XCTAssertEqual(competing.status(),.clear)
        }
        XCTAssertTrue(try competing.begin(transaction:UUID()))
    }

    func testHelperLeaseIsOnlyForExactPendingTransactionAndReleasesOnExit() throws {
        let marker=VerqodUpdateMarker(directory:directory)
        let tx=UUID()
        XCTAssertThrowsError(try marker.claimHelper(transaction:tx))
        XCTAssertTrue(try marker.begin(transaction:tx))
        XCTAssertThrowsError(try marker.claimHelper(transaction:UUID()))
        var lease:VerqodUpdateMarker.Lease?=try marker.claimHelper(transaction:tx)
        XCTAssertTrue(marker.helperIsActive())
        withExtendedLifetime(lease){}
        lease=nil
        XCTAssertFalse(marker.helperIsActive())
        XCTAssertEqual(marker.status(),.pending(tx),"a crashed helper never clears the pending transaction")
    }

    func testALeftoverMarkerMeansRecovery() {
        for status: VerqodUpdateMarker.Status in [.pending(UUID()), .unavailable] {
            XCTAssertEqual(VerqodUpdateMarker.startupMode(status: status, helper:.inactive, candidateRequested: false), .recovery)
        }
    }

    func testActiveHelperBlocksManualLaunchEvenWhenMarkerUnreadableOrAbsent() {
        for status:VerqodUpdateMarker.Status in [.clear,.pending(UUID()),.unavailable] {
            XCTAssertEqual(VerqodUpdateMarker.startupMode(status:status,helper:.active,candidateRequested:false),.blocked)
        }
    }

    func testAnUnreadableHelperLockMeansRecoveryNotALockedApp() {
        for status: VerqodUpdateMarker.Status in [.clear, .pending(UUID()), .unavailable] {
            XCTAssertEqual(VerqodUpdateMarker.startupMode(status: status, helper: .unavailable, candidateRequested: false), .recovery)
            XCTAssertEqual(VerqodUpdateMarker.startupMode(status: status, helper: .unavailable, candidateRequested: true), .blocked)
        }
    }

    func testCandidateRequiresExactPendingMarkerAndActiveHelper() {
        let tx=UUID()
        let mode=VerqodUpdateMarker.startupMode(status:.pending(tx),helper:.active,candidateRequested:true)
        XCTAssertEqual(mode,.candidate)
        XCTAssertEqual(VerqodUpdateMarker.startupMode(status:.pending(tx),helper:.inactive,candidateRequested:true),.blocked)
        XCTAssertEqual(VerqodUpdateMarker.startupMode(status:.unavailable,helper:.active,candidateRequested:true),.blocked)
        XCTAssertEqual(VerqodUpdateMarker.startupMode(status:.clear,helper:.inactive,candidateRequested:true),.blocked)
        XCTAssertEqual(VerqodUpdateMarker.startupMode(status:.clear,helper:.inactive,candidateRequested:false),.normal)
    }

    func testFinishWaitsForTransientSharedLockAndNeverClearsDifferentTransaction() throws {
        let marker=VerqodUpdateMarker(directory:directory)
        let tx=UUID()
        XCTAssertTrue(try marker.begin(transaction:tx))
        let fd=Darwin.open(directory.appendingPathComponent("verqod-update.lock").path,O_RDWR|O_CLOEXEC)
        XCTAssertGreaterThanOrEqual(fd,0)
        guard fd>=0 else{return}
        XCTAssertEqual(flock(fd,LOCK_SH|LOCK_NB),0)
        DispatchQueue.global().asyncAfter(deadline:.now()+0.5){Darwin.close(fd)}
        let start=DispatchTime.now().uptimeNanoseconds
        XCTAssertTrue(try marker.finish(transaction:tx))
        XCTAssertGreaterThanOrEqual(DispatchTime.now().uptimeNanoseconds-start,400_000_000)
        XCTAssertEqual(marker.status(),.clear)
        let newer=UUID()
        XCTAssertTrue(try marker.begin(transaction:newer))
        XCTAssertFalse(try marker.finish(transaction:tx))
        XCTAssertEqual(marker.status(),.pending(newer))
    }

    func testFinishBoundsLongLockContentionAndPreservesMarker() throws {
        let marker=VerqodUpdateMarker(directory:directory)
        let tx=UUID()
        XCTAssertTrue(try marker.begin(transaction:tx))
        let fd=Darwin.open(directory.appendingPathComponent("verqod-update.lock").path,O_RDWR|O_CLOEXEC)
        XCTAssertGreaterThanOrEqual(fd,0)
        guard fd>=0 else{return}
        defer{Darwin.close(fd)}
        XCTAssertEqual(flock(fd,LOCK_SH|LOCK_NB),0)
        let start=DispatchTime.now().uptimeNanoseconds
        XCTAssertThrowsError(try marker.finish(transaction:tx))
        let elapsed=DispatchTime.now().uptimeNanoseconds-start
        XCTAssertGreaterThanOrEqual(elapsed,1_500_000_000,"bounded retry, not single attempt")
        XCTAssertLessThan(elapsed,3_000_000_000,"no indefinite wait on a held lock")
        XCTAssertEqual(marker.status(),.pending(tx))
    }

    func testRecoveryClaimExcludesActiveHelperAndOnlyExactMarkerCanBeCleared() throws {
        let marker=VerqodUpdateMarker(directory:directory)
        let tx=UUID()
        XCTAssertTrue(try marker.begin(transaction:tx))
        var helper:VerqodUpdateMarker.Lease?=try marker.claimHelper(transaction:tx)
        XCTAssertThrowsError(try marker.claimRecovery(transaction:tx))
        withExtendedLifetime(helper){}
        helper=nil
        XCTAssertThrowsError(try marker.claimRecovery(transaction:UUID()))
        let claim=try marker.claimRecovery(transaction:tx)
        XCTAssertTrue(marker.helperIsActive())
        XCTAssertThrowsError(try marker.claimHelper(transaction:tx))
        XCTAssertEqual(marker.status(),.pending(tx))
        // This pure marker test deliberately supplies no signed authorization.
        // Production invokes finish only after the engine's authenticated receipt.
        XCTAssertTrue(try marker.finishRecovery(claim))
        XCTAssertEqual(marker.status(),.clear)
        XCTAssertFalse(try marker.finishRecovery(claim))
    }

    func testRecoveryRefusesReplacedMarkerEvenWithIdenticalTransaction() throws {
        let marker=VerqodUpdateMarker(directory:directory)
        let tx=UUID()
        XCTAssertTrue(try marker.begin(transaction:tx))
        let claim=try marker.claimRecovery(transaction:tx)
        let file=directory.appendingPathComponent("verqod-update.pending")
        let displaced=directory.appendingPathComponent("displaced-marker")
        try FileManager.default.moveItem(at:file,to:displaced)
        try Data(tx.uuidString.utf8).write(to:file)
        XCTAssertEqual(chmod(file.path,0o600),0)
        XCTAssertEqual(marker.status(),.pending(tx))
        XCTAssertFalse(try marker.finishRecovery(claim))
        XCTAssertEqual(marker.status(),.pending(tx))
    }

    func testMalformedMarkerCannotReceiveARecoveryClaim() throws {
        let marker=VerqodUpdateMarker(directory:directory)
        let file=directory.appendingPathComponent("verqod-update.pending")
        let partial=Data("partial".utf8)
        try partial.write(to:file)
        XCTAssertThrowsError(try marker.claimRecovery(transaction:UUID()))
        XCTAssertEqual(try Data(contentsOf:file),partial)
        XCTAssertEqual(marker.status(),.unavailable)
    }

    func testMalformedRegularMarkerRecoveryBindsExactInodeAndContent() throws {
        let marker=VerqodUpdateMarker(directory:directory)
        let file=directory.appendingPathComponent("verqod-update.pending")
        try Data("partial".utf8).write(to:file)
        XCTAssertEqual(chmod(file.path,0o600),0)
        XCTAssertTrue(marker.canClaimMalformedRecovery())
        let claim=try marker.claimMalformedRecovery()
        XCTAssertEqual(claim.markerDigest.count,32)
        XCTAssertTrue(marker.helperIsActive())
        XCTAssertThrowsError(try marker.claimMalformedRecovery())
        let displaced=directory.appendingPathComponent("displaced")
        try FileManager.default.moveItem(at:file,to:displaced)
        try Data("partial".utf8).write(to:file)
        XCTAssertEqual(chmod(file.path,0o600),0)
        XCTAssertFalse(try marker.finishMalformedRecovery(claim))
        XCTAssertEqual(marker.status(),.unavailable)
    }

    func testEmptyTruncatedMarkerCanBePreciselyRecoveredButUnsafeFileCannot() throws {
        let marker=VerqodUpdateMarker(directory:directory)
        let file=directory.appendingPathComponent("verqod-update.pending")
        try Data().write(to:file)
        XCTAssertEqual(chmod(file.path,0o600),0)
        let claim=try marker.claimMalformedRecovery()
        XCTAssertTrue(try marker.finishMalformedRecovery(claim))
        XCTAssertEqual(marker.status(),.clear)
        let target=directory.appendingPathComponent("unrelated")
        try Data("untouched".utf8).write(to:target)
        try FileManager.default.createSymbolicLink(at:file,withDestinationURL:target)
        XCTAssertFalse(marker.canClaimMalformedRecovery())
        XCTAssertThrowsError(try marker.claimMalformedRecovery())
        XCTAssertEqual(try Data(contentsOf:target),Data("untouched".utf8))
    }

    func testHelperActivityDistinguishesHeldLockFromUnsafeDirectory() throws {
        let marker=VerqodUpdateMarker(directory:directory)
        XCTAssertEqual(marker.helperActivity(),.inactive)
        let tx=UUID()
        XCTAssertTrue(try marker.begin(transaction:tx))
        do {
            let held=try marker.claimHelper(transaction:tx)
            XCTAssertEqual(marker.helperActivity(),.active)
            withExtendedLifetime(held){}
        }
        XCTAssertEqual(chmod(directory.path,0o755),0)
        defer{_ = chmod(directory.path,0o700)}
        XCTAssertEqual(marker.helperActivity(),.unavailable)
        XCTAssertTrue(marker.helperIsActive(),"unsafe must remain fail-closed")
        XCTAssertEqual(marker.status(),.unavailable)
        XCTAssertThrowsError(try marker.begin(transaction:UUID()))
    }

    func testBuildWithoutUpdaterIgnoresStrayMarkerAndLock() throws {
        let configured=VerqodUpdateMarker(directory:directory)
        let tx=UUID()
        XCTAssertTrue(try configured.begin(transaction:tx))
        let held=try configured.claimHelper(transaction:tx)
        defer{withExtendedLifetime(held){}}
        let plain=VerqodUpdateMarker(directory:directory,updaterConfigured:false)
        XCTAssertEqual(plain.status(),.clear)
        XCTAssertEqual(plain.helperActivity(),.inactive)
        XCTAssertEqual(try plain.withLaunchPermit{7},7)
        XCTAssertEqual(VerqodUpdateMarker.startupMode(status:plain.status(),helper:plain.helperActivity(),candidateRequested:false),.normal)
        XCTAssertEqual(configured.status(),.pending(tx),"the marker is left for a build that can resolve it")
    }

    func testHostAccessKeepsMarkerAndExcludesHelper() throws {
        let marker=VerqodUpdateMarker(directory:directory)
        XCTAssertThrowsError(try marker.claimHostAccess(),"nothing to recover from")
        let tx=UUID()
        XCTAssertTrue(try marker.begin(transaction:tx))
        do {
            let helper=try marker.claimHelper(transaction:tx)
            XCTAssertThrowsError(try marker.claimHostAccess(),"a running helper keeps the app closed")
            withExtendedLifetime(helper){}
        }
        do {
            let access=try marker.claimHostAccess()
            XCTAssertEqual(marker.status(),.pending(tx))
            XCTAssertThrowsError(try marker.claimHelper(transaction:tx))
            XCTAssertThrowsError(try marker.withLaunchPermit{})
            withExtendedLifetime(access){}
        }
        XCTAssertEqual(marker.status(),.pending(tx),"updates stay blocked afterwards")
        XCTAssertEqual(VerqodUpdateMarker.startupMode(status:marker.status(),helper:.inactive,candidateRequested:false),.recovery)
    }

    func testHostAccessWithDamagedMarkerLeavesItUntouched() throws {
        let marker=VerqodUpdateMarker(directory:directory)
        let file=directory.appendingPathComponent("verqod-update.pending")
        try Data("trunc".utf8).write(to:file)
        XCTAssertEqual(chmod(file.path,0o600),0)
        XCTAssertEqual(marker.status(),.unavailable)
        let access=try marker.claimHostAccess()
        withExtendedLifetime(access){}
        XCTAssertEqual(try Data(contentsOf:file),Data("trunc".utf8))
    }

    func testNonregularHelperLockIsUnavailableNotActive() throws {
        let marker=VerqodUpdateMarker(directory:directory)
        let target=directory.appendingPathComponent("target")
        let lock=directory.appendingPathComponent("verqod-helper.active")
        try Data("untouched".utf8).write(to:target)
        try FileManager.default.createSymbolicLink(at:lock,withDestinationURL:target)
        XCTAssertEqual(marker.helperActivity(),.unavailable)
        XCTAssertTrue(marker.helperIsActive())
        XCTAssertEqual(try Data(contentsOf:target),Data("untouched".utf8))
    }
}
