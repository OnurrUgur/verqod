import XCTest
@testable import Verqod

/// Stops an update at every point of its journal and opens the app again.
final class InterruptedUpdateTests: XCTestCase {
    private var folder: URL!, app: URL!, marker: VerqodUpdateMarker!
    private let old = String(repeating: "a", count: 40), new = String(repeating: "b", count: 40), other = String(repeating: "c", count: 40)
    private let transaction = UUID()

    override func setUpWithError() throws {
        folder = FileManager.default.temporaryDirectory.resolvingSymlinksInPath().appendingPathComponent("interrupted-" + UUID().uuidString)
        app = folder.appendingPathComponent("Apps/Demo.app")
        try FileManager.default.createDirectory(at: app, withIntermediateDirectories: true)
        let host = folder.appendingPathComponent("Host")
        try FileManager.default.createDirectory(at: host, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        marker = VerqodUpdateMarker(directory: host)
    }
    override func tearDownWithError() throws { try FileManager.default.removeItem(at: folder) }

    private func identity(_ codeID: String, _ inode: UInt64) -> RecoveryBundleIdentity {
        RecoveryBundleIdentity(device: 5, inode: inode, codeDigest: sha256Hex(Data(codeID.utf8)))
    }
    private var journalFolder: URL { app.deletingLastPathComponent().appendingPathComponent(".native-updater-journal-" + transaction.uuidString) }

    /// Writes the journal as the helper does, up to the given phase.
    private func interrupt(at phase: RecoveryPhase?) throws {
        try? FileManager.default.removeItem(at: journalFolder)
        if marker.status() == .clear { XCTAssertTrue(try marker.begin(transaction: transaction, application: app, codeDigest: InterruptedUpdate.digest(old))) }
        guard let phase else { return }
        let prior = identity(old, 1), candidate = identity(new, 2), journal = DurableRecoveryJournal(directory: journalFolder)
        try FileManager.default.createDirectory(at: journalFolder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        try journal.prepare(transaction: transaction, prior: prior, candidate: candidate)
        if phase == .prepared { return }
        try journal.withOperation { operation in
            try operation.beginSwap(installed: prior, retained: candidate)
            if phase == .swapping { return }
            try operation.recordSwap(installed: candidate, retained: prior)
            switch phase {
            case .committed: try operation.commit(installed: candidate, retained: prior, candidateProcess: .authenticatedReady)
            case .rollbackIntent, .rolledBack:
                try operation.beginRollback(installed: candidate, retained: prior, candidateProcess: .knownStopped)
                if phase == .rolledBack { try operation.recordRollback(installed: prior, retained: candidate, candidateProcess: .knownStopped, priorAuthenticatedReady: true) }
            default: break
            }
        }
    }
    private func open(_ codeID: String?, alreadyHealthy: Bool = false) -> InterruptedUpdate.Outcome {
        InterruptedUpdate(marker: marker, application: app) { codeID }.resolve(alreadyHealthy: alreadyHealthy)
    }
    private func assertFinished(_ outcome: InterruptedUpdate.Outcome, _ repair: VerqodUpdater.Repair, _ name: String, line: UInt = #line) {
        guard case .finished(let result) = outcome else { return XCTFail("\(name): \(outcome)", line: line) }
        XCTAssertEqual(result, repair, name, line: line)
        XCTAssertEqual(marker.status(), .clear, name, line: line)
    }
    private func assertUnresolved(_ outcome: InterruptedUpdate.Outcome, _ name: String, line: UInt = #line) {
        guard case .unresolved = outcome else { return XCTFail("\(name): \(outcome)", line: line) }
        XCTAssertNotEqual(marker.status(), .clear, name, line: line)
    }

    func testTheOldVersionAlwaysOpensAsUsual() throws {
        for phase: RecoveryPhase? in [nil, .prepared, .swapping, .swapped, .rollbackIntent, .rolledBack, .committed] {
            try interrupt(at: phase)
            assertFinished(open(old), .keptPreviousVersion, "\(String(describing: phase))")
        }
    }
    func testAVersionInstalledByHandOpensAsUsual() throws {
        for phase in [RecoveryPhase.swapping, .swapped, .rollbackIntent] {
            try interrupt(at: phase)
            assertFinished(open(other), .keptPreviousVersion, "\(String(describing: phase))")
        }
    }
    func testAConfirmedNewVersionOpensAsUsual() throws {
        try interrupt(at: .committed)
        assertFinished(open(new), .finishedUpdate, "committed")
    }
    func testAnUnconfirmedNewVersionGetsExactlyOneTry() throws {
        for phase in [RecoveryPhase.swapping, .swapped] {
            try? FileManager.default.removeItem(at: marker.directory.appendingPathComponent("verqod-update.tried"))
            try interrupt(at: phase)
            do {
                guard case .needsConfirmation(let first) = open(new) else { return XCTFail("\(phase)") }
                XCTAssertThrowsError(try marker.claimHelper(transaction: transaction), "no helper may start meanwhile")
                withExtendedLifetime(first) {}
            }
            // It crashed before it could confirm anything.
            assertUnresolved(open(new), "\(phase) again")
            assertUnresolved(open(new), "\(phase) a third time")
            // The old version is still fine, for example after a manual download.
            assertFinished(open(old), .keptPreviousVersion, "\(phase) old")
        }
    }
    func testANewVersionThatProvesItselfIsKept() throws {
        try interrupt(at: .swapped)
        do {
            guard case .needsConfirmation(let confirmation) = open(new) else { return XCTFail() }
            XCTAssertTrue(confirmation.finish())
        }
        XCTAssertEqual(marker.status(), .clear)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: marker.directory.path).filter { $0.hasSuffix("tried") }, [])
        try interrupt(at: .rollbackIntent)
        assertUnresolved(open(new), "it failed before")
        assertFinished(open(new, alreadyHealthy: true), .finishedUpdate, "but works now")
    }
    func testWithoutAJournalOnlyTheVersionThatStartedTheUpdateIsTrusted() throws {
        func begin() throws {
            if marker.status() != .clear { XCTAssertTrue(try marker.finish(transaction: transaction)) }
            XCTAssertTrue(try marker.begin(transaction: transaction, application: app, codeDigest: InterruptedUpdate.digest(old)))
        }
        try begin()
        assertFinished(open(old), .keptPreviousVersion, "the version that started it")
        try begin()
        do {
            guard case .needsConfirmation(let confirmation) = open(new) else { return XCTFail("the app was moved away from its journal") }
            XCTAssertTrue(confirmation.finish())
        }
        XCTAssertEqual(marker.status(), .clear)
    }
    func testWithoutAnyRecordTheRunningVersionProvesItselfOnce() throws {
        XCTAssertTrue(try marker.begin(transaction: transaction))
        guard case .needsConfirmation(let confirmation) = open(new) else { return XCTFail("nothing says who started the update") }
        XCTAssertTrue(confirmation.finish())
        XCTAssertEqual(marker.status(), .clear)
    }
    func testDoubtLeavesTheDecisionToTheUser() throws {
        try interrupt(at: .swapped)
        assertUnresolved(open(nil), "the running app can't be verified")
        let lease = try marker.claimHelper(transaction: transaction)
        assertUnresolved(open(old), "a helper is at work")
        withExtendedLifetime(lease) {}
        try Data("{}".utf8).write(to: journalFolder.appendingPathComponent("checkpoint.json"))
        assertUnresolved(open(old), "damaged journal")
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: journalFolder.path)
        assertUnresolved(open(old), "journal open to others")
    }
    func testAMarkerThatWasCutShort() throws {
        let file = marker.directory.appendingPathComponent("verqod-update.pending")
        func cut() throws { try Data("12345".utf8).write(to: file); try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path) }
        try cut()
        assertFinished(open(old), .keptPreviousVersion, "nothing else happened")
        // An unconfirmed new version next to it: these two don't belong together.
        try interrupt(at: .swapped)
        try FileManager.default.removeItem(at: file); try cut()
        assertUnresolved(open(new), "unclear")
        assertFinished(open(old), .keptPreviousVersion, "old version")
    }

    func testAnotherCopyNeverJudgesThisCopysUpdate() throws {
        let copy = folder.appendingPathComponent("Downloads/Demo.app")
        try FileManager.default.createDirectory(at: copy, withIntermediateDirectories: true)
        func openCopy(_ codeID: String) -> InterruptedUpdate.Outcome { InterruptedUpdate(marker: marker, application: copy) { codeID }.resolve() }
        XCTAssertTrue(try marker.begin(transaction: transaction, application: app, codeDigest: InterruptedUpdate.digest(old)))
        try interrupt(at: .swapped)
        assertUnresolved(openCopy(old), "an old copy in Downloads")
        XCTAssertTrue(FileManager.default.fileExists(atPath: journalFolder.path))
        // The updated copy itself still decides, and so does the last copy that is left.
        assertFinished(open(new, alreadyHealthy: true), .finishedUpdate, "the updated copy")
        XCTAssertTrue(try marker.begin(transaction: transaction, application: app, codeDigest: InterruptedUpdate.digest(old)))
        try interrupt(at: .swapped)
        try FileManager.default.removeItem(at: app)
        assertFinished(openCopy(old), .keptPreviousVersion, "the updated copy was deleted")
        // A note about an older update says nothing about this one.
        try FileManager.default.createDirectory(at: app, withIntermediateDirectories: true)
        let earlier = UUID()
        XCTAssertTrue(try marker.begin(transaction: earlier, application: app)); XCTAssertTrue(try marker.finish(transaction: earlier))
        XCTAssertTrue(try marker.begin(transaction: transaction))
        XCTAssertNil(marker.otherCopy(than: copy, transaction: transaction))
        do {
            guard case .needsConfirmation(let confirmation) = openCopy(old) else { return XCTFail("old note") }
            XCTAssertTrue(confirmation.finish())
        }
        // The same bundle through a link, and a disk that is not connected.
        let link = folder.appendingPathComponent("Link")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: app.deletingLastPathComponent())
        XCTAssertTrue(try marker.begin(transaction: transaction, application: link.appendingPathComponent("Demo.app")))
        XCTAssertNil(marker.otherCopy(than: app, transaction: transaction))
        XCTAssertNotNil(marker.otherCopy(than: copy, transaction: transaction))
        XCTAssertTrue(try marker.finish(transaction: transaction))
        let missing = "/Volumes/verqod-test-\(UUID().uuidString)/Demo.app"
        XCTAssertTrue(try marker.begin(transaction: transaction, application: URL(fileURLWithPath: missing)))
        XCTAssertEqual(marker.otherCopy(than: copy, transaction: transaction), missing)
        assertUnresolved(openCopy(old), "the updated copy may still be on that disk")
    }

    // MARK: Leftovers

    private func stage(_ name: String, bundle: String?, identifier: String?) throws -> URL {
        let stage = app.deletingLastPathComponent().appendingPathComponent(name)
        try FileManager.default.createDirectory(at: stage, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        if let bundle {
            let contents = stage.appendingPathComponent(bundle + "/Contents")
            try FileManager.default.createDirectory(at: contents, withIntermediateDirectories: true)
            if let identifier {
                try PropertyListSerialization.data(fromPropertyList: ["CFBundleIdentifier": identifier], format: .xml, options: 0).write(to: contents.appendingPathComponent("Info.plist"))
            }
        }
        return stage
    }
    func testOnlyThisAppsLeftoversAreRemoved() throws {
        let product = "test.example.app", mine = UpdateLeftovers.stagePrefix(product: product), theirs = UpdateLeftovers.stagePrefix(product: "test.example.other")
        let id = { UUID().uuidString }
        let removed = [try stage(mine + id(), bundle: "retained.verqod", identifier: product), try stage(mine + id(), bundle: "Demo.app", identifier: nil),
                       try stage(mine + id(), bundle: nil, identifier: nil), try stage(".native-updater-stage-" + id(), bundle: "retained.verqod", identifier: product)]
        let kept = [try stage(theirs + id(), bundle: "retained.verqod", identifier: product), try stage(".native-updater-stage-" + id(), bundle: "retained.verqod", identifier: "test.example.other"),
                    try stage(".native-updater-stage-" + id(), bundle: "Other.app", identifier: nil), try stage(".native-updater-stage-" + id(), bundle: nil, identifier: nil),
                    try stage(mine + "notes", bundle: nil, identifier: nil), app!]
        let loose = try stage(mine + id(), bundle: "Demo.app", identifier: product), several = try stage(mine + id(), bundle: "Demo.app", identifier: product)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: loose.path)
        try Data().write(to: several.appendingPathComponent("extra"))
        let outside = folder.appendingPathComponent("outside"), link = app.deletingLastPathComponent().appendingPathComponent(mine + id())
        try FileManager.default.createDirectory(at: outside, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: outside)
        // A link inside a copy goes, what it points to stays.
        try Data("keep".utf8).write(to: outside.appendingPathComponent("file"))
        try FileManager.default.createSymbolicLink(at: removed[1].appendingPathComponent("Demo.app/link"), withDestinationURL: outside)

        // Journals that a helper left before it wrote anything.
        let parent = app.deletingLastPathComponent(), stale = parent.appendingPathComponent(InstallRecord.prefix + id()), fresh = parent.appendingPathComponent(InstallRecord.prefix + id())
        for journal in [stale, fresh] { try FileManager.default.createDirectory(at: journal, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700]) }
        try FileManager.default.setAttributes([.modificationDate: Date(timeIntervalSinceNow: -200_000)], ofItemAtPath: stale.path)
        let names = [loose: "loose", several: "several", link: "link"]
        try interrupt(at: .committed)
        UpdateLeftovers.remove(besides: app, product: product, runningCodeID: new, marker: marker)
        for item in removed + [journalFolder] { XCTAssertTrue(FileManager.default.fileExists(atPath: item.path), "an update is still open") }
        assertFinished(open(new), .finishedUpdate, "committed")
        UpdateLeftovers.remove(besides: app, product: product, runningCodeID: other, marker: marker)
        XCTAssertTrue(FileManager.default.fileExists(atPath: journalFolder.path), "a journal about other code")
        UpdateLeftovers.remove(besides: app, product: product, runningCodeID: new, marker: marker)
        for item in removed + [journalFolder, stale] { XCTAssertFalse(FileManager.default.fileExists(atPath: item.path), item.lastPathComponent) }
        for item in kept + [loose, several, link, fresh, outside.appendingPathComponent("file")] { XCTAssertTrue(FileManager.default.fileExists(atPath: item.path), "\(names[item] ?? "kept") \(item.lastPathComponent)") }
    }

    // MARK: In the updater

    @MainActor func testAStoppedHelperNoLongerBlocksAWorkingVersion() async throws {
        final class Engine: UpdaterEngine, @unchecked Sendable {
            let resolve: @Sendable (VerqodUpdateMarker, Bool) -> InterruptedUpdate.Outcome
            init(_ resolve: @escaping @Sendable (VerqodUpdateMarker, Bool) -> InterruptedUpdate.Outcome) { self.resolve = resolve }
            func check() async throws -> VerqodCheckResult { .upToDate }
            func checkpointStatus() async throws -> VerqodCheckpointStatus { .ready }
            func perform(_ operation: VerqodCheckpointOperation) async throws {}
            func manualReason() -> String? { nil }
            func prepare(_ offer: VerqodUpdateOffer, progress: @escaping @Sendable (Double) -> Void) async throws -> PreparedUpdate { throw UpdateError.invalidTransition }
            func confirmRecovery(_ transaction: UUID) async throws {}
            func confirmRecovery(caseID: UUID, markerDigest: Data) async throws {}
            func reportLaunch() async throws { throw UpdateError.invalidTransition }
            func refuseLaunch() async {}
            func quit() {}
            var application: URL? { nil }
            func runningCodeDigest() -> String? { String(repeating: "a", count: 64) }
            func resolveInterruption(_ marker: VerqodUpdateMarker, alreadyHealthy: Bool) -> InterruptedUpdate.Outcome { resolve(marker, alreadyHealthy) }
            func removeLeftovers(_ marker: VerqodUpdateMarker) -> Task<Void, Never>? { nil }
        }
        let app = app!, marker = marker!
        func updater(running: String) -> VerqodUpdater {
            VerqodUpdater(engine: Engine { InterruptedUpdate(marker: $0, application: app) { running }.resolve(alreadyHealthy: $1) }, marker: marker,
                          gate: UpdateAdmissionGate(), manualDownload: URL(string: "https://example.com/")!) {}
        }
        // The old version after a power cut: straight to work.
        try interrupt(at: .prepared)
        var current = updater(running: old)
        XCTAssertEqual(current.launch(arguments: ["app"]), .normal)
        XCTAssertEqual(current.repair, .keptPreviousVersion)
        XCTAssertEqual(current.phase, .idle)
        XCTAssertNotNil(current.gate.admit())
        // The new version opened by hand proves itself.
        try interrupt(at: .swapped)
        current = updater(running: new)
        XCTAssertEqual(current.launch(arguments: ["app"]), .confirming)
        XCTAssertNil(current.gate.admit())
        var ready = await current.confirmLaunch(healthy: true)
        XCTAssertTrue(ready); XCTAssertEqual(current.repair, .finishedUpdate); XCTAssertNotNil(current.gate.admit())
        // It finds that it doesn't work: recovery, and no second try.
        try interrupt(at: .swapped)
        current = updater(running: new)
        XCTAssertEqual(current.launch(arguments: ["app"]), .confirming)
        ready = await current.confirmLaunch(healthy: false)
        XCTAssertFalse(ready); XCTAssertEqual(current.phase, .recovery); XCTAssertNil(current.gate.admit())
        XCTAssertEqual(updater(running: new).launch(arguments: ["app"]), .recovery)
        // The helper stopped while the new version was starting normally.
        try? FileManager.default.removeItem(at: marker.directory.appendingPathComponent("verqod-update.tried"))
        var lease: VerqodUpdateMarker.Lease! = try marker.claimHelper(transaction: transaction)
        current = updater(running: new)
        XCTAssertEqual(current.launch(arguments: ["app", "--verqod-ready-socket", "/tmp/x"]), .confirming)
        // It holds its lock for another moment after it gave up.
        final class Ending: @unchecked Sendable { var lease: VerqodUpdateMarker.Lease?; init(_ lease: VerqodUpdateMarker.Lease) { self.lease = lease } }
        let ending = Ending(lease)
        lease = nil
        Task.detached { try? await Task.sleep(nanoseconds: 700_000_000); ending.lease = nil }
        ready = await current.confirmLaunch(healthy: true)
        XCTAssertTrue(ready); XCTAssertEqual(current.repair, .finishedUpdate); XCTAssertNotNil(current.gate.admit())
        XCTAssertEqual(marker.status(), .clear)
    }
}
