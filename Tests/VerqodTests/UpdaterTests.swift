import XCTest
@testable import Verqod

/// The order of steps, with a stand-in for the signed helper.
@MainActor
final class UpdaterTests: XCTestCase {
    private final class Handoff: UpdaterHandoff, @unchecked Sendable {
        let gate: UpdateAdmissionGate, ticket: UpdateAdmissionGate.Drain, engine: Engine
        init(_ gate: UpdateAdmissionGate, _ ticket: UpdateAdmissionGate.Drain, _ engine: Engine) { self.gate = gate; self.ticket = ticket; self.engine = engine }
        func releaseForHostExit() throws { engine.note("release"); if engine.releaseFails { throw UpdateError.invalidTransition } }
        func abortWhileHostAlive() -> Bool { engine.note("abort"); return engine.abortWorks && gate.cancel(ticket) }
    }
    private final class Engine: UpdaterEngine, @unchecked Sendable {
        private let lock = NSLock()
        private var log: [String] = []
        var status = VerqodCheckpointStatus.ready, manual: String?, result: VerqodCheckResult = .upToDate
        var prepareFails = false, startFails = false, releaseFails = false, abortWorks = true, recoveryFails = false, reportFails = false
        var duringStart: (@Sendable () async -> Void)?, onReport: (@Sendable () -> Void)?
        func note(_ text: String) { lock.withLock { log.append(text) } }
        var steps: [String] { lock.withLock { log } }

        func check() async throws -> VerqodCheckResult { note("check"); return result }
        func checkpointStatus() async throws -> VerqodCheckpointStatus { status }
        func perform(_ operation: VerqodCheckpointOperation) async throws { note(operation.rawValue); status = .ready }
        func manualReason() -> String? { manual }
        func prepare(_ offer: VerqodUpdateOffer, progress: @escaping @Sendable (Double) -> Void) async throws -> PreparedUpdate {
            note("prepare")
            if prepareFails { throw UpdateError.archiveMismatch }
            return PreparedUpdate(start: { gate, ticket, _ in
                self.note("start")
                await self.duringStart?()
                if self.startFails { _ = gate.cancel(ticket); throw UpdateError.invalidSignature }
                return Handoff(gate, ticket, self)
            }, discard: { self.note("discard") })
        }
        func confirmRecovery(_ transaction: UUID) async throws { note("recover"); if recoveryFails { throw UpdateError.invalidTransition } }
        func confirmRecovery(caseID: UUID, markerDigest: Data) async throws { note("recover damaged"); if recoveryFails { throw UpdateError.invalidTransition } }
        func reportLaunch() async throws { note("healthy"); if reportFails { throw UpdateError.invalidTransition }; onReport?() }
        func refuseLaunch() async { note("refuse") }
        @MainActor func quit() { note("quit") }
        var application: URL?, runningCodeID: String? = "running", duringCodeCheck: (@Sendable () -> Void)?
        func runningCodeDigest() -> String? { duringCodeCheck?(); return runningCodeID.map(InterruptedUpdate.digest) }
        func resolveInterruption(_ marker: VerqodUpdateMarker, alreadyHealthy: Bool) -> InterruptedUpdate.Outcome {
            guard let application else { return .unresolved }
            return InterruptedUpdate(marker: marker, application: application) { self.runningCodeID }.resolve(alreadyHealthy: alreadyHealthy)
        }
        func removeLeftovers(_ marker: VerqodUpdateMarker) -> Task<Void, Never>? { nil }
    }

    private var folder: URL!, marker: VerqodUpdateMarker!, engine: Engine!, updater: VerqodUpdater!

    override func setUp() async throws {
        folder = FileManager.default.temporaryDirectory.resolvingSymlinksInPath().appendingPathComponent("updater-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        marker = VerqodUpdateMarker(directory: folder)
        engine = Engine()
        updater = make()
    }
    override func tearDown() async throws { try FileManager.default.removeItem(at: folder) }

    private func make() -> VerqodUpdater {
        VerqodUpdater(engine: engine, marker: marker, gate: UpdateAdmissionGate(), manualDownload: URL(string: "https://example.com/")!) {}
    }
    /// A really signed offer, so nothing about it is faked.
    private func offer() throws -> VerqodUpdateOffer {
        let base = folder.appendingPathComponent(UUID().uuidString), keys = base.appendingPathComponent("keys"), feed = base.appendingPathComponent("feed")
        try FileManager.default.createDirectory(at: keys, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: feed, withIntermediateDirectories: true)
        let rootKey = keys.appendingPathComponent("a"), releaseKey = keys.appendingPathComponent("b"), now = Date()
        let root = try XCTUnwrap(Data(base64Encoded: SigningKeyFile.create(at: rootKey)))
        _ = try FeedSigner.authorize(product: "test.example.app", rootKey: rootKey, releasePublicKey: SigningKeyFile.create(at: releaseKey), days: 1, feed: feed, now: now)
        let app = FeedSigner.SealedApp(product: "test.example.app", version: "2.0.0", minimumOS: "14.0.0", releaseBase: "https://archives.example/",
                                       assetPrefix: "Demo-", build: 2, minimumEpoch: 1, minimumSequence: 1, rootPublicKey: root)
        _ = try FeedSigner.sign(file: .copy(of: Data("app".utf8)), app: app, releaseKey: releaseKey, days: 1, feed: feed, now: now)
        let host = try ApplicationBundlePolicy(teamID: "ABCDEFGHIJ", bundleID: "test.example.app", version: "1.0.0", build: 1, executable: "Demo", entitlements: [:])
        let configuration = try VerqodConfiguration(
            hostPolicy: host, officialBuild: true, rootPublicKey: root, minimumEpoch: 1, minimumSequence: 1, minimumLaunchableBuild: 1, runningOS: "15.0.0",
            releaseBase: "https://archives.example/", assetPrefix: "Demo-", maximumAssetBytes: 1024, authorizationEndpoint: "https://metadata.example/authorization.json",
            manifestEndpoint: "https://metadata.example/manifest.json", manualReleaseURL: "https://example.com/", redirectHosts: [], helperName: "VerqodHelper.app",
            helperExecutable: "VerqodHelper", helperIdentifier: "test.example.helper", metadataOrigin: "https://metadata.example")
        let result = try VerqodHostClient(configuration: configuration).inspect(
            authorization: Data(contentsOf: feed.appendingPathComponent("authorization.json")),
            manifest: Data(contentsOf: feed.appendingPathComponent("manifest.json")), now: Int64(now.timeIntervalSince1970))
        guard case .available(let offer) = result else { throw UpdateError.invalidManifest }
        return offer
    }
    private func assertInstall(_ expected: VerqodUpdater.Problem, save: @escaping @MainActor () async -> Bool = { true }, line: UInt = #line) async throws {
        do { try await updater.install(offer(), save: save); XCTFail("Installed", line: line) }
        catch { XCTAssertEqual(error as? VerqodUpdater.Problem, expected, line: line) }
        XCTAssertEqual(updater.problem, expected, line: line)
    }
    /// Work is possible again, and no trace of the attempt is left.
    private func assertReady(line: UInt = #line) {
        XCTAssertEqual(updater.phase, .idle, line: line)
        XCTAssertEqual(marker.status(), .clear, line: line)
        guard let permit = updater.gate.admit() else { return XCTFail("Work is still blocked", line: line) }
        updater.gate.finish(permit)
    }
    private func assertClosed(line: UInt = #line) {
        XCTAssertEqual(updater.phase, .recovery, line: line)
        XCTAssertNotEqual(marker.status(), .clear, line: line)
        XCTAssertNil(updater.gate.admit(), line: line)
    }

    func testNothingRunsBeforeLaunchWasChecked() async throws {
        do { _ = try await updater.check(); XCTFail("Checked") } catch { XCTAssertEqual(error as? VerqodUpdater.Problem, .notReady) }
        try await assertInstall(.notReady)
        XCTAssertEqual(engine.steps, [])
    }

    func testStepsRunInOrderAndAnAppThatStaysOpenIsReopenedForWork() async throws {
        XCTAssertEqual(updater.launch(arguments: ["app"]), .normal)
        try await assertInstall(.workDidNotFinish) { self.engine.note("save"); return self.marker.status() == .clear && self.updater.gate.admit() == nil }
        XCTAssertEqual(engine.steps, ["prepare", "save", "start", "release", "quit", "abort", "discard"])
        assertReady()
    }

    func testNothingStartsWhenTheRunningAppCantBeVerifiedOrTheUserCancelledMeanwhile() async throws {
        XCTAssertEqual(updater.launch(arguments: ["app"]), .normal)
        engine.runningCodeID = nil
        try await assertInstall(.failed); assertReady()
        engine.runningCodeID = "running"
        let updater = updater!
        engine.duringCodeCheck = { DispatchQueue.main.sync { MainActor.assumeIsolated { updater.cancel() } } }
        try await assertInstall(.cancelled); assertReady()
        XCTAssertFalse(engine.steps.contains("start"), "\(engine.steps)")
    }

    func testACancelledTaskStillWaitsForTheHelpersAnswer() async throws {
        let transaction = UUID(), marker = marker!, engine = engine!
        XCTAssertTrue(try marker.begin(transaction: transaction))
        let helper = try marker.claimHelper(transaction: transaction)
        let updater = make()
        XCTAssertEqual(updater.launch(arguments: ["app", "--verqod-ready-socket", "/tmp/x"]), .confirming)
        engine.onReport = { DispatchQueue.global().asyncAfter(deadline: .now() + 0.5) { withExtendedLifetime(helper) { _ = try? marker.finish(transaction: transaction) } } }
        let confirmation = Task { @MainActor in await updater.confirmLaunch(healthy: true) }
        confirmation.cancel()
        let confirmed = await confirmation.value
        XCTAssertTrue(confirmed)
        XCTAssertEqual(marker.status(), .clear)
    }

    func testEachRefusalBeforeTheHandoffLeavesTheAppUsable() async throws {
        XCTAssertEqual(updater.launch(arguments: ["app"]), .normal)
        engine.manual = "notOwnedByCurrentUser"
        try await assertInstall(.manualDownloadNeeded(reason: "notOwnedByCurrentUser")); assertReady()
        engine.manual = nil
        for (status, problem) in [(VerqodCheckpointStatus.unprovisioned, VerqodUpdater.Problem.protectionNotSetUp), (.repairRequired, .protectionNeedsRepair),
                                  (.unavailable, .protectionUnavailable)] {
            engine.status = status
            try await assertInstall(problem); assertReady()
        }
        XCTAssertEqual(engine.steps, [], "Nothing was downloaded")
        engine.status = .ready
        engine.prepareFails = true
        try await assertInstall(.failed); assertReady()
        engine.prepareFails = false
        try await assertInstall(.couldNotSave) { false }; assertReady()
        engine.startFails = true
        try await assertInstall(.failed); assertReady()
        engine.startFails = false; engine.releaseFails = true
        try await assertInstall(.failed); assertReady()
        XCTAssertFalse(engine.steps.contains("quit"))
    }

    func testAnUnprovedStopKeepsEverythingClosed() async throws {
        XCTAssertEqual(updater.launch(arguments: ["app"]), .normal)
        engine.releaseFails = true; engine.abortWorks = false
        try await assertInstall(.outcomeUnknown)
        assertClosed()
        XCTAssertFalse(engine.steps.contains("discard"), "The helper may still be using it")
        do { _ = try await updater.check(); XCTFail("Checked") } catch { XCTAssertEqual(error as? VerqodUpdater.Problem, .notReady) }
    }

    func testUnfinishedWorkPostponesTheUpdate() async throws {
        XCTAssertEqual(updater.launch(arguments: ["app"]), .normal)
        let work = try XCTUnwrap(updater.gate.admit())
        try await assertInstall(.workDidNotFinish) { XCTFail("Saved too early"); return true }
        updater.gate.finish(work)
        XCTAssertEqual(engine.steps, ["prepare", "discard"])
        assertReady()
    }

    func testCancelWaitsForTheHelperAndThenReopens() async throws {
        XCTAssertEqual(updater.launch(arguments: ["app"]), .normal)
        let updater = updater!
        engine.duringStart = { await MainActor.run { XCTAssertEqual(updater.phase, .verifying); updater.cancel(); XCTAssertEqual(updater.phase, .cancelling) } }
        try await assertInstall(.cancelled)
        XCTAssertEqual(engine.steps, ["prepare", "start", "abort", "discard"])
        assertReady()
    }

    func testAnotherCopysMarkerIsNeverRemoved() async throws {
        XCTAssertEqual(updater.launch(arguments: ["app"]), .normal)
        let other = UUID()
        let marker = marker!
        // The other copy starts between our check and our own marker.
        updater = VerqodUpdater(engine: engine, marker: marker, gate: UpdateAdmissionGate(), manualDownload: URL(string: "https://example.com/")!) {
            _ = try marker.begin(transaction: other)
        }
        XCTAssertEqual(updater.launch(arguments: ["app"]), .normal)
        try await assertInstall(.failed)
        XCTAssertEqual(marker.status(), .pending(other))
        XCTAssertFalse(engine.steps.contains("start"))
    }

    func testANewVersionStartsOnlyAfterTheHelperFinished() async throws {
        let transaction = UUID(), marker = marker!
        XCTAssertTrue(try marker.begin(transaction: transaction))
        let lease = try marker.claimHelper(transaction: transaction)
        XCTAssertEqual(updater.launch(arguments: ["app", "--verqod-ready-socket", "/tmp/x"]), .confirming)
        XCTAssertNil(updater.gate.admit())
        engine.onReport = { _ = try? marker.finish(transaction: transaction) }
        let ready = await updater.confirmLaunch(healthy: true)
        withExtendedLifetime(lease) {}
        XCTAssertTrue(ready)
        XCTAssertNotNil(updater.gate.admit())
        XCTAssertEqual(engine.steps, ["healthy"])
    }

    func testABrokenNewVersionRefusesAndAnUnclearOneGoesToRecovery() async throws {
        let transaction = UUID(), arguments = ["app", "--verqod-ready-socket", "/tmp/x"]
        XCTAssertEqual(make().launch(arguments: arguments), .mustQuit, "No update is under way")
        XCTAssertTrue(try marker.begin(transaction: transaction))
        do {
            let lease = try marker.claimHelper(transaction: transaction)
            XCTAssertEqual(make().launch(arguments: ["app"]), .mustQuit, "Opened by hand during an update")
            XCTAssertEqual(updater.launch(arguments: arguments), .confirming)
            let ready = await updater.confirmLaunch(healthy: false)
            XCTAssertFalse(ready)
            XCTAssertEqual(engine.steps, ["refuse"])
            engine.reportFails = true
            updater = make()
            XCTAssertEqual(updater.launch(arguments: arguments), .confirming)
            let unclear = await updater.confirmLaunch(healthy: true)
            XCTAssertFalse(unclear)
            assertClosed()
            XCTAssertFalse(updater.continueWithoutFinishing(), "The helper is still running")
            withExtendedLifetime(lease) {}
        }
        XCTAssertTrue(updater.continueWithoutFinishing())
        XCTAssertNotNil(updater.gate.admit())
        XCTAssertEqual(marker.status(), .pending(transaction))
        XCTAssertEqual(updater.phase, .recovery, "Updates stay off")
    }

    func testAnUnusableMarkerFolderNeverLocksPeopleOut() throws {
        // Loose permissions, as after a restore, are repaired.
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: folder.path)
        XCTAssertEqual(make().launch(arguments: ["app"]), .normal)
        // Anything worse opens recovery, and the app can still be used.
        let lock = folder.appendingPathComponent("verqod-helper.active")
        try? FileManager.default.removeItem(at: lock)
        try Data("damaged".utf8).write(to: lock)
        XCTAssertEqual(updater.launch(arguments: ["app"]), .recovery)
        XCTAssertNil(updater.gate.admit())
        XCTAssertTrue(updater.continueWithoutFinishing())
        XCTAssertNotNil(updater.gate.admit())
        XCTAssertEqual(updater.phase, .recovery, "Updates stay off")
    }

    func testRecoveryClearsTheMarkerOnlyAfterVerification() async throws {
        for damaged in [false, true] {
            if damaged {
                let file = folder.appendingPathComponent("verqod-update.pending")
                try Data("partial".utf8).write(to: file)
                try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
            } else { XCTAssertTrue(try marker.begin(transaction: UUID())) }
            updater = make()
            XCTAssertEqual(updater.launch(arguments: ["app"]), .recovery)
            engine.recoveryFails = true
            do { try await updater.finishRecovery(); XCTFail("Finished") } catch { XCTAssertEqual(error as? VerqodUpdater.Problem, .failed) }
            XCTAssertNotEqual(marker.status(), .clear)
            engine.recoveryFails = false
            try await updater.finishRecovery()
            XCTAssertEqual(marker.status(), .clear)
            XCTAssertNil(updater.gate.admit(), "The app must be reopened")
        }
        XCTAssertEqual(make().launch(arguments: ["app"]), .normal)
    }

    func testProtectionSetupIsExplicit() async throws {
        XCTAssertEqual(updater.launch(arguments: ["app"]), .normal)
        engine.status = .unprovisioned
        _ = try await updater.check()
        XCTAssertEqual(engine.steps, ["check"])
        try await updater.performProtectionOperation(.provision)
        let status = await updater.protectionStatus()
        XCTAssertEqual(status, .ready)
        do { try await updater.performProtectionOperation(.confirmManualRecovery); XCTFail("Allowed") } catch {}
    }
}
