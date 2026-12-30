import SwiftUI
import XCTest
@testable import Verqod
@testable import VerqodUI

/// The window's decisions, with a stand-in for the signed helper.
@MainActor
final class UpdateWindowTests: XCTestCase {
    private final class Handoff: UpdaterHandoff, @unchecked Sendable {
        let gate: UpdateAdmissionGate, ticket: UpdateAdmissionGate.Drain
        init(_ gate: UpdateAdmissionGate, _ ticket: UpdateAdmissionGate.Drain) { self.gate = gate; self.ticket = ticket }
        func releaseForHostExit() throws { throw UpdateError.invalidTransition } // never quits a test
        func abortWhileHostAlive() -> Bool { gate.cancel(ticket) }
    }
    private final class Engine: UpdaterEngine, @unchecked Sendable {
        var result: VerqodCheckResult?, status = VerqodCheckpointStatus.ready, setupWorks = true, manual: String?
        var steps: [String] = []
        func check() async throws -> VerqodCheckResult { steps.append("check"); guard let result else { throw UpdateError.invalidManifest }; return result }
        func checkpointStatus() async throws -> VerqodCheckpointStatus { status }
        func perform(_ operation: VerqodCheckpointOperation) async throws {
            steps.append(operation.rawValue)
            guard setupWorks else { throw UpdateError.invalidTransition }
            status = .ready
        }
        func manualReason() -> String? { manual }
        func prepare(_ offer: VerqodUpdateOffer, progress: @escaping @Sendable (Double) -> Void) async throws -> PreparedUpdate {
            steps.append("prepare")
            progress(0.5)
            return PreparedUpdate(start: { gate, ticket, _ in Handoff(gate, ticket) }, discard: {})
        }
        func confirmRecovery(_ transaction: UUID) async throws { steps.append("recover") }
        func confirmRecovery(caseID: UUID, markerDigest: Data) async throws {}
        func reportLaunch() async throws {}
        func refuseLaunch() async {}
        func quit() {}
        var application: URL? { nil }
        func runningCodeDigest() -> String? { String(repeating: "a", count: 64) }
        func resolveInterruption(_ marker: VerqodUpdateMarker, alreadyHealthy: Bool) -> InterruptedUpdate.Outcome { .unresolved }
        func removeLeftovers(_ marker: VerqodUpdateMarker) -> Task<Void, Never>? { nil }
    }

    func testTextsNeverReadValuesThatWereNotGiven() {
        XCTAssertEqual("%@ %@ is available.".filled("Demo", "2.0"), "Demo 2.0 is available.")
        XCTAssertEqual("%100 %@, %@ %d %".filled("Demo"), "%100 Demo,  %d %")
        XCTAssertEqual("No name".filled("Demo"), "No name")
    }

    private var folder: URL!, engine: Engine!, updater: VerqodUpdater!, defaults: UserDefaults!, suite = ""

    override func setUp() async throws {
        folder = FileManager.default.temporaryDirectory.resolvingSymlinksInPath().appendingPathComponent("window-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        suite = "verqod-window-" + UUID().uuidString
        defaults = UserDefaults(suiteName: suite)
        engine = Engine()
        updater = VerqodUpdater(engine: engine, marker: VerqodUpdateMarker(directory: folder), gate: UpdateAdmissionGate(), manualDownload: URL(string: "https://example.com/")!) {}
    }
    override func tearDown() async throws {
        defaults.removePersistentDomain(forName: suite)
        try FileManager.default.removeItem(at: folder)
    }
    private func model(_ texts: UpdateTexts = UpdateTexts(), save: Bool = true) -> UpdateModel {
        UpdateModel(updater: updater, texts: texts, app: "Demo", installedVersion: "1.0.0", defaults: defaults,
                    releaseNotes: { URL(string: "https://example.com/\($0.version)") }) { save }
    }
    private func offer() throws -> VerqodUpdateOffer {
        let base = folder.appendingPathComponent("signing-" + UUID().uuidString), feed = base.appendingPathComponent("feed")
        try FileManager.default.createDirectory(at: feed, withIntermediateDirectories: true)
        let first = base.appendingPathComponent("a"), second = base.appendingPathComponent("b"), now = Date()
        let root = try XCTUnwrap(Data(base64Encoded: SigningKeyFile.create(at: first)))
        _ = try FeedSigner.authorize(product: "test.example.app", rootKey: first, releasePublicKey: SigningKeyFile.create(at: second), days: 1, feed: feed, now: now)
        let app = FeedSigner.SealedApp(product: "test.example.app", version: "2.0.0", minimumOS: "14.0.0", releaseBase: "https://archives.example/",
                                       assetPrefix: "Demo-", build: 2, minimumEpoch: 1, minimumSequence: 1, rootPublicKey: root)
        _ = try FeedSigner.sign(file: .copy(of: Data(repeating: 1, count: 3_400_000)), app: app, releaseKey: second, days: 1, feed: feed, now: now)
        let host = try ApplicationBundlePolicy(teamID: "ABCDEFGHIJ", bundleID: "test.example.app", version: "1.0.0", build: 1, executable: "Demo", entitlements: [:])
        let configuration = try VerqodConfiguration(
            hostPolicy: host, officialBuild: true, rootPublicKey: root, minimumEpoch: 1, minimumSequence: 1, minimumLaunchableBuild: 1, runningOS: "15.0.0",
            releaseBase: "https://archives.example/", assetPrefix: "Demo-", maximumAssetBytes: 10_000_000, authorizationEndpoint: "https://metadata.example/authorization.json",
            manifestEndpoint: "https://metadata.example/manifest.json", manualReleaseURL: "https://example.com/", redirectHosts: [], helperName: "VerqodHelper.app",
            helperExecutable: "VerqodHelper", helperIdentifier: "test.example.helper", metadataOrigin: "https://metadata.example")
        guard case .available(let offer) = try VerqodHostClient(configuration: configuration).inspect(
            authorization: Data(contentsOf: feed.appendingPathComponent("authorization.json")),
            manifest: Data(contentsOf: feed.appendingPathComponent("manifest.json")), now: Int64(now.timeIntervalSince1970)) else { throw UpdateError.invalidManifest }
        return offer
    }

    func testCheckingShowsTheResultAndInstallsNothing() async throws {
        XCTAssertEqual(updater.launch(arguments: ["app"]), .normal)
        let model = model()
        await model.check(); XCTAssertEqual(model.screen, .checkFailed)
        engine.result = .upToDate; await model.check(); XCTAssertEqual(model.screen, .upToDate)
        engine.result = .requiresNewerOS("16.0.0"); await model.check(); XCTAssertEqual(model.screen, .needsNewerOS("16.0.0"))
        engine.result = .available(try offer()); await model.check(); XCTAssertEqual(model.screen, .offer)
        XCTAssertEqual(Set(engine.steps), ["check"])
    }

    func testFirstSetupContinuesWithTheUpdateTheUserAskedFor() async throws {
        XCTAssertEqual(updater.launch(arguments: ["app"]), .normal)
        engine.result = .available(try offer()); engine.status = .unprovisioned
        let model = model()
        await model.setUpAndInstall()
        XCTAssertEqual(engine.steps, [], "not before it was offered")
        await model.check(); await model.install()
        XCTAssertEqual(model.screen, .setup); XCTAssertFalse(engine.steps.contains("prepare"))
        engine.setupWorks = false; await model.setUpAndInstall()
        XCTAssertEqual(model.screen, .setup, "refused or missed: try again"); XCTAssertTrue(model.approvalMissing)
        XCTAssertFalse(engine.steps.contains("prepare"))
        engine.setupWorks = true; await model.setUpAndInstall()
        XCTAssertFalse(model.approvalMissing)
        XCTAssertEqual(engine.steps.suffix(2), ["provision", "prepare"])
        XCTAssertEqual(model.screen, .problem(.failed), "the stand-in never hands over")
        engine.status = .unprovisioned; await model.install(); XCTAssertEqual(model.screen, .setup)
        engine.setupWorks = false; engine.status = .unavailable; await model.setUpAndInstall()
        XCTAssertEqual(model.screen, .problem(.protectionUnavailable), "trying again would not help")
        engine.setupWorks = true; engine.status = .repairRequired; await model.install()
        XCTAssertEqual(model.screen, .repair)
        await model.setUpAndInstall()
        XCTAssertEqual(engine.steps.suffix(2), ["repairEvidence", "prepare"])
    }

    func testProblemsAreShownAsTheyAre() async throws {
        XCTAssertEqual(updater.launch(arguments: ["app"]), .normal)
        engine.result = .available(try offer())
        let model = model(save: false)
        await model.check(); await model.install()
        XCTAssertEqual(model.screen, .problem(.couldNotSave))
        engine.manual = "notOwnedByCurrentUser"; await model.install()
        XCTAssertEqual(model.screen, .problem(.manualDownloadNeeded(reason: "notOwnedByCurrentUser")))
        XCTAssertNil(updater.downloadProgress)
    }

    func testDailyChecksAreQuietAndRespectASkippedVersion() async throws {
        XCTAssertEqual(updater.launch(arguments: ["app"]), .normal)
        let model = model(), now = Date()
        func quiet(_ days: Double) async -> Bool { await model.checkQuietly(now: now.addingTimeInterval(days * 86400)) }
        var shown = await quiet(0); XCTAssertFalse(shown, "a failed check is no news")
        engine.result = .upToDate
        shown = await quiet(0); XCTAssertFalse(shown)
        engine.result = .available(try offer())
        shown = await quiet(0.5); XCTAssertFalse(shown, "already checked today"); XCTAssertEqual(engine.steps.count, 2)
        shown = await quiet(1.1); XCTAssertTrue(shown)
        model.skip()
        shown = await quiet(2.2); XCTAssertFalse(shown, "skipped")
        await model.check(); XCTAssertEqual(model.screen, .offer, "still offered when the user asks")
        defaults.set(now.addingTimeInterval(90 * 86400), forKey: UpdateModel.lastCheck)
        let before = engine.steps.count
        _ = await quiet(0); XCTAssertEqual(engine.steps.count, before + 1, "a clock that was wrong must not stop the checks")
        XCTAssertFalse(engine.steps.contains("prepare"))
    }

    func testRecoveryOpensTheAppOrFinishes() async throws {
        let marker = VerqodUpdateMarker(directory: folder), transaction = UUID()
        XCTAssertTrue(try marker.begin(transaction: transaction))
        XCTAssertEqual(updater.launch(arguments: ["app"]), .recovery)
        var opened = 0
        let recovery = RecoveryModel(updater: updater, texts: UpdateTexts(), app: "Demo") { opened += 1 }
        do {
            let lease = try marker.claimHelper(transaction: transaction)
            recovery.openWithoutUpdating()
            withExtendedLifetime(lease) {}
        }
        let window = model()
        await window.check(); XCTAssertEqual(window.screen, .updatesOff)
        XCTAssertEqual(opened, 0); XCTAssertEqual(recovery.message, UpdateTexts().recoveryBusy)
        await recovery.finish()
        XCTAssertTrue(recovery.isDone); XCTAssertEqual(marker.status(), .clear); XCTAssertEqual(engine.steps, ["recover"])
        recovery.openWithoutUpdating()
    }

    func testBothLanguagesFillEverySentence() throws {
        let english = Mirror(reflecting: UpdateTexts()).children, turkish = Mirror(reflecting: UpdateTexts.turkish).children
        for (one, two) in zip(english, turkish) {
            let a = try XCTUnwrap(one.value as? String), b = try XCTUnwrap(two.value as? String), name = one.label ?? ""
            XCTAssertNotEqual(a, b, "\(name) is not translated")
            XCTAssertEqual(a.components(separatedBy: "%@").count, b.components(separatedBy: "%@").count, name)
        }
        XCTAssertEqual(UpdateTexts.preferred(["tr-TR", "en"]).install, UpdateTexts.turkish.install)
        XCTAssertEqual(UpdateTexts.preferred(["de"]).install, UpdateTexts().install)
    }

    /// Opt-in: writes pictures of the window to `VERQOD_WINDOW_PICTURES`.
    func testPictures() async throws {
        guard let path = ProcessInfo.processInfo.environment["VERQOD_WINDOW_PICTURES"] else { throw XCTSkip("No folder configured") }
        XCTAssertEqual(updater.launch(arguments: ["app"]), .normal)
        func picture(_ view: some View, _ name: String) throws {
            let host = NSHostingView(rootView: view.background(Color(nsColor: .windowBackgroundColor)))
            host.frame = CGRect(origin: .zero, size: host.fittingSize)
            let window = NSWindow(contentRect: host.frame, styleMask: .borderless, backing: .buffered, defer: false)
            window.contentView = host
            host.layoutSubtreeIfNeeded()
            let image = try XCTUnwrap(host.bitmapImageRepForCachingDisplay(in: host.bounds))
            host.cacheDisplay(in: host.bounds, to: image)
            try XCTUnwrap(image.representation(using: .png, properties: [:])).write(to: URL(fileURLWithPath: path).appendingPathComponent(name + ".png"))
        }
        for (language, texts) in [("en", UpdateTexts()), ("tr", .turkish)] {
            let model = model(texts)
            engine.result = .upToDate; await model.check(); try picture(UpdateView(model: model) {}, language + "-1-newest")
            engine.result = .available(try offer()); await model.check(); try picture(UpdateView(model: model) {}, language + "-2-offer")
            engine.status = .unprovisioned; await model.install(); try picture(UpdateView(model: model) {}, language + "-3-setup")
            engine.status = .ready; engine.manual = "x"; await model.install(); try picture(UpdateView(model: model) {}, language + "-4-manual"); engine.manual = nil
            try picture(RecoveryView(model: RecoveryModel(updater: updater, texts: texts, app: "Demo") {}), language + "-5-recovery")
        }
    }
}
