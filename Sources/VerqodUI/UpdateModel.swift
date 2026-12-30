import Combine
import Foundation
import Verqod

/// What the update window shows and what its buttons do.
@MainActor
final class UpdateModel: ObservableObject {
    enum Screen: Equatable {
        case checking, upToDate, needsNewerOS(String), offer, checkFailed, updatesOff
        /// Installing; the updater's phase has the details.
        case working
        case setup, repair
        case problem(VerqodUpdater.Problem)
    }
    @Published private(set) var screen = Screen.checking
    @Published private(set) var offer: VerqodUpdateOffer?

    let updater: VerqodUpdater, texts: UpdateTexts, app: String, installedVersion: String
    let releaseNotes: ((VerqodUpdateOffer) -> URL?)?
    private let save: @MainActor () async -> Bool
    private let defaults: UserDefaults
    static let lastCheck = "VerqodLastCheck", skipped = "VerqodSkippedBuild"

    init(updater: VerqodUpdater, texts: UpdateTexts, app: String, installedVersion: String, defaults: UserDefaults,
         releaseNotes: ((VerqodUpdateOffer) -> URL?)?, save: @escaping @MainActor () async -> Bool) {
        self.updater = updater; self.texts = texts; self.app = app; self.installedVersion = installedVersion
        self.defaults = defaults; self.releaseNotes = releaseNotes; self.save = save
    }

    /// While an update runs, a second request only shows the window again.
    var isIdle: Bool { updater.phase == .idle }

    func check() async {
        if updater.phase == .recovery, screen != .problem(.outcomeUnknown) { screen = .updatesOff }
        guard isIdle else { return }
        screen = .checking
        offer = nil
        do {
            let result = try await updater.check()
            defaults.set(Date(), forKey: Self.lastCheck)
            switch result {
            case .available(let found): offer = found; screen = .offer
            case .upToDate, .noInstallableUpdate: screen = .upToDate
            case .requiresNewerOS(let version): screen = .needsNewerOS(version)
            }
        } catch { screen = .checkFailed }
    }

    /// A check that nobody asked for. True when there is something to show.
    func checkQuietly(now: Date = Date()) async -> Bool {
        if let last = defaults.object(forKey: Self.lastCheck) as? Date, last <= now, now.timeIntervalSince(last) < 23 * 3600 { return false }
        guard isIdle else { return false }
        await check()
        guard screen == .offer, let offer else { return false }
        return defaults.string(forKey: Self.skipped) != String(offer.build)
    }
    func skip() { if let offer { defaults.set(String(offer.build), forKey: Self.skipped) } }

    func install() async {
        guard let offer, isIdle else { return }
        screen = .working
        approvalMissing = false
        do { try await updater.install(offer, save: save) } catch { show(error) }
    }
    private func show(_ error: Error) {
        switch error as? VerqodUpdater.Problem ?? .failed {
        case .protectionNotSetUp: screen = .setup
        case .protectionNeedsRepair: screen = .repair
        case let problem: screen = .problem(problem)
        }
    }
    /// The setup screen is shown again because macOS got no approval.
    @Published private(set) var approvalMissing = false
    /// The user already asked for this update, so a finished setup goes straight on.
    func setUpAndInstall() async {
        let operation: VerqodCheckpointOperation = screen == .repair ? .repairEvidence : .provision
        guard isIdle, screen == .setup || screen == .repair else { return }
        screen = .working
        do { try await updater.performProtectionOperation(operation) } catch {
            approvalMissing = true
            show(error)
            return
        }
        approvalMissing = false
        await install()
    }
}

@MainActor
final class RecoveryModel: ObservableObject {
    @Published private(set) var message: String
    @Published private(set) var isWorking = false
    @Published private(set) var isDone = false
    let updater: VerqodUpdater, texts: UpdateTexts, app: String
    private let open: @MainActor () -> Void

    init(updater: VerqodUpdater, texts: UpdateTexts, app: String, open: @escaping @MainActor () -> Void) {
        self.updater = updater; self.texts = texts; self.app = app; self.open = open
        message = updater.otherCopy.map { texts.recoveryOtherCopy.filled(app, $0) } ?? texts.recovery
    }
    func openWithoutUpdating() {
        if updater.continueWithoutFinishing() { open() } else { message = texts.recoveryBusy }
    }
    func finish() async {
        guard !isWorking, !isDone else { return }
        isWorking = true
        defer { isWorking = false }
        do { try await updater.finishRecovery(); isDone = true; message = texts.recoveryDone.filled(app) }
        catch { message = texts.recoveryFailed }
    }
}
