import AppKit
import Combine
import Foundation

/// Runs a whole update for an app: launch checks, looking for a release, setup,
/// installation, cancelling and recovery. It shows nothing itself; bind a view
/// to `phase` and `problem`.
///
/// Create one at launch and call `launch()` before the app opens its data.
/// Installing, setting up protection and recovery must follow a click by the
/// user, never a timer.
@MainActor
public final class VerqodUpdater: ObservableObject {
    public enum Phase: Equatable, Sendable {
        case idle, checking, downloading, finishingWork, verifying, cancelling, restarting
        /// An update was not finished. The app decides what still works; updates stay off.
        case recovery
        public var canCancel: Bool { self == .downloading || self == .finishingWork || self == .verifying }
    }
    public enum Launch: Equatable, Sendable {
        /// Start as usual.
        case normal
        /// A new version must prove itself. Load your data without changing it, then call `confirmLaunch`.
        case confirming
        /// An update was not finished. Show recovery instead of starting as usual.
        case recovery
        /// The app is being replaced right now. Quit without touching any data.
        case mustQuit
    }
    public enum Problem: Error, Equatable, Sendable {
        case busy, notReady, protectionNotSetUp, protectionNeedsRepair, protectionUnavailable
        /// The reason is for logs. Its words can change in any version.
        case manualDownloadNeeded(reason: String)
        case workDidNotFinish, couldNotSave, cancelled, failed
        /// The outcome is unknown. Nothing is retried; the app must be reopened.
        case outcomeUnknown
    }

    /// How an update that was interrupted, for example by a power cut, ended.
    public enum Repair: Equatable, Sendable { case keptPreviousVersion, finishedUpdate }

    /// Set at launch when an interrupted update was cleared up. Tell the user in one sentence.
    @Published public private(set) var repair: Repair?
    /// In recovery: the path of another copy of the app that the unfinished
    /// update belongs to. Opening that copy once clears it up.
    @Published public private(set) var otherCopy: String?
    @Published public private(set) var phase = Phase.idle
    @Published public private(set) var problem: Problem?
    /// The finished part of the download, from 0 to 1.
    @Published public private(set) var downloadProgress: Double?
    /// Ask it before each piece of work that a restart must not interrupt.
    public let gate: UpdateAdmissionGate
    public let manualDownload: URL

    private let engine: any UpdaterEngine
    private let marker: VerqodUpdateMarker
    private let prepareMarker: () throws -> Void
    private var launchTicket: UpdateAdmissionGate.Drain?
    private var installation: Task<Void, any Error>?
    private var handoff: (any UpdaterHandoff)?
    private var hostAccess: VerqodUpdateMarker.Lease?
    private var launched: Launch?
    private var confirmation: InterruptedUpdate.Confirmation?
    private var cleanup: Task<Void, Never>?

    /// Returns nil in a build without a sealed configuration: such a build has no updater.
    public static func sealed(gate: UpdateAdmissionGate = UpdateAdmissionGate()) throws -> VerqodUpdater? {
        guard let configuration = try VerqodConfiguration.sealedInRunningCode() else { return nil }
        let product = configuration.hostPolicy.bundleID, marker = try VerqodUpdateMarker.standard(product: product)
        return VerqodUpdater(engine: LiveEngine(client: VerqodHostClient(configuration: configuration)), marker: marker, gate: gate,
                             manualDownload: configuration.manualReleaseURL) { try marker.createStandardDirectory(product: product) }
    }

    init(engine: any UpdaterEngine, marker: VerqodUpdateMarker, gate: UpdateAdmissionGate, manualDownload: URL, prepareMarker: @escaping () throws -> Void) {
        self.engine = engine; self.marker = marker; self.gate = gate; self.manualDownload = manualDownload; self.prepareMarker = prepareMarker
    }

    // MARK: Launch

    /// Call once, first thing at launch.
    public func launch(arguments: [String] = CommandLine.arguments) -> Launch {
        if let launched { return launched }
        let result: Launch
        marker.repairPermissions()
        switch VerqodUpdateMarker.startupMode(status: marker.status(), helper: marker.helperActivity(),
                                              candidateRequested: arguments.contains("--verqod-ready-socket")) {
        case .normal: result = .normal
        case .blocked: result = .mustQuit
        case .candidate: result = sealForLaunch() ? .confirming : .mustQuit
        case .recovery: result = sealForLaunch() ? resolveInterruption() : .mustQuit
        }
        if result == .recovery { phase = .recovery }
        launched = result
        if result == .normal, repair == nil { cleanup = engine.removeLeftovers(marker) }
        return result
    }

    /// Most interrupted updates need nobody: the app that runs now is complete.
    private func resolveInterruption() -> Launch {
        switch engine.resolveInterruption(marker, alreadyHealthy: false) {
        case .finished(let repair):
            guard let ticket = launchTicket, gate.cancel(ticket) else { return .recovery }
            launchTicket = nil
            self.repair = repair
            return .normal
        case .needsConfirmation(let confirmation):
            self.confirmation = confirmation
            return .confirming
        case .unresolved:
            if let application = engine.application {
                var transaction: UUID?
                if case .pending(let id) = marker.status() { transaction = id }
                otherCopy = marker.otherCopy(than: application, transaction: transaction)
            }
            return .recovery
        }
    }

    private func sealForLaunch() -> Bool {
        guard let ticket = gate.beginDrain(), gate.seal(ticket) else { return false }
        launchTicket = ticket
        return true
    }

    /// After `.confirming`: tells the helper whether this version works.
    ///
    /// Returns true when the update is complete and the app may start as usual.
    /// Returns false when the outcome is unclear; show recovery then. With
    /// `healthy: false` the app quits, and the helper restores the old version.
    /// If the helper stopped without an answer, this version finishes the update
    /// itself, because it has just shown that it works.
    public func confirmLaunch(healthy: Bool) async -> Bool {
        guard launched == .confirming, let ticket = launchTicket else { return false }
        if let confirmation {
            self.confirmation = nil
            guard healthy, confirmation.finish() else { launched = .recovery; enterRecovery(); return false }
            return reopen(ticket, .finishedUpdate)
        }
        guard healthy, (try? await engine.checkpointStatus()) == .ready else {
            await engine.refuseLaunch()
            return false
        }
        if (try? await engine.reportLaunch()) != nil {
            for _ in 0..<300 {
                if marker.status() == .clear {
                    guard reopen(ticket, nil) else { break }
                    return true
                }
                // The helper may have finished between the two looks.
                if !marker.helperIsActive(), marker.status() != .clear { break }
                await Self.pause()
            }
        }
        // A helper that gave up may still be ending. Its lock says when it is gone.
        for _ in 0..<300 where marker.helperIsActive() { await Self.pause() }
        // The helper stopped, but this version has just shown that it works.
        if case .finished(let repair) = engine.resolveInterruption(marker, alreadyHealthy: true), reopen(ticket, repair) { return true }
        launched = .recovery
        enterRecovery()
        return false
    }
    /// A tenth of a second, also when the calling task was cancelled: the helper goes on either way.
    private static func pause() async { try? await Task.detached { try await Task.sleep(nanoseconds: 100_000_000) }.value }
    private func reopen(_ ticket: UpdateAdmissionGate.Drain, _ repair: Repair?) -> Bool {
        guard gate.cancel(ticket) else { return false }
        launchTicket = nil
        launched = .normal
        self.repair = repair
        return true
    }

    // MARK: Looking for updates

    public func check() async throws -> VerqodCheckResult {
        await cleanup?.value // it keeps updates from starting
        try begin(.checking)
        defer { settle() }
        do { return try await engine.check() } catch { throw report(.failed) }
    }

    /// Whether this Mac's protection against older versions is ready.
    public func protectionStatus() async -> VerqodCheckpointStatus { (try? await engine.checkpointStatus()) ?? .unavailable }

    /// First-time setup or repair. macOS asks the user to approve it within 90
    /// seconds. When it is not finished and can be tried again, the error is the
    /// one that asked for it: `.protectionNotSetUp` or `.protectionNeedsRepair`.
    public func performProtectionOperation(_ operation: VerqodCheckpointOperation) async throws {
        guard [.provision, .resumeProvisioning, .repairEvidence].contains(operation) else { throw report(.failed) }
        await cleanup?.value // it keeps updates from starting
        try begin(.checking)
        defer { settle() }
        do { try await engine.perform(operation) } catch {
            // Usually the user refused or missed the approval. Then nothing changed, and it can be tried again.
            switch await protectionStatus() {
            case .unprovisioned: throw report(.protectionNotSetUp)
            case .repairRequired: throw report(.protectionNeedsRepair)
            case .ready, .unavailable: throw report(.protectionUnavailable)
            }
        }
        guard await protectionStatus() == .ready else { throw report(.protectionUnavailable) }
    }

    // MARK: Installing

    /// Installs after the user agreed. When it succeeds the app quits, so a
    /// normal return only means that the restart has begun.
    ///
    /// `save` runs after all admitted work has finished and before the helper
    /// starts. Store everything there, check that it can be read back, and
    /// return false if anything is in doubt.
    ///
    /// The app must be able to quit then: it has 15 seconds after
    /// `NSApplication.terminate`. AppKit does not quit while a sheet is open,
    /// so close sheets in `save`, or set
    /// `preventsApplicationTerminationWhenModal` to false on those that may
    /// go. An app that asks the user in
    /// `applicationShouldTerminate` must not ask while `phase` is `.restarting`.
    public func install(_ offer: VerqodUpdateOffer, save: @escaping @MainActor () async -> Bool) async throws {
        await cleanup?.value
        try begin(.downloading)
        let task = Task { @MainActor in try await self.runInstallation(offer, save: save) }
        installation = task
        defer { installation = nil; settle() }
        try await task.value
    }

    /// Stops an installation that has not been handed over yet. The updater
    /// returns to idle only after the helper is proved to have stopped, which can
    /// take some minutes while the helper is checking the new version.
    public func cancel() {
        guard phase.canCancel else { return }
        phase = .cancelling
        installation?.cancel()
    }

    private func runInstallation(_ offer: VerqodUpdateOffer, save: @MainActor () async -> Bool) async throws {
        if let reason = engine.manualReason() { throw report(.manualDownloadNeeded(reason: reason)) }
        switch await protectionStatus() {
        case .ready: break
        case .unprovisioned: throw report(.protectionNotSetUp)
        case .repairRequired: throw report(.protectionNeedsRepair)
        case .unavailable: throw report(.protectionUnavailable)
        }
        let update: PreparedUpdate
        do {
            defer { downloadProgress = nil }
            update = try await engine.prepare(offer) { [weak self] part in
                // Whole percents are enough for a progress bar.
                Task { @MainActor in
                    guard let self, self.phase == .downloading, part >= (self.downloadProgress ?? -1) + 0.01 || part == 1 else { return }
                    self.downloadProgress = part
                }
            }
        } catch { throw report(Task.isCancelled ? .cancelled : .failed) }
        guard !Task.isCancelled else { update.discard(); throw report(.cancelled) }

        advance(.finishingWork)
        guard let ticket = await gate.drain(timeoutMilliseconds: 15_000) else {
            update.discard()
            throw report(Task.isCancelled ? .cancelled : .workDidNotFinish)
        }
        let transaction = UUID()
        do {
            guard !Task.isCancelled else { throw Problem.cancelled }
            guard await save() else { throw Problem.couldNotSave }
            guard !Task.isCancelled else { throw Problem.cancelled }
            // As late as possible: a crash before this line leaves no trace of the attempt.
            try prepareMarker()
            let engine = engine
            guard let code = await Task.detached(operation: { engine.runningCodeDigest() }).value else { throw Problem.failed }
            guard !Task.isCancelled else { throw Problem.cancelled }
            guard try marker.begin(transaction: transaction, application: engine.application, codeDigest: code) else { throw Problem.failed } // another copy's update
        } catch {
            _ = gate.cancel(ticket)
            update.discard()
            throw report(error as? Problem ?? .failed)
        }
        advance(.verifying)
        let pending: any UpdaterHandoff
        do { pending = try await update.start(gate, ticket, transaction) } catch {
            throw await abandon(transaction, update, because: Task.isCancelled ? .cancelled : .failed)
        }
        handoff = pending
        guard !Task.isCancelled else {
            guard await stop(pending) else { enterRecovery(); throw report(.outcomeUnknown) }
            throw await abandon(transaction, update, because: .cancelled)
        }
        do { try pending.releaseForHostExit() } catch {
            guard await stop(pending) else { enterRecovery(); throw report(.outcomeUnknown) }
            throw await abandon(transaction, update, because: .failed)
        }
        phase = .restarting
        engine.quit()
        // Still here: something kept the app open. Stop our own helper, or leave everything closed.
        try? await Task.detached { try await Task.sleep(nanoseconds: 5_000_000_000) }.value
        guard await stop(pending) else { enterRecovery(); throw report(.outcomeUnknown) }
        throw await abandon(transaction, update, because: .workDidNotFinish)
    }

    private func stop(_ pending: any UpdaterHandoff) async -> Bool {
        guard await Task.detached(operation: { pending.abortWhileHostAlive() }).value else { return false }
        handoff = nil
        return true
    }

    /// The marker goes only if the gate is open again, which the engine allows
    /// only after a proved stop, and no helper is running.
    private func abandon(_ transaction: UUID, _ update: PreparedUpdate, because reason: Problem) async -> Problem {
        if let permit = gate.admit() {
            gate.finish(permit)
            let marker = marker
            let cleared = await Task.detached { !marker.helperIsActive() && (try? marker.finish(transaction: transaction)) == true }.value
            if cleared { update.discard(); return report(reason) }
        }
        enterRecovery()
        return report(.outcomeUnknown)
    }

    // MARK: Recovery

    /// Opens the app's work again although an update was not finished. Updates
    /// stay off, and the next launch returns to recovery.
    public func continueWithoutFinishing() -> Bool {
        guard launched == .recovery, let ticket = launchTicket else { return false }
        let lease = try? marker.claimHostAccess()
        // Without a usable marker folder no helper can start either, so there is nothing to hold off.
        guard lease != nil || marker.helperActivity() == .unavailable, gate.cancel(ticket) else { return false }
        hostAccess = lease
        launchTicket = nil
        return true
    }

    /// Finishes recovery after the user installed the official app again. macOS
    /// asks for approval, and the helper verifies the app and the release. The
    /// app must be reopened afterwards.
    public func finishRecovery() async throws {
        guard launched == .recovery, hostAccess == nil, !marker.helperIsActive() else { throw report(.notReady) }
        let marker = marker, engine = engine
        do {
            switch marker.status() {
            case .pending(let transaction):
                let claim = try marker.claimRecovery(transaction: transaction)
                try await engine.confirmRecovery(transaction)
                guard try marker.finishRecovery(claim) else { throw Problem.failed }
            case .unavailable:
                let claim = try marker.claimMalformedRecovery()
                try await engine.confirmRecovery(caseID: claim.caseID, markerDigest: claim.markerDigest)
                guard try marker.finishMalformedRecovery(claim) else { throw Problem.failed }
            case .clear: throw Problem.notReady
            }
        } catch { throw report(.failed) }
        problem = nil
    }

    // MARK: State

    private func begin(_ next: Phase) throws {
        guard phase == .idle else { throw phase == .recovery ? Problem.notReady : Problem.busy }
        guard launched == .normal, marker.status() == .clear, !marker.helperIsActive() else { throw report(.notReady) }
        problem = nil
        phase = next
    }
    private func advance(_ next: Phase) { if phase != .cancelling { phase = next } }
    private func settle() { if phase != .recovery { phase = .idle } }
    private func enterRecovery() { phase = .recovery }
    private func report(_ value: Problem) -> Problem { problem = value; return value }
}

// MARK: Engine seam

protocol UpdaterHandoff: Sendable {
    func releaseForHostExit() throws
    func abortWhileHostAlive() -> Bool
}
extension VerqodHostHandoff: UpdaterHandoff {}

/// A downloaded and verified update.
struct PreparedUpdate: Sendable {
    let start: @Sendable (UpdateAdmissionGate, UpdateAdmissionGate.Drain, UUID) async throws -> any UpdaterHandoff
    /// Deletes the download. Only when no helper is using it.
    let discard: @Sendable () -> Void
}

/// The parts that need a signed app, so the order of steps can be tested without one.
protocol UpdaterEngine: Sendable {
    func check() async throws -> VerqodCheckResult
    func checkpointStatus() async throws -> VerqodCheckpointStatus
    func perform(_ operation: VerqodCheckpointOperation) async throws
    func manualReason() -> String?
    func prepare(_ offer: VerqodUpdateOffer, progress: @escaping @Sendable (Double) -> Void) async throws -> PreparedUpdate
    func confirmRecovery(_ transaction: UUID) async throws
    func confirmRecovery(caseID: UUID, markerDigest: Data) async throws
    func reportLaunch() async throws
    func refuseLaunch() async
    @MainActor func quit()
    /// The copy that is running and would be replaced, and its verified code.
    var application: URL? { get }
    func runningCodeDigest() -> String?
    func resolveInterruption(_ marker: VerqodUpdateMarker, alreadyHealthy: Bool) -> InterruptedUpdate.Outcome
    /// Deletes the copies that earlier updates of this app left behind.
    func removeLeftovers(_ marker: VerqodUpdateMarker) -> Task<Void, Never>?
}

private struct LiveEngine: UpdaterEngine {
    let client: VerqodHostClient

    func check() async throws -> VerqodCheckResult { try await client.check() }
    func checkpointStatus() async throws -> VerqodCheckpointStatus { try await client.checkpointStatus() }
    func perform(_ operation: VerqodCheckpointOperation) async throws {
        _ = try await client.performCheckpointOperation(operation, evidence: client.fetchCheckpointEvidence(for: operation))
    }
    func manualReason() -> String? {
        if case .manual(_, let reason) = client.preflight() { return reason }
        return nil
    }
    func prepare(_ offer: VerqodUpdateOffer, progress: @escaping @Sendable (Double) -> Void) async throws -> PreparedUpdate {
        let prepared = try await client.prepare(offer, progress: progress)
        return PreparedUpdate(start: { gate, ticket, transaction in
            try await client.start(prepared, gate: gate, drain: ticket, transaction: transaction)
        }, discard: { Task.detached(priority: .utility) { prepared.discard() } })
    }
    func confirmRecovery(_ transaction: UUID) async throws {
        try await client.confirmManualRecovery(transaction: transaction, evidence: client.fetchCheckpointEvidence())
    }
    func confirmRecovery(caseID: UUID, markerDigest: Data) async throws {
        try await client.confirmMalformedMarkerRecovery(caseID: caseID, markerDigest: markerDigest, evidence: client.fetchCheckpointEvidence())
    }
    func reportLaunch() async throws { try await VerqodCandidateStartup.reportAfterSuccessfulStartup() }
    func refuseLaunch() async {
        do { try await VerqodCandidateStartup.refuseAfterFailedStartup(configuration: client.configuration) }
        catch { try? await Task.sleep(nanoseconds: 3_000_000_000) } // stay visible to the helper for a moment
        exit(1)
    }
    @MainActor func quit() { NSApplication.shared.terminate(nil) }
    var application: URL? { Bundle.runningApplicationURL }
    func runningCodeDigest() -> String? { InterruptedUpdate.verifiedCodeID(policy: client.configuration.hostPolicy).map(InterruptedUpdate.digest) }
    func resolveInterruption(_ marker: VerqodUpdateMarker, alreadyHealthy: Bool) -> InterruptedUpdate.Outcome {
        let policy = client.configuration.hostPolicy
        return InterruptedUpdate(marker: marker, application: Bundle.runningApplicationURL) { InterruptedUpdate.verifiedCodeID(policy: policy) }
            .resolve(alreadyHealthy: alreadyHealthy)
    }
    func removeLeftovers(_ marker: VerqodUpdateMarker) -> Task<Void, Never>? {
        let policy = client.configuration.hostPolicy, application = Bundle.runningApplicationURL
        return Task.detached(priority: .utility) {
            guard UpdateLeftovers.exist(besides: application), let id = InterruptedUpdate.verifiedCodeID(policy: policy) else { return }
            UpdateLeftovers.remove(besides: application, product: policy.bundleID, runningCodeID: id, marker: marker)
        }
    }
}

extension VerqodHostClient {
    /// Asks the verified helper, which alone can see the protected state. Changes nothing.
    public func checkpointStatus() async throws -> VerqodCheckpointStatus {
        try await Task.detached { try readCheckpointStatus() }.value
    }
    private func readCheckpointStatus() throws -> VerqodCheckpointStatus {
        let process = Process(), done = DispatchSemaphore(value: 0)
        process.executableURL = try verifiedHelperExecutable()
        process.arguments = ["--checkpoint-status"]
        process.environment = ["PATH": "/usr/bin:/bin", "LC_ALL": "C"]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        process.terminationHandler = { _ in done.signal() }
        try process.run()
        guard done.wait(timeout: .now() + 15) == .success else {
            process.terminate()
            throw UpdateError.checkpointUnavailable
        }
        guard process.terminationReason == .exit else { throw UpdateError.checkpointUnavailable }
        switch VerqodStockHelper.ExitCode(rawValue: process.terminationStatus) {
        case .done: return .ready
        case .unprovisioned: return .unprovisioned
        case .repairRequired: return .repairRequired
        default: return .unavailable
        }
    }
}
