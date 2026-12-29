import Foundation

/// Pure state-machine experiment. Has no filesystem, process, network or secret access.
/// Observations are test inputs, not proof of OS-level security. Do not use to authorize a real installation.
struct UpdateSimulation: Sendable {
    enum Phase: Equatable, Sendable {
        case awaitingConsent, draining, awaitingVerifiedExit, readyToSwap, swapping, swappedPendingHealth
        case complete, cancelled, priorHostRecoveryRequired, abortedRecovered, rollbackRequired, rolledBack, recoveryRequired
    }
    enum SwapObservation: Sendable {
        case unchangedVerifiedPrior, swapped, indeterminate
    }
    private(set) var phase: Phase = .awaitingConsent
    let archive: CheckedArchive
    init(archive: CheckedArchive) { self.archive = archive }

    mutating func confirm() throws {
        guard phase == .awaitingConsent else { throw UpdateError.invalidTransition }
        phase = .draining
    }
    mutating func cancel() throws {
        guard [.awaitingConsent, .draining, .awaitingVerifiedExit, .readyToSwap].contains(phase) else {
            throw UpdateError.invalidTransition
        }
        phase = phase == .awaitingConsent ? .cancelled : .priorHostRecoveryRequired
    }
    mutating func timeoutBeforeSwap() throws {
        guard [.draining, .awaitingVerifiedExit, .readyToSwap].contains(phase) else { throw UpdateError.invalidTransition }
        phase = .priorHostRecoveryRequired
    }
    mutating func priorHostRecoveryObservation(verifiedRunning: Bool) throws {
        guard phase == .priorHostRecoveryRequired else { throw UpdateError.invalidTransition }
        phase = verifiedRunning ? .abortedRecovered : .recoveryRequired
    }
    mutating func hostDrainObservation(acceptingRequests: Bool, activeRequests: Int) throws {
        guard phase == .draining, activeRequests >= 0 else { throw UpdateError.invalidTransition }
        if !acceptingRequests && activeRequests == 0 { phase = .awaitingVerifiedExit }
    }
    mutating func hostExitObservation(verifiedStopped: Bool, stagedIdentityMatches: Bool) throws {
        guard phase == .awaitingVerifiedExit else { throw UpdateError.invalidTransition }
        guard stagedIdentityMatches else { phase = .priorHostRecoveryRequired; return }
        if verifiedStopped { phase = .readyToSwap }
    }
    mutating func beginSwap(now: Int64) throws {
        guard phase == .readyToSwap else { throw UpdateError.invalidTransition }
        guard archive.release.isFresh(at: now) else { phase = .priorHostRecoveryRequired; throw UpdateError.invalidValidity }
        phase = .swapping
    }
    mutating func swapObservation(_ result: SwapObservation) throws {
        guard phase == .swapping else { throw UpdateError.invalidTransition }
        switch result {
        case .unchangedVerifiedPrior: phase = .priorHostRecoveryRequired
        case .swapped: phase = .swappedPendingHealth
        case .indeterminate: phase = .recoveryRequired
        }
    }
    mutating func healthObservation(healthy: Bool) throws {
        guard phase == .swappedPendingHealth else { throw UpdateError.invalidTransition }
        phase = healthy ? .complete : .rollbackRequired
    }
    mutating func rollbackObservation(restoredVerifiedPrior: Bool) throws {
        guard phase == .rollbackRequired else { throw UpdateError.invalidTransition }
        phase = restoredVerifiedPrior ? .rolledBack : .recoveryRequired
    }
}
