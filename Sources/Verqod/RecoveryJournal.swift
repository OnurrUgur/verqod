import Foundation
import Darwin

/// Advisory restart state only. An unsigned on-disk journal never grants
/// authorization, proves an install succeeded, or allows marker removal.
public enum VerqodRecoveryStatus: Equatable,Sendable {
    case absent,unfinished,committed,restoredPrior,unavailable
    public static func inspect(installedApplication:URL,transaction:UUID)->Self {
        guard installedApplication.isFileURL,installedApplication.pathExtension=="app" else{return .unavailable}
        let parent=installedApplication.deletingLastPathComponent()
        guard parent.path==parent.resolvingSymlinksInPath().standardizedFileURL.path else{return .unavailable}
        let directory=parent.appendingPathComponent(".native-updater-journal-"+transaction.uuidString)
        var node=stat()
        if lstat(directory.path,&node) != 0 {return errno==ENOENT ? .absent:.unavailable}
        guard node.st_mode&S_IFMT==S_IFDIR,node.st_uid==geteuid(),node.st_mode&0o7777==0o700 else{return .unavailable}
        do {
            return try DurableRecoveryJournal(directory:directory).withOperation(expectedTransaction:transaction){try $0.advisoryStatus()}
        }catch{return .unavailable}
    }
}

/// Only an authenticated OS-facing verifier can provide these identities.
/// This prototype takes synthetic observations, never trusts these values
/// from an IPC/network caller and never performs a real application swap.
struct RecoveryBundleIdentity: Codable, Equatable {
    let device: UInt64
    let inode: UInt64
    let codeDigest: String
    var wellFormed: Bool {
        device > 0 && inode > 0 && codeDigest.utf8.count == 64 &&
        codeDigest.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }
}
enum CandidateProcessObservation { case knownStopped, unknown, authenticatedReady }
enum RecoveryDecision: Equatable {
    case restorePriorReadiness, rollbackRequired, manualRecovery, committed, rolledBack, commitRequired
}

enum RecoveryPhase: String, Codable {
    case prepared, swapping, swapped, rollbackIntent, committed, rolledBack
}
private struct InstallRecoveryRecord: Codable {
    let schema: Int
    let transaction: UUID
    let prior: RecoveryBundleIdentity
    let candidate: RecoveryBundleIdentity
    var phase: RecoveryPhase
    var wellFormed: Bool {
        schema == 1 && prior.wellFormed && candidate.wellFormed &&
        prior.device == candidate.device && prior.inode != candidate.inode && prior.codeDigest != candidate.codeDigest
    }
    func canonicalBytes() throws -> Data {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try e.encode(self)
    }
    func original(_ installed: RecoveryBundleIdentity, _ retained: RecoveryBundleIdentity) -> Bool {
        installed == prior && retained == candidate
    }
    func reversed(_ installed: RecoveryBundleIdentity, _ retained: RecoveryBundleIdentity) -> Bool {
        installed == candidate && retained == prior
    }
}

/// Durable decision journal only. State transitions are locked and synced;
/// OS-facing operations, process authentication and a protected trust anchor
/// must still be implemented before this can authorize actual installation.
struct DurableRecoveryJournal {
    private let store: PersistentCheckpointStore
    init(directory: URL) { store = PersistentCheckpointStore(directory: directory) }
    /// Keep this operation lease across intent, actual filesystem operation
    /// and observation. No other process can acquire the journal in between.
    func withOperation<T>(expectedTransaction:UUID?=nil,_ body:(RecoveryOperation)throws->T)throws->T {
        try store.withLock { dir in
            let operation=RecoveryOperation(store:store,dir:dir,expectedTransaction:expectedTransaction)
            defer { operation.invalidate() }
            return try body(operation)
        }
    }
    func prepare(transaction: UUID, prior: RecoveryBundleIdentity, candidate: RecoveryBundleIdentity) throws {
        let r = InstallRecoveryRecord(schema: 1, transaction: transaction, prior: prior, candidate: candidate, phase: .prepared)
        guard r.wellFormed else { throw UpdateError.invalidConfiguration }
        try store.withLock(provision: true) { dir in
            try store.writeBytes(r.canonicalBytes(), dir: dir, provision: true)
        }
    }
    func recover(expectedTransaction:UUID?=nil,installed:RecoveryBundleIdentity,retained:RecoveryBundleIdentity,candidateProcess:CandidateProcessObservation)throws->RecoveryDecision {
        try withOperation(expectedTransaction:expectedTransaction) { try $0.recover(installed: installed, retained: retained, candidateProcess: candidateProcess) }
    }
}

/// Ephemeral lease; must not escape the synchronous operation closure.
/// Invalidate defensively if a future caller retains an object. Actual
/// production host/helper must supply freshly verified observations here.
final class RecoveryOperation {
    private let dir: Int32
    private let store: PersistentCheckpointStore
    private let local = NSLock()
    private var valid = true
    private let expectedTransaction:UUID?
    fileprivate init(store:PersistentCheckpointStore,dir:Int32,expectedTransaction:UUID?) {
        self.store=store;self.dir=dir;self.expectedTransaction=expectedTransaction
    }
    fileprivate func invalidate() { local.lock(); valid = false; local.unlock() }
    private func exclusively<T>(_ body: () throws -> T) throws -> T {
        local.lock(); defer { local.unlock() }
        guard valid else { throw UpdateError.invalidTransition }
        return try body()
    }
    private func read(_ dir: Int32) throws -> InstallRecoveryRecord {
        let data = try store.readBytes(dir)
        guard let r = try? JSONDecoder().decode(InstallRecoveryRecord.self, from: data), r.wellFormed,
              (try? r.canonicalBytes()) == data,
              expectedTransaction.map({$0==r.transaction}) ?? true else { throw UpdateError.checkpointUnavailable }
        return r
    }
    private func save(_ r: InstallRecoveryRecord, dir: Int32, provision: Bool = false) throws {
        try store.writeBytes(r.canonicalBytes(), dir: dir, provision: provision)
    }
    private func advance(_ step: (inout InstallRecoveryRecord) throws -> Void) throws {
        try exclusively {
            var r = try read(dir)
            try step(&r)
            try save(r, dir: dir)
        }
    }
    func advisoryStatus()throws->VerqodRecoveryStatus {
        try exclusively {
            switch try read(dir).phase {
            case .committed:return .committed
            case .rolledBack:return .restoredPrior
            case .prepared,.swapping,.swapped,.rollbackIntent:return .unfinished
            }
        }
    }
    func record() throws -> InstallRecord {
        try exclusively { let r = try read(dir); return InstallRecord(phase: r.phase, prior: r.prior, candidate: r.candidate) }
    }
    func beginSwap(installed: RecoveryBundleIdentity, retained: RecoveryBundleIdentity) throws {
        try advance { r in
            guard r.phase == .prepared, r.original(installed, retained) else { throw UpdateError.invalidTransition }
            r.phase = .swapping
        }
    }
    func recordSwap(installed: RecoveryBundleIdentity, retained: RecoveryBundleIdentity) throws {
        try advance { r in
            guard r.phase == .swapping, r.reversed(installed, retained) else { throw UpdateError.invalidTransition }
            r.phase = .swapped
        }
    }
    func recover(installed: RecoveryBundleIdentity, retained: RecoveryBundleIdentity, candidateProcess: CandidateProcessObservation) throws -> RecoveryDecision {
        try exclusively {
            let r = try read(dir)
            let original = r.original(installed, retained)
            let reversed = r.reversed(installed, retained)
            switch r.phase {
            case .prepared:
                return original && candidateProcess == .knownStopped ? .restorePriorReadiness : .manualRecovery
            case .swapping:
                if original { return candidateProcess == .knownStopped ? .restorePriorReadiness : .manualRecovery }
                fallthrough
            case .swapped:
                guard reversed else { return .manualRecovery }
                switch candidateProcess {
                case .knownStopped: return .rollbackRequired
                case .authenticatedReady: return .commitRequired
                case .unknown: return .manualRecovery
                }
            case .rollbackIntent:
                guard candidateProcess == .knownStopped else { return .manualRecovery }
                if original { return .restorePriorReadiness }
                return reversed ? .rollbackRequired : .manualRecovery
            case .committed:
                return reversed ? .committed : .manualRecovery
            case .rolledBack:
                return original && candidateProcess == .knownStopped ? .rolledBack : .manualRecovery
            }
        }
    }
    func commit(installed: RecoveryBundleIdentity, retained: RecoveryBundleIdentity, candidateProcess: CandidateProcessObservation) throws {
        try advance { r in
            guard [.swapping, .swapped].contains(r.phase), r.reversed(installed, retained),
                  candidateProcess == .authenticatedReady else { throw UpdateError.invalidTransition }
            r.phase = .committed
        }
    }
    func beginRollback(installed: RecoveryBundleIdentity, retained: RecoveryBundleIdentity, candidateProcess: CandidateProcessObservation) throws {
        try advance { r in
            guard [.swapping, .swapped, .rollbackIntent].contains(r.phase), r.reversed(installed, retained),
                  candidateProcess == .knownStopped else { throw UpdateError.invalidTransition }
            r.phase = .rollbackIntent
        }
    }
    func recordRollback(installed: RecoveryBundleIdentity, retained: RecoveryBundleIdentity, candidateProcess: CandidateProcessObservation, priorAuthenticatedReady: Bool) throws {
        try advance { r in
            guard [.prepared, .swapping, .rollbackIntent].contains(r.phase), r.original(installed, retained),
                  candidateProcess == .knownStopped, priorAuthenticatedReady else { throw UpdateError.invalidTransition }
            r.phase = .rolledBack
        }
    }
}
