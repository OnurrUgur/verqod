import Foundation
import Security
import Darwin

extension Bundle {
    /// Where the running app really is. The checks refuse a path with a symbolic link in it.
    static var runningApplicationURL: URL { main.bundleURL.resolvingSymlinksInPath().standardizedFileURL }
}

/// Works out, at the next launch, what an update left behind when the power
/// failed or the helper stopped.
///
/// The replacement itself is a single rename, so the app that is running now is
/// always one complete version. Only one case needs more than tidying up: a new
/// version that was put in place but never proved that it starts correctly.
///
/// Nothing here grants an update. The marker and journal are ordinary files of
/// this user, so they decide only how the app starts. Protection against older
/// versions stays in the helper's Keychain item, which is not touched.
struct InterruptedUpdate {
    enum Outcome {
        /// The marker is gone and the app may start as usual.
        case finished(VerqodUpdater.Repair)
        /// The running version must prove itself first, as after a normal update.
        case needsConfirmation(Confirmation)
        /// The user has to decide.
        case unresolved
    }
    /// Keeps helpers away until the running version was confirmed or given up.
    struct Confirmation {
        fileprivate let marker: VerqodUpdateMarker, claim: VerqodUpdateMarker.RecoveryClaim
        func finish() -> Bool { (try? marker.finishRecovery(claim)) == true }
    }

    let marker: VerqodUpdateMarker
    let application: URL
    /// The code hash of the running app, after its signature was checked against its own sealed configuration.
    let runningCodeID: () -> String?

    /// `alreadyHealthy` is true when this launch has shown that it works.
    func resolve(alreadyHealthy: Bool = false) -> Outcome {
        switch marker.status() {
        case .clear: return .unresolved
        case .pending(let transaction):
            guard marker.otherCopy(than: application, transaction: transaction) == nil else { return .unresolved }
            // Takes the helper's lock: from here on no update can run.
            guard let claim = try? marker.claimRecovery(transaction: transaction), let running = runningDigest() else { return .unresolved }
            let record: InstallRecord?
            switch InstallRecord.read(besides: application, transaction: transaction) {
            case .absent: record = nil // the helper never got as far as replacing anything
            case .found(let found): record = found
            case .unreadable: return .unresolved
            }
            // Without a journal, for example because the app was moved, only the
            // version that started the update is certainly not a new, unproved one.
            // When even that is not known, the version proves itself once.
            let unproved = record.map { $0.isUnconfirmed(running) } ?? (marker.startedBy(transaction) != running)
            guard unproved else {
                guard (try? marker.finishRecovery(claim)) == true else { return .unresolved }
                return .finished(record?.candidate.codeDigest == running ? .finishedUpdate : .keptPreviousVersion)
            }
            let confirmation = Confirmation(marker: marker, claim: claim)
            if alreadyHealthy { return confirmation.finish() ? .finished(.finishedUpdate) : .unresolved }
            // One try. A version that crashes while it proves itself must not
            // lock the user out, and neither may one that already failed.
            guard record?.phase != .rollbackIntent, marker.recordFirstTry(claim) else { return .unresolved }
            return .needsConfirmation(confirmation)
        case .unavailable:
            // A marker that was cut short was written before anything else happened.
            guard marker.otherCopy(than: application, transaction: nil) == nil, let claim = try? marker.claimMalformedRecovery(), let running = runningDigest(),
                  let records = InstallRecord.all(besides: application), !records.contains(where: { $0.isUnconfirmed(running) }),
                  (try? marker.finishMalformedRecovery(claim)) == true else { return .unresolved }
            return .finished(.keptPreviousVersion)
        }
    }
    private func runningDigest() -> String? { runningCodeID().map(Self.digest) }
    static func digest(_ codeID: String) -> String { sha256Hex(Data(codeID.utf8)) }

    /// The running process and the app on disk, both checked against the compiled policy.
    static func verifiedCodeID(policy: ApplicationBundlePolicy) -> String? {
        guard let bundle = try? ApplicationBundleVerifier.verify(at: Bundle.runningApplicationURL, policy: policy),
              let identity = try? OfficialIdentity(teamID: policy.teamID, bundleID: policy.bundleID) else { return nil }
        var code: SecCode?, requirement: SecRequirement?
        guard SecRequirementCreateWithString("(\(identity.requirement)) and cdhash H\"\(bundle.codeID)\"" as CFString, [], &requirement) == errSecSuccess,
              SecCodeCopySelf([], &code) == errSecSuccess, let code, SecCodeCheckValidity(code, [], requirement) == errSecSuccess else { return nil }
        return bundle.wholeCodeID
    }
}

/// What a journal next to the app says. Unsigned, so it is a hint and no proof.
struct InstallRecord {
    enum Reading { case absent, found(InstallRecord), unreadable }
    static let prefix = ".native-updater-journal-"
    let phase: RecoveryPhase, prior: RecoveryBundleIdentity, candidate: RecoveryBundleIdentity

    /// Compares code only. Volume numbers can change when the Mac restarts, and
    /// the user may have installed the same version again by hand.
    func isUnconfirmed(_ codeDigest: String) -> Bool {
        candidate.codeDigest == codeDigest && [.swapping, .swapped, .rollbackIntent].contains(phase)
    }
    static func read(besides application: URL, transaction: UUID) -> Reading {
        let folder = application.deletingLastPathComponent().appendingPathComponent(prefix + transaction.uuidString)
        var node = stat()
        guard lstat(folder.path, &node) == 0 else { return errno == ENOENT ? .absent : .unreadable }
        guard node.st_mode & S_IFMT == S_IFDIR, node.st_uid == geteuid(), node.st_mode & 0o7777 == 0o700,
              let names = try? FileManager.default.contentsOfDirectory(atPath: folder.path) else { return .unreadable }
        // Stopped before the first entry was complete, so before any replacement.
        if !names.contains("checkpoint.json") { return .absent }
        guard let record = try? DurableRecoveryJournal(directory: folder).withOperation(expectedTransaction: transaction, { try $0.record() })
            else { return .unreadable }
        return .found(record)
    }
    /// Nil when any of this user's own can't be read.
    static func all(besides application: URL) -> [InstallRecord]? {
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: application.deletingLastPathComponent().path) else { return nil }
        var result: [InstallRecord] = []
        for name in names where name.hasPrefix(prefix) {
            guard let transaction = UUID(uuidString: String(name.dropFirst(prefix.count))) else { continue }
            var node = stat()
            if lstat(application.deletingLastPathComponent().appendingPathComponent(name).path, &node) == 0, node.st_uid != geteuid() { continue }
            switch read(besides: application, transaction: transaction) {
            case .found(let record): result.append(record)
            case .absent: continue
            case .unreadable: return nil
            }
        }
        return result
    }
}

/// Deletes what finished updates of this app left next to it: the previous
/// version and the journal. Other apps in the same folder may use Verqod too,
/// so anything that is not certainly this app's stays.
enum UpdateLeftovers {
    static let prefix = ".native-updater-stage-"
    /// Part of the folder name, so that even an incomplete copy has an owner.
    static func stagePrefix(product: String) -> String { prefix + String(sha256Hex(Data(product.utf8)).prefix(16)) + "-" }

    static func exist(besides application: URL) -> Bool {
        ((try? FileManager.default.contentsOfDirectory(atPath: application.deletingLastPathComponent().path)) ?? [])
            .contains { $0.hasPrefix(prefix) || $0.hasPrefix(InstallRecord.prefix) }
    }
    /// Call only on a normal launch, without an update under way.
    static func remove(besides application: URL, product: String, runningCodeID: String, marker: VerqodUpdateMarker) {
        guard let lease = try? marker.claimIdle() else { return }
        defer { withExtendedLifetime(lease) {} }
        let parent = application.deletingLastPathComponent(), running = sha256Hex(Data(runningCodeID.utf8))
        guard parent.path == parent.resolvingSymlinksInPath().standardizedFileURL.path,
              let names = try? FileManager.default.contentsOfDirectory(atPath: parent.path) else { return }
        for name in names {
            let folder = parent.appendingPathComponent(name)
            if name.hasPrefix(prefix) {
                guard isPrivateFolder(folder), UUID(uuidString: String(name.suffix(36))) != nil,
                      let contents = try? FileManager.default.contentsOfDirectory(atPath: folder.path), contents.count <= 1 else { continue }
                if !name.hasPrefix(stagePrefix(product: product)) {
                    // Written by 0.2 or older: only the app inside names its owner.
                    guard name.count == prefix.count + 36, let bundle = contents.first, identifier(folder.appendingPathComponent(bundle)) == product else { continue }
                }
                try? FileManager.default.removeItem(at: folder)
            } else if name.hasPrefix(InstallRecord.prefix), let transaction = UUID(uuidString: String(name.dropFirst(InstallRecord.prefix.count))) {
                guard isPrivateFolder(folder) else { continue }
                // A helper that stopped at once leaves an empty journal, which names no owner.
                if isOldEmptyJournal(folder) {
                    // Never more than the empty lock file and the empty folder.
                    unlink(folder.appendingPathComponent("checkpoint.lock").path)
                    rmdir(folder.path)
                    continue
                }
                guard case .found(let record) = InstallRecord.read(besides: application, transaction: transaction),
                      record.prior.codeDigest == running || record.candidate.codeDigest == running else { continue }
                try? FileManager.default.removeItem(at: folder)
            }
        }
    }
    private static func isOldEmptyJournal(_ folder: URL) -> Bool {
        var node = stat()
        guard let contents = try? FileManager.default.contentsOfDirectory(atPath: folder.path), Set(contents).isSubset(of: ["checkpoint.lock"]),
              lstat(folder.path, &node) == 0 else { return false }
        return Date().timeIntervalSince1970 - Double(node.st_mtimespec.tv_sec) > 86400
    }
    private static func isPrivateFolder(_ folder: URL) -> Bool {
        var node = stat()
        return lstat(folder.path, &node) == 0 && node.st_mode & S_IFMT == S_IFDIR && node.st_uid == geteuid() && node.st_mode & 0o7777 == 0o700
    }
    private static func identifier(_ bundle: URL) -> String? {
        var node = stat()
        guard lstat(bundle.path, &node) == 0, node.st_mode & S_IFMT == S_IFDIR,
              let data = try? Data(contentsOf: bundle.appendingPathComponent("Contents/Info.plist")),
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else { return nil }
        return plist["CFBundleIdentifier"] as? String
    }
}
